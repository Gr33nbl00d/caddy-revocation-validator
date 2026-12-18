// Package integration runs the revocation validator inside a real Caddy: an HTTPS server with
// mutual TLS, a local OCSP responder and CRL server, and clients with good and revoked
// certificates. Each test checks whether the TLS handshake of a client gets through.
package integration

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig"
	_ "github.com/caddyserver/caddy/v2/caddyconfig/httpcaddyfile"
	_ "github.com/caddyserver/caddy/v2/modules/caddyhttp"
	_ "github.com/caddyserver/caddy/v2/modules/caddytls"
	_ "github.com/caddyserver/caddy/v2/modules/filestorage"
	_ "github.com/gr33nbl00d/caddy-revocation-validator"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// server is a running Caddy with mutual TLS.
type server struct {
	t          *testing.T
	port       int
	serverCert *x509.Certificate
}

func freePort(t *testing.T) int {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	port := listener.Addr().(*net.TCPAddr).Port
	require.NoError(t, listener.Close())
	return port
}

// serverCertificate writes a self-signed certificate for localhost and returns the paths of
// certificate and key.
func serverCertificate(t *testing.T, dir string) (string, string, *x509.Certificate) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		DNSNames:     []string{"localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	keyDER, err := x509.MarshalECPrivateKey(key)
	require.NoError(t, err)
	p := &pki{t: t, dir: dir}
	return p.writePEM("server.pem", "CERTIFICATE", der), p.writePEM("server.key", "EC PRIVATE KEY", keyDER), cert
}

// startCaddy starts Caddy with an HTTPS server that requires client certificates of the test
// CA and checks them with the revocation verifier configured by verifier.
func startCaddy(t *testing.T, p *pki, verifier map[string]any) *server {
	cfgJSON, port, serverCert := caddyConfig(t, p, verifier)
	return runCaddy(t, cfgJSON, port, serverCert)
}

// loadCaddyError tries to start Caddy like startCaddy and returns the error of the failed start.
func loadCaddyError(t *testing.T, p *pki, verifier map[string]any) error {
	cfgJSON, _, _ := caddyConfig(t, p, verifier)
	err := caddy.Load(cfgJSON, true)
	if err == nil {
		_ = caddy.Stop()
	}
	return err
}

// caddyConfig returns the JSON config used by startCaddy, the port and the server certificate.
func caddyConfig(t *testing.T, p *pki, verifier map[string]any) ([]byte, int, *x509.Certificate) {
	dir := t.TempDir()
	certFile, keyFile, serverCert := serverCertificate(t, dir)
	port := freePort(t)
	verifier["verifier"] = "revocation"
	cfg := map[string]any{
		"admin":   map[string]any{"disabled": true},
		"logging": map[string]any{"logs": map[string]any{"default": map[string]any{"level": "ERROR"}}},
		"storage": map[string]any{"module": "file_system", "root": filepath.Join(dir, "storage")},
		"apps": map[string]any{
			"tls": map[string]any{
				"certificates": map[string]any{
					"load_files": []any{map[string]any{"certificate": certFile, "key": keyFile}},
				},
			},
			"http": map[string]any{
				"servers": map[string]any{
					"test": map[string]any{
						"listen":          []string{fmt.Sprintf("127.0.0.1:%d", port)},
						"protocols":       []string{"h1", "h2"},
						"automatic_https": map[string]any{"disable": true},
						"tls_connection_policies": []any{map[string]any{
							"client_authentication": map[string]any{
								"ca":        map[string]any{"provider": "inline", "trusted_ca_certs": []string{base64.StdEncoding.EncodeToString(p.ca.Raw)}},
								"mode":      "require_and_verify",
								"verifiers": []any{verifier},
							},
						}},
						"routes": []any{map[string]any{
							"handle": []any{map[string]any{"handler": "static_response", "body": "ok", "status_code": 200}},
						}},
					},
				},
			},
		},
	}
	cfgJSON, err := json.Marshal(cfg)
	require.NoError(t, err)
	return cfgJSON, port, serverCert
}

func runCaddy(t *testing.T, cfgJSON []byte, port int, serverCert *x509.Certificate) *server {
	require.NoError(t, caddy.Load(cfgJSON, true))
	t.Cleanup(func() { _ = caddy.Stop() })
	return &server{t: t, port: port, serverCert: serverCert}
}

// startCaddyfile adapts a Caddyfile like a user would write it and starts Caddy with it.
// The Caddyfile gets the placeholders {port}, {cert}, {key} and {storage}.
func startCaddyfile(t *testing.T, caddyfile string, replacements map[string]string) *server {
	dir := t.TempDir()
	certFile, keyFile, serverCert := serverCertificate(t, dir)
	port := freePort(t)
	all := map[string]string{
		"{port}":    fmt.Sprint(port),
		"{cert}":    filepath.ToSlash(certFile),
		"{key}":     filepath.ToSlash(keyFile),
		"{storage}": filepath.ToSlash(filepath.Join(dir, "storage")),
	}
	for k, v := range replacements {
		all[k] = v
	}
	for k, v := range all {
		caddyfile = strings.ReplaceAll(caddyfile, k, v)
	}
	adapter := caddyconfig.GetAdapter("caddyfile")
	require.NotNil(t, adapter)
	cfgJSON, warnings, err := adapter.Adapt([]byte(caddyfile), nil)
	require.NoError(t, err, "caddyfile:\n%s", caddyfile)
	for _, warning := range warnings {
		t.Logf("caddyfile warning: %s", warning.String())
	}
	return runCaddy(t, cfgJSON, port, serverCert)
}

// request makes one HTTPS request with a new TLS connection and returns nil if the server
// accepted the client certificate and answered "ok".
func (s *server) request(c *client) error {
	roots := x509.NewCertPool()
	roots.AddCert(s.serverCert)
	tlsConfig := &tls.Config{RootCAs: roots, ServerName: "localhost"}
	if c != nil {
		tlsConfig.Certificates = []tls.Certificate{c.cert}
	}
	httpClient := &http.Client{
		Timeout: 20 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig:   tlsConfig,
			DisableKeepAlives: true,
			// the request goes to localhost (Caddy requires the Host header to match the SNI name
			// when client authentication is enabled), the connection always to 127.0.0.1
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, network, fmt.Sprintf("127.0.0.1:%d", s.port))
			},
		},
	}
	response, err := httpClient.Get(fmt.Sprintf("https://localhost:%d/", s.port))
	if err != nil {
		return err
	}
	defer func() { _ = response.Body.Close() }()
	body, _ := io.ReadAll(response.Body)
	if response.StatusCode != http.StatusOK || string(body) != "ok" {
		return fmt.Errorf("unexpected response %d %q", response.StatusCode, body)
	}
	return nil
}

func (s *server) assertAccepted(c *client, msgAndArgs ...any) {
	s.t.Helper()
	assert.NoError(s.t, s.request(c), msgAndArgs...)
}

func (s *server) assertDenied(c *client, msgAndArgs ...any) {
	s.t.Helper()
	assert.Error(s.t, s.request(c), msgAndArgs...)
}

// eventuallyAccepted waits until the client is accepted, e.g. while predefined CRLs are still
// loading in the background.
func (s *server) eventuallyAccepted(c *client, msgAndArgs ...any) {
	s.t.Helper()
	assert.Eventually(s.t, func() bool { return s.request(c) == nil }, 20*time.Second, 50*time.Millisecond, msgAndArgs...)
}

func workDir(t *testing.T) string {
	dir, err := os.MkdirTemp("", "revocation-integration-")
	require.NoError(t, err)
	t.Cleanup(func() {
		assert.Eventually(t, func() bool { return os.RemoveAll(dir) == nil }, 30*time.Second, 50*time.Millisecond)
	})
	return dir
}
