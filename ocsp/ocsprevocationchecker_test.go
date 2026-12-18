package ocsp

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gr33nbl00d/caddy-revocation-validator/config"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"golang.org/x/crypto/ocsp"
)

// serialCounter gives every test certificate its own serial, because the OCSP cache is
// process-global and keyed by subject and serial.
var serialCounter int64 = 1000

type testPKI struct {
	caCert *x509.Certificate
	caKey  crypto.Signer
}

func newTestPKI(t *testing.T) *testPKI {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "OCSP Test CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return &testPKI{caCert: cert, caKey: key}
}

func (p *testPKI) newClientCert(t *testing.T, ocspServers ...string) *x509.Certificate {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(atomic.AddInt64(&serialCounter, 1)),
		Subject:      pkix.Name{CommonName: "client"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		OCSPServer:   ocspServers,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, p.caCert, key.Public(), p.caKey)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return cert
}

// newResponder answers every OCSP request with the given status, signed by the CA.
func (p *testPKI) newResponder(t *testing.T, status int) *httptest.Server {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		request, err := ocsp.ParseRequest(body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		template := ocsp.Response{
			Status:       status,
			SerialNumber: request.SerialNumber,
			ThisUpdate:   time.Now().Add(-time.Minute),
			NextUpdate:   time.Now().Add(time.Hour),
		}
		if status == ocsp.Revoked {
			template.RevokedAt = time.Now().Add(-time.Minute)
		}
		response, err := ocsp.CreateResponse(p.caCert, p.caCert, template, p.caKey)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/ocsp-response")
		_, _ = w.Write(response)
	}))
	t.Cleanup(server.Close)
	return server
}

func unreachableURL() string {
	server := httptest.NewServer(http.NotFoundHandler())
	url := server.URL
	server.Close()
	return url
}

func newChecker(t *testing.T, strict bool) *OCSPRevocationChecker {
	checker := &OCSPRevocationChecker{}
	require.NoError(t, checker.Provision(&config.OCSPConfigParsed{OCSPAIAStrict: strict}, zap.NewNop()))
	return checker
}

func TestIsRevokedGoodIsDetermined(t *testing.T) {
	pki := newTestPKI(t)
	responder := pki.newResponder(t, ocsp.Good)
	cert := pki.newClientCert(t, responder.URL)

	status, err := newChecker(t, false).IsRevoked(cert, [][]*x509.Certificate{{cert, pki.caCert}})

	require.NoError(t, err)
	assert.False(t, status.Revoked)
	assert.True(t, status.Determined)
}

func TestIsRevokedRevokedIsDetermined(t *testing.T) {
	pki := newTestPKI(t)
	responder := pki.newResponder(t, ocsp.Revoked)
	cert := pki.newClientCert(t, responder.URL)

	status, err := newChecker(t, false).IsRevoked(cert, [][]*x509.Certificate{{cert, pki.caCert}})

	require.NoError(t, err)
	assert.True(t, status.Revoked)
	assert.True(t, status.Determined)
}

func TestIsRevokedUnknownIsUndetermined(t *testing.T) {
	pki := newTestPKI(t)
	responder := pki.newResponder(t, ocsp.Unknown)
	cert := pki.newClientCert(t, responder.URL)

	status, err := newChecker(t, false).IsRevoked(cert, [][]*x509.Certificate{{cert, pki.caCert}})

	require.NoError(t, err)
	assert.False(t, status.Revoked)
	assert.False(t, status.Determined)
}

func TestIsRevokedUnknownInStrictModeFails(t *testing.T) {
	pki := newTestPKI(t)
	responder := pki.newResponder(t, ocsp.Unknown)
	cert := pki.newClientCert(t, responder.URL)

	_, err := newChecker(t, true).IsRevoked(cert, [][]*x509.Certificate{{cert, pki.caCert}})

	assert.Error(t, err)
}

func TestIsRevokedFallsBackToNextResponderAfterUnknown(t *testing.T) {
	pki := newTestPKI(t)
	unknown := pki.newResponder(t, ocsp.Unknown)
	good := pki.newResponder(t, ocsp.Good)
	cert := pki.newClientCert(t, unknown.URL, good.URL)

	status, err := newChecker(t, true).IsRevoked(cert, [][]*x509.Certificate{{cert, pki.caCert}})

	require.NoError(t, err)
	assert.True(t, status.Determined)
}

func TestIsRevokedUnreachableIsUndetermined(t *testing.T) {
	pki := newTestPKI(t)
	cert := pki.newClientCert(t, unreachableURL())

	status, err := newChecker(t, false).IsRevoked(cert, [][]*x509.Certificate{{cert, pki.caCert}})

	require.NoError(t, err)
	assert.False(t, status.Revoked)
	assert.False(t, status.Determined)
}

func TestIsRevokedUnreachableInStrictModeFails(t *testing.T) {
	pki := newTestPKI(t)
	cert := pki.newClientCert(t, unreachableURL())

	_, err := newChecker(t, true).IsRevoked(cert, [][]*x509.Certificate{{cert, pki.caCert}})

	assert.Error(t, err)
}

func TestIsRevokedWithoutAIAIsUndeterminedEvenInStrictMode(t *testing.T) {
	pki := newTestPKI(t)
	cert := pki.newClientCert(t)

	status, err := newChecker(t, true).IsRevoked(cert, [][]*x509.Certificate{{cert, pki.caCert}})

	require.NoError(t, err)
	assert.False(t, status.Determined)
}

func TestIsRevokedUsesCachedAnswer(t *testing.T) {
	pki := newTestPKI(t)
	var requests int32
	responder := pki.newResponder(t, ocsp.Good)
	counting := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&requests, 1)
		proxied, err := http.Post(responder.URL, r.Header.Get("Content-Type"), r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		defer proxied.Body.Close()
		_, _ = io.Copy(w, proxied.Body)
	}))
	t.Cleanup(counting.Close)
	cert := pki.newClientCert(t, counting.URL)
	checker := newChecker(t, false)
	chains := [][]*x509.Certificate{{cert, pki.caCert}}

	first, err := checker.IsRevoked(cert, chains)
	require.NoError(t, err)
	second, err := checker.IsRevoked(cert, chains)
	require.NoError(t, err)

	assert.True(t, first.Determined)
	assert.True(t, second.Determined, "the cached answer keeps its determined state")
	assert.Equal(t, int32(1), atomic.LoadInt32(&requests))
}

func TestIsRevokedHangingResponderTimesOut(t *testing.T) {
	release := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, _ *http.Request) {
		<-release
	}))
	t.Cleanup(func() {
		close(release)
		server.Close()
	})
	pki := newTestPKI(t)
	cert := pki.newClientCert(t, server.URL)
	checker := &OCSPRevocationChecker{}
	require.NoError(t, checker.Provision(&config.OCSPConfigParsed{RequestTimeout: 300 * time.Millisecond}, zap.NewNop()))
	start := time.Now()

	status, err := checker.IsRevoked(cert, [][]*x509.Certificate{{cert, pki.caCert}})

	require.NoError(t, err)
	assert.False(t, status.Determined)
	assert.Less(t, time.Since(start), 5*time.Second, "the handshake must not wait forever")
}
