package integration

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ocsp"
)

var nextSerial int64 = 1000

// pki is a test CA that issues client certificates and runs a real OCSP responder and a real
// CRL server on localhost.
type pki struct {
	t      *testing.T
	ca     *x509.Certificate
	caKey  crypto.Signer
	caPEM  string // path of the CA certificate as PEM file
	dir    string
	mutex  sync.Mutex
	revoke map[int64]bool

	ocspServer    *httptest.Server
	ocspRequests  atomic.Int32
	ocspAvailable atomic.Bool
	// ocspIgnoresRevocation makes the OCSP responder answer "good" for every certificate
	ocspIgnoresRevocation atomic.Bool

	crlServer    *httptest.Server
	crlRequests  atomic.Int32
	crlFailures  atomic.Int32 // number of next CRL requests that fail with 503
	crlAvailable atomic.Bool
}

func newPKI(t *testing.T) *pki {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Integration Test CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	require.NoError(t, err)
	ca, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	p := &pki{t: t, ca: ca, caKey: key, dir: t.TempDir(), revoke: map[int64]bool{}}
	p.caPEM = p.writePEM("ca.pem", "CERTIFICATE", der)
	p.ocspAvailable.Store(true)
	p.crlAvailable.Store(true)
	p.ocspServer = httptest.NewServer(http.HandlerFunc(p.serveOCSP))
	p.crlServer = httptest.NewServer(http.HandlerFunc(p.serveCRL))
	t.Cleanup(func() {
		p.ocspServer.Close()
		p.crlServer.Close()
	})
	return p
}

func (p *pki) writePEM(name, blockType string, der []byte) string {
	path := filepath.Join(p.dir, name)
	require.NoError(p.t, os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: blockType, Bytes: der}), 0600))
	return path
}

func (p *pki) ocspURL() string { return p.ocspServer.URL + "/ocsp" }
func (p *pki) crlURL() string  { return p.crlServer.URL + "/ca.crl" }

// unreachableURL returns a URL on which nothing listens.
func unreachableURL(t *testing.T) string {
	server := httptest.NewServer(http.NotFoundHandler())
	url := server.URL + "/gone"
	server.Close()
	return url
}

type clientOptions struct {
	ocspServers []string
	cdps        []string
	revoked     bool
}

type client struct {
	cert   tls.Certificate
	serial int64
}

// newClient issues a client certificate, optionally with AIA (OCSP) and CDP extensions, and
// marks it as revoked in both the OCSP responder and the CRL if requested.
func (p *pki) newClient(o clientOptions) *client {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(p.t, err)
	serial := atomic.AddInt64(&nextSerial, 1)
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(serial),
		Subject:               pkix.Name{CommonName: "client"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		KeyUsage:              x509.KeyUsageDigitalSignature,
		OCSPServer:            o.ocspServers,
		CRLDistributionPoints: o.cdps,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, p.ca, key.Public(), p.caKey)
	require.NoError(p.t, err)
	if o.revoked {
		p.mutex.Lock()
		p.revoke[serial] = true
		p.mutex.Unlock()
	}
	return &client{cert: tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, serial: serial}
}

// crlDER returns a fresh CRL of the CA that lists the revoked certificates.
func (p *pki) crlDER() []byte {
	p.mutex.Lock()
	var entries []x509.RevocationListEntry
	for serial := range p.revoke {
		entries = append(entries, x509.RevocationListEntry{SerialNumber: big.NewInt(serial), RevocationTime: time.Now().Add(-time.Minute)})
	}
	p.mutex.Unlock()
	der, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number:                    big.NewInt(time.Now().UnixNano()),
		ThisUpdate:                time.Now().Add(-time.Minute),
		NextUpdate:                time.Now().Add(time.Hour),
		RevokedCertificateEntries: entries,
	}, p.ca, p.caKey)
	require.NoError(p.t, err)
	return der
}

// writeCRLFile writes the current CRL to a file and returns its path.
func (p *pki) writeCRLFile(name string) string {
	path := filepath.Join(p.dir, name)
	require.NoError(p.t, os.WriteFile(path, p.crlDER(), 0600))
	return path
}

func (p *pki) serveCRL(w http.ResponseWriter, _ *http.Request) {
	p.crlRequests.Add(1)
	if !p.crlAvailable.Load() {
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
		return
	}
	if p.crlFailures.Load() > 0 {
		p.crlFailures.Add(-1)
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
		return
	}
	_, _ = w.Write(p.crlDER())
}

func (p *pki) serveOCSP(w http.ResponseWriter, r *http.Request) {
	p.ocspRequests.Add(1)
	if !p.ocspAvailable.Load() {
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
		return
	}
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
	p.mutex.Lock()
	revoked := p.revoke[request.SerialNumber.Int64()] && !p.ocspIgnoresRevocation.Load()
	p.mutex.Unlock()
	template := ocsp.Response{
		Status:       ocsp.Good,
		SerialNumber: request.SerialNumber,
		ThisUpdate:   time.Now().Add(-time.Minute),
		NextUpdate:   time.Now().Add(time.Hour),
	}
	if revoked {
		template.Status = ocsp.Revoked
		template.RevokedAt = time.Now().Add(-time.Minute)
	}
	response, err := ocsp.CreateResponse(p.ca, p.ca, template, p.caKey)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/ocsp-response")
	_, _ = w.Write(response)
}
