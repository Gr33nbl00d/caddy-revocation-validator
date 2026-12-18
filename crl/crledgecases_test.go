package crl

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gr33nbl00d/caddy-revocation-validator/config"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// crlServer serves a fresh CRL of the test CA that revokes the serials in revoked.
type crlServer struct {
	*httptest.Server
	pki      *testPKI
	requests atomic.Int32
	failures atomic.Int32 // number of next requests answered with 503
	delay    time.Duration
	body     []byte // if set, served instead of a CRL
	mutex    sync.Mutex
	revoked  map[int64]bool
}

func newCRLServer(t *testing.T, pki *testPKI, revoked ...int64) *crlServer {
	s := &crlServer{pki: pki, revoked: map[int64]bool{}}
	for _, serial := range revoked {
		s.revoked[serial] = true
	}
	s.Server = httptest.NewServer(http.HandlerFunc(s.serve))
	t.Cleanup(s.Close)
	return s
}

func (s *crlServer) revoke(serial int64) {
	s.mutex.Lock()
	defer s.mutex.Unlock()
	s.revoked[serial] = true
}

func (s *crlServer) serve(w http.ResponseWriter, _ *http.Request) {
	s.requests.Add(1)
	time.Sleep(s.delay)
	if s.failures.Load() > 0 {
		s.failures.Add(-1)
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
		return
	}
	if s.body != nil {
		_, _ = w.Write(s.body)
		return
	}
	s.mutex.Lock()
	var entries []x509.RevocationListEntry
	for serial := range s.revoked {
		entries = append(entries, x509.RevocationListEntry{SerialNumber: big.NewInt(serial), RevocationTime: time.Now().Add(-time.Minute)})
	}
	s.mutex.Unlock()
	der, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number:                    big.NewInt(time.Now().UnixNano()),
		ThisUpdate:                time.Now().Add(-time.Minute),
		NextUpdate:                time.Now().Add(time.Hour),
		RevokedCertificateEntries: entries,
	}, s.pki.ca, s.pki.caKey)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	_, _ = w.Write(der)
}

func (p *testPKI) newClientWithCDP(t *testing.T, serial int64, cdps ...string) *x509.Certificate {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(serial),
		Subject:               pkix.Name{CommonName: "client"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		CRLDistributionPoints: cdps,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, p.ca, key.Public(), p.caKey)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return cert
}

func cdpConfig(t *testing.T, pki *testPKI, fetchMode config.CRLFetchMode, strict bool) *config.CRLConfigParsed {
	cfg := newConfig(t, pki, "", true)
	cfg.CRLFiles = nil
	cfg.TrustedSignatureCerts = nil // the CA comes from the client's chain
	cfg.CDPConfigParsed = &config.CDPConfigParsed{CRLFetchModeParsed: fetchMode, CRLCDPStrict: strict}
	return cfg
}

func TestConcurrentHandshakesDownloadCDPCRLOnce(t *testing.T) {
	pki := newTestPKI(t)
	server := newCRLServer(t, pki, testRevokedSerial)
	server.delay = 200 * time.Millisecond
	checker := provision(t, cdpConfig(t, pki, config.CRLFetchModeActively, true))
	good := pki.newClientWithCDP(t, 42, server.URL)
	revoked := pki.newClientWithCDP(t, testRevokedSerial, server.URL)

	var wg sync.WaitGroup
	var errors atomic.Int32
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			cert := good
			if i%2 == 1 {
				cert = revoked
			}
			status, err := checker.IsRevoked(cert, pki.chains(cert))
			if err != nil || !status.Determined || status.Revoked != (cert == revoked) {
				errors.Add(1)
			}
		}(i)
	}
	wg.Wait()

	assert.Equal(t, int32(0), errors.Load(), "every concurrent handshake got the right, definite answer")
	assert.Equal(t, int32(1), server.requests.Load(), "the CRL was downloaded once, the other handshakes waited for it")
}

func TestFetchBackgroundAnswersAfterLoading(t *testing.T) {
	pki := newTestPKI(t)
	server := newCRLServer(t, pki)
	server.delay = 200 * time.Millisecond
	checker := provision(t, cdpConfig(t, pki, config.CRLFetchModeBackground, false))
	cert := pki.newClientWithCDP(t, 42, server.URL)

	status, err := checker.IsRevoked(cert, pki.chains(cert))
	require.NoError(t, err)
	assert.False(t, status.Determined, "the first handshake doesn't wait for the background download")

	assert.Eventually(t, func() bool {
		status, err := checker.IsRevoked(cert, pki.chains(cert))
		return err == nil && status.Determined
	}, 10*time.Second, 20*time.Millisecond)
}

func TestFetchBackgroundStrictDeniesUntilLoaded(t *testing.T) {
	pki := newTestPKI(t)
	server := newCRLServer(t, pki)
	server.delay = 200 * time.Millisecond
	checker := provision(t, cdpConfig(t, pki, config.CRLFetchModeBackground, true))
	cert := pki.newClientWithCDP(t, 42, server.URL)

	_, err := checker.IsRevoked(cert, pki.chains(cert))
	assert.Error(t, err, "crl_cdp_strict denies while the CDP CRL is loading")
}

func TestRegularUpdateLoadsNewRevocations(t *testing.T) {
	pki := newTestPKI(t)
	server := newCRLServer(t, pki)
	cfg := cdpConfig(t, pki, config.CRLFetchModeActively, true)
	cfg.UpdateIntervalParsed = 100 * time.Millisecond
	checker := provision(t, cfg)
	cert := pki.newClientWithCDP(t, 77, server.URL)

	status, err := checker.IsRevoked(cert, pki.chains(cert))
	require.NoError(t, err)
	require.False(t, status.Revoked)

	server.revoke(77) // the CA revokes the certificate later
	assert.Eventually(t, func() bool {
		status, err := checker.IsRevoked(cert, pki.chains(cert))
		return err == nil && status.Revoked
	}, 10*time.Second, 20*time.Millisecond, "the regular update picks up the new revocation")
}

func TestPredefinedCRLRetryAfterServerErrors(t *testing.T) {
	pki := newTestPKI(t)
	server := newCRLServer(t, pki, testRevokedSerial)
	// the first attempt and the immediate first regular update (5 internal retries each) fail, so
	// only the retry of predefined CRLs can load it
	server.failures.Store(10)
	cfg := newConfig(t, pki, "", true)
	cfg.CRLFiles = nil
	cfg.CRLUrls = []string{server.URL}
	checker := provision(t, cfg)

	waitUntilLoaded(t, checker, pki)
	assert.GreaterOrEqual(t, server.requests.Load(), int32(11), "loaded by the retry after the first attempts failed")
	status, err := checker.IsRevoked(pki.revoked, pki.chains(pki.revoked))
	require.NoError(t, err)
	assert.True(t, status.Revoked)
}

func TestCDPCRLThatIsNotACRL(t *testing.T) {
	pki := newTestPKI(t)
	server := newCRLServer(t, pki)
	server.body = []byte("<html>maintenance</html>") // status 200, but no CRL
	cert := pki.newClientWithCDP(t, 42, server.URL)

	nonStrict := provision(t, cdpConfig(t, pki, config.CRLFetchModeActively, false))
	status, err := nonStrict.IsRevoked(cert, pki.chains(cert))
	require.NoError(t, err)
	assert.False(t, status.Determined)

	strict := provision(t, cdpConfig(t, pki, config.CRLFetchModeActively, true))
	_, err = strict.IsRevoked(cert, pki.chains(cert))
	assert.Error(t, err)
}

func TestCDPWithOnlyUnsupportedSchemes(t *testing.T) {
	pki := newTestPKI(t)
	cert := pki.newClientWithCDP(t, 42, "ldap://ldap.example/cn=CA?certificateRevocationList")

	nonStrict := provision(t, cdpConfig(t, pki, config.CRLFetchModeActively, false))
	status, err := nonStrict.IsRevoked(cert, pki.chains(cert))
	require.NoError(t, err, "an unsupported CDP scheme means the CRL can't decide, not an error")
	assert.False(t, status.Determined)

	strict := provision(t, cdpConfig(t, pki, config.CRLFetchModeActively, true))
	_, err = strict.IsRevoked(cert, pki.chains(cert))
	assert.Error(t, err, "crl_cdp_strict denies, the CDP CRL can't be loaded")
}
