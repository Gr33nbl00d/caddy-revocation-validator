package crl

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gr33nbl00d/caddy-revocation-validator/config"
	"github.com/gr33nbl00d/caddy-revocation-validator/core"
	"github.com/gr33nbl00d/caddy-revocation-validator/crl/crlloader"
	"github.com/gr33nbl00d/caddy-revocation-validator/crl/crlrepository"
	"github.com/gr33nbl00d/caddy-revocation-validator/crl/crlstore"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
)

// crlServer serves a fresh CRL of the test CA that revokes the serials in revoked.
type crlServer struct {
	*httptest.Server
	pki      *testPKI
	requests atomic.Int32
	failures atomic.Int32 // number of next requests answered with 503
	delay    time.Duration
	body     []byte       // if set, served instead of a CRL
	expired  atomic.Bool  // serve a CRL whose nextUpdate has passed
	status   atomic.Int32 // if set, every request is answered with this HTTP status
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
	if code := s.status.Load(); code != 0 {
		http.Error(w, "error", int(code))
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
	thisUpdate, nextUpdate := time.Now().Add(-time.Minute), time.Now().Add(time.Hour)
	if s.expired.Load() {
		thisUpdate, nextUpdate = time.Now().Add(-2*time.Hour), time.Now().Add(-time.Hour)
	}
	der, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number:                    big.NewInt(time.Now().UnixNano()),
		ThisUpdate:                thisUpdate,
		NextUpdate:                nextUpdate,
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

func predefinedURLConfig(t *testing.T, pki *testPKI, url string) *config.CRLConfigParsed {
	cfg := newConfig(t, pki, "", true)
	cfg.CRLFiles = nil
	cfg.CRLUrls = []string{url}
	return cfg
}

func TestExpiredPredefinedCRLIsRetriedQuickly(t *testing.T) {
	pki := newTestPKI(t)
	server := newCRLServer(t, pki)
	server.expired.Store(true) // the CA publishes late
	cfg := predefinedURLConfig(t, pki, server.URL)
	cfg.UpdateIntervalParsed = time.Hour // the regular update would come much too late
	checker := provision(t, cfg)

	require.Eventually(t, func() bool { return server.requests.Load() >= 1 }, 10*time.Second, 10*time.Millisecond)
	_, err := checker.IsRevoked(pki.good, pki.chains(pki.good))
	assert.ErrorContains(t, err, "expired", "strict mode denies while the predefined CRL is expired")

	server.expired.Store(false) // the CA has published a new CRL
	waitUntilLoaded(t, checker, pki)
}

func TestRetryDelayDoublesUpToUpdateInterval(t *testing.T) {
	checker := &CRLRevocationChecker{crlConfig: &config.CRLConfigParsed{
		PredefinedCRLRetryInterval: 10 * time.Second,
		UpdateIntervalParsed:       30 * time.Minute,
	}}
	want := []time.Duration{10 * time.Second, 20 * time.Second, 40 * time.Second, 80 * time.Second, 160 * time.Second,
		320 * time.Second, 640 * time.Second, 1280 * time.Second, 30 * time.Minute, 30 * time.Minute}
	for failures, expected := range want {
		assert.Equal(t, expected, checker.retryDelay(failures+1), "after %d failures", failures+1)
	}
	assert.Equal(t, 30*time.Minute, checker.retryDelay(1000), "no overflow")

	checker.crlConfig.UpdateIntervalParsed = time.Second
	assert.Equal(t, 10*time.Second, checker.retryDelay(3), "never below the retry interval")
}

func TestPredefinedCRLRetryBacksOff(t *testing.T) {
	pki := newTestPKI(t)
	server := newCRLServer(t, pki)
	server.status.Store(http.StatusNotFound) // a permanent problem
	cfg := predefinedURLConfig(t, pki, server.URL)
	// shorter than one attempt (several internal retries), so the backoff must count from its end
	cfg.PredefinedCRLRetryInterval = time.Second
	// built directly, without background work: the test drives the watch itself
	err, repository := crlrepository.NewCRLRepository(zap.NewNop(), cfg, crlstore.Map, "test")
	require.NoError(t, err)
	checker := &CRLRevocationChecker{crlConfig: cfg, logger: zap.NewNop(), crlRepository: repository}
	require.NoError(t, checker.registerPredefinedCRLs([]*core.CRLLocations{{CRLUrl: server.URL}}, nil))
	watch := make([]predefinedCRLWatch, 1)
	chains := core.NewCertificateChains(nil, []*x509.Certificate{pki.ca})
	attempts := func() int32 { return server.requests.Load() / crlloader.CRLLoaderRetryCount }

	checker.watchPredefinedCRLs(watch, chains, true)
	require.Equal(t, int32(1), attempts())
	assert.Equal(t, 1, watch[0].failures)
	firstDelay := time.Until(watch[0].nextAttempt)

	checker.watchPredefinedCRLs(watch, chains, false)
	assert.Equal(t, int32(1), attempts(), "no new download before the backoff has passed")

	watch[0].nextAttempt = time.Now() // let the backoff pass
	checker.watchPredefinedCRLs(watch, chains, false)
	assert.Equal(t, int32(2), attempts())
	assert.Equal(t, 2, watch[0].failures)
	assert.Greater(t, time.Until(watch[0].nextAttempt), firstDelay, "the second delay is longer")

	server.status.Store(0) // the problem is fixed
	watch[0].nextAttempt = time.Now()
	checker.watchPredefinedCRLs(watch, chains, false)
	assert.Equal(t, 0, watch[0].failures, "the backoff resets once the CRL is usable")
	assert.NoError(t, checker.crlRepository.CheckLoadedAndFresh(checker.predefinedCRLs[0].identifier))
}

func TestPredefinedCRLIsDownloadedOnceAtStartup(t *testing.T) {
	pki := newTestPKI(t)
	server := newCRLServer(t, pki)
	checker := provision(t, predefinedURLConfig(t, pki, server.URL))

	waitUntilLoaded(t, checker, pki)
	time.Sleep(300 * time.Millisecond) // time for a second, redundant download

	assert.Equal(t, int32(1), server.requests.Load())
}

func TestExpiredCDPCRLIsReloadedOnDemand(t *testing.T) {
	for _, mode := range []config.CRLFetchMode{config.CRLFetchModeActively, config.CRLFetchModeBackground} {
		t.Run(map[config.CRLFetchMode]string{config.CRLFetchModeActively: "fetch_actively", config.CRLFetchModeBackground: "fetch_background"}[mode], func(t *testing.T) {
			pki := newTestPKI(t)
			server := newCRLServer(t, pki)
			server.expired.Store(true)
			cfg := cdpConfig(t, pki, mode, true)
			cfg.UpdateIntervalParsed = time.Hour // the regular update would come much too late
			checker := provision(t, cfg)
			cert := pki.newClientWithCDP(t, 42, server.URL)

			// the first handshake loads the expired CRL, strict mode denies
			_, _ = checker.IsRevoked(cert, pki.chains(cert))
			require.Eventually(t, func() bool { return server.requests.Load() >= 1 }, 10*time.Second, 10*time.Millisecond)
			server.expired.Store(false) // the CA has published a new CRL

			assert.Eventually(t, func() bool {
				status, err := checker.IsRevoked(cert, pki.chains(cert))
				return err == nil && status.Determined
			}, 10*time.Second, 20*time.Millisecond, "a handshake reloads the expired CDP CRL")
		})
	}
}

func TestExpiredStoredCDPCRLIsReloadedAfterRestart(t *testing.T) {
	pki := newTestPKI(t)
	server := newCRLServer(t, pki)
	server.expired.Store(true)
	cfg := cdpConfig(t, pki, config.CRLFetchModeActively, true)
	cfg.StorageTypeParsed = config.Disk
	cfg.UpdateIntervalParsed = time.Hour
	cert := pki.newClientWithCDP(t, 42, server.URL)
	first := provision(t, cfg)
	_, err := first.IsRevoked(cert, pki.chains(cert))
	require.Error(t, err, "the stored CRL is expired")
	require.NoError(t, first.Cleanup())

	server.expired.Store(false)
	second := provision(t, cfg)
	status, err := second.IsRevoked(cert, pki.chains(cert))
	require.NoError(t, err, "the first handshake after the restart reloads the expired stored CRL")
	assert.True(t, status.Determined)
}

// failSecondUpdateStore is a store whose second Update fails, like a leveldb rename that
// fails on Windows during a regular update.
type failSecondUpdateStore struct {
	*crlstore.MapStore
	updates int
}

func (f *failSecondUpdateStore) Update(store crlstore.CRLStore) error {
	f.updates++
	if f.updates == 2 {
		return errors.New("rename failed")
	}
	return f.MapStore.Update(store)
}

type failSecondUpdateFactory struct {
	crlstore.Factory
	handedOut bool
}

func (f *failSecondUpdateFactory) CreateStore(identifier string, temporary bool) (crlstore.CRLStore, error) {
	store, err := f.Factory.CreateStore(identifier, temporary)
	if err != nil || temporary || f.handedOut {
		return store, err
	}
	f.handedOut = true
	return &failSecondUpdateStore{MapStore: store.(*crlstore.MapStore)}, nil
}

func TestCDPCRLRecoversAfterFailedSwapWithoutHandshake(t *testing.T) {
	pki := newTestPKI(t)
	server := newCRLServer(t, pki)
	cfg := cdpConfig(t, pki, config.CRLFetchModeBackground, true)
	checker := provision(t, cfg)
	checker.crlRepository.Factory = &failSecondUpdateFactory{Factory: checker.crlRepository.Factory}
	cert := pki.newClientWithCDP(t, 42, server.URL)

	// one handshake: the CRL is loaded in the background with the chain of this handshake
	_, _ = checker.IsRevoked(cert, pki.chains(cert))
	identifier, _, err := checker.crlRepository.RegisterCRL(&core.CRLLocations{CRLDistributionPoints: cert.CRLDistributionPoints}, nil)
	require.NoError(t, err)
	usable := func() bool { return checker.crlRepository.CheckLoadedAndFresh(identifier) == nil }
	require.Eventually(t, usable, 10*time.Second, 10*time.Millisecond) // polled without handshakes

	checker.updateCRLs(true)
	require.False(t, usable(), "the regular update failed to replace the store, the CRL is lost")

	checker.updateCRLs(true)
	assert.True(t, usable(), "the next regular update can verify the CRL without a new handshake: the entry kept its chains")
}
