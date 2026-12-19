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
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/gr33nbl00d/caddy-revocation-validator/config"
	"github.com/gr33nbl00d/caddy-revocation-validator/crl/crlrepository"
	"github.com/gr33nbl00d/caddy-revocation-validator/crl/crlstore"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/syndtr/goleveldb/leveldb"
	"go.uber.org/zap"
)

const testRevokedSerial = 666

type testPKI struct {
	ca      *x509.Certificate
	caKey   *ecdsa.PrivateKey
	good    *x509.Certificate
	revoked *x509.Certificate
}

func newTestPKI(t *testing.T) *testPKI {
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	caTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Predefined CRL Test CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, caKey.Public(), caKey)
	require.NoError(t, err)
	ca, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	pki := &testPKI{ca: ca, caKey: caKey}
	pki.good = pki.newClient(t, 42)
	pki.revoked = pki.newClient(t, testRevokedSerial)
	return pki
}

func (p *testPKI) newClient(t *testing.T, serial int64) *x509.Certificate {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject:      pkix.Name{CommonName: "client"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, p.ca, key.Public(), p.caKey)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return cert
}

// writeCRL writes a fresh CRL of the CA that revokes testRevokedSerial.
func (p *testPKI) writeCRL(t *testing.T, path string) {
	der, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number:     big.NewInt(1),
		ThisUpdate: time.Now().Add(-time.Minute),
		NextUpdate: time.Now().Add(time.Hour),
		RevokedCertificateEntries: []x509.RevocationListEntry{
			{SerialNumber: big.NewInt(testRevokedSerial), RevocationTime: time.Now().Add(-time.Minute)},
		},
	}, p.ca, p.caKey)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(path, der, 0600))
}

func (p *testPKI) chains(cert *x509.Certificate) [][]*x509.Certificate {
	return [][]*x509.Certificate{{cert, p.ca}}
}

func newConfig(t *testing.T, pki *testPKI, crlFile string, strict bool) *config.CRLConfigParsed {
	return &config.CRLConfigParsed{
		SignatureValidationModeParsed: config.SignatureValidationModeVerify,
		StorageTypeParsed:             config.Memory,
		TrustedSignatureCerts:         []*x509.Certificate{pki.ca},
		UpdateIntervalParsed:          time.Hour,
		CDPConfigParsed:               &config.CDPConfigParsed{CRLFetchModeParsed: config.CRLFetchModeActively},
		WorkDir:                       workDir(t),
		CRLFiles:                      []string{crlFile},
		PredefinedCRLStrict:           strict,
		PredefinedCRLRetryInterval:    50 * time.Millisecond,
	}
}

func provision(t *testing.T, cfg *config.CRLConfigParsed) *CRLRevocationChecker {
	checker := &CRLRevocationChecker{}
	require.NoError(t, checker.Provision(cfg, zap.NewNop(), "test"))
	t.Cleanup(func() { _ = checker.Cleanup() })
	return checker
}

func TestPredefinedCRLLoadedAtStartup(t *testing.T) {
	pki := newTestPKI(t)
	crlFile := filepath.Join(t.TempDir(), "ca.crl")
	pki.writeCRL(t, crlFile)
	checker := provision(t, newConfig(t, pki, crlFile, true))
	waitUntilLoaded(t, checker, pki)

	good, err := checker.IsRevoked(pki.good, pki.chains(pki.good))
	require.NoError(t, err)
	assert.False(t, good.Revoked)
	assert.True(t, good.Determined)

	revoked, err := checker.IsRevoked(pki.revoked, pki.chains(pki.revoked))
	require.NoError(t, err)
	assert.True(t, revoked.Revoked)
}

func TestPredefinedCRLWithFetchBackground(t *testing.T) {
	// crl_fetch_mode is a CDP setting; it used to make provisioning of predefined CRLs fail
	pki := newTestPKI(t)
	crlFile := filepath.Join(t.TempDir(), "ca.crl")
	pki.writeCRL(t, crlFile)
	cfg := newConfig(t, pki, crlFile, true)
	cfg.CDPConfigParsed.CRLFetchModeParsed = config.CRLFetchModeBackground
	checker := provision(t, cfg)
	waitUntilLoaded(t, checker, pki)

	status, err := checker.IsRevoked(pki.good, pki.chains(pki.good))
	require.NoError(t, err)
	assert.True(t, status.Determined)
}

func TestMissingPredefinedCRLDoesNotFailStartupAndIsRetried(t *testing.T) {
	pki := newTestPKI(t)
	crlFile := filepath.Join(t.TempDir(), "ca.crl") // does not exist yet, like a server before the network is up
	checker := provision(t, newConfig(t, pki, crlFile, true))

	_, err := checker.IsRevoked(pki.good, pki.chains(pki.good))
	assert.ErrorContains(t, err, "predefined_crl_strict", "strict mode denies until the CRL is loaded")

	pki.writeCRL(t, crlFile)
	require.Eventually(t, func() bool {
		_, err := checker.IsRevoked(pki.good, pki.chains(pki.good))
		return err == nil
	}, 20*time.Second, 50*time.Millisecond, "the retry loads the CRL once it is available")

	status, err := checker.IsRevoked(pki.revoked, pki.chains(pki.revoked))
	require.NoError(t, err)
	assert.True(t, status.Revoked)
}

func TestMissingPredefinedCRLNonStrictIsUndetermined(t *testing.T) {
	pki := newTestPKI(t)
	crlFile := filepath.Join(t.TempDir(), "missing.crl")
	checker := provision(t, newConfig(t, pki, crlFile, false))

	status, err := checker.IsRevoked(pki.good, pki.chains(pki.good))

	require.NoError(t, err)
	assert.False(t, status.Revoked)
	assert.False(t, status.Determined)
}

func TestInvalidPredefinedCRLURLFailsProvisioning(t *testing.T) {
	pki := newTestPKI(t)
	cfg := newConfig(t, pki, filepath.Join(t.TempDir(), "unused.crl"), true)
	cfg.CRLFiles = nil
	cfg.CRLUrls = []string{"http://%zz/invalid"}
	checker := &CRLRevocationChecker{}

	err := checker.Provision(cfg, zap.NewNop(), "test")

	assert.Error(t, err, "an invalid url is a config error and can't fix itself by waiting")
	assert.NoError(t, checker.Cleanup())
}

func TestCleanupStopsRetryAndIsIdempotent(t *testing.T) {
	pki := newTestPKI(t)
	checker := &CRLRevocationChecker{}
	require.NoError(t, checker.Provision(newConfig(t, pki, filepath.Join(t.TempDir(), "missing.crl"), true), zap.NewNop(), "test"))

	assert.NoError(t, checker.Cleanup())
	assert.NoError(t, checker.Cleanup())
	time.Sleep(200 * time.Millisecond) // the retry goroutine must not panic on the closed repository
}

// workDir returns a temporary directory that is removed once a CRL download still running in
// the background (the update ticker starts one right away) has finished writing into it.
func workDir(t *testing.T) string {
	dir, err := os.MkdirTemp("", "crl-test-")
	require.NoError(t, err)
	t.Cleanup(func() {
		assert.Eventually(t, func() bool { return os.RemoveAll(dir) == nil }, 30*time.Second, 50*time.Millisecond)
	})
	return dir
}

// waitUntilLoaded waits for the background load of the predefined CRLs.
func waitUntilLoaded(t *testing.T, checker *CRLRevocationChecker, pki *testPKI) {
	require.Eventually(t, func() bool {
		_, err := checker.IsRevoked(pki.good, pki.chains(pki.good))
		return err == nil
	}, 10*time.Second, 10*time.Millisecond, "predefined CRL is loaded in the background")
}

func TestProvisionDoesNotWaitForHangingCRLServer(t *testing.T) {
	release := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, _ *http.Request) {
		<-release // accepts the connection but never answers
	}))
	t.Cleanup(func() {
		close(release)
		server.Close()
	})
	pki := newTestPKI(t)
	cfg := newConfig(t, pki, "", true)
	cfg.CRLFiles = nil
	cfg.CRLUrls = []string{server.URL + "/ca.crl"}
	start := time.Now()

	checker := provision(t, cfg)

	assert.Less(t, time.Since(start), time.Second, "Caddy must not wait for the network during startup")
	_, err := checker.IsRevoked(pki.good, pki.chains(pki.good))
	assert.ErrorContains(t, err, "predefined_crl_strict")
}

// newIdleChecker returns a checker with an empty repository and no background goroutines.
func newIdleChecker(t *testing.T) *CRLRevocationChecker {
	cfg := &config.CRLConfigParsed{UpdateIntervalParsed: time.Hour, CDPConfigParsed: &config.CDPConfigParsed{}, WorkDir: workDir(t)}
	err, repository := crlrepository.NewCRLRepository(zap.NewNop(), cfg, crlstore.Map, "idle")
	require.NoError(t, err)
	return &CRLRevocationChecker{crlConfig: cfg, crlRepository: repository, logger: zap.NewNop()}
}

func TestUpdatesOfDifferentCheckersDoNotSkipEachOther(t *testing.T) {
	a, b := newIdleChecker(t), newIdleChecker(t)

	a.updateCRLs(false)

	assert.True(t, a.updateWasRecentlyFinished())
	assert.False(t, b.updateWasRecentlyFinished(), "an update of another configuration must not make this one skip")
}

func TestUpdatesOfDifferentCheckersDoNotBlockEachOther(t *testing.T) {
	a, b := newIdleChecker(t), newIdleChecker(t)
	a.updateMutex.Lock() // as if a long download of a is running
	defer a.updateMutex.Unlock()

	done := make(chan struct{})
	go func() {
		b.updateCRLs(true)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the update of one configuration waited for another one")
	}
}

func TestProvisionRemovesLeftoverDatabasesOfItsConfiguration(t *testing.T) {
	pki := newTestPKI(t)
	crlFile := filepath.Join(t.TempDir(), "ca.crl")
	pki.writeCRL(t, crlFile)
	cfg := newConfig(t, pki, crlFile, true)
	cfg.StorageTypeParsed = config.Disk
	leftover := filepath.Join(cfg.WorkDir, "test", "crl_interrupted_tmp")
	require.NoError(t, os.MkdirAll(leftover, 0700))
	old := time.Now().Add(-2 * crlstore.LeftoverMinAge)
	require.NoError(t, os.Chtimes(leftover, old, old))
	otherConfig := filepath.Join(cfg.WorkDir, "other", "crl_old_tmp")
	require.NoError(t, os.MkdirAll(otherConfig, 0700))
	require.NoError(t, os.Chtimes(otherConfig, old, old))

	provision(t, cfg) // config hash "test"

	assert.Eventually(t, func() bool { _, err := os.Stat(leftover); return os.IsNotExist(err) }, 10*time.Second, 10*time.Millisecond,
		"leftover of an interrupted update of this configuration, removed in the background")
	assert.DirExists(t, otherConfig, "other configurations are not touched")
}

func TestProvisionSucceedsWhileAnotherProcessHoldsTheStore(t *testing.T) {
	// like "caddy validate" next to a running Caddy, which holds the leveldb lock
	pki := newTestPKI(t)
	crlFile := filepath.Join(t.TempDir(), "ca.crl")
	pki.writeCRL(t, crlFile)
	cfg := newConfig(t, pki, crlFile, true)
	cfg.StorageTypeParsed = config.Disk

	first := provision(t, cfg)
	waitUntilLoaded(t, first, pki)
	require.NoError(t, first.Cleanup())
	stores, err := databaseDirs(filepath.Join(cfg.WorkDir, "test", "*"))
	require.NoError(t, err)
	require.Len(t, stores, 1)
	lock, err := leveldb.OpenFile(stores[0], nil) // the other process
	require.NoError(t, err)

	second := &CRLRevocationChecker{}
	start := time.Now()
	require.NoError(t, second.Provision(cfg, zap.NewNop(), "test"), "a locked store is not a configuration error")
	t.Cleanup(func() { _ = second.Cleanup() })
	assert.Less(t, time.Since(start), 30*time.Second)
	_, err = second.IsRevoked(pki.good, pki.chains(pki.good))
	assert.Error(t, err, "strict mode denies while the store can't be opened")

	require.NoError(t, lock.Close()) // the other process is gone
	waitUntilLoaded(t, second, pki)
}

// databaseDirs returns the directories matching pattern, without files such as the storage marker.
func databaseDirs(pattern string) ([]string, error) {
	matches, err := filepath.Glob(pattern)
	if err != nil {
		return nil, err
	}
	var dirs []string
	for _, match := range matches {
		if info, err := os.Stat(match); err == nil && info.IsDir() {
			dirs = append(dirs, match)
		}
	}
	return dirs, nil
}

func TestIsRevokedByPredefinedCRLs(t *testing.T) {
	pki := newTestPKI(t)
	crlFile := filepath.Join(t.TempDir(), "ca.crl")
	pki.writeCRL(t, crlFile)
	checker := provision(t, newConfig(t, pki, crlFile, true))
	waitUntilLoaded(t, checker, pki)

	status, err := checker.IsRevokedByPredefinedCRLs(pki.revoked)
	require.NoError(t, err)
	assert.True(t, status.Revoked)
	status, err = checker.IsRevokedByPredefinedCRLs(pki.good)
	require.NoError(t, err)
	assert.False(t, status.Revoked)
	assert.True(t, status.Determined)
}

func TestIsRevokedByPredefinedCRLsStrict(t *testing.T) {
	pki := newTestPKI(t)
	checker := provision(t, newConfig(t, pki, filepath.Join(t.TempDir(), "missing.crl"), true))

	_, err := checker.IsRevokedByPredefinedCRLs(pki.good)
	assert.ErrorContains(t, err, "predefined_crl_strict")
}
