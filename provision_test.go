package revocation

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/gr33nbl00d/caddy-revocation-validator/config"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/syndtr/goleveldb/leveldb"
	"go.uber.org/zap"
)

func parse(t *testing.T, crlConfig *config.CRLConfig) *ParsedRevocationConfig {
	t.Helper()
	parsed, err := ParseConfig(&UnmarshalledRevocationConfig{Mode: "crl_only", CRLConfig: crlConfig}, zap.NewNop())
	require.NoError(t, err)
	return parsed
}

func TestUnreachablePredefinedCRLStartsAndDeniesUntilLoaded(t *testing.T) {
	parsed := parse(t, &config.CRLConfig{
		WorkDir:                    workDir(t),
		StorageType:                "memory",
		CRLUrls:                    []string{"http://127.0.0.1:1/unreachable.crl"},
		PredefinedCRLRetryInterval: "1h",
	})

	err := RevocationCheckerRepositoryInstance.Provision(caddy.Context{}, zap.NewNop(), parsed)
	require.NoError(t, err, "an unreachable CRL server must not stop Caddy from starting")
	defer func() { _ = RevocationCheckerRepositoryInstance.Cleanup(parsed) }()

	cert := &x509.Certificate{SerialNumber: big.NewInt(1)}
	err = RevocationCheckerRepositoryInstance.VerifyClientCertificate(parsed, nil, [][]*x509.Certificate{{cert}})
	assert.ErrorContains(t, err, "predefined_crl_strict")
}

func TestFailedProvisioningClosesStores(t *testing.T) {
	dir := workDir(t)
	parsed := parse(t, &config.CRLConfig{
		WorkDir:     dir,
		StorageType: "disk",
		// the first CRL opens a leveldb store, the second one is a config error
		CRLUrls: []string{"http://127.0.0.1:1/unreachable.crl", "http://%zz/invalid"},
	})

	err := RevocationCheckerRepositoryInstance.Provision(caddy.Context{}, zap.NewNop(), parsed)
	require.Error(t, err)

	stores, err := databaseDirs(filepath.Join(dir, "*", "*"))
	require.NoError(t, err)
	require.NotEmpty(t, stores)
	for _, store := range stores {
		db, err := leveldb.OpenFile(store, nil)
		require.NoError(t, err, "the store must be closed after failed provisioning, otherwise a reload can't open it")
		require.NoError(t, db.Close())
	}
	assert.Nil(t, RevocationCheckerRepositoryInstance.crlRevocationCheckerRepository[parsed.ConfigHash], "nothing is registered")
}

func TestCleanupAfterFailedProvisionIsSafe(t *testing.T) {
	// Caddy calls Cleanup after a failed Provision, e.g. after a config error, when nothing
	// was registered and the parsed config may be nil
	validator := &CertRevocationValidator{}
	assert.NotPanics(t, func() { assert.NoError(t, validator.Cleanup()) })

	validator = &CertRevocationValidator{parsedRevocationConfig: &ParsedRevocationConfig{ConfigHash: "not-registered"}}
	assert.NoError(t, validator.Cleanup())
}

func TestPredefinedCRLConfigDefaults(t *testing.T) {
	parsed := parse(t, &config.CRLConfig{WorkDir: "."})
	assert.True(t, parsed.CRLConfigParsed.PredefinedCRLStrict)
	assert.Equal(t, "10s", parsed.CRLConfigParsed.PredefinedCRLRetryInterval.String())

	strict := false
	parsed = parse(t, &config.CRLConfig{WorkDir: ".", PredefinedCRLStrict: &strict, PredefinedCRLRetryInterval: "2m"})
	assert.False(t, parsed.CRLConfigParsed.PredefinedCRLStrict)
	assert.Equal(t, "2m0s", parsed.CRLConfigParsed.PredefinedCRLRetryInterval.String())
}

func TestPredefinedCRLRetryIntervalInvalid(t *testing.T) {
	for _, value := range []string{"abc", "0s", "-5s"} {
		_, err := ParseConfig(&UnmarshalledRevocationConfig{CRLConfig: &config.CRLConfig{PredefinedCRLRetryInterval: value}}, zap.NewNop())
		assert.Error(t, err, value)
	}
}

func TestPredefinedCRLDefaultsKeepConfigHash(t *testing.T) {
	// new options must not change the hash of existing configs, otherwise disk stores move
	hash, err := calculateCrlConfigHash(&config.CRLConfig{WorkDir: "w", CRLUrls: []string{"http://x/crl"}})
	require.NoError(t, err)
	// the JSON the config struct produced before the new options existed
	oldJSON := sha256.Sum256([]byte(`{"work_dir":"w","crl_urls":["http://x/crl"]}`))
	assert.Equal(t, hex.EncodeToString(oldJSON[:]), hash)
}

// workDir returns a temporary directory that is removed once a CRL download still running in
// the background (the update ticker starts one right away) has finished writing into it.
func workDir(t *testing.T) string {
	dir, err := os.MkdirTemp("", "revocation-test-")
	require.NoError(t, err)
	t.Cleanup(func() {
		assert.Eventually(t, func() bool { return os.RemoveAll(dir) == nil }, 30*time.Second, 50*time.Millisecond)
	})
	return dir
}

func TestProvisionReturnsConfigErrors(t *testing.T) {
	validator := &CertRevocationValidator{
		Mode:      "crl_only",
		CRLConfig: &config.CRLConfig{WorkDir: workDir(t), StorageType: "memory", SignatureValidationMode: "none", CRLUrls: []string{"http://%zz/invalid"}},
	}

	err := validator.Provision(caddy.Context{})

	assert.Error(t, err, "the error must reach Caddy instead of being dropped")
	assert.NoError(t, validator.Cleanup(), "Caddy calls Cleanup after the failed Provision")
}

func TestTimeoutConfigDefaultsAndValidation(t *testing.T) {
	parsed, err := ParseConfig(&UnmarshalledRevocationConfig{CRLConfig: &config.CRLConfig{}, OCSPConfig: &config.OCSPConfig{}}, zap.NewNop())
	require.NoError(t, err)
	assert.Equal(t, 60*time.Second, parsed.CRLConfigParsed.DownloadIdleTimeout)
	assert.Equal(t, time.Duration(0), parsed.CRLConfigParsed.DownloadMaxDuration)
	assert.Equal(t, 10*time.Second, parsed.OCSOConfigParsed.RequestTimeout)

	parsed, err = ParseConfig(&UnmarshalledRevocationConfig{}, zap.NewNop())
	require.NoError(t, err)
	assert.Equal(t, 10*time.Second, parsed.OCSOConfigParsed.RequestTimeout, "also without ocsp_config")

	invalid := []*UnmarshalledRevocationConfig{
		{CRLConfig: &config.CRLConfig{DownloadIdleTimeout: "0s"}},
		{CRLConfig: &config.CRLConfig{DownloadIdleTimeout: "soon"}},
		{CRLConfig: &config.CRLConfig{DownloadMaxDuration: "-1m"}},
		{OCSPConfig: &config.OCSPConfig{RequestTimeout: "0s"}},
	}
	for _, cfg := range invalid {
		_, err := ParseConfig(cfg, zap.NewNop())
		assert.Error(t, err)
	}
}

func TestCleanupRemovesCheckerFromRepository(t *testing.T) {
	parsed := parse(t, &config.CRLConfig{WorkDir: workDir(t), StorageType: "memory"})
	require.NoError(t, RevocationCheckerRepositoryInstance.Provision(caddy.Context{}, zap.NewNop(), parsed))
	require.NoError(t, RevocationCheckerRepositoryInstance.Provision(caddy.Context{}, zap.NewNop(), parsed), "second module with the same config")

	require.NoError(t, RevocationCheckerRepositoryInstance.Cleanup(parsed))
	_, present := RevocationCheckerRepositoryInstance.crlRevocationCheckerRepository[parsed.ConfigHash]
	assert.True(t, present, "still used by the second module")

	require.NoError(t, RevocationCheckerRepositoryInstance.Cleanup(parsed))
	_, present = RevocationCheckerRepositoryInstance.crlRevocationCheckerRepository[parsed.ConfigHash]
	assert.False(t, present, "removed, not set to nil")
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

func TestModuleVerifyClientCertificate(t *testing.T) {
	validator := &CertRevocationValidator{Mode: "disabled"}
	require.NoError(t, validator.Provision(caddy.Context{}))
	defer func() { _ = validator.Cleanup() }()

	cert := &x509.Certificate{SerialNumber: big.NewInt(1)}
	assert.NoError(t, validator.VerifyClientCertificate(nil, [][]*x509.Certificate{{cert}}))
	assert.NoError(t, validator.VerifyClientCertificate(nil, nil), "without verified chains nothing is checked")
}

func TestModuleVerifyWithoutProvisionedChecker(t *testing.T) {
	validator := &CertRevocationValidator{parsedRevocationConfig: &ParsedRevocationConfig{ConfigHash: "never-provisioned"}}
	cert := &x509.Certificate{SerialNumber: big.NewInt(1)}
	assert.Error(t, validator.VerifyClientCertificate(nil, [][]*x509.Certificate{{cert}}))
}
