package crlrepository

import (
	"crypto/x509"
	"errors"
	"testing"

	"github.com/gr33nbl00d/caddy-revocation-validator/config"
	"github.com/gr33nbl00d/caddy-revocation-validator/core"
	"github.com/gr33nbl00d/caddy-revocation-validator/crl/crlstore"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
)

// diskRepository returns a leveldb repository in workDir, like a Caddy start would create it.
func diskRepository(t *testing.T, workDir string, mode config.SignatureValidationMode) *Repository {
	cfg := &config.CRLConfigParsed{
		SignatureValidationModeParsed: mode,
		CDPConfigParsed:               &config.CDPConfigParsed{},
		WorkDir:                       workDir,
	}
	err, repo := NewCRLRepository(zap.NewNop(), cfg, crlstore.LevelDB, "safety")
	require.NoError(t, err)
	return repo
}

func TestCRLWithInvalidSignatureIsNeverStored(t *testing.T) {
	ca := newTestCert(t, caTemplate("Real CA", x509.KeyUsageCertSign|x509.KeyUsageCRLSign), nil)
	attacker := newTestCert(t, caTemplate("Real CA", x509.KeyUsageCertSign|x509.KeyUsageCRLSign), nil)
	forged := writeTestCRL(t, attacker, crlOptions{}) // claims to be the CA's, signed with another key
	workDir := t.TempDir()
	location := &core.CRLLocations{CRLFile: forged}
	chains := core.NewCertificateChains(nil, []*x509.Certificate{ca.cert})

	first := diskRepository(t, workDir, config.SignatureValidationModeVerify)
	identifier, _, err := first.RegisterCRL(location, nil)
	require.NoError(t, err)
	require.Error(t, first.LoadOrUpdateCRL(identifier, chains), "the signature check fails")
	assert.False(t, first.IsLoaded(identifier))
	first.Close()

	// the next start must not find the forged CRL in its store
	second := diskRepository(t, workDir, config.SignatureValidationModeVerify)
	defer second.Close()
	identifier, _, err = second.RegisterCRL(location, nil)
	require.NoError(t, err)
	assert.False(t, second.IsLoaded(identifier), "a CRL that failed the signature check must not be used after a restart")
	status, err := second.IsRevoked(clientOf(t, ca, 1), nil)
	require.NoError(t, err)
	assert.False(t, status.Determined)
}

func TestValidCRLSurvivesRestart(t *testing.T) {
	ca := newTestCert(t, caTemplate("Real CA", x509.KeyUsageCertSign|x509.KeyUsageCRLSign), nil)
	workDir := t.TempDir()
	location := &core.CRLLocations{CRLFile: writeTestCRL(t, ca, crlOptions{revoked: 3})}

	first := diskRepository(t, workDir, config.SignatureValidationModeVerify)
	identifier, _, err := first.RegisterCRL(location, nil)
	require.NoError(t, err)
	require.NoError(t, first.LoadOrUpdateCRL(identifier, core.NewCertificateChains(nil, []*x509.Certificate{ca.cert})))
	first.Close()

	second := diskRepository(t, workDir, config.SignatureValidationModeVerify)
	defer second.Close()
	identifier, _, err = second.RegisterCRL(location, nil)
	require.NoError(t, err)
	assert.True(t, second.IsLoaded(identifier), "a verified CRL is used right away after a restart")
	status, err := second.IsRevoked(clientOf(t, ca, 2), nil)
	require.NoError(t, err)
	assert.True(t, status.Revoked)
}

// storedWithoutSigner writes a CRL into the persistent store without a verified signer, as a
// failed load of an older plugin version left it behind.
func storedWithoutSigner(t *testing.T, workDir string, ca *testCert) *core.CRLLocations {
	location := &core.CRLLocations{CRLFile: writeTestCRL(t, ca, crlOptions{})}
	repo := diskRepository(t, workDir, config.SignatureValidationModeNone)
	identifier, _, err := repo.RegisterCRL(location, nil)
	require.NoError(t, err)
	require.NoError(t, repo.LoadOrUpdateCRL(identifier, nil))
	repo.Close()
	return location
}

func TestStoredCRLWithoutVerifiedSigner(t *testing.T) {
	ca := newTestCert(t, caTemplate("Real CA", x509.KeyUsageCertSign|x509.KeyUsageCRLSign), nil)
	tests := []struct {
		mode    config.SignatureValidationMode
		trusted bool
	}{
		{config.SignatureValidationModeVerify, false},
		{config.SignatureValidationModeVerifyLog, true},
		{config.SignatureValidationModeNone, true},
	}
	for _, tt := range tests {
		workDir := t.TempDir()
		location := storedWithoutSigner(t, workDir, ca)
		repo := diskRepository(t, workDir, tt.mode)
		identifier, _, err := repo.RegisterCRL(location, nil)
		require.NoError(t, err)
		assert.Equal(t, tt.trusted, repo.IsLoaded(identifier), "signature mode %d", tt.mode)
		repo.Close()
	}
}

// failingUpdateStore is a store whose Update fails, like a leveldb rename that fails on Windows.
type failingUpdateStore struct {
	*crlstore.MapStore
}

func (f *failingUpdateStore) Update(crlstore.CRLStore) error {
	return errors.New("rename failed")
}

// failOnceFactory hands out one failing store, then normal map stores.
type failOnceFactory struct {
	crlstore.Factory
	failed bool
}

func (f *failOnceFactory) CreateStore(identifier string, temporary bool) (crlstore.CRLStore, error) {
	store, err := f.Factory.CreateStore(identifier, temporary)
	if err != nil || temporary || f.failed {
		return store, err
	}
	f.failed = true
	return &failingUpdateStore{MapStore: store.(*crlstore.MapStore)}, nil
}

func TestFailedStoreSwapRecoversOnNextLoad(t *testing.T) {
	ca := newTestCert(t, caTemplate("Real CA", x509.KeyUsageCertSign|x509.KeyUsageCRLSign), nil)
	repo := fileRepository(t, crlstore.Map)
	repo.Factory = &failOnceFactory{Factory: repo.Factory}
	chains := core.NewCertificateChains(nil, []*x509.Certificate{ca.cert})
	identifier, _, err := repo.RegisterCRL(&core.CRLLocations{CRLFile: writeTestCRL(t, ca, crlOptions{revoked: 1})}, nil)
	require.NoError(t, err)

	err = repo.LoadOrUpdateCRL(identifier, chains)
	assert.ErrorContains(t, err, "recreated on the next load")
	assert.False(t, repo.IsLoaded(identifier))
	assert.NotNil(t, repo.getEntrySync(identifier), "the entry stays registered, otherwise a predefined CRL is lost until restart")

	require.NoError(t, repo.LoadOrUpdateCRL(identifier, chains), "the next load recreates the store")
	status, err := repo.IsRevoked(clientOf(t, ca, 1), nil)
	require.NoError(t, err)
	assert.True(t, status.Revoked)
}
