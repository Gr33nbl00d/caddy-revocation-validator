package crlrepository

import (
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/gr33nbl00d/caddy-revocation-validator/config"
	"github.com/gr33nbl00d/caddy-revocation-validator/core"
	"github.com/gr33nbl00d/caddy-revocation-validator/crl/crlstore"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
)

type crlOptions struct {
	revoked    int
	pemEncoded bool
	extensions []pkix.Extension
}

// writeTestCRL writes a CRL of ca that revokes the serials 1..o.revoked and returns its path.
func writeTestCRL(t *testing.T, ca *testCert, o crlOptions) string {
	entries := make([]x509.RevocationListEntry, 0, o.revoked)
	for i := 1; i <= o.revoked; i++ {
		entries = append(entries, x509.RevocationListEntry{SerialNumber: big.NewInt(int64(i)), RevocationTime: time.Now().Add(-time.Hour)})
	}
	der, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number:                    big.NewInt(1),
		ThisUpdate:                time.Now().Add(-time.Minute),
		NextUpdate:                time.Now().Add(time.Hour),
		RevokedCertificateEntries: entries,
		ExtraExtensions:           o.extensions,
	}, ca.cert, ca.key)
	require.NoError(t, err)
	if o.pemEncoded {
		der = pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: der})
	}
	path := filepath.Join(t.TempDir(), "test.crl")
	require.NoError(t, os.WriteFile(path, der, 0600))
	return path
}

// fileRepository returns a repository with the real loaders and reader, verifying signatures
// against ca.
func fileRepository(t *testing.T, storeType crlstore.StoreType) *Repository {
	cfg := &config.CRLConfigParsed{
		SignatureValidationModeParsed: config.SignatureValidationModeVerify,
		CDPConfigParsed:               &config.CDPConfigParsed{},
		WorkDir:                       t.TempDir(),
	}
	err, repo := NewCRLRepository(zap.NewNop(), cfg, storeType, "edgecases")
	require.NoError(t, err)
	t.Cleanup(repo.Close)
	return repo
}

func loadFile(t *testing.T, repo *Repository, ca *testCert, path string) (string, error) {
	identifier, _, err := repo.RegisterCRL(&core.CRLLocations{CRLFile: path}, nil)
	require.NoError(t, err)
	return identifier, repo.LoadOrUpdateCRL(identifier, core.NewCertificateChains(nil, []*x509.Certificate{ca.cert}))
}

func clientOf(t *testing.T, ca *testCert, serial int64) *x509.Certificate {
	return &x509.Certificate{RawIssuer: ca.cert.RawSubject, SerialNumber: big.NewInt(serial)}
}

func TestLargeCRL(t *testing.T) {
	if testing.Short() {
		t.Skip("large CRL")
	}
	const entries = 20000
	for _, storeType := range []crlstore.StoreType{crlstore.Map, crlstore.LevelDB} {
		t.Run(crlstore.StoreTypeToString(storeType), func(t *testing.T) {
			ca := newTestCert(t, caTemplate("Large CA", x509.KeyUsageCertSign|x509.KeyUsageCRLSign), nil)
			repo := fileRepository(t, storeType)
			_, err := loadFile(t, repo, ca, writeTestCRL(t, ca, crlOptions{revoked: entries}))
			require.NoError(t, err)

			for _, serial := range []int64{1, 2, entries / 2, entries - 1, entries} {
				status, err := repo.IsRevoked(clientOf(t, ca, serial), nil)
				require.NoError(t, err)
				assert.True(t, status.Revoked, "serial %d is revoked", serial)
			}
			for _, serial := range []int64{0, entries + 1, 1 << 40} {
				status, err := repo.IsRevoked(clientOf(t, ca, serial), nil)
				require.NoError(t, err)
				assert.False(t, status.Revoked, "serial %d is not revoked", serial)
				assert.True(t, status.Determined)
			}
		})
	}
}

func TestEmptyCRL(t *testing.T) {
	ca := newTestCert(t, caTemplate("Empty CA", x509.KeyUsageCertSign|x509.KeyUsageCRLSign), nil)
	repo := fileRepository(t, crlstore.Map)
	_, err := loadFile(t, repo, ca, writeTestCRL(t, ca, crlOptions{}))
	require.NoError(t, err)

	status, err := repo.IsRevoked(clientOf(t, ca, 1), nil)
	require.NoError(t, err)
	assert.False(t, status.Revoked)
	assert.True(t, status.Determined, "an empty CRL of the issuer is a definite answer")
}

func TestPEMEncodedCRL(t *testing.T) {
	ca := newTestCert(t, caTemplate("PEM CA", x509.KeyUsageCertSign|x509.KeyUsageCRLSign), nil)
	repo := fileRepository(t, crlstore.Map)
	_, err := loadFile(t, repo, ca, writeTestCRL(t, ca, crlOptions{revoked: 3, pemEncoded: true}))
	require.NoError(t, err)

	status, err := repo.IsRevoked(clientOf(t, ca, 2), nil)
	require.NoError(t, err)
	assert.True(t, status.Revoked)
}

func TestCRLExtensions(t *testing.T) {
	unknown := asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 99999, 1}
	value, err := asn1.Marshal(true)
	require.NoError(t, err)
	tests := []struct {
		name     string
		critical bool
		loads    bool
	}{
		{"unknown non-critical extension is ignored", false, true},
		{"unknown critical extension rejects the CRL", true, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ca := newTestCert(t, caTemplate("Ext CA", x509.KeyUsageCertSign|x509.KeyUsageCRLSign), nil)
			repo := fileRepository(t, crlstore.Map)
			identifier, err := loadFile(t, repo, ca, writeTestCRL(t, ca, crlOptions{revoked: 1,
				extensions: []pkix.Extension{{Id: unknown, Critical: tt.critical, Value: value}}}))
			if tt.loads {
				assert.NoError(t, err)
			} else {
				assert.Error(t, err)
			}
			assert.Equal(t, tt.loads, repo.IsLoaded(identifier))
		})
	}
}

func TestBrokenCRLFiles(t *testing.T) {
	ca := newTestCert(t, caTemplate("Broken CA", x509.KeyUsageCertSign|x509.KeyUsageCRLSign), nil)
	valid, err := os.ReadFile(writeTestCRL(t, ca, crlOptions{revoked: 10}))
	require.NoError(t, err)
	tests := map[string][]byte{
		"truncated":  valid[:len(valid)/2],
		"empty":      {},
		"garbage":    []byte("this is not a crl"),
		"pem no crl": pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: []byte{1, 2, 3}}),
	}
	for name, content := range tests {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "broken.crl")
			require.NoError(t, os.WriteFile(path, content, 0600))
			repo := fileRepository(t, crlstore.Map)

			var identifier string
			assert.NotPanics(t, func() { identifier, err = loadFile(t, repo, ca, path) })
			assert.Error(t, err)
			assert.False(t, repo.IsLoaded(identifier))
		})
	}
}

func TestReserveReloadLimitsOnDemandReloads(t *testing.T) {
	repo := fileRepository(t, crlstore.Map)
	repo.crlConfig.PredefinedCRLRetryInterval = time.Hour
	entry := &Entry{entryLock: &sync.RWMutex{}}

	assert.True(t, repo.reserveReload(entry), "the first reload may start")
	assert.False(t, repo.reserveReload(entry), "further reloads wait for the interval")

	entry.nextOnDemandReload = time.Now().Add(-time.Second)
	assert.True(t, repo.reserveReload(entry), "after the interval the next reload may start")
}

func TestRememberChains(t *testing.T) {
	repo := fileRepository(t, crlstore.Map)
	entry := &Entry{entryLock: &sync.RWMutex{}}
	chains := core.NewCertificateChains(nil, []*x509.Certificate{{}})

	repo.rememberChains(entry, chains)
	assert.Same(t, chains, entry.Chains)

	repo.rememberChains(entry, nil)
	repo.rememberChains(entry, &core.CertificateChains{})
	assert.Same(t, chains, entry.Chains, "empty chains don't replace known ones")
}

func TestUpdateCRLsAndCheckLoadedAndFresh(t *testing.T) {
	ca := newTestCert(t, caTemplate("Update CA", x509.KeyUsageCertSign|x509.KeyUsageCRLSign), nil)
	repo := fileRepository(t, crlstore.Map)
	path := writeTestCRL(t, ca, crlOptions{})
	identifier, _, err := repo.RegisterCRL(&core.CRLLocations{CRLFile: path}, core.NewCertificateChains(nil, []*x509.Certificate{ca.cert}))
	require.NoError(t, err)
	assert.ErrorIs(t, repo.CheckLoadedAndFresh(identifier), errCRLNotLoaded)
	assert.ErrorIs(t, repo.CheckLoadedAndFresh("unknown"), errCRLNotLoaded)

	repo.UpdateCRLs() // loads entries that are not loaded yet, with their remembered chains
	assert.NoError(t, repo.CheckLoadedAndFresh(identifier))

	// the CA publishes a CRL that lists serial 1
	writeTestCRLTo(t, path, ca, crlOptions{revoked: 1})
	repo.UpdateCRLs()
	status, err := repo.IsRevoked(clientOf(t, ca, 1), nil)
	require.NoError(t, err)
	assert.True(t, status.Revoked, "the regular update replaced the CRL")
}

// writeTestCRLTo writes a CRL like writeTestCRL, to the given path and with a later thisUpdate.
func writeTestCRLTo(t *testing.T, path string, ca *testCert, o crlOptions) {
	data, err := os.ReadFile(writeTestCRL(t, ca, o))
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(path, data, 0600))
}
