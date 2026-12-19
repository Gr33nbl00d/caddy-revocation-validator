package crlrepository

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"sync"
	"testing"

	"github.com/gr33nbl00d/caddy-revocation-validator/config"
	"github.com/gr33nbl00d/caddy-revocation-validator/core"
	"github.com/gr33nbl00d/caddy-revocation-validator/crl/crlstore"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
)

func newTestRepository(t *testing.T) *Repository {
	logger := zap.NewNop()
	crlConfig := &config.CRLConfigParsed{
		CDPConfigParsed: &config.CDPConfigParsed{},
	}
	factory, err := crlstore.CreateStoreFactory(crlstore.Map, crlConfig.WorkDir, logger, "")
	require.NoError(t, err)
	return &Repository{factory,
		&sync.RWMutex{},
		make(map[string]*Entry),
		crlConfig,
		logger,
		TestingCRLLoaderFactory{},
		&TestingCRLReader{},
	}
}

// loadTestCRL loads the CRL of TestingCRLReader (issuer "Test Issuer", revoked serial 52314123).
func loadTestCRL(t *testing.T, repo *Repository) {
	loader, err := repo.crlLoaderFactory.CreatePreferredCrlLoader(nil, nil)
	require.NoError(t, err)
	entry, _ := repo.getOrAddEntry(testCRLIdentifier, loader, nil, &core.CRLLocations{})
	require.NoError(t, err)
	require.NoError(t, repo.loadActively(entry, nil, &core.CRLLocations{}))
}

func testCertificate(t *testing.T, issuerCN string, serial int64) *x509.Certificate {
	issuer := pkix.RDNSequence{
		pkix.RelativeDistinguishedNameSET{
			pkix.AttributeTypeAndValue{Type: asn1.ObjectIdentifier{2, 5, 4, 3}, Value: issuerCN},
		},
	}
	issuerBytes, err := asn1.Marshal(issuer)
	require.NoError(t, err)
	return &x509.Certificate{RawIssuer: issuerBytes, SerialNumber: big.NewInt(serial)}
}

func TestIsRevokedWithoutAnyCRLIsUndetermined(t *testing.T) {
	repo := newTestRepository(t)

	status, err := repo.IsRevoked(testCertificate(t, "Test Issuer", 1), nil)

	assert.NoError(t, err)
	assert.False(t, status.Revoked)
	assert.False(t, status.Determined)
}

func TestIsRevokedWithCRLOfOtherIssuerIsUndetermined(t *testing.T) {
	repo := newTestRepository(t)
	loadTestCRL(t, repo)

	status, err := repo.IsRevoked(testCertificate(t, "Other Issuer", 52314123), nil)

	assert.NoError(t, err)
	assert.False(t, status.Revoked)
	assert.False(t, status.Determined, "a CRL of another issuer says nothing about this certificate")
}

func TestIsRevokedWithCRLOfIssuerIsDetermined(t *testing.T) {
	repo := newTestRepository(t)
	loadTestCRL(t, repo)

	good, err := repo.IsRevoked(testCertificate(t, "Test Issuer", 1), nil)
	assert.NoError(t, err)
	assert.False(t, good.Revoked)
	assert.True(t, good.Determined)

	revoked, err := repo.IsRevoked(testCertificate(t, "Test Issuer", 52314123), nil)
	assert.NoError(t, err)
	assert.True(t, revoked.Revoked)
	assert.True(t, revoked.Determined)
}

func TestIsRevokedWithEntryNotLoadedIsUndetermined(t *testing.T) {
	repo := newTestRepository(t)
	loader, err := repo.crlLoaderFactory.CreatePreferredCrlLoader(nil, nil)
	require.NoError(t, err)
	_, _ = repo.getOrAddEntry(testCRLIdentifier, loader, nil, &core.CRLLocations{})
	require.NoError(t, err)

	status, err := repo.IsRevoked(testCertificate(t, "Test Issuer", 1), nil)

	assert.NoError(t, err)
	assert.False(t, status.Determined)
}
