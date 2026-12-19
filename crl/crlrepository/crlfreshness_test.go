package crlrepository

import (
	"testing"
	"time"

	"github.com/gr33nbl00d/caddy-revocation-validator/config"
	"github.com/gr33nbl00d/caddy-revocation-validator/core"
	"github.com/gr33nbl00d/caddy-revocation-validator/crl/crlreader"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// revokedSerial is the serial TestingCRLReader lists as revoked.
const revokedSerial = 52314123

func loadTestCRLWithDates(t *testing.T, repo *Repository, thisUpdate, nextUpdate time.Time) *Entry {
	repo.crlReader = &TestingCRLReader{thisUpdate: thisUpdate, nextUpdate: nextUpdate}
	loader, err := repo.crlLoaderFactory.CreatePreferredCrlLoader(nil, nil)
	require.NoError(t, err)
	entry, _ := repo.getOrAddEntry(testCRLIdentifier, loader, nil, &core.CRLLocations{})
	require.NoError(t, err)
	require.NoError(t, repo.loadActively(entry, nil, &core.CRLLocations{}))
	return entry
}

func TestCheckCRLFreshness(t *testing.T) {
	now := time.Now()
	tests := []struct {
		name       string
		thisUpdate time.Time
		nextUpdate time.Time
		fresh      bool
	}{
		{"current", now.Add(-time.Hour), now.Add(time.Hour), true},
		{"no nextUpdate", now.Add(-time.Hour), time.Time{}, true},
		{"nextUpdate passed within tolerance", now.Add(-time.Hour), now.Add(-crlClockSkewTolerance / 2), true},
		{"nextUpdate passed", now.Add(-time.Hour), now.Add(-2 * crlClockSkewTolerance), false},
		{"thisUpdate slightly in the future", now.Add(crlClockSkewTolerance / 2), now.Add(time.Hour), true},
		{"thisUpdate in the future", now.Add(2 * crlClockSkewTolerance), now.Add(time.Hour), false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := checkCRLFreshness(&crlreader.CRLMetaInfo{ThisUpdate: tt.thisUpdate, NextUpdate: tt.nextUpdate}, now)
			if tt.fresh {
				assert.NoError(t, err)
			} else {
				assert.Error(t, err)
			}
		})
	}
}

func TestExpiredCRLIsUndeterminedForNonRevokedCertificate(t *testing.T) {
	repo := newTestRepository(t)
	loadTestCRLWithDates(t, repo, time.Now().Add(-48*time.Hour), time.Now().Add(-24*time.Hour))

	status, err := repo.IsRevoked(testCertificate(t, "Test Issuer", 1), nil)

	require.NoError(t, err)
	assert.False(t, status.Revoked)
	assert.False(t, status.Determined, "an expired CRL can't confirm that a certificate is not revoked")
}

func TestExpiredCRLStillReportsRevokedCertificate(t *testing.T) {
	repo := newTestRepository(t)
	loadTestCRLWithDates(t, repo, time.Now().Add(-48*time.Hour), time.Now().Add(-24*time.Hour))

	status, err := repo.IsRevoked(testCertificate(t, "Test Issuer", revokedSerial), nil)

	require.NoError(t, err)
	assert.True(t, status.Revoked, "a revocation stays valid even if the CRL listing it has expired")
	assert.True(t, status.Determined)
}

func TestCRLIssuedInTheFutureIsUndetermined(t *testing.T) {
	repo := newTestRepository(t)
	loadTestCRLWithDates(t, repo, time.Now().Add(time.Hour), time.Now().Add(2*time.Hour))

	status, err := repo.IsRevoked(testCertificate(t, "Test Issuer", 1), nil)

	require.NoError(t, err)
	assert.False(t, status.Determined)
}

func TestFreshCRLIsDetermined(t *testing.T) {
	repo := newTestRepository(t)
	loadTestCRLWithDates(t, repo, time.Now().Add(-time.Hour), time.Now().Add(time.Hour))

	status, err := repo.IsRevoked(testCertificate(t, "Test Issuer", 1), nil)

	require.NoError(t, err)
	assert.False(t, status.Revoked)
	assert.True(t, status.Determined)
}

func TestStrictModeDeniesExpiredCDPCRL(t *testing.T) {
	repo := newTestRepository(t)
	repo.crlConfig.CDPConfigParsed.CRLCDPStrict = true
	loadTestCRLWithDates(t, repo, time.Now().Add(-48*time.Hour), time.Now().Add(-24*time.Hour))

	_, err := repo.IsRevoked(testCertificate(t, "Test Issuer", 1), &core.CRLLocations{})

	assert.ErrorContains(t, err, "not fresh")
}

func TestStrictModeAcceptsFreshCDPCRL(t *testing.T) {
	repo := newTestRepository(t)
	repo.crlConfig.CDPConfigParsed.CRLCDPStrict = true
	loadTestCRLWithDates(t, repo, time.Now().Add(-time.Hour), time.Now().Add(time.Hour))

	status, err := repo.IsRevoked(testCertificate(t, "Test Issuer", 1), &core.CRLLocations{})

	require.NoError(t, err)
	assert.True(t, status.Determined)
}

func TestUpdateRejectsOlderCRL(t *testing.T) {
	repo := newTestRepository(t)
	current := time.Now().Add(-time.Hour).Truncate(time.Second)
	entry := loadTestCRLWithDates(t, repo, current, time.Now().Add(time.Hour))

	// an attacker replays an older CRL
	repo.crlReader = &TestingCRLReader{thisUpdate: current.Add(-24 * time.Hour), nextUpdate: time.Now().Add(time.Hour)}
	err := repo.updateCrlEntry(entry, nil)
	assert.ErrorContains(t, err, "older than the crl in use")

	metaInfo, err := entry.CRLStore.GetCRLMetaInfo()
	require.NoError(t, err)
	assert.True(t, metaInfo.ThisUpdate.Equal(current), "the crl in use is kept")

	// a newer CRL is accepted
	newer := time.Now().Truncate(time.Second)
	repo.crlReader = &TestingCRLReader{thisUpdate: newer, nextUpdate: time.Now().Add(time.Hour)}
	require.NoError(t, repo.updateCrlEntry(entry, nil))
	metaInfo, err = entry.CRLStore.GetCRLMetaInfo()
	require.NoError(t, err)
	assert.True(t, metaInfo.ThisUpdate.Equal(newer))
}

func TestBackgroundLoadedCRLCanBeUpdated(t *testing.T) {
	// a CRL first loaded by the background path used to have no stored locations,
	// so every later update failed
	repo := newTestRepository(t)
	repo.crlConfig.CDPConfigParsed.CRLFetchModeParsed = config.CRLFetchModeBackground
	_, _, err := repo.AddCRL(&core.CRLLocations{CRLDistributionPoints: []string{"http://example/test.crl"}}, nil)
	require.NoError(t, err)

	require.NoError(t, repo.updateCRL(testCRLIdentifier), "first load")
	require.True(t, repo.IsLoaded(testCRLIdentifier))
	assert.NoError(t, repo.updateCRL(testCRLIdentifier), "later update")
}

func TestCloseRemovesEntries(t *testing.T) {
	repo := newTestRepository(t)
	loadTestCRL(t, repo)
	require.Len(t, repo.crlRepository, 1)

	repo.Close()

	assert.Empty(t, repo.crlRepository, "entries are removed, not set to nil")
	status, err := repo.IsRevoked(testCertificate(t, "Test Issuer", 1), nil)
	require.NoError(t, err)
	assert.False(t, status.Determined)
}
