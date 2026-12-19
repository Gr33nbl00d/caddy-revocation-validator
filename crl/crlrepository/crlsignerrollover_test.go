package crlrepository

import (
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/gr33nbl00d/caddy-revocation-validator/config"
	"github.com/gr33nbl00d/caddy-revocation-validator/core"
	"github.com/gr33nbl00d/caddy-revocation-validator/crl/crlstore"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
)

func writeCRLFile(t *testing.T, path string, ca *testCert, thisUpdate time.Time) {
	der, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number:     big.NewInt(thisUpdate.Unix()),
		ThisUpdate: thisUpdate,
		NextUpdate: time.Now().Add(time.Hour),
	}, ca.cert, ca.key)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(path, der, 0600))
}

// TestSignerRolloverDoesNotDeadlockAndRepairsSigner covers a CA key rollover: the CRL in use
// was signed by the old CA key, then the CA signs with a new key (same name). The periodic
// update fails, because only the old key is known. The next handshake brings the new CA
// certificate in its chain. It used to deadlock in AddCRL at this point.
func TestSignerRolloverDoesNotDeadlockAndRepairsSigner(t *testing.T) {
	oldCA := newTestCert(t, caTemplate("Rollover CA", x509.KeyUsageCertSign|x509.KeyUsageCRLSign), nil)
	newCA := newTestCert(t, caTemplate("Rollover CA", x509.KeyUsageCertSign|x509.KeyUsageCRLSign), nil)
	client := newTestCert(t, &x509.Certificate{Subject: pkix.Name{CommonName: "alice"}}, newCA)

	crlFile := filepath.Join(t.TempDir(), "ca.crl")
	location := &core.CRLLocations{CRLFile: crlFile}
	cfg := &config.CRLConfigParsed{
		SignatureValidationModeParsed: config.SignatureValidationModeVerify,
		CDPConfigParsed:               &config.CDPConfigParsed{},
		WorkDir:                       t.TempDir(),
	}
	err, repo := NewCRLRepository(zap.NewNop(), cfg, crlstore.Map, "rollover")
	require.NoError(t, err)

	// 1. CRL signed by the old key is loaded
	writeCRLFile(t, crlFile, oldCA, time.Now().Add(-time.Hour).Truncate(time.Second))
	identifier, _, err := repo.RegisterCRL(location, nil)
	require.NoError(t, err)
	require.NoError(t, repo.LoadOrUpdateCRL(identifier, core.NewCertificateChains(nil, []*x509.Certificate{oldCA.cert})))
	require.True(t, repo.IsLoaded(identifier))

	// 2. the CA switches keys, the periodic update can't verify the new CRL
	newThisUpdate := time.Now().Add(-time.Minute).Truncate(time.Second)
	writeCRLFile(t, crlFile, newCA, newThisUpdate)
	require.Error(t, repo.updateCRL(identifier))
	entry := repo.getEntrySync(identifier)
	require.True(t, entry.LastUpdateSignatureVerifyFailed)

	// 3. a handshake whose chain contains the new CA certificate
	done := make(chan error, 1)
	go func() {
		_, _, err := repo.AddCRL(location, core.NewIssuerCertificateChains([][]*x509.Certificate{{client.cert, newCA.cert}}, nil))
		done <- err
	}()
	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("AddCRL deadlocked")
	}
	assert.False(t, entry.LastUpdateSignatureVerifyFailed, "the new signer was taken from the chain")

	// 4. the next periodic update verifies the new CRL with the repaired signer
	require.NoError(t, repo.updateCRL(identifier))
	metaInfo, err := entry.CRLStore.GetCRLMetaInfo()
	require.NoError(t, err)
	assert.True(t, metaInfo.ThisUpdate.Equal(newThisUpdate), "the CRL of the new key is in use")
}
