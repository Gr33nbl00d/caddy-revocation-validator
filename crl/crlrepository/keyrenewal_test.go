package crlrepository

import (
	"crypto/x509"
	"math/big"
	"testing"

	"github.com/gr33nbl00d/caddy-revocation-validator/config"
	"github.com/gr33nbl00d/caddy-revocation-validator/crl/crlstore"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestCRLOfRenewedCAKeyDoesNotCoverCertificatesOfTheOldKey covers a CA key renewal, as with
// Microsoft AD CS (CA.crl and CA(1).crl): both keys have the same name, and each key has its
// own CRL. The CRL of the new key must not give a definite "good" for a certificate of the old key.
func TestCRLOfRenewedCAKeyDoesNotCoverCertificatesOfTheOldKey(t *testing.T) {
	oldKey := newTestCert(t, caTemplate("Renewed CA", x509.KeyUsageCertSign|x509.KeyUsageCRLSign), nil)
	newKey := newTestCert(t, caTemplate("Renewed CA", x509.KeyUsageCertSign|x509.KeyUsageCRLSign), nil)
	require.NotEqual(t, oldKey.cert.SubjectKeyId, newKey.cert.SubjectKeyId)
	repo := fileRepository(t, crlstore.Map)
	_, err := loadFile(t, repo, newKey, writeTestCRL(t, newKey, crlOptions{}))
	require.NoError(t, err)

	certOfOldKey := &x509.Certificate{RawIssuer: oldKey.cert.RawSubject, SerialNumber: big.NewInt(5), AuthorityKeyId: oldKey.cert.SubjectKeyId}
	status, err := repo.IsRevoked(certOfOldKey, nil)
	require.NoError(t, err)
	assert.False(t, status.Determined, "the CRL of the new key says nothing about certificates of the old key")

	certOfNewKey := &x509.Certificate{RawIssuer: newKey.cert.RawSubject, SerialNumber: big.NewInt(5), AuthorityKeyId: newKey.cert.SubjectKeyId}
	status, err = repo.IsRevoked(certOfNewKey, nil)
	require.NoError(t, err)
	assert.True(t, status.Determined, "certificates of the new key are covered")

	legacyCert := &x509.Certificate{RawIssuer: newKey.cert.RawSubject, SerialNumber: big.NewInt(5)}
	status, err = repo.IsRevoked(legacyCert, nil)
	require.NoError(t, err)
	assert.True(t, status.Determined, "without an Authority Key Identifier only the name is compared")
}

func TestSignedWithKeyOf(t *testing.T) {
	a, b := []byte{1}, []byte{2}
	tests := []struct {
		name      string
		entry     Entry
		certKeyID []byte
		want      bool
	}{
		{"CRL AKI matches", Entry{crlKeyID: a}, a, true},
		{"CRL AKI differs", Entry{crlKeyID: a}, b, false},
		{"CRL AKI wins over signer", Entry{crlKeyID: a, signerKeyID: b}, b, false},
		{"no CRL AKI, signer SKI matches", Entry{signerKeyID: a}, a, true},
		{"no CRL AKI, signer SKI differs", Entry{signerKeyID: a}, b, false},
		{"no identifiers on the CRL side", Entry{}, a, true},
		{"certificate without AKI", Entry{crlKeyID: a}, nil, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, signedWithKeyOf(&tt.entry, tt.certKeyID))
		})
	}
}

func TestKeyIdentifiersSurviveRestart(t *testing.T) {
	ca := newTestCert(t, caTemplate("Restart CA", x509.KeyUsageCertSign|x509.KeyUsageCRLSign), nil)
	other := newTestCert(t, caTemplate("Restart CA", x509.KeyUsageCertSign|x509.KeyUsageCRLSign), nil)
	workDir := t.TempDir()
	path := writeTestCRL(t, ca, crlOptions{})
	first := diskRepository(t, workDir, config.SignatureValidationModeVerify)
	_, err := loadFile(t, first, ca, path)
	require.NoError(t, err)
	first.Close()

	second := diskRepository(t, workDir, config.SignatureValidationModeVerify)
	defer second.Close()
	_, err = loadFile(t, second, ca, path)
	require.NoError(t, err)
	certOfOtherKey := &x509.Certificate{RawIssuer: ca.cert.RawSubject, SerialNumber: big.NewInt(5), AuthorityKeyId: other.cert.SubjectKeyId}
	status, err := second.IsRevoked(certOfOtherKey, nil)
	require.NoError(t, err)
	assert.False(t, status.Determined, "the key identifiers are restored from the stored CRL")
}
