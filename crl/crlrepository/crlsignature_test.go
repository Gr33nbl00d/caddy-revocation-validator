package crlrepository

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/gr33nbl00d/caddy-revocation-validator/core"
	"github.com/gr33nbl00d/caddy-revocation-validator/crl/crlreader"
	"github.com/gr33nbl00d/caddy-revocation-validator/crl/crlstore"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
)

type testCert struct {
	cert *x509.Certificate
	key  crypto.Signer
}

var testSerial int64 = 100

// newTestCert issues a certificate from template, signed by parent (self-signed if nil).
func newTestCert(t *testing.T, template *x509.Certificate, parent *testCert) *testCert {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	testSerial++
	template.SerialNumber = big.NewInt(testSerial)
	template.NotBefore = time.Now().Add(-time.Hour)
	template.NotAfter = time.Now().Add(time.Hour)
	if template.SubjectKeyId == nil {
		template.SubjectKeyId = big.NewInt(testSerial).Bytes()
	}
	signerCert, signerKey := template, crypto.Signer(key)
	if parent != nil {
		signerCert, signerKey = parent.cert, parent.key
	}
	der, err := x509.CreateCertificate(rand.Reader, template, signerCert, key.Public(), signerKey)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return &testCert{cert: cert, key: key}
}

func caTemplate(name string, keyUsage x509.KeyUsage) *x509.Certificate {
	return &x509.Certificate{
		Subject:               pkix.Name{CommonName: name},
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              keyUsage,
	}
}

func leafTemplate(name string) *x509.Certificate {
	return &x509.Certificate{
		Subject:     pkix.Name{CommonName: name},
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
}

// readCRL builds a CRL that names issuerName as issuer and authorityKeyID in its AKI, signs it
// with signer, and parses it with the streaming reader like a downloaded CRL.
func readCRL(t *testing.T, issuerName *x509.Certificate, authorityKeyID []byte, signer crypto.Signer) *crlreader.CRLReadResult {
	// x509.CreateRevocationList takes name and key ID from this certificate and requires the
	// crlSign bit on it; the real certificates in the tests can differ.
	issuer := &x509.Certificate{
		Subject:      issuerName.Subject,
		RawSubject:   issuerName.RawSubject,
		SubjectKeyId: authorityKeyID,
		KeyUsage:     x509.KeyUsageCRLSign,
	}
	der, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number:     big.NewInt(1),
		ThisUpdate: time.Now(),
		NextUpdate: time.Now().Add(time.Hour),
	}, issuer, signer)
	require.NoError(t, err)
	path := filepath.Join(t.TempDir(), "test.crl")
	require.NoError(t, os.WriteFile(path, der, 0600))

	store, err := crlstore.MapStoreFactory{Serializer: crlstore.ASN1Serializer{}, Logger: zap.NewNop()}.CreateStore("test", false)
	require.NoError(t, err)
	result, err := crlreader.StreamingCRLFileReader{}.ReadCRL(crlstore.CRLPersisterProcessor{CRLStore: store}, path)
	require.NoError(t, err)
	return result
}

func repositoryWithLogger(logger *zap.Logger) *Repository {
	return &Repository{logger: logger}
}

func TestVerifyCRLSignatureRejectsCRLSignedByClientCertificate(t *testing.T) {
	ca := newTestCert(t, caTemplate("Real CA", x509.KeyUsageCertSign|x509.KeyUsageCRLSign), nil)
	client := newTestCert(t, leafTemplate("alice"), ca)
	verifiedChains := [][]*x509.Certificate{{client.cert, ca.cert}}
	// forged CRL: claims to be from the CA, points its key ID at the client and is signed by the client
	forged := readCRL(t, ca.cert, client.cert.SubjectKeyId, client.key)
	repo := repositoryWithLogger(zap.NewNop())

	_, err := repo.verifyCRLSignature(forged, core.NewIssuerCertificateChains(verifiedChains, nil))
	assert.Error(t, err, "the client certificate is not a signer candidate")

	_, err = repo.verifyCRLSignature(forged, core.NewCertificateChains(verifiedChains, nil))
	assert.Error(t, err, "even if the client certificate is a candidate, its name does not match the CRL issuer")
}

func TestVerifyCRLSignatureRejectsKeyIdentifierOfOtherCertificate(t *testing.T) {
	root := newTestCert(t, caTemplate("Root CA", x509.KeyUsageCertSign|x509.KeyUsageCRLSign), nil)
	intermediate := newTestCert(t, caTemplate("Intermediate CA", x509.KeyUsageCertSign|x509.KeyUsageCRLSign), root)
	client := newTestCert(t, leafTemplate("alice"), intermediate)
	chains := core.NewIssuerCertificateChains([][]*x509.Certificate{{client.cert, intermediate.cert, root.cert}}, nil)
	// claims to be from the intermediate but is signed by the root
	crl := readCRL(t, intermediate.cert, root.cert.SubjectKeyId, root.key)

	_, err := repositoryWithLogger(zap.NewNop()).verifyCRLSignature(crl, chains)

	assert.Error(t, err)
}

func TestVerifyCRLSignatureRejectsUnknownSigner(t *testing.T) {
	ca := newTestCert(t, caTemplate("Real CA", x509.KeyUsageCertSign|x509.KeyUsageCRLSign), nil)
	client := newTestCert(t, leafTemplate("alice"), ca)
	attacker := newTestCert(t, caTemplate("Real CA", x509.KeyUsageCertSign|x509.KeyUsageCRLSign), nil)
	chains := core.NewIssuerCertificateChains([][]*x509.Certificate{{client.cert, ca.cert}}, nil)
	// same name and key ID as the real CA, but a different key
	crl := readCRL(t, ca.cert, ca.cert.SubjectKeyId, attacker.key)

	_, err := repositoryWithLogger(zap.NewNop()).verifyCRLSignature(crl, chains)

	assert.Error(t, err)
}

func TestVerifyCRLSignatureAcceptsIssuers(t *testing.T) {
	tests := []struct {
		name        string
		keyUsage    x509.KeyUsage
		noBasicCons bool
		wantWarning bool
	}{
		{"CA with crlSign", x509.KeyUsageCertSign | x509.KeyUsageCRLSign, false, false},
		{"CA without key usage extension", 0, false, false},
		{"CA with key usage but without crlSign", x509.KeyUsageCertSign, false, true},
		{"old CA without basic constraints", 0, true, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			template := caTemplate("Real CA", tt.keyUsage)
			if tt.noBasicCons {
				template.IsCA, template.BasicConstraintsValid = false, false
			}
			ca := newTestCert(t, template, nil)
			client := newTestCert(t, leafTemplate("alice"), ca)
			chains := core.NewIssuerCertificateChains([][]*x509.Certificate{{client.cert, ca.cert}}, nil)
			crl := readCRL(t, ca.cert, ca.cert.SubjectKeyId, ca.key)
			logCore, logs := observer.New(zap.WarnLevel)

			signer, err := repositoryWithLogger(zap.New(logCore)).verifyCRLSignature(crl, chains)

			require.NoError(t, err)
			assert.True(t, signer.Certificate.Equal(ca.cert))
			assert.Equal(t, tt.wantWarning, logs.FilterMessageSnippet("without crlSign").Len() == 1)
		})
	}
}

func TestVerifyCRLSignatureAcceptsCRLSignedByIntermediate(t *testing.T) {
	root := newTestCert(t, caTemplate("Root CA", x509.KeyUsageCertSign|x509.KeyUsageCRLSign), nil)
	intermediate := newTestCert(t, caTemplate("Intermediate CA", x509.KeyUsageCertSign|x509.KeyUsageCRLSign), root)
	client := newTestCert(t, leafTemplate("alice"), intermediate)
	chains := core.NewIssuerCertificateChains([][]*x509.Certificate{{client.cert, intermediate.cert, root.cert}}, nil)
	crl := readCRL(t, intermediate.cert, intermediate.cert.SubjectKeyId, intermediate.key)

	signer, err := repositoryWithLogger(zap.NewNop()).verifyCRLSignature(crl, chains)

	require.NoError(t, err)
	assert.True(t, signer.Certificate.Equal(intermediate.cert))
}

func TestVerifyCRLSignatureAcceptsTrustedSignatureCertificate(t *testing.T) {
	// a separate CRL signer with the CRL issuer's name, configured in trusted_signature_certs_files
	ca := newTestCert(t, caTemplate("Real CA", x509.KeyUsageCertSign|x509.KeyUsageCRLSign), nil)
	crlSigner := newTestCert(t, &x509.Certificate{Subject: pkix.Name{CommonName: "Real CA"}, KeyUsage: x509.KeyUsageCRLSign}, ca)
	client := newTestCert(t, leafTemplate("alice"), ca)
	crl := readCRL(t, crlSigner.cert, crlSigner.cert.SubjectKeyId, crlSigner.key)
	verifiedChains := [][]*x509.Certificate{{client.cert, ca.cert}}
	repo := repositoryWithLogger(zap.NewNop())

	_, err := repo.verifyCRLSignature(crl, core.NewIssuerCertificateChains(verifiedChains, nil))
	assert.Error(t, err, "not trusted unless configured")

	signer, err := repo.verifyCRLSignature(crl, core.NewIssuerCertificateChains(verifiedChains, []*x509.Certificate{crlSigner.cert}))
	require.NoError(t, err)
	assert.True(t, signer.Certificate.Equal(crlSigner.cert))
}
