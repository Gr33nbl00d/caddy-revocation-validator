package revocation

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/gr33nbl00d/caddy-revocation-validator/config"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
)

func newCertDER(t *testing.T, name string) []byte {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: name},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	require.NoError(t, err)
	return der
}

func pemBlock(blockType string, der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: blockType, Bytes: der})
}

func writeFile(t *testing.T, content []byte) string {
	path := filepath.Join(t.TempDir(), "cert")
	require.NoError(t, os.WriteFile(path, content, 0600))
	return path
}

func names(certs []*x509.Certificate) []string {
	var result []string
	for _, cert := range certs {
		result = append(result, cert.Subject.CommonName)
	}
	return result
}

func TestParseCertsFromFile(t *testing.T) {
	a, b := newCertDER(t, "a"), newCertDER(t, "b")
	tests := []struct {
		name    string
		content []byte
		want    []string
	}{
		{"single PEM", pemBlock("CERTIFICATE", a), []string{"a"}},
		{"DER", a, []string{"a"}},
		{"PEM bundle", append(pemBlock("CERTIFICATE", a), pemBlock("CERTIFICATE", b)...), []string{"a", "b"}},
		{"PEM with key block first", append(pemBlock("EC PRIVATE KEY", []byte{1, 2, 3}), pemBlock("CERTIFICATE", a)...), []string{"a"}},
		{"PEM with text around it", append([]byte("subject=CN=a\n"), pemBlock("CERTIFICATE", a)...), []string{"a"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			certs, err := parseCertsFromFile(writeFile(t, tt.content))
			require.NoError(t, err)
			assert.Equal(t, tt.want, names(certs))
		})
	}
}

func TestParseCertsFromFileErrors(t *testing.T) {
	tests := []struct {
		name    string
		path    func(t *testing.T) string
		message string
	}{
		{"missing file", func(t *testing.T) string { return filepath.Join(t.TempDir(), "missing.pem") }, "could not read certificate file"},
		{"garbage", func(t *testing.T) string { return writeFile(t, []byte("not a certificate")) }, "could not parse DER certificate"},
		{"PEM without certificate", func(t *testing.T) string { return writeFile(t, pemBlock("EC PRIVATE KEY", []byte{1})) }, "no CERTIFICATE pem block"},
		{"broken PEM certificate", func(t *testing.T) string { return writeFile(t, pemBlock("CERTIFICATE", []byte{1, 2, 3})) }, "could not parse certificate 1"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := tt.path(t)
			_, err := parseCertsFromFile(path)
			assert.ErrorContains(t, err, tt.message)
			assert.ErrorContains(t, err, path, "the error names the file")
		})
	}
}

func TestTrustedCertFilesAcceptDERAndBundles(t *testing.T) {
	der := writeFile(t, newCertDER(t, "der"))
	bundle := writeFile(t, append(pemBlock("CERTIFICATE", newCertDER(t, "one")), pemBlock("CERTIFICATE", newCertDER(t, "two"))...))

	parsed, err := ParseConfig(&UnmarshalledRevocationConfig{
		CRLConfig:  &config.CRLConfig{TrustedSignatureCertsFiles: []string{der, bundle}},
		OCSPConfig: &config.OCSPConfig{TrustedResponderCertsFiles: []string{bundle, der}},
	}, zap.NewNop())

	require.NoError(t, err)
	assert.Equal(t, []string{"der", "one", "two"}, names(parsed.CRLConfigParsed.TrustedSignatureCerts))
	assert.Equal(t, []string{"one", "two", "der"}, names(parsed.OCSOConfigParsed.TrustedResponderCerts))
}

func TestTrustedCertFileFromTestdataDER(t *testing.T) {
	certs, err := parseCertsFromFile(filepath.Join("testdata", "testcert.der"))
	require.NoError(t, err)
	assert.Len(t, certs, 1)
}
