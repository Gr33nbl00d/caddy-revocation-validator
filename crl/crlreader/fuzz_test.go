package crlreader

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/gr33nbl00d/caddy-revocation-validator/testhelper"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// countingProcessor counts the revoked entries the reader reports.
type countingProcessor struct {
	CRLPersisterProcessorMock
	entries *int
}

func (c countingProcessor) InsertRevokedCertificate(_ *CRLEntry) error {
	*c.entries++
	return nil
}

// fuzzSeedCRLs returns real CRLs as starting points for the fuzzer: the test data and generated
// CRLs with RSA and ECDSA signatures, entries, extensions and PEM encoding.
func fuzzSeedCRLs(tb testing.TB) [][]byte {
	var seeds [][]byte
	for _, name := range []string{"crl1.crl", "crl1.pem", "crlpadding.pem", "canocrl.crl", "canoext.crl"} {
		data, err := os.ReadFile(testhelper.GetTestDataFilePath(name))
		if err != nil {
			tb.Fatal(err)
		}
		seeds = append(seeds, data)
	}
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		tb.Fatal(err)
	}
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		tb.Fatal(err)
	}
	entries := []x509.RevocationListEntry{
		{SerialNumber: big.NewInt(7), RevocationTime: time.Now().Add(-time.Hour)},
		{SerialNumber: big.NewInt(1 << 40), RevocationTime: time.Now().Add(-time.Minute), ReasonCode: 1},
	}
	extension := pkix.Extension{Id: asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 99999, 1}, Value: []byte{0x05, 0x00}}
	for _, key := range []crypto.Signer{ecKey, rsaKey} {
		ca := seedCA(tb, key)
		for _, list := range []*x509.RevocationList{
			{Number: big.NewInt(1), ThisUpdate: time.Now(), NextUpdate: time.Now().Add(time.Hour)},
			{Number: big.NewInt(2), ThisUpdate: time.Now(), NextUpdate: time.Now().Add(time.Hour), RevokedCertificateEntries: entries},
			{Number: big.NewInt(3), ThisUpdate: time.Now(), NextUpdate: time.Now().Add(time.Hour), RevokedCertificateEntries: entries, ExtraExtensions: []pkix.Extension{extension}},
		} {
			crl, err := x509.CreateRevocationList(rand.Reader, list, ca, key)
			if err != nil {
				tb.Fatal(err)
			}
			seeds = append(seeds, crl, pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: crl}))
		}
	}
	return seeds
}

func seedCA(tb testing.TB, key crypto.Signer) *x509.Certificate {
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Fuzz CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		tb.Fatal(err)
	}
	ca, err := x509.ParseCertificate(der)
	if err != nil {
		tb.Fatal(err)
	}
	return ca
}

// FuzzReadCRL feeds arbitrary bytes to the streaming CRL reader. CRLs are usually downloaded over
// plain HTTP and are parsed before their signature is checked, so the reader must handle any
// input: it may reject it, but it must never panic, hang or report more entries than the input
// could contain.
//
// Run the fuzzer with: go test -run '^$' -fuzz=FuzzReadCRL ./crl/crlreader
func FuzzReadCRL(f *testing.F) {
	for _, seed := range fuzzSeedCRLs(f) {
		f.Add(seed)
	}
	// one file per fuzzing process, overwritten for every input: creating and deleting a file per
	// input is slow, and virus scanners tend to inspect every new file
	file, err := os.CreateTemp(f.TempDir(), "fuzz-input-*")
	if err != nil {
		f.Fatal(err)
	}
	path := file.Name()
	if err := file.Close(); err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}

		entries := 0
		result, err := StreamingCRLFileReader{}.ReadCRL(countingProcessor{entries: &entries}, path)
		if err != nil {
			return
		}
		if result == nil || result.Issuer == nil || result.Signature == nil || result.HashAndVerifyStrategy == nil {
			t.Fatalf("a successful read must return the issuer, signature and hash strategy: %+v", result)
		}
		// every revoked entry needs at least a few bytes (sequence, serial, time)
		if entries > len(data)/4 {
			t.Fatalf("%d entries reported for %d bytes of input", entries, len(data))
		}
	})
}

func TestReadCRLWithManipulatedLengthIsAnError(t *testing.T) {
	for _, seed := range fuzzSeedCRLs(t) {
		// overwrite the first UTCTime (thisUpdate: tag, length 13, 13 bytes) in place with a length
		// of 2^64-1, so that all other lengths of the CRL stay consistent and the reader gets there
		i := bytes.Index(seed, []byte{0x17, 0x0D})
		if i < 0 {
			continue // PEM encoded
		}
		manipulated := append([]byte{}, seed...)
		copy(manipulated[i:i+15], []byte{0x17, 0x88, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, '2', '6', '1', '2', '1'})
		path := filepath.Join(t.TempDir(), "manipulated")
		require.NoError(t, os.WriteFile(path, manipulated, 0600))

		assert.NotPanics(t, func() {
			_, err := StreamingCRLFileReader{}.ReadCRL(CRLPersisterProcessorMock{}, path)
			assert.Error(t, err)
		})
	}
}
