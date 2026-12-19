package ocsp

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"testing"
	"time"

	"golang.org/x/crypto/ocsp"
)

// FuzzVerifyResponse feeds arbitrary bytes to the OCSP response validation. OCSP responses are
// usually fetched over plain HTTP, so the validation must handle any input: it may reject it,
// but it must never panic, and it must never accept a response it didn't validate.
//
// Run the fuzzer with: go test -run '^$' -fuzz=FuzzVerifyResponse ./ocsp
func FuzzVerifyResponse(f *testing.F) {
	ca := newCA(f, "Fuzz CA")
	client := newClient(f, ca, 4711)
	now := time.Now()
	delegated := newResponderCert(f, ca, []x509.ExtKeyUsage{x509.ExtKeyUsageOCSPSigning}, now.Add(-time.Hour), now.Add(time.Hour))
	attacker := issue(f, &x509.Certificate{Subject: pkix.Name{CommonName: "Fuzz CA"}}, nil)

	good := validOptions(ca, client)
	f.Add(buildResponse(f, good))
	revoked := good
	revoked.status = ocsp.Revoked
	f.Add(buildResponse(f, revoked))
	embedded := good
	embedded.signer, embedded.embed = delegated, true
	f.Add(buildResponse(f, embedded))
	forged := good
	forged.signer, forged.embed = attacker, true
	f.Add(buildResponse(f, forged))
	f.Add(ocsp.TryLaterErrorResponse)
	f.Add([]byte{})

	f.Fuzz(func(t *testing.T, data []byte) {
		response, err := verifyResponse(data, client, ca.cert, nil, now)
		if err != nil {
			return
		}
		// whatever was accepted must really be a valid answer for this certificate
		if response.SerialNumber == nil || response.SerialNumber.Cmp(client.SerialNumber) != 0 {
			t.Fatalf("accepted a response for serial %v", response.SerialNumber)
		}
		if response.Status != ocsp.Good && response.Status != ocsp.Revoked && response.Status != ocsp.Unknown {
			t.Fatalf("accepted a response with status %d", response.Status)
		}
		if response.Certificate == nil {
			if err := response.CheckSignatureFrom(ca.cert); err != nil {
				t.Fatalf("accepted a response that the CA didn't sign: %v", err)
			}
		}
	})
}
