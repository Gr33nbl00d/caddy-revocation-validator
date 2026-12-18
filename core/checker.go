package core

import (
	"crypto/x509/pkix"
	"golang.org/x/crypto/ocsp"
)

// RevocationStatus is the result of a single revocation check method (OCSP or CRL).
//
// The result is one of three states:
//   - revoked:        Revoked == true
//   - good:           Revoked == false && Determined == true
//   - undetermined:   Revoked == false && Determined == false
//
// Undetermined means the method could not give an answer for the certificate, for example
// because no OCSP responder or covering CRL is available. The zero value is undetermined, so a
// result that forgets to set Determined makes the caller fall back to another method instead
// of trusting an answer that was never given.
type RevocationStatus struct {
	Revoked             bool
	Determined          bool
	CRLRevokedCertEntry *pkix.RevokedCertificate
	OcspResponse        *ocsp.Response
}
