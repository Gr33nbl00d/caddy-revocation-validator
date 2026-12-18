package ocsp

import (
	"bytes"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"math/big"
	"time"

	"golang.org/x/crypto/ocsp"
)

// clockSkewTolerance is how far thisUpdate may lie in the future and nextUpdate in the past
// before a response is rejected as not fresh (RFC 6960 section 3.2, items 5 and 6).
const clockSkewTolerance = 5 * time.Minute

// verifyResponse parses an OCSP response and returns it only if it is a valid answer for
// clientCert issued by issuer, following RFC 6960 section 3.2:
//
//  1. the response contains an entry for the serial number of clientCert,
//  2. the CertID of that entry names issuer (issuer name hash and issuer key hash),
//  3. the response is signed by an authorized responder (see verifyResponseSigner),
//  4. the response is fresh (thisUpdate is not in the future, nextUpdate has not passed).
func verifyResponse(body []byte, clientCert, issuer *x509.Certificate, trustedResponders []*x509.Certificate, now time.Time) (*ocsp.Response, error) {
	// With issuer=nil the library verifies the signature only if a responder certificate is
	// embedded, and it does not check who that certificate belongs to. verifyResponseSigner
	// does both checks below. Passing clientCert makes the library pick the entry for its serial.
	response, err := ocsp.ParseResponseForCert(body, clientCert, nil)
	if err != nil {
		return nil, err
	}
	if response.SerialNumber == nil || response.SerialNumber.Cmp(clientCert.SerialNumber) != 0 {
		return nil, errors.New("ocsp response is not for the requested certificate serial")
	}
	if err := verifyCertID(response, clientCert.SerialNumber, issuer); err != nil {
		return nil, err
	}
	if err := verifyResponseSigner(response, issuer, trustedResponders, now); err != nil {
		return nil, err
	}
	if err := verifyFreshness(response, now); err != nil {
		return nil, err
	}
	return response, nil
}

// verifyResponseSigner checks that the response was signed by one of:
//   - the issuer of the client certificate,
//   - a delegated responder: a certificate issued by the issuer with the id-kp-OCSPSigning
//     extended key usage that is valid now,
//   - a locally trusted responder from trusted_responder_certs, or a delegated responder
//     issued by one of them.
func verifyResponseSigner(response *ocsp.Response, issuer *x509.Certificate, trustedResponders []*x509.Certificate, now time.Time) error {
	authorities := append([]*x509.Certificate{issuer}, trustedResponders...)

	if response.Certificate == nil {
		for _, authority := range authorities {
			if response.CheckSignatureFrom(authority) == nil {
				return nil
			}
		}
		return errors.New("ocsp response is not signed by the issuer or a trusted responder")
	}

	// The library has already verified the response signature with the embedded certificate.
	signer := response.Certificate
	for _, authority := range authorities {
		if signer.Equal(authority) {
			return nil
		}
	}
	if !hasOCSPSigningUsage(signer) {
		return errors.New("ocsp responder certificate is not authorized for ocsp signing")
	}
	if now.Before(signer.NotBefore) || now.After(signer.NotAfter) {
		return errors.New("ocsp responder certificate is not valid at this time")
	}
	for _, authority := range authorities {
		if signer.CheckSignatureFrom(authority) == nil {
			return nil
		}
	}
	return errors.New("ocsp responder certificate is not issued by the issuer or a trusted responder")
}

func hasOCSPSigningUsage(cert *x509.Certificate) bool {
	for _, usage := range cert.ExtKeyUsage {
		if usage == x509.ExtKeyUsageOCSPSigning {
			return true
		}
	}
	return false
}

func verifyFreshness(response *ocsp.Response, now time.Time) error {
	if response.ThisUpdate.After(now.Add(clockSkewTolerance)) {
		return fmt.Errorf("ocsp response thisUpdate %v is in the future", response.ThisUpdate)
	}
	if !response.NextUpdate.IsZero() && now.After(response.NextUpdate.Add(clockSkewTolerance)) {
		return fmt.Errorf("ocsp response expired at nextUpdate %v", response.NextUpdate)
	}
	return nil
}

// The ASN.1 structures below are the parts of RFC 6960 ResponseData needed to read the CertID,
// which golang.org/x/crypto/ocsp does not expose.
type responseData struct {
	Version        int `asn1:"optional,default:0,explicit,tag:0"`
	RawResponderID asn1.RawValue
	ProducedAt     time.Time `asn1:"generalized"`
	Responses      []singleResponse
}

type singleResponse struct {
	CertID certID
}

type certID struct {
	HashAlgorithm  pkix.AlgorithmIdentifier
	IssuerNameHash []byte
	IssuerKeyHash  []byte
	SerialNumber   *big.Int
}

type subjectPublicKeyInfo struct {
	Algorithm pkix.AlgorithmIdentifier
	PublicKey asn1.BitString
}

// verifyCertID checks that the response entry for serial names issuer. Without this check a
// responder that is trusted for several CAs could answer for the same serial of another CA.
func verifyCertID(response *ocsp.Response, serial *big.Int, issuer *x509.Certificate) error {
	var data responseData
	if _, err := asn1.Unmarshal(response.TBSResponseData, &data); err != nil {
		return fmt.Errorf("could not parse ocsp response data: %w", err)
	}
	var id *certID
	for i := range data.Responses {
		if data.Responses[i].CertID.SerialNumber != nil && data.Responses[i].CertID.SerialNumber.Cmp(serial) == 0 {
			id = &data.Responses[i].CertID
			break
		}
	}
	if id == nil {
		return errors.New("ocsp response has no entry for the requested certificate serial")
	}
	if !response.IssuerHash.Available() {
		return errors.New("ocsp response uses an unavailable issuer hash algorithm")
	}

	nameHash := response.IssuerHash.New()
	nameHash.Write(issuer.RawSubject)

	var publicKeyInfo subjectPublicKeyInfo
	if _, err := asn1.Unmarshal(issuer.RawSubjectPublicKeyInfo, &publicKeyInfo); err != nil {
		return fmt.Errorf("could not parse issuer public key: %w", err)
	}
	keyHash := response.IssuerHash.New()
	keyHash.Write(publicKeyInfo.PublicKey.RightAlign())

	if !bytes.Equal(id.IssuerNameHash, nameHash.Sum(nil)) || !bytes.Equal(id.IssuerKeyHash, keyHash.Sum(nil)) {
		return errors.New("ocsp response is for a certificate of another issuer")
	}
	return nil
}
