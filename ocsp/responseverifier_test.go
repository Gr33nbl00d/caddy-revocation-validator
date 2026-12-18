package ocsp

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gr33nbl00d/caddy-revocation-validator/config"
	"github.com/gr33nbl00d/caddy-revocation-validator/core"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"golang.org/x/crypto/ocsp"
)

type keyPair struct {
	cert *x509.Certificate
	key  crypto.Signer
}

func newKey(t *testing.T) crypto.Signer {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	return key
}

// issue creates a certificate from template, signed by parent (self-signed if parent is nil).
func issue(t *testing.T, template *x509.Certificate, parent *keyPair) *keyPair {
	key := newKey(t)
	if template.SerialNumber == nil {
		template.SerialNumber = big.NewInt(atomic.AddInt64(&serialCounter, 1))
	}
	if template.NotBefore.IsZero() {
		template.NotBefore = time.Now().Add(-time.Hour)
		template.NotAfter = time.Now().Add(time.Hour)
	}
	signerCert, signerKey := template, key
	if parent != nil {
		signerCert, signerKey = parent.cert, parent.key
	}
	der, err := x509.CreateCertificate(rand.Reader, template, signerCert, key.Public(), signerKey)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return &keyPair{cert: cert, key: key}
}

func newCA(t *testing.T, name string) *keyPair {
	return issue(t, &x509.Certificate{
		Subject:               pkix.Name{CommonName: name},
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
	}, nil)
}

func newClient(t *testing.T, ca *keyPair, serial int64) *x509.Certificate {
	return issue(t, &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject:      pkix.Name{CommonName: "client"},
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}, ca).cert
}

func newResponderCert(t *testing.T, ca *keyPair, usages []x509.ExtKeyUsage, notBefore, notAfter time.Time) *keyPair {
	return issue(t, &x509.Certificate{
		Subject:     pkix.Name{CommonName: "ocsp responder"},
		ExtKeyUsage: usages,
		KeyUsage:    x509.KeyUsageDigitalSignature,
		NotBefore:   notBefore,
		NotAfter:    notAfter,
	}, ca)
}

type responseOptions struct {
	certIDIssuer *x509.Certificate // CertID is computed for this issuer
	signer       *keyPair          // signs the response
	embed        bool              // embed the signer certificate
	serial       *big.Int
	status       int
	thisUpdate   time.Time
	nextUpdate   time.Time
}

func buildResponse(t *testing.T, o responseOptions) []byte {
	template := ocsp.Response{
		Status:       o.status,
		SerialNumber: o.serial,
		ThisUpdate:   o.thisUpdate,
		NextUpdate:   o.nextUpdate,
	}
	if o.status == ocsp.Revoked {
		template.RevokedAt = o.thisUpdate
	}
	if o.embed {
		template.Certificate = o.signer.cert
	}
	body, err := ocsp.CreateResponse(o.certIDIssuer, o.signer.cert, template, o.signer.key)
	require.NoError(t, err)
	return body
}

// validOptions returns a good response for client signed directly by ca.
func validOptions(ca *keyPair, client *x509.Certificate) responseOptions {
	now := time.Now()
	return responseOptions{
		certIDIssuer: ca.cert,
		signer:       ca,
		serial:       client.SerialNumber,
		status:       ocsp.Good,
		thisUpdate:   now.Add(-time.Minute),
		nextUpdate:   now.Add(time.Hour),
	}
}

func TestVerifyResponseAccepts(t *testing.T) {
	ca := newCA(t, "CA")
	other := newCA(t, "Other CA")
	client := newClient(t, ca, 4711)
	now := time.Now()
	delegated := newResponderCert(t, ca, []x509.ExtKeyUsage{x509.ExtKeyUsageOCSPSigning}, now.Add(-time.Hour), now.Add(time.Hour))
	trusted := issue(t, &x509.Certificate{Subject: pkix.Name{CommonName: "trusted responder"}}, nil)

	tests := []struct {
		name    string
		modify  func(o *responseOptions)
		trusted []*x509.Certificate
	}{
		{"signed directly by the issuer", func(o *responseOptions) {}, nil},
		{"signed by the issuer with the issuer certificate embedded", func(o *responseOptions) { o.embed = true }, nil},
		{"signed by a delegated responder of the issuer", func(o *responseOptions) { o.signer, o.embed = delegated, true }, nil},
		{"signed directly by a trusted responder", func(o *responseOptions) { o.signer = trusted }, []*x509.Certificate{trusted.cert}},
		{"signed by an embedded trusted responder", func(o *responseOptions) { o.signer, o.embed = trusted, true }, []*x509.Certificate{trusted.cert}},
		{"delegated responder issued by a trusted responder CA", func(o *responseOptions) {
			o.signer = newResponderCert(t, other, []x509.ExtKeyUsage{x509.ExtKeyUsageOCSPSigning}, now.Add(-time.Hour), now.Add(time.Hour))
			o.embed = true
		}, []*x509.Certificate{other.cert}},
		{"thisUpdate slightly in the future", func(o *responseOptions) { o.thisUpdate = now.Add(clockSkewTolerance / 2) }, nil},
		{"nextUpdate slightly in the past", func(o *responseOptions) { o.nextUpdate = now.Add(-clockSkewTolerance / 2) }, nil},
		{"no nextUpdate", func(o *responseOptions) { o.nextUpdate = time.Time{} }, nil},
		{"revoked answer", func(o *responseOptions) { o.status = ocsp.Revoked }, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			o := validOptions(ca, client)
			tt.modify(&o)
			response, err := verifyResponse(buildResponse(t, o), client, ca.cert, tt.trusted, now)
			require.NoError(t, err)
			assert.Equal(t, o.status, response.Status)
		})
	}
}

func TestVerifyResponseRejects(t *testing.T) {
	ca := newCA(t, "CA")
	otherCA := newCA(t, "Other CA")
	client := newClient(t, ca, 4712)
	now := time.Now()
	attacker := issue(t, &x509.Certificate{Subject: pkix.Name{CommonName: "CA"}}, nil)
	trusted := issue(t, &x509.Certificate{Subject: pkix.Name{CommonName: "trusted responder"}}, nil)
	valid := func() (time.Time, time.Time) { return now.Add(-time.Hour), now.Add(time.Hour) }
	nb, na := valid()

	tests := []struct {
		name    string
		modify  func(o *responseOptions)
		trusted []*x509.Certificate
	}{
		{"forged signature without embedded certificate", func(o *responseOptions) { o.signer = attacker }, nil},
		{"forged signature with self-signed embedded certificate", func(o *responseOptions) { o.signer, o.embed = attacker, true }, nil},
		{"delegated responder without ocsp signing usage", func(o *responseOptions) {
			o.signer, o.embed = newResponderCert(t, ca, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, nb, na), true
		}, nil},
		{"expired delegated responder", func(o *responseOptions) {
			o.signer = newResponderCert(t, ca, []x509.ExtKeyUsage{x509.ExtKeyUsageOCSPSigning}, now.Add(-2*time.Hour), now.Add(-time.Hour))
			o.embed = true
		}, nil},
		{"delegated responder of another CA", func(o *responseOptions) {
			o.signer, o.embed = newResponderCert(t, otherCA, []x509.ExtKeyUsage{x509.ExtKeyUsageOCSPSigning}, nb, na), true
		}, nil},
		{"answer for another serial", func(o *responseOptions) { o.serial = big.NewInt(1) }, nil},
		{"answer for the same serial of another issuer", func(o *responseOptions) {
			o.certIDIssuer, o.signer = otherCA.cert, trusted
		}, []*x509.Certificate{trusted.cert}},
		{"trusted responder that is not configured", func(o *responseOptions) { o.signer = trusted }, nil},
		{"thisUpdate in the future", func(o *responseOptions) { o.thisUpdate = now.Add(2 * clockSkewTolerance) }, nil},
		{"nextUpdate passed", func(o *responseOptions) {
			o.thisUpdate, o.nextUpdate = now.Add(-2*time.Hour), now.Add(-2*clockSkewTolerance)
		}, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			o := validOptions(ca, client)
			tt.modify(&o)
			_, err := verifyResponse(buildResponse(t, o), client, ca.cert, tt.trusted, now)
			assert.Error(t, err)
		})
	}
}

func TestVerifyResponseRejectsGarbage(t *testing.T) {
	ca := newCA(t, "CA")
	client := newClient(t, ca, 4713)
	_, err := verifyResponse([]byte("<html>error</html>"), client, ca.cert, nil, time.Now())
	assert.Error(t, err)
}

// forgedResponder answers every request with "good" for the requested serial, signed by a key
// the attacker generated, with or without embedding the attacker's self-signed certificate.
func forgedResponder(t *testing.T, ca *keyPair, embed bool) *httptest.Server {
	attacker := issue(t, &x509.Certificate{Subject: pkix.Name{CommonName: "CA"}}, nil)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		request, err := ocsp.ParseRequest(body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		template := ocsp.Response{
			Status:       ocsp.Good,
			SerialNumber: request.SerialNumber,
			ThisUpdate:   time.Now().Add(-time.Minute),
			NextUpdate:   time.Now().Add(time.Hour),
		}
		if embed {
			template.Certificate = attacker.cert
		}
		response, err := ocsp.CreateResponse(ca.cert, attacker.cert, template, attacker.key)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/ocsp-response")
		_, _ = w.Write(response)
	}))
	t.Cleanup(server.Close)
	return server
}

func TestIsRevokedIgnoresForgedResponse(t *testing.T) {
	for _, embed := range []bool{false, true} {
		ca := newCA(t, "CA")
		server := forgedResponder(t, ca, embed)
		client := issue(t, &x509.Certificate{
			Subject:     pkix.Name{CommonName: "client"},
			ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
			OCSPServer:  []string{server.URL},
		}, ca).cert
		chains := [][]*x509.Certificate{{client, ca.cert}}

		status, err := newChecker(t, false).IsRevoked(client, chains)
		require.NoError(t, err)
		assert.False(t, status.Determined, "a forged response must not count as an answer (embed=%v)", embed)

		_, err = newChecker(t, true).IsRevoked(client, chains)
		assert.Error(t, err, "strict mode denies when only forged responses are available (embed=%v)", embed)
	}
}

func TestStaleCachedResponseIsNotUsed(t *testing.T) {
	now := time.Now()
	checker := &OCSPRevocationChecker{
		ocspConfig: &config.OCSPConfigParsed{},
		logger:     zap.NewNop(),
		now:        func() time.Time { return now },
	}
	key := "stale-cache-test"
	stale := core.RevocationStatus{
		Determined:   true,
		OcspResponse: &ocsp.Response{ThisUpdate: now.Add(-2 * time.Hour), NextUpdate: now.Add(-time.Hour)},
	}
	_, err := checker.tryGetResponseFromCache(key) // initializes the cache table
	require.Error(t, err)
	checker.responseCache().Add(key, time.Hour, stale)

	_, err = checker.tryGetResponseFromCache(key)

	assert.Error(t, err)
	assert.False(t, checker.responseCache().Exists(key), "stale entry is removed from the cache")
}

func TestEvictionTimeFollowsNextUpdate(t *testing.T) {
	now := time.Now()
	checker := &OCSPRevocationChecker{
		ocspConfig: &config.OCSPConfigParsed{DefaultCacheDurationParsed: 7 * time.Minute},
		now:        func() time.Time { return now },
	}
	assert.Equal(t, time.Hour+clockSkewTolerance, checker.calculateEvictionTime(&ocsp.Response{NextUpdate: now.Add(time.Hour)}))
	assert.Equal(t, 7*time.Minute, checker.calculateEvictionTime(&ocsp.Response{}))
}
