package ocsp

import (
	"crypto/x509"

	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ocsp"
)

// fixedResponder answers every request with status and body.
func fixedResponder(t *testing.T, status int, body []byte, requests *int32) string {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		atomic.AddInt32(requests, 1)
		w.WriteHeader(status)
		_, _ = w.Write(body)
	}))
	t.Cleanup(server.Close)
	return server.URL
}

func TestUnusableResponsesFallBackToNextResponder(t *testing.T) {
	tests := []struct {
		name   string
		status int
		body   []byte
	}{
		{"html page with status 200", http.StatusOK, []byte("<html>maintenance</html>")},
		{"http error", http.StatusInternalServerError, []byte("error")},
		{"ocsp tryLater", http.StatusOK, ocsp.TryLaterErrorResponse},
		{"ocsp internalError", http.StatusOK, ocsp.InternalErrorErrorResponse},
		{"ocsp unauthorized", http.StatusOK, ocsp.UnauthorizedErrorResponse},
		{"empty body", http.StatusOK, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			pki := newTestPKI(t)
			var badRequests int32
			bad := fixedResponder(t, tt.status, tt.body, &badRequests)
			good := pki.newResponder(t, ocsp.Good)
			cert := pki.newClientCert(t, bad, good.URL)

			status, err := newChecker(t, true).IsRevoked(cert, [][]*x509.Certificate{{cert, pki.caCert}})

			require.NoError(t, err)
			assert.True(t, status.Determined, "the second responder answers")
			assert.Equal(t, int32(1), atomic.LoadInt32(&badRequests))
		})
	}
}

func TestOnlyUnusableResponses(t *testing.T) {
	pki := newTestPKI(t)
	var requests int32
	cert := pki.newClientCert(t, fixedResponder(t, http.StatusOK, ocsp.TryLaterErrorResponse, &requests))
	chains := [][]*x509.Certificate{{cert, pki.caCert}}

	status, err := newChecker(t, false).IsRevoked(cert, chains)
	require.NoError(t, err)
	assert.False(t, status.Determined)

	_, err = newChecker(t, true).IsRevoked(cert, chains)
	assert.Error(t, err, "ocsp_aia_strict denies")
}

func TestIssuerNotInChain(t *testing.T) {
	pki := newTestPKI(t)
	responder := pki.newResponder(t, ocsp.Good)
	cert := pki.newClientCert(t, responder.URL)
	chainsWithoutIssuer := [][]*x509.Certificate{{cert}}

	status, err := newChecker(t, false).IsRevoked(cert, chainsWithoutIssuer)
	require.NoError(t, err)
	assert.False(t, status.Determined, "without the issuer no OCSP request can be built")

	_, err = newChecker(t, true).IsRevoked(cert, chainsWithoutIssuer)
	assert.Error(t, err, "strict mode denies, an OCSP server is defined but couldn't be asked")
}

func TestOnlyNonHTTPResponders(t *testing.T) {
	pki := newTestPKI(t)
	cert := pki.newClientCert(t, "ldap://ocsp.example", "ftp://ocsp.example")

	status, err := newChecker(t, true).IsRevoked(cert, [][]*x509.Certificate{{cert, pki.caCert}})

	require.NoError(t, err, "non-HTTP responders are ignored, so strict mode doesn't apply")
	assert.False(t, status.Determined)
}

func TestRevokedAnswerFromFirstResponderWins(t *testing.T) {
	pki := newTestPKI(t)
	revoked := pki.newResponder(t, ocsp.Revoked)
	var goodRequests int32
	good := fixedResponder(t, http.StatusOK, nil, &goodRequests)
	cert := pki.newClientCert(t, revoked.URL, good)

	status, err := newChecker(t, false).IsRevoked(cert, [][]*x509.Certificate{{cert, pki.caCert}})

	require.NoError(t, err)
	assert.True(t, status.Revoked)
	assert.Equal(t, int32(0), atomic.LoadInt32(&goodRequests), "a definite answer stops asking further responders")
}

func TestResponseForCertificateOfOtherCA(t *testing.T) {
	// a responder that answers with a valid "good" for the requested serial, but for and signed
	// by another CA
	pki := newTestPKI(t)
	other := newCA(t, "Other CA")
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		request, err := ocsp.ParseRequest(body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		o := validOptions(other, &x509.Certificate{SerialNumber: request.SerialNumber})
		_, _ = w.Write(buildResponse(t, o))
	}))
	t.Cleanup(server.Close)
	cert := pki.newClientCert(t, server.URL)

	status, err := newChecker(t, false).IsRevoked(cert, [][]*x509.Certificate{{cert, pki.caCert}})

	require.NoError(t, err)
	assert.False(t, status.Determined)
}
