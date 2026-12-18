package ocsp

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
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

func TestResponseCacheExpiry(t *testing.T) {
	now := time.Now()
	cache := newResponseCache(func() time.Time { return now })
	cache.Add("key", time.Minute, core.RevocationStatus{Determined: true})

	status, err := cache.Value("key")
	require.NoError(t, err)
	assert.True(t, status.Determined)

	now = now.Add(time.Minute)
	_, err = cache.Value("key")
	assert.ErrorIs(t, err, errNotCached, "expired entries are not returned")
	assert.Equal(t, 0, cache.Len(), "and removed")
}

func TestResponseCachePrunesExpiredEntries(t *testing.T) {
	now := time.Now()
	cache := newResponseCache(func() time.Time { return now })
	cache.Add("old", time.Second, core.RevocationStatus{})
	now = now.Add(pruneInterval)

	cache.Add("new", time.Hour, core.RevocationStatus{})

	assert.Equal(t, 1, cache.Len(), "expired entries are removed without being looked up")
	assert.True(t, cache.Exists("new"))
}

func TestResponseCacheFlushAndDelete(t *testing.T) {
	cache := newResponseCache(time.Now)
	cache.Add("a", time.Hour, core.RevocationStatus{})
	cache.Add("b", time.Hour, core.RevocationStatus{})
	cache.Delete("a")
	assert.False(t, cache.Exists("a"))
	assert.True(t, cache.Exists("b"))
	cache.Flush()
	assert.Equal(t, 0, cache.Len())
}

// trustedResponder answers every request with "good", signed directly by responder, which
// is only valid for checkers that list responder in trusted_responder_certs_files.
func trustedResponder(t *testing.T, ca, responder *keyPair, requests *int32) *httptest.Server {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(requests, 1)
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
		response, err := ocsp.CreateResponse(ca.cert, responder.cert, ocsp.Response{
			Status:       ocsp.Good,
			SerialNumber: request.SerialNumber,
			ThisUpdate:   time.Now().Add(-time.Minute),
			NextUpdate:   time.Now().Add(time.Hour),
		}, responder.key)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		_, _ = w.Write(response)
	}))
	t.Cleanup(server.Close)
	return server
}

func checkerWithTrust(t *testing.T, trusted ...*x509.Certificate) *OCSPRevocationChecker {
	checker := &OCSPRevocationChecker{}
	require.NoError(t, checker.Provision(&config.OCSPConfigParsed{TrustedResponderCerts: trusted}, zap.NewNop()))
	return checker
}

func TestConfigurationsDoNotShareCachedAnswers(t *testing.T) {
	ca := newCA(t, "CA")
	responder := issue(t, &x509.Certificate{Subject: pkix.Name{CommonName: "trusted responder"}}, nil)
	var requests int32
	server := trustedResponder(t, ca, responder, &requests)
	client := issue(t, &x509.Certificate{Subject: pkix.Name{CommonName: "client"}, OCSPServer: []string{server.URL}}, ca).cert
	chains := [][]*x509.Certificate{{client, ca.cert}}

	trusting := checkerWithTrust(t, responder.cert)
	notTrusting := checkerWithTrust(t)

	status, err := trusting.IsRevoked(client, chains)
	require.NoError(t, err)
	require.True(t, status.Determined, "valid for the configuration that trusts the responder")

	status, err = notTrusting.IsRevoked(client, chains)
	require.NoError(t, err)
	assert.False(t, status.Determined, "the other configuration must not reuse an answer it would reject itself")
	assert.Equal(t, int32(2), atomic.LoadInt32(&requests), "the other configuration asked the responder itself")
}

func TestCleanupOnlyFlushesOwnCache(t *testing.T) {
	ca := newCA(t, "CA")
	responder := issue(t, &x509.Certificate{Subject: pkix.Name{CommonName: "trusted responder"}}, nil)
	var requests int32
	server := trustedResponder(t, ca, responder, &requests)
	client := issue(t, &x509.Certificate{Subject: pkix.Name{CommonName: "client"}, OCSPServer: []string{server.URL}}, ca).cert
	chains := [][]*x509.Certificate{{client, ca.cert}}
	a, b := checkerWithTrust(t, responder.cert), checkerWithTrust(t, responder.cert)

	_, err := a.IsRevoked(client, chains)
	require.NoError(t, err)
	_, err = b.IsRevoked(client, chains)
	require.NoError(t, err)
	require.Equal(t, int32(2), atomic.LoadInt32(&requests))

	require.NoError(t, a.Cleanup())
	_, err = b.IsRevoked(client, chains)
	require.NoError(t, err)

	assert.Equal(t, int32(2), atomic.LoadInt32(&requests), "b still answers from its own cache")
}
