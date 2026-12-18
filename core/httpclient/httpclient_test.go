package httpclient

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// newServer starts a test server. Handlers that wait use release, which is closed when the test
// ends, so that no handler outlives the test.
func newServer(t *testing.T, handler func(w http.ResponseWriter, r *http.Request, release <-chan struct{})) *httptest.Server {
	release := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handler(w, r, release)
	}))
	t.Cleanup(func() {
		close(release)
		server.Close()
	})
	return server
}

// drip writes one byte every interval, count times.
func drip(w http.ResponseWriter, count int, interval time.Duration, release <-chan struct{}) {
	for i := 0; i < count; i++ {
		select {
		case <-release:
			return
		case <-time.After(interval):
		}
		_, _ = w.Write([]byte("x"))
		w.(http.Flusher).Flush()
	}
}

func TestDownloadSlowButSteadyIsNotAborted(t *testing.T) {
	// takes about 1.2s in total, much longer than the idle timeout, but data keeps arriving
	server := newServer(t, func(w http.ResponseWriter, _ *http.Request, release <-chan struct{}) {
		drip(w, 12, 100*time.Millisecond, release)
	})
	var out bytes.Buffer

	err := NewDownloader(400*time.Millisecond, 0).Download(server.URL, &out)

	require.NoError(t, err)
	assert.Equal(t, strings.Repeat("x", 12), out.String())
}

func TestDownloadStallingMidwayIsAborted(t *testing.T) {
	server := newServer(t, func(w http.ResponseWriter, _ *http.Request, release <-chan struct{}) {
		drip(w, 3, 10*time.Millisecond, release)
		<-release // then nothing more
	})
	start := time.Now()

	err := NewDownloader(300*time.Millisecond, 0).Download(server.URL, &bytes.Buffer{})

	assert.ErrorContains(t, err, "no data received")
	assert.Less(t, time.Since(start), 5*time.Second)
}

func TestDownloadWithoutResponseIsAborted(t *testing.T) {
	server := newServer(t, func(_ http.ResponseWriter, _ *http.Request, release <-chan struct{}) {
		<-release // accepts the connection but never answers
	})
	start := time.Now()

	err := NewDownloader(300*time.Millisecond, 0).Download(server.URL, &bytes.Buffer{})

	assert.Error(t, err)
	assert.Less(t, time.Since(start), 5*time.Second)
}

func TestDownloadRejectsErrorStatus(t *testing.T) {
	server := newServer(t, func(w http.ResponseWriter, _ *http.Request, _ <-chan struct{}) {
		http.Error(w, "<html>not found</html>", http.StatusNotFound)
	})
	var out bytes.Buffer

	err := NewDownloader(time.Second, 0).Download(server.URL, &out)

	assert.ErrorContains(t, err, "404")
	assert.Empty(t, out.String(), "an error page must not be written as CRL")
}

func TestDownloadMaxDurationStopsDrippingServer(t *testing.T) {
	// keeps the idle timeout from firing forever, only the maximum duration stops it
	server := newServer(t, func(w http.ResponseWriter, _ *http.Request, release <-chan struct{}) {
		drip(w, 1000, 50*time.Millisecond, release)
	})
	start := time.Now()

	err := NewDownloader(time.Second, 400*time.Millisecond).Download(server.URL, &bytes.Buffer{})

	assert.ErrorContains(t, err, "maximum duration")
	assert.Less(t, time.Since(start), 5*time.Second)
}

func TestDownloaderDefaults(t *testing.T) {
	downloader := NewDownloader(0, 0)
	assert.Equal(t, DefaultDownloadIdleTimeout, downloader.idleTimeout)
	assert.Equal(t, time.Duration(0), downloader.maxDuration, "no maximum duration by default")
}

func TestOCSPClientTotalTimeout(t *testing.T) {
	// a responder that keeps dripping data would hold an inactivity timeout open, the total timeout stops it
	server := newServer(t, func(w http.ResponseWriter, _ *http.Request, release <-chan struct{}) {
		drip(w, 1000, 50*time.Millisecond, release)
	})
	start := time.Now()

	response, err := NewOCSPClient(400 * time.Millisecond).Get(server.URL)
	if err == nil {
		_, err = ReadOCSPResponse(response)
		_ = response.Body.Close()
	}

	assert.Error(t, err)
	assert.Less(t, time.Since(start), 5*time.Second)
}

func TestOCSPClientDefaultTimeout(t *testing.T) {
	assert.Equal(t, DefaultOCSPRequestTimeout, NewOCSPClient(0).Timeout)
	assert.Equal(t, 10*time.Second, DefaultOCSPRequestTimeout)
}

func TestReadOCSPResponseLimits(t *testing.T) {
	_, err := ReadOCSPResponse(&http.Response{StatusCode: http.StatusInternalServerError, Status: "500 Internal Server Error", Body: http.NoBody})
	assert.ErrorContains(t, err, "500")

	tooLarge := &http.Response{StatusCode: http.StatusOK, Body: nopCloser{strings.NewReader(strings.Repeat("x", MaxOCSPResponseSize+1))}}
	_, err = ReadOCSPResponse(tooLarge)
	assert.ErrorContains(t, err, "larger than")
}

type nopCloser struct{ *strings.Reader }

func (nopCloser) Close() error { return nil }
