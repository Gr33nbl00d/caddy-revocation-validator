// Package httpclient provides the HTTP clients for CRL downloads and OCSP requests.
//
// CRL downloads use an inactivity timeout: a download that keeps receiving data continues as
// long as it needs (CRLs can be large and links slow), but it is aborted once nothing has
// happened for the idle timeout, whether while connecting, while waiting for the response or
// between two reads of the body. An optional maximum duration caps the whole download.
//
// OCSP requests run inside the TLS handshake and their responses are small, so they use a
// total timeout per request instead.
package httpclient

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"sync/atomic"
	"time"
)

const (
	// DefaultDownloadIdleTimeout is used when no download_idle_timeout is configured.
	DefaultDownloadIdleTimeout = 60 * time.Second
	// DefaultOCSPRequestTimeout is used when no request_timeout is configured.
	DefaultOCSPRequestTimeout = 10 * time.Second
	// MaxOCSPResponseSize limits how much of an OCSP response is read into memory.
	MaxOCSPResponseSize = 1 << 20
)

// newTransport returns a transport whose connect, TLS handshake and response header phases
// each fail after timeout.
func newTransport(timeout time.Duration) *http.Transport {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.DialContext = (&net.Dialer{Timeout: timeout, KeepAlive: 30 * time.Second}).DialContext
	transport.TLSHandshakeTimeout = timeout
	transport.ResponseHeaderTimeout = timeout
	return transport
}

// Downloader downloads CRLs with an inactivity timeout.
type Downloader struct {
	client      *http.Client
	idleTimeout time.Duration
	maxDuration time.Duration
}

// NewDownloader returns a Downloader. idleTimeout <= 0 means DefaultDownloadIdleTimeout,
// maxDuration <= 0 means no limit for the whole download.
func NewDownloader(idleTimeout, maxDuration time.Duration) *Downloader {
	if idleTimeout <= 0 {
		idleTimeout = DefaultDownloadIdleTimeout
	}
	return &Downloader{
		client:      &http.Client{Transport: newTransport(idleTimeout)},
		idleTimeout: idleTimeout,
		maxDuration: maxDuration,
	}
}

// Download writes the body of a GET request to url into w. It fails for any status other than
// 200, when nothing was received for the idle timeout, and when the maximum duration (if set)
// is exceeded.
func (d *Downloader) Download(url string, w io.Writer) error {
	var ctx context.Context
	var cancel context.CancelFunc
	if d.maxDuration > 0 {
		ctx, cancel = context.WithTimeout(context.Background(), d.maxDuration)
	} else {
		ctx, cancel = context.WithCancel(context.Background())
	}
	defer cancel()

	request, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	response, err := d.client.Do(request)
	if err != nil {
		return d.describe(ctx, err, false)
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("unexpected http status %s from %s", response.Status, url)
	}

	var idleExpired atomic.Bool
	timer := time.AfterFunc(d.idleTimeout, func() {
		idleExpired.Store(true)
		cancel()
	})
	defer timer.Stop()
	_, err = io.Copy(w, &progressReader{reader: response.Body, onProgress: func() { timer.Reset(d.idleTimeout) }})
	if err != nil {
		return d.describe(ctx, err, idleExpired.Load())
	}
	return nil
}

func (d *Downloader) describe(ctx context.Context, err error, idleExpired bool) error {
	switch {
	case idleExpired:
		return fmt.Errorf("download aborted, no data received for %v: %w", d.idleTimeout, err)
	case errors.Is(ctx.Err(), context.DeadlineExceeded):
		return fmt.Errorf("download aborted, it took longer than the maximum duration of %v: %w", d.maxDuration, err)
	default:
		return err
	}
}

// progressReader calls onProgress whenever data was read.
type progressReader struct {
	reader     io.Reader
	onProgress func()
}

func (p *progressReader) Read(buffer []byte) (int, error) {
	n, err := p.reader.Read(buffer)
	if n > 0 {
		p.onProgress()
	}
	return n, err
}

// NewOCSPClient returns a client for OCSP requests that aborts each request, including
// connecting and reading the response, after timeout. timeout <= 0 means
// DefaultOCSPRequestTimeout.
func NewOCSPClient(timeout time.Duration) *http.Client {
	if timeout <= 0 {
		timeout = DefaultOCSPRequestTimeout
	}
	return &http.Client{Transport: newTransport(timeout), Timeout: timeout}
}

// ReadOCSPResponse reads an OCSP response body. It fails for any status other than 200 and for
// responses larger than MaxOCSPResponseSize.
func ReadOCSPResponse(response *http.Response) ([]byte, error) {
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("unexpected http status %s", response.Status)
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, MaxOCSPResponseSize+1))
	if err != nil {
		return nil, err
	}
	if len(body) > MaxOCSPResponseSize {
		return nil, fmt.Errorf("ocsp response is larger than %d bytes", MaxOCSPResponseSize)
	}
	return body, nil
}
