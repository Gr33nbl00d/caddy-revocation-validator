package ocsp

import (
	"bytes"
	"crypto"
	"crypto/x509"
	"fmt"
	"github.com/gr33nbl00d/caddy-revocation-validator/config"
	"github.com/gr33nbl00d/caddy-revocation-validator/core"
	"github.com/gr33nbl00d/caddy-revocation-validator/core/asn1parser"
	"github.com/gr33nbl00d/caddy-revocation-validator/core/httpclient"
	"github.com/gr33nbl00d/caddy-revocation-validator/core/utils"
	"go.uber.org/zap"
	"golang.org/x/crypto/ocsp"

	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

type OCSPRevocationChecker struct {
	ocspConfig *config.OCSPConfigParsed
	logger     *zap.Logger
	// cache holds the results of this checker only, see responseCache
	cache     *responseCache
	cacheOnce sync.Once
	// now returns the current time. Tests replace it, nil means time.Now.
	now func() time.Time
	// httpClient is created on first use from ocspConfig.RequestTimeout
	httpClient     *http.Client
	httpClientOnce sync.Once
}

func (c *OCSPRevocationChecker) currentTime() time.Time {
	if c.now != nil {
		return c.now()
	}
	return time.Now()
}

func (c *OCSPRevocationChecker) IsRevoked(clientCertificate *x509.Certificate, verifiedChains [][]*x509.Certificate) (*core.RevocationStatus, error) {
	subjectRDNSequence, err := asn1parser.ParseSubjectRDNSequence(clientCertificate)
	if err != nil {
		return nil, err
	}
	issuer, err := asn1parser.ParseIssuerRDNSequence(clientCertificate)
	if err != nil {
		return nil, err
	}
	// a certificate is identified by issuer and serial, the subject is added for readability
	cacheKey := issuer.String() + "_" + subjectRDNSequence.String() + "_" + clientCertificate.SerialNumber.String()
	cache, err := c.tryGetResponseFromCache(cacheKey)
	if err == nil {
		return cache, nil
	} else {
		c.logger.Debug("certificate not found in cache", zap.String("certificate", clientCertificate.Subject.String()), zap.Error(err))
	}

	chains := core.NewCertificateChains(verifiedChains, c.ocspConfig.TrustedResponderCerts)
	//TODO Support AIA via clientCertificate.IssuingCertificateURL
	certCandidates, err := core.FindCertificateIssuerCandidates(issuer, &clientCertificate.Extensions, clientCertificate.PublicKeyAlgorithm, chains)
	if err != nil {
		// without an issuer no OCSP request can be built, so OCSP can't decide
		c.logger.Warn("could not find issuer certificate for ocsp request", zap.String("certificate", clientCertificate.Subject.String()), zap.Error(err))
		certCandidates = nil
	}
	ocspServerList := c.filterHTTPOCSPServers(clientCertificate.OCSPServer)
	for _, ocspServer := range ocspServerList {
		for _, certCandidate := range certCandidates {
			output, err := c.executeHttpRequest(ocspServer, clientCertificate, certCandidate.Certificate)
			if err != nil {
				c.logger.Debug("ocsp server revocation query failed", zap.String("ocsp_server", ocspServer), zap.Error(err))
				continue
			}
			ocspResponse, err := verifyResponse(output, clientCertificate, certCandidate.Certificate, c.ocspConfig.TrustedResponderCerts, c.currentTime())
			if err != nil {
				c.logger.Warn("rejected ocsp server response", zap.String("ocsp_server", ocspServer), zap.Error(err))
				continue
			}
			if ocspResponse.Status != ocsp.Good && ocspResponse.Status != ocsp.Revoked {
				// "unknown" is not an answer, so try the next responder
				c.logger.Debug("ocsp server does not know the certificate", zap.String("ocsp_server", ocspServer))
				continue
			}
			revocationStatus := core.RevocationStatus{
				Revoked:      ocspResponse.Status == ocsp.Revoked,
				Determined:   true,
				OcspResponse: ocspResponse,
			}
			evictionTime := c.calculateEvictionTime(ocspResponse)
			if evictionTime > 0 {
				c.responseCache().Add(cacheKey, evictionTime, revocationStatus)
			}
			return &revocationStatus, nil
		}
	}
	if len(ocspServerList) == 0 {
		// no OCSP responder in AIA: OCSP can't decide, strict mode does not apply
		return &core.RevocationStatus{}, nil
	}
	if c.ocspConfig.OCSPAIAStrict {
		return nil, fmt.Errorf("failed to check revocation status on all ocsp servers: %v", ocspServerList)
	}
	c.logger.Warn("failed to check revocation status on all ocsp servers", zap.Strings("ocsp_servers", ocspServerList))
	return &core.RevocationStatus{}, nil
}

// calculateEvictionTime keeps a response in the cache until nextUpdate (plus the clock skew
// tolerance), or for default_cache_duration if the response has no nextUpdate.
func (c *OCSPRevocationChecker) calculateEvictionTime(response *ocsp.Response) time.Duration {
	if response.NextUpdate.IsZero() {
		return c.ocspConfig.DefaultCacheDurationParsed
	}
	return response.NextUpdate.Add(clockSkewTolerance).Sub(c.currentTime())
}

func (c *OCSPRevocationChecker) Provision(ocspConfig *config.OCSPConfigParsed, logger *zap.Logger) error {
	c.ocspConfig = ocspConfig
	c.logger = logger
	return nil
}

func (c *OCSPRevocationChecker) Cleanup() error {
	if c.cache != nil {
		c.cache.Flush()
	}

	return nil
}

func (c *OCSPRevocationChecker) executeHttpRequest(ocspServer string, clientCert *x509.Certificate, issuerCert *x509.Certificate) ([]byte, error) {
	opts := &ocsp.RequestOptions{Hash: crypto.SHA1}
	buffer, err := ocsp.CreateRequest(clientCert, issuerCert, opts)
	if err != nil {
		return nil, err
	}
	httpRequest, err := c.prepareHttpRequest(ocspServer, buffer)
	if err != nil {
		return nil, err
	}
	httpResponse, err := c.client().Do(httpRequest)
	if err != nil {
		return nil, err
	}
	defer utils.CloseWithErrorHandling(httpResponse.Body.Close)
	return httpclient.ReadOCSPResponse(httpResponse)
}

// client returns the HTTP client for OCSP requests, which aborts each request after
// request_timeout.
func (c *OCSPRevocationChecker) client() *http.Client {
	c.httpClientOnce.Do(func() {
		var timeout time.Duration
		if c.ocspConfig != nil {
			timeout = c.ocspConfig.RequestTimeout
		}
		c.httpClient = httpclient.NewOCSPClient(timeout)
	})
	return c.httpClient
}

func (c *OCSPRevocationChecker) prepareHttpRequest(ocspServer string, httpBody []byte) (*http.Request, error) {
	httpRequest, err := http.NewRequest(http.MethodPost, ocspServer, bytes.NewBuffer(httpBody))
	if err != nil {
		return nil, err
	}
	ocspUrl, err := url.Parse(ocspServer)
	if err != nil {
		return nil, err
	}
	httpRequest.Header.Add("Content-Type", "application/ocsp-request")
	httpRequest.Header.Add("Accept", "application/ocsp-response")
	httpRequest.Header.Add("host", ocspUrl.Host)
	return httpRequest, nil
}

func (c *OCSPRevocationChecker) filterHTTPOCSPServers(ocspServerList []string) []string {
	httpOcspUrls := make([]string, 0)
	for _, ocspServer := range ocspServerList {
		if strings.HasPrefix(strings.ToLower(ocspServer), "http") {
			httpOcspUrls = append(httpOcspUrls, ocspServer)
		}
	}
	return httpOcspUrls
}

// responseCache returns the cache of this checker, creating it on first use.
func (c *OCSPRevocationChecker) responseCache() *responseCache {
	c.cacheOnce.Do(func() {
		c.cache = newResponseCache(c.currentTime)
	})
	return c.cache
}

func (c *OCSPRevocationChecker) tryGetResponseFromCache(cacheKey string) (*core.RevocationStatus, error) {
	response, err := c.responseCache().Value(cacheKey)
	if err != nil {
		return nil, err
	}
	if response.OcspResponse != nil {
		if err := verifyFreshness(response.OcspResponse, c.currentTime()); err != nil {
			c.responseCache().Delete(cacheKey)
			return nil, fmt.Errorf("cached ocsp response is no longer fresh: %w", err)
		}
	}
	return &response, nil
}
