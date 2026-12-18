package revocation

import (
	"crypto/x509"
	"errors"

	"github.com/caddyserver/caddy/v2"
	"github.com/gr33nbl00d/caddy-revocation-validator/config"
	"github.com/gr33nbl00d/caddy-revocation-validator/core"
	"github.com/gr33nbl00d/caddy-revocation-validator/crl"
	"github.com/gr33nbl00d/caddy-revocation-validator/ocsp"
	"go.uber.org/zap"
)

// revocationMethod is one way of checking revocation (OCSP or CRL).
//
// IsRevoked returns an error when the method must deny the connection on its own, which is the
// case for the strict modes (ocsp_aia_strict, crl_cdp_strict). Otherwise it returns a status
// that is revoked, good or undetermined (see core.RevocationStatus).
type revocationMethod interface {
	IsRevoked(clientCertificate *x509.Certificate, verifiedChains [][]*x509.Certificate) (*core.RevocationStatus, error)
	Cleanup() error
}

type RevocationChecker struct {
	RevocationConfig      *ParsedRevocationConfig
	logger                *zap.Logger
	crlRevocationChecker  revocationMethod
	ocspRevocationChecker revocationMethod
}

func (c *RevocationChecker) Provision(ctx caddy.Context, logger *zap.Logger, revocationConfig *ParsedRevocationConfig) error {
	c.RevocationConfig = revocationConfig
	c.logger = logger

	if c.RevocationConfig.IsCRLCheckingEnabled() {
		logger.Info("crl checking was enabled start CRL provisioning")
		crlChecker := &crl.CRLRevocationChecker{}
		err := crlChecker.Provision(revocationConfig.CRLConfigParsed, logger, revocationConfig.ConfigHash)
		if err != nil {
			// close what was opened so far, e.g. leveldb stores, so that a retry with the same
			// config can open them again
			if cleanupErr := crlChecker.Cleanup(); cleanupErr != nil {
				logger.Warn("cleanup after failed crl provisioning failed", zap.Error(cleanupErr))
			}
			return err
		}
		c.crlRevocationChecker = crlChecker
	}
	logger.Info("start ocsp provisioning")
	ocspChecker := &ocsp.OCSPRevocationChecker{}
	err := ocspChecker.Provision(revocationConfig.OCSOConfigParsed, logger)
	if err != nil {
		return err
	}
	c.ocspRevocationChecker = ocspChecker
	return nil
}

// methodsInOrder returns the revocation methods to try, preferred method first.
func (c *RevocationChecker) methodsInOrder() []revocationMethod {
	switch c.RevocationConfig.ModeParsed {
	case config.RevocationCheckModePreferOCSP:
		return []revocationMethod{c.ocspRevocationChecker, c.crlRevocationChecker}
	case config.RevocationCheckModePreferCRL:
		return []revocationMethod{c.crlRevocationChecker, c.ocspRevocationChecker}
	case config.RevocationCheckModeOCSPOnly:
		return []revocationMethod{c.ocspRevocationChecker}
	case config.RevocationCheckModeCRLOnly:
		return []revocationMethod{c.crlRevocationChecker}
	default:
		return nil
	}
}

// VerifyClientCertificate checks the leaf certificate with the configured methods in order of
// preference. The first method with a definite answer (good or revoked) decides. If a method
// can't decide, the next one is tried. A method in strict mode that can't decide returns an
// error, which denies the connection without trying the next method.
func (c *RevocationChecker) VerifyClientCertificate(_ [][]byte, verifiedChains [][]*x509.Certificate) error {
	if len(verifiedChains) == 0 || len(verifiedChains[0]) == 0 {
		return nil
	}
	clientCertificate := verifiedChains[0][0]
	methods := c.methodsInOrder()
	for _, method := range methods {
		if method == nil {
			continue
		}
		status, err := method.IsRevoked(clientCertificate, verifiedChains)
		if err != nil {
			return err
		}
		if status.Revoked {
			return errors.New("client certificate was revoked")
		}
		if status.Determined {
			return nil
		}
	}
	if len(methods) > 0 && c.logger != nil {
		c.logger.Warn("revocation status of client certificate could not be determined, connection is allowed",
			zap.String("subject", clientCertificate.Subject.String()),
			zap.String("serial", clientCertificate.SerialNumber.String()))
	}
	return nil
}

func (c *RevocationChecker) Cleanup() error {
	if c.crlRevocationChecker != nil {
		err := c.crlRevocationChecker.Cleanup()
		if err != nil {
			return err
		}
	}
	if c.ocspRevocationChecker != nil {
		return c.ocspRevocationChecker.Cleanup()
	}
	return nil
}
