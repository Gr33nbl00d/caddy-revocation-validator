package revocation

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"github.com/gr33nbl00d/caddy-revocation-validator/config"
	"github.com/gr33nbl00d/caddy-revocation-validator/core/httpclient"
	"go.uber.org/zap"
	"os"
	"time"
)

const defaultCRLUpdateInterval = 30 * time.Minute

func ParseConfig(unmarshalledRevocationConfig *UnmarshalledRevocationConfig, logger *zap.Logger) (*ParsedRevocationConfig, error) {
	logger.Info("parsing caddy revocation validator config")
	var crlConfigParsed *config.CRLConfigParsed = nil
	var err error = nil
	if unmarshalledRevocationConfig.CRLConfig != nil {
		logger.Info("parsing crl config")
		crlConfigParsed, err = parseCRLConfig(unmarshalledRevocationConfig.CRLConfig)
		if err != nil {
			return nil, err
		}
	}

	var ocspConfigParsed *config.OCSPConfigParsed = &config.OCSPConfigParsed{
		TrustedResponderCerts:      make([]*x509.Certificate, 0),
		DefaultCacheDurationParsed: 0,
		RequestTimeout:             httpclient.DefaultOCSPRequestTimeout,
	}
	if unmarshalledRevocationConfig.OCSPConfig != nil {
		logger.Info("parsing ocsp config")
		ocspConfigParsed, err = parseOCSPConfig(unmarshalledRevocationConfig.OCSPConfig)
		if err != nil {
			return nil, err
		}
	}
	logger.Info("parsing mode")
	revocationModeParsed, err := parseMode(unmarshalledRevocationConfig)
	if err != nil {
		return nil, err
	}
	hash, err := calculateConfigHash(unmarshalledRevocationConfig.OCSPConfig, unmarshalledRevocationConfig.CRLConfig, unmarshalledRevocationConfig.Mode)
	if err != nil {
		return nil, err
	}
	parsedRevocationConfig := &ParsedRevocationConfig{revocationModeParsed, crlConfigParsed, ocspConfigParsed, hash}
	return parsedRevocationConfig, nil
}

func parseMode(cfg *UnmarshalledRevocationConfig) (config.RevocationCheckMode, error) {
	if len(cfg.Mode) > 0 {
		switch cfg.Mode {
		case "prefer_crl":
			return config.RevocationCheckModePreferCRL, nil
		case "prefer_ocsp":
			return config.RevocationCheckModePreferOCSP, nil
		case "ocsp_only":
			return config.RevocationCheckModeOCSPOnly, nil
		case "crl_only":
			return config.RevocationCheckModeCRLOnly, nil
		case "disabled":
			return config.RevocationCheckModeDisabled, nil
		default:
			return 0, fmt.Errorf("mode not recognized: %s", cfg.Mode)
		}
	} else {
		return config.RevocationCheckModePreferOCSP, nil
	}
}

func parseCDPConfig(cdpConfig *config.CDPConfig) (*config.CDPConfigParsed, error) {

	fetchModeParsed := config.CRLFetchModeActively
	if len(cdpConfig.CRLFetchMode) > 0 {
		switch cdpConfig.CRLFetchMode {
		case "fetch_actively":
			fetchModeParsed = config.CRLFetchModeActively
		case "fetch_background":
			fetchModeParsed = config.CRLFetchModeBackground
		default:
			return nil, fmt.Errorf("crl_fetch_mode not recognized: %s", cdpConfig.CRLFetchMode)
		}
	}
	return &config.CDPConfigParsed{CRLFetchModeParsed: fetchModeParsed, CRLCDPStrict: cdpConfig.CRLCDPStrict}, nil
}

func parseCRLConfig(crlConfig *config.CRLConfig) (*config.CRLConfigParsed, error) {

	var err error = nil
	signatureValidationMode, err := parseSignatureValidationMode(crlConfig)
	if err != nil {
		return nil, err
	}
	storageType, err := parseStorageType(crlConfig)
	if err != nil {
		return nil, err
	}
	updateInterval, err := parseUpdateInterval(crlConfig)
	if err != nil {
		return nil, err
	}
	trustedCrlSignatureCerts, err := parseTrustedCrlSignerCerts(crlConfig)
	if err != nil {
		return nil, err
	}

	cdpConfigParsed := &config.CDPConfigParsed{
		CRLFetchModeParsed: config.CRLFetchModeActively,
		CRLCDPStrict:       false,
	}

	if crlConfig.CDPConfig != nil {
		cdpConfigParsed, err = parseCDPConfig(crlConfig.CDPConfig)
		if err != nil {
			return nil, err
		}
	}

	retryInterval, err := parsePredefinedCRLRetryInterval(crlConfig)
	if err != nil {
		return nil, err
	}
	downloadIdleTimeout, err := parsePositiveDuration("download_idle_timeout", crlConfig.DownloadIdleTimeout, httpclient.DefaultDownloadIdleTimeout)
	if err != nil {
		return nil, err
	}
	downloadMaxDuration, err := parseNonNegativeDuration("download_max_duration", crlConfig.DownloadMaxDuration)
	if err != nil {
		return nil, err
	}
	predefinedCRLStrict := true
	if crlConfig.PredefinedCRLStrict != nil {
		predefinedCRLStrict = *crlConfig.PredefinedCRLStrict
	}

	crlConfigParsed := &config.CRLConfigParsed{
		SignatureValidationModeParsed: signatureValidationMode,
		StorageTypeParsed:             storageType,
		TrustedSignatureCerts:         trustedCrlSignatureCerts,
		UpdateIntervalParsed:          updateInterval,
		CDPConfigParsed:               cdpConfigParsed,
		WorkDir:                       crlConfig.WorkDir,
		CRLUrls:                       crlConfig.CRLUrls,
		CRLFiles:                      crlConfig.CRLFiles,
		PredefinedCRLStrict:           predefinedCRLStrict,
		PredefinedCRLRetryInterval:    retryInterval,
		DownloadIdleTimeout:           downloadIdleTimeout,
		DownloadMaxDuration:           downloadMaxDuration,
	}
	return crlConfigParsed, nil
}

const defaultPredefinedCRLRetryInterval = 10 * time.Second

func parsePredefinedCRLRetryInterval(crlConfig *config.CRLConfig) (time.Duration, error) {
	if len(crlConfig.PredefinedCRLRetryInterval) == 0 {
		return defaultPredefinedCRLRetryInterval, nil
	}
	interval, err := time.ParseDuration(crlConfig.PredefinedCRLRetryInterval)
	if err != nil {
		return 0, fmt.Errorf("predefined_crl_retry_interval not recognized: %w", err)
	}
	if interval <= 0 {
		return 0, fmt.Errorf("predefined_crl_retry_interval must be positive: %s", crlConfig.PredefinedCRLRetryInterval)
	}
	return interval, nil
}

func calculateConfigHash(ocspConfig *config.OCSPConfig, crlConfig *config.CRLConfig, mode string) (string, error) {
	ocspHash, err := calculateOcspConfigHash(ocspConfig)
	if err != nil {
		return "", err
	}

	crlHash, err := calculateCrlConfigHash(crlConfig)
	if err != nil {
		return "", err
	}
	hash := sha256.New()
	_, err = hash.Write([]byte(mode))
	if err != nil {
		return "", err
	}
	_, err = hash.Write([]byte(crlHash))
	if err != nil {
		return "", err
	}

	_, err = hash.Write([]byte(ocspHash))
	if err != nil {
		return "", err
	}
	sum := hash.Sum(nil)
	return hex.EncodeToString(sum), nil
}
func calculateCrlConfigHash(cfg *config.CRLConfig) (string, error) {
	jsonData, err := json.Marshal(cfg)
	if err != nil {
		return "", err
	}
	hash := sha256.New()
	_, err = hash.Write(jsonData)
	if err != nil {
		return "", err
	}
	sum := hash.Sum(nil)
	return hex.EncodeToString(sum), nil
}

func calculateOcspConfigHash(cfg *config.OCSPConfig) (string, error) {
	jsonData, err := json.Marshal(cfg)
	if err != nil {
		return "", err
	}
	hash := sha256.New()
	_, err = hash.Write(jsonData)
	if err != nil {
		return "", err
	}
	sum := hash.Sum(nil)
	return hex.EncodeToString(sum), nil
}

func parseOCSPConfig(ocspConfig *config.OCSPConfig) (*config.OCSPConfigParsed, error) {

	defaultCacheDuration, err := parseDefaultCacheDuration(ocspConfig)
	if err != nil {
		return nil, err
	}
	trustedResponderCerts, err := parseTrustedOcspResponderCerts(ocspConfig)
	if err != nil {
		return nil, err
	}
	requestTimeout, err := parsePositiveDuration("request_timeout", ocspConfig.RequestTimeout, httpclient.DefaultOCSPRequestTimeout)
	if err != nil {
		return nil, err
	}
	return &config.OCSPConfigParsed{
		TrustedResponderCerts:      trustedResponderCerts,
		DefaultCacheDurationParsed: defaultCacheDuration,
		OCSPAIAStrict:              ocspConfig.OCSPAIAStrict,
		RequestTimeout:             requestTimeout,
	}, nil
}

// parsePositiveDuration parses value as a duration that must be positive; empty means defaultValue.
func parsePositiveDuration(name string, value string, defaultValue time.Duration) (time.Duration, error) {
	if len(value) == 0 {
		return defaultValue, nil
	}
	duration, err := time.ParseDuration(value)
	if err != nil {
		return 0, fmt.Errorf("%s not recognized: %w", name, err)
	}
	if duration <= 0 {
		return 0, fmt.Errorf("%s must be positive: %s", name, value)
	}
	return duration, nil
}

// parseNonNegativeDuration parses value as a duration that must not be negative; empty means 0.
func parseNonNegativeDuration(name string, value string) (time.Duration, error) {
	if len(value) == 0 {
		return 0, nil
	}
	duration, err := time.ParseDuration(value)
	if err != nil {
		return 0, fmt.Errorf("%s not recognized: %w", name, err)
	}
	if duration < 0 {
		return 0, fmt.Errorf("%s must not be negative: %s", name, value)
	}
	return duration, nil
}

func parseTrustedOcspResponderCerts(ocspConfig *config.OCSPConfig) ([]*x509.Certificate, error) {
	trustedResponderCerts := make([]*x509.Certificate, 0)
	for _, certFile := range ocspConfig.TrustedResponderCertsFiles {
		certificates, err := parseCertsFromFile(certFile)
		if err != nil {
			return nil, err
		}
		trustedResponderCerts = append(trustedResponderCerts, certificates...)
	}
	return trustedResponderCerts, nil
}

func parseDefaultCacheDuration(ocspConfig *config.OCSPConfig) (time.Duration, error) {
	if len(ocspConfig.DefaultCacheDuration) > 0 {
		return time.ParseDuration(ocspConfig.DefaultCacheDuration)
	} else {
		return time.Duration(0), nil
	}
}

func parseTrustedCrlSignerCerts(crlConfig *config.CRLConfig) ([]*x509.Certificate, error) {
	trustedSignatureCerts := make([]*x509.Certificate, 0)
	for _, certFile := range crlConfig.TrustedSignatureCertsFiles {
		certificates, err := parseCertsFromFile(certFile)
		if err != nil {
			return nil, err
		}
		trustedSignatureCerts = append(trustedSignatureCerts, certificates...)
	}
	return trustedSignatureCerts, nil
}

// parseCertsFromFile reads the certificates of a PEM or DER encoded file.
//
// A PEM file may contain several certificates (a bundle), and all of them are returned. Other
// PEM blocks, such as private keys, are skipped. A file without PEM blocks is parsed as a single
// DER encoded certificate.
func parseCertsFromFile(certFile string) ([]*x509.Certificate, error) {
	certBytes, err := os.ReadFile(certFile)
	if err != nil {
		return nil, fmt.Errorf("could not read certificate file %s: %w", certFile, err)
	}
	if !bytes.Contains(certBytes, []byte("-----BEGIN")) {
		certificate, err := x509.ParseCertificate(certBytes)
		if err != nil {
			return nil, fmt.Errorf("could not parse DER certificate from file %s: %w", certFile, err)
		}
		return []*x509.Certificate{certificate}, nil
	}

	var certificates []*x509.Certificate
	rest := certBytes
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		certificate, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("could not parse certificate %d from file %s: %w", len(certificates)+1, certFile, err)
		}
		certificates = append(certificates, certificate)
	}
	if len(certificates) == 0 {
		return nil, fmt.Errorf("no CERTIFICATE pem block found in %s", certFile)
	}
	return certificates, nil
}

func parseSignatureValidationMode(crlCfg *config.CRLConfig) (config.SignatureValidationMode, error) {
	if len(crlCfg.SignatureValidationMode) > 0 {
		switch crlCfg.SignatureValidationMode {
		case "none":
			return config.SignatureValidationModeNone, nil
		case "verify_log":
			return config.SignatureValidationModeVerifyLog, nil
		case "verify":
			return config.SignatureValidationModeVerify, nil
		default:
			return 0, fmt.Errorf("signature_validation_mode not recognized: %s", crlCfg.SignatureValidationMode)
		}
	} else {
		return config.SignatureValidationModeVerify, nil
	}
}

func parseStorageType(crlCfg *config.CRLConfig) (config.StorageType, error) {
	if len(crlCfg.StorageType) > 0 {
		switch crlCfg.StorageType {
		case "memory":
			return config.Memory, nil
		case "disk":
			return config.Disk, nil
		default:
			return 0, fmt.Errorf("storage_type not recognized: %s", crlCfg.StorageType)
		}
	} else {
		return config.Disk, nil
	}
}

func parseUpdateInterval(config *config.CRLConfig) (time.Duration, error) {
	if len(config.UpdateInterval) > 0 {
		duration, err := time.ParseDuration(config.UpdateInterval)
		if err != nil {
			return 0, err
		}
		return duration, nil
	} else {
		return defaultCRLUpdateInterval, nil
	}
}
