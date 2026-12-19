package revocation

import (
	"strconv"

	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/gr33nbl00d/caddy-revocation-validator/config"
)

func parseConfigFromCaddyfile(d *caddyfile.Dispenser) (*UnmarshalledRevocationConfig, error) {
	// initialize structs
	crlConfig := config.CRLConfig{
		CDPConfig:                  &config.CDPConfig{},
		CRLUrls:                    []string{},
		CRLFiles:                   []string{},
		TrustedSignatureCertsFiles: []string{},
	}
	ocspConfig := config.OCSPConfig{
		TrustedResponderCertsFiles: []string{},
	}
	certRevocationValidatorConfig := UnmarshalledRevocationConfig{
		OCSPConfig: &ocspConfig,
		CRLConfig:  &crlConfig,
	}

	for d.Next() {
		for nesting := d.Nesting(); d.NextBlock(nesting); {
			key := d.Val()
			validatorConfig, err, done := parseConfigEntryFromCaddyfile(d, key, &certRevocationValidatorConfig)
			if done {
				return validatorConfig, err
			}
		}
	}
	return &certRevocationValidatorConfig, nil
}

func parseConfigEntryFromCaddyfile(d *caddyfile.Dispenser, key string, certRevocationValidatorConfig *UnmarshalledRevocationConfig) (*UnmarshalledRevocationConfig, error, bool) {
	switch key {
	case "mode":
		if !d.NextArg() {
			return nil, d.ArgErr(), true
		}
		certRevocationValidatorConfig.Mode = d.Val()
	case "crl_config":
		crlConfig, err := parseCaddyfileCRLConfig(d)
		if err != nil {
			return nil, err, true
		}
		certRevocationValidatorConfig.CRLConfig = crlConfig
	case "ocsp_config":
		ocspConfig, err := parseCaddyfileOCSPConfig(d)
		if err != nil {
			return nil, err, true
		}
		certRevocationValidatorConfig.OCSPConfig = ocspConfig
	default:
		return nil, d.Errf("unknown subdirective for the revocation verifier: %s", key), true
	}
	return nil, nil, false
}

func parseCaddyfileOCSPConfig(d *caddyfile.Dispenser) (*config.OCSPConfig, error) {
	ocspConfig := config.OCSPConfig{}
	for nesting := d.Nesting(); d.NextBlock(nesting); {
		switch d.Val() {
		case "default_cache_duration":
			if !d.NextArg() {
				return nil, d.ArgErr()
			}
			ocspConfig.DefaultCacheDuration = d.Val()
		case "trusted_responder_cert_file":
			if !d.NextArg() {
				return nil, d.ArgErr()
			}
			ocspConfig.TrustedResponderCertsFiles = append(ocspConfig.TrustedResponderCertsFiles, d.Val())
		case "ocsp_aia_strict":
			if !d.NextArg() {
				return nil, d.ArgErr()
			}
			strict, err := strconv.ParseBool(d.Val())
			if err != nil {
				return nil, d.Errf("invalid value for ocsp_aia_strict, expected true or false: %s", d.Val())
			}
			ocspConfig.OCSPAIAStrict = strict
		case "request_timeout":
			if !d.NextArg() {
				return nil, d.ArgErr()
			}
			ocspConfig.RequestTimeout = d.Val()
		default:
			return nil, d.Errf("unknown subdirective for the ocsp config in the revocation verifier: %s", d.Val())
		}
	}
	return &ocspConfig, nil
}

func parseCaddyfileCRLConfig(d *caddyfile.Dispenser) (*config.CRLConfig, error) {
	crlConfig := config.CRLConfig{}
	for nesting := d.Nesting(); d.NextBlock(nesting); {
		if err := parseCaddyfileCRLConfigEntry(d, &crlConfig); err != nil {
			return nil, err
		}
	}
	return &crlConfig, nil
}

// parseCaddyfileCRLConfigEntry parses the option at the dispenser's position into crlConfig.
func parseCaddyfileCRLConfigEntry(d *caddyfile.Dispenser, crlConfig *config.CRLConfig) error {
	// options with one value
	single := map[string]*string{
		"work_dir":                      &crlConfig.WorkDir,
		"storage_type":                  &crlConfig.StorageType,
		"update_interval":               &crlConfig.UpdateInterval,
		"signature_validation_mode":     &crlConfig.SignatureValidationMode,
		"predefined_crl_retry_interval": &crlConfig.PredefinedCRLRetryInterval,
		"download_idle_timeout":         &crlConfig.DownloadIdleTimeout,
		"download_max_duration":         &crlConfig.DownloadMaxDuration,
	}
	// options that can be repeated, each adds one value to a list
	repeated := map[string]*[]string{
		"crl_url":                     &crlConfig.CRLUrls,
		"crl_file":                    &crlConfig.CRLFiles,
		"trusted_signature_cert_file": &crlConfig.TrustedSignatureCertsFiles,
	}

	option := d.Val()
	if option == "cdp_config" {
		cdpConfig, err := parseCaddyfileCRLCDPConfig(d)
		if err != nil {
			return err
		}
		crlConfig.CDPConfig = cdpConfig
		return nil
	}
	target, isSingle := single[option]
	list, isRepeated := repeated[option]
	if !isSingle && !isRepeated && option != "predefined_crl_strict" {
		return d.Errf("unknown subdirective for the crl config in the revocation verifier: %s", option)
	}
	if !d.NextArg() {
		return d.ArgErr()
	}
	switch {
	case isSingle:
		*target = d.Val()
	case isRepeated:
		*list = append(*list, d.Val())
	default:
		strict, err := strconv.ParseBool(d.Val())
		if err != nil {
			return d.Errf("invalid value for predefined_crl_strict, expected true or false: %s", d.Val())
		}
		crlConfig.PredefinedCRLStrict = &strict
	}
	return nil
}

func parseCaddyfileCRLCDPConfig(d *caddyfile.Dispenser) (*config.CDPConfig, error) {
	cdpConfig := config.CDPConfig{}
	for nesting := d.Nesting(); d.NextBlock(nesting); {
		switch d.Val() {
		case "crl_fetch_mode":
			if !d.NextArg() {
				return nil, d.ArgErr()
			}
			cdpConfig.CRLFetchMode = d.Val()
		case "crl_cdp_strict":
			if !d.NextArg() {
				return nil, d.ArgErr()
			}

			b, err := strconv.ParseBool(d.Val())
			if err != nil {
				return nil, d.Errf("invalid value for crl_cdp_strict, expected true or false: %s", d.Val())
			}
			cdpConfig.CRLCDPStrict = b
		default:
			return nil, d.Errf("unknown subdirective for the cdp config in the revocation verifier: %s", d.Val())
		}
	}
	return &cdpConfig, nil
}
