package revocation

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/gr33nbl00d/caddy-revocation-validator/config"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
)

func TestParseConfigRejectsInvalidValues(t *testing.T) {
	tests := []struct {
		name    string
		config  UnmarshalledRevocationConfig
		message string
	}{
		{"mode", UnmarshalledRevocationConfig{Mode: "prefer_osp"}, "mode not recognized"},
		{"storage_type", UnmarshalledRevocationConfig{CRLConfig: &config.CRLConfig{StorageType: "cloud"}}, "storage_type not recognized"},
		{"signature_validation_mode", UnmarshalledRevocationConfig{CRLConfig: &config.CRLConfig{SignatureValidationMode: "maybe"}}, "signature_validation_mode not recognized"},
		{"crl_fetch_mode", UnmarshalledRevocationConfig{CRLConfig: &config.CRLConfig{CDPConfig: &config.CDPConfig{CRLFetchMode: "fetch_lazily"}}}, "crl_fetch_mode not recognized"},
		{"update_interval", UnmarshalledRevocationConfig{CRLConfig: &config.CRLConfig{UpdateInterval: "often"}}, "invalid duration"},
		{"default_cache_duration", UnmarshalledRevocationConfig{OCSPConfig: &config.OCSPConfig{DefaultCacheDuration: "long"}}, "invalid duration"},
		{"trusted_signature_certs_files", UnmarshalledRevocationConfig{CRLConfig: &config.CRLConfig{TrustedSignatureCertsFiles: []string{"missing.pem"}}}, "missing.pem"},
		{"trusted_responder_certs_files", UnmarshalledRevocationConfig{OCSPConfig: &config.OCSPConfig{TrustedResponderCertsFiles: []string{"missing.pem"}}}, "missing.pem"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := ParseConfig(&tt.config, zap.NewNop())
			assert.ErrorContains(t, err, tt.message)
		})
	}
}

func TestParseConfigDefaults(t *testing.T) {
	parsed, err := ParseConfig(&UnmarshalledRevocationConfig{CRLConfig: &config.CRLConfig{}, OCSPConfig: &config.OCSPConfig{}}, zap.NewNop())
	require.NoError(t, err)

	assert.Equal(t, config.RevocationCheckModePreferOCSP, parsed.ModeParsed)
	crl := parsed.CRLConfigParsed
	assert.Equal(t, config.Disk, crl.StorageTypeParsed)
	assert.Equal(t, config.SignatureValidationModeVerify, crl.SignatureValidationModeParsed)
	assert.Equal(t, 30*time.Minute, crl.UpdateIntervalParsed)
	assert.Equal(t, config.CRLFetchModeActively, crl.CDPConfigParsed.CRLFetchModeParsed)
	assert.False(t, crl.CDPConfigParsed.CRLCDPStrict)
	assert.Equal(t, time.Duration(0), parsed.OCSOConfigParsed.DefaultCacheDurationParsed)
	assert.False(t, parsed.OCSOConfigParsed.OCSPAIAStrict)
}

func TestParseConfigAllValues(t *testing.T) {
	modes := map[string]config.RevocationCheckMode{
		"prefer_ocsp": config.RevocationCheckModePreferOCSP,
		"prefer_crl":  config.RevocationCheckModePreferCRL,
		"ocsp_only":   config.RevocationCheckModeOCSPOnly,
		"crl_only":    config.RevocationCheckModeCRLOnly,
		"disabled":    config.RevocationCheckModeDisabled,
	}
	for value, want := range modes {
		parsed, err := ParseConfig(&UnmarshalledRevocationConfig{Mode: value}, zap.NewNop())
		require.NoError(t, err, value)
		assert.Equal(t, want, parsed.ModeParsed, value)
	}
	for value, want := range map[string]config.SignatureValidationMode{"none": config.SignatureValidationModeNone, "verify_log": config.SignatureValidationModeVerifyLog, "verify": config.SignatureValidationModeVerify} {
		parsed, err := ParseConfig(&UnmarshalledRevocationConfig{CRLConfig: &config.CRLConfig{SignatureValidationMode: value}}, zap.NewNop())
		require.NoError(t, err, value)
		assert.Equal(t, want, parsed.CRLConfigParsed.SignatureValidationModeParsed, value)
	}
	parsed, err := ParseConfig(&UnmarshalledRevocationConfig{CRLConfig: &config.CRLConfig{
		StorageType: "memory", UpdateInterval: "5m", CDPConfig: &config.CDPConfig{CRLFetchMode: "fetch_background", CRLCDPStrict: true},
	}}, zap.NewNop())
	require.NoError(t, err)
	assert.Equal(t, config.Memory, parsed.CRLConfigParsed.StorageTypeParsed)
	assert.Equal(t, 5*time.Minute, parsed.CRLConfigParsed.UpdateIntervalParsed)
	assert.Equal(t, config.CRLFetchModeBackground, parsed.CRLConfigParsed.CDPConfigParsed.CRLFetchModeParsed)
	assert.True(t, parsed.CRLConfigParsed.CDPConfigParsed.CRLCDPStrict)
}

func TestConfigHashChangesWithConfig(t *testing.T) {
	hash := func(cfg *UnmarshalledRevocationConfig) string {
		parsed, err := ParseConfig(cfg, zap.NewNop())
		require.NoError(t, err)
		return parsed.ConfigHash
	}
	base := hash(&UnmarshalledRevocationConfig{Mode: "crl_only", CRLConfig: &config.CRLConfig{WorkDir: "w"}})
	assert.Equal(t, base, hash(&UnmarshalledRevocationConfig{Mode: "crl_only", CRLConfig: &config.CRLConfig{WorkDir: "w"}}), "same config, same hash")
	assert.NotEqual(t, base, hash(&UnmarshalledRevocationConfig{Mode: "prefer_crl", CRLConfig: &config.CRLConfig{WorkDir: "w"}}), "mode")
	assert.NotEqual(t, base, hash(&UnmarshalledRevocationConfig{Mode: "crl_only", CRLConfig: &config.CRLConfig{WorkDir: "other"}}), "crl config")
	assert.NotEqual(t, base, hash(&UnmarshalledRevocationConfig{Mode: "crl_only", CRLConfig: &config.CRLConfig{WorkDir: "w"}, OCSPConfig: &config.OCSPConfig{OCSPAIAStrict: true}}), "ocsp config")
	assert.Len(t, base, 64)
}

func TestValidateConfigWorkDir(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "file")
	require.NoError(t, os.WriteFile(file, []byte("x"), 0600))
	tests := []struct {
		name    string
		config  UnmarshalledRevocationConfig
		message string
	}{
		{"prefer_ocsp without crl_config", UnmarshalledRevocationConfig{}, "working directory need to be defined"},
		{"crl_only without work_dir", UnmarshalledRevocationConfig{Mode: "crl_only", CRLConfig: &config.CRLConfig{}}, "working directory need to be defined"},
		{"missing work_dir", UnmarshalledRevocationConfig{Mode: "crl_only", CRLConfig: &config.CRLConfig{WorkDir: filepath.Join(dir, "missing")}}, "error accessing working directory"},
		{"work_dir is a file", UnmarshalledRevocationConfig{Mode: "crl_only", CRLConfig: &config.CRLConfig{WorkDir: file}}, "is not a directory"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			parsed, err := ParseConfig(&tt.config, zap.NewNop())
			require.NoError(t, err)
			assert.ErrorContains(t, validateConfig(parsed), tt.message)
		})
	}

	for _, ok := range []UnmarshalledRevocationConfig{
		{Mode: "ocsp_only"},
		{Mode: "disabled"},
		{Mode: "crl_only", CRLConfig: &config.CRLConfig{WorkDir: dir}},
	} {
		parsed, err := ParseConfig(&ok, zap.NewNop())
		require.NoError(t, err)
		assert.NoError(t, validateConfig(parsed), ok.Mode)
	}
}

func TestValidateConfigPredefinedCRLsNeedTrustedSignatureCerts(t *testing.T) {
	dir := t.TempDir()
	certFile := filepath.Join("testdata", "testcert.der")
	tests := []struct {
		name  string
		crl   config.CRLConfig
		valid bool
	}{
		{"crl_files without trusted signer", config.CRLConfig{WorkDir: dir, CRLFiles: []string{"a.crl"}}, false},
		{"crl_urls without trusted signer", config.CRLConfig{WorkDir: dir, CRLUrls: []string{"http://example/a.crl"}}, false},
		{"explicit verify without trusted signer", config.CRLConfig{WorkDir: dir, CRLFiles: []string{"a.crl"}, SignatureValidationMode: "verify"}, false},
		{"with trusted signer", config.CRLConfig{WorkDir: dir, CRLFiles: []string{"a.crl"}, TrustedSignatureCertsFiles: []string{certFile}}, true},
		{"verify_log logs instead of rejecting", config.CRLConfig{WorkDir: dir, CRLFiles: []string{"a.crl"}, SignatureValidationMode: "verify_log"}, true},
		{"none does not verify", config.CRLConfig{WorkDir: dir, CRLFiles: []string{"a.crl"}, SignatureValidationMode: "none"}, true},
		{"only CDP CRLs use the client's chain", config.CRLConfig{WorkDir: dir}, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			crl := tt.crl
			parsed, err := ParseConfig(&UnmarshalledRevocationConfig{Mode: "crl_only", CRLConfig: &crl}, zap.NewNop())
			require.NoError(t, err)
			err = validateConfig(parsed)
			if tt.valid {
				assert.NoError(t, err)
			} else {
				assert.ErrorContains(t, err, "need trusted_signature_certs_files")
			}
		})
	}

	// not checked when CRLs are not used
	crl := config.CRLConfig{WorkDir: dir, CRLFiles: []string{"a.crl"}}
	parsed, err := ParseConfig(&UnmarshalledRevocationConfig{Mode: "ocsp_only", CRLConfig: &crl}, zap.NewNop())
	require.NoError(t, err)
	assert.NoError(t, validateConfig(parsed))
}
