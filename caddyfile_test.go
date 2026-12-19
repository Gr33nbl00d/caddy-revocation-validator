package revocation

import (
	"testing"

	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// unmarshal parses a verifier block the way Caddy passes it to the module: the token stream
// starts at the module name ("verifier revocation { ... }" without "verifier").
func unmarshal(t *testing.T, input string) (*CertRevocationValidator, error) {
	t.Helper()
	validator := &CertRevocationValidator{}
	err := validator.UnmarshalCaddyfile(caddyfile.NewTestDispenser(input))
	return validator, err
}

func TestCaddyfileOCSPAIAStrict(t *testing.T) {
	tests := []struct {
		value string
		want  bool
	}{
		{"true", true},
		{"false", false},
		{"1", true},
		{"0", false},
	}
	for _, tt := range tests {
		t.Run(tt.value, func(t *testing.T) {
			validator, err := unmarshal(t, `revocation {
				ocsp_config {
					ocsp_aia_strict `+tt.value+`
				}
			}`)
			require.NoError(t, err)
			assert.Equal(t, tt.want, validator.OCSPConfig.OCSPAIAStrict)
		})
	}
}

func TestCaddyfileOCSPAIAStrictInvalidValue(t *testing.T) {
	_, err := unmarshal(t, `revocation {
		ocsp_config {
			ocsp_aia_strict yes-please
		}
	}`)
	assert.ErrorContains(t, err, "ocsp_aia_strict")
}

func TestCaddyfileOCSPAIAStrictMissingValue(t *testing.T) {
	_, err := unmarshal(t, `revocation {
		ocsp_config {
			ocsp_aia_strict
		}
	}`)
	assert.Error(t, err)
}

// TestCaddyfileReadmeExample parses the Caddyfile example from the README.
func TestCaddyfileReadmeExample(t *testing.T) {
	validator, err := unmarshal(t, `revocation {
		mode crl_only
		crl_config {
			work_dir      "./crlworkdir"
			storage_type  memory
			update_interval 30m
			signature_validation_mode verify_log
			trusted_signature_cert_file "./certificates/customerca.crt"
			cdp_config {
				crl_fetch_mode fetch_actively
				crl_cdp_strict true
			}
		}
		ocsp_config {
			default_cache_duration 30m
			ocsp_aia_strict true
		}
	}`)
	require.NoError(t, err)

	assert.Equal(t, "crl_only", validator.Mode)
	assert.Equal(t, "./crlworkdir", validator.CRLConfig.WorkDir)
	assert.Equal(t, "memory", validator.CRLConfig.StorageType)
	assert.Equal(t, "30m", validator.CRLConfig.UpdateInterval)
	assert.Equal(t, "verify_log", validator.CRLConfig.SignatureValidationMode)
	assert.Equal(t, []string{"./certificates/customerca.crt"}, validator.CRLConfig.TrustedSignatureCertsFiles)
	assert.Equal(t, "fetch_actively", validator.CRLConfig.CDPConfig.CRLFetchMode)
	assert.True(t, validator.CRLConfig.CDPConfig.CRLCDPStrict)
	assert.Equal(t, "30m", validator.OCSPConfig.DefaultCacheDuration)
	assert.True(t, validator.OCSPConfig.OCSPAIAStrict)
}

func TestCaddyfilePredefinedCRLOptions(t *testing.T) {
	validator, err := unmarshal(t, `revocation {
		crl_config {
			predefined_crl_strict false
			predefined_crl_retry_interval 30s
		}
	}`)
	require.NoError(t, err)
	require.NotNil(t, validator.CRLConfig.PredefinedCRLStrict)
	assert.False(t, *validator.CRLConfig.PredefinedCRLStrict)
	assert.Equal(t, "30s", validator.CRLConfig.PredefinedCRLRetryInterval)

	validator, err = unmarshal(t, `revocation {
		crl_config {
			work_dir ./w
		}
	}`)
	require.NoError(t, err)
	assert.Nil(t, validator.CRLConfig.PredefinedCRLStrict, "unset means default (true)")

	_, err = unmarshal(t, `revocation {
		crl_config {
			predefined_crl_strict maybe
		}
	}`)
	assert.ErrorContains(t, err, "predefined_crl_strict")
}

func TestCaddyfileTimeoutOptions(t *testing.T) {
	validator, err := unmarshal(t, `revocation {
		crl_config {
			download_idle_timeout 90s
			download_max_duration 15m
		}
		ocsp_config {
			request_timeout 3s
		}
	}`)
	require.NoError(t, err)
	assert.Equal(t, "90s", validator.CRLConfig.DownloadIdleTimeout)
	assert.Equal(t, "15m", validator.CRLConfig.DownloadMaxDuration)
	assert.Equal(t, "3s", validator.OCSPConfig.RequestTimeout)
}

func TestCaddyfileCDPConfigRejectsUnknownOptions(t *testing.T) {
	tests := []struct {
		name  string
		input string
	}{
		{"typo", `revocation {
			crl_config {
				cdp_config {
					crl_cdp_strickt true
				}
			}
		}`},
		{"option of another block", `revocation {
			crl_config {
				cdp_config {
					crl_url http://example/ca.crl
				}
			}
		}`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := unmarshal(t, tt.input)
			assert.ErrorContains(t, err, "unknown subdirective for the cdp config")
		})
	}
}

func TestCaddyfileCDPStrictInvalidValue(t *testing.T) {
	_, err := unmarshal(t, `revocation {
		crl_config {
			cdp_config {
				crl_cdp_strict yes-please
			}
		}
	}`)
	assert.ErrorContains(t, err, "invalid value for crl_cdp_strict")
}

func TestCaddyfileCRLConfigOptionsNeedAValue(t *testing.T) {
	for _, option := range []string{"work_dir", "storage_type", "update_interval", "signature_validation_mode",
		"crl_url", "crl_file", "trusted_signature_cert_file", "predefined_crl_strict", "predefined_crl_retry_interval",
		"download_idle_timeout", "download_max_duration"} {
		t.Run(option, func(t *testing.T) {
			_, err := unmarshal(t, "revocation {\n crl_config {\n "+option+"\n }\n}")
			assert.Error(t, err, "%s without a value", option)
		})
	}
	for _, option := range []string{"default_cache_duration", "trusted_responder_cert_file", "ocsp_aia_strict", "request_timeout"} {
		t.Run(option, func(t *testing.T) {
			_, err := unmarshal(t, "revocation {\n ocsp_config {\n "+option+"\n }\n}")
			assert.Error(t, err, "%s without a value", option)
		})
	}
	for _, option := range []string{"crl_fetch_mode", "crl_cdp_strict"} {
		t.Run(option, func(t *testing.T) {
			_, err := unmarshal(t, "revocation {\n crl_config {\n cdp_config {\n "+option+"\n }\n }\n}")
			assert.Error(t, err, "%s without a value", option)
		})
	}
	_, err := unmarshal(t, "revocation {\n mode\n}")
	assert.Error(t, err, "mode without a value")
	_, err = unmarshal(t, "revocation {\n unknown_option x\n}")
	assert.ErrorContains(t, err, "unknown subdirective")
	_, err = unmarshal(t, "revocation {\n crl_config {\n unknown_option x\n }\n}")
	assert.ErrorContains(t, err, "unknown subdirective")
	_, err = unmarshal(t, "revocation {\n ocsp_config {\n unknown_option x\n }\n}")
	assert.ErrorContains(t, err, "unknown subdirective")
}

func TestCaddyfileRepeatedListOptions(t *testing.T) {
	validator, err := unmarshal(t, `revocation {
		crl_config {
			crl_url http://a/1.crl
			crl_url http://a/2.crl
			crl_file /c/1.crl
			trusted_signature_cert_file /c/ca1.pem
			trusted_signature_cert_file /c/ca2.pem
		}
		ocsp_config {
			trusted_responder_cert_file /c/r1.pem
			trusted_responder_cert_file /c/r2.pem
		}
	}`)
	require.NoError(t, err)
	assert.Equal(t, []string{"http://a/1.crl", "http://a/2.crl"}, validator.CRLConfig.CRLUrls)
	assert.Equal(t, []string{"/c/1.crl"}, validator.CRLConfig.CRLFiles)
	assert.Equal(t, []string{"/c/ca1.pem", "/c/ca2.pem"}, validator.CRLConfig.TrustedSignatureCertsFiles)
	assert.Equal(t, []string{"/c/r1.pem", "/c/r2.pem"}, validator.OCSPConfig.TrustedResponderCertsFiles)
}
