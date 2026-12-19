package integration

import (
	"path/filepath"
	"strings"
	"testing"
)

func skipIfShort(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test")
	}
}

func TestPredefinedCRLFile(t *testing.T) {
	skipIfShort(t)
	p := newPKI(t)
	good, revoked := p.newClient(clientOptions{}), p.newClient(clientOptions{revoked: true})
	s := startCaddy(t, p, map[string]any{
		"mode":       "crl_only",
		"crl_config": map[string]any{"work_dir": workDir(t), "storage_type": "memory", "crl_files": []string{p.writeCRLFile("ca.crl")}, "trusted_signature_certs_files": []string{p.caPEM}},
	})

	s.eventuallyAccepted(good, "good certificate")
	s.assertDenied(revoked, "revoked certificate")
}

func TestCDPCRL(t *testing.T) {
	skipIfShort(t)
	for _, storage := range []string{"memory", "disk"} {
		t.Run(storage, func(t *testing.T) {
			p := newPKI(t)
			good := p.newClient(clientOptions{cdps: []string{p.crlURL()}})
			revoked := p.newClient(clientOptions{cdps: []string{p.crlURL()}, revoked: true})
			s := startCaddy(t, p, map[string]any{
				"mode": "crl_only",
				"crl_config": map[string]any{"work_dir": workDir(t), "storage_type": storage,
					"cdp_config": map[string]any{"crl_fetch_mode": "fetch_actively", "crl_cdp_strict": true}},
			})

			s.assertAccepted(good, "good certificate, CRL downloaded during the handshake")
			s.assertDenied(revoked, "revoked certificate")
			s.assertAccepted(good, "again, from the loaded CRL")
		})
	}
}

func TestCDPWithFallbackURL(t *testing.T) {
	skipIfShort(t)
	p := newPKI(t)
	cdps := []string{unreachableURL(t), p.crlURL()}
	good := p.newClient(clientOptions{cdps: cdps})
	revoked := p.newClient(clientOptions{cdps: cdps, revoked: true})
	s := startCaddy(t, p, map[string]any{
		"mode": "crl_only",
		"crl_config": map[string]any{"work_dir": workDir(t), "storage_type": "memory",
			"cdp_config": map[string]any{"crl_cdp_strict": true}},
	})

	s.assertAccepted(good, "the second CDP URL is used when the first one is unreachable")
	s.assertDenied(revoked)
}

func TestCDPStrictDeniesWhenCRLUnavailable(t *testing.T) {
	skipIfShort(t)
	p := newPKI(t)
	p.crlAvailable.Store(false)
	good := p.newClient(clientOptions{cdps: []string{p.crlURL()}})
	strict := startCaddy(t, p, map[string]any{
		"mode": "crl_only",
		"crl_config": map[string]any{"work_dir": workDir(t), "storage_type": "memory",
			"cdp_config": map[string]any{"crl_cdp_strict": true}},
	})
	strict.assertDenied(good, "crl_cdp_strict denies when the CRL can't be loaded")

	nonStrict := startCaddy(t, p, map[string]any{
		"mode":       "crl_only",
		"crl_config": map[string]any{"work_dir": workDir(t), "storage_type": "memory"},
	})
	nonStrict.assertAccepted(good, "without strict mode the connection is allowed")
}

func TestOCSP(t *testing.T) {
	skipIfShort(t)
	p := newPKI(t)
	good := p.newClient(clientOptions{ocspServers: []string{p.ocspURL()}})
	revoked := p.newClient(clientOptions{ocspServers: []string{p.ocspURL()}, revoked: true})
	s := startCaddy(t, p, map[string]any{
		"mode":        "ocsp_only",
		"ocsp_config": map[string]any{"default_cache_duration": "1m"},
	})

	s.assertAccepted(good)
	s.assertDenied(revoked)

	requests := p.ocspRequests.Load()
	s.assertAccepted(good, "answered from the cache")
	if got := p.ocspRequests.Load(); got != requests {
		t.Errorf("expected the cached OCSP answer to be used, but the responder got %d more requests", got-requests)
	}
}

func TestOCSPStrict(t *testing.T) {
	skipIfShort(t)
	p := newPKI(t)
	c := p.newClient(clientOptions{ocspServers: []string{unreachableURL(t)}})

	strict := startCaddy(t, p, map[string]any{"mode": "ocsp_only", "ocsp_config": map[string]any{"ocsp_aia_strict": true, "request_timeout": "2s"}})
	strict.assertDenied(c, "ocsp_aia_strict denies when no responder answers")

	nonStrict := startCaddy(t, p, map[string]any{"mode": "ocsp_only", "ocsp_config": map[string]any{"request_timeout": "2s"}})
	nonStrict.assertAccepted(c, "without strict mode the connection is allowed")
}

func TestPreferOCSPUsesCRLOnlyAsFallback(t *testing.T) {
	skipIfShort(t)
	p := newPKI(t)
	// listed as revoked in the CRL, but the OCSP responder is asked first and says good
	revokedInCRLOnly := p.newClient(clientOptions{ocspServers: []string{p.ocspURL()}, cdps: []string{p.crlURL()}, revoked: true})
	p.ocspIgnoresRevocation.Store(true)
	s := startCaddy(t, p, map[string]any{
		"mode":       "prefer_ocsp",
		"crl_config": map[string]any{"work_dir": workDir(t), "storage_type": "memory"},
	})
	s.assertAccepted(revokedInCRLOnly, "a definite OCSP answer decides, the CRL is not consulted")
	if p.crlRequests.Load() != 0 {
		t.Errorf("the CRL must not be downloaded when OCSP gave a definite answer")
	}

	p.ocspAvailable.Store(false)
	s2 := startCaddy(t, p, map[string]any{
		"mode":        "prefer_ocsp",
		"crl_config":  map[string]any{"work_dir": workDir(t), "storage_type": "memory"},
		"ocsp_config": map[string]any{"request_timeout": "2s"},
	})
	s2.assertDenied(revokedInCRLOnly, "when OCSP can't decide, the CRL decides")
}

func TestPreferCRLUsesOCSPOnlyAsFallback(t *testing.T) {
	skipIfShort(t)
	p := newPKI(t)
	c := p.newClient(clientOptions{ocspServers: []string{p.ocspURL()}, cdps: []string{p.crlURL()}})
	s := startCaddy(t, p, map[string]any{
		"mode":       "prefer_crl",
		"crl_config": map[string]any{"work_dir": workDir(t), "storage_type": "memory"},
	})

	s.assertAccepted(c)
	if p.ocspRequests.Load() != 0 {
		t.Errorf("OCSP must not be asked when the CRL gave a definite answer")
	}
}

func TestPredefinedCRLStrictUntilLoaded(t *testing.T) {
	skipIfShort(t)
	p := newPKI(t)
	good := p.newClient(clientOptions{})
	// the first download attempt (with its 5 internal retries) fails, as if the network was not up yet
	p.crlFailures.Store(5)
	s := startCaddy(t, p, map[string]any{
		"mode": "crl_only",
		"crl_config": map[string]any{"work_dir": workDir(t), "storage_type": "memory",
			"crl_urls": []string{p.crlURL()}, "predefined_crl_retry_interval": "200ms", "trusted_signature_certs_files": []string{p.caPEM}},
	})

	s.assertDenied(good, "denied while the predefined CRL is not loaded (predefined_crl_strict)")
	s.eventuallyAccepted(good, "accepted once the retry has loaded the CRL")
}

func TestPredefinedCRLNonStrict(t *testing.T) {
	skipIfShort(t)
	p := newPKI(t)
	p.crlAvailable.Store(false)
	good := p.newClient(clientOptions{})
	s := startCaddy(t, p, map[string]any{
		"mode": "crl_only",
		"crl_config": map[string]any{"work_dir": workDir(t), "storage_type": "memory",
			"crl_urls": []string{p.crlURL()}, "predefined_crl_strict": false, "predefined_crl_retry_interval": "1h", "trusted_signature_certs_files": []string{p.caPEM}},
	})

	s.assertAccepted(good, "a predefined CRL that isn't loaded gives no answer instead of denying")
}

func TestDisabledMode(t *testing.T) {
	skipIfShort(t)
	p := newPKI(t)
	revoked := p.newClient(clientOptions{ocspServers: []string{p.ocspURL()}, cdps: []string{p.crlURL()}, revoked: true})
	s := startCaddy(t, p, map[string]any{"mode": "disabled"})

	s.assertAccepted(revoked)
	if p.ocspRequests.Load()+p.crlRequests.Load() != 0 {
		t.Errorf("no revocation data must be fetched in disabled mode")
	}
}

func TestClientWithoutCertificateIsRejectedByCaddy(t *testing.T) {
	skipIfShort(t)
	p := newPKI(t)
	s := startCaddy(t, p, map[string]any{"mode": "prefer_ocsp", "crl_config": map[string]any{"work_dir": workDir(t)}})
	s.assertDenied(nil, "require_and_verify")
}

func TestCertificateOfOtherCAIsRejectedByCaddy(t *testing.T) {
	skipIfShort(t)
	p, other := newPKI(t), newPKI(t)
	s := startCaddy(t, p, map[string]any{"mode": "disabled"})
	s.assertDenied(other.newClient(clientOptions{}), "chain verification fails before the verifier runs")
}

func TestCaddyfile(t *testing.T) {
	skipIfShort(t)
	p := newPKI(t)
	good := p.newClient(clientOptions{ocspServers: []string{p.ocspURL()}})
	revoked := p.newClient(clientOptions{ocspServers: []string{p.ocspURL()}, revoked: true})
	s := startCaddyfile(t, `
{
	admin off
	auto_https off
	storage file_system {storage}
	servers {
		protocols h1 h2
	}
	log {
		level ERROR
	}
}

https://localhost:{port} {
	tls {cert} {key} {
		client_auth {
			mode require_and_verify
			trusted_ca_cert_file {ca}
			verifier revocation {
				mode crl_only
				crl_config {
					work_dir {workdir}
					storage_type memory
					update_interval 30m
					signature_validation_mode verify
					crl_file {crl}
					trusted_signature_cert_file {ca}
					predefined_crl_strict true
					predefined_crl_retry_interval 1s
					download_idle_timeout 30s
					cdp_config {
						crl_fetch_mode fetch_actively
						crl_cdp_strict false
					}
				}
				ocsp_config {
					default_cache_duration 1m
					ocsp_aia_strict false
					request_timeout 5s
				}
			}
		}
	}
	respond "ok"
}
`, map[string]string{
		"{ca}":      `"` + filepath.ToSlash(p.caPEM) + `"`,
		"{workdir}": `"` + filepath.ToSlash(workDir(t)) + `"`,
		"{crl}":     `"` + filepath.ToSlash(p.writeCRLFile("ca.crl")) + `"`,
	})

	s.eventuallyAccepted(good)
	s.assertDenied(revoked)
}

func TestPredefinedCRLWithoutTrustedSignerIsAConfigError(t *testing.T) {
	skipIfShort(t)
	p := newPKI(t)
	err := loadCaddyError(t, p, map[string]any{
		"mode":       "crl_only",
		"crl_config": map[string]any{"work_dir": workDir(t), "crl_files": []string{p.writeCRLFile("ca.crl")}},
	})
	if err == nil {
		t.Fatal("Caddy must refuse a predefined CRL whose signature can never be verified")
	}
	if !strings.Contains(err.Error(), "need trusted_signature_certs_files") {
		t.Errorf("the error must explain the problem, got: %v", err)
	}
}

func TestPreferOCSPStillEnforcesPredefinedCRLs(t *testing.T) {
	skipIfShort(t)
	p := newPKI(t)
	// the OCSP responder says good, but the CRL configured in crl_files lists the certificate
	c := p.newClient(clientOptions{ocspServers: []string{p.ocspURL()}, revoked: true})
	p.ocspIgnoresRevocation.Store(true)
	s := startCaddy(t, p, map[string]any{
		"mode": "prefer_ocsp",
		"crl_config": map[string]any{"work_dir": workDir(t), "storage_type": "memory",
			"crl_files": []string{p.writeCRLFile("ca.crl")}, "trusted_signature_certs_files": []string{p.caPEM}},
	})
	good := p.newClient(clientOptions{ocspServers: []string{p.ocspURL()}})

	s.eventuallyAccepted(good)
	s.assertDenied(c, "a predefined CRL is enforced although OCSP answered good")
}
