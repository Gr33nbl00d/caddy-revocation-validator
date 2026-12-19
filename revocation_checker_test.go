package revocation

import (
	"crypto/x509"
	"errors"
	"math/big"
	"testing"

	"github.com/gr33nbl00d/caddy-revocation-validator/config"
	"github.com/gr33nbl00d/caddy-revocation-validator/core"
	"github.com/stretchr/testify/assert"
	"go.uber.org/zap"
)

type fakeMethod struct {
	name   string
	status core.RevocationStatus
	err    error
	calls  *[]string
}

func (f *fakeMethod) IsRevoked(_ *x509.Certificate, _ [][]*x509.Certificate) (*core.RevocationStatus, error) {
	*f.calls = append(*f.calls, f.name)
	if f.err != nil {
		return nil, f.err
	}
	status := f.status
	return &status, nil
}

func (f *fakeMethod) Cleanup() error { return nil }

var (
	good         = core.RevocationStatus{Determined: true}
	revoked      = core.RevocationStatus{Revoked: true, Determined: true}
	undetermined = core.RevocationStatus{}
	errStrict    = errors.New("strict mode: could not determine revocation status")
)

type outcome struct {
	status core.RevocationStatus
	err    error
}

func TestVerifyClientCertificateModes(t *testing.T) {
	tests := []struct {
		name      string
		mode      config.RevocationCheckMode
		ocsp      outcome
		crl       outcome
		wantCalls []string
		wantErr   bool
	}{
		// prefer_ocsp
		{"prefer_ocsp good skips crl", config.RevocationCheckModePreferOCSP, outcome{status: good}, outcome{status: revoked}, []string{"ocsp"}, false},
		{"prefer_ocsp revoked denies", config.RevocationCheckModePreferOCSP, outcome{status: revoked}, outcome{status: good}, []string{"ocsp"}, true},
		{"prefer_ocsp undetermined falls back to crl good", config.RevocationCheckModePreferOCSP, outcome{status: undetermined}, outcome{status: good}, []string{"ocsp", "crl"}, false},
		{"prefer_ocsp undetermined falls back to crl revoked", config.RevocationCheckModePreferOCSP, outcome{status: undetermined}, outcome{status: revoked}, []string{"ocsp", "crl"}, true},
		{"prefer_ocsp strict failure denies without fallback", config.RevocationCheckModePreferOCSP, outcome{err: errStrict}, outcome{status: good}, []string{"ocsp"}, true},
		{"prefer_ocsp fallback strict failure denies", config.RevocationCheckModePreferOCSP, outcome{status: undetermined}, outcome{err: errStrict}, []string{"ocsp", "crl"}, true},
		{"prefer_ocsp both undetermined allows", config.RevocationCheckModePreferOCSP, outcome{status: undetermined}, outcome{status: undetermined}, []string{"ocsp", "crl"}, false},
		// prefer_crl
		{"prefer_crl good skips ocsp", config.RevocationCheckModePreferCRL, outcome{status: revoked}, outcome{status: good}, []string{"crl"}, false},
		{"prefer_crl revoked denies", config.RevocationCheckModePreferCRL, outcome{status: good}, outcome{status: revoked}, []string{"crl"}, true},
		{"prefer_crl undetermined falls back to ocsp good", config.RevocationCheckModePreferCRL, outcome{status: good}, outcome{status: undetermined}, []string{"crl", "ocsp"}, false},
		{"prefer_crl undetermined falls back to ocsp revoked", config.RevocationCheckModePreferCRL, outcome{status: revoked}, outcome{status: undetermined}, []string{"crl", "ocsp"}, true},
		{"prefer_crl strict failure denies without fallback", config.RevocationCheckModePreferCRL, outcome{status: good}, outcome{err: errStrict}, []string{"crl"}, true},
		{"prefer_crl fallback strict failure denies", config.RevocationCheckModePreferCRL, outcome{err: errStrict}, outcome{status: undetermined}, []string{"crl", "ocsp"}, true},
		// single method modes
		{"ocsp_only never checks crl", config.RevocationCheckModeOCSPOnly, outcome{status: undetermined}, outcome{status: revoked}, []string{"ocsp"}, false},
		{"ocsp_only revoked denies", config.RevocationCheckModeOCSPOnly, outcome{status: revoked}, outcome{status: good}, []string{"ocsp"}, true},
		{"crl_only never checks ocsp", config.RevocationCheckModeCRLOnly, outcome{status: revoked}, outcome{status: undetermined}, []string{"crl"}, false},
		{"crl_only revoked denies", config.RevocationCheckModeCRLOnly, outcome{status: good}, outcome{status: revoked}, []string{"crl"}, true},
		{"disabled checks nothing", config.RevocationCheckModeDisabled, outcome{status: revoked}, outcome{status: revoked}, nil, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var calls []string
			checker := &RevocationChecker{
				RevocationConfig:      &ParsedRevocationConfig{ModeParsed: tt.mode},
				logger:                zap.NewNop(),
				ocspRevocationChecker: &fakeMethod{name: "ocsp", status: tt.ocsp.status, err: tt.ocsp.err, calls: &calls},
				crlRevocationChecker:  &fakeMethod{name: "crl", status: tt.crl.status, err: tt.crl.err, calls: &calls},
			}
			err := checker.VerifyClientCertificate(nil, testChains())
			if tt.wantErr {
				assert.Error(t, err)
			} else {
				assert.NoError(t, err)
			}
			assert.Equal(t, tt.wantCalls, calls)
		})
	}
}

func TestVerifyClientCertificateWithoutVerifiedChains(t *testing.T) {
	var calls []string
	checker := &RevocationChecker{
		RevocationConfig:      &ParsedRevocationConfig{ModeParsed: config.RevocationCheckModePreferOCSP},
		ocspRevocationChecker: &fakeMethod{name: "ocsp", status: revoked, calls: &calls},
		crlRevocationChecker:  &fakeMethod{name: "crl", status: revoked, calls: &calls},
	}
	assert.NoError(t, checker.VerifyClientCertificate(nil, nil))
	assert.NoError(t, checker.VerifyClientCertificate(nil, [][]*x509.Certificate{{}}))
	assert.Empty(t, calls)
}

func TestVerifyClientCertificateSkipsMethodThatIsNotProvisioned(t *testing.T) {
	var calls []string
	checker := &RevocationChecker{
		RevocationConfig:      &ParsedRevocationConfig{ModeParsed: config.RevocationCheckModePreferCRL},
		logger:                zap.NewNop(),
		ocspRevocationChecker: &fakeMethod{name: "ocsp", status: revoked, calls: &calls},
	}
	assert.Error(t, checker.VerifyClientCertificate(nil, testChains()))
	assert.Equal(t, []string{"ocsp"}, calls)
}

func testChains() [][]*x509.Certificate {
	return [][]*x509.Certificate{{{SerialNumber: big.NewInt(1)}}}
}

func TestModeEnablesMethods(t *testing.T) {
	tests := []struct {
		mode      config.RevocationCheckMode
		ocsp, crl bool
	}{
		{config.RevocationCheckModePreferOCSP, true, true},
		{config.RevocationCheckModePreferCRL, true, true},
		{config.RevocationCheckModeOCSPOnly, true, false},
		{config.RevocationCheckModeCRLOnly, false, true},
		{config.RevocationCheckModeDisabled, false, false},
	}
	for _, tt := range tests {
		parsed := &ParsedRevocationConfig{ModeParsed: tt.mode}
		assert.Equal(t, tt.ocsp, parsed.IsOCSPCheckingEnabled(), "ocsp, mode %d", tt.mode)
		assert.Equal(t, tt.crl, parsed.IsCRLCheckingEnabled(), "crl, mode %d", tt.mode)
	}
}

// fakeCRLMethod is a CRL method that also checks predefined CRLs.
type fakeCRLMethod struct {
	fakeMethod
	predefined      outcome
	predefinedCalls *int
}

func (f *fakeCRLMethod) IsRevokedByPredefinedCRLs(_ *x509.Certificate) (*core.RevocationStatus, error) {
	*f.predefinedCalls++
	if f.predefined.err != nil {
		return nil, f.predefined.err
	}
	status := f.predefined.status
	return &status, nil
}

func TestPredefinedCRLsAreAlwaysCheckedInPreferModes(t *testing.T) {
	tests := []struct {
		name           string
		mode           config.RevocationCheckMode
		predefined     outcome
		wantErr        bool
		wantPredefined int
	}{
		{"prefer_ocsp: revoked in a predefined CRL although OCSP says good", config.RevocationCheckModePreferOCSP, outcome{status: revoked}, true, 1},
		{"prefer_ocsp: predefined_crl_strict", config.RevocationCheckModePreferOCSP, outcome{err: errStrict}, true, 1},
		{"prefer_ocsp: not in a predefined CRL", config.RevocationCheckModePreferOCSP, outcome{status: undetermined}, false, 1},
		{"prefer_crl: revoked in a predefined CRL", config.RevocationCheckModePreferCRL, outcome{status: revoked}, true, 1},
		{"ocsp_only ignores all CRLs", config.RevocationCheckModeOCSPOnly, outcome{status: revoked}, false, 0},
		{"crl_only checks them as part of the CRL method", config.RevocationCheckModeCRLOnly, outcome{status: revoked}, false, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var calls []string
			predefinedCalls := 0
			checker := &RevocationChecker{
				RevocationConfig:      &ParsedRevocationConfig{ModeParsed: tt.mode},
				logger:                zap.NewNop(),
				ocspRevocationChecker: &fakeMethod{name: "ocsp", status: good, calls: &calls},
				crlRevocationChecker: &fakeCRLMethod{
					fakeMethod:      fakeMethod{name: "crl", status: good, calls: &calls},
					predefined:      tt.predefined,
					predefinedCalls: &predefinedCalls,
				},
			}
			err := checker.VerifyClientCertificate(nil, testChains())
			if tt.wantErr {
				assert.Error(t, err)
			} else {
				assert.NoError(t, err)
			}
			assert.Equal(t, tt.wantPredefined, predefinedCalls)
		})
	}
}
