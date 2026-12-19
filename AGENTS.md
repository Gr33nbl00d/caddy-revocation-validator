# AGENTS.md — caddy-revocation-validator

Instructions for coding agents working in this repository.

## What this is

A Caddy v2 plugin that checks whether **TLS client certificates** have been revoked, using
**OCSP** and/or **CRLs**. It registers the module `tls.client_auth.verifier.revocation`, which
Caddy calls during every TLS handshake (including resumed sessions) after the chain has been
verified against `trusted_ca_certs`.

- Module path: `github.com/gr33nbl00d/caddy-revocation-validator` (package `revocation`)
- Built into Caddy with `xcaddy build --with github.com/gr33nbl00d/caddy-revocation-validator`
- Caddy's source is in `../caddy`. The interface the plugin implements is
  `caddytls.ClientCertificateVerifier` in `../caddy/modules/caddytls/connpolicy.go`.

**Read [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) before changing behavior.** It covers the
request flow, the CRL pipeline, storage, concurrency, and a list of **known issues** where the
code differs from the README.

## Commands

The toolchain needs Go ≥ 1.26 (`go.mod`; CI pins 1.26.0 and sets `GOTOOLCHAIN=local`).

```sh
go build ./...
go test ./...                                    # full suite, about 20s (crlloader tests use retry delays)
go test ./crl/crlstore/... -run TestLevelDb -v   # single package / test
go test ./... -covermode=atomic -coverprofile=coverage.out
go test ./... -coverpkg=./... -coverprofile=coverage.out   # coverage including what the integration test reaches
go test ./integration -v                       # integration tests with a real Caddy (about 10s)
go test -short ./...                           # skips the integration tests and the large CRL test
go test -run '^$' -fuzz=FuzzReadCRL -fuzztime=5m ./crl/crlreader     # fuzz the CRL parser
go test -run '^$' -fuzz=FuzzVerifyResponse -fuzztime=5m ./ocsp      # fuzz the OCSP response validation
go vet ./...
```

CI (`.github/workflows/ci.yml`) runs build and test on Ubuntu, macOS and Windows, and SonarCloud
measures coverage. Code must work on **Windows**: the leveldb store renames and deletes directories
with retries because Windows holds file locks.

## Layout

| Path | Responsibility |
|---|---|
| `revocation.go` | Caddy module: `CaddyModule`, `Provision`, `Cleanup`, `UnmarshalCaddyfile`, `VerifyClientCertificate` |
| `caddyfile.go` | Caddyfile → `UnmarshalledRevocationConfig` |
| `configparser.go` | Raw string config → typed `*Parsed` config, defaults, config hash |
| `revocation_config.go` | `ParsedRevocationConfig`, mode → which checks are enabled |
| `RevocationCheckerRepository.go` | Process-global, reference-counted checkers keyed by config hash |
| `revocation_checker.go` | Runs the methods in mode order (preferred first, fallback if undetermined, strict = deny) |
| `config/` | JSON config structs (public API) and enums |
| `ocsp/` | OCSP client, response validation (`responseverifier.go`) and the per-configuration response cache (`responsecache.go`) |
| `crl/crlrevocationchecker.go` | CRL checker: config CRLs, CDP handling, update ticker |
| `crl/crlrepository/` | One entry per CRL location: load, update, signature verify, lookup |
| `crl/crlloader/` | Fetch a CRL to a temp file: URL, file, multi-CDP fallback |
| `crl/crlreader/` | **Streaming** ASN.1 CRL parser (PEM/DER), hashes the TBS part while it reads |
| `crl/crlstore/` | Storage backends: `map` (memory) and `leveldb` (disk) |
| `core/` | Shared types, issuer-candidate lookup (RFC 5280 AKI/SKI), ASN.1, hashing, signature verify |
| `testdata/`, `testhelper/` | CRL/cert fixtures and helpers to locate them |
| `integration/` | Integration tests: real Caddy with mTLS, local OCSP responder and CRL server (`pki_test.go`, `caddy_test.go`) |

## Rules

### Code style
Follow `../caddy/AGENTS.md` (Go idioms and Caddy module patterns):
- Return errors early instead of using `else` blocks. Don't `panic` in normal flow.
- Lowercase error strings, wrap errors with `%w` (in new code).
- Use `zap` structured logging through the module logger (`ctx.Logger(c)`) or the logger passed down
  to the component. Do not use `log`/`fmt.Print`.
- Keep the interface guards in `revocation.go` up to date when adding Caddy interfaces.
- Existing code uses mixed receiver names (`R`, `S`, `L`). Match the file you are editing, and don't
  churn unrelated code.

### Tests are required
- Every new or changed piece of logic needs unit tests. The suite uses `testify` (`assert`,
  `require`, `suite`).
- `go test ./...` must pass before you finish.
- The coverage goal is **80%**. `configparser.go` and `caddyfile.go` have only a few tests, so
  prioritize them when you touch them. Test Caddyfile parsing with
  `caddyfile.NewTestDispenser("revocation { ... }")` (see `caddyfile_test.go`).
- Tests that provision a CRL checker must use a work dir that is removed with retries (see
  `workDir` in `provision_test.go`), not `t.TempDir()`. The update ticker starts a download right
  away that can still be writing after `Cleanup`.
- All network access goes through `core/httpclient`: `Downloader` for CRLs (inactivity timeout)
  and `NewOCSPClient` for OCSP (total timeout). Never use `http.Get` or `&http.Client{}`, which
  have no timeouts.
- `Provision` must never fail because a CRL can't be downloaded (the network may not be up yet
  after a reboot). Only configuration errors fail it.
- A revocation method must set `core.RevocationStatus.Determined` only when it really has an
  answer. The zero value (undetermined) makes the caller fall back to the next method.
- Put fixtures in `testdata/` and resolve their paths through `testhelper`. Don't use absolute paths.
- Tests must not need network access. Use `httptest.Server` for URL/OCSP tests.
- A behavior change that a user would notice (allowed vs. denied connection) gets a scenario in
  `integration/revocation_test.go` as well, using the `pki` helper (OCSP responder and CRL server)
  and `startCaddy` or `startCaddyfile`.

### Keep config surfaces in sync
A config option exists in **four** places. Change all of them together:
1. `config/config.go`: JSON struct, tag and doc comment
2. `configparser.go`: parsing, default value, validation
3. `caddyfile.go`: Caddyfile directive (arrays use repeated singular keys, e.g. `crl_file`)
4. `README.md` and `docs/ARCHITECTURE.md`: user and agent documentation

Changing any struct in `config/` changes the **config hash**. On disk storage this moves the
leveldb directory (`work_dir/<hash>/…`), so a full CRL reload happens on the next start. Mention
that in the change description.

### Security-sensitive code
This plugin decides who gets access. When you change `ocsp/`, `crl/crlrepository/`,
`core/certificatechains.go` or `core/signatureverify/`:
- Prefer fail-closed behavior when the user opted into strict modes (`crl_cdp_strict`,
  `ocsp_aia_strict`, `signature_validation_mode verify`).
- Never log full certificates or private material. Subject, issuer and serial are fine.
- Add a test for the negative path too (revoked cert, bad signature, unreachable responder).

### Don't
- Don't load whole CRLs into memory in the reader/parser. The streaming design exists for
  CRLs with millions of entries.
- Code that parses downloaded data (`core/asn1parser`, `crl/crlreader`, `ocsp/responseverifier.go`)
  must never panic or allocate based on an unchecked length from the input. Read element values
  through `asn1parser.readValue`/`ReadExpectedBytes`, which enforce `MaxElementLength`. After a
  change there, run the fuzzers for a few minutes. Inputs that reach new code paths can be copied
  from `$(go env GOCACHE)/fuzz/...` into `testdata/fuzz` as regression corpus.
- Don't commit `coverage.out`, `testReport.json` or `.idea/` (they're in `.gitignore`).
- Don't fix the issues in `docs/ARCHITECTURE.md` → *Known issues* as a side effect of
  other work. Fix each one in its own change, with tests.
