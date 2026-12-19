# Architecture and functionality

This is how the revocation validator works, written for agents and contributors. The
[README](../README.md) covers user-facing configuration. This file describes **what the code
actually does**, including where that differs from the README (see [Known issues](#known-issues)).

---

## 1. Where the plugin sits in Caddy

```
TLS handshake
  └─ crypto/tls verifies the chain against client_authentication.trusted_ca_certs
       └─ caddytls.ClientAuthentication.verifyConnection   (../caddy/modules/caddytls/connpolicy.go)
            └─ for each verifier: VerifyClientCertificate(rawCerts, cs.VerifiedChains)
                 └─ CertRevocationValidator.VerifyClientCertificate   (revocation.go)
```

- Module ID: `tls.client_auth.verifier.revocation`. In JSON it goes in
  `client_authentication.verifiers[]` with `"verifier": "revocation"`. In the Caddyfile it's
  `client_auth { verifier revocation { … } }`.
- Caddy installs the callback as `tls.Config.VerifyConnection`, so it runs on **every connection,
  resumed TLS sessions included**. The OCSP cache matters for throughput.
- The plugin only sees `VerifiedChains`. These are populated only when the client-auth mode
  verifies (`verify_if_given` or `require_and_verify`). With `request` or `require`, the chain list
  is empty and **the plugin checks nothing**.
- Returning an error aborts the handshake.

## 2. Lifecycle

| Phase | Code | What happens |
|---|---|---|
| Unmarshal | JSON tags in `config/config.go`, or `caddyfile.go` | Raw string config is filled in |
| Provision | `revocation.go` → `ParseConfig` (`configparser.go`) | Strings become enums and durations, trusted cert files are loaded, defaults are applied, the **config hash** is computed |
| Validate | `validateConfig` in `revocation.go` | If CRL checking is enabled, `crl_config.work_dir` must exist and be a directory |
| Register | `RevocationCheckerRepositoryInstance.Provision` | Gets or creates a `RevocationChecker` for this config hash and increments its reference count. Errors are returned to Caddy, and the module remembers (`registered`) whether it holds a reference, so the `Cleanup` that Caddy calls after a failed `Provision` releases nothing it doesn't own |
| Serve | `VerifyClientCertificate` | Looks up the checker by hash and runs the checks |
| Cleanup | `Cleanup` → repository `Cleanup` | Decrements the reference count. At 0 it closes stores, stops the ticker and flushes the OCSP cache |

### Config hash and reuse across reloads
`calculateConfigHash` = SHA-256(mode ‖ SHA-256(json(crl_config)) ‖ SHA-256(json(ocsp_config))).

Caddy provisions the new config before it cleans up the old one. Because of the reference count in
`RevocationCheckerRepository`, a reload with an **identical** revocation config keeps the same
checker: loaded CRLs, the ticker and leveldb handles survive and nothing is downloaded again. Any
change to the config, even an unrelated field, gives a new hash and therefore a fresh checker and a
new on-disk directory.

## 3. Defaults and parsed config

| Key | Default | Notes |
|---|---|---|
| `mode` | `prefer_ocsp` | `prefer_ocsp`, `prefer_crl`, `ocsp_only`, `crl_only`, `disabled` |
| `crl_config.storage_type` | `disk` | `memory` → `MapStore`, `disk` → `LevelDbStore` |
| `crl_config.update_interval` | `30m` | `time.ParseDuration` |
| `crl_config.signature_validation_mode` | `verify` | `none`, `verify_log`, `verify` |
| `crl_config.cdp_config.crl_fetch_mode` | `fetch_actively` | or `fetch_background` |
| `crl_config.cdp_config.crl_cdp_strict` | `false` | |
| `crl_config.predefined_crl_strict` | `true` | `*bool` in JSON so that "unset" can mean true. Note that the default differs from `crl_cdp_strict` |
| `crl_config.predefined_crl_retry_interval` | `10s` | must be positive |
| `crl_config.download_idle_timeout` | `60s` | inactivity timeout, must be positive |
| `crl_config.download_max_duration` | `0` (off) | total cap per download attempt, must not be negative |
| `ocsp_config.request_timeout` | `10s` | total timeout per OCSP request, must be positive |
| `ocsp_config.default_cache_duration` | `0` (no cache unless the response has a `NextUpdate`) | |
| `ocsp_config.ocsp_aia_strict` | `false` | |

The mode decides which methods run and in what order (`RevocationChecker.methodsInOrder`):

| mode | order |
|---|---|
| `prefer_ocsp` | OCSP, then CRL as fallback |
| `prefer_crl` | CRL, then OCSP as fallback |
| `ocsp_only` | OCSP |
| `crl_only` | CRL |
| `disabled` | none |

The CRL checker is only provisioned when the mode uses CRLs (`IsCRLCheckingEnabled`).

## 4. Verification flow

Each method (`revocationMethod` interface in `revocation_checker.go`) returns one of four results.
`core.RevocationStatus` carries the first three:

| Result | Meaning | Effect |
|---|---|---|
| **revoked** | `Revoked` | deny |
| **good** | `Determined && !Revoked` | allow, skip the remaining methods |
| **undetermined** | `!Determined` (the zero value) | try the next method |
| **error** | strict mode couldn't decide, or an internal error | deny, **no fallback** |

```mermaid
flowchart TD
    A[VerifyClientCertificate] --> B{VerifiedChains empty?}
    B -- yes --> OK[allow]
    B -- no --> C[leaf = VerifiedChains 0 0]
    C --> M[next method in mode order]
    M --> R[IsRevoked]
    R -- error --> DENY[deny handshake]
    R -- revoked --> DENY
    R -- good --> OK
    R -- undetermined --> N{more methods?}
    N -- yes --> M
    N -- no --> W[allow and log warning]
```

Only the **leaf** of the **first** verified chain is checked. Intermediates are not checked for
revocation.

**Predefined CRLs come first** (`RevocationChecker.checkPredefinedCRLs`). In `prefer_ocsp` and
`prefer_crl`, the CRLs from `crl_urls`/`crl_files` are checked before the loop above, locally and
without any download (`CRLRevocationChecker.IsRevokedByPredefinedCRLs`, including
`predefined_crl_strict`). A certificate listed in them is denied even if OCSP would say "good": they
are configured on purpose, often to revoke what the CA's OCSP doesn't know about. The preference and
fallback only decide between OCSP and the CRLs of the certificate's CDP. In `crl_only` they are part
of the CRL method anyway, and `ocsp_only` ignores all CRLs.

A strict flag only applies when its method runs. With `prefer_ocsp` and a "good" OCSP answer, the
CDP CRL is never consulted, so `crl_cdp_strict` doesn't apply to that handshake, and CDP CRLs are
not registered or downloaded by it.

## 5. OCSP (`ocsp/ocsprevocationchecker.go`)

1. **Cache lookup**: the checker's own cache (`ocsp/responsecache.go`), key = `issuerDN_subjectDN_serial`. A hit
   returns the cached `RevocationStatus`, unless its response is no longer fresh (see step 5). A
   stale entry is deleted and counts as a miss.
2. **Issuer candidates**: `core.NewCertificateChains(verifiedChains, trusted_responder_certs)`, then
   `core.FindCertificateIssuerCandidates` (see §7). If the lookup fails, it logs a warning and the
   result is undetermined.
3. **Responders**: `clientCertificate.OCSPServer` (AIA), filtered to `http*` URLs. Configured
   responder URLs are not supported.
4. For each responder × issuer candidate, it builds the request (`ocsp.CreateRequest`, SHA-1 CertID),
   sends an HTTP **POST** with `application/ocsp-request`, and reads the body. The client
   (`core/httpclient.NewOCSPClient`) has a **total timeout per request** (`request_timeout`,
   default 10s), because the request runs inside the TLS handshake and responses are small. Only
   status 200 is accepted, and bodies over 1 MB are rejected. A timeout counts as a failed
   responder, and the next one is tried.
5. **Validate** (`verifyResponse` in `ocsp/responseverifier.go`, RFC 6960 §3.2). A response is used
   only if **all** of these hold. Otherwise it's rejected with a warning and the next
   responder/candidate is tried:
   - It has an entry for the client cert's **serial** (`ParseResponseForCert`).
   - The entry's **CertID names the issuer**: issuer name hash and key hash match the candidate.
     The library doesn't expose these, so `verifyCertID` reads them from the ASN.1.
   - It is **signed by an authorized responder** (`verifyResponseSigner`), which is one of:
     - the issuer itself, with or without its cert embedded,
     - a **delegated responder**: an embedded cert issued by the issuer, with EKU
       `id-kp-OCSPSigning`, valid now,
     - a cert from `trusted_responder_certs` signing directly, or a delegated responder issued by one.
   - It is **fresh**: `thisUpdate ≤ now + 5 min` and, if present, `nextUpdate ≥ now − 5 min`
     (`clockSkewTolerance`).
6. `Good` → good, `Revoked` → revoked (both determined). `Unknown` is not an answer: the checker
   tries the next responder, and the response is not cached.
7. **Cache time**: if `NextUpdate` is set, the entry lives until `NextUpdate + 5 min`. Otherwise it
   uses `default_cache_duration`, and `0` means don't cache.
8. If every responder fails or answers "unknown": with `ocsp_aia_strict` → error (deny). Otherwise
   it logs a warning and returns **undetermined**. A cert without an HTTP OCSP responder in AIA is
   undetermined, even in strict mode.

## 6. CRL subsystem

### 6.1 Components

```
CRLRevocationChecker (crl/crlrevocationchecker.go)
 ├─ Provision: create Repository, delete stale temp files, load crl_urls + crl_files, start ticker
 ├─ IsRevoked: register CDP CRL (if present) → Repository.IsRevoked
 └─ update ticker → Repository.UpdateCRLs()
Repository (crl/crlrepository)          map[locationID]*Entry, each Entry has its own RWMutex
 ├─ CRLLoader   (crl/crlloader)         URLLoader | FileLoader | MultiSchemesCRLLoader(CDP URLs)
 ├─ CRLReader   (crl/crlreader)         StreamingCRLFileReader → CRLProcessor callbacks
 └─ CRLStore    (crl/crlstore)          MapStore | LevelDbStore
```

### 6.2 CRL sources and location identifiers
- `crl_urls` → `URLLoader`, `crl_files` → `FileLoader` ("predefined CRLs"). During **Provision**
  they're registered with `Repository.RegisterCRL`, which stores their locations right away. They're
  then loaded once, independent of `crl_fetch_mode`, which is a CDP setting. Afterwards:
  - **Registration errors** (an invalid URL) fail provisioning, so Caddy refuses the config.
    Everything opened so far is closed again (`RevocationChecker.Provision` calls `Cleanup`). A
    **store that can't be opened** (for example because the leveldb lock is held by the Caddy next
    to a `caddy validate`) is **not** an error: the entry is registered without a store and opens it
    on its next load. `Provision` has no other side effects (see below), so `caddy validate` next to
    a running Caddy works.
  - **Everything else happens in the background** (`startBackgroundWork`), so Caddy never waits for
    the network: first leftover removal (§6.6), then the **predefined CRL watch**
    (`watchPredefinedCRLs`). Its first run loads or updates every predefined CRL; a failure logs
    "could not be loaded during startup". Afterwards, every `predefined_crl_retry_interval`
    (default 10s), each predefined CRL that is **not loaded or not fresh** is loaded again. That
    covers a network that comes up late, a CA that publishes late, and a store lost in a failed
    update. After each failure the next attempt of that CRL is delayed twice as long, from
    `predefined_crl_retry_interval` up to `update_interval`, counted from the end of the attempt
    (`retryDelay`). The delay resets once the CRL is usable. The watch is serialized with the
    regular updates through the checker's `updateMutex`. Downloads go through `loadCRLDetached`,
    which doesn't hold the entry lock while downloading, so a slow server never blocks handshakes.
  - With `predefined_crl_strict` (**default true**), `CRLRevocationChecker.IsRevoked` returns an
    error (deny) while any predefined CRL is not loaded or not fresh. With `false`, such a CRL is
    simply undetermined. Like all strict flags it only applies when the CRL check runs.
- The certificate's **CDP** (`CRLDistributionPoints`) → `MultiSchemesCRLLoader` over all `http*`
  CDP URLs (LDAP is skipped with a warning). It remembers the last loader that worked and falls
  back to the others.
- The **location identifier** is SHA-256 of the normalized URL or path. For CDP it's SHA-256 of the
  concatenated child identifiers. It's the map key and the leveldb directory name.
- Loaders retry 5 times, 500 ms apart (`CRLLoaderRetryCount` and `CRLLoaderRetryDelay`), and write
  to a temp file `work_dir/crl_*_tmp`.
- **HTTP downloads** go through `core/httpclient.Downloader` (the factory passes it to every
  `URLLoader`). It uses an **inactivity timeout** (`download_idle_timeout`, default 60s): connecting,
  the TLS handshake, waiting for the response headers and every pause between two received chunks
  may each take at most that long. A download that keeps receiving data isn't aborted, however
  long it takes. `download_max_duration` (default 0 = off) optionally caps each download attempt (up to 5 attempts per load), for
  servers that drip data. Only status 200 is accepted.

### 6.3 Fetch modes for CDP CRLs (`Repository.AddCRL`)
- `fetch_actively`: on the first handshake that sees an unknown CDP, the CRL is downloaded and
  parsed **inside the handshake** while holding the entry's write lock. Concurrent handshakes with
  the same CDP wait for it.
- `fetch_background`: an empty entry is registered and `loadInBackground` loads only that CRL.
  Until that finishes the entry is not `Loaded`, so it isn't used in lookups.
- **On-demand reload:** a handshake whose CDP CRL is not loaded or **not fresh** (expired after a
  restart, a CA that publishes late, a store lost in a failed swap) reloads it: inside the
  handshake with `fetch_actively`, in the background with `fetch_background`. To avoid a download
  per handshake while the server is down, this happens at most once per
  `predefined_crl_retry_interval` per CRL (`reserveReload`). The entry keeps the chains of the last
  handshake (`rememberChains`), so a reload or a regular update without a handshake can still
  verify the CRL's signature.
- If `AddCRL` fails (no HTTP CDP, for example only `ldap://` URLs, a download error, or a bad signature in `verify` mode), it logs a
  warning and the handshake continues. Only `crl_cdp_strict` turns this into a deny (next point).
- `crl_cdp_strict`: if the cert has a CDP and that CDP's entry is not `Loaded`, or none of its URLs is
  supported, → error (deny). Without strict mode such a CDP CRL simply can't decide.

### 6.4 Streaming reader (`crl/crlreader/streamingcrlfilereader.go`)
- Detects PEM or DER (`hashingcrlreaderfactory.go`, `core/pemreader`) and reads ASN.1 tag by tag
  without loading the file into memory.
- Finds the outer `signatureAlgorithm` first, picks the hash and verify strategies
  (`core/signatureverify`, supports RSA PKCS#1 v1.5 and ECDSA with SHA-1/224/256/384/512), then
  **hashes the `tbsCertList` bytes while parsing it**.
- For each revoked entry it calls `CRLProcessor.InsertRevokedCertificate`. The store key is
  `issuerDN + "_" + serial`. Per-entry certificate-issuer extensions (indirect CRLs) are not
  supported.
- CRL v1 and v2. Optional `nextUpdate`, `revokedCertificates` and `crlExtensions` are handled.
  CRL Number is recorded. Unknown **critical** CRL extensions cause the CRL to be rejected
  (`extensionsupport.CheckForCriticalUnhandledCRLExtensions`; only AKI and CRL Number count as
  handled).
- Returns a `CRLReadResult` (issuer, extensions, computed digest, signature) that is used for
  signature verification afterwards. The CRL's Authority Key Identifier is kept in the extended
  meta info (§6.8).
- **Untrusted input.** The CRL is read before its signature is checked, usually after a download
  over plain HTTP. Every element value is read through `asn1parser.readValue`/`ReadExpectedBytes`,
  which reject lengths that don't fit in `int64`, are negative or exceed `MaxElementLength`
  (1 MiB). The revoked entries are streamed, so no single element is large. `ReadCRL` turns a panic
  into a "malformed crl" error. The reader is fuzzed (`FuzzReadCRL`, §10).

### 6.5 Signature verification (`verifyCRLSignature` in `crlrepository.go`)
- Candidate signers come from `core.NewIssuerCertificateChains`: the client's verified chains
  **without the client certificate itself** (position 0), plus `trusted_signature_certs_files`.
  Every other chain certificate is a proven issuer, because chain verification checked that it
  signed the certificate below it. Its subject must equal the CRL issuer (§7). Each candidate's
  public key is tried against the digest.
- `IsCA` and `cRLSign` are **not** required, so old CAs without basic constraints or key usage
  keep working. A signer with key usage but without `cRLSign` only causes a warning.
- **Predefined CRLs** (`crl_urls`, `crl_files`) are loaded at startup without any client chain, so
  their only candidates are `trusted_signature_certs_files`. With `verify`, `validateConfig`
  therefore requires at least one trusted signature certificate
  (`validatePredefinedCRLSignatures`). Otherwise Caddy refuses to start.
- `verify`: if this fails, the CRL is rejected. Every load and update reads the CRL into a
  temporary store first and only swaps it into the store in use after the signature check, so a
  rejected CRL is never written there, also not on disk.
- `verify_log`: logs a warning and keeps the CRL.
- `none`: skips verification.
- The signer that worked is saved in the store (`#CRL_SIG_CERT#`) and reused as the trust anchor
  for later periodic updates, which have no client chain.
- If an update fails verification, the entry is marked `LastUpdateSignatureVerifyFailed`. On a later
  handshake, `tryUpdateSignatureCertFromChain` tries again with that client's chain. This handles
  signer key rollover.

### 6.6 Storage (`crl/crlstore`)
| | `MapStore` (memory) | `LevelDbStore` (disk) |
|---|---|---|
| Key for an entry | `issuerDN_serial` string | FNV-1a 64-bit hash of `issuerDN_serial` |
| Value | ASN.1-serialized `pkix.RevokedCertificate` | same |
| Metadata keys | `#META#`, `#META#_EXT`, `#CRL_SIG_CERT#`, `#CRL_LOCATIONS#` | same |
| Location | process memory | `work_dir/<configHash>/<locationID>/` |
| Survives restart | no | yes: used right away if trusted (see below) |
| Memory | about 500 MB per 1M entries (README) | roughly constant |

**Every load and update** builds a new temporary store (leveldb: a `crl_<uuid>_tmp` dir), fills it,
verifies the signature, and only then calls `swapStore` → `oldStore.Update(newStore)`. For leveldb
this closes both DBs, renames old → temp, renames new → final and reopens it. Every step retries for
Windows. If the swap fails, the store in use may be gone: the entry is kept **registered** but
marked not loaded and without store, and the next load (`ensureStore`) recreates it. For predefined
CRLs the watch does that within `predefined_crl_retry_interval`.

**A persisted store at startup** (`ensureStore`, `isTrustedStoredCRL`) is only used right away if
it can be trusted: in `verify` mode it must have a verified signer stored (`#CRL_SIG_CERT#`). A store
without one was written by a load whose signature check failed or by an older version, so its CRL is
loaded again instead. The CRL meta info (issuer, `thisUpdate`, `nextUpdate`) is cached in the entry
(`Entry.metaInfo`), so lookups don't read and decode it from the store.

**Cleanup of the disk storage:**
- Download temp files (`work_dir/crl_*_tmp`) are deleted after each download.
- Temporary databases of an update live **inside** the configuration directory
  (`work_dir/<hash>/crl_<uuid>_tmp`).
- Leftovers of both (from an interrupted download or update, or an old copy that couldn't be
  deleted) are removed by the background work of the CRL checker (`removeLeftovers` →
  `crlstore.DeleteLeftoverTempEntries`), but **only if not modified for an hour**
  (`crlstore.LeftoverMinAge`, newest time of the entry and its direct children). A download or
  update that is still running, of another configuration in the same `work_dir` or of the Caddy
  next to a `caddy validate`, keeps writing and is never removed. The daily storage cleanup (next
  point) removes them as well, so they can't pile up in a crash loop.
- **Unused configuration directories** are removed by `RevocationCheckerRepository.cleanUnusedStorage`
  (`storagecleanup.go`), 5 minutes after startup and then every 24 h, like Caddy's own storage
  cleaning. Only directories whose name is a config hash (64 lowercase hex characters) **and that
  were created by this plugin** are considered (`crlstore.IsStorageDir`): leveldb storage writes
  a marker file `.caddy-revocation-validator` into every configuration directory it creates, and a
  directory of an older version without marker is recognized by containing nothing but CRL
  databases. A directory of another program with a 64 hex name is never touched. They're
  considered in the work dirs of all active configurations, and those of active configurations are
  kept. Under the repository lock they're only **renamed** to `crl_unused_<hash>_tmp`, which is
  fast; they're removed after the lock is released, so handshakes don't stall. A rename target that
  can't be removed is a leftover and goes later. The cleanup doesn't happen in `Cleanup`, because Caddy calls that on every shutdown too, and
  CRLs on disk must survive restarts. The 5-minute delay lets Caddy provision all configurations
  first. **A `work_dir` must not be shared by several Caddy instances.** The worst case of removing
  a directory too early (an old configuration coming back) is that its CRLs are downloaded again.

### 6.7 Updates
- `initCRLUpdateTicker`: one update per `update_interval`. There's no update right away at
  startup: the predefined CRLs are loaded by the background work, and other CRLs are only added by
  handshakes, so an immediate run would download every predefined CRL a second time.
- `updateCRLs` holds the checker's own `updateMutex`. Non-forced runs are skipped if this checker's last update
  finished less than `interval/2` ago. Different configurations have separate checkers, so they never
  wait for or skip each other.
- `Repository.UpdateCRLs` re-fetches every known entry. Entries that aren't loaded get a first load.
- **Rollback protection** (`checkNotOlderThanCurrent`): an update whose `thisUpdate` is older than
  the CRL in use is rejected, and the current CRL is kept, so the CRL in use never goes back to
  an older version.
- Loading or updating to a CRL that is already expired logs a warning (`warnIfNotFresh`).

### 6.8 Lookup (`Repository.IsRevoked`)
It checks the certificate's issuerDN + serial against **every loaded CRL in the repository**, not
just the one from its CDP. The first hit means revoked. Entries that are not `Loaded` are skipped.

The result is **determined** (a trustworthy "good") only if at least one loaded CRL has the same
issuer DN as the certificate, **was signed with the key that issued the certificate**, and **is
fresh**. The issuer and dates come from the CRL meta info (`#META#`). The key is compared by
`signedWithKeyOf`: the certificate's Authority Key Identifier must match the CRL's own AKI (kept in
the extended meta info, `#META#_EXT`), or else the Subject Key Identifier of the CRL's verified
signer. A CA can have several keys under one name, for example after a key renewal (with Microsoft
AD CS `CA.crl` and `CA(1).crl`), and the CRL of one key says nothing about certificates of another.
Without these identifiers only the name is compared, as RFC 5280 allows. Otherwise the result is **undetermined**, for example with no CRL, only CRLs from
other issuers, a CDP CRL that is still loading, or an expired CRL. A failed CDP download in
non-strict mode also ends up undetermined unless another CRL from the same issuer is loaded.

**Freshness** (`checkCRLFreshness`, RFC 5280 §5.1.2.5): `thisUpdate ≤ now + 5 min` and, if present,
`nextUpdate ≥ now − 5 min` (`crlClockSkewTolerance`, fixed, the same tolerance as OCSP). A CRL
without `nextUpdate` counts as fresh. An expired CRL is still used for **revoked** entries,
because a revocation stays valid. It's not used to confirm "not revoked". With `crl_cdp_strict`,
an expired CDP CRL denies the connection (`CRL defined in CDP is not fresh`).

## 7. Issuer-candidate lookup (`core/certificatechains.go`)
`FindCertificateIssuerCandidates` (used by OCSP and CRL) follows RFC 5280 §5.2.1:
1. If an **Authority Key Identifier** with issuer + serial is present → match the candidate's
   serial and issuer DN.
2. Else if AKI `keyIdentifier` is present → match the candidate's **Subject Key Identifier**.
3. Else (no AKI) → match the subject DN to the issuer DN **and** the public-key algorithm.

In cases 1 and 2 the candidate's **subject DN must also equal the issuer DN**
(`filterCandidatesBySubject`). Otherwise a CRL could name one issuer and point its key identifier
at any other certificate.

The candidate pool is built by the caller. OCSP uses `NewCertificateChains` (every cert in the
verified chains plus the trusted responders). CRL uses `NewIssuerCertificateChains`, which leaves
out the client certificate. Configured trusted certs are added as single-cert chains.

## 8. Concurrency model
- `RevocationCheckerRepository` (global): RWMutex around map[configHash]entry.
- `crlrepository.Repository`: RWMutex around the entry map, plus one RWMutex per `Entry`. Lookups
  take a read lock. Load, update swap and signature-cert refresh take the write lock.
- The update mutex and the "last finished" time belong to each `CRLRevocationChecker`, so every
  configuration updates independently.
- Every `OCSPRevocationChecker` has its own cache (`responseCache`, guarded by its own mutex). Answers are
  only valid under the configuration that validated them, so configurations never share entries, and
  cleaning up one configuration doesn't touch another's cache.

## 9. Known issues

These are real behaviors of the current code. Agents must not assume the README is accurate here.
Fix each one in its own change, with tests.

| # | Area | Issue | Where |
|---|---|---|---|
| 1 | Caddyfile | **Fixed** (branch `bugfixes`): `ocsp_aia_strict` is parsed as a boolean. It used to be set to `false` whatever value was given, and invalid values are now rejected. | `caddyfile.go` `parseCaddyfileOCSPConfig` |
| 2 | Caddyfile | **Fixed** (branch `bugfixes`): unknown keys inside `cdp_config` used to be silently ignored, so a typo like `crl_cdp_strickt true` left strict mode off without any message. They're now rejected like in the other blocks. | `caddyfile.go` `parseCaddyfileCRLCDPConfig` |
| 3 | Mode | **Fixed** (branch `bugfixes`): the `prefer_*` modes now run the preferred method first and fall back only when it is undetermined. Strict modes deny without fallback. See §4. | `revocation_checker.go` |
| 4 | OCSP security | **Fixed** (branch `bugfixes`): responses are only used after the serial, CertID issuer, authorized signer and freshness checks. See §5 step 5. | `ocsp/responseverifier.go` |
| 5 | OCSP | **Fixed** (branch `bugfixes`): a failed issuer lookup is logged and gives an undetermined result. | `ocsp.IsRevoked` |
| 6 | OCSP | **Fixed** (branch `bugfixes`): the OCSP cache used to be one process-global table. An answer validated under one configuration's trusted responders and cache settings was also used by other configurations, and cleaning up one configuration flushed the cache of all. Each OCSP checker now has its own cache, and the `cache2go` dependency is gone. | `ocsp/responsecache.go` |
| 7 | Network | **Fixed** (branch `bugfixes`): CRL downloads use an inactivity timeout (`download_idle_timeout`, 60s) with an optional total cap (`download_max_duration`, off by default). OCSP requests use a total timeout (`request_timeout`, 10s). Non-200 responses are rejected, and so are OCSP bodies over 1 MB. Predefined CRLs load in the background, so a hanging server can't delay Caddy's start. | `core/httpclient` |
| 8 | Provision | **Fixed** (branch `bugfixes`): provisioning errors reach Caddy, a predefined CRL that can't be loaded is retried instead of breaking all handshakes (`predefined_crl_strict`, `predefined_crl_retry_interval`, §6.2), and a failed provisioning closes its stores. Fixed along with it: `fetch_background` together with `crl_urls`/`crl_files` always failed, background-loaded CDP CRLs could never be updated (no stored locations), and `Cleanup` after a config error panicked. | `revocation.go`, `crl/crlrevocationchecker.go`, `crlrepository.RegisterCRL` |
| 9 | Freshness | **Fixed** (branch `bugfixes`): an expired CRL no longer confirms "not revoked", and older CRLs are rejected on update. See §6.7 and §6.8. OCSP freshness is enforced too. | `crl/crlrepository` |
| 10 | Config | **Fixed** (branch `bugfixes`): `trusted_*_certs_files` accept DER and PEM, and every certificate of a PEM bundle is used. Before, only PEM worked, only the first certificate of a bundle was loaded, and a file starting with another PEM block (such as a key) failed. | `configparser.go` `parseCertsFromFile` |
| 11 | Lifecycle | **Fixed** (branch `bugfixes`): closed CRL entries and released checkers are removed from their maps instead of being set to `nil`, and a checker is unregistered even if its cleanup fails. The update goroutine leak is fixed too. An update that is already running when `Cleanup` is called finishes in the background, by design, so a reload isn't blocked. | `RevocationCheckerRepository.go`, `crlrepository.go` |
| 12 | Updates | **Fixed** (branch `bugfixes`): the update mutex and the time of the last update used to be package globals shared by all configurations, so one configuration's update could make another skip its own or wait for it. They now belong to each CRL checker. | `crl/crlrevocationchecker.go` |
| 22 | CRL download | **Open** (planned for v1.2): a running CRL download doesn't stop when Caddy reloads or shuts down, it only ends through `download_idle_timeout` or `download_max_duration`. `httpclient.Downloader.Download` creates its own context; passing the Caddy context down through the loaders would abort it with the configuration. | `core/httpclient`, `crl/crlloader` |
| 21 | Parser | **Fixed** (branch `bugfixes`, found by fuzzing): the ASN.1 reader allocated buffers of the size of an element's length field without a bound. A length beyond int64 made `make()` panic, a huge one allocated huge amounts of memory, and a panic in the regular CRL update ended the process. Lengths are bounded by `MaxElementLength` (1 MiB) now, `ReadCRL` turns panics into errors, and the update goroutine recovers. | `core/asn1parser`, `crl/crlreader` |
| 20 | Review | **Fixed** (branch `bugfixes`, findings of a second code review): in `prefer_ocsp` an OCSP "good" skipped the predefined CRLs (now always checked in the `prefer_*` modes). A CRL of another key of the same CA could confirm "good" (key identifiers are compared now). The storage cleanup removed any directory with a 64 hex name (now only marked ones). An expired CDP CRL was not reloaded on demand, and a CDP entry lost its chains after the first load (on-demand reload, chains kept). Also: leftovers removed daily, `download_max_duration` documented per attempt, a duplicate parser and a duplicate write removed. | `revocation_checker.go`, `crlrepository`, `storagecleanup.go` |
| 19 | Review | **Fixed** (branch `bugfixes`, findings of a code review): the first load of a CRL wrote into the store in use before its signature check, so with disk storage a rejected CRL was used after a restart (now temporary store + trusted-store check). A failed store swap removed the entry, and a predefined CRL was lost until restart (entry kept, store recreated). An expired predefined CRL was only retried at the next regular update (now watched). `caddy validate` next to a running Caddy failed on the store lock and could remove its running downloads (store-open errors non-fatal, leftovers only after an hour). Also: retry backoff, janitor doesn't hold the lock while deleting, no double download at startup, cached CRL meta info. | `crlrepository`, `crlrevocationchecker.go`, `storagecleanup.go` |
| 18 | Config | **Fixed** (branch `bugfixes`): `crl_urls`/`crl_files` with `signature_validation_mode verify` but without `trusted_signature_certs_files` could never be verified, because they're loaded at startup when no client chain is available. They never loaded, and with `predefined_crl_strict` every client was denied forever. `validateConfig` now rejects this combination with a clear message. Found by the integration test. | `revocation.go` `validatePredefinedCRLSignatures` |
| 17 | CRL | **Fixed** (branch `bugfixes`): a client certificate whose CDP only has unsupported URLs (for example `ldap://`, as Microsoft AD CS issues by default) was denied even without `crl_cdp_strict`, because the lookup returned "no suitable crl loader found" as an error. Now such a CDP CRL just can't decide, and only strict mode denies. Found by `TestCDPWithOnlyUnsupportedSchemes`. | `crlrepository.IsRevoked` |
| 13 | Storage | **Fixed** (branch `bugfixes`): directories of configurations that are no longer used are removed 5 minutes after startup and then daily (§6.6). Leftover temporary databases inside a configuration directory are removed at startup too. Before, the startup cleanup only looked directly in `work_dir` and never found them, although the log promised it. | `storagecleanup.go`, `crlstore.DeleteLeftoverTempEntries` |
| 16 | CRL deadlock | **Fixed** (branch `bugfixes`): `AddCRL` held the entry's write lock while calling `tryUpdateSignatureCertFromChain`, which locks it again. After a CRL update failed signature verification (for example after a CA key rollover), the next handshake with that CDP hung forever, and so did every later lookup of that CRL. Now the flag is read under a short read lock, and the signer repair from §6.5 works (`crlsignerrollover_test.go`). | `crlrepository.AddCRL` |
| 15 | CRL security | **Fixed** (branch `bugfixes`): the client certificate no longer counts as a CRL signer candidate, and a candidate's subject must equal the CRL issuer. `IsCA`/`cRLSign` are intentionally not required (§6.5). | `core.NewIssuerCertificateChains`, `core.FindCertificateIssuerCandidates` |
| 14 | Scope | Only the leaf is checked. There's no AIA CA-issuer fetching, no LDAP CDP, no indirect CRLs, and no configurable OCSP/CRL location override. **Planned:** `revocation_check_scope` with `leaf` or `chain` (default `leaf`), strict flags apply to every checked certificate, mode order per certificate. | see README *Todos* |

## 10. Test map
| Package | Tests | Notes |
|---|---|---|
| `integration` | yes | real Caddy, started in-process, with an HTTPS server that requires client certificates, a local OCSP responder and CRL server. Covers predefined and CDP CRLs (memory/disk), CDP fallback URL, all strict modes, OCSP caching, `prefer_*` order, the predefined CRL retry, `disabled`, and the Caddyfile path. Skipped with `-short` |
| `crl` (edge cases) | yes | `crledgecases_test.go`: concurrent handshakes download a CDP CRL once, `fetch_background`, regular updates, retry after server errors, a CDP that serves no CRL, only unsupported CDP schemes |
| `crl/crlrepository` (edge cases) | yes | `crledgecases_test.go`: 20000-entry CRL (map and leveldb), empty, PEM, unknown critical/non-critical extensions, broken files |
| fuzzing | yes | `FuzzReadCRL` (`crl/crlreader`, with a regression corpus in `testdata/fuzz`) and `FuzzVerifyResponse` (`ocsp`). Their seeds and corpus run with every `go test`, the fuzzers themselves with `-fuzz` (see AGENTS.md) |
| `ocsp` (edge cases) | yes | `ocspedgecases_test.go`: unusable responses fall back to the next responder, error statuses, issuer missing from the chain, non-HTTP responders, answers for another CA |
| `crl/crlrepository` (storage and keys) | yes | `storesafety_test.go`: a CRL with an invalid signature is never stored (also across restarts), a verified CRL survives restarts, stored CRLs without verified signer are not trusted in `verify` mode, recovery after a failed store swap. `keyrenewal_test.go`: the CRL of a renewed CA key doesn't cover certificates of the old key, key identifiers survive restarts. `crlsignerrollover_test.go`: signer key rollover |
| root (certificate files) | yes | `certfile_test.go`: PEM, DER, bundles, other PEM blocks, errors |
| root (config) | yes | `configparser_test.go`: every invalid value, defaults, config hash, `work_dir` validation |
| `core/...` | yes | asn1, hashing, pemreader, signature strategies, chains |
| `crl/crlloader` | yes | slow (~10 s) because of the retry delays |
| `core/httpclient` | yes | local servers: slow but steady (not aborted), stalling, no response, 404, dripping with and without a cap, OCSP total timeout and size limit |
| `crl/crlreader` | yes | uses `testdata/*.crl`/`*.pem`, including padding and no-extension cases |
| `crl/crlrepository`, `crl/crlstore` | yes | leveldb tests create temporary dirs. `tempcleanup_test.go`: leftover temporary databases. `crlsignature_test.go`: CRL signer rules with real CRLs. `crlfreshness_test.go`: expiry, strict mode, rollback |
| root package | yes | mode order, fallback and strict behavior (`revocation_checker_test.go`, fake methods), Caddyfile parsing of `ocsp_aia_strict` and the README example (`caddyfile_test.go`) |
| `ocsp` | yes | local `httptest` OCSP responder with a generated CA: good, revoked, unknown, unreachable, strict, cache. `responsecache_test.go`: expiry, pruning, configurations don't share answers or flush each other. `responseverifier_test.go` covers accepted signers and rejected responses (unknown or self-signed signer, delegated responder without EKU, expired or from another CA, wrong serial, wrong issuer, stale) |
| `crl` (checker) | yes | predefined CRLs: load at startup, `fetch_background`, missing file with retry, strict and non-strict, invalid URL, `Cleanup` (`crlrevocationchecker_test.go`) |
| root package (provisioning) | yes | `storagecleanup_test.go`: unused config directories, unreachable CRL server, stores closed after failed provisioning, `Cleanup` after a config error, defaults, config hash unchanged (`provision_test.go`) |
| `config` | **none** | plain structs |
