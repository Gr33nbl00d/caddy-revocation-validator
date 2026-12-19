# Caddy Client Certificate Revocation Validator Plugin

This caddy plugin enables revocation check support for client certificates.
In your caddy json file revocation support can be added by adding a verifier to your client_authentication section.

# Code Quality Status
[![Build](https://github.com/Gr33nbl00d/caddy-revocation-validator/actions/workflows/ci.yml/badge.svg)](https://github.com/Gr33nbl00d/caddy-revocation-validator/actions/workflows/ci.yml)
[![CodeQL](https://github.com/Gr33nbl00d/caddy-revocation-validator/actions/workflows/github-code-scanning/codeql/badge.svg)](https://github.com/Gr33nbl00d/caddy-revocation-validator/actions/workflows/github-code-scanning/codeql)

[![Lines of Code](https://sonarcloud.io/api/project_badges/measure?project=Gr33nbl00d_caddy-revocation-validator&metric=ncloc)](https://sonarcloud.io/summary/new_code?id=Gr33nbl00d_caddy-revocation-validator)
[![Maintainability Rating](https://sonarcloud.io/api/project_badges/measure?project=Gr33nbl00d_caddy-revocation-validator&metric=sqale_rating)](https://sonarcloud.io/summary/new_code?id=Gr33nbl00d_caddy-revocation-validator)
[![Reliability Rating](https://sonarcloud.io/api/project_badges/measure?project=Gr33nbl00d_caddy-revocation-validator&metric=reliability_rating)](https://sonarcloud.io/summary/new_code?id=Gr33nbl00d_caddy-revocation-validator)
[![Security Rating](https://sonarcloud.io/api/project_badges/measure?project=Gr33nbl00d_caddy-revocation-validator&metric=security_rating)](https://sonarcloud.io/summary/new_code?id=Gr33nbl00d_caddy-revocation-validator)
[![Bugs](https://sonarcloud.io/api/project_badges/measure?project=Gr33nbl00d_caddy-revocation-validator&metric=bugs)](https://sonarcloud.io/summary/new_code?id=Gr33nbl00d_caddy-revocation-validator)
[![Vulnerabilities](https://sonarcloud.io/api/project_badges/measure?project=Gr33nbl00d_caddy-revocation-validator&metric=vulnerabilities)](https://sonarcloud.io/summary/new_code?id=Gr33nbl00d_caddy-revocation-validator)
[![Code Smells](https://sonarcloud.io/api/project_badges/measure?project=Gr33nbl00d_caddy-revocation-validator&metric=code_smells)](https://sonarcloud.io/summary/new_code?id=Gr33nbl00d_caddy-revocation-validator)
[![Technical Debt](https://sonarcloud.io/api/project_badges/measure?project=Gr33nbl00d_caddy-revocation-validator&metric=sqale_index)](https://sonarcloud.io/summary/new_code?id=Gr33nbl00d_caddy-revocation-validator)
[![Duplicated Lines (%)](https://sonarcloud.io/api/project_badges/measure?project=Gr33nbl00d_caddy-revocation-validator&metric=duplicated_lines_density)](https://sonarcloud.io/summary/new_code?id=Gr33nbl00d_caddy-revocation-validator)
[![Coverage](https://sonarcloud.io/api/project_badges/measure?project=Gr33nbl00d_caddy-revocation-validator&metric=coverage)](https://sonarcloud.io/summary/new_code?id=Gr33nbl00d_caddy-revocation-validator)

<!--[![Quality gate](https://sonarcloud.io/api/project_badges/quality_gate?project=Gr33nbl00d_caddy-revocation-validator)](https://sonarcloud.io/summary/new_code?id=Gr33nbl00d_caddy-revocation-validator)-->

# Features

* OCSP & CRL support
* OCSP response caching
* CRL stream based parsing to support CRLs with millions of entries
* Different CRL Storage modes
    * Memory based (Maximum performance, memory usage depends on crl size)
    * Persistent disk based via leveldb (High performance with minimal constant memory usage)
* CDP Support (CRL Distribution Point extension)
* Different CRL fetch modes (Fetch actively to not fail on first request)
* CRL Signature validation with different modes (fail/log/ignore)
* CRL CDP Strict modes to ensure if a CRL location is defined via CDP connection is only allowed if at least one entry was successfully checked
* OCSP AIA Strict modes to ensure if an OCSP server was defined in AIA connection is only allowed if at least one entry was successfully checked

# Motivation

After I found out that most webservers even the famous nginx are not really compliant to the official RFC specs My goal is to get a full RFC compliant high performant client certificate revocation
support which also supports big CRL list without running out of memory.

# Requirements

Minimum supported caddy version is 2.5.2
For 1.0.5 minimum supported caddy version 2.8.4

# Getting started
## Installation
You first need to build a new caddy executable with this plugin.
The easiest way is to do this with xcaddy.

Install xcaddy :

```go install github.com/caddyserver/xcaddy/cmd/xcaddy@latest```

After xcaddy installation you can build caddy with this plugin by executing:

```xcaddy build latest --with github.com/gr33nbl00d/caddy-revocation-validator```

The easiest way to use this plugin is to enable client revocation support via CDP and AIA certificate extensions. This requires that the client certificates has either CDP or AIA or both extensions
defined

Minimal JSON config for OCSP and CRL support via CDP/AIA

```json
"client_authentication": {
"trusted_ca_certs_pem_files": [
  "./certificates/ca.pem"
],
"mode": "require_and_verify",
		"verifiers": [
			{
				"verifier" : "revocation",
				"mode" : "prefer_ocsp",
				"crl_config": {
				  "work_dir": "./crlworkdir"
				},
				"ocsp_config": {
					"default_cache_duration" : "10m"
				}
			}
		]
}
```

Revocation check support can be also configured in the caddyfile syntax:

# Example caddyfile config
Note to caddyfile config: Json Array structures like "crl_urls" or "crl_files" are represented in caddyfile by multiple "crl_url" or "crl_file" entries.
This is the standard way in caddyfile to represent arrays or lists. As the caddyfile has no native "array/list" support to keep it simple.
Dont try to use "crl_files" or "crl_urls" keyword in caddyfile. Instead use multiple "crl_file" or "crl_url" entries. They will be joined to an array automatically.
```
client_auth {
  mode require_and_verify
  trusted_ca_cert_file   ./certificates/customerca.crt
  verifier revocation {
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
  }
}	  
```

# Full JSON Config Example

```json
"client_authentication": {
"trusted_ca_certs_pem_files": [
  "./certificates/ca.pem",
],
"mode": "require_and_verify",
		"verifiers": [
			{
				"verifier" : "revocation",
				"mode" : "prefer_ocsp",
				"crl_config": {
				  "work_dir": "./crlworkdir",
				  "storage_type" : "memory",
				  "update_interval" : "1m",			  
				  "signature_validation_mode" : "verify",
				  "crl_files" : ["./customcrls/custom.crl.pem"],
				  "crl_urls" : ["http://myserver/custom.crl.pem"],
				  "trusted_signature_certs_files" :["./certificates/customcacert.pem"],
				  "predefined_crl_strict" : true,
				  "predefined_crl_retry_interval" : "10s",
				  "download_idle_timeout" : "60s",
				  "download_max_duration" : "0s",
				  "cdp_config": {
					"crl_fetch_mode" : "fetch_actively",
					"crl_cdp_strict" : true
				  }
				},
				"ocsp_config": {
					"default_cache_duration" : "1m",
			                "trusted_responder_certs_files": [								
						"./certificates/responderca.crt"
					],
	                                "ocsp_aia_strict" : true,
	                                "request_timeout" : "10s"
				}
			}
		]
}
```

# Config Structure
## mode
Defines the "Revocation Check Mode"

Possible Values:
>prefer_ocsp
> 
> Description: Prefer to check OCSP server but also check CRL if no OCSP server is known or can be accessed

>prefer_crl
> 
> Description: Prefer to check CRL but also check OCSP server if no CRL is known or can be accessed

>ocsp_only 
>
> Description: Only check OCSP servers if present, ignores all CRLs defined by CDP or config

>crl_only
>
> Description: Only check CRLs if present, ignores all OCSP servers defined by AIA or config

>disabled
>
> Description: Disables revocation checking

How the `prefer_*` modes decide:
* CRLs from `crl_urls` and `crl_files` are **always** checked first. They are configured on purpose, for example to revoke certificates the CA's OCSP responder doesn't know about, so a certificate listed in them is denied even if OCSP says it is good. The preference only decides between OCSP and the CRLs from the certificate's CDP extension.
* The preferred method runs first. If it gives a definite answer, it decides and the other method is skipped.
  OCSP gives a definite answer when a responder says "good" or "revoked". A CRL gives one when a loaded CRL from the certificate's issuer is available.
* If the preferred method can't decide, the other method is tried. Examples: no OCSP server in AIA, the responder is unreachable or answers "unknown", or no CRL from the issuer is loaded.
* Strict modes always fail. If `ocsp_aia_strict` or `crl_cdp_strict` is set and that method can't decide, the connection is denied, and there is no fallback to the other method.
* If neither method can decide and no strict mode applies, the connection is allowed and a warning is logged.

## crl_config
Certificate Revocation List Configuration (Optional)
### work_dir
Configures the working directory for temporary CRL downloads and for disk based persistent CRLs

With `storage_type disk` every revocation configuration stores its CRLs in its own subdirectory (named after a hash of the configuration), so they survive restarts.
When the configuration changes, a new subdirectory is created. Subdirectories that no active configuration uses any more are removed automatically, first a few minutes after startup and then once a day. Only subdirectories created by this plugin are removed: they contain a marker file `.caddy-revocation-validator` (or, from older versions, nothing but CRL databases).
Leftovers of interrupted CRL downloads and updates are removed in the background, once they have not been modified for an hour, so downloads that are still running are never touched.
`caddy validate` can be run next to a running Caddy: a CRL store that is locked by the running Caddy is not an error.

A `work_dir` must not be shared by several Caddy instances: the subdirectories of the other instances would look unused and be removed.
### storage_type
Configures how to store CRLs locally
Supported Values:
>disk
>
> Description: Stores CRL entries in a level db based file (still fast but slower than memory).
> Disk is the default for CRL persistence.
> Access times measured for a 1 million entry CRL was 1 millisecond
> Memory usage of caddy is not dependent on CRL size
> This is recommended for systems with giant CRLs or servers with low memory
> 

>memory
>
> Description: Stores CRL entries in a memory based map (very fast but memory consumption of caddy depends on CRL size).
> For most use cases where CRLs do not grow that much, it should be ok.
> Memory usage of caddy for a CRL with 1 million entries is about 500mb
> This is recommended for systems with typical sized CRLs and typical server memory  

### update_interval
The interval in which the already known CRLs will be updated. (Optional) (Default: 30 minutes)
Valid time units are “ns”, “us” (or “µs”), “ms”, “s”, “m”, “h”

See: https://pkg.go.dev/time#ParseDuration

### CRL freshness
A CRL is only trusted to confirm that a certificate is *not* revoked while it is fresh:
its `thisUpdate` is not in the future and its `nextUpdate` (if present) has not passed, with a fixed tolerance of 5 minutes for clock skew.
* An expired CRL is still used to deny certificates it lists as revoked.
* For other certificates an expired CRL gives no answer. In `prefer_*` modes OCSP is tried instead, and with `crl_cdp_strict` the connection is denied.
* An update that downloads a CRL older than the one in use (by `thisUpdate`) is rejected, and the current CRL is kept.

Choose an `update_interval` well below your CA's CRL validity period so that a new CRL is fetched before the old one expires.

### signature_validation_mode
Configures the signature validation or the CRL

Supported Values:
>none
>
> Description: Do not verify the signature

>verify
>
> Description: Verifies the signature during CRL parsing. Will not accept CRL if validation failed

>verify_log
>
> Description: Verifies the signature during CRL parsing. Will log a warning if the signature validation failed but will still accept the CRL


### crl_urls 
(Optional) A predefined list of http(s) urls pointing to CRLs. These lists will be checked for all client certificates.
The predefined CRLs will be loaded on startup and updated cyclic.
PEM and DER encoding are both supported
With `signature_validation_mode verify` (the default) the CA certificate that signs these CRLs must be configured in `trusted_signature_certs_files`, otherwise Caddy refuses to start (see there).

### crl_files
(Optional) A predefined list of files pointing to CRLs. These lists will be checked for all client certificates.
The predefined CRLs will be loaded on startup
PEM and DER encoding are both supported
Like `crl_urls`, they need `trusted_signature_certs_files` with `signature_validation_mode verify`.

### trusted_signature_certs_files
(Optional) A predefined list of files of CA certificates which are trusted for CRL signing.
* **Required for `crl_urls` and `crl_files`** with `signature_validation_mode verify` (the default): these CRLs are loaded at startup, before any client connects, so the CA certificate of a client's chain is not available to verify them. Without a certificate here Caddy refuses to start.
* For CRLs from the CDP extension of client certificates it is optional: their signature is verified with the CA certificates of the client's chain. Configure a certificate here only if the CRL is signed by a certificate that is not part of that chain.
PEM and DER encoding are both supported. A PEM file may contain several certificates (a bundle), and all of them are used. Other PEM blocks, such as keys, are ignored.

A CRL signature is accepted from a CA certificate of the client's chain (never the client certificate itself) or from one of these certificates.
In both cases the certificate's subject must match the issuer named in the CRL.
A signer whose key usage extension lacks `cRLSign` is still accepted, but a warning is logged.

### predefined_crl_strict
Configures if connections are denied while a CRL from `crl_urls` or `crl_files` is not loaded or has expired (Optional) (Default: true)

A predefined CRL that can't be loaded during startup, for example because the network is not up yet after a reboot or the file is missing, does **not** stop Caddy from starting.
Predefined CRLs are loaded in the background, so Caddy never waits for the network during startup.
If one can't be loaded, a warning is logged and the CRL is retried every `predefined_crl_retry_interval` until it loads.
With `predefined_crl_strict` the first clients may therefore be denied for a moment after startup, until the CRL has loaded.
>true
>
> Description: Until every predefined CRL is loaded (and while one of them has expired, see [CRL freshness](#crl-freshness)), client certificates are denied when the CRL check runs.
> Predefined CRLs apply to all client certificates, so no certificate can be checked completely without them.

>false
>
> Description: A predefined CRL that is not loaded or has expired gives no answer. In `prefer_*` modes OCSP is tried instead; otherwise the connection is allowed and a warning is logged.

Like the other strict options this only applies when the CRL check runs: in `prefer_ocsp` mode a definite OCSP answer skips the CRL check.
Note that the default (`true`) differs from `crl_cdp_strict` (`false`).

Errors in the configuration itself, such as an invalid URL, still stop Caddy from starting (or reject a reload, keeping the old configuration running).

### predefined_crl_retry_interval
How often a CRL from `crl_urls` or `crl_files` that can't be used is retried (Optional) (Default: 10s)
A predefined CRL is retried when it is not loaded (for example the network is not up yet) or has expired (for example the CA publishes late).
After each failed attempt the next one waits twice as long, up to `update_interval`: with the default values 10s, 20s, 40s, … up to 30m. Once the CRL is usable again, the next failure starts at 10s again.
Valid time units are “ns”, “us” (or “µs”), “ms”, “s”, “m”, “h”. A usable CRL is updated every `update_interval` like all other CRLs.
The same interval also limits how often a handshake reloads a CRL from a certificate's CDP that is not loaded or has expired (at most once per interval and CRL).

### download_idle_timeout
Aborts a CRL download when nothing has happened for this time (Optional) (Default: 60s)
"Nothing happened" means no connection could be made, no response arrived, or no data was received since the last chunk.
A download that keeps receiving data is **not** aborted, however long it takes, so large CRLs over slow links still work.
A failed download is retried up to 5 times.

### download_max_duration
Aborts a CRL download attempt that takes longer than this, even if data keeps arriving (Optional) (Default: 0 = no limit)
The limit applies to each attempt: a failed download is retried up to 5 times, so one load can take up to about 5 times this value.
Set it to protect against a server that sends data so slowly that `download_idle_timeout` never fires.

A CRL download only succeeds with HTTP status 200. Any other status (for example an error page with 404) counts as a failed download.

### cdp_config
Configures how CDP (Certificate Distribution Point Extension) entries in the client certificate are used

#### crl_fetch_mode
Configures how and when CRLs are downloaded for the first time
Possible Values:
>fetch_actively
>
> Description: If a CRL defined in a client cert CDP is not known/loaded during handshake
> it is downloaded and the client connection will wait till the download and parsing is finished
> Also other clients connecting in the same time with the same CDP will wait for the download of the first connection to finish

>fetch_background
>
> Description: If a CRL defined in a client cert CDP is not known/loaded during handshake download will be triggered in background

The same applies to a CDP CRL that has expired, for example after a restart or because the CA publishes late: with `fetch_actively` the handshake reloads it and waits, with `fetch_background` it is reloaded in the background. Such a reload happens at most once per `predefined_crl_retry_interval` and CRL.

#### crl_cdp_strict
Configures if CRL checking is mandatory to allow a connection if CDP is defined (Optional) (Default: false)
In strict mode it is required that if a CDP is defined inside the certificate.
The CRL needs to be downloaded from one of the CDP locations and needs to be checked to gain access
If the CRL can not be downloaded, the validation of the crl signature failed (see signature_validation_mode),
or the CRL is not downloaded yet (see crl_fetch_mode), or the CRL has expired (see [CRL freshness](#crl-freshness)), connection is denied.
The denial is final. In `prefer_crl` mode, OCSP is not tried as a fallback.
This only applies when the CRL check runs. In `prefer_ocsp` mode, a definite OCSP answer skips the CRL check.

## ocsp_config
Configures OCSP revocation checks
### default_cache_duration
The default time to cache OCSP responses valid time units are “ns”, “us” (or “µs”), “ms”, “s”, “m”, “h”
If the default time is zero no caching will be performed.
If the OCSP responder has defined a "NextUpdate" time the caching time will be time from now on till the next update (plus 5 minutes clock skew tolerance),
in this case default_cache_duration will be ignored

## trusted_responder_certs_files
(Optional) A predefined list of files of CA certificates which are trusted to verify the OCSP response signature.
These certificates will be used to verify OCSP response signature if the ocsp response signature cert is not part of the client cert chain.
If the signature cert is part of the client cert chain there is no need to configure a certificate here.
PEM and DER encoding are both supported. A PEM file may contain several certificates (a bundle), and all of them are used. Other PEM blocks, such as keys, are ignored.

### OCSP response validation
An OCSP response is only used if all of the following hold (RFC 6960 section 3.2):
* It contains an answer for the serial number of the client certificate, and that answer names the certificate's issuer.
* It is signed by one of:
  * the issuer of the client certificate,
  * a delegated responder certificate issued by the issuer, which has the OCSP signing extended key usage and is currently valid,
  * a certificate from `trusted_responder_certs_files`, or a delegated responder certificate issued by one of them.
* It is fresh. `thisUpdate` must not be in the future and `nextUpdate` (if present) must not have passed, with a tolerance of 5 minutes for clock skew.

A response that fails these checks is ignored and the next OCSP server is tried. If no server gives a valid response, OCSP can't decide (see [mode](#mode) and [ocsp_aia_strict](#ocsp_aia_strict)).

### request_timeout
The maximum time one OCSP request may take in total, including connecting, sending the request and receiving the response (Optional) (Default: 10s)
OCSP requests run inside the TLS handshake, so the client waits during this time. Unlike CRL downloads this is a total timeout: OCSP responses are small, and a responder that sends data very slowly must not hold the handshake open.
When the time is up the request counts as failed and the next OCSP server of the certificate is tried. Successful answers are cached (see `default_cache_duration`), so later handshakes don't wait.
Only HTTP status 200 is accepted, and responses larger than 1 MB are rejected.

### ocsp_aia_strict
Configures if OCSP checking is mandatory to allow a connection if AIA is defined (Optional) (Default: false)
In strict mode it is required that if an OCSP server is defined inside AIA extension at least
one OCSP server defined can be contacted to check for revocation. Or a valid response of one of the OCSP server is inside the cache 
If no OCSP server can be contacted and no cached response is present or the validation of the OCSP response signature failed connection is denied.
A response with status "unknown" does not count as a successful check.
The denial is final. In `prefer_ocsp` mode, the CRL is not tried as a fallback.

# Caddyfile Config
Instead of the standard JSON config, this plugin can also be configured via [caddyfile](#example-caddyfile-config).

## Minimal Example
```
  tls ./certificates/server.key {
    ca_root ./certificates/ca.pem
	client_auth {
		mode                   require_and_verify
		trusted_ca_cert_file   ./certificates/ca.crt
		verifier revocation {
		    mode crl_only
                    crl_config {
                        work_dir "./workdir"
                        storage_type memory
                        update_interval 30m
                        signature_validation_mode verify_log
                        trusted_signature_cert_file "./certificates/ca.crt"
                        cdp_config {
                           crl_fetch_mode fetch_actively
                           crl_cdp_strict true
                        }
                    }
            ocsp_config {
              default_cache_duration 30m
              ocsp_aia_strict true
            }

```
## Todos:

Some features are still missing:

* Revocation checking of intermediate CA certificates. Only the client certificate is checked today. Planned as option `revocation_check_scope` (`leaf` or `chain`, default `leaf`)
* LDAP Support for CDPs in CRLs is missing (`ldap://` CDP entries are skipped)
* Allow overriding of OCSP locations and CRL locations via config
* Support AIA extension to retrieve certificate from url if defined (CRL+OCSP)
* OCSP Caching is not fully compliant with RFC 5019 Section 6 - Caching Recommendations as HTTP caching directives are not used
* Support more CRL signature algorithms: only RSA PKCS#1 v1.5 and ECDSA are supported, RSA-PSS and Ed25519 are missing (a CRL signed with them can't be verified)
* Export metrics through Caddy's Prometheus metrics, for example the age and `nextUpdate` of each CRL, failed downloads and retries, and OCSP response times
* Add a section "Recommended settings" to this README that explains when to enable the strict options (`crl_cdp_strict`, `ocsp_aia_strict`), and the trade-off between availability and security. The defaults allow a connection when the revocation status can't be determined

Some technical debt:

* Add fuzz tests (Go native fuzzing) for the ASN.1 and streaming CRL parser, which processes CRLs downloaded over plain HTTP

Known limitation:

* Revocation is checked during the TLS handshake. Connections that are already established stay open when their client certificate is revoked later.
