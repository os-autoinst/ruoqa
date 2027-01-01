# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.4.3](https://github.com/os-autoinst/ruoqa/compare/v0.4.2...v0.4.3) - 2027-01-01

### Other

- tighten AGENTS.md around agent pitfalls

## [0.4.2](https://github.com/os-autoinst/ruoqa/compare/v0.4.1...v0.4.2) - 2027-01-01

### Added

- *(client)* expose status and headers with parsed responses
- *(consts)* add valid_job_id and resync openQA pin

### Other

- *(deps)* update dependencies
- point repo links at os-autoinst and fix stale README
- *(auth)* correct how openQA signs a format query key
- *(deps)* bump the cargo-minor-patch group with 3 updates
- *(deps)* bump the cargo-minor-patch group with 4 updates
- *(deps)* bump serde-saphyr from 2.2.0 to 3.0.0

## [0.4.1](https://github.com/os-autoinst/ruoqa/compare/v0.4.0...v0.4.1) - 2026-12-08

### Added

- decode gzip responses, brotli/zstd/deflate opt-in

### Fixed

- *(client)* let reqwest replay refused HTTP/2 streams
- *(deps)* bump serde_json to 1.0.157 for RustSec advisories

### Other

- *(deny)* allow BSD-2-Clause
- pin h2c through an injected client
- *(deps)* bump the cargo-minor-patch group with 2 updates
- *(deps)* bump release-plz/action

## [0.4.0](https://github.com/os-autoinst/ruoqa/compare/v0.3.4...v0.4.0) - 2026-11-24

### Added

- *(consts)* add calculate_aggregate_status

### Fixed

- *(consts)* [**breaking**] re-sync status priorities with openQA 36fda30d5d
- *(deps)* bump url to 2.5.9 for RUSTSEC-2026-0592

### Other

- *(auth)* note openQA's server-side format rewrite
- *(deps)* bump the cargo-minor-patch group with 3 updates
- *(deps)* bump release-plz/action
- *(deps)* bump serde-saphyr
- *(deps)* bump release-plz/action

## [0.3.4](https://github.com/os-autoinst/ruoqa/compare/v0.3.3...v0.3.4) - 2026-10-27

### Other

- *(consts)* re-pin to openQA caa99968f2 and document timeout_exceeded
- *(policy)* refresh openqa-cli retry_tx description
- *(deps)* bump release-plz/action

## [0.3.3](https://github.com/os-autoinst/ruoqa/compare/v0.3.2...v0.3.3) - 2026-10-20

### Other

- *(deps)* bump release-plz/action
- *(deps)* bump serde-saphyr to 2 and refresh lockfile
- *(deps)* bump the cargo-minor-patch group with 2 updates
- *(deps)* bump release-plz/action
- *(deps)* bump tokio
- satisfy clippy assert_is_empty lint
- *(deps)* bump tokio-rustls
- *(deps)* bump thiserror in the cargo-minor-patch group
- *(deps)* bump release-plz/action in the actions group

## [0.3.2](https://github.com/mimi1vx/ruoqa/compare/v0.3.1...v0.3.2) - 2026-09-23

### Added

- *(auth)* support openQA personal access tokens via Bearer auth

### Fixed

- *(auth)* sign the query in openQA's canonical form

### Other

- document timeouts for long-running openQA writes
- correct upstream references
- *(deps)* bump serde-saphyr in the cargo-minor-patch group
- *(deps)* bump release-plz/action in the actions group

## [0.3.1](https://github.com/mimi1vx/ruoqa/compare/v0.3.0...v0.3.1) - 2026-09-15

### Other

- *(deps)* bump rustls to 0.23.45, rustls-webpki to 0.103.15
- *(deps)* bump the cargo-minor-patch group across 1 directory with 4 updates
- *(deps)* bump release-plz/action in the actions group

## [0.3.0](https://github.com/mimi1vx/ruoqa/compare/v0.2.0...v0.3.0) - 2026-08-25

### Fixed

- *(client)* allow result_large_err on the remaining Error-returning fns

### Other

- *(error)* [**breaking**] box Url fields so Result stays small
- *(deny)* skip known duplicate transitives, trim unused licenses

## [0.2.0](https://github.com/mimi1vx/ruoqa/compare/v0.1.4...v0.2.0) - 2026-08-11

### Added

- *(consts)* mirror the current OpenQA::Jobs::Constants
- *(client)* support sub-path openQA deployments
- *(client)* classify response bodies instead of assuming JSON
- *(client)* [**breaking**] resolve API credentials from the environment as one pair

### Fixed

- *(config)* [**breaking**] stop merging /etc and user client.conf across tiers
- *(consts)* order STATES by job lifecycle like openQA does
- *(tls)* warn wherever certificate verification is disabled
- *(policy)* harden retry backoff and response-cap arithmetic against panics
- *(client)* [**breaking**] stop replaying non-idempotent writes after retryable statuses
- *(client)* make the retry deadline bound the whole operation
- *(client)* reject cross-origin and non-relative request paths
- *(client)* follow redirects the way openQA's client does
- *(auth)* sign the URL the server receives

### Other

- scope out the openQA worker protocol
- *(deps)* bump serde-saphyr in the cargo-minor-patch group
- *(policy)* say which upstream client upstream_compat mirrors

## [0.1.4](https://github.com/mimi1vx/ruoqa/compare/v0.1.3...v0.1.4) - 2026-08-05

### Fixed

- *(security)* redact URL userinfo from errors, logs, and Debug output

### Other

- add project logo and GitHub social preview header
- *(release)* let release-plz publish so the tag order fixes itself

## [0.1.3](https://github.com/mimi1vx/ruoqa/compare/v0.1.2...v0.1.3) - 2026-08-04

### Added

- *(client)* support injecting a pre-built reqwest::Client

### Other

- *(release)* invoke crates.io publish from release-plz directly

## [0.1.2](https://github.com/mimi1vx/ruoqa/compare/v0.1.1...v0.1.2) - 2026-08-03

### Added

- *(client)* add form-encoded request bodies
- *(client)* allow injecting client.conf search paths via ClientBuilder

### Other

- *(release)* make crates.io publish idempotent against duplicate tag pushes

## [0.1.1](https://github.com/mimi1vx/ruoqa/compare/v0.1.0...v0.1.1) - 2026-08-03

### Added

- *(config)* honor $OPENQA_CONFIG and $XDG_CONFIG_HOME in client.conf discovery

### Other

- add cargo-semver-checks now that a crates.io baseline exists
