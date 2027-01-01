# AGENTS.md

`ruoqa`: async openQA REST API client. Single library crate, edition 2024,
MSRV **1.96**.

## Verification

```sh
cargo fmt --check
cargo clippy --all-targets --locked -- -D warnings   # pedantic is on, so it fails too
cargo test --locked
cargo deny check                                     # licenses, advisories, bans, sources
cargo semver-checks                                  # CI gate for public API changes
```

- CI also runs `cargo check --locked --all-targets` on 1.96. Leave that to CI
  if the toolchain is not installed locally.
- CI lint uses floating stable, so a new clippy release can fail untouched code.
- CI tests default features only (`gzip`). After changing compression code or
  `tests/compression.rs`, also run `cargo test --locked --all-features`.
- Single test: `cargo test --test retry -- some_test_name`. Tests need no
  external services or network.

## Code conventions

- Source files start with `// SPDX-License-Identifier: GPL-3.0-or-later`.
- Public items need docs (`missing_docs`); `unsafe` is forbidden.
- In client tests, set `.config_paths(vec![])` so the developer's own
  `client.conf` is not read.
- `README.md` is the crate docs (`#![doc = include_str!]`): its Rust snippets
  are doctests. Its `## Behaviour` and `## Defaults` sections are the public
  contract; update them when behaviour changes.

## Wire compatibility

- `tests/vectors.json` pins the HMAC-SHA1 signing format. A failure in
  `tests/auth_vectors.rs` means `src/auth.rs` regressed; do not edit vectors.
- `src/consts.rs` mirrors Perl `OpenQA::Jobs::Constants` at the revision named
  in its module doc. A failing group-matching test calls for a deliberate
  upstream re-sync (moving the pin), not a test tweak.
- Every retry and redirect hop is re-signed by `ruoqa`. Do not delegate
  redirects or status retries to `reqwest`, and keep request bodies replayable
  (`Bytes`, so no `reqwest::multipart`).
- The worker protocol (artefact upload, job-token routes, WebSocket) is out of
  scope by design.

## Dependencies and releases

- `deny.toml` allows permissive licenses only. Do not add `exceptions` to get a
  new dependency through.
- release-plz runs on every push to `main`. **Never bump `version` by hand**:
  it publishes to crates.io immediately, without a changelog entry. The release
  PR owns `version` and `CHANGELOG.md`.
- Use Conventional Commits; mark breaking changes with `!` (while `0.x`, that
  bumps the minor).
- Both `release.yml` and `release-plz.yml` are registered crates.io trusted
  publishers; renaming or removing either breaks publishing.

`plans/` is gitignored, local-only background material.
