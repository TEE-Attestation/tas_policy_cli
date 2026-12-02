# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added

- `RELEASING.md` (release checklist) and `scripts/check_versions.sh`, which CI
  runs to keep the workspace version, `Cargo.lock` and this changelog in
  agreement.

### Changed

- `Cargo.lock` is tracked and CI builds with `cargo --locked`, so a tag builds
  with the same dependency versions everywhere; dependency updates are now
  explicit `cargo update` changes.

## [1.0.0] - 2026-12-01

First tagged release, made together with TAS 1.0.0. Everything below is what
this version ships; earlier 0.1.0 builds were only ever installed from `main`.

### Added
- `create`, `update`, `get`, `list` and `delete` for TAS secret-release
  policies over the management API, identified by `policy_id`; AMD SEV-SNP
  and Intel TDX policy templates (`--cvm-type`, processor family, TCB
  minimums, measurements) and an optional NVIDIA GPU component section
  (`gpu-nvidia`).
- `certify`: management of domain-policies and certify-policies for the TAS
  certificate issuance flow.
- `healthcheck`: connectivity and configuration diagnosis against a TAS
  server.
- Policy signing with RFC 8785 (JCS) canonicalisation over the whole policy,
  `metadata.policy_type` / `key_id` / `policy_id`, support for legacy
  OpenSSL-encrypted PEM keys, and `--unsigned` for development servers.
- `tas_policy_lib` crate with the policy model, canonicalisation and signing
  shared by the CLI; sample policies and keys under `samples/`; GitHub
  Actions for build, tests and clippy.
