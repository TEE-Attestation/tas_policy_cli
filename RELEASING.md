# Releasing tas_policy_cli

Versions change only in a release PR. Feature and fix PRs add a line under
`## [Unreleased]` in [CHANGELOG.md](CHANGELOG.md) and leave the version alone,
so `main` reports the last released version between releases. Binaries are
only published from tags.

## Choosing the version

Decide from the `[Unreleased]` section when you release, not per PR:

| Bump | When |
|-------|------|
| patch | only fixes, documentation or internal changes |
| minor | backwards-compatible additions (new commands, flags, options) |
| major | anything that breaks the public surface: command-line flags and their defaults, the policy JSON the CLI produces, the `tas_policy_lib` API |

The CLI depends on the TAS management API versions (`/management/policy/v0`,
`/management/certify-policy/v0`), not on the TAS version number. When a release
starts to need a newer TAS, say so in its changelog entry; TAS records what it
was verified with in its `docs/COMPATIBILITY.md`.

## Release PR: `chore(release): X.Y.Z`

Dependency updates are deliberate: `Cargo.lock` is tracked, so refresh it with
`cargo update` in its own PR (review the diff, run the tests) before the
release PR rather than inside it.

1. `Cargo.toml` (`[workspace.package] version`; both crates inherit it), then
   `cargo check --workspace` so `Cargo.lock` follows; commit both.
2. `CHANGELOG.md`: rename `## [Unreleased]` to `## [X.Y.Z] - YYYY-MM-DD` and add
   a new, empty `## [Unreleased]` above it.
3. `bash scripts/check_versions.sh`, `cargo fmt --all -- --check`,
   `cargo clippy --workspace --all-targets`, `cargo test --workspace`. CI runs
   all of them and fails the PR if steps 1–2 disagree.
4. Merge into `main`.

## Tag and publish

1. GitHub → Releases → *Draft a new release*: create tag `vX.Y.Z` on `main`,
   title `tas_policy_cli X.Y.Z`, notes = the `[X.Y.Z]` section of the changelog.
   Alternatively tag locally and pick the existing tag in the UI:
   `git tag -a vX.Y.Z -m "tas_policy_cli X.Y.Z" && git push upstream vX.Y.Z`.
2. CI runs on the tag; `check_versions.sh` fails if the tag and the version
   disagree. `tas-policy --version` reports the Cargo version.
3. Optionally attach a `tas-policy` binary built from the tag
   (`cargo build --release --all-features`) with its `sha256sum`.

## Hotfix for an earlier release

If `main` already carries unreleased features, branch `release/X.Y` from tag
`vX.Y.Z`, cherry-pick the fix, open the release PR against that branch, tag
from it and add the changelog entry to `main` as well. Otherwise release from
`main`.
