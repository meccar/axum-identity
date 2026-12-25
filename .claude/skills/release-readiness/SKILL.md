---
name: release-readiness
description: Checks whether axum-identity is ready to publish and returns a go or no-go with blockers. Use before tagging a version or publishing to crates.io. Never publishes.
argument-hint: "[version]"
---

# Release readiness

Target version: $ARGUMENTS (the version in `Cargo.toml` if empty). This skill only checks. Do not publish, tag, push, change the version or edit files.

| Check | How | Blocks release |
| --- | --- | --- |
| Clean tree on the intended branch | `git status` | Yes |
| Quality gate, including each backend alone | `make verify` | Yes |
| MSRV | `cargo +<rust-version> check --all-features --all-targets` | Yes |
| PostgreSQL and MySQL at run time | `make test-databases` | Yes |
| Advisories, ignored ones and yanked crates | `make audit`, `.cargo/audit.toml` | Yes, if exploitable |
| Open critical or high findings | `docs/security-model.md`, `docs/database-design.md`; confirm against the code | Yes |
| Docs build without warnings | `cargo doc --no-deps --all-features` | No |
| README examples compile | Copy them into a temporary crate outside the repository | Yes |
| README claims match the code | `identity-feature-auditor` | Yes, for security claims |
| Licence files present | `LICENSE-MIT`, `LICENSE-APACHE` | Yes |
| Package contents | `cargo package --list`: no databases, editor or tool output | Yes |
| Migrations | Unchanged since the last release; new files only | Yes, after the first release |
| Version and change notes | Breaking changes listed; version follows semver | Yes |

Run independent checks in parallel. A test that returned early is **not run**, not passed. A check you could not run is unknown, and an unknown blocking check means no-go.

Report **GO** or **NO-GO** first, then blockers with evidence and the smallest fix for each, then non-blocking issues, then checks not run.
