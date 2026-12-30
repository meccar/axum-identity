# axum-identity

Rust library crate modelled on ASP.NET Core Identity: users, roles, claims, external logins, tokens, password policy and lockout over SQLx (SQLite, PostgreSQL, MySQL). Version 0.1.0-rc.1, unstable API. Sessions are opaque bearer tokens; the `web` feature adds Axum middleware, extractors and error responses, and `mfa` two-factor sign-in (TOTP, recovery codes). Browsers get them in a cookie, with the origin of each request checked.

## Commands

```bash
make verify        # format-check + lint + check + doc + test
make verify-databases  # every test on every backend and feature set, with PostgreSQL and MySQL in Docker
make quick         # format, Clippy, SQLite tests: `make hooks` runs it before each push
make format        # cargo fmt --all
make audit         # cargo audit
make test-package  # tests the packed crate outside the repository; needs both database URLs
```

PostgreSQL and MySQL tests **pass without running** (they print `NOT RUN`) unless their URL is set. After touching stores, helpers, migrations or `cfg` gates, run every backend. Tests create and drop their own databases, so use a disposable server:

```bash
TEST_POSTGRES_URL=postgres://... TEST_MYSQL_URL=mysql://... make test-databases
```

CI runs for pull requests, weekly, and when started by hand, **not on a push**. A pull request tests each backend alone, not every feature set, and not the package. **A release needs a full run started by hand on exactly the commit that is released.**

## Layout

| Path | Contents |
| --- | --- |
| `src/core/abstractions` | Traits: `T*Manager`, `*Store`, `Repository`, `SqlEntity`, `Dialect`, `PasswordHasher` |
| `src/core/{entities,errors,config.rs}` | Data types, `IdentityError<E>`, `IdentityOptions` |
| `src/services/identity` | Manager implementations: business rules live here |
| `src/infra/stores` | `BaseStore<DB, E>` (generic SQL) and one file per entity |
| `src/infra/{security,helpers,migrations.rs}` | Hashers, TOTP and `SecretKeys` (`mfa`), dialect glue, embedded migrator |
| `src/web` | Session middleware (bearer and cookie), CSRF check, rate limit layers, extractors, `authorize`, `IntoResponse` for `IdentityError` (feature `web`) |
| `migrations/{sqlite,postgres,mysql}` | One schema per backend, kept in step |
| `tests/contract` | Behaviour every backend must share, compiled into each `tests/<backend>.rs` |
| `performance` | Benchmarks: a crate of its own, not published. Neither `make verify` nor CI builds it, so build it after changing the API |

## Rules

Details are in `.claude/rules/`. They load when a matching file is read or edited. **Before you create a file or change one with a shell command, read the matching rules yourself:**

| File | About |
| --- | --- |
| `rust.md` | Conventions of the code, normalization |
| `database.md` | Schema, migrations, SQL, locks on MySQL |
| `security.md` | Sign-in, sessions, tokens, hashing, cookies, rate limits, two-factor |
| `testing.md` | Tests, examples, README code |
| `reporting.md` | Findings, evidence, who owns which fact. Always loaded |
| `workflow.md` | Sprints, tasks, who decides what. Always loaded |

**Limits that hold everywhere:**

- Never publish. Commit, push or tag only when the user asks for exactly that.
- Never touch a database, container or process that you did not create.
- SQLite, PostgreSQL and MySQL are supported equally. What was not tried on one of them is not done.
- Never weaken a security setting, a protection or a test to get a pass, or for speed.
- No secret in code, logs, reports or chat: no password, hash, stamp or token of a real user.
- Ask before breaking public API or adding a dependency.

## Known defects

Which findings are open, and what blocks a release: [release decision](docs/PRODUCTION_RELEASE_DECISION.md).

## Documentation

**`docs/` is kept on `develop` and on `master`.** Never delete it on one of them: git takes that for a change, and the next merge deletes the documents on the other branch, most of them without a conflict. Before a merge into `master`, try it in a clone and compare `git ls-tree -r --name-only <branch> -- docs/`. `PR_DESCRIPTION.md` is not on `master`: delete it on `develop` right before the merge, and use its text for the pull request. README, code and tests must not link to `docs/` by a relative path, because the package does not contain it: the README uses full addresses with the tag of the version.

- [docs/project/SPRINT.md](docs/project/SPRINT.md): the present sprint. Next to it the roadmap, the backlog and past sprints
- [docs/architecture.md](docs/architecture.md): layers, request flows, extension points
- [docs/feature-matrix.md](docs/feature-matrix.md): what exists compared with ASP.NET Core Identity
- [docs/database-design.md](docs/database-design.md): schema, compatibility matrix, DB-* findings
- [docs/security-model.md](docs/security-model.md): guarantees, gaps, SEC-* findings
- [docs/upgrading.md](docs/upgrading.md): upgrade steps, backups, mixed versions
- [docs/PRODUCTION_RELEASE_DECISION.md](docs/PRODUCTION_RELEASE_DECISION.md): the present verdict, evidence, deployment profiles and what blocks a release
- [docs/release-readiness-audit.md](docs/release-readiness-audit.md): the audit before the red-team exercise
- [docs/performance-audit.md](docs/performance-audit.md), [docs/performance-benchmarks.md](docs/performance-benchmarks.md): P-* findings, how to measure, what to set. Compare versions in turn, never one after the other
- [docs/implementation-roadmap.md](docs/implementation-roadmap.md): prioritized work (R-*), dependencies, acceptance criteria

When `README.md` disagrees with the code, trust the code.
