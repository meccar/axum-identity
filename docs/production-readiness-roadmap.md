# Production readiness roadmap

The order of work from [today's state](production-readiness-audit.md) to a production-oriented release. **M1, M2 and the two-factor part of M3 are implemented, and the rest is planned.**

W-12 to W-15 are the workstreams of this plan. R-… means the [implementation roadmap](implementation-roadmap.md).

## Workstreams

| ID | Workstream | Size | Needs | Design |
| --- | --- | --- | --- | --- |
| F-1 | Session record: ID, sign-in time, methods, idle expiry, fresh proof | M | - | [Session record](session-security-design.md#session-record-milestone-item-f-1) |
| F-2 | Errors that can grow, and a limited hashing queue | S | - | [Hashing queue](rate-limiting-design.md#bounded-hashing-queue-milestone-item-f-2) |
| F-3 | Owner checks (SEC-17) and exact email matching (SEC-12) | S | - | Below |
| F-4 | Proof of email and phone (SEC-7), password rules (SEC-8, 10, 18), users without a password | M | F-2, F-3 | Below |
| W-13 | Cookies, CSRF protection, rotation | L | F-1, F-2 | [session-security-design.md](session-security-design.md) |
| W-14a | Rate limiter: interface, in memory, Axum | M | F-2 | [rate-limiting-design.md](rate-limiting-design.md) |
| W-14b | Rate limiter: Redis | M | W-14a | The same |
| W-12 | Two-factor | L | F-1, F-2; W-13 for browsers | [mfa-design.md](mfa-design.md) |
| W-15 | External sign-in | L | F-1 to F-4, W-12, W-13, PD-1 | [oauth-oidc-design.md](oauth-oidc-design.md) |

## Dependency graph

```mermaid
flowchart LR
    F1[F-1 Session record] --> R13[W-13 Browser sessions]
    F2[F-2 Errors and queue] --> R13
    F2 --> R14a[W-14a Rate limiter]
    F1 --> R12[W-12 Two-factor]
    F2 --> R12
    R13 --> R12
    F2 --> F4[F-4 Proof and passwords]
    F3[F-3 Owners and email] --> F4
    F4 --> R15[W-15 External sign-in]
    R12 --> R15
    R13 --> R15
    PD1{{PD-1 Library decision}} --> R15
    R14a --> R14b[W-14b Redis]
    R14a --> REL[Release gate]
    R14b --> REL
    R15 --> REL
```

The longest chain is F-1, W-13, W-12, W-15, release.

## Sequence

| Milestone | Contents | Can run in parallel |
| --- | --- | --- |
| **M1 Foundation** | F-1, F-2, F-3 | All three. Only F-1 adds migrations. F-3 adds a data step in Rust |
| **M2 Browser sessions and limits** | W-13, W-14a | Both |
| **M3 Two-factor** | W-12, F-4 | Both |
| **M4 External sign-in** | W-15 | - |
| **M5 Scale and release** | W-14b, release gate | W-14b any time after M2 |

**Why this order**

1. **Two-factor, cookies and external sign-in all change what a session is.** Doing F-1 first means one migration and one definition, not three.
2. **Cookies before two-factor,** because the challenge needs a safe place in the browser.
3. **Two-factor before external sign-in.** The other way round, external sign-in would ship as a way past two-factor.
4. **F-4 before external sign-in.** Taking over an account through an unconfirmed address is the classic mistake there.
5. **Redis last.** Nothing that protects a credential depends on it.

If only one part can be done, do M1 and M2: they make the existing features usable in a browser.

## Supporting items

### F-3 Owner checks and email matching

**Done.** "Now" describes the code before it.

| Topic | Plan |
| --- | --- |
| Now | `remove_claim` and `remove_login` take no user. `to_uppercase` turns `ı` into `I`, so another address is found |
| Design | The owner becomes part of the `DELETE` condition. Emails and user names use the rule that `normalize_role_name` already has: a letter outside ASCII never becomes an ASCII one |
| API | Both methods take the user ID, so old calls do not compile |
| Schema and data | No schema change. Stored `normalized_email` and `normalized_user_name` with letters outside ASCII are computed again by a new function, `renormalize_users`, in Rust, since the databases disagree on upper case. Two rows that then collide are reported, not merged |
| Compatibility | Run the function once, right after the upgrade. Until then, affected users are not found |
| Dependencies | None |
| Tests | Another user's claim and login stay. `mıke@x.com` does not find `mike@x.com`, on each database. Ordinary addresses are unaffected |

### F-4 Proof and passwords

**Mostly done.** "Now" describes the code before it. Left: changing an address only after confirmation, short phone codes, `create_without_password`, and "First proof". The methods are called `confirm_email(user, token)` and `confirm_email_without_proof`.

| Topic | Plan |
| --- | --- |
| Now | `confirm_*` needs no proof. The policy ignores `required_unique_chars`, counts bytes and has no maximum. `create` needs a password, and keeps a caller's `email_confirmed` |
| Design | Tokens in `security_tokens` with new purposes. The new address is part of the hashed input, so a token cannot confirm another one. Changing an address takes effect only after confirming. Phone codes are short, so they are found by a random handle that the client gets, count wrong guesses in `attempts`, and are stored as a hash with a secret key. A plain hash of six digits can be reversed at once |
| API | `generate_email_confirmation_token`, `confirm_email_with_token`, `change_email_with_token`, and `create_without_password`. The unproven versions get names that say so |
| Passwords | Count characters, apply the unique-character rule, at most 128 characters, minimum Argon2 settings, no repeated bcrypt upgrades |
| First proof | Confirming an address for the first time removes what was added before it: password, logins, authenticators ([reason](oauth-oidc-design.md#taking-an-account-back)) |
| Schema | A nullable column for the hash of a phone code. The rest is in F-1 |
| Compatibility | Existing passwords keep working, because sign-in does not apply the policy. Some hosts will have to raise their Argon2 settings, and the test suite too |
| Tests | Wrong, expired, reused, other user's and other address's token. Address changed after the token was sent. Exact limits |

This covers R-20 and most of R-09.

## Milestone acceptance criteria

### M1 Foundation: the first milestone (done)

- [x] **Session record.** `create_session_with` stores ID, sign-in time and methods, and the `Principal` shows them. The older methods store "unknown", never a guess. Sessions from before the upgrade still work.
- [x] **Idle expiry.** With an idle limit set, an unused session ends in time, a used one lives until its absolute limit, and no request revives an expired one. The default is off, so nothing changes silently.
- [x] **Fresh proof.** `change_password` counts wrong passwords inside a session, and the fifth ends it.
- [x] **Few writes.** 100 requests within one step cause at most one update.
- [x] **Errors.** `IdentityError` and `SignInResult` are `#[non_exhaustive]`.
- [x] **Queue.** With the hashing queue full, further sign-ins get 503 at once, for known and unknown users alike, also when a place becomes free in between. No failure is counted, and other routes still answer.
- [x] **Owners.** One user cannot remove another's claim or login.
- [x] **Email.** `mıke@x.com` does not find `mike@x.com`, and existing data has a tested way to upgrade.
- [x] Every item that touches the database has a negative test on SQLite, PostgreSQL and MySQL. Removing any protection makes a test fail. The enums have a `compile_fail` example.
- [x] All existing tests pass. They change only where a signature did: `remove_login`, `remove_claim`, and `match` on the two enums.
- [x] Upgrading a filled database of the previous version works on all three, and the upgrade guide lists the breaking changes.
- [x] `make verify`, `make test-databases` and `make audit` pass, and `cargo tree` shows no new dependency.

### M2 Browser sessions and limits (done)

- [x] The criteria of [W-13](session-security-design.md#acceptance-criteria) are met. What needs the second factor is named there.
- [x] Those of [W-14](rate-limiting-design.md#acceptance-criteria) that do not name Redis are met.
- [x] A small browser application, [`examples/browser_app.rs`](../examples/browser_app.rs), signs in, works and signs out. A test runs it, and it was tried by hand in a browser based on Chromium.
- [x] No new dependency and no migration.
- [x] A security review found one medium defect, in the limiter, and six low ones. All are fixed, except a deadlock on MySQL that existed before and is [documented](security-model.md#checklist-for-host-applications).

### M3 Two-factor (W-12 done, rest of F-4 open)

- [x] The criteria of [W-12](mfa-design.md#acceptance-criteria) are met, except one:
- [ ] A manual test with two authenticator apps.
- [x] The browser example signs in with a second factor, and a test runs it.
- [x] Without the feature `mfa`, `cargo tree` shows no new dependency.
- [x] SEC-7, SEC-8, SEC-10 and SEC-18 are closed with tests.
- [ ] The [rest of F-4](#f-4-proof-and-passwords).

### Later milestones

| Milestone | Done when |
| --- | --- |
| M4 | The criteria of [W-15](oauth-oidc-design.md#acceptance-criteria) are met, with a trial against two real providers |
| M5 | The release gate below |

### Release gate

- [x] DB-7, DB-16 and DB-17 are fixed.
- [x] No open finding of medium severity or higher in the code. IMP-1 and IMP-5 of the [feature matrix](feature-matrix.md#implementation-defects) were the last.
- [ ] Someone who did not write the code has reviewed sign-in, two-factor, cookies and external sign-in.
- [ ] Load tests: more sign-ins than can be hashed, a slow database, Redis stopped.
- [x] Every optional feature is tested alone and with all others, on each database.
- [x] A red-team exercise against the crate, with its findings fixed: [report](security/red-team/RED_TEAM_REPORT.md).
- [ ] A minimal build has no dependency from an optional feature, checked in CI.
- [x] Licence files exist.
- [ ] The API items of R-16 to R-19 are decided.

The present decision: [PRODUCTION_RELEASE_DECISION.md](PRODUCTION_RELEASE_DECISION.md).

Passing this gate makes the crate a reasonable candidate. Whether it is ready for a certain application also depends on the [host's part](security-model.md#checklist-for-host-applications).

## Main risks of the plan

| Risk | Effect | Answer |
| --- | --- | --- |
| Four additions to `security_tokens` and stores at once | Conflicts, repeated migrations | F-1 adds all shared columns, including `attempts` |
| The OIDC library's advisory stays open | CI fails or an exception is needed | PD-1, and an interface that hides the library |
| Key for TOTP secrets is lost | All authenticators are lost | Recovery codes do not depend on it. The guide covers backing up the key |
| CSRF check refuses real requests behind a proxy | Users cannot sign in | The host names its own origin. The example shows it |
| Multi-table changes are new to the stores | Deadlocks, half-done changes | One fixed order, user row first, and tests with parallel requests |

## Decisions needed

[PD-1 to PD-6](authentication-architecture.md#decisions-needed). PD-2 (idle default) and PD-5 (names) were carried out as recommended with M1, and PD-4 (sibling domains) with M2.
