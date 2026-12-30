# Authentication architecture

How two-factor (W-12), browser sessions (W-13), rate limiting (W-14) and external sign-in (W-15) fit into the crate. **W-12, W-13 and the in-memory part of W-14 are implemented. The rest under "Target" is planned.** For the code as it is, see [architecture.md](architecture.md).

## Today

```mermaid
flowchart LR
    H[Host handler] --> S[SignInManager]
    S --> I[IdentityManager]
    I --> U[(user_accounts)]
    S --> T[(security_tokens)]
    H --> M[TwoFactorManager]
    M --> S
    M --> F[(user_totp and user_recovery_codes)]
    W[web::auth middleware] --> S
```

After the password, `create_session` stores the hash of a random token. With two-factor on it refuses, and `TwoFactorManager` turns a challenge and a code into the session. The middleware reads `Authorization: Bearer`, or a cookie after checking the origin, and asks `SessionAuthenticator` for a `Principal`.

## Target

```mermaid
flowchart TB
    subgraph web[web feature]
        L[Rate limit helpers] --> O[Origin and CSRF check] --> C[Cookie or bearer]
    end
    subgraph core[core, always there]
        S[SignInManager]
        RL[RateLimiter trait and in-memory limiter]
        EL[ExternalLoginManager and ExternalProvider trait]
        SP[SecretProtector trait]
    end
    subgraph optional[optional features]
        M[mfa: TwoFactorManager]
        R[redis: RedisRateLimiter]
        D[oidc: OidcProvider]
    end
    C --> S
    L --> RL
    R -. implements .-> RL
    D -. implements .-> EL
    M --> SP
    M --> S
    EL --> S
    S --> DB[(security_tokens and user tables)]
    M --> DB
    EL --> DB
```

### One path to a session

Every way to sign in ends in the same place, so no method can skip the second factor.

```mermaid
stateDiagram-v2
    [*] --> FirstFactor
    FirstFactor --> Refused: wrong, locked or limited
    FirstFactor --> Session: two-factor off
    FirstFactor --> Challenge: two-factor on
    Challenge --> Session: right code, once
    Challenge --> Refused: 5 wrong codes or 5 minutes
    Session --> Session: used before the idle limit
    Session --> [*]: expired, signed out, or security change
```

- The first factor is a password or an external identity.
- A **challenge** is a row in `security_tokens` with its own purpose. It is not a session: no middleware accepts it.
- The step from challenge to session is one SQL statement that turns the row into a session. It cannot happen twice.

## Rules for every workstream

| # | Rule | Reason |
| --- | --- | --- |
| 1 | `core` and `services` never import Axum, Redis or an OIDC library | Principles 1 to 4 |
| 2 | No type from an optional dependency appears in the public API | The dependency can be replaced, or updated, without breaking callers |
| 3 | A new ability gets a new store trait, such as `SessionStore: SecurityTokenStore` | A custom store implements only what it uses. A missing part is a compiler error, never a protection that silently does nothing |
| 4 | What must be true together is one SQL statement, or one store method with a transaction | A check in Rust followed by a write can be overtaken |
| 5 | Every credential the crate issues is stored as a hash. The TOTP secret, which must be read back, is encrypted | A database reader gains nothing usable |
| 6 | Every table that grants access is tied to the user's `security_stamp` or deleted when it changes | One stamp change ends everything. **Exception:** `user_logins`, whose rows are meant to last. [Taking an account back](oauth-oidc-design.md#taking-an-account-back) deals with them |
| 7 | A limit that protects a credential is in the database. The rate limiter only reduces load and abuse | Redis can fail or be emptied |
| 8 | Refusals look alike to the caller. The reason goes to the log | Continues SEC-3 |
| 9 | New types with secrets have no `Serialize`, and `Debug` hides them | Continues SEC-4 |
| 10 | A new column can be null or has a default | The previous version keeps running during an upgrade |

## Module layout

| Path | New contents | Feature |
| --- | --- | --- |
| `src/core/session.rs` | `SessionInfo`, `AuthMethod` | Always |
| `src/core/abstractions` | `SessionStore`, `TwoFactorStore`, `ExternalLoginStore`, `RateLimiter`, `SecretProtector`, `ExternalProvider` | Always |
| `src/core/rate_limit.rs` | Policies, keys, decisions | Always |
| `src/services/identity` | `TwoFactorManager` (`mfa`), `ExternalLoginManager` | As noted |
| `src/infra/stores` | SQL for the new traits | Per backend |
| `src/infra/rate_limit` | In-memory limiter; Redis (`redis`) | As noted |
| `src/infra/external/oidc.rs` | OIDC provider | `oidc` |
| `src/web` | Cookie transport, CSRF check, client address, limit helper | `web` |

## Features and dependencies

Versions, minimum Rust versions and dependencies were read from crates.io on 25 December 2026. Nothing was added or compiled.

| Feature | Default | Adds | Notes |
| --- | --- | --- | --- |
| `web` | Yes, as now | Nothing | Session cookies hold 64 hexadecimal digits, so building and reading them needs no cookie library |
| `mfa` | No | `chacha20poly1305` 0.11, `hmac` 0.13, `sha1` 0.11 | Done. The last two were in `Cargo.lock` already |
| `redis` | No | `redis` 1.8 with `tokio-comp`, `script`, `connection-manager` | TLS through the host's choice of feature |
| `oidc` | No | `openidconnect` 4.1 | **Needs a decision**: it pulls in `rsa` 0.9, which has an open advisory. See [PD-1](#decisions-needed) |

A build with `--no-default-features --features sqlite` must gain no dependency from any workstream. CI should check that with `cargo tree`.

## Shared schema

| Table | Change | For |
| --- | --- | --- |
| `security_tokens` | Add `session_id`, `authenticated_at`, `auth_methods`, `idle_expires_at`, `last_used_at`, `attempts` | W-13, W-12 |
| `user_totp` | New | W-12 |
| `user_recovery_codes` | New | W-12 |
| `external_login_attempts` | New | W-15 |
| `user_logins` | MySQL only: widen `login_provider` from 128 to 255 characters | W-15 |

No table for rate limits. All changes go into new migration files for each of the three databases, with one statement per file on MySQL.

## Public API that changes

| Change | Breaks | How loudly |
| --- | --- | --- |
| `IdentityError` and `SignInResult` become `#[non_exhaustive]`, with a new `IdentityError::Busy` | `match` without a wildcard | Compiler |
| `remove_login` and `remove_claim` take the owner's ID | Every call, and custom stores | Compiler |
| Sessions require `SessionStore` | Custom user stores | Compiler |
| New methods on the public `T*` traits | Anyone who implements them | Compiler. Prefer methods on the managers |
| `confirm_email` and `confirm_phone_number` take a token. The versions without proof have names that say so (done) | Every call | Compiler |
| Stricter password rules and minimum Argon2 settings | New passwords, and hosts with weak settings | Runtime |
| `set_two_factor_enabled` and `create_session_after_two_factor` are removed, and `create` and `update` refuse a changed flag (done) | Hosts with a second factor of their own. See [PD-3](#decisions-needed) | Compiler, and at run time for `create` and `update` |
| Email normalization | Lookups of addresses with letters such as `ı` | Runtime, and a data step |

Bearer clients and running sessions keep working unchanged.

## Alternatives rejected

| Alternative | Why not |
| --- | --- |
| JWT sessions | Cannot be revoked at once, and would add a second session system |
| `axum-login` with `tower-sessions` | Brings its own session table. The task is to reuse the one here |
| Signed or encrypted session cookies | The token is already random and checked in the database |
| TOTP secret and recovery codes in `user_tokens`, as ASP.NET Core does | Plain text, no safe "use once", and any host code can read them |
| One crate per workstream | Features are enough until a dependency forces a split |

## Decisions needed

These are the maintainer's to make. Each has a recommendation.

| ID | Decision | Recommendation | Needed by |
| --- | --- | --- | --- |
| PD-1 | `openidconnect` needs `rsa` 0.9. RUSTSEC-2023-0071 is fixed only in 0.10, so `make audit` would fail | Look again when W-15 starts. If nothing has changed, accept it with a written exception, limited to checking signatures. [Details](oauth-oidc-design.md#library-choice) | W-15 |
| PD-2 | Default idle limit | **Done as recommended.** Off for sessions as they are now, 1 hour in the browser example. NIST suggests at most 1 hour idle and 24 hours in total for two-factor sign-in | F-1 |
| PD-3 | Hosts that already run their own second factor | **Decided: not supported.** `create_session_after_two_factor` is removed. Only a code that this crate has checked finishes a two-factor sign-in. The recommendation had been to keep the method under another name | W-12 |
| PD-4 | Are sibling subdomains trusted? | **Done as recommended.** No by default, with a list of trusted origins | W-13 |
| PD-5 | Clash of W-12 to W-15 with the older roadmap | **Done as recommended:** the new ones start with W | - |
| PD-6 | Redis unavailable | Fall back to the in-memory limiter, and report it. The trait `RateLimiter` already asks for that | W-14 |

## Out of scope

This crate stays a **client** of external identity providers. An OAuth2 authorization server and an OpenID Provider are different products, and nothing here prepares for them. Also not planned: passkeys, SMS codes, remembered devices, SAML, and single sign-out across providers. The tables leave room for passkeys.
