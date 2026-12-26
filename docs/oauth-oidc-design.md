# External sign-in design (W-15)

Signing in with an account at another provider. **Planned, not implemented.** Overview: [authentication-architecture.md](authentication-architecture.md).

## Four different things

| | What it is | In this plan |
| --- | --- | --- |
| OAuth2 client | Gets a token to call someone's API. By itself it does not say who the user is | Only as an interface: a host can add a provider such as GitHub |
| **OIDC client** | Gets a signed statement of who the user is | **Yes** |
| OAuth2 authorization server | Issues tokens to other applications | No |
| OpenID Provider | Is itself the place where users sign in for other applications | No |

## Current implementation

| Part | Status |
| --- | --- |
| `UserLogin`: provider, provider key, display name, user | Verified |
| An identity belongs to one user, matched exactly on every database | Verified |
| `add_login`, `get_logins`, `find_by_login` | Verified |
| `remove_login` | Unsafe: no owner check (SEC-17), and it can remove the last way to sign in |
| Users without a password | Partial: sign-in and sessions cope, but `IdentityManager::create` demands one |

## Missing capabilities

The whole protocol, creating users from an external identity, and safe linking and unlinking.

## Security requirements

From [RFC 9700](https://www.rfc-editor.org/rfc/rfc9700), [RFC 9207](https://www.rfc-editor.org/rfc/rfc9207) and [OpenID Connect Core](https://openid.net/specs/openid-connect-core-1_0.html).

1. Authorization Code Flow only, always with PKCE `S256`.
2. `state`, `nonce` and the PKCE verifier are new for each attempt, tied to the browser that started it, and work once.
3. The ID token's signature, issuer, audience, expiry and nonce are checked by a library, never by code of ours. `alg: none` is refused, and so are algorithms not on the provider's list.
4. With several providers, an answer must come from the one that was asked: a redirect address for each, and the `iss` parameter where offered.
5. **Users are found by issuer and subject only, never by email.** The specification forbids other claims as identifiers, because a provider may give an address to someone else later.
6. Linking and unlinking need a signed-in user with a [fresh proof](session-security-design.md#fresh-proof). Linking must end in the **same session** that started it.
7. Local rules still apply: an administrator's lockout, required confirmation and two-factor.
8. After sign-in, the browser goes only to a path of the host's own site.
9. Taking an account back must also remove the logins an attacker linked to it.

## Proposed architecture

### Flow

```mermaid
sequenceDiagram
    participant B as Browser
    participant H as Host
    participant E as ExternalLoginManager
    participant P as Provider
    B->>H: Sign in with X
    H->>E: begin(X, purpose, return path)
    E-->>B: Redirect, and a cookie with secret b
    B->>P: state, nonce, PKCE challenge
    P-->>B: Redirect with code and state
    B->>H: Callback, with the cookie
    H->>E: complete(X, callback, b)
    E->>E: Use up the attempt
    E->>P: Code and PKCE verifier
    P-->>E: ID token
    E->>E: Library checks the token
    E-->>H: SignedIn, SecondFactorNeeded, Unknown or Linked
```

### The attempt

- `b` is 256 random bits, in the cookie only: `__Host-`, `HttpOnly`, `Secure`, `SameSite=Lax`, 10 minutes. `Strict` would not be sent when the provider redirects back.
- The nonce and the PKCE verifier are SHA-256 of `b`, each with its own prefix. So the database holds no usable secret, and an answer from another browser fails three checks.
- `external_login_attempts` keeps the hashes of `state` and `b`, the provider, the purpose and the return path. For linking also the `session_id`.
- Starting is a `POST` behind the CSRF check, for sign-in and linking. As a `GET`, a foreign page could start linking in the victim's browser, after signing that browser in at the provider as the attacker.
- It is used up **before** the code is exchanged: read, then `DELETE` with the same conditions. Only the request that deleted the row continues. MySQL has no `RETURNING`, so this takes two statements.

### Provider interface

```rust
// Sketch, in core. No OAuth types.
pub trait ExternalProvider: Send + Sync {
    fn id(&self) -> &str; // the issuer for OIDC
    fn authorization_url(&self, request: AuthorizationRequest<'_>) -> impl Future<Output = Result<Url, ExternalError>> + Send;
    fn identity(&self, callback: Callback<'_>) -> impl Future<Output = Result<ExternalIdentity, ExternalError>> + Send;
}
pub struct ExternalIdentity { /* provider, subject, email, email_verified, name */ }
```

`Url` here is a type of the crate's own. `OidcProvider` implements the trait. A host can implement it for a provider without OIDC, and must then make sure that the token was issued to its own application.

### OIDC provider

| Topic | Design |
| --- | --- |
| Discovery | From a configured `https` issuer. The document must name exactly that issuer |
| Keys | Cached. An unknown key ID causes one new download, at most once a minute, so forged tokens cannot cause a flood |
| Key rotation | Works without a restart. If the download fails, known keys still work |
| Algorithms | RS256 by default. Others only if configured |
| HTTP | Timeout, size limit, **no redirects**, as the library's documentation demands |
| Clock | 60 seconds of tolerance at most |
| Extra audiences | Refused. If `azp` is present, it must be our client ID |
| Provider's tokens | Not stored. A host that needs them must encrypt them |
| One issuer per provider | Endpoints whose issuer varies by customer, such as Microsoft's `common`, are not supported at first |
| Answers by form post | Not supported at first, because they need `SameSite=None`. This rules out Apple when asking for name or email |

### Deciding who it is

| Situation | Result |
| --- | --- |
| Known issuer and subject | The local rules, then a session or the [two-factor challenge](mfa-design.md#challenge) |
| Known, two-factor on, crate built **without `mfa`** | `SecondFactorNeeded` without a challenge. Never a session |
| Unknown, new email | `Unknown`. The host may offer registration, then `create_external_user` stores user and login in one transaction |
| Unknown, **email already in use** | No sign-in and no link. "Sign in first, then link." |
| Purpose was linking | The login is added only if the session that started it is still valid, belongs to the same user and is the one in the callback request. Signing out in between therefore stops it |

`email_verified` marks the address as confirmed only for providers the host trusts for that. The default is no.

**Why never link by email:** anyone can register `victim@example.com` here first, unconfirmed (SEC-7), and wait. When the victim arrives through a provider, automatic linking would put both into one account.

### Linking and unlinking

- Linking needs a fresh proof and a **confirmed email address**. The primary key makes sure that one identity has one owner.
- Unlinking needs a fresh proof too. It takes the user ID, and is one transaction that first renews both stamps of the user row. That locks the row, so two requests cannot each remove the other's "last remaining" login.
- **The last way to sign in cannot be removed.** The same goes for the password. `IdentityManager` cannot see logins, and should not require every store to have them. So both guarded operations are on `ExternalLoginManager`: `unlink` and `remove_password`. The plain methods stay for hosts without external sign-in, and their documentation says that they do not check this.
- Unlinking ends all sessions. Linking does not, but the host should tell the user.

### Taking an account back

A linked login is not tied to the security stamp, so a new password does not stop it. Without a rule for this, an attacker could register the victim's address, link an identity of their own, and still get in after the victim has reset the password.

| Event | Effect on linked logins and authenticators |
| --- | --- |
| **First** proof that the address belongs to someone, by confirmation or by a reset mail | Removes every login, authenticator and recovery code added before it, and ends all sessions. The password goes too, unless this step sets a new one |
| Later password reset by mail | Keeps them, because the owner had proven the address before. The host offers "remove all linked logins" on the same page, as one store method. Two-factor stays on |
| Administrator's reset | Offers the same |

## Library choice

Read from crates.io and the local advisory database on 25 December 2026.

| | A: `openidconnect` 4.1 | B: `oauth2` 5.0 and `jsonwebtoken` 12 |
| --- | --- | --- |
| Discovery, keys, nonce, issuer, audience | In the library | Signature and claims in the library. **Discovery, key cache and nonce would be ours** |
| `rsa` | Requires `^0.9.2`. RUSTSEC-2023-0071 is fixed from 0.10.0 | 0.10, or none with `aws-lc-rs` |
| Effect on `make audit` | **Fails** without an exception | Passes |
| `chrono`, reported as unmaintained since September 2026 | Yes | Yes, through `oauth2` |
| Duplicates of crates already here | `sha2` 0.10, `rand` 0.8, `hmac` 0.12 | `sha2` 0.10, `rand` 0.8 |

**Recommendation: A, behind our own interface.** Mistakes in protocol checks are the bigger danger, and it leaves fewer of them to us.

The advisory is about timing while using a *private* RSA key. Checking an ID token uses only the public one. The exception would hold on three conditions: no encrypted ID tokens, no client authentication with an RSA key, and a note in `audit.toml` with a date to look again. **This is decision [PD-1](authentication-architecture.md#decisions-needed), and the maintainer's to make.** A newer release may have settled it by the time W-15 starts.

**To check in a trial before building:** `azp` is not mentioned in the library's list of checks, and neither is the `iss` parameter of RFC 9207. Plan to check both ourselves.

## Public API changes

New: `ExternalLoginManager`, `ExternalProvider`, `ExternalIdentity`, `create_external_user`, `OidcProvider` (feature `oidc`).

Breaking: `remove_login` takes the user ID (F-3).

## Database schema changes

| Change | Detail |
| --- | --- |
| New `external_login_attempts` | `state_hash` (key), `browser_hash`, `provider`, `link_user_id` null, `link_session_id` null, `return_path`, `created_at`, `expires_at` with an index. Rows for linking are deleted with the user |
| `user_logins.login_provider` on MySQL | From 128 to 255 characters, for issuer URLs. The statement must repeat `utf8mb4_0900_bin` and `NOT NULL`, or MySQL drops both. The new table uses the same collation. The key stays within MySQL's limit: (255 + 256) × 4 = 2,044 of 3,072 bytes |

`login_provider` holds the issuer and `provider_key` the subject. Each start of a sign-in writes a row, so W-14 limits it, and `delete_expired_tokens` also removes old attempts.

## Cargo features and dependencies

Feature `oidc`, off by default. `ExternalProvider` and the manager are in `core` and add nothing.

## Backward compatibility

Existing `user_logins` rows whose provider is a name such as `google` keep working with the current methods. To use them with `OidcProvider`, the host replaces the name with the issuer once, by a documented statement. **A wrong mapping would hand accounts to the wrong people**, so the crate does not guess.

## Testing strategy

- A provider inside the test process, with its own keys: no network, no real accounts.
- Refused, one test each: wrong or missing state, another browser's cookie, callback twice and in parallel, expired attempt, wrong nonce, issuer, audience, `azp`, signature or algorithm, `none`, expired token, unknown key, answer from another provider, foreign return path (`//evil`, `/\evil`, full URL), start by `GET` or from a foreign site, linking finished after signing out or in another session.
- Key rotation in mid-operation, provider down, slow or oversized answers.
- Accounts: taken email, administrator's lockout, two-factor on, simultaneous first sign-in, linking an identity that has an owner, user changed during linking, two unlinks at once.
- By hand, once: two real providers.

## Acceptance criteria

- [ ] Each refusal above gives one generic answer, no session and no link.
- [ ] An external sign-in never bypasses two-factor or an administrator's lockout.
- [ ] No path links an account by email.
- [ ] A login linked before the address was first proven no longer works afterwards.
- [ ] Of two simultaneous callbacks for one attempt, one succeeds. The same for two first sign-ins of one identity.
- [ ] A user always keeps one way to sign in, also with parallel requests.
- [ ] A new signing key works without a restart.
- [ ] Without the feature, `cargo tree` shows no OAuth crate, and `make audit` passes as PD-1 decides.

## Dependencies on other workstreams

Needs F-1 to F-4, the cookies of W-13, and the challenge of W-12. W-14 should cover both routes before release.
