# Session security design (W-13)

Cookies for browsers, on top of the sessions that exist. **Implemented** with milestones M1 and M2, except what [is left](#what-is-left). How to use it: [README](../README.md#browser-sessions). Overview: [authentication-architecture.md](authentication-architecture.md).

## Before this work

| Part | Status |
| --- | --- |
| `create_session`, `find_session_user`, `revoke_session`, `revoke_sessions` | Verified |
| Token of 256 random bits, stored as a SHA-256 hash with its purpose | Verified |
| A session is valid only while its `security_stamp` equals the user's, checked in one query | Verified |
| Absolute expiry: `session_lifetime_secs`, 8 hours by default | Verified |
| `authenticate`, `authorize`, `AuthenticatedUser`, `BearerToken` for the `Authorization` header | Verified |
| `is_persistent` in `TSignInManager::sign_in` | Was ignored, and is gone |

## What is left

| Part | Waits for |
| --- | --- |
| Session-bound methods for linked logins | W-15 |
| Changing the user name or phone number still ends the current session too | - |
| A session does not say whether it is persistent. After a new token, the host has to work it out from the length of the session, as `examples/browser_app.rs` does | - |
| Revoking sessions while one of them is in use can end the other request with a deadlock error on MySQL or PostgreSQL. Trying again is safe. The revocation repeats itself | - |

## Security requirements

1. The cookie is `HttpOnly`, `Secure`, `Path=/`, `SameSite=Lax` or `Strict`, has no `Domain`, and its name starts with `__Host-`. [NIST SP 800-63B-4](https://pages.nist.gov/800-63-4/sp800-63b/session/) recommends the same.
2. The server decides on expiry. `Max-Age` only tidies up the browser.
3. An unsafe request that a cookie authenticates must prove where it came from. So must a sign-in, or an attacker can sign the victim in to the attacker's account.
4. Signing in always creates a new token. An existing one never gains rights, so a planted cookie is worthless.
5. Neither using nor rotating a session extends its absolute limit.
6. An expired session cannot be revived, also not by a request that started before it expired.

## Proposed architecture

### Session record (milestone item F-1)

New columns in `security_tokens`. There is no second session table.

| Column | Type | Use |
| --- | --- | --- |
| `session_id` | `VARCHAR(64)` on MySQL (exact collation), text elsewhere, null | Public ID for lists and for ending one session. It cannot be used as a token |
| `authenticated_at` | `BIGINT`, null | When the user last proved who they are. Rotation keeps it |
| `auth_methods` | Text, null | Such as `pwd mfa`. Null counts as "no second factor known" |
| `idle_expires_at` | `BIGINT`, null | Null means no idle limit, as for all sessions today |
| `last_used_at` | `BIGINT`, null | For the list of sessions. Written together with the idle limit, so it stays null while there is none |
| `attempts` | Integer, default 0 | Wrong codes at a [challenge](mfa-design.md#challenge), or wrong passwords inside a session |

### Idle expiry

A session is valid if `expires_at > now` and (`idle_expires_at` is null or `> now`). Use moves the idle limit forward with one statement:

```sql
UPDATE security_tokens SET idle_expires_at = :new, last_used_at = :now
WHERE token_hash = :hash AND purpose = 'session'
  AND idle_expires_at > :now AND idle_expires_at < :new - :step
```

- The second condition means it can never revive a session.
- The third limits writes to one per `step`, a tenth of the idle time. A session may therefore end up to 10% early, never late.
- If the write fails, the request continues, and the session just ends sooner.

### Rotation

| When | What happens |
| --- | --- |
| Sign-in | New token. A session already in the cookie is revoked |
| Second factor accepted | The challenge becomes a session with a new token ([one statement](mfa-design.md#finishing)) |
| Password, email or two-factor change | The stamp changes, so every session ends. After a password change, the current session is kept: it gets a new token and the new stamp in the transaction of the change. `change_email` does the same. The other changes should follow |
| Fresh proof before a sensitive action | New token, and `authenticated_at` is now |
| By time | **Not in the first version.** Parallel requests with the old token would fail, or need a grace period in which a stolen token still works |

For a fresh proof, rotation replaces `token_hash` in place, with `WHERE token_hash = :old` and the same validity checks. Of two simultaneous rotations, one wins, and the other request must sign in again.

### Fresh proof

Some actions need more than a session, because a session can be stolen: changing the password, two-factor settings or linked logins. **The manager checks this itself**, so a host cannot forget it.

- The proof must be at most 5 minutes old. `authenticated_at` and `auth_methods` say when and how the user last proved their identity. Proving it again **replaces** both. Adding to the old methods would make a password look like a fresh second factor.
- With two-factor on, the proof must include it: `TwoFactorManager::confirm_identity`. The two-factor settings themselves need a fresh proof and a code in the call. They give the session a new token, but the time of the proof stays.
- A proof dated more than a minute in the future does not count. A minute leaves room for servers whose clocks differ.
- `change_email` and `generate_email_change_token` check this, and `change_password` if two-factor is on. For a sensitive action without a method of its own, the host calls `find_recently_authenticated_user` instead of `find_session_user`, or puts `Policy::recently_authenticated` on the route.
- The limit is `TokenOptions::fresh_proof_secs`.
- A user without a password proves their identity at the provider. The request says `max_age=0`, and the `auth_time` in the ID token must be fresh. Otherwise the provider may answer from an old sign-in without asking.
- Wrong passwords inside a session count in `attempts` of that session, before the check. The fifth ends the session.

### Cookie transport

One middleware, `authenticate_with`, takes the authenticator and a `SessionTransport`: `Bearer`, `Cookie(options)` or `Both`. The existing `authenticate` stays as `Bearer`.

| Request has | Result |
| --- | --- |
| `Authorization` with the scheme `Bearer` | Only that counts, valid or not. The cookie is ignored. Other schemes do not count: a browser adds `Basic` by itself, also to a foreign site's request |
| One session cookie | Checked like a bearer token |
| Two cookies with the session name | Not signed in: one of them may be planted |
| Neither | Not signed in |

The cookie is marked sensitive in the request, like the `Authorization` header now. A response that sets it carries `Cache-Control: no-store`.

### CSRF protection

It is part of `authenticate_with`, not a layer of its own: a cookie without it is unsafe, and a second layer could be forgotten or put in the wrong place.

It covers every request without a `Bearer` token, **signed in or not**, except plain `GET`, `HEAD` and `OPTIONS`. WebSocket upgrades are not plain: they arrive as `GET` in HTTP/1.1 and as `CONNECT` in HTTP/2, and both are covered.

```mermaid
flowchart TD
    A[Anything but plain GET, HEAD, OPTIONS] --> B{Bearer token?}
    B -- yes --> OK[Continue]
    B -- no --> C{Sec-Fetch-Site?}
    C -- same-origin or none --> T
    C -- same-site or cross-site --> D{Origin in trusted list?}
    C -- missing --> E{Origin header?}
    E -- own or trusted --> T
    E -- other --> X[403]
    E -- missing --> F{Host allows it, and no session cookie?}
    F -- no --> X
    F -- yes --> N[Continue, but no session cookie may be set]
    D -- yes --> T{CSRF token required, and signed in?}
    D -- no --> X
    T -- no --> OK
    T -- valid --> OK
    T -- missing or wrong --> X
```

- Without `allow_clients_without_origin`, a request with neither header is refused. The middleware cannot know in advance which route sets a cookie, so with that option it turns a response that does into a 403.
- The host states its own public origin. Guessing it from `Host` fails behind some proxies, and trusts the client.
- **The token** is `SHA-256("csrf" + 0 + session token)`, in a header or form field. It needs no storage and changes with the session. It is an extra layer, off by default. Turn it on to follow NIST, which asks for a session identifier in the content of `POST` and `PUT`. It is masked with random bytes, so it looks new each time and a compressed page does not give it away. A form field is read only from `application/x-www-form-urlencoded`; other bodies need the header. A browser cannot add it to a WebSocket, so there the origin decides alone.
- A sign-in form has no session yet, so there the origin check alone applies.
- This does not help if a `GET` handler changes data, or against XSS.

[OWASP](https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html) accepts Fetch Metadata for modern browsers and requires a fallback to `Origin`, as above.

### Sign-out and revocation

- Sign-out is a `POST`: it deletes the row, then clears the cookie. If the database fails, the answer is a 500 and the user is told that the session may still be open. If the token has no session any more, someone may have given the session another one: the example answers 401 and says so.
- `revoke_session_by_id` looks up the token hash and deletes by it, because another condition can deadlock on MySQL. If the session gets a new token in between, it looks again.
- **Before a user ends another session, the host asks for the current password**, and with two-factor on for a code: the library does not (RT-A10-2).
- `list_sessions(user_id)` returns at most 1000 sessions, with their ID, start, methods and, with an idle limit, the last use. Never a hash. `revoke_session_by_id(user_id, session_id)` checks the owner in the same statement.

## Public API changes

As built: `prove_again` became `confirm_password`, `change_password` and `change_email`, and the options for cookies and origins are together in `CookieSessions`, which `SessionTransport::{Cookie, Both}` contain. The sketch it started from:

```rust
pub struct SessionInfo { /* id, authenticated_at, methods, expires_at */ }
impl<TId> Principal<TId> { pub fn session(&self) -> Option<&SessionInfo>; }
impl<TId> Policy<TId> {
    pub fn second_factor() -> Self;
    pub fn authenticated_within(limit: Duration) -> Self;
}
pub struct SessionStart { /* methods, persistent */ }
impl SignInManager {
    async fn create_session_with(&self, user: &UserAccount<TId>, start: SessionStart) -> Result<SecretToken, _>;
    async fn prove_again(&self, session: &str, proof: Proof<'_>) -> Result<SecretToken, _>; // new token
}
pub enum SessionTransport { Bearer, Cookie(SessionCookieOptions), Both(SessionCookieOptions) }
```

`TokenOptions` gains `session_idle_secs` (0 means off), `fresh_proof_secs` (5 minutes) and `persistent_session_lifetime_secs` (14 days). A persistent session has no idle limit, or "stay signed in" would end after an hour. A trait `SessionStore: SecurityTokenStore` holds the new statements.

`create_session` stays, and stores null for the methods: it cannot know how the user signed in, and `Policy::second_factor` refuses null. The new sign-in paths always state them.

`Secure` can be turned off only through a method whose name says that it is for local development. That also drops the `__Host-` prefix, which browsers refuse without `Secure`.

## Database schema changes

The six columns above, and an index on `session_id`, unique except [on MySQL](database-design.md). No data step: existing rows keep null.

## Cargo features and dependencies

None. Cookie code belongs to `web`.

## Backward compatibility

- Bearer clients see no change, and running sessions survive the upgrade.
- **During a rolling upgrade, old instances ignore the idle limit.** Turn it on when all instances are new.
- **Custom stores must implement `SessionStore`.** `create_session` and `SessionAuthenticator` require it, so a missing one is a compiler error. The alternative, a default that does nothing, would silently ignore the idle limit.

## Testing strategy

On all three databases: idle and absolute expiry with a controlled clock, no revival by a late request, two simultaneous rotations, revocation during use, and every event that must end sessions.

Over HTTP: exact cookie attributes, two cookies, header and cookie together, a table of all `Sec-Fetch-Site` and `Origin` combinations, sign-in from a foreign site, WebSocket upgrade over HTTP/1.1 and HTTP/2, planted cookie before sign-in. A sixth password guess inside one session, also in parallel. Remove each protection once and check that a test fails.

## Acceptance criteria

- [x] The cookie has exactly the required attributes, and no option weakens them by accident.
- [x] Unsafe requests from a foreign or sibling site get 403 and the handler does not run. Sign-in is included.
- [x] A session ends after the idle time and at the absolute limit, whichever comes first, and nothing revives it.
- [x] The token after sign-in, password change and fresh proof differs from the one before, and the old one gets 401. The same holds for the second factor.
- [x] Five wrong passwords inside a session end it, without a rate limiter.
- [x] A sensitive action without a fresh proof is refused by the manager, not only by the example. That is a change of the address, and with two-factor on of the password. Without two-factor, `change_password` asks for the password itself.
- [x] A user can list and end their own sessions, and not those of others.
- [x] All existing session tests pass unchanged.

## Dependencies on other workstreams

Needs F-1 and F-2. W-12 and W-15 use its cookies in browsers. W-14 is independent.
