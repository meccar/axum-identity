# Session security design (W-13)

Cookies for browsers, on top of the sessions that exist. **Planned, not implemented**, except the [session record](#session-record-milestone-item-f-1), [idle expiry](#idle-expiry), counting inside a session, and where a row says "verified". Overview: [authentication-architecture.md](authentication-architecture.md).

## Current implementation

| Part | Status |
| --- | --- |
| `create_session`, `find_session_user`, `revoke_session`, `revoke_sessions` | Verified |
| Token of 256 random bits, stored as a SHA-256 hash with its purpose | Verified |
| A session is valid only while its `security_stamp` equals the user's, checked in one query | Verified |
| Absolute expiry: `session_lifetime_secs`, 8 hours by default | Verified |
| `authenticate`, `authorize`, `AuthenticatedUser`, `BearerToken` for the `Authorization` header | Verified |
| `is_persistent` in `TSignInManager::sign_in` | Ignored |

## Missing capabilities

Cookie transport, CSRF protection, idle expiry, rotation, session details in the `Principal`, and a list of a user's sessions.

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
| `auth_methods` | Text, null | Such as `pwd otp`. Null counts as "no second factor known" |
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
| Password, email or two-factor change | The stamp changes, so every session ends. After a password change, the current session is kept: it gets a new token and the new stamp in the transaction of the change. The other changes should do the same |
| Fresh proof before a sensitive action | New token, and `authenticated_at` is now |
| By time | **Not in the first version.** Parallel requests with the old token would fail, or need a grace period in which a stolen token still works |

For a fresh proof, rotation replaces `token_hash` in place, with `WHERE token_hash = :old` and the same validity checks. Of two simultaneous rotations, one wins, and the other request must sign in again.

### Fresh proof

Some actions need more than a session, because a session can be stolen: changing the password, two-factor settings or linked logins. **The manager checks this itself**, so a host cannot forget it.

- The proof must be at most 5 minutes old. `authenticated_at` and `auth_methods` say when and how the user last proved their identity. Proving it again **replaces** both. Adding to the old methods would make a password look like a fresh second factor.
- With two-factor on, the proof must include it.
- A user without a password proves their identity at the provider. The request says `max_age=0`, and the `auth_time` in the ID token must be fresh. Otherwise the provider may answer from an old sign-in without asking.
- Wrong passwords inside a session count in `attempts` of that session, before the check. The fifth ends the session. Today `change_password` counts nothing, so a stolen session can guess the password.

### Cookie transport

One middleware, `authenticate_with`, takes the authenticator and a `SessionTransport`: `Bearer`, `Cookie(options)` or `Both`. The existing `authenticate` stays as `Bearer`.

| Request has | Result |
| --- | --- |
| `Authorization` header | Only that counts, valid or not. The cookie is ignored |
| One session cookie | Checked like a bearer token |
| Two cookies with the session name | Not signed in: one of them may be planted |
| Neither | Not signed in |

The cookie is marked sensitive in the request, like the `Authorization` header now. A response that sets it carries `Cache-Control: no-store`.

### CSRF protection

It covers every request without an `Authorization` header, **signed in or not**, except plain `GET`, `HEAD` and `OPTIONS`. WebSocket upgrades are not plain: they arrive as `GET` in HTTP/1.1 and as `CONNECT` in HTTP/2, and both are covered.

```mermaid
flowchart TD
    A[Anything but plain GET, HEAD, OPTIONS] --> B{Authorization header?}
    B -- yes --> OK[Continue]
    B -- no --> C{Sec-Fetch-Site?}
    C -- same-origin or none --> T
    C -- same-site or cross-site --> D{Origin in trusted list?}
    C -- missing --> E{Origin header?}
    E -- own or trusted --> T
    E -- other --> X[403]
    E -- missing --> F{Session cookie, or a route that sets one?}
    F -- yes --> X
    F -- no --> OK
    D -- yes --> T{CSRF token required?}
    D -- no --> X
    T -- no --> OK
    T -- valid --> OK
    T -- missing or wrong --> X
```

- The host states its own public origin. Guessing it from `Host` fails behind some proxies, and trusts the client.
- **The token** is `SHA-256("csrf" + 0 + session token)`, in a header or form field. It needs no storage and changes with the session. It is an extra layer, off by default. Turn it on to follow NIST, which asks for a session identifier in the content of `POST` and `PUT`. Pages that are compressed and also echo user input should mask it with random bytes.
- A sign-in form has no session yet, so there the origin check alone applies. Routes that set a cookie (sign-in, second factor, external start) refuse a request with neither header.
- This does not help if a `GET` handler changes data, or against XSS.

[OWASP](https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html) accepts Fetch Metadata for modern browsers and requires a fallback to `Origin`, as above.

### Sign-out and revocation

- Sign-out is a `POST`: it deletes the row, then clears the cookie. If the database fails, the answer is a 500 and the user is told that the session may still be open.
- `list_sessions(user_id)` returns session ID, start, methods and, with an idle limit, the last use. Never a hash. `revoke_session_by_id(user_id, session_id)` checks the owner in the same statement.

## Public API changes

```rust
// Sketch. Names may change. M1 added SessionInfo, SessionStart (without `persistent`),
// create_session_with, and prove_again as `confirm_password` and `change_password`.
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

`TokenOptions` gains `session_idle_secs` (0 means off) and `persistent_session_lifetime_secs`. A trait `SessionStore: SecurityTokenStore` holds the new statements.

`create_session` and `create_session_after_two_factor` stay, and store null for the methods: they cannot know how the user signed in, and `Policy::second_factor` refuses null. The new sign-in paths always state them.

`Secure` can be turned off only through a method whose name says that it is for local development. That also drops the `__Host-` prefix, which browsers refuse without `Secure`.

## Database schema changes

The six columns above, and a unique index on `session_id`. No data step: existing rows keep null.

## Cargo features and dependencies

None. Cookie code belongs to `web`.

## Backward compatibility

- Bearer clients see no change, and running sessions survive the upgrade.
- **During a rolling upgrade, old instances ignore the idle limit.** Turn it on when all instances are new.
- **Custom stores must implement `SessionStore`.** `create_session` and `SessionAuthenticator` will require it, so a missing one is a compiler error. The alternative, a default that does nothing, would silently ignore the idle limit.

## Testing strategy

On all three databases: idle and absolute expiry with a controlled clock, no revival by a late request, two simultaneous rotations, revocation during use, and every event that must end sessions.

Over HTTP: exact cookie attributes, two cookies, header and cookie together, a table of all `Sec-Fetch-Site` and `Origin` combinations, sign-in from a foreign site, WebSocket upgrade over HTTP/1.1 and HTTP/2, planted cookie before sign-in. A sixth password guess inside one session, also in parallel. Remove each protection once and check that a test fails.

## Acceptance criteria

- [ ] The cookie has exactly the required attributes, and no option weakens them by accident.
- [ ] Unsafe requests from a foreign or sibling site get 403 and the handler does not run. Sign-in is included.
- [ ] A session ends after the idle time and at the absolute limit, whichever comes first, and nothing revives it.
- [ ] The token after sign-in, second factor, password change and fresh proof differs from the one before, and the old one gets 401.
- [ ] Five wrong passwords inside a session end it, without a rate limiter.
- [ ] A sensitive action without a fresh proof is refused by the manager, not only by the example.
- [ ] A user can list and end their own sessions, and not those of others.
- [ ] All existing session tests pass unchanged.

## Dependencies on other workstreams

Needs F-1 and F-2. W-12 and W-15 use its cookies in browsers. W-14 is independent.
