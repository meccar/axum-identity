> The attacker's report of pass 2, word for word, 27 December 2026. Its IDs and severities are those of the attacker. [The combined report](../RED_TEAM_REPORT.md) says what was checked again, and what was corrected.

# Pass 2: sessions, second factor, browser security

**Result:** no Critical or High finding. I found no way to start a crate session without the second factor, to use one code twice, or to keep a session alive through a revocation race. Two Medium findings, four Low and five Informational. All PoCs ran. Nothing in the original repository was changed by me.

PoCs, all in `/private/tmp/claude-501/s/010939048902/scratchpad/rt/a2`:
- **TF** = `tests/contract/redteam_two_factor.rs`
- **CK** = `tests/contract/redteam_cookies.rs`
- **BX** = `tests/sqlite/browser_example.rs`, the two `redteam_*` tests at the end

`two_factor.rs` and `cookies.rs` in the copy only gained a `mod redteam;` line.

Command: `. ../env.sh; cargo test --all-features --test {sqlite,postgres,mysql} redteam -- --nocapture --test-threads=4`. Tests named `finding_*` pass when the attack works; `holds_*` pass when it fails. TF needs feature `mfa`, CK needs `web`. Every TF and CK finding ran on all three databases; BX is SQLite only.

## Findings

### RT-201: Password change in a session never asks for the second factor. Medium, confidence high
- **Where:** `src/services/identity/sign_in_manager.rs:609` (`change_password`). H-204, password half.
- **Preconditions:** a stolen session of any age, plus the password. No code.
- **Attack:** call `change_password`. The password changes, all the owner's sessions end, and the thief's session stays until its normal end.
- **Limits:** no new sign-in for the thief, because the second step still applies. The owner can recover by mail reset. `change_email` correctly refuses the same thief.
- **Evidence:** TF `finding_change_password_needs_no_second_factor`: `owner with old password: InvalidCredentials, owner's session live: false; thief's session live: true`. Control in the same test: `change_email` gives `ProofRequired`, also after `confirm_password`.
- **Expected:** a second factor, as for `change_email`, or a documented exception. I found only "`change_password` asks for the password itself" (`docs/session-security-design.md:191`), with no word on two-factor.
- **Exposure:** normal hosts with `mfa`, including `examples/browser_app.rs`. Library defect.
- **Fix:** with two-factor on, require a recent proof that includes the second factor, or take a factor in the call. At least document it.

### RT-202: `require_confirmed_email` does not cover a changed address. Medium, confidence high
- **Where:** `sign_in_manager.rs:710` (`change_email`), `session_store.rs:339`, and `Principal`, which has no confirmed flag. H-209 confirmed.
- **Preconditions:** the option is on (default off), and the attacker has their own confirmed account.
- **Attack:** change the address to one they do not own. The session stays valid, and `Principal::email()` returns the unproved address.
- **Impact:** a host that turned the option on may assume every signed-in user's address is proved, for example for domain-based access or matching invitations. The address is also taken from its real owner while unique addresses are required.
- **Evidence:** TF `finding_change_email_keeps_...`: `Principal::email = Some("ceo@victim.example"), confirmed = false`. The session survives three `confirm_password` calls, while a new sign-in gives `NotAllowed`.
- **Exposure:** only hosts with the option on that rely on `Principal::email()`. Shared: library behaviour, not documented as a limit of the option.
- **Fix:** keep the old address until the new one is confirmed (R-20). Until then, expose `email_confirmed` on `Principal`, and document this at the option (which has no rustdoc) and at `change_email`.

### RT-203: `Policy::authenticated_within` accepts a password-only proof. Low, confidence high
- **Where:** `src/core/authorization.rs:152`; `docs/security-model.md:502` says it "does the same for a whole route" as the manager's check.
- **Preconditions:** stolen session plus password, two-factor on, and a host route guarded only by this policy.
- **Evidence:** TF `finding_policy_authenticated_within_...`: `route allows=true manager=Some(ProofRequired)`.
- **Assessment:** the rustdoc is literally right; the checklist is wrong and leads a host into the mistake.
- **Fix:** correct the checklist. Offer a policy that matches `find_recently_authenticated_user`; for that, `Principal` must know whether two-factor is on. Combining with `Policy::second_factor()` works only if every user has it.

### RT-204: A pending enrollment outlives revocation, with its proof. Low, confidence high
- **Where:** `two_factor_manager.rs:417` (`confirm_enrollment`), `two_factor_store.rs:222` (`set_pending_secret`). H-205, enrollment half.
- **Attack:** a thief with a fresh session and one valid code calls `begin_enrollment`. The owner calls `revoke_sessions` and sets a new password. For the rest of the 10 minutes, any fresh session of that user can confirm the thief's device without another factor.
- **Preconditions:** the thief needs a **second** stolen fresh session, so this is unlikely.
- **Evidence:** TF `finding_pending_enrollment_survives_...`: `old pending device confirmed after revocation: true`. Control: `begin_enrollment` without a factor in the same new session gives `ProofRequired`.
- **Fix:** store the security stamp or session ID with the pending secret and compare it in `confirm_authenticator`. Clear it in `revoke_sessions`, which renews no stamp.

### RT-205: `SignInAttempt::user` and `validate_security_stamp` accept an unfinished sign-in. Low, confidence high
- **Where:** `sign_in_manager.rs:60-72` and `:315`. H-211 / B-1 confirmed.
- **Preconditions:** a host with its own sessions that checks `user.is_some()` instead of `result`. The password is then enough.
- **Evidence:** TF `finding_own_sessions_...`: `result=RequiresTwoFactor, validate_security_stamp accepts=true`. Also `after revoke_sessions accepts=true`: sign-out everywhere does not reach such sessions.
- **Assessment:** the field and the checklist warn. The rustdoc of `validate_security_stamp` does not mention the second factor. Example and README check `result` correctly. Mainly the host's responsibility, but an easy mistake.
- **Fix:** make the user reachable only through the outcome, for example an enum with data. Document `update_security_stamp` as "sign out everywhere" for hosts with their own sessions.

### RT-206: The browser example can lose the session after a committed change. Low, confidence high
- **Where:** `examples/browser_app.rs`, `renewed_cookie`, used by the password, email, confirmation and two-factor handlers.
- **Problem:** after the new token is committed, `list_sessions` runs before the cookie is made. If that query fails, the user sees a 500, keeps a dead cookie, and the change has happened.
- **Evidence:** BX `redteam_example_loses_...`: `answer 500, new password Success, page 401`. I forced the failure with an unreadable `created_at`; any database error there has the same effect.
- **By reading:** in `confirm_enrollment` this also loses the recovery codes, which are shown only once.
- **Fix:** work out the cookie lifetime before the change, or fall back to a session cookie on error.

### Informational

| ID | Observation | Evidence | Suggestion |
| --- | --- | --- | --- |
| RT-207 | Someone with session and password can reset the five attempts by calling `confirm_password` between wrong codes, so "five wrong attempts, at either, end the session" is not strictly true. The global limits hold | TF: `12 wrong codes in one session, live=true, counted globally=12`. The test skips the pauses by SQL | Correct the text |
| RT-208 | `revoke_session` with a token that has just been renewed ends nothing and returns `Ok(false)`. The example ignores this and answers 204. A thief who knows the password can renew first and survive the owner's sign-out | TF: SQLite 80 of 100, PostgreSQL 2 of 60, MySQL 1 of 60. This includes rounds where the renewal had already finished, so it is not a pure race rate | Document; suggest `revoke_sessions` when the answer is `false` |
| RT-209 | A proof time in the future counts as recent until the clock catches up | TF: time set one day ahead by SQL, `counts as recent=true` | Refuse times clearly ahead of now |
| RT-210 | With `allow_clients_without_origin`, only a response that sets the **session** cookie is refused. A challenge cookie passes | CK: `challenge 200 set-cookie=true; session 403` | Document, or check all cookies of this crate |
| RT-211 | Any `Bearer` header skips the origin check, also for handlers that read another cookie, such as `/login/code`. A foreign page can add it only if the host's CORS allows that origin with credentials and `Authorization` | BX: foreign origin without / with Bearer: `[(403, false), (204, true)]` | Warn in `find_token`. Same for a method override **inside** the layer: a cross-site `GET ?_method=DELETE` ran as alice; outside the layer it got 403 (CK) |

## Hypotheses

| ID | Result |
| --- | --- |
| H-201 | Not confirmed. Tried: user object from before enrollment, flag changed by the caller, claimed `SecondFactor`, challenge used as session, password reset, enrollment code reused |
| H-202 | Not confirmed |
| H-203 | Not confirmed for the global limits; see RT-207 |
| H-204 | Confirmed for the password (RT-201), refuted for the address |
| H-205 | Challenge half: refuted (existing tests, 206a and 206b below). Enrollment half: RT-204 |
| H-206 | Not confirmed; see RT-208 for single sign-out |
| H-207 | Not confirmed for browsers; see RT-211 |
| H-208 | Not confirmed |
| H-209 | Confirmed: RT-202 |
| H-210 | Not attacked by me. By reading, and in the crate's own tests, a wrong key or user fails and counts nothing |
| H-211 | Confirmed: RT-205 |

## Attacks that were stopped

Rounds are per database, 300 each on SQLite, PostgreSQL and MySQL unless noted.

| Attack | Result | Stopped by |
| --- | --- | --- |
| 202: one code or recovery code sent at once to `disable`, `confirm_identity`, `begin_enrollment`, `regenerate_recovery_codes` and two sign-ins | Never more than 1 success; 150 codes and 150 recovery codes accepted | `accept_code`, `use_recovery_code` |
| 203: 60 mixed wrong guesses through five methods, a third cancelled | `window_failures` exactly 5 each round; the right code was then refused | `count_code_attempt` counts first |
| 203c: 20 cancelled wrong passwords in one session | Never more than 5 `PasswordMismatch` answers. This counts answers, not hashes | `count_session_attempt` |
| 206a: `revoke_sessions` against a chain of renewals and a finishing second step | 0 survivors. Renewals 408 / 789 / 443, second steps 260 / 230 / 146 (SQLite / PostgreSQL / MySQL). MySQL needed 12 retries, as documented | Row locks, order of deletion |
| 206b: password change, admin lockout (then lifted), stamp change and deletion against the same | 0 survivors. Renewals 711 / 774 / 443, second steps 241 / 235 / 157 | Stamp check in the same transaction |
| Code of the previous step after the current one | Refused (one run each) | `last_used_step` |
| 18 odd `Origin` / `Sec-Fetch-Site` values, with 5 method or upgrade forms, for `Cookie` and `Both` (one run each) | All 403, no handler ran | `check_origin` |
| 16 odd cookie headers: doubles, quotes, commas, Unicode spaces, wrong case, 20,000 other cookies (one run each) | Never the attacker's account | `SessionCookieOptions::find` |

**Password only, no code:** as documented, the authenticator is disabled after 19 pauses, 285 minutes. No recovery code can be used up (10 left), and one still signs in. The pause was skipped by SQL.

## False positives and corrections
- My first server runs of 206a and 206b proved little: revocation came before almost every second step (0 or 1 completed). I widened the delays and repeated them; the table shows the second run.
- Two PoCs first failed through my own mistakes: a stale CSRF token, and a header value that was not ASCII.

## Not tested
- Real browsers, real CORS setups, real HTTP/2 WebSockets, real clock changes.
- A database failure in the middle of a transaction, or cancellation between two of its statements.
- Custom stores or protectors, timing, and several application instances.
- An idle extension that runs late. By reading, `use_session` passes the time from before the lookup, so a very slow request could extend a session that expired seconds earlier. Not tried.

## Gaps in the test suite
- `change_password` and `Policy::authenticated_within` for a user with two-factor on.
- `change_email` with `require_confirmed_email`.
- A pending enrollment after a password change or `revoke_sessions`.
- One code across **different** operations at once, and revocation against running renewals: `holds_*` in TF can be taken over.
- Failure of the example after a committed change.

