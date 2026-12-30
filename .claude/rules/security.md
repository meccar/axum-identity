---
paths:
  - "src/services/**"
  - "src/infra/security/**"
  - "src/infra/stores/**"
  - "src/web/**"
  - "src/core/**"
  - "examples/**"
  - "tests/**/*.rs"
---

# Authentication, sessions, secrets

- **Never decide on a user you read earlier.** Save through `IdentityManager::update`, which checks `concurrency_stamp`. Change a copy (`change`), so that a failed save leaves the caller's user as it was. Put counters and security checks in the same SQL statement as the write (`complete_sign_in`, `record_failed_access`).
- `lockout_end` belongs to administrators, `auto_lockout_end` to failed sign-ins. Failure handling must never write `lockout_end`, and neither it nor a hash upgrade may renew `concurrency_stamp`: that would let anyone make other changes fail. An administrator's lockout renews both stamps, so that lifting it revives nothing.
- Never log, return or serialize `password_hash`, `security_stamp` or a token. `UserAccount` and `UserToken` must not implement `Serialize` or `Deserialize`, and redact secrets in `Debug`; return `UserProfile`. A new secret type does the same.
- A refused sign-in must not show why: unknown user, wrong password and lockout give the same `SignInResult` after one hash and the same statements. The reason goes in `SignInAttempt::failure`. `NotAllowed` confirms a password, so it needs `complete_sign_in` too.
- Hash only through `HashingPool` (the `_async` methods), never on an async thread or while holding a connection. Pass `IdentityError::Busy` on at once: count nothing, and treat known and unknown users alike.
- Tokens are issued with `issue_token` and a `TokenPurpose`, sessions with `SessionStore::issue_session`, and only their hash is stored. A statement that extends or renews a session must check itself that it is live (`push_token`) and never revive it. A change to user and session locks the user first (`update_user_and_session`). Clear `attempts` only together with a new token. An unknown sign-in time or method stays `NULL`. A credential is checked and used up in one statement. Whatever should end sessions and pending resets rotates `security_stamp`.
- An address becomes confirmed only through `SecurityTokenStore::confirm_contact`, `SessionStore::confirm_email_in_session` or a `*_without_proof` method. `create` and `update` refuse the flags. A new address, phone number or user name renews `security_stamp`.
- What is begun in a session and finished later ends with that session: bind it to the session ID, and check in the statement or transaction that finishes it that the session is live (`confirm_email_in_session`). Refuse sessions without an ID. Deleting the pending row at sign-out is not enough: it can be inserted afterwards.
- A request with a session costs one statement (`find_authorized_session`), and nothing is cached: `tests/statements.rs`. Keep its conditions the same as those of `find_session`.
- Rules for passwords belong in `validate_password_for`, for new passwords only, never in sign-in. `validate_password_of` tells whether a user name was guessed, so check the token or session first. A hasher that cannot take some input says so in `check_input`, and `imitate` has to cope with it, or it tells who exists. A stored hash it cannot read is an error, never `Failed`; only `verify_or_pretend` hides it, and makes up for the time.
- `SuccessRehashNeeded` only if the new hash is stronger.
- Cookies work only through `authenticate_with`, which checks the origin **before** the session, signed in or not. Only the scheme `Bearer` is exempt. A token in a cookie never bypasses it, and a missing or ambiguous header refuses.
- A rate limit is asked before looking for a user or hashing, with the name as typed in. No credential may rely on one. Limit what only signed-in users do by user or session ID: strangers at the same address must not be able to use the limit up, so `limit_address` counts only requests with a session there.
- A second factor is checked only in `TwoFactorManager::check_factor`: count first, then compare, then use up the code in one statement. A code that it did not compare, because of a pause, does not count in the session. Only that method may put `AuthMethod::SecondFactor` into a session, and no public method may take a host's word for it. `create` and `update` refuse a changed `two_factor_enabled`.
- A secret that has to be read back goes through `SecretProtector`, with a context that names its purpose and owner. An error there counts no attempt.
- A change that could take over the account needs a fresh proof **and** the current password (`require_proof_and_password`), or a code of the second factor. **A fresh proof alone does not stop a stolen session: whoever stole it shortly after the sign-in has one too** (RT-A10-1), so `find_recently_authenticated_user` is not enough. With two-factor on, a new password is one. `Policy::recently_authenticated` and the manager share `SessionInfo::is_fresh_proof`.
- `SignInAttempt::user` and `TwoFactorAttempt::user` are set only for a finished sign-in. `needs_second_factor` and `refused_user` are for everything else.
- A pending authenticator is tied to its session and stamp by a prefix inside the encrypted secret.
