# PR: axum-identity 0.1.0-rc.1

> **Not ready to publish, and not for production.** A high finding, RT-A10-1, is fixed here but still counts as open, until a second independent attack has closed the gaps of the first: see [Open findings](#open-findings).
>
> Commit, checksum, test counts and CI runs are only in the [release decision](https://github.com/meccar/axum-identity/blob/develop/docs/PRODUCTION_RELEASE_DECISION.md), so that they cannot disagree.

Users, passwords, sessions, roles and two-factor for Axum, modelled on ASP.NET Core Identity, on SQLite, PostgreSQL and MySQL.

## What is in it

- **Sign-in:** one answer for an unknown user, a wrong password and a locked account, after the same hash and statements. Its time still differs a little: see below. Lockout after five failures.
- **Sessions:** random tokens, stored as hashes, that can be listed and revoked. They end with a changed password, user name, email address, phone number or two-factor setting. In browsers they are in a `__Host-` cookie, and the origin of each request is checked.
- **Password reset, email and phone confirmation:** tokens that work once and expire.
- **Two-factor** with an authenticator app and recovery codes (feature `mfa`).
- **Axum** middleware, extractors, policies and rate limits (feature `web`). The limits are in memory, for one instance.
- **Data integrity and migrations** tested alike on all three databases.

What changed: [changelog](https://github.com/meccar/axum-identity/blob/develop/CHANGELOG.md). Moving an existing database: [upgrading](https://github.com/meccar/axum-identity/blob/develop/docs/upgrading.md).

## Password rules

For new passwords only. They never affect signing in with an existing one.

- 15 to 128 characters, at least 5 of them different. No kinds of characters are demanded. All of this can be configured.
- Not the user name or email address of the account, in upper or lower case.
- **Common passwords are allowed unless the application adds a check** with `with_password_validator`.

## Open findings

| ID | Severity | State |
| --- | --- | --- |
| **RT-A10-1** | **High** | **Fixed here, still open.** An independent attack on the fix held, but did not cover everything. With a stolen session in which the owner had just entered the password, a thief could take the account over without knowing it, through two-factor enrollment or a change of the email address. These now take the current password. **This changes the signatures** of `begin_enrollment`, `change_email` and `generate_email_change_token`, and accounts without a password can no longer use them |
| RT-A10-2 | Low to medium | In the browser example, a thief can keep ending the owner's new sessions. Reproduced. A new password ends it |
| RT-A10-3 | Low | On MySQL with `READ COMMITTED`, which is not the default, `revoke_sessions` can miss a session that gets a new token at that moment |
| SEC-3 | Low | A wrong password takes longer than an unknown name, so someone close to the server can find out who has an account, with uncertainty. Accepted for `0.1.0-rc.1` only |

The other low findings and accepted risks: [release decision](https://github.com/meccar/axum-identity/blob/develop/docs/PRODUCTION_RELEASE_DECISION.md#open-findings-and-accepted-risks).

## Tests and CI

- Every test on every feature set passed locally with the fix, with real PostgreSQL and MySQL servers. CI has not run on the fix yet. Numbers and links: [what was verified](https://github.com/meccar/axum-identity/blob/develop/docs/PRODUCTION_RELEASE_DECISION.md#what-was-verified) and [results](https://github.com/meccar/axum-identity/blob/develop/docs/PRODUCTION_RELEASE_DECISION.md#results).
- **CI does not run on a push, and a pull request runs only a part:** no feature sets with a single option, no package, no newer dependencies. **A release needs a full run, started by hand on exactly the commit that is released.** It has not taken place yet.
- Not tested: the package on Linux, real authenticator apps, a real browser and proxy, several instances, MariaDB, Windows. [The full list](https://github.com/meccar/axum-identity/blob/develop/docs/PRODUCTION_RELEASE_DECISION.md#not-tested).

## Before publishing

1. Finish the second attack on the fix of RT-A10-1.
2. Merge the branch `restore-docs-on-master` first. Otherwise this merge deletes most of `docs/`.
3. Switch on private vulnerability reporting on GitHub.
4. Run all of CI by hand on the release commit.
5. Make and push the tag `v0.1.0-rc.1` on that commit, and only then publish.

Details: [release plan](https://github.com/meccar/axum-identity/blob/develop/docs/RELEASE_PLAN.md).

No review by anyone from outside has taken place. All attackers and reviewers so far were AI agents.
