# Changelog

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow [Semantic Versioning](https://semver.org/). Until 1.0, a new minor version (`0.2`) may break the API and a patch version may not. A release candidate may be followed by breaking changes.

## [0.1.0-rc.1]

The first published version. **Not for production:** see the known limits.

### Added

- Users, roles, claims, external logins and tokens on SQLite, PostgreSQL and MySQL, with embedded migrations.
- Passwords hashed with Argon2id, on a limited number of threads. Existing bcrypt hashes are verified and replaced (feature `bcrypt`).
- A password policy, with checks of your own. The user's own name and email address are refused.
- Sign-in with lockout, and the same answer for unknown users, wrong passwords and locked accounts.
- Sessions in the database that can be listed and ended at once, with an optional idle limit.
- Password reset, and confirmation of email addresses and phone numbers, with tokens that work once.
- For Axum (feature `web`): middleware for bearer tokens and cookies with a check of the origin, extractors, policies for roles and claims, and rate limits in memory.
- Two-factor sign-in with authenticator apps and recovery codes (feature `mfa`).

### Known limits

- Nobody from outside has reviewed the security. Real authenticator apps, browsers and proxies have not been tried with this version.
- One instance: rate limits and the limit on hashing are not shared, and rolling upgrades are not supported.
- A wrong password for an existing user takes 0.6 to 3 ms longer than an unknown name, and hashes with other settings take another time. Registration tells taken names.
- Someone who knows the password can pause the owner's authenticator for 15 minutes with wrong codes. Recovery codes and a password reset still work.
- `SignInManager::change_email` changes an address without proof, unless `require_confirmed_email` is on. Use `generate_email_change_token`.
- Email addresses may contain invisible and look-alike characters.
- About 2,000 dropped requests a second take all database connections. Put a limit in front of the application.
- There is no sign-in with OAuth or OpenID Connect, no passkeys and no codes by SMS.

[0.1.0-rc.1]: https://github.com/meccar/axum-identity/releases/tag/v0.1.0-rc.1
