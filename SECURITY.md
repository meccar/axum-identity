# Security policy

## Reporting a vulnerability

**Please do not open a public issue.** Report it privately on GitHub: [Report a vulnerability](https://github.com/meccar/axum-identity/security/advisories/new). You need a GitHub account.

Useful in a report:

- the version of the crate, its features, and the database with its version
- what an attacker needs, such as a session, a password or nothing
- what they gain
- the smallest program, test or list of requests that shows it

Try it only against your own installation, with made-up users. Please leave out real passwords, tokens and personal data.

## What happens then

This is a personal project. You get a first answer within 7 days, as far as possible. If the report is confirmed, it is fixed with a test, published as a new version, and described in a GitHub security advisory. You are named there if you want. Please wait for that before you publish details.

There is no reward.

## Supported versions

| Version | Security fixes |
| --- | --- |
| The newest published version, release candidates included | Yes |
| Any older version | No: please update |

The crate is a release candidate and not for production. Nobody from outside has reviewed its security yet.

## What counts

Anything that breaks a promise of the [security model](https://github.com/meccar/axum-identity/blob/develop/docs/security-model.md), for example signing in without the password or second factor, using a session after it has ended, reaching another user's data, or learning who has an account.

Known limits are listed in the [changelog](https://github.com/meccar/axum-identity/blob/develop/CHANGELOG.md) and the security model. A way to make one of them worse than described there is worth a report.

For a vulnerability in a dependency, such as SQLx or Axum, please tell that project. Tell this one too if the crate makes it reachable.
