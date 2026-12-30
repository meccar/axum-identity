# Brief: the second attack on the fix of RT-A10-1

For a new session that has written neither the fix nor the [first attack](A10_FIX_REPORT.md). **RT-A10-1 stays open until this is done and the owner has closed it.**

**The task:** take over an account, or shut its owner out, on the present commit of `develop`. It has to contain `cb627ea`. Attack and report only.

**What the attacker has:** a session stolen just after the owner signed in, for the whole of its life. Not the password, the authenticator or a recovery code, unless an attack says so. The attacker knows the code, sends requests in parallel and drops them at any moment.

**First attack on your own, then read the earlier reports.** The code, `CLAUDE.md` and `examples/browser_app.rs` are enough for a start. Do not take a comment, a test or a document as proof.

## 1. Everything that trusts a recent sign-in

A sign-in in the last 5 minutes shows that the session is new, not who is using it. For each of these: what does a thief gain with only that, and what does the owner lose?

| Operation | Ask in particular |
| --- | --- |
| `begin_enrollment`, `change_email`, `generate_email_change_token` | Does the password check hold over HTTP, at the 5 minutes, and with parallel and dropped requests? |
| `confirm_enrollment` | It takes no password. Can a thief finish, spoil or take over what the owner has begun in a session that both use? |
| `confirm_email_change` | It takes no password. What about a token that the owner asked for, in a session that both use? |
| `disable`, `regenerate_recovery_codes` | They take a code, but no password. What if the thief has seen a code or one recovery code? |
| `confirm_identity`, `confirm_password` | Can a thief get a fresher proof than the stolen one, or profit from one that the owner makes in the same session? |
| `change_password` | Without two-factor it needs no recent sign-in. With it, is the check the same everywhere? |
| `find_recently_authenticated_user`, `Policy::recently_authenticated` | They trust a recent sign-in by design. Is every warning in the README, the documentation and the checklist there and right? Does an example use them for something that could take the account over, such as a first password for an account without one? |
| **Anything not in this table** | Search `src` and `examples` for `recent_session`, `require_fresh_proof`, `is_fresh_proof`, `fresh_proof_secs` and `authenticated_at`, and list all callers |

Attack the ones in the browser example **over HTTP, through its router**. The first attack ran them only against the library.

## 2. Four races against `revoke_sessions`

After it has answered `Ok`, no session from before may work, and none may have been made from one. Race it with:

1. the confirmation of an email address, in the same session and in a second one
2. a new password
3. two-factor: turning it on and off, and changing the device
4. a sign-in, with and without two-factor

**A sign-in that finishes at the same moment may start a new session.** That is documented: count it apart. Then show that a new password at the same moment leaves no session of someone who knows only the old one.

Use at least 300 rounds for each race and database. Also hold rows with a lock, so that the two meet in the middle of their transactions, and drop requests. On PostgreSQL and MySQL, use `READ COMMITTED` and `REPEATABLE READ`. **RT-A10-3** is known: on MySQL with `READ COMMITTED`, a session can survive that gets a new token at that moment. It was seen with `confirm_password`, `change_email`, `confirm_email_change` and turning two-factor on, once in 50 to 300 races. Can a thief with a session but no password cause it?

## 3. RT-A10-2 in the browser example

It is reproduced that a thief can end each new session of the owner. **Not tested: can the thief keep the owner from setting a new password?** In the first attack, the thief did nothing at that moment.

- Let the thief list and end sessions without a pause, while the owner signs in and sends the new password as fast as a page does, and as slowly as a person types. How often does the owner get through?
- Can the thief use up the owner's limits for a sign-in or a new password? The limit for a new password counts by user.
- Does a password reset by mail always get the owner out, also with two-factor on? The example has none, so test the library's.
- How long can it last, and what does it take to stop it?

## Rules

- SQLite, PostgreSQL and MySQL with real servers: `scripts/with-databases.sh <command>` starts and removes both. Tests without a server pass and print `NOT RUN`: look for that.
- Every attack has a control that succeeds when the defence is missing. A race needs proof that the two really overlapped.
- `CARGO_NET_OFFLINE=true`, and ask before a download. Stop only what you have started. Do not overload the machine.
- Work in a worktree of your own. **Fix nothing. Do not commit, push, tag, publish or post:** the repository is public.

## Done when

`REDTEAM_A10_SECOND_REPORT.md` in your worktree names the commit and has, for each attack: the command, the number of attempts and the result on each database, and the control. Then the severity of each finding, a list of everything **NOT TESTED**, and one verdict for each of the three parts: held, broken or not settled.

A finding above low stops the release. This is a review by an AI agent and does not replace one by a person from outside.
