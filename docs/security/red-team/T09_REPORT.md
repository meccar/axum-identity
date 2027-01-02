**Above Low: two Medium findings, NEW-1 and NEW-2, both blind.** Both concern external logins in a host that builds its own external sign-in. The project's own OIDC design already describes both problems. I did not find them in the README, the host checklist or the release decision, and neither has an ID.

# External logins and tokens sent by mail: attack

- **Date:** 2027-01-02
- **Commit:** `5750671d9195637a2b67f697614e59d29cf85de9`. `src`, `migrations` and `README.md` in my copy are identical to the repository (`diff`). The repository has uncommitted changes, but only in documents, two rules and `tests/mysql.rs`. I changed nothing there.
- **Scope:** `UserLoginManager`, `UserTokenManager`, password reset, email confirmation and email change, and their effect on sessions, lockout, two-factor and deletion. SQLite, PostgreSQL 17 and MySQL 8.4, each with the features `<database>,web,mfa`. Cheap test hasher; otherwise default options, except where a finding says so.
- **Verdict:** Mail tokens held in every attack I ran. External logins are not part of account recovery: a login linked by an attacker outlives everything the README tells the owner to do.
- **Blind and informed:** I wrote the part 1 findings as text in my session before opening `docs/`. No separate file exists. While blind I already knew the RT IDs that appear in the loaded rules and code comments (RT-A10-1, RT-705, RT-708). The session context also showed five recent commit titles. I opened `docs/security/red-team/`, `security-model.md` and the release decision after part 1, and then also searched `docs/oauth-oidc-design.md`, the backlog and the board.

Proofs of concept are in `/private/tmp/claude-501/s/833876648689/scratchpad/s2/attack-old/`. A test named `finding_*` passes when the attack **works**.

## Findings

### NEW-1: A linked external login survives every way to recover an account (blind)

- **Severity:** Medium. Confidence high.
- **Where:** `src/infra/stores/user_login_store.rs:89` (`add_login` takes only a user ID and checks neither session nor stamp); `README.md:243` ("After a theft" names recovery codes, not logins).
- **Preconditions:** The host offers external logins, which it has to build itself. Then one of:
  - a stolen session with a recent sign-in, in a host that links without asking for the password; or
  - an attacker who registers the victim's address first and links an identity of their own. This needs no stolen session.
- **Steps:** The attacker links their identity, the owner recovers the account, and the attacker signs in with `find_by_login` and `create_session`.
- **Evidence:** RUN `./redteam_all.sh` through `scripts/with-databases.sh`, and `./redteam_targeted.sh sqlite`, on all three databases:
  - `finding_a_linked_login_survives_every_way_to_recover_an_account`: after each of `reset_password`, `change_password`, `revoke_sessions`, `update_security_stamp`, lock and unlock, and `remove_password`: "stolen session dead, thief's login signs in as the owner".
  - `finding_an_account_prepared_for_a_victim_stays_open`: "the attacker is still in the victim's account". With `require_confirmed_email` on, this also takes the victim confirming the address.
  - `finding_a_login_can_be_linked_after_the_session_ended`: a user object read before the reset can still be linked after it. `update_security_stamp` and `create_session` refuse that same object.
- **Controls:** The stolen session, the old password and the attacker's earlier session are dead. While locked, the login gives `LockedOut`. After `remove_login`, it no longer signs in.
- **Expected:** Recovery closes what the attacker added, or the documents say that it does not.
- **Normal host exposed:** Only one with external logins. Library gap (no safe primitive, no warning) together with a host duty.
- **Relation to known findings:** A variant of RT-A10-1 (persistence without the password), RT-A10-5 (recovery codes outlive a reset) and RT-602/RT-701 (begun in a session, finished after it ended). `docs/oauth-oidc-design.md`, lines 40, 111 and 126 to 131, describes the problem and a solution.
- **Fix:** Now: say in the README, the checklist and the documentation of `add_login` that linking needs a fresh proof and the current password, and that recovery must list and remove logins. Later: a link operation bound to session and stamp, and one store method that removes all logins of a user.

### NEW-2: Confirming an address because a provider verified it lets in whoever registered it first (blind)

- **Severity:** Medium. Confidence high for the behaviour, medium for how many hosts do this.
- **Where:** `src/services/identity/identity_manager.rs:251-255`. The documentation names "an identity provider that has verified it" as a valid reason.
- **Preconditions:** The attacker registers the victim's address with a password. Later the victim signs in with a provider, and the host links to the existing account by address and calls `confirm_email_without_proof`.
- **Evidence:** RUN `finding_confirming_by_provider_keeps_the_password_of_whoever_registered`, all three databases, with `require_confirmed_email` on: "both are signed in to one account".
- **Controls:** Before the confirmation, the attacker's right password gives `NotAllowed`. With `remove_password` afterwards, the attacker's session and password are dead and the victim's login still works.
- **Expected:** The documentation says that a first proof does not clear what an unproved registrant left behind.
- **Normal host exposed:** Only one that links by address. Host's responsibility, but the documentation points towards it. The roadmap says "accounts are never linked by email alone", which the method does not repeat.
- **Fix:** At the method: never link to an account whose address was unconfirmed without removing its password, logins and sessions first. The design plans this at line 130.

### NEW-3: Removing a login ends no session, not even one started with it (blind)

- **Severity:** Low. Confidence high.
- **Where:** `src/infra/stores/user_login_store.rs:96`; the README table "What ends a session" does not mention it.
- **Preconditions:** An owner unlinks a login that someone else used.
- **Evidence:** RUN `finding_removing_a_login_ends_no_session`, all three: "the session of a removed login is still live". Control: `remove_password` ends it.
- **Normal host exposed:** Only one with external logins. The design plans the opposite (line 122).
- **Fix:** Document `update_security_stamp` after `remove_login`, until an `unlink` exists.

### NEW-4: A second step after an external login records a password that nobody typed (blind)

- **Severity:** Low. Confidence high.
- **Where:** `src/services/identity/two_factor_manager.rs:226`, always `AuthMethod::Password`.
- **Preconditions:** External login for a user with two-factor on. `start_challenge` is the only way to a session, although the checklist allows it only after `authenticate`.
- **Evidence:** RUN `finding_a_challenge_after_an_external_login_claims_a_password`, all three: "no password was ever typed, and the session says [Password, SecondFactor, RecoveryCode]". `find_recently_authenticated_user` then accepts the session.
- **Impact:** Wrong audit data, and a host that looks for `Password` in `methods()` decides wrongly. **No takeover shown:** `generate_email_change_token` with a wrong password was still refused. Without the second factor, `create_session` answered `NotAllowed`.
- **Fix:** A method for external sign-in that only the library can record.

### NEW-5: `UserLogin` can be read from a request, with its `user_id` (blind)

- **Severity:** Low. Confidence high.
- **Where:** `src/core/entities/user_login.rs`, `derive(Deserialize)`.
- **Preconditions:** A handler takes `Json<UserLogin<_>>` and passes it to `add_login`.
- **Evidence:** RUN `finding_a_login_can_be_read_from_a_request`, all three: the caller's identity signs in as the victim.
- **Relation:** A variant of SEC-13. The checklist forbids accepting `UserRole` and `UserClaim` from a request, but not `UserLogin`. RT-302 covers only `update` and `bulk_upsert`.
- **Fix:** Add it to the checklist. Dropping `Deserialize` breaks the public API, so the owner decides.

### NEW-6: On PostgreSQL a null character is a store error in eight methods (blind, from the comparison)

- **Severity:** Low. Confidence high.
- **Where:** `remove_login`, `get_logins`, `get_token`, `remove_token`, `remove_tokens`, `revoke_sessions`, `list_sessions`, and `IdentityManager::delete`.
- **Evidence:** RUN `compare_null_characters`: PostgreSQL says `invalid byte sequence for encoding "UTF8": 0x00`; SQLite and MySQL answer `false`, `None`, 0 or an empty list. Found by sequences 5001 and 5002 with `RT_NUL=1`; the shortest has **one step**: `[1, 244, 240, 251, 141, 186]`.
- **Impact:** A server error instead of "not found" when provider, key or ID comes from a request. No access, and nothing changes.
- **Relation:** The same mistake as RT-724, which was fixed in one place. `find_by_login`, `reset_password`, `confirm_email` and `confirm_email_change` cope.
- **Fix:** The check of `find_by_login` in the others too.

### NEW-7: `set_email` with the address the user already has unconfirms it and ends nothing (blind)

- **Severity:** Informational. Confidence high.
- **Where:** `src/services/identity/identity_manager.rs:1323`. The README says "Ends all sessions"; the trait says so only for a new address.
- **Evidence:** RUN `finding_setting_the_same_address_ends_nothing`, all three: unconfirmed, the session goes on, and an earlier reset token still works. Control: a change of letter case ends the session.
- **Fix:** Correct the README, or change nothing if the address is the same.

### NEW-8: The last way to sign in can be removed without a word (blind)

- **Severity:** Informational. Confidence high.
- **Evidence:** RUN `finding_the_last_way_in_can_be_removed`, all three: `remove_password`, then `remove_login`, both succeed. A reset by mail still helps if there is an address. Known in the design (line 121), not in the README.
- **Fix:** One sentence at both methods.

### NEW-9: With `REPEATABLE READ` on PostgreSQL, more calls fail than the checklist says (informed)

- **Severity:** Informational. Confidence high. Not the default isolation level.
- **Evidence:** RUN `./redteam_isolation.sh`, 150 rounds for each pair. The checklist names `revoke_sessions` and `reset_password`. Racing calls also returned a store error in `confirm_email`, `change_password`, `change_email`, `confirm_email_change`, `confirm_password`, `set_email`, `add_login` and `delete`. In every round exactly one side won or both outcomes were consistent. I did not read the error code.
- **Fix:** Word the checklist generally.

**Already known, seen again:** RT-108, invisible and right-to-left characters in addresses are accepted.

## Hypotheses not confirmed

| Hypothesis | Result |
| --- | --- |
| A used, replaced, expired, foreign or outdated token works in some order of calls | No difference from the model |
| Old logins, tokens or sessions come back when a deleted user's ID is used again | No; part of the sequences |
| One database treats two keys or addresses as equal | No: 3,198 keys that differ in one character, each found only itself, on all three |
| A valid address grows past the 256-character column when normalized | No: at most 254, over every accepted character below U+34000 |
| An automatic lockout blocks an external sign-in | It does not, as documented |

## Attacks that were stopped

| Attack | Amount | Stopped by |
| --- | --- | --- |
| Random sequences against the model | SQLite: seeds 1-400 of 300 steps, 100000-100039 of 2,000, 200000-202999 of 60. 0 differences | Stamp and token checks in SQL |
| The same seeds on three databases | Seeds 5000-5039 of 250 steps: 8,978 recorded answers on SQLite, and no difference in any file on PostgreSQL or MySQL. Removals and reads with a null character left out (NEW-6) | The same |
| Two users link one login at once | 200 rounds each database, always one winner | Primary key |
| Link while the user is deleted | 200 each, no login left over | Foreign key |
| External sign-in during a reset | 200 each. Sessions that stayed live can come from a sign-in after the reset, which is NEW-1. A user object from before the reset never gave a session afterwards | Stamp check in the insert |
| One reset token twice | 100 each, one winner, and only the winner's password works | Row lock and stamp |
| Reset against `change_password`, `change_email`, `confirm_email_change`, `confirm_password`, `set_email` | 100 each pair and database. When the reset won, no session and no new address survived. If a thief **who knows the password** moves the address first, the owner's reset token is dead, as documented | The same |
| One confirmation twice, or two at once | 100 each, one winner | Transaction |
| Giving up `add_login`, `reset_password`, `confirm_email`, `generate_email_change_token`, `confirm_email_change`, `delete` at each wait | 3 to 22 points on SQLite, 4 to 30 on the others, pool of one connection. Never half done, connection usable | One statement or a guarded transaction |
| The races with `READ COMMITTED` on MySQL and `REPEATABLE READ` on PostgreSQL | 150 rounds each. Held; see NEW-9 | Failed closed |

**Controls of the method:** `RT_SABOTAGE=1`, `2` and `3` break the database halfway through (login moved, dead sessions revived, address confirmed). In each mode the model noticed in three sequences, where the run stops, and shortened them to 2 to 6 steps.

## False positives

- My first model expected a confirmation to delete expired tokens as well (seeds 17 and 71). The code leaves them to the clean-up on purpose. I corrected the model and ran the seeds again.
- In the in-process race of NEW-1, 0 of 100 links finished after the reset had returned, on each database. Only the fixed order shows that part.

## Not tested

- Over HTTP, and with a real provider: the crate has no external sign-in, so I wrote the host's steps myself.
- Two-factor inside the random sequences uses the project's SQL helper, not a real authenticator. NEW-4 uses the public calls.
- Interrupting `remove_login`, `set_email` and `change_email`. Races held open with a row lock. Fewer rounds than the 300 that an earlier brief asked for.
- The three large sweeps on PostgreSQL and MySQL: only the 40 compared sequences ran there.
- Phone confirmation, timing, custom stores, MariaDB, several processes, and the default Argon2 settings.
- Whether mail systems deliver addresses with invisible characters to another mailbox.

## Gaps in the test suite

- No test says what happens to logins after a reset, sign-out everywhere or a lockout, or to sessions after `remove_login`.
- No test of an account registered by someone else before its owner arrives.
- Null characters are tested for lookups, not for the eight methods in NEW-6.
- No test of `set_email` with an unchanged address.

## How to run

In the copy, offline, one at a time:

```
./redteam_sweep.sh sqlite
./redteam_targeted.sh sqlite
DOCKER_CONTEXT=orbstack scripts/with-databases.sh ./redteam_all.sh
DOCKER_CONTEXT=orbstack scripts/with-databases.sh ./redteam_isolation.sh
RT_SEED=5001 RT_RUNS=1 RT_STEPS=250 ./redteam_run.sh sqlite random
```

- **Code:** `tests/redteam_parts/redteam_model.rs`, `tests/redteam_parts/redteam_targeted.rs`, and `tests/redteam_{sqlite,postgres,mysql}.rs`.
- **Output:** `redteam_all.log`, `redteam_isolation.log`, `redteam_traces/`.
- **Cleaned up:** The build directory is deleted and my containers are gone. Seven `axum-identity-*` directories are in the system's temporary directory. I do not know whose they are, so I left them.

**For the board:** when I read `docs/project/SPRINT.md` during part 2, T-09 already said "The report is saved". This report did not exist then, so please check that line.

## Proposed lessons

- **List everything that can lead to a session, then run every recovery action against each.** Evidence: NEW-1 is the same kind of gap as RT-A10-5, and nobody had put logins in that list. Belongs in: `.claude/agents/red-team-attacker.md`.
- **Compare databases by writing each answer as a class of result and diffing the files.** Evidence: it found NEW-6 and shortened it to one call. Belongs in: `.claude/rules/testing.md`.
- **A model that never disagrees proves nothing until a deliberately broken database makes it fail.** Evidence: the first run had no differences; the three controls showed that it can see them. Belongs in: `.claude/rules/testing.md`, merged with the rule on tests of protections.
- **When a defect is fixed in one method, search for every method that takes the same kind of input.** Evidence: RT-724 was fixed in one place, and eight others had it. Belongs in: `.claude/rules/reporting.md`, "From finding to closed".
- **A risk described in a design for later also applies to the parts already published.** Evidence: NEW-1, NEW-3 and NEW-8 are in the OIDC design, but not in the README. Belongs in: `.claude/rules/reporting.md`.
