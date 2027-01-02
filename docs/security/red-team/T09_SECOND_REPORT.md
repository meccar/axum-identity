**Above Low: one Medium finding, NEW-1 (blind).** A host that follows the README to the letter still leaves in someone who registered the victim's address first, if the victim has clicked the confirmation mail. It is a variant of RT-T09-1 that the fix does not cover.

# External logins: attack on the fix of RT-T09-1 to RT-T09-9

- **Date:** 2027-01-02
- **Commit:** copy `/private/tmp/claude-501/s/833876648689/scratchpad/s2/attack-fix`. Its `src`, `README.md` and `tests/contract/external_logins.rs` are identical to `s2/t10` (RUN `diff`), which is `7f6d59337aa4321202c85cb650dbd46d7929b2d2` plus uncommitted changes. The fix is not in `/Users/meccar/Projects/axum-identity` (`5750671`).
- **Scope:** questions A to D of the brief. SQLite, PostgreSQL 17 and MySQL 8.4, features `sqlite,postgres,mysql,mfa` (the first SQLite runs: `sqlite,mfa`). Default options, cheap test hasher. Without `web`.
- **Verdict:** The five functions and their order held in every sweep for a host that also follows the text. The text has gaps (NEW-1 to NEW-6), and the null-character fix is incomplete (NEW-7).
- **Blind and informed:** I froze part 1 at 02:06:55 in `redteam_part1.txt` (SHA-256 `f0f3ce89…fad02dfdc`), before I opened T09_REPORT, REMEDIATION_LOG, security-model or the diff. While blind I already knew the RT IDs and short descriptions in the comments of the copied tests, README and rules, and the commit titles in the session context.

In the copy, `tests/redteam_shared/redteam_readme.rs` has the README functions, cut out by a script with only the type aliases changed. Attacks are in `redteam_attacks.rs` (sweeps, races) and `redteam_points.rs` (P1 to P16) next to it. **The attack tests print `RESULT` lines, and mostly pass whatever the outcome. Read the lines, not "ok".**

## Findings

### NEW-1: The victim confirms the squatter's account by mail, and the squatter's login then outlives a reset (blind)

- **Severity:** Medium: the effect is a lasting takeover, but the victim has to click. Confidence: high for the behaviour, medium for how often it happens.
- **Where:** `README.md:616` ("Do the same when a reset by mail is the first proof"), `README.md:600`, `README.md:477` (`confirm` takes ID and token, no session). The checklist in `docs/security-model.md:599` has the same gap.
- **Preconditions:** The host has external logins and confirms addresses as the README shows. The victim clicks a confirmation mail for an account they did not create, and later uses it.
- **Steps:** The squatter registers the victim's address. The victim clicks. The address is now confirmed, so the squatter may link, and knows the password that is asked for. `hand_over_unproved` refuses from then on. The victim resets the password in the ordinary way. To the host this is neither a theft nor a first proof.
- **Evidence:** RUN P5, all three databases: "hand-over refused=true; after the victim's ordinary reset the squatter enters=true". Control with `remove_all_logins`: `enters=false`.
- **Expected:** the squatter is out after the victim's reset.
- **Normal host exposed:** yes, if it has external logins. Gap in the documentation; the steps are the host's.
- **Relation:** T09_REPORT names this precondition, and `security-model.md:435` says that an owner may confirm by clicking. Neither draws this conclusion.
- **Fix:** Show the logins after every reset by mail and offer to remove them, or remove them always. Or take a session of the same user for `confirm_email`, as `confirm_email_change` does.

### NEW-2: The README does not show how to go on with two-factor, and the obvious code reopens the race (blind)

- **Severity:** Low (narrow race, and a second factor is needed). Confidence high.
- **Where:** `README.md:523`. `sign_in_with_provider` returns only `NotAllowed`, not the user that `start_challenge(&user)` needs.
- **Preconditions:** Two-factor on, a linked login, an unused recovery code, and a host that looks login and user up again without the second `find_by_login`.
- **Evidence:** RUN: a live session after the whole recovery in 2 rounds on SQLite, 2 on PostgreSQL and 1 on MySQL (about 35 pause points each). After an owner's `remove_logins`: 2 of 35 on each (P12). Control with the second look: 0 of 37.
- **Normal host exposed:** one with external logins and two-factor. Gap in the documentation.
- **Fix:** Return the checked user, or show the two-factor path in full.

### NEW-3: "A new password, or `update_security_stamp`" leaves the known password valid (blind)

- **Severity:** Low. Confidence high.
- **Where:** `README.md:565` and `612`; `docs/security-model.md:107`. The checklist at line 599 is right: it names only a new password.
- **Preconditions:** The account has a password that the thief knows, and the host takes the second choice.
- **Evidence:** RUN P2, all three: after both steps, the old password still signs in. With `remove_password` or `set_password` first, it does not.
- **Normal host exposed:** only one that reads it this way. Documentation.
- **Fix:** "If there is to be none, call `remove_password`." The project's test uses the stamp as first step and never tries the old password.

### NEW-4: A login linked from a session of the window survives the recovery (blind)

- **Severity:** Low. Confidence high.
- **Where:** `remove_all_logins` and `link`. The comment at `README.md:527` names only `find_recently_authenticated_user`; the password is asked for only at line 599.
- **Preconditions:** A host that follows the comment but not the bullet. The thief signs in with the login between step 1 and the last stamp, then links a second one.
- **Evidence:** RUN P1. Back in after the whole recovery:

| Check before `link` | Two-factor | SQLite | PostgreSQL | MySQL |
| --- | --- | --- | --- | --- |
| None | off | 2 of 19 | 3 of 20 | 3 of 19 |
| `find_recently_authenticated_user` | off | 0 of 19 | 0 of 19 | 0 of 19 |
| `find_recently_authenticated_user` | on | 2 of 19 | 2 of 20 | 3 of 19 |
| Current password | off and on | 0 | 0 | 0 |

- **Also:** `security-model.md:113` says a login can stay if the process dies or the database fails. Here it stays without either.
- **Normal host exposed:** not if it asks for the password. Documentation and example code.
- **Fix:** Repeat step 2 until `get_logins` is empty after the last stamp. RUN P15: without repeating 2 to 3 of 19, with it 0 of 21, in both variants on all three databases. Name the password in the comment of `link`.

### NEW-5: The steps after a theft do not say to check the address (blind)

- **Severity:** Low. Confidence high.
- **Where:** `README.md:608-616`.
- **Preconditions:** The thief knew the password and had a recent session, so could change the address. Someone else, such as an administrator, recovers the account.
- **Evidence:** RUN P11, all three: after all steps, a reset by mail to the thief's address works.
- **Normal host exposed:** yes, with that precondition. Documentation.
- **Fix:** Before step 1, check the address and the phone number.

### NEW-6: The steps leave someone else's authenticator, and the owner is shut out (blind)

- **Severity:** Low. Nobody gets in, and an administrator can repair it. Confidence high.
- **Where:** `README.md:614-616`. `hand_over_unproved` turns two-factor off; these steps do not, also where a reset is the first proof.
- **Preconditions:** The thief or squatter knew the password and turned two-factor on.
- **Evidence:** RUN P6, all three: the owner's new password gives `RequiresTwoFactor`. Control after `disable_two_factor_without_proof`: `Success`.
- **Normal host exposed:** yes. Documentation.
- **Fix:** Say what to do about two-factor in both cases.

### NEW-7: Four methods still fail on PostgreSQL for an ID with a null character (blind)

- **Severity:** Low. No access, and nothing changes. Confidence high.
- **Where:** `src/infra/stores/two_factor_store.rs:434` (`remove_two_factor`) and `src/infra/stores/security_token_store.rs:121` (`issue_token`). Through them `disable_two_factor_without_proof`, `generate_password_reset_token`, `generate_email_confirmation_token` and `generate_phone_confirmation_token`.
- **Preconditions:** A handler builds a `UserAccount` with an ID from a request and a security stamp. That is unusual: a user that was looked up never has such an ID.
- **Evidence:** RUN P14. PostgreSQL: "invalid byte sequence"; SQLite and MySQL: "user was not found". An unknown ID is the control. The test `nothing_is_found_or_removed_for_a_null_character` misses it because its user has no stamp, so the call ends before the store.
- **Normal host exposed:** hardly. Library defect.
- **Fix:** `has_null` in those two store methods.

### NEW-8: `user_tokens` of the squatter stay after the hand-over, and the README does not list them (blind)

- **Severity:** Low. Confidence high for the behaviour; the effect depends on the host.
- **Where:** `README.md:604` ("Name, phone number, roles, claims and your own data stay").
- **Preconditions:** The host keeps tokens of other services in `UserTokenManager`.
- **Evidence:** RUN P3, all three: the squatter's `refresh_token` is still returned for the victim's account. A host could then send the victim's data to the squatter's account at that service. I did not show that part.
- **Normal host exposed:** only one that stores such tokens. Documentation.
- **Fix:** `remove_tokens` in the hand-over, or name them in the list.

### NEW-9: An address that its owner has proved can count as unproved again (informed: RT-T09-7 with RT-T09-2)

- **Severity:** Informational. Confidence high.
- **Where:** `hand_over_unproved` looks at `email_confirmed`, but its comment says "whose address nobody has proved".
- **Preconditions:** The host saves the same address again with `set_email`, and someone then arrives whose provider proves that address: normally the owner.
- **Evidence:** RUN P16, all three: the owner's password and login are deleted. Control without saving again: refused.
- **Fix:** Leave an unchanged address confirmed, or say so at the function.

### NEW-10: Smaller traps in the README functions (blind)

- **Severity:** Informational. Confidence high. RUN on all three databases.
- **Where:** `README.md:601` (first point) and `README.md:575-597` (the other two).
- **Preconditions and evidence:**
  - **P4:** Linking a login that is already linked returns an error. The README's answer to any error of `link`, `remove_all_logins`, then deletes all the user's logins and sessions.
  - **P7:** If a host lets a session without a password call `add_password`, which the README forbids, the hand-over says `Ok` and the squatter's new password works: 3 or 4 of 22 pause points.
  - **P10:** `hand_over_unproved` does not take the proved address. Called for a user found by ID after the squatter changed the address, it confirms the squatter's address. For a user without an address it removes the password and then fails.
- **Fix:** Tell "already linked" apart. Pass the proved address and compare it. At the end, check that password and two-factor are still gone.

## Verdict for each finding of T-09

| ID | Verdict | Why |
| --- | --- | --- |
| RT-T09-1 | **Incomplete** | Functions and order held with the whole text. Gaps: NEW-1 to NEW-6 |
| RT-T09-2 | **Held** | 0 leftovers in every sweep and race. Remarks: NEW-8, NEW-9, NEW-10 |
| RT-T09-3 | **Held** | `remove_logins`: 0 sessions outlive the login, except with the code of NEW-2 |
| RT-T09-4 | **Held**, documentation only | Still records `Password`. With it, `find_recently_authenticated_user` lets a thief reach `link` (NEW-4) |
| RT-T09-5 | **Held**, documentation only | READ: the warning is there, and `UserLogin` can still be deserialized |
| RT-T09-6 | **Incomplete** | NEW-7 |
| RT-T09-7 | **Held**, documentation only | The effect is described. Consequence: NEW-9 |
| RT-T09-8 | **Held**, documentation only | READ. I did not attack two removals at once |
| RT-T09-9 | **Held** for these functions | 600 races with `REPEATABLE READ` on PostgreSQL, no leftovers. I did not count errors per method |

Only the owner can close them.

## Attacks that were stopped

22 actions of an attacker who knows the old password: provider sign-in, linking with and without the password check, a challenge begun before, `confirm_password`, `change_password`, `change_email`, `confirm_email_change`, enrolment begun before and new, `disable`, `confirm_identity`, reset and confirmation tokens, password sign-in, unlinking, relinking, `revoke_sessions`. Each was paused at every wait with the whole recovery in between, and the reverse. In part of the rounds, all actions were tried again afterwards.

| Sweep | Rounds SQLite / PostgreSQL / MySQL | Left over |
| --- | --- | --- |
| Theft | 732 / 735 / 732 | 0 |
| Theft, two-factor | 910 / 912 / 910 | Only NEW-2 |
| Hand-over | 842 / 846 / 847 | 0 |
| Hand-over, two-factor | 1376 / 1376 / 1376 | 0 |
| **Control:** only a new password | 36 each | Found on all three |
| **Control:** no last stamp | 25 each | Found on all three, 4 sessions each |

Stopped by: the stamp check in the insert of a session, the second `find_by_login`, the session check after `add_login`, and the last stamp. In 36 to 39 rounds of each hand-over sweep the host was told to stop, because the address had been confirmed or changed first. Those rounds were not checked further.

| Other attack | Amount | Result |
| --- | --- | --- |
| Random races, 5 attackers against the recovery, 4 cases | 2 runs of 150 rounds per case and database | 0. **Weak evidence:** the control without the last stamp, 150 rounds on SQLite, found nothing either |
| The same with `READ COMMITTED` (MySQL) and `REPEATABLE READ` (PostgreSQL) | 150 per case | 0. The same weakness |
| Process ends at every wait of hand-over, step 2 and `link` | 86 to 91 per database | Login or session can stay, as documented. After the documented answer: 0. Never confirmed but not empty |
| One statement fails (trigger, SQLite only) | 4 places, 2 functions | After the documented answer: 0 |
| Two hand-overs at once | 100 per database | Always exactly one wins |
| Hand-over with a copy from before the owner confirmed | all three | Refused, password stays |
| Null guard: 13 odd texts in 21 calls | all three | Same answers. No check skipped, no false success. Writes refuse a null character with the same error |

## Hypotheses not confirmed

- The guard lets a check be skipped, or reports success: no. `revoke_sessions` gives 0, as for any unknown ID.
- Trailing space, other case or a 20 MB key match another login: no, on all three.
- Another Unicode spelling of an address reaches someone else's account: READ only, `normalize` prevents it for ASCII addresses.
- The hand-over empties an account that its owner has confirmed: only as in NEW-9, or if the host itself changes the copy it passes in.

## False positives

- The first run failed in all 7 tests: `SecretKeys` rightly refused my constant key.
- `hand_over_unproved` accepts a copy in which the caller set `email_confirmed = false`. That is the host's own change, so not a finding.
- My first harness ignored an error of `link` in one action. In part 2 it gives the README's answer. The sweeps ran before that change and the later races after it.

## Not tested

- Over HTTP, with a browser or a real provider. `state`, and a provider callback as a `GET`, which the README forbids for changes.
- Failing statements on PostgreSQL and MySQL. Sweeps with other isolation levels. Random races with a control that finds something, on any database.
- Custom ID types, custom stores, several processes, MariaDB, timing, the default Argon2 settings.
- The password check remembered by session ID while the user is at the provider: only direct calls.
- The sweeps were not repeated after the change to the harness.

## Gaps in the test suite

- No test tries the old password after the recovery with `update_security_stamp`.
- No test links from a session that began during the recovery, or shows the two-factor path after the provider.
- No test has a squatter whose address the victim confirmed, or a recovery with someone else's authenticator or address.
- The null test uses a user without a security stamp.
- `a_thief_who_links_during_the_recovery_is_out_afterwards` is a race of 25 rounds. My race of 150 missed a missing last stamp, so this one may too. I did not try it with a broken recovery.

## How to run

In the copy, offline. The build directory is deleted, so it builds again.

```
DOCKER_CONTEXT=orbstack scripts/with-databases.sh sh redteam_run.sh points points
DOCKER_CONTEXT=orbstack scripts/with-databases.sh sh redteam_run2.sh
DOCKER_CONTEXT=orbstack scripts/with-databases.sh sh redteam_run3.sh
cargo test --no-default-features --features sqlite,mfa --test redteam_sqlite -- --nocapture --test-threads=4
```

- `redteam_run2.sh` has the sweeps, controls, races and P15 (about 13 minutes). `redteam_run3.sh` has P16, the isolation levels and the project's own tests. Race control: `RT_CONTROL=1` with the filter `random`.
- The project's tests with `external_logins` or `null` in the name: 12 passed on each database, with `REQUIRE_DB_TESTS=1`.
- Output: `redteam_*.log` in the copy. My containers are gone. I changed nothing in the repository.

## Proposed lessons

- **Give every race test a control with the protection removed, and do not count the race as evidence if the control finds nothing.** Evidence: 150 random rounds missed the missing last stamp, and pausing at each wait found it in 25. Belongs in: `.claude/rules/testing.md`.
- **Pause both sides: the request inside the recovery, and the recovery inside the request. Let the attacker start something new in the gap.** Evidence: NEW-4 appears only in the second direction. Belongs in: `.claude/agents/red-team-attacker.md`.
- **Test example code as cut out of the README, and write the code that a comment only describes.** Evidence: NEW-2 is in a step that the README puts in one comment. Belongs in: `.claude/rules/testing.md`.
- **In a test of a guard, give the object every field that lets the call reach the guarded place.** Evidence: NEW-7 was hidden by a missing stamp. Belongs in: `.claude/rules/testing.md`.
- **For recovery instructions, list everything an attacker could have changed (password, address, phone, second factor, codes, logins, stored tokens) and compare each step with the list.** Evidence: NEW-3, NEW-5, NEW-6 and NEW-8. Belongs in: `.claude/rules/security.md`.
