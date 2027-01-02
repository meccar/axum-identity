# External logins in the library: attack on the new methods and the README procedures

- **Date:** 2027-01-02
- **Commit:** `218bd203650109bd9c4ebc3c1eb653dfe0892e5e` in `/private/tmp/claude-501/s/833876648689/scratchpad/s2/attack-5`. Uncommitted there: only my `tests/redteam_*` and `redteam_logs/`. `git diff -- src` is empty.
- **Scope:** the seven new methods, the changed `reset_password`, and the README code for password reset, confirming an address and external logins. The code was cut out by script; only types, visibility and the mail stubs were changed. SQLite with `mfa`.
- **Verdict:** On SQLite I found no way to keep or get access, skip the second factor or steal an identity. I found nothing above Low. **PostgreSQL and MySQL are NOT TESTED, and the locking differs most there, so this is no verdict for them.**

**Blind part:** Before the attack I did not open `docs/`, the changelog or the old reports. I had seen three commit subjects, the RT names in the old harness, and the comments in the code. I took notes of the blind findings (`target/blind-notes.txt`) before part 2, but no full report.

## Findings

**Above Low: none found.**

### NEW-1: A stranger can keep a chosen person from registering through a provider (blind)

- **Severity:** Low. Nobody gets in, and no existing user is affected. "A lasting outage by a stranger" in the severity table could also mean Medium. I chose Low because the similar case in RT-T09-15 is Low. Confidence high.
- **Where:** README, `register`: `UserAccount::create(proved_email)` uses the address as the user name.
- **Preconditions:** The host uses this code, and strangers can choose a user name. `@` and `.` are allowed by default.
- **Steps:** The stranger registers with the user name `victim@example.com` and an address of their own. The victim then arrives from the provider.
- **Evidence:** RUN P1: `enter=UserNotFound register=DuplicateUserName enter again=UserNotFound`. It stays that way. "If this stops in between, `enter` finishes it" does not help here.
- **Expected:** Whoever proves an address can register with it.
- **Normal host exposed:** Yes, if it copies the README. Documentation defect.
- **Fix:** Use a random user name in `register`, such as a new ULID. This also fixes NEW-2.

### NEW-2: `register` refuses ordinary addresses (blind)

- **Severity:** Low (availability). Confidence high.
- **Where:** README, `register`, with the default `allowed_user_name_characters`.
- **Preconditions:** None. The user has such an address.
- **Evidence:** RUN P2: `o'brien@`, `a/b@`, `x#y@` and `josé@example.com` give `InvalidUserName`. `validate_email` accepts all four. Controls: `plain+tag@` and a 254-byte address work.
- **Normal host exposed:** Yes, if it copies the README. Documentation defect.
- **Fix:** As NEW-1.

### NEW-3: A reset by mail leaves the thief's phone number, marked as confirmed (blind)

- **Severity:** Low. Confidence high for the behaviour. The effect depends on the host.
- **Where:** README table, "A user resets the password by mail: Nothing more", and the documentation of `reset_password`, which names only two-factor and the recovery codes as staying.
- **Preconditions:** The thief changed the number before the reset, and the host trusts confirmed numbers, for example to recover an account.
- **Evidence:** RUN P3: `phone=Some("666") confirmed=true` after the reset. The test sets and confirms the number the way a host's profile page would.
- **Relation:** Recovery and claim do remove the number. The reset is the variant that is left.
- **Normal host exposed:** Only one that uses the number for access.
- **Fix:** Say in both places that the number stays and should be checked.

### NEW-4: Recovery and reset take longer with every stored token, and nothing limits how many there are (blind)

- **Severity:** Low. Confidence high for the behaviour, medium for the effect.
- **Where:** `src/infra/stores/external_account_store.rs`, `delete_logins_and_tokens`: one `DELETE` per row, in one transaction.
- **Preconditions:** The host lets users choose `provider` or `name` in `store_external_token`. With fixed names it does not happen.
- **Evidence:** RUN P10, debug build, rows inserted by SQL:

| Stored tokens | `recover_account_without_proof`, two runs |
| --- | --- |
| 1,000 | 56 and 174 ms |
| 10,000 | 1.4 and 3.2 s |
| 50,000 | 4.5 and 12 s |

  It succeeded each time. SQLite's write lock is held meanwhile. On a server every row is a round trip, so a request with a time limit might never finish (READ).
- **Normal host exposed:** No.
- **Fix:** Tell hosts to use fixed names, or limit the rows per user.

### NEW-5: The README leaves out some answers of `claim_unconfirmed_account` (blind)

- **Severity:** Informational. Confidence high.
- **Evidence:**
  - RUN P1: if the squatter switched two-factor on, the answer is `NotAllowed`, and after a reset by mail the sign-in gives `RequiresTwoFactor`. "Let them sign in there" leads nowhere. Only an administrator helps, and that works. The design review accepted this price, but the README does not mention it.
  - RUN P1: a host that gives every new user a role gets `NotAllowed` for each squatted account. READ: if it does so between the two steps of `register`, its own registration fails as well.
  - RUN P15: `LockedOut` is an answer of its own, but the README says to treat only `UserNotFound` and `NotAllowed` alike. It tells only about an address that the caller has proved.
  - READ: `ConcurrencyFailure` ("start again") is only in the method's documentation.
- **Fix:** Add these to the table.

## Verdict for each earlier finding

"Held" means on SQLite only. Only the owner closes findings.

| RT-T09 | Verdict | Why |
| --- | --- | --- |
| 1 | Held | 0 leftovers in all sweeps. Plain `add_login` still gets around it, as documented |
| 2 | Held | `enter` sweeps, P17 |
| 3 | Held | Unlink sweeps; a mutant that keeps the stamp is noticed |
| 4 | Unchanged, documented | P15: provider and code only, and the user counts as recently authenticated. `link_external_login` still asks for the password |
| 5 | Held for the new methods | READ: `ExternalLogin` cannot be deserialized, `UserLogin` still can |
| 6, 16 | Not tested where it matters | The defect was on PostgreSQL. On SQLite the new methods answer "not found" |
| 7, 18 | Unchanged, documented | P15: saving the same address unconfirms it, then a claim empties the owner's account |
| 8 | Held for `unlink_external_login` | READ: needs a password. The plain methods do not look |
| 9 | Not tested | PostgreSQL with `REPEATABLE READ` |
| 10 | Held | P15, whole procedure: the victim clicks, the squatter links, the reset removes the login |
| 11 | Held | The control that loads the user again still gets a session |
| 12, 14, 20 | Held | The whole "Giving an account back", with and without the lock: 0 leftovers |
| 13 | Held | P14: nothing is linked after the session has ended |
| 15 | Held for recovery | A reset keeps two-factor on, as documented |
| 17, 19 | Held | P9, P17 |
| 21 | Held | Compared by provider and key. A host can still ignore the `None` |
| 22 | Held for `store_external_token` | Plain `set_token` still gets around it, as documented |
| 23 | Held | P4, P16: stopped at every wait, `enter` or `register` finishes it |
| 24, 25 | Held | P15: refused without any change. P17: also if two-factor, a role or a claim arrives meanwhile |
| 26 | Documented | READ. The library cannot check it |
| 27 | **Still open** | P15: one linked login gave 12 sessions and 48 wrong passwords through `link_external_login`, with no lockout |

## Attacks that were stopped (RUN, SQLite)

| Attack | Amount | Result |
| --- | --- | --- |
| 14 sweeps: 28 attacker actions (5 to 7 for unlinking) against 7 recoveries, with and without two-factor, paused at every wait in both directions | 15,066 and 15,038 rounds | 0 leftovers |
| Crowd: 8 users at once, 3 attackers each, two pools | 2,072 and 1,367 recoveries | 0 wrong |
| Given up at every wait, 8 operations | 8 to 23 waits each | Everything or nothing; every connection came back |
| One statement fails, by trigger | 88 rounds, 42 errors | An error changed nothing; repeated resets, removals, recoveries and claims worked |
| 6 busy thief tasks against one call | 4 operations, 60 rounds each | No error, none falsely successful |
| Two sides want one identity, account or address | 10 pairs at every wait | One owner; a squatter is emptied |
| Link, unlink or store after the session or the right to it ended | 432 rounds | Nothing late |
| Claim while the account comes into use | 315 rounds | Never claimed after the change |
| Another user's identity, session or token; linking without the second factor; 12 odd texts up to 5 MB; a single free connection | P6, P7, P8, P12 | Refused or harmless |

**Controls:** 13 controls, each with and without two-factor, found what they should. The exceptions are the two claim controls with two-factor on, where the claim is refused. So the sweep `Enter` with two-factor is weak: the host was told to stop in over 90% of its rounds.

**Mutants:** I removed one protection at a time from the library: 18 in total, and all are noticed now. The first run missed two, because my harness did not cover the checks inside the claim and an address that is unconfirmed without a new stamp. I added P17 and a case in P14.

The project's own tests with `external` in the name: 38 passed on SQLite.

## Hypotheses not confirmed

- A Unicode lookalike reaches someone else's address: READ only. `normalize` never turns another character into an ASCII one.
- A claim hands over a role that is being granted: no on SQLite. On PostgreSQL the foreign key may not wait for the claim (READ). The effect would equal a grant one moment later.
- A busy database makes a recovery fail: no, see above.

## False positives, all in my harness

- "not empty" in every round: a wrong table label. Password sign-in after unlinking: expected, because the password stays.
- **Three sweeps failed with "hangs" in one full run.** SQLite can take the lock just after the harness looked for it. With a second look this happened in 4 of about 30,000 rounds, and nothing hung in two more runs.
- I once stopped the mutant script badly, so the source stayed changed and two copies ran. I threw those results away, restored the source and started again. All numbers above are from clean source.

## Gaps in the test suite

- No test of `register` with a taken user name or an address such as `o'brien@example.com`.
- No test states that the phone number survives a reset.
- `interleave` in `tests/contract/external_races.rs` looks for the lock only once, like my harness did, so it may fail now and then on SQLite (READ).

## How to run

In the copy, with `CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=4`:

```
python3 tests/redteam_shared/redteam_cut.py      # after a change of the README
cargo test --features mfa --test redteam_sqlite -- --nocapture
python3 tests/redteam_shared/redteam_mutants.py sqlite

REQUIRE_DB_TESTS=1 TEST_POSTGRES_URL=... cargo test --no-default-features --features postgres,mfa,web,bcrypt --test redteam_postgres -- --nocapture --test-threads=4
REQUIRE_DB_TESTS=1 TEST_MYSQL_URL=... cargo test --no-default-features --features mysql,mfa,web,bcrypt --test redteam_mysql -- --nocapture --test-threads=4
REQUIRE_DB_TESTS=1 TEST_POSTGRES_URL=... python3 tests/redteam_shared/redteam_mutants.py postgres    # also: mysql
```

- SQLite takes about 3.5 minutes, the mutants about 20. Run only one mutant script at a time, and check `git diff -- src` afterwards.
- The two server binaries compile. **Their "32 passed" mean nothing: no server was set.** Their SQL and triggers have never run.
- Code: `/private/tmp/claude-501/s/833876648689/scratchpad/s2/attack-5/tests/redteam_shared/` and `tests/redteam_{sqlite,postgres,mysql}.rs`. Logs: `redteam_logs/` in the copy. `target/` (2.6 GB) is kept.

## Not tested

- **PostgreSQL and MySQL: everything**, including deadlocks, isolation levels, collations and null characters. Docker was not used.
- HTTP, a browser, a real provider, `state` and PKCE.
- Timing, the default Argon2 settings, custom stores and ID types, several processes, builds without `mfa`.
- NEW-4 through the public API and in a release build.

## Proposed lessons

- **Remove each condition of a guarded statement once, and require a test to fail for the expected reason.** Evidence: 14 sweeps were clean, yet two missing conditions went unnoticed until P14 and P17 covered them. Belongs in: `.claude/rules/testing.md`, merged with the rule on controls.
- **When a test pauses one side, look for its lock again while waiting, not once.** Evidence: three false "hangs" in one run, none after the change. Belongs in: `.claude/rules/testing.md`.
- **Run README code with ordinary and with hostile values for every field it fills in.** Evidence: NEW-1 and NEW-2 are in one line that the races never questioned. Belongs in: `.claude/rules/testing.md`.
- **A script that changes source for a test must restore it when it is stopped, and refuse to run twice.** Evidence: my discarded run. Belongs in: `.claude/agents/red-team-attacker.md`.
