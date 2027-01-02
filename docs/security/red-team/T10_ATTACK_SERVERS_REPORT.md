# External logins, round 2: PostgreSQL and MySQL

**Date:** 3 January 2027
**Commit:** `eef5390`, in the copy `/private/tmp/claude-501/s/833876648689/scratchpad/s2/attack-5`. `git diff` is empty: I changed no tracked file. rustc 1.100.1.
**Servers:** disposable `postgres:17` and `mysql:8.4` from `scripts/with-databases.sh`, one pair at a time.
**Features:** `postgres,mysql,mfa,web,bcrypt` on the servers, `mfa` (plus defaults) on SQLite.
**Part:** I had read the earlier reports before this round, so every finding here is **informed**.

## Verdict

- **Nothing above Low.** No attack on PostgreSQL or MySQL left a thief a way in, or let one identity into the account of another.
- This holds for what I tried, at the default isolation levels. "Not tested" lists the rest.
- **NEW-1 and NEW-2 of round 1 are gone** on all three databases.
- **NEW-4 of round 1 is worse on servers** than on SQLite.
- **RT-T09-9 is still visible on PostgreSQL** at a stricter isolation level than the default. The documents warn about it.

## Findings

### RT-T09-9 on the new methods: a busy thief can make a recovery fail (Low, known, no new ID)

- **Where:** `in_transaction!` in `src/infra/stores/transaction.rs`, used by `recover_account`, `reset_password`, `remove_logins` and `claim_unconfirmed_account`.
- **Preconditions:** PostgreSQL with `REPEATABLE READ` or `SERIALIZABLE` as the default, and a thief who keeps sending requests with live sessions. **A normal host is not exposed.** The README and `docs/security-model.md` say to leave the level alone.
- **Expected:** the comment in the code says "a recovery must not fail because a thief is busy".
- **Observed, RUN (`p13`, 60 rounds each, 6 busy tasks on 2 pools):** the call returned SQLSTATE 40001 after its 10 attempts.

| Level | recover | reset | remove | claim |
| --- | --- | --- | --- | --- |
| PostgreSQL, `READ COMMITTED` (default) | 0 | 0 | 0 | 0 |
| PostgreSQL, `REPEATABLE READ` | 2 | 7 | 4 | 0 |
| PostgreSQL, `SERIALIZABLE` | 3 | 2 | 4 | 1 |
| MySQL, all three levels tried | 0 | 0 | 0 | 0 |

- **Impact:** the call reports an error. In the other rounds, no call said `Ok` without having done its work. I did not compare the state after these particular errors.
- **Confidence:** high. **Whose:** the host's setting, but the comment promises more than the code does.
- **Fix to consider:** set the isolation level for these transactions, or wait a little between attempts (READ: there is no pause now). Otherwise correct the comment.

### NEW-4 of round 1, on servers: many stored tokens make a recovery slow (Low)

- **Where:** `delete_logins_and_tokens`, which deletes row by row.
- **Preconditions:** the account has very many stored tokens. I inserted them with SQL. A host is exposed only if a user can choose token names. The README says to use fixed names.
- **RUN (`p10`, one measurement each, while other tests ran):**

| Stored tokens | SQLite | PostgreSQL | MySQL |
| --- | --- | --- | --- |
| 1,000 | 0.2 s | 0.3 s | 0.5 s |
| 10,000 | 1.3 s | 2.2 s | 4.3 s |
| 50,000 | 3.2 s | 13.0 s | 22.0 s |

- **Inferred, not run:** a request timeout shorter than that would cut the recovery off each time. An operation that is cut off changes nothing (`p04`), so the recovery would never finish.
- **Confidence:** high for the times, medium for the consequence. **Whose:** both.

### NEW-6: a role or claim granted during a claim lands on the claimed account (Informational)

- **Where:** `claim_unconfirmed_account` against plain `add_to_role` and `add_claim`.
- **RUN (`p17`):** on PostgreSQL the grant is stored inside the running claim without waiting, and the claim still succeeds: 10 rounds for a role and 9 for a claim in one run of 372. On MySQL the grant nearly always waits, and is stored after the claim.
- **Impact:** the same result as a grant right after the claim. The account then belongs to the person who proved the address. The thief gains nothing, but that person gets a role that was meant for whoever had the account before.
- **Confidence:** high. **Whose:** the host's. One sentence in the documentation would do.

## Earlier findings

### NEW-1 to NEW-5

| ID | Now |
| --- | --- |
| NEW-1, user name squatting | **Gone** on all three (`p01`, asserted) |
| NEW-2, addresses that `register` refused | **Gone** on all three (`p02`, asserted for five addresses) |
| NEW-3, phone number stays after a reset | READ: the README now says so. I did not look at the server output for it |
| NEW-4 | Open, see above |
| NEW-5, gaps in the README table | READ: the gaps I named are filled |

### RT-T09 on PostgreSQL and MySQL

The verdict is the same for both unless the row says otherwise. Only the owner closes a finding.

| ID | Verdict | Evidence |
| --- | --- | --- |
| 1, 2, 3, 10, 11, 12, 13, 17, 19, 20, 22 | Held | RUN: sweeps with controls, crowd, `p14`, `s08` |
| 4 | Unchanged, documented: the sign-in counts as recent, but linking still asks for the password | RUN `p15` |
| 5, 14, 15 | Documentation only | READ |
| 6, 16 | Held for the external-login methods. Null characters give the same answers on all three databases. I did not repeat the sweep over every store method | RUN `p06` |
| 7, 18 | Saving the same address still makes it unconfirmed, and a provider can then claim the account. Documented | RUN `p15` |
| 8 | Held for simultaneous link, unlink and claim. Two removals at once not tried | RUN `p09` |
| 9 | PostgreSQL: still there at stricter levels, see above. MySQL: not seen | RUN `p13`, `s02` |
| 21 | Held: unlinking goes by provider and key | RUN, unlink sweeps |
| 23 | Held: all or nothing at every wait | RUN `p04`, `p05` |
| 24, 25 | Held: two-factor, role, claim or lock refuse the claim, and nothing changes | RUN `p15`, `p17` |
| 26 | Documented | READ |
| 27 | **Still open:** 48 wrong passwords, no lockout | RUN `p15` |

## Attacks that were stopped

All RUN, on PostgreSQL and MySQL at the default level unless noted.

| Attack | Rounds | Result |
| --- | --- | --- |
| 14 pausing sweeps, both directions | 15,205 PostgreSQL, 15,210 MySQL | 0 leftovers |
| 10 of these sweeps at other levels: PostgreSQL `REPEATABLE READ` and `SERIALIZABLE`, MySQL `READ COMMITTED` and `SERIALIZABLE` | 8,728 / 8,733 / 8,710 / 8,709 | 0 leftovers |
| Crowd: 8 users at once, each with a thief on two pools | 940 and 1,127 recoveries PostgreSQL, 593 and 738 MySQL | 0 wrong |
| Crowd at `SERIALIZABLE` | 1,920 PostgreSQL, 1,201 MySQL | 0 wrong, but 1,169 and 87 further rounds gave no result |
| Giving up at every wait, 8 operations | each wait | nothing or everything |
| Failing statements, by trigger | 88 each | 42 errors each, 0 wrong |
| Busy thief | 4 × 60 each | no error, 0 wrong |
| Two sides want one identity or address | 6 or more pairs of operations | one owner each time |
| Link or token after the session or permission ended | 432 each | none stored by the session methods |
| Stored while a removal, recovery or reset waits for it | 114 each, 21 of them waited | always removed |
| Lookalikes: case, accents, NFC/NFD, `ß`/`ss`, spaces, tab, zero width, full width, `%`, `_` | 20 for provider, key and token names, 12 for addresses | 0 mixed up. Two addresses are equal, as `normalize` says |
| Lock timeouts on rows of six tables | 48 each | 26 errors on PostgreSQL, 29 on MySQL. State unchanged, and the next call worked |
| Forced deadlocks | 25 each | 25 deadlocks each, and the operation succeeded every time |
| Neighbours during a paused operation | 133 to 137 each, about 1,290 probes, plus 55 for an empty account | nobody waited |
| Lock left after a refused claim | 300 each | gone after at most 8.4 ms PostgreSQL, 3.1 ms MySQL |
| Load from two pools, four patterns | 1,700 to 18,300 calls per pattern | no database error reached the caller at the default levels |

- At PostgreSQL `REPEATABLE READ`, the load test returned 40001 from `recover`, `remove`, `store` and `link`. 127 of these came from `link`, when requests for one identity were given up.
- **Two pools stand in for two processes.** They ran in one process.
- The project's own `external` tests really ran this time: **42 passed on each server.**

## Controls

- Every control was noticed on both servers, except two: `plain-link` and `plain-token` against a claim with two-factor on. Claims are refused there, so nothing can be found. That sweep (`enter` with two-factor, 699 rounds) is weak: 663 rounds were told to stop.
- On SQLite one control (`RemoveOneByOne`) missed its gap in the first run. It depends on a thread. The controls now sweep up to five times, and the rerun passed.
- A gap locked on purpose on MySQL, and a locked row on PostgreSQL, did make neighbours wait. So that probe works.

## Mutants

27 mutants, each on both servers, and I read why each was noticed.

- **MySQL: 27 of 27 noticed.** Two were missed at first, `remove_select_first` and `delete_without_look`. I wrote `s08` and `s09` for them.
- **PostgreSQL: 21 of 27 noticed.** The other six are the four `*_select_first`, `delete_by_user` and `delete_without_look`. By reading, they do no harm there: at `READ COMMITTED` each statement sees the latest rows, and there are no gap locks. I did not try them at stricter levels.
- `link_no_user` and `store_no_user` were first noticed only because my own wait ran out. After a repair they fail for the right reason, such as "link after lock".
- On MySQL, a `SELECT` before the lock leaves a thief's login behind in recover, reset and remove. In a claim, it lets an account with a new role or claim through. The order in the present code matters.

## Hypotheses not confirmed

| Hypothesis | Why not |
| --- | --- |
| A collation takes two identities for one | The columns compare exactly on both servers |
| Gap locks on MySQL stop other users | The code looks first and deletes by the whole key |
| A lock timeout leaves half a change or a broken connection | State unchanged, and the next call works |
| A deadlock reaches the caller | It is repeated, 25 of 25 |
| MySQL `READ COMMITTED` lets a login survive | 0 leftovers. RT-A10-3 on `revoke_sessions` is another matter, and I did not repeat it |
| `set_email` during a claim brings the old address back | It fails, or the claim does |

## False positives, all mine

- `p09` "hangs": my probe did not see who waited.
- `p11` failed twice: first a connection was shared between runtimes, then a helper was called wrongly.
- At `SERIALIZABLE`, ordinary calls in my setup got 40001. Those crowd runs were thrown away and repeated.

## Gaps in the test suite

I did not run the mutants against the project's own tests, so I cannot say which of these it covers. Worth checking:

- a forced deadlock in each operation
- a login stored while a removal waits for it, on MySQL
- neighbours of an account without a two-factor row, on MySQL

## Not tested

- Two real processes, replicas, failover, or a pooler such as PgBouncer.
- Other server versions, MariaDB, or other default collations of the server.
- `s02` at PostgreSQL `SERIALIZABLE`: it stopped in my setup both times.
- At other isolation levels: the "giving back" sweeps, neighbours, crashes at every wait, and all mutants.
- A recovery of many tokens under a real request timeout, and neighbours during it.
- RT-T09-16 for every store method, two removals at once, and RT-A10-3.
- HTTP, cookies and the provider's side (RT-T09-26).
- Timing differences between answers.

## Files

In `/private/tmp/claude-501/s/833876648689/scratchpad/s2/attack-5`:

- **Tests:** `tests/redteam_{sqlite,postgres,mysql}.rs` and `tests/redteam_shared/`. New is `redteam_servers.rs`, with `s01` to `s09`.
- **Mutants:** `tests/redteam_shared/redteam_mutants.py both`
- **Runners:** `redteam_servers.sh`, `redteam_isolation.sh`, `redteam_last.sh`, `redteam_last2.sh`, `redteam_own.sh`. Start each with `DOCKER_CONTEXT=orbstack scripts/with-databases.sh ./<runner>`. `redteam_servers.sh` also needs a log name and test filters, for example `sweeps sweep_ controls`.
- **Logs:** `redteam_logs/r2_*.log` and `redteam_logs/mutant_*.log`

`target/` is deleted and my containers are gone.

## Proposed lessons

1. **A mutant that is noticed by a timeout is not noticed yet.** Read the first failed assertion. Evidence: `link_no_user` and `store_no_user`. Belongs in `.claude/rules/testing.md`.
2. **If a mutant is missed, ask what hides it before calling it harmless.** A step before the attacked one, or rows that always exist, can cover it. Evidence: `remove_select_first` and `delete_without_look` on MySQL. Belongs in `.claude/rules/testing.md`.
3. **Force the rare event instead of hoping for it under load.** Most load runs had no deadlock at all. A second transaction that takes the locks in the other order gave one in every round. Belongs in `.claude/rules/testing.md`.
4. **In a test with several runtimes, give each its own pool.** A connection belongs to the runtime that opened it, and the error looks like one of the library. Evidence: `p11`. Belongs in `.claude/rules/testing.md`.
