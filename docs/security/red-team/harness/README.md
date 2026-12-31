# Attack code of the A10 checks

The code behind the three A10 reports, copied unchanged from the sessions that wrote it. It is kept as evidence, is not part of the crate or its package, and nothing here compiles it. `SHA256SUMS` lists the files: check them with `shasum -c SHA256SUMS`.

| Folder | Report | Commit that it ran on |
| --- | --- | --- |
| `1-promises` | [A10_REPORT.md](../A10_REPORT.md) | `163f3f1` for the attacks. Saved from `3dbb537`: some files were changed there, to show that the fix refuses them |
| `2-fix` | [A10_FIX_REPORT.md](../A10_FIX_REPORT.md) | `cb627ea` |
| `3-second` | [A10_SECOND_REPORT.md](../A10_SECOND_REPORT.md) | `177abd4` |

To run one, take a copy of the repository at that commit, copy the content of its `tests` folder into `tests` there, and run for example:

```bash
cargo test --release --features mfa --test redteam_a10_sqlite -- --nocapture
```

For PostgreSQL and MySQL, use `scripts/with-databases.sh`, as the reports describe. Later versions can refuse to compile the files, or answer differently: that is what a fix does.

**Only against your own local databases.**

`4-third` belongs to the [third report](../A10_THIRD_REPORT.md) and its [addendum](../A10_THIRD_REPORT_ADDENDUM.md). It ran on `aa7b5eb` with the then uncommitted fix of RT-A10-2. `mutate.py` takes one defence out at a time, and `run_mut.sh` runs the new tests against that: only in these two, paths of the machine were shortened. `redteam_repeat.rs` is not the attacker's: it is the repetition by the session that wrote the fix.
