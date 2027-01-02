# I-14, `IdentityError::code()`: review

- **Date:** 2027-01-02
- **Commit:** 5750671d9195637a2b67f697614e59d29cf85de9, with uncommitted changes in `docs/project/`, `.claude/rules/` and `tests/mysql.rs`. The diff is `/private/tmp/claude-501/s/833876648689/scratchpad/s2/i14.diff`. RUN `shasum -a 256`: `35a9599b3d5a…`, as given. RUN `git apply --check`: it applies cleanly.
- **Scope:** the whole diff, and the code its rustdoc makes claims about: `IdentityManager`, `SignInManager`, `TwoFactorManager`, `src/web/error.rs`, the password validator and hashers, and axum-core's response conversion. Nothing was built or tested, as you asked, so no database or feature set was covered.
- **Verdict:** **Approve with changes** (in my role's terms: changes needed). The code is sound and I found no logic error. Settle two things before the codes become a promise: the name `WEAK_PASSWORD` (NEW-1) and a missing warning about `DUPLICATE_USER_NAME` (NEW-2). The rest is wording.

Line numbers in `src/core/errors/identity_error.rs` refer to the file after the patch.

## Findings

### NEW-1: `WEAK_PASSWORD` is also the code for passwords that are not weak

- **Severity:** Low. It is cheap to change now, and breaks the promise later.
- **Where:** `src/core/errors/identity_error.rs`, the table row and the match arm for `PasswordValidation`; also the example texts, both tests and the CHANGELOG
- **Preconditions:** a user picks a password that is too long. No attacker is needed.
- **Evidence:** READ. `PasswordValidation` is also returned for:
  - more than `max_length` characters, 128 by default (`password_validator.rs`, "must contain at most"; `identity_manager.rs:454`)
  - more than 72 bytes, or a zero byte, with bcrypt (`bcrypt_password_hasher.rs:76-84`, through `check_input` at `identity_manager.rs:460`)
  - whatever a host's own `PasswordValidator` refuses
- **Wrong result:** a 129-character passphrase gets "This password is too weak" / "Dieses Passwort ist zu schwach". The user makes it longer and fails again.
- **Fix:** use a neutral name, such as `PASSWORD_NOT_ACCEPTED` or `PASSWORD_POLICY`, and a neutral text in the example ("does not meet the rules"). Avoid `INVALID_PASSWORD`, which reads like a wrong password. If the Product Owner keeps `WEAK_PASSWORD`, the table should say that it includes "too long", and the example text should change anyway.

### NEW-2: the privacy warning leaves out `DUPLICATE_USER_NAME`

- **Severity:** Low (documentation of a known disclosure)
- **Where:** `src/core/errors/identity_error.rs`, section "What a code can reveal"
- **Preconditions:** a host with open registration, above all one that uses email addresses as user names. The default character set allows that: it contains `@`, `.`, `+`, `-` and `_` (`src/core/config.rs:200`).
- **Evidence:** READ. The text says not to send strangers `USER_NOT_FOUND` or `DUPLICATE_EMAIL`. `create` checks the name first and returns `DuplicateUserName` (`identity_manager.rs`, `create`).
- **Wrong result:** a host that follows the advice literally filters those two and still tells a stranger that `victim@example.com` has an account. That registration reveals taken names is already known (`docs/security-model.md:324-337`). Only the incomplete advice is new.
- **Fix:** name all three, and say that status 409 tells the same without a code. Point to the registration advice in the security model with a full address, not a relative path.

### NEW-3: the reason given for `INTERNAL_ERROR` does not match sign-in, and `InvalidToken` has no reason

- **Severity:** Informational
- **Where:** `src/core/errors/identity_error.rs`, paragraph "Two codes stand for several errors on purpose"
- **Preconditions:** none
- **Evidence:** READ.
  - "One for a damaged hash would confirm the user": in `authenticate`, a damaged hash never becomes an error. `verify_or_pretend` (`identity_manager.rs:520-541`) turns it into `InvalidCredentials`. `PasswordHash` appears there only if the hasher fails for everyone.
  - It does appear for a damaged hash in `verify_password_async`, and so in `IdentityManager::change_password`. There, 500 instead of 401 already differs from a wrong password. Sharing the code hides the cause, not the user.
  - The paragraph does not say why `InvalidToken` shares `INVALID_CREDENTIALS`.
- **Fix:** for example: "`INTERNAL_ERROR` does not say what failed: that is for your logs. `INVALID_CREDENTIALS` does not say which proof was wrong, as in the HTTP answers."

### NEW-4: the promise covers the error, not the method that returns it

- **Severity:** Informational
- **Where:** `src/core/errors/identity_error.rs`, "the code of an error does not change"
- **Preconditions:** a later version lets a method return a new, more specific variant where it returns an existing one today
- **Evidence:** READ. The enum is `#[non_exhaustive]`, and the text announces new errors. The sentence stays true in that case, but a client that branches on the code for that operation sees another one.
- **Fix:** add: "A later version may return a new error, with its own code, where it returns a more general one today."

### NEW-5: the example's `text` cannot do what its comment says

- **Severity:** Informational
- **Where:** `src/core/errors/identity_error.rs`, `fn text(...) -> &'static str` in the example
- **Preconditions:** a host copies the signature
- **Evidence:** READ. The comment says that a real application reads the texts from a file or database. Such texts are not `&'static str` unless they are leaked.
- **Fix:** return `String`, or say in the comment that the return type changes then.

## Your questions

**Can the names be promised for years?** Yes, except `WEAK_PASSWORD` (NEW-1).
- UPPER_SNAKE_CASE is a common form for such codes and cannot be mistaken for a sentence to display.
- `SECURITY_STATE_CHANGED` is better than the variant's name. It matches today's body "security state changed" and does not expose the word "stamp".
- `INVALID_CREDENTIALS` for an expired mail token is acceptable and the same as the HTTP answer. The cost: a client cannot tell "session over, sign in again" or "link expired, ask for another" from "wrong password". `confirm_password` can return both `InvalidToken` and `PasswordMismatch`. Splitting it later would break the promise, so the Product Owner should accept this knowingly. I would keep it: the handler knows which operation it ran and can match on the error.

**Is `&'static str` right?** Yes. It goes straight into JSON, works as a lookup key, outlives the error and adds no type to the public API. An enum would need `#[non_exhaustive]` and a string conversion as well. `const` and `#[must_use]` are fine.

**Does the promise survive more variants and password-rule codes?** Yes, if the rule codes come as an addition, such as a separate list, and the overall code stays. Replacing the overall code with a rule's code would break it. See NEW-4 for new variants.

**Should a host copy the example?** Yes, after the text changes from NEW-1 and NEW-5. It keeps the status and `Retry-After`, drops the old `Content-Type`, has a fallback text, and `refused` fails closed: a forgotten `RequiresTwoFactor` or `Success` becomes 401.

## Claims checked, all READ

| Claim | Result |
| --- | --- |
| A 409 on `create` is never `ConcurrencyFailure` | True for the crate's `IdentityManager`. I did not find this claim in the diff. `create` returns `NotAllowed`, the validation errors, `PasswordHash`, `Busy`, `Store` or a duplicate; `duplicate_or` gives only a duplicate or `Store`. It does not hold for `update`, `set_email`, `set_user_name` or `add_password` |
| The codes tell no more than HTTP about who exists | True in substance, not literally. `DUPLICATE_USER_NAME`, `DUPLICATE_EMAIL` and `CONCURRENCY_FAILURE` share the body "conflict" today, and the code separates them. On `create`, a stranger gets the same knowledge from the 409 by sending an unused name with the address. The four codes for 400 describe the caller's own input |
| A refused sign-in is a `SignInResult`, not an error | True for refusals. `authenticate` can also return `ConcurrencyFailure`, only after the right password in three rounds. HTTP shows that as 409 already, so the code adds nothing |
| `NotAllowed` may be shown | True: only after the right password and `complete_sign_in` |
| Never use `SignInAttempt::failure` for the answer | True, and the field's own documentation says so |
| `InvalidCode` for every refused second factor | True: `TwoFactorAttempt::failure` says "Answer every refusal alike" |
| A separate code for a wrong second factor would confirm the password | True in `confirm_identity`, which checks the password first |
| A damaged hash would confirm the user | Imprecise: NEW-3 |
| Status and headers are kept, the body is replaced | True: axum-core passes on status, headers and extensions of `(Parts, R)` |

## Good enough as it is (READ)

- All 20 variants have a code, with no wildcard. The `promised!` test also stops compiling if a variant is missing from it, and it pins every value.
- The code carries no detail: every arm is a literal.
- `into_response` is untouched, so the HTTP answers stay as they were. In `src/web/error.rs`, only a test is added. Nothing public is removed.
- `code()` has no `cfg`, and the test in `tests/public_paths.rs` does not need `web`. The doctest has an empty `main` without `web`.
- `secret_reasons_share_the_answer_and_the_code` would fail if someone split either shared code.
- The contract tests cover an unknown user, a wrong password, and a locked user with the right and the wrong password, plus real errors from the store. They are in `tests/contract/mod.rs`, so they compile for each backend.
- CHANGELOG, feature matrix and the table in `src/lib.rs` are correct. "Limited" is an honest status.
- Optional: no test compares the rustdoc table with the code. Today they agree.

## Not tested

- Build, Clippy, rustdoc links, the doctest and all tests: NOT RUN, as you asked. That the patch compiles is only my reading.
- SQLite, PostgreSQL and MySQL, and every feature set, including one without `web`: NOT RUN.
- Whether the new tests fail without the change: judged by reading, not by mutation.
- The tester's directory: not opened.
- Response times: not looked at. The change does not touch them.

## Proposed lessons

- Before a public name becomes a promise, list every place that creates the error, and check that the name is true for each. Evidence: `WEAK_PASSWORD` also covers passwords that are too long (`password_validator.rs`, `bcrypt_password_hasher.rs:76`). Belongs in: `.claude/rules/rust.md`
