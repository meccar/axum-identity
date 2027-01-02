---
paths:
  - "tests/**"
  - "src/**/tests/**"
  - "examples/**"
  - "README.md"
  - "src/services/**"
  - "src/infra/**"
  - "src/web/**"
---

# Tests, examples and README code

- Tests use `FastHasher` from `tests/common`, because `Argon2PasswordHasher::new` refuses weak settings.
- `tests/sqlite/example.rs` runs `examples/axum_auth.rs`, `browser_example.rs` runs `examples/browser_app.rs`, and README Rust blocks are doctests: keep both on real APIs.
- New security behaviour needs a negative test (wrong, expired, reused, locked).
- A test of a protection counts only after it failed with the protection removed. Show that this build contained the change: copies that share a target directory can reuse each other's library, so give each its own or compare checksums.
