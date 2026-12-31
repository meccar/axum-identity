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
