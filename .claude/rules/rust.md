---
paths:
  - "**/*.rs"
---

# Rust code

- Edition 2024, MSRV 1.94 (`rust-version`), hard tabs, 100 columns. `unsafe` is forbidden; Clippy `all` is denied, and CI turns `pedantic` warnings into errors.
- Traits return `impl Future<Output = ...> + Send`; implementations use `async fn`. No `async-trait`, no boxed futures.
- Manager traits are prefixed `T` (`TRoleManager`), implementations are not (`RoleManager`). Public API is re-exported from `src/lib.rs`.
- Stores return the backend error. `IdentityManager` and `SignInManager` wrap it in `IdentityError::Store`; the other managers pass it through.
- Fallible public functions document `# Errors`.
- Names and emails are normalized in the manager, not the store. Store lookups expect normalized input.
- Compare role names with `normalize_role_name` everywhere, and user names and emails with the manager's `normalize_*`. All use `core::normalization::normalize`; after changing it, `renormalize_users` has to run. External login keys are never normalized.
- Entities and the types that a store receives are `#[non_exhaustive]`: a new field needs a value in `new`, and that value has to match nothing.
