---
paths:
  - "migrations/**"
  - "src/infra/stores/**"
  - "src/infra/helpers/**"
  - "src/infra/migrations.rs"
  - "src/core/entities/**"
  - "src/core/abstractions/**"
  - "tests/**/*.rs"
---

# Schema, SQL and stores

- Build SQL with `QueryBuilder` and `push_bind`. Only constants, `DB::quote`d identifiers that passed `checked_column`, and integers may be formatted into SQL.
- **A schema change touches all three backends**, the entity, its `SqlEntity::COLUMNS` and its `bind_columns` (same order).
- Once a version is released, never edit its migrations: add a new timestamped file. MySQL files hold one statement each, because its DDL cannot be rolled back.
- `UserRole`, `UserLogin` and `UserToken` have composite keys. An entity lists its key in `SqlEntity::KEY_COLUMNS` and its other unique keys in `UNIQUE_KEYS`, and `Entity::Id` holds the whole key. Build key conditions with `push_key`, never with part of a key.
- MySQL's default collation ignores case and accents, and `ON DUPLICATE KEY UPDATE` reacts to any unique key. Give compared text columns, IDs included, `utf8mb4_0900_bin`, and upsert only through `bulk_upsert`. A foreign key needs the same collation on both sides.
- IDs are stored as text of at most 36 characters. A new text column needs its limit in `SqlEntity::texts`, the same on every backend.
- A SQLite pass does not show that PostgreSQL or MySQL works: SQLite ignores most type mismatches. Quote SQLite names with `DB::quote` (backticks): it reads an unknown `"column"` as a string literal.
- In a join, bind texts with `push_value`: otherwise SQLite prepares the statement again each time, behind a lock of the whole process.
- Delete tokens by `token_hash`. On MySQL, a condition on another column also locks live tokens, and deadlocks.
- On MySQL, an `UPDATE` or `DELETE` that finds no row, or a range, locks the gap, and an insert after it deadlocks between different users. In a transaction, `SELECT` first and then write by the whole key.
- Never run anything directly on the pool: single statements with `execute_on`, `fetch_*_on`, transactions with `TransactionConnection`. Call its `release` only after a commit, or after dropping a transaction with no statement running: a request can be dropped at any `.await`, and `sqlx-mysql` then leaves its transaction open or loses the connection.
- A new token changes the primary key of its row, and MySQL then writes every index entry of the row again. In a unique index that locks the gap, and neighbours deadlock: on MySQL, `security_tokens` gets no other unique index.
- `count_code_attempt` depends on MySQL assigning from left to right: a column is read before it is written.
