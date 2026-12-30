
.PHONY: format format-check lint check doc test test-databases test-package audit verify \
	verify-databases quick hooks

# CI sets this to --locked, so that it tests exactly the versions in Cargo.lock
CARGO_FLAGS ?=

# ==========================================
# Rust Code Quality
# ==========================================

# Each backend alone, and with one optional feature at a time
FEATURE_SETS = sqlite sqlite,web sqlite,bcrypt sqlite,mfa \
               postgres postgres,web postgres,bcrypt postgres,mfa \
               mysql mysql,web mysql,bcrypt mysql,mfa

# The sets that test-databases runs the tests with. For a pull request, CI takes only each backend
# alone. Clippy still checks all sets.
TEST_SETS ?= $(FEATURE_SETS)

# Automatically format the entire workspace
format:
	cargo fmt --all

# Verify formatting without modifying files
format-check:
	cargo fmt --all -- --check

# Run Clippy with strict warnings
lint:
	cargo clippy $(CARGO_FLAGS) --workspace --all-targets --all-features -- -D warnings
	cargo clippy $(CARGO_FLAGS) --workspace --all-targets -- -D warnings
	cargo clippy $(CARGO_FLAGS) --workspace --all-targets --no-default-features -- -D warnings
	for features in $(FEATURE_SETS); do \
		cargo clippy $(CARGO_FLAGS) --all-targets --no-default-features --features $$features -- -D warnings || exit 1; \
	done

# Verify compilation across feature configurations
check:
	cargo check $(CARGO_FLAGS) --workspace --all-targets --all-features
	cargo check $(CARGO_FLAGS) --workspace --all-targets
	cargo check $(CARGO_FLAGS) --workspace --all-targets --no-default-features

# Build the documentation, with warnings such as broken links as errors
doc: export RUSTDOCFLAGS = -D warnings
doc:
	cargo doc $(CARGO_FLAGS) --no-deps --all-features
	cargo doc $(CARGO_FLAGS) --no-deps
	cargo doc $(CARGO_FLAGS) --no-deps --no-default-features

# Run tests. PostgreSQL and MySQL need TEST_POSTGRES_URL and TEST_MYSQL_URL, and are skipped
# without them.
test:
	cargo test $(CARGO_FLAGS) --workspace --all-features
	cargo test $(CARGO_FLAGS) --workspace
	cargo test $(CARGO_FLAGS) --workspace --no-default-features
	DATABASE_URL=sqlite::memory: cargo run $(CARGO_FLAGS) --quiet --example basic

# Run tests on every backend; fails if a database URL is missing. Each test creates and drops
# its own database, so the URLs need an account that may do that.
test-databases:
	REQUIRE_DB_TESTS=1 cargo test $(CARGO_FLAGS) --workspace --all-features
	cargo test $(CARGO_FLAGS) --workspace
	cargo test $(CARGO_FLAGS) --workspace --no-default-features
	DATABASE_URL=sqlite::memory: cargo run $(CARGO_FLAGS) --quiet --example basic
	for features in $(TEST_SETS); do \
		REQUIRE_DB_TESTS=1 cargo test $(CARGO_FLAGS) --no-default-features --features $$features || exit 1; \
	done

# Pack the crate as for crates.io, unpack it outside the repository, and test that copy on every
# backend. Needs the same URLs. The package has no rust-toolchain.toml, so the version is passed on.
# With changes that are not committed: make test-package PACKAGE_FLAGS=--allow-dirty
# The copy stays in the temporary folder that is printed.
PACKAGE_FLAGS ?=
test-package:
	cargo package --locked --no-verify $(PACKAGE_FLAGS)
	@set -e; \
	version=$$(cargo pkgid --locked | sed 's/.*[@#]//'); \
	toolchain=$$(rustup show active-toolchain | cut -d ' ' -f 1); \
	dir=$$(mktemp -d); \
	tar -xzf "target/package/axum-identity-$$version.crate" -C "$$dir"; \
	cd "$$dir/axum-identity-$$version"; \
	echo "Testing axum-identity $$version in $$PWD with $$toolchain"; \
	export RUSTUP_TOOLCHAIN="$$toolchain"; \
	REQUIRE_DB_TESTS=1 cargo test --locked --all-features; \
	DATABASE_URL=sqlite::memory: cargo run --locked --quiet --example basic

# Check dependencies for known security vulnerabilities
audit:
	cargo audit

# Run the complete local quality gate
verify: format-check lint check doc test
	@test -n "$$TEST_POSTGRES_URL" || echo "NOT TESTED: PostgreSQL (TEST_POSTGRES_URL is not set)"
	@test -n "$$TEST_MYSQL_URL" || echo "NOT TESTED: MySQL (TEST_MYSQL_URL is not set)"
	@echo "All checks that ran have passed."

# Run test-databases with a PostgreSQL and a MySQL server in Docker, which are removed afterwards
verify-databases:
	scripts/with-databases.sh $(MAKE) test-databases

# What the pre-push hook runs: format, Clippy with all features, and the tests on SQLite. Not
# PostgreSQL, MySQL or the other feature sets.
quick: format-check
	cargo clippy $(CARGO_FLAGS) --workspace --all-targets --all-features -- -D warnings
	cargo test $(CARGO_FLAGS) --workspace --no-default-features --features sqlite,web,bcrypt,mfa

# Run the quick checks before each push from this clone
hooks:
	git config core.hooksPath .githooks
