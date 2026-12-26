
COMPOSE = docker compose -f docker/compose.yml
ENV_FILE ?= .env.dev

.PHONY: rebuild shell install dev down restart logs ps config config-env generate migrate studio seed db-shell \
        format format-check lint check test test-databases audit verify

# ==========================================
# Docker
# ==========================================

rebuild:
	$(COMPOSE) --env-file $(ENV_FILE) up -d --build --force-recreate server

shell:
	$(COMPOSE) --env-file $(ENV_FILE) exec server sh

install:
	$(COMPOSE) --env-file $(ENV_FILE) exec server bun install

dev:
	$(COMPOSE) --env-file $(ENV_FILE) up -d

down:
	$(COMPOSE) --env-file $(ENV_FILE) down

restart:
	$(COMPOSE) --env-file $(ENV_FILE) up -d --force-recreate

logs:
	$(COMPOSE) --env-file $(ENV_FILE) logs -f

ps:
	$(COMPOSE) --env-file $(ENV_FILE) ps

config:
	$(COMPOSE) --env-file $(ENV_FILE) config

config-env:
	$(COMPOSE) --env-file $(ENV_FILE) config --environment


# ==========================================
# Rust Code Quality
# ==========================================

# Each backend alone, and SQLite with one optional feature at a time
FEATURE_SETS = sqlite postgres mysql sqlite,web sqlite,bcrypt sqlite,mfa

# Automatically format the entire workspace
format:
	cargo fmt --all

# Verify formatting without modifying files
format-check:
	cargo fmt --all -- --check

# Run Clippy with strict warnings
lint:
	cargo clippy --workspace --all-targets --all-features -- -D warnings
	cargo clippy --workspace --all-targets --no-default-features -- -D warnings
	for features in $(FEATURE_SETS); do \
		cargo clippy --all-targets --no-default-features --features $$features -- -D warnings || exit 1; \
	done

# Verify compilation across feature configurations
check:
	cargo check --workspace --all-targets --all-features
	cargo check --workspace --all-targets --no-default-features

# Run tests. PostgreSQL and MySQL need TEST_POSTGRES_URL and TEST_MYSQL_URL, and are skipped
# without them.
test:
	cargo test --workspace --all-features
	cargo test --workspace --no-default-features
	DATABASE_URL=sqlite::memory: cargo run --quiet --example basic

# Run tests on every backend; fails if a database URL is missing. Each test creates and drops
# its own database, so the URLs need an account that may do that.
test-databases:
	REQUIRE_DB_TESTS=1 cargo test --workspace --all-features
	cargo test --workspace --no-default-features
	DATABASE_URL=sqlite::memory: cargo run --quiet --example basic
	for features in $(FEATURE_SETS); do \
		REQUIRE_DB_TESTS=1 cargo test --no-default-features --features $$features || exit 1; \
	done

# Check dependencies for known security vulnerabilities
audit:
	cargo audit

# Run the complete local quality gate
verify: format-check lint check test
	@echo "All quality checks passed!"
