
COMPOSE = docker compose -f docker/compose.yml
ENV_FILE ?= .env.dev

.PHONY: rebuild shell install dev down restart logs ps config config-env generate migrate studio seed db-shell \
        format format-check lint check test audit verify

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

# Verify compilation across feature configurations
check:
	cargo check --workspace --all-targets --all-features
	cargo check --workspace --all-targets --no-default-features

# Run tests
test:
	cargo test --workspace --all-features
	cargo test --workspace --no-default-features

# Check dependencies for known security vulnerabilities
audit:
	cargo audit

# Run the complete local quality gate
verify: format-check lint check test
	@echo "All quality checks passed!"
