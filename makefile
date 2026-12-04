COMPOSE = docker compose -f docker/compose.yml
ENV_FILE ?= .env.dev

.PHONY: rebuild shell install dev down restart logs ps config config-env generate migrate studio seed format db-shell check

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

check:
	cargo check --all-features
	cargo check --no-default-features	
