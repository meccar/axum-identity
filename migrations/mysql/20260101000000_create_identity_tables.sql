CREATE TABLE user_accounts (
	id VARCHAR(36) CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_bin PRIMARY KEY NOT NULL,
	user_name VARCHAR(256),
	normalized_user_name VARCHAR(256),
	email VARCHAR(256),
	normalized_email VARCHAR(256),
	email_confirmed TINYINT(1) NOT NULL,
	password_hash TEXT,
	security_stamp VARCHAR(256),
	concurrency_stamp VARCHAR(256),
	phone_number VARCHAR(256),
	phone_number_confirmed TINYINT(1) NOT NULL,
	two_factor_enabled TINYINT(1) NOT NULL,
	lockout_end DATETIME(6),
	lockout_enabled TINYINT(1) NOT NULL,
	access_failed_count INTEGER NOT NULL
);

CREATE UNIQUE INDEX ix_user_accounts_normalized_user_name ON user_accounts(normalized_user_name);
CREATE UNIQUE INDEX ix_user_accounts_normalized_email ON user_accounts(normalized_email);

CREATE TABLE roles (
	id VARCHAR(36) CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_bin PRIMARY KEY NOT NULL,
	name VARCHAR(256),
	normalized_name VARCHAR(256),
	concurrency_stamp VARCHAR(256)
);

CREATE UNIQUE INDEX ix_roles_normalized_name ON roles(normalized_name);

CREATE TABLE user_roles (
	user_id VARCHAR(36) CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_bin NOT NULL,
	role_id VARCHAR(36) CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_bin NOT NULL,
	PRIMARY KEY (user_id, role_id),
	CONSTRAINT fk_user_roles_user FOREIGN KEY (user_id) REFERENCES user_accounts(id) ON DELETE CASCADE,
	CONSTRAINT fk_user_roles_role FOREIGN KEY (role_id) REFERENCES roles(id) ON DELETE CASCADE
);

CREATE TABLE user_claims (
	id VARCHAR(36) CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_bin PRIMARY KEY NOT NULL,
	user_id VARCHAR(36) CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_bin NOT NULL,
	claim_type VARCHAR(256),
	claim_value TEXT,
	CONSTRAINT fk_user_claims_user FOREIGN KEY (user_id) REFERENCES user_accounts(id) ON DELETE CASCADE
);

CREATE INDEX ix_user_claims_user_id ON user_claims(user_id);

CREATE TABLE user_logins (
	login_provider VARCHAR(128) NOT NULL,
	provider_key VARCHAR(256) NOT NULL,
	provider_display_name VARCHAR(256) NOT NULL,
	user_id VARCHAR(36) CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_bin NOT NULL,
	PRIMARY KEY (login_provider, provider_key),
	CONSTRAINT fk_user_logins_user FOREIGN KEY (user_id) REFERENCES user_accounts(id) ON DELETE CASCADE
);

CREATE INDEX ix_user_logins_user_id ON user_logins(user_id);

CREATE TABLE user_tokens (
	user_id VARCHAR(36) CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_bin NOT NULL,
	login_provider VARCHAR(128) NOT NULL,
	name VARCHAR(256) NOT NULL,
	value TEXT,
	PRIMARY KEY (user_id, login_provider, name),
	CONSTRAINT fk_user_tokens_user FOREIGN KEY (user_id) REFERENCES user_accounts(id) ON DELETE CASCADE
);
