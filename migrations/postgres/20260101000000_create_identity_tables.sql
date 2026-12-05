CREATE TABLE user_accounts (
	id TEXT PRIMARY KEY NOT NULL,
	user_name TEXT,
	normalized_user_name TEXT,
	email TEXT,
	normalized_email TEXT,
	email_confirmed BOOLEAN NOT NULL,
	password_hash TEXT,
	security_stamp TEXT,
	concurrency_stamp TEXT,
	phone_number TEXT,
	phone_number_confirmed BOOLEAN NOT NULL,
	two_factor_enabled BOOLEAN NOT NULL,
	lockout_end TIMESTAMPTZ,
	lockout_enabled BOOLEAN NOT NULL,
	access_failed_count INTEGER NOT NULL
);

CREATE UNIQUE INDEX ix_user_accounts_normalized_user_name
	ON user_accounts(normalized_user_name)
	WHERE normalized_user_name IS NOT NULL;

CREATE UNIQUE INDEX ix_user_accounts_normalized_email
	ON user_accounts(normalized_email)
	WHERE normalized_email IS NOT NULL;

CREATE TABLE roles (
	id TEXT PRIMARY KEY NOT NULL,
	name TEXT,
	normalized_name TEXT,
	concurrency_stamp TEXT
);

CREATE UNIQUE INDEX ix_roles_normalized_name
	ON roles(normalized_name)
	WHERE normalized_name IS NOT NULL;

CREATE TABLE user_roles (
	user_id TEXT NOT NULL,
	role_id TEXT NOT NULL,
	PRIMARY KEY (user_id, role_id),
	FOREIGN KEY (user_id) REFERENCES user_accounts(id) ON DELETE CASCADE,
	FOREIGN KEY (role_id) REFERENCES roles(id) ON DELETE CASCADE
);

CREATE TABLE user_claims (
	id TEXT PRIMARY KEY NOT NULL,
	user_id TEXT NOT NULL,
	claim_type TEXT,
	claim_value TEXT,
	FOREIGN KEY (user_id) REFERENCES user_accounts(id) ON DELETE CASCADE
);

CREATE INDEX ix_user_claims_user_id ON user_claims(user_id);

CREATE TABLE user_logins (
	login_provider TEXT NOT NULL,
	provider_key TEXT NOT NULL,
	provider_display_name TEXT NOT NULL,
	user_id TEXT NOT NULL,
	PRIMARY KEY (login_provider, provider_key),
	FOREIGN KEY (user_id) REFERENCES user_accounts(id) ON DELETE CASCADE
);

CREATE INDEX ix_user_logins_user_id ON user_logins(user_id);

CREATE TABLE user_tokens (
	user_id TEXT NOT NULL,
	login_provider TEXT NOT NULL,
	name TEXT NOT NULL,
	value TEXT,
	PRIMARY KEY (user_id, login_provider, name),
	FOREIGN KEY (user_id) REFERENCES user_accounts(id) ON DELETE CASCADE
);
