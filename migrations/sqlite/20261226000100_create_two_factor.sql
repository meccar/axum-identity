-- Secrets are encrypted. The counts belong to the authenticator, not to the password: see
-- docs/mfa-design.md.
CREATE TABLE user_totp (
	user_id TEXT PRIMARY KEY NOT NULL,
	secret TEXT,
	pending_secret TEXT,
	pending_expires_at INTEGER,
	last_used_step INTEGER,
	failed_count INTEGER NOT NULL DEFAULT 0,
	previous_failures INTEGER NOT NULL DEFAULT 0,
	window_failures INTEGER NOT NULL DEFAULT 0,
	window_start INTEGER,
	retry_after INTEGER,
	confirmed_at INTEGER,
	FOREIGN KEY (user_id) REFERENCES user_accounts(id) ON DELETE CASCADE
);

CREATE TABLE user_recovery_codes (
	user_id TEXT NOT NULL,
	code_hash TEXT NOT NULL,
	created_at INTEGER NOT NULL,
	used_at INTEGER,
	PRIMARY KEY (user_id, code_hash),
	FOREIGN KEY (user_id) REFERENCES user_accounts(id) ON DELETE CASCADE
);
