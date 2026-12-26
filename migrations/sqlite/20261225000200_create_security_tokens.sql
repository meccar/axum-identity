CREATE TABLE security_tokens (
	token_hash TEXT PRIMARY KEY NOT NULL,
	user_id TEXT NOT NULL,
	purpose TEXT NOT NULL,
	security_stamp TEXT NOT NULL,
	created_at INTEGER NOT NULL,
	expires_at INTEGER NOT NULL,
	FOREIGN KEY (user_id) REFERENCES user_accounts(id) ON DELETE CASCADE
);

CREATE INDEX ix_security_tokens_user_id ON security_tokens(user_id);
CREATE INDEX ix_security_tokens_expires_at ON security_tokens(expires_at);
