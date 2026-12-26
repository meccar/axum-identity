CREATE TABLE security_tokens (
	token_hash VARCHAR(64) PRIMARY KEY NOT NULL,
	user_id VARCHAR(36) CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_bin NOT NULL,
	purpose VARCHAR(32) NOT NULL,
	security_stamp VARCHAR(256) NOT NULL,
	created_at BIGINT NOT NULL,
	expires_at BIGINT NOT NULL,
	INDEX ix_security_tokens_user_id (user_id),
	INDEX ix_security_tokens_expires_at (expires_at),
	CONSTRAINT fk_security_tokens_user FOREIGN KEY (user_id) REFERENCES user_accounts(id) ON DELETE CASCADE
);
