-- Rows from before keep NULL: when and how those users signed in is not known.
ALTER TABLE security_tokens
	ADD COLUMN session_id VARCHAR(64) CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_bin NULL,
	ADD COLUMN authenticated_at BIGINT NULL,
	ADD COLUMN auth_methods VARCHAR(255) CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_bin NULL,
	ADD COLUMN idle_expires_at BIGINT NULL,
	ADD COLUMN last_used_at BIGINT NULL,
	ADD COLUMN attempts INT NOT NULL DEFAULT 0,
	ADD UNIQUE INDEX ux_security_tokens_session_id (session_id),
	ADD INDEX ix_security_tokens_idle_expires_at (idle_expires_at);
