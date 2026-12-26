-- Secrets are encrypted. The counts belong to the authenticator, not to the password: see
-- docs/mfa-design.md.
CREATE TABLE user_totp (
	user_id VARCHAR(36) CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_bin PRIMARY KEY NOT NULL,
	secret VARCHAR(2048) CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_bin,
	pending_secret VARCHAR(2048) CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_bin,
	pending_expires_at BIGINT,
	last_used_step BIGINT,
	failed_count INT NOT NULL DEFAULT 0,
	previous_failures INT NOT NULL DEFAULT 0,
	window_failures INT NOT NULL DEFAULT 0,
	window_start BIGINT,
	retry_after BIGINT,
	confirmed_at BIGINT,
	CONSTRAINT fk_user_totp_user FOREIGN KEY (user_id) REFERENCES user_accounts(id) ON DELETE CASCADE
);
