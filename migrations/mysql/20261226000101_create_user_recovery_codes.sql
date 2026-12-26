CREATE TABLE user_recovery_codes (
	user_id VARCHAR(36) CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_bin NOT NULL,
	code_hash VARCHAR(64) CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_bin NOT NULL,
	created_at BIGINT NOT NULL,
	used_at BIGINT,
	PRIMARY KEY (user_id, code_hash),
	CONSTRAINT fk_user_recovery_codes_user FOREIGN KEY (user_id) REFERENCES user_accounts(id) ON DELETE CASCADE
);
