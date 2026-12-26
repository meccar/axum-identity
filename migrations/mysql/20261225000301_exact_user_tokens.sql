-- Compare exactly, like the other databases. The default collation ignores case and accents.
ALTER TABLE user_tokens
	MODIFY login_provider VARCHAR(128) CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_bin NOT NULL,
	MODIFY name VARCHAR(256) CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_bin NOT NULL;
