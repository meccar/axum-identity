-- Compare exactly, like the other databases. The default collation ignores case and accents.
ALTER TABLE user_logins
	MODIFY login_provider VARCHAR(128) CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_bin NOT NULL,
	MODIFY provider_key VARCHAR(256) CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_bin NOT NULL;
