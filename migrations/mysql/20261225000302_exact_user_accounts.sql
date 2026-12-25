-- Compare exactly, like the other databases. The default collation ignores case and accents.
ALTER TABLE user_accounts
	MODIFY normalized_user_name VARCHAR(256) CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_bin,
	MODIFY normalized_email VARCHAR(256) CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_bin,
	MODIFY password_hash TEXT CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_bin,
	MODIFY security_stamp VARCHAR(256) CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_bin,
	MODIFY concurrency_stamp VARCHAR(256) CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_bin;
