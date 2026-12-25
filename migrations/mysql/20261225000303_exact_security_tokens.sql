-- Compare exactly, like the other databases. The default collation ignores case and accents.
ALTER TABLE security_tokens
	MODIFY token_hash VARCHAR(64) CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_bin NOT NULL,
	MODIFY purpose VARCHAR(32) CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_bin NOT NULL,
	MODIFY security_stamp VARCHAR(256) CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_bin NOT NULL;
