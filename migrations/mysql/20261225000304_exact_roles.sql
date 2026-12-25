-- Compare exactly, like the other databases. The default collation ignores case and accents.
ALTER TABLE roles
	MODIFY normalized_name VARCHAR(256) CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_bin;
