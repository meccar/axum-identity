-- 'infinity' was a permanent lockout, so it becomes the largest value.
ALTER TABLE user_accounts
	ALTER COLUMN lockout_end TYPE BIGINT
	USING CASE
		WHEN lockout_end = 'infinity' THEN 9223372036854775807
		WHEN lockout_end = '-infinity' THEN NULL
		ELSE FLOOR(EXTRACT(EPOCH FROM lockout_end))::BIGINT
	END;
