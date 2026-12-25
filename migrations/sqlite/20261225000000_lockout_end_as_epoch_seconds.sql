-- SQLite does not enforce column types, so the check keeps out text that could not be read back.
ALTER TABLE user_accounts ADD COLUMN lockout_end_epoch INTEGER
	CHECK (typeof(lockout_end_epoch) IN ('integer', 'null'));

-- The column held either epoch seconds, which may start with '+', or a date as text. Anything
-- else becomes NULL.
UPDATE user_accounts
SET lockout_end_epoch = CASE
	WHEN ltrim(lockout_end, '+') <> '' AND ltrim(lockout_end, '+') NOT GLOB '*[^0-9]*'
		THEN CAST(ltrim(lockout_end, '+') AS INTEGER)
	ELSE CAST(strftime('%s', lockout_end) AS INTEGER)
END;

ALTER TABLE user_accounts DROP COLUMN lockout_end;

ALTER TABLE user_accounts RENAME COLUMN lockout_end_epoch TO lockout_end;
