ALTER TABLE user_accounts
	DROP COLUMN lockout_end,
	RENAME COLUMN lockout_end_epoch TO lockout_end;
