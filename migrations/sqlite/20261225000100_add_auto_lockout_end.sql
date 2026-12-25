ALTER TABLE user_accounts ADD COLUMN auto_lockout_end INTEGER
	CHECK (typeof(auto_lockout_end) IN ('integer', 'null'));
