DROP INDEX ix_roles_normalized_name;
DROP INDEX ix_user_accounts_normalized_user_name;
DROP INDEX ix_user_accounts_normalized_email;

-- `normalized_name` was not used before. SQL cannot normalize names with other than ASCII characters
-- like the crate does. Those roles grant nothing until RoleManager::update has saved them.
-- If this fails, two roles have names that differ only in case: see docs/upgrading.md.
UPDATE roles SET normalized_name = CASE
	WHEN name ~ '^[\x01-\x7f]*$'
	THEN upper(btrim(name, E' \t\n\f\r') COLLATE "C")
END;

-- Without a WHERE clause, so that an upsert can use them.
CREATE UNIQUE INDEX ix_roles_normalized_name ON roles(normalized_name);
CREATE UNIQUE INDEX ix_user_accounts_normalized_user_name ON user_accounts(normalized_user_name);
CREATE UNIQUE INDEX ix_user_accounts_normalized_email ON user_accounts(normalized_email);

CREATE INDEX ix_user_roles_role_id ON user_roles(role_id);
