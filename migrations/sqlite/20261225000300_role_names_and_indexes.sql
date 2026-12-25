DROP INDEX ix_roles_normalized_name;

-- `normalized_name` was not used before. SQL cannot normalize names with other than ASCII characters
-- like the crate does. Those roles grant nothing until RoleManager::update has saved them.
-- If this fails, two roles have names that differ only in case: see docs/upgrading.md.
UPDATE roles SET normalized_name = CASE
	WHEN length(CAST(name AS BLOB)) = length(name)
	THEN upper(trim(name, char(9, 10, 12, 13, 32)))
END;

-- Without a WHERE clause, so that an upsert can use it.
CREATE UNIQUE INDEX ix_roles_normalized_name ON roles(normalized_name);

CREATE INDEX ix_user_roles_role_id ON user_roles(role_id);
