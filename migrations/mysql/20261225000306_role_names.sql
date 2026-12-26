-- `normalized_name` was not used before. SQL cannot normalize names with other than ASCII characters
-- like the crate does. Those roles grant nothing until RoleManager::update has saved them.
-- If this fails, two roles have names that differ only in case: see docs/upgrading.md.
-- CHAR() instead of escapes, because the server may be set not to know those.
UPDATE roles SET normalized_name = UPPER(REGEXP_REPLACE(
	name,
	CONCAT(
		'^[', CHAR(9, 10, 12, 13, 32 USING utf8mb4), ']+|[',
		CHAR(9, 10, 12, 13, 32 USING utf8mb4), ']+$'
	),
	''
)) WHERE LENGTH(name) = CHAR_LENGTH(name);
