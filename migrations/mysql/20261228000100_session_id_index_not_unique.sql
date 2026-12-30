-- A new token for a session writes its entry in this index again. In a unique index, `MySQL` then locks
-- the gap next to it, and two users whose sessions started at the same time deadlock.
ALTER TABLE security_tokens
	DROP INDEX ux_security_tokens_session_id,
	ADD INDEX ix_security_tokens_session_id (session_id);
