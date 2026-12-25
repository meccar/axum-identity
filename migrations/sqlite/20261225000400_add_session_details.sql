-- Rows from before keep NULL: when and how those users signed in is not known.
ALTER TABLE security_tokens ADD COLUMN session_id TEXT;
ALTER TABLE security_tokens ADD COLUMN authenticated_at INTEGER;
ALTER TABLE security_tokens ADD COLUMN auth_methods TEXT;
ALTER TABLE security_tokens ADD COLUMN idle_expires_at INTEGER;
ALTER TABLE security_tokens ADD COLUMN last_used_at INTEGER;
ALTER TABLE security_tokens ADD COLUMN attempts INTEGER NOT NULL DEFAULT 0;

CREATE UNIQUE INDEX ux_security_tokens_session_id ON security_tokens(session_id);
CREATE INDEX ix_security_tokens_idle_expires_at ON security_tokens(idle_expires_at);
