-- Forge schema v7: Forge's own user accounts, server-side sessions and
-- personal API tokens. Local (password) accounts first; SSO logins will use
-- the same tables with source = 'oidc' and no password.
CREATE TABLE users (
    email               text PRIMARY KEY CHECK (email = lower(email)),
    name                text        NOT NULL,
    status              text        NOT NULL CHECK (status IN ('pending', 'active', 'disabled')),
    source              text        NOT NULL CHECK (source IN ('local', 'oidc')),
    roles               text[]      NOT NULL DEFAULT '{}',
    teams               text[]      NOT NULL DEFAULT '{}',
    approver_for        text[]      NOT NULL DEFAULT '{}',
    password_hash       text        NOT NULL DEFAULT '',
    totp_secret         text        NOT NULL DEFAULT '', -- AES-GCM sealed, base64
    totp_enabled        boolean     NOT NULL DEFAULT false,
    totp_last_step      bigint      NOT NULL DEFAULT 0,  -- refuses reuse of a code
    failed_logins       integer     NOT NULL DEFAULT 0,
    locked_until        timestamptz,
    created_at          timestamptz NOT NULL,
    approved_at         timestamptz,
    approved_by         text        NOT NULL DEFAULT '',
    last_login_at       timestamptz,
    password_changed_at timestamptz
);

-- Only the SHA-256 of a session ID or token is stored.
CREATE TABLE user_sessions (
    id_sha256  text PRIMARY KEY,
    email      text        NOT NULL REFERENCES users (email) ON DELETE CASCADE,
    stage      text        NOT NULL CHECK (stage IN ('mfa', 'full')),
    created_at timestamptz NOT NULL,
    last_seen  timestamptz NOT NULL,
    expires_at timestamptz NOT NULL
);
CREATE INDEX user_sessions_email ON user_sessions (email);

CREATE TABLE api_tokens (
    id           text PRIMARY KEY,
    email        text        NOT NULL REFERENCES users (email) ON DELETE CASCADE,
    name         text        NOT NULL,
    token_sha256 text        NOT NULL UNIQUE,
    created_at   timestamptz NOT NULL,
    expires_at   timestamptz NOT NULL,
    last_used_at timestamptz,
    revoked_at   timestamptz
);
CREATE INDEX api_tokens_email ON api_tokens (email);
