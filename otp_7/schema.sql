CREATE TABLE IF NOT EXISTS users (
  id              BIGSERIAL PRIMARY KEY,
  username        TEXT UNIQUE NOT NULL,
  password_hash   TEXT NOT NULL,                 -- pbkdf2$iter$salt$hash
  totp_secret     TEXT NOT NULL,                 -- Base32
  totp_enabled    BOOLEAN NOT NULL DEFAULT FALSE,
  last_totp_step  BIGINT NOT NULL DEFAULT 0,     -- リプレイ攻撃防止
  failed_count    INT NOT NULL DEFAULT 0,
  locked_until    TIMESTAMPTZ,
  created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS sessions (
  token_hash  TEXT PRIMARY KEY,                  -- SHA-256(token) hex
  user_id     BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  stage       TEXT NOT NULL CHECK (stage IN ('pending_otp','active')),
  expires_at  TIMESTAMPTZ NOT NULL
);
CREATE INDEX IF NOT EXISTS sessions_user_idx ON sessions(user_id);
