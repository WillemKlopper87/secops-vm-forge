-- Forge schema v4: the digest of the delivered host callback. A retry of the
-- same callback is accepted (idempotent); a different one is refused.
ALTER TABLE requests ADD COLUMN IF NOT EXISTS callback_sha256 text;
