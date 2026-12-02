-- Forge schema v6: SHA-256 of the secret each VM generates for its weekly
-- compliance reports. Registered once, with the provisioning callback.
ALTER TABLE requests ADD COLUMN IF NOT EXISTS report_key_sha256 text;
