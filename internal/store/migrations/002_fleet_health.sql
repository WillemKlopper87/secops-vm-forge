-- Forge schema v2: fleet health.
ALTER TABLE requests ADD COLUMN ready_at timestamptz;
-- Stopped by the lease workflow (expected to be silent; not health-checked).
ALTER TABLE requests ADD COLUMN stopped boolean NOT NULL DEFAULT false;

CREATE TABLE host_health (
    request_id       text PRIMARY KEY REFERENCES requests (request_id),
    checked_at       timestamptz NOT NULL,
    falcon_last_seen timestamptz,
    siem_last_seen   timestamptz,
    healthy          boolean     NOT NULL,
    reason           text        NOT NULL DEFAULT '',
    unhealthy_since  timestamptz
);
