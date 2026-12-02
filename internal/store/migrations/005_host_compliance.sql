-- Forge schema v5: the latest weekly compliance scan reported by each VM
-- (forge-agent scan). One row per VM; history is in the audit log (changes
-- only) and the SIEM (every scan).
CREATE TABLE host_compliance (
    request_id     text PRIMARY KEY REFERENCES requests (request_id),
    scanned_at     timestamptz NOT NULL,
    received_at    timestamptz NOT NULL,
    result         text        NOT NULL CHECK (result IN ('pass', 'drift')),
    percent        double precision NOT NULL,
    passed         integer     NOT NULL,
    evaluated      integer     NOT NULL,
    not_applicable integer     NOT NULL,
    excepted       integer     NOT NULL,
    failed         text[]      NOT NULL DEFAULT '{}',
    reason         text        NOT NULL DEFAULT '',
    drift_since    timestamptz
);
