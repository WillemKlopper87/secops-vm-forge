-- Forge schema v3: "missing tool" requests for the catalog maintainers.
CREATE TABLE catalog_requests (
    id            bigserial PRIMARY KEY,
    requester     text        NOT NULL,
    team          text        NOT NULL DEFAULT '',
    tool_name     text        NOT NULL,
    module_id     text        NOT NULL,
    version       text        NOT NULL,
    homepage      text        NOT NULL,
    roles         text[]      NOT NULL,
    justification text        NOT NULL,
    status        text        NOT NULL DEFAULT 'open'
                  CHECK (status IN ('open', 'scaffolded', 'added', 'rejected')),
    pr_url        text        NOT NULL DEFAULT '',
    decided_by    text        NOT NULL DEFAULT '',
    note          text        NOT NULL DEFAULT '',
    created_at    timestamptz NOT NULL DEFAULT now(),
    updated_at    timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX catalog_requests_status ON catalog_requests (status, created_at DESC);
