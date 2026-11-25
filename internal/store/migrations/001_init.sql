-- Forge schema v1.
CREATE TABLE requests (
    request_id       text PRIMARY KEY,
    owner            text        NOT NULL,
    team             text        NOT NULL DEFAULT '',
    hostname         text        NOT NULL,
    role             text        NOT NULL,
    tier             text        NOT NULL,
    vcpu             integer     NOT NULL CHECK (vcpu > 0),
    created_at       timestamptz NOT NULL,
    active           boolean     NOT NULL DEFAULT true,
    end_reason       text        NOT NULL DEFAULT '',
    ended_at         timestamptz,
    callback_used_at timestamptz
);

-- One live VM per hostname; ended requests free the name.
CREATE UNIQUE INDEX requests_active_hostname ON requests (hostname) WHERE active;
CREATE INDEX requests_owner ON requests (owner, created_at DESC);
CREATE INDEX requests_team ON requests (team, created_at DESC);

CREATE TABLE images (
    ref             text PRIMARY KEY,
    distro          text        NOT NULL,
    target          text        NOT NULL,
    version         text        NOT NULL,
    built_at        timestamptz NOT NULL,
    oscap_score     numeric(5,1) NOT NULL,
    oscap_evaluated integer     NOT NULL DEFAULT 0,
    ssg_version     text        NOT NULL DEFAULT '',
    build_run_id    text        NOT NULL DEFAULT '',
    source_image    text        NOT NULL DEFAULT '',
    deprecated      boolean     NOT NULL DEFAULT false,
    registered_at   timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX images_latest ON images (distro, target, built_at DESC) WHERE NOT deprecated;

-- Append-only: the application role gets INSERT/SELECT only (see deploy docs).
CREATE TABLE audit_events (
    id         bigserial PRIMARY KEY,
    at         timestamptz NOT NULL DEFAULT now(),
    actor      text        NOT NULL,
    action     text        NOT NULL,
    request_id text        NOT NULL DEFAULT '',
    detail     jsonb
);
CREATE INDEX audit_events_request ON audit_events (request_id, at);
