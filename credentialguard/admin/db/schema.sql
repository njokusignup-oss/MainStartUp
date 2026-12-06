-- CredentialGuard — admin backend schema (PostgreSQL 14+).
--
-- Privacy invariant: no table has a column capable of holding a password,
-- password hash, fingerprint prefix or salt. The ingest API rejects such
-- fields (event.schema.json, additionalProperties=false) before they reach here.

CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- ---------------------------------------------------------------------------
-- Tenancy & access
-- ---------------------------------------------------------------------------
CREATE TABLE orgs (
  org_id            text PRIMARY KEY,                  -- e.g. org_12345 (matches managed policy orgId)
  name              text NOT NULL,
  created_at        timestamptz NOT NULL DEFAULT now(),
  retention_days    integer NOT NULL DEFAULT 180 CHECK (retention_days BETWEEN 7 AND 730),
  data_region       text NOT NULL DEFAULT 'us'
);

CREATE TABLE ingest_keys (
  key_id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id            text NOT NULL REFERENCES orgs(org_id) ON DELETE CASCADE,
  key_sha256        bytea NOT NULL UNIQUE,              -- plaintext key is shown once at creation, never stored
  label             text,
  created_at        timestamptz NOT NULL DEFAULT now(),
  revoked_at        timestamptz
);

CREATE TABLE admin_users (
  org_id            text NOT NULL REFERENCES orgs(org_id) ON DELETE CASCADE,
  email             text NOT NULL,
  role              text NOT NULL CHECK (role IN ('admin', 'analyst', 'viewer')),
  PRIMARY KEY (org_id, email)
);

-- Versioned extension policy (rendered into Google Admin / Intune / Jamf artifacts).
CREATE TABLE policies (
  org_id                  text NOT NULL REFERENCES orgs(org_id) ON DELETE CASCADE,
  version                 integer NOT NULL,
  approved_domains        text[] NOT NULL DEFAULT '{}',
  protected_login_domains text[] NOT NULL DEFAULT '{}',
  protected_brand_keywords text[] NOT NULL DEFAULT '{}',
  allow_user_bypass       boolean NOT NULL DEFAULT false,
  slack_webhook_url       text,                         -- encrypt at rest (KMS) in production
  safe_redirect_url       text,
  include_full_url        boolean NOT NULL DEFAULT false,
  report_user_email       boolean NOT NULL DEFAULT true,
  created_by              text NOT NULL,
  created_at              timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (org_id, version)
);

-- ---------------------------------------------------------------------------
-- Telemetry
-- ---------------------------------------------------------------------------
CREATE TYPE user_action AS ENUM ('BLOCKED', 'BLOCKED_AND_EXITED', 'USER_BYPASSED', 'USER_CONTINUED', 'USER_REPORTED');
CREATE TYPE severity AS ENUM ('critical', 'high', 'medium', 'low', 'info');

-- Raw, append-only, partitioned by month for cheap retention.
CREATE TABLE events (
  event_id           uuid NOT NULL,
  org_id             text NOT NULL REFERENCES orgs(org_id),
  occurred_at        timestamptz NOT NULL,              -- payload.timestamp
  received_at        timestamptz NOT NULL DEFAULT now(),
  user_email         text NOT NULL DEFAULT '',
  device_id          uuid,
  flagged_url        text NOT NULL,                     -- origin + path (query/fragment stripped client-side)
  flagged_host       text GENERATED ALWAYS AS (substring(flagged_url FROM '^[a-z]+://([^/:?#]+)')) STORED,
  trigger_reasons    text[] NOT NULL,
  user_action        user_action NOT NULL,
  severity           severity NOT NULL DEFAULT 'high',
  incident_id        uuid,
  impersonated_brand text,
  extension_version  text,
  PRIMARY KEY (org_id, occurred_at, event_id)
) PARTITION BY RANGE (occurred_at);

CREATE UNIQUE INDEX events_dedupe ON events (org_id, event_id, occurred_at);   -- idempotent retries
CREATE INDEX events_incident ON events (org_id, incident_id);
CREATE INDEX events_host ON events (org_id, flagged_host, occurred_at DESC);
CREATE INDEX events_user ON events (org_id, user_email, occurred_at DESC);
CREATE INDEX events_reasons ON events USING gin (trigger_reasons);

-- Example partition; create monthly via cron/pg_partman.
CREATE TABLE events_2026_12 PARTITION OF events FOR VALUES FROM ('2026-12-01') TO ('2027-01-01');

-- Materialised incident view (one row per incident, maintained by the ingest worker).
CREATE TABLE incidents (
  org_id             text NOT NULL REFERENCES orgs(org_id),
  incident_id        uuid NOT NULL,
  opened_at          timestamptz NOT NULL,
  user_email         text NOT NULL,
  device_id          uuid,
  flagged_url        text NOT NULL,
  flagged_host       text NOT NULL,
  severity           severity NOT NULL,
  trigger_reasons    text[] NOT NULL,
  impersonated_brand text,
  final_action       user_action NOT NULL,
  decided_at         timestamptz,
  -- SOC triage
  triage_status      text NOT NULL DEFAULT 'new'
                     CHECK (triage_status IN ('new', 'investigating', 'confirmed_phish', 'false_positive', 'resolved')),
  assignee           text,
  PRIMARY KEY (org_id, incident_id)
);
CREATE INDEX incidents_queue ON incidents (org_id, triage_status, severity, opened_at DESC);

CREATE TABLE incident_notes (
  note_id      bigserial PRIMARY KEY,
  org_id       text NOT NULL,
  incident_id  uuid NOT NULL,
  author       text NOT NULL,
  body         text NOT NULL CHECK (length(body) <= 4000),
  created_at   timestamptz NOT NULL DEFAULT now(),
  FOREIGN KEY (org_id, incident_id) REFERENCES incidents(org_id, incident_id) ON DELETE CASCADE
);

-- Domain intelligence aggregated across the org (drives "Top flagged domains" and blocklist export).
CREATE TABLE flagged_domains (
  org_id           text NOT NULL REFERENCES orgs(org_id),
  host             text NOT NULL,
  first_seen       timestamptz NOT NULL,
  last_seen        timestamptz NOT NULL,
  hit_count        integer NOT NULL DEFAULT 0,
  distinct_users   integer NOT NULL DEFAULT 0,
  reuse_hits       integer NOT NULL DEFAULT 0,          -- CORPORATE_PASSWORD_REUSE: likely active campaign
  verdict          text NOT NULL DEFAULT 'unreviewed' CHECK (verdict IN ('unreviewed', 'malicious', 'benign')),
  PRIMARY KEY (org_id, host)
);

-- Alert routing (in addition to the extension's direct slackWebhookUrl).
CREATE TABLE alert_routes (
  route_id     uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id       text NOT NULL REFERENCES orgs(org_id) ON DELETE CASCADE,
  kind         text NOT NULL CHECK (kind IN ('slack', 'teams', 'pagerduty', 'email', 'siem_webhook', 'splunk_hec', 'sentinel')),
  target       text NOT NULL,                           -- encrypted at rest
  min_severity severity NOT NULL DEFAULT 'high',
  reasons      text[],                                  -- NULL = all
  enabled      boolean NOT NULL DEFAULT true
);

CREATE TABLE audit_log (
  id         bigserial PRIMARY KEY,
  org_id     text NOT NULL,
  actor      text NOT NULL,
  action     text NOT NULL,                             -- policy.update, key.rotate, incident.triage, export …
  details    jsonb NOT NULL DEFAULT '{}',
  at         timestamptz NOT NULL DEFAULT now()
);

-- Retention: DROP PARTITION for months older than orgs.retention_days (scheduled job).
