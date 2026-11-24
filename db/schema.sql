-- PostgreSQL schema for WebLogAnalyzer

-- 1. Access logs
CREATE TABLE IF NOT EXISTS access_logs (
    id              BIGSERIAL PRIMARY KEY,
    client_ip       VARCHAR(45) NOT NULL,
    timestamp       TIMESTAMPTZ NOT NULL,
    method          VARCHAR(16),
    request_path    TEXT,
    protocol        VARCHAR(32),
    status_code     INTEGER,
    response_bytes  BIGINT,
    referrer        TEXT,
    user_agent      TEXT,
    raw_log         TEXT NOT NULL,
    parsed_status   VARCHAR(16) NOT NULL DEFAULT 'success',
    parse_error     TEXT,
    file_identity   TEXT NOT NULL,
    byte_offset     BIGINT NOT NULL,
    ingested_at     TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_access_client_ip ON access_logs (client_ip);
CREATE INDEX IF NOT EXISTS idx_access_timestamp ON access_logs (timestamp);
CREATE INDEX IF NOT EXISTS idx_access_status ON access_logs (status_code);
CREATE INDEX IF NOT EXISTS idx_access_path ON access_logs (request_path);
CREATE UNIQUE INDEX IF NOT EXISTS idx_access_dedup ON access_logs (file_identity, byte_offset);

-- 2. Error logs
CREATE TABLE IF NOT EXISTS error_logs (
    id              BIGSERIAL PRIMARY KEY,
    client_ip       VARCHAR(45),
    timestamp       TIMESTAMPTZ NOT NULL,
    severity        VARCHAR(16) NOT NULL DEFAULT 'error',
    process_id      INTEGER,
    connection_id   BIGINT,
    error_message   TEXT NOT NULL,
    raw_log         TEXT NOT NULL,
    parsed_status   VARCHAR(16) NOT NULL DEFAULT 'success',
    parse_error     TEXT,
    file_identity   TEXT NOT NULL,
    byte_offset     BIGINT NOT NULL,
    ingested_at     TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_error_client_ip ON error_logs (client_ip);
CREATE INDEX IF NOT EXISTS idx_error_timestamp ON error_logs (timestamp);
CREATE INDEX IF NOT EXISTS idx_error_severity ON error_logs (severity);
CREATE UNIQUE INDEX IF NOT EXISTS idx_error_dedup ON error_logs (file_identity, byte_offset);

-- 3. Collector state
CREATE TABLE IF NOT EXISTS collector_state (
    log_type        VARCHAR(32) PRIMARY KEY,
    file_path       TEXT NOT NULL,
    file_identity   TEXT NOT NULL,
    last_offset     BIGINT NOT NULL DEFAULT 0,
    last_inode      BIGINT NOT NULL DEFAULT 0,
    last_device     BIGINT NOT NULL DEFAULT 0,
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 4. Security alerts / incidents
CREATE TABLE IF NOT EXISTS security_alerts (
    id              BIGSERIAL PRIMARY KEY,
    alert_id        VARCHAR(64) UNIQUE NOT NULL,
    client_ip       VARCHAR(45),
    rule_name       VARCHAR(64) NOT NULL,
    severity        VARCHAR(16) NOT NULL,
    confidence      VARCHAR(16) NOT NULL DEFAULT 'medium',
    first_seen      TIMESTAMPTZ NOT NULL,
    last_seen       TIMESTAMPTZ NOT NULL,
    window_seconds  INTEGER NOT NULL,
    event_count     INTEGER NOT NULL DEFAULT 1,
    paths_targeted  TEXT[],
    status_codes    INTEGER[],
    evidence_ids    BIGINT[],
    rule_version    VARCHAR(16) NOT NULL DEFAULT '1.0',
    details         JSONB NOT NULL DEFAULT '{}'::jsonb,
    status          VARCHAR(32) NOT NULL DEFAULT 'open',
    llm_analysis    TEXT,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_alerts_client_ip ON security_alerts (client_ip);
CREATE INDEX IF NOT EXISTS idx_alerts_rule ON security_alerts (rule_name);
CREATE INDEX IF NOT EXISTS idx_alerts_severity ON security_alerts (severity);
CREATE INDEX IF NOT EXISTS idx_alerts_created_at ON security_alerts (created_at);
CREATE INDEX IF NOT EXISTS idx_alerts_status ON security_alerts (status);
