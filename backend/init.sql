-- Threat Intelligence Dashboard — Database Schema

CREATE TABLE IF NOT EXISTS threat_alerts (
    id             SERIAL PRIMARY KEY,
    threat_id      VARCHAR(36)  UNIQUE NOT NULL,
    timestamp      TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    threat_type    VARCHAR(50)  NOT NULL,
    severity       VARCHAR(10)  NOT NULL,   -- LOW | MEDIUM | HIGH | CRITICAL
    src_ip         VARCHAR(45)  NOT NULL,
    dst_ip         VARCHAR(45)  NOT NULL,
    description    TEXT         NOT NULL,
    evidence       JSONB        DEFAULT '{}',
    confidence     FLOAT        DEFAULT 0.0,
    ai_explanation JSONB        DEFAULT NULL
);

-- Indexes for common query patterns
CREATE INDEX IF NOT EXISTS idx_threat_type  ON threat_alerts(threat_type);
CREATE INDEX IF NOT EXISTS idx_severity     ON threat_alerts(severity);
CREATE INDEX IF NOT EXISTS idx_timestamp    ON threat_alerts(timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_src_ip       ON threat_alerts(src_ip);
