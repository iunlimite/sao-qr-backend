-- ═══════════════════════════════════════════════════════════
-- SAO QR Backend - Database Schema (Supabase Compatible)
--
-- หมายเหตุ: บน Supabase, extensions ถูกเปิดผ่าน Dashboard
--          (Database → Extensions → enable: pgcrypto, uuid-ossp)
-- ═══════════════════════════════════════════════════════════

-- ═══════════════════════════════════════════
-- Users & Authentication
-- ═══════════════════════════════════════════

CREATE TABLE IF NOT EXISTS users (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    username VARCHAR(64) UNIQUE NOT NULL,
    password_hash VARCHAR(255) NOT NULL,
    email VARCHAR(255) UNIQUE,
    full_name VARCHAR(255),
    role VARCHAR(20) NOT NULL DEFAULT 'user' CHECK (role IN ('admin', 'user', 'auditor')),
    active BOOLEAN NOT NULL DEFAULT true,
    last_login_at TIMESTAMPTZ,
    failed_login_count INT NOT NULL DEFAULT 0,
    locked_until TIMESTAMPTZ,
    pdpa_accepted_at TIMESTAMPTZ,
    pdpa_version VARCHAR(10),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    deleted_at TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_users_username ON users(username) WHERE deleted_at IS NULL;
CREATE INDEX IF NOT EXISTS idx_users_role ON users(role) WHERE deleted_at IS NULL;

-- ═══════════════════════════════════════════
-- QR Generation History
-- ═══════════════════════════════════════════

CREATE TABLE IF NOT EXISTS qr_history (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id UUID NOT NULL REFERENCES users(id),
    qr_type VARCHAR(20) NOT NULL,
    content_encrypted BYTEA NOT NULL,
    content_hash VARCHAR(64) NOT NULL,
    label VARCHAR(255),
    salt VARCHAR(32) NOT NULL,
    signature VARCHAR(64) NOT NULL,
    is_encrypted BOOLEAN NOT NULL DEFAULT false,
    expiry_ts BIGINT,
    qr_color VARCHAR(7),
    bg_color VARCHAR(7),
    qr_size VARCHAR(20),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    deleted_at TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_qr_user ON qr_history(user_id) WHERE deleted_at IS NULL;
CREATE INDEX IF NOT EXISTS idx_qr_created ON qr_history(created_at DESC) WHERE deleted_at IS NULL;
CREATE INDEX IF NOT EXISTS idx_qr_content_hash ON qr_history(content_hash) WHERE deleted_at IS NULL;

-- ═══════════════════════════════════════════
-- Audit Log
-- ═══════════════════════════════════════════

CREATE TABLE IF NOT EXISTS audit_log (
    id BIGSERIAL PRIMARY KEY,
    user_id UUID REFERENCES users(id),
    username VARCHAR(64),
    role VARCHAR(20),
    action VARCHAR(64) NOT NULL,
    detail TEXT,
    ip_address INET,
    user_agent VARCHAR(500),
    prev_hash VARCHAR(64) NOT NULL,
    hash VARCHAR(64) NOT NULL UNIQUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_audit_user ON audit_log(user_id);
CREATE INDEX IF NOT EXISTS idx_audit_action ON audit_log(action);
CREATE INDEX IF NOT EXISTS idx_audit_created ON audit_log(created_at DESC);

-- ═══════════════════════════════════════════
-- Templates
-- ═══════════════════════════════════════════

CREATE TABLE IF NOT EXISTS templates (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name VARCHAR(100) NOT NULL,
    settings JSONB NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE(user_id, name)
);

CREATE INDEX IF NOT EXISTS idx_templates_user ON templates(user_id);

-- ═══════════════════════════════════════════
-- API Keys
-- ═══════════════════════════════════════════

CREATE TABLE IF NOT EXISTS api_keys (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name VARCHAR(100),
    key_hash VARCHAR(64) NOT NULL UNIQUE,
    key_prefix VARCHAR(16) NOT NULL,
    active BOOLEAN NOT NULL DEFAULT true,
    last_used_at TIMESTAMPTZ,
    use_count BIGINT NOT NULL DEFAULT 0,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    revoked_at TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_apikeys_user ON api_keys(user_id);
CREATE INDEX IF NOT EXISTS idx_apikeys_hash ON api_keys(key_hash) WHERE active = true;

-- ═══════════════════════════════════════════
-- Webhooks
-- ═══════════════════════════════════════════

CREATE TABLE IF NOT EXISTS webhooks (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    url VARCHAR(500) NOT NULL,
    secret VARCHAR(64),
    events JSONB NOT NULL DEFAULT '["qr.created"]'::jsonb,
    active BOOLEAN NOT NULL DEFAULT true,
    last_triggered_at TIMESTAMPTZ,
    failure_count INT NOT NULL DEFAULT 0,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_webhooks_user ON webhooks(user_id) WHERE active = true;

-- ═══════════════════════════════════════════
-- Refresh Tokens
-- ═══════════════════════════════════════════

CREATE TABLE IF NOT EXISTS refresh_tokens (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_hash VARCHAR(64) NOT NULL UNIQUE,
    expires_at TIMESTAMPTZ NOT NULL,
    revoked BOOLEAN NOT NULL DEFAULT false,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_refresh_user ON refresh_tokens(user_id) WHERE revoked = false;
CREATE INDEX IF NOT EXISTS idx_refresh_expires ON refresh_tokens(expires_at) WHERE revoked = false;

-- ═══════════════════════════════════════════
-- PDPA Consent History
-- ═══════════════════════════════════════════

CREATE TABLE IF NOT EXISTS pdpa_consents (
    id BIGSERIAL PRIMARY KEY,
    user_id UUID NOT NULL REFERENCES users(id),
    pdpa_version VARCHAR(10) NOT NULL,
    accepted BOOLEAN NOT NULL,
    ip_address INET,
    user_agent VARCHAR(500),
    accepted_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_pdpa_user ON pdpa_consents(user_id);

-- ═══════════════════════════════════════════
-- Updated_at trigger
-- ═══════════════════════════════════════════

CREATE OR REPLACE FUNCTION update_updated_at()
RETURNS TRIGGER AS $$
BEGIN
    NEW.updated_at = NOW();
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS users_updated_at ON users;
CREATE TRIGGER users_updated_at BEFORE UPDATE ON users
    FOR EACH ROW EXECUTE FUNCTION update_updated_at();

DROP TRIGGER IF EXISTS templates_updated_at ON templates;
CREATE TRIGGER templates_updated_at BEFORE UPDATE ON templates
    FOR EACH ROW EXECUTE FUNCTION update_updated_at();
