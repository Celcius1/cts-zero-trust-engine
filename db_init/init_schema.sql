-- ==============================================================================
-- CTS ZERO TRUST ENGINE (ZTE) - CLEAN MASTER POSTGRESQL SCHEMA
-- Copyright (C) 2026 Cel-Tech-Serv Pty Ltd (https://celtechserv.com)
-- License: GNU Affero General Public License v3.0 or later (AGPL-3.0-or-later)
-- ==============================================================================

CREATE EXTENSION IF NOT EXISTS pgcrypto;

CREATE TABLE IF NOT EXISTS users (
    user_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    username VARCHAR(100) NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    role VARCHAR(32) NOT NULL DEFAULT 'User',
    full_name VARCHAR(150),
    email_address VARCHAR(255) UNIQUE,
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    last_login TIMESTAMP WITH TIME ZONE,
    profile_photo_path TEXT,

    reset_token VARCHAR(64),
    reset_token_expiry TIMESTAMP WITH TIME ZONE,
    must_change_password BOOLEAN NOT NULL DEFAULT TRUE,

    provisioning_token VARCHAR(64) UNIQUE,
    provisioning_expiry TIMESTAMP WITH TIME ZONE,
    temp_vpn_public_key VARCHAR(64),
    temp_vpn_ip_address VARCHAR(20) UNIQUE,
    temp_mtls_fingerprint CHAR(64),

    vpn_public_key VARCHAR(64),
    vpn_ip_address VARCHAR(20),

    scrape_locked_until TIMESTAMP WITH TIME ZONE,
    scrape_lock_reason TEXT,

    created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS vpn_devices (
    device_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    machine_name VARCHAR(150) NOT NULL DEFAULT 'Unknown_Device',
    device_type VARCHAR(20) NOT NULL DEFAULT 'desktop'
        CHECK (device_type IN ('desktop', 'mobile', 'mobile_web')),
    vpn_public_key VARCHAR(64) NOT NULL UNIQUE,
    vpn_ip_address VARCHAR(20) NOT NULL UNIQUE,
    mtls_cert_sha256 CHAR(64) NOT NULL UNIQUE,
    mtls_cert_serial VARCHAR(64) NOT NULL,
    mtls_expires_at TIMESTAMP WITH TIME ZONE NOT NULL,
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS user_devices (
    user_id UUID NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
    device_id UUID NOT NULL REFERENCES vpn_devices(device_id) ON DELETE CASCADE,
    enrolled_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
    PRIMARY KEY (user_id, device_id)
);

CREATE TABLE IF NOT EXISTS mobile_enrolments (
    enrolment_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    token_sha256 CHAR(64) NOT NULL UNIQUE,
    user_id UUID NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
    device_id UUID NOT NULL REFERENCES vpn_devices(device_id) ON DELETE CASCADE,
    expected_vpn_ip VARCHAR(20) NOT NULL,
    target_platform VARCHAR(20) NOT NULL CHECK (target_platform IN ('ios', 'android')),
    payload_b64 TEXT NOT NULL,
    ca_der_b64 TEXT NOT NULL,
    expires_at TIMESTAMP WITH TIME ZONE NOT NULL,
    consumed_at TIMESTAMP WITH TIME ZONE,
    created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS warrant_authorisations (
    warrant_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    warrant_reference VARCHAR(120) NOT NULL UNIQUE,
    issuing_authority VARCHAR(200) NOT NULL,
    document_sha256 CHAR(64) NOT NULL,
    target_user_id UUID NOT NULL REFERENCES users(user_id) ON DELETE RESTRICT,
    allowed_route_prefix VARCHAR(120) NOT NULL,
    authorised_by_user_id UUID NOT NULL REFERENCES users(user_id) ON DELETE RESTRICT,
    valid_from TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
    valid_until TIMESTAMP WITH TIME ZONE NOT NULL,
    is_revoked BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
    CHECK (valid_until > valid_from)
);

CREATE TABLE IF NOT EXISTS security_audit_log (
    audit_id BIGSERIAL PRIMARY KEY,
    event_time TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
    event_category VARCHAR(64) NOT NULL,
    actor_username VARCHAR(100),
    device_cert_sha256 VARCHAR(64),
    route_path TEXT,
    warrant_reference VARCHAR(120),
    detail TEXT NOT NULL,
    prev_hash CHAR(64) NOT NULL,
    entry_hash CHAR(64) NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_users_username ON users(username);
CREATE INDEX IF NOT EXISTS idx_users_active ON users(is_active);
CREATE INDEX IF NOT EXISTS idx_vpn_devices_cert ON vpn_devices(mtls_cert_sha256);
CREATE INDEX IF NOT EXISTS idx_warrants_active ON warrant_authorisations(target_user_id, is_revoked, valid_until);

CREATE TABLE IF NOT EXISTS system_settings (
    key VARCHAR(100) PRIMARY KEY,
    value TEXT NOT NULL,
    updated_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW()
);

INSERT INTO system_settings (key, value) VALUES
    ('engine_name', 'CTS Zero Trust Engine'),
    ('engine_vendor', 'Cel-Tech-Serv Pty Ltd'),
    ('engine_license', 'AGPL-3.0-or-later'),
    ('engine_version', '1.2.0')
ON CONFLICT (key) DO UPDATE SET
    value = EXCLUDED.value,
    updated_at = NOW();