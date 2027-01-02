// ==============================================================================
// CTS ZERO TRUST ENGINE - POSTGRESQL IDENTITY, TENANCY, mTLS, WARRANT & AUDIT
// Copyright (C) 2026 Cel-Tech-Serv Pty Ltd (https://celtechserv.com)
//
// License: GNU Affero General Public License v3.0 or later (AGPL-3.0-or-later)
// Attribution to Cel-Tech-Serv Pty Ltd must be preserved in all redistributions
// and derivative works in accordance with AGPLv3 Section 7.
// ==============================================================================

#include "db_engine.hpp"

#include "array"
#include "charconv"
#include "chrono"
#include "mutex"
#include "nlohmann/json.hpp"
#include "pqxx/pqxx"
#include "sodium.h"
#include "thread"
#include "unordered_set"
#include "vector"

namespace CTS {
namespace DB {

namespace {

std::mutex g_wg_sync_mutex;

// Advisory transaction lock ID to serialise deterministic VPN subnet IP allocation
constexpr int64_t kIpAllocAdvisoryLockId = 73918201LL;

// Sanitises a username or machine name into a strict Guardian-safe peer label
std::string make_guardian_label(std::string_view prefix, std::string_view raw_name) {
    std::string out(prefix);
    for (char c : raw_name) {
        const bool ok = (c >= 'A' && c <= 'Z') ||
                        (c >= 'a' && c <= 'z') ||
                        (c >= '0' && c <= '9') ||
                        c == '_' || c == '-' || c == '.';
        out.push_back(ok ? c : '_');
        if (out.size() >= 60) {
            break;
        }
    }
    return out;
}

// Extracts the final IPv4 host octet if 'ip' starts with 'subnet_prefix'
int extract_host_octet(std::string_view ip, std::string_view subnet_prefix) noexcept {
    if (!ip.starts_with(subnet_prefix)) {
        return -1;
    }
    const std::string_view host = ip.substr(subnet_prefix.size());
    if (host.empty() || host.size() > 3) {
        return -1;
    }
    int octet = -1;
    auto [ptr, ec] = std::from_chars(host.data(), host.data() + host.size(), octet);
    if (ec != std::errc{} || ptr != host.data() + host.size()) {
        return -1;
    }
    return octet;
}

// ------------------------------------------------------------------------------
// [LANDMARK START: SECTION_DB_INTERNAL_AUDIT_AND_SCOPE_HELPERS]
// HASH-CHAINED AUDIT INSERT & ZERO-TRUST TENANCY ISOLATION EVALUATOR
// ------------------------------------------------------------------------------
void append_audit_in_tx(pqxx::work& W,
                        std::string_view event_category,
                        std::string_view actor_username,
                        std::string_view device_cert_sha256,
                        std::string_view route_path,
                        std::string_view warrant_reference,
                        std::string_view detail,
                        std::string_view actor_tenancy_id = "") {
    W.exec("LOCK TABLE security_audit_log IN EXCLUSIVE MODE");

    pqxx::result prev_res = W.exec(
        "SELECT entry_hash FROM security_audit_log ORDER BY audit_id DESC LIMIT 1"
    );

    const std::string prev_hash = prev_res.empty()
                                      ? std::string(64, '0')
                                      : std::string(prev_res[0][0].c_str());

    std::string resolved_tenancy(actor_tenancy_id);
    if (resolved_tenancy.empty() && !actor_username.empty() &&
        Validate::is_valid_username(actor_username)) {
        pqxx::result ut = W.exec_params(
            "SELECT tenancy_id FROM users WHERE username = $1",
            std::string(actor_username)
        );
        if (!ut.empty() && !ut[0][0].is_null()) {
            resolved_tenancy = ut[0][0].c_str();
        }
    }

    const std::string canonical_material =
        prev_hash + "|" +
        std::string(event_category) + "|" +
        std::string(actor_username) + "|" +
        resolved_tenancy + "|" +
        std::string(device_cert_sha256) + "|" +
        std::string(route_path) + "|" +
        std::string(warrant_reference) + "|" +
        std::string(detail);

    const std::string entry_hash = sha256_hex_string(canonical_material);

    W.exec_params(
        "INSERT INTO security_audit_log "
        "(event_category, actor_username, actor_tenancy_id, device_cert_sha256, "
        " route_path, warrant_reference, detail, prev_hash, entry_hash) "
        "VALUES ($1, NULLIF($2, ''), NULLIF($3, ''), NULLIF($4, ''), "
        "        NULLIF($5, ''), NULLIF($6, ''), $7, $8, $9)",
        std::string(event_category),
        std::string(actor_username),
        resolved_tenancy,
        std::string(device_cert_sha256),
        std::string(route_path),
        std::string(warrant_reference),
        std::string(detail),
        prev_hash,
        entry_hash
    );
}

// Evaluates whether 'caller' is permitted to view/manage users inside 'target_tenancy_id'.
// SERVER-OWNER BLINDNESS RULE:
//   - Server Owner ('root') can manage users inside 'root' ONLY (or seed the very
//     first TenantAdmin into a brand-new 0-user FIRM tenancy during provisioning).
//     Once a FIRM tenancy has >= 1 user, Server Owner is strictly blind to its users!
//   - FIRM TenantAdmin (e.g. James / opus_accounting) can manage users inside their
//     own FIRM tenancy AND any child CLIENT sub-tenancy where parent_tenancy_id == caller.tenancy_id.
//   - CLIENT TenantAdmin can manage users strictly inside their own CLIENT sub-tenancy.
bool is_tenancy_in_caller_user_scope_tx(pqxx::transaction_base& tx,
                                        const CallerIdentityScope& caller,
                                        std::string_view target_tenancy_id,
                                        bool allow_initial_empty_firm_seed) {
    if (!caller.is_admin_or_tenant_admin() || !Validate::is_valid_tenancy_id(target_tenancy_id)) {
        return false;
    }

    if (caller.is_server_owner || (caller.role == "Administrator" && caller.tenancy_id == "root")) {
        if (target_tenancy_id == "root") {
            return true;
        }
        if (allow_initial_empty_firm_seed) {
            pqxx::result r = tx.exec_params(
                "SELECT t.tenancy_tier, "
                "       (SELECT COUNT(*) FROM users u WHERE u.tenancy_id = t.tenancy_id) AS seat_cnt "
                "FROM tenancies t WHERE t.tenancy_id = $1 AND t.is_active = TRUE",
                std::string(target_tenancy_id)
            );
            if (!r.empty() &&
                std::string_view(r[0]["tenancy_tier"].c_str()) == "FIRM" &&
                r[0]["seat_cnt"].as< int64_t >() == 0) {
                return true;
            }
        }
        // Privacy lock: Server Owner cannot view or mutate operators inside sealed Firm/Client tenancies
        return false;
    }

    // Scoped TenantAdmin (Firm Owner or Client Tenancy Owner)
    if (target_tenancy_id == caller.tenancy_id) {
        return true;
    }

    if (caller.tenancy_tier == "FIRM") {
        pqxx::result child_chk = tx.exec_params(
            "SELECT 1 FROM tenancies WHERE tenancy_id = $1 AND parent_tenancy_id = $2",
            std::string(target_tenancy_id),
            caller.tenancy_id
        );
        return !child_chk.empty();
    }

    return false;
}

bool is_role_assignable_by_caller(const CallerIdentityScope& caller,
                                  std::string_view candidate_role) noexcept {
    if (!Validate::is_valid_role(candidate_role)) {
        return false;
    }
    if (caller.is_server_owner || (caller.role == "Administrator" && caller.tenancy_id == "root")) {
        return true;
    }
    if (caller.role == "TenantAdmin") {
        // TenantAdmins can delegate TenantAdmin, Operator, Auditor, or User within their scope,
        // but can NEVER mint a global 'Administrator'.
        return candidate_role == "TenantAdmin" ||
               candidate_role == "Operator"    ||
               candidate_role == "Auditor"     ||
               candidate_role == "User";
    }
    return false;
}

bool allocate_next_subnet_ip_in_tx(pqxx::work& W,
                                   std::string_view subnet_prefix,
                                   std::string& out_ip) {
    const EngineConfig& cfg = get_engine_config();
    W.exec_params("SELECT pg_advisory_xact_lock($1)", kIpAllocAdvisoryLockId);

    W.exec(
        "UPDATE users SET temp_vpn_public_key = NULL, temp_vpn_ip_address = NULL, "
        "temp_mtls_fingerprint = NULL, provisioning_token = NULL, provisioning_expiry = NULL "
        "WHERE provisioning_expiry IS NOT NULL AND provisioning_expiry < NOW()"
    );

    std::unordered_set< int > reserved_octets;
    const int gw_octet = extract_host_octet(cfg.vpn_gateway_ip, subnet_prefix);
    if (gw_octet >= 0) {
        reserved_octets.insert(gw_octet);
    }

    const std::string like_pattern = std::string(subnet_prefix) + "%";
    pqxx::result user_ips = W.exec_params(
        "SELECT temp_vpn_ip_address AS ip FROM users WHERE temp_vpn_ip_address LIKE $1 "
        "UNION "
        "SELECT vpn_ip_address AS ip FROM users WHERE vpn_ip_address LIKE $1 "
        "UNION "
        "SELECT vpn_ip_address AS ip FROM vpn_devices WHERE vpn_ip_address LIKE $1",
        like_pattern
    );

    for (const auto& row : user_ips) {
        if (!row["ip"].is_null()) {
            const int oct = extract_host_octet(row["ip"].c_str(), subnet_prefix);
            if (oct >= 0) {
                reserved_octets.insert(oct);
            }
        }
    }

    for (int candidate = cfg.vpn_pool_start_octet; candidate <= cfg.vpn_pool_end_octet; ++candidate) {
        if (reserved_octets.find(candidate) == reserved_octets.end()) {
            out_ip = std::string(subnet_prefix) + std::to_string(candidate);
            CTS_DEBUG_TRACE("CTS-DB", "Allocated collision-free subnet IP: " + out_ip);
            return true;
        }
    }

    CTS_LOG_ERROR("CTS-DB", "Subnet IP pool exhausted for prefix " + std::string(subnet_prefix));
    return false;
}
// [LANDMARK END: SECTION_DB_INTERNAL_AUDIT_AND_SCOPE_HELPERS]

} // namespace

// ==============================================================================
// [LANDMARK START: SECTION_DB_BOOT_AND_MIGRATION]
// BOOTSTRAP & IDEMPOTENT MULTI-TENANT SCHEMA MIGRATION
// ==============================================================================
int verify_and_stabilise_database() {
    const EngineConfig& cfg = get_engine_config();
    int retries = cfg.db_boot_retries;

    CTS_DEBUG_TRACE("CTS-DB", "Entering verify_and_stabilise_database() with retries=" +
                              std::to_string(retries));

    while (retries > 0) {
        try {
            pqxx::connection conn(cfg.db_conn_string);
            pqxx::work W(conn);

            W.exec("CREATE EXTENSION IF NOT EXISTS pgcrypto");

            // 1. Sovereign Multi-Tenancy Ledger
            W.exec(
                "CREATE TABLE IF NOT EXISTS tenancies ("
                "tenancy_id VARCHAR(64) PRIMARY KEY, "
                "display_name VARCHAR(150) NOT NULL, "
                "tenancy_tier VARCHAR(24) NOT NULL DEFAULT 'FIRM' "
                "    CHECK (tenancy_tier IN ('ROOT', 'FIRM', 'CLIENT')), "
                "parent_tenancy_id VARCHAR(64) REFERENCES tenancies(tenancy_id) ON DELETE RESTRICT, "
                "owner_username VARCHAR(100), "
                "is_active BOOLEAN NOT NULL DEFAULT TRUE, "
                "created_by VARCHAR(100) NOT NULL DEFAULT 'SYSTEM', "
                "created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(), "
                "updated_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW())"
            );

            W.exec(
                "INSERT INTO tenancies (tenancy_id, display_name, tenancy_tier, parent_tenancy_id, is_active, created_by) "
                "VALUES ('root', 'Sovereign Root Infrastructure', 'ROOT', NULL, TRUE, 'SYSTEM') "
                "ON CONFLICT (tenancy_id) DO NOTHING"
            );

            // 2. Idempotent Users Table Upgrades
            W.exec("ALTER TABLE users DROP CONSTRAINT IF EXISTS users_vpn_ip_address_key");
            W.exec("ALTER TABLE users ADD COLUMN IF NOT EXISTS temp_mtls_fingerprint CHAR(64)");
            W.exec("ALTER TABLE users ADD COLUMN IF NOT EXISTS scrape_locked_until TIMESTAMP WITH TIME ZONE");
            W.exec("ALTER TABLE users ADD COLUMN IF NOT EXISTS scrape_lock_reason TEXT");
            W.exec("ALTER TABLE users ADD COLUMN IF NOT EXISTS created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW()");
            W.exec("ALTER TABLE users ADD COLUMN IF NOT EXISTS updated_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW()");
            W.exec("ALTER TABLE users ADD COLUMN IF NOT EXISTS tenancy_id VARCHAR(64) NOT NULL DEFAULT 'root' "
                   "REFERENCES tenancies(tenancy_id) ON DELETE RESTRICT");
            W.exec("ALTER TABLE users ADD COLUMN IF NOT EXISTS is_server_owner BOOLEAN NOT NULL DEFAULT FALSE");

            // Promote existing root Administrators on upgraded volumes to Server Owner automatically
            W.exec(
                "UPDATE users SET is_server_owner = TRUE "
                "WHERE tenancy_id = 'root' AND role = 'Administrator' AND is_active = TRUE "
                "  AND NOT EXISTS (SELECT 1 FROM users WHERE is_server_owner = TRUE)"
            );

            // 3. Hardware Endpoints & Mobile Enrolments
            W.exec(
                "CREATE TABLE IF NOT EXISTS vpn_devices ("
                "device_id UUID PRIMARY KEY DEFAULT gen_random_uuid(), "
                "machine_name VARCHAR(150) NOT NULL DEFAULT 'Unknown_Device', "
                "device_type VARCHAR(20) NOT NULL DEFAULT 'desktop', "
                "vpn_public_key VARCHAR(64) NOT NULL UNIQUE, "
                "vpn_ip_address VARCHAR(20) NOT NULL UNIQUE, "
                "mtls_cert_sha256 CHAR(64) NOT NULL UNIQUE, "
                "mtls_cert_serial VARCHAR(64) NOT NULL, "
                "mtls_expires_at TIMESTAMP WITH TIME ZONE NOT NULL, "
                "is_active BOOLEAN NOT NULL DEFAULT TRUE, "
                "created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(), "
                "updated_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW())"
            );
            W.exec("ALTER TABLE vpn_devices DROP CONSTRAINT IF EXISTS vpn_devices_device_type_check");
            W.exec("ALTER TABLE vpn_devices ADD CONSTRAINT vpn_devices_device_type_check "
                   "CHECK (device_type IN ('desktop', 'mobile', 'mobile_web'))");
            W.exec("ALTER TABLE vpn_devices ADD COLUMN IF NOT EXISTS os_description VARCHAR(255) NOT NULL DEFAULT 'Unknown OS'");
            W.exec("ALTER TABLE vpn_devices ADD COLUMN IF NOT EXISTS architecture VARCHAR(32) NOT NULL DEFAULT 'X64'");
            W.exec("ALTER TABLE vpn_devices ADD COLUMN IF NOT EXISTS daemon_version VARCHAR(32) NOT NULL DEFAULT '1.2.0'");
            W.exec("ALTER TABLE vpn_devices ADD COLUMN IF NOT EXISTS uptime_ms BIGINT NOT NULL DEFAULT 0");
            W.exec("ALTER TABLE vpn_devices ADD COLUMN IF NOT EXISTS last_heartbeat TIMESTAMP WITH TIME ZONE");
            W.exec("ALTER TABLE vpn_devices ADD COLUMN IF NOT EXISTS last_e2ee_status VARCHAR(160) NOT NULL DEFAULT 'Ready'");

            W.exec(
                "CREATE TABLE IF NOT EXISTS user_devices ("
                "user_id UUID NOT NULL REFERENCES users(user_id) ON DELETE CASCADE, "
                "device_id UUID NOT NULL REFERENCES vpn_devices(device_id) ON DELETE CASCADE, "
                "enrolled_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(), "
                "PRIMARY KEY (user_id, device_id))"
            );

            W.exec(
                "CREATE TABLE IF NOT EXISTS mobile_enrolments ("
                "enrolment_id UUID PRIMARY KEY DEFAULT gen_random_uuid(), "
                "token_sha256 CHAR(64) NOT NULL UNIQUE, "
                "user_id UUID NOT NULL REFERENCES users(user_id) ON DELETE CASCADE, "
                "device_id UUID NOT NULL REFERENCES vpn_devices(device_id) ON DELETE CASCADE, "
                "expected_vpn_ip VARCHAR(20) NOT NULL, "
                "target_platform VARCHAR(16) NOT NULL CHECK (target_platform IN ('ios', 'android')), "
                "payload_b64 TEXT NOT NULL, "
                "ca_der_b64 TEXT NOT NULL, "
                "expires_at TIMESTAMP WITH TIME ZONE NOT NULL, "
                "consumed_at TIMESTAMP WITH TIME ZONE, "
                "created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW())"
            );

            // 4. Statutory Digital Warrant Pipeline (Upgraded with Subject Tenancy & Scope)
            W.exec(
                "CREATE TABLE IF NOT EXISTS warrant_authorisations ("
                "warrant_id UUID PRIMARY KEY DEFAULT gen_random_uuid(), "
                "warrant_reference VARCHAR(120) NOT NULL UNIQUE, "
                "issuing_authority VARCHAR(200) NOT NULL, "
                "document_sha256 CHAR(64) NOT NULL, "
                "target_user_id UUID NOT NULL REFERENCES users(user_id) ON DELETE RESTRICT, "
                "subject_tenancy_id VARCHAR(64) NOT NULL DEFAULT 'root' REFERENCES tenancies(tenancy_id) ON DELETE RESTRICT, "
                "subject_resource_scope VARCHAR(120) NOT NULL DEFAULT '*', "
                "allowed_route_prefix VARCHAR(120) NOT NULL, "
                "authorised_by_user_id UUID NOT NULL REFERENCES users(user_id) ON DELETE RESTRICT, "
                "valid_from TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(), "
                "valid_until TIMESTAMP WITH TIME ZONE NOT NULL, "
                "is_revoked BOOLEAN NOT NULL DEFAULT FALSE, "
                "created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(), "
                "CHECK (valid_until > valid_from))"
            );
            W.exec("ALTER TABLE warrant_authorisations ADD COLUMN IF NOT EXISTS "
                   "subject_tenancy_id VARCHAR(64) NOT NULL DEFAULT 'root' REFERENCES tenancies(tenancy_id) ON DELETE RESTRICT");
            W.exec("ALTER TABLE warrant_authorisations ADD COLUMN IF NOT EXISTS "
                   "subject_resource_scope VARCHAR(120) NOT NULL DEFAULT '*'");

            // 5. Hash-Chained Security Audit Ledger
            W.exec(
                "CREATE TABLE IF NOT EXISTS security_audit_log ("
                "audit_id BIGSERIAL PRIMARY KEY, "
                "event_time TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(), "
                "event_category VARCHAR(64) NOT NULL, "
                "actor_username VARCHAR(100), "
                "actor_tenancy_id VARCHAR(64), "
                "device_cert_sha256 VARCHAR(64), "
                "route_path TEXT, "
                "warrant_reference VARCHAR(120), "
                "detail TEXT NOT NULL, "
                "prev_hash CHAR(64) NOT NULL, "
                "entry_hash CHAR(64) NOT NULL)"
            );
            W.exec("ALTER TABLE security_audit_log ADD COLUMN IF NOT EXISTS actor_tenancy_id VARCHAR(64)");

            W.exec("CREATE INDEX IF NOT EXISTS idx_tenancies_parent ON tenancies(parent_tenancy_id)");
            W.exec("CREATE INDEX IF NOT EXISTS idx_users_tenancy ON users(tenancy_id)");
            W.exec("CREATE INDEX IF NOT EXISTS idx_audit_tenancy ON security_audit_log(actor_tenancy_id, audit_id DESC)");

            pqxx::result res = W.exec("SELECT COUNT(*) FROM users");
            const int total_users = res.empty() ? 0 : res[0][0].as< int >();
            W.commit();

            CTS_LOG_INFO("CTS-DB", "Multi-tenant PostgreSQL schema verified and stabilised (users=" +
                                   std::to_string(total_users) + ").");
            return total_users;
        } catch (const std::exception& e) {
            --retries;
            CTS_LOG_WARN("CTS-DB", std::string("Waiting for PostgreSQL readiness (") +
                                   std::to_string(retries) + " attempts remaining): " + e.what());
            std::this_thread::sleep_for(std::chrono::seconds(cfg.db_boot_retry_delay_sec));
        }
    }

    CTS_LOG_FATAL("CTS-DB", "PostgreSQL failed to stabilise within configured boot window.");
    return -1;
}
// ==============================================================================
// [LANDMARK END: SECTION_DB_BOOT_AND_MIGRATION]
// ==============================================================================

// ==============================================================================
// [LANDMARK START: SECTION_DB_ONBOARDING_ALLOCATION_GATE]
// ==============================================================================
bool is_master_admin_present() {
    try {
        pqxx::connection conn(get_engine_config().db_conn_string);
        pqxx::nontransaction N(conn);
        pqxx::result res = N.exec(
            "SELECT COUNT(*) FROM users WHERE role = 'Administrator' AND tenancy_id = 'root' AND is_active = TRUE"
        );
        return !res.empty() && res[0][0].as< int >() > 0;
    } catch (const std::exception& e) {
        CTS_LOG_ERROR("CTS-DB", std::string("is_master_admin_present() SQL error (failing closed): ") + e.what());
        return true;
    }
}

bool has_pending_user_onboarding_allocation() {
    CTS_DEBUG_TRACE("CTS-DB", "Checking PostgreSQL for active unconsumed .cai user allocations...");
    try {
        pqxx::connection conn(get_engine_config().db_conn_string);
        pqxx::nontransaction N(conn);
        pqxx::result res = N.exec(
            "SELECT EXISTS ("
            "    SELECT 1 FROM users u "
            "    JOIN tenancies t ON t.tenancy_id = u.tenancy_id "
            "    LEFT JOIN tenancies pt ON pt.tenancy_id = t.parent_tenancy_id "
            "    WHERE u.is_active = TRUE "
            "      AND t.is_active = TRUE "
            "      AND (pt.tenancy_id IS NULL OR pt.is_active = TRUE) "
            "      AND u.temp_vpn_ip_address IS NOT NULL "
            "      AND u.temp_mtls_fingerprint IS NOT NULL "
            "      AND u.provisioning_expiry IS NOT NULL "
            "      AND u.provisioning_expiry >= NOW() "
            "      AND (u.scrape_locked_until IS NULL OR u.scrape_locked_until < NOW())"
            ")"
        );
        const bool has_open = !res.empty() && res[0][0].as< bool >();
        CTS_DEBUG_TRACE("CTS-DB", std::string("Pending .cai allocation gate status: ") +
                                  (has_open ? "OPEN" : "LOCKED"));
        return has_open;
    } catch (const std::exception& e) {
        CTS_LOG_ERROR("CTS-DB", std::string("has_pending_user_onboarding_allocation() SQL error (failing closed): ") + e.what());
        return false;
    }
}
// ==============================================================================
// [LANDMARK END: SECTION_DB_ONBOARDING_ALLOCATION_GATE]
// ==============================================================================

// ==============================================================================
// WIREGUARD AF_UNIX GUARDIAN SYNCHRONISATION (TENANCY-SUSPENSION AWARE)
// ==============================================================================
bool sync_wireguard_conf() {
    std::lock_guard< std::mutex > lock(g_wg_sync_mutex);
    CTS_DEBUG_TRACE("CTS-DB", "Building WireGuard active peer manifest from PostgreSQL...");

    try {
        pqxx::connection conn(get_engine_config().db_conn_string);
        pqxx::work W(conn);

        W.exec(
            "UPDATE users SET temp_vpn_public_key = NULL, temp_vpn_ip_address = NULL, "
            "temp_mtls_fingerprint = NULL, provisioning_token = NULL, provisioning_expiry = NULL "
            "WHERE provisioning_expiry IS NOT NULL AND provisioning_expiry < NOW()"
        );

        std::vector< WgPeerManifestEntry > manifest;
        std::unordered_set< std::string > seen_pubkeys;
        std::unordered_set< std::string > seen_ips;

        pqxx::result jail_res = W.exec(
            "SELECT u.username, u.temp_vpn_public_key, u.temp_vpn_ip_address "
            "FROM users u "
            "JOIN tenancies t ON t.tenancy_id = u.tenancy_id "
            "LEFT JOIN tenancies pt ON pt.tenancy_id = t.parent_tenancy_id "
            "WHERE u.is_active = TRUE "
            "  AND t.is_active = TRUE "
            "  AND (pt.tenancy_id IS NULL OR pt.is_active = TRUE) "
            "  AND (u.scrape_locked_until IS NULL OR u.scrape_locked_until < NOW()) "
            "  AND u.temp_vpn_public_key IS NOT NULL "
            "  AND u.temp_vpn_ip_address IS NOT NULL "
            "  AND (u.provisioning_expiry IS NULL OR u.provisioning_expiry >= NOW()) "
            "ORDER BY u.username ASC"
        );

        for (const auto& row : jail_res) {
            const std::string pub = row["temp_vpn_public_key"].c_str();
            const std::string cidr = std::string(row["temp_vpn_ip_address"].c_str()) + "/32";
            if (seen_pubkeys.insert(pub).second && seen_ips.insert(cidr).second) {
                manifest.push_back(WgPeerManifestEntry{
                    make_guardian_label("jail_", row["username"].c_str()),
                    pub,
                    cidr
                });
            }
        }

        pqxx::result dev_res = W.exec(
            "SELECT d.machine_name, d.vpn_public_key, d.vpn_ip_address "
            "FROM vpn_devices d "
            "WHERE d.is_active = TRUE "
            "  AND d.mtls_expires_at > NOW() "
            "  AND EXISTS ("
            "      SELECT 1 FROM user_devices ud "
            "      JOIN users u ON u.user_id = ud.user_id "
            "      JOIN tenancies t ON t.tenancy_id = u.tenancy_id "
            "      LEFT JOIN tenancies pt ON pt.tenancy_id = t.parent_tenancy_id "
            "      WHERE ud.device_id = d.device_id "
            "        AND u.is_active = TRUE "
            "        AND t.is_active = TRUE "
            "        AND (pt.tenancy_id IS NULL OR pt.is_active = TRUE) "
            "        AND (u.scrape_locked_until IS NULL OR u.scrape_locked_until < NOW())"
            "  ) "
            "ORDER BY d.created_at ASC"
        );

        for (const auto& row : dev_res) {
            const std::string pub = row["vpn_public_key"].c_str();
            const std::string cidr = std::string(row["vpn_ip_address"].c_str()) + "/32";
            if (seen_pubkeys.insert(pub).second && seen_ips.insert(cidr).second) {
                manifest.push_back(WgPeerManifestEntry{
                    make_guardian_label("dev_", row["machine_name"].c_str()),
                    pub,
                    cidr
                });
            }
        }

        W.commit();

        const bool synced = sync_wireguard_via_guardian(manifest);
        if (synced) {
            CTS_LOG_INFO("CTS-DB", "WireGuard peer manifest synchronised via AF_UNIX Guardian (active peers=" +
                                   std::to_string(manifest.size()) + ").");
        }
        return synced;
    } catch (const std::exception& e) {
        CTS_LOG_ERROR("CTS-DB", std::string("sync_wireguard_conf() failed: ") + e.what());
        return false;
    }
}

// ==============================================================================
// TAMPER-EVIDENT SHA-256 HASH-CHAINED SECURITY AUDIT LEDGER (TENANCY-SCOPED VIEW)
// ==============================================================================
bool append_security_audit_log(std::string_view event_category,
                               std::string_view actor_username,
                               std::string_view device_cert_sha256,
                               std::string_view route_path,
                               std::string_view warrant_reference,
                               std::string_view detail,
                               std::string_view actor_tenancy_id) {
    try {
        pqxx::connection conn(get_engine_config().db_conn_string);
        pqxx::work W(conn);
        append_audit_in_tx(W, event_category, actor_username, device_cert_sha256,
                           route_path, warrant_reference, detail, actor_tenancy_id);
        W.commit();
        return true;
    } catch (const std::exception& e) {
        CTS_LOG_ERROR("CTS-DB", std::string("append_security_audit_log() failed: ") + e.what());
        return false;
    }
}

std::string get_scoped_security_audit_log_json(const CallerIdentityScope& caller, int limit) {
    const int clamped_limit = (limit < 1) ? 50 : ((limit > 1000) ? 1000 : limit);
    try {
        pqxx::connection conn(get_engine_config().db_conn_string);
        pqxx::nontransaction N(conn);

        pqxx::result res;
        if (caller.is_server_owner ||
            ((caller.role == "Administrator" || caller.role == "Auditor") && caller.tenancy_id == "root")) {
            // Root plane sees infrastructure, root-tenancy, and statutory warrant events
            // without exposing internal operator activity inside sealed Firm/Client tenancies
            res = N.exec_params(
                "SELECT audit_id, event_time, event_category, actor_username, actor_tenancy_id, "
                "       device_cert_sha256, route_path, warrant_reference, detail, prev_hash, entry_hash "
                "FROM security_audit_log "
                "WHERE actor_tenancy_id IS NULL "
                "   OR actor_tenancy_id = 'root' "
                "   OR warrant_reference IS NOT NULL "
                "   OR event_category LIKE 'TENANCY_%' "
                "   OR event_category LIKE 'WARRANT_%' "
                "   OR event_category LIKE 'APP_CONTAINER_%' "
                "ORDER BY audit_id DESC LIMIT $1",
                clamped_limit
            );
        } else if (caller.tenancy_tier == "FIRM") {
            res = N.exec_params(
                "SELECT audit_id, event_time, event_category, actor_username, actor_tenancy_id, "
                "       device_cert_sha256, route_path, warrant_reference, detail, prev_hash, entry_hash "
                "FROM security_audit_log "
                "WHERE (actor_tenancy_id = $1 OR actor_tenancy_id IN ("
                "           SELECT tenancy_id FROM tenancies WHERE parent_tenancy_id = $1"
                "       )) "
                "  AND warrant_reference IS NULL "
                "  AND event_category NOT LIKE 'WARRANT_%' "
                "ORDER BY audit_id DESC LIMIT $2",
                caller.tenancy_id, clamped_limit
            );
        } else {
            res = N.exec_params(
                "SELECT audit_id, event_time, event_category, actor_username, actor_tenancy_id, "
                "       device_cert_sha256, route_path, warrant_reference, detail, prev_hash, entry_hash "
                "FROM security_audit_log "
                "WHERE actor_tenancy_id = $1 "
                "  AND warrant_reference IS NULL "
                "  AND event_category NOT LIKE 'WARRANT_%' "
                "ORDER BY audit_id DESC LIMIT $2",
                caller.tenancy_id, clamped_limit
            );
        }

        nlohmann::json arr = nlohmann::json::array();
        for (const auto& row : res) {
            nlohmann::json item;
            item["audit_id"]           = row["audit_id"].as< int64_t >();
            item["event_time"]         = row["event_time"].c_str();
            item["event_category"]     = row["event_category"].c_str();
            item["actor_username"]     = row["actor_username"].is_null() ? nlohmann::json(nullptr) : nlohmann::json(row["actor_username"].c_str());
            item["actor_tenancy_id"]   = row["actor_tenancy_id"].is_null() ? nlohmann::json("root") : nlohmann::json(row["actor_tenancy_id"].c_str());
            item["device_cert_sha256"] = row["device_cert_sha256"].is_null() ? nlohmann::json(nullptr) : nlohmann::json(row["device_cert_sha256"].c_str());
            item["route_path"]         = row["route_path"].is_null() ? nlohmann::json(nullptr) : nlohmann::json(row["route_path"].c_str());
            item["warrant_reference"]  = row["warrant_reference"].is_null() ? nlohmann::json(nullptr) : nlohmann::json(row["warrant_reference"].c_str());
            item["detail"]             = row["detail"].c_str();
            item["prev_hash"]          = row["prev_hash"].c_str();
            item["entry_hash"]         = row["entry_hash"].c_str();
            arr.push_back(std::move(item));
        }
        return arr.dump();
    } catch (const std::exception& e) {
        CTS_LOG_ERROR("CTS-DB", std::string("get_scoped_security_audit_log_json() failed: ") + e.what());
        return "[]";
    }
}

// ==============================================================================
// mTLS PEER CERTIFICATE VERIFICATION
// ==============================================================================
MtlsPeerContext verify_mtls_peer_certificate(std::string_view cert_sha256_hex,
                                             bool allow_jail_bootstrap) {
    MtlsPeerContext ctx{};
    if (!Validate::is_valid_sha256_hex(cert_sha256_hex)) {
        ctx.rejection_reason = "Peer mTLS certificate fingerprint failed CWE-20 SHA-256 format check";
        return ctx;
    }

    try {
        pqxx::connection conn(get_engine_config().db_conn_string);
        pqxx::nontransaction N(conn);

        pqxx::result dev_res = N.exec_params(
            "SELECT device_id, machine_name, device_type, vpn_ip_address "
            "FROM vpn_devices "
            "WHERE mtls_cert_sha256 = $1 AND is_active = TRUE AND mtls_expires_at > NOW()",
            std::string(cert_sha256_hex)
        );

        if (!dev_res.empty()) {
            ctx.verified          = true;
            ctx.is_jail_bootstrap = false;
            ctx.device_id         = dev_res[0]["device_id"].c_str();
            ctx.machine_name      = dev_res[0]["machine_name"].c_str();
            ctx.device_type       = dev_res[0]["device_type"].c_str();
            ctx.vpn_ip_address    = dev_res[0]["vpn_ip_address"].c_str();
            return ctx;
        }

        if (allow_jail_bootstrap) {
            pqxx::result jail_res = N.exec_params(
                "SELECT u.user_id, u.temp_vpn_ip_address "
                "FROM users u "
                "JOIN tenancies t ON t.tenancy_id = u.tenancy_id "
                "LEFT JOIN tenancies pt ON pt.tenancy_id = t.parent_tenancy_id "
                "WHERE u.temp_mtls_fingerprint = $1 "
                "  AND u.is_active = TRUE "
                "  AND t.is_active = TRUE "
                "  AND (pt.tenancy_id IS NULL OR pt.is_active = TRUE) "
                "  AND (u.scrape_locked_until IS NULL OR u.scrape_locked_until < NOW()) "
                "  AND (u.provisioning_expiry IS NULL OR u.provisioning_expiry >= NOW())",
                std::string(cert_sha256_hex)
            );

            if (!jail_res.empty()) {
                ctx.verified          = true;
                ctx.is_jail_bootstrap = true;
                ctx.jail_user_id      = jail_res[0]["user_id"].c_str();
                ctx.vpn_ip_address    = jail_res[0]["temp_vpn_ip_address"].is_null()
                                            ? ""
                                            : jail_res[0]["temp_vpn_ip_address"].c_str();
                return ctx;
            }
        }

        ctx.rejection_reason = "Peer mTLS certificate is unrecognised, revoked, or expired";
    return ctx;
} catch (const std::exception& e) {
    CTS_LOG_ERROR("CTS-DB", std::string("verify_mtls_peer_certificate() SQL error: ") + e.what());
    ctx.rejection_reason = "Database verification error";
    return ctx;
}
}

MachineMtlsScope resolve_machine_mtls_scope(std::string_view cert_sha256_hex) {
    MachineMtlsScope out{};
    if (!Validate::is_valid_sha256_hex(cert_sha256_hex)) {
        return out;
    }

    try {
        pqxx::connection conn(get_engine_config().db_conn_string);
        pqxx::nontransaction N(conn);

        pqxx::result r = N.exec_params(
            "SELECT d.device_id::text, d.machine_name, d.device_type, d.vpn_ip_address, u.tenancy_id "
            "FROM vpn_devices d "
            "JOIN user_devices ud ON ud.device_id = d.device_id "
            "JOIN users u ON u.user_id = ud.user_id "
            "JOIN tenancies t ON t.tenancy_id = u.tenancy_id "
            "LEFT JOIN tenancies pt ON pt.tenancy_id = t.parent_tenancy_id "
            "WHERE LOWER(d.mtls_cert_sha256) = LOWER($1) "
            "  AND d.is_active = TRUE "
            "  AND d.mtls_expires_at > NOW() "
            "  AND u.is_active = TRUE "
            "  AND t.is_active = TRUE "
            "  AND (pt.tenancy_id IS NULL OR pt.is_active = TRUE) "
            "ORDER BY ud.enrolled_at ASC LIMIT 1",
            std::string(cert_sha256_hex)
        );

        if (!r.empty()) {
            out.valid          = true;
            out.device_id      = r[0][0].c_str();
            out.machine_name   = r[0][1].c_str();
            out.device_type    = r[0][2].c_str();
            out.vpn_ip_address = r[0][3].c_str();
            out.tenancy_id     = r[0][4].c_str();
        }
        return out;
    } catch (const std::exception& e) {
        CTS_LOG_ERROR("CTS-DB", std::string("resolve_machine_mtls_scope() SQL error: ") + e.what());
        return out;
    }
}

bool record_endpoint_heartbeat(
    std::string_view device_id,
    std::string_view machine_name,
    std::string_view os_description,
    std::string_view architecture,
    std::string_view daemon_version,
    int64_t uptime_ms)
{
    if (!Validate::is_valid_uuid(device_id)) {
        return false;
    }
    try {
        pqxx::connection conn(get_engine_config().db_conn_string);
        pqxx::work W(conn);
        W.exec_params(
            "UPDATE vpn_devices SET "
            "  machine_name = CASE WHEN $2 <> '' THEN $2 ELSE machine_name END, "
            "  os_description = $3, "
            "  architecture = $4, "
            "  daemon_version = $5, "
            "  uptime_ms = $6, "
            "  last_heartbeat = NOW(), "
            "  updated_at = NOW() "
            "WHERE device_id = $1::uuid AND is_active = TRUE",
            std::string(device_id),
            std::string(machine_name),
            std::string(os_description),
            std::string(architecture),
            std::string(daemon_version),
            uptime_ms
        );
        W.commit();
        return true;
    } catch (const std::exception& e) {
        CTS_LOG_ERROR("CTS-DB", std::string("record_endpoint_heartbeat() failed: ") + e.what());
        return false;
    }
}

bool can_caller_access_device(
    const CallerIdentityScope& caller,
    std::string_view target_device_id,
    std::string& out_device_tenancy_id,
    std::string& out_machine_name)
{
    out_device_tenancy_id.clear();
    out_machine_name.clear();
    if (!Validate::is_valid_uuid(target_device_id)) {
        return false;
    }

    try {
        pqxx::connection conn(get_engine_config().db_conn_string);
        pqxx::nontransaction N(conn);
        pqxx::result r;

        if (caller.is_server_owner || (caller.role == "Administrator" && caller.tenancy_id == "root")) {
            r = N.exec_params(
                "SELECT d.machine_name, COALESCE(MIN(u.tenancy_id), 'root') AS dev_tenancy "
                "FROM vpn_devices d "
                "LEFT JOIN user_devices ud ON ud.device_id = d.device_id "
                "LEFT JOIN users u ON u.user_id = ud.user_id "
                "WHERE d.device_id = $1::uuid AND d.is_active = TRUE "
                "  AND (EXISTS (SELECT 1 FROM user_devices ud2 JOIN users u2 ON u2.user_id = ud2.user_id "
                "               WHERE ud2.device_id = d.device_id AND u2.tenancy_id = 'root') "
                "       OR NOT EXISTS (SELECT 1 FROM user_devices ud3 WHERE ud3.device_id = d.device_id)) "
                "GROUP BY d.device_id",
                std::string(target_device_id)
            );
        } else if (caller.tenancy_tier == "FIRM") {
            r = N.exec_params(
                "SELECT d.machine_name, MIN(u.tenancy_id) AS dev_tenancy "
                "FROM vpn_devices d "
                "JOIN user_devices ud ON ud.device_id = d.device_id "
                "JOIN users u ON u.user_id = ud.user_id "
                "JOIN tenancies t ON t.tenancy_id = u.tenancy_id "
                "WHERE d.device_id = $1::uuid AND d.is_active = TRUE "
                "  AND (u.tenancy_id = $2 OR t.parent_tenancy_id = $2) "
                "GROUP BY d.device_id",
                std::string(target_device_id),
                caller.tenancy_id
            );
        } else {
            r = N.exec_params(
                "SELECT d.machine_name, MIN(u.tenancy_id) AS dev_tenancy "
                "FROM vpn_devices d "
                "JOIN user_devices ud ON ud.device_id = d.device_id "
                "JOIN users u ON u.user_id = ud.user_id "
                "WHERE d.device_id = $1::uuid AND d.is_active = TRUE "
                "  AND u.tenancy_id = $2 "
                "GROUP BY d.device_id",
                std::string(target_device_id),
                caller.tenancy_id
            );
        }

        if (r.empty()) {
            return false;
        }

        out_machine_name      = r[0]["machine_name"].c_str();
        out_device_tenancy_id = r[0]["dev_tenancy"].c_str();
        return true;
    } catch (const std::exception& e) {
        CTS_LOG_ERROR("CTS-DB", std::string("can_caller_access_device() failed: ") + e.what());
        return false;
    }
}

bool update_endpoint_e2ee_status(
    const CallerIdentityScope& caller,
    std::string_view target_device_id,
    std::string_view summary)
{
    std::string dev_tenancy;
    std::string dev_name;
    if (!can_caller_access_device(caller, target_device_id, dev_tenancy, dev_name)) {
        return false;
    }

    try {
        pqxx::connection conn(get_engine_config().db_conn_string);
        pqxx::work W(conn);
        W.exec_params(
            "UPDATE vpn_devices SET last_e2ee_status = $2, updated_at = NOW() WHERE device_id = $1::uuid",
            std::string(target_device_id),
            std::string(summary)
        );
        W.commit();
        return true;
    } catch (const std::exception& e) {
        CTS_LOG_ERROR("CTS-DB", std::string("update_endpoint_e2ee_status() failed: ") + e.what());
        return false;
    }
}

std::string get_scoped_endpoints_telemetry_json(
    const CallerIdentityScope& caller,
    std::string_view warrant_tenancy_override)
{
    try {
        pqxx::connection conn(get_engine_config().db_conn_string);
        pqxx::nontransaction N(conn);
        pqxx::result res;

        const std::string select_cols =
            "SELECT d.device_id::text, d.machine_name, COALESCE(d.group_name, 'Unassigned') AS group_name, "
            "       d.device_type, d.vpn_ip_address, "
            "       d.mtls_cert_sha256, d.os_description, d.architecture, d.daemon_version, "
            "       d.uptime_ms, d.is_active, "
            "       (d.last_heartbeat IS NOT NULL AND d.last_heartbeat > NOW() - INTERVAL '95 seconds') AS recent_hb, "
            "       COALESCE(to_char(d.last_heartbeat AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"'), "
            "                to_char(d.updated_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"')) AS last_hb_utc, "
            "       COALESCE(d.last_e2ee_status, 'Ready') AS last_e2ee_status, ";

        if (!warrant_tenancy_override.empty() && Validate::is_valid_tenancy_id(warrant_tenancy_override)) {
            res = N.exec_params(
                select_cols +
                "       $1::text AS owning_tenancy "
                "FROM vpn_devices d "
                "JOIN user_devices ud ON ud.device_id = d.device_id "
                "JOIN users u ON u.user_id = ud.user_id "
                "WHERE d.device_type <> 'mobile_web' AND u.tenancy_id = $1 "
                "GROUP BY d.device_id ORDER BY d.machine_name ASC",
                std::string(warrant_tenancy_override)
            );
        } else if (caller.is_server_owner || (caller.role == "Administrator" && caller.tenancy_id == "root")) {
            res = N.exec(
                select_cols +
                "       'root'::text AS owning_tenancy "
                "FROM vpn_devices d "
                "LEFT JOIN user_devices ud ON ud.device_id = d.device_id "
                "LEFT JOIN users u ON u.user_id = ud.user_id "
                "WHERE d.device_type <> 'mobile_web' "
                "  AND (EXISTS (SELECT 1 FROM user_devices ud2 JOIN users u2 ON u2.user_id = ud2.user_id "
                "               WHERE ud2.device_id = d.device_id AND u2.tenancy_id = 'root') "
                "       OR NOT EXISTS (SELECT 1 FROM user_devices ud3 WHERE ud3.device_id = d.device_id)) "
                "GROUP BY d.device_id ORDER BY d.machine_name ASC"
            );
        } else if (caller.tenancy_tier == "FIRM") {
            res = N.exec_params(
                select_cols +
                "       MIN(u.tenancy_id) AS owning_tenancy "
                "FROM vpn_devices d "
                "JOIN user_devices ud ON ud.device_id = d.device_id "
                "JOIN users u ON u.user_id = ud.user_id "
                "JOIN tenancies t ON t.tenancy_id = u.tenancy_id "
                "WHERE d.device_type <> 'mobile_web' "
                "  AND (u.tenancy_id = $1 OR t.parent_tenancy_id = $1) "
                "GROUP BY d.device_id ORDER BY d.machine_name ASC",
                caller.tenancy_id
            );
        } else {
            res = N.exec_params(
                select_cols +
                "       $1::text AS owning_tenancy "
                "FROM vpn_devices d "
                "JOIN user_devices ud ON ud.device_id = d.device_id "
                "JOIN users u ON u.user_id = ud.user_id "
                "WHERE d.device_type <> 'mobile_web' AND u.tenancy_id = $1 "
                "GROUP BY d.device_id ORDER BY d.machine_name ASC",
                caller.tenancy_id
            );
        }

        nlohmann::json arr = nlohmann::json::array();
        for (const auto& row : res) {
            arr.push_back({
                {"device_id",           row["device_id"].c_str()},
                {"tenancy_id",          row["owning_tenancy"].c_str()},
                {"machine_name",        row["machine_name"].c_str()},
                {"group_name",          row["group_name"].c_str()},
                {"device_type",         row["device_type"].c_str()},
                {"vpn_ip_address",      row["vpn_ip_address"].c_str()},
                {"pinned_ca_sha256",    row["mtls_cert_sha256"].c_str()},
                {"os_description",      row["os_description"].c_str()},
                {"architecture",        row["architecture"].c_str()},
                {"daemon_version",      row["daemon_version"].c_str()},
                {"uptime_ms",           row["uptime_ms"].as<int64_t>()},
                {"is_active",           row["is_active"].as<bool>()},
                {"recent_heartbeat",    row["recent_hb"].as<bool>()},
                {"last_heartbeat",      row["last_hb_utc"].c_str()},
                {"last_e2ee_status",    row["last_e2ee_status"].c_str()}
            });
        }
        return arr.dump();
    } catch (const std::exception& e) {
        CTS_LOG_ERROR("CTS-DB", std::string("get_scoped_endpoints_telemetry_json() failed: ") + e.what());
        return "[]";
    }
}

// ==============================================================================
// [LANDMARK START: SECTION_DB_SOVEREIGN_MULTITENANCY_IMPL]
// SOVEREIGN MULTI-TENANCY ADMINISTRATION & SERVER-OWNER BLINDNESS
// ==============================================================================
std::string get_scoped_tenancies_json(const CallerIdentityScope& caller) {
    CTS_DEBUG_TRACE("CTS-DB-TENANCY", "Listing scoped tenancies for caller=" + caller.username +
                                      " tenancy=" + caller.tenancy_id + " role=" + caller.role);
    try {
        pqxx::connection conn(get_engine_config().db_conn_string);
        pqxx::nontransaction N(conn);

        pqxx::result res;
        if (caller.is_server_owner || (caller.role == "Administrator" && caller.tenancy_id == "root")) {
            res = N.exec(
                "SELECT t.tenancy_id, t.display_name, t.tenancy_tier, "
                "       COALESCE(t.parent_tenancy_id, '') AS parent_id, "
                "       t.is_active, t.created_at, "
                "       (SELECT COUNT(*) FROM users u WHERE u.tenancy_id = t.tenancy_id) AS direct_seats, "
                "       (SELECT COUNT(*) FROM tenancies c WHERE c.parent_tenancy_id = t.tenancy_id) AS sub_tenancies, "
                "       (SELECT COUNT(*) FROM user_devices ud "
                "        JOIN users u2 ON u2.user_id = ud.user_id "
                "        LEFT JOIN tenancies ct ON ct.tenancy_id = u2.tenancy_id "
                "        WHERE u2.tenancy_id = t.tenancy_id OR ct.parent_tenancy_id = t.tenancy_id) AS enrolled_devices, "
                "       (SELECT EXISTS ("
                "           SELECT 1 FROM users u3 "
                "           WHERE u3.tenancy_id = t.tenancy_id "
                "             AND u3.is_active = TRUE "
                "             AND u3.temp_mtls_fingerprint IS NOT NULL "
                "             AND (u3.provisioning_expiry IS NULL OR u3.provisioning_expiry >= NOW())"
                "       )) AS has_active_cai "
                "FROM tenancies t "
                "WHERE t.parent_tenancy_id IS NULL "
                "ORDER BY (t.tenancy_id = 'root') DESC, t.display_name ASC"
            );
        } else if (caller.tenancy_tier == "FIRM") {
            res = N.exec_params(
                "SELECT t.tenancy_id, t.display_name, t.tenancy_tier, "
                "       COALESCE(t.parent_tenancy_id, '') AS parent_id, "
                "       t.is_active, t.created_at, "
                "       (SELECT COUNT(*) FROM users u WHERE u.tenancy_id = t.tenancy_id) AS direct_seats, "
                "       (SELECT COUNT(*) FROM tenancies c WHERE c.parent_tenancy_id = t.tenancy_id) AS sub_tenancies, "
                "       (SELECT COUNT(*) FROM user_devices ud "
                "        JOIN users u2 ON u2.user_id = ud.user_id "
                "        LEFT JOIN tenancies ct ON ct.tenancy_id = u2.tenancy_id "
                "        WHERE u2.tenancy_id = t.tenancy_id OR ct.parent_tenancy_id = t.tenancy_id) AS enrolled_devices, "
                "       (SELECT EXISTS ("
                "           SELECT 1 FROM users u3 "
                "           WHERE u3.tenancy_id = t.tenancy_id "
                "             AND u3.is_active = TRUE "
                "             AND u3.temp_mtls_fingerprint IS NOT NULL "
                "             AND (u3.provisioning_expiry IS NULL OR u3.provisioning_expiry >= NOW())"
                "       )) AS has_active_cai "
                "FROM tenancies t "
                "WHERE t.tenancy_id = $1 OR t.parent_tenancy_id = $1 "
                "ORDER BY (t.tenancy_id = $1) DESC, t.display_name ASC",
                caller.tenancy_id
            );
        } else {
            res = N.exec_params(
                "SELECT t.tenancy_id, t.display_name, t.tenancy_tier, "
                "       COALESCE(t.parent_tenancy_id, '') AS parent_id, "
                "       t.is_active, t.created_at, "
                "       (SELECT COUNT(*) FROM users u WHERE u.tenancy_id = t.tenancy_id) AS direct_seats, "
                "       0::BIGINT AS sub_tenancies, "
                "       (SELECT COUNT(*) FROM user_devices ud "
                "        JOIN users u2 ON u2.user_id = ud.user_id "
                "        WHERE u2.tenancy_id = t.tenancy_id) AS enrolled_devices, "
                "       (SELECT EXISTS ("
                "           SELECT 1 FROM users u3 "
                "           WHERE u3.tenancy_id = t.tenancy_id "
                "             AND u3.is_active = TRUE "
                "             AND u3.temp_mtls_fingerprint IS NOT NULL "
                "             AND (u3.provisioning_expiry IS NULL OR u3.provisioning_expiry >= NOW())"
                "       )) AS has_active_cai "
                "FROM tenancies t WHERE t.tenancy_id = $1",
                caller.tenancy_id
            );
        }

        nlohmann::json arr = nlohmann::json::array();
        for (const auto& r : res) {
            const int64_t seats        = r["direct_seats"].as< int64_t >();
            const int64_t subs         = r["sub_tenancies"].as< int64_t >();
            const int64_t devs         = r["enrolled_devices"].as< int64_t >();
            const bool has_active_cai  = r["has_active_cai"].as< bool >();
            const std::string tid      = r["tenancy_id"].c_str();
            const std::string tier     = r["tenancy_tier"].c_str();

            std::string privacy_badge;
            if (tid == "root") {
                privacy_badge = "INFRASTRUCTURE";
            } else if (seats == 0) {
                privacy_badge = "UNCLAIMED";
            } else if (devs > 0 || subs > 0) {
                privacy_badge = "SEALED (DATA BLIND)";
            } else if (has_active_cai) {
                privacy_badge = "PENDING HANDOVER";
            } else {
                privacy_badge = "CAI EXPIRED (RE-ISSUE)";
            }

            arr.push_back({
                {"tenancy_id",        tid},
                {"display_name",      r["display_name"].c_str()},
                {"tenancy_tier",      tier},
                {"parent_tenancy_id", r["parent_id"].c_str()},
                {"seat_count",        seats},
                {"sub_tenancies",     subs},
                {"privacy_state",     privacy_badge},
                {"is_active",         r["is_active"].as< bool >()},
                {"created_at",        r["created_at"].c_str()}
            });
        }
        return arr.dump();
    } catch (const std::exception& e) {
        CTS_LOG_ERROR("CTS-DB-TENANCY", std::string("get_scoped_tenancies_json() failed: ") + e.what());
        return "[]";
    }
}

std::string get_provisionable_tenancy_options_json(const CallerIdentityScope& caller) {
    nlohmann::json opts = nlohmann::json::array();
    try {
        pqxx::connection conn(get_engine_config().db_conn_string);
        pqxx::nontransaction N(conn);

        pqxx::result res;
        if (caller.is_server_owner || (caller.role == "Administrator" && caller.tenancy_id == "root")) {
            // Server Owner can provision operators into 'root', or into a 0-seat unclaimed FIRM tenancy
            res = N.exec(
                "SELECT t.tenancy_id, t.display_name, t.tenancy_tier "
                "FROM tenancies t "
                "WHERE t.is_active = TRUE "
                "  AND (t.tenancy_id = 'root' OR ("
                "       t.tenancy_tier = 'FIRM' AND NOT EXISTS ("
                "           SELECT 1 FROM users u WHERE u.tenancy_id = t.tenancy_id"
                "       ))) "
                "ORDER BY (t.tenancy_id = 'root') DESC, t.display_name ASC"
            );
        } else if (caller.tenancy_tier == "FIRM") {
            res = N.exec_params(
                "SELECT tenancy_id, display_name, tenancy_tier "
                "FROM tenancies "
                "WHERE is_active = TRUE AND (tenancy_id = $1 OR parent_tenancy_id = $1) "
                "ORDER BY (tenancy_id = $1) DESC, display_name ASC",
                caller.tenancy_id
            );
        } else {
            res = N.exec_params(
                "SELECT tenancy_id, display_name, tenancy_tier "
                "FROM tenancies WHERE is_active = TRUE AND tenancy_id = $1",
                caller.tenancy_id
            );
        }

        for (const auto& r : res) {
            const std::string tid  = r["tenancy_id"].c_str();
            const std::string name = r["display_name"].c_str();
            const std::string tier = r["tenancy_tier"].c_str();
            opts.push_back({
                {"value", tid},
                {"label", name + " [" + tid + " | " + tier + "]"}
            });
        }
    } catch (const std::exception& e) {
        CTS_LOG_ERROR("CTS-DB-TENANCY", std::string("get_provisionable_tenancy_options_json() failed: ") + e.what());
    }
    return opts.dump();
}

std::string get_assignable_role_options_json(const CallerIdentityScope& caller) {
    nlohmann::json opts = nlohmann::json::array({
        {{"value", "User"},        {"label", "Standard User / Client"}},
        {{"value", "Operator"},    {"label", "Technical / Practice Operator"}},
        {{"value", "Auditor"},     {"label", "Read-Only Auditor"}},
        {{"value", "TenantAdmin"}, {"label", "Tenancy / Firm Owner (Scoped Admin)"}}
    });
    if (caller.is_server_owner || (caller.role == "Administrator" && caller.tenancy_id == "root")) {
        opts.push_back({{"value", "Administrator"}, {"label", "Root System Administrator"}});
    }
    return opts.dump();
}

bool create_tenancy(const CallerIdentityScope& caller,
                    std::string_view tenancy_id,
                    std::string_view display_name,
                    std::string& out_error) {
    if (!caller.is_admin_or_tenant_admin()) {
        out_error = "Tenancy management requires Server Owner or Firm Owner clearance";
        return false;
    }
    if (!Validate::is_valid_tenancy_id(tenancy_id) || tenancy_id == "root") {
        out_error = "tenancy_id must be 2..64 chars [A-Za-z0-9_-] and cannot be 'root'";
        return false;
    }
    if (!Validate::is_valid_full_name(display_name)) {
        out_error = "display_name failed CWE-20 allow-list validation";
        return false;
    }

    std::string assigned_tier;
    std::string assigned_parent;
    if (caller.is_server_owner || (caller.role == "Administrator" && caller.tenancy_id == "root")) {
        assigned_tier = "FIRM";
    } else if (caller.role == "TenantAdmin" && caller.tenancy_tier == "FIRM") {
        assigned_tier   = "CLIENT";
        assigned_parent = caller.tenancy_id;
    } else {
        out_error = "Client sub-tenancies cannot create nested child tenancies";
        return false;
    }

    try {
        pqxx::connection conn(get_engine_config().db_conn_string);
        pqxx::work W(conn);

        pqxx::result dup = W.exec_params(
            "SELECT 1 FROM tenancies WHERE tenancy_id = $1",
            std::string(tenancy_id)
        );
        if (!dup.empty()) {
            out_error = "A tenancy with that ID already exists";
            return false;
        }

        W.exec_params(
            "INSERT INTO tenancies (tenancy_id, display_name, tenancy_tier, parent_tenancy_id, is_active, created_by) "
            "VALUES ($1, $2, $3, NULLIF($4, ''), TRUE, $5)",
            std::string(tenancy_id),
            std::string(display_name),
            assigned_tier,
            assigned_parent,
            caller.username
        );

        append_audit_in_tx(
            W,
            "TENANCY_CREATED",
            caller.username,
            "",
            "/api/v1/tenancies",
            "",
            "Created " + assigned_tier + " tenancy '" + std::string(tenancy_id) + "'" +
            (assigned_parent.empty() ? "" : (" under firm '" + assigned_parent + "'")),
            caller.tenancy_id
        );

        W.commit();
        return true;
    } catch (const std::exception& e) {
        CTS_LOG_ERROR("CTS-DB-TENANCY", std::string("create_tenancy() failed: ") + e.what());
        out_error = "Database error creating tenancy";
        return false;
    }
}

ProvisionResult create_firm_tenancy_with_owner_cai(const CallerIdentityScope& caller,
                                                   std::string_view tenancy_id,
                                                   std::string_view display_name,
                                                   std::string_view owner_username,
                                                   std::string_view owner_full_name,
                                                   std::string_view owner_email,
                                                   std::string_view plain_secret) {
    ProvisionResult out{};
    const EngineConfig& cfg = get_engine_config();

    if (!caller.is_server_owner && !(caller.role == "Administrator" && caller.tenancy_id == "root")) {
        out.error_message = "Only the Root Server Owner can provision top-level Firm Tenancies";
        return out;
    }
    if (!Validate::is_valid_tenancy_id(tenancy_id) || tenancy_id == "root") {
        out.error_message = "tenancy_id must be 2..64 chars [A-Za-z0-9_-] and cannot be 'root'";
        return out;
    }
    if (!Validate::is_valid_full_name(display_name) ||
        !Validate::is_valid_username(owner_username) ||
        !Validate::is_valid_full_name(owner_full_name) ||
        !Validate::is_valid_email(owner_email) ||
        plain_secret.size() < 6 || plain_secret.size() > 128) {
        out.error_message = "Firm tenancy or owner identity fields failed CWE-20 validation";
        return out;
    }

    std::array< char, crypto_pwhash_STRBYTES > hashed_pw{};
    if (crypto_pwhash_str(hashed_pw.data(),
                          plain_secret.data(),
                          plain_secret.size(),
                          crypto_pwhash_OPSLIMIT_INTERACTIVE,
                          crypto_pwhash_MEMLIMIT_INTERACTIVE) != 0) {
        out.error_message = "Argon2id password hashing failed";
        return out;
    }
    const std::string pw_hash_str(hashed_pw.data());
    sodium_memzero(hashed_pw.data(), hashed_pw.size());

    try {
        pqxx::connection conn(cfg.db_conn_string);
        pqxx::work W(conn);

        pqxx::result dup_t = W.exec_params("SELECT 1 FROM tenancies WHERE tenancy_id = $1", std::string(tenancy_id));
        if (!dup_t.empty()) {
            out.error_message = "A tenancy with ID '" + std::string(tenancy_id) + "' already exists";
            return out;
        }

        std::string jail_ip;
        if (!allocate_next_subnet_ip_in_tx(W, cfg.vpn_jail_prefix, jail_ip)) {
            out.error_message = "Jail onboarding subnet IP pool exhausted";
            return out;
        }

        out.cai_token = generate_cai_onboarding_token(owner_username, plain_secret, jail_ip, true, "desktop");

        W.exec_params(
            "INSERT INTO tenancies (tenancy_id, display_name, tenancy_tier, parent_tenancy_id, owner_username, is_active, created_by) "
            "VALUES ($1, $2, 'FIRM', NULL, $3, TRUE, $4)",
            std::string(tenancy_id),
            std::string(display_name),
            std::string(owner_username),
            caller.username
        );

        pqxx::result ins = W.exec_params(
            "INSERT INTO users "
            "(username, full_name, email_address, role, tenancy_id, is_server_owner, password_hash, "
            " temp_vpn_public_key, temp_vpn_ip_address, temp_mtls_fingerprint, "
            " provisioning_expiry, must_change_password) "
            "VALUES ($1, $2, $3, 'TenantAdmin', $4, FALSE, $5, $6, $7, $8, "
            "        NOW() + make_interval(secs => $9), TRUE) "
            "RETURNING user_id",
            std::string(owner_username),
            std::string(owner_full_name),
            std::string(owner_email),
            std::string(tenancy_id),
            pw_hash_str,
            out.cai_token.public_key_b64,
            out.cai_token.assigned_ip,
            out.cai_token.jail_mtls_sha256,
            cfg.pki_jail_validity_sec
        );

        out.user_id    = ins[0][0].c_str();
        out.tenancy_id = std::string(tenancy_id);

        append_audit_in_tx(
            W,
            "TENANCY_FIRM_SEALED",
            caller.username,
            out.cai_token.jail_mtls_sha256,
            "/api/v1/tenancies/provision-firm",
            "",
            "Provisioned sealed FIRM tenancy '" + std::string(tenancy_id) +
            "' and initial TenantAdmin (@" + std::string(owner_username) + ")",
            caller.tenancy_id
        );

        W.commit();
        sync_wireguard_conf();

        out.success = true;
        return out;
    } catch (const std::exception& e) {
        CTS_LOG_ERROR("CTS-DB-TENANCY", std::string("create_firm_tenancy_with_owner_cai() failed: ") + e.what());
        out.error_message = "Database rejected firm provisioning (duplicate username, email, or tenancy_id)";
        return out;
    }
}

// [LANDMARK START: SECTION_DB_REISSUE_UNCLAIMED_FIRM_CAI_IMPL]
ReissueFirmCaiResult reissue_unclaimed_firm_owner_cai(const CallerIdentityScope& caller,
                                                      std::string_view target_tenancy_id,
                                                      std::string_view new_plain_secret) {
    ReissueFirmCaiResult out{};
    const EngineConfig& cfg = get_engine_config();

    CTS_DEBUG_TRACE("CTS-DB-TENANCY", "Entering reissue_unclaimed_firm_owner_cai() for tenancy=" +
                                      std::string(target_tenancy_id));

    if (!caller.is_server_owner && !(caller.role == "Administrator" && caller.tenancy_id == "root")) {
        out.error_message = "Only the Root Server Owner can re-issue an unclaimed Firm Tenancy .cai";
        return out;
    }
    if (!Validate::is_valid_tenancy_id(target_tenancy_id) || target_tenancy_id == "root") {
        out.error_message = "Cannot re-issue Firm Owner .cai on 'root' or invalid tenancy_id";
        return out;
    }
    if (new_plain_secret.size() < 6 || new_plain_secret.size() > 128) {
        out.error_message = "Onboarding secret outside permitted length bounds";
        return out;
    }

    std::array< char, crypto_pwhash_STRBYTES > hashed_pw{};
    if (crypto_pwhash_str(hashed_pw.data(),
                          new_plain_secret.data(),
                          new_plain_secret.size(),
                          crypto_pwhash_OPSLIMIT_INTERACTIVE,
                          crypto_pwhash_MEMLIMIT_INTERACTIVE) != 0) {
        out.error_message = "Argon2id password hashing failed";
        return out;
    }
    const std::string pw_hash_str(hashed_pw.data());
    sodium_memzero(hashed_pw.data(), hashed_pw.size());

    try {
        pqxx::connection conn(cfg.db_conn_string);
        pqxx::work W(conn);

        pqxx::result t_res = W.exec_params(
            "SELECT tenancy_tier, is_active FROM tenancies WHERE tenancy_id = $1 FOR UPDATE",
            std::string(target_tenancy_id)
        );
        if (t_res.empty()) {
            out.error_message = "Target firm tenancy not found";
            return out;
        }
        if (std::string_view(t_res[0]["tenancy_tier"].c_str()) != "FIRM") {
            out.error_message = "Only top-level FIRM tenancies support Server-Owner .cai re-issuance";
            return out;
        }
        if (!t_res[0]["is_active"].as< bool >()) {
            out.error_message = "Reactivate the suspended firm tenancy before re-issuing its .cai";
            return out;
        }

        // PRIVACY RATCHET: Block permanently once ANY hardware endpoint or sub-tenancy exists
        pqxx::result lock_chk = W.exec_params(
            "SELECT "
            "  (SELECT COUNT(*) FROM user_devices ud "
            "   JOIN users u ON u.user_id = ud.user_id "
            "   LEFT JOIN tenancies ct ON ct.tenancy_id = u.tenancy_id "
            "   WHERE u.tenancy_id = $1 OR ct.parent_tenancy_id = $1) AS dev_cnt, "
            "  (SELECT COUNT(*) FROM tenancies c WHERE c.parent_tenancy_id = $1) AS sub_cnt, "
            "  (SELECT COUNT(*) FROM users u2 WHERE u2.tenancy_id = $1) AS seat_cnt",
            std::string(target_tenancy_id)
        );

        const int64_t dev_cnt  = lock_chk[0]["dev_cnt"].as< int64_t >();
        const int64_t sub_cnt  = lock_chk[0]["sub_cnt"].as< int64_t >();
        const int64_t seat_cnt = lock_chk[0]["seat_cnt"].as< int64_t >();

        if (dev_cnt > 0 || sub_cnt > 0 || seat_cnt > 1) {
            out.error_message = "Privacy Lock: Firm Owner has already adopted an endpoint; tenancy is permanently sealed";
            return out;
        }
        if (seat_cnt == 0) {
            out.error_message = "Tenancy has no initial Firm Owner account to re-issue";
            return out;
        }

        pqxx::result owner_res = W.exec_params(
            "SELECT user_id, username, COALESCE(full_name, username) AS full_name, "
            "       COALESCE(email_address, '') AS email_address, "
            "       (last_login IS NOT NULL) AS has_logged_in "
            "FROM users "
            "WHERE tenancy_id = $1 AND role = 'TenantAdmin' "
            "FOR UPDATE",
            std::string(target_tenancy_id)
        );
        if (owner_res.empty()) {
            out.error_message = "Unclaimed Firm Owner account not found";
            return out;
        }
        if (owner_res[0]["has_logged_in"].as< bool >()) {
            out.error_message = "Privacy Lock: Firm Owner has already authenticated; tenancy is permanently sealed";
            return out;
        }

        const std::string owner_uid   = owner_res[0]["user_id"].c_str();
        const std::string owner_uname = owner_res[0]["username"].c_str();
        const std::string owner_fname = owner_res[0]["full_name"].c_str();
        const std::string owner_mail  = owner_res[0]["email_address"].c_str();

        if (!Validate::is_valid_email(owner_mail)) {
            out.error_message = "Firm Owner account has no valid onboarding email address";
            return out;
        }

        // Release previous temporary Jail IP reservation before allocating fresh Jail peer
        W.exec_params(
            "UPDATE users SET temp_vpn_public_key = NULL, temp_vpn_ip_address = NULL, "
            "temp_mtls_fingerprint = NULL, provisioning_expiry = NULL WHERE user_id = $1",
            owner_uid
        );

        std::string jail_ip;
        if (!allocate_next_subnet_ip_in_tx(W, cfg.vpn_jail_prefix, jail_ip)) {
            out.error_message = "Jail onboarding subnet IP pool exhausted";
            return out;
        }

        out.cai_token = generate_cai_onboarding_token(
            owner_uname, new_plain_secret, jail_ip, true, "desktop"
        );

        W.exec_params(
            "UPDATE users SET "
            "password_hash = $1, "
            "temp_vpn_public_key = $2, "
            "temp_vpn_ip_address = $3, "
            "temp_mtls_fingerprint = $4, "
            "provisioning_expiry = NOW() + make_interval(secs => $5), "
            "must_change_password = TRUE, "
            "updated_at = NOW() "
            "WHERE user_id = $6",
            pw_hash_str,
            out.cai_token.public_key_b64,
            out.cai_token.assigned_ip,
            out.cai_token.jail_mtls_sha256,
            cfg.pki_jail_validity_sec,
            owner_uid
        );

        append_audit_in_tx(
            W,
            "TENANCY_FIRM_CAI_REISSUED",
            caller.username,
            out.cai_token.jail_mtls_sha256,
            "/api/v1/tenancies/" + std::string(target_tenancy_id) + "/reissue-owner-cai",
            "",
            "Re-issued unclaimed Firm Owner .cai for tenancy '" + std::string(target_tenancy_id) +
            "' (Jail IP " + out.cai_token.assigned_ip + ")",
            "root"
        );

        W.commit();
        sync_wireguard_conf();

        out.success         = true;
        out.tenancy_id      = std::string(target_tenancy_id);
        out.owner_username  = owner_uname;
        out.owner_full_name = owner_fname;
        out.owner_email     = owner_mail;
        return out;
    } catch (const std::exception& e) {
        CTS_LOG_ERROR("CTS-DB-TENANCY", std::string("reissue_unclaimed_firm_owner_cai() failed: ") + e.what());
        out.error_message = "Database error re-issuing Firm Owner .cai";
        return out;
    }
}
// [LANDMARK END: SECTION_DB_REISSUE_UNCLAIMED_FIRM_CAI_IMPL]

bool toggle_tenancy_status(const CallerIdentityScope& caller,
                           std::string_view target_tenancy_id,
                           bool is_active,
                           std::string& out_error) {
    if (!Validate::is_valid_tenancy_id(target_tenancy_id) || target_tenancy_id == "root") {
        out_error = "The 'root' infrastructure tenancy cannot be suspended";
        return false;
    }

    try {
        pqxx::connection conn(get_engine_config().db_conn_string);
        pqxx::work W(conn);

        pqxx::result t_res = W.exec_params(
            "SELECT tenancy_tier, COALESCE(parent_tenancy_id, '') AS parent_id "
            "FROM tenancies WHERE tenancy_id = $1 FOR UPDATE",
            std::string(target_tenancy_id)
        );
        if (t_res.empty()) {
            out_error = "Target tenancy not found";
            return false;
        }

        const std::string tier      = t_res[0]["tenancy_tier"].c_str();
        const std::string parent_id = t_res[0]["parent_id"].c_str();

        const bool is_root_owner = caller.is_server_owner || (caller.role == "Administrator" && caller.tenancy_id == "root");
        const bool allowed =
            (is_root_owner && tier == "FIRM") ||
            (caller.role == "TenantAdmin" && caller.tenancy_tier == "FIRM" && parent_id == caller.tenancy_id);

        if (!allowed) {
            out_error = "Forbidden: Target tenancy is outside your landlord boundary";
            return false;
        }

        W.exec_params(
            "UPDATE tenancies SET is_active = $1, updated_at = NOW() WHERE tenancy_id = $2",
            is_active, std::string(target_tenancy_id)
        );

        append_audit_in_tx(
            W,
            is_active ? "TENANCY_ACTIVATED" : "TENANCY_SUSPENDED",
            caller.username,
            "",
            "/api/v1/tenancies/status",
            "",
            std::string(is_active ? "Activated " : "Suspended ") + "tenancy '" + std::string(target_tenancy_id) + "'",
            caller.tenancy_id
        );
        W.commit();

        sync_wireguard_conf();
        return true;
    } catch (const std::exception& e) {
        CTS_LOG_ERROR("CTS-DB-TENANCY", std::string("toggle_tenancy_status() failed: ") + e.what());
        out_error = "Database error updating tenancy status";
        return false;
    }
}

bool can_caller_manage_target_user(const CallerIdentityScope& caller,
                                   std::string_view target_id_or_username,
                                   std::string& out_resolved_uuid,
                                   std::string& out_resolved_username,
                                   std::string& out_target_tenancy_id) {
    out_resolved_uuid.clear();
    out_resolved_username.clear();
    out_target_tenancy_id.clear();

    const bool by_uuid = Validate::is_valid_uuid(target_id_or_username);
    if (!by_uuid && !Validate::is_valid_username(target_id_or_username)) {
        return false;
    }

    try {
        pqxx::connection conn(get_engine_config().db_conn_string);
        pqxx::nontransaction N(conn);

        pqxx::result r = by_uuid
            ? N.exec_params("SELECT user_id, username, tenancy_id FROM users WHERE user_id = $1",
                            std::string(target_id_or_username))
            : N.exec_params("SELECT user_id, username, tenancy_id FROM users WHERE username = $1",
                            std::string(target_id_or_username));

        if (r.empty()) {
            return false;
        }

        out_resolved_uuid     = r[0]["user_id"].c_str();
        out_resolved_username = r[0]["username"].c_str();
        out_target_tenancy_id = r[0]["tenancy_id"].c_str();

        return is_tenancy_in_caller_user_scope_tx(N, caller, out_target_tenancy_id, false);
    } catch (const std::exception& e) {
        CTS_LOG_ERROR("CTS-DB-TENANCY", std::string("can_caller_manage_target_user() failed: ") + e.what());
        return false;
    }
}
// ==============================================================================
// [LANDMARK END: SECTION_DB_SOVEREIGN_MULTITENANCY_IMPL]
// ==============================================================================

// ==============================================================================
// ONBOARDING, FACTORY CLAIM & PHASE 2 DEVICE HANDOVER
// ==============================================================================
ProvisionResult create_user_with_cai(std::string_view username,
                                     std::string_view full_name,
                                     std::string_view email_or_empty,
                                     std::string_view role,
                                     std::string_view plain_secret,
                                     std::string_view target_device_type,
                                     bool require_no_existing_admin,
                                     std::string_view actor_username,
                                     std::string_view target_tenancy_id,
                                     const CallerIdentityScope* enforcing_caller) {
    ProvisionResult out{};
    const EngineConfig& cfg = get_engine_config();

    const std::string eff_tenancy = target_tenancy_id.empty() ? "root" : std::string(target_tenancy_id);

    CTS_DEBUG_TRACE("CTS-DB", "Entering create_user_with_cai() for username=" + std::string(username) +
                              " tenancy=" + eff_tenancy + " role=" + std::string(role));

    if (!Validate::is_valid_username(username)) {
        out.error_message = "Username failed allow-list check (3..64 alphanumeric/._- chars)";
        return out;
    }
    if (!Validate::is_valid_full_name(full_name)) {
        out.error_message = "Full name failed allow-list check";
        return out;
    }
    if (!email_or_empty.empty() && !Validate::is_valid_email(email_or_empty)) {
        out.error_message = "Email address failed strict format validation";
        return out;
    }
    if (!Validate::is_valid_role(role)) {
        out.error_message = "Invalid role specification";
        return out;
    }
    if (!Validate::is_valid_tenancy_id(eff_tenancy)) {
        out.error_message = "Invalid tenancy_id specification";
        return out;
    }
    if (eff_tenancy != "root" && role == "Administrator") {
        out.error_message = "Global 'Administrator' role is restricted to 'root'; use 'TenantAdmin' for firm/client owners";
        return out;
    }
    if (!Validate::is_valid_device_type(target_device_type)) {
        out.error_message = "Invalid target device type (expected desktop or mobile)";
        return out;
    }
    if (plain_secret.size() < 6 || plain_secret.size() > 128) {
        out.error_message = "Onboarding secret outside permitted length bounds";
        return out;
    }
    if (enforcing_caller != nullptr && !is_role_assignable_by_caller(*enforcing_caller, role)) {
        out.error_message = "CWE-20 Rejection: Caller cannot assign elevated role '" + std::string(role) + "'";
        return out;
    }

    std::array< char, crypto_pwhash_STRBYTES > hashed_pw{};
    if (crypto_pwhash_str(hashed_pw.data(),
                          plain_secret.data(),
                          plain_secret.size(),
                          crypto_pwhash_OPSLIMIT_INTERACTIVE,
                          crypto_pwhash_MEMLIMIT_INTERACTIVE) != 0) {
        out.error_message = "Argon2id password hashing failed";
        return out;
    }
    const std::string pw_hash_str(hashed_pw.data());
    sodium_memzero(hashed_pw.data(), hashed_pw.size());

    try {
        pqxx::connection conn(cfg.db_conn_string);
        pqxx::work W(conn);

        if (require_no_existing_admin) {
            pqxx::result adm = W.exec("SELECT COUNT(*) FROM users WHERE role = 'Administrator'");
            if (!adm.empty() && adm[0][0].as< int >() > 0) {
                out.error_message = "Security Trap: Master Administrator already exists";
                return out;
            }
        }

        if (enforcing_caller != nullptr) {
            if (!is_tenancy_in_caller_user_scope_tx(W, *enforcing_caller, eff_tenancy, true)) {
                out.error_message = "Privacy Lock: Target tenancy is sealed or outside your scope";
                return out;
            }
        }

        pqxx::result t_chk = W.exec_params(
            "SELECT is_active FROM tenancies WHERE tenancy_id = $1",
            eff_tenancy
        );
        if (t_chk.empty() || !t_chk[0][0].as< bool >()) {
            out.error_message = "Target tenancy does not exist or is suspended";
            return out;
        }

        std::string jail_ip;
        if (!allocate_next_subnet_ip_in_tx(W, cfg.vpn_jail_prefix, jail_ip)) {
            out.error_message = "Jail onboarding subnet IP pool exhausted";
            return out;
        }

        out.cai_token = generate_cai_onboarding_token(
            username,
            plain_secret,
            jail_ip,
            true,
            target_device_type
        );

        const bool mark_server_owner = require_no_existing_admin && (eff_tenancy == "root") && (role == "Administrator");

        pqxx::result ins = W.exec_params(
            "INSERT INTO users "
            "(username, full_name, email_address, role, tenancy_id, is_server_owner, password_hash, "
            " temp_vpn_public_key, temp_vpn_ip_address, temp_mtls_fingerprint, "
            " provisioning_expiry, must_change_password) "
            "VALUES ($1, $2, NULLIF($3, ''), $4, $5, $6, $7, $8, $9, $10, "
            "        NOW() + make_interval(secs => $11), TRUE) "
            "RETURNING user_id",
            std::string(username),
            std::string(full_name),
            std::string(email_or_empty),
            std::string(role),
            eff_tenancy,
            mark_server_owner,
            pw_hash_str,
            out.cai_token.public_key_b64,
            out.cai_token.assigned_ip,
            out.cai_token.jail_mtls_sha256,
            cfg.pki_jail_validity_sec
        );

        out.user_id    = ins[0][0].c_str();
        out.tenancy_id = eff_tenancy;

        append_audit_in_tx(
            W,
            "USER_PROVISIONED",
            actor_username,
            out.cai_token.jail_mtls_sha256,
            "/api/v1/users",
            "",
            "Provisioned operator '" + std::string(username) + "' in tenancy '" + eff_tenancy +
            "' with role '" + std::string(role) + "' and Jail IP " + out.cai_token.assigned_ip,
            eff_tenancy
        );

        W.commit();
        sync_wireguard_conf();

        out.success = true;
        return out;
    } catch (const std::exception& e) {
        CTS_LOG_ERROR("CTS-DB", std::string("create_user_with_cai() failed: ") + e.what());
        out.error_message = "Database rejected user provisioning (duplicate username or email)";
        return out;
    }
}

HandoverResult complete_device_handover(std::string_view username_hint,
                                        std::string_view provided_secret,
                                        std::string_view client_wg_pubkey,
                                        std::string_view client_csr_pem,
                                        std::string_view machine_name,
                                        std::string_view device_type,
                                        const MtlsPeerContext& mtls_peer) {
    HandoverResult out{};
    const EngineConfig& cfg = get_engine_config();

    CTS_DEBUG_TRACE("CTS-DB", "Entering complete_device_handover() for machine=" +
                              std::string(machine_name) + " type=" + std::string(device_type));

    if (!mtls_peer.verified) {
        out.error_message = "Unverified mTLS peer certificate";
        return out;
    }
    if (!username_hint.empty() && !Validate::is_valid_username(username_hint)) {
        out.error_message = "Username failed CWE-20 allow-list validation";
        return out;
    }
    if (!Validate::is_valid_wg_pubkey(client_wg_pubkey)) {
        out.error_message = "Client WireGuard public key failed Curve25519 Base64 validation";
        return out;
    }
    if (!Validate::is_valid_machine_name(machine_name)) {
        out.error_message = "Machine name failed allow-list validation";
        return out;
    }
    if (!Validate::is_valid_device_type(device_type)) {
        out.error_message = "Device type must be desktop or mobile";
        return out;
    }
    if (provided_secret.size() < 6 || provided_secret.size() > 128) {
        out.error_message = "Invalid handover credential length";
        return out;
    }

    try {
        pqxx::connection conn(cfg.db_conn_string);
        pqxx::work W(conn);

        pqxx::result candidates;
        if (mtls_peer.is_jail_bootstrap) {
            candidates = W.exec_params(
                "SELECT u.user_id, u.username, u.password_hash, u.tenancy_id FROM users u "
                "JOIN tenancies t ON t.tenancy_id = u.tenancy_id "
                "WHERE u.user_id = $1 AND u.is_active = TRUE AND t.is_active = TRUE "
                "  AND (u.scrape_locked_until IS NULL OR u.scrape_locked_until < NOW())",
                mtls_peer.jail_user_id
            );
        } else if (!username_hint.empty()) {
            candidates = W.exec_params(
                "SELECT u.user_id, u.username, u.password_hash, u.tenancy_id FROM users u "
                "JOIN tenancies t ON t.tenancy_id = u.tenancy_id "
                "WHERE u.username = $1 AND u.is_active = TRUE AND t.is_active = TRUE "
                "  AND (u.scrape_locked_until IS NULL OR u.scrape_locked_until < NOW())",
                std::string(username_hint)
            );
        } else {
            candidates = W.exec(
                "SELECT u.user_id, u.username, u.password_hash, u.tenancy_id FROM users u "
                "JOIN tenancies t ON t.tenancy_id = u.tenancy_id "
                "WHERE u.temp_vpn_ip_address IS NOT NULL AND u.is_active = TRUE AND t.is_active = TRUE "
                "  AND (u.scrape_locked_until IS NULL OR u.scrape_locked_until < NOW())"
            );
        }

        std::string matched_user_id;
        std::string matched_username;
        std::string matched_tenancy;
        for (const auto& row : candidates) {
            if (!username_hint.empty() && username_hint != row["username"].c_str()) {
                continue;
            }
            const std::string stored_hash = row["password_hash"].c_str();
            if (crypto_pwhash_str_verify(stored_hash.c_str(),
                                         provided_secret.data(),
                                         provided_secret.size()) == 0) {
                matched_user_id  = row["user_id"].c_str();
                matched_username = row["username"].c_str();
                matched_tenancy  = row["tenancy_id"].c_str();
                break;
            }
        }

        if (matched_user_id.empty()) {
            CTS_LOG_WARN("CTS-DB", "Device handover rejected: credential verification failed.");
            out.error_message = "Invalid handover credentials or expired onboarding window";
            return out;
        }

        pqxx::result existing_dev = W.exec_params(
            "SELECT device_id, device_type, vpn_ip_address, mtls_cert_sha256 "
            "FROM vpn_devices WHERE vpn_public_key = $1 FOR UPDATE",
            std::string(client_wg_pubkey)
        );

        PKI::IssuedClientCert signed_cert{};
        std::string csr_err;
        if (!PKI::sign_device_csr(client_csr_pem, machine_name, device_type, signed_cert, csr_err)) {
            out.error_message = "CSR validation failed: " + csr_err;
            return out;
        }

        std::string device_id;
        std::string permanent_ip;

        if (!existing_dev.empty()) {
            device_id    = existing_dev[0]["device_id"].c_str();
            permanent_ip = existing_dev[0]["vpn_ip_address"].c_str();
            const std::string existing_type = existing_dev[0]["device_type"].c_str();

            if (existing_type == "mobile" || device_type == "mobile") {
                pqxx::result bound = W.exec_params(
                    "SELECT COUNT(*) FROM user_devices WHERE device_id = $1 AND user_id <> $2",
                    device_id, matched_user_id
                );
                if (!bound.empty() && bound[0][0].as< int >() > 0) {
                    out.error_message = "Mobile endpoints enforce a strict single-user .cai lock";
                    return out;
                }
            }

            W.exec_params(
                "UPDATE vpn_devices SET machine_name = $1, mtls_cert_sha256 = $2, "
                "mtls_cert_serial = $3, mtls_expires_at = to_timestamp($4), "
                "is_active = TRUE, updated_at = NOW() WHERE device_id = $5",
                std::string(machine_name),
                signed_cert.sha256_fingerprint,
                signed_cert.serial_hex,
                signed_cert.expires_unix,
                device_id
            );
        } else {
            if (!allocate_next_subnet_ip_in_tx(W, cfg.vpn_trusted_prefix, permanent_ip)) {
                out.error_message = "Trusted VPN subnet IP pool exhausted";
                return out;
            }

            pqxx::result dev_ins = W.exec_params(
                "INSERT INTO vpn_devices "
                "(machine_name, device_type, vpn_public_key, vpn_ip_address, "
                " mtls_cert_sha256, mtls_cert_serial, mtls_expires_at, is_active) "
                "VALUES ($1, $2, $3, $4, $5, $6, to_timestamp($7), TRUE) "
                "RETURNING device_id",
                std::string(machine_name),
                std::string(device_type),
                std::string(client_wg_pubkey),
                permanent_ip,
                signed_cert.sha256_fingerprint,
                signed_cert.serial_hex,
                signed_cert.expires_unix
            );
            device_id = dev_ins[0][0].c_str();
        }

        W.exec_params(
            "INSERT INTO user_devices (user_id, device_id) VALUES ($1, $2) "
            "ON CONFLICT (user_id, device_id) DO NOTHING",
            matched_user_id, device_id
        );

        W.exec_params(
            "UPDATE users SET vpn_public_key = $1, vpn_ip_address = $2, "
            "temp_mtls_fingerprint = NULL, "
            "provisioning_expiry = NOW() + make_interval(secs => $3), "
            "updated_at = NOW() WHERE user_id = $4",
            std::string(client_wg_pubkey),
            permanent_ip,
            cfg.jail_handover_grace_sec,
            matched_user_id
        );

        append_audit_in_tx(
            W,
            "DEVICE_HANDOVER_COMPLETE",
            matched_username,
            signed_cert.sha256_fingerprint,
            "/api/v1/bootstrap/device-handover",
            "",
            "Adopted " + std::string(device_type) + " '" + std::string(machine_name) +
            "' at permanent IP " + permanent_ip,
            matched_tenancy
        );

        W.commit();
        sync_wireguard_conf();

        out.success                 = true;
        out.device_id               = device_id;
        out.assigned_ip             = permanent_ip;
        out.signed_client_cert_pem  = signed_cert.cert_pem;
        out.root_ca_pem             = signed_cert.root_ca_pem;
        out.cert_fingerprint_sha256 = signed_cert.sha256_fingerprint;
        return out;
    } catch (const std::exception& e) {
        CTS_LOG_ERROR("CTS-DB", std::string("complete_device_handover() failed: ") + e.what());
        out.error_message = "Device adoption transaction failed";
        return out;
    }
}

// ==============================================================================
// LAYER-7 SSO AUTHENTICATION & PASSWORD LIFECYCLE
// ==============================================================================
AuthResult authenticate_user(std::string_view username,
                             std::string_view password,
                             const MtlsPeerContext& mtls_peer) {
    AuthResult res{};
    if (!mtls_peer.verified || mtls_peer.is_jail_bootstrap) {
        res.rejection_reason = "Permanent trusted mTLS device certificate required for login";
        return res;
    }
    if (!Validate::is_valid_username(username) || password.empty() || password.size() > 128) {
        res.rejection_reason = "Invalid username or password format";
        return res;
    }

    try {
        pqxx::connection conn(get_engine_config().db_conn_string);
        pqxx::work W(conn);

        pqxx::result ures = W.exec_params(
            "SELECT u.user_id, u.password_hash, u.role, u.tenancy_id, u.is_server_owner, "
            "       u.is_active, u.must_change_password, "
            "       (u.scrape_locked_until IS NOT NULL AND u.scrape_locked_until >= NOW()) AS is_quarantined, "
            "       t.tenancy_tier, COALESCE(t.parent_tenancy_id, '') AS parent_tenancy_id, "
            "       t.is_active AS tenancy_active, "
            "       COALESCE(pt.is_active, TRUE) AS parent_active "
            "FROM users u "
            "JOIN tenancies t ON t.tenancy_id = u.tenancy_id "
            "LEFT JOIN tenancies pt ON pt.tenancy_id = t.parent_tenancy_id "
            "WHERE u.username = $1",
            std::string(username)
        );

        if (ures.empty()) {
            CTS_DEBUG_TRACE("CTS-DB", "Auth rejected: unknown user=" + std::string(username));
            res.rejection_reason = "Invalid username or password";
            return res;
        }

        const std::string uid        = ures[0]["user_id"].c_str();
        const std::string tenancy_id = ures[0]["tenancy_id"].c_str();
        const bool is_active         = ures[0]["is_active"].as< bool >();
        const bool tenancy_active    = ures[0]["tenancy_active"].as< bool >() && ures[0]["parent_active"].as< bool >();
        const bool quarantined       = ures[0]["is_quarantined"].as< bool >();

        if (!is_active || !tenancy_active) {
            append_audit_in_tx(W, "AUTH_REJECTED_SUSPENDED", username, "", "/api/v1/auth/login", "",
                               "Suspended user or tenancy attempted login from " + mtls_peer.machine_name, tenancy_id);
            W.commit();
            res.rejection_reason = !tenancy_active ? "Tenancy is currently suspended" : "Account is suspended";
            return res;
        }

        if (quarantined) {
            append_audit_in_tx(W, "AUTH_REJECTED_QUARANTINED", username, "", "/api/v1/auth/login", "",
                               "Scrape-quarantined user attempted login from " + mtls_peer.machine_name, tenancy_id);
            W.commit();
            res.is_quarantined   = true;
            res.rejection_reason = "Account temporarily quarantined by anti-scraping circuit breaker";
            return res;
        }

        pqxx::result binding = W.exec_params(
            "SELECT 1 FROM user_devices WHERE user_id = $1 AND device_id = $2",
            uid, mtls_peer.device_id
        );
        if (binding.empty()) {
            append_audit_in_tx(W, "AUTH_REJECTED_UNBOUND_DEVICE", username, "", "/api/v1/auth/login", "",
                               "User attempted login from unenrolled " + mtls_peer.device_type +
                               " endpoint '" + mtls_peer.machine_name + "'", tenancy_id);
            W.commit();
            res.rejection_reason = "Operator is not enrolled in this endpoint's .cai vault";
            return res;
        }

        const std::string stored_hash = ures[0]["password_hash"].c_str();
        if (crypto_pwhash_str_verify(stored_hash.c_str(), password.data(), password.size()) != 0) {
            append_audit_in_tx(W, "AUTH_REJECTED_BAD_PASSWORD", username, "", "/api/v1/auth/login", "",
                               "Invalid password from endpoint '" + mtls_peer.machine_name + "'", tenancy_id);
            W.commit();
            res.rejection_reason = "Invalid username or password";
            return res;
        }

        W.exec_params("UPDATE users SET last_login = NOW(), updated_at = NOW() WHERE user_id = $1", uid);
        append_audit_in_tx(W, "AUTH_SUCCESS", username, "", "/api/v1/auth/login", "",
                           "Authenticated on " + mtls_peer.device_type + " '" + mtls_peer.machine_name + "'", tenancy_id);
        W.commit();

        res.authenticated        = true;
        res.user_id              = uid;
        res.username             = std::string(username);
        res.role                 = ures[0]["role"].c_str();
        res.tenancy_id           = tenancy_id;
        res.parent_tenancy_id    = ures[0]["parent_tenancy_id"].c_str();
        res.tenancy_tier         = ures[0]["tenancy_tier"].c_str();
        res.is_server_owner      = ures[0]["is_server_owner"].as< bool >();
        res.must_change_password = ures[0]["must_change_password"].as< bool >();
        return res;
    } catch (const std::exception& e) {
        CTS_LOG_ERROR("CTS-DB", std::string("authenticate_user() SQL error: ") + e.what());
        res.rejection_reason = "Authentication service error";
        return res;
    }
}

bool update_user_password(std::string_view target_identifier,
                          std::string_view new_password,
                          std::string_view actor_username) {
    if (!Validate::is_valid_password_bounds(new_password)) {
        return false;
    }
    const bool by_uuid = Validate::is_valid_uuid(target_identifier);
    if (!by_uuid && !Validate::is_valid_username(target_identifier)) {
        return false;
    }

    std::array< char, crypto_pwhash_STRBYTES > hashed_pw{};
    if (crypto_pwhash_str(hashed_pw.data(),
                          new_password.data(),
                          new_password.size(),
                          crypto_pwhash_OPSLIMIT_INTERACTIVE,
                          crypto_pwhash_MEMLIMIT_INTERACTIVE) != 0) {
        return false;
    }
    const std::string pw_hash_str(hashed_pw.data());
    sodium_memzero(hashed_pw.data(), hashed_pw.size());

    try {
        pqxx::connection conn(get_engine_config().db_conn_string);
        pqxx::work W(conn);

        pqxx::result res = by_uuid
            ? W.exec_params(
                  "UPDATE users SET password_hash = $1, must_change_password = FALSE, "
                  "reset_token = NULL, reset_token_expiry = NULL, updated_at = NOW() "
                  "WHERE user_id = $2 RETURNING tenancy_id",
                  pw_hash_str, std::string(target_identifier))
            : W.exec_params(
                  "UPDATE users SET password_hash = $1, must_change_password = FALSE, "
                  "reset_token = NULL, reset_token_expiry = NULL, updated_at = NOW() "
                  "WHERE username = $2 RETURNING tenancy_id",
                  pw_hash_str, std::string(target_identifier));

        if (res.empty()) {
            return false;
        }

        append_audit_in_tx(W, "PASSWORD_UPDATED", actor_username, "", "/api/v1/users/password", "",
                           "Updated password for target '" + std::string(target_identifier) + "'",
                           res[0]["tenancy_id"].c_str());
        W.commit();
        return true;
    } catch (const std::exception& e) {
        CTS_LOG_ERROR("CTS-DB", std::string("update_user_password() failed: ") + e.what());
        return false;
    }
}

bool initiate_password_reset(std::string_view username_or_email,
                             std::string& out_email,
                             std::string& out_full_name,
                             std::string& out_plain_token) {
    const bool is_mail = Validate::is_valid_email(username_or_email);
    const bool is_user = Validate::is_valid_username(username_or_email);
    if (!is_mail && !is_user) {
        return false;
    }

    const EngineConfig& cfg = get_engine_config();
    out_plain_token = generate_six_digit_pin();
    const std::string token_sha256 = sha256_hex_string(out_plain_token);

    try {
        pqxx::connection conn(cfg.db_conn_string);
        pqxx::work W(conn);

        pqxx::result res = is_mail
            ? W.exec_params(
                  "UPDATE users SET reset_token = $1, "
                  "reset_token_expiry = NOW() + make_interval(secs => $2), updated_at = NOW() "
                  "WHERE email_address = $3 AND is_active = TRUE "
                  "RETURNING username, full_name, email_address, tenancy_id",
                  token_sha256, cfg.reset_token_ttl_sec, std::string(username_or_email))
            : W.exec_params(
                  "UPDATE users SET reset_token = $1, "
                  "reset_token_expiry = NOW() + make_interval(secs => $2), updated_at = NOW() "
                  "WHERE username = $3 AND is_active = TRUE AND email_address IS NOT NULL "
                  "RETURNING username, full_name, email_address, tenancy_id",
                  token_sha256, cfg.reset_token_ttl_sec, std::string(username_or_email));

        if (res.empty()) {
            return false;
        }

        out_full_name = res[0]["full_name"].is_null() ? res[0]["username"].c_str() : res[0]["full_name"].c_str();
        out_email     = res[0]["email_address"].c_str();

        append_audit_in_tx(W, "PASSWORD_RESET_REQUESTED", res[0]["username"].c_str(), "",
                           "/api/v1/auth/request-reset", "", "Issued hashed 6-digit password reset token",
                           res[0]["tenancy_id"].c_str());
        W.commit();
        return true;
    } catch (const std::exception& e) {
        CTS_LOG_ERROR("CTS-DB", std::string("initiate_password_reset() failed: ") + e.what());
        return false;
    }
}

bool complete_password_reset(std::string_view username,
                             std::string_view reset_token,
                             std::string_view new_password) {
    if (!Validate::is_valid_username(username) ||
        !Validate::is_valid_six_digit_pin(reset_token) ||
        !Validate::is_valid_password_bounds(new_password)) {
        return false;
    }

    const std::string candidate_hash = sha256_hex_string(reset_token);

    std::array< char, crypto_pwhash_STRBYTES > hashed_pw{};
    if (crypto_pwhash_str(hashed_pw.data(),
                          new_password.data(),
                          new_password.size(),
                          crypto_pwhash_OPSLIMIT_INTERACTIVE,
                          crypto_pwhash_MEMLIMIT_INTERACTIVE) != 0) {
        return false;
    }
    const std::string pw_hash_str(hashed_pw.data());
    sodium_memzero(hashed_pw.data(), hashed_pw.size());

    try {
        pqxx::connection conn(get_engine_config().db_conn_string);
        pqxx::work W(conn);

        pqxx::result res = W.exec_params(
            "SELECT user_id, reset_token, tenancy_id FROM users "
            "WHERE username = $1 AND is_active = TRUE "
            "  AND reset_token IS NOT NULL AND reset_token_expiry >= NOW() FOR UPDATE",
            std::string(username)
        );

        if (res.empty()) {
            return false;
        }

        const std::string stored_token_hash = res[0]["reset_token"].c_str();
        const std::string tenancy_id        = res[0]["tenancy_id"].c_str();
        if (stored_token_hash.size() != candidate_hash.size() ||
            sodium_memcmp(stored_token_hash.data(), candidate_hash.data(), candidate_hash.size()) != 0) {
            append_audit_in_tx(W, "PASSWORD_RESET_FAILED", username, "", "/api/v1/auth/confirm-reset", "",
                               "Invalid reset PIN submitted", tenancy_id);
            W.commit();
            return false;
        }

        W.exec_params(
            "UPDATE users SET password_hash = $1, must_change_password = FALSE, "
            "reset_token = NULL, reset_token_expiry = NULL, updated_at = NOW() "
            "WHERE user_id = $2",
            pw_hash_str, std::string(res[0]["user_id"].c_str())
        );

        append_audit_in_tx(W, "PASSWORD_RESET_COMPLETED", username, "", "/api/v1/auth/confirm-reset", "",
                           "Password reset completed via verified token", tenancy_id);
        W.commit();
        return true;
    } catch (const std::exception& e) {
        CTS_LOG_ERROR("CTS-DB", std::string("complete_password_reset() failed: ") + e.what());
        return false;
    }
}

// ==============================================================================
// [LANDMARK START: SECTION_DB_SCOPED_IAM_AND_DEVICES]
// TENANCY-SCOPED IDENTITY & DEVICE LEDGER ADMINISTRATION
// ==============================================================================
std::string get_scoped_users_json(const CallerIdentityScope& caller) {
    try {
        pqxx::connection conn(get_engine_config().db_conn_string);
        pqxx::nontransaction N(conn);

        pqxx::result res;
        if (caller.is_server_owner ||
            ((caller.role == "Administrator" || caller.role == "Auditor") && caller.tenancy_id == "root")) {
            // SERVER-OWNER BLINDNESS: Root plane ONLY lists operators in 'root'
            res = N.exec(
                "SELECT u.user_id, u.username, u.full_name, u.email_address, u.role, u.tenancy_id, "
                "       t.display_name AS tenancy_name, u.is_active, u.vpn_ip_address, "
                "       u.last_login, u.profile_photo_path, u.scrape_locked_until, u.scrape_lock_reason "
                "FROM users u "
                "JOIN tenancies t ON t.tenancy_id = u.tenancy_id "
                "WHERE u.tenancy_id = 'root' "
                "ORDER BY u.username ASC"
            );
        } else if (caller.tenancy_tier == "FIRM") {
            res = N.exec_params(
                "SELECT u.user_id, u.username, u.full_name, u.email_address, u.role, u.tenancy_id, "
                "       t.display_name AS tenancy_name, u.is_active, u.vpn_ip_address, "
                "       u.last_login, u.profile_photo_path, u.scrape_locked_until, u.scrape_lock_reason "
                "FROM users u "
                "JOIN tenancies t ON t.tenancy_id = u.tenancy_id "
                "WHERE u.tenancy_id = $1 OR t.parent_tenancy_id = $1 "
                "ORDER BY (u.tenancy_id = $1) DESC, u.tenancy_id ASC, u.username ASC",
                caller.tenancy_id
            );
        } else {
            res = N.exec_params(
                "SELECT u.user_id, u.username, u.full_name, u.email_address, u.role, u.tenancy_id, "
                "       t.display_name AS tenancy_name, u.is_active, u.vpn_ip_address, "
                "       u.last_login, u.profile_photo_path, u.scrape_locked_until, u.scrape_lock_reason "
                "FROM users u "
                "JOIN tenancies t ON t.tenancy_id = u.tenancy_id "
                "WHERE u.tenancy_id = $1 "
                "ORDER BY u.username ASC",
                caller.tenancy_id
            );
        }

        nlohmann::json users = nlohmann::json::array();
        for (const auto& row : res) {
            nlohmann::json u;
            u["user_id"]             = row["user_id"].c_str();
            u["username"]            = row["username"].c_str();
            u["role"]                = row["role"].c_str();
            u["tenancy_id"]          = row["tenancy_id"].c_str();
            u["tenancy_name"]        = row["tenancy_name"].c_str();
            u["is_active"]           = !row["is_active"].is_null() && row["is_active"].as< bool >();
            u["full_name"]           = row["full_name"].is_null() ? nlohmann::json(nullptr) : nlohmann::json(row["full_name"].c_str());
            u["email_address"]       = row["email_address"].is_null() ? nlohmann::json(nullptr) : nlohmann::json(row["email_address"].c_str());
            u["profile_photo_path"]  = row["profile_photo_path"].is_null() ? nlohmann::json(nullptr) : nlohmann::json(row["profile_photo_path"].c_str());
            u["vpn_ip_address"]      = row["vpn_ip_address"].is_null() ? nlohmann::json(nullptr) : nlohmann::json(row["vpn_ip_address"].c_str());
            u["last_login"]          = row["last_login"].is_null() ? nlohmann::json(nullptr) : nlohmann::json(row["last_login"].c_str());
            u["scrape_locked_until"] = row["scrape_locked_until"].is_null() ? nlohmann::json(nullptr) : nlohmann::json(row["scrape_locked_until"].c_str());
            u["scrape_lock_reason"]  = row["scrape_lock_reason"].is_null() ? nlohmann::json(nullptr) : nlohmann::json(row["scrape_lock_reason"].c_str());
            users.push_back(std::move(u));
        }
        return users.dump();
    } catch (const std::exception& e) {
        CTS_LOG_ERROR("CTS-DB", std::string("get_scoped_users_json() failed: ") + e.what());
        return "[]";
    }
}

std::string get_scoped_devices_json(const CallerIdentityScope& caller) {
    try {
        pqxx::connection conn(get_engine_config().db_conn_string);
        pqxx::nontransaction N(conn);

        pqxx::result res;
        if (caller.is_server_owner || (caller.role == "Administrator" && caller.tenancy_id == "root")) {
            res = N.exec(
                "SELECT d.device_id, d.machine_name, d.device_type, d.vpn_ip_address, "
                "       d.mtls_cert_sha256, d.mtls_expires_at, d.is_active, "
                "       COALESCE(string_agg(u.username, ', ' ORDER BY u.username) "
                "                FILTER (WHERE u.tenancy_id = 'root'), '') AS bound_users "
                "FROM vpn_devices d "
                "LEFT JOIN user_devices ud ON ud.device_id = d.device_id "
                "LEFT JOIN users u ON u.user_id = ud.user_id "
                "WHERE EXISTS (SELECT 1 FROM user_devices ud2 JOIN users u2 ON u2.user_id = ud2.user_id "
                "              WHERE ud2.device_id = d.device_id AND u2.tenancy_id = 'root') "
                "   OR NOT EXISTS (SELECT 1 FROM user_devices ud3 WHERE ud3.device_id = d.device_id) "
                "GROUP BY d.device_id ORDER BY d.created_at DESC"
            );
        } else if (caller.tenancy_tier == "FIRM") {
            res = N.exec_params(
                "SELECT d.device_id, d.machine_name, d.device_type, d.vpn_ip_address, "
                "       d.mtls_cert_sha256, d.mtls_expires_at, d.is_active, "
                "       COALESCE(string_agg(u.username, ', ' ORDER BY u.username) "
                "                FILTER (WHERE u.tenancy_id = $1 OR t.parent_tenancy_id = $1), '') AS bound_users "
                "FROM vpn_devices d "
                "JOIN user_devices ud ON ud.device_id = d.device_id "
                "JOIN users u ON u.user_id = ud.user_id "
                "JOIN tenancies t ON t.tenancy_id = u.tenancy_id "
                "WHERE u.tenancy_id = $1 OR t.parent_tenancy_id = $1 "
                "GROUP BY d.device_id ORDER BY d.created_at DESC",
                caller.tenancy_id
            );
        } else {
            res = N.exec_params(
                "SELECT d.device_id, d.machine_name, d.device_type, d.vpn_ip_address, "
                "       d.mtls_cert_sha256, d.mtls_expires_at, d.is_active, "
                "       COALESCE(string_agg(u.username, ', ' ORDER BY u.username) "
                "                FILTER (WHERE u.tenancy_id = $1), '') AS bound_users "
                "FROM vpn_devices d "
                "JOIN user_devices ud ON ud.device_id = d.device_id "
                "JOIN users u ON u.user_id = ud.user_id "
                "WHERE u.tenancy_id = $1 "
                "GROUP BY d.device_id ORDER BY d.created_at DESC",
                caller.tenancy_id
            );
        }

        nlohmann::json devs = nlohmann::json::array();
        for (const auto& row : res) {
            nlohmann::json d;
            d["device_id"]        = row["device_id"].c_str();
            d["machine_name"]     = row["machine_name"].c_str();
            d["device_type"]      = row["device_type"].c_str();
            d["vpn_ip_address"]   = row["vpn_ip_address"].c_str();
            d["mtls_cert_sha256"] = row["mtls_cert_sha256"].c_str();
            d["mtls_expires_at"]  = row["mtls_expires_at"].c_str();
            d["is_active"]        = row["is_active"].as< bool >();
            d["bound_users"]      = row["bound_users"].c_str();
            devs.push_back(std::move(d));
        }
        return devs.dump();
    } catch (const std::exception& e) {
        CTS_LOG_ERROR("CTS-DB", std::string("get_scoped_devices_json() failed: ") + e.what());
        return "[]";
    }
}

std::string get_user_id_by_username(std::string_view username) {
    if (!Validate::is_valid_username(username)) {
        return "";
    }
    try {
        pqxx::connection conn(get_engine_config().db_conn_string);
        pqxx::nontransaction N(conn);
        pqxx::result res = N.exec_params(
            "SELECT user_id FROM users WHERE username = $1",
            std::string(username)
        );
        return res.empty() ? "" : std::string(res[0][0].c_str());
    } catch (const std::exception& e) {
        CTS_LOG_ERROR("CTS-DB", std::string("get_user_id_by_username() failed: ") + e.what());
        return "";
    }
}

bool update_user_profile_scoped(const CallerIdentityScope& caller,
                                std::string_view user_id,
                                std::string_view full_name,
                                std::string_view role,
                                std::string_view photo_path,
                                std::string& out_error) {
    if (!Validate::is_valid_uuid(user_id) ||
        !Validate::is_valid_full_name(full_name) ||
        !is_role_assignable_by_caller(caller, role)) {
        out_error = "Profile update failed CWE-20 allow-list or role privilege bounds";
        return false;
    }

    try {
        pqxx::connection conn(get_engine_config().db_conn_string);
        pqxx::work W(conn);

        pqxx::result target = W.exec_params(
            "SELECT tenancy_id, role FROM users WHERE user_id = $1 FOR UPDATE",
            std::string(user_id)
        );
        if (target.empty()) {
            out_error = "Target operator not found";
            return false;
        }

        const std::string target_tenancy = target[0]["tenancy_id"].c_str();
        if (!is_tenancy_in_caller_user_scope_tx(W, caller, target_tenancy, false)) {
            out_error = "Privacy Lock: Target operator belongs to a sealed tenancy outside your scope";
            return false;
        }
        if (target_tenancy != "root" && role == "Administrator") {
            out_error = "Use 'TenantAdmin' for firm/client owners outside 'root'";
            return false;
        }

        if (target_tenancy == "root" && role != "Administrator") {
            pqxx::result adm = W.exec_params(
                "SELECT COUNT(*) FROM users WHERE tenancy_id = 'root' AND role = 'Administrator' "
                "AND is_active = TRUE AND user_id <> $1",
                std::string(user_id)
            );
            if (adm.empty() || adm[0][0].as< int >() == 0) {
                out_error = "Cannot demote the final active Root System Administrator";
                return false;
            }
        }

        pqxx::result res = photo_path.empty()
            ? W.exec_params(
                  "UPDATE users SET full_name = $1, role = $2, updated_at = NOW() WHERE user_id = $3",
                  std::string(full_name), std::string(role), std::string(user_id))
            : W.exec_params(
                  "UPDATE users SET full_name = $1, role = $2, profile_photo_path = $3, updated_at = NOW() WHERE user_id = $4",
                  std::string(full_name), std::string(role), std::string(photo_path), std::string(user_id));

        if (res.affected_rows() == 0) {
            out_error = "No rows updated";
            return false;
        }

        append_audit_in_tx(W, "USER_PROFILE_UPDATED", caller.username, "", "/api/v1/users", "",
                           "Updated profile/role ('" + std::string(role) + "') for user_id=" + std::string(user_id),
                           caller.tenancy_id);
        W.commit();
        return true;
    } catch (const std::exception& e) {
        CTS_LOG_ERROR("CTS-DB", std::string("update_user_profile_scoped() failed: ") + e.what());
        out_error = "Database error updating operator profile";
        return false;
    }
}

bool toggle_user_status_scoped(const CallerIdentityScope& caller,
                               std::string_view user_id,
                               bool is_active,
                               std::string& out_error) {
    if (!Validate::is_valid_uuid(user_id)) {
        out_error = "Invalid user_id UUID";
        return false;
    }

    try {
        pqxx::connection conn(get_engine_config().db_conn_string);
        pqxx::work W(conn);

        pqxx::result target = W.exec_params(
            "SELECT username, tenancy_id FROM users WHERE user_id = $1 FOR UPDATE",
            std::string(user_id)
        );
        if (target.empty()) {
            out_error = "Target user not found";
            return false;
        }
        const std::string target_tenancy = target[0]["tenancy_id"].c_str();
        if (!is_tenancy_in_caller_user_scope_tx(W, caller, target_tenancy, false)) {
            out_error = "Privacy Lock: Target operator belongs to a sealed tenancy outside your scope";
            return false;
        }

        if (!is_active && target_tenancy == "root") {
            pqxx::result adm = W.exec_params(
                "SELECT COUNT(*) FROM users WHERE tenancy_id = 'root' AND role = 'Administrator' "
                "AND is_active = TRUE AND user_id <> $1",
                std::string(user_id)
            );
            if (adm.empty() || adm[0][0].as< int >() == 0) {
                out_error = "Cannot suspend the final active Root System Administrator";
                return false;
            }
        }

        W.exec_params(
            "UPDATE users SET is_active = $1, updated_at = NOW() WHERE user_id = $2",
            is_active, std::string(user_id)
        );

        append_audit_in_tx(
            W,
            is_active ? "USER_ACTIVATED" : "USER_SUSPENDED",
            caller.username,
            "",
            "/api/v1/users/status",
            "",
            std::string(is_active ? "Activated " : "Suspended ") + "operator '" + target[0]["username"].c_str() + "'",
            caller.tenancy_id
        );
        W.commit();

        sync_wireguard_conf();
        return true;
    } catch (const std::exception& e) {
        CTS_LOG_ERROR("CTS-DB", std::string("toggle_user_status_scoped() failed: ") + e.what());
        out_error = "Database status update failed";
        return false;
    }
}

bool delete_user_scoped(const CallerIdentityScope& caller,
                        std::string_view user_id,
                        std::string& out_deleted_photo_path,
                        std::string& out_error) {
    out_deleted_photo_path.clear();
    if (!Validate::is_valid_uuid(user_id)) {
        out_error = "Invalid user_id UUID";
        return false;
    }

    try {
        pqxx::connection conn(get_engine_config().db_conn_string);
        pqxx::work W(conn);

        pqxx::result target = W.exec_params(
            "SELECT username, tenancy_id, profile_photo_path FROM users WHERE user_id = $1 FOR UPDATE",
            std::string(user_id)
        );
        if (target.empty()) {
            out_error = "Target user not found";
            return false;
        }

        const std::string target_tenancy = target[0]["tenancy_id"].c_str();
        if (!is_tenancy_in_caller_user_scope_tx(W, caller, target_tenancy, false)) {
            out_error = "Privacy Lock: Target operator belongs to a sealed tenancy outside your scope";
            return false;
        }

        if (target_tenancy == "root") {
            pqxx::result adm = W.exec_params(
                "SELECT COUNT(*) FROM users WHERE tenancy_id = 'root' AND role = 'Administrator' "
                "AND is_active = TRUE AND user_id <> $1",
                std::string(user_id)
            );
            if (adm.empty() || adm[0][0].as< int >() == 0) {
                out_error = "Cannot delete the final active Root System Administrator";
                return false;
            }
        }

        if (!target[0]["profile_photo_path"].is_null()) {
            out_deleted_photo_path = target[0]["profile_photo_path"].c_str();
        }

        W.exec_params("DELETE FROM users WHERE user_id = $1", std::string(user_id));

        W.exec(
            "DELETE FROM vpn_devices d "
            "WHERE NOT EXISTS (SELECT 1 FROM user_devices ud WHERE ud.device_id = d.device_id)"
        );

        append_audit_in_tx(W, "USER_DELETED", caller.username, "", "/api/v1/users", "",
                           "Permanently deleted operator '" + std::string(target[0]["username"].c_str()) + "'",
                           caller.tenancy_id);
        W.commit();

        sync_wireguard_conf();
        return true;
    } catch (const std::exception& e) {
        CTS_LOG_ERROR("CTS-DB", std::string("delete_user_scoped() failed: ") + e.what());
        out_error = "Cannot delete user (referenced by active warrant or audit retention constraint)";
        return false;
    }
}

bool revoke_device_scoped(const CallerIdentityScope& caller,
                          std::string_view device_id,
                          std::string& out_error) {
    if (!Validate::is_valid_uuid(device_id)) {
        out_error = "Invalid device_id UUID";
        return false;
    }
    try {
        pqxx::connection conn(get_engine_config().db_conn_string);
        pqxx::work W(conn);

        pqxx::result bound = W.exec_params(
            "SELECT DISTINCT u.tenancy_id FROM user_devices ud "
            "JOIN users u ON u.user_id = ud.user_id WHERE ud.device_id = $1",
            std::string(device_id)
        );

        if (bound.empty()) {
            if (!caller.is_server_owner && !(caller.role == "Administrator" && caller.tenancy_id == "root")) {
                out_error = "Forbidden: Unbound endpoint is managed by Root Infrastructure";
                return false;
            }
        } else {
            for (const auto& r : bound) {
                if (!is_tenancy_in_caller_user_scope_tx(W, caller, r["tenancy_id"].c_str(), false)) {
                    out_error = "Privacy Lock: Endpoint has operators outside your tenancy scope";
                    return false;
                }
            }
        }

        pqxx::result res = W.exec_params(
            "UPDATE vpn_devices SET is_active = FALSE, updated_at = NOW() WHERE device_id = $1 RETURNING machine_name",
            std::string(device_id)
        );
        if (res.empty()) {
            out_error = "Endpoint not found";
            return false;
        }
        append_audit_in_tx(W, "DEVICE_REVOKED", caller.username, "", "/api/v1/devices", "",
                           "Revoked endpoint '" + std::string(res[0]["machine_name"].c_str()) + "'",
                           caller.tenancy_id);
        W.commit();
        sync_wireguard_conf();
        return true;
    } catch (const std::exception& e) {
        CTS_LOG_ERROR("CTS-DB", std::string("revoke_device_scoped() failed: ") + e.what());
        out_error = "Database error revoking endpoint";
        return false;
    }
}

std::string get_user_photo_path(std::string_view user_id) {
    if (!Validate::is_valid_uuid(user_id)) {
        return "";
    }
    try {
        pqxx::connection conn(get_engine_config().db_conn_string);
        pqxx::nontransaction N(conn);
        pqxx::result res = N.exec_params(
            "SELECT profile_photo_path FROM users WHERE user_id = $1",
            std::string(user_id)
        );
        if (!res.empty() && !res[0][0].is_null()) {
            return res[0][0].c_str();
        }
        return "";
    } catch (const std::exception& e) {
        CTS_LOG_ERROR("CTS-DB", std::string("get_user_photo_path() failed: ") + e.what());
        return "";
    }
}

bool update_user_photo_path(std::string_view user_id, std::string_view photo_path) {
    if (!Validate::is_valid_uuid(user_id) || photo_path.empty()) {
        return false;
    }
    try {
        pqxx::connection conn(get_engine_config().db_conn_string);
        pqxx::work W(conn);
        pqxx::result res = W.exec_params(
            "UPDATE users SET profile_photo_path = $1, updated_at = NOW() WHERE user_id = $2",
            std::string(photo_path), std::string(user_id)
        );
        W.commit();
        return res.affected_rows() > 0;
    } catch (const std::exception& e) {
        CTS_LOG_ERROR("CTS-DB", std::string("update_user_photo_path() failed: ") + e.what());
        return false;
    }
}
// ==============================================================================
// [LANDMARK END: SECTION_DB_SCOPED_IAM_AND_DEVICES]
// ==============================================================================

// ==============================================================================
// [LANDMARK START: SECTION_DB_ANTISCRAPE_AND_DIGITAL_WARRANTS]
// ANTI-SCRAPING QUARANTINE & TENANCY-SCOPED STATUTORY DIGITAL WARRANT PIPELINE
// ==============================================================================
bool lock_user_for_scraping(std::string_view username,
                            std::string_view device_cert_sha256,
                            std::string_view route_path,
                            std::string_view violation_code,
                            std::string_view detail) {
    if (!Validate::is_valid_username(username)) {
        return false;
    }
    const EngineConfig& cfg = get_engine_config();
    const std::string reason = std::string(violation_code) + ": " + std::string(detail);

    try {
        pqxx::connection conn(cfg.db_conn_string);
        pqxx::work W(conn);
        pqxx::result r = W.exec_params(
            "UPDATE users SET scrape_locked_until = NOW() + make_interval(secs => $1), "
            "scrape_lock_reason = $2, updated_at = NOW() WHERE username = $3 RETURNING tenancy_id",
            cfg.antiscrape_lockout_sec, reason, std::string(username)
        );
        const std::string tid = r.empty() ? "" : std::string(r[0][0].c_str());
        append_audit_in_tx(W, "ANTISCRAPE_CIRCUIT_TRIPPED", username, device_cert_sha256,
                           route_path, "", reason, tid);
        W.commit();

        sync_wireguard_conf();
        return true;
    } catch (const std::exception& e) {
        CTS_LOG_ERROR("CTS-DB", std::string("lock_user_for_scraping() failed: ") + e.what());
        return false;
    }
}

bool clear_user_scrape_lock_scoped(const CallerIdentityScope& caller,
                                   std::string_view target_user_id,
                                   std::string_view admin_cert_sha256) {
    if (!Validate::is_valid_uuid(target_user_id)) {
        return false;
    }
    try {
        pqxx::connection conn(get_engine_config().db_conn_string);
        pqxx::work W(conn);

        pqxx::result chk = W.exec_params(
            "SELECT tenancy_id FROM users WHERE user_id = $1 FOR UPDATE",
            std::string(target_user_id)
        );
        if (chk.empty() || !is_tenancy_in_caller_user_scope_tx(W, caller, chk[0][0].c_str(), false)) {
            return false;
        }

        pqxx::result res = W.exec_params(
            "UPDATE users SET scrape_locked_until = NULL, scrape_lock_reason = NULL, updated_at = NOW() "
            "WHERE user_id = $1 RETURNING username",
            std::string(target_user_id)
        );
        if (res.empty()) {
            return false;
        }
        const std::string unlocked_user = res[0]["username"].c_str();
        append_audit_in_tx(W, "ANTISCRAPE_QUARANTINE_CLEARED", caller.username, admin_cert_sha256,
                           "/api/v1/users/unlock-scrape", "",
                           "Cleared anti-scraping quarantine for '" + unlocked_user + "'",
                           caller.tenancy_id);
        W.commit();

        AntiScrape::clear_principal(unlocked_user);
        sync_wireguard_conf();
        return true;
    } catch (const std::exception& e) {
        CTS_LOG_ERROR("CTS-DB", std::string("clear_user_scrape_lock_scoped() failed: ") + e.what());
        return false;
    }
}

bool check_active_warrant_context(std::string_view target_username,
                                  std::string_view route_path,
                                  ActiveWarrantContext& out_warrant) {
    out_warrant = ActiveWarrantContext{};
    if (!Validate::is_valid_username(target_username)) {
        return false;
    }
    try {
        pqxx::connection conn(get_engine_config().db_conn_string);
        pqxx::nontransaction N(conn);
        pqxx::result res = N.exec_params(
            "SELECT w.warrant_reference, w.allowed_route_prefix, "
            "       w.subject_tenancy_id, w.subject_resource_scope "
            "FROM warrant_authorisations w "
            "JOIN users u ON u.user_id = w.target_user_id "
            "WHERE u.username = $1 "
            "  AND u.role = 'Auditor' "
            "  AND w.is_revoked = FALSE "
            "  AND NOW() BETWEEN w.valid_from AND w.valid_until "
            "ORDER BY w.created_at DESC",
            std::string(target_username)
        );

        for (const auto& row : res) {
            const std::string prefix = row["allowed_route_prefix"].c_str();
            if (!prefix.empty() && route_path.starts_with(prefix)) {
                out_warrant.active                 = true;
                out_warrant.warrant_reference      = row["warrant_reference"].c_str();
                out_warrant.subject_tenancy_id     = row["subject_tenancy_id"].c_str();
                out_warrant.subject_resource_scope = row["subject_resource_scope"].c_str();
                return true;
            }
        }
        return false;
    } catch (const std::exception& e) {
        CTS_LOG_ERROR("CTS-DB", std::string("check_active_warrant_context() failed: ") + e.what());
        return false;
    }
}

bool check_active_warrant(std::string_view target_username,
                          std::string_view route_path,
                          std::string& out_warrant_reference) {
    ActiveWarrantContext ctx{};
    if (check_active_warrant_context(target_username, route_path, ctx)) {
        out_warrant_reference = ctx.warrant_reference;
        return true;
    }
    out_warrant_reference.clear();
    return false;
}

bool create_warrant_authorisation(const CallerIdentityScope& caller,
                                  std::string_view warrant_reference,
                                  std::string_view issuing_authority,
                                  std::string_view document_sha256,
                                  std::string_view target_user_id,
                                  std::string_view subject_tenancy_id,
                                  std::string_view subject_resource_scope,
                                  std::string_view allowed_route_prefix,
                                  int valid_hours,
                                  std::string& out_error) {
    if (!caller.is_server_owner && !(caller.role == "Administrator" && caller.tenancy_id == "root")) {
        out_error = "Statutory Warrant registration is restricted to the Root Server Owner";
        return false;
    }

    const std::string eff_scope = subject_resource_scope.empty() ? "*" : std::string(subject_resource_scope);
    if (!Validate::is_valid_warrant_ref(warrant_reference) ||
        !Validate::is_valid_full_name(issuing_authority) ||
        !Validate::is_valid_sha256_hex(document_sha256) ||
        !Validate::is_valid_uuid(target_user_id) ||
        !Validate::is_valid_tenancy_id(subject_tenancy_id) ||
        !Validate::is_valid_resource_scope(eff_scope) ||
        !Validate::is_valid_route_prefix(allowed_route_prefix) ||
        !Validate::is_valid_uuid(caller.user_id) ||
        valid_hours < 1 || valid_hours > 720) {
        out_error = "Warrant parameters failed CWE-20 allow-list validation (max window 720h / 30 days)";
        return false;
    }

    try {
        pqxx::connection conn(get_engine_config().db_conn_string);
        pqxx::work W(conn);

        // Enforce that designated extraction account is strictly a read-only Auditor in 'root'
        pqxx::result aud_chk = W.exec_params(
            "SELECT username FROM users WHERE user_id = $1 AND role = 'Auditor' AND tenancy_id = 'root' AND is_active = TRUE",
            std::string(target_user_id)
        );
        if (aud_chk.empty()) {
            out_error = "Designated extraction account must be an active read-only 'Auditor' in 'root'";
            return false;
        }

        pqxx::result ten_chk = W.exec_params(
            "SELECT 1 FROM tenancies WHERE tenancy_id = $1",
            std::string(subject_tenancy_id)
        );
        if (ten_chk.empty()) {
            out_error = "Subject tenancy does not exist on this server";
            return false;
        }

        W.exec_params(
            "INSERT INTO warrant_authorisations "
            "(warrant_reference, issuing_authority, document_sha256, target_user_id, "
            " subject_tenancy_id, subject_resource_scope, allowed_route_prefix, "
            " authorised_by_user_id, valid_from, valid_until) "
            "VALUES ($1, $2, $3, $4, $5, $6, $7, $8, NOW(), NOW() + make_interval(hours => $9))",
            std::string(warrant_reference),
            std::string(issuing_authority),
            std::string(document_sha256),
            std::string(target_user_id),
            std::string(subject_tenancy_id),
            eff_scope,
            std::string(allowed_route_prefix),
            caller.user_id,
            valid_hours
        );

        append_audit_in_tx(
            W,
            "WARRANT_REGISTERED",
            caller.username,
            "",
            allowed_route_prefix,
            warrant_reference,
            "Registered scoped Warrant '" + std::string(warrant_reference) + "' issued by '" +
            std::string(issuing_authority) + "' targeting tenancy '" + std::string(subject_tenancy_id) +
            "' (scope='" + eff_scope + "', PDF SHA-256: " + std::string(document_sha256) +
            ") for " + std::to_string(valid_hours) + "h",
            "root"
        );
        W.commit();
        return true;
    } catch (const std::exception& e) {
        CTS_LOG_ERROR("CTS-DB", std::string("create_warrant_authorisation() failed: ") + e.what());
        out_error = "Database rejected warrant registration (duplicate reference)";
        return false;
    }
}

bool revoke_warrant_authorisation(const CallerIdentityScope& caller,
                                  std::string_view warrant_id) {
    if ((!caller.is_server_owner && !(caller.role == "Administrator" && caller.tenancy_id == "root")) ||
        !Validate::is_valid_uuid(warrant_id)) {
        return false;
    }
    try {
        pqxx::connection conn(get_engine_config().db_conn_string);
        pqxx::work W(conn);
        pqxx::result res = W.exec_params(
            "UPDATE warrant_authorisations SET is_revoked = TRUE WHERE warrant_id = $1 RETURNING warrant_reference",
            std::string(warrant_id)
        );
        if (res.empty()) {
            return false;
        }
        append_audit_in_tx(W, "WARRANT_REVOKED", caller.username, "", "/api/v1/warrants",
                           res[0]["warrant_reference"].c_str(), "Warrant revoked immediately", "root");
        W.commit();
        return true;
    } catch (const std::exception& e) {
        CTS_LOG_ERROR("CTS-DB", std::string("revoke_warrant_authorisation() failed: ") + e.what());
        return false;
    }
}

std::string get_all_warrants_json() {
    try {
        pqxx::connection conn(get_engine_config().db_conn_string);
        pqxx::nontransaction N(conn);
        pqxx::result res = N.exec(
            "SELECT w.warrant_id, w.warrant_reference, w.issuing_authority, w.document_sha256, "
            "       u.username AS target_username, w.subject_tenancy_id, w.subject_resource_scope, "
            "       w.allowed_route_prefix, adm.username AS authorised_by, "
            "       w.valid_from, w.valid_until, w.is_revoked "
            "FROM warrant_authorisations w "
            "JOIN users u ON u.user_id = w.target_user_id "
            "JOIN users adm ON adm.user_id = w.authorised_by_user_id "
            "ORDER BY w.created_at DESC"
        );

        nlohmann::json arr = nlohmann::json::array();
        for (const auto& row : res) {
            nlohmann::json item;
            item["warrant_id"]             = row["warrant_id"].c_str();
            item["warrant_reference"]      = row["warrant_reference"].c_str();
            item["issuing_authority"]      = row["issuing_authority"].c_str();
            item["document_sha256"]        = row["document_sha256"].c_str();
            item["target_username"]        = row["target_username"].c_str();
            item["subject_tenancy_id"]     = row["subject_tenancy_id"].c_str();
            item["subject_resource_scope"] = row["subject_resource_scope"].c_str();
            item["allowed_route_prefix"]   = row["allowed_route_prefix"].c_str();
            item["authorised_by"]          = row["authorised_by"].c_str();
            item["valid_from"]             = row["valid_from"].c_str();
            item["valid_until"]            = row["valid_until"].c_str();
            item["is_revoked"]             = row["is_revoked"].as< bool >();
            arr.push_back(std::move(item));
        }
        return arr.dump();
    } catch (const std::exception& e) {
        CTS_LOG_ERROR("CTS-DB", std::string("get_all_warrants_json() failed: ") + e.what());
        return "[]";
    }
}

std::string get_warrant_auditor_options_json() {
    nlohmann::json opts = nlohmann::json::array();
    try {
        pqxx::connection conn(get_engine_config().db_conn_string);
        pqxx::nontransaction N(conn);
        pqxx::result res = N.exec(
            "SELECT user_id, username, COALESCE(full_name, username) AS fname "
            "FROM users WHERE tenancy_id = 'root' AND role = 'Auditor' AND is_active = TRUE "
            "ORDER BY username ASC"
        );
        for (const auto& r : res) {
            opts.push_back({
                {"value", r["user_id"].c_str()},
                {"label", std::string("@") + r["username"].c_str() + " (" + r["fname"].c_str() + ")"}
            });
        }
    } catch (const std::exception& e) {
        CTS_LOG_ERROR("CTS-DB", std::string("get_warrant_auditor_options_json() failed: ") + e.what());
    }
    return opts.dump();
}

std::string get_warrant_tenancy_options_json() {
    nlohmann::json opts = nlohmann::json::array();
    try {
        pqxx::connection conn(get_engine_config().db_conn_string);
        pqxx::nontransaction N(conn);
        // Metadata-only tenancy IDs (no internal user names or business records exposed)
        pqxx::result res = N.exec(
            "SELECT tenancy_id, tenancy_tier FROM tenancies ORDER BY (tenancy_id = 'root') DESC, tenancy_id ASC"
        );
        for (const auto& r : res) {
            const std::string tid  = r["tenancy_id"].c_str();
            const std::string tier = r["tenancy_tier"].c_str();
            opts.push_back({
                {"value", tid},
                {"label", tid + " [" + tier + "]"}
            });
        }
    } catch (const std::exception& e) {
        CTS_LOG_ERROR("CTS-DB", std::string("get_warrant_tenancy_options_json() failed: ") + e.what());
    }
    return opts.dump();
}
// ==============================================================================
// [LANDMARK END: SECTION_DB_ANTISCRAPE_AND_DIGITAL_WARRANTS]
// ==============================================================================

} // namespace DB
} // namespace CTS