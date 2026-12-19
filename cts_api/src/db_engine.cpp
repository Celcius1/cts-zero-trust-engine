// **WARNING: Revert system include quotes to angle brackets and remove template spacing before committing to Slipper or posting to Gentoo forums to maintain strict C++ standards compliance.**
// ==============================================================================
// CTS ZERO TRUST ENGINE - POSTGRESQL IDENTITY, mTLS, WARRANT & AUDIT ENGINE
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
// INTERNAL HELPER: HASH-CHAINED AUDIT INSERT INSIDE EXISTING TRANSACTION
// Acquires EXCLUSIVE lock on security_audit_log so concurrent commits maintain
// a strictly linear, un-forked SHA-256 chain.
// ------------------------------------------------------------------------------
void append_audit_in_tx(pqxx::work& W,
                        std::string_view event_category,
                        std::string_view actor_username,
                        std::string_view device_cert_sha256,
                        std::string_view route_path,
                        std::string_view warrant_reference,
                        std::string_view detail) {
    W.exec("LOCK TABLE security_audit_log IN EXCLUSIVE MODE");

    pqxx::result prev_res = W.exec(
        "SELECT entry_hash FROM security_audit_log ORDER BY audit_id DESC LIMIT 1"
    );

    const std::string prev_hash = prev_res.empty()
                                      ? std::string(64, '0')
                                      : std::string(prev_res[0][0].c_str());

    const std::string canonical_material =
        prev_hash + "|" +
        std::string(event_category) + "|" +
        std::string(actor_username) + "|" +
        std::string(device_cert_sha256) + "|" +
        std::string(route_path) + "|" +
        std::string(warrant_reference) + "|" +
        std::string(detail);

    const std::string entry_hash = sha256_hex_string(canonical_material);

    W.exec_params(
        "INSERT INTO security_audit_log "
        "(event_category, actor_username, device_cert_sha256, route_path, warrant_reference, detail, prev_hash, entry_hash) "
        "VALUES ($1, NULLIF($2, ''), NULLIF($3, ''), NULLIF($4, ''), NULLIF($5, ''), $6, $7, $8)",
        std::string(event_category),
        std::string(actor_username),
        std::string(device_cert_sha256),
        std::string(route_path),
        std::string(warrant_reference),
        std::string(detail),
        prev_hash,
        entry_hash
    );
}

// ------------------------------------------------------------------------------
// INTERNAL HELPER: COLLISION-FREE SUBNET IP ALLOCATION
// Serialised via pg_advisory_xact_lock; skips gateway IP and all live peers.
// ------------------------------------------------------------------------------
bool allocate_next_subnet_ip_in_tx(pqxx::work& W,
                                   std::string_view subnet_prefix,
                                   std::string& out_ip) {
    const EngineConfig& cfg = get_engine_config();
    W.exec_params("SELECT pg_advisory_xact_lock($1)", kIpAllocAdvisoryLockId);

    // Purge stale Jail reservations before scanning free octets
    W.exec(
        "UPDATE users SET temp_vpn_public_key = NULL, temp_vpn_ip_address = NULL, "
        "temp_mtls_fingerprint = NULL, provisioning_token = NULL, provisioning_expiry = NULL "
        "WHERE provisioning_expiry IS NOT NULL AND provisioning_expiry < NOW()"
    );

    std::unordered_set< int > reserved_octets;

    // Never collide with VPN_GATEWAY_IP from .env if it resides in this prefix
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

} // namespace

// ==============================================================================
// BOOTSTRAP & IDEMPOTENT SCHEMA VERIFICATION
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

            // Idempotent non-destructive upgrade guards for existing volumes
            W.exec("CREATE EXTENSION IF NOT EXISTS pgcrypto");
            W.exec("ALTER TABLE users DROP CONSTRAINT IF EXISTS users_vpn_ip_address_key");
            W.exec("ALTER TABLE users ADD COLUMN IF NOT EXISTS temp_mtls_fingerprint CHAR(64)");
            W.exec("ALTER TABLE users ADD COLUMN IF NOT EXISTS scrape_locked_until TIMESTAMP WITH TIME ZONE");
            W.exec("ALTER TABLE users ADD COLUMN IF NOT EXISTS scrape_lock_reason TEXT");
            W.exec("ALTER TABLE users ADD COLUMN IF NOT EXISTS created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW()");
            W.exec("ALTER TABLE users ADD COLUMN IF NOT EXISTS updated_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW()");

            W.exec(
                "CREATE TABLE IF NOT EXISTS vpn_devices ("
                "device_id UUID PRIMARY KEY DEFAULT gen_random_uuid(), "
                "machine_name VARCHAR(150) NOT NULL DEFAULT 'Unknown_Device', "
                "device_type VARCHAR(20) NOT NULL DEFAULT 'desktop' CHECK (device_type IN ('desktop', 'mobile')), "
                "vpn_public_key VARCHAR(64) NOT NULL UNIQUE, "
                "vpn_ip_address VARCHAR(20) NOT NULL UNIQUE, "
                "mtls_cert_sha256 CHAR(64) NOT NULL UNIQUE, "
                "mtls_cert_serial VARCHAR(64) NOT NULL, "
                "mtls_expires_at TIMESTAMP WITH TIME ZONE NOT NULL, "
                "is_active BOOLEAN NOT NULL DEFAULT TRUE, "
                "created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(), "
                "updated_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW())"
            );

            W.exec(
                "CREATE TABLE IF NOT EXISTS user_devices ("
                "user_id UUID NOT NULL REFERENCES users(user_id) ON DELETE CASCADE, "
                "device_id UUID NOT NULL REFERENCES vpn_devices(device_id) ON DELETE CASCADE, "
                "enrolled_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(), "
                "PRIMARY KEY (user_id, device_id))"
            );

            // Cel-Tech-Serv Pty Ltd - CTS Zero Trust Engine: permit 'mobile_web' keychain endpoints
            W.exec("ALTER TABLE vpn_devices DROP CONSTRAINT IF EXISTS vpn_devices_device_type_check");
            W.exec("ALTER TABLE vpn_devices ADD CONSTRAINT vpn_devices_device_type_check "
                   "CHECK (device_type IN ('desktop', 'mobile', 'mobile_web'))");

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

            W.exec(
                "CREATE TABLE IF NOT EXISTS warrant_authorisations ("
                "warrant_id UUID PRIMARY KEY DEFAULT gen_random_uuid(), "
                "warrant_reference VARCHAR(120) NOT NULL UNIQUE, "
                "issuing_authority VARCHAR(200) NOT NULL, "
                "document_sha256 CHAR(64) NOT NULL, "
                "target_user_id UUID NOT NULL REFERENCES users(user_id) ON DELETE RESTRICT, "
                "allowed_route_prefix VARCHAR(120) NOT NULL, "
                "authorised_by_user_id UUID NOT NULL REFERENCES users(user_id) ON DELETE RESTRICT, "
                "valid_from TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(), "
                "valid_until TIMESTAMP WITH TIME ZONE NOT NULL, "
                "is_revoked BOOLEAN NOT NULL DEFAULT FALSE, "
                "created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(), "
                "CHECK (valid_until > valid_from))"
            );

            W.exec(
                "CREATE TABLE IF NOT EXISTS security_audit_log ("
                "audit_id BIGSERIAL PRIMARY KEY, "
                "event_time TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(), "
                "event_category VARCHAR(64) NOT NULL, "
                "actor_username VARCHAR(100), "
                "device_cert_sha256 VARCHAR(64), "
                "route_path TEXT, "
                "warrant_reference VARCHAR(120), "
                "detail TEXT NOT NULL, "
                "prev_hash CHAR(64) NOT NULL, "
                "entry_hash CHAR(64) NOT NULL)"
            );

            pqxx::result res = W.exec("SELECT COUNT(*) FROM users");
            const int total_users = res.empty() ? 0 : res[0][0].as< int >();
            W.commit();

            CTS_LOG_INFO("CTS-DB", "PostgreSQL schema verified and stabilised (users=" +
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
// [LANDMARK START: SECTION_DB_ONBOARDING_ALLOCATION_GATE]
// Fail-closed bootstrap & active .cai allocation checks for Plane A lockouts
// ==============================================================================
bool is_master_admin_present() {
    try {
        pqxx::connection conn(get_engine_config().db_conn_string);
        pqxx::nontransaction N(conn);
        pqxx::result res = N.exec(
            "SELECT COUNT(*) FROM users WHERE role = 'Administrator' AND is_active = TRUE"
        );
        return !res.empty() && res[0][0].as< int >() > 0;
    } catch (const std::exception& e) {
        // Fail closed on SQL error so unauthenticated bootstrap trap stays locked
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
            "    SELECT 1 FROM users "
            "    WHERE is_active = TRUE "
            "      AND temp_vpn_ip_address IS NOT NULL "
            "      AND temp_mtls_fingerprint IS NOT NULL "
            "      AND provisioning_expiry IS NOT NULL "
            "      AND provisioning_expiry >= NOW() "
            "      AND (scrape_locked_until IS NULL OR scrape_locked_until < NOW())"
            ")"
        );
        const bool has_open = !res.empty() && res[0][0].as< bool >();
        CTS_DEBUG_TRACE("CTS-DB", std::string("Pending .cai allocation gate status: ") +
                                  (has_open ? "OPEN" : "LOCKED"));
        return has_open;
    } catch (const std::exception& e) {
        // Fail closed (false) so /download/client stays locked if PostgreSQL errors
        CTS_LOG_ERROR("CTS-DB", std::string("has_pending_user_onboarding_allocation() SQL error (failing closed): ") + e.what());
        return false;
    }
}
// ==============================================================================
// [LANDMARK END: SECTION_DB_ONBOARDING_ALLOCATION_GATE]
// ==============================================================================
// ==============================================================================
// WIREGUARD AF_UNIX GUARDIAN SYNCHRONISATION
// ==============================================================================
bool sync_wireguard_conf() {
    std::lock_guard< std::mutex > lock(g_wg_sync_mutex);
    CTS_DEBUG_TRACE("CTS-DB", "Building WireGuard active peer manifest from PostgreSQL...");

    try {
        pqxx::connection conn(get_engine_config().db_conn_string);
        pqxx::work W(conn);

        // 1. Purge expired temporary Jail peers
        W.exec(
            "UPDATE users SET temp_vpn_public_key = NULL, temp_vpn_ip_address = NULL, "
            "temp_mtls_fingerprint = NULL, provisioning_token = NULL, provisioning_expiry = NULL "
            "WHERE provisioning_expiry IS NOT NULL AND provisioning_expiry < NOW()"
        );

        std::vector< WgPeerManifestEntry > manifest;
        std::unordered_set< std::string > seen_pubkeys;
        std::unordered_set< std::string > seen_ips;

        // 2. Collect active, un-quarantined temporary Jail onboarding peers
        pqxx::result jail_res = W.exec(
            "SELECT username, temp_vpn_public_key, temp_vpn_ip_address "
            "FROM users "
            "WHERE is_active = TRUE "
            "  AND (scrape_locked_until IS NULL OR scrape_locked_until < NOW()) "
            "  AND temp_vpn_public_key IS NOT NULL "
            "  AND temp_vpn_ip_address IS NOT NULL "
            "  AND (provisioning_expiry IS NULL OR provisioning_expiry >= NOW()) "
            "ORDER BY username ASC"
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

        // 3. Collect active permanent hardware endpoints that have at least one
        //    active, un-quarantined operator bound via user_devices
        pqxx::result dev_res = W.exec(
            "SELECT d.machine_name, d.vpn_public_key, d.vpn_ip_address "
            "FROM vpn_devices d "
            "WHERE d.is_active = TRUE "
            "  AND d.mtls_expires_at > NOW() "
            "  AND EXISTS ("
            "      SELECT 1 FROM user_devices ud "
            "      JOIN users u ON u.user_id = ud.user_id "
            "      WHERE ud.device_id = d.device_id "
            "        AND u.is_active = TRUE "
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
// TAMPER-EVIDENT SHA-256 HASH-CHAINED SECURITY AUDIT LEDGER
// ==============================================================================
bool append_security_audit_log(std::string_view event_category,
                               std::string_view actor_username,
                               std::string_view device_cert_sha256,
                               std::string_view route_path,
                               std::string_view warrant_reference,
                               std::string_view detail) {
    try {
        pqxx::connection conn(get_engine_config().db_conn_string);
        pqxx::work W(conn);
        append_audit_in_tx(W, event_category, actor_username, device_cert_sha256, route_path, warrant_reference, detail);
        W.commit();
        return true;
    } catch (const std::exception& e) {
        CTS_LOG_ERROR("CTS-DB", std::string("append_security_audit_log() failed: ") + e.what());
        return false;
    }
}

std::string get_security_audit_log_json(int limit) {
    const int clamped_limit = (limit < 1) ? 50 : ((limit > 1000) ? 1000 : limit);
    try {
        pqxx::connection conn(get_engine_config().db_conn_string);
        pqxx::nontransaction N(conn);
        pqxx::result res = N.exec_params(
            "SELECT audit_id, event_time, event_category, actor_username, device_cert_sha256, "
            "route_path, warrant_reference, detail, prev_hash, entry_hash "
            "FROM security_audit_log ORDER BY audit_id DESC LIMIT $1",
            clamped_limit
        );

        nlohmann::json arr = nlohmann::json::array();
        for (const auto& row : res) {
            nlohmann::json item;
            item["audit_id"]           = row["audit_id"].as< int64_t >();
            item["event_time"]         = row["event_time"].c_str();
            item["event_category"]     = row["event_category"].c_str();
            item["actor_username"]     = row["actor_username"].is_null() ? nlohmann::json(nullptr) : nlohmann::json(row["actor_username"].c_str());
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
        CTS_LOG_ERROR("CTS-DB", std::string("get_security_audit_log_json() failed: ") + e.what());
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

        // 1. Check permanent trusted hardware ledger first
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

        // 2. If route permits Phase 2 device adoption, check ephemeral Jail certs
        if (allow_jail_bootstrap) {
            pqxx::result jail_res = N.exec_params(
                "SELECT user_id, temp_vpn_ip_address "
                "FROM users "
                "WHERE temp_mtls_fingerprint = $1 "
                "  AND is_active = TRUE "
                "  AND (scrape_locked_until IS NULL OR scrape_locked_until < NOW()) "
                "  AND (provisioning_expiry IS NULL OR provisioning_expiry >= NOW())",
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
                                     std::string_view actor_username) {
    ProvisionResult out{};
    const EngineConfig& cfg = get_engine_config();

    CTS_DEBUG_TRACE("CTS-DB", "Entering create_user_with_cai() for username=" + std::string(username));

    // CWE-20 Boundary Allow-List Validation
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
    if (!Validate::is_valid_device_type(target_device_type)) {
        out.error_message = "Invalid target device type (expected desktop or mobile)";
        return out;
    }
    if (plain_secret.size() < 6 || plain_secret.size() > 128) {
        out.error_message = "Onboarding secret outside permitted length bounds";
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

        pqxx::result ins = W.exec_params(
            "INSERT INTO users "
            "(username, full_name, email_address, role, password_hash, "
            " temp_vpn_public_key, temp_vpn_ip_address, temp_mtls_fingerprint, "
            " provisioning_expiry, must_change_password) "
            "VALUES ($1, $2, NULLIF($3, ''), $4, $5, $6, $7, $8, "
            "        NOW() + make_interval(secs => $9), TRUE) "
            "RETURNING user_id",
            std::string(username),
            std::string(full_name),
            std::string(email_or_empty),
            std::string(role),
            pw_hash_str,
            out.cai_token.public_key_b64,
            out.cai_token.assigned_ip,
            out.cai_token.jail_mtls_sha256,
            cfg.pki_jail_validity_sec
        );

        out.user_id = ins[0][0].c_str();

        append_audit_in_tx(
            W,
            "USER_PROVISIONED",
            actor_username,
            out.cai_token.jail_mtls_sha256,
            "/api/v1/users",
            "",
            "Provisioned user '" + std::string(username) + "' with role '" + std::string(role) +
            "' and Jail IP " + out.cai_token.assigned_ip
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

        // Locate candidate user(s) eligible for handover
        pqxx::result candidates;
        if (mtls_peer.is_jail_bootstrap) {
            // Strict binding: Jail mTLS cert can ONLY adopt the exact user it was minted for
            candidates = W.exec_params(
                "SELECT user_id, username, password_hash FROM users "
                "WHERE user_id = $1 AND is_active = TRUE "
                "  AND (scrape_locked_until IS NULL OR scrape_locked_until < NOW())",
                mtls_peer.jail_user_id
            );
        } else if (!username_hint.empty()) {
            // Adding an additional operator to an already-adopted multi-user desktop .cai
            candidates = W.exec_params(
                "SELECT user_id, username, password_hash FROM users "
                "WHERE username = $1 AND is_active = TRUE "
                "  AND (scrape_locked_until IS NULL OR scrape_locked_until < NOW())",
                std::string(username_hint)
            );
        } else {
            candidates = W.exec(
                "SELECT user_id, username, password_hash FROM users "
                "WHERE temp_vpn_ip_address IS NOT NULL AND is_active = TRUE "
                "  AND (scrape_locked_until IS NULL OR scrape_locked_until < NOW())"
            );
        }

        std::string matched_user_id;
        std::string matched_username;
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
                break;
            }
        }

        if (matched_user_id.empty()) {
            CTS_LOG_WARN("CTS-DB", "Device handover rejected: credential verification failed.");
            out.error_message = "Invalid handover credentials or expired onboarding window";
            return out;
        }

        // Check whether this physical endpoint already exists in vpn_devices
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

            // Enforce strict single-user lock on mobile .cai endpoints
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

        // Bind operator to hardware endpoint (idempotent for re-enrolment)
        W.exec_params(
            "INSERT INTO user_devices (user_id, device_id) VALUES ($1, $2) "
            "ON CONFLICT (user_id, device_id) DO NOTHING",
            matched_user_id, device_id
        );

        // [LANDMARK START: SECTION_HANDOVER_BURN_JAIL_MTLS]
        // Burn temp_mtls_fingerprint immediately (closing /download/client and
        // preventing Jail mTLS replay) while keeping temp_vpn_ip_address in wg0
        // for jail_handover_grace_sec so the HTTP 200 flushes cleanly.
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
        // [LANDMARK END: SECTION_HANDOVER_BURN_JAIL_MTLS]

        append_audit_in_tx(
            W,
            "DEVICE_HANDOVER_COMPLETE",
            matched_username,
            signed_cert.sha256_fingerprint,
            "/api/v1/bootstrap/device-handover",
            "",
            "Adopted " + std::string(device_type) + " '" + std::string(machine_name) +
            "' at permanent IP " + permanent_ip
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
            "SELECT user_id, password_hash, role, is_active, must_change_password, "
            "       (scrape_locked_until IS NOT NULL AND scrape_locked_until >= NOW()) AS is_quarantined "
            "FROM users WHERE username = $1",
            std::string(username)
        );

        if (ures.empty()) {
            CTS_DEBUG_TRACE("CTS-DB", "Auth rejected: unknown user=" + std::string(username));
            res.rejection_reason = "Invalid username or password";
            return res;
        }

        const std::string uid  = ures[0]["user_id"].c_str();
        const bool is_active   = ures[0]["is_active"].as< bool >();
        const bool quarantined = ures[0]["is_quarantined"].as< bool >();

        if (!is_active) {
            append_audit_in_tx(W, "AUTH_REJECTED_SUSPENDED", username, "", "/api/v1/auth/login", "",
                               "Suspended user attempted login from " + mtls_peer.machine_name);
            W.commit();
            res.rejection_reason = "Account is suspended";
            return res;
        }

        if (quarantined) {
            append_audit_in_tx(W, "AUTH_REJECTED_QUARANTINED", username, "", "/api/v1/auth/login", "",
                               "Scrape-quarantined user attempted login from " + mtls_peer.machine_name);
            W.commit();
            res.is_quarantined   = true;
            res.rejection_reason = "Account temporarily quarantined by anti-scraping circuit breaker";
            return res;
        }

        // Enforce device-to-user enrolment binding (strict 1:1 on mobile; enrolled vault on desktop)
        pqxx::result binding = W.exec_params(
            "SELECT 1 FROM user_devices WHERE user_id = $1 AND device_id = $2",
            uid, mtls_peer.device_id
        );
        if (binding.empty()) {
            append_audit_in_tx(W, "AUTH_REJECTED_UNBOUND_DEVICE", username, "", "/api/v1/auth/login", "",
                               "User attempted login from unenrolled " + mtls_peer.device_type +
                               " endpoint '" + mtls_peer.machine_name + "'");
            W.commit();
            res.rejection_reason = "Operator is not enrolled in this endpoint's .cai vault";
            return res;
        }

        const std::string stored_hash = ures[0]["password_hash"].c_str();
        if (crypto_pwhash_str_verify(stored_hash.c_str(), password.data(), password.size()) != 0) {
            append_audit_in_tx(W, "AUTH_REJECTED_BAD_PASSWORD", username, "", "/api/v1/auth/login", "",
                               "Invalid password from endpoint '" + mtls_peer.machine_name + "'");
            W.commit();
            res.rejection_reason = "Invalid username or password";
            return res;
        }

        W.exec_params("UPDATE users SET last_login = NOW(), updated_at = NOW() WHERE user_id = $1", uid);
        append_audit_in_tx(W, "AUTH_SUCCESS", username, "", "/api/v1/auth/login", "",
                           "Authenticated on " + mtls_peer.device_type + " '" + mtls_peer.machine_name + "'");
        W.commit();

        res.authenticated        = true;
        res.user_id              = uid;
        res.username             = std::string(username);
        res.role                 = ures[0]["role"].c_str();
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
                  "WHERE user_id = $2",
                  pw_hash_str, std::string(target_identifier))
            : W.exec_params(
                  "UPDATE users SET password_hash = $1, must_change_password = FALSE, "
                  "reset_token = NULL, reset_token_expiry = NULL, updated_at = NOW() "
                  "WHERE username = $2",
                  pw_hash_str, std::string(target_identifier));

        if (res.affected_rows() == 0) {
            return false;
        }

        append_audit_in_tx(W, "PASSWORD_UPDATED", actor_username, "", "/api/v1/users/password", "",
                           "Updated password for target '" + std::string(target_identifier) + "'");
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
                  "RETURNING username, full_name, email_address",
                  token_sha256, cfg.reset_token_ttl_sec, std::string(username_or_email))
            : W.exec_params(
                  "UPDATE users SET reset_token = $1, "
                  "reset_token_expiry = NOW() + make_interval(secs => $2), updated_at = NOW() "
                  "WHERE username = $3 AND is_active = TRUE AND email_address IS NOT NULL "
                  "RETURNING username, full_name, email_address",
                  token_sha256, cfg.reset_token_ttl_sec, std::string(username_or_email));

        if (res.empty()) {
            return false;
        }

        out_full_name = res[0]["full_name"].is_null() ? res[0]["username"].c_str() : res[0]["full_name"].c_str();
        out_email     = res[0]["email_address"].c_str();

        append_audit_in_tx(W, "PASSWORD_RESET_REQUESTED", res[0]["username"].c_str(), "",
                           "/api/v1/auth/request-reset", "", "Issued hashed 6-digit password reset token");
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
            "SELECT user_id, reset_token FROM users "
            "WHERE username = $1 AND is_active = TRUE "
            "  AND reset_token IS NOT NULL AND reset_token_expiry >= NOW() FOR UPDATE",
            std::string(username)
        );

        if (res.empty()) {
            return false;
        }

        const std::string stored_token_hash = res[0]["reset_token"].c_str();
        if (stored_token_hash.size() != candidate_hash.size() ||
            sodium_memcmp(stored_token_hash.data(), candidate_hash.data(), candidate_hash.size()) != 0) {
            append_audit_in_tx(W, "PASSWORD_RESET_FAILED", username, "", "/api/v1/auth/confirm-reset", "",
                               "Invalid reset PIN submitted");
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
                           "Password reset completed via verified token");
        W.commit();
        return true;
    } catch (const std::exception& e) {
        CTS_LOG_ERROR("CTS-DB", std::string("complete_password_reset() failed: ") + e.what());
        return false;
    }
}

// ==============================================================================
// IDENTITY & DEVICE LEDGER ADMINISTRATION
// ==============================================================================
std::string get_all_users_json() {
    try {
        pqxx::connection conn(get_engine_config().db_conn_string);
        pqxx::nontransaction N(conn);
        pqxx::result res = N.exec(
            "SELECT user_id, username, full_name, email_address, role, is_active, "
            "       vpn_ip_address, last_login, profile_photo_path, "
            "       scrape_locked_until, scrape_lock_reason "
            "FROM users ORDER BY username ASC"
        );

        nlohmann::json users = nlohmann::json::array();
        for (const auto& row : res) {
            nlohmann::json u;
            u["user_id"]             = row["user_id"].c_str();
            u["username"]            = row["username"].c_str();
            u["role"]                = row["role"].c_str();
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
        CTS_LOG_ERROR("CTS-DB", std::string("get_all_users_json() failed: ") + e.what());
        return "[]";
    }
}

std::string get_all_devices_json() {
    try {
        pqxx::connection conn(get_engine_config().db_conn_string);
        pqxx::nontransaction N(conn);
        pqxx::result res = N.exec(
            "SELECT d.device_id, d.machine_name, d.device_type, d.vpn_ip_address, "
            "       d.mtls_cert_sha256, d.mtls_expires_at, d.is_active, "
            "       COALESCE(string_agg(u.username, ', ' ORDER BY u.username), '') AS bound_users "
            "FROM vpn_devices d "
            "LEFT JOIN user_devices ud ON ud.device_id = d.device_id "
            "LEFT JOIN users u ON u.user_id = ud.user_id "
            "GROUP BY d.device_id ORDER BY d.created_at DESC"
        );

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
        CTS_LOG_ERROR("CTS-DB", std::string("get_all_devices_json() failed: ") + e.what());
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

bool update_user_profile(std::string_view user_id,
                         std::string_view full_name,
                         std::string_view role,
                         std::string_view photo_path,
                         std::string_view actor_username) {
    if (!Validate::is_valid_uuid(user_id) ||
        !Validate::is_valid_full_name(full_name) ||
        !Validate::is_valid_role(role)) {
        return false;
    }

    try {
        pqxx::connection conn(get_engine_config().db_conn_string);
        pqxx::work W(conn);

        // Guard against demoting the last active Administrator
        if (role != "Administrator") {
            pqxx::result adm = W.exec_params(
                "SELECT COUNT(*) FROM users WHERE role = 'Administrator' AND is_active = TRUE AND user_id <> $1",
                std::string(user_id)
            );
            if (adm.empty() || adm[0][0].as< int >() == 0) {
                CTS_LOG_WARN("CTS-DB", "Blocked demotion of final active Administrator.");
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
            return false;
        }

        append_audit_in_tx(W, "USER_PROFILE_UPDATED", actor_username, "", "/api/v1/users", "",
                           "Updated profile/role for user_id=" + std::string(user_id));
        W.commit();
        return true;
    } catch (const std::exception& e) {
        CTS_LOG_ERROR("CTS-DB", std::string("update_user_profile() failed: ") + e.what());
        return false;
    }
}

bool toggle_user_status(std::string_view user_id,
                        bool is_active,
                        std::string_view actor_username,
                        std::string& out_error) {
    if (!Validate::is_valid_uuid(user_id)) {
        out_error = "Invalid user_id UUID";
        return false;
    }

    try {
        pqxx::connection conn(get_engine_config().db_conn_string);
        pqxx::work W(conn);

        if (!is_active) {
            pqxx::result adm = W.exec_params(
                "SELECT COUNT(*) FROM users WHERE role = 'Administrator' AND is_active = TRUE AND user_id <> $1",
                std::string(user_id)
            );
            if (adm.empty() || adm[0][0].as< int >() == 0) {
                out_error = "Cannot suspend the final active System Administrator";
                return false;
            }
        }

        pqxx::result res = W.exec_params(
            "UPDATE users SET is_active = $1, updated_at = NOW() WHERE user_id = $2 RETURNING username",
            is_active, std::string(user_id)
        );
        if (res.empty()) {
            out_error = "Target user not found";
            return false;
        }

        append_audit_in_tx(
            W,
            is_active ? "USER_ACTIVATED" : "USER_SUSPENDED",
            actor_username,
            "",
            "/api/v1/users/status",
            "",
            std::string(is_active ? "Activated " : "Suspended ") + "operator '" + res[0]["username"].c_str() + "'"
        );
        W.commit();

        sync_wireguard_conf();
        return true;
    } catch (const std::exception& e) {
        CTS_LOG_ERROR("CTS-DB", std::string("toggle_user_status() failed: ") + e.what());
        out_error = "Database status update failed";
        return false;
    }
}

bool delete_user(std::string_view user_id,
                 std::string_view actor_username,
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

        pqxx::result adm = W.exec_params(
            "SELECT COUNT(*) FROM users WHERE role = 'Administrator' AND is_active = TRUE AND user_id <> $1",
            std::string(user_id)
        );
        if (adm.empty() || adm[0][0].as< int >() == 0) {
            out_error = "Cannot delete the final active System Administrator";
            return false;
        }

        pqxx::result res = W.exec_params(
            "DELETE FROM users WHERE user_id = $1 RETURNING username, profile_photo_path",
            std::string(user_id)
        );
        if (res.empty()) {
            out_error = "Target user not found";
            return false;
        }

        if (!res[0]["profile_photo_path"].is_null()) {
            out_deleted_photo_path = res[0]["profile_photo_path"].c_str();
        }

        // Clean up any hardware endpoints that now have zero remaining enrolled operators
        W.exec(
            "DELETE FROM vpn_devices d "
            "WHERE NOT EXISTS (SELECT 1 FROM user_devices ud WHERE ud.device_id = d.device_id)"
        );

        append_audit_in_tx(W, "USER_DELETED", actor_username, "", "/api/v1/users", "",
                           "Permanently deleted operator '" + std::string(res[0]["username"].c_str()) + "'");
        W.commit();

        sync_wireguard_conf();
        return true;
    } catch (const std::exception& e) {
        CTS_LOG_ERROR("CTS-DB", std::string("delete_user() failed: ") + e.what());
        out_error = "Cannot delete user (referenced by active warrant or audit retention constraint)";
        return false;
    }
}

bool revoke_device(std::string_view device_id, std::string_view actor_username) {
    if (!Validate::is_valid_uuid(device_id)) {
        return false;
    }
    try {
        pqxx::connection conn(get_engine_config().db_conn_string);
        pqxx::work W(conn);
        pqxx::result res = W.exec_params(
            "UPDATE vpn_devices SET is_active = FALSE, updated_at = NOW() WHERE device_id = $1 RETURNING machine_name",
            std::string(device_id)
        );
        if (res.empty()) {
            return false;
        }
        append_audit_in_tx(W, "DEVICE_REVOKED", actor_username, "", "/api/v1/devices", "",
                           "Revoked endpoint '" + std::string(res[0]["machine_name"].c_str()) + "'");
        W.commit();
        sync_wireguard_conf();
        return true;
    } catch (const std::exception& e) {
        CTS_LOG_ERROR("CTS-DB", std::string("revoke_device() failed: ") + e.what());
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
// ANTI-SCRAPING QUARANTINE & SCOPED WARRANT PIPELINE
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
        W.exec_params(
            "UPDATE users SET scrape_locked_until = NOW() + make_interval(secs => $1), "
            "scrape_lock_reason = $2, updated_at = NOW() WHERE username = $3",
            cfg.antiscrape_lockout_sec, reason, std::string(username)
        );
        append_audit_in_tx(W, "ANTISCRAPE_CIRCUIT_TRIPPED", username, device_cert_sha256,
                           route_path, "", reason);
        W.commit();

        sync_wireguard_conf();
        return true;
    } catch (const std::exception& e) {
        CTS_LOG_ERROR("CTS-DB", std::string("lock_user_for_scraping() failed: ") + e.what());
        return false;
    }
}

bool clear_user_scrape_lock(std::string_view target_user_id,
                            std::string_view admin_username,
                            std::string_view admin_cert_sha256) {
    if (!Validate::is_valid_uuid(target_user_id)) {
        return false;
    }
    try {
        pqxx::connection conn(get_engine_config().db_conn_string);
        pqxx::work W(conn);
        pqxx::result res = W.exec_params(
            "UPDATE users SET scrape_locked_until = NULL, scrape_lock_reason = NULL, updated_at = NOW() "
            "WHERE user_id = $1 RETURNING username",
            std::string(target_user_id)
        );
        if (res.empty()) {
            return false;
        }
        const std::string unlocked_user = res[0]["username"].c_str();
        append_audit_in_tx(W, "ANTISCRAPE_QUARANTINE_CLEARED", admin_username, admin_cert_sha256,
                           "/api/v1/users/unlock-scrape", "",
                           "Cleared anti-scraping quarantine for '" + unlocked_user + "'");
        W.commit();

        AntiScrape::clear_principal(unlocked_user);
        sync_wireguard_conf();
        return true;
    } catch (const std::exception& e) {
        CTS_LOG_ERROR("CTS-DB", std::string("clear_user_scrape_lock() failed: ") + e.what());
        return false;
    }
}

bool check_active_warrant(std::string_view target_username,
                          std::string_view route_path,
                          std::string& out_warrant_reference) {
    out_warrant_reference.clear();
    if (!Validate::is_valid_username(target_username)) {
        return false;
    }
    try {
        pqxx::connection conn(get_engine_config().db_conn_string);
        pqxx::nontransaction N(conn);
        pqxx::result res = N.exec_params(
            "SELECT w.warrant_reference, w.allowed_route_prefix "
            "FROM warrant_authorisations w "
            "JOIN users u ON u.user_id = w.target_user_id "
            "WHERE u.username = $1 "
            "  AND w.is_revoked = FALSE "
            "  AND NOW() BETWEEN w.valid_from AND w.valid_until "
            "ORDER BY w.created_at DESC",
            std::string(target_username)
        );

        for (const auto& row : res) {
            const std::string prefix = row["allowed_route_prefix"].c_str();
            if (!prefix.empty() && route_path.starts_with(prefix)) {
                out_warrant_reference = row["warrant_reference"].c_str();
                return true;
            }
        }
        return false;
    } catch (const std::exception& e) {
        CTS_LOG_ERROR("CTS-DB", std::string("check_active_warrant() failed: ") + e.what());
        return false;
    }
}

bool create_warrant_authorisation(std::string_view warrant_reference,
                                  std::string_view issuing_authority,
                                  std::string_view document_sha256,
                                  std::string_view target_user_id,
                                  std::string_view allowed_route_prefix,
                                  int valid_hours,
                                  std::string_view authorised_by_user_id,
                                  std::string_view admin_username,
                                  std::string& out_error) {
    if (!Validate::is_valid_warrant_ref(warrant_reference) ||
        !Validate::is_valid_full_name(issuing_authority) ||
        !Validate::is_valid_sha256_hex(document_sha256) ||
        !Validate::is_valid_uuid(target_user_id) ||
        !Validate::is_valid_route_prefix(allowed_route_prefix) ||
        !Validate::is_valid_uuid(authorised_by_user_id) ||
        valid_hours < 1 || valid_hours > 720) {
        out_error = "Warrant parameters failed CWE-20 allow-list validation";
        return false;
    }

    try {
        pqxx::connection conn(get_engine_config().db_conn_string);
        pqxx::work W(conn);
        W.exec_params(
            "INSERT INTO warrant_authorisations "
            "(warrant_reference, issuing_authority, document_sha256, target_user_id, "
            " allowed_route_prefix, authorised_by_user_id, valid_from, valid_until) "
            "VALUES ($1, $2, $3, $4, $5, $6, NOW(), NOW() + make_interval(hours => $7))",
            std::string(warrant_reference),
            std::string(issuing_authority),
            std::string(document_sha256),
            std::string(target_user_id),
            std::string(allowed_route_prefix),
            std::string(authorised_by_user_id),
            valid_hours
        );

        append_audit_in_tx(
            W,
            "WARRANT_REGISTERED",
            admin_username,
            "",
            allowed_route_prefix,
            warrant_reference,
            "Registered scoped Warrant '" + std::string(warrant_reference) + "' issued by '" +
            std::string(issuing_authority) + "' (PDF SHA-256: " + std::string(document_sha256) +
            ") for " + std::to_string(valid_hours) + "h"
        );
        W.commit();
        return true;
    } catch (const std::exception& e) {
        CTS_LOG_ERROR("CTS-DB", std::string("create_warrant_authorisation() failed: ") + e.what());
        out_error = "Database rejected warrant registration (duplicate reference or unknown user)";
        return false;
    }
}

bool revoke_warrant_authorisation(std::string_view warrant_id,
                                  std::string_view admin_username) {
    if (!Validate::is_valid_uuid(warrant_id)) {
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
        append_audit_in_tx(W, "WARRANT_REVOKED", admin_username, "", "/api/v1/warrants",
                           res[0]["warrant_reference"].c_str(), "Warrant revoked immediately");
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
            "       u.username AS target_username, w.allowed_route_prefix, "
            "       adm.username AS authorised_by, w.valid_from, w.valid_until, w.is_revoked "
            "FROM warrant_authorisations w "
            "JOIN users u ON u.user_id = w.target_user_id "
            "JOIN users adm ON adm.user_id = w.authorised_by_user_id "
            "ORDER BY w.created_at DESC"
        );

        nlohmann::json arr = nlohmann::json::array();
        for (const auto& row : res) {
            nlohmann::json item;
            item["warrant_id"]           = row["warrant_id"].c_str();
            item["warrant_reference"]    = row["warrant_reference"].c_str();
            item["issuing_authority"]    = row["issuing_authority"].c_str();
            item["document_sha256"]      = row["document_sha256"].c_str();
            item["target_username"]      = row["target_username"].c_str();
            item["allowed_route_prefix"] = row["allowed_route_prefix"].c_str();
            item["authorised_by"]        = row["authorised_by"].c_str();
            item["valid_from"]           = row["valid_from"].c_str();
            item["valid_until"]          = row["valid_until"].c_str();
            item["is_revoked"]           = row["is_revoked"].as< bool >();
            arr.push_back(std::move(item));
        }
        return arr.dump();
    } catch (const std::exception& e) {
        CTS_LOG_ERROR("CTS-DB", std::string("get_all_warrants_json() failed: ") + e.what());
        return "[]";
    }
}

} // namespace DB
} // namespace CTS