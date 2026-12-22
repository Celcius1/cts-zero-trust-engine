// ==============================================================================
// CTS ZERO TRUST ENGINE - CONFIG, mTLS PKI, ANTI-SCRAPING & CRYPTO (HEADER)
// Copyright (C) 2026 Cel-Tech-Serv Pty Ltd (https://celtechserv.com)
//
// License: GNU Affero General Public License v3.0 or later (AGPL-3.0-or-later)
// Attribution to Cel-Tech-Serv Pty Ltd must be preserved in all redistributions
// and derivative works in accordance with AGPLv3 Section 7.
// ==============================================================================
#pragma once

#include "cstdint"
#include "openssl/ssl.h"
#include "string"
#include "string_view"
#include "vector"

namespace CTS {

// ------------------------------------------------------------------------------
// CEL-TECH-SERV PTY LTD BRAND & LICENCE ATTRIBUTION CONSTANTS
// (Legal software attribution tags; never environment-specific config)
// ------------------------------------------------------------------------------
inline constexpr std::string_view kVendorName    = "Cel-Tech-Serv Pty Ltd";
inline constexpr std::string_view kEngineName    = "CTS Zero Trust Engine";
inline constexpr std::string_view kEngineLicense = "AGPL-3.0-or-later";
inline constexpr std::string_view kSduiVendorTag = "CTS Zero Trust Engine Software Master SDUI";

// ------------------------------------------------------------------------------
// IMMUTABLE STARTUP CONFIGURATION
// Every single deployment variable is loaded strictly from .env once at boot
// via init_engine_config(). Zero hardcoded IPs, ports, domains, or limits.
// ------------------------------------------------------------------------------
struct EngineConfig {
    bool debug_enabled{false};

    // Network & Split-Plane Gateway Ports
    std::string api_internal_ip{};
    int bootstrap_port{0};
    int mtls_port{0};
    std::string api_domain{};
    std::string cors_origin{};

    // Filesystem Directories
    std::string config_dir{};
    std::string avatars_dir{};
    std::string pki_dir{};
    std::string ca_cert_path{};
    std::string ca_key_path{};
    std::string server_cert_path{};
    std::string server_key_path{};

    // Internal ECDSA P-256 PKI Parameters
    std::string pki_country{};
    std::string pki_state{};
    int pki_ca_validity_days{0};
    int pki_server_validity_days{0};
    int pki_client_validity_days{0};
    int pki_jail_validity_sec{0};

    // Dual-TTL Session Auto-Logout Limits
    int session_idle_ttl_sec{0};
    int session_max_ttl_sec{0};

    // Behavioral Anti-Scraping Circuit-Breaker Thresholds
    int antiscrape_window_sec{0};
    std::size_t mobile_max_req_per_window{0};
    std::size_t mobile_max_bytes_per_window{0};
    std::size_t mobile_max_distinct_paths_per_window{0};
    std::size_t desktop_max_req_per_window{0};
    std::size_t desktop_max_bytes_per_window{0};
    std::size_t desktop_max_distinct_paths_per_window{0};

    // PostgreSQL Connection Settings
    std::string db_host{};
    std::string db_port{};
    std::string db_user{};
    std::string db_password{};
    std::string db_name{};
    std::string db_conn_string{};

    // WireGuard & AF_UNIX Socket Guardian Settings
    std::string vpn_external_ip{};
    int vpn_port{0};
    std::string vpn_server_pubkey{};
    std::string vpn_gateway_ip{};
    std::string vpn_trusted_prefix{};
    std::string vpn_jail_prefix{};
    std::string wg_guardian_socket{};

    // SMTP Settings
    std::string smtp_host{};
    int smtp_port{0};
    std::string smtp_user{};
    std::string smtp_password{};

    // Database Boot, Subnet Octet Pool & Quarantine Timers (Loaded from .env)
    int db_boot_retries{0};
    int db_boot_retry_delay_sec{0};
    int vpn_pool_start_octet{0};
    int vpn_pool_end_octet{0};
    int jail_handover_grace_sec{0};
    int reset_token_ttl_sec{0};
    int antiscrape_lockout_sec{0};

    // SMTP TLS & Contact Branding (Loaded from .env)
    bool smtp_tls_verify{true};
    std::string smtp_ca_path{};
    std::string support_email{};

    // Mobile Web definitions
    int mobile_enroll_ttl_sec{0};
    int mobile_web_idle_ttl_sec{0};
    int mobile_web_max_ttl_sec{0};
    std::size_t mobile_web_max_req_per_window{0};
    std::size_t mobile_web_max_bytes_per_window{0};
    std::size_t mobile_web_max_distinct_paths_per_window{0};
    bool pkcs12_legacy_compat{true};

    // Gateway handlers
    std::string public_dir{};
    std::string app_ipc_dir{};
    std::string app_registry_socket{};
    int app_health_interval_sec{0};
    int app_health_timeout_sec{0};
    int app_health_max_failures{0};
    bool api_discovery_enabled{false};
};

// Loads all variables from .env once at startup; returns false (fail-closed)
// if any mandatory variable is missing or out of bounds.
bool init_engine_config();
const EngineConfig& get_engine_config() noexcept;

// ------------------------------------------------------------------------------
// LOGGING & CONDITIONAL ROUTINE TRACING (Cel-Tech-Serv Debug Standard)
// ------------------------------------------------------------------------------
enum class LogLevel {
    Debug,
    Info,
    Warn,
    Error,
    Fatal
};

void log_event(LogLevel level, std::string_view component, std::string_view message);

#define CTS_DEBUG_TRACE(comp, msg_expr)                                      \
    do {                                                                     \
        if (::CTS::get_engine_config().debug_enabled) {                      \
            ::CTS::log_event(::CTS::LogLevel::Debug, (comp), (msg_expr));    \
        }                                                                    \
    } while (false)

#define CTS_LOG_INFO(comp, msg_expr)  ::CTS::log_event(::CTS::LogLevel::Info,  (comp), (msg_expr))
#define CTS_LOG_WARN(comp, msg_expr)  ::CTS::log_event(::CTS::LogLevel::Warn,  (comp), (msg_expr))
#define CTS_LOG_ERROR(comp, msg_expr) ::CTS::log_event(::CTS::LogLevel::Error, (comp), (msg_expr))
#define CTS_LOG_FATAL(comp, msg_expr) ::CTS::log_event(::CTS::LogLevel::Fatal, (comp), (msg_expr))

// ------------------------------------------------------------------------------
// [LANDMARK START: SECTION_VALIDATE_DECLARATIONS]
// CWE-20 STRICT ALLOW-LIST INPUT VALIDATORS (MULTI-TENANT & WARRANT SCOPE)
// ------------------------------------------------------------------------------
namespace Validate {
    std::string trim_ascii(std::string_view sv);
    bool is_valid_uuid(std::string_view input) noexcept;
    bool is_valid_username(std::string_view input) noexcept;
    bool is_valid_role(std::string_view input) noexcept;
    bool is_valid_tenancy_id(std::string_view input) noexcept;
    bool is_valid_tenancy_tier(std::string_view input) noexcept;
    bool is_valid_resource_scope(std::string_view input) noexcept;
    bool is_valid_email(std::string_view input) noexcept;
    bool is_valid_full_name(std::string_view input) noexcept;
    bool is_valid_six_digit_pin(std::string_view input) noexcept;
    bool is_valid_password_bounds(std::string_view input) noexcept;
    bool is_valid_wg_pubkey(std::string_view input) noexcept;
    bool is_valid_device_type(std::string_view input) noexcept;
    bool is_valid_machine_name(std::string_view input) noexcept;
    bool is_valid_app_id(std::string_view input) noexcept;
    bool is_valid_sha256_hex(std::string_view input) noexcept;
    bool is_valid_route_prefix(std::string_view input) noexcept;
    bool is_valid_warrant_ref(std::string_view input) noexcept;
    bool is_valid_ipv4(std::string_view input) noexcept;
} // namespace Validate
// [LANDMARK END: SECTION_VALIDATE_DECLARATIONS]

// ------------------------------------------------------------------------------
// SOVEREIGN INTERNAL mTLS PKI ENGINE (ECDSA P-256 / OpenSSL 3.0)
// ------------------------------------------------------------------------------
namespace PKI {
    struct IssuedClientCert {
        std::string cert_pem;
        std::string private_key_pem;
        std::string root_ca_pem;
        std::string sha256_fingerprint;
        std::string serial_hex;
        int64_t expires_unix{0};
    };

    bool init_or_load_internal_ca();
    std::string get_root_ca_pem();
    IssuedClientCert issue_ephemeral_jail_cert(std::string_view username);

    // Signs a client CSR using PKI_CLIENT_VALIDITY_DAYS from .env
    bool sign_device_csr(std::string_view csr_pem,
                         std::string_view machine_name,
                         std::string_view device_type,
                         IssuedClientCert& out_cert,
                         std::string& out_error);

    bool extract_peer_mtls_identity(const SSL* ssl_session,
                                    std::string& out_sha256_hex,
                                    std::string& out_org_unit);
} // namespace PKI

// ------------------------------------------------------------------------------
// BEHAVIORAL ANTI-SCRAPING DETECTOR
// ------------------------------------------------------------------------------
namespace AntiScrape {
    struct Verdict {
        bool allowed{true};
        std::string violation_code{};
        std::string detail{};
    };

    Verdict inspect_request(std::string_view principal_key,
                            std::string_view device_type,
                            std::string_view route_path,
                            bool warrant_exempt);

    Verdict record_egress_bytes(std::string_view principal_key,
                                std::string_view device_type,
                                std::size_t response_bytes,
                                bool warrant_exempt);

    void clear_principal(std::string_view principal_key);
} // namespace AntiScrape

// ------------------------------------------------------------------------------
// WIREGUARD AF_UNIX SOCKET IPC CLIENT
// ------------------------------------------------------------------------------
struct WgPeerManifestEntry {
    std::string label;
    std::string public_key;
    std::string allowed_ip;
};

bool sync_wireguard_via_guardian(const std::vector< WgPeerManifestEntry >& peers);

// ------------------------------------------------------------------------------
// CRYPTOGRAPHIC .CAI ONBOARDING PAYLOAD GENERATOR (Schema v3: WireGuard + mTLS)
// ------------------------------------------------------------------------------
struct CaiOnboardingToken {
    std::string public_key_b64;
    std::string assigned_ip;
    std::string jail_mtls_sha256;
    std::string encrypted_cai_payload_b64;
};

CaiOnboardingToken generate_cai_onboarding_token(
    std::string_view username,
    std::string_view unlock_secret,
    std::string_view assigned_ip,
    bool is_jail_profile = true,
    std::string_view target_device_type = "desktop"
);

std::string generate_secure_bearer_token();
std::string generate_six_digit_pin();
std::string sha256_hex_string(std::string_view data);

} // namespace CTS