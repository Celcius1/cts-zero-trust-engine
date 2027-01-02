// **WARNING: Revert system include quotes to angle brackets and remove template spacing before committing to Slipper or posting to Gentoo forums to maintain strict C++ standards compliance.**
// ==============================================================================
// CTS ZERO TRUST ENGINE - CONFIG, mTLS PKI, ANTI-SCRAPING & CRYPTOGRAPHY
// Copyright (C) 2026 Cel-Tech-Serv Pty Ltd (https://celtechserv.com)
//
// License: GNU Affero General Public License v3.0 or later (AGPL-3.0-or-later)
// Attribution to Cel-Tech-Serv Pty Ltd must be preserved in all redistributions
// and derivative works in accordance with AGPLv3 Section 7.
// ==============================================================================

#include "zero_trust_engine.hpp"

#include "array"
#include "cerrno"
#include "charconv"
#include "chrono"
#include "thread"
#include "cstdlib"
#include "cstring"
#include "ctime"
#include "fcntl.h"
#include "iomanip"
#include "iostream"
#include "memory"
#include "mutex"
#include "nlohmann/json.hpp"
#include "openssl/bio.h"
#include "openssl/bn.h"
#include "openssl/err.h"
#include "openssl/evp.h"
#include "openssl/pem.h"
#include "openssl/x509.h"
#include "openssl/x509v3.h"
#include "sodium.h"
#include "sstream"
#include "stdexcept"
#include "sys/socket.h"
#include "sys/stat.h"
#include "sys/un.h"
#include "unistd.h"
#include "unordered_map"
#include "unordered_set"

namespace CTS {

namespace {

EngineConfig g_engine_config{};
bool g_config_initialised{false};
std::mutex g_log_mutex;

std::mutex g_pki_mutex;
std::string g_root_ca_pem;
std::string g_root_ca_key_pem;

using BioPtr     = std::unique_ptr< BIO, decltype(&BIO_free_all) >;
using PkeyPtr    = std::unique_ptr< EVP_PKEY, decltype(&EVP_PKEY_free) >;
using X509Ptr    = std::unique_ptr< X509, decltype(&X509_free) >;
using X509ReqPtr = std::unique_ptr< X509_REQ, decltype(&X509_REQ_free) >;
using BnPtr      = std::unique_ptr< BIGNUM, decltype(&BN_free) >;
using ExtPtr     = std::unique_ptr< X509_EXTENSION, decltype(&X509_EXTENSION_free) >;

// ------------------------------------------------------------------------------
// FAIL-CLOSED BOOT ENVIRONMENT EXTRACTORS (Called ONLY in init_engine_config)
// Rejects missing, blank, or out-of-range .env keys immediately at startup.
// ------------------------------------------------------------------------------
bool require_boot_env(const char* name, std::string& out_value) {
    const char* raw = std::getenv(name);
    if (raw == nullptr) {
        log_event(LogLevel::Fatal, "CTS-CONFIG", std::string("Missing mandatory .env variable: ") + name);
        return false;
    }
    out_value = Validate::trim_ascii(raw);
    if (out_value.empty()) {
        log_event(LogLevel::Fatal, "CTS-CONFIG", std::string("Mandatory .env variable is empty: ") + name);
        return false;
    }
    return true;
}

bool require_boot_int(const char* name, int min_v, int max_v, int& out_value) {
    std::string raw;
    if (!require_boot_env(name, raw)) {
        return false;
    }
    int parsed = 0;
    auto [ptr, ec] = std::from_chars(raw.data(), raw.data() + raw.size(), parsed);
    if (ec != std::errc{} || ptr != raw.data() + raw.size() || parsed < min_v || parsed > max_v) {
        log_event(LogLevel::Fatal, "CTS-CONFIG",
                  std::string("Invalid integer in .env for ") + name + "='" + raw +
                  "' (expected " + std::to_string(min_v) + ".." + std::to_string(max_v) + ")");
        return false;
    }
    out_value = parsed;
    return true;
}

bool require_boot_size(const char* name, std::size_t min_v, std::size_t max_v, std::size_t& out_value) {
    std::string raw;
    if (!require_boot_env(name, raw)) {
        return false;
    }
    std::size_t parsed = 0;
    auto [ptr, ec] = std::from_chars(raw.data(), raw.data() + raw.size(), parsed);
    if (ec != std::errc{} || ptr != raw.data() + raw.size() || parsed < min_v || parsed > max_v) {
        log_event(LogLevel::Fatal, "CTS-CONFIG",
                  std::string("Invalid size bound in .env for ") + name + "='" + raw + "'");
        return false;
    }
    out_value = parsed;
    return true;
}

std::string escape_libpq_value(std::string_view val) {
    std::string out = "'";
    for (char c : val) {
        if (c == '\'' || c == '\\') {
            out.push_back('\\');
        }
        out.push_back(c);
    }
    out.push_back('\'');
    return out;
}

bool read_anchored_file(int dir_fd, const char* filename, std::string& out_data, bool& out_missing) {
    out_missing = false;
    int fd = ::openat(dir_fd, filename, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd == -1) {
        if (errno == ENOENT) {
            out_missing = true;
            return false;
        }
        CTS_LOG_ERROR("CTS-PKI", std::string("openat(read ") + filename + ") failed: " + std::strerror(errno));
        return false;
    }

    out_data.clear();
    std::array< char, 4096 > buf{};
    while (true) {
        ssize_t n = ::read(fd, buf.data(), buf.size());
        if (n < 0) {
            if (errno == EINTR) continue;
            CTS_LOG_ERROR("CTS-PKI", std::string("read(") + filename + ") failed: " + std::strerror(errno));
            ::close(fd);
            return false;
        }
        if (n == 0) break;
        out_data.append(buf.data(), static_cast< std::size_t >(n));
        if (out_data.size() > 256 * 1024) {
            CTS_LOG_ERROR("CTS-PKI", std::string(filename) + " exceeded 256 KiB safety ceiling.");
            ::close(fd);
            return false;
        }
    }
    ::close(fd);
    return true;
}

bool write_anchored_new_file(int dir_fd, const char* filename, std::string_view content, mode_t mode) {
    int fd = ::openat(dir_fd, filename, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, mode);
    if (fd == -1) {
        CTS_LOG_ERROR("CTS-PKI", std::string("openat(create ") + filename + ") failed: " + std::strerror(errno));
        return false;
    }

    std::size_t total = 0;
    while (total < content.size()) {
        ssize_t n = ::write(fd, content.data() + total, content.size() - total);
        if (n < 0) {
            if (errno == EINTR) continue;
            CTS_LOG_ERROR("CTS-PKI", std::string("write(") + filename + ") failed: " + std::strerror(errno));
            ::close(fd);
            ::unlinkat(dir_fd, filename, 0);
            return false;
        }
        total += static_cast< std::size_t >(n);
    }

    if (::fsync(fd) != 0) {
        CTS_LOG_ERROR("CTS-PKI", std::string("fsync(") + filename + ") failed: " + std::strerror(errno));
        ::close(fd);
        ::unlinkat(dir_fd, filename, 0);
        return false;
    }
    ::close(fd);
    return true;
}

} // namespace

// ==============================================================================
// LOGGING & CONDITIONAL ROUTINE TRACING
// ==============================================================================
void log_event(LogLevel level, std::string_view component, std::string_view message) {
    std::string_view level_tag = "INFO";
    bool use_stderr = false;

    switch (level) {
        case LogLevel::Debug: level_tag = "DEBUG"; break;
        case LogLevel::Info:  level_tag = "INFO";  break;
        case LogLevel::Warn:  level_tag = "WARN";  use_stderr = true; break;
        case LogLevel::Error: level_tag = "ERROR"; use_stderr = true; break;
        case LogLevel::Fatal: level_tag = "FATAL"; use_stderr = true; break;
    }

    const auto now = std::chrono::system_clock::now();
    const std::time_t now_t = std::chrono::system_clock::to_time_t(now);
    struct tm local_tm{};
    ::localtime_r(&now_t, &local_tm);

    std::ostringstream ts;
    ts << std::put_time(&local_tm, "%Y-%m-%d %H:%M:%S");

    std::lock_guard< std::mutex > lock(g_log_mutex);
    std::ostream& stream = use_stderr ? std::cerr : std::cout;
    stream << "[" << ts.str() << "] [" << level_tag << "] [" << component << "] "
           << message << "\n";
    stream.flush();
}

// ==============================================================================
// STARTUP CONFIGURATION INITIALISER (100% .ENV DRIVEN, FAIL-CLOSED)
// ==============================================================================
bool init_engine_config() {
    if (g_config_initialised) {
        return true;
    }

    std::string dbg;
    if (!require_boot_env("DEBUG", dbg)) {
        return false;
    }
    g_engine_config.debug_enabled = (dbg == "true" || dbg == "TRUE" || dbg == "1" || dbg == "yes");

    // 1. Network, Split-Plane Ports & Filesystem Mounts
    if (!require_boot_env("API_INTERNAL_IP", g_engine_config.api_internal_ip) ||
        !require_boot_int("BOOTSTRAP_PORT", 1, 65535, g_engine_config.bootstrap_port) ||
        !require_boot_int("MTLS_PORT", 1, 65535, g_engine_config.mtls_port) ||
        !require_boot_env("API_DOMAIN", g_engine_config.api_domain) ||
        !require_boot_env("CORS_ORIGIN", g_engine_config.cors_origin) ||
        !require_boot_env("CONFIG_DIR", g_engine_config.config_dir) ||
        !require_boot_env("AVATARS_DIR", g_engine_config.avatars_dir) ||
        !require_boot_env("PKI_DIR", g_engine_config.pki_dir)) {
        return false;
    }

    if (!Validate::is_valid_ipv4(g_engine_config.api_internal_ip)) {
        CTS_LOG_FATAL("CTS-CONFIG", "API_INTERNAL_IP failed IPv4 validation: " + g_engine_config.api_internal_ip);
        return false;
    }
    if (g_engine_config.bootstrap_port == g_engine_config.mtls_port) {
        CTS_LOG_FATAL("CTS-CONFIG", "BOOTSTRAP_PORT and MTLS_PORT must be distinct ports.");
        return false;
    }

    g_engine_config.ca_cert_path     = g_engine_config.pki_dir + "/ca_cert.pem";
    g_engine_config.ca_key_path      = g_engine_config.pki_dir + "/ca_key.pem";
    g_engine_config.server_cert_path = g_engine_config.pki_dir + "/server_cert.pem";
    g_engine_config.server_key_path  = g_engine_config.pki_dir + "/server_key.pem";

    // ==========================================================================
    // SECTION 1A: GATEWAY HANDLER LOADERS & SINGLE-CURL DISCOVERY FLAG
    // Declares discovery_str locally to read API_DISCOVERY_ENABLED once at boot.
    // ==========================================================================
    std::string discovery_str;
    if (!require_boot_env("PUBLIC_DIR", g_engine_config.public_dir) ||
        !require_boot_env("APP_IPC_DIR", g_engine_config.app_ipc_dir) ||
        !require_boot_env("APP_REGISTRY_SOCKET", g_engine_config.app_registry_socket) ||
        !require_boot_int("APP_HEALTH_INTERVAL_SECONDS", 2, 600, g_engine_config.app_health_interval_sec) ||
        !require_boot_int("APP_HEALTH_TIMEOUT_SECONDS", 1, 30, g_engine_config.app_health_timeout_sec) ||
        !require_boot_int("APP_HEALTH_MAX_FAILURES", 1, 20, g_engine_config.app_health_max_failures) ||
        !require_boot_env("API_DISCOVERY_ENABLED", discovery_str)) {
        return false;
    }
    g_engine_config.api_discovery_enabled =
        (discovery_str == "true" || discovery_str == "TRUE" || discovery_str == "1" || discovery_str == "yes");

    // 2. Internal ECDSA P-256 PKI Subject & Lifetime Settings
    if (!require_boot_env("PKI_COUNTRY", g_engine_config.pki_country) ||
        !require_boot_env("PKI_STATE", g_engine_config.pki_state) ||
        !require_boot_int("PKI_CA_VALIDITY_DAYS", 30, 7300, g_engine_config.pki_ca_validity_days) ||
        !require_boot_int("PKI_SERVER_VALIDITY_DAYS", 1, 3650, g_engine_config.pki_server_validity_days) ||
        !require_boot_int("PKI_CLIENT_VALIDITY_DAYS", 1, 3650, g_engine_config.pki_client_validity_days) ||
        !require_boot_int("PKI_JAIL_VALIDITY_SECONDS", 300, 604800, g_engine_config.pki_jail_validity_sec)) {
        return false;
    }
    if (g_engine_config.pki_country.size() != 2) {
        CTS_LOG_FATAL("CTS-CONFIG", "PKI_COUNTRY must be a 2-letter ISO country code.");
        return false;
    }

    // 3. Dual-TTL Session Auto-Logout Limits
    if (!require_boot_int("SESSION_IDLE_TTL_SECONDS", 60, 86400, g_engine_config.session_idle_ttl_sec) ||
        !require_boot_int("SESSION_MAX_TTL_SECONDS", 300, 172800, g_engine_config.session_max_ttl_sec)) {
        return false;
    }
    if (g_engine_config.session_max_ttl_sec < g_engine_config.session_idle_ttl_sec) {
        CTS_LOG_FATAL("CTS-CONFIG", "SESSION_MAX_TTL_SECONDS must be >= SESSION_IDLE_TTL_SECONDS.");
        return false;
    }

    // 4. Anti-Scraping Sliding-Window Limits
    constexpr std::size_t kMaxBytesCeiling = 1024ULL * 1024ULL * 1024ULL; // 1 GiB upper sanity ceiling
    if (!require_boot_int("ANTISCRAPE_WINDOW_SECONDS", 5, 3600, g_engine_config.antiscrape_window_sec) ||
        !require_boot_size("MOBILE_MAX_REQ_PER_WINDOW", 5, 100000, g_engine_config.mobile_max_req_per_window) ||
        !require_boot_size("MOBILE_MAX_BYTES_PER_WINDOW", 4096, kMaxBytesCeiling, g_engine_config.mobile_max_bytes_per_window) ||
        !require_boot_size("MOBILE_MAX_DISTINCT_PATHS_PER_WINDOW", 3, 100000, g_engine_config.mobile_max_distinct_paths_per_window) ||
        !require_boot_size("DESKTOP_MAX_REQ_PER_WINDOW", 5, 100000, g_engine_config.desktop_max_req_per_window) ||
        !require_boot_size("DESKTOP_MAX_BYTES_PER_WINDOW", 4096, kMaxBytesCeiling, g_engine_config.desktop_max_bytes_per_window) ||
        !require_boot_size("DESKTOP_MAX_DISTINCT_PATHS_PER_WINDOW", 3, 100000, g_engine_config.desktop_max_distinct_paths_per_window)) {
        return false;
    }

    // 5. PostgreSQL Connection Parameters
    int pg_port_num = 0;
    if (!require_boot_env("POSTGRES_HOST", g_engine_config.db_host) ||
        !require_boot_int("POSTGRES_PORT", 1, 65535, pg_port_num) ||
        !require_boot_env("POSTGRES_USER", g_engine_config.db_user) ||
        !require_boot_env("POSTGRES_PASSWORD", g_engine_config.db_password) ||
        !require_boot_env("POSTGRES_DB", g_engine_config.db_name)) {
        return false;
    }
    g_engine_config.db_port = std::to_string(pg_port_num);

    g_engine_config.db_conn_string =
        "host=" + escape_libpq_value(g_engine_config.db_host) +
        " port=" + escape_libpq_value(g_engine_config.db_port) +
        " dbname=" + escape_libpq_value(g_engine_config.db_name) +
        " user=" + escape_libpq_value(g_engine_config.db_user) +
        " password=" + escape_libpq_value(g_engine_config.db_password);

    // 6. WireGuard & AF_UNIX Socket Guardian Settings
    if (!require_boot_env("VPN_EXTERNAL_IP", g_engine_config.vpn_external_ip) ||
        !require_boot_int("VPN_PORT", 1, 65535, g_engine_config.vpn_port) ||
        !require_boot_env("VPN_SERVER_PUBKEY", g_engine_config.vpn_server_pubkey) ||
        !require_boot_env("VPN_GATEWAY_IP", g_engine_config.vpn_gateway_ip) ||
        !require_boot_env("VPN_TRUSTED_SUBNET_PREFIX", g_engine_config.vpn_trusted_prefix) ||
        !require_boot_env("VPN_JAIL_SUBNET_PREFIX", g_engine_config.vpn_jail_prefix) ||
        !require_boot_env("WG_GUARDIAN_SOCKET", g_engine_config.wg_guardian_socket)) {
        return false;
    }

    if (!Validate::is_valid_wg_pubkey(g_engine_config.vpn_server_pubkey)) {
        CTS_LOG_FATAL("CTS-CONFIG", "VPN_SERVER_PUBKEY failed Curve25519 Base64 validation.");
        return false;
    }
    if (!Validate::is_valid_ipv4(g_engine_config.vpn_gateway_ip)) {
        CTS_LOG_FATAL("CTS-CONFIG", "VPN_GATEWAY_IP failed IPv4 validation: " + g_engine_config.vpn_gateway_ip);
        return false;
    }
    if (g_engine_config.vpn_trusted_prefix.back() != '.' || g_engine_config.vpn_jail_prefix.back() != '.') {
        CTS_LOG_FATAL("CTS-CONFIG", "VPN_TRUSTED_SUBNET_PREFIX and VPN_JAIL_SUBNET_PREFIX must end with '.'");
        return false;
    }

    // 7. SMTP Settings (Strict fail-closed; zero fallback credentials)
    if (!require_boot_env("SMTP_HOST", g_engine_config.smtp_host) ||
        !require_boot_int("SMTP_PORT", 1, 65535, g_engine_config.smtp_port) ||
        !require_boot_env("SMTP_USER", g_engine_config.smtp_user) ||
        !require_boot_env("SMTP_PASSWORD", g_engine_config.smtp_password)) {
        return false;
    }

    // 8. Database Boot, Subnet Pool, Token & Quarantine Timers
    if (!require_boot_int("DB_BOOT_RETRIES", 1, 120, g_engine_config.db_boot_retries) ||
        !require_boot_int("DB_BOOT_RETRY_DELAY_SECONDS", 1, 60, g_engine_config.db_boot_retry_delay_sec) ||
        !require_boot_int("VPN_POOL_START_OCTET", 2, 253, g_engine_config.vpn_pool_start_octet) ||
        !require_boot_int("VPN_POOL_END_OCTET", 3, 254, g_engine_config.vpn_pool_end_octet) ||
        !require_boot_int("JAIL_HANDOVER_GRACE_SECONDS", 5, 600, g_engine_config.jail_handover_grace_sec) ||
        !require_boot_int("RESET_TOKEN_TTL_SECONDS", 60, 86400, g_engine_config.reset_token_ttl_sec) ||
        !require_boot_int("ANTISCRAPE_LOCKOUT_SECONDS", 60, 604800, g_engine_config.antiscrape_lockout_sec)) {
        return false;
    }
    if (g_engine_config.vpn_pool_start_octet >= g_engine_config.vpn_pool_end_octet) {
        CTS_LOG_FATAL("CTS-CONFIG", "VPN_POOL_START_OCTET must be smaller than VPN_POOL_END_OCTET.");
        return false;
    }

    // 9. SMTP TLS Verification & Support Contact
    std::string smtp_verify_str;
    if (!require_boot_env("SMTP_TLS_VERIFY", smtp_verify_str) ||
        !require_boot_env("SMTP_CA_PATH", g_engine_config.smtp_ca_path) ||
        !require_boot_env("SUPPORT_EMAIL", g_engine_config.support_email)) {
        return false;
    }

    g_engine_config.smtp_tls_verify =
        (smtp_verify_str == "true" || smtp_verify_str == "TRUE" || smtp_verify_str == "1" || smtp_verify_str == "yes");

    if (!Validate::is_valid_email(g_engine_config.support_email)) {
        CTS_LOG_FATAL("CTS-CONFIG", "SUPPORT_EMAIL failed email allow-list check: " + g_engine_config.support_email);
        return false;
    }

    // 10. Mobile Web Session Handlers
    std::string p12_compat_str;
    if (!require_boot_int("MOBILE_ENROLL_TTL_SECONDS", 60, 1800, g_engine_config.mobile_enroll_ttl_sec) ||
        !require_boot_int("MOBILE_WEB_IDLE_TTL_SECONDS", 60, 3600, g_engine_config.mobile_web_idle_ttl_sec) ||
        !require_boot_int("MOBILE_WEB_MAX_TTL_SECONDS", 300, 28800, g_engine_config.mobile_web_max_ttl_sec) ||
        !require_boot_size("MOBILE_WEB_MAX_REQ_PER_WINDOW", 5, 10000, g_engine_config.mobile_web_max_req_per_window) ||
        !require_boot_size("MOBILE_WEB_MAX_BYTES_PER_WINDOW", 4096, kMaxBytesCeiling, g_engine_config.mobile_web_max_bytes_per_window) ||
        !require_boot_size("MOBILE_WEB_MAX_DISTINCT_PATHS_PER_WINDOW", 3, 10000, g_engine_config.mobile_web_max_distinct_paths_per_window) ||
        !require_boot_env("PKCS12_LEGACY_COMPAT", p12_compat_str)) {
        return false;
    }
    g_engine_config.pkcs12_legacy_compat =
        (p12_compat_str == "true" || p12_compat_str == "TRUE" || p12_compat_str == "1" || p12_compat_str == "yes");

    g_config_initialised = true;
    CTS_DEBUG_TRACE("CTS-CONFIG",
                    "All .env variables verified: InternalIP=" + g_engine_config.api_internal_ip +
                    " BootstrapPort=" + std::to_string(g_engine_config.bootstrap_port) +
                    " mTLSPort=" + std::to_string(g_engine_config.mtls_port) +
                    " VpnPort=" + std::to_string(g_engine_config.vpn_port) +
                    " IdleTTL=" + std::to_string(g_engine_config.session_idle_ttl_sec) + "s");
    return true;
}

const EngineConfig& get_engine_config() noexcept {
    return g_engine_config;
}

// ==============================================================================
// CWE-20 STRICT ALLOW-LIST INPUT VALIDATION
// ==============================================================================
namespace Validate {

std::string trim_ascii(std::string_view sv) {
    std::size_t first = 0;
    while (first < sv.size() && (sv[first] == ' ' || sv[first] == '\t' || sv[first] == '\r' || sv[first] == '\n')) {
        ++first;
    }
    std::size_t last = sv.size();
    while (last > first && (sv[last - 1] == ' ' || sv[last - 1] == '\t' || sv[last - 1] == '\r' || sv[last - 1] == '\n')) {
        --last;
    }
    return std::string(sv.substr(first, last - first));
}

bool is_valid_uuid(std::string_view input) noexcept {
    if (input.size() != 36) return false;
    for (std::size_t i = 0; i < 36; ++i) {
        if (i == 8 || i == 13 || i == 18 || i == 23) {
            if (input[i] != '-') return false;
        } else {
            const char c = input[i];
            if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'))) return false;
        }
    }
    return true;
}

bool is_valid_username(std::string_view input) noexcept {
    if (input.size() < 3 || input.size() > 64) return false;
    const char f = input[0];
    if (!((f >= 'A' && f <= 'Z') || (f >= 'a' && f <= 'z') || (f >= '0' && f <= '9'))) return false;
    for (char c : input) {
        if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
              (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.')) return false;
    }
    return true;
}

// [LANDMARK START: SECTION_VALIDATE_ROLE_AND_TENANCY]
bool is_valid_role(std::string_view input) noexcept {
    return input == "Administrator" ||
           input == "TenantAdmin"   ||
           input == "Operator"      ||
           input == "Auditor"       ||
           input == "User";
}

bool is_valid_tenancy_id(std::string_view input) noexcept {
    if (input.size() < 2 || input.size() > 64) return false;
    const char first = input[0];
    if (!((first >= 'A' && first <= 'Z') ||
          (first >= 'a' && first <= 'z') ||
          (first >= '0' && first <= '9'))) {
        return false;
    }
    for (char c : input) {
        if (!((c >= 'A' && c <= 'Z') ||
              (c >= 'a' && c <= 'z') ||
              (c >= '0' && c <= '9') ||
              c == '_' || c == '-')) {
            return false;
        }
    }
    return true;
}

bool is_valid_tenancy_tier(std::string_view input) noexcept {
    return input == "ROOT" || input == "FIRM" || input == "CLIENT";
}

bool is_valid_resource_scope(std::string_view input) noexcept {
    if (input == "*") return true;
    if (input.size() < 2 || input.size() > 120) return false;
    for (char c : input) {
        if (!((c >= 'A' && c <= 'Z') ||
              (c >= 'a' && c <= 'z') ||
              (c >= '0' && c <= '9') ||
              c == '_' || c == '-' || c == ':' || c == '.')) {
            return false;
        }
    }
    return true;
}
// [LANDMARK END: SECTION_VALIDATE_ROLE_AND_TENANCY]

bool is_valid_email(std::string_view input) noexcept {
    if (input.size() < 5 || input.size() > 254) return false;
    const std::size_t at = input.find('@');
    if (at == std::string_view::npos || at == 0 || at + 3 >= input.size()) return false;
    if (input.find('@', at + 1) != std::string_view::npos) return false;
    const std::string_view local = input.substr(0, at);
    const std::string_view dom   = input.substr(at + 1);
    if (local.size() > 64 || local.front() == '.' || local.back() == '.') return false;
    if (dom.front() == '.' || dom.back() == '.' || dom.front() == '-' || dom.back() == '-') return false;
    if (dom.find('.') == std::string_view::npos) return false;
    for (char c : local) {
        if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
              c == '.' || c == '_' || c == '-' || c == '+')) return false;
    }
    for (char c : dom) {
        if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
              c == '.' || c == '-')) return false;
    }
    return true;
}

bool is_valid_full_name(std::string_view input) noexcept {
    if (input.empty() || input.size() > 150) return false;
    for (char ch : input) {
        const auto u = static_cast< unsigned char >(ch);
        if (u < 0x20 || u == 0x7F || ch == '<' || ch == '>') return false;
    }
    return true;
}

bool is_valid_six_digit_pin(std::string_view input) noexcept {
    if (input.size() != 6) return false;
    for (char c : input) {
        if (c < '0' || c > '9') return false;
    }
    return true;
}

bool is_valid_password_bounds(std::string_view input) noexcept {
    return input.size() >= 8 && input.size() <= 128;
}

bool is_valid_wg_pubkey(std::string_view input) noexcept {
    if (input.size() != 44 || input[43] != '=') return false;
    for (std::size_t i = 0; i < 42; ++i) {
        const char c = input[i];
        if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
              (c >= '0' && c <= '9') || c == '+' || c == '/')) return false;
    }
    return std::string_view("AEIMQUYcgkosw480").find(input[42]) != std::string_view::npos;
}

bool is_valid_device_type(std::string_view input) noexcept {
    return input == "desktop" || input == "mobile" || input == "mobile_web";
}

bool is_valid_machine_name(std::string_view input) noexcept {
    if (input.empty() || input.size() > 64) return false;
    for (char c : input) {
        if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
              (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.')) return false;
    }
    return true;
}

bool is_valid_app_id(std::string_view input) noexcept {
    if (input.size() < 2 || input.size() > 64) return false;
    for (char c : input) {
        if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
              (c >= '0' && c <= '9') || c == '_' || c == '-')) return false;
    }
    return true;
}

bool is_valid_sha256_hex(std::string_view input) noexcept {
    if (input.size() != 64) return false;
    for (char c : input) {
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'))) return false;
    }
    return true;
}

bool is_valid_route_prefix(std::string_view input) noexcept {
    if (input.size() < 5 || input.size() > 120 || input[0] != '/') return false;
    if (input.find("..") != std::string_view::npos) return false;
    for (char c : input) {
        if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
              (c >= '0' && c <= '9') || c == '/' || c == '_' || c == '-')) return false;
    }
    return true;
}

bool is_valid_warrant_ref(std::string_view input) noexcept {
    if (input.size() < 4 || input.size() > 120) return false;
    for (char c : input) {
        if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
              (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '/' || c == '.')) return false;
    }
    return true;
}

bool is_valid_ipv4(std::string_view input) noexcept {
    if (input.size() < 7 || input.size() > 15) return false;
    int dots = 0;
    std::size_t start = 0;
    for (std::size_t i = 0; i <= input.size(); ++i) {
        if (i == input.size() || input[i] == '.') {
            if (i < input.size()) ++dots;
            const std::string_view seg = input.substr(start, i - start);
            if (seg.empty() || seg.size() > 3 || (seg.size() > 1 && seg[0] == '0')) return false;
            for (char c : seg) {
                if (c < '0' || c > '9') return false;
            }
            int octet = -1;
            auto [ptr, ec] = std::from_chars(seg.data(), seg.data() + seg.size(), octet);
            if (ec != std::errc{} || ptr != seg.data() + seg.size() || octet < 0 || octet > 255) return false;
            start = i + 1;
        }
    }
    return dots == 3;
}

} // namespace Validate

// ==============================================================================
// SOVEREIGN INTERNAL mTLS PKI ENGINE (Driven by PKI_* from .env)
// ==============================================================================
namespace PKI {

namespace {

bool add_x509_ext(X509* issuer, X509* subj, int nid, const char* value) {
    X509V3_CTX ctx{};
    X509V3_set_ctx_nodb(&ctx);
    X509V3_set_ctx(&ctx, issuer, subj, nullptr, nullptr, 0);
    ExtPtr ext(X509V3_EXT_conf_nid(nullptr, &ctx, nid, value), &X509_EXTENSION_free);
    if (!ext) return false;
    return X509_add_ext(subj, ext.get(), -1) == 1;
}

bool populate_random_serial(X509* cert, std::string& out_serial_hex) {
    unsigned char serial_bytes[16];
    randombytes_buf(serial_bytes, sizeof(serial_bytes));
    serial_bytes[0] &= 0x7F;
    serial_bytes[0] |= 0x40;

    BnPtr bn(BN_bin2bn(serial_bytes, sizeof(serial_bytes), nullptr), &BN_free);
    if (!bn || !BN_to_ASN1_INTEGER(bn.get(), X509_get_serialNumber(cert))) {
        return false;
    }

    std::array< char, 33 > hex_buf{};
    sodium_bin2hex(hex_buf.data(), hex_buf.size(), serial_bytes, sizeof(serial_bytes));
    out_serial_hex = std::string(hex_buf.data());
    return true;
}

std::string x509_to_pem(X509* cert) {
    BioPtr bio(BIO_new(BIO_s_mem()), &BIO_free_all);
    if (!bio || PEM_write_bio_X509(bio.get(), cert) != 1) return "";
    BUF_MEM* mem = nullptr;
    BIO_get_mem_ptr(bio.get(), &mem);
    return (mem && mem->data) ? std::string(mem->data, mem->length) : "";
}

std::string pkey_to_pem(EVP_PKEY* pkey) {
    BioPtr bio(BIO_new(BIO_s_mem()), &BIO_free_all);
    if (!bio || PEM_write_bio_PrivateKey(bio.get(), pkey, nullptr, nullptr, 0, nullptr, nullptr) != 1) return "";
    BUF_MEM* mem = nullptr;
    BIO_get_mem_ptr(bio.get(), &mem);
    return (mem && mem->data) ? std::string(mem->data, mem->length) : "";
}

std::string compute_x509_sha256(const X509* cert) {
    unsigned char md[EVP_MAX_MD_SIZE];
    unsigned int md_len = 0;
    if (X509_digest(cert, EVP_sha256(), md, &md_len) != 1 || md_len != 32) return "";
    std::array< char, 65 > hex_buf{};
    sodium_bin2hex(hex_buf.data(), hex_buf.size(), md, 32);
    return std::string(hex_buf.data());
}

bool set_subject_fields(X509_NAME* name, std::string_view ou, std::string_view cn) {
    const std::string org(kVendorName);
    const std::string ou_s(ou);
    const std::string cn_s(cn);
    return X509_NAME_add_entry_by_txt(name, "C",  MBSTRING_ASC, reinterpret_cast< const unsigned char* >(g_engine_config.pki_country.c_str()), -1, -1, 0) == 1 &&
           X509_NAME_add_entry_by_txt(name, "ST", MBSTRING_ASC, reinterpret_cast< const unsigned char* >(g_engine_config.pki_state.c_str()), -1, -1, 0) == 1 &&
           X509_NAME_add_entry_by_txt(name, "O",  MBSTRING_ASC, reinterpret_cast< const unsigned char* >(org.c_str()), -1, -1, 0) == 1 &&
           X509_NAME_add_entry_by_txt(name, "OU", MBSTRING_ASC, reinterpret_cast< const unsigned char* >(ou_s.c_str()), -1, -1, 0) == 1 &&
           X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC, reinterpret_cast< const unsigned char* >(cn_s.c_str()), -1, -1, 0) == 1;
}

X509Ptr load_cert_from_pem(std::string_view pem) {
    BioPtr bio(BIO_new_mem_buf(pem.data(), static_cast< int >(pem.size())), &BIO_free_all);
    if (!bio) return X509Ptr(nullptr, &X509_free);
    return X509Ptr(PEM_read_bio_X509(bio.get(), nullptr, nullptr, nullptr), &X509_free);
}

PkeyPtr load_key_from_pem(std::string_view pem) {
    BioPtr bio(BIO_new_mem_buf(pem.data(), static_cast< int >(pem.size())), &BIO_free_all);
    if (!bio) return PkeyPtr(nullptr, &EVP_PKEY_free);
    return PkeyPtr(PEM_read_bio_PrivateKey(bio.get(), nullptr, nullptr, nullptr), &EVP_PKEY_free);
}

} // namespace

bool init_or_load_internal_ca() {
    std::lock_guard< std::mutex > lock(g_pki_mutex);
    CTS_DEBUG_TRACE("CTS-PKI", "Initialising internal ECDSA P-256 PKI in " + g_engine_config.pki_dir);

    if (::mkdir(g_engine_config.pki_dir.c_str(), 0700) == -1 && errno != EEXIST) {
        CTS_LOG_FATAL("CTS-PKI", std::string("mkdir(PKI_DIR) failed: ") + std::strerror(errno));
        return false;
    }

    int dir_fd = ::open(g_engine_config.pki_dir.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (dir_fd == -1) {
        CTS_LOG_FATAL("CTS-PKI", std::string("open(PKI_DIR) failed: ") + std::strerror(errno));
        return false;
    }

    bool ca_cert_missing = false;
    bool ca_key_missing  = false;
    const bool have_ca_cert = read_anchored_file(dir_fd, "ca_cert.pem", g_root_ca_pem, ca_cert_missing);
    const bool have_ca_key  = read_anchored_file(dir_fd, "ca_key.pem",  g_root_ca_key_pem, ca_key_missing);

    if (!have_ca_cert || !have_ca_key) {
        if (!ca_cert_missing || !ca_key_missing) {
            CTS_LOG_FATAL("CTS-PKI", "Partial Root CA state in PKI_DIR. Refusing to overwrite.");
            ::close(dir_fd);
            return false;
        }

        CTS_LOG_INFO("CTS-PKI", "Generating fresh Cel-Tech-Serv ZTE Internal Root CA (ECDSA P-256)...");
        PkeyPtr ca_key(EVP_EC_gen("P-256"), &EVP_PKEY_free);
        X509Ptr ca_cert(X509_new(), &X509_free);
        std::string serial_hex;
        const long ca_valid_sec = static_cast< long >(g_engine_config.pki_ca_validity_days) * 86400L;

        if (!ca_key || !ca_cert ||
            X509_set_version(ca_cert.get(), 2) != 1 ||
            !populate_random_serial(ca_cert.get(), serial_hex) ||
            !X509_gmtime_adj(X509_getm_notBefore(ca_cert.get()), -60) ||
            !X509_gmtime_adj(X509_getm_notAfter(ca_cert.get()), ca_valid_sec) ||
            X509_set_pubkey(ca_cert.get(), ca_key.get()) != 1 ||
            !set_subject_fields(X509_get_subject_name(ca_cert.get()), "CTS Zero Trust Root CA", "CTS Internal Root CA") ||
            X509_set_issuer_name(ca_cert.get(), X509_get_subject_name(ca_cert.get())) != 1 ||
            !add_x509_ext(ca_cert.get(), ca_cert.get(), NID_basic_constraints, "critical,CA:TRUE,pathlen:0") ||
            !add_x509_ext(ca_cert.get(), ca_cert.get(), NID_key_usage, "critical,keyCertSign,cRLSign") ||
            !add_x509_ext(ca_cert.get(), ca_cert.get(), NID_subject_key_identifier, "hash") ||
            X509_sign(ca_cert.get(), ca_key.get(), EVP_sha256()) <= 0) {
            CTS_LOG_FATAL("CTS-PKI", "Failed generating CTS Internal Root CA.");
            ::close(dir_fd);
            return false;
        }

        g_root_ca_pem     = x509_to_pem(ca_cert.get());
        g_root_ca_key_pem = pkey_to_pem(ca_key.get());

        if (!write_anchored_new_file(dir_fd, "ca_key.pem",  g_root_ca_key_pem, 0600) ||
            !write_anchored_new_file(dir_fd, "ca_cert.pem", g_root_ca_pem,     0644)) {
            ::close(dir_fd);
            return false;
        }
        ::fsync(dir_fd);
    }

    std::string srv_cert_pem;
    std::string srv_key_pem;
    bool srv_cert_missing = false;
    bool srv_key_missing  = false;
    const bool have_srv_cert = read_anchored_file(dir_fd, "server_cert.pem", srv_cert_pem, srv_cert_missing);
    const bool have_srv_key  = read_anchored_file(dir_fd, "server_key.pem",  srv_key_pem,  srv_key_missing);

    if (!have_srv_cert || !have_srv_key) {
        if (!srv_cert_missing || !srv_key_missing) {
            CTS_LOG_FATAL("CTS-PKI", "Partial Server mTLS cert state in PKI_DIR.");
            ::close(dir_fd);
            return false;
        }

        CTS_LOG_INFO("CTS-PKI", "Issuing internal WireGuard mTLS Server Certificate...");
        X509Ptr ca_cert = load_cert_from_pem(g_root_ca_pem);
        PkeyPtr ca_key  = load_key_from_pem(g_root_ca_key_pem);
        PkeyPtr srv_key(EVP_EC_gen("P-256"), &EVP_PKEY_free);
        X509Ptr srv_cert(X509_new(), &X509_free);
        std::string serial_hex;

        // Dynamically construct SANs strictly from .env variables
        const std::string san_value =
            "IP:" + g_engine_config.api_internal_ip +
            ",IP:" + g_engine_config.vpn_gateway_ip +
            ",DNS:" + g_engine_config.api_domain;

        const long srv_valid_sec = static_cast< long >(g_engine_config.pki_server_validity_days) * 86400L;

        if (!ca_cert || !ca_key || !srv_key || !srv_cert ||
            X509_set_version(srv_cert.get(), 2) != 1 ||
            !populate_random_serial(srv_cert.get(), serial_hex) ||
            !X509_gmtime_adj(X509_getm_notBefore(srv_cert.get()), -60) ||
            !X509_gmtime_adj(X509_getm_notAfter(srv_cert.get()), srv_valid_sec) ||
            X509_set_pubkey(srv_cert.get(), srv_key.get()) != 1 ||
            !set_subject_fields(X509_get_subject_name(srv_cert.get()), "CTS-Gateway-Server", g_engine_config.api_domain) ||
            X509_set_issuer_name(srv_cert.get(), X509_get_subject_name(ca_cert.get())) != 1 ||
            !add_x509_ext(ca_cert.get(), srv_cert.get(), NID_basic_constraints, "critical,CA:FALSE") ||
            !add_x509_ext(ca_cert.get(), srv_cert.get(), NID_key_usage, "critical,digitalSignature,keyAgreement") ||
            !add_x509_ext(ca_cert.get(), srv_cert.get(), NID_ext_key_usage, "serverAuth") ||
            !add_x509_ext(ca_cert.get(), srv_cert.get(), NID_subject_alt_name, san_value.c_str()) ||
            X509_sign(srv_cert.get(), ca_key.get(), EVP_sha256()) <= 0) {
            CTS_LOG_FATAL("CTS-PKI", "Failed signing internal Gateway Server mTLS certificate.");
            ::close(dir_fd);
            return false;
        }

        srv_cert_pem = x509_to_pem(srv_cert.get());
        srv_key_pem  = pkey_to_pem(srv_key.get());

        if (!write_anchored_new_file(dir_fd, "server_key.pem",  srv_key_pem,  0600) ||
            !write_anchored_new_file(dir_fd, "server_cert.pem", srv_cert_pem, 0644)) {
            ::close(dir_fd);
            return false;
        }
        ::fsync(dir_fd);
    }

    ::close(dir_fd);
    CTS_DEBUG_TRACE("CTS-PKI", "Internal Root CA & Server mTLS certificates verified ready.");
    return true;
}

std::string get_root_ca_pem() {
    std::lock_guard< std::mutex > lock(g_pki_mutex);
    return g_root_ca_pem;
}

IssuedClientCert issue_ephemeral_jail_cert(std::string_view username) {
    std::lock_guard< std::mutex > lock(g_pki_mutex);
    const long jail_sec = static_cast< long >(g_engine_config.pki_jail_validity_sec);
    CTS_DEBUG_TRACE("CTS-PKI", "Issuing ephemeral Jail mTLS cert (" + std::to_string(jail_sec) +
                               "s) for user=" + std::string(username));

    X509Ptr ca_cert = load_cert_from_pem(g_root_ca_pem);
    PkeyPtr ca_key  = load_key_from_pem(g_root_ca_key_pem);
    PkeyPtr cli_key(EVP_EC_gen("P-256"), &EVP_PKEY_free);
    X509Ptr cli_cert(X509_new(), &X509_free);

    IssuedClientCert out{};
    if (!ca_cert || !ca_key || !cli_key || !cli_cert ||
        X509_set_version(cli_cert.get(), 2) != 1 ||
        !populate_random_serial(cli_cert.get(), out.serial_hex) ||
        !X509_gmtime_adj(X509_getm_notBefore(cli_cert.get()), -60) ||
        !X509_gmtime_adj(X509_getm_notAfter(cli_cert.get()), jail_sec) ||
        X509_set_pubkey(cli_cert.get(), cli_key.get()) != 1 ||
        !set_subject_fields(X509_get_subject_name(cli_cert.get()), "CTS-Jail-Bootstrap", username) ||
        X509_set_issuer_name(cli_cert.get(), X509_get_subject_name(ca_cert.get())) != 1 ||
        !add_x509_ext(ca_cert.get(), cli_cert.get(), NID_basic_constraints, "critical,CA:FALSE") ||
        !add_x509_ext(ca_cert.get(), cli_cert.get(), NID_key_usage, "critical,digitalSignature") ||
        !add_x509_ext(ca_cert.get(), cli_cert.get(), NID_ext_key_usage, "clientAuth") ||
        X509_sign(cli_cert.get(), ca_key.get(), EVP_sha256()) <= 0) {
        throw std::runtime_error("Failed issuing ephemeral Jail mTLS certificate");
    }

    out.cert_pem           = x509_to_pem(cli_cert.get());
    out.private_key_pem    = pkey_to_pem(cli_key.get());
    out.root_ca_pem        = g_root_ca_pem;
    out.sha256_fingerprint = compute_x509_sha256(cli_cert.get());
    out.expires_unix       = std::chrono::duration_cast< std::chrono::seconds >(
                                 std::chrono::system_clock::now().time_since_epoch()).count() + jail_sec;
    return out;
}

bool sign_device_csr(std::string_view csr_pem,
                     std::string_view machine_name,
                     std::string_view device_type,
                     IssuedClientCert& out_cert,
                     std::string& out_error) {
    std::lock_guard< std::mutex > lock(g_pki_mutex);
    CTS_DEBUG_TRACE("CTS-PKI", "Validating & signing permanent CSR for machine=" +
                               std::string(machine_name) + " type=" + std::string(device_type));

    if (csr_pem.empty() || csr_pem.size() > 16384) {
        out_error = "CSR payload empty or exceeds 16 KiB bound";
        return false;
    }

    BioPtr csr_bio(BIO_new_mem_buf(csr_pem.data(), static_cast< int >(csr_pem.size())), &BIO_free_all);
    if (!csr_bio) {
        out_error = "Failed allocating CSR BIO";
        return false;
    }

    X509ReqPtr req(PEM_read_bio_X509_REQ(csr_bio.get(), nullptr, nullptr, nullptr), &X509_REQ_free);
    if (!req) {
        out_error = "Malformed PEM X.509 Certificate Signing Request";
        return false;
    }

    EVP_PKEY* req_pubkey = X509_REQ_get0_pubkey(req.get());
    if (req_pubkey == nullptr || X509_REQ_verify(req.get(), req_pubkey) != 1) {
        out_error = "CSR proof-of-possession signature verification failed";
        return false;
    }

    X509Ptr ca_cert = load_cert_from_pem(g_root_ca_pem);
    PkeyPtr ca_key  = load_key_from_pem(g_root_ca_key_pem);
    X509Ptr dev_cert(X509_new(), &X509_free);

    const std::string ou_tag = (device_type == "mobile") ? "CTS-Trusted-Mobile" : "CTS-Trusted-Desktop";
    const long valid_sec = static_cast< long >(g_engine_config.pki_client_validity_days) * 86400L;

    if (!ca_cert || !ca_key || !dev_cert ||
        X509_set_version(dev_cert.get(), 2) != 1 ||
        !populate_random_serial(dev_cert.get(), out_cert.serial_hex) ||
        !X509_gmtime_adj(X509_getm_notBefore(dev_cert.get()), -60) ||
        !X509_gmtime_adj(X509_getm_notAfter(dev_cert.get()), valid_sec) ||
        X509_set_pubkey(dev_cert.get(), req_pubkey) != 1 ||
        !set_subject_fields(X509_get_subject_name(dev_cert.get()), ou_tag, machine_name) ||
        X509_set_issuer_name(dev_cert.get(), X509_get_subject_name(ca_cert.get())) != 1 ||
        !add_x509_ext(ca_cert.get(), dev_cert.get(), NID_basic_constraints, "critical,CA:FALSE") ||
        !add_x509_ext(ca_cert.get(), dev_cert.get(), NID_key_usage, "critical,digitalSignature") ||
        !add_x509_ext(ca_cert.get(), dev_cert.get(), NID_ext_key_usage, "clientAuth") ||
        X509_sign(dev_cert.get(), ca_key.get(), EVP_sha256()) <= 0) {
        out_error = "Internal CA signing failure";
        return false;
    }

    out_cert.cert_pem           = x509_to_pem(dev_cert.get());
    out_cert.private_key_pem.clear();
    out_cert.root_ca_pem        = g_root_ca_pem;
    out_cert.sha256_fingerprint = compute_x509_sha256(dev_cert.get());
    out_cert.expires_unix       = std::chrono::duration_cast< std::chrono::seconds >(
                                      std::chrono::system_clock::now().time_since_epoch()).count() + valid_sec;
    return true;
}

bool extract_peer_mtls_identity(const SSL* ssl_session,
                                std::string& out_sha256_hex,
                                std::string& out_org_unit) {
    if (ssl_session == nullptr || SSL_get_verify_result(ssl_session) != X509_V_OK) {
        return false;
    }
    X509Ptr peer(SSL_get1_peer_certificate(ssl_session), &X509_free);
    if (!peer) return false;

    out_sha256_hex = compute_x509_sha256(peer.get());
    if (out_sha256_hex.empty()) return false;

    std::array< char, 128 > ou_buf{};
    X509_NAME* subj = X509_get_subject_name(peer.get());
    if (subj != nullptr) {
        const int len = X509_NAME_get_text_by_NID(subj, NID_organizationalUnitName, ou_buf.data(), static_cast< int >(ou_buf.size()));
        if (len > 0) {
            out_org_unit.assign(ou_buf.data(), static_cast< std::size_t >(len));
        }
    }
    return true;
}

} // namespace PKI

// ==============================================================================
// BEHAVIOURAL ANTI-SCRAPING DETECTOR (100% Driven by .env Ceilings)
// Cel-Tech-Serv Pty Ltd - CTS Zero Trust Engine (AGPL-3.0-or-later)
// ==============================================================================
namespace AntiScrape {

namespace {

struct WindowTelemetry {
    std::chrono::steady_clock::time_point window_start{};
    std::size_t request_count{0};
    std::size_t egress_bytes{0};
    std::unordered_set< std::string > distinct_paths;
};

std::mutex g_scrape_mutex;
std::unordered_map< std::string, WindowTelemetry > g_telemetry;

void rotate_window_if_elapsed(WindowTelemetry& wt, std::chrono::steady_clock::time_point now) {
    const auto window_dur = std::chrono::seconds(g_engine_config.antiscrape_window_sec);
    if (wt.window_start.time_since_epoch().count() == 0 || (now - wt.window_start) >= window_dur) {
        wt.window_start  = now;
        wt.request_count = 0;
        wt.egress_bytes  = 0;
        wt.distinct_paths.clear();
    }
}

} // namespace

Verdict inspect_request(std::string_view principal_key,
                        std::string_view device_type,
                        std::string_view route_path,
                        bool warrant_exempt) {
    if (route_path == "/api/v1/state" ||
        (route_path.starts_with("/api/v1/endpoints/") &&
         (route_path.ends_with("/snapshot") || route_path.find("/pty/") != std::string_view::npos))) {
        return Verdict{true, "", ""};
    }

    if (warrant_exempt) {
        CTS_DEBUG_TRACE("CTS-ANTISCRAPE", "Warrant Pipeline exemption verified for principal=" +
                                          std::string(principal_key) + " route=" + std::string(route_path));
        return Verdict{true, "WARRANT_EXEMPT", "Authorised Warrant Pipeline extraction"};
    }

    const std::size_t max_req =
        (device_type == "mobile_web") ? g_engine_config.mobile_web_max_req_per_window :
        (device_type == "mobile")     ? g_engine_config.mobile_max_req_per_window :
                                        g_engine_config.desktop_max_req_per_window;

    const std::size_t max_paths =
        (device_type == "mobile_web") ? g_engine_config.mobile_web_max_distinct_paths_per_window :
        (device_type == "mobile")     ? g_engine_config.mobile_max_distinct_paths_per_window :
                                        g_engine_config.desktop_max_distinct_paths_per_window;

    const auto now = std::chrono::steady_clock::now();
    std::lock_guard< std::mutex > lock(g_scrape_mutex);
    auto& wt = g_telemetry[std::string(principal_key)];
    rotate_window_if_elapsed(wt, now);

    ++wt.request_count;
    wt.distinct_paths.emplace(route_path);

    if (wt.request_count > max_req) {
        return Verdict{
            false,
            "SCRAPE_VELOCITY_EXCEEDED",
            "Request burst velocity (" + std::to_string(wt.request_count) + " in " +
            std::to_string(g_engine_config.antiscrape_window_sec) + "s) exceeded " +
            std::string(device_type) + " ceiling"
        };
    }

    if (wt.distinct_paths.size() > max_paths) {
        return Verdict{
            false,
            "SCRAPE_ENUMERATION_DETECTED",
            "Distinct resource enumeration (" + std::to_string(wt.distinct_paths.size()) +
            " unique paths in " + std::to_string(g_engine_config.antiscrape_window_sec) +
            "s) tripped anti-dragnet circuit breaker"
        };
    }

    return Verdict{true, "", ""};
}

Verdict record_egress_bytes(std::string_view principal_key,
                            std::string_view device_type,
                            std::size_t response_bytes,
                            bool warrant_exempt) {
    if (warrant_exempt) {
        return Verdict{true, "WARRANT_EXEMPT", ""};
    }

    const std::size_t max_bytes =
        (device_type == "mobile_web") ? g_engine_config.mobile_web_max_bytes_per_window :
        (device_type == "mobile")     ? g_engine_config.mobile_max_bytes_per_window :
                                        g_engine_config.desktop_max_bytes_per_window;

    const auto now = std::chrono::steady_clock::now();
    std::lock_guard< std::mutex > lock(g_scrape_mutex);
    auto& wt = g_telemetry[std::string(principal_key)];
    rotate_window_if_elapsed(wt, now);

    wt.egress_bytes += response_bytes;
    if (wt.egress_bytes > max_bytes) {
        return Verdict{
            false,
            "SCRAPE_VOLUME_EXCEEDED",
            "Cumulative egress (" + std::to_string(wt.egress_bytes) + " bytes in " +
            std::to_string(g_engine_config.antiscrape_window_sec) +
            "s) exceeded bulk extraction ceiling without a registered Warrant"
        };
    }
    return Verdict{true, "", ""};
}

void clear_principal(std::string_view principal_key) {
    std::lock_guard< std::mutex > lock(g_scrape_mutex);
    g_telemetry.erase(std::string(principal_key));
}

} // namespace AntiScrape

// ==============================================================================
// [LANDMARK START: SECTION_WG_GUARDIAN_IPC]
// AF_UNIX SOCKET IPC CLIENT -> cts_wg_guardian (Cold-Boot Race Resilient)
// Cel-Tech-Serv Pty Ltd - CTS Zero Trust Engine (AGPL-3.0-or-later)
// ==============================================================================
bool sync_wireguard_via_guardian(const std::vector< WgPeerManifestEntry >& peers) {
    const std::string& sock_path = g_engine_config.wg_guardian_socket;
    CTS_DEBUG_TRACE("CTS-IPC", "Synchronising " + std::to_string(peers.size()) +
                               " WireGuard peers via " + sock_path);

    if (sock_path.size() >= sizeof(sockaddr_un::sun_path)) {
        CTS_LOG_ERROR("CTS-IPC", "WG_GUARDIAN_SOCKET exceeds UNIX sun_path limit.");
        return false;
    }

    struct sockaddr_un addr{};
    addr.sun_family = AF_UNIX;
    std::memcpy(addr.sun_path, sock_path.c_str(), sock_path.size() + 1);

    // Retry up to 10 times (500ms apart = 5s window) on ENOENT/ECONNREFUSED so
    // cold host reboots wait cleanly for s6-init in cts-vpn to bind the socket.
    constexpr int kMaxConnectAttempts = 10;
    constexpr int kRetryDelayMs       = 500;
    int fd = -1;

    for (int attempt = 1; attempt <= kMaxConnectAttempts; ++attempt) {
        int candidate_fd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
        if (candidate_fd == -1) {
            CTS_LOG_ERROR("CTS-IPC", std::string("socket(AF_UNIX) failed: ") + std::strerror(errno));
            return false;
        }

        struct timeval tv{};
        tv.tv_sec = 5;
        ::setsockopt(candidate_fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
        ::setsockopt(candidate_fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

        if (::connect(candidate_fd, reinterpret_cast< const struct sockaddr* >(&addr), sizeof(addr)) == 0) {
            fd = candidate_fd;
            if (attempt > 1) {
                CTS_DEBUG_TRACE("CTS-IPC", "Connected to WG_GUARDIAN_SOCKET on attempt " +
                                           std::to_string(attempt));
            }
            break;
        }

        const int saved_err = errno;
        ::close(candidate_fd);

        const bool transient = (saved_err == ENOENT || saved_err == ECONNREFUSED || saved_err == EAGAIN);
        if (transient && attempt < kMaxConnectAttempts) {
            CTS_DEBUG_TRACE("CTS-IPC", "Guardian socket not ready (attempt " +
                                       std::to_string(attempt) + "/" +
                                       std::to_string(kMaxConnectAttempts) + ": " +
                                       std::strerror(saved_err) + "); retrying in 500ms...");
            std::this_thread::sleep_for(std::chrono::milliseconds(kRetryDelayMs));
            continue;
        }

        CTS_LOG_ERROR("CTS-IPC", "connect(WG_GUARDIAN_SOCKET) failed after " +
                                 std::to_string(attempt) + " attempt(s): " +
                                 std::strerror(saved_err));
        return false;
    }

    if (fd == -1) {
        return false;
    }

    nlohmann::json req;
    req["op"]     = "sync_peers";
    req["vendor"] = std::string(kVendorName);
    req["peers"]  = nlohmann::json::array();
    for (const auto& p : peers) {
        req["peers"].push_back({
            {"label",      p.label},
            {"public_key", p.public_key},
            {"allowed_ip", p.allowed_ip}
        });
    }

    const std::string wire_msg = req.dump() + "\n";
    std::size_t sent = 0;
    while (sent < wire_msg.size()) {
        ssize_t n = ::write(fd, wire_msg.data() + sent, wire_msg.size() - sent);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            CTS_LOG_ERROR("CTS-IPC", std::string("write(WG_GUARDIAN_SOCKET) failed: ") + std::strerror(errno));
            ::close(fd);
            return false;
        }
        sent += static_cast< std::size_t >(n);
    }

    std::string reply;
    std::array< char, 2048 > buf{};
    while (true) {
        ssize_t n = ::read(fd, buf.data(), buf.size());
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            CTS_LOG_ERROR("CTS-IPC", std::string("read(WG_GUARDIAN_SOCKET) failed: ") + std::strerror(errno));
            ::close(fd);
            return false;
        }
        if (n == 0) {
            break;
        }
        reply.append(buf.data(), static_cast< std::size_t >(n));
        if (reply.find('\n') != std::string::npos || reply.size() > 16384) {
            break;
        }
    }
    ::close(fd);

    try {
        const auto resp = nlohmann::json::parse(reply);
        const std::string st = resp.value("status", "error");
        if (st == "ok" || st == "staged_on_disk") {
            return true;
        }
        CTS_LOG_ERROR("CTS-IPC", "Guardian rejected manifest: " + resp.value("error", "unknown"));
        return false;
    } catch (const std::exception& e) {
        CTS_LOG_ERROR("CTS-IPC", std::string("Invalid Guardian reply: ") + e.what());
        return false;
    }
}
// ==============================================================================
// [LANDMARK END: SECTION_WG_GUARDIAN_IPC]
// ==============================================================================

// ==============================================================================
// CRYPTOGRAPHIC .CAI PAYLOAD GENERATOR (Addresses & Ports Driven by .env)
// ==============================================================================
CaiOnboardingToken generate_cai_onboarding_token(
    std::string_view username,
    std::string_view unlock_secret,
    std::string_view assigned_ip,
    bool is_jail_profile,
    std::string_view target_device_type)
{
    CTS_DEBUG_TRACE("CTS-CRYPTO", "Sealing Schema v3 .cai for user=" + std::string(username));

    CaiOnboardingToken token;
    token.assigned_ip = std::string(assigned_ip);

    unsigned char sk[crypto_box_SECRETKEYBYTES];
    unsigned char pk[crypto_box_PUBLICKEYBYTES];
    randombytes_buf(sk, sizeof(sk));
    sk[0]  &= 248;
    sk[31] &= 127;
    sk[31] |= 64;
    crypto_scalarmult_base(pk, sk);

    std::array< char, 64 > sk_b64{};
    std::array< char, 64 > pk_b64{};
    sodium_bin2base64(sk_b64.data(), sk_b64.size(), sk, sizeof(sk), sodium_base64_VARIANT_ORIGINAL);
    sodium_bin2base64(pk_b64.data(), pk_b64.size(), pk, sizeof(pk), sodium_base64_VARIANT_ORIGINAL);
    sodium_memzero(sk, sizeof(sk));

    token.public_key_b64 = std::string(pk_b64.data());

    PKI::IssuedClientCert jail_mtls = PKI::issue_ephemeral_jail_cert(username);
    token.jail_mtls_sha256 = jail_mtls.sha256_fingerprint;

    nlohmann::json j;
    j["SchemaVersion"] = 3;
    j["Application"]   = std::string(kEngineName);
    j["Vendor"]        = std::string(kVendorName);
    j["License"]       = std::string(kEngineLicense);
    j["Type"]          = is_jail_profile ? "Temporary" : "Permanent";
    j["DeviceType"]    = (target_device_type == "mobile") ? "mobile" : "desktop";
    j["VaultMode"]     = (target_device_type == "mobile") ? "single_user_locked" : "multi_user_capable";
    j["Username"]      = std::string(username);

    // Built dynamically from API_INTERNAL_IP, MTLS_PORT, VPN_EXTERNAL_IP, and VPN_PORT in .env
    j["GatewayInternalUrl"] =
        "https://" + g_engine_config.api_internal_ip + ":" + std::to_string(g_engine_config.mtls_port);
    j["WireGuard"] = {
        {"PrivateKey",      std::string(sk_b64.data())},
        {"Address",         token.assigned_ip},
        {"ServerPublicKey", g_engine_config.vpn_server_pubkey},
        {"Endpoint",        g_engine_config.vpn_external_ip + ":" + std::to_string(g_engine_config.vpn_port)}
    };
    j["mTLS"] = {
        {"RootCACertPEM", jail_mtls.root_ca_pem},
        {"ClientCertPEM", jail_mtls.cert_pem},
        {"ClientKeyPEM",  jail_mtls.private_key_pem},
        {"Fingerprint",   jail_mtls.sha256_fingerprint}
    };

    sodium_memzero(sk_b64.data(), sk_b64.size());
    sodium_memzero(jail_mtls.private_key_pem.data(), jail_mtls.private_key_pem.size());
    std::string json_str = j.dump();
    j.clear();

    unsigned char derived_key[crypto_secretbox_KEYBYTES];
    unsigned char salt[crypto_pwhash_SALTBYTES];
    randombytes_buf(salt, sizeof(salt));

    if (crypto_pwhash(derived_key,
                      sizeof(derived_key),
                      unlock_secret.data(),
                      unlock_secret.size(),
                      salt,
                      crypto_pwhash_OPSLIMIT_INTERACTIVE,
                      crypto_pwhash_MEMLIMIT_INTERACTIVE,
                      crypto_pwhash_ALG_ARGON2ID13) != 0) {
        sodium_memzero(json_str.data(), json_str.size());
        throw std::runtime_error("Argon2id key derivation failed");
    }

    unsigned char nonce[crypto_secretbox_NONCEBYTES];
    randombytes_buf(nonce, sizeof(nonce));

    std::vector< unsigned char > ciphertext(json_str.size() + crypto_secretbox_MACBYTES);
    crypto_secretbox_easy(ciphertext.data(),
                          reinterpret_cast< const unsigned char* >(json_str.data()),
                          json_str.size(),
                          nonce,
                          derived_key);

    sodium_memzero(derived_key, sizeof(derived_key));
    sodium_memzero(json_str.data(), json_str.size());

    std::vector< unsigned char > wire_blob;
    wire_blob.reserve(sizeof(salt) + sizeof(nonce) + ciphertext.size());
    wire_blob.insert(wire_blob.end(), salt, salt + sizeof(salt));
    wire_blob.insert(wire_blob.end(), nonce, nonce + sizeof(nonce));
    wire_blob.insert(wire_blob.end(), ciphertext.begin(), ciphertext.end());

    const std::size_t b64_len = sodium_base64_ENCODED_LEN(wire_blob.size(), sodium_base64_VARIANT_ORIGINAL);
    std::vector< char > final_b64(b64_len);
    sodium_bin2base64(final_b64.data(), final_b64.size(), wire_blob.data(), wire_blob.size(), sodium_base64_VARIANT_ORIGINAL);

    token.encrypted_cai_payload_b64 = std::string(final_b64.data());
    return token;
}

// ==============================================================================
// CRYPTOGRAPHIC TOKEN, PIN & SHA-256 HELPERS
// ==============================================================================
std::string generate_secure_bearer_token() {
    unsigned char token_bin[32];
    randombytes_buf(token_bin, sizeof(token_bin));
    std::array< char, 65 > token_hex{};
    sodium_bin2hex(token_hex.data(), token_hex.size(), token_bin, sizeof(token_bin));
    sodium_memzero(token_bin, sizeof(token_bin));
    return std::string(token_hex.data());
}

std::string generate_six_digit_pin() {
    return std::to_string(randombytes_uniform(900000U) + 100000U);
}

std::string sha256_hex_string(std::string_view data) {
    unsigned char digest[crypto_hash_sha256_BYTES];
    crypto_hash_sha256(digest, reinterpret_cast< const unsigned char* >(data.data()), data.size());
    std::array< char, 65 > hex_buf{};
    sodium_bin2hex(hex_buf.data(), hex_buf.size(), digest, sizeof(digest));
    return std::string(hex_buf.data());
}

} // namespace CTS