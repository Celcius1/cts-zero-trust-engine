// **WARNING: Revert system include quotes to angle brackets and remove template spacing before committing to Slipper or posting to Gentoo forums to maintain strict C++ standards compliance.**
// ==============================================================================
// CTS ZERO TRUST ENGINE - COMPILED-IN PLUGIN DISPATCHER & API DISCOVERY ENGINE
// Copyright (C) 2026 Cel-Tech-Serv Pty Ltd (https://celtechserv.com)
//
// License: GNU Affero General Public License v3.0 or later (AGPL-3.0-or-later)
// Attribution to Cel-Tech-Serv Pty Ltd must be preserved in all redistributions
// and derivative works in accordance with AGPLv3 Section 7.
// ==============================================================================

#include "plugin_api.hpp"
#include "httplib.h"
#include "sdui.hpp"
#include "zero_trust_engine.hpp"

#include "algorithm"
#include "array"
#include "iomanip"
#include "mutex"
#include "regex"
#include "sstream"
#include "unordered_set"

namespace CTS {
namespace Plugin {

namespace {

// ==============================================================================
// [LANDMARK START: SECTION_1_PLUGIN_REGISTRY_STATE]
// CONSTRUCT-ON-FIRST-USE STATIC PLUGIN REGISTRY (SIOF-SAFE)
// ==============================================================================
struct RawPluginEntry {
    std::string plugin_id;
    std::string display_name;
    std::string version;
    std::string description;
    PluginInitFn init_fn;
};

struct EndpointCatalogueEntry {
    std::string source;             // "core" or "plugin:<id>"
    std::string plane;              // "Plane A (HTTP)" or "Plane B (mTLS 1.3)"
    std::string method;
    std::string path;
    std::string summary;
    bool requires_bearer_auth{true};
    std::vector< std::string > allowed_roles;
    bool mobile_web_allowed{false};
    std::string request_schema;
    std::string response_schema;
};

struct LoadedPluginSummary {
    std::string plugin_id;
    std::string display_name;
    std::string version;
    std::string description;
    std::size_t endpoint_count{0};
};

std::vector< RawPluginEntry >& raw_plugin_entries() {
    static std::vector< RawPluginEntry > s_entries;
    return s_entries;
}

std::mutex g_catalogue_mutex;
std::vector< LoadedPluginSummary > g_loaded_plugins;
std::vector< EndpointCatalogueEntry > g_plugin_endpoints;
std::vector< std::string > g_mounted_plugin_paths;
// ==============================================================================
// [LANDMARK END: SECTION_1_PLUGIN_REGISTRY_STATE]
// ==============================================================================

// ==============================================================================
// [LANDMARK START: SECTION_2_CWE20_ROUTE_VALIDATORS]
// CWE-20 VALIDATORS FOR COMPILED-IN PLUGIN ROUTES & HEADERS
// ==============================================================================
bool is_allowed_http_method(std::string_view m) noexcept {
    return m == "GET" || m == "POST" || m == "PUT" || m == "DELETE";
}

bool has_control_chars(std::string_view sv) noexcept {
    for (char ch : sv) {
        const auto u = static_cast< unsigned char >(ch);
        if (u < 0x20 || u == 0x7F) {
            return true;
        }
    }
    return false;
}

bool is_safe_plugin_display_path(std::string_view p) noexcept {
    if (p.size() < 6 || p.size() > 200 || !p.starts_with("/api/")) {
        return false;
    }
    if (p.find("..") != std::string_view::npos || p.find("//") != std::string_view::npos) {
        return false;
    }
    for (char ch : p) {
        const auto u = static_cast< unsigned char >(ch);
        if (u <= 0x20 || u == 0x7F) {
            return false;
        }
    }
    return true;
}

bool shadows_reserved_core_route(std::string_view p) noexcept {
    static constexpr std::array< std::string_view, 14 > kCoreNamespaces = {
        "/api/discovery",
        "/api/v1/discovery",
        "/api/v1/state",
        "/api/v1/audit-log",
        "/api/v1/bootstrap",
        "/api/v1/auth",
        "/api/v1/sdui",
        "/api/v1/tenancies",
        "/api/v1/roles",
        "/api/v1/users",
        "/api/v1/devices",
        "/api/v1/warrants",
        "/api/v1/admin",
        "/api/v1/health"
    };
    for (std::string_view ns : kCoreNamespaces) {
        if (p == ns || (p.size() > ns.size() && p.starts_with(ns) && p[ns.size()] == '/')) {
            return true;
        }
    }
    return false;
}

std::string escape_exact_path_to_regex(std::string_view path) {
    std::string out;
    out.reserve(path.size() + 8);
    for (char c : path) {
        if (c == '.' || c == '+' || c == '*' || c == '?' || c == '^' ||
            c == '$' || c == '(' || c == ')' || c == '[' || c == ']' ||
            c == '{' || c == '}' || c == '|' || c == '\\') {
            out.push_back('\\');
        }
        out.push_back(c);
    }
    return out;
}

std::string join_strings(const std::vector< std::string >& items, std::string_view sep) {
    std::string out;
    bool first = true;
    for (const auto& item : items) {
        if (!first) {
            out.append(sep.data(), sep.size());
        }
        first = false;
        out += item;
    }
    return out;
}

std::string format_roles_csv(const std::vector< std::string >& roles, bool requires_auth) {
    if (!requires_auth) {
        return "None (Pre-Auth)";
    }
    if (roles.empty()) {
        return "Any Authenticated";
    }
    return join_strings(roles, "|");
}
// ==============================================================================
// [LANDMARK END: SECTION_2_CWE20_ROUTE_VALIDATORS]
// ==============================================================================

// ==============================================================================
// [LANDMARK START: SECTION_3_CORE_ENDPOINT_SPEC]
// BUILT-IN ZTE CORE ENDPOINT SPECIFICATION TABLE (MULTI-TENANT & STUDIO READY)
// ==============================================================================
std::vector< EndpointCatalogueEntry > build_core_endpoint_catalogue() {
    return {
        {"core", "Plane A (HTTP)", "GET", "/health",
         "Unauthenticated container liveness probe.", false, {}, true, "", "{\"status\":\"online\"}"},
        {"core", "Plane A (HTTP)", "GET", "/api/discovery",
         "Single-curl live REST API, Multi-Tenancy, Warrant, SDUI primitive & WYSIWYG Studio blueprint (WireGuard/local only).",
         false, {}, false, "?format=json|text&source=all|core|plugins|apps", "{\"endpoints\":[...],\"sdui_master_catalogue\":{...}}"},
        {"core", "Plane A (HTTP)", "POST", "/claim",
         "Factory OOBE Master Server Owner handover; seals Schema v3 .cai and permanently locks factory bootstrap.",
         false, {}, false, "{\"pin\":\"6-digit\",\"username\":\"...\",\"pass\":\"...\"}", "{\"status\":\"success\",\"cai_payload\":\"<base64>\"}"},
        {"core", "Plane A (HTTP)", "POST", "/user-claim",
         "One-time PIN-unlocked web operator .cai onboarding.",
         false, {}, false, "{\"pin\":\"6-digit\",\"username\":\"...\",\"pass\":\"...\"}", "{\"status\":\"success\",\"cai_payload\":\"<base64>\"}"},
        {"core", "Plane A (HTTP)", "GET", "/enroll/{token}",
         "Single-use WireGuard-only mobile hardware keychain (.mobileconfig / .p12 + Root CA) pairing pull.",
         false, {}, true, "Path token (64-hex)", "PKCS#12 / Apple mobileconfig stream"},

        {"core", "Plane B (mTLS 1.3)", "GET", "/api/v1/discovery",
         "Authenticated mTLS live REST API, SDUI primitive, compiled plugin, and active app discovery blueprint.",
         false, {}, false, "?format=json|text&source=all|core|plugins|apps", "{\"endpoints\":[...],\"sdui_master_catalogue\":{...}}"},
        {"core", "Plane B (mTLS 1.3)", "GET", "/portal",
         "Zero-storage RAM-only SDUI mobile/tablet mTLS browser workspace.",
         false, {}, true, "", "text/html"},
        {"core", "Plane B (mTLS 1.3)", "POST", "/api/v1/bootstrap/device-handover",
         "Exchanges ephemeral Jail .cai mTLS identity + ECDSA P-256 CSR for a permanent hardware-pinned device certificate.",
         false, {}, false, "{\"username\",\"pin\",\"public_key\",\"csr_pem\",\"machine_name\",\"device_type\"}",
         "{\"DeviceID\",\"AssignedIP\",\"SignedClientCertPEM\",\"RootCACertPEM\"}"},
        {"core", "Plane B (mTLS 1.3)", "POST", "/api/v1/auth/login",
         "Authenticates an enrolled operator over permanent mTLS and issues a channel-bound Dual-TTL Bearer token with tenancy scope.",
         false, {}, true, "{\"username\":\"...\",\"password\":\"...\"}",
         "{\"token\":\"<64-hex>\",\"user_id\",\"role\",\"tenancy_id\",\"tenancy_tier\",\"is_server_owner\",\"idle_ttl_seconds\"}"},
        {"core", "Plane B (mTLS 1.3)", "POST", "/api/v1/auth/logout",
         "Destroys the caller's active RAM-only Bearer session immediately.",
         true, {}, true, "{}", "{\"status\":\"logged_out\"}"},
        {"core", "Plane B (mTLS 1.3)", "GET", "/api/v1/state",
         "Silent monotonic state version poll (does not roll the Dual-TTL idle auto-logout timer).",
         true, {}, true, "", "{\"state_version\":1}"},

        {"core", "Plane B (mTLS 1.3)", "GET", "/api/v1/tenancies",
         "Lists tenancies visible to caller (Server Owner sees Firm seat counts ONLY; Firm Owner sees firm + client sub-tenancies).",
         true, {"Administrator", "TenantAdmin"}, true, "", "[{\"tenancy_id\",\"display_name\",\"seat_count\",\"privacy_state\",...}]"},
        {"core", "Plane B (mTLS 1.3)", "GET", "/api/v1/tenancies/options",
         "Returns dropdown options of tenancies into which caller may provision new operators.",
         true, {"Administrator", "TenantAdmin"}, true, "", "[{\"value\":\"...\",\"label\":\"...\"}]"},
        {"core", "Plane B (mTLS 1.3)", "POST", "/api/v1/tenancies",
         "Creates an isolated Client Sub-Tenancy under a Firm Owner (or empty Firm Tenancy under Server Owner).",
         true, {"Administrator", "TenantAdmin"}, false, "{\"tenancy_id\",\"display_name\"}", "{\"status\":\"success\"}"},
        {"core", "Plane B (mTLS 1.3)", "POST", "/api/v1/tenancies/provision-firm",
         "Atomic Server-Owner provisioning: creates a sealed FIRM tenancy and emails its Firm Owner TenantAdmin .cai vault.",
         true, {"Administrator"}, false, "{\"tenancy_id\",\"display_name\",\"owner_username\",\"owner_full_name\",\"owner_email\"}", "{\"status\":\"success\"}"},
        {"core", "Plane B (mTLS 1.3)", "POST", "/api/v1/tenancies/{tenancy_id}/reissue-owner-cai",
         "Re-mints and emails a fresh Firm Owner .cai + 6-digit PIN ONLY while 0 hardware endpoints have completed handover.",
         true, {"Administrator"}, false, "{}", "{\"status\":\"success\"}"},
         {"core", "Plane B (mTLS 1.3)", "POST", "/api/v1/tenancies/{tenancy_id}/toggle-status",
         "Suspends or reactivates a subordinate tenancy and immediately syncs WireGuard Layer-3 peer eviction.",
         true, {"Administrator", "TenantAdmin"}, false, "{}", "{\"status\":\"success\"}"},
        {"core", "Plane B (mTLS 1.3)", "GET", "/api/v1/roles/assignable",
         "Returns role dropdown options assignable by the caller's clearance tier.",
         true, {"Administrator", "TenantAdmin"}, true, "", "[{\"value\":\"...\",\"label\":\"...\"}]"},

        {"core", "Plane B (mTLS 1.3)", "GET", "/api/v1/sdui/dashboard",
         "Returns tenancy-, role-, and surface-pruned SDUI workspace JSON including source-generated Control Panel & grafted app RBAC tabs.",
         true, {}, true, "", "{\"branding\":{...},\"apps\":[...]}"},
        {"core", "Plane B (mTLS 1.3)", "GET", "/api/v1/sdui/catalogue",
         "Returns Schema v3 catalogue of all 24 Master SDUI primitives and WYSIWYG design_mode hit-test properties.",
         true, {"Administrator", "TenantAdmin", "Operator"}, true, "", "{\"schema_version\":3,\"components\":[...]}"},
        {"core", "Plane B (mTLS 1.3)", "GET", "/api/v1/sdui/layouts",
         "Network-isolated SDUI manifest list (engine sdui_apps.d/ + active registered apps declaring layout_api_prefix).",
         true, {"Administrator"}, false, "", "{\"manifests\":[...],\"app_layout_providers\":[...]}"},
        {"core", "Plane B (mTLS 1.3)", "GET", "/api/v1/sdui/layouts/{app_id}",
         "Reads a single engine SDUI manifest JSON over mTLS for WYSIWYG editing (zero shared filesystem mounts).",
         true, {"Administrator"}, false, "", "{ <AppLayout JSON> }"},
        {"core", "Plane B (mTLS 1.3)", "PUT", "/api/v1/sdui/layouts/{app_id}",
         "Validates (CWE-20) and atomically persists an SDUI layout manifest into sdui_apps.d/.",
         true, {"Administrator"}, false, "SDUI AppLayout JSON", "{\"status\":\"success\"}"},

        {"core", "Plane B (mTLS 1.3)", "GET", "/api/v1/users",
         "Lists operators strictly within caller's tenancy boundary (Server Owner is blind to sealed Firm/Client users).",
         true, {"Administrator", "TenantAdmin", "Auditor"}, true, "", "[{\"user_id\",\"username\",\"tenancy_id\",\"role\",...}]"},
        {"core", "Plane B (mTLS 1.3)", "POST", "/api/v1/users",
         "Provisions a scoped operator inside an authorised tenancy, seals a Schema v3 .cai vault, and emails credentials.",
         true, {"Administrator", "TenantAdmin"}, false, "{\"tenancy_id\",\"username\",\"full_name\",\"email_address\",\"role\"}", "{\"status\":\"success\"}"},
        {"core", "Plane B (mTLS 1.3)", "PUT", "/api/v1/users/{user_id}",
         "Updates operator full name or role strictly within caller's tenancy scope.",
         true, {"Administrator", "TenantAdmin"}, false, "{\"full_name\",\"role\"}", "{\"status\":\"success\"}"},
        {"core", "Plane B (mTLS 1.3)", "PUT", "/api/v1/users/{user_id}/status",
         "Activates or suspends a scoped operator and syncs WireGuard peer access.",
         true, {"Administrator", "TenantAdmin"}, true, "{\"is_active\":true}", "{\"status\":\"success\"}"},
        {"core", "Plane B (mTLS 1.3)", "DELETE", "/api/v1/users/{user_id}",
         "Permanently deletes a scoped operator and cleans up orphaned endpoints.",
         true, {"Administrator", "TenantAdmin"}, false, "", "{\"status\":\"success\"}"},
        {"core", "Plane B (mTLS 1.3)", "GET", "/api/v1/users/{username}/entitlements",
         "Federates entitlement queries across active apps/ containers for a target operator inside caller's tenancy scope.",
         true, {"Administrator", "TenantAdmin"}, true, "", "{\"status\":\"SUCCESS\",\"entitlements\":[...]}"},
        {"core", "Plane B (mTLS 1.3)", "PUT", "/api/v1/users/{username}/entitlements/{app_id}",
         "Routes scoped entitlement updates to the owning active app container with verified X-CTS-Tenancy-* headers.",
         true, {"Administrator", "TenantAdmin"}, false, "{\"has_access\":true}", "{\"status\":\"success\"}"},

        {"core", "Plane B (mTLS 1.3)", "GET", "/api/v1/devices",
         "Lists hardware-pinned endpoints bound strictly to caller's visible tenancy scope.",
         true, {"Administrator", "TenantAdmin"}, true, "", "[{\"device_id\",\"machine_name\",\"vpn_ip_address\",...}]"},
        {"core", "Plane B (mTLS 1.3)", "DELETE", "/api/v1/devices/{device_id}",
         "Revokes a scoped endpoint mTLS certificate and evicts its WireGuard peer immediately.",
         true, {"Administrator", "TenantAdmin"}, true, "", "{\"status\":\"success\"}"},
        {"core", "Plane B (mTLS 1.3)", "POST", "/api/v1/devices/mobile-web/enrol",
         "Mints a 5-minute single-use 2-QR WireGuard + hardware keychain pairing session for an operator in caller's tenancy scope.",
         true, {"Administrator", "TenantAdmin"}, false, "{\"machine_name\",\"username\",\"target_platform\":\"ios|android\"}",
         "{\"keychain_unlock_pin\",\"qr1_wireguard_config\",\"qr2_keychain_url\"}"},
        {"core", "Plane B (mTLS 1.3)", "POST", "/api/v1/devices/attest-pin",
         "Machine-mTLS Vault Schema v4 upgrade attestation; signs endpoint identity & Root CA/WireGuard pins with ZTE Authority Ed25519 key.",
         false, {}, false, "{}",
         "{\"status\":\"ok\",\"DeviceID\",\"AssignedIP\",\"AuthorityEd25519PublicKey\",\"AuthorityPinSignature\"}"},
        {"core", "Plane B (mTLS 1.3)", "POST", "/api/v1/devices/{device_id}/unlock-token",
         "Mints a single-use stateless Ed25519 CTSU4 vault unlock / decommission token for an endpoint in caller's tenancy scope.",
         true, {"Administrator", "TenantAdmin"}, false, "{\"ttl_seconds\":900}",
         "{\"status\":\"success\",\"device_id\",\"machine_name\",\"expires_unix\",\"unlock_token\":\"CTSU4.<payload>.<sig>\"}"},

        {"core", "Plane B (mTLS 1.3)", "GET", "/api/v1/endpoints/health",
         "Machine-mTLS liveness probe for the universal ZTE CTST binary TLV endpoint mux subsystem.",
         false, {}, false, "", "{\"status\":\"online\",\"subsystem\":\"zte_endpoint_mux\",\"proto\":\"cts_tlv_v1\"}"},
        {"core", "Plane B (mTLS 1.3)", "POST", "/api/v1/endpoints/heartbeat",
         "Machine-mTLS hardware endpoint posture, OS/architecture, and uptime heartbeat ingestion.",
         false, {}, false, "{\"device_id\",\"machine_name\",\"os_description\",\"architecture\",\"daemon_version\",\"uptime_ms\"}",
         "{\"status\":\"ok\",\"pinned\":true}"},
        {"core", "Plane B (mTLS 1.3)", "GET", "/api/v1/endpoints/mux",
         "Persistent Machine-mTLS chunked CTST binary TLV downlink stream pushing low-latency control & E2EE session offers to endpoints.",
         false, {}, false, "", "application/octet-stream (CTST 16-byte big-endian TLV stream)"},
        {"core", "Plane B (mTLS 1.3)", "POST", "/api/v1/endpoints/mux",
         "Machine-mTLS CTST binary TLV uplink receiver for KeepalivePong, SessionAccept/Reject, RelayCipher, and AppCommandReply frames.",
         false, {}, false, "application/octet-stream (CTST TLV frames)", "{\"status\":\"ok\",\"frames\":1}"},
        {"core", "Plane B (mTLS 1.3)", "GET", "/api/v1/endpoints",
         "Lists tenancy- and Digital-Warrant-scoped hardware endpoints with LIVE-TLV mux presence and last verified E2EE link posture.",
         true, {"Administrator", "TenantAdmin", "Operator", "Auditor"}, false, "",
         "{\"rows\":[{\"device_id\",\"machine_name\",\"vpn_ip_address\",\"mux_mode\",\"is_online\",\"last_e2ee_status\",...}]}"},
        {"core", "Plane B (mTLS 1.3)", "POST", "/api/v1/endpoints/sessions/open",
         "Brokers an ephemeral X25519 + ChaCha20-Poly1305 E2EE session to a scoped endpoint over direct WireGuard TCP or server-blind TLV relay.",
         true, {"Administrator", "TenantAdmin", "Operator"}, false,
         "{\"target_device_id\",\"session_kind\",\"operator_x25519_pub\",\"operator_vpn_ip\",\"operator_direct_port\"}",
         "{\"status\":\"accepted\",\"session_id\",\"transport_mode\":\"direct_wg|server_relay\",\"target_x25519_pub\"}"},
        {"core", "Plane B (mTLS 1.3)", "POST", "/api/v1/endpoints/sessions/{session_id}/relay",
         "Server-blind ChaCha20-Poly1305 ciphertext relay fallback when peer-to-peer WireGuard TCP is blocked between endpoints.",
         true, {"Administrator", "TenantAdmin", "Operator"}, false,
         "application/octet-stream (sealed AEAD packet)", "application/octet-stream (sealed AEAD reply)"},
        {"core", "Plane B (mTLS 1.3)", "POST", "/api/v1/endpoints/sessions/{session_id}/close",
         "Closes an active E2EE endpoint session and commits verified SAS / transport link telemetry to the hash-chained audit ledger.",
         true, {"Administrator", "TenantAdmin", "Operator"}, false,
         "{\"target_device_id\",\"summary\"}", "{\"status\":\"closed\"}"},

        {"core", "Plane B (mTLS 1.3)", "GET", "/api/v1/warrants",
         "Lists statutory scoped Digital Warrant authorisations (Root Server Owner only).",
         true, {"Administrator"}, false, "", "[{\"warrant_id\",\"subject_tenancy_id\",\"subject_resource_scope\",...}]"},
        {"core", "Plane B (mTLS 1.3)", "GET", "/api/v1/warrants/auditor-options",
         "Lists active read-only root Auditor accounts eligible for Digital Warrant extraction.",
         true, {"Administrator"}, false, "", "[{\"value\":\"<uuid>\",\"label\":\"...\"}]"},
        {"core", "Plane B (mTLS 1.3)", "GET", "/api/v1/warrants/tenancy-options",
         "Lists metadata-only tenancy IDs for Digital Warrant scoping.",
         true, {"Administrator"}, false, "", "[{\"value\":\"<tenancy_id>\",\"label\":\"...\"}]"},
        {"core", "Plane B (mTLS 1.3)", "POST", "/api/v1/warrants",
         "Commits a tenancy-scoped Digital Warrant (64-hex PDF SHA-256, max 720h, GET-only Auditor) to the hash-chained audit ledger.",
         true, {"Administrator"}, false,
         "{\"warrant_reference\",\"issuing_authority\",\"document_sha256\",\"target_user_id\",\"subject_tenancy_id\",\"subject_resource_scope\",\"allowed_route_prefix\",\"valid_hours\"}",
         "{\"status\":\"success\"}"},
        {"core", "Plane B (mTLS 1.3)", "DELETE", "/api/v1/warrants/{warrant_id}",
         "Revokes an active Digital Warrant authorisation window immediately.",
         true, {"Administrator"}, false, "", "{\"status\":\"success\"}"},
        {"core", "Plane B (mTLS 1.3)", "GET", "/api/v1/audit-log",
         "Returns tenancy-scoped SHA-256 hash-chained security audit ledger entries.",
         true, {"Administrator", "TenantAdmin", "Auditor"}, true, "", "[{\"audit_id\",\"actor_tenancy_id\",\"entry_hash\",...}]"},
        {"core", "Plane B (mTLS 1.3)", "GET", "/api/v1/endpoints/{device_id}/sessions",
         "Queries active graphical/TTY/RDP seats, connected monitor geometry, and GPU capture tier via CTST TLV.",
         true, {"Administrator", "TenantAdmin", "Operator", "Auditor"}, false, "",
         "{\"platform\",\"recommended_tier\",\"gpus\":[...],\"monitors\":[{\"id\",\"name\",\"x\",\"y\",\"width\",\"height\"}],\"sessions\":[...]}"},
        {"core", "Plane B (mTLS 1.3)", "GET", "/api/v1/endpoints/{device_id}/snapshot",
         "Captures a composite all-monitor (display=0) or per-monitor (display=1..N) scaled PNG preview via CTST TLV.",
         true, {"Administrator", "TenantAdmin", "Operator", "Auditor"}, false,
         "?display=0|1..16&max_w=1600&max_h=900", "image/png"},
        {"core", "Plane B (mTLS 1.3)", "POST", "/api/v1/endpoints/{device_id}/pty/open",
         "Allocates an audited POSIX openpty or Windows ConPTY interactive console session on a tenancy-scoped endpoint.",
         true, {"Administrator", "TenantAdmin", "Operator"}, false,
         "{\"cols\":120,\"rows\":32}", "{\"status\":\"ok\",\"pty_id\":\"<uuid>\",\"shell\":\"...\",\"platform\":\"...\"}"},
        {"core", "Plane B (mTLS 1.3)", "POST", "/api/v1/endpoints/{device_id}/pty/{pty_id}/io",
         "Exchanges base64 stdin keystrokes and buffered VT100/ANSI stdout chunks with an operator-owned endpoint PTY lease.",
         true, {"Administrator", "TenantAdmin", "Operator"}, false,
         "{\"stdin_b64\":\"...\"}", "{\"status\":\"ok\",\"stdout_b64\":\"...\",\"exited\":false,\"exit_code\":0}"},
        {"core", "Plane B (mTLS 1.3)", "POST", "/api/v1/endpoints/{device_id}/pty/{pty_id}/resize",
         "Updates terminal window dimensions (TIOCSWINSZ / ResizePseudoConsole) for an active endpoint PTY lease.",
         true, {"Administrator", "TenantAdmin", "Operator"}, false,
         "{\"cols\":120,\"rows\":32}", "{\"status\":\"ok\"}"},
        {"core", "Plane B (mTLS 1.3)", "POST", "/api/v1/endpoints/{device_id}/pty/{pty_id}/close",
         "Terminates an active endpoint PTY lease and appends ENDPOINT_PTY_CLOSED to the hash-chained audit ledger.",
         true, {"Administrator", "TenantAdmin", "Operator"}, false, "{}", "{\"status\":\"closed\"}"},
        {"core", "Plane B (mTLS 1.3)", "POST", "/api/v1/endpoints/{device_id}/group",
         "Assigns a tenancy-scoped endpoint to a named logical device group in PostgreSQL.",
         true, {"Administrator", "TenantAdmin", "Operator"}, false,
         "{\"group_name\":\"Workstations\"}", "{\"status\":\"ok\",\"device_id\":\"<uuid>\",\"group_name\":\"Workstations\"}"}
    };
}
// ==============================================================================
// [LANDMARK END: SECTION_3_CORE_ENDPOINT_SPEC]
// ==============================================================================

} // namespace

// ==============================================================================
// [LANDMARK START: SECTION_4_PLUGIN_BUILDER_IMPL]
// PLUGIN RESPONSE & BUILDER IMPLEMENTATIONS
// ==============================================================================
PluginResponse PluginResponse::json(int http_status, const nlohmann::json& payload) {
    PluginResponse r;
    r.status       = http_status;
    r.content_type = "application/json";
    r.body         = payload.dump();
    return r;
}

PluginResponse PluginResponse::error(int http_status, std::string_view message) {
    return PluginResponse::json(http_status, nlohmann::json{
        {"error",  std::string(message)},
        {"vendor", std::string(kVendorName)}
    });
}

PluginBuilder::PluginBuilder(std::string_view plugin_id,
                             std::string_view display_name,
                             std::string_view version,
                             std::string_view description)
    : plugin_id_(plugin_id),
      display_name_(display_name),
      version_(version),
      description_(description) {}

PluginBuilder& PluginBuilder::add_endpoint(PluginEndpoint endpoint) {
    endpoints_.push_back(std::move(endpoint));
    return *this;
}

AutoRegistrar::AutoRegistrar(const char* plugin_id,
                             const char* display_name,
                             const char* version,
                             const char* description,
                             PluginInitFn init_fn) noexcept {
    try {
        if (plugin_id != nullptr && display_name != nullptr &&
            version != nullptr && init_fn != nullptr) {
            raw_plugin_entries().push_back(RawPluginEntry{
                plugin_id,
                display_name,
                version,
                description != nullptr ? description : "",
                init_fn
            });
        }
    } catch (...) {
        // Never allow pre-main static registration exceptions to escape
    }
}
// ==============================================================================
// [LANDMARK END: SECTION_4_PLUGIN_BUILDER_IMPL]
// ==============================================================================

// ==============================================================================
// [LANDMARK START: SECTION_5_BOOT_MOUNTING]
// BOOT VALIDATION & PLANE B mTLS ROUTE MOUNTING
// ==============================================================================
bool initialise_and_mount_plugins(httplib::Server& mtls_svr,
                                  const SessionResolverFn& session_resolver,
                                  const std::function< void() >& bump_state_fn) {
    std::lock_guard< std::mutex > lock(g_catalogue_mutex);
    g_loaded_plugins.clear();
    g_plugin_endpoints.clear();
    g_mounted_plugin_paths.clear();

    const auto& entries = raw_plugin_entries();
    CTS_DEBUG_TRACE("CTS-PLUGIN", "Initialising compiled-in plugin subsystem (discovered_plugins=" +
                                  std::to_string(entries.size()) + ")");

    std::unordered_set< std::string > seen_plugin_ids;
    std::unordered_set< std::string > seen_method_paths;

    for (const auto& raw : entries) {
        if (!Validate::is_valid_app_id(raw.plugin_id) || raw.plugin_id == "core" || raw.plugin_id == "admin_identity") {
            CTS_LOG_FATAL("CTS-PLUGIN", "CWE-20 Rejection: Invalid or reserved plugin_id '" + raw.plugin_id + "'");
            return false;
        }
        if (!seen_plugin_ids.insert(raw.plugin_id).second) {
            CTS_LOG_FATAL("CTS-PLUGIN", "Duplicate compiled-in plugin_id detected: '" + raw.plugin_id + "'");
            return false;
        }
        if (!Validate::is_valid_full_name(raw.display_name) ||
            raw.version.empty() || raw.version.size() > 32 || has_control_chars(raw.version)) {
            CTS_LOG_FATAL("CTS-PLUGIN", "CWE-20 Rejection: Invalid metadata on plugin '" + raw.plugin_id + "'");
            return false;
        }

        PluginBuilder builder(raw.plugin_id, raw.display_name, raw.version, raw.description);
        raw.init_fn(builder);

        if (builder.endpoints().empty()) {
            CTS_LOG_WARN("CTS-PLUGIN", "Plugin '" + raw.plugin_id + "' registered 0 endpoints.");
        }

        for (const auto& ep : builder.endpoints()) {
            if (!is_allowed_http_method(ep.method)) {
                CTS_LOG_FATAL("CTS-PLUGIN", "Plugin '" + raw.plugin_id + "' used unsupported HTTP method '" + ep.method + "'");
                return false;
            }
            if (!is_safe_plugin_display_path(ep.path_display) || shadows_reserved_core_route(ep.path_display)) {
                CTS_LOG_FATAL("CTS-PLUGIN", "CWE-20 Rejection: Plugin '" + raw.plugin_id +
                                            "' declared unsafe or reserved core path '" + ep.path_display + "'");
                return false;
            }
            if (!ep.handler) {
                CTS_LOG_FATAL("CTS-PLUGIN", "Plugin '" + raw.plugin_id + "' registered null handler for " + ep.path_display);
                return false;
            }
            for (const auto& role : ep.allowed_roles) {
                if (!Validate::is_valid_role(role)) {
                    CTS_LOG_FATAL("CTS-PLUGIN", "Plugin '" + raw.plugin_id + "' specified invalid role '" + role + "'");
                    return false;
                }
            }

            const std::string effective_regex = ep.path_regex.empty()
                                                    ? escape_exact_path_to_regex(ep.path_display)
                                                    : ep.path_regex;

            try {
                const std::regex compiled_check(effective_regex);
                (void)compiled_check;
            } catch (const std::regex_error& re) {
                CTS_LOG_FATAL("CTS-PLUGIN", "Invalid path_regex in plugin '" + raw.plugin_id + "': " + re.what());
                return false;
            }

            const std::string dedup_key = ep.method + " " + ep.path_display;
            if (!seen_method_paths.insert(dedup_key).second) {
                CTS_LOG_FATAL("CTS-PLUGIN", "Duplicate plugin endpoint collision on '" + dedup_key + "'");
                return false;
            }

            const std::string plugin_id_copy = raw.plugin_id;
            const PluginEndpoint ep_copy     = ep;

            auto wrapped_handler = [plugin_id_copy, ep_copy, session_resolver, bump_state_fn](
                                       const httplib::Request& req, httplib::Response& res) {
                CallerContext caller{};
                if (!session_resolver || !session_resolver(req, caller)) {
                    res.status = 401;
                    res.set_content("{\"error\":\"Unauthorized.\"}", "application/json");
                    return;
                }

                if (caller.device_type == "mobile_web" && !ep_copy.mobile_web_allowed) {
                    CTS_DEBUG_TRACE("CTS-PLUGIN", "Blocked mobile_web call to desktop-only plugin route " + ep_copy.path_display);
                    res.status = 403;
                    res.set_content("{\"error\":\"Endpoint restricted to full Desktop .cai sessions.\"}", "application/json");
                    return;
                }

                if (!ep_copy.allowed_roles.empty() && caller.role != "Administrator") {
                    const bool permitted = std::find(ep_copy.allowed_roles.begin(),
                                                     ep_copy.allowed_roles.end(),
                                                     caller.role) != ep_copy.allowed_roles.end();
                    if (!permitted) {
                        CTS_DEBUG_TRACE("CTS-PLUGIN", "RBAC denied user=" + caller.username +
                                                      " role=" + caller.role + " on " + ep_copy.path_display);
                        res.status = 403;
                        res.set_content("{\"error\":\"Forbidden: Insufficient Zero-Trust role for plugin endpoint.\"}",
                                        "application/json");
                        return;
                    }
                }

                PluginRequest preq;
                preq.method       = req.method;
                preq.path         = req.path;
                preq.remote_addr  = req.remote_addr;
                preq.content_type = req.has_header("Content-Type") ? req.get_header_value("Content-Type") : "";
                preq.body         = req.body;
                preq.caller       = std::move(caller);

                bool skip_full_match = true;
                for (const auto& match_sub : req.matches) {
                    if (skip_full_match) {
                        skip_full_match = false;
                        continue;
                    }
                    preq.path_params.push_back(match_sub.str());
                }
                for (const auto& [qk, qv] : req.params) {
                    preq.query_params[qk] = qv;
                }

                CTS_DEBUG_TRACE("CTS-PLUGIN", "Dispatching " + req.method + " " + req.path +
                                              " to plugin '" + plugin_id_copy + "' (actor=" + preq.caller.username + ")");

                try {
                    const PluginResponse pres = ep_copy.handler(preq, bump_state_fn);
                    res.status = pres.status;
                    for (const auto& [hk, hv] : pres.extra_headers) {
                        if (!hk.empty() && !has_control_chars(hk) && !has_control_chars(hv)) {
                            res.set_header(hk, hv);
                        }
                    }
                    res.set_content(pres.body, pres.content_type.empty() ? "application/json" : pres.content_type);
                } catch (const std::exception& ex) {
                    CTS_LOG_ERROR("CTS-PLUGIN", "Unhandled exception in plugin '" + plugin_id_copy +
                                                "' (" + req.path + "): " + ex.what());
                    res.status = 500;
                    res.set_content("{\"error\":\"Internal plugin execution error.\"}", "application/json");
                }
            };

            if (ep.method == "GET") {
                mtls_svr.Get(effective_regex, wrapped_handler);
            } else if (ep.method == "POST") {
                mtls_svr.Post(effective_regex, wrapped_handler);
            } else if (ep.method == "PUT") {
                mtls_svr.Put(effective_regex, wrapped_handler);
            } else if (ep.method == "DELETE") {
                mtls_svr.Delete(effective_regex, wrapped_handler);
            }

            g_mounted_plugin_paths.push_back(ep.path_display);
            g_plugin_endpoints.push_back(EndpointCatalogueEntry{
                "plugin:" + raw.plugin_id,
                "Plane B (mTLS 1.3)",
                ep.method,
                ep.path_display,
                ep.summary,
                true,
                ep.allowed_roles,
                ep.mobile_web_allowed,
                ep.request_schema,
                ep.response_schema
            });

            CTS_DEBUG_TRACE("CTS-PLUGIN", "Mounted plugin route [" + raw.plugin_id + "] " +
                                          ep.method + " " + ep.path_display);
        }

        g_loaded_plugins.push_back(LoadedPluginSummary{
            raw.plugin_id,
            raw.display_name,
            raw.version,
            raw.description,
            builder.endpoints().size()
        });

        CTS_LOG_INFO("CTS-PLUGIN", "Loaded compiled-in plugin '" + raw.plugin_id + "' v" + raw.version +
                                   " (" + std::to_string(builder.endpoints().size()) + " endpoints).");
    }

    return true;
}

bool conflicts_with_plugin_route(std::string_view candidate_prefix) noexcept {
    std::lock_guard< std::mutex > lock(g_catalogue_mutex);
    for (const auto& mounted : g_mounted_plugin_paths) {
        if (mounted.starts_with(candidate_prefix) || candidate_prefix.starts_with(mounted)) {
            return true;
        }
    }
    return false;
}
// ==============================================================================
// [LANDMARK END: SECTION_5_BOOT_MOUNTING]
// ==============================================================================

// ==============================================================================
// [LANDMARK START: SECTION_6_DISCOVERY_BLUEPRINT_BUILDER]
// SINGLE-CURL LIVE REST API, SDUI PRIMITIVE & APP/PLUGIN BLUEPRINT BUILDER
// Designed so pasting `curl -s http://172.22.0.10:8088/api/discovery?format=text`
// into an AI session or dev terminal provides 100% of the engine integration spec
// without uploading any cts_api source files.
// ==============================================================================
bool build_api_discovery_payload(const std::vector< ActiveAppRouteDoc >& active_apps,
                                 std::string_view format_query,
                                 std::string_view source_filter,
                                 std::string& out_body,
                                 std::string& out_content_type,
                                 std::string& out_error) {
    const std::string fmt = format_query.empty() ? "json" : std::string(format_query);
    const std::string src = source_filter.empty() ? "all" : std::string(source_filter);

    if (fmt != "json" && fmt != "text") {
        out_error = "CWE-20 Rejection: format must be 'json' or 'text'";
        return false;
    }
    if (src != "all" && src != "core" && src != "plugins" && src != "apps") {
        out_error = "CWE-20 Rejection: source must be 'all', 'core', 'plugins', or 'apps'";
        return false;
    }

    const EngineConfig& cfg = get_engine_config();
    const bool include_core    = (src == "all" || src == "core");
    const bool include_plugins = (src == "all" || src == "plugins");
    const bool include_apps    = (src == "all" || src == "apps");

    nlohmann::json sdui_catalogue = nlohmann::json::object();
    try {
        sdui_catalogue = nlohmann::json::parse(CTS::SDUI::get_component_catalogue_schema_json());
    } catch (const std::exception& e) {
        CTS_LOG_WARN("CTS-DISCOVERY", std::string("Failed parsing SDUI catalogue JSON: ") + e.what());
    }

    std::vector< LoadedPluginSummary > plugins_snap;
    std::vector< EndpointCatalogueEntry > plugin_eps_snap;
    {
        std::lock_guard< std::mutex > lock(g_catalogue_mutex);
        plugins_snap    = g_loaded_plugins;
        plugin_eps_snap = g_plugin_endpoints;
    }

    std::vector< EndpointCatalogueEntry > combined;
    if (include_core) {
        auto core_eps = build_core_endpoint_catalogue();
        combined.insert(combined.end(), core_eps.begin(), core_eps.end());
    }
    if (include_plugins) {
        combined.insert(combined.end(), plugin_eps_snap.begin(), plugin_eps_snap.end());
    }

    if (fmt == "text") {
        std::ostringstream txt;
        txt << "====================================================================================================\n"
            << " CEL-TECH-SERV PTY LTD - CTS ZERO TRUST ENGINE (ZTE) COMPLETE DEVELOPER & AI INTEGRATION BLUEPRINT\n"
            << " Engine Version : " << CTS_ENGINE_VERSION << " | Licence: " << kEngineLicense << "\n"
            << " Plane A (HTTP) : http://" << cfg.api_internal_ip << ":" << cfg.bootstrap_port << " (Onboarding & WireGuard Discovery)\n"
            << " Plane B (mTLS) : https://" << cfg.api_internal_ip << ":" << cfg.mtls_port << " (Mutual TLS 1.3 + Dual-TTL Bearer Token)\n"
            << "====================================================================================================\n\n"
            << "[1. EXTENSION BOUNDARIES & AGPLv3 VIRALITY SHIELD]\n"
            << "  * apps/    (Arm's-Length Containers) : Separate Docker services on bridge 'cts_master_network'\n"
            << "                                         communicating strictly via REST + AF_UNIX route registration.\n"
            << "  * plugins/ (Compiled-In C++20)       : Drop *.cpp into top-level plugins/ using CTS_REGISTER_PLUGIN(...)\n"
            << "                                         to add native Plane B endpoints without editing core engine files.\n\n"
            << "[2. AUTHENTICATION, MULTI-TENANCY PRIVACY & TRAFFIC COP PROXIED HEADERS]\n"
            << "  * Client -> Engine : Authorization: Bearer <64-char-hex> | X-CTS-Silent-Poll: true (skips idle TTL roll)\n"
            << "  * Engine -> Client : X-CTS-TTL-Remaining: <seconds> | Codes: AUTO_LOGOUT_TTL_EXPIRED, ANTISCRAPE_QUARANTINE_TRIPPED\n"
            << "  * Engine -> apps/  : Traffic Cop verifies mTLS 1.3 + Bearer + Anti-Scrape + Warrant Read-Only Lock, then forwards:\n"
            << "                       Authorization, Content-Type, X-CTS-User, X-CTS-User-Id, X-CTS-Role (Administrator|TenantAdmin|Operator|Auditor|User),\n"
            << "                       X-CTS-Tenancy-Id, X-CTS-Parent-Tenancy-Id, X-CTS-Tenancy-Tier (ROOT|FIRM|CLIENT),\n"
            << "                       X-CTS-Server-Owner (true|false), X-CTS-Device-Type (desktop|mobile|mobile_web),\n"
            << "                       and (when active GET Warrant) X-CTS-Warrant-Ref, X-CTS-Warrant-Tenancy, X-CTS-Warrant-Scope.\n\n"
            << "[3. EXTERNAL apps/ CONTAINER AF_UNIX REGISTRATION, ADMIN RBAC TABS & STUDIO CONTRACT]\n"
            << "  * Docker Wiring    : Join external network 'cts_master_network' and mount host './data/app_ipc:" << cfg.app_ipc_dir << "'.\n"
            << "                       NEVER mount another container's config/database volumes (preserves strict AGPLv3 process boundary).\n"
            << "  * AF_UNIX Socket   : Send newline-terminated JSON over SOCK_STREAM to '" << cfg.app_registry_socket << "':\n"
            << "    Register Payload : {\"op\":\"register_app\",\"app_id\":\"my_app\",\"prefix\":\"/api/myapp\",\n"
            << "                        \"upstream_host\":\"172.22.0.50\",\"upstream_port\":8090,\"health_endpoint\":\"/health\",\n"
            << "                        \"managed_apps\":[\"my_app\"],\"layout_api_prefix\":\"/api/myapp/sdui\",,\n"
            << "                        \"machine_mtls_prefixes\":[\"/api/myapp/device-hook\"],\n"
            << "                        \"admin_tabs\":[ <optional TabPanel JSON array grafted into Administration Control Panel> ],\n"
            << "                        \"sdui_manifest\":{ <optional AppLayout JSON validated & saved to sdui_apps.d/> }}\n"
            << "    Deregister (Stop): {\"op\":\"deregister_app\",\"app_id\":\"my_app\"}\n"
            << "    List Endpoints   : {\"op\":\"endpoint_list_scoped\",\"app_id\":\"my_app\",\"actor\":\"<X-CTS-User>\",\n"
            << "                        \"auth_header\":\"<Authorization>\",\"route_path\":\"/api/myapp/nodes\"}\n"
            << "    Push TLV Command : {\"op\":\"endpoint_push_tlv\",\"app_id\":\"my_app\",\"actor\":\"<X-CTS-User>\",\n"
            << "                        \"auth_header\":\"<Authorization>\",\"device_id\":\"<uuid>\",\"command\":\"cmd_id\",\"args\":{}}\n\n"
            << "  * Upstream Routes Engine Calls On Your App Container:\n"
            << "    1. GET {health_endpoint}                      -> Must return HTTP 2xx (probed every "
            << cfg.app_health_interval_sec << "s, timeout " << cfg.app_health_timeout_sec << "s, evicted after "
            << cfg.app_health_max_failures << " failures).\n"
            << "    2. GET {prefix}/entitlements/{username}       -> Optional federated RBAC query; return {\"entitlements\":[...]}.\n"
            << "    3. PUT {prefix}/entitlements/{username}/{app} -> Optional federated RBAC update from Admin Panel.\n\n"
            << "[4. MASTER SDUI MANIFEST SCHEMA & ALL 24 UI PRIMITIVES]\n"
            << "  * App Manifest Root : {\"app_id\":\"my_app\",\"title\":\"My App\",\"icon\":\"Apps\",\"requires_role\":\"User\",\n"
            << "                         \"mobile_web_allowed\":false,\"layout\":{ \"type\":\"TabControl\", \"children\":[...] }}\n"
            << "  * Node Common Keys  : \"type\" (required), \"properties\":{...}, \"children\":[...], \"requires_role\":\"Administrator|Operator|Auditor|User\",\n"
            << "                        \"mobile_web_allowed\":true|false, \"node_id\":\"optional_id\" (all action endpoints must be relative '/api/...').\n"
            << "  * Action Behaviours : api_call_active | api_call_silent | download_stream | modal_open\n"
            << "  * Form Field Types  : text | password | email | number | currency | date | datetime | time | textarea | select | checkbox | toggle | readonly | file_upload\n"
            << "  * Form Field Object : {\"name\",\"label\",\"type\",\"placeholder\",\"required\":true,\"default_value\",\"options\":[{\"value\",\"label\"}],\"options_endpoint\",\"accept_mime\",\"max_bytes\"}\n"
            << "  * DataGrid Columns  : [{\"key\":\"json_field\",\"header\":\"Title\",\"format\":\"text|currency|date|datetime|badge|boolean|mono\",\"width\":\"150px|auto\"}]\n"
            << "  * DataGrid Actions  : [{\"label\",\"action\":\"/api/myapp/{row_key}/do\",\"method\":\"POST|PUT|DELETE\",\"styleClass\":\"primary|secondary|danger\",\"requires_confirm\":true,\"mobile_web_allowed\":false,\"requires_role\":\"...\"}]\n"
            << "  * 24 Primitives Catalogue:\n";

        if (sdui_catalogue.contains("components") && sdui_catalogue["components"].is_array()) {
            for (const auto& comp : sdui_catalogue["components"]) {
                std::vector< std::string > prop_names;
                if (comp.contains("props") && comp["props"].is_array()) {
                    for (const auto& pr : comp["props"]) {
                        if (pr.is_string()) {
                            prop_names.push_back(pr.get< std::string >());
                        }
                    }
                }
                txt << "    - " << std::left << std::setw(17) << comp.value("type", "")
                    << " [cat: " << std::setw(6) << comp.value("category", "")
                    << " | children: " << (comp.value("accepts_children", false) ? "YES" : "NO ")
                    << "] props: " << (prop_names.empty() ? "(none)" : join_strings(prop_names, ", ")) << "\n";
            }
        }

        txt << "\n[5. COMPILED-IN C++20 plugins/*.cpp EXTENSION CONTRACT]\n"
            << "  * Include \"plugin_api.hpp\" & \"zero_trust_engine.hpp\", populate CTS::Plugin::PluginEndpoint\n"
            << "    (method, path_display starting with '/api/' outside reserved '/api/v1/*' core namespaces, optional path_regex,\n"
            << "    summary, allowed_roles, mobile_web_allowed, request_schema, response_schema, handler), and register via:\n"
            << "    CTS_REGISTER_PLUGIN(unique_tag, \"plugin_id\", \"Display Name\", \"1.0.0\", \"Description\", &init_fn)\n\n";

        if (include_plugins) {
            txt << "[6. COMPILED-IN PLUGINS (" << plugins_snap.size() << ")]\n";
            if (plugins_snap.empty()) {
                txt << "  (None compiled into current binary)\n";
            } else {
                for (const auto& p : plugins_snap) {
                    txt << "  * " << p.plugin_id << " v" << p.version << " — " << p.display_name
                        << " (" << p.endpoint_count << " endpoints)\n";
                }
            }
            txt << "\n";
        }

        if (include_apps) {
            txt << "[7. ACTIVE REGISTERED APP CONTAINERS (" << active_apps.size() << ")]\n";
            if (active_apps.empty()) {
                txt << "  (No external apps/ containers currently active on Traffic Cop)\n";
            } else {
                for (const auto& a : active_apps) {
                    txt << "  * " << std::left << std::setw(18) << a.app_id
                        << " Prefix: " << std::setw(18) << a.prefix
                        << " MobileWeb: " << (a.mobile_web_allowed ? "YES" : "NO") << "\n";
                }
            }
            txt << "\n";
        }

        if (!combined.empty()) {
            txt << "[8. AVAILABLE REST ENDPOINTS (" << combined.size() << ")]\n";
            for (const auto& e : combined) {
                txt << "  " << std::left << std::setw(7) << e.method
                    << std::setw(42) << e.path
                    << " [" << e.source << " | " << e.plane
                    << " | Roles: " << format_roles_csv(e.allowed_roles, e.requires_bearer_auth)
                    << " | MobileWeb: " << (e.mobile_web_allowed ? "Y" : "N") << "]\n"
                    << "         -> " << e.summary << "\n";
                if (!e.request_schema.empty() || !e.response_schema.empty()) {
                    txt << "            Req: " << (e.request_schema.empty() ? "(none)" : e.request_schema)
                        << "  |  Res: " << (e.response_schema.empty() ? "(none)" : e.response_schema) << "\n";
                }
            }
        }

        out_content_type = "text/plain; charset=utf-8";
        out_body         = txt.str();
        return true;
    }

    nlohmann::json root;
    root["engine"] = {
        {"name",    std::string(kEngineName)},
        {"vendor",  std::string(kVendorName)},
        {"version", CTS_ENGINE_VERSION},
        {"license", std::string(kEngineLicense)}
    };
    root["architecture_boundaries"] = {
        {"plugins_directory", "Compiled directly into cts_api to extend native Plane B REST API endpoints without modifying core engine files."},
        {"apps_directory",    "Separate arm's-length containers/processes communicating strictly over REST + AF_UNIX route registration (AGPLv3 virality shield)."}
    };
    root["transport_and_auth_contract"] = {
        {"plane_a_internal_http", "http://" + cfg.api_internal_ip + ":" + std::to_string(cfg.bootstrap_port)},
        {"plane_b_mtls_gateway",  "https://" + cfg.api_internal_ip + ":" + std::to_string(cfg.mtls_port)},
        {"bearer_header",         "Authorization: Bearer <64-hex-token>"},
        {"silent_poll_header",    "X-CTS-Silent-Poll: true"},
        {"ttl_response_header",   "X-CTS-TTL-Remaining"},
        {"proxied_app_headers", {
            "X-CTS-User", "X-CTS-User-Id", "X-CTS-Role",
            "X-CTS-Tenancy-Id", "X-CTS-Parent-Tenancy-Id", "X-CTS-Tenancy-Tier",
            "X-CTS-Server-Owner", "X-CTS-Device-Type",
            "X-CTS-Warrant-Ref", "X-CTS-Warrant-Tenancy", "X-CTS-Warrant-Scope"
        }},
        {"error_codes",           {"AUTO_LOGOUT_TTL_EXPIRED", "ANTISCRAPE_QUARANTINE_TRIPPED"}}
    };
    root["app_container_ipc_contract"] = {
        {"docker_network",      "cts_master_network"},
        {"docker_volume_mount", "./data/app_ipc:" + cfg.app_ipc_dir},
        {"af_unix_socket",      cfg.app_registry_socket},
        {"register_op", {
            {"op",                  "register_app"},
            {"app_id",              "example_app"},
            {"prefix",              "/api/example"},
            {"upstream_host",       "172.22.0.50"},
            {"upstream_port",       8090},
            {"health_endpoint",     "/health"},
            {"managed_apps",        {"example_app"}},
            {"mobile_web_allowed",  false},
            {"mobile_web_methods",  {"GET"}},
            {"mobile_web_prefixes", {"/api/example/read"}},
            {"sdui_manifest",       "Optional inline AppLayout JSON object atomically persisted to sdui_apps.d/<app_id>.json"}
        }},
        {"deregister_op", {{"op", "deregister_app"}, {"app_id", "example_app"}}},
        {"endpoint_list_scoped_op", {
            {"op",          "endpoint_list_scoped"},
            {"app_id",      "example_app"},
            {"actor",       "<X-CTS-User>"},
            {"auth_header", "Bearer <64-hex>"},
            {"route_path",  "/api/example/nodes"}
        }},
        {"endpoint_push_tlv_op", {
            {"op",          "endpoint_push_tlv"},
            {"app_id",      "example_app"},
            {"actor",       "<X-CTS-User>"},
            {"auth_header", "Bearer <64-hex>"},
            {"device_id",   "<target-device-uuid>"},
            {"command",     "command_slug"},
            {"args",        nlohmann::json::object()}
        }},
        {"upstream_endpoints_called_by_engine", {
            {"health_probe", {
                {"method",               "GET"},
                {"path",                 "{health_endpoint}"},
                {"interval_seconds",     cfg.app_health_interval_sec},
                {"timeout_seconds",      cfg.app_health_timeout_sec},
                {"evict_after_failures", cfg.app_health_max_failures}
            }},
            {"federated_entitlements_get", {
                {"method",          "GET"},
                {"path",            "{prefix}/entitlements/{username}"},
                {"expected_return", "{\"entitlements\":[...]}"}
            }},
            {"federated_entitlements_put", {
                {"method", "PUT"},
                {"path",   "{prefix}/entitlements/{username}/{app_id}"}
            }}
        }}
    };
    root["compiled_plugin_cpp_contract"] = {
        {"directory",     "plugins/*.cpp"},
        {"headers",       {"plugin_api.hpp", "zero_trust_engine.hpp"}},
        {"macro",         "CTS_REGISTER_PLUGIN(unique_tag, \"plugin_id\", \"Display Name\", \"1.0.0\", \"Description\", &init_fn)"},
        {"path_rule",     "Must start with '/api/' and must not shadow reserved '/api/v1/*' core namespaces."}
    };
    root["sdui_master_catalogue"] = {
        {"app_manifest_root_schema", {
            {"app_id",             "2..64 chars [A-Za-z0-9_-]"},
            {"title",              "Human-readable module title"},
            {"icon",               "Icon identifier string"},
            {"requires_role",      "Optional: Administrator | Operator | Auditor | User"},
            {"mobile_web_allowed", false},
            {"layout",             "Root SDUI Component JSON object"}
        }},
        {"datagrid_column_schema",     {{"key", "string"}, {"header", "string"}, {"format", "text|currency|date|datetime|badge|boolean|mono"}, {"width", "auto|px"}}},
        {"datagrid_row_action_schema", {{"label", "string"}, {"action", "/api/path/{row_key}"}, {"method", "POST|PUT|DELETE"}, {"styleClass", "primary|secondary|danger"}, {"requires_confirm", true}, {"mobile_web_allowed", false}}},
        {"action_form_field_schema",   {{"name", "string"}, {"label", "string"}, {"type", "form_field_type"}, {"placeholder", "string"}, {"required", true}, {"options", "[{value,label}]"}, {"options_endpoint", "/api/..."}, {"accept_mime", "string"}, {"max_bytes", 0}}},
        {"catalogue",                  sdui_catalogue}
    };

    if (include_plugins) {
        root["compiled_plugins"] = nlohmann::json::array();
        for (const auto& p : plugins_snap) {
            root["compiled_plugins"].push_back({
                {"plugin_id",      p.plugin_id},
                {"display_name",   p.display_name},
                {"version",        p.version},
                {"description",    p.description},
                {"endpoint_count", p.endpoint_count}
            });
        }
    }

    if (include_apps) {
        root["active_app_containers"] = nlohmann::json::array();
        for (const auto& a : active_apps) {
            root["active_app_containers"].push_back({
                {"app_id",              a.app_id},
                {"prefix",              a.prefix},
                {"managed_apps",        a.managed_apps},
                {"mobile_web_allowed",  a.mobile_web_allowed},
                {"mobile_web_methods",  a.mobile_web_methods},
                {"mobile_web_prefixes", a.mobile_web_prefixes},
                {"admin_tab_count",     a.admin_tab_count},
                {"layout_api_prefix",   a.layout_api_prefix}
            });
        }
    }

    root["endpoints"] = nlohmann::json::array();
    for (const auto& e : combined) {
        root["endpoints"].push_back({
            {"source",               e.source},
            {"plane",                e.plane},
            {"method",               e.method},
            {"path",                 e.path},
            {"summary",              e.summary},
            {"requires_bearer_auth", e.requires_bearer_auth},
            {"allowed_roles",        e.allowed_roles},
            {"mobile_web_allowed",   e.mobile_web_allowed},
            {"request_schema",       e.request_schema},
            {"response_schema",      e.response_schema}
        });
    }

    out_content_type = "application/json";
    out_body         = root.dump(2) + "\n";
    return true;
}
// ==============================================================================
// [LANDMARK END: SECTION_6_DISCOVERY_BLUEPRINT_BUILDER]
// ==============================================================================

} // namespace Plugin
} // namespace CTS