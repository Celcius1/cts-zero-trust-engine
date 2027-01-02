// ==============================================================================
// CTS ZERO TRUST ENGINE (ZTE) - SPLIT-PLANE mTLS API GATEWAY & TRAFFIC COP
// Copyright (C) 2026 Cel-Tech-Serv Pty Ltd (https://celtechserv.com)
//
// License: GNU Affero General Public License v3.0 or later (AGPL-3.0-or-later)
// Attribution to Cel-Tech-Serv Pty Ltd must be preserved in all redistributions
// and derivative works in accordance with AGPLv3 Section 7.
// ==============================================================================

#include "poll.h"
#include "db_engine.hpp"
#include "emailer.hpp"
#include "httplib.h"
#include "nlohmann/json.hpp"
#include "sdui.hpp"
#include "zero_trust_engine.hpp"
#include "plugin_api.hpp"
#include "vault_attestation.hpp"
#include "endpoint_mux_broker.hpp"

#include "algorithm"
#include "array"
#include "atomic"
#include "cerrno"
#include "chrono"
#include "csignal"
#include "cstring"
#include "fcntl.h"
#include "iomanip"
#include "iostream"
#include "memory"
#include "mutex"
#include "openssl/bio.h"
#include "openssl/evp.h"
#include "openssl/pem.h"
#include "openssl/pkcs12.h"
#include "openssl/provider.h"
#include "openssl/x509.h"
#include "pqxx/pqxx"
#include "sodium.h"
#include "sstream"
#include "string"
#include "string_view"
#include "sys/stat.h"
#include "thread"
#include "unistd.h"
#include "unordered_map"
#include "vector"
#include "shared_mutex"
#include "sys/socket.h"
#include "sys/un.h"
#include "unordered_set"


namespace {

// ==============================================================================
// [LANDMARK START: SECTION_1_AND_2_MULTITENANT_STATE_AND_APP_REGISTRY]
// SECTION 1: GLOBAL THREAD-SAFE GATEWAY STATE & MULTI-TENANT SESSION VAULT
// ==============================================================================
std::string g_current_builders_pin;
std::mutex g_bootstrap_mutex;
std::atomic< bool > g_open_web_interface_active{false};
std::atomic< uint64_t > g_global_state_version{1};
std::atomic< uint64_t > g_avatar_tmp_seq{0};

// Channel-bound Dual-TTL Session Entry (Held strictly in server RAM)
struct SessionData {
    std::string user_id;
    std::string username;
    std::string role;
    std::string tenancy_id{"root"};
    std::string parent_tenancy_id{};
    std::string tenancy_tier{"ROOT"};
    bool is_server_owner{false};
    std::string device_id;
    std::string device_type;         // "desktop", "mobile", or "mobile_web"
    std::string bound_cert_sha256;   // Cryptographic mTLS channel binding
    std::chrono::steady_clock::time_point idle_expiry;
    std::chrono::steady_clock::time_point hard_expiry;

    CTS::DB::CallerIdentityScope to_identity_scope() const {
        return CTS::DB::CallerIdentityScope{
            user_id,
            username,
            role,
            tenancy_id,
            parent_tenancy_id,
            tenancy_tier,
            is_server_owner
        };
    }

    bool is_root_infrastructure_admin() const noexcept {
        return is_server_owner || (role == "Administrator" && tenancy_id == "root");
    }
};

std::unordered_map< std::string, SessionData > g_active_sessions;
std::mutex g_session_mutex;

// Ephemeral cache of the most recent 2-QR pairing card for the SDUI QrCodeDisplay
struct LatestQrCache {
    std::string owner_username;
    nlohmann::json payload;
    std::chrono::steady_clock::time_point expires_at;
};
LatestQrCache g_latest_qr_cache{};
std::mutex g_qr_cache_mutex;

// ==============================================================================
// SECTION 2: DYNAMIC APP CONTAINER REGISTRY, AF_UNIX SOCKET & LIVENESS MONITOR
// Controls gateway_routes.json and live Admin Control Panel RBAC sub-menus.
// Copyright (C) 2026 Cel-Tech-Serv Pty Ltd - License: AGPL-3.0-or-later
// ==============================================================================

// Forward declarations for Section 3 POSIX anchored file helpers
bool read_anchored_binary(const std::string& dir_path,
                          const std::string& filename,
                          std::size_t max_bytes,
                          std::string& out_data);

bool write_anchored_atomic(const std::string& dir_path,
                           const std::string& filename,
                           std::string_view data,
                           mode_t mode);

struct RouteTarget {
    std::string app_id;
    std::string prefix;
    std::string host;
    int port{0};
    std::string health_endpoint{"/health"};
    std::vector< std::string > managed_apps;
    bool mobile_web_allowed{false};
    std::vector< std::string > mobile_web_methods;
    std::vector< std::string > mobile_web_prefixes;
    std::vector< std::string > machine_mtls_prefixes;
    std::string layout_api_prefix{};
    std::vector< nlohmann::json > admin_tabs{};
    int consecutive_failures{0};
};

std::shared_mutex g_routes_mutex;
std::unordered_map< std::string, RouteTarget > g_gateway_routes;

// Blocks external apps from shadowing ZTE internal security & onboarding routes
bool is_reserved_engine_prefix(std::string_view prefix) noexcept {
    return prefix == "/" ||
           prefix.starts_with("/api/v1") ||
           prefix.starts_with("/api/discovery") ||
           prefix.starts_with("/claim") ||
           prefix.starts_with("/user-claim") ||
           prefix.starts_with("/enroll") ||
           prefix.starts_with("/portal") ||
           prefix.starts_with("/download") ||
           prefix.starts_with("/health") ||
           CTS::Plugin::conflicts_with_plugin_route(prefix);
}

// Probes a container's HTTP health endpoint to verify it is actively running
bool probe_app_container_health(const RouteTarget& rt) {
    const int timeout_sec = CTS::get_engine_config().app_health_timeout_sec;
    httplib::Client cli(rt.host, rt.port);
    cli.set_connection_timeout(timeout_sec, 0);
    cli.set_read_timeout(timeout_sec, 0);

    const std::string path = rt.health_endpoint.empty() ? "/health" : rt.health_endpoint;
    auto res = cli.Get(path);
    return res && (res->status >= 200 && res->status < 300);
}

// Serialises the currently active g_gateway_routes map atomically to gateway_routes.json
// Caller MUST hold g_routes_mutex (shared or unique).
bool persist_active_gateway_routes_locked() {
    nlohmann::json root;
    root["vendor"]  = std::string(CTS::kVendorName);
    root["license"] = std::string(CTS::kEngineLicense);
    root["routes"]  = nlohmann::json::array();

    for (const auto& [pfx, rt] : g_gateway_routes) {
        root["routes"].push_back({
            {"app_id",                rt.app_id},
            {"prefix",                pfx},
            {"upstream_host",         rt.host},
            {"upstream_port",         rt.port},
            {"health_endpoint",       rt.health_endpoint},
            {"managed_apps",          rt.managed_apps},
            {"mobile_web_allowed",    rt.mobile_web_allowed},
            {"mobile_web_methods",    rt.mobile_web_methods},
            {"mobile_web_prefixes",   rt.mobile_web_prefixes},
            {"machine_mtls_prefixes", rt.machine_mtls_prefixes},
            {"layout_api_prefix",     rt.layout_api_prefix},
            {"admin_tabs",            rt.admin_tabs}
        });
    }

    const std::string serialised = root.dump(4) + "\n";
    return write_anchored_atomic(CTS::get_engine_config().config_dir, "gateway_routes.json", serialised, 0640);
}

// Collects currently active registered app IDs for SDUI dashboard filtering
std::unordered_set< std::string > snapshot_active_app_ids() {
    std::shared_lock< std::shared_mutex > rlock(g_routes_mutex);
    std::unordered_set< std::string > active;
    for (const auto& [_, rt] : g_gateway_routes) {
        if (!rt.app_id.empty()) {
            active.insert(rt.app_id);
        }
        for (const auto& m : rt.managed_apps) {
            active.insert(m);
        }
    }
    return active;
}

// Snapshots dynamic Admin Control Panel RBAC sub-menus registered by running apps
std::vector< CTS::SDUI::DynamicAdminTabSpec > snapshot_dynamic_admin_tabs() {
    std::vector< std::pair< std::string, CTS::SDUI::DynamicAdminTabSpec > > keyed;
    {
        std::shared_lock< std::shared_mutex > rlock(g_routes_mutex);
        for (const auto& [pfx, rt] : g_gateway_routes) {
            for (const auto& tab : rt.admin_tabs) {
                keyed.emplace_back(
                    rt.app_id + ":" + pfx,
                    CTS::SDUI::DynamicAdminTabSpec{rt.app_id, tab}
                );
            }
        }
    }
    std::sort(keyed.begin(), keyed.end(),
              [](const auto& a, const auto& b) { return a.first < b.first; });

    std::vector< CTS::SDUI::DynamicAdminTabSpec > out;
    out.reserve(keyed.size());
    for (auto& item : keyed) {
        out.push_back(std::move(item.second));
    }
    return out;
}

// Thread-safe prefix lookup (copies RouteTarget value so no lock is held during HTTP I/O)
bool match_active_gateway_route(std::string_view req_path, RouteTarget& out_target) {
    std::shared_lock< std::shared_mutex > rlock(g_routes_mutex);
    std::size_t best_len = 0;
    bool found = false;
    for (const auto& [prefix, target] : g_gateway_routes) {
        if (req_path.starts_with(prefix) && prefix.size() > best_len) {
            out_target = target;
            best_len   = prefix.size();
            found      = true;
        }
    }
    return found;
}

// Snapshot all active routes (used by federated /entitlements and /sdui/layouts endpoints)
std::vector< RouteTarget > snapshot_all_active_routes() {
    std::shared_lock< std::shared_mutex > rlock(g_routes_mutex);
    std::vector< RouteTarget > list;
    list.reserve(g_gateway_routes.size());
    for (const auto& [_, rt] : g_gateway_routes) {
        list.push_back(rt);
    }
    return list;
}

// Snapshot active app metadata for single-curl REST API discovery
std::vector< CTS::Plugin::ActiveAppRouteDoc > snapshot_active_app_docs() {
    std::shared_lock< std::shared_mutex > rlock(g_routes_mutex);
    std::vector< CTS::Plugin::ActiveAppRouteDoc > docs;
    docs.reserve(g_gateway_routes.size());
    for (const auto& [_, rt] : g_gateway_routes) {
        docs.push_back(CTS::Plugin::ActiveAppRouteDoc{
            rt.app_id,
            rt.prefix,
            rt.managed_apps,
            rt.mobile_web_allowed,
            rt.mobile_web_methods,
            rt.mobile_web_prefixes,
            rt.admin_tabs.size(),
            rt.layout_api_prefix
        });
    }
    return docs;
}

// Boot recovery: reads gateway_routes.json if present, verifies which containers
// are genuinely still alive, evicts dead entries, or writes a clean empty registry.
void initialise_gateway_routes_on_boot() {
    const std::string& cfg_dir = CTS::get_engine_config().config_dir;
    std::string raw;

    std::unique_lock< std::shared_mutex > wlock(g_routes_mutex);
    g_gateway_routes.clear();

    if (read_anchored_binary(cfg_dir, "gateway_routes.json", 512 * 1024, raw)) {
        try {
            const auto config = nlohmann::json::parse(raw);
            if (config.contains("routes") && config["routes"].is_array()) {
                for (const auto& route : config["routes"]) {
                    RouteTarget rt;
                    rt.app_id             = route.value("app_id", "");
                    rt.prefix             = route.value("prefix", "");
                    rt.host               = route.value("upstream_host", "");
                    rt.port               = route.value("upstream_port", 0);
                    rt.health_endpoint    = route.value("health_endpoint", "/health");
                    rt.mobile_web_allowed = route.value("mobile_web_allowed", false);
                    rt.layout_api_prefix  = route.value("layout_api_prefix", "");

                    if (!CTS::Validate::is_valid_app_id(rt.app_id) ||
                        !CTS::Validate::is_valid_route_prefix(rt.prefix) ||
                        is_reserved_engine_prefix(rt.prefix) ||
                        !(CTS::Validate::is_valid_ipv4(rt.host) || CTS::Validate::is_valid_machine_name(rt.host)) ||
                        rt.port < 1 || rt.port > 65535) {
                        continue;
                    }

                    if (!rt.layout_api_prefix.empty() &&
                        (!CTS::Validate::is_valid_route_prefix(rt.layout_api_prefix) ||
                         is_reserved_engine_prefix(rt.layout_api_prefix) ||
                         !rt.layout_api_prefix.starts_with(rt.prefix))) {
                        rt.layout_api_prefix.clear();
                    }

                    if (route.contains("managed_apps") && route["managed_apps"].is_array()) {
                        for (const auto& a : route["managed_apps"]) {
                            if (a.is_string()) rt.managed_apps.push_back(a.get< std::string >());
                        }
                    }
                    if (route.contains("mobile_web_methods") && route["mobile_web_methods"].is_array()) {
                        for (const auto& m : route["mobile_web_methods"]) {
                            if (m.is_string()) rt.mobile_web_methods.push_back(m.get< std::string >());
                        }
                    }
                    if (route.contains("mobile_web_prefixes") && route["mobile_web_prefixes"].is_array()) {
                    for (const auto& p : route["mobile_web_prefixes"]) {
                        if (p.is_string()) rt.mobile_web_prefixes.push_back(p.get< std::string >());
                    }
                }
                if (route.contains("machine_mtls_prefixes") && route["machine_mtls_prefixes"].is_array()) {
                    for (const auto& p : route["machine_mtls_prefixes"]) {
                        if (p.is_string() && p.get< std::string >().starts_with(rt.prefix)) {
                            rt.machine_mtls_prefixes.push_back(p.get< std::string >());
                        }
                    }
                }
                if (route.contains("admin_tabs") && route["admin_tabs"].is_array()) {
                        for (const auto& tab : route["admin_tabs"]) {
                            std::string tab_err;
                            if (tab.is_object() && tab.value("type", "") == "TabPanel" &&
                                CTS::SDUI::validate_sdui_component_node(tab, tab_err) &&
                                rt.admin_tabs.size() < 8U) {
                                rt.admin_tabs.push_back(tab);
                            }
                        }
                    }

                    if (probe_app_container_health(rt)) {
                        g_gateway_routes[rt.prefix] = rt;
                        CTS_LOG_INFO("CTS-REGISTRY", "Recovered live app container '" + rt.app_id +
                                                     "' at " + rt.prefix + " -> " + rt.host + ":" + std::to_string(rt.port));
                    } else {
                        CTS_LOG_WARN("CTS-REGISTRY", "Purged inactive app container '" + rt.app_id +
                                                     "' from gateway_routes.json on boot.");
                    }
                }
            }
        } catch (const std::exception& e) {
            CTS_LOG_WARN("CTS-REGISTRY", std::string("Resetting malformed gateway_routes.json: ") + e.what());
        }
    }

    persist_active_gateway_routes_locked();
    CTS_LOG_INFO("CTS-REGISTRY", "Active app route registry initialised (" +
                                 std::to_string(g_gateway_routes.size()) + " running apps).");
}

// Handles incoming AF_UNIX registration / deregistration packets from app containers
nlohmann::json handle_app_registry_packet(const std::string& raw_payload) {
    nlohmann::json req;
    try {
        req = nlohmann::json::parse(raw_payload);
    } catch (const std::exception&) {
        return {{"status", "error"}, {"error", "Malformed JSON payload"}};
    }

    const std::string op     = req.value("op", "");

    // ==========================================================================
    // [LANDMARK START: SECTION_2_STUDIO_LAYOUT_IPC_BUS]
    // Zero-mount AF_UNIX layout broker for standalone WYSIWYG SDUI Layout Studio.
    // Verifies live Desktop Root Administrator RAM session before serving or
    // mutating any engine (sdui_apps.d/) or upstream app (layout_api_prefix) JSON.
    // ==========================================================================
    if (op == "studio_list_layouts" || op == "studio_read_layout" || op == "studio_save_layout") {
        const std::string auth_hdr = req.value("auth_header", "");
        const std::string actor    = req.value("actor", "");

        if (!auth_hdr.starts_with("Bearer ") || auth_hdr.size() != 71 ||
            !CTS::Validate::is_valid_username(actor)) {
            return {{"status", "error"}, {"error", "Missing or malformed Bearer session credentials on Studio IPC"}};
        }
        const std::string token = auth_hdr.substr(7);
        if (!CTS::Validate::is_valid_sha256_hex(token)) {
            return {{"status", "error"}, {"error", "Bearer token failed CWE-20 SHA-256 hex check"}};
        }

        SessionData verified_sess{};
        {
            std::lock_guard< std::mutex > slock(g_session_mutex);
            const auto sit = g_active_sessions.find(token);
            const auto now = std::chrono::steady_clock::now();
            if (sit == g_active_sessions.end() ||
                now > sit->second.idle_expiry ||
                now > sit->second.hard_expiry ||
                sit->second.username != actor ||
                !sit->second.is_root_infrastructure_admin() ||
                sit->second.device_type == "mobile_web") {
                return {{"status", "error"}, {"error", "Active Desktop Root Administrator session required"}};
            }
            verified_sess = sit->second;
        }

        const auto make_upstream_headers = [&]() -> httplib::Headers {
            return {
                {"Authorization",      auth_hdr},
                {"Content-Type",       "application/json"},
                {"X-CTS-User",         verified_sess.username},
                {"X-CTS-User-Id",      verified_sess.user_id},
                {"X-CTS-Role",         verified_sess.role},
                {"X-CTS-Tenancy-Id",   verified_sess.tenancy_id},
                {"X-CTS-Tenancy-Tier", verified_sess.tenancy_tier},
                {"X-CTS-Server-Owner", verified_sess.is_server_owner ? "true" : "false"},
                {"X-CTS-Device-Type",  verified_sess.device_type}
            };
        };

        if (op == "studio_list_layouts") {
            std::string eng_raw;
            nlohmann::json engine_manifests = nlohmann::json::array();
            if (CTS::SDUI::list_sdui_app_manifests_json(eng_raw)) {
                const auto parsed = nlohmann::json::parse(eng_raw, nullptr, false);
                if (parsed.is_object() && parsed.contains("manifests") && parsed["manifests"].is_array()) {
                    engine_manifests = parsed["manifests"];
                }
            }

            nlohmann::json app_catalogues = nlohmann::json::array();
            for (const auto& rt : snapshot_all_active_routes()) {
                if (rt.layout_api_prefix.empty()) {
                    continue;
                }
                httplib::Client cli(rt.host, rt.port);
                cli.set_connection_timeout(2, 0);
                cli.set_read_timeout(4, 0);
                auto pr = cli.Get(rt.layout_api_prefix, make_upstream_headers());
                if (pr && pr->status == 200) {
                    const auto cat_json = nlohmann::json::parse(pr->body, nullptr, false);
                    if (cat_json.is_object()) {
                        app_catalogues.push_back({
                            {"app_id",            rt.app_id},
                            {"layout_api_prefix", rt.layout_api_prefix},
                            {"catalogue",         cat_json}
                        });
                    }
                }
            }

            nlohmann::json cat_schema = nlohmann::json::parse(
                CTS::SDUI::get_component_catalogue_schema_json(), nullptr, false);

            return {
                {"status",           "ok"},
                {"engine_manifests", engine_manifests},
                {"app_catalogues",   app_catalogues},
                {"primitive_schema", cat_schema.is_object() ? cat_schema : nlohmann::json::object()}
            };
        }

        const std::string provider  = req.value("provider", "");
        const std::string target_id = req.value("layout_id", "");
        if (!CTS::Validate::is_valid_app_id(target_id)) {
            return {{"status", "error"}, {"error", "Invalid layout_id format"}};
        }

        if (provider == "engine") {
            if (op == "studio_read_layout") {
                std::string doc_raw;
                std::string err;
                if (!CTS::SDUI::read_sdui_app_manifest_json(target_id, doc_raw, err)) {
                    return {{"status", "error"}, {"error", err}};
                }
                const auto parsed = nlohmann::json::parse(doc_raw, nullptr, false);
                if (!parsed.is_object()) {
                    return {{"status", "error"}, {"error", "Engine manifest JSON corrupted"}};
                }
                return {{"status", "ok"}, {"document", parsed}};
            }

            if (!req.contains("document") || !req["document"].is_object()) {
                return {{"status", "error"}, {"error", "Missing layout JSON document"}};
            }
            const bool allow_override = req.value("allow_engine_override", true);
            std::string err;
            if (!CTS::SDUI::save_sdui_app_manifest_atomic(
                    target_id, req["document"].dump(), allow_override, err)) {
                return {{"status", "error"}, {"error", err}};
            }
            CTS::DB::append_security_audit_log(
                "SDUI_LAYOUT_UPDATED", verified_sess.username, verified_sess.bound_cert_sha256,
                "/api/v1/sdui/layouts/" + target_id, "",
                "Updated engine SDUI manifest '" + target_id + "' via SDUI Layout Studio",
                verified_sess.tenancy_id
            );
            g_global_state_version.fetch_add(1);
            return {{"status", "ok"}};
        }

        if (provider == "app") {
            const std::string target_app = req.value("app_id", "");
            const std::string scope      = req.value("scope", "");
            if (!CTS::Validate::is_valid_app_id(target_app) || !CTS::Validate::is_valid_app_id(scope)) {
                return {{"status", "error"}, {"error", "Invalid app_id or scope identifier"}};
            }

            RouteTarget matched{};
            bool found = false;
            for (const auto& rt : snapshot_all_active_routes()) {
                if (rt.app_id == target_app && !rt.layout_api_prefix.empty()) {
                    matched = rt;
                    found   = true;
                    break;
                }
            }
            if (!found) {
                return {{"status", "error"}, {"error", "Target app container is offline or exposes no layout_api_prefix"}};
            }

            httplib::Client cli(matched.host, matched.port);
            cli.set_connection_timeout(3, 0);
            cli.set_read_timeout(8, 0);
            const std::string upstream_uri = matched.layout_api_prefix + "/" + scope + "/" + target_id;

            if (op == "studio_read_layout") {
                auto pr = cli.Get(upstream_uri, make_upstream_headers());
                if (!pr) {
                    return {{"status", "error"}, {"error", "Upstream app container unreachable"}};
                }
                const auto parsed = nlohmann::json::parse(pr->body, nullptr, false);
                if (pr->status != 200 || !parsed.is_object()) {
                    return {{"status", "error"}, {"error", parsed.is_object() ? parsed.value("error", "Read rejected") : "Read failed"}};
                }
                return {{"status", "ok"}, {"document", parsed}};
            }

            if (!req.contains("document") || !req["document"].is_object()) {
                return {{"status", "error"}, {"error", "Missing layout JSON document"}};
            }
            auto pr = cli.Put(upstream_uri, make_upstream_headers(), req["document"].dump(), "application/json");
            if (!pr) {
                return {{"status", "error"}, {"error", "Upstream app container unreachable during save"}};
            }
            const auto parsed = nlohmann::json::parse(pr->body, nullptr, false);
            if (pr->status != 200) {
                return {{"status", "error"}, {"error", parsed.is_object() ? parsed.value("error", "Save rejected") : "Save failed"}};
            }

            CTS::DB::append_security_audit_log(
                "SDUI_APP_LAYOUT_UPDATED", verified_sess.username, verified_sess.bound_cert_sha256,
                upstream_uri, "",
                "Published modular SDUI layout '" + target_app + "/" + scope + "/" + target_id + "' via SDUI Layout Studio",
                verified_sess.tenancy_id
            );
            g_global_state_version.fetch_add(1);
            return {{"status", "ok"}, {"upstream", parsed}};
        }

return {{"status", "error"}, {"error", "Unsupported Studio layout provider"}};
}
// ==========================================================================
// [LANDMARK END: SECTION_2_STUDIO_LAYOUT_IPC_BUS]
// ==========================================================================

// ==========================================================================
// [LANDMARK START: SECTION_2B_ZTE_ENDPOINT_ENGINE_IPC_BUS]
// Universal AF_UNIX Endpoint Telemetry & Binary TLV Command Bus for Apps.
// Any registered sovereign app (OSSC, OSVMS, OSIM, OSJM) queries tenancy-
// scoped live endpoints or pushes authenticated TLV commands via ZTE.
// ==========================================================================
if (op == "endpoint_list_scoped" || op == "endpoint_push_tlv" || op == "endpoint_query_tlv") {
    const std::string caller_app = req.value("app_id", "");
    const std::string auth_hdr   = req.value("auth_header", "");
    const std::string actor      = req.value("actor", "");

    if (!CTS::Validate::is_valid_app_id(caller_app) ||
        !auth_hdr.starts_with("Bearer ") || auth_hdr.size() != 71 ||
        !CTS::Validate::is_valid_username(actor)) {
        return {{"status", "error"}, {"error", "Missing or invalid app_id, actor, or Bearer credentials on Endpoint IPC"}};
    }

    const std::string token = auth_hdr.substr(7);
    if (!CTS::Validate::is_valid_sha256_hex(token)) {
        return {{"status", "error"}, {"error", "Bearer token failed CWE-20 SHA-256 format check"}};
    }

    SessionData verified_sess{};
    {
        std::lock_guard< std::mutex > slock(g_session_mutex);
        const auto sit = g_active_sessions.find(token);
        const auto now = std::chrono::steady_clock::now();
        if (sit == g_active_sessions.end() ||
            now > sit->second.idle_expiry ||
            now > sit->second.hard_expiry ||
            sit->second.username != actor) {
            return {{"status", "error"}, {"error", "Operator session expired or unverified"}};
        }
        verified_sess = sit->second;
    }

    CTS::DB::ActiveWarrantContext wctx{};
    const std::string probe_route = req.value("route_path", "/api/" + caller_app);
    const bool has_warrant =
        (op == "endpoint_list_scoped") &&
        CTS::DB::check_active_warrant_context(verified_sess.username, probe_route, wctx);

    if (op == "endpoint_list_scoped") {
        const std::string raw_list = CTS::DB::get_scoped_endpoints_telemetry_json(
            verified_sess.to_identity_scope(),
            has_warrant ? wctx.subject_tenancy_id : "");

        auto parsed_arr = nlohmann::json::parse(raw_list, nullptr, false);
        if (!parsed_arr.is_array()) {
            parsed_arr = nlohmann::json::array();
        }

        for (auto& ep : parsed_arr) {
            const std::string dev_id = ep.value("device_id", "");
            const bool mux_up = CTS::Endpoints::EndpointMuxBroker::instance().is_device_mux_online(dev_id);
            const bool recent_hb = ep.value("recent_heartbeat", false);
            ep["mux_mode"]  = mux_up ? "LIVE-TLV" : "POLL-ONLY";
            ep["is_online"] = ep.value("is_active", false) && (mux_up || recent_hb);
        }

        return {
            {"status", "ok"},
            {"effective_tenancy", has_warrant ? wctx.subject_tenancy_id : verified_sess.tenancy_id},
            {"endpoints", std::move(parsed_arr)}
        };
    }

    // op == "endpoint_push_tlv" (Requires Desktop Operator+ and no read-only Warrant)
    if (has_warrant || verified_sess.role == "Auditor" || verified_sess.role == "User" ||
        verified_sess.device_type == "mobile_web") {
        return {{"status", "error"}, {"error", "Desktop Operator, TenantAdmin, or Administrator session required"}};
    }

    const std::string target_dev = req.value("device_id", "");
    const std::string cmd_name   = req.value("command", "");
    const nlohmann::json args_j  = (req.contains("args") && req["args"].is_object())
                                       ? req["args"]
                                       : nlohmann::json::object();

    if (!CTS::Validate::is_valid_uuid(target_dev) || !CTS::Validate::is_valid_app_id(cmd_name)) {
        return {{"status", "error"}, {"error", "CWE-20 Rejection: Invalid device_id or command identifier"}};
    }

    std::string dev_tenancy;
    std::string dev_name;
    if (!CTS::DB::can_caller_access_device(verified_sess.to_identity_scope(), target_dev, dev_tenancy, dev_name)) {
        return {{"status", "error"}, {"error", "Target endpoint not found within caller's tenancy scope"}};
    }

    if (op == "endpoint_query_tlv") {
        std::string raw_reply;
        std::string qerr;
        if (!CTS::Endpoints::EndpointMuxBroker::instance().query_app_command_sync(
                target_dev, caller_app, verified_sess.username, cmd_name, args_j, 7000, raw_reply, qerr)) {
            return {{"status", "error"}, {"error", qerr}};
        }
        const auto parsed_reply = nlohmann::json::parse(raw_reply, nullptr, false);
        return {
            {"status", "ok"},
            {"device_id", target_dev},
            {"reply", parsed_reply.is_object() ? parsed_reply : nlohmann::json{{"raw", raw_reply}}}
        };
    }

    if (!CTS::Endpoints::EndpointMuxBroker::instance().push_app_command(
            target_dev, caller_app, verified_sess.username, cmd_name, args_j)) {
        return {{"status", "error"}, {"error", "Target endpoint has no active LIVE-TLV connection"}};
    }

    CTS::DB::append_security_audit_log(
        "ENDPOINT_TLV_COMMAND_PUSHED",
        verified_sess.username,
        verified_sess.bound_cert_sha256,
        "/api/" + caller_app,
        "",
        "App '" + caller_app + "' pushed TLV command '" + cmd_name + "' to '" + dev_name + "' (" + target_dev + ")",
        verified_sess.tenancy_id
    );
    return {{"status", "ok"}, {"device_id", target_dev}};
}
// ==========================================================================
// [LANDMARK END: SECTION_2B_ZTE_ENDPOINT_ENGINE_IPC_BUS]
// ==========================================================================

const std::string app_id = req.value("app_id", "");

    if (!CTS::Validate::is_valid_app_id(app_id) || app_id == "admin_identity") {
        return {{"status", "error"}, {"error", "Invalid or reserved engine app_id"}};
    }

    if (op == "deregister_app") {
        bool removed = false;
        {
            std::unique_lock< std::shared_mutex > wlock(g_routes_mutex);
            for (auto it = g_gateway_routes.begin(); it != g_gateway_routes.end();) {
                if (it->second.app_id == app_id) {
                    it = g_gateway_routes.erase(it);
                    removed = true;
                } else {
                    ++it;
                }
            }
            if (removed) {
                persist_active_gateway_routes_locked();
            }
        }
        if (removed) {
            CTS::SDUI::sync_generated_admin_manifest_to_disk(snapshot_dynamic_admin_tabs());
            g_global_state_version.fetch_add(1);
            CTS_LOG_INFO("CTS-REGISTRY", "App container deregistered cleanly: " + app_id);
        }
        return {{"status", "ok"}, {"deregistered", removed}};
    }

    if (op != "register_app") {
        return {{"status", "error"}, {"error", "Unsupported registry op"}};
    }

    RouteTarget rt;
    rt.app_id             = app_id;
    rt.prefix             = req.value("prefix", "");
    rt.host               = req.value("upstream_host", "");
    rt.port               = req.value("upstream_port", 0);
    rt.health_endpoint    = req.value("health_endpoint", "/health");
    rt.mobile_web_allowed = req.value("mobile_web_allowed", false);
    rt.layout_api_prefix  = req.value("layout_api_prefix", "");

    if (!CTS::Validate::is_valid_route_prefix(rt.prefix) || is_reserved_engine_prefix(rt.prefix)) {
        return {{"status", "error"}, {"error", "Invalid or reserved gateway route prefix"}};
    }
    if (!(CTS::Validate::is_valid_ipv4(rt.host) || CTS::Validate::is_valid_machine_name(rt.host)) ||
        rt.port < 1 || rt.port > 65535) {
        return {{"status", "error"}, {"error", "Invalid upstream_host or upstream_port"}};
    }
    if (rt.health_endpoint.empty() || rt.health_endpoint[0] != '/' ||
        rt.health_endpoint.find("..") != std::string::npos) {
        return {{"status", "error"}, {"error", "Invalid relative health_endpoint"}};
    }
    if (!rt.layout_api_prefix.empty() &&
        (!CTS::Validate::is_valid_route_prefix(rt.layout_api_prefix) ||
         is_reserved_engine_prefix(rt.layout_api_prefix) ||
         !rt.layout_api_prefix.starts_with(rt.prefix))) {
        return {{"status", "error"}, {"error", "layout_api_prefix must reside within the app's registered prefix"}};
    }

    if (req.contains("managed_apps") && req["managed_apps"].is_array()) {
        for (const auto& a : req["managed_apps"]) {
            if (a.is_string() && CTS::Validate::is_valid_app_id(a.get< std::string >())) {
                rt.managed_apps.push_back(a.get< std::string >());
            }
        }
    }
    if (rt.managed_apps.empty()) {
        rt.managed_apps.push_back(app_id);
    }

    if (req.contains("mobile_web_methods") && req["mobile_web_methods"].is_array()) {
        for (const auto& m : req["mobile_web_methods"]) {
            if (m.is_string()) rt.mobile_web_methods.push_back(m.get< std::string >());
        }
    }
    if (req.contains("mobile_web_prefixes") && req["mobile_web_prefixes"].is_array()) {
        for (const auto& p : req["mobile_web_prefixes"]) {
            if (p.is_string() && CTS::Validate::is_valid_route_prefix(p.get< std::string >())) {
                rt.mobile_web_prefixes.push_back(p.get< std::string >());
            }
        }
    }
    if (req.contains("machine_mtls_prefixes") && req["machine_mtls_prefixes"].is_array()) {
        for (const auto& p : req["machine_mtls_prefixes"]) {
            if (p.is_string()) {
                const std::string mp = p.get< std::string >();
                if (mp.starts_with(rt.prefix) && mp.find("..") == std::string::npos) {
                    rt.machine_mtls_prefixes.push_back(mp);
                }
            }
        }
    }

    // Optional: Validate dynamic RBAC / administration TabPanels to graft into Control Panel
    if (req.contains("admin_tabs")) {
        if (!req["admin_tabs"].is_array() || req["admin_tabs"].size() > 8U) {
            return {{"status", "error"}, {"error", "admin_tabs must be an array of at most 8 TabPanel objects"}};
        }
        for (const auto& tab : req["admin_tabs"]) {
            std::string tab_err;
            if (!tab.is_object() || tab.value("type", "") != "TabPanel" ||
                !CTS::SDUI::validate_sdui_component_node(tab, tab_err)) {
                return {{"status", "error"}, {"error", "admin_tabs TabPanel rejected: " + tab_err}};
            }
            rt.admin_tabs.push_back(tab);
        }
    }

    // Optional: Atomically validate and persist the app's auto-generated SDUI manifest
    if (req.contains("sdui_manifest") && req["sdui_manifest"].is_object()) {
        std::string sdui_err;
        if (!CTS::SDUI::save_sdui_app_manifest_atomic(app_id, req["sdui_manifest"].dump(), false, sdui_err)) {
            return {{"status", "error"}, {"error", "SDUI manifest rejected: " + sdui_err}};
        }
    }

    {
        std::unique_lock< std::shared_mutex > wlock(g_routes_mutex);
        auto existing = g_gateway_routes.find(rt.prefix);
        if (existing != g_gateway_routes.end() && existing->second.app_id != app_id) {
            return {{"status", "error"}, {"error", "Route prefix already owned by active app '" + existing->second.app_id + "'"}};
        }
        for (auto it = g_gateway_routes.begin(); it != g_gateway_routes.end();) {
            if (it->second.app_id == app_id && it->first != rt.prefix) {
                it = g_gateway_routes.erase(it);
            } else {
                ++it;
            }
        }
        g_gateway_routes[rt.prefix] = rt;
        persist_active_gateway_routes_locked();
    }

    CTS::SDUI::sync_generated_admin_manifest_to_disk(snapshot_dynamic_admin_tabs());
    g_global_state_version.fetch_add(1);
    CTS_LOG_INFO("CTS-REGISTRY", "Registered active app container '" + app_id + "' -> " +
                                 rt.prefix + " (" + rt.host + ":" + std::to_string(rt.port) +
                                 ", grafted_admin_tabs=" + std::to_string(rt.admin_tabs.size()) + ")");
    return {{"status", "ok"}, {"app_id", app_id}, {"prefix", rt.prefix}};
}

// Background thread 1: AF_UNIX App Registration Socket Server
void run_app_registry_socket_server(std::stop_token stop_tok) {
    const std::string& ipc_dir   = CTS::get_engine_config().app_ipc_dir;
    const std::string& sock_path = CTS::get_engine_config().app_registry_socket;

    if (::mkdir(ipc_dir.c_str(), 0770) == -1 && errno != EEXIST) {
        CTS_LOG_ERROR("CTS-REGISTRY", std::string("mkdir(APP_IPC_DIR) failed: ") + std::strerror(errno));
        return;
    }
    if (sock_path.size() >= sizeof(sockaddr_un::sun_path)) {
        CTS_LOG_ERROR("CTS-REGISTRY", "APP_REGISTRY_SOCKET exceeds UNIX sun_path limit.");
        return;
    }

    int listen_fd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (listen_fd == -1) {
        CTS_LOG_ERROR("CTS-REGISTRY", std::string("socket(AF_UNIX) failed: ") + std::strerror(errno));
        return;
    }

    if (::unlink(sock_path.c_str()) == -1 && errno != ENOENT) {
        CTS_LOG_ERROR("CTS-REGISTRY", std::string("unlink(APP_REGISTRY_SOCKET) failed: ") + std::strerror(errno));
        ::close(listen_fd);
        return;
    }

    struct sockaddr_un addr{};
    addr.sun_family = AF_UNIX;
    std::memcpy(addr.sun_path, sock_path.c_str(), sock_path.size() + 1);

    const mode_t prev_umask = ::umask(0007);
    const int bind_rc = ::bind(listen_fd, reinterpret_cast< const struct sockaddr* >(&addr), sizeof(addr));
    ::umask(prev_umask);

    if (bind_rc == -1 || ::listen(listen_fd, 16) == -1) {
        CTS_LOG_ERROR("CTS-REGISTRY", std::string("bind/listen(APP_REGISTRY_SOCKET) failed: ") + std::strerror(errno));
        ::close(listen_fd);
        return;
    }

    struct timeval tv{};
    tv.tv_sec = 1;
    ::setsockopt(listen_fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

    // [LANDMARK START: SECTION_2_CONCURRENT_APP_REGISTRY_ACCEPT_LOOP]
    CTS_LOG_INFO("CTS-REGISTRY", "App Container Registration Socket active at " + sock_path);
    std::atomic< int > active_ipc_workers{0};

    while (!stop_tok.stop_requested()) {
        int cfd = ::accept4(listen_fd, nullptr, nullptr, SOCK_CLOEXEC);
        if (cfd == -1) {
            if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) {
                continue;
            }
            CTS_LOG_ERROR("CTS-REGISTRY", std::string("accept4() failed: ") + std::strerror(errno));
            continue;
        }

        if (active_ipc_workers.load() >= 16) {
            const std::string busy_msg = "{\"status\":\"error\",\"error\":\"IPC registry busy\"}\n";
            (void)::write(cfd, busy_msg.data(), busy_msg.size());
            ::close(cfd);
            continue;
        }

        active_ipc_workers.fetch_add(1);
        std::thread([cfd, &active_ipc_workers]() {
            struct WorkerGuard {
                int fd;
                std::atomic< int >& counter;
                ~WorkerGuard() {
                    ::close(fd);
                    counter.fetch_sub(1);
                }
            } guard{cfd, active_ipc_workers};

            struct timeval ctv{};
            ctv.tv_sec = 8;
            ::setsockopt(cfd, SOL_SOCKET, SO_RCVTIMEO, &ctv, sizeof(ctv));
            ::setsockopt(cfd, SOL_SOCKET, SO_SNDTIMEO, &ctv, sizeof(ctv));

            std::string payload;
            std::array< char, 4096 > buf{};
            while (payload.size() < 2 * 1024 * 1024) {
                ssize_t n = ::read(cfd, buf.data(), buf.size());
                if (n <= 0) break;
                payload.append(buf.data(), static_cast< std::size_t >(n));
                if (payload.find('\n') != std::string::npos) break;
            }

            const std::string reply = handle_app_registry_packet(payload).dump() + "\n";
            std::size_t sent = 0;
            while (sent < reply.size()) {
                const ssize_t wn = ::write(cfd, reply.data() + sent, reply.size() - sent);
                if (wn < 0) {
                    if (errno == EINTR) continue;
                    CTS_LOG_ERROR("CTS-REGISTRY", std::string("write(APP_REGISTRY_SOCKET) failed: ") + std::strerror(errno));
                    break;
                }
                sent += static_cast< std::size_t >(wn);
            }
        }).detach();
    }

    while (active_ipc_workers.load() > 0) {
        std::this_thread::sleep_for(std::chrono::milliseconds(25));
    }

    ::close(listen_fd);
    ::unlink(sock_path.c_str());
    // [LANDMARK END: SECTION_2_CONCURRENT_APP_REGISTRY_ACCEPT_LOOP]
}

// Background thread 2: Periodic Liveness Sweep (Evicts stopped/crashed app containers)
void run_app_liveness_monitor(std::stop_token stop_tok) {
    const CTS::EngineConfig& cfg = CTS::get_engine_config();
    while (!stop_tok.stop_requested()) {
        for (int i = 0; i < cfg.app_health_interval_sec && !stop_tok.stop_requested(); ++i) {
            std::this_thread::sleep_for(std::chrono::seconds(1));
        }
        if (stop_tok.stop_requested()) break;

        const std::vector< RouteTarget > snapshot = snapshot_all_active_routes();
        if (snapshot.empty()) continue;

        for (const auto& rt : snapshot) {
            const bool healthy = probe_app_container_health(rt);
            bool evicted = false;

            {
                std::unique_lock< std::shared_mutex > wlock(g_routes_mutex);
                auto it = g_gateway_routes.find(rt.prefix);
                if (it == g_gateway_routes.end() || it->second.app_id != rt.app_id) {
                    continue;
                }
                if (healthy) {
                    it->second.consecutive_failures = 0;
                } else {
                    ++it->second.consecutive_failures;
                    CTS_LOG_WARN("CTS-REGISTRY", "Health probe failed for '" + rt.app_id + "' (" +
                                                 std::to_string(it->second.consecutive_failures) + "/" +
                                                 std::to_string(cfg.app_health_max_failures) + ")");
                    if (it->second.consecutive_failures >= cfg.app_health_max_failures) {
                        g_gateway_routes.erase(it);
                        persist_active_gateway_routes_locked();
                        evicted = true;
                    }
                }
            }

            if (evicted) {
                CTS::SDUI::sync_generated_admin_manifest_to_disk(snapshot_dynamic_admin_tabs());
                g_global_state_version.fetch_add(1);
                CTS::DB::append_security_audit_log("APP_CONTAINER_EVICTED", "SYSTEM_MONITOR", "",
                                                   rt.prefix, "", "Evicted unresponsive app container '" +
                                                   rt.app_id + "' from gateway_routes.json", "root");
                CTS_LOG_WARN("CTS-REGISTRY", "Evicted dead container '" + rt.app_id + "' from active routes.");
            }
        }
    }
}
// [LANDMARK END: SECTION_1_AND_2_MULTITENANT_STATE_AND_APP_REGISTRY]

// ==============================================================================
// SECTION 3: POSIX ANCHORED FILE I/O HELPERS (CWE-61 O_NOFOLLOW | O_CLOEXEC)
// ==============================================================================
bool read_anchored_binary(const std::string& dir_path,
                          const std::string& filename,
                          std::size_t max_bytes,
                          std::string& out_data) {
    CTS_DEBUG_TRACE("CTS-IO", "Reading '" + filename + "' anchored at " + dir_path);

    int dir_fd = ::open(dir_path.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (dir_fd == -1) {
        CTS_LOG_ERROR("CTS-IO", "open(" + dir_path + ") failed: " + std::strerror(errno));
        return false;
    }

    int fd = ::openat(dir_fd, filename.c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    ::close(dir_fd);
    if (fd == -1) {
        if (errno != ENOENT) {
            CTS_LOG_ERROR("CTS-IO", "openat(" + filename + ") failed: " + std::strerror(errno));
        }
        return false;
    }

    struct stat st{};
    if (::fstat(fd, &st) == -1 || !S_ISREG(st.st_mode)) {
        CTS_LOG_WARN("CTS-IO", "Rejected non-regular file: " + filename);
        ::close(fd);
        return false;
    }

    out_data.clear();
    std::array< char, 8192 > buf{};
    while (true) {
        ssize_t n = ::read(fd, buf.data(), buf.size());
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            CTS_LOG_ERROR("CTS-IO", "read(" + filename + ") failed: " + std::strerror(errno));
            ::close(fd);
            return false;
        }
        if (n == 0) {
            break;
        }
        if (out_data.size() + static_cast< std::size_t >(n) > max_bytes) {
            CTS_LOG_ERROR("CTS-IO", filename + " exceeded max byte ceiling.");
            ::close(fd);
            return false;
        }
        out_data.append(buf.data(), static_cast< std::size_t >(n));
    }

    ::close(fd);
    return true;
}

bool write_anchored_atomic(const std::string& dir_path,
                           const std::string& filename,
                           std::string_view data,
                           mode_t mode) {
    CTS_DEBUG_TRACE("CTS-IO", "Atomic write of '" + filename + "' into " + dir_path);

    if (::mkdir(dir_path.c_str(), 0750) == -1 && errno != EEXIST) {
        CTS_LOG_ERROR("CTS-IO", "mkdir(" + dir_path + ") failed: " + std::strerror(errno));
        return false;
    }

    int dir_fd = ::open(dir_path.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (dir_fd == -1) {
        CTS_LOG_ERROR("CTS-IO", "open(" + dir_path + ") failed: " + std::strerror(errno));
        return false;
    }

    const uint64_t seq = g_avatar_tmp_seq.fetch_add(1) + 1;
    const std::string tmp_name = ".tmp." + filename + "." + std::to_string(::getpid()) + "." + std::to_string(seq);

    int tmp_fd = ::openat(dir_fd, tmp_name.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, mode);
    if (tmp_fd == -1) {
        CTS_LOG_ERROR("CTS-IO", "openat(" + tmp_name + ") failed: " + std::strerror(errno));
        ::close(dir_fd);
        return false;
    }

    std::size_t written = 0;
    while (written < data.size()) {
        ssize_t n = ::write(tmp_fd, data.data() + written, data.size() - written);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            CTS_LOG_ERROR("CTS-IO", "write(" + tmp_name + ") failed: " + std::strerror(errno));
            ::close(tmp_fd);
            ::unlinkat(dir_fd, tmp_name.c_str(), 0);
            ::close(dir_fd);
            return false;
        }
        written += static_cast< std::size_t >(n);
    }

    if (::fsync(tmp_fd) != 0) {
        CTS_LOG_ERROR("CTS-IO", "fsync(" + tmp_name + ") failed: " + std::strerror(errno));
        ::close(tmp_fd);
        ::unlinkat(dir_fd, tmp_name.c_str(), 0);
        ::close(dir_fd);
        return false;
    }
    ::close(tmp_fd);

    if (::renameat(dir_fd, tmp_name.c_str(), dir_fd, filename.c_str()) != 0) {
        CTS_LOG_ERROR("CTS-IO", "renameat(" + filename + ") failed: " + std::strerror(errno));
        ::unlinkat(dir_fd, tmp_name.c_str(), 0);
        ::close(dir_fd);
        return false;
    }

    ::fsync(dir_fd);
    ::close(dir_fd);
    return true;
}

void unlink_avatar_if_present(std::string_view stored_path) {
    if (stored_path.empty()) {
        return;
    }
    const std::size_t slash = stored_path.find_last_of('/');
    const std::string_view base = (slash == std::string_view::npos) ? stored_path : stored_path.substr(slash + 1);
    if (base.empty() || base.find("..") != std::string_view::npos) {
        return;
    }
    int dir_fd = ::open(CTS::get_engine_config().avatars_dir.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (dir_fd != -1) {
        ::unlinkat(dir_fd, std::string(base).c_str(), 0);
        ::close(dir_fd);
    }
}

// ==============================================================================
// SECTION 4: SESSION HELPERS, URL QUERY RECONSTRUCTION & MAGIC BYTE CHECKS
// ==============================================================================
bool extract_bearer_token(const httplib::Request& req, std::string& out_token) {
    if (!req.has_header("Authorization")) {
        return false;
    }
    const std::string hdr = req.get_header_value("Authorization");
    if (!hdr.starts_with("Bearer ") || hdr.size() != 71) { // "Bearer " (7) + 64 hex chars
        return false;
    }
    const std::string_view candidate(hdr.data() + 7, 64);
    if (!CTS::Validate::is_valid_sha256_hex(candidate)) {
        return false;
    }
    out_token.assign(candidate.data(), candidate.size());
    return true;
}

bool lookup_active_session(const httplib::Request& req, SessionData& out_session) {
    std::string token;
    if (!extract_bearer_token(req, token)) {
        return false;
    }
    std::lock_guard< std::mutex > lock(g_session_mutex);
    const auto it = g_active_sessions.find(token);
    if (it == g_active_sessions.end()) {
        return false;
    }
    out_session = it->second;
    return true;
}

void purge_sessions_for_user(std::string_view username_or_id) {
    std::lock_guard< std::mutex > lock(g_session_mutex);
    for (auto it = g_active_sessions.begin(); it != g_active_sessions.end();) {
        if (it->second.username == username_or_id || it->second.user_id == username_or_id) {
            it = g_active_sessions.erase(it);
        } else {
            ++it;
        }
    }
}

void purge_sessions_for_device(std::string_view device_id) {
    std::lock_guard< std::mutex > lock(g_session_mutex);
    for (auto it = g_active_sessions.begin(); it != g_active_sessions.end();) {
        if (it->second.device_id == device_id) {
            it = g_active_sessions.erase(it);
        } else {
            ++it;
        }
    }
}

// [LANDMARK START: SECTION_4_PURGE_SESSIONS_FOR_TENANCY]
void purge_sessions_for_tenancy(std::string_view tenancy_id) {
    std::lock_guard< std::mutex > lock(g_session_mutex);
    for (auto it = g_active_sessions.begin(); it != g_active_sessions.end();) {
        if (it->second.tenancy_id == tenancy_id || it->second.parent_tenancy_id == tenancy_id) {
            it = g_active_sessions.erase(it);
        } else {
            ++it;
        }
    }
}
// [LANDMARK END: SECTION_4_PURGE_SESSIONS_FOR_TENANCY]

std::string url_encode_component(std::string_view sv) {
    std::ostringstream oss;
    oss << std::hex << std::uppercase;
    for (char ch : sv) {
        const auto c = static_cast< unsigned char >(ch);
        if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
            (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' || c == '~') {
            oss << ch;
        } else {
            oss << '%' << std::setw(2) << std::setfill('0') << static_cast< int >(c);
        }
    }
    return oss.str();
}

// Preserves query string parameters when Traffic Cop forwards to downstream stacks
std::string build_forward_path_with_query(const httplib::Request& req) {
    if (req.params.empty()) {
        return req.path;
    }
    std::string full = req.path + "?";
    bool first = true;
    for (const auto& [k, v] : req.params) {
        if (!first) {
            full.push_back('&');
        }
        first = false;
        full += url_encode_component(k) + "=" + url_encode_component(v);
    }
    return full;
}

bool is_valid_image_payload(std::string_view data,
                            std::string& out_extension,
                            std::string& out_mime) noexcept {
    if (data.size() < 8) {
        return false;
    }
    const std::array< unsigned char, 8 > png_magic = {0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A};
    bool is_png = true;
    for (std::size_t i = 0; i < 8; ++i) {
        if (static_cast< unsigned char >(data[i]) != png_magic[i]) {
            is_png = false;
            break;
        }
    }
    if (is_png) {
        out_extension = ".png";
        out_mime      = "image/png";
        return true;
    }
    if (static_cast< unsigned char >(data[0]) == 0xFF &&
        static_cast< unsigned char >(data[1]) == 0xD8 &&
        static_cast< unsigned char >(data[2]) == 0xFF) {
        out_extension = ".jpg";
        out_mime      = "image/jpeg";
        return true;
    }
    return false;
}

// ==============================================================================
// SECTION 5: TWO-QR MOBILE / TABLET KEYCHAIN (.P12 & .MOBILECONFIG) GENERATOR
// ==============================================================================
using BioPtr  = std::unique_ptr< BIO, decltype(&BIO_free_all) >;
using PkeyPtr = std::unique_ptr< EVP_PKEY, decltype(&EVP_PKEY_free) >;
using X509Ptr = std::unique_ptr< X509, decltype(&X509_free) >;
using ReqPtr  = std::unique_ptr< X509_REQ, decltype(&X509_REQ_free) >;
using P12Ptr  = std::unique_ptr< PKCS12, decltype(&PKCS12_free) >;

std::string encode_base64_std(const unsigned char* data, std::size_t len) {
    const std::size_t b64_len = sodium_base64_ENCODED_LEN(len, sodium_base64_VARIANT_ORIGINAL);
    std::vector< char > out(b64_len);
    sodium_bin2base64(out.data(), out.size(), data, len, sodium_base64_VARIANT_ORIGINAL);
    return std::string(out.data());
}

std::string decode_base64_std(std::string_view b64) {
    std::vector< unsigned char > bin(b64.size());
    std::size_t bin_len = 0;
    if (sodium_base642bin(bin.data(), bin.size(), b64.data(), b64.size(),
                          " \r\n\t", &bin_len, nullptr, sodium_base64_VARIANT_ORIGINAL) != 0) {
        return "";
    }
    return std::string(reinterpret_cast< const char* >(bin.data()), bin_len);
}

bool build_pkcs12_and_ca_der(std::string_view machine_name,
                             std::string_view p12_pin,
                             CTS::PKI::IssuedClientCert& out_signed_cert,
                             std::string& out_p12_b64,
                             std::string& out_ca_der_b64,
                             std::string& out_error) {
    const CTS::EngineConfig& cfg = CTS::get_engine_config();

    if (cfg.pkcs12_legacy_compat) {
        static std::once_flag s_legacy_once;
        std::call_once(s_legacy_once, []() {
            OSSL_PROVIDER_load(nullptr, "default");
            OSSL_PROVIDER_load(nullptr, "legacy");
        });
    }

    // 1. Generate ephemeral ECDSA P-256 keypair & CSR in memory
    PkeyPtr pkey(EVP_EC_gen("P-256"), &EVP_PKEY_free);
    ReqPtr req(X509_REQ_new(), &X509_REQ_free);
    if (!pkey || !req || X509_REQ_set_pubkey(req.get(), pkey.get()) != 1) {
        out_error = "Failed generating ECDSA P-256 keypair for mobile keychain";
        return false;
    }

    X509_NAME* subj = X509_REQ_get_subject_name(req.get());
    const std::string cn(machine_name);
    X509_NAME_add_entry_by_txt(subj, "CN", MBSTRING_ASC,
                               reinterpret_cast< const unsigned char* >(cn.c_str()), -1, -1, 0);
    if (X509_REQ_sign(req.get(), pkey.get(), EVP_sha256()) <= 0) {
        out_error = "Failed signing ephemeral CSR";
        return false;
    }

    BioPtr csr_bio(BIO_new(BIO_s_mem()), &BIO_free_all);
    PEM_write_bio_X509_REQ(csr_bio.get(), req.get());
    BUF_MEM* csr_mem = nullptr;
    BIO_get_mem_ptr(csr_bio.get(), &csr_mem);
    const std::string csr_pem(csr_mem->data, csr_mem->length);

    // 2. Sign CSR with CTS Internal Root CA
    if (!CTS::PKI::sign_device_csr(csr_pem, machine_name, "mobile_web", out_signed_cert, out_error)) {
        return false;
    }

    // 3. Parse signed client cert and Root CA into X509 structs
    BioPtr cli_bio(BIO_new_mem_buf(out_signed_cert.cert_pem.data(),
                                   static_cast< int >(out_signed_cert.cert_pem.size())), &BIO_free_all);
    BioPtr ca_bio(BIO_new_mem_buf(out_signed_cert.root_ca_pem.data(),
                                  static_cast< int >(out_signed_cert.root_ca_pem.size())), &BIO_free_all);
    X509Ptr cli_x509(PEM_read_bio_X509(cli_bio.get(), nullptr, nullptr, nullptr), &X509_free);
    X509Ptr ca_x509(PEM_read_bio_X509(ca_bio.get(), nullptr, nullptr, nullptr), &X509_free);
    if (!cli_x509 || !ca_x509) {
        out_error = "Failed parsing signed mobile X.509 certificates";
        return false;
    }

    // 4. Export Root CA DER Base64 (for Apple com.apple.security.root & Android .crt)
    unsigned char* ca_der_ptr = nullptr;
    const int ca_der_len = i2d_X509(ca_x509.get(), &ca_der_ptr);
    if (ca_der_len <= 0 || ca_der_ptr == nullptr) {
        out_error = "Failed DER-encoding CTS Root CA";
        return false;
    }
    out_ca_der_b64 = encode_base64_std(ca_der_ptr, static_cast< std::size_t >(ca_der_len));
    OPENSSL_free(ca_der_ptr);

    // 5. Seal PKCS#12 container (mutable char buffers avoid any const_cast)
    std::vector< char > pass_buf(p12_pin.begin(), p12_pin.end());
    pass_buf.push_back('\0');
    std::vector< char > name_buf(cn.begin(), cn.end());
    name_buf.push_back('\0');

    int key_nid  = cfg.pkcs12_legacy_compat ? NID_pbe_WithSHA1And3_Key_TripleDES_CBC : NID_aes_256_cbc;
    int cert_nid = cfg.pkcs12_legacy_compat ? NID_pbe_WithSHA1And3_Key_TripleDES_CBC : NID_aes_256_cbc;

    P12Ptr p12(PKCS12_create(pass_buf.data(), name_buf.data(), pkey.get(), cli_x509.get(),
                             nullptr, key_nid, cert_nid, 2048, 2048, 0), &PKCS12_free);

    // Fallback to AES-256-CBC if legacy provider was disabled in host OpenSSL
    if (!p12) {
        p12.reset(PKCS12_create(pass_buf.data(), name_buf.data(), pkey.get(), cli_x509.get(),
                                nullptr, NID_aes_256_cbc, NID_aes_256_cbc, 2048, 2048, 0));
    } else if (cfg.pkcs12_legacy_compat) {
        PKCS12_set_mac(p12.get(), pass_buf.data(), static_cast< int >(p12_pin.size()),
                       nullptr, 0, 2048, EVP_sha1());
    }

    sodium_memzero(pass_buf.data(), pass_buf.size());

    if (!p12) {
        out_error = "OpenSSL PKCS12_create failed";
        return false;
    }

    BioPtr p12_bio(BIO_new(BIO_s_mem()), &BIO_free_all);
    if (i2d_PKCS12_bio(p12_bio.get(), p12.get()) != 1) {
        out_error = "Failed serialising PKCS#12 binary";
        return false;
    }

    BUF_MEM* p12_mem = nullptr;
    BIO_get_mem_ptr(p12_bio.get(), &p12_mem);
    out_p12_b64 = encode_base64_std(reinterpret_cast< const unsigned char* >(p12_mem->data), p12_mem->length);
    return true;
}

std::string build_apple_mobileconfig_xml(std::string_view machine_name,
                                         std::string_view device_uuid,
                                         std::string_view ca_der_b64,
                                         std::string_view p12_b64) {
    const CTS::EngineConfig& cfg = CTS::get_engine_config();
    // Password intentionally omitted from plist so iOS prompts on-screen for the 8-digit PIN
    std::ostringstream xml;
    xml << "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
        << "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n"
        << "<plist version=\"1.0\">\n"
        << "<dict>\n"
        << "  <key>PayloadDisplayName</key>\n"
        << "  <string>Cel-Tech-Serv ZTE mTLS (" << machine_name << ")</string>\n"
        << "  <key>PayloadOrganization</key>\n"
        << "  <string>Cel-Tech-Serv Pty Ltd</string>\n"
        << "  <key>PayloadDescription</key>\n"
        << "  <string>Installs the CTS Internal Root CA and hardware-keychain mTLS identity for " << cfg.api_domain << "</string>\n"
        << "  <key>PayloadIdentifier</key>\n"
        << "  <string>com.celtechserv.zte.profile." << device_uuid << "</string>\n"
        << "  <key>PayloadType</key>\n"
        << "  <string>Configuration</string>\n"
        << "  <key>PayloadUUID</key>\n"
        << "  <string>" << device_uuid << "</string>\n"
        << "  <key>PayloadVersion</key>\n"
        << "  <integer>1</integer>\n"
        << "  <key>PayloadContent</key>\n"
        << "  <array>\n"
        << "    <dict>\n"
        << "      <key>PayloadCertificateFileName</key>\n"
        << "      <string>cts_root_ca.cer</string>\n"
        << "      <key>PayloadContent</key>\n"
        << "      <data>" << ca_der_b64 << "</data>\n"
        << "      <key>PayloadDisplayName</key>\n"
        << "      <string>CTS Zero Trust Internal Root CA</string>\n"
        << "      <key>PayloadIdentifier</key>\n"
        << "      <string>com.celtechserv.zte.ca." << device_uuid << "</string>\n"
        << "      <key>PayloadType</key>\n"
        << "      <string>com.apple.security.root</string>\n"
        << "      <key>PayloadUUID</key>\n"
        << "      <string>00000001" << device_uuid.substr(8) << "</string>\n"
        << "      <key>PayloadVersion</key>\n"
        << "      <integer>1</integer>\n"
        << "    </dict>\n"
        << "    <dict>\n"
        << "      <key>PayloadCertificateFileName</key>\n"
        << "      <string>" << machine_name << ".p12</string>\n"
        << "      <key>PayloadContent</key>\n"
        << "      <data>" << p12_b64 << "</data>\n"
        << "      <key>PayloadDisplayName</key>\n"
        << "      <string>CTS mTLS Client Identity (" << machine_name << ")</string>\n"
        << "      <key>PayloadIdentifier</key>\n"
        << "      <string>com.celtechserv.zte.p12." << device_uuid << "</string>\n"
        << "      <key>PayloadType</key>\n"
        << "      <string>com.apple.security.pkcs12</string>\n"
        << "      <key>PayloadUUID</key>\n"
        << "      <string>00000002" << device_uuid.substr(8) << "</string>\n"
        << "      <key>PayloadVersion</key>\n"
        << "      <integer>1</integer>\n"
        << "    </dict>\n"
        << "  </array>\n"
        << "</dict>\n"
        << "</plist>\n";
    return xml.str();
}

} // namespace

// ==============================================================================
// MAIN ENTRY POINT - CEL-TECH-SERV PTY LTD ZERO TRUST ENGINE
// ==============================================================================
int main() {
    std::signal(SIGPIPE, SIG_IGN);

    // 1. Initialise libsodium CSPRNG & Argon2id subsystem
    if (sodium_init() < 0) {
        std::cerr << "[CTS-API] [FATAL] Failed to initialise libsodium.\n";
        return EXIT_FAILURE;
    }

    // 2. Cache all .env variables once at startup (strict fail-closed)
    if (!CTS::init_engine_config()) {
        return EXIT_FAILURE;
    }
    const CTS::EngineConfig& cfg = CTS::get_engine_config();

    // 3. Initialise or load Sovereign Internal ECDSA P-256 Root CA, Server Cert & Ed25519 Vault Authority
    if (!CTS::PKI::init_or_load_internal_ca()) {
        return EXIT_FAILURE;
    }
    if (!CTS::VaultAttestation::init_or_load_authority_ed25519(cfg.pki_dir)) {
        return EXIT_FAILURE;
    }

    // 4. Stabilise PostgreSQL schema & verify mobile_enrolments table
    const int initial_user_count = CTS::DB::verify_and_stabilise_database();
    if (initial_user_count < 0) {
        return EXIT_FAILURE;
    }

    // 5. Synchronise WireGuard peers with cts_wg_guardian on boot
    CTS::DB::sync_wireguard_conf();

    // 6. Load Layer-7 Traffic Cop routes & regenerate Control Panel manifest from C++ source
    initialise_gateway_routes_on_boot();
    CTS::SDUI::sync_generated_admin_manifest_to_disk(snapshot_dynamic_admin_tabs());

    // 7. Determine OOBE Bootstrap state
    if (initial_user_count == 0) {
        g_current_builders_pin = CTS::generate_six_digit_pin();
        g_open_web_interface_active.store(true);
        CTS_LOG_INFO("CTS-BOOT", "===============================================================");
        CTS_LOG_INFO("CTS-BOOT", " [Cel-Tech-Serv ZTE] INITIAL OOBE BOOTSTRAP ACTIVE");
        CTS_LOG_INFO("CTS-BOOT", " [Cel-Tech-Serv ZTE] ONE-TIME BUILDER PIN: " + g_current_builders_pin);
        CTS_LOG_INFO("CTS-BOOT", "===============================================================");
    } else {
        g_current_builders_pin.clear();
        g_open_web_interface_active.store(false);
        CTS_LOG_INFO("CTS-BOOT", "Database populated (" + std::to_string(initial_user_count) +
                                 " users). Public OOBE Plane LOCKED.");
    }

    // ==========================================================================
    // PLANE A: PUBLIC / ONBOARDING HTTP LISTENER (BOOTSTRAP_PORT, NO /api/v1/*)
    // ==========================================================================
    httplib::Server bootstrap_svr;

    bootstrap_svr.set_logger([](const httplib::Request& req, const httplib::Response& res) {
        CTS_DEBUG_TRACE("CTS-OOBE-HTTP", req.method + " " + req.path + " from " +
                                         req.remote_addr + " -> " + std::to_string(res.status));
    });

    bootstrap_svr.Get("/health", [](const httplib::Request&, httplib::Response& res) {
        nlohmann::json j = {
            {"status",  "online"},
            {"service", std::string(CTS::kEngineName)},
            {"vendor",  std::string(CTS::kVendorName)},
            {"license", std::string(CTS::kEngineLicense)}
        };
        res.set_content(j.dump(), "application/json");
    });

    // Cel-Tech-Serv Pty Ltd - Single-Curl Developer REST API Discovery (WireGuard / Localhost Only)
    bootstrap_svr.Get("/api/discovery", [&cfg](const httplib::Request& req, httplib::Response& res) {
        if (!cfg.api_discovery_enabled) {
            res.status = 403;
            res.set_content("{\"error\":\"Plane A API discovery is disabled in .env.\"}", "application/json");
            return;
        }
        if (req.has_header("X-Forwarded-For") || req.has_header("X-Real-IP") || req.has_header("Forwarded")) {
            CTS_LOG_WARN("CTS-DISCOVERY", "Blocked external reverse-proxy access to /api/discovery from " + req.remote_addr);
            res.status = 403;
            res.set_content("{\"error\":\"API discovery is restricted to direct WireGuard and local interfaces.\"}",
                            "application/json");
            return;
        }

        const std::string fmt = req.has_param("format") ? req.get_param_value("format") : "json";
        const std::string src = req.has_param("source") ? req.get_param_value("source") : "all";
        std::string body;
        std::string ctype;
        std::string err;
        if (!CTS::Plugin::build_api_discovery_payload(snapshot_active_app_docs(), fmt, src, body, ctype, err)) {
            res.status = 400;
            res.set_content(nlohmann::json({{"error", err}}).dump(), "application/json");
            return;
        }
        CTS_DEBUG_TRACE("CTS-DISCOVERY", "Served Plane A /api/discovery (format=" + fmt + ") to " + req.remote_addr);
        res.set_content(body, ctype);
    });

    bootstrap_svr.Get("/", [](const httplib::Request&, httplib::Response& res) {
        if (!g_open_web_interface_active.load()) {
            res.status = 403;
            res.set_content(
                "<!DOCTYPE html><html><body style='background:#0f172a;color:#d4af37;text-align:center;"
                "padding-top:60px;font-family:sans-serif;'><h1>403 Forbidden</h1>"
                "<p>Cel-Tech-Serv Pty Ltd &mdash; CTS Zero Trust Gateway is locked.</p></body></html>",
                "text/html; charset=utf-8"
            );
            return;
        }

        const std::string html_file = CTS::DB::is_master_admin_present()
                                          ? "user_onboarding.html"
                                          : "index.html";
        std::string html;
        if (!read_anchored_binary(CTS::get_engine_config().public_dir, html_file, 512 * 1024, html)) {
            res.status = 404;
            res.set_content("404 - Onboarding asset unavailable.", "text/plain");
            return;
        }
        res.set_content(html, "text/html; charset=utf-8");
    });

    // ==========================================================================
    // [LANDMARK START: SECTION_ALLOCATION_GATED_CLIENT_DOWNLOAD]
    // Serves the staged ZTE client installer ONLY while an operator onboarding
    // allocation (web PIN window or unconsumed emailed .cai) is actively open.
    // ==========================================================================
    bootstrap_svr.Get("/download/client", [&cfg](const httplib::Request& req, httplib::Response& res) {
        CTS_DEBUG_TRACE("CTS-DOWNLOAD", "Incoming /download/client request from " + req.remote_addr);
        res.set_header("Cache-Control", "no-store, no-cache, must-revalidate, private");
        res.set_header("X-Content-Type-Options", "nosniff");

        // 1. CWE-20 Strict Allow-List Check on optional ?platform=win|linux query param
        const std::string platform = req.has_param("platform") ? req.get_param_value("platform") : "win";
        if (platform != "win" && platform != "linux") {
            CTS_LOG_WARN("CTS-DOWNLOAD", "CWE-20 Rejection: invalid platform parameter '" +
                                         platform + "' from " + req.remote_addr);
            res.status = 400;
            res.set_content("400 Bad Request - Invalid platform specification.", "text/plain; charset=utf-8");
            return;
        }

        // 2. Enforce Active User Allocation Gate (Fail-Closed -> 403 Forbidden)
        const bool allocation_open = g_open_web_interface_active.load() ||
                                     CTS::DB::has_pending_user_onboarding_allocation();
        if (!allocation_open) {
            CTS_LOG_WARN("CTS-DOWNLOAD", "Blocked /download/client from " + req.remote_addr +
                                         " (no active operator onboarding allocation).");
            res.status = 403;
            res.set_content(
                "<!DOCTYPE html><html><body style='background:#0f172a;color:#d4af37;text-align:center;"
                "padding-top:60px;font-family:sans-serif;'><h1>403 Forbidden</h1>"
                "<p>Cel-Tech-Serv Pty Ltd &mdash; Client download is locked unless an operator onboarding allocation is active.</p>"
                "</body></html>",
                "text/html; charset=utf-8"
            );
            return;
        }

        // 3. Map allow-listed platform key to canonical filename & MIME type
        const std::string staged_file = (platform == "linux")
                                            ? "cts-zte-linux-x64.tar.gz"
                                            : "CTS_Installer.exe";
        const std::string download_name = (platform == "linux")
                                              ? "cts-zte-linux-x64.tar.gz"
                                              : "CTS_ZeroTrust_Client_Setup.exe";
        const std::string mime_type = (platform == "linux")
                                          ? "application/gzip"
                                          : "application/vnd.microsoft.portable-executable";

        // 4. TOCTOU-free O_NOFOLLOW | O_CLOEXEC anchored read from ./downloads mount
        constexpr std::size_t kMaxInstallerBytes = 256ULL * 1024ULL * 1024ULL;
        const std::string downloads_dir = cfg.public_dir + "/downloads";
        std::string bin;

        if (!read_anchored_binary(downloads_dir, staged_file, kMaxInstallerBytes, bin) &&
            !read_anchored_binary(cfg.public_dir, staged_file, kMaxInstallerBytes, bin)) {
            CTS_LOG_ERROR("CTS-DOWNLOAD", "Allocation is open, but '" + staged_file +
                                          "' is not staged in " + downloads_dir);
            res.status = 404;
            res.set_content("404 - Client installer is not currently staged on the gateway.",
                            "text/plain; charset=utf-8");
            return;
        }

        CTS_LOG_INFO("CTS-DOWNLOAD", "Serving '" + download_name + "' (" +
                                     std::to_string(bin.size()) + " bytes) to " + req.remote_addr);
        res.set_header("Content-Disposition", "attachment; filename=\"" + download_name + "\"");
        res.set_content(bin, mime_type);
    });
    // ==========================================================================
    // [LANDMARK END: SECTION_ALLOCATION_GATED_CLIENT_DOWNLOAD]
    // ==========================================================================

    // PHASE 1A: FACTORY MASTER ADMIN HANDOVER (Zero plaintext password logging!)
    bootstrap_svr.Post("/claim", [](const httplib::Request& req, httplib::Response& res) {
        CTS_DEBUG_TRACE("CTS-OOBE", "Factory /claim attempt from " + req.remote_addr);

        if (!g_open_web_interface_active.load()) {
            res.status = 403;
            res.set_content("{\"error\":\"Bootstrap phase locked.\"}", "application/json");
            return;
        }

        if (CTS::DB::is_master_admin_present()) {
            std::lock_guard< std::mutex > lock(g_bootstrap_mutex);
            g_open_web_interface_active.store(false);
            g_current_builders_pin.clear();
            CTS::DB::append_security_audit_log("SECURITY_TRAP_SPRUNG", "", "", "/claim", "",
                                               "Unauthorised Factory Bootstrap attempt from " + req.remote_addr);
            CTS_LOG_WARN("CTS-SECURITY", "TRAP SPRUNG on /claim from " + req.remote_addr + ". Gateway locked.");
            res.status = 403;
            res.set_content("{\"error\":\"Security Trap: Factory Bootstrap permanently disabled.\"}", "application/json");
            return;
        }

        try {
            const auto body = nlohmann::json::parse(req.body);
            const std::string pin  = body.value("pin", "");
            const std::string user = body.value("username", "");
            std::string pass       = body.value("pass", "");

            if (!CTS::Validate::is_valid_six_digit_pin(pin) ||
                !CTS::Validate::is_valid_username(user) ||
                !CTS::Validate::is_valid_password_bounds(pass)) {
                sodium_memzero(pass.data(), pass.size());
                res.status = 400;
                res.set_content("{\"error\":\"Invalid PIN, username, or password bounds (8..128 chars).\"}", "application/json");
                return;
            }

            std::lock_guard< std::mutex > lock(g_bootstrap_mutex);
            if (g_current_builders_pin.empty() ||
                sodium_memcmp(pin.data(), g_current_builders_pin.data(), 6) != 0) {
                sodium_memzero(pass.data(), pass.size());
                res.status = 401;
                res.set_content("{\"error\":\"Invalid PIN.\"}", "application/json");
                return;
            }

            const auto prov = CTS::DB::create_user_with_cai(
                user, "System Administrator", "", "Administrator", pass, "desktop", true, "FACTORY_OOBE"
            );
            sodium_memzero(pass.data(), pass.size());

            if (!prov.success) {
                res.status = 400;
                res.set_content(nlohmann::json({{"error", prov.error_message}}).dump(), "application/json");
                return;
            }

            g_current_builders_pin.clear();
            g_open_web_interface_active.store(false);
            g_global_state_version.fetch_add(1);

            nlohmann::json resp = {
                {"status",      "success"},
                {"cai_payload", prov.cai_token.encrypted_cai_payload_b64}
            };
            res.set_content(resp.dump(), "application/json");
            CTS_LOG_INFO("CTS-OOBE", "Master Administrator '" + user + "' provisioned. Public OOBE locked.");
        } catch (const std::exception&) {
            res.status = 400;
            res.set_content("{\"error\":\"Malformed request payload.\"}", "application/json");
        }
    });

    // PHASE 1B: AD-HOC PIN-UNLOCKED WEB OPERATOR ONBOARDING
    bootstrap_svr.Post("/user-claim", [](const httplib::Request& req, httplib::Response& res) {
        if (!g_open_web_interface_active.load()) {
            res.status = 403;
            res.set_content("{\"error\":\"Bootstrap phase locked.\"}", "application/json");
            return;
        }

        try {
            const auto body = nlohmann::json::parse(req.body);
            const std::string pin  = body.value("pin", "");
            const std::string user = body.value("username", "");
            std::string pass       = body.value("pass", "");

            if (!CTS::Validate::is_valid_six_digit_pin(pin) ||
                !CTS::Validate::is_valid_username(user) ||
                !CTS::Validate::is_valid_password_bounds(pass)) {
                sodium_memzero(pass.data(), pass.size());
                res.status = 400;
                res.set_content("{\"error\":\"Invalid PIN, username, or password bounds.\"}", "application/json");
                return;
            }

            std::lock_guard< std::mutex > lock(g_bootstrap_mutex);
            if (g_current_builders_pin.empty() ||
                sodium_memcmp(pin.data(), g_current_builders_pin.data(), 6) != 0) {
                sodium_memzero(pass.data(), pass.size());
                res.status = 401;
                res.set_content("{\"error\":\"Invalid PIN.\"}", "application/json");
                return;
            }

            const auto prov = CTS::DB::create_user_with_cai(
                user, "CTS Operator", "", "User", pass, "desktop", false, "WEB_ONBOARDING"
            );
            sodium_memzero(pass.data(), pass.size());

            if (!prov.success) {
                res.status = 400;
                res.set_content(nlohmann::json({{"error", prov.error_message}}).dump(), "application/json");
                return;
            }

            g_current_builders_pin.clear();
            g_open_web_interface_active.store(false);
            g_global_state_version.fetch_add(1);

            res.set_content(nlohmann::json({
                {"status",      "success"},
                {"cai_payload", prov.cai_token.encrypted_cai_payload_b64}
            }).dump(), "application/json");
        } catch (const std::exception&) {
            res.status = 400;
            res.set_content("{\"error\":\"Malformed request payload.\"}", "application/json");
        }
    });

    // WIREGUARD-ONLY ONE-TIME KEYCHAIN DOWNLOAD (QR CODE #2)
    bootstrap_svr.Get(R"(/enroll/([0-9a-fA-F]{64})(/(ca\.crt|client\.p12))?)", [&cfg](const httplib::Request& req, httplib::Response& res) {
        // Reject any request arriving via external reverse proxy (Caddy sets X-Forwarded-For)
        if (req.has_header("X-Forwarded-For") || req.has_header("X-Real-IP") || req.has_header("Forwarded")) {
            CTS_LOG_WARN("CTS-MOBILE", "Blocked external proxy access to /enroll from " + req.remote_addr);
            res.status = 403;
            res.set_content("403 - Keychain enrolment is restricted to active WireGuard tunnels.", "text/plain");
            return;
        }

        const std::string raw_token = req.matches[1].str();
        const std::string sub_asset = req.matches.size() > 3 ? req.matches[3].str() : "";
        const std::string token_hash = CTS::sha256_hex_string(raw_token);

        try {
            pqxx::connection conn(cfg.db_conn_string);
            pqxx::work W(conn);

            pqxx::result r = W.exec_params(
                "SELECT enrolment_id, target_platform, payload_b64, ca_der_b64 "
                "FROM mobile_enrolments "
                "WHERE token_sha256 = $1 AND consumed_at IS NULL AND expires_at >= NOW() "
                "FOR UPDATE",
                token_hash
            );

            if (r.empty()) {
                res.status = 410;
                res.set_content("410 Gone - Single-use pairing token expired or already consumed.", "text/plain");
                return;
            }

            const std::string platform    = r[0]["target_platform"].c_str();
            const std::string payload_b64 = r[0]["payload_b64"].c_str();
            const std::string ca_der_b64  = r[0]["ca_der_b64"].c_str();

            if (platform == "ios") {
                // Burn token immediately on single-tap .mobileconfig download
                W.exec_params("UPDATE mobile_enrolments SET consumed_at = NOW() WHERE token_sha256 = $1", token_hash);
                W.commit();

                const std::string xml = decode_base64_std(payload_b64);
                res.set_header("Content-Disposition", "attachment; filename=\"cts_zero_trust.mobileconfig\"");
                res.set_content(xml, "application/x-apple-aspen-config");
                return;
            }

            // Android two-step keychain pull (1: Root CA, 2: .p12 burns the token)
            if (sub_asset == "ca.crt") {
                W.commit();
                const std::string ca_der = decode_base64_std(ca_der_b64);
                res.set_header("Content-Disposition", "attachment; filename=\"cts_internal_root_ca.crt\"");
                res.set_content(ca_der, "application/x-x509-ca-cert");
                return;
            }

            if (sub_asset == "client.p12") {
                W.exec_params("UPDATE mobile_enrolments SET consumed_at = NOW() WHERE token_sha256 = $1", token_hash);
                W.commit();
                const std::string p12_bin = decode_base64_std(payload_b64);
                res.set_header("Content-Disposition", "attachment; filename=\"cts_mobile_mtls.p12\"");
                res.set_content(p12_bin, "application/x-pkcs12");
                return;
            }

            W.commit();
            const std::string portal_url = "https://" + cfg.api_internal_ip + ":" + std::to_string(cfg.mtls_port) + "/portal";
            std::ostringstream page;
            page << "<!DOCTYPE html><html><head><meta name='viewport' content='width=device-width,initial-scale=1'>"
                 << "<title>CTS Android Keychain Setup</title></head>"
                 << "<body style='background:#0f172a;color:#f8fafc;font-family:sans-serif;padding:24px;text-align:center;'>"
                 << "<h2 style='color:#d4af37;'>Cel-Tech-Serv ZTE Keychain Pairing</h2>"
                 << "<p>1. Install the CTS Internal Root CA first:</p>"
                 << "<p><a href='/enroll/" << raw_token << "/ca.crt' style='display:inline-block;padding:12px 20px;"
                 << "background:#3f5bca;color:#fff;border-radius:6px;text-decoration:none;font-weight:bold;'>Download Root CA (.crt)</a></p>"
                 << "<p>2. Download your single-use mTLS identity and unlock with the 8-digit PIN on your desktop:</p>"
                 << "<p><a href='/enroll/" << raw_token << "/client.p12' style='display:inline-block;padding:12px 20px;"
                 << "background:#007b5f;color:#fff;border-radius:6px;text-decoration:none;font-weight:bold;'>Download Client Identity (.p12)</a></p>"
                 << "<p style='margin-top:28px;'><a href='" << portal_url << "' style='color:#d4af37;'>Open Secure mTLS Workspace &rarr;</a></p>"
                 << "</body></html>";
            res.set_content(page.str(), "text/html; charset=utf-8");
        } catch (const std::exception& e) {
            CTS_LOG_ERROR("CTS-MOBILE", std::string("/enroll handler failed: ") + e.what());
            res.status = 500;
            res.set_content("500 - Enrolment error", "text/plain");
        }
    });

    // ==========================================================================
    // [LANDMARK START: SECTION_PLANE_B_MULTITENANT_MTLS_GATEWAY]
    // PLANE B: WIREGUARD-ONLY MUTUAL TLS 1.3 GATEWAY (MTLS_PORT)
    // ==========================================================================
    httplib::SSLServer mtls_svr(
        cfg.server_cert_path.c_str(),
        cfg.server_key_path.c_str(),
        cfg.ca_cert_path.c_str()
    );

    if (!mtls_svr.is_valid()) {
        CTS_LOG_FATAL("CTS-MTLS", "Failed initialising OpenSSL mTLS listener on port " + std::to_string(cfg.mtls_port));
        return EXIT_FAILURE;
    }

    mtls_svr.set_logger([](const httplib::Request& req, const httplib::Response& res) {
        CTS_DEBUG_TRACE("CTS-MTLS-HTTP", req.method + " " + req.path + " from " +
                                         req.remote_addr + " -> " + std::to_string(res.status));
    });

    // --------------------------------------------------------------------------
    // PRE-ROUTING ZERO-TRUST CHOKELOCK: mTLS + DUAL-TTL + READ-ONLY WARRANT + ANTI-SCRAPE
    // --------------------------------------------------------------------------
    auto reject_pre_routing = [](const httplib::Request& req,
                                 httplib::Response& res,
                                 int http_status,
                                 const std::string& json_payload) {
        res.status = http_status;
        if (req.has_header("Content-Length") || req.has_header("Transfer-Encoding")) {
            res.set_header("Connection", "close");
        }
        res.set_content(json_payload, "application/json");
        return httplib::Server::HandlerResponse::Handled;
    };

    mtls_svr.set_pre_routing_handler([&cfg, reject_pre_routing](const httplib::Request& req, httplib::Response& res) {
        std::string cert_sha256;
        std::string cert_ou;
        if (!CTS::PKI::extract_peer_mtls_identity(req.ssl, cert_sha256, cert_ou)) {
            return reject_pre_routing(req, res, 403,
                                      "{\"error\":\"Mutual TLS client certificate verification failed.\"}");
        }

        const bool is_handover_route = (req.path == "/api/v1/bootstrap/device-handover" && req.method == "POST");
        const CTS::DB::MtlsPeerContext peer = CTS::DB::verify_mtls_peer_certificate(cert_sha256, is_handover_route);

        if (!peer.verified) {
            CTS_LOG_WARN("CTS-MTLS", "Rejected unverified/revoked mTLS cert " + cert_sha256 + ": " + peer.rejection_reason);
            return reject_pre_routing(req, res, 403,
                                      nlohmann::json({{"error", peer.rejection_reason}}).dump());
        }

        const bool is_mtls_discovery =
            (!peer.is_jail_bootstrap &&
             peer.device_type != "mobile_web" &&
             req.path == "/api/v1/discovery" &&
             req.method == "GET");

        const bool is_mtls_pin_attest =
            (!peer.is_jail_bootstrap &&
             peer.device_type != "mobile_web" &&
             !req.has_header("Authorization") &&
             ((req.path == "/api/v1/devices/attest-pin" && req.method == "POST") ||
              (req.path == "/api/v1/endpoints/health" && req.method == "GET") ||
              (req.path == "/api/v1/endpoints/heartbeat" && req.method == "POST") ||
              (req.path == "/api/v1/endpoints/mux" && (req.method == "GET" || req.method == "POST"))));

        bool is_machine_mtls_app_route = false;
        if (!peer.is_jail_bootstrap &&
            peer.device_type != "mobile_web" &&
            !req.has_header("Authorization") &&
            (req.method == "GET" || req.method == "POST")) {
            RouteTarget candidate_rt{};
            if (match_active_gateway_route(req.path, candidate_rt)) {
                for (const auto& mpfx : candidate_rt.machine_mtls_prefixes) {
                    if (req.path.starts_with(mpfx)) {
                        is_machine_mtls_app_route = true;
                        break;
                    }
                }
            }
        }

        if (is_handover_route ||
            is_mtls_discovery ||
            is_mtls_pin_attest ||
            is_machine_mtls_app_route ||
            (req.path == "/portal" && req.method == "GET") ||
            (req.path == "/api/v1/auth/login" && req.method == "POST") ||
            (req.path == "/api/v1/auth/request-reset" && req.method == "POST") ||
            (req.path == "/api/v1/auth/confirm-reset" && req.method == "POST")) {
            return httplib::Server::HandlerResponse::Unhandled;
        }

        std::string token;
        if (!extract_bearer_token(req, token)) {
            return reject_pre_routing(req, res, 401,
                                      "{\"error\":\"Missing or malformed Bearer token.\"}");
        }

        SessionData session_snapshot{};
        int64_t remaining_ttl_sec = 0;
        {
            std::lock_guard< std::mutex > lock(g_session_mutex);
            auto it = g_active_sessions.find(token);
            if (it == g_active_sessions.end()) {
                return reject_pre_routing(req, res, 401,
                                          "{\"error\":\"Session invalid or logged out.\",\"code\":\"AUTO_LOGOUT_TTL_EXPIRED\"}");
            }

            if (it->second.bound_cert_sha256.size() != cert_sha256.size() ||
                sodium_memcmp(it->second.bound_cert_sha256.data(), cert_sha256.data(), cert_sha256.size()) != 0) {
                const std::string hijacked_user    = it->second.username;
                const std::string hijacked_tenancy = it->second.tenancy_id;
                g_active_sessions.erase(it);
                CTS::DB::append_security_audit_log("CHANNEL_BINDING_VIOLATION", hijacked_user, cert_sha256, req.path, "",
                                                   "Bearer token presented from mismatched mTLS certificate; session destroyed",
                                                   hijacked_tenancy);
                return reject_pre_routing(req, res, 403,
                                          "{\"error\":\"Cryptographic channel-binding violation.\"}");
            }

            const auto now = std::chrono::steady_clock::now();
            if (now > it->second.idle_expiry || now > it->second.hard_expiry) {
                g_active_sessions.erase(it);
                return reject_pre_routing(req, res, 401,
                                          "{\"error\":\"Session TTL expired. Auto-logout enforced.\",\"code\":\"AUTO_LOGOUT_TTL_EXPIRED\"}");
            }

            const bool is_silent_poll =
                (req.path == "/api/v1/state") ||
                (req.has_header("X-CTS-Silent-Poll") && req.get_header_value("X-CTS-Silent-Poll") == "true");

            if (!is_silent_poll) {
                const int idle_sec = (it->second.device_type == "mobile_web")
                                         ? cfg.mobile_web_idle_ttl_sec
                                         : cfg.session_idle_ttl_sec;
                const auto candidate_idle = now + std::chrono::seconds(idle_sec);
                it->second.idle_expiry = std::min(candidate_idle, it->second.hard_expiry);
            }

            const auto effective_exp = std::min(it->second.idle_expiry, it->second.hard_expiry);
            remaining_ttl_sec = std::max< int64_t >(
                0, std::chrono::duration_cast< std::chrono::seconds >(effective_exp - now).count()
            );
            session_snapshot = it->second;
        }

        res.set_header("X-CTS-TTL-Remaining", std::to_string(remaining_ttl_sec));

        // Forensic Digital Warrant Check (Strictly Read-Only GET Enforcement)
        CTS::DB::ActiveWarrantContext warrant_ctx{};
        const bool has_warrant = CTS::DB::check_active_warrant_context(
            session_snapshot.username, req.path, warrant_ctx
        );
        if (has_warrant) {
            if (req.method != "GET" && req.path != "/api/v1/auth/logout") {
                CTS::DB::append_security_audit_log(
                    "WARRANT_MUTATION_BLOCKED",
                    session_snapshot.username,
                    cert_sha256,
                    req.path,
                    warrant_ctx.warrant_reference,
                    "Blocked non-GET HTTP method (" + req.method + ") on active forensic Digital Warrant",
                    "root"
                );
                return reject_pre_routing(req, res, 403,
                                          "{\"error\":\"Forensic Digital Warrant extraction is strictly read-only (GET only).\"}");
            }

            CTS::DB::append_security_audit_log(
                "WARRANT_PIPELINE_ACCESS",
                session_snapshot.username,
                cert_sha256,
                req.path,
                warrant_ctx.warrant_reference,
                "Authorised GET extraction on subject_tenancy='" + warrant_ctx.subject_tenancy_id +
                "' scope='" + warrant_ctx.subject_resource_scope + "'",
                "root"
            );
        }

        const bool warrant_exempt = has_warrant && (req.method == "GET");
        const auto verdict = CTS::AntiScrape::inspect_request(
            session_snapshot.username, session_snapshot.device_type, req.path, warrant_exempt
        );
        if (!verdict.allowed) {
            purge_sessions_for_user(session_snapshot.username);
            CTS::DB::lock_user_for_scraping(session_snapshot.username, cert_sha256, req.path,
                                            verdict.violation_code, verdict.detail);
            return reject_pre_routing(req, res, 429, nlohmann::json({
                {"error", verdict.detail},
                {"code",  "ANTISCRAPE_QUARANTINE_TRIPPED"}
            }).dump());
        }

        return httplib::Server::HandlerResponse::Unhandled;
    });

    // Post-routing egress volume accounting
    mtls_svr.set_post_routing_handler([](const httplib::Request& req, httplib::Response& res) {
        SessionData sess{};
        if (!lookup_active_session(req, sess) || res.body.empty()) {
            return;
        }
        CTS::DB::ActiveWarrantContext warrant_ctx{};
        const bool exempt = (req.method == "GET") &&
                            CTS::DB::check_active_warrant_context(sess.username, req.path, warrant_ctx);
        const auto ev = CTS::AntiScrape::record_egress_bytes(sess.username, sess.device_type, res.body.size(), exempt);
        if (!ev.allowed) {
            purge_sessions_for_user(sess.username);
            CTS::DB::lock_user_for_scraping(sess.username, sess.bound_cert_sha256, req.path, ev.violation_code, ev.detail);
            res.status = 429;
            res.set_content(nlohmann::json({{"error", ev.detail}, {"code", "ANTISCRAPE_QUARANTINE_TRIPPED"}}).dump(), "application/json");
        }
    });

    // --------------------------------------------------------------------------
    // MOBILE & TABLET ZERO-STORAGE SDUI BROWSER PORTAL
    // --------------------------------------------------------------------------
    mtls_svr.Get("/portal", [](const httplib::Request&, httplib::Response& res) {
        std::string html;
        if (!read_anchored_binary(CTS::get_engine_config().public_dir, "mobile_portal.html", 512 * 1024, html)) {
            res.status = 404;
            res.set_content("404 - mobile_portal.html missing.", "text/plain");
            return;
        }
        res.set_header("Cache-Control", "no-store, no-cache, must-revalidate, private");
        res.set_header("Content-Security-Policy",
                       "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; frame-ancestors 'none';");
        res.set_content(html, "text/html; charset=utf-8");
    });

    // --------------------------------------------------------------------------
    // PHASE 2: PERMANENT CSR & DEVICE HANDOVER (OVER JAIL OR DESKTOP mTLS)
    // --------------------------------------------------------------------------
    mtls_svr.Post("/api/v1/bootstrap/device-handover", [&cfg](const httplib::Request& req, httplib::Response& res) {
        std::string cert_sha256;
        std::string cert_ou;
        if (!CTS::PKI::extract_peer_mtls_identity(req.ssl, cert_sha256, cert_ou)) {
            res.status = 403;
            res.set_content("{\"error\":\"mTLS identity missing.\"}", "application/json");
            return;
        }
        const auto peer = CTS::DB::verify_mtls_peer_certificate(cert_sha256, true);
        if (!peer.verified) {
            res.status = 403;
            res.set_content("{\"error\":\"mTLS peer rejected.\"}", "application/json");
            return;
        }

        try {
            const auto body = nlohmann::json::parse(req.body);
            const std::string user_hint    = body.value("username", "");
            std::string secret             = body.value("pin", "");
            const std::string wg_pubkey    = body.value("public_key", "");
            const std::string csr_pem      = body.value("csr_pem", "");
            const std::string machine_name = body.value("machine_name", "CTS_Endpoint");
            const std::string dev_type     = body.value("device_type", "desktop");

            const auto ho = CTS::DB::complete_device_handover(
                user_hint, secret, wg_pubkey, csr_pem, machine_name, dev_type, peer
            );
            sodium_memzero(secret.data(), secret.size());

            if (!ho.success) {
                res.status = 401;
                res.set_content(nlohmann::json({{"error", ho.error_message}}).dump(), "application/json");
                return;
            }

            g_open_web_interface_active.store(false);
            g_global_state_version.fetch_add(1);

            const std::string root_ca_sha256 =
                CTS::VaultAttestation::compute_pem_cert_der_sha256_hex(ho.root_ca_pem);
            std::string pin_sig_b64;
            (void)CTS::VaultAttestation::sign_device_pin_v4(
                ho.device_id,
                ho.assigned_ip,
                cfg.vpn_server_pubkey,
                root_ca_sha256,
                ho.cert_fingerprint_sha256,
                pin_sig_b64
            );

            nlohmann::json resp = {
                {"DeviceID",                  ho.device_id},
                {"AssignedIP",                ho.assigned_ip},
                {"ServerPublicKey",           cfg.vpn_server_pubkey},
                {"Endpoint",                  cfg.vpn_external_ip + ":" + std::to_string(cfg.vpn_port)},
                {"GatewayInternalUrl",        "https://" + cfg.api_internal_ip + ":" + std::to_string(cfg.mtls_port)},
                {"SignedClientCertPEM",       ho.signed_client_cert_pem},
                {"RootCACertPEM",             ho.root_ca_pem},
                {"CertFingerprint",           ho.cert_fingerprint_sha256},
                {"AuthorityEd25519PublicKey", CTS::VaultAttestation::get_authority_ed25519_pubkey_b64()},
                {"AuthorityPinSignature",     pin_sig_b64}
            };
            res.set_content(resp.dump(), "application/json");
        } catch (const std::exception&) {
            res.status = 400;
            res.set_content("{\"error\":\"Malformed handover payload.\"}", "application/json");
        }
    });

    // --------------------------------------------------------------------------
    // AUTHENTICATION, MULTI-TENANT DUAL-TTL LOGIN, LOGOUT & PASSWORD RESET
    // --------------------------------------------------------------------------
    mtls_svr.Post("/api/v1/auth/login", [&cfg](const httplib::Request& req, httplib::Response& res) {
        std::string cert_sha256;
        std::string cert_ou;
        if (!CTS::PKI::extract_peer_mtls_identity(req.ssl, cert_sha256, cert_ou)) {
            res.status = 403;
            return;
        }
        const auto peer = CTS::DB::verify_mtls_peer_certificate(cert_sha256, false);
        if (!peer.verified) {
            res.status = 403;
            res.set_content("{\"error\":\"Trusted permanent device certificate required.\"}", "application/json");
            return;
        }

        try {
            const auto body = nlohmann::json::parse(req.body);
            const std::string user = body.value("username", "");
            std::string pass       = body.value("password", "");

            const auto auth = CTS::DB::authenticate_user(user, pass, peer);
            sodium_memzero(pass.data(), pass.size());

            if (!auth.authenticated) {
                res.status = auth.is_quarantined ? 423 : 401;
                res.set_content(nlohmann::json({{"error", auth.rejection_reason}}).dump(), "application/json");
                return;
            }

            const std::string bearer = CTS::generate_secure_bearer_token();
            const int idle_sec = (peer.device_type == "mobile_web") ? cfg.mobile_web_idle_ttl_sec : cfg.session_idle_ttl_sec;
            const int max_sec  = (peer.device_type == "mobile_web") ? cfg.mobile_web_max_ttl_sec  : cfg.session_max_ttl_sec;
            const auto now = std::chrono::steady_clock::now();

            {
                std::lock_guard< std::mutex > lock(g_session_mutex);
                g_active_sessions[bearer] = SessionData{
                    auth.user_id,
                    auth.username,
                    auth.role,
                    auth.tenancy_id,
                    auth.parent_tenancy_id,
                    auth.tenancy_tier,
                    auth.is_server_owner,
                    peer.device_id,
                    peer.device_type,
                    cert_sha256,
                    now + std::chrono::seconds(idle_sec),
                    now + std::chrono::seconds(max_sec)
                };
            }

            nlohmann::json resp = {
                {"token",                bearer},
                {"user_id",              auth.user_id},
                {"user",                 auth.username},
                {"role",                 auth.role},
                {"tenancy_id",           auth.tenancy_id},
                {"parent_tenancy_id",    auth.parent_tenancy_id},
                {"tenancy_tier",         auth.tenancy_tier},
                {"is_server_owner",      auth.is_server_owner},
                {"device_type",          peer.device_type},
                {"idle_ttl_seconds",     idle_sec},
                {"max_ttl_seconds",      max_sec},
                {"must_change_password", auth.must_change_password}
            };
            res.set_content(resp.dump(), "application/json");
        } catch (const std::exception&) {
            res.status = 400;
            res.set_content("{\"error\":\"Malformed login payload.\"}", "application/json");
        }
    });

    mtls_svr.Post("/api/v1/auth/logout", [](const httplib::Request& req, httplib::Response& res) {
        std::string token;
        if (extract_bearer_token(req, token)) {
            std::lock_guard< std::mutex > lock(g_session_mutex);
            g_active_sessions.erase(token);
        }
        res.set_content("{\"status\":\"logged_out\"}", "application/json");
    });

    mtls_svr.Post("/api/v1/auth/request-reset", [](const httplib::Request& req, httplib::Response& res) {
        try {
            const auto body = nlohmann::json::parse(req.body);
            const std::string id = body.value("identifier", "");
            std::string email;
            std::string full_name;
            std::string token;
            if (CTS::DB::initiate_password_reset(id, email, full_name, token)) {
                EmailClient::send_password_reset(email, full_name, token);
            }
            sodium_memzero(token.data(), token.size());
            res.set_content("{\"status\":\"dispatched_if_valid\"}", "application/json");
        } catch (const std::exception&) {
            res.status = 400;
            res.set_content("{\"error\":\"Bad request.\"}", "application/json");
        }
    });

    mtls_svr.Post("/api/v1/auth/confirm-reset", [](const httplib::Request& req, httplib::Response& res) {
        try {
            const auto body = nlohmann::json::parse(req.body);
            const std::string user  = body.value("username", "");
            const std::string token = body.value("reset_token", "");
            std::string new_pass    = body.value("new_password", "");

            const bool ok = CTS::DB::complete_password_reset(user, token, new_pass);
            sodium_memzero(new_pass.data(), new_pass.size());
            if (!ok) {
                res.status = 400;
                res.set_content("{\"error\":\"Invalid or expired reset token.\"}", "application/json");
                return;
            }
            purge_sessions_for_user(user);
            res.set_content("{\"status\":\"success\"}", "application/json");
        } catch (const std::exception&) {
            res.status = 400;
            res.set_content("{\"error\":\"Bad request.\"}", "application/json");
        }
    });

    // --------------------------------------------------------------------------
    // STATE POLLING, SDUI WORKSPACE & NETWORK-ISOLATED WYSIWYG STUDIO ENDPOINTS
    // --------------------------------------------------------------------------
    mtls_svr.Get("/api/v1/state", [](const httplib::Request&, httplib::Response& res) {
        res.set_content(nlohmann::json({{"state_version", g_global_state_version.load()}}).dump(), "application/json");
    });

    mtls_svr.Get("/api/v1/sdui/dashboard", [](const httplib::Request& req, httplib::Response& res) {
        SessionData sess{};
        if (!lookup_active_session(req, sess)) {
            res.status = 401;
            res.set_content("{\"error\":\"Unauthorized.\"}", "application/json");
            return;
        }

        const std::unordered_set< std::string > active_apps = snapshot_active_app_ids();
        const std::vector< CTS::SDUI::DynamicAdminTabSpec > admin_tabs = snapshot_dynamic_admin_tabs();

        CTS_DEBUG_TRACE("CTS-SDUI", "Building SDUI dashboard for user=" + sess.username +
                                    " role=" + sess.role +
                                    " tenancy=" + sess.tenancy_id +
                                    " device_type=" + sess.device_type +
                                    " active_apps=" + std::to_string(active_apps.size()) +
                                    " dynamic_admin_tabs=" + std::to_string(admin_tabs.size()));

        std::string payload;
        if (!CTS::SDUI::build_filtered_dashboard_json(
                sess.to_identity_scope(), sess.device_type, active_apps, admin_tabs, payload)) {
            res.status = 500;
            res.set_content("{\"error\":\"Failed loading SDUI workspace.\"}", "application/json");
            return;
        }
        res.set_content(payload, "application/json");
    });

    mtls_svr.Get("/api/v1/sdui/catalogue", [](const httplib::Request& req, httplib::Response& res) {
        SessionData sess{};
        if (!lookup_active_session(req, sess) ||
            (sess.role != "Administrator" && sess.role != "TenantAdmin" && sess.role != "Operator")) {
            res.status = 403;
            res.set_content("{\"error\":\"Administrator, TenantAdmin, or Operator role required.\"}", "application/json");
            return;
        }
        res.set_content(CTS::SDUI::get_component_catalogue_schema_json(), "application/json");
    });

    mtls_svr.Get("/api/v1/sdui/layouts", [](const httplib::Request& req, httplib::Response& res) {
        SessionData sess{};
        if (!lookup_active_session(req, sess) || !sess.is_root_infrastructure_admin() || sess.device_type == "mobile_web") {
            res.status = 403;
            res.set_content("{\"error\":\"Desktop Root Administrator session required.\"}", "application/json");
            return;
        }
        std::string manifests_raw;
        if (!CTS::SDUI::list_sdui_app_manifests_json(manifests_raw)) {
            res.status = 500;
            res.set_content("{\"error\":\"Failed reading engine SDUI manifests.\"}", "application/json");
            return;
        }
        nlohmann::json out = nlohmann::json::parse(manifests_raw, nullptr, false);
        if (!out.is_object()) {
            out = nlohmann::json::object();
        }
        out["app_layout_providers"] = nlohmann::json::array();
        for (const auto& rt : snapshot_all_active_routes()) {
            if (!rt.layout_api_prefix.empty()) {
                out["app_layout_providers"].push_back({
                    {"app_id",            rt.app_id},
                    {"prefix",            rt.prefix},
                    {"layout_api_prefix", rt.layout_api_prefix}
                });
            }
        }
        res.set_content(out.dump(), "application/json");
    });

    mtls_svr.Get(R"(/api/v1/sdui/layouts/([A-Za-z0-9_-]{2,64}))", [](const httplib::Request& req, httplib::Response& res) {
        SessionData sess{};
        if (!lookup_active_session(req, sess) || !sess.is_root_infrastructure_admin() || sess.device_type == "mobile_web") {
            res.status = 403;
            res.set_content("{\"error\":\"Desktop Root Administrator session required.\"}", "application/json");
            return;
        }
        std::string manifest_json;
        std::string err;
        if (!CTS::SDUI::read_sdui_app_manifest_json(req.matches[1].str(), manifest_json, err)) {
            res.status = 404;
            res.set_content(nlohmann::json({{"error", err}}).dump(), "application/json");
            return;
        }
        res.set_content(manifest_json, "application/json");
    });

    mtls_svr.Put(R"(/api/v1/sdui/layouts/([A-Za-z0-9_-]{2,64}))", [](const httplib::Request& req, httplib::Response& res) {
        SessionData sess{};
        if (!lookup_active_session(req, sess) || !sess.is_root_infrastructure_admin() || sess.device_type == "mobile_web") {
            res.status = 403;
            res.set_content("{\"error\":\"Desktop Root Administrator session required to modify SDUI layouts.\"}", "application/json");
            return;
        }
        const std::string app_id = req.matches[1].str();
        const bool override_protected = req.has_header("X-CTS-Engine-Override") &&
                                        req.get_header_value("X-CTS-Engine-Override") == "true";
        std::string err;
        if (!CTS::SDUI::save_sdui_app_manifest_atomic(app_id, req.body, override_protected, err)) {
            res.status = 400;
            res.set_content(nlohmann::json({{"error", err}}).dump(), "application/json");
            return;
        }
        CTS::DB::append_security_audit_log("SDUI_LAYOUT_UPDATED", sess.username, sess.bound_cert_sha256,
                                           req.path, "", "Updated SDUI layout for app_id=" + app_id, sess.tenancy_id);
        g_global_state_version.fetch_add(1);
        res.set_content("{\"status\":\"success\"}", "application/json");
    });

    // --------------------------------------------------------------------------
    // SOVEREIGN MULTI-TENANCY & ASSIGNABLE ROLE ROUTES
    // --------------------------------------------------------------------------
    mtls_svr.Get("/api/v1/tenancies", [](const httplib::Request& req, httplib::Response& res) {
        SessionData sess{};
        if (!lookup_active_session(req, sess) || (sess.role != "Administrator" && sess.role != "TenantAdmin")) {
            res.status = 403;
            res.set_content("{\"error\":\"Administrator or TenantAdmin clearance required.\"}", "application/json");
            return;
        }
        res.set_content(CTS::DB::get_scoped_tenancies_json(sess.to_identity_scope()), "application/json");
    });

    mtls_svr.Get("/api/v1/tenancies/options", [](const httplib::Request& req, httplib::Response& res) {
        SessionData sess{};
        if (!lookup_active_session(req, sess) || (sess.role != "Administrator" && sess.role != "TenantAdmin")) {
            res.status = 403;
            return;
        }
        res.set_content(CTS::DB::get_provisionable_tenancy_options_json(sess.to_identity_scope()), "application/json");
    });

    mtls_svr.Get("/api/v1/roles/assignable", [](const httplib::Request& req, httplib::Response& res) {
        SessionData sess{};
        if (!lookup_active_session(req, sess) || (sess.role != "Administrator" && sess.role != "TenantAdmin")) {
            res.status = 403;
            return;
        }
        res.set_content(CTS::DB::get_assignable_role_options_json(sess.to_identity_scope()), "application/json");
    });

    mtls_svr.Post("/api/v1/tenancies", [](const httplib::Request& req, httplib::Response& res) {
        SessionData sess{};
        if (!lookup_active_session(req, sess) ||
            (sess.role != "Administrator" && sess.role != "TenantAdmin") ||
            sess.device_type == "mobile_web") {
            res.status = 403;
            res.set_content("{\"error\":\"Desktop Administrator or Firm Owner session required.\"}", "application/json");
            return;
        }
        try {
            const auto body = nlohmann::json::parse(req.body);
            std::string err;
            if (!CTS::DB::create_tenancy(
                    sess.to_identity_scope(),
                    body.value("tenancy_id", ""),
                    body.value("display_name", ""),
                    err)) {
                res.status = 400;
                res.set_content(nlohmann::json({{"error", err}}).dump(), "application/json");
                return;
            }
            g_global_state_version.fetch_add(1);
            res.set_content("{\"status\":\"success\"}", "application/json");
        } catch (const std::exception&) {
            res.status = 400;
            res.set_content("{\"error\":\"Malformed tenancy payload.\"}", "application/json");
        }
    });

    mtls_svr.Post("/api/v1/tenancies/provision-firm", [](const httplib::Request& req, httplib::Response& res) {
        SessionData sess{};
        if (!lookup_active_session(req, sess) || !sess.is_root_infrastructure_admin() || sess.device_type == "mobile_web") {
            res.status = 403;
            res.set_content("{\"error\":\"Desktop Root Server Owner session required to provision Firm Tenancies.\"}", "application/json");
            return;
        }
        try {
            const auto body = nlohmann::json::parse(req.body);
            const std::string tenancy_id      = body.value("tenancy_id", "");
            const std::string display_name    = body.value("display_name", "");
            const std::string owner_username  = body.value("owner_username", "");
            const std::string owner_full_name = body.value("owner_full_name", "");
            const std::string owner_email     = body.value("owner_email", "");

            std::string temp_pin = CTS::generate_six_digit_pin();
            const auto prov = CTS::DB::create_firm_tenancy_with_owner_cai(
                sess.to_identity_scope(),
                tenancy_id,
                display_name,
                owner_username,
                owner_full_name,
                owner_email,
                temp_pin
            );

            if (!prov.success) {
                sodium_memzero(temp_pin.data(), temp_pin.size());
                res.status = 400;
                res.set_content(nlohmann::json({{"error", prov.error_message}}).dump(), "application/json");
                return;
            }

            EmailClient::send_welcome_email(
                owner_email, owner_username, owner_full_name, temp_pin,
                prov.cai_token.encrypted_cai_payload_b64
            );
            sodium_memzero(temp_pin.data(), temp_pin.size());

            g_global_state_version.fetch_add(1);
            res.set_content("{\"status\":\"success\"}", "application/json");
        } catch (const std::exception&) {
            res.status = 400;
            res.set_content("{\"error\":\"Malformed firm provisioning payload.\"}", "application/json");
        }
    });

    // [LANDMARK START: SECTION_TENANCY_REISSUE_OWNER_CAI_ROUTE]
    mtls_svr.Post(R"(/api/v1/tenancies/([A-Za-z0-9_-]{2,64})/reissue-owner-cai)", [](const httplib::Request& req, httplib::Response& res) {
        SessionData sess{};
        if (!lookup_active_session(req, sess) || !sess.is_root_infrastructure_admin() || sess.device_type == "mobile_web") {
            res.status = 403;
            res.set_content("{\"error\":\"Desktop Root Server Owner session required.\"}", "application/json");
            return;
        }

        const std::string tid = req.matches[1].str();
        std::string temp_pin = CTS::generate_six_digit_pin();

        const auto reissued = CTS::DB::reissue_unclaimed_firm_owner_cai(
            sess.to_identity_scope(), tid, temp_pin
        );

        if (!reissued.success) {
            sodium_memzero(temp_pin.data(), temp_pin.size());
            res.status = 400;
            res.set_content(nlohmann::json({{"error", reissued.error_message}}).dump(), "application/json");
            return;
        }

        const bool mail_ok = EmailClient::send_welcome_email(
            reissued.owner_email,
            reissued.owner_username,
            reissued.owner_full_name,
            temp_pin,
            reissued.cai_token.encrypted_cai_payload_b64
        );
        sodium_memzero(temp_pin.data(), temp_pin.size());

        if (!mail_ok) {
            CTS_LOG_WARN("CTS-TENANCY", "Minted fresh .cai for tenancy '" + tid + "', but SMTP delivery reported failure.");
        }

        g_global_state_version.fetch_add(1);
        res.set_content("{\"status\":\"success\",\"message\":\"Re-issued fresh .cai vault and unlock PIN to Firm Owner.\"}",
                        "application/json");
    });
    // [LANDMARK END: SECTION_TENANCY_REISSUE_OWNER_CAI_ROUTE]

    mtls_svr.Post(R"(/api/v1/tenancies/([A-Za-z0-9_-]{2,64})/toggle-status)", [&cfg](const httplib::Request& req, httplib::Response& res) {
        SessionData sess{};
        if (!lookup_active_session(req, sess) ||
            (sess.role != "Administrator" && sess.role != "TenantAdmin") ||
            sess.device_type == "mobile_web") {
            res.status = 403;
            res.set_content("{\"error\":\"Desktop Administrator or Firm Owner session required.\"}", "application/json");
            return;
        }
        const std::string tid = req.matches[1].str();
        try {
            bool next_active = false;
            bool explicit_flag = false;
            if (!req.body.empty()) {
                const auto body = nlohmann::json::parse(req.body, nullptr, false);
                if (body.is_object() && body.contains("is_active") && body["is_active"].is_boolean()) {
                    next_active   = body["is_active"].get< bool >();
                    explicit_flag = true;
                }
            }
            if (!explicit_flag) {
                pqxx::connection conn(cfg.db_conn_string);
                pqxx::nontransaction N(conn);
                pqxx::result cur = N.exec_params("SELECT is_active FROM tenancies WHERE tenancy_id = $1", tid);
                if (cur.empty()) {
                    res.status = 404;
                    res.set_content("{\"error\":\"Target tenancy not found.\"}", "application/json");
                    return;
                }
                next_active = !cur[0][0].as< bool >();
            }

            std::string err;
            if (!CTS::DB::toggle_tenancy_status(sess.to_identity_scope(), tid, next_active, err)) {
                res.status = 400;
                res.set_content(nlohmann::json({{"error", err}}).dump(), "application/json");
                return;
            }
            if (!next_active) {
                purge_sessions_for_tenancy(tid);
            }
            g_global_state_version.fetch_add(1);
            res.set_content("{\"status\":\"success\"}", "application/json");
        } catch (const std::exception&) {
            res.status = 400;
            res.set_content("{\"error\":\"Bad request.\"}", "application/json");
        }
    });

    // --------------------------------------------------------------------------
    // SCOPED RBAC IDENTITY & ACCESS MANAGEMENT (SERVER-OWNER BLINDNESS ENFORCED)
    // --------------------------------------------------------------------------
    mtls_svr.Get("/api/v1/users", [](const httplib::Request& req, httplib::Response& res) {
        SessionData sess{};
        if (!lookup_active_session(req, sess) ||
            (sess.role != "Administrator" && sess.role != "TenantAdmin" && sess.role != "Auditor")) {
            res.status = 403;
            res.set_content("{\"error\":\"Forbidden: Administrator, TenantAdmin, or Auditor role required.\"}", "application/json");
            return;
        }
        res.set_content(CTS::DB::get_scoped_users_json(sess.to_identity_scope()), "application/json");
    });

    mtls_svr.Post("/api/v1/users", [](const httplib::Request& req, httplib::Response& res) {
        SessionData sess{};
        if (!lookup_active_session(req, sess) ||
            (sess.role != "Administrator" && sess.role != "TenantAdmin") ||
            sess.device_type == "mobile_web") {
            res.status = 403;
            res.set_content("{\"error\":\"Desktop Administrator or TenantAdmin session required.\"}", "application/json");
            return;
        }

        try {
            const auto body = nlohmann::json::parse(req.body);
            const std::string full_name      = body.value("full_name", "");
            const std::string email          = body.value("email_address", "");
            const std::string username       = body.value("username", "");
            const std::string role           = body.value("role", "User");
            const std::string target_tenancy = body.value("tenancy_id", sess.tenancy_id);

            if (!CTS::Validate::is_valid_email(email)) {
                res.status = 400;
                res.set_content("{\"error\":\"Valid email address required for onboarding.\"}", "application/json");
                return;
            }

            const CTS::DB::CallerIdentityScope caller_scope = sess.to_identity_scope();
            std::string temp_pin = CTS::generate_six_digit_pin();
            const auto prov = CTS::DB::create_user_with_cai(
                username, full_name, email, role, temp_pin, "desktop",
                false, sess.username, target_tenancy, &caller_scope
            );

            if (!prov.success) {
                sodium_memzero(temp_pin.data(), temp_pin.size());
                res.status = 400;
                res.set_content(nlohmann::json({{"error", prov.error_message}}).dump(), "application/json");
                return;
            }

            EmailClient::send_welcome_email(email, username, full_name, temp_pin,
                                            prov.cai_token.encrypted_cai_payload_b64);
            sodium_memzero(temp_pin.data(), temp_pin.size());

            g_global_state_version.fetch_add(1);
            res.set_content("{\"status\":\"success\"}", "application/json");
        } catch (const std::exception&) {
            res.status = 400;
            res.set_content("{\"error\":\"Bad request.\"}", "application/json");
        }
    });

    mtls_svr.Put(R"(/api/v1/users/([0-9a-fA-F-]{36}))", [](const httplib::Request& req, httplib::Response& res) {
        SessionData sess{};
        if (!lookup_active_session(req, sess) ||
            (sess.role != "Administrator" && sess.role != "TenantAdmin") ||
            sess.device_type == "mobile_web") {
            res.status = 403;
            res.set_content("{\"error\":\"Desktop Administrator or TenantAdmin session required.\"}", "application/json");
            return;
        }
        const std::string uid = req.matches[1].str();
        try {
            const auto body = nlohmann::json::parse(req.body);
            std::string err;
            if (!CTS::DB::update_user_profile_scoped(
                    sess.to_identity_scope(), uid, body.value("full_name", ""),
                    body.value("role", ""), body.value("profile_photo_path", ""), err)) {
                res.status = 400;
                res.set_content(nlohmann::json({{"error", err}}).dump(), "application/json");
                return;
            }
            g_global_state_version.fetch_add(1);
            res.set_content("{\"status\":\"success\"}", "application/json");
        } catch (const std::exception&) {
            res.status = 400;
            res.set_content("{\"error\":\"Bad request.\"}", "application/json");
        }
    });

    mtls_svr.Put(R"(/api/v1/users/([0-9a-fA-F-]{36})/status)", [](const httplib::Request& req, httplib::Response& res) {
        SessionData sess{};
        if (!lookup_active_session(req, sess) || (sess.role != "Administrator" && sess.role != "TenantAdmin")) {
            res.status = 403;
            res.set_content("{\"error\":\"Administrator or TenantAdmin role required.\"}", "application/json");
            return;
        }
        const std::string uid = req.matches[1].str();
        try {
            const auto body = nlohmann::json::parse(req.body);
            const bool active = body.value("is_active", true);
            std::string err;
            if (!CTS::DB::toggle_user_status_scoped(sess.to_identity_scope(), uid, active, err)) {
                res.status = 400;
                res.set_content(nlohmann::json({{"error", err}}).dump(), "application/json");
                return;
            }
            if (!active) {
                purge_sessions_for_user(uid);
            }
            g_global_state_version.fetch_add(1);
            res.set_content("{\"status\":\"success\"}", "application/json");
        } catch (const std::exception&) {
            res.status = 400;
            res.set_content("{\"error\":\"Bad request.\"}", "application/json");
        }
    });

    mtls_svr.Delete(R"(/api/v1/users/([0-9a-fA-F-]{36}))", [](const httplib::Request& req, httplib::Response& res) {
        SessionData sess{};
        if (!lookup_active_session(req, sess) ||
            (sess.role != "Administrator" && sess.role != "TenantAdmin") ||
            sess.device_type == "mobile_web") {
            res.status = 403;
            res.set_content("{\"error\":\"Desktop Administrator or TenantAdmin session required.\"}", "application/json");
            return;
        }
        const std::string uid = req.matches[1].str();
        std::string photo_path;
        std::string err;
        if (!CTS::DB::delete_user_scoped(sess.to_identity_scope(), uid, photo_path, err)) {
            res.status = 400;
            res.set_content(nlohmann::json({{"error", err}}).dump(), "application/json");
            return;
        }
        purge_sessions_for_user(uid);
        unlink_avatar_if_present(photo_path);
        g_global_state_version.fetch_add(1);
        res.set_content("{\"status\":\"success\"}", "application/json");
    });

    mtls_svr.Post(R"(/api/v1/users/([0-9a-fA-F-]{36})/unlock-scrape)", [](const httplib::Request& req, httplib::Response& res) {
        SessionData sess{};
        if (!lookup_active_session(req, sess) ||
            (sess.role != "Administrator" && sess.role != "TenantAdmin") ||
            sess.device_type == "mobile_web") {
            res.status = 403;
            res.set_content("{\"error\":\"Desktop Administrator or TenantAdmin session required.\"}", "application/json");
            return;
        }
        if (!CTS::DB::clear_user_scrape_lock_scoped(sess.to_identity_scope(), req.matches[1].str(), sess.bound_cert_sha256)) {
            res.status = 404;
            res.set_content("{\"error\":\"Target user not found in your tenancy scope.\"}", "application/json");
            return;
        }
        g_global_state_version.fetch_add(1);
        res.set_content("{\"status\":\"success\"}", "application/json");
    });

    mtls_svr.Put(R"(/api/v1/users/([^/]+)/password)", [](const httplib::Request& req, httplib::Response& res) {
        SessionData sess{};
        if (!lookup_active_session(req, sess)) {
            res.status = 401;
            return;
        }
        const std::string target = req.matches[1].str();
        const bool is_self = (target == sess.username || target == sess.user_id);
        if (!is_self) {
            std::string r_uid;
            std::string r_uname;
            std::string r_tenancy;
            if (sess.device_type == "mobile_web" ||
                !CTS::DB::can_caller_manage_target_user(sess.to_identity_scope(), target, r_uid, r_uname, r_tenancy)) {
                res.status = 403;
                res.set_content("{\"error\":\"Forbidden: Cannot modify password outside your tenancy scope.\"}", "application/json");
                return;
            }
        }
        try {
            const auto body = nlohmann::json::parse(req.body);
            std::string new_pw = body.value("new_password", body.value("password", ""));
            const bool ok = CTS::DB::update_user_password(target, new_pw, sess.username);
            sodium_memzero(new_pw.data(), new_pw.size());
            if (!ok) {
                res.status = 400;
                res.set_content("{\"error\":\"Password update failed bounds validation (8..128 chars).\"}", "application/json");
                return;
            }
            g_global_state_version.fetch_add(1);
            res.set_content("{\"status\":\"success\"}", "application/json");
        } catch (const std::exception&) {
            res.status = 400;
            res.set_content("{\"error\":\"Bad request.\"}", "application/json");
        }
    });

    // AVATAR STREAMING & UPLOAD (Tenancy-Scoped Privacy Check)
    auto resolve_avatar_target_uuid = [](std::string_view raw_id) -> std::string {
        if (CTS::Validate::is_valid_uuid(raw_id)) {
            return std::string(raw_id);
        }
        if (CTS::Validate::is_valid_username(raw_id)) {
            return CTS::DB::get_user_id_by_username(raw_id);
        }
        return "";
    };

    mtls_svr.Get(R"(/api/v1/users/([A-Za-z0-9_.-]{3,64})/avatar)",
                 [&cfg, resolve_avatar_target_uuid](const httplib::Request& req, httplib::Response& res) {
        SessionData sess{};
        if (!lookup_active_session(req, sess)) {
            res.status = 401;
            return;
        }
        const std::string uid = resolve_avatar_target_uuid(req.matches[1].str());
        if (uid.empty()) {
            res.status = 404;
            return;
        }
        if (uid != sess.user_id) {
            std::string r_uid;
            std::string r_uname;
            std::string r_tenancy;
            if (!CTS::DB::can_caller_manage_target_user(sess.to_identity_scope(), uid, r_uid, r_uname, r_tenancy)) {
                res.status = 404;
                return;
            }
        }
        const std::string stored = CTS::DB::get_user_photo_path(uid);
        if (stored.empty()) {
            res.status = 404;
            return;
        }
        const std::size_t slash = stored.find_last_of('/');
        const std::string fname = (slash == std::string::npos) ? stored : stored.substr(slash + 1);
        std::string img;
        if (!read_anchored_binary(cfg.avatars_dir, fname, 5ULL * 1024ULL * 1024ULL, img)) {
            res.status = 404;
            return;
        }
        std::string ext;
        std::string mime = "application/octet-stream";
        is_valid_image_payload(img, ext, mime);
        res.set_content(img, mime);
    });

    mtls_svr.Post(R"(/api/v1/users/([A-Za-z0-9_.-]{3,64})/avatar)",
                  [&cfg, resolve_avatar_target_uuid](const httplib::Request& req, httplib::Response& res) {
        SessionData sess{};
        if (!lookup_active_session(req, sess)) {
            res.status = 401;
            return;
        }
        const std::string uid = resolve_avatar_target_uuid(req.matches[1].str());
        if (uid.empty()) {
            res.status = 404;
            res.set_content("{\"error\":\"Target operator not found.\"}", "application/json");
            return;
        }
        if (uid != sess.user_id) {
            std::string r_uid;
            std::string r_uname;
            std::string r_tenancy;
            if (!CTS::DB::can_caller_manage_target_user(sess.to_identity_scope(), uid, r_uid, r_uname, r_tenancy)) {
                res.status = 403;
                res.set_content("{\"error\":\"Forbidden: Target operator outside your tenancy scope.\"}", "application/json");
                return;
            }
        }

        const std::string ctype = req.has_header("Content-Type") ? req.get_header_value("Content-Type") : "";
        if (req.body.size() > 8ULL * 1024ULL * 1024ULL) {
            res.status = 413;
            res.set_content("{\"error\":\"Avatar upload exceeds wire size ceiling.\"}", "application/json");
            return;
        }

        std::string raw_img;
        if (req.is_multipart_form_data() && !req.files.empty()) {
            raw_img = req.files.begin()->second.content;
        } else if (!req.body.empty() && (ctype.starts_with("application/json") || req.body.front() == '{')) {
            try {
                const auto jb = nlohmann::json::parse(req.body);
                std::string b64;
                for (const char* key : {"avatar_base64", "image_base64", "file_base64", "data", "avatar", "image"}) {
                    if (jb.contains(key) && jb[key].is_string()) {
                        b64 = jb[key].get< std::string >();
                        break;
                    }
                }
                const std::size_t comma = b64.find("base64,");
                if (comma != std::string::npos) {
                    b64.erase(0, comma + 7);
                }
                raw_img = decode_base64_std(b64);
            } catch (const std::exception&) {
                res.status = 400;
                res.set_content("{\"error\":\"Malformed avatar JSON payload.\"}", "application/json");
                return;
            }
        } else {
            raw_img = req.body;
        }

        if (raw_img.empty() || raw_img.size() > 5ULL * 1024ULL * 1024ULL) {
            res.status = raw_img.empty() ? 400 : 413;
            res.set_content("{\"error\":\"Decoded avatar empty or exceeds 5 MiB limit.\"}", "application/json");
            return;
        }

        std::string ext;
        std::string mime;
        if (!is_valid_image_payload(raw_img, ext, mime)) {
            res.status = 415;
            res.set_content("{\"error\":\"Only PNG or JPEG binary signatures are permitted.\"}", "application/json");
            return;
        }

        const std::string previous_path = CTS::DB::get_user_photo_path(uid);
        const std::string fname         = uid + ext;
        const std::string new_full_path = cfg.avatars_dir + "/" + fname;

        if (!write_anchored_atomic(cfg.avatars_dir, fname, raw_img, 0640) ||
            !CTS::DB::update_user_photo_path(uid, new_full_path)) {
            res.status = 500;
            res.set_content("{\"error\":\"Failed persisting avatar to storage.\"}", "application/json");
            return;
        }
        if (!previous_path.empty() && previous_path != new_full_path) {
            unlink_avatar_if_present(previous_path);
        }

        g_global_state_version.fetch_add(1);
        res.set_content("{\"status\":\"success\"}", "application/json");
    });

    // PER-USER EXTENSIONS & SCOPED FEDERATED ENTITLEMENTS
    mtls_svr.Get(R"(/api/v1/users/([0-9a-fA-F-]{36})/extensions)", [](const httplib::Request& req, httplib::Response& res) {
        SessionData sess{};
        if (!lookup_active_session(req, sess)) {
            res.status = 401;
            return;
        }
        const std::string target_uid = req.matches[1].str();
        if (target_uid != sess.user_id) {
            std::string r_uid;
            std::string r_uname;
            std::string r_tenancy;
            if (!CTS::DB::can_caller_manage_target_user(sess.to_identity_scope(), target_uid, r_uid, r_uname, r_tenancy)) {
                res.status = 403;
                res.set_content("{\"error\":\"Forbidden.\"}", "application/json");
                return;
            }
        }
        std::string out_json;
        if (!CTS::SDUI::build_filtered_user_extensions_json(target_uid, sess.role, sess.device_type, out_json)) {
            res.status = 500;
            return;
        }
        res.set_content(out_json, "application/json");
    });

    mtls_svr.Get(R"(/api/v1/users/([A-Za-z0-9_.-]{3,64})/entitlements)", [](const httplib::Request& req, httplib::Response& res) {
        SessionData sess{};
        if (!lookup_active_session(req, sess) || (sess.role != "Administrator" && sess.role != "TenantAdmin")) {
            res.status = 403;
            res.set_content("{\"error\":\"Administrator or TenantAdmin role required.\"}", "application/json");
            return;
        }

        const std::string target_user = req.matches[1].str();
        std::string r_uid;
        std::string r_uname;
        std::string target_tenancy;
        if (!CTS::DB::can_caller_manage_target_user(sess.to_identity_scope(), target_user, r_uid, r_uname, target_tenancy)) {
            res.status = 403;
            res.set_content("{\"error\":\"Privacy Lock: Target operator is outside your tenancy scope.\"}", "application/json");
            return;
        }

        const std::string auth_hdr = req.get_header_value("Authorization");
        nlohmann::json aggregated  = nlohmann::json::array();
        const std::vector< RouteTarget > active_routes = snapshot_all_active_routes();

        for (const auto& target : active_routes) {
            httplib::Client cli(target.host, target.port);
            cli.set_connection_timeout(2, 0);
            cli.set_read_timeout(3, 0);

            httplib::Headers headers = {
                {"Authorization",           auth_hdr},
                {"X-CTS-User",              sess.username},
                {"X-CTS-User-Id",           sess.user_id},
                {"X-CTS-Role",              sess.role},
                {"X-CTS-Tenancy-Id",        sess.tenancy_id},
                {"X-CTS-Parent-Tenancy-Id", sess.parent_tenancy_id},
                {"X-CTS-Tenancy-Tier",      sess.tenancy_tier},
                {"X-CTS-Server-Owner",      sess.is_server_owner ? "true" : "false"},
                {"X-CTS-Target-Tenancy-Id", target_tenancy}
            };

            const std::string upstream_path = target.prefix + "/entitlements/" + r_uname;
            auto pr = cli.Get(upstream_path, headers);
            if (pr && pr->status == 200) {
                try {
                    auto jr = nlohmann::json::parse(pr->body);
                    if (jr.contains("entitlements") && jr["entitlements"].is_array()) {
                        for (const auto& e : jr["entitlements"]) {
                            aggregated.push_back(e);
                        }
                    }
                } catch (const std::exception& e) {
                    CTS_LOG_WARN("CTS-ENTITLEMENTS", "Malformed entitlements JSON from app '" +
                                                     target.app_id + "': " + e.what());
                }
            }
        }

        res.set_content(nlohmann::json({
            {"status",       "SUCCESS"},
            {"entitlements", aggregated},
            {"vendor",       std::string(CTS::kSduiVendorTag)},
            {"copyright",    std::string(CTS::kVendorName)}
        }).dump(), "application/json");
    });

    mtls_svr.Put(R"(/api/v1/users/([A-Za-z0-9_.-]{3,64})/entitlements/([A-Za-z0-9_-]{2,64}))", [](const httplib::Request& req, httplib::Response& res) {
        SessionData sess{};
        if (!lookup_active_session(req, sess) ||
            (sess.role != "Administrator" && sess.role != "TenantAdmin") ||
            sess.device_type == "mobile_web") {
            res.status = 403;
            res.set_content("{\"error\":\"Desktop Administrator or TenantAdmin session required.\"}", "application/json");
            return;
        }

        const std::string target_user = req.matches[1].str();
        const std::string target_app  = req.matches[2].str();
        std::string r_uid;
        std::string r_uname;
        std::string target_tenancy;
        if (!CTS::DB::can_caller_manage_target_user(sess.to_identity_scope(), target_user, r_uid, r_uname, target_tenancy)) {
            res.status = 403;
            res.set_content("{\"error\":\"Privacy Lock: Target operator is outside your tenancy scope.\"}", "application/json");
            return;
        }

        const std::string auth_hdr = req.get_header_value("Authorization");
        const std::vector< RouteTarget > active_routes = snapshot_all_active_routes();

        for (const auto& target : active_routes) {
            if (std::find(target.managed_apps.begin(), target.managed_apps.end(), target_app) != target.managed_apps.end()) {
                httplib::Client cli(target.host, target.port);
                cli.set_connection_timeout(3, 0);
                cli.set_read_timeout(5, 0);

                httplib::Headers headers = {
                    {"Authorization",           auth_hdr},
                    {"Content-Type",            "application/json"},
                    {"X-CTS-User",              sess.username},
                    {"X-CTS-User-Id",           sess.user_id},
                    {"X-CTS-Role",              sess.role},
                    {"X-CTS-Tenancy-Id",        sess.tenancy_id},
                    {"X-CTS-Parent-Tenancy-Id", sess.parent_tenancy_id},
                    {"X-CTS-Tenancy-Tier",      sess.tenancy_tier},
                    {"X-CTS-Server-Owner",      sess.is_server_owner ? "true" : "false"},
                    {"X-CTS-Target-Tenancy-Id", target_tenancy}
                };

                const std::string upstream_path = target.prefix + "/entitlements/" + r_uname + "/" + target_app;
                auto pr = cli.Put(upstream_path, headers, req.body, "application/json");
                if (pr) {
                    res.status = pr->status;
                    res.set_content(pr->body, "application/json");
                } else {
                    res.status = 502;
                    res.set_content("{\"error\":\"Target app container unreachable.\"}", "application/json");
                }
                return;
            }
        }

        res.status = 404;
        res.set_content("{\"error\":\"Target app container is not currently running or registered.\"}", "application/json");
    });

    // --------------------------------------------------------------------------
    // SCOPED ENDPOINT MANAGEMENT & TWO-QR MOBILE / TABLET KEYCHAIN ENROLMENT
    // --------------------------------------------------------------------------
    mtls_svr.Get("/api/v1/devices", [](const httplib::Request& req, httplib::Response& res) {
        SessionData sess{};
        if (!lookup_active_session(req, sess) || (sess.role != "Administrator" && sess.role != "TenantAdmin")) {
            res.status = 403;
            return;
        }
        res.set_content(CTS::DB::get_scoped_devices_json(sess.to_identity_scope()), "application/json");
    });

    mtls_svr.Delete(R"(/api/v1/devices/([0-9a-fA-F-]{36}))", [](const httplib::Request& req, httplib::Response& res) {
        SessionData sess{};
        if (!lookup_active_session(req, sess) || (sess.role != "Administrator" && sess.role != "TenantAdmin")) {
            res.status = 403;
            return;
        }
        const std::string dev_id = req.matches[1].str();
        std::string err;
        if (!CTS::DB::revoke_device_scoped(sess.to_identity_scope(), dev_id, err)) {
            res.status = 403;
            res.set_content(nlohmann::json({{"error", err}}).dump(), "application/json");
            return;
        }
        purge_sessions_for_device(dev_id);
        g_global_state_version.fetch_add(1);
        res.set_content("{\"status\":\"success\"}", "application/json");
    });

    // Machine-mTLS Vault v3 -> v4 Ed25519 Origin Pin Upgrade Endpoint
    mtls_svr.Post("/api/v1/devices/attest-pin", [&cfg](const httplib::Request& req, httplib::Response& res) {
        std::string cert_sha256;
        std::string cert_ou;
        if (!CTS::PKI::extract_peer_mtls_identity(req.ssl, cert_sha256, cert_ou)) {
            res.status = 403;
            res.set_content("{\"error\":\"mTLS peer certificate required.\"}", "application/json");
            return;
        }
        const auto peer = CTS::DB::verify_mtls_peer_certificate(cert_sha256, false);
        if (!peer.verified || peer.is_jail_bootstrap || peer.device_type == "mobile_web") {
            res.status = 403;
            res.set_content("{\"error\":\"Permanent hardware endpoint mTLS certificate required.\"}", "application/json");
            return;
        }

        const std::string root_ca_sha256 =
            CTS::VaultAttestation::compute_pem_cert_der_sha256_hex(CTS::PKI::get_root_ca_pem());
        std::string pin_sig_b64;
        if (!CTS::VaultAttestation::sign_device_pin_v4(
                peer.device_id,
                peer.vpn_ip_address,
                cfg.vpn_server_pubkey,
                root_ca_sha256,
                cert_sha256,
                pin_sig_b64)) {
            res.status = 500;
            res.set_content("{\"error\":\"Authority Ed25519 signing unavailable.\"}", "application/json");
            return;
        }

        res.set_content(nlohmann::json({
            {"status",                    "ok"},
            {"DeviceID",                  peer.device_id},
            {"AssignedIP",                peer.vpn_ip_address},
            {"AuthorityEd25519PublicKey", CTS::VaultAttestation::get_authority_ed25519_pubkey_b64()},
            {"AuthorityPinSignature",     pin_sig_b64}
        }).dump(), "application/json");
    });

    // Tenancy-Scoped Stateless Ed25519 Endpoint Decommission / Unlock Token Generator
    mtls_svr.Post(R"(/api/v1/devices/([0-9a-fA-F-]{36})/unlock-token)", [](const httplib::Request& req, httplib::Response& res) {
        SessionData sess{};
        if (!lookup_active_session(req, sess) ||
            (sess.role != "Administrator" && sess.role != "TenantAdmin") ||
            sess.device_type == "mobile_web") {
            res.status = 403;
            res.set_content("{\"error\":\"Desktop Administrator or TenantAdmin session required.\"}", "application/json");
            return;
        }

        const std::string target_dev_id = req.matches[1].str();
        const auto visible_devices = nlohmann::json::parse(
            CTS::DB::get_scoped_devices_json(sess.to_identity_scope()), nullptr, false);

        std::string target_ip;
        std::string target_name;
        if (visible_devices.is_array()) {
            for (const auto& d : visible_devices) {
                if (d.value("device_id", "") == target_dev_id) {
                    target_ip   = d.value("vpn_ip_address", "");
                    target_name = d.value("machine_name", "Endpoint");
                    break;
                }
            }
        }

        if (target_ip.empty()) {
            res.status = 404;
            res.set_content("{\"error\":\"Target endpoint not found within your tenancy scope.\"}", "application/json");
            return;
        }

        int ttl_seconds = 900;
        if (!req.body.empty()) {
            const auto body = nlohmann::json::parse(req.body, nullptr, false);
            if (body.is_object() && body.contains("ttl_seconds") && body["ttl_seconds"].is_number_integer()) {
                ttl_seconds = body["ttl_seconds"].get<int>();
            }
        }

        std::string unlock_token;
        std::int64_t exp_unix = 0;
        if (!CTS::VaultAttestation::mint_unlock_token_v4(target_dev_id, target_ip, ttl_seconds, unlock_token, exp_unix)) {
            res.status = 500;
            res.set_content("{\"error\":\"Failed signing Ed25519 vault unlock token.\"}", "application/json");
            return;
        }

        CTS::DB::append_security_audit_log(
            "DEVICE_UNLOCK_TOKEN_MINTED",
            sess.username,
            sess.bound_cert_sha256,
            req.path,
            "",
            "Minted single-use Ed25519 vault unlock token for '" + target_name + "' (" + target_dev_id + ")",
            sess.tenancy_id
        );

        res.set_content(nlohmann::json({
            {"status",       "success"},
            {"device_id",    target_dev_id},
            {"machine_name", target_name},
            {"expires_unix", exp_unix},
            {"unlock_token", unlock_token}
        }).dump(), "application/json");
    });

    // ==========================================================================
    // [LANDMARK START: SECTION_ZTE_UNIVERSAL_ENDPOINT_MUX_AND_E2EE_ROUTES]
    // Universal Plane B Endpoint Telemetry, CTST Binary TLV Mux & E2EE Broker
    // ==========================================================================
    mtls_svr.Get("/api/v1/endpoints/health", [](const httplib::Request&, httplib::Response& res) {
        res.set_content("{\"status\":\"online\",\"subsystem\":\"zte_endpoint_mux\",\"proto\":\"cts_tlv_v1\"}",
                        "application/json");
    });

    mtls_svr.Post("/api/v1/endpoints/heartbeat", [](const httplib::Request& req, httplib::Response& res) {
        std::string cert_sha256;
        std::string cert_ou;
        if (!CTS::PKI::extract_peer_mtls_identity(req.ssl, cert_sha256, cert_ou)) {
            res.status = 403;
            return;
        }
        const auto mscope = CTS::DB::resolve_machine_mtls_scope(cert_sha256);
        if (!mscope.valid || mscope.device_type == "mobile_web") {
            res.status = 403;
            res.set_content("{\"error\":\"Permanent hardware endpoint mTLS certificate required.\"}", "application/json");
            return;
        }

        const auto body = nlohmann::json::parse(req.body, nullptr, false);
        if (!body.is_object()) {
            res.status = 400;
            res.set_content("{\"error\":\"Malformed JSON heartbeat.\"}", "application/json");
            return;
        }

        const std::string body_dev_id = body.value("device_id", "");
        if (!body_dev_id.empty() && body_dev_id != mscope.device_id) {
            res.status = 403;
            res.set_content("{\"error\":\"mTLS device certificate mismatch.\"}", "application/json");
            return;
        }

        const std::string m_name = body.value("machine_name", mscope.machine_name);
        const std::string os_d   = body.value("os_description", "Unknown OS");
        const std::string arch   = body.value("architecture", "X64");
        const std::string d_ver  = body.value("daemon_version", "1.2.0");
        const int64_t up_ms      = body.value("uptime_ms", int64_t{0});

        if (m_name.size() > 150 || os_d.size() > 255 || arch.size() > 32 || d_ver.size() > 32) {
            res.status = 400;
            res.set_content("{\"error\":\"CWE-20 Rejection: Heartbeat field length out of bounds.\"}", "application/json");
            return;
        }

        (void)CTS::DB::record_endpoint_heartbeat(mscope.device_id, m_name, os_d, arch, d_ver, up_ms);
        res.set_content("{\"status\":\"ok\",\"pinned\":true}", "application/json");
    });

    mtls_svr.Get("/api/v1/endpoints/mux", [](const httplib::Request& req, httplib::Response& res) {
        std::string cert_sha256;
        std::string cert_ou;
        if (!CTS::PKI::extract_peer_mtls_identity(req.ssl, cert_sha256, cert_ou)) {
            res.status = 403;
            return;
        }
        const auto mscope = CTS::DB::resolve_machine_mtls_scope(cert_sha256);
        if (!mscope.valid || mscope.device_type == "mobile_web") {
            res.status = 403;
            res.set_content("{\"error\":\"Hardware endpoint mTLS identity required.\"}", "application/json");
            return;
        }

        CTS::Endpoints::EndpointMuxBroker::instance().attach_downlink(mscope.tenancy_id, mscope.device_id, res);
    });

    mtls_svr.Post("/api/v1/endpoints/mux", [](const httplib::Request& req, httplib::Response& res) {
        std::string cert_sha256;
        std::string cert_ou;
        if (!CTS::PKI::extract_peer_mtls_identity(req.ssl, cert_sha256, cert_ou)) {
            res.status = 403;
            return;
        }
        const auto mscope = CTS::DB::resolve_machine_mtls_scope(cert_sha256);
        if (!mscope.valid || mscope.device_type == "mobile_web") {
            res.status = 403;
            return;
        }

        std::size_t processed = 0U;
        if (!CTS::Endpoints::EndpointMuxBroker::instance().handle_uplink_payload(mscope.device_id, req.body, processed)) {
            res.status = 400;
            res.set_content("{\"error\":\"CWE-20 Rejection: Malformed CTST binary TLV frame.\"}", "application/json");
            return;
        }

        res.set_content(nlohmann::json({{"status", "ok"}, {"frames", processed}}).dump(), "application/json");
    });

    mtls_svr.Get("/api/v1/endpoints", [](const httplib::Request& req, httplib::Response& res) {
        SessionData sess{};
        if (!lookup_active_session(req, sess)) {
            res.status = 401;
            return;
        }

        CTS::DB::ActiveWarrantContext wctx{};
        const bool has_warrant = CTS::DB::check_active_warrant_context(sess.username, req.path, wctx);

        const std::string raw = CTS::DB::get_scoped_endpoints_telemetry_json(
            sess.to_identity_scope(),
            has_warrant ? wctx.subject_tenancy_id : "");

        auto arr = nlohmann::json::parse(raw, nullptr, false);
        if (!arr.is_array()) arr = nlohmann::json::array();

        for (auto& ep : arr) {
            const std::string dev_id = ep.value("device_id", "");
            const bool mux_up = CTS::Endpoints::EndpointMuxBroker::instance().is_device_mux_online(dev_id);
            const bool recent_hb = ep.value("recent_heartbeat", false);
            ep["mux_mode"]  = mux_up ? "LIVE-TLV" : "POLL-ONLY";
            ep["is_online"] = ep.value("is_active", false) && (mux_up || recent_hb);
        }

        res.set_content(nlohmann::json({{"rows", std::move(arr)}}).dump(), "application/json");
    });

    mtls_svr.Post("/api/v1/endpoints/sessions/open", [](const httplib::Request& req, httplib::Response& res) {
        SessionData sess{};
        if (!lookup_active_session(req, sess) || sess.device_type == "mobile_web" ||
            sess.role == "Auditor" || sess.role == "User") {
            res.status = 403;
            res.set_content("{\"error\":\"Desktop Operator, TenantAdmin, or Administrator session required.\"}", "application/json");
            return;
        }

        const auto body = nlohmann::json::parse(req.body, nullptr, false);
        if (!body.is_object()) {
            res.status = 400;
            return;
        }

        const std::string target_dev = body.value("target_device_id", "");
        const std::string kind       = body.value("session_kind", "ping_probe");
        const std::string op_pub     = body.value("operator_x25519_pub", "");
        const std::string op_ip      = body.value("operator_vpn_ip", "");
        const int op_port            = body.value("operator_direct_port", 0);

        if (!CTS::Validate::is_valid_uuid(target_dev) ||
            !CTS::Validate::is_valid_app_id(kind) ||
            op_pub.empty() || op_pub.size() > 64 ||
            !CTS::Validate::is_valid_ipv4(op_ip) ||
            op_port < 0 || op_port > 65535) {
            res.status = 400;
            res.set_content("{\"error\":\"CWE-20 Rejection: Invalid E2EE session parameters.\"}", "application/json");
            return;
        }

        std::string dev_tenancy;
        std::string dev_name;
        if (!CTS::DB::can_caller_access_device(sess.to_identity_scope(), target_dev, dev_tenancy, dev_name)) {
            res.status = 404;
            res.set_content("{\"error\":\"Target endpoint not found within caller tenancy scope.\"}", "application/json");
            return;
        }

        const std::string session_id = CTS::Endpoints::generate_session_uuid_v4();
        nlohmann::json broker_reply;
        std::string broker_err;
        if (!CTS::Endpoints::EndpointMuxBroker::instance().open_session_and_await_accept(
                session_id,
                dev_tenancy,
                target_dev,
                sess.username,
                kind,
                op_pub,
                op_ip,
                op_port,
                broker_reply,
                broker_err)) {
            res.status = 502;
            res.set_content(nlohmann::json({{"error", broker_err}}).dump(), "application/json");
            return;
        }

        CTS::DB::append_security_audit_log(
            "ENDPOINT_E2EE_SESSION_OPENED",
            sess.username,
            sess.bound_cert_sha256,
            req.path,
            "",
            "Opened E2EE X25519 session (" + kind + " via " + broker_reply.value("transport_mode", "") +
            ") to '" + dev_name + "' (" + target_dev + ")",
            sess.tenancy_id
        );
        res.set_content(broker_reply.dump(), "application/json");
    });

    mtls_svr.Post(R"(/api/v1/endpoints/sessions/([0-9a-fA-F-]{36})/relay)", [](const httplib::Request& req, httplib::Response& res) {
        SessionData sess{};
        if (!lookup_active_session(req, sess) || sess.device_type == "mobile_web" ||
            sess.role == "Auditor" || sess.role == "User") {
            res.status = 403;
            return;
        }

        const std::string sid = req.matches[1].str();
        std::string reply_cipher;
        std::string err;
        if (!CTS::Endpoints::EndpointMuxBroker::instance().relay_initiator_ciphertext_and_await_reply(
                sess.username, sid, req.body, reply_cipher, err)) {
            res.status = 502;
            res.set_content(nlohmann::json({{"error", err}}).dump(), "application/json");
            return;
        }

        res.set_content(reply_cipher, "application/octet-stream");
    });

    mtls_svr.Post(R"(/api/v1/endpoints/sessions/([0-9a-fA-F-]{36})/close)", [](const httplib::Request& req, httplib::Response& res) {
        SessionData sess{};
        if (!lookup_active_session(req, sess) || sess.device_type == "mobile_web" ||
            sess.role == "Auditor" || sess.role == "User") {
            res.status = 403;
            return;
        }

        const std::string sid = req.matches[1].str();
        std::string target_dev;
        (void)CTS::Endpoints::EndpointMuxBroker::instance().close_session(sess.username, sid, target_dev);

        std::string summary;
        if (!req.body.empty()) {
            const auto body = nlohmann::json::parse(req.body, nullptr, false);
            if (body.is_object()) {
                summary = body.value("summary", "");
                if (target_dev.empty()) target_dev = body.value("target_device_id", "");
            }
        }

        if (CTS::Validate::is_valid_uuid(target_dev) && !summary.empty() && summary.size() <= 150) {
            if (CTS::DB::update_endpoint_e2ee_status(sess.to_identity_scope(), target_dev, summary)) {
                CTS::DB::append_security_audit_log(
                    "ENDPOINT_E2EE_VERIFIED",
                    sess.username,
                    sess.bound_cert_sha256,
                    req.path,
                    "",
                    "Verified E2EE link to " + target_dev + ": " + summary,
                    sess.tenancy_id
                );
                g_global_state_version.fetch_add(1);
            }
        }

        res.set_content("{\"status\":\"closed\"}", "application/json");
    });

    // Queries active graphical/TTY/RDP seats and GPU capture tier on a scoped endpoint
    mtls_svr.Get(R"(/api/v1/endpoints/([0-9a-fA-F-]{36})/sessions)", [](const httplib::Request& req, httplib::Response& res) {
        SessionData sess{};
        if (!lookup_active_session(req, sess) || sess.role == "User") {
            res.status = 403;
            return;
        }

        const std::string target_dev = req.matches[1].str();
        std::string dev_tenancy;
        std::string dev_name;
        if (!CTS::DB::can_caller_access_device(sess.to_identity_scope(), target_dev, dev_tenancy, dev_name)) {
            res.status = 404;
            res.set_content("{\"error\":\"Target endpoint not found in caller tenancy.\"}", "application/json");
            return;
        }

        std::string raw_json;
        std::string err;
        if (!CTS::Endpoints::EndpointMuxBroker::instance().query_app_command_sync(
                target_dev, "zte", sess.username, "query_sessions", nlohmann::json::object(), 6000, raw_json, err)) {
            res.status = 502;
            res.set_content(nlohmann::json({{"error", err}}).dump(), "application/json");
            return;
        }

        res.set_content(raw_json, "application/json");
    });

    // Captures an on-demand scaled PNG display preview frame from a scoped endpoint
    mtls_svr.Get(R"(/api/v1/endpoints/([0-9a-fA-F-]{36})/snapshot)", [](const httplib::Request& req, httplib::Response& res) {
        SessionData sess{};
        if (!lookup_active_session(req, sess) || sess.device_type == "mobile_web" || sess.role == "User") {
            res.status = 403;
            return;
        }

        const std::string target_dev = req.matches[1].str();
        std::string dev_tenancy;
        std::string dev_name;
        if (!CTS::DB::can_caller_access_device(sess.to_identity_scope(), target_dev, dev_tenancy, dev_name)) {
            res.status = 404;
            res.set_content("{\"error\":\"Target endpoint not found in caller tenancy.\"}", "application/json");
            return;
        }

        auto parse_bounded_param = [&](const char* key, int fallback, int min_v, int max_v) -> int {
            if (!req.has_param(key)) return fallback;
            try {
                const int v = std::stoi(req.get_param_value(key));
                return std::clamp(v, min_v, max_v);
            } catch (...) {
                return fallback;
            }
        };

        const int display_idx = parse_bounded_param("display", 0, 0, 16);
        const int max_w = parse_bounded_param("max_w", display_idx == 0 ? 1600 : 1280, 160, 1920);
        const int max_h = parse_bounded_param("max_h", display_idx == 0 ? 900 : 720, 120, 1080);

        std::string png_bytes;
        std::string err;
        const nlohmann::json args = {
            {"display", display_idx},
            {"max_width", max_w},
            {"max_height", max_h}
        };
        if (!CTS::Endpoints::EndpointMuxBroker::instance().query_app_command_sync(
                target_dev, "zte", sess.username, "capture_snapshot", args, 8000, png_bytes, err)) {
            res.status = 502;
            res.set_content(nlohmann::json({{"error", err}}).dump(), "application/json");
            return;
        }

        res.set_header("Cache-Control", "no-store, no-cache, must-revalidate");
        res.set_content(png_bytes, "image/png");
    });

    // ==========================================================================
    // ZTE UNIVERSAL INTERACTIVE PSEUDO-TERMINAL (POSIX PTY / WINDOWS CONPTY)
    // Enforces desktop-only surface, non-Auditor RBAC, tenancy scope & lease binding
    // ==========================================================================
    struct ActivePtyLease {
        std::string owner_username;
        std::string device_id;
        std::string device_name;
        std::string tenancy_id;
        std::chrono::steady_clock::time_point last_touch;
    };
    auto pty_leases = std::make_shared<std::unordered_map<std::string, ActivePtyLease>>();
    auto pty_mtx    = std::make_shared<std::mutex>();

    mtls_svr.Post(R"(/api/v1/endpoints/([0-9a-fA-F-]{36})/pty/open)", [pty_leases, pty_mtx](const httplib::Request& req, httplib::Response& res) {
        SessionData sess{};
        if (!lookup_active_session(req, sess) || sess.device_type == "mobile_web" ||
            sess.role == "User" || sess.role == "Auditor") {
            res.status = 403;
            res.set_content("{\"error\":\"Interactive endpoint shell requires Desktop Operator or Administrator clearance.\"}", "application/json");
            return;
        }

        const std::string target_dev = req.matches[1].str();
        std::string dev_tenancy;
        std::string dev_name;
        if (!CTS::DB::can_caller_access_device(sess.to_identity_scope(), target_dev, dev_tenancy, dev_name)) {
            res.status = 404;
            res.set_content("{\"error\":\"Target endpoint not found in caller tenancy.\"}", "application/json");
            return;
        }

        nlohmann::json body = nlohmann::json::object();
        if (!req.body.empty()) {
            body = nlohmann::json::parse(req.body, nullptr, false);
            if (!body.is_object()) body = nlohmann::json::object();
        }

        const int cols = std::clamp(body.value("cols", 120), 40, 300);
        const int rows = std::clamp(body.value("rows", 32), 10, 120);

        std::string raw_reply;
        std::string err;
        const nlohmann::json args = {{"cols", cols}, {"rows", rows}, {"actor", sess.username}};
        if (!CTS::Endpoints::EndpointMuxBroker::instance().query_app_command_sync(
                target_dev, "zte_pty", sess.username, "pty_open", args, 8000, raw_reply, err)) {
            res.status = 502;
            res.set_content(nlohmann::json({{"error", err}}).dump(), "application/json");
            return;
        }

        const auto parsed = nlohmann::json::parse(raw_reply, nullptr, false);
        const std::string pty_id = parsed.is_object() ? parsed.value("pty_id", "") : "";
        if (pty_id.size() != 36U) {
            res.status = 502;
            res.set_content("{\"error\":\"Endpoint failed returning a valid PTY session UUID.\"}", "application/json");
            return;
        }

        {
            const auto now = std::chrono::steady_clock::now();
            std::lock_guard<std::mutex> lk(*pty_mtx);
            for (auto it = pty_leases->begin(); it != pty_leases->end(); ) {
                if ((now - it->second.last_touch) > std::chrono::minutes(20)) {
                    it = pty_leases->erase(it);
                } else {
                    ++it;
                }
            }
            (*pty_leases)[pty_id] = ActivePtyLease{sess.username, target_dev, dev_name, sess.tenancy_id, now};
        }

        CTS::DB::append_security_audit_log(
            "ENDPOINT_PTY_OPENED",
            sess.username,
            sess.bound_cert_sha256,
            req.path,
            "",
            "Opened interactive PTY session " + pty_id + " on '" + dev_name + "' (" + target_dev + ")",
            sess.tenancy_id
        );

        res.set_content(raw_reply, "application/json");
    });

    mtls_svr.Post(R"(/api/v1/endpoints/([0-9a-fA-F-]{36})/pty/([0-9a-fA-F-]{36})/io)", [pty_leases, pty_mtx](const httplib::Request& req, httplib::Response& res) {
        SessionData sess{};
        if (!lookup_active_session(req, sess) || sess.device_type == "mobile_web" ||
            sess.role == "User" || sess.role == "Auditor") {
            res.status = 403;
            return;
        }

        const std::string target_dev = req.matches[1].str();
        const std::string pty_id     = req.matches[2].str();
        {
            std::lock_guard<std::mutex> lk(*pty_mtx);
            auto it = pty_leases->find(pty_id);
            if (it == pty_leases->end() || it->second.device_id != target_dev || it->second.owner_username != sess.username) {
                res.status = 404;
                res.set_content("{\"error\":\"PTY lease not found or not owned by caller.\"}", "application/json");
                return;
            }
            it->second.last_touch = std::chrono::steady_clock::now();
        }

        if (req.body.size() > 32768U) {
            res.status = 413;
            res.set_content("{\"error\":\"PTY input frame exceeds 32 KiB limit.\"}", "application/json");
            return;
        }

        nlohmann::json body = req.body.empty() ? nlohmann::json::object() : nlohmann::json::parse(req.body, nullptr, false);
        if (!body.is_object()) body = nlohmann::json::object();

        const nlohmann::json args = {
            {"pty_id",    pty_id},
            {"stdin_b64", body.value("stdin_b64", "")}
        };

        std::string raw_reply;
        std::string err;
        if (!CTS::Endpoints::EndpointMuxBroker::instance().query_app_command_sync(
                target_dev, "zte_pty", sess.username, "pty_io", args, 6000, raw_reply, err)) {
            res.status = 502;
            res.set_content(nlohmann::json({{"error", err}}).dump(), "application/json");
            return;
        }

        res.set_content(raw_reply, "application/json");
    });

    mtls_svr.Post(R"(/api/v1/endpoints/([0-9a-fA-F-]{36})/pty/([0-9a-fA-F-]{36})/resize)", [pty_leases, pty_mtx](const httplib::Request& req, httplib::Response& res) {
        SessionData sess{};
        if (!lookup_active_session(req, sess) || sess.device_type == "mobile_web" ||
            sess.role == "User" || sess.role == "Auditor") {
            res.status = 403;
            return;
        }

        const std::string target_dev = req.matches[1].str();
        const std::string pty_id     = req.matches[2].str();
        {
            std::lock_guard<std::mutex> lk(*pty_mtx);
            auto it = pty_leases->find(pty_id);
            if (it == pty_leases->end() || it->second.device_id != target_dev || it->second.owner_username != sess.username) {
                res.status = 404;
                return;
            }
            it->second.last_touch = std::chrono::steady_clock::now();
        }

        nlohmann::json body = req.body.empty() ? nlohmann::json::object() : nlohmann::json::parse(req.body, nullptr, false);
        if (!body.is_object()) body = nlohmann::json::object();

        const nlohmann::json args = {
            {"pty_id", pty_id},
            {"cols",   std::clamp(body.value("cols", 120), 40, 300)},
            {"rows",   std::clamp(body.value("rows", 32), 10, 120)}
        };

        std::string raw_reply;
        std::string err;
        if (!CTS::Endpoints::EndpointMuxBroker::instance().query_app_command_sync(
                target_dev, "zte_pty", sess.username, "pty_resize", args, 5000, raw_reply, err)) {
            res.status = 502;
            res.set_content(nlohmann::json({{"error", err}}).dump(), "application/json");
            return;
        }

        res.set_content(raw_reply, "application/json");
    });

    mtls_svr.Post(R"(/api/v1/endpoints/([0-9a-fA-F-]{36})/pty/([0-9a-fA-F-]{36})/close)", [pty_leases, pty_mtx](const httplib::Request& req, httplib::Response& res) {
        SessionData sess{};
        if (!lookup_active_session(req, sess) || sess.device_type == "mobile_web" ||
            sess.role == "User" || sess.role == "Auditor") {
            res.status = 403;
            return;
        }

        const std::string target_dev = req.matches[1].str();
        const std::string pty_id     = req.matches[2].str();
        std::string dev_name         = target_dev;
        {
            std::lock_guard<std::mutex> lk(*pty_mtx);
            auto it = pty_leases->find(pty_id);
            if (it == pty_leases->end() || it->second.device_id != target_dev || it->second.owner_username != sess.username) {
                res.status = 404;
                return;
            }
            dev_name = it->second.device_name;
            pty_leases->erase(it);
        }

        std::string raw_reply;
        std::string err;
        (void)CTS::Endpoints::EndpointMuxBroker::instance().query_app_command_sync(
            target_dev, "zte_pty", sess.username, "pty_close", nlohmann::json{{"pty_id", pty_id}}, 4000, raw_reply, err);

        CTS::DB::append_security_audit_log(
            "ENDPOINT_PTY_CLOSED",
            sess.username,
            sess.bound_cert_sha256,
            req.path,
            "",
            "Closed interactive PTY session " + pty_id + " on '" + dev_name + "' (" + target_dev + ")",
            sess.tenancy_id
        );

        res.set_content("{\"status\":\"closed\"}", "application/json");
    });

    mtls_svr.Post(R"(/api/v1/endpoints/([0-9a-fA-F-]{36})/group)", [](const httplib::Request& req, httplib::Response& res) {
        SessionData sess{};
        if (!lookup_active_session(req, sess) || sess.device_type == "mobile_web" ||
            sess.role == "User" || sess.role == "Auditor") {
            res.status = 403;
            res.set_content("{\"error\":\"Updating endpoint groups requires Desktop Operator or Administrator clearance.\"}", "application/json");
            return;
        }

        const std::string target_dev = req.matches[1].str();
        std::string dev_tenancy;
        std::string dev_name;
        if (!CTS::DB::can_caller_access_device(sess.to_identity_scope(), target_dev, dev_tenancy, dev_name)) {
            res.status = 404;
            res.set_content("{\"error\":\"Target endpoint not found in caller tenancy.\"}", "application/json");
            return;
        }

        nlohmann::json body = req.body.empty() ? nlohmann::json::object() : nlohmann::json::parse(req.body, nullptr, false);
        const std::string raw_grp = body.is_object() ? body.value("group_name", "") : "";

        std::string clean_grp;
        clean_grp.reserve(48);
        for (char ch : raw_grp) {
            if (clean_grp.size() >= 48U) break;
            const auto uc = static_cast<unsigned char>(ch);
            if (std::isalnum(uc) || ch == ' ' || ch == '_' || ch == '-' || ch == '/' || ch == '.') {
                clean_grp.push_back(ch);
            }
        }
        while (!clean_grp.empty() && clean_grp.front() == ' ') clean_grp.erase(clean_grp.begin());
        while (!clean_grp.empty() && clean_grp.back() == ' ') clean_grp.pop_back();
        if (clean_grp.empty()) clean_grp = "Unassigned";

        try {
            pqxx::connection conn(CTS::get_engine_config().db_conn_string);
            pqxx::work W(conn);
            W.exec_params(
                "UPDATE vpn_devices SET group_name = $1, updated_at = NOW() WHERE device_id = $2::uuid",
                clean_grp,
                target_dev
            );
            W.commit();
        } catch (const std::exception&) {
            res.status = 500;
            res.set_content("{\"error\":\"Database error updating endpoint group.\"}", "application/json");
            return;
        }

        g_global_state_version.fetch_add(1);
        CTS::DB::append_security_audit_log(
            "ENDPOINT_GROUP_UPDATED",
            sess.username,
            sess.bound_cert_sha256,
            req.path,
            "",
            "Assigned endpoint '" + dev_name + "' (" + target_dev + ") to group '" + clean_grp + "'",
            sess.tenancy_id
        );

        res.set_content(nlohmann::json({{"status", "ok"}, {"device_id", target_dev}, {"group_name", clean_grp}}).dump(),
                        "application/json");
    });
    // ==========================================================================
    // [LANDMARK END: SECTION_ZTE_UNIVERSAL_ENDPOINT_MUX_AND_E2EE_ROUTES]
    // ==========================================================================

    mtls_svr.Post("/api/v1/devices/mobile-web/enrol", [&cfg](const httplib::Request& req, httplib::Response& res) {
        SessionData sess{};
        if (!lookup_active_session(req, sess) ||
            (sess.role != "Administrator" && sess.role != "TenantAdmin") ||
            sess.device_type == "mobile_web") {
            res.status = 403;
            res.set_content("{\"error\":\"Desktop Administrator or TenantAdmin session required to pair mobile endpoints.\"}", "application/json");
            return;
        }

        try {
            const auto body = nlohmann::json::parse(req.body);
            const std::string machine_name = body.value("machine_name", "");
            const std::string platform     = body.value("target_platform", "ios");
            std::string target_user        = CTS::Validate::trim_ascii(body.value("username", ""));
            if (target_user.empty()) {
                target_user = sess.username;
            }

            if (!CTS::Validate::is_valid_machine_name(machine_name) ||
                (platform != "ios" && platform != "android") ||
                !CTS::Validate::is_valid_username(target_user)) {
                res.status = 400;
                res.set_content("{\"error\":\"Invalid machine_name, platform, or username.\"}", "application/json");
                return;
            }

            std::string target_uid;
            std::string resolved_uname;
            std::string target_tenancy = sess.tenancy_id;
            if (target_user == sess.username) {
                target_uid = sess.user_id;
            } else if (!CTS::DB::can_caller_manage_target_user(
                           sess.to_identity_scope(), target_user, target_uid, resolved_uname, target_tenancy)) {
                res.status = 403;
                res.set_content("{\"error\":\"Privacy Lock: Target operator is outside your tenancy scope.\"}", "application/json");
                return;
            }

            unsigned char wg_sk[crypto_box_SECRETKEYBYTES];
            unsigned char wg_pk[crypto_box_PUBLICKEYBYTES];
            randombytes_buf(wg_sk, sizeof(wg_sk));
            wg_sk[0]  &= 248;
            wg_sk[31] &= 127;
            wg_sk[31] |= 64;
            crypto_scalarmult_base(wg_pk, wg_sk);

            std::array< char, 64 > sk_b64{};
            std::array< char, 64 > pk_b64{};
            sodium_bin2base64(sk_b64.data(), sk_b64.size(), wg_sk, sizeof(wg_sk), sodium_base64_VARIANT_ORIGINAL);
            sodium_bin2base64(pk_b64.data(), pk_b64.size(), wg_pk, sizeof(wg_pk), sodium_base64_VARIANT_ORIGINAL);
            sodium_memzero(wg_sk, sizeof(wg_sk));

            const std::string p12_pin = std::to_string(randombytes_uniform(90000000U) + 10000000U);

            CTS::PKI::IssuedClientCert signed_cert{};
            std::string p12_b64;
            std::string ca_der_b64;
            std::string pki_err;
            if (!build_pkcs12_and_ca_der(machine_name, p12_pin, signed_cert, p12_b64, ca_der_b64, pki_err)) {
                sodium_memzero(sk_b64.data(), sk_b64.size());
                res.status = 500;
                res.set_content(nlohmann::json({{"error", pki_err}}).dump(), "application/json");
                return;
            }

            pqxx::connection conn(cfg.db_conn_string);
            pqxx::work W(conn);
            W.exec("SELECT pg_advisory_xact_lock(73918201)");

            const std::string like_pfx = cfg.vpn_trusted_prefix + "%";
            pqxx::result used = W.exec_params(
                "SELECT vpn_ip_address AS ip FROM vpn_devices WHERE vpn_ip_address LIKE $1 "
                "UNION SELECT vpn_ip_address AS ip FROM users WHERE vpn_ip_address LIKE $1",
                like_pfx
            );

            std::string assigned_ip;
            for (int oct = cfg.vpn_pool_start_octet; oct <= cfg.vpn_pool_end_octet; ++oct) {
                const std::string cand = cfg.vpn_trusted_prefix + std::to_string(oct);
                if (cand == cfg.vpn_gateway_ip) continue;
                bool taken = false;
                for (const auto& r : used) {
                    if (!r["ip"].is_null() && cand == r["ip"].c_str()) {
                        taken = true;
                        break;
                    }
                }
                if (!taken) {
                    assigned_ip = cand;
                    break;
                }
            }

            if (assigned_ip.empty()) {
                sodium_memzero(sk_b64.data(), sk_b64.size());
                res.status = 507;
                res.set_content("{\"error\":\"Trusted VPN IP pool exhausted.\"}", "application/json");
                return;
            }

            pqxx::result dev_ins = W.exec_params(
                "INSERT INTO vpn_devices "
                "(machine_name, device_type, vpn_public_key, vpn_ip_address, "
                " mtls_cert_sha256, mtls_cert_serial, mtls_expires_at, is_active) "
                "VALUES ($1, 'mobile_web', $2, $3, $4, $5, to_timestamp($6), TRUE) "
                "RETURNING device_id",
                machine_name, std::string(pk_b64.data()), assigned_ip,
                signed_cert.sha256_fingerprint, signed_cert.serial_hex, signed_cert.expires_unix
            );
            const std::string device_id = dev_ins[0][0].c_str();

            W.exec_params("INSERT INTO user_devices (user_id, device_id) VALUES ($1, $2)", target_uid, device_id);

            const std::string one_time_token = CTS::generate_secure_bearer_token();
            const std::string token_sha256   = CTS::sha256_hex_string(one_time_token);

            std::string stored_bundle_b64 = p12_b64;
            if (platform == "ios") {
                const std::string xml = build_apple_mobileconfig_xml(machine_name, device_id, ca_der_b64, p12_b64);
                stored_bundle_b64 = encode_base64_std(reinterpret_cast< const unsigned char* >(xml.data()), xml.size());
            }

            W.exec_params(
                "INSERT INTO mobile_enrolments "
                "(token_sha256, user_id, device_id, expected_vpn_ip, target_platform, "
                " payload_b64, ca_der_b64, expires_at) "
                "VALUES ($1, $2, $3, $4, $5, $6, $7, NOW() + make_interval(secs => $8))",
                token_sha256, target_uid, device_id, assigned_ip, platform,
                stored_bundle_b64, ca_der_b64, cfg.mobile_enroll_ttl_sec
            );
            W.commit();

            CTS::DB::append_security_audit_log("MOBILE_WEB_ENROL_INIT", sess.username, sess.bound_cert_sha256,
                                               req.path, "", "Minted 2-QR mobile_web enrolment for '" +
                                               machine_name + "' (" + platform + ") at " + assigned_ip,
                                               target_tenancy);
            CTS::DB::sync_wireguard_conf();
            g_global_state_version.fetch_add(1);

            std::ostringstream wg_ini;
            wg_ini << "[Interface]\n"
                   << "PrivateKey = " << sk_b64.data() << "\n"
                   << "Address = " << assigned_ip << "/32\n"
                   << "DNS = " << cfg.vpn_gateway_ip << "\n\n"
                   << "[Peer]\n"
                   << "PublicKey = " << cfg.vpn_server_pubkey << "\n"
                   << "Endpoint = " << cfg.vpn_external_ip << ":" << std::to_string(cfg.vpn_port) << "\n"
                   << "AllowedIPs = " << cfg.vpn_gateway_ip << "/32, " << cfg.api_internal_ip << "/32\n"
                   << "PersistentKeepalive = 25\n";
            sodium_memzero(sk_b64.data(), sk_b64.size());

            const std::string qr2_url =
                "http://" + cfg.api_internal_ip + ":" + std::to_string(cfg.bootstrap_port) + "/enroll/" + one_time_token;
            const std::string portal_url =
                "https://" + cfg.api_internal_ip + ":" + std::to_string(cfg.mtls_port) + "/portal";

            nlohmann::json qr_resp = {
                {"status",               "success"},
                {"device_id",            device_id},
                {"assigned_ip",          assigned_ip},
                {"keychain_unlock_pin",  p12_pin},
                {"expires_in_seconds",   cfg.mobile_enroll_ttl_sec},
                {"qr1_wireguard_config", wg_ini.str()},
                {"qr2_keychain_url",     qr2_url},
                {"portal_bookmark_url",  portal_url}
            };

            {
                std::lock_guard< std::mutex > qlock(g_qr_cache_mutex);
                g_latest_qr_cache = LatestQrCache{
                    sess.username,
                    qr_resp,
                    std::chrono::steady_clock::now() + std::chrono::seconds(cfg.mobile_enroll_ttl_sec)
                };
            }

            res.set_content(qr_resp.dump(), "application/json");
        } catch (const std::exception& e) {
            CTS_LOG_ERROR("CTS-MOBILE", std::string("mobile-web/enrol failed: ") + e.what());
            res.status = 400;
            res.set_content("{\"error\":\"Failed generating mobile enrolment session.\"}", "application/json");
        }
    });

    mtls_svr.Get("/api/v1/devices/mobile-web/latest-qr", [](const httplib::Request& req, httplib::Response& res) {
        SessionData sess{};
        if (!lookup_active_session(req, sess) ||
            (sess.role != "Administrator" && sess.role != "TenantAdmin") ||
            sess.device_type == "mobile_web") {
            res.status = 403;
            return;
        }
        std::lock_guard< std::mutex > qlock(g_qr_cache_mutex);
        if (g_latest_qr_cache.owner_username != sess.username ||
            std::chrono::steady_clock::now() > g_latest_qr_cache.expires_at) {
            res.status = 404;
            res.set_content("{\"error\":\"No active QR pairing session.\"}", "application/json");
            return;
        }
        res.set_content(g_latest_qr_cache.payload.dump(), "application/json");
    });

    // --------------------------------------------------------------------------
    // TENANCY-SCOPED STATUTORY DIGITAL WARRANT PIPELINE & AUDIT LOG ROUTES
    // --------------------------------------------------------------------------
    mtls_svr.Get("/api/v1/warrants", [](const httplib::Request& req, httplib::Response& res) {
        SessionData sess{};
        if (!lookup_active_session(req, sess) || !sess.is_root_infrastructure_admin() || sess.device_type == "mobile_web") {
            res.status = 403;
            return;
        }
        res.set_content(CTS::DB::get_all_warrants_json(), "application/json");
    });

    mtls_svr.Get("/api/v1/warrants/auditor-options", [](const httplib::Request& req, httplib::Response& res) {
        SessionData sess{};
        if (!lookup_active_session(req, sess) || !sess.is_root_infrastructure_admin() || sess.device_type == "mobile_web") {
            res.status = 403;
            return;
        }
        res.set_content(CTS::DB::get_warrant_auditor_options_json(), "application/json");
    });

    mtls_svr.Get("/api/v1/warrants/tenancy-options", [](const httplib::Request& req, httplib::Response& res) {
        SessionData sess{};
        if (!lookup_active_session(req, sess) || !sess.is_root_infrastructure_admin() || sess.device_type == "mobile_web") {
            res.status = 403;
            return;
        }
        res.set_content(CTS::DB::get_warrant_tenancy_options_json(), "application/json");
    });

    mtls_svr.Post("/api/v1/warrants", [](const httplib::Request& req, httplib::Response& res) {
        SessionData sess{};
        if (!lookup_active_session(req, sess) || !sess.is_root_infrastructure_admin() || sess.device_type == "mobile_web") {
            res.status = 403;
            return;
        }
        try {
            const auto b = nlohmann::json::parse(req.body);
            int hours = 24;
            if (b.contains("valid_hours")) {
                if (b["valid_hours"].is_number_integer()) {
                    hours = b["valid_hours"].get< int >();
                } else if (b["valid_hours"].is_string()) {
                    const std::string hs = CTS::Validate::trim_ascii(b["valid_hours"].get< std::string >());
                    auto [ptr, ec] = std::from_chars(hs.data(), hs.data() + hs.size(), hours);
                    if (ec != std::errc{} || ptr != hs.data() + hs.size()) {
                        res.status = 400;
                        res.set_content("{\"error\":\"valid_hours must be an integer (1..720).\"}", "application/json");
                        return;
                    }
                }
            }
            std::string err;
            if (!CTS::DB::create_warrant_authorisation(
                    sess.to_identity_scope(),
                    b.value("warrant_reference", ""),
                    b.value("issuing_authority", ""),
                    b.value("document_sha256", ""),
                    b.value("target_user_id", ""),
                    b.value("subject_tenancy_id", "root"),
                    b.value("subject_resource_scope", "*"),
                    b.value("allowed_route_prefix", ""),
                    hours,
                    err)) {
                res.status = 400;
                res.set_content(nlohmann::json({{"error", err}}).dump(), "application/json");
                return;
            }
            g_global_state_version.fetch_add(1);
            res.set_content("{\"status\":\"success\"}", "application/json");
        } catch (const std::exception&) {
            res.status = 400;
            res.set_content("{\"error\":\"Malformed warrant payload.\"}", "application/json");
        }
    });

    mtls_svr.Delete(R"(/api/v1/warrants/([0-9a-fA-F-]{36}))", [](const httplib::Request& req, httplib::Response& res) {
        SessionData sess{};
        if (!lookup_active_session(req, sess) || !sess.is_root_infrastructure_admin() || sess.device_type == "mobile_web") {
            res.status = 403;
            return;
        }
        if (!CTS::DB::revoke_warrant_authorisation(sess.to_identity_scope(), req.matches[1].str())) {
            res.status = 404;
            res.set_content("{\"error\":\"Warrant not found.\"}", "application/json");
            return;
        }
        g_global_state_version.fetch_add(1);
        res.set_content("{\"status\":\"success\"}", "application/json");
    });

    mtls_svr.Get("/api/v1/audit-log", [](const httplib::Request& req, httplib::Response& res) {
        SessionData sess{};
        if (!lookup_active_session(req, sess) ||
            (sess.role != "Administrator" && sess.role != "TenantAdmin" && sess.role != "Auditor")) {
            res.status = 403;
            return;
        }
        res.set_content(CTS::DB::get_scoped_security_audit_log_json(sess.to_identity_scope(), 250), "application/json");
    });

    mtls_svr.Post("/api/v1/admin/provision", [&cfg](const httplib::Request& req, httplib::Response& res) {
        SessionData sess{};
        if (!lookup_active_session(req, sess) || !sess.is_root_infrastructure_admin() || sess.device_type == "mobile_web") {
            res.status = 403;
            return;
        }
        try {
            const auto body = nlohmann::json::parse(req.body);
            const std::string target_email = body.value("email", "");
            const std::string target_user  = body.value("username", "");
            if (!CTS::Validate::is_valid_email(target_email) || !CTS::Validate::is_valid_username(target_user)) {
                res.status = 400;
                res.set_content("{\"error\":\"Valid email and username required.\"}", "application/json");
                return;
            }

            const std::string new_pin = CTS::generate_six_digit_pin();
            {
                std::lock_guard< std::mutex > lock(g_bootstrap_mutex);
                g_current_builders_pin = new_pin;
                g_open_web_interface_active.store(true);
            }

            const std::string html =
                "<html><body style='font-family:sans-serif;'>"
                "<h2 style='color:#3f5bca;'>Cel-Tech-Serv Pty Ltd &mdash; CTS Zero Trust Onboarding</h2>"
                "<p>An administrator has unlocked a one-time onboarding window for username <b>" + target_user + "</b>.</p>"
                "<p>Your 6-digit Setup PIN is: <b style='font-size:24px;color:#007b5f;'>" + new_pin + "</b></p>"
                "<p>Navigate immediately to <b>" + cfg.cors_origin + "</b> to claim your .cai profile.</p>"
                "</body></html>";

            EmailClient::send_smtp_email(target_email, "CTS Zero Trust Engine - One-Time Setup PIN", html);
            g_global_state_version.fetch_add(1);
            res.set_content("{\"status\":\"success\"}", "application/json");
        } catch (const std::exception&) {
            res.status = 400;
            res.set_content("{\"error\":\"Bad request.\"}", "application/json");
        }
    });

    // --------------------------------------------------------------------------
    // PLANE B mTLS API DISCOVERY, COMPILED-IN PLUGINS & MULTI-TENANT TRAFFIC COP
    // --------------------------------------------------------------------------
    mtls_svr.Get("/api/v1/discovery", [](const httplib::Request& req, httplib::Response& res) {
        const std::string fmt = req.has_param("format") ? req.get_param_value("format") : "json";
        const std::string src = req.has_param("source") ? req.get_param_value("source") : "all";
        std::string body;
        std::string ctype;
        std::string err;
        if (!CTS::Plugin::build_api_discovery_payload(snapshot_active_app_docs(), fmt, src, body, ctype, err)) {
            res.status = 400;
            res.set_content(nlohmann::json({{"error", err}}).dump(), "application/json");
            return;
        }
        res.set_content(body, ctype);
    });

    auto resolve_plugin_caller = [](const httplib::Request& req, CTS::Plugin::CallerContext& out_caller) -> bool {
        SessionData sess{};
        if (!lookup_active_session(req, sess)) {
            return false;
        }
        out_caller.user_id           = sess.user_id;
        out_caller.username          = sess.username;
        out_caller.role              = sess.role;
        out_caller.tenancy_id        = sess.tenancy_id;
        out_caller.parent_tenancy_id = sess.parent_tenancy_id;
        out_caller.tenancy_tier      = sess.tenancy_tier;
        out_caller.is_server_owner   = sess.is_server_owner;
        out_caller.device_id         = sess.device_id;
        out_caller.device_type       = sess.device_type;
        out_caller.bound_cert_sha256 = sess.bound_cert_sha256;

        CTS::DB::ActiveWarrantContext wctx{};
        if (req.method == "GET" && CTS::DB::check_active_warrant_context(sess.username, req.path, wctx)) {
            out_caller.warrant_reference       = wctx.warrant_reference;
            out_caller.warrant_subject_tenancy = wctx.subject_tenancy_id;
            out_caller.warrant_resource_scope  = wctx.subject_resource_scope;
        }
        return true;
    };

    if (!CTS::Plugin::initialise_and_mount_plugins(
            mtls_svr,
            resolve_plugin_caller,
            []() { g_global_state_version.fetch_add(1); })) {
        return EXIT_FAILURE;
    }

    auto forward_to_registered_app_container = [](const httplib::Request& req, httplib::Response& res) {
        RouteTarget target{};
        const bool route_matched = match_active_gateway_route(req.path, target);

        std::string token;
        SessionData session_snapshot{};
        const bool has_human_session =
            extract_bearer_token(req, token) && lookup_active_session(req, session_snapshot);

        bool is_device_mtls_call = false;
        std::string peer_cert_sha256;
        CTS::DB::MachineMtlsScope machine_scope{};

        if (!has_human_session) {
            bool prefix_permits_machine_mtls = false;
            if (route_matched && (req.method == "GET" || req.method == "POST")) {
                for (const auto& mpfx : target.machine_mtls_prefixes) {
                    if (req.path.starts_with(mpfx)) {
                        prefix_permits_machine_mtls = true;
                        break;
                    }
                }
            }

            std::string cert_ou;
            if (!prefix_permits_machine_mtls ||
                !CTS::PKI::extract_peer_mtls_identity(req.ssl, peer_cert_sha256, cert_ou)) {
                res.status = 401;
                res.set_content("{\"error\":\"Unauthorized.\"}", "application/json");
                return;
            }

            machine_scope = CTS::DB::resolve_machine_mtls_scope(peer_cert_sha256);
            if (!machine_scope.valid || machine_scope.device_type == "mobile_web") {
                res.status = 403;
                res.set_content("{\"error\":\"Hardware endpoint mTLS scope unverified or inactive.\"}", "application/json");
                return;
            }

            is_device_mtls_call                = true;
            session_snapshot.username          = "device:" + machine_scope.device_id;
            session_snapshot.tenancy_id        = machine_scope.tenancy_id;
            session_snapshot.device_id         = machine_scope.device_id;
            session_snapshot.device_type       = machine_scope.device_type;
            session_snapshot.bound_cert_sha256 = peer_cert_sha256;
        }

        if (!route_matched) {
            CTS_DEBUG_TRACE("CTS-PROXY", "Unmatched app route (app not present/registered): " + req.method + " " + req.path);
            res.status = 404;
            res.set_content("{\"error\":\"Requested app route is not currently registered.\"}", "application/json");
            return;
        }

        if (!is_device_mtls_call && session_snapshot.device_type == "mobile_web") {
            if (!target.mobile_web_allowed) {
                res.status = 403;
                res.set_content("{\"error\":\"Application prohibited on mobile browser endpoints.\"}", "application/json");
                return;
            }
            const bool method_ok = std::find(target.mobile_web_methods.begin(),
                                             target.mobile_web_methods.end(),
                                             req.method) != target.mobile_web_methods.end();
            bool path_ok = false;
            for (const auto& allowed_pfx : target.mobile_web_prefixes) {
                if (req.path.starts_with(allowed_pfx)) {
                    path_ok = true;
                    break;
                }
            }
            if (!method_ok || !path_ok) {
                res.status = 403;
                res.set_content("{\"error\":\"Action restricted to full Desktop .cai endpoints.\"}", "application/json");
                return;
            }
        }

        CTS::DB::ActiveWarrantContext warrant_ctx{};
        const bool warrant_get_active =
            (!is_device_mtls_call) &&
            (req.method == "GET") &&
            CTS::DB::check_active_warrant_context(session_snapshot.username, req.path, warrant_ctx);

        // ======================================================================
        // [LANDMARK START: SECTION_ZTE_UNBUFFERED_STREAM_AND_RANGE_PROXY]
        // Cel-Tech-Serv Pty Ltd — Zero-Buffering HTTP/1.1 App Container Proxy
        // Supports JSON REST, HTTP HEAD probes, HTTP 206 Byte-Range media seeks,
        // infinite Transfer-Encoding: chunked fMP4 pipes, and multi-GB exports.
        // ======================================================================
        if (req.method != "GET" && req.method != "HEAD" &&
            req.method != "POST" && req.method != "PUT" && req.method != "DELETE") {
            res.status = 405;
            res.set_content("{\"error\":\"HTTP method not permitted.\"}", "application/json");
            return;
        }

        auto has_crlf = [](std::string_view sv) noexcept {
            return sv.find('\r') != std::string_view::npos || sv.find('\n') != std::string_view::npos;
        };

        auto is_valid_range_hdr = [&](std::string_view rv) noexcept {
            if (rv.size() < 7 || rv.size() > 64 || !rv.starts_with("bytes=") || has_crlf(rv)) {
                return false;
            }
            for (std::size_t i = 6; i < rv.size(); ++i) {
                const char c = rv[i];
                if (!((c >= '0' && c <= '9') || c == '-' || c == ',' || c == ' ')) {
                    return false;
                }
            }
            return true;
        };

        const std::string ctype = req.has_header("Content-Type")
                                      ? req.get_header_value("Content-Type")
                                      : "application/json";
        const std::string forward_uri = build_forward_path_with_query(req);
        if (has_crlf(forward_uri) || has_crlf(ctype)) {
            res.status = 400;
            res.set_content("{\"error\":\"CWE-20 Rejection: Control characters in upstream request.\"}", "application/json");
            return;
        }

        struct UpstreamSocketSession {
            int fd{-1};
            std::string preread;
            std::size_t preread_pos{0};
            std::size_t chunk_remaining{0};
            bool chunk_eof{false};

            ~UpstreamSocketSession() { close_fd(); }

            void close_fd() noexcept {
                if (fd >= 0) {
                    if (::close(fd) == -1) {
                        CTS_LOG_WARN("CTS-PROXY", std::string("close(upstream_fd) warning: ") + std::strerror(errno));
                    }
                    fd = -1;
                }
            }

            ssize_t read_some(char* dst, std::size_t max_len, int timeout_ms) {
                if (preread_pos < preread.size()) {
                    const std::size_t avail = preread.size() - preread_pos;
                    const std::size_t take = std::min(avail, max_len);
                    std::memcpy(dst, preread.data() + preread_pos, take);
                    preread_pos += take;
                    if (preread_pos == preread.size()) {
                        preread.clear();
                        preread_pos = 0;
                    }
                    return static_cast< ssize_t >(take);
                }

                while (fd >= 0) {
                    pollfd pfd{};
                    pfd.fd = fd;
                    pfd.events = POLLIN;
                    const int prc = ::poll(&pfd, 1, timeout_ms);
                    if (prc == -1) {
                        if (errno == EINTR) continue;
                        CTS_LOG_ERROR("CTS-PROXY", std::string("poll(upstream_read) failed: ") + std::strerror(errno));
                        return -1;
                    }
                    if (prc == 0) {
                        CTS_LOG_WARN("CTS-PROXY", "Upstream app container read timed out.");
                        return -1;
                    }
                    const ssize_t n = ::read(fd, dst, max_len);
                    if (n == -1) {
                        if (errno == EINTR) continue;
                        CTS_LOG_ERROR("CTS-PROXY", std::string("read(upstream_fd) failed: ") + std::strerror(errno));
                        return -1;
                    }
                    return n;
                }
                return -1;
            }

            bool read_line_crlf(std::string& out_line, int timeout_ms) {
                out_line.clear();
                char ch = '\0';
                while (out_line.size() < 4096) {
                    const ssize_t n = read_some(&ch, 1, timeout_ms);
                    if (n <= 0) return false;
                    out_line.push_back(ch);
                    if (out_line.size() >= 2 &&
                        out_line[out_line.size() - 2] == '\r' &&
                        out_line[out_line.size() - 1] == '\n') {
                        out_line.resize(out_line.size() - 2);
                        return true;
                    }
                }
                return false;
            }
        };

        // 1. Connect to registered app container on cts_master_network with SOCK_CLOEXEC
        addrinfo hints{};
        hints.ai_family = AF_INET;
        hints.ai_socktype = SOCK_STREAM;
        addrinfo* res_list = nullptr;
        const std::string port_str = std::to_string(target.port);

        if (::getaddrinfo(target.host.c_str(), port_str.c_str(), &hints, &res_list) != 0 || res_list == nullptr) {
            CTS_LOG_ERROR("CTS-PROXY", "getaddrinfo failed for upstream " + target.host + ":" + port_str);
            res.status = 502;
            res.set_content("{\"error\":\"Bad Gateway: Unable to resolve sovereign app container.\"}", "application/json");
            return;
        }

        auto session = std::make_shared< UpstreamSocketSession >();
        for (addrinfo* rp = res_list; rp != nullptr; rp = rp->ai_next) {
            const int sfd = ::socket(rp->ai_family, rp->ai_socktype | SOCK_CLOEXEC, rp->ai_protocol);
            if (sfd == -1) continue;

            const int flags = ::fcntl(sfd, F_GETFL, 0);
            if (flags != -1) (void)::fcntl(sfd, F_SETFL, flags | O_NONBLOCK);

            int crc = ::connect(sfd, rp->ai_addr, rp->ai_addrlen);
            if (crc == -1 && errno == EINPROGRESS) {
                pollfd cpfd{sfd, POLLOUT, 0};
                if (::poll(&cpfd, 1, 5000) > 0) {
                    int so_err = 0;
                    socklen_t slen = sizeof(so_err);
                    if (::getsockopt(sfd, SOL_SOCKET, SO_ERROR, &so_err, &slen) == 0 && so_err == 0) {
                        crc = 0;
                    }
                }
            }

            if (crc == 0) {
                if (flags != -1) (void)::fcntl(sfd, F_SETFL, flags);
                session->fd = sfd;
                break;
            }
            (void)::close(sfd);
        }
        ::freeaddrinfo(res_list);

        if (session->fd == -1) {
            CTS_LOG_WARN("CTS-PROXY", "Connect failed to app container " + target.host + ":" + port_str);
            res.status = 502;
            res.set_content("{\"error\":\"Bad Gateway: Sovereign app container unreachable.\"}", "application/json");
            return;
        }

        // 2. Transmit verified ZTE Plane B headers, optional Range header, and body
        std::ostringstream req_wire;
        req_wire << req.method << " " << forward_uri << " HTTP/1.1\r\n"
                 << "Host: " << target.host << ":" << target.port << "\r\n"
                 << "Connection: close\r\n"
                 << "Content-Type: " << ctype << "\r\n";

        if (is_device_mtls_call) {
            req_wire << "X-CTS-Auth-Mode: device_mtls\r\n"
                     << "X-CTS-Tenancy-Id: " << machine_scope.tenancy_id << "\r\n"
                     << "X-CTS-Device-Id: " << machine_scope.device_id << "\r\n"
                     << "X-CTS-Device-Name: " << (has_crlf(machine_scope.machine_name) ? "CTS_Endpoint" : machine_scope.machine_name) << "\r\n"
                     << "X-CTS-Device-Ip: " << machine_scope.vpn_ip_address << "\r\n"
                     << "X-CTS-Device-Type: " << machine_scope.device_type << "\r\n"
                     << "X-CTS-Cert-Sha256: " << peer_cert_sha256 << "\r\n";
        } else {
            req_wire << "Authorization: Bearer " << token << "\r\n"
                     << "X-CTS-Auth-Mode: operator_bearer\r\n"
                     << "X-CTS-User: " << session_snapshot.username << "\r\n"
                     << "X-CTS-User-Id: " << session_snapshot.user_id << "\r\n"
                     << "X-CTS-Role: " << session_snapshot.role << "\r\n"
                     << "X-CTS-Tenancy-Id: " << session_snapshot.tenancy_id << "\r\n"
                     << "X-CTS-Parent-Tenancy-Id: " << session_snapshot.parent_tenancy_id << "\r\n"
                     << "X-CTS-Tenancy-Tier: " << session_snapshot.tenancy_tier << "\r\n"
                     << "X-CTS-Server-Owner: " << (session_snapshot.is_server_owner ? "true" : "false") << "\r\n"
                     << "X-CTS-Device-Id: " << session_snapshot.device_id << "\r\n"
                     << "X-CTS-Device-Type: " << session_snapshot.device_type << "\r\n";
        }

        if (warrant_get_active) {
            req_wire << "X-CTS-Warrant-Ref: " << warrant_ctx.warrant_reference << "\r\n"
                     << "X-CTS-Warrant-Tenancy: " << warrant_ctx.subject_tenancy_id << "\r\n"
                     << "X-CTS-Warrant-Scope: " << warrant_ctx.subject_resource_scope << "\r\n";
        }

        if (req.has_header("Range")) {
            const std::string range_val = req.get_header_value("Range");
            if (is_valid_range_hdr(range_val)) {
                req_wire << "Range: " << range_val << "\r\n";
            }
        }

        if (!req.body.empty() || req.method == "POST" || req.method == "PUT") {
            req_wire << "Content-Length: " << req.body.size() << "\r\n";
        }
        req_wire << "\r\n";

        const std::string hdr_str = req_wire.str();
        auto write_all_sock = [&](const char* data, std::size_t len) -> bool {
            std::size_t sent = 0;
            while (sent < len) {
                pollfd wpfd{session->fd, POLLOUT, 0};
                if (::poll(&wpfd, 1, 10000) <= 0) return false;
                const ssize_t wn = ::write(session->fd, data + sent, len - sent);
                if (wn == -1) {
                    if (errno == EINTR) continue;
                    CTS_LOG_ERROR("CTS-PROXY", std::string("write(upstream_fd) failed: ") + std::strerror(errno));
                    return false;
                }
                sent += static_cast< std::size_t >(wn);
            }
            return true;
        };

        CTS_DEBUG_TRACE("CTS-PROXY", "Forwarding " + req.method + " " + forward_uri +
                                     " [tenancy=" + session_snapshot.tenancy_id +
                                     " principal=" + (is_device_mtls_call ? session_snapshot.username : ("role:" + session_snapshot.role)) +
                                     "] -> " + target.host + ":" + port_str);

        if (!write_all_sock(hdr_str.data(), hdr_str.size()) ||
            (!req.body.empty() && !write_all_sock(req.body.data(), req.body.size()))) {
            res.status = 502;
            res.set_content("{\"error\":\"Bad Gateway: Upstream write interrupted.\"}", "application/json");
            return;
        }

        // 3. Read upstream HTTP/1.1 response status & headers (up to 32 KiB cap)
        std::string raw_hdr_buf;
        raw_hdr_buf.reserve(2048);
        std::array< char, 4096 > rx_tmp{};
        std::size_t hdr_end_pos = std::string::npos;

        while (raw_hdr_buf.size() < 32768) {
            const ssize_t n = session->read_some(rx_tmp.data(), rx_tmp.size(), 60000);
            if (n <= 0) break;
            raw_hdr_buf.append(rx_tmp.data(), static_cast< std::size_t >(n));
            hdr_end_pos = raw_hdr_buf.find("\r\n\r\n");
            if (hdr_end_pos != std::string::npos) break;
        }

        if (hdr_end_pos == std::string::npos) {
            res.status = 502;
            res.set_content("{\"error\":\"Bad Gateway: Upstream returned invalid HTTP headers.\"}", "application/json");
            return;
        }

        session->preread.assign(raw_hdr_buf.data() + hdr_end_pos + 4, raw_hdr_buf.size() - (hdr_end_pos + 4));
        session->preread_pos = 0;

        std::istringstream hdr_stream(raw_hdr_buf.substr(0, hdr_end_pos));
        std::string status_line;
        if (!std::getline(hdr_stream, status_line)) {
            res.status = 502;
            return;
        }
        if (!status_line.empty() && status_line.back() == '\r') status_line.pop_back();

        int up_status = 502;
        {
            std::istringstream sl(status_line);
            std::string http_ver;
            sl >> http_ver >> up_status;
        }
        if (up_status < 100 || up_status > 599) up_status = 502;

        std::string out_ct = "application/json";
        bool is_chunked = false;
        bool has_content_len = false;
        std::size_t content_len = 0;

        auto ascii_ieq = [](std::string_view a, std::string_view b) noexcept {
            if (a.size() != b.size()) return false;
            for (std::size_t i = 0; i < a.size(); ++i) {
                if (std::tolower(static_cast< unsigned char >(a[i])) !=
                    std::tolower(static_cast< unsigned char >(b[i]))) {
                    return false;
                }
            }
            return true;
        };

        std::string hline;
        while (std::getline(hdr_stream, hline)) {
            if (!hline.empty() && hline.back() == '\r') hline.pop_back();
            const std::size_t colon = hline.find(':');
            if (colon == std::string::npos) continue;

            const std::string hkey = hline.substr(0, colon);
            std::string hval = hline.substr(colon + 1);
            while (!hval.empty() && (hval.front() == ' ' || hval.front() == '\t')) hval.erase(hval.begin());
            if (has_crlf(hkey) || has_crlf(hval)) continue;

            if (ascii_ieq(hkey, "Content-Type")) {
                out_ct = hval;
            } else if (ascii_ieq(hkey, "Content-Length")) {
                try {
                    content_len = static_cast< std::size_t >(std::stoull(hval));
                    has_content_len = true;
                } catch (...) {}
            } else if (ascii_ieq(hkey, "Transfer-Encoding")) {
                std::string low_te = hval;
                std::transform(low_te.begin(), low_te.end(), low_te.begin(),
                               [](unsigned char c) { return static_cast< char >(std::tolower(c)); });
                if (low_te.find("chunked") != std::string::npos) is_chunked = true;
            } else if (ascii_ieq(hkey, "Content-Range") ||
                       ascii_ieq(hkey, "Accept-Ranges") ||
                       ascii_ieq(hkey, "Content-Disposition") ||
                       ascii_ieq(hkey, "Cache-Control")) {
                res.set_header(hkey, hval);
            }
        }

        res.status = up_status;

        // 4A. Bodyless responses (HEAD probes, 204 No Content, 304 Not Modified)
        if (req.method == "HEAD" || up_status == 204 || up_status == 304 ||
            (!is_chunked && has_content_len && content_len == 0)) {
            res.set_header("Content-Type", out_ct);
            if (has_content_len) {
                res.set_header("Content-Length", std::to_string(content_len));
            }
            session->close_fd();
            return;
        }

        // 4B. Fast-path buffered return for compact JSON / image payloads (<= 2 MiB, non-206)
        constexpr std::size_t kDirectBufferMax = 2ULL * 1024ULL * 1024ULL;
        if (!is_chunked && has_content_len && content_len <= kDirectBufferMax && up_status != 206) {
            std::string body(content_len, '\0');
            std::size_t got = 0;
            while (got < content_len) {
                const ssize_t n = session->read_some(body.data() + got, content_len - got, 15000);
                if (n <= 0) break;
                got += static_cast< std::size_t >(n);
            }
            session->close_fd();
            body.resize(got);
            res.set_content(std::move(body), out_ct);
            return;
        }

        // 4C. Unbuffered fixed-length stream (HTTP 206 Byte-Range seeks & multi-GB MP4 exports)
        if (!is_chunked && has_content_len) {
            CTS_DEBUG_TRACE("CTS-PROXY-STREAM", "Streaming fixed-length upstream payload (" +
                                                std::to_string(content_len) + " bytes, HTTP " +
                                                std::to_string(up_status) + ") for " + forward_uri);
            res.set_content_provider(
                content_len,
                out_ct,
                [session](std::size_t /*offset*/, std::size_t length, httplib::DataSink& sink) -> bool {
                    std::array< char, 32768 > buf{};
                    std::size_t rem = length;
                    while (rem > 0) {
                        const std::size_t step = std::min(rem, buf.size());
                        const ssize_t n = session->read_some(buf.data(), step, 30000);
                        if (n <= 0) return false;
                        if (!sink.write(buf.data(), static_cast< std::size_t >(n))) return false;
                        rem -= static_cast< std::size_t >(n);
                    }
                    return true;
                },
                [session](bool /*success*/) {
                    session->close_fd();
                });
            return;
        }

        // 4D. Unbuffered chunked / live fMP4 stream (de-chunks upstream HTTP/1.1 frames cleanly)
        CTS_DEBUG_TRACE("CTS-PROXY-STREAM", "Opening unbuffered chunked stream for " + forward_uri);
        res.set_chunked_content_provider(
            out_ct,
            [session, is_chunked](std::size_t /*offset*/, httplib::DataSink& sink) -> bool {
                std::array< char, 32768 > buf{};

                if (!is_chunked) {
                    const ssize_t n = session->read_some(buf.data(), buf.size(), 30000);
                    if (n < 0) return false;
                    if (n == 0) {
                        sink.done();
                        return true;
                    }
                    return sink.write(buf.data(), static_cast< std::size_t >(n));
                }

                if (session->chunk_eof) {
                    sink.done();
                    return true;
                }

                if (session->chunk_remaining == 0) {
                    std::string sz_line;
                    if (!session->read_line_crlf(sz_line, 30000)) return false;
                    const std::size_t semi = sz_line.find(';');
                    if (semi != std::string::npos) sz_line.resize(semi);

                    std::size_t parsed_sz = 0;
                    try {
                        parsed_sz = static_cast< std::size_t >(std::stoull(sz_line, nullptr, 16));
                    } catch (...) {
                        return false;
                    }

                    if (parsed_sz == 0) {
                        std::string trailer;
                        while (session->read_line_crlf(trailer, 5000) && !trailer.empty()) {}
                        session->chunk_eof = true;
                        sink.done();
                        return true;
                    }
                    session->chunk_remaining = parsed_sz;
                }

                const std::size_t to_read = std::min(session->chunk_remaining, buf.size());
                const ssize_t n = session->read_some(buf.data(), to_read, 30000);
                if (n <= 0) return false;

                session->chunk_remaining -= static_cast< std::size_t >(n);
                if (session->chunk_remaining == 0) {
                    char crlf[2]{};
                    std::size_t got = 0;
                    while (got < 2) {
                        const ssize_t cn = session->read_some(crlf + got, 2 - got, 5000);
                        if (cn <= 0) return false;
                        got += static_cast< std::size_t >(cn);
                    }
                }

                return sink.write(buf.data(), static_cast< std::size_t >(n));
            },
            [session](bool /*success*/) {
                session->close_fd();
            });
        // ======================================================================
        // [LANDMARK END: SECTION_ZTE_UNBUFFERED_STREAM_AND_RANGE_PROXY]
        // ======================================================================
    };

    mtls_svr.Get(R"(/.*)",    forward_to_registered_app_container);
    mtls_svr.Post(R"(/.*)",   forward_to_registered_app_container);
    mtls_svr.Put(R"(/.*)",    forward_to_registered_app_container);
    mtls_svr.Delete(R"(/.*)", forward_to_registered_app_container);

    // ==========================================================================
    // LAUNCH SPLIT-PLANE LISTENERS
    // ==========================================================================
    std::jthread bootstrap_thread([&bootstrap_svr, &cfg]() {
        CTS_LOG_INFO("CTS-BOOT", "Plane A (Public OOBE Bootstrap) listening on 0.0.0.0:" +
                                 std::to_string(cfg.bootstrap_port));
        bootstrap_svr.listen("0.0.0.0", cfg.bootstrap_port);
    });
    std::jthread registry_sock_thread(run_app_registry_socket_server);
    std::jthread registry_health_thread(run_app_liveness_monitor);

    CTS_LOG_INFO("CTS-BOOT", "Plane B (Internal WireGuard mTLS 1.3 Gateway) listening on " +
                             cfg.api_internal_ip + ":" + std::to_string(cfg.mtls_port));
    mtls_svr.listen("0.0.0.0", cfg.mtls_port);

    bootstrap_svr.stop();
    return EXIT_SUCCESS;
    // [LANDMARK END: SECTION_PLANE_B_MULTITENANT_MTLS_GATEWAY]
}