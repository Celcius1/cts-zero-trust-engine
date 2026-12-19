// ==============================================================================
// CTS ZERO TRUST ENGINE (ZTE) - SPLIT-PLANE mTLS API GATEWAY & TRAFFIC COP
// Copyright (C) 2026 Cel-Tech-Serv Pty Ltd (https://celtechserv.com)
//
// License: GNU Affero General Public License v3.0 or later (AGPL-3.0-or-later)
// Attribution to Cel-Tech-Serv Pty Ltd must be preserved in all redistributions
// and derivative works in accordance with AGPLv3 Section 7.
// ==============================================================================

#include "db_engine.hpp"
#include "emailer.hpp"
#include "httplib.h"
#include "nlohmann/json.hpp"
#include "sdui.hpp"
#include "zero_trust_engine.hpp"
#include "plugin_api.hpp"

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
// SECTION 1: GLOBAL THREAD-SAFE GATEWAY STATE & SESSION VAULT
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
    std::string device_id;
    std::string device_type;         // "desktop", "mobile", or "mobile_web"
    std::string bound_cert_sha256;   // Cryptographic mTLS channel binding
    std::chrono::steady_clock::time_point idle_expiry;
    std::chrono::steady_clock::time_point hard_expiry;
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
// Controls gateway_routes.json automatically based on running app containers.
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
            {"app_id",              rt.app_id},
            {"prefix",              pfx},
            {"upstream_host",       rt.host},
            {"upstream_port",       rt.port},
            {"health_endpoint",     rt.health_endpoint},
            {"managed_apps",        rt.managed_apps},
            {"mobile_web_allowed",  rt.mobile_web_allowed},
            {"mobile_web_methods",  rt.mobile_web_methods},
            {"mobile_web_prefixes", rt.mobile_web_prefixes}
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

// Snapshot all active routes (used by federated /entitlements endpoints)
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
            rt.mobile_web_prefixes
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
                    rt.app_id              = route.value("app_id", "");
                    rt.prefix              = route.value("prefix", "");
                    rt.host                = route.value("upstream_host", "");
                    rt.port                = route.value("upstream_port", 0);
                    rt.health_endpoint     = route.value("health_endpoint", "/health");
                    rt.mobile_web_allowed  = route.value("mobile_web_allowed", false);

                    if (!CTS::Validate::is_valid_app_id(rt.app_id) ||
                        !CTS::Validate::is_valid_route_prefix(rt.prefix) ||
                        is_reserved_engine_prefix(rt.prefix) ||
                        !(CTS::Validate::is_valid_ipv4(rt.host) || CTS::Validate::is_valid_machine_name(rt.host)) ||
                        rt.port < 1 || rt.port > 65535) {
                        continue;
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

    // Optional: Atomically validate and persist the app's auto-generated SDUI manifest
    if (req.contains("sdui_manifest") && req["sdui_manifest"].is_object()) {
        std::string sdui_err;
        if (!CTS::SDUI::save_sdui_app_manifest_atomic(app_id, req["sdui_manifest"].dump(), false, sdui_err)) {
            return {{"status", "error"}, {"error", "SDUI manifest rejected: " + sdui_err}};
        }
    }

    {
        std::unique_lock< std::shared_mutex > wlock(g_routes_mutex);
        // Reject prefix hijack if a DIFFERENT active app_id already owns this prefix
        auto existing = g_gateway_routes.find(rt.prefix);
        if (existing != g_gateway_routes.end() && existing->second.app_id != app_id) {
            return {{"status", "error"}, {"error", "Route prefix already owned by active app '" + existing->second.app_id + "'"}};
        }
        // Purge any previous prefix registered by this same app_id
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

    g_global_state_version.fetch_add(1);
    CTS_LOG_INFO("CTS-REGISTRY", "Registered active app container '" + app_id + "' -> " +
                                 rt.prefix + " (" + rt.host + ":" + std::to_string(rt.port) + ")");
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

    // 1-second accept timeout so stop_tok is checked cleanly on shutdown
    struct timeval tv{};
    tv.tv_sec = 1;
    ::setsockopt(listen_fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

    CTS_LOG_INFO("CTS-REGISTRY", "App Container Registration Socket active at " + sock_path);

    while (!stop_tok.stop_requested()) {
        int cfd = ::accept4(listen_fd, nullptr, nullptr, SOCK_CLOEXEC);
        if (cfd == -1) {
            if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) {
                continue;
            }
            CTS_LOG_ERROR("CTS-REGISTRY", std::string("accept4() failed: ") + std::strerror(errno));
            continue;
        }

        struct timeval ctv{};
        ctv.tv_sec = 5;
        ::setsockopt(cfd, SOL_SOCKET, SO_RCVTIMEO, &ctv, sizeof(ctv));
        ::setsockopt(cfd, SOL_SOCKET, SO_SNDTIMEO, &ctv, sizeof(ctv));

        std::string payload;
        std::array< char, 4096 > buf{};
        while (payload.size() < 1024 * 1024) {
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
                if (errno == EINTR) {
                    continue;
                }
                CTS_LOG_ERROR("CTS-REGISTRY", std::string("write(APP_REGISTRY_SOCKET) failed: ") + std::strerror(errno));
                break;
            }
            sent += static_cast< std::size_t >(wn);
        }
        ::close(cfd);
    }

    ::close(listen_fd);
    ::unlink(sock_path.c_str());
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
                g_global_state_version.fetch_add(1);
                CTS::DB::append_security_audit_log("APP_CONTAINER_EVICTED", "SYSTEM_MONITOR", "",
                                                   rt.prefix, "", "Evicted unresponsive app container '" +
                                                   rt.app_id + "' from gateway_routes.json");
                CTS_LOG_WARN("CTS-REGISTRY", "Evicted dead container '" + rt.app_id + "' from active routes.");
            }
        }
    }
}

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

    // 3. Initialise or load Sovereign Internal ECDSA P-256 Root CA & Server Cert
    if (!CTS::PKI::init_or_load_internal_ca()) {
        return EXIT_FAILURE;
    }

    // 4. Stabilise PostgreSQL schema & verify mobile_enrolments table
    const int initial_user_count = CTS::DB::verify_and_stabilise_database();
    if (initial_user_count < 0) {
        return EXIT_FAILURE;
    }

    // 5. Synchronise WireGuard peers with cts_wg_guardian on boot
    CTS::DB::sync_wireguard_conf();

    // 6. Load Layer-7 Traffic Cop routes
    initialise_gateway_routes_on_boot();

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
    // PRE-ROUTING ZERO-TRUST CHOKELOCK: mTLS + DUAL-TTL + WARRANT + ANTI-SCRAPE
    // Cel-Tech-Serv Pty Ltd - CTS Zero Trust Engine (AGPL-3.0-or-later)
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

        // Routes permitted over verified mTLS prior to Bearer token issuance
        if (is_handover_route ||
            is_mtls_discovery ||
            (req.path == "/portal" && req.method == "GET") ||
            (req.path == "/api/v1/auth/login" && req.method == "POST") ||
            (req.path == "/api/v1/auth/request-reset" && req.method == "POST") ||
            (req.path == "/api/v1/auth/confirm-reset" && req.method == "POST")) {
            return httplib::Server::HandlerResponse::Unhandled;
        }

        // Extract and validate Channel-Bound Dual-TTL Bearer Token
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
                const std::string hijacked_user = it->second.username;
                g_active_sessions.erase(it);
                CTS::DB::append_security_audit_log("CHANNEL_BINDING_VIOLATION", hijacked_user, cert_sha256, req.path, "",
                                                   "Bearer token presented from mismatched mTLS certificate; session destroyed");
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

        std::string warrant_ref;
        const bool warrant_exempt = CTS::DB::check_active_warrant(session_snapshot.username, req.path, warrant_ref);
        if (warrant_exempt) {
            CTS::DB::append_security_audit_log("WARRANT_PIPELINE_ACCESS", session_snapshot.username,
                                               cert_sha256, req.path, warrant_ref,
                                               "Authorised request under active scoped Warrant");
        }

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

    // Post-routing egress volume accounting for native /api/v1/* endpoints
    mtls_svr.set_post_routing_handler([](const httplib::Request& req, httplib::Response& res) {
        SessionData sess{};
        if (!lookup_active_session(req, sess) || res.body.empty()) {
            return;
        }
        std::string warrant_ref;
        const bool exempt = CTS::DB::check_active_warrant(sess.username, req.path, warrant_ref);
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

            nlohmann::json resp = {
                {"DeviceID",            ho.device_id},
                {"AssignedIP",          ho.assigned_ip},
                {"ServerPublicKey",     cfg.vpn_server_pubkey},
                {"Endpoint",            cfg.vpn_external_ip + ":" + std::to_string(cfg.vpn_port)},
                {"GatewayInternalUrl",  "https://" + cfg.api_internal_ip + ":" + std::to_string(cfg.mtls_port)},
                {"SignedClientCertPEM", ho.signed_client_cert_pem},
                {"RootCACertPEM",       ho.root_ca_pem},
                {"CertFingerprint",     ho.cert_fingerprint_sha256}
            };
            res.set_content(resp.dump(), "application/json");
        } catch (const std::exception&) {
            res.status = 400;
            res.set_content("{\"error\":\"Malformed handover payload.\"}", "application/json");
        }
    });

    // --------------------------------------------------------------------------
    // AUTHENTICATION, DUAL-TTL LOGIN, LOGOUT & PASSWORD RESET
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
            // Uniform response prevents account enumeration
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
    // STATE POLLING & SERVER-DRIVEN UI (SDUI) WORKSPACE ENDPOINTS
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

        // Snapshot which app containers are currently alive and registered
        const std::unordered_set< std::string > active_apps = snapshot_active_app_ids();
        CTS_DEBUG_TRACE("CTS-SDUI", "Building SDUI dashboard for user=" + sess.username +
                                    " role=" + sess.role +
                                    " device_type=" + sess.device_type +
                                    " active_registered_apps=" + std::to_string(active_apps.size()));

        std::string payload;
        if (!CTS::SDUI::build_filtered_dashboard_json(sess.role, sess.device_type, active_apps, payload)) {
            res.status = 500;
            res.set_content("{\"error\":\"Failed loading SDUI workspace.\"}", "application/json");
            return;
        }
        res.set_content(payload, "application/json");
    });

    mtls_svr.Get("/api/v1/sdui/catalogue", [](const httplib::Request& req, httplib::Response& res) {
        SessionData sess{};
        if (!lookup_active_session(req, sess) || (sess.role != "Administrator" && sess.role != "Operator")) {
            res.status = 403;
            res.set_content("{\"error\":\"Administrator or Operator role required.\"}", "application/json");
            return;
        }
        res.set_content(CTS::SDUI::get_component_catalogue_schema_json(), "application/json");
    });

    mtls_svr.Put(R"(/api/v1/sdui/layouts/([A-Za-z0-9_-]{2,64}))", [](const httplib::Request& req, httplib::Response& res) {
        SessionData sess{};
        if (!lookup_active_session(req, sess) || sess.role != "Administrator" || sess.device_type == "mobile_web") {
            res.status = 403;
            res.set_content("{\"error\":\"Desktop Administrator session required to modify SDUI layouts.\"}", "application/json");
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
                                           req.path, "", "Updated SDUI layout for app_id=" + app_id);
        g_global_state_version.fetch_add(1);
        res.set_content("{\"status\":\"success\"}", "application/json");
    });

    // --------------------------------------------------------------------------
    // RBAC-ENFORCED IDENTITY & ACCESS MANAGEMENT (IAM)
    // --------------------------------------------------------------------------
    mtls_svr.Get("/api/v1/users", [](const httplib::Request& req, httplib::Response& res) {
        SessionData sess{};
        if (!lookup_active_session(req, sess) || (sess.role != "Administrator" && sess.role != "Auditor")) {
            res.status = 403;
            res.set_content("{\"error\":\"Forbidden: Administrator or Auditor role required.\"}", "application/json");
            return;
        }
        res.set_content(CTS::DB::get_all_users_json(), "application/json");
    });

    mtls_svr.Post("/api/v1/users", [](const httplib::Request& req, httplib::Response& res) {
        SessionData sess{};
        if (!lookup_active_session(req, sess) || sess.role != "Administrator" || sess.device_type == "mobile_web") {
            res.status = 403;
            res.set_content("{\"error\":\"Desktop Administrator session required.\"}", "application/json");
            return;
        }

        try {
            const auto body = nlohmann::json::parse(req.body);
            const std::string full_name = body.value("full_name", "");
            const std::string email     = body.value("email_address", "");
            const std::string username  = body.value("username", "");
            const std::string role      = body.value("role", "User");

            if (!CTS::Validate::is_valid_email(email)) {
                res.status = 400;
                res.set_content("{\"error\":\"Valid email address required for onboarding.\"}", "application/json");
                return;
            }

            std::string temp_pin = CTS::generate_six_digit_pin();
            const auto prov = CTS::DB::create_user_with_cai(
                username, full_name, email, role, temp_pin, "desktop", false, sess.username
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
        if (!lookup_active_session(req, sess) || sess.role != "Administrator" || sess.device_type == "mobile_web") {
            res.status = 403;
            res.set_content("{\"error\":\"Desktop Administrator session required.\"}", "application/json");
            return;
        }
        const std::string uid = req.matches[1].str();
        try {
            const auto body = nlohmann::json::parse(req.body);
            if (!CTS::DB::update_user_profile(uid, body.value("full_name", ""), body.value("role", ""),
                                              body.value("profile_photo_path", ""), sess.username)) {
                res.status = 400;
                res.set_content("{\"error\":\"Profile update rejected.\"}", "application/json");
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
        if (!lookup_active_session(req, sess) || sess.role != "Administrator") {
            res.status = 403;
            res.set_content("{\"error\":\"Administrator role required.\"}", "application/json");
            return;
        }
        const std::string uid = req.matches[1].str();
        try {
            const auto body = nlohmann::json::parse(req.body);
            const bool active = body.value("is_active", true);
            std::string err;
            if (!CTS::DB::toggle_user_status(uid, active, sess.username, err)) {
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
        if (!lookup_active_session(req, sess) || sess.role != "Administrator" || sess.device_type == "mobile_web") {
            res.status = 403;
            res.set_content("{\"error\":\"Desktop Administrator session required.\"}", "application/json");
            return;
        }
        const std::string uid = req.matches[1].str();
        std::string photo_path;
        std::string err;
        if (!CTS::DB::delete_user(uid, sess.username, photo_path, err)) {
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
        if (!lookup_active_session(req, sess) || sess.role != "Administrator" || sess.device_type == "mobile_web") {
            res.status = 403;
            res.set_content("{\"error\":\"Desktop Administrator session required.\"}", "application/json");
            return;
        }
        if (!CTS::DB::clear_user_scrape_lock(req.matches[1].str(), sess.username, sess.bound_cert_sha256)) {
            res.status = 404;
            res.set_content("{\"error\":\"Target user not found.\"}", "application/json");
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
        if (!is_self && (sess.role != "Administrator" || sess.device_type == "mobile_web")) {
            res.status = 403;
            res.set_content("{\"error\":\"Forbidden: Cannot modify another operator's password.\"}", "application/json");
            return;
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

    // **WARNING: Revert system include quotes to angle brackets and remove template spacing before committing to Slipper or posting to Gentoo forums to maintain strict C++ standards compliance.**
    // AVATAR STREAMING & UPLOAD (UUID or Username + Canonical Binary/Multipart/Base64 Decoder)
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
        if (uid != sess.user_id && sess.role != "Administrator") {
            res.status = 403;
            res.set_content("{\"error\":\"Forbidden.\"}", "application/json");
            return;
        }

        const std::string ctype = req.has_header("Content-Type") ? req.get_header_value("Content-Type") : "";
        CTS_DEBUG_TRACE("CTS-AVATAR", "Incoming avatar upload for uid=" + uid +
                                      " content_type='" + ctype + "' raw_body_bytes=" +
                                      std::to_string(req.body.size()) + " multipart_files=" +
                                      std::to_string(req.files.size()));

        if (req.body.size() > 8ULL * 1024ULL * 1024ULL) {
            res.status = 413;
            res.set_content("{\"error\":\"Avatar upload exceeds wire size ceiling.\"}", "application/json");
            return;
        }

        // Canonicalise multipart, JSON Base64, or raw binary into raw_img bytes first (CWE-20)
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
            CTS_LOG_WARN("CTS-AVATAR", "Rejected non-PNG/JPEG avatar upload for uid=" + uid);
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
        CTS_LOG_INFO("CTS-AVATAR", "Persisted verified " + mime + " avatar for uid=" + uid +
                                   " (" + std::to_string(raw_img.size()) + " bytes).");
        res.set_content("{\"status\":\"success\"}", "application/json");
    });

    // PER-USER EXTENSIONS & FEDERATED ENTITLEMENTS
    mtls_svr.Get(R"(/api/v1/users/([0-9a-fA-F-]{36})/extensions)", [](const httplib::Request& req, httplib::Response& res) {
        SessionData sess{};
        if (!lookup_active_session(req, sess)) {
            res.status = 401;
            return;
        }
        const std::string target_uid = req.matches[1].str();
        if (target_uid != sess.user_id && sess.role != "Administrator") {
            res.status = 403;
            res.set_content("{\"error\":\"Forbidden.\"}", "application/json");
            return;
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
        if (!lookup_active_session(req, sess) || sess.role != "Administrator") {
            res.status = 403;
            res.set_content("{\"error\":\"Administrator role required.\"}", "application/json");
            return;
        }

        const std::string target_user = req.matches[1].str();
        const std::string auth_hdr    = req.get_header_value("Authorization");
        nlohmann::json aggregated     = nlohmann::json::array();

        // Take a thread-locked snapshot of active routes so background container
        // registrations or evictions cannot mutate g_gateway_routes mid-loop.
        const std::vector< RouteTarget > active_routes = snapshot_all_active_routes();
        CTS_DEBUG_TRACE("CTS-ENTITLEMENTS", "Querying entitlements for user=" + target_user +
                                            " across " + std::to_string(active_routes.size()) + " active app containers.");

        for (const auto& target : active_routes) {
            httplib::Client cli(target.host, target.port);
            cli.set_connection_timeout(2, 0);
            cli.set_read_timeout(3, 0);

            httplib::Headers headers = {
                {"Authorization", auth_hdr},
                {"X-CTS-User",    sess.username},
                {"X-CTS-Role",    sess.role}
            };

            const std::string upstream_path = target.prefix + "/entitlements/" + target_user;
            CTS_DEBUG_TRACE("CTS-ENTITLEMENTS", "Forwarding GET -> " + target.host + ":" +
                                                std::to_string(target.port) + upstream_path);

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
        if (!lookup_active_session(req, sess) || sess.role != "Administrator" || sess.device_type == "mobile_web") {
            res.status = 403;
            res.set_content("{\"error\":\"Desktop Administrator session required.\"}", "application/json");
            return;
        }

        const std::string target_user = req.matches[1].str();
        const std::string target_app  = req.matches[2].str();
        const std::string auth_hdr    = req.get_header_value("Authorization");

        // Snapshot active routes safely under shared lock before making upstream HTTP calls
        const std::vector< RouteTarget > active_routes = snapshot_all_active_routes();
        CTS_DEBUG_TRACE("CTS-ENTITLEMENTS", "Routing PUT entitlement update for user=" + target_user +
                                            " target_app=" + target_app);

        for (const auto& target : active_routes) {
            if (std::find(target.managed_apps.begin(), target.managed_apps.end(), target_app) != target.managed_apps.end()) {
                httplib::Client cli(target.host, target.port);
                cli.set_connection_timeout(3, 0);
                cli.set_read_timeout(5, 0);

                httplib::Headers headers = {
                    {"Authorization", auth_hdr},
                    {"Content-Type",  "application/json"},
                    {"X-CTS-User",    sess.username},
                    {"X-CTS-Role",    sess.role}
                };

                const std::string upstream_path = target.prefix + "/entitlements/" + target_user + "/" + target_app;
                CTS_DEBUG_TRACE("CTS-ENTITLEMENTS", "Forwarding PUT -> " + target.host + ":" +
                                                    std::to_string(target.port) + upstream_path);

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
    // ENDPOINT MANAGEMENT & TWO-QR MOBILE / TABLET KEYCHAIN ENROLMENT
    // --------------------------------------------------------------------------
    mtls_svr.Get("/api/v1/devices", [](const httplib::Request& req, httplib::Response& res) {
        SessionData sess{};
        if (!lookup_active_session(req, sess) || sess.role != "Administrator") {
            res.status = 403;
            return;
        }
        res.set_content(CTS::DB::get_all_devices_json(), "application/json");
    });

    mtls_svr.Delete(R"(/api/v1/devices/([0-9a-fA-F-]{36}))", [](const httplib::Request& req, httplib::Response& res) {
        SessionData sess{};
        if (!lookup_active_session(req, sess) || sess.role != "Administrator") {
            res.status = 403;
            return;
        }
        const std::string dev_id = req.matches[1].str();
        if (!CTS::DB::revoke_device(dev_id, sess.username)) {
            res.status = 404;
            res.set_content("{\"error\":\"Endpoint not found.\"}", "application/json");
            return;
        }
        purge_sessions_for_device(dev_id);
        g_global_state_version.fetch_add(1);
        res.set_content("{\"status\":\"success\"}", "application/json");
    });

    mtls_svr.Post("/api/v1/devices/mobile-web/enrol", [&cfg](const httplib::Request& req, httplib::Response& res) {
        SessionData sess{};
        if (!lookup_active_session(req, sess) || sess.role != "Administrator" || sess.device_type == "mobile_web") {
            res.status = 403;
            res.set_content("{\"error\":\"Desktop Administrator session required to pair mobile endpoints.\"}", "application/json");
            return;
        }

        try {
            const auto body = nlohmann::json::parse(req.body);
            const std::string machine_name = body.value("machine_name", "");
            const std::string platform     = body.value("target_platform", "ios");
            const std::string target_user  = body.value("username", sess.username);

            if (!CTS::Validate::is_valid_machine_name(machine_name) ||
                (platform != "ios" && platform != "android") ||
                !CTS::Validate::is_valid_username(target_user)) {
                res.status = 400;
                res.set_content("{\"error\":\"Invalid machine_name, platform, or username.\"}", "application/json");
                return;
            }

            const std::string target_uid = CTS::DB::get_user_id_by_username(target_user);
            if (target_uid.empty()) {
                res.status = 404;
                res.set_content("{\"error\":\"Target operator not found.\"}", "application/json");
                return;
            }

            // 1. Generate WireGuard Curve25519 keypair for the mobile split-tunnel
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

            // 2. Generate 8-digit PKCS#12 unlock PIN (shown once on desktop screen)
            const std::string p12_pin = std::to_string(randombytes_uniform(90000000U) + 10000000U);

            // 3. Mint signed mobile_web mTLS certificate & encrypted PKCS#12 bundle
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

            // 4. Allocate deterministic IP in trusted subnet & commit 1:1 mobile_web device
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
                                               machine_name + "' (" + platform + ") at " + assigned_ip);
            CTS::DB::sync_wireguard_conf();
            g_global_state_version.fetch_add(1);

            // Build QR 1 (Standard WireGuard Split-Tunnel INI) & QR 2 (Internal Keychain URL)
            std::ostringstream wg_ini;
            wg_ini << "[Interface]\n"
                   << "PrivateKey = " << sk_b64.data() << "\n"
                   << "Address = " << assigned_ip << "/32\n"
                   << "DNS = " << cfg.vpn_gateway_ip << "\n\n"
                   << "[Peer]\n"
                   << "PublicKey = " << cfg.vpn_server_pubkey << "\n"
                   << "Endpoint = " << cfg.vpn_external_ip << ":" << cfg.vpn_port << "\n"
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
        if (!lookup_active_session(req, sess) || sess.role != "Administrator" || sess.device_type == "mobile_web") {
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
    // SCOPED WARRANT PIPELINE & HASH-CHAINED SECURITY AUDIT LOG ROUTES
    // --------------------------------------------------------------------------
    mtls_svr.Get("/api/v1/warrants", [](const httplib::Request& req, httplib::Response& res) {
        SessionData sess{};
        if (!lookup_active_session(req, sess) || sess.role != "Administrator" || sess.device_type == "mobile_web") {
            res.status = 403;
            return;
        }
        res.set_content(CTS::DB::get_all_warrants_json(), "application/json");
    });

    mtls_svr.Post("/api/v1/warrants", [](const httplib::Request& req, httplib::Response& res) {
        SessionData sess{};
        if (!lookup_active_session(req, sess) || sess.role != "Administrator" || sess.device_type == "mobile_web") {
            res.status = 403;
            return;
        }
        try {
            const auto b = nlohmann::json::parse(req.body);
            int hours = 24;
            if (b.contains("valid_hours")) {
                hours = b["valid_hours"].is_string()
                            ? std::stoi(b["valid_hours"].get< std::string >())
                            : b["valid_hours"].get< int >();
            }
            std::string err;
            if (!CTS::DB::create_warrant_authorisation(
                    b.value("warrant_reference", ""),
                    b.value("issuing_authority", ""),
                    b.value("document_sha256", ""),
                    b.value("target_user_id", ""),
                    b.value("allowed_route_prefix", ""),
                    hours,
                    sess.user_id,
                    sess.username,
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
        if (!lookup_active_session(req, sess) || sess.role != "Administrator" || sess.device_type == "mobile_web") {
            res.status = 403;
            return;
        }
        if (!CTS::DB::revoke_warrant_authorisation(req.matches[1].str(), sess.username)) {
            res.status = 404;
            res.set_content("{\"error\":\"Warrant not found.\"}", "application/json");
            return;
        }
        g_global_state_version.fetch_add(1);
        res.set_content("{\"status\":\"success\"}", "application/json");
    });

    mtls_svr.Get("/api/v1/audit-log", [](const httplib::Request& req, httplib::Response& res) {
        SessionData sess{};
        if (!lookup_active_session(req, sess) || (sess.role != "Administrator" && sess.role != "Auditor")) {
            res.status = 403;
            return;
        }
        res.set_content(CTS::DB::get_security_audit_log_json(250), "application/json");
    });

    mtls_svr.Post("/api/v1/admin/provision", [&cfg](const httplib::Request& req, httplib::Response& res) {
        SessionData sess{};
        if (!lookup_active_session(req, sess) || sess.role != "Administrator" || sess.device_type == "mobile_web") {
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
    // PLANE B mTLS API DISCOVERY, COMPILED-IN PLUGINS & AGNOSTIC TRAFFIC COP
    // Cel-Tech-Serv Pty Ltd - CTS Zero Trust Engine (AGPL-3.0-or-later)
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
        out_caller.device_id         = sess.device_id;
        out_caller.device_type       = sess.device_type;
        out_caller.bound_cert_sha256 = sess.bound_cert_sha256;
        CTS::DB::check_active_warrant(sess.username, req.path, out_caller.warrant_reference);
        return true;
    };

    if (!CTS::Plugin::initialise_and_mount_plugins(
            mtls_svr,
            resolve_plugin_caller,
            []() { g_global_state_version.fetch_add(1); })) {
        return EXIT_FAILURE;
    }

    auto forward_to_registered_app_container = [](const httplib::Request& req, httplib::Response& res) {
        std::string token;
        SessionData session_snapshot{};
        if (!extract_bearer_token(req, token) || !lookup_active_session(req, session_snapshot)) {
            res.status = 401;
            res.set_content("{\"error\":\"Unauthorized.\"}", "application/json");
            return;
        }

        RouteTarget target{};
        if (!match_active_gateway_route(req.path, target)) {
            CTS_DEBUG_TRACE("CTS-PROXY", "Unmatched app route (app not present/registered): " + req.method + " " + req.path);
            res.status = 404;
            res.set_content("{\"error\":\"Requested app route is not currently registered.\"}", "application/json");
            return;
        }

        if (session_snapshot.device_type == "mobile_web") {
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

        std::string warrant_ref;
        CTS::DB::check_active_warrant(session_snapshot.username, req.path, warrant_ref);

        httplib::Client cli(target.host, target.port);
        cli.set_connection_timeout(5, 0);
        cli.set_read_timeout(15, 0);

        const std::string ctype = req.has_header("Content-Type")
                                      ? req.get_header_value("Content-Type")
                                      : "application/json";

        httplib::Headers proxy_headers = {
            {"Authorization",     "Bearer " + token},
            {"Content-Type",      ctype},
            {"X-CTS-User",        session_snapshot.username},
            {"X-CTS-User-Id",     session_snapshot.user_id},
            {"X-CTS-Role",        session_snapshot.role},
            {"X-CTS-Device-Type", session_snapshot.device_type}
        };
        if (!warrant_ref.empty()) {
            proxy_headers.emplace("X-CTS-Warrant-Ref", warrant_ref);
        }

        const std::string forward_uri = build_forward_path_with_query(req);
        CTS_DEBUG_TRACE("CTS-PROXY", "Forwarding " + req.method + " " + forward_uri +
                                     " (" + std::to_string(req.body.size()) + " bytes) -> " +
                                     target.host + ":" + std::to_string(target.port));

        httplib::Result proxy_res;
        if (req.method == "GET") {
            proxy_res = cli.Get(forward_uri, proxy_headers);
        } else if (req.method == "POST") {
            proxy_res = cli.Post(forward_uri, proxy_headers, req.body, ctype);
        } else if (req.method == "PUT") {
            proxy_res = cli.Put(forward_uri, proxy_headers, req.body, ctype);
        } else if (req.method == "DELETE") {
            proxy_res = cli.Delete(forward_uri, proxy_headers, req.body, ctype);
        } else {
            res.status = 405;
            res.set_content("{\"error\":\"HTTP method not permitted.\"}", "application/json");
            return;
        }

        if (!proxy_res) {
            res.status = 502;
            res.set_content("{\"error\":\"Bad Gateway: Sovereign app container unreachable.\"}", "application/json");
            return;
        }

        res.status = proxy_res->status;
        const std::string out_ct = proxy_res->has_header("Content-Type")
                                       ? proxy_res->get_header_value("Content-Type")
                                       : "application/json";
        res.set_content(proxy_res->body, out_ct);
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
}