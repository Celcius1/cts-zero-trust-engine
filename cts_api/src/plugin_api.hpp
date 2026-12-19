// ==============================================================================
// CTS ZERO TRUST ENGINE - COMPILED-IN PLUGIN ABI & REST DISCOVERY CATALOGUE
// Copyright (C) 2026 Cel-Tech-Serv Pty Ltd (https://celtechserv.com)
//
// License: GNU Affero General Public License v3.0 or later (AGPL-3.0-or-later)
// Attribution to Cel-Tech-Serv Pty Ltd must be preserved in all redistributions
// and derivative works in accordance with AGPLv3 Section 7.
// ==============================================================================
#pragma once

#include "functional"
#include "nlohmann/json.hpp"
#include "string"
#include "string_view"
#include "unordered_map"
#include "utility"
#include "vector"

namespace httplib {
class Server;
struct Request;
} // namespace httplib

namespace CTS {
namespace Plugin {

// ==============================================================================
// SECTION 1: AUTHENTICATED CALLER & HTTP ENVELOPE TYPES FOR COMPILED PLUGINS
// Decouples plugins/*.cpp from cpp-httplib internals while enforcing RBAC,
// mobile_web surface policy, and mTLS channel-bound Dual-TTL sessions.
// ==============================================================================
struct CallerContext {
    std::string user_id{};
    std::string username{};
    std::string role{};
    std::string device_id{};
    std::string device_type{};         // "desktop", "mobile", or "mobile_web"
    std::string bound_cert_sha256{};
    std::string warrant_reference{};
};

struct PluginRequest {
    std::string method{};
    std::string path{};
    std::string remote_addr{};
    std::string content_type{};
    std::string body{};
    std::vector< std::string > path_params{};
    std::unordered_map< std::string, std::string > query_params{};
    CallerContext caller{};
};

struct PluginResponse {
    int status{200};
    std::string content_type{"application/json"};
    std::string body{};
    std::vector< std::pair< std::string, std::string > > extra_headers{};

    static PluginResponse json(int http_status, const nlohmann::json& payload);
    static PluginResponse error(int http_status, std::string_view message);
};

using PluginHandler = std::function< PluginResponse(const PluginRequest&, const std::function< void() >& bump_state) >;

// ==============================================================================
// SECTION 2: PLUGIN ENDPOINT DECLARATION & SELF-REGISTRATION BUILDER
// ==============================================================================
struct PluginEndpoint {
    std::string method{};                        // "GET", "POST", "PUT", "DELETE"
    std::string path_display{};                  // Human/SDK route, e.g. "/api/v1/plugins/diag/status"
    std::string path_regex{};                    // Optional regex with capture groups; empty = exact match
    std::string summary{};                       // Concise description shown in single-curl discovery
    std::vector< std::string > allowed_roles{};  // Empty = any authenticated role; Administrator always permitted
    bool mobile_web_allowed{false};              // Default-deny for limited mobile_web browsers
    std::string request_schema{};                // Optional JSON/query input hints for developers
    std::string response_schema{};               // Optional JSON output example for developers
    PluginHandler handler{};
};

class PluginBuilder {
private:
    std::string plugin_id_;
    std::string display_name_;
    std::string version_;
    std::string description_;
    std::vector< PluginEndpoint > endpoints_;

public:
    PluginBuilder(std::string_view plugin_id,
                  std::string_view display_name,
                  std::string_view version,
                  std::string_view description);

    PluginBuilder& add_endpoint(PluginEndpoint endpoint);

    const std::string& plugin_id() const noexcept { return plugin_id_; }
    const std::string& display_name() const noexcept { return display_name_; }
    const std::string& version() const noexcept { return version_; }
    const std::string& description() const noexcept { return description_; }
    const std::vector< PluginEndpoint >& endpoints() const noexcept { return endpoints_; }
};

using PluginInitFn = void (*)(PluginBuilder&);

class AutoRegistrar {
public:
    AutoRegistrar(const char* plugin_id,
                  const char* display_name,
                  const char* version,
                  const char* description,
                  PluginInitFn init_fn) noexcept;
};

#define CTS_REGISTER_PLUGIN(unique_tag, plugin_id_str, name_str, ver_str, desc_str, init_fn) \
    namespace {                                                                              \
    const ::CTS::Plugin::AutoRegistrar g_cts_plugin_registrar_##unique_tag(                  \
        (plugin_id_str), (name_str), (ver_str), (desc_str), (init_fn));                      \
    }

// ==============================================================================
// SECTION 3: ENGINE MOUNTING & SINGLE-CURL REST API DISCOVERY HOOKS
// ==============================================================================
struct ActiveAppRouteDoc {
    std::string app_id{};
    std::string prefix{};
    std::vector< std::string > managed_apps{};
    bool mobile_web_allowed{false};
    std::vector< std::string > mobile_web_methods{};
    std::vector< std::string > mobile_web_prefixes{};
};

using SessionResolverFn = std::function< bool(const httplib::Request&, CallerContext&) >;

// Validates all compiled-in plugins against CWE-20 rules, protects reserved core
// routes from shadowing, mounts handlers onto Plane B, and populates discovery.
bool initialise_and_mount_plugins(httplib::Server& mtls_svr,
                                  const SessionResolverFn& session_resolver,
                                  const std::function< void() >& bump_state_fn);

// Prevents external AF_UNIX apps/ containers from shadowing compiled-in plugin paths
bool conflicts_with_plugin_route(std::string_view candidate_prefix) noexcept;

// Generates the live REST API catalogue (JSON or aligned plain-text table)
bool build_api_discovery_payload(const std::vector< ActiveAppRouteDoc >& active_apps,
                                 std::string_view format_query,
                                 std::string_view source_filter,
                                 std::string& out_body,
                                 std::string& out_content_type,
                                 std::string& out_error);

} // namespace Plugin
} // namespace CTS