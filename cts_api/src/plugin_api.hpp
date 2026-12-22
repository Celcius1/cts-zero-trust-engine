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
// ==============================================================================
struct CallerContext {
    std::string user_id{};
    std::string username{};
    std::string role{};
    std::string tenancy_id{"root"};
    std::string parent_tenancy_id{};
    std::string tenancy_tier{"ROOT"};
    bool is_server_owner{false};
    std::string device_id{};
    std::string device_type{};         // "desktop", "mobile", or "mobile_web"
    std::string bound_cert_sha256{};
    std::string warrant_reference{};
    std::string warrant_subject_tenancy{};
    std::string warrant_resource_scope{};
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
    std::string method{};
    std::string path_display{};
    std::string path_regex{};
    std::string summary{};
    std::vector< std::string > allowed_roles{};
    bool mobile_web_allowed{false};
    std::string request_schema{};
    std::string response_schema{};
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
    std::size_t admin_tab_count{0};
    std::string layout_api_prefix{};
};

using SessionResolverFn = std::function< bool(const httplib::Request&, CallerContext&) >;

bool initialise_and_mount_plugins(httplib::Server& mtls_svr,
                                  const SessionResolverFn& session_resolver,
                                  const std::function< void() >& bump_state_fn);

bool conflicts_with_plugin_route(std::string_view candidate_prefix) noexcept;

bool build_api_discovery_payload(const std::vector< ActiveAppRouteDoc >& active_apps,
                                 std::string_view format_query,
                                 std::string_view source_filter,
                                 std::string& out_body,
                                 std::string& out_content_type,
                                 std::string& out_error);

} // namespace Plugin
} // namespace CTS