// ==============================================================================
// CTS ZERO TRUST ENGINE SOFTWARE MASTER SDUI - UNIVERSAL CATALOGUE (HEADER)
// Copyright (C) 2026 Cel-Tech-Serv Pty Ltd (https://celtechserv.com)
//
// License: GNU Affero General Public License v3.0 or later (AGPL-3.0-or-later)
// Attribution to Cel-Tech-Serv Pty Ltd must be preserved in all redistributions
// and derivative works in accordance with AGPLv3 Section 7.
// ==============================================================================
// ARCHITECTURE NOTE:
// Both the CTS Zero Trust Engine and the Avalonia / Mobile-Web clients act as
// dumb, agnostic transport and rendering layers. Plugged-in sovereign apps
// (OSL, OSVMS, OSSC, OSJM, OSIM, OSPM) define their entire UI declaratively
// using these 24 primitives. Server-side pruning removes unauthorised role or
// mobile_web elements BEFORE any JSON leaves the mTLS gateway.
// ==============================================================================
#pragma once

#include "cstdint"
#include "db_engine.hpp"
#include "memory"
#include "nlohmann/json.hpp"
#include "string"
#include "string_view"
#include "utility"
#include "vector"
#include "unordered_set"

namespace CTS {
namespace SDUI {

// ------------------------------------------------------------------------------
// ACTION BEHAVIOUR ENUMERATION
// Controls how the dumb renderer interacts with the Layer-7 mTLS Gateway.
// ------------------------------------------------------------------------------
enum class ActionType {
    ApiCall_Active,   // Mutating or interactive REST call; refreshes idle TTL
    ApiCall_Silent,   // Background polling REST call; does NOT refresh idle TTL
    Download_Stream,  // Authenticated binary stream (PDF/CSV/file export)
    Modal_Open        // Opens a nested SDUI modal/drawer payload locally
};

std::string action_type_to_string(ActionType type);

// ------------------------------------------------------------------------------
// ZERO-TRUST ACCESS & SURFACE VISIBILITY POLICY
// Evaluated on the server before JSON serialisation to the client.
// NOTE: mobile_web_allowed defaults to FALSE (default-deny for browsers) on
// top-level apps and mutating controls unless explicitly opted in.
// ------------------------------------------------------------------------------
struct AccessPolicy {
    std::string requires_role{};       // Empty = any authenticated role
    bool desktop_allowed{true};        // Avalonia desktop client (.cai multi-user)
    bool mobile_app_allowed{true};     // Native mobile client (.cai single-user)
    bool mobile_web_allowed{false};    // Mobile/Tablet browser mTLS portal
};

// ------------------------------------------------------------------------------
// BASE COMPONENT CONTRACT
// ------------------------------------------------------------------------------
class Component {
protected:
    AccessPolicy policy_{};

    // Injects Cel-Tech-Serv Pty Ltd brand attribution and Zero-Trust surface
    // gating metadata into every serialised component node.
    void apply_common_metadata(nlohmann::json& j) const;

public:
    virtual ~Component() = default;

    Component& set_requires_role(std::string_view role);
    Component& set_mobile_web_allowed(bool allowed) noexcept;
    Component& set_access_policy(const AccessPolicy& policy);

    const AccessPolicy& access_policy() const noexcept { return policy_; }

    virtual nlohmann::json to_json() const = 0;
};

using ComponentPtr = std::shared_ptr< Component >;

// ==============================================================================
// GROUP 1: LAYOUT & STRUCTURAL CONTAINERS (7 PRIMITIVES)
// ==============================================================================

// 1. STACK PANEL (Vertical or Horizontal linear flow)
class StackPanel : public Component {
private:
    std::string orientation_; // "vertical" or "horizontal"
    int spacing_;
    std::vector< ComponentPtr > children_;

public:
    explicit StackPanel(std::string_view orientation = "vertical", int spacing = 12);
    void add_child(ComponentPtr child);
    nlohmann::json to_json() const override;
};

// 2. GRID PANEL (Multi-column responsive dashboard grid; collapses on mobile_web)
class GridPanel : public Component {
private:
    int columns_;
    int gap_;
    std::vector< ComponentPtr > children_;

public:
    explicit GridPanel(int columns = 3, int gap = 16);
    void add_child(ComponentPtr child);
    nlohmann::json to_json() const override;
};

// 3. SPLIT VIEW (Master-Detail workspace; stacks vertically on narrow screens)
class SplitView : public Component {
private:
    double master_ratio_;
    ComponentPtr master_pane_;
    ComponentPtr detail_pane_;

public:
    SplitView(ComponentPtr master_pane, ComponentPtr detail_pane, double master_ratio = 0.35);
    nlohmann::json to_json() const override;
};

// 4. CARD (Titled visual container for grouping related widgets/forms)
class Card : public Component {
private:
    std::string title_;
    std::string subtitle_;
    std::string icon_;
    std::vector< ComponentPtr > children_;

public:
    explicit Card(std::string_view title, std::string_view subtitle = "", std::string_view icon = "");
    void add_child(ComponentPtr child);
    nlohmann::json to_json() const override;
};

// 5. TAB PANEL (Single workspace page inside a TabControl; supports 1..N children)
class TabPanel : public Component {
private:
    std::string title_;
    std::string icon_;
    std::vector< ComponentPtr > children_;

public:
    explicit TabPanel(std::string_view tab_title, std::string_view icon = "");
    TabPanel(std::string_view tab_title, ComponentPtr single_content, std::string_view icon = "");
    void add_child(ComponentPtr child);
    nlohmann::json to_json() const override;
};

// 6. TAB CONTROL (Master tabbed container holding multiple TabPanels)
class TabControl : public Component {
private:
    std::vector< ComponentPtr > tabs_;

public:
    TabControl();
    void add_tab(ComponentPtr tab);
    nlohmann::json to_json() const override;
};

// 7. ACCORDION (Collapsible disclosure sections for dense audit/config details)
class Accordion : public Component {
private:
    struct Section {
        std::string header;
        bool expanded_by_default{false};
        ComponentPtr content;
    };
    std::vector< Section > sections_;

public:
    Accordion();
    void add_section(std::string_view header, ComponentPtr content, bool expanded = false);
    nlohmann::json to_json() const override;
};

// ==============================================================================
// GROUP 2: DATA DISPLAY & TELEMETRY PRIMITIVES (8 PRIMITIVES)
// ==============================================================================

// 8. TEXT BLOCK (Headings, body descriptions, monospace technical strings)
class TextBlock : public Component {
private:
    std::string text_;
    std::string variant_; // "h1", "h2", "h3", "body", "caption", "mono"

public:
    explicit TextBlock(std::string_view text, std::string_view variant = "body");
    nlohmann::json to_json() const override;
};

// 9. ALERT BANNER (Inline contextual status/security callout)
class AlertBanner : public Component {
private:
    std::string severity_; // "info", "success", "warning", "danger"
    std::string title_;
    std::string message_;

public:
    AlertBanner(std::string_view severity, std::string_view title, std::string_view message);
    nlohmann::json to_json() const override;
};

// 10. STAT CARD / KPI TILE (High-visibility dashboard metric)
class StatCard : public Component {
private:
    std::string stat_id_;
    std::string label_;
    std::string fetch_endpoint_;
    std::string value_key_;
    std::string trend_key_;
    std::string icon_;
    ActionType behaviour_;

public:
    StatCard(std::string_view id,
             std::string_view label,
             std::string_view endpoint,
             std::string_view value_key,
             std::string_view trend_key = "",
             std::string_view icon = "Activity",
             ActionType behaviour = ActionType::ApiCall_Silent);
    nlohmann::json to_json() const override;
};

// 11. DATA GRID (Structured ledger/table with typed columns & per-row actions)
struct GridColumnSpec {
    std::string key;
    std::string header;
    std::string format{"text"}; // "text", "currency", "date", "datetime", "badge", "boolean", "mono"
    std::string width{"auto"};
};

struct GridRowAction {
    std::string label;
    std::string endpoint_template; // e.g. "/api/v1/users/{user_id}/status"
    std::string http_method{"POST"};
    std::string style_class{"secondary"};
    bool requires_confirm{false};
    bool mobile_web_allowed{false};
    std::string requires_role{};
};

class DataGrid : public Component {
private:
    std::string grid_id_;
    std::string fetch_endpoint_;
    std::string row_key_;
    ActionType refresh_behaviour_;
    bool searchable_;
    bool paginated_;
    std::vector< std::string > legacy_columns_;
    std::vector< GridColumnSpec > rich_columns_;
    std::vector< GridRowAction > row_actions_;

public:
    DataGrid(std::string_view id,
             std::string_view endpoint,
             ActionType behaviour = ActionType::ApiCall_Active,
             std::string_view row_key = "id",
             bool searchable = true,
             bool paginated = true);

    // Backward-compatible simple column header (matches osl_core.json)
    void add_column(std::string_view header_name);

    // Typed column definition for currency/badge/date formatting
    void add_rich_column(const GridColumnSpec& col);

    // Per-row action button (individually pruned by role and mobile_web_allowed)
    void add_row_action(const GridRowAction& row_action);

    nlohmann::json to_json() const override;
};

// 12. KEY-VALUE LIST (Two-column read-only inspector for records/certificates)
class KeyValueList : public Component {
private:
    std::string list_id_;
    std::string fetch_endpoint_;
    ActionType behaviour_;
    std::vector< std::pair< std::string, std::string > > key_labels_;

public:
    KeyValueList(std::string_view id,
                 std::string_view endpoint,
                 ActionType behaviour = ActionType::ApiCall_Active);
    void add_field(std::string_view json_key, std::string_view display_label);
    nlohmann::json to_json() const override;
};

// 13. TREE VIEW (Hierarchical navigator for Chart of Accounts / Site Plans)
class TreeView : public Component {
private:
    std::string tree_id_;
    std::string fetch_endpoint_;
    std::string select_endpoint_;
    ActionType behaviour_;

public:
    TreeView(std::string_view id,
             std::string_view fetch_endpoint,
             std::string_view select_endpoint = "",
             ActionType behaviour = ActionType::ApiCall_Active);
    nlohmann::json to_json() const override;
};

// 14. TIMELINE FEED (Chronological audit log, ANPR event feed, or job history)
class TimelineFeed : public Component {
private:
    std::string feed_id_;
    std::string fetch_endpoint_;
    int max_items_;
    ActionType behaviour_;

public:
    TimelineFeed(std::string_view id,
                 std::string_view endpoint,
                 int max_items = 100,
                 ActionType behaviour = ActionType::ApiCall_Silent);
    nlohmann::json to_json() const override;
};

// 15. CHART WIDGET (Declarative bar/line/doughnut visualiser)
class ChartWidget : public Component {
private:
    std::string chart_id_;
    std::string chart_type_; // "bar", "line", "doughnut"
    std::string title_;
    std::string fetch_endpoint_;
    std::string x_key_;
    std::vector< std::string > y_keys_;
    ActionType behaviour_;

public:
    ChartWidget(std::string_view id,
                std::string_view chart_type,
                std::string_view title,
                std::string_view endpoint,
                std::string_view x_key,
                const std::vector< std::string >& y_keys,
                ActionType behaviour = ActionType::ApiCall_Silent);
    nlohmann::json to_json() const override;
};

// ==============================================================================
// GROUP 3: INPUTS, FORMS & ACTION TRIGGERS (5 PRIMITIVES)
// ==============================================================================

// 16. ACTION FORM (Supports 14 typed field inputs with server submission)
struct FormFieldSpec {
    std::string name;
    std::string label;
    std::string type{"text"}; // text, password, email, number, currency, date, datetime, time, textarea, select, checkbox, toggle, readonly, file_upload
    std::string placeholder{};
    bool required{true};
    std::string default_value{};
    std::vector< std::pair< std::string, std::string > > static_options{}; // value, label
    std::string options_endpoint{}; // Dynamic dropdown populate endpoint
    std::string accept_mime{};      // For file_upload (e.g. "image/png,image/jpeg")
    std::size_t max_bytes{0};
};

class ActionForm : public Component {
private:
    std::string form_id_;
    std::string title_;
    std::string target_endpoint_;
    std::string http_method_;
    std::string submit_text_;
    ActionType behaviour_;
    std::vector< FormFieldSpec > fields_;

public:
    ActionForm(std::string_view id,
               std::string_view title,
               std::string_view target_endpoint,
               std::string_view submit_text = "Submit",
               std::string_view http_method = "POST",
               ActionType behaviour = ActionType::ApiCall_Active);

    void add_field(const FormFieldSpec& field);
    nlohmann::json to_json() const override;
};

// 17. BUTTON (Standard REST / Download trigger)
class Button : public Component {
private:
    std::string label_;
    std::string endpoint_;
    std::string http_method_;
    ActionType behaviour_;
    std::string style_class_;
    std::string icon_;

public:
    Button(std::string_view btn_label,
           std::string_view target_endpoint,
           ActionType type = ActionType::ApiCall_Active,
           std::string_view css_class = "primary",
           std::string_view http_method = "POST",
           std::string_view icon = "");
    nlohmann::json to_json() const override;
};

// 18. MODAL BUTTON (Triggers a popup modal hosting an ActionForm or Component)
class ModalButton : public Component {
private:
    std::string text_;
    std::string modal_title_;
    std::string style_class_;
    std::string icon_;
    ComponentPtr modal_content_;

public:
    ModalButton(std::string_view btn_text,
                ComponentPtr modal_content,
                std::string_view modal_title = "",
                std::string_view style_class = "primary",
                std::string_view icon = "Add");
    nlohmann::json to_json() const override;
};

// 19. CONFIRM BUTTON (Two-step confirmation guard for destructive actions)
class ConfirmButton : public Component {
private:
    std::string label_;
    std::string confirm_title_;
    std::string confirm_message_;
    std::string endpoint_;
    std::string http_method_;
    std::string style_class_;

public:
    ConfirmButton(std::string_view label,
                  std::string_view confirm_title,
                  std::string_view confirm_message,
                  std::string_view target_endpoint,
                  std::string_view http_method = "DELETE",
                  std::string_view style_class = "danger");
    nlohmann::json to_json() const override;
};

// 20. SEARCH & FILTER BAR (Binds query parameters to a target DataGrid/Feed)
class SearchFilterBar : public Component {
private:
    std::string bar_id_;
    std::string target_component_id_;
    std::string query_param_;
    std::string placeholder_;

public:
    SearchFilterBar(std::string_view id,
                    std::string_view target_component_id,
                    std::string_view placeholder = "Filter records...",
                    std::string_view query_param = "q");
    nlohmann::json to_json() const override;
};

// ==============================================================================
// GROUP 4: MEDIA, FLOORPLANS, CONSOLE & QR PAIRING (4 PRIMITIVES)
// ==============================================================================

// 21. MEDIA STREAM TILE (OSVMS proxied MJPEG / HLS / Snapshot camera tile)
class MediaStreamTile : public Component {
private:
    std::string tile_id_;
    std::string title_;
    std::string stream_endpoint_;
    std::string snapshot_endpoint_;
    std::string protocol_; // "mjpeg", "hls", "snapshot_poll"
    std::string ptz_action_prefix_;

public:
    MediaStreamTile(std::string_view id,
                    std::string_view title,
                    std::string_view stream_endpoint,
                    std::string_view snapshot_endpoint,
                    std::string_view protocol = "snapshot_poll",
                    std::string_view ptz_action_prefix = "");
    nlohmann::json to_json() const override;
};

// 22. DOCUMENT VIEWER (OSL PDF invoices/receipts & OSPM SVG floorplan viewer)
class DocumentViewer : public Component {
private:
    std::string viewer_id_;
    std::string title_;
    std::string source_endpoint_;
    std::string doc_type_; // "pdf", "image", "svg_plan"

public:
    DocumentViewer(std::string_view id,
                   std::string_view title,
                   std::string_view source_endpoint,
                   std::string_view doc_type = "pdf");
    nlohmann::json to_json() const override;
};

// 23. TERMINAL SESSION (OSSC proxied console; desktop-locked by default)
class TerminalSession : public Component {
private:
    std::string term_id_;
    std::string title_;
    std::string session_endpoint_;
    bool read_only_;

public:
    TerminalSession(std::string_view id,
                    std::string_view title,
                    std::string_view session_endpoint,
                    bool read_only = false);
    nlohmann::json to_json() const override;
};

// 24. QR CODE DISPLAY (Renders time-bombed pairing payloads for Mobile Enrolment)
class QrCodeDisplay : public Component {
private:
    std::string qr_id_;
    std::string title_;
    std::string source_endpoint_;
    std::string caption_;
    int refresh_seconds_;

public:
    QrCodeDisplay(std::string_view id,
                  std::string_view title,
                  std::string_view source_endpoint,
                  std::string_view caption = "",
                  int refresh_seconds = 0);
    nlohmann::json to_json() const override;
};

// ==============================================================================
// APP BUILDER & SERVER-SIDE ZERO-TRUST AGGREGATOR / PRUNER
// ==============================================================================
class AppLayout {
private:
    std::string app_id_;
    std::string app_title_;
    std::string icon_;
    AccessPolicy policy_{};
    ComponentPtr root_component_;

public:
    AppLayout(std::string_view id, std::string_view title, std::string_view icon = "Apps");

    AppLayout& set_requires_role(std::string_view role);
    AppLayout& set_mobile_web_allowed(bool allowed) noexcept;
    void set_root(ComponentPtr root);

    nlohmann::json to_json() const;
    std::string render() const;
};

// ==============================================================================
// [LANDMARK START: SECTION_SDUI_DYNAMIC_CONTROL_PANEL_AND_STUDIO_DECLS]
// DYNAMIC ADMIN CONTROL PANEL, APP RBAC SUB-MENUS & WYSIWYG STUDIO HOOKS
// Copyright (C) 2026 Cel-Tech-Serv Pty Ltd - License: AGPL-3.0-or-later
// ==============================================================================

// Represents an RBAC / administration sub-menu TabPanel dynamically registered
// over AF_UNIX app_registry.sock by a running external apps/ container.
struct DynamicAdminTabSpec {
    std::string owner_app_id{};
    nlohmann::json tab_panel_json{};
};

// Auto-generates the caller-scoped Administration Control Panel ('admin_identity')
// directly from C++ primitives (Tenancies & Realms, Scoped Operators & RBAC,
// Grafted App RBAC Sub-Menus, Scoped Endpoints & 2-QR, Root-only Forensic
// Digital Warrants, and Scoped SHA-256 Security Audit Chain).
nlohmann::json build_dynamic_admin_control_panel_json(
    const CTS::DB::CallerIdentityScope& caller,
    const std::vector< DynamicAdminTabSpec >& dynamic_admin_tabs);

// Atomically writes the canonical source-generated admin_provision.json to
// sdui_apps.d/ on boot and whenever app RBAC sub-menus register or deregister.
bool sync_generated_admin_manifest_to_disk(
    const std::vector< DynamicAdminTabSpec >& dynamic_admin_tabs);

// Loads sdui_core.json, injects the live C++ source-generated Administration
// Control Panel for authorised callers, loads active sdui_apps.d/*.json manifests
// via race-free openat(O_NOFOLLOW | O_CLOEXEC), and prunes by tenancy/role/surface.
bool build_filtered_dashboard_json(
    const CTS::DB::CallerIdentityScope& caller,
    std::string_view caller_device_type,
    const std::unordered_set< std::string >& active_app_ids,
    const std::vector< DynamicAdminTabSpec >& dynamic_admin_tabs,
    std::string& out_json);

// Loads per-user SDUI extension tabs from user_extensions.d/ strictly matching
// target_user_id (or global extensions) and prunes by role and caller_device_type.
bool build_filtered_user_extensions_json(std::string_view target_user_id,
                                         std::string_view caller_role,
                                         std::string_view caller_device_type,
                                         std::string& out_json);

// Returns the machine-readable schema of all 24 supported SDUI primitives,
// field types, roles, and WYSIWYG design_mode properties.
std::string get_component_catalogue_schema_json();

// Validates a standalone SDUI component node tree (e.g. a registered app's
// admin_tabs TabPanel or a WYSIWYG preview subtree) against CWE-20 rules.
bool validate_sdui_component_node(const nlohmann::json& node,
                                  std::string& out_error,
                                  int max_depth = 18);

// Validates a full AppLayout manifest against CWE-20 component type allow-lists,
// relative endpoint rules, and maximum nesting depth.
bool validate_sdui_app_manifest(const nlohmann::json& manifest,
                                std::string& out_error,
                                int max_depth = 18);

// Network-isolated layout catalogue & reader for the standalone WYSIWYG SDUI
// Layout Studio container (eliminates shared filesystem mounts across containers).
bool list_sdui_app_manifests_json(std::string& out_json);
bool read_sdui_app_manifest_json(std::string_view app_id,
                                 std::string& out_json,
                                 std::string& out_error);

// Atomically validates and persists an SDUI app layout into sdui_apps.d/ using
// openat() + fsync() + renameat().
bool save_sdui_app_manifest_atomic(std::string_view app_id,
                                   const std::string& raw_manifest_json,
                                   bool allow_engine_override,
                                   std::string& out_error);
// ==============================================================================
// [LANDMARK END: SECTION_SDUI_DYNAMIC_CONTROL_PANEL_AND_STUDIO_DECLS]
// ==============================================================================
} // namespace SDUI
} // namespace CTS