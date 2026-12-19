// ==============================================================================
// CTS ZERO TRUST ENGINE SOFTWARE MASTER SDUI - UNIVERSAL CATALOGUE (IMPL)
// Copyright (C) 2026 Cel-Tech-Serv Pty Ltd (https://celtechserv.com)
//
// License: GNU Affero General Public License v3.0 or later (AGPL-3.0-or-later)
// Attribution to Cel-Tech-Serv Pty Ltd must be preserved in all redistributions
// and derivative works in accordance with AGPLv3 Section 7.
// ==============================================================================

#include "sdui.hpp"
#include "zero_trust_engine.hpp"

#include "algorithm"
#include "array"
#include "cerrno"
#include "cstring"
#include "dirent.h"
#include "fcntl.h"
#include "memory"
#include "sys/stat.h"
#include "unistd.h"
#include "atomic"
#include "unordered_set"

namespace CTS {
namespace SDUI {

// ==============================================================================
// ACTION ENUMERATION & BASE COMPONENT HELPERS
// ==============================================================================
std::string action_type_to_string(ActionType type) {
    switch (type) {
        case ActionType::ApiCall_Active:  return "api_call_active";
        case ActionType::ApiCall_Silent:  return "api_call_silent";
        case ActionType::Download_Stream: return "download_stream";
        case ActionType::Modal_Open:      return "modal_open";
    }
    return "api_call_active";
}

Component& Component::set_requires_role(std::string_view role) {
    policy_.requires_role = std::string(role);
    return *this;
}

Component& Component::set_mobile_web_allowed(bool allowed) noexcept {
    policy_.mobile_web_allowed = allowed;
    return *this;
}

Component& Component::set_access_policy(const AccessPolicy& policy) {
    policy_ = policy;
    return *this;
}

void Component::apply_common_metadata(nlohmann::json& j) const {
    if (!policy_.requires_role.empty()) {
        j["requires_role"] = policy_.requires_role;
    }
    j["mobile_web_allowed"] = policy_.mobile_web_allowed;
    j["surfaces"] = {
        {"desktop",    policy_.desktop_allowed},
        {"mobile",     policy_.mobile_app_allowed},
        {"mobile_web", policy_.mobile_web_allowed}
    };
    // Brand protection attribution lock for AGPLv3 forks
    j["metadata"]["provider"] = std::string(kVendorName);
    j["metadata"]["engine"]   = std::string(kEngineName);
    j["metadata"]["license"]  = std::string(kEngineLicense);
}

// ==============================================================================
// GROUP 1: LAYOUT & STRUCTURAL CONTAINERS
// ==============================================================================
StackPanel::StackPanel(std::string_view orientation, int spacing)
    : orientation_(orientation == "horizontal" ? "horizontal" : "vertical"),
      spacing_(spacing < 0 ? 0 : spacing) {
    policy_.mobile_web_allowed = true;
}

void StackPanel::add_child(ComponentPtr child) {
    if (child) {
        children_.push_back(std::move(child));
    }
}

nlohmann::json StackPanel::to_json() const {
    nlohmann::json j;
    j["type"] = "StackPanel";
    j["properties"]["orientation"] = orientation_;
    j["properties"]["spacing"]     = spacing_;
    j["children"] = nlohmann::json::array();
    for (const auto& ch : children_) {
        j["children"].push_back(ch->to_json());
    }
    apply_common_metadata(j);
    return j;
}

GridPanel::GridPanel(int columns, int gap)
    : columns_(columns < 1 ? 1 : (columns > 12 ? 12 : columns)),
      gap_(gap < 0 ? 0 : gap) {
    policy_.mobile_web_allowed = true;
}

void GridPanel::add_child(ComponentPtr child) {
    if (child) {
        children_.push_back(std::move(child));
    }
}

nlohmann::json GridPanel::to_json() const {
    nlohmann::json j;
    j["type"] = "GridPanel";
    j["properties"]["columns"] = columns_;
    j["properties"]["gap"]     = gap_;
    j["children"] = nlohmann::json::array();
    for (const auto& ch : children_) {
        j["children"].push_back(ch->to_json());
    }
    apply_common_metadata(j);
    return j;
}

SplitView::SplitView(ComponentPtr master_pane, ComponentPtr detail_pane, double master_ratio)
    : master_ratio_((master_ratio < 0.15 || master_ratio > 0.85) ? 0.35 : master_ratio),
      master_pane_(std::move(master_pane)),
      detail_pane_(std::move(detail_pane)) {
    policy_.mobile_web_allowed = true;
}

nlohmann::json SplitView::to_json() const {
    nlohmann::json j;
    j["type"] = "SplitView";
    j["properties"]["master_ratio"] = master_ratio_;
    j["children"] = nlohmann::json::array();
    if (master_pane_) {
        j["children"].push_back(master_pane_->to_json());
    }
    if (detail_pane_) {
        j["children"].push_back(detail_pane_->to_json());
    }
    apply_common_metadata(j);
    return j;
}

Card::Card(std::string_view title, std::string_view subtitle, std::string_view icon)
    : title_(title), subtitle_(subtitle), icon_(icon) {
    policy_.mobile_web_allowed = true;
}

void Card::add_child(ComponentPtr child) {
    if (child) {
        children_.push_back(std::move(child));
    }
}

nlohmann::json Card::to_json() const {
    nlohmann::json j;
    j["type"] = "Card";
    j["properties"]["title"]    = title_;
    j["properties"]["subtitle"] = subtitle_;
    j["properties"]["icon"]     = icon_;
    j["children"] = nlohmann::json::array();
    for (const auto& ch : children_) {
        j["children"].push_back(ch->to_json());
    }
    apply_common_metadata(j);
    return j;
}

TabPanel::TabPanel(std::string_view tab_title, std::string_view icon)
    : title_(tab_title), icon_(icon) {
    policy_.mobile_web_allowed = true;
}

TabPanel::TabPanel(std::string_view tab_title, ComponentPtr single_content, std::string_view icon)
    : title_(tab_title), icon_(icon) {
    policy_.mobile_web_allowed = true;
    if (single_content) {
        children_.push_back(std::move(single_content));
    }
}

void TabPanel::add_child(ComponentPtr child) {
    if (child) {
        children_.push_back(std::move(child));
    }
}

nlohmann::json TabPanel::to_json() const {
    nlohmann::json j;
    j["type"] = "TabPanel";
    j["properties"]["title"] = title_;
    if (!icon_.empty()) {
        j["properties"]["icon"] = icon_;
    }
    j["children"] = nlohmann::json::array();
    for (const auto& ch : children_) {
        j["children"].push_back(ch->to_json());
    }
    apply_common_metadata(j);
    return j;
}

TabControl::TabControl() {
    policy_.mobile_web_allowed = true;
}

void TabControl::add_tab(ComponentPtr tab) {
    if (tab) {
        tabs_.push_back(std::move(tab));
    }
}

nlohmann::json TabControl::to_json() const {
    nlohmann::json j;
    j["type"] = "TabControl";
    j["children"] = nlohmann::json::array();
    for (const auto& tab : tabs_) {
        j["children"].push_back(tab->to_json());
    }
    apply_common_metadata(j);
    return j;
}

Accordion::Accordion() {
    policy_.mobile_web_allowed = true;
}

void Accordion::add_section(std::string_view header, ComponentPtr content, bool expanded) {
    if (content) {
        sections_.push_back(Section{std::string(header), expanded, std::move(content)});
    }
}

nlohmann::json Accordion::to_json() const {
    nlohmann::json j;
    j["type"] = "Accordion";
    j["children"] = nlohmann::json::array();
    for (const auto& sec : sections_) {
        nlohmann::json item;
        item["type"] = "AccordionSection";
        item["properties"]["header"]   = sec.header;
        item["properties"]["expanded"] = sec.expanded_by_default;
        item["children"] = nlohmann::json::array({sec.content->to_json()});
        j["children"].push_back(std::move(item));
    }
    apply_common_metadata(j);
    return j;
}

// ==============================================================================
// GROUP 2: DATA DISPLAY & TELEMETRY PRIMITIVES
// ==============================================================================
TextBlock::TextBlock(std::string_view text, std::string_view variant)
    : text_(text), variant_(variant) {
    policy_.mobile_web_allowed = true;
}

nlohmann::json TextBlock::to_json() const {
    nlohmann::json j;
    j["type"] = "TextBlock";
    j["properties"]["text"]    = text_;
    j["properties"]["variant"] = variant_;
    apply_common_metadata(j);
    return j;
}

AlertBanner::AlertBanner(std::string_view severity, std::string_view title, std::string_view message)
    : severity_(severity), title_(title), message_(message) {
    policy_.mobile_web_allowed = true;
}

nlohmann::json AlertBanner::to_json() const {
    nlohmann::json j;
    j["type"] = "AlertBanner";
    j["properties"]["severity"] = severity_;
    j["properties"]["title"]    = title_;
    j["properties"]["message"]  = message_;
    apply_common_metadata(j);
    return j;
}

StatCard::StatCard(std::string_view id,
                   std::string_view label,
                   std::string_view endpoint,
                   std::string_view value_key,
                   std::string_view trend_key,
                   std::string_view icon,
                   ActionType behaviour)
    : stat_id_(id),
      label_(label),
      fetch_endpoint_(endpoint),
      value_key_(value_key),
      trend_key_(trend_key),
      icon_(icon),
      behaviour_(behaviour) {
    policy_.mobile_web_allowed = true;
}

nlohmann::json StatCard::to_json() const {
    nlohmann::json j;
    j["type"] = "StatCard";
    j["properties"]["id"]        = stat_id_;
    j["properties"]["label"]     = label_;
    j["properties"]["action"]    = fetch_endpoint_;
    j["properties"]["value_key"] = value_key_;
    j["properties"]["trend_key"] = trend_key_;
    j["properties"]["icon"]      = icon_;
    j["properties"]["behaviour"] = action_type_to_string(behaviour_);
    apply_common_metadata(j);
    return j;
}

DataGrid::DataGrid(std::string_view id,
                   std::string_view endpoint,
                   ActionType behaviour,
                   std::string_view row_key,
                   bool searchable,
                   bool paginated)
    : grid_id_(id),
      fetch_endpoint_(endpoint),
      row_key_(row_key),
      refresh_behaviour_(behaviour),
      searchable_(searchable),
      paginated_(paginated) {
    policy_.mobile_web_allowed = true;
}

void DataGrid::add_column(std::string_view header_name) {
    legacy_columns_.emplace_back(header_name);
}

void DataGrid::add_rich_column(const GridColumnSpec& col) {
    rich_columns_.push_back(col);
}

void DataGrid::add_row_action(const GridRowAction& row_action) {
    row_actions_.push_back(row_action);
}

nlohmann::json DataGrid::to_json() const {
    nlohmann::json j;
    j["type"] = "DataGrid";
    j["properties"]["id"]         = grid_id_;
    j["properties"]["action"]     = fetch_endpoint_;
    j["properties"]["behaviour"]  = action_type_to_string(refresh_behaviour_);
    j["properties"]["row_key"]    = row_key_;
    j["properties"]["searchable"] = searchable_;
    j["properties"]["paginated"]  = paginated_;

    j["properties"]["columns"] = nlohmann::json::array();
    if (!rich_columns_.empty()) {
        for (const auto& col : rich_columns_) {
            j["properties"]["columns"].push_back({
                {"key",    col.key},
                {"header", col.header},
                {"format", col.format},
                {"width",  col.width}
            });
        }
    } else {
        for (const auto& col : legacy_columns_) {
            j["properties"]["columns"].push_back(col);
        }
    }

    if (!row_actions_.empty()) {
        j["properties"]["row_actions"] = nlohmann::json::array();
        for (const auto& act : row_actions_) {
            nlohmann::json aj = {
                {"label",              act.label},
                {"action",             act.endpoint_template},
                {"method",             act.http_method},
                {"styleClass",         act.style_class},
                {"requires_confirm",   act.requires_confirm},
                {"mobile_web_allowed", act.mobile_web_allowed}
            };
            if (!act.requires_role.empty()) {
                aj["requires_role"] = act.requires_role;
            }
            j["properties"]["row_actions"].push_back(std::move(aj));
        }
    }

    apply_common_metadata(j);
    return j;
}

KeyValueList::KeyValueList(std::string_view id, std::string_view endpoint, ActionType behaviour)
    : list_id_(id), fetch_endpoint_(endpoint), behaviour_(behaviour) {
    policy_.mobile_web_allowed = true;
}

void KeyValueList::add_field(std::string_view json_key, std::string_view display_label) {
    key_labels_.emplace_back(std::string(json_key), std::string(display_label));
}

nlohmann::json KeyValueList::to_json() const {
    nlohmann::json j;
    j["type"] = "KeyValueList";
    j["properties"]["id"]        = list_id_;
    j["properties"]["action"]    = fetch_endpoint_;
    j["properties"]["behaviour"] = action_type_to_string(behaviour_);
    j["properties"]["fields"]    = nlohmann::json::array();
    for (const auto& [k, lbl] : key_labels_) {
        j["properties"]["fields"].push_back({{"key", k}, {"label", lbl}});
    }
    apply_common_metadata(j);
    return j;
}

TreeView::TreeView(std::string_view id,
                   std::string_view fetch_endpoint,
                   std::string_view select_endpoint,
                   ActionType behaviour)
    : tree_id_(id),
      fetch_endpoint_(fetch_endpoint),
      select_endpoint_(select_endpoint),
      behaviour_(behaviour) {
    policy_.mobile_web_allowed = true;
}

nlohmann::json TreeView::to_json() const {
    nlohmann::json j;
    j["type"] = "TreeView";
    j["properties"]["id"]            = tree_id_;
    j["properties"]["action"]        = fetch_endpoint_;
    j["properties"]["select_action"] = select_endpoint_;
    j["properties"]["behaviour"]     = action_type_to_string(behaviour_);
    apply_common_metadata(j);
    return j;
}

TimelineFeed::TimelineFeed(std::string_view id,
                           std::string_view endpoint,
                           int max_items,
                           ActionType behaviour)
    : feed_id_(id),
      fetch_endpoint_(endpoint),
      max_items_(max_items < 1 ? 50 : max_items),
      behaviour_(behaviour) {
    policy_.mobile_web_allowed = true;
}

nlohmann::json TimelineFeed::to_json() const {
    nlohmann::json j;
    j["type"] = "TimelineFeed";
    j["properties"]["id"]        = feed_id_;
    j["properties"]["action"]    = fetch_endpoint_;
    j["properties"]["max_items"] = max_items_;
    j["properties"]["behaviour"] = action_type_to_string(behaviour_);
    apply_common_metadata(j);
    return j;
}

ChartWidget::ChartWidget(std::string_view id,
                         std::string_view chart_type,
                         std::string_view title,
                         std::string_view endpoint,
                         std::string_view x_key,
                         const std::vector< std::string >& y_keys,
                         ActionType behaviour)
    : chart_id_(id),
      chart_type_(chart_type),
      title_(title),
      fetch_endpoint_(endpoint),
      x_key_(x_key),
      y_keys_(y_keys),
      behaviour_(behaviour) {
    policy_.mobile_web_allowed = true;
}

nlohmann::json ChartWidget::to_json() const {
    nlohmann::json j;
    j["type"] = "ChartWidget";
    j["properties"]["id"]         = chart_id_;
    j["properties"]["chart_type"] = chart_type_;
    j["properties"]["title"]      = title_;
    j["properties"]["action"]     = fetch_endpoint_;
    j["properties"]["x_key"]      = x_key_;
    j["properties"]["y_keys"]     = y_keys_;
    j["properties"]["behaviour"]  = action_type_to_string(behaviour_);
    apply_common_metadata(j);
    return j;
}

// ==============================================================================
// GROUP 3: INPUTS, FORMS & ACTION TRIGGERS
// (Mutating controls default mobile_web_allowed to FALSE unless opted in)
// ==============================================================================
ActionForm::ActionForm(std::string_view id,
                       std::string_view title,
                       std::string_view target_endpoint,
                       std::string_view submit_text,
                       std::string_view http_method,
                       ActionType behaviour)
    : form_id_(id),
      title_(title),
      target_endpoint_(target_endpoint),
      http_method_(http_method),
      submit_text_(submit_text),
      behaviour_(behaviour) {
    policy_.mobile_web_allowed = false;
}

void ActionForm::add_field(const FormFieldSpec& field) {
    fields_.push_back(field);
}

nlohmann::json ActionForm::to_json() const {
    nlohmann::json j;
    j["type"] = "ActionForm";
    j["properties"]["id"]          = form_id_;
    j["properties"]["title"]       = title_;
    j["properties"]["target"]      = target_endpoint_;
    j["properties"]["method"]      = http_method_;
    j["properties"]["submit_text"] = submit_text_;
    j["properties"]["behaviour"]   = action_type_to_string(behaviour_);

    j["properties"]["fields"] = nlohmann::json::array();
    for (const auto& f : fields_) {
        nlohmann::json fj = {
            {"name",        f.name},
            {"label",       f.label},
            {"type",        f.type},
            {"placeholder", f.placeholder},
            {"required",    f.required}
        };
        if (!f.default_value.empty()) {
            fj["default_value"] = f.default_value;
        }
        if (!f.options_endpoint.empty()) {
            fj["options_endpoint"] = f.options_endpoint;
        }
        if (!f.static_options.empty()) {
            fj["options"] = nlohmann::json::array();
            for (const auto& [val, lbl] : f.static_options) {
                fj["options"].push_back({{"value", val}, {"label", lbl}});
            }
        }
        if (!f.accept_mime.empty()) {
            fj["accept_mime"] = f.accept_mime;
        }
        if (f.max_bytes > 0) {
            fj["max_bytes"] = f.max_bytes;
        }
        j["properties"]["fields"].push_back(std::move(fj));
    }

    apply_common_metadata(j);
    return j;
}

Button::Button(std::string_view btn_label,
               std::string_view target_endpoint,
               ActionType type,
               std::string_view css_class,
               std::string_view http_method,
               std::string_view icon)
    : label_(btn_label),
      endpoint_(target_endpoint),
      http_method_(http_method),
      behaviour_(type),
      style_class_(css_class),
      icon_(icon) {
    policy_.mobile_web_allowed = false;
}

nlohmann::json Button::to_json() const {
    nlohmann::json j;
    j["type"] = "Button";
    j["properties"]["label"]      = label_;
    j["properties"]["action"]     = endpoint_;
    j["properties"]["method"]     = http_method_;
    j["properties"]["behaviour"]  = action_type_to_string(behaviour_);
    j["properties"]["styleClass"] = style_class_;
    if (!icon_.empty()) {
        j["properties"]["icon"] = icon_;
    }
    apply_common_metadata(j);
    return j;
}

ModalButton::ModalButton(std::string_view btn_text,
                         ComponentPtr modal_content,
                         std::string_view modal_title,
                         std::string_view style_class,
                         std::string_view icon)
    : text_(btn_text),
      modal_title_(modal_title),
      style_class_(style_class),
      icon_(icon),
      modal_content_(std::move(modal_content)) {
    policy_.mobile_web_allowed = false;
}

nlohmann::json ModalButton::to_json() const {
    nlohmann::json j;
    j["type"] = "ModalButton";
    j["properties"]["text"]        = text_;
    j["properties"]["modal_title"] = modal_title_;
    j["properties"]["styleClass"]  = style_class_;
    j["properties"]["icon"]        = icon_;
    if (modal_content_) {
        j["properties"]["form"] = modal_content_->to_json();
    } else {
        j["properties"]["form"] = nullptr;
    }
    apply_common_metadata(j);
    return j;
}

ConfirmButton::ConfirmButton(std::string_view label,
                             std::string_view confirm_title,
                             std::string_view confirm_message,
                             std::string_view target_endpoint,
                             std::string_view http_method,
                             std::string_view style_class)
    : label_(label),
      confirm_title_(confirm_title),
      confirm_message_(confirm_message),
      endpoint_(target_endpoint),
      http_method_(http_method),
      style_class_(style_class) {
    policy_.mobile_web_allowed = false;
}

nlohmann::json ConfirmButton::to_json() const {
    nlohmann::json j;
    j["type"] = "ConfirmButton";
    j["properties"]["label"]           = label_;
    j["properties"]["confirm_title"]   = confirm_title_;
    j["properties"]["confirm_message"] = confirm_message_;
    j["properties"]["action"]          = endpoint_;
    j["properties"]["method"]          = http_method_;
    j["properties"]["styleClass"]      = style_class_;
    apply_common_metadata(j);
    return j;
}

SearchFilterBar::SearchFilterBar(std::string_view id,
                                 std::string_view target_component_id,
                                 std::string_view placeholder,
                                 std::string_view query_param)
    : bar_id_(id),
      target_component_id_(target_component_id),
      query_param_(query_param),
      placeholder_(placeholder) {
    policy_.mobile_web_allowed = true;
}

nlohmann::json SearchFilterBar::to_json() const {
    nlohmann::json j;
    j["type"] = "SearchFilterBar";
    j["properties"]["id"]                  = bar_id_;
    j["properties"]["target_component_id"] = target_component_id_;
    j["properties"]["query_param"]         = query_param_;
    j["properties"]["placeholder"]         = placeholder_;
    apply_common_metadata(j);
    return j;
}

// ==============================================================================
// GROUP 4: MEDIA, FLOORPLANS, CONSOLE & QR PAIRING
// ==============================================================================
MediaStreamTile::MediaStreamTile(std::string_view id,
                                 std::string_view title,
                                 std::string_view stream_endpoint,
                                 std::string_view snapshot_endpoint,
                                 std::string_view protocol,
                                 std::string_view ptz_action_prefix)
    : tile_id_(id),
      title_(title),
      stream_endpoint_(stream_endpoint),
      snapshot_endpoint_(snapshot_endpoint),
      protocol_(protocol),
      ptz_action_prefix_(ptz_action_prefix) {
    policy_.mobile_web_allowed = true;
}

nlohmann::json MediaStreamTile::to_json() const {
    nlohmann::json j;
    j["type"] = "MediaStreamTile";
    j["properties"]["id"]                = tile_id_;
    j["properties"]["title"]             = title_;
    j["properties"]["stream_endpoint"]   = stream_endpoint_;
    j["properties"]["snapshot_endpoint"] = snapshot_endpoint_;
    j["properties"]["protocol"]          = protocol_;
    if (!ptz_action_prefix_.empty()) {
        j["properties"]["ptz_action_prefix"] = ptz_action_prefix_;
    }
    apply_common_metadata(j);
    return j;
}

DocumentViewer::DocumentViewer(std::string_view id,
                               std::string_view title,
                               std::string_view source_endpoint,
                               std::string_view doc_type)
    : viewer_id_(id),
      title_(title),
      source_endpoint_(source_endpoint),
      doc_type_(doc_type) {
    policy_.mobile_web_allowed = true;
}

nlohmann::json DocumentViewer::to_json() const {
    nlohmann::json j;
    j["type"] = "DocumentViewer";
    j["properties"]["id"]              = viewer_id_;
    j["properties"]["title"]           = title_;
    j["properties"]["source_endpoint"] = source_endpoint_;
    j["properties"]["doc_type"]        = doc_type_;
    apply_common_metadata(j);
    return j;
}

TerminalSession::TerminalSession(std::string_view id,
                                 std::string_view title,
                                 std::string_view session_endpoint,
                                 bool read_only)
    : term_id_(id),
      title_(title),
      session_endpoint_(session_endpoint),
      read_only_(read_only) {
    // Interactive remote shells default to desktop-only
    policy_.mobile_web_allowed = false;
}

nlohmann::json TerminalSession::to_json() const {
    nlohmann::json j;
    j["type"] = "TerminalSession";
    j["properties"]["id"]               = term_id_;
    j["properties"]["title"]            = title_;
    j["properties"]["session_endpoint"] = session_endpoint_;
    j["properties"]["read_only"]        = read_only_;
    apply_common_metadata(j);
    return j;
}

QrCodeDisplay::QrCodeDisplay(std::string_view id,
                             std::string_view title,
                             std::string_view source_endpoint,
                             std::string_view caption,
                             int refresh_seconds)
    : qr_id_(id),
      title_(title),
      source_endpoint_(source_endpoint),
      caption_(caption),
      refresh_seconds_(refresh_seconds < 0 ? 0 : refresh_seconds) {
    // Enrolment QR codes are displayed on trusted Desktop clients only
    policy_.mobile_web_allowed = false;
}

nlohmann::json QrCodeDisplay::to_json() const {
    nlohmann::json j;
    j["type"] = "QrCodeDisplay";
    j["properties"]["id"]              = qr_id_;
    j["properties"]["title"]           = title_;
    j["properties"]["source_endpoint"] = source_endpoint_;
    j["properties"]["caption"]         = caption_;
    j["properties"]["refresh_seconds"] = refresh_seconds_;
    apply_common_metadata(j);
    return j;
}

// ==============================================================================
// APP LAYOUT BUILDER
// ==============================================================================
AppLayout::AppLayout(std::string_view id, std::string_view title, std::string_view icon)
    : app_id_(id), app_title_(title), icon_(icon) {}

AppLayout& AppLayout::set_requires_role(std::string_view role) {
    policy_.requires_role = std::string(role);
    return *this;
}

AppLayout& AppLayout::set_mobile_web_allowed(bool allowed) noexcept {
    policy_.mobile_web_allowed = allowed;
    return *this;
}

void AppLayout::set_root(ComponentPtr root) {
    root_component_ = std::move(root);
}

nlohmann::json AppLayout::to_json() const {
    nlohmann::json j;
    j["app_id"]             = app_id_;
    j["title"]              = app_title_;
    j["icon"]               = icon_;
    j["mobile_web_allowed"] = policy_.mobile_web_allowed;
    if (!policy_.requires_role.empty()) {
        j["requires_role"] = policy_.requires_role;
    }

    // Strict Cel-Tech-Serv Pty Ltd AGPLv3 attribution markers
    j["vendor"]    = std::string(kSduiVendorTag);
    j["copyright"] = std::string(kVendorName);
    j["license"]   = std::string(kEngineLicense);

    j["layout"] = root_component_ ? root_component_->to_json() : nlohmann::json(nullptr);
    return j;
}

std::string AppLayout::render() const {
    return to_json().dump(4);
}

// ==============================================================================
// SERVER-SIDE POSIX LOADER, CWE-20 ENDPOINT VALIDATOR & ZERO-TRUST PRUNER
// ==============================================================================
namespace {

struct DirCloser {
    void operator()(DIR* d) const noexcept {
        if (d != nullptr) {
            ::closedir(d);
        }
    }
};
using DirPtr = std::unique_ptr< DIR, DirCloser >;

// CWE-20 Filename Allow-List: [A-Za-z0-9_.-]+ ending in ".json", never hidden
bool is_safe_json_filename(std::string_view name) noexcept {
    if (name.size() < 6 || name.size() > 160 || name.front() == '.' || !name.ends_with(".json")) {
        return false;
    }
    for (char c : name) {
        const bool ok = (c >= 'A' && c <= 'Z') ||
                        (c >= 'a' && c <= 'z') ||
                        (c >= '0' && c <= '9') ||
                        c == '_' || c == '-' || c == '.';
        if (!ok) {
            return false;
        }
    }
    return true;
}

// CWE-20 Endpoint Allow-List: Must be a relative gateway route starting with
// a single '/' (blocks external http://, protocol-relative //, and .. traversal)
bool is_safe_sdui_endpoint(std::string_view ep) noexcept {
    if (ep.empty()) {
        return true; // Optional endpoints may be empty
    }
    if (ep.size() > 256 || ep[0] != '/' || (ep.size() > 1 && ep[1] == '/')) {
        return false;
    }
    if (ep.find("..") != std::string_view::npos) {
        return false;
    }
    for (char ch : ep) {
        const auto u = static_cast< unsigned char >(ch);
        if (u <= 0x20 || u == 0x7F) {
            return false;
        }
    }
    return true;
}

// Race-free POSIX anchored file read + fstat regular-file verification
bool read_json_at_dirfd(int dir_fd, const char* filename, nlohmann::json& out_json) {
    int fd = ::openat(dir_fd, filename, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd == -1) {
        CTS_LOG_ERROR("CTS-SDUI", std::string("openat(") + filename + ") failed: " + std::strerror(errno));
        return false;
    }

    struct stat st{};
    if (::fstat(fd, &st) == -1 || !S_ISREG(st.st_mode)) {
        CTS_LOG_WARN("CTS-SDUI", std::string("Rejected non-regular SDUI file '") + filename + "'");
        ::close(fd);
        return false;
    }

    std::string raw;
    std::array< char, 4096 > buf{};
    while (true) {
        ssize_t n = ::read(fd, buf.data(), buf.size());
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            CTS_LOG_ERROR("CTS-SDUI", std::string("read(") + filename + ") failed: " + std::strerror(errno));
            ::close(fd);
            return false;
        }
        if (n == 0) {
            break;
        }
        raw.append(buf.data(), static_cast< std::size_t >(n));
        if (raw.size() > 1024 * 1024) {
            CTS_LOG_ERROR("CTS-SDUI", std::string(filename) + " exceeded 1 MiB SDUI manifest ceiling.");
            ::close(fd);
            return false;
        }
    }
    ::close(fd);

    try {
        out_json = nlohmann::json::parse(raw);
        return out_json.is_object();
    } catch (const std::exception& e) {
        CTS_LOG_ERROR("CTS-SDUI", std::string("Malformed JSON in '") + filename + "': " + e.what());
        return false;
    }
}

// Evaluates role requirement against caller's authenticated session role
bool role_permits_node(const nlohmann::json& node, std::string_view caller_role) {
    if (!node.contains("requires_role") || !node["requires_role"].is_string()) {
        return true;
    }
    const std::string req_role = node["requires_role"].get< std::string >();
    if (req_role.empty()) {
        return true;
    }
    // System Administrators pass all subordinate role gates
    if (caller_role == "Administrator") {
        return true;
    }
    return caller_role == req_role;
}

// Evaluates surface policy for mobile_web vs native mobile vs desktop
bool surface_permits_node(const nlohmann::json& node,
                          std::string_view caller_device_type,
                          bool is_top_level_app) {
    if (caller_device_type == "mobile_web") {
        if (node.contains("mobile_web_allowed") && node["mobile_web_allowed"].is_boolean()) {
            return node["mobile_web_allowed"].get< bool >();
        }
        if (node.contains("surfaces") && node["surfaces"].is_object() &&
            node["surfaces"].contains("mobile_web") && node["surfaces"]["mobile_web"].is_boolean()) {
            return node["surfaces"]["mobile_web"].get< bool >();
        }
        // Top-level apps and mutating controls default-deny on mobile_web if unspecified
        if (is_top_level_app) {
            return false;
        }
        const std::string comp_type = node.value("type", "");
        if (comp_type == "ActionForm" || comp_type == "ConfirmButton" ||
            comp_type == "TerminalSession" || comp_type == "QrCodeDisplay") {
            return false;
        }
    }
    return true;
}

// Validates all endpoint properties inside a component node against CWE-20 rules
bool endpoints_are_safe(const nlohmann::json& node) {
    static constexpr std::array< std::string_view, 8 > kEndpointKeys = {
        "action", "target", "stream_endpoint", "snapshot_endpoint",
        "source_endpoint", "session_endpoint", "options_endpoint", "select_action"
    };

    auto check_obj = [](const nlohmann::json& obj) -> bool {
        for (std::string_view key : kEndpointKeys) {
            const std::string k(key);
            if (obj.contains(k) && obj[k].is_string()) {
                const std::string val = obj[k].get< std::string >();
                if (!is_safe_sdui_endpoint(val)) {
                    CTS_LOG_ERROR("CTS-SDUI", "CWE-20 Rejection: Unsafe non-relative SDUI endpoint '" + val + "'");
                    return false;
                }
            }
        }
        return true;
    };

    if (!check_obj(node)) {
        return false;
    }
    if (node.contains("properties") && node["properties"].is_object()) {
        if (!check_obj(node["properties"])) {
            return false;
        }
        if (node["properties"].contains("fields") && node["properties"]["fields"].is_array()) {
            for (const auto& field : node["properties"]["fields"]) {
                if (field.is_object() && !check_obj(field)) {
                    return false;
                }
            }
        }
    }
    return true;
}

// Recursively prunes an SDUI component node tree in place. Returns false if
// this node itself must be stripped for the current caller.
bool prune_component_node(nlohmann::json& node,
                          std::string_view caller_role,
                          std::string_view caller_device_type) {
    if (!node.is_object()) {
        return false;
    }
    if (!role_permits_node(node, caller_role) ||
        !surface_permits_node(node, caller_device_type, false) ||
        !endpoints_are_safe(node)) {
        return false;
    }

    // Prune nested ModalButton form/content payload; drop ModalButton if its child is pruned
    if (node.contains("properties") && node["properties"].is_object()) {
        auto& props = node["properties"];
        if (props.contains("form") && props["form"].is_object()) {
            if (!prune_component_node(props["form"], caller_role, caller_device_type)) {
                return false;
            }
        }

        // Prune DataGrid row_actions individually
        if (props.contains("row_actions") && props["row_actions"].is_array()) {
            nlohmann::json kept_actions = nlohmann::json::array();
            for (auto& act : props["row_actions"]) {
                if (!act.is_object()) {
                    continue;
                }
                if (!role_permits_node(act, caller_role)) {
                    continue;
                }
                if (caller_device_type == "mobile_web" && !act.value("mobile_web_allowed", false)) {
                    continue;
                }
                if (!endpoints_are_safe(act)) {
                    continue;
                }
                kept_actions.push_back(std::move(act));
            }
            props["row_actions"] = std::move(kept_actions);
        }
    }

    // Recursively prune children arrays or single child objects
    if (node.contains("children")) {
        if (node["children"].is_array()) {
            nlohmann::json kept_children = nlohmann::json::array();
            for (auto& child : node["children"]) {
                if (prune_component_node(child, caller_role, caller_device_type)) {
                    kept_children.push_back(std::move(child));
                }
            }
            node["children"] = std::move(kept_children);

            // Drop empty TabPanels if every widget inside the tab was pruned
            if (node.value("type", "") == "TabPanel" && node["children"].empty()) {
                return false;
            }
        } else if (node["children"].is_object()) {
            if (!prune_component_node(node["children"], caller_role, caller_device_type)) {
                node["children"] = nullptr;
                if (node.value("type", "") == "TabPanel") {
                    return false;
                }
            }
        }
    }

    return true;
}

// Collects sorted .json filenames from an open directory stream
std::vector< std::string > list_sorted_json_files(DIR* dirp) {
    std::vector< std::string > names;
    while (const struct dirent* ent = ::readdir(dirp)) {
        const std::string_view fname(ent->d_name);
        if (is_safe_json_filename(fname)) {
            names.emplace_back(fname);
        }
    }
    std::sort(names.begin(), names.end());
    return names;
}

} // namespace

// ==============================================================================
// DASHBOARD WORKSPACE AGGREGATOR
// ==============================================================================
bool build_filtered_dashboard_json(std::string_view caller_role,
                                   std::string_view caller_device_type,
                                   const std::unordered_set< std::string >& active_app_ids,
                                   std::string& out_json) {
    const EngineConfig& cfg = get_engine_config();
    CTS_DEBUG_TRACE("CTS-SDUI", "Aggregating SDUI dashboard for role=" + std::string(caller_role) +
                                " device_type=" + std::string(caller_device_type));

    int cfg_dir_fd = ::open(cfg.config_dir.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (cfg_dir_fd == -1) {
        CTS_LOG_ERROR("CTS-SDUI", std::string("open(CONFIG_DIR) failed: ") + std::strerror(errno));
        return false;
    }

    nlohmann::json payload;
    if (!read_json_at_dirfd(cfg_dir_fd, "sdui_core.json", payload)) {
        ::close(cfg_dir_fd);
        return false;
    }

    payload["vendor"]              = std::string(kSduiVendorTag);
    payload["copyright"]           = std::string(kVendorName);
    payload["license"]             = std::string(kEngineLicense);
    payload["active_device_scope"] = std::string(caller_device_type);
    payload["apps"]                = nlohmann::json::array();

    int apps_dir_fd = ::openat(cfg_dir_fd, "sdui_apps.d", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    ::close(cfg_dir_fd);

    if (apps_dir_fd == -1) {
        if (errno == ENOENT) {
            out_json = payload.dump();
            return true;
        }
        CTS_LOG_ERROR("CTS-SDUI", std::string("openat(sdui_apps.d) failed: ") + std::strerror(errno));
        return false;
    }

    DirPtr apps_dir(::fdopendir(apps_dir_fd));
    if (!apps_dir) {
        CTS_LOG_ERROR("CTS-SDUI", std::string("fdopendir(sdui_apps.d) failed: ") + std::strerror(errno));
        ::close(apps_dir_fd);
        return false;
    }

    const int anchored_fd = ::dirfd(apps_dir.get());
    const std::vector< std::string > filenames = list_sorted_json_files(apps_dir.get());

    for (const auto& fname : filenames) {
        nlohmann::json app_json;
        if (!read_json_at_dirfd(anchored_fd, fname.c_str(), app_json)) {
            continue;
        }

        // Only serve engine_protected core modules OR currently running registered app containers
        const std::string app_id  = app_json.value("app_id", "");
        const bool is_engine_core = app_json.value("engine_protected", false);
        if (!is_engine_core && active_app_ids.find(app_id) == active_app_ids.end()) {
            CTS_DEBUG_TRACE("CTS-SDUI", "Skipping SDUI manifest '" + fname +
                                        "' because container '" + app_id + "' is not currently active.");
            continue;
        }

        if (!role_permits_node(app_json, caller_role) ||
            !surface_permits_node(app_json, caller_device_type, true) ||
            !endpoints_are_safe(app_json)) {
            CTS_DEBUG_TRACE("CTS-SDUI", "Pruned SDUI app manifest '" + fname + "' for caller scope.");
            continue;
        }

        if (app_json.contains("layout") && app_json["layout"].is_object()) {
            if (!prune_component_node(app_json["layout"], caller_role, caller_device_type)) {
                CTS_DEBUG_TRACE("CTS-SDUI", "Pruned SDUI app '" + fname + "' (empty layout after pruning).");
                continue;
            }
        }

        app_json["vendor"]    = std::string(kSduiVendorTag);
        app_json["copyright"] = std::string(kVendorName);
        payload["apps"].push_back(std::move(app_json));
    }

    out_json = payload.dump();
    return true;
}

// ==============================================================================
// PER-USER EXTENSION TAB AGGREGATOR (Fixes Cross-User Extension Leak)
// ==============================================================================
bool build_filtered_user_extensions_json(std::string_view target_user_id,
                                         std::string_view caller_role,
                                         std::string_view caller_device_type,
                                         std::string& out_json) {
    if (!Validate::is_valid_uuid(target_user_id)) {
        return false;
    }

    const EngineConfig& cfg = get_engine_config();
    CTS_DEBUG_TRACE("CTS-SDUI", "Loading SDUI user extensions for user_id=" + std::string(target_user_id));

    nlohmann::json ext_payload;
    ext_payload["type"]                 = "TabControl";
    ext_payload["children"]             = nlohmann::json::array();
    ext_payload["metadata"]["provider"] = std::string(kVendorName);
    ext_payload["metadata"]["license"]  = std::string(kEngineLicense);

    const std::string ext_dir_path = cfg.config_dir + "/user_extensions.d";
    int ext_dir_fd = ::open(ext_dir_path.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (ext_dir_fd == -1) {
        if (errno == ENOENT) {
            out_json = ext_payload.dump();
            return true;
        }
        CTS_LOG_ERROR("CTS-SDUI", std::string("open(user_extensions.d) failed: ") + std::strerror(errno));
        return false;
    }

    DirPtr ext_dir(::fdopendir(ext_dir_fd));
    if (!ext_dir) {
        ::close(ext_dir_fd);
        return false;
    }

    const int anchored_fd = ::dirfd(ext_dir.get());
    const std::vector< std::string > filenames = list_sorted_json_files(ext_dir.get());
    const std::string uuid_suffix = "_" + std::string(target_user_id) + ".json";

    for (const auto& fname : filenames) {
        nlohmann::json tab_json;
        if (!read_json_at_dirfd(anchored_fd, fname.c_str(), tab_json)) {
            continue;
        }

        const std::string json_target = tab_json.value("target_user_id", "");
        const std::string json_scope  = tab_json.value("scope", "");

        const bool matches_owner =
            (json_scope == "global") ||
            (!json_target.empty() && json_target == target_user_id) ||
            (json_target.empty() && fname.ends_with(uuid_suffix));

        if (!matches_owner) {
            continue;
        }

        if (prune_component_node(tab_json, caller_role, caller_device_type)) {
            ext_payload["children"].push_back(std::move(tab_json));
        }
    }

    out_json = ext_payload.dump();
    return true;
}

namespace {

std::atomic< uint64_t > g_sdui_tmp_seq{0};

// Strict CWE-20 allow-list of all 24 Master SDUI primitives (+ AccordionSection)
bool is_valid_sdui_component_type(std::string_view comp_type) noexcept {
    static constexpr std::array< std::string_view, 25 > kAllowedTypes = {
        "StackPanel", "GridPanel", "SplitView", "Card", "TabPanel",
        "TabControl", "Accordion", "AccordionSection", "TextBlock",
        "AlertBanner", "StatCard", "DataGrid", "KeyValueList", "TreeView",
        "TimelineFeed", "ChartWidget", "ActionForm", "Button", "ModalButton",
        "ConfirmButton", "SearchFilterBar", "MediaStreamTile",
        "DocumentViewer", "TerminalSession", "QrCodeDisplay"
    };
    for (std::string_view allowed : kAllowedTypes) {
        if (comp_type == allowed) {
            return true;
        }
    }
    return false;
}

bool validate_component_tree_recursive(const nlohmann::json& node,
                                       int current_depth,
                                       int max_depth,
                                       std::string& out_error) {
    if (current_depth > max_depth) {
        out_error = "SDUI layout exceeds maximum nesting depth (" + std::to_string(max_depth) + ")";
        return false;
    }
    if (!node.is_object()) {
        out_error = "SDUI component node must be a JSON object";
        return false;
    }

    const std::string comp_type = node.value("type", "");
    if (!is_valid_sdui_component_type(comp_type)) {
        out_error = "Unsupported or disallowed SDUI component type: '" + comp_type + "'";
        return false;
    }

    if (node.contains("requires_role") && node["requires_role"].is_string()) {
        const std::string role = node["requires_role"].get< std::string >();
        if (!role.empty() && !Validate::is_valid_role(role)) {
            out_error = "Invalid requires_role value in component '" + comp_type + "'";
            return false;
        }
    }

    // Optional point-and-click builder node_id allow-list check
    if (node.contains("node_id") && node["node_id"].is_string()) {
        const std::string nid = node["node_id"].get< std::string >();
        if (!nid.empty() && !Validate::is_valid_app_id(nid)) {
            out_error = "Invalid node_id format on component '" + comp_type + "'";
            return false;
        }
    }

    if (!endpoints_are_safe(node)) {
        out_error = "Component '" + comp_type + "' contains a non-relative or unsafe endpoint";
        return false;
    }

    // Validate nested ModalButton content
    if (node.contains("properties") && node["properties"].is_object()) {
        const auto& props = node["properties"];
        if (props.contains("form") && !props["form"].is_null()) {
            if (!validate_component_tree_recursive(props["form"], current_depth + 1, max_depth, out_error)) {
                return false;
            }
        }
        if (props.contains("row_actions") && props["row_actions"].is_array()) {
            for (const auto& act : props["row_actions"]) {
                if (!act.is_object() || !endpoints_are_safe(act)) {
                    out_error = "DataGrid row_action failed CWE-20 endpoint validation";
                    return false;
                }
            }
        }
    }

    // Validate recursive children
    if (node.contains("children") && !node["children"].is_null()) {
        if (node["children"].is_array()) {
            for (const auto& child : node["children"]) {
                if (!validate_component_tree_recursive(child, current_depth + 1, max_depth, out_error)) {
                    return false;
                }
            }
        } else if (node["children"].is_object()) {
            if (!validate_component_tree_recursive(node["children"], current_depth + 1, max_depth, out_error)) {
                return false;
            }
        } else {
            out_error = "Component 'children' property must be an array, object, or null";
            return false;
        }
    }

    return true;
}

bool write_all_sdui_fd(int fd, std::string_view data) {
    std::size_t written = 0;
    while (written < data.size()) {
        ssize_t n = ::write(fd, data.data() + written, data.size() - written);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            CTS_LOG_ERROR("CTS-SDUI", std::string("write() failed: ") + std::strerror(errno));
            return false;
        }
        written += static_cast< std::size_t >(n);
    }
    return true;
}

} // namespace

std::string get_component_catalogue_schema_json() {
    CTS_DEBUG_TRACE("CTS-SDUI", "Serialising Master SDUI Component Catalogue schema for Layout Builder.");

    nlohmann::json schema;
    schema["schema_version"] = 2;
    schema["vendor"]         = std::string(kSduiVendorTag);
    schema["copyright"]      = std::string(kVendorName);
    schema["license"]        = std::string(kEngineLicense);

    schema["action_behaviours"] = {
        "api_call_active", "api_call_silent", "download_stream", "modal_open"
    };
    schema["form_field_types"] = {
        "text", "password", "email", "number", "currency", "date",
        "datetime", "time", "textarea", "select", "checkbox",
        "toggle", "readonly", "file_upload"
    };
    schema["roles"] = {
        "Administrator", "Operator", "Auditor", "User"
    };

    schema["components"] = nlohmann::json::array({
        {{"type", "StackPanel"},      {"category", "layout"}, {"accepts_children", true},  {"props", {"orientation", "spacing"}}},
        {{"type", "GridPanel"},       {"category", "layout"}, {"accepts_children", true},  {"props", {"columns", "gap"}}},
        {{"type", "SplitView"},       {"category", "layout"}, {"accepts_children", true},  {"props", {"master_ratio"}}},
        {{"type", "Card"},            {"category", "layout"}, {"accepts_children", true},  {"props", {"title", "subtitle", "icon"}}},
        {{"type", "TabPanel"},        {"category", "layout"}, {"accepts_children", true},  {"props", {"title", "icon"}}},
        {{"type", "TabControl"},      {"category", "layout"}, {"accepts_children", true},  {"props", nlohmann::json::array()}},
        {{"type", "Accordion"},       {"category", "layout"}, {"accepts_children", true},  {"props", nlohmann::json::array()}},
        {{"type", "TextBlock"},       {"category", "data"},   {"accepts_children", false}, {"props", {"text", "variant"}}},
        {{"type", "AlertBanner"},     {"category", "data"},   {"accepts_children", false}, {"props", {"severity", "title", "message"}}},
        {{"type", "StatCard"},        {"category", "data"},   {"accepts_children", false}, {"props", {"id", "label", "action", "value_key", "trend_key", "icon", "behaviour"}}},
        {{"type", "DataGrid"},        {"category", "data"},   {"accepts_children", false}, {"props", {"id", "action", "behaviour", "row_key", "searchable", "paginated", "columns", "row_actions"}}},
        {{"type", "KeyValueList"},    {"category", "data"},   {"accepts_children", false}, {"props", {"id", "action", "behaviour", "fields"}}},
        {{"type", "TreeView"},        {"category", "data"},   {"accepts_children", false}, {"props", {"id", "action", "select_action", "behaviour"}}},
        {{"type", "TimelineFeed"},    {"category", "data"},   {"accepts_children", false}, {"props", {"id", "action", "max_items", "behaviour"}}},
        {{"type", "ChartWidget"},     {"category", "data"},   {"accepts_children", false}, {"props", {"id", "chart_type", "title", "action", "x_key", "y_keys", "behaviour"}}},
        {{"type", "ActionForm"},      {"category", "input"},  {"accepts_children", false}, {"props", {"id", "title", "target", "method", "submit_text", "behaviour", "fields"}}},
        {{"type", "Button"},          {"category", "input"},  {"accepts_children", false}, {"props", {"label", "action", "method", "behaviour", "styleClass", "icon"}}},
        {{"type", "ModalButton"},     {"category", "input"},  {"accepts_children", false}, {"props", {"text", "modal_title", "styleClass", "icon", "form"}}},
        {{"type", "ConfirmButton"},   {"category", "input"},  {"accepts_children", false}, {"props", {"label", "confirm_title", "confirm_message", "action", "method", "styleClass"}}},
        {{"type", "SearchFilterBar"}, {"category", "input"},  {"accepts_children", false}, {"props", {"id", "target_component_id", "query_param", "placeholder"}}},
        {{"type", "MediaStreamTile"}, {"category", "media"},  {"accepts_children", false}, {"props", {"id", "title", "stream_endpoint", "snapshot_endpoint", "protocol", "ptz_action_prefix"}}},
        {{"type", "DocumentViewer"},  {"category", "media"},  {"accepts_children", false}, {"props", {"id", "title", "source_endpoint", "doc_type"}}},
        {{"type", "TerminalSession"}, {"category", "media"},  {"accepts_children", false}, {"props", {"id", "title", "session_endpoint", "read_only"}}},
        {{"type", "QrCodeDisplay"},   {"category", "media"},  {"accepts_children", false}, {"props", {"id", "title", "source_endpoint", "caption", "refresh_seconds"}}}
    });

    return schema.dump(4);
}

bool validate_sdui_app_manifest(const nlohmann::json& manifest,
                                std::string& out_error,
                                int max_depth) {
    if (!manifest.is_object()) {
        out_error = "Manifest root must be a JSON object";
        return false;
    }

    const std::string app_id = manifest.value("app_id", "");
    if (!Validate::is_valid_app_id(app_id)) {
        out_error = "Manifest app_id failed CWE-20 allow-list validation";
        return false;
    }

    const std::string title = manifest.value("title", "");
    if (!Validate::is_valid_full_name(title)) {
        out_error = "Manifest title missing or contains disallowed characters";
        return false;
    }

    if (manifest.contains("requires_role") && manifest["requires_role"].is_string()) {
        const std::string req_role = manifest["requires_role"].get< std::string >();
        if (!req_role.empty() && !Validate::is_valid_role(req_role)) {
            out_error = "Manifest top-level requires_role is invalid";
            return false;
        }
    }

    if (!manifest.contains("layout") || !manifest["layout"].is_object()) {
        out_error = "Manifest missing root 'layout' component object";
        return false;
    }

    const int safe_depth = (max_depth < 1 || max_depth > 32) ? 16 : max_depth;
    return validate_component_tree_recursive(manifest["layout"], 1, safe_depth, out_error);
}

bool save_sdui_app_manifest_atomic(std::string_view app_id,
                                   const std::string& raw_manifest_json,
                                   bool allow_engine_override,
                                   std::string& out_error) {
    CTS_DEBUG_TRACE("CTS-SDUI", "Validating & saving SDUI manifest for app_id=" + std::string(app_id));

    if (!Validate::is_valid_app_id(app_id)) {
        out_error = "Target app_id failed CWE-20 allow-list validation";
        return false;
    }
    if (raw_manifest_json.empty() || raw_manifest_json.size() > 1024 * 1024) {
        out_error = "Manifest payload empty or exceeds 1 MiB safety limit";
        return false;
    }

    nlohmann::json parsed;
    try {
        parsed = nlohmann::json::parse(raw_manifest_json);
    } catch (const std::exception& e) {
        out_error = std::string("Malformed JSON payload: ") + e.what();
        return false;
    }

    if (parsed.value("app_id", "") != app_id) {
        out_error = "Payload app_id does not match target route app_id";
        return false;
    }

    if (!validate_sdui_app_manifest(parsed, out_error)) {
        CTS_LOG_WARN("CTS-SDUI", "Rejected SDUI manifest for '" + std::string(app_id) + "': " + out_error);
        return false;
    }

    // Stamp Cel-Tech-Serv Pty Ltd AGPLv3 attribution markers
    parsed["vendor"]    = std::string(kSduiVendorTag);
    parsed["copyright"] = std::string(kVendorName);
    parsed["license"]   = std::string(kEngineLicense);

    const std::string apps_dir_path = get_engine_config().config_dir + "/sdui_apps.d";
    int dir_fd = ::open(apps_dir_path.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (dir_fd == -1) {
        out_error = std::string("open(sdui_apps.d) failed: ") + std::strerror(errno);
        CTS_LOG_ERROR("CTS-SDUI", out_error);
        return false;
    }

    const std::string target_filename = std::string(app_id) + ".json";

    // Protect hardcoded ZTE core manifests (e.g. admin_provision.json) from
    // accidental overwrites unless explicitly overridden by an Administrator.
    nlohmann::json existing_json;
    int existing_fd = ::openat(dir_fd, target_filename.c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (existing_fd != -1) {
        ::close(existing_fd);
        if (read_json_at_dirfd(dir_fd, target_filename.c_str(), existing_json)) {
            if (existing_json.value("engine_protected", false) && !allow_engine_override) {
                ::close(dir_fd);
                out_error = "Target manifest is engine_protected and cannot be overwritten without explicit override";
                CTS_LOG_WARN("CTS-SDUI", out_error);
                return false;
            }
            if (existing_json.value("engine_protected", false)) {
                parsed["engine_protected"] = true;
            }
        }
    } else if (errno != ENOENT) {
        out_error = std::string("openat(check existing manifest) failed: ") + std::strerror(errno);
        ::close(dir_fd);
        CTS_LOG_ERROR("CTS-SDUI", out_error);
        return false;
    }

    const uint64_t seq = g_sdui_tmp_seq.fetch_add(1) + 1;
    const std::string tmp_name =
        ".sdui." + std::string(app_id) + ".tmp." + std::to_string(::getpid()) + "." + std::to_string(seq);

    int tmp_fd = ::openat(dir_fd,
                          tmp_name.c_str(),
                          O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC,
                          0640);
    if (tmp_fd == -1) {
        out_error = std::string("openat(temp SDUI manifest) failed: ") + std::strerror(errno);
        ::close(dir_fd);
        CTS_LOG_ERROR("CTS-SDUI", out_error);
        return false;
    }

    const std::string formatted_out = parsed.dump(4) + "\n";
    if (!write_all_sdui_fd(tmp_fd, formatted_out) || ::fsync(tmp_fd) != 0) {
        out_error = std::string("write/fsync(temp SDUI manifest) failed: ") + std::strerror(errno);
        ::close(tmp_fd);
        ::unlinkat(dir_fd, tmp_name.c_str(), 0);
        ::close(dir_fd);
        CTS_LOG_ERROR("CTS-SDUI", out_error);
        return false;
    }
    ::close(tmp_fd);

    if (::renameat(dir_fd, tmp_name.c_str(), dir_fd, target_filename.c_str()) != 0) {
        out_error = std::string("renameat(SDUI manifest) failed: ") + std::strerror(errno);
        ::unlinkat(dir_fd, tmp_name.c_str(), 0);
        ::close(dir_fd);
        CTS_LOG_ERROR("CTS-SDUI", out_error);
        return false;
    }

    ::fsync(dir_fd);
    ::close(dir_fd);

    CTS_LOG_INFO("CTS-SDUI", "Atomically persisted validated SDUI layout: " + target_filename);
    return true;
}

} // namespace SDUI
} // namespace CTS