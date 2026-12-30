// ==============================================================================
// CTS ZERO TRUST ENGINE - POSTGRESQL IDENTITY, TENANCY, mTLS, WARRANT & AUDIT
// Copyright (C) 2026 Cel-Tech-Serv Pty Ltd (https://celtechserv.com)
//
// License: GNU Affero General Public License v3.0 or later (AGPL-3.0-or-later)
// Attribution to Cel-Tech-Serv Pty Ltd must be preserved in all redistributions
// and derivative works in accordance with AGPLv3 Section 7.
// ==============================================================================
#pragma once

#include "zero_trust_engine.hpp"
#include "string"
#include "string_view"

namespace CTS {
namespace DB {

// ==============================================================================
// [LANDMARK START: SECTION_DB_CONTEXT_AND_RESULT_TYPES]
// STRUCTURED MULTI-TENANT CALLER & GATEWAY RESULT TYPES
// ==============================================================================
struct CallerIdentityScope {
    std::string user_id{};
    std::string username{};
    std::string role{};                // Administrator, TenantAdmin, Operator, Auditor, User
    std::string tenancy_id{"root"};
    std::string parent_tenancy_id{};   // Populated when tenancy_tier == "CLIENT"
    std::string tenancy_tier{"ROOT"};  // ROOT, FIRM, or CLIENT
    bool is_server_owner{false};

    bool is_admin_or_tenant_admin() const noexcept {
        return role == "Administrator" || role == "TenantAdmin";
    }
};

struct MtlsPeerContext {
    bool verified{false};
    bool is_jail_bootstrap{false};
    std::string device_id{};
    std::string machine_name{};
    std::string device_type{}; // "desktop", "mobile", or "mobile_web"
    std::string vpn_ip_address{};
    std::string jail_user_id{};
    std::string rejection_reason{};
};

struct AuthResult {
    bool authenticated{false};
    bool is_quarantined{false};
    std::string user_id{};
    std::string username{};
    std::string role{};
    std::string tenancy_id{"root"};
    std::string parent_tenancy_id{};
    std::string tenancy_tier{"ROOT"};
    bool is_server_owner{false};
    bool must_change_password{false};
    std::string rejection_reason{};
};

struct ProvisionResult {
    bool success{false};
    std::string user_id{};
    std::string tenancy_id{};
    CaiOnboardingToken cai_token{};
    std::string error_message{};
};

// [LANDMARK START: SECTION_DB_REISSUE_FIRM_CAI_RESULT]
struct ReissueFirmCaiResult {
    bool success{false};
    std::string tenancy_id{};
    std::string owner_username{};
    std::string owner_full_name{};
    std::string owner_email{};
    CaiOnboardingToken cai_token{};
    std::string error_message{};
};
// [LANDMARK END: SECTION_DB_REISSUE_FIRM_CAI_RESULT]

struct HandoverResult {
    bool success{false};
    std::string device_id{};
    std::string assigned_ip{};
    std::string signed_client_cert_pem{};
    std::string root_ca_pem{};
    std::string cert_fingerprint_sha256{};
    std::string error_message{};
};

struct ActiveWarrantContext {
    bool active{false};
    std::string warrant_reference{};
    std::string subject_tenancy_id{};
    std::string subject_resource_scope{};
};
// ==============================================================================
// [LANDMARK END: SECTION_DB_CONTEXT_AND_RESULT_TYPES]
// ==============================================================================

// ------------------------------------------------------------------------------
// BOOTSTRAP & WIREGUARD SOCKET SYNCHRONISATION
// ------------------------------------------------------------------------------
int verify_and_stabilise_database();

// [LANDMARK START: SECTION_DB_ALLOCATION_CHECK_DECL]
bool is_master_admin_present();
bool has_pending_user_onboarding_allocation();
// [LANDMARK END: SECTION_DB_ALLOCATION_CHECK_DECL]

bool sync_wireguard_conf();

// ------------------------------------------------------------------------------
// TAMPER-EVIDENT SHA-256 HASH-CHAINED SECURITY AUDIT LEDGER
// ------------------------------------------------------------------------------
bool append_security_audit_log(std::string_view event_category,
                               std::string_view actor_username,
                               std::string_view device_cert_sha256,
                               std::string_view route_path,
                               std::string_view warrant_reference,
                               std::string_view detail,
                               std::string_view actor_tenancy_id = "");

std::string get_scoped_security_audit_log_json(const CallerIdentityScope& caller,
                                               int limit = 250);

// ------------------------------------------------------------------------------
// mTLS PEER CERTIFICATE VERIFICATION
// ------------------------------------------------------------------------------
MtlsPeerContext verify_mtls_peer_certificate(std::string_view cert_sha256_hex,
                                             bool allow_jail_bootstrap);

// ------------------------------------------------------------------------------
// SOVEREIGN MULTI-TENANCY ADMINISTRATION (SERVER-OWNER BLINDNESS ENFORCED)
// ------------------------------------------------------------------------------
// Lists tenancies visible to caller:
//   - Server Owner: 'root' + top-level FIRM tenancies with seat/sub-tenancy counts ONLY
//   - Firm TenantAdmin: own FIRM tenancy + child CLIENT sub-tenancies
//   - Client TenantAdmin: own CLIENT sub-tenancy
std::string get_scoped_tenancies_json(const CallerIdentityScope& caller);

// Dropdown options [{"value":"...","label":"..."}] for operator provisioning forms
std::string get_provisionable_tenancy_options_json(const CallerIdentityScope& caller);

// Dropdown options [{"value":"...","label":"..."}] of assignable roles for caller
std::string get_assignable_role_options_json(const CallerIdentityScope& caller);

// Creates a new empty tenancy (FIRM when called by Server Owner; CLIENT child
// tenancy under caller.tenancy_id when called by a FIRM TenantAdmin).
bool create_tenancy(const CallerIdentityScope& caller,
                    std::string_view tenancy_id,
                    std::string_view display_name,
                    std::string& out_error);

// Atomic Server-Owner action: creates a top-level FIRM tenancy AND provisions its
// initial TenantAdmin (Firm Owner, e.g. James / Opus Accounting) with a Schema v3
// .cai vault in one transaction, sealing the tenancy to that Firm Owner immediately.
ProvisionResult create_firm_tenancy_with_owner_cai(const CallerIdentityScope& caller,
                                                   std::string_view tenancy_id,
                                                   std::string_view display_name,
                                                   std::string_view owner_username,
                                                   std::string_view owner_full_name,
                                                   std::string_view owner_email,
                                                   std::string_view plain_secret);

// Re-mints a fresh Schema v3 .cai vault and Jail IP for a FIRM TenantAdmin
// ONLY while zero hardware endpoints have been adopted and last_login IS NULL.
ReissueFirmCaiResult reissue_unclaimed_firm_owner_cai(const CallerIdentityScope& caller,
                                                      std::string_view target_tenancy_id,
                                                      std::string_view new_plain_secret);

// Suspends or reactivates a tenancy (and syncs WireGuard Layer-3 peer eviction).
bool toggle_tenancy_status(const CallerIdentityScope& caller,
                           std::string_view target_tenancy_id,
                           bool is_active,
                           std::string& out_error);

// Verifies whether caller is authorised to view/manage a target operator (by UUID or username).
// Strictly enforces Server-Owner Blindness against sealed Firm/Client tenancies.
bool can_caller_manage_target_user(const CallerIdentityScope& caller,
                                   std::string_view target_id_or_username,
                                   std::string& out_resolved_uuid,
                                   std::string& out_resolved_username,
                                   std::string& out_target_tenancy_id);

// ------------------------------------------------------------------------------
// ONBOARDING, FACTORY CLAIM & PHASE 2 DEVICE HANDOVER
// ------------------------------------------------------------------------------
ProvisionResult create_user_with_cai(std::string_view username,
                                     std::string_view full_name,
                                     std::string_view email_or_empty,
                                     std::string_view role,
                                     std::string_view plain_secret,
                                     std::string_view target_device_type,
                                     bool require_no_existing_admin,
                                     std::string_view actor_username,
                                     std::string_view target_tenancy_id = "root",
                                     const CallerIdentityScope* enforcing_caller = nullptr);

HandoverResult complete_device_handover(std::string_view username_hint,
                                        std::string_view provided_secret,
                                        std::string_view client_wg_pubkey,
                                        std::string_view client_csr_pem,
                                        std::string_view machine_name,
                                        std::string_view device_type,
                                        const MtlsPeerContext& mtls_peer);

// ------------------------------------------------------------------------------
// LAYER-7 SSO AUTHENTICATION & PASSWORD LIFECYCLE
// ------------------------------------------------------------------------------
AuthResult authenticate_user(std::string_view username,
                             std::string_view password,
                             const MtlsPeerContext& mtls_peer);

bool update_user_password(std::string_view target_identifier,
                          std::string_view new_password,
                          std::string_view actor_username);

bool initiate_password_reset(std::string_view username_or_email,
                             std::string& out_email,
                             std::string& out_full_name,
                             std::string& out_plain_token);

bool complete_password_reset(std::string_view username,
                             std::string_view reset_token,
                             std::string_view new_password);

// ------------------------------------------------------------------------------
// SCOPED IDENTITY & DEVICE LEDGER ADMINISTRATION
// ------------------------------------------------------------------------------
std::string get_scoped_users_json(const CallerIdentityScope& caller);
std::string get_scoped_devices_json(const CallerIdentityScope& caller);
std::string get_user_id_by_username(std::string_view username);

bool update_user_profile_scoped(const CallerIdentityScope& caller,
                                std::string_view user_id,
                                std::string_view full_name,
                                std::string_view role,
                                std::string_view photo_path,
                                std::string& out_error);

bool toggle_user_status_scoped(const CallerIdentityScope& caller,
                               std::string_view user_id,
                               bool is_active,
                               std::string& out_error);

bool delete_user_scoped(const CallerIdentityScope& caller,
                        std::string_view user_id,
                        std::string& out_deleted_photo_path,
                        std::string& out_error);

bool revoke_device_scoped(const CallerIdentityScope& caller,
                          std::string_view device_id,
                          std::string& out_error);

std::string get_user_photo_path(std::string_view user_id);
bool update_user_photo_path(std::string_view user_id, std::string_view photo_path);

// ------------------------------------------------------------------------------
// ANTI-SCRAPING QUARANTINE & SCOPED DIGITAL WARRANT PIPELINE
// ------------------------------------------------------------------------------
bool lock_user_for_scraping(std::string_view username,
                            std::string_view device_cert_sha256,
                            std::string_view route_path,
                            std::string_view violation_code,
                            std::string_view detail);

bool clear_user_scrape_lock_scoped(const CallerIdentityScope& caller,
                                   std::string_view target_user_id,
                                   std::string_view admin_cert_sha256);

// Resolves full warrant context (reference, subject_tenancy_id, subject_resource_scope)
bool check_active_warrant_context(std::string_view target_username,
                                  std::string_view route_path,
                                  ActiveWarrantContext& out_warrant);

bool check_active_warrant(std::string_view target_username,
                          std::string_view route_path,
                          std::string& out_warrant_reference);

bool create_warrant_authorisation(const CallerIdentityScope& caller,
                                  std::string_view warrant_reference,
                                  std::string_view issuing_authority,
                                  std::string_view document_sha256,
                                  std::string_view target_user_id,
                                  std::string_view subject_tenancy_id,
                                  std::string_view subject_resource_scope,
                                  std::string_view allowed_route_prefix,
                                  int valid_hours,
                                  std::string& out_error);

bool revoke_warrant_authorisation(const CallerIdentityScope& caller,
                                  std::string_view warrant_id);

std::string get_all_warrants_json();
std::string get_warrant_auditor_options_json();
std::string get_warrant_tenancy_options_json();

// ------------------------------------------------------------------------------
// HEADLESS ENDPOINT MACHINE-mTLS TENANCY & DEVICE RESOLVER
// Resolves hardware device identity and owning active tenancy strictly from the
// TLS 1.3 peer certificate SHA-256 fingerprint (no human SSO Bearer required).
// ------------------------------------------------------------------------------
struct MachineMtlsScope {
    bool valid{false};
    std::string device_id{};
    std::string machine_name{};
    std::string device_type{};
    std::string vpn_ip_address{};
    std::string tenancy_id{};
};

MachineMtlsScope resolve_machine_mtls_scope(std::string_view cert_sha256_hex);

// ------------------------------------------------------------------------------
// UNIVERSAL ZTE ENDPOINT POSTURE, HEARTBEAT & E2EE TELEMETRY LEDGER
// Shared across all sovereign apps via Plane B REST & AF_UNIX app_registry.sock.
// ------------------------------------------------------------------------------
bool record_endpoint_heartbeat(
    std::string_view device_id,
    std::string_view machine_name,
    std::string_view os_description,
    std::string_view architecture,
    std::string_view daemon_version,
    int64_t uptime_ms);

bool can_caller_access_device(
    const CallerIdentityScope& caller,
    std::string_view target_device_id,
    std::string& out_device_tenancy_id,
    std::string& out_machine_name);

bool update_endpoint_e2ee_status(
    const CallerIdentityScope& caller,
    std::string_view target_device_id,
    std::string_view summary);

std::string get_scoped_endpoints_telemetry_json(
    const CallerIdentityScope& caller,
    std::string_view warrant_tenancy_override = "");

} // namespace DB
} // namespace CTS