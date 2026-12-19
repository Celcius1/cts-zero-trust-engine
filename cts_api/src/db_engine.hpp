// ==============================================================================
// CTS ZERO TRUST ENGINE - POSTGRESQL IDENTITY, mTLS, WARRANT & AUDIT ENGINE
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

// ------------------------------------------------------------------------------
// STRUCTURED RESULT TYPES FOR GATEWAY CALLERS
// ------------------------------------------------------------------------------
struct MtlsPeerContext {
    bool verified{false};
    bool is_jail_bootstrap{false};
    std::string device_id{};
    std::string machine_name{};
    std::string device_type{}; // "desktop" or "mobile"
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
    bool must_change_password{false};
    std::string rejection_reason{};
};

struct ProvisionResult {
    bool success{false};
    std::string user_id{};
    CaiOnboardingToken cai_token{};
    std::string error_message{};
};

struct HandoverResult {
    bool success{false};
    std::string device_id{};
    std::string assigned_ip{};
    std::string signed_client_cert_pem{};
    std::string root_ca_pem{};
    std::string cert_fingerprint_sha256{};
    std::string error_message{};
};

// ------------------------------------------------------------------------------
// BOOTSTRAP & WIREGUARD SOCKET SYNCHRONISATION
// ------------------------------------------------------------------------------
// Polls PostgreSQL at boot, verifies schema tables/columns, purges expired Jail
// allocations, and returns total user count (0 = OOBE mode, >0 = Locked, -1 = Fatal).
int verify_and_stabilise_database();

// Checks whether at least one active Administrator exists (fails closed -> true).
// [LANDMARK START: SECTION_DB_ALLOCATION_CHECK_DECL]
bool is_master_admin_present();

// Returns true ONLY when at least one active, un-quarantined operator holds an
// unconsumed, un-expired .cai onboarding allocation (fails closed -> false).
bool has_pending_user_onboarding_allocation();
// [LANDMARK END: SECTION_DB_ALLOCATION_CHECK_DECL]

// Rebuilds the active WireGuard peer manifest from PostgreSQL and transmits it
// across the AF_UNIX socket to cts_wg_guardian inside cts_wireguard_gateway.
bool sync_wireguard_conf();

// ------------------------------------------------------------------------------
// TAMPER-EVIDENT SHA-256 HASH-CHAINED SECURITY AUDIT LEDGER
// ------------------------------------------------------------------------------
bool append_security_audit_log(std::string_view event_category,
                               std::string_view actor_username,
                               std::string_view device_cert_sha256,
                               std::string_view route_path,
                               std::string_view warrant_reference,
                               std::string_view detail);

std::string get_security_audit_log_json(int limit = 200);

// ------------------------------------------------------------------------------
// mTLS PEER CERTIFICATE VERIFICATION
// ------------------------------------------------------------------------------
MtlsPeerContext verify_mtls_peer_certificate(std::string_view cert_sha256_hex,
                                             bool allow_jail_bootstrap);

// ------------------------------------------------------------------------------
// ONBOARDING, FACTORY CLAIM & PHASE 2 DEVICE HANDOVER
// ------------------------------------------------------------------------------
// Creates a new user (Factory Admin, Web Claim, or Desktop Admin Provisioning),
// allocates a deterministic collision-free Jail IP, and seals a Schema v3 .cai.
ProvisionResult create_user_with_cai(std::string_view username,
                                     std::string_view full_name,
                                     std::string_view email_or_empty,
                                     std::string_view role,
                                     std::string_view plain_secret,
                                     std::string_view target_device_type,
                                     bool require_no_existing_admin,
                                     std::string_view actor_username);

// Validates operator credentials over mTLS, signs the endpoint's permanent CSR,
// binds user_devices (multi-user for desktop, strict 1:1 for mobile), allocates
// or reuses the trusted 10.13.13.X IP, and sets the Jail handover grace window.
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
// IDENTITY & DEVICE LEDGER ADMINISTRATION
// ------------------------------------------------------------------------------
std::string get_all_users_json();
std::string get_all_devices_json();
std::string get_user_id_by_username(std::string_view username);

bool update_user_profile(std::string_view user_id,
                         std::string_view full_name,
                         std::string_view role,
                         std::string_view photo_path,
                         std::string_view actor_username);

bool toggle_user_status(std::string_view user_id,
                        bool is_active,
                        std::string_view actor_username,
                        std::string& out_error);

bool delete_user(std::string_view user_id,
                 std::string_view actor_username,
                 std::string& out_deleted_photo_path,
                 std::string& out_error);

bool revoke_device(std::string_view device_id,
                   std::string_view actor_username);

std::string get_user_photo_path(std::string_view user_id);
bool update_user_photo_path(std::string_view user_id, std::string_view photo_path);

// ------------------------------------------------------------------------------
// ANTI-SCRAPING QUARANTINE & SCOPED WARRANT PIPELINE
// ------------------------------------------------------------------------------
bool lock_user_for_scraping(std::string_view username,
                            std::string_view device_cert_sha256,
                            std::string_view route_path,
                            std::string_view violation_code,
                            std::string_view detail);

bool clear_user_scrape_lock(std::string_view target_user_id,
                            std::string_view admin_username,
                            std::string_view admin_cert_sha256);

bool check_active_warrant(std::string_view target_username,
                          std::string_view route_path,
                          std::string& out_warrant_reference);

bool create_warrant_authorisation(std::string_view warrant_reference,
                                  std::string_view issuing_authority,
                                  std::string_view document_sha256,
                                  std::string_view target_user_id,
                                  std::string_view allowed_route_prefix,
                                  int valid_hours,
                                  std::string_view authorised_by_user_id,
                                  std::string_view admin_username,
                                  std::string& out_error);

bool revoke_warrant_authorisation(std::string_view warrant_id,
                                  std::string_view admin_username);

std::string get_all_warrants_json();

} // namespace DB
} // namespace CTS