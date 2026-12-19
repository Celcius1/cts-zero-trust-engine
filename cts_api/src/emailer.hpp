// ==============================================================================
// CTS ZERO TRUST ENGINE - HARDENED SMTP DISPATCH SYSTEM (HEADER)
// Copyright (C) 2026 Cel-Tech-Serv Pty Ltd (https://celtechserv.com)
//
// License: GNU Affero General Public License v3.0 or later (AGPL-3.0-or-later)
// Attribution to Cel-Tech-Serv Pty Ltd must be preserved in all redistributions
// and derivative works in accordance with AGPLv3 Section 7.
// ==============================================================================
#pragma once

#include "string"
#include "string_view"

namespace EmailClient {

    bool send_smtp_email(std::string_view to_email,
                         std::string_view subject,
                         const std::string& html_body,
                         std::string_view attachment_name = "",
                         const std::string& attachment_data = "");

    bool send_welcome_email(std::string_view to_email,
                            std::string_view username,
                            std::string_view full_name,
                            std::string_view temp_password,
                            const std::string& encrypted_cai_profile);

    bool send_password_reset(std::string_view to_email,
                             std::string_view full_name,
                             std::string_view reset_token);

} // namespace EmailClient