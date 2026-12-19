// ==============================================================================
// CTS ZERO TRUST ENGINE - HARDENED SMTP DISPATCH SYSTEM (IMPLEMENTATION)
// Copyright (C) 2026 Cel-Tech-Serv Pty Ltd (https://celtechserv.com)
//
// License: GNU Affero General Public License v3.0 or later (AGPL-3.0-or-later)
// Attribution to Cel-Tech-Serv Pty Ltd must be preserved in all redistributions
// and derivative works in accordance with AGPLv3 Section 7.
// ==============================================================================

#include "emailer.hpp"
#include "zero_trust_engine.hpp"

#include "Poco/Exception.h"
#include "Poco/Net/AcceptCertificateHandler.h"
#include "Poco/Net/Context.h"
#include "Poco/Net/InvalidCertificateHandler.h"
#include "Poco/Net/MailMessage.h"
#include "Poco/Net/MailRecipient.h"
#include "Poco/Net/RejectCertificateHandler.h"
#include "Poco/Net/SMTPClientSession.h"
#include "Poco/Net/SSLManager.h"
#include "Poco/Net/SecureSMTPClientSession.h"
#include "Poco/Net/StringPartSource.h"
#include "Poco/SharedPtr.h"

#include "array"
#include "cerrno"
#include "cstring"
#include "fcntl.h"
#include "mutex"
#include "string"
#include "string_view"
#include "unistd.h"

namespace EmailClient {

namespace {

std::once_flag g_smtp_ssl_once;
Poco::Net::Context::Ptr g_smtp_tls_context;

// ------------------------------------------------------------------------------
// ONE-TIME THREAD-SAFE POCO TLS CLIENT CONTEXT INITIALISATION
// Driven strictly by SMTP_TLS_VERIFY and SMTP_CA_PATH from .env
// ------------------------------------------------------------------------------
void ensure_smtp_tls_initialised() {
    std::call_once(g_smtp_ssl_once, []() {
        const CTS::EngineConfig& cfg = CTS::get_engine_config();
        CTS_DEBUG_TRACE("CTS-EMAIL", "Initialising Poco SMTP STARTTLS context (verify=" +
                                     std::string(cfg.smtp_tls_verify ? "STRICT" : "DISABLED") +
                                     ", ca_path=" + cfg.smtp_ca_path + ")");

        Poco::SharedPtr< Poco::Net::InvalidCertificateHandler > cert_handler =
            cfg.smtp_tls_verify
                ? Poco::SharedPtr< Poco::Net::InvalidCertificateHandler >(new Poco::Net::RejectCertificateHandler(false))
                : Poco::SharedPtr< Poco::Net::InvalidCertificateHandler >(new Poco::Net::AcceptCertificateHandler(false));

        const Poco::Net::Context::VerificationMode verify_mode =
            cfg.smtp_tls_verify
                ? Poco::Net::Context::VERIFY_STRICT
                : Poco::Net::Context::VERIFY_NONE;

        g_smtp_tls_context = new Poco::Net::Context(
            Poco::Net::Context::CLIENT_USE,
            "",
            "",
            cfg.smtp_ca_path,
            verify_mode,
            9,
            true,
            "HIGH:!aNULL:!eNULL:!EXPORT:!DES:!RC4:!MD5:!PSK:!SRP"
        );

        // Enforce modern TLS 1.2 / TLS 1.3 only
        g_smtp_tls_context->disableProtocols(
            Poco::Net::Context::PROTO_SSLV2 |
            Poco::Net::Context::PROTO_SSLV3 |
            Poco::Net::Context::PROTO_TLSV1 |
            Poco::Net::Context::PROTO_TLSV1_1
        );

        Poco::Net::SSLManager::instance().initializeClient(nullptr, cert_handler, g_smtp_tls_context);
    });
}

// ------------------------------------------------------------------------------
// CWE-20 HEADER INJECTION GUARD & HTML ENTITY ESCAPER
// ------------------------------------------------------------------------------
bool has_crlf_or_control(std::string_view sv) noexcept {
    for (char ch : sv) {
        const auto u = static_cast< unsigned char >(ch);
        if (u < 0x20 || u == 0x7F) {
            return true;
        }
    }
    return false;
}

std::string html_escape(std::string_view raw) {
    std::string out;
    out.reserve(raw.size() + 16);
    for (char c : raw) {
        switch (c) {
            case '&':  out += "&amp;";  break;
            case '<':  out += "&lt;";   break;
            case '>':  out += "&gt;";   break;
            case '"':  out += "&quot;"; break;
            case '\'': out += "&#39;";  break;
            default:   out.push_back(c); break;
        }
    }
    return out;
}

void replace_all_tags(std::string& str, std::string_view from, std::string_view to) {
    if (from.empty()) {
        return;
    }
    std::size_t start_pos = 0;
    while ((start_pos = str.find(from, start_pos)) != std::string::npos) {
        str.replace(start_pos, from.size(), to);
        start_pos += to.size();
    }
}

// ------------------------------------------------------------------------------
// POSIX ANCHORED TEMPLATE LOADER (CWE-61 O_NOFOLLOW | O_CLOEXEC, Zero TOCTOU)
// ------------------------------------------------------------------------------
bool load_email_template(const char* template_filename, std::string& out_html) {
    const std::string emails_dir = CTS::get_engine_config().config_dir + "/emails";
    CTS_DEBUG_TRACE("CTS-EMAIL", std::string("Loading email template '") + template_filename +
                                 "' from " + emails_dir);

    int dir_fd = ::open(emails_dir.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (dir_fd == -1) {
        CTS_LOG_ERROR("CTS-EMAIL", std::string("open(") + emails_dir + ") failed: " + std::strerror(errno));
        return false;
    }

    int file_fd = ::openat(dir_fd, template_filename, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (file_fd == -1) {
        CTS_LOG_ERROR("CTS-EMAIL", std::string("openat(") + template_filename + ") failed: " + std::strerror(errno));
        ::close(dir_fd);
        return false;
    }

    out_html.clear();
    std::array< char, 4096 > buf{};
    while (true) {
        ssize_t n = ::read(file_fd, buf.data(), buf.size());
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            CTS_LOG_ERROR("CTS-EMAIL", std::string("read(") + template_filename + ") failed: " + std::strerror(errno));
            ::close(file_fd);
            ::close(dir_fd);
            return false;
        }
        if (n == 0) {
            break;
        }
        out_html.append(buf.data(), static_cast< std::size_t >(n));
        if (out_html.size() > 512 * 1024) {
            CTS_LOG_ERROR("CTS-EMAIL", std::string(template_filename) + " exceeded 512 KiB template ceiling.");
            ::close(file_fd);
            ::close(dir_fd);
            return false;
        }
    }

    ::close(file_fd);
    ::close(dir_fd);
    return !out_html.empty();
}

} // namespace

// ==============================================================================
// CORE SMTP DISPATCHER
// ==============================================================================
bool send_smtp_email(std::string_view to_email,
                     std::string_view subject,
                     const std::string& html_body,
                     std::string_view attachment_name,
                     const std::string& attachment_data) {
    const CTS::EngineConfig& cfg = CTS::get_engine_config();

    // CWE-20 Boundary Validation against SMTP Header Injection
    if (!CTS::Validate::is_valid_email(to_email)) {
        CTS_LOG_ERROR("CTS-EMAIL", "CWE-20 Rejection: Invalid recipient email format.");
        return false;
    }
    if (subject.empty() || subject.size() > 200 || has_crlf_or_control(subject)) {
        CTS_LOG_ERROR("CTS-EMAIL", "CWE-20 Rejection: Invalid or CRLF-tainted email subject.");
        return false;
    }
    if (!attachment_name.empty() && (attachment_name.size() > 128 || has_crlf_or_control(attachment_name))) {
        CTS_LOG_ERROR("CTS-EMAIL", "CWE-20 Rejection: Invalid attachment filename.");
        return false;
    }

    try {
        ensure_smtp_tls_initialised();

        CTS_DEBUG_TRACE("CTS-EMAIL", "Dispatching STARTTLS email to " + std::string(to_email) +
                                     " via " + cfg.smtp_host + ":" + std::to_string(cfg.smtp_port));

        Poco::Net::MailMessage message;
        message.setSender(cfg.smtp_user);
        message.addRecipient(Poco::Net::MailRecipient(
            Poco::Net::MailRecipient::PRIMARY_RECIPIENT,
            std::string(to_email)
        ));
        message.setSubject(std::string(subject));

        message.addPart(
            "",
            new Poco::Net::StringPartSource(html_body, "text/html; charset=utf-8"),
            Poco::Net::MailMessage::CONTENT_INLINE,
            Poco::Net::MailMessage::ENCODING_8BIT
        );

        if (!attachment_name.empty() && !attachment_data.empty()) {
            message.addPart(
                std::string(attachment_name),
                new Poco::Net::StringPartSource(attachment_data, "application/octet-stream"),
                Poco::Net::MailMessage::CONTENT_ATTACHMENT,
                Poco::Net::MailMessage::ENCODING_BASE64
            );
        }

        Poco::Net::SecureSMTPClientSession session(
            cfg.smtp_host,
            static_cast< Poco::UInt16 >(cfg.smtp_port)
        );
        session.login();
        session.startTLS(g_smtp_tls_context);
        session.login(Poco::Net::SMTPClientSession::AUTH_LOGIN, cfg.smtp_user, cfg.smtp_password);
        session.sendMessage(message);
        session.close();

        CTS_LOG_INFO("CTS-EMAIL", "Email delivered cleanly to " + std::string(to_email));
        return true;
    } catch (const Poco::Exception& exc) {
        CTS_LOG_ERROR("CTS-EMAIL", "Poco SMTP failure to " + std::string(to_email) + ": " + exc.displayText());
        return false;
    } catch (const std::exception& exc) {
        CTS_LOG_ERROR("CTS-EMAIL", "Standard exception during SMTP delivery: " + std::string(exc.what()));
        return false;
    }
}

// ==============================================================================
// WELCOME & .CAI PROVISIONING DISPATCHER
// ==============================================================================
bool send_welcome_email(std::string_view to_email,
                        std::string_view username,
                        std::string_view full_name,
                        std::string_view temp_password,
                        const std::string& encrypted_cai_profile) {
    if (!CTS::Validate::is_valid_username(username)) {
        CTS_LOG_ERROR("CTS-EMAIL", "CWE-20 Rejection: Invalid username passed to send_welcome_email().");
        return false;
    }

    std::string html;
    if (!load_email_template("welcome_template.html", html)) {
        return false;
    }

    const CTS::EngineConfig& cfg = CTS::get_engine_config();
    const std::string cai_filename = std::string(username) + "_cts_secure_profile.cai";

    replace_all_tags(html, "{USERNAME}",      html_escape(username));
    replace_all_tags(html, "{FULL_NAME}",     html_escape(full_name));
    replace_all_tags(html, "{TEMP_PASSWORD}", html_escape(temp_password));
    replace_all_tags(html, "{CAI_FILENAME}",  html_escape(cai_filename));
    replace_all_tags(html, "{API_DOMAIN}",    html_escape(cfg.api_domain));
    replace_all_tags(html, "{SUPPORT_EMAIL}", html_escape(cfg.support_email));

    return send_smtp_email(
        to_email,
        "Welcome to CTS Zero Trust Engine - Account Provisioned",
        html,
        cai_filename,
        encrypted_cai_profile
    );
}

// ==============================================================================
// SELF-SERVICE / ADMIN PASSWORD RESET DISPATCHER
// ==============================================================================
bool send_password_reset(std::string_view to_email,
                         std::string_view full_name,
                         std::string_view reset_token) {
    if (!CTS::Validate::is_valid_six_digit_pin(reset_token)) {
        CTS_LOG_ERROR("CTS-EMAIL", "CWE-20 Rejection: Invalid 6-digit reset token passed to send_password_reset().");
        return false;
    }

    std::string html;
    if (!load_email_template("reset_template.html", html)) {
        return false;
    }

    const CTS::EngineConfig& cfg = CTS::get_engine_config();
    const int expiry_minutes = cfg.reset_token_ttl_sec / 60;

    replace_all_tags(html, "{FULL_NAME}",          html_escape(full_name));
    replace_all_tags(html, "{RESET_TOKEN}",        html_escape(reset_token));
    replace_all_tags(html, "{EXPIRY_MINUTES}",     std::to_string(expiry_minutes > 0 ? expiry_minutes : 1));
    replace_all_tags(html, "{API_DOMAIN}",         html_escape(cfg.api_domain));
    replace_all_tags(html, "{SUPPORT_EMAIL}",      html_escape(cfg.support_email));

    return send_smtp_email(
        to_email,
        "CTS Zero Trust Engine - Password Reset Token",
        html
    );
}

} // namespace EmailClient