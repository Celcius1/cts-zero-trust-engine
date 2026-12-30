// ==============================================================================
// CTS ZERO TRUST ENGINE - ED25519 VAULT v4 ORIGIN ATTESTATION & UNLOCK TOKENS
// Copyright (C) 2026 Cel-Tech-Serv Pty Ltd (https://celtechserv.com)
//
// License: GNU Affero General Public License v3.0 or later (AGPL-3.0-or-later)
// Attribution to Cel-Tech-Serv Pty Ltd must be preserved in all redistributions
// and derivative works in accordance with AGPLv3 Section 7.
// ==============================================================================
#pragma once

#include "zero_trust_engine.hpp"

#include <array>
#include <cctype>
#include <cerrno>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <fcntl.h>
#include <mutex>
#include <nlohmann/json.hpp>
#include <openssl/bio.h>
#include <openssl/crypto.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <sodium.h>
#include <string>
#include <string_view>
#include <sys/stat.h>
#include <unistd.h>
#include <vector>

namespace CTS {
namespace VaultAttestation {

namespace Detail {

struct AuthorityKeyState {
    std::mutex mutex;
    bool initialised{false};
    std::array<unsigned char, crypto_sign_PUBLICKEYBYTES> pk{};
    std::array<unsigned char, crypto_sign_SECRETKEYBYTES> sk{};
    std::string pk_b64;
};

inline AuthorityKeyState& state() {
    static AuthorityKeyState s;
    return s;
}

inline std::string to_lower_ascii(std::string_view sv) {
    std::string out(sv);
    for (char& c : out) {
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    }
    return out;
}

inline std::string encode_b64_standard(const unsigned char* data, std::size_t len) {
    const std::size_t enc_len = sodium_base64_ENCODED_LEN(len, sodium_base64_VARIANT_ORIGINAL);
    std::vector<char> out(enc_len, '\0');
    sodium_bin2base64(out.data(), out.size(), data, len, sodium_base64_VARIANT_ORIGINAL);
    return std::string(out.data());
}

inline std::string encode_b64_urlsafe(const unsigned char* data, std::size_t len) {
    const std::size_t enc_len = sodium_base64_ENCODED_LEN(len, sodium_base64_VARIANT_URLSAFE_NO_PADDING);
    std::vector<char> out(enc_len, '\0');
    sodium_bin2base64(out.data(), out.size(), data, len, sodium_base64_VARIANT_URLSAFE_NO_PADDING);
    return std::string(out.data());
}

inline bool read_exact_at(int dir_fd, const char* filename, unsigned char* dst, std::size_t expected_len) {
    const int fd = ::openat(dir_fd, filename, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd == -1) return false;

    std::size_t got = 0;
    while (got < expected_len) {
        const ssize_t n = ::read(fd, dst + got, expected_len - got);
        if (n < 0) {
            if (errno == EINTR) continue;
            (void)::close(fd);
            return false;
        }
        if (n == 0) break;
        got += static_cast<std::size_t>(n);
    }

    unsigned char extra = 0;
    const ssize_t trailing = ::read(fd, &extra, 1);
    (void)::close(fd);
    return (got == expected_len && trailing == 0);
}

inline bool write_atomic_at(int dir_fd, const char* filename, const unsigned char* src, std::size_t len, mode_t mode) {
    const std::string tmp = std::string(".") + filename + ".tmp." + std::to_string(::getpid());
    const int fd = ::openat(dir_fd, tmp.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, mode);
    if (fd == -1) return false;

    std::size_t written = 0;
    while (written < len) {
        const ssize_t n = ::write(fd, src + written, len - written);
        if (n < 0) {
            if (errno == EINTR) continue;
            (void)::close(fd);
            (void)::unlinkat(dir_fd, tmp.c_str(), 0);
            return false;
        }
        written += static_cast<std::size_t>(n);
    }

    if (::fsync(fd) != 0) {
        (void)::close(fd);
        (void)::unlinkat(dir_fd, tmp.c_str(), 0);
        return false;
    }
    (void)::close(fd);

    if (::renameat(dir_fd, tmp.c_str(), dir_fd, filename) != 0) {
        (void)::unlinkat(dir_fd, tmp.c_str(), 0);
        return false;
    }
    return true;
}

} // namespace Detail

inline bool init_or_load_authority_ed25519(const std::string& pki_dir) {
    auto& st = Detail::state();
    std::lock_guard<std::mutex> lk(st.mutex);
    if (st.initialised) return true;

    if (::mkdir(pki_dir.c_str(), 0700) == -1 && errno != EEXIST) {
        CTS_LOG_ERROR("CTS-ATTEST", std::string("mkdir(PKI_DIR) failed: ") + std::strerror(errno));
        return false;
    }

    const int dir_fd = ::open(pki_dir.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (dir_fd == -1) {
        CTS_LOG_ERROR("CTS-ATTEST", std::string("open(PKI_DIR) failed: ") + std::strerror(errno));
        return false;
    }

    const bool loaded =
        Detail::read_exact_at(dir_fd, "authority_ed25519.sec", st.sk.data(), st.sk.size()) &&
        Detail::read_exact_at(dir_fd, "authority_ed25519.pub", st.pk.data(), st.pk.size());

    if (!loaded) {
        if (crypto_sign_keypair(st.pk.data(), st.sk.data()) != 0) {
            (void)::close(dir_fd);
            CTS_LOG_ERROR("CTS-ATTEST", "libsodium crypto_sign_keypair(Ed25519) failed.");
            return false;
        }

        if (!Detail::write_atomic_at(dir_fd, "authority_ed25519.sec", st.sk.data(), st.sk.size(), 0600) ||
            !Detail::write_atomic_at(dir_fd, "authority_ed25519.pub", st.pk.data(), st.pk.size(), 0644)) {
            sodium_memzero(st.sk.data(), st.sk.size());
            (void)::close(dir_fd);
            CTS_LOG_ERROR("CTS-ATTEST", "Failed persisting Ed25519 Enrolling Authority keypair.");
            return false;
        }
        (void)::fsync(dir_fd);
        CTS_LOG_INFO("CTS-ATTEST", "Generated new Ed25519 Vault v4 Enrolling Authority keypair.");
    }

    (void)::close(dir_fd);
    st.pk_b64 = Detail::encode_b64_standard(st.pk.data(), st.pk.size());
    st.initialised = true;
    CTS_LOG_INFO("CTS-ATTEST", "Vault v4 Ed25519 Enrolling Authority active (pubkey=" + st.pk_b64 + ").");
    return true;
}

inline std::string get_authority_ed25519_pubkey_b64() {
    auto& st = Detail::state();
    std::lock_guard<std::mutex> lk(st.mutex);
    return st.pk_b64;
}

inline std::string compute_pem_cert_der_sha256_hex(std::string_view cert_pem) {
    if (cert_pem.empty()) return "";
    BIO* bio = BIO_new_mem_buf(cert_pem.data(), static_cast<int>(cert_pem.size()));
    if (bio == nullptr) return "";

    X509* x509 = PEM_read_bio_X509(bio, nullptr, nullptr, nullptr);
    BIO_free(bio);
    if (x509 == nullptr) return "";

    unsigned char* der_buf = nullptr;
    const int der_len = i2d_X509(x509, &der_buf);
    X509_free(x509);
    if (der_len <= 0 || der_buf == nullptr) return "";

    unsigned char digest[crypto_hash_sha256_BYTES]{};
    crypto_hash_sha256(digest, der_buf, static_cast<unsigned long long>(der_len));
    OPENSSL_free(der_buf);

    std::array<char, 65> hex_buf{};
    sodium_bin2hex(hex_buf.data(), hex_buf.size(), digest, sizeof(digest));
    return std::string(hex_buf.data());
}

inline bool sign_device_pin_v4(
    std::string_view device_id,
    std::string_view assigned_ip,
    std::string_view server_wg_pubkey,
    std::string_view root_ca_sha256_hex,
    std::string_view client_cert_sha256_hex,
    std::string& out_sig_b64)
{
    auto& st = Detail::state();
    std::lock_guard<std::mutex> lk(st.mutex);
    if (!st.initialised) return false;

    const std::string transcript =
        "CTS-VAULT-PIN-V4|" +
        std::string(device_id) + "|" +
        std::string(assigned_ip) + "|" +
        std::string(server_wg_pubkey) + "|" +
        Detail::to_lower_ascii(root_ca_sha256_hex) + "|" +
        Detail::to_lower_ascii(client_cert_sha256_hex);

    std::array<unsigned char, crypto_sign_BYTES> sig{};
    if (crypto_sign_detached(
            sig.data(),
            nullptr,
            reinterpret_cast<const unsigned char*>(transcript.data()),
            transcript.size(),
            st.sk.data()) != 0) {
        return false;
    }

    out_sig_b64 = Detail::encode_b64_standard(sig.data(), sig.size());
    return true;
}

inline bool mint_unlock_token_v4(
    std::string_view device_id,
    std::string_view vpn_ip,
    int ttl_seconds,
    std::string& out_token,
    std::int64_t& out_expires_unix)
{
    auto& st = Detail::state();
    std::lock_guard<std::mutex> lk(st.mutex);
    if (!st.initialised) return false;

    const int clamped_ttl = (ttl_seconds < 60) ? 60 : ((ttl_seconds > 86400) ? 86400 : ttl_seconds);
    const auto now_sec = std::chrono::duration_cast<std::chrono::seconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();
    out_expires_unix = static_cast<std::int64_t>(now_sec) + clamped_ttl;

    unsigned char raw_nonce[16]{};
    randombytes_buf(raw_nonce, sizeof(raw_nonce));
    std::array<char, 33> nonce_hex{};
    sodium_bin2hex(nonce_hex.data(), nonce_hex.size(), raw_nonce, sizeof(raw_nonce));
    const std::string nonce_str(nonce_hex.data());

    const std::string transcript =
        "CTS-UNLOCK-V4|unlock_decommission|" +
        std::string(device_id) + "|" +
        std::string(vpn_ip) + "|" +
        std::to_string(out_expires_unix) + "|" +
        nonce_str;

    std::array<unsigned char, crypto_sign_BYTES> sig{};
    if (crypto_sign_detached(
            sig.data(),
            nullptr,
            reinterpret_cast<const unsigned char*>(transcript.data()),
            transcript.size(),
            st.sk.data()) != 0) {
        return false;
    }

    const nlohmann::json payload = {
        {"v", 4},
        {"act", "unlock_decommission"},
        {"dev", std::string(device_id)},
        {"ip", std::string(vpn_ip)},
        {"exp", out_expires_unix},
        {"nonce", nonce_str}
    };
    const std::string payload_str = payload.dump();

    out_token = "CTSU4." +
                Detail::encode_b64_urlsafe(
                    reinterpret_cast<const unsigned char*>(payload_str.data()), payload_str.size()) +
                "." +
                Detail::encode_b64_urlsafe(sig.data(), sig.size());
    return true;
}

} // namespace VaultAttestation
} // namespace CTS