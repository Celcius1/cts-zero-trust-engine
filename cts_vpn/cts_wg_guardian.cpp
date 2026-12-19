// ==============================================================================
// CTS ZERO TRUST ENGINE - PRIVILEGE-SEPARATED WIREGUARD AF_UNIX SOCKET GUARDIAN
// Copyright (C) 2026 Cel-Tech-Serv Pty Ltd (https://celtechserv.com)
//
// License: GNU Affero General Public License v3.0 or later (AGPL-3.0-or-later)
// Attribution to Cel-Tech-Serv Pty Ltd must be preserved in all redistributions
// and derivative works in accordance with AGPLv3 Section 7.
// ==============================================================================

#include "array"
#include "atomic"
#include "cerrno"
#include "charconv"
#include "csignal"
#include "cstdint"
#include "cstdlib"
#include "cstring"
#include "fcntl.h"
#include "iostream"
#include "nlohmann/json.hpp"
#include "string"
#include "string_view"
#include "sys/socket.h"
#include "sys/stat.h"
#include "sys/types.h"
#include "sys/un.h"
#include "sys/wait.h"
#include "unistd.h"
#include "unordered_set"
#include "vector"

namespace {

// ------------------------------------------------------------------------------
// IMMUTABLE STARTUP CONFIGURATION (Populated strictly from .env at boot;
// zero hardcoded fallback paths or subnet prefixes)
// ------------------------------------------------------------------------------
struct GuardianConfig {
    bool debug_enabled{false};
    std::string socket_path{};
    std::string wg_conf_dir{};
    std::string ipc_dir{};
    std::string trusted_prefix{};
    std::string jail_prefix{};
};

GuardianConfig g_cfg{};
std::atomic< bool > g_keep_running{true};
std::atomic< uint64_t > g_tmp_counter{0};

struct ValidatedPeer {
    std::string label;
    std::string public_key;
    std::string allowed_ip;
};

void handle_shutdown_signal(int /*signum*/) noexcept {
    g_keep_running.store(false);
}

void log_guardian(std::string_view level, std::string_view msg) {
    std::cerr << "[Cel-Tech-Serv CTS-WG-GUARDIAN] [" << level << "] " << msg << "\n";
    std::cerr.flush();
}

#define GUARDIAN_DEBUG(msg_expr)                          \
    do {                                                  \
        if (g_cfg.debug_enabled) {                        \
            log_guardian("DEBUG", std::string(msg_expr)); \
        }                                                 \
    } while (false)

std::string trim_ascii(std::string_view sv) {
    std::size_t first = 0;
    while (first < sv.size() && (sv[first] == ' ' || sv[first] == '\t' || sv[first] == '\r' || sv[first] == '\n')) {
        ++first;
    }
    std::size_t last = sv.size();
    while (last > first && (sv[last - 1] == ' ' || sv[last - 1] == '\t' || sv[last - 1] == '\r' || sv[last - 1] == '\n')) {
        --last;
    }
    return std::string(sv.substr(first, last - first));
}

bool require_guardian_env(const char* name, std::string& out_val) {
    const char* raw = std::getenv(name);
    if (raw == nullptr) {
        log_guardian("FATAL", std::string("Missing mandatory .env variable: ") + name);
        return false;
    }
    out_val = trim_ascii(raw);
    if (out_val.empty()) {
        log_guardian("FATAL", std::string("Mandatory .env variable is empty: ") + name);
        return false;
    }
    return true;
}

// ------------------------------------------------------------------------------
// FAIL-CLOSED STARTUP CONFIGURATION LOADER (Single getenv pass)
// ------------------------------------------------------------------------------
bool init_guardian_config() {
    std::string dbg_str;
    if (!require_guardian_env("DEBUG", dbg_str)) {
        return false;
    }
    g_cfg.debug_enabled = (dbg_str == "true" || dbg_str == "TRUE" || dbg_str == "1" || dbg_str == "yes");

    if (!require_guardian_env("WG_GUARDIAN_SOCKET", g_cfg.socket_path) ||
        !require_guardian_env("WG_CONF_DIR",        g_cfg.wg_conf_dir) ||
        !require_guardian_env("WG_IPC_DIR",         g_cfg.ipc_dir) ||
        !require_guardian_env("VPN_TRUSTED_SUBNET_PREFIX", g_cfg.trusted_prefix) ||
        !require_guardian_env("VPN_JAIL_SUBNET_PREFIX",    g_cfg.jail_prefix)) {
        return false;
    }

    if (g_cfg.trusted_prefix.back() != '.' || g_cfg.jail_prefix.back() != '.') {
        log_guardian("FATAL", "VPN_TRUSTED_SUBNET_PREFIX and VPN_JAIL_SUBNET_PREFIX must end with '.'");
        return false;
    }

    GUARDIAN_DEBUG("Startup .env config verified: Socket=" + g_cfg.socket_path +
                   " ConfDir=" + g_cfg.wg_conf_dir +
                   " TrustedPrefix=" + g_cfg.trusted_prefix +
                   " JailPrefix=" + g_cfg.jail_prefix);
    return true;
}

// ------------------------------------------------------------------------------
// CWE-20 STRICT ALLOW-LIST VALIDATORS
// ------------------------------------------------------------------------------
bool is_valid_curve25519_b64(std::string_view key) noexcept {
    if (key.size() != 44 || key[43] != '=') {
        return false;
    }
    for (std::size_t i = 0; i < 42; ++i) {
        const char c = key[i];
        const bool ok = (c >= 'A' && c <= 'Z') ||
                        (c >= 'a' && c <= 'z') ||
                        (c >= '0' && c <= '9') ||
                        c == '+' || c == '/';
        if (!ok) {
            return false;
        }
    }
    return std::string_view("AEIMQUYcgkosw480").find(key[42]) != std::string_view::npos;
}

bool is_valid_peer_label(std::string_view label) noexcept {
    if (label.empty() || label.size() > 64) {
        return false;
    }
    for (char c : label) {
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

bool is_valid_peer_allowed_ip(std::string_view cidr) noexcept {
    if (cidr.size() < 11 || cidr.size() > 20 || !cidr.ends_with("/32")) {
        return false;
    }
    const std::string_view ip_only = cidr.substr(0, cidr.size() - 3);
    std::string_view host_part;

    if (ip_only.starts_with(g_cfg.trusted_prefix)) {
        host_part = ip_only.substr(g_cfg.trusted_prefix.size());
    } else if (ip_only.starts_with(g_cfg.jail_prefix)) {
        host_part = ip_only.substr(g_cfg.jail_prefix.size());
    } else {
        return false;
    }

    if (host_part.empty() || host_part.size() > 3 || (host_part.size() > 1 && host_part[0] == '0')) {
        return false;
    }
    for (char c : host_part) {
        if (c < '0' || c > '9') {
            return false;
        }
    }

    int octet = 0;
    auto [ptr, ec] = std::from_chars(host_part.data(), host_part.data() + host_part.size(), octet);
    if (ec != std::errc{} || ptr != host_part.data() + host_part.size()) {
        return false;
    }
    return octet >= 2 && octet <= 254;
}

bool write_all_fd(int fd, std::string_view data) {
    std::size_t total = 0;
    while (total < data.size()) {
        ssize_t n = ::write(fd, data.data() + total, data.size() - total);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            log_guardian("ERROR", std::string("write() failed: ") + std::strerror(errno));
            return false;
        }
        total += static_cast< std::size_t >(n);
    }
    return true;
}

bool extract_interface_blocks(int wg_dir_fd,
                              std::string& out_full_interface,
                              std::string& out_stripped_interface,
                              std::string& out_err) {
    GUARDIAN_DEBUG("Reading wg0.conf via anchored openat(O_RDONLY | O_NOFOLLOW | O_CLOEXEC)");
    int fd = ::openat(wg_dir_fd, "wg0.conf", O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd == -1) {
        out_err = std::string("openat(wg0.conf) failed: ") + std::strerror(errno);
        log_guardian("ERROR", out_err);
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
            out_err = std::string("read(wg0.conf) failed: ") + std::strerror(errno);
            ::close(fd);
            log_guardian("ERROR", out_err);
            return false;
        }
        if (n == 0) {
            break;
        }
        raw.append(buf.data(), static_cast< std::size_t >(n));
        if (raw.size() > 1024 * 1024) {
            out_err = "wg0.conf exceeds 1 MiB safety ceiling";
            ::close(fd);
            log_guardian("ERROR", out_err);
            return false;
        }
    }
    ::close(fd);

    out_full_interface.clear();
    out_stripped_interface.clear();

    std::size_t pos = 0;
    bool saw_interface_header = false;
    while (pos < raw.size()) {
        const std::size_t eol = raw.find('\n', pos);
        const std::string_view line = (eol == std::string::npos)
                                          ? std::string_view(raw).substr(pos)
                                          : std::string_view(raw).substr(pos, eol - pos);
        pos = (eol == std::string::npos) ? raw.size() : (eol + 1);

        const std::string trimmed = trim_ascii(line);
        if (trimmed == "[Peer]" || trimmed.starts_with("# [Cel-Tech-Serv")) {
            break;
        }
        if (trimmed == "[Interface]") {
            saw_interface_header = true;
            out_full_interface += "[Interface]\n";
            out_stripped_interface += "[Interface]\n";
            continue;
        }

        out_full_interface.append(line.data(), line.size());
        out_full_interface.push_back('\n');

        if (saw_interface_header &&
            (trimmed.starts_with("PrivateKey") ||
             trimmed.starts_with("ListenPort") ||
             trimmed.starts_with("FwMark"))) {
            out_stripped_interface += trimmed + "\n";
        }
    }

    if (!saw_interface_header) {
        out_err = "wg0.conf missing [Interface] section";
        log_guardian("ERROR", out_err);
        return false;
    }
    return true;
}

bool apply_wg_syncconf(const std::string& stripped_conf_path, std::string& out_err) {
    GUARDIAN_DEBUG("Forking child for zero-downtime wg syncconf wg0");
    pid_t pid = ::fork();
    if (pid < 0) {
        out_err = std::string("fork() failed: ") + std::strerror(errno);
        log_guardian("ERROR", out_err);
        return false;
    }

    if (pid == 0) {
        char prog_usr[] = "/usr/bin/wg";
        char prog_bin[] = "/bin/wg";
        char arg_cmd[]  = "syncconf";
        char arg_dev[]  = "wg0";
        std::vector< char > path_buf(stripped_conf_path.begin(), stripped_conf_path.end());
        path_buf.push_back('\0');

        char env_path[]   = "PATH=/usr/sbin:/usr/bin:/sbin:/bin";
        char* clean_env[] = {env_path, nullptr};
        char* argv_usr[]  = {prog_usr, arg_cmd, arg_dev, path_buf.data(), nullptr};

        ::execve(prog_usr, argv_usr, clean_env);

        // Implicit Failure Assumption: execve ONLY returns on failure
        if (errno == ENOENT) {
            char* argv_bin[] = {prog_bin, arg_cmd, arg_dev, path_buf.data(), nullptr};
            ::execve(prog_bin, argv_bin, clean_env);
        }

        const int saved_err = errno;
        std::cerr << "[Cel-Tech-Serv CTS-WG-GUARDIAN] [FATAL] execve(wg syncconf) failed: "
                  << std::strerror(saved_err) << "\n";
        std::cerr.flush();
        ::_exit(EXIT_FAILURE);
    }

    int status = 0;
    while (::waitpid(pid, &status, 0) < 0) {
        if (errno == EINTR) {
            continue;
        }
        out_err = std::string("waitpid() failed: ") + std::strerror(errno);
        log_guardian("ERROR", out_err);
        return false;
    }

    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        out_err = WIFEXITED(status)
                      ? ("wg syncconf exited with status " + std::to_string(WEXITSTATUS(status)))
                      : "wg syncconf terminated abnormally";
        log_guardian("WARN", out_err);
        return false;
    }

    GUARDIAN_DEBUG("wg syncconf wg0 succeeded cleanly.");
    return true;
}

nlohmann::json process_sync_request(const std::vector< ValidatedPeer >& peers) {
    int wg_dir_fd = ::open(g_cfg.wg_conf_dir.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (wg_dir_fd == -1) {
        std::string err = std::string("open(WG_CONF_DIR) failed: ") + std::strerror(errno);
        log_guardian("ERROR", err);
        return {{"status", "error"}, {"error", err}};
    }

    std::string full_iface;
    std::string stripped_iface;
    std::string err_msg;
    if (!extract_interface_blocks(wg_dir_fd, full_iface, stripped_iface, err_msg)) {
        ::close(wg_dir_fd);
        return {{"status", "error"}, {"error", err_msg}};
    }

    std::string peer_blocks;
    for (const auto& peer : peers) {
        peer_blocks += "\n# [Cel-Tech-Serv Pty Ltd - CTS ZTE] " + peer.label + "\n";
        peer_blocks += "[Peer]\n";
        peer_blocks += "PublicKey = " + peer.public_key + "\n";
        peer_blocks += "AllowedIPs = " + peer.allowed_ip + "\n";
    }

    const std::string full_wg_conf     = full_iface + peer_blocks;
    const std::string stripped_wg_conf = stripped_iface + peer_blocks;

    const uint64_t seq = g_tmp_counter.fetch_add(1) + 1;
    const std::string tmp_conf_name = ".wg0.conf.tmp." + std::to_string(::getpid()) + "." + std::to_string(seq);

    int tmp_fd = ::openat(wg_dir_fd, tmp_conf_name.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (tmp_fd == -1) {
        std::string err = std::string("openat(temp wg0.conf) failed: ") + std::strerror(errno);
        ::close(wg_dir_fd);
        log_guardian("ERROR", err);
        return {{"status", "error"}, {"error", err}};
    }

    if (!write_all_fd(tmp_fd, full_wg_conf) || ::fsync(tmp_fd) != 0) {
        std::string err = std::string("write/fsync(temp wg0.conf) failed: ") + std::strerror(errno);
        ::close(tmp_fd);
        ::unlinkat(wg_dir_fd, tmp_conf_name.c_str(), 0);
        ::close(wg_dir_fd);
        log_guardian("ERROR", err);
        return {{"status", "error"}, {"error", err}};
    }
    ::close(tmp_fd);

    if (::renameat(wg_dir_fd, tmp_conf_name.c_str(), wg_dir_fd, "wg0.conf") != 0) {
        std::string err = std::string("renameat(wg0.conf) failed: ") + std::strerror(errno);
        ::unlinkat(wg_dir_fd, tmp_conf_name.c_str(), 0);
        ::close(wg_dir_fd);
        log_guardian("ERROR", err);
        return {{"status", "error"}, {"error", err}};
    }
    ::fsync(wg_dir_fd);
    ::close(wg_dir_fd);

    int ipc_dir_fd = ::open(g_cfg.ipc_dir.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (ipc_dir_fd == -1) {
        std::string err = std::string("open(WG_IPC_DIR) failed: ") + std::strerror(errno);
        log_guardian("ERROR", err);
        return {{"status", "error"}, {"error", err}};
    }

    const std::string strip_name = ".wg0.strip." + std::to_string(::getpid()) + "." + std::to_string(seq);
    int strip_fd = ::openat(ipc_dir_fd, strip_name.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (strip_fd == -1) {
        std::string err = std::string("openat(stripped conf) failed: ") + std::strerror(errno);
        ::close(ipc_dir_fd);
        log_guardian("ERROR", err);
        return {{"status", "error"}, {"error", err}};
    }

    const bool strip_written = write_all_fd(strip_fd, stripped_wg_conf);
    ::close(strip_fd);
    if (!strip_written) {
        ::unlinkat(ipc_dir_fd, strip_name.c_str(), 0);
        ::close(ipc_dir_fd);
        return {{"status", "error"}, {"error", "Failed writing stripped config"}};
    }

    std::string sync_err;
    const bool live_ok = apply_wg_syncconf(g_cfg.ipc_dir + "/" + strip_name, sync_err);
    ::unlinkat(ipc_dir_fd, strip_name.c_str(), 0);
    ::close(ipc_dir_fd);

    if (!live_ok) {
        return {{"status", "staged_on_disk"}, {"peers_applied", peers.size()}, {"warning", sync_err}};
    }
    return {{"status", "ok"}, {"peers_applied", peers.size()}, {"vendor", "Cel-Tech-Serv Pty Ltd"}};
}

void handle_client_connection(int client_fd) {
    struct timeval tv{};
    tv.tv_sec = 5;
    ::setsockopt(client_fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    ::setsockopt(client_fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    constexpr std::size_t kMaxPayloadBytes = 256 * 1024;
    std::string payload;
    std::array< char, 4096 > buf{};

    while (true) {
        ssize_t n = ::read(client_fd, buf.data(), buf.size());
        if (n < 0) {
            if (errno == EINTR) continue;
            log_guardian("ERROR", std::string("Socket read() failed: ") + std::strerror(errno));
            return;
        }
        if (n == 0) break;
        if (payload.size() + static_cast< std::size_t >(n) > kMaxPayloadBytes) {
            write_all_fd(client_fd, "{\"status\":\"error\",\"error\":\"Payload exceeds size limit\"}\n");
            return;
        }
        payload.append(buf.data(), static_cast< std::size_t >(n));
        if (payload.find('\n') != std::string::npos) break;
    }

    nlohmann::json req;
    try {
        req = nlohmann::json::parse(payload);
    } catch (const std::exception& e) {
        log_guardian("ERROR", std::string("Malformed JSON on IPC socket: ") + e.what());
        write_all_fd(client_fd, "{\"status\":\"error\",\"error\":\"Malformed JSON\"}\n");
        return;
    }

    if (!req.is_object() || req.value("op", "") != "sync_peers" || !req.contains("peers") || !req["peers"].is_array()) {
        write_all_fd(client_fd, "{\"status\":\"error\",\"error\":\"Invalid IPC operation schema\"}\n");
        return;
    }

    std::vector< ValidatedPeer > validated_peers;
    std::unordered_set< std::string > seen_pubkeys;
    std::unordered_set< std::string > seen_ips;

    for (const auto& item : req["peers"]) {
        if (!item.is_object()) {
            write_all_fd(client_fd, "{\"status\":\"error\",\"error\":\"Invalid peer entry type\"}\n");
            return;
        }
        const std::string label      = item.value("label", "");
        const std::string pubkey     = item.value("public_key", "");
        const std::string allowed_ip = item.value("allowed_ip", "");

        if (!is_valid_peer_label(label) ||
            !is_valid_curve25519_b64(pubkey) ||
            !is_valid_peer_allowed_ip(allowed_ip) ||
            !seen_pubkeys.insert(pubkey).second ||
            !seen_ips.insert(allowed_ip).second) {
            log_guardian("ERROR", "CWE-20 Rejection on peer manifest entry: " + label);
            write_all_fd(client_fd, "{\"status\":\"error\",\"error\":\"Peer entry failed CWE-20 allow-list\"}\n");
            return;
        }
        validated_peers.push_back(ValidatedPeer{label, pubkey, allowed_ip});
    }

    const std::string out = process_sync_request(validated_peers).dump() + "\n";
    write_all_fd(client_fd, out);
}

} // namespace

int main() {
    std::signal(SIGTERM, handle_shutdown_signal);
    std::signal(SIGINT, handle_shutdown_signal);
    std::signal(SIGPIPE, SIG_IGN);

    if (!init_guardian_config()) {
        return EXIT_FAILURE;
    }

    if (g_cfg.socket_path.size() >= sizeof(sockaddr_un::sun_path)) {
        log_guardian("FATAL", "WG_GUARDIAN_SOCKET exceeds sun_path bound.");
        return EXIT_FAILURE;
    }

    int listen_fd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (listen_fd == -1) {
        log_guardian("FATAL", std::string("socket(AF_UNIX) failed: ") + std::strerror(errno));
        return EXIT_FAILURE;
    }

    if (::unlink(g_cfg.socket_path.c_str()) == -1 && errno != ENOENT) {
        log_guardian("FATAL", std::string("unlink(stale socket) failed: ") + std::strerror(errno));
        ::close(listen_fd);
        return EXIT_FAILURE;
    }

    struct sockaddr_un addr{};
    addr.sun_family = AF_UNIX;
    std::memcpy(addr.sun_path, g_cfg.socket_path.c_str(), g_cfg.socket_path.size() + 1);

    const mode_t prev_umask = ::umask(0007);
    const int bind_rc = ::bind(listen_fd, reinterpret_cast< const struct sockaddr* >(&addr), sizeof(addr));
    ::umask(prev_umask);

    if (bind_rc == -1 || ::listen(listen_fd, 16) == -1) {
        log_guardian("FATAL", std::string("bind/listen(AF_UNIX) failed: ") + std::strerror(errno));
        ::close(listen_fd);
        return EXIT_FAILURE;
    }

    log_guardian("INFO", "Cel-Tech-Serv Pty Ltd WireGuard Socket Guardian listening on " + g_cfg.socket_path);

    while (g_keep_running.load()) {
        int client_fd = ::accept4(listen_fd, nullptr, nullptr, SOCK_CLOEXEC);
        if (client_fd == -1) {
            if (errno == EINTR) continue;
            log_guardian("ERROR", std::string("accept4() failed: ") + std::strerror(errno));
            continue;
        }
        handle_client_connection(client_fd);
        ::close(client_fd);
    }

    ::close(listen_fd);
    ::unlink(g_cfg.socket_path.c_str());
    return EXIT_SUCCESS;
}