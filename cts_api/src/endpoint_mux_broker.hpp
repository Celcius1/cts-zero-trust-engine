// ==============================================================================
// CTS ZERO TRUST ENGINE - UNIVERSAL BINARY TLV MUX & E2EE SESSION BROKER
// Copyright (C) 2026 Cel-Tech-Serv Pty Ltd (https://celtechserv.com)
//
// License: GNU Affero General Public License v3.0 or later (AGPL-3.0-or-later)
// Attribution to Cel-Tech-Serv Pty Ltd must be preserved in all redistributions
// and derivative works in accordance with AGPLv3 Section 7.
// ==============================================================================
#pragma once

#include "zero_trust_engine.hpp"

#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <cstring>
#include <deque>
#include <httplib.h>
#include <iomanip>
#include <memory>
#include <mutex>
#include <nlohmann/json.hpp>
#include <sodium.h>
#include <sstream>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace CTS {
namespace Endpoints {

enum class CtsTlvType : std::uint16_t {
    ServerHello     = 0x0001,
    KeepalivePing   = 0x0002,
    KeepalivePong   = 0x0003,
    SessionOffer    = 0x0010,
    SessionAccept   = 0x0011,
    SessionReject   = 0x0012,
    SessionClose    = 0x0014,
    RelayCipher     = 0x0020,
    AppCommand      = 0x0030,
    AppCommandReply = 0x0031
};

struct DecodedCtsTlvFrame {
    std::uint16_t type{0};
    std::uint16_t flags{0};
    std::uint32_t seq_id{0};
    std::string payload;
};

namespace TlvWire {

inline constexpr std::size_t kHeaderBytes = 16U;
inline constexpr std::size_t kMaxPayloadBytes = 2U * 1024U * 1024U; // 2 MiB CWE-20 cap

inline void write_be16(std::uint8_t* dst, std::uint16_t v) noexcept {
    dst[0] = static_cast<std::uint8_t>((v >> 8U) & 0xFFU);
    dst[1] = static_cast<std::uint8_t>(v & 0xFFU);
}

inline void write_be32(std::uint8_t* dst, std::uint32_t v) noexcept {
    dst[0] = static_cast<std::uint8_t>((v >> 24U) & 0xFFU);
    dst[1] = static_cast<std::uint8_t>((v >> 16U) & 0xFFU);
    dst[2] = static_cast<std::uint8_t>((v >> 8U) & 0xFFU);
    dst[3] = static_cast<std::uint8_t>(v & 0xFFU);
}

inline std::uint16_t read_be16(const std::uint8_t* src) noexcept {
    return static_cast<std::uint16_t>(
        (static_cast<std::uint16_t>(src[0]) << 8U) |
        static_cast<std::uint16_t>(src[1]));
}

inline std::uint32_t read_be32(const std::uint8_t* src) noexcept {
    return (static_cast<std::uint32_t>(src[0]) << 24U) |
           (static_cast<std::uint32_t>(src[1]) << 16U) |
           (static_cast<std::uint32_t>(src[2]) << 8U)  |
           static_cast<std::uint32_t>(src[3]);
}

// Universal CTS Transport TLV Header: ['C','T','S','T' | type(2) | flags(2) | seq(4) | len(4)]
inline std::string encode_frame(
    CtsTlvType type,
    std::uint32_t seq_id,
    std::string_view payload,
    std::uint16_t flags = 0U)
{
    std::string out;
    out.resize(kHeaderBytes + payload.size());
    auto* hdr = reinterpret_cast<std::uint8_t*>(out.data());
    hdr[0] = static_cast<std::uint8_t>('C');
    hdr[1] = static_cast<std::uint8_t>('T');
    hdr[2] = static_cast<std::uint8_t>('S');
    hdr[3] = static_cast<std::uint8_t>('T');
    write_be16(hdr + 4, static_cast<std::uint16_t>(type));
    write_be16(hdr + 6, flags);
    write_be32(hdr + 8, seq_id);
    write_be32(hdr + 12, static_cast<std::uint32_t>(payload.size()));
    if (!payload.empty()) {
        std::memcpy(out.data() + kHeaderBytes, payload.data(), payload.size());
    }
    return out;
}

inline bool parse_all_frames(std::string_view raw, std::vector<DecodedCtsTlvFrame>& out_frames) {
    out_frames.clear();
    std::size_t offset = 0U;

    while (offset < raw.size()) {
        if (raw.size() - offset < kHeaderBytes) {
            return false;
        }
        const auto* hdr = reinterpret_cast<const std::uint8_t*>(raw.data() + offset);
        if (hdr[0] != 'C' || hdr[1] != 'T' || hdr[2] != 'S' || hdr[3] != 'T') {
            return false;
        }

        DecodedCtsTlvFrame f;
        f.type   = read_be16(hdr + 4);
        f.flags  = read_be16(hdr + 6);
        f.seq_id = read_be32(hdr + 8);
        const std::uint32_t plen = read_be32(hdr + 12);

        if (plen > kMaxPayloadBytes || (raw.size() - offset - kHeaderBytes) < plen) {
            return false;
        }

        if (plen > 0U) {
            f.payload.assign(raw.data() + offset + kHeaderBytes, plen);
        }
        out_frames.push_back(std::move(f));
        offset += kHeaderBytes + plen;
    }

    return !out_frames.empty();
}

} // namespace TlvWire

inline std::string generate_session_uuid_v4() {
    unsigned char b[16]{};
    randombytes_buf(b, sizeof(b));
    b[6] = static_cast<unsigned char>((b[6] & 0x0FU) | 0x40U);
    b[8] = static_cast<unsigned char>((b[8] & 0x3FU) | 0x80U);
    std::ostringstream oss;
    oss << std::hex << std::setfill('0');
    for (int i = 0; i < 16; ++i) {
        if (i == 4 || i == 6 || i == 8 || i == 10) oss << '-';
        oss << std::setw(2) << static_cast<unsigned int>(b[i]);
    }
    return oss.str();
}

class EndpointMuxBroker {
private:
    struct DeviceMuxQueue {
        std::string tenancy_id;
        std::mutex mtx;
        std::condition_variable cv;
        std::deque<std::string> outbound;
        std::uint32_t next_seq{1U};
        bool closed{false};
        std::chrono::steady_clock::time_point last_rx{std::chrono::steady_clock::now()};
    };

    struct BrokeredSession {
        std::string session_id;
        std::string target_device_id;
        std::string target_tenancy_id;
        std::string operator_username;
        std::string session_kind;

        std::mutex mtx;
        std::condition_variable state_cv;
        std::condition_variable inbox_cv;
        bool answered{false};
        bool accepted{false};
        bool closed{false};
        std::string transport_mode;
        std::string target_x25519_pub_b64;
        std::string target_vpn_ip;
        int target_direct_port{0};
        std::string reject_reason;
        std::deque<std::string> initiator_inbox;
    };

    struct PendingCommandReply {
        std::mutex mtx;
        std::condition_variable cv;
        bool completed{false};
        bool ok{false};
        std::string payload;
    };

    std::mutex registry_mtx_;
    std::unordered_map<std::string, std::shared_ptr<DeviceMuxQueue>> active_muxes_;
    std::unordered_map<std::string, std::shared_ptr<BrokeredSession>> sessions_;
    std::unordered_map<std::string, std::shared_ptr<PendingCommandReply>> pending_commands_;

    static std::int64_t now_unix_ms() noexcept {
        return std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::system_clock::now().time_since_epoch()).count();
    }

    std::shared_ptr<DeviceMuxQueue> find_live_mux(std::string_view device_id) {
        std::lock_guard<std::mutex> lk(registry_mtx_);
        auto it = active_muxes_.find(std::string(device_id));
        if (it == active_muxes_.end() || !it->second) {
            return nullptr;
        }
        return it->second;
    }

    bool enqueue_to_device(std::string_view device_id, CtsTlvType type, std::string_view payload) {
        auto q = find_live_mux(device_id);
        if (!q) return false;

        std::lock_guard<std::mutex> qlk(q->mtx);
        if (q->closed || q->outbound.size() >= 512U) {
            return false;
        }
        const std::uint32_t seq = q->next_seq++;
        q->outbound.push_back(TlvWire::encode_frame(type, seq, payload));
        q->cv.notify_one();
        return true;
    }

public:
    static EndpointMuxBroker& instance() {
        static EndpointMuxBroker broker;
        return broker;
    }

    bool is_device_mux_online(std::string_view device_id) {
        auto q = find_live_mux(device_id);
        if (!q) return false;
        std::lock_guard<std::mutex> qlk(q->mtx);
        if (q->closed) return false;
        return (std::chrono::steady_clock::now() - q->last_rx) < std::chrono::seconds(90);
    }

    bool push_app_command(
        std::string_view device_id,
        std::string_view source_app_id,
        std::string_view actor_username,
        std::string_view command_name,
        const nlohmann::json& args_json)
    {
        const nlohmann::json env = {
            {"app_id", std::string(source_app_id)},
            {"actor", std::string(actor_username)},
            {"command", std::string(command_name)},
            {"args", args_json},
            {"ts_ms", now_unix_ms()}
        };
        return enqueue_to_device(device_id, CtsTlvType::AppCommand, env.dump());
    }

    bool query_app_command_sync(
        std::string_view device_id,
        std::string_view source_app_id,
        std::string_view actor_username,
        std::string_view command_name,
        const nlohmann::json& args_json,
        int timeout_ms,
        std::string& out_raw_reply,
        std::string& out_error)
    {
        if (!is_device_mux_online(device_id)) {
            out_error = "Target endpoint has no active LIVE-TLV mux connection.";
            return false;
        }

        const std::string req_id = generate_session_uuid_v4();
        auto waiter = std::make_shared<PendingCommandReply>();
        {
            std::lock_guard<std::mutex> lk(registry_mtx_);
            pending_commands_[req_id] = waiter;
        }

        const nlohmann::json env = {
            {"req_id", req_id},
            {"app_id", std::string(source_app_id)},
            {"actor", std::string(actor_username)},
            {"command", std::string(command_name)},
            {"args", args_json},
            {"ts_ms", now_unix_ms()}
        };

        if (!enqueue_to_device(device_id, CtsTlvType::AppCommand, env.dump())) {
            std::lock_guard<std::mutex> lk(registry_mtx_);
            pending_commands_.erase(req_id);
            out_error = "Failed dispatching CTST AppCommand query to endpoint.";
            return false;
        }

        std::unique_lock<std::mutex> wlk(waiter->mtx);
        const bool finished = waiter->cv.wait_for(
            wlk, std::chrono::milliseconds(std::clamp(timeout_ms, 500, 15000)),
            [&]() { return waiter->completed; });
        wlk.unlock();

        {
            std::lock_guard<std::mutex> lk(registry_mtx_);
            pending_commands_.erase(req_id);
        }

        if (!finished) {
            out_error = "Timed out awaiting AppCommandReply from target endpoint.";
            return false;
        }
        if (!waiter->ok) {
            out_error = waiter->payload.empty() ? "Endpoint command returned failure." : waiter->payload;
            return false;
        }

        out_raw_reply = std::move(waiter->payload);
        return true;
    }

    void attach_downlink(
        const std::string& tenancy_id,
        const std::string& device_id,
        httplib::Response& res)
    {
        auto queue = std::make_shared<DeviceMuxQueue>();
        queue->tenancy_id = tenancy_id;

        const nlohmann::json hello = {
            {"proto", "cts_tlv_v1"},
            {"engine", std::string(kEngineName)},
            {"device_id", device_id},
            {"server_ms", now_unix_ms()}
        };
        queue->outbound.push_back(
            TlvWire::encode_frame(CtsTlvType::ServerHello, queue->next_seq++, hello.dump()));

        std::shared_ptr<DeviceMuxQueue> displaced;
        {
            std::lock_guard<std::mutex> lk(registry_mtx_);
            auto it = active_muxes_.find(device_id);
            if (it != active_muxes_.end()) {
                displaced = it->second;
            }
            active_muxes_[device_id] = queue;
        }

        if (displaced) {
            std::lock_guard<std::mutex> dlk(displaced->mtx);
            displaced->closed = true;
            displaced->cv.notify_all();
        }

        CTS_LOG_INFO("CTS-MUX", "Attached persistent CTST binary TLV downlink for device=" +
                                device_id + " (tenancy=" + tenancy_id + ")");

        res.set_header("Cache-Control", "no-store, no-cache, must-revalidate");
        res.set_header("X-Accel-Buffering", "no");
        res.set_chunked_content_provider(
            "application/octet-stream",
            [queue](std::size_t /*offset*/, httplib::DataSink& sink) -> bool {
                std::string next_frame;
                {
                    std::unique_lock<std::mutex> lk(queue->mtx);
                    if (queue->outbound.empty() && !queue->closed) {
                        queue->cv.wait_for(lk, std::chrono::seconds(10), [&]() {
                            return !queue->outbound.empty() || queue->closed;
                        });
                    }

                    if (queue->closed) {
                        sink.done();
                        return true;
                    }

                    if (!queue->outbound.empty()) {
                        next_frame = std::move(queue->outbound.front());
                        queue->outbound.pop_front();
                    } else {
                        const nlohmann::json ping = {{"ts_ms", now_unix_ms()}};
                        next_frame = TlvWire::encode_frame(
                            CtsTlvType::KeepalivePing, queue->next_seq++, ping.dump());
                    }
                }
                return sink.write(next_frame.data(), next_frame.size());
            },
            [this, queue, device_id](bool /*success*/) {
                {
                    std::lock_guard<std::mutex> qlk(queue->mtx);
                    queue->closed = true;
                }
                std::lock_guard<std::mutex> lk(registry_mtx_);
                auto it = active_muxes_.find(device_id);
                if (it != active_muxes_.end() && it->second == queue) {
                    active_muxes_.erase(it);
                    CTS_LOG_INFO("CTS-MUX", "Closed CTST binary TLV downlink for device=" + device_id);
                }
            }
        );
    }

    bool handle_uplink_payload(
        const std::string& device_id,
        std::string_view raw_body,
        std::size_t& out_processed_count)
    {
        out_processed_count = 0U;
        std::vector<DecodedCtsTlvFrame> frames;
        if (!TlvWire::parse_all_frames(raw_body, frames)) {
            return false;
        }

        if (auto q = find_live_mux(device_id)) {
            std::lock_guard<std::mutex> qlk(q->mtx);
            q->last_rx = std::chrono::steady_clock::now();
        }

        for (const auto& f : frames) {
            ++out_processed_count;
            const auto t = static_cast<CtsTlvType>(f.type);

            if (t == CtsTlvType::KeepalivePong) {
                continue;
            }

            if (t == CtsTlvType::AppCommandReply) {
                if (f.payload.size() >= 37U) {
                    const std::string req_id(f.payload.data(), 36U);
                    std::shared_ptr<PendingCommandReply> waiter;
                    {
                        std::lock_guard<std::mutex> lk(registry_mtx_);
                        auto it = pending_commands_.find(req_id);
                        if (it != pending_commands_.end()) waiter = it->second;
                    }
                    if (waiter) {
                        {
                            std::lock_guard<std::mutex> wlk(waiter->mtx);
                            waiter->completed = true;
                            waiter->ok = (static_cast<unsigned char>(f.payload[36]) == 1U);
                            waiter->payload.assign(f.payload.data() + 37U, f.payload.size() - 37U);
                        }
                        waiter->cv.notify_all();
                    }
                }
                continue;
            }

            if (t == CtsTlvType::SessionAccept || t == CtsTlvType::SessionReject) {
                const auto j = nlohmann::json::parse(f.payload, nullptr, false);
                if (!j.is_object()) continue;
                const std::string sid = j.value("session_id", "");

                std::shared_ptr<BrokeredSession> sess;
                {
                    std::lock_guard<std::mutex> lk(registry_mtx_);
                    auto it = sessions_.find(sid);
                    if (it != sessions_.end()) sess = it->second;
                }
                if (!sess || sess->target_device_id != device_id) {
                    continue;
                }

                {
                    std::lock_guard<std::mutex> slk(sess->mtx);
                    sess->answered            = true;
                    sess->accepted            = (t == CtsTlvType::SessionAccept);
                    sess->transport_mode      = j.value("transport_mode", "server_relay");
                    sess->target_x25519_pub_b64 = j.value("target_x25519_pub", "");
                    sess->target_vpn_ip       = j.value("target_vpn_ip", "");
                    sess->target_direct_port  = j.value("target_direct_port", 0);
                    sess->reject_reason       = j.value("reason", "");
                }
                sess->state_cv.notify_all();
                continue;
            }

            if (t == CtsTlvType::RelayCipher) {
                if (f.payload.size() <= 36U) continue;
                const std::string sid(f.payload.data(), 36U);
                if (!Validate::is_valid_uuid(sid)) continue;

                std::shared_ptr<BrokeredSession> sess;
                {
                    std::lock_guard<std::mutex> lk(registry_mtx_);
                    auto it = sessions_.find(sid);
                    if (it != sessions_.end()) sess = it->second;
                }
                if (!sess || sess->target_device_id != device_id) {
                    continue;
                }

                {
                    std::lock_guard<std::mutex> slk(sess->mtx);
                    if (!sess->closed && sess->initiator_inbox.size() < 256U) {
                        sess->initiator_inbox.emplace_back(f.payload.data() + 36U, f.payload.size() - 36U);
                    }
                }
                sess->inbox_cv.notify_one();
            }
        }
        return true;
    }

    bool open_session_and_await_accept(
        const std::string& session_id,
        const std::string& target_tenancy_id,
        const std::string& target_device_id,
        const std::string& operator_username,
        const std::string& session_kind,
        const std::string& operator_x25519_pub_b64,
        const std::string& operator_vpn_ip,
        int operator_direct_port,
        nlohmann::json& out_response,
        std::string& out_error)
    {
        if (!is_device_mux_online(target_device_id)) {
            out_error = "Target endpoint does not have an active LIVE-TLV mux connection to ZTE.";
            return false;
        }

        auto sess = std::make_shared<BrokeredSession>();
        sess->session_id        = session_id;
        sess->target_tenancy_id = target_tenancy_id;
        sess->target_device_id  = target_device_id;
        sess->operator_username = operator_username;
        sess->session_kind      = session_kind;

        {
            std::lock_guard<std::mutex> lk(registry_mtx_);
            sessions_[session_id] = sess;
        }

        const nlohmann::json offer = {
            {"session_id", session_id},
            {"session_kind", session_kind},
            {"operator_user", operator_username},
            {"operator_x25519_pub", operator_x25519_pub_b64},
            {"operator_vpn_ip", operator_vpn_ip},
            {"operator_direct_port", operator_direct_port}
        };

        if (!enqueue_to_device(target_device_id, CtsTlvType::SessionOffer, offer.dump())) {
            std::lock_guard<std::mutex> lk(registry_mtx_);
            sessions_.erase(session_id);
            out_error = "Failed dispatching CTST SessionOffer to target endpoint.";
            return false;
        }

        std::unique_lock<std::mutex> slk(sess->mtx);
        const bool ok = sess->state_cv.wait_for(slk, std::chrono::seconds(8), [&]() {
            return sess->answered || sess->closed;
        });

        if (!ok || !sess->accepted) {
            out_error = !ok
                ? "Timed out waiting for target endpoint E2EE X25519 SessionAccept."
                : ("Target endpoint rejected session: " + sess->reject_reason);
            slk.unlock();
            std::lock_guard<std::mutex> lk(registry_mtx_);
            sessions_.erase(session_id);
            return false;
        }

        out_response = {
            {"status", "accepted"},
            {"session_id", session_id},
            {"transport_mode", sess->transport_mode},
            {"target_x25519_pub", sess->target_x25519_pub_b64},
            {"target_vpn_ip", sess->target_vpn_ip},
            {"target_direct_port", sess->target_direct_port}
        };
        return true;
    }

    bool relay_initiator_ciphertext_and_await_reply(
        const std::string& operator_username,
        const std::string& session_id,
        std::string_view initiator_ciphertext,
        std::string& out_target_ciphertext,
        std::string& out_error)
    {
        std::shared_ptr<BrokeredSession> sess;
        {
            std::lock_guard<std::mutex> lk(registry_mtx_);
            auto it = sessions_.find(session_id);
            if (it != sessions_.end()) sess = it->second;
        }

        if (!sess || sess->operator_username != operator_username) {
            out_error = "Active E2EE session not found for authenticated caller.";
            return false;
        }

        if (!initiator_ciphertext.empty()) {
            std::string wire;
            wire.reserve(36U + initiator_ciphertext.size());
            wire.append(session_id);
            wire.append(initiator_ciphertext.data(), initiator_ciphertext.size());

            if (!enqueue_to_device(sess->target_device_id, CtsTlvType::RelayCipher, wire)) {
                out_error = "Target endpoint TLV stream disconnected during ciphertext relay.";
                return false;
            }
        }

        std::unique_lock<std::mutex> slk(sess->mtx);
        const bool got_reply = sess->inbox_cv.wait_for(slk, std::chrono::seconds(6), [&]() {
            return !sess->initiator_inbox.empty() || sess->closed;
        });

        if (!got_reply || sess->initiator_inbox.empty()) {
            out_error = "Timed out awaiting E2EE ciphertext reply from target endpoint.";
            return false;
        }

        out_target_ciphertext = std::move(sess->initiator_inbox.front());
        sess->initiator_inbox.pop_front();
        return true;
    }

    bool close_session(
        const std::string& operator_username,
        const std::string& session_id,
        std::string& out_target_device_id)
    {
        std::shared_ptr<BrokeredSession> sess;
        {
            std::lock_guard<std::mutex> lk(registry_mtx_);
            auto it = sessions_.find(session_id);
            if (it != sessions_.end() && it->second->operator_username == operator_username) {
                sess = it->second;
                sessions_.erase(it);
            }
        }
        if (!sess) return false;

        {
            std::lock_guard<std::mutex> slk(sess->mtx);
            sess->closed = true;
        }
        sess->state_cv.notify_all();
        sess->inbox_cv.notify_all();

        out_target_device_id = sess->target_device_id;
        const nlohmann::json close_msg = {{"session_id", session_id}};
        (void)enqueue_to_device(sess->target_device_id, CtsTlvType::SessionClose, close_msg.dump());
        return true;
    }
};

} // namespace Endpoints
} // namespace CTS