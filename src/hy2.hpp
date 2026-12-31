#pragma once

/// Hysteria 2 inbound + landing client dialer (`make_hy2_landing`), following
/// the official spec (apernet/hysteria PROTOCOL.md):
///   - QUIC v1 + TLS 1.3 (ALPN `h3`) + RFC 9221 unreliable datagrams
///   - Optional Salamander BLAKE2b-256 UDP obfuscation
///   - HTTP/3 POST https://hysteria/auth (Hysteria-Auth / Hysteria-CC-RX /
///     Hysteria-Padding, response status 233 + Hysteria-UDP)
///   - Raw QUIC bidirectional streams carrying TCPRequest (0x401) and
///     TCPResponse (0x00/0x01 sent from `report_connect(ok)`)
///   - UDPMessage QUIC datagrams with session_id / packet_id / fragment
///     slicing and reassembly
///   - Multi-instance safe (no global engine state) and IPv4 + IPv6
///     (`IPV6_V6ONLY=1`) capable.

#include "kerlico/core/domain.hpp"
#include "kerlico/core/fast_containers.hpp"
#include "kerlico/dns/dns.hpp"
#include "kerlico/outbound/outbound.hpp"

#include <lsquic.h>
#include <openssl/ssl.h>

#include <atomic>
#include <cstdint>
#include <deque>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

namespace kerlico {

struct Hy2Account {
    std::string email;
    std::string password;  // the Hysteria-Auth credential
};

enum class Hy2Congestion : uint8_t {
    Bbr3 = 0,   // default: user-space BBRv3 (LSQUIC_CC_BBR3)
    Bbr = 1,    // user-space BBRv1 (LSQUIC_CC_BBR)
    Cubic = 2,  // user-space CUBIC (LSQUIC_CC_CUBIC)
};

enum class Hy2LossMode : uint8_t {
    Regular = 0,  // LSQUIC_BBR3_LOSS_REGULAR
    Medium = 1,   // LSQUIC_BBR3_LOSS_MEDIUM (default for lossy cross-border links)
    High = 2,     // LSQUIC_BBR3_LOSS_HIGH
};

class Hy2Inbound {
public:
    Hy2Inbound(std::string tag, Outbound& outbound, Stats& stats);
    ~Hy2Inbound();

    void set_obfs_password(std::string obfs_password);
    void set_congestion(Hy2Congestion cc, Hy2LossMode loss_mode = Hy2LossMode::Medium);

    // A failed bind or launch can be retried. An active listener rejects
    // a second call without changing its socket or UDP policy.
    bool listen(const std::string& address, uint16_t port, const std::string& cert_pem,
                const std::string& key_pem, bool allow_udp = true);
    bool add_user(const Hy2Account& account);
    bool remove_user(const std::string& email);

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

struct Hy2LandingConfig {
    std::string address;
    uint16_t port{};
    std::string password;       // Hysteria-Auth credential
    std::string server_name;    // TLS SNI (defaults to address)
    bool insecure{false};       // skip cert verification when true
    std::string ca_pem;         // optional custom CA PEM
    std::string obfs_password;  // optional Salamander UDP obfs password (empty = none)
    std::shared_ptr<DnsResolver> dns;
    Hy2Congestion congestion{Hy2Congestion::Bbr3};
    Hy2LossMode loss_mode{Hy2LossMode::Medium};
};

LandFn make_hy2_landing(Hy2LandingConfig config);

namespace hy2_internal {

// Engine-thread only. Workers capture the numeric handle, never a context
// address that an allocator can hand to a different connection after close.
template<class Context>
class ConnectionTable {
public:
    uint64_t insert(Context* ctx) {
        const auto id = ++next_id_;
        live_.insert_or_assign(id, ctx);
        return id;
    }
    void erase(uint64_t id) { live_.erase(id); }
    Context* find(uint64_t id) const {
        auto* p = live_.find(id);
        return p ? *p : nullptr;
    }
    template<class Fn>
    void for_each(Fn&& fn) const {
        live_.for_each(std::forward<Fn>(fn));
    }

private:
    uint64_t next_id_{};
    FlatHashMap<uint64_t, Context*> live_;
};

struct PendingOutDatagram {
    uint32_t session_id{};
    std::string address;
    std::vector<uint8_t> payload;
};

// The engine owns one packet across callbacks. Freeze the split at the first
// successful write, even if lsquic offers different budgets later.
struct ActiveDatagram {
    PendingOutDatagram packet;
    size_t header_size{};
    size_t chunk{};
    uint16_t packet_id{};
    uint8_t index{};
    uint8_t count{};

    bool empty() const { return count == 0; }
    size_t frame_size() const;
};

void apply_hy2_plpmtu_settings(struct lsquic_engine_settings& settings, int family,
                               bool salamander_enabled);

void apply_hy2_congestion_settings(struct lsquic_engine_settings& settings, Hy2Congestion cc,
                                   Hy2LossMode loss_mode);

ssize_t hy2_write_next_datagram(lsquic_conn_t* c, void* buf, size_t sz,
                                std::deque<PendingOutDatagram>& dg_pending,
                                ActiveDatagram& active,
                                uint16_t& next_packet_id);

}  // namespace hy2_internal

}  // namespace kerlico
