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

#include "../../core/domain.hpp"
#include "../../dns/dns.hpp"
#include "../../outbound/outbound.hpp"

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

class Hy2Inbound {
public:
    Hy2Inbound(std::string tag, Outbound& outbound, Stats& stats);
    ~Hy2Inbound();

    void set_obfs_password(std::string obfs_password);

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
};

LandFn make_hy2_landing(Hy2LandingConfig config);

namespace hy2_internal {

struct PendingOutDatagram {
    uint32_t session_id{};
    std::string address;
    std::vector<uint8_t> payload;
};

void apply_hy2_plpmtu_settings(struct lsquic_engine_settings& settings, int family,
                               bool salamander_enabled);

ssize_t hy2_write_next_datagram(lsquic_conn_t* c, void* buf, size_t sz,
                                std::deque<PendingOutDatagram>& dg_pending,
                                std::deque<std::vector<uint8_t>>& dg_wire_frames,
                                uint16_t& next_packet_id);

}  // namespace hy2_internal

}  // namespace kerlico
