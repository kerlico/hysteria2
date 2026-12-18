#pragma once

/// Hysteria 2 inbound, following the official spec (HyNetworks/hysteria
/// PROTOCOL.md): QUIC + unreliable datagrams, HTTP/3 masquerading with the
/// /auth POST (Hysteria-Auth/CC-RX/Padding headers, status 233), TCPRequest
/// 0x401 framing on bidirectional streams, UDPMessage datagrams with
/// session/packet/fragment fields.
///
/// The engine runs an HTTP/3 server on lsquic; /auth authenticates, other
/// paths get a generic 200 response (masquerade).

#include "../../core/domain.hpp"
#include "../../outbound/outbound.hpp"

#include <lsquic.h>
#include <openssl/ssl.h>

#include <atomic>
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

    bool listen(const std::string& address, uint16_t port, const std::string& cert_pem,
                const std::string& key_pem, bool allow_udp = true);
    bool add_user(const Hy2Account& account);
    bool remove_user(const std::string& email);

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

}  // namespace kerlico
