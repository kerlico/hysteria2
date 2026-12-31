#pragma once

#include "hy2.hpp"

#include <lsxpack_header.h>

#include <cstring>
#include <string_view>
#include <sys/socket.h>

namespace kerlico::hy2_internal {

inline constexpr size_t kMaxConnOutDatagrams = 512;
inline constexpr size_t kMaxTargetQueuedUdpPkts = 128;
inline constexpr int64_t kUdpTargetIdleTimeoutMs = 300'000;

inline constexpr uint64_t kTokWakePipe = 1;
inline constexpr uint64_t kTokQuicUdp = 2;

// Both roles share flow control and packet sizing. Client-only keepalive and
// handshake timeouts are set by the landing after these defaults.
void init_engine_settings(lsquic_engine_settings& settings, unsigned flags, int family,
                          bool salamander, Hy2Congestion congestion, Hy2LossMode loss_mode);

void set_nosigpipe(int fd);
void set_udp_socket_buffers(int fd);
bool parse_sockaddr(const std::string& address, uint16_t port, sockaddr_storage& out,
                    socklen_t& out_len, int& out_family);
bool parse_hysteria_udp_header(std::string_view val) noexcept;

struct DecodedHttpHeaders {
    std::string method;
    std::string path;
    std::string authority;
    std::string status;
    std::string hysteria_auth;
    std::string hysteria_udp;
    std::string hysteria_cc_rx;
};

inline constexpr size_t kInitHeaderDecodeCap = 16 * 1024;

struct HeaderSet {
    struct lsxpack_header xhdr{};
    AlignedRawBuf decode_buf{kInitHeaderDecodeCap};
    size_t decode_cap{kInitHeaderDecodeCap};
    size_t decode_off{0};
    DecodedHttpHeaders headers;
};

void hsi_discard(void* set_p);

extern const lsquic_hset_if kHy2HsetIf;
inline const unsigned char kH3Alpn[] = "\x02h3";
int select_alpn_h3(SSL*, const unsigned char** out, unsigned char* outlen,
                   const unsigned char* in, unsigned int inlen, void*);

// view() borrows both the header array and the packed name/value storage.
// Keep this object alive and stationary until lsquic consumes the view.
struct PackedHttpHeaders {
    char buf[4096];
    size_t off{0};
    SmallVec<struct lsxpack_header, 8> items;

    bool add(const char* name, std::string_view value) {
        const size_t nlen = std::strlen(name);
        const size_t vlen = value.size();
        if (off + nlen + vlen > sizeof(buf)) return false;
        std::memcpy(buf + off, name, nlen);
        if (vlen > 0) std::memcpy(buf + off + nlen, value.data(), vlen);
        struct lsxpack_header h{};
        lsxpack_header_set_offset2(&h, buf + off, 0, nlen, nlen, vlen);
        items.push_back(h);
        off += nlen + vlen;
        return true;
    }

    struct lsquic_http_headers view() {
        struct lsquic_http_headers out{};
        out.count = static_cast<int>(items.size());
        out.headers = items.data();
        return out;
    }
};

}  // namespace kerlico::hy2_internal
