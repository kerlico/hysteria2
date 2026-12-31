#include "hy2.hpp"
#include "hy2_io.hpp"
#include "lsquic_raw.h"

#include <lsquic.h>
#include <lsxpack_header.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/rand.h>
#include <openssl/x509.h>
#include <openssl/x509_vfy.h>

#include <algorithm>
#include <arpa/inet.h>
#include <array>
#include <atomic>
#include <cctype>
#include <cerrno>
#include <chrono>
#include <condition_variable>
#include <cstring>
#include <deque>
#include <fcntl.h>
#include <functional>
#include <memory>
#include <mutex>
#include <netinet/in.h>
#include <optional>
#include <poll.h>
#include <string_view>
#include <sys/socket.h>
#include <sys/uio.h>
#include <thread>
#include <unistd.h>
#include <vector>

namespace kerlico {

namespace {

constexpr uint64_t kTcpRequestId = 0x401;
constexpr size_t kMaxAddressLen = hy2_io::kMaxAddressLen;
constexpr size_t kMaxMessageLen = 2048;
constexpr size_t kMaxPaddingLen = 4096;
constexpr size_t kMaxUdpPayload = hy2_io::kMaxUdpPayload;
constexpr size_t kMaxPartialPackets = 128;
constexpr size_t kMaxPartialBytes = 1024 * 1024;
constexpr size_t kMaxStreamBacklog = 256 * 1024;
constexpr size_t kMaxUdpTargetsPerConn = 256;
constexpr size_t kMaxConnOutDatagrams = 512;
constexpr size_t kMaxTargetQueuedUdpPkts = 128;
constexpr size_t kMaxTargetQueuedUdpBytes = 256 * 1024;
constexpr uint16_t kSalamanderOverhead = 8;
constexpr uint16_t kHy2BasePlpmtuV4 = 1200;
constexpr uint16_t kHy2BasePlpmtuV6 = 1232;
constexpr uint16_t kHy2MaxPlpmtuV4 = 1472;
constexpr uint16_t kHy2MaxPlpmtuV6 = 1452;

// Initial QUIC flow-control windows stay compact (512 KiB stream / 2 MiB conn)
// so idle or slow-reader streams consume minimal RSS, while lsquic's built-in
// BDP auto-tuner (`lsquic_sfcw.c` / `lsquic_cfcw.c`) expands actively-draining
// high-BDP WAN flows up to 8 MiB per stream and 20 MiB per connection.
constexpr unsigned kHy2InitStreamWindow = 512 * 1024;
constexpr unsigned kHy2InitConnWindow = 2 * 1024 * 1024;
constexpr unsigned kHy2MaxStreamWindow = 8 * 1024 * 1024;
constexpr unsigned kHy2MaxConnWindow = 20 * 1024 * 1024;

constexpr int64_t kFragmentTtlMs = 5'000;
constexpr auto kHandshakeTimeout = std::chrono::seconds(6);
constexpr unsigned kHy2QuicIdleTimeoutSec = 300;
constexpr int64_t kUdpTargetIdleTimeoutMs = 300'000;

constexpr uint64_t kTokWakePipe = 1;
constexpr uint64_t kTokQuicUdp = 2;
constexpr uint64_t kFirstAdoptedToken = 3;

void apply_hy2_plpmtu_settings(struct lsquic_engine_settings& settings,
                               int family, bool salamander_enabled) {
    hy2_internal::apply_hy2_plpmtu_settings(settings, family, salamander_enabled);
}

void ensure_lsquic_global_init() {
    static std::once_flag once;
    std::call_once(once, []() {
        lsquic_global_init(LSQUIC_GLOBAL_CLIENT | LSQUIC_GLOBAL_SERVER);
    });
}

void set_nosigpipe(int fd) {
#ifdef SO_NOSIGPIPE
    int one = 1;
    ::setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
#else
    (void)fd;
#endif
}

void set_udp_socket_buffers(int fd) {
    for (int sz : {4 * 1024 * 1024, 2 * 1024 * 1024, 1 * 1024 * 1024}) {
        if (::setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &sz, sizeof(sz)) == 0) break;
    }
    for (int sz : {4 * 1024 * 1024, 2 * 1024 * 1024, 1 * 1024 * 1024}) {
        if (::setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &sz, sizeof(sz)) == 0) break;
    }
}

std::string strip_brackets(const std::string& host) {
    if (host.size() >= 2 && host.front() == '[' && host.back() == ']') {
        return host.substr(1, host.size() - 2);
    }
    return host;
}

bool ascii_ieq(std::string_view a, std::string_view b) noexcept {
    if (a.size() != b.size()) return false;
    for (size_t i = 0; i < a.size(); ++i) {
        unsigned char ca = static_cast<unsigned char>(a[i]);
        unsigned char cb = static_cast<unsigned char>(b[i]);
        if (ca >= 'A' && ca <= 'Z') ca = static_cast<unsigned char>(ca - 'A' + 'a');
        if (cb >= 'A' && cb <= 'Z') cb = static_cast<unsigned char>(cb - 'A' + 'a');
        if (ca != cb) return false;
    }
    return true;
}

bool constant_time_eq(std::string_view a, std::string_view b) noexcept {
    if (a.size() != b.size()) return false;
    return CRYPTO_memcmp(a.data(), b.data(), a.size()) == 0;
}

bool parse_sockaddr(const std::string& address, uint16_t port, sockaddr_storage& out,
                    socklen_t& out_len, int& out_family) {
    std::memset(&out, 0, sizeof(out));
    std::string clean = strip_brackets(address);
    in_addr v4{};
    if (::inet_pton(AF_INET, clean.c_str(), &v4) == 1) {
        auto* sin = reinterpret_cast<sockaddr_in*>(&out);
        sin->sin_family = AF_INET;
        sin->sin_port = htons(port);
        sin->sin_addr = v4;
        out_len = sizeof(sockaddr_in);
        out_family = AF_INET;
        return true;
    }
    in6_addr v6{};
    if (::inet_pton(AF_INET6, clean.c_str(), &v6) == 1) {
        auto* sin6 = reinterpret_cast<sockaddr_in6*>(&out);
        sin6->sin6_family = AF_INET6;
        sin6->sin6_port = htons(port);
        sin6->sin6_addr = v6;
        out_len = sizeof(sockaddr_in6);
        out_family = AF_INET6;
        return true;
    }
    return false;
}

void write_varint(std::vector<uint8_t>& out, uint64_t value) {
    uint8_t tmp[8];
    const size_t n = hy2_io::write_quic_varint_to(tmp, value);
    out.insert(out.end(), tmp, tmp + n);
}

bool split_hy2_address(std::string_view address, std::string& out_host,
                       uint16_t& out_port) {
    std::string_view host_sv;
    if (!hy2_io::split_hy2_address_sv(address, host_sv, out_port)) return false;
    out_host.assign(host_sv.data(), host_sv.size());
    return true;
}

std::optional<std::string> format_hy2_address(const std::string& host, uint16_t port) {
    if (host.empty() || port == 0) return std::nullopt;
    std::string clean = strip_brackets(host);
    std::string formatted = (clean.find(':') != std::string::npos)
                                ? ("[" + clean + "]:" + std::to_string(port))
                                : (clean + ":" + std::to_string(port));
    std::string_view check_h;
    uint16_t check_p = 0;
    if (!hy2_io::split_hy2_address_sv(formatted, check_h, check_p)) return std::nullopt;
    return formatted;
}

std::string random_ascii_padding(size_t min_len, size_t max_len) {
    static constexpr char kAlphabet[] =
        "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    constexpr size_t kAlphaLen = sizeof(kAlphabet) - 1;
    uint16_t r = 0;
    hy2_io::fast_random_bytes(reinterpret_cast<uint8_t*>(&r), sizeof(r));
    const size_t span = (max_len > min_len) ? (max_len - min_len + 1) : 1;
    const size_t len = min_len + (static_cast<size_t>(r) % span);
    uint8_t stack_raw[512];
    AlignedRawBuf heap_raw;
    uint8_t* raw = stack_raw;
    if (len > sizeof(stack_raw)) {
        heap_raw.ensure_capacity(len);
        raw = heap_raw.data();
    }
    if (len > 0) hy2_io::fast_random_bytes(raw, len);
    std::string out(len, 'a');
    for (size_t i = 0; i < len; ++i) {
        out[i] = kAlphabet[raw[i] % kAlphaLen];
    }
    return out;
}

// --- Hysteria 2 TCPRequest (0x401) & TCPResponse framing ---

std::optional<std::vector<uint8_t>> encode_tcp_request(const std::string& host,
                                                       uint16_t port) {
    auto addr = format_hy2_address(host, port);
    if (!addr.has_value()) return std::nullopt;
    std::string pad = random_ascii_padding(64, 256);
    std::vector<uint8_t> out;
    out.reserve(4 + addr->size() + pad.size() + 4);
    write_varint(out, kTcpRequestId);
    write_varint(out, addr->size());
    out.insert(out.end(), addr->begin(), addr->end());
    write_varint(out, pad.size());
    out.insert(out.end(), pad.begin(), pad.end());
    return out;
}

std::vector<uint8_t> encode_tcp_response(bool ok, std::string_view message) {
    const std::string_view msg = message.substr(0, std::min(message.size(), kMaxMessageLen));
    std::string pad = random_ascii_padding(64, 256);
    std::vector<uint8_t> out;
    out.reserve(1 + 4 + msg.size() + 4 + pad.size());
    out.push_back(ok ? 0x00 : 0x01);
    write_varint(out, msg.size());
    out.insert(out.end(), msg.begin(), msg.end());
    write_varint(out, pad.size());
    out.insert(out.end(), pad.begin(), pad.end());
    return out;
}

enum class FrameParse { NeedMore, Invalid, UnknownStreamType, Ok };

FrameParse try_parse_tcp_request(const uint8_t* data, size_t len,
                                 std::string& out_host, uint16_t& out_port,
                                 size_t& out_consumed) {
    size_t at = 0;
    uint64_t id = 0;
    if (!hy2_io::read_quic_varint(data, len, at, id)) return FrameParse::NeedMore;
    if (id != kTcpRequestId) return FrameParse::UnknownStreamType;

    uint64_t addr_len = 0;
    if (!hy2_io::read_quic_varint(data, len, at, addr_len)) return FrameParse::NeedMore;
    if (addr_len == 0 || addr_len > kMaxAddressLen) return FrameParse::Invalid;
    if (len < at + addr_len) return FrameParse::NeedMore;
    const std::string_view addr_sv(reinterpret_cast<const char*>(data + at),
                                   static_cast<size_t>(addr_len));
    at += static_cast<size_t>(addr_len);

    uint64_t pad_len = 0;
    if (!hy2_io::read_quic_varint(data, len, at, pad_len)) return FrameParse::NeedMore;
    if (pad_len > kMaxPaddingLen) return FrameParse::Invalid;
    if (len < at + pad_len) return FrameParse::NeedMore;
    at += static_cast<size_t>(pad_len);

    if (!split_hy2_address(addr_sv, out_host, out_port)) return FrameParse::Invalid;
    out_consumed = at;
    return FrameParse::Ok;
}

FrameParse try_parse_tcp_response(const uint8_t* data, size_t len, bool& out_ok,
                                  size_t& out_consumed) {
    if (len == 0) return FrameParse::NeedMore;
    const uint8_t status = data[0];
    size_t at = 1;

    uint64_t msg_len = 0;
    if (!hy2_io::read_quic_varint(data, len, at, msg_len)) return FrameParse::NeedMore;
    if (msg_len > kMaxMessageLen) return FrameParse::Invalid;
    if (len < at + msg_len) return FrameParse::NeedMore;
    at += static_cast<size_t>(msg_len);

    uint64_t pad_len = 0;
    if (!hy2_io::read_quic_varint(data, len, at, pad_len)) return FrameParse::NeedMore;
    if (pad_len > kMaxPaddingLen) return FrameParse::Invalid;
    if (len < at + pad_len) return FrameParse::NeedMore;
    at += static_cast<size_t>(pad_len);

    out_ok = (status == 0x00);
    out_consumed = at;
    return FrameParse::Ok;
}

// --- Fragment Reassembler (only invoked when `frag_count > 1`) ---

struct ReassembledDatagram {
    uint32_t session_id{};
    std::string address;
    std::string host;
    uint16_t port{};
    AlignedRawBuf payload;
    size_t payload_len{};
};

class Hy2UdpReassembler {
public:
    std::optional<ReassembledDatagram> push_fragment(
        const hy2_io::Hy2UdpFrameSpan& piece, std::string_view host_sv,
        uint16_t port, int64_t now_ms) {
        if (!partial_.empty()) {
            partial_.erase_if([&](const uint64_t&, Partial& entry) {
                if (now_ms - entry.started_ms >= kFragmentTtlMs) {
                    total_bytes_ -= entry.bytes;
                    return true;
                }
                return false;
            });
        }

        const uint64_t key = (static_cast<uint64_t>(piece.session_id) << 16) |
                             static_cast<uint64_t>(piece.packet_id);
        Partial* entry = partial_.find(key);
        if (!entry) {
            if (partial_.size() >= kMaxPartialPackets) return std::nullopt;
            Partial fresh;
            fresh.started_ms = now_ms;
            fresh.address.assign(piece.address.data(), piece.address.size());
            fresh.host.assign(host_sv.data(), host_sv.size());
            fresh.port = port;
            fresh.parts.resize(piece.frag_count);
            fresh.part_lens.assign(piece.frag_count, 0);
            fresh.present.assign(piece.frag_count, 0);
            fresh.pending = piece.frag_count;
            entry = &partial_.insert_or_assign(key, std::move(fresh));
        }

        if (entry->address != piece.address ||
            entry->parts.size() != piece.frag_count) {
            return std::nullopt;
        }
        if (entry->present[piece.frag_id]) return std::nullopt;

        if (entry->bytes + piece.payload_len > kMaxUdpPayload ||
            total_bytes_ + piece.payload_len > kMaxPartialBytes) {
            total_bytes_ -= entry->bytes;
            partial_.erase(key);
            return std::nullopt;
        }

        if (piece.payload_len > 0) {
            entry->parts[piece.frag_id].ensure_capacity(piece.payload_len);
            std::memcpy(entry->parts[piece.frag_id].data(), piece.payload,
                        piece.payload_len);
        }
        entry->part_lens[piece.frag_id] = piece.payload_len;
        entry->present[piece.frag_id] = 1;
        entry->bytes += piece.payload_len;
        total_bytes_ += piece.payload_len;
        entry->pending -= 1;
        if (entry->pending != 0) return std::nullopt;

        ReassembledDatagram out;
        out.session_id = piece.session_id;
        out.address = std::move(entry->address);
        out.host = std::move(entry->host);
        out.port = entry->port;
        out.payload_len = entry->bytes;
        if (out.payload_len > 0) {
            out.payload.ensure_capacity(out.payload_len);
            size_t off = 0;
            for (size_t i = 0; i < entry->parts.size(); ++i) {
                const size_t plen = entry->part_lens[i];
                if (plen > 0) {
                    std::memcpy(out.payload.data() + off, entry->parts[i].data(), plen);
                    off += plen;
                }
            }
        }
        total_bytes_ -= entry->bytes;
        partial_.erase(key);
        return out;
    }

private:
    struct Partial {
        int64_t started_ms{0};
        std::string address;
        std::string host;
        uint16_t port{};
        std::vector<AlignedRawBuf> parts;
        std::vector<size_t> part_lens;
        std::vector<uint8_t> present;
        size_t pending{};
        size_t bytes{};
    };

    FlatHashMap<uint64_t, Partial> partial_;
    size_t total_bytes_{0};
};

// --- Pooled Outgoing QUIC Datagram Writer (Fast single-frag + multi-frag) ---

struct ActiveSlabFragmenter {
    hy2_io::DatagramSlab* slab{nullptr};
    size_t header_size{0};
    size_t chunk{0};
    uint16_t packet_id{0};
    uint8_t index{0};
    uint8_t count{0};

    bool empty() const noexcept { return count == 0 || slab == nullptr; }

    size_t frame_size() const noexcept {
        if (empty()) return 0;
        const size_t rem = static_cast<size_t>(slab->payload_len) -
                           static_cast<size_t>(index) * chunk;
        return header_size + std::min(chunk, rem);
    }

    void reset(hy2_io::DatagramSlabPool& pool) noexcept {
        if (slab) {
            pool.release(slab);
            slab = nullptr;
        }
        header_size = 0;
        chunk = 0;
        packet_id = 0;
        index = 0;
        count = 0;
    }
};

inline size_t desired_slab_frame_size(const hy2_io::DatagramSlab* s) noexcept {
    constexpr size_t kMaxFrame = hy2_io::kMaxSingleDgFrame;
    if (!s->is_jumbo && s->inline_frame_len > 0) [[likely]] {
        return s->inline_frame_len;
    }
    const size_t header = s->is_jumbo ? s->route_keepalive->hdr_len
                                      : static_cast<size_t>(s->hdr_offset);
    const size_t size = s->payload_len;
    const size_t minimum = header + std::max<size_t>(1, (size + 254) / 255);
    if (size > kMaxUdpPayload || minimum > kMaxFrame) return 0;
    return std::min(kMaxFrame, header + size);
}

inline void sync_conn_datagram_want(lsquic_conn_t* c,
                                    const std::deque<hy2_io::DatagramSlab*>& queue,
                                    const ActiveSlabFragmenter& active) noexcept {
    if (!c) return;
    size_t want_min = 0;
    if (!active.empty()) {
        want_min = active.frame_size();
    } else if (!queue.empty()) {
        want_min = desired_slab_frame_size(queue.front());
    }
    if (want_min == 0 || lsquic_conn_set_min_datagram_size(c, want_min) != 0) {
        (void)lsquic_conn_set_min_datagram_size(c, 0);
    }
    lsquic_conn_want_datagram_write(c, !active.empty() || !queue.empty());
}

ssize_t write_next_pooled_datagram(lsquic_conn_t* c, void* buf, size_t sz,
                                   std::deque<hy2_io::DatagramSlab*>& queue,
                                   ActiveSlabFragmenter& active,
                                   uint16_t& next_packet_id,
                                   hy2_io::DatagramSlabPool& pool) noexcept {
    constexpr size_t kMaxFrame = hy2_io::kMaxSingleDgFrame;

    // Fast path: single-fragment pre-encoded `[hdr + payload]` slab fits right in `sz`!
    if (active.empty() && !queue.empty()) {
        hy2_io::DatagramSlab* front = queue.front();
        if (!front->is_jumbo && front->inline_frame_len > 0 &&
            front->inline_frame_len <= sz) [[likely]] {
            const size_t flen = front->inline_frame_len;
            std::memcpy(buf, front->inline_buf, flen);
            queue.pop_front();
            pool.release(front);
            sync_conn_datagram_want(c, queue, active);
            return static_cast<ssize_t>(flen);
        }
    }

    while (active.empty() && !queue.empty()) {
        hy2_io::DatagramSlab* front = queue.front();
        const size_t header = front->is_jumbo ? front->route_keepalive->hdr_len
                                              : static_cast<size_t>(front->hdr_offset);
        const size_t size = front->payload_len;
        const size_t minimum = header + std::max<size_t>(1, (size + 254) / 255);
        if (size > kMaxUdpPayload || minimum > kMaxFrame) {
            queue.pop_front();
            pool.release(front);
            continue;
        }
        const size_t desired = std::min(kMaxFrame, header + size);
        if (c && sz < desired && lsquic_conn_set_min_datagram_size(c, desired) == 0) {
            lsquic_conn_want_datagram_write(c, 1);
            return -1;
        }
        const size_t viable = std::max(minimum, std::min<size_t>(128, header + size));
        if (sz < viable) {
            if (c && lsquic_conn_set_min_datagram_size(c, viable) != 0) {
                queue.pop_front();
                pool.release(front);
                continue;
            }
            if (c) lsquic_conn_want_datagram_write(c, 1);
            return -1;
        }

        const size_t chunk = std::min(sz, kMaxFrame) - header;
        const size_t count = (size == 0) ? 1 : ((size + chunk - 1) / chunk);
        queue.pop_front();
        active.slab = front;
        active.header_size = header;
        active.chunk = chunk;
        active.packet_id = (count == 1) ? 0 : next_packet_id;
        active.index = 0;
        active.count = static_cast<uint8_t>(count);
        if (++next_packet_id == 0) next_packet_id = 1;
    }

    const size_t len = active.frame_size();
    if (len > sz) {
        if (!c) return -1;
        if (lsquic_conn_set_min_datagram_size(c, len) == 0) {
            lsquic_conn_want_datagram_write(c, 1);
            return -1;
        }
    } else if (len > 0) {
        auto* out = static_cast<uint8_t*>(buf);
        const hy2_io::DatagramSlab* s = active.slab;
        const uint8_t* hdr_src = s->is_jumbo ? s->route_keepalive->hdr_buf.data()
                                             : s->inline_buf;
        std::memcpy(out, hdr_src, active.header_size);
        const uint16_t pid = htons(active.packet_id);
        std::memcpy(out + 4, &pid, sizeof(pid));
        out[6] = active.index;
        out[7] = active.count;

        const uint8_t* payload_src = s->is_jumbo ? s->jumbo_payload.data()
                                                 : (s->inline_buf + s->hdr_offset);
        if (len > active.header_size) {
            std::memcpy(out + active.header_size,
                        payload_src + static_cast<size_t>(active.index) * active.chunk,
                        len - active.header_size);
        }
    }
    if (len > 0 && ++active.index == active.count) {
        active.reset(pool);
    }
    sync_conn_datagram_want(c, queue, active);
    return (len > 0 && len <= sz) ? static_cast<ssize_t>(len) : -1;
}

void fill_slab_from_payload(hy2_io::DatagramSlab* slab,
                            const std::shared_ptr<const hy2_io::PreencodedUdpRoute>& route,
                            const uint8_t* data, size_t len) {
    const size_t hdr_len = route->hdr_len;
    slab->session_id = route->session_id;
    slab->payload_len = static_cast<uint32_t>(len);
    if (hdr_len + len <= hy2_io::DatagramSlab::kInlineCap) [[likely]] {
        std::memcpy(slab->inline_buf, route->hdr_buf.data(), hdr_len);
        if (len > 0) {
            std::memcpy(slab->inline_buf + hdr_len, data, len);
        }
        slab->hdr_offset = static_cast<uint16_t>(hdr_len);
        slab->inline_frame_len =
            (hdr_len + len <= hy2_io::kMaxSingleDgFrame)
                ? static_cast<uint16_t>(hdr_len + len)
                : 0;
        slab->is_jumbo = false;
        slab->route_keepalive.reset();
    } else {
        slab->jumbo_payload.ensure_capacity(len);
        std::memcpy(slab->jumbo_payload.data(), data, len);
        slab->hdr_offset = 0;
        slab->inline_frame_len = 0;
        slab->is_jumbo = true;
        slab->route_keepalive = route;
    }
}

// --- HTTP/3 HeaderSet decoding for both server and client ---

struct DecodedHttpHeaders {
    std::string method;
    std::string path;
    std::string authority;
    std::string status;
    std::string hysteria_auth;
    std::string hysteria_udp;
    std::string hysteria_cc_rx;
};

constexpr size_t kInitHeaderDecodeCap = 16 * 1024;
constexpr size_t kMaxHeaderDecodeCap = LSXPACK_MAX_STRLEN;

struct HeaderSet {
    struct lsxpack_header xhdr{};
    AlignedRawBuf decode_buf{kInitHeaderDecodeCap};
    size_t decode_cap{kInitHeaderDecodeCap};
    size_t decode_off{0};
    DecodedHttpHeaders headers;
};

void* hsi_create(void* /*hsi_ctx*/, lsquic_stream_t* /*stream*/, int /*push*/) {
    return new HeaderSet();
}

struct lsxpack_header* hsi_prepare(void* set_p, struct lsxpack_header* hdr,
                                   size_t space) {
    auto* set = static_cast<HeaderSet*>(set_p);
    if (!set || space > kMaxHeaderDecodeCap) return nullptr;

    if (hdr != nullptr) {
        if (hdr != &set->xhdr) return nullptr;
        if (set->decode_off > kMaxHeaderDecodeCap ||
            set->xhdr.name_offset < 0 ||
            static_cast<size_t>(set->xhdr.name_offset) != set->decode_off ||
            space > kMaxHeaderDecodeCap - set->decode_off) {
            return nullptr;
        }
        if (set->decode_off + space > set->decode_cap) {
            if (set->decode_cap >= kMaxHeaderDecodeCap) return nullptr;
            const size_t next_cap = std::min<size_t>(
                kMaxHeaderDecodeCap,
                std::max(set->decode_cap * 2, set->decode_off + space));
            const size_t preserve = std::min<size_t>(
                set->decode_cap,
                set->decode_off + static_cast<size_t>(set->xhdr.val_len));
            set->decode_buf.ensure_capacity(next_cap, preserve);
            set->decode_cap =
                std::min<size_t>(set->decode_buf.capacity(), kMaxHeaderDecodeCap);
            if (set->decode_off + space > set->decode_cap) return nullptr;
        }
        const size_t avail = set->decode_cap - set->decode_off;
        if (avail > LSXPACK_MAX_STRLEN) return nullptr;
        set->xhdr.buf = reinterpret_cast<char*>(set->decode_buf.data());
        set->xhdr.val_len = static_cast<lsxpack_strlen_t>(avail);
        return &set->xhdr;
    }

    if (set->decode_off > kMaxHeaderDecodeCap ||
        space > kMaxHeaderDecodeCap - set->decode_off) {
        return nullptr;
    }
    const size_t need = std::min<size_t>(
        kMaxHeaderDecodeCap - set->decode_off, std::max<size_t>(space, 256));
    if (set->decode_off + need > set->decode_cap) {
        if (set->decode_cap >= kMaxHeaderDecodeCap) return nullptr;
        const size_t next_cap = std::min<size_t>(
            kMaxHeaderDecodeCap,
            std::max(set->decode_cap * 2, set->decode_off + need));
        set->decode_buf.ensure_capacity(next_cap, set->decode_off);
        set->decode_cap =
            std::min<size_t>(set->decode_buf.capacity(), kMaxHeaderDecodeCap);
        if (set->decode_off + space > set->decode_cap) return nullptr;
    }
    const size_t avail = set->decode_cap - set->decode_off;
    if (avail > LSXPACK_MAX_STRLEN) return nullptr;
    set->xhdr = lsxpack_header{};
    lsxpack_header_prepare_decode(
        &set->xhdr, reinterpret_cast<char*>(set->decode_buf.data()),
        set->decode_off, avail);
    return &set->xhdr;
}

int hsi_process_header(void* set_p, struct lsxpack_header* hdr) {
    auto* set = static_cast<HeaderSet*>(set_p);
    if (!hdr) return 0;
    const size_t used = lsxpack_header_get_dec_size(hdr);
    if (used > set->decode_cap - set->decode_off) return 1;
    set->decode_off += used;
    const std::string_view name(lsxpack_header_get_name(hdr), hdr->name_len);
    const std::string_view val(lsxpack_header_get_value(hdr), hdr->val_len);
    if (ascii_ieq(name, ":path")) {
        set->headers.path.assign(val.data(), val.size());
    } else if (ascii_ieq(name, ":method")) {
        set->headers.method.assign(val.data(), val.size());
    } else if (ascii_ieq(name, ":authority") || ascii_ieq(name, ":host") ||
               ascii_ieq(name, "host")) {
        set->headers.authority.assign(val.data(), val.size());
    } else if (ascii_ieq(name, ":status")) {
        set->headers.status.assign(val.data(), val.size());
    } else if (ascii_ieq(name, "hysteria-auth")) {
        set->headers.hysteria_auth.assign(val.data(), val.size());
    } else if (ascii_ieq(name, "hysteria-udp")) {
        set->headers.hysteria_udp.assign(val.data(), val.size());
    } else if (ascii_ieq(name, "hysteria-cc-rx")) {
        set->headers.hysteria_cc_rx.assign(val.data(), val.size());
    }
    return 0;
}

void hsi_discard(void* set_p) {
    delete static_cast<HeaderSet*>(set_p);
}

const struct lsquic_hset_if kHy2HsetIf = {
    hsi_create, hsi_prepare, hsi_process_header, hsi_discard,
    static_cast<enum lsquic_hsi_flag>(0),
};

const unsigned char kH3Alpn[] = "\x02h3";

int select_alpn_h3(SSL*, const unsigned char** out, unsigned char* outlen,
                   const unsigned char* in, unsigned int inlen, void*) {
    int result = SSL_select_next_proto(const_cast<unsigned char**>(out), outlen, in,
                                       inlen, kH3Alpn, sizeof(kH3Alpn) - 1);
    return result == OPENSSL_NPN_NEGOTIATED ? SSL_TLSEXT_ERR_OK
                                            : SSL_TLSEXT_ERR_ALERT_FATAL;
}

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

// --- Coalesced EngineMailbox + QuicTcpBridge (Parked-Reader Direct Copy) ---

struct QuicTcpBridge;

enum class BridgeSignal : uint8_t {
    WantWrite = 1,
    WantRead = 2,
    OwnerClose = 3,
    Abort = 4,
};

struct BridgeSignalCmd {
    std::weak_ptr<QuicTcpBridge> bridge;
    BridgeSignal sig;
};

struct AdoptedTcpCmd {
    std::shared_ptr<QuicTcpBridge> bridge;
    int fd{-1};
    TrafficCounters counters;
    int idle_sec{300};
};

struct FallbackUdpReplyCmd {
    uint64_t conn_id{0};
    std::shared_ptr<const hy2_io::PreencodedUdpRoute> route;
    AlignedRawBuf payload;
    size_t len{0};
};

struct EngineMailbox {
    std::mutex mutex;
    std::vector<BridgeSignalCmd> bridge_cmds;
    std::vector<AdoptedTcpCmd> adopt_tcp_cmds;
    std::vector<FallbackUdpReplyCmd> fallback_udp_cmds;
    std::vector<std::function<void()>> tasks;
    int wake_write_fd{-1};
    bool pipe_notified{false};
    bool closed{false};

    void attach_pipe(int write_fd) {
        std::lock_guard<std::mutex> lock(mutex);
        wake_write_fd = write_fd;
        pipe_notified = false;
        closed = false;
        bridge_cmds.reserve(64);
        adopt_tcp_cmds.reserve(32);
    }

    void notify_locked() noexcept {
        if (!pipe_notified && wake_write_fd >= 0) {
            pipe_notified = true;
            uint8_t b = 1;
            while (::write(wake_write_fd, &b, 1) < 0 && errno == EINTR) {}
        }
    }

    void wake() {
        std::lock_guard<std::mutex> lock(mutex);
        notify_locked();
    }

    bool is_open() {
        std::lock_guard<std::mutex> lock(mutex);
        return !closed;
    }

    void post_bridge_signal(std::weak_ptr<QuicTcpBridge> br, BridgeSignal sig) {
        std::lock_guard<std::mutex> lock(mutex);
        if (closed) return;
        bridge_cmds.push_back(BridgeSignalCmd{std::move(br), sig});
        notify_locked();
    }

    bool post_adopt_tcp(AdoptedTcpCmd cmd) {
        std::lock_guard<std::mutex> lock(mutex);
        if (closed) return false;
        adopt_tcp_cmds.push_back(std::move(cmd));
        notify_locked();
        return true;
    }

    void post_fallback_udp_reply(FallbackUdpReplyCmd cmd) {
        std::lock_guard<std::mutex> lock(mutex);
        if (closed) return;
        fallback_udp_cmds.push_back(std::move(cmd));
        notify_locked();
    }

    void post_task(std::function<void()> fn) {
        std::lock_guard<std::mutex> lock(mutex);
        if (closed) return;
        tasks.push_back(std::move(fn));
        notify_locked();
    }

    void swap_out(int wake_read_fd,
                  std::vector<BridgeSignalCmd>& out_br,
                  std::vector<AdoptedTcpCmd>& out_adopt_tcp,
                  std::vector<FallbackUdpReplyCmd>& out_fb_udp,
                  std::vector<std::function<void()>>& out_tasks) {
        if (wake_read_fd >= 0) {
            uint8_t drain[128];
            while (::read(wake_read_fd, drain, sizeof(drain)) > 0) {}
        }
        // Swap queues and disarm `pipe_notified` under the same lock so any
        // producer appending after the swap starts a fresh batch and wakes again
        // (docs/optimization.md §4.8).
        std::lock_guard<std::mutex> lock(mutex);
        pipe_notified = false;
        out_br.swap(bridge_cmds);
        out_adopt_tcp.swap(adopt_tcp_cmds);
        out_fb_udp.swap(fallback_udp_cmds);
        out_tasks.swap(tasks);
    }

    void shutdown() {
        std::vector<BridgeSignalCmd> d_br;
        std::vector<AdoptedTcpCmd> d_tcp;
        std::vector<FallbackUdpReplyCmd> d_udp;
        std::vector<std::function<void()>> d_tasks;
        {
            std::lock_guard<std::mutex> lock(mutex);
            closed = true;
            wake_write_fd = -1;
            pipe_notified = false;
            d_br.swap(bridge_cmds);
            d_tcp.swap(adopt_tcp_cmds);
            d_udp.swap(fallback_udp_cmds);
            d_tasks.swap(tasks);
        }
        for (auto& c : d_tcp) {
            if (c.fd >= 0) ::close(c.fd);
        }
    }
};

struct QuicTcpBridge : std::enable_shared_from_this<QuicTcpBridge> {
    std::mutex mutex;
    std::condition_variable rx_cv;
    std::condition_variable tx_cv;

    hy2_io::Hy2ByteRing rx_pipe;
    hy2_io::Hy2ByteRing tx_buf;

    // Parked-reader zero-buffer direct write (optimization.md §2.3):
    // When a blocking consumer (`Landing` or `Hy2ClientTcpStream`) calls
    // `blocking_read` while `rx_pipe` is empty, `on_read` writes straight from
    // `lsquic_stream_read` into `parked_dst` under `mutex`, saving an entire
    // 64-128 KiB ring allocation + double memcpy!
    uint8_t* parked_dst{nullptr};
    size_t parked_cap{0};
    size_t parked_got{0};
    bool parked_filled{false};

    bool resp_ready{false};
    bool resp_ok{false};
    bool resp_received{false};

    bool remote_eof{false};
    bool saw_quic_eof{false};
    bool reset_error{false};
    bool write_reset{false};
    bool aborted{false};
    bool fin_after_tx{false};
    bool owner_done{false};
    bool close_after_tx{false};
    bool engine_closed{false};
    bool rx_paused{false};
    bool adopted{false};
    uint32_t tx_waiters{0};
    lsquic_stream_t* stream{nullptr};
    void* server_sctx{nullptr};  // Engine-thread-only pointer to `ServerStreamCtx`
    std::weak_ptr<EngineMailbox> mailbox;
    std::atomic<bool> write_queued{false};
    std::atomic<bool> read_resume_queued{false};

    void schedule_wantwrite_if_needed(const std::shared_ptr<EngineMailbox>& mb) {
        if (!mb) return;
        mb->post_bridge_signal(weak_from_this(), BridgeSignal::WantWrite);
    }

    std::shared_ptr<EngineMailbox> maybe_resume_wantread_locked() {
        if (rx_paused && !remote_eof && !owner_done && !aborted && !engine_closed &&
            !adopted && stream &&
            rx_pipe.size() < kMaxStreamBacklog / 2 &&
            !read_resume_queued.exchange(true, std::memory_order_acq_rel)) {
            return mailbox.lock();
        }
        return nullptr;
    }

    void schedule_wantread_if_needed(const std::shared_ptr<EngineMailbox>& mb) {
        if (!mb) return;
        mb->post_bridge_signal(weak_from_this(), BridgeSignal::WantRead);
    }

    void apply_signal_on_engine(BridgeSignal sig) {
        if (sig == BridgeSignal::Abort) {
            lsquic_stream_t* st = nullptr;
            {
                std::lock_guard<std::mutex> lock(mutex);
                write_queued.store(false, std::memory_order_release);
                read_resume_queued.store(false, std::memory_order_release);
                if (!adopted && !engine_closed) {
                    st = stream;
                }
            }
            if (st) hy2_lsquic_stream_reset_and_close(st);
            return;
        }
        if (sig == BridgeSignal::OwnerClose) {
            lsquic_stream_t* st = nullptr;
            bool tx_empty = false;
            bool do_abort = false;
            {
                std::lock_guard<std::mutex> lock(mutex);
                if (!adopted && !engine_closed && stream) {
                    st = stream;
                    tx_empty = tx_buf.empty();
                    do_abort = aborted;
                }
            }
            if (!st) return;
            if (do_abort) {
                hy2_lsquic_stream_reset_and_close(st);
                return;
            }
            if (tx_empty) {
                (void)lsquic_stream_flush(st);
                (void)lsquic_stream_shutdown(st, 2);
            } else {
                (void)lsquic_stream_wantwrite(st, 1);
            }
            return;
        }
        if (sig == BridgeSignal::WantWrite) {
            lsquic_stream_t* st = nullptr;
            {
                std::lock_guard<std::mutex> lock(mutex);
                st = stream;
                if (!st) {
                    write_queued.store(false, std::memory_order_release);
                }
            }
            if (st) lsquic_stream_wantwrite(st, 1);
        } else {
            lsquic_stream_t* st = nullptr;
            {
                std::lock_guard<std::mutex> lock(mutex);
                read_resume_queued.store(false, std::memory_order_release);
                if (stream && !adopted && !remote_eof && !owner_done && !aborted &&
                    !engine_closed && rx_pipe.size() < kMaxStreamBacklog) {
                    rx_paused = false;
                    st = stream;
                }
            }
            if (st) lsquic_stream_wantread(st, 1);
        }
    }

    void mark_remote_eof(bool is_error) {
        {
            std::lock_guard<std::mutex> lock(mutex);
            remote_eof = true;
            rx_paused = false;
            if (is_error) reset_error = true;
            if (!resp_ready) {
                resp_ready = true;
                resp_ok = false;
            }
        }
        rx_cv.notify_all();
        tx_cv.notify_all();
    }

    void mark_write_reset() {
        {
            std::lock_guard<std::mutex> lock(mutex);
            write_reset = true;
            tx_buf.clear();
        }
        tx_cv.notify_all();
    }

    void mark_engine_closed() {
        {
            std::lock_guard<std::mutex> lock(mutex);
            engine_closed = true;
            remote_eof = true;
            rx_paused = false;
            stream = nullptr;
            server_sctx = nullptr;
            mailbox.reset();
            tx_buf.clear();
            write_queued.store(false, std::memory_order_release);
            read_resume_queued.store(false, std::memory_order_release);
            if (!resp_ready) {
                resp_ready = true;
                resp_ok = false;
            }
        }
        rx_cv.notify_all();
        tx_cv.notify_all();
    }

    size_t blocking_read(uint8_t* buffer, size_t capacity) {
        if (capacity == 0) return 0;
        std::shared_ptr<EngineMailbox> mb;
        size_t copied = 0;
        {
            std::unique_lock<std::mutex> lock(mutex);
            if (!rx_pipe.empty()) {
                copied = rx_pipe.pop_front(buffer, capacity);
                mb = maybe_resume_wantread_locked();
            } else if (remote_eof) {
                if (reset_error) throw OpenError(OpenError::Kind::Transport);
                return 0;
            } else {
                parked_dst = buffer;
                parked_cap = capacity;
                parked_got = 0;
                parked_filled = false;
                rx_cv.wait(lock, [&] {
                    return parked_filled || !rx_pipe.empty() || remote_eof;
                });
                parked_dst = nullptr;
                parked_cap = 0;
                if (parked_filled) {
                    copied = parked_got;
                    parked_filled = false;
                    parked_got = 0;
                    mb = maybe_resume_wantread_locked();
                } else if (!rx_pipe.empty()) {
                    copied = rx_pipe.pop_front(buffer, capacity);
                    mb = maybe_resume_wantread_locked();
                } else {
                    if (reset_error) throw OpenError(OpenError::Kind::Transport);
                    return 0;
                }
            }
        }
        schedule_wantread_if_needed(mb);
        return copied;
    }

    int64_t blocking_read_sniff(uint8_t* buffer, size_t capacity, int timeout_ms) {
        if (capacity == 0) return 0;
        std::shared_ptr<EngineMailbox> mb;
        size_t copied = 0;
        {
            std::unique_lock<std::mutex> lock(mutex);
            auto ready = [&] { return !rx_pipe.empty() || remote_eof; };
            if (!ready()) {
                if (timeout_ms <= 0) return -1;
                if (!rx_cv.wait_for(lock, std::chrono::milliseconds(timeout_ms), ready)) {
                    return -1;
                }
            }
            if (!rx_pipe.empty()) {
                copied = rx_pipe.pop_front(buffer, capacity);
                mb = maybe_resume_wantread_locked();
            } else {
                if (reset_error) throw OpenError(OpenError::Kind::Transport);
                return 0;
            }
        }
        schedule_wantread_if_needed(mb);
        return static_cast<int64_t>(copied);
    }

    size_t blocking_write(const uint8_t* data, size_t length) {
        if (length == 0) return 0;
        std::shared_ptr<EngineMailbox> mb;
        {
            std::unique_lock<std::mutex> lock(mutex);
            if (tx_buf.size() >= kMaxStreamBacklog && !engine_closed &&
                !reset_error && !write_reset && !fin_after_tx) {
                ++tx_waiters;
                struct WaiterGuard {
                    uint32_t* cnt;
                    ~WaiterGuard() { --(*cnt); }
                } wg{&tx_waiters};
                tx_cv.wait(lock, [&] {
                    return tx_buf.size() < kMaxStreamBacklog || engine_closed ||
                           reset_error || write_reset || fin_after_tx;
                });
            }
            if (engine_closed || reset_error || write_reset || fin_after_tx) {
                throw OpenError(OpenError::Kind::Transport);
            }
            tx_buf.push_back(data, length);
            if (stream && !write_queued.exchange(true, std::memory_order_acq_rel)) {
                mb = mailbox.lock();
            }
        }
        schedule_wantwrite_if_needed(mb);
        return length;
    }

    void request_fin() {
        std::shared_ptr<EngineMailbox> mb;
        {
            std::lock_guard<std::mutex> lock(mutex);
            if (!fin_after_tx && !engine_closed && !adopted) {
                fin_after_tx = true;
                if (stream && !write_queued.exchange(true, std::memory_order_acq_rel)) {
                    mb = mailbox.lock();
                }
            }
        }
        schedule_wantwrite_if_needed(mb);
    }

    void request_owner_close() {
        std::shared_ptr<EngineMailbox> mb;
        {
            std::lock_guard<std::mutex> lock(mutex);
            if (engine_closed || adopted || aborted) return;
            fin_after_tx = true;
            owner_done = true;
            close_after_tx = true;
            rx_paused = false;
            rx_pipe.clear();
            if (stream) {
                mb = mailbox.lock();
            }
        }
        rx_cv.notify_all();
        tx_cv.notify_all();
        if (mb) {
            mb->post_bridge_signal(weak_from_this(), BridgeSignal::OwnerClose);
        }
    }

    void request_abort() {
        std::shared_ptr<EngineMailbox> mb;
        {
            std::lock_guard<std::mutex> lock(mutex);
            aborted = true;
            reset_error = true;
            remote_eof = true;
            fin_after_tx = true;
            owner_done = true;
            close_after_tx = true;
            rx_paused = false;
            parked_dst = nullptr;
            parked_cap = 0;
            rx_pipe.clear();
            tx_buf.clear();
            if (!resp_ready) {
                resp_ready = true;
                resp_ok = false;
            }
            if (!engine_closed && !adopted && stream) {
                mb = mailbox.lock();
            }
        }
        rx_cv.notify_all();
        tx_cv.notify_all();
        if (mb) {
            mb->post_bridge_signal(weak_from_this(), BridgeSignal::Abort);
        }
    }
};

// Reads from `lsquic_stream_t*` into a `QuicTcpBridge` (using parked-reader
// direct write when a consumer is sleeping, or `scratch_64k` -> `rx_pipe`).
void drain_quic_stream_to_bridge(lsquic_stream_t* s,
                                 const std::shared_ptr<QuicTcpBridge>& bridge,
                                 uint8_t* scratch_64k, size_t scratch_cap) {
    bool saw_eof = false;
    bool saw_err = false;
    bool pause_read = false;
    bool notify_one = false;
    bool is_server_stream = false;
    bool shut_read_abandoned = false;

    {
        std::lock_guard<std::mutex> lock(bridge->mutex);
        is_server_stream = (bridge->server_sctx != nullptr);
        if (!bridge->adopted && bridge->aborted) {
            shut_read_abandoned = true;
        } else if (!bridge->adopted && bridge->owner_done) {
            if (bridge->tx_buf.empty()) {
                shut_read_abandoned = true;
            } else {
                // Drain and discard incoming downlink bytes while uplink `tx_buf` is still
                // flushing so `cfcw` keeps advancing without sending premature `STOP_SENDING`.
                for (int rounds = 0; rounds < 4; ++rounds) {
                    ssize_t n = lsquic_stream_read(s, scratch_64k, scratch_cap);
                    if (n > 0) {
                        if (static_cast<size_t>(n) < scratch_cap) break;
                    } else if (n == 0) {
                        saw_eof = true;
                        bridge->saw_quic_eof = true;
                        break;
                    } else {
                        if (errno != EWOULDBLOCK && errno != EAGAIN) saw_err = true;
                        break;
                    }
                }
            }
        } else if (bridge->rx_pipe.size() >= kMaxStreamBacklog) {
            bridge->rx_paused = true;
            pause_read = true;
        } else {
            int rounds = 0;
            // First satisfy a parked blocking reader directly with zero ring copy!
            if (bridge->parked_dst != nullptr && bridge->rx_pipe.empty()) {
                ssize_t n = lsquic_stream_read(s, bridge->parked_dst, bridge->parked_cap);
                ++rounds;
                if (n > 0) {
                    const bool full = (static_cast<size_t>(n) == bridge->parked_cap);
                    bridge->parked_got = static_cast<size_t>(n);
                    bridge->parked_filled = true;
                    bridge->parked_dst = nullptr;
                    bridge->parked_cap = 0;
                    notify_one = true;
                    if (!full) {
                        // Stream drained completely directly into caller's buffer!
                        rounds = 4;
                    }
                } else if (n == 0) {
                    saw_eof = true;
                    rounds = 4;
                } else {
                    if (errno != EWOULDBLOCK && errno != EAGAIN) saw_err = true;
                    rounds = 4;
                }
            }

            for (; rounds < 4 && bridge->rx_pipe.size() < kMaxStreamBacklog; ++rounds) {
                ssize_t n = lsquic_stream_read(s, scratch_64k, scratch_cap);
                if (n > 0) {
                    bridge->rx_pipe.push_back(scratch_64k, static_cast<size_t>(n));
                    notify_one = true;
                    if (static_cast<size_t>(n) < scratch_cap) break;  // Stop on short read
                } else if (n == 0) {
                    saw_eof = true;
                    break;
                } else {
                    if (errno != EWOULDBLOCK && errno != EAGAIN) saw_err = true;
                    break;
                }
            }
            if (saw_eof) {
                bridge->saw_quic_eof = true;
            }
            if (!saw_eof && !saw_err &&
                bridge->rx_pipe.size() >= kMaxStreamBacklog) {
                bridge->rx_paused = true;
                pause_read = true;
            }
        }
    }

    if (shut_read_abandoned) {
        (void)lsquic_stream_shutdown(s, 0);
        return;
    }
    if (notify_one) {
        bridge->rx_cv.notify_one();
    }
    if (saw_err) {
        bridge->mark_remote_eof(true);
        hy2_lsquic_stream_reset_and_close(s);
    } else if (saw_eof) {
        lsquic_stream_wantread(s, 0);
        bool shutdown_read_now = !is_server_stream;
        if (is_server_stream) {
            std::lock_guard<std::mutex> lock(bridge->mutex);
            shutdown_read_now = (bridge->owner_done && !bridge->adopted);
        }
        if (shutdown_read_now) {
            lsquic_stream_shutdown(s, 0);
        }
        bridge->mark_remote_eof(false);
    } else if (pause_read) {
        lsquic_stream_wantread(s, 0);
    }
}

void flush_bridge_on_engine(lsquic_stream_t* s,
                            const std::shared_ptr<QuicTcpBridge>& bridge,
                            bool& fin_sent) {
    if (!s || !bridge) return;
    bool wrote_any = false;
    bool wake_tx = false;
    bool should_abort = false;
    bool should_fin = false;
    bool should_shutdown_read = false;
    bool should_close = false;
    bool still_pending = false;
    {
        std::lock_guard<std::mutex> lock(bridge->mutex);
        bridge->write_queued.store(false, std::memory_order_release);
        if (!bridge->adopted && bridge->aborted) {
            bridge->tx_buf.clear();
            should_abort = true;
        } else {
            while (!bridge->tx_buf.empty()) {
                struct iovec iov[2];
                const int iovcnt = bridge->tx_buf.readable_iov(iov);
                const size_t avail = bridge->tx_buf.size();
                const ssize_t nw = lsquic_stream_writev(s, iov, iovcnt);
                if (nw > 0) {
                    bridge->tx_buf.consume(static_cast<size_t>(nw));
                    wrote_any = true;
                    if (static_cast<size_t>(nw) < avail) break;
                } else {
                    break;
                }
            }
            if (wrote_any && bridge->tx_waiters > 0 &&
                bridge->tx_buf.size() < kMaxStreamBacklog) {
                wake_tx = true;
            }
            still_pending = !bridge->tx_buf.empty();
            if (!still_pending && bridge->fin_after_tx && !fin_sent) {
                should_fin = true;
            }
            if (!still_pending && !bridge->adopted) {
                if (bridge->close_after_tx || bridge->owner_done) {
                    should_close = true;
                } else if (bridge->saw_quic_eof) {
                    should_shutdown_read = true;
                }
            }
        }
    }
    if (should_abort) {
        if (wake_tx) bridge->tx_cv.notify_all();
        hy2_lsquic_stream_reset_and_close(s);
        return;
    }
    if (still_pending) {
        lsquic_stream_wantwrite(s, 1);
    } else if (!should_fin && !should_close && !should_shutdown_read) {
        lsquic_stream_wantwrite(s, 0);
    }
    if (wrote_any) {
        lsquic_stream_flush(s);
    }
    if (wake_tx) {
        bridge->tx_cv.notify_all();
    }
    if (should_fin && !fin_sent) {
        fin_sent = true;
        lsquic_stream_flush(s);
        lsquic_stream_shutdown(s, 1);
    }
    if (should_close) {
        (void)lsquic_stream_shutdown(s, 2);
    } else if (should_shutdown_read) {
        lsquic_stream_shutdown(s, 0);
    }
}

class Hy2InboundTcpStream final : public InboundStream {
public:
    explicit Hy2InboundTcpStream(std::shared_ptr<QuicTcpBridge> bridge)
        : bridge_(std::move(bridge)) {}

    ~Hy2InboundTcpStream() override {
        if (!adopted_.load(std::memory_order_acquire)) {
            bridge_->request_owner_close();
        }
    }

    size_t read(uint8_t* buffer, size_t capacity) override {
        return bridge_->blocking_read(buffer, capacity);
    }

    int64_t read_sniff(uint8_t* buffer, size_t capacity, int timeout_ms) override {
        return bridge_->blocking_read_sniff(buffer, capacity, timeout_ms);
    }

    size_t write(const uint8_t* data, size_t length) override {
        return bridge_->blocking_write(data, length);
    }

    void close_write() override {
        if (!adopted_.load(std::memory_order_acquire)) {
            bridge_->request_fin();
        }
    }

    void abort() override {
        if (!adopted_.load(std::memory_order_acquire)) {
            bridge_->request_abort();
        }
    }

    void report_connect(bool ok) override {
        if (replied_.exchange(true, std::memory_order_acq_rel)) return;
        auto frame = encode_tcp_response(ok, ok ? "" : "connect failed");
        std::shared_ptr<EngineMailbox> mb;
        {
            std::lock_guard<std::mutex> lock(bridge_->mutex);
            if (bridge_->engine_closed) return;
            bridge_->tx_buf.prepend(frame.data(), frame.size());
            if (!ok) {
                bridge_->fin_after_tx = true;
                bridge_->close_after_tx = true;
            }
            if (bridge_->stream &&
                !bridge_->write_queued.exchange(true, std::memory_order_acq_rel)) {
                mb = bridge_->mailbox.lock();
            }
        }
        bridge_->schedule_wantwrite_if_needed(mb);
    }

    bool try_adopt_native_tcp_fd(int target_fd, const TrafficCounters& counters,
                                 int idle_timeout_sec,
                                 const uint8_t* initial_uplink,
                                 size_t initial_uplink_len) override {
        if (target_fd < 0 || idle_timeout_sec <= 0) return false;
        std::shared_ptr<EngineMailbox> mb;
        int orig_flags = ::fcntl(target_fd, F_GETFL, 0);
        if (orig_flags < 0) return false;

        {
            std::lock_guard<std::mutex> lock(bridge_->mutex);
            if (bridge_->engine_closed || bridge_->reset_error || bridge_->adopted) {
                return false;
            }
            mb = bridge_->mailbox.lock();
            if (!mb) return false;
            if ((orig_flags & O_NONBLOCK) == 0 &&
                ::fcntl(target_fd, F_SETFL, orig_flags | O_NONBLOCK) != 0) {
                return false;
            }
            if (initial_uplink != nullptr && initial_uplink_len > 0) {
                bridge_->rx_pipe.prepend(initial_uplink, initial_uplink_len);
            }
            bridge_->adopted = true;
        }

        AdoptedTcpCmd cmd;
        cmd.bridge = bridge_;
        cmd.fd = target_fd;
        cmd.counters = counters;
        cmd.idle_sec = idle_timeout_sec;
        if (!mb->post_adopt_tcp(std::move(cmd))) {
            std::lock_guard<std::mutex> lock(bridge_->mutex);
            bridge_->adopted = false;
            if ((orig_flags & O_NONBLOCK) == 0) {
                (void)::fcntl(target_fd, F_SETFL, orig_flags);
            }
            return false;
        }
        adopted_.store(true, std::memory_order_release);
        return true;
    }

private:
    std::shared_ptr<QuicTcpBridge> bridge_;
    std::atomic<bool> replied_{false};
    std::atomic<bool> adopted_{false};
};

// --- Inbound UDP Target Stream (Native Engine Adoption + Landing Fallback) ---

struct StagedUdpDatagram {
    AlignedRawBuf data;
    size_t len{0};

    StagedUdpDatagram() = default;
    StagedUdpDatagram(const uint8_t* ptr, size_t n) : len(n) {
        if (n > 0) {
            data.ensure_capacity(n);
            std::memcpy(data.data(), ptr, n);
        }
    }
};

struct AdoptUdpNotification {
    uint64_t conn_id{0};
    uint64_t target_id{0};
    int fd{-1};
    TrafficCounters counters;
    int idle_sec{300};
};

class Hy2InboundUdpTargetStream final : public InboundStream {
public:
    using AdoptPostFn = bool (*)(void* ctx, AdoptUdpNotification&& notif);

    Hy2InboundUdpTargetStream(std::shared_ptr<EngineMailbox> mailbox,
                              uint64_t conn_id, uint64_t target_id,
                              std::shared_ptr<const hy2_io::PreencodedUdpRoute> route,
                              void* impl_ctx, AdoptPostFn adopt_post)
        : mailbox_(std::move(mailbox)),
          conn_id_(conn_id),
          target_id_(target_id),
          route_(std::move(route)),
          impl_ctx_(impl_ctx),
          adopt_post_(adopt_post) {}

    // Fallback blocking read (used only when Outbound routes to a `Landing`).
    size_t read(uint8_t* buffer, size_t capacity) override {
        std::unique_lock<std::mutex> lock(mutex_);
        while (pending_.empty() && !closed_ && !adopted_) {
            const int64_t now_ms = hy2_io::steady_now_ms();
            const int64_t last_ms = last_active_ms_.load(std::memory_order_relaxed);
            const int64_t elapsed_ms = std::max<int64_t>(0, now_ms - last_ms);
            if (elapsed_ms >= kUdpTargetIdleTimeoutMs) {
                closed_ = true;
                return 0;
            }
            const auto rem =
                std::chrono::milliseconds(kUdpTargetIdleTimeoutMs - elapsed_ms);
            parked_dst_ = buffer;
            parked_cap_ = capacity;
            parked_got_ = 0;
            parked_filled_ = false;
            (void)cv_.wait_for(lock, rem, [&] {
                return parked_filled_ || !pending_.empty() || closed_ || adopted_;
            });
            parked_dst_ = nullptr;
            parked_cap_ = 0;
            if (parked_filled_) {
                if (parked_overflow_) {
                    parked_filled_ = false;
                    parked_overflow_ = false;
                    throw OpenError(OpenError::Kind::Transport);
                }
                const size_t n = parked_got_;
                parked_filled_ = false;
                parked_got_ = 0;
                return n;
            }
        }
        if (pending_.empty() || adopted_) {
            if (aborted_ && !adopted_) {
                throw OpenError(OpenError::Kind::Transport);
            }
            return 0;
        }
        auto& front = pending_.front();
        if (front.len > capacity) {
            throw OpenError(OpenError::Kind::Transport);
        }
        const size_t n = front.len;
        if (n > 0) std::memcpy(buffer, front.data.data(), n);
        queued_bytes_ -= n;
        pending_.pop_front();
        return n;
    }

    // Fallback blocking write (used only when Outbound routes to a `Landing`).
    size_t write(const uint8_t* data, size_t length) override {
        {
            std::lock_guard<std::mutex> lock(mutex_);
            if (aborted_ || closed_) {
                throw OpenError(OpenError::Kind::Transport);
            }
        }
        if (length > kMaxUdpPayload) return length;
        auto mb = mailbox_.lock();
        if (!mb || !mb->is_open()) {
            throw OpenError(OpenError::Kind::Transport);
        }
        last_active_ms_.store(hy2_io::steady_now_ms(), std::memory_order_relaxed);
        FallbackUdpReplyCmd cmd;
        cmd.conn_id = conn_id_;
        cmd.route = route_;
        cmd.len = length;
        if (length > 0) {
            cmd.payload.ensure_capacity(length);
            std::memcpy(cmd.payload.data(), data, length);
        }
        mb->post_fallback_udp_reply(std::move(cmd));
        return length;
    }

    void abort() override {
        if (is_adopted()) return;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            aborted_ = true;
            closed_ = true;
            pending_.clear();
            queued_bytes_ = 0;
        }
        cv_.notify_all();
    }

    // Zero-thread native connected UDP socket takeover!
    bool try_adopt_native_udp_fd(int target_fd, const TrafficCounters& counters,
                                 int idle_timeout_sec,
                                 const uint8_t* initial_dgram,
                                 size_t initial_len) override {
        if (target_fd < 0 || idle_timeout_sec <= 0 || initial_len > 0) return false;
        const int orig_flags = ::fcntl(target_fd, F_GETFL, 0);
        if (orig_flags < 0) return false;

        {
            std::lock_guard<std::mutex> lock(mutex_);
            if (closed_ || adopted_) return false;
            if ((orig_flags & O_NONBLOCK) == 0 &&
                ::fcntl(target_fd, F_SETFL, orig_flags | O_NONBLOCK) != 0) {
                return false;
            }
            adopted_ = true;
        }
        (void)initial_dgram;

        AdoptUdpNotification notif;
        notif.conn_id = conn_id_;
        notif.target_id = target_id_;
        notif.fd = target_fd;
        notif.counters = counters;
        notif.idle_sec = idle_timeout_sec;
        if (!adopt_post_(impl_ctx_, std::move(notif))) {
            std::lock_guard<std::mutex> lock(mutex_);
            adopted_ = false;
            if ((orig_flags & O_NONBLOCK) == 0) {
                (void)::fcntl(target_fd, F_SETFL, orig_flags);
            }
            return false;
        }
        is_adopted_atomic_.store(true, std::memory_order_release);
        cv_.notify_all();
        return true;
    }

    bool push_from_engine(const uint8_t* data, size_t len) {
        last_active_ms_.store(hy2_io::steady_now_ms(), std::memory_order_relaxed);
        {
            std::lock_guard<std::mutex> lock(mutex_);
            if (closed_) return adopted_;
            if (parked_dst_ != nullptr && pending_.empty() && !adopted_) {
                if (len > parked_cap_) {
                    parked_overflow_ = true;
                } else {
                    if (len > 0) std::memcpy(parked_dst_, data, len);
                    parked_got_ = len;
                }
                parked_filled_ = true;
                parked_dst_ = nullptr;
                parked_cap_ = 0;
            } else {
                if (pending_.size() >= kMaxTargetQueuedUdpPkts ||
                    queued_bytes_ + len > kMaxTargetQueuedUdpBytes) {
                    return true;
                }
                pending_.emplace_back(data, len);
                queued_bytes_ += len;
                if (adopted_) return true;
            }
        }
        cv_.notify_one();
        return true;
    }

    void drain_staged_into(std::deque<StagedUdpDatagram>& out, size_t& out_bytes) {
        std::lock_guard<std::mutex> lock(mutex_);
        while (!pending_.empty()) {
            out_bytes += pending_.front().len;
            out.push_back(std::move(pending_.front()));
            pending_.pop_front();
        }
        queued_bytes_ = 0;
    }

    void close_input() {
        {
            std::lock_guard<std::mutex> lock(mutex_);
            closed_ = true;
            pending_.clear();
            queued_bytes_ = 0;
        }
        cv_.notify_all();
    }

    bool is_adopted() const noexcept {
        return is_adopted_atomic_.load(std::memory_order_acquire);
    }

    bool is_closed() const noexcept {
        std::lock_guard<std::mutex> lock(mutex_);
        return closed_;
    }

private:
    mutable std::mutex mutex_;
    std::condition_variable cv_;
    std::deque<StagedUdpDatagram> pending_;
    size_t queued_bytes_{0};
    uint8_t* parked_dst_{nullptr};
    size_t parked_cap_{0};
    size_t parked_got_{0};
    bool parked_filled_{false};
    bool parked_overflow_{false};
    bool closed_{false};
    bool aborted_{false};
    bool adopted_{false};
    std::atomic<bool> is_adopted_atomic_{false};
    std::atomic<int64_t> last_active_ms_{hy2_io::steady_now_ms()};

    std::weak_ptr<EngineMailbox> mailbox_;
    uint64_t conn_id_{0};
    uint64_t target_id_{0};
    std::shared_ptr<const hy2_io::PreencodedUdpRoute> route_;
    void* impl_ctx_{nullptr};
    AdoptPostFn adopt_post_{nullptr};
};

// --- Lock-free Immutable User Snapshot ---

struct StoredHy2User {
    std::string email;
    std::string password;
    std::shared_ptr<std::atomic<bool>> revoked;
};

struct Hy2UserSnapshot {
    std::vector<StoredHy2User> list;
};

struct Hy2ServerDispatchRefs {
    std::string tag;
    Outbound& outbound;
    Stats& stats;
    std::atomic<bool> stopping{false};

    Hy2ServerDispatchRefs(std::string t, Outbound& ob, Stats& st)
        : tag(std::move(t)), outbound(ob), stats(st) {}
};

struct UdpTargetMapKey {
    uint32_t session_id{0};
    uint16_t port{0};
    std::string lower_host;

    bool operator==(const UdpTargetMapKey& o) const noexcept {
        return session_id == o.session_id && port == o.port && lower_host == o.lower_host;
    }
};

struct UdpTargetMapKeyHash {
    size_t operator()(const UdpTargetMapKey& k) const noexcept {
        uint64_t h = hy2_io::fnv1a_mix(k.session_id, k.lower_host);
        h ^= static_cast<uint64_t>(k.port) * 0x9E3779B97F4A7C15ULL;
        return static_cast<size_t>(h);
    }
};

}  // namespace

// =============================================================== Hy2Inbound ==

struct Hy2Inbound::Impl {
    struct ServerConnCtx;
    struct ServerStreamCtx;
    struct ServerUdpTarget;

    enum class PollerTargetKind : uint8_t { TcpStream = 1, UdpTarget = 2 };

    struct PollerTarget {
        PollerTargetKind kind{PollerTargetKind::TcpStream};
        ServerStreamCtx* tcp{nullptr};
        ServerUdpTarget* udp{nullptr};
    };

    std::shared_ptr<Hy2ServerDispatchRefs> dispatch_refs;
    std::shared_ptr<EngineMailbox> mailbox{std::make_shared<EngineMailbox>()};
    CompactWorkerPool dial_pool{64};

    std::mutex adopt_udp_mu;
    std::vector<AdoptUdpNotification> adopt_udp_queue;

    SSL_CTX* ssl_ctx{nullptr};
    hy2_io::Hy2PackoutPool packout_pool;
    hy2_io::DatagramSlabPool dg_slab_pool;
    lsquic_engine_t* engine{nullptr};
    hy2_io::Hy2Poller poller;
    FlatHashMap<uint64_t, PollerTarget> poller_targets;
    uint64_t next_poller_token{kFirstAdoptedToken};
    uint64_t next_udp_target_id{1};

    int fd{-1};
    int wake_pipe[2]{-1, -1};
    uint32_t quic_poller_mask{hy2_io::kEvRead};
    sockaddr_storage bind_addr{};
    socklen_t bind_addr_len{0};
    bool allow_udp{true};
    Hy2Congestion congestion{Hy2Congestion::Bbr3};
    Hy2LossMode loss_mode{Hy2LossMode::Medium};
    hy2_io::SalamanderCodec salamander;
    hy2_io::UdpIoScratch udp_scratch;

    // Engine-thread-only shared L1/L2 scratch buffers (never zero-initialized):
    AlignedRawBuf engine_tcp_uplink_slab{128 * 1024};
    AlignedRawBuf engine_tcp_downlink_slab{64 * 1024};
    AlignedRawBuf engine_udp_jumbo_spill{65536};
    int64_t engine_now_ms{hy2_io::steady_now_ms()};

    std::atomic<bool> stopping{false};
    CompactThread event_thread;

    std::mutex users_mutex;
    FlatHashMap<std::string, StoredHy2User> users_by_email;
    std::shared_ptr<const Hy2UserSnapshot> user_snapshot{
        std::make_shared<const Hy2UserSnapshot>()};

    hy2_internal::ConnectionTable<ServerConnCtx> conns;

    Impl(std::string tag_, Outbound& outbound_, Stats& stats_)
        : dispatch_refs(std::make_shared<Hy2ServerDispatchRefs>(
              std::move(tag_), outbound_, stats_)) {}

    struct ServerUdpTarget {
        uint64_t target_id{0};
        ServerConnCtx* conn_ctx{nullptr};
        UdpTargetMapKey map_key;
        std::shared_ptr<const hy2_io::PreencodedUdpRoute> route;
        std::shared_ptr<Hy2InboundUdpTargetStream> fallback_stream;

        int adopted_fd{-1};
        uint64_t poller_token{0};
        uint32_t poller_mask{0};
        TrafficCounters counters_keepalive;
        std::atomic<uint64_t>* up_cnt[3]{nullptr, nullptr, nullptr};
        std::atomic<uint64_t>* down_cnt[3]{nullptr, nullptr, nullptr};

        std::deque<StagedUdpDatagram> uplink_pending;
        size_t uplink_pending_bytes{0};
        int64_t idle_timeout_ms{kUdpTargetIdleTimeoutMs};
        int64_t last_active_ms{0};
        bool retired{false};
    };

    struct UdpMruSlot {
        uint32_t session_id{0};
        uint16_t wire_addr_len{0};
        char wire_addr[64];
        ServerUdpTarget* target{nullptr};

        bool matches(uint32_t sid, std::string_view addr_sv) const noexcept {
            return target != nullptr && !target->retired &&
                   session_id == sid &&
                   wire_addr_len == addr_sv.size() &&
                   std::memcmp(wire_addr, addr_sv.data(), wire_addr_len) == 0;
        }

        void set(uint32_t sid, std::string_view addr_sv, ServerUdpTarget* t) noexcept {
            if (addr_sv.size() > sizeof(wire_addr)) return;
            session_id = sid;
            wire_addr_len = static_cast<uint16_t>(addr_sv.size());
            std::memcpy(wire_addr, addr_sv.data(), wire_addr_len);
            target = t;
        }

        void invalidate_if(const ServerUdpTarget* t) noexcept {
            if (target == t) target = nullptr;
        }
    };

    struct ServerConnCtx {
        uint64_t id{};
        Impl* impl{nullptr};
        lsquic_conn_t* conn{nullptr};
        bool authenticated{false};
        std::string user_email;
        std::shared_ptr<std::atomic<bool>> user_revoked;

        Hy2UdpReassembler reassembler;
        uint16_t next_packet_id{1};
        std::deque<hy2_io::DatagramSlab*> dg_slabs;
        ActiveSlabFragmenter dg_active;

        UdpMruSlot udp_mru[2]{};
        FlatHashMap<UdpTargetMapKey, std::shared_ptr<ServerUdpTarget>, UdpTargetMapKeyHash>
            udp_targets;
        FlatHashMap<uint64_t, ServerUdpTarget*> udp_targets_by_id;

        FlatHashMap<uintptr_t, ServerStreamCtx*> live_streams;

        bool is_auth_current() const noexcept {
            return authenticated && user_revoked &&
                   !user_revoked->load(std::memory_order_relaxed);
        }

        void invalidate_mru(const ServerUdpTarget* t) noexcept {
            udp_mru[0].invalidate_if(t);
            udp_mru[1].invalidate_if(t);
        }
    };

    struct ServerStreamCtx {
        Impl* impl{nullptr};
        ServerConnCtx* conn_ctx{nullptr};
        lsquic_stream_t* stream{nullptr};
        enum class Mode { Undecided, HttpAuth, HttpMasquerade, RawTcp } mode{
            Mode::Undecided};
        HeaderSet* hset{nullptr};
        std::vector<uint8_t> req_buf;
        bool http_replied{false};
        bool tcp_opened{false};
        bool fin_sent{false};
        std::shared_ptr<QuicTcpBridge> bridge;

        // Adopted Native TCP engine-integrated state (zero relay threads):
        int adopted_fd{-1};
        uint64_t poller_token{0};
        uint32_t poller_mask{0};
        TrafficCounters counters_keepalive;
        std::atomic<uint64_t>* up_cnt[3]{nullptr, nullptr, nullptr};
        std::atomic<uint64_t>* down_cnt[3]{nullptr, nullptr, nullptr};
        ContiguousByteRing uplink_ring;
        int64_t idle_timeout_ms{300'000};
        int64_t last_active_ms{0};
        bool uplink_eof{false};
        bool downlink_eof{false};
        bool target_shut_wr{false};
        bool quic_rx_paused{false};
        bool stream_closed{false};
    };

    static bool post_adopt_udp_trampoline(void* ctx, AdoptUdpNotification&& notif) {
        auto* self = static_cast<Impl*>(ctx);
        if (self->stopping.load(std::memory_order_acquire) || !self->mailbox->is_open()) {
            return false;
        }
        {
            std::lock_guard<std::mutex> lock(self->adopt_udp_mu);
            if (self->stopping.load(std::memory_order_relaxed)) return false;
            self->adopt_udp_queue.push_back(std::move(notif));
        }
        self->mailbox->wake();
        return true;
    }

    std::optional<StoredHy2User> authenticate_credential(std::string_view pw) {
        if (pw.empty()) return std::nullopt;
        std::shared_ptr<const Hy2UserSnapshot> snap;
        {
            std::lock_guard<std::mutex> lock(users_mutex);
            snap = user_snapshot;
        }
        std::optional<StoredHy2User> found;
        for (const auto& user : snap->list) {
            if (constant_time_eq(pw, user.password)) {
                found = user;
            }
        }
        return found;
    }

    // --- Engine-integrated Native TCP & UDP Operations (Engine Thread Only) ---

    static void add_traffic_3(std::atomic<uint64_t>* (&arr)[3], size_t bytes) noexcept {
        if (bytes == 0) return;
        for (auto* c : arr) {
            if (c) c->fetch_add(bytes, std::memory_order_relaxed);
        }
    }

    void update_tcp_poller_mask(ServerStreamCtx* sctx) noexcept {
        if (!sctx || sctx->adopted_fd < 0 || sctx->poller_token == 0) return;
        if (sctx->downlink_eof && sctx->uplink_eof && sctx->uplink_ring.empty()) {
            // Both TCP directions are shut down (`RCV_SHUTDOWN | SEND_SHUTDOWN`),
            // which permanently reports `EPOLLHUP` on Linux even with `events == 0`.
            // Detach from the poller while any trailing QUIC FIN drains via `on_write`.
            poller.remove(sctx->poller_token);
            poller_targets.erase(sctx->poller_token);
            sctx->poller_token = 0;
            sctx->poller_mask = 0;
            return;
        }
        uint32_t want = 0;
        if (!sctx->downlink_eof && sctx->stream) {
            if ((!sctx->bridge || sctx->bridge->tx_buf.empty()) &&
                hy2_lsquic_stream_write_avail(sctx->stream) > 0) {
                want |= hy2_io::kEvRead;
            } else {
                // Invariant: whenever OS read interest is paused for QUIC send
                // flow control, `wantwrite(1)` must be armed so `on_write`
                // resumes downlink pumping as soon as `MAX_STREAM_DATA` arrives.
                lsquic_stream_wantwrite(sctx->stream, 1);
            }
        }
        if (!sctx->uplink_ring.empty()) {
            want |= hy2_io::kEvWrite;
        }
        if (want != sctx->poller_mask) {
            if (poller.update(sctx->poller_token, want)) {
                sctx->poller_mask = want;
            }
        }
    }

    void release_adopted_tcp_fd(ServerStreamCtx* sctx) noexcept {
        if (!sctx) return;
        if (sctx->poller_token != 0) {
            poller.remove(sctx->poller_token);
            poller_targets.erase(sctx->poller_token);
            sctx->poller_token = 0;
            sctx->poller_mask = 0;
        }
        if (sctx->adopted_fd >= 0) {
            ::close(sctx->adopted_fd);
            sctx->adopted_fd = -1;
        }
        sctx->uplink_ring.release();
    }

    void abort_adopted_tcp(ServerStreamCtx* sctx) noexcept {
        if (!sctx || sctx->stream_closed) return;
        release_adopted_tcp_fd(sctx);
        if (sctx->stream) {
            hy2_lsquic_stream_reset_and_close(sctx->stream);
        }
    }

    bool flush_adopted_tcp_uplink_ring(ServerStreamCtx* sctx) noexcept {
        while (!sctx->uplink_ring.empty()) {
            struct iovec iov[2];
            const int cnt = sctx->uplink_ring.readable_iov(iov);
            struct msghdr msg{};
            msg.msg_iov = iov;
            msg.msg_iovlen = static_cast<decltype(msg.msg_iovlen)>(cnt);
            ssize_t w = 0;
            do {
                w = ::sendmsg(sctx->adopted_fd, &msg, hy2_io::nonblock_send_flags());
            } while (w < 0 && errno == EINTR);
            if (w > 0) {
                const size_t nw = static_cast<size_t>(w);
                sctx->uplink_ring.consume(nw);
                sctx->last_active_ms = engine_now_ms;
                add_traffic_3(sctx->up_cnt, nw);
            } else if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
                break;
            } else {
                abort_adopted_tcp(sctx);
                return false;
            }
        }
        if (sctx->uplink_ring.empty() && sctx->uplink_eof && !sctx->target_shut_wr) {
            sctx->target_shut_wr = true;
            (void)::shutdown(sctx->adopted_fd, SHUT_WR);
        }
        if (sctx->quic_rx_paused && !sctx->uplink_eof && sctx->stream &&
            sctx->uplink_ring.size() < kMaxStreamBacklog / 2) {
            sctx->quic_rx_paused = false;
            lsquic_stream_wantread(sctx->stream, 1);
        }
        return true;
    }

    void maybe_finish_adopted_tcp(ServerStreamCtx* sctx) noexcept {
        if (!sctx || sctx->adopted_fd < 0 || sctx->stream_closed) return;
        if (sctx->uplink_eof && sctx->uplink_ring.empty() &&
            sctx->downlink_eof && sctx->fin_sent) {
            release_adopted_tcp_fd(sctx);
            if (sctx->stream) {
                lsquic_stream_close(sctx->stream);
            }
            return;
        }
        update_tcp_poller_mask(sctx);
    }

    // Reads from `target_fd` directly into `lsquic_stream_write` up to exact
    // QUIC flow-control budget (`hy2_lsquic_stream_write_avail`). Zero user-space
    // intermediate ring buffer, natural TCP window backpressure when budget == 0!
    void pump_adopted_tcp_downlink(ServerStreamCtx* sctx) noexcept {
        if (!sctx || sctx->adopted_fd < 0 || !sctx->stream) return;
        if (sctx->bridge && (!sctx->bridge->tx_buf.empty() ||
                             (sctx->bridge->fin_after_tx && !sctx->fin_sent))) {
            flush_bridge_on_engine(sctx->stream, sctx->bridge, sctx->fin_sent);
            if (!sctx->bridge->tx_buf.empty()) {
                lsquic_stream_wantwrite(sctx->stream, 1);
                update_tcp_poller_mask(sctx);
                return;
            }
        }
        if (sctx->downlink_eof) {
            maybe_finish_adopted_tcp(sctx);
            return;
        }

        // Cap per-stream per-turn QUIC UDP burst at 32 KiB (~24 QUIC packets) so
        // 4 concurrent streams inject <= 128 KiB per wave, staying comfortably
        // within a standard client's 212 KiB default UDP `SO_RCVBUF` (optimization.md #30).
        static constexpr size_t kMaxDownlinkQuantum = 32 * 1024;
        bool wrote_any = false;
        const size_t avail = hy2_lsquic_stream_write_avail(sctx->stream);
        if (avail == 0) {
            lsquic_stream_wantwrite(sctx->stream, 1);
        } else {
            const size_t to_read = std::min<size_t>(
                avail, std::min<size_t>(kMaxDownlinkQuantum,
                                        engine_tcp_downlink_slab.capacity()));
            ssize_t n = 0;
            do {
                n = ::recv(sctx->adopted_fd, engine_tcp_downlink_slab.data(), to_read,
                           MSG_DONTWAIT);
            } while (n < 0 && errno == EINTR);

            if (n > 0) {
                const size_t got = static_cast<size_t>(n);
                const ssize_t nw = lsquic_stream_write(
                    sctx->stream, engine_tcp_downlink_slab.data(), got);
                if (nw < 0) {
                    // Peer may have sent `STOP_SENDING` on the server->client half while
                    // client->server uplink bytes are still in flight (half-duplex upload).
                    sctx->downlink_eof = true;
                    sctx->fin_sent = true;
                    (void)::shutdown(sctx->adopted_fd, SHUT_RD);
                    maybe_finish_adopted_tcp(sctx);
                    return;
                }
                const size_t accepted = static_cast<size_t>(nw);
                sctx->last_active_ms = engine_now_ms;
                add_traffic_3(sctx->down_cnt, accepted);
                wrote_any = true;
                if (accepted < got) {
                    // Preserve any unaccepted tail in `bridge->tx_buf` so zero bytes are lost.
                    if (sctx->bridge) {
                        sctx->bridge->tx_buf.push_back(
                            engine_tcp_downlink_slab.data() + accepted, got - accepted);
                        add_traffic_3(sctx->down_cnt, got - accepted);
                    }
                    lsquic_stream_wantwrite(sctx->stream, 1);
                }
            } else if (n == 0) {
                sctx->downlink_eof = true;
                if (!sctx->fin_sent) {
                    if (!sctx->bridge || sctx->bridge->tx_buf.empty()) {
                        sctx->fin_sent = true;
                        lsquic_stream_flush(sctx->stream);
                        lsquic_stream_shutdown(sctx->stream, 1);
                    } else {
                        sctx->bridge->fin_after_tx = true;
                        lsquic_stream_wantwrite(sctx->stream, 1);
                    }
                }
            } else if (errno != EAGAIN && errno != EWOULDBLOCK) {
                abort_adopted_tcp(sctx);
                return;
            }
        }

        if (wrote_any) {
            lsquic_stream_flush(sctx->stream);
        }
        maybe_finish_adopted_tcp(sctx);
    }

    // Reads from `lsquic_stream_t*` into `engine_tcp_uplink_slab` (128 KiB) and
    // issues a single direct non-blocking `::send(target_fd)`, staging only any
    // unwritten backpressure suffix into `sctx->uplink_ring`.
    void pump_adopted_tcp_uplink(lsquic_stream_t* s, ServerStreamCtx* sctx) noexcept {
        if (sctx->uplink_ring.size() >= kMaxStreamBacklog) {
            sctx->quic_rx_paused = true;
            lsquic_stream_wantread(s, 0);
            return;
        }

        uint8_t* const slab = engine_tcp_uplink_slab.data();
        const size_t slab_cap = engine_tcp_uplink_slab.capacity();

        for (int round = 0; round < 2 && sctx->uplink_ring.size() < kMaxStreamBacklog;
             ++round) {
            const ssize_t n = lsquic_stream_read(s, slab, slab_cap);
            if (n > 0) {
                const size_t got = static_cast<size_t>(n);
                size_t sent = 0;
                if (sctx->uplink_ring.empty()) {
                    ssize_t w = 0;
                    do {
                        w = ::send(sctx->adopted_fd, slab, got,
                                   hy2_io::nonblock_send_flags());
                    } while (w < 0 && errno == EINTR);
                    if (w > 0) {
                        sent = static_cast<size_t>(w);
                        sctx->last_active_ms = engine_now_ms;
                        add_traffic_3(sctx->up_cnt, sent);
                    } else if (w < 0 && errno != EAGAIN && errno != EWOULDBLOCK) {
                        abort_adopted_tcp(sctx);
                        return;
                    }
                }
                if (sent < got) {
                    sctx->uplink_ring.append(slab + sent, got - sent);
                    if (sctx->uplink_ring.size() >= kMaxStreamBacklog) {
                        sctx->quic_rx_paused = true;
                        lsquic_stream_wantread(s, 0);
                    }
                    break;
                }
                if (got < slab_cap) break;  // Short read -> stream drained
            } else if (n == 0) {
                sctx->uplink_eof = true;
                sctx->quic_rx_paused = false;
                lsquic_stream_wantread(s, 0);
                // Keep `STREAM_U_READ_DONE` unset until `uplink_ring` drains:
                // in lsquic, setting `STREAM_U_READ_DONE` when `STREAM_U_WRITE_DONE`
                // is already set immediately fires `on_close` and would close
                // `adopted_fd` before buffered uplink bytes flush to the target.
                if (sctx->uplink_ring.empty() && !sctx->target_shut_wr) {
                    sctx->target_shut_wr = true;
                    (void)::shutdown(sctx->adopted_fd, SHUT_WR);
                }
                break;
            } else {
                if (errno != EWOULDBLOCK && errno != EAGAIN) {
                    abort_adopted_tcp(sctx);
                    return;
                }
                break;
            }
        }
        maybe_finish_adopted_tcp(sctx);
    }

    void handle_adopt_tcp_on_engine(AdoptedTcpCmd& cmd) {
        if (cmd.fd < 0) return;
        ServerStreamCtx* sctx = nullptr;
        bool pre_eof = false;
        bool pre_paused = false;
        {
            std::lock_guard<std::mutex> lock(cmd.bridge->mutex);
            sctx = static_cast<ServerStreamCtx*>(cmd.bridge->server_sctx);
            if (!sctx || sctx->stream_closed || cmd.bridge->engine_closed ||
                !sctx->stream) {
                ::close(cmd.fd);
                cmd.fd = -1;
                return;
            }
            while (!cmd.bridge->rx_pipe.empty()) {
                struct iovec iov[2];
                const int cnt = cmd.bridge->rx_pipe.readable_iov(iov);
                for (int i = 0; i < cnt; ++i) {
                    sctx->uplink_ring.append(
                        static_cast<const uint8_t*>(iov[i].iov_base), iov[i].iov_len);
                }
                cmd.bridge->rx_pipe.clear();
            }
            pre_eof = cmd.bridge->remote_eof;
            pre_paused = cmd.bridge->rx_paused;
        }

        const uint64_t tok = next_poller_token++;
        sctx->adopted_fd = cmd.fd;
        cmd.fd = -1;
        sctx->poller_token = tok;
        sctx->poller_mask = hy2_io::kEvRead;
        sctx->counters_keepalive = std::move(cmd.counters);
        for (int i = 0; i < 3; ++i) {
            sctx->up_cnt[i] = sctx->counters_keepalive.uplink[i].get();
            sctx->down_cnt[i] = sctx->counters_keepalive.downlink[i].get();
        }
        sctx->idle_timeout_ms = static_cast<int64_t>(cmd.idle_sec) * 1000;
        sctx->last_active_ms = engine_now_ms;
        sctx->uplink_eof = pre_eof;

        if (!poller.add(sctx->adopted_fd, tok, hy2_io::kEvRead)) {
            sctx->poller_token = 0;
            ::close(sctx->adopted_fd);
            sctx->adopted_fd = -1;
            hy2_lsquic_stream_reset_and_close(sctx->stream);
            return;
        }
        poller_targets.insert_or_assign(
            tok, PollerTarget{PollerTargetKind::TcpStream, sctx, nullptr});

        // Flush `TCPResponse (0x00)` first so it strictly precedes any downlink payload.
        if (sctx->bridge && !sctx->bridge->tx_buf.empty()) {
            flush_bridge_on_engine(sctx->stream, sctx->bridge, sctx->fin_sent);
        }

        if (!flush_adopted_tcp_uplink_ring(sctx)) return;

        // If `QuicTcpBridge` had paused QUIC reads before adoption, re-enable if room remains,
        // or carry `quic_rx_paused` over so `flush_adopted_tcp_uplink_ring` resumes later.
        if (!sctx->uplink_eof) {
            if (sctx->uplink_ring.size() < kMaxStreamBacklog) {
                sctx->quic_rx_paused = false;
                lsquic_stream_wantread(sctx->stream, 1);
            } else if (pre_paused) {
                sctx->quic_rx_paused = true;
            }
        }
        // Immediately opportunistically drain any initial downlink bytes already waiting!
        pump_adopted_tcp_downlink(sctx);
    }

    // --- Engine-integrated Native UDP Target Methods ---

    void retire_udp_target(ServerConnCtx* cctx, ServerUdpTarget* t) noexcept {
        if (!t || t->retired) return;
        t->retired = true;
        if (t->poller_token != 0) {
            poller.remove(t->poller_token);
            poller_targets.erase(t->poller_token);
            t->poller_token = 0;
            t->poller_mask = 0;
        }
        if (t->adopted_fd >= 0) {
            ::close(t->adopted_fd);
            t->adopted_fd = -1;
        }
        t->uplink_pending.clear();
        t->uplink_pending_bytes = 0;
        if (t->fallback_stream) {
            t->fallback_stream->close_input();
        }
        if (cctx) {
            cctx->invalidate_mru(t);
            cctx->udp_targets_by_id.erase(t->target_id);
            const UdpTargetMapKey key_copy = t->map_key;
            cctx->udp_targets.erase(key_copy);
        }
    }

    void update_udp_poller_mask(ServerUdpTarget* t) noexcept {
        if (!t || t->retired || t->adopted_fd < 0 || t->poller_token == 0) return;
        const uint32_t want =
            hy2_io::kEvRead | (t->uplink_pending.empty() ? 0u : hy2_io::kEvWrite);
        if (want != t->poller_mask) {
            if (poller.update(t->poller_token, want)) {
                t->poller_mask = want;
            }
        }
    }

    bool flush_udp_target_uplink(ServerConnCtx* cctx, ServerUdpTarget* t) noexcept {
        static const uint8_t kEmptyByte = 0;
        while (!t->uplink_pending.empty()) {
            auto& front = t->uplink_pending.front();
            const uint8_t* ptr = front.len > 0 ? front.data.data() : &kEmptyByte;
            ssize_t w = 0;
            do {
                w = ::send(t->adopted_fd, ptr, front.len,
                           hy2_io::nonblock_send_flags());
            } while (w < 0 && errno == EINTR);
            if (w == static_cast<ssize_t>(front.len)) {
                t->last_active_ms = engine_now_ms;
                add_traffic_3(t->up_cnt, front.len);
                t->uplink_pending_bytes -= front.len;
                t->uplink_pending.pop_front();
            } else if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
                break;
            } else if (w < 0 && errno == EMSGSIZE) {
                // Drop individually oversize datagram without tearing down the UDP association.
                t->uplink_pending_bytes -= front.len;
                t->uplink_pending.pop_front();
            } else {
                retire_udp_target(cctx, t);
                return false;
            }
        }
        update_udp_poller_mask(t);
        return true;
    }

    void deliver_uplink_to_udp_target(ServerConnCtx* cctx, ServerUdpTarget* t,
                                      const uint8_t* payload, size_t len) {
        static const uint8_t kEmptyByte = 0;
        t->last_active_ms = engine_now_ms;
        if (t->adopted_fd >= 0) [[likely]] {
            if (t->uplink_pending.empty()) [[likely]] {
                const uint8_t* ptr = (len > 0 && payload) ? payload : &kEmptyByte;
                ssize_t w = 0;
                do {
                    w = ::send(t->adopted_fd, ptr, len,
                               hy2_io::nonblock_send_flags());
                } while (w < 0 && errno == EINTR);
                if (w == static_cast<ssize_t>(len)) [[likely]] {
                    add_traffic_3(t->up_cnt, len);
                    return;
                }
                if (w < 0 && errno == EMSGSIZE) {
                    return;
                }
                if (w < 0 && errno != EAGAIN && errno != EWOULDBLOCK) {
                    retire_udp_target(cctx, t);
                    return;
                }
            }
            if (t->uplink_pending.size() < kMaxTargetQueuedUdpPkts &&
                t->uplink_pending_bytes + len <= kMaxTargetQueuedUdpBytes) {
                t->uplink_pending.emplace_back(payload, len);
                t->uplink_pending_bytes += len;
                update_udp_poller_mask(t);
            }
            return;
        }
        if (t->fallback_stream) {
            if (!t->fallback_stream->push_from_engine(payload, len)) {
                const uint32_t sid = t->route ? t->route->session_id : 0;
                const std::string addr =
                    t->route ? t->route->address : std::string{};
                retire_udp_target(cctx, t);
                std::string_view host_sv;
                uint16_t port = 0;
                if (!addr.empty() &&
                    hy2_io::split_hy2_address_sv(addr, host_sv, port)) {
                    ServerUdpTarget* fresh = resolve_or_spawn_udp_target(
                        cctx, sid, addr, host_sv, port);
                    if (fresh && fresh->fallback_stream) {
                        (void)fresh->fallback_stream->push_from_engine(payload, len);
                    }
                }
            }
        }
    }

    void pump_udp_target_downlink(ServerConnCtx* cctx, ServerUdpTarget* t) {
        if (!cctx || !cctx->conn || !t || t->retired || t->adopted_fd < 0) return;
        const size_t hdr_len = t->route->hdr_len;
        bool queued_any = false;

        for (int budget = 0; budget < 32; ++budget) {
            hy2_io::DatagramSlab* slab = dg_slab_pool.acquire();
            struct iovec iov[2];
            int iovcnt = 1;
            size_t inline_avail = 0;
            if (hdr_len + 64 <= hy2_io::DatagramSlab::kInlineCap) [[likely]] {
                inline_avail = hy2_io::DatagramSlab::kInlineCap - hdr_len;
                iov[0].iov_base = slab->inline_buf + hdr_len;
                iov[0].iov_len = inline_avail;
                iov[1].iov_base = engine_udp_jumbo_spill.data();
                iov[1].iov_len = kMaxUdpPayload;
                iovcnt = 2;
            } else {
                iov[0].iov_base = engine_udp_jumbo_spill.data();
                iov[0].iov_len = kMaxUdpPayload;
                iovcnt = 1;
            }

            struct msghdr msg;
            msg.msg_name = nullptr;
            msg.msg_namelen = 0;
            msg.msg_iov = iov;
            msg.msg_iovlen = static_cast<decltype(msg.msg_iovlen)>(iovcnt);
            msg.msg_control = nullptr;
            msg.msg_controllen = 0;
            msg.msg_flags = 0;

            ssize_t n = 0;
            do {
                n = ::recvmsg(t->adopted_fd, &msg, MSG_DONTWAIT);
            } while (n < 0 && errno == EINTR);

            if (n < 0) {
                dg_slab_pool.release(slab);
                if (errno == EAGAIN || errno == EWOULDBLOCK) break;
                retire_udp_target(cctx, t);
                return;
            }
            if (msg.msg_flags & MSG_TRUNC) {
                dg_slab_pool.release(slab);
                continue;
            }

            const size_t got = static_cast<size_t>(n);
            t->last_active_ms = engine_now_ms;
            add_traffic_3(t->down_cnt, got);

            if (got > kMaxUdpPayload || cctx->dg_slabs.size() >= kMaxConnOutDatagrams) {
                dg_slab_pool.release(slab);
                continue;
            }

            slab->session_id = t->route->session_id;
            slab->payload_len = static_cast<uint32_t>(got);
            if (inline_avail > 0 && got <= inline_avail) [[likely]] {
                std::memcpy(slab->inline_buf, t->route->hdr_buf.data(), hdr_len);
                slab->hdr_offset = static_cast<uint16_t>(hdr_len);
                slab->inline_frame_len =
                    (hdr_len + got <= hy2_io::kMaxSingleDgFrame)
                        ? static_cast<uint16_t>(hdr_len + got)
                        : 0;
                slab->is_jumbo = false;
                slab->route_keepalive.reset();
            } else {
                slab->jumbo_payload.ensure_capacity(got);
                if (inline_avail > 0) {
                    std::memcpy(slab->jumbo_payload.data(),
                                slab->inline_buf + hdr_len, inline_avail);
                    std::memcpy(slab->jumbo_payload.data() + inline_avail,
                                engine_udp_jumbo_spill.data(), got - inline_avail);
                } else {
                    std::memcpy(slab->jumbo_payload.data(),
                                engine_udp_jumbo_spill.data(), got);
                }
                slab->hdr_offset = 0;
                slab->inline_frame_len = 0;
                slab->is_jumbo = true;
                slab->route_keepalive = t->route;
            }

            cctx->dg_slabs.push_back(slab);
            queued_any = true;
        }

        if (queued_any && cctx->conn) {
            sync_conn_datagram_want(cctx->conn, cctx->dg_slabs, cctx->dg_active);
        }
    }

    void handle_adopt_udp_on_engine(AdoptUdpNotification& notif) {
        if (notif.fd < 0) return;
        ServerConnCtx* cctx = conns.find(notif.conn_id);
        if (!cctx || !cctx->conn) {
            ::close(notif.fd);
            notif.fd = -1;
            return;
        }
        ServerUdpTarget** tp = cctx->udp_targets_by_id.find(notif.target_id);
        if (!tp || !*tp || (*tp)->retired) {
            ::close(notif.fd);
            notif.fd = -1;
            return;
        }
        ServerUdpTarget* t = *tp;
        const uint64_t tok = next_poller_token++;
        t->adopted_fd = notif.fd;
        notif.fd = -1;
        t->poller_token = tok;
        t->poller_mask = hy2_io::kEvRead;
        t->counters_keepalive = std::move(notif.counters);
        for (int i = 0; i < 3; ++i) {
            t->up_cnt[i] = t->counters_keepalive.uplink[i].get();
            t->down_cnt[i] = t->counters_keepalive.downlink[i].get();
        }
        t->idle_timeout_ms = static_cast<int64_t>(notif.idle_sec) * 1000;
        t->last_active_ms = engine_now_ms;

        if (!poller.add(t->adopted_fd, tok, hy2_io::kEvRead)) {
            t->poller_token = 0;
            retire_udp_target(cctx, t);
            return;
        }
        poller_targets.insert_or_assign(
            tok, PollerTarget{PollerTargetKind::UdpTarget, nullptr, t});

        if (t->fallback_stream) {
            t->fallback_stream->drain_staged_into(t->uplink_pending,
                                                  t->uplink_pending_bytes);
        }
        if (!flush_udp_target_uplink(cctx, t)) return;
        pump_udp_target_downlink(cctx, t);
    }

    ServerUdpTarget* resolve_or_spawn_udp_target(ServerConnCtx* cctx,
                                                 uint32_t session_id,
                                                 std::string_view wire_addr_sv,
                                                 std::string_view host_sv,
                                                 uint16_t port) {
        UdpTargetMapKey map_key;
        map_key.session_id = session_id;
        map_key.port = port;
        map_key.lower_host = dns_wire::normalize_host(std::string(host_sv));

        if (auto* found = cctx->udp_targets.find(map_key)) {
            auto& entry = *found;
            if (entry && !entry->retired &&
                (entry->adopted_fd >= 0 ||
                 (entry->fallback_stream && !entry->fallback_stream->is_closed()))) {
                cctx->udp_mru[1] = cctx->udp_mru[0];
                cctx->udp_mru[0].set(session_id, wire_addr_sv, entry.get());
                return entry.get();
            }
            if (entry) retire_udp_target(cctx, entry.get());
        }

        // Reap stale/idle UDP targets before creating a new one.
        SmallVec<ServerUdpTarget*, 16> to_reap;
        cctx->udp_targets.for_each([&](const UdpTargetMapKey&,
                                       const std::shared_ptr<ServerUdpTarget>& cur) {
            if (!cur || cur->retired) return;
            const bool fb_dead = (cur->adopted_fd < 0 && cur->fallback_stream &&
                                  cur->fallback_stream->is_closed());
            const bool expired = (engine_now_ms - cur->last_active_ms >= cur->idle_timeout_ms);
            if (fb_dead || expired) {
                to_reap.push_back(cur.get());
            }
        });
        for (ServerUdpTarget* dead : to_reap) {
            retire_udp_target(cctx, dead);
        }

        if (cctx->udp_targets.size() >= kMaxUdpTargetsPerConn) {
            ServerUdpTarget* oldest = nullptr;
            cctx->udp_targets.for_each([&](const UdpTargetMapKey&,
                                           const std::shared_ptr<ServerUdpTarget>& cur) {
                if (!cur || cur->retired) return;
                if (!oldest || cur->last_active_ms < oldest->last_active_ms) {
                    oldest = cur.get();
                }
            });
            if (oldest) retire_udp_target(cctx, oldest);
        }

        if (dispatch_refs->stopping.load(std::memory_order_acquire)) {
            return nullptr;
        }

        const uint64_t tid = next_udp_target_id++;
        auto route = std::make_shared<const hy2_io::PreencodedUdpRoute>(
            session_id, wire_addr_sv);
        auto fb_stream = std::make_shared<Hy2InboundUdpTargetStream>(
            mailbox, cctx->id, tid, route, this, &Impl::post_adopt_udp_trampoline);

        auto target = std::make_shared<ServerUdpTarget>();
        target->target_id = tid;
        target->conn_ctx = cctx;
        target->map_key = map_key;
        target->route = std::move(route);
        target->fallback_stream = fb_stream;
        target->last_active_ms = engine_now_ms;

        ServerUdpTarget* raw_ptr = target.get();
        cctx->udp_targets.insert_or_assign(map_key, std::move(target));
        cctx->udp_targets_by_id.insert_or_assign(tid, raw_ptr);
        cctx->udp_mru[1] = cctx->udp_mru[0];
        cctx->udp_mru[0].set(session_id, wire_addr_sv, raw_ptr);

        auto refs = dispatch_refs;
        auto mb = mailbox;
        Impl* impl_ptr = this;
        const uint64_t cid = cctx->id;
        Handoff flow{refs->tag,
                     cctx->user_email,
                     Destination{std::string(host_sv), port, Transport::Udp},
                     fb_stream};

        dial_pool.submit([refs, mb, impl_ptr, cid, tid, fb_stream,
                          flow = std::move(flow)]() mutable {
            if (refs->stopping.load(std::memory_order_acquire)) {
                fb_stream->close_input();
                return;
            }
            refs->outbound.dispatch_node(std::move(flow), refs->stats);
            // If native socket adoption succeeded, ownership transferred to the
            // engine thread and `dispatch_node` returned immediately! Only close
            // on the fallback (Landing / dial-failed) path.
            if (!fb_stream->is_adopted()) {
                fb_stream->close_input();
                mb->post_task([impl_ptr, cid, tid]() {
                    ServerConnCtx* live_c = impl_ptr->conns.find(cid);
                    if (!live_c) return;
                    ServerUdpTarget** tp = live_c->udp_targets_by_id.find(tid);
                    if (tp && *tp && (*tp)->adopted_fd < 0) {
                        impl_ptr->retire_udp_target(live_c, *tp);
                    }
                });
            }
        });

        return raw_ptr;
    }

    void service_poller_target(uint64_t token, uint32_t mask) {
        PollerTarget* pt = poller_targets.find(token);
        if (!pt) return;
        if (pt->kind == PollerTargetKind::TcpStream) {
            ServerStreamCtx* sctx = pt->tcp;
            if (!sctx || sctx->adopted_fd < 0 || sctx->stream_closed) return;
            if (mask & hy2_io::kEvErr) {
                abort_adopted_tcp(sctx);
                return;
            }
            if (mask & hy2_io::kEvWrite) {
                if (!flush_adopted_tcp_uplink_ring(sctx)) return;
            }
            pt = poller_targets.find(token);
            if (!pt) return;
            if ((mask & hy2_io::kEvRead) && !sctx->downlink_eof) {
                pump_adopted_tcp_downlink(sctx);
                return;
            }
            maybe_finish_adopted_tcp(sctx);
        } else {
            ServerUdpTarget* t = pt->udp;
            if (!t || t->retired || t->adopted_fd < 0 || !t->conn_ctx) return;
            ServerConnCtx* cctx = t->conn_ctx;
            if (mask & hy2_io::kEvErr) {
                retire_udp_target(cctx, t);
                return;
            }
            if (mask & hy2_io::kEvWrite) {
                if (!flush_udp_target_uplink(cctx, t)) return;
            }
            pt = poller_targets.find(token);
            if (!pt) return;
            if (mask & hy2_io::kEvRead) {
                pump_udp_target_downlink(cctx, t);
            }
        }
    }

    void sweep_idle_adopted_targets() {
        SmallVec<ServerStreamCtx*, 16> expired_tcp;
        SmallVec<ServerUdpTarget*, 16> expired_udp;
        poller_targets.for_each([&](const uint64_t&, const PollerTarget& pt) {
            if (pt.kind == PollerTargetKind::TcpStream && pt.tcp &&
                pt.tcp->adopted_fd >= 0) {
                if (engine_now_ms - pt.tcp->last_active_ms >= pt.tcp->idle_timeout_ms) {
                    expired_tcp.push_back(pt.tcp);
                }
            } else if (pt.kind == PollerTargetKind::UdpTarget && pt.udp &&
                       !pt.udp->retired) {
                if (engine_now_ms - pt.udp->last_active_ms >= pt.udp->idle_timeout_ms) {
                    expired_udp.push_back(pt.udp);
                }
            }
        });
        for (ServerStreamCtx* sctx : expired_tcp) {
            abort_adopted_tcp(sctx);
        }
        for (ServerUdpTarget* ut : expired_udp) {
            retire_udp_target(ut->conn_ctx, ut);
        }
    }

    void drain_mailbox(int pipe_read_fd,
                       std::vector<BridgeSignalCmd>& br_buf,
                       std::vector<AdoptedTcpCmd>& tcp_buf,
                       std::vector<FallbackUdpReplyCmd>& udp_fb_buf,
                       std::vector<std::function<void()>>& task_buf,
                       std::vector<AdoptUdpNotification>& udp_adopt_buf) {
        mailbox->swap_out(pipe_read_fd, br_buf, tcp_buf, udp_fb_buf, task_buf);
        {
            std::lock_guard<std::mutex> lock(adopt_udp_mu);
            if (!adopt_udp_queue.empty()) {
                udp_adopt_buf.swap(adopt_udp_queue);
            }
        }

        for (auto& sc : br_buf) {
            if (auto br = sc.bridge.lock()) {
                br->apply_signal_on_engine(sc.sig);
            }
        }
        br_buf.clear();

        for (auto& tc : tcp_buf) {
            handle_adopt_tcp_on_engine(tc);
        }
        tcp_buf.clear();

        for (auto& un : udp_adopt_buf) {
            handle_adopt_udp_on_engine(un);
        }
        udp_adopt_buf.clear();

        for (auto& fb : udp_fb_buf) {
            ServerConnCtx* cctx = conns.find(fb.conn_id);
            if (!cctx || !cctx->conn || cctx->dg_slabs.size() >= kMaxConnOutDatagrams) {
                continue;
            }
            hy2_io::DatagramSlab* slab = dg_slab_pool.acquire();
            fill_slab_from_payload(slab, fb.route, fb.payload.data(), fb.len);
            cctx->dg_slabs.push_back(slab);
            sync_conn_datagram_want(cctx->conn, cctx->dg_slabs, cctx->dg_active);
        }
        udp_fb_buf.clear();

        for (auto& fn : task_buf) {
            if (fn) fn();
        }
        task_buf.clear();
    }

    // --- lsquic server callbacks ---

    static SSL_CTX* get_ssl_ctx(void* peer_ctx, const sockaddr* /*local*/) {
        auto* self = static_cast<Impl*>(peer_ctx);
        return self ? self->ssl_ctx : nullptr;
    }

    static int send_packets(void* ctx, const struct lsquic_out_spec* specs,
                            unsigned count) {
        auto* self = static_cast<Impl*>(ctx);
        return hy2_io::send_quic_packets_io(self->fd, self->salamander,
                                            self->udp_scratch, specs, count,
                                            /*ignore_send_err=*/true);
    }

    static lsquic_conn_ctx_t* on_new_conn(void* stream_if_ctx, lsquic_conn_t* c) {
        auto* self = static_cast<Impl*>(stream_if_ctx);
        auto* cctx = new ServerConnCtx();
        cctx->impl = self;
        cctx->conn = c;
        cctx->id = self->conns.insert(cctx);
        return reinterpret_cast<lsquic_conn_ctx_t*>(cctx);
    }

    static void on_conn_closed(lsquic_conn_t* c) {
        auto* cctx = reinterpret_cast<ServerConnCtx*>(lsquic_conn_get_ctx(c));
        if (!cctx) return;
        lsquic_conn_set_ctx(c, nullptr);
        Impl* impl = cctx->impl;
        if (impl) {
            impl->conns.erase(cctx->id);
        }

        SmallVec<ServerUdpTarget*, 32> all_udp;
        cctx->udp_targets.for_each([&](const UdpTargetMapKey&,
                                       const std::shared_ptr<ServerUdpTarget>& t) {
            if (t) all_udp.push_back(t.get());
        });
        for (ServerUdpTarget* t : all_udp) {
            if (impl) impl->retire_udp_target(cctx, t);
        }
        cctx->udp_targets.clear();
        cctx->udp_targets_by_id.clear();

        if (impl) {
            cctx->dg_active.reset(impl->dg_slab_pool);
            for (hy2_io::DatagramSlab* s : cctx->dg_slabs) {
                impl->dg_slab_pool.release(s);
            }
        }
        cctx->dg_slabs.clear();

        cctx->live_streams.for_each([&](const uintptr_t&, ServerStreamCtx* sctx) {
            if (!sctx) return;
            sctx->conn_ctx = nullptr;
            if (impl && sctx->adopted_fd >= 0) {
                impl->release_adopted_tcp_fd(sctx);
            }
            if (sctx->bridge) {
                sctx->bridge->mark_engine_closed();
            }
        });
        cctx->live_streams.clear();
        delete cctx;
    }

    static lsquic_stream_ctx_t* on_new_stream(void* stream_if_ctx,
                                              lsquic_stream_t* s) {
        if (!s) return nullptr;
        auto* self = static_cast<Impl*>(stream_if_ctx);
        auto* cctx = reinterpret_cast<ServerConnCtx*>(
            lsquic_conn_get_ctx(lsquic_stream_conn(s)));
        hy2_lsquic_stream_install_detector(s);
        auto* sctx = new ServerStreamCtx();
        sctx->impl = self;
        sctx->conn_ctx = cctx;
        sctx->stream = s;
        if (cctx) {
            cctx->live_streams.insert_or_assign(reinterpret_cast<uintptr_t>(sctx), sctx);
        }
        lsquic_stream_wantread(s, 1);
        return reinterpret_cast<lsquic_stream_ctx_t*>(sctx);
    }

    static void on_read(lsquic_stream_t* s, lsquic_stream_ctx_t* h) {
        auto* sctx = reinterpret_cast<ServerStreamCtx*>(h);
        if (!sctx || !sctx->impl || !sctx->conn_ctx) {
            lsquic_stream_close(s);
            return;
        }
        Impl* impl = sctx->impl;

        if (sctx->mode == ServerStreamCtx::Mode::Undecided) [[unlikely]] {
            if (hy2_lsquic_stream_is_raw(s)) {
                if (!sctx->conn_ctx->is_auth_current()) {
                    hy2_lsquic_stream_reset_and_close(s);
                    return;
                }
                sctx->mode = ServerStreamCtx::Mode::RawTcp;
            } else {
                sctx->hset = static_cast<HeaderSet*>(lsquic_stream_get_hset(s));
                if (!sctx->hset) {
                    lsquic_stream_close(s);
                    return;
                }
                const auto& hdrs = sctx->hset->headers;
                const bool is_auth =
                    (hdrs.method == "POST" && hdrs.path == "/auth" &&
                     (hdrs.authority.empty() || hdrs.authority == "hysteria"));
                sctx->mode = is_auth ? ServerStreamCtx::Mode::HttpAuth
                                     : ServerStreamCtx::Mode::HttpMasquerade;
            }
        }

        if (sctx->mode == ServerStreamCtx::Mode::HttpAuth ||
            sctx->mode == ServerStreamCtx::Mode::HttpMasquerade) [[unlikely]] {
            if (!sctx->http_replied) {
                sctx->http_replied = true;
                const bool ok_sent =
                    (sctx->mode == ServerStreamCtx::Mode::HttpAuth)
                        ? impl->respond_auth(s, sctx)
                        : impl->respond_masquerade(s, "404");
                if (ok_sent) {
                    lsquic_stream_wantread(s, 0);
                    lsquic_stream_shutdown(s, 0);
                }
            }
            return;
        }

        // Fast path 1: Engine-adopted native TCP socket (0 threads, 0 locks, 0 RingBuffer)!
        if (sctx->adopted_fd >= 0) [[likely]] {
            impl->pump_adopted_tcp_uplink(s, sctx);
            return;
        }

        // Fast path 2: Pre-adoption or Landing fallback via QuicTcpBridge.
        if (sctx->tcp_opened) {
            if (sctx->bridge) {
                drain_quic_stream_to_bridge(
                    s, sctx->bridge, impl->engine_tcp_downlink_slab.data(),
                    impl->engine_tcp_downlink_slab.capacity());
            }
            return;
        }

        // Initial 0x401 TCPRequest header parse.
        uint8_t* const scratch = impl->engine_tcp_downlink_slab.data();
        const ssize_t n = lsquic_stream_read(
            s, scratch, impl->engine_tcp_downlink_slab.capacity());
        if (n < 0) {
            if (errno == EWOULDBLOCK || errno == EAGAIN) return;
            lsquic_stream_close(s);
            return;
        }
        if (n == 0) {
            lsquic_stream_wantread(s, 0);
            lsquic_stream_close(s);
            return;
        }

        sctx->req_buf.insert(sctx->req_buf.end(), scratch, scratch + n);
        std::string host;
        uint16_t port = 0;
        size_t consumed = 0;
        const FrameParse fp = try_parse_tcp_request(
            sctx->req_buf.data(), sctx->req_buf.size(), host, port, consumed);
        if (fp == FrameParse::NeedMore) {
            if (sctx->req_buf.size() > kMaxAddressLen + kMaxPaddingLen + 32) {
                hy2_lsquic_stream_reset_and_close(s);
            }
            return;
        }
        if (fp == FrameParse::UnknownStreamType) {
            hy2_lsquic_stream_reset_and_close(s);
            return;
        }
        if (fp == FrameParse::Invalid || !sctx->conn_ctx->is_auth_current()) {
            auto err_resp = encode_tcp_response(false, "invalid destination");
            lsquic_stream_write(s, err_resp.data(), err_resp.size());
            lsquic_stream_flush(s);
            (void)lsquic_stream_shutdown(s, 2);
            return;
        }

        auto refs = impl->dispatch_refs;
        if (refs->stopping.load(std::memory_order_acquire)) {
            hy2_lsquic_stream_reset_and_close(s);
            return;
        }

        sctx->tcp_opened = true;
        auto bridge = std::make_shared<QuicTcpBridge>();
        bridge->stream = s;
        bridge->server_sctx = sctx;
        bridge->mailbox = impl->mailbox;
        bool pause_initial = false;
        if (consumed < sctx->req_buf.size()) {
            std::lock_guard<std::mutex> lock(bridge->mutex);
            bridge->rx_pipe.push_back(sctx->req_buf.data() + consumed,
                                      sctx->req_buf.size() - consumed);
            if (bridge->rx_pipe.size() >= kMaxStreamBacklog) {
                bridge->rx_paused = true;
                pause_initial = true;
            }
        }
        if (pause_initial) {
            lsquic_stream_wantread(s, 0);
        }
        std::vector<uint8_t>().swap(sctx->req_buf);
        sctx->bridge = bridge;

        auto user_stream = std::make_shared<Hy2InboundTcpStream>(bridge);
        Handoff flow{refs->tag,
                     sctx->conn_ctx->user_email,
                     Destination{std::move(host), port, Transport::Tcp},
                     user_stream};
        impl->dial_pool.submit([refs, flow = std::move(flow)]() mutable {
            if (refs->stopping.load(std::memory_order_acquire)) return;
            refs->outbound.dispatch_node(std::move(flow), refs->stats);
        });
    }

    static void on_write(lsquic_stream_t* s, lsquic_stream_ctx_t* h) {
        auto* sctx = reinterpret_cast<ServerStreamCtx*>(h);
        if (!sctx || !sctx->impl) {
            lsquic_stream_wantwrite(s, 0);
            return;
        }
        if (sctx->adopted_fd >= 0) [[likely]] {
            if (sctx->bridge && (!sctx->bridge->tx_buf.empty() ||
                                 (sctx->bridge->fin_after_tx && !sctx->fin_sent))) {
                flush_bridge_on_engine(s, sctx->bridge, sctx->fin_sent);
                if (!sctx->bridge->tx_buf.empty()) return;
            }
            lsquic_stream_wantwrite(s, 0);
            sctx->impl->pump_adopted_tcp_downlink(sctx);
            return;
        }
        if (!sctx->bridge) {
            lsquic_stream_wantwrite(s, 0);
            return;
        }
        flush_bridge_on_engine(s, sctx->bridge, sctx->fin_sent);
    }

    static void on_reset(lsquic_stream_t* s, lsquic_stream_ctx_t* h,
                         int how) {
        auto* sctx = reinterpret_cast<ServerStreamCtx*>(h);
        if (!sctx) return;
        if (sctx->adopted_fd >= 0 && sctx->impl) {
            if (how == 1) {
                sctx->downlink_eof = true;
                sctx->fin_sent = true;
                if (sctx->bridge) {
                    std::lock_guard<std::mutex> lock(sctx->bridge->mutex);
                    sctx->bridge->tx_buf.clear();
                }
                (void)::shutdown(sctx->adopted_fd, SHUT_RD);
                (void)lsquic_stream_shutdown(s, 1);
                sctx->impl->maybe_finish_adopted_tcp(sctx);
            } else {
                sctx->impl->abort_adopted_tcp(sctx);
            }
            return;
        }
        if (sctx->bridge) {
            if (how != 1) {
                sctx->bridge->mark_remote_eof(true);
                (void)lsquic_stream_shutdown(s, 0);
            }
            if (how != 0) {
                sctx->bridge->mark_write_reset();
                (void)lsquic_stream_shutdown(s, 1);
            }
        }
    }

    static void on_close(lsquic_stream_t* /*s*/, lsquic_stream_ctx_t* h) {
        auto* sctx = reinterpret_cast<ServerStreamCtx*>(h);
        if (!sctx) return;
        sctx->stream_closed = true;
        sctx->stream = nullptr;
        if (sctx->conn_ctx) {
            sctx->conn_ctx->live_streams.erase(reinterpret_cast<uintptr_t>(sctx));
            sctx->conn_ctx = nullptr;
        }
        if (sctx->impl && sctx->adopted_fd >= 0) {
            sctx->impl->release_adopted_tcp_fd(sctx);
        }
        if (sctx->hset) {
            hsi_discard(sctx->hset);
            sctx->hset = nullptr;
        }
        if (sctx->bridge) {
            sctx->bridge->mark_engine_closed();
        }
        delete sctx;
    }

    static void on_datagram(lsquic_conn_t* c, const void* buf, size_t sz) {
        auto* cctx = reinterpret_cast<ServerConnCtx*>(lsquic_conn_get_ctx(c));
        if (!cctx || !cctx->impl || !cctx->impl->allow_udp ||
            !cctx->is_auth_current()) {
            return;
        }
        Impl* impl = cctx->impl;

        hy2_io::Hy2UdpFrameSpan span;
        if (!hy2_io::parse_hy2_udp_frame_span(static_cast<const uint8_t*>(buf), sz, span)) {
            return;
        }

        // Fast path: unfragmented datagram (`frag_count == 1`).
        if (span.frag_count == 1) [[likely]] {
            if (cctx->udp_mru[0].matches(span.session_id, span.address)) [[likely]] {
                impl->deliver_uplink_to_udp_target(
                    cctx, cctx->udp_mru[0].target, span.payload, span.payload_len);
                return;
            }
            if (cctx->udp_mru[1].matches(span.session_id, span.address)) {
                std::swap(cctx->udp_mru[0], cctx->udp_mru[1]);
                impl->deliver_uplink_to_udp_target(
                    cctx, cctx->udp_mru[0].target, span.payload, span.payload_len);
                return;
            }

            std::string_view host_sv;
            uint16_t port = 0;
            if (!hy2_io::split_hy2_address_sv(span.address, host_sv, port)) return;
            ServerUdpTarget* target = impl->resolve_or_spawn_udp_target(
                cctx, span.session_id, span.address, host_sv, port);
            if (!target) return;
            impl->deliver_uplink_to_udp_target(cctx, target, span.payload, span.payload_len);
            return;
        }

        // Multi-fragment reassembly slow path (`frag_count > 1`).
        std::string_view host_sv;
        uint16_t port = 0;
        if (!hy2_io::split_hy2_address_sv(span.address, host_sv, port)) return;
        auto complete = cctx->reassembler.push_fragment(
            span, host_sv, port, impl->engine_now_ms);
        if (!complete.has_value()) return;

        ServerUdpTarget* target = nullptr;
        if (cctx->udp_mru[0].matches(complete->session_id, complete->address)) {
            target = cctx->udp_mru[0].target;
        } else if (cctx->udp_mru[1].matches(complete->session_id, complete->address)) {
            std::swap(cctx->udp_mru[0], cctx->udp_mru[1]);
            target = cctx->udp_mru[0].target;
        } else {
            target = impl->resolve_or_spawn_udp_target(
                cctx, complete->session_id, complete->address, complete->host,
                complete->port);
        }
        if (!target) return;
        impl->deliver_uplink_to_udp_target(
            cctx, target, complete->payload.data(), complete->payload_len);
    }

    static ssize_t on_dg_write(lsquic_conn_t* c, void* buf, size_t sz) {
        auto* cctx = reinterpret_cast<ServerConnCtx*>(lsquic_conn_get_ctx(c));
        if (!cctx || !cctx->impl) {
            lsquic_conn_want_datagram_write(c, 0);
            return -1;
        }
        return write_next_pooled_datagram(
            c, buf, sz, cctx->dg_slabs, cctx->dg_active,
            cctx->next_packet_id, cctx->impl->dg_slab_pool);
    }

    bool respond_masquerade(lsquic_stream_t* s, std::string_view status_code) {
        PackedHttpHeaders packed;
        packed.add(":status", status_code);
        packed.add("content-length", "0");
        auto view = packed.view();
        if (lsquic_stream_send_headers(s, &view, 1) != 0) {
            lsquic_stream_close(s);
            return false;
        }
        lsquic_stream_flush(s);
        lsquic_stream_shutdown(s, 1);
        return true;
    }

    bool respond_auth(lsquic_stream_t* s, ServerStreamCtx* sctx) {
        ServerConnCtx* cctx = sctx->conn_ctx;
        bool ok = false;
        if (cctx->authenticated) {
            ok = cctx->is_auth_current();
        } else {
            auto matched =
                authenticate_credential(sctx->hset->headers.hysteria_auth);
            if (matched.has_value()) {
                cctx->authenticated = true;
                cctx->user_email = matched->email;
                cctx->user_revoked = matched->revoked;
                ok = true;
            }
        }

        if (!ok) {
            return respond_masquerade(s, "404");
        }

        std::string pad = random_ascii_padding(256, 512);
        PackedHttpHeaders packed;
        packed.add(":status", "233");
        packed.add("hysteria-udp", allow_udp ? "true" : "false");
        packed.add("hysteria-cc-rx", "auto");
        packed.add("hysteria-padding", pad);
        auto view = packed.view();
        if (lsquic_stream_send_headers(s, &view, 1) != 0) {
            lsquic_stream_close(s);
            return false;
        }
        lsquic_stream_flush(s);
        lsquic_stream_shutdown(s, 1);
        return true;
    }

    void event_loop() {
        std::vector<BridgeSignalCmd> br_buf;
        std::vector<AdoptedTcpCmd> tcp_buf;
        std::vector<FallbackUdpReplyCmd> udp_fb_buf;
        std::vector<std::function<void()>> task_buf;
        std::vector<AdoptUdpNotification> udp_adopt_buf;
        br_buf.reserve(64);
        tcp_buf.reserve(32);

        static constexpr size_t kMaxReadyEvents = 128;
        hy2_io::PollerReadyEvent ready[kMaxReadyEvents];
        int64_t last_idle_sweep_ms = hy2_io::steady_now_ms();

        while (!stopping.load(std::memory_order_acquire)) {
            engine_now_ms = hy2_io::steady_now_ms();
            drain_mailbox(/*pipe_read_fd=*/-1, br_buf, tcp_buf, udp_fb_buf,
                          task_buf, udp_adopt_buf);
            lsquic_engine_process_conns(engine);
            if (lsquic_engine_has_unsent_packets(engine)) {
                lsquic_engine_send_unsent_packets(engine);
            }

            const uint32_t want_quic =
                hy2_io::kEvRead |
                (lsquic_engine_has_unsent_packets(engine) ? hy2_io::kEvWrite : 0u);
            if (want_quic != quic_poller_mask) {
                if (poller.update(kTokQuicUdp, want_quic)) {
                    quic_poller_mask = want_quic;
                }
            }

            if (engine_now_ms - last_idle_sweep_ms >= 1000) {
                last_idle_sweep_ms = engine_now_ms;
                sweep_idle_adopted_targets();
            }

            if (stopping.load(std::memory_order_acquire)) break;

            int diff_us = 0;
            int64_t wait_us = 50'000;
            if (lsquic_engine_earliest_adv_tick(engine, &diff_us)) {
                wait_us = (diff_us <= 0) ? 0 : std::min<int64_t>(50'000, diff_us);
            }

            const size_t n_ev = poller.wait(ready, kMaxReadyEvents, wait_us);
            if (n_ev == 0) continue;

            engine_now_ms = hy2_io::steady_now_ms();
            for (size_t i = 0; i < n_ev; ++i) {
                const uint64_t tok = ready[i].token;
                const uint32_t mask = ready[i].mask;
                if (tok == kTokWakePipe) {
                    drain_mailbox(wake_pipe[0], br_buf, tcp_buf, udp_fb_buf,
                                  task_buf, udp_adopt_buf);
                } else if (tok == kTokQuicUdp) {
                    if (mask & hy2_io::kEvRead) {
                        hy2_io::recv_quic_packets_io(
                            fd, engine,
                            reinterpret_cast<const sockaddr*>(&bind_addr),
                            /*peer_ctx=*/this, salamander, udp_scratch);
                    }
                    if ((mask & hy2_io::kEvWrite) &&
                        lsquic_engine_has_unsent_packets(engine)) {
                        lsquic_engine_send_unsent_packets(engine);
                    }
                } else {
                    service_poller_target(tok, mask);
                }
            }
        }

        // Deterministic teardown on the engine thread.
        mailbox->shutdown();
        {
            std::lock_guard<std::mutex> lock(adopt_udp_mu);
            for (auto& un : adopt_udp_queue) {
                if (un.fd >= 0) ::close(un.fd);
            }
            adopt_udp_queue.clear();
        }
        std::vector<lsquic_conn_t*> live_conns;
        conns.for_each([&](const uint64_t&, ServerConnCtx* cctx) {
            if (cctx && cctx->conn) live_conns.push_back(cctx->conn);
        });
        for (lsquic_conn_t* c : live_conns) {
            lsquic_conn_close(c);
        }
        lsquic_engine_process_conns(engine);
    }

    void rebuild_user_snapshot_locked() {
        auto snap = std::make_shared<Hy2UserSnapshot>();
        snap->list.reserve(users_by_email.size());
        users_by_email.for_each([&](const std::string&, const StoredHy2User& u) {
            snap->list.push_back(u);
        });
        user_snapshot = std::move(snap);
    }
};

Hy2Inbound::Hy2Inbound(std::string tag, Outbound& outbound, Stats& stats)
    : impl_(std::make_unique<Impl>(std::move(tag), outbound, stats)) {}

Hy2Inbound::~Hy2Inbound() {
    impl_->stopping.store(true, std::memory_order_release);
    impl_->dispatch_refs->stopping.store(true, std::memory_order_release);
    impl_->mailbox->wake();
    if (impl_->event_thread.joinable()) {
        impl_->event_thread.join();
    }
    impl_->mailbox->shutdown();
    impl_->dial_pool.shutdown();
    {
        std::lock_guard<std::mutex> lock(impl_->adopt_udp_mu);
        for (auto& un : impl_->adopt_udp_queue) {
            if (un.fd >= 0) ::close(un.fd);
        }
        impl_->adopt_udp_queue.clear();
    }
    impl_->poller.close();
    if (impl_->engine) {
        lsquic_engine_destroy(impl_->engine);
        impl_->engine = nullptr;
    }
    impl_->packout_pool.clear();
    if (impl_->fd >= 0) {
        ::close(impl_->fd);
        impl_->fd = -1;
    }
    for (int i = 0; i < 2; ++i) {
        if (impl_->wake_pipe[i] >= 0) {
            ::close(impl_->wake_pipe[i]);
            impl_->wake_pipe[i] = -1;
        }
    }
    if (impl_->ssl_ctx) {
        SSL_CTX_free(impl_->ssl_ctx);
        impl_->ssl_ctx = nullptr;
    }
}

void Hy2Inbound::set_obfs_password(std::string obfs_password) {
    impl_->salamander.set_password(std::move(obfs_password));
}

void Hy2Inbound::set_congestion(Hy2Congestion cc, Hy2LossMode loss_mode) {
    impl_->congestion = cc;
    impl_->loss_mode = loss_mode;
}

bool Hy2Inbound::add_user(const Hy2Account& account) {
    if (account.email.empty() || account.password.empty()) return false;
    std::lock_guard<std::mutex> lock(impl_->users_mutex);
    bool duplicate_pw = false;
    impl_->users_by_email.for_each([&](const std::string& email_k,
                                       const StoredHy2User& existing) {
        if (email_k != account.email &&
            constant_time_eq(existing.password, account.password)) {
            duplicate_pw = true;
        }
    });
    if (duplicate_pw) return false;
    if (auto* prev = impl_->users_by_email.find(account.email)) {
        if (prev->revoked) prev->revoked->store(true, std::memory_order_release);
    }
    impl_->users_by_email.insert_or_assign(
        account.email,
        StoredHy2User{account.email, account.password,
                      std::make_shared<std::atomic<bool>>(false)});
    impl_->rebuild_user_snapshot_locked();
    return true;
}

bool Hy2Inbound::remove_user(const std::string& email) {
    std::lock_guard<std::mutex> lock(impl_->users_mutex);
    auto* found = impl_->users_by_email.find(email);
    if (!found) return false;
    if (found->revoked) found->revoked->store(true, std::memory_order_release);
    impl_->users_by_email.erase(email);
    impl_->rebuild_user_snapshot_locked();
    return true;
}

bool Hy2Inbound::listen(const std::string& address, uint16_t port,
                        const std::string& cert_pem, const std::string& key_pem,
                        bool allow_udp) {
    impl_->allow_udp = allow_udp;

    int family = 0;
    if (!parse_sockaddr(address, port, impl_->bind_addr, impl_->bind_addr_len,
                        family)) {
        return false;
    }

    impl_->ssl_ctx = SSL_CTX_new(TLS_server_method());
    if (!impl_->ssl_ctx) return false;
    SSL_CTX_set_min_proto_version(impl_->ssl_ctx, TLS1_3_VERSION);
    SSL_CTX_set_max_proto_version(impl_->ssl_ctx, TLS1_3_VERSION);
    SSL_CTX_set_alpn_select_cb(impl_->ssl_ctx, select_alpn_h3, nullptr);

    BIO* cert_bio = ::BIO_new_mem_buf(cert_pem.data(), int(cert_pem.size()));
    if (!cert_bio) return false;
    X509* leaf = PEM_read_bio_X509(cert_bio, nullptr, nullptr, nullptr);
    if (!leaf || SSL_CTX_use_certificate(impl_->ssl_ctx, leaf) != 1) {
        if (leaf) X509_free(leaf);
        ::BIO_free(cert_bio);
        return false;
    }
    X509_free(leaf);
    while (X509* chain_cert =
               PEM_read_bio_X509(cert_bio, nullptr, nullptr, nullptr)) {
        SSL_CTX_add0_chain_cert(impl_->ssl_ctx, chain_cert);
    }
    ERR_clear_error();
    ::BIO_free(cert_bio);

    BIO* key_bio = ::BIO_new_mem_buf(key_pem.data(), int(key_pem.size()));
    if (!key_bio) return false;
    EVP_PKEY* pkey =
        PEM_read_bio_PrivateKey(key_bio, nullptr, nullptr, nullptr);
    ::BIO_free(key_bio);
    if (!pkey || SSL_CTX_use_PrivateKey(impl_->ssl_ctx, pkey) != 1) {
        if (pkey) EVP_PKEY_free(pkey);
        return false;
    }
    EVP_PKEY_free(pkey);

    if (!impl_->poller.open()) return false;

    if (::pipe(impl_->wake_pipe) != 0) return false;
    hy2_io::set_fd_cloexec(impl_->wake_pipe[0]);
    hy2_io::set_fd_cloexec(impl_->wake_pipe[1]);
    if (!hy2_io::set_fd_nonblocking(impl_->wake_pipe[0]) ||
        !hy2_io::set_fd_nonblocking(impl_->wake_pipe[1])) {
        return false;
    }
    impl_->mailbox->attach_pipe(impl_->wake_pipe[1]);

    impl_->fd = ::socket(family, SOCK_DGRAM, 0);
    if (impl_->fd < 0) return false;
    hy2_io::set_fd_cloexec(impl_->fd);
    int yes = 1;
    ::setsockopt(impl_->fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
    if (family == AF_INET6) {
        int v6only = 1;
        if (::setsockopt(impl_->fd, IPPROTO_IPV6, IPV6_V6ONLY, &v6only,
                         sizeof(v6only)) < 0) {
            return false;
        }
    }
    set_nosigpipe(impl_->fd);
    if (!hy2_io::set_fd_nonblocking(impl_->fd)) return false;
    set_udp_socket_buffers(impl_->fd);

    if (::bind(impl_->fd, reinterpret_cast<const sockaddr*>(&impl_->bind_addr),
               impl_->bind_addr_len) < 0) {
        return false;
    }

    if (!impl_->poller.add(impl_->wake_pipe[0], kTokWakePipe, hy2_io::kEvRead) ||
        !impl_->poller.add(impl_->fd, kTokQuicUdp, hy2_io::kEvRead)) {
        return false;
    }

    ensure_lsquic_global_init();

    struct lsquic_engine_settings settings{};
    lsquic_engine_init_settings(&settings, LSENG_HTTP_SERVER);
    settings.es_datagrams = 1;
    settings.es_ext_http_prio = 0;
    settings.es_init_max_streams_bidi = 256;
    settings.es_init_max_data = kHy2InitConnWindow;
    settings.es_init_max_stream_data_bidi_remote = kHy2InitStreamWindow;
    settings.es_init_max_stream_data_bidi_local = kHy2InitStreamWindow;
    settings.es_max_cfcw = kHy2MaxConnWindow;
    settings.es_max_sfcw = kHy2MaxStreamWindow;
    settings.es_idle_timeout = kHy2QuicIdleTimeoutSec;
    settings.es_max_batch_size = static_cast<unsigned>(hy2_io::UdpIoScratch::kBatchSize);
    settings.es_ua = "kerlico/hy2";
    apply_hy2_plpmtu_settings(settings, family, impl_->salamander.enabled());
    hy2_internal::apply_hy2_congestion_settings(settings, impl_->congestion, impl_->loss_mode);

    static const struct lsquic_stream_if kServerStreamIf = [] {
        struct lsquic_stream_if sif{};
        sif.on_new_conn = Impl::on_new_conn;
        sif.on_conn_closed = Impl::on_conn_closed;
        sif.on_new_stream = Impl::on_new_stream;
        sif.on_read = Impl::on_read;
        sif.on_write = Impl::on_write;
        sif.on_close = Impl::on_close;
        sif.on_dg_write = Impl::on_dg_write;
        sif.on_datagram = Impl::on_datagram;
        sif.on_reset = Impl::on_reset;
        return sif;
    }();

    struct lsquic_engine_api api{};
    api.ea_settings = &settings;
    api.ea_stream_if = &kServerStreamIf;
    api.ea_stream_if_ctx = impl_.get();
    api.ea_packets_out = Impl::send_packets;
    api.ea_packets_out_ctx = impl_.get();
    api.ea_pmi = hy2_io::Hy2PackoutPool::iface();
    api.ea_pmi_ctx = &impl_->packout_pool;
    api.ea_hsi_if = &kHy2HsetIf;
    api.ea_hsi_ctx = impl_.get();
    api.ea_get_ssl_ctx = Impl::get_ssl_ctx;

    impl_->engine = lsquic_engine_new(LSENG_HTTP_SERVER, &api);
    if (!impl_->engine) return false;

    impl_->event_thread = CompactThread([this]() { impl_->event_loop(); });
    return true;
}

// ====================================================== make_hy2_landing ===

namespace {

bool parse_hysteria_udp_header(std::string_view val) noexcept {
    return ascii_ieq(val, "true") || val == "1" || ascii_ieq(val, "t");
}

class Hy2ClientSession : public std::enable_shared_from_this<Hy2ClientSession> {
public:
    struct UdpAssocQueue {
        std::mutex mutex;
        std::condition_variable cv;
        std::deque<StagedUdpDatagram> packets;
        uint8_t* parked_dst{nullptr};
        size_t parked_cap{0};
        size_t parked_got{0};
        bool parked_filled{false};
        bool parked_overflow{false};
        bool closed{false};
        bool aborted{false};
        std::atomic<int64_t> last_active_ms{hy2_io::steady_now_ms()};

        void touch() noexcept {
            last_active_ms.store(hy2_io::steady_now_ms(), std::memory_order_relaxed);
        }

        void deliver_from_engine(const uint8_t* data, size_t len) {
            touch();
            {
                std::lock_guard<std::mutex> lock(mutex);
                if (closed) return;
                if (parked_dst != nullptr && packets.empty()) {
                    if (len > parked_cap) {
                        parked_overflow = true;
                    } else {
                        if (len > 0) std::memcpy(parked_dst, data, len);
                        parked_got = len;
                    }
                    parked_filled = true;
                    parked_dst = nullptr;
                    parked_cap = 0;
                } else {
                    if (packets.size() >= kMaxTargetQueuedUdpPkts) return;
                    packets.emplace_back(data, len);
                }
            }
            cv.notify_one();
        }
    };

    Hy2ClientSession(Hy2LandingConfig cfg, sockaddr_storage peer_sa, int family)
        : cfg_(std::move(cfg)),
          peer_sa_(peer_sa),
          family_(family),
          salamander_(cfg_.obfs_password) {}

    ~Hy2ClientSession() {
        shutdown_session();
        if (event_thread_.joinable()) {
            event_thread_.join();
        }
        mailbox_->shutdown();
        {
            std::lock_guard<std::mutex> lock(client_dg_out_mu_);
            for (hy2_io::DatagramSlab* s : client_dg_staging_) delete s;
            client_dg_staging_.clear();
            for (hy2_io::DatagramSlab* s : client_dg_recycle_) delete s;
            client_dg_recycle_.clear();
        }
        dg_active_.reset(dg_slab_pool_);
        for (hy2_io::DatagramSlab* s : dg_slabs_) {
            dg_slab_pool_.release(s);
        }
        dg_slabs_.clear();
        poller_.close();
        if (engine_) {
            lsquic_engine_destroy(engine_);
            engine_ = nullptr;
        }
        packout_pool_.clear();
        if (fd_ >= 0) {
            ::close(fd_);
            fd_ = -1;
        }
        for (int i = 0; i < 2; ++i) {
            if (wake_pipe_[i] >= 0) {
                ::close(wake_pipe_[i]);
                wake_pipe_[i] = -1;
            }
        }
        if (ssl_ctx_) {
            SSL_CTX_free(ssl_ctx_);
            ssl_ctx_ = nullptr;
        }
    }

    bool connect_and_authenticate() {
        ssl_ctx_ = SSL_CTX_new(TLS_client_method());
        if (!ssl_ctx_) return false;
        SSL_CTX_set_min_proto_version(ssl_ctx_, TLS1_3_VERSION);
        SSL_CTX_set_max_proto_version(ssl_ctx_, TLS1_3_VERSION);
        if (SSL_CTX_set_alpn_protos(ssl_ctx_, kH3Alpn, sizeof(kH3Alpn) - 1) !=
            0) {
            return false;
        }

        std::string sni = cfg_.server_name.empty()
                              ? strip_brackets(cfg_.address)
                              : strip_brackets(cfg_.server_name);
        if (sni.empty()) return false;

        if (cfg_.insecure) {
            SSL_CTX_set_verify(ssl_ctx_, SSL_VERIFY_NONE, nullptr);
        } else {
            SSL_CTX_set_verify(ssl_ctx_, SSL_VERIFY_PEER, nullptr);
            if (!cfg_.ca_pem.empty()) {
                X509_STORE* store = SSL_CTX_get_cert_store(ssl_ctx_);
                if (!store) return false;
                BIO* bio = ::BIO_new_mem_buf(cfg_.ca_pem.data(),
                                             int(cfg_.ca_pem.size()));
                if (!bio) return false;
                int loaded = 0;
                while (X509* ca =
                           PEM_read_bio_X509(bio, nullptr, nullptr, nullptr)) {
                    if (X509_STORE_add_cert(store, ca) == 1) ++loaded;
                    X509_free(ca);
                }
                ERR_clear_error();
                ::BIO_free(bio);
                if (loaded == 0) return false;
            } else {
                SSL_CTX_set_default_verify_paths(ssl_ctx_);
            }
            X509_VERIFY_PARAM* vpm = SSL_CTX_get0_param(ssl_ctx_);
            if (vpm) {
                if (dns_wire::ip_literal_family(sni) != 0) {
                    if (X509_VERIFY_PARAM_set1_ip_asc(vpm, sni.c_str()) != 1) {
                        return false;
                    }
                } else {
                    if (X509_VERIFY_PARAM_set1_host(vpm, sni.c_str(),
                                                    sni.size()) != 1) {
                        return false;
                    }
                }
            }
        }

        if (!poller_.open()) return false;
        if (::pipe(wake_pipe_) != 0) return false;
        hy2_io::set_fd_cloexec(wake_pipe_[0]);
        hy2_io::set_fd_cloexec(wake_pipe_[1]);
        if (!hy2_io::set_fd_nonblocking(wake_pipe_[0]) ||
            !hy2_io::set_fd_nonblocking(wake_pipe_[1])) {
            return false;
        }
        mailbox_->attach_pipe(wake_pipe_[1]);

        fd_ = ::socket(family_, SOCK_DGRAM, 0);
        if (fd_ < 0) return false;
        hy2_io::set_fd_cloexec(fd_);
        if (family_ == AF_INET6) {
            int v6only = 1;
            ::setsockopt(fd_, IPPROTO_IPV6, IPV6_V6ONLY, &v6only,
                         sizeof(v6only));
        }
        set_nosigpipe(fd_);
        if (!hy2_io::set_fd_nonblocking(fd_)) return false;
        set_udp_socket_buffers(fd_);

        std::memset(&local_sa_, 0, sizeof(local_sa_));
        if (family_ == AF_INET) {
            auto* sin = reinterpret_cast<sockaddr_in*>(&local_sa_);
            sin->sin_family = AF_INET;
            sin->sin_addr.s_addr = htonl(INADDR_ANY);
            sin->sin_port = 0;
            local_sa_len_ = sizeof(sockaddr_in);
        } else {
            auto* sin6 = reinterpret_cast<sockaddr_in6*>(&local_sa_);
            sin6->sin6_family = AF_INET6;
            sin6->sin6_addr = in6addr_any;
            sin6->sin6_port = 0;
            local_sa_len_ = sizeof(sockaddr_in6);
        }
        if (::bind(fd_, reinterpret_cast<const sockaddr*>(&local_sa_),
                   local_sa_len_) < 0) {
            return false;
        }
        socklen_t got_len = sizeof(local_sa_);
        if (::getsockname(fd_, reinterpret_cast<sockaddr*>(&local_sa_),
                          &got_len) == 0) {
            local_sa_len_ = got_len;
        }

        if (!poller_.add(wake_pipe_[0], kTokWakePipe, hy2_io::kEvRead) ||
            !poller_.add(fd_, kTokQuicUdp, hy2_io::kEvRead)) {
            return false;
        }

        ensure_lsquic_global_init();

        struct lsquic_engine_settings settings{};
        lsquic_engine_init_settings(&settings, LSENG_HTTP);
        settings.es_datagrams = 1;
        settings.es_ext_http_prio = 0;
        settings.es_handshake_to = 5 * 1000 * 1000;
        settings.es_init_max_streams_bidi = 256;
        settings.es_init_max_data = kHy2InitConnWindow;
        settings.es_init_max_stream_data_bidi_local = kHy2InitStreamWindow;
        settings.es_init_max_stream_data_bidi_remote = kHy2InitStreamWindow;
        settings.es_max_cfcw = kHy2MaxConnWindow;
        settings.es_max_sfcw = kHy2MaxStreamWindow;
        settings.es_idle_timeout = kHy2QuicIdleTimeoutSec;
        settings.es_max_batch_size = static_cast<unsigned>(hy2_io::UdpIoScratch::kBatchSize);
        settings.es_ping_period = 15;
        settings.es_ping_without_streams = 1;
        settings.es_ua = "kerlico/hy2";
        apply_hy2_plpmtu_settings(settings, family_, salamander_.enabled());
        hy2_internal::apply_hy2_congestion_settings(settings, cfg_.congestion, cfg_.loss_mode);

        static const struct lsquic_stream_if kClientStreamIf = [] {
            struct lsquic_stream_if sif{};
            sif.on_new_conn = Hy2ClientSession::on_new_conn;
            sif.on_goaway_received = Hy2ClientSession::on_goaway_received;
            sif.on_conn_closed = Hy2ClientSession::on_conn_closed;
            sif.on_new_stream = Hy2ClientSession::on_new_stream;
            sif.on_read = Hy2ClientSession::on_read;
            sif.on_write = Hy2ClientSession::on_write;
            sif.on_close = Hy2ClientSession::on_close;
            sif.on_dg_write = Hy2ClientSession::on_dg_write;
            sif.on_datagram = Hy2ClientSession::on_datagram;
            sif.on_hsk_done = Hy2ClientSession::on_hsk_done;
            sif.on_reset = Hy2ClientSession::on_reset;
            return sif;
        }();

        struct lsquic_engine_api api{};
        api.ea_settings = &settings;
        api.ea_stream_if = &kClientStreamIf;
        api.ea_stream_if_ctx = this;
        api.ea_packets_out = Hy2ClientSession::send_packets;
        api.ea_packets_out_ctx = this;
        api.ea_pmi = hy2_io::Hy2PackoutPool::iface();
        api.ea_pmi_ctx = &packout_pool_;
        api.ea_hsi_if = &kHy2HsetIf;
        api.ea_hsi_ctx = this;
        api.ea_get_ssl_ctx = Hy2ClientSession::get_ssl_ctx;

        engine_ = lsquic_engine_new(LSENG_HTTP, &api);
        if (!engine_) return false;

        lsquic_conn_t* c = lsquic_engine_connect(
            engine_, LSQVER_I001,
            reinterpret_cast<const sockaddr*>(&local_sa_),
            reinterpret_cast<const sockaddr*>(&peer_sa_),
            /*peer_ctx=*/this,
            /*conn_ctx=*/reinterpret_cast<lsquic_conn_ctx_t*>(this),
            sni.c_str(), /*base_plpmtu=*/0, nullptr, 0, nullptr, 0);
        if (!c) return false;
        lsquic_engine_process_conns(engine_);

        event_thread_ = CompactThread([this]() { event_loop(); });

        std::unique_lock<std::mutex> lock(state_mutex_);
        const bool done = auth_cv_.wait_for(lock, kHandshakeTimeout, [&] {
            return auth_finished_ || conn_closed_;
        });
        if (!done || !auth_ok_ || conn_closed_) {
            lock.unlock();
            shutdown_session();
            return false;
        }
        return true;
    }

    bool is_healthy() const noexcept {
        return alive_.load(std::memory_order_acquire) &&
               !conn_closed_atomic_.load(std::memory_order_acquire);
    }

    bool is_going_away() const noexcept {
        return going_away_atomic_.load(std::memory_order_acquire);
    }

    bool can_accept_new_flows() const noexcept {
        return is_healthy() && !is_going_away();
    }

    void mark_going_away() noexcept {
        going_away_atomic_.store(true, std::memory_order_release);
    }

    bool peer_allows_udp() const noexcept {
        return udp_enabled_.load(std::memory_order_acquire);
    }

    std::shared_ptr<QuicTcpBridge> open_tcp_stream(const std::string& host,
                                                   uint16_t port,
                                                   bool* out_peer_replied = nullptr) {
        if (out_peer_replied) *out_peer_replied = false;
        if (!can_accept_new_flows()) return nullptr;
        auto req_frame = encode_tcp_request(host, port);
        if (!req_frame.has_value()) return nullptr;

        auto bridge = std::make_shared<QuicTcpBridge>();
        bridge->tx_buf.push_back(req_frame->data(), req_frame->size());

        mailbox_->post_task([this, bridge]() {
            if (conn_closed_ || going_away_ || !conn_) {
                bridge->mark_engine_closed();
                return;
            }
            const enum LSQUIC_CONN_STATUS st =
                lsquic_conn_status(conn_, nullptr, 0);
            if (st != LSCONN_ST_CONNECTED) {
                if (st == LSCONN_ST_GOING_AWAY ||
                    st == LSCONN_ST_PEER_GOING_AWAY) {
                    going_away_ = true;
                    going_away_atomic_.store(true, std::memory_order_release);
                } else {
                    conn_closed_atomic_.store(true, std::memory_order_release);
                }
                bridge->mark_engine_closed();
                return;
            }
            pending_tcp_bridges_.push_back(bridge);
            lsquic_conn_make_stream(conn_);
        });

        std::unique_lock<std::mutex> lock(bridge->mutex);
        const bool got = bridge->rx_cv.wait_for(lock, kHandshakeTimeout, [&] {
            return bridge->resp_ready || bridge->engine_closed ||
                   bridge->remote_eof;
        });
        if (out_peer_replied) {
            *out_peer_replied = bridge->resp_received;
        }
        if (!got || !bridge->resp_ok) {
            lock.unlock();
            bridge->request_abort();
            return nullptr;
        }
        return bridge;
    }

    std::pair<uint32_t, std::shared_ptr<UdpAssocQueue>> open_udp_association() {
        if (!can_accept_new_flows() || !peer_allows_udp()) return {0, nullptr};
        uint32_t sid =
            next_udp_session_id_.fetch_add(1, std::memory_order_relaxed);
        if (sid == 0) {
            sid = next_udp_session_id_.fetch_add(1, std::memory_order_relaxed);
        }
        auto q = std::make_shared<UdpAssocQueue>();
        {
            std::lock_guard<std::mutex> lock(udp_mutex_);
            if (!can_accept_new_flows()) return {0, nullptr};
            udp_assocs_.insert_or_assign(sid, q);
            mru_udp_sid_ = sid;
            mru_udp_q_ = q;
        }
        return {sid, q};
    }

    void close_udp_association(uint32_t sid, bool is_abort = false) {
        std::shared_ptr<UdpAssocQueue> q;
        {
            std::lock_guard<std::mutex> lock(udp_mutex_);
            if (auto* found = udp_assocs_.find(sid)) {
                q = *found;
                udp_assocs_.erase(sid);
            }
            if (mru_udp_sid_ == sid) {
                mru_udp_sid_ = 0;
                mru_udp_q_.reset();
            }
        }
        if (q) {
            {
                std::lock_guard<std::mutex> lock(q->mutex);
                q->closed = true;
                if (is_abort) {
                    q->aborted = true;
                    q->packets.clear();
                }
            }
            q->cv.notify_all();
        }
    }

    // Zero-closure, slab-pooled outgoing UDP send with coalesced wakeup!
    bool send_udp_datagram_fast(
        const std::shared_ptr<const hy2_io::PreencodedUdpRoute>& route,
        const uint8_t* data, size_t len) {
        if (!is_healthy() || len > kMaxUdpPayload) return false;
        hy2_io::DatagramSlab* slab = nullptr;
        {
            std::lock_guard<std::mutex> lock(client_dg_out_mu_);
            if (client_dg_staging_.size() >= kMaxConnOutDatagrams) return true;
            if (!client_dg_recycle_.empty()) [[likely]] {
                slab = client_dg_recycle_.back();
                client_dg_recycle_.pop_back();
            }
        }
        if (!slab) slab = new hy2_io::DatagramSlab();
        fill_slab_from_payload(slab, route, data, len);

        bool need_wake = false;
        {
            std::lock_guard<std::mutex> lock(client_dg_out_mu_);
            if (!is_healthy() || client_dg_staging_.size() >= kMaxConnOutDatagrams) {
                if (slab->is_jumbo) {
                    slab->jumbo_payload.release();
                    slab->is_jumbo = false;
                }
                slab->route_keepalive.reset();
                if (client_dg_recycle_.size() < 256) {
                    client_dg_recycle_.push_back(slab);
                } else {
                    delete slab;
                }
                return is_healthy();
            }
            need_wake = client_dg_staging_.empty();
            client_dg_staging_.push_back(slab);
        }
        if (need_wake) {
            mailbox_->wake();
        }
        return true;
    }

    void shutdown_session() {
        if (!alive_.exchange(false, std::memory_order_acq_rel)) return;
        mailbox_->wake();
    }

private:
    struct ClientStreamCtx {
        Hy2ClientSession* self{nullptr};
        bool is_auth{false};
        bool auth_headers_sent{false};
        bool auth_headers_recvd{false};
        bool resp_parsed{false};
        bool fin_sent{false};
        std::vector<uint8_t> resp_buf;
        std::shared_ptr<QuicTcpBridge> bridge;
    };

    void recycle_client_slab(hy2_io::DatagramSlab* s) noexcept {
        if (!s) return;
        if (s->is_jumbo) {
            s->jumbo_payload.release();
            s->is_jumbo = false;
        }
        s->route_keepalive.reset();
        std::lock_guard<std::mutex> lock(client_dg_out_mu_);
        if (client_dg_recycle_.size() < 256) {
            client_dg_recycle_.push_back(s);
        } else {
            delete s;
        }
    }

    void pull_client_staged_datagrams() {
        std::vector<hy2_io::DatagramSlab*> incoming;
        {
            std::lock_guard<std::mutex> lock(client_dg_out_mu_);
            if (client_dg_staging_.empty()) return;
            incoming.swap(client_dg_staging_);
        }
        bool added = false;
        for (hy2_io::DatagramSlab* s : incoming) {
            if (!conn_closed_ && conn_ &&
                dg_slabs_.size() < kMaxConnOutDatagrams) [[likely]] {
                dg_slabs_.push_back(s);
                added = true;
            } else {
                recycle_client_slab(s);
            }
        }
        if (added && conn_) {
            sync_conn_datagram_want(conn_, dg_slabs_, dg_active_);
        }
    }

    void fail_and_wake_all() {
        conn_closed_atomic_.store(true, std::memory_order_release);
        {
            std::lock_guard<std::mutex> lock(state_mutex_);
            conn_closed_ = true;
        }
        auth_cv_.notify_all();

        for (auto& br : pending_tcp_bridges_) {
            if (br) br->mark_engine_closed();
        }
        pending_tcp_bridges_.clear();

        if (dg_active_.slab) {
            recycle_client_slab(dg_active_.slab);
            dg_active_.slab = nullptr;
            dg_active_.count = 0;
        }
        for (hy2_io::DatagramSlab* s : dg_slabs_) {
            recycle_client_slab(s);
        }
        dg_slabs_.clear();

        active_tcp_bridges_.for_each([&](const uintptr_t&,
                                         const std::shared_ptr<QuicTcpBridge>& br) {
            if (br) br->mark_engine_closed();
        });
        active_tcp_bridges_.clear();

        std::vector<std::shared_ptr<UdpAssocQueue>> qs;
        {
            std::lock_guard<std::mutex> lock(udp_mutex_);
            udp_assocs_.for_each([&](const uint32_t&,
                                     const std::shared_ptr<UdpAssocQueue>& q) {
                qs.push_back(q);
            });
            udp_assocs_.clear();
            mru_udp_sid_ = 0;
            mru_udp_q_.reset();
        }
        for (auto& q : qs) {
            {
                std::lock_guard<std::mutex> lock(q->mutex);
                q->closed = true;
                q->aborted = true;
            }
            q->cv.notify_all();
        }
    }

    // --- lsquic client callbacks ---

    static SSL_CTX* get_ssl_ctx(void* peer_ctx, const sockaddr* /*local*/) {
        auto* self = static_cast<Hy2ClientSession*>(peer_ctx);
        return self ? self->ssl_ctx_ : nullptr;
    }

    static int send_packets(void* ctx, const struct lsquic_out_spec* specs,
                            unsigned count) {
        auto* self = static_cast<Hy2ClientSession*>(ctx);
        return hy2_io::send_quic_packets_io(self->fd_, self->salamander_,
                                            self->udp_scratch_, specs, count,
                                            /*ignore_send_err=*/false);
    }

    static lsquic_conn_ctx_t* on_new_conn(void* stream_if_ctx,
                                          lsquic_conn_t* c) {
        auto* self = static_cast<Hy2ClientSession*>(stream_if_ctx);
        self->conn_ = c;
        lsquic_conn_make_stream(c);
        return reinterpret_cast<lsquic_conn_ctx_t*>(self);
    }

    static void on_goaway_received(lsquic_conn_t* c) {
        auto* self =
            reinterpret_cast<Hy2ClientSession*>(lsquic_conn_get_ctx(c));
        if (!self) return;
        self->going_away_ = true;
        self->going_away_atomic_.store(true, std::memory_order_release);
        for (auto& br : self->pending_tcp_bridges_) {
            if (br) br->mark_engine_closed();
        }
        self->pending_tcp_bridges_.clear();
    }

    static void on_hsk_done(lsquic_conn_t* c, enum lsquic_hsk_status status) {
        auto* self =
            reinterpret_cast<Hy2ClientSession*>(lsquic_conn_get_ctx(c));
        if (!self) return;
        if (status != LSQ_HSK_OK && status != LSQ_HSK_RESUMED_OK) {
            self->fail_and_wake_all();
        }
    }

    static void on_conn_closed(lsquic_conn_t* c) {
        auto* self =
            reinterpret_cast<Hy2ClientSession*>(lsquic_conn_get_ctx(c));
        if (!self) return;
        lsquic_conn_set_ctx(c, nullptr);
        self->conn_ = nullptr;
        self->fail_and_wake_all();
    }

    static lsquic_stream_ctx_t* on_new_stream(void* stream_if_ctx,
                                              lsquic_stream_t* s) {
        auto* self = static_cast<Hy2ClientSession*>(stream_if_ctx);
        if (!s) {
            self->going_away_ = true;
            self->going_away_atomic_.store(true, std::memory_order_release);
            if (!self->pending_tcp_bridges_.empty()) {
                auto br = std::move(self->pending_tcp_bridges_.front());
                self->pending_tcp_bridges_.pop_front();
                if (br) br->mark_engine_closed();
            }
            return nullptr;
        }

        auto* sctx = new ClientStreamCtx();
        sctx->self = self;
        if (!self->auth_stream_opened_) {
            self->auth_stream_opened_ = true;
            sctx->is_auth = true;
            lsquic_stream_wantwrite(s, 1);
            lsquic_stream_wantread(s, 1);
            return reinterpret_cast<lsquic_stream_ctx_t*>(sctx);
        }

        hy2_lsquic_stream_make_raw(s);
        sctx->is_auth = false;
        if (self->pending_tcp_bridges_.empty()) {
            delete sctx;
            hy2_lsquic_stream_reset_and_close(s);
            return nullptr;
        }

        auto bridge = std::move(self->pending_tcp_bridges_.front());
        self->pending_tcp_bridges_.pop_front();
        {
            std::lock_guard<std::mutex> lock(bridge->mutex);
            if (bridge->aborted || bridge->owner_done) {
                delete sctx;
                hy2_lsquic_stream_reset_and_close(s);
                return nullptr;
            }
            bridge->stream = s;
            bridge->mailbox = self->mailbox_;
        }
        sctx->bridge = bridge;
        self->active_tcp_bridges_.insert_or_assign(
            reinterpret_cast<uintptr_t>(bridge.get()), bridge);
        lsquic_stream_wantwrite(s, 1);
        lsquic_stream_wantread(s, 1);
        return reinterpret_cast<lsquic_stream_ctx_t*>(sctx);
    }

    static void on_write(lsquic_stream_t* s, lsquic_stream_ctx_t* h) {
        auto* sctx = reinterpret_cast<ClientStreamCtx*>(h);
        if (!sctx || !sctx->self) {
            lsquic_stream_wantwrite(s, 0);
            return;
        }
        if (sctx->is_auth) [[unlikely]] {
            if (!sctx->auth_headers_sent) {
                sctx->auth_headers_sent = true;
                std::string pad = random_ascii_padding(256, 512);
                PackedHttpHeaders packed;
                packed.add(":method", "POST");
                packed.add(":scheme", "https");
                packed.add(":authority", "hysteria");
                packed.add(":path", "/auth");
                packed.add("hysteria-auth", sctx->self->cfg_.password);
                packed.add("hysteria-cc-rx", "0");
                packed.add("hysteria-padding", pad);
                auto view = packed.view();
                if (lsquic_stream_send_headers(s, &view, 1) != 0) {
                    lsquic_stream_close(s);
                    sctx->self->fail_and_wake_all();
                    return;
                }
                lsquic_stream_flush(s);
                lsquic_stream_shutdown(s, 1);
            }
            lsquic_stream_wantwrite(s, 0);
            return;
        }

        if (sctx->bridge) {
            flush_bridge_on_engine(s, sctx->bridge, sctx->fin_sent);
        } else {
            lsquic_stream_wantwrite(s, 0);
        }
    }

    static void on_read(lsquic_stream_t* s, lsquic_stream_ctx_t* h) {
        auto* sctx = reinterpret_cast<ClientStreamCtx*>(h);
        if (!sctx || !sctx->self) {
            lsquic_stream_close(s);
            return;
        }
        Hy2ClientSession* self = sctx->self;

        if (sctx->is_auth) [[unlikely]] {
            if (!sctx->auth_headers_recvd) {
                auto* hset = static_cast<HeaderSet*>(lsquic_stream_get_hset(s));
                if (hset) {
                    sctx->auth_headers_recvd = true;
                    const std::string& st = hset->headers.status;
                    const bool status_233 =
                        (st == "233" || st.rfind("233 ", 0) == 0);
                    const bool udp_ok =
                        parse_hysteria_udp_header(hset->headers.hysteria_udp);
                    hsi_discard(hset);

                    self->udp_enabled_.store(udp_ok, std::memory_order_release);
                    {
                        std::lock_guard<std::mutex> lock(self->state_mutex_);
                        self->auth_ok_ = status_233;
                        self->auth_finished_ = true;
                    }
                    self->auth_cv_.notify_all();
                }
            }
            uint8_t discard[4096];
            const ssize_t n = lsquic_stream_read(s, discard, sizeof(discard));
            if (n == 0 || (n < 0 && errno != EWOULDBLOCK && errno != EAGAIN)) {
                if (!sctx->auth_headers_recvd) {
                    {
                        std::lock_guard<std::mutex> lock(self->state_mutex_);
                        self->auth_ok_ = false;
                        self->auth_finished_ = true;
                    }
                    self->auth_cv_.notify_all();
                }
                lsquic_stream_close(s);
            }
            return;
        }

        if (sctx->resp_parsed) [[likely]] {
            if (sctx->bridge) {
                drain_quic_stream_to_bridge(
                    s, sctx->bridge, self->rx_scratch_.data(),
                    self->rx_scratch_.capacity());
            }
            return;
        }

        uint8_t* const scratch = self->rx_scratch_.data();
        const ssize_t n =
            lsquic_stream_read(s, scratch, self->rx_scratch_.capacity());
        if (n < 0) {
            if (errno == EWOULDBLOCK || errno == EAGAIN) return;
            if (sctx->bridge) sctx->bridge->mark_remote_eof(true);
            lsquic_stream_close(s);
            return;
        }
        if (n == 0) {
            lsquic_stream_wantread(s, 0);
            lsquic_stream_shutdown(s, 0);
            if (sctx->bridge) sctx->bridge->mark_remote_eof(false);
            return;
        }

        sctx->resp_buf.insert(sctx->resp_buf.end(), scratch, scratch + n);
        bool ok = false;
        size_t consumed = 0;
        const FrameParse fp = try_parse_tcp_response(
            sctx->resp_buf.data(), sctx->resp_buf.size(), ok, consumed);
        if (fp == FrameParse::NeedMore) {
            if (sctx->resp_buf.size() > kMaxMessageLen + kMaxPaddingLen + 32) {
                if (sctx->bridge) sctx->bridge->mark_remote_eof(true);
                hy2_lsquic_stream_reset_and_close(s);
            }
            return;
        }
        if (fp == FrameParse::Invalid || !ok) {
            if (sctx->bridge) {
                {
                    std::lock_guard<std::mutex> lock(sctx->bridge->mutex);
                    if (fp == FrameParse::Ok) {
                        sctx->bridge->resp_received = true;
                    }
                    sctx->bridge->resp_ready = true;
                    sctx->bridge->resp_ok = false;
                }
                sctx->bridge->rx_cv.notify_all();
            }
            hy2_lsquic_stream_reset_and_close(s);
            return;
        }

        sctx->resp_parsed = true;
        if (sctx->bridge) {
            bool pause_initial = false;
            {
                std::lock_guard<std::mutex> lock(sctx->bridge->mutex);
                sctx->bridge->resp_received = true;
                sctx->bridge->resp_ready = true;
                sctx->bridge->resp_ok = true;
                if (consumed < sctx->resp_buf.size()) {
                    sctx->bridge->rx_pipe.push_back(
                        sctx->resp_buf.data() + consumed,
                        sctx->resp_buf.size() - consumed);
                    if (sctx->bridge->rx_pipe.size() >= kMaxStreamBacklog) {
                        sctx->bridge->rx_paused = true;
                        pause_initial = true;
                    }
                }
            }
            sctx->bridge->rx_cv.notify_all();
            if (pause_initial) {
                lsquic_stream_wantread(s, 0);
            }
        }
        std::vector<uint8_t>().swap(sctx->resp_buf);
    }

    static void on_reset(lsquic_stream_t* s, lsquic_stream_ctx_t* h,
                         int how) {
        auto* sctx = reinterpret_cast<ClientStreamCtx*>(h);
        if (!sctx || !sctx->bridge) return;
        if (how != 1) {
            sctx->bridge->mark_remote_eof(true);
            (void)lsquic_stream_shutdown(s, 0);
        }
        if (how != 0) {
            sctx->bridge->mark_write_reset();
            (void)lsquic_stream_shutdown(s, 1);
        }
    }

    static void on_close(lsquic_stream_t* /*s*/, lsquic_stream_ctx_t* h) {
        auto* sctx = reinterpret_cast<ClientStreamCtx*>(h);
        if (!sctx) return;
        if (sctx->bridge) {
            if (sctx->self) {
                sctx->self->active_tcp_bridges_.erase(
                    reinterpret_cast<uintptr_t>(sctx->bridge.get()));
            }
            sctx->bridge->mark_engine_closed();
        }
        delete sctx;
    }

    static void on_datagram(lsquic_conn_t* c, const void* buf, size_t sz) {
        auto* self =
            reinterpret_cast<Hy2ClientSession*>(lsquic_conn_get_ctx(c));
        if (!self) return;

        hy2_io::Hy2UdpFrameSpan span;
        if (!hy2_io::parse_hy2_udp_frame_span(static_cast<const uint8_t*>(buf), sz, span)) {
            return;
        }

        const uint8_t* payload_ptr = span.payload;
        size_t payload_len = span.payload_len;
        std::optional<ReassembledDatagram> reassembled;
        if (span.frag_count > 1) [[unlikely]] {
            std::string_view host_sv;
            uint16_t port = 0;
            if (!hy2_io::split_hy2_address_sv(span.address, host_sv, port)) return;
            reassembled = self->reassembler_.push_fragment(
                span, host_sv, port, self->client_now_ms_);
            if (!reassembled.has_value()) return;
            payload_ptr = reassembled->payload.data();
            payload_len = reassembled->payload_len;
        } else {
            // Still validate wire address syntax per spec without heap allocation!
            std::string_view host_sv;
            uint16_t port = 0;
            if (!hy2_io::split_hy2_address_sv(span.address, host_sv, port)) return;
        }

        std::shared_ptr<UdpAssocQueue> q;
        {
            std::lock_guard<std::mutex> lock(self->udp_mutex_);
            if (self->mru_udp_sid_ == span.session_id && self->mru_udp_q_) [[likely]] {
                q = self->mru_udp_q_;
            } else if (auto* found = self->udp_assocs_.find(span.session_id)) {
                q = *found;
                self->mru_udp_sid_ = span.session_id;
                self->mru_udp_q_ = q;
            }
        }
        if (!q) return;
        q->deliver_from_engine(payload_ptr, payload_len);
    }

    static ssize_t on_dg_write(lsquic_conn_t* c, void* buf, size_t sz) {
        auto* self =
            reinterpret_cast<Hy2ClientSession*>(lsquic_conn_get_ctx(c));
        if (!self) {
            lsquic_conn_want_datagram_write(c, 0);
            return -1;
        }
        // Recycle slabs into the cross-thread client pool instead of engine-only pool.
        if (self->dg_active_.empty() && !self->dg_slabs_.empty()) {
            hy2_io::DatagramSlab* front = self->dg_slabs_.front();
            if (!front->is_jumbo && front->inline_frame_len > 0 &&
                front->inline_frame_len <= sz) [[likely]] {
                const size_t flen = front->inline_frame_len;
                std::memcpy(buf, front->inline_buf, flen);
                self->dg_slabs_.pop_front();
                self->recycle_client_slab(front);
                sync_conn_datagram_want(c, self->dg_slabs_, self->dg_active_);
                return static_cast<ssize_t>(flen);
            }
        }
        const ssize_t res = write_next_pooled_datagram(
            c, buf, sz, self->dg_slabs_, self->dg_active_,
            self->next_packet_id_, self->dg_slab_pool_);
        while (hy2_io::DatagramSlab* released = self->dg_slab_pool_.try_pop_free()) {
            self->recycle_client_slab(released);
        }
        return res;
    }

    void drain_client_mailbox(int pipe_read_fd,
                              std::vector<BridgeSignalCmd>& br_buf,
                              std::vector<AdoptedTcpCmd>& tcp_buf,
                              std::vector<FallbackUdpReplyCmd>& udp_buf,
                              std::vector<std::function<void()>>& task_buf) {
        mailbox_->swap_out(pipe_read_fd, br_buf, tcp_buf, udp_buf, task_buf);
        pull_client_staged_datagrams();
        for (auto& sc : br_buf) {
            if (auto br = sc.bridge.lock()) {
                br->apply_signal_on_engine(sc.sig);
            }
        }
        br_buf.clear();
        tcp_buf.clear();
        udp_buf.clear();
        for (auto& fn : task_buf) {
            if (fn) fn();
        }
        task_buf.clear();
    }

    void event_loop() {
        std::vector<BridgeSignalCmd> br_buf;
        std::vector<AdoptedTcpCmd> tcp_buf;
        std::vector<FallbackUdpReplyCmd> udp_buf;
        std::vector<std::function<void()>> task_buf;
        static constexpr size_t kMaxEvents = 64;
        hy2_io::PollerReadyEvent ready[kMaxEvents];

        while (alive_.load(std::memory_order_acquire) &&
               !conn_closed_atomic_.load(std::memory_order_acquire)) {
            client_now_ms_ = hy2_io::steady_now_ms();
            drain_client_mailbox(/*pipe_read_fd=*/-1, br_buf, tcp_buf, udp_buf, task_buf);
            lsquic_engine_process_conns(engine_);
            if (lsquic_engine_has_unsent_packets(engine_)) {
                lsquic_engine_send_unsent_packets(engine_);
            }

            const uint32_t want_quic =
                hy2_io::kEvRead |
                (lsquic_engine_has_unsent_packets(engine_) ? hy2_io::kEvWrite : 0u);
            if (want_quic != quic_poller_mask_) {
                if (poller_.update(kTokQuicUdp, want_quic)) {
                    quic_poller_mask_ = want_quic;
                }
            }

            if (!alive_.load(std::memory_order_acquire) ||
                conn_closed_atomic_.load(std::memory_order_acquire)) {
                break;
            }

            int diff_us = 0;
            int64_t wait_us = 50'000;
            if (lsquic_engine_earliest_adv_tick(engine_, &diff_us)) {
                wait_us = (diff_us <= 0) ? 0 : std::min<int64_t>(50'000, diff_us);
            }

            const size_t n_ev = poller_.wait(ready, kMaxEvents, wait_us);
            if (n_ev == 0) continue;

            client_now_ms_ = hy2_io::steady_now_ms();
            for (size_t i = 0; i < n_ev; ++i) {
                if (ready[i].token == kTokWakePipe) {
                    drain_client_mailbox(wake_pipe_[0], br_buf, tcp_buf, udp_buf, task_buf);
                } else if (ready[i].token == kTokQuicUdp) {
                    if (ready[i].mask & hy2_io::kEvRead) {
                        hy2_io::recv_quic_packets_io(
                            fd_, engine_,
                            reinterpret_cast<const sockaddr*>(&local_sa_),
                            /*peer_ctx=*/this, salamander_, udp_scratch_);
                    }
                    if ((ready[i].mask & hy2_io::kEvWrite) &&
                        lsquic_engine_has_unsent_packets(engine_)) {
                        lsquic_engine_send_unsent_packets(engine_);
                    }
                }
            }
        }

        drain_client_mailbox(/*pipe_read_fd=*/-1, br_buf, tcp_buf, udp_buf, task_buf);
        if (conn_) {
            lsquic_conn_close(conn_);
            lsquic_engine_process_conns(engine_);
        }
        fail_and_wake_all();
    }

    Hy2LandingConfig cfg_;
    sockaddr_storage peer_sa_{};
    sockaddr_storage local_sa_{};
    socklen_t local_sa_len_{0};
    int family_{AF_INET};
    hy2_io::SalamanderCodec salamander_;
    hy2_io::UdpIoScratch udp_scratch_;
    AlignedRawBuf rx_scratch_{64 * 1024};
    int64_t client_now_ms_{hy2_io::steady_now_ms()};

    SSL_CTX* ssl_ctx_{nullptr};
    hy2_io::Hy2PackoutPool packout_pool_;
    hy2_io::DatagramSlabPool dg_slab_pool_;
    lsquic_engine_t* engine_{nullptr};
    lsquic_conn_t* conn_{nullptr};
    hy2_io::Hy2Poller poller_;
    uint32_t quic_poller_mask_{hy2_io::kEvRead};
    int fd_{-1};
    int wake_pipe_[2]{-1, -1};
    std::shared_ptr<EngineMailbox> mailbox_{std::make_shared<EngineMailbox>()};
    std::atomic<bool> alive_{true};
    std::atomic<bool> conn_closed_atomic_{false};
    std::atomic<bool> going_away_atomic_{false};
    std::atomic<bool> udp_enabled_{false};
    CompactThread event_thread_;

    std::mutex state_mutex_;
    std::condition_variable auth_cv_;
    bool auth_finished_{false};
    bool auth_ok_{false};
    bool conn_closed_{false};
    bool going_away_{false};
    bool auth_stream_opened_{false};

    std::deque<std::shared_ptr<QuicTcpBridge>> pending_tcp_bridges_;
    FlatHashMap<uintptr_t, std::shared_ptr<QuicTcpBridge>> active_tcp_bridges_;

    Hy2UdpReassembler reassembler_;
    uint16_t next_packet_id_{1};
    std::deque<hy2_io::DatagramSlab*> dg_slabs_;
    ActiveSlabFragmenter dg_active_;

    std::mutex client_dg_out_mu_;
    std::vector<hy2_io::DatagramSlab*> client_dg_staging_;
    std::vector<hy2_io::DatagramSlab*> client_dg_recycle_;

    std::atomic<uint32_t> next_udp_session_id_{1};
    std::mutex udp_mutex_;
    uint32_t mru_udp_sid_{0};
    std::shared_ptr<UdpAssocQueue> mru_udp_q_;
    FlatHashMap<uint32_t, std::shared_ptr<UdpAssocQueue>> udp_assocs_;
};

class Hy2ClientTcpStream final : public InboundStream {
public:
    Hy2ClientTcpStream(std::shared_ptr<Hy2ClientSession> session,
                       std::shared_ptr<QuicTcpBridge> bridge)
        : session_(std::move(session)), bridge_(std::move(bridge)) {}

    ~Hy2ClientTcpStream() override { bridge_->request_owner_close(); }

    size_t read(uint8_t* buffer, size_t capacity) override {
        return bridge_->blocking_read(buffer, capacity);
    }

    int64_t read_sniff(uint8_t* buffer, size_t capacity, int timeout_ms) override {
        return bridge_->blocking_read_sniff(buffer, capacity, timeout_ms);
    }

    size_t write(const uint8_t* data, size_t length) override {
        return bridge_->blocking_write(data, length);
    }

    void close_write() override { bridge_->request_fin(); }

    void abort() override { bridge_->request_abort(); }

private:
    std::shared_ptr<Hy2ClientSession> session_;
    std::shared_ptr<QuicTcpBridge> bridge_;
};

using Hy2LandingTcpStream = Hy2ClientTcpStream;

class Hy2LandingUdpStream final : public InboundStream {
public:
    Hy2LandingUdpStream(std::shared_ptr<Hy2ClientSession> session,
                        uint32_t session_id,
                        std::shared_ptr<Hy2ClientSession::UdpAssocQueue> queue,
                        std::string formatted_dest)
        : session_(std::move(session)),
          session_id_(session_id),
          queue_(std::move(queue)),
          route_(std::make_shared<const hy2_io::PreencodedUdpRoute>(
              session_id, formatted_dest)) {}

    ~Hy2LandingUdpStream() override {
        session_->close_udp_association(session_id_, false);
    }

    size_t read(uint8_t* buffer, size_t capacity) override {
        std::unique_lock<std::mutex> lock(queue_->mutex);
        while (queue_->packets.empty() && !queue_->closed) {
            const int64_t now_ms = hy2_io::steady_now_ms();
            const int64_t last_ms =
                queue_->last_active_ms.load(std::memory_order_relaxed);
            const int64_t elapsed_ms = std::max<int64_t>(0, now_ms - last_ms);
            if (elapsed_ms >= kUdpTargetIdleTimeoutMs) {
                queue_->closed = true;
                lock.unlock();
                session_->close_udp_association(session_id_, false);
                return 0;
            }
            const auto rem =
                std::chrono::milliseconds(kUdpTargetIdleTimeoutMs - elapsed_ms);
            queue_->parked_dst = buffer;
            queue_->parked_cap = capacity;
            queue_->parked_got = 0;
            queue_->parked_filled = false;
            (void)queue_->cv.wait_for(lock, rem, [&] {
                return queue_->parked_filled || !queue_->packets.empty() ||
                       queue_->closed;
            });
            queue_->parked_dst = nullptr;
            queue_->parked_cap = 0;
            if (queue_->parked_filled) {
                if (queue_->parked_overflow) {
                    queue_->parked_filled = false;
                    queue_->parked_overflow = false;
                    throw OpenError(OpenError::Kind::Transport);
                }
                const size_t n = queue_->parked_got;
                queue_->parked_filled = false;
                queue_->parked_got = 0;
                return n;
            }
        }
        if (queue_->packets.empty()) {
            if (queue_->aborted || aborted_.load(std::memory_order_acquire)) {
                throw OpenError(OpenError::Kind::Transport);
            }
            return 0;
        }
        auto& front = queue_->packets.front();
        if (front.len > capacity) {
            throw OpenError(OpenError::Kind::Transport);
        }
        const size_t n = front.len;
        if (n > 0) std::memcpy(buffer, front.data.data(), n);
        queue_->packets.pop_front();
        return n;
    }

    size_t write(const uint8_t* data, size_t length) override {
        if (aborted_.load(std::memory_order_acquire)) {
            throw OpenError(OpenError::Kind::Transport);
        }
        {
            std::lock_guard<std::mutex> lock(queue_->mutex);
            if (queue_->closed) {
                throw OpenError(OpenError::Kind::Transport);
            }
        }
        if (!session_->send_udp_datagram_fast(route_, data, length)) {
            throw OpenError(OpenError::Kind::Transport);
        }
        queue_->touch();
        return length;
    }

    void abort() override {
        aborted_.store(true, std::memory_order_release);
        {
            std::lock_guard<std::mutex> lock(queue_->mutex);
            queue_->closed = true;
            queue_->aborted = true;
            queue_->packets.clear();
        }
        queue_->cv.notify_all();
        session_->close_udp_association(session_id_, true);
    }

private:
    std::shared_ptr<Hy2ClientSession> session_;
    uint32_t session_id_;
    std::shared_ptr<Hy2ClientSession::UdpAssocQueue> queue_;
    std::shared_ptr<const hy2_io::PreencodedUdpRoute> route_;
    std::atomic<bool> aborted_{false};
};

class Hy2ClientPool {
public:
    explicit Hy2ClientPool(Hy2LandingConfig cfg) : cfg_(std::move(cfg)) {
        if (!cfg_.dns) cfg_.dns = std::make_shared<DnsResolver>();
    }

    ~Hy2ClientPool() {
        std::shared_ptr<Hy2ClientSession> active;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            active = std::move(active_);
        }
        if (active) active->shutdown_session();
    }

    std::shared_ptr<InboundStream> dial(const Destination& destination) {
        if (cfg_.address.empty() || cfg_.port == 0 || cfg_.password.empty()) {
            throw OpenError(OpenError::Kind::Settings);
        }
        auto formatted_dest =
            format_hy2_address(destination.host, destination.port);
        if (!formatted_dest.has_value()) {
            throw OpenError(OpenError::Kind::Settings);
        }

        for (int attempt = 0; attempt < 2; ++attempt) {
            auto [session, was_reused] = acquire_authenticated_session();
            if (!session) {
                throw OpenError(OpenError::Kind::Transport);
            }

            if (destination.transport == Transport::Tcp) {
                bool peer_replied = false;
                auto bridge = session->open_tcp_stream(
                    destination.host, destination.port, &peer_replied);
                if (bridge) {
                    return std::make_shared<Hy2LandingTcpStream>(
                        std::move(session), std::move(bridge));
                }
                if (!peer_replied) {
                    const bool force_kill =
                        !session->is_going_away() || !session->is_healthy();
                    evict_session(session, force_kill);
                    if (was_reused && attempt == 0) {
                        continue;
                    }
                }
                throw OpenError(OpenError::Kind::Transport);
            }

            auto [sid, queue] = session->open_udp_association();
            if (queue) {
                return std::make_shared<Hy2LandingUdpStream>(
                    std::move(session), sid, std::move(queue),
                    std::move(*formatted_dest));
            }
            if (!session->can_accept_new_flows()) {
                const bool force_kill =
                    !session->is_going_away() || !session->is_healthy();
                evict_session(session, force_kill);
                if (was_reused && attempt == 0) {
                    continue;
                }
            }
            throw OpenError(OpenError::Kind::Transport);
        }
        throw OpenError(OpenError::Kind::Transport);
    }

private:
    std::pair<std::shared_ptr<Hy2ClientSession>, bool>
    acquire_authenticated_session() {
        std::shared_ptr<Hy2ClientSession> evicted;
        std::unique_lock<std::mutex> lock(mutex_);
        if (active_) {
            if (active_->can_accept_new_flows()) {
                return {active_, true};
            }
            evicted = std::move(active_);
        }
        if (evicted && !evicted->is_going_away()) {
            evicted->shutdown_session();
        }
        evicted.reset();

        std::string host = strip_brackets(cfg_.address);
        std::vector<std::string> candidates;
        if (dns_wire::ip_literal_family(host) != 0) {
            candidates.push_back(host);
        } else {
            candidates = cfg_.dns->lookup(host);
        }
        if (candidates.empty()) return {nullptr, false};

        for (const auto& ip : candidates) {
            sockaddr_storage peer_sa{};
            socklen_t peer_sa_len = 0;
            int family = 0;
            if (!parse_sockaddr(ip, cfg_.port, peer_sa, peer_sa_len, family)) {
                continue;
            }
            auto attempt = std::make_shared<Hy2ClientSession>(
                cfg_, peer_sa, family);
            if (attempt->connect_and_authenticate()) {
                active_ = attempt;
                return {active_, false};
            }
        }
        return {nullptr, false};
    }

    void evict_session(const std::shared_ptr<Hy2ClientSession>& bad,
                       bool force_shutdown) {
        if (!bad) return;
        bad->mark_going_away();
        if (force_shutdown) {
            bad->shutdown_session();
        }
        std::shared_ptr<Hy2ClientSession> evicted;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            if (active_ == bad) {
                evicted = std::move(active_);
            }
        }
        evicted.reset();
    }

    Hy2LandingConfig cfg_;
    std::mutex mutex_;
    std::shared_ptr<Hy2ClientSession> active_;
};

}  // namespace

LandFn make_hy2_landing(Hy2LandingConfig config) {
    auto pool = std::make_shared<Hy2ClientPool>(std::move(config));
    return [pool](const Destination& destination) -> std::shared_ptr<InboundStream> {
        return pool->dial(destination);
    };
}

namespace hy2_internal {

void apply_hy2_plpmtu_settings(struct lsquic_engine_settings& settings, int family,
                               bool salamander_enabled) {
    if (!salamander_enabled) return;
    if (family == AF_INET6) {
        settings.es_base_plpmtu =
            static_cast<uint16_t>(kHy2BasePlpmtuV6 - kSalamanderOverhead);
        settings.es_max_plpmtu =
            static_cast<uint16_t>(kHy2MaxPlpmtuV6 - kSalamanderOverhead);
    } else {
        settings.es_base_plpmtu = kHy2BasePlpmtuV4;
        settings.es_max_plpmtu =
            static_cast<uint16_t>(kHy2MaxPlpmtuV4 - kSalamanderOverhead);
    }
}

void apply_hy2_congestion_settings(struct lsquic_engine_settings& settings, Hy2Congestion cc,
                                   Hy2LossMode loss_mode) {
    settings.es_pace_packets = 1;
    switch (cc) {
        case Hy2Congestion::Bbr:
            settings.es_cc_algo = LSQUIC_CC_BBR;
            break;
        case Hy2Congestion::Cubic:
            settings.es_cc_algo = LSQUIC_CC_CUBIC;
            break;
        case Hy2Congestion::Bbr3:
        default:
            settings.es_cc_algo = LSQUIC_CC_BBR3;
            break;
    }
    switch (loss_mode) {
        case Hy2LossMode::Regular:
            settings.es_bbr3_loss_mode = LSQUIC_BBR3_LOSS_REGULAR;
            break;
        case Hy2LossMode::High:
            settings.es_bbr3_loss_mode = LSQUIC_BBR3_LOSS_HIGH;
            break;
        case Hy2LossMode::Medium:
        default:
            settings.es_bbr3_loss_mode = LSQUIC_BBR3_LOSS_MEDIUM;
            break;
    }
}

size_t ActiveDatagram::frame_size() const {
    if (empty()) return 0;
    return header_size + std::min(chunk, packet.payload.size() - index * chunk);
}

ssize_t hy2_write_next_datagram(lsquic_conn_t* c, void* buf, size_t sz,
                                std::deque<PendingOutDatagram>& dg_pending,
                                ActiveDatagram& active, uint16_t& next_packet_id) {
    constexpr size_t max_frame = hy2_io::kMaxSingleDgFrame;
    while (active.empty() && !dg_pending.empty()) {
        auto& front = dg_pending.front();
        const size_t header =
            8 + hy2_io::quic_varint_len(front.address.size()) + front.address.size();
        const size_t size = front.payload.size();
        const size_t minimum = header + std::max<size_t>(1, (size + 254) / 255);
        if (size > kMaxUdpPayload || minimum > max_frame) {
            dg_pending.pop_front();
            continue;
        }
        const size_t viable = std::max(minimum, std::min<size_t>(128, header + size));
        if (sz < viable) {
            if (c && lsquic_conn_set_min_datagram_size(c, viable) != 0) {
                dg_pending.pop_front();
                continue;
            }
            if (c) lsquic_conn_want_datagram_write(c, 1);
            return -1;
        }

        const size_t chunk = std::min(sz, max_frame) - header;
        const size_t count = size == 0 ? 1 : (size + chunk - 1) / chunk;
        active.packet = std::move(front);
        dg_pending.pop_front();
        active.header_size = header;
        active.chunk = chunk;
        active.packet_id = count == 1 ? 0 : next_packet_id;
        active.count = static_cast<uint8_t>(count);
        if (++next_packet_id == 0) next_packet_id = 1;
    }

    const size_t len = active.frame_size();
    if (len > sz) {
        if (!c) return -1;
        if (lsquic_conn_set_min_datagram_size(c, len) == 0) {
            lsquic_conn_want_datagram_write(c, 1);
            return -1;
        }
    } else if (len) {
        auto* out = static_cast<uint8_t*>(buf);
        const auto& packet = active.packet;
        const uint32_t sid = htonl(packet.session_id);
        const uint16_t pid = htons(active.packet_id);
        std::memcpy(out, &sid, sizeof(sid));
        std::memcpy(out + 4, &pid, sizeof(pid));
        out[6] = active.index;
        out[7] = active.count;
        const size_t addr_size = packet.address.size();
        if (addr_size >= 64) out[8] = static_cast<uint8_t>(0x40 | (addr_size >> 8));
        const size_t addr_pos = active.header_size - addr_size;
        out[addr_pos - 1] = static_cast<uint8_t>(addr_size);
        std::memcpy(out + addr_pos, packet.address.data(), addr_size);
        if (len > active.header_size) {
            std::memcpy(out + active.header_size,
                        packet.payload.data() + active.index * active.chunk,
                        len - active.header_size);
        }
    }
    if (len && ++active.index == active.count) active = {};
    if (c) {
        lsquic_conn_set_min_datagram_size(c, active.frame_size());
        lsquic_conn_want_datagram_write(c, !active.empty() || !dg_pending.empty());
    }
    return len && len <= sz ? static_cast<ssize_t>(len) : -1;
}

}  // namespace hy2_internal

}  // namespace kerlico
