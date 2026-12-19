#include "hy2.hpp"
#include "lsquic_raw.h"

#include <lsquic.h>
#include <lsxpack_header.h>
#include <openssl/blake2.h>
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
#include <chrono>
#include <condition_variable>
#include <cstring>
#include <deque>
#include <fcntl.h>
#include <functional>
#include <map>
#include <mutex>
#include <netinet/in.h>
#include <optional>
#include <poll.h>
#include <set>
#include <sys/socket.h>
#include <sys/uio.h>
#include <thread>
#include <unistd.h>
#include <unordered_map>
#include <vector>

namespace kerlico {

namespace {

constexpr uint64_t kTcpRequestId = 0x401;
constexpr size_t kMaxAddressLen = 2048;
constexpr size_t kMaxMessageLen = 2048;
constexpr size_t kMaxPaddingLen = 4096;
constexpr size_t kMaxUdpPayload = 65527;
constexpr size_t kMaxPartialPackets = 128;
constexpr size_t kMaxPartialBytes = 1024 * 1024;
constexpr size_t kMaxStreamBacklog = 256 * 1024;
constexpr size_t kMaxUdpTargetsPerConn = 256;
constexpr uint16_t kSalamanderOverhead = 8;
constexpr uint16_t kHy2BasePlpmtuV4 = 1200;
constexpr uint16_t kHy2BasePlpmtuV6 = 1232;
constexpr uint16_t kHy2MaxPlpmtuV4 = 1472;
constexpr uint16_t kHy2MaxPlpmtuV6 = 1452;
constexpr auto kFragmentTtl = std::chrono::seconds(5);
constexpr auto kHandshakeTimeout = std::chrono::seconds(6);
constexpr auto kUdpLandingIdleTimeout = std::chrono::seconds(5);
constexpr auto kUdpTargetIdleTimeout = std::chrono::seconds(300);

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

void set_nonblocking(int fd) {
    int flags = ::fcntl(fd, F_GETFL, 0);
    if (flags >= 0) {
        ::fcntl(fd, F_SETFL, flags | O_NONBLOCK);
    }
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

void fast_random_bytes(uint8_t* out, size_t len) {
    struct BufferedRng {
        uint8_t pool[512]{};
        size_t pos{sizeof(pool)};

        void next(uint8_t* dst, size_t n) {
            while (n > 0) {
                if (pos >= sizeof(pool)) {
                    RAND_bytes(pool, sizeof(pool));
                    pos = 0;
                }
                size_t take = std::min(n, sizeof(pool) - pos);
                std::memcpy(dst, pool + pos, take);
                dst += take;
                pos += take;
                n -= take;
            }
        }
    };
    thread_local BufferedRng rng;
    if (len > 256) {
        RAND_bytes(out, len);
        return;
    }
    rng.next(out, len);
}

std::string strip_brackets(const std::string& host) {
    if (host.size() >= 2 && host.front() == '[' && host.back() == ']') {
        return host.substr(1, host.size() - 2);
    }
    return host;
}

std::string ascii_lower(std::string s) {
    for (char& c : s) {
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    }
    return s;
}

bool constant_time_eq(const std::string& a, const std::string& b) {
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

// --- QUIC varint helpers (RFC 9000 §16) ---

size_t varint_len(uint64_t value) {
    if (value < (1ULL << 6)) return 1;
    if (value < (1ULL << 14)) return 2;
    if (value < (1ULL << 30)) return 4;
    return 8;
}

void write_varint(std::vector<uint8_t>& out, uint64_t value) {
    if (value < (1ULL << 6)) {
        out.push_back(static_cast<uint8_t>(value));
    } else if (value < (1ULL << 14)) {
        out.push_back(static_cast<uint8_t>((value >> 8) | 0x40));
        out.push_back(static_cast<uint8_t>(value));
    } else if (value < (1ULL << 30)) {
        out.push_back(static_cast<uint8_t>((value >> 24) | 0x80));
        out.push_back(static_cast<uint8_t>(value >> 16));
        out.push_back(static_cast<uint8_t>(value >> 8));
        out.push_back(static_cast<uint8_t>(value));
    } else {
        uint64_t tagged = (value & ((1ULL << 62) - 1)) | (3ULL << 62);
        for (int i = 7; i >= 0; --i) {
            out.push_back(static_cast<uint8_t>(tagged >> (i * 8)));
        }
    }
}

bool read_varint(const uint8_t* data, size_t length, size_t& at, uint64_t& value) {
    if (at >= length) return false;
    uint8_t prefix = data[at];
    size_t count = size_t(1) << (prefix >> 6);
    if (at + count > length) return false;
    uint64_t v = uint64_t(prefix & 0x3F);
    for (size_t i = 1; i < count; ++i) {
        v = (v << 8) | data[at + i];
    }
    at += count;
    value = v;
    return true;
}

// --- Hysteria 2 address helpers ("host:port" / "[ipv6]:port") ---

bool split_hy2_address(const std::string& address, std::string& out_host,
                       uint16_t& out_port) {
    if (address.empty() || address.size() > kMaxAddressLen) return false;
    auto colon = address.rfind(':');
    if (colon == std::string::npos || colon == 0 || colon + 1 >= address.size()) {
        return false;
    }
    std::string port_str = address.substr(colon + 1);
    for (char c : port_str) {
        if (c < '0' || c > '9') return false;
    }
    unsigned long p = 0;
    try {
        p = std::stoul(port_str);
    } catch (...) {
        return false;
    }
    if (p == 0 || p > 65535) return false;

    std::string raw_host = address.substr(0, colon);
    if (raw_host.size() >= 2 && raw_host.front() == '[' && raw_host.back() == ']') {
        std::string inner = raw_host.substr(1, raw_host.size() - 2);
        std::string ip_only = inner;
        auto pct = ip_only.find('%');
        if (pct != std::string::npos) ip_only.erase(pct);
        in6_addr v6{};
        if (::inet_pton(AF_INET6, ip_only.c_str(), &v6) != 1) return false;
        out_host = std::move(inner);
    } else {
        if (raw_host.find_first_of("[]:") != std::string::npos) return false;
        for (unsigned char ch : raw_host) {
            if (ch <= 0x20 || ch == 0x7F) return false;
        }
        out_host = std::move(raw_host);
    }
    out_port = static_cast<uint16_t>(p);
    return !out_host.empty();
}

std::optional<std::string> format_hy2_address(const std::string& host, uint16_t port) {
    if (host.empty() || port == 0) return std::nullopt;
    std::string clean = strip_brackets(host);
    std::string formatted = (clean.find(':') != std::string::npos)
                                ? ("[" + clean + "]:" + std::to_string(port))
                                : (clean + ":" + std::to_string(port));
    std::string check_h;
    uint16_t check_p = 0;
    if (!split_hy2_address(formatted, check_h, check_p)) return std::nullopt;
    return formatted;
}

std::string random_ascii_padding(size_t min_len, size_t max_len) {
    static constexpr char kAlphabet[] =
        "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    constexpr size_t kAlphaLen = sizeof(kAlphabet) - 1;
    uint16_t r = 0;
    fast_random_bytes(reinterpret_cast<uint8_t*>(&r), sizeof(r));
    size_t span = (max_len > min_len) ? (max_len - min_len + 1) : 1;
    size_t len = min_len + (static_cast<size_t>(r) % span);
    uint8_t stack_raw[512];
    std::vector<uint8_t> heap_raw;
    uint8_t* raw = stack_raw;
    if (len > sizeof(stack_raw)) {
        heap_raw.resize(len);
        raw = heap_raw.data();
    }
    if (len > 0) fast_random_bytes(raw, len);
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
    write_varint(out, kTcpRequestId);  // [0x44, 0x01]
    write_varint(out, addr->size());
    out.insert(out.end(), addr->begin(), addr->end());
    write_varint(out, pad.size());
    out.insert(out.end(), pad.begin(), pad.end());
    return out;
}

std::vector<uint8_t> encode_tcp_response(bool ok, const std::string& message) {
    std::string msg = message.substr(0, std::min(message.size(), kMaxMessageLen));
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

FrameParse try_parse_tcp_request(const std::vector<uint8_t>& buf, std::string& out_host,
                                 uint16_t& out_port, size_t& out_consumed) {
    size_t at = 0;
    uint64_t id = 0;
    if (!read_varint(buf.data(), buf.size(), at, id)) return FrameParse::NeedMore;
    if (id != kTcpRequestId) return FrameParse::UnknownStreamType;

    uint64_t addr_len = 0;
    if (!read_varint(buf.data(), buf.size(), at, addr_len)) return FrameParse::NeedMore;
    if (addr_len == 0 || addr_len > kMaxAddressLen) return FrameParse::Invalid;
    if (buf.size() < at + addr_len) return FrameParse::NeedMore;
    std::string addr(reinterpret_cast<const char*>(buf.data() + at),
                     static_cast<size_t>(addr_len));
    at += static_cast<size_t>(addr_len);

    uint64_t pad_len = 0;
    if (!read_varint(buf.data(), buf.size(), at, pad_len)) return FrameParse::NeedMore;
    if (pad_len > kMaxPaddingLen) return FrameParse::Invalid;
    if (buf.size() < at + pad_len) return FrameParse::NeedMore;
    at += static_cast<size_t>(pad_len);

    if (!split_hy2_address(addr, out_host, out_port)) return FrameParse::Invalid;
    out_consumed = at;
    return FrameParse::Ok;
}

FrameParse try_parse_tcp_response(const std::vector<uint8_t>& buf, bool& out_ok,
                                  std::string& out_msg, size_t& out_consumed) {
    if (buf.empty()) return FrameParse::NeedMore;
    uint8_t status = buf[0];
    size_t at = 1;

    uint64_t msg_len = 0;
    if (!read_varint(buf.data(), buf.size(), at, msg_len)) return FrameParse::NeedMore;
    if (msg_len > kMaxMessageLen) return FrameParse::Invalid;
    if (buf.size() < at + msg_len) return FrameParse::NeedMore;
    std::string msg(reinterpret_cast<const char*>(buf.data() + at),
                    static_cast<size_t>(msg_len));
    at += static_cast<size_t>(msg_len);

    uint64_t pad_len = 0;
    if (!read_varint(buf.data(), buf.size(), at, pad_len)) return FrameParse::NeedMore;
    if (pad_len > kMaxPaddingLen) return FrameParse::Invalid;
    if (buf.size() < at + pad_len) return FrameParse::NeedMore;
    at += static_cast<size_t>(pad_len);

    out_ok = (status == 0x00);
    out_msg = std::move(msg);
    out_consumed = at;
    return FrameParse::Ok;
}

// --- Salamander BLAKE2b-256 UDP Obfuscation ---

class SalamanderCodec {
public:
    SalamanderCodec() = default;
    explicit SalamanderCodec(std::string password) : password_(std::move(password)) {}

    void set_password(std::string password) { password_ = std::move(password); }
    bool enabled() const { return !password_.empty(); }

    void encode(const uint8_t* clear, size_t len, std::vector<uint8_t>& out) const {
        out.resize(8 + len);
        fast_random_bytes(out.data(), 8);
        alignas(8) uint8_t key[BLAKE2B256_DIGEST_LENGTH];
        uint64_t ks[4];
        derive_mask(out.data(), key, ks);
        size_t off = 0;
        xor_stream_32(out.data() + 8, clear, len, key, ks, off);
    }

    void encode_iov(const struct iovec* iov, size_t iovlen,
                    std::vector<uint8_t>& out) const {
        size_t total = 0;
        for (size_t i = 0; i < iovlen; ++i) total += iov[i].iov_len;
        out.resize(8 + total);
        fast_random_bytes(out.data(), 8);
        alignas(8) uint8_t key[BLAKE2B256_DIGEST_LENGTH];
        uint64_t ks[4];
        derive_mask(out.data(), key, ks);
        size_t off = 0;
        uint8_t* dst = out.data() + 8;
        for (size_t i = 0; i < iovlen; ++i) {
            const auto* src = static_cast<const uint8_t*>(iov[i].iov_base);
            size_t seg_len = iov[i].iov_len;
            if (seg_len > 0) {
                xor_stream_32(dst + off, src, seg_len, key, ks, off);
            }
        }
    }

    bool decode_in_place(uint8_t* wire, size_t wire_len, const uint8_t*& out_ptr,
                         size_t& out_len) const {
        if (wire_len <= 8) return false;
        alignas(8) uint8_t key[BLAKE2B256_DIGEST_LENGTH];
        uint64_t ks[4];
        derive_mask(wire, key, ks);
        size_t n = wire_len - 8;
        uint8_t* body = wire + 8;
        size_t off = 0;
        xor_stream_32(body, body, n, key, ks, off);
        out_ptr = body;
        out_len = n;
        return true;
    }

private:
    static void xor_stream_32(uint8_t* dst, const uint8_t* src, size_t len,
                              const uint8_t key[BLAKE2B256_DIGEST_LENGTH],
                              const uint64_t ks[4], size_t& off) {
        size_t j = 0;
        while (j < len && (off & 7) != 0) {
            dst[j] = static_cast<uint8_t>(src[j] ^ key[off & 31]);
            ++j;
            ++off;
        }
        if ((off & 31) == 0) {
            for (; j + 32 <= len; j += 32, off += 32) {
                uint64_t v0, v1, v2, v3;
                std::memcpy(&v0, src + j + 0, 8);
                std::memcpy(&v1, src + j + 8, 8);
                std::memcpy(&v2, src + j + 16, 8);
                std::memcpy(&v3, src + j + 24, 8);
                v0 ^= ks[0];
                v1 ^= ks[1];
                v2 ^= ks[2];
                v3 ^= ks[3];
                std::memcpy(dst + j + 0, &v0, 8);
                std::memcpy(dst + j + 8, &v1, 8);
                std::memcpy(dst + j + 16, &v2, 8);
                std::memcpy(dst + j + 24, &v3, 8);
            }
        }
        for (; j + 8 <= len; j += 8, off += 8) {
            uint64_t v;
            std::memcpy(&v, src + j, 8);
            v ^= ks[(off >> 3) & 3];
            std::memcpy(dst + j, &v, 8);
        }
        for (; j < len; ++j, ++off) {
            dst[j] = static_cast<uint8_t>(src[j] ^ key[off & 31]);
        }
    }

    void derive_mask(const uint8_t salt[8],
                     uint8_t out[BLAKE2B256_DIGEST_LENGTH],
                     uint64_t ks[4]) const {
        BLAKE2B_CTX ctx;
        BLAKE2B256_Init(&ctx);
        BLAKE2B256_Update(&ctx, password_.data(), password_.size());
        BLAKE2B256_Update(&ctx, salt, 8);
        BLAKE2B256_Final(out, &ctx);
        std::memcpy(&ks[0], out + 0, 8);
        std::memcpy(&ks[1], out + 8, 8);
        std::memcpy(&ks[2], out + 16, 8);
        std::memcpy(&ks[3], out + 24, 8);
    }

    std::string password_;
};

// Reusable per-engine UDP send/receive scratch space (single-threaded on
// engine event loop; avoids per-packet obfs vector reallocations and supports
// Linux recvmmsg/sendmmsg batching).
struct UdpIoScratch {
    static constexpr size_t kBatchSize = 16;
#ifdef __linux__
    static constexpr size_t kRxSlotSize = 2048;
    std::vector<uint8_t> rx_slab;
    std::array<sockaddr_storage, kBatchSize> rx_peers{};
    std::array<struct iovec, kBatchSize> rx_iov{};
    std::array<struct mmsghdr, kBatchSize> rx_msgs{};

    std::array<std::vector<uint8_t>, kBatchSize> tx_obfs_batch{};
    std::array<struct iovec, kBatchSize> tx_obfs_iov{};
    std::array<struct mmsghdr, kBatchSize> tx_msgs{};

    UdpIoScratch() : rx_slab(kBatchSize * kRxSlotSize) {
        for (size_t k = 0; k < kBatchSize; ++k) {
            rx_iov[k].iov_base = rx_slab.data() + k * kRxSlotSize;
            rx_iov[k].iov_len = kRxSlotSize;
            rx_msgs[k].msg_hdr.msg_name = &rx_peers[k];
            rx_msgs[k].msg_hdr.msg_namelen = sizeof(sockaddr_storage);
            rx_msgs[k].msg_hdr.msg_iov = &rx_iov[k];
            rx_msgs[k].msg_hdr.msg_iovlen = 1;
        }
    }
#else
    std::vector<uint8_t> rx_single;
    std::vector<uint8_t> tx_obfs_single;

    UdpIoScratch() : rx_single(16 * 1024) {}
#endif

    UdpIoScratch(const UdpIoScratch&) = delete;
    UdpIoScratch& operator=(const UdpIoScratch&) = delete;
};

int hy2_send_packets_io(int fd, const SalamanderCodec& salamander,
                        UdpIoScratch& scratch,
                        const struct lsquic_out_spec* specs, unsigned count,
                        bool ignore_send_err) {
    if (count == 0) return 0;
    const bool obfs = salamander.enabled();
#ifdef __linux__
    int sent = 0;
    unsigned idx = 0;
    while (idx < count) {
        unsigned batch =
            std::min<unsigned>(count - idx, static_cast<unsigned>(UdpIoScratch::kBatchSize));
        for (unsigned k = 0; k < batch; ++k) {
            const auto& sp = specs[idx + k];
            socklen_t namelen = (sp.dest_sa->sa_family == AF_INET)
                                    ? sizeof(sockaddr_in)
                                    : sizeof(sockaddr_in6);
            auto& mhdr = scratch.tx_msgs[k].msg_hdr;
            std::memset(&mhdr, 0, sizeof(mhdr));
            mhdr.msg_name = const_cast<sockaddr*>(sp.dest_sa);
            mhdr.msg_namelen = namelen;
            if (obfs) {
                auto& obuf = scratch.tx_obfs_batch[k];
                salamander.encode_iov(sp.iov, sp.iovlen, obuf);
                scratch.tx_obfs_iov[k].iov_base = obuf.data();
                scratch.tx_obfs_iov[k].iov_len = obuf.size();
                mhdr.msg_iov = &scratch.tx_obfs_iov[k];
                mhdr.msg_iovlen = 1;
            } else {
                mhdr.msg_iov = sp.iov;
                mhdr.msg_iovlen =
                    static_cast<decltype(mhdr.msg_iovlen)>(sp.iovlen);
            }
            scratch.tx_msgs[k].msg_len = 0;
        }

        int rc = 0;
        do {
            rc = ::sendmmsg(fd, scratch.tx_msgs.data(), batch, 0);
        } while (rc < 0 && errno == EINTR);

        if (rc > 0) {
            sent += rc;
            idx += static_cast<unsigned>(rc);
            if (static_cast<unsigned>(rc) < batch) {
                ssize_t one = 0;
                do {
                    one = ::sendmsg(fd, &scratch.tx_msgs[static_cast<size_t>(rc)].msg_hdr, 0);
                } while (one < 0 && errno == EINTR);
                if (one >= 0) {
                    ++sent;
                    ++idx;
                } else if (errno == EAGAIN || errno == EWOULDBLOCK) {
                    break;
                } else if (errno == EMSGSIZE) {
                    // Propagate EMSGSIZE cleanly so lsquic DPLPMTUD knows the
                    // packet at `sent` did not fit instead of silently counting it.
                    return sent;
                } else if (ignore_send_err) {
                    ++sent;
                    ++idx;
                } else {
                    return -1;
                }
            }
        } else {
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                break;
            }
            if (errno == EMSGSIZE) {
                return sent;
            }
            if (ignore_send_err) {
                ++sent;
                ++idx;
            } else {
                return -1;
            }
        }
    }
    return sent;
#else
    int sent = 0;
    for (unsigned i = 0; i < count; ++i) {
        socklen_t namelen = (specs[i].dest_sa->sa_family == AF_INET)
                                ? sizeof(sockaddr_in)
                                : sizeof(sockaddr_in6);
        struct msghdr msg{};
        msg.msg_name = const_cast<sockaddr*>(specs[i].dest_sa);
        msg.msg_namelen = namelen;
        struct iovec obfs_iov{};
        if (obfs) {
            salamander.encode_iov(specs[i].iov, specs[i].iovlen,
                                  scratch.tx_obfs_single);
            obfs_iov.iov_base = scratch.tx_obfs_single.data();
            obfs_iov.iov_len = scratch.tx_obfs_single.size();
            msg.msg_iov = &obfs_iov;
            msg.msg_iovlen = 1;
        } else {
            msg.msg_iov = specs[i].iov;
            msg.msg_iovlen =
                static_cast<decltype(msg.msg_iovlen)>(specs[i].iovlen);
        }
        ssize_t n = 0;
        do {
            n = ::sendmsg(fd, &msg, 0);
        } while (n < 0 && errno == EINTR);
        if (n >= 0) {
            ++sent;
        } else if (errno == EAGAIN || errno == EWOULDBLOCK) {
            break;
        } else if (errno == EMSGSIZE) {
            return sent;
        } else if (ignore_send_err) {
            ++sent;
        } else {
            return -1;
        }
    }
    return sent;
#endif
}

void hy2_recv_packets_io(int fd, lsquic_engine_t* engine,
                         const sockaddr* local_sa, void* peer_ctx,
                         const SalamanderCodec& salamander,
                         UdpIoScratch& scratch) {
    const bool obfs = salamander.enabled();
#ifdef __linux__
    for (int round = 0; round < 2; ++round) {
        for (size_t k = 0; k < UdpIoScratch::kBatchSize; ++k) {
            scratch.rx_msgs[k].msg_hdr.msg_namelen = sizeof(sockaddr_storage);
            scratch.rx_msgs[k].msg_hdr.msg_controllen = 0;
            scratch.rx_msgs[k].msg_hdr.msg_flags = 0;
            scratch.rx_msgs[k].msg_len = 0;
        }
        int got = 0;
        do {
            got = ::recvmmsg(fd, scratch.rx_msgs.data(),
                             static_cast<unsigned>(UdpIoScratch::kBatchSize),
                             MSG_DONTWAIT, nullptr);
        } while (got < 0 && errno == EINTR);
        if (got <= 0) break;

        for (int k = 0; k < got; ++k) {
            const size_t slot = static_cast<size_t>(k);
            size_t pkt_len = scratch.rx_msgs[slot].msg_len;
            if (pkt_len == 0 || (scratch.rx_msgs[slot].msg_hdr.msg_flags & MSG_TRUNC)) {
                continue;
            }
            uint8_t* raw_ptr = scratch.rx_slab.data() + slot * UdpIoScratch::kRxSlotSize;
            const uint8_t* pkt_ptr = raw_ptr;
            if (obfs) {
                if (!salamander.decode_in_place(raw_ptr, pkt_len, pkt_ptr, pkt_len)) {
                    continue;
                }
            }
            lsquic_engine_packet_in(
                engine, pkt_ptr, pkt_len, local_sa,
                reinterpret_cast<const sockaddr*>(&scratch.rx_peers[slot]),
                peer_ctx, 0);
        }
        if (static_cast<size_t>(got) < UdpIoScratch::kBatchSize) break;
    }
#else
    for (size_t batch = 0; batch < UdpIoScratch::kBatchSize; ++batch) {
        sockaddr_storage peer{};
        struct iovec iov{};
        iov.iov_base = scratch.rx_single.data();
        iov.iov_len = scratch.rx_single.size();
        struct msghdr msg{};
        msg.msg_name = &peer;
        msg.msg_namelen = sizeof(peer);
        msg.msg_iov = &iov;
        msg.msg_iovlen = 1;

        ssize_t n = 0;
        do {
            n = ::recvmsg(fd, &msg, 0);
        } while (n < 0 && errno == EINTR);
        if (n < 0) break;
        if (n == 0 || (msg.msg_flags & MSG_TRUNC)) continue;

        const uint8_t* pkt_ptr = scratch.rx_single.data();
        size_t pkt_len = static_cast<size_t>(n);
        if (obfs) {
            if (!salamander.decode_in_place(scratch.rx_single.data(), pkt_len,
                                            pkt_ptr, pkt_len)) {
                continue;
            }
        }
        lsquic_engine_packet_in(
            engine, pkt_ptr, pkt_len, local_sa,
            reinterpret_cast<const sockaddr*>(&peer), peer_ctx, 0);
    }
#endif
}

// --- Hysteria 2 UDP Datagram Framing & Fragment Reassembler ---

struct Hy2UdpFrameView {
    uint32_t session_id{};
    uint16_t packet_id{};
    uint8_t frag_id{};
    uint8_t frag_count{};
    std::string address;
    std::string host;
    uint16_t port{};
    const uint8_t* payload{};
    size_t payload_len{};
};

std::optional<Hy2UdpFrameView> parse_hy2_udp_frame(const uint8_t* wire, size_t len) {
    if (len < 8) return std::nullopt;
    Hy2UdpFrameView v;
    v.session_id = (uint32_t(wire[0]) << 24) | (uint32_t(wire[1]) << 16) |
                   (uint32_t(wire[2]) << 8) | wire[3];
    v.packet_id = static_cast<uint16_t>((uint16_t(wire[4]) << 8) | wire[5]);
    v.frag_id = wire[6];
    v.frag_count = wire[7];
    if (v.frag_count == 0 || (v.frag_count > 1 && v.frag_id >= v.frag_count)) {
        return std::nullopt;
    }
    size_t at = 8;
    uint64_t addr_len = 0;
    if (!read_varint(wire, len, at, addr_len)) return std::nullopt;
    if (addr_len == 0 || addr_len > kMaxAddressLen || at + addr_len > len) {
        return std::nullopt;
    }
    v.address.assign(reinterpret_cast<const char*>(wire + at),
                     static_cast<size_t>(addr_len));
    at += static_cast<size_t>(addr_len);
    if (!split_hy2_address(v.address, v.host, v.port)) return std::nullopt;
    v.payload = wire + at;
    v.payload_len = len - at;
    if (v.payload_len > kMaxUdpPayload) return std::nullopt;
    return v;
}

std::vector<uint8_t> encode_hy2_udp_piece(uint32_t session_id, uint16_t packet_id,
                                          uint8_t frag_id, uint8_t frag_count,
                                          const std::string& address,
                                          const uint8_t* payload, size_t payload_len) {
    std::vector<uint8_t> out;
    out.reserve(8 + varint_len(address.size()) + address.size() + payload_len);
    out.push_back(static_cast<uint8_t>(session_id >> 24));
    out.push_back(static_cast<uint8_t>(session_id >> 16));
    out.push_back(static_cast<uint8_t>(session_id >> 8));
    out.push_back(static_cast<uint8_t>(session_id));
    out.push_back(static_cast<uint8_t>(packet_id >> 8));
    out.push_back(static_cast<uint8_t>(packet_id));
    out.push_back(frag_id);
    out.push_back(frag_count);
    write_varint(out, address.size());
    out.insert(out.end(), address.begin(), address.end());
    if (payload_len > 0) {
        out.insert(out.end(), payload, payload + payload_len);
    }
    return out;
}

bool slice_hy2_udp_datagram(uint32_t session_id, uint16_t next_packet_id,
                            const std::string& address, const uint8_t* payload,
                            size_t payload_len, size_t max_dg_bytes,
                            std::deque<std::vector<uint8_t>>& out_frames) {
    if (payload_len > kMaxUdpPayload) return false;
    max_dg_bytes = std::min<size_t>(max_dg_bytes, 1100);
    size_t hdr_len = 8 + varint_len(address.size()) + address.size();
    if (max_dg_bytes <= hdr_len) return false;
    size_t chunk = std::max<size_t>(1, max_dg_bytes - hdr_len);
    size_t count = (payload_len == 0) ? 1 : ((payload_len + chunk - 1) / chunk);
    if (count > 255) return false;

    uint16_t pid = (count == 1) ? 0 : next_packet_id;
    for (size_t idx = 0; idx < count; ++idx) {
        size_t start = idx * chunk;
        size_t end = std::min(payload_len, start + chunk);
        out_frames.push_back(encode_hy2_udp_piece(
            session_id, pid, static_cast<uint8_t>(idx), static_cast<uint8_t>(count),
            address, (end > start) ? (payload + start) : nullptr, end - start));
    }
    return true;
}

struct CompleteUdpDatagram {
    uint32_t session_id{};
    std::string address;
    std::string host;
    uint16_t port{};
    std::vector<uint8_t> payload;
};

class Hy2UdpReassembler {
public:
    std::optional<CompleteUdpDatagram> push(const uint8_t* wire, size_t len) {
        auto piece = parse_hy2_udp_frame(wire, len);
        if (!piece.has_value()) return std::nullopt;
        if (piece->frag_count == 1) {
            return CompleteUdpDatagram{
                piece->session_id, piece->address, piece->host, piece->port,
                std::vector<uint8_t>(piece->payload,
                                     piece->payload + piece->payload_len)};
        }

        auto now = std::chrono::steady_clock::now();
        for (auto it = partial_.begin(); it != partial_.end();) {
            if (now - it->second.started >= kFragmentTtl) {
                total_bytes_ -= it->second.bytes;
                it = partial_.erase(it);
            } else {
                ++it;
            }
        }

        auto key = std::make_pair(piece->session_id, piece->packet_id);
        auto it = partial_.find(key);
        if (it == partial_.end()) {
            if (partial_.size() >= kMaxPartialPackets) return std::nullopt;
            Partial entry;
            entry.started = now;
            entry.address = piece->address;
            entry.host = piece->host;
            entry.port = piece->port;
            entry.parts.resize(piece->frag_count);
            entry.pending = piece->frag_count;
            it = partial_.emplace(key, std::move(entry)).first;
        }

        Partial& entry = it->second;
        if (entry.address != piece->address ||
            entry.parts.size() != piece->frag_count) {
            return std::nullopt;
        }
        auto& slot = entry.parts[piece->frag_id];
        if (slot.has_value()) return std::nullopt;  // duplicate fragment

        if (entry.bytes + piece->payload_len > kMaxUdpPayload ||
            total_bytes_ + piece->payload_len > kMaxPartialBytes) {
            total_bytes_ -= entry.bytes;
            partial_.erase(it);
            return std::nullopt;
        }

        slot.emplace(piece->payload, piece->payload + piece->payload_len);
        entry.bytes += piece->payload_len;
        total_bytes_ += piece->payload_len;
        entry.pending -= 1;
        if (entry.pending != 0) return std::nullopt;

        CompleteUdpDatagram out;
        out.session_id = piece->session_id;
        out.address = std::move(entry.address);
        out.host = std::move(entry.host);
        out.port = entry.port;
        out.payload.reserve(entry.bytes);
        for (auto& part : entry.parts) {
            if (part.has_value()) {
                out.payload.insert(out.payload.end(), part->begin(), part->end());
            }
        }
        total_bytes_ -= entry.bytes;
        partial_.erase(it);
        return out;
    }

private:
    struct Partial {
        std::chrono::steady_clock::time_point started{};
        std::string address;
        std::string host;
        uint16_t port{};
        std::vector<std::optional<std::vector<uint8_t>>> parts;
        size_t pending{};
        size_t bytes{};
    };

    std::map<std::pair<uint32_t, uint16_t>, Partial> partial_;
    size_t total_bytes_{0};
};

using PendingOutDatagram = hy2_internal::PendingOutDatagram;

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

struct HeaderSet {
    struct lsxpack_header xhdr{};
    std::vector<char> decode_buf{std::vector<char>(16 * 1024)};
    size_t decode_off{0};
    DecodedHttpHeaders headers;
};

void* hsi_create(void* /*hsi_ctx*/, lsquic_stream_t* /*stream*/, int /*push*/) {
    return new HeaderSet();
}

struct lsxpack_header* hsi_prepare(void* set_p, struct lsxpack_header* hdr,
                                   size_t space) {
    auto* set = static_cast<HeaderSet*>(set_p);
    if (hdr) {
        size_t used = lsxpack_header_get_dec_size(&set->xhdr);
        if (set->decode_off + used > set->decode_buf.size()) return nullptr;
        set->decode_off += used;
    }
    size_t need = std::max<size_t>(space, 256);
    if (set->decode_off + need > set->decode_buf.size()) {
        if (set->decode_buf.size() >= 64 * 1024) return nullptr;
        set->decode_buf.resize(std::max(set->decode_buf.size() * 2,
                                        set->decode_off + need));
    }
    lsxpack_header_prepare_decode(&set->xhdr, set->decode_buf.data(), set->decode_off,
                                  set->decode_buf.size() - set->decode_off);
    return &set->xhdr;
}

int hsi_process_header(void* set_p, struct lsxpack_header* hdr) {
    auto* set = static_cast<HeaderSet*>(set_p);
    if (!hdr) return 0;
    std::string key =
        ascii_lower(std::string(lsxpack_header_get_name(hdr), hdr->name_len));
    std::string val(lsxpack_header_get_value(hdr), hdr->val_len);
    if (key == ":path") {
        set->headers.path = std::move(val);
    } else if (key == ":method") {
        set->headers.method = std::move(val);
    } else if (key == ":authority" || key == ":host" || key == "host") {
        set->headers.authority = std::move(val);
    } else if (key == ":status") {
        set->headers.status = std::move(val);
    } else if (key == "hysteria-auth") {
        set->headers.hysteria_auth = std::move(val);
    } else if (key == "hysteria-udp") {
        set->headers.hysteria_udp = std::move(val);
    } else if (key == "hysteria-cc-rx") {
        set->headers.hysteria_cc_rx = std::move(val);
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

// Helper for formatting lsxpack headers into a contiguous buffer.
struct PackedHttpHeaders {
    char buf[4096]{};
    size_t off{0};
    std::vector<struct lsxpack_header> items;

    bool add(const char* name, const std::string& value) {
        size_t nlen = std::strlen(name);
        size_t vlen = value.size();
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

// Contiguous power-of-2 ring buffer supporting O(1) memcpy push_back, prepend,
// pop_front, and zero-copy two-span iovec exposure for lsquic_stream_writev.
class RingBuffer {
public:
    bool empty() const noexcept { return size_ == 0; }
    size_t size() const noexcept { return size_; }

    void push_back(const uint8_t* data, size_t len) {
        if (len == 0) return;
        reserve_extra(len);
        const size_t cap = buf_.size();
        const size_t mask = cap - 1;
        const size_t tail = (head_ + size_) & mask;
        const size_t first = std::min(len, cap - tail);
        std::memcpy(buf_.data() + tail, data, first);
        if (len > first) {
            std::memcpy(buf_.data(), data + first, len - first);
        }
        size_ += len;
    }

    void prepend(const uint8_t* data, size_t len) {
        if (len == 0) return;
        reserve_extra(len);
        const size_t cap = buf_.size();
        const size_t mask = cap - 1;
        head_ = (head_ - len) & mask;
        const size_t first = std::min(len, cap - head_);
        std::memcpy(buf_.data() + head_, data, first);
        if (len > first) {
            std::memcpy(buf_.data(), data + first, len - first);
        }
        size_ += len;
    }

    size_t pop_front(uint8_t* out, size_t max_len) {
        const size_t take = std::min(max_len, size_);
        if (take == 0) return 0;
        const size_t cap = buf_.size();
        const size_t first = std::min(take, cap - head_);
        std::memcpy(out, buf_.data() + head_, first);
        if (take > first) {
            std::memcpy(out + first, buf_.data(), take - first);
        }
        consume(take);
        return take;
    }

    void clear() noexcept {
        head_ = 0;
        size_ = 0;
        std::vector<uint8_t>().swap(buf_);
    }

    void consume(size_t n) noexcept {
        if (n >= size_) {
            head_ = 0;
            size_ = 0;
            if (buf_.size() > 64 * 1024) {
                std::vector<uint8_t>().swap(buf_);
            }
            return;
        }
        head_ = (head_ + n) & (buf_.size() - 1);
        size_ -= n;
    }

    int readable_iov(struct iovec out[2]) const noexcept {
        if (size_ == 0) return 0;
        const size_t cap = buf_.size();
        const size_t first = std::min(size_, cap - head_);
        out[0].iov_base = const_cast<uint8_t*>(buf_.data() + head_);
        out[0].iov_len = first;
        if (size_ > first) {
            out[1].iov_base = const_cast<uint8_t*>(buf_.data());
            out[1].iov_len = size_ - first;
            return 2;
        }
        return 1;
    }

private:
    void reserve_extra(size_t extra) {
        const size_t needed = size_ + extra;
        if (needed <= buf_.size()) return;
        size_t new_cap = buf_.empty() ? (16 * 1024) : buf_.size();
        while (new_cap < needed) {
            new_cap <<= 1;
        }
        std::vector<uint8_t> grown(new_cap);
        if (size_ > 0) {
            const size_t cap = buf_.size();
            const size_t first = std::min(size_, cap - head_);
            std::memcpy(grown.data(), buf_.data() + head_, first);
            if (size_ > first) {
                std::memcpy(grown.data() + first, buf_.data(), size_ - first);
            }
        }
        buf_.swap(grown);
        head_ = 0;
    }

    std::vector<uint8_t> buf_;
    size_t head_{0};
    size_t size_{0};
};

struct EngineMailbox {
    std::mutex mutex;
    std::vector<std::function<void()>> tasks;
    std::vector<std::function<void()>> drain_buf;
    int wake_write_fd{-1};
    bool wake_armed{false};
    bool closed{false};

    void attach_pipe(int write_fd) {
        std::lock_guard<std::mutex> lock(mutex);
        wake_write_fd = write_fd;
        wake_armed = false;
        closed = false;
        tasks.reserve(64);
        drain_buf.reserve(64);
    }

    void clear_armed() {
        std::lock_guard<std::mutex> lock(mutex);
        wake_armed = false;
    }

    void wake() {
        std::lock_guard<std::mutex> lock(mutex);
        if (wake_write_fd >= 0 && !wake_armed) {
            wake_armed = true;
            uint8_t b = 1;
            (void)::write(wake_write_fd, &b, 1);
        }
    }

    void post(std::function<void()> fn) {
        std::lock_guard<std::mutex> lock(mutex);
        if (closed) return;
        tasks.push_back(std::move(fn));
        if (wake_write_fd >= 0 && !wake_armed) {
            wake_armed = true;
            uint8_t b = 1;
            (void)::write(wake_write_fd, &b, 1);
        }
    }

    void drain() {
        {
            std::lock_guard<std::mutex> lock(mutex);
            if (tasks.empty()) return;
            drain_buf.swap(tasks);
        }
        for (auto& fn : drain_buf) {
            if (fn) fn();
        }
        drain_buf.clear();
    }

    void shutdown() {
        std::vector<std::function<void()>> discarded;
        {
            std::lock_guard<std::mutex> lock(mutex);
            closed = true;
            wake_write_fd = -1;
            discarded.swap(tasks);
        }
    }
};

// Shared bidirectional TCP stream bridge between worker thread and lsquic
// engine event thread.
struct QuicTcpBridge : std::enable_shared_from_this<QuicTcpBridge> {
    std::mutex mutex;
    std::condition_variable rx_cv;
    std::condition_variable tx_cv;

    RingBuffer rx_pipe;
    RingBuffer tx_buf;

    // Client-side TCPResponse status handshake:
    bool resp_ready{false};
    bool resp_ok{false};

    bool remote_eof{false};
    bool reset_error{false};
    bool fin_after_tx{false};
    bool engine_closed{false};
    bool rx_paused{false};
    uint32_t tx_waiters{0};
    lsquic_stream_t* stream{nullptr};
    std::weak_ptr<EngineMailbox> mailbox;
    std::atomic<bool> write_queued{false};
    std::atomic<bool> read_resume_queued{false};

    void schedule_wantwrite_if_needed(const std::shared_ptr<EngineMailbox>& mb) {
        if (!mb) return;
        std::weak_ptr<QuicTcpBridge> weak_br = shared_from_this();
        mb->post([weak_br]() {
            if (auto br = weak_br.lock()) {
                lsquic_stream_t* st = nullptr;
                {
                    std::lock_guard<std::mutex> lock(br->mutex);
                    st = br->stream;
                    if (!st) {
                        br->write_queued.store(false, std::memory_order_release);
                    }
                }
                if (st) lsquic_stream_wantwrite(st, 1);
            }
        });
    }

    std::shared_ptr<EngineMailbox> maybe_resume_wantread_locked() {
        if (rx_paused && !remote_eof && !engine_closed && stream &&
            rx_pipe.size() < kMaxStreamBacklog / 2 &&
            !read_resume_queued.exchange(true, std::memory_order_acq_rel)) {
            return mailbox.lock();
        }
        return nullptr;
    }

    void schedule_wantread_if_needed(const std::shared_ptr<EngineMailbox>& mb) {
        if (!mb) return;
        std::weak_ptr<QuicTcpBridge> weak_br = shared_from_this();
        mb->post([weak_br]() {
            if (auto br = weak_br.lock()) {
                lsquic_stream_t* st = nullptr;
                {
                    std::lock_guard<std::mutex> lock(br->mutex);
                    br->read_resume_queued.store(false, std::memory_order_release);
                    if (br->stream && !br->remote_eof && !br->engine_closed &&
                        br->rx_pipe.size() < kMaxStreamBacklog) {
                        br->rx_paused = false;
                        st = br->stream;
                    }
                }
                if (st) lsquic_stream_wantread(st, 1);
            }
        });
    }

    void push_rx(const uint8_t* data, size_t len) {
        if (len == 0) return;
        {
            std::lock_guard<std::mutex> lock(mutex);
            rx_pipe.push_back(data, len);
        }
        rx_cv.notify_one();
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

    void mark_engine_closed() {
        {
            std::lock_guard<std::mutex> lock(mutex);
            engine_closed = true;
            remote_eof = true;
            rx_paused = false;
            stream = nullptr;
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
        std::shared_ptr<EngineMailbox> mb;
        size_t copied = 0;
        {
            std::unique_lock<std::mutex> lock(mutex);
            rx_cv.wait(lock, [&] { return !rx_pipe.empty() || remote_eof; });
            if (!rx_pipe.empty()) {
                copied = rx_pipe.pop_front(buffer, capacity);
                mb = maybe_resume_wantread_locked();
            } else {
                if (reset_error) throw OpenError(OpenError::Kind::Transport);
                return 0;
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
                !reset_error && !fin_after_tx) {
                ++tx_waiters;
                struct WaiterGuard {
                    uint32_t* cnt;
                    ~WaiterGuard() { --(*cnt); }
                } wg{&tx_waiters};
                tx_cv.wait(lock, [&] {
                    return tx_buf.size() < kMaxStreamBacklog || engine_closed ||
                           reset_error || fin_after_tx;
                });
            }
            if (engine_closed || reset_error || fin_after_tx) {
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
            if (!fin_after_tx && !engine_closed) {
                fin_after_tx = true;
                if (stream && !write_queued.exchange(true, std::memory_order_acq_rel)) {
                    mb = mailbox.lock();
                }
            }
        }
        schedule_wantwrite_if_needed(mb);
    }
};

void flush_bridge_on_engine(lsquic_stream_t* s,
                            const std::shared_ptr<QuicTcpBridge>& bridge,
                            bool& fin_sent) {
    if (!s || !bridge) return;
    bool wrote_any = false;
    bool wake_tx = false;
    bool should_fin = false;
    {
        std::lock_guard<std::mutex> lock(bridge->mutex);
        bridge->write_queued.store(false, std::memory_order_release);
        while (!bridge->tx_buf.empty()) {
            struct iovec iov[2];
            int iovcnt = bridge->tx_buf.readable_iov(iov);
            const size_t avail = bridge->tx_buf.size();
            ssize_t nw = lsquic_stream_writev(s, iov, iovcnt);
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
        if (bridge->tx_buf.empty()) {
            if (bridge->fin_after_tx && !fin_sent) {
                should_fin = true;
            } else {
                lsquic_stream_wantwrite(s, 0);
            }
        } else {
            lsquic_stream_wantwrite(s, 1);
        }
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
}

class Hy2InboundTcpStream : public InboundStream {
public:
    explicit Hy2InboundTcpStream(std::shared_ptr<QuicTcpBridge> bridge)
        : bridge_(std::move(bridge)) {}

    ~Hy2InboundTcpStream() override { bridge_->request_fin(); }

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

    void report_connect(bool ok) override {
        if (replied_.exchange(true, std::memory_order_acq_rel)) return;
        auto frame = encode_tcp_response(ok, ok ? "" : "connect failed");
        std::shared_ptr<EngineMailbox> mb;
        {
            std::lock_guard<std::mutex> lock(bridge_->mutex);
            if (bridge_->engine_closed) return;
            bridge_->tx_buf.prepend(frame.data(), frame.size());
            if (!ok) bridge_->fin_after_tx = true;
            if (bridge_->stream &&
                !bridge_->write_queued.exchange(true, std::memory_order_acq_rel)) {
                mb = bridge_->mailbox.lock();
            }
        }
        bridge_->schedule_wantwrite_if_needed(mb);
    }

private:
    std::shared_ptr<QuicTcpBridge> bridge_;
    std::atomic<bool> replied_{false};
};

class Hy2InboundUdpTargetStream : public InboundStream {
public:
    explicit Hy2InboundUdpTargetStream(
        std::function<void(const uint8_t*, size_t)> on_reply)
        : on_reply_(std::move(on_reply)) {}

    size_t read(uint8_t* buffer, size_t capacity) override {
        std::unique_lock<std::mutex> lock(mutex_);
        bool ok = cv_.wait_for(lock, kUdpTargetIdleTimeout,
                               [&] { return !pending_.empty() || closed_; });
        if (!ok || pending_.empty()) return 0;
        if (pending_.front().size() > capacity) {
            throw OpenError(OpenError::Kind::Transport);
        }
        size_t n = pending_.front().size();
        if (n > 0) std::memcpy(buffer, pending_.front().data(), n);
        pending_.pop_front();
        return n;
    }

    size_t write(const uint8_t* data, size_t length) override {
        on_reply_(data, length);
        return length;
    }

    void push(std::vector<uint8_t> datagram) {
        {
            std::lock_guard<std::mutex> lock(mutex_);
            if (closed_ || pending_.size() >= 128) return;
            pending_.push_back(std::move(datagram));
        }
        cv_.notify_all();
    }

    void close_input() {
        {
            std::lock_guard<std::mutex> lock(mutex_);
            closed_ = true;
            pending_.clear();
        }
        cv_.notify_all();
    }

    bool is_closed() {
        std::lock_guard<std::mutex> lock(mutex_);
        return closed_;
    }

private:
    std::mutex mutex_;
    std::condition_variable cv_;
    std::deque<std::vector<uint8_t>> pending_;
    bool closed_{false};
    std::function<void(const uint8_t*, size_t)> on_reply_;
};

struct StoredHy2User {
    std::string email;
    std::string password;
    std::shared_ptr<void> generation;
};

struct Hy2ServerDispatchRefs {
    std::string tag;
    Outbound& outbound;
    Stats& stats;
    std::mutex workers_mutex;
    std::condition_variable workers_cv;
    bool stopping{false};
    size_t active_workers{0};

    Hy2ServerDispatchRefs(std::string t, Outbound& ob, Stats& st)
        : tag(std::move(t)), outbound(ob), stats(st) {}

    void mark_stopping() {
        std::lock_guard<std::mutex> lock(workers_mutex);
        stopping = true;
    }

    bool enter_worker() {
        std::lock_guard<std::mutex> lock(workers_mutex);
        if (stopping) return false;
        ++active_workers;
        return true;
    }

    void leave_worker() {
        {
            std::lock_guard<std::mutex> lock(workers_mutex);
            if (active_workers > 0) --active_workers;
        }
        workers_cv.notify_all();
    }

    void wait_all_drained() {
        std::unique_lock<std::mutex> lock(workers_mutex);
        workers_cv.wait(lock, [&] { return active_workers == 0; });
    }
};

}  // namespace

// =============================================================== Hy2Inbound ==

struct Hy2Inbound::Impl {
    struct ServerConnCtx;
    struct ServerStreamCtx;

    std::shared_ptr<Hy2ServerDispatchRefs> dispatch_refs;
    std::shared_ptr<EngineMailbox> mailbox{std::make_shared<EngineMailbox>()};
    SSL_CTX* ssl_ctx{nullptr};
    lsquic_engine_t* engine{nullptr};
    int fd{-1};
    int wake_pipe[2]{-1, -1};
    sockaddr_storage bind_addr{};
    socklen_t bind_addr_len{0};
    bool allow_udp{true};
    Hy2Congestion congestion{Hy2Congestion::Bbr3};
    Hy2LossMode loss_mode{Hy2LossMode::Medium};
    SalamanderCodec salamander;
    UdpIoScratch udp_scratch;

    std::atomic<bool> stopping{false};
    std::thread event_thread;

    std::mutex users_mutex;
    std::map<std::string, StoredHy2User> users;  // email -> user

    std::set<ServerConnCtx*> conns;

    Impl(std::string tag_, Outbound& outbound_, Stats& stats_)
        : dispatch_refs(std::make_shared<Hy2ServerDispatchRefs>(
              std::move(tag_), outbound_, stats_)) {}

    struct ServerConnCtx {
        Impl* impl{nullptr};
        lsquic_conn_t* conn{nullptr};
        bool authenticated{false};
        std::string user_email;
        std::weak_ptr<void> user_gen;

        Hy2UdpReassembler reassembler;
        uint16_t next_packet_id{1};
        std::deque<PendingOutDatagram> dg_pending;
        std::deque<std::vector<uint8_t>> dg_wire_frames;

        struct UdpTargetEntry {
            std::shared_ptr<Hy2InboundUdpTargetStream> stream;
            std::chrono::steady_clock::time_point last_active{};
        };

        std::map<std::pair<uint32_t, std::string>, UdpTargetEntry> udp_targets;
        std::set<std::shared_ptr<QuicTcpBridge>> tcp_bridges;

        bool is_auth_current() const {
            return authenticated && !user_gen.expired();
        }
    };

    struct ServerStreamCtx {
        Impl* impl{nullptr};
        ServerConnCtx* conn_ctx{nullptr};
        enum class Mode { Undecided, HttpAuth, HttpMasquerade, RawTcp } mode{
            Mode::Undecided};
        HeaderSet* hset{nullptr};
        std::vector<uint8_t> req_buf;
        bool http_replied{false};
        bool tcp_opened{false};
        bool fin_sent{false};
        std::shared_ptr<QuicTcpBridge> bridge;
    };

    void post_task(std::function<void()> fn) { mailbox->post(std::move(fn)); }

    void drain_tasks() { mailbox->drain(); }

    std::optional<StoredHy2User> authenticate_credential(const std::string& pw) {
        if (pw.empty()) return std::nullopt;
        std::lock_guard<std::mutex> lock(users_mutex);
        std::optional<StoredHy2User> found;
        for (const auto& [_, user] : users) {
            if (constant_time_eq(pw, user.password)) {
                found = user;
            }
        }
        return found;
    }

    // --- lsquic server callbacks ---

    static SSL_CTX* get_ssl_ctx(void* peer_ctx, const sockaddr* /*local*/) {
        auto* self = static_cast<Impl*>(peer_ctx);
        return self ? self->ssl_ctx : nullptr;
    }

    static int send_packets(void* ctx, const struct lsquic_out_spec* specs,
                            unsigned count) {
        auto* self = static_cast<Impl*>(ctx);
        return hy2_send_packets_io(self->fd, self->salamander,
                                   self->udp_scratch, specs, count,
                                   /*ignore_send_err=*/true);
    }

    static lsquic_conn_ctx_t* on_new_conn(void* stream_if_ctx, lsquic_conn_t* c) {
        auto* self = static_cast<Impl*>(stream_if_ctx);
        auto* cctx = new ServerConnCtx();
        cctx->impl = self;
        cctx->conn = c;
        self->conns.insert(cctx);
        return reinterpret_cast<lsquic_conn_ctx_t*>(cctx);
    }

    static void on_conn_closed(lsquic_conn_t* c) {
        auto* cctx = reinterpret_cast<ServerConnCtx*>(lsquic_conn_get_ctx(c));
        if (!cctx) return;
        lsquic_conn_set_ctx(c, nullptr);
        if (cctx->impl) {
            cctx->impl->conns.erase(cctx);
        }
        for (auto& [_, entry] : cctx->udp_targets) {
            if (entry.stream) entry.stream->close_input();
        }
        cctx->udp_targets.clear();
        for (auto& br : cctx->tcp_bridges) {
            if (br) br->mark_engine_closed();
        }
        cctx->tcp_bridges.clear();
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
        lsquic_stream_wantread(s, 1);
        return reinterpret_cast<lsquic_stream_ctx_t*>(sctx);
    }

    static void on_read(lsquic_stream_t* s, lsquic_stream_ctx_t* h) {
        auto* sctx = reinterpret_cast<ServerStreamCtx*>(h);
        if (!sctx || !sctx->impl || !sctx->conn_ctx) {
            lsquic_stream_close(s);
            return;
        }

        if (sctx->mode == ServerStreamCtx::Mode::Undecided) {
            if (hy2_lsquic_stream_is_raw(s)) {
                if (!sctx->conn_ctx->is_auth_current()) {
                    lsquic_stream_close(s);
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
                bool is_auth =
                    (hdrs.method == "POST" && hdrs.path == "/auth" &&
                     (hdrs.authority.empty() || hdrs.authority == "hysteria"));
                sctx->mode = is_auth ? ServerStreamCtx::Mode::HttpAuth
                                     : ServerStreamCtx::Mode::HttpMasquerade;
            }
        }

        if (sctx->mode == ServerStreamCtx::Mode::HttpAuth ||
            sctx->mode == ServerStreamCtx::Mode::HttpMasquerade) {
            // Reply immediately once HTTP/3 request headers arrive without waiting
            // for request body EOF/FIN (clients may wait for status 233 before FIN).
            if (!sctx->http_replied) {
                sctx->http_replied = true;
                bool ok_sent = (sctx->mode == ServerStreamCtx::Mode::HttpAuth)
                                   ? sctx->impl->respond_auth(s, sctx)
                                   : sctx->impl->respond_masquerade(s, "404");
                if (ok_sent) {
                    lsquic_stream_wantread(s, 0);
                    lsquic_stream_shutdown(s, 0);
                }
            }
            return;
        }

        // Raw Hysteria 2 0x401 bidirectional TCP stream (or unknown non-H3 bidi stream):
        if (sctx->tcp_opened && sctx->bridge) {
            bool paused = false;
            {
                std::lock_guard<std::mutex> lock(sctx->bridge->mutex);
                if (sctx->bridge->rx_pipe.size() >= kMaxStreamBacklog) {
                    sctx->bridge->rx_paused = true;
                    paused = true;
                }
            }
            if (paused) {
                lsquic_stream_wantread(s, 0);
                return;
            }
        }

        uint8_t buf[64 * 1024];
        ssize_t n = lsquic_stream_read(s, buf, sizeof(buf));
        if (n < 0) {
            if (errno == EWOULDBLOCK || errno == EAGAIN) return;
            if (sctx->bridge) sctx->bridge->mark_remote_eof(true);
            lsquic_stream_close(s);
            return;
        }
        if (n == 0) {
            lsquic_stream_wantread(s, 0);
            lsquic_stream_shutdown(s, 0);
            if (sctx->bridge) {
                sctx->bridge->mark_remote_eof(false);
            } else {
                lsquic_stream_close(s);
            }
            return;
        }

        if (sctx->tcp_opened) {
            if (sctx->bridge) {
                bool saw_eof = false;
                bool saw_err = false;
                bool pause_read = false;
                {
                    std::lock_guard<std::mutex> lock(sctx->bridge->mutex);
                    sctx->bridge->rx_pipe.push_back(buf, static_cast<size_t>(n));
                    for (int extra = 0;
                         extra < 3 && static_cast<size_t>(n) == sizeof(buf) &&
                         sctx->bridge->rx_pipe.size() < kMaxStreamBacklog;
                         ++extra) {
                        n = lsquic_stream_read(s, buf, sizeof(buf));
                        if (n > 0) {
                            sctx->bridge->rx_pipe.push_back(
                                buf, static_cast<size_t>(n));
                        } else if (n == 0) {
                            saw_eof = true;
                            break;
                        } else {
                            if (errno != EWOULDBLOCK && errno != EAGAIN) {
                                saw_err = true;
                            }
                            break;
                        }
                    }
                    if (!saw_eof && !saw_err &&
                        sctx->bridge->rx_pipe.size() >= kMaxStreamBacklog) {
                        sctx->bridge->rx_paused = true;
                        pause_read = true;
                    }
                }
                sctx->bridge->rx_cv.notify_one();
                if (saw_err) {
                    sctx->bridge->mark_remote_eof(true);
                    lsquic_stream_close(s);
                } else if (saw_eof) {
                    lsquic_stream_wantread(s, 0);
                    lsquic_stream_shutdown(s, 0);
                    sctx->bridge->mark_remote_eof(false);
                } else if (pause_read) {
                    lsquic_stream_wantread(s, 0);
                }
            }
            return;
        }

        sctx->req_buf.insert(sctx->req_buf.end(), buf, buf + n);
        std::string host;
        uint16_t port = 0;
        size_t consumed = 0;
        FrameParse fp =
            try_parse_tcp_request(sctx->req_buf, host, port, consumed);
        if (fp == FrameParse::NeedMore) {
            if (sctx->req_buf.size() > kMaxAddressLen + kMaxPaddingLen + 32) {
                lsquic_stream_close(s);
            }
            return;
        }
        if (fp == FrameParse::UnknownStreamType) {
            // Reset/stop only this unknown bidirectional stream (e.g. Shadowrocket
            // extensions) without aborting the QUIC connection.
            lsquic_stream_shutdown(s, 2);
            lsquic_stream_close(s);
            return;
        }
        if (fp == FrameParse::Invalid || !sctx->conn_ctx->is_auth_current()) {
            auto err_resp = encode_tcp_response(false, "invalid destination");
            lsquic_stream_write(s, err_resp.data(), err_resp.size());
            lsquic_stream_flush(s);
            lsquic_stream_close(s);
            return;
        }

        auto refs = sctx->impl->dispatch_refs;
        if (!refs->enter_worker()) {
            lsquic_stream_close(s);
            return;
        }

        sctx->tcp_opened = true;
        auto bridge = std::make_shared<QuicTcpBridge>();
        bridge->stream = s;
        bridge->mailbox = sctx->impl->mailbox;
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
        sctx->req_buf.clear();
        sctx->req_buf.shrink_to_fit();
        sctx->bridge = bridge;
        sctx->conn_ctx->tcp_bridges.insert(bridge);

        auto user_stream = std::make_shared<Hy2InboundTcpStream>(bridge);
        Handoff flow{refs->tag, sctx->conn_ctx->user_email,
                     Destination{std::move(host), port, Transport::Tcp},
                     user_stream};
        std::thread([refs, flow = std::move(flow)]() mutable {
            refs->outbound.dispatch_node(std::move(flow), refs->stats);
            refs->leave_worker();
        }).detach();
    }

    static void on_write(lsquic_stream_t* s, lsquic_stream_ctx_t* h) {
        auto* sctx = reinterpret_cast<ServerStreamCtx*>(h);
        if (!sctx || !sctx->bridge) {
            lsquic_stream_wantwrite(s, 0);
            return;
        }
        flush_bridge_on_engine(s, sctx->bridge, sctx->fin_sent);
    }

    static void on_reset(lsquic_stream_t* /*s*/, lsquic_stream_ctx_t* h,
                         int /*how*/) {
        auto* sctx = reinterpret_cast<ServerStreamCtx*>(h);
        if (sctx && sctx->bridge) {
            sctx->bridge->mark_remote_eof(true);
        }
    }

    static void on_close(lsquic_stream_t* /*s*/, lsquic_stream_ctx_t* h) {
        auto* sctx = reinterpret_cast<ServerStreamCtx*>(h);
        if (!sctx) return;
        if (sctx->hset) {
            hsi_discard(sctx->hset);
            sctx->hset = nullptr;
        }
        if (sctx->bridge) {
            if (sctx->conn_ctx) {
                sctx->conn_ctx->tcp_bridges.erase(sctx->bridge);
            }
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
        auto complete =
            cctx->reassembler.push(static_cast<const uint8_t*>(buf), sz);
        if (!complete.has_value()) return;

        std::string norm_key = dns_wire::normalize_host(complete->host) + ":" +
                               std::to_string(complete->port);
        auto map_key = std::make_pair(complete->session_id, norm_key);
        const auto now = std::chrono::steady_clock::now();

        std::shared_ptr<Hy2InboundUdpTargetStream> target_stream;
        bool spawn = false;
        auto it = cctx->udp_targets.find(map_key);
        if (it != cctx->udp_targets.end() && it->second.stream &&
            !it->second.stream->is_closed()) {
            target_stream = it->second.stream;
            it->second.last_active = now;
        } else {
            // Reap closed or idle (>300s) UDP targets before creating a new worker.
            for (auto eit = cctx->udp_targets.begin(); eit != cctx->udp_targets.end();) {
                bool stale = !eit->second.stream || eit->second.stream->is_closed() ||
                             (now - eit->second.last_active >= kUdpTargetIdleTimeout);
                if (stale) {
                    if (eit->second.stream) eit->second.stream->close_input();
                    eit = cctx->udp_targets.erase(eit);
                } else {
                    ++eit;
                }
            }
            // Cap active UDP target workers per session by evicting the oldest LRU entry.
            if (cctx->udp_targets.size() >= kMaxUdpTargetsPerConn) {
                auto oldest = cctx->udp_targets.begin();
                for (auto cur = std::next(oldest); cur != cctx->udp_targets.end(); ++cur) {
                    if (cur->second.last_active < oldest->second.last_active) {
                        oldest = cur;
                    }
                }
                if (oldest != cctx->udp_targets.end()) {
                    if (oldest->second.stream) oldest->second.stream->close_input();
                    cctx->udp_targets.erase(oldest);
                }
            }

            auto refs = cctx->impl->dispatch_refs;
            if (!refs->enter_worker()) {
                return;
            }

            Impl* impl_ptr = cctx->impl;
            auto mb = cctx->impl->mailbox;
            ServerConnCtx* cctx_ptr = cctx;
            uint32_t sid = complete->session_id;
            std::string reply_addr = complete->address;
            target_stream = std::make_shared<Hy2InboundUdpTargetStream>(
                [mb, impl_ptr, cctx_ptr, sid, reply_addr](const uint8_t* data,
                                                          size_t len) {
                    if (len > kMaxUdpPayload) return;
                    std::vector<uint8_t> copy(data, data + len);
                    mb->post([impl_ptr, cctx_ptr, sid, reply_addr,
                              payload = std::move(copy)]() mutable {
                        if (impl_ptr->conns.count(cctx_ptr) == 0 ||
                            !cctx_ptr->conn) {
                            return;
                        }
                        if (cctx_ptr->dg_pending.size() >= 512) return;
                        cctx_ptr->dg_pending.push_back(PendingOutDatagram{
                            sid, reply_addr, std::move(payload)});
                        lsquic_conn_want_datagram_write(cctx_ptr->conn, 1);
                    });
                });
            cctx->udp_targets[map_key] = ServerConnCtx::UdpTargetEntry{target_stream, now};
            spawn = true;
        }

        target_stream->push(std::move(complete->payload));
        if (spawn) {
            auto refs = cctx->impl->dispatch_refs;
            auto mb = cctx->impl->mailbox;
            Impl* impl_ptr = cctx->impl;
            ServerConnCtx* cctx_ptr = cctx;
            Handoff flow{refs->tag, cctx->user_email,
                         Destination{complete->host, complete->port,
                                     Transport::Udp},
                         target_stream};
            std::thread([refs, mb, impl_ptr, cctx_ptr, map_key, target_stream,
                         flow = std::move(flow)]() mutable {
                refs->outbound.dispatch_node(std::move(flow), refs->stats);
                target_stream->close_input();
                mb->post([impl_ptr, cctx_ptr, map_key, target_stream]() {
                    if (impl_ptr->conns.count(cctx_ptr) == 0) return;
                    auto fit = cctx_ptr->udp_targets.find(map_key);
                    if (fit != cctx_ptr->udp_targets.end() &&
                        fit->second.stream == target_stream) {
                        cctx_ptr->udp_targets.erase(fit);
                    }
                });
                refs->leave_worker();
            }).detach();
        }
    }

    static ssize_t on_dg_write(lsquic_conn_t* c, void* buf, size_t sz) {
        auto* cctx = reinterpret_cast<ServerConnCtx*>(lsquic_conn_get_ctx(c));
        if (!cctx) {
            lsquic_conn_want_datagram_write(c, 0);
            return -1;
        }
        return hy2_write_next_datagram(c, buf, sz, cctx->dg_pending,
                                       cctx->dg_wire_frames, cctx->next_packet_id);
    }

    bool respond_masquerade(lsquic_stream_t* s, const std::string& status_code) {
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
                cctx->user_gen = matched->generation;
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
        while (!stopping.load(std::memory_order_acquire)) {
            drain_tasks();
            lsquic_engine_process_conns(engine);
            if (lsquic_engine_has_unsent_packets(engine)) {
                lsquic_engine_send_unsent_packets(engine);
            }
            if (stopping.load(std::memory_order_acquire)) break;

            int diff_us = 0;
            int wait_ms = 50;
            if (lsquic_engine_earliest_adv_tick(engine, &diff_us)) {
                if (diff_us <= 0) {
                    wait_ms = 0;
                } else {
                    wait_ms = std::min(50, (diff_us + 999) / 1000);
                }
            }

            struct pollfd pfds[2] = {
                {fd, POLLIN, 0},
                {wake_pipe[0], POLLIN, 0},
            };
            int pr = ::poll(pfds, 2, wait_ms);
            if (pr <= 0) continue;

            if (pfds[1].revents & POLLIN) {
                uint8_t drain[64];
                while (::read(wake_pipe[0], drain, sizeof(drain)) > 0) {}
                mailbox->clear_armed();
            }
            if (pfds[0].revents & POLLIN) {
                hy2_recv_packets_io(
                    fd, engine,
                    reinterpret_cast<const sockaddr*>(&bind_addr),
                    /*peer_ctx=*/this, salamander, udp_scratch);
            }
        }

        // Shutdown all remaining connections on the engine thread before exit.
        drain_tasks();
        std::vector<lsquic_conn_t*> live_conns;
        for (ServerConnCtx* cctx : conns) {
            if (cctx && cctx->conn) live_conns.push_back(cctx->conn);
        }
        for (lsquic_conn_t* c : live_conns) {
            lsquic_conn_close(c);
        }
        lsquic_engine_process_conns(engine);
    }
};

Hy2Inbound::Hy2Inbound(std::string tag, Outbound& outbound, Stats& stats)
    : impl_(std::make_unique<Impl>(std::move(tag), outbound, stats)) {}

Hy2Inbound::~Hy2Inbound() {
    impl_->stopping.store(true, std::memory_order_release);
    impl_->dispatch_refs->mark_stopping();
    impl_->mailbox->wake();
    if (impl_->event_thread.joinable()) {
        impl_->event_thread.join();
    }
    impl_->mailbox->shutdown();
    if (impl_->engine) {
        lsquic_engine_destroy(impl_->engine);
        impl_->engine = nullptr;
    }
    impl_->dispatch_refs->wait_all_drained();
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
    for (const auto& [email_k, existing] : impl_->users) {
        if (email_k != account.email &&
            constant_time_eq(existing.password, account.password)) {
            return false;
        }
    }
    impl_->users[account.email] = StoredHy2User{
        account.email, account.password, std::make_shared<int>(1)};
    return true;
}

bool Hy2Inbound::remove_user(const std::string& email) {
    std::lock_guard<std::mutex> lock(impl_->users_mutex);
    return impl_->users.erase(email) > 0;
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

    if (::pipe(impl_->wake_pipe) != 0) return false;
    set_nonblocking(impl_->wake_pipe[0]);
    set_nonblocking(impl_->wake_pipe[1]);
    impl_->mailbox->attach_pipe(impl_->wake_pipe[1]);

    impl_->fd = ::socket(family, SOCK_DGRAM, 0);
    if (impl_->fd < 0) return false;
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
    set_nonblocking(impl_->fd);
    set_udp_socket_buffers(impl_->fd);

    if (::bind(impl_->fd, reinterpret_cast<const sockaddr*>(&impl_->bind_addr),
               impl_->bind_addr_len) < 0) {
        return false;
    }

    ensure_lsquic_global_init();

    struct lsquic_engine_settings settings{};
    lsquic_engine_init_settings(&settings, LSENG_HTTP_SERVER);
    settings.es_datagrams = 1;
    settings.es_ext_http_prio = 0;
    settings.es_init_max_streams_bidi = 128;
    settings.es_init_max_data = 2 * 1024 * 1024;
    settings.es_init_max_stream_data_bidi_remote = 512 * 1024;
    settings.es_init_max_stream_data_bidi_local = 512 * 1024;
    settings.es_max_cfcw = 2 * 1024 * 1024;
    settings.es_max_sfcw = 512 * 1024;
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
    api.ea_hsi_if = &kHy2HsetIf;
    api.ea_hsi_ctx = impl_.get();
    api.ea_get_ssl_ctx = Impl::get_ssl_ctx;

    impl_->engine = lsquic_engine_new(LSENG_HTTP_SERVER, &api);
    if (!impl_->engine) return false;

    impl_->event_thread = std::thread([this]() { impl_->event_loop(); });
    return true;
}

// ====================================================== make_hy2_landing ===

namespace {

bool parse_hysteria_udp_header(const std::string& val) {
    std::string low = ascii_lower(val);
    return low == "true" || low == "1" || low == "t";
}

class Hy2ClientSession : public std::enable_shared_from_this<Hy2ClientSession> {
public:
    struct UdpAssocQueue {
        std::mutex mutex;
        std::condition_variable cv;
        std::deque<std::vector<uint8_t>> packets;
        bool closed{false};
    };

    Hy2ClientSession(Hy2LandingConfig cfg, sockaddr_storage peer_sa, int family)
        : cfg_(std::move(cfg)),
          peer_sa_(peer_sa),
          family_(family),
          salamander_(cfg_.obfs_password) {}

    ~Hy2ClientSession() {
        shutdown_session();
        if (event_thread_.joinable()) {
            if (event_thread_.get_id() == std::this_thread::get_id()) {
                event_thread_.detach();
            } else {
                event_thread_.join();
            }
        }
        mailbox_->shutdown();
        if (engine_) {
            lsquic_engine_destroy(engine_);
            engine_ = nullptr;
        }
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

        if (::pipe(wake_pipe_) != 0) return false;
        set_nonblocking(wake_pipe_[0]);
        set_nonblocking(wake_pipe_[1]);
        mailbox_->attach_pipe(wake_pipe_[1]);

        fd_ = ::socket(family_, SOCK_DGRAM, 0);
        if (fd_ < 0) return false;
        if (family_ == AF_INET6) {
            int v6only = 1;
            ::setsockopt(fd_, IPPROTO_IPV6, IPV6_V6ONLY, &v6only,
                         sizeof(v6only));
        }
        set_nosigpipe(fd_);
        set_nonblocking(fd_);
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

        ensure_lsquic_global_init();

        struct lsquic_engine_settings settings{};
        lsquic_engine_init_settings(&settings, LSENG_HTTP);
        settings.es_datagrams = 1;
        settings.es_ext_http_prio = 0;
        settings.es_handshake_to = 5 * 1000 * 1000;
        settings.es_init_max_streams_bidi = 128;
        settings.es_init_max_data = 2 * 1024 * 1024;
        settings.es_init_max_stream_data_bidi_local = 512 * 1024;
        settings.es_init_max_stream_data_bidi_remote = 512 * 1024;
        settings.es_max_cfcw = 2 * 1024 * 1024;
        settings.es_max_sfcw = 512 * 1024;
        settings.es_ping_period = 15;
        settings.es_ping_without_streams = 1;
        settings.es_ua = "kerlico/hy2";
        apply_hy2_plpmtu_settings(settings, family_, salamander_.enabled());
        hy2_internal::apply_hy2_congestion_settings(settings, cfg_.congestion, cfg_.loss_mode);

        static const struct lsquic_stream_if kClientStreamIf = [] {
            struct lsquic_stream_if sif{};
            sif.on_new_conn = Hy2ClientSession::on_new_conn;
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

        event_thread_ = std::thread([this]() { event_loop(); });

        std::unique_lock<std::mutex> lock(state_mutex_);
        bool done = auth_cv_.wait_for(lock, kHandshakeTimeout, [&] {
            return auth_finished_ || conn_closed_;
        });
        if (!done || !auth_ok_ || conn_closed_) {
            lock.unlock();
            shutdown_session();
            return false;
        }
        return true;
    }

    bool is_healthy() const {
        return alive_.load(std::memory_order_acquire) &&
               !conn_closed_atomic_.load(std::memory_order_acquire);
    }

    bool peer_allows_udp() const {
        return udp_enabled_.load(std::memory_order_acquire);
    }

    std::shared_ptr<QuicTcpBridge> open_tcp_stream(const std::string& host,
                                                   uint16_t port) {
        if (!is_healthy()) return nullptr;
        auto req_frame = encode_tcp_request(host, port);
        if (!req_frame.has_value()) return nullptr;

        auto bridge = std::make_shared<QuicTcpBridge>();
        bridge->tx_buf.push_back(req_frame->data(), req_frame->size());

        post_task([this, bridge]() {
            if (conn_closed_ || !conn_) {
                bridge->mark_engine_closed();
                return;
            }
            pending_tcp_bridges_.push_back(bridge);
            lsquic_conn_make_stream(conn_);
        });

        std::unique_lock<std::mutex> lock(bridge->mutex);
        bool got = bridge->rx_cv.wait_for(lock, kHandshakeTimeout, [&] {
            return bridge->resp_ready || bridge->engine_closed ||
                   bridge->remote_eof;
        });
        if (!got || !bridge->resp_ok) {
            lock.unlock();
            bridge->request_fin();
            return nullptr;
        }
        return bridge;
    }

    std::pair<uint32_t, std::shared_ptr<UdpAssocQueue>> open_udp_association() {
        if (!is_healthy() || !peer_allows_udp()) return {0, nullptr};
        uint32_t sid =
            next_udp_session_id_.fetch_add(1, std::memory_order_relaxed);
        if (sid == 0) {
            sid = next_udp_session_id_.fetch_add(1, std::memory_order_relaxed);
        }
        auto q = std::make_shared<UdpAssocQueue>();
        {
            std::lock_guard<std::mutex> lock(udp_mutex_);
            udp_assocs_[sid] = q;
        }
        return {sid, q};
    }

    void close_udp_association(uint32_t sid) {
        std::shared_ptr<UdpAssocQueue> q;
        {
            std::lock_guard<std::mutex> lock(udp_mutex_);
            auto it = udp_assocs_.find(sid);
            if (it != udp_assocs_.end()) {
                q = it->second;
                udp_assocs_.erase(it);
            }
        }
        if (q) {
            {
                std::lock_guard<std::mutex> lock(q->mutex);
                q->closed = true;
            }
            q->cv.notify_all();
        }
    }

    bool send_udp_datagram(uint32_t sid, const std::string& address,
                           const uint8_t* data, size_t len) {
        if (!is_healthy() || len > kMaxUdpPayload) return false;
        std::vector<uint8_t> copy(data, data + len);
        post_task([this, sid, address, payload = std::move(copy)]() mutable {
            if (conn_closed_ || !conn_) return;
            if (dg_pending_.size() >= 512) return;
            dg_pending_.push_back(
                PendingOutDatagram{sid, address, std::move(payload)});
            lsquic_conn_want_datagram_write(conn_, 1);
        });
        return true;
    }

    void shutdown_session() {
        if (!alive_.exchange(false, std::memory_order_acq_rel)) return;
        wake_loop();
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

    void wake_loop() { mailbox_->wake(); }

    void post_task(std::function<void()> fn) {
        mailbox_->post(std::move(fn));
    }

    void drain_tasks() { mailbox_->drain(); }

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

        for (auto& br : active_tcp_bridges_) {
            if (br) br->mark_engine_closed();
        }
        active_tcp_bridges_.clear();

        std::vector<std::shared_ptr<UdpAssocQueue>> qs;
        {
            std::lock_guard<std::mutex> lock(udp_mutex_);
            for (auto& [_, q] : udp_assocs_) qs.push_back(q);
            udp_assocs_.clear();
        }
        for (auto& q : qs) {
            {
                std::lock_guard<std::mutex> lock(q->mutex);
                q->closed = true;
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
        return hy2_send_packets_io(self->fd_, self->salamander_,
                                   self->udp_scratch_, specs, count,
                                   /*ignore_send_err=*/false);
    }

    static lsquic_conn_ctx_t* on_new_conn(void* stream_if_ctx,
                                          lsquic_conn_t* c) {
        auto* self = static_cast<Hy2ClientSession*>(stream_if_ctx);
        self->conn_ = c;
        lsquic_conn_make_stream(c);  // initiate /auth stream
        return reinterpret_cast<lsquic_conn_ctx_t*>(self);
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
            lsquic_stream_close(s);
            return nullptr;
        }

        auto bridge = std::move(self->pending_tcp_bridges_.front());
        self->pending_tcp_bridges_.pop_front();
        sctx->bridge = bridge;
        self->active_tcp_bridges_.insert(bridge);

        {
            std::lock_guard<std::mutex> lock(bridge->mutex);
            bridge->stream = s;
            bridge->mailbox = self->mailbox_;
        }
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
        if (sctx->is_auth) {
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

        if (sctx->is_auth) {
            if (!sctx->auth_headers_recvd) {
                auto* hset = static_cast<HeaderSet*>(lsquic_stream_get_hset(s));
                if (hset) {
                    sctx->auth_headers_recvd = true;
                    const std::string& st = hset->headers.status;
                    bool status_233 =
                        (st == "233" || st.rfind("233 ", 0) == 0);
                    bool udp_ok =
                        parse_hysteria_udp_header(hset->headers.hysteria_udp);
                    hsi_discard(hset);

                    sctx->self->udp_enabled_.store(udp_ok,
                                                   std::memory_order_release);
                    {
                        std::lock_guard<std::mutex> lock(
                            sctx->self->state_mutex_);
                        sctx->self->auth_ok_ = status_233;
                        sctx->self->auth_finished_ = true;
                    }
                    sctx->self->auth_cv_.notify_all();
                }
            }
            uint8_t discard[4096];
            ssize_t n = lsquic_stream_read(s, discard, sizeof(discard));
            if (n == 0 || (n < 0 && errno != EWOULDBLOCK && errno != EAGAIN)) {
                if (!sctx->auth_headers_recvd) {
                    {
                        std::lock_guard<std::mutex> lock(
                            sctx->self->state_mutex_);
                        sctx->self->auth_ok_ = false;
                        sctx->self->auth_finished_ = true;
                    }
                    sctx->self->auth_cv_.notify_all();
                }
                lsquic_stream_close(s);
            }
            return;
        }

        // Raw 0x401 TCP proxy stream:
        if (sctx->resp_parsed && sctx->bridge) {
            bool paused = false;
            {
                std::lock_guard<std::mutex> lock(sctx->bridge->mutex);
                if (sctx->bridge->rx_pipe.size() >= kMaxStreamBacklog) {
                    sctx->bridge->rx_paused = true;
                    paused = true;
                }
            }
            if (paused) {
                lsquic_stream_wantread(s, 0);
                return;
            }
        }

        uint8_t buf[64 * 1024];
        ssize_t n = lsquic_stream_read(s, buf, sizeof(buf));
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

        if (sctx->resp_parsed) {
            if (sctx->bridge) {
                bool saw_eof = false;
                bool saw_err = false;
                bool pause_read = false;
                {
                    std::lock_guard<std::mutex> lock(sctx->bridge->mutex);
                    sctx->bridge->rx_pipe.push_back(buf, static_cast<size_t>(n));
                    for (int extra = 0;
                         extra < 3 && static_cast<size_t>(n) == sizeof(buf) &&
                         sctx->bridge->rx_pipe.size() < kMaxStreamBacklog;
                         ++extra) {
                        n = lsquic_stream_read(s, buf, sizeof(buf));
                        if (n > 0) {
                            sctx->bridge->rx_pipe.push_back(
                                buf, static_cast<size_t>(n));
                        } else if (n == 0) {
                            saw_eof = true;
                            break;
                        } else {
                            if (errno != EWOULDBLOCK && errno != EAGAIN) {
                                saw_err = true;
                            }
                            break;
                        }
                    }
                    if (!saw_eof && !saw_err &&
                        sctx->bridge->rx_pipe.size() >= kMaxStreamBacklog) {
                        sctx->bridge->rx_paused = true;
                        pause_read = true;
                    }
                }
                sctx->bridge->rx_cv.notify_one();
                if (saw_err) {
                    sctx->bridge->mark_remote_eof(true);
                    lsquic_stream_close(s);
                } else if (saw_eof) {
                    lsquic_stream_wantread(s, 0);
                    lsquic_stream_shutdown(s, 0);
                    sctx->bridge->mark_remote_eof(false);
                } else if (pause_read) {
                    lsquic_stream_wantread(s, 0);
                }
            }
            return;
        }

        sctx->resp_buf.insert(sctx->resp_buf.end(), buf, buf + n);
        bool ok = false;
        std::string msg;
        size_t consumed = 0;
        FrameParse fp =
            try_parse_tcp_response(sctx->resp_buf, ok, msg, consumed);
        if (fp == FrameParse::NeedMore) {
            if (sctx->resp_buf.size() > kMaxMessageLen + kMaxPaddingLen + 32) {
                if (sctx->bridge) sctx->bridge->mark_remote_eof(true);
                lsquic_stream_close(s);
            }
            return;
        }
        if (fp == FrameParse::Invalid || !ok) {
            if (sctx->bridge) {
                {
                    std::lock_guard<std::mutex> lock(sctx->bridge->mutex);
                    sctx->bridge->resp_ready = true;
                    sctx->bridge->resp_ok = false;
                }
                sctx->bridge->rx_cv.notify_all();
            }
            lsquic_stream_close(s);
            return;
        }

        sctx->resp_parsed = true;
        if (sctx->bridge) {
            bool pause_initial = false;
            {
                std::lock_guard<std::mutex> lock(sctx->bridge->mutex);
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
        sctx->resp_buf.clear();
        sctx->resp_buf.shrink_to_fit();
    }

    static void on_reset(lsquic_stream_t* /*s*/, lsquic_stream_ctx_t* h,
                         int /*how*/) {
        auto* sctx = reinterpret_cast<ClientStreamCtx*>(h);
        if (sctx && sctx->bridge) {
            sctx->bridge->mark_remote_eof(true);
        }
    }

    static void on_close(lsquic_stream_t* /*s*/, lsquic_stream_ctx_t* h) {
        auto* sctx = reinterpret_cast<ClientStreamCtx*>(h);
        if (!sctx) return;
        if (sctx->bridge) {
            if (sctx->self) {
                sctx->self->active_tcp_bridges_.erase(sctx->bridge);
            }
            sctx->bridge->mark_engine_closed();
        }
        delete sctx;
    }

    static void on_datagram(lsquic_conn_t* c, const void* buf, size_t sz) {
        auto* self =
            reinterpret_cast<Hy2ClientSession*>(lsquic_conn_get_ctx(c));
        if (!self) return;
        auto complete =
            self->reassembler_.push(static_cast<const uint8_t*>(buf), sz);
        if (!complete.has_value()) return;

        std::shared_ptr<UdpAssocQueue> q;
        {
            std::lock_guard<std::mutex> lock(self->udp_mutex_);
            auto it = self->udp_assocs_.find(complete->session_id);
            if (it != self->udp_assocs_.end()) q = it->second;
        }
        if (!q) return;
        {
            std::lock_guard<std::mutex> lock(q->mutex);
            if (q->closed || q->packets.size() >= 128) return;
            q->packets.push_back(std::move(complete->payload));
        }
        q->cv.notify_all();
    }

    static ssize_t on_dg_write(lsquic_conn_t* c, void* buf, size_t sz) {
        auto* self =
            reinterpret_cast<Hy2ClientSession*>(lsquic_conn_get_ctx(c));
        if (!self) {
            lsquic_conn_want_datagram_write(c, 0);
            return -1;
        }
        return hy2_write_next_datagram(c, buf, sz, self->dg_pending_,
                                       self->dg_wire_frames_, self->next_packet_id_);
    }

    void event_loop() {
        while (alive_.load(std::memory_order_acquire) &&
               !conn_closed_atomic_.load(std::memory_order_acquire)) {
            drain_tasks();
            lsquic_engine_process_conns(engine_);
            if (lsquic_engine_has_unsent_packets(engine_)) {
                lsquic_engine_send_unsent_packets(engine_);
            }
            if (!alive_.load(std::memory_order_acquire) ||
                conn_closed_atomic_.load(std::memory_order_acquire)) {
                break;
            }

            int diff_us = 0;
            int wait_ms = 50;
            if (lsquic_engine_earliest_adv_tick(engine_, &diff_us)) {
                if (diff_us <= 0) {
                    wait_ms = 0;
                } else {
                    wait_ms = std::min(50, (diff_us + 999) / 1000);
                }
            }

            struct pollfd pfds[2] = {
                {fd_, POLLIN, 0},
                {wake_pipe_[0], POLLIN, 0},
            };
            int pr = ::poll(pfds, 2, wait_ms);
            if (pr <= 0) continue;

            if (pfds[1].revents & POLLIN) {
                uint8_t drain[64];
                while (::read(wake_pipe_[0], drain, sizeof(drain)) > 0) {}
                mailbox_->clear_armed();
            }
            if (pfds[0].revents & POLLIN) {
                hy2_recv_packets_io(
                    fd_, engine_,
                    reinterpret_cast<const sockaddr*>(&local_sa_),
                    /*peer_ctx=*/this, salamander_, udp_scratch_);
            }
        }

        drain_tasks();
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
    SalamanderCodec salamander_;
    UdpIoScratch udp_scratch_;

    SSL_CTX* ssl_ctx_{nullptr};
    lsquic_engine_t* engine_{nullptr};
    lsquic_conn_t* conn_{nullptr};
    int fd_{-1};
    int wake_pipe_[2]{-1, -1};
    std::shared_ptr<EngineMailbox> mailbox_{std::make_shared<EngineMailbox>()};
    std::atomic<bool> alive_{true};
    std::atomic<bool> conn_closed_atomic_{false};
    std::atomic<bool> udp_enabled_{false};
    std::thread event_thread_;

    std::mutex state_mutex_;
    std::condition_variable auth_cv_;
    bool auth_finished_{false};
    bool auth_ok_{false};
    bool conn_closed_{false};
    bool auth_stream_opened_{false};

    std::deque<std::shared_ptr<QuicTcpBridge>> pending_tcp_bridges_;
    std::set<std::shared_ptr<QuicTcpBridge>> active_tcp_bridges_;

    Hy2UdpReassembler reassembler_;
    uint16_t next_packet_id_{1};
    std::deque<PendingOutDatagram> dg_pending_;
    std::deque<std::vector<uint8_t>> dg_wire_frames_;

    std::atomic<uint32_t> next_udp_session_id_{1};
    std::mutex udp_mutex_;
    std::unordered_map<uint32_t, std::shared_ptr<UdpAssocQueue>> udp_assocs_;
};

class Hy2ClientTcpStream : public InboundStream {
public:
    Hy2ClientTcpStream(std::shared_ptr<Hy2ClientSession> session,
                       std::shared_ptr<QuicTcpBridge> bridge)
        : session_(std::move(session)), bridge_(std::move(bridge)) {}

    ~Hy2ClientTcpStream() override { bridge_->request_fin(); }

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

private:
    std::shared_ptr<Hy2ClientSession> session_;
    std::shared_ptr<QuicTcpBridge> bridge_;
};

using Hy2LandingTcpStream = Hy2ClientTcpStream;

class Hy2LandingUdpStream : public InboundStream {
public:
    Hy2LandingUdpStream(std::shared_ptr<Hy2ClientSession> session,
                        uint32_t session_id,
                        std::shared_ptr<Hy2ClientSession::UdpAssocQueue> queue,
                        std::string formatted_dest)
        : session_(std::move(session)),
          session_id_(session_id),
          queue_(std::move(queue)),
          formatted_dest_(std::move(formatted_dest)) {}

    ~Hy2LandingUdpStream() override {
        session_->close_udp_association(session_id_);
    }

    size_t read(uint8_t* buffer, size_t capacity) override {
        std::unique_lock<std::mutex> lock(queue_->mutex);
        bool ok = queue_->cv.wait_for(lock, kUdpLandingIdleTimeout, [&] {
            return !queue_->packets.empty() || queue_->closed;
        });
        if (!ok || queue_->packets.empty()) return 0;
        if (queue_->packets.front().size() > capacity) {
            throw OpenError(OpenError::Kind::Transport);
        }
        size_t n = queue_->packets.front().size();
        if (n > 0) std::memcpy(buffer, queue_->packets.front().data(), n);
        queue_->packets.pop_front();
        return n;
    }

    size_t write(const uint8_t* data, size_t length) override {
        if (!session_->send_udp_datagram(session_id_, formatted_dest_, data,
                                         length)) {
            throw OpenError(OpenError::Kind::Transport);
        }
        return length;
    }

private:
    std::shared_ptr<Hy2ClientSession> session_;
    uint32_t session_id_;
    std::shared_ptr<Hy2ClientSession::UdpAssocQueue> queue_;
    std::string formatted_dest_;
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

        auto session = acquire_authenticated_session();
        if (!session) {
            throw OpenError(OpenError::Kind::Transport);
        }

        if (destination.transport == Transport::Tcp) {
            auto bridge =
                session->open_tcp_stream(destination.host, destination.port);
            if (!bridge) {
                throw OpenError(OpenError::Kind::Transport);
            }
            return std::make_shared<Hy2LandingTcpStream>(std::move(session),
                                                         std::move(bridge));
        }

        auto [sid, queue] = session->open_udp_association();
        if (!queue) {
            throw OpenError(OpenError::Kind::Transport);
        }
        return std::make_shared<Hy2LandingUdpStream>(
            std::move(session), sid, std::move(queue),
            std::move(*formatted_dest));
    }

private:
    std::shared_ptr<Hy2ClientSession> acquire_authenticated_session() {
        std::lock_guard<std::mutex> lock(mutex_);
        if (active_ && active_->is_healthy()) {
            return active_;
        }
        active_.reset();

        std::string host = strip_brackets(cfg_.address);
        std::vector<std::string> candidates;
        if (dns_wire::ip_literal_family(host) != 0) {
            candidates.push_back(host);
        } else {
            candidates = cfg_.dns->lookup(host);
        }
        if (candidates.empty()) return nullptr;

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
                return active_;
            }
        }
        return nullptr;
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
    // Subtract 8-byte Salamander salt so wire UDP datagrams stay within
    // IPv6 1280B min MTU (1224 + 8 + 48 = 1280) and Ethernet 1500B MTU.
    // Keep IPv4 base >= 1200B per RFC 9000 §14.1 (1200 + 8 + 28 = 1236).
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

ssize_t hy2_write_next_datagram(lsquic_conn_t* c, void* buf, size_t sz,
                                std::deque<PendingOutDatagram>& dg_pending,
                                std::deque<std::vector<uint8_t>>& dg_wire_frames,
                                uint16_t& next_packet_id) {
    while (dg_wire_frames.empty() && !dg_pending.empty()) {
        const PendingOutDatagram& front = dg_pending.front();
        const size_t hdr_len = 8 + varint_len(front.address.size()) + front.address.size();
        const size_t min_chunk =
            front.payload.empty() ? 0 : ((front.payload.size() + 254) / 255);
        const size_t min_needed =
            hdr_len + std::max<size_t>(min_chunk, front.payload.empty() ? 0 : 1);

        // Permanently unsendable even at max Hy2 slice size (1100B): drop only this packet.
        if (front.payload.size() > kMaxUdpPayload || min_needed > 1100) {
            dg_pending.pop_front();
            continue;
        }

        const size_t full_single = hdr_len + front.payload.size();
        const size_t min_viable =
            (full_single <= 128)
                ? full_single
                : std::max<size_t>(min_needed, std::min<size_t>(128, full_single));

        if (sz < min_viable) {
            if (c) {
                if (lsquic_conn_set_min_datagram_size(c, min_viable) != 0) {
                    // Exceeds peer's advertised max_datagram_frame_size: drop only this packet.
                    dg_pending.pop_front();
                    continue;
                }
                lsquic_conn_want_datagram_write(c, 1);
            }
            return -1;
        }

        uint16_t pid = next_packet_id;
        if (slice_hy2_udp_datagram(front.session_id, pid, front.address,
                                   front.payload.data(), front.payload.size(), sz,
                                   dg_wire_frames)) {
            ++next_packet_id;
            if (next_packet_id == 0) next_packet_id = 1;
            dg_pending.pop_front();
        } else {
            if (sz >= 1100) {
                dg_pending.pop_front();
                continue;
            }
            if (c) {
                lsquic_conn_set_min_datagram_size(c, min_viable);
                lsquic_conn_want_datagram_write(c, 1);
            }
            return -1;
        }
    }

    if (dg_wire_frames.empty()) {
        if (c) {
            lsquic_conn_set_min_datagram_size(c, 0);
            lsquic_conn_want_datagram_write(c, 0);
        }
        return -1;
    }

    if (dg_wire_frames.front().size() > sz) {
        if (dg_wire_frames.front().size() > 1150) {
            dg_wire_frames.pop_front();
        } else if (c) {
            if (lsquic_conn_set_min_datagram_size(c, dg_wire_frames.front().size()) != 0) {
                dg_wire_frames.pop_front();
            } else {
                lsquic_conn_want_datagram_write(c, 1);
            }
        }
        if (dg_wire_frames.empty() && dg_pending.empty() && c) {
            lsquic_conn_set_min_datagram_size(c, 0);
            lsquic_conn_want_datagram_write(c, 0);
        }
        return -1;
    }

    const auto& frame = dg_wire_frames.front();
    size_t flen = frame.size();
    std::memcpy(buf, frame.data(), flen);
    dg_wire_frames.pop_front();
    if (c) {
        lsquic_conn_set_min_datagram_size(
            c, dg_wire_frames.empty() ? 0 : dg_wire_frames.front().size());
        if (!dg_wire_frames.empty() || !dg_pending.empty()) {
            lsquic_conn_want_datagram_write(c, 1);
        } else {
            lsquic_conn_want_datagram_write(c, 0);
        }
    }
    return static_cast<ssize_t>(flen);
}

}  // namespace hy2_internal

}  // namespace kerlico
