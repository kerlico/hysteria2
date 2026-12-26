#pragma once

/// High-performance single-threaded QUIC engine I/O primitives for Hysteria 2:
///   - `hy2_fast_random_bytes`: thread-private 16 KiB SIMD ChaCha20 CSPRNG pool
///   - `Hy2PackoutPool`: zero-malloc `lsquic_packout_mem_if` (`ea_pmi`) slab pool
///   - `SalamanderCodec` & `UdpIoScratch`: pre-keyed BLAKE2b-256 + 64-slot
///     uninitialized `AlignedRawBuf` batched UDP send/receive (`recvmmsg`/`sendmmsg`)
///   - `Hy2Poller`: microsecond-accurate `kqueue` (macOS/BSD) and `epoll` /
///     `epoll_pwait2` (Linux) multiplexer with monotonic 64-bit token dispatch
///   - Zero-allocation `Hy2UdpFrameSpanView` parser and `Hy2DatagramSlabPool`
///     pre-headered datagram slabs

#include "kerlico/core/fast_containers.hpp"

#include <lsquic.h>
#include <openssl/blake2.h>
#include <openssl/chacha.h>
#include <openssl/rand.h>

#include <algorithm>
#include <arpa/inet.h>
#include <array>
#include <cerrno>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <fcntl.h>
#include <netinet/in.h>
#include <new>
#include <optional>
#include <string>
#include <string_view>
#include <sys/socket.h>
#include <sys/uio.h>
#include <unistd.h>
#include <vector>

#if defined(__APPLE__) || defined(__FreeBSD__) || defined(__NetBSD__) || defined(__OpenBSD__)
#define KERLICO_HY2_USE_KQUEUE 1
#include <sys/event.h>
#elif defined(__linux__)
#define KERLICO_HY2_USE_KQUEUE 0
#include <dlfcn.h>
#include <sys/epoll.h>
#else
#define KERLICO_HY2_USE_KQUEUE 0
#include <poll.h>
#endif

namespace kerlico::hy2_io {

inline constexpr size_t kMaxAddressLen = 2048;
inline constexpr size_t kMaxUdpPayload = 65527;
inline constexpr size_t kMaxSingleDgFrame = 1100;

inline constexpr uint32_t kEvRead = 1u << 0;
inline constexpr uint32_t kEvWrite = 1u << 1;
inline constexpr uint32_t kEvErr = 1u << 2;

inline int64_t steady_now_ms() noexcept {
    return std::chrono::duration_cast<std::chrono::milliseconds>(
               std::chrono::steady_clock::now().time_since_epoch())
        .count();
}

inline int nonblock_send_flags() noexcept {
#ifdef MSG_NOSIGNAL
    return MSG_DONTWAIT | MSG_NOSIGNAL;
#else
    return MSG_DONTWAIT;
#endif
}

inline bool set_fd_nonblocking(int fd) noexcept {
    if (fd < 0) return false;
    int fl = ::fcntl(fd, F_GETFL, 0);
    return fl >= 0 && ((fl & O_NONBLOCK) != 0 || ::fcntl(fd, F_SETFL, fl | O_NONBLOCK) == 0);
}

inline void set_fd_cloexec(int fd) noexcept {
    if (fd < 0) return;
    int fl = ::fcntl(fd, F_GETFD, 0);
    if (fl >= 0 && (fl & FD_CLOEXEC) == 0) {
        (void)::fcntl(fd, F_SETFD, fl | FD_CLOEXEC);
    }
}

// --- 1. Thread-private 16 KiB SIMD ChaCha20 CSPRNG pool (optimization.md §1.6) ---

struct ChaChaRngPool {
    static constexpr size_t kPoolBytes = 16 * 1024;
    static constexpr size_t kReseedInterval = 256 * 1024;

    alignas(64) uint8_t buf[kPoolBytes];
    alignas(64) uint8_t zeros[kPoolBytes]{};
    uint8_t key[32]{};
    uint32_t counter{0};
    size_t pos{kPoolBytes};
    size_t since_reseed{kReseedInterval};

    void refill() noexcept {
        if (since_reseed >= kReseedInterval || counter == 0) {
            (void)RAND_bytes(key, sizeof(key));
            counter = 1;
            since_reseed = 0;
        }
        uint8_t nonce[12]{};
        CRYPTO_chacha_20(buf, zeros, kPoolBytes, key, nonce, counter);
        counter += static_cast<uint32_t>(kPoolBytes / 64);
        since_reseed += kPoolBytes;
        pos = 0;
    }

    void draw(uint8_t* __restrict dst, size_t n) noexcept {
        while (n > 0) {
            if (pos >= kPoolBytes) [[unlikely]] {
                refill();
            }
            const size_t take = std::min(n, kPoolBytes - pos);
            std::memcpy(dst, buf + pos, take);
            dst += take;
            pos += take;
            n -= take;
        }
    }
};

inline void fast_random_bytes(uint8_t* __restrict out, size_t len) noexcept {
    if (len == 0) return;
    if (len > 4096) [[unlikely]] {
        (void)RAND_bytes(out, len);
        return;
    }
    thread_local ChaChaRngPool pool;
    pool.draw(out, len);
}

// --- 2. Engine-private zero-malloc lsquic packet-out memory pool (`ea_pmi`) ---

class Hy2PackoutPool {
public:
    static constexpr size_t kSlotCap = 2048;
    static constexpr size_t kMaxRetained = 512;  // <= 1 MiB max idle retention

    Hy2PackoutPool() = default;
    ~Hy2PackoutPool() noexcept { clear(); }

    Hy2PackoutPool(const Hy2PackoutPool&) = delete;
    Hy2PackoutPool& operator=(const Hy2PackoutPool&) = delete;

    void* allocate(unsigned short sz) noexcept {
        if (sz > kSlotCap) [[unlikely]] {
            auto* hdr = static_cast<uint8_t*>(
                ::operator new[](64 + static_cast<size_t>(sz), std::align_val_t{64},
                                 std::nothrow));
            if (!hdr) return nullptr;
            uint32_t tag = kOversizeMagic;
            std::memcpy(hdr, &tag, sizeof(tag));
            return hdr + 64;
        }
        if (!free_.empty()) [[likely]] {
            void* p = free_.back();
            free_.pop_back();
            return p;
        }
        auto* blk = static_cast<uint8_t*>(
            ::operator new[](64 + kSlotCap, std::align_val_t{64}, std::nothrow));
        if (!blk) return nullptr;
        uint32_t tag = kPooledMagic;
        std::memcpy(blk, &tag, sizeof(tag));
        return blk + 64;
    }

    void release(void* buf) noexcept {
        if (!buf) return;
        auto* base = static_cast<uint8_t*>(buf) - 64;
        uint32_t tag = 0;
        std::memcpy(&tag, base, sizeof(tag));
        if (tag != kPooledMagic || free_.size() >= kMaxRetained) [[unlikely]] {
            ::operator delete[](base, std::align_val_t{64});
            return;
        }
        free_.push_back(buf);
    }

    void clear() noexcept {
        for (void* buf : free_) {
            auto* base = static_cast<uint8_t*>(buf) - 64;
            ::operator delete[](base, std::align_val_t{64});
        }
        free_.clear();
    }

    static const lsquic_packout_mem_if* iface() noexcept {
        static const lsquic_packout_mem_if kPmi = {
            &Hy2PackoutPool::pmi_alloc,
            &Hy2PackoutPool::pmi_free,
            &Hy2PackoutPool::pmi_free,
        };
        return &kPmi;
    }

private:
    static constexpr uint32_t kPooledMagic = 0x48593250u;
    static constexpr uint32_t kOversizeMagic = 0x4859324Fu;

    static void* pmi_alloc(void* ctx, void*, lsquic_conn_ctx_t*, unsigned short sz,
                           char) noexcept {
        return static_cast<Hy2PackoutPool*>(ctx)->allocate(sz);
    }

    static void pmi_free(void* ctx, void*, void* buf, char) noexcept {
        static_cast<Hy2PackoutPool*>(ctx)->release(buf);
    }

    SmallVec<void*, 256> free_;
};

// --- 3. Salamander BLAKE2b-256 codec + uninitialized 64-slot UdpIoScratch ---

class SalamanderCodec {
public:
    SalamanderCodec() = default;
    explicit SalamanderCodec(std::string password) { set_password(std::move(password)); }

    void set_password(std::string password) {
        password_ = std::move(password);
        has_midstate_ = false;
        prefix_rem_len_ = 0;
        if (password_.empty()) return;

        const size_t n = password_.size();
        const size_t full_blocks = (n > 128) ? ((n - 1) / 128) : 0;
        if (full_blocks > 0) {
            BLAKE2B256_Init(&midstate_);
            BLAKE2B256_Update(&midstate_, password_.data(), full_blocks * 128);
            has_midstate_ = true;
        }
        const size_t consumed = full_blocks * 128;
        prefix_rem_len_ = n - consumed;
        std::memcpy(tail_prefix_, password_.data() + consumed, prefix_rem_len_);
    }

    bool enabled() const noexcept { return !password_.empty(); }

    size_t encode_iov_into(const struct iovec* iov, size_t iovlen,
                           AlignedRawBuf& out) const {
        size_t total = 0;
        for (size_t i = 0; i < iovlen; ++i) total += iov[i].iov_len;
        out.ensure_capacity(8 + total);
        uint8_t* const dst_base = out.data();
        fast_random_bytes(dst_base, 8);
        alignas(32) uint8_t key[BLAKE2B256_DIGEST_LENGTH];
        uint64_t ks[4];
        derive_mask(dst_base, key, ks);
        size_t off = 0;
        uint8_t* dst = dst_base + 8;
        for (size_t i = 0; i < iovlen; ++i) {
            const auto* src = static_cast<const uint8_t*>(iov[i].iov_base);
            const size_t seg_len = iov[i].iov_len;
            if (seg_len > 0) {
                xor_stream_32(dst + off, src, seg_len, key, ks, off);
            }
        }
        return 8 + total;
    }

    bool decode_in_place(uint8_t* __restrict wire, size_t wire_len,
                         const uint8_t*& out_ptr, size_t& out_len) const noexcept {
        if (wire_len <= 8) return false;
        alignas(32) uint8_t key[BLAKE2B256_DIGEST_LENGTH];
        uint64_t ks[4];
        derive_mask(wire, key, ks);
        const size_t n = wire_len - 8;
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
                              const uint64_t ks[4], size_t& off) noexcept {
        size_t j = 0;
        while (j < len && (off & 7u) != 0) {
            dst[j] = static_cast<uint8_t>(src[j] ^ key[off & 31u]);
            ++j;
            ++off;
        }
        if ((off & 31u) == 0) {
            const uint64_t k0 = ks[0], k1 = ks[1], k2 = ks[2], k3 = ks[3];
            for (; j + 32 <= len; j += 32, off += 32) {
                uint64_t v0, v1, v2, v3;
                std::memcpy(&v0, src + j + 0, 8);
                std::memcpy(&v1, src + j + 8, 8);
                std::memcpy(&v2, src + j + 16, 8);
                std::memcpy(&v3, src + j + 24, 8);
                v0 ^= k0;
                v1 ^= k1;
                v2 ^= k2;
                v3 ^= k3;
                std::memcpy(dst + j + 0, &v0, 8);
                std::memcpy(dst + j + 8, &v1, 8);
                std::memcpy(dst + j + 16, &v2, 8);
                std::memcpy(dst + j + 24, &v3, 8);
            }
        }
        for (; j + 8 <= len; j += 8, off += 8) {
            uint64_t v;
            std::memcpy(&v, src + j, 8);
            v ^= ks[(off >> 3) & 3u];
            std::memcpy(dst + j, &v, 8);
        }
        for (; j < len; ++j, ++off) {
            dst[j] = static_cast<uint8_t>(src[j] ^ key[off & 31u]);
        }
    }

    void derive_mask(const uint8_t salt[8],
                     uint8_t out[BLAKE2B256_DIGEST_LENGTH],
                     uint64_t ks[4]) const noexcept {
        BLAKE2B_CTX ctx;
        if (has_midstate_) [[unlikely]] {
            ctx = midstate_;
        } else {
            BLAKE2B256_Init(&ctx);
        }
        uint8_t tail[136];
        std::memcpy(tail, tail_prefix_, prefix_rem_len_);
        std::memcpy(tail + prefix_rem_len_, salt, 8);
        BLAKE2B256_Update(&ctx, tail, prefix_rem_len_ + 8);
        BLAKE2B256_Final(out, &ctx);
        std::memcpy(ks, out, 32);
    }

    std::string password_;
    BLAKE2B_CTX midstate_{};
    uint8_t tail_prefix_[128]{};
    size_t prefix_rem_len_{0};
    bool has_midstate_{false};
};

struct UdpIoScratch {
    static constexpr size_t kBatchSize = 64;
    static constexpr size_t kRxSlotSize = 2048;
#ifdef __linux__
    AlignedRawBuf rx_slab{kBatchSize * kRxSlotSize};
    sockaddr_storage rx_peers[kBatchSize];
    struct iovec rx_iov[kBatchSize];
    struct mmsghdr rx_msgs[kBatchSize];

    std::array<AlignedRawBuf, kBatchSize> tx_obfs_batch;
    struct iovec tx_obfs_iov[kBatchSize];
    struct mmsghdr tx_msgs[kBatchSize];

    UdpIoScratch() {
        std::memset(rx_msgs, 0, sizeof(rx_msgs));
        std::memset(tx_msgs, 0, sizeof(tx_msgs));
        for (size_t k = 0; k < kBatchSize; ++k) {
            rx_iov[k].iov_base = rx_slab.data() + k * kRxSlotSize;
            rx_iov[k].iov_len = kRxSlotSize;
            rx_msgs[k].msg_hdr.msg_name = &rx_peers[k];
            rx_msgs[k].msg_hdr.msg_namelen = sizeof(sockaddr_storage);
            rx_msgs[k].msg_hdr.msg_iov = &rx_iov[k];
            rx_msgs[k].msg_hdr.msg_iovlen = 1;
            tx_obfs_batch[k].ensure_capacity(kRxSlotSize);
        }
    }
#else
    AlignedRawBuf rx_single{16 * 1024};
    AlignedRawBuf tx_obfs_single{kRxSlotSize};

    UdpIoScratch() = default;
#endif

    UdpIoScratch(const UdpIoScratch&) = delete;
    UdpIoScratch& operator=(const UdpIoScratch&) = delete;
};

inline int send_quic_packets_io(int fd, const SalamanderCodec& salamander,
                                UdpIoScratch& scratch,
                                const struct lsquic_out_spec* specs, unsigned count,
                                bool ignore_send_err) noexcept {
    if (count == 0) return 0;
    const bool obfs = salamander.enabled();
#ifdef __linux__
    int sent = 0;
    unsigned idx = 0;
    while (idx < count) {
        const unsigned batch =
            std::min<unsigned>(count - idx, static_cast<unsigned>(UdpIoScratch::kBatchSize));
        for (unsigned k = 0; k < batch; ++k) {
            const auto& sp = specs[idx + k];
            const socklen_t namelen = (sp.dest_sa->sa_family == AF_INET)
                                          ? sizeof(sockaddr_in)
                                          : sizeof(sockaddr_in6);
            auto& mhdr = scratch.tx_msgs[k].msg_hdr;
            mhdr.msg_name = const_cast<sockaddr*>(sp.dest_sa);
            mhdr.msg_namelen = namelen;
            mhdr.msg_control = nullptr;
            mhdr.msg_controllen = 0;
            mhdr.msg_flags = 0;
            if (obfs) {
                auto& obuf = scratch.tx_obfs_batch[k];
                const size_t enc_len = salamander.encode_iov_into(sp.iov, sp.iovlen, obuf);
                scratch.tx_obfs_iov[k].iov_base = obuf.data();
                scratch.tx_obfs_iov[k].iov_len = enc_len;
                mhdr.msg_iov = &scratch.tx_obfs_iov[k];
                mhdr.msg_iovlen = 1;
            } else {
                mhdr.msg_iov = sp.iov;
                mhdr.msg_iovlen = static_cast<decltype(mhdr.msg_iovlen)>(sp.iovlen);
            }
            scratch.tx_msgs[k].msg_len = 0;
        }

        int rc = 0;
        do {
            rc = ::sendmmsg(fd, scratch.tx_msgs, batch, nonblock_send_flags());
        } while (rc < 0 && errno == EINTR);

        if (rc > 0) {
            sent += rc;
            idx += static_cast<unsigned>(rc);
            if (static_cast<unsigned>(rc) < batch) {
                ssize_t one = 0;
                do {
                    one = ::sendmsg(fd, &scratch.tx_msgs[static_cast<size_t>(rc)].msg_hdr,
                                    nonblock_send_flags());
                } while (one < 0 && errno == EINTR);
                if (one >= 0) {
                    ++sent;
                    ++idx;
                } else if (errno == EAGAIN || errno == EWOULDBLOCK) {
                    break;
                } else if (errno == EMSGSIZE) {
                    return sent;
                } else if (ignore_send_err) {
                    ++sent;
                    ++idx;
                } else {
                    return -1;
                }
            }
        } else {
            if (errno == EAGAIN || errno == EWOULDBLOCK) break;
            if (errno == EMSGSIZE) return sent;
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
        const socklen_t namelen = (specs[i].dest_sa->sa_family == AF_INET)
                                      ? sizeof(sockaddr_in)
                                      : sizeof(sockaddr_in6);
        ssize_t n = 0;
        if (obfs) {
            const size_t enc_len = salamander.encode_iov_into(
                specs[i].iov, specs[i].iovlen, scratch.tx_obfs_single);
            do {
                n = ::sendto(fd, scratch.tx_obfs_single.data(), enc_len,
                             nonblock_send_flags(), specs[i].dest_sa, namelen);
            } while (n < 0 && errno == EINTR);
        } else if (specs[i].iovlen == 1) [[likely]] {
            do {
                n = ::sendto(fd, specs[i].iov[0].iov_base, specs[i].iov[0].iov_len,
                             nonblock_send_flags(), specs[i].dest_sa, namelen);
            } while (n < 0 && errno == EINTR);
        } else {
            struct msghdr msg{};
            msg.msg_name = const_cast<sockaddr*>(specs[i].dest_sa);
            msg.msg_namelen = namelen;
            msg.msg_iov = specs[i].iov;
            msg.msg_iovlen = static_cast<decltype(msg.msg_iovlen)>(specs[i].iovlen);
            do {
                n = ::sendmsg(fd, &msg, nonblock_send_flags());
            } while (n < 0 && errno == EINTR);
        }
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

inline void recv_quic_packets_io(int fd, lsquic_engine_t* engine,
                                 const sockaddr* local_sa, void* peer_ctx,
                                 const SalamanderCodec& salamander,
                                 UdpIoScratch& scratch) noexcept {
    const bool obfs = salamander.enabled();
#ifdef __linux__
    for (int round = 0; round < 4; ++round) {
        for (size_t k = 0; k < UdpIoScratch::kBatchSize; ++k) {
            scratch.rx_msgs[k].msg_hdr.msg_namelen = sizeof(sockaddr_storage);
            scratch.rx_msgs[k].msg_hdr.msg_controllen = 0;
            scratch.rx_msgs[k].msg_hdr.msg_flags = 0;
            scratch.rx_msgs[k].msg_len = 0;
        }
        int got = 0;
        do {
            got = ::recvmmsg(fd, scratch.rx_msgs,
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
            if (obfs && !salamander.decode_in_place(raw_ptr, pkt_len, pkt_ptr, pkt_len)) {
                continue;
            }
            lsquic_engine_packet_in(
                engine, pkt_ptr, pkt_len, local_sa,
                reinterpret_cast<const sockaddr*>(&scratch.rx_peers[slot]),
                peer_ctx, 0);
        }
        if (static_cast<size_t>(got) < UdpIoScratch::kBatchSize) break;
    }
#else
    sockaddr_storage peer;
    uint8_t* const rx_buf = scratch.rx_single.data();
    const size_t rx_cap = scratch.rx_single.capacity();

    for (size_t batch = 0; batch < UdpIoScratch::kBatchSize; ++batch) {
        socklen_t peer_len = sizeof(peer);
        ssize_t n = 0;
        do {
            n = ::recvfrom(fd, rx_buf, rx_cap, MSG_DONTWAIT,
                           reinterpret_cast<sockaddr*>(&peer), &peer_len);
        } while (n < 0 && errno == EINTR);
        if (n < 0) break;
        if (n == 0) continue;

        const uint8_t* pkt_ptr = rx_buf;
        size_t pkt_len = static_cast<size_t>(n);
        if (obfs && !salamander.decode_in_place(rx_buf, pkt_len,
                                                pkt_ptr, pkt_len)) {
            continue;
        }
        lsquic_engine_packet_in(
            engine, pkt_ptr, pkt_len, local_sa,
            reinterpret_cast<const sockaddr*>(&peer), peer_ctx, 0);
    }
#endif
}

// --- 4. Microsecond-accurate kqueue / epoll Poller for Engine + Adopted FDs ---

struct PollerReadyEvent {
    uint64_t token;
    uint32_t mask;
};

class Hy2Poller {
public:
    Hy2Poller() noexcept = default;
    ~Hy2Poller() noexcept { close(); }

    Hy2Poller(const Hy2Poller&) = delete;
    Hy2Poller& operator=(const Hy2Poller&) = delete;

    bool open() noexcept {
        if (pfd_ >= 0) return true;
#if KERLICO_HY2_USE_KQUEUE
        pfd_ = ::kqueue();
        if (pfd_ >= 0) set_fd_cloexec(pfd_);
        return pfd_ >= 0;
#elif defined(__linux__)
        pfd_ = ::epoll_create1(EPOLL_CLOEXEC);
        return pfd_ >= 0;
#else
        pfd_ = 0;
        return true;
#endif
    }

    void close() noexcept {
#if KERLICO_HY2_USE_KQUEUE || defined(__linux__)
        if (pfd_ >= 0) {
            ::close(pfd_);
            pfd_ = -1;
        }
#else
        pfd_ = -1;
#endif
        entries_.clear();
    }

    bool add(int fd, uint64_t token, uint32_t mask) noexcept {
        if (pfd_ < 0 || fd < 0) return false;
#if KERLICO_HY2_USE_KQUEUE
        struct kevent evs[2];
        int n = 0;
        if (mask & kEvRead) {
            EV_SET(&evs[n++], fd, EVFILT_READ, EV_ADD, 0, 0,
                   reinterpret_cast<void*>(static_cast<uintptr_t>(token)));
        }
        if (mask & kEvWrite) {
            EV_SET(&evs[n++], fd, EVFILT_WRITE, EV_ADD, 0, 0,
                   reinterpret_cast<void*>(static_cast<uintptr_t>(token)));
        }
        if (n > 0 && ::kevent(pfd_, evs, n, nullptr, 0, nullptr) < 0) {
            for (int i = 0; i < n; ++i) {
                evs[i].flags = EV_DELETE;
                (void)::kevent(pfd_, &evs[i], 1, nullptr, 0, nullptr);
            }
            return false;
        }
        entries_.insert_or_assign(token, Entry{fd, mask});
        return true;
#elif defined(__linux__)
        epoll_event ev{};
        ev.events = to_epoll_events(mask);
        ev.data.u64 = token;
        if (::epoll_ctl(pfd_, EPOLL_CTL_ADD, fd, &ev) != 0) return false;
        entries_.insert_or_assign(token, Entry{fd, mask});
        return true;
#else
        entries_.insert_or_assign(token, Entry{fd, mask});
        return true;
#endif
    }

    bool update(uint64_t token, uint32_t new_mask) noexcept {
        Entry* e = entries_.find(token);
        if (!e) return false;
        if (e->mask == new_mask) return true;
#if KERLICO_HY2_USE_KQUEUE
        const uint32_t old_mask = e->mask;
        struct kevent evs[2];
        int n = 0;
        if ((old_mask & kEvRead) != (new_mask & kEvRead)) {
            EV_SET(&evs[n++], e->fd, EVFILT_READ,
                   (new_mask & kEvRead) ? EV_ADD : EV_DELETE, 0, 0,
                   reinterpret_cast<void*>(static_cast<uintptr_t>(token)));
        }
        if ((old_mask & kEvWrite) != (new_mask & kEvWrite)) {
            EV_SET(&evs[n++], e->fd, EVFILT_WRITE,
                   (new_mask & kEvWrite) ? EV_ADD : EV_DELETE, 0, 0,
                   reinterpret_cast<void*>(static_cast<uintptr_t>(token)));
        }
        if (n > 0 && ::kevent(pfd_, evs, n, nullptr, 0, nullptr) < 0 && errno != ENOENT) {
            return false;
        }
        e->mask = new_mask;
        return true;
#elif defined(__linux__)
        epoll_event ev{};
        ev.events = to_epoll_events(new_mask);
        ev.data.u64 = token;
        if (::epoll_ctl(pfd_, EPOLL_CTL_MOD, e->fd, &ev) != 0) return false;
        e->mask = new_mask;
        return true;
#else
        e->mask = new_mask;
        return true;
#endif
    }

    void remove(uint64_t token) noexcept {
        Entry* e = entries_.find(token);
        if (!e) return;
#if KERLICO_HY2_USE_KQUEUE
        struct kevent evs[2];
        int n = 0;
        if (e->mask & kEvRead) EV_SET(&evs[n++], e->fd, EVFILT_READ, EV_DELETE, 0, 0, nullptr);
        if (e->mask & kEvWrite) EV_SET(&evs[n++], e->fd, EVFILT_WRITE, EV_DELETE, 0, 0, nullptr);
        if (n > 0) (void)::kevent(pfd_, evs, n, nullptr, 0, nullptr);
#elif defined(__linux__)
        (void)::epoll_ctl(pfd_, EPOLL_CTL_DEL, e->fd, nullptr);
#endif
        entries_.erase(token);
    }

    // Waits up to `timeout_us` microseconds (`< 0` waits indefinitely; `0` nonblocking poll).
    size_t wait(PollerReadyEvent* out, size_t max_out, int64_t timeout_us) noexcept {
        if (pfd_ < 0 || max_out == 0) return 0;
#if KERLICO_HY2_USE_KQUEUE
        static constexpr size_t kMaxBatch = 128;
        struct kevent kev[kMaxBatch];
        const int cap = static_cast<int>(std::min(max_out, kMaxBatch));
        struct timespec ts{};
        const struct timespec* tsp = nullptr;
        if (timeout_us >= 0) {
            ts.tv_sec = static_cast<time_t>(timeout_us / 1'000'000);
            ts.tv_nsec = static_cast<long>((timeout_us % 1'000'000) * 1000);
            tsp = &ts;
        }
        int n = ::kevent(pfd_, nullptr, 0, kev, cap, tsp);
        if (n <= 0) return 0;

        size_t out_cnt = 0;
        for (int i = 0; i < n; ++i) {
            const uint64_t tok = static_cast<uint64_t>(
                reinterpret_cast<uintptr_t>(kev[i].udata));
            uint32_t m = 0;
            if (kev[i].filter == EVFILT_READ) m |= kEvRead;
            if (kev[i].filter == EVFILT_WRITE) m |= kEvWrite;
            if (kev[i].flags & EV_ERROR) m |= kEvErr;
            if (kev[i].flags & EV_EOF) {
                m |= (kev[i].filter == EVFILT_WRITE) ? kEvErr : kEvRead;
            }
            // Coalesce read+write events for the same token in this batch if adjacent.
            if (out_cnt > 0 && out[out_cnt - 1].token == tok) {
                out[out_cnt - 1].mask |= m;
            } else {
                out[out_cnt++] = PollerReadyEvent{tok, m};
            }
        }
        return out_cnt;
#elif defined(__linux__)
        static constexpr size_t kMaxBatch = 128;
        epoll_event eev[kMaxBatch];
        const int cap = static_cast<int>(std::min(max_out, kMaxBatch));
        int n = -1;
        using EpollPwait2Fn = int (*)(int, epoll_event*, int, const timespec*, const void*);
        static const EpollPwait2Fn kPwait2 = []() noexcept -> EpollPwait2Fn {
            return reinterpret_cast<EpollPwait2Fn>(::dlsym(RTLD_DEFAULT, "epoll_pwait2"));
        }();
        if (kPwait2 != nullptr) {
            struct timespec ts{};
            const struct timespec* tsp = nullptr;
            if (timeout_us >= 0) {
                ts.tv_sec = static_cast<time_t>(timeout_us / 1'000'000);
                ts.tv_nsec = static_cast<long>((timeout_us % 1'000'000) * 1000);
                tsp = &ts;
            }
            n = kPwait2(pfd_, eev, cap, tsp, nullptr);
            if (n < 0 && errno == ENOSYS) {
                n = ::epoll_wait(pfd_, eev, cap,
                                 timeout_us < 0 ? -1 : static_cast<int>((timeout_us + 999) / 1000));
            }
        } else {
            n = ::epoll_wait(pfd_, eev, cap,
                             timeout_us < 0 ? -1 : static_cast<int>((timeout_us + 999) / 1000));
        }
        if (n <= 0) return 0;
        size_t out_cnt = 0;
        for (int i = 0; i < n; ++i) {
            uint32_t m = 0;
            const uint32_t rev = eev[i].events;
            if (rev & (EPOLLIN | EPOLLRDHUP | EPOLLHUP)) m |= kEvRead;
            if (rev & EPOLLOUT) m |= kEvWrite;
            if (rev & EPOLLERR) m |= kEvErr;
            out[out_cnt++] = PollerReadyEvent{eev[i].data.u64, m};
        }
        return out_cnt;
#else
        return 0;
#endif
    }

private:
    struct Entry {
        int fd{-1};
        uint32_t mask{0};
    };

#if defined(__linux__)
    static uint32_t to_epoll_events(uint32_t mask) noexcept {
        uint32_t ev = 0;
        if (mask & kEvRead) ev |= EPOLLIN | EPOLLRDHUP;
        if (mask & kEvWrite) ev |= EPOLLOUT;
        return ev;
    }
#endif

    int pfd_{-1};
    FlatHashMap<uint64_t, Entry> entries_;
};

// --- 5. Zero-allocation QUIC varint & Hysteria 2 UDP frame / address parsing ---

inline size_t quic_varint_len(uint64_t value) noexcept {
    if (value < (1ULL << 6)) return 1;
    if (value < (1ULL << 14)) return 2;
    if (value < (1ULL << 30)) return 4;
    return 8;
}

inline size_t write_quic_varint_to(uint8_t* dst, uint64_t value) noexcept {
    if (value < (1ULL << 6)) {
        dst[0] = static_cast<uint8_t>(value);
        return 1;
    }
    if (value < (1ULL << 14)) {
        dst[0] = static_cast<uint8_t>((value >> 8) | 0x40);
        dst[1] = static_cast<uint8_t>(value);
        return 2;
    }
    if (value < (1ULL << 30)) {
        dst[0] = static_cast<uint8_t>((value >> 24) | 0x80);
        dst[1] = static_cast<uint8_t>(value >> 16);
        dst[2] = static_cast<uint8_t>(value >> 8);
        dst[3] = static_cast<uint8_t>(value);
        return 4;
    }
    uint64_t tagged = (value & ((1ULL << 62) - 1)) | (3ULL << 62);
    for (int i = 7; i >= 0; --i) {
        dst[7 - i] = static_cast<uint8_t>(tagged >> (i * 8));
    }
    return 8;
}

inline bool read_quic_varint(const uint8_t* data, size_t length, size_t& at,
                             uint64_t& value) noexcept {
    if (at >= length) return false;
    const uint8_t prefix = data[at];
    const size_t count = size_t(1) << (prefix >> 6);
    if (at + count > length) return false;
    uint64_t v = uint64_t(prefix & 0x3F);
    for (size_t i = 1; i < count; ++i) {
        v = (v << 8) | data[at + i];
    }
    at += count;
    value = v;
    return true;
}

// Allocation-free validation and split of Hysteria 2 `"host:port"` or `"[ipv6]:port"`.
inline bool split_hy2_address_sv(std::string_view address, std::string_view& out_host,
                                 uint16_t& out_port) noexcept {
    if (address.empty() || address.size() > kMaxAddressLen) return false;
    const size_t colon = address.rfind(':');
    if (colon == std::string_view::npos || colon == 0 || colon + 1 >= address.size()) {
        return false;
    }
    const std::string_view port_sv = address.substr(colon + 1);
    if (port_sv.size() > 5) return false;
    uint32_t p = 0;
    for (char c : port_sv) {
        if (c < '0' || c > '9') return false;
        p = p * 10u + static_cast<uint32_t>(c - '0');
    }
    if (p == 0 || p > 65535u) return false;

    const std::string_view raw_host = address.substr(0, colon);
    if (raw_host.size() >= 2 && raw_host.front() == '[' && raw_host.back() == ']') {
        const std::string_view inner = raw_host.substr(1, raw_host.size() - 2);
        if (inner.empty()) return false;
        std::string_view ip_only = inner;
        const size_t pct = ip_only.find('%');
        if (pct != std::string_view::npos) ip_only = ip_only.substr(0, pct);
        if (ip_only.empty() || ip_only.size() >= INET6_ADDRSTRLEN) return false;
        char v6_cstr[INET6_ADDRSTRLEN];
        std::memcpy(v6_cstr, ip_only.data(), ip_only.size());
        v6_cstr[ip_only.size()] = '\0';
        in6_addr v6{};
        if (::inet_pton(AF_INET6, v6_cstr, &v6) != 1) return false;
        out_host = inner;
    } else {
        for (char c : raw_host) {
            const auto ch = static_cast<unsigned char>(c);
            if (ch <= 0x20 || ch == 0x7F || c == '[' || c == ']' || c == ':') {
                return false;
            }
        }
        out_host = raw_host;
    }
    out_port = static_cast<uint16_t>(p);
    return !out_host.empty();
}

struct Hy2UdpFrameSpan {
    uint32_t session_id{};
    uint16_t packet_id{};
    uint8_t frag_id{};
    uint8_t frag_count{};
    std::string_view address;
    const uint8_t* payload{};
    size_t payload_len{};
};

// Zero-allocation wire header decode. When `validate_address == false` (client
// downlink or server MRU hit on already-validated wire address), skips host/port
// validation completely!
inline bool parse_hy2_udp_frame_span(const uint8_t* wire, size_t len,
                                     Hy2UdpFrameSpan& out) noexcept {
    if (len < 8) return false;
    out.session_id = (uint32_t(wire[0]) << 24) | (uint32_t(wire[1]) << 16) |
                     (uint32_t(wire[2]) << 8) | wire[3];
    out.packet_id = static_cast<uint16_t>((uint16_t(wire[4]) << 8) | wire[5]);
    out.frag_id = wire[6];
    out.frag_count = wire[7];
    if (out.frag_count == 0 || (out.frag_count > 1 && out.frag_id >= out.frag_count)) {
        return false;
    }
    size_t at = 8;
    uint64_t addr_len = 0;
    if (!read_quic_varint(wire, len, at, addr_len)) return false;
    if (addr_len == 0 || addr_len > kMaxAddressLen || at + addr_len > len) {
        return false;
    }
    out.address = std::string_view(reinterpret_cast<const char*>(wire + at),
                                   static_cast<size_t>(addr_len));
    at += static_cast<size_t>(addr_len);
    out.payload = wire + at;
    out.payload_len = len - at;
    return out.payload_len <= kMaxUdpPayload;
}

inline uint64_t fnv1a_mix(uint32_t sid, std::string_view sv) noexcept {
    uint64_t h = 14695981039346656037ULL ^ sid;
    h *= 1099511628211ULL;
    for (unsigned char c : sv) {
        h ^= c;
        h *= 1099511628211ULL;
    }
    return h;
}

// --- 6. Pre-encoded UDP header & pooled 2 KiB outgoing datagram slabs ---

struct PreencodedUdpRoute {
    uint32_t session_id{0};
    std::string address;
    AlignedRawBuf hdr_buf;
    size_t hdr_len{0};

    PreencodedUdpRoute() = default;
    PreencodedUdpRoute(uint32_t sid, std::string_view addr)
        : session_id(sid), address(addr) {
        const size_t vlen = quic_varint_len(address.size());
        hdr_len = 8 + vlen + address.size();
        hdr_buf.ensure_capacity(hdr_len);
        uint8_t* p = hdr_buf.data();
        const uint32_t sid_be = htonl(sid);
        std::memcpy(p, &sid_be, 4);
        p[4] = 0;  // packet_id = 0 for single-fragment fast path
        p[5] = 0;
        p[6] = 0;  // frag_id = 0
        p[7] = 1;  // frag_count = 1
        write_quic_varint_to(p + 8, address.size());
        std::memcpy(p + 8 + vlen, address.data(), address.size());
    }
};

struct DatagramSlab {
    static constexpr size_t kInlineCap = 2048;
    alignas(64) uint8_t inline_buf[kInlineCap];
    AlignedRawBuf jumbo_payload;
    std::shared_ptr<const PreencodedUdpRoute> route_keepalive;
    uint32_t session_id{0};
    uint16_t inline_frame_len{0};  // > 0 when `[preencoded_hdr + payload]` fits <= kMaxSingleDgFrame
    uint32_t payload_len{0};
    uint16_t hdr_offset{0};        // payload starts at `inline_buf + hdr_offset` when not jumbo
    bool is_jumbo{false};
};

class DatagramSlabPool {
public:
    static constexpr size_t kMaxRetained = 256;

    DatagramSlabPool() = default;
    ~DatagramSlabPool() noexcept {
        for (DatagramSlab* s : free_) delete s;
        free_.clear();
    }

    DatagramSlabPool(const DatagramSlabPool&) = delete;
    DatagramSlabPool& operator=(const DatagramSlabPool&) = delete;

    DatagramSlab* acquire() {
        if (!free_.empty()) [[likely]] {
            DatagramSlab* s = free_.back();
            free_.pop_back();
            return s;
        }
        return new DatagramSlab();
    }

    DatagramSlab* try_pop_free() noexcept {
        if (free_.empty()) return nullptr;
        DatagramSlab* s = free_.back();
        free_.pop_back();
        return s;
    }

    void release(DatagramSlab* s) noexcept {
        if (!s) return;
        if (s->is_jumbo) {
            s->jumbo_payload.release();
            s->is_jumbo = false;
        }
        s->route_keepalive.reset();
        if (free_.size() >= kMaxRetained) {
            delete s;
            return;
        }
        free_.push_back(s);
    }

private:
    SmallVec<DatagramSlab*, 256> free_;
};

// Non-zeroing power-of-2 byte ring supporting `push_back`, `prepend`,
// `pop_front`, and 2-span `readable_iov` (replaces std::vector RingBuffer).
class Hy2ByteRing {
public:
    Hy2ByteRing() noexcept = default;
    ~Hy2ByteRing() noexcept { release(); }

    Hy2ByteRing(const Hy2ByteRing&) = delete;
    Hy2ByteRing& operator=(const Hy2ByteRing&) = delete;

    bool empty() const noexcept { return size_ == 0; }
    size_t size() const noexcept { return size_; }

    void push_back(const uint8_t* data, size_t len) {
        if (len == 0) return;
        reserve_extra(len);
        const size_t mask = cap_ - 1;
        const size_t tail = (head_ + size_) & mask;
        const size_t first = std::min(len, cap_ - tail);
        std::memcpy(buf_ + tail, data, first);
        if (len > first) {
            std::memcpy(buf_, data + first, len - first);
        }
        size_ += len;
    }

    void prepend(const uint8_t* data, size_t len) {
        if (len == 0) return;
        reserve_extra(len);
        const size_t mask = cap_ - 1;
        head_ = (head_ - len) & mask;
        const size_t first = std::min(len, cap_ - head_);
        std::memcpy(buf_ + head_, data, first);
        if (len > first) {
            std::memcpy(buf_, data + first, len - first);
        }
        size_ += len;
    }

    size_t pop_front(uint8_t* out, size_t max_len) noexcept {
        const size_t take = std::min(max_len, size_);
        if (take == 0) return 0;
        const size_t first = std::min(take, cap_ - head_);
        std::memcpy(out, buf_ + head_, first);
        if (take > first) {
            std::memcpy(out + first, buf_, take - first);
        }
        consume(take);
        return take;
    }

    void consume(size_t n) noexcept {
        if (n >= size_) {
            head_ = 0;
            size_ = 0;
            if (cap_ > 262144) {
                shrink_to(32768);
                idle_drains_ = 0;
            } else if (cap_ > 65536 && ++idle_drains_ >= 8) {
                shrink_to(16384);
                idle_drains_ = 0;
            }
            return;
        }
        head_ = (head_ + n) & (cap_ - 1);
        size_ -= n;
    }

    void clear() noexcept { release(); }

    void release() noexcept {
        if (buf_ != nullptr) {
            ::operator delete[](buf_, std::align_val_t{64});
            buf_ = nullptr;
            cap_ = 0;
            head_ = 0;
            size_ = 0;
            idle_drains_ = 0;
        }
    }

    int readable_iov(struct iovec out[2]) const noexcept {
        if (size_ == 0) return 0;
        const size_t first = std::min(size_, cap_ - head_);
        out[0].iov_base = buf_ + head_;
        out[0].iov_len = first;
        if (size_ > first) {
            out[1].iov_base = buf_;
            out[1].iov_len = size_ - first;
            return 2;
        }
        return 1;
    }

private:
    void reserve_extra(size_t extra) {
        if (cap_ - size_ >= extra) return;
        const size_t needed = size_ + extra;
        size_t new_cap = (cap_ == 0) ? 16384 : (cap_ * 2);
        while (new_cap < needed) new_cap <<= 1;
        auto* next = static_cast<uint8_t*>(
            ::operator new[](new_cap, std::align_val_t{64}));
        if (size_ > 0 && buf_ != nullptr) {
            const size_t first = std::min(size_, cap_ - head_);
            std::memcpy(next, buf_ + head_, first);
            if (size_ > first) {
                std::memcpy(next + first, buf_, size_ - first);
            }
        }
        if (buf_ != nullptr) {
            ::operator delete[](buf_, std::align_val_t{64});
        }
        buf_ = next;
        cap_ = new_cap;
        head_ = 0;
        idle_drains_ = 0;
    }

    void shrink_to(size_t target_cap) noexcept {
        if (cap_ <= target_cap || size_ > 0) return;
        auto* next = static_cast<uint8_t*>(
            ::operator new[](target_cap, std::align_val_t{64}));
        ::operator delete[](buf_, std::align_val_t{64});
        buf_ = next;
        cap_ = target_cap;
        head_ = 0;
    }

    uint8_t* buf_{nullptr};
    size_t cap_{0};
    size_t head_{0};
    size_t size_{0};
    uint32_t idle_drains_{0};
};

}  // namespace kerlico::hy2_io
