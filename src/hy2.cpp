#include "hy2.hpp"
#include "hy2_io.hpp"
#include "hy2_bridge.hpp"
#include "hy2_engine.hpp"
#include "hy2_wire.hpp"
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

using namespace hy2_internal;

constexpr size_t kMaxUdpTargetsPerConn = 256;
constexpr size_t kMaxTargetQueuedUdpBytes = 256 * 1024;
constexpr uint64_t kFirstAdoptedToken = 3;

bool constant_time_eq(std::string_view a, std::string_view b) noexcept {
    if (a.size() != b.size()) return false;
    return CRYPTO_memcmp(a.data(), b.data(), a.size()) == 0;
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

    bool prepare_tls(const std::string& cert_pem, const std::string& key_pem);
    bool bind_socket(int family);
    bool create_engine(int family);
    void release_transport();

    void discard_udp_adoptions() {
        std::lock_guard<std::mutex> lock(adopt_udp_mu);
        for (auto& pending : adopt_udp_queue) {
            if (pending.fd >= 0) ::close(pending.fd);
        }
        adopt_udp_queue.clear();
    }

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

    // Limit reads to available QUIC credit. Once exhausted, leave data in
    // the TCP socket so its receive window applies backpressure upstream.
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

        // Four 32 KiB bursts fit in a client's default 212 KiB UDP receive buffer.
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
            // Adoption transfers descriptor ownership to the engine.
            // A returning dial worker must leave an adopted target open.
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

        if (sctx->adopted_fd >= 0) [[likely]] {
            impl->pump_adopted_tcp_uplink(s, sctx);
            return;
        }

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

        mailbox->shutdown();
        discard_udp_adoptions();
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
    impl_->discard_udp_adoptions();
    impl_->release_transport();
}

// The event thread has either joined or never started. The engine may
// still return packet buffers and access the socket during destruction.
void Hy2Inbound::Impl::release_transport() {
    poller.close();
    if (engine) {
        lsquic_engine_destroy(engine);
        engine = nullptr;
    }
    packout_pool.clear();
    if (fd >= 0) {
        ::close(fd);
        fd = -1;
    }
    for (int i = 0; i < 2; ++i) {
        if (wake_pipe[i] >= 0) {
            ::close(wake_pipe[i]);
            wake_pipe[i] = -1;
        }
    }
    if (ssl_ctx) {
        SSL_CTX_free(ssl_ctx);
        ssl_ctx = nullptr;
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
        if (constant_time_eq(prev->password, account.password)) {
            return true;
        }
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
    if (impl_->event_thread.joinable()) return false;
    int family = 0;
    if (!parse_sockaddr(address, port, impl_->bind_addr, impl_->bind_addr_len, family)) {
        return false;
    }
    impl_->allow_udp = allow_udp;
    try {
        if (impl_->prepare_tls(cert_pem, key_pem) && impl_->bind_socket(family) &&
            impl_->create_engine(family)) {
            impl_->event_thread = CompactThread([this] { impl_->event_loop(); });
            return true;
        }
    } catch (...) {
        // A failed launch leaves the engine and poller with the caller.
    }
    impl_->mailbox->shutdown();
    impl_->release_transport();
    return false;
}

bool Hy2Inbound::Impl::prepare_tls(const std::string& cert_pem, const std::string& key_pem) {
    ssl_ctx = SSL_CTX_new(TLS_server_method());
    if (!ssl_ctx) return false;
    SSL_CTX_set_min_proto_version(ssl_ctx, TLS1_3_VERSION);
    SSL_CTX_set_max_proto_version(ssl_ctx, TLS1_3_VERSION);
    SSL_CTX_set_alpn_select_cb(ssl_ctx, select_alpn_h3, nullptr);

    BIO* cert_bio = ::BIO_new_mem_buf(cert_pem.data(), int(cert_pem.size()));
    if (!cert_bio) return false;
    X509* leaf = PEM_read_bio_X509(cert_bio, nullptr, nullptr, nullptr);
    if (!leaf || SSL_CTX_use_certificate(ssl_ctx, leaf) != 1) {
        if (leaf) X509_free(leaf);
        ::BIO_free(cert_bio);
        return false;
    }
    X509_free(leaf);
    while (X509* chain_cert =
               PEM_read_bio_X509(cert_bio, nullptr, nullptr, nullptr)) {
        SSL_CTX_add0_chain_cert(ssl_ctx, chain_cert);
    }
    ERR_clear_error();
    ::BIO_free(cert_bio);

    BIO* key_bio = ::BIO_new_mem_buf(key_pem.data(), int(key_pem.size()));
    if (!key_bio) return false;
    EVP_PKEY* pkey =
        PEM_read_bio_PrivateKey(key_bio, nullptr, nullptr, nullptr);
    ::BIO_free(key_bio);
    if (!pkey || SSL_CTX_use_PrivateKey(ssl_ctx, pkey) != 1) {
        if (pkey) EVP_PKEY_free(pkey);
        return false;
    }
    EVP_PKEY_free(pkey);
    return true;
}

bool Hy2Inbound::Impl::bind_socket(int family) {
    if (!poller.open()) return false;

    if (::pipe(wake_pipe) != 0) return false;
    hy2_io::set_fd_cloexec(wake_pipe[0]);
    hy2_io::set_fd_cloexec(wake_pipe[1]);
    if (!hy2_io::set_fd_nonblocking(wake_pipe[0]) ||
        !hy2_io::set_fd_nonblocking(wake_pipe[1])) {
        return false;
    }
    mailbox->attach_pipe(wake_pipe[1]);

    fd = ::socket(family, SOCK_DGRAM, 0);
    if (fd < 0) return false;
    hy2_io::set_fd_cloexec(fd);
    int yes = 1;
    ::setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
    if (family == AF_INET6) {
        int v6only = 1;
        if (::setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &v6only,
                         sizeof(v6only)) < 0) {
            return false;
        }
    }
    set_nosigpipe(fd);
    if (!hy2_io::set_fd_nonblocking(fd)) return false;
    set_udp_socket_buffers(fd);

    if (::bind(fd, reinterpret_cast<const sockaddr*>(&bind_addr),
               bind_addr_len) < 0) {
        return false;
    }

    if (!poller.add(wake_pipe[0], kTokWakePipe, hy2_io::kEvRead) ||
        !poller.add(fd, kTokQuicUdp, hy2_io::kEvRead)) {
        return false;
    }
    return true;
}

bool Hy2Inbound::Impl::create_engine(int family) {
    struct lsquic_engine_settings settings{};
    init_engine_settings(settings, LSENG_HTTP_SERVER, family, salamander.enabled(),
                         congestion, loss_mode);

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
    api.ea_stream_if_ctx = this;
    api.ea_packets_out = Impl::send_packets;
    api.ea_packets_out_ctx = this;
    api.ea_pmi = hy2_io::Hy2PackoutPool::iface();
    api.ea_pmi_ctx = &packout_pool;
    api.ea_hsi_if = &kHy2HsetIf;
    api.ea_hsi_ctx = this;
    api.ea_get_ssl_ctx = Impl::get_ssl_ctx;

    engine = lsquic_engine_new(LSENG_HTTP_SERVER, &api);
    return engine != nullptr;
}

}  // namespace kerlico
