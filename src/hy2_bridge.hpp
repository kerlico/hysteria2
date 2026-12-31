#pragma once

#include "hy2.hpp"
#include "hy2_io.hpp"
#include "lsquic_raw.h"

#include <condition_variable>
#include <functional>
#include <mutex>
#include <utility>
#include <vector>

namespace kerlico::hy2_internal {

inline constexpr size_t kMaxStreamBacklog = 256 * 1024;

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

// A successful post transfers an adopted descriptor to the engine.
// Shutdown closes pending descriptors after detaching the queues under mutex.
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
        // Producers after the swap must see a disarmed pipe and wake the next batch.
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

    // The blocked caller lends its destination while registered. All access
    // to that pointer, including cancellation, must hold mutex.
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

// Only the event thread may touch lsquic stream state.
void drain_quic_stream_to_bridge(lsquic_stream_t* s,
                                 const std::shared_ptr<QuicTcpBridge>& bridge,
                                 uint8_t* scratch_64k, size_t scratch_cap);
void flush_bridge_on_engine(lsquic_stream_t* s,
                            const std::shared_ptr<QuicTcpBridge>& bridge,
                            bool& fin_sent);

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

}  // namespace kerlico::hy2_internal
