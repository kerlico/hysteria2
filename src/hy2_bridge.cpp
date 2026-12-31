#include "hy2_bridge.hpp"

namespace kerlico::hy2_internal {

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
            // A direct read must not overtake bytes already queued in rx_pipe.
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

}  // namespace kerlico::hy2_internal
