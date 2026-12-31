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

constexpr auto kHandshakeTimeout = std::chrono::seconds(6);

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

        enum class CloseReason { Normal, SessionLost, Abort };

        void close(CloseReason reason) {
            {
                std::lock_guard<std::mutex> lock(mutex);
                closed = true;
                if (reason != CloseReason::Normal) aborted = true;
                // A lost connection can still deliver queued replies. An
                // explicit abort discards them before waking the reader.
                if (reason == CloseReason::Abort) packets.clear();
            }
            cv.notify_all();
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
        std::string sni;
        if (!configure_tls(sni) || !open_socket() || !connect_engine(sni)) return false;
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

private:
    bool configure_tls(std::string& sni) {
        ssl_ctx_ = SSL_CTX_new(TLS_client_method());
        if (!ssl_ctx_) return false;
        SSL_CTX_set_min_proto_version(ssl_ctx_, TLS1_3_VERSION);
        SSL_CTX_set_max_proto_version(ssl_ctx_, TLS1_3_VERSION);
        if (SSL_CTX_set_alpn_protos(ssl_ctx_, kH3Alpn, sizeof(kH3Alpn) - 1) !=
            0) {
            return false;
        }

        sni = cfg_.server_name.empty()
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

        return true;
    }

    bool open_socket() {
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

        return true;
    }

    bool connect_engine(const std::string& sni) {
        struct lsquic_engine_settings settings{};
        init_engine_settings(settings, LSENG_HTTP, family_, salamander_.enabled(),
                             cfg_.congestion, cfg_.loss_mode);
        settings.es_handshake_to = 5 * 1000 * 1000;
        settings.es_ping_period = 15;
        settings.es_ping_without_streams = 1;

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
        return true;
    }

public:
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

    void forget_udp_association(uint32_t sid, const std::shared_ptr<UdpAssocQueue>& queue) {
        std::lock_guard<std::mutex> lock(udp_mutex_);
        auto* found = udp_assocs_.find(sid);
        if (!found || *found != queue) return;
        udp_assocs_.erase(sid);
        if (mru_udp_sid_ == sid) {
            mru_udp_sid_ = 0;
            mru_udp_q_.reset();
        }
    }

    // Staging owns each slab until the engine drains the queue.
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
        for (auto& q : qs) q->close(UdpAssocQueue::CloseReason::SessionLost);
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

class Hy2LandingTcpStream final : public InboundStream {
public:
    Hy2LandingTcpStream(std::shared_ptr<Hy2ClientSession> session,
                       std::shared_ptr<QuicTcpBridge> bridge)
        : session_(std::move(session)), bridge_(std::move(bridge)) {}

    ~Hy2LandingTcpStream() override { bridge_->request_owner_close(); }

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

class Hy2LandingUdpStream final : public InboundStream {
    using CloseReason = Hy2ClientSession::UdpAssocQueue::CloseReason;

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
        close(CloseReason::Normal);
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
                close(CloseReason::Normal);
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
        close(CloseReason::Abort);
    }

private:
    void close(CloseReason reason) {
        // The engine can hold a reference after lookup. Close the queue
        // before unlinking it, without nesting queue and session locks.
        queue_->close(reason);
        session_->forget_udp_association(session_id_, queue_);
    }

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
                if (peer_replied) throw OpenError(OpenError::Kind::Transport);
            } else {
                auto [sid, queue] = session->open_udp_association();
                if (queue) {
                    return std::make_shared<Hy2LandingUdpStream>(
                        std::move(session), sid, std::move(queue),
                        std::move(*formatted_dest));
                }
                if (session->can_accept_new_flows()) {
                    throw OpenError(OpenError::Kind::Transport);
                }
            }

            // Only a failed carrier warrants a retry. A TCP rejection or
            // disabled UDP leaves other flows on this session unaffected.
            evict_session(session);
            if (!was_reused) break;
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

    void evict_session(const std::shared_ptr<Hy2ClientSession>& bad) {
        const bool force_shutdown = !bad->is_going_away() || !bad->is_healthy();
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

}  // namespace kerlico
