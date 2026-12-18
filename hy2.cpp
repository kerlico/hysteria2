#include "hy2.hpp"

#include <lsquic.h>
#include <lsxpack_header.h>
#include <openssl/err.h>
#include <openssl/x509.h>

#include <arpa/inet.h>
#include <chrono>
#include <condition_variable>
#include <cstring>
#include <deque>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

namespace kerlico {

namespace {

void write_varint(std::vector<uint8_t>& out, uint64_t value) {
    if (value < (1ULL << 6)) {
        out.push_back(uint8_t(value));
    } else if (value < (1ULL << 14)) {
        out.push_back(uint8_t(value >> 8) | 0x40);
        out.push_back(uint8_t(value));
    } else if (value < (1ULL << 30)) {
        out.push_back(uint8_t(value >> 24) | 0x80);
        out.push_back(uint8_t(value >> 16));
        out.push_back(uint8_t(value >> 8));
        out.push_back(uint8_t(value));
    } else {
        out.push_back(0xC0);
        for (int i = 7; i >= 0; --i) out.push_back(uint8_t(value >> (i * 8)));
    }
}

// Returns the decoded value and advances `at`.
uint64_t read_varint(const uint8_t* data, size_t length, size_t& at) {
    if (at >= length) return ~0ULL;
    uint8_t prefix = data[at];
    uint8_t marker = prefix >> 6;
    size_t count = size_t(1) << marker;
    if (at + count > length) return ~0ULL;
    uint64_t value = uint64_t(prefix & 0x3F);
    for (size_t i = 1; i < count; ++i) value = (value << 8) | data[at + i];
    at += count;
    return value;
}

constexpr uint64_t kTcpRequestId = 0x401;

// The auth request headers we must recognize: :path == /auth,
// :method == POST, Hysteria-Auth carrying the credential.
struct AuthHeaders {
    bool have_path{}, have_method{}, have_host{};
    std::string path, method, auth;
};

// Server-side ALPN selection (lsquic expects the SSL_CTX to answer the
// client's ALPN list itself; see bin/test_cert.c select_alpn).
const unsigned char kH3Alpn[] = "\x02h3";

int select_alpn(SSL*, const unsigned char** out, unsigned char* outlen,
               const unsigned char* in, unsigned int inlen, void*) {
    const unsigned char* table = kH3Alpn;
    int result = SSL_select_next_proto(const_cast<unsigned char**>(out), outlen, in,
                                       inlen, table, sizeof kH3Alpn - 1);
    return result == OPENSSL_NPN_NEGOTIATED ? SSL_TLSEXT_ERR_OK
                                            : SSL_TLSEXT_ERR_ALERT_FATAL;
}

// Header-set implementation (the header_bypass pattern from lsquic's
// interop server): one fixed-size decode buffer per request.
struct HeaderSet {
    struct lsxpack_header xhdr;
    std::vector<uint8_t> decode_buf;
    size_t decode_off{};
    AuthHeaders headers;
};

void* hsi_create(void* /*hsi_ctx*/, lsquic_stream_t* /*stream*/, int /*push*/) {
    auto* set = new HeaderSet();
    set->decode_buf.resize(16 * 1024);
    return set;
}

struct lsxpack_header* hsi_prepare(void* set_p, struct lsxpack_header* hdr,
                                   size_t /*space*/) {
    auto* set = static_cast<HeaderSet*>(set_p);
    if (hdr) {
        if (set->decode_off + lsxpack_header_get_dec_size(&set->xhdr) >=
            set->decode_buf.size()) {
            return nullptr;
        }
        set->decode_off += lsxpack_header_get_dec_size(&set->xhdr);
    }
    lsxpack_header_prepare_decode(&set->xhdr,
                                  reinterpret_cast<char*>(set->decode_buf.data()),
                                  set->decode_off,
                                  set->decode_buf.size() - set->decode_off);
    return &set->xhdr;
}

int hsi_process_header(void* set_p, struct lsxpack_header* hdr) {
    auto* set = static_cast<HeaderSet*>(set_p);
    if (!hdr) return 0;  // end of header block
    const char* name = lsxpack_header_get_name(hdr);
    const char* value = lsxpack_header_get_value(hdr);
    std::string key(name, hdr->name_len);
    std::string val(value, hdr->val_len);
    if (key == ":path") {
        set->headers.path = val;
        set->headers.have_path = true;
    } else if (key == ":method") {
        set->headers.method = val;
        set->headers.have_method = true;
    } else if (key == ":authority" || key == ":host") {
        set->headers.have_host = true;
    } else if (key == "hysteria-auth") {
        set->headers.auth = val;
    }
    return 0;
}

void hsi_discard(void* set_p) { delete static_cast<HeaderSet*>(set_p); }

struct EngineState;  // forward

// Per-stream context: auth handshake or one TCP proxy flow.
struct StreamCtx {
    enum class Kind { Auth, Tcp, Masquerade } kind = Kind::Masquerade;
    HeaderSet* headers{};
    std::string auth;
    // TCP flow after a successful 0x401 request:
    Destination destination;
    std::shared_ptr<InboundStream> user_stream;
    std::vector<uint8_t> write_backlog;
    std::vector<uint8_t> request_bytes;
    bool response_sent{};
};

}  // namespace

// The internal engine state: UDP socket, lsquic engine, event thread.
struct Hy2Inbound::Impl {
    explicit Impl(std::string tag_, Outbound& outbound_, Stats& stats_)
        : tag(std::move(tag_)), outbound(outbound_), stats(stats_) {}

    std::string tag;
    Outbound& outbound;
    Stats& stats;
    SSL_CTX* ssl_ctx{};
    int fd{-1};
    uint16_t port{};
    sockaddr_in bind_addr{};
    bool allow_udp{true};
    std::atomic<bool> stopping{false};
    std::thread event_thread;
    lsquic_engine_t* engine{};
    std::mutex users_mutex;
    std::map<std::string, std::string> credentials;  // password -> email

    // The user-facing TCP flow: buffered reads from the QUIC stream.
    class Hy2Stream : public InboundStream {
    public:
        Hy2Stream() = default;

        size_t read(uint8_t* buffer, size_t capacity) override {
            std::unique_lock<std::mutex> lock(mutex_);
            ready_.wait(lock, [&] { return !pending_.empty() || closed_; });
            if (pending_.empty()) return 0;
            size_t n = std::min(capacity, pending_.front().size());
            std::memcpy(buffer, pending_.front().data(), n);
            pending_.pop_front();
            return n;
        }

        size_t write(const uint8_t* data, size_t length) override {
            std::lock_guard<std::mutex> lock(write_mutex_);
            on_write_(data, length);
            return length;
        }

        void push(std::vector<uint8_t> payload) {
            {
                std::lock_guard<std::mutex> lock(mutex_);
                pending_.push_back(std::move(payload));
            }
            ready_.notify_all();
        }

        void close_input() {
            {
                std::lock_guard<std::mutex> lock(mutex_);
                closed_ = true;
            }
            ready_.notify_all();
        }

        void set_writer(std::function<void(const uint8_t*, size_t)> writer) {
            std::lock_guard<std::mutex> lock(write_mutex_);
            on_write_ = std::move(writer);
        }

        void report_connect(bool) override {}

    private:
            std::mutex mutex_, write_mutex_;
        std::condition_variable ready_;
        std::deque<std::vector<uint8_t>> pending_;
        bool closed_{false};
        std::function<void(const uint8_t*, size_t)> on_write_;
    };

    // --- lsquic callbacks (static, receive Impl* via stream_if ctx) ---
    static lsquic_conn_ctx_t* on_new_conn(void* ctx, lsquic_conn_t*) {
        return nullptr;
    }

    static void on_conn_closed(lsquic_conn_t*) {}

    static lsquic_stream_ctx_t* on_new_stream(void* ctx, lsquic_stream_t* s) {
        auto ctx_ = static_cast<StreamCtx*>(new StreamCtx());
        lsquic_stream_wantread(s, 1);
        return reinterpret_cast<lsquic_stream_ctx_t*>(ctx_);
    }

    static void on_read(lsquic_stream_t* s, lsquic_stream_ctx_t* h) {
        auto impl = current();
        auto ctx_ = reinterpret_cast<StreamCtx*>(h);
        if (!ctx_->headers) {
            ctx_->headers = static_cast<HeaderSet*>(lsquic_stream_get_hset(s));
            if (!ctx_->headers) {
                lsquic_stream_close(s);
                return;
            }
            // /auth is the Hysteria handshake; everything else masquerades
            // as a plain web server (generic 200).
            ctx_->auth = ctx_->headers->headers.auth;
            ctx_->kind = ctx_->headers->headers.path == "/auth" &&
                                 ctx_->headers->headers.method == "POST"
                             ? StreamCtx::Kind::Auth
                             : StreamCtx::Kind::Masquerade;
        }

        uint8_t buffer[16 * 1024];
        ssize_t n = lsquic_stream_read(s, buffer, sizeof buffer);
        if (n == 0) {
            if (ctx_->kind == StreamCtx::Kind::Auth) impl->finish_auth(s, ctx_);
            else lsquic_stream_shutdown(s, 0);
            return;
        }
        if (n < 0) {
            lsquic_stream_close(s);
            return;
        }

        if (ctx_->kind == StreamCtx::Kind::Auth) {
            ctx_->auth.append(reinterpret_cast<char*>(buffer), size_t(n));
            // The client half-closes after sending the auth body.
            if (n == 0) impl->finish_auth(s, ctx_);
            return;
        }
        if (ctx_->kind == StreamCtx::Kind::Masquerade) {
            if (n == 0) {
                // A plain web request: masquerade as a standard HTTP/3
                // server with an empty 200.
                struct HBuf2 { unsigned off; char buf[256]; } hbuf{};
                struct lsxpack_header arr[1];
                memcpy(hbuf.buf, ":status", 7);
                memcpy(hbuf.buf + 7, "200", 3);
                lsxpack_header_set_offset2(&arr[0], hbuf.buf, 0, 7, 7, 3);
                struct lsquic_http_headers headers;
                headers.count = 1;
                headers.headers = arr;
                lsquic_stream_send_headers(s, &headers, 1);
            }
            return;
        }

        // TCP request path: parse the 0x401 framing from the stream bytes.
        ctx_->request_bytes.insert(ctx_->request_bytes.end(), buffer, buffer + n);
        impl->try_open_tcp(s, ctx_);
    }

    static void on_write(lsquic_stream_t* s, lsquic_stream_ctx_t* h) {
        auto ctx_ = reinterpret_cast<StreamCtx*>(h);
        if (!ctx_->response_sent) {
            return;  // headers not ready; on_read drives the state machine
        }
        auto impl = current();
        impl->flush_stream(s, ctx_);
    }

    static void on_close(lsquic_stream_t* s, lsquic_stream_ctx_t* h) {
        auto ctx_ = reinterpret_cast<StreamCtx*>(h);
        if (ctx_->headers) hsi_discard(ctx_->headers);
        if (auto flow = std::static_pointer_cast<Hy2Stream>(ctx_->user_stream)) {
            flow->close_input();
        }
        delete ctx_;
    }

    static void on_datagram(lsquic_conn_t*, const void* buf, size_t) {
        // UDP relay arrives with the datagram plumbing; the auth-only
        // baseline ignores datagrams (the spec allows silently discarding).
    }

    static Impl* current() { return current_impl; }
    static Impl* current_impl;

    // --- state machine ---
    void try_open_tcp(lsquic_stream_t* s, StreamCtx* ctx_) {
        // [varint 0x401][varint addr len][addr][varint padding len][padding]
        size_t at = 0;
        uint64_t id = read_varint(ctx_->request_bytes.data(), ctx_->request_bytes.size(), at);
        if (id == ~0ULL) return;
        if (id != kTcpRequestId) {
            lsquic_stream_close(s);
            return;
        }
        size_t need = at;
        uint64_t addr_len = read_varint(ctx_->request_bytes.data(),
                                        ctx_->request_bytes.size(), need);
        if (addr_len == ~0ULL) return;
        if (ctx_->request_bytes.size() < need + addr_len + 1) return;  // wait for more
        size_t addr_at = need;
        need += size_t(addr_len);
        uint64_t padding_len =
            read_varint(ctx_->request_bytes.data(), ctx_->request_bytes.size(), need);
        if (padding_len == ~0ULL) return;
        if (ctx_->request_bytes.size() < need + padding_len) return;

        std::string address(reinterpret_cast<const char*>(ctx_->request_bytes.data()) + addr_at,
                            size_t(addr_len));
        need += size_t(padding_len);

        // host:port
        auto colon = address.rfind(':');
        if (colon == std::string::npos || colon + 1 >= address.size()) {
            send_response(s, ctx_, 1, "bad address");
            return;
        }
        std::string host = address.substr(0, colon);
        uint16_t port = uint16_t(std::stoi(address.substr(colon + 1)));
        ctx_->destination = Destination{host, port, Transport::Tcp};

        // Initial payload: bytes after the framing.
        std::vector<uint8_t> initial(ctx_->request_bytes.begin() + static_cast<long>(need),
                                     ctx_->request_bytes.end());

        auto user_stream = std::make_shared<Hy2Stream>();
        auto stream_raw = user_stream.get();
        user_stream->set_writer([s](const uint8_t* data, size_t length) {
            // Buffered write: keep bytes for the on_write flush.
            auto impl = current();
            auto ctx_ = reinterpret_cast<StreamCtx*>(lsquic_stream_get_ctx(s));
            if (ctx_) {
                ctx_->write_backlog.insert(ctx_->write_backlog.end(), data, data + length);
                impl->flush_stream(s, ctx_);
            }
        });
        if (!initial.empty()) user_stream->push(std::move(initial));
        ctx_->user_stream = user_stream;

        send_response(s, ctx_, 0, "");

        Handoff flow{tag, "hy2-user", ctx_->destination, user_stream};
        std::thread([this, flow = std::move(flow)]() mutable {
            std::vector<Rule> no_rules;
            outbound.dispatch(std::move(flow), no_rules, OutboundChoice::Default, stats,
                              std::nullopt);
        }).detach();
        (void)stream_raw;
    }

    void send_response(lsquic_stream_t* s, StreamCtx* ctx_, uint8_t status,
                       const std::string& message) {
        // TCPResponse: [status][varint msg len][msg][varint padding len][padding]
        std::vector<uint8_t> out;
        out.push_back(status);
        write_varint(out, message.size());
        out.insert(out.end(), message.begin(), message.end());
        write_varint(out, 0);
        ctx_->write_backlog.insert(ctx_->write_backlog.end(), out.begin(), out.end());
        ctx_->response_sent = true;
        lsquic_stream_wantwrite(s, 1);
    }

    void flush_stream(lsquic_stream_t* s, StreamCtx* ctx_) {
        if (ctx_->write_backlog.empty()) {
            lsquic_stream_wantwrite(s, 0);
            return;
        }
        ssize_t n = lsquic_stream_write(s, ctx_->write_backlog.data(),
                                        ctx_->write_backlog.size());
        if (n > 0) {
            ctx_->write_backlog.erase(ctx_->write_backlog.begin(),
                                      ctx_->write_backlog.begin() + n);
        }
        if (ctx_->write_backlog.empty()) {
            lsquic_stream_wantwrite(s, 0);
        }
    }

    // Auth completion: validate and answer with the official status 233.
    void finish_auth(lsquic_stream_t* s, StreamCtx* ctx_) {
        std::string email;
        {
            std::lock_guard<std::mutex> lock(users_mutex);
            auto it = credentials.find(ctx_->auth);
            if (it != credentials.end()) email = it->second;
        }
        struct HBuf {
            unsigned off;
            char buf[512];
        } hbuf{};
        hbuf.off = 0;
        struct lsxpack_header arr[4];
        auto set_ptr = [&hbuf](struct lsxpack_header* h, const char* name,
                               const std::string& value) {
            memcpy(hbuf.buf + hbuf.off, name, strlen(name));
            memcpy(hbuf.buf + hbuf.off + strlen(name), value.data(), value.size());
            lsxpack_header_set_offset2(h, hbuf.buf + hbuf.off, 0, strlen(name),
                                       strlen(name), value.size());
            hbuf.off += strlen(name) + value.size();
        };
        const char* status = email.empty() ? "404" : "233 HyOK";
        set_ptr(&arr[0], ":status", status);
        set_ptr(&arr[1], "hysteria-udp", allow_udp ? "true" : "false");
        set_ptr(&arr[2], "hysteria-cc-rx", "0");
        set_ptr(&arr[3], "hysteria-padding", "0");
        struct lsquic_http_headers headers;
        headers.count = 4;
        headers.headers = arr;
        if (lsquic_stream_send_headers(s, &headers, 1) != 0) {
            lsquic_stream_close(s);
            return;
        }
        lsquic_stream_flush(s);
        lsquic_stream_shutdown(s, 1);
    }

    // --- packets_out and event loop ---
    static int send_packets(void* ctx, const struct lsquic_out_spec* specs,
                            unsigned count) {
        auto impl = static_cast<Impl*>(ctx);
        int sent = 0;
        for (unsigned i = 0; i < count; ++i) {
            struct msghdr msg{};
            msg.msg_name = const_cast<sockaddr*>(specs[i].dest_sa);
            msg.msg_namelen = specs[i].dest_sa->sa_family == AF_INET
                                  ? sizeof(sockaddr_in)
                                  : sizeof(sockaddr_in6);
            msg.msg_iov = specs[i].iov;
            msg.msg_iovlen = specs[i].iovlen;
            ssize_t n = ::sendmsg(impl->fd, &msg, 0);
            if (n >= 0) ++sent;
        }
        return sent;
    }

    static SSL_CTX* get_ssl_ctx(void* /*peer_ctx*/, const sockaddr* /*local*/) {
        return current()->ssl_ctx;
    }

    void event_loop() {
        uint8_t buffer[64 * 1024];
        while (!stopping.load()) {
            sockaddr_in peer{};
            socklen_t peer_len = sizeof peer;
            ssize_t n = ::recvfrom(fd, buffer, sizeof buffer, 0,
                                   reinterpret_cast<sockaddr*>(&peer), &peer_len);
            if (n > 0) {
                lsquic_engine_packet_in(engine, buffer, size_t(n),
                                        reinterpret_cast<sockaddr*>(&bind_addr),
                                        reinterpret_cast<sockaddr*>(&peer), nullptr, 0);
            }
            lsquic_engine_process_conns(engine);
        }
    }
};

Hy2Inbound::Impl* Hy2Inbound::Impl::current_impl = nullptr;

Hy2Inbound::Hy2Inbound(std::string tag, Outbound& outbound, Stats& stats)
    : impl_(std::make_unique<Impl>(std::move(tag), outbound, stats)) {}

Hy2Inbound::~Hy2Inbound() {
    impl_->stopping.store(true);
    if (impl_->fd >= 0) {
        ::shutdown(impl_->fd, SHUT_RDWR);
        ::close(impl_->fd);
    }
    if (impl_->event_thread.joinable()) impl_->event_thread.join();
    if (impl_->engine) lsquic_engine_destroy(impl_->engine);
    if (impl_->ssl_ctx) SSL_CTX_free(impl_->ssl_ctx);
}

bool Hy2Inbound::add_user(const Hy2Account& account) {
    if (account.email.empty() || account.password.empty()) return false;
    std::lock_guard<std::mutex> lock(impl_->users_mutex);
    for (auto it = impl_->credentials.begin(); it != impl_->credentials.end();) {
        it = (it->second == account.email) ? impl_->credentials.erase(it) : std::next(it);
    }
    impl_->credentials[account.password] = account.email;
    return true;
}

bool Hy2Inbound::remove_user(const std::string& email) {
    std::lock_guard<std::mutex> lock(impl_->users_mutex);
    bool removed = false;
    for (auto it = impl_->credentials.begin(); it != impl_->credentials.end();) {
        if (it->second == email) {
            it = impl_->credentials.erase(it);
            removed = true;
        } else {
            ++it;
        }
    }
    return removed;
}

bool Hy2Inbound::listen(const std::string& address, uint16_t port,
                        const std::string& cert_pem, const std::string& key_pem,
                        bool allow_udp) {
    impl_->port = port;
    impl_->allow_udp = allow_udp;

    // TLS identity.
    impl_->ssl_ctx = SSL_CTX_new(TLS_server_method());
    if (!impl_->ssl_ctx) return false;
    SSL_CTX_set_min_proto_version(impl_->ssl_ctx, TLS1_3_VERSION);
    SSL_CTX_set_max_proto_version(impl_->ssl_ctx, TLS1_3_VERSION);
    SSL_CTX_set_alpn_select_cb(impl_->ssl_ctx, select_alpn, nullptr);
    BIO* cert_bio = ::BIO_new_mem_buf(cert_pem.data(), int(cert_pem.size()));
    X509* certificate = PEM_read_bio_X509(cert_bio, nullptr, nullptr, nullptr);
    ::BIO_free(cert_bio);
    if (!certificate || SSL_CTX_use_certificate(impl_->ssl_ctx, certificate) != 1) {
        if (certificate) X509_free(certificate);
        return false;
    }
    X509_free(certificate);
    BIO* key_bio = ::BIO_new_mem_buf(key_pem.data(), int(key_pem.size()));
    EVP_PKEY* key = PEM_read_bio_PrivateKey(key_bio, nullptr, nullptr, nullptr);
    ::BIO_free(key_bio);
    if (!key || SSL_CTX_use_PrivateKey(impl_->ssl_ctx, key) != 1) {
        if (key) EVP_PKEY_free(key);
        return false;
    }
    EVP_PKEY_free(key);

    // UDP socket.
    impl_->fd = ::socket(AF_INET, SOCK_DGRAM, 0);
    if (impl_->fd < 0) return false;
    int rcv = 8 * 1024 * 1024;
    ::setsockopt(impl_->fd, SOL_SOCKET, SO_RCVBUF, &rcv, sizeof rcv);
    int snd = 8 * 1024 * 1024;
    ::setsockopt(impl_->fd, SOL_SOCKET, SO_SNDBUF, &snd, sizeof snd);
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    if (::inet_pton(AF_INET, address.c_str(), &addr.sin_addr) != 1 ||
        ::bind(impl_->fd, reinterpret_cast<sockaddr*>(&addr), sizeof addr) < 0) {
        return false;
    }
    impl_->bind_addr = addr;

    // lsquic engine.
    if (lsquic_global_init(LSQUIC_GLOBAL_SERVER) != 0) return false;
    struct lsquic_engine_settings settings;
    lsquic_engine_init_settings(&settings, LSENG_HTTP_SERVER);
    settings.es_datagrams = 1;  // unreliable datagram extension for UDP relay
    settings.es_ua = "kerlico/hy2";

    static const struct lsquic_hset_if hset_if = {
        hsi_create, hsi_prepare, hsi_process_header, hsi_discard, {},
    };

    static struct lsquic_stream_if stream_if;
    stream_if.on_new_conn = Impl::on_new_conn;
    stream_if.on_conn_closed = Impl::on_conn_closed;
    stream_if.on_new_stream = Impl::on_new_stream;
    stream_if.on_read = Impl::on_read;
    stream_if.on_write = Impl::on_write;
    stream_if.on_close = Impl::on_close;
    stream_if.on_datagram = Impl::on_datagram;

    struct lsquic_engine_api api = {};
    api.ea_settings = &settings;
    api.ea_stream_if = &stream_if;
    api.ea_stream_if_ctx = impl_.get();
    api.ea_packets_out = Impl::send_packets;
    api.ea_packets_out_ctx = impl_.get();
    api.ea_hsi_if = &hset_if;
    api.ea_hsi_ctx = impl_.get();
    api.ea_get_ssl_ctx = Impl::get_ssl_ctx;

    impl_->engine = lsquic_engine_new(LSENG_HTTP_SERVER, &api);
    if (!impl_->engine) return false;

    Impl::current_impl = impl_.get();

    impl_->event_thread = std::thread([this]() { impl_->event_loop(); });
    return true;
}

}  // namespace kerlico
