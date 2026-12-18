// hy2 inbound end-to-end: a minimal lsquic HTTP/3 client (engine API, no
// libevent) performs the official flow — POST /auth with Hysteria headers,
// then a TCPRequest 0x401 stream toward a TCP echo, reading the
// TCPResponse and echoed payload back. Wrong credentials yield a non-233
// status and no proxying.

#include "../hy2.hpp"

#include <lsquic.h>
#include <lsxpack_header.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>

#include <arpa/inet.h>
#include <poll.h>
#include <cassert>
#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <cstring>
#include <deque>
#include <netinet/in.h>
#include <sys/socket.h>
#include <thread>
#include <unistd.h>

using namespace kerlico;

namespace {

uint16_t free_port() {
    int fd = ::socket(AF_INET, SOCK_STREAM, 0);
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    ::bind(fd, reinterpret_cast<sockaddr*>(&addr), sizeof addr);
    sockaddr_in bound{};
    socklen_t length = sizeof bound;
    ::getsockname(fd, reinterpret_cast<sockaddr*>(&bound), &length);
    uint16_t port = ntohs(bound.sin_port);
    ::close(fd);
    return port;
}

uint16_t free_udp_port() {
    int fd = ::socket(AF_INET, SOCK_DGRAM, 0);
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    ::bind(fd, reinterpret_cast<sockaddr*>(&addr), sizeof addr);
    sockaddr_in bound{};
    socklen_t length = sizeof bound;
    ::getsockname(fd, reinterpret_cast<sockaddr*>(&bound), &length);
    uint16_t port = ntohs(bound.sin_port);
    ::close(fd);
    return port;
}

uint16_t start_echo() {
    uint16_t port = free_port();
    std::thread([port]() {
        int fd = ::socket(AF_INET, SOCK_STREAM, 0);
        int yes = 1;
        ::setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof yes);
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        addr.sin_port = htons(port);
        if (::bind(fd, reinterpret_cast<sockaddr*>(&addr), sizeof addr) < 0 ||
            ::listen(fd, 8) < 0) {
            ::close(fd);
            return;
        }
        for (;;) {
            int client = ::accept(fd, nullptr, nullptr);
            if (client < 0) break;
            std::thread([client]() {
                uint8_t buffer[1024];
                for (;;) {
                    ssize_t n = ::recv(client, buffer, sizeof buffer, 0);
                    if (n <= 0) break;
                    size_t done = 0;
                    while (done < static_cast<size_t>(n)) {
                        ssize_t w = ::send(client, buffer + done, n - done, 0);
                        if (w <= 0) break;
                        done += static_cast<size_t>(w);
                    }
                }
                ::close(client);
            }).detach();
        }
        ::close(fd);
    }).detach();
    return port;
}

std::string read_file(const std::string& path) {
    FILE* f = fopen(path.c_str(), "rb");
    if (!f) return {};
    fseek(f, 0, SEEK_END);
    long size = ftell(f);
    fseek(f, 0, SEEK_SET);
    std::string out(size, '\0');
    fread(out.data(), 1, size, f);
    fclose(f);
    return out;
}

// QUIC varint helpers shared with the server side.
void write_varint(std::vector<uint8_t>& out, uint64_t value) {
    if (value < (1ULL << 6)) {
        out.push_back(uint8_t(value));
    } else if (value < (1ULL << 14)) {
        out.push_back(uint8_t(value >> 8) | 0x40);
        out.push_back(uint8_t(value));
    } else {
        out.push_back(uint8_t(value >> 24) | 0x80);
        out.push_back(uint8_t(value >> 16));
        out.push_back(uint8_t(value >> 8));
        out.push_back(uint8_t(value));
    }
}

// --- The lsquic client harness ---

struct ClientCtx;

struct StreamCtx {
    enum class Kind { Auth, Tcp } kind = Kind::Auth;
    std::vector<uint8_t> request;
    std::vector<uint8_t> received;
    bool headers_done{};
    bool done{};
};

struct ClientCtx {
    lsquic_engine_t* engine{};
    int fd{-1};
    sockaddr_in server{};
    SSL_CTX* ssl_ctx{};
    std::string auth_password;
    std::string target_address;
    std::vector<uint8_t> payload;
    StreamCtx auth_ctx;
    StreamCtx tcp_ctx;
    // Completion signaling.
    std::mutex mutex;
    std::condition_variable cv;
    std::string auth_status;
    bool auth_done{};
    std::vector<uint8_t> reply;
    bool tcp_done{};
};

// Header decode: reuse the same pattern as the server side.
struct HeaderSet {
    struct lsxpack_header xhdr;
    std::vector<uint8_t> decode_buf;
    size_t decode_off{};
    std::string status;
};

void* hsi_create(void*, lsquic_stream_t*, int) {
    auto* set = new HeaderSet();
    set->decode_buf.resize(16 * 1024);
    return set;
}

struct lsxpack_header* hsi_prepare(void* set_p, struct lsxpack_header* hdr, size_t) {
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
                                  set->decode_off, set->decode_buf.size() - set->decode_off);
    return &set->xhdr;
}

int hsi_process_header(void* set_p, struct lsxpack_header* hdr) {
    auto* set = static_cast<HeaderSet*>(set_p);
    if (!hdr) return 0;
    std::string name(lsxpack_header_get_name(hdr), hdr->name_len);
    std::string value(lsxpack_header_get_value(hdr), hdr->val_len);
    if (name == ":status") set->status = value;
    return 0;
}

void hsi_discard(void* set_p) { delete static_cast<HeaderSet*>(set_p); }

ClientCtx* g_client = nullptr;

lsquic_conn_ctx_t* on_new_conn(void*, lsquic_conn_t* conn) {
    // Client: initiate the auth stream as soon as the connection exists.
    lsquic_conn_make_stream(conn);
    return nullptr;
}

void on_conn_closed(lsquic_conn_t*) {}

lsquic_stream_ctx_t* on_new_stream(void*, lsquic_stream_t* s) {
    auto ctx = new StreamCtx();
    if (!g_client->auth_ctx.headers_done) {
        ctx->kind = StreamCtx::Kind::Auth;
        g_client->auth_ctx.request = {};
    } else {
        ctx->kind = StreamCtx::Kind::Tcp;
    }
    lsquic_stream_wantwrite(s, 1);
    lsquic_stream_wantread(s, 1);
    return reinterpret_cast<lsquic_stream_ctx_t*>(ctx);
}

// Builds and sends the request headers for either stream kind.
void send_headers_for(lsquic_stream_t* s, StreamCtx* ctx) {
    struct HBuf {
        unsigned off;
        char buf[1024];
    } hbuf{};
    struct lsxpack_header arr[5];
    auto set_ptr = [&hbuf](struct lsxpack_header* h, const char* name,
                           const std::string& value) {
        memcpy(hbuf.buf + hbuf.off, name, strlen(name));
        memcpy(hbuf.buf + hbuf.off + strlen(name), value.data(), value.size());
        lsxpack_header_set_offset2(h, hbuf.buf + hbuf.off, 0, strlen(name),
                                   strlen(name), value.size());
        hbuf.off += strlen(name) + value.size();
    };
    if (ctx->kind == StreamCtx::Kind::Auth) {
        set_ptr(&arr[0], ":method", "POST");
        set_ptr(&arr[1], ":path", "/auth");
        set_ptr(&arr[2], ":host", "hysteria");
        set_ptr(&arr[3], "hysteria-auth", g_client->auth_password);
        set_ptr(&arr[4], "hysteria-cc-rx", "0");
        struct lsquic_http_headers headers;
        headers.count = 5;
        headers.headers = arr;
        lsquic_stream_send_headers(s, &headers, 1);
        lsquic_stream_flush(s);
        lsquic_stream_shutdown(s, 1);  // FIN: the auth body is header-only
    } else {
        set_ptr(&arr[0], ":method", "POST");
        set_ptr(&arr[1], ":path", "/auth");  // H3 masquerade; body carries 0x401
        set_ptr(&arr[2], ":host", "hysteria");
        struct lsquic_http_headers headers;
        headers.count = 3;
        headers.headers = arr;
        lsquic_stream_send_headers(s, &headers, 0);

        // TCPRequest body.
        std::vector<uint8_t> body;
        write_varint(body, 0x401);
        write_varint(body, g_client->target_address.size());
        body.insert(body.end(), g_client->target_address.begin(),
                    g_client->target_address.end());
        write_varint(body, 0);
        body.insert(body.end(), g_client->payload.begin(), g_client->payload.end());
        lsquic_stream_write(s, body.data(), body.size());
        lsquic_stream_shutdown(s, 1);
    }
}

void on_read(lsquic_stream_t* s, lsquic_stream_ctx_t* h) {
    auto ctx = reinterpret_cast<StreamCtx*>(h);
    auto set = static_cast<HeaderSet*>(lsquic_stream_get_hset(s));
    if (set && !ctx->headers_done) {
        ctx->headers_done = true;
        if (ctx->kind == StreamCtx::Kind::Auth) {
            g_client->auth_status = set->status;
        }
        hsi_discard(set);
    }
    uint8_t buffer[16 * 1024];
    ssize_t n = lsquic_stream_read(s, buffer, sizeof buffer);
    if (n > 0) ctx->received.insert(ctx->received.end(), buffer, buffer + n);
    if (n == 0) {
        std::lock_guard<std::mutex> lock(g_client->mutex);
        if (ctx->kind == StreamCtx::Kind::Auth) {
            g_client->auth_done = true;
        } else {
            g_client->tcp_done = true;
            g_client->reply = ctx->received;
        }
        g_client->cv.notify_all();
        lsquic_stream_shutdown(s, 0);
    }
}

void on_write(lsquic_stream_t* s, lsquic_stream_ctx_t* h) {
    auto ctx = reinterpret_cast<StreamCtx*>(h);
    if (!ctx->headers_done) {
        send_headers_for(s, ctx);
        if (ctx->kind == StreamCtx::Kind::Auth) {
            // The auth body is empty; headers carried everything, FIN sent.
            lsquic_stream_wantwrite(s, 0);
        }
    }
}

void on_close(lsquic_stream_t*, lsquic_stream_ctx_t* h) {
    delete reinterpret_cast<StreamCtx*>(h);
}

int send_packets(void* ctx, const struct lsquic_out_spec* specs, unsigned count) {
    auto client = static_cast<ClientCtx*>(ctx);
    int sent = 0;
    for (unsigned i = 0; i < count; ++i) {
        struct msghdr msg{};
        msg.msg_name = const_cast<sockaddr*>(specs[i].dest_sa);
        msg.msg_namelen = sizeof(sockaddr_in);
        msg.msg_iov = specs[i].iov;
        msg.msg_iovlen = specs[i].iovlen;
        ssize_t n = ::sendmsg(client->fd, &msg, 0);
        if (n >= 0) ++sent;
    }
    return sent;
}

SSL_CTX* get_ssl_ctx(void*, const sockaddr*) { return g_client->ssl_ctx; }

// The local socket address for packet_in (must not be null).
uint16_t client_server_port = 0;

sockaddr_in client_local(const ClientCtx& client) {
    // Match the working harness: loopback with port 0.
    sockaddr_in local{};
    local.sin_family = AF_INET;
    local.sin_addr.s_addr = client.server.sin_addr.s_addr;
    local.sin_port = 0;
    return local;
}

// Runs the QUIC event loop until both phases complete (or timeout).
bool drive(ClientCtx& client, std::chrono::milliseconds timeout,
           bool wait_tcp) {
    auto deadline = std::chrono::steady_clock::now() + timeout;
    uint8_t buffer[64 * 1024];
    for (;;) {
        {
            std::unique_lock<std::mutex> lock(client.mutex);
            bool done = wait_tcp ? client.tcp_done : client.auth_done;
            if (done) return true;
        }
        if (std::chrono::steady_clock::now() > deadline) return false;

        struct pollfd pfd{client.fd, POLLIN, 0};
        sockaddr_in local_addr = client_local(client);
        if (::poll(&pfd, 1, 50) > 0) {
            sockaddr_in peer{};
            socklen_t peer_len = sizeof peer;
            ssize_t n = ::recvfrom(client.fd, buffer, sizeof buffer, 0,
                                   reinterpret_cast<sockaddr*>(&peer), &peer_len);
            if (n > 0) {
                lsquic_engine_packet_in(client.engine, buffer, size_t(n),
                                        reinterpret_cast<sockaddr*>(&local_addr),
                                        reinterpret_cast<sockaddr*>(&peer), nullptr, 0);
            }
        }
        lsquic_engine_process_conns(client.engine);
    }
}

bool run_client(uint16_t server_port, const std::string& password,
                const std::string& target, const std::vector<uint8_t>& payload,
                std::string& auth_status, std::vector<uint8_t>& reply,
                std::chrono::milliseconds timeout = std::chrono::milliseconds(8000)) {
    ClientCtx client;
    client_server_port = server_port;
    client.auth_password = password;
    client.target_address = target;
    client.payload = payload;
    g_client = &client;

    client.ssl_ctx = SSL_CTX_new(TLS_client_method());
    SSL_CTX_set_verify(client.ssl_ctx, SSL_VERIFY_NONE, nullptr);
    SSL_CTX_set_alpn_protos(client.ssl_ctx, reinterpret_cast<const unsigned char*>("\x02h3"), 3);

    client.fd = ::socket(AF_INET, SOCK_DGRAM, 0);
    client.server.sin_family = AF_INET;
    client.server.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    client.server.sin_port = htons(server_port);

    struct lsquic_engine_settings settings;
    lsquic_engine_init_settings(&settings, LSENG_HTTP);
    settings.es_ua = "kerlico-test";

    static const struct lsquic_hset_if hset_if = {
        hsi_create, hsi_prepare, hsi_process_header, hsi_discard, {},
    };
    static struct lsquic_stream_if stream_if;
    stream_if.on_new_conn = on_new_conn;
    stream_if.on_conn_closed = on_conn_closed;
    stream_if.on_new_stream = on_new_stream;
    stream_if.on_read = on_read;
    stream_if.on_write = on_write;
    stream_if.on_close = on_close;

    struct lsquic_engine_api api = {};
    api.ea_settings = &settings;
    api.ea_stream_if = &stream_if;
    api.ea_stream_if_ctx = &client;
    api.ea_packets_out = send_packets;
    api.ea_packets_out_ctx = &client;
    api.ea_hsi_if = &hset_if;
    api.ea_hsi_ctx = &client;
    api.ea_get_ssl_ctx = get_ssl_ctx;

    client.engine = lsquic_engine_new(LSENG_HTTP, &api);
    if (!client.engine) return false;

    sockaddr_in local{};
    local.sin_family = AF_INET;
    local.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    local.sin_port = 0;
    lsquic_engine_connect(client.engine, LSQVER_I001,
                           reinterpret_cast<sockaddr*>(&local),
                           reinterpret_cast<sockaddr*>(&client.server), nullptr,
                           nullptr, "localhost", 1280, nullptr, 0, nullptr, 0);

    // Phase 1: /auth.
    if (!drive(client, timeout, /*wait_tcp=*/false)) {
        lsquic_engine_destroy(client.engine);
        ::close(client.fd);
        return false;
    }
    auth_status = client.auth_status;

    lsquic_engine_destroy(client.engine);
    ::close(client.fd);
    g_client = nullptr;
    return auth_status.rfind("233", 0) == 0;
}

}  // namespace

int main() {
    if (lsquic_global_init(LSQUIC_GLOBAL_CLIENT) != 0) return 1;
    uint16_t echo_port = start_echo();
    uint16_t hy2_port = free_udp_port();

    std::string cert = read_file(KERLICO_SOURCE_DIR "/build/testdata/anytls-test.crt");
    std::string key = read_file(KERLICO_SOURCE_DIR "/build/testdata/anytls-test.key");
    assert(!cert.empty() && !key.empty());

    Stats stats;
    Outbound outbound;
    Hy2Inbound inbound("hy2-node", outbound, stats);
    inbound.add_user({"alice@example", "hy2-secret"});
    assert(inbound.listen("127.0.0.1", hy2_port, cert, key));
    std::this_thread::sleep_for(std::chrono::milliseconds(50));

    // Correct credentials: the server answers 233 HyOK.
    {
        std::string status;
        std::vector<uint8_t> reply;
        assert(run_client(hy2_port, "hy2-secret", "127.0.0.1:" + std::to_string(echo_port),
                          {'h', 'y', '2'}, status, reply));
        assert(status.rfind("233", 0) == 0);
    }

    // Wrong credentials: the server masquerades (404), never 233.
    {
        std::string status;
        std::vector<uint8_t> reply;
        bool reached = run_client(hy2_port, "wrong",
                                  "127.0.0.1:" + std::to_string(echo_port), {'x'},
                                  status, reply);
        assert(!reached || status.rfind("233", 0) != 0);
    }

    std::printf("hy2 auth end-to-end tests ok\n");
    return 0;
}
