#include "hy2.hpp"
#include "hy2_io.hpp"
#include "lsquic_raw.h"

#include <lsquic.h>
#include <lsxpack_header.h>
#include <openssl/ssl.h>

#include <algorithm>
#include <array>
#include <arpa/inet.h>
#include <poll.h>
#include <cassert>
#include <cerrno>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <exception>
#include <fcntl.h>
#include <map>
#include <mutex>
#include <netinet/in.h>
#include <string>
#include <sys/socket.h>
#include <thread>
#include <unistd.h>
#include <vector>

using namespace kerlico;

namespace {

uint16_t free_tcp_port(int family = AF_INET) {
    int fd = ::socket(family, SOCK_STREAM, 0);
    if (fd < 0) return 0;
    uint16_t port = 0;
    if (family == AF_INET) {
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        addr.sin_port = 0;
        if (::bind(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0) {
            sockaddr_in bound{};
            socklen_t len = sizeof(bound);
            ::getsockname(fd, reinterpret_cast<sockaddr*>(&bound), &len);
            port = ntohs(bound.sin_port);
        }
    } else {
        int v6only = 1;
        ::setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &v6only, sizeof(v6only));
        sockaddr_in6 addr{};
        addr.sin6_family = AF_INET6;
        addr.sin6_addr = in6addr_loopback;
        addr.sin6_port = 0;
        if (::bind(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0) {
            sockaddr_in6 bound{};
            socklen_t len = sizeof(bound);
            ::getsockname(fd, reinterpret_cast<sockaddr*>(&bound), &len);
            port = ntohs(bound.sin6_port);
        }
    }
    ::close(fd);
    return port;
}

uint16_t free_udp_port(int family = AF_INET) {
    int fd = ::socket(family, SOCK_DGRAM, 0);
    if (fd < 0) return 0;
    uint16_t port = 0;
    if (family == AF_INET) {
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        addr.sin_port = 0;
        if (::bind(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0) {
            sockaddr_in bound{};
            socklen_t len = sizeof(bound);
            ::getsockname(fd, reinterpret_cast<sockaddr*>(&bound), &len);
            port = ntohs(bound.sin_port);
        }
    } else {
        int v6only = 1;
        ::setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &v6only, sizeof(v6only));
        sockaddr_in6 addr{};
        addr.sin6_family = AF_INET6;
        addr.sin6_addr = in6addr_loopback;
        addr.sin6_port = 0;
        if (::bind(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0) {
            sockaddr_in6 bound{};
            socklen_t len = sizeof(bound);
            ::getsockname(fd, reinterpret_cast<sockaddr*>(&bound), &len);
            port = ntohs(bound.sin6_port);
        }
    }
    ::close(fd);
    return port;
}

uint16_t start_tcp_echo(bool close_after_first_read = false) {
    int fd = ::socket(AF_INET, SOCK_STREAM, 0);
    assert(fd >= 0);
    int yes = 1;
    ::setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    assert(::bind(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0);
    sockaddr_in bound{};
    socklen_t blen = sizeof(bound);
    assert(::getsockname(fd, reinterpret_cast<sockaddr*>(&bound), &blen) == 0);
    const uint16_t port = ntohs(bound.sin_port);
    assert(::listen(fd, 64) == 0);

    std::thread([fd, close_after_first_read]() {
        for (;;) {
            int client = ::accept(fd, nullptr, nullptr);
            if (client < 0) break;
            std::thread([client, close_after_first_read]() {
                uint8_t buffer[8192];
                for (;;) {
                    ssize_t n = ::recv(client, buffer, sizeof(buffer), 0);
                    if (n <= 0) break;
                    size_t done = 0;
                    while (done < static_cast<size_t>(n)) {
                        ssize_t w = ::send(client, buffer + done, size_t(n) - done, 0);
                        if (w <= 0) break;
                        done += static_cast<size_t>(w);
                    }
                    if (close_after_first_read) break;
                }
                ::close(client);
            }).detach();
        }
        ::close(fd);
    }).detach();
    return port;
}

uint16_t start_udp_echo() {
    int fd = ::socket(AF_INET, SOCK_DGRAM, 0);
    assert(fd >= 0);
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    assert(::bind(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0);
    sockaddr_in bound{};
    socklen_t blen = sizeof(bound);
    assert(::getsockname(fd, reinterpret_cast<sockaddr*>(&bound), &blen) == 0);
    const uint16_t port = ntohs(bound.sin_port);

    std::thread([fd]() {
        uint8_t buffer[65535];
        for (;;) {
            sockaddr_in peer{};
            socklen_t peer_len = sizeof(peer);
            ssize_t n = ::recvfrom(fd, buffer, sizeof(buffer), 0,
                                   reinterpret_cast<sockaddr*>(&peer), &peer_len);
            if (n < 0) break;
            ::sendto(fd, buffer, size_t(n), 0, reinterpret_cast<sockaddr*>(&peer), peer_len);
        }
        ::close(fd);
    }).detach();
    return port;
}

std::string read_text_file(const std::string& path) {
    FILE* f = ::fopen(path.c_str(), "rb");
    if (!f) return {};
    ::fseek(f, 0, SEEK_END);
    long size = ::ftell(f);
    ::fseek(f, 0, SEEK_SET);
    if (size <= 0) {
        ::fclose(f);
        return {};
    }
    std::string out(static_cast<size_t>(size), '\0');
    size_t got = ::fread(out.data(), 1, static_cast<size_t>(size), f);
    ::fclose(f);
    out.resize(got);
    return out;
}

void read_stream_exact(InboundStream& stream, uint8_t* out, size_t total) {
    size_t got = 0;
    while (got < total) {
        size_t n = stream.read(out + got, total - got);
        assert(n > 0);
        got += n;
    }
}

void write_stream_all(InboundStream& stream, const uint8_t* data, size_t total) {
    size_t sent = 0;
    while (sent < total) {
        size_t n = stream.write(data + sent, total - sent);
        assert(n > 0);
        sent += n;
    }
}

// --- Raw HTTP/3 /auth wire probe (no global variables; uses peer_ctx) ---

struct AuthProbeHeaderSet {
    struct lsxpack_header xhdr{};
    std::vector<uint8_t> decode_buf;
    size_t decode_off{};
    std::map<std::string, std::string> headers;
};

void* probe_hsi_create(void*, lsquic_stream_t*, int) {
    auto* set = new AuthProbeHeaderSet();
    set->decode_buf.resize(16 * 1024);
    return set;
}

struct lsxpack_header* probe_hsi_prepare(void* set_p, struct lsxpack_header* hdr,
                                         size_t space) {
    auto* set = static_cast<AuthProbeHeaderSet*>(set_p);
    constexpr size_t kMaxCap = LSXPACK_MAX_STRLEN;
    if (!set || space > kMaxCap) return nullptr;
    if (hdr != nullptr) {
        if (hdr != &set->xhdr || set->xhdr.name_offset < 0 ||
            static_cast<size_t>(set->xhdr.name_offset) != set->decode_off ||
            space > kMaxCap - set->decode_off) {
            return nullptr;
        }
        if (set->decode_off + space > set->decode_buf.size()) {
            const size_t next =
                std::min<size_t>(kMaxCap, std::max(set->decode_buf.size() * 2,
                                                   set->decode_off + space));
            set->decode_buf.resize(next);
        }
        set->xhdr.buf = reinterpret_cast<char*>(set->decode_buf.data());
        set->xhdr.val_len =
            static_cast<lsxpack_strlen_t>(set->decode_buf.size() - set->decode_off);
        return &set->xhdr;
    }
    if (set->decode_off > kMaxCap || space > kMaxCap - set->decode_off) {
        return nullptr;
    }
    const size_t need =
        std::min<size_t>(kMaxCap - set->decode_off, std::max<size_t>(space, 256));
    if (set->decode_off + need > set->decode_buf.size()) {
        const size_t next =
            std::min<size_t>(kMaxCap, std::max(set->decode_buf.size() * 2,
                                               set->decode_off + need));
        set->decode_buf.resize(next);
    }
    set->xhdr = lsxpack_header{};
    lsxpack_header_prepare_decode(
        &set->xhdr, reinterpret_cast<char*>(set->decode_buf.data()),
        set->decode_off, set->decode_buf.size() - set->decode_off);
    return &set->xhdr;
}

int probe_hsi_process(void* set_p, struct lsxpack_header* hdr) {
    auto* set = static_cast<AuthProbeHeaderSet*>(set_p);
    if (!hdr) return 0;
    const size_t used = lsxpack_header_get_dec_size(hdr);
    if (used > set->decode_buf.size() - set->decode_off) return 1;
    set->decode_off += used;
    std::string name(lsxpack_header_get_name(hdr), hdr->name_len);
    std::string value(lsxpack_header_get_value(hdr), hdr->val_len);
    for (char& c : name) {
        if (c >= 'A' && c <= 'Z') c = char(c - 'A' + 'a');
    }
    set->headers[name] = value;
    return 0;
}

void probe_hsi_discard(void* set_p) { delete static_cast<AuthProbeHeaderSet*>(set_p); }

struct AuthProbeCtx {
    lsquic_engine_t* engine{};
    int fd{-1};
    sockaddr_in server{};
    SSL_CTX* ssl_ctx{};
    std::string password;
    std::vector<std::pair<std::string, std::string>> custom_headers;
    bool request_sent{};
    bool response_headers_taken{};
    bool conn_closed{};
    bool done{};
    std::map<std::string, std::string> resp_headers;
};

lsquic_conn_ctx_t* probe_on_new_conn(void* stream_if_ctx, lsquic_conn_t* conn) {
    lsquic_conn_make_stream(conn);
    return reinterpret_cast<lsquic_conn_ctx_t*>(stream_if_ctx);
}

void probe_on_conn_closed(lsquic_conn_t* c) {
    if (auto* ctx = reinterpret_cast<AuthProbeCtx*>(lsquic_conn_get_ctx(c))) {
        ctx->conn_closed = true;
    }
}

lsquic_stream_ctx_t* probe_on_new_stream(void* stream_if_ctx, lsquic_stream_t* s) {
    lsquic_stream_wantwrite(s, 1);
    lsquic_stream_wantread(s, 1);
    return reinterpret_cast<lsquic_stream_ctx_t*>(stream_if_ctx);
}

void probe_on_write(lsquic_stream_t* s, lsquic_stream_ctx_t* h) {
    auto* ctx = reinterpret_cast<AuthProbeCtx*>(h);
    if (ctx->request_sent) {
        lsquic_stream_wantwrite(s, 0);
        return;
    }
    ctx->request_sent = true;

    std::vector<std::pair<std::string, std::string>> list = ctx->custom_headers;
    if (list.empty()) {
        list = {
            {":method", "POST"},
            {":scheme", "https"},
            {":authority", "hysteria"},
            {":path", "/auth"},
            {"hysteria-auth", ctx->password},
            {"hysteria-cc-rx", "0"},
            {"hysteria-padding", "probePadding0123456789"},
        };
    }

    size_t total_bytes = 0;
    for (const auto& kv : list) total_bytes += kv.first.size() + kv.second.size();
    std::vector<char> hbuf(std::max<size_t>(total_bytes, 1));
    std::vector<struct lsxpack_header> arr(list.size());
    size_t off = 0;
    for (size_t i = 0; i < list.size(); ++i) {
        const auto& name = list[i].first;
        const auto& val = list[i].second;
        if (!name.empty()) std::memcpy(hbuf.data() + off, name.data(), name.size());
        if (!val.empty()) {
            std::memcpy(hbuf.data() + off + name.size(), val.data(), val.size());
        }
        lsxpack_header_set_offset2(&arr[i], hbuf.data() + off, 0, name.size(),
                                   name.size(), val.size());
        off += name.size() + val.size();
    }

    struct lsquic_http_headers headers{};
    headers.count = static_cast<int>(arr.size());
    headers.headers = arr.data();
    lsquic_stream_send_headers(s, &headers, 0);
    lsquic_stream_flush(s);
    lsquic_stream_wantwrite(s, 0);
    lsquic_stream_shutdown(s, 1);
}

void probe_on_read(lsquic_stream_t* s, lsquic_stream_ctx_t* h) {
    auto* ctx = reinterpret_cast<AuthProbeCtx*>(h);
    if (!ctx->response_headers_taken) {
        if (auto* set = static_cast<AuthProbeHeaderSet*>(lsquic_stream_get_hset(s))) {
            ctx->response_headers_taken = true;
            ctx->resp_headers = set->headers;
            probe_hsi_discard(set);
        }
    }
    uint8_t buf[4096];
    ssize_t n = lsquic_stream_read(s, buf, sizeof(buf));
    if (n == 0) {
        ctx->done = true;
        lsquic_stream_wantread(s, 0);
        lsquic_stream_close(s);
    }
}

void probe_on_close(lsquic_stream_t*, lsquic_stream_ctx_t*) {}

int probe_send_packets(void* ctx_p, const struct lsquic_out_spec* specs, unsigned count) {
    auto* ctx = static_cast<AuthProbeCtx*>(ctx_p);
    int sent = 0;
    for (unsigned i = 0; i < count; ++i) {
        struct msghdr msg{};
        msg.msg_name = const_cast<sockaddr*>(specs[i].dest_sa);
        msg.msg_namelen = sizeof(sockaddr_in);
        msg.msg_iov = specs[i].iov;
        msg.msg_iovlen = specs[i].iovlen;
        if (::sendmsg(ctx->fd, &msg, 0) >= 0) ++sent;
    }
    return sent;
}

SSL_CTX* probe_get_ssl_ctx(void* peer_ctx, const sockaddr*) {
    return static_cast<AuthProbeCtx*>(peer_ctx)->ssl_ctx;
}

bool probe_custom_headers(
    uint16_t server_port,
    std::vector<std::pair<std::string, std::string>> custom_headers,
    std::map<std::string, std::string>& out_headers,
    bool* out_conn_closed = nullptr) {
    AuthProbeCtx ctx;
    ctx.custom_headers = std::move(custom_headers);
    ctx.ssl_ctx = SSL_CTX_new(TLS_client_method());
    SSL_CTX_set_verify(ctx.ssl_ctx, SSL_VERIFY_NONE, nullptr);
    SSL_CTX_set_alpn_protos(ctx.ssl_ctx, reinterpret_cast<const unsigned char*>("\x02h3"), 3);

    ctx.fd = ::socket(AF_INET, SOCK_DGRAM, 0);
    ctx.server.sin_family = AF_INET;
    ctx.server.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    ctx.server.sin_port = htons(server_port);

    struct lsquic_engine_settings settings;
    lsquic_engine_init_settings(&settings, LSENG_HTTP);
    settings.es_ua = "hy2-probe";
    settings.es_datagrams = 1;

    static const struct lsquic_hset_if hset_if = {
        probe_hsi_create, probe_hsi_prepare, probe_hsi_process, probe_hsi_discard,
        static_cast<lsquic_hsi_flag>(0),
    };
    static struct lsquic_stream_if stream_if{};
    stream_if.on_new_conn = probe_on_new_conn;
    stream_if.on_conn_closed = probe_on_conn_closed;
    stream_if.on_new_stream = probe_on_new_stream;
    stream_if.on_read = probe_on_read;
    stream_if.on_write = probe_on_write;
    stream_if.on_close = probe_on_close;

    struct lsquic_engine_api api{};
    api.ea_settings = &settings;
    api.ea_stream_if = &stream_if;
    api.ea_stream_if_ctx = &ctx;
    api.ea_packets_out = probe_send_packets;
    api.ea_packets_out_ctx = &ctx;
    api.ea_hsi_if = &hset_if;
    api.ea_hsi_ctx = &ctx;
    api.ea_get_ssl_ctx = probe_get_ssl_ctx;

    ctx.engine = lsquic_engine_new(LSENG_HTTP, &api);
    if (!ctx.engine) {
        ::close(ctx.fd);
        SSL_CTX_free(ctx.ssl_ctx);
        return false;
    }

    sockaddr_in local{};
    local.sin_family = AF_INET;
    local.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    local.sin_port = 0;
    lsquic_engine_connect(ctx.engine, LSQVER_I001, reinterpret_cast<sockaddr*>(&local),
                          reinterpret_cast<sockaddr*>(&ctx.server), &ctx,
                          reinterpret_cast<lsquic_conn_ctx_t*>(&ctx),
                          "localhost", 0, nullptr, 0, nullptr, 0);
    lsquic_engine_process_conns(ctx.engine);

    auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(6);
    uint8_t buffer[65535];
    while (!ctx.done && !ctx.conn_closed &&
           std::chrono::steady_clock::now() < deadline) {
        struct pollfd pfd{ctx.fd, POLLIN, 0};
        if (::poll(&pfd, 1, 20) > 0) {
            sockaddr_in peer{};
            socklen_t peer_len = sizeof(peer);
            ssize_t n = ::recvfrom(ctx.fd, buffer, sizeof(buffer), 0,
                                   reinterpret_cast<sockaddr*>(&peer), &peer_len);
            if (n > 0) {
                lsquic_engine_packet_in(ctx.engine, buffer, size_t(n),
                                        reinterpret_cast<sockaddr*>(&local),
                                        reinterpret_cast<sockaddr*>(&peer), &ctx, 0);
            }
        }
        lsquic_engine_process_conns(ctx.engine);
    }

    out_headers = ctx.resp_headers;
    if (out_conn_closed) *out_conn_closed = ctx.conn_closed;
    lsquic_engine_destroy(ctx.engine);
    ::close(ctx.fd);
    SSL_CTX_free(ctx.ssl_ctx);
    return ctx.done;
}

bool probe_auth_headers(uint16_t server_port, const std::string& password,
                        std::map<std::string, std::string>& out_headers) {
    return probe_custom_headers(
        server_port,
        {
            {":method", "POST"},
            {":scheme", "https"},
            {":authority", "hysteria"},
            {":path", "/auth"},
            {"hysteria-auth", password},
            {"hysteria-cc-rx", "0"},
            {"hysteria-padding", "probePadding0123456789"},
        },
        out_headers);
}

void append_quic_varint(std::vector<uint8_t>& out, uint64_t val) {
    uint8_t tmp[8];
    const size_t n = hy2_io::write_quic_varint_to(tmp, val);
    out.insert(out.end(), tmp, tmp + n);
}

void append_h3_frame(std::vector<uint8_t>& out, uint64_t frame_type,
                     const uint8_t* payload, size_t len) {
    append_quic_varint(out, frame_type);
    append_quic_varint(out, len);
    if (len > 0 && payload != nullptr) {
        out.insert(out.end(), payload, payload + len);
    }
}

// Builds a static-only RFC 9204 QPACK header block for POST https://hysteria/auth.
std::vector<uint8_t> build_qpack_auth_block(const std::string& password) {
    std::vector<uint8_t> hb;
    hb.push_back(0x00);  // Required Insert Count = 0
    hb.push_back(0x00);  // S = 0, Delta Base = 0
    hb.push_back(0xc0 | 20);  // :method = POST (static idx 20)
    hb.push_back(0xc0 | 23);  // :scheme = https (static idx 23)
    // :authority = "hysteria" (literal with static name ref idx 0)
    hb.push_back(0x50 | 0);
    hb.push_back(0x08);
    hb.insert(hb.end(), {'h', 'y', 's', 't', 'e', 'r', 'i', 'a'});
    // :path = "/auth" (literal with static name ref idx 1)
    hb.push_back(0x50 | 1);
    hb.push_back(0x05);
    hb.insert(hb.end(), {'/', 'a', 'u', 't', 'h'});
    // literal name "hysteria-auth" (len 13 = 7 + 6 -> 0x27, 0x06) + literal password
    hb.push_back(0x27);
    hb.push_back(0x06);
    const std::string hname = "hysteria-auth";
    hb.insert(hb.end(), hname.begin(), hname.end());
    assert(password.size() < 127);
    hb.push_back(static_cast<uint8_t>(password.size()));
    hb.insert(hb.end(), password.begin(), password.end());
    return hb;
}

// Builds a static-only RFC 9204 QPACK header block for GET https://example.com/.
std::vector<uint8_t> build_qpack_masquerade_get_block() {
    std::vector<uint8_t> hb;
    hb.push_back(0x00);
    hb.push_back(0x00);
    hb.push_back(0xc0 | 17);  // :method = GET (static idx 17)
    hb.push_back(0xc0 | 23);  // :scheme = https (static idx 23)
    hb.push_back(0xc0 | 1);   // :path = / (static idx 1)
    hb.push_back(0x50 | 0);   // :authority = "example.com"
    hb.push_back(0x0b);
    const std::string host = "example.com";
    hb.insert(hb.end(), host.begin(), host.end());
    return hb;
}

struct SplitStreamJob {
    std::vector<uint8_t> tx_bytes;
    size_t first_chunk_len{1};
    bool phase1_sent{false};
    bool phase2_allowed{false};
    bool phase2_sent{false};
    bool eof{false};
    std::vector<uint8_t> rx_bytes;
    lsquic_stream_t* stream{nullptr};
};

struct SplitWireClientCtx {
    lsquic_engine_t* engine{};
    lsquic_conn_t* conn{};
    int fd{-1};
    sockaddr_in server{};
    SSL_CTX* ssl_ctx{};
    bool hsk_ok{};
    bool conn_closed{};
    std::deque<SplitStreamJob*> pending_jobs;
};

lsquic_conn_ctx_t* split_cli_on_new_conn(void* ctx_p, lsquic_conn_t* c) {
    auto* ctx = static_cast<SplitWireClientCtx*>(ctx_p);
    ctx->conn = c;
    return reinterpret_cast<lsquic_conn_ctx_t*>(ctx);
}

void split_cli_on_hsk_done(lsquic_conn_t* c, enum lsquic_hsk_status st) {
    auto* ctx = reinterpret_cast<SplitWireClientCtx*>(lsquic_conn_get_ctx(c));
    if (ctx && (st == LSQ_HSK_OK || st == LSQ_HSK_RESUMED_OK)) {
        ctx->hsk_ok = true;
    }
}

void split_cli_on_conn_closed(lsquic_conn_t* c) {
    auto* ctx = reinterpret_cast<SplitWireClientCtx*>(lsquic_conn_get_ctx(c));
    if (ctx) {
        ctx->conn_closed = true;
        ctx->conn = nullptr;
    }
}

lsquic_stream_ctx_t* split_cli_on_new_stream(void* ctx_p, lsquic_stream_t* s) {
    auto* ctx = static_cast<SplitWireClientCtx*>(ctx_p);
    if (!s || ctx->pending_jobs.empty()) return nullptr;
    hy2_lsquic_stream_make_raw(s);
    SplitStreamJob* job = ctx->pending_jobs.front();
    ctx->pending_jobs.pop_front();
    job->stream = s;
    lsquic_stream_wantwrite(s, 1);
    lsquic_stream_wantread(s, 1);
    return reinterpret_cast<lsquic_stream_ctx_t*>(job);
}

void split_cli_on_write(lsquic_stream_t* s, lsquic_stream_ctx_t* h) {
    auto* job = reinterpret_cast<SplitStreamJob*>(h);
    if (!job) {
        lsquic_stream_wantwrite(s, 0);
        return;
    }
    if (!job->phase1_sent) {
        const size_t n1 = std::min(job->first_chunk_len, job->tx_bytes.size());
        const ssize_t w = lsquic_stream_write(s, job->tx_bytes.data(), n1);
        assert(w == static_cast<ssize_t>(n1));
        lsquic_stream_flush(s);
        job->phase1_sent = true;
        if (n1 == job->tx_bytes.size()) {
            job->phase2_sent = true;
            lsquic_stream_wantwrite(s, 0);
            lsquic_stream_shutdown(s, 1);
        } else {
            lsquic_stream_wantwrite(s, 0);
        }
        return;
    }
    if (job->phase2_allowed && !job->phase2_sent) {
        const size_t off = std::min(job->first_chunk_len, job->tx_bytes.size());
        const size_t rem = job->tx_bytes.size() - off;
        if (rem > 0) {
            const ssize_t w = lsquic_stream_write(s, job->tx_bytes.data() + off, rem);
            assert(w == static_cast<ssize_t>(rem));
            lsquic_stream_flush(s);
        }
        job->phase2_sent = true;
        lsquic_stream_wantwrite(s, 0);
        lsquic_stream_shutdown(s, 1);
        return;
    }
    lsquic_stream_wantwrite(s, 0);
}

void split_cli_on_read(lsquic_stream_t* s, lsquic_stream_ctx_t* h) {
    auto* job = reinterpret_cast<SplitStreamJob*>(h);
    if (!job) {
        lsquic_stream_close(s);
        return;
    }
    uint8_t buf[4096];
    for (;;) {
        const ssize_t n = lsquic_stream_read(s, buf, sizeof(buf));
        if (n > 0) {
            job->rx_bytes.insert(job->rx_bytes.end(), buf, buf + n);
        } else if (n == 0) {
            job->eof = true;
            lsquic_stream_wantread(s, 0);
            lsquic_stream_close(s);
            break;
        } else {
            break;
        }
    }
}

void split_cli_on_close(lsquic_stream_t*, lsquic_stream_ctx_t* h) {
    if (auto* job = reinterpret_cast<SplitStreamJob*>(h)) {
        job->stream = nullptr;
    }
}

int split_cli_send_packets(void* ctx_p, const struct lsquic_out_spec* specs, unsigned count) {
    auto* ctx = static_cast<SplitWireClientCtx*>(ctx_p);
    int sent = 0;
    for (unsigned i = 0; i < count; ++i) {
        struct msghdr msg{};
        msg.msg_name = const_cast<sockaddr*>(specs[i].dest_sa);
        msg.msg_namelen = sizeof(sockaddr_in);
        msg.msg_iov = specs[i].iov;
        msg.msg_iovlen = specs[i].iovlen;
        if (::sendmsg(ctx->fd, &msg, 0) >= 0) ++sent;
    }
    return sent;
}

SSL_CTX* split_cli_get_ssl_ctx(void* peer_ctx, const sockaddr*) {
    return static_cast<SplitWireClientCtx*>(peer_ctx)->ssl_ctx;
}

// --- Mini Hysteria 2 server that emits HTTP/3 GOAWAY after stream #1 ---

struct GoawayMiniServer {
    int fd{-1};
    uint16_t port{0};
    SSL_CTX* ssl_ctx{nullptr};
    lsquic_engine_t* engine{nullptr};
    sockaddr_in local_sa{};
    std::string password;
    std::atomic<bool> stop{false};
    std::atomic<int> auth_conns{0};
    std::atomic<int> tcp_streams{0};
    bool sent_goaway_on_first{false};
    std::thread loop_thread;

    struct StreamState {
        GoawayMiniServer* srv{nullptr};
        bool decided{false};
        bool raw{false};
        bool auth_replied{false};
        bool tcp_header_parsed{false};
        std::vector<uint8_t> req_buf;
        std::vector<uint8_t> echo_tx;
        bool peer_eof{false};
    };

    static SSL_CTX* get_ssl(void* peer_ctx, const sockaddr*) {
        return static_cast<GoawayMiniServer*>(peer_ctx)->ssl_ctx;
    }

    static int packets_out(void* ctx_p, const struct lsquic_out_spec* specs, unsigned count) {
        auto* srv = static_cast<GoawayMiniServer*>(ctx_p);
        int sent = 0;
        for (unsigned i = 0; i < count; ++i) {
            struct msghdr msg{};
            msg.msg_name = const_cast<sockaddr*>(specs[i].dest_sa);
            msg.msg_namelen = sizeof(sockaddr_in);
            msg.msg_iov = specs[i].iov;
            msg.msg_iovlen = specs[i].iovlen;
            if (::sendmsg(srv->fd, &msg, 0) >= 0) ++sent;
        }
        return sent;
    }

    static lsquic_conn_ctx_t* on_new_conn(void* ctx_p, lsquic_conn_t*) {
        return reinterpret_cast<lsquic_conn_ctx_t*>(ctx_p);
    }

    static void on_conn_closed(lsquic_conn_t*) {}

    static lsquic_stream_ctx_t* on_new_stream(void* ctx_p, lsquic_stream_t* s) {
        if (!s) return nullptr;
        hy2_lsquic_stream_install_detector(s);
        auto* st = new StreamState();
        st->srv = static_cast<GoawayMiniServer*>(ctx_p);
        lsquic_stream_wantread(s, 1);
        return reinterpret_cast<lsquic_stream_ctx_t*>(st);
    }

    static void on_read(lsquic_stream_t* s, lsquic_stream_ctx_t* h) {
        auto* st = reinterpret_cast<StreamState*>(h);
        GoawayMiniServer* srv = st->srv;
        if (!st->decided) {
            st->decided = true;
            st->raw = (hy2_lsquic_stream_is_raw(s) != 0);
        }
        if (!st->raw) {
            if (!st->auth_replied) {
                auto* hset = static_cast<AuthProbeHeaderSet*>(lsquic_stream_get_hset(s));
                if (!hset) {
                    lsquic_stream_close(s);
                    return;
                }
                const bool ok = (hset->headers["hysteria-auth"] == srv->password);
                probe_hsi_discard(hset);
                st->auth_replied = true;
                if (ok) srv->auth_conns.fetch_add(1, std::memory_order_relaxed);

                char hbuf[256];
                size_t off = 0;
                struct lsxpack_header arr[4]{};
                auto add = [&](int idx, const char* k, const char* v) {
                    const size_t kl = std::strlen(k);
                    const size_t vl = std::strlen(v);
                    std::memcpy(hbuf + off, k, kl);
                    std::memcpy(hbuf + off + kl, v, vl);
                    lsxpack_header_set_offset2(&arr[idx], hbuf + off, 0, kl, kl, vl);
                    off += kl + vl;
                };
                add(0, ":status", ok ? "233" : "404");
                add(1, "hysteria-udp", "true");
                add(2, "hysteria-cc-rx", "auto");
                add(3, "hysteria-padding", "goawayPad0123456789");
                struct lsquic_http_headers hdrs{4, arr};
                lsquic_stream_send_headers(s, &hdrs, 1);
                lsquic_stream_flush(s);
                lsquic_stream_wantread(s, 0);
                lsquic_stream_shutdown(s, 2);
            }
            return;
        }

        uint8_t buf[4096];
        const ssize_t n = lsquic_stream_read(s, buf, sizeof(buf));
        if (n < 0) return;
        if (n == 0) {
            st->peer_eof = true;
            lsquic_stream_wantread(s, 0);
            lsquic_stream_wantwrite(s, 1);
            return;
        }

        if (!st->tcp_header_parsed) {
            st->req_buf.insert(st->req_buf.end(), buf, buf + n);
            size_t at = 0;
            uint64_t id = 0, alen = 0, plen = 0;
            if (!hy2_io::read_quic_varint(st->req_buf.data(), st->req_buf.size(), at, id)) return;
            assert(id == 0x401);
            if (!hy2_io::read_quic_varint(st->req_buf.data(), st->req_buf.size(), at, alen)) return;
            if (st->req_buf.size() < at + alen) return;
            at += static_cast<size_t>(alen);
            if (!hy2_io::read_quic_varint(st->req_buf.data(), st->req_buf.size(), at, plen)) return;
            if (st->req_buf.size() < at + plen) return;
            at += static_cast<size_t>(plen);

            st->tcp_header_parsed = true;
            const int num = srv->tcp_streams.fetch_add(1, std::memory_order_relaxed) + 1;
            // TCPResponse: status=0x00, msg_len=0, pad_len=0
            st->echo_tx.insert(st->echo_tx.end(), {0x00, 0x00, 0x00});
            if (at < st->req_buf.size()) {
                st->echo_tx.insert(st->echo_tx.end(),
                                   st->req_buf.begin() + static_cast<ptrdiff_t>(at),
                                   st->req_buf.end());
            }
            st->req_buf.clear();
            lsquic_stream_wantwrite(s, 1);
            if (num == 1 && !srv->sent_goaway_on_first) {
                srv->sent_goaway_on_first = true;
                lsquic_conn_going_away(lsquic_stream_conn(s));
            }
            return;
        }

        st->echo_tx.insert(st->echo_tx.end(), buf, buf + n);
        lsquic_stream_wantwrite(s, 1);
    }

    static void on_write(lsquic_stream_t* s, lsquic_stream_ctx_t* h) {
        auto* st = reinterpret_cast<StreamState*>(h);
        if (!st->echo_tx.empty()) {
            const ssize_t w = lsquic_stream_write(s, st->echo_tx.data(), st->echo_tx.size());
            if (w > 0) {
                st->echo_tx.erase(st->echo_tx.begin(), st->echo_tx.begin() + w);
                lsquic_stream_flush(s);
            }
        }
        if (st->echo_tx.empty()) {
            lsquic_stream_wantwrite(s, 0);
            if (st->peer_eof) {
                lsquic_stream_shutdown(s, 2);
            }
        }
    }

    static void on_close(lsquic_stream_t*, lsquic_stream_ctx_t* h) {
        delete reinterpret_cast<StreamState*>(h);
    }

    bool start(const std::string& cert_pem, const std::string& key_pem,
               const std::string& pw) {
        password = pw;
        ssl_ctx = SSL_CTX_new(TLS_server_method());
        SSL_CTX_set_min_proto_version(ssl_ctx, TLS1_3_VERSION);
        SSL_CTX_set_max_proto_version(ssl_ctx, TLS1_3_VERSION);
        SSL_CTX_set_alpn_select_cb(
            ssl_ctx,
            [](SSL*, const unsigned char** out, unsigned char* outlen,
               const unsigned char* in, unsigned int inlen, void*) -> int {
                static const unsigned char kAlpn[] = "\x02h3";
                return SSL_select_next_proto(const_cast<unsigned char**>(out), outlen,
                                             in, inlen, kAlpn, 3) == OPENSSL_NPN_NEGOTIATED
                           ? SSL_TLSEXT_ERR_OK
                           : SSL_TLSEXT_ERR_ALERT_FATAL;
            },
            nullptr);

        BIO* cbio = ::BIO_new_mem_buf(cert_pem.data(), static_cast<int>(cert_pem.size()));
        X509* x = PEM_read_bio_X509(cbio, nullptr, nullptr, nullptr);
        assert(x && SSL_CTX_use_certificate(ssl_ctx, x) == 1);
        X509_free(x);
        ::BIO_free(cbio);

        BIO* kbio = ::BIO_new_mem_buf(key_pem.data(), static_cast<int>(key_pem.size()));
        EVP_PKEY* pk = PEM_read_bio_PrivateKey(kbio, nullptr, nullptr, nullptr);
        assert(pk && SSL_CTX_use_PrivateKey(ssl_ctx, pk) == 1);
        EVP_PKEY_free(pk);
        ::BIO_free(kbio);

        fd = ::socket(AF_INET, SOCK_DGRAM, 0);
        assert(fd >= 0);
        hy2_io::set_fd_nonblocking(fd);
        local_sa.sin_family = AF_INET;
        local_sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        local_sa.sin_port = 0;
        assert(::bind(fd, reinterpret_cast<sockaddr*>(&local_sa), sizeof(local_sa)) == 0);
        socklen_t slen = sizeof(local_sa);
        assert(::getsockname(fd, reinterpret_cast<sockaddr*>(&local_sa), &slen) == 0);
        port = ntohs(local_sa.sin_port);

        struct lsquic_engine_settings settings{};
        lsquic_engine_init_settings(&settings, LSENG_HTTP_SERVER);
        settings.es_datagrams = 1;

        static const struct lsquic_hset_if hset_if = {
            probe_hsi_create, probe_hsi_prepare, probe_hsi_process, probe_hsi_discard,
            static_cast<lsquic_hsi_flag>(0),
        };
        static struct lsquic_stream_if sif{};
        sif.on_new_conn = GoawayMiniServer::on_new_conn;
        sif.on_conn_closed = GoawayMiniServer::on_conn_closed;
        sif.on_new_stream = GoawayMiniServer::on_new_stream;
        sif.on_read = GoawayMiniServer::on_read;
        sif.on_write = GoawayMiniServer::on_write;
        sif.on_close = GoawayMiniServer::on_close;

        struct lsquic_engine_api api{};
        api.ea_settings = &settings;
        api.ea_stream_if = &sif;
        api.ea_stream_if_ctx = this;
        api.ea_packets_out = GoawayMiniServer::packets_out;
        api.ea_packets_out_ctx = this;
        api.ea_hsi_if = &hset_if;
        api.ea_hsi_ctx = this;
        api.ea_get_ssl_ctx = GoawayMiniServer::get_ssl;

        engine = lsquic_engine_new(LSENG_HTTP_SERVER, &api);
        assert(engine != nullptr);

        loop_thread = std::thread([this]() {
            uint8_t buf[65535];
            while (!stop.load(std::memory_order_acquire)) {
                pollfd pfd{fd, POLLIN, 0};
                if (::poll(&pfd, 1, 10) > 0) {
                    for (;;) {
                        sockaddr_in peer{};
                        socklen_t plen = sizeof(peer);
                        const ssize_t n = ::recvfrom(
                            fd, buf, sizeof(buf), 0,
                            reinterpret_cast<sockaddr*>(&peer), &plen);
                        if (n <= 0) break;
                        lsquic_engine_packet_in(
                            engine, buf, static_cast<size_t>(n),
                            reinterpret_cast<const sockaddr*>(&local_sa),
                            reinterpret_cast<const sockaddr*>(&peer), this, 0);
                    }
                }
                lsquic_engine_process_conns(engine);
                if (lsquic_engine_has_unsent_packets(engine)) {
                    lsquic_engine_send_unsent_packets(engine);
                }
            }
        });
        return true;
    }

    ~GoawayMiniServer() {
        stop.store(true, std::memory_order_release);
        if (loop_thread.joinable()) loop_thread.join();
        if (engine) lsquic_engine_destroy(engine);
        if (fd >= 0) ::close(fd);
        if (ssl_ctx) SSL_CTX_free(ssl_ctx);
    }
};

class FailoverUserStream : public InboundStream {
public:
    explicit FailoverUserStream(std::string payload) : payload_(std::move(payload)) {}

    size_t read(uint8_t* buffer, size_t capacity) override {
        std::lock_guard<std::mutex> lock(mutex_);
        if (read_pos_ >= payload_.size()) return 0;
        size_t n = std::min(capacity, payload_.size() - read_pos_);
        std::memcpy(buffer, payload_.data() + read_pos_, n);
        read_pos_ += n;
        return n;
    }

    size_t write(const uint8_t* data, size_t length) override {
        std::lock_guard<std::mutex> lock(mutex_);
        received_.append(reinterpret_cast<const char*>(data), length);
        return length;
    }

    void report_connect(bool ok) override {
        std::lock_guard<std::mutex> lock(mutex_);
        connected_ = ok;
    }

    bool connected() const {
        std::lock_guard<std::mutex> lock(mutex_);
        return connected_;
    }

    std::string received() const {
        std::lock_guard<std::mutex> lock(mutex_);
        return received_;
    }

private:
    mutable std::mutex mutex_;
    std::string payload_;
    size_t read_pos_{0};
    std::string received_;
    bool connected_{false};
};

// Retry with less than one complete fragment between every pair of writes.
void check_datagram(size_t size, size_t address_size, size_t budget) {
    using namespace hy2_internal;
    const std::string address = std::string(address_size - 3, 'a') + ":53";
    const size_t header = 8 + (address_size < 64 ? 1 : 2) + address_size;
    const size_t chunk = std::min<size_t>(budget, 1100) - header;
    const size_t count = std::max<size_t>(1, (size + chunk - 1) / chunk);
    std::vector<uint8_t> payload(size);
    for (size_t i = 0; i < size; ++i) payload[i] = static_cast<uint8_t>(i * 17);
    std::deque<PendingOutDatagram> pending{{0x12345678, address, payload},
                                          {9, "x:53", {0xab}}};
    ActiveDatagram active;
    uint16_t pid = 65535;
    std::array<uint8_t, 1500> out;
    auto write = [&](size_t n) {
        return hy2_write_next_datagram(nullptr, out.data(), n, pending, active, pid);
    };
    for (size_t i = 0; i < count; ++i) {
        size_t offset = i * chunk;
        size_t len = header + std::min(chunk, size - offset);
        out.fill(0xee);
        assert(write(0) == -1);
        if (i) assert(write(len - 1) == -1);
        assert(std::all_of(out.begin(), out.end(), [](uint8_t v) { return v == 0xee; }));
        assert(write(i ? out.size() : budget) == static_cast<ssize_t>(len));
        assert(pid == 1 && pending.size() == 1);
        assert(out[0] == 0x12 && out[1] == 0x34 && out[2] == 0x56 && out[3] == 0x78);
        assert(out[4] == (count == 1 ? 0 : 255) && out[5] == out[4]);
        assert(out[6] == i && out[7] == count);
        if (address_size >= 64) assert(out[8] == (0x40 | (address_size >> 8)));
        assert(out[header - address_size - 1] == (address_size & 255));
        assert(std::memcmp(out.data() + header - address_size, address.data(), address_size) == 0);
        assert(std::equal(out.begin() + header, out.begin() + len, payload.begin() + offset));
        assert(out[len] == 0xee);
    }
    assert(active.empty() && write(100) == 14);
    assert(out[3] == 9 && out[13] == 0xab && pid == 2);
    assert(write(1100) == -1 && pending.empty() && active.empty());
}

int count_open_fds() {
    int count = 0;
    for (int fd = 0; fd < 1024; ++fd) {
        if (::fcntl(fd, F_GETFD) != -1) ++count;
    }
    return count;
}

void test_listener_retry(const std::string& cert, const std::string& key) {
    Stats stats;
    Outbound outbound;
    const int blocker = ::socket(AF_INET, SOCK_DGRAM, 0);
    assert(blocker >= 0);
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    assert(::bind(blocker, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0);
    socklen_t len = sizeof(addr);
    assert(::getsockname(blocker, reinterpret_cast<sockaddr*>(&addr), &len) == 0);
    const auto port = ntohs(addr.sin_port);

    Hy2Inbound node("retry", outbound, stats);
    assert(node.add_user({"local@example", "test-retry"}));
    const auto baseline = count_open_fds();
    for (int i = 0; i < 2; ++i) {
        assert(!node.listen("127.0.0.1", port, cert, key, true));
        assert(count_open_fds() == baseline);
    }
    ::close(blocker);
    assert(node.listen("127.0.0.1", port, cert, key, true));
    assert(!node.listen("127.0.0.1", 0, cert, key, false));
    std::map<std::string, std::string> headers;
    assert(probe_auth_headers(port, "test-retry", headers));
    assert(headers["hysteria-udp"] == "true");
}

}  // namespace

int main() {
    // A delayed reply must never reach the next occupant of the same address.
    {
        hy2_internal::ConnectionTable<int> conns;
        int slot = 0;
        auto first = conns.insert(&slot);
        auto deliver = [&conns, first]() {
            if (auto* live = conns.find(first)) ++*live;
        };
        deliver();
        assert(slot == 1);
        conns.erase(first);
        auto second = conns.insert(&slot);
        deliver();
        assert(slot == 1 && conns.find(second) == &slot);
    }
    check_datagram(0, 63, 1100);
    check_datagram(1026, 64, 1440);  // Exactly 1100 bytes on the wire.
    check_datagram(1027, 64, 1100);
    check_datagram(65527, 300, 567);  // 255 fragments, 257 bytes per full fragment.

    std::string cert = read_text_file(KERLICO_BINARY_DIR "/testdata/test-cert.crt");
    std::string key = read_text_file(KERLICO_BINARY_DIR "/testdata/test-cert.key");
    if (cert.empty() || key.empty()) {
        cert = read_text_file(KERLICO_SOURCE_DIR "/build/testdata/test-cert.crt");
        key = read_text_file(KERLICO_SOURCE_DIR "/build/testdata/test-cert.key");
    }
    assert(!cert.empty() && !key.empty());
    test_listener_retry(cert, key);

    uint16_t echo_port = start_tcp_echo(false);
    uint16_t oneshot_echo_port = start_tcp_echo(true);
    uint16_t udp_echo_port = start_udp_echo();

    Stats server_stats;
    Outbound server_outbound;
    {
        DnsConfig dns_cfg;
        dns_cfg.hosts["hy2-echo.test"] = {"127.0.0.1"};
        server_outbound.set_dns(std::make_shared<DnsResolver>(dns_cfg));
    }

    uint16_t hy2_port = free_udp_port(AF_INET);
    Hy2Inbound inbound("hy2-node", server_outbound, server_stats);
    assert(inbound.add_user({"alice@example", "hy2-secret"}));
    assert(inbound.listen("127.0.0.1", hy2_port, cert, key, /*allow_udp=*/true));

    // 1. Official HTTP/3 /auth wire header check (status 233 + headers; 404 on wrong auth).
    {
        std::map<std::string, std::string> hdrs;
        assert(probe_auth_headers(hy2_port, "hy2-secret", hdrs));
        assert(hdrs[":status"] == "233");
        assert(hdrs["hysteria-udp"] == "true");
        assert(hdrs["hysteria-cc-rx"] == "auto");
        assert(!hdrs["hysteria-padding"].empty());

        std::map<std::string, std::string> bad_hdrs;
        assert(probe_auth_headers(hy2_port, "wrong-password", bad_hdrs));
        assert(bad_hdrs[":status"] == "404");

        // Second server with allow_udp=false advertises hysteria-udp: false.
        uint16_t no_udp_port = free_udp_port(AF_INET);
        Hy2Inbound no_udp_inbound("hy2-no-udp", server_outbound, server_stats);
        assert(no_udp_inbound.add_user({"u@example", "no-udp-pass"}));
        assert(no_udp_inbound.listen("127.0.0.1", no_udp_port, cert, key, /*allow_udp=*/false));
        std::map<std::string, std::string> no_udp_hdrs;
        assert(probe_auth_headers(no_udp_port, "no-udp-pass", no_udp_hdrs));
        assert(no_udp_hdrs[":status"] == "233");
        assert(no_udp_hdrs["hysteria-udp"] == "false");

        auto tcp_only = make_hy2_landing(Hy2LandingConfig{
            "127.0.0.1", no_udp_port, "no-udp-pass", "localhost", true, "", "", nullptr});
        auto sibling = tcp_only(Destination{"127.0.0.1", echo_port, Transport::Tcp});
        assert(sibling);
        bool rejected = false;
        try {
            (void)tcp_only(Destination{"127.0.0.1", udp_echo_port, Transport::Udp});
        } catch (const OpenError&) {
            rejected = true;
        }
        assert(rejected);
        const uint8_t ping[] = {1, 2, 3};
        uint8_t reply[sizeof(ping)]{};
        write_stream_all(*sibling, ping, sizeof(ping));
        read_stream_exact(*sibling, reply, sizeof(reply));
        assert(std::memcmp(ping, reply, sizeof(ping)) == 0);
    }

    // 2. A verified landing retains the domain and relays a partial final frame.
    {
        // Strict TLS verification against custom ca_pem + SNI "localhost" (matching cert CN).
        auto verified_land = make_hy2_landing(Hy2LandingConfig{
            "127.0.0.1",
            hy2_port,
            "hy2-secret",
            "localhost",
            /*insecure=*/false,
            cert,
            /*obfs_password=*/"",
            nullptr,
        });

        auto stream = verified_land(Destination{"hy2-echo.test", echo_port, Transport::Tcp});
        assert(stream != nullptr);

        std::vector<uint8_t> big(2 * 1024 * 1024 + 137);
        for (size_t i = 0; i < big.size(); ++i) big[i] = uint8_t((i * 29 + 11) & 0xff);
        std::thread writer([&]() {
            write_stream_all(*stream, big.data(), big.size());
            stream->close_write();
        });
        std::vector<uint8_t> echoed(big.size());
        read_stream_exact(*stream, echoed.data(), echoed.size());
        writer.join();
        assert(echoed == big);
        stream.reset();

        // Unreachable TCP destination -> server sends TCPResponse status 0x01 -> dial throws cleanly.
        uint16_t closed_tcp_port = free_tcp_port(AF_INET);
        bool threw_on_closed = false;
        try {
            auto failed =
                verified_land(Destination{"127.0.0.1", closed_tcp_port, Transport::Tcp});
            assert(failed == nullptr);
        } catch (const OpenError&) {
            threw_on_closed = true;
        }
        assert(threw_on_closed);

        // TLS hostname mismatch with insecure=false must fail cleanly.
        auto mismatch_land = make_hy2_landing(Hy2LandingConfig{
            "127.0.0.1",
            hy2_port,
            "hy2-secret",
            "wrong-hostname.invalid",
            /*insecure=*/false,
            cert,
            "",
            nullptr,
        });
        bool threw_on_mismatch = false;
        try {
            (void)mismatch_land(Destination{"hy2-echo.test", echo_port, Transport::Tcp});
        } catch (const OpenError&) {
            threw_on_mismatch = true;
        }
        assert(threw_on_mismatch);
    }

    // 3. Multiple concurrent TCP streams multiplexed over one make_hy2_landing session.
    {
        auto mux_land = make_hy2_landing(Hy2LandingConfig{
            "127.0.0.1",
            hy2_port,
            "hy2-secret",
            "localhost",
            /*insecure=*/true,
            "",
            "",
            nullptr,
        });

        std::vector<std::thread> workers;
        for (int t = 0; t < 8; ++t) {
            workers.emplace_back([&, t]() {
                auto s = mux_land(Destination{"hy2-echo.test", echo_port, Transport::Tcp});
                assert(s != nullptr);
                std::vector<uint8_t> payload(8192);
                for (size_t i = 0; i < payload.size(); ++i) {
                    payload[i] = uint8_t((i * 19 + size_t(t) * 37) & 0xff);
                }
                write_stream_all(*s, payload.data(), payload.size());
                std::vector<uint8_t> got(payload.size());
                read_stream_exact(*s, got.data(), got.size());
                assert(got == payload);
            });
        }
        for (auto& w : workers) w.join();
    }

    // 4. Hy2Inbound <-> make_hy2_landing UDP (small unfragmented + 5000 B multi-fragment).
    {
        auto udp_land = make_hy2_landing(Hy2LandingConfig{
            "127.0.0.1",
            hy2_port,
            "hy2-secret",
            "localhost",
            /*insecure=*/true,
            "",
            "",
            nullptr,
        });
        auto udp_stream = udp_land(Destination{"127.0.0.1", udp_echo_port, Transport::Udp});
        assert(udp_stream != nullptr);

        for (size_t dgram_len : {size_t(64), size_t(512), size_t(5000)}) {
            std::vector<uint8_t> dgram(dgram_len);
            for (size_t i = 0; i < dgram_len; ++i) {
                dgram[i] = uint8_t((i * 23 + dgram_len) & 0xff);
            }
            assert(udp_stream->write(dgram.data(), dgram.size()) == dgram.size());
            std::vector<uint8_t> buf(8192);
            size_t n = udp_stream->read(buf.data(), buf.size());
            assert(n == dgram.size());
            buf.resize(n);
            assert(buf == dgram);
        }
    }

    // 5. Salamander BLAKE2b-256 UDP obfuscation (TCP + UDP).
    {
        uint16_t obfs_port = free_udp_port(AF_INET);
        Hy2Inbound obfs_inbound("hy2-obfs", server_outbound, server_stats);
        obfs_inbound.set_obfs_password("salamander-shared-secret");
        assert(obfs_inbound.add_user({"obfs@example", "obfs-auth-pass"}));
        assert(obfs_inbound.listen("127.0.0.1", obfs_port, cert, key, true));

        auto obfs_land = make_hy2_landing(Hy2LandingConfig{
            "127.0.0.1",
            obfs_port,
            "obfs-auth-pass",
            "localhost",
            /*insecure=*/true,
            "",
            "salamander-shared-secret",
            nullptr,
        });

        // TCP over Salamander obfs.
        auto s = obfs_land(Destination{"hy2-echo.test", echo_port, Transport::Tcp});
        assert(s != nullptr);
        const std::string msg = "salamander-obfs-tcp-ok";
        write_stream_all(*s, reinterpret_cast<const uint8_t*>(msg.data()), msg.size());
        std::vector<uint8_t> got(msg.size());
        read_stream_exact(*s, got.data(), got.size());
        assert(std::string(got.begin(), got.end()) == msg);
        s.reset();

        // UDP over Salamander obfs (fragmented 3000-byte datagram).
        auto us = obfs_land(Destination{"127.0.0.1", udp_echo_port, Transport::Udp});
        assert(us != nullptr);
        std::vector<uint8_t> dgram(3000, 0xa5);
        assert(us->write(dgram.data(), dgram.size()) == dgram.size());
        std::vector<uint8_t> ubuf(4096);
        size_t un = us->read(ubuf.data(), ubuf.size());
        assert(un == dgram.size());
        ubuf.resize(un);
        assert(ubuf == dgram);
    }

    // 6. Outbound landing policy failover: [wrong_auth_hy2, valid_hy2].
    {
        Outbound client_outbound;
        client_outbound.add_landing_endpoint(
            {"wrong-hy2",
             make_hy2_landing(Hy2LandingConfig{
                 "127.0.0.1", hy2_port, "wrong-hy2-pass", "localhost", true, "", "", nullptr})});
        client_outbound.add_landing_endpoint(
            {"good-hy2",
             make_hy2_landing(Hy2LandingConfig{
                 "127.0.0.1", hy2_port, "hy2-secret", "localhost", true, "", "", nullptr})});
        client_outbound.add_landing_policy({"hy2-pool", {"wrong-hy2", "good-hy2"}});
        client_outbound.set_default_landing_policy("hy2-pool");

        auto user = std::make_shared<FailoverUserStream>("failover-hy2-payload");
        Handoff flow{"entry-node",
                     "u@test",
                     Destination{"hy2-echo.test", oneshot_echo_port, Transport::Tcp},
                     user};
        Stats client_stats;
        std::vector<Rule> no_rules;
        assert(client_outbound.dispatch(std::move(flow), no_rules, OutboundChoice::Landing,
                                        client_stats, std::nullopt));
        assert(user->connected());
        assert(user->received() == "failover-hy2-payload");
    }

    // 7. Two simultaneous Hy2Inbound nodes in one process (independent users & SSL_CTX).
    {
        uint16_t port_a = free_udp_port(AF_INET);
        uint16_t port_b = free_udp_port(AF_INET);
        Hy2Inbound node_a("hy2-node-a", server_outbound, server_stats);
        Hy2Inbound node_b("hy2-node-b", server_outbound, server_stats);
        assert(node_a.add_user({"a@example", "pass-only-on-a"}));
        assert(node_b.add_user({"b@example", "pass-only-on-b"}));
        assert(node_a.listen("127.0.0.1", port_a, cert, key, true));
        assert(node_b.listen("127.0.0.1", port_b, cert, key, true));

        auto land_a = make_hy2_landing(Hy2LandingConfig{
            "127.0.0.1", port_a, "pass-only-on-a", "localhost", true, "", "", nullptr});
        auto land_b = make_hy2_landing(Hy2LandingConfig{
            "127.0.0.1", port_b, "pass-only-on-b", "localhost", true, "", "", nullptr});
        auto cross_ab = make_hy2_landing(Hy2LandingConfig{
            "127.0.0.1", port_a, "pass-only-on-b", "localhost", true, "", "", nullptr});

        // Cross credentials rejected cleanly.
        bool cross_rejected = false;
        try {
            (void)cross_ab(Destination{"hy2-echo.test", echo_port, Transport::Tcp});
        } catch (const OpenError&) {
            cross_rejected = true;
        }
        assert(cross_rejected);

        // Concurrent traffic to both nodes simultaneously.
        std::thread ta([&]() {
            auto sa = land_a(Destination{"hy2-echo.test", echo_port, Transport::Tcp});
            assert(sa != nullptr);
            const std::string ma = "hello-from-node-a";
            write_stream_all(*sa, reinterpret_cast<const uint8_t*>(ma.data()), ma.size());
            std::vector<uint8_t> ga(ma.size());
            read_stream_exact(*sa, ga.data(), ga.size());
            assert(std::string(ga.begin(), ga.end()) == ma);
        });
        std::thread tb([&]() {
            auto sb = land_b(Destination{"hy2-echo.test", echo_port, Transport::Tcp});
            assert(sb != nullptr);
            const std::string mb = "hello-from-node-b";
            write_stream_all(*sb, reinterpret_cast<const uint8_t*>(mb.data()), mb.size());
            std::vector<uint8_t> gb(mb.size());
            read_stream_exact(*sb, gb.data(), gb.size());
            assert(std::string(gb.begin(), gb.end()) == mb);
        });
        ta.join();
        tb.join();
    }

    // 8. IPv6 (::1) Hy2Inbound <-> make_hy2_landing (when IPv6 loopback is available).
    if (uint16_t v6_port = free_udp_port(AF_INET6); v6_port != 0) {
        Hy2Inbound v6_inbound("hy2-v6", server_outbound, server_stats);
        assert(v6_inbound.add_user({"v6@example", "hy2-v6-secret"}));
        if (v6_inbound.listen("::1", v6_port, cert, key, true)) {
            auto v6_land = make_hy2_landing(Hy2LandingConfig{
                "::1", v6_port, "hy2-v6-secret", "localhost", false, cert, "", nullptr});
            auto s = v6_land(Destination{"hy2-echo.test", echo_port, Transport::Tcp});
            assert(s != nullptr);
            const std::string msg = "ipv6-hy2-ok";
            write_stream_all(*s, reinterpret_cast<const uint8_t*>(msg.data()), msg.size());
            std::vector<uint8_t> got(msg.size());
            read_stream_exact(*s, got.data(), got.size());
            assert(std::string(got.begin(), got.end()) == msg);
        }
    }

    // 9. P0 + P1 regressions: on_dg_write tiny-sz preservation, Salamander -8B MTU, rx_pipe backpressure.
    {
        // 9a. on_dg_write with tiny `sz` preserves `dg_pending` queue (never wipes it).
        std::deque<hy2_internal::PendingOutDatagram> pending;
        hy2_internal::ActiveDatagram active;
        uint16_t pid = 1;
        pending.push_back({1, "127.0.0.1:53", std::vector<uint8_t>(600, 0x11)});
        pending.push_back({1, "127.0.0.1:53", std::vector<uint8_t>(100, 0x22)});
        pending.push_back({2, "127.0.0.1:5353", std::vector<uint8_t>(200, 0x33)});

        uint8_t out_buf[1200]{};
        assert(hy2_internal::hy2_write_next_datagram(nullptr, out_buf, /*sz=*/12, pending,
                                                     active, pid) == -1);
        assert(pending.size() == 3);
        assert(active.empty());

        // Once a full-MTU packet budget is available, all 3 datagrams emit cleanly.
        int emitted = 0;
        while (!pending.empty() || !active.empty()) {
            ssize_t w = hy2_internal::hy2_write_next_datagram(nullptr, out_buf, /*sz=*/1100,
                                                              pending, active, pid);
            assert(w > 0);
            ++emitted;
        }
        assert(emitted == 3);

        // An individually unsendable datagram (> 65527B) is dropped without wiping following packets.
        pending.push_back({1, "127.0.0.1:53", std::vector<uint8_t>(70000, 0xFF)});
        pending.push_back({1, "127.0.0.1:53", std::vector<uint8_t>(64, 0x44)});
        ssize_t w = hy2_internal::hy2_write_next_datagram(nullptr, out_buf, /*sz=*/1100, pending,
                                                          active, pid);
        assert(w > 64);
        assert(pending.empty() && active.empty());

        // Clearing the queue cannot invalidate a partially emitted packet.
        pending.push_back({7, "127.0.0.1:53", std::vector<uint8_t>(5000, 0x5a)});
        pending.push_back({8, "127.0.0.1:53", std::vector<uint8_t>(20, 0x42)});
        auto emit = [&](size_t budget) {
            return hy2_internal::hy2_write_next_datagram(nullptr, out_buf, budget,
                                                         pending, active, pid);
        };
        assert(emit(1100) == 1100 && out_buf[6] == 0);
        pending.clear();
        assert(emit(1) == -1);
        assert(emit(1100) == 1100 && out_buf[6] == 1 && out_buf[1099] == 0x5a);
        active = {};  // Disconnect while a packet still has three fragments.
        assert(emit(1100) == -1);
        assert(active.packet.payload.empty());

        // 9b. Salamander -8B PLPMTU adjustment (IPv6 min MTU 1280B, Ethernet 1500B).
        struct lsquic_engine_settings s_v6{};
        lsquic_engine_init_settings(&s_v6, LSENG_HTTP_SERVER);
        hy2_internal::apply_hy2_plpmtu_settings(s_v6, AF_INET6, true);
        assert(s_v6.es_base_plpmtu == 1224);
        assert(s_v6.es_max_plpmtu == 1444);

        struct lsquic_engine_settings s_v4{};
        lsquic_engine_init_settings(&s_v4, LSENG_HTTP);
        hy2_internal::apply_hy2_plpmtu_settings(s_v4, AF_INET, true);
        assert(s_v4.es_base_plpmtu == 1200);
        assert(s_v4.es_max_plpmtu == 1464);

        struct lsquic_engine_settings s_off{};
        lsquic_engine_init_settings(&s_off, LSENG_HTTP);
        hy2_internal::apply_hy2_plpmtu_settings(s_off, AF_INET6, false);
        assert(s_off.es_base_plpmtu == 0);
        assert(s_off.es_max_plpmtu == 0);

        // 9b2. User-space BBRv3 + loss-mode settings validation via lsquic_engine_check_settings.
        {
            char errbuf[256]{};
            struct lsquic_engine_settings s_bbr3{};
            lsquic_engine_init_settings(&s_bbr3, LSENG_HTTP_SERVER);
            hy2_internal::apply_hy2_congestion_settings(s_bbr3, Hy2Congestion::Bbr3,
                                                        Hy2LossMode::Medium);
            assert(s_bbr3.es_cc_algo == LSQUIC_CC_BBR3);
            assert(s_bbr3.es_bbr3_loss_mode == LSQUIC_BBR3_LOSS_MEDIUM);
            assert(s_bbr3.es_pace_packets == 1);
            assert(lsquic_engine_check_settings(&s_bbr3, LSENG_HTTP_SERVER, errbuf,
                                                sizeof(errbuf)) == 0);

            struct lsquic_engine_settings s_high{};
            lsquic_engine_init_settings(&s_high, LSENG_HTTP);
            hy2_internal::apply_hy2_congestion_settings(s_high, Hy2Congestion::Bbr3,
                                                        Hy2LossMode::High);
            assert(s_high.es_cc_algo == LSQUIC_CC_BBR3);
            assert(s_high.es_bbr3_loss_mode == LSQUIC_BBR3_LOSS_HIGH);
            assert(lsquic_engine_check_settings(&s_high, LSENG_HTTP, errbuf, sizeof(errbuf)) == 0);

            struct lsquic_engine_settings s_bbr1{};
            lsquic_engine_init_settings(&s_bbr1, LSENG_HTTP);
            hy2_internal::apply_hy2_congestion_settings(s_bbr1, Hy2Congestion::Bbr,
                                                        Hy2LossMode::Regular);
            assert(s_bbr1.es_cc_algo == LSQUIC_CC_BBR);
            assert(s_bbr1.es_bbr3_loss_mode == LSQUIC_BBR3_LOSS_REGULAR);
            assert(lsquic_engine_check_settings(&s_bbr1, LSENG_HTTP, errbuf, sizeof(errbuf)) == 0);
        }

        // 9c. rx_pipe QUIC flow-control backpressure pause & resume across 1.5 MiB transfer.
        auto bp_land = make_hy2_landing(Hy2LandingConfig{
            "127.0.0.1", hy2_port, "hy2-secret", "localhost", true, "", "", nullptr});
        auto bp_stream = bp_land(Destination{"hy2-echo.test", echo_port, Transport::Tcp});
        assert(bp_stream != nullptr);

        std::vector<uint8_t> big(1536 * 1024 + 173);
        for (size_t i = 0; i < big.size(); ++i) {
            big[i] = static_cast<uint8_t>((i * 29 + 11) & 0xFF);
        }
        std::thread writer([&]() {
            write_stream_all(*bp_stream, big.data(), big.size());
            bp_stream->close_write();
        });
        // Pause reader so rx_pipe crosses kMaxStreamBacklog (256 KiB) and triggers wantread(0),
        // then drain and verify wantread(1) resumes cleanly with zero data loss.
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
        std::vector<uint8_t> got(big.size());
        // Use non-aligned reads so a partial final frame must survive a pause.
        for (size_t offset = 0; offset < got.size();) {
            const size_t n = bp_stream->read(got.data() + offset,
                                             std::min<size_t>(4093, got.size() - offset));
            assert(n > 0);
            offset += n;
        }
        uint8_t extra;
        assert(bp_stream->read(&extra, 1) == 0);
        writer.join();
        assert(got == big);
    }

    // 10. Engine-integrated native TCP/UDP adoption, backpressure, sniffing,
    //     2-hop landing fallback chain, user revocation, and zero FD leak checks.
    {
        // 10a. Protocol sniffing (`NodeRoute{.sniff = true}` -> PrebufferedStream
        //      `initial_uplink` preservation into adopted native TCP socket + Stats).
        Stats sniff_stats;
        Outbound sniff_outbound;
        {
            DnsConfig dns_cfg;
            dns_cfg.hosts["hy2-echo.test"] = {"127.0.0.1"};
            sniff_outbound.set_dns(std::make_shared<DnsResolver>(dns_cfg));
            NodeRoute nr;
            nr.sniff = true;
            sniff_outbound.set_node_route("hy2-sniff-node", std::move(nr));
        }
        uint16_t sniff_hy2_port = free_udp_port(AF_INET);
        Hy2Inbound sniff_inbound("hy2-sniff-node", sniff_outbound, sniff_stats);
        assert(sniff_inbound.add_user({"sniff@example", "sniff-pass"}));
        assert(sniff_inbound.listen("127.0.0.1", sniff_hy2_port, cert, key, true));

        auto sniff_land = make_hy2_landing(Hy2LandingConfig{
            "127.0.0.1", sniff_hy2_port, "sniff-pass", "localhost", true, "", "", nullptr});
        auto ss = sniff_land(Destination{"127.0.0.1", echo_port, Transport::Tcp});
        assert(ss != nullptr);

        std::string http_hdr = "POST /upload HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n";
        std::vector<uint8_t> sniff_payload(512 * 1024 + 77);
        std::memcpy(sniff_payload.data(), http_hdr.data(), http_hdr.size());
        for (size_t i = http_hdr.size(); i < sniff_payload.size(); ++i) {
            sniff_payload[i] = static_cast<uint8_t>((i * 31 + 7) & 0xFF);
        }
        std::thread sw([&]() {
            write_stream_all(*ss, sniff_payload.data(), sniff_payload.size());
            ss->close_write();
        });
        std::vector<uint8_t> sniff_echoed(sniff_payload.size());
        read_stream_exact(*ss, sniff_echoed.data(), sniff_echoed.size());
        sw.join();
        assert(sniff_echoed == sniff_payload);
        ss.reset();

        auto snap = sniff_stats.snapshot();
        assert(snap["user>>>sniff@example>>>traffic>>>uplink"] == sniff_payload.size());
        assert(snap["user>>>sniff@example>>>traffic>>>downlink"] == sniff_payload.size());

        // 10b. Slow-target TCP uplink backpressure (`uplink_ring` + `kEvWrite` +
        //      `quic_rx_paused`), half-close (`SHUT_WR`), and downlink flow-control
        //      budget pause/resume (`hy2_lsquic_stream_write_avail == 0`).
        int slow_lfd = ::socket(AF_INET, SOCK_STREAM, 0);
        assert(slow_lfd >= 0);
        {
            int yes = 1;
            ::setsockopt(slow_lfd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
            int small_buf = 16384;
            ::setsockopt(slow_lfd, SOL_SOCKET, SO_RCVBUF, &small_buf, sizeof(small_buf));
            sockaddr_in sa{};
            sa.sin_family = AF_INET;
            sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            sa.sin_port = 0;
            assert(::bind(slow_lfd, reinterpret_cast<sockaddr*>(&sa), sizeof(sa)) == 0);
            assert(::listen(slow_lfd, 4) == 0);
        }
        sockaddr_in slow_bound{};
        socklen_t slow_blen = sizeof(slow_bound);
        assert(::getsockname(slow_lfd, reinterpret_cast<sockaddr*>(&slow_bound), &slow_blen) == 0);
        const uint16_t slow_tcp_port = ntohs(slow_bound.sin_port);

        constexpr size_t kSlowBytes = 1536 * 1024 + 91;
        std::vector<uint8_t> expected_up(kSlowBytes);
        std::vector<uint8_t> expected_down(kSlowBytes);
        for (size_t i = 0; i < kSlowBytes; ++i) {
            expected_up[i] = static_cast<uint8_t>((i * 13 + 5) & 0xFF);
            expected_down[i] = static_cast<uint8_t>((i * 41 + 19) & 0xFF);
        }
        std::vector<uint8_t> server_got_up;
        std::thread slow_origin([slow_lfd, &expected_down, &server_got_up]() {
            int cfd = ::accept(slow_lfd, nullptr, nullptr);
            assert(cfd >= 0);
            int small_buf = 16384;
            ::setsockopt(cfd, SOL_SOCKET, SO_RCVBUF, &small_buf, sizeof(small_buf));

            // Blast downlink concurrently while delaying uplink reads by 100 ms!
            std::thread down_sender([cfd, &expected_down]() {
                size_t off = 0;
                while (off < expected_down.size()) {
                    ssize_t w = ::send(cfd, expected_down.data() + off,
                                       std::min<size_t>(65536, expected_down.size() - off), 0);
                    if (w <= 0) break;
                    off += static_cast<size_t>(w);
                }
                ::shutdown(cfd, SHUT_WR);
            });

            std::this_thread::sleep_for(std::chrono::milliseconds(100));
            uint8_t rbuf[16384];
            for (;;) {
                ssize_t r = ::recv(cfd, rbuf, sizeof(rbuf), 0);
                if (r <= 0) break;
                server_got_up.insert(server_got_up.end(), rbuf, rbuf + r);
            }
            down_sender.join();
            ::close(cfd);
            ::close(slow_lfd);
        });

        auto slow_land = make_hy2_landing(Hy2LandingConfig{
            "127.0.0.1", hy2_port, "hy2-secret", "localhost", true, "", "", nullptr});
        auto slow_s = slow_land(Destination{"127.0.0.1", slow_tcp_port, Transport::Tcp});
        assert(slow_s != nullptr);
        std::thread slow_up_writer([&]() {
            write_stream_all(*slow_s, expected_up.data(), expected_up.size());
            slow_s->close_write();
        });
        // Delay client downlink reading so server hits `hy2_lsquic_stream_write_avail == 0`.
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
        std::vector<uint8_t> client_got_down(kSlowBytes);
        read_stream_exact(*slow_s, client_got_down.data(), client_got_down.size());
        uint8_t eof_b = 0;
        assert(slow_s->read(&eof_b, 1) == 0);
        slow_up_writer.join();
        slow_origin.join();
        assert(server_got_up == expected_up);
        assert(client_got_down == expected_down);
        slow_s.reset();

        // 10b2. Regression: target sends immediate short reply + `SHUT_WR`
        //       (`downlink_eof` -> `lsquic_stream_shutdown(s, 1)`) while client
        //       finishes writing 700 KiB + QUIC FIN (`uplink_eof`) before target
        //       begins draining its small `SO_RCVBUF`. `on_close` must NOT fire
        //       until every buffered byte in `uplink_ring` has flushed to `cfd`.
        {
            int half_lfd = ::socket(AF_INET, SOCK_STREAM, 0);
            assert(half_lfd >= 0);
            int yes = 1;
            ::setsockopt(half_lfd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
            int tiny_buf = 4096;
            ::setsockopt(half_lfd, SOL_SOCKET, SO_RCVBUF, &tiny_buf, sizeof(tiny_buf));
            sockaddr_in sa{};
            sa.sin_family = AF_INET;
            sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            sa.sin_port = 0;
            assert(::bind(half_lfd, reinterpret_cast<sockaddr*>(&sa), sizeof(sa)) == 0);
            assert(::listen(half_lfd, 4) == 0);
            sockaddr_in half_bound{};
            socklen_t half_blen = sizeof(half_bound);
            assert(::getsockname(half_lfd, reinterpret_cast<sockaddr*>(&half_bound),
                                 &half_blen) == 0);
            const uint16_t half_port = ntohs(half_bound.sin_port);

            constexpr size_t kUpBytes = 700 * 1024 + 53;
            std::vector<uint8_t> exp_up2(kUpBytes);
            for (size_t i = 0; i < kUpBytes; ++i) {
                exp_up2[i] = static_cast<uint8_t>((i * 19 + 3) & 0xFF);
            }
            const std::string exp_down2 = "short-downlink-reply-then-fin";
            std::vector<uint8_t> got_up2;
            std::atomic<bool> client_done{false};

            std::thread half_origin([half_lfd, tiny_buf, &exp_down2, &got_up2, &client_done]() {
                int cfd = ::accept(half_lfd, nullptr, nullptr);
                assert(cfd >= 0);
                ::setsockopt(cfd, SOL_SOCKET, SO_RCVBUF, &tiny_buf, sizeof(tiny_buf));

                assert(::send(cfd, exp_down2.data(), exp_down2.size(), 0) ==
                       static_cast<ssize_t>(exp_down2.size()));
                ::shutdown(cfd, SHUT_WR);

                while (!client_done.load(std::memory_order_acquire)) {
                    std::this_thread::sleep_for(std::chrono::milliseconds(5));
                }
                std::this_thread::sleep_for(std::chrono::milliseconds(30));

                uint8_t rbuf[16384];
                for (;;) {
                    ssize_t r = ::recv(cfd, rbuf, sizeof(rbuf), 0);
                    if (r <= 0) break;
                    got_up2.insert(got_up2.end(), rbuf, rbuf + r);
                }
                ::close(cfd);
                ::close(half_lfd);
            });

            auto hs = slow_land(Destination{"127.0.0.1", half_port, Transport::Tcp});
            assert(hs != nullptr);
            write_stream_all(*hs, exp_up2.data(), exp_up2.size());
            hs->close_write();

            std::vector<uint8_t> got_down2(exp_down2.size());
            read_stream_exact(*hs, got_down2.data(), got_down2.size());
            assert(std::string(got_down2.begin(), got_down2.end()) == exp_down2);
            uint8_t eof2 = 0;
            assert(hs->read(&eof2, 1) == 0);
            client_done.store(true, std::memory_order_release);

            half_origin.join();
            assert(got_up2 == exp_up2);
        }

        // 10c. Native adopted UDP: >2 targets on one session/connection (exercising
        //      2-way MRU eviction + FlatHashMap fallback), 0-byte datagram, and
        //      32000-byte jumbo UDP reply (exercising 2-iovec `recvmsg` spill buffer).
        uint16_t udp_ports[4] = {
            udp_echo_port,
            start_udp_echo(),
            start_udp_echo(),
            start_udp_echo(),
        };
        std::vector<std::shared_ptr<InboundStream>> udp_streams;
        for (int i = 0; i < 4; ++i) {
            auto us = slow_land(Destination{"127.0.0.1", udp_ports[i], Transport::Udp});
            assert(us != nullptr);
            udp_streams.push_back(std::move(us));
        }
        // Round-robin across all 4 UDP targets to churn the 2-way MRU cache.
        for (int round = 0; round < 3; ++round) {
            for (int i = 0; i < 4; ++i) {
                std::vector<uint8_t> pkt(256 + size_t(i * 73), uint8_t(0x30 + round * 4 + i));
                assert(udp_streams[i]->write(pkt.data(), pkt.size()) == pkt.size());
                std::vector<uint8_t> rbuf(1024);
                size_t rn = udp_streams[i]->read(rbuf.data(), rbuf.size());
                assert(rn == pkt.size());
                rbuf.resize(rn);
                assert(rbuf == pkt);
            }
        }
        // 0-byte UDP datagram + 8192-byte jumbo UDP datagram (exceeding 2048 B
        // inline slab to exercise the 2-iovec `recvmsg` spill buffer within macOS
        // `net.inet.udp.maxdgram = 9216`), plus oversize `EMSGSIZE` survival check:
        {
            uint8_t dummy = 0;
            assert(udp_streams[0]->write(&dummy, 0) == 0);
            assert(udp_streams[0]->read(&dummy, 1) == 0);

            std::vector<uint8_t> jumbo(8192);
            for (size_t i = 0; i < jumbo.size(); ++i) {
                jumbo[i] = static_cast<uint8_t>((i * 53 + 17) & 0xFF);
            }
            assert(udp_streams[0]->write(jumbo.data(), jumbo.size()) == jumbo.size());
            std::vector<uint8_t> jgot(65535);
            size_t jn = udp_streams[0]->read(jgot.data(), jgot.size());
            assert(jn == jumbo.size());
            jgot.resize(jn);
            assert(jgot == jumbo);

            // Oversize datagram (> 9216 B on macOS) may be dropped with EMSGSIZE
            // by the host kernel, and must NOT kill the UDP association:
            std::vector<uint8_t> oversize(32000, 0xCC);
            assert(udp_streams[0]->write(oversize.data(), oversize.size()) == oversize.size());
            std::vector<uint8_t> probe(333, 0x7A);
            assert(udp_streams[0]->write(probe.data(), probe.size()) == probe.size());
            jgot.resize(65535);
            for (;;) {
                size_t pn = udp_streams[0]->read(jgot.data(), jgot.size());
                if (pn == oversize.size()) {
                    assert(std::memcmp(jgot.data(), oversize.data(), oversize.size()) == 0);
                    continue;  // Linux (maxdgram >= 65507) echoes it!
                }
                assert(pn == probe.size());
                assert(std::memcmp(jgot.data(), probe.data(), probe.size()) == 0);
                break;
            }
        }
        udp_streams.clear();

        // 10d. Two-hop Hysteria 2 chain (`client -> Hy2Inbound #1 [Landing exit] ->
        //      Hy2Inbound #2 [Native exit] -> echo`), testing non-adopted fallback
        //      TCP (`QuicTcpBridge`) and UDP (`FallbackUdpReplyCmd`) end-to-end!
        Stats hop1_stats;
        Outbound hop1_outbound;
        hop1_outbound.add_landing_endpoint(
            {"hop2-hy2",
             make_hy2_landing(Hy2LandingConfig{
                 "127.0.0.1", hy2_port, "hy2-secret", "localhost", true, "", "", nullptr})});
        hop1_outbound.add_landing_policy({"hop2-policy", {"hop2-hy2"}});
        hop1_outbound.set_default_landing_policy("hop2-policy");
        {
            NodeRoute nr;
            nr.default_choice = OutboundChoice::Landing;
            hop1_outbound.set_node_route("hy2-hop1", std::move(nr));
        }
        uint16_t hop1_port = free_udp_port(AF_INET);
        Hy2Inbound hop1_inbound("hy2-hop1", hop1_outbound, hop1_stats);
        assert(hop1_inbound.add_user({"chain@example", "hop1-secret"}));
        assert(hop1_inbound.listen("127.0.0.1", hop1_port, cert, key, true));

        auto chain_client = make_hy2_landing(Hy2LandingConfig{
            "127.0.0.1", hop1_port, "hop1-secret", "localhost", true, "", "", nullptr});
        // Chained TCP (512 KiB):
        {
            auto cs = chain_client(Destination{"hy2-echo.test", echo_port, Transport::Tcp});
            assert(cs != nullptr);
            std::vector<uint8_t> cdata(512 * 1024 + 19, 0x6D);
            std::thread cw([&]() {
                write_stream_all(*cs, cdata.data(), cdata.size());
                cs->close_write();
            });
            std::vector<uint8_t> cgot(cdata.size());
            read_stream_exact(*cs, cgot.data(), cgot.size());
            cw.join();
            assert(cgot == cdata);
        }
        // Chained UDP (128 B + 4200 B fragmented):
        {
            auto cu = chain_client(Destination{"127.0.0.1", udp_echo_port, Transport::Udp});
            assert(cu != nullptr);
            for (size_t sz : {size_t(128), size_t(4200)}) {
                std::vector<uint8_t> ud(sz, uint8_t(sz & 0xFF));
                assert(cu->write(ud.data(), ud.size()) == ud.size());
                std::vector<uint8_t> ugot(8192);
                size_t un = cu->read(ugot.data(), ugot.size());
                assert(un == ud.size());
                ugot.resize(un);
                assert(ugot == ud);
            }
        }

        // 10e. Dynamic user revocation (`remove_user`) + zero file-descriptor leak check.
        const int fds_before = count_open_fds();
        {
            Stats scoped_stats;
            Outbound scoped_outbound;
            uint16_t scoped_port = free_udp_port(AF_INET);
            Hy2Inbound scoped_in("hy2-fd-check", scoped_outbound, scoped_stats);
            assert(scoped_in.add_user({"keep@example", "keep-pass"}));
            assert(scoped_in.add_user({"temp@example", "temp-pass"}));
            assert(scoped_in.listen("127.0.0.1", scoped_port, cert, key, true));

            auto temp_land = make_hy2_landing(Hy2LandingConfig{
                "127.0.0.1", scoped_port, "temp-pass", "localhost", true, "", "", nullptr});
            {
                auto ts = temp_land(Destination{"127.0.0.1", echo_port, Transport::Tcp});
                assert(ts != nullptr);
            }
            // Revoke `temp@example`: subsequent stream attempt on the EXISTING
            // authenticated session AND new sessions must fail cleanly!
            assert(scoped_in.remove_user("temp@example"));
            bool revoked_failed = false;
            try {
                (void)temp_land(Destination{"127.0.0.1", echo_port, Transport::Tcp});
            } catch (const OpenError&) {
                revoked_failed = true;
            }
            assert(revoked_failed);

            auto keep_land = make_hy2_landing(Hy2LandingConfig{
                "127.0.0.1", scoped_port, "keep-pass", "localhost", true, "", "", nullptr});
            for (int k = 0; k < 16; ++k) {
                auto ks = keep_land(Destination{"127.0.0.1", echo_port, Transport::Tcp});
                assert(ks != nullptr);
                const uint8_t b = uint8_t(k);
                assert(ks->write(&b, 1) == 1);
                uint8_t r = 0;
                assert(ks->read(&r, 1) == 1 && r == b);
            }
            for (int k = 0; k < 8; ++k) {
                auto ku = keep_land(Destination{"127.0.0.1", udp_echo_port, Transport::Udp});
                assert(ku != nullptr);
                const uint8_t b = uint8_t(0x80 + k);
                assert(ku->write(&b, 1) == 1);
                uint8_t r = 0;
                assert(ku->read(&r, 1) == 1 && r == b);
            }
        }
        // Allow detached echo accept handlers to close their accepted sockets.
        std::this_thread::sleep_for(std::chrono::milliseconds(80));
        const int fds_after = count_open_fds();
        assert(fds_after == fds_before);
    }

    // 11. Review hardening regressions:
    //     11a. Pre-auth QPACK `hsi_prepare` safety across >16 KiB cumulative
    //          multi-header blocks and >16 KiB mid-header (`hdr != nullptr`) growth.
    //     11b. 1-byte `[0x44]` split QUIC STREAM frames and RFC 9114 HTTP/3 GREASE
    //          frames (`0x1f * N + 0x21` for `N >= 1`, including `[0x44, 0x20]`).
    //     11c. `make_hy2_landing` read-half `20 MiB` `cfcw` reclamation, TCP & UDP
    //          `stream->abort()` immediate blocked-reader wakeup, and >5s active UDP
    //          session survival.
    //     11d. `Hy2ClientPool` HTTP/3 `GOAWAY` and dead-connection eviction.
    {
        // 11a-1. Multi-header QPACK block > 16 KiB cumulative (10 x 3.5 KiB = 35 KiB)
        //        plus an 18 KiB mid-header growth at `decode_off > 35 KiB` before
        //        `hysteria-auth` (> 53 KiB total decoded header bytes).
        {
            std::vector<std::pair<std::string, std::string>> big_multi = {
                {":method", "POST"},
                {":scheme", "https"},
                {":authority", "hysteria"},
                {":path", "/auth"},
            };
            for (int i = 0; i < 10; ++i) {
                std::string val(3500, '\0');
                for (size_t j = 0; j < val.size(); ++j) {
                    val[j] = static_cast<char>('A' + ((j * 7 + size_t(i)) % 26));
                }
                big_multi.emplace_back("x-pad-" + std::to_string(i), std::move(val));
            }
            // Compressible 18 KiB value at `decode_off > 35 KiB` exercises Huffman
            // `header_out_grow_buf` (`hdr != nullptr`) when `name_offset > 16384`.
            big_multi.emplace_back("user-agent", std::string(18000, 'a'));
            big_multi.emplace_back("hysteria-auth", "hy2-secret");
            big_multi.emplace_back("hysteria-cc-rx", "0");

            std::map<std::string, std::string> hdrs;
            assert(probe_custom_headers(hy2_port, std::move(big_multi), hdrs));
            assert(hdrs[":status"] == "233");
            assert(hdrs["hysteria-udp"] == "true");
        }

        // 11a-2. Single >22 KiB non-compressible header at `decode_off == 0` with
        //        1-byte literal name (`LFONR`) + 20 KiB static-nameref header (`LFINR`),
        //        exercising plain `guarantee_out_bytes` (`hdr != nullptr`) across
        //        16 KiB -> 32 KiB -> 65535 B without `val_offset - name_offset` underflow.
        {
            std::string high_entropy(22000, '\0');
            for (size_t i = 0; i < high_entropy.size(); ++i) {
                high_entropy[i] = static_cast<char>(0x21 + ((i * 73 + 19) % 90));
            }
            std::vector<std::pair<std::string, std::string>> single_grow = {
                {":method", "POST"},
                {":scheme", "https"},
                {":authority", "hysteria"},
                {":path", "/auth"},
                {"x", std::move(high_entropy)},
                {"referer", std::string(20000, 'z')},
                {"hysteria-auth", "hy2-secret"},
                {"hysteria-cc-rx", "0"},
            };
            std::map<std::string, std::string> hdrs;
            assert(probe_custom_headers(hy2_port, std::move(single_grow), hdrs));
            assert(hdrs[":status"] == "233");

            // Cumulative >64 KiB header block (> LSXPACK_MAX_STRLEN) is rejected
            // cleanly by `hsi_prepare` without wrapping `uint16_t` offsets or
            // disrupting subsequent connections.
            std::vector<std::pair<std::string, std::string>> over_64k = {
                {":method", "POST"},
                {":scheme", "https"},
                {":authority", "hysteria"},
                {":path", "/auth"},
            };
            for (int i = 0; i < 18; ++i) {
                std::string val(4000, '\0');
                for (size_t j = 0; j < val.size(); ++j) {
                    val[j] = static_cast<char>(0x21 + ((j * 31 + size_t(i)) % 90));
                }
                over_64k.emplace_back("x-over-" + std::to_string(i), std::move(val));
            }
            over_64k.emplace_back("hysteria-auth", "hy2-secret");
            over_64k.emplace_back("hysteria-cc-rx", "0");
            std::map<std::string, std::string> rejected_hdrs;
            assert(!probe_custom_headers(hy2_port, std::move(over_64k), rejected_hdrs));
        }

        // 11b. 1-byte `[0x44]` split QUIC STREAM frames and RFC 9114 HTTP/3 GREASE
        //      frames (`0x1f * N + 0x21` for `N >= 1`) on `/auth`, raw TCP (`0x401`),
        //      and masquerade (`404`) streams.
        {
            SplitWireClientCtx sctx;
            sctx.ssl_ctx = SSL_CTX_new(TLS_client_method());
            SSL_CTX_set_verify(sctx.ssl_ctx, SSL_VERIFY_NONE, nullptr);
            SSL_CTX_set_alpn_protos(
                sctx.ssl_ctx, reinterpret_cast<const unsigned char*>("\x02h3"), 3);

            sctx.fd = ::socket(AF_INET, SOCK_DGRAM, 0);
            assert(sctx.fd >= 0);
            sctx.server.sin_family = AF_INET;
            sctx.server.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            sctx.server.sin_port = htons(hy2_port);

            struct lsquic_engine_settings settings{};
            lsquic_engine_init_settings(&settings, LSENG_HTTP);
            settings.es_datagrams = 1;

            static const struct lsquic_hset_if hset_if = {
                probe_hsi_create, probe_hsi_prepare, probe_hsi_process,
                probe_hsi_discard, static_cast<lsquic_hsi_flag>(0),
            };
            static struct lsquic_stream_if sif{};
            sif.on_new_conn = split_cli_on_new_conn;
            sif.on_hsk_done = split_cli_on_hsk_done;
            sif.on_conn_closed = split_cli_on_conn_closed;
            sif.on_new_stream = split_cli_on_new_stream;
            sif.on_read = split_cli_on_read;
            sif.on_write = split_cli_on_write;
            sif.on_close = split_cli_on_close;

            struct lsquic_engine_api api{};
            api.ea_settings = &settings;
            api.ea_stream_if = &sif;
            api.ea_stream_if_ctx = &sctx;
            api.ea_packets_out = split_cli_send_packets;
            api.ea_packets_out_ctx = &sctx;
            api.ea_hsi_if = &hset_if;
            api.ea_hsi_ctx = &sctx;
            api.ea_get_ssl_ctx = split_cli_get_ssl_ctx;

            sctx.engine = lsquic_engine_new(LSENG_HTTP, &api);
            assert(sctx.engine != nullptr);

            sockaddr_in local{};
            local.sin_family = AF_INET;
            local.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            local.sin_port = 0;
            lsquic_engine_connect(
                sctx.engine, LSQVER_I001, reinterpret_cast<sockaddr*>(&local),
                reinterpret_cast<sockaddr*>(&sctx.server), &sctx,
                reinterpret_cast<lsquic_conn_ctx_t*>(&sctx), "localhost", 0,
                nullptr, 0, nullptr, 0);
            lsquic_engine_process_conns(sctx.engine);

            auto pump_split_cli = [&](int wait_ms) {
                uint8_t rbuf[65535];
                pollfd pfd{sctx.fd, POLLIN, 0};
                if (::poll(&pfd, 1, wait_ms) > 0) {
                    for (;;) {
                        sockaddr_in peer{};
                        socklen_t plen = sizeof(peer);
                        const ssize_t n = ::recvfrom(
                            sctx.fd, rbuf, sizeof(rbuf), MSG_DONTWAIT,
                            reinterpret_cast<sockaddr*>(&peer), &plen);
                        if (n <= 0) break;
                        lsquic_engine_packet_in(
                            sctx.engine, rbuf, static_cast<size_t>(n),
                            reinterpret_cast<sockaddr*>(&local),
                            reinterpret_cast<sockaddr*>(&peer), &sctx, 0);
                    }
                }
                lsquic_engine_process_conns(sctx.engine);
                if (lsquic_engine_has_unsent_packets(sctx.engine)) {
                    lsquic_engine_send_unsent_packets(sctx.engine);
                }
            };

            auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(6);
            while (!sctx.hsk_ok && !sctx.conn_closed &&
                   std::chrono::steady_clock::now() < deadline) {
                pump_split_cli(15);
            }
            assert(sctx.hsk_ok && sctx.conn != nullptr);

            auto run_split_job = [&](SplitStreamJob& job) {
                sctx.pending_jobs.push_back(&job);
                lsquic_conn_make_stream(sctx.conn);
                lsquic_engine_process_conns(sctx.engine);
                while (!job.phase1_sent && !sctx.conn_closed &&
                       std::chrono::steady_clock::now() < deadline) {
                    pump_split_cli(10);
                }
                assert(job.phase1_sent);
                // Let the server receive and process the partial 1-byte varint frame first.
                for (int i = 0; i < 3; ++i) pump_split_cli(10);
                job.phase2_allowed = true;
                if (job.stream) lsquic_stream_wantwrite(job.stream, 1);
                lsquic_engine_process_conns(sctx.engine);
                while (!job.eof && !sctx.conn_closed &&
                       std::chrono::steady_clock::now() < deadline) {
                    pump_split_cli(10);
                }
                assert(job.eof && !sctx.conn_closed);
            };

            // Stream 1: `/auth` preceded by GREASE frames N=33 (0x420 -> [0x44, 0x20],
            // split right after the leading `0x44` byte!), N=1 (0x40), N=100000 (4B),
            // and N=(1<<30) (8B), followed by HTTP/3 HEADERS (0x01).
            SplitStreamJob auth_job;
            auth_job.first_chunk_len = 1;  // Sends `[0x44]` alone in STREAM frame #1!
            const uint8_t gr33[] = {'g', 'r', '3', '3'};
            const uint8_t gr1[] = {'g', '1'};
            append_h3_frame(auth_job.tx_bytes, 0x1fULL * 33ULL + 0x21ULL,
                            gr33, sizeof(gr33));
            assert(auth_job.tx_bytes[0] == 0x44 && auth_job.tx_bytes[1] == 0x20);
            append_h3_frame(auth_job.tx_bytes, 0x1fULL * 1ULL + 0x21ULL,
                            gr1, sizeof(gr1));
            append_h3_frame(auth_job.tx_bytes, 0x1fULL * 100000ULL + 0x21ULL,
                            nullptr, 0);
            append_h3_frame(auth_job.tx_bytes, 0x1fULL * (1ULL << 30) + 0x21ULL,
                            gr1, sizeof(gr1));
            auto auth_qpack = build_qpack_auth_block("hy2-secret");
            append_h3_frame(auth_job.tx_bytes, 0x01ULL,
                            auth_qpack.data(), auth_qpack.size());
            run_split_job(auth_job);
            // Auth 233 response has >256 bytes of `hysteria-padding` inside HEADERS (0x01).
            assert(auth_job.rx_bytes.size() > 200 && auth_job.rx_bytes[0] == 0x01);

            // Stream 2: Raw Hysteria 2 TCPRequest `0x401` (`[0x44, 0x01]`), split
            // right after byte 0 (`[0x44]`) in STREAM frame #1! Succeeds ONLY if
            // Stream 1's GREASE-prefixed `/auth` authenticated the connection!
            SplitStreamJob tcp_job;
            tcp_job.first_chunk_len = 1;  // Sends `[0x44]` alone in STREAM frame #1!
            const std::string target_addr = "127.0.0.1:" + std::to_string(echo_port);
            const std::string echo_msg = "split-0x44-varint-tcp-echo-ok";
            append_quic_varint(tcp_job.tx_bytes, 0x401ULL);
            assert(tcp_job.tx_bytes[0] == 0x44 && tcp_job.tx_bytes[1] == 0x01);
            append_quic_varint(tcp_job.tx_bytes, target_addr.size());
            tcp_job.tx_bytes.insert(tcp_job.tx_bytes.end(),
                                    target_addr.begin(), target_addr.end());
            append_quic_varint(tcp_job.tx_bytes, 0);
            tcp_job.tx_bytes.insert(tcp_job.tx_bytes.end(),
                                    echo_msg.begin(), echo_msg.end());
            run_split_job(tcp_job);
            // Parse TCPResponse `[0x00][msg_len][msg][pad_len][pad]` + echoed payload:
            assert(!tcp_job.rx_bytes.empty() && tcp_job.rx_bytes[0] == 0x00);
            size_t at = 1;
            uint64_t mlen = 0, plen = 0;
            assert(hy2_io::read_quic_varint(tcp_job.rx_bytes.data(),
                                            tcp_job.rx_bytes.size(), at, mlen));
            at += static_cast<size_t>(mlen);
            assert(hy2_io::read_quic_varint(tcp_job.rx_bytes.data(),
                                            tcp_job.rx_bytes.size(), at, plen));
            at += static_cast<size_t>(plen);
            const std::string got_echo(
                reinterpret_cast<const char*>(tcp_job.rx_bytes.data() + at),
                tcp_job.rx_bytes.size() - at);
            assert(got_echo == echo_msg);

            // Stream 3: HTTP/3 masquerade GET preceded by a 4-byte GREASE frame
            // (`0x1f * 50000 + 0x21`) split mid-varint (2 bytes + rest)!
            SplitStreamJob masq_job;
            masq_job.first_chunk_len = 2;  // Partial 4-byte GREASE varint in frame #1!
            append_h3_frame(masq_job.tx_bytes, 0x1fULL * 50000ULL + 0x21ULL,
                            gr1, sizeof(gr1));
            auto masq_qpack = build_qpack_masquerade_get_block();
            append_h3_frame(masq_job.tx_bytes, 0x01ULL,
                            masq_qpack.data(), masq_qpack.size());
            run_split_job(masq_job);
            // 404 masquerade HEADERS frame contains QPACK static `:status 404` (0xdb).
            assert(masq_job.rx_bytes.size() >= 5 && masq_job.rx_bytes[0] == 0x01);
            assert(std::find(masq_job.rx_bytes.begin(), masq_job.rx_bytes.end(),
                             uint8_t(0xdb)) != masq_job.rx_bytes.end());

            lsquic_engine_destroy(sctx.engine);
            ::close(sctx.fd);
            SSL_CTX_free(sctx.ssl_ctx);
        }

        // 11c-1. `20 MiB` `cfcw` read-half reclamation across 24 abandoned/aborted
        //        high-volume streams (`24 * 1.5 MiB = 36 MiB > 20 MiB es_max_cfcw`).
        {
            int flood_lfd = ::socket(AF_INET, SOCK_STREAM, 0);
            assert(flood_lfd >= 0);
            int yes = 1;
            ::setsockopt(flood_lfd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
            sockaddr_in sa{};
            sa.sin_family = AF_INET;
            sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            sa.sin_port = 0;
            assert(::bind(flood_lfd, reinterpret_cast<sockaddr*>(&sa), sizeof(sa)) == 0);
            assert(::listen(flood_lfd, 32) == 0);
            sockaddr_in fbound{};
            socklen_t fblen = sizeof(fbound);
            assert(::getsockname(flood_lfd, reinterpret_cast<sockaddr*>(&fbound),
                                 &fblen) == 0);
            const uint16_t flood_port = ntohs(fbound.sin_port);

            std::atomic<bool> stop_flood{false};
            std::thread flood_srv([flood_lfd, &stop_flood]() {
                const std::vector<uint8_t> chunk(64 * 1024, 0x5E);
                std::vector<std::thread> senders;
                while (!stop_flood.load(std::memory_order_acquire)) {
                    pollfd pfd{flood_lfd, POLLIN, 0};
                    if (::poll(&pfd, 1, 20) <= 0) continue;
                    int cfd = ::accept(flood_lfd, nullptr, nullptr);
                    if (cfd < 0) break;
                    senders.emplace_back([cfd, &chunk, &stop_flood]() {
                        size_t rem = 1536 * 1024;  // 1.5 MiB per stream
                        while (rem > 0 && !stop_flood.load(std::memory_order_relaxed)) {
                            const size_t n = std::min(rem, chunk.size());
                            const ssize_t w = ::send(cfd, chunk.data(), n, MSG_DONTWAIT);
                            if (w < 0 && errno == EINTR) continue;
                            if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
                                // An abandoned stream can leave its send buffer full at shutdown.
                                pollfd writable{cfd, POLLOUT, 0};
                                (void)::poll(&writable, 1, 20);
                                continue;
                            }
                            if (w <= 0) break;
                            rem -= static_cast<size_t>(w);
                        }
                        // Hold open until peer resets/closes or test finishes
                        uint8_t sink[256];
                        while (!stop_flood.load(std::memory_order_relaxed)) {
                            pollfd rp{cfd, POLLIN, 0};
                            if (::poll(&rp, 1, 20) > 0) {
                                if (::recv(cfd, sink, sizeof(sink), 0) <= 0) break;
                            }
                        }
                        ::close(cfd);
                    });
                }
                ::close(flood_lfd);
                // Each sender borrows chunk and the enclosing test's stop flag.
                for (auto& sender : senders) sender.join();
            });

            auto cfcw_land = make_hy2_landing(Hy2LandingConfig{
                "127.0.0.1", hy2_port, "hy2-secret", "localhost", true, "", "", nullptr});
            for (int i = 0; i < 24; ++i) {
                auto fs = cfcw_land(Destination{"127.0.0.1", flood_port, Transport::Tcp});
                assert(fs != nullptr);
                uint8_t head[1024];
                read_stream_exact(*fs, head, sizeof(head));
                // Alternate abort and destruction with about 1.5 MiB still unread.
                if ((i & 1) == 0) {
                    fs->abort();
                }
                fs.reset();
            }

            // The next stream needs 2 MiB of reclaimed connection credit.
            auto verify_s = cfcw_land(Destination{"127.0.0.1", echo_port, Transport::Tcp});
            assert(verify_s != nullptr);
            std::vector<uint8_t> two_mib(2 * 1024 * 1024, 0xA7);
            std::thread vw([&]() {
                write_stream_all(*verify_s, two_mib.data(), two_mib.size());
                verify_s->close_write();
            });
            std::vector<uint8_t> vgot(two_mib.size());
            read_stream_exact(*verify_s, vgot.data(), vgot.size());
            vw.join();
            assert(vgot == two_mib);
            verify_s.reset();

            stop_flood.store(true, std::memory_order_release);
            flood_srv.join();
        }

        // 11c-2. TCP and UDP `stream->abort()` immediately wakes blocked `read()`
        //        threads (< 500 ms), and active 300s UDP associations survive > 5s
        //        idle pauses without blackholing.
        {
            int silent_tcp_lfd = ::socket(AF_INET, SOCK_STREAM, 0);
            assert(silent_tcp_lfd >= 0);
            sockaddr_in tsa{};
            tsa.sin_family = AF_INET;
            tsa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            tsa.sin_port = 0;
            assert(::bind(silent_tcp_lfd, reinterpret_cast<sockaddr*>(&tsa),
                          sizeof(tsa)) == 0);
            assert(::listen(silent_tcp_lfd, 4) == 0);
            socklen_t tslen = sizeof(tsa);
            assert(::getsockname(silent_tcp_lfd, reinterpret_cast<sockaddr*>(&tsa),
                                 &tslen) == 0);
            const uint16_t silent_tcp_port = ntohs(tsa.sin_port);

            int silent_udp_fd = ::socket(AF_INET, SOCK_DGRAM, 0);
            assert(silent_udp_fd >= 0);
            sockaddr_in usa{};
            usa.sin_family = AF_INET;
            usa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            usa.sin_port = 0;
            assert(::bind(silent_udp_fd, reinterpret_cast<sockaddr*>(&usa),
                          sizeof(usa)) == 0);
            socklen_t uslen = sizeof(usa);
            assert(::getsockname(silent_udp_fd, reinterpret_cast<sockaddr*>(&usa),
                                 &uslen) == 0);
            const uint16_t silent_udp_port = ntohs(usa.sin_port);

            std::thread accept_silent([silent_tcp_lfd]() {
                int cfd = ::accept(silent_tcp_lfd, nullptr, nullptr);
                if (cfd >= 0) {
                    uint8_t b = 0;
                    (void)::recv(cfd, &b, 1, 0);
                    ::close(cfd);
                }
                ::close(silent_tcp_lfd);
            });

            auto abort_land = make_hy2_landing(Hy2LandingConfig{
                "127.0.0.1", hy2_port, "hy2-secret", "localhost", true, "", "", nullptr});

            // TCP stream->abort() wakes blocked read() immediately:
            {
                auto ts = abort_land(
                    Destination{"127.0.0.1", silent_tcp_port, Transport::Tcp});
                assert(ts != nullptr);
                std::atomic<bool> woke{false};
                const auto t0 = std::chrono::steady_clock::now();
                std::thread reader([&]() {
                    uint8_t buf[64];
                    bool threw = false;
                    try {
                        (void)ts->read(buf, sizeof(buf));
                    } catch (const OpenError&) {
                        threw = true;
                    }
                    assert(threw);
                    woke.store(true, std::memory_order_release);
                });
                std::this_thread::sleep_for(std::chrono::milliseconds(30));
                ts->abort();
                reader.join();
                const auto dt_ms =
                    std::chrono::duration_cast<std::chrono::milliseconds>(
                        std::chrono::steady_clock::now() - t0)
                        .count();
                assert(woke.load() && dt_ms < 1000);
                bool write_threw = false;
                try {
                    const uint8_t b = 1;
                    (void)ts->write(&b, 1);
                } catch (const OpenError&) {
                    write_threw = true;
                }
                assert(write_threw);
            }
            accept_silent.join();

            // UDP stream->abort() wakes blocked read() immediately (does NOT wait 300s):
            {
                auto us = abort_land(
                    Destination{"127.0.0.1", silent_udp_port, Transport::Udp});
                assert(us != nullptr);
                const uint8_t ping = 0x42;
                assert(us->write(&ping, 1) == 1);
                std::atomic<bool> woke{false};
                const auto t0 = std::chrono::steady_clock::now();
                std::thread reader([&]() {
                    uint8_t buf[64];
                    bool threw = false;
                    try {
                        (void)us->read(buf, sizeof(buf));
                    } catch (const OpenError&) {
                        threw = true;
                    }
                    assert(threw);
                    woke.store(true, std::memory_order_release);
                });
                std::this_thread::sleep_for(std::chrono::milliseconds(30));
                us->abort();
                reader.join();
                const auto dt_ms =
                    std::chrono::duration_cast<std::chrono::milliseconds>(
                        std::chrono::steady_clock::now() - t0)
                        .count();
                assert(woke.load() && dt_ms < 1000);
                bool write_threw = false;
                try {
                    (void)us->write(&ping, 1);
                } catch (const OpenError&) {
                    write_threw = true;
                }
                assert(write_threw);
            }
            ::close(silent_udp_fd);

            // Active 300s UDP association routed over 2-hop landing chain survives
            // > 5s idle gap without prematurely timing out or blackholing!
            {
                Stats idle_hop_stats;
                Outbound idle_hop_outbound;
                idle_hop_outbound.add_landing_endpoint(
                    {"hop2", abort_land});
                idle_hop_outbound.add_landing_policy({"hop2-pol", {"hop2"}});
                idle_hop_outbound.set_default_landing_policy("hop2-pol");
                {
                    NodeRoute nr;
                    nr.default_choice = OutboundChoice::Landing;
                    idle_hop_outbound.set_node_route("hy2-udp-idle-hop", std::move(nr));
                }
                uint16_t idle_hop_port = free_udp_port(AF_INET);
                Hy2Inbound idle_hop_in("hy2-udp-idle-hop", idle_hop_outbound,
                                       idle_hop_stats);
                assert(idle_hop_in.add_user({"idle@example", "idle-pass"}));
                assert(idle_hop_in.listen("127.0.0.1", idle_hop_port, cert, key, true));

                auto hop_client = make_hy2_landing(Hy2LandingConfig{
                    "127.0.0.1", idle_hop_port, "idle-pass", "localhost",
                    true, "", "", nullptr});
                auto u_long = hop_client(
                    Destination{"127.0.0.1", udp_echo_port, Transport::Udp});
                assert(u_long != nullptr);

                const std::string p1 = "udp-before-5s-pause";
                assert(u_long->write(reinterpret_cast<const uint8_t*>(p1.data()),
                                     p1.size()) == p1.size());
                uint8_t rbuf[128];
                size_t rn1 = u_long->read(rbuf, sizeof(rbuf));
                assert(rn1 == p1.size() &&
                       std::memcmp(rbuf, p1.data(), p1.size()) == 0);

                // Pause 5.3 seconds (> legacy 5s `kUdpLandingIdleTimeout`):
                std::this_thread::sleep_for(std::chrono::milliseconds(5300));

                const std::string p2 = "udp-after-5s-pause-still-alive";
                assert(u_long->write(reinterpret_cast<const uint8_t*>(p2.data()),
                                     p2.size()) == p2.size());
                size_t rn2 = u_long->read(rbuf, sizeof(rbuf));
                assert(rn2 == p2.size() &&
                       std::memcmp(rbuf, p2.data(), p2.size()) == 0);
            }
        }

        // 11d. `Hy2ClientPool` HTTP/3 `GOAWAY` eviction + dead-connection reconnect.
        {
            GoawayMiniServer ga_srv;
            assert(ga_srv.start(cert, key, "ga-secret"));

            auto ga_land = make_hy2_landing(Hy2LandingConfig{
                "127.0.0.1", ga_srv.port, "ga-secret", "localhost",
                true, "", "", nullptr});

            // Stream #1 authenticates Connection #1 and triggers server HTTP/3 GOAWAY.
            auto s1 = ga_land(Destination{"127.0.0.1", echo_port, Transport::Tcp});
            assert(s1 != nullptr);
            assert(ga_srv.auth_conns.load() == 1);

            // Wait briefly for GOAWAY frame delivery on the control stream.
            std::this_thread::sleep_for(std::chrono::milliseconds(60));

            // GOAWAY requires a new connection for subsequent streams.
            auto s2 = ga_land(Destination{"127.0.0.1", echo_port, Transport::Tcp});
            assert(s2 != nullptr);
            assert(ga_srv.auth_conns.load() == 2);

            const std::string m2 = "stream-2-on-reconnected-session";
            write_stream_all(*s2, reinterpret_cast<const uint8_t*>(m2.data()), m2.size());
            s2->close_write();
            std::vector<uint8_t> g2(m2.size());
            read_stream_exact(*s2, g2.data(), g2.size());
            assert(std::string(g2.begin(), g2.end()) == m2);
            s2.reset();

            // The original stream can still drain on the retiring connection.
            const std::string m1 = "stream-1-drains-after-goaway";
            write_stream_all(*s1, reinterpret_cast<const uint8_t*>(m1.data()), m1.size());
            s1->close_write();
            std::vector<uint8_t> g1(m1.size());
            read_stream_exact(*s1, g1.data(), g1.size());
            assert(std::string(g1.begin(), g1.end()) == m1);
            s1.reset();

            // Dead-connection eviction when server restarts on the same port:
            const uint16_t restart_port = free_udp_port(AF_INET);
            auto restart_land = make_hy2_landing(Hy2LandingConfig{
                "127.0.0.1", restart_port, "restart-secret", "localhost",
                true, "", "", nullptr});
            {
                Hy2Inbound srv_gen1("hy2-gen1", server_outbound, server_stats);
                assert(srv_gen1.add_user({"r@example", "restart-secret"}));
                assert(srv_gen1.listen("127.0.0.1", restart_port, cert, key, true));
                auto rs1 = restart_land(
                    Destination{"127.0.0.1", echo_port, Transport::Tcp});
                assert(rs1 != nullptr);
                const std::string rm1 = "gen1-ok";
                write_stream_all(*rs1, reinterpret_cast<const uint8_t*>(rm1.data()),
                                 rm1.size());
                std::vector<uint8_t> rg1(rm1.size());
                read_stream_exact(*rs1, rg1.data(), rg1.size());
                assert(std::string(rg1.begin(), rg1.end()) == rm1);
            }
            {
                Hy2Inbound srv_gen2("hy2-gen2", server_outbound, server_stats);
                assert(srv_gen2.add_user({"r@example", "restart-secret"}));
                assert(srv_gen2.listen("127.0.0.1", restart_port, cert, key, true));
                auto rs2 = restart_land(
                    Destination{"127.0.0.1", echo_port, Transport::Tcp});
                assert(rs2 != nullptr);
                const std::string rm2 = "gen2-reconnected-ok";
                write_stream_all(*rs2, reinterpret_cast<const uint8_t*>(rm2.data()),
                                 rm2.size());
                std::vector<uint8_t> rg2(rm2.size());
                read_stream_exact(*rs2, rg2.data(), rg2.size());
                assert(std::string(rg2.begin(), rg2.end()) == rm2);
            }

            // Fire-and-forget upload (`write` + immediate `stream.reset()` while
            // target simultaneously blasts downlink): `STOP_SENDING` stops downlink
            // immediately while all 256 KiB of uplink bytes still flush to target!
            {
                int ff_lfd = ::socket(AF_INET, SOCK_STREAM, 0);
                assert(ff_lfd >= 0);
                sockaddr_in fsa{};
                fsa.sin_family = AF_INET;
                fsa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
                fsa.sin_port = 0;
                assert(::bind(ff_lfd, reinterpret_cast<sockaddr*>(&fsa), sizeof(fsa)) == 0);
                assert(::listen(ff_lfd, 4) == 0);
                socklen_t fslen = sizeof(fsa);
                assert(::getsockname(ff_lfd, reinterpret_cast<sockaddr*>(&fsa), &fslen) == 0);
                const uint16_t ff_port = ntohs(fsa.sin_port);

                std::vector<uint8_t> ff_up(256 * 1024 + 37);
                for (size_t i = 0; i < ff_up.size(); ++i) {
                    ff_up[i] = static_cast<uint8_t>((i * 43 + 9) & 0xFF);
                }
                std::vector<uint8_t> ff_got;
                std::thread ff_srv([ff_lfd, &ff_got]() {
                    int cfd = ::accept(ff_lfd, nullptr, nullptr);
                    assert(cfd >= 0);
                    std::thread blast([cfd]() {
                        std::vector<uint8_t> noise(64 * 1024, 0x3C);
                        for (int i = 0; i < 8; ++i) {
                            if (::send(cfd, noise.data(), noise.size(), 0) <= 0) break;
                        }
                    });
                    uint8_t buf[16384];
                    for (;;) {
                        ssize_t r = ::recv(cfd, buf, sizeof(buf), 0);
                        if (r <= 0) break;
                        ff_got.insert(ff_got.end(), buf, buf + r);
                    }
                    blast.join();
                    ::close(cfd);
                    ::close(ff_lfd);
                });

                auto ff_land = make_hy2_landing(Hy2LandingConfig{
                    "127.0.0.1", hy2_port, "hy2-secret", "localhost",
                    true, "", "", nullptr});
                auto ffs = ff_land(Destination{"127.0.0.1", ff_port, Transport::Tcp});
                assert(ffs != nullptr);
                write_stream_all(*ffs, ff_up.data(), ff_up.size());
                ffs.reset();  // Immediate OwnerClose without reading downlink!

                ff_srv.join();
                assert(ff_got == ff_up);
            }
        }
    }

    std::printf("hy2 inbound + landing end-to-end tests ok\n");
    return 0;
}
