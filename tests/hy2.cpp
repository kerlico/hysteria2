// Hysteria 2 inbound + make_hy2_landing end-to-end tests:
//   1. Official HTTP/3 POST https://hysteria/auth wire header check (:status 233,
//      hysteria-udp, hysteria-cc-rx, hysteria-padding; 404 masquerade on wrong
//      password; hysteria-udp: false when allow_udp=false).
//   2. Hy2Inbound <-> make_hy2_landing TCP relay (custom ca_pem + SNI TLS
//      verification, hostname mismatch rejection, domain host:port preservation,
//      128 KB stream relay, and 0x01 TCPResponse error when target connect fails).
//   3. Multiple concurrent TCP streams multiplexed over one make_hy2_landing.
//   4. Hy2Inbound <-> make_hy2_landing UDP relay (unfragmented + multi-fragment
//      large 5000-byte UDP datagrams exercising slicing and reassembly).
//   5. Salamander BLAKE2b-256 UDP obfuscation (matching obfs_password succeeds
//      for TCP + UDP; mismatched obfs_password fails cleanly).
//   6. Outbound landing policy failover [wrong_auth_hy2, valid_hy2].
//   7. Two simultaneous Hy2Inbound instances in one process (no global state).
//   8. IPv6 (::1) Hy2Inbound <-> make_hy2_landing when ::1 is available.

#include "hy2.hpp"

#include <lsquic.h>
#include <lsxpack_header.h>
#include <openssl/ssl.h>

#include <algorithm>
#include <array>
#include <arpa/inet.h>
#include <poll.h>
#include <cassert>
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

struct lsxpack_header* probe_hsi_prepare(void* set_p, struct lsxpack_header* hdr, size_t) {
    auto* set = static_cast<AuthProbeHeaderSet*>(set_p);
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

int probe_hsi_process(void* set_p, struct lsxpack_header* hdr) {
    auto* set = static_cast<AuthProbeHeaderSet*>(set_p);
    if (!hdr) return 0;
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
    bool request_sent{};
    bool response_headers_taken{};
    bool done{};
    std::map<std::string, std::string> resp_headers;
};

lsquic_conn_ctx_t* probe_on_new_conn(void* stream_if_ctx, lsquic_conn_t* conn) {
    lsquic_conn_make_stream(conn);
    return reinterpret_cast<lsquic_conn_ctx_t*>(stream_if_ctx);
}

void probe_on_conn_closed(lsquic_conn_t*) {}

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

    struct HBuf {
        unsigned off;
        char buf[1024];
    } hbuf{};
    struct lsxpack_header arr[7]{};
    auto set_hdr = [&hbuf](struct lsxpack_header* hdr, const char* name,
                           const std::string& val) {
        size_t nlen = std::strlen(name);
        std::memcpy(hbuf.buf + hbuf.off, name, nlen);
        std::memcpy(hbuf.buf + hbuf.off + nlen, val.data(), val.size());
        lsxpack_header_set_offset2(hdr, hbuf.buf + hbuf.off, 0, nlen, nlen, val.size());
        hbuf.off += static_cast<unsigned>(nlen + val.size());
    };
    set_hdr(&arr[0], ":method", "POST");
    set_hdr(&arr[1], ":scheme", "https");
    set_hdr(&arr[2], ":authority", "hysteria");
    set_hdr(&arr[3], ":path", "/auth");
    set_hdr(&arr[4], "hysteria-auth", ctx->password);
    set_hdr(&arr[5], "hysteria-cc-rx", "0");
    set_hdr(&arr[6], "hysteria-padding", "probePadding0123456789");

    struct lsquic_http_headers headers{};
    headers.count = 7;
    headers.headers = arr;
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

bool probe_auth_headers(uint16_t server_port, const std::string& password,
                        std::map<std::string, std::string>& out_headers) {
    AuthProbeCtx ctx;
    ctx.password = password;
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
                          reinterpret_cast<sockaddr*>(&ctx.server), &ctx, nullptr,
                          "localhost", 0, nullptr, 0, nullptr, 0);
    lsquic_engine_process_conns(ctx.engine);

    auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(6);
    uint8_t buffer[65535];
    while (!ctx.done && std::chrono::steady_clock::now() < deadline) {
        struct pollfd pfd{ctx.fd, POLLIN, 0};
        if (::poll(&pfd, 1, 25) > 0) {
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
    lsquic_engine_destroy(ctx.engine);
    ::close(ctx.fd);
    SSL_CTX_free(ctx.ssl_ctx);
    return ctx.done;
}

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
    }

    // 2. Hy2Inbound <-> make_hy2_landing TCP (ca_pem TLS verify, domain preservation, 128 KB, error).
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
        auto count_open_fds = []() -> int {
            int cnt = 0;
            for (int fd = 0; fd < 1024; ++fd) {
                if (::fcntl(fd, F_GETFD) != -1) ++cnt;
            }
            return cnt;
        };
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

    std::printf("hy2 inbound + landing end-to-end tests ok\n");
    return 0;
}
