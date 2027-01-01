#include "hy2_engine.hpp"
#include "hy2_io.hpp"
#include "hy2_wire.hpp"

#include <algorithm>
#include <arpa/inet.h>
#include <mutex>

namespace kerlico::hy2_internal {

namespace {

constexpr uint16_t kSalamanderOverhead = 8;
constexpr uint16_t kHy2BasePlpmtuV4 = 1200;
constexpr uint16_t kHy2BasePlpmtuV6 = 1232;
constexpr uint16_t kHy2MaxPlpmtuV4 = 1472;
constexpr uint16_t kHy2MaxPlpmtuV6 = 1452;

// Initial QUIC flow-control windows stay compact (512 KiB stream / 2 MiB conn)
// so idle or slow-reader streams consume minimal RSS, while lsquic's built-in
// BDP auto-tuner (`lsquic_sfcw.c` / `lsquic_cfcw.c`) expands actively-draining
// high-BDP WAN flows up to 8 MiB per stream and 20 MiB per connection.
constexpr unsigned kHy2InitStreamWindow = 512 * 1024;
constexpr unsigned kHy2InitConnWindow = 2 * 1024 * 1024;
constexpr unsigned kHy2MaxStreamWindow = 8 * 1024 * 1024;
constexpr unsigned kHy2MaxConnWindow = 20 * 1024 * 1024;
constexpr unsigned kHy2QuicIdleTimeoutSec = 300;
constexpr size_t kMaxHeaderDecodeCap = LSXPACK_MAX_STRLEN;

void ensure_lsquic_global_init() {
    static std::once_flag once;
    std::call_once(once, []() {
        lsquic_global_init(LSQUIC_GLOBAL_CLIENT | LSQUIC_GLOBAL_SERVER);
    });
}

bool ascii_ieq(std::string_view a, std::string_view b) noexcept {
    if (a.size() != b.size()) return false;
    for (size_t i = 0; i < a.size(); ++i) {
        unsigned char ca = static_cast<unsigned char>(a[i]);
        unsigned char cb = static_cast<unsigned char>(b[i]);
        if (ca >= 'A' && ca <= 'Z') ca = static_cast<unsigned char>(ca - 'A' + 'a');
        if (cb >= 'A' && cb <= 'Z') cb = static_cast<unsigned char>(cb - 'A' + 'a');
        if (ca != cb) return false;
    }
    return true;
}

void* hsi_create(void* /*hsi_ctx*/, lsquic_stream_t* /*stream*/, int /*push*/) {
    return new HeaderSet();
}

// A retry during a header must preserve the partially decoded value. For a
// new header only completed fields precede decode_off.
lsxpack_header* hsi_prepare(void* set_p, lsxpack_header* hdr, size_t space) {
    auto* set = static_cast<HeaderSet*>(set_p);
    if (!set || set->decode_off > kMaxHeaderDecodeCap ||
        space > kMaxHeaderDecodeCap - set->decode_off) {
        return nullptr;
    }

    size_t preserve = set->decode_off;
    size_t need = space;
    if (hdr) {
        if (hdr != &set->xhdr || hdr->name_offset < 0 ||
            static_cast<size_t>(hdr->name_offset) != set->decode_off) {
            return nullptr;
        }
        preserve = std::min(set->decode_cap, preserve + static_cast<size_t>(hdr->val_len));
    } else {
        need = std::min(kMaxHeaderDecodeCap - set->decode_off, std::max<size_t>(space, 256));
    }
    if (set->decode_off + need > set->decode_cap) {
        if (set->decode_cap >= kMaxHeaderDecodeCap) return nullptr;
        const size_t next_cap = std::min(kMaxHeaderDecodeCap,
                                         std::max(set->decode_cap * 2, set->decode_off + need));
        set->decode_buf.ensure_capacity(next_cap, preserve);
        set->decode_cap = std::min(set->decode_buf.capacity(), kMaxHeaderDecodeCap);
        if (set->decode_off + space > set->decode_cap) return nullptr;
    }

    const size_t avail = set->decode_cap - set->decode_off;
    if (avail > LSXPACK_MAX_STRLEN) return nullptr;
    auto* buf = reinterpret_cast<char*>(set->decode_buf.data());
    if (hdr) {
        hdr->buf = buf;
        hdr->val_len = static_cast<lsxpack_strlen_t>(avail);
    } else {
        set->xhdr = lsxpack_header{};
        lsxpack_header_prepare_decode(&set->xhdr, buf, set->decode_off, avail);
    }
    return &set->xhdr;
}

int hsi_process_header(void* set_p, struct lsxpack_header* hdr) {
    auto* set = static_cast<HeaderSet*>(set_p);
    if (!hdr) return 0;
    const size_t used = lsxpack_header_get_dec_size(hdr);
    if (used > set->decode_cap - set->decode_off) return 1;
    set->decode_off += used;
    const std::string_view name(lsxpack_header_get_name(hdr), hdr->name_len);
    const std::string_view val(lsxpack_header_get_value(hdr), hdr->val_len);
    if (ascii_ieq(name, ":path")) {
        set->headers.path.assign(val.data(), val.size());
    } else if (ascii_ieq(name, ":method")) {
        set->headers.method.assign(val.data(), val.size());
    } else if (ascii_ieq(name, ":authority") || ascii_ieq(name, ":host") ||
               ascii_ieq(name, "host")) {
        set->headers.authority.assign(val.data(), val.size());
    } else if (ascii_ieq(name, ":status")) {
        set->headers.status.assign(val.data(), val.size());
    } else if (ascii_ieq(name, "hysteria-auth")) {
        set->headers.hysteria_auth.assign(val.data(), val.size());
    } else if (ascii_ieq(name, "hysteria-udp")) {
        set->headers.hysteria_udp.assign(val.data(), val.size());
    } else if (ascii_ieq(name, "hysteria-cc-rx")) {
        set->headers.hysteria_cc_rx.assign(val.data(), val.size());
    }
    return 0;
}

}  // namespace

void hsi_discard(void* set_p) {
    delete static_cast<HeaderSet*>(set_p);
}

const struct lsquic_hset_if kHy2HsetIf = {
    hsi_create, hsi_prepare, hsi_process_header, hsi_discard,
    static_cast<enum lsquic_hsi_flag>(0),
};

int select_alpn_h3(SSL*, const unsigned char** out, unsigned char* outlen,
                   const unsigned char* in, unsigned int inlen, void*) {
    int result = SSL_select_next_proto(const_cast<unsigned char**>(out), outlen, in,
                                       inlen, kH3Alpn, sizeof(kH3Alpn) - 1);
    return result == OPENSSL_NPN_NEGOTIATED ? SSL_TLSEXT_ERR_OK
                                            : SSL_TLSEXT_ERR_ALERT_FATAL;
}

bool parse_hysteria_udp_header(std::string_view val) noexcept {
    return ascii_ieq(val, "true") || val == "1" || ascii_ieq(val, "t");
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

void apply_hy2_plpmtu_settings(struct lsquic_engine_settings& settings, int family,
                               bool salamander_enabled) {
    if (!salamander_enabled) return;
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

void init_engine_settings(lsquic_engine_settings& settings, unsigned flags, int family,
                          bool salamander, Hy2Congestion congestion, Hy2LossMode loss_mode) {
    ensure_lsquic_global_init();
    lsquic_engine_init_settings(&settings, flags);
    settings.es_datagrams = 1;
    settings.es_ext_http_prio = 0;
    settings.es_init_max_streams_bidi = 256;
    settings.es_init_max_data = kHy2InitConnWindow;
    settings.es_init_max_stream_data_bidi_remote = kHy2InitStreamWindow;
    settings.es_init_max_stream_data_bidi_local = kHy2InitStreamWindow;
    settings.es_max_cfcw = kHy2MaxConnWindow;
    settings.es_max_sfcw = kHy2MaxStreamWindow;
    settings.es_idle_timeout = kHy2QuicIdleTimeoutSec;
    settings.es_max_batch_size = static_cast<unsigned>(hy2_io::UdpIoScratch::kBatchSize);
    settings.es_max_udp_payload_size_rx = salamander ? 2040u : 2048u;
    settings.es_ua = "kerlico/hy2";
    apply_hy2_plpmtu_settings(settings, family, salamander);
    apply_hy2_congestion_settings(settings, congestion, loss_mode);
}

}  // namespace kerlico::hy2_internal
