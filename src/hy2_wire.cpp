#include "hy2_wire.hpp"
#include "hy2.hpp"

#include <arpa/inet.h>
#include <cstring>
#include <utility>

namespace kerlico::hy2_internal {

namespace {
constexpr uint64_t kTcpRequestId = 0x401;
constexpr size_t kMaxPartialPackets = 128;
constexpr size_t kMaxPartialBytes = 1024 * 1024;
constexpr int64_t kFragmentTtlMs = 5'000;

void write_varint(std::vector<uint8_t>& out, uint64_t value) {
    uint8_t tmp[8];
    const size_t n = hy2_io::write_quic_varint_to(tmp, value);
    out.insert(out.end(), tmp, tmp + n);
}

bool split_hy2_address(std::string_view address, std::string& out_host,
                       uint16_t& out_port) {
    std::string_view host_sv;
    if (!hy2_io::split_hy2_address_sv(address, host_sv, out_port)) return false;
    out_host.assign(host_sv.data(), host_sv.size());
    return true;
}

inline size_t desired_slab_frame_size(const hy2_io::DatagramSlab* s) noexcept {
    constexpr size_t kMaxFrame = hy2_io::kMaxSingleDgFrame;
    if (!s->is_jumbo && s->inline_frame_len > 0) [[likely]] {
        return s->inline_frame_len;
    }
    const size_t header = s->is_jumbo ? s->route_keepalive->hdr_len
                                      : static_cast<size_t>(s->hdr_offset);
    const size_t size = s->payload_len;
    const size_t minimum = header + std::max<size_t>(1, (size + 254) / 255);
    if (size > kMaxUdpPayload || minimum > kMaxFrame) return 0;
    return std::min(kMaxFrame, header + size);
}

}  // namespace

std::string strip_brackets(const std::string& host) {
    if (host.size() >= 2 && host.front() == '[' && host.back() == ']') {
        return host.substr(1, host.size() - 2);
    }
    return host;
}

std::optional<std::string> format_hy2_address(const std::string& host, uint16_t port) {
    if (host.empty() || port == 0) return std::nullopt;
    std::string clean = strip_brackets(host);
    std::string formatted = (clean.find(':') != std::string::npos)
                                ? ("[" + clean + "]:" + std::to_string(port))
                                : (clean + ":" + std::to_string(port));
    std::string_view check_h;
    uint16_t check_p = 0;
    if (!hy2_io::split_hy2_address_sv(formatted, check_h, check_p)) return std::nullopt;
    return formatted;
}

std::string random_ascii_padding(size_t min_len, size_t max_len) {
    static constexpr char kAlphabet[] =
        "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    constexpr size_t kAlphaLen = sizeof(kAlphabet) - 1;
    uint16_t r = 0;
    hy2_io::fast_random_bytes(reinterpret_cast<uint8_t*>(&r), sizeof(r));
    const size_t span = (max_len > min_len) ? (max_len - min_len + 1) : 1;
    const size_t len = min_len + (static_cast<size_t>(r) % span);
    uint8_t stack_raw[512];
    AlignedRawBuf heap_raw;
    uint8_t* raw = stack_raw;
    if (len > sizeof(stack_raw)) {
        heap_raw.ensure_capacity(len);
        raw = heap_raw.data();
    }
    if (len > 0) hy2_io::fast_random_bytes(raw, len);
    std::string out(len, 'a');
    for (size_t i = 0; i < len; ++i) {
        out[i] = kAlphabet[raw[i] % kAlphaLen];
    }
    return out;
}

std::optional<std::vector<uint8_t>> encode_tcp_request(const std::string& host,
                                                       uint16_t port) {
    auto addr = format_hy2_address(host, port);
    if (!addr.has_value()) return std::nullopt;
    std::string pad = random_ascii_padding(64, 256);
    std::vector<uint8_t> out;
    out.reserve(4 + addr->size() + pad.size() + 4);
    write_varint(out, kTcpRequestId);
    write_varint(out, addr->size());
    out.insert(out.end(), addr->begin(), addr->end());
    write_varint(out, pad.size());
    out.insert(out.end(), pad.begin(), pad.end());
    return out;
}

std::vector<uint8_t> encode_tcp_response(bool ok, std::string_view message) {
    const std::string_view msg = message.substr(0, std::min(message.size(), kMaxMessageLen));
    std::string pad = random_ascii_padding(64, 256);
    std::vector<uint8_t> out;
    out.reserve(1 + 4 + msg.size() + 4 + pad.size());
    out.push_back(ok ? 0x00 : 0x01);
    write_varint(out, msg.size());
    out.insert(out.end(), msg.begin(), msg.end());
    write_varint(out, pad.size());
    out.insert(out.end(), pad.begin(), pad.end());
    return out;
}

FrameParse try_parse_tcp_request(const uint8_t* data, size_t len,
                                 std::string& out_host, uint16_t& out_port,
                                 size_t& out_consumed) {
    size_t at = 0;
    uint64_t id = 0;
    if (!hy2_io::read_quic_varint(data, len, at, id)) return FrameParse::NeedMore;
    if (id != kTcpRequestId) return FrameParse::UnknownStreamType;

    uint64_t addr_len = 0;
    if (!hy2_io::read_quic_varint(data, len, at, addr_len)) return FrameParse::NeedMore;
    if (addr_len == 0 || addr_len > kMaxAddressLen) return FrameParse::Invalid;
    if (len < at + addr_len) return FrameParse::NeedMore;
    const std::string_view addr_sv(reinterpret_cast<const char*>(data + at),
                                   static_cast<size_t>(addr_len));
    at += static_cast<size_t>(addr_len);

    uint64_t pad_len = 0;
    if (!hy2_io::read_quic_varint(data, len, at, pad_len)) return FrameParse::NeedMore;
    if (pad_len > kMaxPaddingLen) return FrameParse::Invalid;
    if (len < at + pad_len) return FrameParse::NeedMore;
    at += static_cast<size_t>(pad_len);

    if (!split_hy2_address(addr_sv, out_host, out_port)) return FrameParse::Invalid;
    out_consumed = at;
    return FrameParse::Ok;
}

FrameParse try_parse_tcp_response(const uint8_t* data, size_t len, bool& out_ok,
                                  size_t& out_consumed) {
    if (len == 0) return FrameParse::NeedMore;
    const uint8_t status = data[0];
    size_t at = 1;

    uint64_t msg_len = 0;
    if (!hy2_io::read_quic_varint(data, len, at, msg_len)) return FrameParse::NeedMore;
    if (msg_len > kMaxMessageLen) return FrameParse::Invalid;
    if (len < at + msg_len) return FrameParse::NeedMore;
    at += static_cast<size_t>(msg_len);

    uint64_t pad_len = 0;
    if (!hy2_io::read_quic_varint(data, len, at, pad_len)) return FrameParse::NeedMore;
    if (pad_len > kMaxPaddingLen) return FrameParse::Invalid;
    if (len < at + pad_len) return FrameParse::NeedMore;
    at += static_cast<size_t>(pad_len);

    out_ok = (status == 0x00);
    out_consumed = at;
    return FrameParse::Ok;
}

std::optional<ReassembledDatagram> Hy2UdpReassembler::push_fragment(
    const hy2_io::Hy2UdpFrameSpan& piece, std::string_view host_sv,
    uint16_t port, int64_t now_ms) {
    if (piece.frag_count == 0 || piece.frag_id >= piece.frag_count) {
        return std::nullopt;
    }
    if (!partial_.empty()) {
        partial_.erase_if([&](const uint64_t&, Partial& entry) {
            if (now_ms - entry.started_ms >= kFragmentTtlMs) {
                total_bytes_ -= entry.bytes;
                return true;
            }
            return false;
        });
    }

    const uint64_t key = (static_cast<uint64_t>(piece.session_id) << 16) |
                         static_cast<uint64_t>(piece.packet_id);
    Partial* entry = partial_.find(key);
    if (!entry) {
        if (partial_.size() >= kMaxPartialPackets) {
            uint64_t oldest_key = 0;
            int64_t oldest_ms = INT64_MAX;
            bool found_oldest = false;
            partial_.for_each([&](const uint64_t& k, const Partial& e) {
                if (!found_oldest || e.started_ms < oldest_ms) {
                    oldest_key = k;
                    oldest_ms = e.started_ms;
                    found_oldest = true;
                }
            });
            if (found_oldest) {
                if (auto* doomed = partial_.find(oldest_key)) {
                    total_bytes_ -= doomed->bytes;
                }
                partial_.erase(oldest_key);
            }
        }
        Partial fresh;
        fresh.started_ms = now_ms;
        fresh.address.assign(piece.address.data(), piece.address.size());
        fresh.host.assign(host_sv.data(), host_sv.size());
        fresh.port = port;
        fresh.parts.resize(piece.frag_count);
        fresh.part_lens.assign(piece.frag_count, 0);
        fresh.present.assign(piece.frag_count, 0);
        fresh.pending = piece.frag_count;
        entry = &partial_.insert_or_assign(key, std::move(fresh));
    }

    if (entry->address != piece.address ||
        entry->parts.size() != piece.frag_count) {
        total_bytes_ -= entry->bytes;
        partial_.erase(key);
        return std::nullopt;
    }
    if (entry->present[piece.frag_id]) return std::nullopt;

    if (entry->bytes + piece.payload_len > kMaxUdpPayload ||
        total_bytes_ + piece.payload_len > kMaxPartialBytes) {
        total_bytes_ -= entry->bytes;
        partial_.erase(key);
        return std::nullopt;
    }

    if (piece.payload_len > 0) {
        entry->parts[piece.frag_id].ensure_capacity(piece.payload_len);
        std::memcpy(entry->parts[piece.frag_id].data(), piece.payload,
                    piece.payload_len);
    }
    entry->part_lens[piece.frag_id] = piece.payload_len;
    entry->present[piece.frag_id] = 1;
    entry->bytes += piece.payload_len;
    total_bytes_ += piece.payload_len;
    entry->pending -= 1;
    if (entry->pending != 0) return std::nullopt;

    ReassembledDatagram out;
    out.session_id = piece.session_id;
    out.address = std::move(entry->address);
    out.host = std::move(entry->host);
    out.port = entry->port;
    out.payload_len = entry->bytes;
    if (out.payload_len > 0) {
        out.payload.ensure_capacity(out.payload_len);
        size_t off = 0;
        for (size_t i = 0; i < entry->parts.size(); ++i) {
            const size_t plen = entry->part_lens[i];
            if (plen > 0) {
                std::memcpy(out.payload.data() + off, entry->parts[i].data(), plen);
                off += plen;
            }
        }
    }
    total_bytes_ -= entry->bytes;
    partial_.erase(key);
    return out;
}

void sync_conn_datagram_want(lsquic_conn_t* c,
                                    const std::deque<hy2_io::DatagramSlab*>& queue,
                                    const ActiveSlabFragmenter& active) noexcept {
    if (!c) return;
    size_t want_min = 0;
    if (!active.empty()) {
        want_min = active.frame_size();
    } else if (!queue.empty()) {
        want_min = desired_slab_frame_size(queue.front());
    }
    if (want_min == 0 || lsquic_conn_set_min_datagram_size(c, want_min) != 0) {
        (void)lsquic_conn_set_min_datagram_size(c, 0);
    }
    lsquic_conn_want_datagram_write(c, !active.empty() || !queue.empty());
}

ssize_t write_next_pooled_datagram(lsquic_conn_t* c, void* buf, size_t sz,
                                   std::deque<hy2_io::DatagramSlab*>& queue,
                                   ActiveSlabFragmenter& active,
                                   uint16_t& next_packet_id,
                                   hy2_io::DatagramSlabPool& pool) noexcept {
    constexpr size_t kMaxFrame = hy2_io::kMaxSingleDgFrame;

    if (active.empty() && !queue.empty()) {
        hy2_io::DatagramSlab* front = queue.front();
        if (!front->is_jumbo && front->inline_frame_len > 0 &&
            front->inline_frame_len <= sz) [[likely]] {
            const size_t flen = front->inline_frame_len;
            std::memcpy(buf, front->inline_buf, flen);
            queue.pop_front();
            pool.release(front);
            sync_conn_datagram_want(c, queue, active);
            return static_cast<ssize_t>(flen);
        }
    }

    while (active.empty() && !queue.empty()) {
        hy2_io::DatagramSlab* front = queue.front();
        const size_t header = front->is_jumbo ? front->route_keepalive->hdr_len
                                              : static_cast<size_t>(front->hdr_offset);
        const size_t size = front->payload_len;
        const size_t minimum = header + std::max<size_t>(1, (size + 254) / 255);
        if (size > kMaxUdpPayload || minimum > kMaxFrame) {
            queue.pop_front();
            pool.release(front);
            continue;
        }
        const size_t desired = std::min(kMaxFrame, header + size);
        if (c && sz < desired && lsquic_conn_set_min_datagram_size(c, desired) == 0) {
            lsquic_conn_want_datagram_write(c, 1);
            return -1;
        }
        const size_t viable = std::max(minimum, std::min<size_t>(128, header + size));
        if (sz < viable) {
            if (c && lsquic_conn_set_min_datagram_size(c, viable) != 0) {
                queue.pop_front();
                pool.release(front);
                continue;
            }
            if (c) lsquic_conn_want_datagram_write(c, 1);
            return -1;
        }

        const size_t chunk = std::min(sz, kMaxFrame) - header;
        const size_t count = (size == 0) ? 1 : ((size + chunk - 1) / chunk);
        queue.pop_front();
        active.slab = front;
        active.header_size = header;
        active.chunk = chunk;
        active.packet_id = (count == 1) ? 0 : next_packet_id;
        active.index = 0;
        active.count = static_cast<uint8_t>(count);
        if (++next_packet_id == 0) next_packet_id = 1;
    }

    const size_t len = active.frame_size();
    if (len > sz) {
        if (!c) return -1;
        if (lsquic_conn_set_min_datagram_size(c, len) == 0) {
            lsquic_conn_want_datagram_write(c, 1);
            return -1;
        }
        active.reset(pool);
        sync_conn_datagram_want(c, queue, active);
        return 0;
    } else if (len > 0) {
        auto* out = static_cast<uint8_t*>(buf);
        const hy2_io::DatagramSlab* s = active.slab;
        const uint8_t* hdr_src = s->is_jumbo ? s->route_keepalive->hdr_buf.data()
                                             : s->inline_buf;
        std::memcpy(out, hdr_src, active.header_size);
        const uint16_t pid = htons(active.packet_id);
        std::memcpy(out + 4, &pid, sizeof(pid));
        out[6] = active.index;
        out[7] = active.count;

        const uint8_t* payload_src = s->is_jumbo ? s->jumbo_payload.data()
                                                 : (s->inline_buf + s->hdr_offset);
        if (len > active.header_size) {
            std::memcpy(out + active.header_size,
                        payload_src + static_cast<size_t>(active.index) * active.chunk,
                        len - active.header_size);
        }
    }
    if (len > 0 && ++active.index == active.count) {
        active.reset(pool);
    }
    sync_conn_datagram_want(c, queue, active);
    return (len > 0 && len <= sz) ? static_cast<ssize_t>(len) : -1;
}

void fill_slab_from_payload(hy2_io::DatagramSlab* slab,
                            const std::shared_ptr<const hy2_io::PreencodedUdpRoute>& route,
                            const uint8_t* data, size_t len) {
    const size_t hdr_len = route->hdr_len;
    slab->session_id = route->session_id;
    slab->payload_len = static_cast<uint32_t>(len);
    if (hdr_len + len <= hy2_io::DatagramSlab::kInlineCap) [[likely]] {
        std::memcpy(slab->inline_buf, route->hdr_buf.data(), hdr_len);
        if (len > 0) {
            std::memcpy(slab->inline_buf + hdr_len, data, len);
        }
        slab->hdr_offset = static_cast<uint16_t>(hdr_len);
        slab->inline_frame_len =
            (hdr_len + len <= hy2_io::kMaxSingleDgFrame)
                ? static_cast<uint16_t>(hdr_len + len)
                : 0;
        slab->is_jumbo = false;
        slab->route_keepalive.reset();
    } else {
        slab->jumbo_payload.ensure_capacity(len);
        std::memcpy(slab->jumbo_payload.data(), data, len);
        slab->hdr_offset = 0;
        slab->inline_frame_len = 0;
        slab->is_jumbo = true;
        slab->route_keepalive = route;
    }
}

size_t ActiveDatagram::frame_size() const {
    if (empty()) return 0;
    return header_size + std::min(chunk, packet.payload.size() - index * chunk);
}

ssize_t hy2_write_next_datagram(lsquic_conn_t* c, void* buf, size_t sz,
                                std::deque<PendingOutDatagram>& dg_pending,
                                ActiveDatagram& active, uint16_t& next_packet_id) {
    constexpr size_t max_frame = hy2_io::kMaxSingleDgFrame;
    while (active.empty() && !dg_pending.empty()) {
        auto& front = dg_pending.front();
        const size_t header =
            8 + hy2_io::quic_varint_len(front.address.size()) + front.address.size();
        const size_t size = front.payload.size();
        const size_t minimum = header + std::max<size_t>(1, (size + 254) / 255);
        if (size > kMaxUdpPayload || minimum > max_frame) {
            dg_pending.pop_front();
            continue;
        }
        const size_t viable = std::max(minimum, std::min<size_t>(128, header + size));
        if (sz < viable) {
            if (c && lsquic_conn_set_min_datagram_size(c, viable) != 0) {
                dg_pending.pop_front();
                continue;
            }
            if (c) lsquic_conn_want_datagram_write(c, 1);
            return -1;
        }

        const size_t chunk = std::min(sz, max_frame) - header;
        const size_t count = size == 0 ? 1 : (size + chunk - 1) / chunk;
        active.packet = std::move(front);
        dg_pending.pop_front();
        active.header_size = header;
        active.chunk = chunk;
        active.packet_id = count == 1 ? 0 : next_packet_id;
        active.count = static_cast<uint8_t>(count);
        if (++next_packet_id == 0) next_packet_id = 1;
    }

    const size_t len = active.frame_size();
    if (len > sz) {
        if (!c) return -1;
        if (lsquic_conn_set_min_datagram_size(c, len) == 0) {
            lsquic_conn_want_datagram_write(c, 1);
            return -1;
        }
        active = {};
        lsquic_conn_want_datagram_write(c, !dg_pending.empty());
        return 0;
    } else if (len) {
        auto* out = static_cast<uint8_t*>(buf);
        const auto& packet = active.packet;
        const uint32_t sid = htonl(packet.session_id);
        const uint16_t pid = htons(active.packet_id);
        std::memcpy(out, &sid, sizeof(sid));
        std::memcpy(out + 4, &pid, sizeof(pid));
        out[6] = active.index;
        out[7] = active.count;
        const size_t addr_size = packet.address.size();
        if (addr_size >= 64) out[8] = static_cast<uint8_t>(0x40 | (addr_size >> 8));
        const size_t addr_pos = active.header_size - addr_size;
        out[addr_pos - 1] = static_cast<uint8_t>(addr_size);
        std::memcpy(out + addr_pos, packet.address.data(), addr_size);
        if (len > active.header_size) {
            std::memcpy(out + active.header_size,
                        packet.payload.data() + active.index * active.chunk,
                        len - active.header_size);
        }
    }
    if (len && ++active.index == active.count) active = {};
    if (c) {
        lsquic_conn_set_min_datagram_size(c, active.frame_size());
        lsquic_conn_want_datagram_write(c, !active.empty() || !dg_pending.empty());
    }
    return len && len <= sz ? static_cast<ssize_t>(len) : -1;
}

}  // namespace kerlico::hy2_internal
