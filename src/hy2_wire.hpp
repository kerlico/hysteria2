#pragma once

#include "hy2_io.hpp"

#include <deque>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace kerlico::hy2_internal {

inline constexpr size_t kMaxAddressLen = hy2_io::kMaxAddressLen;
inline constexpr size_t kMaxMessageLen = 2048;
inline constexpr size_t kMaxPaddingLen = 4096;
inline constexpr size_t kMaxUdpPayload = hy2_io::kMaxUdpPayload;

std::string strip_brackets(const std::string& host);
std::optional<std::string> format_hy2_address(const std::string& host, uint16_t port);
std::string random_ascii_padding(size_t min_len, size_t max_len);

enum class FrameParse { NeedMore, Invalid, UnknownStreamType, Ok };

std::optional<std::vector<uint8_t>> encode_tcp_request(const std::string& host,
                                                       uint16_t port);
std::vector<uint8_t> encode_tcp_response(bool ok, std::string_view message);
FrameParse try_parse_tcp_request(const uint8_t* data, size_t len,
                                 std::string& out_host, uint16_t& out_port,
                                 size_t& out_consumed);
FrameParse try_parse_tcp_response(const uint8_t* data, size_t len, bool& out_ok,
                                  size_t& out_consumed);

struct ReassembledDatagram {
    uint32_t session_id{};
    std::string address;
    std::string host;
    uint16_t port{};
    AlignedRawBuf payload;
    size_t payload_len{};
};

class Hy2UdpReassembler {
public:
    std::optional<ReassembledDatagram> push_fragment(
        const hy2_io::Hy2UdpFrameSpan& piece, std::string_view host_sv,
        uint16_t port, int64_t now_ms);

private:
    struct Partial {
        int64_t started_ms{0};
        std::string address;
        std::string host;
        uint16_t port{};
        std::vector<AlignedRawBuf> parts;
        std::vector<size_t> part_lens;
        std::vector<uint8_t> present;
        size_t pending{};
        size_t bytes{};
    };

    FlatHashMap<uint64_t, Partial> partial_;
    size_t total_bytes_{0};
};

// One engine owns the active slab across callbacks. Keep the original chunk
// size until the last fragment or connection teardown returns it to the pool.
struct ActiveSlabFragmenter {
    hy2_io::DatagramSlab* slab{nullptr};
    size_t header_size{0};
    size_t chunk{0};
    uint16_t packet_id{0};
    uint8_t index{0};
    uint8_t count{0};

    bool empty() const noexcept { return count == 0 || slab == nullptr; }

    size_t frame_size() const noexcept {
        if (empty()) return 0;
        const size_t rem = static_cast<size_t>(slab->payload_len) -
                           static_cast<size_t>(index) * chunk;
        return header_size + std::min(chunk, rem);
    }

    void reset(hy2_io::DatagramSlabPool& pool) noexcept {
        if (slab) {
            pool.release(slab);
            slab = nullptr;
        }
        header_size = 0;
        chunk = 0;
        packet_id = 0;
        index = 0;
        count = 0;
    }
};

void sync_conn_datagram_want(lsquic_conn_t* c,
                                    const std::deque<hy2_io::DatagramSlab*>& queue,
                                    const ActiveSlabFragmenter& active) noexcept;
ssize_t write_next_pooled_datagram(lsquic_conn_t* c, void* buf, size_t sz,
                                   std::deque<hy2_io::DatagramSlab*>& queue,
                                   ActiveSlabFragmenter& active,
                                   uint16_t& next_packet_id,
                                   hy2_io::DatagramSlabPool& pool) noexcept;
void fill_slab_from_payload(hy2_io::DatagramSlab* slab,
                            const std::shared_ptr<const hy2_io::PreencodedUdpRoute>& route,
                            const uint8_t* data, size_t len);

}  // namespace kerlico::hy2_internal
