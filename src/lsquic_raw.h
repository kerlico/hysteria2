#pragma once

#include <lsquic.h>

#ifdef __cplusplus
extern "C" {
#endif

// Switches an lsquic HTTP/3 bidirectional stream into raw QUIC byte-stream
// mode (disabling QPACK headers and HTTP/3 DATA frame wrapping/filtering),
// as required by official Hysteria 2 bidirectional TCP proxy streams (0x401).
void hy2_lsquic_stream_make_raw(lsquic_stream_t* stream);

// Returns non-zero if `stream` is operating in raw QUIC byte-stream mode.
int hy2_lsquic_stream_is_raw(const lsquic_stream_t* stream);

// Returns the number of bytes `stream` can currently accept under both stream
// and connection QUIC flow-control windows without buffering overflow.
size_t hy2_lsquic_stream_write_avail(lsquic_stream_t* stream);

// Installed in server-side `on_new_stream`: inspects the leading bytes of an
// incoming client bidirectional stream at offset 0. Streams starting with
// QUIC varint 0x401 ([0x44, 0x01]) switch into raw QUIC mode before any bytes
// are consumed; all other streams (HTTP/3 /auth and masquerade requests) stay
// on lsquic's native HTTP/3 + QPACK pipeline.
void hy2_lsquic_stream_install_detector(lsquic_stream_t* stream);

#ifdef __cplusplus
}
#endif
