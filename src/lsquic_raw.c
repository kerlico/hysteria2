#include "lsquic_raw.h"

#include <stddef.h>
#include <stdint.h>
#include <sys/queue.h>

#include "lsquic_int_types.h"
#include "lsquic_packet_common.h"
#include "lsquic_packet_in.h"
#include "lsquic_conn_flow.h"
#include "lsquic_rtt.h"
#include "lsquic_sfcw.h"
#include "lsquic_varint.h"
#include "lsquic_hq.h"
#include "lsquic_hash.h"
#include "lsquic_stream.h"
#include "lsquic_conn_public.h"
#include "lsquic_data_in_if.h"

static int (*g_orig_http_readable)(struct lsquic_stream*) = NULL;

static int hy2_raw_stream_readable(struct lsquic_stream* stream) {
    if (!((stream->stream_flags & STREAM_CACHED_FRAME) &&
          stream->read_offset == stream->sm_last_frame_off)) {
        stream->sm_has_frame =
            stream->data_in->di_if->di_get_frame(stream->data_in,
                                                 stream->read_offset) != NULL;
        stream->sm_last_frame_off = stream->read_offset;
        stream->stream_flags =
            (enum stream_flags)(stream->stream_flags | STREAM_CACHED_FRAME);
    }
    return stream->sm_has_frame;
}

static size_t hy2_raw_stream_write_avail(struct lsquic_stream* stream) {
    uint64_t stream_avail =
        stream->max_send_off - stream->tosend_off - stream->sm_n_buffered;
    if (stream->sm_bflags & SMBF_CONN_LIMITED) {
        uint64_t conn_avail = lsquic_conn_cap_avail(&stream->conn_pub->conn_cap);
        if (conn_avail < stream_avail) {
            stream_avail = conn_avail;
        }
    }
    return (size_t)stream_avail;
}

void hy2_lsquic_stream_make_raw(lsquic_stream_t* stream) {
    if (!stream) return;
    stream->sm_bflags = (enum stream_b_flags)(
        stream->sm_bflags & ~(SMBF_USE_HEADERS | SMBF_HTTP_PRIO));
    stream->sm_sfi = NULL;
    stream->sm_readable = hy2_raw_stream_readable;
    stream->sm_write_avail = hy2_raw_stream_write_avail;
}

int hy2_lsquic_stream_is_raw(const lsquic_stream_t* stream) {
    if (!stream) return 0;
    return (stream->sm_bflags & SMBF_USE_HEADERS) == 0;
}

size_t hy2_lsquic_stream_write_avail(lsquic_stream_t* stream) {
    if (!stream || !stream->sm_write_avail) return 0;
    return stream->sm_write_avail(stream);
}

static int hy2_autodetect_readable(struct lsquic_stream* stream) {
    struct data_frame* df =
        stream->data_in->di_if->di_get_frame(stream->data_in, 0);
    if (!df) {
        return 0;
    }
    uint16_t avail = (df->df_size > df->df_read_off)
                         ? (uint16_t)(df->df_size - df->df_read_off)
                         : 0;
    if (avail == 0) {
        if (df->df_fin && g_orig_http_readable) {
            stream->sm_readable = g_orig_http_readable;
            return g_orig_http_readable(stream);
        }
        return 0;
    }

    const unsigned char* p = df->df_data + df->df_read_off;
    /* Official Hysteria 2 TCPRequest starts with 2-byte QUIC varint 0x401
     * encoded as [0x44, 0x01]. Genuine HTTP/3 request streams start with a
     * HEADERS frame (0x01) or a GREASE frame (0x21). Any other leading byte
     * (e.g. Shadowrocket/extension bidirectional streams) is routed to raw mode
     * so Hy2's stream handler can reset only that stream instead of letting
     * lsquic's H3 parser abort the entire QUIC connection with H3_FRAME_UNEXPECTED. */
    if (p[0] == 0x01 || p[0] == 0x21) {
        stream->sm_readable = g_orig_http_readable;
        return g_orig_http_readable ? g_orig_http_readable(stream) : 0;
    }
    if (p[0] == 0x44 && avail == 1 && !df->df_fin) {
        return 0;
    }

    hy2_lsquic_stream_make_raw(stream);
    return hy2_raw_stream_readable(stream);
}

void hy2_lsquic_stream_install_detector(lsquic_stream_t* stream) {
    if (!stream) return;
    if ((stream->sm_bflags & SMBF_USE_HEADERS) == 0) return;
    if (!g_orig_http_readable && stream->sm_readable &&
        stream->sm_readable != hy2_autodetect_readable &&
        stream->sm_readable != hy2_raw_stream_readable) {
        g_orig_http_readable = stream->sm_readable;
    }
    stream->sm_readable = hy2_autodetect_readable;
}
