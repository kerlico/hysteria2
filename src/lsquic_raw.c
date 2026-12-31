#include "lsquic_raw.h"

#include <stdatomic.h>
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

#define HY2_TCP_REQUEST_ID 0x401ULL

typedef int (*hy2_stream_readable_fn)(struct lsquic_stream*);
static _Atomic(hy2_stream_readable_fn) g_orig_http_readable = NULL;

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

void hy2_lsquic_stream_reset_and_close(lsquic_stream_t* stream) {
    if (!stream) return;
    const enum stream_q_flags had_ss =
        (enum stream_q_flags)(stream->sm_qflags & SMQF_SEND_STOP_SENDING);
    lsquic_stream_maybe_reset(stream, 0, 0);
    if (had_ss) {
        if (!(stream->sm_qflags & SMQF_SENDING_FLAGS)) {
            TAILQ_INSERT_TAIL(&stream->conn_pub->sending_streams, stream,
                              next_send_stream);
        }
        stream->sm_qflags = (enum stream_q_flags)(stream->sm_qflags | had_ss);
    }
    if (!lsquic_stream_is_closed(stream)) {
        (void)lsquic_stream_shutdown(stream, 2);
    }
}

static int hy2_is_h3_initial_frame(uint64_t frame_type) {
    if (frame_type == HQFT_HEADERS) {
        return 1;
    }
    /* RFC 9114 Section 7.2.9 reserved HTTP/3 GREASE frame types follow
     * 0x1f * N + 0x21 for non-negative integer N. Official Hysteria 2 uses
     * N = 32 (0x401) as its raw bidirectional TCPRequest stream identifier. */
    if (frame_type != HY2_TCP_REQUEST_ID && frame_type >= 0x21ULL &&
        ((frame_type - 0x21ULL) % 0x1fULL) == 0) {
        return 1;
    }
    return 0;
}

static int hy2_autodetect_readable(struct lsquic_stream* stream) {
    hy2_stream_readable_fn orig =
        atomic_load_explicit(&g_orig_http_readable, memory_order_acquire);
    struct data_frame* df =
        stream->data_in->di_if->di_get_frame(stream->data_in, 0);
    if (!df) {
        return 0;
    }
    size_t avail = (df->df_size > df->df_read_off)
                       ? (size_t)(df->df_size - df->df_read_off)
                       : 0;
    if (avail == 0) {
        if (df->df_fin && orig) {
            stream->sm_readable = orig;
            return orig(stream);
        }
        return 0;
    }

    const unsigned char* p = df->df_data + df->df_read_off;
    const size_t vlen = (size_t)1u << (p[0] >> 6);
    if (avail < vlen) {
        const uint64_t total_readable =
            stream->data_in->di_if->di_readable_bytes(stream->data_in, 0);
        if (total_readable < vlen) {
            const int at_fin =
                df->df_fin ||
                ((stream->stream_flags & STREAM_FIN_RECVD) &&
                 stream->sm_fin_off == total_readable);
            if (!at_fin) {
                return 0;
            }
            hy2_lsquic_stream_make_raw(stream);
            return hy2_raw_stream_readable(stream);
        }
        /* The leading varint is split across multiple QUIC STREAM frames in
         * nocopy data_in (`di_own_on_ok == 1`). Switch to hash data_in so
         * block 0 exposes all contiguous leading bytes in one data_frame
         * without advancing `read_offset`. */
        if (stream->data_in->di_if->di_own_on_ok) {
            struct data_in* switched =
                stream->data_in->di_if->di_switch_impl(stream->data_in,
                                                       stream->read_offset);
            if (!switched) {
                stream->data_in = lsquic_data_in_error_new();
                hy2_lsquic_stream_make_raw(stream);
                return 1;
            }
            stream->data_in = switched;
            stream->stream_flags = (enum stream_flags)(
                stream->stream_flags & ~STREAM_CACHED_FRAME);
            df = stream->data_in->di_if->di_get_frame(stream->data_in, 0);
            if (!df) {
                return 0;
            }
            avail = (df->df_size > df->df_read_off)
                        ? (size_t)(df->df_size - df->df_read_off)
                        : 0;
            if (avail < vlen) {
                return 0;
            }
            p = df->df_data + df->df_read_off;
        } else {
            return 0;
        }
    }

    uint64_t frame_type = (uint64_t)(p[0] & 0x3fu);
    for (size_t i = 1; i < vlen; ++i) {
        frame_type = (frame_type << 8) | (uint64_t)p[i];
    }

    if (hy2_is_h3_initial_frame(frame_type)) {
        stream->sm_readable = orig;
        return orig ? orig(stream) : 0;
    }

    hy2_lsquic_stream_make_raw(stream);
    return hy2_raw_stream_readable(stream);
}

void hy2_lsquic_stream_install_detector(lsquic_stream_t* stream) {
    if (!stream) return;
    if ((stream->sm_bflags & SMBF_USE_HEADERS) == 0) return;
    hy2_stream_readable_fn cur = stream->sm_readable;
    if (cur && cur != hy2_autodetect_readable &&
        cur != hy2_raw_stream_readable) {
        hy2_stream_readable_fn expected = NULL;
        (void)atomic_compare_exchange_strong_explicit(
            &g_orig_http_readable, &expected, cur,
            memory_order_acq_rel, memory_order_acquire);
    }
    stream->sm_readable = hy2_autodetect_readable;
}
