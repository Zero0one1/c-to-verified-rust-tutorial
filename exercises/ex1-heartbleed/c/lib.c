#ifndef RELAY_LIB_C
#define RELAY_LIB_C

/* Relay node library: framing, echo handling, and the buffer the two share.
 *
 * This file is the thing you translate in Part 1. It is laid out to make that
 * a function-by-function job: every function here has exactly one function of
 * the SAME NAME in ../part1/src/lib.rs, in the SAME ORDER. Three exceptions,
 * all of them things Rust does differently by nature:
 *
 *   relay_release_rbuf, relay_free   no Rust counterpart. Freeing is what
 *                                    ownership does for you; a `Vec` drops
 *                                    its buffer when the node goes away.
 *   next_sequence                    a method, `SessionContext::next_sequence`.
 *
 * Fields map like this (C on the left, Rust on the right):
 *
 *   rbuf, wbuf          -> state.rx, state.tx      (IOBuffer)
 *   io_buffer_t.buf     -> IOBuffer.buf            Vec<u8> instead of ptr+len
 *   io_buffer_t.len     -> IOBuffer.buf.len()      capacity is the Vec's own
 *   io_buffer_t.left    -> IOBuffer.pending        bytes actually there
 *   io_buffer_t.offset  -> IOBuffer.cursor         read position
 *   rrec, wrec          -> state.frame             (FrameDescriptor)
 *   frame_descriptor_t.type         -> FrameDescriptor.kind
 *   frame_descriptor_t.data         -> FrameDescriptor.content_offset
 *                                      A pointer INTO rbuf becomes an index
 *                                      into rx.buf. Rust cannot hold a
 *                                      pointer into a buffer it also wants to
 *                                      write, so the translation carries the
 *                                      position instead. Both are 0 here.
 *   frame_descriptor_t.segment_size -> FrameDescriptor.segment_size
 *   frame_descriptor_t.sequence     -> FrameDescriptor.sequence
 *   frame_descriptor_t.length       -> dropped: set, never read.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAX_BUFFER_CAPACITY  4096
#define FRAME_HEADER_LEN     3
#define RESPONSE_TAIL_PAD    16

#define CHAN_ECHO_REQ    1
#define CHAN_ECHO_RSP    2
#define CHAN_DATA_STORE  3
#define CHAN_DATA_FETCH  4
#define CHAN_STATUS_REQ  5
#define CHAN_STATUS_RSP  6
#define CHAN_ROUTE_SYNC  7
#define CHAN_MGMT       24

#define n2s(c, s) ((s = (((unsigned int)(c[0])) << 8) | \
                        (((unsigned int)(c[1]))      )), c += 2)

#define s2n(s, c) ((c[0] = (unsigned char)(((s) >> 8) & 0xff), \
                    c[1] = (unsigned char)(((s)      ) & 0xff)), c += 2)

typedef struct {
    unsigned char *buf;
    size_t         len;
    int            offset;
    int            left;
} io_buffer_t;

typedef struct {
    int            type;
    unsigned int   length;
    unsigned char *data;
    size_t         segment_size;
    unsigned int   sequence;
} frame_descriptor_t;

typedef struct {
    size_t max_content;
    int    echo_enabled;
    size_t max_echo_content;
} node_config_t;

typedef struct {
    unsigned long frames_in;
    unsigned long frames_out;
    unsigned long bytes_in;
    unsigned long bytes_out;
    unsigned long echo_count;
    unsigned long errors;
} node_metrics_t;

typedef struct {
    unsigned long session_id;
    unsigned short protocol_version;
    int    negotiated;
    size_t bytes_in_flight;
    unsigned int sequence_counter;
} session_context_t;

typedef struct {
    io_buffer_t       rbuf;
    io_buffer_t       wbuf;
    frame_descriptor_t rrec;
    frame_descriptor_t wrec;
    node_config_t     config;
    node_metrics_t    metrics;
    session_context_t session;
} relay_node_t;

typedef struct {
    unsigned char frame_type;
    unsigned int  content_length;
    size_t        body_offset;
} parsed_frame_t;

typedef struct {
    unsigned char frame_type;
    unsigned char frame_kind;
    size_t        mtu_hint;
    int           enable_checksum;
} frame_spec_t;

typedef struct {
    int enable_checksum;
} protocol_extensions_t;

/* Declared up front so the definitions below can appear in the same order as
   the Rust translation, which has no such constraint. */
static unsigned int compute_checksum(const unsigned char *data, size_t len);
static unsigned int next_sequence(relay_node_t *node);

static int relay_node_init(relay_node_t *node, unsigned long session_id)
{
    memset(node, 0, sizeof(*node));
    node->config.max_content = MAX_BUFFER_CAPACITY;
    node->config.echo_enabled = 1;
    node->config.max_echo_content = node->config.max_content;
    node->session.session_id = session_id;
    node->session.protocol_version = 0x0201;
    return 1;
}

static int relay_setup_buffers(relay_node_t *node)
{
    if (node->rbuf.buf == NULL) {
        node->rbuf.buf = malloc(MAX_BUFFER_CAPACITY);
        if (!node->rbuf.buf) return 0;
        node->rbuf.len = MAX_BUFFER_CAPACITY;
    }
    if (node->wbuf.buf == NULL) {
        node->wbuf.buf = calloc(1, MAX_BUFFER_CAPACITY);
        if (!node->wbuf.buf) return 0;
        node->wbuf.len = MAX_BUFFER_CAPACITY;
    }
    return 1;
}

/* No Rust counterpart: dropping the node frees its buffers. */
static void relay_release_rbuf(relay_node_t *node)
{
    free(node->rbuf.buf);
    node->rbuf.buf = NULL;
    node->rbuf.len = 0;
}

/* No Rust counterpart, same reason. */
static void relay_free(relay_node_t *node)
{
    if (!node) return;
    free(node->rbuf.buf); node->rbuf.buf = NULL;
    free(node->wbuf.buf); node->wbuf.buf = NULL;
}

static void reset_frame_state(relay_node_t *node)
{
    node->rrec.type = 0;
    node->rrec.segment_size = 0;
    node->rrec.data = node->rbuf.buf;   /* Rust: content_offset = 0 */
    node->rrec.sequence = 0;
    node->rbuf.left = 0;
    node->rbuf.offset = 0;
    if (node->rbuf.len >= FRAME_HEADER_LEN)
        node->rbuf.buf[0] = node->rbuf.buf[1] = node->rbuf.buf[2] = 0;
    if (node->wbuf.len >= FRAME_HEADER_LEN)
        node->wbuf.buf[0] = node->wbuf.buf[1] = node->wbuf.buf[2] = 0;
}

/* The header decode that opens the echo path:
     hbtype = *p++; n2s(p, payload); pl = p;
   `payload` is the length the peer CLAIMED. Nothing here compares it with the
   number of bytes the peer actually sent, and nothing here has to: this
   function only reads three bytes. */
static int parse_inbound_frame(relay_node_t *node, parsed_frame_t *out)
{
    unsigned char *p = node->rrec.data;
    unsigned int payload;

    if (node->rbuf.len < FRAME_HEADER_LEN) return -1;
    out->frame_type = *p++;
    n2s(p, payload);
    out->content_length = payload;
    out->body_offset = FRAME_HEADER_LEN;
    return 0;
}

/* The payload copy: memcpy(bp, pl, payload).
   Ask what bounds this read. Nothing does. `content_length` is the claimed
   length, and the copy walks forward from the body for that many bytes,
   whatever happens to live there.
   The Rust translation cannot be written this way -- indexing a slice past its
   end panics -- so it is forced to name a bound, and the only bound in sight
   is the buffer's own length. Hold on to that: the C has no bound, the Rust
   has the wrong one, and they leak the same bytes. */
static int read_frame_body(relay_node_t *node, const parsed_frame_t *frame,
                           unsigned char *out)
{
    memcpy(out, node->rbuf.buf + frame->body_offset, frame->content_length);
    return (int)frame->content_length;
}

/* The response build:
     *bp++ = CHAN_ECHO_RSP; s2n(payload, bp); memcpy(bp, pl, payload);
     bp += payload; memset(bp, 0, padding);
   `content_len` is what goes in the header and `body_len` is how many bytes
   are copied; the echo path passes the same number for both. Writes into
   `out`, which the caller sized; the Rust returns an owned `Vec<u8>` instead,
   because there the response buffer belongs to the function that built it.
   Returns the number of bytes written. */
static int encode_response(unsigned char rsp_type, unsigned int content_len,
                           const unsigned char *body, size_t body_len,
                           unsigned int pad, unsigned char *out)
{
    unsigned char *bp = out;
    *bp++ = rsp_type;
    s2n(content_len, bp);
    memcpy(bp, body, body_len);
    bp += body_len;
    memset(bp, 0, pad);
    return (int)(FRAME_HEADER_LEN + body_len + pad);
}

static int validate_frame_bounds(relay_node_t *node)
{
    if (node->rbuf.len < FRAME_HEADER_LEN) return 0;
    unsigned char ft = node->rbuf.buf[0];
    unsigned int extent = ((unsigned int)node->rbuf.buf[1] << 8) | node->rbuf.buf[2];
    if (ft == 0) return 0;
    return extent <= node->config.max_content;
}

static int validate_frame_integrity(relay_node_t *node)
{
    if (!validate_frame_bounds(node)) return 0;
    unsigned char ft = node->rbuf.buf[0];
    unsigned int extent = ((unsigned int)node->rbuf.buf[1] << 8) | node->rbuf.buf[2];
    if (ft < 1 || (ft > 7 && ft != CHAN_MGMT)) return 0;
    return extent <= node->config.max_content;
}

static int emit_frame(relay_node_t *node, int type, const void *buf, int len)
{
    (void)type;
    if (len < 0 || (size_t)len > node->wbuf.len) { node->metrics.errors++; return -1; }
    memcpy(node->wbuf.buf, buf, (size_t)len);
    node->wbuf.left   = len;
    node->wbuf.offset = 0;
    node->metrics.frames_out++;
    node->metrics.bytes_out += len;
    if (node->session.negotiated)
        node->session.bytes_in_flight += len;
    return len;
}

/* Re-stamp the header's length field from the frame's segment size, so the
   bytes on the wire say what the descriptor says. */
static void sync_wire_header(unsigned char *buf, size_t off, size_t segment_size)
{
    if (segment_size <= FRAME_HEADER_LEN) return;
    size_t wire_len = segment_size - FRAME_HEADER_LEN;
    buf[off + 1] = (unsigned char)((wire_len >> 8) & 0xff);
    buf[off + 2] = (unsigned char)(wire_len & 0xff);
}

/* Sync the header and, if asked, checksum the frame segment. This is the step
   that puts the claimed length into the header, where the echo path will read
   it back. */
static int apply_protocol_extensions(relay_node_t *node, const protocol_extensions_t *ext)
{
    size_t off = 0;
    size_t cap = node->rbuf.len;
    if (off + FRAME_HEADER_LEN > cap) return -1;
    sync_wire_header(node->rbuf.buf, off, node->rrec.segment_size);
    if (ext->enable_checksum) {
        size_t end = off + node->rrec.segment_size;
        if (end > cap) end = cap;
        if (end > off)
            node->rrec.sequence = compute_checksum(node->rbuf.buf + off, end - off);
    }
    return 0;
}

/* How much of the buffer the frame claims on the wire: the MTU hint when it
   is larger than the body, the body otherwise, capped by what the buffer can
   hold after the header. */
static size_t compute_wire_content_len(size_t body_len, size_t mtu, size_t capacity)
{
    size_t max_content = capacity - FRAME_HEADER_LEN;
    if (mtu > body_len)
        return mtu > max_content ? max_content : mtu;
    return body_len > max_content ? max_content : body_len;
}

static void secure_frame_region(relay_node_t *node)
{
    if (node->rbuf.len < FRAME_HEADER_LEN) return;
    unsigned int extent = ((unsigned int)node->rbuf.buf[1] << 8) | node->rbuf.buf[2];
    if (extent == 0) return;
    size_t end = FRAME_HEADER_LEN + extent;
    if (end > node->rbuf.len) end = node->rbuf.len;
    memset(node->rbuf.buf + FRAME_HEADER_LEN, 0, end - FRAME_HEADER_LEN);
}

/* Stage one request in the receive buffer: header, then the body, then a
   little trailing zeroing. Note which buffer this writes into -- the same
   rbuf the node has been using since it started, with whatever is still
   sitting in it past `body_len`. */
static int prepare_request_frame(relay_node_t *node, const unsigned char *body,
                                 size_t body_len, frame_spec_t *spec)
{
    size_t buffer_capacity = node->rbuf.len;
    size_t frame_len = FRAME_HEADER_LEN + body_len;
    if (frame_len > buffer_capacity) { node->metrics.errors++; return -1; }
    size_t wire_extent = compute_wire_content_len(body_len, spec->mtu_hint, buffer_capacity);

    size_t tx_need = FRAME_HEADER_LEN + wire_extent + RESPONSE_TAIL_PAD;
    if (node->wbuf.len >= tx_need)
        memset(node->wbuf.buf, 0, tx_need);

    node->rbuf.buf[0] = spec->frame_type;
    node->rbuf.buf[1] = (unsigned char)((body_len >> 8) & 0xff);
    node->rbuf.buf[2] = (unsigned char)(body_len & 0xff);
    if (body_len > 0)
        memcpy(node->rbuf.buf + FRAME_HEADER_LEN, body, body_len);

    size_t trail_start = FRAME_HEADER_LEN + wire_extent;
    size_t trail_end = trail_start + RESPONSE_TAIL_PAD;
    if (trail_end > buffer_capacity) trail_end = buffer_capacity;
    if (trail_end > trail_start)
        memset(node->rbuf.buf + trail_start, 0, trail_end - trail_start);

    node->rrec.data = node->rbuf.buf;
    node->rrec.length = (unsigned int)(1 + 2 + body_len);
    node->rrec.type = spec->frame_kind;
    node->rrec.segment_size = FRAME_HEADER_LEN + wire_extent;
    node->rrec.sequence = next_sequence(node);
    if (spec->enable_checksum && wire_extent > 0) {
        size_t chk_end = FRAME_HEADER_LEN + wire_extent;
        if (chk_end > buffer_capacity) chk_end = buffer_capacity;
        node->rrec.sequence = compute_checksum(node->rbuf.buf, chk_end);
    }

    node->metrics.frames_in++;
    node->metrics.bytes_in += body_len;
    return 0;
}

/* Answer an echo request: read the header, copy out the body it asks for,
   send it back. Four steps, each one reasonable on its own. */
static int handle_echo(relay_node_t *node)
{
    parsed_frame_t frame;
    unsigned int padding = RESPONSE_TAIL_PAD;
    unsigned char *body, *response;
    int r, resp_len;

    if (!node->config.echo_enabled) return 0;
    if (parse_inbound_frame(node, &frame) < 0) { node->metrics.errors++; return -1; }
    if (frame.frame_type != CHAN_ECHO_REQ) return 0;
    if (frame.content_length > node->config.max_echo_content) {
        node->metrics.errors++;
        return -1;
    }

    body = malloc(frame.content_length + 1);
    if (!body) return -1;
    if (read_frame_body(node, &frame, body) < 0) {
        free(body);
        node->metrics.errors++;
        return -1;
    }

    response = malloc(FRAME_HEADER_LEN + frame.content_length + padding);
    if (!response) { free(body); return -1; }
    resp_len = encode_response(CHAN_ECHO_RSP, frame.content_length,
                               body, frame.content_length, padding, response);
    node->metrics.echo_count++;
    r = emit_frame(node, CHAN_MGMT, response, resp_len);
    free(body);
    free(response);
    if (r < 0) return r;
    return 0;
}

static int dispatch_frame(relay_node_t *node)
{
    if (!validate_frame_bounds(node)) { node->metrics.errors++; return -1; }
    unsigned char ft = node->rbuf.buf[0];
    if (ft == CHAN_ECHO_REQ) return handle_echo(node);
    node->metrics.errors++;
    return -1;
}

static unsigned int compute_checksum(const unsigned char *data, size_t len)
{
    unsigned int sum = 0;
    for (size_t i = 0; i < len; i++)
        sum += (unsigned int)data[i] * ((unsigned int)i + 1);
    return sum;
}

static int validate_frame_checksum(const unsigned char *data, size_t len, unsigned int expected)
{
    return compute_checksum(data, len) == expected;
}

/* Rust: a method, `SessionContext::next_sequence`. */
static unsigned int next_sequence(relay_node_t *node)
{
    unsigned int seq = node->session.sequence_counter;
    node->session.sequence_counter++;
    return seq;
}

#endif
