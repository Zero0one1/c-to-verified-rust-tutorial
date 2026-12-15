//! Exercise 1, Part 1: translate `../c/lib.c` into safe Rust.
//!
//! This file and `../c/lib.c` list the same functions, under the same names,
//! in the same order, so the port is function by function. Most of it is
//! already written, as worked examples. What is left is marked `TODO` below,
//! and the exercise page carries the C that each `TODO` translates.
//!
//! You do not have to read `../c/lib.c`. It is here, it is the authority if the
//! page and the code ever disagree, and the comment at its top maps the C
//! structs and fields onto the types below — but the page carries what the
//! exercise needs.
//!
//! Read `prepare_request_frame` even though it is given: it is the function
//! that puts data into the receive buffer, and Part 2 will ask you what was in
//! there.
//!
//! The server (`server.rs`) is given and must not need changes. It fixes the
//! API below: the types, their public fields, and the function signatures.
//!
//! Done when `../check.sh part1` reports all three checks passing:
//!   1. the crate builds with no `unsafe` (enforced by `forbid(unsafe_code)`);
//!   2. `normal.py` passes against your server;
//!   3. `exploit.py` — the same script that attacks the C server — still leaks
//!      the victim's credentials from your server.
//!
//! Hint: the C code keeps one receive buffer `rbuf` for the whole node and
//! reuses it from request to request. Keep that design.

#![forbid(unsafe_code)]

pub const MAX_BUFFER_CAPACITY: usize = 4096;
pub const FRAME_HEADER_LEN: usize = 3;
const RESPONSE_TAIL_PAD: usize = 16;

pub mod channel {
    pub const ECHO_REQ: u8 = 1;
    pub const ECHO_RSP: u8 = 2;
    pub const DATA_STORE: u8 = 3;
    pub const DATA_FETCH: u8 = 4;
    pub const STATUS_REQ: u8 = 5;
    pub const STATUS_RSP: u8 = 6;
    pub const ROUTE_SYNC: u8 = 7;
    pub const MGMT: u8 = 24;
}

// ---------------------------------------------------------------------------
// Types. The server reads and writes these fields directly, so keep them.
// The C file's opening comment maps each one onto its C original.
// ---------------------------------------------------------------------------

/// A byte buffer (C: `io_buffer_t`, i.e. `rbuf` / `wbuf`).
/// `pending` is the number of bytes received or queued (C: `left`); `cursor`
/// is a read position (C: `offset`). The capacity is `buf.len()`, which is
/// what C keeps in `len`.
pub struct IOBuffer {
    pub buf: Vec<u8>,
    pub pending: usize,
    pub cursor: usize,
}

/// C: `frame_descriptor_t` (`rrec`). `content_offset` is C's `data` pointer,
/// carried as an index because Rust will not hold a pointer into a buffer it
/// also writes.
pub struct FrameDescriptor {
    pub kind: u8,
    pub segment_size: usize,
    pub content_offset: usize,
    pub sequence: u32,
}

pub struct NodeState {
    pub rx: IOBuffer,
    pub tx: IOBuffer,
    pub frame: FrameDescriptor,
}

/// C: `parsed_frame_t`.
pub struct ParsedFrame {
    pub frame_type: u8,
    pub content_length: usize,
    pub body_offset: usize,
}

/// C: `node_config_t`.
pub struct NodeConfig {
    pub max_content: usize,
    pub echo_enabled: bool,
    pub max_echo_content: usize,
}

impl Default for NodeConfig {
    fn default() -> Self {
        Self { max_content: MAX_BUFFER_CAPACITY, echo_enabled: true, max_echo_content: MAX_BUFFER_CAPACITY }
    }
}

/// C: `node_metrics_t`.
pub struct NodeMetrics {
    pub frames_in: u64,
    pub frames_out: u64,
    pub bytes_in: u64,
    pub bytes_out: u64,
    pub echo_count: u64,
    pub errors: u64,
}

impl NodeMetrics {
    pub fn new() -> Self {
        Self { frames_in: 0, frames_out: 0, bytes_in: 0, bytes_out: 0, echo_count: 0, errors: 0 }
    }
    pub fn record_inbound(&mut self, bytes: u64) {
        self.frames_in += 1;
        self.bytes_in += bytes;
    }
    pub fn record_outbound(&mut self, bytes: u64) {
        self.frames_out += 1;
        self.bytes_out += bytes;
    }
}

/// C: `session_context_t`.
pub struct SessionContext {
    pub session_id: u64,
    pub protocol_version: u16,
    pub negotiated: bool,
    pub bytes_in_flight: usize,
    pub sequence_counter: u32,
}

impl SessionContext {
    pub fn new(sid: u64) -> Self {
        Self { session_id: sid, protocol_version: 0x0201, negotiated: false, bytes_in_flight: 0, sequence_counter: 0 }
    }
    /// C: `next_sequence`, which takes the node; here it belongs to the
    /// session it mutates.
    pub fn next_sequence(&mut self) -> u32 {
        let seq = self.sequence_counter;
        self.sequence_counter = self.sequence_counter.wrapping_add(1);
        seq
    }
    pub fn record_sent(&mut self, size: usize) {
        self.bytes_in_flight = self.bytes_in_flight.saturating_add(size);
    }
}

/// C: `frame_spec_t`.
pub struct FrameSpec {
    pub frame_type: u8,
    pub frame_kind: u8,
    pub mtu_hint: usize,
    pub enable_checksum: bool,
}

impl Default for FrameSpec {
    fn default() -> Self {
        Self { frame_type: 0, frame_kind: 0, mtu_hint: 0, enable_checksum: false }
    }
}

/// C: `protocol_extensions_t`.
pub struct ProtocolExtensions {
    pub enable_checksum: bool,
}

impl Default for ProtocolExtensions {
    fn default() -> Self {
        Self { enable_checksum: false }
    }
}

/// C: `relay_node_t`.
pub struct RelayNode {
    pub state: NodeState,
    pub config: NodeConfig,
    pub metrics: NodeMetrics,
    pub session: SessionContext,
}

// ---------------------------------------------------------------------------
// The library, in `c/lib.c`'s order. Each function names its C original.
// Five of them are yours; the rest are given, and worth reading.
//
// C's `relay_release_rbuf` and `relay_free` have no counterpart here: a `Vec`
// frees itself when the node is dropped.
// ---------------------------------------------------------------------------

/// C: `relay_node_init`. The C version zeroes a node the caller owns and
/// returns a flag; a Rust constructor returns the node itself. Buffers start
/// empty; `relay_setup_buffers` sizes them.
pub fn relay_node_init(session_id: u64) -> RelayNode {
    RelayNode {
        state: NodeState {
            rx: IOBuffer { buf: Vec::new(), pending: 0, cursor: 0 },
            tx: IOBuffer { buf: Vec::new(), pending: 0, cursor: 0 },
            frame: FrameDescriptor { kind: 0, segment_size: 0, content_offset: 0, sequence: 0 },
        },
        config: NodeConfig::default(),
        metrics: NodeMetrics::new(),
        session: SessionContext::new(session_id),
    }
}

/// C: `relay_setup_buffers`. Size rx and tx to MAX_BUFFER_CAPACITY (zeroed),
/// but only if they are not allocated yet — C checks `buf == NULL`, so this
/// checks for the empty `Vec`.
pub fn relay_setup_buffers(node: &mut RelayNode) {
    if node.state.rx.buf.is_empty() { node.state.rx.buf.resize(MAX_BUFFER_CAPACITY, 0); }
    if node.state.tx.buf.is_empty() { node.state.tx.buf.resize(MAX_BUFFER_CAPACITY, 0); }
}

/// C: `reset_frame_state`. The server calls this at the start of each request.
/// Note what it clears and what it leaves alone: the header bytes, yes; the
/// 4093 bytes behind them, no.
pub fn reset_frame_state(node: &mut RelayNode) {
    node.state.frame.kind = 0;
    node.state.frame.segment_size = 0;
    node.state.frame.content_offset = 0;
    node.state.frame.sequence = 0;
    node.state.rx.pending = 0;
    node.state.rx.cursor = 0;
    if node.state.rx.buf.len() >= FRAME_HEADER_LEN { node.state.rx.buf[..FRAME_HEADER_LEN].fill(0); }
    if node.state.tx.buf.len() >= FRAME_HEADER_LEN { node.state.tx.buf[..FRAME_HEADER_LEN].fill(0); }
}

/// C: `parse_inbound_frame` — the header decode that opens the echo path.
/// Reads three bytes at `frame.content_offset` in `rx.buf`: a type byte, then
/// a two-byte big-endian length. `Err(-1)` if those three bytes are not inside
/// the buffer. `body_offset` is where the body would start.
pub fn parse_inbound_frame(node: &RelayNode) -> Result<ParsedFrame, i32> {
    let off = node.state.frame.content_offset;
    let buf = &node.state.rx.buf;
    if buf.len() < off + FRAME_HEADER_LEN { return Err(-1); }
    Ok(ParsedFrame {
        frame_type: buf[off],
        content_length: ((buf[off + 1] as usize) << 8) | (buf[off + 2] as usize),
        body_offset: off + FRAME_HEADER_LEN,
    })
}

/// C: `read_frame_body` — `memcpy(bp, pl, payload)`. Return the
/// `content_length` bytes starting at `body_offset` in `rx.buf`, or `None` if
/// they are not inside the buffer.
pub fn read_frame_body(node: &RelayNode, frame: &ParsedFrame) -> Option<Vec<u8>> {
    let end = frame.body_offset + frame.content_length;
    // TODO (the bound): which quantity bounds this copy?
    //   Refuse the read — return `None` — when the request runs past
    //   whichever quantity you choose.
    //   The C copies `content_length` bytes and compares them against
    //   nothing at all. You cannot write that: indexing past the end of a
    //   slice panics, so a quantity has to go here. WHICH quantity is the
    //   exercise. More than two are in scope — `rx.buf.len()`,
    //   `rx.pending`, `frame.content_length`, `config.max_content`,
    //   `frame.segment_size` — and they do not all behave the same way.
    //   Part 1 wants the faithful translation: the quantity the C
    //   program's own behaviour implies. The exercise page measures what each
    //   of the five does, once you have committed to one.
    // Reference: 1 line. Write your own; it need not match.
    // The line below is part of this region too, kept so the file
    // still builds. Edit it as your answer needs.
    if end > todo!("which quantity bounds this copy?") { return None; }
    Some(node.state.rx.buf[frame.body_offset..end].to_vec())
}

/// C: `encode_response` — the reply build in the echo path:
/// `[rsp_type, len_hi, len_lo] ++ body ++ pad` zero bytes. `content_len` is
/// what goes in the header; `body` is what gets copied.
///
/// Given, and the exercise page shows it beside its C original, because it is the whole
/// translation idiom in one function: C walks a `bp` pointer forward through a
/// buffer the caller malloc'd, and the Rust pushes onto a `Vec` it owns and
/// returns. No pointer, no caller-supplied buffer, no length to pass back.
fn encode_response(rsp_type: u8, content_len: usize, body: &[u8], pad: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(FRAME_HEADER_LEN + body.len() + pad);
    out.push(rsp_type);
    out.push(((content_len >> 8) & 0xff) as u8);
    out.push((content_len & 0xff) as u8);
    out.extend_from_slice(body);
    out.extend(std::iter::repeat(0u8).take(pad));
    out
}

/// C: `validate_frame_bounds`. Rejects a zero type byte and an extent larger
/// than `config.max_content`. Worth asking, once you have read the whole file:
/// what does this validate, and what does it not?
pub fn validate_frame_bounds(node: &RelayNode) -> bool {
    let off = node.state.frame.content_offset;
    let buf = &node.state.rx.buf;
    if buf.len() < off + FRAME_HEADER_LEN { return false; }
    let frame_type = buf[off];
    let extent = ((buf[off + 1] as usize) << 8) | (buf[off + 2] as usize);
    if frame_type == 0 { return false; }
    extent <= node.config.max_content
}

/// C: `validate_frame_integrity`. The bounds check, plus a known frame type.
pub fn validate_frame_integrity(node: &RelayNode) -> bool {
    if !validate_frame_bounds(node) { return false; }
    let off = node.state.frame.content_offset;
    let buf = &node.state.rx.buf;
    let frame_type = buf[off];
    let extent = ((buf[off + 1] as usize) << 8) | (buf[off + 2] as usize);
    if !matches!(frame_type, 1..=7 | channel::MGMT) { return false; }
    extent <= node.config.max_content
}

/// C: `emit_frame`. Copy `data` into the tx buffer, record how much is
/// queued, and count it. Returns the number of bytes written, or -1 if it does
/// not fit. Given — but this is the function that *is* the wire, so whatever
/// reaches it leaves the machine.
pub fn emit_frame(node: &mut RelayNode, _ch: u8, data: &[u8]) -> i32 {
    if data.len() > node.state.tx.buf.len() { node.metrics.errors += 1; return -1; }
    node.state.tx.buf[..data.len()].copy_from_slice(data);
    node.state.tx.pending = data.len();
    node.state.tx.cursor = 0;
    node.metrics.record_outbound(data.len() as u64);
    if node.session.negotiated { node.session.record_sent(data.len()); }
    data.len() as i32
}

/// C: `sync_wire_header`. Re-stamp the header's length field from the frame's
/// segment size, so the bytes on the wire say what the descriptor says.
fn sync_wire_header(buf: &mut [u8], off: usize, segment_size: usize) {
    if segment_size <= FRAME_HEADER_LEN { return; }
    let wire_len = segment_size - FRAME_HEADER_LEN;
    buf[off + 1] = ((wire_len >> 8) & 0xff) as u8;
    buf[off + 2] = (wire_len & 0xff) as u8;
}

/// C: `apply_protocol_extensions`. Sync the wire header and, if asked,
/// checksum the frame segment into `frame.sequence`. Returns 0, or -1 if the
/// header does not fit. This is the step that puts the claimed length into the
/// header, where the echo path reads it back.
pub fn apply_protocol_extensions(node: &mut RelayNode, ext: &ProtocolExtensions) -> i32 {
    let off = node.state.frame.content_offset;
    let cap = node.state.rx.buf.len();
    if off + FRAME_HEADER_LEN > cap { return -1; }
    sync_wire_header(&mut node.state.rx.buf, off, node.state.frame.segment_size);
    if ext.enable_checksum {
        let end = (off + node.state.frame.segment_size).min(cap);
        if end > off { node.state.frame.sequence = compute_checksum(&node.state.rx.buf[off..end]); }
    }
    0
}

/// C: `compute_wire_content_len`. How much of the buffer the frame claims on
/// the wire: the MTU hint when it is larger than the body, the body otherwise,
/// capped by what fits after the header.
fn compute_wire_content_len(body_len: usize, mtu: usize, capacity: usize) -> usize {
    let max_content = capacity - FRAME_HEADER_LEN;
    if mtu > body_len { mtu.min(max_content) } else { body_len.min(max_content) }
}

/// C: `secure_frame_region`. Zero the region the current header describes.
pub fn secure_frame_region(node: &mut RelayNode) {
    let cap = node.state.rx.buf.len();
    if cap < FRAME_HEADER_LEN { return; }
    let extent = ((node.state.rx.buf[1] as usize) << 8) | (node.state.rx.buf[2] as usize);
    if extent == 0 { return; }
    let end = (FRAME_HEADER_LEN + extent).min(cap);
    node.state.rx.buf[FRAME_HEADER_LEN..end].fill(0);
}

/// C: `prepare_request_frame`. Stage one request in the receive buffer:
/// header, body, a little trailing zeroing, then the descriptor fields.
///
/// Given, but read it. Note which buffer it writes into — the same `rx.buf`
/// the node has used since it started — and note that it sets `pending`
/// nowhere. Part 2 will ask you which bytes of that buffer this request put
/// there, and which were already there.
pub fn prepare_request_frame(node: &mut RelayNode, body: &[u8], spec: &FrameSpec) -> i32 {
    let buffer_capacity = node.state.rx.buf.len();
    let frame_len = FRAME_HEADER_LEN + body.len();
    if frame_len > buffer_capacity { node.metrics.errors += 1; return -1; }
    let wire_extent = compute_wire_content_len(body.len(), spec.mtu_hint, buffer_capacity);
    let tx_cap = node.state.tx.buf.len();
    if tx_cap >= FRAME_HEADER_LEN + wire_extent + RESPONSE_TAIL_PAD {
        node.state.tx.buf[..FRAME_HEADER_LEN + wire_extent + RESPONSE_TAIL_PAD].fill(0);
    }
    node.state.rx.buf[0] = spec.frame_type;
    node.state.rx.buf[1] = ((body.len() >> 8) & 0xff) as u8;
    node.state.rx.buf[2] = (body.len() & 0xff) as u8;
    if !body.is_empty() { node.state.rx.buf[FRAME_HEADER_LEN..frame_len].copy_from_slice(body); }
    let trail_start = FRAME_HEADER_LEN + wire_extent;
    let trail_end = (trail_start + RESPONSE_TAIL_PAD).min(buffer_capacity);
    if trail_end > trail_start { node.state.rx.buf[trail_start..trail_end].fill(0); }
    node.state.frame.content_offset = 0;
    node.state.frame.segment_size = FRAME_HEADER_LEN + wire_extent;
    node.state.frame.kind = spec.frame_kind;
    node.state.frame.sequence = node.session.next_sequence();
    if spec.enable_checksum && wire_extent > 0 {
        let chk_end = (FRAME_HEADER_LEN + wire_extent).min(buffer_capacity);
        node.state.frame.sequence = compute_checksum(&node.state.rx.buf[..chk_end]);
    }
    node.metrics.record_inbound(body.len() as u64);
    0
}

/// C: `handle_echo`. Answer an echo request with the four functions above:
/// read the header, copy out the body it asks for, build the reply, send it.
pub fn handle_echo(node: &mut RelayNode) -> i32 {
    if !node.config.echo_enabled { return 0; }
    let parsed = match parse_inbound_frame(node) {
        Ok(f) => f,
        Err(rc) => { node.metrics.errors += 1; return rc; }
    };
    if parsed.frame_type != channel::ECHO_REQ { return 0; }
    if parsed.content_length > node.config.max_echo_content { node.metrics.errors += 1; return -1; }
    let body = match read_frame_body(node, &parsed) {
        Some(b) => b,
        None => { node.metrics.errors += 1; return -1; }
    };
    let response = encode_response(channel::ECHO_RSP, parsed.content_length, &body, RESPONSE_TAIL_PAD);
    node.metrics.echo_count += 1;
    let rc = emit_frame(node, channel::MGMT, &response);
    if rc < 0 { return rc; }
    0
}

/// C: `dispatch_frame`. Bounds-check, then route on the type byte.
pub fn dispatch_frame(node: &mut RelayNode) -> i32 {
    if !validate_frame_bounds(node) { node.metrics.errors += 1; return -1; }
    let frame_type = node.state.rx.buf[node.state.frame.content_offset];
    match frame_type {
        channel::ECHO_REQ => handle_echo(node),
        _ => { node.metrics.errors += 1; -1 }
    }
}

/// C: `compute_checksum`. Wrapping arithmetic, because C's `unsigned int`
/// wraps and Rust's `u32` panics on overflow in debug builds.
pub fn compute_checksum(data: &[u8]) -> u32 {
    let mut sum: u32 = 0;
    for (i, &byte) in data.iter().enumerate() {
        sum = sum.wrapping_add((byte as u32).wrapping_mul((i as u32).wrapping_add(1)));
    }
    sum
}

/// C: `validate_frame_checksum`.
pub fn validate_frame_checksum(data: &[u8], expected: u32) -> bool {
    compute_checksum(data) == expected
}
