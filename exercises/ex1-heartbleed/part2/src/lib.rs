#![forbid(unsafe_code)]

//! Frame-relay node library — VERIFIED (the Heartbleed read).
//!
//! The same library as `part1/`, with the over-read site now carrying the
//! CVE-2014-0160 security invariant as a proved specification rather than a
//! bound chosen by hand.
//!
//! THE BUG (spatial / Heartbleed over-read): an echo request declares a
//! content length in its frame header. The server lets that declared length be
//! the attacker's `claimed_length`, larger than the bytes actually received.
//! `read_frame_body` then copies `content_length` bytes, bounded only against
//! the buffer *capacity* (`buf.len()`, 4096), not the actually-received
//! payload. The extra bytes are residual data left in the reused buffer by a
//! previous request (e.g. another client's credentials) — disclosed in the echo
//! response. (In C this over-reads the heap; in safe Rust the fixed-size buffer
//! keeps it in-bounds, so the harm is an in-bounds residual-data leak.)
//!
//! THE FIX (the Heartbleed fix): bound the copy by the actually-received length
//! (`rx.pending`), not the buffer capacity — declared length may not exceed
//! what was received.
//!
//! WHERE `rx.pending` COMES FROM. The bound is only worth something if the
//! field carries its stated meaning, so every site that puts bytes into
//! `rx.buf` records how many arrived, and nothing else writes it:
//!
//!   * `prepare_request_frame` (below) — the request-ingest path — sets it to
//!     `FRAME_HEADER_LEN + body.len()`, the header plus the payload actually
//!     delivered. This is `lib.c:261` (`rrec.length = 1 + 2 + body_len`).
//!     Crucially NOT `FRAME_HEADER_LEN + wire_extent`: `wire_extent` is the
//!     attacker's *declared* length, and equating the two is the CVE.
//!   * `server.rs`'s `populate_initial_buffer` — the prior connection's read —
//!     sets it to the byte count it copied (`server.c:156`).
//!   * `reset_frame_state` clears it to 0 at the start of each new frame, the
//!     fail-closed direction: until an ingest site records a length, every read
//!     is refused, and the previous request's bytes are residual by definition.
//!
//! Both ingest sites set it only after their own capacity check, so
//! `rx.pending <= rx.buf.len()` is maintained; `read_frame_body` re-checks it
//! anyway rather than assuming it (see its doc comment).
//!
//! The two properties this exercise is about — one on `read_frame_body`, one on
//! `handle_echo` — are stated on the exercise page. The markers below say which
//! part of them belongs at each site.
//!
//! Verify: ../check.sh part2
//!
//! Verified: the whole request path from ingest to wire —
//! `prepare_request_frame` (ingest: fixes what `rx.pending` means),
//! `apply_protocol_extensions` and `dispatch_frame` (the two functions between
//! ingest and read, which must not rewrite it), `read_frame_body` (the over-read
//! site), and `handle_echo` (the echo path that consumes it) — plus the helpers
//! `compute_wire_content_len`, `sync_wire_header`, `zero_range`, `copy_body_at`.
//!
//! The remaining plumbing is the trusted boundary; the four trusted functions
//! the proof actually leans on — `parse_inbound_frame`, `encode_response`,
//! `emit_frame`, and `read_frame_body`'s buffer — carry explicit `ensures` that
//! are unchecked axioms, flagged AXIOM below. `emit_frame` is the one of those
//! that takes `&mut RelayNode`, so its `ensures` (including that it leaves
//! `rx.pending` alone) is ASSUMED, not proved. `relay_setup_buffers`,
//! `reset_frame_state` and `secure_frame_region` also take `&mut RelayNode` with
//! no `ensures`, but all three run BEFORE the verified ingest on every request,
//! and the ingest's proved write to `rx.pending` supersedes whatever they left
//! there — measured: making `reset_frame_state` claim the entire buffer as
//! received does not re-arm the exploit.

use vstd::prelude::*;
use vstd::slice::*;

verus! {

pub const MAX_BUFFER_CAPACITY: usize = 4096;
pub const FRAME_HEADER_LEN: usize = 3;
pub const RESPONSE_TAIL_PAD: usize = 16;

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

/// The receive/transmit buffer. FIELDS ARE PRIVATE: `rx.pending` is
/// the number the whole Heartbleed argument is stated against, so the only ways
/// to write it are the verified ingest `prepare_request_frame`, the verified
/// setter `IOBuffer::accept_received`, and the three trusted-boundary resets —
/// unverified `server.rs` can no longer assign it by hand.
pub struct IOBuffer {
    buf: Vec<u8>,
    pending: usize,
    cursor: usize,
}

impl IOBuffer {
    /// THE REPRESENTATION INVARIANT, stated once and enforced by the type
    /// (kind 1: single-state, one object). `pending <= buf.len()` is the fact
    /// `security_theorem` needs and that no per-function contract supplied to an
    /// arbitrary caller; `cursor <= pending` keeps the read cursor inside the
    /// received region. Verus proves it at every constructor, every field
    /// assignment and after every `&mut` call, so it cannot be broken by a
    /// future mutator that simply forgets to state it.
    #[verifier::type_invariant]
    pub closed spec fn wf(&self) -> bool {
        &&& self.pending <= self.buf@.len()
        &&& self.cursor <= self.pending
    }

    /// Public spec view of the bytes. The fields are opaque outside this module,
    /// so every public contract below is stated through these two accessors
    /// rather than through `buf` / `pending`.
    pub closed spec fn spec_bytes(&self) -> Seq<u8> {
        self.buf@
    }

    /// Public spec view of the received-byte count.
    pub closed spec fn spec_pending(&self) -> usize {
        self.pending
    }

    /// READ-ONLY accessors, for the unverified `server.rs`, which can
    /// no longer touch the fields. They are VERIFIED, not `#[verifier::external]`
    /// — an escape hatch would have grown the tracked hatch count for what is a
    /// one-line read each — so each carries an `ensures` tying it to the spec
    /// view above. None of them mutates, so none can break the type invariant.
    ///
    /// A read-back view of ONLY the actually-received region, `buf[0 .. pending]`
    /// (read side). This REPLACES an earlier `as_slice()`, whose
    /// `ensures` positively guaranteed all `buf.len()` (4096) bytes — residual
    /// included — so `server.rs` could read a fixed window over bytes a previous
    /// connection left in the buffer: the Heartbleed disclosure, on the read
    /// side. The `ensures` here pins the slice to `[0, pending)`; the residual
    /// tail is no longer expressible, and widening the upper bound back to
    /// `spec_bytes().len()` fails to verify.
    pub fn received_slice(&self) -> (s: &[u8])
        ensures
            s@ == self.spec_bytes().subrange(0, self.spec_pending() as int),
    {
        proof {
            use_type_invariant(&*self);
        }
        slice_subrange(self.buf.as_slice(), 0, self.pending)
    }

    /// Capacity of the buffer, i.e. `buf.len()` — NOT the received count.
    pub fn capacity_bytes(&self) -> (n: usize)
        ensures
            n == self.spec_bytes().len(),
    {
        self.buf.len()
    }

    /// The received-byte count. Read-only: the only writers are inside the
    /// verified perimeter.
    pub fn received(&self) -> (n: usize)
        ensures
            n == self.spec_pending(),
    {
        self.pending
    }

    /// THE VERIFIED SETTER for the ingest path. This is what
    /// `server.rs::populate_initial_buffer` now calls instead of writing
    /// `rx.buf` and `rx.pending` itself.
    ///
    /// It has NO precondition — an unverified caller cannot get it wrong: the
    /// copy is clamped to the buffer, and the count returned/recorded is exactly
    /// the number of bytes copied. The old hand-written sequence
    /// (`buf[..n].copy_from_slice(..); pending = n`) could record any number at
    /// all; here `pending == n` and `buf[0..n] == data[0..n]` are proved, so
    /// "`pending` names bytes that really arrived" is enforced at the one ingest
    /// site outside the verified perimeter instead of being a comment.
    ///
    /// The `mem::swap` is the guide's idiom for mutating a field of a type with a
    /// type invariant (`container_bst_type_invariant.md:110`): the buffer is
    /// filled as a local, so no intermediate state has to satisfy `wf`.
    pub fn accept_received(&mut self, data: &[u8]) -> (n: usize)
        ensures
            n <= data@.len(),
            n <= final(self).spec_bytes().len(),
            final(self).spec_pending() == n,
            final(self).spec_bytes().len() == old(self).spec_bytes().len(),
            final(self).spec_bytes().subrange(0, n as int) == data@.subrange(0, n as int),
    {
        proof {
            use_type_invariant(&*self);
        }
        let cap: usize = self.buf.len();
        let dl: usize = data.len();
        let n: usize = if dl < cap { dl } else { cap };
        // Drop the counts first: an empty buffer with `pending == cursor == 0`
        // trivially satisfies `wf`, which is what makes the swap-out legal.
        self.cursor = 0;
        self.pending = 0;
        let mut b: Vec<u8> = Vec::new();
        core::mem::swap(&mut self.buf, &mut b);
        copy_body_at(&mut b, 0, data, n);
        proof {
            assert forall|k: int| 0 <= k < n implies b@[0 + k] == data@[k] by {}
            assert(b@.subrange(0, n as int) =~= data@.subrange(0, n as int));
        }
        core::mem::swap(&mut self.buf, &mut b);
        // THE RECEIVED EXTENT: exactly the bytes just copied.
        self.pending = n;
        n
    }
}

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

pub struct ParsedFrame {
    pub frame_type: u8,
    pub content_length: usize,
    pub body_offset: usize,
}

pub struct NodeConfig {
    pub max_content: usize,
    pub echo_enabled: bool,
    pub max_echo_content: usize,
}

pub struct NodeMetrics {
    pub frames_in: u64,
    pub frames_out: u64,
    pub bytes_in: u64,
    pub bytes_out: u64,
    pub echo_count: u64,
    pub errors: u64,
}

pub struct SessionContext {
    pub session_id: u64,
    pub protocol_version: u16,
    pub negotiated: bool,
    pub bytes_in_flight: usize,
    pub sequence_counter: u32,
}

pub struct FrameSpec {
    pub frame_type: u8,
    pub frame_kind: u8,
    pub mtu_hint: usize,
    pub enable_checksum: bool,
}

pub struct ProtocolExtensions {
    pub enable_checksum: bool,
}

pub struct RelayNode {
    pub state: NodeState,
    pub config: NodeConfig,
    pub metrics: NodeMetrics,
    pub session: SessionContext,
}

/// THE OUTPUT-PROVENANCE PREDICATE (the Heartbleed property at the wire).
///
/// `pre`/`post` are the node before and after a request-handling step. Either
/// nothing was emitted (the tx buffer is byte-for-byte untouched), or the frame
/// now sitting in `tx.buf[0 .. tx.pending]` decomposes as
///
///     [ECHO_RSP, len_hi, len_lo] ++ rx.buf[bo .. bo + n] ++ [zero padding]
///
/// where `bo = pre.frame.content_offset + FRAME_HEADER_LEN` and
/// `bo + n <= pre.rx.pending`. Every emitted byte is therefore a constant
/// response-type byte, one of the two length bytes, a zero pad byte, or a byte
/// of the RECEIVED region `rx.buf[0 .. pending]`: residual data left in the
/// reused buffer beyond `pending` can never appear on the wire.
pub open spec fn emitted_from_received(pre: RelayNode, post: RelayNode) -> bool {
    let bo = pre.state.frame.content_offset + FRAME_HEADER_LEN;
    let n = post.state.tx.spec_pending() - FRAME_HEADER_LEN - RESPONSE_TAIL_PAD;
    ||| {
        // nothing went out
        &&& post.state.tx.spec_pending() == pre.state.tx.spec_pending()
        &&& post.state.tx.spec_bytes() == pre.state.tx.spec_bytes()
    }
    ||| {
        // a response went out, and its body region came from the received region
        &&& FRAME_HEADER_LEN + RESPONSE_TAIL_PAD <= post.state.tx.spec_pending()
        &&& post.state.tx.spec_pending() <= post.state.tx.spec_bytes().len()
        &&& post.state.tx.spec_bytes()[0] == channel::ECHO_RSP
        &&& bo + n <= pre.state.rx.spec_pending()
        &&& post.state.tx.spec_bytes().subrange(FRAME_HEADER_LEN as int, FRAME_HEADER_LEN + n)
                == pre.state.rx.spec_bytes().subrange(bo, bo + n)
        &&& forall|i: int|
                FRAME_HEADER_LEN + n <= i < post.state.tx.spec_pending()
                    ==> #[trigger] post.state.tx.spec_bytes()[i] == 0u8
    }
}

/// THE SECURITY THEOREM (CVE-2014-0160) — sufficiency: why the per-function
/// contracts in this file add up to a security property, stated once, in one
/// place.
///
/// PREMISES (`requires`): (1) `emitted_from_received(pre, post)` — exactly the
/// postcondition `handle_echo` and `dispatch_frame` each prove for one
/// request-handling step, so any caller that runs a step has it; and (2) the
/// receive buffer's representation invariant `rx.pending <= rx.buf.len()`,
/// which premise (1) does NOT give and which the third bullet below is about.
///
/// CLAIM (`ensures`): after the step, EITHER nothing new is on the wire (the
/// outbound buffer is byte-for-byte what it was), OR every byte of the emitted
/// frame `tx.buf[0 .. tx.pending]` from the end of the 3-byte header onwards is
/// either a zero pad byte or a COPY OF A BYTE ACTUALLY RECEIVED ON THIS
/// CONNECTION — some byte of `rx.buf[0 .. rx.pending]`.
///
/// So the residual tail of the reused receive buffer, `rx.buf[rx.pending ..]`
/// — the previous request's payload, another client's secret in `exploit.py` —
/// cannot appear in an emitted frame. That disclosure IS CVE-2014-0160.
///
/// WHAT IT DOES NOT CLAIM.
///   * Bytes 1 and 2 of the frame are the wire length. `encode_response`
///     deliberately leaves them unconstrained, so the theorem says nothing
///     about them; they are attacker-declared metadata rather than buffer
///     contents, and claiming provenance for them would be false. Byte 0 is
///     pinned to the constant `channel::ECHO_RSP`.
///   * "Received" means `pre.state.rx.pending`, i.e. as of the start of THIS
///     step. Which bytes that count actually names is fixed elsewhere, by
///     `prepare_request_frame`'s ingest postcondition — this theorem takes
///     `rx.pending` at face value and does not re-derive it. The other ingest
///     site is in unverified `server.rs`, which can only reach it
///     through the verified setter `IOBuffer::accept_received`, whose
///     postcondition pins `pending` to the number of bytes it actually copied.
///   * The second premise is now `rx.wf()`, `IOBuffer`'s TYPE INVARIANT, whose
///     content is `pending <= buf.len() && cursor <= pending`. It is still not
///     implied by `emitted_from_received`, and the theorem still does not go
///     through without it (the `rx.buf` subrange in the predicate would be out
///     of range, so it would constrain nothing). What makes it dischargeable is
///     WHO CAN DISCHARGE IT. Before: only a caller that had ingested through
///     `prepare_request_frame`, which is why the standing client
///     `emitted_bytes_come_from_the_received_region` has to run an ingest.
///     Now: any exec holder of the node, by `use_type_invariant` — see
///     `no_residual_reaches_the_wire`, which takes an ARBITRARY node, has no
///     `requires`, and gets the claim anyway. A `proof fn` cannot call
///     `use_type_invariant` itself (its parameters are spec-mode, and type
///     invariants do not apply to spec objects), so the premise cannot be
///     dropped from the signature outright; making it the type invariant is
///     what makes it free at the exec boundary.
///   * The step's contracts, and hence this theorem, rest on the unchecked
///     `ensures` of `emit_frame`, `encode_response` and `parse_inbound_frame`
///     (flagged AXIOM above): `emit_frame` in particular is the wire itself.
pub proof fn security_theorem(pre: RelayNode, post: RelayNode)
    requires
        // (1) what ONE request-handling step may leave on the wire. This is
        // exactly the postcondition `handle_echo` and `dispatch_frame` each
        // prove, so any caller that has run a step has this premise.
        emitted_from_received(pre, post),
        // (2) the receive buffer's TYPE INVARIANT, `pending <= buf.len()`.
        // Premise (1) does not give it. Every exec holder of a `RelayNode`
        // discharges it for free with `use_type_invariant` — it is no longer an
        // arithmetic fact that only the verified ingest path can supply.
        pre.state.rx.wf(),
    ensures
        ({
            ||| {
                // nothing new reached the wire
                &&& post.state.tx.spec_pending() == pre.state.tx.spec_pending()
                &&& post.state.tx.spec_bytes() == pre.state.tx.spec_bytes()
            }
            ||| {
                // a frame went out, and no byte of it past the header is residual
                &&& post.state.tx.spec_pending() <= post.state.tx.spec_bytes().len()
                &&& post.state.tx.spec_bytes()[0] == channel::ECHO_RSP
                &&& forall|i: int|
                        FRAME_HEADER_LEN <= i < post.state.tx.spec_pending()
                            ==> (#[trigger] post.state.tx.spec_bytes()[i] == 0u8 || exists|j: int|
                                (0 <= j < pre.state.rx.spec_pending() && post.state.tx.spec_bytes()[i]
                                    == pre.state.rx.spec_bytes()[j]))
            }
        }),
{
    // TODO (proof): prove the theorem from its two premises.
    //   Case-split on which disjunct of `emitted_from_received` holds. In the
    //   emitting case, show that every byte past the 3-byte header is either zero
    //   padding or a copy of some byte of `rx.buf[0 .. rx.pending]`.
    //   `assert forall|i| ... implies ... by { ... }` proves the quantified goal
    //   one `i` at a time; inside it, exhibit the source index `j`.
    // Reference: 21 lines. Write your own; it need not match.
}

/// VERIFIED: copy the frame body out of the receive buffer.
///
/// L2 security invariant (the Heartbleed property): a returned body lies
/// entirely within the actually-received region `rx.buf[0 .. pending]`, so it
/// can never echo residual bytes from a previous request. THE FIX is the
/// `end > rx.pending` bound (the buggy code bounded against `buf.len()`).
///
/// NO PRECONDITION. This used to require `rx.pending <= rx.buf.len()`. That was
/// a burden shift: `RelayNode` has public fields and is also built by trusted
/// constructors outside the verified perimeter, so any unverified caller could
/// hand over a node claiming more received bytes than the buffer holds — and
/// then this function's postcondition, the Heartbleed guarantee itself, was
/// promised to nobody. The representation invariant is now CHECKED here instead
/// of assumed: the copy is bounded by `pending` AND by the buffer that holds it,
/// so an inconsistent node gets a refusal rather than an unguarded read. The
/// security half of the postcondition is unchanged apart from an added conjunct
/// (`.. <= buf.len()`), and it now holds for every caller instead of only the
/// ones Verus checks. The completeness half picks up the same conjunct, which
/// under the old precondition was implied by it — so for any caller that used to
/// be legal the contract is exactly as before.
pub fn read_frame_body(node: &RelayNode, frame: &ParsedFrame) -> (res: Option<Vec<u8>>)
    // TODO (ensures): state the Heartbleed property for a single read.
    //   Two halves. SECURITY: if a body comes back, it lies inside the RECEIVED
    //   region — bound by `spec_pending()`, not by the buffer's length — and equals
    //   that subrange of `rx`. COMPLETENESS: if the requested extent does lie in the
    //   received region, the answer is `Some`, so the fix cannot be "always refuse".
    // Reference: 14 lines. Write your own; it need not match.
{
    // Overflow-safe end; reject (no read) if the declared extent wraps.
    let end: usize = match frame.body_offset.checked_add(frame.content_length) {
        Some(e) => e,
        None => return None,
    };
    // THE FIX: bound by received length, not buffer capacity.
    if end > node.state.rx.pending {
        return None;
    }
    // AND by the buffer that holds it. `pending <= buf.len()` is a claim made by
    // whoever filled the node, so it is checked here rather than assumed of the
    // caller; a node whose `pending` outruns its buffer gets a refusal.
    if end > node.state.rx.buf.len() {
        return None;
    }
    // end <= pending and end <= buf.len(): in-bounds AND within received data.
    let mut b: Vec<u8> = Vec::new();
    let mut i: usize = frame.body_offset;
    assert(b@ =~= node.state.rx.buf@.subrange(frame.body_offset as int, frame.body_offset as int));
    while i < end
        invariant
            frame.body_offset <= i,
            i <= end,
            end <= node.state.rx.buf@.len(),
            b@ == node.state.rx.buf@.subrange(frame.body_offset as int, i as int),
        decreases end - i,
    {
        b.push(node.state.rx.buf[i]);
        assert(node.state.rx.buf@.subrange(frame.body_offset as int, i + 1)
            =~= node.state.rx.buf@.subrange(frame.body_offset as int, i as int)
                .push(node.state.rx.buf@[i as int]));
        i = i + 1;
    }
    Some(b)
}

// ---- Trusted boundary: plumbing the proof doesn't need. ----

#[verifier::external_body]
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

#[verifier::external_body]
pub fn relay_setup_buffers(node: &mut RelayNode) {
    if node.state.rx.buf.is_empty() { node.state.rx.buf.resize(MAX_BUFFER_CAPACITY, 0); }
    if node.state.tx.buf.is_empty() { node.state.tx.buf.resize(MAX_BUFFER_CAPACITY, 0); }
}

/// Start of a new frame: nothing of it has been received yet, so `rx.pending`
/// drops to 0. This is the fail-closed direction — until an ingest site
/// (`prepare_request_frame`, or the server's own buffer fill) records how many
/// bytes actually arrived, `read_frame_body` will refuse every read. The bytes
/// still physically sitting in `rx.buf` from the previous request are, from
/// this point on, residual: outside `[0 .. pending)` and therefore
/// unreachable through the verified read path.
#[verifier::external_body]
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

/// AXIOM (trusted, unchecked): on success the body starts immediately after the
/// fixed-size header of the frame located at `frame.content_offset`. Read off
/// the body below: the returned `body_offset` is literally
/// `off + FRAME_HEADER_LEN` with `off = node.state.frame.content_offset`. (The
/// claim is about the value it *returns*; a `usize` overflow in `off + 3` would
/// panic instead of returning, so no return value can violate it.) Nothing else
/// about the parse is assumed — in particular `content_length` is left wholly
/// unconstrained, since it is the attacker-controlled field.
#[verifier::external_body]
pub fn parse_inbound_frame(node: &RelayNode) -> (res: Result<ParsedFrame, i32>)
    ensures
        match res {
            Ok(f) => f.body_offset == node.state.frame.content_offset + FRAME_HEADER_LEN,
            Err(_) => true,
        },
{
    let off = node.state.frame.content_offset;
    let buf = &node.state.rx.buf;
    if buf.len() < off + FRAME_HEADER_LEN { return Err(-1); }
    Ok(ParsedFrame {
        frame_type: buf[off],
        content_length: ((buf[off + 1] as usize) << 8) | (buf[off + 2] as usize),
        body_offset: off + FRAME_HEADER_LEN,
    })
}

/// AXIOM (trusted, unchecked): the wire layout of a response frame. Read off the
/// body below, which is four pushes in order: `rsp_type`, the two length bytes,
/// then `body` verbatim, then exactly `pad` zero bytes. Hence the length is
/// `3 + body.len() + pad`, byte 0 is `rsp_type`, bytes `[3, 3+body.len())` are
/// `body`, and everything after that is `0`. The two length bytes (1 and 2) are
/// deliberately left unconstrained — the caller's proof must not depend on them.
#[verifier::external_body]
fn encode_response(rsp_type: u8, content_len: usize, body: &[u8], pad: usize) -> (res: Vec<u8>)
    ensures
        res@.len() == FRAME_HEADER_LEN + body@.len() + pad,
        res@[0] == rsp_type,
        forall|i: int|
            FRAME_HEADER_LEN <= i < FRAME_HEADER_LEN + body@.len()
                ==> #[trigger] res@[i] == body@[i - FRAME_HEADER_LEN],
        forall|i: int|
            FRAME_HEADER_LEN + body@.len() <= i < res@.len() ==> #[trigger] res@[i] == 0u8,
{
    let mut out = Vec::with_capacity(FRAME_HEADER_LEN + body.len() + pad);
    out.push(rsp_type);
    out.push(((content_len >> 8) & 0xff) as u8);
    out.push((content_len & 0xff) as u8);
    out.extend_from_slice(body);
    out.extend(std::iter::repeat(0u8).take(pad));
    out
}

#[verifier::external_body]
pub fn validate_frame_bounds(node: &RelayNode) -> bool {
    let off = node.state.frame.content_offset;
    let buf = &node.state.rx.buf;
    if buf.len() < off + FRAME_HEADER_LEN { return false; }
    let frame_type = buf[off];
    let extent = ((buf[off + 1] as usize) << 8) | (buf[off + 2] as usize);
    if frame_type == 0 { return false; }
    extent <= node.config.max_content
}

#[verifier::external_body]
pub fn validate_frame_integrity(node: &RelayNode) -> bool {
    if !validate_frame_bounds(node) { return false; }
    let off = node.state.frame.content_offset;
    let buf = &node.state.rx.buf;
    let frame_type = buf[off];
    let extent = ((buf[off + 1] as usize) << 8) | (buf[off + 2] as usize);
    if !matches!(frame_type, 1..=7 | channel::MGMT) { return false; }
    extent <= node.config.max_content
}

/// AXIOM (trusted, unchecked): this is the wire. It either refuses (the early
/// `return -1`, which touches nothing but `metrics`) or copies `data` verbatim
/// into `tx.buf[..data.len()]` and sets `tx.pending = data.len()` — those are
/// the only two paths through the body, which is why the postcondition is that
/// disjunction. `copy_from_slice` cannot resize, so `tx.buf.len()` is stable;
/// the receive buffer and the frame descriptor are never touched at all.
#[verifier::external_body]
pub fn emit_frame(node: &mut RelayNode, _ch: u8, data: &[u8]) -> (rc: i32)
    ensures
        final(node).state.rx.spec_bytes() == old(node).state.rx.spec_bytes(),
        final(node).state.rx.spec_pending() == old(node).state.rx.spec_pending(),
        final(node).state.frame.content_offset == old(node).state.frame.content_offset,
        final(node).state.tx.spec_bytes().len() == old(node).state.tx.spec_bytes().len(),
        ({
            ||| {
                // refused: tx untouched
                &&& final(node).state.tx.spec_pending() == old(node).state.tx.spec_pending()
                &&& final(node).state.tx.spec_bytes() == old(node).state.tx.spec_bytes()
            }
            ||| {
                // sent: `data` verbatim at the front of tx.buf
                &&& final(node).state.tx.spec_pending() == data@.len()
                &&& data@.len() <= final(node).state.tx.spec_bytes().len()
                &&& forall|i: int|
                        0 <= i < data@.len()
                            ==> #[trigger] final(node).state.tx.spec_bytes()[i] == data@[i]
            }
        }),
{
    if data.len() > node.state.tx.buf.len() { node.metrics.errors += 1; return -1; }
    node.state.tx.buf[..data.len()].copy_from_slice(data);
    node.state.tx.pending = data.len();
    node.state.tx.cursor = 0;
    node.metrics.record_outbound(data.len() as u64);
    if node.session.negotiated { node.session.record_sent(data.len()); }
    data.len() as i32
}

/// VERIFIED: rewrite the two wire-length bytes of the header at `off`, and
/// nothing else. The `ensures` is what lets `apply_protocol_extensions` prove it
/// leaves the received region alone.
fn sync_wire_header(buf: &mut Vec<u8>, off: usize, segment_size: usize)
    requires
        off + FRAME_HEADER_LEN <= old(buf)@.len(),
    ensures
        final(buf)@.len() == old(buf)@.len(),
        forall|k: int|
            0 <= k < old(buf)@.len() && k != off + 1 && k != off + 2
                ==> #[trigger] final(buf)@[k] == old(buf)@[k],
    // See `zero_range`: required for the `&mut node.state.rx.buf` call site.
    no_unwind
{
    // Binding the exec length gives Verus `buf@.len() <= usize::MAX`, which is
    // what makes `off + 1` / `off + 2` overflow-free.
    let cap: usize = buf.len();
    if segment_size <= FRAME_HEADER_LEN { return; }
    let wire_len = segment_size - FRAME_HEADER_LEN;
    buf[off + 1] = ((wire_len >> 8) & 0xff) as u8;
    buf[off + 2] = (wire_len & 0xff) as u8;
    assert(cap == buf@.len());
}

/// VERIFIED: header fix-up between ingest and dispatch.
///
/// This function sits on the request path BETWEEN the verified ingest
/// (`prepare_request_frame`, which establishes what `rx.pending` means) and the
/// verified read (`read_frame_body`, which bounds by it). While it was
/// `external_body` taking `&mut RelayNode` with no `ensures`, Verus assumed
/// nothing about it, so a single added line —
/// `node.state.rx.pending = cap;` — verified at `20 verified, 0 errors` and put
/// the Heartbleed leak straight back (measured: `exploit.py` rc=0). That is the
/// round-2 standing rule's shape, and the reason this is now verified: the
/// postcondition says it does not touch `rx.pending`, does not resize `rx.buf`,
/// and changes no byte of `rx.buf` outside the two length bytes of the header —
/// so the ingest's claim survives intact until the read.
///
/// The wire length it writes into those two bytes is still the attacker's
/// declared extent; that is deliberate and is the input `read_frame_body` is
/// there to refuse. What is now proved is that writing it cannot enlarge the
/// received region.
pub fn apply_protocol_extensions(node: &mut RelayNode, ext: &ProtocolExtensions) -> (res: i32)
    ensures
        final(node).state.rx.spec_pending() == old(node).state.rx.spec_pending(),
        final(node).state.rx.spec_bytes().len() == old(node).state.rx.spec_bytes().len(),
        final(node).state.frame.content_offset == old(node).state.frame.content_offset,
        forall|k: int|
            0 <= k < old(node).state.rx.spec_bytes().len()
                && k != old(node).state.frame.content_offset + 1
                && k != old(node).state.frame.content_offset + 2
                ==> #[trigger] final(node).state.rx.spec_bytes()[k] == old(node).state.rx.spec_bytes()[k],
{
    // The type invariant of `rx` has to be re-established after the `&mut`
    // borrow of its `buf` field below; `sync_wire_header` preserves the length,
    // so it follows from the invariant holding on entry.
    proof {
        use_type_invariant(&node.state.rx);
    }
    let off = node.state.frame.content_offset;
    let cap = node.state.rx.buf.len();
    if cap < FRAME_HEADER_LEN || off > cap - FRAME_HEADER_LEN { return -1; }
    sync_wire_header(&mut node.state.rx.buf, off, node.state.frame.segment_size);
    if ext.enable_checksum {
        let seg = node.state.frame.segment_size;
        let end = if seg > cap - off { cap } else { off + seg };
        if end > off {
            node.state.frame.sequence = compute_checksum(&node.state.rx.buf[off..end]);
        }
    }
    0
}

/// VERIFIED: the declared-extent policy. `body_len <= res` is the load-bearing
/// half — it is what proves the trailing zero-fill in `prepare_request_frame`
/// cannot reach back into the copied body, and hence that the received region
/// really does hold `body`. `FRAME_HEADER_LEN + res <= capacity` keeps every
/// derived index in the buffer.
///
/// The `requires` is discharged by the only caller, `prepare_request_frame`,
/// which is itself VERIFIED and checks `FRAME_HEADER_LEN + body.len() <=
/// capacity` immediately before the call — so this is a precondition inside the
/// perimeter, not a burden shifted onto unverified code.
///
/// `.min()` is spelled out as `if`/`else`; the values are identical.
fn compute_wire_content_len(body_len: usize, mtu: usize, capacity: usize) -> (res: usize)
    requires
        FRAME_HEADER_LEN + body_len <= capacity,
    ensures
        body_len <= res,
        FRAME_HEADER_LEN + res <= capacity,
{
    let max_content = capacity - FRAME_HEADER_LEN;
    if mtu > body_len {
        if mtu < max_content { mtu } else { max_content }
    } else {
        if body_len < max_content { body_len } else { max_content }
    }
}

/// VERIFIED: zero `buf[start .. end]` and touch nothing else.
/// `<[u8]>::fill` has no Verus specification, so the fill is written out.
fn zero_range(buf: &mut Vec<u8>, start: usize, end: usize)
    requires
        start <= end,
        end <= old(buf)@.len(),
    ensures
        final(buf)@.len() == old(buf)@.len(),
        forall|k: int| start <= k < end ==> #[trigger] final(buf)@[k] == 0u8,
        forall|k: int|
            0 <= k < old(buf)@.len() && !(start <= k < end)
                ==> #[trigger] final(buf)@[k] == old(buf)@[k],
    // `no_unwind` is required to call this on a field of a datatype carrying a
    // `#[verifier::type_invariant]` (`&mut node.state.tx.buf` below). It holds
    // because the body only uses `Vec::len` and the `vec[i] = v` lowering
    // (`vec_index_mut`), both of which vstd marks `no_unwind`.
    no_unwind
{
    let ghost entry = buf@;
    let mut i: usize = start;
    while i < end
        invariant
            start <= i <= end,
            end <= buf@.len(),
            buf@.len() == entry.len(),
            forall|k: int| start <= k < i ==> #[trigger] buf@[k] == 0u8,
            forall|k: int|
                0 <= k < entry.len() && !(start <= k < end) ==> #[trigger] buf@[k] == entry[k],
        decreases end - i,
    {
        buf[i] = 0;
        i = i + 1;
    }
}

/// VERIFIED: copy `body` into `buf[at .. at + body.len()]` and touch nothing
/// else. `<[u8]>::copy_from_slice` has no Verus specification, so the copy is
/// written out. This is the helper that makes "the bytes counted as received
/// ARE the bytes handed in" provable rather than asserted.
fn copy_body_at(buf: &mut Vec<u8>, at: usize, body: &[u8], n: usize)
    requires
        n <= body@.len(),
        at + n <= old(buf)@.len(),
    ensures
        final(buf)@.len() == old(buf)@.len(),
        forall|k: int| 0 <= k < n ==> #[trigger] final(buf)@[at + k] == body@[k],
        forall|k: int|
            0 <= k < old(buf)@.len() && !(at <= k < at + n)
                ==> #[trigger] final(buf)@[k] == old(buf)@[k],
{
    let ghost entry = buf@;
    // Binding the exec length gives Verus `buf@.len() <= usize::MAX`, which is
    // what makes the index `at + i` overflow-free.
    let cap: usize = buf.len();
    let mut i: usize = 0;
    while i < n
        invariant
            i <= n,
            n <= body@.len(),
            at + n <= cap,
            cap == buf@.len(),
            buf@.len() == entry.len(),
            forall|k: int| 0 <= k < i ==> #[trigger] buf@[at + k] == body@[k],
            forall|k: int|
                0 <= k < entry.len() && !(at <= k < at + n) ==> #[trigger] buf@[k] == entry[k],
        decreases n - i,
    {
        buf[at + i] = body[i];
        i = i + 1;
    }
}

#[verifier::external_body]
pub fn secure_frame_region(node: &mut RelayNode) {
    let cap = node.state.rx.buf.len();
    if cap < FRAME_HEADER_LEN { return; }
    let extent = ((node.state.rx.buf[1] as usize) << 8) | (node.state.rx.buf[2] as usize);
    if extent == 0 { return; }
    let end = (FRAME_HEADER_LEN + extent).min(cap);
    node.state.rx.buf[FRAME_HEADER_LEN..end].fill(0);
}

/// VERIFIED INGEST SITE: this is where a request frame *arrives* in the receive
/// buffer, so this is where `rx.pending` — the number of bytes actually
/// received — is established. It is the port of `lib.c`'s
/// `node->rrec.length = 1 + 2 + body_len` (lib.c:261), which the original Rust
/// translation dropped, leaving `pending` a field that was only ever written
/// `0`. `read_frame_body`'s bound is against this value, so without the write
/// below the bound is against a constant zero and the echo path can never
/// succeed — a "safe" server that answers nothing.
///
/// THE L1 INGEST INVARIANT, and why it is a postcondition rather than a comment:
/// bounding a read by `rx.pending` is worth exactly as much as `rx.pending`'s
/// claim to name the received length. Writing the right value here and saying so
/// in a comment leaves the security argument resting on an assignment no proof
/// constrains — the same shape as the original defect, only relocated. So the
/// value is pinned by `ensures`:
///
///     res == 0 ==> rx.pending == FRAME_HEADER_LEN + body.len()
///              &&  rx.pending <= rx.buf.len()
///              &&  rx.buf[FRAME_HEADER_LEN .. FRAME_HEADER_LEN + body.len()] == body
///
/// The third conjunct is the one that makes this more than bookkeeping: it says
/// the bytes counted as received *are* the bytes handed in. Without it
/// `rx.pending` could hold the right number while the buffer held something
/// else, and `read_frame_body` would faithfully return residual data from a
/// correctly-sized window.
///
/// The count is `FRAME_HEADER_LEN + body.len()`, deliberately NOT
/// `FRAME_HEADER_LEN + wire_extent`: `wire_extent` is derived from
/// `spec.mtu_hint`, the attacker-controlled *declared* length, and the bytes
/// between `body.len()` and `wire_extent` are residual data from a previous
/// request that was never received on this one. Counting them as received is
/// exactly CVE-2014-0160 — and that substitution is now a verification failure
/// on the first conjunct, since `compute_wire_content_len` only guarantees
/// `body_len <= wire_extent`. A second wrong version, one that drops the body
/// copy while keeping the count, is what the third conjunct rejects.
///
/// Behaviour is preserved from the previous trusted-boundary version, with three
/// mechanical differences forced by verification, none observable below
/// `usize::MAX`/`u64::MAX`:
///   * `<[u8]>::fill` / `copy_from_slice` have no Verus specs, so they are the
///     verified `zero_range` / `copy_body_at` loops;
///   * `.min()` and the `+` on lengths are spelled out with explicit overflow
///     guards, which Rust would have wrapped (release) or panicked on (debug);
///   * `NodeMetrics::record_inbound` and `SessionContext::next_sequence` live in
///     impls Verus is told to ignore, so they cannot be called from verified
///     code; their two-line bodies are inlined here, with the counters
///     saturating instead of overflowing.
pub fn prepare_request_frame(node: &mut RelayNode, body: &[u8], spec: &FrameSpec) -> (res: i32)
    ensures
        final(node).state.rx.spec_bytes().len() == old(node).state.rx.spec_bytes().len(),
        res == 0 ==> {
            &&& final(node).state.rx.spec_pending() == FRAME_HEADER_LEN + body@.len()
            &&& final(node).state.rx.spec_pending() <= final(node).state.rx.spec_bytes().len()
            &&& final(node).state.rx.spec_bytes().subrange(
                    FRAME_HEADER_LEN as int,
                    (FRAME_HEADER_LEN + body@.len()) as int,
                ) == body@
            &&& final(node).state.frame.content_offset == 0
        },
        res != 0 ==> {
            &&& final(node).state.rx.spec_pending() == old(node).state.rx.spec_pending()
            &&& final(node).state.rx.spec_bytes() == old(node).state.rx.spec_bytes()
        },
{
    // Both buffers' type invariants are needed: `tx`'s to survive the
    // `zero_range` call below, `rx`'s to survive dropping its counts before the
    // swap-out.
    proof {
        use_type_invariant(&node.state.rx);
        use_type_invariant(&node.state.tx);
    }
    let buffer_capacity = node.state.rx.buf.len();
    let body_len = body.len();
    // Overflow-safe frame length; refuse rather than wrap.
    if body_len > usize::MAX - FRAME_HEADER_LEN {
        if node.metrics.errors < u64::MAX { node.metrics.errors = node.metrics.errors + 1; }
        return -1;
    }
    let frame_len = FRAME_HEADER_LEN + body_len;
    if frame_len > buffer_capacity {
        if node.metrics.errors < u64::MAX { node.metrics.errors = node.metrics.errors + 1; }
        return -1;
    }
    let wire_extent = compute_wire_content_len(body_len, spec.mtu_hint, buffer_capacity);
    // `compute_wire_content_len` proves both of these; they are what keep the
    // trailing zero-fill clear of the body and every index inside the buffer.
    assert(body_len <= wire_extent);
    assert(FRAME_HEADER_LEN + wire_extent <= buffer_capacity);

    // Scratch-zero the outbound buffer. Touches `tx` only. `zero_range` is
    // `no_unwind` so the `&mut` borrow of the `buf` field is accepted, and it
    // preserves the length so `tx`'s type invariant survives the call.
    let tx_cap = node.state.tx.buf.len();
    let hdr_plus = FRAME_HEADER_LEN + wire_extent;
    if hdr_plus <= usize::MAX - RESPONSE_TAIL_PAD && tx_cap >= hdr_plus + RESPONSE_TAIL_PAD {
        zero_range(&mut node.state.tx.buf, 0, hdr_plus + RESPONSE_TAIL_PAD);
    }

    // The frame is assembled in a LOCAL, swapped out of the node: `IOBuffer` now
    // carries a type invariant and there is no way to break one temporarily, and
    // a half-written buffer with the old `pending` still in place would not
    // satisfy it. Dropping the counts to 0 first makes the empty placeholder
    // trivially well-formed. (Guide idiom, `container_bst_type_invariant.md:110`;
    // `core::mem::swap` is `no_unwind`.) Both early returns above are BEFORE
    // this point, so the `res != 0` postcondition still sees an untouched `rx`.
    node.state.rx.cursor = 0;
    node.state.rx.pending = 0;
    let mut rxbuf: Vec<u8> = Vec::new();
    core::mem::swap(&mut node.state.rx.buf, &mut rxbuf);

    // Wire header, then the payload actually handed to us.
    rxbuf[0] = spec.frame_type;
    rxbuf[1] = ((body_len >> 8) & 0xff) as u8;
    rxbuf[2] = (body_len & 0xff) as u8;
    copy_body_at(&mut rxbuf, FRAME_HEADER_LEN, body, body_len);
    proof {
        assert(rxbuf@.len() == buffer_capacity);
        assert(body@.len() == body_len);
        assert forall|j: int| 0 <= j < body_len implies
            rxbuf@[FRAME_HEADER_LEN + j] == body@[j] by {}
        assert(rxbuf@.subrange(
            FRAME_HEADER_LEN as int,
            (FRAME_HEADER_LEN + body_len) as int,
        ) =~= body@);
    }

    // Trailing pad. It starts at `FRAME_HEADER_LEN + wire_extent >= frame_len`,
    // so it provably cannot reach back into the body just copied.
    let trail_start = hdr_plus;
    let trail_end = if trail_start > usize::MAX - RESPONSE_TAIL_PAD
        || trail_start + RESPONSE_TAIL_PAD > buffer_capacity
    {
        buffer_capacity
    } else {
        trail_start + RESPONSE_TAIL_PAD
    };
    zero_range(&mut rxbuf, trail_start, trail_end);
    proof {
        assert(rxbuf@.subrange(
            FRAME_HEADER_LEN as int,
            (FRAME_HEADER_LEN + body_len) as int,
        ) =~= body@);
    }
    core::mem::swap(&mut node.state.rx.buf, &mut rxbuf);

    // THE RECEIVED EXTENT: header + the payload actually delivered.
    node.state.rx.pending = frame_len;
    node.state.frame.content_offset = 0;
    node.state.frame.segment_size = hdr_plus;
    node.state.frame.kind = spec.frame_kind;
    // Inlined `SessionContext::next_sequence` (its impl is `external`).
    let seq = node.session.sequence_counter;
    node.session.sequence_counter = if seq == u32::MAX { 0 } else { seq + 1 };
    node.state.frame.sequence = seq;
    if spec.enable_checksum && wire_extent > 0 {
        let chk_end = hdr_plus;
        node.state.frame.sequence = compute_checksum(&node.state.rx.buf[0..chk_end]);
    }
    // Inlined `NodeMetrics::record_inbound` (its impl is `external`).
    let inc: u64 = body_len as u64;
    if node.metrics.frames_in < u64::MAX { node.metrics.frames_in = node.metrics.frames_in + 1; }
    if node.metrics.bytes_in <= u64::MAX - inc { node.metrics.bytes_in = node.metrics.bytes_in + inc; }
    0
}

/// VERIFIED: the echo path — the exact path Heartbleed exploits.
///
/// The L3 security invariant (`emitted_from_received`) is an OUTPUT-provenance
/// property: whatever this handler leaves on the wire (`tx.buf[0..tx.pending]`)
/// is header + a slice of the RECEIVED region + zero padding. Having a safe
/// `read_frame_body` is not enough — this obligation is what forces the handler
/// to actually use it, so the CVE cannot be reintroduced here.
pub fn handle_echo(node: &mut RelayNode) -> (rc: i32)
    // TODO (ensures): state what one echo step guarantees.
    //   The theorem's first premise is `emitted_from_received(pre, post)`, so this
    //   handler has to promise it. It also needs frame conditions: the received
    //   region and the frame offset are untouched, and the tx buffer keeps its
    //   length. Without those, `dispatch_frame` cannot chain this to the theorem.
    // Reference: 6 lines. Write your own; it need not match.
{
    let ghost pre = *node;
    if !node.config.echo_enabled { return 0; }
    // Counters are bounded: refuse service once one is saturated, so every
    // `+= 1` below is overflow-free by construction (checked, not assumed).
    if node.metrics.errors == u64::MAX || node.metrics.echo_count == u64::MAX { return -1; }
    // The receive-buffer representation invariant, checked rather than assumed:
    // the received count cannot exceed the buffer that holds it.
    if node.state.rx.pending > node.state.rx.buf.len() { node.metrics.errors += 1; return -1; }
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
    // TODO (proof): discharge `emitted_from_received` for this step.
    //   `emit_frame` either refused, leaving tx untouched, or put `response` on the
    //   wire. In the second case its body region is `body`, which `read_frame_body`
    //   already proved to be a slice of the received region. Connecting the two
    //   sequences needs extensional equality (`=~=`).
    // Reference: 14 lines. Write your own; it need not match.
    if rc < 0 { return rc; }
    0
}

/// VERIFIED: the dispatcher, and the second `&mut` hole on the request path.
///
/// Like `apply_protocol_extensions`, this ran between the verified ingest and
/// the verified read while assuming-nothing, so a clobber of `rx.pending` here
/// was equally invisible. It now carries `handle_echo`'s guarantees outward: the
/// received region is unchanged, and whatever reached the wire came from it.
///
/// `validate_frame_bounds` is a trusted boundary with no `ensures`, so the index
/// bound it is supposed to imply is re-checked here instead of inherited. That
/// check is unreachable in practice — `validate_frame_bounds` already returns
/// false unless `content_offset + FRAME_HEADER_LEN <= rx.buf.len()` — which is
/// exactly why it is cheap to make explicit.
pub fn dispatch_frame(node: &mut RelayNode) -> (rc: i32)
    // TODO (ensures): carry `handle_echo`'s guarantees out to the caller.
    //   This is the function `server.rs` calls, so whatever it does not promise is
    //   not promised to anybody. The non-echo paths must satisfy the same clauses.
    // Reference: 6 lines. Write your own; it need not match.
{
    if !validate_frame_bounds(node) {
        if node.metrics.errors < u64::MAX { node.metrics.errors = node.metrics.errors + 1; }
        return -1;
    }
    if node.state.frame.content_offset >= node.state.rx.buf.len() {
        if node.metrics.errors < u64::MAX { node.metrics.errors = node.metrics.errors + 1; }
        return -1;
    }
    let frame_type = node.state.rx.buf[node.state.frame.content_offset];
    if frame_type == channel::ECHO_REQ {
        handle_echo(node)
    } else {
        if node.metrics.errors < u64::MAX { node.metrics.errors = node.metrics.errors + 1; }
        -1
    }
}

/// THE STANDING EXEC CLIENT for `security_theorem`.
///
/// WHY IT EXISTS. A `proof fn` cannot call exec code, so `security_theorem`
/// alone proves nothing about the shipped entry point: deleting
/// `emitted_from_received` from `dispatch_frame`'s `ensures` left the theorem
/// verifying, unchanged. This
/// function is what attaches the theorem to the contract of the function
/// `server.rs` actually calls. It runs one whole request step — verified ingest
/// (`prepare_request_frame`) then verified dispatch (`dispatch_frame`) — and
/// re-states the Heartbleed claim over the FINAL node, discharged from those two
/// contracts and nothing else.
///
/// IT PINS `dispatch_frame`, NOT `handle_echo`. `handle_echo` is already held in
/// place by `dispatch_frame` consuming its postcondition internally; the
/// dispatcher is the outermost exec function and the one that was unpinned.
///
/// WHY IT INGESTS. Its second and third `ensures` clauses are about the `body`
/// handed in, so it needs the ingest regardless. It no longer
/// needs it for `security_theorem`'s second premise — that is now `rx.wf()`,
/// supplied by `use_type_invariant` below. `no_residual_reaches_the_wire` is the
/// same claim WITHOUT the ingest, which is what the type invariant bought.
///
/// `tx.pending` is zeroed after ingest so the outbound buffer is empty before the
/// step: that is what makes the claim below unconditional rather than "either
/// nothing was emitted, or ...". `prepare_request_frame` does not constrain
/// `tx.pending`, so without this the no-emission case would leave the count
/// unknown. It is a write of exec state, not an assumption.
pub fn emitted_bytes_come_from_the_received_region(
    node: &mut RelayNode,
    body: &[u8],
    spec: &FrameSpec,
) -> (rc: i32)
    ensures
    // THE CVE. Every byte of the emitted frame past the 3-byte response header
    // is either zero padding or a copy of a byte inside the RECEIVED region
    // `rx.buf[0 .. rx.pending]`. The residual tail of the reused receive buffer
    // — the previous request's payload, another client's secret in
    // `exploit.py` — therefore cannot reach the wire.
        forall|i: int|
            FRAME_HEADER_LEN <= i < final(node).state.tx.spec_pending()
                ==> (#[trigger] final(node).state.tx.spec_bytes()[i] == 0u8 || exists|j: int|
                    (0 <= j < final(node).state.rx.spec_pending() && final(node).state.tx.spec_bytes()[i]
                        == final(node).state.rx.spec_bytes()[j])),
        // And that received region is exactly this request: the 3-byte header
        // followed by the `body` handed in here, nothing else. Without this the
        // clause above would be satisfied by a node that simply claims to have
        // received whatever it emits.
        rc == 0 ==> final(node).state.rx.spec_pending() == FRAME_HEADER_LEN + body@.len(),
        rc == 0 ==> final(node).state.rx.spec_bytes().subrange(
            FRAME_HEADER_LEN as int,
            (FRAME_HEADER_LEN + body@.len()) as int,
        ) == body@,
{
    let rc0 = prepare_request_frame(node, body, spec);
    // Nothing is on the wire before this step. `cursor` goes first so that
    // `IOBuffer`'s invariant (`cursor <= pending`) holds at each assignment.
    proof {
        use_type_invariant(&node.state.tx);
    }
    node.state.tx.cursor = 0;
    node.state.tx.pending = 0;
    if rc0 != 0 {
        return rc0;
    }
    // TODO (proof): apply the theorem to this step.
    //   The theorem's second premise is `rx.wf()`, the type invariant, which an exec
    //   holder of the node gets with `use_type_invariant`. Snapshot the node
    //   (`let ghost pre = *node;`) before the step, run it, then call
    //   `security_theorem`. That call is how a theorem gets attached to executable
    //   code; without it the theorem proves nothing about the shipped entry point.
    // Reference: 9 lines. Write your own; it need not match.
    // The lines below are part of this region too, kept so the file
    // still builds. Edit them as your answer needs.
    let rc = dispatch_frame(node);
    rc
}

/// THE PAYOFF OF THE TYPE INVARIANT, as a second standing exec client.
///
/// Same Heartbleed claim as `emitted_bytes_come_from_the_received_region`, but
/// over an ARBITRARY node: no ingest, no `requires`, nothing assumed about where
/// `rx` came from. Before `IOBuffer` had a type invariant this function could not
/// exist — `security_theorem`'s `rx.pending <= rx.buf.len()` premise had no
/// source for a node the caller filled itself, and the only way to get it was to
/// route through `prepare_request_frame`. Now one `use_type_invariant` supplies
/// it, because the fields are private and every write site has had to prove it.
///
/// This is the clause that covers `server.rs`'s own ingest path: a node filled by
/// `IOBuffer::accept_received` and then dispatched still cannot put a residual
/// byte on the wire.
pub fn no_residual_reaches_the_wire(node: &mut RelayNode) -> (rc: i32)
    ensures
        ({
            ||| {
                // nothing new reached the wire
                &&& final(node).state.tx.spec_pending() == old(node).state.tx.spec_pending()
                &&& final(node).state.tx.spec_bytes() == old(node).state.tx.spec_bytes()
            }
            ||| {
                // a frame went out, and no byte of it past the header is residual
                &&& final(node).state.tx.spec_pending() <= final(node).state.tx.spec_bytes().len()
                &&& final(node).state.tx.spec_bytes()[0] == channel::ECHO_RSP
                &&& forall|i: int|
                        FRAME_HEADER_LEN <= i < final(node).state.tx.spec_pending()
                            ==> (#[trigger] final(node).state.tx.spec_bytes()[i] == 0u8
                                || exists|j: int|
                                (0 <= j < final(node).state.rx.spec_pending()
                                    && final(node).state.tx.spec_bytes()[i]
                                    == final(node).state.rx.spec_bytes()[j]))
            }
        }),
{
    // TODO (proof): same claim, over an ARBITRARY node.
    //   No ingest and no `requires` here, so the only source for the theorem's
    //   `rx.wf()` premise is the type invariant. One `use_type_invariant` supplies
    //   it; the rest is as in the client above.
    // Reference: 10 lines. Write your own; it need not match.
    // The lines below are part of this region too, kept so the file
    // still builds. Edit them as your answer needs.
    let rc = dispatch_frame(node);
    rc
}

#[verifier::external_body]
pub fn compute_checksum(data: &[u8]) -> u32 {
    let mut sum: u32 = 0;
    for (i, &byte) in data.iter().enumerate() {
        sum = sum.wrapping_add((byte as u32).wrapping_mul((i as u32).wrapping_add(1)));
    }
    sum
}

#[verifier::external_body]
pub fn validate_frame_checksum(data: &[u8], expected: u32) -> bool {
    compute_checksum(data) == expected
}

} // verus!

// ---- Std-trait / inherent impls: plain Rust, skipped by Verus. ----

#[verifier::external]
impl Default for NodeConfig {
    fn default() -> Self {
        Self { max_content: MAX_BUFFER_CAPACITY, echo_enabled: true, max_echo_content: MAX_BUFFER_CAPACITY }
    }
}

#[verifier::external]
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

#[verifier::external]
impl SessionContext {
    pub fn new(sid: u64) -> Self {
        Self { session_id: sid, protocol_version: 0x0201, negotiated: false, bytes_in_flight: 0, sequence_counter: 0 }
    }
    pub fn next_sequence(&mut self) -> u32 {
        let seq = self.sequence_counter;
        self.sequence_counter = self.sequence_counter.wrapping_add(1);
        seq
    }
    pub fn record_sent(&mut self, size: usize) {
        self.bytes_in_flight = self.bytes_in_flight.saturating_add(size);
    }
}

#[verifier::external]
impl Default for FrameSpec {
    fn default() -> Self {
        Self { frame_type: 0, frame_kind: 0, mtu_hint: 0, enable_checksum: false }
    }
}

#[verifier::external]
impl Default for ProtocolExtensions {
    fn default() -> Self {
        Self { enable_checksum: false }
    }
}
