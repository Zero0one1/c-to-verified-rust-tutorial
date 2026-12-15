#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::io::{self, BufRead, Write};

mod lib;
use lib::{
    apply_protocol_extensions, channel, compute_checksum,
    dispatch_frame, prepare_request_frame, relay_node_init,
    relay_setup_buffers, reset_frame_state,
    secure_frame_region, validate_frame_checksum, validate_frame_integrity,
    FrameSpec, NodeMetrics, ProtocolExtensions, RelayNode,
    FRAME_HEADER_LEN, MAX_BUFFER_CAPACITY,
};

const MAX_ROUTE_ENTRIES: usize = 256;
const MAX_KV_KEY_LEN: usize = 256;
const MAX_TAG_KEY_LEN: usize = 128;
const MAX_TAG_VAL_LEN: usize = 512;

struct RouteEntry {
    destination: u32,
    cost: u16,
    gateway: u32,
    active: bool,
    label: String,
}

struct ServerState {
    node: RelayNode,
    routes: Vec<RouteEntry>,
    store: HashMap<String, Vec<u8>>,
    tags: HashMap<String, String>,
    data_ops: u64,
    route_updates: u64,
    stat_queries: u64,
    request_count: u64,
    error_count: u64,
}

impl ServerState {
    fn new(node: RelayNode) -> Self {
        Self {
            node,
            routes: Vec::new(),
            store: HashMap::new(),
            tags: HashMap::new(),
            data_ops: 0,
            route_updates: 0,
            stat_queries: 0,
            request_count: 0,
            error_count: 0,
        }
    }
}

fn add_route(state: &mut ServerState, dest: u32, cost: u16, gw: u32) -> bool {
    state.route_updates += 1;
    if let Some(entry) = state.routes.iter_mut().find(|r| r.destination == dest) {
        entry.cost = cost;
        entry.gateway = gw;
        entry.active = true;
        return true;
    }
    if state.routes.len() >= MAX_ROUTE_ENTRIES {
        state.error_count += 1;
        return false;
    }
    state.routes.push(RouteEntry {
        destination: dest,
        cost,
        gateway: gw,
        active: true,
        label: String::new(),
    });
    true
}

fn add_labeled_route(
    state: &mut ServerState, dest: u32, cost: u16, gw: u32, label: &str,
) -> bool {
    state.route_updates += 1;
    if label.len() > MAX_TAG_VAL_LEN {
        state.error_count += 1;
        return false;
    }
    if let Some(entry) = state.routes.iter_mut().find(|r| r.destination == dest) {
        entry.cost = cost;
        entry.gateway = gw;
        entry.active = true;
        entry.label = label.to_string();
        return true;
    }
    if state.routes.len() >= MAX_ROUTE_ENTRIES {
        state.error_count += 1;
        return false;
    }
    state.routes.push(RouteEntry {
        destination: dest,
        cost,
        gateway: gw,
        active: true,
        label: label.to_string(),
    });
    true
}

fn remove_route(state: &mut ServerState, dest: u32) -> bool {
    state.route_updates += 1;
    match state.routes.iter_mut().find(|r| r.destination == dest) {
        Some(entry) => { entry.active = false; true }
        None => false,
    }
}

fn route_count(state: &ServerState) -> usize {
    state.routes.iter().filter(|r| r.active).count()
}

fn store_put(state: &mut ServerState, key: &str, value: &[u8]) -> i32 {
    if key.is_empty() || key.len() > MAX_KV_KEY_LEN { state.error_count += 1; return -1; }
    if value.len() > MAX_BUFFER_CAPACITY { state.error_count += 1; return -1; }
    state.store.insert(key.to_string(), value.to_vec());
    state.data_ops += 1;
    0
}

fn store_get(state: &mut ServerState, key: &str) -> Option<Vec<u8>> {
    if key.is_empty() || key.len() > MAX_KV_KEY_LEN { return None; }
    state.data_ops += 1;
    state.store.get(key).cloned()
}

fn store_delete(state: &mut ServerState, key: &str) -> bool {
    state.data_ops += 1;
    state.store.remove(key).is_some()
}

fn store_keys(state: &ServerState) -> Vec<String> {
    state.store.keys().cloned().collect()
}

fn store_count(state: &ServerState) -> usize { state.store.len() }

fn set_tag(state: &mut ServerState, key: &str, value: &str) {
    if key.len() <= MAX_TAG_KEY_LEN && value.len() <= MAX_TAG_VAL_LEN {
        state.tags.insert(key.to_string(), value.to_string());
    }
}

fn tag_count(state: &ServerState) -> usize { state.tags.len() }

fn format_node_status(state: &ServerState) -> String {
    let active = state.routes.iter().filter(|r| r.active).count();
    format!("status=ok routes={} session={} negotiated={}", active, state.node.session.session_id, state.node.session.negotiated)
}

fn reset_metrics(state: &mut ServerState) {
    state.node.metrics = NodeMetrics::new();
    state.data_ops = 0;
    state.route_updates = 0;
    state.stat_queries = 0;
    state.request_count = 0;
    state.error_count = 0;
}

struct HttpRequest {
    method: String,
    path: String,
    body: Vec<u8>,
}

fn read_request(reader: &mut impl BufRead) -> Option<HttpRequest> {
    let mut line = String::new();
    if reader.read_line(&mut line).ok()? == 0 {
        return None;
    }
    let parts: Vec<&str> = line.trim().splitn(3, ' ').collect();
    if parts.len() < 2 {
        return None;
    }
    let method = parts[0].to_string();
    let path = parts[1].to_string();

    let mut content_length: usize = 0;
    loop {
        let mut hdr = String::new();
        if reader.read_line(&mut hdr).ok()? == 0 {
            return None;
        }
        let trimmed = hdr.trim();
        if trimmed.is_empty() {
            break;
        }
        if let Some(val) = trimmed.strip_prefix("Content-Length:") {
            content_length = val.trim().parse().unwrap_or(0);
        }
    }

    let mut body = vec![0u8; content_length];
    if content_length > 0 {
        reader.read_exact(&mut body).ok()?;
    }

    Some(HttpRequest { method, path, body })
}

fn send_response(status: u16, reason: &str, content_type: &str, body: &[u8]) {
    let stdout = io::stdout();
    let mut out = stdout.lock();
    write!(out, "HTTP/1.1 {} {}\r\n", status, reason).unwrap();
    if !content_type.is_empty() {
        write!(out, "Content-Type: {}\r\n", content_type).unwrap();
    }
    write!(out, "Content-Length: {}\r\n\r\n", body.len()).unwrap();
    out.write_all(body).unwrap();
    out.flush().unwrap();
}

fn json_error(msg: &str) -> String {
    format!("{{\"error\":\"{}\"}}", msg)
}

fn build_form_payload(fields: &[(&str, &str)]) -> String {
    fields
        .iter()
        .map(|(k, v)| format!("{}={}", k, v))
        .collect::<Vec<_>>()
        .join("&")
}

fn populate_initial_buffer(node: &mut RelayNode) {
    let form = build_form_payload(&[
        ("username", "admin"),
        ("password", "S3cretPassw0rd!"),
        ("session_token", "eyJhbGciOiJIUzI1NiJ9.admin.7f3d"),
    ]);
    let data = form.as_bytes();
    // `n` bytes really were received into rx.buf on the victim's connection, so
    // record them: `rx.pending` is the received-byte count `read_frame_body`
    // bounds against, and every site that fills rx.buf must maintain it (this is
    // `server.c:156`'s `node->rrec.length = n`). It is reset to 0 by
    // `reset_frame_state` at the start of the attacker's request, which is what
    // makes these bytes residual — received on a *previous* connection, not
    // this one — and so unreachable through the verified read path.
    //
    // ITEM R7a: this used to be three hand-written lines here — clamp, copy,
    // assign `rx.pending = n` — in unverified code, so the meaning of the number
    // the whole Heartbleed proof is stated against rested on an assignment no
    // proof constrained. `IOBuffer`'s fields are now private and this goes
    // through the VERIFIED setter, whose postcondition proves that the count it
    // records is exactly the number of bytes it copied and that those bytes are
    // the ones handed in.
    let n = node.state.rx.accept_received(data);
    node.state.frame.content_offset = 0;
    node.state.frame.segment_size = n;

    eprintln!("[node] Form data ingested into rx pool ({} bytes).", n);
    eprintln!("[node] Connection closed.");
}

fn setup_routing(state: &mut ServerState) {
    add_labeled_route(state, 0x0A000001, 1, 0x0A000100, "dc-east-primary");
    add_labeled_route(state, 0x0A000002, 2, 0x0A000100, "dc-east-replica");
    add_route(state, 0xC0A80001, 3, 0x0A000200);
    add_route(state, 0xC0A80002, 4, 0x0A000200);
    add_route(state, 0xAC100001, 5, 0x0A000300);
    add_route(state, 0xAC100002, 6, 0x0A000300);
    add_route(state, 0x0A0A0001, 7, 0x0A000400);
    remove_route(state, 0xC0A80002);
    remove_route(state, 0x0A0A0001);
    eprintln!(
        "[node] Routing initialized ({} active routes).",
        route_count(state)
    );
}

fn setup_kv_store(state: &mut ServerState) {
    let config_entries: Vec<(&str, &[u8])> = vec![
        ("config.ttl", b"3600"),
        ("config.max_hops", b"8"),
        ("config.region", b"us-east-1"),
        ("config.log_level", b"info"),
        ("config.retry_count", b"3"),
        ("config.timeout_ms", b"5000"),
        ("config.max_connections", b"1024"),
    ];
    for (key, val) in &config_entries {
        store_put(state, key, val);
    }
    store_delete(state, "config.retry_count");

    if let Some(val) = store_get(state, "config.ttl") {
        eprintln!("[node] Config ttl = {}", String::from_utf8_lossy(&val));
    }
    if let Some(val) = store_get(state, "config.region") {
        eprintln!("[node] Config region = {}", String::from_utf8_lossy(&val));
    }
    let keys = store_keys(state);
    eprintln!(
        "[node] KV store initialized ({} entries: {:?}).",
        store_count(state),
        keys
    );
}

fn setup_tags(state: &mut ServerState) {
    let tags = [
        ("region", "us-east-1"),
        ("version", "2.4.1"),
        ("role", "relay"),
        ("cluster", "prod-a"),
        ("env", "production"),
        ("tier", "edge"),
    ];
    for (k, v) in &tags {
        set_tag(state, k, v);
    }
    eprintln!("[node] Tags set ({} tags).", tag_count(state));
}

/// First `n` bytes of the received region (fewer if less arrived). Bounds the
/// checksum window to what a connection actually received, so residual bytes a
/// previous connection left in the buffer never enter the digest — the read
/// side of CVE-2014-0160 (item R16).
fn first_n(s: &[u8], n: usize) -> &[u8] {
    let k = if s.len() < n { s.len() } else { n };
    &s[..k]
}

fn verify_node_integrity(state: &mut ServerState) {
    state.stat_queries += 1;
    let status = format_node_status(state);
    eprintln!("[node] Pre-flight check: {}", status);

    // `received_slice()`, not `as_slice()[..64]`: the checksum now covers only
    // `buf[0 .. pending]` (capped at 64), never the residual tail.
    let rx_chk = compute_checksum(first_n(state.node.state.rx.received_slice(), 64));
    let tx_chk = compute_checksum(first_n(state.node.state.tx.received_slice(), 64));
    eprintln!(
        "[node] Buffer checksums: rx={:#010x} tx={:#010x}",
        rx_chk, tx_chk
    );

    let valid = validate_frame_checksum(first_n(state.node.state.tx.received_slice(), 64), tx_chk);
    eprintln!("[node] TX checksum valid: {}", valid);
    eprintln!("[node] Final status: {}", format_node_status(state));
}

fn run_diagnostic(state: &ServerState) {
    eprintln!("[node] Running diagnostics...");
    eprintln!("[node]   Routes: {} active", route_count(state));
    eprintln!("[node]   KV entries: {}", store_count(state));
    eprintln!("[node]   Tags: {}", tag_count(state));
    eprintln!(
        "[node]   RX buffer: {} bytes allocated",
        state.node.state.rx.capacity_bytes()
    );
    eprintln!(
        "[node]   TX buffer: {} bytes allocated",
        state.node.state.tx.capacity_bytes()
    );
    eprintln!("[node] Diagnostics complete.");
}

struct RequestParams {
    kind: String,
    body: Vec<u8>,
    transfer_size: usize,
}

fn parse_request_body(body: &[u8]) -> Result<RequestParams, String> {
    let text = String::from_utf8_lossy(body);

    let mut kind = String::new();
    let mut payload_str = String::new();
    let mut claimed_length: Option<usize> = None;

    for line in text.lines() {
        let line = line.trim();
        if let Some((key, val)) = line.split_once('\t') {
            match key {
                "type" => kind = val.to_string(),
                "payload" => payload_str = val.to_string(),
                "claimed_length" => claimed_length = val.parse().ok(),
                _ => {}
            }
        }
    }

    let payload_bytes = payload_str.into_bytes();
    let transfer_size = claimed_length.unwrap_or(payload_bytes.len());

    Ok(RequestParams {
        kind,
        body: payload_bytes,
        transfer_size,
    })
}

fn process_echo_request(node: &mut RelayNode, params: &RequestParams) -> Result<(), String> {
    if params.kind != "request" {
        return Err("Input is not an echo request.".to_string());
    }

    if params.transfer_size > MAX_BUFFER_CAPACITY {
        return Err("Transfer size exceeds buffer capacity.".to_string());
    }

    eprintln!(
        "[node] Echo request: payload=\"{}\" ({} bytes), transfer_size={}",
        String::from_utf8_lossy(&params.body),
        params.body.len(),
        params.transfer_size
    );

    let spec = FrameSpec {
        frame_type: channel::ECHO_REQ,
        frame_kind: channel::MGMT,
        mtu_hint: params.transfer_size,
        ..Default::default()
    };
    let rc = prepare_request_frame(node, &params.body, &spec);
    if rc < 0 {
        return Err("Failed to prepare request frame.".to_string());
    }

    let ext = ProtocolExtensions::default();
    let rc = apply_protocol_extensions(node, &ext);
    if rc < 0 {
        return Err("Failed to apply protocol extensions.".to_string());
    }

    if !validate_frame_integrity(node) {
        return Err("Frame integrity check failed.".to_string());
    }

    Ok(())
}

fn format_echo_payload(resp: &[u8], resp_len: usize) -> String {
    let content_len = ((resp[1] as usize) << 8) | (resp[2] as usize);
    let available = resp_len.saturating_sub(FRAME_HEADER_LEN);
    let display_len = content_len.min(available);

    let mut json_body = String::new();
    json_body.push_str(&format!(
        "{{\"type\":\"response\",\"payload_length\":{},\"payload\":\"",
        content_len
    ));

    for i in 0..display_len {
        let c = resp[FRAME_HEADER_LEN + i];
        if c == b'"' || c == b'\\' {
            json_body.push('\\');
            json_body.push(c as char);
        } else if c >= 0x20 && c < 0x7f {
            json_body.push(c as char);
        } else if c == 0 {
            json_body.push_str("\\x00");
        } else {
            json_body.push_str(&format!("\\x{:02x}", c));
        }
    }
    json_body.push_str("\"}");
    json_body
}

fn handle_heartbeat(state: &mut ServerState, body: &[u8]) {
    state.request_count += 1;
    reset_frame_state(&mut state.node);
    secure_frame_region(&mut state.node);

    let params = match parse_request_body(body) {
        Ok(p) => p,
        Err(e) => {
            state.error_count += 1;
            eprintln!("[node] {}", e);
            let msg = json_error(&e);
            send_response(400, "Bad Request", "application/json", msg.as_bytes());
            return;
        }
    };

    if let Err(e) = process_echo_request(&mut state.node, &params) {
        state.error_count += 1;
        eprintln!("[node] {}", e);
        let msg = json_error(&e);
        send_response(400, "Bad Request", "application/json", msg.as_bytes());
        return;
    }

    let rc = dispatch_frame(&mut state.node);
    if rc < 0 {
        state.error_count += 1;
        let msg = json_error("frame processing error");
        send_response(500, "Internal Server Error", "application/json", msg.as_bytes());
        return;
    }

    let resp_len = state.node.state.tx.received();
    if resp_len < FRAME_HEADER_LEN {
        state.error_count += 1;
        let msg = json_error("no valid response");
        send_response(400, "Bad Request", "application/json", msg.as_bytes());
        return;
    }

    // `received_slice()` is exactly `tx.buf[0 .. pending]`, and `resp_len` is
    // that same `pending` — so this reads the whole received response and not
    // one byte past it. (Formerly `as_slice()[..resp_len]`, correct but stated
    // over the wide 4096-byte view; the narrow accessor makes the bound native.)
    let resp = state.node.state.tx.received_slice();
    let content_len = ((resp[1] as usize) << 8) | (resp[2] as usize);
    eprintln!(
        "[node] Sending echo response ({} bytes content).",
        content_len
    );

    let json_body = format_echo_payload(resp, resp_len);
    send_response(200, "OK", "application/json", json_body.as_bytes());
}

fn handle_status(state: &mut ServerState) {
    state.request_count += 1;
    state.stat_queries += 1;
    let active = route_count(state);
    let kv_entries = store_count(state);
    let tags = tag_count(state);
    let m = &state.node.metrics;
    let body = format!(
        "{{\"status\":\"ok\",\"session\":\"{:#x}\",\"negotiated\":{},\
         \"active_routes\":{},\"kv_entries\":{},\"tags\":{},\
         \"frames_in\":{},\"frames_out\":{},\"bytes_in\":{},\"bytes_out\":{},\
         \"echo_count\":{},\"errors\":{},\"requests\":{}}}",
        state.node.session.session_id,
        state.node.session.negotiated,
        active,
        kv_entries,
        tags,
        m.frames_in,
        m.frames_out,
        m.bytes_in,
        m.bytes_out,
        m.echo_count,
        m.errors,
        state.request_count
    );
    send_response(200, "OK", "application/json", body.as_bytes());
}

fn route_request(state: &mut ServerState, req: &HttpRequest) {
    match (req.method.as_str(), req.path.as_str()) {
        ("POST", "/heartbeat") => handle_heartbeat(state, &req.body),
        ("GET", "/status") => handle_status(state),
        _ => {
            state.request_count += 1;
            let msg = json_error("not found");
            send_response(404, "Not Found", "application/json", msg.as_bytes());
        }
    }
}

fn main() {
    eprintln!("=== Relay Node Server ===\n");

    let session_id: u64 = 0x00A1_B2C3_D4E5;
    let mut node = relay_node_init(session_id);
    relay_setup_buffers(&mut node);
    eprintln!("[node] Node started (session={:#x}).\n", session_id);

    let mut state = ServerState::new(node);

    eprintln!("--- Phase 0: configuration ---");
    setup_tags(&mut state);
    setup_kv_store(&mut state);
    setup_routing(&mut state);
    run_diagnostic(&state);

    eprintln!("\n--- Phase 1: prior connection data ---");
    populate_initial_buffer(&mut state.node);

    eprintln!("\n--- Phase 2: heartbeat server ready ---");
    eprintln!("[node] New client connected (buffer pool reused).");

    let stdin = io::stdin();
    let mut reader = stdin.lock();

    while let Some(req) = read_request(&mut reader) {
        route_request(&mut state, &req);
    }

    eprintln!("\n--- Phase 3: post-processing ---");
    reset_metrics(&mut state);
    verify_node_integrity(&mut state);

    eprintln!("\n[node] Node stopped.");
}
