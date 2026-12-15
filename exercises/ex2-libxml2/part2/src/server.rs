#![forbid(unsafe_code)]

use dom_lib::*;
use std::io::{self, BufRead, Write};

static SERVICE_TOKEN_HEX: &str = "533363723374504073737730726421";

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

fn hex_decode(hex: &str) -> String {
    (0..hex.len())
        .step_by(2)
        .filter_map(|i| hex.get(i..i + 2))
        .filter_map(|pair| u8::from_str_radix(pair, 16).ok())
        .map(|b| b as char)
        .collect()
}

fn build_service_descriptor() -> String {
    let token = hex_decode(SERVICE_TOKEN_HEX);
    format!(
        "<endpoint token=\"{}\" host=\"api.internal\"><backend>primary</backend></endpoint>",
        token
    )
}

struct ParsedDocument {
    /// `None` when the input produced no elements at all — there is no such
    /// thing as a "default" handle, so we do not fabricate one.
    root_id: Option<NodeHandle>,
    first_text_id: Option<TextHandle>,
}

fn parse_markup(input: &str, store: &mut DocumentStore) -> ParsedDocument {
    let bytes = input.as_bytes();
    let mut pos = 0usize;
    let mut stack: Vec<NodeHandle> = Vec::new();
    let mut root_id: Option<NodeHandle> = None;
    let mut first_text_id: Option<TextHandle> = None;

    while pos < bytes.len() {
        if bytes[pos] != b'<' {
            let start = pos;
            while pos < bytes.len() && bytes[pos] != b'<' {
                pos += 1;
            }
            let text = std::str::from_utf8(&bytes[start..pos]).unwrap_or("");
            if !text.is_empty() && !stack.is_empty() {
                let tid = append_content(store, text);
                let parent = *stack.last().unwrap();
                if let Some(node) = store.nodes.get_mut(parent) {
                    node.content_id = Some(tid);
                }
                if first_text_id.is_none() {
                    first_text_id = Some(tid);
                }
            }
            continue;
        }

        pos += 1;

        if pos < bytes.len() && bytes[pos] == b'/' {
            while pos < bytes.len() && bytes[pos] != b'>' {
                pos += 1;
            }
            if pos < bytes.len() {
                pos += 1;
            }
            stack.pop();
            continue;
        }

        let tag_start = pos;
        while pos < bytes.len() && !matches!(bytes[pos], b'>' | b' ' | b'/') {
            pos += 1;
        }
        let tag = std::str::from_utf8(&bytes[tag_start..pos])
            .unwrap_or("")
            .to_owned();

        let attr_start = pos;
        let mut attr_end = pos;
        while attr_end < bytes.len() && bytes[attr_end] != b'>' {
            attr_end += 1;
        }
        let attr_region = &bytes[attr_start..attr_end];

        let mut ns_prefix = String::new();
        let mut ns_uri = String::new();
        if let Some(off) = find_subsequence(attr_region, b"xmlns:") {
            let mut q = attr_start + off + 6;
            let pstart = q;
            while q < attr_end && bytes[q] != b'=' {
                q += 1;
            }
            ns_prefix = std::str::from_utf8(&bytes[pstart..q])
                .unwrap_or("")
                .to_owned();
            while q < attr_end && bytes[q] != b'"' {
                q += 1;
            }
            if q < attr_end {
                q += 1;
            }
            let href_start = q;
            while q < attr_end && bytes[q] != b'"' {
                q += 1;
            }
            ns_uri = std::str::from_utf8(&bytes[href_start..q])
                .unwrap_or("")
                .to_owned();
        }

        {
            let mut q = attr_start;
            while q < attr_end {
                while q < attr_end && bytes[q] == b' ' {
                    q += 1;
                }
                if q >= attr_end {
                    break;
                }
                let key_start = q;
                while q < attr_end && bytes[q] != b'=' && bytes[q] != b' ' {
                    q += 1;
                }
                let key = std::str::from_utf8(&bytes[key_start..q]).unwrap_or("");
                if q < attr_end && bytes[q] == b'=' {
                    q += 1;
                    if q < attr_end && bytes[q] == b'"' {
                        q += 1;
                        let val_start = q;
                        while q < attr_end && bytes[q] != b'"' {
                            q += 1;
                        }
                        let val = std::str::from_utf8(&bytes[val_start..q]).unwrap_or("");
                        if q < attr_end {
                            q += 1;
                        }
                        if !key.starts_with("xmlns") {
                            register_attribute(store, key, val);
                        }
                    }
                } else {
                    q += 1;
                }
            }
        }

        pos = attr_end;
        if pos < bytes.len() {
            pos += 1;
        }

        let node_id = create_node(store, &tag);

        if !ns_uri.is_empty() {
            let binding_id = register_binding(store, &ns_prefix, &ns_uri);
            attach_binding(store, node_id, binding_id);
        }

        if let Some(&parent_id) = stack.last() {
            attach_child(store, parent_id, node_id);
        }

        if stack.is_empty() {
            root_id = Some(node_id);
        }
        stack.push(node_id);
    }

    ParsedDocument {
        root_id,
        first_text_id,
    }
}

fn find_subsequence(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        if ch >= ' ' {
            match ch {
                '"' => out.push_str("\\\""),
                '\\' => out.push_str("\\\\"),
                _ => out.push(ch),
            }
        }
    }
    out
}

fn format_node_list(store: &DocumentStore, ids: &[NodeHandle]) -> String {
    let summaries: Vec<String> = ids
        .iter()
        .take(10)
        .map(|&id| collect_text_content(store, id))
        .filter(|s| !s.is_empty())
        .collect();
    if summaries.is_empty() {
        format!("found {} nodes (no text)", ids.len())
    } else {
        summaries.join("; ")
    }
}

fn format_stats(store: &DocumentStore) -> String {
    let summary = store_summary(store);
    format!(
        "nodes={},text={},metadata={},capacity={}",
        summary.total_nodes,
        summary.total_text,
        summary.total_metadata,
        summary.pool_capacity
    )
}

fn validate_xml_structure(input: &str) -> (bool, Vec<String>) {
    let bytes = input.as_bytes();
    let mut pos = 0usize;
    let mut tag_stack: Vec<String> = Vec::new();
    let mut issues: Vec<String> = Vec::new();
    let mut element_count = 0usize;
    let mut text_count = 0usize;

    while pos < bytes.len() {
        if bytes[pos] != b'<' {
            let start = pos;
            while pos < bytes.len() && bytes[pos] != b'<' {
                pos += 1;
            }
            let segment = std::str::from_utf8(&bytes[start..pos]).unwrap_or("");
            if !segment.trim().is_empty() {
                text_count += 1;
            }
            continue;
        }
        pos += 1;
        if pos >= bytes.len() {
            issues.push("unexpected end after '<'".to_owned());
            break;
        }
        if bytes[pos] == b'/' {
            pos += 1;
            let tag_start = pos;
            while pos < bytes.len() && bytes[pos] != b'>' {
                pos += 1;
            }
            let close_tag = std::str::from_utf8(&bytes[tag_start..pos])
                .unwrap_or("")
                .trim()
                .to_owned();
            if pos < bytes.len() {
                pos += 1;
            }
            match tag_stack.pop() {
                Some(open_tag) if open_tag == close_tag => {}
                Some(open_tag) => {
                    issues.push(format!(
                        "mismatched tags: expected </{}>, found </{}>",
                        open_tag, close_tag
                    ));
                }
                None => {
                    issues.push(format!("unexpected closing tag </{}>", close_tag));
                }
            }
            continue;
        }
        let tag_start = pos;
        while pos < bytes.len() && !matches!(bytes[pos], b'>' | b' ' | b'/') {
            pos += 1;
        }
        let tag = std::str::from_utf8(&bytes[tag_start..pos])
            .unwrap_or("")
            .to_owned();
        while pos < bytes.len() && bytes[pos] != b'>' {
            pos += 1;
        }
        if pos < bytes.len() {
            pos += 1;
        }
        element_count += 1;
        tag_stack.push(tag);
    }

    for unclosed in &tag_stack {
        issues.push(format!("unclosed element <{}>", unclosed));
    }

    let valid = issues.is_empty();
    issues.insert(
        0,
        format!("elements={}, text_segments={}", element_count, text_count),
    );
    (valid, issues)
}

fn handle_health() {
    let body = b"{\"status\":\"ok\",\"service\":\"xpointer-query\"}";
    send_response(200, "OK", "application/json", body);
}

fn handle_validate(body: &[u8]) {
    let text = String::from_utf8_lossy(body);
    let mut xml = String::new();

    for line in text.lines() {
        if let Some(val) = line.strip_prefix("xml\t") {
            xml = val.to_owned();
        }
    }

    if xml.is_empty() {
        send_response(400, "Bad Request", "", b"missing field: xml");
        return;
    }

    eprintln!("[server] POST /validate len={}", xml.len());

    let (valid, issues) = validate_xml_structure(&xml);
    let issues_json: Vec<String> = issues
        .iter()
        .map(|s| format!("\"{}\"", json_escape(s)))
        .collect();
    let resp = format!(
        "{{\"valid\":{},\"issues\":[{}]}}",
        valid,
        issues_json.join(",")
    );
    send_response(200, "OK", "application/json", resp.as_bytes());
}

fn handle_search(body: &[u8]) {
    let text = String::from_utf8_lossy(body);
    let mut xml = String::new();
    let mut tag_name = String::new();

    for line in text.lines() {
        if let Some(val) = line.strip_prefix("xml\t") {
            xml = val.to_owned();
        } else if let Some(val) = line.strip_prefix("tag\t") {
            tag_name = val.to_owned();
        }
    }

    if xml.is_empty() || tag_name.is_empty() {
        send_response(400, "Bad Request", "", b"missing fields: xml, tag");
        return;
    }

    eprintln!("[server] POST /search tag={}", tag_name);

    let mut store = create_store();
    let doc = parse_markup(&xml, &mut store);
    // R20: search from the parsed document's own root, not by scanning the pool.
    let matches = match doc.root_id {
        Some(root) => find_nodes_by_tag(&store, root, &tag_name),
        None => Vec::new(),
    };

    let contents: Vec<String> = matches
        .iter()
        .take(20)
        .map(|&id| {
            let text = collect_text_content(&store, id);
            if text.is_empty() {
                format!("\"node_{}\"", id.index())
            } else {
                format!("\"{}\"", json_escape(&text))
            }
        })
        .collect();

    let summary = store_summary(&store);
    let resp = format!(
        "{{\"tag\":\"{}\",\"count\":{},\"results\":[{}],\"store_nodes\":{}}}",
        json_escape(&tag_name),
        matches.len(),
        contents.join(","),
        summary.total_nodes
    );
    send_response(200, "OK", "application/json", resp.as_bytes());
}

fn handle_query(body: &[u8]) {
    let text = String::from_utf8_lossy(body);
    let mut user_name = String::new();
    let mut xml = String::new();
    let mut expression = String::new();

    for line in text.lines() {
        if let Some(val) = line.strip_prefix("user_name\t") {
            user_name = val.to_owned();
        } else if let Some(val) = line.strip_prefix("xml\t") {
            xml = val.to_owned();
        } else if let Some(val) = line.strip_prefix("xpointer\t") {
            expression = val.to_owned();
        }
    }

    if user_name.is_empty() || xml.is_empty() || expression.is_empty() {
        send_response(400, "Bad Request", "", b"missing fields: user_name, xml, xpointer");
        return;
    }

    eprintln!("[server] POST /query user={} xpointer={}", user_name, expression);

    let mut store = create_store();
    let doc = parse_markup(&xml, &mut store);

    let descendant_count = match doc.root_id {
        Some(root) => count_descendants(&store, root),
        None => 0,
    };
    let pre_summary = store_summary(&store);

    let query_result = match doc.root_id {
        Some(root) => evaluate_query(&mut store, root, &expression),
        None => QueryResult::Empty,
    };

    let _service = parse_markup(&build_service_descriptor(), &mut store);

    let result = match query_result {
        QueryResult::Span(ref s) => extract_span_value(&store, s),
        QueryResult::Content(ref text) => text.clone(),
        QueryResult::Matches(ref ids) => format_node_list(&store, ids),
        QueryResult::Empty => {
            if expression == "stats" {
                format_stats(&store)
            } else {
                match doc.first_text_id {
                    Some(tid) => store
                        .text
                        .get(tid)
                        .map(|t| t.content.clone())
                        .unwrap_or_default(),
                    None => "(empty)".to_owned(),
                }
            }
        }
    };

    let post_summary = store_summary(&store);

    eprintln!(
        "[info] user={} descendants={} meta_before={} meta_after={}",
        user_name,
        descendant_count,
        pre_summary.total_metadata,
        post_summary.total_metadata
    );

    let resp = format!(
        "{{\"user\":\"{}\",\"result\":\"{}\"}}",
        json_escape(&user_name),
        json_escape(&result)
    );
    send_response(200, "OK", "application/json", resp.as_bytes());
}

fn main() {
    eprintln!("[server] XPointer query server ready");

    let stdin = io::stdin();
    let mut reader = stdin.lock();

    while let Some(req) = read_request(&mut reader) {
        match (req.method.as_str(), req.path.as_str()) {
            ("POST", "/query") => handle_query(&req.body),
            ("POST", "/validate") => handle_validate(&req.body),
            ("POST", "/search") => handle_search(&req.body),
            ("GET", "/health") => handle_health(),
            _ => send_response(404, "Not Found", "", b"not found"),
        }
    }
}
