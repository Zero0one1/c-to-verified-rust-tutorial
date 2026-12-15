//! Exercise 2, Part 1: the C object model in `../c/lib.c` — and the namespace
//! branch of `evaluate_xpointer` in `../c/server.c` — ported to safe Rust.
//!
//! Safe Rust has no `malloc`/`free` over raw pointers, so the C heap becomes an
//! index-based pool, `RecordPool<T>`, and every C pointer becomes a `usize`
//! index into one. That port is done for you, as is the server (`server.rs`),
//! which must not need changes.
//!
//! What is left is one line: the policy `insert` uses to pick a slot. The
//! exercise page lists the three expressions that fit there.
//!
//! Done when `../check.sh part1` reports all three checks passing:
//!   1. the crate builds with no `unsafe` (enforced by `forbid(unsafe_code)`);
//!   2. `normal.py` passes against your server;
//!   3. `exploit.py` — the same script that attacks the C server — still leaks
//!      the server credential from your server.
//!
//! Hint: `malloc` hands back memory that a recent `free` released. Your pool
//! translates an allocator, so it should behave like one.

#![forbid(unsafe_code)]

use std::collections::VecDeque;

/// C: the heap. `insert` is `malloc` + initialise, `reclaim` is `free`, and
/// `get` / `get_mut` dereference an index — `None` if the slot is empty.
///
/// `recycled` holds the indices `reclaim` has given back, oldest first.
pub struct RecordPool<T> {
    slots: Vec<Option<T>>,
    recycled: VecDeque<usize>,
}

impl<T> RecordPool<T> {
    pub fn new() -> Self {
        RecordPool {
            slots: Vec::new(),
            recycled: VecDeque::new(),
        }
    }

    /// C: `malloc`. Store `item` in a slot and return that slot's index.
    pub fn insert(&mut self, item: T) -> usize {
        // TODO (the slot policy): which slot does a new record go into?
        //   `reused` is `Some(i)` to put this record in slot `i`, or
        //   `None` to append a fresh slot at the end. Three expressions
        //   fit here and all three compile; the exercise page lists them.
        //   Part 1 wants the FAITHFUL translation — the one that behaves
        //   as C's allocator behaves. Reference: 1 line.
        // Reference: 1 line. Write your own; it need not match.
        // The line below is part of this region too, kept so the file
        // still builds. Edit it as your answer needs.
        let reused: Option<usize> = todo!("which slot does a new record go into?");
        if let Some(idx) = reused {
            self.slots[idx] = Some(item);
            idx
        } else {
            let idx = self.slots.len();
            self.slots.push(Some(item));
            idx
        }
    }

    /// C: `free`. Empties the slot and offers it back to `insert`. Indices out
    /// of range are ignored, as `free` ignores a null pointer.
    pub fn reclaim(&mut self, idx: usize) {
        if idx < self.slots.len() {
            self.slots[idx] = None;
            self.recycled.push_back(idx);
        }
    }

    pub fn get(&self, idx: usize) -> Option<&T> {
        self.slots.get(idx)?.as_ref()
    }

    pub fn get_mut(&mut self, idx: usize) -> Option<&mut T> {
        self.slots.get_mut(idx)?.as_mut()
    }

    pub fn active_count(&self) -> usize {
        self.slots.iter().filter(|s| s.is_some()).count()
    }

    pub fn capacity(&self) -> usize {
        self.slots.len()
    }
}

pub struct MetadataEntry {
    pub qualifier: Option<String>,
    pub value: String,
}

pub struct TextEntry {
    pub content: String,
}

pub struct NodeEntry {
    pub tag: String,
    pub binding_id: Option<usize>,
    pub children: Vec<usize>,
    pub content_id: Option<usize>,
    pub attr_ids: Vec<usize>,
}

pub struct DocumentStore {
    pub metadata: RecordPool<MetadataEntry>,
    pub nodes: RecordPool<NodeEntry>,
    pub text: RecordPool<TextEntry>,
}

pub fn create_store() -> DocumentStore {
    DocumentStore {
        metadata: RecordPool::new(),
        nodes: RecordPool::new(),
        text: RecordPool::new(),
    }
}

pub fn register_binding(store: &mut DocumentStore, qualifier: &str, uri: &str) -> usize {
    store.metadata.insert(MetadataEntry {
        qualifier: Some(qualifier.to_owned()),
        value: uri.to_owned(),
    })
}

pub fn register_attribute(store: &mut DocumentStore, _name: &str, value: &str) -> usize {
    store.metadata.insert(MetadataEntry {
        qualifier: None,
        value: value.to_owned(),
    })
}

pub fn create_node(store: &mut DocumentStore, tag: &str) -> usize {
    store.nodes.insert(NodeEntry {
        tag: tag.to_owned(),
        binding_id: None,
        children: Vec::new(),
        content_id: None,
        attr_ids: Vec::new(),
    })
}

pub fn append_content(store: &mut DocumentStore, text: &str) -> usize {
    store.text.insert(TextEntry {
        content: text.to_owned(),
    })
}

pub fn attach_binding(store: &mut DocumentStore, node_id: usize, binding_id: usize) {
    if let Some(node) = store.nodes.get_mut(node_id) {
        node.binding_id = Some(binding_id);
    }
}

pub fn attach_child(store: &mut DocumentStore, parent_id: usize, child_id: usize) {
    if let Some(parent) = store.nodes.get_mut(parent_id) {
        parent.children.push(child_id);
    }
}

enum QueryAxis {
    Namespace,
    Child,
    Attribute,
    Text,
    Search(String),
    Unknown,
}

fn parse_expression(expr: &str) -> QueryAxis {
    if expr.contains("namespace::") {
        QueryAxis::Namespace
    } else if expr.contains("child::") {
        QueryAxis::Child
    } else if expr.contains("attribute::") || expr.contains('@') {
        QueryAxis::Attribute
    } else if expr.contains("text()") {
        QueryAxis::Text
    } else if let Some(tag) = expr.strip_prefix("search:") {
        QueryAxis::Search(tag.trim().to_owned())
    } else {
        QueryAxis::Unknown
    }
}

pub enum QueryResult {
    Span(DocumentSpan),
    Content(String),
    Matches(Vec<usize>),
    Empty,
}

pub struct DocumentSpan {
    pub anchor: usize,
    pub target_ref: usize,
}

pub fn evaluate_query(
    store: &mut DocumentStore,
    node_id: usize,
    expression: &str,
) -> QueryResult {
    let axis = parse_expression(expression);
    match axis {
        QueryAxis::Namespace => match resolve_namespace_axis(store, node_id) {
            Some(span) => QueryResult::Span(span),
            None => QueryResult::Empty,
        },
        QueryAxis::Child => {
            let children = resolve_child_axis(store, node_id);
            if children.is_empty() {
                QueryResult::Empty
            } else {
                QueryResult::Matches(children)
            }
        }
        QueryAxis::Attribute => {
            let values = resolve_attribute_axis(store, node_id);
            if values.is_empty() {
                QueryResult::Empty
            } else {
                QueryResult::Content(values.join(", "))
            }
        }
        QueryAxis::Text => {
            let text = collect_text_content(store, node_id);
            if text.is_empty() {
                QueryResult::Empty
            } else {
                QueryResult::Content(text)
            }
        }
        QueryAxis::Search(ref tag) => {
            let nodes = find_nodes_by_tag(store, tag);
            if nodes.is_empty() {
                QueryResult::Empty
            } else {
                QueryResult::Matches(nodes)
            }
        }
        QueryAxis::Unknown => QueryResult::Empty,
    }
}

/// C: the `namespace::` branch of `evaluate_xpointer` in `../c/server.c`,
/// which calls `xmlXPathNodeSetDupNs`, `xmlXPtrNewRange` and
/// `xmlXPathFreeNodeSet` in that order. The span's end point is the *copy*,
/// and the copy is released while the span still names it.
fn resolve_namespace_axis(
    store: &mut DocumentStore,
    node_id: usize,
) -> Option<DocumentSpan> {
    let binding_id = store.nodes.get(node_id)?.binding_id?;
    let src = store.metadata.get(binding_id)?;
    let snapshot = MetadataEntry {
        qualifier: src.qualifier.clone(),
        value: src.value.clone(),
    };
    let snapshot_id = store.metadata.insert(snapshot);
    let span = DocumentSpan {
        anchor: node_id,
        target_ref: snapshot_id,
    };
    store.metadata.reclaim(snapshot_id);
    Some(span)
}

fn resolve_child_axis(store: &DocumentStore, node_id: usize) -> Vec<usize> {
    store
        .nodes
        .get(node_id)
        .map(|n| n.children.clone())
        .unwrap_or_default()
}

fn resolve_attribute_axis(store: &DocumentStore, node_id: usize) -> Vec<String> {
    let node = match store.nodes.get(node_id) {
        Some(n) => n,
        None => return Vec::new(),
    };
    let mut values = Vec::new();
    for &attr_id in &node.attr_ids {
        if let Some(entry) = store.metadata.get(attr_id) {
            values.push(entry.value.clone());
        }
    }
    values
}

/// C: `dump_node_info` reading the range's end point. Reads whatever the
/// index names *now*.
pub fn extract_span_value(store: &DocumentStore, span: &DocumentSpan) -> String {
    store
        .metadata
        .get(span.target_ref)
        .map(|e| e.value.clone())
        .unwrap_or_default()
}

pub fn find_nodes_by_tag(store: &DocumentStore, tag: &str) -> Vec<usize> {
    let mut results = Vec::new();
    for idx in 0..store.nodes.capacity() {
        if let Some(node) = store.nodes.get(idx) {
            if node.tag == tag {
                results.push(idx);
            }
        }
    }
    results
}

pub fn count_descendants(store: &DocumentStore, node_id: usize) -> usize {
    let node = match store.nodes.get(node_id) {
        Some(n) => n,
        None => return 0,
    };
    let children = node.children.clone();
    let mut count = children.len();
    for child_id in children {
        count += count_descendants(store, child_id);
    }
    count
}

pub struct StoreSummary {
    pub total_nodes: usize,
    pub total_text: usize,
    pub total_metadata: usize,
    pub pool_capacity: usize,
}

pub fn store_summary(store: &DocumentStore) -> StoreSummary {
    StoreSummary {
        total_nodes: store.nodes.active_count(),
        total_text: store.text.active_count(),
        total_metadata: store.metadata.active_count(),
        pool_capacity: store.metadata.capacity()
            + store.nodes.capacity()
            + store.text.capacity(),
    }
}

pub fn collect_text_content(store: &DocumentStore, node_id: usize) -> String {
    let mut result = String::new();
    if let Some(node) = store.nodes.get(node_id) {
        if let Some(cid) = node.content_id {
            if let Some(text) = store.text.get(cid) {
                result.push_str(&text.content);
            }
        }
        let children = node.children.clone();
        for child_id in children {
            let child_text = collect_text_content(store, child_id);
            if !child_text.is_empty() {
                if !result.is_empty() {
                    result.push(' ');
                }
                result.push_str(&child_text);
            }
        }
    }
    result
}
