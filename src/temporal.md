# 5. Temporal coalescing: one slot, many owners

Exercise 2 is derived from a libxml2 use-after-free, simplified the same way to
the part that matters — here, the temporal case. This page is its background, in
the same shape as [the spatial one](spatial.md).

## The pattern

The first pattern coalesced objects **in space**: two objects side by side in
one buffer. This one coalesces them **in time**.

A program that allocates and frees many small records does not go back to the
system allocator each time. It keeps a pool, often called an arena: a vector of
slots, plus a free list. Freeing a record marks its slot reusable; allocating
takes a slot off the free list and puts the new record there. So one slot holds
a succession of logical objects, one after another in time.

A reference to a record is just the slot's index. The index says *where*, never
*which occupant*. So suppose a reference outlives the record it names. The
record is freed, the slot goes to somebody else, and the old reference is read.
It reads the new occupant.

## The CVE: libxml2's XPointer ranges (CVE-2016-4658)

You do not need to know libxml2 for the exercise. Two facts about it are enough.
A namespace query cannot return nodes from the document tree, because namespace
declarations are not stored as nodes, so it makes **temporary copies** — and the
result it hands back owns them. Separately, an XPointer *range* marks a region of
the document by storing a node as its end point.

The bug is an ownership mismatch. A range could use one of those temporary
copies as its end point without taking a copy of its own. Releasing the query's
result then freed the node, and the end point was left dangling. A later
allocation reused that memory. Reading the end point returned whatever had moved
in.

In the exercise's model:

1. A namespace query copies the node's binding into a fresh record and builds a
   span whose end point is that copy.
2. The query then releases the copy, but the span keeps its index.
3. The server does ordinary work next: it parses its own service descriptor,
   which contains a credential. Those records go into the free slots, including
   the one just released.
4. Reading the span's end point returns the record that is there *now*.

<svg viewBox="0 0 620 214" style="max-width:100%" role="img"
     aria-label="One pool slot over time: it holds the copied binding, then is free, then holds the server's record. The span's index still says slot 3, so reading it returns the new occupant.">
  <g fill="none" stroke="currentColor" opacity="0.65">
    <rect x="40" y="46" width="160" height="36"/>
    <rect x="230" y="46" width="160" height="36" stroke-dasharray="5 4"/>
    <rect x="40" y="150" width="140" height="28"/>
  </g>
  <rect x="420" y="46" width="160" height="36" fill="none" stroke="#e03b3b" stroke-width="2"/>
  <path d="M110 148 L110 90" stroke="currentColor" opacity="0.6" stroke-dasharray="4 3"
        marker-end="url(#ta)"/>
  <path d="M184 158 L466 88" stroke="#e03b3b" stroke-width="1.8" marker-end="url(#tb)"/>
  <g font-family="inherit" font-size="12" fill="currentColor">
    <text x="10" y="14" font-weight="bold">one pool slot, left to right in time</text>
    <text x="40" y="40" font-size="11" opacity="0.85">1 the binding is copied here</text>
    <text x="230" y="40" font-size="11" opacity="0.85">2 the copy is released</text>
    <text x="420" y="40" font-size="11" opacity="0.85">3 the server's record lands</text>
    <text x="120" y="69" text-anchor="middle" font-family="monospace" font-size="11">"http://example.org"</text>
    <text x="310" y="69" text-anchor="middle" font-size="11" opacity="0.7">free</text>
    <text x="500" y="69" text-anchor="middle" font-family="monospace" font-size="11">the server's secret</text>
    <text x="122" y="124" font-size="11" opacity="0.85">the span is built in 1</text>
    <text x="372" y="104" font-size="11" text-anchor="end" fill="#e03b3b">4: reading it returns the secret</text>
    <text x="110" y="169" text-anchor="middle" font-family="monospace" font-size="11.5">span.end = 3</text>
    <text x="10" y="202" font-size="11.5">the index never changes; what it names does</text>
  </g>
  <defs>
    <marker id="ta" markerWidth="8" markerHeight="8" refX="6" refY="4" orient="auto"><path d="M0,0 L8,4 L0,8 z" fill="currentColor" opacity="0.6"/></marker>
    <marker id="tb" markerWidth="8" markerHeight="8" refX="6" refY="4" orient="auto"><path d="M0,0 L8,4 L0,8 z" fill="#e03b3b"/></marker>
  </defs>
</svg>

## Why safe Rust does not stop it

A direct translation cannot use raw pointers, so the C heap becomes an explicit
pool and every C pointer becomes a `usize` index. Rust will not let you read a
freed `Box`. But nothing here is freed in Rust's sense: the pool is alive, the
slot is alive, and the index is in range. `get(idx)` returns a perfectly valid
`&MetadataEntry` — just not the one the span was built from.

The use-after-free became an index-after-reuse. No undefined behavior, same
disclosure.

Keep two questions in mind for the exercise:

- *What does an index identify?* A location, not an occupant.
- *What would an index have to carry for Rust's checks to catch this?* That is
  the question Part 2 answers.
