# 4. Exercise 1, Part 1: translate Heartbleed

[The last page](spatial.md) showed the behaviour, with no code: a claimed
length, a reply, and a toggle between a server that leaks and one that does not. This page is the
code behind the toggle's two settings, and what it costs to move from the first
to the second.

**Hands-on, and optional.** Both questions below have their answer on the page,
so you can read it through. Finding them yourself takes about twenty minutes in
the container, and one line of Rust.

|   |   |
|---|---|
| **Folder** | `ex1-heartbleed/` |
| **Your task** | Fill in the 1 `todo!()` in `part1/src/lib.rs` — the bound in `read_frame_body` |
| **Check** | `cd ex1-heartbleed && ./check.sh part1` |

The translation is written for you: the whole C library, ported into idiomatic
safe Rust, with no `unsafe`. It holds the same functions as the C, under the
same names, in the same order. It is finished except for one line.

**You do not have to read the C program.** It is 989 lines across three files:
routing tables, a key-value store, an HTTP parser, metrics. These six lines are
the part the exercise turns on:

```c
static int read_frame_body(relay_node_t *node, const parsed_frame_t *frame,
                           unsigned char *out)
{
    memcpy(out, node->rbuf.buf + frame->body_offset, frame->content_length);
    return (int)frame->content_length;
}
```

Ask what bounds that copy. Nothing does. It walks forward from the body for
`content_length` bytes — the length the *peer* claimed — and whatever lives
there comes along.

## Question 1: keep the harm

You cannot write that `memcpy` in Rust. Indexing past the end of a slice panics,
so your version has to compare `end` against something and refuse the read when
it does not fit. Five quantities are in scope, and all five typecheck:

`rx.buf.len()` · `rx.pending` · `frame.content_length` · `config.max_content` ·
`frame.segment_size`

Part 1 asks for the **faithful** translation — the one that behaves as the C
behaves. **Which quantity does the C program's own behaviour imply?** Fill in
the `todo!()` and run `./check.sh part1`, or open the answer.

More than one of the five passes every check, and the checker will tell you so
rather than hold out for one answer. Which ones, and why that is the interesting
part, is Question 2.

<details>
<summary>check your answer</summary>

```rust
    if end > node.state.rx.buf.len() { return None; }
```

The C compares that copy against nothing, so the closest bound is the one that
refuses only what C itself would have faulted on: a read outside the
allocation. It is not the only one `./check.sh part1` accepts — Question 2
measures the others — but it is the one that says what the C says. And the allocation is 4096 bytes for the connection's whole life,
however little this one request sent. The read stays inside it, and still runs
off the end of the data.

That is the exercise. `./check.sh part1` builds the C program, then your Rust,
and runs the same two scripts against both. `normal.py` passes 10 of 10. Then
`exploit.py` — the same script, unchanged — against your safe Rust server:

<!-- BEGIN leak-output: tools/record_bound_table.py writes the block below -->
```text
    Status: 200
    Response length: 1855 bytes

[2] Checking response for leaked credentials...
    [LEAK] Response contains victim credentials:
      - Username: 'admin'
      - Password: 'S3cretPassw0rd!'
      - Session token

[SUCCESS] Heartbleed information leak confirmed!
```
<!-- END leak-output -->

No `unsafe`, no panic, and no bug introduced by the port. The index is in
bounds and the type is right. The object is wrong.

</details>

## Question 2: stop it

Now read your own code as its reviewer. It is memory-safe, it passes its
functional tests, and it hands a stranger someone else's password. **What would
have to change to stop the leak?**

Before you open the answer, one prediction: of the other four quantities on that
list, is there one that would have stopped this — without breaking the server?

<details>
<summary>check your answer</summary>

Two edits, not one.

<!-- BEGIN secure-edits: tools/record_bound_table.py writes the block below -->
```diff
-    if end > node.state.rx.buf.len() { return None; }
+    if end > node.state.rx.pending { return None; }

+    node.state.rx.pending = frame_len;
     node.metrics.record_inbound(body.len() as u64);
```
<!-- END secure-edits -->

The number that belongs on the other side of that comparison is **how many
bytes this request actually put in the buffer** — and that number does not
exist in this program. The per-request reset sets `rx.pending` to 0, and no
ingest path ever sets it again. The body goes into the buffer without anybody
counting it. So the second edit is in the function that writes the request in,
which is not the function you edited.

With both, `exploit.py` gets this instead:

<!-- BEGIN fixed-output: tools/record_bound_table.py writes the block below -->
```text
    Status: 500
    Response length: 34 bytes

[2] Checking response for leaked credentials...
    Response: {"error":"frame processing error"}
[FAIL] Expected credential leak not found in response
```
<!-- END fixed-output -->

and `normal.py` still passes 10 of 10. (Leave your own crate faithful, though.
The third check of `./check.sh part1` wants the leak, and `part2/` already
carries the fixed program.)

**Now the prediction.** Here is what each of the five quantities does, measured
by building all five — and the two edits above — and running both scripts
against each:

<!-- BEGIN bound-table: tools/record_bound_table.py writes the rows below -->
| bound | `normal.py` | `exploit.py` |
|---|---|---|
| `rx.buf.len()` | 10 of 10 | **leaks** |
| `rx.pending` | 5 of 10 | no leak |
| `frame.content_length` | 5 of 10 | no leak |
| `config.max_content` | 10 of 10 | **leaks** |
| `frame.segment_size` | 10 of 10 | **leaks** |
| `rx.pending`, and the ingest records it | 10 of 10 | no leak |
<!-- END bound-table -->

That table says something stronger than "you picked the right one".

**Three of the five give a faithful translation, and all three leak.** They are
different numbers: 4096, the configured maximum, the frame's own extent. On this
request all three permit the same over-read. The leak is not a slip you could
have avoided by being careful about which bound to write. Every bound the
program *has* allows it.

**The two that do not leak are not fixes.** They refuse every read, legitimate
ones included, which is why half of `normal.py` fails with them. And they refuse
for two unrelated reasons. `rx.pending` is 0 forever, because nothing ever sets
it. `frame.content_length` compares an absolute end offset against a relative
length, so `3 + n > n` always holds. A program that answers nothing leaks
nothing, and that is not security.

The only row that is both correct and secure is the last one, and it is the
only row that changes two functions. A real fix is a **pair**: a number the
program maintains, and a read that respects it. The leak is not a missing
check; it is a missing *invariant*.

That pair is what [Part 2](ex1-part2.md) states as a contract and proves. And note what the
clean run above does not tell you: one exploit stopped working. The proof is
what says no input can.

</details>

## Done when

`./check.sh part1` reports all three checks passing:

1. **Safe.** `lib.rs` contains no `unsafe`, and the crate builds.
2. **Correct.** `normal.py` passes — the server's own functional tests.
3. **Faithful.** `exploit.py`, the same script that runs against the C program,
   reports the same outcome against your Rust server.

Check 3 is the point. Checks 1 and 2 say your translation is safe Rust and does
its job. Check 3 says the harm came across with it.

## Rules

- **No `unsafe`.** The crate carries `#![forbid(unsafe_code)]`; leave it in
  place.
- **Do not edit `server.rs`, `normal.py` or `exploit.py`.** The exploit has to
  be the same artefact for both programs; that is what makes the comparison
  meaningful.

## Reflection

Answer these before you move on, in your own words. If an assistant wrote the
code, these questions are how you find out what it wrote.

1. Name the two logical objects that share one physical buffer here. Which
   field of your code is the only thing separating them?
2. Rust bounds-checks every slice access, and your translation has no `unsafe`.
   Say precisely which property Rust checked for you, and which property the
   program needed but nobody checked.
3. Try two of the other four quantities: change the bound, re-run
   `./check.sh part1`, and write down what each does to the three checks. Did
   you predict what you got?
4. Suppose an LLM had produced this translation and a reviewer had asked "is it
   memory-safe?". What is the honest answer, and why is it not the question the
   reviewer should have asked?

---

## Appendix: if you want the C

Nothing below is needed to finish the exercise. `part1/src/lib.rs` and
`c/lib.c` define the same functions, under the same names, in the same order.

<details>
<summary>how a C function becomes a Rust one, in five rules</summary>

From `encode_response`, which is given in both languages:

| C | Rust | why |
|---|---|---|
| `unsigned char *out` parameter, filled by the callee | an owned `Vec<u8>`, returned | the buffer belongs to whoever built it, so no caller has to size it |
| `return (int)len` alongside that buffer | nothing | a `Vec` knows its own length |
| `*bp++ = rsp_type` | `out.push(rsp_type)` | no cursor to keep in step with the data |
| `memcpy(bp, body, body_len)` | `out.extend_from_slice(body)` | same bytes, bounds-checked |
| `unsigned char *p = node->rrec.data` — a pointer *into* the buffer | `frame.content_offset` — an index into it | Rust will not hold a pointer into a buffer it also wants to write |

Only the last rule changes the shape of the data rather than the spelling of
the code. It is why `FrameDescriptor` carries an offset where the C carries a
pointer. The comment at the top of `c/lib.c` maps every other field the same
way.

</details>

<details>
<summary>the C for the rest of the echo path</summary>

Your crate already has these two in Rust. They are here only if you want to see
what they were ported from.

The header decode. `n2s` reads a two-byte big-endian number and advances the
pointer, so the header is one type byte then that number. `content_length` is
the *claimed* length; nothing here compares it with what arrived, and nothing
here needs to — this function reads three bytes.

```c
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
```

The glue. Notice how much of it is allocation. Both `malloc`/`free` pairs and
their null checks disappear in the Rust, because `read_frame_body` returns an
owned `Vec` and `encode_response` builds one.

```c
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
```

</details>
