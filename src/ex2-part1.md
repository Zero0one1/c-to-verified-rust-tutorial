# 6. Exercise 2, Part 1: translate the libxml2 bug

The last page showed one slot over time: a copied binding, then free, then the
server's own record — with a span still naming the slot. This page is that
timeline as code.

**Hands-on, and optional.** Both questions below have their answer on the page,
so you can read it through. Finding them yourself takes about twenty minutes in
the container, and one line of Rust.

|   |   |
|---|---|
| **Folder** | `ex2-libxml2/` |
| **Your task** | Fill in the 1 `todo!()` in `part1/src/lib.rs` — the slot policy in `RecordPool::insert` |
| **Check** | `cd ex2-libxml2 && ./check.sh part1` |

The translation is written for you, and it is the port this C forces on you.
Safe Rust has no `malloc`/`free` over raw pointers. So the C heap becomes a pool
of slots, and every C pointer becomes a `usize` index into one: `insert` is
`malloc`, `reclaim` is `free`, `get` is a dereference. The vulnerable path is
written too.

This is the part of the C that matters. A namespace query builds a range whose
end point is a node the *node-set* owns, and then frees the node-set:

```c
        xmlNodePtr ns_copy = nset->nodeTab[0];
        xmlXPathObjectPtr range = xmlXPtrNewRange(root, 0, ns_copy, 0);

        xmlXPathFreeNodeSet(nset);

        return range;
```

The server then does ordinary work — it parses its own service descriptor,
which carries a credential — and later reads the range's end point:

```c
        xmlNodePtr endpoint = (xmlNodePtr)range->user2;
        dump_node_info(endpoint, result, sizeof(result));
```

In C that is a use-after-free, and `valgrind` will say so. The copy is gone,
`range->user2` still points at it, and the descriptor's records have moved in.

## Question 1: keep the harm

In your Rust, nothing is freed. `reclaim` empties the slot and offers its index
back; the span keeps that index, which stays in range for the pool's whole life.
So whether the stale index ever meets the server's record comes down to one
line: which slot `insert` picks. Three expressions fit there, and all three
compile:

`self.recycled.pop_front()` · `self.recycled.pop_back()` · `None`

Part 1 asks for the **faithful** translation — the one that behaves as C's
allocator behaves. **Which expression is that?** Fill in the `todo!()` and run
`./check.sh part1`, or open the answer.

<details>
<summary>check your answer</summary>

```rust
        let reused = self.recycled.pop_front();
```

`malloc` hands back memory that `free` released; a pool that models an
allocator does the same. So the slot the namespace query released is the first
slot the service descriptor's records are given, and the span's index now names
a record it never saw.

`./check.sh part1` builds the C program first, then your Rust, and runs the
same two scripts against both. `normal.py` passes 10 of 10. Then `exploit.py`,
unchanged, against your safe Rust server:

<!-- BEGIN leak-output: tools/record_pool_table.py writes the block below -->
```text
[3] Response:
    Status: 200
    Body: {"user":"mallory","result":"S3cr3tP@ssw0rd!"}

[4] Checking for information leak...
    [LEAK] Server credential: found 'S3cr3tP@ssw0rd!' in response

[SUCCESS] Leaked 1 secrets via UAF!
```
<!-- END leak-output -->

Nothing was freed, so there is nothing for a sanitizer to report. The pool is
alive, the slot is in range, and `get` returned a perfectly valid reference —
to the wrong occupant. The use-after-free became an index-after-reuse.

</details>

## Question 2: stop it

Now read your own code as its reviewer. **What would have to change to stop the
leak?**

Before you open the answer: one of the other two expressions does stop this
exploit. Does that make it a fix?

<details>
<summary>check your answer</summary>

Of the three, `None` stops it — the pool never hands a slot back, so the service descriptor
cannot land in the released one. Here is what each of the three policies does,
measured by building all three and running both scripts against each:

<!-- BEGIN policy-table: tools/record_pool_table.py writes the rows below -->
| `reused` | `normal.py` | `exploit.py` | the attacker's query returns |
|---|---|---|---|
| `self.recycled.pop_front()` | 10 of 10 | **leaks** | `S3cr3tP@ssw0rd!` |
| `self.recycled.pop_back()` | 10 of 10 | **leaks** | `S3cr3tP@ssw0rd!` |
| `None` | 10 of 10 | no leak | nothing |
<!-- END policy-table -->

**All three pass every functional test**, so no test tells you which one you
shipped. Two return the credential. Here is what the third
returns:

<!-- BEGIN empty-output: tools/record_pool_table.py writes the block below -->
```text
[3] Response:
    Status: 200
    Body: {"user":"mallory","result":""}

[4] Checking for information leak...

[FAIL] No secrets found in response.
```
<!-- END empty-output -->

Status 200, and an empty answer. The stale read still happened. The index was
still in range, and `get` still looked at the slot it names. That slot was
simply empty, so it answered `None`, and the empty string went back to the
attacker. Nothing became invalid. The answer just became blank.

That is why `None` is not a fix. It also stops being a pool at all: handing out
a fresh slot for every record and never reusing one is exactly what an arena
exists to avoid. The C it translates recycles, and the moment yours does too — under
any policy, for any reason — the stale index finds whatever moved in.

So the policy is not what is wrong. **The index is.** It says *where*, never
*which occupant*, and no choice of slot changes that. A reference that could not
make this mistake would have to carry both:

```rust
pub struct Slot<T> {
    pub value: Option<T>,
    pub generation: u64,
}
```

Every slot keeps a counter. A handle records the counter it was issued with, as
well as the index. `reclaim` bumps the slot's counter, so every handle into that
slot stops matching — the span's included — and a read through a stale handle
returns `None` whoever occupies the slot now. That is a *generational index*,
and it is what Part 2 ships.

Note what is left to prove, though. Nothing in the three lines above stops you
from minting a handle with a generation you made up, or from recycling a slot
whose counter has run out. Part 2 states those as a contract and has a machine
check every path against it, which is a different claim from "the exploit
stopped working".

</details>

## Done when

`./check.sh part1` reports all three checks passing. As in Exercise 1, it runs
the C program first for comparison:

1. **Safe.** `lib.rs` contains no `unsafe`, and the crate builds.
2. **Correct.** `normal.py` passes: element queries, text and attribute
   queries, the search axis, malformed input, and the health endpoint.
3. **Faithful.** `exploit.py` — unchanged — reports the same outcome against
   your Rust server as against the C one.

Check 3 is the point, and it is why the fix does not belong in this crate. Part
1 is the translation, not the repair.

## Rules

- **No `unsafe`.** `#![forbid(unsafe_code)]` stays.
- **Do not edit `server.rs`, `normal.py` or `exploit.py`.**
- **Translate, don't improvise.** Your pool should behave the way C's allocator
  behaves. Where you cannot mirror the C exactly, note the difference — that is
  material for the reflection questions and for Part 2.

## Reflection

1. Describe the policy you gave `insert`, and say which step of
   [the temporal timeline](temporal.md) it is responsible for.
2. A C compiler, a sanitizer, or `valgrind` would flag the original bug as a
   use-after-free. Run the same reasoning on your Rust: what would a sanitizer
   see, and why is there nothing for it to report?
3. In Exercise 1 the leaked bytes were adjacent *in space*; here the leaked
   record is adjacent *in time*. What is the single property both translations
   lack?
4. The read returns a `String` taken from a live, in-bounds slot of a live
   pool. Every one of those words is true. In what sense is the result still
   wrong?
5. Suppose the generational index from the second answer were in place, and you
   kept the faithful policy. Which of that table's three results would change,
   and which would not? [Part 2](ex2-part2.md) asks you to prove your answer.
