# 9. Exercise 1, Part 2: prove no residual byte leaks

Part 1 asked you to keep the harm. This part asks you to rule it out, for
*every* input rather than for the one the exploit sends.

The executable code is given, and it is our **secure** translation rather than
your Part 1 one. Nothing you write changes what the program does. What is
missing is the argument that it does it for the right reason.

**Not doing the exercise?** Read to the end of "What to write yourself, and
what to delegate" anyway. That much is a worked example of a security property
stated in Verus, and of where each supporting fact has to live — which is what
[the concept page](proofs.md) described in words. Reflection questions 3, 4 and
5 are answerable from the page alone.

|   |   |
|---|---|
| **Folder** | `ex1-heartbleed/part2/` |
| **Given** | the secure translation, its specification vocabulary, the security theorem's statement, and the server |
| **Your task** | Fill in the 7 `TODO` blocks in `part2/src/lib.rs` |
| **Check** | `cd ex1-heartbleed && ./check.sh part2` |

## The theorem, in Verus

[The concept page](proofs.md) asked you to start from the harm and write the one
sentence that forbids it. For this exercise, that sentence was:

> Every byte that leaves on the wire is either zero padding, or a copy of a byte
> that this connection actually received.

Here is the same sentence as a verifier reads it — `security_theorem`'s
signature in `part2/src/lib.rs`, given to you in full. Writing the statement is
not the exercise; proving it is.

```rust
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
```

Read it in three passes.

**The premises.** `pre` and `post` are the node before and after one
request-handling step. `emitted_from_received` is a `spec fn` given to you,
saying what such a step may leave on the wire; `rx.wf()` is the receive buffer's
type invariant. The thing to check about any premise is whether a real caller
can supply it. Two of the seven `TODO` blocks are where you make one do exactly
that.

**The claim.** Two cases joined by `|||`: either the outbound buffer is
byte-for-byte what it was, or a frame went out. In the second case, look at
every position `i` from the end of the 3-byte header to `tx.spec_pending()`.
Each one holds a zero pad byte, or — by the `exists|j|` — a copy of the byte at
some position `j` of the receive buffer.

**The one bound that matters.** `spec_bytes()` is the whole 4096-byte buffer,
residual tail included. `spec_pending()` is how many bytes *this* request
delivered. `j` is confined to `0 <= j < pre.state.rx.spec_pending()`, so the
only bytes a reply may be built from are the received ones.

Now apply the concept page's test: which clause does your Part 1 translation
fail? Not the header byte, and not the padding. It fails the `exists|j|`. Part 1
copies `content_length` bytes out of `rx.buf` with nothing tying that length to
`rx.pending`, so a byte taken from beyond the received region has no `j` to
point at. The residual tail `rx.buf[rx.pending ..]` is what this theorem makes
unreachable from the wire, and its disclosure is CVE-2014-0160.

Note what the theorem does *not* say. Nothing about bytes 1 and 2 of the frame,
the attacker-declared length. And "received" means `rx.pending` as of the start
of the step, taken at face value. [The last page](wrapup.md) comes back to this.

## The skeleton underneath it

A theorem is proved *from* the contracts below it, so the next question is what
those contracts have to say. Three layers, sorted by the concept page's
question: *who could break this, and when?*

| Layer | In this exercise | |
|---|---|---|
| **vocabulary** — the `spec fn`s a contract can be written in | `spec_bytes()`, `spec_pending()`, `emitted_from_received()` | given |
| **type invariant** — true of every `IOBuffer`, in every function | `wf()`, below | given |
| **contracts** — one promise per function on the echo path | the `ensures` of `read_frame_body`, `handle_echo` and `dispatch_frame` | **yours** |

The vocabulary is given because `IOBuffer`'s fields are private. These
accessors are the only way to talk about a buffer from outside the module, and
that privacy is part of the guarantee rather than a matter of style.

The type invariant is given because it is the fact nobody should have to
remember:

```rust
    #[verifier::type_invariant]
    pub closed spec fn wf(&self) -> bool {
        &&& self.pending <= self.buf@.len()
        &&& self.cursor <= self.pending
    }
```

Without `pending <= buf.len()`, "every byte past `pending`" is a claim about
nothing — `pending` could name a position outside the buffer altogether. Verus
re-proves `wf()` at every constructor and every write to a field, so a mutator
added later cannot quietly drop it.

The contracts are yours, and they are where the property is actually carried.
The theorem's premise comes from `handle_echo`, whose postcondition comes in
turn from what `read_frame_body` promised about the bytes it returned. Break
that chain anywhere and the theorem is about nothing.

## What to write yourself, and what to delegate

[The concept page](proofs.md) splits this work where the checking splits it.
Here that line runs between your own blocks:

- **Blocks 1, 4, 6 and 7 are proof bodies.** Arguments: delegate them if you
  like, and nobody need read them afterwards.
- **The other three are `ensures` clauses.** Statements, so they are the
  decisions in this exercise, and they are yours.

The theorem's own statement is given rather than asked of you for the same
reason — a weaker sentence verifies just as green. Your three `ensures` are
safer here than in your own code. One too
weak to chain fails at the next link, because the chain is pinned at both ends. The theorem's statement is fixed above it. Below it sit the two
**standing clients** — the functions at the bottom of the file that call the
theorem from the code `server.rs` really runs, with their `ensures` fixed too.

That protection is a property of this exercise, not of proving in general. In
your own code you choose both ends yourself, and then reading the statements is
the whole of the review.

## What else is given

- The trusted boundary: the functions marked `#[verifier::external_body]`. Verus
  assumes their contracts instead of checking them, and [the last
  page](wrapup.md) discusses what that costs.
- The `ensures` of the two standing clients, which restate the security property
  over the functions `server.rs` actually calls.
- `part2/src/server.rs`, unchanged and unverified.

**Do not change the skeleton you are given** — the theorem's signature, the
vocabulary, the type invariant, the clients' `ensures`. Weakening any of them is
the one way to make `./check.sh part2` pass while proving less than it says.

Your seven blocks are the theorem's proof body, the three `ensures` clauses
above, and the proof steps inside `handle_echo` and the two clients: about 80
lines in our version.

## Done when

`./check.sh part2` reports both checks passing:

1. **No shortcuts.** No `assume(...)` or `admit()` survives in `lib.rs`. Both
   are fine while you work: `assume` the hard step, see whether the rest goes
   through, then come back and prove it. Neither may remain at the end.
2. **Verus accepts the proof**, ending in `N verified, 0 errors`.

The check then reruns `normal.py` and `exploit.py` against the verified server,
for information. The exploit no longer achieves the harm. Note the direction of
that evidence. The proof is what tells you no *input* can. The script only
confirms that this one cannot.

## Suggested order

Work from the theorem outwards, not from the top of the file down.

1. Read `security_theorem`'s `requires` and `ensures`, and `emitted_from_received`.
2. Prove the theorem. Its premises are given, so this is self-contained.
3. Then make the premises true. Give `handle_echo` the postcondition the
   theorem needs, and work out what `read_frame_body` has to promise for
   `handle_echo` to establish it.
4. Then `dispatch_frame`, then the clients.

When a postcondition fails, `assert` your way down the function until an
assertion fails: that is where your reasoning and the solver's part company.

## Reflection

1. Which of your `ensures` clauses is the one that outlaws the CVE? Delete it,
   re-run, and name what breaks.
2. `read_frame_body`'s contract has a security half and a completeness half.
   Drop the completeness half and the proof still goes through. What could the
   function then do, and why is that worth stating?
3. The theorem needs `rx.wf()` as a premise, and `emitted_from_received` does
   not give it. Where does that fact come from? A type invariant spares every
   caller from restating it — name the two things that still have to hold for
   it to be true of every `IOBuffer` in the program. ([Chapter 8](verus.md)
   states both.)
4. A `proof fn` on its own proves nothing about a running program. What, in
   this file, connects the theorem to the code `server.rs` calls? What would go
   silently wrong if that connection were removed?
5. Your Part 1 translation and this one are both safe Rust and both pass
   `normal.py`. State the difference as a property, not as a diff.
