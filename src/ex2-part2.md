# 10. Exercise 2, Part 2: prove a freed slot stays dead

[Exercise 1's theorem](ex1-part2.md) was about one step. This one is about
**time**. The property has to hold at every instant of a run of unbounded
length, however often the slot is recycled in between. No single postcondition
can say that, so the proof is an induction.

**Not doing the exercise?** This page is the better one to read anyway. Every
statement is already written, so the whole exercise is reading three decisions
and seeing why each is load-bearing — the `>` in `reclaimed` most of all.
Reflection questions 1 and 3 are answerable from the page alone.

|   |   |
|---|---|
| **Folder** | `ex2-libxml2/part2/` |
| **Given** | our secure translation (a generational pool), its specification vocabulary, the security theorem's statement, the full contracts, and the server |
| **Your task** | Fill in the 3 `TODO` blocks in `part2/src/lib.rs` |
| **Check** | `cd ex2-libxml2 && ./check.sh part2` |

## The design the theorem is about

[Temporal coalescing](temporal.md) asked what an index would have to carry for
Rust's checks to catch a stale read. The answer here is a **generation**: each
slot keeps a counter, a `Handle` carries the index *and* the generation it was
issued at, and reclaiming a slot bumps the counter. A handle is *live* only
while its generation still matches its slot's.

`Handle`'s fields are private, so the only way to get one is from `insert`. An
index cannot be fabricated.

You cannot even ask whether that design works until the data structure carries a
generation, which is the first thing this
exercise has over Part 1. Your Part 1 pool fails the sentence below at the
vocabulary: with a bare index there is no `reclaimed` to state.

## The theorem, in Verus

[The concept page](proofs.md) asked for one sentence that forbids the harm. For
this exercise it was:

> Once a handle's record has been reclaimed, that handle can never read again,
> no matter what moves into its slot.

And here it is as a verifier reads it — `security_theorem`'s signature in
`part2/src/lib.rs`, given to you in full:

```rust
    pub proof fn security_theorem(
        trace: Seq<RecordPool<T>>,
        n: int,
        h: Handle<RecordPool<T>>,
    )
        requires
            // — (A) the run starts with `h` already reclaimed: the slot it
            //   names has moved on to a later epoch. This is what `reclaim`
            //   establishes of a live handle, and proves in place.
            0 < trace.len(),
            trace[0].reclaimed(h),
            // — (B) the pool then ran for an ARBITRARY number of steps. Only
            //   CONSECUTIVE states are related, by `valid_step` — the relation
            //   every `&mut self` method of the pool ensures. No transitive
            //   fact is assumed; closing this up is the proof below.
            forall|j: int| 0 < j < trace.len()
                ==> Self::valid_step(trace[j - 1], #[trigger] trace[j]),
            0 <= n < trace.len(),
        ensures
            // `h`'s slot is at a strictly later epoch than `h` — still ...
            trace[n].reclaimed(h),
            // ... so `h` is dead at instant `n`, whatever now occupies its
            // slot. With `get`'s `res is Some <==> self.live(handle)` and
            // `get_mut`'s, this IS "a reclaimed handle never reads a later
            // occupant of its slot".
            !trace[n].live(h),
        decreases n,
```

**"Every instant" is the `trace`.** A run of the pool is a sequence of states:
`trace[0]` is the pool just after `reclaim(h)` returned, and `trace[n]` is the
pool `n` operations later. Quantifying over `n` is how a single `proof fn` makes
a claim about an unbounded run.

**The premises are weak on purpose.** Only *consecutive* states are related, and
only by `valid_step` — which is all a caller of the pool ever knows. Nothing
transitive is assumed. Closing those single steps up into "dead at instant `n`"
is precisely the proof you write, and `decreases n` is what lets it recurse.

**"Not live" means "unreadable".** `get` and `get_mut` each promise
`res is Some <==> self.live(handle)`, so `!trace[n].live(h)` is a statement
about disclosure rather than about a counter.

## The skeleton underneath it

Everything in the skeleton but the induction is given, and it is worth more of
your attention than the proof is:

| Layer | In this exercise | |
|---|---|---|
| **vocabulary** | `spec_slots()`, `live(h)`, `retired(i)`, `reclaimed(h)` | given |
| **step relation** — the two-state facts no type invariant can hold | `valid_step(pre, post)` | given |
| **contracts** — `insert`, `reclaim`, `get`, `get_mut`, in full | the premises come from these | given |
| **the induction**, and the loop invariant that applies it | the 3 `TODO` blocks | **yours** |

The step relation is the piece Exercise 1 did not need. A type invariant
describes *one* state, and "generations never decrease" compares two, so it
cannot live in the type. Instead every `&mut self` method of the pool ends by
promising the same three-part relation:

```rust
    pub open spec fn valid_step(pre: Self, post: Self) -> bool {
        &&& Self::generations_never_decrease(pre, post)
        &&& Self::retired_stays_retired(pre, post)
        &&& Self::length_never_shrinks(pre, post)
    }
```

Which mutators are covered is a grep for `valid_step`, and a mutator added later
has to promise it too.
Each conjunct closes off one way of resurrecting an ancient handle, and the
reflection questions below ask you to find out which.

The other piece worth reading before you start is `reclaimed`:

```rust
    pub open spec fn reclaimed(&self, h: Handle<RecordPool<T>>) -> bool {
        &&& 0 <= h.spec_idx() < self.spec_slots().len()
        &&& self.spec_slots()[h.spec_idx() as int].generation > h.spec_generation()
    }
```

Note the `>`, where a reasonable person would write `!=`. A mismatch could in
principle be un-mismatched by a later step; a slot that is strictly *ahead* of
the handle can only get further ahead, because `generations_never_decrease` only
pushes it one way. That choice is what makes the induction close, and it is the
clearest example in this tutorial of a specification written for provability.

## What to write yourself, and what to delegate

Here the same split falls entirely to one side. Every statement is already
written, so all three of your blocks are arguments: an assistant can finish them
all, and nothing unsound gets past the checker.

What you would skip is the reading — and in this exercise the skeleton *is* the
security design. Three decisions carry it: `>` instead of `!=`;
`generations_never_decrease` demanded of `insert` as well as of `reclaim`;
`live` requiring an occupied slot and not just a matching epoch. Get any of them
wrong and no amount of proof effort recovers. The reflection questions are that
reading, and they are the exercise.

**Do not change the skeleton you are given**: the theorem's signature, the
vocabulary, `valid_step`, the shipped contracts, and the `ensures` of the
**standing clients**. Those last are the functions at the bottom of the file
that call the theorem from code a server really runs. Weakening any of these is
the one way to make `./check.sh part2` pass while proving less than it says.

Your three blocks: the theorem's proof by induction; the loop invariant of the
standing client `reclaimed_handle_never_reads_a_later_occupant`; and the proof
step that applies the theorem across that client's run. About 35 lines in our
version.

## Done when

`./check.sh part2` reports both checks passing: no `assume`/`admit` survives,
and Verus ends in `N verified, 0 errors`. It then reruns the scripts against the
verified server for information.

## Suggested order

1. Read `valid_step` and its three components, then `reclaimed`, and work out
   why the `>` is there before you start: it is the reason the induction closes.
2. Prove the theorem. `n == 0` is the premise. For `n > 0`, recurse at `n - 1`
   and show one more step cannot undo the conclusion. `decreases n` is what
   makes the recursive call legal.
3. Then the client. Its loop builds a ghost `trace` while churning the pool, so
   its invariant has to tie the trace to the real pool *and* carry the
   postcondition's antecedent through. Expect to get this one wrong first. The
   error message tells you which clause is missing.

## Reflection

1. `reclaimed` uses `>` rather than `!=`. Change it to `!=` and the induction
   breaks. Explain in one sentence why, in terms of what a later step is
   allowed to do.
2. `valid_step` has three conjuncts. Remove one at a time. Which part of your
   induction stops working, and what attack is that conjunct there to prevent?
3. Why must `generations_never_decrease` be promised by `insert` as well as by
   `reclaim`? Describe the handle that becomes live again if `insert` is allowed
   to lower a recycled slot's generation.
4. Your client's loop invariant needed a clause about handles the *caller*
   reclaimed, not just the one the function itself minted. Why does the trace
   invariant alone not give the postcondition?
5. Compare the two theorems you have proved. One quantifies over bytes in a
   buffer, the other over instants in a run. What makes the second need an
   induction while the first does not?
