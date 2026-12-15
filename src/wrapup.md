# 11. Wrap-up: what to carry away

Three ideas, in the order you met them.

**Safe Rust rules out memory bugs, and only memory bugs.** One owner; a borrow
that cannot outlive its owner; aliasing xor mutability; a length that travels
with the data. Every one of those is about a *physical* object — an allocation,
its lifetime, its bounds.

**Object coalescing survives all four.** Put many logical objects in one
allocation, and the access that used to leave the allocation now stays inside
it: safe, well typed, in bounds, and reading somebody else's data. Spatially,
one buffer holds two messages. Temporally, one slot holds a succession of
records. You built both, and both passed every functional test while leaking.

**A proof is what closes that gap.** You wrote the sentence that forbids the
harm, and put each supporting fact where it belonged: a contract, a type
invariant, an induction. Then a machine checked it for every input, rather than
for the inputs a script happens to send.

## Five things to keep

1. **"Memory-safe" is a claim about physical objects. Harm is about logical
   ones.** That mismatch is the whole tutorial.
2. **The review question is not "is it memory-safe?"** It is: *which logical
   objects share a physical object here, and what keeps them apart?* An answer
   of "a length field", "an index" or "a free list" means you are looking at
   [spatial](spatial.md) or [temporal](temporal.md) coalescing.
3. **A test samples; a theorem covers.** `exploit.py` falling silent says one
   input is handled. Only the theorem rules out the others.
4. **A proof is only as good as its specification.** Verus checks your code
   against the sentence you wrote. Nothing checks that the sentence was worth
   writing, so a green `0 errors` can mislead three ways:

   - *vacuous* — nothing in the program ever establishes the premises, so the
     theorem is true and empty. That is what the standing clients are for.
   - *too weak* — it forbids less than you assume. Exercise 1's theorem says
     nothing about the two attacker-declared length bytes, and neither theorem
     says anything about *how many* bytes leave or how long a reply takes.
   - *too trusting* — an `#[verifier::external_body]` contract is assumed and
     never checked. In Exercise 1 that includes `emit_frame`, which *is* the
     wire. Grep a verified crate for `external_body` and read each contract:
     that list is what you are taking on faith, and it is far shorter than the
     proof above it.
5. **Decide the statement yourself; delegate the argument.** A solver checks a
   proof body, so it does not matter who or what wrote it. Nothing checks a
   theorem.

Neither theorem says "this program is secure". Each says one property holds, of
one library, under stated premises — and both programs are models, shallow on
purpose.

## Where to go next

Run the reading checklist from [the concept page](proofs.md) over your own two
theorems: the statement, the premises, the trusted boundary, the connection to
running code. It takes minutes, and it is the skill this tutorial was for.

Then, if you want more:

- the reflection questions at the end of each exercise part, if you skipped any.
- the [Verus guide](https://verus-lang.github.io/verus/guide/), and the `vstd`
  source in `/opt/verus/current/vstd/`.
- the exercise this tutorial does not set. Go back to either Part 2, throw away
  the contracts we gave you on the ingest path, and write them yourself.
  Deciding *what to state* is where most of the real difficulty lives.

One last thing, so the tutorial is not misread. Translating C to safe Rust
removes a whole class of undefined behavior, and that is a real gain. The gain
is simply narrower than the slogan: it covers the allocation, not the objects
inside it.

## Credits and license

This tutorial was created by Ruishi Li. It is derived from research by Ruishi
Li, Tianyu Li, Bo Wang, Umang Mathur and Prateek Saxena. The text and figures
are released under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/),
and the code under the MIT license. You are free to reuse and adapt either,
including for your own teaching, as long as you credit the authors.
[`LICENSE`](LICENSE.txt) has the exact terms, including a credit line you can
copy; the same file is in the exercise download.
