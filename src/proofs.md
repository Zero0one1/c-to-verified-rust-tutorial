# 7. What a proof is, and what it costs

You have built two translations that are safe and still harmful. Knowing the
pattern helps: a reviewer who has read those pages can look for a bound that
counts the wrong thing, or an index that outlives its record.

But look at what that review has to catch. The access is in bounds. The types
are right. The code reads as an ordinary performance idiom, and the compiler is
happy. Now scale it: the translation was produced by a tool, often a language
model, and increasingly it is a tool that reviews it as well. Reading every
line is the first thing to go when there are more lines than readers.

So we want a check that is mechanical, and that covers inputs nobody thought to
try. That is what a verifier is. This page is about using one *well* — what to
state, where to put it, and what it costs you. [The next page](verus.md) is the
syntax.

The snippets here are in that syntax, which you have not met yet. **Read them
for their shape, not their notation**: which line is the claim, which is the
premise, which is the body. The next page defines every piece, and comes back
to this page's last example.

## Words you will need

No verification background is assumed.

| Term | What it means here |
|---|---|
| **specification** | what one function promises about what it does: written in the code, never run |
| **precondition** (`requires`) | what a function demands of its caller |
| **postcondition** (`ensures`) | what it promises in return |
| **invariant** | something true at the same point every time: on every loop iteration, or of every value of a type |
| **proof obligation** | one thing the verifier must establish. A single function body produces dozens: every index in range, every addition free of overflow, every call's precondition met, and finally its own postcondition |
| **lemma** | a reusable argument, proved once and called wherever it is needed |
| **theorem** | a lemma you write for its statement rather than for its use: the security property itself, standing on its own instead of attached to one function |
| **SMT solver** | the engine that searches for a counterexample to an obligation |
| **trusted boundary** | the functions whose contracts the verifier assumes instead of checking. Their bodies are outside the proof, so their promises are yours to stand behind |

Specification and theorem are the pair worth separating. A specification is
local. It constrains one function, and every caller of that function has to
respect it. A theorem is a claim in its own right, proved *from* those
specifications — the sentence you would hand a security reviewer. Specifications
make a theorem provable; the theorem is how you decide what is worth proving.

And a proof here is not a page of prose. It is code: a function whose body does
nothing at run time, and whose only job is to make the solver's search succeed.

## How a verifier works, in four ideas

**One function at a time.** The verifier never reasons about your whole program
at once. For each function it assumes the precondition, walks the body
symbolically, and has to come out with the postcondition.

**A call is replaced by its contract, not its body.** Say `handle_echo` calls
`read_frame_body`. While checking `handle_echo`, the verifier does not look
inside `read_frame_body` at all: it uses only what that function promised. A
fact that is not in a contract does not cross the call.

**A loop is replaced by its invariant.** A loop can run any number of times, and
a body is checked once. So the verifier checks one arbitrary iteration, and the
invariant is everything it may know at the top of it.

**The claim is "for every input", bounded by the precondition.** The obligation
becomes a logical formula, and the solver looks for an assignment that makes it
false. No counterexample means no input makes it false — among the inputs the
precondition admits. That is not a loophole: the precondition is checked at
every call site, so inside verified code a violating call cannot happen.

## What to prove

Do not start from the code. Start from the harm, and work backwards: name what
must not reach the attacker, then write the one sentence that forbids it, in
terms of the program's own state.

Here are the two you have already built, each in that order.

**Exercise 1.** One buffer serves every request on a connection, and nothing
clears it in between. The reply is assembled using a length the *attacker*
chose, so it can reach past the bytes this request delivered, into whatever the
last one left behind. The harm is a reply that carries an earlier message.

> Every byte that leaves on the wire is either zero padding, or a copy of a byte
> that this connection actually received.

**Exercise 2.** One slot serves many records in turn, and a handle to a record
is an index into the pool. Hand a record back, let another take its slot, and
the old index still names a perfectly valid record — somebody else's. The harm
is a stale handle reading its slot's new occupant.

> Once a handle's record has been reclaimed, that handle can never read again,
> no matter what moves into its slot.

Notice what neither sentence mentions: bounds, allocation, memory. They are
about *objects* — which message a byte belongs to, which record a handle names.
That is the kind of property safe Rust has no way to state, which is why both
translations could be safe and harmful at once.

**The test of a sentence is whether your Part 1 code fails it.** A property that
the leaking translation also satisfies is too weak, however impressive the proof
of it looks. So before writing a line of proof, ask: which part of this sentence
does my insecure version break? If the answer is "none", this is not the
sentence worth proving.

## Where the proof lives

A property has to attach to something. There are three places, and choosing
between them is most of the design:

| Put it in | When the fact is | In these exercises |
|---|---|---|
| a **function contract** | a promise at one boundary, true of that call | every `ensures` on the echo path: what this read may return |
| a **type invariant** | true of *every* value of a type, always, so no caller has to remember it | `pending` never exceeds the buffer it indexes |
| an **induction** | about an unbounded run rather than a single call | a reclaimed slot stays dead for every later step |

The diagnostic question is *who could break this, and when?* If only this
function can, a contract is enough. If any holder of the value could, it belongs
in the type, or you will be writing the same precondition in twenty places and
missing the twenty-first. If the danger is accumulation — a thousand steps, each
one harmless — you need an induction, because no single postcondition can
mention a run.

Exercise 1 needs the first two. Exercise 2 needs the third. That is why there
are two exercises and not one.

Filled in, those three places are the **proof skeleton**: the statements an
argument is assembled out of, as against the argument itself. Both Part 2s hand
you some of the skeleton and ask you to write the rest.

## When it does not verify

You have the sentence, and you have put each fact somewhere. You run Verus, and
it is red. This is the normal state of a proof in progress, and it is where the
time goes.

Red does not say *which* of three different things is wrong:

- the **statement**. It claims something that is not true, or it demands
  premises no real caller can supply. The only fix is to change the statement:
  no amount of proof work makes a false claim go through.
- the **skeleton**. The argument is fine and has nothing to work from, because
  some fact it needs was never written down. The fix is an `ensures` or an
  invariant somewhere else in the file.
- the **argument**. The claim is true and the facts are all there, but the
  solver will not get from one to the other on its own. Here, and only here, the
  fix is to write proof code.

All three look identical on screen: an error naming a clause. Telling them apart
is the skill, and you do it by *narrowing* — shrinking the region that could
contain the problem until one explanation is left.

### What red looks like

Not a timeout, in the ordinary case. Verus names the clause it could not
establish and points at it:

<!-- @verus(fails) -->
```rust
proof fn the_fourth_byte_is_zero(s: Seq<u8>)
    requires s.len() > 3,
    ensures s[3] == 0u8,
{
}
```

[▶ run it and watch it fail, in your browser](https://play.verus-lang.org/?code=use+vstd%3A%3Aprelude%3A%3A%2A%3B%0Averus%21+%7B%0Aproof+fn+the_fourth_byte_is_zero%28s%3A+Seq%3Cu8%3E%29%0A++++requires+s.len%28%29+%3E+3%2C%0A++++ensures+s%5B3%5D+%3D%3D+0u8%2C%0A%7B%0A%7D%0A%0A%7D%0A%0Afn+main%28%29+%7B%7D%0A)

```text
error: postcondition not satisfied
   |
10 |     ensures s[3] == 0u8,
   |             ^^^^^^^^^^^ failed this postcondition
```

Read that example the way Verus does. The one thing the function is told about
`s` is `s.len() > 3`, and the body is empty, so it adds nothing. A length cannot
imply anything about the value of a byte, so `s[3] == 0u8` does not follow, and
the error points at that clause.

This is the second kind of wrong, and in our experience it is the commonest. The
proof is not mistaken; it has nothing to work from, because nobody ever tells
this function that `s` is all zeros. [The next page](verus.md) shows the same function with
`requires all_zero(s)` added, and it verifies with the same empty body.

A failing `assert` reads the same way, as `error: assertion failed` on that
line. Either way the run ends in `N verified, M errors`, where `M` counts
functions rather than mistakes. A function with two unproved clauses prints two
errors above and still adds one to `M`, so read the diagnostics, not the count.

### Narrowing, with two temporary keywords

`assume(...)` takes one fact for granted and `admit()` takes a whole proof body
for granted. Both are temporary. You add one to find out where the problem is,
and you delete it before you are finished — the exercise checker rejects a file
that still contains either. This is why:

```rust
proof fn every_byte_is_zero(s: Seq<u8>)
    ensures forall|i: int| 0 <= i < s.len() ==> #[trigger] s[i] == 0u8,
{
    admit();
}
```

[▶ run this, in your browser](https://play.verus-lang.org/?code=use+vstd%3A%3Aprelude%3A%3A%2A%3B%0Averus%21+%7B%0Aproof+fn+every_byte_is_zero%28s%3A+Seq%3Cu8%3E%29%0A++++ensures+forall%7Ci%3A+int%7C+0+%3C%3D+i+%3C+s.len%28%29+%3D%3D%3E+%23%5Btrigger%5D+s%5Bi%5D+%3D%3D+0u8%2C%0A%7B%0A++++admit%28%29%3B%0A%7D%0A%0A%7D%0A%0Afn+main%28%29+%7B%7D%0A)

That verifies, and it is false. `admit()` does not prove the claim; it tells
Verus to stop asking. So the two keywords are useful while you are working, and
a finished proof must contain neither. Leave one `admit()` behind and the file
still reports `0 errors` while proving nothing.

**Cut the whole proof out: `admit()` the body.** Nothing is being proved now, so
whatever is still red belongs to some other function. Read the call site first:
it has to supply the theorem's premises out of what is in scope there. If it
cannot, you are in the first kind of wrong, and you found out for the price of
one line.

**Cut the hard step out: `assume` the fact the argument turns on.** If
everything around it closes, the problem is confined to that one obligation. If
it does not close, your difficulty is somewhere else entirely, and every hour
spent on that step would have been wasted. This is also the move that makes a
proof tractable for a machine: *prove this one fact* is a well-posed request in
a way that *prove the theorem* is not.

**Cut a long function in half: `assert` down the body** until an assertion
fails. That line is where your reasoning and the solver's part company, and it
is usually not the line the error was reported on.

**Then take them out again, innermost first.** Each `assume` you remove becomes
a smaller goal of the same kind, and the loop starts over on it. The proof is
finished when the last one is gone, which is the condition the checker enforces.

Two last things to recognise. A **resource-limit error** is not a
counterexample: the solver gave up because the obligation got too big, and
splitting it into lemmas is the usual answer. And narrowing is still the work if
an assistant is writing the proof. One that comes back red has told you nothing
about which of the three kinds of wrong you are in, and two of those three fixes
are yours either way.

## When the machine writes the proof

An AI assistant can write proofs, and faster than you. Unusually, you do not
have to trust it: a proof is *checked*. If the solver accepts it, the obligations
hold — however the proof was written, and whether or not anybody reads it. Code,
tests and review comments all carry their author's judgement with them. A proof
does not.

What the machine cannot decide is *what* to prove. So split the work the way the
checking splits it:

| | Hand it over? | Why |
|---|---|---|
| the theorem | **no** | nothing downstream checks it, and a weaker sentence verifies just as green |
| the supporting specifications: contracts, invariants, step relations | yes, then read them | these are checkable but not self-checking: a precondition no real caller satisfies also verifies |
| the proof bodies | yes, and don't read them | this is the part the solver checks for you |

Reading them is quick, because you are reading the statements and not the
arguments. When you are handed a finished proof — by a colleague or by a tool —
four things are worth your time, and the proof bodies are not among them:

1. **The theorem.** Does the sentence forbid the harm you care about? Would your
   insecure version fail it?
2. **The premises.** A precondition can be so strong that no real caller
   satisfies it. Then the theorem is true and empty.
3. **The trusted boundary.** Which functions are assumed rather than checked —
   in Verus, the ones marked `#[verifier::external_body]`, whose bodies it never
   looks at — and would you sign their contracts yourself?
4. **The connection to running code.** Does anything the program actually
   executes depend on the theorem? A `proof fn` nobody calls proves nothing
   about your server.

That is a reading checklist for a human, and it takes minutes. Checking the
proof itself takes seconds and is somebody else's job — the solver's. [The last
page](wrapup.md) is where you practise the checklist on your own two theorems.

## What proving costs

Two halves, and only one of them is comfortable.

Specifications and proofs are **ghost code**: erased before compilation, costing
nothing at run time. Measured on the two solutions you are about to work
through:

<!-- BEGIN proof-cost: tools/record_proof_cost.py writes the rows below -->
| | Exercise 1 | Exercise 2 |
|---|---|---|
| lines that run | 436 | 439 |
| lines that do not: specifications and proofs | 318 | 208 |
| the second row, per line of the first | 0.73 | 0.47 |

So the specifications and proofs come to about three quarters of the running
code in Exercise 1, and about half of it in Exercise 2. You ship neither.
<!-- END proof-cost -->

The uncomfortable half: **some executable code does change**, because the
verifier has to be able to reason about it. In Exercise 1's verified
`read_frame_body`, the one-line slice copy became an explicit loop with an
invariant, and the addition that computes the end offset became a checked one.
The program does the same thing; it is written in a shape the solver can follow.

That is the honest trade, and it is worth knowing before you start. You are not annotating your code. You are writing
code that can be annotated, and sometimes those differ.

---

Next: [the mechanics](verus.md) — the syntax for everything named above, in one
sitting, with every snippet verified by the pinned Verus in your container.
