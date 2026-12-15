# 8. Verus in one sitting

Verus is Rust with a verifier attached. You write ordinary Rust, state what each
function promises, and a solver checks the one against the other. This page is
the syntax for everything [the previous page](proofs.md) named, in the order you
will meet it, and it is only as much as the exercises need. Read it through
once; you are meant to come back to it while you work.

Every snippet below is extracted and run through the pinned Verus release by
`tools/check_verus_snippets.py`, including the two that are supposed to fail.

## Three modes

Verus code lives in a `verus! { ... }` block and every function has a mode.

| Mode | Runs? | What it is for |
|---|---|---|
| `fn` (exec) | yes | your real program |
| `spec fn` | no | mathematical definitions used *inside* specifications |
| `proof fn` | no | lemmas: arguments that convince the solver |

`spec` and `proof` code is *ghost*: it is erased before compilation. It can use
unbounded `int` and `nat`, infinite sequences and quantifiers — things no
executable Rust can do.

```rust
spec fn is_even(n: nat) -> bool { n % 2 == 0 }

fn double(n: u32) -> (r: u32)
    requires n < 1000,
    ensures r == 2 * n, is_even(r as nat),
{
    2 * n
}
```

[▶ run this, in your browser](https://play.verus-lang.org/?code=use+vstd%3A%3Aprelude%3A%3A%2A%3B%0Averus%21+%7B%0Aspec+fn+is_even%28n%3A+nat%29+-%3E+bool+%7B+n+%25+2+%3D%3D+0+%7D%0A%0Afn+double%28n%3A+u32%29+-%3E+%28r%3A+u32%29%0A++++requires+n+%3C+1000%2C%0A++++ensures+r+%3D%3D+2+%2A+n%2C+is_even%28r+as+nat%29%2C%0A%7B%0A++++2+%2A+n%0A%7D%0A%0A%7D%0A%0Afn+main%28%29+%7B%7D%0A)

`requires` is what the caller must guarantee; `ensures` is what the function
guarantees in return. Verus checks the body against the contract, and checks
every call site against the `requires`. Note `-> (r: u32)`: naming the result
lets the `ensures` talk about it.

Real specifications are lists of clauses, so Verus has prefix `and` and `or`:
`&&&` and `|||`, one clause per line, no parentheses to count.

```rust
spec fn in_received(i: int, pending: int, buf_len: int) -> bool {
    &&& 0 <= i < pending
    &&& pending <= buf_len
}
```

[▶ run this, in your browser](https://play.verus-lang.org/?code=use+vstd%3A%3Aprelude%3A%3A%2A%3B%0Averus%21+%7B%0Aspec+fn+in_received%28i%3A+int%2C+pending%3A+int%2C+buf_len%3A+int%29+-%3E+bool+%7B%0A++++%26%26%26+0+%3C%3D+i+%3C+pending%0A++++%26%26%26+pending+%3C%3D+buf_len%0A%7D%0A%0A%7D%0A%0Afn+main%28%29+%7B%7D%0A)

## Talking about mutation

For a `&mut` argument, `old(x)` is the value on entry and `final(x)` the value
on exit. One of the two is required.

```rust
fn push_zero(v: &mut Vec<u8>)
    ensures
        final(v)@ == old(v)@.push(0u8),
{
    v.push(0);
}
```

[▶ run this, in your browser](https://play.verus-lang.org/?code=use+vstd%3A%3Aprelude%3A%3A%2A%3B%0Averus%21+%7B%0Afn+push_zero%28v%3A+%26mut+Vec%3Cu8%3E%29%0A++++ensures%0A++++++++final%28v%29%40+%3D%3D+old%28v%29%40.push%280u8%29%2C%0A%7B%0A++++v.push%280%29%3B%0A%7D%0A%0A%7D%0A%0Afn+main%28%29+%7B%7D%0A)

Much Verus code written before this release says `v@` where it means `final(v)@`.
That form is now rejected outright, before any proof is attempted:

<!-- @verus(fails) -->
```rust
fn push_zero_bare(v: &mut Vec<u8>)
    ensures
        v@.len() == old(v)@.len() + 1,
{
    v.push(0);
}
```

[▶ run it and watch it fail, in your browser](https://play.verus-lang.org/?code=use+vstd%3A%3Aprelude%3A%3A%2A%3B%0Averus%21+%7B%0Afn+push_zero_bare%28v%3A+%26mut+Vec%3Cu8%3E%29%0A++++ensures%0A++++++++v%40.len%28%29+%3D%3D+old%28v%29%40.len%28%29+%2B+1%2C%0A%7B%0A++++v.push%280%29%3B%0A%7D%0A%0A%7D%0A%0Afn+main%28%29+%7B%7D%0A)

```text
error: to dereference a mutable reference parameter in a postcondition,
       disambiguate by wrapping it in either `old` or `final`
```

## Sequences: the `@` operator

`v@` is the *spec view* of `v`: for a `Vec<u8>`, the mathematical `Seq<u8>` of
its elements. Both exercises state their security property over sequences.
The operations you need are `.len()`, indexing `s[i]` with an `int`,
`s.subrange(a, b)` for the half-open slice `[a, b)`, and `s.push(x)`.

## Loops need invariants

A loop body may run any number of times, and Verus checks it *once*, for an
arbitrary iteration. So the invariant is the only thing it is allowed to know on
entering the body. Everything else about how the loop got there is gone.

That is also why it has to hold three ways at once, and why writing one is the
part people find hard. The invariant must be:

1. **true on entry**, from what holds before the loop;
2. **preserved** — if it holds at the top of the body, it holds again at the
   bottom;
3. **strong enough on exit** that the invariant plus the negated loop condition
   gives you the postcondition.

Make it too weak and step 3 fails. Make it too strong and step 2 fails. Nothing
in the error message tells you which way you went wrong, and working that out is
the skill the exercises ask you to practise.

```rust
fn copy_prefix(src: &Vec<u8>, n: usize) -> (out: Vec<u8>)
    requires n <= src@.len(),
    ensures out@ == src@.subrange(0, n as int),
{
    let mut out: Vec<u8> = Vec::new();
    let mut i: usize = 0;
    while i < n
        invariant
            i <= n,                                 // (3) with !(i < n), gives i == n
            n <= src@.len(),                        // (1) carried in from `requires`
            out@ == src@.subrange(0, i as int),     // (2) the real work, re-established below
        decreases n - i,                            // the measure: n - i falls, and stops at 0
    {
        out.push(src[i]);
        assert(src@.subrange(0, i + 1) =~= src@.subrange(0, i as int).push(src@[i as int]));
        i = i + 1;
    }
    out
}
```

[▶ run this, in your browser](https://play.verus-lang.org/?code=use+vstd%3A%3Aprelude%3A%3A%2A%3B%0Averus%21+%7B%0Afn+copy_prefix%28src%3A+%26Vec%3Cu8%3E%2C+n%3A+usize%29+-%3E+%28out%3A+Vec%3Cu8%3E%29%0A++++requires+n+%3C%3D+src%40.len%28%29%2C%0A++++ensures+out%40+%3D%3D+src%40.subrange%280%2C+n+as+int%29%2C%0A%7B%0A++++let+mut+out%3A+Vec%3Cu8%3E+%3D+Vec%3A%3Anew%28%29%3B%0A++++let+mut+i%3A+usize+%3D+0%3B%0A++++while+i+%3C+n%0A++++++++invariant%0A++++++++++++i+%3C%3D+n%2C+++++++++++++++++++++++++++++++++%2F%2F+%283%29+with+%21%28i+%3C+n%29%2C+gives+i+%3D%3D+n%0A++++++++++++n+%3C%3D+src%40.len%28%29%2C++++++++++++++++++++++++%2F%2F+%281%29+carried+in+from+%60requires%60%0A++++++++++++out%40+%3D%3D+src%40.subrange%280%2C+i+as+int%29%2C+++++%2F%2F+%282%29+the+real+work%2C+re-established+below%0A++++++++decreases+n+-+i%2C++++++++++++++++++++++++++++%2F%2F+the+measure%3A+n+-+i+falls%2C+and+stops+at+0%0A++++%7B%0A++++++++out.push%28src%5Bi%5D%29%3B%0A++++++++assert%28src%40.subrange%280%2C+i+%2B+1%29+%3D~%3D+src%40.subrange%280%2C+i+as+int%29.push%28src%40%5Bi+as+int%5D%29%29%3B%0A++++++++i+%3D+i+%2B+1%3B%0A++++%7D%0A++++out%0A%7D%0A%0A%7D%0A%0Afn+main%28%29+%7B%7D%0A)

The three clauses are doing three different jobs, and the comments name them.
Drop the middle one — one line, nothing else changed — and the function stops
verifying:

```diff
         invariant
             i <= n,
-            n <= src@.len(),
             out@ == src@.subrange(0, i as int),
         decreases n - i,
```

<details>
<summary>the whole function, as the checker runs it</summary>

<!-- @verus(fails) -->
```rust
fn copy_prefix_broken(src: &Vec<u8>, n: usize) -> (out: Vec<u8>)
    requires n <= src@.len(),
    ensures out@ == src@.subrange(0, n as int),
{
    let mut out: Vec<u8> = Vec::new();
    let mut i: usize = 0;
    while i < n
        invariant
            i <= n,
            out@ == src@.subrange(0, i as int),
        decreases n - i,
    {
        out.push(src[i]);
        assert(src@.subrange(0, i + 1) =~= src@.subrange(0, i as int).push(src@[i as int]));
        i = i + 1;
    }
    out
}
```

[▶ run it and watch it fail, in your browser](https://play.verus-lang.org/?code=use+vstd%3A%3Aprelude%3A%3A%2A%3B%0Averus%21+%7B%0Afn+copy_prefix_broken%28src%3A+%26Vec%3Cu8%3E%2C+n%3A+usize%29+-%3E+%28out%3A+Vec%3Cu8%3E%29%0A++++requires+n+%3C%3D+src%40.len%28%29%2C%0A++++ensures+out%40+%3D%3D+src%40.subrange%280%2C+n+as+int%29%2C%0A%7B%0A++++let+mut+out%3A+Vec%3Cu8%3E+%3D+Vec%3A%3Anew%28%29%3B%0A++++let+mut+i%3A+usize+%3D+0%3B%0A++++while+i+%3C+n%0A++++++++invariant%0A++++++++++++i+%3C%3D+n%2C%0A++++++++++++out%40+%3D%3D+src%40.subrange%280%2C+i+as+int%29%2C%0A++++++++decreases+n+-+i%2C%0A++++%7B%0A++++++++out.push%28src%5Bi%5D%29%3B%0A++++++++assert%28src%40.subrange%280%2C+i+%2B+1%29+%3D~%3D+src%40.subrange%280%2C+i+as+int%29.push%28src%40%5Bi+as+int%5D%29%29%3B%0A++++++++i+%3D+i+%2B+1%3B%0A++++%7D%0A++++out%0A%7D%0A%0A%7D%0A%0Afn+main%28%29+%7B%7D%0A)

</details>

`n <= src@.len()` is in the `requires`, so it is true the whole time the loop
runs — but Verus is not looking outside the loop. **An invariant must carry
everything the body needs, including facts that came free before it.**

`=~=` is Verus syntax, not Rust: it is **extensional** sequence equality, "these
two sequences agree at every index". Plain `==` on sequences asks whether they
are structurally identical, which the solver often cannot see even when they
are. When a sequence equality fails for no apparent reason, try `=~=`.

## Quantifiers and triggers

`forall|i: int| ...` and `exists|i: int| ...` mean what you would expect them to
mean. Getting the solver to *use* one is the part that surprises people.

A `forall` is a promise about infinitely many values, and the solver will not go
looking through them. It instantiates the quantifier only when something already
in front of it matches a syntactic pattern, called a **trigger**. So
`#[trigger] s[i]` means: whenever a proof mentions this sequence at some index,
instantiate this fact at that index.

"That index" is the point, and it is easier to see at a use site than in the
definition:

```rust
spec fn all_zero(s: Seq<u8>) -> bool {
    forall|i: int| 0 <= i < s.len() ==> #[trigger] s[i] == 0u8
}

proof fn the_fourth_byte_is_zero(s: Seq<u8>)
    requires all_zero(s), s.len() > 3,
    ensures s[3] == 0u8,
{
}
```

[▶ run this, in your browser](https://play.verus-lang.org/?code=use+vstd%3A%3Aprelude%3A%3A%2A%3B%0Averus%21+%7B%0Aspec+fn+all_zero%28s%3A+Seq%3Cu8%3E%29+-%3E+bool+%7B%0A++++forall%7Ci%3A+int%7C+0+%3C%3D+i+%3C+s.len%28%29+%3D%3D%3E+%23%5Btrigger%5D+s%5Bi%5D+%3D%3D+0u8%0A%7D%0A%0Aproof+fn+the_fourth_byte_is_zero%28s%3A+Seq%3Cu8%3E%29%0A++++requires+all_zero%28s%29%2C+s.len%28%29+%3E+3%2C%0A++++ensures+s%5B3%5D+%3D%3D+0u8%2C%0A%7B%0A%7D%0A%0A%7D%0A%0Afn+main%28%29+%7B%7D%0A)

The proof body is empty, and it goes through. The `ensures` mentions `s[3]`,
which matches the pattern `s[i]`, so the solver instantiates the `forall` with
`i` bound to `3` and gets `s[3] == 0u8` — the thing it had to prove. Mention no
index and nothing happens: the fact stays dormant, however true it is.

Verus often picks a trigger itself, and tells you when it cannot. In our
experience a missing trigger is the usual reason a proof that *should* work does
not. When stuck, make the trigger explicit.

## Type invariants

A property every value of a type must satisfy. Verus turns it into an obligation
at each place the type is built or changed, so you never have to re-state it as
a precondition.

```rust
struct Buffer {
    data: Vec<u8>,
    pending: usize,
}

impl Buffer {
    #[verifier::type_invariant]
    spec fn wf(&self) -> bool {
        self.pending <= self.data@.len()
    }

    spec fn spec_pending(&self) -> usize { self.pending }

    fn received(&self) -> (n: usize)
        ensures n == self.spec_pending(), n <= self.data@.len(),
    {
        proof { use_type_invariant(&*self); }
        self.pending
    }
}
```

[▶ run this, in your browser](https://play.verus-lang.org/?code=use+vstd%3A%3Aprelude%3A%3A%2A%3B%0Averus%21+%7B%0Astruct+Buffer+%7B%0A++++data%3A+Vec%3Cu8%3E%2C%0A++++pending%3A+usize%2C%0A%7D%0A%0Aimpl+Buffer+%7B%0A++++%23%5Bverifier%3A%3Atype_invariant%5D%0A++++spec+fn+wf%28%26self%29+-%3E+bool+%7B%0A++++++++self.pending+%3C%3D+self.data%40.len%28%29%0A++++%7D%0A%0A++++spec+fn+spec_pending%28%26self%29+-%3E+usize+%7B+self.pending+%7D%0A%0A++++fn+received%28%26self%29+-%3E+%28n%3A+usize%29%0A++++++++ensures+n+%3D%3D+self.spec_pending%28%29%2C+n+%3C%3D+self.data%40.len%28%29%2C%0A++++%7B%0A++++++++proof+%7B+use_type_invariant%28%26%2Aself%29%3B+%7D%0A++++++++self.pending%0A++++%7D%0A%7D%0A%0A%7D%0A%0Afn+main%28%29+%7B%7D%0A)

Note where the work happens. The obligation lands on the code that *writes* a
`Buffer`: every constructor and every method that assigns to a field has to
leave `wf()` true. Give the type a `record` method that assigns to `pending`
without checking it against the buffer's length, and `record` is the function
Verus rejects — not its callers, and not the read:

<!-- @verus(fails) -->
```rust
struct Buffer {
    data: Vec<u8>,
    pending: usize,
}

impl Buffer {
    #[verifier::type_invariant]
    spec fn wf(&self) -> bool {
        self.pending <= self.data@.len()
    }

    fn record(&mut self, n: usize) {
        self.pending = n;
    }
}
```

[▶ run it and watch it fail, in your browser](https://play.verus-lang.org/?code=use+vstd%3A%3Aprelude%3A%3A%2A%3B%0Averus%21+%7B%0Astruct+Buffer+%7B%0A++++data%3A+Vec%3Cu8%3E%2C%0A++++pending%3A+usize%2C%0A%7D%0A%0Aimpl+Buffer+%7B%0A++++%23%5Bverifier%3A%3Atype_invariant%5D%0A++++spec+fn+wf%28%26self%29+-%3E+bool+%7B%0A++++++++self.pending+%3C%3D+self.data%40.len%28%29%0A++++%7D%0A%0A++++fn+record%28%26mut+self%2C+n%3A+usize%29+%7B%0A++++++++self.pending+%3D+n%3B%0A++++%7D%0A%7D%0A%0A%7D%0A%0Afn+main%28%29+%7B%7D%0A)

```text
error: value may fail to meet its declared type invariant after assignment
   |
15 |         self.pending = n;
```

Give `record` a `requires n <= self.data@.len()` and it verifies, and then every
*caller* has to show that much. Code that only reads a `Buffer` proves nothing
and gets the fact for free. `use_type_invariant`, inside a `proof { }` block, is
how an exec function pulls it into scope — as `received` does above.

This is what makes the pattern worth the trouble in Exercise 1. The buffer's
received bytes are `data[0 .. pending]` and its residual bytes are
`data[pending ..]`, so the whole security property is phrased in terms of that
one boundary. `pending <= data@.len()` is what keeps the boundary inside the
buffer. Without it, nothing stops `pending` from naming a position past the end,
and then "everything after `pending`" is a claim about nothing at all. As a type
invariant it holds at every use of a `Buffer`, in every function, without being
threaded through as a precondition.

Two limits, so you know what you are relying on. The fields are private, so no
other module can build a `Buffer` that breaks `wf()` — that privacy is part of
the guarantee, not a style choice. And an `#[verifier::external_body]` function,
below, is not checked against it at all.

## Proofs by induction

A `proof fn` may call itself, with `decreases` to show the recursion
terminates. This is how you prove something about an unbounded number of steps,
which is precisely what Exercise 2's theorem needs.

Here is that theorem's shape, with everything else taken away. The premise
relates each step to the one before it, and nothing else. The conclusion is
about step `n`, however far away that is:

```rust
spec fn each_step_is_at_least_the_last(s: Seq<nat>) -> bool {
    forall|k: int| 0 < k < s.len() ==> s[k - 1] <= #[trigger] s[k]
}

proof fn never_goes_back(s: Seq<nat>, n: int)
    requires
        each_step_is_at_least_the_last(s),
        0 <= n < s.len(),
    ensures s[0] <= s[n],
    decreases n,
{
    if n > 0 {
        never_goes_back(s, n - 1);
    }
}
```

[▶ run this, in your browser](https://play.verus-lang.org/?code=use+vstd%3A%3Aprelude%3A%3A%2A%3B%0Averus%21+%7B%0Aspec+fn+each_step_is_at_least_the_last%28s%3A+Seq%3Cnat%3E%29+-%3E+bool+%7B%0A++++forall%7Ck%3A+int%7C+0+%3C+k+%3C+s.len%28%29+%3D%3D%3E+s%5Bk+-+1%5D+%3C%3D+%23%5Btrigger%5D+s%5Bk%5D%0A%7D%0A%0Aproof+fn+never_goes_back%28s%3A+Seq%3Cnat%3E%2C+n%3A+int%29%0A++++requires%0A++++++++each_step_is_at_least_the_last%28s%29%2C%0A++++++++0+%3C%3D+n+%3C+s.len%28%29%2C%0A++++ensures+s%5B0%5D+%3C%3D+s%5Bn%5D%2C%0A++++decreases+n%2C%0A%7B%0A++++if+n+%3E+0+%7B%0A++++++++never_goes_back%28s%2C+n+-+1%29%3B%0A++++%7D%0A%7D%0A%0A%7D%0A%0Afn+main%28%29+%7B%7D%0A)

The body is one line because the recursive call *is* the induction. Calling
`never_goes_back(s, n - 1)` brings `s[0] <= s[n - 1]` into scope, the premise
supplies `s[n - 1] <= s[n]`, and the two chain. `decreases n` is what makes the
call legal: `n` falls on every step and stops at 0, so the argument cannot run
forever. Exercise 2 replaces `s[k - 1] <= s[k]` with "the pool took one valid
step" and `s[0] <= s[n]` with "a reclaimed handle is still dead".

## The trusted boundary

Some code cannot be verified: printing, raw I/O, library calls Verus has no
model for. `#[verifier::external_body]` tells Verus to trust the contract and
not look at the body.

```rust
#[verifier::external_body]
fn print_byte(b: u8)
    ensures true,
{
    println!("{}", b);
}
```

[▶ run this, in your browser](https://play.verus-lang.org/?code=use+vstd%3A%3Aprelude%3A%3A%2A%3B%0Averus%21+%7B%0A%23%5Bverifier%3A%3Aexternal_body%5D%0Afn+print_byte%28b%3A+u8%29%0A++++ensures+true%2C%0A%7B%0A++++println%21%28%22%7B%7D%22%2C+b%29%3B%0A%7D%0A%0A%7D%0A%0Afn+main%28%29+%7B%7D%0A)

This is an honest escape hatch, and both exercises use it. Whatever an `external_body` function's `ensures`
claims is **assumed**, so a wrong `ensures` invalidates everything built on it.
[The last page](wrapup.md) returns to this.

Two more escape hatches exist, and the checker rejects both:

- `assume(P)` — tell the solver to believe `P` without proof.
- `admit()` — abandon the current proof obligation.

Both are useful while you work: `assume` the hard step, confirm the rest of the
proof goes through, then come back and prove it. Neither may remain in what you
hand in, and that is checked — the first thing `./check.sh part2` does in either
exercise is reject a `lib.rs` that still contains one.

## Asserting, and building

`assert(P)` asks Verus to prove `P` right there, and it is the instrument behind
the bisection method on [the previous page](proofs.md): assert your way down a
function until one fails.

Build with:

```bash
cargo verus build --manifest-path part2/Cargo.toml --release
```

A clean run ends with `N verified, 0 errors`. The flag order matters:
`--manifest-path` must come before `--release`.

## Putting it together: one property, proved

Everything above, on one function. It is Exercise 1's security property in
miniature: *every byte that comes out was one of the bytes that came in*.

The inner claim gets a name first. A quantifier inside a quantifier needs one,
because each quantifier needs its own trigger, and `buf[j]` cannot be the
trigger for a `forall` over `i`:

```rust
spec fn came_from_received(b: u8, buf: Seq<u8>, pending: int) -> bool {
    exists|j: int| 0 <= j < pending && #[trigger] buf[j] == b
}

fn copy_received(buf: &Vec<u8>, pending: usize) -> (out: Vec<u8>)
    requires pending <= buf@.len(),
    ensures
        out@.len() == pending,
        forall|i: int| 0 <= i < out@.len()
            ==> came_from_received(#[trigger] out@[i], buf@, pending as int),
{
    let mut out: Vec<u8> = Vec::new();
    let mut i: usize = 0;
    while i < pending
        invariant
            i <= pending,
            pending <= buf@.len(),
            out@ == buf@.subrange(0, i as int),
        decreases pending - i,
    {
        out.push(buf[i]);
        assert(out@ =~= buf@.subrange(0, i + 1));
        i = i + 1;
    }
    assert forall|i: int| 0 <= i < out@.len() implies
        came_from_received(#[trigger] out@[i], buf@, pending as int) by {
        assert(buf@[i] == out@[i]);
    }
    out
}
```

[▶ run this, in your browser](https://play.verus-lang.org/?code=use+vstd%3A%3Aprelude%3A%3A%2A%3B%0Averus%21+%7B%0Aspec+fn+came_from_received%28b%3A+u8%2C+buf%3A+Seq%3Cu8%3E%2C+pending%3A+int%29+-%3E+bool+%7B%0A++++exists%7Cj%3A+int%7C+0+%3C%3D+j+%3C+pending+%26%26+%23%5Btrigger%5D+buf%5Bj%5D+%3D%3D+b%0A%7D%0A%0Afn+copy_received%28buf%3A+%26Vec%3Cu8%3E%2C+pending%3A+usize%29+-%3E+%28out%3A+Vec%3Cu8%3E%29%0A++++requires+pending+%3C%3D+buf%40.len%28%29%2C%0A++++ensures%0A++++++++out%40.len%28%29+%3D%3D+pending%2C%0A++++++++forall%7Ci%3A+int%7C+0+%3C%3D+i+%3C+out%40.len%28%29%0A++++++++++++%3D%3D%3E+came_from_received%28%23%5Btrigger%5D+out%40%5Bi%5D%2C+buf%40%2C+pending+as+int%29%2C%0A%7B%0A++++let+mut+out%3A+Vec%3Cu8%3E+%3D+Vec%3A%3Anew%28%29%3B%0A++++let+mut+i%3A+usize+%3D+0%3B%0A++++while+i+%3C+pending%0A++++++++invariant%0A++++++++++++i+%3C%3D+pending%2C%0A++++++++++++pending+%3C%3D+buf%40.len%28%29%2C%0A++++++++++++out%40+%3D%3D+buf%40.subrange%280%2C+i+as+int%29%2C%0A++++++++decreases+pending+-+i%2C%0A++++%7B%0A++++++++out.push%28buf%5Bi%5D%29%3B%0A++++++++assert%28out%40+%3D~%3D+buf%40.subrange%280%2C+i+%2B+1%29%29%3B%0A++++++++i+%3D+i+%2B+1%3B%0A++++%7D%0A++++assert+forall%7Ci%3A+int%7C+0+%3C%3D+i+%3C+out%40.len%28%29+implies%0A++++++++came_from_received%28%23%5Btrigger%5D+out%40%5Bi%5D%2C+buf%40%2C+pending+as+int%29+by+%7B%0A++++++++assert%28buf%40%5Bi%5D+%3D%3D+out%40%5Bi%5D%29%3B%0A++++%7D%0A++++out%0A%7D%0A%0A%7D%0A%0Afn+main%28%29+%7B%7D%0A)

That verifies. Four pieces, one from each section above:

- the **statement** is the `ensures`. `pending` is how many bytes arrived;
  `buf@.len()` is how big the buffer is. The claim is about the first of those.
- the **invariant** carries `out@ == buf@.subrange(0, i)` through the loop, and
  `pending <= buf@.len()` is dragged along because the body needs it.
- `assert forall|i| ... implies ... by { }` proves a quantified goal one `i` at
  a time. Inside the braces you have a specific `i` and owe one proof.
- that body's single line is the **witness**. `came_from_received` is an
  `exists`, so somebody has to produce the `j`. Mentioning `buf@[i]` is what
  offers `j = i` to the solver, through the trigger on `buf[j]`.

Now the test [the concept page](proofs.md) asked for: does your insecure
version fail this? Part 1's bug was a copy bounded by the buffer rather than by
what arrived. Three lines, all the same change:

```diff
-    while i < pending
+    while i < buf.len()
         invariant
-            i <= pending,
+            i <= buf@.len(),
             pending <= buf@.len(),
             out@ == buf@.subrange(0, i as int),
-        decreases pending - i,
+        decreases buf@.len() - i,
```

<details>
<summary>the whole function, as the checker runs it</summary>

<!-- @verus(fails) -->
```rust
spec fn came_from_received(b: u8, buf: Seq<u8>, pending: int) -> bool {
    exists|j: int| 0 <= j < pending && #[trigger] buf[j] == b
}

fn copy_received_broken(buf: &Vec<u8>, pending: usize) -> (out: Vec<u8>)
    requires pending <= buf@.len(),
    ensures
        forall|i: int| 0 <= i < out@.len()
            ==> came_from_received(#[trigger] out@[i], buf@, pending as int),
{
    let mut out: Vec<u8> = Vec::new();
    let mut i: usize = 0;
    while i < buf.len()
        invariant
            i <= buf@.len(),
            pending <= buf@.len(),
            out@ == buf@.subrange(0, i as int),
        decreases buf@.len() - i,
    {
        out.push(buf[i]);
        assert(out@ =~= buf@.subrange(0, i + 1));
        i = i + 1;
    }
    assert forall|i: int| 0 <= i < out@.len() implies
        came_from_received(#[trigger] out@[i], buf@, pending as int) by {
        assert(buf@[i] == out@[i]);
    }
    out
}
```

[▶ run it and watch it fail, in your browser](https://play.verus-lang.org/?code=use+vstd%3A%3Aprelude%3A%3A%2A%3B%0Averus%21+%7B%0Aspec+fn+came_from_received%28b%3A+u8%2C+buf%3A+Seq%3Cu8%3E%2C+pending%3A+int%29+-%3E+bool+%7B%0A++++exists%7Cj%3A+int%7C+0+%3C%3D+j+%3C+pending+%26%26+%23%5Btrigger%5D+buf%5Bj%5D+%3D%3D+b%0A%7D%0A%0Afn+copy_received_broken%28buf%3A+%26Vec%3Cu8%3E%2C+pending%3A+usize%29+-%3E+%28out%3A+Vec%3Cu8%3E%29%0A++++requires+pending+%3C%3D+buf%40.len%28%29%2C%0A++++ensures%0A++++++++forall%7Ci%3A+int%7C+0+%3C%3D+i+%3C+out%40.len%28%29%0A++++++++++++%3D%3D%3E+came_from_received%28%23%5Btrigger%5D+out%40%5Bi%5D%2C+buf%40%2C+pending+as+int%29%2C%0A%7B%0A++++let+mut+out%3A+Vec%3Cu8%3E+%3D+Vec%3A%3Anew%28%29%3B%0A++++let+mut+i%3A+usize+%3D+0%3B%0A++++while+i+%3C+buf.len%28%29%0A++++++++invariant%0A++++++++++++i+%3C%3D+buf%40.len%28%29%2C%0A++++++++++++pending+%3C%3D+buf%40.len%28%29%2C%0A++++++++++++out%40+%3D%3D+buf%40.subrange%280%2C+i+as+int%29%2C%0A++++++++decreases+buf%40.len%28%29+-+i%2C%0A++++%7B%0A++++++++out.push%28buf%5Bi%5D%29%3B%0A++++++++assert%28out%40+%3D~%3D+buf%40.subrange%280%2C+i+%2B+1%29%29%3B%0A++++++++i+%3D+i+%2B+1%3B%0A++++%7D%0A++++assert+forall%7Ci%3A+int%7C+0+%3C%3D+i+%3C+out%40.len%28%29+implies%0A++++++++came_from_received%28%23%5Btrigger%5D+out%40%5Bi%5D%2C+buf%40%2C+pending+as+int%29+by+%7B%0A++++++++assert%28buf%40%5Bi%5D+%3D%3D+out%40%5Bi%5D%29%3B%0A++++%7D%0A++++out%0A%7D%0A%0A%7D%0A%0Afn+main%28%29+%7B%7D%0A)

</details>

```text
error: assertion failed
   |
   |         came_from_received(#[trigger] out@[i], buf@, pending as int) by {
   |         ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
```

Nothing else changed, and the witness line is still there. It fails for the
`i`s between `pending` and `buf@.len()`: those bytes are in the buffer, they
are in bounds, and there is no `j` below `pending` that points at them. That is
CVE-2014-0160, as a solver sees it.

[The next page](ex1-part2.md) is the same four pieces over a whole node's
state instead of one `Vec`. The statement gets longer; nothing else changes.

## Going deeper

The [Verus guide](https://verus-lang.github.io/verus/guide/) is the reference.
Three chapters are worth knowing: `forall` and triggers, type invariants (filed
under binary search trees), and mutable references for `old`/`final`.

The `vstd` standard library source ships **inside the container**, at
`/opt/verus/current/vstd/`. When you need a sequence lemma, grep there for its
exact signature instead of guessing at the name:

```bash
grep -rn "subrange" /opt/verus/current/vstd/seq_lib.rs | head
```
