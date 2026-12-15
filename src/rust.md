# 1. How Rust removes memory bugs

C hands you memory, and the responsibility for it. You keep track of **where**
each object starts and ends, and of **when** it stops existing. Miss the first
and you read or write past an object: a **spatial** bug. Miss the second and you
touch an object that is already gone: a **temporal** bug. The language checks
neither. The compiler sometimes warns you when the mistake is small enough to
see.

Rust takes both jobs back. Three rules cover *when*, and the compiler enforces
them before the program runs. One check covers *where*, while it runs. That is
this page: four rules, each against the C bug it rules out.

Already write Rust? Read the four headings and go to
[what "safe" means](#what-safe-means-exactly).

## Rule 1: one owner

C records who is responsible for freeing a block nowhere the compiler checks.
Copy the pointer and you have copied that responsibility, which is now nobody's
in particular:

<!-- @check(c, aborts) -->
```c
int *p = malloc(sizeof(int) * 10);
int *q = p;        /* two pointers, one block */
free(p);
free(q);           /* and both of them free it */
```

Run that and glibc aborts the program. With another allocation in between, or
under a different allocator, the same bug corrupts the heap quietly instead. That is the version attackers build on.

In Rust every value has exactly one owner. Assignment **moves** ownership
instead of duplicating it, and the name you moved out of is dead afterwards
(`vec![0i32; 10]` is Rust's heap array — the `malloc` above):

<!-- @check(rust, compile-fails) -->
```rust
let p = vec![0i32; 10];
let q = p;             // ownership moves to q
println!("{}", p[0]);  // p owns nothing now
```

[▶ run it and watch it fail, in your browser](https://play.rust-lang.org/?code=fn+main%28%29+%7B%0Alet+p+%3D+vec%21%5B0i32%3B+10%5D%3B%0Alet+q+%3D+p%3B+++++++++++++%2F%2F+ownership+moves+to+q%0Aprintln%21%28%22%7B%7D%22%2C+p%5B0%5D%29%3B++%2F%2F+p+owns+nothing+now%0A%7D%0A)

```text
error[E0382]: borrow of moved value: `p`
```

The double free is not something you avoided. It is something you cannot write:
there is no `free` to call twice. The compiler inserts the free for you, exactly
once, where the owner goes out of scope. And when you do need a second name for
the same data, you borrow it, which is the next rule.

## Rule 2: a borrow cannot outlive what it borrows

Moving a value every time you pass it would be unbearable, so Rust lets you
hand out **references** to it — *borrows*. In C the pointer happily outlives the
block:

<!-- @check(c, silent) -->
```c
static void release(int *p) { free(p); }

int *p = malloc(sizeof(int) * 10);
release(p);
*p = 1;            /* the block is gone; the pointer is not */
printf("wrote %d into freed memory\n", *p);
```

```text
wrote 1 into freed memory
```

No crash, and no warning either. GCC does catch this when `free` and the use
sit next to each other. Put `free` inside a function, as here, and `-Wall
-Wextra` goes quiet. It is pattern matching, not a guarantee.

Rust gives every value and every borrow a **lifetime**: the region of code where
it is valid.

> **Lifetime(borrow) ≤ Lifetime(owner).** A reference is valid only inside the
> region where the value it points to is still alive.

Inside the owner's lifetime a borrow is ordinary, and costs nothing:

<!-- @check(rust, runs) -->
```rust
let v = vec![1u8, 2, 3];
let r = &v[0];       // borrow, while v is alive
println!("{}", r);   // prints 1
```

[▶ run this, in your browser](https://play.rust-lang.org/?code=fn+main%28%29+%7B%0Alet+v+%3D+vec%21%5B1u8%2C+2%2C+3%5D%3B%0Alet+r+%3D+%26v%5B0%5D%3B+++++++%2F%2F+borrow%2C+while+v+is+alive%0Aprintln%21%28%22%7B%7D%22%2C+r%29%3B+++%2F%2F+prints+1%0A%7D%0A)

The compiler checks that inequality on every borrow. Here it does not hold,
because `r` is used after the block that owns `v` has ended:

<!-- @check(rust, compile-fails) -->
```rust
let r;
{
    let v = vec![1u8, 2, 3];
    r = &v[0];
}
println!("{}", r);
```

[▶ run it and watch it fail, in your browser](https://play.rust-lang.org/?code=fn+main%28%29+%7B%0Alet+r%3B%0A%7B%0A++++let+v+%3D+vec%21%5B1u8%2C+2%2C+3%5D%3B%0A++++r+%3D+%26v%5B0%5D%3B%0A%7D%0Aprintln%21%28%22%7B%7D%22%2C+r%29%3B%0A%7D%0A)

```text
error[E0597]: `v` does not live long enough
```

The two side by side. Each bar is one name's span of time, running down the page
as the program runs. **Grey** is the value itself, **green** a shared borrow of
it, **blue** a mutable one. **Red dashes** mark the point the compiler objects
to.

<svg viewBox="0 0 580 148" role="img" style="max-width:100%"
     aria-label="The two programs side by side. On the left the borrow r ends inside v's lifetime and compiles; on the right v is dropped at the closing brace while r is still used, and the compiler rejects it.">
  <g font-family="monospace" font-size="11.5" fill="currentColor">
    <text x="0" y="42">let v = vec![1,2,3];</text>
    <text x="0" y="62">let r = &amp;v[0];</text>
    <text x="0" y="82">println!("{}", r);</text>
    <text x="310" y="42">let r;</text>
    <text x="310" y="62">{ let v = vec![1,2,3];</text>
    <text x="310" y="82">  r = &amp;v[0]; }</text>
    <text x="310" y="102">println!("{}", r);</text>
  </g>
  <g font-family="inherit" font-size="12" fill="currentColor">
    <text x="0" y="16" font-weight="bold">accepted</text>
    <text x="310" y="16" font-weight="bold">rejected</text>
    <text x="196" y="106" font-size="11" text-anchor="middle" opacity="0.8">v</text>
    <text x="222" y="106" font-size="11" text-anchor="middle" opacity="0.8">r</text>
    <text x="516" y="126" font-size="11" text-anchor="middle" opacity="0.8">v</text>
    <text x="542" y="126" font-size="11" text-anchor="middle" opacity="0.8">r</text>
    <text x="0" y="140" font-size="11.5">r ends while v is still alive</text>
    <text x="310" y="140" font-size="11.5">v is dropped at the brace; r is used after</text>
  </g>
  <g stroke-width="8" stroke-linecap="round">
    <line x1="196" y1="34" x2="196" y2="90" stroke="currentColor" opacity="0.4"/>
    <line x1="222" y1="54" x2="222" y2="90" stroke="#2e9e4f"/>
    <line x1="516" y1="54" x2="516" y2="90" stroke="currentColor" opacity="0.4"/>
    <line x1="542" y1="74" x2="542" y2="110" stroke="#2e9e4f"/>
  </g>
  <line x1="498" y1="90" x2="560" y2="90" stroke="#e03b3b"
        stroke-dasharray="3 3" opacity="0.9"/>
  <rect x="532" y="90" width="20" height="24" fill="none" stroke="#e03b3b"
        stroke-dasharray="3 3"/>
</svg>

This is the *borrow checker*. It is the part of Rust that makes use-after-free
impossible.

## Rule 3: aliasing xor mutability

Two live pointers to one object are fine until one of them changes it. Growing
a C array may move it, and every other pointer into it is left behind:

<!-- @check(c, runs) -->
```c
int *v = malloc(300 * sizeof(int));
int *first = &v[0];
v = realloc(v, 40000 * sizeof(int));   /* the block moves */
v[0] = 99;
printf("v[0] = %d, *first = %d\n", v[0], *first);
```

```text
v[0] = 99, *first = 0
```

Two names for one element, and they disagree. `first` is reading the old block,
which `realloc` has freed, so it returns whatever the allocator left there —
zeros, on the machine this page was recorded on. Rust forbids the combination
outright:

> **Aliasing xor mutability.** At any point, a value has either any number of
> shared references (`&T`), or exactly one mutable reference (`&mut T`). Never
> both.

Aliasing alone is fine. Two shared borrows of the same vector may overlap for
as long as you like:

<!-- @check(rust, runs) -->
```rust
let v = vec![10i32; 300];
let a = &v[0];
let b = &v[1];        // a second shared borrow: fine
println!("{} {}", a, b);
```

[▶ run this, in your browser](https://play.rust-lang.org/?code=fn+main%28%29+%7B%0Alet+v+%3D+vec%21%5B10i32%3B+300%5D%3B%0Alet+a+%3D+%26v%5B0%5D%3B%0Alet+b+%3D+%26v%5B1%5D%3B++++++++%2F%2F+a+second+shared+borrow%3A+fine%0Aprintln%21%28%22%7B%7D+%7B%7D%22%2C+a%2C+b%29%3B%0A%7D%0A)

Mutation alone is fine too. It is the overlap of the two that is refused.
`v.resize(…)` needs a mutable borrow of `v`, and `first` is a live shared
borrow of it:

<!-- @check(rust, compile-fails) -->
```rust
let mut v = vec![10i32; 300];
let first = &v[0];
v.resize(40000, 0);
println!("{}", first);
```

[▶ run it and watch it fail, in your browser](https://play.rust-lang.org/?code=fn+main%28%29+%7B%0Alet+mut+v+%3D+vec%21%5B10i32%3B+300%5D%3B%0Alet+first+%3D+%26v%5B0%5D%3B%0Av.resize%2840000%2C+0%29%3B%0Aprintln%21%28%22%7B%7D%22%2C+first%29%3B%0A%7D%0A)

```text
error[E0502]: cannot borrow `v` as mutable because it is also borrowed as immutable
```

Again side by side, with the same convention: one bar per name, grey for the
value itself and coloured for each borrow of it.

<svg viewBox="0 0 580 176" style="max-width:100%" role="img"
     aria-label="The two programs side by side. On the left the vector v and its two shared borrows a and b overlap, and it compiles. On the right the shared borrow first is still live when resize takes a mutable borrow of v, and the compiler rejects that one statement.">
  <g font-family="monospace" font-size="11.5" fill="currentColor">
    <text x="0" y="42">let v = vec![10; 300];</text>
    <text x="0" y="62">let a = &amp;v[0];</text>
    <text x="0" y="82">let b = &amp;v[1];</text>
    <text x="0" y="102">println!("{} {}", a, b);</text>
    <text x="296" y="42">let mut v = vec![10; 300];</text>
    <text x="296" y="62">let first = &amp;v[0];</text>
    <text x="296" y="82">v.resize(40000, 0);</text>
    <text x="296" y="102">println!("{}", first);</text>
  </g>
  <g font-family="inherit" font-size="12" fill="currentColor">
    <text x="0" y="16" font-weight="bold">accepted</text>
    <text x="296" y="16" font-weight="bold">rejected</text>
    <text x="196" y="126" font-size="11" text-anchor="middle" opacity="0.8">v</text>
    <text x="222" y="126" font-size="11" text-anchor="middle" opacity="0.8">a</text>
    <text x="248" y="126" font-size="11" text-anchor="middle" opacity="0.8">b</text>
    <text x="505" y="126" font-size="11" text-anchor="middle" opacity="0.8">v</text>
    <text x="556" y="142" font-size="11" text-anchor="middle">&amp;mut v</text>
    <text x="530" y="126" font-size="11" text-anchor="middle" opacity="0.8">first</text>
    <text x="0" y="162" font-size="11.5">two shared borrows may overlap</text>
    <text x="296" y="162" font-size="11.5">shared and mutable may not</text>
  </g>
  <g stroke-width="8" stroke-linecap="round">
    <line x1="196" y1="34" x2="196" y2="110" stroke="currentColor" opacity="0.4"/>
    <line x1="222" y1="54" x2="222" y2="110" stroke="#2e9e4f"/>
    <line x1="248" y1="74" x2="248" y2="110" stroke="#2e9e4f"/>
    <line x1="505" y1="34" x2="505" y2="110" stroke="currentColor" opacity="0.4"/>
    <line x1="530" y1="54" x2="530" y2="110" stroke="#2e9e4f"/>
    <line x1="556" y1="76" x2="556" y2="88" stroke="#2f6fd0"/>
  </g>
  <rect x="518" y="72" width="50" height="20" fill="none" stroke="#e03b3b"
        stroke-dasharray="3 3"/>
</svg>

The error is the one statement where the two bars overlap: the short blue one
is `resize` taking `&mut v`, inside the span where `first` is still borrowed.

## Rule 4: the length travels with the data

The three rules above are about *when*. This one is about *where*, and it is the
one C gets most wrong. A C pointer is an address and nothing
else. The length lives somewhere else, in a variable, in a header field, in the
programmer's head:

<!-- @check(c, silent) -->
```c
char *buf = malloc(4);
memcpy(buf, "abcd", 4);
printf("[%c]\n", buf[7]);   /* past the end: whatever is there */
```

That compiles without a word from `-Wall -Wextra`, and prints whatever byte
follows the buffer. Rust's `Vec` and slices carry their length with them, and
every index is checked against it:

<!-- @check(rust, runs) -->
```rust
let v = vec![1u8, 2, 3];
let i = 7;
println!("{}", v[i]);
```

[▶ run this, in your browser](https://play.rust-lang.org/?code=fn+main%28%29+%7B%0Alet+v+%3D+vec%21%5B1u8%2C+2%2C+3%5D%3B%0Alet+i+%3D+7%3B%0Aprintln%21%28%22%7B%7D%22%2C+v%5Bi%5D%29%3B%0A%7D%0A)

```text
index out of bounds: the len is 3 but the index is 7
```

Note what did **not** happen: the program did not hand back the byte past the
end. It stopped.

## The four rules, and what they cost

| C bug | Ruled out by | Checked |
|---|---|---|
| Double free | one owner | compile time |
| Use-after-free, dangling pointer | borrow ≤ owner | compile time |
| Alias left behind by a resize | aliasing xor mutability | compile time |
| Out-of-bounds read or write | length travels with the data | run time |

Three of the four cost nothing at run time: nothing of them survives into the
binary. The fourth costs a compare and a branch per index.

One more rule matters on the next pages: a Rust variable cannot be read before
it is initialised. So `malloc`'s leftover bytes never reach you by accident —
and every byte you will see leaking later was deliberately written by somebody.

## What "safe" means, exactly

Safe Rust promises **no undefined behavior**. No access to memory the program
does not own, no dangling pointer, nothing the optimiser is free to interpret as
it likes.

An out-of-bounds index therefore *panics*. A panic is not undefined behavior:
the thread stops on purpose, at a known line, having disclosed nothing. In C the
same mistake keeps running, and the attacker gets the byte. So Rust has two ways to
stop a read that leaves its object — reject it at compile time, or panic at run
time. What
follows is a leak that triggers neither, and the secret comes out anyway.

> **A note on `unsafe`.** Rust has an escape hatch. Inside an `unsafe` block you
> may dereference raw pointers, and the four rules become your job again — that
> is how `Vec` itself is written. This tutorial never uses `unsafe`, because the
> question here is what survives when the compiler's guarantee is *complete*.
> Both exercises enforce that with `#![forbid(unsafe_code)]` at the top of the
> crate, so the compiler rejects the word. From here on, **"Rust" means safe
> Rust**.

So: every rule on this page is about a **physical** object — an allocation,
its length, its lifetime. Hold on to that word.
[The next page](intro.md) is about what it leaves out.
