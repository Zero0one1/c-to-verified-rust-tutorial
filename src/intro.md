# 2. Safe is not secure

Rust removes the bug. Whether it also removes the *harm* depends on how the
translation is structured.

A translation can be 100% safe Rust: no undefined behavior, every index in
bounds. It can still leak exactly what the C program leaked. The *same* exploit
script, unchanged, makes both servers disclose the victim's credentials — the C
one and its Rust translation.

## Object coalescing

Start from what the compiler actually checks. It bounds-checks the **physical**
object — the allocation — and not the **logical** objects a program keeps inside
it. It checks the lifetime of a reference, not of an index you store in a field.

**Object coalescing** is the move that lives in that gap. Two conditions, and it
takes both:

1. Several logical objects are placed in **one** memory object. The translation
   ends up with fewer allocations than it has objects.
2. The access that crossed an allocation boundary in C — past the end of one
   object, or after a free — now stays inside that single object. It is in
   bounds, well typed, and defined. It still reaches the wrong logical object:
   the one the attacker is after.

The undefined behavior is gone. The harm goes through unchanged.

Those two conditions are the definition. Every instance of it meets both, and
instances differ in one way only — the **axis** the objects are spread along:

- **Spatial**, in space. Two values share one buffer. A read that stays inside
  the buffer can start in one of them and run on into the other.
- **Temporal**, in time. One slot of a pool is used by a succession of records.
  The handle to a record is an index, not a reference, so nothing stops it from
  outliving the record it names. The next occupant answers to it.

Where does such a structure come from? Sometimes the C already has one: a
receive buffer reused by every request, a pool of fixed-size slots instead of a
`malloc` per record. A faithful translation inherits it. Sometimes the
translation brings it in. Replacing a graph of raw pointers with one arena and a
set of indices is the standard way past the borrow checker, and it is what
Exercise 2's translation does. Either way the result reads as an ordinary
performance idiom. That is why it survives review.

One thing it is not: uninitialised memory. Rust does stop that. The bytes that
come back were properly written, and they sit properly inside the buffer. In C
the pattern gives undefined behavior *and* a leak. In Rust: no undefined
behavior, and the same leak.

## The two axes, one at a time

Spatial first. The next page is its background, built around Heartbleed, and the
page after that is its exercise. Then the same for the temporal axis.

> **Note.** You are not attacking real systems. Both exercises are small,
> self-contained programs that model historical CVEs and read their input from
> a pipe.
