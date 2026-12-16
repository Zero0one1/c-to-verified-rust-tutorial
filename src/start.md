# Start here

Rewriting C in safe Rust removes C's memory bugs. It does not always remove the
*harm*. The same exploit, unchanged, can still make the translation disclose the
same secret. This tutorial is about when that happens, and how to get a
guarantee that it cannot.

The move off C is already under way. The Linux kernel
[takes drivers written in Rust][linux], Microsoft is
[bringing Rust into Windows drivers][windows], and Google writes
[Android's new native code in Rust][android]. CISA, the NSA, the FBI and partner
agencies [ask vendors for a memory-safe roadmap][roadmaps].

[linux]: https://docs.kernel.org/rust/index.html
[windows]: https://techcommunity.microsoft.com/blog/WindowsDriverDev/towards-rust-in-windows-drivers/4449718
[android]: https://blog.google/security/rust-in-android-move-fast-fix-things/
[roadmaps]: https://www.cisa.gov/news-events/news/cisa-nsa-fbi-and-international-cybersecurity-authorities-publish-guide-case-memory-safe-roadmaps

## What you will get

Three sections, one skill each. They are the three headings in the sidebar:

<style>
.objectives table { table-layout: fixed; width: 100% }
.objectives td:first-child  { width: 38% }
.objectives td:nth-child(2) { width: 34% }
</style>
<div class="objectives">

| | After it, you can | Reading | Hands-on |
|---|---|---|---|
| **What safe Rust rules out** | get the essence of safe Rust | 20 min | — |
| **What it does not** | know the pattern that preserves the harm | 50 min | 2 × 20 min |
| **What a proof adds** | verify with Verus that no harm persists | 90 min | 2 × 1–2 h |

</div>

The two exercises run across the last two sections, and each comes in two parts.
**Part 1** is where you write the translation that still leaks: one line of
Rust, and about twenty minutes. **Part 2** is where you prove that a better one
cannot, and it is the long pole: budget an hour or two for a first proof.

**Prerequisites.** Basic C. No Rust and no verification background: the first
section recaps what safe Rust guarantees before the rest leans on it.

**Time.** The reading column counts every page of a section, exercise pages
included: about two and a half hours altogether. Hands-on time is on top of
that, so all four exercise parts make this a full day's work.

## Set up

You can read the whole tutorial without installing anything. Every page shows
the code, the command and the output. Set this up if you can: in the exercises
you write the vulnerability yourself, then watch an exploit script read a secret
out of your own program.

**1. Get the files.** [Download `exercises.zip`](exercises.zip) and unzip it.
It expands into a single `c-to-verified-rust/` folder, which can sit anywhere
on your machine.

**2. Build the environment.** You need Docker. You do not need Rust or Verus on
your own machine. In the folder you just unzipped:

```bash
docker build -t c-to-verified-rust .                       # once; needs network
docker run --rm -it -v "$PWD/exercises:/work" c-to-verified-rust
```

The second command opens a shell in `/work`, which is the `exercises/` folder on
your machine. Edit files with your own editor on the host and run the checks in
the container. The Verus release is x86-64 only, so the image is too: on
Apple Silicon it runs under emulation. Every check still passes, and Part 2 is
where the cost shows, since that is where Verus does the work.

Each exercise folder looks like this:

```text
ex1-heartbleed/
  c/            the original C program: lib.c (vulnerable library), server.c, io.c
  normal.py     functional tests: run them against any server binary
  exploit.py    the exploit: run it against any server binary
  part1/        Part 1: a Rust crate; server.rs is given, you write lib.rs
  part2/        Part 2: our secure translation; you write the Verus proof
  check.sh      ./check.sh part1   or   ./check.sh part2
```

`./check.sh part1` and `./check.sh part2` print PASS or FAIL per requirement,
with the evidence, and give no score. You are done when every check passes.

## Using an AI assistant

Using AI is allowed; real migrations already use it on both the translating and
the reviewing. Read the pages yourself and ask an assistant when something is
unclear.

Each exercise part turns on one decision: in Part 1, which quantity must bound
the read; in Part 2, what the specification must say. An assistant that makes
that decision has done the exercise instead of you.

Each part ends with reflection questions. Answer them in your own words.
Whatever you cannot answer is what to go back and understand.

---

## About the instructor

<img src="img/instructor.jpg" alt="Ruishi Li" width="124" style="border-radius:50%;float:left;margin:0.2em 1.2em 0.6em 0">

**[Ruishi Li](https://zero0one1.github.io/)** is a researcher at the National
University of Singapore, School of Computing, working on software security and
program verification. This tutorial comes out of joint research with Tianyu Li,
Bo Wang, Umang Mathur and Prateek Saxena on what survives when C is translated
to safe Rust. The coalescing patterns on these pages, and the verified
translations behind both exercises, are derived from that work.

Questions, problems or suggestions about this tutorial are welcome at
<liruishi@u.nus.edu>. This tutorial is part of the education artifact at
<https://edu.kisp-lab.org/home/>.

**Lecturers:** these pages and both exercises are on GitHub, at
<https://github.com/Zero0one1/c-to-verified-rust-tutorial>. You are welcome to
use them in your own teaching and to adapt them; [`LICENSE`](LICENSE.txt) states
the terms and has a credit line you can copy.

<div style="clear:both"></div>

## Acknowledgements

The author gratefully acknowledges the **NUS School of Computing** for access to
AI via educational grants, and **Google** for providing Gemini credits.
