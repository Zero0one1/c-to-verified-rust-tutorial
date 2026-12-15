# C to Verified Rust

Exercises from the tutorial *Safe, Then Secure: C to Verified Rust*, published
at <https://edu.kisp-lab.org/safe-then-secure/>.

Safe Rust rules out the memory errors C permits. It does not rule out the
vulnerability: a faithful translation of vulnerable C can be memory-safe and
still disclose the same data to the same attack. Verus closes what is left — a
specification states what must never happen, and the proof is machine-checked.

Each exercise follows that chain once, on a real CVE:

| | |
|---|---|
| `ex1-heartbleed` | CVE-2014-0160: a read past the bytes actually received, out of a buffer reused between requests |
| `ex2-libxml2` | CVE-2016-4658: a pool slot given to a new owner while an earlier reference still names it |

Part 1 is the translation that is safe and still exploitable. Part 2 is the
specification and the proof that rule the exploit out.

Read the tutorial first; these exercises assume it. Then:

1. **Build the environment.** You need Docker, and network access once. In this
   folder:

       docker build -t safe-then-secure .

2. **Work in it.** This folder's `exercises/` appears inside as `/work`:

       docker run --rm -it -v "$PWD/exercises:/work" safe-then-secure

   Edit the files with your own editor out here; run the checks in there.

3. **Check your work.**

       cd ex1-heartbleed && ./check.sh part1     # then part2
       cd ex2-libxml2    && ./check.sh part1     # then part2

   Each prints PASS or FAIL per requirement, with the evidence, and gives no
   score. You are done when every check passes.

Part 1 of either exercise needs only Docker and a few minutes. Part 2 runs
Verus, which ships inside the image; nothing has to be installed on your own
machine.

Terms of reuse are in `LICENSE`: the text is CC BY 4.0 and the code is MIT, so
you may keep, adapt and republish either with credit.

Questions, problems or suggestions: Ruishi Li <liruishi@u.nus.edu>.

---

## What is in this repository

| | |
|---|---|
| `exercises/` | the two exercises, as above |
| `src/`, `book.toml` | the tutorial's pages, in Markdown |
| `Dockerfile` | the environment the exercises run in |

The published pages are built from `src/` with
[mdBook](https://rust-lang.github.io/mdBook/):

    mdbook build        # writes book/
    mdbook serve        # or read them at localhost:3000

Adapting them into your own slides, handouts or assignment sheets is within the
licence above; `LICENSE` has a credit line you can copy. Reference solutions
are not in this repository.
