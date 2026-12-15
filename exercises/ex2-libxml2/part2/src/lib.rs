#![forbid(unsafe_code)]

//! Document store with a slot-recycling record pool — VERIFIED (the slot-reuse
//! liveness check). Establishes the **generational-index** pattern for the
//! temporal (use-after-free) cluster.
//!
//! THE BUG (temporal / use-after-free → in-bounds stale-slot disclosure): the
//! pool recycles slots. `resolve_namespace_axis` inserts a snapshot, builds a
//! `DocumentSpan` referencing its slot, then `reclaim`s the snapshot — so the
//! span holds a STALE index into a freed slot. A later `insert` (another user's
//! binding) reuses that slot; reading the span's index through the original
//! (non-checked) `get` returns the NEW occupant's value — a cross-user
//! disclosure. In C this is a use-after-free; in safe Rust the index stays
//! in-bounds and reads whatever now lives in the slot.
//!
//! THE FIX (generational index): every slot carries a `generation`; a `Handle`
//! records the generation it was issued with; `reclaim` bumps the slot's
//! generation; `get(handle)` returns the value only when the generations still
//! match. A stale handle (after reclaim/reuse) sees a bumped generation and
//! gets `None`.
//!
//! THE L2 SECURITY INVARIANT. Liveness is one predicate, `RecordPool::live`:
//!
//!     live(h)  ==  h.idx < slots.len()
//!              &&  slots[h.idx].generation == h.generation
//!              &&  slots[h.idx].value is Some
//!
//! and the whole pool API is specified against it:
//!
//!   * `get(h) is Some  <==>  live(h)`      — an *iff*, so a `get` that always
//!     returns `None` (or one that drops the generation check) is rejected;
//!   * `get(h) is Some ==> get(h).unwrap() == slots[h.idx].value.unwrap()` —
//!     the read returns *that slot's current occupant*, which is what "no
//!     use-after-free read" actually means;
//!   * `insert` returns a live handle holding the inserted item and keeps every
//!     previously live handle live (`forall g. old.live(g) ==> live(g)`), and
//!     makes **nothing else** live (`forall g. !old.live(g) && g != h ==>
//!     !live(g)`);
//!   * `reclaim(h)` makes `h` dead (`!live(h)`), keeps every other live handle
//!     live, and bumps the slot's generation so `h` can never match again.
//!
//! `insert`/`reclaim`/`new`/`get`/`capacity`/`active_count` are
//! all VERIFIED — the generation mechanism itself is checked, not assumed.
//!
//! GENERATION EXHAUSTION (the ABA question). `reclaim` bumps a `u64` counter.
//! At `u64::MAX` a naive `+ 1` wraps to 0 and an ancient handle becomes live
//! again. We do not wrap and we do not hide it: `u64::MAX` is the RETIRED
//! generation. `insert` refuses to recycle a slot whose generation is
//! `u64::MAX`, so such a slot stays vacant forever and no handle can ever be
//! live on it again; both mutators prove they leave retired slots untouched
//! and the reclaim path carries NO precondition: it handles the saturating arm
//! by vacating and leaving the slot retired. That matters — an earlier version
//! excluded the top of the range with `requires handle.generation < u64::MAX`,
//! under which `wrapping_add` and `checked_add` are provably equivalent, so the
//! spec did NOT force the safe operator and the precondition was a burden shift
//! onto unverified callers. Now `wrapping_add` fails to verify.
//!
//! Only the pool is verified; the document/query layer is trusted plain Rust
//! (`#[verifier::external]`).
//!
//! Verify: ../check.sh part2

use vstd::prelude::*;

// ============================================================================
// The arena module. `Handle`'s fields are PRIVATE to this module, so the only
// way to obtain a `Handle` anywhere else in this crate — or in `server.rs`, a
// separate crate — is to call `insert`. (An earlier `get_by_index` was removed; it
// minted a live handle for any occupied slot and so re-created the raw-index
// enumeration this boundary exists to prevent.) Before this, `pub idx` /
// `pub generation` let any code
// mint `Handle { idx: k, generation: 0 }`, which matches every never-reclaimed
// slot: the pre-fix raw-index API, reconstructed, and reachable from VERIFIED
// code. The generational scheme's soundness rests on handles being
// unforgeable; that is now a property of the type rather than a convention.
//
// The module boundary (rather than merely private fields at the top level of
// this file) is what makes it real: the trusted, Verus-excluded document layer
// at the bottom of this file is *outside* `arena`, so it cannot forge either.
// ============================================================================
pub mod arena {
use vstd::prelude::*;
use core::marker::PhantomData;

verus! {

pub struct Handle<P> {
    idx: usize,
    generation: u64,
    /// The POOL TAG. Zero-sized: it costs nothing at runtime and stores no `P`.
    /// Its only job is to make `Handle<RecordPool<MetadataEntry>>` and
    /// `Handle<RecordPool<NodeEntry>>` different types, so a handle issued by
    /// one pool cannot be passed to another's `get`/`reclaim`. See the note
    /// above `pub use arena::*`.
    _pool: PhantomData<P>,
}

// `#[derive(Clone, Copy)]` would generate `impl<P: Clone> Clone` — a bound on
// the TAG, which is a pool type (`RecordPool<T>`) and is neither `Clone` nor
// `Copy`. No `P` value is ever stored, so the impls are written out without it.
// `Handle` stays `Copy`, as the document layer requires.
impl<P> Clone for Handle<P> {
    fn clone(&self) -> (r: Self)
        ensures
            r == *self,
    {
        *self
    }
}

impl<P> Copy for Handle<P> {}

impl<P> Handle<P> {
    /// Spec-level view of the slot index. `closed` is forced: the field is
    /// private, so an `open` body would leak it. Inside `arena` it unfolds to
    /// the field, so every proof below sees straight through it.
    pub closed spec fn spec_idx(&self) -> usize {
        self.idx
    }

    /// Spec-level view of the issue generation. Same reasoning.
    pub closed spec fn spec_generation(&self) -> u64 {
        self.generation
    }

    /// VERIFIED read accessor. `server.rs` displays the slot index; reading it
    /// is harmless — it is *writing* one, or minting one from nothing, that
    /// reconstructs the raw-index API. There is deliberately no exec accessor
    /// for the generation and no exec constructor.
    pub fn index(&self) -> (r: usize)
        ensures
            r == self.spec_idx(),
    {
        self.idx
    }
}

pub struct Slot<T> {
    pub value: Option<T>,
    pub generation: u64,
}

pub struct RecordPool<T> {
    slots: Vec<Slot<T>>,
    recycled: Vec<usize>,
}

impl<T> RecordPool<T> {
    /// Spec-level view of the slot vector. `closed` is FORCED: `slots` is
    /// private (P3), and Verus treats a datatype with a private field as
    /// opaque outside `arena` — a field expression is then rejected both in a
    /// `pub open spec fn` body and in the `ensures` of a public function.
    /// Routing every spec through these two views is what lets the vectors be
    /// private while `live` and `retired`, the security predicates, stay OPEN
    /// and readable to every client of the pool. Inside `arena` the body is
    /// visible, so every proof below still sees straight through it.
    pub closed spec fn spec_slots(&self) -> Seq<Slot<T>> {
        self.slots@
    }

    /// Spec-level view of the free list. Same reasoning.
    pub closed spec fn spec_recycled(&self) -> Seq<usize> {
        self.recycled@
    }

    /// THE security predicate. `h` names a readable object iff its slot exists,
    /// is still in the epoch the handle was issued in, AND is occupied. The
    /// third conjunct is what makes a vacated slot unreadable no matter what the
    /// generation counter says.
    pub open spec fn live(&self, h: Handle<RecordPool<T>>) -> bool {
        &&& 0 <= h.spec_idx() < self.spec_slots().len()
        &&& self.spec_slots()[h.spec_idx() as int].generation == h.spec_generation()
        &&& self.spec_slots()[h.spec_idx() as int].value is Some
    }

    /// A slot whose generation counter is exhausted. `insert` never recycles
    /// one, so it stays vacant — and therefore un-`live` — forever.
    pub open spec fn retired(&self, i: int) -> bool {
        self.spec_slots()[i].generation == u64::MAX
    }

    // ======================================================================
    // THE STEP RELATION — the two-state part of the security property.
    //
    // `live` and `retired` above are SINGLE-state: they describe one pool.
    // The three predicates below relate the pool BEFORE a mutation to the
    // pool AFTER it, which is why none of them can be a
    // `#[verifier::type_invariant]` — a type invariant cannot mention two
    // states. They were previously written out conjunct-by-conjunct in
    // `insert`'s and `reclaim`'s `ensures` lists, once each, with nothing
    // saying they were the same property; a mutator added later would have
    // been covered only if somebody remembered to copy the clauses across.
    // Now every `&mut self` method of the pool ends with
    // `Self::valid_step(*old(self), *final(self))`, so "which mutators are
    // covered" is a grep and "add a mutator" is one token.
    //
    // This is a REGROUPING, not a strengthening: each predicate below is the
    // verbatim clause it replaces. Where a mutator already proved something
    // STRONGER (insert freezes retired slots outright; reclaim pins the
    // length to equality) the stronger clause is kept alongside.
    // ======================================================================

    /// GENERATIONS NEVER GO BACKWARDS. Required of the ALLOCATING side as
    /// much as the reclaiming side, and the two are not redundant: stating it
    /// only on the reclaim side left `insert` free to LOWER a recycled slot's
    /// generation, and no `live`-phrased frame condition forbids it — a
    /// resurrected ancient handle is structurally EQUAL to the freshly issued
    /// `h`, so the `g != h` guard in
    /// `!old(self).live(g) && g != h ==> !final(self).live(g)`
    /// excludes exactly the handle that just came back to life. Without this,
    /// `generation = 0` in `insert`'s reuse branch verifies unchanged and
    /// every handle the slot ever issued reads its new occupant — full ABA,
    /// the use-after-free this generational scheme exists to prevent.
    pub open spec fn generations_never_decrease(pre: Self, post: Self) -> bool {
        forall|i: int| #![auto] 0 <= i < pre.spec_slots().len()
            ==> pre.spec_slots()[i].generation <= post.spec_slots()[i].generation
    }

    /// A RETIRED SLOT IS NEVER RESURRECTED. At `u64::MAX` the generation
    /// counter cannot advance, so the slot is retired forever and `insert`
    /// refuses to reuse it; if any mutator could clear that flag, an ancient
    /// handle would become live again. Implied by monotonicity only in the
    /// absence of wrapping, which is exactly what is at stake here.
    pub open spec fn retired_stays_retired(pre: Self, post: Self) -> bool {
        forall|i: int| #![auto] 0 <= i < pre.spec_slots().len() && pre.retired(i)
            ==> post.retired(i)
    }

    /// THE POOL NEVER SHRINKS. Dropping slots off the end would silently
    /// invalidate every handle naming them, in bulk and without a generation
    /// bump. (No wrong body falsifies this clause on its own: every
    /// implementation that shortens the pool also moves a slot the
    /// occupied-slot and non-interference frames freeze.)
    pub open spec fn length_never_shrinks(pre: Self, post: Self) -> bool {
        pre.spec_slots().len() <= post.spec_slots().len()
    }

    /// THE STEP RELATION every `&mut self` pool method must satisfy.
    /// Asserted by name at the end of `insert`, `reclaim` and `get_mut`.
    pub open spec fn valid_step(pre: Self, post: Self) -> bool {
        &&& Self::generations_never_decrease(pre, post)
        &&& Self::retired_stays_retired(pre, post)
        &&& Self::length_never_shrinks(pre, post)
    }

    /// THE RECLAIMED-HANDLE PREDICATE. `h` has been reclaimed out of this
    /// pool: the slot it names has moved on to a LATER epoch than the one `h`
    /// was issued in. Written with `>` rather than `!=` on purpose — that is
    /// what makes it survive every subsequent step, because
    /// `generations_never_decrease` only ever pushes the slot's epoch further
    /// away from `h`'s. A mere mismatch could, in principle, be un-mismatched.
    pub open spec fn reclaimed(&self, h: Handle<RecordPool<T>>) -> bool {
        &&& 0 <= h.spec_idx() < self.spec_slots().len()
        &&& self.spec_slots()[h.spec_idx() as int].generation > h.spec_generation()
    }

    // ======================================================================
    // THE SECURITY THEOREM — what the contracts above ADD UP TO.
    //
    // The claim this case exists to make is a statement about TIME, and no
    // per-function postcondition can state it: *from the moment a handle is
    // reclaimed, it is dead at EVERY subsequent instant* — not merely at the
    // end of some particular schedule, and however many times its slot is
    // recycled and handed to somebody else in between. `reclaim`'s `ensures`
    // says what ONE call does; `insert`'s says what ONE call does; what a
    // caller actually needs is the closure of those over an unbounded run, and
    // until now that was implied across six standing clients and stated
    // nowhere.
    //
    // The run is a `trace`: `trace[0]` is the pool just after `reclaim(h)`
    // returned, and consecutive states are related by ONE pool operation and
    // nothing else — which is all a caller ever knows. Getting from there to
    // `trace[n]` for an arbitrary `n` is the transitive closure of
    // `valid_step`, i.e. an INDUCTION, and that is the content of this proof:
    // measured, the SMT solver does not do it on its own (`assertion failed`
    // in the standing client with the call removed, while the same client's
    // single-instant claim goes through unaided).
    //
    // Stated in the PUBLIC vocabulary: `live` is `pub open`, so the conclusion
    // `!trace[n].live(h)` — and with it `get(h) is None` and `get_mut(h) is
    // None`, both by the `<==>` in their contracts — means something to a
    // caller who cannot see `slots` or `recycled`.
    //
    // The premises are exactly the shipped contracts, nothing more:
    //   (A) is what `reclaim`'s `ensures` gives about the handle it was
    //       handed, and `reclaim` discharges it in place (see the call at the
    //       generation bump): from `old(self).live(h)` its epoch matched,
    //       `generations_never_decrease` says the slot's epoch did not go back,
    //       and the mismatch-or-retired clause forbids equality — so the slot
    //       has moved strictly past `h`. `h.spec_generation() < u64::MAX`,
    //       which `insert` ensures of every handle it issues, is what makes the
    //       retired arm say `u64::MAX > h`'s epoch rather than nothing.
    //   (B) is `Self::valid_step`, which every `&mut self` method ensures.
    // ======================================================================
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
    {
        // TODO (proof): prove the theorem by induction on `n`.
        //   `n == 0` is the premise itself. For `n > 0`, call this theorem
        //   recursively at `n - 1` — a `proof fn` may call itself, and `decreases n`
        //   is what makes that legal — then show the step from `n - 1` to `n` cannot
        //   undo the conclusion. Two facts out of `valid_step` do it: the pool never
        //   shrinks, so the slot still exists, and generations never decrease, so the
        //   gap between the slot's epoch and the handle's only widens.
        // Reference: 10 lines. Write your own; it need not match.
    }

    /// VERIFIED. A fresh pool has no live handles at all.
    pub fn new() -> (p: RecordPool<T>)
        ensures
            p.spec_slots().len() == 0,
            p.spec_recycled().len() == 0,
            forall|h: Handle<RecordPool<T>>| !p.live(h),
    {
        RecordPool { slots: Vec::new(), recycled: Vec::new() }
    }

    /// VERIFIED. Insert an item and return a handle that is LIVE at issue and
    /// resolves to the item just stored.
    ///
    /// A recycled slot is reused only when it really is reusable: in bounds, not
    /// retired (`generation != u64::MAX`), and vacant. The vacancy check is what
    /// buys `forall g. old.live(g) ==> live(g)` — insert can never overwrite an
    /// object somebody still holds a live handle to. A `recycled` entry failing
    /// any check is dropped and a fresh slot is pushed instead.
    pub fn insert(&mut self, item: T) -> (h: Handle<RecordPool<T>>)
        ensures
            // — THE STEP RELATION, defined once above: generations never
            //   decrease (on the ALLOCATING side too), retired slots stay
            //   retired, the pool never shrinks. —
            Self::valid_step(*old(self), *final(self)),
            // — required shape —
            final(self).live(h),
            final(self).spec_slots()[h.spec_idx() as int].value == Some(item),
            forall|g: Handle<RecordPool<T>>| old(self).live(g) && g.spec_idx() != h.spec_idx() ==> final(self).live(g),
            // — original postconditions, kept —
            h.spec_idx() < final(self).spec_slots().len(),
            final(self).spec_slots()[h.spec_idx() as int].generation == h.spec_generation(),
            // — the pool never issues a retired-generation handle; this is what
            //   discharges `reclaim`'s precondition for every real caller —
            h.spec_generation() < u64::MAX,
            // — no live handle is ever disturbed, and nothing but `h` becomes live —
            forall|g: Handle<RecordPool<T>>| old(self).live(g) ==> final(self).live(g),
            forall|g: Handle<RecordPool<T>>| !old(self).live(g) && g != h ==> !final(self).live(g),
            // — AND BY AT MOST ONE SLOT. `length_never_shrinks`, inside the
            //   step relation above, says the pool never SHRINKS; by itself it
            //   lets `insert` append arbitrarily many slots
            //   per call, because a spare VACANT slot moves no framed property:
            //   it is not live, no handle names it, its generation is fresh and
            //   the "occupied slot is never overwritten" clause quantifies only
            //   over `old`'s indices. Drop this clause and an allocator that
            //   pushes one extra vacant slot on every call verifies clean — the
            //   proof notices nothing. The permitted change is exactly one slot
            //   — the one `h` names — and this is what pins it.
            final(self).spec_slots().len() <= old(self).spec_slots().len() + 1,
            // — retired slots are never resurrected —
            forall|i: int| #![auto] 0 <= i < old(self).spec_slots().len() && old(self).retired(i)
                ==> final(self).spec_slots()[i] == old(self).spec_slots()[i],
            // — an OCCUPIED slot is never overwritten. Phrasing the frame
            //   conditions in terms of `live` alone is NOT enough: overwriting
            //   an occupied slot keeps the same index, the same generation and
            //   a `Some` value, so every `live`-phrased clause still holds while
            //   the handle's holder silently starts reading a DIFFERENT object.
            //   That is precisely the cross-entry disclosure this CVE is about.
            forall|i: int| #![auto] 0 <= i < old(self).spec_slots().len()
                && old(self).spec_slots()[i].value is Some
                ==> final(self).spec_slots()[i] == old(self).spec_slots()[i],
            // (GENERATIONS NEVER GO BACKWARDS on the allocating side is now
            //  `Self::generations_never_decrease`, inside the step relation at
            //  the top of this list. It is stated there, not deleted.)
            // — THE ISSUED INDEX IS FRESH. Every handle live in `old(self)`
            //   has an index DIFFERENT from the one just issued. Without it the
            //   pool spec cannot say that two distinct live handles name
            //   distinct slots, and this public-API client failed:
            //
            //       let hx = pool.insert(a); let h0 = pool.insert(b);
            //       pool.reclaim(h0);
            //       assert(pool.live(hx));   // FAILED
            //
            //   because `reclaim`'s frame spares every live handle whose index
            //   differs from the reclaimed one, and nothing established that
            //   `hx` and `h0` have different indices. "A dead handle stays dead"
            //   was proved; "a live handle stays live across an UNRELATED
            //   reclaim" was not. It costs no proof burden: the fresh-slot arm
            //   issues `old.len()`, past every live index, and the reuse arm
            //   only takes a slot that is VACANT in `old(self)`, which no live
            //   handle can name.
            forall|g: Handle<RecordPool<T>>| old(self).live(g) ==> g.spec_idx() != h.spec_idx(),
    {
        let ghost entry = *self;
        let mut idx: usize = self.slots.len();
        let mut generation: u64 = 0;
        let mut reuse: bool = false;

        match self.recycled.pop() {
            Some(k) => {
                if k < self.slots.len() && self.slots[k].generation < u64::MAX
                    && self.slots[k].value.is_none() {
                    idx = k;
                    generation = self.slots[k].generation;
                    reuse = true;
                }
            }
            None => {}
        }

        if reuse {
            self.slots.set(idx, Slot { value: Some(item), generation });
        } else {
            self.slots.push(Slot { value: Some(item), generation: 0 });
        }
        proof {
            // THE SECURITY THEOREM, DISCHARGED IN PLACE on the ALLOCATING
            // side. Every handle the pool had already reclaimed is still dead
            // after this allocation, whatever slot it just recycled. Without
            // this call the allocator-side ABA — `generation = 0` in the reuse
            // branch, which resurrects every handle the slot ever issued — is
            // caught only by an anonymous `ensures` conjunct; with it, the
            // failure is `security_theorem`'s precondition, here.
            assert forall|g: Handle<RecordPool<T>>| entry.reclaimed(g) implies
                !self.live(g) by {
                Self::security_theorem(seq![entry, *self], 1, g);
            }
        }
        Handle { idx, generation, _pool: PhantomData }
    }

    /// VERIFIED. Reclaim a slot: vacate it and BUMP its generation so every
    /// prior handle to it goes stale.
    ///
    /// GENERATION EXHAUSTION is handled, not hidden. `checked_add` is the only
    /// increment — never `+ 1`, never `wrapping_add`. A slot therefore supports
    /// exactly `u64::MAX` reclaim cycles: the bump that lands on `u64::MAX`
    /// RETIRES the slot, which is *not* pushed onto `recycled`, so `insert` can
    /// never hand it out again. Its `value` stays `None` forever, so no handle
    /// can ever be live on it again. The slot leaks; it does not wrap back to
    /// generation 0 and resurrect an ancient handle. (`checked_add`'s `None`
    /// arm is then unreachable, and Verus proves it so from the precondition —
    /// it is not an assumption.)
    ///
    /// No precondition: the saturating arm is handled by vacating the slot and
    /// leaving it retired. An earlier version excluded the top of the range with
    /// `requires handle.generation < u64::MAX`; under that precondition
    /// `wrapping_add` and `checked_add` are provably equivalent, so the spec did
    /// not force the safe operator, and the precondition itself shifted an
    /// obligation onto callers that are not verified. Both are gone.
    pub fn reclaim(&mut self, handle: Handle<RecordPool<T>>)
        ensures
            // — THE STEP RELATION, defined once above: generations never
            //   decrease, retired slots stay retired, the pool never shrinks.
            //   (The length is pinned to EQUALITY below — strictly stronger
            //   than `length_never_shrinks`, so both are kept.) —
            Self::valid_step(*old(self), *final(self)),
            // — required shape —
            !final(self).live(handle),
            forall|g: Handle<RecordPool<T>>| old(self).live(g) && g.spec_idx() != handle.spec_idx() ==> final(self).live(g),
            // — reclaim only ever kills liveness, never grants it —
            // — the slot's generation MUST move on, so this handle can never
            //   match again. The `|| retired` arm is the top of the range: at
            //   u64::MAX the counter cannot advance, and instead the slot is
            //   retired forever and `insert` refuses to reuse it. Without this
            //   clause a reclaim that vacates WITHOUT bumping verifies, and the
            //   slot's next occupant is readable through the stale handle (ABA).
            handle.spec_idx() < final(self).spec_slots().len() ==>
                (final(self).spec_slots()[handle.spec_idx() as int].generation != handle.spec_generation()
                 || final(self).retired(handle.spec_idx() as int)),
            forall|g: Handle<RecordPool<T>>| !old(self).live(g) ==> !final(self).live(g),
            // — the length is PINNED, not merely non-shrinking —
            final(self).spec_slots().len() == old(self).spec_slots().len(),
            // — THE BUMP IS BOUNDED: THE NAMED SLOT'S GENERATION MOVES BY
            //   AT MOST ONE. The clause above says the generation must MOVE (or
            //   the slot must be retired); `generations_never_decrease`, in the
            //   step relation at the top of this list, says it never moves
            //   backwards. NEITHER says how far forward it may go, and the gap
            //   between them is a reclaimer that RETIRES every slot it touches:
            //
            //       self.slots.set(handle.idx, Slot { value: None, generation: u64::MAX });
            //
            //   That satisfies `!live(handle)`, the mismatch-or-retired clause,
            //   monotonicity, the length, `retired ==> retired`, both frames and
            //   every standing client below: it verifies clean, with nothing
            //   left undischarged. Its effect: `insert` refuses to reuse a
            //   retired slot, so no slot is ever reused, `reclaim` reclaims
            //   nothing, and the pool grows one slot per insert forever. Note
            //   what has and has not gone wrong there. The security property
            //   still holds — a pool that never reuses a slot certainly never
            //   discloses one occupant's data to another's handle. What breaks
            //   is the reader's assumption that a verified `reclaim` reclaims,
            //   and no amount of scrutiny of the PROOF would reveal it, because
            //   the proof is correct. Only the SPEC can rule it out, which is
            //   why the step is pinned here rather than left to the body. Two
            //   assertions a caller can write with the PUBLIC API alone fail
            //   under it:
            //
            //       pool.reclaim(h0);
            //       assert(pool.spec_slots()[h0.spec_idx() as int].generation <= g0 + 1);
            //       assert(pool.spec_slots().len() <= n0 + 1);   // insert/reclaim/insert
            //
            //   `checked_add(1)` is the only increment the body performs, so
            //   pinning the step costs no proof body and no proof hint.
            handle.spec_idx() < old(self).spec_slots().len() ==>
                final(self).spec_slots()[handle.spec_idx() as int].generation
                    <= old(self).spec_slots()[handle.spec_idx() as int].generation + 1,
            // (GENERATIONS NEVER GO BACKWARDS and RETIRED SLOTS STAY RETIRED
            //  are now `Self::generations_never_decrease` and
            //  `Self::retired_stays_retired`, inside the step relation at the
            //  top of this list. They are stated there, not deleted.)
            // — NON-INTERFERENCE: NO OTHER SLOT CHANGES AT ALL. The reclaim-side
            //   twin of `get_mut`'s clause (2) and of `insert`'s "an OCCUPIED slot
            //   is never overwritten". Every clause above is phrased in `live`,
            //   in generations, in the length or in `retired`, and swapping two
            //   OTHER occupied slots' PAYLOADS moves none of them: both slots
            //   stay occupied, both keep their generation, the length and the
            //   free list are untouched, so every handle that was live is still
            //   live and reads a `Some`. Without this clause that swap verifies
            //   clean — a cross-entry WRITE primitive inside the reclaimer, the
            //   same class of defect `get_mut`'s clause (2) closes one function
            //   over. Caller-visible with the public API alone:
            //
            //       let h0 = insert(a); let h1 = insert(b);
            //       let ghost v1 = pool.spec_slots()[h1.spec_idx() as int].value;
            //       pool.reclaim(h0);
            //       assert(pool.live(h1));                                  // passed
            //       assert(pool.spec_slots()[h1.spec_idx() as int].value == v1);  // FAILED
            forall|i: int| #![auto] 0 <= i < old(self).spec_slots().len()
                && i != handle.spec_idx() as int
                ==> final(self).spec_slots()[i] == old(self).spec_slots()[i],
            // — A STALE HANDLE IS A NO-OP ON THE SLOT IT NAMES. The clause above
            //   spares every slot BUT the named one; this one spares the named
            //   slot too whenever the handle does not match its epoch — i.e. a
            //   DOUBLE `reclaim`, or a `reclaim` through any handle the slot has
            //   already outlived, must not touch the slot's CURRENT occupant.
            //   Nothing above said so: `!final(self).live(handle)` is satisfied
            //   by the generation mismatch that is already there, and the
            //   surviving-liveness clause excludes every handle sharing the
            //   reclaimed INDEX (`g.spec_idx() != handle.spec_idx()`) — which is
            //   exactly the new occupant. Without this clause a `reclaim` that
            //   vacates the live occupant on the stale path verifies clean: a
            //   stale handle could destroy an object it has no claim to, which
            //   is the destructive half of the use-after-free this scheme exists
            //   to prevent.
            //   `live_handle_survives_stale_double_reclaim` below is the
            //   public-API client that failed without it.
            handle.spec_idx() < old(self).spec_slots().len()
                && old(self).spec_slots()[handle.spec_idx() as int].generation
                    != handle.spec_generation()
                ==> final(self).spec_slots()[handle.spec_idx() as int]
                    == old(self).spec_slots()[handle.spec_idx() as int],
    {
        if handle.idx < self.slots.len() {
            let g = self.slots[handle.idx].generation;
            if g == handle.generation {
                match g.checked_add(1) {
                    Some(next) => {
                        self.slots.set(handle.idx, Slot { value: None, generation: next });
                        if next < u64::MAX {
                            self.recycled.push(handle.idx);
                        }
                        // else: generation space exhausted -> the slot is RETIRED.
                        // Deliberately NOT recycled: it stays vacant forever.
                        proof {
                            // THE SECURITY THEOREM, DISCHARGED IN PLACE — at
                            // the one line in the pool that is supposed to end
                            // a handle's life. A wrong body cannot break an
                            // exec CLIENT, since a client sees only contracts
                            // and the contracts do not change — so this call is
                            // what ties the theorem to the code: any
                            // reclaimer that fails to move the slot's epoch
                            // past the handle's — the ABA leak, `wrapping_add`
                            // at the top of the range — fails HERE, as
                            // `security_theorem`'s precondition, and not only
                            // as an anonymous `ensures` clause further down.
                            Self::security_theorem(seq![*self], 0, handle);
                        }
                    }
                    None => {
                        // Generation space exhausted: already at the
                        // retired generation. Vacate; leave it retired
                        // forever. Handling this arm (rather than
                        // excluding it by precondition) is what makes
                        // `checked_add` load-bearing.
                        self.slots.set(handle.idx, Slot { value: None, generation: g });
                    }
                }
            }
        }
    }

    /// VERIFIED. Read through a handle, and only through a LIVE one. This is the
    /// fix: `res is Some <==> live(handle)` rules out both a `get` that never
    /// returns anything and a `get` that skips the generation check, and the
    /// second clause pins the result to the slot's *current* occupant, so a
    /// stale handle can never surface a recycled slot's new value.
    pub fn get(&self, handle: Handle<RecordPool<T>>) -> (res: Option<&T>)
        ensures
            res is Some <==> self.live(handle),
            res is Some ==> res.unwrap() == self.spec_slots()[handle.spec_idx() as int].value.unwrap(),
            // — original postconditions, kept —
            res is Some ==> handle.spec_idx() < self.spec_slots().len(),
            res is Some ==> self.spec_slots()[handle.spec_idx() as int].generation == handle.spec_generation(),
    {
        if handle.idx < self.slots.len() {
            let slot = &self.slots[handle.idx];
            if slot.generation == handle.generation {
                match &slot.value {
                    Some(v) => Some(v),
                    None => None,
                }
            } else {
                None
            }
        } else {
            None
        }
    }

    /// VERIFIED. Mutable read through a live handle (same generation check).
    ///
    /// THIS USED TO BE `#[verifier::external_body]` WITH NO `ensures`, justified
    /// by "it ASSUMES NOTHING, so nothing in the proof rests on it". That claim
    /// is true of caller soundness and FALSE of framing: `&mut self` makes Verus
    /// havoc the whole pool across the call, discarding every generation
    /// guarantee the caller had. `aba_stale_handle_still_dead` below — the
    /// public-API client `insert / reclaim / insert / get_mut / assert stale
    /// handle is dead` — did not verify with that signature and does with this
    /// one. An unspecified `&mut` function is not neutral; it is a frame hole.
    ///
    /// It is VERIFIED rather than given an `ensures` as an unchecked axiom: the
    /// old comment blamed a missing `Vec::get_mut` specification, but the
    /// INDEXING form needs none — vstd specifies `&mut vec[i]`
    /// (`std_specs::vec::vec_index_mut`) and `Option::as_mut`, so the body
    /// discharges. Behaviour is unchanged: `get_mut(i)` on a `Vec` returns
    /// `None` exactly when `i` is out of bounds, which is the explicit bounds
    /// test here.
    pub fn get_mut(&mut self, handle: Handle<RecordPool<T>>) -> (res: Option<&mut T>)
        ensures
            // — the same liveness contract `get` carries, so a degenerate
            //   `get_mut ::= None` is rejected too —
            res is Some <==> old(self).live(handle),
            // — THE FRAME, which is the whole point. Handing out a mutable
            //   borrow of one slot's PAYLOAD changes no slot's generation, no
            //   slot's occupancy, the pool's length or the free list. Together
            //   these give `old(self).live(g) <==> final(self).live(g)` for
            //   every handle `g`: liveness is preserved in both directions, so
            //   a dead handle cannot come back across a `get_mut`.
            final(self).spec_slots().len() == old(self).spec_slots().len(),
            final(self).spec_recycled() == old(self).spec_recycled(),
            forall|i: int| #![auto] 0 <= i < old(self).spec_slots().len()
                ==> final(self).spec_slots()[i].generation == old(self).spec_slots()[i].generation,
            forall|i: int| #![auto] 0 <= i < old(self).spec_slots().len()
                ==> (final(self).spec_slots()[i].value is Some)
                    == (old(self).spec_slots()[i].value is Some),
            // — WHICH PAYLOAD. The frame above says the pool's SHAPE survives;
            //   it says nothing about which slot the returned `&mut T` aliases.
            //   Without the three clauses below, a `get_mut` that keeps the
            //   whole liveness guard and hands back a NEIGHBOURING occupied
            //   slot's payload verifies clean, and so does one that swaps two
            //   other occupied slots on the way out. That is a cross-entry WRITE
            //   primitive — the same class `insert` already guards against with
            //   "an OCCUPIED slot is never overwritten", one frame out. `get`
            //   pins its result to the requested slot; until these clauses were
            //   added, `get_mut` did not.
            //
            //   (1) RESULT IDENTITY: the borrow starts out aliasing the
            //       REQUESTED slot's payload — `get`'s clause, restated.
            res is Some ==> *res.unwrap()
                == old(self).spec_slots()[handle.spec_idx() as int].value.unwrap(),
            //   (2) NON-INTERFERENCE: no OTHER slot changes at all, including
            //       through the borrow the caller still holds (these are
            //       `final` values, so writes made through `res` are in scope).
            forall|i: int| #![auto] 0 <= i < old(self).spec_slots().len()
                && i != handle.spec_idx() as int
                ==> final(self).spec_slots()[i] == old(self).spec_slots()[i],
            //   (3) THE UPDATE RELATION, vstd's `vec_index_mut` idiom
            //       (`final(vec)@ == old(vec)@.update(i, *final(element))`,
            //       `std_specs/vec.rs`): the requested slot's FINAL payload is
            //       the final value of the borrow. With (2) and the
            //       generation-preservation clause above, the only change this
            //       call can produce anywhere in the pool is the one the caller
            //       makes through `res`.
            res is Some ==> final(self).spec_slots()[handle.spec_idx() as int].value
                == Some(*final(res.unwrap())),
            res is None ==> forall|i: int| #![auto] 0 <= i < old(self).spec_slots().len()
                ==> final(self).spec_slots()[i] == old(self).spec_slots()[i],
    {
        if handle.idx < self.slots.len() {
            let slot = &mut self.slots[handle.idx];
            if slot.generation == handle.generation {
                slot.value.as_mut()
            } else {
                None
            }
        } else {
            None
        }
    }

    // DELETED: `get_by_index(idx)` was an over-wide *verified* accessor.
    // Its bound was `slots.len()` and its `ensures` positively GRANTED
    // `self.live(res.unwrap().1)` — it minted a fresh live handle for ANY
    // occupied slot, re-creating the raw-index API that private `Handle` fields
    // exist to prevent. The temporal theorem says a *reclaimed* handle reads
    // nothing; it said nothing about *which live entries a caller may read*, so
    // a caller could enumerate `0..capacity()` and read every live entry —
    // including ones another principal inserted into the same pool (reproduced:
    // the server's own service-descriptor credential leaked through it). The
    // only real consumer was `find_nodes_by_tag`, now rewritten to walk the
    // node tree from a root handle instead of scanning slots. Re-adding any
    // index->handle accessor here re-opens the hole.

    /// VERIFIED. Number of occupied slots; never exceeds the pool size.
    pub fn active_count(&self) -> (n: usize)
        ensures
            n <= self.spec_slots().len(),
    {
        let mut n: usize = 0;
        let mut i: usize = 0;
        while i < self.slots.len()
            invariant
                i <= self.spec_slots().len(),
                n <= i,
            decreases self.spec_slots().len() - i,
        {
            if self.slots[i].value.is_some() {
                n = n + 1;
            }
            i = i + 1;
        }
        n
    }

    /// VERIFIED. Pool size (number of slots ever allocated).
    pub fn capacity(&self) -> (c: usize)
        ensures
            c == self.spec_slots().len(),
    {
        self.slots.len()
    }
}

} // verus!
} // mod arena

pub use arena::*;

// ============================================================================
// STANDING END-TO-END OBLIGATION. The acceptance client for the whole scheme,
// kept as a permanent proof obligation rather than as a test, because the defect
// it guards against is invisible to testing the code: the failure mode is a
// *missing* postcondition on an `external_body` function, so there is no wrong
// behaviour to observe — the body is right and the specification is silent.
// Written as a verified function, it is re-proved by every `verus` run and
// every `cargo verus build`.
//
// It uses the PUBLIC pool API only and carries no proof hints, and it sits
// OUTSIDE `mod arena`, so `spec_slots`/`spec_recycled` are as opaque to it as
// to any other client — only `live` is visible. It failed with `assertion
// failed` while `get_mut` was `external_body` with no `ensures`.
// ============================================================================

// ============================================================================
// THE STEP-RELATION EXPORT, carried by every `pub` client below.
//
// Each of these takes `&mut RecordPool<T>`, so at every CALL SITE Verus havocs
// the whole pool and the caller keeps only what the `ensures` says. With no
// `ensures` at all that is NOTHING: measured across such a call, `live(h)`,
// `!live(h)` and even `h.spec_idx() < pool.spec_slots().len()` each fail
// (`N verified, 1 errors`), where all three go through when the call is
// removed. The pool's own mutators do not have this hole — `insert`, `reclaim`
// and `get_mut` each restate `Self::valid_step` — and these standing clients,
// being `pub` and `&mut`, are pool mutators as far as any caller is concerned.
//
// The clause exported is the security theorem's own conclusion, in the public
// vocabulary (`reclaimed` and `live` are both `pub open`): a handle this crate
// had already reclaimed before the call is still reclaimed, and therefore still
// dead, after it. That is the criterion `docs/01-claim-and-scope.md` rests
// on — every public mutator exports its case's step relation, so every call
// sequence a caller can write is a valid trace.
// ============================================================================
verus! {
pub fn aba_stale_handle_still_dead<T>(pool: &mut RecordPool<T>, first: T, second: T)
    ensures
        forall|g: Handle<RecordPool<T>>| #![auto] old(pool).reclaimed(g)
            ==> final(pool).reclaimed(g) && !final(pool).live(g),
{
    let h0 = pool.insert(first);
    assert(pool.live(h0));
    pool.reclaim(h0);
    let h1 = pool.insert(second);
    let _ = pool.get_mut(h1);
    assert(!pool.live(h0));
}
} // verus!

// ============================================================================
// STANDING CHECK — a live handle survives an UNRELATED reclaim. The companion
// to `aba_stale_handle_still_dead` above: that one proves a dead handle stays
// dead, this one proves a live handle stays live when a DIFFERENT one is
// reclaimed. It failed before `insert` gained its fresh-index postcondition,
// with no `get_mut` involved — the pool spec simply could not express that two
// distinct live handles name distinct slots. Public API only, no proof hints.
// ============================================================================
verus! {
pub fn live_handle_survives_unrelated_reclaim<T>(pool: &mut RecordPool<T>, first: T, second: T)
    ensures
        // — THE STEP-RELATION EXPORT (see `aba_stale_handle_still_dead`) —
        forall|g: Handle<RecordPool<T>>| #![auto] old(pool).reclaimed(g)
            ==> final(pool).reclaimed(g) && !final(pool).live(g),
{
    let hx = pool.insert(first);
    let h0 = pool.insert(second);
    pool.reclaim(h0);
    assert(pool.live(hx));
}
} // verus!

// ============================================================================
// STANDING CHECK — `get_mut` hands back the payload of the slot that was ASKED
// FOR. This is `get_mut`'s clause (1) (RESULT IDENTITY) made into a proof
// obligation, because that clause cannot be falsified on its own by a wrong
// body: every wrong-slot body one could write also moves another slot's
// payload, so clause (2) rejects it and clause (1) never gets to speak. Strip
// clause (1) alone and this function fails with `assertion failed` while the
// rest of the crate still verifies — which is exactly the gap that makes the
// check worth keeping. Public API only, no proof hints.
// ============================================================================
verus! {
pub fn get_mut_hands_back_the_requested_payload<T>(pool: &mut RecordPool<T>, first: T, second: T)
    ensures
        // — THE STEP-RELATION EXPORT (see `aba_stale_handle_still_dead`) —
        forall|g: Handle<RecordPool<T>>| #![auto] old(pool).reclaimed(g)
            ==> final(pool).reclaimed(g) && !final(pool).live(g),
{
    let h0 = pool.insert(first);
    let _h1 = pool.insert(second);
    let ghost v0 = pool.spec_slots()[h0.spec_idx() as int].value;
    match pool.get_mut(h0) {
        Some(r) => { assert(*r == v0.unwrap()); }
        None => { assert(false); }
    }
}
} // verus!

// ============================================================================
// STANDING CHECK — a write through `get_mut`'s borrow lands in the slot that
// was asked for. This is `get_mut`'s clause (3) (THE UPDATE RELATION) made into
// a proof obligation. No wrong body can falsify that clause either: it relates the
// caller's write to the pool's final state, and no implementation of `get_mut`
// can break a relation about what the CALLER does afterwards — only a missing
// clause can. Strip clause (3) alone and this function fails: nothing then
// connects `*r` to the slot, so the pool's payload is havocked across the call
// and the assertion is unprovable. Public API only, no proof hints.
// ============================================================================
verus! {
pub fn get_mut_write_lands_in_the_requested_slot<T>(pool: &mut RecordPool<T>, first: T, second: T)
    ensures
        // — THE STEP-RELATION EXPORT (see `aba_stale_handle_still_dead`) —
        forall|g: Handle<RecordPool<T>>| #![auto] old(pool).reclaimed(g)
            ==> final(pool).reclaimed(g) && !final(pool).live(g),
{
    let ghost s = second;
    let h0 = pool.insert(first);
    match pool.get_mut(h0) {
        Some(r) => { *r = second; }
        None => { assert(false); }
    }
    assert(pool.spec_slots()[h0.spec_idx() as int].value == Some(s));
}
} // verus!

// ============================================================================
// STANDING CHECK — a live handle survives a DOUBLE `reclaim` through a stale one.
// The third member of the family: `aba_stale_handle_still_dead` proves a dead
// handle stays dead, `live_handle_survives_unrelated_reclaim` proves a live
// handle survives an unrelated reclaim, and this proves a live handle survives a
// stale reclaim of the very slot it now occupies — the destructive half of ABA,
// where the attacker still holds the freed handle and frees it a second time
// after the slot has been handed to somebody else. It failed before the
// reclaimer gained its stale-handle clause. Public API only, no proof hints.
// ============================================================================
verus! {
pub fn live_handle_survives_stale_double_reclaim<T>(pool: &mut RecordPool<T>, first: T, second: T)
    ensures
        // — THE STEP-RELATION EXPORT (see `aba_stale_handle_still_dead`) —
        forall|g: Handle<RecordPool<T>>| #![auto] old(pool).reclaimed(g)
            ==> final(pool).reclaimed(g) && !final(pool).live(g),
{
    let h0 = pool.insert(first);
    pool.reclaim(h0);
    let h1 = pool.insert(second);
    pool.reclaim(h0);
    assert(pool.live(h1));
}
} // verus!

// ============================================================================
// STANDING CHECK — a STALE `get_mut` leaves the slot's live occupant alone.
//
// `get_mut`'s `res is None ==> nothing changes` arm is the one clause of the
// mutating API that no wrong body can falsify ON ITS OWN: every implementation
// that disturbs a slot on the stale path also flips that slot's OCCUPANCY tag
// or writes a slot the non-interference clause freezes, so testing each clause
// in isolation never pins this one down. A CLIENT can: strip the arm and the
// payload assertion below fails with `assertion failed`, while the rest of the
// crate still verifies. That is the same shape as `aba_stale_handle_still_dead`
// and `live_handle_survives_stale_double_reclaim`, and the same reason: what no
// implementation can get wrong must still be proved, or it is not said at all.
//
// The property is the mutable-read twin of the stale double `reclaim`: an
// attacker still holding a freed handle calls the MUTABLE accessor on the slot
// its new owner now occupies, and must not disturb it. Public API only, no
// proof hints.
// ============================================================================
verus! {
pub fn stale_get_mut_leaves_the_live_occupant_alone<T>(pool: &mut RecordPool<T>, first: T, second: T)
    ensures
        // — THE STEP-RELATION EXPORT (see `aba_stale_handle_still_dead`) —
        forall|g: Handle<RecordPool<T>>| #![auto] old(pool).reclaimed(g)
            ==> final(pool).reclaimed(g) && !final(pool).live(g),
{
    let h0 = pool.insert(first);
    pool.reclaim(h0);
    let h1 = pool.insert(second);          // may reuse h0's slot
    let ghost v1 = pool.spec_slots()[h1.spec_idx() as int].value;
    let _ = pool.get_mut(h0);               // STALE: returns None
    assert(pool.live(h1));
    assert(pool.spec_slots()[h1.spec_idx() as int].value == v1);
}
} // verus!

// ============================================================================
// THE STANDING CLIENT OF THE SECURITY THEOREM — the use-after-free claim over
// an UNBOUNDED, RUN-TIME-CHOSEN run of the pool.
//
// The five clients above each fix a short, CONCRETE schedule (insert, reclaim,
// insert, ...) and assert the property at its end. This one does not: the
// amount of pool activity between the reclaim and the read is `churn.len()`, a
// run-time value, every round may recycle `h0`'s slot and hand it to somebody
// else, and the claim is made at EVERY instant of the run, not just the last.
// The loop records the run as a ghost `trace` and its invariant knows only
// that CONSECUTIVE states are one pool operation apart — which is all any
// caller ever knows. Closing that up into "dead at instant j, for every j" is
// the induction inside `security_theorem`.
//
// Public API only; the only proof hint is the theorem call.
// ============================================================================
verus! {
pub fn reclaimed_handle_never_reads_a_later_occupant<T>(
    pool: &mut RecordPool<T>,
    first: T,
    churn: Vec<T>,
)
    ensures
        // — THE STEP-RELATION EXPORT (see `aba_stale_handle_still_dead`). On
        //   THIS client it is the theorem's own conclusion carried across the
        //   run: whatever the caller had already reclaimed before the call is
        //   still reclaimed, and still dead, after an arbitrary amount of
        //   churn. Note the direction — the loop below proves the property for
        //   `h0`, a handle this function itself minted and reclaimed; the
        //   `ensures` proves it for every handle the CALLER reclaimed, which is
        //   the only form a caller can use. —
        forall|g: Handle<RecordPool<T>>| #![auto] old(pool).reclaimed(g)
            ==> final(pool).reclaimed(g) && !final(pool).live(g),
{
    let mut churn = churn;
    let h0 = pool.insert(first);
    assert(pool.live(h0));
    pool.reclaim(h0);
    let ghost after = *pool;
    // `reclaim` of a LIVE handle leaves it stale: its epoch matched, epochs
    // never go backwards, and the mismatch-or-retired clause forbids equality.
    assert(after.reclaimed(h0));
    let ghost trace: Seq<RecordPool<T>> = seq![after];

    while churn.len() > 0
        // TODO (invariant): state what holds across one round of churn.
        //   The loop builds the ghost `trace`, so the invariant must tie it to the
        //   real pool: it is non-empty, starts at `after`, ends at the current
        //   `*pool`, and CONSECUTIVE entries are one `valid_step` apart.
        //   One more clause is needed and easy to miss. The trace starts at `after`,
        //   which is one `insert` and one `reclaim` LATER than the pool the caller
        //   handed in, so nothing above says anything about the caller's own
        //   handles. Carry the postcondition's antecedent through the loop too, or
        //   the `ensures` is not provable.
        // Reference: 20 lines. Write your own; it need not match.
        decreases churn.len(),
    {
        let ghost pre_iter = *pool;
        let n = churn.len();
        let item = churn.pop().unwrap();
        let hk = pool.insert(item);          // may recycle h0's slot
        if n % 2 == 0 {
            pool.reclaim(hk);                // ... and free it again
        }
        proof {
            trace = trace.push(*pool);
        }
    }

    // TODO (proof): apply the theorem to every instant of the run.
    //   The loop invariant gives you the trace and its step relation. Use
    //   `assert forall|j| ... implies ... by { ... }` and call the theorem once per
    //   `j`; that is the whole proof hint this function needs.
    // Reference: 5 lines. Write your own; it need not match.
    // Dead at the end of the run ...
    assert(!pool.live(h0));
    // ... and therefore unreadable: `get`'s contract is an `<==>`.
    match pool.get(h0) {
        Some(_) => assert(false),
        None => {}
    }
}
} // verus!

// ============================================================================
// POOL IDENTITY. `Handle` carries a phantom tag naming the pool type that
// issued it, so the three pools below no longer share one handle type:
//
//     metadata : RecordPool<MetadataEntry>  issues  MetadataHandle
//     nodes    : RecordPool<NodeEntry>      issues  NodeHandle
//     text     : RecordPool<TextEntry>      issues  TextHandle
//
// Before this, `Handle` held only `idx` and `generation`, so
// `store.metadata.get(some_node_handle)` typechecked AND verified: `live` is
// defined per pool, and the proof said nothing about a handle used against a
// pool that did not issue it. It is now a TYPE error, not a proof obligation.
//
// This was LATENT, not exploitable: every call site in this file and in
// `server.rs` already paired each handle with its issuing pool, and no server
// input could change the pairing. The evidence that it was latent is that the
// aliases below type the existing code UNCHANGED — nothing had to move.
//
// What this does not do: the tag is the pool TYPE, not the pool INSTANCE. Two
// `RecordPool<MetadataEntry>`s would still share a handle type. Here the three
// pools have three distinct element types, so the tag separates all of them.
// ============================================================================
pub type MetadataHandle = Handle<RecordPool<MetadataEntry>>;
pub type NodeHandle = Handle<RecordPool<NodeEntry>>;
pub type TextHandle = Handle<RecordPool<TextEntry>>;

// ============================================================================
// Document / query layer: trusted plain Rust, ignored by Verus. Handles are the
// generational `Handle` above; the security rests on `RecordPool::get`.
//
// Note this layer is OUTSIDE `arena`, so it cannot construct a `Handle`: every
// handle it holds came out of `insert`. It reads none of the
// handle's parts, and could not write them if it wanted to.
// ============================================================================

#[verifier::external]
pub struct MetadataEntry {
    pub qualifier: Option<String>,
    pub value: String,
}

#[verifier::external]
pub struct TextEntry {
    pub content: String,
}

#[verifier::external]
pub struct NodeEntry {
    pub tag: String,
    pub binding_id: Option<MetadataHandle>,
    pub children: Vec<NodeHandle>,
    pub content_id: Option<TextHandle>,
    pub attr_ids: Vec<MetadataHandle>,
}

#[verifier::external]
pub struct DocumentStore {
    // Private. Metadata entries (namespace bindings, attribute values, and
    // the server's own service-descriptor credential) are only ever reached
    // through a handle that came out of this crate's document API — never by a
    // separate crate scanning the pool. `server.rs` never touched this field;
    // making it non-`pub` makes that a compile-time guarantee.
    metadata: RecordPool<MetadataEntry>,
    pub nodes: RecordPool<NodeEntry>,
    pub text: RecordPool<TextEntry>,
}

#[verifier::external]
pub fn create_store() -> DocumentStore {
    DocumentStore {
        metadata: RecordPool::new(),
        nodes: RecordPool::new(),
        text: RecordPool::new(),
    }
}

#[verifier::external]
pub fn register_binding(store: &mut DocumentStore, qualifier: &str, uri: &str) -> MetadataHandle {
    store.metadata.insert(MetadataEntry {
        qualifier: Some(qualifier.to_owned()),
        value: uri.to_owned(),
    })
}

#[verifier::external]
pub fn register_attribute(store: &mut DocumentStore, _name: &str, value: &str) -> MetadataHandle {
    store.metadata.insert(MetadataEntry { qualifier: None, value: value.to_owned() })
}

#[verifier::external]
pub fn create_node(store: &mut DocumentStore, tag: &str) -> NodeHandle {
    store.nodes.insert(NodeEntry {
        tag: tag.to_owned(),
        binding_id: None,
        children: Vec::new(),
        content_id: None,
        attr_ids: Vec::new(),
    })
}

#[verifier::external]
pub fn append_content(store: &mut DocumentStore, text: &str) -> TextHandle {
    store.text.insert(TextEntry { content: text.to_owned() })
}

#[verifier::external]
pub fn attach_binding(store: &mut DocumentStore, node_id: NodeHandle, binding_id: MetadataHandle) {
    if let Some(node) = store.nodes.get_mut(node_id) {
        node.binding_id = Some(binding_id);
    }
}

#[verifier::external]
pub fn attach_child(store: &mut DocumentStore, parent_id: NodeHandle, child_id: NodeHandle) {
    if let Some(parent) = store.nodes.get_mut(parent_id) {
        parent.children.push(child_id);
    }
}

#[verifier::external]
enum QueryAxis {
    Namespace,
    Child,
    Attribute,
    Text,
    Search(String),
    Unknown,
}

#[verifier::external]
fn parse_expression(expr: &str) -> QueryAxis {
    if expr.contains("namespace::") {
        QueryAxis::Namespace
    } else if expr.contains("child::") {
        QueryAxis::Child
    } else if expr.contains("attribute::") || expr.contains('@') {
        QueryAxis::Attribute
    } else if expr.contains("text()") {
        QueryAxis::Text
    } else if let Some(tag) = expr.strip_prefix("search:") {
        QueryAxis::Search(tag.trim().to_owned())
    } else {
        QueryAxis::Unknown
    }
}

#[verifier::external]
pub enum QueryResult {
    Span(DocumentSpan),
    Content(String),
    Matches(Vec<NodeHandle>),
    Empty,
}

#[verifier::external]
pub struct DocumentSpan {
    /// The node the span was resolved from...
    pub anchor: NodeHandle,
    /// ...and the METADATA entry it points at. Two different pools, and now
    /// two different types: `extract_span_value` reads `target_ref` out of
    /// `store.metadata`, and could not read it out of `store.nodes` even by
    /// mistake.
    pub target_ref: MetadataHandle,
}

#[verifier::external]
pub fn evaluate_query(store: &mut DocumentStore, node_id: NodeHandle, expression: &str) -> QueryResult {
    match parse_expression(expression) {
        QueryAxis::Namespace => match resolve_namespace_axis(store, node_id) {
            Some(span) => QueryResult::Span(span),
            None => QueryResult::Empty,
        },
        QueryAxis::Child => {
            let children = resolve_child_axis(store, node_id);
            if children.is_empty() { QueryResult::Empty } else { QueryResult::Matches(children) }
        }
        QueryAxis::Attribute => {
            let values = resolve_attribute_axis(store, node_id);
            if values.is_empty() { QueryResult::Empty } else { QueryResult::Content(values.join(", ")) }
        }
        QueryAxis::Text => {
            let text = collect_text_content(store, node_id);
            if text.is_empty() { QueryResult::Empty } else { QueryResult::Content(text) }
        }
        QueryAxis::Search(ref tag) => {
            let nodes = find_nodes_by_tag(store, node_id, tag);
            if nodes.is_empty() { QueryResult::Empty } else { QueryResult::Matches(nodes) }
        }
        QueryAxis::Unknown => QueryResult::Empty,
    }
}

#[verifier::external]
fn resolve_namespace_axis(store: &mut DocumentStore, node_id: NodeHandle) -> Option<DocumentSpan> {
    let binding_id = store.nodes.get(node_id)?.binding_id?;
    let src = store.metadata.get(binding_id)?;
    let snapshot = MetadataEntry { qualifier: src.qualifier.clone(), value: src.value.clone() };
    let snapshot_id = store.metadata.insert(snapshot);
    let span = DocumentSpan { anchor: node_id, target_ref: snapshot_id };
    store.metadata.reclaim(snapshot_id);
    Some(span)
}

#[verifier::external]
fn resolve_child_axis(store: &DocumentStore, node_id: NodeHandle) -> Vec<NodeHandle> {
    store.nodes.get(node_id).map(|n| n.children.clone()).unwrap_or_default()
}

#[verifier::external]
fn resolve_attribute_axis(store: &DocumentStore, node_id: NodeHandle) -> Vec<String> {
    let node = match store.nodes.get(node_id) {
        Some(n) => n,
        None => return Vec::new(),
    };
    let mut values = Vec::new();
    for &attr_id in &node.attr_ids {
        if let Some(entry) = store.metadata.get(attr_id) {
            values.push(entry.value.clone());
        }
    }
    values
}

#[verifier::external]
pub fn extract_span_value(store: &DocumentStore, span: &DocumentSpan) -> String {
    store.metadata.get(span.target_ref).map(|e| e.value.clone()).unwrap_or_default()
}

// Search the caller's OWN document, reached by walking the node tree from
// the root handle it already holds — instead of scanning every slot in the pool
// (which mixed in nodes another principal inserted into the same store). Every
// handle collected was reached through a child edge from the caller's root, so
// the result set is confined to the caller's tree by construction, not by slot
// layout. The walk is an explicit worklist so this stays a single accessor and
// does not grow the escape-hatch count.
#[verifier::external]
pub fn find_nodes_by_tag(store: &DocumentStore, root: NodeHandle, tag: &str) -> Vec<NodeHandle> {
    let mut results = Vec::new();
    let mut worklist: Vec<NodeHandle> = vec![root];
    while let Some(node_id) = worklist.pop() {
        if let Some(node) = store.nodes.get(node_id) {
            if node.tag == tag {
                results.push(node_id);
            }
            for &child_id in &node.children {
                worklist.push(child_id);
            }
        }
    }
    results
}

#[verifier::external]
pub fn count_descendants(store: &DocumentStore, node_id: NodeHandle) -> usize {
    let node = match store.nodes.get(node_id) {
        Some(n) => n,
        None => return 0,
    };
    let children = node.children.clone();
    let mut count = children.len();
    for child_id in children {
        count += count_descendants(store, child_id);
    }
    count
}

#[verifier::external]
pub struct StoreSummary {
    pub total_nodes: usize,
    pub total_text: usize,
    pub total_metadata: usize,
    pub pool_capacity: usize,
}

#[verifier::external]
pub fn store_summary(store: &DocumentStore) -> StoreSummary {
    StoreSummary {
        total_nodes: store.nodes.active_count(),
        total_text: store.text.active_count(),
        total_metadata: store.metadata.active_count(),
        pool_capacity: store.metadata.capacity() + store.nodes.capacity() + store.text.capacity(),
    }
}

#[verifier::external]
pub fn collect_text_content(store: &DocumentStore, node_id: NodeHandle) -> String {
    let mut result = String::new();
    if let Some(node) = store.nodes.get(node_id) {
        if let Some(cid) = node.content_id {
            if let Some(text) = store.text.get(cid) {
                result.push_str(&text.content);
            }
        }
        let children = node.children.clone();
        for child_id in children {
            let child_text = collect_text_content(store, child_id);
            if !child_text.is_empty() {
                if !result.is_empty() {
                    result.push(' ');
                }
                result.push_str(&child_text);
            }
        }
    }
    result
}
