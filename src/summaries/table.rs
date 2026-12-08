// SPDX-FileCopyrightText: 2026 Ledger https://www.ledger.com - INSTITUT MINES TELECOM
//
// SPDX-License-Identifier: Apache-2.0

//! Summary table: maps function names to their modelled effects.
//!
//! Each entry describes what a Go runtime helper does in terms the concolic
//! engine can replay without executing the actual pcode body.

use std::collections::HashMap;

use once_cell::sync::Lazy;

/// The observable effect of a summarised function. The executor applies this
/// instead of stepping through the function's pcode body.
#[derive(Debug, Clone)]
pub enum SummaryEffect {
    /// Allocates `size` bytes of zeroed memory and returns the pointer in RAX.
    /// Models: `runtime.mallocgc(size uintptr, typ *_type, needzero bool) unsafe.Pointer`
    ///
    /// The engine allocates from a synthetic heap region, zeros the bytes, and
    /// writes the pointer to RAX. The symbolic size argument (if any) is
    /// concretised to its current model value for the allocation.
    Alloc,

    /// Allocates a byte slice `[]byte` of the given length and returns the
    /// slice header (ptr, len, cap) in (RAX, RBX, RCX).
    /// Models: `runtime.rawbyteslice(size int) []byte`
    AllocSlice,

    /// Allocates a Go slice backing array of `cap * et.Size_` zeroed bytes and
    /// returns the pointer in RAX without clobbering RBX/RCX/RDI.
    /// Models: `runtime.makeslice(et *_type, len, cap int) unsafe.Pointer`
    ///
    /// Go ABI:
    ///   Input:  RAX=et (*abi.Type), RBX=len, RCX=cap
    ///   Output: RAX=ptr
    MakeSlice,

    /// Grows a Go slice backing array and preserves its existing elements
    /// (both concrete and symbolic bytes).
    /// Models: `runtime.growslice(oldPtr unsafe.Pointer, newLen, oldCap, num int, et *_type) slice`
    ///
    /// Go 1.20+ ABI:
    ///   Input:  RAX=oldPtr, RBX=newLen, RCX=oldCap, RDI=num, RSI=et (*abi.Type)
    ///   Output: RAX=newPtr, RBX=newLen, RCX=newCap
    GrowSlice,

    /// Searches a byte buffer for a single byte, avoiding AVX2 `VPCMPEQB` in
    /// Go's `indexbytebody` assembly routine.
    /// Models: `indexbytebody` (called by `internal/bytealg.IndexByte*.abi0`)
    ///
    /// Go asm ABI:
    ///   Input:  RSI=ptr, RBX=len, AL=needle, R8=&ret (*int64)
    ///   Output: *R8 = index (or -1 if not found), RAX = same
    IndexByteBody,

    /// Converts a Go string to a `[]byte` by allocating a new buffer and
    /// copying the source string bytes (including symbolic values) into it.
    /// Models: `runtime.stringtoslicebyte(buf *[tmpBuf]byte, s string) []byte`
    ///
    /// Go ABI: RAX=buf (ignored), BX=string.ptr, CX=string.len
    /// Returns: AX=data_ptr, BX=len, CX=cap
    StringToSliceByte,

    /// Creates a channel and returns the `*hchan` pointer in RAX.
    /// Models: `runtime.makechan(t *chantype, size int) *hchan`
    ///
    /// The returned pointer is a fresh concrete address backed by a zeroed
    /// `hchan` struct (112 bytes on amd64 in Go 1.25+, zeroed as 128). The
    /// `closed` and `bubble` fields are zero, which is the initial state the
    /// channel-invariant plugin tracks and keeps the synctest checks off.
    MakeChan,

    /// Non-blocking channel receive: returns `(selected, received) =
    /// (true, true)` in (AL, BL) and leaves the channel and the element slot
    /// untouched.
    /// Models: `runtime.chanrecv1(c, elem)`, `runtime.chanrecv2(c, elem) bool`,
    /// `runtime.chanrecv(c, ep, block) (bool, bool)`.
    ///
    /// Under the goroutine scheduler every sender already ran to completion
    /// at its `go` statement, so a receive has nothing left to wait for (the
    /// same model as the `WaitGroup.Wait` no-op). `chansend` is a no-op, so
    /// the real `chanrecv` body would find an empty queue and park the
    /// receiver in `gopark` forever. The received value is not modelled.
    ChanRecv,

    /// A pure helper that returns a rounded-up value. The summary computes
    /// the concrete result and writes it to RAX.
    /// Models: `runtime.roundupsize(size uintptr, noscan bool) uintptr`
    RoundUpSize,

    /// Models `runtime.newobject(typ *_type) unsafe.Pointer`.
    /// Reads the size from the `_type` struct at `typ + 0` (8 bytes on amd64),
    /// allocates that many zeroed bytes, returns the pointer in RAX.
    NewObject,

    /// No-op: the function's observable behaviour for concolic purposes is
    /// "does nothing interesting, returns to caller". Used for GC barriers,
    /// write barriers, memory-fence helpers, etc. that don't affect the
    /// data flow the engine tracks.
    Nop,

    /// Returns zero in RAX and returns to caller. Used for comparison /
    /// equality functions (ifaceeq, efaceeq, etc.) where we need a
    /// deterministic concrete result without tracing the function body.
    ReturnZero,

    /// Spawns a Go goroutine as a first-class schedulable context and
    /// switches into it, so its body actually executes under the concurrency
    /// plugins.
    /// Models: `runtime.newproc(fn *funcval)` (fn in RAX per Go's internal
    /// register ABI).
    ///
    /// Unlike every other variant, this effect needs engine-level state (the
    /// thread manager, memory allocator, and event bus) that [`apply`] does
    /// not have, so the executor intercepts it directly — see
    /// `ConcolicExecutor::spawn_goroutine_and_switch`. The entry stays in the
    /// table only so the normal "is this call summarised?" lookup routes
    /// `runtime.newproc` to the goroutine hook instead of stepping its
    /// (already-stubbed) body. Active only under the round-robin
    /// (`--thread-scheduling all-threads`) policy; otherwise the hook falls
    /// back to a plain caller-return, matching the historical stub.
    SpawnGoroutine,
}

/// One summary entry: the function name and what the engine does instead.
#[derive(Debug, Clone)]
pub struct FunctionSummary {
    pub name: &'static str,
    pub effect: SummaryEffect,
}

/// The summary table: a map from function name to its summary. The executor
/// looks up each call target's resolved symbol here before entering pcode.
pub struct SummaryTable {
    entries: HashMap<&'static str, SummaryEffect>,
    enabled: bool,
}

/// Static `Alloc` effect returned by the version-robust `runtime.mallocgc*`
/// prefix fallback in [`SummaryTable::lookup`].
static ALLOC_EFFECT: SummaryEffect = SummaryEffect::Alloc;

impl SummaryTable {
    pub fn new() -> Self {
        let disabled = std::env::var("ZORYA_DISABLE_SUMMARIES")
            .is_ok_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));

        let mut entries = HashMap::new();
        for s in RUNTIME_SUMMARIES.iter() {
            entries.insert(s.name, s.effect.clone());
        }
        Self {
            entries,
            enabled: !disabled,
        }
    }

    /// Look up whether a function has a summary. Returns `None` if the
    /// function should be executed normally.
    pub fn lookup(&self, name: &str) -> Option<&SummaryEffect> {
        if !self.enabled {
            return None;
        }
        if let Some(effect) = self.entries.get(name) {
            return Some(effect);
        }
        // Version-robust fallback for Go's size-classed allocator
        // specializations. Recent Go releases (1.26+) split the small-object
        // allocator into per-size-class functions such as
        // `runtime.mallocgcSmallScanNoHeaderSC1`, `...SC4`,
        // `runtime.mallocgcSmallNoscanSCn`, etc. These names drift across Go
        // versions and cannot be exhaustively enumerated in the exact table.
        // They all behave like `runtime.mallocgc` — allocate an object and
        // return the pointer in RAX. Without this, the executor steps into the
        // specialization and then through its entire GC-bitmap / mcache subtree
        // (heapBitsInSpan, spanHeapBitsRange, getMCache, publicationBarrier, …),
        // burning its instruction budget and never escaping the allocator
        // (e.g. never reaching `runtime.newproc`). Matching the whole
        // `runtime.mallocgc*` family lets the summary prune that subtree.
        if name.starts_with("runtime.mallocgc") {
            return Some(&ALLOC_EFFECT);
        }
        self.entries.get(name)
    }

    pub fn is_enabled(&self) -> bool {
        self.enabled
    }

    pub fn entry_count(&self) -> usize {
        self.entries.len()
    }
}

impl Default for SummaryTable {
    fn default() -> Self {
        Self::new()
    }
}

/// The pre-built summary table as a global lazy singleton. The executor
/// initialises one instance at startup; this constant is the source of truth
/// for which functions are summarised.
pub static RUNTIME_SUMMARIES: Lazy<Vec<FunctionSummary>> = Lazy::new(|| {
    vec![
        // ─── Allocator hot path ───────────────────────────────────────────
        FunctionSummary {
            name: "runtime.mallocgc",
            effect: SummaryEffect::Alloc,
        },
        FunctionSummary {
            name: "runtime.newobject",
            effect: SummaryEffect::NewObject,
        },
        FunctionSummary {
            name: "runtime.rawbyteslice",
            effect: SummaryEffect::AllocSlice,
        },
        FunctionSummary {
            name: "runtime.stringtoslicebyte",
            effect: SummaryEffect::StringToSliceByte,
        },
        FunctionSummary {
            name: "runtime.makeslice",
            effect: SummaryEffect::MakeSlice,
        },
        FunctionSummary {
            name: "runtime.makeslice64",
            effect: SummaryEffect::MakeSlice,
        },
        // ─── Size helpers ─────────────────────────────────────────────────
        FunctionSummary {
            name: "runtime.roundupsize",
            effect: SummaryEffect::RoundUpSize,
        },
        FunctionSummary {
            name: "runtime.divRoundUp",
            effect: SummaryEffect::Nop, // result unused in alloc-skip path
        },
        // ─── Channel creation ─────────────────────────────────────────────
        FunctionSummary {
            name: "runtime.makechan",
            effect: SummaryEffect::MakeChan,
        },
        FunctionSummary {
            name: "runtime.makechan64",
            effect: SummaryEffect::MakeChan,
        },
        // ─── Channel operations (tracked by chancheck via Event::Call) ───
        FunctionSummary {
            name: "runtime.closechan",
            effect: SummaryEffect::Nop,
        },
        FunctionSummary {
            name: "runtime.chansend1",
            effect: SummaryEffect::Nop,
        },
        FunctionSummary {
            name: "runtime.chansend",
            effect: SummaryEffect::Nop,
        },
        FunctionSummary {
            name: "runtime.chanrecv1",
            effect: SummaryEffect::ChanRecv,
        },
        FunctionSummary {
            name: "runtime.chanrecv2",
            effect: SummaryEffect::ChanRecv,
        },
        FunctionSummary {
            name: "runtime.chanrecv",
            effect: SummaryEffect::ChanRecv,
        },
        // Non-blocking `select`: return `(chosen=0, recvOK=false)` without
        // parking in `runtime.gopark` / `casgstatus`.
        FunctionSummary {
            name: "runtime.selectgo",
            effect: SummaryEffect::ReturnZero,
        },
        FunctionSummary {
            name: "runtime.gopark",
            effect: SummaryEffect::Nop,
        },
        // Go 1.25+ `testing/synctest` bubbles. Zorya never runs code inside a
        // bubble; answering "no" keeps `WaitGroup.Add` (and friends) off the
        // `synctest.Associate` / `fatal` paths whatever `g.bubble` holds.
        FunctionSummary {
            name: "internal/synctest.IsInBubble",
            effect: SummaryEffect::ReturnZero,
        },
        // ─── GC / write barrier (no-ops for concolic) ─────────────────────
        FunctionSummary {
            name: "runtime.gcWriteBarrier",
            effect: SummaryEffect::Nop,
        },
        FunctionSummary {
            name: "runtime.gcWriteBarrier1",
            effect: SummaryEffect::Nop,
        },
        FunctionSummary {
            name: "runtime.gcWriteBarrier2",
            effect: SummaryEffect::Nop,
        },
        FunctionSummary {
            name: "runtime.typedmemmove",
            effect: SummaryEffect::Nop, // TODO: model as memcpy
        },
        FunctionSummary {
            name: "runtime.memmove",
            effect: SummaryEffect::Nop, // TODO: model as memcpy
        },
        // ─── Allocation sub-helpers (called by mallocgc) ──────────────────
        FunctionSummary {
            name: "runtime.mallocgcSmallScanNoHeader",
            effect: SummaryEffect::Alloc,
        },
        FunctionSummary {
            name: "runtime.mallocgcSmallNoscanNoHeader",
            effect: SummaryEffect::Alloc,
        },
        FunctionSummary {
            name: "runtime.mallocgcSmallNoscan",
            effect: SummaryEffect::Alloc,
        },
        FunctionSummary {
            name: "runtime.mallocgcSmallScanHeader",
            effect: SummaryEffect::Alloc,
        },
        FunctionSummary {
            name: "runtime.mallocgcTiny",
            effect: SummaryEffect::Alloc,
        },
        FunctionSummary {
            name: "runtime.mallocgcLarge",
            effect: SummaryEffect::Alloc,
        },
        FunctionSummary {
            name: "runtime.(*mcache).nextFree",
            effect: SummaryEffect::Alloc,
        },
        // ─── Interface / type comparison (return false in RAX) ──────────
        FunctionSummary {
            name: "runtime.ifaceeq",
            effect: SummaryEffect::ReturnZero,
        },
        FunctionSummary {
            name: "runtime.efaceeq",
            effect: SummaryEffect::ReturnZero,
        },
        FunctionSummary {
            name: "runtime.interequal",
            effect: SummaryEffect::ReturnZero,
        },
        FunctionSummary {
            name: "runtime.nilinterequal",
            effect: SummaryEffect::ReturnZero,
        },
        // ─── String / byte helpers ──────────────────────────────────────
        // Note: `internal/bytealg.IndexByteString*`, `indexbytebody`,
        // `runtime.concatstrings`, and `runtime.rawstringtmp` are intentionally
        // NOT summarized:
        // - `IndexByteString`/`indexbytebody` returning 0 makes
        //   `syscall.ByteSliceFromString` think every path contains a NUL byte
        //   at index 0 (`EINVAL`), blocking all `os.Stat`/`os.Open` syscalls.
        // - `concatstrings`/`rawstringtmp` with `AllocSlice` misread a pointer
        //   register as length (4096 zero bytes), breaking `filepath.Clean`
        //   and `os.MkdirAll`.
        // Exact byte-scan summary for `indexbytebody` (avoids AVX2 `VPCMPEQB`
        // panic on strings/paths > 32 bytes while returning real indices / -1).
        FunctionSummary {
            name: "indexbytebody",
            effect: SummaryEffect::IndexByteBody,
        },
        FunctionSummary {
            name: "runtime.slicebytetostring",
            effect: SummaryEffect::StringToSliceByte,
        },
        // ─── Interface conversion (allocates for boxing) ────────────────
        FunctionSummary {
            name: "runtime.convT",
            effect: SummaryEffect::Alloc,
        },
        FunctionSummary {
            name: "runtime.convTslice",
            effect: SummaryEffect::Alloc,
        },
        FunctionSummary {
            name: "runtime.convTstring",
            effect: SummaryEffect::Alloc,
        },
        FunctionSummary {
            name: "runtime.convT64",
            effect: SummaryEffect::Alloc,
        },
        // ─── Map / hash operations ──────────────────────────────────────
        FunctionSummary {
            name: "runtime.mapaccess1",
            effect: SummaryEffect::Alloc,
        },
        FunctionSummary {
            name: "runtime.mapaccess2",
            effect: SummaryEffect::Alloc,
        },
        FunctionSummary {
            name: "runtime.mapassign",
            effect: SummaryEffect::Alloc,
        },
        FunctionSummary {
            name: "runtime.makemap",
            effect: SummaryEffect::Alloc,
        },
        FunctionSummary {
            name: "runtime.makemap_small",
            effect: SummaryEffect::Alloc,
        },
        // ─── Sync / runtime scheduling (no-ops for concolic) ────────────
        FunctionSummary {
            name: "runtime.procPin",
            effect: SummaryEffect::ReturnZero,
        },
        FunctionSummary {
            name: "runtime.procUnpin",
            effect: SummaryEffect::Nop,
        },
        FunctionSummary {
            name: "sync.(*Mutex).Lock",
            effect: SummaryEffect::Nop,
        },
        FunctionSummary {
            name: "sync.(*Mutex).Unlock",
            effect: SummaryEffect::Nop,
        },
        // `WaitGroup.Wait` normally parks the caller until the counter hits
        // zero. Under the goroutine scheduler the spawned workers run (and
        // decrement the group) at their creation point, so by the time the
        // parent reaches `Wait` there is nothing left to wait for — but the
        // real park path dives into `runtime.semacquire`/`gopark`, which the
        // concolic engine cannot traverse and which would burn the whole
        // budget (and, on a SIGKILL timeout, skip the plugins' end-of-run
        // race pass). Modelling `Wait` as a no-op lets the parent return and
        // the run terminate cleanly so `on_finish` emits any findings.
        FunctionSummary {
            name: "sync.(*WaitGroup).Wait",
            effect: SummaryEffect::Nop,
        },
        FunctionSummary {
            name: "runtime.publicationBarrier",
            effect: SummaryEffect::Nop,
        },
        // GC finalizer / reachability bookkeeping: `SetFinalizer` validates
        // that `obj` lies inside a Go GC arena span (`runtime.spanOf`), which
        // throws on objects allocated from Zorya's synthetic summary heap
        // (e.g. `*os.file` inside `os.newFile`). Finalizers never run in
        // concolic mode, so modelling them as no-ops is sound.
        FunctionSummary {
            name: "runtime.SetFinalizer",
            effect: SummaryEffect::Nop,
        },
        FunctionSummary {
            name: "runtime.KeepAlive",
            effect: SummaryEffect::Nop,
        },
        // `sync.Pool` pins the current P via `runtime_procPin() int` to index
        // per-P local pools. On Zorya's synthetic goroutines `g.m.p.id` can be
        // out of bounds for `p.local`, triggering `panicBounds` in `pinSlow`.
        // Returning P id 0 keeps every `sync.Pool` lookup in bounds while
        // letting `Pool.Get`/`Pool.New` run normally.
        FunctionSummary {
            name: "sync.runtime_procPin",
            effect: SummaryEffect::ReturnZero,
        },
        FunctionSummary {
            name: "sync.runtime_procUnpin",
            effect: SummaryEffect::Nop,
        },
        // Go runtime semaphore primitives used by `sync`, `internal/poll`, etc.
        // Hashing synthetic heap addresses (`0x7000_0000_...`) inside
        // `runtime.(*semTable).rootFor` can produce out-of-bounds table indices.
        FunctionSummary {
            name: "runtime.semrelease",
            effect: SummaryEffect::Nop,
        },
        FunctionSummary {
            name: "runtime.semrelease1",
            effect: SummaryEffect::Nop,
        },
        FunctionSummary {
            name: "runtime.semacquire",
            effect: SummaryEffect::Nop,
        },
        FunctionSummary {
            name: "runtime.semacquire1",
            effect: SummaryEffect::Nop,
        },
        FunctionSummary {
            name: "internal/poll.runtime_Semrelease",
            effect: SummaryEffect::Nop,
        },
        FunctionSummary {
            name: "internal/poll.runtime_Semacquire",
            effect: SummaryEffect::Nop,
        },
        FunctionSummary {
            name: "sync.runtime_Semrelease",
            effect: SummaryEffect::Nop,
        },
        FunctionSummary {
            name: "sync.runtime_Semacquire",
            effect: SummaryEffect::Nop,
        },
        FunctionSummary {
            name: "sync.runtime_SemacquireMutex",
            effect: SummaryEffect::Nop,
        },
        // ─── Syscall helpers (avoid deep tracing) ───────────────────────
        // Go syscall-scheduler bookkeeping (`entersyscall`/`exitsyscall`)
        // manipulates per-M/per-P scheduler fields and calls `systemstack`,
        // which hits `runtime.badsystemstack` on synthetic goroutine stacks.
        FunctionSummary {
            name: "runtime.entersyscall",
            effect: SummaryEffect::Nop,
        },
        FunctionSummary {
            name: "runtime.entersyscallblock",
            effect: SummaryEffect::Nop,
        },
        FunctionSummary {
            name: "runtime.reentersyscall",
            effect: SummaryEffect::Nop,
        },
        FunctionSummary {
            name: "runtime.exitsyscall",
            effect: SummaryEffect::Nop,
        },
        // `syscall.ByteSliceFromString` and `syscall.BytePtrFromString` are
        // intentionally NOT summarized: summarizing them with `AllocSlice`/
        // `Alloc` zeroes path bytes and turns every `os.Stat`/`os.Open` path
        // into `""`. Executing their short Go bodies preserves real (and
        // symbolic) path strings for TOCTOU and VFS syscalls.
        // ─── Process management (return zero = "child exited ok") ─────────
        FunctionSummary {
            name: "syscall.Wait4",
            effect: SummaryEffect::ReturnZero,
        },
        FunctionSummary {
            name: "syscall.wait4",
            effect: SummaryEffect::ReturnZero,
        },
        FunctionSummary {
            name: "os.(*Process).wait",
            effect: SummaryEffect::ReturnZero,
        },
        FunctionSummary {
            name: "os/exec.(*Cmd).Wait",
            effect: SummaryEffect::ReturnZero,
        },
        FunctionSummary {
            name: "os/exec.(*Cmd).Run",
            effect: SummaryEffect::ReturnZero,
        },
        // ─── Runtime introspection / stack-walking (no-ops) ─────────────
        FunctionSummary {
            name: "runtime.findfunc",
            effect: SummaryEffect::ReturnZero,
        },
        FunctionSummary {
            name: "runtime.funcline1",
            effect: SummaryEffect::ReturnZero,
        },
        FunctionSummary {
            name: "runtime.pcvalue",
            effect: SummaryEffect::ReturnZero,
        },
        FunctionSummary {
            name: "runtime.gentraceback",
            effect: SummaryEffect::Nop,
        },
        FunctionSummary {
            name: "runtime.callers",
            effect: SummaryEffect::ReturnZero,
        },
        FunctionSummary {
            name: "runtime.Callers",
            effect: SummaryEffect::ReturnZero,
        },
        FunctionSummary {
            name: "runtime.FuncForPC",
            effect: SummaryEffect::ReturnZero,
        },
        FunctionSummary {
            name: "runtime.newInlineUnwinder",
            effect: SummaryEffect::ReturnZero,
        },
        // ─── Panic / error formatting ───────────────────────────────────
        FunctionSummary {
            name: "runtime.gopanic",
            effect: SummaryEffect::Nop,
        },
        FunctionSummary {
            name: "runtime.goPanicIndex",
            effect: SummaryEffect::Nop,
        },
        FunctionSummary {
            name: "runtime.goPanicSliceAlen",
            effect: SummaryEffect::Nop,
        },
        FunctionSummary {
            name: "runtime.goPanicSliceB",
            effect: SummaryEffect::Nop,
        },
        FunctionSummary {
            name: "runtime.panicBounds64",
            effect: SummaryEffect::Nop,
        },
        FunctionSummary {
            name: "runtime.pcdatavalue",
            effect: SummaryEffect::ReturnZero,
        },
        FunctionSummary {
            name: "runtime.printstring",
            effect: SummaryEffect::Nop,
        },
        FunctionSummary {
            name: "runtime.printint",
            effect: SummaryEffect::Nop,
        },
        FunctionSummary {
            name: "runtime.printnl",
            effect: SummaryEffect::Nop,
        },
        // ─── Go runtime scheduler / sysmon (no-ops for concolic) ────────
        FunctionSummary {
            name: "runtime.retake",
            effect: SummaryEffect::Nop,
        },
        FunctionSummary {
            name: "runtime.incidlelocked",
            effect: SummaryEffect::Nop,
        },
        FunctionSummary {
            name: "runtime.gcTrigger.test",
            effect: SummaryEffect::ReturnZero,
        },
        FunctionSummary {
            name: "runtime.setBlockOnExitSyscall",
            effect: SummaryEffect::Nop,
        },
        FunctionSummary {
            name: "runtime.sysmon",
            effect: SummaryEffect::Nop,
        },
        FunctionSummary {
            name: "runtime.usleep",
            effect: SummaryEffect::Nop,
        },
        FunctionSummary {
            name: "runtime.nanotime",
            effect: SummaryEffect::ReturnZero,
        },
        FunctionSummary {
            name: "runtime.cputicks",
            effect: SummaryEffect::ReturnZero,
        },
        FunctionSummary {
            name: "runtime.(*sysmonState).shouldRelax",
            effect: SummaryEffect::ReturnZero,
        },
        FunctionSummary {
            name: "runtime.osyield",
            effect: SummaryEffect::Nop,
        },
        FunctionSummary {
            name: "runtime.netpoll",
            effect: SummaryEffect::ReturnZero,
        },
        FunctionSummary {
            name: "runtime.timeSleepUntil",
            effect: SummaryEffect::ReturnZero,
        },
        FunctionSummary {
            name: "runtime.handoffp",
            effect: SummaryEffect::Nop,
        },
        FunctionSummary {
            name: "runtime.startm",
            effect: SummaryEffect::Nop,
        },
        FunctionSummary {
            name: "runtime.wakep",
            effect: SummaryEffect::Nop,
        },
        FunctionSummary {
            name: "runtime.notewakeup",
            effect: SummaryEffect::Nop,
        },
        FunctionSummary {
            name: "runtime.notesleep",
            effect: SummaryEffect::Nop,
        },
        FunctionSummary {
            name: "runtime.notetsleep",
            effect: SummaryEffect::Nop,
        },
        // `GOMAXPROCS(n)` stops the world to resize the P set, which needs the
        // P / M structures Zorya does not model (it faults inside
        // `stopTheWorldWithSema`). Zorya schedules goroutines itself, so the
        // setting has no effect; the previous value is reported as 0.
        FunctionSummary {
            name: "runtime.GOMAXPROCS",
            effect: SummaryEffect::ReturnZero,
        },
        FunctionSummary {
            name: "runtime.stopTheWorld",
            effect: SummaryEffect::Nop,
        },
        FunctionSummary {
            name: "runtime.stopTheWorldGC",
            effect: SummaryEffect::Nop,
        },
        FunctionSummary {
            name: "runtime.startTheWorld",
            effect: SummaryEffect::Nop,
        },
        FunctionSummary {
            name: "runtime.startTheWorldGC",
            effect: SummaryEffect::Nop,
        },
        // ─── Goroutine creation / scheduling ──────────────────────────────
        // `runtime.newproc` is the universal `go`/`sync.WaitGroup.Go` fan-out.
        // Instead of stepping its (stubbed) body — which never actually runs
        // the goroutine because the Go runtime's user-space scheduler is far
        // too instruction-dense for per-instruction concolic traversal — the
        // executor reconstructs the goroutine's initial context from the
        // funcval argument and registers it as a schedulable thread, so the
        // concurrency plugins (volos/chancheck/toctou) observe real
        // cross-goroutine interleavings. See `SummaryEffect::SpawnGoroutine`.
        FunctionSummary {
            name: "runtime.newproc",
            effect: SummaryEffect::SpawnGoroutine,
        },
        FunctionSummary {
            name: "runtime.newproc1",
            effect: SummaryEffect::Alloc,
        },
        FunctionSummary {
            name: "runtime.malg",
            effect: SummaryEffect::Alloc,
        },
        FunctionSummary {
            name: "runtime.gfget",
            effect: SummaryEffect::Alloc,
        },
        FunctionSummary {
            name: "runtime.allgadd",
            effect: SummaryEffect::Nop,
        },
        FunctionSummary {
            name: "runtime.mcommoninit",
            effect: SummaryEffect::Nop,
        },
        FunctionSummary {
            name: "runtime.stackalloc",
            effect: SummaryEffect::Alloc,
        },
        FunctionSummary {
            name: "runtime.runqput",
            effect: SummaryEffect::Nop,
        },
        FunctionSummary {
            name: "runtime.wakep",
            effect: SummaryEffect::Nop,
        },
        // ─── Network polling (blocks forever in concolic) ─────────────────
        FunctionSummary {
            name: "internal/poll.(*FD).Init",
            effect: SummaryEffect::ReturnZero,
        },
        FunctionSummary {
            name: "internal/poll.(*pollDesc).init",
            effect: SummaryEffect::ReturnZero,
        },
        FunctionSummary {
            name: "runtime.netpollopen",
            effect: SummaryEffect::ReturnZero,
        },
        // ─── Slice / defer helpers ───────────────────────────────────────
        FunctionSummary {
            name: "runtime.growslice",
            effect: SummaryEffect::GrowSlice,
        },
        // Under goroutine scheduling the deferred closures are recorded at
        // `deferprocStack` / `deferproc` and called from `deferreturn` (see
        // `concolic::go_sched`). `deferproc` returns 0 ("no panic") to
        // callers built before Go 1.22 that test its result.
        FunctionSummary {
            name: "runtime.deferprocStack",
            effect: SummaryEffect::Nop,
        },
        FunctionSummary {
            name: "runtime.deferproc",
            effect: SummaryEffect::ReturnZero,
        },
        FunctionSummary {
            name: "runtime.deferreturn",
            effect: SummaryEffect::Nop,
        },
        // ─── fmt I/O (side-effect only, no data-flow impact) ────────────
        // fmt output functions ultimately reach sync.Pool internals which
        // crash in concolic mode (uninitialized per-P state). Since they
        // only produce I/O and don't affect program control flow, we
        // summarize them as returning (0, nil error) or an empty string.
        FunctionSummary {
            name: "fmt.Printf",
            effect: SummaryEffect::ReturnZero,
        },
        FunctionSummary {
            name: "fmt.Fprintf",
            effect: SummaryEffect::ReturnZero,
        },
        FunctionSummary {
            name: "fmt.Println",
            effect: SummaryEffect::ReturnZero,
        },
        FunctionSummary {
            name: "fmt.Fprintln",
            effect: SummaryEffect::ReturnZero,
        },
        FunctionSummary {
            name: "fmt.Print",
            effect: SummaryEffect::ReturnZero,
        },
        FunctionSummary {
            name: "fmt.Fprint",
            effect: SummaryEffect::ReturnZero,
        },
        FunctionSummary {
            name: "fmt.Sprintf",
            effect: SummaryEffect::AllocSlice,
        },
        FunctionSummary {
            name: "fmt.Sprint",
            effect: SummaryEffect::AllocSlice,
        },
        FunctionSummary {
            name: "fmt.Sprintln",
            effect: SummaryEffect::AllocSlice,
        },
        // `fmt.Errorf` is intentionally NOT summarized: in Go it never returns
        // nil, and summarizing it as `ReturnZero` produces a nil `error`
        // interface, causing callers to skip `if err != nil` and dereference
        // nil return values. Now that `sync.Pool`/`procPin` work, executing
        // `fmt.Errorf` produces a real `error` interface with a valid itab.
        // ─── log I/O (side-effect only; reaches sync.Pool via log.getBuffer) ─
        // Standard library `log` functions use `sync.Pool` internally (same as
        // `fmt`), which panics on uninitialized per-P state in concolic mode.
        // Fatal/Panic variants are intentionally NOT summarized.
        FunctionSummary {
            name: "log.Printf",
            effect: SummaryEffect::Nop,
        },
        FunctionSummary {
            name: "log.Println",
            effect: SummaryEffect::Nop,
        },
        FunctionSummary {
            name: "log.Print",
            effect: SummaryEffect::Nop,
        },
        FunctionSummary {
            name: "log.(*Logger).Printf",
            effect: SummaryEffect::Nop,
        },
        FunctionSummary {
            name: "log.(*Logger).Println",
            effect: SummaryEffect::Nop,
        },
        FunctionSummary {
            name: "log.(*Logger).Print",
            effect: SummaryEffect::Nop,
        },
        FunctionSummary {
            name: "log.(*Logger).Output",
            effect: SummaryEffect::ReturnZero,
        },
        FunctionSummary {
            name: "log.(*Logger).output",
            effect: SummaryEffect::ReturnZero,
        },
        // ─── os I/O (called by fmt; also side-effect only) ──────────────
        FunctionSummary {
            name: "os.(*File).Write",
            effect: SummaryEffect::ReturnZero,
        },
        FunctionSummary {
            name: "os.(*File).WriteString",
            effect: SummaryEffect::ReturnZero,
        },
        // NOTE: sync.(*Pool).Get/pin/pinSlow are NOT summarized because they
        // return interface{} (type_ptr, data_ptr) which can't be approximated
        // without causing panicdottypeE on type assertions.
        //
        // NOTE: TinyGo runtime functions are NOT summarized here. TinyGo uses
        // the C calling convention (RDI/RSI/RDX) whereas the summary handlers
        // assume Go's internal register ABI (RAX/BX/CX). Adding TinyGo
        // summaries would require a separate set of handlers that read/write
        // the correct registers.
    ]
});

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn summary_table_loads_all_entries() {
        let table = SummaryTable::new();
        assert!(table.is_enabled());
        assert!(table.entry_count() > 0);
        assert!(table.lookup("runtime.mallocgc").is_some());
        assert!(table.lookup("runtime.makechan").is_some());
        assert!(matches!(
            table.lookup("runtime.growslice"),
            Some(SummaryEffect::GrowSlice)
        ));
        assert!(matches!(
            table.lookup("log.Printf"),
            Some(SummaryEffect::Nop)
        ));
        assert!(matches!(
            table.lookup("log.(*Logger).Output"),
            Some(SummaryEffect::ReturnZero)
        ));
        assert!(table.lookup("log.Fatalf").is_none());
        assert!(table.lookup("log.Panicf").is_none());
        assert!(table.lookup("fmt.Errorf").is_none());
        assert!(matches!(
            table.lookup("runtime.entersyscall"),
            Some(SummaryEffect::Nop)
        ));
        assert!(matches!(
            table.lookup("runtime.exitsyscall"),
            Some(SummaryEffect::Nop)
        ));
        assert!(table.lookup("main.dispatch").is_none());
    }

    #[test]
    fn mallocgc_size_class_specializations_are_summarized() {
        // Go 1.26+ emits per-size-class allocator specializations that are not
        // (and cannot be exhaustively) enumerated in the exact table. The
        // `runtime.mallocgc*` prefix fallback must summarize them as Alloc so
        // the executor escapes the allocator instead of stepping the whole
        // GC-bitmap / mcache subtree.
        let table = SummaryTable::new();
        for name in [
            "runtime.mallocgcSmallScanNoHeaderSC1",
            "runtime.mallocgcSmallScanNoHeaderSC4",
            "runtime.mallocgcSmallNoscanSC8",
            "runtime.mallocgcTinySC1",
        ] {
            assert!(
                matches!(table.lookup(name), Some(SummaryEffect::Alloc)),
                "{name} should be summarized as Alloc via the runtime.mallocgc* fallback"
            );
        }
        // Non-allocator runtime symbols must still fall through to "no summary".
        assert!(table.lookup("runtime.schedule").is_none());
    }

    #[test]
    fn channel_receive_and_synctest_are_summarized() {
        let table = SummaryTable::new();
        for name in ["runtime.chanrecv1", "runtime.chanrecv2", "runtime.chanrecv"] {
            assert!(
                matches!(table.lookup(name), Some(SummaryEffect::ChanRecv)),
                "{name} should be a non-blocking receive"
            );
        }
        assert!(matches!(
            table.lookup("internal/synctest.IsInBubble"),
            Some(SummaryEffect::ReturnZero)
        ));
    }

    #[test]
    fn summary_table_respects_disable_env() {
        // Can't easily set env in parallel tests, so just verify the flag path
        let table = SummaryTable::new();
        // When not disabled, it should be enabled
        assert!(table.is_enabled());
    }
}
