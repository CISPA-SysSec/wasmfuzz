use std::cell::RefCell;

use crate::{
    concolic::ConcolicContext,
    cow_memory::{
        CowResetMapping, DirtyTrackMode, ResettableMapping, RestoreDirtyLKMMapping,
        SoftwareDirtyMapping, UffdWpAsyncMapping, UffdWpAsyncOptions,
    },
    ir::ModuleSpec,
};

use super::feedback::FeedbackContext;
use super::signals::{TrapReason, raise_trap};

// A run that grew the heap by at least this many wasm pages (32 MiB) has the
// growth released on restore instead of copied back to zero. That bounds what
// an instance keeps resident above its snapshot; below it, harnesses that grow
// on every run keep their pages and don't pay for the faults and TLB
// shootdowns of MADV_DONTNEED.
const RELEASE_GROWTH_PAGES: u32 = 512;

// Maximum number of parameters of an exception tag. LLVM's tags
// (`__cpp_exception`, `__c_longjmp`) take a single pointer.
pub(crate) const EXN_MAX_ARGS: usize = 4;
// Frames kept of the backtrace of an exception (the innermost ones).
pub(crate) const EXN_MAX_UNWOUND: usize = 32;

#[derive(Clone, Copy)]
pub(crate) struct CapturedException {
    pub tag: u32,
    pub site: u64,
    pub args: [u64; EXN_MAX_ARGS],
}

#[repr(C)]
pub(crate) struct VMContext {
    pub heap: *mut u8,
    // Byte-per-page dirty map for software dirty tracking, or null when the
    // active snapshot provider observes writes on its own. When non-null,
    // JITted stores mark the pages they touch here.
    pub heap_dirty_map: *mut u8,
    pub host_ptrs: *const usize,
    pub fuel: u64,
    pub stack_limit: usize,
    // Exception in flight: 0 if none, else tag index + 1. Set by `throw`,
    // checked after every call, cleared by the catch clause that takes it.
    pub exn_pending: u32,
    // The exnref the exception in flight was rethrown from (`throw_ref`), if
    // it is still in the store: capturing it again yields the same exnref.
    pub exn_ref: u32,
    // Where the exception in flight was first thrown (`Location::as_u64`).
    pub exn_site: u64,
    // Payload of the exception in flight (one slot per tag parameter).
    pub exn_args: [u64; EXN_MAX_ARGS],
    // Number of frames in `exn_unwound`. `throw` starts over.
    pub exn_unwound_len: u32,
    // ^^ Note: These fields are accessed by JITted code ^^
    // The call sites that the exception in flight has unwound so far,
    // innermost first: the backtrace of an uncaught exception.
    pub exn_unwound: [u64; EXN_MAX_UNWOUND],
    // Exceptions captured as exnref (catch_ref / catch_all_ref); an exnref is
    // an index + 1 into this store. Wiped on every restore.
    pub exn_store: Vec<CapturedException>,
    pub fuel_init: u64,
    pub heap_alloc: Box<dyn ResettableMapping>,
    pub heap_pages: u32,
    pub heap_pages_snapshot: u32,
    pub heap_snapshot_is_initial: bool,
    pub heap_pages_limit_soft: u32,
    pub heap_pages_limit_hard: u32,
    // module-declared memory max in pages; grow past this returns -1.
    // independent of the fuzzer soft/hard caps. u32::MAX means no max.
    pub heap_pages_limit_module: u32,
    pub globals: Box<[u64]>,
    pub globals_snapshot: Vec<u64>,
    pub tables: Vec<Box<[usize]>>,
    // per-slot signature ids, parallel to `tables`; u32::MAX when uninitialized.
    // call_indirect checks these to reject mismatched/empty slots.
    pub table_sigs: Vec<Box<[u32]>>,
    pub debugstrs: Vec<String>,
    pub input_ptr: u32,
    pub input_size: usize,
    pub input: Vec<u8>,
    pub feedback: FeedbackContext,
    pub concolic: ConcolicContext,
    pub host_ptrs_backing: RefCell<Vec<usize>>,
    pub tainted: bool,
    pub random_get_seed: u64,
    // In-memory WASI filesystem, wiped on every restore. See `jit::wasi`.
    pub memfs: super::wasi::MemFs,
}

// Snapshot/restore strategy for the guest heap. Override with
// SNAPSHOT_PROVIDER={auto,software,software-paranoid,lkm,uffd,uffd-sparse,cow};
// "auto" picks the fastest available.
//
// "software" relies on JIT-emitted store instrumentation to record dirty pages
// (see plans/jit-software-dirty-tracking.md). "software-paranoid" additionally
// verifies on every restore that no page changed without being marked, which
// is how a missing `mark_dirty` at a host write site gets caught.
thread_local! {
    // Per-thread override of SNAPSHOT_PROVIDER. Thread-local rather than a
    // global so tests can compare providers against each other without racing
    // on the process environment.
    static PROVIDER_OVERRIDE: RefCell<Option<String>> = const { RefCell::new(None) };
}

#[allow(unused)]
pub(crate) fn set_snapshot_provider_override(provider: Option<&str>) {
    PROVIDER_OVERRIDE.replace(provider.map(|s| s.to_string()));
}

fn new_heap_mapping(accessible_size: usize, mapping_size: usize) -> Box<dyn ResettableMapping> {
    let provider = PROVIDER_OVERRIDE
        .with_borrow(|x| x.clone())
        .or_else(|| std::env::var("SNAPSHOT_PROVIDER").ok())
        .unwrap_or_else(|| "auto".to_string());
    let provider = match provider.as_str() {
        // Software tracking needs nothing from the kernel and is the fastest
        // option on most harnesses (see plans/jit-software-dirty-tracking.md
        // for the measurements): 0.77x the LKM's time per execution in the
        // geometric mean over 53 harnesses, and never worse than 1.09x.
        "auto" => "software",
        other => other,
    };
    let uffd = |track_unpopulated| {
        Box::new(UffdWpAsyncMapping::new_with_options(
            accessible_size,
            mapping_size,
            UffdWpAsyncOptions {
                track_unpopulated,
                ..Default::default()
            },
        ))
    };
    let software = |paranoid| {
        let mut map = SoftwareDirtyMapping::new_with_mode(
            accessible_size,
            mapping_size,
            DirtyTrackMode::Bitmap,
        );
        map.set_paranoid(paranoid);
        Box::new(map)
    };
    match provider {
        "software" => software(false),
        "software-paranoid" => software(true),
        "lkm" => Box::new(RestoreDirtyLKMMapping::new(accessible_size, mapping_size)),
        "uffd" => uffd(true),
        "uffd-sparse" => uffd(false),
        "cow" => Box::new(CowResetMapping::new(accessible_size, mapping_size)),
        other => panic!("unknown SNAPSHOT_PROVIDER={other:?}"),
    }
}

impl VMContext {
    pub(crate) fn new(module: &ModuleSpec) -> Box<Self> {
        let globals = module
            .globals
            .iter()
            .map(|v| v.as_bits())
            .collect::<Box<[_]>>();

        // one function table per declared table, sized to the declared minimum
        // but grown if an element segment reaches further (covers the
        // no-TableSection / imported-table cases). slots default to the
        // 0xdeadf00f sentinel so calling an uninitialized one traps.
        let mut table_sizes: Vec<usize> = module
            .func_table_sizes
            .iter()
            .map(|&n| n as usize)
            .collect();
        for (table_index, offset, funcs) in &module.func_table_inits {
            let needed = offset + funcs.len();
            let idx = *table_index as usize;
            if idx >= table_sizes.len() {
                table_sizes.resize(idx + 1, 0);
            }
            table_sizes[idx] = table_sizes[idx].max(needed);
        }
        let tables: Vec<Box<[usize]>> = table_sizes
            .into_iter()
            .map(|len| vec![0xdeadf00fusize; len].into_boxed_slice())
            .collect();

        // signature ids parallel to `tables`; ref.null slots stay u32::MAX
        let mut table_sigs: Vec<Box<[u32]>> = tables
            .iter()
            .map(|t| vec![u32::MAX; t.len()].into_boxed_slice())
            .collect();
        for (table_index, offset, funcs) in &module.func_table_inits {
            for (i, f) in funcs.iter().enumerate() {
                if *f == u32::MAX {
                    continue;
                }
                table_sigs[*table_index as usize][offset + i] =
                    module.canonical_type_id(module.func_type(*f));
            }
        }

        // 8 GiB + 1-page guard region: a wasm32 effective address is
        // addr32 (<4 GiB) + static offset (<4 GiB) + access width, so the full
        // span must be reserved for large-offset OOB accesses to fault
        let guard_mapping_size = (1usize << 33) + (1 << 16);
        let mut heap_alloc = new_heap_mapping(module.initial_mem_pages << 16, guard_mapping_size);

        // Note: we write to the snapshot directly instead of taking a snapshot
        //       to avoid scanning the whole memory area
        for (data, offset) in &module.memory_initializers {
            heap_alloc.as_mut_slice()[*offset..][..data.len()].copy_from_slice(data);
            heap_alloc.snapshot_as_mut_slice()[*offset..][..data.len()].copy_from_slice(data);
        }
        heap_alloc.restore();

        Box::new(Self {
            heap: heap_alloc.as_mut_slice().as_mut_ptr(),
            heap_dirty_map: heap_alloc.dirty_map_ptr(),
            heap_pages: module.initial_mem_pages as u32,
            heap_pages_limit_soft: crate::MEMORY_PAGES_LIMIT,
            heap_pages_limit_hard: crate::MEMORY_PAGES_LIMIT,
            heap_pages_limit_module: module.initial_mem_pages_max.unwrap_or(u32::MAX),
            fuel: 0,
            stack_limit: 0,
            exn_pending: 0,
            exn_ref: 0,
            exn_site: 0,
            exn_args: [0; EXN_MAX_ARGS],
            exn_unwound_len: 0,
            exn_unwound: [0; EXN_MAX_UNWOUND],
            exn_store: Vec::new(),
            fuel_init: u32::MAX as u64,
            heap_pages_snapshot: module.initial_mem_pages as u32,
            heap_alloc,
            heap_snapshot_is_initial: true,
            globals_snapshot: globals.to_vec(),
            globals,
            tables,
            table_sigs,
            host_ptrs: 0xf00dcafe as *const _,
            host_ptrs_backing: RefCell::new(Vec::new()),
            debugstrs: Vec::new(),
            input_size: 0,
            input_ptr: 0,
            input: Vec::new(),
            feedback: FeedbackContext::new(),
            concolic: ConcolicContext::new(module.globals.len()),
            tainted: false,
            random_get_seed: 0xdeadbeefdeadbeef,
            memfs: Default::default(),
        })
    }

    pub(crate) fn finalize(&mut self) {
        let host_ptrs = self.host_ptrs_backing.try_borrow().unwrap();
        self.host_ptrs = host_ptrs.as_ptr();
    }

    // Read-only-ish view of guest memory. Writing through this is only safe if
    // the write is also announced via `mark_heap_dirty` -- prefer `heap_mut`,
    // which can't be forgotten.
    pub(crate) fn heap(&mut self) -> &mut [u8] {
        self.heap_alloc.as_mut_slice()
    }

    // Records a write to guest memory that JIT-emitted code didn't perform.
    // Without this the software dirty tracker doesn't know the page changed and
    // restore leaves stale bytes behind.
    pub(crate) fn mark_heap_dirty(&mut self, offset: usize, len: usize) {
        self.heap_alloc.mark_dirty(offset, len);
    }

    // Bounds-checked read-only view of a guest memory range.
    pub(crate) fn heap_ref(&mut self, offset: usize, len: usize) -> Option<&[u8]> {
        let end = offset.checked_add(len)?;
        if end > self.heap_alloc.accessible_size() {
            return None;
        }
        Some(&self.heap_alloc.as_slice()[offset..end])
    }

    // Hands out a writable slice of guest memory and marks it dirty. Returns
    // None if the range is out of bounds, so callers keep their bounds check.
    pub(crate) fn heap_mut(&mut self, offset: usize, len: usize) -> Option<&mut [u8]> {
        let end = offset.checked_add(len)?;
        if end > self.heap_alloc.accessible_size() {
            return None;
        }
        self.heap_alloc.mark_dirty(offset, len);
        Some(&mut self.heap_alloc.as_mut_slice()[offset..end])
    }

    // Bounds-checked `memory.fill`. Returns None if the range is out of bounds.
    pub(crate) fn heap_fill(&mut self, offset: usize, len: usize, val: u8) -> Option<()> {
        let end = offset.checked_add(len)?;
        if end > self.heap_alloc.accessible_size() {
            return None;
        }
        self.heap_alloc.fill(offset, len, val);
        Some(())
    }

    pub(crate) fn snapshot(&mut self) {
        tracy_full::zone!("VMContext::snapshot");
        assert!(!self.tainted);
        self.globals_snapshot.copy_from_slice(&self.globals);
        self.heap_pages_snapshot = self.heap_pages;
        self.heap_alloc.snapshot();
        self.heap_snapshot_is_initial = false;
    }

    /// Restores globals, memory contents and `memory.size` to the snapshot.
    ///
    /// Note: the heap mapping is intentionally *not* shrunk back down. If a
    /// previous input grew memory, those pages remain accessible (zeroed) for
    /// later inputs, so accesses between `heap_pages` and the high-water mark
    /// don't trap. Accesses past `memory.size` only happen after the harness
    /// already corrupted its own state, which should be noticeable in other
    /// ways, and skipping the `mprotect` keeps restores syscall-free.
    pub(crate) fn restore(&mut self) {
        tracy_full::zone!("VMContext::restore");
        self.globals.copy_from_slice(&self.globals_snapshot);
        // Give back what this run grew the heap by if that's a lot, rather
        // than keeping it resident as restored zeros.
        if self.heap_pages >= self.heap_pages_snapshot + RELEASE_GROWTH_PAGES {
            self.heap_alloc
                .release_above((self.heap_pages_snapshot as usize) << 16);
        }
        self.heap_pages = self.heap_pages_snapshot;
        self.heap_alloc.restore();
        self.concolic.reset();

        // input_ptr should be fine still
        self.input_size = 0;
        self.tainted = false;
        self.random_get_seed = 0xdeadbeefdeadbeef;
        self.memfs.reset();
        self.exn_reset();
    }

    /// Forget the exception in flight and all captured ones.
    pub(crate) fn exn_reset(&mut self) {
        self.exn_pending = 0;
        self.exn_ref = 0;
        self.exn_store.clear();
    }

    /// Backtrace of the exception in flight: where it was thrown, then the
    /// call sites it has unwound. After a run that ended with
    /// `AbortCode::UncaughtException` this is what to blame, the trap itself
    /// only fires once the stack is gone.
    pub(crate) fn exn_backtrace(&self) -> Option<Vec<crate::ir::Location>> {
        (self.exn_pending != 0).then(|| {
            let unwound = &self.exn_unwound[..self.exn_unwound_len as usize];
            let mut trace = vec![self.exn_site];
            // a `throw` that leaves its own frame unwinds that frame, too
            trace.extend(unwound.iter().filter(|site| **site != self.exn_site));
            trace.into_iter().map(crate::ir::Location::from_u64).collect()
        })
    }

    /// Resets the instance
    pub(crate) fn reset(&mut self) {
        tracy_full::zone!("VMContext::reset");
        assert!(self.heap_snapshot_is_initial);

        self.input_ptr = 0;
        self.restore();
    }

    /// Resets this instance to the "initial" state
    pub(crate) fn reset_to_initial_and_snapshot(&mut self, from: &ModuleSpec) {
        // Initialize globals and snapshot
        let globals = from
            .globals
            .iter()
            .map(|v| v.as_bits())
            .collect::<Box<[_]>>();
        self.globals_snapshot.copy_from_slice(&globals);
        self.heap_pages_limit_module = from.initial_mem_pages_max.unwrap_or(u32::MAX);

        // Initialize memory and snapshot
        self.heap_alloc.resize(from.initial_mem_pages << 16);
        self.heap_alloc.zero_all();
        for (data, offset) in &from.memory_initializers {
            self.heap_alloc.as_mut_slice()[*offset..][..data.len()].copy_from_slice(data);
            self.heap_alloc.snapshot_as_mut_slice()[*offset..][..data.len()].copy_from_slice(data);
        }
        // NB: redundant
        // self.heap_alloc.restore();

        // both sides were just written identically, so nothing is dirty. this
        // also drops marks left over from the previous run, which would
        // otherwise make the next restore copy pages that already match.
        self.heap_alloc.mark_clean();

        self.heap_snapshot_is_initial = true;
        self.reset();
    }

    pub(crate) fn builtin_consume_fuel(&mut self, delta: u64) {
        if let Err(reason) = self.try_consume_fuel(delta) {
            unsafe { raise_trap(reason) };
        }
    }

    // For builtins that hold owned locals: they must drop them before raising
    // the trap (see `wasi::raise_on_err`).
    pub(crate) fn try_consume_fuel(&mut self, delta: u64) -> Result<(), TrapReason> {
        if self.fuel >= delta {
            self.fuel -= delta;
            Ok(())
        } else {
            Err(TrapReason::OutOfFuel)
        }
    }
}
