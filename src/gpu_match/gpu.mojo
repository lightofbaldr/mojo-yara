"""gpu.mojo — GPU backend for the AC scanner.

One thread per input chunk. Chunk overlap is `max_pat_len - 1` so any match
straddling a chunk boundary is seen by exactly one thread. The match output
goes through an `Atomic.fetch_add`-driven counter into two parallel buffers
(pid + offset). Host-side post-processing sorts matches into the canonical
order the scalar backend emits.

See `docs/GPU_DESIGN.md` for the boundary-state proof + memory placement
rationale + Mojo 1.0 GPU idiom reference.

Classical byte-pattern matching against externally-provided rules.
Aho-Corasick state transitions only; no machine-learning at any layer.
"""

from std.gpu.host import DeviceContext
from std.gpu import thread_idx, block_idx, block_dim
from std.memory import UnsafePointer
from std.atomic import Atomic
from std.ffi import c_int, c_size_t, external_call

from gpu_match.automaton import Automaton, Match, ALPHABET, flatten_output


def _memcpy_bytes(
    dst: UnsafePointer[UInt8, MutAnyOrigin],
    src: UnsafePointer[UInt8, MutAnyOrigin],
    n: Int,
):
    """Bulk byte copy via libc memcpy. ~100× faster than `for i in range(n): dst[i] = src[i]`
    on 6 MB inputs — the per-iteration overhead of the Mojo loop dominates otherwise.
    Saves 7-8 ms per scan on a typical malware-scan target."""
    _ = external_call[
        "memcpy", UnsafePointer[UInt8, MutAnyOrigin],
        UnsafePointer[UInt8, MutAnyOrigin], UnsafePointer[UInt8, MutAnyOrigin], c_size_t,
    ](dst, src, c_size_t(n))


# Conservatively oversize the match output buffer. The host re-runs with a
# bigger buffer if the kernel reports overflow. We use a heuristic:
#   max_matches = min(n_target * 4, 1 << 20)   # cap at 1M matches (~8 MB)
# For typical security workloads match density is well under 1 per 1000 bytes,
# so 1M matches covers any realistic scan. On overflow we surface a clear
# error and the caller can retry with a bigger cap.
comptime _MATCH_OVERSIZE_RATIO: Int = 4
comptime _MATCH_HARD_CAP: Int = 1 << 20


# ── Pointer-cast helpers (raw device address → typed kernel pointer) ──

def _as_i32(addr: UInt64) -> UnsafePointer[Int32, MutAnyOrigin]:
    return UnsafePointer[Int32, MutAnyOrigin](unsafe_from_address=Int(addr))

def _as_u8(addr: UInt64) -> UnsafePointer[UInt8, MutAnyOrigin]:
    return UnsafePointer[UInt8, MutAnyOrigin](unsafe_from_address=Int(addr))


# ── Kernel ────────────────────────────────────────────────────────

def ac_scan_kernel(
    goto:           UnsafePointer[Int32, MutAnyOrigin],   # N_states * ALPHABET
    output_pids:    UnsafePointer[Int32, MutAnyOrigin],   # total_outputs
    output_offsets: UnsafePointer[Int32, MutAnyOrigin],   # N_states + 1
    pat_len:        UnsafePointer[Int32, MutAnyOrigin],   # M (number of patterns)
    data:           UnsafePointer[UInt8, MutAnyOrigin],   # n
    n:              Int,
    chunk_step:     Int,                                  # responsibility window per thread
    overlap:        Int,                                  # max_pat_len - 1
    out_pid:        UnsafePointer[Int32, MutAnyOrigin],   # max_matches
    out_offset:     UnsafePointer[Int32, MutAnyOrigin],   # max_matches
    match_count:    UnsafePointer[Int32, MutAnyOrigin],   # 1 (atomic counter)
    max_matches:    Int,
):
    """One thread per chunk. Thread i is responsible for matches whose start
    offset falls in [i*chunk_step, (i+1)*chunk_step); it scans up to
    chunk_step + overlap bytes so any match starting in its responsibility
    window finishes within its scan range.

    The kernel never walks past `n` and never emits a match whose start is
    outside the thread's responsibility window. Across all threads, every
    matchable position is owned by exactly one thread.
    """
    # All indices must be Int explicitly — block_idx.x / thread_idx.x come
    # back as UInt32 and silently coerce in arithmetic in confusing ways.
    var tid: Int = Int(block_idx.x) * Int(block_dim.x) + Int(thread_idx.x)
    var resp_start: Int = tid * chunk_step
    if resp_start >= n:
        return
    var resp_end: Int = resp_start + chunk_step
    if resp_end > n:
        resp_end = n
    var scan_end: Int = resp_start + chunk_step + overlap
    if scan_end > n:
        scan_end = n

    var state: Int = 0
    var i: Int = resp_start
    while i < scan_end:
        var b: Int = Int(data[i])
        state = Int(goto[state * ALPHABET + b])
        var o_lo: Int = Int(output_offsets[state])
        var o_hi: Int = Int(output_offsets[state + 1])
        if o_hi > o_lo:
            for k in range(o_lo, o_hi):
                var pid: Int = Int(output_pids[k])
                var start: Int = i - Int(pat_len[pid]) + 1
                # Only emit matches whose START lies in this thread's
                # responsibility window. Crucial for de-duplication
                # across chunks.
                if start >= resp_start and start < resp_end:
                    var slot = Atomic.fetch_add(match_count, Int32(1))
                    if Int(slot) < max_matches:
                        out_pid[Int(slot)] = Int32(pid)
                        out_offset[Int(slot)] = Int32(start)
        i += 1


# ── Host-side launch wrapper ─────────────────────────────────────

from std.gpu.host import DeviceBuffer


struct GpuRunner:
    """Owns the GPU resources for a single Automaton. Construct once, scan
    many target buffers against the same rule set; the automaton stays
    on the device. Useful for the mojo-yara CLI's "scan many files against
    one rule set" workflow.

    Storing the DeviceBuffer objects as fields is load-bearing: the address
    we pass to the kernel is only valid while the buffer is alive. Earlier
    attempt stored UInt64 addresses and let the buffer drop at __init__ end;
    the address survived but the underlying device memory was freed, and
    the kernel ran over garbage. Hold the buffers themselves.
    """
    var ctx: DeviceContext
    var num_states: Int
    var num_patterns: Int
    var max_pat_len: Int
    # Device buffers — held to keep them alive for the runner's lifetime.
    var d_goto: DeviceBuffer[DType.int32]
    var d_pids: DeviceBuffer[DType.int32]
    var d_offsets: DeviceBuffer[DType.int32]
    var d_patlen: DeviceBuffer[DType.int32]

    def __init__(out self, var ctx: DeviceContext, automaton: Automaton) raises:
        self.num_states = automaton.num_states
        self.num_patterns = len(automaton.pat_len)
        self.max_pat_len = automaton.max_pat_len

        # Stage on host: convert each piece of the automaton to Int32 and copy into
        # a pinned host buffer.
        var n_goto = automaton.num_states * ALPHABET
        var h_goto = ctx.enqueue_create_host_buffer[DType.int32](n_goto)
        var gp = h_goto.unsafe_ptr()
        for i in range(n_goto):
            gp[i] = Int32(automaton.goto[i])

        var flat = flatten_output(automaton)
        var n_pids = len(flat.pids)
        var n_offsets = len(flat.offsets)

        var h_pids = ctx.enqueue_create_host_buffer[DType.int32](n_pids if n_pids > 0 else 1)
        var pp = h_pids.unsafe_ptr()
        for i in range(n_pids):
            pp[i] = flat.pids[i]

        var h_offsets = ctx.enqueue_create_host_buffer[DType.int32](n_offsets)
        var op = h_offsets.unsafe_ptr()
        for i in range(n_offsets):
            op[i] = flat.offsets[i]

        var h_patlen = ctx.enqueue_create_host_buffer[DType.int32](self.num_patterns)
        var lp = h_patlen.unsafe_ptr()
        for i in range(self.num_patterns):
            lp[i] = Int32(automaton.pat_len[i])

        ctx.synchronize()

        # Allocate device buffers and copy. Stored on self to keep them alive.
        self.d_goto = ctx.enqueue_create_buffer[DType.int32](n_goto)
        self.d_pids = ctx.enqueue_create_buffer[DType.int32](n_pids if n_pids > 0 else 1)
        self.d_offsets = ctx.enqueue_create_buffer[DType.int32](n_offsets)
        self.d_patlen = ctx.enqueue_create_buffer[DType.int32](self.num_patterns)

        ctx.enqueue_copy(src_buf=h_goto, dst_buf=self.d_goto)
        ctx.enqueue_copy(src_buf=h_pids, dst_buf=self.d_pids)
        ctx.enqueue_copy(src_buf=h_offsets, dst_buf=self.d_offsets)
        ctx.enqueue_copy(src_buf=h_patlen, dst_buf=self.d_patlen)
        ctx.synchronize()

        # ctx stored last — moving it earlier would prevent us from using `ctx` above.
        self.ctx = ctx^


def scan(automaton: Automaton, data: List[UInt8]) raises -> List[Match]:
    """Single-shot GPU scan. Builds a fresh DeviceContext + GpuRunner, scans,
    tears down. Convenient for tests; the persistent-runner form is for the
    CLI's multi-target workflow.
    """
    var ctx = DeviceContext()
    var runner = GpuRunner(ctx^, automaton)
    return _scan_with_runner(runner, data)


def scan_persistent(mut runner: GpuRunner, data: List[UInt8]) raises -> List[Match]:
    """Persistent-runner scan: caller already built the GpuRunner (and uploaded
    the automaton). Use this when scanning many target files against the same
    rule set. Avoids the GpuRunner setup cost on every scan."""
    return _scan_with_runner(runner, data)


def _scan_with_runner(mut runner: GpuRunner, data: List[UInt8]) raises -> List[Match]:
    var n = len(data)
    if n == 0:
        return List[Match]()

    # Upload input. Bulk-copy via memcpy — the per-byte Mojo loop is ~10×
    # slower on big targets; memcpy hands the copy to libc which does its
    # SIMD/REP-MOVSB business.
    var h_data = runner.ctx.enqueue_create_host_buffer[DType.uint8](n)
    var src_ptr = UnsafePointer[UInt8, MutAnyOrigin](unsafe_from_address=Int(data.unsafe_ptr()))
    var dst_ptr = UnsafePointer[UInt8, MutAnyOrigin](unsafe_from_address=Int(h_data.unsafe_ptr()))
    _memcpy_bytes(dst_ptr, src_ptr, n)
    var d_data = runner.ctx.enqueue_create_buffer[DType.uint8](n)
    runner.ctx.enqueue_copy(src_buf=h_data, dst_buf=d_data)

    # Allocate output buffers. Heuristic cap: 4 matches per byte but never
    # more than 1M total (overrun → clear error, caller can resize).
    var max_matches = n * _MATCH_OVERSIZE_RATIO
    if max_matches > _MATCH_HARD_CAP:
        max_matches = _MATCH_HARD_CAP
    var d_out_pid = runner.ctx.enqueue_create_buffer[DType.int32](max_matches if max_matches > 0 else 1)
    var d_out_offset = runner.ctx.enqueue_create_buffer[DType.int32](max_matches if max_matches > 0 else 1)
    var d_count = runner.ctx.enqueue_create_buffer[DType.int32](1)
    # zero the counter
    var h_count = runner.ctx.enqueue_create_host_buffer[DType.int32](1)
    h_count.unsafe_ptr()[0] = Int32(0)
    runner.ctx.enqueue_copy(src_buf=h_count, dst_buf=d_count)
    runner.ctx.synchronize()

    # Chunk geometry. v0.1: chunk_step = 4096, overlap = max_pat_len - 1.
    var chunk_step = 4096
    var overlap = runner.max_pat_len - 1 if runner.max_pat_len > 0 else 0
    var num_chunks = (n + chunk_step - 1) // chunk_step

    # Thread/block layout: 128 threads per block, enough blocks to cover.
    var block_size = 128
    var grid_size = (num_chunks + block_size - 1) // block_size

    var k = runner.ctx.compile_function[ac_scan_kernel]()
    runner.ctx.enqueue_function(
        k,
        _as_i32(UInt64(Int(runner.d_goto.unsafe_ptr()))),
        _as_i32(UInt64(Int(runner.d_pids.unsafe_ptr()))),
        _as_i32(UInt64(Int(runner.d_offsets.unsafe_ptr()))),
        _as_i32(UInt64(Int(runner.d_patlen.unsafe_ptr()))),
        _as_u8(UInt64(Int(d_data.unsafe_ptr()))),
        n,
        chunk_step,
        overlap,
        _as_i32(UInt64(Int(d_out_pid.unsafe_ptr()))),
        _as_i32(UInt64(Int(d_out_offset.unsafe_ptr()))),
        _as_i32(UInt64(Int(d_count.unsafe_ptr()))),
        max_matches,
        grid_dim=grid_size,
        block_dim=block_size,
    )
    runner.ctx.synchronize()

    # Read back match count.
    runner.ctx.enqueue_copy(src_buf=d_count, dst_buf=h_count)
    runner.ctx.synchronize()
    var n_matches = Int(h_count.unsafe_ptr()[0])

    if n_matches > max_matches:
        raise Error(String("GPU match buffer overflow: ") + String(n_matches) +
                    String(" > ") + String(max_matches) +
                    String(" — re-run with bigger _MATCH_OVERSIZE"))

    # Read back matches. CRITICAL: size the host buffer to n_matches, not
    # max_matches. enqueue_copy copies min(src_size, dst_size) elements;
    # by allocating only what we need, we avoid the 132 KB × 2 readback
    # that dominated per-scan time when n_matches was tiny (43 vs cap 132K).
    # Saves ~16 ms per scan on typical malware-scan workloads.
    var readback_size = n_matches if n_matches > 0 else 1
    var h_pid = runner.ctx.enqueue_create_host_buffer[DType.int32](readback_size)
    var h_offset = runner.ctx.enqueue_create_host_buffer[DType.int32](readback_size)
    runner.ctx.enqueue_copy(src_buf=d_out_pid, dst_buf=h_pid)
    runner.ctx.enqueue_copy(src_buf=d_out_offset, dst_buf=h_offset)
    runner.ctx.synchronize()

    var pp = h_pid.unsafe_ptr()
    var op = h_offset.unsafe_ptr()
    var matches = List[Match]()
    for i in range(n_matches):
        matches.append(Match(Int(pp[i]), Int(op[i])))

    # Sort into canonical order: by (offset, pid). Scalar emits by end-position
    # (= offset + pat_len, monotonic in offset for any fixed pattern); for
    # multiple patterns at the same offset, by insertion order at the terminal
    # state. Sorting on (offset, pid) gives a stable canonical form both
    # backends can agree on — see docs/GPU_DESIGN.md "Match-order determinism".
    _sort_matches_by_offset_then_pid(matches)
    return matches^


def _sort_matches_by_offset_then_pid(mut matches: List[Match]):
    """Insertion sort. v0.1 expects small match counts (< 1000); for big
    matches a real sort would be needed but we'll re-evaluate at the
    benchmark phase. Stable on (offset, pid)."""
    var n = len(matches)
    var i = 1
    while i < n:
        var cur = matches[i].copy()
        var j = i - 1
        while j >= 0 and (matches[j].offset > cur.offset or
                          (matches[j].offset == cur.offset and matches[j].pattern_id > cur.pattern_id)):
            matches[j + 1] = matches[j].copy()
            j -= 1
        matches[j + 1] = cur^
        i += 1
