"""memwrite_region(check=...) verify+retry behaviour.

Large POKEs over a lossy transport (e.g. the Exynos DWC3 BootROM) can drop or
mangle individual blocks with no protocol-level error. `check=True` reads the
region back and re-writes the runs that did not land, retrying until the region
matches (or raising after max_retries). These tests stub the block-level POKE
(`_memwrite_region_impl`) and the readback (`memdump_region`) with a dict-backed
memory + corruption injection, so they exercise the verify/retry logic without a
device.
"""
from __future__ import annotations

import struct

import pytest

from ghidra_assistant.utils.debugger.debugger_archs.ga_arm64 import GA_arm64_debugger


def _install_lossy_memory(dbg, corrupt_first=(), corrupt_always=()):
    """Back `dbg` with a dict memory. Offsets (relative to each POKE's base) in
    `corrupt_first` are stored inverted on their FIRST write and correctly on any
    retry (a transient glitch); `corrupt_always` are always stored inverted."""
    mem: dict[int, int] = {}
    state = {"first": set(corrupt_first), "always": set(corrupt_always), "writes": 0}

    def fake_write_impl(mem_param, data):
        addr, size = struct.unpack("<QI", mem_param[:12])
        state["writes"] += 1
        for k, b in enumerate(data):
            rel = addr + k  # `addr` already includes the run offset on retries
            if rel in state["always"] or rel in state["first"]:
                mem[rel] = b ^ 0xFF
                state["first"].discard(rel)
            else:
                mem[rel] = b

    def fake_memdump(addr, size):
        return bytes(mem.get(addr + k, 0) for k in range(size))

    dbg._memwrite_region_impl = fake_write_impl
    dbg.memdump_region = fake_memdump
    return mem, state


def _dbg():
    return GA_arm64_debugger(0x1000, 0x2000, 0x3000)


def test_check_false_does_not_read_back():
    dbg = _dbg()
    mem, state = _install_lossy_memory(dbg, corrupt_first={0x100005})
    reads = {"n": 0}
    _orig = dbg.memdump_region
    def counting_dump(a, s):
        reads["n"] += 1
        return _orig(a, s)
    dbg.memdump_region = counting_dump

    data = bytes(range(256)) * 4  # 0x400 bytes, spans multiple blocks
    dbg.memwrite_region(0x100000, data, check=False)

    assert reads["n"] == 0              # no verification when check is off
    assert state["writes"] == 1


def test_check_recovers_transient_block_corruption():
    dbg = _dbg()
    base = 0x100000
    # Corrupt bytes in two different blocks on the first write only.
    mem, state = _install_lossy_memory(
        dbg, corrupt_first={base + 0x005, base + 0x006, base + 0x610})

    data = bytes(range(256)) * 8       # 0x800 bytes
    dbg.memwrite_region(base, data, check=True)

    assert dbg.memdump_region(base, len(data)) == data
    assert state["writes"] >= 2         # at least one retry happened


def test_check_only_rewrites_mismatched_runs():
    dbg = _dbg()
    base = 0x200000
    mem, state = _install_lossy_memory(dbg, corrupt_first={base + 0x300})

    rewritten: list[tuple[int, int]] = []
    _orig_impl = dbg._memwrite_region_impl
    def spy_impl(mem_param, data):
        addr, size = struct.unpack("<QI", mem_param[:12])
        rewritten.append((addr, size))
        _orig_impl(mem_param, data)
    dbg._memwrite_region_impl = spy_impl

    data = bytes(range(256)) * 8       # 0x800
    dbg.memwrite_region(base, data, check=True)

    assert dbg.memdump_region(base, len(data)) == data
    # First call is the full write; the retry re-writes only the small bad run.
    assert rewritten[0] == (base, 0x800)
    assert all(sz <= 0x10 for _, sz in rewritten[1:])   # tiny targeted rewrites


def test_check_raises_on_unrecoverable_corruption():
    dbg = _dbg()
    base = 0x300000
    mem, state = _install_lossy_memory(dbg, corrupt_always={base + 0x400})

    data = bytes(range(256)) * 8
    with pytest.raises(RuntimeError, match="still wrong after"):
        dbg.memwrite_region(base, data, check=True, max_retries=3)


def test_check_clean_write_needs_no_retry():
    dbg = _dbg()
    base = 0x400000
    mem, state = _install_lossy_memory(dbg)      # no corruption

    data = bytes(range(256)) * 8
    dbg.memwrite_region(base, data, check=True)

    assert dbg.memdump_region(base, len(data)) == data
    assert state["writes"] == 1                   # wrote once, verified, done
