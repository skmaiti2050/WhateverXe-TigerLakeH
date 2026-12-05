#!/usr/bin/env python3
"""Donor binary verification and CPU RAM replay for TGLHangWakeFix.

Verifies exact AppleIntelTGLGraphics bytes for IntelAccelerator::gatherKeyRingData
(0x2DBAC), its epilogue (0x2E438), and its 6-entry jump table (0x2E448) against
the production constants in kern_tgl_hang_wake_fix.hpp, then executes the real
donor function in CPU RAM with a stubbed SafeForceWake(bool, uint32_t) before and
after applying Replace. No GPU, kernel write protection, or hardware reset runs here.
"""
import ctypes as C
import hashlib
import re
import struct
import sys
from pathlib import Path

from native_macho import Image, put

DONOR_SHAS = {
    '6c8ab6cce50b9529679ee4fdf5b1c37d091677d945076f41cb4b7f8196c51449',
    '33cd954d640c078a7fd517da192ee8e38d380626e3354322e7463be424e23dec',
    'b4893d74f6a52ba01bcf7c18b019445c61f39b754a7cfab62d9d97ff5b5338a0',
    'bd1a21f5e622aadabdab6441f6b5c38ed73fa3053c783fdf0fb7e4b309f273d0',
}

root = Path(__file__).resolve().parents[1]
header = (root / 'WhateverXe/kern_tgl_hang_wake_fix.hpp').read_text()
xe = (root / 'WhateverXe/kern_xe.cpp').read_text()


def parse_bytes(name: str) -> bytes:
    m = re.search(rf'constexpr uint8_t {name}\[[^\]]+\]\s*\{{([^}}]+)\}}', header, re.S)
    assert m, f'missing byte array {name}'
    body = re.sub(r'//[^\n]*', '', m.group(1))
    return bytes(int(tok.strip(), 0) for tok in body.split(',') if tok.strip())


prologue = parse_bytes('Prologue')
epilogue = parse_bytes('Epilogue')
jt_find = parse_bytes('Find')
jt_replace = parse_bytes('Replace')

assert 'installTGLHangWakeFix' in xe and 'TGLHangWakeFixReady' in xe

donor = Path(sys.argv[1])
data = donor.read_bytes()
sha = hashlib.sha256(data).hexdigest()
assert sha in DONOR_SHAS, f'unexpected donor sha: {sha}'

assert data[0x2DBAC:0x2DBAC + len(prologue)] == prologue, 'gatherKeyRingData prologue mismatch'
assert data[0x2E438:0x2E438 + len(epilogue)] == epilogue, 'gatherKeyRingData epilogue mismatch'
assert data[0x2E448:0x2E448 + len(jt_find)] == jt_find, 'gatherKeyRingData jump table mismatch'
assert struct.unpack_from('<6i', jt_find, 0)[1] == 0x2E3D1 - 0x2E448
assert struct.unpack_from('<6i', jt_replace, 0)[1] == 0x2E438 - 0x2E448

fw_log = []


def fake_fw(accel_ptr, enable, domains):
    fw_log.append((bool(enable), int(domains)))


def fake_bzero(ptr, n):
    C.memset(ptr, 0, n)


def run_gather(engine: int, apply_patch: bool):
    fw_log.clear()
    img = Image(donor)
    bzero_ptr = img.callback(None, (C.c_void_p, C.c_size_t), fake_bzero)
    fw_ptr = img.callback(None, (C.c_void_p, C.c_bool, C.c_uint32), fake_fw)
    img.link(bindings={'_bzero': bzero_ptr})
    img.override('__ZN16IntelAccelerator13SafeForceWakeEbj', fw_ptr)
    if apply_patch:
        img.mem[0x2E448:0x2E448 + len(jt_replace)] = jt_replace
    fn = img.function('__ZN16IntelAccelerator17gatherKeyRingDataE10IGHwCsType', C.c_bool, C.c_void_p, C.c_uint32)
    accel = (C.c_ubyte * 0x2000)()
    bar = (C.c_ubyte * 0x10000)()
    put(accel, 0x1240, C.addressof(bar), 'Q')
    ret = fn(C.addressof(accel), engine)
    return bool(ret), list(fw_log)


ret_before, log_before = run_gather(engine=1, apply_patch=False)
assert log_before == [(False, 4)], f'expected unbalanced SafeForceWake(false, 4), got {log_before}'
assert ret_before is True

ret_after, log_after = run_gather(engine=1, apply_patch=True)
assert log_after == [], f'expected zero SafeForceWake calls after patch, got {log_after}'
assert ret_after is False

ret_vcs2, log_vcs2 = run_gather(engine=4, apply_patch=True)
assert log_vcs2 == [] and ret_vcs2 is False

print('PASS tgl_hang_wake_fix_native: donor bytes verified; unpatched CCS0 calls SafeForceWake(false, 4), patched calls none')
