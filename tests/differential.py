#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause
"""Compare the C wire codec and dialect policy in two SMBxFS source trees.

Pass the old and new trees as arguments. Run with Python 3 on Linux and
an available C compiler. No FreeBSD or network access required.
"""
import ctypes as c
import errno
from itertools import permutations
from pathlib import Path
import random
import subprocess
import sys
import tempfile

SEED = 11918
DIALECTS = (b'1.0', b'2.0.2', b'2.1', b'3.0', b'3.0.2', b'3.1.1')
PACKET_BYTES = 4096


class Handle(c.Structure):
    _fields_ = [('generation', c.c_uint64), ('id', c.c_uint8 * 16),
                ('size', c.c_uint64), ('modified', c.c_uint64),
                ('attrs', c.c_uint32)]


def build(root, library):
    """Build portable code from the supplied source tree only."""
    src = Path(root) / 'kmod'
    subprocess.run(['cc', '-shared', '-fPIC', '-O2', '-Wall', '-Wextra',
                    '-Werror', '-o', library, src / 'wire.c', src / 'policy.c'],
                   check=True)
    lib = c.CDLL(str(library))
    buf, num = c.c_void_p, c.c_uint
    lib.x_utf16.argtypes = [buf, c.c_char_p]
    lib.x_open.argtypes = [buf, c.c_int, c.c_char_p, num, num]
    lib.x_lease.argtypes = [buf, c.c_int, buf]
    lib.x_io.argtypes = [buf, c.c_int, c.POINTER(Handle), c.c_int, c.c_uint64, num]
    lib.x_close.argtypes = [buf, c.c_int, c.POINTER(Handle)]
    lib.x_parse.argtypes = [c.c_char_p, c.POINTER(num)]
    lib.x_format.argtypes = [num, buf]
    lib.x_format.restype = None
    lib.x_change.argtypes = [c.POINTER(num), num, c.POINTER(num)]
    return lib


def paths():
    """Generate legal relative paths, including root and subdirectory names."""
    yield ''
    for length in (1, 2, 3, 4, 7, 8, 15, 16, 63, 64, 127, 128, 254, 255):
        yield 'x' * length
    yield '\\'.join(['X' * 255] * 4)
    yield 'aa\\Résumé\\café e\u0301.pdf'
    rng = random.Random(SEED)
    symbols = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_ .abcdefghijklmnopqrstuvwxyz'
    extras = ('çéàüÆœøŁß', '日本語测试文件한글', 'δοκιμήПримерالعربية', '😀𐐷𠀀🚀', 'e\u0301')
    for idx in range(12000):
        alphabet = symbols if idx % 2 == 0 else symbols + extras[idx % len(extras)]
        segments = []
        for _ in range(rng.randrange(1, 7)):
            segment = ''.join(rng.choices(alphabet, k=rng.randrange(1, 49)))
            segments.append(segment.strip('. ') or 'test')
        yield '\\'.join(segments)


def compare_packets(libs, func, *args):
    """Return exact bytes used, disallowing reliance on previous buffer data."""
    outputs = []
    for lib, fill in zip(libs, [0x6a, 0x94]):
        body = c.create_string_buffer(PACKET_BYTES)
        c.memset(body, fill, PACKET_BYTES)
        used = getattr(lib, func)(body, *args)
        if used > PACKET_BYTES:
            raise ValueError(f'{func} overflow')
        outputs.append((used, body[:max(used, 0)]))
    assert outputs[0] == outputs[1], (func, args, outputs)
    return outputs[0]


def check_names(libs):
    leases = 0
    key = bytes(range(16))
    for idx, path in enumerate(paths()):
        raw, expected = path.encode('utf-8'), path.encode('utf-16le')
        assert compare_packets(libs, 'x_utf16', raw) == (len(expected), expected)
        for legacy in (0, 1):
            used, packet = compare_packets(libs, 'x_open', legacy, raw,
                                           (0x81, 0x82, 0x100082)[idx % 3],
                                           1 + (idx % 2))
            start = 52 if legacy else 56
            assert packet[start:start+len(expected)] == expected
            assert used == start + len(expected) + (2 if legacy else int(not raw))
            if legacy:
                assert packet[-2:] == b'\x00\x00'
            else:
                extended = []
                for lib in libs:
                    body = c.create_string_buffer(packet, PACKET_BYTES)
                    size = lib.x_lease(body, used, key)
                    assert size == ((used + 7) & ~7) + 56
                    extended.append(body[:size])
                assert extended[0] == extended[1]
                leases += 1
    print(f'PASS {idx+1} paths verified against Python UTF-16LE, '
          f'{2*(idx+1)} CREATE packets, {leases} lease contexts')
    # Confirm conversion failures remain consistent for invalid UTF-8.
    invalid = [b'\x80', b'\xc0\x80', b'\xc2', b'\xe1', b'\xe1\x80',
               b'\xe0\x80\x80', b'\xed\xa0\x80', b'\xf4\x90\x80\x80',
               b'\xf0\x80\x80\x80', b'\xf0\x9f\x8c', b'\xff']
    for suffix in invalid:
        raw = b'test' + suffix
        assert compare_packets(libs, 'x_utf16', raw)[0] == -errno.EILSEQ
        for legacy in (0, 1):
            assert compare_packets(libs, 'x_open', legacy, raw, 0x81, 1)[0] == -errno.EILSEQ
    print(f'PASS {len(invalid)} invalid UTF-8 cases rejected by conversion and both CREATE families')


def check_io(libs):
    handle = Handle()
    handle.id[:] = range(16)
    packets = 0
    for legacy in (0, 1):
        compare_packets(libs, 'x_close', legacy, c.byref(handle))
        for writing in (0, 1):
            for offset in (0, 1, 4095, 65536, 2**32-1, 2**32, 2**50+7):
                for size in (0, 1, 4096, 65535, 65536, 65537, 131072, 1048576, 1048577):
                    used, _ = compare_packets(libs, 'x_io', legacy, c.byref(handle),
                                              writing, offset, size)
                    assert (used > 0) == (0 < size <= (65536 if legacy else 1048576))
                    packets += 1
    print(f'PASS {packets} READ/WRITE cases and two CLOSE packets')


def check_policy(libs):
    def parse(text, error, mask=0):
        for lib in libs:
            result = c.c_uint(0)
            assert lib.x_parse(text, c.byref(result)) == error
            assert result.value == mask

    samples = 0
    for n in range(1, len(DIALECTS)+1):
        for items in permutations(DIALECTS, n):
            mask = sum(1 << DIALECTS.index(item) for item in items)
            parse(b','.join(items), 0, mask)
            samples += 1
    invalid = (b'', b'1.0,', b',1.0', b'1.0,1.0', b' 2.1', b'3.0.0', b'3.2', b'1.0,,2.1')
    for text in invalid:
        parse(text, errno.EINVAL)
    for mask in range(64):
        expected = b','.join(d for i, d in enumerate(DIALECTS) if mask & (1 << i))
        for lib in libs:
            buf = c.create_string_buffer(64)
            lib.x_format(mask, buf)
            assert buf.value == expected
        active = (c.c_uint * 6)(*((mask >> i) & 1 for i in range(6)))
        for requested in range(65):
            expected_rc = (errno.EINVAL if requested in (0, 64) else
                           errno.EBUSY if mask & ~requested else 0)
            for lib in libs:
                current = c.c_uint(63)
                assert lib.x_change(c.byref(current), requested, active) == expected_rc
                assert current.value == (63 if expected_rc else requested)
    print(f'PASS {samples} valid dialect lists, {len(invalid)} rejected lists, '
          '64 format masks, 4160 active/requested mask pairs')


if __name__ == '__main__':
    if len(sys.argv) != 3 or not __debug__:
        sys.exit('Run python3 differential.py old-tree new-tree with assertions enabled')
    with tempfile.TemporaryDirectory() as work:
        pair = [build(root, Path(work) / f'wire{idx}.so')
                for idx, root in enumerate(sys.argv[1:])]
        check_names(pair)
        check_io(pair)
        check_policy(pair)
