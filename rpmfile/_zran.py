"""Low level ctypes binding to the system zlib used by the RPM query index.

The binding exposes the two pieces of functionality that Python's own
:mod:`zlib` module does not provide:

* ``inflate(..., Z_BLOCK)`` stops at deflate block boundaries with every
  consumed byte sitting on a byte boundary, which makes the current stream
  position a valid place to start a *new* raw inflate stream.
* ``inflateSetDictionary`` lets such a new stream rebuild its 32 KiB sliding
  window so back references that reach before the resume point keep working.

This is the same mechanism as the ``zran.c`` example shipped with zlib and
the ``indexed_gzip`` project.  Only raw deflate streams (``windowBits=-15``)
are handled because the gzip envelope is parsed separately.
"""

from __future__ import annotations

import ctypes
import ctypes.util

# zlib flush / return constants
Z_NO_FLUSH = 0
Z_BLOCK = 5

Z_OK = 0
Z_STREAM_END = 1
Z_NEED_DICT = 2
Z_BUF_ERROR = -5
Z_DATA_ERROR = -3
Z_MEM_ERROR = -4
Z_STREAM_ERROR = -2

MAX_WBITS = 15
ZLIB_MAX_WINDOW = 1 << MAX_WBITS  # 32768 bytes


class ZlibError(Exception):
    """Raised when the system zlib library cannot be used or returns an error."""


class _ZStream(ctypes.Structure):
    # Mirrors C ``z_stream``.  ctypes inserts the platform's natural alignment
    # padding automatically (e.g. four bytes after each 32 bit avail_* field on
    # 64 bit platforms), so no explicit pad fields are needed and the same
    # definition works on 32 and 64 bit builds.
    _fields_ = [
        ("next_in", ctypes.c_char_p),
        ("avail_in", ctypes.c_uint),
        ("total_in", ctypes.c_ulong),
        ("next_out", ctypes.c_char_p),
        ("avail_out", ctypes.c_uint),
        ("total_out", ctypes.c_ulong),
        ("msg", ctypes.c_char_p),
        ("state", ctypes.c_void_p),
        ("zalloc", ctypes.c_void_p),
        ("zfree", ctypes.c_void_p),
        ("opaque", ctypes.c_void_p),
        ("data_type", ctypes.c_int),
        ("adler", ctypes.c_ulong),
        ("reserved", ctypes.c_ulong),
    ]


def _load_zlib() -> ctypes.CDLL:
    candidates = ["libz.so.1", "libz.so"]
    found = ctypes.util.find_library("z")
    if found:
        candidates.append(found)
    last_error: Exception | None = None
    for name in candidates:
        try:
            lib = ctypes.CDLL(name)
            break
        except OSError as exc:  # pragma: no cover - depends on host layout
            last_error = exc
    else:  # pragma: no cover - depends on host layout
        raise ZlibError(f"could not load system zlib: {last_error}")

    lib.inflateInit2_.argtypes = [
        ctypes.POINTER(_ZStream),
        ctypes.c_int,
        ctypes.c_char_p,
        ctypes.c_int,
    ]
    lib.inflateInit2_.restype = ctypes.c_int
    lib.inflate.argtypes = [ctypes.POINTER(_ZStream), ctypes.c_int]
    lib.inflate.restype = ctypes.c_int
    lib.inflateEnd.argtypes = [ctypes.POINTER(_ZStream)]
    lib.inflateEnd.restype = ctypes.c_int
    lib.inflateSetDictionary.argtypes = [
        ctypes.POINTER(_ZStream),
        ctypes.c_char_p,
        ctypes.c_uint,
    ]
    lib.inflateSetDictionary.restype = ctypes.c_int
    lib.inflateGetDictionary.argtypes = [
        ctypes.POINTER(_ZStream),
        ctypes.c_char_p,
        ctypes.POINTER(ctypes.c_uint),
    ]
    lib.inflateGetDictionary.restype = ctypes.c_int
    lib.inflatePrime.argtypes = [
        ctypes.POINTER(_ZStream),
        ctypes.c_int,
        ctypes.c_int,
    ]
    lib.inflatePrime.restype = ctypes.c_int
    lib.crc32_combine.argtypes = [
        ctypes.c_ulong,
        ctypes.c_ulong,
        ctypes.c_long,
    ]
    lib.crc32_combine.restype = ctypes.c_ulong
    lib.zlibVersion.restype = ctypes.c_char_p
    return lib


_LIB = _load_zlib()
# Pass the loaded library's own version string so inflateInit2_'s compatibility
# check always sees a version equal to the runtime; the z_stream layout used
# here has been stable across every zlib release that provides these calls.
_ZLIB_VERSION = _LIB.zlibVersion()


class _InflateStream:
    """A raw deflate inflate stream with manual input/output buffer control.

    The caller feeds compressed bytes through :meth:`set_input` and pulls
    decompressed bytes with :meth:`inflate`.  ``consumed_in`` reports how many
    of the supplied input bytes have been fully consumed.
    """

    def __init__(self, window_bits: int = -MAX_WBITS) -> None:
        self._strm = _ZStream()
        rc = _LIB.inflateInit2_(
            ctypes.byref(self._strm),
            window_bits,
            _ZLIB_VERSION,
            ctypes.sizeof(_ZStream),
        )
        if rc != Z_OK:
            raise ZlibError(f"inflateInit2_ failed with code {rc}")
        self._input: bytes | None = None
        self._initialized = True

    def close(self) -> None:
        if self._initialized:
            _LIB.inflateEnd(ctypes.byref(self._strm))
            self._initialized = False

    def __enter__(self) -> "_InflateStream":
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def set_dictionary(self, window: bytes) -> None:
        if not window:
            return
        rc = _LIB.inflateSetDictionary(
            ctypes.byref(self._strm), window, len(window)
        )
        if rc != Z_OK:
            raise ZlibError(f"inflateSetDictionary failed with code {rc}")

    def get_dictionary(self) -> bytes:
        buf = ctypes.create_string_buffer(ZLIB_MAX_WINDOW)
        length = ctypes.c_uint(ZLIB_MAX_WINDOW)
        rc = _LIB.inflateGetDictionary(
            ctypes.byref(self._strm),
            ctypes.cast(buf, ctypes.c_char_p),
            ctypes.byref(length),
        )
        if rc != Z_OK:
            raise ZlibError(f"inflateGetDictionary failed with code {rc}")
        # zlib writes the number of copied bytes back through ``length``.
        return buf.raw[: length.value]

    @property
    def at_block_boundary(self) -> bool:
        """True after an inflate(Z_BLOCK) call stopped at a block boundary."""
        # Bit 7 of data_type is set by inflate when the current flush stop is
        # on a deflate block boundary; bits 0-3 carry the last block type.
        return bool(self._strm.data_type & 0x80)

    @property
    def unused_bits(self) -> int:
        """Unused low-order bits in the last consumed input byte (0..7)."""
        return self._strm.data_type & 0x7

    def prime(self, bits: int, value: int) -> None:
        """Insert leading bits before the next inflate() call (raw only)."""
        rc = _LIB.inflatePrime(ctypes.byref(self._strm), bits, value)
        if rc != Z_OK:
            raise ZlibError(f"inflatePrime failed with code {rc}")

    def set_input(self, data: bytes) -> None:
        # Keep a reference on the Python bytes object for the duration of
        # inflate calls by stashing it on the instance.
        self._input = data
        self._strm.next_in = ctypes.c_char_p(data)
        self._strm.avail_in = len(data)

    @property
    def consumed_in(self) -> int:
        if self._input is None:
            return 0
        return len(self._input) - self._strm.avail_in

    def inflate(self, out_capacity: int, flush: int) -> tuple[bytes, int]:
        """Run one inflate iteration.

        Returns ``(produced_bytes, zlib_return_code)``.
        """
        out = ctypes.create_string_buffer(out_capacity)
        # Keep the buffer alive for as long as the z_stream may reference it.
        self._out_buf = out
        self._strm.next_out = ctypes.cast(out, ctypes.c_char_p)
        self._strm.avail_out = out_capacity
        rc = _LIB.inflate(ctypes.byref(self._strm), flush)
        produced = out_capacity - self._strm.avail_out
        return out.raw[:produced], rc


def crc32_combine(crc1: int, crc2: int, len2: int) -> int:
    """Combine two running CRC32 values (exposed from system zlib).

    Returns the CRC32 that would result from processing the concatenation of
    the two byte sequences, given each one's CRC and the second length.
    """
    return int(_LIB.crc32_combine(crc1 & 0xFFFFFFFF, crc2 & 0xFFFFFFFF, len2))
