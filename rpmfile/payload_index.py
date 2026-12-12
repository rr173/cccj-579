"""Persistent random-access query index for single-member gzip ``newc`` RPMs.

Registration (:func:`build_payload_index`) streams through an immutable local
RPM once, fully validating the RPM structure, the single gzip member (header,
deflate stream and the CRC32/size trailer) and the ``newc`` CPIO payload, and
cross checks the payload against the RPM header directory.  On success it
writes a self-contained binary index.  A later process can reopen that index
with only the original RPM at hand and answer byte-range queries without
decompressing anything before the requested region.

Random access uses the same technique as zlib's ``zran.c`` example: access
points are recorded at deflate block boundaries and hold the compressed byte
offset plus the 1..7 leading bits inside that byte, the uncompressed offset,
the 32 KiB sliding window and a cumulative CRC32 of the payload up to that
point.  A query resumes at the latest preceding point with
``inflatePrime`` / ``inflateSetDictionary`` and only decompresses the
intervening output.  Every returned range is validated against a trusted CRC
boundary (the next access point's cumulative CRC, combined with
``crc32_combine``, or the gzip member CRC at the stream end), so corrupted RPM
bytes are rejected rather than delivered, while each query still reads a small
bounded amount of the original RPM regardless of how large the package is.
"""

from __future__ import annotations

import hashlib
import io
import os
import struct
import zlib

from ._zran import (
    _InflateStream,
    crc32_combine,
    Z_BLOCK,
    Z_OK,
    Z_STREAM_END,
    Z_BUF_ERROR,
)
from . import select_export as se

__all__ = [
    "build_payload_index",
    "open_payload_index",
    "PayloadIndex",
    "PayloadIndexError",
    "IndexFormatError",
    "RPMNotFoundError",
]

# ---------------------------------------------------------------------------
# Errors
# ---------------------------------------------------------------------------


class PayloadIndexError(se.ExportError):
    """Base class for payload-index registration/query failures."""

    category = "payload-index"


class IndexFormatError(PayloadIndexError):
    """The on-disk index is truncated, corrupt or internally inconsistent."""

    category = "index-format"


class RPMNotFoundError(PayloadIndexError):
    """A query references a path that is not a regular file in the index."""

    category = "path-not-found"


# ---------------------------------------------------------------------------
# Tunables and on-disk format
# ---------------------------------------------------------------------------

#: Target uncompressed spacing between deflate access points.
DEFAULT_SPAN = 1 << 20  # 1 MiB
#: Compressed input chunk fed to inflate while building the index.
_BUILD_CHUNK = 1 << 17  # 128 KiB
#: Compressed chunk read from the RPM while serving a query.
_QUERY_CHUNK = 1 << 17  # 128 KiB
#: Hard ceiling on compressed bytes read from the RPM for one query.
READ_BUDGET = 1 << 22  # 4 MiB
#: Sliding window size for a 32K deflate window.
_WINSIZE = 1 << 15

_INDEX_MAGIC = b"RPMQIDX1"  # 8 bytes
# Header (little endian): magic(8) version(H) flags(H) rpm_size(Q)
# payload_gz_off(Q) deflate_off(Q) deflate_len(Q) total_out(Q)
# gz_crc(I) gz_isize(I) npoints(I) nfiles(I)
_HEADER = struct.Struct("<8sHHQQQQQIIII")
assert _HEADER.size == 68
# Access point: comp_off(Q) bits(B) winlen(H) uncomp_off(Q) crc32(I).  One
# byte of padding aligns winlen, giving a 23 byte record; winlen window bytes
# follow (zero at the origin, up to 32 KiB).  crc32 is the running gzip CRC32
# over the first uncomp_off payload bytes and anchors per-query verification.
_POINT_HEAD = struct.Struct("<QBHQI")
assert _POINT_HEAD.size == 23
# File record: kind(B) pad(B) path_len(H) size(Q) body_off(Q) group(Q)
_FILE_REC = struct.Struct("<BBHQQQ")
_TRAILER_LEN = 32  # SHA-256 over everything preceding the trailer

_KIND_FILE = 1
_KIND_DIR = 2


# ---------------------------------------------------------------------------
# Bounded raw reader
# ---------------------------------------------------------------------------


class _MeteredReader:
    """Binary reader that counts every byte read from the source.

    A fresh meter counts from zero; :meth:`reset` restarts the counter for an
    independent query while the per-query budget stays in force.  Reads beyond
    *budget* cumulative bytes since the last reset raise, so a single query can
    never silently violate the read contract.  ``read_exact`` raises a
    truncation error if the source ends early.
    """

    def __init__(self, fileobj, budget=READ_BUDGET):
        self._f = fileobj
        self._budget = budget
        self.bytes_read = 0       # RPM bytes billed for the current operation

    def reset(self):
        self.bytes_read = 0

    def read(self, n):
        if n < 0:
            raise ValueError("bounded reads only")
        if n == 0:
            return b""
        if self.bytes_read + n > self._budget:
            raise PayloadIndexError(
                "query exceeded the %d byte read budget" % self._budget
            )
        data = self._f.read(n)
        self.bytes_read += len(data)
        return data

    def read_exact(self, n, what):
        data = self.read(n)
        if len(data) != n:
            raise se.TruncatedPayloadError(
                "unexpected end while reading %s" % what
            )
        return data

    def seek(self, pos):
        # Seeking does not count as reading; only bytes actually returned by
        # read() are billed.
        return self._f.seek(pos)

    def tell(self):
        return self._f.tell()


# ---------------------------------------------------------------------------
# Single-member gzip envelope parsing
# ---------------------------------------------------------------------------


def _parse_gzip_header(reader):
    """Parse one gzip member header; return the offset of the deflate stream.

    Only the subset of flags used by RPM payloads is accepted; extra fields are
    parsed structurally so any well-formed member works, while reserved flags
    are rejected.
    """
    start = reader.tell()
    fixed = reader.read_exact(10, "gzip header")
    if fixed[:2] != b"\x1f\x8b":
        raise se.GzipFormatError("payload does not start with gzip magic", offset=start)
    if fixed[2] != 8:
        raise se.GzipFormatError(
            "unsupported gzip compression method %d" % fixed[2], offset=start
        )
    flg = fixed[3]
    if flg & 0xE0:  # bits 5,6,7 are reserved
        raise se.GzipFormatError("gzip header uses reserved flag bits", offset=start)
    FTEXT, FHCRC, FEXTRA, FNAME, FCOMMENT = 1, 2, 4, 8, 16

    if flg & FEXTRA:
        xlen_bytes = reader.read_exact(2, "gzip extra field length")
        xlen = struct.unpack("<H", xlen_bytes)[0]
        if xlen:
            reader.read_exact(xlen, "gzip extra field")
    if flg & FNAME:
        _skip_nul_terminated(reader, "gzip original name")
    if flg & FCOMMENT:
        _skip_nul_terminated(reader, "gzip comment")
    if flg & FHCRC:
        reader.read_exact(2, "gzip header CRC")
    del FTEXT
    return reader.tell()


def _skip_nul_terminated(reader, what):
    # Read byte by byte up to a sane bound; gzip header strings are short and
    # the metered reader still bills every byte.
    bound = 1 << 20
    for _ in range(bound):
        b = reader.read(1)
        if not b:
            raise se.TruncatedPayloadError("unterminated %s" % what)
        if b == b"\x00":
            return
    raise se.GzipFormatError("%s exceeds %d bytes" % (what, bound))


# ---------------------------------------------------------------------------
# Build-time streaming deflate reader with zran access points
# ---------------------------------------------------------------------------


class _BuildingReader:
    """Decompressed stream over one raw deflate member, building an index.

    Wraps a metered raw reader positioned at the deflate stream.  Produces
    decompressed bytes on demand (the CPIO parser pulls them), records zran
    access points roughly every *span* output bytes, and incrementally runs the
    gzip CRC32.  On reaching the deflate stream end it reads and validates the
    gzip trailer and rejects any second member or non-NUL trailing bytes.
    """

    def __init__(self, reader, deflate_off, span):
        self._raw = reader
        self._deflate_off = deflate_off
        self._span = span
        self._strm = _InflateStream()  # raw, windowBits=-15
        self._buf = bytearray()
        self._out_pos = 0          # decompressed bytes delivered
        self._total_out = 0        # decompressed bytes produced by inflate
        self._comp_in = 0          # compressed bytes consumed (absolute)
        self._eof = False
        self._crc = 0
        # Origin point: (comp_off, bits, uncomp_off, window, cumulative CRC32).
        # The CRC covers the first uncomp_off bytes of the payload; it is zero
        # at the origin just like an empty zlib.crc32 running value.
        self.points = [(0, 0, 0, b"", 0)]
        self._last_point_out = 0
        self.gz_crc = 0
        self.gz_isize = 0
        self.deflate_len = 0
        self.total_out = 0

    def tell(self):
        return self._out_pos

    def close(self):
        """Release the underlying inflate stream (safe to call repeatedly)."""
        if self._strm is not None:
            try:
                self._strm.close()
            finally:
                self._strm = None

    def read(self, n):
        if n is None or n < 0:
            raise ValueError("bounded reads only")
        if n == 0:
            return b""
        while len(self._buf) < n and not self._eof:
            self._pump()
        data = bytes(self._buf[:n])
        del self._buf[:n]
        self._out_pos += len(data)
        return data

    def _pump(self):
        strm = self._strm
        if strm is None:
            raise se.TruncatedPayloadError("deflate reader was already closed")
        # Only refill when inflate has fully consumed the previous chunk.  A
        # chunk may already contain the end-of-stream marker, in which case we
        # must not read past it: inflate reports Z_STREAM_END on the call below
        # while bytes for the gzip trailer stay unread in the source.
        if strm._strm.avail_in == 0:
            piece = self._raw.read(_BUILD_CHUNK)
            if not piece:
                # The source is exhausted between inflate calls.  One call with
                # no input lets inflate confirm (or deny) a clean stream end.
                strm.set_input(b"")
                _, rc = strm.inflate(1, Z_BLOCK)
                if rc != Z_STREAM_END:
                    raise se.TruncatedPayloadError(
                        "deflate stream ended without an end-of-stream record"
                    )
                self._finish(rc)
                return
            strm.set_input(piece)

        c0 = strm.consumed_in
        produced, rc = strm.inflate(1 << 16, Z_BLOCK)
        self._comp_in += strm.consumed_in - c0
        if produced:
            self._crc = zlib.crc32(produced, self._crc)
            self._buf += produced
            self._total_out += len(produced)

        if rc == Z_STREAM_END:
            self._finish(rc)
            return
        if rc not in (Z_OK, Z_BUF_ERROR):
            raise se.GzipFormatError("deflate error code %d" % rc)

        # Record an access point at a real block boundary once the output span
        # is large enough.  Mirror zran: bit7 = end-of-block, bit6 = last block.
        dt = strm._strm.data_type
        if (
            (dt & 128)
            and not (dt & 64)
            and (produced or (strm.consumed_in - c0))
            and self._total_out - self._last_point_out > self._span
        ):
            bits = dt & 7
            self.points.append(
                (
                    self._comp_in,
                    bits,
                    self._total_out,
                    strm.get_dictionary(),
                    self._crc & 0xFFFFFFFF,
                )
            )
            self._last_point_out = self._total_out

    def _finish(self, rc):
        if self._eof:
            return
        if rc != Z_STREAM_END:
            raise se.GzipFormatError("deflate stream did not end cleanly")
        self.deflate_len = self._comp_in
        self.total_out = self._total_out

        # The last compressed chunk may also contain the gzip trailer and
        # padding, so the source read position cannot be trusted here.  Seek
        # explicitly to the byte right after the consumed deflate stream.
        trailer_pos = self._deflate_off + self._comp_in
        self._raw.seek(trailer_pos)
        trailer = self._raw.read_exact(8, "gzip trailer")
        self.gz_crc, self.gz_isize = struct.unpack("<II", trailer)
        if self._crc & 0xFFFFFFFF != self.gz_crc:
            raise se.GzipFormatError(
                "gzip CRC32 mismatch: computed %08x expected %08x"
                % (self._crc & 0xFFFFFFFF, self.gz_crc)
            )
        if self._total_out & 0xFFFFFFFF != self.gz_isize:
            raise se.GzipFormatError(
                "gzip ISIZE mismatch: computed %d expected %d"
                % (self._total_out & 0xFFFFFFFF, self.gz_isize)
            )

        # Exactly one member: only NUL padding may follow.  Seek past the
        # trailer first, since the previous chunk could have buffered ahead.
        # Drain in bounded chunks (the build meter is unlimited) so arbitrarily
        # large legitimate NUL padding is handled without a single huge read.
        self._raw.seek(trailer_pos + 8)
        while True:
            rest = self._raw.read(1 << 20)
            if not rest:
                break
            if rest != b"\x00" * len(rest):
                raise se.GzipFormatError(
                    "non-NUL bytes or a second gzip member after the payload"
                )
        self._eof = True
        self._strm.close()


# ---------------------------------------------------------------------------
# Build (registration)
# ---------------------------------------------------------------------------


def _iter_cpio(reader):
    """Yield every :class:`se._CpioEntry` from a decompressed newc stream.

    Regular-file bodies are consumed (and CRC checked by the caller through
    the reader) but not retained.
    """
    entries = {}
    groups = {}

    def on_regular(entry):
        # Drain the declared body so the reader stays positioned correctly and
        # the gzip CRC covers every payload byte.
        remaining = entry.size
        while remaining:
            chunk = reader.read(min(1 << 20, remaining))
            if not chunk:
                raise se.TruncatedPayloadError(
                    "file body is truncated",
                    path=entry.path,
                    offset=entry.data_offset,
                )
            remaining -= len(chunk)

    while True:
        entry = se._read_cpio_record(reader, on_regular)
        if entry is None:
            break
        if entry.path in entries:
            raise se.ConsistencyError(
                "duplicate path in CPIO payload", path=entry.path
            )
        entries[entry.path] = entry
        groups.setdefault((*entry.dev, entry.ino), []).append(entry)
    se._drain_nul_padding(reader)
    return entries, groups


def build_payload_index(rpm, index_path, *, span=DEFAULT_SPAN):
    """Register an immutable local RPM and write its binary query index.

    The RPM must contain a single gzip member wrapping a ``newc`` CPIO payload
    with only directories and regular files.  The whole RPM structure, the
    gzip integrity (header, deflate stream, CRC32 and size trailer) and the
    header/payload consistency are verified before the index is published.

    On any failure the target path is left untouched (the index is written to
    a temporary file and atomically renamed only after full success).

    Parameters
    ----------
    rpm:
        Path to the local RPM, or a seekable binary file object.
    index_path:
        Destination path for the binary index.
    span:
        Target uncompressed spacing between random-access points.  Smaller
        values trade index size for faster queries; the default is 1 MiB.

    Raises
    ------
    PayloadIndexError / :class:`se.ExportError`:
        On any malformed, truncated, inconsistent or unsupported input.
    """
    if span < 1:
        raise ValueError("span must be a positive integer")
    index_path = os.fspath(index_path)
    out_dir = os.path.dirname(os.path.abspath(index_path))
    if not os.path.isdir(out_dir):
        raise PayloadIndexError("index directory does not exist: %s" % out_dir)

    source, owns = se._open_source(rpm, None)
    tmp_path = None
    builder = None
    try:
        source.seek(0)
        directory = se._parse_rpm(source)
        payload_gz_off = directory.payload_offset

        source.seek(0, os.SEEK_END)
        rpm_size = source.tell()
        source.seek(payload_gz_off)

        # Registration reads the whole RPM by design; only queries are
        # bounded, so give the build an effectively unlimited meter.
        raw = _MeteredReader(source, budget=(1 << 63) - 1)
        deflate_off = _parse_gzip_header(raw)

        builder = _BuildingReader(raw, deflate_off, span)
        payload_entries, payload_groups = _iter_cpio(builder)
        if not builder._eof:
            # _iter_cpio stopped before the gzip member ended: the payload is
            # missing its trailer or carries extra records past TRAILER.
            raise se.TruncatedPayloadError(
                "CPIO payload ended before the gzip stream completed"
            )

        # Full structural cross validation (paths, sizes, modes, hard links).
        se.cross_validate_directory(directory, payload_entries, payload_groups)

        files = _resolve_files(directory, payload_entries, payload_groups)
        tmp_fd, tmp_path = _make_tmp(out_dir)
        try:
            _write_index(
                tmp_fd,
                rpm_size=rpm_size,
                payload_gz_off=payload_gz_off,
                deflate_off=deflate_off,
                deflate_len=builder.deflate_len,
                total_out=builder.total_out,
                gz_crc=builder.gz_crc,
                gz_isize=builder.gz_isize,
                points=builder.points,
                files=files,
            )
        except BaseException:
            os.close(tmp_fd)
            raise
        os.close(tmp_fd)
        os.replace(tmp_path, index_path)
        tmp_path = None
    finally:
        if builder is not None:
            builder.close()
        if tmp_path is not None:
            try:
                os.unlink(tmp_path)
            except FileNotFoundError:
                pass
        if owns:
            source.close()


def _make_tmp(out_dir):
    import tempfile

    return tempfile.mkstemp(prefix=".rpmquery-idx-", dir=out_dir)


def _resolve_files(directory, payload_entries, payload_groups):
    """Build the per-path records stored in the index.

    Hard-linked paths all resolve to the same logical body: the uncompressed
    offset of the unique body-holding payload record and the shared logical
    size from the header directory.  Directories are recorded as such so that
    queries can reject them instead of treating them as empty files.
    """
    # body offset per hard-link identity (only non-empty groups have a body)
    body_off_by_key = {}
    for key, members in payload_groups.items():
        regs = [m for m in members if m.kind == "reg"]
        if not regs:
            continue
        holder = next((m for m in regs if m.has_body), None)
        logical = directory.records[regs[0].path]["size"]
        if logical > 0:
            if holder is None:
                raise se.ConsistencyError(
                    "non-empty hard-link group has no body holder",
                    path=regs[0].path,
                )
            body_off_by_key[key] = holder.data_offset
        else:
            # Zero-length regular files have no body; offset 0 is harmless.
            body_off_by_key[key] = 0

    files = {}
    for canon, hrec in directory.records.items():
        pentry = payload_entries[canon]
        key = (*pentry.dev, pentry.ino)
        # The header directory's per-file arrays cover regular files; every
        # member here is therefore a regular file in the supported subset.
        if pentry.kind != "reg":
            raise se.ConsistencyError(
                "header file record is not a regular file", path=canon
            )
        files[canon] = (
            _KIND_FILE,
            hrec["size"],
            body_off_by_key.get(key, 0),
            key,
        )

    # Directories live in the header dirnames set rather than the per-file
    # arrays.  Record them too (with their payload identity) so a query can
    # distinguish "directory" from "missing path".  The root "/" is implicit
    # and not part of the validated path set, so it is excluded.
    for canon in directory.header_dirs:
        pentry = payload_entries[canon]
        if pentry.kind != "dir":
            raise se.ConsistencyError(
                "header directory is not a directory in the payload",
                path=canon,
            )
        key = (*pentry.dev, pentry.ino)
        files[canon] = (_KIND_DIR, 0, 0, key)
    return files


# ---------------------------------------------------------------------------
# Index serialization
# ---------------------------------------------------------------------------


def _write_index(
    fd,
    *,
    rpm_size,
    payload_gz_off,
    deflate_off,
    deflate_len,
    total_out,
    gz_crc,
    gz_isize,
    points,
    files,
):
    hasher = hashlib.sha256()

    def emit(blob):
        hasher.update(blob)
        os.write(fd, blob)

    header = _HEADER.pack(
        _INDEX_MAGIC,
        1,  # version
        0,  # flags
        rpm_size,
        payload_gz_off,
        deflate_off,
        deflate_len,
        total_out,
        gz_crc,
        gz_isize,
        len(points),
        len(files),
    )
    emit(header)

    for comp_off, bits, uncomp_off, window, point_crc in points:
        if not (0 <= bits <= 7):
            raise IndexFormatError("access point bits out of range")
        winlen = len(window)
        if winlen > _WINSIZE:
            raise IndexFormatError("window larger than 32 KiB")
        emit(_POINT_HEAD.pack(comp_off, bits, winlen, uncomp_off, point_crc))
        if winlen:
            emit(window)

    for path in sorted(files):
        kind, size, body_off, (dma, dmi, ino) = files[path]
        key = _encode_group(dma, dmi, ino)
        path_bytes = path.encode("utf-8")
        if len(path_bytes) > 0xFFFF:
            raise IndexFormatError("path too long for index record")
        emit(_FILE_REC.pack(kind, 0, len(path_bytes), size, body_off, key))
        emit(path_bytes)

    digest = hasher.digest()
    os.write(fd, digest)
    if len(digest) != _TRAILER_LEN:
        raise IndexFormatError("internal digest length error")


def _encode_group(devmajor, devminor, ino):
    # Pack the newc identity into an unsigned 64 bit value: 16/16/32 bits.
    in_range = (
        0 <= devmajor <= 0xFFFF
        and 0 <= devminor <= 0xFFFF
        and 0 <= ino <= 0xFFFFFFFF
    )
    if not in_range:
        raise IndexFormatError("hard-link identity out of encodable range")
    return (devmajor << 48) | (devminor << 32) | ino


def _decode_group(key):
    return (key >> 48) & 0xFFFF, (key >> 32) & 0xFFFF, key & 0xFFFFFFFF


# ---------------------------------------------------------------------------
# Index loading and querying
# ---------------------------------------------------------------------------


class _IndexData:
    __slots__ = (
        "rpm_size",
        "payload_gz_off",
        "deflate_off",
        "deflate_len",
        "total_out",
        "gz_crc",
        "gz_isize",
        "points",
        "files",
    )

    def __init__(self):
        self.points = []
        self.files = {}


def _load_index(index_path):
    with io.open(os.fspath(index_path), "rb") as f:
        blob = f.read()
    if len(blob) < _HEADER.size + _TRAILER_LEN:
        raise IndexFormatError("index is too small to be valid")
    body, digest = blob[:-_TRAILER_LEN], blob[-_TRAILER_LEN:]
    if hashlib.sha256(body).digest() != digest:
        raise IndexFormatError("index checksum mismatch (corrupt or truncated)")

    pos = 0
    try:
        (
            magic,
            version,
            flags,
            rpm_size,
            payload_gz_off,
            deflate_off,
            deflate_len,
            total_out,
            gz_crc,
            gz_isize,
            npoints,
            nfiles,
        ) = _HEADER.unpack_from(body, pos)
    except struct.error as exc:
        raise IndexFormatError("malformed index header: %s" % exc)
    pos += _HEADER.size
    if magic != _INDEX_MAGIC:
        raise IndexFormatError("bad index magic")
    if version != 1 or flags != 0:
        raise IndexFormatError("unsupported index version/flags")
    if npoints < 1 or nfiles < 0:
        raise IndexFormatError("implausible index counts")
    # Internal layout consistency.
    if rpm_size == 0 or payload_gz_off >= rpm_size:
        raise IndexFormatError("payload offset outside the RPM")
    if not (payload_gz_off <= deflate_off <= payload_gz_off + deflate_len):
        raise IndexFormatError("inconsistent gzip/deflate offsets")
    if deflate_len == 0 or deflate_off + deflate_len + 8 > rpm_size:
        raise IndexFormatError("deflate extent runs past the RPM")
    if total_out == 0 and nfiles:
        raise IndexFormatError("non-empty file table but empty payload")

    data = _IndexData()
    data.rpm_size = rpm_size
    data.payload_gz_off = payload_gz_off
    data.deflate_off = deflate_off
    data.deflate_len = deflate_len
    data.total_out = total_out
    data.gz_crc = gz_crc
    data.gz_isize = gz_isize

    last_uncomp = -1
    last_comp = -1
    for i in range(npoints):
        if pos + _POINT_HEAD.size > len(body):
            raise IndexFormatError("access point head runs past index end")
        comp_off, bits, winlen, uncomp_off, point_crc = _POINT_HEAD.unpack_from(
            body, pos
        )
        pos += _POINT_HEAD.size
        if pos + winlen > len(body):
            raise IndexFormatError("access point window runs past index end")
        window = bytes(body[pos : pos + winlen])
        pos += winlen
        if not (0 <= bits <= 7):
            raise IndexFormatError("access point bits out of range")
        if winlen > _WINSIZE:
            raise IndexFormatError("access point window too large")
        if uncomp_off <= last_uncomp or comp_off < last_comp:
            raise IndexFormatError("access points are not ordered")
        if comp_off > deflate_len or uncomp_off > total_out:
            raise IndexFormatError("access point points outside the deflate stream")
        if i == 0 and (
            comp_off != 0
            or bits != 0
            or uncomp_off != 0
            or winlen != 0
            or point_crc != 0
        ):
            raise IndexFormatError("first access point must be the stream origin")
        last_uncomp, last_comp = uncomp_off, comp_off
        data.points.append((comp_off, bits, uncomp_off, window, point_crc))

    for _ in range(nfiles):
        if pos + _FILE_REC.size > len(body):
            raise IndexFormatError("file record runs past index end")
        kind, _pad, path_len, size, body_off, group = _FILE_REC.unpack_from(body, pos)
        pos += _FILE_REC.size
        if kind not in (_KIND_FILE, _KIND_DIR):
            raise IndexFormatError("unknown file record kind %d" % kind)
        if pos + path_len > len(body):
            raise IndexFormatError("file path runs past index end")
        path = body[pos : pos + path_len].decode("utf-8", "strict")
        pos += path_len
        if path in data.files:
            raise IndexFormatError("duplicate path in index: %s" % path)
        if body_off > total_out or size > total_out:
            raise IndexFormatError("file record offset/size out of payload range")
        if kind == _KIND_FILE and body_off + size > total_out:
            raise IndexFormatError("file body extends past payload end")
        data.files[path] = (kind, size, body_off, _decode_group(group))

    if pos != len(body):
        raise IndexFormatError("trailing garbage inside index")
    return data


class PayloadIndex:
    """A reopened query index bound to its original (immutable) RPM.

    Every byte read from the RPM is metered; opening (size + gzip envelope
    verification) plus one :meth:`read_range` call never exceeds
    :data:`READ_BUDGET` cumulative bytes.
    """

    def __init__(self, rpm, index_path):
        self._data = _load_index(index_path)
        source, owns = se._open_source(rpm, None)
        self._source = source
        self._owns = owns
        self._meter = _MeteredReader(source)
        # Fixed number of RPM bytes a cold process spends proving the gzip
        # envelope (10 byte header + 8 byte CRC/size trailer) before any query.
        self._open_overhead = 0
        try:
            source.seek(0, os.SEEK_END)
            actual_size = source.tell()
            if actual_size != self._data.rpm_size:
                raise IndexFormatError(
                    "RPM size %d does not match index record %d"
                    % (actual_size, self._data.rpm_size)
                )
            self._verify_gzip_envelope()
            self._open_overhead = self._meter.bytes_read
        except BaseException:
            self.close()
            raise

    def _verify_gzip_envelope(self):
        """Cheap bounded check that the gzip header and trailer still match."""
        d = self._data
        m = self._meter
        m.seek(d.payload_gz_off)
        head = m.read(10)
        if len(head) < 10 or head[:2] != b"\x1f\x8b" or head[2] != 8:
            raise IndexFormatError("RPM gzip header no longer matches index")
        # Trailer: 8 bytes immediately after the deflate stream.
        m.seek(d.deflate_off + d.deflate_len)
        trailer = m.read(8)
        if len(trailer) != 8:
            raise se.TruncatedPayloadError("RPM gzip trailer is missing")
        crc, isize = struct.unpack("<II", trailer)
        if crc != d.gz_crc or isize != d.gz_isize:
            raise IndexFormatError("RPM gzip trailer does not match index")

    @property
    def bytes_read(self):
        """RPM bytes billed for the current/most recent query.

        This includes the fixed gzip-envelope overhead that a cold process
        pays on open, so the value models a complete "open then query"
        operation and is bounded by :data:`READ_BUDGET`.
        """
        return self._meter.bytes_read

    def close(self):
        if getattr(self, "_owns", False) and self._source is not None:
            self._source.close()
        self._source = None
        self._meter = None

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()
        return False

    # -- introspection -----------------------------------------------------

    def names(self):
        """Return the sorted list of indexed absolute paths."""
        return sorted(self._data.files)

    def is_directory(self, path):
        rec = self._data.files.get(path)
        return rec is not None and rec[0] == _KIND_DIR

    def exists(self, path):
        return path in self._data.files

    def size(self, path):
        """Logical size of a regular-file path; directories raise."""
        kind, size, _off, _group = self._record(path)
        if kind != _KIND_FILE:
            raise RPMNotFoundError(
                "path is a directory, not a file: %s" % path, path=path
            )
        return size

    def _record(self, path):
        if not isinstance(path, str):
            raise RPMNotFoundError("path must be a string, got %r" % (path,))
        rec = self._data.files.get(path)
        if rec is None:
            raise RPMNotFoundError("path not found in index: %s" % path, path=path)
        return rec

    # -- query -------------------------------------------------------------

    def read_range(self, path, start, length):
        """Return up to *length* bytes of *path* beginning at *start*.

        Fewer bytes are returned when the read reaches the logical end of the
        file; reading at or past the end returns ``b""``.  Unknown paths and
        directories raise :class:`RPMNotFoundError`.  *start* and *length*
        must be non-negative integers.
        """
        if isinstance(start, bool) or not isinstance(start, int) or start < 0:
            raise ValueError("start must be a non-negative integer")
        if (
            isinstance(length, bool)
            or not isinstance(length, int)
            or length < 0
        ):
            raise ValueError("length must be a non-negative integer")
        if length == 0:
            # Still validate the path.
            self._record(path)
            return b""

        kind, file_size, body_off, _group = self._record(path)
        if kind != _KIND_FILE:
            raise RPMNotFoundError(
                "cannot read bytes from a directory: %s" % path, path=path
            )
        if start >= file_size:
            return b""
        want = min(length, file_size - start)
        target = body_off + start  # absolute offset in the uncompressed payload
        return self._extract(target, want)

    def _extract(self, uncomp_target, want):
        d = self._data
        # Reset to a fresh per-query allowance that still includes the
        # envelope-verification reads a cold process must pay at open time.
        # On a long-lived index those bytes were read once during __init__ and
        # are re-added here as the fixed open overhead, so every logical
        # "open then query" operation is bounded identically.
        self._meter.bytes_read = self._open_overhead

        need_end = uncomp_target + want

        # Locate the access point at or before the target (the resume point)
        # and the first later anchor whose uncompressed offset covers the end
        # of the requested region.  Verifying through that anchor validates
        # every returned byte while keeping the decompressed span close to one
        # access-point spacing; only the final span falls through to the stream
        # end (gzip CRC).
        point_index = 0
        for i, cand in enumerate(d.points):
            if cand[2] <= uncomp_target:
                point_index = i
            else:
                break
        point = d.points[point_index]
        verify_index = None
        for j in range(point_index + 1, len(d.points)):
            if d.points[j][2] >= need_end:
                verify_index = j
                break
        next_anchor = d.points[verify_index] if verify_index is not None else None
        comp_off, bits, point_out, window, point_crc = point

        # Verification boundary in absolute uncompressed coordinates.
        verify_out = (
            next_anchor[2] if next_anchor is not None else d.total_out
        )

        raw = self._meter
        read_start = d.deflate_off + comp_off - (1 if bits else 0)
        raw.seek(read_start)
        strm = _InflateStream()
        local_crc = 0
        produced_len = 0
        try:
            if bits:
                partial = raw.read_exact(1, "deflate leading bits byte")[0]
                strm.prime(bits, partial >> (8 - bits))
            if window:
                strm.set_dictionary(window)

            # Feed compressed bytes beginning at comp_off.
            raw.seek(d.deflate_off + comp_off)
            skip = uncomp_target - point_out
            out = bytearray()
            # Decompress at least through the verification boundary so the
            # returned bytes are always inside a CRC-checked span.
            needed = max(skip + want, verify_out - point_out)
            reached_end = False
            while len(out) < needed:
                if strm._strm.avail_in == 0:
                    piece = raw.read(_QUERY_CHUNK)
                    if not piece:
                        strm.set_input(b"")
                        _, rc = strm.inflate(1, 0)
                        if rc != Z_STREAM_END:
                            raise se.TruncatedPayloadError(
                                "deflate stream ended before payload offset"
                            )
                        reached_end = True
                        break
                    strm.set_input(piece)
                produced, rc = strm.inflate(1 << 16, 0)
                if produced:
                    local_crc = zlib.crc32(produced, local_crc)
                    produced_len += len(produced)
                    out += produced
                if rc == Z_STREAM_END:
                    reached_end = True
                    break
                if rc not in (Z_OK, Z_BUF_ERROR):
                    raise se.GzipFormatError(
                        "deflate error while serving query: code %d" % rc
                    )
                if rc == Z_BUF_ERROR and not produced:
                    continue
        finally:
            strm.close()

        if len(out) < skip:
            raise se.TruncatedPayloadError(
                "payload ended before requested offset"
            )

        # Integrity verification.  The CRC stored at an access point covers the
        # payload from its start up to that point, so combine the resume
        # point's trusted CRC with the CRC of exactly the bytes produced up to
        # a verification boundary (an anchor or the stream end).
        if reached_end or verify_out == d.total_out:
            # Ran to the end of the deflate stream: compare against the gzip
            # member CRC recorded in the index.
            if produced_len + point_out != d.total_out:
                raise IndexFormatError(
                    "decompressed length does not match the indexed payload"
                )
            global_crc = crc32_combine(point_crc, local_crc, produced_len)
            if global_crc != d.gz_crc:
                raise IndexFormatError(
                    "payload CRC32 mismatch: the RPM bytes do not match the index"
                )
        else:
            # Verify the exact prefix ending at the next anchor point.  inflate
            # may have produced a few bytes beyond it in one call, so compute
            # the prefix CRC over precisely span_len bytes rather than all out.
            anchor_out = next_anchor[2]
            span_len = anchor_out - point_out
            if produced_len < span_len:
                raise se.TruncatedPayloadError(
                    "payload ended before the verification anchor"
                )
            prefix_crc = zlib.crc32(bytes(out[:span_len])) & 0xFFFFFFFF
            anchor_crc = crc32_combine(point_crc, prefix_crc, span_len)
            if anchor_crc != next_anchor[4]:
                raise IndexFormatError(
                    "access-point CRC mismatch: the RPM bytes do not match the index"
                )

        result = bytes(out[skip : skip + want])
        if len(result) != want:
            # Defensive: index promised bytes the stream could not supply.
            raise IndexFormatError(
                "short decompression: got %d of %d requested bytes"
                % (len(result), want)
            )
        return result


def open_payload_index(rpm, index_path):
    """Open a previously built :class:`PayloadIndex` against its original RPM.

    Raises :class:`IndexFormatError` for a truncated/corrupt/inconsistent
    index or an RPM that no longer matches the one registered.
    """
    return PayloadIndex(rpm, index_path)

