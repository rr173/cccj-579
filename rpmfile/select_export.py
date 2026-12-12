"""Selective, verified export of RPM payload members into a plain TAR.

The input RPM must carry a single gzip member whose decompressed payload is a
``newc`` (magic ``070701``) CPIO archive.  Only regular files and directories
are supported.  Hard-linked regular files are exported as real TAR hard links
so that a selected link whose body is stored in the payload under a different
(not selected) path still yields the correct content.

The whole payload is verified before anything is delivered: the RPM header
directory and the CPIO payload must agree on paths, regular-file permissions,
logical sizes and hard-link membership.  Any corruption makes the export fail
without touching an existing output file.
"""

from __future__ import annotations

import io
import os
import stat
import struct
import tarfile
import tempfile
import zlib

__all__ = [
    "export_selected_to_tar",
    "ExportError",
    "RpmFormatError",
    "ManifestError",
    "CpioFormatError",
    "GzipFormatError",
    "TruncatedPayloadError",
    "ConsistencyError",
    "UnsupportedFeatureError",
]

# ---------------------------------------------------------------------------
# Error types
# ---------------------------------------------------------------------------


class ExportError(Exception):
    """Base class for all failures raised by :func:`export_selected_to_tar`.

    ``category`` is a short, stable, machine-readable error class.  ``path`` is
    the offending in-package absolute path when one is known, otherwise an
    empty string.  ``offset`` is a locatable byte position (in the raw RPM, in
    the decompressed CPIO stream, or -1 when no position applies).
    """

    category = "export-error"

    def __init__(self, message, path="", offset=-1):
        super().__init__(message)
        self.message = message
        self.path = path
        self.offset = offset

    def __str__(self):
        loc = []
        if self.path:
            loc.append("path=%r" % self.path)
        if self.offset >= 0:
            loc.append("offset=%d" % self.offset)
        if loc:
            return "%s [%s] (%s)" % (self.category, self.message, ", ".join(loc))
        return "%s [%s]" % (self.category, self.message)


class RpmFormatError(ExportError):
    """The RPM lead/header structure itself is malformed."""

    category = "rpm-format"


class ManifestError(ExportError):
    """The path manifest is empty, malformed or cannot be satisfied."""

    category = "manifest"


class CpioFormatError(ExportError):
    """A CPIO record header or member name is illegal."""

    category = "cpio-format"


class GzipFormatError(ExportError):
    """The gzip wrapper is malformed or fails its integrity checks."""

    category = "gzip-format"


class TruncatedPayloadError(ExportError):
    """Declared data runs past the end of the available bytes."""

    category = "truncated-payload"


class ConsistencyError(ExportError):
    """Header directory and CPIO payload contradict each other."""

    category = "consistency"


class UnsupportedFeatureError(ExportError):
    """The package uses a feature outside the supported subset."""

    category = "unsupported-feature"


# ---------------------------------------------------------------------------
# Path handling
# ---------------------------------------------------------------------------


def _canonical_abs_name(raw, error_type=ManifestError):
    """Normalize an in-package name to a canonical absolute path.

    Accepts absolute paths (``/a/b``) and the payload convention of a leading
    ``./`` (``./a/b``).  Rejects empty components, internal ``.`` and ``..``,
    and names that are not valid UTF-8.
    """
    if not isinstance(raw, str):
        raise error_type("path must be a UTF-8 string, got %r" % (raw,))
    if raw == "":
        raise error_type("empty path")
    try:
        raw.encode("utf-8")
    except UnicodeEncodeError:
        raise error_type("path is not valid UTF-8: %r" % (raw,))

    s = raw
    if s.startswith("./"):
        s = s[2:]
    if s == ".":
        raise error_type("path %r is not a regular file" % raw)
    if not s.startswith("/"):
        # Payload names may omit the slash after the stripped "./".
        s = "/" + s
    # A single trailing slash (header dirnames, directory-style payload names)
    # does not change path identity.  More than one means an empty component.
    if len(s) > 1:
        if s.endswith("//"):
            raise error_type("empty trailing path component in %r" % raw)
        s = s.rstrip("/")

    parts = s.split("/")
    # parts[0] is "" because s is absolute.
    for part in parts[1:]:
        if part == "":
            raise error_type("empty path component in %r" % raw)
        if part == "." or part == "..":
            raise error_type("illegal component %r in %r" % (part, raw))
    return s


def _tar_name(canonical_abs):
    """Convert a canonical absolute in-package path to a TAR member name."""
    assert canonical_abs.startswith("/")
    return canonical_abs[1:]


# ---------------------------------------------------------------------------
# RPM lead/header parsing (strict, independent of the legacy reader)
# ---------------------------------------------------------------------------

_RPM_LEAD = struct.Struct("!4sBBhh66shh16s")
_RPM_MAGIC = b"\xed\xab\xee\xdb"
_HEADER_MAGIC = b"\x8e\xad\xe8"
_INDEX_ENTRY = struct.Struct("!IIII")  # tag, type, offset, count

# Header data types (rpmdefs).
_RPM_NULL, _RPM_CHAR, _RPM_INT8, _RPM_INT16, _RPM_INT32, _RPM_INT64 = range(6)
_RPM_STRING, _RPM_BIN, _RPM_STRING_ARRAY, _RPM_I18NSTRING = range(6, 10)

# Tags needed from the main header.
T_FILESIZES = 1028
T_FILEMODES = 1030
T_FILEFLAGS = 1037
T_FILEDEVICES = 1095
T_FILEINODES = 1096
T_DIRINDEXES = 1116
T_BASENAMES = 1117
T_DIRNAMES = 1118
T_ARCHIVE_FORMAT = 1124
T_ARCHIVE_COMPRESSION = 1125

_RPMFILE_GHOST = 0x10  # RPMFILE_GHOST


def _read_exact(buf, n, what, offset=-1):
    data = buf.read(n)
    if len(data) != n:
        raise TruncatedPayloadError("unexpected end while reading %s" % what, offset=offset)
    return data


def _read_header_block(buf):
    """Read one RPM header (signature or main) starting at the current point.

    Returns ``(entries, end_position)`` where *entries* maps tag id to
    ``(type, offset, count, store)``.  The caller is positioned right after the
    header store.
    """
    start = buf.tell()
    magic = _read_exact(buf, 3, "header magic", offset=start)
    if magic != _HEADER_MAGIC:
        raise RpmFormatError("bad RPM header magic", offset=start)
    version = _read_exact(buf, 1, "header version", offset=start)[0]
    if version != 1:
        raise RpmFormatError("unsupported RPM header version %d" % version, offset=start)
    _read_exact(buf, 4, "header reserved", offset=start)
    (nidx,) = struct.unpack("!i", _read_exact(buf, 4, "header index count", offset=start))
    (hsize,) = struct.unpack("!i", _read_exact(buf, 4, "header store size", offset=start))
    if nidx < 0 or hsize < 0:
        raise RpmFormatError("negative header length", offset=start)
    # Sanity bound: an index claiming more entries than the store could ever
    # reference is malformed and must not drive a huge allocation.
    index_bytes = _INDEX_ENTRY.size * nidx
    if index_bytes > 256 * 1024 * 1024 or hsize > 256 * 1024 * 1024:
        raise RpmFormatError("header length exceeds sanity bound", offset=start)

    raw_index = _read_exact(buf, index_bytes, "header index", offset=start)
    store = _read_exact(buf, hsize, "header store", offset=start)

    entries = {}
    for i in range(nidx):
        tag, ty, off, count = _INDEX_ENTRY.unpack_from(raw_index, i * _INDEX_ENTRY.size)
        if off > len(store):
            raise RpmFormatError(
                "header entry %d offset runs past the store" % tag, offset=start
            )
        entries[tag] = (ty, off, count, store)
    return entries, buf.tell()


def _header_strings(store, off, count):
    """NUL-separated string array; exactly *count* strings must be present."""
    if count < 0 or off > len(store):
        raise RpmFormatError("implausible string array", offset=off)
    end = len(store)
    out = []
    p = off
    for _ in range(count):
        if p >= end:
            raise RpmFormatError("string array runs past header store", offset=off)
        z = store.find(b"\x00", p)
        if z < 0:
            raise RpmFormatError("unterminated header string", offset=p)
        out.append(store[p:z].decode("utf-8", "strict"))
        p = z + 1
    return out


def _header_int_array(ty, store, off, count):
    if ty == _RPM_INT32:
        width, code = 4, "!%dI" % count
    elif ty == _RPM_INT16:
        width, code = 2, "!%dH" % count
    else:
        raise RpmFormatError("unsupported integer tag type %d" % ty, offset=off)
    if count < 0 or count > len(store):
        raise RpmFormatError("implausible integer array count", offset=off)
    end = off + width * count
    if end > len(store):
        raise RpmFormatError("integer array runs past header store", offset=off)
    return list(struct.unpack(code, store[off:end]))


def _header_scalar_string(store, off):
    z = store.find(b"\x00", off)
    if z < 0:
        raise RpmFormatError("unterminated header string", offset=off)
    return store[off:z].decode("utf-8", "strict")


class _HeaderDirectory:
    """The file directory declared by the RPM main header."""

    def __init__(self, records, header_dirs, payload_offset):
        # Regular files keyed by canonical absolute path.
        self.records = records
        # Directory paths advertised through the header dirnames tag.
        self.header_dirs = header_dirs
        self.payload_offset = payload_offset


def _parse_rpm(buf):
    """Parse lead, signature header and main header; locate the payload."""
    lead = _read_exact(buf, _RPM_LEAD.size, "RPM lead")
    if _RPM_LEAD.unpack(lead)[0] != _RPM_MAGIC:
        raise RpmFormatError("bad RPM lead magic", offset=0)

    # Signature header; its store is padded to an 8-byte boundary.
    _, sig_end = _read_header_block(buf)
    pad = (-sig_end) % 8
    if pad:
        padding = _read_exact(buf, pad, "signature padding", offset=sig_end)
        if padding != b"\x00" * pad:
            raise RpmFormatError("non-zero signature header padding", offset=sig_end)

    entries, _ = _read_header_block(buf)
    payload_offset = buf.tell()

    def need(tag):
        if tag not in entries:
            raise RpmFormatError("required header tag %d missing" % tag)
        return entries[tag]

    # Compression / format must be the supported single-member gzip newc.
    fmt_ty, fmt_off, _, _ = need(T_ARCHIVE_FORMAT)
    comp_ty, comp_off, _, _ = need(T_ARCHIVE_COMPRESSION)
    if fmt_ty != _RPM_STRING or comp_ty != _RPM_STRING:
        raise RpmFormatError("payload format tags have wrong type", offset=fmt_off)
    payload_format = _header_scalar_string(entries[T_ARCHIVE_FORMAT][3], fmt_off)
    payload_comp = _header_scalar_string(entries[T_ARCHIVE_COMPRESSION][3], comp_off)
    if payload_format != "cpio":
        raise UnsupportedFeatureError(
            "unsupported payload format %r (only cpio)" % payload_format
        )
    if payload_comp != "gzip":
        raise UnsupportedFeatureError(
            "unsupported payload compression %r (only gzip)" % payload_comp
        )

    # Parallel per-file arrays.
    def int_array(tag):
        ty, off, count, store = need(tag)
        return _header_int_array(ty, store, off, count)

    def str_array(tag):
        ty, off, count, store = need(tag)
        if ty != _RPM_STRING_ARRAY:
            raise RpmFormatError("tag %d is not a string array" % tag, offset=off)
        return _header_strings(store, off, count)

    basenames = str_array(T_BASENAMES)
    n = len(basenames)
    dirindexes = int_array(T_DIRINDEXES)
    dirnames = str_array(T_DIRNAMES)
    sizes = int_array(T_FILESIZES)
    modes = int_array(T_FILEMODES)
    devices = int_array(T_FILEDEVICES)
    inodes = int_array(T_FILEINODES)

    flags = [0] * n
    if T_FILEFLAGS in entries:
        flags = int_array(T_FILEFLAGS)

    for name, arr in (
        ("dirindexes", dirindexes),
        ("filesizes", sizes),
        ("filemodes", modes),
        ("filedevices", devices),
        ("fileinodes", inodes),
        ("fileflags", flags),
    ):
        if len(arr) != n:
            raise RpmFormatError(
                "header array %r length %d does not match basenames length %d"
                % (name, len(arr), n)
            )

    records = {}
    header_dirs = set()
    for d in dirnames:
        if not d.startswith("/"):
            d = "/" + d
        dir_canon = _canonical_abs_name(d, RpmFormatError)
        if dir_canon != "/":
            header_dirs.add(dir_canon)

    for i, base in enumerate(basenames):
        di = dirindexes[i]
        if di >= len(dirnames):
            raise RpmFormatError("dirindex out of range for %r" % base, offset=i)
        d = dirnames[di]
        if not d.startswith("/"):
            d = "/" + d
        if d.endswith("/"):
            raw = d + base
        else:
            raw = d + "/" + base
        if raw == "/":
            raise RpmFormatError("header contains root entry")
        canon = _canonical_abs_name(raw, RpmFormatError)

        mode = modes[i]
        ftype = stat.S_IFMT(mode)
        is_ghost = bool(flags[i] & _RPMFILE_GHOST)
        if is_ghost:
            raise UnsupportedFeatureError("ghost files are not supported", path=canon)
        if ftype == stat.S_IFREG:
            kind = "reg"
        elif ftype == stat.S_IFDIR:
            kind = "dir"
        else:
            raise UnsupportedFeatureError(
                "unsupported file type mode %o in header" % mode, path=canon
            )

        if canon in records:
            raise ConsistencyError("duplicate path in header directory", path=canon)
        records[canon] = {
            "path": canon,
            "kind": kind,
            "mode": mode & 0o7777,
            "raw_mode": mode,
            "size": sizes[i],
            # newc stores major/minor separately; split the combined dev_t so
            # the two directories can be compared on the same identity space.
            "dev": (os.major(devices[i]), os.minor(devices[i])),
            "ino": inodes[i],
        }

    return _HeaderDirectory(records, header_dirs, payload_offset)


# ---------------------------------------------------------------------------
# Single-member gzip decompression with strict member checks
# ---------------------------------------------------------------------------


class _StrictGzipReader:
    """Streaming reader over exactly one gzip member.

    Reads go through this object instead of ``gzip.GzipFile`` so that a second
    gzip member or trailing non-padding bytes are detected, and so every read
    from the underlying RPM is performed in bounded chunks.
    """

    def __init__(self, source):
        self._src = source
        self._raw_pos = source.tell()
        self._dec = zlib.decompressobj(16 + zlib.MAX_WBITS)
        self._buf = bytearray()
        self._eof = False
        self._out_pos = 0

    def tell(self):
        return self._out_pos

    def _fill(self, need):
        """Ensure at least *need* decompressed bytes are buffered, or EOF."""
        while len(self._buf) < need and not self._eof:
            chunk = self._src.read(1 << 20)
            if not chunk:
                # End of raw input while the member is still unfinished.
                if not self._dec.eof:
                    raise TruncatedPayloadError(
                        "gzip member is truncated (missing end record)",
                        offset=self._raw_pos,
                    )
                self._finish_member()
                break
            self._raw_pos += len(chunk)
            try:
                data = self._dec.decompress(chunk)
            except zlib.error as exc:
                msg = str(exc)
                if "incomplete or truncated" in msg or "end of stream" in msg:
                    raise TruncatedPayloadError(
                        "truncated gzip stream: %s" % msg, offset=self._raw_pos
                    )
                raise GzipFormatError("gzip error: %s" % msg, offset=self._raw_pos)
            if data:
                self._buf += data
            if self._dec.eof:
                self._finish_member()

    def _finish_member(self):
        if self._eof:
            return
        try:
            tail = self._dec.flush()
        except zlib.error as exc:
            raise GzipFormatError("gzip flush error: %s" % exc, offset=self._raw_pos)
        if tail:
            self._buf += tail
        self._eof = True
        # Exactly one gzip member; only NUL padding may follow.
        extra = self._dec.unused_data
        if extra:
            if extra != b"\x00" * len(extra):
                raise GzipFormatError(
                    "more than one gzip member or non-NUL trailing bytes",
                    offset=self._raw_pos - len(extra),
                )
        # Drain the rest of the raw source to catch a second member later.
        rest = self._src.read()
        self._raw_pos += len(rest)
        if rest and rest != b"\x00" * len(rest):
            raise GzipFormatError(
                "non-NUL bytes after the gzip member", offset=self._raw_pos - len(rest)
            )

    def read(self, n):
        if n is None or n < 0:
            raise ValueError("bounded reads only")
        if n == 0:
            return b""
        self._fill(n)
        data = bytes(self._buf[:n])
        del self._buf[:n]
        self._out_pos += len(data)
        return data


# ---------------------------------------------------------------------------
# newc CPIO streaming parser
# ---------------------------------------------------------------------------

_CPIO_MAGIC = b"070701"
_CPIO_HEADER_LEN = 110  # 6 + 13*8
_TRAILER = "TRAILER!!!"
_S_IFMT = 0o170000
_S_IFREG = 0o100000
_S_IFDIR = 0o040000


def _align4(pos):
    return (4 - (pos % 4)) % 4


def _parse_hex_field(block, start, width, stream_pos):
    raw = block[start : start + width]
    try:
        text = raw.decode("ascii")
        return int(text, 16)
    except (UnicodeDecodeError, ValueError):
        raise CpioFormatError(
            "illegal hex field %r" % (raw,), offset=stream_pos + start
        )


class _CpioEntry:
    __slots__ = (
        "path",
        "kind",
        "mode",
        "raw_mode",
        "size",
        "dev",
        "ino",
        "nlink",
        "stream_offset",
        "data_offset",
        "has_body",
    )


def _read_cpio_record(reader, on_regular):
    """Read one CPIO record at the reader's position.

    Returns an :class:`_CpioEntry`, or ``None`` at the TRAILER record.  The
    complete declared body of every regular file is consumed here in bounded
    chunks.  The callback *on_regular(entry)* is invoked while the reader is
    positioned at the first body byte; it must consume exactly
    ``entry.size`` bytes (e.g. spool them or discard them).
    """
    header_pos = reader.tell()
    header = reader.read(_CPIO_HEADER_LEN)
    if len(header) == 0:
        raise CpioFormatError(
            "missing CPIO end record (TRAILER!!!)", offset=header_pos
        )
    if len(header) < _CPIO_HEADER_LEN:
        raise TruncatedPayloadError(
            "truncated CPIO header", offset=header_pos
        )
    if header[:6] != _CPIO_MAGIC:
        raise CpioFormatError(
            "bad CPIO magic %r (only newc 070701 is supported)" % header[:6],
            offset=header_pos,
        )

    p = 6
    ino = _parse_hex_field(header, p, 8, header_pos)
    p += 8
    mode = _parse_hex_field(header, p, 8, header_pos)
    p += 8
    uid = _parse_hex_field(header, p, 8, header_pos)
    p += 8
    gid = _parse_hex_field(header, p, 8, header_pos)
    p += 8
    nlink = _parse_hex_field(header, p, 8, header_pos)
    p += 8
    mtime = _parse_hex_field(header, p, 8, header_pos)
    p += 8
    filesize = _parse_hex_field(header, p, 8, header_pos)
    p += 8
    devmajor = _parse_hex_field(header, p, 8, header_pos)
    p += 8
    devminor = _parse_hex_field(header, p, 8, header_pos)
    p += 8
    rdevmajor = _parse_hex_field(header, p, 8, header_pos)
    p += 8
    rdevminor = _parse_hex_field(header, p, 8, header_pos)
    p += 8
    namesize = _parse_hex_field(header, p, 8, header_pos)
    p += 8
    check = _parse_hex_field(header, p, 8, header_pos)
    p += 8
    del uid, gid, mtime, rdevmajor, rdevminor, check

    if namesize == 0:
        raise CpioFormatError("zero name size", offset=header_pos)
    name_blob = reader.read(namesize)
    if len(name_blob) != namesize:
        raise TruncatedPayloadError("truncated CPIO name", offset=header_pos)
    if name_blob[-1:] != b"\x00":
        raise CpioFormatError("CPIO name is not NUL terminated", offset=header_pos)
    try:
        name = name_blob[:-1].decode("utf-8", "strict")
    except UnicodeDecodeError:
        raise CpioFormatError("CPIO name is not valid UTF-8", offset=header_pos)

    pad = _align4(header_pos + _CPIO_HEADER_LEN + namesize)
    if pad:
        padding = reader.read(pad)
        if len(padding) != pad:
            raise TruncatedPayloadError("truncated CPIO name padding", offset=header_pos)
        if padding != b"\x00" * pad:
            raise CpioFormatError("non-zero CPIO name padding", offset=header_pos)

    if name == _TRAILER:
        # Trailer body must be empty; any remaining stream bytes are padding.
        if filesize != 0:
            raise CpioFormatError("non-empty TRAILER record", offset=header_pos)
        return None

    ftype = mode & _S_IFMT
    if name == "." and ftype == _S_IFDIR:
        # The root directory is conventionally named "." in newc payloads.
        canon = "/"
    else:
        canon = _canonical_abs_name(name, CpioFormatError)
    if ftype == _S_IFREG:
        kind = "reg"
    elif ftype == _S_IFDIR:
        kind = "dir"
    else:
        raise UnsupportedFeatureError(
            "unsupported CPIO member type mode %o" % mode, path=canon, offset=header_pos
        )
    if nlink == 0:
        raise CpioFormatError("nlink is zero", path=canon, offset=header_pos)

    data_pos = reader.tell()
    entry = _CpioEntry()
    entry.path = canon
    entry.kind = kind
    entry.mode = mode & 0o7777
    entry.raw_mode = mode
    entry.size = filesize
    # newc identity: (devmajor, devminor, inode).  Different devices never merge.
    entry.dev = (int(devmajor), int(devminor))
    entry.ino = ino
    entry.nlink = nlink
    entry.stream_offset = header_pos
    entry.data_offset = data_pos
    entry.has_body = False

    if kind == "reg":
        # The record carries a body exactly when its declared size is non-zero.
        entry.has_body = filesize > 0
        on_regular(entry)
        if reader.tell() != data_pos + filesize:
            raise CpioFormatError(
                "body callback consumed the wrong number of bytes",
                path=canon,
                offset=data_pos,
            )
    else:
        # Directory records carry no payload in newc; a declared body is illegal.
        if filesize != 0:
            raise CpioFormatError(
                "directory record must not carry a body",
                path=canon,
                offset=header_pos,
            )

    data_end = reader.tell()
    dpad = _align4(data_pos + filesize)
    if dpad:
        padding = reader.read(dpad)
        if len(padding) != dpad:
            raise TruncatedPayloadError(
                "truncated CPIO data padding", path=canon, offset=data_end
            )
        if padding != b"\x00" * dpad:
            raise CpioFormatError(
                "non-zero CPIO data padding", path=canon, offset=data_end
            )
    return entry


def _skip_exact(reader, size, path, pos):
    remaining = size
    while remaining:
        chunk = reader.read(min(1 << 20, remaining))
        if not chunk:
            raise TruncatedPayloadError(
                "file body is truncated", path=path, offset=pos
            )
        remaining -= len(chunk)


def _drain_nul_padding(reader):
    while True:
        chunk = reader.read(1 << 20)
        if not chunk:
            return
        if chunk != b"\x00" * len(chunk):
            raise CpioFormatError(
                "non-NUL bytes after CPIO trailer", offset=reader.tell() - len(chunk)
            )


# ---------------------------------------------------------------------------
# Export
# ---------------------------------------------------------------------------


class _Spool:
    """Temporary on-disk storage for the bodies of needed hard-link groups."""

    def __init__(self, dir_path):
        fd, self._name = tempfile.mkstemp(prefix=".rpmexport-spool-", dir=dir_path)
        self._file = io.open(fd, "w+b", closefd=True)
        # group key -> (offset, length)
        self.locations = {}
        self.total = 0

    def write_body(self, reader, size, key):
        start = self._file.tell()
        remaining = size
        while remaining:
            chunk = reader.read(min(1 << 20, remaining))
            if not chunk:
                raise TruncatedPayloadError(
                    "file body is truncated", offset=reader.tell()
                )
            self._file.write(chunk)
            remaining -= len(chunk)
        self.locations[key] = (start, size)
        self.total += size

    def open_slice(self, key):
        start, size = self.locations[key]
        self._file.seek(start)
        return _SliceReader(self._file, size)

    def close(self):
        try:
            self._file.close()
        finally:
            try:
                os.unlink(self._name)
            except FileNotFoundError:
                pass


class _SliceReader:
    """Read-only bounded view of a spool file, usable by tarfile."""

    def __init__(self, fileobj, size):
        self._file = fileobj
        self._remaining = size

    def read(self, n=-1):
        if n is None or n < 0:
            n = self._remaining
        n = min(n, self._remaining)
        data = self._file.read(n)
        self._remaining -= len(data)
        return data

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def close(self):
        pass


def cross_validate_directory(directory, payload_entries, payload_groups):
    """Cross validate the parsed RPM header directory against the CPIO payload.

    *directory* is an :class:`_HeaderDirectory`, *payload_entries* maps
    canonical absolute path to a :class:`_CpioEntry` and *payload_groups*
    maps a ``(devmajor, devminor, inode)`` identity to the entries sharing it.

    Path sets (files and directories), per-path kind/permission/size, hard-link
    identity, group membership, ``nlink`` counts and the single-body rule are
    all checked.  Any contradiction raises an :class:`ExportError` subclass.
    """
    # Path sets must match exactly, including directories.  The payload
    # root "." maps to "/" and is implicit in every package, so it is excluded
    # from the cross-check rather than required in the header.
    header_paths = (set(directory.records) | directory.header_dirs) - {"/"}
    payload_paths = set(payload_entries) - {"/"}
    if header_paths != payload_paths:
        missing = sorted(header_paths - payload_paths)
        extra = sorted(payload_paths - header_paths)
        detail = []
        if missing:
            detail.append("missing from payload: %s" % ", ".join(missing[:5]))
        if extra:
            detail.append("unknown to header: %s" % ", ".join(extra[:5]))
        raise ConsistencyError(
            "header directory and payload path sets differ (%s)"
            % "; ".join(detail),
            path=(missing or extra or [""])[0],
        )

    # Every payload directory must be a directory in the header directory
    # set; every header directory must be present with the same kind.
    for canon in directory.header_dirs:
        pentry = payload_entries[canon]
        if pentry.kind != "dir":
            raise ConsistencyError(
                "header lists %s as directory but payload disagrees" % canon,
                path=canon,
            )
    for pentry in payload_entries.values():
        if (
            pentry.kind == "dir"
            and pentry.path != "/"
            and pentry.path not in directory.header_dirs
        ):
            raise ConsistencyError(
                "payload directory missing from header directory",
                path=pentry.path,
            )

    # Per-path agreement for regular files and hard-link validation.
    for canon, hrec in directory.records.items():
        pentry = payload_entries[canon]
        if hrec["kind"] != pentry.kind:
            raise ConsistencyError(
                "kind mismatch (header=%s payload=%s)"
                % (hrec["kind"], pentry.kind),
                path=canon,
            )
        if hrec["mode"] != pentry.mode:
            raise ConsistencyError(
                "permission mismatch (header=%o payload=%o)"
                % (hrec["mode"], pentry.mode),
                path=canon,
            )
        # For body-holding records the stored size must equal the logical
        # size declared in the header; placeholders legitimately store 0.
        if pentry.has_body and hrec["size"] != pentry.size:
            raise ConsistencyError(
                "logical size mismatch (header=%d payload=%d)"
                % (hrec["size"], pentry.size),
                path=canon,
            )
        if (*hrec["dev"], hrec["ino"]) != (*pentry.dev, pentry.ino):
            raise ConsistencyError(
                "hard-link identity mismatch between header and payload",
                path=canon,
            )

    # Group rules: membership counts, single non-empty body, body size.
    for key, members in payload_groups.items():
        regs = [m for m in members if m.kind == "reg"]
        dirs = [m for m in members if m.kind == "dir"]
        if regs and dirs:
            raise ConsistencyError(
                "hard-link id mixes regular files and directories",
                path=members[0].path,
            )
        if not regs:
            continue
        nlink = regs[0].nlink
        for m in regs:
            if m.nlink != nlink:
                raise ConsistencyError(
                    "nlink disagrees within hard-link group", path=m.path
                )
        if nlink != len(regs):
            raise ConsistencyError(
                "nlink %d does not match group size %d" % (nlink, len(regs)),
                path=regs[0].path,
            )
        # Logical size comes from the header directory, identical for the
        # whole group (already compared per-path above).
        logical = directory.records[regs[0].path]["size"]
        for m in regs:
            if directory.records[m.path]["size"] != logical:
                raise ConsistencyError(
                    "logical size disagreement within hard-link group",
                    path=m.path,
                )
        # In newc, non-holders are placeholders: their on-disk record size
        # must be zero even though the logical size is non-zero.
        bodies = [m for m in regs if m.has_body]
        if logical == 0:
            if bodies:
                raise ConsistencyError(
                    "all-empty hard-link group carries a non-empty body",
                    path=bodies[0].path,
                )
        else:
            if len(bodies) != 1:
                raise ConsistencyError(
                    "hard-link group must contain exactly one body, found %d"
                    % len(bodies),
                    path=regs[0].path,
                )
            holder = bodies[0]
            # The holder stores exactly the declared logical size.
            if holder.size != logical:
                raise ConsistencyError(
                    "stored body size %d does not match logical size %d"
                    % (holder.size, logical),
                    path=holder.path,
                )
            for m in regs:
                if m is not holder and m.size != 0:
                    raise ConsistencyError(
                        "hard-link placeholder must be empty", path=m.path
                    )
        # Header grouping must coincide with payload grouping.
        hgroup = {
            p
            for p, r in directory.records.items()
            if (*r["dev"], r["ino"]) == key and r["kind"] == "reg"
        }
        pgroup = {m.path for m in regs}
        if hgroup != pgroup:
            raise ConsistencyError(
                "header and payload disagree on hard-link membership",
                path=regs[0].path,
            )


def _open_source(rpm, fileobj):
    if fileobj is not None:
        if rpm is not None:
            raise ManifestError("pass either rpm or fileobj, not both")
        if not hasattr(fileobj, "read") or not hasattr(fileobj, "seek"):
            raise RpmFormatError("fileobj must be a seekable binary file object")
        return fileobj, False
    if isinstance(rpm, (str, bytes, os.PathLike)):
        return io.open(os.fspath(rpm), "rb"), True
    if hasattr(rpm, "read") and hasattr(rpm, "seek"):
        return rpm, False
    raise RpmFormatError("rpm must be a path or a seekable binary file object")


def export_selected_to_tar(rpm=None, paths=None, output=None, *, fileobj=None):
    """Export selected regular files of an RPM into a plain TAR archive.

    Parameters
    ----------
    rpm:
        Local path to an immutable RPM file, or a seekable binary file object.
    paths:
        Non-empty iterable of exact in-package absolute paths.  The standard
        payload ``./`` prefix is accepted as well.  Paths are case-sensitive.
    output:
        Destination TAR path.  It is replaced atomically; an existing file is
        left untouched on any failure.
    fileobj:
        Keyword-only alternative to *rpm*: an already opened binary file
        object positioned anywhere (it is rewound first).

    Raises
    ------
    ExportError:
        On any malformed input, failed verification or unsatisfiable manifest.
    """
    if output is None:
        raise ManifestError("output path is required")
    output = os.fspath(output)
    out_dir = os.path.dirname(os.path.abspath(output))
    if not os.path.isdir(out_dir):
        raise ManifestError("output directory does not exist: %s" % out_dir)

    if paths is None:
        raise ManifestError("paths must be a non-empty iterable")
    manifest_raw = list(paths)
    if not manifest_raw:
        raise ManifestError("paths must not be empty")

    # Preserve manifest order; reject duplicates and illegal names up front.
    manifest = []
    seen = set()
    for raw in manifest_raw:
        canon = _canonical_abs_name(raw)
        if canon in seen:
            raise ManifestError("duplicate path in manifest: %s" % canon, path=canon)
        seen.add(canon)
        manifest.append(canon)

    source, owns = _open_source(rpm, fileobj)
    spool = None
    tar_tmp = None
    try:
        source.seek(0)
        directory = _parse_rpm(source)

        # Every manifest path must name a regular file in the header directory.
        for canon in manifest:
            rec = directory.records.get(canon)
            if rec is None:
                raise ManifestError("path not found in package", path=canon)
            if rec["kind"] != "reg":
                raise ManifestError(
                    "selected path is not a regular file", path=canon
                )

        payload_start = directory.payload_offset
        source.seek(payload_start)
        gz_magic = source.read(2)
        if gz_magic != b"\x1f\x8b":
            raise GzipFormatError(
                "payload does not start with gzip magic", offset=payload_start
            )
        source.seek(payload_start)

        # ---- Pass 1: full structural parse + cross validation -------------
        payload_entries = {}
        payload_groups = {}

        def pass1_inspect(entry):
            if entry.has_body:
                # Validate and discard the body in bounded chunks.
                _skip_exact(reader, entry.size, entry.path, entry.data_offset)

        reader = _StrictGzipReader(source)
        while True:
            entry = _read_cpio_record(reader, pass1_inspect)
            if entry is None:
                break
            if entry.path in payload_entries:
                raise ConsistencyError(
                    "duplicate path in CPIO payload", path=entry.path
                )
            payload_entries[entry.path] = entry
            payload_groups.setdefault((*entry.dev, entry.ino), []).append(entry)
        _drain_nul_padding(reader)

        # Full cross validation of the header directory against the payload.
        cross_validate_directory(directory, payload_entries, payload_groups)

        # Which hard-link groups back the selected paths? Only the non-empty
        # groups have a body to spool; logical size comes from the header,
        # since the first payload member may itself be an empty placeholder.
        needed_keys = set()
        for canon in manifest:
            pentry = payload_entries[canon]
            needed_keys.add((*pentry.dev, pentry.ino))
        nonempty_needed = {
            key
            for key in needed_keys
            if directory.records[payload_groups[key][0].path]["size"] > 0
        }
        holder_path = {
            key: next(m.path for m in payload_groups[key] if m.has_body)
            for key in nonempty_needed
        }

        # ---- Pass 2: re-decompress, spool only the needed group bodies -----
        source.seek(payload_start)
        spool = _Spool(out_dir)
        reader2 = _StrictGzipReader(source)

        def pass2_consume(entry):
            key = (*entry.dev, entry.ino)
            if entry.has_body and key in nonempty_needed:
                spool.write_body(reader2, entry.size, key)
                # The stored body must match the header-declared logical size.
                if spool.locations[key][1] != directory.records[entry.path]["size"]:
                    raise ConsistencyError(
                        "spooled body length differs from logical size",
                        path=entry.path,
                    )
            elif entry.has_body:
                # Not needed: drain without storing.
                _skip_exact(reader2, entry.size, entry.path, entry.data_offset)

        while True:
            entry = _read_cpio_record(reader2, pass2_consume)
            if entry is None:
                break
        _drain_nul_padding(reader2)

        for key in nonempty_needed:
            if key not in spool.locations:
                raise ConsistencyError(
                    "could not locate body for hard-link group",
                    path=holder_path.get(key, ""),
                )

        # ---- Build the TAR in a sibling temporary file --------------------
        tar_fd, tar_tmp = tempfile.mkstemp(prefix=".rpmexport-tar-", dir=out_dir)
        os.close(tar_fd)
        with tarfile.open(tar_tmp, mode="w", format=tarfile.PAX_FORMAT) as tar:
            written_group_anchor = {}
            for canon in manifest:
                entry = payload_entries[canon]
                key = (*entry.dev, entry.ino)
                # Logical size is declared in the header; the selected path's
                # own payload record may be a zero-length hard-link placeholder.
                logical_size = directory.records[canon]["size"]
                member_name = _tar_name(canon)
                info = tarfile.TarInfo(member_name)
                info.size = logical_size
                info.mode = entry.mode
                info.mtime = 0
                info.uid = 0
                info.gid = 0
                info.uname = ""
                info.gname = ""
                if key in written_group_anchor:
                    # Second-or-later path of the same file: TAR hard link.
                    info.type = tarfile.LNKTYPE
                    info.linkname = written_group_anchor[key]
                    info.size = 0
                    tar.addfile(info)
                else:
                    written_group_anchor[key] = member_name
                    info.type = tarfile.REGTYPE
                    if logical_size == 0:
                        tar.addfile(info)
                    else:
                        with spool.open_slice(key) as body:
                            tar.addfile(info, body)

        # Deliver with normal file permissions modified by the process umask.
        umask = os.umask(0)
        os.umask(umask)
        os.chmod(tar_tmp, 0o666 & ~umask)
        os.replace(tar_tmp, output)
        tar_tmp = None
    finally:
        if spool is not None:
            spool.close()
        if tar_tmp is not None:
            try:
                os.unlink(tar_tmp)
            except FileNotFoundError:
                pass
        if owns:
            source.close()
