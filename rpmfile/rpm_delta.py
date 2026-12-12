"""Binary deltas between gzip-``newc`` RPM packages.

Two public entry points make up the interface:

* :func:`create_rpm_delta` runs on the publisher side.  It holds two local
  RPMs (the cached *old* package and the *new* package) and writes one
  self-contained binary delta file.
* :func:`apply_rpm_delta` runs on the air-gapped workstation.  Given only the
  cached old RPM and the received delta, it reconstructs the complete new
  payload file tree in a target directory that did not exist before.

The supported input is deliberately narrow: a single gzip member wrapping a
``newc`` (magic ``070701``) CPIO payload that contains only directories and
regular files.  Nothing in the payload is ever executed.

Delta design
------------

File bodies are content addressed by SHA-256.  The delta carries, per new
hard-link group, a short instruction stream that rebuilds the group's bytes:

``COPY <old-content-index> <offset> <length>``
    Copy a byte range out of a body present in the old RPM.
``LITERAL <length> <bytes>``
    Emit verbatim bytes carried inside the delta.

Because instructions reference *content*, not payload paths, renames, payload
reordering and hard-link reshuffling cost nothing beyond the manifest.  The
encoder first tries an exact content match, then a prefix/suffix copy against
size-compatible old bodies, and finally a generic CRC32 block-anchor resync
that copies every unchanged region regardless of how the edits are
distributed.

Every byte range taken from the old RPM is backed by the old body's SHA-256;
every rebuilt new body is verified against the digest recorded in the delta.
A trailing footer authenticates the whole delta body, so truncation and
checksum failures are distinct error categories.  The target tree is
materialised in a sibling temporary directory and published with a single
``os.replace``: any failure leaves the requested target path untouched.
"""

from __future__ import annotations

import hashlib
import io
import mmap
import os
import shutil
import struct
import tempfile
import zlib

from .select_export import (
    ExportError,
    RpmFormatError,
    CpioFormatError,
    GzipFormatError,
    TruncatedPayloadError,
    ConsistencyError,
    UnsupportedFeatureError,
    _canonical_abs_name,
    _parse_rpm,
    _StrictGzipReader,
    _read_cpio_record,
    _skip_exact,
    _drain_nul_padding,
    _open_source,
)

__all__ = [
    "create_rpm_delta",
    "apply_rpm_delta",
    "DeltaError",
    "DeltaFormatError",
    "DeltaTruncatedError",
    "DeltaChecksumError",
    "SourceUnavailableError",
    "PathConflictError",
    "OldRpmMismatchError",
    # Re-exported parsing errors so callers only need this module.
    "ExportError",
    "RpmFormatError",
    "CpioFormatError",
    "GzipFormatError",
    "TruncatedPayloadError",
    "ConsistencyError",
    "UnsupportedFeatureError",
]

# ---------------------------------------------------------------------------
# Error types
# ---------------------------------------------------------------------------


class DeltaError(Exception):
    """Base class for every failure raised by the delta interface.

    ``category`` is a stable, machine-readable error class so callers can
    distinguish failure kinds without parsing message text.
    """

    category = "delta-error"

    def __init__(self, message, path=""):
        super().__init__(message)
        self.message = message
        self.path = path

    def __str__(self):
        if self.path:
            return "%s [%s] (path=%r)" % (self.category, self.message, self.path)
        return "%s [%s]" % (self.category, self.message)


class DeltaFormatError(DeltaError):
    """The delta framing itself is malformed (bad magic, bad lengths...)."""

    category = "delta-format"


class DeltaTruncatedError(DeltaError):
    """The delta ends before the footer and records it promises."""

    category = "delta-truncated"


class DeltaChecksumError(DeltaError):
    """A recorded checksum does not match the bytes actually received."""

    category = "delta-checksum"


class SourceUnavailableError(DeltaError):
    """An instruction needs old-RPM bytes that the cached package cannot supply."""

    category = "source-unavailable"


class PathConflictError(DeltaError):
    """The manifest contains paths that cannot coexist in one file tree."""

    category = "path-conflict"


class OldRpmMismatchError(DeltaError):
    """The cached old RPM is not byte-identical to the publisher's old RPM."""

    category = "old-rpm-mismatch"


# ---------------------------------------------------------------------------
# Wire format
# ---------------------------------------------------------------------------

DELTA_MAGIC = b"RPMDLT01"
_FOOTER_MAGIC = b"RPMDEND1"
MAX_MANIFEST_ENTRIES = 1 << 20
MAX_PATH_BYTES = 64 * 1024
MAX_OPS_PER_GROUP = 1 << 20
CHUNK = 1 << 20

OP_COPY = 1
OP_LITERAL = 2

# Block size for the generic anchor-based resync encoder.
ANCHOR_SHIFT = 12  # 4 KiB
ANCHOR_SIZE = 1 << ANCHOR_SHIFT
# An anchor hash may alias several positions; cap the alias list.
MAX_ANCHOR_ALIASES = 8
# Do not emit COPY ranges shorter than this: the instruction itself costs a
# few bytes, and tiny copies are better folded into surrounding literals.
MIN_COPY = 64

_DIGEST_LEN = 32
_EMPTY_DIGEST = hashlib.sha256(b"").digest()
_FOOTER_LEN = _DIGEST_LEN * 2 + len(_FOOTER_MAGIC)
_HEADER_LEN = len(DELTA_MAGIC) + 4 + _DIGEST_LEN * 2


# ---------------------------------------------------------------------------
# Small binary helpers
# ---------------------------------------------------------------------------


def _u32(n):
    if not (0 <= n <= 0xFFFFFFFF):
        raise DeltaFormatError("uint32 field out of range: %d" % n)
    return struct.pack("<I", n)


def _u64(n):
    if not (0 <= n <= 0xFFFFFFFFFFFFFFFF):
        raise DeltaFormatError("uint64 field out of range: %d" % n)
    return struct.pack("<Q", n)


def _read_exact(buf, n, what):
    data = buf.read(n)
    if len(data) != n:
        raise DeltaTruncatedError("unexpected end while reading %s" % what)
    return data


def _read_u32(buf, what):
    return struct.unpack("<I", _read_exact(buf, 4, what))[0]


def _read_u64(buf, what):
    return struct.unpack("<Q", _read_exact(buf, 8, what))[0]


def _read_path(buf):
    n = _read_u32(buf, "path length")
    if n == 0 or n > MAX_PATH_BYTES:
        raise DeltaFormatError("path length %d outside supported bounds" % n)
    raw = _read_exact(buf, n, "path")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise DeltaFormatError("path is not valid UTF-8")
    return _canonical_abs_name(text, DeltaFormatError)


def _read_digest(buf, what):
    return _read_exact(buf, _DIGEST_LEN, what)


class _HashingWriter:
    """File wrapper that SHA-256s the delta body written to it."""

    def __init__(self, raw):
        self._raw = raw
        self.hash = hashlib.sha256()

    def write(self, data):
        self.hash.update(data)
        self._raw.write(data)

    def reset_hash(self):
        """Restart the body hash; bytes written up to now are the header."""
        self.hash = hashlib.sha256()


class _HashingReader:
    """File wrapper that SHA-256s every byte read from the delta body."""

    def __init__(self, raw):
        self._raw = raw
        self.hash = hashlib.sha256()
        self.pos = 0

    def read(self, n):
        data = self._raw.read(n)
        self.hash.update(data)
        self.pos += len(data)
        return data

    def tell(self):
        return self.pos


# ---------------------------------------------------------------------------
# RPM loading: strict validation + content-addressed body spool
# ---------------------------------------------------------------------------


class _LoadedRpm:
    """Validated payload description plus the location of every body."""

    def __init__(self, payload_offset, entries, groups):
        self.file_digest = None
        self.payload_offset = payload_offset
        # entries: canonical path -> _CpioEntry
        self.entries = entries
        # groups: (devmajor, devminor, ino) -> list[_CpioEntry] in payload order
        self.groups = groups
        # digest -> spool-relative file name
        self.content_files = {}
        # digest -> logical size
        self.content_sizes = {}
        # payload path of the body-holding record -> its digest
        self.body_digests = {}
        self.spool_dir = None
        # digest -> stable COPY index (filled in by the publisher)
        self.digest_index = {}


def _validate_and_index(source, spool_dir, record_digest):
    """Fully validate an RPM and spool every distinct regular-file body."""
    source.seek(0)
    directory = _parse_rpm(source)
    payload_start = directory.payload_offset

    source.seek(payload_start)
    if source.read(2) != b"\x1f\x8b":
        raise GzipFormatError(
            "payload does not start with gzip magic", offset=payload_start
        )

    # ---- Pass 1: structural parse and header/payload cross validation ------
    payload_entries = {}
    order = []

    def inspect(entry):
        if entry.has_body:
            _skip_exact(reader, entry.size, entry.path, entry.data_offset)

    source.seek(payload_start)
    reader = _StrictGzipReader(source)
    while True:
        entry = _read_cpio_record(reader, inspect)
        if entry is None:
            break
        if entry.path in payload_entries:
            raise ConsistencyError("duplicate path in CPIO payload", path=entry.path)
        payload_entries[entry.path] = entry
        order.append(entry)
    _drain_nul_padding(reader)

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
            "header directory and payload path sets differ (%s)" % "; ".join(detail),
            path=(missing or extra or [""])[0],
        )

    for canon in directory.header_dirs:
        if payload_entries[canon].kind != "dir":
            raise ConsistencyError(
                "header lists %s as directory but payload disagrees" % canon, path=canon
            )
    for pentry in payload_entries.values():
        if (
            pentry.kind == "dir"
            and pentry.path != "/"
            and pentry.path not in directory.header_dirs
        ):
            raise ConsistencyError(
                "payload directory missing from header directory", path=pentry.path
            )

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
        if pentry.has_body and hrec["size"] != pentry.size:
            raise ConsistencyError(
                "logical size mismatch (header=%d payload=%d)"
                % (hrec["size"], pentry.size),
                path=canon,
            )
        if (*hrec["dev"], hrec["ino"]) != (*pentry.dev, pentry.ino):
            raise ConsistencyError(
                "hard-link identity mismatch between header and payload", path=canon
            )

    # Group payload entries by newc identity and verify group invariants.
    groups = {}
    for entry in order:
        groups.setdefault((*entry.dev, entry.ino), []).append(entry)

    for key, members in groups.items():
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
        logical = directory.records[regs[0].path]["size"]
        for m in regs:
            if directory.records[m.path]["size"] != logical:
                raise ConsistencyError(
                    "logical size disagreement within hard-link group", path=m.path
                )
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
        hgroup = {
            p
            for p, r in directory.records.items()
            if (*r["dev"], r["ino"]) == key and r["kind"] == "reg"
        }
        if hgroup != {m.path for m in regs}:
            raise ConsistencyError(
                "header and payload disagree on hard-link membership",
                path=regs[0].path,
            )

    loaded = _LoadedRpm(payload_start, payload_entries, groups)

    # ---- Pass 2: re-decompress, hash and spool distinct bodies -------------
    if record_digest:
        source.seek(0)
        h = hashlib.sha256()
        while True:
            chunk = source.read(CHUNK)
            if not chunk:
                break
            h.update(chunk)
        loaded.file_digest = h.digest()

    def consume(entry):
        if not entry.has_body:
            return
        h = hashlib.sha256()
        fd, tmp_name = tempfile.mkstemp(prefix=".body-", dir=spool_dir)
        try:
            with io.open(fd, "wb", closefd=True) as out:
                remaining = entry.size
                while remaining:
                    chunk = reader.read(min(CHUNK, remaining))
                    if not chunk:
                        raise TruncatedPayloadError(
                            "file body is truncated",
                            path=entry.path,
                            offset=entry.data_offset,
                        )
                    h.update(chunk)
                    out.write(chunk)
                    remaining -= len(chunk)
            digest = h.digest()
            if digest in loaded.content_files:
                os.unlink(tmp_name)
            else:
                final = os.path.join(spool_dir, digest.hex())
                os.replace(tmp_name, final)
                tmp_name = None
                loaded.content_files[digest] = digest.hex()
                loaded.content_sizes[digest] = entry.size
            loaded.body_digests[entry.path] = digest
        finally:
            if tmp_name is not None and os.path.exists(tmp_name):
                os.unlink(tmp_name)

    source.seek(payload_start)
    reader = _StrictGzipReader(source)
    while True:
        entry = _read_cpio_record(reader, consume)
        if entry is None:
            break
    _drain_nul_padding(reader)

    loaded.content_sizes.setdefault(_EMPTY_DIGEST, 0)
    return loaded


def _open_and_load(rpm, fileobj, spool_dir, record_digest):
    source, owns = _open_source(rpm, fileobj)
    try:
        return _validate_and_index(source, spool_dir, record_digest)
    finally:
        if owns:
            source.close()


def _group_digest(loaded, key, members, logical_size):
    if logical_size == 0:
        return _EMPTY_DIGEST
    holder = next(m for m in members if m.has_body)
    return loaded.body_digests[holder.path]


# ---------------------------------------------------------------------------
# Encoding
# ---------------------------------------------------------------------------


def _map_content(path, size):
    """Map a spooled body, using mmap for non-trivial files."""
    f = io.open(path, "rb")
    if size >= CHUNK:
        mm = mmap.mmap(f.fileno(), size, access=mmap.ACCESS_READ)
        return f, mm
    return f, f.read()


def _close_view(f, view):
    if isinstance(view, mmap.mmap):
        view.close()
    f.close()


def _lcp(a, b, limit):
    """Longest common prefix length, compared in C-speed chunks."""
    n = 0
    while n < limit:
        step = min(CHUNK, limit - n)
        ca = a[n : n + step]
        cb = b[n : n + step]
        if ca == cb:
            n += step
            continue
        lo, hi = 0, len(ca)
        while lo < hi:
            mid = (lo + hi) // 2
            if ca[: mid + 1] == cb[: mid + 1]:
                lo = mid + 1
            else:
                hi = mid
        return n + lo
    return n


def _lcs(a, b, a_len, b_len, limit):
    """Longest common suffix length within *limit*, chunk compared."""
    n = 0
    while n < limit:
        step = min(CHUNK, limit - n)
        sa = a[a_len - n - step : a_len - n]
        sb = b[b_len - n - step : b_len - n]
        if sa == sb:
            n += step
            continue
        lo, hi = 0, len(sa)
        while lo < hi:
            mid = (lo + hi) // 2
            if sa[len(sa) - mid - 1 :] == sb[len(sb) - mid - 1 :]:
                lo = mid + 1
            else:
                hi = mid
        return n + lo
    return n


def _emit_literal(ops, blob_ranges, data):
    if data:
        blob_ranges.append(data)
        ops.append((OP_LITERAL, len(blob_ranges) - 1, len(data)))


def _emit_copy(ops, index, src_off, length):
    if length <= 0:
        return
    if length < MIN_COPY:
        return
    if ops and ops[-1][0] == OP_COPY:
        _, idx, off, ln = ops[-1]
        if idx == index and off + ln == src_off:
            ops[-1] = (OP_COPY, index, off, ln + length)
            return
    ops.append((OP_COPY, index, src_off, length))


def _build_anchor_map(view, size):
    """CRC32 of every 4 KiB aligned block -> list of source offsets."""
    anchors = {}
    for i in range(size >> ANCHOR_SHIFT):
        off = i << ANCHOR_SHIFT
        c = zlib.crc32(view[off : off + ANCHOR_SIZE]) & 0xFFFFFFFF
        lst = anchors.get(c)
        if lst is None:
            anchors[c] = [off]
        elif len(lst) < MAX_ANCHOR_ALIASES:
            lst.append(off)
    return anchors


def _block_encode(new_view, new_size, old_view, old_size, old_index, ops, blob_ranges):
    """Generic encoder: copy every unchanged 4 KiB block, literal the rest.

    Runs at C speed (block CRC32 plus direct byte comparisons) and handles
    arbitrary edit distributions, not only single insertions/deletions.
    """
    anchors = _build_anchor_map(old_view, old_size)
    pos = 0
    i = 0
    nblocks = new_size >> ANCHOR_SHIFT
    while i < nblocks:
        off = i << ANCHOR_SHIFT
        c = zlib.crc32(new_view[off : off + ANCHOR_SIZE]) & 0xFFFFFFFF
        match_off = -1
        candidates = anchors.get(c)
        if candidates:
            block = new_view[off : off + ANCHOR_SIZE]
            for cand in candidates:
                if old_view[cand : cand + ANCHOR_SIZE] == block:
                    match_off = cand
                    break
        if match_off < 0:
            i += 1
            continue
        # The anchor starts on a 4 KiB boundary in both streams.  Do not
        # extend backwards: doing so would run into the literal gap left by
        # the previous edit and swallow the resync point.  Only extend the
        # match forwards over the following unchanged bytes.
        start = off
        src_start = match_off
        fwd = ANCHOR_SIZE
        while (
            off + fwd < new_size
            and match_off + fwd < old_size
            and new_view[off + fwd] == old_view[match_off + fwd]
        ):
            fwd += 1
        end = off + fwd
        if start > pos:
            _emit_literal(ops, blob_ranges, bytes(new_view[pos:start]))
        _emit_copy(ops, old_index, src_start, end - start)
        pos = end
        i = end >> ANCHOR_SHIFT
        if end & (ANCHOR_SIZE - 1):
            i += 1
    if pos < new_size:
        _emit_literal(ops, blob_ranges, bytes(new_view[pos:new_size]))


def _encode_group(new_digest, new_size, new_path, old, ops, blob_ranges):
    """Populate *ops* rebuilding one new hard-link group from the old RPM."""
    # 1) Exact content match: a single full-range copy.
    if new_digest in old.content_files and old.content_sizes[new_digest] == new_size:
        ops.append((OP_COPY, old.digest_index[new_digest], 0, new_size))
        return new_size

    new_f, new_view = _map_content(new_path, new_size)
    try:
        # 2) Prefix/suffix copy against size-compatible old bodies.  An
        #    insertion/deletion preserves a long common prefix and suffix.
        best = None  # (copied, old_digest, prefix, suffix)
        candidates = [
            (digest, size)
            for digest, size in old.content_sizes.items()
            if digest != _EMPTY_DIGEST
            and abs(size - new_size) <= max(ANCHOR_SIZE * 4, new_size // 8)
        ]
        for digest, old_size in candidates:
            old_path = os.path.join(old.spool_dir, old.content_files[digest])
            old_f, old_view = _map_content(old_path, old_size)
            try:
                shared_limit = min(new_size, old_size)
                prefix = _lcp(new_view, old_view, shared_limit)
                suffix = 0
                if prefix < shared_limit:
                    suffix = _lcs(
                        new_view,
                        old_view,
                        new_size,
                        old_size,
                        shared_limit - prefix,
                    )
                if prefix + suffix > shared_limit:
                    suffix = shared_limit - prefix
                copied = prefix + suffix
                if best is None or copied > best[0]:
                    best = (copied, digest, prefix, suffix)
            finally:
                _close_view(old_f, old_view)

        if best is not None and best[0] >= MIN_COPY:
            _copied, digest, prefix, suffix = best
            idx = old.digest_index[digest]
            old_size = old.content_sizes[digest]
            # Segments shorter than MIN_COPY are not worth an instruction;
            # fold them into the literal middle instead of dropping bytes.
            use_prefix = prefix if prefix >= MIN_COPY else 0
            use_suffix = suffix if suffix >= MIN_COPY else 0
            if use_prefix:
                _emit_copy(ops, idx, 0, use_prefix)
            middle_end = new_size - use_suffix
            if middle_end > use_prefix:
                _emit_literal(ops, blob_ranges, bytes(new_view[use_prefix:middle_end]))
            if use_suffix:
                _emit_copy(ops, idx, old_size - use_suffix, use_suffix)
            return use_prefix + use_suffix

        # 3) Generic block-anchor resync against every old body, keeping the
        #    encoding that copies the most bytes.
        best_ops = None
        best_blobs = None
        best_copied = -1
        for digest, old_size in old.content_sizes.items():
            if digest == _EMPTY_DIGEST or old_size < ANCHOR_SIZE:
                continue
            old_path = os.path.join(old.spool_dir, old.content_files[digest])
            old_f, old_view = _map_content(old_path, old_size)
            try:
                cand_ops = []
                cand_blobs = []
                _block_encode(
                    new_view,
                    new_size,
                    old_view,
                    old_size,
                    old.digest_index[digest],
                    cand_ops,
                    cand_blobs,
                )
                copied = sum(o[3] for o in cand_ops if o[0] == OP_COPY)
                if copied > best_copied:
                    best_copied = copied
                    best_ops, best_blobs = cand_ops, cand_blobs
            finally:
                _close_view(old_f, old_view)
        if best_ops is not None and best_copied >= MIN_COPY:
            ops.extend(best_ops)
            blob_ranges.extend(best_blobs)
            return best_copied

        # 4) No reusable old bytes: ship the whole new body as a literal.
        _emit_literal(ops, blob_ranges, bytes(new_view[:new_size]))
        return 0
    finally:
        _close_view(new_f, new_view)


# ---------------------------------------------------------------------------
# create_rpm_delta
# ---------------------------------------------------------------------------


def create_rpm_delta(
    old_rpm=None,
    new_rpm=None,
    delta_path=None,
    *,
    old_fileobj=None,
    new_fileobj=None,
):
    """Build a binary delta from *old_rpm* to *new_rpm*.

    The two RPMs are local paths (or seekable binary file objects) and must
    both use the supported single-member gzip-``newc`` payload.  The delta is
    written atomically to *delta_path*.  Raises :class:`ExportError`
    subclasses for malformed RPMs and :class:`DeltaError` subclasses for
    delta-level problems.
    """
    if delta_path is None:
        raise DeltaFormatError("delta_path is required")
    delta_path = os.fspath(delta_path)
    out_dir = os.path.dirname(os.path.abspath(delta_path))
    if not os.path.isdir(out_dir):
        raise DeltaFormatError("output directory does not exist: %s" % out_dir)

    work = tempfile.mkdtemp(prefix=".rpmdelta-create-", dir=out_dir)
    old_dir = os.path.join(work, "old")
    new_dir = os.path.join(work, "new")
    os.mkdir(old_dir)
    os.mkdir(new_dir)
    raw_tmp = None
    try:
        old = _open_and_load(old_rpm, old_fileobj, old_dir, True)
        new = _open_and_load(new_rpm, new_fileobj, new_dir, True)
        old.spool_dir = old_dir
        new.spool_dir = new_dir

        # Stable content index used by COPY instructions; the apply side
        # derives the identical ordering from its own sorted digest set.
        old_digests = sorted(old.content_files)
        old.digest_index = {d: i for i, d in enumerate(old_digests)}

        # New hard-link groups in first-payload-occurrence order.
        new_reg_groups = []
        seen_keys = set()
        for entry in new.entries.values():
            key = (*entry.dev, entry.ino)
            if entry.kind == "reg" and key not in seen_keys:
                seen_keys.add(key)
                new_reg_groups.append(key)
        new_dirs = sorted(
            (e for e in new.entries.values() if e.kind == "dir" and e.path != "/"),
            key=lambda e: e.path,
        )

        fd, raw_tmp = tempfile.mkstemp(prefix=".rpmdelta-", dir=out_dir)
        os.close(fd)
        raw = io.open(raw_tmp, "w+b")
        try:
            w = _HashingWriter(raw)
            w.write(DELTA_MAGIC)
            w.write(_u32(1))  # format version
            w.write(old.file_digest)
            w.write(new.file_digest)
            # Everything from here on is the authenticated body.
            w.reset_hash()

            w.write(_u32(len(new_reg_groups)))
            for key in new_reg_groups:
                members = new.groups[key]
                # In newc the single body holder's stored size is the logical
                # size shared by the whole group; an all-empty group has none.
                holder = next((m for m in members if m.has_body), None)
                size = holder.size if holder is not None else 0
                digest = _group_digest(new, key, members, size)

                ops = []
                blob_ranges = []
                if size > 0:
                    new_body_path = os.path.join(new_dir, new.content_files[digest])
                    _encode_group(digest, size, new_body_path, old, ops, blob_ranges)
                if len(ops) > MAX_OPS_PER_GROUP:
                    raise DeltaFormatError("instruction stream exceeds supported size")

                paths = sorted(m.path for m in members)
                w.write(_u32(len(paths)))
                for p in paths:
                    pb = p.encode("utf-8")
                    w.write(_u32(len(pb)))
                    w.write(pb)
                w.write(struct.pack("<H", members[0].mode & 0o7777))
                w.write(digest)
                w.write(_u64(size))
                w.write(_u32(len(ops)))
                for op in ops:
                    if op[0] == OP_COPY:
                        _, idx, src_off, length = op
                        w.write(bytes([OP_COPY]))
                        w.write(_u32(idx))
                        w.write(_u64(src_off))
                        w.write(_u64(length))
                    else:
                        _, blob_idx, length = op
                        w.write(bytes([OP_LITERAL]))
                        w.write(_u64(length))
                        w.write(blob_ranges[blob_idx])

            # ---- Directory manifest ---------------------------------------
            w.write(_u32(len(new_dirs)))
            for d in new_dirs:
                pb = d.path.encode("utf-8")
                w.write(_u32(len(pb)))
                w.write(pb)
                w.write(struct.pack("<H", d.mode & 0o7777))

            body_hash = w.hash.digest()
            raw.write(_FOOTER_MAGIC)
            raw.write(body_hash)
            raw.write(new.file_digest)
            raw.flush()
            os.replace(raw_tmp, delta_path)
            raw_tmp = None
        finally:
            raw.close()
    finally:
        if raw_tmp is not None and os.path.exists(raw_tmp):
            os.unlink(raw_tmp)
        shutil.rmtree(work, ignore_errors=True)


# ---------------------------------------------------------------------------
# apply_rpm_delta
# ---------------------------------------------------------------------------


def _write_rebuilt_body(fs, group, old_digests, open_old, path):
    """Stream one rebuilt body to *fs* and verify its content digest."""
    h = hashlib.sha256()
    with io.open(fs, "wb") as out:
        for op in group["ops"]:
            if op[0] == "literal":
                out.write(op[1])
                h.update(op[1])
                continue
            _, idx, src_off, length = op
            digest = old_digests[idx]
            remaining = length
            with open_old(digest) as src:
                src.seek(src_off)
                while remaining:
                    chunk = src.read(min(CHUNK, remaining))
                    if not chunk:
                        raise SourceUnavailableError(
                            "old body ended before COPY finished", path=path
                        )
                    out.write(chunk)
                    h.update(chunk)
                    remaining -= len(chunk)
    if h.digest() != group["digest"]:
        raise DeltaChecksumError(
            "rebuilt body failed its content checksum", path=path
        )


def _check_manifest_conflicts(groups, dirs):
    """Reject duplicate / type-contradicting / non-coexisting paths."""
    seen = {}
    all_paths = []
    for g in groups:
        for p in g["paths"]:
            all_paths.append((p, "reg"))
    for d in dirs:
        all_paths.append((d["path"], "dir"))
    for path, kind in all_paths:
        if path in seen and seen[path] != kind:
            raise PathConflictError("path declared with two types", path=path)
        seen[path] = kind
    for path, _kind in all_paths:
        parent = os.path.dirname(path)
        while parent and parent != "/":
            if seen.get(parent) == "reg":
                raise PathConflictError(
                    "regular file %s is also used as a parent directory" % parent,
                    path=path,
                )
            parent = os.path.dirname(parent)
    counts = {}
    for path, _ in all_paths:
        counts[path] = counts.get(path, 0) + 1
    for path, n in counts.items():
        if n > 1:
            raise PathConflictError("duplicate target path in delta", path=path)


def apply_rpm_delta(
    old_rpm=None,
    delta=None,
    target_dir=None,
    *,
    old_fileobj=None,
    delta_fileobj=None,
):
    """Reconstruct the new RPM's payload tree from the old RPM and a delta.

    *target_dir* must not exist yet; the tree is built in a sibling temporary
    directory and published atomically.  On any failure the target path is
    left untouched and all temporary state is removed.  Raises
    :class:`DeltaError` subclasses for delta-side problems and
    :class:`ExportError` subclasses if the cached old RPM is malformed.
    """
    if target_dir is None:
        raise DeltaFormatError("target_dir is required")
    target_dir = os.fspath(target_dir)
    parent = os.path.dirname(os.path.abspath(target_dir))
    if not os.path.isdir(parent):
        raise DeltaFormatError("parent of target directory does not exist: %s" % parent)
    if os.path.lexists(target_dir):
        raise PathConflictError("target path already exists: %s" % target_dir)

    delta_src, delta_owns = _open_source(delta, delta_fileobj)
    work = None
    try:
        delta_src.seek(0, io.SEEK_END)
        total = delta_src.tell()
        delta_src.seek(0)
        min_size = _HEADER_LEN + 4 + 4 + _FOOTER_LEN
        if total < min_size:
            raise DeltaTruncatedError("delta is smaller than the minimum framed size")

        magic = _read_exact(delta_src, len(DELTA_MAGIC), "delta magic")
        if magic != DELTA_MAGIC:
            raise DeltaFormatError("bad delta magic %r" % magic)
        version = _read_u32(delta_src, "format version")
        if version != 1:
            raise DeltaFormatError("unsupported delta format version %d" % version)
        old_digest = _read_digest(delta_src, "old RPM digest")
        new_digest = _read_digest(delta_src, "new RPM digest")

        body_start = _HEADER_LEN
        body_end = total - _FOOTER_LEN

        # Footer first: fixed size, read without pulling the whole delta in.
        delta_src.seek(body_end)
        footer = _read_exact(delta_src, _FOOTER_LEN, "delta footer")
        fm = len(_FOOTER_MAGIC)
        if footer[:fm] != _FOOTER_MAGIC:
            # A damaged or missing end record means the stream is incomplete
            # or corrupted at its tail; treat it as truncation rather than a
            # structural framing error in the header.
            raise DeltaTruncatedError("delta footer end record is missing or damaged")
        recorded_body_hash = footer[fm : fm + _DIGEST_LEN]
        recorded_new_digest = footer[fm + _DIGEST_LEN :]
        if recorded_new_digest != new_digest:
            raise DeltaChecksumError("footer new-RPM digest disagrees with header")

        # Stream the body once, authenticating every byte.
        delta_src.seek(body_start)
        hr = _HashingReader(delta_src)
        groups_raw = []
        dirs_raw = []
        ngroups = _read_u32(hr, "group count")
        if ngroups > MAX_MANIFEST_ENTRIES:
            raise DeltaFormatError("group count outside supported bounds")
        for _ in range(ngroups):
            npaths = _read_u32(hr, "path count")
            if npaths == 0 or npaths > MAX_MANIFEST_ENTRIES:
                raise DeltaFormatError("path count outside supported bounds")
            paths = [_read_path(hr) for _ in range(npaths)]
            mode = struct.unpack("<H", _read_exact(hr, 2, "mode"))[0]
            if mode & ~0o7777:
                raise DeltaFormatError("mode carries bits outside the permission set")
            digest = _read_digest(hr, "content digest")
            size = _read_u64(hr, "logical size")
            nops = _read_u32(hr, "op count")
            if nops > MAX_OPS_PER_GROUP:
                raise DeltaFormatError("op count outside supported bounds")
            ops = []
            for _ in range(nops):
                code = _read_exact(hr, 1, "opcode")[0]
                if code == OP_COPY:
                    idx = _read_u32(hr, "copy index")
                    src_off = _read_u64(hr, "copy offset")
                    length = _read_u64(hr, "copy length")
                    ops.append(("copy", idx, src_off, length))
                elif code == OP_LITERAL:
                    length = _read_u64(hr, "literal length")
                    if length > total:
                        raise DeltaFormatError("literal length implausibly large")
                    ops.append(("literal", _read_exact(hr, length, "literal body")))
                else:
                    raise DeltaFormatError("unknown opcode %d" % code)
            groups_raw.append(
                {
                    "paths": paths,
                    "mode": mode,
                    "digest": digest,
                    "size": size,
                    "ops": ops,
                }
            )
            if size == 0:
                if digest != _EMPTY_DIGEST or ops:
                    raise DeltaFormatError("empty body group is not framed as empty")
        ndirs = _read_u32(hr, "directory count")
        if ndirs > MAX_MANIFEST_ENTRIES:
            raise DeltaFormatError("directory count outside supported bounds")
        for _ in range(ndirs):
            path = _read_path(hr)
            mode = struct.unpack("<H", _read_exact(hr, 2, "directory mode"))[0]
            if mode & ~0o7777:
                raise DeltaFormatError("mode carries bits outside the permission set")
            dirs_raw.append({"path": path, "mode": mode})

        if hr.tell() != body_end - body_start:
            raise DeltaFormatError("delta body and footer do not line up")
        # hr only ever saw the bytes between body_start and body_end; compare
        # against the publisher's hash of exactly that region.
        if hr.hash.digest() != recorded_body_hash:
            raise DeltaChecksumError("delta body checksum mismatch")

        _check_manifest_conflicts(groups_raw, dirs_raw)

        # ---- Validate the cached old RPM against the publisher's -----------
        work = tempfile.mkdtemp(prefix=".rpmdelta-apply-", dir=parent)
        old_dir = os.path.join(work, "old")
        tree_tmp = os.path.join(work, "tree")
        os.mkdir(old_dir)
        os.mkdir(tree_tmp)
        try:
            # Byte identity first: cheap streaming hash, distinct error class.
            old_src, old_owns = _open_source(old_rpm, old_fileobj)
            try:
                old_src.seek(0)
                h = hashlib.sha256()
                while True:
                    chunk = old_src.read(CHUNK)
                    if not chunk:
                        break
                    h.update(chunk)
                if h.digest() != old_digest:
                    raise OldRpmMismatchError(
                        "cached old RPM bytes differ from the publisher's old RPM"
                    )
            finally:
                if old_owns:
                    old_src.close()

            old = _open_and_load(old_rpm, old_fileobj, old_dir, False)
            old.spool_dir = old_dir
            old_digests = sorted(old.content_files)

            # Every COPY instruction must resolve to bytes the old RPM holds.
            for g in groups_raw:
                for op in g["ops"]:
                    if op[0] != "copy":
                        continue
                    _, idx, src_off, length = op
                    if idx >= len(old_digests):
                        raise SourceUnavailableError(
                            "delta references old content index %d which does not exist"
                            % idx,
                            path=g["paths"][0],
                        )
                    digest = old_digests[idx]
                    avail = old.content_sizes[digest]
                    end = src_off + length
                    if end < src_off or end > avail:
                        raise SourceUnavailableError(
                            "COPY range exceeds the available old body",
                            path=g["paths"][0],
                        )

            def open_old(digest):
                return io.open(os.path.join(old_dir, old.content_files[digest]), "rb")

            # ---- Materialize the tree in the private directory -------------
            def ensure_parent(path):
                cur = ""
                for part in path.split("/")[1:-1]:
                    cur = cur + "/" + part
                    fs = os.path.join(tree_tmp, cur[1:])
                    if not os.path.exists(fs):
                        os.mkdir(fs)
                        os.chmod(fs, 0o755)

            # Explicit directories are created first with a writable default
            # mode so their contents can still be materialised; the package
            # permission bits are applied only after every file is in place.
            for d in dirs_raw:
                ensure_parent(d["path"])
            for d in sorted(dirs_raw, key=lambda d: d["path"].count("/")):
                os.makedirs(os.path.join(tree_tmp, d["path"][1:]), exist_ok=True)

            for g in groups_raw:
                for p in g["paths"]:
                    ensure_parent(p)
                anchor_fs = None
                for p in g["paths"]:
                    fs = os.path.join(tree_tmp, p[1:])
                    if anchor_fs is None:
                        anchor_fs = fs
                        if g["size"] == 0:
                            io.open(fs, "wb").close()
                            continue
                        _write_rebuilt_body(fs, g, old_digests, open_old, p)
                    else:
                        # Same newc identity: a real hard link, shared inode.
                        os.link(anchor_fs, fs)
                for p in g["paths"]:
                    os.chmod(os.path.join(tree_tmp, p[1:]), g["mode"] & 0o7777)

            for d in dirs_raw:
                os.chmod(os.path.join(tree_tmp, d["path"][1:]), d["mode"] & 0o7777)

            # ---- Publish atomically ----------------------------------------
            os.replace(tree_tmp, target_dir)
            tree_tmp = None
        finally:
            shutil.rmtree(work, ignore_errors=True)
    finally:
        if delta_owns:
            delta_src.close()
