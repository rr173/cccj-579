"""Build minimal but valid gzip-newc RPM fixtures for the export tests.

The builder intentionally exposes every field the verifier checks so the tests
can mutate individual bytes/records to produce precise corruption cases.
"""

from __future__ import annotations

import gzip
import os
import struct

RPM_MAGIC = b"\xed\xab\xee\xdb"
HEADER_MAGIC = b"\x8e\xad\xe8"

# Main header tags used by the strict parser.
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

TYPE_NULL = 0
TYPE_CHAR = 1
TYPE_INT8 = 2
TYPE_INT16 = 3
TYPE_INT32 = 4
TYPE_INT64 = 5
TYPE_STRING = 6
TYPE_BIN = 7
TYPE_STRING_ARRAY = 8


# ---------------------------------------------------------------------------
# newc CPIO
# ---------------------------------------------------------------------------


def _align4(buf):
    pad = (-len(buf)) % 4
    if pad:
        buf.extend(b"\x00" * pad)


def cpio_newc_record(
    name,
    *,
    mode,
    filesize=0,
    ino=0,
    nlink=1,
    devmajor=0,
    devminor=0,
    rdevmajor=0,
    rdevminor=0,
    uid=0,
    gid=0,
    mtime=0,
    check=0,
    body=b"",
    magic=b"070701",
):
    if isinstance(name, str):
        name = name.encode("utf-8")
    name_blob = name + b"\x00"
    out = b""
    header = magic
    for value in (
        ino,
        mode,
        uid,
        gid,
        nlink,
        mtime,
        filesize,
        devmajor,
        devminor,
        rdevmajor,
        rdevminor,
        len(name_blob),
        check,
    ):
        header += b"%08X" % value
    assert len(header) == 110
    out = bytearray()
    out += header
    out += name_blob
    _align4(out)
    out += body
    _align4(out)
    return bytes(out)


def cpio_trailer():
    return cpio_newc_record(
        "TRAILER!!!", mode=0, nlink=1, devmajor=0, devminor=0, ino=0
    )


def build_cpio(members, *, block_pad=512):
    """members: list of dicts with keys name, mode, content, devmajor,
    devminor, ino, nlink, kind ('reg'|'dir')."""
    buf = b""
    for m in members:
        body = m.get("content", b"")
        buf += cpio_newc_record(
            m["name"],
            mode=m["mode"],
            filesize=len(body),
            ino=m["ino"],
            nlink=m["nlink"],
            devmajor=m["devmajor"],
            devminor=m["devminor"],
            body=body,
            mtime=m.get("mtime", 0),
        )
    buf += cpio_trailer()
    if block_pad:
        pad = (-len(buf)) % block_pad
        buf += b"\x00" * pad
    return buf


# ---------------------------------------------------------------------------
# RPM headers
# ---------------------------------------------------------------------------


def _header(entries):
    """entries: list of (tag, type, payload-bytes, count)."""
    entries = sorted(entries, key=lambda e: e[0])
    index = b""
    store = b""
    for tag, ty, payload, count in entries:
        index += struct.pack("!IIII", tag, ty, len(store), count)
        store += payload
    head = HEADER_MAGIC + bytes([1]) + b"\x00" * 4
    head += struct.pack("!ii", len(entries), len(store))
    return head + index + store


def _strings_payload(strings):
    return b"".join(s.encode("utf-8") + b"\x00" for s in strings)


def _int32_payload(values):
    return struct.pack("!%dI" % len(values), *values)


def _int16_payload(values):
    return struct.pack("!%dH" % len(values), *values)


def build_rpm(members, payload, *, gzip_mtime=0, extra_header_entries=()):
    """Wrap a CPIO byte string as a gzip-newc RPM matching *members*.

    members use the same dict shape as :func:`build_cpio` plus canonical
    absolute path names.
    """
    basenames = []
    dirnames = []
    dirindexes = []
    sizes = []
    modes = []
    devices = []
    inodes = []
    flags = []
    # Directory paths advertised by the header, in payload order.
    for m in members:
        if m["kind"] != "dir":
            continue
        path = m["name"]
        if path.startswith("./"):
            path = path[2:]
        dname = path.rstrip("/") + "/"
        if dname not in dirnames:
            dirnames.append(dname)
    # Real RPM headers enumerate regular files in the basenames arrays.
    header_members = [m for m in members if m["kind"] == "reg"]
    for m in header_members:
        path = m["name"]
        if path.startswith("./"):
            path = path[2:]
        d, base = path.rsplit("/", 1)
        dname = d + "/"
        if dname not in dirnames:
            dirnames.append(dname)
        dirindexes.append(dirnames.index(dname))
        basenames.append(base)
        sizes.append(m.get("logical_size", len(m.get("content", b""))))
        modes.append(m["mode"])
        devices.append(os.makedev(m["devmajor"], m["devminor"]))
        inodes.append(m["ino"])
        flags.append(m.get("flags", 0))

    entries = [
        (T_BASENAMES, TYPE_STRING_ARRAY, _strings_payload(basenames), len(basenames)),
        (T_DIRNAMES, TYPE_STRING_ARRAY, _strings_payload(dirnames), len(dirnames)),
        (T_DIRINDEXES, TYPE_INT32, _int32_payload(dirindexes), len(dirindexes)),
        (T_FILESIZES, TYPE_INT32, _int32_payload(sizes), len(sizes)),
        (T_FILEMODES, TYPE_INT16, _int16_payload(modes), len(modes)),
        (T_FILEDEVICES, TYPE_INT32, _int32_payload(devices), len(devices)),
        (T_FILEINODES, TYPE_INT32, _int32_payload(inodes), len(inodes)),
        (T_FILEFLAGS, TYPE_INT32, _int32_payload(flags), len(flags)),
        (T_ARCHIVE_FORMAT, TYPE_STRING, _strings_payload(["cpio"]), 1),
        (
            T_ARCHIVE_COMPRESSION,
            TYPE_STRING,
            _strings_payload(["gzip"]),
            1,
        ),
    ]
    entries.extend(extra_header_entries)

    lead = RPM_MAGIC
    lead += struct.pack("!BB", 3, 0)
    lead += struct.pack("!hh", 0, 1)
    lead += b"fixture-1.0-1".ljust(66, b"\x00")
    lead += struct.pack("!hh", 1, 5)
    lead += b"\x00" * 16
    assert len(lead) == 96

    sig = _header([])  # empty signature header
    sig += b"\x00" * ((-len(sig)) % 8)
    main = _header(entries)
    gz = gzip.compress(payload, compresslevel=6, mtime=gzip_mtime)
    return lead + sig + main + gz


def reg(path, content, *, mode=0o100644, group=None, nlink=1,
        devmajor=0, devminor=0, ino=None, logical_size=None, flags=0):
    if group is not None:
        devmajor, devminor, ino = group
    if ino is None:
        ino = abs(hash(path)) & 0xFFFFFFFF or 1
    m = {
        "name": path,
        "mode": mode,
        "content": content,
        "devmajor": devmajor,
        "devminor": devminor,
        "ino": ino,
        "nlink": nlink,
        "kind": "reg",
        "flags": flags,
    }
    if logical_size is not None:
        m["logical_size"] = logical_size
    return m


def directory(path, *, mode=0o040755, devmajor=0, devminor=0, ino=0, nlink=2):
    return {
        "name": path,
        "mode": mode,
        "content": b"",
        "devmajor": devmajor,
        "devminor": devminor,
        "ino": ino,
        "nlink": nlink,
        "kind": "dir",
    }


def hardlink_group(paths, body_path, content, *, mode=0o100644,
                   devmajor=0, devminor=0, ino=2000):
    """Build a hard-link group; only *body_path* stores the bytes.

    Header logical sizes are equal for every member; only the body holder's
    CPIO record carries the bytes.
    """
    n = len(paths)
    out = []
    for p in paths:
        m = reg(
            p,
            content if p == body_path else b"",
            mode=mode,
            group=(devmajor, devminor, ino),
            nlink=n,
            logical_size=len(content),
        )
        out.append(m)
    return out
