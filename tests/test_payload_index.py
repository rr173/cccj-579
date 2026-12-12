"""Tests for the persistent random-access RPM payload query index."""

import gzip
import io
import os
import random
import struct
import sys
import tempfile
import unittest
import zlib

sys.path.insert(0, "/workspace")

from tests import fixture_build as fb
from rpmfile import payload_index as pi
from rpmfile import select_export as se
from rpmfile._zran import _InflateStream  # noqa: F401  (exercises ctypes binding)


class _Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="pidx-test-")
        self.rpm_path = os.path.join(self.tmp, "a.rpm")
        self.idx_path = os.path.join(self.tmp, "a.idx")

    def write(self, members=None, payload=None, raw=None):
        if raw is not None:
            with open(self.rpm_path, "wb") as f:
                f.write(raw)
            return
        if payload is None:
            payload = fb.build_cpio(members)
        with open(self.rpm_path, "wb") as f:
            f.write(fb.build_rpm(members, payload))

    def build(self, members=None, payload=None, raw=None):
        if members is not None or raw is not None:
            self.write(members, payload=payload, raw=raw)
        pi.build_payload_index(self.rpm_path, self.idx_path)

    def open(self):
        return pi.open_payload_index(self.rpm_path, self.idx_path)

    def _read(self, path):
        with open(path, "rb") as f:
            return f.read()

    def _write(self, path, blob):
        with open(path, "wb") as f:
            f.write(blob)


def _varied(n, seed):
    rng = random.Random(seed)
    out = bytearray()
    while len(out) < n:
        choice = rng.randrange(4)
        if choice == 0:
            out += os.urandom(rng.randrange(1, 200))
        elif choice == 1:
            out += (b"abcdefgh" * rng.randrange(1, 64))[: rng.randrange(1, 500)]
        else:
            out += bytes(rng.randrange(256) for _ in range(rng.randrange(1, 300)))
    return bytes(out[:n])


class BuildAndQueryTest(_Base):
    def _members(self):
        return [
            fb.directory("/d"),
            fb.directory("/d/sub"),
            fb.reg("/d/small", b"hello", ino=1),
            fb.reg("/d/empty", b"", ino=2),
            fb.reg("/d/big", _varied(300000, 3), ino=4),
        ]

    def test_build_and_full_read(self):
        members = self._members()
        truth = {m["name"]: m.get("content", b"") for m in members}
        self.build(members)
        with self.open() as q:
            self.assertEqual(q.names(), sorted(p for p in truth if p.startswith("/")))
            for path, body in truth.items():
                if q.is_directory(path):
                    continue
                self.assertEqual(q.size(path), len(body))
                self.assertEqual(q.read_range(path, 0, len(body)), body)

    def test_random_ranges_match(self):
        members = self._members()
        truth = {m["name"]: m.get("content", b"") for m in members}
        self.build(members)
        rng = random.Random(99)
        with self.open() as q:
            for _ in range(200):
                path = rng.choice([p for p in truth if not q.is_directory(p)])
                body = truth[path]
                start = rng.randrange(0, len(body) + 1)
                length = rng.randrange(0, 70000)
                self.assertEqual(
                    q.read_range(path, start, length),
                    body[start : start + length],
                    (path, start, length),
                )

    def test_end_semantics(self):
        members = self._members()
        self.build(members)
        with self.open() as q:
            body = _varied(300000, 3)
            self.assertEqual(q.read_range("/d/big", len(body), 10), b"")
            self.assertEqual(q.read_range("/d/big", len(body) + 5, 10), b"")
            # Short read when the range runs past the end.
            self.assertEqual(
                q.read_range("/d/big", len(body) - 5, 100), body[-5:]
            )
            self.assertEqual(q.read_range("/d/big", 0, 0), b"")
            # Zero-length file.
            self.assertEqual(q.read_range("/d/empty", 0, 10), b"")
            self.assertEqual(q.size("/d/empty"), 0)

    def test_invalid_arguments(self):
        self.build(self._members())
        with self.open() as q:
            for bad_start in (-1, 1.0, "0", True):
                with self.assertRaises((ValueError, TypeError)):
                    q.read_range("/d/small", bad_start, 1)
            for bad_len in (-1, 1.0, "1", False):
                with self.assertRaises((ValueError, TypeError)):
                    q.read_range("/d/small", 0, bad_len)

    def test_missing_path_and_directory_rejected(self):
        self.build(self._members())
        with self.open() as q:
            with self.assertRaises(pi.RPMNotFoundError):
                q.read_range("/d/nope", 0, 10)
            for d in ("/d", "/d/sub"):
                with self.assertRaises(pi.RPMNotFoundError):
                    q.read_range(d, 0, 10)
                self.assertTrue(q.is_directory(d))
            self.assertFalse(q.exists("/d/nope"))

    def test_hardlinks_share_body_regardless_of_order(self):
        body = _varied(200000, 7)
        # The holder is the *second* path; the first is an empty placeholder.
        members = [
            fb.directory("/h"),
        ]
        group = fb.hardlink_group(
            ["/h/link_first", "/h/holder_second", "/h/link_third"],
            "/h/holder_second",
            body,
        )
        members += group
        self.build(members)
        rng = random.Random(11)
        with self.open() as q:
            for path in ("/h/link_first", "/h/holder_second", "/h/link_third"):
                self.assertEqual(q.size(path), len(body))
                self.assertEqual(q.read_range(path, 0, len(body)), body)
                for _ in range(30):
                    start = rng.randrange(len(body))
                    length = rng.randrange(1, 5000)
                    self.assertEqual(
                        q.read_range(path, start, length),
                        body[start : start + length],
                    )

    def test_dot_slash_payload_paths(self):
        body = b"payload-text" * 50
        members = [
            fb.directory("./d"),
            fb.reg("./d/f", body, ino=9),
        ]
        self.build(members)
        with self.open() as q:
            self.assertEqual(q.read_range("/d/f", 0, len(body)), body)
            self.assertTrue(q.exists("/d/f"))


def _gzip_with_flags(data, flg, extra=b"", name=b"", comment=b""):
    co = zlib.compressobj(6, zlib.DEFLATED, -15)
    defl = co.compress(data) + co.flush()
    crc = zlib.crc32(data) & 0xFFFFFFFF
    hdr = bytearray(b"\x1f\x8b\x08" + bytes([flg]) + b"\x00\x00\x00\x00\x00\xff")
    if flg & 4:
        hdr += struct.pack("<H", len(extra)) + extra
    if flg & 8:
        hdr += name + b"\x00"
    if flg & 16:
        hdr += comment + b"\x00"
    if flg & 2:
        hdr += struct.pack("<H", zlib.crc32(bytes(hdr)) & 0xFFFF)
    return bytes(hdr) + defl + struct.pack("<II", crc, len(data) & 0xFFFFFFFF)


class GzipHeaderTest(_Base):
    def _rpm_with_gzip(self, gz_blob, payload):
        members = [fb.directory("/d"), fb.reg("/d/f", b"hd" * 25, ino=1)]
        normal = fb.build_rpm(members, payload)
        off = normal.index(b"\x1f\x8b")
        self.write(raw=normal[:off] + gz_blob)
    def test_optional_header_fields(self):
        members = [fb.directory("/d"), fb.reg("/d/f", b"hd" * 25, ino=1)]
        payload = fb.build_cpio(members)
        variants = {
            "fextra": _gzip_with_flags(payload, 4, extra=b"XY" + b"Z" * 10),
            "fname_comment": _gzip_with_flags(payload, 24, name=b"n", comment=b"c"),
            "fhcrc": _gzip_with_flags(payload, 2),
            "fextra_fname": _gzip_with_flags(payload, 12, extra=b"AB", name=b"q"),
        }
        for label, gz_blob in variants.items():
            self._rpm_with_gzip(gz_blob, payload)
            pi.build_payload_index(self.rpm_path, self.idx_path)
            with self.open() as q:
                self.assertEqual(
                    q.read_range("/d/f", 0, 50), (b"hd" * 25), label
                )

    def test_reserved_flag_rejected(self):
        members = [fb.directory("/d"), fb.reg("/d/f", b"hd", ino=1)]
        payload = fb.build_cpio(members)
        gz_blob = _gzip_with_flags(payload, 0)
        gz_blob = gz_blob[:3] + bytes([0x20]) + gz_blob[4:]
        self._rpm_with_gzip(gz_blob, payload)
        with self.assertRaises(se.GzipFormatError):
            pi.build_payload_index(self.rpm_path, self.idx_path)
        self.assertFalse(os.path.exists(self.idx_path))


class ReadBudgetTest(_Base):
    def test_each_query_under_budget(self):
        # Build a payload large enough to contain many deflate blocks.
        body = _varied(2_500_000, 21)
        members = [fb.directory("/p"), fb.reg("/p/f", body, ino=1)]
        self.build(members)

        for start in (0, len(body) // 2, len(body) - 64 * 1024):
            q = self.open()
            try:
                got = q.read_range("/p/f", start, 64 * 1024)
                # bytes_read covers open-time envelope verification plus the
                # whole query, matching the cumulative cold-process contract.
                nread = q.bytes_read
            finally:
                q.close()
            self.assertEqual(got, body[start : start + 64 * 1024])
            self.assertLessEqual(nread, pi.READ_BUDGET, "query read %d bytes" % nread)
            self.assertGreater(nread, 0)


class RejectionTest(_Base):
    def _good(self):
        members = [
            fb.directory("/d"),
            fb.reg("/d/f", b"abc" * 100, ino=1),
        ]
        payload = fb.build_cpio(members)
        return members, payload, fb.build_rpm(members, payload)

    def test_no_index_left_after_failure(self):
        members, payload, raw = self._good()
        # Corrupt the gzip CRC by flipping a trailer byte.
        bad = bytearray(raw)
        bad[-1] ^= 0xFF
        self.write(raw=bytes(bad))
        with self.assertRaises(se.ExportError):
            pi.build_payload_index(self.rpm_path, self.idx_path)
        self.assertFalse(os.path.exists(self.idx_path))

    def test_truncated_rpm(self):
        _members, _payload, raw = self._good()
        self.write(raw=raw[: len(raw) // 2])
        with self.assertRaises(se.ExportError):
            pi.build_payload_index(self.rpm_path, self.idx_path)
        self.assertFalse(os.path.exists(self.idx_path))

    def test_bad_cpio_magic_rejected(self):
        members, payload, raw = self._good()
        # Locate and flip the newc magic inside the gzip payload by rebuilding
        # the cpio with a corrupt record instead.
        corrupt = bytearray(payload)
        corrupt[0:6] = b"999999"
        bad_rpm = fb.build_rpm(members, bytes(corrupt))
        self.write(raw=bad_rpm)
        with self.assertRaises(se.ExportError):
            pi.build_payload_index(self.rpm_path, self.idx_path)

    def test_header_payload_size_conflict(self):
        members, payload, _raw = self._good()
        # Header claims a different logical size than the stored body.
        wrong = [
            fb.directory("/d"),
            fb.reg("/d/f", b"abc" * 100, ino=1, logical_size=999),
        ]
        bad_rpm = fb.build_rpm(wrong, payload)
        self.write(raw=bad_rpm)
        with self.assertRaises(se.ConsistencyError):
            pi.build_payload_index(self.rpm_path, self.idx_path)

    def test_hardlink_conflict_rejected(self):
        body = b"x" * 1000
        good = [fb.directory("/h")] + fb.hardlink_group(
            ["/h/a", "/h/b"], "/h/a", body
        )
        payload = fb.build_cpio(good)
        # Give the header a different inode for one path, breaking identity.
        broken = [fb.directory("/h"), fb.reg("/h/a", body, ino=5, nlink=2),
                  fb.reg("/h/b", b"", ino=6, nlink=2, logical_size=len(body))]
        bad_rpm = fb.build_rpm(broken, payload)
        self.write(raw=bad_rpm)
        with self.assertRaises(se.ExportError):
            pi.build_payload_index(self.rpm_path, self.idx_path)

    def test_second_gzip_member_rejected(self):
        _members, _payload, raw = self._good()
        self.write(raw=raw + gzip.compress(b"extra", mtime=0))
        with self.assertRaises(se.ExportError):
            pi.build_payload_index(self.rpm_path, self.idx_path)

    def test_unsupported_compression_rejected(self):
        members, payload, _raw = self._good()
        # A second archive_compression entry overrides the default "gzip".
        bad = fb.build_rpm(
            members,
            payload,
            extra_header_entries=[
                (
                    fb.T_ARCHIVE_COMPRESSION,
                    fb.TYPE_STRING,
                    fb._strings_payload(["xz"]),
                    1,
                )
            ],
        )
        self.write(raw=bad)
        with self.assertRaises(se.UnsupportedFeatureError):
            pi.build_payload_index(self.rpm_path, self.idx_path)
        self.assertFalse(os.path.exists(self.idx_path))


class IndexIntegrityTest(_Base):
    def setUp(self):
        super().setUp()
        members = [
            fb.directory("/d"),
            fb.reg("/d/f", _varied(400000, 5), ino=1),
        ]
        self.build(members)

    def test_truncated_index_rejected(self):
        blob = self._read(self.idx_path)
        for cut in (0, 10, len(blob) - 1, len(blob) - 32):
            with open(self.idx_path, "wb") as f:
                f.write(blob[:cut])
            with self.assertRaises(pi.IndexFormatError):
                pi.open_payload_index(self.rpm_path, self.idx_path)

    def test_corrupt_index_rejected(self):
        blob = bytearray(self._read(self.idx_path))
        # Flip a byte in the middle (inside an access point/file record).
        blob[len(blob) // 2] ^= 0xA5
        with open(self.idx_path, "wb") as f:
            f.write(blob)
        with self.assertRaises(pi.IndexFormatError):
            pi.open_payload_index(self.rpm_path, self.idx_path)

    def test_trailer_tampering_rejected(self):
        blob = bytearray(self._read(self.idx_path))
        blob[-1] ^= 0x01
        with open(self.idx_path, "wb") as f:
            f.write(blob)
        with self.assertRaises(pi.IndexFormatError):
            pi.open_payload_index(self.rpm_path, self.idx_path)

    def test_bad_magic_rejected(self):
        blob = bytearray(self._read(self.idx_path))
        blob[0] ^= 0xFF
        # Recompute nothing: checksum will fail first; confirm rejection.
        with open(self.idx_path, "wb") as f:
            f.write(blob)
        with self.assertRaises(pi.IndexFormatError):
            pi.open_payload_index(self.rpm_path, self.idx_path)

    def test_rpm_size_mismatch_rejected(self):
        with open(self.rpm_path, "ab") as f:
            f.write(b"\x00")
        with self.assertRaises(pi.IndexFormatError):
            pi.open_payload_index(self.rpm_path, self.idx_path)

    def test_rpm_trailer_tamper_rejected(self):
        blob = bytearray(self._read(self.rpm_path))
        # Keep the length identical so the size check passes; flip a trailer
        # byte, which the envelope verification must catch.
        blob[-1] ^= 0xFF
        with open(self.rpm_path, "wb") as f:
            f.write(blob)
        with self.assertRaises(pi.IndexFormatError):
            pi.open_payload_index(self.rpm_path, self.idx_path)

    def test_out_of_range_record_rejected(self):
        # Build a structurally well-formed index (valid checksum) whose file
        # record points past the end of the payload; semantic validation, not
        # just the checksum, must reject it.
        fd, path = tempfile.mkstemp(dir=self.tmp)
        os.close(fd)
        bad_files = {"/d/f": (pi._KIND_FILE, 100, 999_999_999, (0, 0, 7))}
        with open(path, "wb") as f:
            pi._write_index(
                f.fileno(),
                rpm_size=os.path.getsize(self.rpm_path),
                payload_gz_off=100,
                deflate_off=110,
                deflate_len=10,
                total_out=50,
                gz_crc=1,
                gz_isize=50,
                points=[(0, 0, 0, b"", 0)],
                files=bad_files,
            )
        with self.assertRaises(pi.IndexFormatError):
            pi._load_index(path)

    def _write_synthetic(self, path, **overrides):
        params = dict(
            rpm_size=4096,
            payload_gz_off=100,
            deflate_off=110,
            deflate_len=2000,
            total_out=5000,
            gz_crc=1,
            gz_isize=5000,
            points=[(0, 0, 0, b"", 0)],
            files={"/d/f": (pi._KIND_FILE, 10, 20, (0, 0, 7))},
        )
        params.update(overrides)
        fd, p = tempfile.mkstemp(dir=self.tmp)
        os.close(fd)
        with open(p, "wb") as f:
            pi._write_index(f.fileno(), **params)
        return p

    def test_access_point_outside_stream_rejected(self):
        path = self._write_synthetic(
            None, points=[(0, 0, 0, b"", 0), (9999, 0, 10, b"", 0)]
        )
        with self.assertRaises(pi.IndexFormatError):
            pi._load_index(path)

    def test_bad_origin_point_rejected(self):
        # A non-origin first point must be rejected even with a valid checksum.
        path = self._write_synthetic(
            None, points=[(0, 0, 5, b"", 0)]
        )
        with self.assertRaises(pi.IndexFormatError):
            pi._load_index(path)

    def test_inconsistent_layout_rejected(self):
        path = self._write_synthetic(None, payload_gz_off=3000, deflate_off=110)
        with self.assertRaises(pi.IndexFormatError):
            pi._load_index(path)


class QueryIntegrityTest(_Base):
    def _build_multi_anchor(self):
        # Mixed, large enough content plus a small span forces several access
        # points so mid-stream corruption lands between CRC anchors.
        body = _varied(1_500_000, 31)
        members = [fb.directory("/d"), fb.reg("/d/f", body, ino=1)]
        payload = fb.build_cpio(members)
        self.write(members, payload=payload)
        pi.build_payload_index(self.rpm_path, self.idx_path, span=100_000)
        return body, pi._load_index(self.idx_path)

    def test_mid_stream_corruption_never_returns_wrong_bytes(self):
        body, data = self._build_multi_anchor()
        original = self._read(self.rpm_path)
        self.assertGreater(len(data.points), 3)
        wrong_deliveries = 0
        checked = 0
        for i in range(len(data.points) - 1):
            c0, c1 = data.points[i][0], data.points[i + 1][0]
            if c1 <= c0:
                continue
            corrupt = bytearray(original)
            corrupt[data.deflate_off + (c0 + c1) // 2] ^= 0xFF
            self._write(self.rpm_path, bytes(corrupt))
            u0, u1 = data.points[i][2], data.points[i + 1][2]
            qstart = (u0 + u1) // 2
            checked += 1
            q = pi.open_payload_index(self.rpm_path, self.idx_path)
            try:
                got = q.read_range("/d/f", qstart, 64)
                # If anything is returned it must still equal the true bytes.
                if got != body[qstart : qstart + 64]:
                    wrong_deliveries += 1
            except pi.IndexFormatError:
                pass
            finally:
                q.close()
        self._write(self.rpm_path, original)
        self.assertGreater(checked, 1)
        self.assertEqual(wrong_deliveries, 0)

    def test_healthy_bytes_still_correct_after_integrity_checks(self):
        body, _ = self._build_multi_anchor()
        with self.open() as q:
            self.assertEqual(q.read_range("/d/f", 0, len(body)), body)
            self.assertEqual(
                q.read_range("/d/f", 700_000, 64 * 1024),
                body[700_000 : 700_000 + 64 * 1024],
            )


class FailureIsolationTest(_Base):
    def test_healthy_query_after_failed_opens_same_process(self):
        good_members = [
            fb.directory("/d"),
            fb.reg("/d/f", b"healthy" * 100, ino=1),
        ]
        good_payload = fb.build_cpio(good_members)
        good_rpm = fb.build_rpm(good_members, good_payload)
        self.write(raw=good_rpm)
        pi.build_payload_index(self.rpm_path, self.idx_path)

        # A series of failing opens must not poison the healthy index/RPM.
        corrupt_idx = os.path.join(self.tmp, "corrupt.idx")
        with open(corrupt_idx, "wb") as f:
            f.write(b"not an index")
        for _ in range(3):
            with self.assertRaises(pi.IndexFormatError):
                pi.open_payload_index(self.rpm_path, corrupt_idx)

        # Build attempt on a broken RPM must also leave state clean.
        broken_rpm = os.path.join(self.tmp, "broken.rpm")
        with open(broken_rpm, "wb") as f:
            f.write(good_rpm[: len(good_rpm) // 2])
        broken_idx = os.path.join(self.tmp, "broken.idx")
        with self.assertRaises(se.ExportError):
            pi.build_payload_index(broken_rpm, broken_idx)

        with self.open() as q:
            self.assertEqual(
                q.read_range("/d/f", 0, 700), (b"healthy" * 100)[:700]
            )

    def test_failed_then_healthy_query_repeated_cycles(self):
        body = _varied(800_000, 41)
        members = [fb.directory("/d"), fb.reg("/d/f", body, ino=1)]
        payload = fb.build_cpio(members)
        original = fb.build_rpm(members, payload)
        self.write(raw=original)
        pi.build_payload_index(self.rpm_path, self.idx_path, span=100_000)
        data = pi._load_index(self.idx_path)

        for _ in range(3):
            # Corrupt a mid-stream compressed byte; a read spanning the
            # affected region must fail rather than deliver wrong bytes.
            corrupt = bytearray(original)
            corrupt[data.deflate_off + data.deflate_len // 2] ^= 0xFF
            self._write(self.rpm_path, bytes(corrupt))
            q = pi.open_payload_index(self.rpm_path, self.idx_path)
            try:
                with self.assertRaises(pi.IndexFormatError):
                    # Read well past the middle so the corruption is covered.
                    q.read_range("/d/f", 0, len(body))
            finally:
                q.close()

            # Restore the healthy RPM; queries must succeed again in-process.
            self._write(self.rpm_path, original)
            with self.open() as q:
                self.assertEqual(
                    q.read_range("/d/f", 1000, 64), body[1000:1064]
                )


class FileObjectTest(_Base):
    def test_build_and_query_via_file_objects(self):
        body = _varied(120000, 13)
        members = [fb.directory("/o"), fb.reg("/o/f", body, ino=1)]
        payload = fb.build_cpio(members)
        raw = fb.build_rpm(members, payload)
        with open(self.rpm_path, "wb") as f:
            f.write(raw)
        with open(self.rpm_path, "rb") as f:
            pi.build_payload_index(f, self.idx_path)
        with open(self.rpm_path, "rb") as f:
            q = pi.open_payload_index(f, self.idx_path)
            self.assertEqual(q.read_range("/o/f", 123, 456), body[123:579])
            q.close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
