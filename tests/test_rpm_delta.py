"""Tests for the binary RPM delta interface (rpmfile.rpm_delta)."""

import hashlib
import io
import os
import shutil
import struct
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from tests import fixture_build as fb
from rpmfile import rpm_delta as rd


def _write(path, members):
    payload = fb.build_cpio(members)
    with open(path, "wb") as f:
        f.write(fb.build_rpm(members, payload))


def _tree_inodes(root):
    """Map relative path -> (is_dir, st.st_ino, st_mode low bits, content)."""
    out = {}
    for dirpath, dirnames, filenames in os.walk(root):
        for name in dirnames + filenames:
            full = os.path.join(dirpath, name)
            rel = os.path.relpath(full, root)
            st = os.lstat(full)
            is_dir = os.path.isdir(full)
            if is_dir:
                content = b""
            else:
                with open(full, "rb") as fh:
                    content = fh.read()
            out[rel] = (is_dir, st.st_ino, stat_low(st), content)
    return out


def stat_low(st):
    import stat as statmod

    return statmod.S_IMODE(st.st_mode)


def refooter(data):
    """Recompute the delta footer after a same-length body tamper."""
    body = data[rd._HEADER_LEN : len(data) - rd._FOOTER_LEN]
    h = hashlib.sha256(body).digest()
    # Keep the recorded new-RPM digest byte string from the original footer.
    new_digest = data[-rd._DIGEST_LEN:]
    return data[: len(data) - rd._FOOTER_LEN] + rd._FOOTER_MAGIC + h + new_digest


class _Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="rpmdelta-test-")
        self.old_rpm = os.path.join(self.tmp, "old.rpm")
        self.new_rpm = os.path.join(self.tmp, "new.rpm")
        self.delta = os.path.join(self.tmp, "patch.bin")
        self.target = os.path.join(self.tmp, "tree")

    def tearDown(self):
        # Reconstructed trees may contain read-only directories; make them
        # writable again before removal.
        def _on_error(func, path, exc_info):
            os.chmod(os.path.dirname(path), 0o700)
            os.chmod(path, 0o700)
            func(path)

        shutil.rmtree(self.tmp, onerror=_on_error)

    def make(self, old_members, new_members):
        _write(self.old_rpm, old_members)
        _write(self.new_rpm, new_members)
        rd.create_rpm_delta(self.old_rpm, self.new_rpm, self.delta)

    def apply(self):
        rd.apply_rpm_delta(self.old_rpm, self.delta, self.target)

    def read_delta(self):
        with open(self.delta, "rb") as f:
            return f.read()

    def read_old_rpm(self):
        with open(self.old_rpm, "rb") as f:
            return f.read()


class RoundTripTest(_Base):
    def test_dirs_files_modes_empty_dirs(self):
        old = [
            fb.directory("/etc"),
            fb.reg("/etc/a", b"alpha", mode=0o100644, ino=1),
            fb.directory("/bin"),
            fb.reg("/bin/x", b"execute", mode=0o100755, ino=2),
        ]
        new = [
            fb.directory("/etc", mode=0o040750),
            fb.reg("/etc/a", b"alpha2", mode=0o100640, ino=11),
            fb.directory("/bin"),
            fb.reg("/bin/x", b"execute", mode=0o100755, ino=12),
            fb.directory("/empty"),  # brand new empty directory
            fb.reg("/empty/zero", b"", mode=0o100600, ino=13),
        ]
        self.make(old, new)
        self.apply()
        tree = _tree_inodes(self.target)
        self.assertEqual(tree["etc/a"][3], b"alpha2")
        self.assertEqual(tree["etc/a"][2], 0o640)
        self.assertEqual(tree["bin/x"][3], b"execute")
        self.assertEqual(tree["bin/x"][2], 0o755)
        self.assertTrue(tree["empty"][0])
        self.assertEqual(tree["empty/zero"][3], b"")
        self.assertEqual(tree["empty/zero"][2], 0o600)
        self.assertEqual(tree["etc"][2], 0o750)

    def test_renamed_deleted_paths_do_not_remain(self):
        old = [
            fb.directory("/old"),
            fb.reg("/old/gone", b"some-bytes-" * 50, ino=1),
            fb.reg("/old/moveme", b"moved-bytes-" * 50, ino=2),
        ]
        new = [
            fb.directory("/newloc"),
            fb.reg("/newloc/moved", b"moved-bytes-" * 50, ino=20),
        ]
        self.make(old, new)
        self.apply()
        tree = _tree_inodes(self.target)
        names = set(tree)
        self.assertIn("newloc/moved", names)
        self.assertNotIn("old", names)
        self.assertNotIn("old/gone", names)
        self.assertNotIn("old/moveme", names)
        self.assertEqual(tree["newloc/moved"][3], b"moved-bytes-" * 50)

    def test_hardlinks_shared_independent_files_distinct_inodes(self):
        old = [fb.directory("/d"), fb.reg("/d/indep1", b"same" * 100, ino=1)]
        new = [
            fb.directory("/d"),
            # Independent files with identical content must not share an inode.
            fb.reg("/d/indep1", b"same" * 100, ino=1),
            fb.reg("/d/indep2", b"same" * 100, ino=2),
            # Hard-linked group: only one body, three names.
            *fb.hardlink_group(
                ["/d/l1", "/d/l2", "/d/holder"], "/d/holder", b"linked" * 100, ino=99
            ),
        ]
        self.make(old, new)
        self.apply()
        tree = _tree_inodes(self.target)
        self.assertNotEqual(tree["d/indep1"][1], tree["d/indep2"][1])
        self.assertEqual(tree["d/l1"][1], tree["d/l2"][1])
        self.assertEqual(tree["d/l2"][1], tree["d/holder"][1])
        self.assertEqual(tree["d/l1"][3], b"linked" * 100)
        self.assertEqual(tree["d/indep1"][3], b"same" * 100)

    def test_reorder_and_insertions_small_scale(self):
        # Mirrors the field scenario at small scale: rename, reorder, insert
        # distinct 64-byte blocks at distinct early offsets.
        files = {}
        for i in range(6):
            files[i] = bytes((i * 7 + j) & 0xFF for j in range(128 * 1024))
        old = [fb.directory("/p")]
        for i, blob in files.items():
            old.append(fb.reg("/p/f%02d" % i, blob, ino=100 + i))
        new = [fb.directory("/q")]
        inserted = {}
        order = list(range(6))[::-1]
        for j, i in enumerate(order):
            blob = files[i]
            at = 1024 + i * 512
            extra = bytes((0xE0 + j,) * 4096)
            inserted[i] = (at, extra)
            new_blob = blob[:at] + extra + blob[at:]
            new.append(fb.reg("/q/g%02d" % i, new_blob, ino=200 + i))
        self.make(old, new)
        self.apply()
        for i, blob in files.items():
            at, extra = inserted[i]
            expected = blob[:at] + extra + blob[at:]
            with open(os.path.join(self.target, "q/g%02d" % i), "rb") as f:
                self.assertEqual(f.read(), expected)


def _count_ops(data):
    """Return (copy_bytes, literal_bytes) by walking the delta frame."""
    import struct as _struct

    p = rd._HEADER_LEN
    copy_bytes = 0
    literal_bytes = 0
    (ngroups,) = _struct.unpack_from("<I", data, p)
    p += 4
    for _ in range(ngroups):
        (npaths,) = _struct.unpack_from("<I", data, p)
        p += 4
        for _ in range(npaths):
            (n,) = _struct.unpack_from("<I", data, p)
            p += 4 + n
        p += 2 + 32 + 8
        (nops,) = _struct.unpack_from("<I", data, p)
        p += 4
        for _ in range(nops):
            code = data[p]
            p += 1
            if code == rd.OP_COPY:
                p += 4 + 8
                (length,) = _struct.unpack_from("<Q", data, p)
                p += 8
                copy_bytes += length
            else:
                (length,) = _struct.unpack_from("<Q", data, p)
                p += 8 + length
                literal_bytes += length
    return copy_bytes, literal_bytes


class EncoderBranchTest(_Base):
    def test_scattered_edits_use_block_resync_and_copy(self):
        # Edits at both ends make the common prefix/suffix shorter than
        # MIN_COPY, so the prefix/suffix encoder is rejected and the generic
        # CRC32 block-anchor resync path runs instead.
        import random

        blob = random.Random(7).randbytes(256 * 1024)
        changed = bytearray(blob)
        rng = random.Random(11)
        # Clobber the head and tail plus a few interior points.
        changed[: 2 * 1024] = rng.randbytes(2 * 1024)
        changed[-2 * 1024 :] = rng.randbytes(2 * 1024)
        for _ in range(12):
            at = rng.randrange(8 * 1024, len(blob) - 16 * 1024)
            changed[at : at + 256] = rng.randbytes(256)
        old = [fb.directory("/d"), fb.reg("/d/f", bytes(blob), ino=1)]
        new = [fb.directory("/d"), fb.reg("/d/f", bytes(changed), ino=1)]
        self.make(old, new)
        data = self.read_delta()
        copy_bytes, literal_bytes = _count_ops(data)
        # Block resync must recover most of the body despite the edits at
        # both ends and in the middle.
        self.assertGreater(copy_bytes, len(blob) * 3 // 4)
        self.assertGreater(copy_bytes, literal_bytes * 2)
        self.apply()
        with open(os.path.join(self.target, "d/f"), "rb") as f:
            self.assertEqual(f.read(), bytes(changed))

    def test_brand_new_file_is_literal_only(self):
        old = [fb.directory("/d"), fb.reg("/d/old", b"old-content" * 50, ino=1)]
        fresh = bytes((i * 31) & 0xFF for i in range(32 * 1024))
        new = [
            fb.directory("/d"),
            fb.reg("/d/old", b"old-content" * 50, ino=1),
            fb.reg("/d/fresh", fresh, ino=2),
        ]
        self.make(old, new)
        data = self.read_delta()
        copy_bytes, literal_bytes = _count_ops(data)
        # The unchanged old file is a pure copy; the fresh file's whole body
        # has to travel as a literal.
        self.assertGreaterEqual(copy_bytes, len(b"old-content" * 50))
        self.assertGreaterEqual(literal_bytes, len(fresh))
        self.apply()
        with open(os.path.join(self.target, "d/fresh"), "rb") as f:
            self.assertEqual(f.read(), fresh)
        with open(os.path.join(self.target, "d/old"), "rb") as f:
            self.assertEqual(f.read(), b"old-content" * 50)

    def test_no_reusable_bodies_and_dirs_only(self):
        # Old package holds only a directory; the new package adds a file
        # whose bytes cannot come from any old body.
        old = [fb.directory("/onlydir")]
        new = [
            fb.directory("/onlydir"),
            fb.directory("/new"),
            fb.reg("/new/f", b"fresh bytes" * 100, ino=1),
        ]
        self.make(old, new)
        self.apply()
        with open(os.path.join(self.target, "new/f"), "rb") as f:
            self.assertEqual(f.read(), b"fresh bytes" * 100)

    def test_new_package_dirs_only_drops_old_files(self):
        old = [fb.directory("/a"), fb.reg("/a/g", b"gone" * 50, ino=1)]
        new = [fb.directory("/b")]
        self.make(old, new)
        self.apply()
        self.assertTrue(os.path.isdir(os.path.join(self.target, "b")))
        self.assertFalse(os.path.exists(os.path.join(self.target, "a")))

    def test_read_only_directories_get_final_modes_after_files(self):
        import stat as statmod

        old = [
            fb.directory("/ro", mode=0o040555),
            fb.reg("/ro/a", b"hello", mode=0o100444, ino=1),
        ]
        new = [
            fb.directory("/ro", mode=0o040555),
            fb.reg("/ro/a", b"hello-world-extra", mode=0o100444, ino=1),
            fb.directory("/ro/deep", mode=0o040500),
            fb.reg("/ro/deep/z", b"z", mode=0o100600, ino=2),
        ]
        self.make(old, new)
        self.apply()
        def mode_of(rel):
            return statmod.S_IMODE(os.stat(os.path.join(self.target, rel)).st_mode)

        self.assertEqual(mode_of("ro"), 0o555)
        self.assertEqual(mode_of("ro/deep"), 0o500)
        self.assertEqual(mode_of("ro/a"), 0o444)
        with open(os.path.join(self.target, "ro/deep/z"), "rb") as f:
            self.assertEqual(f.read(), b"z")


class ErrorCategoryTest(_Base):
    def _baseline(self):
        # Large common region plus a localized change so the encoder emits
        # COPY instructions (backed by the old body) alongside literals.
        blob = bytes((i * 13 + 1) & 0xFF for i in range(64 * 1024))
        old = [fb.directory("/d"), fb.reg("/d/f", blob, mode=0o100644, ino=1)]
        changed = blob[:2048] + b"\x5a" * 4096 + blob[2048:]
        new = [fb.directory("/d"), fb.reg("/d/f", changed, mode=0o100644, ino=1)]
        self.make(old, new)

    def _walk_first_copy(self, raw):
        """Return the absolute position of the length field of the first COPY."""
        p = rd._HEADER_LEN
        (ngroups,) = struct.unpack_from("<I", raw, p)
        p += 4
        for _ in range(ngroups):
            (npaths,) = struct.unpack_from("<I", raw, p)
            p += 4
            for _ in range(npaths):
                (n,) = struct.unpack_from("<I", raw, p)
                p += 4 + n
            p += 2 + 32  # mode + digest
            p += 8  # size
            (nops,) = struct.unpack_from("<I", raw, p)
            p += 4
            for _ in range(nops):
                code = raw[p]
                p += 1
                if code == rd.OP_COPY:
                    # index u32, offset u64, length u64
                    return p + 4 + 8
                (length,) = struct.unpack_from("<Q", raw, p)
                p += 8 + length
        self.fail("encoder produced no COPY instruction for this case")

    def test_truncated_delta(self):
        self._baseline()
        raw = self.read_delta()
        # Cuts inside the header/body and inside the footer must all read as
        # truncation (an incomplete footer cannot be trusted).
        for cut in (8, len(raw) // 2, len(raw) - rd._FOOTER_LEN, len(raw) - 1):
            with open(self.delta, "wb") as f:
                f.write(raw[:cut])
            with self.assertRaises(rd.DeltaTruncatedError) as cm:
                self.apply()
            self.assertEqual(cm.exception.category, "delta-truncated")
            self.assertFalse(os.path.exists(self.target))

    def _walk_first_literal_payload(self, raw):
        """Return the absolute start of the first LITERAL payload bytes."""
        p = rd._HEADER_LEN
        (ngroups,) = struct.unpack_from("<I", raw, p)
        p += 4
        for _ in range(ngroups):
            (npaths,) = struct.unpack_from("<I", raw, p)
            p += 4
            for _ in range(npaths):
                (n,) = struct.unpack_from("<I", raw, p)
                p += 4 + n
            p += 2 + 32
            p += 8
            (nops,) = struct.unpack_from("<I", raw, p)
            p += 4
            for _ in range(nops):
                code = raw[p]
                p += 1
                if code == rd.OP_COPY:
                    p += 4 + 8 + 8
                else:
                    (length,) = struct.unpack_from("<Q", raw, p)
                    self.assertGreater(length, 0)
                    return p + 8
        self.fail("encoder produced no LITERAL instruction for this case")

    def test_body_checksum_mismatch(self):
        self._baseline()
        raw = bytearray(self.read_delta())
        # Flip a byte inside a literal payload: framing stays intact, only the
        # authenticated body content changes, so the body hash check fires.
        pos = self._walk_first_literal_payload(raw)
        raw[pos] ^= 0xFF
        with open(self.delta, "wb") as f:
            f.write(bytes(raw))
        with self.assertRaises(rd.DeltaChecksumError) as cm:
            self.apply()
        self.assertEqual(cm.exception.category, "delta-checksum")
        self.assertFalse(os.path.exists(self.target))

    def test_bad_magic_and_footer(self):
        self._baseline()
        raw = bytearray(self.read_delta())
        raw[0] ^= 0xFF
        with open(self.delta, "wb") as f:
            f.write(bytes(raw))
        with self.assertRaises(rd.DeltaFormatError):
            self.apply()

    def test_source_unavailable_copy_range(self):
        self._baseline()
        raw = bytearray(self.read_delta())
        length_pos = self._walk_first_copy(raw)
        # Force the first COPY to run past the end of the old body entirely.
        struct.pack_into("<Q", raw, length_pos, 64 * 1024 + 1)
        with open(self.delta, "wb") as f:
            f.write(refooter(bytes(raw)))
        with self.assertRaises(rd.SourceUnavailableError) as cm:
            self.apply()
        self.assertEqual(cm.exception.category, "source-unavailable")
        self.assertFalse(os.path.exists(self.target))
    def test_conflicting_target_paths(self):
        old = [
            fb.directory("/a"),
            fb.reg("/a/f1", b"one" * 50, ino=1),
            fb.reg("/a/f2", b"two" * 50, ino=2),
        ]
        new = [
            fb.directory("/a"),
            fb.reg("/a/f1", b"one" * 50, ino=1),
            fb.reg("/a/f2", b"two" * 50, ino=2),
        ]
        self.make(old, new)
        raw = bytearray(self.read_delta())
        # Paths "/a/f1" and "/a/f2" have equal length: rename f2 onto f1 in
        # the second group's manifest, then re-authenticate the body.
        marker = b"/a/f2"
        pos = raw.find(marker)
        self.assertGreater(pos, 0)
        raw[pos : pos + len(marker)] = b"/a/f1"
        with open(self.delta, "wb") as f:
            f.write(refooter(bytes(raw)))
        with self.assertRaises(rd.PathConflictError) as cm:
            self.apply()
        self.assertEqual(cm.exception.category, "path-conflict")
        self.assertFalse(os.path.exists(self.target))

    def test_target_already_exists(self):
        self._baseline()
        os.mkdir(self.target)
        with self.assertRaises(rd.PathConflictError):
            self.apply()

    def test_old_rpm_byte_mismatch_rejected(self):
        self._baseline()
        # Same name/version/sizes, different compressed bytes (gzip mtime).
        members = [
            fb.directory("/d"),
            fb.reg("/d/f", b"payload-" * 200, mode=0o100644, ino=1),
        ]
        payload = fb.build_cpio(members)
        import gzip as _gzip

        rebuilt = fb.build_rpm(members, payload, gzip_mtime=12345)
        with open(self.old_rpm, "wb") as f:
            f.write(rebuilt)
        with self.assertRaises(rd.OldRpmMismatchError) as cm:
            self.apply()
        self.assertEqual(cm.exception.category, "old-rpm-mismatch")
        self.assertFalse(os.path.exists(self.target))

    def test_failure_then_success_same_process(self):
        self._baseline()
        good = self.read_delta()
        # First: truncated delta fails cleanly.
        with open(self.delta, "wb") as f:
            f.write(good[: len(good) // 2])
        with self.assertRaises(rd.DeltaTruncatedError):
            self.apply()
        self.assertFalse(os.path.exists(self.target))
        # Then: restore the valid delta and apply successfully.
        with open(self.delta, "wb") as f:
            f.write(good)
        self.apply()
        self.assertTrue(os.path.isdir(self.target))
        blob = bytes((i * 13 + 1) & 0xFF for i in range(64 * 1024))
        expected = blob[:2048] + b"\x5a" * 4096 + blob[2048:]
        with open(os.path.join(self.target, "d/f"), "rb") as f:
            self.assertEqual(f.read(), expected)

    def test_malformed_old_rpm_raises_export_error(self):
        self._baseline()
        # Corrupt a lead byte while preserving the overall file length.  The
        # byte-identity gate fails closed first because the bytes no longer
        # match the publisher's old RPM; either way it is a distinct, typed
        # failure and the target is never created.
        with open(self.old_rpm, "r+b") as f:
            f.seek(0)
            f.write(b"\x00" * 4)
        with self.assertRaises((rd.ExportError, rd.OldRpmMismatchError)):
            self.apply()
        self.assertFalse(os.path.exists(self.target))

    def test_structurally_bad_old_rpm_with_matching_identity(self):
        # If the identity hash happened to match (a separately published
        # malformed RPM) the strict parser still rejects it with ExportError.
        self._baseline()
        # Build an RPM whose strict parse fails, then forge the delta header
        # so the identity check passes and parsing is reached.
        with open(self.old_rpm, "rb") as f:
            good_rpm = f.read()
        with open(self.old_rpm, "wb") as f:
            f.write(b"NOTANRPM" + good_rpm[8:])
        with open(self.old_rpm, "rb") as f:
            bad = f.read()
        raw = bytearray(self.read_delta())
        digest = hashlib.sha256(bad).digest()
        raw[len(rd.DELTA_MAGIC) + 4 : len(rd.DELTA_MAGIC) + 4 + 32] = digest
        with open(self.delta, "wb") as f:
            f.write(refooter(bytes(raw)))
        with self.assertRaises(rd.ExportError):
            self.apply()
        self.assertFalse(os.path.exists(self.target))

    def test_corrupt_gzip_rejected_at_parse_layer(self):
        self._baseline()
        data = bytearray(self.read_delta())
        rpm = bytearray(self.read_old_rpm())
        gz = rpm.index(b"\x1f\x8b")
        rpm[gz + 20] ^= 0xFF
        with open(self.old_rpm, "wb") as f:
            f.write(bytes(rpm))
        # Forge the recorded old-RPM identity so the byte gate passes and the
        # strict gzip parser is actually exercised.
        digest = hashlib.sha256(bytes(rpm)).digest()
        data[len(rd.DELTA_MAGIC) + 4 : len(rd.DELTA_MAGIC) + 4 + 32] = digest
        with open(self.delta, "wb") as f:
            f.write(refooter(bytes(data)))
        with self.assertRaises(rd.GzipFormatError):
            self.apply()
        self.assertFalse(os.path.exists(self.target))

    def test_unsupported_member_type_rejected_at_creation(self):
        old = [fb.directory("/d"), fb.reg("/d/f", b"x", ino=1)]
        _write(self.old_rpm, old)
        # A CPIO payload carrying a symlink (S_IFLNK), with a header that only
        # advertises regular members: strict cross validation must refuse it.
        payload = fb.cpio_newc_record(
            "/link", mode=0o120777, filesize=4, body=b"/etc", nlink=1
        ) + fb.cpio_trailer()
        with open(self.new_rpm, "wb") as f:
            f.write(fb.build_rpm(old, payload))
        with self.assertRaises(rd.UnsupportedFeatureError):
            rd.create_rpm_delta(self.old_rpm, self.new_rpm, self.delta)
        self.assertFalse(os.path.exists(self.delta))


class FileObjectInterfaceTest(_Base):
    def test_file_objects_round_trip(self):
        old = [fb.directory("/d"), fb.reg("/d/f", b"abc" * 100, ino=1)]
        new = [fb.directory("/d"), fb.reg("/d/f", b"abd" * 100, ino=1)]
        _write(self.old_rpm, old)
        _write(self.new_rpm, new)
        with open(self.old_rpm, "rb") as fo, open(self.new_rpm, "rb") as fn:
            rd.create_rpm_delta(
                old_fileobj=fo, new_fileobj=fn, delta_path=self.delta
            )
        with open(self.old_rpm, "rb") as fo, open(self.delta, "rb") as fd:
            rd.apply_rpm_delta(
                old_fileobj=fo, delta_fileobj=fd, target_dir=self.target
            )
        with open(os.path.join(self.target, "d/f"), "rb") as f:
            self.assertEqual(f.read(), b"abd" * 100)


if __name__ == "__main__":
    unittest.main()
