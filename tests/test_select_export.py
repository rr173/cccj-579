import io
import os
import sys
import tarfile
import tempfile
import unittest

sys.path.insert(0, "/workspace")

from tests import fixture_build as fb
from rpmfile import select_export as se


class _Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="rpmexport-test-")
        self.rpm_path = os.path.join(self.tmp, "a.rpm")
        self.out_path = os.path.join(self.tmp, "out.tar")

    def write_rpm(self, members, payload=None, raw_override=None):
        if raw_override is not None:
            with open(self.rpm_path, "wb") as f:
                f.write(raw_override)
            return
        if payload is None:
            payload = fb.build_cpio(members)
        with open(self.rpm_path, "wb") as f:
            f.write(fb.build_rpm(members, payload))

    def export(self, paths, out=None):
        return se.export_selected_to_tar(
            self.rpm_path, list(paths), out or self.out_path
        )

    def tar_names(self):
        with tarfile.open(self.out_path) as tar:
            return tar.getnames()


class ManifestTest(_Base):
    def setUp(self):
        super().setUp()
        members = [
            fb.directory("/d"),
            fb.reg("/d/f", b"x", ino=1),
            fb.reg("/d/g", b"y", ino=2),
        ]
        self.write_rpm(members)

    def test_empty_manifest(self):
        with self.assertRaises(se.ManifestError) as cm:
            self.export([])
        self.assertEqual(cm.exception.category, "manifest")

    def test_missing_path(self):
        with self.assertRaises(se.ManifestError) as cm:
            self.export(["/d/nope"])
        self.assertEqual(cm.exception.path, "/d/nope")

    def test_directory_not_selectable(self):
        with self.assertRaises(se.ManifestError) as cm:
            self.export(["/d"])
        self.assertEqual(cm.exception.path, "/d")

    def test_duplicate_manifest_entry(self):
        with self.assertRaises(se.ManifestError):
            self.export(["/d/f", "/d/f"])

    def test_dotdot_rejected(self):
        for bad in ("/d/../f", "/d/./f", "/d//f", "d/../f"):
            with self.subTest(bad=bad):
                with self.assertRaises(se.ManifestError):
                    self.export([bad])

    def test_trailing_slash_normalized(self):
        self.export(["/d/f/"])
        self.assertEqual(self.tar_names(), ["d/f"])

    def test_dot_prefix_accepted(self):
        self.export(["./d/f"])
        self.assertEqual(self.tar_names(), ["d/f"])

    def test_case_sensitive(self):
        with self.assertRaises(se.ManifestError):
            self.export(["/d/F"])

    def test_output_dir_missing(self):
        with self.assertRaises(se.ManifestError):
            se.export_selected_to_tar(
                self.rpm_path, ["/d/f"], os.path.join(self.tmp, "nodir", "o.tar")
            )


class HardLinkTest(_Base):
    def _build(self):
        members = [
            fb.directory("/a"),
            fb.directory("/b"),
            *fb.hardlink_group(
                ["/a/one", "/a/two", "/b/holder"],
                "/b/holder",
                b"payload-" * 200,
                ino=99,
            ),
            fb.directory("/e"),
            fb.reg("/e/x", b"", group=(0, 0, 5)),
            fb.reg("/e/y", b"", group=(0, 0, 5), nlink=2),
        ]
        members[-2]["nlink"] = 2
        self.write_rpm(members)

    def test_holder_not_selected(self):
        self._build()
        self.export(["/a/one", "/a/two"])
        with tarfile.open(self.out_path) as tar:
            infos = {m.name: m for m in tar.getmembers()}
            self.assertEqual(
                tar.extractfile("a/one").read(), b"payload-" * 200
            )
            self.assertEqual(infos["a/two"].type, tarfile.LNKTYPE)
            self.assertEqual(infos["a/two"].linkname, "a/one")
            self.assertNotIn("b/holder", infos)

    def test_empty_group(self):
        self._build()
        self.export(["/e/x", "/e/y"])
        with tarfile.open(self.out_path) as tar:
            infos = {m.name: m for m in tar.getmembers()}
            self.assertEqual(infos["e/x"].size, 0)
            self.assertEqual(infos["e/y"].type, tarfile.LNKTYPE)
            self.assertEqual(infos["e/y"].linkname, "e/x")

    def test_anchor_follows_manifest_order(self):
        self._build()
        # Reverse order: the first selected path becomes the TAR anchor.
        self.export(["/a/two", "/a/one"])
        with tarfile.open(self.out_path) as tar:
            infos = {m.name: m for m in tar.getmembers()}
            self.assertEqual(infos["a/two"].type, tarfile.REGTYPE)
            self.assertEqual(infos["a/one"].type, tarfile.LNKTYPE)
            self.assertEqual(infos["a/one"].linkname, "a/two")
            self.assertEqual(
                tar.extractfile("a/two").read(), b"payload-" * 200
            )

    def test_different_devices_same_inode_not_merged(self):
        members = [
            fb.directory("/a"),
            fb.reg("/a/f1", b"one", group=(0, 0, 7)),
            fb.reg("/a/f2", b"two", group=(1, 0, 7)),
        ]
        self.write_rpm(members)
        self.export(["/a/f1", "/a/f2"])
        with tarfile.open(self.out_path) as tar:
            infos = {m.name: m for m in tar.getmembers()}
            self.assertEqual(infos["a/f1"].type, tarfile.REGTYPE)
            self.assertEqual(infos["a/f2"].type, tarfile.REGTYPE)
            self.assertEqual(tar.extractfile("a/f1").read(), b"one")
            self.assertEqual(tar.extractfile("a/f2").read(), b"two")

    def test_permissions_preserved(self):
        members = [
            fb.directory("/a"),
            fb.reg("/a/f", b"x", mode=0o100750, ino=3),
        ]
        self.write_rpm(members)
        self.export(["/a/f"])
        with tarfile.open(self.out_path) as tar:
            m = tar.getmember("a/f")
            self.assertEqual(m.mode, 0o750)
            self.assertEqual(tar.extractfile(m).read(), b"x")


class OrderingTest(_Base):
    def test_payload_order_differs_from_header(self):
        # Header lists f1, f2; payload emits f2 then f1.
        hdr = [
            fb.directory("/a"),
            fb.reg("/a/f1", b"one", ino=1),
            fb.reg("/a/f2", b"two", ino=2),
        ]
        payload_members = [hdr[0], hdr[2], hdr[1]]
        payload = fb.build_cpio(payload_members)
        self.write_rpm(hdr, payload=payload)
        self.export(["/a/f2", "/a/f1"])
        self.assertEqual(self.tar_names(), ["a/f2", "a/f1"])


class CorruptionTest(_Base):
    def _healthy(self):
        return [
            fb.directory("/a"),
            fb.directory("/a/sub"),
            fb.reg("/a/sub/f", b"hello", ino=1),
            *fb.hardlink_group(
                ["/a/l1", "/a/l2"], "/a/l2", b"body", ino=8
            ),
        ]

    def test_bad_cpio_magic(self):
        members = self._healthy()
        payload = bytearray(fb.build_cpio(members))
        payload[0:6] = b"070702"
        self.write_rpm(members, payload=bytes(payload))
        with self.assertRaises(se.CpioFormatError) as cm:
            self.export(["/a/sub/f"])
        self.assertEqual(cm.exception.offset, 0)

    def test_truncated_body(self):
        members = self._healthy()
        payload = bytearray(fb.build_cpio(members))
        # Drop bytes near the end, keeping the gzip stream structurally
        # damaged; easiest is truncating the CPIO before its trailer.
        payload = payload[: len(payload) - 600]
        gz = __import__("gzip").compress(bytes(payload))
        rpm = fb.build_rpm(members, bytes(payload))
        # Rebuild with truncated compressed payload by trimming the gzip tail.
        with open(os.path.join(self.tmp, "x.rpm"), "wb") as f:
            f.write(rpm[: len(rpm) - 40])
        self.rpm_path = os.path.join(self.tmp, "x.rpm")
        with self.assertRaises(se.ExportError):
            self.export(["/a/sub/f"])

    def test_missing_trailer(self):
        members = self._healthy()
        payload = bytes(fb.build_cpio(members))
        trailer = fb.cpio_trailer()
        idx = payload.rfind(trailer)
        self.assertGreaterEqual(idx, 0)
        # Bytes after the trailer record are NUL block padding.
        self.assertTrue(set(payload[idx + len(trailer):]) <= {0})
        self.write_rpm(members, payload=payload[:idx])
        with self.assertRaises((se.CpioFormatError, se.TruncatedPayloadError)):
            self.export(["/a/sub/f"])

    def test_duplicate_payload_path(self):
        members = self._healthy()
        dup = members + [fb.reg("/a/sub/f", b"hello", ino=1)]
        payload = fb.build_cpio(dup)
        self.write_rpm(members, payload=payload)
        with self.assertRaises(se.ConsistencyError) as cm:
            self.export(["/a/sub/f"])
        self.assertEqual(cm.exception.path, "/a/sub/f")

    def test_header_payload_mode_conflict(self):
        members = self._healthy()
        changed = [dict(m) for m in members]
        for m in changed:
            if m["name"] == "/a/sub/f":
                m["mode"] = 0o100600
        payload = fb.build_cpio(members)  # payload keeps 0644
        self.write_rpm(changed, payload=payload)
        with self.assertRaises(se.ConsistencyError) as cm:
            self.export(["/a/sub/f"])
        self.assertEqual(cm.exception.path, "/a/sub/f")

    def test_header_payload_size_conflict(self):
        members = self._healthy()
        changed = [dict(m) for m in members]
        for m in changed:
            if m["name"] == "/a/sub/f":
                m["logical_size"] = 99
        payload = fb.build_cpio(members)
        self.write_rpm(changed, payload=payload)
        with self.assertRaises(se.ConsistencyError):
            self.export(["/a/sub/f"])

    def test_hardlink_identity_conflict(self):
        members = self._healthy()
        changed = [dict(m) for m in members]
        for m in changed:
            if m["name"] == "/a/l1":
                m["ino"] = 1234
        payload = fb.build_cpio(members)
        self.write_rpm(changed, payload=payload)
        with self.assertRaises(se.ConsistencyError):
            self.export(["/a/l1"])

    def test_two_bodies_in_group_rejected(self):
        members = [
            fb.directory("/a"),
            fb.reg("/a/l1", b"body", group=(0, 0, 8), nlink=2),
            fb.reg("/a/l2", b"body", group=(0, 0, 8), nlink=2),
        ]
        self.write_rpm(members)
        with self.assertRaises(se.ConsistencyError):
            self.export(["/a/l1"])

    def test_nlink_count_mismatch_rejected(self):
        # Group claims nlink=3 but only two members exist in the payload.
        m1 = fb.reg("/a/x", b"body", group=(0, 0, 9), nlink=3)
        m2 = fb.reg("/a/y", b"", group=(0, 0, 9), nlink=3)
        m2["logical_size"] = 4
        members = [fb.directory("/a"), m1, m2]
        self.write_rpm(members)
        with self.assertRaises(se.ConsistencyError) as cm:
            self.export(["/a/x"])
        self.assertEqual(cm.exception.path, "/a/x")

    def test_gzip_corruption(self):
        members = self._healthy()
        self.write_rpm(members)
        with open(self.rpm_path, "rb") as src:
            raw = bytearray(src.read())
            src.seek(0)
            payload_start = se._parse_rpm(src).payload_offset
        raw[payload_start + 30] ^= 0xFF
        with open(self.rpm_path, "wb") as f:
            f.write(bytes(raw))
        with self.assertRaises((se.GzipFormatError, se.TruncatedPayloadError)):
            self.export(["/a/sub/f"])

    def test_second_gzip_member_rejected(self):
        import gzip

        members = self._healthy()
        payload = fb.build_cpio(members)
        rpm = fb.build_rpm(members, payload)
        with open(self.rpm_path, "wb") as f:
            f.write(rpm)
        with open(self.rpm_path, "rb") as f:
            payload_start = se._parse_rpm(f).payload_offset
        double = gzip.compress(payload) + gzip.compress(b"junk")
        with open(self.rpm_path, "wb") as f:
            f.write(rpm[:payload_start] + double)
        with self.assertRaises(se.GzipFormatError):
            self.export(["/a/sub/f"])

    def test_gzip_tail_truncation_crc(self):
        import gzip

        members = self._healthy()
        self.write_rpm(members)
        with open(self.rpm_path, "rb") as f:
            raw = bytearray(f.read())
            f.seek(0)
            payload_start = se._parse_rpm(f).payload_offset
        # Drop the final 8 bytes (CRC32 + ISIZE of the gzip member).
        raw = raw[:-8]
        with open(self.rpm_path, "wb") as f:
            f.write(bytes(raw))
        with self.assertRaises(
            (se.TruncatedPayloadError, se.GzipFormatError)
        ) as cm:
            self.export(["/a/sub/f"])
        self.assertIn(cm.exception.category, ("truncated-payload", "gzip-format"))

    def test_cpio_body_truncation(self):
        # A record declares a body longer than the remaining stream.
        members = [
            fb.directory("/a"),
            fb.reg("/a/big", b"", ino=1, logical_size=4096),
        ]
        record = fb.cpio_newc_record(
            "/a/big", mode=0o100644, filesize=4096, body=b"", ino=1
        )
        payload = record + fb.cpio_trailer()
        self.write_rpm(members, payload=payload)
        with self.assertRaises(se.TruncatedPayloadError) as cm:
            self.export(["/a/big"])
        self.assertEqual(cm.exception.path, "/a/big")

    def test_invalid_utf8_name(self):
        members = [
            fb.directory("/a"),
            fb.reg("/a/x", b"", ino=1),
        ]
        bad_name = b"/a/\xff\xfebad\x00"
        header = b"070701"
        fields = [1, 0o100644, 0, 0, 1, 0, 0, 0, 0, 0, 0, len(bad_name), 0]
        header += b"".join(b"%08X" % v for v in fields)
        blob = bytearray(header) + bad_name
        blob += b"\x00" * ((-len(blob)) % 4)
        payload = bytes(blob) + fb.cpio_trailer()
        self.write_rpm(members, payload=payload)
        with self.assertRaises(se.CpioFormatError):
            self.export(["/a/x"])

    def test_ghost_file_rejected(self):
        # Ghost file: header flag 0x10, intentionally absent from the payload.
        ghost = fb.reg("/a/ghost", b"", ino=1, flags=0x10)
        members = [fb.directory("/a"), ghost]
        payload = fb.build_cpio([fb.directory("/a")])
        self.write_rpm(members, payload=payload)
        with self.assertRaises(se.UnsupportedFeatureError) as cm:
            self.export(["/a/ghost"])
        self.assertEqual(cm.exception.path, "/a/ghost")

    def test_header_duplicate_path(self):
        # Two header basenames resolving to the same full path.
        members = [
            fb.directory("/a"),
            fb.reg("/a/x", b"one", ino=1),
            fb.reg("/a/x", b"two", ino=2),
        ]
        with self.assertRaises(se.ConsistencyError) as cm:
            self.write_rpm(members)
            with open(self.rpm_path, "rb") as f:
                se._parse_rpm(f)
        self.assertEqual(cm.exception.path, "/a/x")

    def test_unsupported_symlink(self):
        members = self._healthy()
        payload = fb.build_cpio(members)
        # Inject a symlink record directly into the CPIO payload.
        link = fb.cpio_newc_record(
            "/a/lnk", mode=0o120777, body=b"/a/sub/f", ino=50
        )
        payload2 = payload.replace(fb.cpio_trailer(), link + fb.cpio_trailer())
        self.write_rpm(members, payload=payload2)
        with self.assertRaises(se.UnsupportedFeatureError) as cm:
            self.export(["/a/sub/f"])
        self.assertEqual(cm.exception.path, "/a/lnk")


class AtomicityTest(_Base):
    def test_existing_target_preserved_on_failure(self):
        members = [fb.directory("/a"), fb.reg("/a/f", b"x", ino=1)]
        self.write_rpm(members)
        sentinel = b"precious-existing-tar"
        with open(self.out_path, "wb") as f:
            f.write(sentinel)
        with self.assertRaises(se.ManifestError):
            self.export(["/a/missing"])
        with open(self.out_path, "rb") as f:
            self.assertEqual(f.read(), sentinel)

    def test_no_target_left_after_failure(self):
        members = [fb.directory("/a"), fb.reg("/a/f", b"x", ino=1)]
        self.write_rpm(members)
        with open(self.rpm_path, "rb") as f:
            raw = bytearray(f.read())
            f.seek(0)
            payload_offset = se._parse_rpm(f).payload_offset
        raw[payload_offset + 30] ^= 0xFF
        with open(self.rpm_path, "wb") as f:
            f.write(bytes(raw))
        with self.assertRaises(se.ExportError):
            self.export(["/a/f"])
        self.assertFalse(os.path.exists(self.out_path))
        # No spool/temp leftovers in the output directory.
        leftovers = [
            n for n in os.listdir(self.tmp) if n.startswith(".rpmexport-")
        ]
        self.assertEqual(leftovers, [])

    def test_healthy_export_after_failure_same_process(self):
        members = [fb.directory("/a"), fb.reg("/a/f", b"x", ino=1)]
        self.write_rpm(members)
        with self.assertRaises(se.ManifestError):
            self.export(["/a/missing"])
        self.export(["/a/f"])
        self.assertEqual(self.tar_names(), ["a/f"])


class FileObjectTest(_Base):
    def test_export_from_fileobj(self):
        members = [fb.directory("/a"), fb.reg("/a/f", b"xyz", ino=1)]
        self.write_rpm(members)
        with open(self.rpm_path, "rb") as f:
            se.export_selected_to_tar(
                fileobj=f, paths=["/a/f"], output=self.out_path
            )
        self.assertEqual(self.tar_names(), ["a/f"])


if __name__ == "__main__":
    unittest.main()
