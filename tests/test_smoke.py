import io
import os
import sys
import tarfile
import tempfile
import unittest

sys.path.insert(0, "/workspace")

from tests import fixture_build as fb
from rpmfile import select_export as se


class SmokeTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="rpmexport-test-")
        self.rpm_path = os.path.join(self.tmp, "a.rpm")
        self.out_path = os.path.join(self.tmp, "out.tar")
        self.group = (0, 0, 4242)
        members = [
            fb.directory("/usr"),
            fb.directory("/usr/share"),
            fb.directory("/var"),
            fb.directory("/empty"),
            fb.reg("/usr/share/independent", b"alpha", ino=10),
            fb.reg("/usr/share/same1", b"same-bytes", ino=20),
            fb.reg("/usr/share/same2", b"same-bytes", ino=21),
            *fb.hardlink_group(
                ["/usr/share/link-a", "/usr/share/link-b", "/var/holder"],
                "/var/holder",
                b"hardlink-body" * 100,
                ino=4242,
            ),
            fb.reg("/empty/zero1", b"", group=(0, 0, 77)),
            fb.reg("/empty/zero2", b"", group=(0, 0, 77), nlink=2),
        ]
        # fix nlink for empty group
        members[-2]["nlink"] = 2
        members[-1]["nlink"] = 2
        payload = fb.build_cpio(members)
        with open(self.rpm_path, "wb") as f:
            f.write(fb.build_rpm(members, payload))

    def test_basic_hardlinks(self):
        se.export_selected_to_tar(
            self.rpm_path,
            [
                "/usr/share/link-a",
                "/usr/share/link-b",
                "/usr/share/same1",
                "/usr/share/same2",
                "/usr/share/independent",
                "/empty/zero1",
                "/empty/zero2",
            ],
            self.out_path,
        )
        with tarfile.open(self.out_path) as tar:
            names = tar.getnames()
            self.assertEqual(
                names,
                [
                    "usr/share/link-a",
                    "usr/share/link-b",
                    "usr/share/same1",
                    "usr/share/same2",
                    "usr/share/independent",
                    "empty/zero1",
                    "empty/zero2",
                ],
            )
            infos = {m.name: m for m in tar.getmembers()}
            self.assertEqual(
                tar.extractfile("usr/share/link-a").read(),
                b"hardlink-body" * 100,
            )
            self.assertEqual(
                tar.extractfile("usr/share/link-b").read(),
                b"hardlink-body" * 100,
            )
            la = infos["usr/share/link-a"]
            lb = infos["usr/share/link-b"]
            self.assertEqual(lb.type, tarfile.LNKTYPE)
            self.assertEqual(lb.linkname, "usr/share/link-a")
            # same-content but distinct files stay independent
            self.assertEqual(infos["usr/share/same1"].type, tarfile.REGTYPE)
            self.assertEqual(infos["usr/share/same2"].type, tarfile.REGTYPE)
            self.assertEqual(
                tar.extractfile("usr/share/same1").read(), b"same-bytes"
            )
            # all-empty hard-link group: regular zero file + hard link
            self.assertEqual(infos["empty/zero1"].size, 0)
            self.assertEqual(infos["empty/zero2"].type, tarfile.LNKTYPE)
            self.assertEqual(infos["empty/zero2"].linkname, "empty/zero1")
            # no directories or unselected paths
            self.assertNotIn("usr", names)
            self.assertNotIn("var/holder", names)


if __name__ == "__main__":
    unittest.main()
