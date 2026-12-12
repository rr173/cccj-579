"""Full-scale field scenario: 16 x 8 MiB files, rename, reorder, insert."""

import os
import sys
import tempfile
import time

sys.path.insert(0, "/workspace")

from tests import fixture_build as fb
from rpmfile import rpm_delta as rd

MiB = 1024 * 1024
LIMIT = 8 * MiB

data_root = tempfile.mkdtemp(prefix="rpmdelta-field-", dir="/tmp")
repo = tempfile.mkdtemp(prefix="work-", dir="/tmp")
old_rpm = os.path.join(repo, "old.rpm")
new_rpm = os.path.join(repo, "new.rpm")
delta = os.path.join(repo, "delta.bin")
target = os.path.join(repo, "tree")

# Deterministic, hard-to-compress 8 MiB bodies (C-speed seeded PRNG).
import random

def body(seed):
    return random.Random(seed).randbytes(8 * MiB)

bodies = {i: body(100 + i) for i in range(16)}

# ---- Old package: /opt/app/v1/fNN, payload order 0..15 --------------------
old_members = [fb.directory("/opt"), fb.directory("/opt/app"), fb.directory("/opt/app/v1")]
for i in range(16):
    old_members.append(fb.reg("/opt/app/v1/f%02d" % i, bodies[i], ino=1000 + i))
# A file that will be deleted in the new version.
old_members.append(fb.reg("/opt/app/v1/obsolete", b"delete-me" * 100, ino=9000))

# ---- New package: renamed to /opt/app/v2/gNN, shuffled order, inserts ------
inserts = {}
new_members = [
    fb.directory("/opt"),
    fb.directory("/opt/app"),
    fb.directory("/opt/app/v2"),
    fb.directory("/opt/app/v2/sub"),
]
order = list(range(16))
order.reverse()  # payload permutation
for j, i in enumerate(order):
    at = 1024 + (i * 37) % 1024  # distinct offset within [1 KiB, 2 KiB)
    extra = bytes(((i * 17 + j) & 0xFF for _ in range(4 * 1024)))
    inserts[i] = (at, extra)
    nb = bodies[i][:at] + extra + bodies[i][at:]
    new_members.append(fb.reg("/opt/app/v2/g%02d" % i, nb, ino=2000 + i))

# A new hard-link group (3 names, one body) and a directory-only change.
hl = b"hardlinked-content-" * 500
new_members += fb.hardlink_group(
    ["/opt/app/v2/sub/h1", "/opt/app/v2/sub/h2", "/opt/app/v2/sub/holder"],
    "/opt/app/v2/sub/holder",
    hl,
    ino=7777,
)
# Two independent files with identical content: must stay separate inodes.
same = b"identical-bytes-" * 1000
new_members.append(fb.reg("/opt/app/v2/same_a", same, ino=3001))
new_members.append(fb.reg("/opt/app/v2/same_b", same, ino=3002))
new_members.append(fb.directory("/opt/app/v2/emptydir"))


def write_rpm(path, members):
    payload = fb.build_cpio(members)
    with open(path, "wb") as f:
        f.write(fb.build_rpm(members, payload))


t0 = time.time()
write_rpm(old_rpm, old_members)
write_rpm(new_rpm, new_members)
t1 = time.time()
rd.create_rpm_delta(old_rpm, new_rpm, delta)
t2 = time.time()
rd.apply_rpm_delta(old_rpm, delta, target)
t3 = time.time()

size = os.path.getsize(delta)
print("rpm build: %.1fs  create: %.1fs  apply: %.1fs" % (t1 - t0, t2 - t1, t3 - t2))
print("delta size: %.3f MiB (limit 8 MiB) -> %s" % (size / MiB, "OK" if size <= LIMIT else "TOO BIG"))

# ---- Verify every reconstructed file byte-for-byte ------------------------
import stat as statmod

for i in range(16):
    at, extra = inserts[i]
    expected = bodies[i][:at] + extra + bodies[i][at:]
    p = os.path.join(target, "opt/app/v2/g%02d" % i)
    with open(p, "rb") as f:
        got = f.read()
    assert got == expected, "content mismatch g%02d" % i
print("all 16 inserted files: byte-exact")

# Hard links share an inode and have the right content.
ino_h1 = os.stat(os.path.join(target, "opt/app/v2/sub/h1")).st_ino
ino_h2 = os.stat(os.path.join(target, "opt/app/v2/sub/h2")).st_ino
ino_holder = os.stat(os.path.join(target, "opt/app/v2/sub/holder")).st_ino
assert ino_h1 == ino_h2 == ino_holder, "hard link inodes differ"
with open(os.path.join(target, "opt/app/v2/sub/h1"), "rb") as f:
    assert f.read() == hl
print("hard-link group: shared inode, correct content")

# Independent same-content files keep distinct inodes.
a = os.stat(os.path.join(target, "opt/app/v2/same_a")).st_ino
b = os.stat(os.path.join(target, "opt/app/v2/same_b")).st_ino
assert a != b, "independent files share an inode"
print("independent same-content files: distinct inodes")

# Old/renamed/deleted paths must not remain; new empty directory exists.
assert not os.path.exists(os.path.join(target, "opt/app/v1"))
assert os.path.isdir(os.path.join(target, "opt/app/v2/emptydir"))
assert os.path.isdir(os.path.join(target, "opt/app/v2/sub"))
print("old paths absent; new directories present")

# Count regular files and total structure.
reg = 0
for dp, dn, fn in os.walk(target):
    reg += len(fn)
assert reg == 16 + 3 + 2, reg
print("regular file count:", reg)
print("FIELD SCENARIO PASS" if size <= LIMIT else "FIELD SCENARIO FAIL: budget")
