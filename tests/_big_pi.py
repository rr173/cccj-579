"""Representative 256 MiB workload mirroring the task description."""
import os
import sys
import tempfile
import time

sys.path.insert(0, "/workspace")

from tests import fixture_build as fb
from rpmfile import payload_index as pi

tmp = tempfile.mkdtemp(prefix="pi-big-")
rpm = os.path.join(tmp, "big.rpm")
idx = os.path.join(tmp, "big.idx")

# Eight genuinely incompressible 1 MiB blocks (random, generated once and then
# reused so every file references the same eight blocks in different orders).
BLOCK = 1 << 20
blocks = [os.urandom(BLOCK) for _ in range(8)]

# 32 files: distinct short prefix + the same eight blocks in different orders.
NFILES = 32
members = [fb.directory("/pkg")]
truth = {}
order_seed = 1
for fi in range(NFILES):
    # deterministic permutation of 0..7
    perm = list(range(8))
    state = order_seed + fi * 7
    for k in range(7, 0, -1):
        state = (state * 1103515245 + 12345) & 0x7FFFFFFF
        j = state % (k + 1)
        perm[k], perm[j] = perm[j], perm[k]
    prefix = ("prefix-%02d-" % fi).encode() * (1 + fi % 5)
    body = prefix + b"".join(blocks[b] for b in perm)
    path = "/pkg/data%02d" % fi
    truth[path] = body
    members.append(fb.reg(path, body, ino=1000 + fi))

# Placeholder hard-link paths: same bodies, extra names; the body holder is
# one of the existing data files (payload body stored once).
hl_members = fb.hardlink_group(
    ["/pkg/linkA", "/pkg/linkB"], "/pkg/linkA", truth["/pkg/data00"]
)
# linkA is the holder; make sure its content equals data00 (it does by build).
members += hl_members
truth["/pkg/linkA"] = truth["/pkg/data00"]
truth["/pkg/linkB"] = truth["/pkg/data00"]

print("building cpio ...")
t0 = time.time()
payload = fb.build_cpio(members)
print("cpio %.1f MiB in %.1fs" % (len(payload) / 1048576, time.time() - t0))

with open(rpm, "wb") as f:
    f.write(fb.build_rpm(members, payload))
rpm_bytes = os.path.getsize(rpm)
print("rpm %.1f MiB" % (rpm_bytes / 1048576))

t0 = time.time()
pi.build_payload_index(rpm, idx)
print("registered in %.1fs" % (time.time() - t0))
idx_bytes = os.path.getsize(idx)
print("index %.2f MiB (limit 24 MiB)" % (idx_bytes / 1048576))
assert idx_bytes <= 24 * 1024 * 1024, "index too large"

# Fresh-process-style query: reopen by path, meter every RPM read.
q = pi.open_payload_index(rpm, idx)
d = q._data
print("access points:", len(d.points))


def metered_read(path, start, length):
    # Re-open a fresh index each time to mimic an independent cold process and
    # measure RPM bytes read from open through result.
    qq = pi.open_payload_index(rpm, idx)
    try:
        result = qq.read_range(path, start, length)
        nread = qq.bytes_read
    finally:
        qq.close()
    return result, nread


cases = [
    ("/pkg/data00", 0),                                   # front member, start
    ("/pkg/data15", len(truth["/pkg/data15"]) // 2),      # middle
    ("/pkg/data31", len(truth["/pkg/data31"]) - 64 * 1024),  # rear member tail
    ("/pkg/linkB", len(truth["/pkg/linkB"]) - 64 * 1024 - 7),  # hardlink near EOF
]
for path, start in cases:
    L = 64 * 1024
    got, nread = metered_read(path, start, L)
    want = truth[path][start : start + L]
    status = "OK" if got == want else "MISMATCH"
    print(
        "%-14s path=%-14s start=%9d read=%7d bytes rpm_read=%8d (limit 4MiB)"
        % (status, path, start, len(got), nread)
    )
    assert got == want
    assert nread <= 4 * 1024 * 1024, (path, nread)

# Read-past-end and exact-end semantics on the big file.
p = "/pkg/data00"
size = len(truth[p])
got, _ = metered_read(p, size, 64)
assert got == b""
got, _ = metered_read(p, size - 10, 1000)
assert got == truth[p][size - 10 :]
print("end-of-file semantics OK")
q.close()
print("BIG WORKLOAD OK")
