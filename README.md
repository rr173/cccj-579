# rpmfile

[![Tests](https://github.com/srossross/rpmfile/actions/workflows/tests.yml/badge.svg?event=push)](https://github.com/srossross/rpmfile/actions/workflows/tests.yml)
[![PyPI version](https://img.shields.io/pypi/v/rpmfile.svg)](https://pypi.org/project/rpmfile)

Tools for inspecting RPM files in python. This module is modeled after the
[tarfile](https://docs.python.org/3/library/tarfile.html) module.

## Install

```console
$ python -m pip install -U rpmfile
```

If you want to use `rpmfile` with `zstd` compressed rpms, you'll need to install
the  [zstandard](https://pypi.org/project/zstandard/) module.

`zstd` also requires that you are using Python >= 3.5

```console
$ python -m pip install -U zstandard
```

## Example

See the [tests](tests/test_extract.py) for more examples.

```python
import rpmfile

with rpmfile.open('file.rpm') as rpm:

    # Inspect the RPM headers
    print(rpm.headers.keys())
    print(rpm.headers.get('arch', 'noarch'))

    # Extract a fileobject from the archive
    fd = rpm.extractfile('./usr/bin/script')
    print(fd.read())

    for member in rpm.getmembers():
        print(member)
```

## Binary RPM deltas

For air-gapped workstations that cache one RPM and should not receive a full
new package on every release, `rpmfile` can build a small, self-contained
binary delta from the cached (old) RPM to the new RPM, and reconstruct the
complete new payload tree from only the cached RPM plus that delta.

Inputs must use a single gzip member wrapping a `newc` CPIO payload that
contains only directories and regular files. Nothing in the payload is
executed.

```python
import rpmfile

# Publisher side: both RPMs are local.
rpmfile.create_rpm_delta("app-1.0.rpm", "app-2.0.rpm", "app-1-to-2.delta")

# Workstation side: target_dir must not exist yet. The tree is built in a
# sibling temporary directory and published atomically, so a failure never
# leaves a half-written tree at the target.
rpmfile.apply_rpm_delta("app-1.0.rpm", "app-1-to-2.delta", "app-2.0-tree")
```

File bodies are content addressed by SHA-256. COPY instructions reference
content (not paths), so renames, payload reordering and hard-link changes
cost nothing beyond the manifest; unchanged byte ranges are reused and only
genuinely new bytes travel in the delta. Distinct, typed errors are raised
for truncation (`DeltaTruncatedError`), checksum failure
(`DeltaChecksumError`), old bytes the cached package cannot supply
(`SourceUnavailableError`), conflicting target paths (`PathConflictError`)
and a cached old RPM that is not byte-identical to the publisher's
(`OldRpmMismatchError`).

## Command line usage

You can use `rpmfile` via it's module invocation or via `rpmfile` command if
your `PATH` environment variable is configured correctly. Pass `--help` for all
options.

List RPM contents

```conosle
curl -sfL 'https://example.com/some.rpm.gz' | gzip -d - | python -m rpmfile -l -
./path/to/file
```

Extract files

```conosle
curl -sfL 'https://example.com/some.rpm.gz' | gzip -d - | rpmfile -xv -
./path/to/file
```

Extract files to directory

```conosle
curl -sfL 'https://example.com/some.rpm.gz' | gzip -d - | rpmfile -xvC /tmp -
/tmp/path/to/file
```

Display RPM information (similar to command `rpm -qip` in Linux)

```conosle
curl -sfL 'https://example.com/some.rpm.gz' |gzip -d - | rpmfile -i -
Name        : something
Version     : 1.02
Release     : 1
Architecture: noarch
Group       : default
Size        : 1234
License     : BSD
Signature   : None
Source RPM  : some.src.rpm
Build Date  : Tue Apr  9 08:55:16 2019
Build Host  : demo
URL         : http://example.com/some
Summary     : Example of something
Description : 
The description of something.
It can display more than one line.
```


## Classes

* rpmfile.RPMFile: The RPMFile object provides an interface to a RPM archive
* rpmfile.RPMInfo: An RPMInfo object represents one member in a RPMFile.

## Contributing

The [black](https://github.com/psf/black) formater should be used on all files
before submitting a contribution. Version 19.10b0.

```console
$ pip install black==26.3.1
$ black .
```

## Code in this module was borrowed from:

* https://bitbucket.org/krp/cpiofile
* https://github.com/mjvm/pyrpm
