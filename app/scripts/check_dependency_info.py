#!/usr/bin/env python3
"""Fail when an APK or AAB carries Google's "Dependency Info" block.

AGP adds it unless `android { dependenciesInfo { includeInApk = false; includeInBundle = false } }`:
  - APK: an entry with ID 0x504B4453 in the APK Signing Block. That block sits between the zip
    entries and the central directory and is not a zip entry, so zipinfo cannot show it.
  - AAB: the zip entry BUNDLE-METADATA/com.android.tools.build.libraries/dependencies.pb.
F-Droid rejects an APK whose signing block carries anything but signatures, and the payload is
encrypted for Google only. Usage: check_dependency_info.py FILE.apk|FILE.aab ...
"""

import struct
import sys
import zipfile

DEPENDENCY_INFO_ID = 0x504B4453
SIGNING_BLOCK_MAGIC = b"APK Sig Block 42"
BUNDLE_ENTRY = "BUNDLE-METADATA/com.android.tools.build.libraries/dependencies.pb"


def signing_block_ids(data):
    """IDs of the pairs in the APK Signing Block; [] for an APK without one (unsigned)."""
    eocd = data.rfind(b"PK\x05\x06", max(0, len(data) - 65557))
    if eocd < 0:
        raise ValueError("no end of central directory record: not a zip")
    cd_offset = struct.unpack_from("<I", data, eocd + 16)[0]
    if cd_offset < 24 or data[cd_offset - 16:cd_offset] != SIGNING_BLOCK_MAGIC:
        return []
    size = struct.unpack_from("<Q", data, cd_offset - 24)[0]
    start = cd_offset - size - 8
    if start < 0 or struct.unpack_from("<Q", data, start)[0] != size:
        raise ValueError("APK Signing Block sizes disagree")
    ids, pos, end = [], start + 8, cd_offset - 24
    while pos < end:
        length = struct.unpack_from("<Q", data, pos)[0]
        ids.append(struct.unpack_from("<I", data, pos + 8)[0])
        pos += 8 + length
    return ids


def problems(path):
    if path.endswith(".aab"):
        with zipfile.ZipFile(path) as z:
            return [f"{path}: contains {BUNDLE_ENTRY}"] if BUNDLE_ENTRY in z.namelist() else []
    with open(path, "rb") as f:
        ids = signing_block_ids(f.read())
    print(f"{path}: signing block IDs {[hex(i) for i in ids]}")
    if DEPENDENCY_INFO_ID in ids:
        return [f"{path}: APK Signing Block carries Dependency Info (0x504B4453)"]
    return []


def main(paths):
    if not paths:
        print(__doc__, file=sys.stderr)
        return 2
    found = [p for path in paths for p in problems(path)]
    for p in found:
        print(f"::error::{p}", file=sys.stderr)
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
