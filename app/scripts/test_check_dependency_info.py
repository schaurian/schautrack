"""Tests for check_dependency_info.py (run: python3 -m unittest app/scripts/test_check_dependency_info.py).

Builds minimal zips with an APK Signing Block (v2 layout: size, id-value pairs, size, magic,
then the central directory) instead of shipping binary fixtures.
"""

import importlib.util
import io
import pathlib
import struct
import tempfile
import unittest
import zipfile

SCRIPTS = pathlib.Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("check_dependency_info", SCRIPTS / "check_dependency_info.py")
cdi = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cdi)

V2_SIGNATURE = 0x7109871A
VERITY_PADDING = 0x42726577


def apk_with_block(ids):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("AndroidManifest.xml", b"x")
    raw = buf.getvalue()
    eocd = raw.rfind(b"PK\x05\x06")
    cd_offset = struct.unpack_from("<I", raw, eocd + 16)[0]
    if not ids:
        return raw
    pairs = b"".join(struct.pack("<QI", 4 + 3, i) + b"abc" for i in ids)
    size = len(pairs) + 8 + 16
    block = struct.pack("<Q", size) + pairs + struct.pack("<Q", size) + cdi.SIGNING_BLOCK_MAGIC
    eocd_rec = bytearray(raw[eocd:])
    struct.pack_into("<I", eocd_rec, 16, cd_offset + len(block))
    return raw[:cd_offset] + block + raw[cd_offset:eocd] + bytes(eocd_rec)


class CheckDependencyInfoTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.dir = pathlib.Path(self._tmp.name)

    def tearDown(self):
        self._tmp.cleanup()

    def write(self, name, data):
        p = self.dir / name
        p.write_bytes(data)
        return str(p)

    def test_reads_the_signing_block_ids(self):
        data = apk_with_block([V2_SIGNATURE, cdi.DEPENDENCY_INFO_ID, VERITY_PADDING])
        self.assertEqual(cdi.signing_block_ids(data), [V2_SIGNATURE, cdi.DEPENDENCY_INFO_ID, VERITY_PADDING])
        self.assertTrue(zipfile.is_zipfile(io.BytesIO(data)), "fixture is still a valid zip")

    def test_apk_with_dependency_info_fails(self):
        path = self.write("a.apk", apk_with_block([V2_SIGNATURE, cdi.DEPENDENCY_INFO_ID]))
        self.assertEqual(cdi.main([path]), 1)

    def test_apk_with_only_signatures_passes(self):
        path = self.write("a.apk", apk_with_block([V2_SIGNATURE, VERITY_PADDING]))
        self.assertEqual(cdi.main([path]), 0)

    def test_unsigned_apk_passes(self):
        self.assertEqual(cdi.main([self.write("a.apk", apk_with_block([]))]), 0)

    def test_bundle_with_dependencies_pb_fails(self):
        for entries, want in (([cdi.BUNDLE_ENTRY, "base/manifest/AndroidManifest.xml"], 1),
                              (["base/manifest/AndroidManifest.xml"], 0)):
            buf = io.BytesIO()
            with zipfile.ZipFile(buf, "w") as z:
                for e in entries:
                    z.writestr(e, b"x")
            self.assertEqual(cdi.main([self.write("b.aab", buf.getvalue())]), want, entries)


if __name__ == "__main__":
    unittest.main()
