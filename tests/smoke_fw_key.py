"""Regression tests for the optional local fscrypt key path in the firmware API."""
import tempfile
import unittest
from pathlib import Path
import os
import sys
from unittest.mock import patch

from fastapi import HTTPException

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from takeapart import server


class FirmwareKeyPathSmoke(unittest.TestCase):
    def test_key_file_is_exactly_64_bytes(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            good = root / "masterkey.bin"
            good.write_bytes(bytes(range(64)))
            self.assertEqual(server._read_fscrypt_key(str(good)), bytes(range(64)))

            bad = root / "short.bin"
            bad.write_bytes(b"x" * 63)
            with self.assertRaises(HTTPException) as ctx:
                server._read_fscrypt_key(str(bad))
            self.assertEqual(ctx.exception.status_code, 422)
            self.assertIn("64", str(ctx.exception.detail))

    def test_handler_passes_bytes_only_for_ubifs(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            image = root / "image.bin"
            image.write_bytes(b"UBIFS test")
            key = root / "masterkey.bin"
            key.write_bytes(bytes(range(64)))
            seen = {}

            def fake_extract(path, offset, kind, size, *, fscrypt_key=None):
                seen.update(path=path, offset=offset, kind=kind, size=size, key=fscrypt_key)
                return {"path": path, "kind": kind}

            with patch.object(server, "extract_firmware", side_effect=fake_extract):
                result = server.fw_extract(server.FwExtractReq(
                    path=str(image), offset=0, kind="ubifs", key_path=str(key),
                ))
            self.assertEqual(result["kind"], "ubifs")
            self.assertEqual(seen["key"], bytes(range(64)))

            outside = Path(tempfile.mkdtemp()) / "outside-key.bin"
            try:
                outside.write_bytes(bytes(range(64)))
                with self.assertRaises(HTTPException) as ctx:
                    server.fw_extract(server.FwExtractReq(
                        path=str(image), offset=0, kind="ubifs", key_path=str(outside),
                    ))
                self.assertEqual(ctx.exception.status_code, 403)
            finally:
                outside.unlink(missing_ok=True)
                outside.parent.rmdir()

            with self.assertRaises(HTTPException) as ctx:
                server.fw_extract(server.FwExtractReq(
                    path=str(image), offset=0, kind="tar", key_path=str(key),
                ))
            self.assertEqual(ctx.exception.status_code, 400)

    def test_real_encrypted_fixture_three_rounds(self):
        corpus = Path(os.environ.get("TA_CORPUS", ""))
        image = corpus / "firmware/synthetic-ubifs-fscrypt-v2-encrypted.bin"
        key = corpus / "firmware/synthetic-ubifs-fscrypt-v2-masterkey.bin"
        if not image.is_file() or not key.is_file():
            self.skipTest("real encrypted UBIFS fixture is not available")
        try:
            for _ in range(3):
                result = server.fw_extract(server.FwExtractReq(
                    path=str(image), offset=0, kind="ubifs", key_path=str(key),
                ))
                self.assertTrue(result.get("dir"))
                self.assertGreaterEqual(result.get("files", 0), 1)
        finally:
            server.purge_firmware_outputs()


if __name__ == "__main__":
    unittest.main()
