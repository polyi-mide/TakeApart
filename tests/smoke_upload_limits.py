"""Offline upload atomicity and shared-budget checks."""

import asyncio
import tempfile
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from fastapi import HTTPException
from takeapart import server


class FakeRequest:
    def __init__(self, chunks, headers):
        self._chunks = chunks
        self.headers = headers

    async def stream(self):
        for chunk in self._chunks:
            yield chunk


def main():
    with tempfile.TemporaryDirectory() as td:
        old = server.DROP_DIR
        server.DROP_DIR = Path(td)
        try:
            ok = asyncio.run(server.upload_drop(
                FakeRequest([b"abc", b"def"], {"content-length": "6", "x-file-name": "firmware.bin"}),
                name=""))
            out = Path(ok["path"])
            assert out.read_bytes() == b"abcdef" and not list(Path(td).glob("*.part")), ok
            too_large = FakeRequest([], {"content-length": str(server.MAX_UPLOAD_BYTES + 1)})
            try:
                asyncio.run(server.upload_drop(too_large, name="huge.bin"))
            except HTTPException as exc:
                assert exc.status_code == 413
            else:
                raise AssertionError("oversized declared upload was accepted")
        finally:
            server.DROP_DIR = old
    print("UPLOAD LIMIT SMOKE: PASS")


if __name__ == "__main__":
    main()
