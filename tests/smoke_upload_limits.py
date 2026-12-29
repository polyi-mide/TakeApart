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
    def __init__(self, chunks, headers, pause=0.0):
        self._chunks = chunks
        self.headers = headers
        self._pause = pause

    async def stream(self):
        for chunk in self._chunks:
            if self._pause:
                await asyncio.sleep(self._pause)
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

            async def concurrent_uploads():
                reqs = [
                    FakeRequest([b"a" * 1024, b"b" * 1024],
                                {"content-length": "2048", "x-file-name": "one.bin"},
                                pause=0.01),
                    FakeRequest([b"c" * 1024, b"d" * 1024],
                                {"content-length": "2048", "x-file-name": "two.bin"},
                                pause=0.01),
                ]
                return await asyncio.wait_for(
                    asyncio.gather(*(server.upload_drop(req, name="") for req in reqs)),
                    timeout=2.0,
                )

            results = asyncio.run(concurrent_uploads())
            assert len(results) == 2 and all(r["size"] == 2048 for r in results), results
            assert not list(Path(td).glob("*.part")), "concurrent upload left a partial file"

            old_timeout = server.MAX_UPLOAD_SECONDS
            server.MAX_UPLOAD_SECONDS = 0.001
            try:
                slow = FakeRequest([b"x"], {"content-length": "1", "x-file-name": "slow.bin"}, pause=0.02)
                try:
                    asyncio.run(server.upload_drop(slow, name=""))
                except HTTPException as exc:
                    assert exc.status_code == 408, exc
                else:
                    raise AssertionError("slow upload was not timed out")
                assert not list(Path(td).glob("*.part"))
                assert not server._UPLOAD_ACTIVE
            finally:
                server.MAX_UPLOAD_SECONDS = old_timeout

            async def cancelled_upload():
                req = FakeRequest([b"z"], {"content-length": "1", "x-file-name": "cancel.bin"}, pause=1.0)
                task = asyncio.create_task(server.upload_drop(req, name=""))
                await asyncio.sleep(0.01)
                task.cancel()
                try:
                    await task
                except asyncio.CancelledError:
                    pass
                else:
                    raise AssertionError("cancelled upload completed")

            asyncio.run(cancelled_upload())
            assert not list(Path(td).glob("*.part"))
            assert not server._UPLOAD_ACTIVE
        finally:
            server.DROP_DIR = old
    print("UPLOAD LIMIT SMOKE: PASS")


if __name__ == "__main__":
    main()
