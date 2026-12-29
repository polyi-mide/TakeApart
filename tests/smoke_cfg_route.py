"""Offline regression checks for the static CFG API adapter.

The fake static provider keeps this test independent of Ghidra and ensures the
route only consumes the bounded bytes returned by the already-open target.
"""

from pathlib import Path
import json
import sys

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from takeapart import server
from fastapi import HTTPException
import tempfile


class FakeStatic:
    def __init__(self, raw_hex, meta):
        self.raw_hex = raw_hex
        self.meta = dict(meta)
        self.requests = []

    def call(self, command, args=None):
        self.requests.append((command, dict(args or {})))
        if command == "disasm":
            return {"name": "entry", "start": 0x1000, "end": 0x100A}
        if command == "hex":
            return {"hex": self.raw_hex}
        raise AssertionError(command)


def main():
    previous = server.static
    try:
        fake = FakeStatic(
            "554889e583f8007402c3c3",
            {"path": r"C:\samples\a.exe", "proc": "metapc", "bits": 64},
        )
        server.static = fake
        result = server.static_cfg(0x1000, max_bytes=10_000_000)
        assert result["decoder_available"] is True, result
        assert result["arch"] == "x86-64", result
        assert result["function"]["ea"] == 0x1000
        assert result["dataflow"]["method"] == "bounded-reaching-definitions-v1"
        assert fake.requests[0] == ("disasm", {"ea": 0x1000, "max": 256})
        assert fake.requests[1] == ("hex", {"ea": 0x1000, "size": 64 * 1024})
        json.loads(json.dumps(result, ensure_ascii=False))

        # Ghidra uses the generic processor name ARM for AArch64.  The route
        # must retain the 64-bit width instead of silently decoding ARM32.
        fake = FakeStatic("0000001400035fd6", {
            "path": "board.bin", "proc": "ARM", "bits": 64,
        })
        server.static = fake
        arm = server.static_cfg(0x1000, max_bytes=64)
        assert arm["arch"] == "arm64", arm
        assert arm["instructions"][0]["mnemonic"] == "b", arm

        fake.meta = {"path": "board.bin", "proc": "ARM:LE:64:v8A", "bits": 0}
        arm_id = server.static_cfg(0x1000, max_bytes=64)
        assert arm_id["arch"] == "arm64", arm_id

        # Unknown processor names are surfaced to cfg_core instead of being
        # guessed as x86, making unsupported targets explicit to callers.
        fake = FakeStatic("90", {"path": "mips.bin", "proc": "mips", "bits": 32})
        server.static = fake
        unknown = server.static_cfg(0x1000, max_bytes=16)
        assert unknown["decoder_available"] is False
        assert "decoder" in unknown["unknown"]

        class BadStatic:
            meta = {"path": "bad.bin", "proc": "metapc", "bits": 64}

            @staticmethod
            def call(command, args=None):
                return []

        server.static = BadStatic()
        try:
            server.static_cfg(0x1000, max_bytes=16)
        except HTTPException as exc:
            assert exc.status_code == 502
        else:
            raise AssertionError("malformed static response was accepted")

        class BadHexStatic:
            meta = {"path": "bad.bin", "proc": "metapc", "bits": 64}

            @staticmethod
            def call(command, args=None):
                if command == "disasm":
                    return {"name": "entry", "start": 0x1000, "end": 0x1001}
                return {"hex": ""}

        server.static = BadHexStatic()
        try:
            server.static_cfg(0x1000, max_bytes=16)
        except HTTPException as exc:
            assert exc.status_code == 502
        else:
            raise AssertionError("empty static byte response was accepted")

        # Invalid addresses must be rejected before any provider call.  This
        # protects the Ghidra bridge from unbounded Python integers and keeps
        # malformed requests from returning an unrelated byte window.
        class CountingStatic:
            meta = {"path": "sample.bin", "proc": "metapc", "bits": 64}
            requests = []

            @classmethod
            def call(cls, command, args=None):
                cls.requests.append(command)
                return {}

        server.static = CountingStatic
        for bad in (-1, 1 << 80):
            try:
                server.static_cfg(bad, max_bytes=16)
            except HTTPException as exc:
                assert exc.status_code == 400
            else:
                raise AssertionError("out-of-range CFG address was accepted")
        assert CountingStatic.requests == []

        # Native entry discovery is self-owned and does not require a Ghidra
        # worker. The route reads only the bounded ELF header.
        with tempfile.NamedTemporaryFile(suffix=".elf", delete=False) as fh:
            elf = bytearray(64)
            elf[:4] = b"\x7fELF"
            elf[4] = 2
            elf[5] = 1
            elf[18:20] = (62).to_bytes(2, "little")
            elf[24:32] = (0x401000).to_bytes(8, "little")
            fh.write(elf)
            native_path = fh.name
        try:
            native = server.static_native_header(server.OpenReq(path=native_path, base="0x100000"))
            assert native["valid"] and native["arch"] == "x86-64"
            assert native["runtime_entry"] == 0x501000
        finally:
            Path(native_path).unlink(missing_ok=True)
        print("CFG ROUTE SMOKE: PASS")
    finally:
        server.static = previous


if __name__ == "__main__":
    main()
