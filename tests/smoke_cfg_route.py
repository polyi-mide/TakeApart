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
        first_ids = ([row["evidence_id"] for row in result["instructions"]],
                     [row["evidence_id"] for row in result["blocks"]])
        # A provider path is a locator, not an evidence identity. Moving the
        # same byte window must keep CFG evidence IDs stable.
        fake.meta["path"] = r"D:\moved\a.exe"
        moved = server.static_cfg(0x1000, max_bytes=64)
        moved_ids = ([row["evidence_id"] for row in moved["instructions"]],
                     [row["evidence_id"] for row in moved["blocks"]])
        assert moved_ids == first_ids, (first_ids, moved_ids)
        assert moved["evidence_source"].startswith("cfg-window-sha256:"), moved
        with tempfile.TemporaryDirectory() as td:
            first_path = Path(td) / "first.bin"
            second_path = Path(td) / "second.bin"
            first_path.write_bytes(b"same target identity")
            second_path.write_bytes(b"same target identity")
            fake.meta["path"] = str(first_path)
            full_a = server.static_cfg(0x1000, max_bytes=64)
            fake.meta["path"] = str(second_path)
            full_b = server.static_cfg(0x1000, max_bytes=64)
            assert [row["evidence_id"] for row in full_a["instructions"]] == \
                   [row["evidence_id"] for row in full_b["instructions"]]
            assert full_a["evidence_source"].startswith("sha256:"), full_a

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
        fake = FakeStatic("90", {"path": "unknown.bin", "proc": "unknown", "bits": 32})
        server.static = fake
        unknown = server.static_cfg(0x1000, max_bytes=16)
        assert unknown["decoder_available"] is False
        assert "decoder" in unknown["unknown"]

        for proc, arch, raw, entry in [
            ("mipsl", "mipsel", "0800e00300000000", 0x1000),
            ("PPC", "ppc", "4e800020", 0x1000),
            ("ARM", "thumb", "00bf7047", 0x1001),
        ]:
            server.static = FakeStatic(raw, dict(proc=proc, bits=32, entry=entry))
            graph = server.static_cfg(0x1000)
            assert graph["arch"] == arch and graph["blocks"], graph
            assert any(row["kind"] == "return" for row in graph["instructions"]), graph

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

        # Mach-O universal/fat files are native containers too.  The route
        # must not reject them as untyped raw firmware before the provider gets
        # a chance to inspect their slices.
        previous_guard = server._guard
        previous_static = server.static
        class OpenStatic:
            @staticmethod
            def start_open(path, proc, base, entry):
                return {"accepted": True, "path": path, "proc": proc}
        server.static = OpenStatic()
        server._guard = lambda fn, *args: fn(*args)
        try:
            for magic in (b"\xca\xfe\xba\xbe", b"\xca\xfe\xba\xbf",
                          b"\xbe\xba\xfe\xca", b"\xbf\xba\xfe\xca",
                          b"\xfe\xed\xfa\xcf", b"\xfe\xed\xfa\xce"):
                with tempfile.NamedTemporaryFile(suffix=".macho", delete=False) as fh:
                    fh.write(magic + b"\0" * 124)
                    macho_path = fh.name
                try:
                    accepted = server.static_open(server.OpenReq(path=macho_path))
                    assert accepted["accepted"] is True, (magic, accepted)
                finally:
                    Path(macho_path).unlink(missing_ok=True)
        finally:
            server._guard = previous_guard
            server.static = previous_static
        for endian, arch, code in (("big", "sh2eb", "0009000b0009"), ("little", "sh", "09000b000900")):
            server.static = FakeStatic(code, {"proc": "SuperH4", "bits": 32, "endian": endian})
            result = server.static_cfg(0x1000)
            assert result["arch"] == arch and result["blocks"], result
        print("CFG ROUTE SMOKE: PASS")
    finally:
        server.static = previous


if __name__ == "__main__":
    main()
