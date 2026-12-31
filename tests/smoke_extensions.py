"""Offline tests for the bounded read-only extension contract."""

from pathlib import Path
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from takeapart.extensions import (ExtensionError, ExtensionSpec, MAX_READ_CALLS,
                                  ReadonlyExtensionRegistry)
from takeapart.extensions import _safe_json


def main():
    class HostileBytearray(bytearray):
        called = False

        def __bytes__(self):
            HostileBytearray.called = True
            return b"x" * (16 * 1024 * 1024)

    assert _safe_json(HostileBytearray(b"abc"), 64) == "abc"
    assert not HostileBytearray.called

    class HostileInt(int):
        def __str__(self):
            raise AssertionError("int stringifier called")

    assert len(str(_safe_json(HostileInt(7), 64))) <= 64

    class HostilePath:
        def __fspath__(self):
            raise RuntimeError("path conversion called")

    try:
        ReadonlyExtensionRegistry([HostilePath()])
    except ExtensionError:
        pass
    else:
        raise AssertionError("hostile PathLike root was accepted")

    with tempfile.TemporaryDirectory() as td:
        root = Path(td) / "allowed"
        root.mkdir()
        sample = root / "sample.bin"
        sample.write_bytes(b"abcdef")
        outside = Path(td) / "outside.bin"
        outside.write_bytes(b"outside")
        wrong_type = root / "sample.txt"
        wrong_type.write_text("text", encoding="utf-8")

        registry = ReadonlyExtensionRegistry([root])
        spec = ExtensionSpec("demo.reader", input_types=("bin",),
                             max_input_bytes=64, max_output_items=2,
                             max_output_bytes=128)

        def runner(source, sink):
            nested = value = {}
            for _ in range(1000):
                value["next"] = {}
                value = value["next"]
            sink.add({"evidence_id": "e-demo", "head": source.read(0, 3),
                      "nested": nested})
            sink.add({"evidence_id": "e-demo-2", "size": source.size})
            sink.add({"evidence_id": "e-demo-3"})

        registry.register(spec, runner)
        described = registry.describe()
        assert described[0]["read_only"] is True
        assert described[0]["max_output_items"] == 2
        result = registry.run("demo.reader", sample)
        assert result["input"]["name"] == "sample.bin"
        assert result["evidence"][0]["head"] == "abc"
        assert result["input"]["read_bytes"] == 3
        assert result["truncated"] is True

        def repeated_reader(source, _sink):
            source.read(0, source.size)
            try:
                source.read(0, 1)
            except ExtensionError:
                return
            raise AssertionError("extension repeated reads exceeded total budget")

        repeated = ReadonlyExtensionRegistry([root])
        repeated.register(ExtensionSpec("repeat.reader", input_types=("bin",),
                                        max_input_bytes=6), repeated_reader)
        repeated.run("repeat.reader", sample)

        def call_reader(source, _sink):
            for _ in range(MAX_READ_CALLS):
                source.read(0, 0)
            try:
                source.read(0, 0)
            except ExtensionError:
                return
            raise AssertionError("extension read call budget was not enforced")

        calls = ReadonlyExtensionRegistry([root])
        calls.register(ExtensionSpec("calls.reader", input_types=("bin",),
                                     max_input_bytes=64), call_reader)
        calls.run("calls.reader", sample)

        timed = ReadonlyExtensionRegistry([root])
        def late_reader(source, _sink):
            source._deadline = time.monotonic() - 1
            try:
                source.read(0, 1)
            except ExtensionError:
                return
            raise AssertionError("extension monotonic deadline was not enforced")
        timed.register(ExtensionSpec("timed.reader", input_types=("bin",),
                                     max_input_bytes=64), late_reader)
        timed.run("timed.reader", sample)

        try:
            registry.run("demo.reader", outside)
        except ExtensionError:
            pass
        else:
            raise AssertionError("outside path was accepted")
        try:
            registry.run("demo.reader", root / "missing.bin")
        except ExtensionError:
            pass
        else:
            raise AssertionError("missing path was accepted")
        try:
            registry.run("demo.reader", wrong_type)
        except ExtensionError:
            pass
        else:
            raise AssertionError("wrong input type was accepted")
        try:
            ReadonlyExtensionRegistry([root]).register(
                ExtensionSpec("bad name"), lambda _source, _sink: None)
        except ExtensionError:
            pass
        else:
            raise AssertionError("unsafe extension name was accepted")

    print("EXTENSIONS SMOKE: PASS")


if __name__ == "__main__":
    main()
