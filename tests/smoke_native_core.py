"""Offline regression tests for the TakeApart-owned native triage loader."""

from pathlib import Path
import sys
import struct

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from takeapart import native_core


def main():
    raw = bytes.fromhex("e800000000c3") + b"\0/dev/light\0"
    # Synthetic _start -> trampoline -> mov edi, main -> jmp libc.
    startup = bytes.fromhex("e800000000bf10100000e90100000090c3")
    fake = dict(arch="x86-64", format="ELF", entry=4096,
                segments=[dict(vaddr=4096, data=startup, size=len(startup), executable=True)])
    assert list(native_core._startup_candidates(fake)) == [(4112, "startup_argument")]
    fake["segments"][0]["executable"] = False
    assert not list(native_core._startup_candidates(fake))
    bounded_image = {"segments": [{"vaddr": 0x1000, "data": b"A" * 32,
                                   "executable": True}]}
    assert len(native_core._function_window(bounded_image, 0x1000, 7)) == 7
    # A bogus symbol size must not make a function window cross the next
    # known symbol boundary.
    assert native_core._function_limit({"size": 64}, 0x1000, [0x1010]) == 16
    # Provider symbol order may be arbitrary. The nearest greater boundary is
    # still the only safe limit.
    assert native_core._function_limit({"size": 64}, 0x1000, [0x1040, 0x1018, 0x1020]) == 24
    bounded_stream, was_truncated = native_core._bounded_bytes((i & 0xff for i in range(10_000)), 64)
    assert len(bounded_stream) == 64 and was_truncated is True
    assert native_core._normalise_code_address(-1, "thumb") is None
    assert native_core._normalise_code_address(True, "thumb") is None

    def broken_stream():
        yield from (1, 2, 3)
        raise RuntimeError("provider disconnected")

    partial_stream, was_incomplete = native_core._bounded_bytes(broken_stream(), 64)
    assert partial_stream == b"\x01\x02\x03" and was_incomplete is True
    pointer_target = 0x3000
    pointer_string = [{"address": pointer_target, "text": "/dev/light"}]
    pointer_image = {"segments": [{"vaddr": 0x1000,
                                    "data": pointer_target.to_bytes(8, "little"),
                                    "executable": True}]}
    native_core._index_pointer_xrefs(pointer_image, pointer_string)
    assert pointer_string[0]["xrefs"] == [0x1000]
    big_pointer_string = [{"address": pointer_target, "text": "/dev/light"}]
    big_pointer_image = {"endianness": "big", "bits": 64, "segments": [{"vaddr": 0x2000,
                         "data": pointer_target.to_bytes(8, "big"),
                         "executable": True}]}
    native_core._index_pointer_xrefs(big_pointer_image, big_pointer_string)
    assert big_pointer_string[0]["xrefs"] == [0x2000]
    thumb = native_core.analyze_image(bytes.fromhex("00bf7047"), name="thumb.raw",
                                      arch="thumb", base=0x2001, entry=0x2001)
    assert thumb["image"]["entry"] == 0x2000, thumb
    assert thumb["functions"] and thumb["functions"][0]["address"] == 0x2000, thumb
    for _ in range(5):
        result = native_core.analyze_image(raw, name="raw-test", arch="x86-64",
                                           base=0x1000, entry=0x1000)
        assert result["image"]["format"] == "raw"
        assert result["stats"]["functions"] >= 1
        assert result["stats"]["relations"] >= 1
        assert result["coverage"]["status"] == "complete"
        assert result["function_graph"]["edges"] and result["function_graph"]["edges"][0]["evidence"] == ["0x1000"]
        assert any(row["subsystem"] == "led" for row in result["hardware_hints"])

    moved = native_core.analyze_image(raw, name="moved/sample.bin", arch="x86-64",
                                      base=0x1000, entry=0x1000)
    original = native_core.analyze_image(raw, name="original/sample.bin", arch="x86-64",
                                         base=0x1000, entry=0x1000)
    assert moved["evidence_source"] == original["evidence_source"]
    assert [row["evidence_id"] for row in moved["strings"]] == [row["evidence_id"] for row in original["strings"]]
    assert [row["evidence_id"] for row in moved["functions"]] == [row["evidence_id"] for row in original["functions"]]
    moved_cfg = moved["functions"][0]["cfg"]
    original_cfg = original["functions"][0]["cfg"]
    assert moved_cfg["evidence_source"] == original_cfg["evidence_source"] == moved["evidence_source"]
    assert moved_cfg["stats"] == original_cfg["stats"]
    # CFG instruction and edge IDs are content-derived too, so reports remain
    # linkable after the same sample is moved to another directory.
    assert [row["evidence_id"] for row in moved["function_graph"].get("nodes", [])] == \
        [row["evidence_id"] for row in original["function_graph"].get("nodes", [])]

    class HostileText:
        def __str__(self):
            raise RuntimeError("bad text")

    hostile = native_core.load_image(b"abc", name=HostileText(), arch=HostileText())
    assert hostile["format"] == "raw" and hostile["name"] == "", hostile
    try:
        native_core.analyze_path(HostileText())
    except RuntimeError as exc:
        assert "无法读取原生目标" in str(exc)
    else:
        raise AssertionError("hostile path was not rejected")

    malformed = native_core.analyze_image(b"\x7fELF\x02\x01" + b"x" * 20,
                                          name="malformed", arch="x86-64")
    assert malformed["image"]["valid"] is False
    assert malformed["stats"]["functions"] == 0

    # A universal Mach-O table whose slice points beyond EOF is still a
    # truncated container.  It must not be marked valid merely because the
    # fat header itself fits the bounded prefix.
    fat = bytearray(b"\xca\xfe\xba\xbe" + (1).to_bytes(4, "big"))
    fat += (7).to_bytes(4, "big") + (3).to_bytes(4, "big")
    fat += (0x100).to_bytes(4, "big") + (0x200).to_bytes(4, "big")
    fat += (0).to_bytes(4, "big")
    fat_image = native_core.load_image(fat, name="truncated-fat")
    assert fat_image["format"] == "Mach-O universal" and not fat_image["valid"], fat_image
    assert "载荷" in fat_image["reason"], fat_image

    # Malformed ELF files can advertise many overlapping PT_LOAD segments.
    # The loader's total segment budget must prevent repeated copies of the
    # same bounded byte window from multiplying memory use.
    overlap = bytearray(16 * 1024 * 1024)
    overlap[:4] = b"\x7fELF"
    overlap[4:7] = b"\x02\x01\x01"
    struct.pack_into("<HH", overlap, 16, 2, 62)
    struct.pack_into("<Q", overlap, 24, 0x1000)
    struct.pack_into("<Q", overlap, 32, 64)
    struct.pack_into("<HH", overlap, 54, 56, 128)
    for index in range(128):
        off = 64 + index * 56
        struct.pack_into("<IIQQQQQQ", overlap, off, 1, 5, 0,
                         0x1000 + index * 0x1000, 0,
                         16 * 1024 * 1024, 16 * 1024 * 1024, 0x1000)
    overlap_image = native_core.load_image(bytes(overlap), name="overlap-elf")
    assert len(overlap_image.get("segments") or []) <= 2, overlap_image
    assert overlap_image["truncated"] is True, overlap_image
    assert any("PT_LOAD" in item for item in overlap_image.get("diagnostics") or ()), overlap_image

    sample = Path(__file__).resolve().parents[1] / "samples" / "keygenme.exe"
    if sample.is_file():
        result = native_core.analyze_path(sample, max_bytes=2 * 1024 * 1024,
                                          max_functions=16)
        assert result["image"]["format"] == "PE"
        assert result["image"]["arch"] == "x86-64"
        assert len(result["strings"]) <= native_core.MAX_STRINGS

    # Minimal PE32+ with one exported function. This exercises the read-only
    # export index without depending on a platform-specific system binary.
    pe = bytearray(0x800)
    pe[:2] = b"MZ"
    pe[0x3C:0x40] = (0x80).to_bytes(4, "little")
    pe[0x80:0x84] = b"PE\0\0"
    pe[0x84:0x86] = (0x8664).to_bytes(2, "little")
    pe[0x86:0x88] = (2).to_bytes(2, "little")
    pe[0x94:0x96] = (0xF0).to_bytes(2, "little")
    opt = 0x98
    pe[opt:opt + 2] = (0x20B).to_bytes(2, "little")
    pe[opt + 16:opt + 20] = (0x1000).to_bytes(4, "little")
    pe[opt + 24:opt + 32] = (0x140000000).to_bytes(8, "little")
    pe[opt + 112:opt + 116] = (0x2000).to_bytes(4, "little")
    pe[opt + 116:opt + 120] = (0x80).to_bytes(4, "little")
    sec = opt + 0xF0
    pe[sec:sec + 8] = b".text\0\0\0"
    pe[sec + 8:sec + 12] = (0x1000).to_bytes(4, "little")
    pe[sec + 12:sec + 16] = (0x1000).to_bytes(4, "little")
    pe[sec + 16:sec + 20] = (0x200).to_bytes(4, "little")
    pe[sec + 20:sec + 24] = (0x400).to_bytes(4, "little")
    pe[sec + 36:sec + 40] = (0x60000020).to_bytes(4, "little")
    sec2 = sec + 40
    pe[sec2:sec2 + 8] = b".edata\0\0"
    pe[sec2 + 8:sec2 + 12] = (0x1000).to_bytes(4, "little")
    pe[sec2 + 12:sec2 + 16] = (0x2000).to_bytes(4, "little")
    pe[sec2 + 16:sec2 + 20] = (0x200).to_bytes(4, "little")
    pe[sec2 + 20:sec2 + 24] = (0x600).to_bytes(4, "little")
    pe[sec2 + 36:sec2 + 40] = (0x40000040).to_bytes(4, "little")
    edata = 0x600
    pe[edata + 12:edata + 16] = (0x2040).to_bytes(4, "little")
    pe[edata + 16:edata + 20] = (1).to_bytes(4, "little")
    pe[edata + 20:edata + 24] = (1).to_bytes(4, "little")
    pe[edata + 24:edata + 28] = (1).to_bytes(4, "little")
    pe[edata + 28:edata + 32] = (0x2050).to_bytes(4, "little")
    pe[edata + 32:edata + 36] = (0x2054).to_bytes(4, "little")
    pe[edata + 36:edata + 40] = (0x2058).to_bytes(4, "little")
    pe[edata + 0x40:edata + 0x48] = b"sample\0\0"
    pe[edata + 0x48:edata + 0x4C] = b"Foo\0"
    pe[edata + 0x50:edata + 0x54] = (0x1000).to_bytes(4, "little")
    pe[edata + 0x54:edata + 0x58] = (0x2048).to_bytes(4, "little")
    pe[edata + 0x58:edata + 0x5A] = (0).to_bytes(2, "little")
    exported = native_core.load_image(pe, name="export.exe")
    assert any(symbol["name"] == "Foo" for symbol in exported["symbols"]), exported
    shuffled = {"arch": "x86-64", "segments": [{"vaddr": 0x1000, "data": b"\xc3" * 16,
                                                   "executable": True}],
                "symbols": [{"address": 0x1008, "name": "z", "type": "function"},
                            {"address": 0x1000, "name": "a", "type": "function"}]}
    assert [row["address"] for row in native_core._symbol_functions(shuffled)] == [0x1000, 0x1008]

    # A direct jump at a symbol-sized function boundary is exposed as a
    # low-confidence tail-call candidate when the destination remains inside
    # an executable segment.  The relation is deliberately not promoted to a
    # proven call because shared epilogues and hand-written trampolines have
    # the same encoding.
    original_loader = native_core.load_image
    tail_image = {
        "format": "raw", "name": "tail", "arch": "x86-64", "bits": 64,
        "endianness": "little", "entry": 0x1000, "valid": True,
        "truncated": False,
        "segments": [{"vaddr": 0x1000,
                       "data": bytes.fromhex("e90b000000") + b"\x90" * 11 + b"\xc3",
                       "size": 17, "executable": True}],
        "symbols": [{"address": 0x1000, "name": "f", "size": 5, "type": "function"},
                    {"address": 0x1010, "name": "g", "size": 1, "type": "function"}],
    }
    try:
        native_core.load_image = lambda *args, **kwargs: tail_image
        tail_result = native_core.analyze_image(b"ignored", arch="x86-64",
                                                base=0x1000, entry=0x1000)
    finally:
        native_core.load_image = original_loader
    assert tail_result["stats"]["relations"] == 1, tail_result
    assert tail_result["functions"][0]["cfg"]["tail_call_candidates"][0]["target"] == 0x1010
    assert tail_result["function_graph"]["edges"][0]["kind"] == "tail_call_candidate"
    assert tail_result["function_graph"]["edges"][0]["confidence"] == 0.46

    # An unresolved indirect call makes native coverage honestly partial even
    # when the function count is well below max_functions.
    indirect_raw = bytes.fromhex("ffd0c3")  # call rax; ret
    indirect_res = native_core.analyze_image(indirect_raw, name="indirect.bin", arch="x86-64",
                                             base=0x1000, entry=0x1000)
    assert indirect_res["coverage"]["status"] == "partial", indirect_res["coverage"]

    huge = native_core.analyze_image(b"A" * (native_core.MAX_IMAGE_BYTES + 1024),
                                     name="bounded", arch="x86-64")
    assert huge["image"]["truncated"] is True
    assert huge["coverage"]["status"] == "partial"

    # Native and provider discoveries must be compared explicitly.  The
    # result is deterministic and keeps provider-only/native-only addresses
    # visible instead of silently merging one graph over the other.
    native_view = {"functions": [{"address": 0x1000}, {"address": 0x1100}]}
    same = native_core.compare_with_provider(
        native_view, {"functions": [{"ea": "0x1000"}, {"start": 0x1100}]})
    assert same["status"] == "match" and same["complete"] is True
    assert same["metrics"] == {"precision": 1.0, "recall": 1.0, "f1": 1.0, "union": 2}
    different = native_core.compare_with_provider(
        native_view, [{"ea": 0x1000}, {"ea": 0x1200}], provider_name="fixture")
    assert different["status"] == "partial"
    assert different["native_only"] == ["0x1100"]
    assert different["provider_only"] == ["0x1200"]
    assert different["metrics"]["precision"] == 0.5
    capped = native_core.compare_with_provider(
        {"functions": [{"address": index} for index in range(10)]},
        [{"ea": index} for index in range(10)], max_items=4)
    assert capped["truncated"] is True and capped["complete"] is False
    print("NATIVE CORE SMOKE: PASS")


if __name__ == "__main__":
    main()
