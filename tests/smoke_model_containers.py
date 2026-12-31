"""Synthetic model metadata only. No tensor runtime or pickle execution."""
import json
from pathlib import Path
import struct
import sys
import tempfile
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from takeapart import modelfmt


def tflite():
    data = bytearray(256)

    def put(at, spec, *args):
        struct.pack_into("<" + spec, data, at, *args)

    def table(at, *fields):
        length = 4 + 2*len(fields)
        put(at-length, "HH" + "H"*len(fields), length, max(fields)+4, *fields)
        put(at, "i", length)

    put(0, "I4s", 24, b"TFL3")
    table(24, 4, 8, 12, 0, 16)
    put(28, "IIII", 3, 12, 16, 24)
    put(44, "II", 1, 40)
    put(52, "III", 2, 64, 60)
    put(64, "II", 1, 156)
    table(88, 4, 8)
    put(92, "II", 32, 136)
    table(120, 4, 0, 0, 8)
    put(124, "II", 8, 12)
    put(132, "II", 1, 28)
    put(140, "II", 1, 48)
    table(164, 4)
    put(168, "I", 4)
    put(172, "II", 1, 3)
    table(192, 4)
    table(224, 0)
    put(232, "I7s", 6, b"MyTest\0")
    return data


def main():
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "weights.pt"
        for prefix in ("", "archive/"):
            with zipfile.ZipFile(path, "w") as archive:
                archive.writestr(prefix + "version", "3\n")
                archive.writestr(prefix + "data/0", bytes(8))
                archive.writestr(prefix + "data.pkl",
                                 b"\x80\x02(U\x07storagectorch\nFloatStorage\nU\x010U\x03cpuK\x02tQ.")
            report = modelfmt.analyze(path)
            assert dict(report["summary"])["版本文件"] == "3"
            assert report["storages"][0]["bytes"] == 8
            assert report["storages"][0]["dtype"] == "torch.FloatStorage"
            assert "object at" not in json.dumps(report)
            assert report["events"] == modelfmt.analyze(path)["events"]

        path = Path(tmp) / "graph.tflite"
        buf = tflite()
        path.write_bytes(buf)
        report = modelfmt.analyze(path)
        assert [r["name"] for r in report["layers"]] == ["MyTest"] * 2, report
        assert [r["shape"] for r in report["tensors"]] == [[3], [3]]
        assert report["findings"][0]["detail"] == "MyTest"
        from unittest.mock import patch
        with patch.object(modelfmt, "MAX_TENSOR_ROWS", 1):
            short = modelfmt.analyze(path)
            assert len(short["tensors"]) == len(short["layers"]) == 1 and short["notes"]
            assert short["truncated"] and short["counts"]["tensors"] == short["counts"]["layers"] == 2
        large = tflite()
        large.extend(bytes(400032))
        struct.pack_into("<I", large, 40, 256 - 40)
        struct.pack_into("<I", large, 256, 100001)
        for ref in range(260, 260 + 4 * 100001, 4):
            struct.pack_into("<I", large, ref, 400280 - ref)
        struct.pack_into("<HHi", large, 400276, 4, 4, 4)
        path.write_bytes(large)
        graph = modelfmt.analyze(path)
        assert len(graph["tensors"]) == 2 and graph["counts"]["buffers"] == 100001
        for code, expected in [(44, "UNIDIRECTIONAL_SEQUENCE_LSTM"), (-1, "BUILTIN_-1")]:
            sample = tflite()
            struct.pack_into("<6HiBi", sample, 76, 12, 12, 4, 0, 0, 8, 12, 127, 0)
            struct.pack_into("<i", sample, 96, code)
            struct.pack_into("<5Hi", sample, 214, 10, 24, 0, 8, 16, 10)
            struct.pack_into("<QQ", sample, 232, 248, 8)
            path.write_bytes(sample)
            graph = modelfmt.analyze(path)
            assert graph["layers"][0]["name"] == expected, graph
            assert (graph["tensors"][0]["offset"], graph["tensors"][0]["bytes"]) == (248, 8)
            struct.pack_into("<Q", sample, 240, 9)
            path.write_bytes(sample)
            assert not modelfmt.analyze(path)["tensors"]
        buf[132:136] = bytes([255])*4
        path.write_bytes(buf)
        assert modelfmt.analyze(path)["notes"]

        # Reference-only fixtures, no REDUCE or execution.
        audit = Path(tmp) / "globals.pkl"
        binunicode8_nt_system = (
            b"\x80\x04"
            b"\x8d" + struct.pack("<Q", 2) + b"nt"
            b"\x8d" + struct.pack("<Q", 6) + b"system"
            b"\x93."
        )
        pop_desync_nt_system = (
            b"\x80\x04"
            b"\x8c\x02nt"
            b"\x8c\x04junk"
            b"0"  # POP
            b"\x8c\x06system"
            b"\x93."
        )
        put_get_nt_system = (
            b"\x80\x04"
            b"\x8c\x02ntp0\n0"  # SHORT_BINUNICODE 'nt', PUT 0, POP
            b"g0\n"             # GET 0
            b"\x8c\x06system"
            b"\x93."
        )
        for raw, expect in (
            (b"\x80\x02cnt\nsystem\n.", "nt.system"),
            (b"\x80\x04\x8c\x02nt\x8c\x06system\x93.", "nt.system"),
            (binunicode8_nt_system, "nt.system"),
            (pop_desync_nt_system, "nt.system"),
            (put_get_nt_system, "nt.system"),
            (b"\x80\x02cnt\nunlink\n.", "nt.unlink"),
            (b"\x80\x04\x8c\x07_winapi\x8c\x0dCreateProcess\x93.", "_winapi.CreateProcess"),
            (b"c__builtin__\neval\n.", "__builtin__.eval"),
        ):
            audit.write_bytes(raw)
            result = modelfmt.analyze(audit)
            assert result["globals"] and result["globals"][0]["level"] == "danger", (expect, result)
            assert any(f["level"] == "high" and expect in f["title"]
                       for f in result["findings"]), (expect, result)
            assert not any(f["level"] == "ok" for f in result["findings"]), (expect, result)
        # Unresolved STACK_GLOBAL must mark stack incomplete rather than silently disappearing.
        audit.write_bytes(b"\x80\x04NN\x93.")
        unresolved = modelfmt.analyze(audit)
        assert any(ev.get("op") == "STACK_GLOBAL" and ev.get("detail") == "<unresolved>"
                   for ev in unresolved["events"]), unresolved
        assert any("不完整" in f["title"] for f in unresolved["findings"]), unresolved
        assert modelfmt._classify("nt.stat") != "danger"
        # Random non-pickle text renamed .pkl must stay unknown rather than crashing or false-positive.
        junk_pkl = Path(tmp) / "not_pickle.pkl"
        junk_pkl.write_bytes(b"hello world this is not a pickle\n")
        assert modelfmt.probe(junk_pkl)["format"] == "unknown"

        # .npz is a NumPy weight archive and must probe as model=True, while a plain zip stays model=False.
        npz_path = Path(tmp) / "weights.npz"
        with zipfile.ZipFile(npz_path, "w") as zf:
            zf.writestr("w.npy", b"\x93NUMPY\x01\x00\x16\x00{'descr':'<f4','shape':(1,)}")
        npz_probe = modelfmt.probe(npz_path)
        assert npz_probe["format"] == "npz" and npz_probe["model"] is True, npz_probe
        plain_zip = Path(tmp) / "plain.zip"
        with zipfile.ZipFile(plain_zip, "w") as zf:
            zf.writestr("readme.txt", "hello")
        zip_probe = modelfmt.probe(plain_zip)
        assert zip_probe["format"] == "zip" and zip_probe["model"] is False, zip_probe

        # Paddle ProgramDesc is parsed as protobuf metadata only.  The fixture
        # below exercises variable shapes, persistable weights, operator
        # inputs/outputs, and the sibling .pdiparams pairing without importing
        # Paddle or executing any model bytes.
        def vi(value):
            value = int(value)
            out = bytearray()
            while value > 0x7f:
                out.append((value & 0x7f) | 0x80)
                value >>= 7
            out.append(value)
            return bytes(out)

        def fld(number, wire, payload):
            return vi((number << 3) | wire) + payload

        def txt(number, value):
            raw = value.encode()
            return fld(number, 2, vi(len(raw)) + raw)

        def msg(number, body):
            return fld(number, 2, vi(len(body)) + body)

        tensor_desc = (fld(1, 0, vi(5)) + fld(2, 0, vi(2)) +
                       fld(2, 0, vi((1 << 64) - 1)) + fld(2, 0, vi(3)))
        lod_desc = msg(1, tensor_desc)
        var_type = fld(1, 0, vi(7)) + msg(3, lod_desc)
        var_desc = txt(1, "weight") + msg(2, var_type) + fld(3, 0, vi(1))
        op_in = txt(1, "X") + txt(2, "weight")
        op_out = txt(1, "Out") + txt(2, "output")
        op_desc = msg(1, op_in) + msg(2, op_out) + txt(3, "conv2d")
        block = fld(1, 0, vi(0)) + fld(2, 0, vi((1 << 64) - 1))
        block += msg(3, var_desc) + msg(4, op_desc)
        paddle_path = Path(tmp) / "inference.pdmodel"
        paddle_path.write_bytes(msg(1, block))
        (Path(tmp) / "inference.pdiparams").write_bytes(b"\x00" * 32)
        paddle = modelfmt.analyze(paddle_path)
        assert paddle["format"] == "paddle_proto"
        assert paddle["counts"]["tensors"] == 1 and paddle["counts"]["layers"] == 1, paddle
        assert paddle["tensors"][0]["shape"] == [2, -1, 3]
        assert paddle["tensors"][0]["persistable"] is True
        assert paddle["layers"][0]["op_type"] == "conv2d"
        assert any("pdiparams" in note for note in paddle["notes"])
        params = modelfmt.analyze(Path(tmp) / "inference.pdiparams")
        assert params["format"] == "paddle_params" and params["counts"]["metadata_names"] == 0

        # Caffe binary NetParameter is protobuf as well.  The parser should
        # expose its bounded layer/blob envelope instead of returning an empty
        # generic container report, while leaving weight bytes opaque.
        blob = fld(1, 0, vi(1)) + fld(2, 0, vi(3)) + fld(3, 0, vi(4))
        blob += fld(4, 0, vi(5)) + fld(5, 2, vi(8) + b"\0" * 8)
        # Legacy V1LayerParameter uses bottom=2, top=3, name=4, type=5,
        # blobs=6.  Keep this fixture faithful to caffe.proto so field
        # interpretation cannot regress while testing the parser.
        caffe_layer = txt(2, "data") + txt(3, "conv1") + txt(4, "conv1")
        caffe_layer += fld(5, 0, vi(4)) + msg(6, blob)
        caffe_layer2 = txt(2, "conv1") + txt(3, "conv1") + txt(4, "relu1")
        caffe_layer2 += fld(5, 0, vi(18))
        caffe_path = Path(tmp) / "synthetic.caffemodel"
        caffe_path.write_bytes(msg(2, caffe_layer) + msg(2, caffe_layer2))
        caffe = modelfmt.analyze(caffe_path)
        assert caffe["format"] == "protobuf"
        assert caffe["counts"]["layers"] == 2 and caffe["counts"]["blobs"] == 1, caffe
        assert caffe["layers"][0]["name"] == "conv1"
        assert caffe["layers"][0]["type"] == "CONVOLUTION"
        assert caffe["layers"][0]["blob_bytes"] == 18, caffe
        modern_path = Path(tmp) / "modern.caffemodel"
        modern_layer = txt(1, "modern_conv") + txt(2, "Convolution")
        modern_layer += txt(3, "data") + txt(4, "modern_conv") + msg(7, blob)
        modern_path.write_bytes(msg(100, modern_layer))
        modern = modelfmt.analyze(modern_path)
        assert modern["counts"]["layers"] == 1 and modern["counts"]["blobs"] == 1, modern
        assert modern["layers"][0]["name"] == "modern_conv"
        assert modern["layers"][0]["type"] == "Convolution"

        # A tiny safetensors header must not be able to force giant Python
        # integer multiplication or return unbounded shape metadata.
        huge_shape = Path(tmp) / "huge-shape.safetensors"
        header = json.dumps({
            "evil": {"dtype": "F32", "shape": [int("1" + "0" * 1000)],
                     "data_offsets": [0, 0]},
        }, separators=(",", ":")).encode("utf-8")
        huge_shape.write_bytes(struct.pack("<Q", len(header)) + header)
        report = modelfmt.analyze(huge_shape)
        assert report["tensors"][0]["shape"] == []
        assert report["tensors"][0]["params"] == 1

        # Editing must use the same safetensors header cap as analysis. A
        # sparse hostile file should fail before allocating a 100 MiB header.
        oversized = Path(tmp) / "oversized-header.safetensors"
        oversized_len = modelfmt.MAX_SAFETENSORS_HEADER_BYTES + 1
        with oversized.open("wb") as f:
            f.write(struct.pack("<Q", oversized_len) + b"{")
            f.truncate(8 + oversized_len)
        try:
            modelfmt.rewrite_safetensors(oversized, Path(tmp) / "oversized-out.safetensors")
        except ValueError as exc:
            assert "头部长度异常" in str(exc), exc
        else:
            raise AssertionError("oversized safetensors edit was accepted")
    print("MODEL CONTAINERS: PASS")


if __name__ == "__main__":
    main()
