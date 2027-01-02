"""Offline server integration checks for resumable sessions and extensions."""

from pathlib import Path
import os
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))


def main():
    with tempfile.TemporaryDirectory(prefix="takeapart_server_smoke_") as td:
        os.environ["TAKEAPART_TEST"] = "1"
        os.environ["TAKEAPART_DATA_DIR"] = str(Path(td) / "data")
        from takeapart import pipeline
        from takeapart import server

        unified = server.tasks()
        assert isinstance(unified.get("tasks"), list)
        assert any(item.get("kind") == "static" for item in unified["tasks"])

        source = Path(td) / "firmware.bin"
        source.write_bytes(b"TAKEAPART-RESUME" * 64)
        reg_table = Path(td) / "regs.json"
        reg_table.write_text('{"registers":[]}', encoding="utf-8")
        identity = pipeline._source_identity(str(source))
        assert identity.get("digest")
        doc = {
            "session_id": "0123456789abcdef",
            "request": {
                "firmware": str(source),
                "reg_table": str(reg_table),
                "address_space": {"load_base": "0x08000000", "verification_status": "analyst_verified"},
                "models": [],
            },
            "inputs": [{"path": str(source), **identity}],
        }
        request, changed = server._pipeline_resume_request(doc)
        assert request.firmware == str(source.resolve())
        assert request.reg_table == str(reg_table.resolve())
        assert request.address_space == {"load_base": "0x08000000", "verification_status": "analyst_verified"}
        assert changed == []

        sampled_doc = {
            **doc,
            "inputs": [{"path": str(source), **identity, "complete": False}],
        }
        try:
            server._pipeline_resume_request(sampled_doc)
        except server.HTTPException as exc:
            assert exc.status_code == 409
            assert str(exc.detail.get("sampled_inputs", [""])[0]).endswith("firmware.bin")
            assert not exc.detail["changed_inputs"] and "抽样" in exc.detail["message"]
            assert "已变化" not in exc.detail["message"]
        else:
            raise AssertionError("sampled identity was resumed without explicit approval")
        request, changed = server._pipeline_resume_request(
            sampled_doc, allow_changed_inputs=True)
        assert request.firmware == str(source.resolve())
        assert changed == []

        source.write_bytes(b"changed")
        try:
            server._pipeline_resume_request(doc)
        except server.HTTPException as exc:
            assert exc.status_code == 409
        else:
            raise AssertionError("changed input was resumed without explicit approval")
        request, changed = server._pipeline_resume_request(
            doc, allow_changed_inputs=True)
        assert request.firmware == str(source.resolve())
        assert changed == [str(source.resolve())]

        ext_file = Path(server.DATA) / "extension-smoke.bin"
        ext_file.write_bytes(b"extension-data")
        chip_file = Path(server.DATA) / "extension-chip.dts"
        chip_file.write_text("compatible = \\\"rockchip,rk3588\\\";", encoding="utf-8")
        report_file = Path(server.DATA) / "extension-report.json"
        report_file.write_text('{"nodes":[{"evidence_id":"n1"}],"edges":[]}', encoding="utf-8")
        sensitive = ["config.json", "mcp.json", "model_test.json", "ghidra.json", "session.token"]
        for name in sensitive:
            (Path(server.DATA) / name).write_text("{}", encoding="utf-8")
        try:
            listed = server.extensions_list()
            assert any(row["name"] == "file_identity" for row in listed["extensions"])
            result = server.extension_run(
                "file_identity", server.ExtensionRunReq(path=str(ext_file)))
            assert result["evidence"][0]["sha256"]
            assert result["evidence"][0]["complete"] is True
            chip_result = server.extension_run(
                "chip_hint", server.ExtensionRunReq(path=str(chip_file)))
            assert any(item.get("matched_key") == "RK358" for item in chip_result["evidence"])
            probe_result = server.extension_run(
                "probe_recommendation", server.ExtensionRunReq(path=str(chip_file)))
            assert probe_result["evidence"]
            report_result = server.extension_run(
                "report_summary", server.ExtensionRunReq(path=str(report_file)))
            assert report_result["evidence"][0]["node_count"] == 1
            for name in sensitive:
                try:
                    server.extension_run(
                        "file_identity", server.ExtensionRunReq(path=str(Path(server.DATA) / name)))
                except server.HTTPException as exc:
                    assert exc.status_code == 403
                else:
                    raise AssertionError(f"sensitive path was not blocked: {name}")
            try:
                server.extension_run("file_identity", server.ExtensionRunReq(path="x" * 4097))
            except server.HTTPException as exc:
                assert exc.status_code == 400
            else:
                raise AssertionError("oversized extension path was accepted")
        finally:
            ext_file.unlink(missing_ok=True)
            chip_file.unlink(missing_ok=True)
            report_file.unlink(missing_ok=True)
            for name in sensitive:
                (Path(server.DATA) / name).unlink(missing_ok=True)
    print("SERVER RESUME/EXTENSION SMOKE: PASS")


if __name__ == "__main__":
    main()
