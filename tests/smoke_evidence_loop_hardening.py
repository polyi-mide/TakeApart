"""Regression tests for Chip KB pluggability, read-sensitive debug guard,
pickle execution refusal, one-time bootstrap code exchange, isolated parser
worker, and live evidence-verification / address-space APIs.
"""

from __future__ import annotations

import asyncio
import json
import os
import sys
import tempfile
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from takeapart import chip_kb, chipdb, modelfmt, parse_worker, server, session_auth, svd_dtb


class _MiniAsgiResponse:
    def __init__(self, status_code: int, body: bytes):
        self.status_code = status_code
        self._body = body
        self.text = body.decode("utf-8", "replace")

    def json(self):
        return json.loads(self.text)


class _MiniAsgiClient:
    """Zero-dependency ASGI 3.0 caller exercising FastAPI + all middlewares."""

    def __init__(self, app):
        self.app = app

    def request(self, method: str, url: str, *, json_body=None, headers=None) -> _MiniAsgiResponse:
        parts = urlsplit(url)
        body_bytes = json.dumps(json_body).encode("utf-8") if json_body is not None else b""
        req_headers = [(b"host", b"127.0.0.1:8721")]
        if json_body is not None:
            req_headers.append((b"content-type", b"application/json"))
            req_headers.append((b"content-length", str(len(body_bytes)).encode("ascii")))
        for k, v in (headers or {}).items():
            req_headers.append((k.lower().encode("latin-1"), str(v).encode("latin-1")))
        scope = {
            "type": "http",
            "asgi": {"version": "3.0"},
            "http_version": "1.1",
            "method": method.upper(),
            "scheme": "http",
            "path": parts.path or "/",
            "raw_path": (parts.path or "/").encode("ascii"),
            "query_string": (parts.query or "").encode("ascii"),
            "headers": req_headers,
            "client": ("127.0.0.1", 54321),
            "server": ("127.0.0.1", 8721),
        }
        status_holder = [500]
        chunks = []
        sent_body = [False]

        async def receive():
            if not sent_body[0]:
                sent_body[0] = True
                return {"type": "http.request", "body": body_bytes, "more_body": False}
            return {"type": "http.disconnect"}

        async def send(msg):
            if msg["type"] == "http.response.start":
                status_holder[0] = int(msg["status"])
            elif msg["type"] == "http.response.body":
                chunks.append(msg.get("body") or b"")

        asyncio.run(self.app(scope, receive, send))
        return _MiniAsgiResponse(status_holder[0], b"".join(chunks))

    def get(self, url: str, *, headers=None) -> _MiniAsgiResponse:
        return self.request("GET", url, headers=headers)

    def post(self, url: str, *, json=None, headers=None) -> _MiniAsgiResponse:
        return self.request("POST", url, json_body=json, headers=headers)


def _test_chip_kb_pluggability():
    base_manifest = chip_kb.kb_manifest()
    assert base_manifest["packs_count"] >= 4 and not base_manifest["errors"], base_manifest
    assert chipdb.lookup_mcu("STM32F103C8T6")["family"] == "STM32F1"

    old_env = os.environ.get("TAKEAPART_CHIP_KB_DIRS")
    with tempfile.TemporaryDirectory(prefix="takeapart_kb_ext_") as td:
        ext = Path(td).resolve()
        # Valid community/vendor pack
        (ext / "custom_mcu.json").write_text(json.dumps({
            "schema_version": "1.0",
            "pack_id": "community-acme",
            "pack_version": "0.1.0",
            "vendor": "AcmeSemi",
            "mcu_rules": [{
                "token": "ACME9000", "priority": 250, "family": "ACME9000",
                "vendor": "AcmeSemi", "core": "RISC-V RV32", "arch_label": "RISC-V",
                "proc": "riscv32", "base": "0x20000000", "debug": "JTAG",
            }],
            "mmio_profiles": [{
                "id": "acme9000", "family": "ACME9000", "priority": 250,
                "match_tokens": ["ACME9000"], "default_base": "0x20000000",
                "include_scs": False,
                "regions": [{"name": "PERIPH", "base": "0x60000000", "size": "0x10000", "volatile": True}],
                "registers": [{
                    "addr": "0x60000004", "name": "ACME_RX_FIFO", "peripheral": "ACME_UART",
                    "category": "uart", "desc": "RX FIFO", "read_sensitive": True,
                    "read_action": "fifo_pop", "read_side_effect": "pops byte",
                }],
            }],
        }), encoding="utf-8")
        # Malformed pack must be isolated and reported in errors without crashing built-ins
        (ext / "bad_pack.json").write_text('{"schema_version": "9.9", "pack_id": "bad!"}', encoding="utf-8")
        os.environ["TAKEAPART_CHIP_KB_DIRS"] = str(ext)
        try:
            m = chip_kb.reload_kb()
            assert len(m["errors"]) == 1, m["errors"]
            hit = chipdb.lookup_mcu("ACME9000-EVB")
            assert hit and hit["vendor"] == "AcmeSemi" and hit["kb_pack"] == "community-acme@0.1.0", hit
            rs = svd_dtb.find_read_sensitive_registers(None, 0x60000004, 4, family="ACME9000")
            assert len(rs) == 1 and rs[0]["name"] == "ACME_RX_FIFO", rs
            # Built-ins must remain intact despite the malformed external pack
            assert chipdb.lookup_mcu("RP2040")["base"] == "0x10000000"
        finally:
            if old_env is None:
                os.environ.pop("TAKEAPART_CHIP_KB_DIRS", None)
            else:
                os.environ["TAKEAPART_CHIP_KB_DIRS"] = old_env
            chip_kb.reload_kb()


def _test_isolated_parse_worker():
    with tempfile.TemporaryDirectory(prefix="takeapart_iso_") as td:
        base = Path(td).resolve()
        pkl = base / "benign.pkl"
        pkl.write_bytes(b"\x80\x02}q\x00(X\x01\x00\x00\x00aq\x01K\x01u.")
        svd = base / "mini.svd"
        svd.write_text(
            '<?xml version="1.0"?><device><name>STM32F103</name><peripherals>'
            '<peripheral><name>USART1</name><baseAddress>0x40013800</baseAddress>'
            '<addressBlock><offset>0</offset><size>0x400</size></addressBlock>'
            '<registers><register><name>DR</name><addressOffset>0x04</addressOffset>'
            '<size>32</size><readAction>clear</readAction></register></registers>'
            '</peripheral></peripherals></device>',
            encoding="utf-8",
        )
        m_iso = parse_worker.run_isolated("model_analyze", {"path": str(pkl)})
        assert m_iso["format"] == "pickle", m_iso
        assert any("SafeTensors" in f.get("detail", "") for f in m_iso["findings"]), m_iso["findings"]

        h_iso = parse_worker.run_isolated("hwmap_load", {"path": str(svd)})
        assert h_iso["kind"] == "svd" and h_iso["stats"]["read_sensitive_registers"] >= 1, h_iso

        # Unknown op must be rejected cleanly
        try:
            parse_worker.run_isolated("exec_shell", {"path": str(pkl)})
            raise AssertionError("unsupported op must raise ValueError")
        except ValueError:
            pass


def _test_api_security_and_evidence_endpoints():
    client = _MiniAsgiClient(server.app)
    tok = session_auth.get_token()
    hdrs = {"X-TakeApart-Token": tok}

    # 1. One-time short-TTL bootstrap code exchange
    code = session_auth.issue_bootstrap_code(ttl_seconds=60.0)
    assert client.get(f"/?code={code}").status_code == 200
    assert client.get("/?code=invalid-code-xyz").status_code == 403
    r_ex = client.post("/api/auth/exchange", json={"code": code})
    assert r_ex.status_code == 200 and r_ex.json()["token"] == tok, r_ex.text
    # Replay of same single-use code must be refused
    r_replay = client.post("/api/auth/exchange", json={"code": code})
    assert r_replay.status_code == 403, r_replay.text

    # 2. Chip KB manifest API
    r_kb = client.get("/api/chipkb", headers=hdrs)
    assert r_kb.status_code == 200 and r_kb.json()["packs_count"] >= 4, r_kb.text

    with tempfile.TemporaryDirectory(prefix="takeapart_api_hard_") as td:
        base = Path(td).resolve()
        # 3. Pickle runner hard-refusal
        evil_pkl = base / "payload.pkl"
        evil_pkl.write_bytes(b"\x80\x02cnt\nsystem\n(X\x04\x00\x00\x00echo\x85R.")
        r_run = client.post("/api/model/run", json={"path": str(evil_pkl)}, headers=hdrs)
        assert r_run.status_code == 403, f"expected 403 for pickle run, got {r_run.status_code}: {r_run.text}"
        assert "Pickle" in r_run.text or "SafeTensors" in r_run.text, r_run.text

        # 4. Read-sensitive debug register guard (409 without confirmation)
        svd_path = base / "STM32F103.svd"
        svd_path.write_text(
            '<?xml version="1.0"?><device><name>STM32F103</name><peripherals>'
            '<peripheral><name>USART1</name><baseAddress>0x40013800</baseAddress>'
            '<addressBlock><offset>0</offset><size>0x400</size></addressBlock>'
            '<registers>'
            '<register><name>DR</name><addressOffset>0x04</addressOffset><size>32</size><readAction>modifyExternal</readAction></register>'
            '<register><name>BRR</name><addressOffset>0x08</addressOffset><size>32</size></register>'
            '</registers></peripheral></peripherals></device>',
            encoding="utf-8",
        )
        r_hm = client.post("/api/hwmap/load", json={"path": str(svd_path), "apply_static": False}, headers=hdrs)
        assert r_hm.status_code == 200, r_hm.text

        r_mem = client.post("/api/debug/mem/read", json={"addr": "0x40013804", "len": 4}, headers=hdrs)
        assert r_mem.status_code == 409, f"expected 409 read-sensitive guard, got {r_mem.status_code}: {r_mem.text}"
        body = r_mem.json()
        assert body["error_code"] == "TA_READ_SENSITIVE_REGISTER" and body["requires_confirmation"] is True, body
        assert any(r["name"] == "USART1_DR" for r in body["read_sensitive_registers"]), body

        r_probe = client.get("/api/debug/probe/register?addr=1073821700", headers=hdrs)  # 0x40013804
        assert r_probe.status_code == 409 and r_probe.json()["error_code"] == "TA_READ_SENSITIVE_REGISTER", r_probe.text

        # Non-sensitive register (BRR @ 0x40013808) passes the read-sensitive guard (fails only because GDB isn't active)
        r_safe = client.post("/api/debug/mem/read", json={"addr": "0x40013808", "len": 4}, headers=hdrs)
        assert r_safe.status_code != 409 or r_safe.json().get("error_code") != "TA_READ_SENSITIVE_REGISTER", r_safe.text

        # 5. Live pipeline -> evidence verify -> address-space promotion -> JSON/SQLite export
        import struct
        fw_path = base / "fw.bin"
        vec = struct.pack("<IIII", 0x20005000, 0x08000011, 0x08000011, 0x08000011)
        code_w = struct.pack("<HHHHHH", 0x4802, 0x6841, 0x4770, 0xBF00, 0xBF00, 0xBF00)
        pool = struct.pack("<I", 0x40013800)
        fw_path.write_bytes(vec + code_w + pool)

        r_pipe = client.post("/api/pipeline/run", json={"hwmap": str(svd_path), "firmware": str(fw_path)}, headers=hdrs)
        assert r_pipe.status_code == 200, r_pipe.text
        rep = r_pipe.json()
        assert rep["evidence_graph"]["address_space_policy"]["confidence_cap"] <= 0.65
        node0 = rep["evidence_graph"]["nodes"][0]

        r_ver = client.post(
            "/api/evidence/verify",
            json={"evidence_id": node0["evidence_id"], "verification_status": "analyst_verified", "note": "checked"},
            headers=hdrs,
        )
        assert r_ver.status_code == 200 and r_ver.json()["node"]["verification_status"] == "analyst_verified", r_ver.text

        r_as = client.post(
            "/api/pipeline/address-space",
            json={"load_base": "0x08000000", "verification_status": "analyst_verified"},
            headers=hdrs,
        )
        assert r_as.status_code == 200 and r_as.json()["address_space_policy"]["confidence_cap"] > 0.9, r_as.text

        r_idx = client.get("/api/static/mmio-index", headers=hdrs)
        assert r_idx.status_code == 200 and r_idx.json()["summary"]["accesses_total"] >= 1, r_idx.text

        r_ej = client.post("/api/pipeline/evidence.json", json={}, headers=hdrs)
        assert r_ej.status_code == 200 and r_ej.json()["artifact_kind"] == "takeapart.evidence_graph", r_ej.text

        r_sq = client.post("/api/pipeline/evidence.sqlite", json={"name": "smoke_hard_test.sqlite"}, headers=hdrs)
        assert r_sq.status_code == 200 and r_sq.json()["nodes"] > 0, r_sq.text
        sq_path = Path(r_sq.json()["path"])
        try:
            assert sq_path.is_file()
        finally:
            for suffix in ("", "-wal", "-shm"):
                p = Path(str(sq_path) + suffix)
                if p.exists():
                    try:
                        p.unlink()
                    except OSError:
                        pass

        client.post("/api/hwmap/close", headers=hdrs)


def main():
    _test_chip_kb_pluggability()
    _test_isolated_parse_worker()
    _test_api_security_and_evidence_endpoints()
    print("EVIDENCE LOOP HARDENING SMOKE: PASS")


if __name__ == "__main__":
    main()
