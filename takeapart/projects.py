"""设备工程：把同一块板子的板图、固件、解包目录、目标程序与笔记存成一个 JSON。

不引入数据库；一个工程一个文件，便于随包/随盘拷走。路径按用户输入原样保存，
不做存在性校验（换机器后可以手动改），但会限制长度、数量与文件名，避免写入任意路径。
"""

import json
import os
import re
import tempfile
import time
import uuid
from pathlib import Path

MAX_PROJECTS = 300
MAX_NAME = 80
MAX_NOTES = 20000
MAX_LIST = 40
MAX_PATH = 1000
MAX_FILE_BYTES = 2 * 1024 * 1024
_ID_RE = re.compile(r"^[0-9a-f]{12}$")


def _now():
    return time.strftime("%Y-%m-%d %H:%M:%S")


def _text(value, limit):
    return str(value or "").strip()[:limit]


def _paths(value, limit=MAX_LIST):
    if isinstance(value, str):
        value = [value]
    if not isinstance(value, list):
        return []
    out = []
    seen = set()
    for item in value:
        text = _text(item, MAX_PATH)
        if not text:
            continue
        key = os.path.normcase(os.path.normpath(text))
        if key in seen:
            continue
        seen.add(key)
        out.append(text)
        if len(out) >= limit:
            break
    return out


class ProjectStore:
    def __init__(self, root):
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)

    def _file(self, pid):
        if not _ID_RE.match(str(pid or "")):
            raise RuntimeError("工程 ID 无效")
        return self.root / f"{pid}.json"

    def _read(self, pid):
        path = self._file(pid)
        if not path.is_file():
            raise RuntimeError("工程不存在")
        if path.stat().st_size > MAX_FILE_BYTES:
            raise RuntimeError("工程文件过大")
        try:
            doc = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as e:
            raise RuntimeError(f"工程文件损坏：{e}")
        return doc if isinstance(doc, dict) else {}

    def _write(self, pid, doc):
        path = self._file(pid)
        payload = json.dumps(doc, ensure_ascii=False, indent=1).encode("utf-8")
        if len(payload) > MAX_FILE_BYTES:
            raise RuntimeError("工程内容超过安全上限")
        fd, name = tempfile.mkstemp(prefix=path.name + ".", suffix=".tmp", dir=str(self.root))
        tmp = Path(name)
        try:
            with os.fdopen(fd, "wb") as fh:
                fh.write(payload)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp, path)
        except Exception:
            try:
                tmp.unlink()
            except OSError:
                pass
            raise
        return doc

    def list(self):
        items = []
        for p in self.root.glob("*.json"):
            if not _ID_RE.match(p.stem):
                continue
            try:
                doc = json.loads(p.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                continue
            if not isinstance(doc, dict):
                continue
            items.append({
                "id": p.stem,
                "name": doc.get("name") or "未命名工程",
                "board": doc.get("board") or "",
                "hwmap": doc.get("hwmap") or "",
                "firmware": doc.get("firmware") or "",
                "rootfs": doc.get("rootfs") or [],
                "targets": doc.get("targets") or [],
                "models": doc.get("models") or [],
                "updated": doc.get("updated") or "",
                "counts": {
                    "rootfs": len(doc.get("rootfs") or []),
                    "targets": len(doc.get("targets") or []),
                    "models": len(doc.get("models") or []),
                },
            })
        items.sort(key=lambda x: x.get("updated") or "", reverse=True)
        return {"projects": items[:MAX_PROJECTS], "count": len(items)}

    def get(self, pid):
        doc = self._read(pid)
        doc["id"] = pid
        return doc

    def create(self, name=""):
        if len(list(self.root.glob("*.json"))) >= MAX_PROJECTS:
            raise RuntimeError(f"工程数量已达上限 {MAX_PROJECTS}")
        pid = uuid.uuid4().hex[:12]
        now = _now()
        doc = {
            "format": 2, "name": _text(name, MAX_NAME) or "未命名工程",
            "board": "", "hwmap": "", "firmware": "",
            "rootfs": [], "targets": [], "models": [],
            "notes": "", "created": now, "updated": now,
        }
        self._write(pid, doc)
        doc["id"] = pid
        return doc

    def update(self, pid, patch):
        doc = self._read(pid)
        if not isinstance(patch, dict):
            raise RuntimeError("参数格式错误")
        if "name" in patch:
            doc["name"] = _text(patch.get("name"), MAX_NAME) or doc.get("name") or "未命名工程"
        if "board" in patch:
            doc["board"] = _text(patch.get("board"), MAX_PATH)
        if "hwmap" in patch:
            doc["hwmap"] = _text(patch.get("hwmap"), MAX_PATH)
        if "firmware" in patch:
            doc["firmware"] = _text(patch.get("firmware"), MAX_PATH)
        if "rootfs" in patch:
            doc["rootfs"] = _paths(patch.get("rootfs"))
        if "targets" in patch:
            doc["targets"] = _paths(patch.get("targets"))
        if "models" in patch:
            doc["models"] = _paths(patch.get("models"))
        if "notes" in patch:
            doc["notes"] = _text(patch.get("notes"), MAX_NOTES)
        doc["updated"] = _now()
        self._write(pid, doc)
        doc["id"] = pid
        return doc

    def attach(self, pid, kind, path):
        doc = self._read(pid)
        value = _text(path, MAX_PATH)
        if not value:
            raise RuntimeError("路径为空")
        if kind == "board":
            doc["board"] = value
        elif kind == "hwmap":
            doc["hwmap"] = value
        elif kind == "firmware":
            doc["firmware"] = value
        elif kind == "rootfs":
            doc["rootfs"] = _paths([*(doc.get("rootfs") or []), value])
        elif kind == "target":
            doc["targets"] = _paths([*(doc.get("targets") or []), value])
        elif kind == "model":
            doc["models"] = _paths([*(doc.get("models") or []), value])
        elif kind == "notes":
            doc["notes"] = value
        else:
            raise RuntimeError("未知的工程字段")
        doc["updated"] = _now()
        self._write(pid, doc)
        doc["id"] = pid
        return doc

    def delete(self, pid):
        path = self._file(pid)
        if not path.is_file():
            raise RuntimeError("工程不存在")
        path.unlink()
        return {"deleted": True}
