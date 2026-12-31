"""One bounded, short-lived reader for KiCad and PDF imports."""
import json
import os
from pathlib import Path
import subprocess
import sys
import threading

_slot = threading.BoundedSemaphore(1)
MAX_BOARD = 128 << 20
MAX_FILE = 64 << 20
MAX_RESULT = 32 << 20


def load(path):
    from . import lifecycle

    if not _slot.acquire(blocking=False):
        raise RuntimeError("已有硬件文件正在解析，请稍后再试")
    try:
        exe = Path(sys.executable)
        if exe.name.lower() == "pythonw.exe":
            exe = exe.with_name("python.exe")
        cmd = [str(exe), "-I", "-B", __file__, str(path.absolute())]
        timeout = 135 if path.suffix.lower() == ".pdf" else 35
        with subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL,
                              creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
                              start_new_session=(os.name != "nt")) as proc:
            lifecycle.track(proc)
            try:
                data, _ = proc.communicate(timeout=timeout)
            except subprocess.TimeoutExpired:
                raise RuntimeError("硬件文件解析超时（%d 秒）" % timeout) from None
            finally:
                if proc.poll() is None:
                    lifecycle.kill_tree(proc, timeout=2.0, wait=1.0)
                else:
                    proc.wait()
                lifecycle.untrack(proc)
        if proc.returncode or not data:
            raise RuntimeError("解析进程异常退出或超出内存限制")
        result = json.loads(data)
        if "error" in result:
            raise RuntimeError(result["error"])
        return result["model"], result["svg"]
    finally:
        _slot.release()


def _read(path):
    from takeapart import lifecycle
    limit = 512 << 20
    if os.name == "nt":
        if not lifecycle.install_job_object(process_memory_limit=limit):
            raise RuntimeError("无法为硬件解析进程设置内存限制")
    else:
        import resource
        resource.setrlimit(resource.RLIMIT_AS, (limit, limit))

    board = path.suffix.lower() == ".kicad_pcb"
    with path.open("rb") as stream:
        if board and os.fstat(stream.fileno()).st_size > MAX_FILE:
            from takeapart.kicad import large_board
            model, svg = large_board(stream, MAX_BOARD)
            raw = None
        else:
            raw = stream.read(MAX_FILE + 1)
    if raw is None:
        pass
    elif len(raw) > MAX_FILE:
        raise ValueError("KiCad / PDF 文件超过 64 MiB")
    elif path.suffix.lower() == ".pdf":
        from takeapart.pdf_pins import extract
        model, svg = extract(raw)
    else:
        from takeapart.kicad import parse
        model, svg = parse(raw, path)
    payload = json.dumps(dict(model=model, svg=svg), ensure_ascii=False,
                         separators=(",", ":"), allow_nan=False).encode()
    if len(payload) > MAX_RESULT:
        raise ValueError("硬件图纸过大，解析结果超过 32 MiB")
    return payload


if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
    try:
        output = _read(Path(sys.argv[1]))
    except MemoryError:
        output = b'{"error":"512 MiB memory limit exceeded"}'
    except Exception as exc:
        output = json.dumps({"error": "解析失败：" + (str(exc) or type(exc).__name__)[:250]}).encode()
    sys.stdout.buffer.write(output)
