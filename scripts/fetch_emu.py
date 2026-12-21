"""命令行入口：安装 gdb-multiarch 到 vendor/gdb/multiarch（scripts/fetch-emu.ps1 会调用这个脚本）。

用法（在 TakeApart 根目录）：
    vendor\\python\\python.exe scripts\\fetch_emu.py
    vendor\\python\\python.exe scripts\\fetch_emu.py --status
    vendor\\python\\python.exe scripts\\fetch_emu.py --force
"""

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from takeapart.emu_install import main  # noqa: E402

if __name__ == "__main__":
    sys.exit(main())
