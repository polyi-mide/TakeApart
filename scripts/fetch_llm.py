"""命令行入口：下载并启动本地小模型（scripts/fetch-llm.ps1 会调用这个脚本）。

用法（在 TakeApart 根目录）：
    vendor\\python\\python.exe scripts\\fetch_llm.py --prepare
    vendor\\python\\python.exe scripts\\fetch_llm.py --status
    vendor\\python\\python.exe scripts\\fetch_llm.py --stop
"""

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from takeapart.local_llm import main  # noqa: E402

if __name__ == "__main__":
    sys.exit(main())
