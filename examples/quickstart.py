"""快速开始：在示例目录上运行 keycheck where（仅本地扫描，不联网）。"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from keycheck import cmd_where

if __name__ == "__main__":
    raise SystemExit(cmd_where(str(Path(__file__).resolve().parent)))
