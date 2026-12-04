"""Tổng hợp bảng biểu và biểu đồ so sánh các mô hình Học máy."""

from pathlib import Path
import sys

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from tools.wids_cli import main as wids_main

if __name__ == "__main__":
    sys.exit(wids_main(["benchmark"]))
