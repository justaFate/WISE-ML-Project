"""Quét kiểm thử tệp CSV / PCAP kèm truy vết nguồn gốc tấn công (tương thích ngược với WIDS-CLI detect)."""

import argparse
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from shared.predictor import SUPPORTED_MODELS
from tools.wids_cli import main as wids_main


def main():
    parser = argparse.ArgumentParser(description="Sequential / Incident Replay & Attribution Test")
    parser.add_argument("-f", "--file", default="shared/test_sample.csv", help="Tệp CSV hoặc PCAP/CAP cần quét")
    parser.add_argument("-m", "--model", default="ensemble", choices=SUPPORTED_MODELS, help="Mô hình dự đoán")
    parser.add_argument("-t", "--threshold", type=float, default=0.55, help="Ngưỡng độ tin cậy tối thiểu")
    parser.add_argument("-g", "--gap-seconds", type=float, default=2.0, help="Khoảng gom cụm sự cố (giây)")
    parser.add_argument("-o", "--output", help="Tệp JSON xuất kết quả")
    args = parser.parse_args()

    cli_args = [
        "detect",
        args.file,
        "-m", args.model,
        "-t", str(args.threshold),
        "-g", str(args.gap_seconds),
    ]
    if args.output:
        cli_args.extend(["-o", args.output])
    sys.exit(wids_main(cli_args))


if __name__ == "__main__":
    main()
