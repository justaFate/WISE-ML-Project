"""Trình giám sát không dây thời gian thực (tương thích ngược và gọi tới WIDS-CLI live engine)."""

import argparse
from pathlib import Path
import sys

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from shared.predictor import SUPPORTED_MODELS
from tools.wids_cli import main as wids_main


def main():
    parser = argparse.ArgumentParser(description="Real-time Wireless Attack Detector & Source Tracer")
    parser.add_argument("-i", "--iface", default="wlan0mon", help="Tên card Wi-Fi ở chế độ Monitor Mode (mặc định: wlan0mon)")
    parser.add_argument("-m", "--model", default="ensemble", choices=SUPPORTED_MODELS, help="Mô hình dự đoán")
    parser.add_argument("-b", "--batch-size", type=int, default=25, help="Số gói tin xử lý mỗi lô")
    parser.add_argument("-t", "--threshold", type=float, default=0.55, help="Ngưỡng độ tin cậy báo động (0.0 - 1.0)")
    parser.add_argument("-c", "--channel", type=int, help="Khóa kênh thu sóng (ví dụ: 6, 36)")
    parser.add_argument("--auto-airmon", action="store_true", help="Tự động bật Monitor Mode bằng airmon-ng")
    parser.add_argument("-o", "--output", help="Xuất danh sách sự cố ra JSON")
    args = parser.parse_args()

    cli_args = [
        "live",
        "-i", args.iface,
        "-m", args.model,
        "-b", str(args.batch_size),
        "-t", str(args.threshold),
    ]
    if args.channel:
        cli_args.extend(["-c", str(args.channel)])
    if args.auto_airmon:
        cli_args.append("--auto-airmon")
    if args.output:
        cli_args.extend(["-o", args.output])
    sys.exit(wids_main(cli_args))


if __name__ == "__main__":
    main()
