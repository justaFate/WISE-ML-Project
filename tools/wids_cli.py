#!/usr/bin/env python3
"""
WIDS-CLI: Bộ công cụ Phát hiện & Truy vết Nguồn gốc Tấn công Mạng Không dây IEEE 802.11
Hỗ trợ thực tế:
  1. Tệp CSV / Parquet trích xuất đặc trưng chuẩn AWID3
  2. Tệp bắt gói thô .pcap / .pcapng / .cap (Wireshark, tcpdump, airodump-ng -w)
  3. Giám sát trực tiếp qua card Wi-Fi Monitor Mode tích hợp bộ công cụ aircrack-ng (airmon-ng, airodump-ng, aireplay-ng)
"""

import argparse
from collections import Counter
import csv
from datetime import datetime
import json
from pathlib import Path
import sys
import time

import numpy as np
import pandas as pd
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich import box

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from shared.compare import benchmark_on_sample_csv, generate_model_comparison
from shared.config import INDEX_TO_LABEL, LABEL_COLUMN, LABEL_TO_INDEX, LABELS, NORMAL_INDEX
from shared.predictor import SUPPORTED_MODELS, load_predictor
from shared.tracer import (
    build_incidents_from_predictions,
    format_source_summary,
    format_target_summary,
    save_incidents_json,
)
from tools.sniffer import AircrackMonitorManager, WirelessSniffer, extract_pcap_rows

console = Console(width=None if sys.stdout.isatty() else 148)

PCAP_SUFFIXES = {".pcap", ".pcapng", ".cap"}
SEVERITY_COLORS = {
    "CRITICAL": "bold red",
    "HIGH": "bold dark_orange",
    "MEDIUM": "yellow",
}


def _load_tabular_rows(file_path: Path, max_packets: int | None = None) -> list[dict]:
    if file_path.suffix.lower() == ".parquet":
        df = pd.read_parquet(file_path)
        if max_packets and max_packets > 0:
            df = df.head(max_packets)
        return df.astype(object).where(df.notna(), "").to_dict(orient="records")

    rows: list[dict] = []
    # Thử đọc UTF-8 trước, fallback ISO-8859-1 cho các tệp CSV gốc của AWID3
    for enc in ("utf-8", "iso-8859-1"):
        try:
            with file_path.open("r", encoding=enc, newline="") as f:
                reader = csv.DictReader(f)
                for idx, r in enumerate(reader):
                    if max_packets and idx >= max_packets:
                        break
                    rows.append(r)
            return rows
        except UnicodeDecodeError:
            rows.clear()
            continue
    return rows


def _render_incidents_table(incidents: list[dict], title: str) -> None:
    if not incidents:
        console.print(Panel("[bold green]Không phát hiện sự cố tấn công nào vượt ngưỡng cảnh báo.[/bold green]", title=title))
        return

    table = Table(title=title, box=box.ROUNDED, show_lines=True, header_style="bold cyan")
    table.add_column("ID", style="bold", no_wrap=True)
    table.add_column("Thời gian (UTC)", no_wrap=True)
    table.add_column("Loại tấn công", style="bold")
    table.add_column("Mức độ", justify="center")
    table.add_column("Số gói", justify="right")
    table.add_column("Độ tin cậy", justify="right")
    table.add_column("Nguồn tấn công (IP / MAC / Vendor)")
    table.add_column("Mục tiêu (Target)")
    table.add_column("Ngữ cảnh Vô tuyến (BSSID / SSID / Kênh / RSSI)")

    for inc in incidents:
        sev = inc.get("severity", "MEDIUM")
        sev_style = SEVERITY_COLORS.get(sev, "white")
        t_start = inc["time_start"].split("T")[-1].replace("+00:00", "Z")
        dur = inc.get("duration_seconds", 0.0)
        time_cell = f"{t_start}\n(+{dur:.1f}s)" if dur > 0 else t_start

        rf_parts = []
        if inc.get("bssid"):
            bssid_v = f" ({inc['bssid_vendor']})" if inc.get("bssid_vendor") and inc["bssid_vendor"] != "Unknown Vendor" else ""
            rf_parts.append(f"BSSID: {inc['bssid']}{bssid_v}")
        if inc.get("ssid"):
            rf_parts.append(f"SSID: {inc['ssid']}")
        ch_rssi = []
        if inc.get("channel"):
            ch_rssi.append(f"Ch {inc['channel']}")
        if inc.get("signal_strength_dbm_median") is not None:
            prox = f" [{inc['estimated_proximity']}]" if inc.get("estimated_proximity") else ""
            ch_rssi.append(f"{inc['signal_strength_dbm_median']} dBm{prox}")
        if ch_rssi:
            rf_parts.append(" | ".join(ch_rssi))

        table.add_row(
            inc.get("incident_id", "-"),
            time_cell,
            f"[{sev_style}]{inc['attack']}[/{sev_style}]",
            f"[{sev_style}]{sev}[/{sev_style}]",
            f"{inc['frames']:,}",
            f"{inc['confidence'] * 100:.1f}%\n(max {inc['confidence_max'] * 100:.1f}%)",
            format_source_summary(inc),
            format_target_summary(inc),
            "\n".join(rf_parts) if rf_parts else "N/A",
        )

    console.print(table)

    notes = [
        f"• [bold yellow]{inc['incident_id']} ({inc['attack']})[/bold yellow]: {inc['attribution_note']}"
        for inc in incidents
        if inc.get("attribution_note")
    ]
    if notes:
        shown = notes[:8]
        if len(notes) > 8:
            shown.append(f"... và {len(notes) - 8} ghi chú pháp y tương tự trong tệp xuất JSON.")
        console.print(
            Panel(
                "\n".join(shown),
                title="[bold yellow]Phân tích Pháp y & Cảnh báo Mạo danh (Forensic & Impersonation Notes)[/bold yellow]",
                border_style="yellow",
            )
        )


def _evaluate_ground_truth_if_present(raw_rows: list[dict], pred_indices: np.ndarray) -> dict | None:
    if not raw_rows or LABEL_COLUMN not in raw_rows[0]:
        return None
    raw_labels = [str(r.get(LABEL_COLUMN, "")).strip() for r in raw_rows]
    if not any(lbl in LABEL_TO_INDEX for lbl in raw_labels):
        return None

    from sklearn.metrics import accuracy_score, classification_report, f1_score

    y_true = np.array([LABEL_TO_INDEX.get(lbl, NORMAL_INDEX) for lbl in raw_labels], dtype=np.int64)
    acc = float(accuracy_score(y_true, pred_indices))
    macro_f1 = float(f1_score(y_true, pred_indices, average="macro", zero_division=0))
    weighted_f1 = float(f1_score(y_true, pred_indices, average="weighted", zero_division=0))

    present_ids = sorted(set(y_true.tolist()) | set(pred_indices.tolist()))
    present_names = [INDEX_TO_LABEL[i] for i in present_ids]
    rep = classification_report(
        y_true, pred_indices, labels=present_ids, target_names=present_names, output_dict=True, zero_division=0
    )

    eval_table = Table(
        title="Đối chiếu Nhãn thực tế (Ground Truth Evaluation)",
        box=box.SIMPLE_HEAVY,
        header_style="bold green",
    )
    eval_table.add_column("Lớp (Class)")
    eval_table.add_column("Precision", justify="right")
    eval_table.add_column("Recall", justify="right")
    eval_table.add_column("F1-Score", justify="right")
    eval_table.add_column("Số gói (Support)", justify="right")

    for name in present_names:
        row_m = rep[name]
        if int(row_m["support"]) == 0 and row_m["f1-score"] == 0:
            continue
        eval_table.add_row(
            name,
            f"{row_m['precision']:.4f}",
            f"{row_m['recall']:.4f}",
            f"{row_m['f1-score']:.4f}",
            f"{int(row_m['support']):,}",
        )
    console.print(eval_table)
    console.print(
        f"[bold green][✓] Tổng hợp Ground Truth:[/bold green] Accuracy = [bold]{acc * 100:.2f}%[/bold] | "
        f"Macro-F1 = [bold]{macro_f1 * 100:.2f}%[/bold] | Weighted-F1 = [bold]{weighted_f1 * 100:.2f}%[/bold]\n"
    )
    return {
        "accuracy": round(acc, 4),
        "macro_f1": round(macro_f1, 4),
        "weighted_f1": round(weighted_f1, 4),
    }


def _export_incidents_csv(incidents: list[dict], csv_out: Path) -> None:
    csv_out.parent.mkdir(parents=True, exist_ok=True)
    flat_rows = []
    for inc in incidents:
        src = inc.get("source") or {}
        tgt = inc.get("target") or {}
        flat_rows.append({
            "incident_id": inc.get("incident_id"),
            "time_start": inc.get("time_start"),
            "time_end": inc.get("time_end"),
            "duration_seconds": inc.get("duration_seconds"),
            "attack": inc.get("attack"),
            "severity": inc.get("severity"),
            "frames": inc.get("frames"),
            "confidence": inc.get("confidence"),
            "confidence_max": inc.get("confidence_max"),
            "source_field": src.get("column"),
            "source_value": src.get("value"),
            "source_port": src.get("port"),
            "source_mac": src.get("mac"),
            "source_vendor": src.get("vendor"),
            "target_value": tgt.get("value"),
            "target_port": tgt.get("port"),
            "bssid": inc.get("bssid"),
            "ssid": inc.get("ssid"),
            "channel": inc.get("channel"),
            "signal_dbm_median": inc.get("signal_strength_dbm_median"),
            "estimated_proximity": inc.get("estimated_proximity"),
            "impersonation": inc.get("impersonation"),
            "attribution_note": inc.get("attribution_note"),
        })
    pd.DataFrame(flat_rows).to_csv(csv_out, index=False)


def cmd_detect(args: argparse.Namespace) -> int:
    input_path = Path(args.input)
    if not input_path.is_file():
        console.print(f"[bold red][LỖI] Không tìm thấy tệp đầu vào: {input_path}[/bold red]")
        return 1

    is_pcap = input_path.suffix.lower() in PCAP_SUFFIXES
    predictor = load_predictor(args.model, root_dir=PROJECT_ROOT)

    console.print(
        Panel.fit(
            f"[bold cyan]WIDS-CLI — PHÂN TÍCH & TRUY VẾT TẤN CÔNG MẠNG KHÔNG DÂY[/bold cyan]\n"
            f"• Nguồn dữ liệu : [bold]{input_path}[/bold] ({'PCAP/CAP thô (tshark)' if is_pcap else 'Bảng đặc trưng CSV/Parquet'})\n"
            f"• Mô hình ML    : [bold]{args.model.upper()}[/bold] | Ngưỡng tin cậy: [bold]{args.threshold:.2f}[/bold] | Cửa sổ gom cụm: [bold]{args.gap_seconds}s[/bold]",
            border_style="cyan",
        )
    )

    t_load = time.perf_counter()
    if is_pcap:
        raw_rows = extract_pcap_rows(
            input_path,
            predictor.feature_columns,
            airodump_csv=args.airodump_csv,
            display_filter=args.display_filter,
            max_packets=args.max_packets,
        )
    else:
        raw_rows = _load_tabular_rows(input_path, max_packets=args.max_packets)
    load_sec = time.perf_counter() - t_load

    if not raw_rows:
        console.print("[yellow][!] Không có khung tin nào trong tệp đầu vào.[/yellow]")
        return 0

    t_pred = time.perf_counter()
    pred_indices, confidences, _ = predictor.predict_rows(raw_rows, live_or_pcap=is_pcap)
    pred_sec = time.perf_counter() - t_pred

    incidents = build_incidents_from_predictions(
        raw_rows,
        pred_indices,
        confidences,
        minimum_confidence=args.threshold,
        gap_seconds=args.gap_seconds,
    )

    attack_frame_mask = (pred_indices != NORMAL_INDEX) & (confidences >= args.threshold)
    n_attack_frames = int(np.sum(attack_frame_mask))
    n_normal_frames = len(raw_rows) - n_attack_frames
    attack_dist = Counter(INDEX_TO_LABEL[int(c)] for c in pred_indices[attack_frame_mask])

    console.print(
        f"[bold][+] Đã quét {len(raw_rows):,} khung tin[/bold] (nạp: {load_sec:.2f}s, suy luận: {pred_sec * 1000:.1f} ms ~ "
        f"{pred_sec * 1000 / len(raw_rows):.4f} ms/gói)\n"
        f"    ├─ Khung bình thường / dưới ngưỡng : [green]{n_normal_frames:,}[/green]\n"
        f"    ├─ Khung tấn công phát hiện        : [bold red]{n_attack_frames:,}[/bold red] "
        f"({', '.join(f'{k}: {v}' for k, v in attack_dist.most_common()) or '0'})\n"
        f"    └─ Số sự cố (Incidents) sau gom cụm: [bold yellow]{len(incidents)}[/bold yellow]\n"
    )

    eval_metrics = _evaluate_ground_truth_if_present(raw_rows, pred_indices)
    _render_incidents_table(incidents, title=f"Danh sách Sự cố & Truy vết Nguồn gốc ({input_path.name})")

    if args.output:
        payload = {
            "input_file": str(input_path),
            "model": args.model,
            "threshold": args.threshold,
            "gap_seconds": args.gap_seconds,
            "total_frames": len(raw_rows),
            "attack_frames": n_attack_frames,
            "incident_count": len(incidents),
            "ground_truth_metrics": eval_metrics,
            "incidents": incidents,
        }
        out_path = Path(args.output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
        console.print(f"[bold cyan][✓] Đã xuất báo cáo JSON chi tiết tại:[/bold cyan] {out_path}")

    if args.export_csv and incidents:
        csv_path = Path(args.export_csv)
        _export_incidents_csv(incidents, csv_path)
        console.print(f"[bold cyan][✓] Đã xuất bảng sự cố CSV tại:[/bold cyan] {csv_path}")

    return 0


def cmd_live(args: argparse.Namespace) -> int:
    iface = args.iface
    hopper_stop = None

    if args.auto_airmon:
        mode = AircrackMonitorManager.get_interface_mode(iface)
        if mode != "monitor":
            console.print(f"[*] Giao diện [bold]{iface}[/bold] đang ở chế độ '{mode}'. Kích hoạt Monitor Mode qua airmon-ng...")
            iface = AircrackMonitorManager.start_monitor_mode(
                iface, channel=args.channel, kill_conflicting=args.kill_conflicting
            )
            console.print(f"[bold green][✓] Đã chuyển sang giao diện Monitor Mode: {iface}[/bold green]")

    if args.channel:
        if AircrackMonitorManager.set_channel(iface, args.channel):
            console.print(f"[*] Đã khóa card [bold]{iface}[/bold] vào kênh [bold]{args.channel}[/bold].")
        else:
            console.print(f"[yellow][!] Không thể đổi kênh {args.channel} trên {iface} (kiểm tra quyền sudo hoặc chế độ monitor).[/yellow]")
    elif args.hop_channels:
        hopper_stop, _ = AircrackMonitorManager.start_channel_hopper(iface)
        console.print(f"[*] Đã bật chế độ nhảy kênh tự động (Channel Hopping 2.4GHz) trên [bold]{iface}[/bold].")

    predictor = load_predictor(args.model, root_dir=PROJECT_ROOT)
    sniffer = WirelessSniffer(iface, predictor.feature_columns, display_filter=args.display_filter)
    if args.airodump_csv:
        loaded = sniffer.ssid_cache.load_airodump_csv(args.airodump_csv)
        console.print(f"[*] Đã nạp {loaded} ánh xạ BSSID -> SSID từ tệp airodump-ng CSV.")

    log_path = Path(args.log_file)
    log_path.parent.mkdir(parents=True, exist_ok=True)
    all_live_incidents: list[dict] = []

    console.print(
        Panel.fit(
            f"[bold green]ĐANG GIÁM SÁT KHÔNG DÂY THỜI GIAN THỰC (LIVE WIDS)[/bold green]\n"
            f"• Card thu sóng : [bold]{iface}[/bold] ({len(sniffer.valid_fields)} trường tshark)\n"
            f"• Mô hình ML    : [bold]{args.model.upper()}[/bold] | Lô xử lý: {args.batch_size} gói | Ngưỡng: {args.threshold:.2f}\n"
            f"• Nhật ký       : {log_path} | Nhấn [bold]Ctrl + C[/bold] để kết thúc và xuất tổng kết",
            border_style="green",
        )
    )

    batch: list[dict] = []
    total_pkts = 0
    total_incident_cnt = 0

    def _process_batch(pkt_batch: list[dict]) -> None:
        nonlocal total_pkts, total_incident_cnt
        preds, confs, _ = predictor.predict_rows(pkt_batch, live_or_pcap=True)
        total_pkts += len(pkt_batch)
        incidents = build_incidents_from_predictions(
            pkt_batch, preds, confs, minimum_confidence=args.threshold, gap_seconds=args.gap_seconds
        )
        now_str = datetime.now().strftime("%H:%M:%S")
        if incidents:
            for inc in incidents:
                total_incident_cnt += 1
                inc["incident_id"] = f"LIVE-{total_incident_cnt:04d}"
                all_live_incidents.append(inc)
                src_txt = format_source_summary(inc)
                tgt_txt = format_target_summary(inc)
                ch_txt = f"Ch {inc['channel']}" if inc.get("channel") else "Ch ?"
                rssi_txt = f"{inc['signal_strength_dbm_median']} dBm" if inc.get("signal_strength_dbm_median") is not None else "RSSI N/A"
                ssid_txt = f"SSID='{inc['ssid']}'" if inc.get("ssid") else f"BSSID={inc.get('bssid') or 'N/A'}"
                line = (
                    f"[{now_str}] [{inc['incident_id']}] [CẢNH BÁO {inc['severity']}] "
                    f"Loại: {inc['attack']} ({inc['frames']} gói, conf={inc['confidence'] * 100:.1f}%) | "
                    f"Nguồn: {src_txt} -> Đích: {tgt_txt} | {ssid_txt} | {ch_txt} | {rssi_txt}"
                )
                console.print(f"[bold red]{line}[/bold red]")
                with log_path.open("a", encoding="utf-8") as lf:
                    lf.write(line + "\n")
        else:
            print(
                f"[{now_str}] Bình thường (Normal) | Đã quét: {total_pkts:,} gói | Sự cố phát hiện: {total_incident_cnt}",
                end="\r",
                flush=True,
            )

    try:
        for pkt in sniffer.stream_packets(duration_sec=args.duration, max_packets=args.max_packets):
            batch.append(pkt)
            if len(batch) >= args.batch_size:
                _process_batch(batch)
                batch.clear()
        if batch:
            _process_batch(batch)
            batch.clear()
    except KeyboardInterrupt:
        console.print("\n[yellow][*] Người dùng dừng giám sát (Ctrl+C).[/yellow]")
    finally:
        if hopper_stop is not None:
            hopper_stop.set()

    console.print(f"\n[bold cyan][*] Tổng kết phiên giám sát:[/bold cyan] Đã quét [bold]{total_pkts:,}[/bold] gói | Phát hiện [bold]{total_incident_cnt}[/bold] sự cố.")
    if all_live_incidents:
        _render_incidents_table(all_live_incidents, title="Tổng hợp Sự cố Phiên Giám sát Trực tiếp")
    if args.output:
        save_incidents_json(all_live_incidents, args.output)
        console.print(f"[bold cyan][✓] Đã lưu danh sách sự cố JSON tại:[/bold cyan] {args.output}")
    return 0


def cmd_airmon(args: argparse.Namespace) -> int:
    if args.start:
        new_iface = AircrackMonitorManager.start_monitor_mode(
            args.start, channel=args.channel, kill_conflicting=args.kill_conflicting
        )
        console.print(f"[bold green][✓] Đã bật Monitor Mode thành công trên giao diện: {new_iface}[/bold green]")
        return 0
    if args.stop:
        AircrackMonitorManager.stop_monitor_mode(args.stop)
        console.print(f"[bold green][✓] Đã tắt Monitor Mode trên giao diện: {args.stop}[/bold green]")
        return 0
    if args.set_channel and args.channel:
        ok = AircrackMonitorManager.set_channel(args.set_channel, args.channel)
        if ok:
            console.print(f"[bold green][✓] Đã khóa giao diện {args.set_channel} vào kênh {args.channel}.[/bold green]")
            return 0
        console.print(f"[bold red][✗] Không thể đặt kênh {args.channel} cho {args.set_channel} (cần sudo và chế độ monitor).[/bold red]")
        return 1

    ifaces = AircrackMonitorManager.list_wireless_interfaces()
    table = Table(title="Trạng thái Giao diện Mạng Không dây (iw / aircrack-ng)", box=box.ROUNDED, header_style="bold cyan")
    table.add_column("Interface", style="bold")
    table.add_column("Chế độ (Mode)")
    table.add_column("Địa chỉ MAC")
    table.add_column("Kênh hiện tại")

    if not ifaces:
        console.print("[yellow][!] Không phát hiện card Wi-Fi nào qua lệnh 'iw dev'.[/yellow]")
    else:
        for info in ifaces:
            m_style = "bold green" if info["type"] == "monitor" else "yellow"
            table.add_row(
                info["interface"],
                f"[{m_style}]{info['type']}[/{m_style}]",
                info["addr"] or "N/A",
                str(info["channel"] or "-"),
            )
        console.print(table)

    console.print(
        Panel(
            "[bold]Quy trình thực nghiệm chuẩn với bộ công cụ Aircrack-ng (trong mạng Lab cô lập - RoE):[/bold]\n"
            "1. Bật Monitor Mode & khóa kênh AP Lab :\n"
            "   [cyan]sudo python tools/wids_cli.py airmon --start wlan0 --channel 6[/cyan]\n"
            "2. (Tùy chọn) Quét xác định BSSID/Kênh hoặc ghi tệp .cap bằng airodump-ng :\n"
            "   [cyan]sudo airodump-ng -c 6 -w lab_capture wlan0mon[/cyan]\n"
            "3. Chạy WIDS-CLI giám sát trực tiếp hoặc đọc tệp .cap vừa thu được :\n"
            "   [cyan]sudo python tools/wids_cli.py live -i wlan0mon -c 6 -m ensemble -o evidence/cli_runs/live_alerts.json[/cyan]\n"
            "   [cyan]python tools/wids_cli.py detect lab_capture-01.cap -m ensemble -o evidence/cli_runs/cap_alerts.json[/cyan]\n"
            "4. Phát gói kiểm thử Deauth có kiểm soát tới thiết bị Lab của bạn từ card thứ hai :\n"
            "   [cyan]sudo aireplay-ng -0 10 -a <LAB_AP_BSSID> -c <LAB_CLIENT_MAC> wlan1mon[/cyan]",
            title="[bold cyan]Hướng dẫn Tích hợp Thực tế Aircrack-ng Suite[/bold cyan]",
            border_style="cyan",
        )
    )
    return 0


def cmd_benchmark(args: argparse.Namespace) -> int:
    out_dir = Path(args.out_dir)
    console.print("[bold cyan][*] Đang tổng hợp kết quả thực nghiệm AWID3 (1,123,085 gói Test) và đối chứng Pipeline...[/bold cyan]")
    tables = generate_model_comparison(root_dir=PROJECT_ROOT, out_dir=out_dir)

    if not tables["summary"].empty:
        console.print("\n[bold]1. Bảng so sánh toàn cục trên tập Test AWID3 (1,123,085 gói):[/bold]")
        console.print(tables["summary"].to_string(index=False))

    if not tables["ablation"].empty:
        console.print("\n[bold]2. Bảng đối chứng Pipeline v1 (chỉ ép số) vs Pipeline v2 (Hex + Categorical + Anti-Leakage):[/bold]")
        console.print(tables["ablation"].to_string(index=False))

    sample_path = Path(args.sample)
    if sample_path.is_file():
        console.print(f"\n[bold cyan][*] Đang chạy benchmark thực tế cả 4 chế độ (gồm Ensemble) trên {sample_path}...[/bold cyan]")
        sample_df = benchmark_on_sample_csv(sample_path, out_dir=out_dir, root_dir=PROJECT_ROOT)
        console.print("\n[bold]3. Kết quả thực nghiệm 4 chế độ mô hình trên tập mẫu cân bằng 14 lớp:[/bold]")
        console.print(sample_df.to_string(index=False))

    console.print(f"\n[bold green][✓] Đã lưu toàn bộ bảng CSV và biểu đồ PNG phục vụ báo cáo tại thư mục:[/bold green] {out_dir}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="wids_cli",
        description="WIDS-CLI: Hệ thống Học máy Phát hiện & Truy vết Nguồn gốc Tấn công Mạng Không dây (CSV / PCAP / Aircrack-ng)",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    # Subcommand: detect (CSV / Parquet / PCAP / CAP)
    p_det = sub.add_parser("detect", help="Phân tích và truy vết nguồn tấn công từ tệp .csv, .parquet, .pcap, .pcapng, .cap")
    p_det.add_argument("input", help="Đường dẫn tới tệp đầu vào (.csv, .parquet, .pcap, .pcapng, .cap)")
    p_det.add_argument("-m", "--model", default="ensemble", choices=SUPPORTED_MODELS, help="Mô hình dự đoán (mặc định: ensemble)")
    p_det.add_argument("-t", "--threshold", type=float, default=0.55, help="Ngưỡng độ tin cậy tối thiểu (0.0 - 1.0)")
    p_det.add_argument("-g", "--gap-seconds", type=float, default=2.0, help="Khoảng cách thời gian (giây) để tách sự cố")
    p_det.add_argument("--airodump-csv", help="Đường dẫn tệp CSV của airodump-ng (tùy chọn) để làm giàu tên mạng SSID")
    p_det.add_argument("-Y", "--display-filter", help="Bộ lọc hiển thị Wireshark khi đọc tệp PCAP/CAP (tùy chọn)")
    p_det.add_argument("-n", "--max-packets", type=int, help="Giới hạn số gói tin tối đa cần đọc")
    p_det.add_argument("-o", "--output", help="Đường dẫn xuất báo cáo sự cố chi tiết dạng JSON")
    p_det.add_argument("--export-csv", help="Đường dẫn xuất danh sách sự cố dạng bảng CSV")
    p_det.set_defaults(func=cmd_detect)

    # Subcommand: live (Monitor Mode + Aircrack-ng)
    p_live = sub.add_parser("live", help="Giám sát và truy vết thời gian thực trên giao diện Wi-Fi Monitor Mode")
    p_live.add_argument("-i", "--iface", default="wlan0mon", help="Tên card Wi-Fi ở chế độ Monitor Mode (mặc định: wlan0mon)")
    p_live.add_argument("-m", "--model", default="ensemble", choices=SUPPORTED_MODELS, help="Mô hình dự đoán (mặc định: ensemble)")
    p_live.add_argument("-b", "--batch-size", type=int, default=25, help="Số gói tin xử lý mỗi lô")
    p_live.add_argument("-t", "--threshold", type=float, default=0.55, help="Ngưỡng độ tin cậy báo động")
    p_live.add_argument("-g", "--gap-seconds", type=float, default=2.0, help="Khoảng gom cụm sự cố (giây)")
    p_live.add_argument("-c", "--channel", type=int, help="Khóa cố định card thu vào kênh chỉ định (ví dụ: 1, 6, 11, 36)")
    p_live.add_argument("--hop-channels", action="store_true", help="Tự động nhảy kênh quét toàn băng tần 2.4GHz")
    p_live.add_argument("--auto-airmon", action="store_true", help="Tự động bật Monitor Mode bằng airmon-ng nếu chưa bật")
    p_live.add_argument("--kill-conflicting", action="store_true", help="Chạy 'airmon-ng check kill' khi dùng --auto-airmon")
    p_live.add_argument("--airodump-csv", help="Nạp bảng BSSID->SSID từ tệp CSV của airodump-ng")
    p_live.add_argument("-Y", "--display-filter", help="Bộ lọc hiển thị tshark (tùy chọn)")
    p_live.add_argument("--duration", type=int, help="Thời gian giám sát tối đa (giây)")
    p_live.add_argument("-n", "--max-packets", type=int, help="Số lượng gói tối đa cần thu thập")
    p_live.add_argument("--log-file", default="alerts.log", help="Tệp ghi nhật ký cảnh báo (mặc định: alerts.log)")
    p_live.add_argument("-o", "--output", help="Xuất tổng hợp sự cố ra tệp JSON khi kết thúc")
    p_live.set_defaults(func=cmd_live)

    # Subcommand: airmon (Aircrack-ng interface helper)
    p_air = sub.add_parser("airmon", help="Kiểm tra trạng thái card Wi-Fi và điều khiển Monitor Mode qua airmon-ng / iw")
    p_air.add_argument("--status", action="store_true", help="Hiển thị danh sách card mạng không dây và hướng dẫn Lab")
    p_air.add_argument("--start", metavar="IFACE", help="Bật Monitor Mode trên card chỉ định qua airmon-ng")
    p_air.add_argument("--stop", metavar="IFACE", help="Tắt Monitor Mode trên card chỉ định qua airmon-ng")
    p_air.add_argument("--set-channel", metavar="IFACE", help="Đặt kênh cho giao diện Monitor Mode")
    p_air.add_argument("-c", "--channel", type=int, help="Số kênh Wi-Fi cần đặt")
    p_air.add_argument("--kill-conflicting", action="store_true", help="Dừng các tiến trình xung đột trước khi bật Monitor Mode")
    p_air.set_defaults(func=cmd_airmon)

    # Subcommand: benchmark (Generate tables & charts for report)
    p_bench = sub.add_parser("benchmark", help="Sinh bảng tổng hợp, đối chứng Pipeline và biểu đồ so sánh các mô hình")
    p_bench.add_argument("--sample", default="shared/test_sample.csv", help="Tệp CSV mẫu dùng để đo kiểm trực tiếp 4 chế độ")
    p_bench.add_argument("--out-dir", default="comparison", help="Thư mục lưu bảng biểu và biểu đồ")
    p_bench.set_defaults(func=cmd_benchmark)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
