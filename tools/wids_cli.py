#!/usr/bin/env python3
"""Unified CLI for IEEE 802.11 Wireless Intrusion Detection, Source Attribution, and Model Comparison."""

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
from rich import box
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from shared.compare import benchmark_models_on_sample, generate_model_comparison
from shared.config import (
    ATTACK_PROFILES,
    INDEX_TO_LABEL,
    LABEL_COLUMN,
    LABEL_TO_INDEX,
    NORMAL_INDEX,
)
from shared.predictor import DEFAULT_MODEL, SUPPORTED_MODELS, load_predictor
from shared.tracer import (
    LiveIncidentMerger,
    build_incidents_from_predictions,
    format_source_summary,
    format_target_summary,
    save_incidents_json,
)
from shared.wireless_context import WirelessContextInspector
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
        shown = notes[:10]
        if len(notes) > 10:
            shown.append(f"... và {len(notes) - 10} ghi chú tương tự trong tệp xuất JSON.")
        console.print(
            Panel(
                "\n".join(shown),
                title="[bold yellow]Phân tích Ngữ cảnh & Cảnh báo Mạo danh[/bold yellow]",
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


def _compare_three_models_on_rows(
    raw_rows: list[dict],
    is_pcap: bool,
    threshold: float,
    gap_seconds: float,
    min_frames: int = 1,
    use_context: bool = False,
    trusted_aps: list[str] | None = None,
) -> list[dict]:
    from sklearn.metrics import accuracy_score, f1_score

    has_gt = bool(raw_rows and LABEL_COLUMN in raw_rows[0] and any(
        str(r.get(LABEL_COLUMN, "")).strip() in LABEL_TO_INDEX for r in raw_rows
    ))
    y_true = (
        np.array([LABEL_TO_INDEX.get(str(r.get(LABEL_COLUMN, "")).strip(), NORMAL_INDEX) for r in raw_rows])
        if has_gt else None
    )

    comp_table = Table(
        title="So sánh Trực tiếp 3 Mô hình trên Tập Đầu vào Hiện tại",
        box=box.ROUNDED,
        header_style="bold magenta",
    )
    comp_table.add_column("Mô hình", style="bold")
    comp_table.add_column("Khung tấn công", justify="right")
    comp_table.add_column("Số sự cố", justify="right")
    comp_table.add_column("Độ tin cậy TB", justify="right")
    comp_table.add_column("Độ trễ (ms/gói)", justify="right")
    if has_gt:
        comp_table.add_column("Accuracy", justify="right")
        comp_table.add_column("Macro-F1", justify="right")

    comparison_records = []
    for m_name in SUPPORTED_MODELS:
        pred_engine = load_predictor(m_name, root_dir=PROJECT_ROOT)
        ctx_insp = WirelessContextInspector(trusted_aps=trusted_aps) if use_context else None
        t0 = time.perf_counter()
        p_idx, p_conf, p_notes = pred_engine.predict_rows(raw_rows, live_or_pcap=is_pcap, context_inspector=ctx_insp)
        lat = (time.perf_counter() - t0) * 1000.0 / max(len(raw_rows), 1)
        incs = build_incidents_from_predictions(
            raw_rows,
            p_idx,
            p_conf,
            minimum_confidence=threshold,
            gap_seconds=gap_seconds,
            min_frames=min_frames,
            context_notes=p_notes,
        )
        atk_mask = (p_idx != NORMAL_INDEX) & (p_conf >= threshold)
        atk_cnt = int(np.sum(atk_mask))
        mean_c = float(np.mean(p_conf[atk_mask])) if atk_cnt > 0 else float(np.mean(p_conf))
        rec = {
            "model": m_name,
            "attack_frames": atk_cnt,
            "incidents": len(incs),
            "mean_confidence": round(mean_c, 4),
            "latency_ms_per_packet": round(lat, 4),
        }
        row_cells = [
            f"{m_name.upper()} {'(Default)' if m_name == DEFAULT_MODEL else ''}".strip(),
            f"{atk_cnt:,}",
            f"{len(incs)}",
            f"{mean_c * 100:.1f}%",
            f"{lat:.4f}",
        ]
        if has_gt and y_true is not None:
            acc = float(accuracy_score(y_true, p_idx))
            mf1 = float(f1_score(y_true, p_idx, average="macro", zero_division=0))
            rec["accuracy"] = round(acc, 4)
            rec["macro_f1"] = round(mf1, 4)
            row_cells.extend([f"{acc * 100:.2f}%", f"{mf1 * 100:.2f}%"])
        comp_table.add_row(*row_cells)
        comparison_records.append(rec)

    console.print(comp_table)
    return comparison_records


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
    inspector = WirelessContextInspector(trusted_aps=args.trusted_ap) if (is_pcap and not args.no_context) else None

    console.print(
        Panel.fit(
            f"[bold cyan]WIDS-CLI — PHÂN TÍCH & TRUY VẾT TẤN CÔNG MẠNG KHÔNG DÂY[/bold cyan]\n"
            f"• Nguồn dữ liệu : [bold]{input_path}[/bold] ({'PCAP/CAP (tshark)' if is_pcap else 'CSV/Parquet'})\n"
            f"• Mô hình chính : [bold]{args.model.upper()}[/bold] | Ngưỡng tin cậy: [bold]{args.threshold:.2f}[/bold] | Cửa sổ gom cụm: [bold]{args.gap_seconds}s[/bold]",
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
            wpa_keys=args.wpa_key,
        )
    else:
        raw_rows = _load_tabular_rows(input_path, max_packets=args.max_packets)
    load_sec = time.perf_counter() - t_load

    if not raw_rows:
        console.print("[yellow][!] Không có khung tin nào trong tệp đầu vào.[/yellow]")
        return 0

    effective_min_frames = args.min_frames if args.min_frames is not None else (2 if len(raw_rows) >= 100 else 1)
    model_comparison = None
    if args.compare_models:
        model_comparison = _compare_three_models_on_rows(
            raw_rows,
            is_pcap,
            args.threshold,
            args.gap_seconds,
            min_frames=effective_min_frames,
            use_context=(is_pcap and not args.no_context),
            trusted_aps=args.trusted_ap,
        )

    t_pred = time.perf_counter()
    pred_indices, confidences, context_notes = predictor.predict_rows(
        raw_rows, live_or_pcap=is_pcap, context_inspector=inspector
    )
    pred_sec = time.perf_counter() - t_pred

    incidents = build_incidents_from_predictions(
        raw_rows,
        pred_indices,
        confidences,
        minimum_confidence=args.threshold,
        gap_seconds=args.gap_seconds,
        min_frames=effective_min_frames,
        context_notes=context_notes,
    )

    if args.only_attack:
        allowed = {a.strip().lower() for a in args.only_attack.split(",") if a.strip()}
        incidents = [inc for inc in incidents if inc["attack"].lower() in allowed]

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
    _render_incidents_table(incidents, title=f"Danh sách Sự cố & Truy vết Nguồn gốc ({input_path.name} — {args.model.upper()})")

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
            "three_model_comparison": model_comparison,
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
            console.print(f"[*] Đã khóa giao diện [bold]{iface}[/bold] vào kênh [bold]{args.channel}[/bold].")
        else:
            console.print(f"[yellow][!] Không thể đổi kênh {args.channel} trên {iface} (kiểm tra sudo hoặc chế độ monitor).[/yellow]")
    elif args.hop_channels:
        hopper_stop, _ = AircrackMonitorManager.start_channel_hopper(iface)
        console.print(f"[*] Đã bật nhảy kênh tự động (2.4GHz) trên [bold]{iface}[/bold].")

    predictor = load_predictor(args.model, root_dir=PROJECT_ROOT)
    inspector = WirelessContextInspector(trusted_aps=args.trusted_ap) if not args.no_context else None
    sniffer = WirelessSniffer(
        iface,
        predictor.feature_columns,
        display_filter=args.display_filter,
        wpa_keys=args.wpa_key,
    )
    if args.airodump_csv:
        loaded = sniffer.ssid_cache.load_airodump_csv(args.airodump_csv)
        console.print(f"[*] Đã nạp {loaded} ánh xạ BSSID -> SSID từ tệp airodump-ng CSV.")

    log_path = Path(args.log_file)
    log_path.parent.mkdir(parents=True, exist_ok=True)
    merger = LiveIncidentMerger(
        gap_seconds=args.gap_seconds,
        cooldown_seconds=args.alert_cooldown,
        min_frames=args.min_frames if args.min_frames is not None else 2,
    )

    console.print(
        Panel.fit(
            f"[bold green]ĐANG GIÁM SÁT MẠNG KHÔNG DÂY THỜI GIAN THỰC (LIVE WIDS)[/bold green]\n"
            f"• Giao diện thu : [bold]{iface}[/bold] ({len(sniffer.valid_fields)} trường tshark"
            + (", bật giải mã WPA2" if args.wpa_key else "") + ")\n"
            f"• Mô hình ML    : [bold]{args.model.upper()}[/bold] | Lô xử lý: {args.batch_size} gói | Ngưỡng: {args.threshold:.2f} | Cooldown: {args.alert_cooldown}s\n"
            f"• Nhật ký       : {log_path} | Nhấn [bold]Ctrl + C[/bold] để dừng",
            border_style="green",
        )
    )

    batch: list[dict] = []
    total_pkts = 0

    def _process_batch(pkt_batch: list[dict]) -> None:
        nonlocal total_pkts
        preds, confs, c_notes = predictor.predict_rows(
            pkt_batch,
            live_or_pcap=True,
            context_inspector=inspector,
            reset_stream=False,
        )
        total_pkts += len(pkt_batch)
        events = merger.ingest_batch(
            pkt_batch,
            preds,
            confs,
            minimum_confidence=args.threshold,
            context_notes=c_notes,
        )
        now_str = datetime.now().strftime("%H:%M:%S")
        if events:
            for status_tag, inc in events:
                src_txt = format_source_summary(inc)
                tgt_txt = format_target_summary(inc)
                ch_txt = f"Ch {inc['channel']}" if inc.get("channel") else "Ch ?"
                rssi_txt = f"{inc['signal_strength_dbm_median']} dBm" if inc.get("signal_strength_dbm_median") is not None else "RSSI N/A"
                ssid_txt = f"SSID='{inc['ssid']}'" if inc.get("ssid") else f"BSSID={inc.get('bssid') or 'N/A'}"
                line = (
                    f"[{now_str}] [{inc['incident_id']}] [{status_tag} - {inc['severity']}] "
                    f"Loại: {inc['attack']} (tích lũy {inc['frames']} gói, conf={inc['confidence'] * 100:.1f}%) | "
                    f"Nguồn: {src_txt} -> Đích: {tgt_txt} | {ssid_txt} | {ch_txt} | {rssi_txt}"
                )
                console.print(f"[bold red]{line}[/bold red]")
                with log_path.open("a", encoding="utf-8") as lf:
                    lf.write(line + "\n")
        else:
            active_cnt = len(merger.finalize_incidents())
            print(
                f"[{now_str}] Giám sát bình thường | Đã quét: {total_pkts:,} gói | Phiên sự cố ghi nhận: {active_cnt}",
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
        console.print("\n[yellow][*] Đã dừng giám sát trực tiếp.[/yellow]")
    finally:
        if hopper_stop is not None:
            hopper_stop.set()

    all_live_incidents = merger.finalize_incidents()
    console.print(
        f"\n[bold cyan][*] Tổng kết phiên giám sát:[/bold cyan] Đã quét [bold]{total_pkts:,}[/bold] gói | "
        f"Ghi nhận [bold]{len(all_live_incidents)}[/bold] phiên sự cố."
    )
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
        console.print(f"[bold green][✓] Đã bật Monitor Mode trên giao diện: {new_iface}[/bold green]")
        return 0
    if args.stop:
        AircrackMonitorManager.stop_monitor_mode(args.stop)
        console.print(f"[bold green][✓] Đã tắt Monitor Mode trên giao diện: {args.stop}[/bold green]")
        return 0
    if args.set_channel and args.channel:
        if AircrackMonitorManager.set_channel(args.set_channel, args.channel):
            console.print(f"[bold green][✓] Đã khóa giao diện {args.set_channel} vào kênh {args.channel}.[/bold green]")
            return 0
        console.print(f"[bold red][✗] Không thể đặt kênh {args.channel} cho {args.set_channel}.[/bold red]")
        return 1

    ifaces = AircrackMonitorManager.list_wireless_interfaces()
    table = Table(title="Danh sách Giao diện Mạng Khả dụng (Monitor / Managed / LAN)", box=box.ROUNDED, header_style="bold cyan")
    table.add_column("Interface", style="bold")
    table.add_column("Chế độ (Mode)")
    table.add_column("Địa chỉ MAC")
    table.add_column("Kênh")
    table.add_column("Driver / Chipset")

    if not ifaces:
        console.print("[yellow][!] Không tìm thấy giao diện mạng khả dụng.[/yellow]")
    else:
        for info in ifaces:
            m_style = "bold green" if info["type"] == "monitor" else ("cyan" if "ethernet" in info["type"] else "yellow")
            chip = info.get("chipset") or info.get("driver") or "-"
            if info.get("is_ar9271"):
                chip = f"[bold green]{chip}[/bold green]"
            table.add_row(
                info["interface"],
                f"[{m_style}]{info['type']}[/{m_style}]",
                info["addr"] or "N/A",
                str(info["channel"] or "-"),
                chip,
            )
        console.print(table)

    console.print(
        Panel(
            "[bold]Các kịch bản vận hành thực tế:[/bold]\n"
            "• Bắt tấn công L2 (Deauth, Disas, (Re)Assoc, RogueAP, Evil_Twin, Krack) qua Monitor Mode:\n"
            "  [cyan]sudo wids airmon --start wlan0 -c 6[/cyan]\n"
            "  [cyan]sudo wids live -i wlan0mon -c 6 --trusted-ap 0c:9d:92:54:fe:34=Corp-WPA2-Lab[/cyan]\n"
            "• Giải mã trực tiếp lưu lượng WPA2 để bắt cả tấn công L3–L7 (SSH, Botnet, Malware, SQLi, SSDP, Website_spoofing):\n"
            "  [cyan]sudo wids live -i wlan0mon -c 6 --wpa-key 'MatKhauWiFi:Corp-WPA2-Lab'[/cyan]\n"
            "• Quét tệp .cap xuất từ airodump-ng kèm đối sánh cả 3 mô hình:\n"
            "  [cyan]wids detect capture-01.cap --compare-models -o alerts.json[/cyan]",
            title="[bold cyan]Hướng dẫn Vận hành Nhanh[/bold cyan]",
            border_style="cyan",
        )
    )
    return 0


def cmd_attacks(_args: argparse.Namespace) -> int:
    table = Table(
        title="Danh mục 13 Loại Tấn công trong AWID3 & Cơ chế Thu thập / Truy vết",
        box=box.ROUNDED,
        show_lines=True,
        header_style="bold cyan",
    )
    table.add_column("#", justify="right", style="bold")
    table.add_column("Nhãn tấn công", style="bold yellow")
    table.add_column("Tầng giao thức")
    table.add_column("Chế độ thu thập thực tế")
    table.add_column("Dấu hiệu / Cơ chế")
    table.add_column("Trường định danh nguồn chính")

    for idx, (name, info) in enumerate(ATTACK_PROFILES.items(), start=1):
        table.add_row(
            str(idx),
            name,
            info["layer"],
            info["capture_mode"],
            info["mechanism"],
            info["primary_source"],
        )
    console.print(table)
    return 0


def cmd_benchmark(args: argparse.Namespace) -> int:
    out_dir = Path(args.out_dir)
    console.print("[bold cyan][*] Đang tổng hợp kết quả đánh giá 3 mô hình (LightGBM, Random Forest, MLP)...[/bold cyan]")
    tables = generate_model_comparison(root_dir=PROJECT_ROOT, out_dir=out_dir)

    if not tables["summary"].empty:
        console.print("\n[bold]1. Bảng hiệu năng trên tập Test AWID3 (1,123,085 khung tin):[/bold]")
        console.print(tables["summary"].to_string(index=False))

    if not tables["ablation"].empty:
        console.print("\n[bold]2. Bảng đối chứng giải mã đặc trưng (Numeric-only vs Typed Hex/Categorical):[/bold]")
        console.print(tables["ablation"].to_string(index=False))

    if not tables.get("flow_ablation", tables["ablation"]).empty and "flow_ablation" in tables and not tables["flow_ablation"].empty:
        console.print("\n[bold]3. Bảng đối chứng Thế hệ 1 (Frame-only) vs Thế hệ 2 (Causal Flow-Window):[/bold]")
        console.print(tables["flow_ablation"].to_string(index=False))

    sample_path = Path(args.sample)
    if sample_path.is_file():
        sample_df, drift_df = benchmark_models_on_sample(sample_path, out_dir=out_dir, root_dir=PROJECT_ROOT)
        n_samp = int(sample_df["samples"].iloc[0]) if not sample_df.empty else 0
        console.print(f"\n[bold]4. Thực nghiệm trên tập mẫu cân bằng 14 lớp ({n_samp:,} khung tin):[/bold]")
        console.print(sample_df.to_string(index=False))
        console.print("\n[bold]5. Độ bền vững khi khử đồng hồ phiên đo (Khả năng tổng quát hóa sang PCAP / Live):[/bold]")
        console.print(drift_df.to_string(index=False))

    console.print(f"\n[bold green][✓] Đã xuất toàn bộ bảng CSV và biểu đồ PNG tại:[/bold green] {out_dir}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="wids",
        description="WIDS-CLI: Hệ thống Học máy Phát hiện & Truy vết Nguồn gốc Tấn công Mạng Không dây (AWID3)",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_det = sub.add_parser("detect", help="Phân tích và truy vết nguồn tấn công từ tệp .csv, .parquet, .pcap, .pcapng, .cap")
    p_det.add_argument("input", help="Đường dẫn tệp đầu vào (.csv, .parquet, .pcap, .pcapng, .cap)")
    p_det.add_argument(
        "-m", "--model",
        default=DEFAULT_MODEL,
        choices=SUPPORTED_MODELS,
        help=f"Mô hình sử dụng (mặc định: {DEFAULT_MODEL})",
    )
    p_det.add_argument("--compare-models", action="store_true", help="Chạy đối sánh trực tiếp cả 3 mô hình (LightGBM, RF, MLP) trên tệp đầu vào")
    p_det.add_argument("-t", "--threshold", type=float, default=0.55, help="Ngưỡng độ tin cậy tối thiểu (0.0 - 1.0)")
    p_det.add_argument("-g", "--gap-seconds", type=float, default=30.0, help="Khoảng thời gian gộp phiên sự cố cùng nguồn/BSSID (mặc định: 30s)")
    p_det.add_argument("--min-frames", type=int, default=None, help="Số khung tối thiểu để tạo sự cố (mặc định: 2 trên luồng lớn)")
    p_det.add_argument("--wpa-key", action="append", metavar="PSK[:SSID]", help="Khóa giải mã WPA/WPA2 truyền cho tshark khi đọc PCAP/CAP")
    p_det.add_argument("--trusted-ap", action="append", metavar="BSSID[=SSID]", help="Khai báo AP hợp pháp để phát hiện chính xác RogueAP / Evil_Twin")
    p_det.add_argument("--no-context", action="store_true", help="Tắt lớp kiểm tra ngữ cảnh giao thức có trạng thái trên PCAP")
    p_det.add_argument("--only-attack", help="Chỉ hiển thị các loại tấn công chỉ định (phân tách bằng dấu phẩy)")
    p_det.add_argument("--airodump-csv", help="Tệp CSV của airodump-ng để bổ sung ánh xạ BSSID -> SSID")
    p_det.add_argument("-Y", "--display-filter", help="Bộ lọc hiển thị Wireshark khi đọc PCAP/CAP")
    p_det.add_argument("-n", "--max-packets", type=int, help="Giới hạn số gói tin đọc tối đa")
    p_det.add_argument("-o", "--output", help="Xuất kết quả chi tiết ra tệp JSON")
    p_det.add_argument("--export-csv", help="Xuất danh sách sự cố ra tệp CSV")
    p_det.set_defaults(func=cmd_detect)

    p_live = sub.add_parser("live", help="Giám sát và truy vết thời gian thực trên giao diện mạng (Monitor Mode / Managed LAN)")
    p_live.add_argument("-i", "--iface", default="wlan0mon", help="Tên giao diện mạng thu gói (mặc định: wlan0mon)")
    p_live.add_argument(
        "-m", "--model",
        default=DEFAULT_MODEL,
        choices=SUPPORTED_MODELS,
        help=f"Mô hình sử dụng (mặc định: {DEFAULT_MODEL})",
    )
    p_live.add_argument("-b", "--batch-size", type=int, default=25, help="Số gói tin xử lý mỗi lô")
    p_live.add_argument("-t", "--threshold", type=float, default=0.55, help="Ngưỡng độ tin cậy báo động")
    p_live.add_argument("-g", "--gap-seconds", type=float, default=30.0, help="Cửa sổ duy trì phiên sự cố đang diễn ra (mặc định: 30s)")
    p_live.add_argument("--alert-cooldown", type=float, default=10.0, help="Chu kỳ tối thiểu giữa 2 lần in nhắc lại cùng một sự cố đang diễn ra (giây)")
    p_live.add_argument("--min-frames", type=int, default=2, help="Số khung tối thiểu để kích hoạt cảnh báo sự cố trực tiếp")
    p_live.add_argument("-c", "--channel", type=int, help="Khóa cố định card thu vào kênh chỉ định")
    p_live.add_argument("--hop-channels", action="store_true", help="Tự động nhảy kênh quét băng tần 2.4GHz")
    p_live.add_argument("--auto-airmon", action="store_true", help="Tự động chuyển card sang Monitor Mode bằng airmon-ng")
    p_live.add_argument("--kill-conflicting", action="store_true", help="Chạy 'airmon-ng check kill' khi bật --auto-airmon")
    p_live.add_argument("--wpa-key", action="append", metavar="PSK[:SSID]", help="Khóa giải mã WPA/WPA2 trực tiếp trên luồng bắt gói")
    p_live.add_argument("--trusted-ap", action="append", metavar="BSSID[=SSID]", help="Danh sách AP hợp pháp (phát hiện RogueAP / Evil_Twin)")
    p_live.add_argument("--no-context", action="store_true", help="Tắt lớp kiểm tra ngữ cảnh giao thức có trạng thái")
    p_live.add_argument("--airodump-csv", help="Tệp CSV của airodump-ng bổ sung BSSID -> SSID")
    p_live.add_argument("-Y", "--display-filter", help="Bộ lọc hiển thị tshark")
    p_live.add_argument("--duration", type=int, help="Thời lượng giám sát tối đa (giây)")
    p_live.add_argument("-n", "--max-packets", type=int, help="Số gói thu thập tối đa")
    p_live.add_argument("--log-file", default="logs/alerts.log", help="Tệp ghi nhật ký cảnh báo (mặc định: logs/alerts.log)")
    p_live.add_argument("-o", "--output", help="Xuất tổng hợp sự cố ra tệp JSON khi kết thúc")
    p_live.set_defaults(func=cmd_live)

    p_air = sub.add_parser("airmon", help="Kiểm tra giao diện mạng và điều khiển Monitor Mode qua airmon-ng / iw")
    p_air.add_argument("--status", action="store_true", help="Hiển thị trạng thái các giao diện mạng")
    p_air.add_argument("--start", metavar="IFACE", help="Bật Monitor Mode qua airmon-ng")
    p_air.add_argument("--stop", metavar="IFACE", help="Tắt Monitor Mode qua airmon-ng")
    p_air.add_argument("--set-channel", metavar="IFACE", help="Đặt kênh thu sóng cho giao diện Monitor Mode")
    p_air.add_argument("-c", "--channel", type=int, help="Kênh Wi-Fi cần đặt")
    p_air.add_argument("--kill-conflicting", action="store_true", help="Dừng tiến trình xung đột trước khi bật Monitor Mode")
    p_air.set_defaults(func=cmd_airmon)

    p_atk = sub.add_parser("attacks", help="Hiển thị danh mục 13 loại tấn công AWID3, cơ chế bắt gói và trường truy vết")
    p_atk.set_defaults(func=cmd_attacks)

    p_bench = sub.add_parser("benchmark", help="Đối sánh định lượng cả 3 mô hình (LightGBM, RF, MLP) và xuất bảng/biểu đồ")
    p_bench.add_argument("--sample", default="shared/test_sample.csv", help="Tệp CSV mẫu dùng để đo kiểm trực tiếp")
    p_bench.add_argument("--out-dir", default="comparison", help="Thư mục xuất kết quả đối sánh")
    p_bench.set_defaults(func=cmd_benchmark)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
