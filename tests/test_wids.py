import csv
import json
from pathlib import Path
import sys

import numpy as np
import pandas as pd
import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from models.lightgbm.train import fit_and_select_lightgbm
from models.mlp.train import fit_and_select_mlp
from models.random_forest.train import fit_and_select_random_forest
from shared.config import ATTACK_PROFILES, LABEL_TO_INDEX, LABELS, NORMAL_INDEX, freq_to_channel
from shared.dataset_splitter import assign_temporal_splits
from shared.feature_pipeline import LiveFeatureProcessor, adapt_ethernet_row_if_needed, parse_ie_length_sum
from shared.flow_features import FLOW_FEATURE_COLUMNS, CausalFlowExtractor
from shared.oui import (
    estimate_proximity_from_dbm,
    is_broadcast_or_multicast_mac,
    is_locally_administered_mac,
    lookup_mac_vendor,
    normalize_mac,
    normalize_token,
)
from shared.predictor import SUPPORTED_MODELS, load_predictor
from shared.tracer import LiveIncidentMerger, build_incidents_from_predictions
from shared.training_core import (
    export_contiguous_test_sample,
    load_eval_dataset,
    load_train_dataset,
    predict_proba_chunked,
    save_model_bundle_and_evidence,
)
from shared.wireless_context import WirelessContextInspector
from tests.pcap_factory import build_ethernet_lan_pcap, build_multi_attack_wireless_capture
from tools.ar9271_testbench import run_ar9271_profile_verification
from tools.sniffer import AircrackMonitorManager
from tools.wids_cli import main as wids_main


def test_attack_profiles_cover_all_13_awid3_attacks():
    assert set(ATTACK_PROFILES.keys()) == set(LABELS) - {"Normal"}
    assert len(ATTACK_PROFILES) == 13


def test_oui_and_ie_helpers():
    assert normalize_mac("0C-9D-92-54-FE-34") == "0c:9d:92:54:fe:34"
    assert is_broadcast_or_multicast_mac("ff:ff:ff:ff:ff:ff")
    assert is_broadcast_or_multicast_mac("01:00:5e:7f:ff:fa")
    assert not is_broadcast_or_multicast_mac("00:c0:ca:a8:26:3e")
    assert is_locally_administered_mac("02:11:22:33:44:55")
    assert "Alfa" in (lookup_mac_vendor("00:c0:ca:a8:26:3e") or "")
    assert normalize_token("192.168.2.130-192.168.2.130") == "192.168.2.130"
    assert estimate_proximity_from_dbm(-38) == "Rất gần (< 3m)"
    assert freq_to_channel(2437) == 6
    assert freq_to_channel(5180) == 36
    assert parse_ie_length_sum("13,8,1,20") == 42.0


def test_feature_processor_with_flow_and_ie_tags():
    eth_row = {"eth.src": "00:c0:ca:a8:26:3e", "eth.dst": "0c:9d:92:54:fe:34", "ip.src": "10.0.0.9"}
    adapted = adapt_ethernet_row_if_needed(eth_row)
    assert adapted["wlan.fc.type"] == "2"
    assert adapted["wlan.sa"] == "00:c0:ca:a8:26:3e"

    cols = ["wlan.tag", "wlan.tag.length", "wlan.fc.protected", *FLOW_FEATURE_COLUMNS]
    defaults = {c: 0.0 for c in cols}
    cat_maps = {"wlan.tag": {"0-1-3-48-221": 7.0}}
    proc = LiveFeatureProcessor(cols, defaults, cat_maps)

    rows = [
        {"frame.time_epoch": "100.0", "frame.len": "120", "wlan.fc.type": "0", "wlan.ta": "0c:9d:92:54:fe:34",
         "wlan.ra": "ff:ff:ff:ff:ff:ff", "wlan.tag": "0,1,3,48,221", "wlan.tag.length": "13,8,1,20,24", "wlan.fc.protected": "False"},
        {"frame.time_epoch": "100.4", "frame.len": "140", "wlan.fc.type": "0", "wlan.ta": "0c:9d:92:54:fe:34",
         "wlan.ra": "ff:ff:ff:ff:ff:ff", "wlan.tag": "0,1,3,48,221", "wlan.tag.length": "13,8,1,20,24", "wlan.fc.protected": "True"},
        {"frame.time_epoch": "101.2", "frame.len": "140", "wlan.fc.type": "0", "wlan.ta": "0c:9d:92:54:fe:34",
         "wlan.ra": "ff:ff:ff:ff:ff:ff", "wlan.tag": "0,1,3,48,221", "wlan.tag.length": "13,8,1,20,24", "wlan.fc.protected": "True"},
    ]
    X = proc.transform_batch(rows, suppress_session_clocks=True)
    assert X.shape == (3, len(cols))
    assert X[0, 0] == 7.0
    assert X[0, 1] == 66.0
    assert X[1, 2] == 1.0
    assert X[1, 3] == pytest.approx(0.0, abs=1e-3)
    assert X[2, 3] == pytest.approx(1.0, abs=1e-3)
    assert X[1, 4] == pytest.approx(2.0, abs=1e-3)


def test_temporal_split_prevents_leakage():
    labels = np.array(["Normal"] * 120 + ["Deauth"] * 80, dtype=object)
    timestamps = np.concatenate([np.arange(120.0), np.arange(80.0) + 500.0])
    split = assign_temporal_splits(labels, timestamps, train_cap_per_label=30)
    for lbl in ("Normal", "Deauth"):
        m = labels == lbl
        tr, va, te = (timestamps[m & (split == idx)] for idx in (0, 1, 2))
        assert len(tr) == 30
        assert tr.max() < va.min() and va.max() < te.min()


def test_layer2_wireless_context_verifier():
    inspector = WirelessContextInspector(
        trusted_aps=["0c:9d:92:54:fe:34=Corp-WPA2-Lab"],
        flood_threshold=3,
        flood_window_sec=5.0,
        eapol_replay_threshold=3,
    )
    rows = [
        {"frame.time_epoch": "1.0", "wlan.fc.type": "0", "wlan.fc.subtype": "12", "wlan.ta": "0c:9d:92:54:fe:34", "wlan.bssid": "0c:9d:92:54:fe:34"},
        {"frame.time_epoch": "10.0", "wlan.fc.type": "0", "wlan.fc.subtype": "12", "wlan.ta": "0c:9d:92:54:fe:34", "wlan.bssid": "0c:9d:92:54:fe:34"},
        {"frame.time_epoch": "10.1", "wlan.fc.type": "0", "wlan.fc.subtype": "12", "wlan.ta": "0c:9d:92:54:fe:34", "wlan.bssid": "0c:9d:92:54:fe:34"},
        {"frame.time_epoch": "10.2", "wlan.fc.type": "0", "wlan.fc.subtype": "12", "wlan.ta": "0c:9d:92:54:fe:34", "wlan.bssid": "0c:9d:92:54:fe:34"},
        {"frame.time_epoch": "10.3", "wlan.fc.type": "2", "wlan.fc.protected": "1", "wlan.bssid": "0c:9d:92:54:fe:34"},
        {"frame.time_epoch": "12.0", "wlan.fc.type": "0", "wlan.fc.subtype": "8", "wlan.bssid": "24:0a:c4:99:11:22", "wlan.ssid": "Corp-WPA2-Lab"},
        {"frame.time_epoch": "13.0", "wlan.fc.type": "0", "wlan.fc.subtype": "8", "wlan.bssid": "50:3e:aa:bb:cc:dd", "wlan.ssid": "FreeWiFi"},
    ]
    init_preds = np.array([LABEL_TO_INDEX["Deauth"]] + [NORMAL_INDEX] * 6)
    init_confs = np.full(7, 0.70, dtype=np.float32)
    preds, _, _ = inspector.refine_live_predictions(rows, init_preds, init_confs)

    assert preds[0] == NORMAL_INDEX
    assert preds[3] == LABEL_TO_INDEX["Deauth"]
    assert preds[4] == LABEL_TO_INDEX["Kr00k"]
    assert preds[5] == LABEL_TO_INDEX["Evil_Twin"]
    assert preds[6] == LABEL_TO_INDEX["RogueAP"]


def test_session_grouping_and_live_cooldown_merger():
    krack_idx = LABEL_TO_INDEX["Krack"]
    reassoc_idx = LABEL_TO_INDEX["(Re)Assoc"]
    rows = [
        {"frame.time_epoch": "100.0", "wlan.sa": "0c:9d:92:54:fe:30", "wlan.bssid": "0c:9d:92:54:fe:30"},
        {"frame.time_epoch": "106.0", "wlan.sa": "0c:9d:92:54:fe:30", "wlan.bssid": "0c:9d:92:54:fe:30"},
        {"frame.time_epoch": "108.0", "wlan.sa": "0c:9d:92:54:fe:30", "wlan.bssid": "0c:9d:92:54:fe:30"},
        {"frame.time_epoch": "115.0", "wlan.sa": "50:3e:aa:e3:1f:be", "wlan.bssid": "0c:9d:92:54:fe:30"},
    ]
    preds = np.array([krack_idx, reassoc_idx, krack_idx, krack_idx])
    confs = np.array([0.95, 0.80, 0.96, 0.92])
    incidents = build_incidents_from_predictions(rows, preds, confs, gap_seconds=30.0, min_frames=2)
    assert len(incidents) == 1
    assert incidents[0]["attack"] == "Krack" and incidents[0]["frames"] == 3

    merger = LiveIncidentMerger(gap_seconds=30.0, cooldown_seconds=60.0, min_frames=2)
    ev1 = merger.ingest_batch(rows[:3], np.array([krack_idx, krack_idx, krack_idx]), np.array([0.9, 0.9, 0.9]))
    ev2 = merger.ingest_batch(rows[:2], np.array([krack_idx, krack_idx]), np.array([0.95, 0.95]))
    assert len(ev1) == 1 and ev1[0][0] == "MỚI"
    assert len(ev2) == 0
    final_list = merger.finalize_incidents()
    assert len(final_list) == 1 and final_list[0]["frames"] == 5


def test_unified_three_model_training_pipeline_end_to_end(tmp_path):
    rng = np.random.default_rng(42)
    records = []
    t = 1700000000.0
    for cls_idx, lbl in enumerate(LABELS):
        for j in range(18):
            t += 0.02 + 0.01 * cls_idx
            records.append({
                "frame.time_epoch": t,
                "frame.len": 60 + cls_idx * 80 + (j % 5),
                "wlan.fc.type": 0 if cls_idx in (1, 2, 3, 4, 12) else 2,
                "wlan.fc.subtype": cls_idx % 13,
                "wlan.tag": f"0,1,{cls_idx},48",
                "wlan.tag.length": f"10,8,{cls_idx + 2}",
                "ip.ttl": 64 if cls_idx % 2 == 0 else 128,
                "tcp.dstport": 80 + cls_idx * 10,
                "wlan.sa": f"00:c0:ca:00:00:{cls_idx:02x}",
                "wlan.bssid": "0c:9d:92:54:fe:34",
                "ip.src": f"192.168.1.{10 + cls_idx}",
                "ip.dst": "192.168.1.1",
                "radiotap.timestamp.ts": 9999999 + j,
                "Label": lbl,
            })
    df = pd.DataFrame(records)
    for split_name in ("train", "val", "test"):
        df.to_parquet(tmp_path / f"{split_name}.parquet", index=False)

    X_tr, y_tr, f_cols, medians, cmaps = load_train_dataset(tmp_path / "train.parquet")
    X_va, y_va = load_eval_dataset(tmp_path / "val.parquet", f_cols, medians, cmaps, "Val")
    X_te, y_te = load_eval_dataset(tmp_path / "test.parquet", f_cols, medians, cmaps, "Test")
    assert all(fc in f_cols for fc in FLOW_FEATURE_COLUMNS)

    models_root = tmp_path / "repo"
    for key, disp, fitter in (
        ("lightgbm", "LightGBM", fit_and_select_lightgbm),
        ("random_forest", "Random Forest", fit_and_select_random_forest),
        ("mlp", "MLP", fit_and_select_mlp),
    ):
        m, params, priors, sec = fitter(X_tr, y_tr, X_va, y_va)
        probs = predict_proba_chunked(m, X_te)
        out_d = models_root / "models" / key
        imp = getattr(m, "feature_importances_", None)
        mlp_est = m.named_steps["mlp"] if key == "mlp" else None
        metrics = save_model_bundle_and_evidence(
            key, disp, m, params, f_cols, medians, cmaps, priors, y_te, probs, sec, 0.02, out_d, imp, mlp_est
        )
        assert metrics["accuracy"] > 0.7

        loaded = load_predictor(key, root_dir=models_root)
        p_idx, p_conf, _ = loaded.predict_rows(df.to_dict(orient="records")[:10], live_or_pcap=True)
        assert len(p_idx) == 10 and np.isfinite(p_conf).all()

    sample_out = tmp_path / "sample.csv"
    assert export_contiguous_test_sample(tmp_path / "test.parquet", sample_out, slice_per_class=5) == 5 * len(LABELS)


def test_cli_detect_and_compare_three_models(tmp_path):
    cap_path, _ = build_multi_attack_wireless_capture(tmp_path)
    out_json = tmp_path / "pcap_alerts.json"
    rc = wids_main([
        "detect", str(cap_path),
        "--trusted-ap", "0c:9d:92:54:fe:34=Corp-WPA2-Lab",
        "--compare-models",
        "-o", str(out_json),
    ])
    assert rc == 0
    payload = json.loads(out_json.read_text(encoding="utf-8"))
    assert len(payload["three_model_comparison"]) == 3
    detected_l2_l7 = {inc["attack"] for inc in payload["incidents"]}
    assert detected_l2_l7 == set(LABELS[1:])

    eth_pcap = build_ethernet_lan_pcap(tmp_path / "lan_sqli.pcap")
    eth_json = tmp_path / "eth_alerts.json"
    assert wids_main(["detect", str(eth_pcap), "-o", str(eth_json)]) == 0
    eth_payload = json.loads(eth_json.read_text(encoding="utf-8"))
    assert any(inc["attack"] == "SQL_Injection" for inc in eth_payload["incidents"])


def test_ar9271_hardware_detection_and_radiotap_fcs_compatibility(tmp_path, monkeypatch):
    assert "Qualcomm Atheros" in (lookup_mac_vendor("04:f0:21:bb:cc:dd") or "")
    assert "TP-Link" in (lookup_mac_vendor("64:70:02:11:22:33") or "")

    # Simulate sysfs USB AR9271 interface wlx503eaae31fbe (0cf3:9271, ath9k_htc)
    usb_dev = tmp_path / "devices" / "usb1" / "1-2"
    usb_iface = usb_dev / "1-2:1.0"
    drv_dir = tmp_path / "drivers" / "ath9k_htc"
    sys_net = tmp_path / "net"
    net_iface = sys_net / "wlx503eaae31fbe"
    usb_iface.mkdir(parents=True)
    drv_dir.mkdir(parents=True)
    (net_iface / "wireless").mkdir(parents=True)
    (usb_dev / "idVendor").write_text("0cf3\n", encoding="utf-8")
    (usb_dev / "idProduct").write_text("9271\n", encoding="utf-8")
    (usb_iface / "driver").symlink_to(drv_dir)
    (net_iface / "device").symlink_to(usb_iface)
    (net_iface / "address").write_text("50:3e:aa:e3:1f:be\n", encoding="utf-8")

    hw = AircrackMonitorManager.inspect_interface_hardware("wlx503eaae31fbe", sys_net=sys_net)
    assert hw["is_ar9271"] is True
    assert hw["usb_id"] == "0cf3:9271"
    assert hw["driver"] == "ath9k_htc"

    monkeypatch.setattr(
        AircrackMonitorManager,
        "inspect_interface_hardware",
        classmethod(lambda cls, iface, sys_net=sys_net: hw),
    )
    with pytest.raises(ValueError, match="2.4 GHz"):
        AircrackMonitorManager.start_monitor_mode("wlx503eaae31fbe", channel=36)

    # Verify FCS-aware frame length alignment and full 13/13 detection on ath9k_htc 26-byte Radiotap + FCS
    r_no_fcs = adapt_ethernet_row_if_needed({
        "wlan.fc.type": "2", "wlan.fc.protected": "0", "radiotap.length": "14",
        "radiotap.flags.fcs": "0", "frame.len": "94", "arp.opcode": "2",
    })
    r_with_fcs = adapt_ethernet_row_if_needed({
        "wlan.fc.type": "2", "wlan.fc.protected": "0", "radiotap.length": "26",
        "radiotap.flags.fcs": "1", "frame.len": "110", "arp.opcode": "2",
    })
    assert r_no_fcs["frame.len"] == r_with_fcs["frame.len"] == "164"

    report = run_ar9271_profile_verification()
    lgbm_summary = next(m for m in report["models"] if m["model"] == "lightgbm")
    assert lgbm_summary["coverage_count"] == 13
    assert lgbm_summary["single_benign_deauth_false_positive"] is False
