from pathlib import Path
import sys

import numpy as np
import pandas as pd
import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from shared.config import LABEL_TO_INDEX, LABELS, freq_to_channel
from shared.dataset_splitter import assign_temporal_splits
from shared.feature_pipeline import LiveFeatureProcessor
from shared.oui import (
    estimate_proximity_from_dbm,
    is_broadcast_or_multicast_mac,
    is_locally_administered_mac,
    lookup_mac_vendor,
    normalize_mac,
    normalize_token,
)
from shared.tracer import build_incidents_from_predictions
from tools.build_lab_pcap import build_sample_lab_capture
from tools.sniffer import BssidSsidCache, extract_pcap_rows


def test_oui_and_mac_helpers():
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


def test_live_feature_processor_handles_hex_bool_and_clocks():
    cols = ["wlan.fc.ds", "wlan.fc.protected", "radiotap.timestamp.ts", "wlan_radio.signal_dbm"]
    defaults = {"wlan.fc.ds": 0.0, "wlan.fc.protected": 0.0, "radiotap.timestamp.ts": 12345.0, "wlan_radio.signal_dbm": -60.0}
    proc = LiveFeatureProcessor(cols, defaults, {}, zeroed_columns={"wlan.fc.ds"})
    rows = [{
        "wlan.fc.ds": "0x0001",
        "wlan.fc.protected": "True",
        "radiotap.timestamp.ts": "999999999999",
        "radiotap.dbm_antsignal": "-42",
    }]
    X = proc.transform_batch(rows, suppress_session_clocks=True)
    assert X.shape == (1, 4)
    assert X[0, 0] == 0.0          # zeroed column
    assert X[0, 1] == 1.0          # boolean 'True'
    assert X[0, 2] == 12345.0      # session clock suppressed to training median
    assert X[0, 3] == -42.0        # fallback from radiotap.dbm_antsignal


def test_temporal_split_prevents_leakage():
    labels = np.array(["Normal"] * 100 + ["Deauth"] * 100, dtype=object)
    timestamps = np.concatenate([np.arange(100.0), np.arange(100.0) + 500.0])
    split = assign_temporal_splits(labels, timestamps)
    for lbl in ("Normal", "Deauth"):
        m = labels == lbl
        tr, va, te = (timestamps[m & (split == idx)] for idx in (0, 1, 2))
        assert tr.max() < va.min() and va.max() < te.min()


def test_incident_aggregation_filters_broadcast_source_and_flags_impersonation():
    deauth_idx = LABEL_TO_INDEX["Deauth"]
    ssdp_idx = LABEL_TO_INDEX["SSDP"]
    rows = [
        {"frame.time_epoch": "10.0", "wlan.ta": "ff:ff:ff:ff:ff:ff", "wlan.sa": "0c:9d:92:54:fe:34",
         "wlan.da": "ff:ff:ff:ff:ff:ff", "wlan.bssid": "0c:9d:92:54:fe:34", "wlan_radio.signal_dbm": "-40"},
        {"frame.time_epoch": "10.2", "wlan.ta": "0c:9d:92:54:fe:34", "wlan.sa": "0c:9d:92:54:fe:34",
         "wlan.da": "24:f5:a2:ea:86:c3", "wlan.bssid": "0c:9d:92:54:fe:34", "wlan_radio.signal_dbm": "-41"},
        {"frame.time_epoch": "25.0", "ip.src": "192.168.2.130-192.168.2.130", "ip.dst": "239.255.255.250",
         "wlan.sa": "00:c0:ca:a8:26:3e", "udp.dstport": "1900", "radiotap.channel.freq": "5180"},
    ]
    preds = np.array([deauth_idx, deauth_idx, ssdp_idx])
    confs = np.array([0.95, 0.92, 0.99])
    incidents = build_incidents_from_predictions(rows, preds, confs, minimum_confidence=0.55, gap_seconds=2.0)

    assert len(incidents) == 2
    inc_deauth, inc_ssdp = incidents[0], incidents[1]
    assert inc_deauth["attack"] == "Deauth" and inc_deauth["frames"] == 2
    assert inc_deauth["impersonation"] is True
    # Broadcast ff:ff:ff:ff:ff:ff must NEVER be selected as attacker source!
    assert inc_deauth["source"]["value"] == "0c:9d:92:54:fe:34"
    assert inc_ssdp["attack"] == "SSDP"
    assert inc_ssdp["source"]["value"] == "192.168.2.130"
    assert inc_ssdp["channel"] == 36


def test_pcap_and_airodump_csv_extraction(tmp_path):
    cap_path, csv_path = build_sample_lab_capture(tmp_path)
    rows = extract_pcap_rows(
        cap_path,
        ["wlan.fc.type", "wlan.fc.subtype", "wlan.duration", "ip.ttl", "ssdp"],
        airodump_csv=csv_path,
    )
    assert len(rows) == 80  # 5 beacons + 30 deauth + 20 disas + 25 ssdp
    # Even Deauth frames should have SSID enriched from Beacon / airodump-ng CSV!
    deauth_rows = [r for r in rows if r.get("wlan.fc.type") == "0" and r.get("wlan.fc.subtype") == "12"]
    assert len(deauth_rows) == 30
    assert deauth_rows[0]["wlan.ssid"] == "Corp-WPA2-Lab"
    assert deauth_rows[0]["wlan.sa"] == "0c:9d:92:54:fe:34"


def test_end_to_end_models_if_sklearn_installed(tmp_path):
    pytest.importorskip("sklearn")
    pytest.importorskip("lightgbm")
    from shared.predictor import load_predictor
    from tools.wids_cli import main as wids_main

    ens = load_predictor("ensemble", root_dir=ROOT)
    cap_path, _ = build_sample_lab_capture(tmp_path)
    out_json = tmp_path / "pcap_alerts.json"
    rc = wids_main(["detect", str(cap_path), "-m", "ensemble", "-o", str(out_json)])
    assert rc == 0
    assert out_json.is_file()
