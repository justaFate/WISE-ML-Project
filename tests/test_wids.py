import csv
import json
from pathlib import Path
import sys

import numpy as np
import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from shared.config import ATTACK_PROFILES, LABEL_TO_INDEX, LABELS, NORMAL_INDEX, freq_to_channel
from shared.dataset_splitter import assign_temporal_splits
from shared.feature_pipeline import LiveFeatureProcessor, adapt_ethernet_row_if_needed
from shared.oui import (
    estimate_proximity_from_dbm,
    is_broadcast_or_multicast_mac,
    is_locally_administered_mac,
    lookup_mac_vendor,
    normalize_mac,
    normalize_token,
)
from shared.tracer import build_incidents_from_predictions
from shared.wireless_context import WirelessContextInspector
from tests.pcap_factory import build_ethernet_lan_pcap, build_multi_attack_wireless_capture
from tools.sniffer import extract_pcap_rows


def test_attack_profiles_cover_all_13_awid3_attacks():
    assert set(ATTACK_PROFILES.keys()) == set(LABELS) - {"Normal"}
    assert len(ATTACK_PROFILES) == 13


def test_oui_and_rf_helpers():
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


def test_feature_processor_and_ethernet_adaptation():
    eth_row = {"eth.src": "00:c0:ca:a8:26:3e", "eth.dst": "0c:9d:92:54:fe:34", "ip.src": "10.0.0.9"}
    adapted = adapt_ethernet_row_if_needed(eth_row)
    assert adapted["wlan.fc.type"] == "2"
    assert adapted["wlan.sa"] == "00:c0:ca:a8:26:3e"

    cols = ["wlan.fc.ds", "wlan.fc.protected", "radiotap.timestamp.ts", "wlan_radio.signal_dbm"]
    defaults = {"wlan.fc.ds": 0.0, "wlan.fc.protected": 0.0, "radiotap.timestamp.ts": 12345.0, "wlan_radio.signal_dbm": -60.0}
    proc = LiveFeatureProcessor(cols, defaults, {}, zeroed_columns={"wlan.fc.ds"})
    X = proc.transform_batch(
        [{
            "wlan.fc.ds": "0x0001",
            "wlan.fc.protected": "True",
            "radiotap.timestamp.ts": "999999999999",
            "radiotap.dbm_antsignal": "-42",
        }],
        suppress_session_clocks=True,
    )
    assert X.shape == (1, 4)
    assert X[0, 0] == 0.0
    assert X[0, 1] == 1.0
    assert X[0, 2] == 12345.0
    assert X[0, 3] == -42.0


def test_temporal_split_prevents_leakage_and_respects_cap():
    labels = np.array(["Normal"] * 120 + ["Deauth"] * 80, dtype=object)
    timestamps = np.concatenate([np.arange(120.0), np.arange(80.0) + 500.0])
    split = assign_temporal_splits(labels, timestamps, train_cap_per_label=30)
    for lbl in ("Normal", "Deauth"):
        m = labels == lbl
        tr, va, te = (timestamps[m & (split == idx)] for idx in (0, 1, 2))
        assert len(tr) == 30
        assert tr.max() < va.min() and va.max() < te.min()


def test_stateful_wireless_context_inspector():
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
        {"frame.time_epoch": "12.0", "wlan.fc.type": "0", "wlan.fc.subtype": "8", "wlan.bssid": "24:0a:c4:99:11:22", "wlan.ssid": "Corp-WPA2-Lab"},
        {"frame.time_epoch": "13.0", "wlan.fc.type": "0", "wlan.fc.subtype": "8", "wlan.bssid": "50:3e:aa:bb:cc:dd", "wlan.ssid": "FreeWiFi"},
        {"frame.time_epoch": "14.0", "wlan.analysis.tk": "00000000000000000000000000000000", "wlan.bssid": "0c:9d:92:54:fe:34"},
        {"frame.time_epoch": "15.0", "http.request.uri": "/login?u=admin'%20OR%201=1--"},
    ]
    init_preds = np.array([LABEL_TO_INDEX["Deauth"]] + [NORMAL_INDEX] * 7)
    init_confs = np.full(8, 0.70, dtype=np.float32)
    preds, _, _ = inspector.refine_live_predictions(rows, init_preds, init_confs)

    assert preds[0] == NORMAL_INDEX
    assert preds[3] == LABEL_TO_INDEX["Deauth"]
    assert preds[4] == LABEL_TO_INDEX["Evil_Twin"]
    assert preds[5] == LABEL_TO_INDEX["RogueAP"]
    assert preds[6] == LABEL_TO_INDEX["Kr00k"]
    assert preds[7] == LABEL_TO_INDEX["SQL_Injection"]


def test_incident_attribution_excludes_broadcast_source():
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
    assert incidents[0]["source"]["value"] == "0c:9d:92:54:fe:34"
    assert incidents[0]["impersonation"] is True
    assert incidents[1]["source"]["value"] == "192.168.2.130"
    assert incidents[1]["channel"] == 36


def test_end_to_end_three_models_and_multi_attack_cli(tmp_path):
    pytest.importorskip("sklearn")
    pytest.importorskip("lightgbm")
    from shared.predictor import SUPPORTED_MODELS, load_predictor
    from tools.wids_cli import main as wids_main

    with (ROOT / "shared" / "test_sample.csv").open("r", encoding="utf-8") as f:
        sample_rows = list(csv.DictReader(f))

    accuracies = {}
    for m_name in SUPPORTED_MODELS:
        pred = load_predictor(m_name, root_dir=ROOT)
        p_idx, p_conf, _ = pred.predict_rows(sample_rows, live_or_pcap=False)
        assert len(p_idx) == 700
        assert np.isfinite(p_conf).all()
        y_true = np.array([LABEL_TO_INDEX[r["Label"].strip()] for r in sample_rows])
        accuracies[m_name] = float((p_idx == y_true).mean())

    assert accuracies["lightgbm"] > accuracies["mlp"] > accuracies["random_forest"]

    cap_path, _ = build_multi_attack_wireless_capture(tmp_path)
    pcap_json = tmp_path / "multi_pcap_alerts.json"
    rc = wids_main([
        "detect", str(cap_path),
        "--trusted-ap", "0c:9d:92:54:fe:34=Corp-WPA2-Lab",
        "--compare-models",
        "-o", str(pcap_json),
    ])
    assert rc == 0
    payload = json.loads(pcap_json.read_text(encoding="utf-8"))
    detected_types = {inc["attack"] for inc in payload["incidents"]}
    expected = set(LABELS) - {"Normal"}
    assert expected == detected_types
    assert len(payload["three_model_comparison"]) == 3

    eth_pcap = build_ethernet_lan_pcap(tmp_path / "lan_sqli.pcap")
    eth_json = tmp_path / "lan_alerts.json"
    assert wids_main(["detect", str(eth_pcap), "-o", str(eth_json)]) == 0
    eth_payload = json.loads(eth_json.read_text(encoding="utf-8"))
    assert any(inc["attack"] == "SQL_Injection" and inc["source"]["value"] == "10.0.0.99" for inc in eth_payload["incidents"])
