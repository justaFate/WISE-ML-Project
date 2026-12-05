"""Stateful IEEE 802.11 Layer-2 wireless protocol verifier for live and PCAP streams."""

from collections import Counter, defaultdict
import numpy as np

from shared.config import LABEL_TO_INDEX, NORMAL_INDEX, TIME_COLUMN
from shared.oui import normalize_mac, normalize_token

MGMT_FLOOD_SUBTYPES = {"12": "Deauth", "10": "Disas", "0": "(Re)Assoc", "2": "(Re)Assoc"}
BEACON_SUBTYPES = {"8", "5"}


def _ts(row: dict) -> float:
    try:
        return float(row.get(TIME_COLUMN) or 0.0)
    except (TypeError, ValueError):
        return 0.0


class WirelessContextInspector:
    """Verifies IEEE 802.11 Layer-2 invariants (management frame flood rates, BSSID-SSID bindings, EAPOL/CCMP state)."""

    def __init__(
        self,
        trusted_aps: list[str] | dict[str, str] | None = None,
        flood_threshold: int = 8,
        flood_window_sec: float = 5.0,
        eapol_replay_threshold: int = 3,
    ):
        self.flood_threshold = flood_threshold
        self.flood_window_sec = flood_window_sec
        self.eapol_replay_threshold = eapol_replay_threshold

        self.trusted_bssid_to_ssid: dict[str, str] = {}
        self.trusted_ssid_to_bssids: dict[str, set[str]] = defaultdict(set)
        entries = (
            [f"{k}={v}" for k, v in trusted_aps.items()]
            if isinstance(trusted_aps, dict)
            else list(trusted_aps or [])
        )
        for entry in entries:
            bssid_part, _, ssid_part = entry.partition("=")
            bssid = normalize_mac(bssid_part)
            if bssid:
                ssid = ssid_part.strip()
                self.trusted_bssid_to_ssid[bssid] = ssid
                if ssid:
                    self.trusted_ssid_to_bssids[ssid].add(bssid)

        self.mgmt_history: dict[tuple[str, str], list[float]] = defaultdict(list)
        self.seen_ssid_first_bssid: dict[str, tuple[str, bool]] = {}
        self.eapol_counts: Counter[tuple[str, str, str]] = Counter()
        self.last_disassoc_time: dict[str, float] = {}

    def _flag(self, preds, confs, notes, idx, label, conf_floor, note=None):
        preds[idx] = LABEL_TO_INDEX[label]
        confs[idx] = max(float(confs[idx]), conf_floor)
        if note:
            notes[idx] = note

    def _check_mgmt_flood(self, row: dict, subtype: str) -> tuple[str, int] | None:
        label = MGMT_FLOOD_SUBTYPES[subtype]
        sender = normalize_mac(row.get("wlan.ta")) or normalize_mac(row.get("wlan.sa")) or "?"
        key = (label, sender)
        now = _ts(row)
        history = self.mgmt_history[key]
        history.append(now)
        while history and now - history[0] > self.flood_window_sec:
            history.pop(0)
        if len(history) >= self.flood_threshold:
            return label, len(history)
        return None

    def _check_beacon(self, row: dict, bssid: str, ssid: str) -> tuple[str, str] | None:
        has_rsn = bool(normalize_token(row.get("wlan.rsn.akms.type")))
        if self.trusted_bssid_to_ssid:
            if ssid and ssid in self.trusted_ssid_to_bssids and bssid not in self.trusted_ssid_to_bssids[ssid]:
                return "Evil_Twin", f"BSSID lạ {bssid} phát trùng SSID tin cậy '{ssid}'."
            if bssid not in self.trusted_bssid_to_ssid:
                return "RogueAP", f"Access Point {bssid} không nằm trong danh sách AP tin cậy."
            return None
        if not ssid:
            return None
        if ssid not in self.seen_ssid_first_bssid:
            self.seen_ssid_first_bssid[ssid] = (bssid, has_rsn)
            return None
        orig_bssid, orig_rsn = self.seen_ssid_first_bssid[ssid]
        if bssid != orig_bssid and orig_bssid[:8] != bssid[:8]:
            downgrade = ", hạ cấp xuống mạng mở" if (orig_rsn and not has_rsn) else ""
            return "Evil_Twin", f"SSID '{ssid}' của {orig_bssid} bị phát nhái bởi BSSID khác hãng {bssid}{downgrade}."
        return None

    def refine_live_predictions(
        self,
        raw_rows: list[dict],
        pred_indices: np.ndarray,
        confidences: np.ndarray,
    ) -> tuple[np.ndarray, np.ndarray, dict[int, str]]:
        """Validate Layer-2 wireless state invariants on raw PCAP/live streams."""
        preds = pred_indices.copy()
        confs = confidences.copy()
        notes: dict[int, str] = {}

        for idx, row in enumerate(raw_rows):
            fc_type = normalize_token(row.get("wlan.fc.type"))
            fc_sub = normalize_token(row.get("wlan.fc.subtype"))
            bssid = normalize_mac(row.get("wlan.bssid"))
            sa = normalize_mac(row.get("wlan.sa")) or normalize_mac(row.get("eth.src"))
            da = normalize_mac(row.get("wlan.da")) or normalize_mac(row.get("eth.dst"))
            ssid = (row.get("wlan.ssid") or "").strip()

            if fc_type == "0" and fc_sub in MGMT_FLOOD_SUBTYPES:
                if fc_sub in ("10", "12") and bssid:
                    self.last_disassoc_time[bssid] = _ts(row)
                flood = self._check_mgmt_flood(row, fc_sub)
                if flood:
                    self._flag(preds, confs, notes, idx, flood[0], 0.92)
                elif preds[idx] in (LABEL_TO_INDEX["Deauth"], LABEL_TO_INDEX["Disas"], LABEL_TO_INDEX["(Re)Assoc"]):
                    preds[idx] = NORMAL_INDEX
                    confs[idx] = 0.60
                continue

            is_protected = str(row.get("wlan.fc.protected") or "").strip().lower() in ("1", "true")
            if fc_type == "2" and is_protected and bssid in self.last_disassoc_time:
                dt = _ts(row) - self.last_disassoc_time[bssid]
                if 0.0 < dt <= 0.35 and not normalize_token(row.get("ip.src")):
                    self._flag(
                        preds, confs, notes, idx, "Kr00k", 0.94,
                        f"Khung dữ liệu CCMP rò rỉ ngay sau ngắt kết nối (+{dt * 1000:.0f} ms) trước khi bắt tay lại (CVE-2019-15126).",
                    )
                    continue

            if fc_type == "0" and fc_sub in BEACON_SUBTYPES and bssid:
                verdict = self._check_beacon(row, bssid, ssid)
                if verdict:
                    self._flag(preds, confs, notes, idx, verdict[0], 0.93, verdict[1])
                continue

            replay_cnt = normalize_token(row.get("eapol.keydes.replay_counter"))
            msg_nr = normalize_token(row.get("wlan_rsna_eapol.keydes.msgnr"))
            if (replay_cnt or msg_nr or normalize_token(row.get("eapol"))) and sa and da:
                key = (sa, da, f"M{msg_nr or '?'}/RC{replay_cnt or '?'}")
                self.eapol_counts[key] += 1
                if self.eapol_counts[key] >= self.eapol_replay_threshold:
                    self._flag(
                        preds, confs, notes, idx, "Krack", 0.93,
                        f"Khung EAPOL {key[2]} từ {sa} bị phát lại {self.eapol_counts[key]} lần (Key Reinstallation).",
                    )
                continue

            tk_hex = normalize_token(row.get("wlan.analysis.tk"))
            if tk_hex and set(tk_hex.replace(":", "").lower().removeprefix("0x")) == {"0"}:
                self._flag(
                    preds, confs, notes, idx, "Kr00k", 0.96,
                    "Khung dữ liệu mã hóa bằng Temporal Key toàn bit 0 (CVE-2019-15126).",
                )

        return preds, confs, notes
