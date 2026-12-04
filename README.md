# ML-for-Wireless-Security-Threats-Identification (WIDS-CLI)

Hệ thống ứng dụng Học máy (**Machine Learning**) trong **Phát hiện và Truy vết Nguồn gốc Tấn công Mạng Không dây IEEE 802.11** trên bộ dữ liệu chuẩn **AWID3 (CSV)**, đi kèm bộ công cụ dòng lệnh thực chiến **`WIDS-CLI`** tương thích trực tiếp với dữ liệu bảng (`CSV`/`Parquet`), tệp bắt gói thô (`.pcap`/`.pcapng`/`.cap`) và hệ sinh thái **`aircrack-ng`** (`airmon-ng`, `airodump-ng`, `aireplay-ng`).

---

## 1. Điểm nổi bật của kiến trúc hợp nhất

1. **Kiến trúc Luồng kép (*Dual-Path Detection & Attribution*):**
   * **Luồng Đặc trưng Giao thức (ML Feature Path):** Giải mã đa kiểu dữ liệu (số thực, thập lục phân `0x...`, cờ đa trị `tshark`, ánh xạ phân loại `category_maps`), chia tách dữ liệu theo trình tự thời gian (*Anti-Leakage Temporal Split*) và khử các trường đồng hồ/phần cứng để tổng quát hóa sang thiết bị thu sóng thực tế.
   * **Luồng Truy vết Pháp y Mạng (Forensic Attribution Path):** Bảo toàn song song các trường định danh L2/ARP/L3/L4 (`wlan.sa/ta/ra/da/bssid/ssid`, `ip.src/dst`, `arp.src.*`, `tcp/udp.port`, `channel`, `signal_dbm`), kết hợp tra cứu hãng sản xuất card mạng (**IEEE OUI Vendor**), ước lượng khoảng cách vật lý qua **RSSI (`dBm`)** và gắn cờ cảnh báo mạo danh (**`impersonation` / MAC Spoofing**).
2. **Tổ hợp 4 chế độ Mô hình Học máy:**
   * `lightgbm` (*LightGBM*): Accuracy **97.85%**, Macro-F1 **83.31%**, Weighted-F1 **97.49%** (trên `1,123,085` gói Test AWID3).
   * `random_forest` (*Random Forest*): Accuracy **96.85%**, Macro-F1 **78.26%**, Weighted-F1 **96.12%**.
   * `mlp` (*Multi-Layer Perceptron*): Accuracy **95.36%**, Macro-F1 **80.11%**, độ trễ suy luận siêu thấp **0.005 ms/gói**.
   * `ensemble` (*Weighted Soft-Voting Ensemble*): Kết hợp xác suất hậu nghiệm có trọng số từ cả 3 mô hình trên để tối ưu độ chính xác và giảm cảnh báo giả.
3. **Hỗ trợ đầy đủ 3 phương thức vận hành thực tế:**
   * Quét tệp trích xuất đặc trưng **`.csv` / `.parquet`** (tự động chấm điểm đối chiếu Ground Truth nếu có cột `Label`).
   * Phân tích trực tiếp tệp bắt gói **`.pcap` / `.pcapng` / `.cap`** (đầu ra từ Wireshark, `tcpdump`, hoặc `airodump-ng -w`), tự động làm giàu tên mạng `SSID` từ khung Beacon và tệp `.csv` đi kèm của `airodump-ng`.
   * Giám sát trực tiếp thời gian thực trên card Wi-Fi **Monitor Mode** (`airmon-ng`, khóa kênh cố định hoặc nhảy kênh tự động).

---

## 2. Cấu trúc thư mục dự án

```text
├── models/
│   ├── lightgbm/           # Script train.py, artifacts/ (model.joblib, metadata.json) & evidence/
│   ├── random_forest/      # Script train.py, artifacts/ & evidence/
│   └── mlp/                # Script train.py, artifacts/ & evidence/
├── shared/
│   ├── config.py           # Cấu hình 14 lớp AWID3, cột đặc trưng & cột truy vết nguồn gốc
│   ├── dataset_splitter.py # Chia tách dữ liệu theo thời gian chống rò rỉ (Temporal Split)
│   ├── feature_pipeline.py # Tiền xử lý đa kiểu & khử trôi đồng hồ thời gian thực
│   ├── predictor.py        # Bộ dự đoán hợp nhất 3 mô hình đơn lẻ + Soft-Voting Ensemble
│   ├── tracer.py           # Engine truy vết nguồn gốc đa tầng & gom cụm sự cố (Incidents)
│   ├── oui.py              # Tra cứu hãng sản xuất IEEE OUI & ước lượng cự ly RSSI
│   ├── compare.py          # Tổng hợp bảng biểu & biểu đồ so sánh phục vụ báo cáo
│   └── test_sample.csv     # Tập mẫu kiểm thử nhanh 700 gói tin cân bằng (50 gói x 14 lớp)
├── tools/
│   ├── wids_cli.py         # Công cụ dòng lệnh chính (detect, live, airmon, benchmark)
│   ├── sniffer.py          # Trình đọc tshark (Live & PCAP/CAP) + quản lý Monitor Mode (airmon-ng)
│   ├── build_lab_pcap.py   # Tiện ích tạo tệp mẫu .cap/.csv chuẩn airodump-ng để kiểm thử
│   ├── live_detector.py    # Wrapper giám sát thời gian thực
│   ├── replay_test.py      # Wrapper kiểm thử phát lại tệp mẫu
│   └── compare_models.py   # Wrapper xuất bảng đối sánh mô hình
├── comparison/             # Bảng số liệu CSV & biểu đồ so sánh sinh tự động cho báo cáo
├── evidence/               # Dữ liệu đối chứng Pipeline v1 vs v2 và kết quả chạy kiểm thử CLI
├── reports/
│   └── REPORT_OUTLINE.md   # Đề cương chi tiết báo cáo 6 chương & Ma trận thu thập dữ liệu
└── tests/
    └── test_wids.py        # Bộ kiểm thử tự động pytest
```

---

## 3. Cài đặt môi trường

Yêu cầu hệ thống (Linux/Ubuntu/Kali): cài đặt sẵn `tshark` (Wireshark CLI) và tùy chọn `aircrack-ng`, `iw` khi chạy bắt gói trực tiếp qua card Wi-Fi.

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

---

## 4. Hướng dẫn sử dụng `WIDS-CLI`

### 4.1. Phân tích & Truy vết từ tệp CSV hoặc Parquet
```bash
python tools/wids_cli.py detect shared/test_sample.csv -m ensemble -t 0.55 -o evidence/cli_runs/csv_alerts.json
```

### 4.2. Phân tích tệp bắt gói `.pcap` / `.pcapng` / `.cap` (từ Wireshark hoặc `airodump-ng`)
```bash
# Tạo tệp mẫu .cap + bảng airodump-ng .csv giả lập Lab kiểm thử (Deauth, Disas, SSDP)
python tools/build_lab_pcap.py

# Phân tích và chỉ rõ nguồn tấn công từ tệp .cap
python tools/wids_cli.py detect shared/sample_captures/lab_aireplay-01.cap -m ensemble -o evidence/cli_runs/pcap_alerts.json
```

### 4.3. Giám sát thời gian thực tích hợp `aircrack-ng` (trong môi trường Lab cô lập)
```bash
# Kiểm tra danh sách card Wi-Fi và chế độ hiện tại
python tools/wids_cli.py airmon --status

# Bật Monitor Mode bằng airmon-ng và khóa vào kênh của AP thử nghiệm (ví dụ kênh 6)
sudo python tools/wids_cli.py airmon --start wlan0 -c 6

# Giám sát trực tiếp (hoặc thêm cờ --auto-airmon để tự bật Monitor Mode, --hop-channels để quét đa kênh)
sudo .venv/bin/python tools/wids_cli.py live -i wlan0mon -c 6 -m ensemble -o evidence/cli_runs/live_alerts.json
```

### 4.4. Xuất toàn bộ bảng đối sánh & biểu đồ phục vụ Báo cáo
```bash
python tools/wids_cli.py benchmark
```

### 4.5. Chạy bộ kiểm thử tự động (Unit & Integration Tests)
```bash
pytest -v
```
