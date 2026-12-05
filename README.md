# AWID3 Wireless Intrusion Detection & Source Attribution CLI (`wids`)

Hệ thống phát hiện xâm nhập mạng không dây IEEE 802.11 và truy vết nguồn gốc tấn công đa tầng dựa trên Học máy (**Machine Learning**), huấn luyện trên bộ dữ liệu chuẩn **AWID3 (CSV)**. Công cụ dòng lệnh **`wids`** sử dụng **`LightGBM`** làm mô hình nhận diện mặc định, đồng thời tích hợp sẵn khả năng chuyển đổi và đối sánh trực tiếp với **`Random Forest`** và **`MLP`** trên cả dữ liệu bảng (`CSV`/`Parquet`), tệp bắt gói (`.pcap`/`.pcapng`/`.cap`) và luồng bắt gói trực tiếp (`aircrack-ng` Monitor Mode hoặc giao diện LAN/Managed).

---

## 1. Kiến trúc hệ thống

Hệ thống tách luồng xử lý gói tin thành hai nhánh song song ngay từ tầng thu thập (`tshark` / bộ đọc CSV):

1. **Nhánh Đặc trưng Giao thức & Cửa sổ Luồng Nhân quả (Protocol + Causal Flow-Window Pipeline):**
   * Giải mã đồng nhất 241 đặc trưng khung tin IEEE 802.11 và TCP/IP (số thực, thập lục phân `0x...`, tổng độ dài trường đa trị `wlan.tag.length`, chuỗi thứ tự Information Elements `wlan.tag`, cờ logic và từ điển phân loại tần suất cao), đồng thời trích xuất 8 đặc trưng luồng nhân quả `O(1)` theo thời gian thực (`flow.src_iat`, `flow.src_pkt_rate_1s`, `flow.src_byte_rate_1s`, `flow.conv_pkt_rate_1s`, `flow.conv_mean_len_1s`, `flow.conv_std_len_1s`, `flow.src_mgmt_ratio_1s`, `flow.src_port_churn_1s`).
   * Loại bỏ hoàn toàn địa chỉ định danh (`MAC`, `IP`, `BSSID`, `SSID`, `ARP MAC/IP`) và các trường đồng hồ phiên thu thập (`radiotap.timestamp.ts`, `frame.time`, `wlan_radio.timestamp`, `tcp.time_relative`) để chống rò rỉ dữ liệu (*Anti-Leakage*) và duy trì độ chính xác ổn định trên các card mạng khác nhau.
   * Kết hợp lớp kiểm chứng trạng thái tầng Liên kết IEEE 802.11 (`WirelessContextInspector`) trên luồng trực tiếp/PCAP đối với các bất thường giao thức L2 (ngập lụt quản trị, trùng `SSID` khác `BSSID` trong `Evil_Twin`, điểm phát lạ đối chiếu `--trusted-ap`, lặp `EAPOL Replay Counter` trong `Krack`, và rò rỉ khung CCMP khóa rỗng sau Disassociation của `Kr00k`); toàn bộ phân loại tầng 3–7 hoàn toàn do mô hình Học máy đảm nhiệm.
2. **Nhánh Truy vết Nguồn gốc & Gom cụm Chiến dịch Đa tầng (Multi-Layer Attribution & Session Grouping):**
   * Bảo toàn siêu dữ liệu định danh ở tầng Liên kết dữ liệu (`wlan.sa`, `wlan.ta`, `wlan.da`, `wlan.ra`, `wlan.bssid`, `wlan.ssid`, `eth.src`, `eth.dst`), tầng ARP (`arp.src.hw_mac`, `arp.src.proto_ipv4`) và tầng Mạng/Giao vận (`ip.src`, `ip.dst`, `ipv6.src`, `tcp/udp.port`).
   * Tự động tra cứu tên hãng sản xuất phần cứng qua cơ sở dữ liệu **IEEE OUI**, quy đổi tần số vô tuyến (`MHz`) sang kênh Wi-Fi, ước lượng khoảng cách vật lý từ cường độ sóng **RSSI (`dBm`)**, gom cụm các khung tin rời rạc thành **Chiến dịch/Sự cố (`Incident`)** theo khóa phiên `(attack, bssid/source_ip)` kèm lọc nhiễu đơn khung (`--min-frames`), hợp nhất cảnh báo liên lô khi bắt sống (`LiveIncidentMerger` với `--alert-cooldown`) và gắn cảnh báo mạo danh (**`[Mạo danh AP]`**) đối với các khung quản trị không xác thực.

---

## 2. Hiệu năng đối sánh 3 mô hình trên tập Test AWID3 (`1,123,085` khung tin)

Tập dữ liệu được chia theo trật tự thời gian nghiêm ngặt trên từng lớp (`70% Train / 15% Validation / 15% Test`) trên cùng không gian **249 đặc trưng** (`241` đặc trưng giao thức chống rò rỉ MAC/RSSI/Clock + `8` đặc trưng cửa sổ luồng nhân quả `1s`):

| Mô hình | Accuracy | Macro-F1 | Weighted-F1 | Độ lệch khi khử Clock | Thời gian Train | Độ trễ suy luận | Vai trò trong hệ thống |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :--- |
| **LightGBM** *(Mặc định)* | **96.33%** | **80.30%** | **96.24%** | **0.00%** | **163.83s** | 0.040 ms/gói | **Mô hình vận hành chính** — dẫn đầu Macro-F1 (`RogueAP` 100%, `SSDP` 100%, `SSH` 99.89%, `Website_spoofing` 99.52%, `Deauth` 99.38%, `Botnet` 99.20%, `Malware` 98.07%) và phát hiện đủ **13/13** kịch bản trên `.cap` |
| **Random Forest** | 96.17% | 76.65% | 96.10% | **0.00%** | 173.59s | 0.067 ms/gói | Mô hình cây tổ hợp Bagging đối chứng (`Malware` 97.29%, `SQL_Injection` 58.08%) |
| **MLP** | 95.50% | 75.26% | 95.35% | -0.54% | 393.56s | **0.009 ms/gói** | Mô hình mạng nơ-ron đa tầng đối chứng tốc độ suy luận cao |

---

## 3. Cấu trúc thư mục

```text
├── models/
│   ├── lightgbm/           # Kịch bản train.py, artifacts/ (model.joblib, metadata.json) & evidence/
│   ├── random_forest/      # Kịch bản train.py, artifacts/ & evidence/
│   └── mlp/                # Kịch bản train.py, artifacts/ & evidence/
├── shared/
│   ├── config.py           # Cấu hình 14 nhãn AWID3, danh sách cột đặc trưng, cột truy vết & hồ sơ 13 tấn công
│   ├── dataset_splitter.py # Chuyển đổi CSV -> Parquet & chia tập theo thời gian (Temporal Split)
│   ├── flow_features.py    # Bộ trích xuất 8 đặc trưng cửa sổ luồng nhân quả O(1) (CausalFlowExtractor)
│   ├── feature_pipeline.py # Chuẩn hóa đặc trưng đa kiểu & tương thích khung Ethernet/802.11
│   ├── training_core.py    # Nền tảng nạp dữ liệu, cân bằng trọng số & tinh chỉnh ngưỡng chung cho 3 mô hình
│   ├── predictor.py        # Bộ nạp và suy luận thống nhất cho LightGBM, Random Forest, MLP
│   ├── wireless_context.py # Bộ kiểm chứng ngữ cảnh trạng thái tầng Liên kết IEEE 802.11 trên PCAP / Live
│   ├── tracer.py           # Quy kết nguồn gốc tấn công, gom cụm chiến dịch & khử trùng lặp cảnh báo trực tiếp
│   ├── oui.py              # Tra cứu hãng phần cứng IEEE OUI & ước lượng khoảng cách RSSI
│   ├── compare.py          # Tổng hợp bảng số liệu, đối chiếu Thế hệ 1 vs Thế hệ 2 & biểu đồ đối sánh 3 mô hình
│   ├── sample_captures/    # Tệp mẫu .cap / .pcap & bảng airodump-ng .csv phục vụ kiểm thử nhanh
│   └── test_sample.csv     # Tập mẫu chuẩn các phân đoạn liên tục phục vụ kiểm thử nhanh
├── tools/
│   ├── wids_cli.py         # Giao diện dòng lệnh hợp nhất (detect, live, airmon, attacks, benchmark)
│   ├── sniffer.py          # Tầng trích xuất tshark (hỗ trợ WPA2 decryption) & quản lý Monitor Mode
│   └── train_all_models.py # Trình điều phối huấn luyện đồng bộ cả 3 mô hình trong 1 lượt đọc Parquet trên Kaggle CPU
├── comparison/             # Bảng CSV và biểu đồ PNG đối sánh hiệu năng 3 mô hình
├── evidence/               # Dữ liệu kiểm chứng thực nghiệm và kết quả chạy CLI
└── tests/                  # Bộ tạo gói tin kiểm thử 13 kịch bản & kiểm thử tự động pytest
```

---

## 4. Cài đặt

Yêu cầu hệ thống: Python `>= 3.10`, `tshark` (Wireshark CLI), và tùy chọn bộ công cụ `aircrack-ng`, `iw` khi vận hành trực tiếp trên card Wi-Fi Monitor Mode.

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
pip install --no-build-isolation --no-deps -e .
```

---

## 5. Hướng dẫn vận hành công cụ `wids`

### 5.1. Tra cứu danh mục 13 loại tấn công & chế độ thu thập tương ứng
```bash
wids attacks
```

### 5.2. Phân tích tệp CSV / Parquet hoặc tệp bắt gói `.pcap` / `.pcapng` / `.cap`
```bash
# Sử dụng mô hình mặc định (LightGBM) kèm xuất báo cáo sự cố JSON và CSV
wids detect shared/test_sample.csv -o evidence/cli_runs/csv_alerts.json --export-csv evidence/cli_runs/csv_alerts.csv

# Quét tệp .cap (chuẩn xuất từ airodump-ng -w) và chạy đối sánh cả 3 mô hình ngay trên tệp đầu vào
wids detect shared/sample_captures/lab_multi_attacks-01.cap --compare-models -o evidence/cli_runs/pcap_alerts.json

# Giải mã tệp PCAP mạng WPA2 để phát hiện các tấn công tầng 3–7 (SSH, Botnet, Malware, SQLi, SSDP, Website_spoofing)
wids detect wpa2_traffic.pcap --wpa-key "MatKhauWiFi:TenSSID" --trusted-ap "0c:9d:92:54:fe:34=TenSSID"
```

### 5.3. Giám sát thời gian thực tích hợp `aircrack-ng` (Monitor Mode & Managed LAN)
```bash
# Kiểm tra danh sách giao diện mạng không dây / LAN hiện có
wids airmon --status

# Bật Monitor Mode và khóa vào kênh mục tiêu (ví dụ kênh 6)
sudo wids airmon --start wlan0 -c 6

# Giám sát trực tiếp các tấn công L2 (Deauth, Disas, (Re)Assoc, RogueAP, Evil_Twin, Krack)
sudo .venv/bin/wids live -i wlan0mon -c 6 --trusted-ap "0c:9d:92:54:fe:34=Corp-WPA2-Lab"

# Giám sát kết hợp giải mã WPA2 trực tiếp trên không trung và hợp nhất cảnh báo định kỳ mỗi 10s
sudo .venv/bin/wids live -i wlan0mon -c 6 --wpa-key "MatKhauWiFi:Corp-WPA2-Lab" --alert-cooldown 10 -o evidence/cli_runs/live_alerts.json
```

### 5.4. Huấn luyện đồng bộ cả 3 mô hình trên Kaggle CPU (Generation-2 Causal Flow Pipeline)
```bash
# Đọc train/val/test.parquet 1 lần duy nhất, huấn luyện công bằng LightGBM + Random Forest + MLP
# và đóng gói toàn bộ model.joblib + evidence + comparison vào /kaggle/working/wids_v2_outputs.zip
python -u tools/train_all_models.py --data-dir /kaggle/input/awid3-parquet
```

### 5.5. Chạy đối sánh toàn diện 3 mô hình & kiểm thử tự động
```bash
wids benchmark
pytest -v
```
