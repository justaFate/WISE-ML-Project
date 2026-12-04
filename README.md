# AWID3 Wireless Intrusion Detection & Source Attribution CLI (`wids`)

Hệ thống phát hiện xâm nhập mạng không dây IEEE 802.11 và truy vết nguồn gốc tấn công đa tầng dựa trên Học máy (**Machine Learning**), huấn luyện trên bộ dữ liệu chuẩn **AWID3 (CSV)**. Công cụ dòng lệnh **`wids`** sử dụng **`LightGBM`** làm mô hình nhận diện mặc định, đồng thời tích hợp sẵn khả năng chuyển đổi và đối sánh trực tiếp với **`Random Forest`** và **`MLP`** trên cả dữ liệu bảng (`CSV`/`Parquet`), tệp bắt gói (`.pcap`/`.pcapng`/`.cap`) và luồng bắt gói trực tiếp (`aircrack-ng` Monitor Mode hoặc giao diện LAN/Managed).

---

## 1. Kiến trúc hệ thống

Hệ thống tách luồng xử lý gói tin thành hai nhánh song song ngay từ tầng thu thập (`tshark` / bộ đọc CSV):

1. **Nhánh Đặc trưng Giao thức (Protocol Feature Pipeline):**
   * Giải mã đồng nhất các kiểu dữ liệu của khung tin 802.11 và TCP/IP (số thực, thập lục phân `0x...`, trường đa trị, cờ logic và từ điển phân loại tần suất cao).
   * Loại bỏ hoàn toàn địa chỉ định danh (`MAC`, `IP`, `BSSID`, `SSID`) và các trường đồng hồ phiên thu thập (`radiotap.timestamp.ts`, `frame.time`, `wlan_radio.timestamp`, `tcp.time_relative`) để chống rò rỉ dữ liệu (*Anti-Leakage*) và duy trì độ chính xác ổn định trên các card mạng khác nhau.
   * Kết hợp lớp kiểm tra ngữ cảnh giao thức có trạng thái (`WirelessContextInspector`) trên luồng trực tiếp/PCAP cho các cuộc tấn công đa khung tin (ngập lụt quản trị L2, trùng `SSID` khác `BSSID` trong `Evil_Twin`, điểm phát lạ `RogueAP`, lặp `EAPOL Replay Counter` trong `Krack`, khóa rỗng `Kr00k`, xung đột `ARP` trong `Website_spoofing` và mẫu tải trọng `SQL_Injection`).
2. **Nhánh Truy vết Nguồn gốc Đa tầng (Multi-Layer Source Attribution):**
   * Bảo toàn siêu dữ liệu định danh ở tầng Liên kết dữ liệu (`wlan.sa`, `wlan.ta`, `wlan.da`, `wlan.ra`, `wlan.bssid`, `wlan.ssid`, `eth.src`, `eth.dst`), tầng ARP (`arp.src.hw_mac`, `arp.src.proto_ipv4`) và tầng Mạng/Giao vận (`ip.src`, `ip.dst`, `ipv6.src`, `tcp/udp.port`).
   * Tự động tra cứu tên hãng sản xuất phần cứng qua cơ sở dữ liệu **IEEE OUI**, quy đổi tần số vô tuyến (`MHz`) sang kênh Wi-Fi, ước lượng khoảng cách vật lý từ cường độ sóng **RSSI (`dBm`)**, gom cụm các khung tin rời rạc thành **Sự cố (`Incident`)** và gắn cảnh báo mạo danh (**`[Mạo danh AP]`**) đối với các khung quản trị không xác thực.

---

## 2. Hiệu năng đối sánh 3 mô hình trên tập Test AWID3 (`1,123,085` khung tin)

Tập dữ liệu được chia theo trật tự thời gian nghiêm ngặt trên từng lớp (`70% Train / 15% Validation / 15% Test`):

| Mô hình | Accuracy | Macro-F1 | Weighted-F1 | Thời gian Train | Độ trễ suy luận | Vai trò trong hệ thống |
| :--- | :---: | :---: | :---: | :---: | :---: | :--- |
| **LightGBM** *(Mặc định)* | **97.85%** | **83.31%** | **97.49%** | 257.25s | 0.062 ms/gói | **Mô hình vận hành chính** — cân bằng tốt nhất trên 14 lớp và kháng trôi đồng hồ khi bắt gói thực tế |
| **MLP** | 95.36% | 80.11% | 94.14% | 146.14s | **0.005 ms/gói** | Mô hình mạng nơ-ron đối chứng tốc độ suy luận cao |
| **Random Forest** | 96.85% | 78.26% | 96.12% | 380.70s | 0.046 ms/gói | Mô hình cây tổ hợp Bagging cơ sở đối chứng |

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
│   ├── feature_pipeline.py # Chuẩn hóa đặc trưng đa kiểu & tương thích khung Ethernet/802.11
│   ├── predictor.py        # Bộ nạp và suy luận thống nhất cho LightGBM, Random Forest, MLP
│   ├── wireless_context.py # Bộ phân tích ngữ cảnh giao thức có trạng thái trên PCAP / Live
│   ├── tracer.py           # Quy kết nguồn gốc tấn công & gom cụm sự cố theo cửa sổ thời gian
│   ├── oui.py              # Tra cứu hãng phần cứng IEEE OUI & ước lượng khoảng cách RSSI
│   ├── compare.py          # Tổng hợp bảng số liệu & biểu đồ đối sánh 3 mô hình
│   ├── sample_captures/    # Tệp mẫu .cap / .pcap & bảng airodump-ng .csv phục vụ kiểm thử nhanh
│   └── test_sample.csv     # Tập mẫu chuẩn 700 khung tin cân bằng (50 khung x 14 lớp)
├── tools/
│   ├── wids_cli.py         # Giao diện dòng lệnh hợp nhất (detect, live, airmon, attacks, benchmark)
│   └── sniffer.py          # Tầng trích xuất tshark (hỗ trợ WPA2 decryption) & quản lý Monitor Mode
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

# Giám sát kết hợp giải mã WPA2 trực tiếp trên không trung cho cả tấn công L2 và L3–L7
sudo .venv/bin/wids live -i wlan0mon -c 6 --wpa-key "MatKhauWiFi:Corp-WPA2-Lab" -o evidence/cli_runs/live_alerts.json
```

### 5.4. Chạy đối sánh toàn diện 3 mô hình & kiểm thử tự động
```bash
wids benchmark
pytest -v
```
