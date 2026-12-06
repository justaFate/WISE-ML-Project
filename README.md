# AWID3 Wireless Intrusion Detection & Source Attribution CLI (`wids`)

Hệ thống phát hiện xâm nhập mạng không dây IEEE 802.11 và truy vết nguồn gốc tấn công đa tầng dựa trên Học máy (**Machine Learning**), huấn luyện trên bộ dữ liệu chuẩn **AWID3 (CSV)**. Công cụ dòng lệnh **`wids`** sử dụng **`LightGBM`** làm mô hình nhận diện mặc định, đồng thời tích hợp sẵn khả năng chuyển đổi và đối sánh trực tiếp với **`Random Forest`** và **`MLP`** trên cả dữ liệu bảng (`CSV`/`Parquet`), tệp bắt gói (`.pcap`/`.pcapng`/`.cap`) và luồng thu sóng trực tiếp (`aircrack-ng` Monitor Mode trên card USB Wi-Fi **Atheros AR9271** hoặc giao diện LAN/Managed).

---

## 1. Kiến trúc hệ thống

Hệ thống tách luồng xử lý gói tin thành hai nhánh song song ngay từ tầng thu thập (`tshark` / bộ đọc CSV):

1. **Nhánh Đặc trưng Giao thức & Cửa sổ Luồng Nhân quả (Protocol + Causal Flow-Window Pipeline):**
   * Giải mã đồng nhất 241 đặc trưng khung tin IEEE 802.11 và TCP/IP (số thực, thập lục phân `0x...`, tổng độ dài trường đa trị `wlan.tag.length`, chuỗi thứ tự Information Elements `wlan.tag`, cờ logic và từ điển phân loại tần suất cao), kết hợp 8 đặc trưng luồng nhân quả `O(1)` theo thời gian thực (`flow.src_iat`, `flow.src_pkt_rate_1s`, `flow.src_byte_rate_1s`, `flow.conv_pkt_rate_1s`, `flow.conv_mean_len_1s`, `flow.conv_std_len_1s`, `flow.src_mgmt_ratio_1s`, `flow.src_port_churn_1s`).
   * Loại bỏ hoàn toàn địa chỉ định danh (`MAC`, `IP`, `BSSID`, `SSID`, `ARP MAC/IP`), cường độ sóng phòng thí nghiệm (`wlan_radio.signal_dbm`) và các trường đồng hồ phiên thu thập (`radiotap.timestamp.ts`, `frame.time`, `wlan_radio.timestamp`, `tcp.time_relative`) để chống rò rỉ dữ liệu (*Anti-Leakage*), đồng thời tự động chuẩn hóa chiều dài `Radiotap Header` + cờ `4-byte FCS` (`radiotap.flags.fcs`) giữa các driver thu sóng khác nhau (`ath9k_htc`, `DLT_EN10MB`).
   * Tích hợp lớp kiểm chứng trạng thái tầng Liên kết IEEE 802.11 (`WirelessContextInspector`) trên luồng trực tiếp/PCAP đối với các bất thường giao thức L2 (ngưỡng tần suất ngập lụt khung quản trị tránh báo giả ngắt kết nối đơn lẻ, đối chiếu `BSSID-SSID` với `--trusted-ap` để tách bạch `Evil_Twin` và `RogueAP`, đếm lặp `EAPOL Replay Counter` cho `Krack`, và bắt khung `CCMP` rò rỉ sau ngắt kết nối cho `Kr00k`); toàn bộ phân loại tầng 3–7 hoàn toàn do mô hình Học máy đảm nhiệm.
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
│   ├── lightgbm/            # Kịch bản train.py, artifacts/ (model.joblib, metadata.json) & evidence/
│   ├── random_forest/       # Kịch bản train.py, artifacts/ & evidence/
│   └── mlp/                 # Kịch bản train.py, artifacts/ & evidence/
├── shared/
│   ├── config.py            # Cấu hình 14 nhãn AWID3, danh sách cột đặc trưng, cột truy vết & hồ sơ 13 tấn công
│   ├── dataset_splitter.py  # Chuyển đổi CSV -> Parquet & chia tập theo thời gian (Temporal Split)
│   ├── flow_features.py     # Bộ trích xuất 8 đặc trưng cửa sổ luồng nhân quả O(1) (CausalFlowExtractor)
│   ├── feature_pipeline.py  # Chuẩn hóa đặc trưng đa kiểu & tương thích khung Radiotap/FCS/Ethernet
│   ├── training_core.py     # Nền tảng nạp dữ liệu, cân bằng trọng số & tinh chỉnh ngưỡng chung cho 3 mô hình
│   ├── predictor.py         # Bộ nạp và suy luận thống nhất cho LightGBM, Random Forest, MLP
│   ├── wireless_context.py  # Bộ kiểm chứng ngữ cảnh trạng thái tầng Liên kết IEEE 802.11 trên PCAP / Live
│   ├── tracer.py            # Quy kết nguồn gốc tấn công, gom cụm chiến dịch & khử trùng lặp cảnh báo trực tiếp
│   ├── oui.py               # Tra cứu hãng phần cứng IEEE OUI & ước lượng khoảng cách RSSI
│   ├── compare.py           # Tổng hợp bảng số liệu, đối chiếu Thế hệ 1 vs Thế hệ 2 & biểu đồ đối sánh 3 mô hình
│   ├── sample_captures/     # Tệp mẫu .cap / .pcap & bảng airodump-ng .csv phục vụ kiểm thử nhanh
│   └── test_sample.csv      # Tập mẫu chuẩn 1,120 khung tin cân bằng 14 lớp phục vụ kiểm thử nhanh
├── tools/
│   ├── wids_cli.py          # Giao diện dòng lệnh hợp nhất (detect, live, airmon, attacks, benchmark)
│   ├── sniffer.py           # Tầng trích xuất tshark (WPA2 decryption) & điều khiển Monitor Mode (ath9k_htc / wlx*)
│   ├── ar9271_testbench.py  # Công cụ kiểm toán phần cứng, kiểm chuẩn khung Radiotap 2.4GHz & đo kiểm thực địa AR9271
│   └── train_all_models.py  # Trình điều phối huấn luyện đồng bộ cả 3 mô hình trong 1 lượt đọc Parquet trên Kaggle CPU
├── reports/
│   ├── REPORT_OUTLINE.md    # Đề cương chi tiết báo cáo học thuật 6 chương & ma trận bằng chứng thực nghiệm
│   ├── AR9271_TEST_PLAN.md  # Quy trình chuẩn (SOP) 5 kịch bản kiểm thử thực địa với card USB Atheros AR9271
│   └── PROJECT_PROGRESS.md  # Tổng hợp trạng thái dự án, số liệu thực nghiệm và bản đồ kỹ thuật toàn kho mã nguồn
├── comparison/              # Bảng CSV và biểu đồ PNG đối sánh hiệu năng 3 mô hình
├── evidence/                # Dữ liệu kiểm chứng thực nghiệm và kết quả chạy CLI / kiểm chuẩn AR9271
└── tests/                   # Bộ tạo gói tin kiểm thử 13 kịch bản & kiểm thử tự động pytest
```

---

## 4. Cài đặt

### 4.1. Yêu cầu nền tảng Hệ điều hành
* **Khuyến nghị tốt nhất:** Máy chạy trực tiếp **Linux** (`Ubuntu 22.04 / 24.04 LTS`, `Debian 12`, `Kali Linux`, `Linux Mint`, `Fedora` hoặc `Arch Linux`) với Python `>= 3.10`.
* **Nếu bạn đang dùng Windows hoặc macOS:**
  * Chế độ phân tích tệp tĩnh (`CSV`, `Parquet`, `.pcap`, `.cap`) và kiểm thử mô hình chạy đầy đủ trên **WSL2 (Ubuntu)**.
  * Chế độ **thu sóng trực tiếp Monitor Mode với USB Wi-Fi Atheros AR9271** yêu cầu trình điều khiển nhân `mac80211`/`ath9k_htc`, do đó cần khởi động Linux trực tiếp (*Dual-boot / Live USB*) hoặc dùng máy ảo **VMware Workstation / VirtualBox** có bật **USB 2.0/3.0 Passthrough** gán thiết bị `Qualcomm Atheros Communications AR9271 802.11n (0cf3:9271)` vào thẳng máy ảo (WSL2 không hỗ trợ Monitor Mode trực tiếp).

### 4.2. Bước 1 — Cài đặt các gói hệ thống & Firmware phần cứng

Mở Terminal và chạy lệnh tương ứng với bản phân phối Linux của bạn:

#### A. Ubuntu / Debian / Kali Linux / Linux Mint
```bash
sudo apt update
sudo DEBIAN_FRONTEND=noninteractive apt install -y \
  git curl ca-certificates \
  python3 python3-venv python3-pip \
  tshark aircrack-ng iw iproute2 wireless-tools usbutils ieee-data \
  network-manager linux-firmware
```
> **Lưu ý riêng cho Debian 12 thuần:** Nếu kho phần mềm chưa kèm firmware Atheros trong `linux-firmware`, bật nhánh `non-free-firmware` trong `/etc/apt/sources.list` rồi cài bổ sung:
> ```bash
> sudo apt install -y firmware-atheros
> ```

#### B. Fedora / RHEL / Rocky Linux
```bash
sudo dnf install -y \
  git python3 python3-pip \
  wireshark-cli aircrack-ng iw iproute wireless-tools usbutils hwdata \
  NetworkManager linux-firmware
```

#### C. Arch Linux / Manjaro
```bash
sudo pacman -Sy --needed \
  git python python-pip \
  wireshark-cli aircrack-ng iw iproute2 wireless_tools usbutils hwdata \
  networkmanager linux-firmware
```

### 4.3. Bước 2 — Tải mã nguồn & Thiết lập môi trường ảo Python (`.venv`)

```bash
git clone https://github.com/justaFate/WISE-ML-Project.git
cd WISE-ML-Project

python3 -m venv .venv
source .venv/bin/activate

python -m pip install --upgrade pip
pip install -r requirements.txt
pip install -e .
```

### 4.4. Bước 3 — Xác minh hệ thống hoạt động chuẩn xác (Không cần cắm USB Wi-Fi)

Ngay sau khi cài xong ở Bước 2, chạy lần lượt 4 lệnh dưới đây để xác nhận toàn bộ công cụ hệ thống, firmware `htc_9271`, trọng số 3 mô hình Học máy và trình phân tích `tshark` đều sẵn sàng:

```bash
# 1. Kiểm tra giao diện dòng lệnh wids và bảng đặc tả 13 loại tấn công AWID3
wids --help
wids attacks

# 2. Kiểm toán công cụ hệ thống, firmware ath9k_htc và kiểm chuẩn khung Radiotap 2.4GHz của AR9271
python tools/ar9271_testbench.py --check-env --verify-profile

# 3. Quét thử tệp bắt gói mẫu chứa đủ 13 loại tấn công kèm đối sánh 3 mô hình
wids detect shared/sample_captures/lab_multi_attacks-01.cap \
  --trusted-ap "0c:9d:92:54:fe:34=Corp-WPA2-Lab" \
  --compare-models

# 4. Chạy trọn bộ 9 bài kiểm thử tự động pytest
MPLCONFIGDIR=/tmp/mpl pytest -v
```

Nếu màn hình hiển thị các mục công cụ ở trạng thái **`SẴN SÀNG`**, độ phủ của `LIGHTGBM` đạt **`13/13`** và `pytest` báo **`9 passed`**, máy của bạn đã sẵn sàng 100%.

---

## 5. Hướng dẫn vận hành công cụ `wids` & Thực nghiệm với Atheros AR9271

> **Lưu ý khi chạy lệnh với `sudo`:** Lệnh `sudo` trên Linux mặc định dùng biến môi trường hệ thống thay vì `.venv`. Vì vậy, với các lệnh cần quyền quản trị mạng (`airmon`, `live`, `--live-smoke`), luôn gọi trực tiếp thông qua đường dẫn **`.venv/bin/wids`** hoặc **`.venv/bin/python`**.

### 5.1. Phân tích tệp tĩnh (`CSV`, `Parquet`, `.pcap`, `.pcapng`, `.cap`)
```bash
# Phân tích tập mẫu CSV 14 lớp (1,120 khung tin) bằng LightGBM và xuất báo cáo JSON + CSV
.venv/bin/wids detect shared/test_sample.csv \
  -o evidence/cli_runs/csv_alerts.json \
  --export-csv evidence/cli_runs/csv_alerts.csv

# Phân tích tệp .cap xuất từ airodump-ng kèm đối sánh trực tiếp cả 3 mô hình (LightGBM, RF, MLP)
.venv/bin/wids detect shared/sample_captures/lab_multi_attacks-01.cap \
  --trusted-ap "0c:9d:92:54:fe:34=Corp-WPA2-Lab" \
  --compare-models \
  -o evidence/cli_runs/pcap_alerts.json

# Giải mã tệp PCAP mạng WPA2-PSK (cần chứa 4 gói bắt tay EAPOL) để phát hiện tấn công tầng 3–7
.venv/bin/wids detect wpa2_capture.cap \
  --wpa-key "MatKhauWiFi:TenSSID" \
  --trusted-ap "0c:9d:92:54:fe:34=TenSSID"
```

### 5.2. Quy trình kiểm thử thực tế từng bước với USB Wi-Fi Atheros AR9271
Áp dụng cho các mẫu card chipset **Qualcomm Atheros AR9271** phổ biến như **TP-Link TL-WN722N v1** hoặc **ALFA AWUS036NHA** (xem thêm kịch bản 5 bài đo chi tiết tại [`reports/AR9271_TEST_PLAN.md`](reports/AR9271_TEST_PLAN.md)):

1. **Chuẩn bị Router / Access Point thử nghiệm nội bộ:**
   * Do Atheros AR9271 là phần cứng **đơn băng tần 2.4 GHz (`Kênh 1–13`)**, hãy cấu hình AP phòng Lab phát riêng SSID thử nghiệm (ví dụ `WISE-Lab-24G`) ở băng tần **2.4 GHz cố định** (tắt 5 GHz và tắt Smart Connect / Band Steering), khóa cứng **Kênh 6 (`2437 MHz`)**, độ rộng kênh **`20 MHz`**, bảo mật **`WPA2-PSK (AES/CCMP)`**.
2. **Cắm USB Atheros AR9271 và kiểm tra tên giao diện mạng:**
   ```bash
   lsusb | grep -i -E "0cf3:9271|atheros"
   .venv/bin/wids airmon --status
   .venv/bin/python tools/ar9271_testbench.py --check-env
   ```
   Ghi lại tên giao diện của card AR9271 (trên Ubuntu thường có dạng `wlx<12-ký-tự-MAC>`, ví dụ `wlx503eaae31fbe`, với cột `Driver / Chipset` hiển thị `Qualcomm Atheros AR9271 (2.4 GHz)`).
3. **Chuyển riêng card AR9271 sang Monitor Mode (giữ nguyên Wi-Fi Internet trên card laptop):**
   ```bash
   # Thay wlx503eaae31fbe bằng tên giao diện thực tế của bạn ở bước trên
   sudo nmcli device set wlx503eaae31fbe managed no
   sudo .venv/bin/wids airmon --start wlx503eaae31fbe -c 6
   .venv/bin/wids airmon --status
   ```
   Lúc này giao diện thu sóng sẽ chuyển sang chế độ `monitor` (thường mang tên `wlan0mon`) trên kênh `6`.
4. **Chạy kiểm thử thu sóng thụ động (`Live Smoke Test`) & giám sát thời gian thực (`wids live`):**
   ```bash
   # Đo kiểm thông số thu sóng thực tế, Radiotap Header, RSSI trung vị và độ trễ suy luận trong 30s
   sudo .venv/bin/python tools/ar9271_testbench.py \
     --live-smoke -i wlan0mon -c 6 --duration 30 \
     --trusted-ap "0c:9d:92:54:fe:34=WISE-Lab-24G" \
     -o evidence/ar9271_live_smoke.json

   # Giám sát trực tiếp các tấn công tầng Liên kết L2 (lọc bỏ khung nhiễu hỏng CRC vô tuyến)
   sudo .venv/bin/wids live -i wlan0mon -c 6 \
     --trusted-ap "0c:9d:92:54:fe:34=WISE-Lab-24G" \
     -Y "!(radiotap.flags.badfcs == 1)" \
     --alert-cooldown 10 \
     -o evidence/ar9271_live_l2.json

   # Giám sát đa tầng L2–L7 kết hợp giải mã trực tiếp WPA2-PSK (bật lệnh này trước rồi kết nối lại Wi-Fi trên điện thoại/laptop Lab để bắt đủ 4 gói bắt tay EAPOL)
   sudo .venv/bin/wids live -i wlan0mon -c 6 \
     --wpa-key "MatKhauLab:WISE-Lab-24G" \
     --trusted-ap "0c:9d:92:54:fe:34=WISE-Lab-24G" \
     -Y "!(radiotap.flags.badfcs == 1)" \
     --alert-cooldown 10 \
     -o evidence/ar9271_live_wpa2.json
   ```
   *(Nhấn `Ctrl+C` bất kỳ lúc nào để kết thúc phiên giám sát trực tiếp và xuất tệp tổng hợp sự cố JSON).*
5. **Khôi phục card AR9271 về chế độ Managed bình thường sau khi kết thúc:**
   ```bash
   sudo .venv/bin/wids airmon --stop wlan0mon
   sudo nmcli device set wlx503eaae31fbe managed yes
   .venv/bin/wids airmon --status
   ```

### 5.3. Tổng hợp bảng đối sánh định lượng & Huấn luyện lại từ đầu trên Kaggle CPU
```bash
# Tái tạo toàn bộ bảng CSV và biểu đồ đối sánh 3 mô hình vào thư mục comparison/
.venv/bin/wids benchmark

# Huấn luyện đồng bộ cả 3 mô hình trên Kaggle CPU từ bộ dữ liệu Parquet gốc
python -u tools/train_all_models.py --data-dir /kaggle/input/awid3-parquet
```

---

## 6. Xử lý sự cố thường gặp (Troubleshooting)

| Triệu chứng gặp phải | Nguyên nhân | Cách khắc phục |
| :--- | :--- | :--- |
| `sudo: wids: command not found` | `sudo` không kế thừa biến `PATH` của môi trường ảo `.venv` | Chạy bằng đường dẫn trực tiếp: `sudo .venv/bin/wids ...` |
| Cắm USB AR9271 nhưng `wids airmon --status` chưa hiện card | Thiếu firmware `htc_9271` hoặc chưa gán USB vào máy ảo | Kiểm tra `lsusb` (phải có `0cf3:9271`) và `sudo dmesg \| grep -i ath9k`; cài gói `linux-firmware` / `firmware-atheros` rồi rút cắm lại USB |
| Báo lỗi khi đặt kênh `36`, `44`, `149` trên AR9271 | Chipset Atheros AR9271 chỉ hỗ trợ băng tần **2.4 GHz** (`Kênh 1–13`) | Đặt kênh trong khoảng `1–13` (ví dụ `-c 6`) và tắt băng tần 5 GHz trên Router thử nghiệm |
| Đã truyền `--wpa-key` nhưng chưa thấy giải mã lưu lượng `IP/HTTP` | Cảm biến chưa bắt được 4 bản tin `EAPOL 4-Way Handshake` đầu phiên | Giữ `wids live` đang chạy trên đúng kênh của AP, sau đó tắt rồi bật lại Wi-Fi trên thiết bị Client thử nghiệm để thu trọn `EAPOL M1–M4` |
| Giao diện tự động quay về `managed` khi đang thu sóng | `NetworkManager` can thiệp vào card USB | Chạy `sudo nmcli device set <ten_wlx> managed no` trước khi bật `airmon --start` |
