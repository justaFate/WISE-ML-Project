# KỊCH BẢN KIỂM THỬ THỰC ĐỊA HỆ THỐNG WIDS VỚI CARD THU SÓNG ATHEROS AR9271

> **Mục đích tài liệu:** Quy trình chuẩn (SOP) hướng dẫn thiết lập phòng thử nghiệm cô lập, vận hành cảm biến thu sóng thụ động **Qualcomm Atheros AR9271 (`ath9k_htc`)**, đo kiểm khả năng phát hiện — truy vết nguồn gốc đa tầng của công cụ `wids` và thu thập bộ minh chứng thực nghiệm phục vụ **Chương 5 (Mục 5.4.3)** trong báo cáo đồ án.

---

## 1. ĐẶC TẢ KỸ THUẬT ATHEROS AR9271 & TƯƠNG THÍCH KIẾN TRÚC THẾ HỆ 2

Các mẫu USB Wi-Fi sử dụng chipset **Qualcomm Atheros AR9271** phổ biến (như **TP-Link TL-WN722N v1.x**, **ALFA AWUS036NHA**) có các đặc trưng vật lý và driver Linux tác động trực tiếp tới cách thiết kế kịch bản đo kiểm:

| Thông số kỹ thuật | Đặc tính trên Atheros AR9271 | Giải pháp tương thích đã tích hợp trong `wids` |
| :--- | :--- | :--- |
| **USB VID:PID & Driver** | `0cf3:9271` / Driver nhân Linux `ath9k_htc` | Tự động nhận diện qua `sysfs` trong `wids airmon --status` và `tools/ar9271_testbench.py --check-env`. |
| **Firmware yêu cầu** | `htc_9271-1.4.0.fw(.zst)` trong `/lib/firmware/ath9k_htc/` | Cung cấp sẵn trong gói `linux-firmware` / `firmware-atheros`, tự động nạp qua `udev` khi cắm thiết bị; kiểm tra tự động qua `--check-env`. |
| **Băng tần hoạt động** | **Đơn băng tần 2.4 GHz** (`IEEE 802.11b/g/n`, Kênh `1–13`, `2412–2472 MHz`) | Bộ lọc an toàn chặn cấu hình nhầm kênh 5 GHz (`> 14`); AP phòng Lab bắt buộc cấu hình phát cố định trên băng tần **2.4 GHz**. |
| **Cấu trúc `Radiotap` & `FCS`** | Header `Radiotap` dài `18–26 bytes` kèm cờ `RADIOTAP_F_FCS (0x10)` gắn đuôi `4-byte FCS` cuối khung 802.11 (khác mức `56/64 bytes` của AWID3) | Pipeline Thế hệ 2 loại bỏ hoàn toàn đặc trưng phần cứng/tần số (`EXCLUDED_HARDWARE_FEATURES`) và tự động bù trừ `radiotap.length` + `radiotap.flags.fcs` trong `adapt_ethernet_row_if_needed`, giữ nguyên **13/13 lớp phát hiện** trên `LightGBM`. |
| **Tên giao diện trên Ubuntu** | Chuẩn `systemd` đặt tên `wlx<12-ký-tự-MAC>` (đủ trần 15 ký tự của nhân Linux) nên `airmon-ng` đổi thành `wlan0mon` | `AircrackMonitorManager.start_monitor_mode()` tự động theo dõi giao diện `monitor` mới sinh ra và đối chiếu tiền tố MAC gốc. |

---

## 2. KIẾN TRÚC PHÒNG LAB CÔ LẬP & QUY TẮC AN TOÀN DIỄN TẬP (RoE)

### 2.1. Quy tắc An toàn & Đạo đức Nghiên cứu (Rules of Engagement — RoE)
1. **Cô lập hoàn toàn môi trường thử nghiệm:** Toàn bộ quá trình kiểm thử chỉ được thực hiện trên Access Point và các thiết bị đầu cuối thuộc quyền sở hữu của nhóm nghiên cứu với SSID riêng biệt (`WISE-Lab-24G`), đặt trong phòng kín và không kết nối chung với mạng Wi-Fi công cộng/nhà trường.
2. **Cảm biến WIDS thu thập thụ động 100% (`Passive Monitor Mode`):** Card Atheros AR9271 gắn trên máy trạm WIDS chỉ hoạt động ở chế độ lắng nghe vô tuyến thụ động qua `tshark`, không phát sóng gây nhiễu sang các kênh lân cận.
3. **Kiểm soát danh sách tin cậy (`--trusted-ap`) và khóa giải mã nội bộ (`--wpa-key`):** Chỉ cung cấp khóa WPA2-PSK của chính AP phòng Lab để đánh giá khả năng giải mã lưu lượng tầng 3–7 hợp pháp.

### 2.2. Sơ đồ Bố trí Thiết bị Thực nghiệm (Testbed Topology)

```mermaid
flowchart LR
    subgraph LAB["Phòng Lab Cô lập 2.4 GHz (Kênh 6 - 2437 MHz)"]
        AP["Lab Access Point<br/>SSID: WISE-Lab-24G<br/>WPA2-PSK (CCMP/AES), 20MHz"]
        STA["Client Hợp pháp (STA 1)<br/>Laptop / Smartphone<br/>Sinh lưu lượng nền & bắt tay EAPOL"]
        AUX["Thiết bị Phụ trợ Lab (STA 2 / Hotspot)<br/>Kiểm thử AP lạ, AP trùng SSID,<br/>luồng dịch vụ nội bộ & phát lại mẫu"]
    end

    subgraph SENSOR["Máy trạm Giám sát WIDS (Linux)"]
        AR["USB Atheros AR9271<br/>(ath9k_htc - Monitor Mode: wlan0mon)"]
        CLI["Công cụ wids & ar9271_testbench<br/>LightGBM + WirelessContextInspector<br/>+ LiveIncidentMerger"]
    end

    STA <-->|"Khung 802.11 + WPA2 Data"| AP
    AUX <-->|"Tín hiệu vô tuyến 2.4 GHz"| AP
    AP -.->|"Thu sóng thụ động (Radiotap + RSSI)"| AR
    STA -.->|"Thu sóng thụ động"| AR
    AUX -.->|"Thu sóng thụ động"| AR
    AR --> CLI
```

### 2.3. Cấu hình Chuẩn cho Access Point Phòng Lab
* **SSID:** `WISE-Lab-24G`
* **Chế độ vô tuyến:** Chỉ bật **2.4 GHz** (`802.11n/g`), **tắt hoàn toàn 5 GHz và tắt Smart Connect / Band Steering** để đảm bảo mọi thiết bị trong phòng Lab đều truyền trên băng tần mà AR9271 giám sát được.
* **Kênh cố định:** **Kênh 6 (`2437 MHz`)**, độ rộng kênh **`20 MHz`** (tránh nhảy kênh tự động hoặc ghép kênh `40 MHz` gây rớt khung khi bắt gói).
* **Bảo mật:** `WPA2-Personal (PSK)`, thuật toán mã hóa bắt buộc **`AES / CCMP`** (không dùng TKIP hỗn hợp), mật khẩu thử nghiệm ví dụ: `WiseLab2026!`.
* **Ghi lại địa chỉ BSSID của AP** (in dưới đáy router hoặc xem qua `airodump-ng`, ví dụ `0c:9d:92:54:fe:34`).

---

## 3. QUY TRÌNH KHỞI TẠO & KIỂM CHUẨN CẢM BIẾN ATHEROS AR9271

### Bước 1: Kiểm toán môi trường & Kiểm chuẩn tương thích khung `ath9k_htc` trước khi cắm card
Chạy công cụ kiểm chuẩn tự động để xác nhận `tshark`, `airmon-ng`, `iw`, firmware `htc_9271` và kiểm chứng cả 3 mô hình trên định dạng khung `26-byte Radiotap + 4-byte FCS` đặc trưng của AR9271:

```bash
.venv/bin/python tools/ar9271_testbench.py --check-env --verify-profile -o evidence/ar9271_preflight_report.json
```

### Bước 2: Cắm USB Atheros AR9271 và xác nhận giao diện phần cứng
1. Cắm card Atheros AR9271 trực tiếp vào cổng USB 2.0/3.0 (nếu chạy máy ảo, bật USB Passthrough cho thiết bị `0cf3:9271 Qualcomm Atheros Communications AR9271 802.11n`).
2. Kiểm tra nhận diện driver `ath9k_htc` và tên giao diện (`wlx...` hoặc `wlan0`):

```bash
.venv/bin/wids airmon --status
.venv/bin/python tools/ar9271_testbench.py --check-env
```

> **Kỳ vọng:** Cột `Driver / Chipset` hiển thị màu xanh **`Qualcomm Atheros AR9271 (2.4 GHz)`** kèm tên hãng sản xuất từ cơ sở dữ liệu IEEE OUI (`TP-Link Technologies` hoặc `Alfa Network Inc.`).

### Bước 3: Chuyển riêng card AR9271 sang Monitor Mode trên Kênh 6
> **Lưu ý quan trọng:** Không dùng `--kill-conflicting` nếu bạn muốn giữ kết nối Internet/Wi-Fi trên card tích hợp sẵn trong laptop (`wlp2s0`). Thay vào đó, chỉ tháo quyền quản lý của `NetworkManager` trên riêng giao diện USB `wlx<MAC>` rồi bật Monitor Mode:

```bash
# Thay wlx503eaae31fbe bằng tên giao diện thực tế từ lệnh 'wids airmon --status'
sudo nmcli device set wlx503eaae31fbe managed no
sudo .venv/bin/wids airmon --start wlx503eaae31fbe -c 6
.venv/bin/wids airmon --status
```

Sau lệnh trên, giao diện thu sóng sẽ ở trạng thái `monitor` (thường mang tên `wlan0mon` hoặc giữ nguyên tên `wlx...` ở chế độ `monitor`) và khóa cứng tại **kênh 6**.

### Bước 4: Đo kiểm Thu sóng Thụ động (`Passive Live Smoke Test`)
Chạy phiên thu sóng 30 giây trên kênh 6 để đo tốc độ bắt gói thực tế, phân bố khung `Management/Control/Data`, kích thước `Radiotap Header`, độ trễ suy luận `LightGBM` và độ chính xác đo `RSSI`:

```bash
sudo .venv/bin/python tools/ar9271_testbench.py \
  --live-smoke -i wlan0mon -c 6 --duration 30 \
  --trusted-ap "0c:9d:92:54:fe:34=WISE-Lab-24G" \
  -o evidence/ar9271_live_smoke.json
```

---

## 4. NĂM KỊCH BẢN ĐO KIỂM CHỨC NĂNG & NGHIỆM THU THỰC ĐỊA

### Kịch bản 1 — Đo Đường cơ sở Lưu lượng Sạch & Kháng Báo giả Ngắt kết nối Đơn lẻ (`Normal Baseline & Zero-FP`)
* **Mục tiêu học thuật:** Chứng minh hệ thống không sinh cảnh báo giả (`False Positive = 0`) trên lưu lượng Wi-Fi làm việc bình thường và không nhầm lẫn sự kiện người dùng ngắt kết nối Wi-Fi hợp lệ (`single Deauth/Disas frame`) thành tấn công ngập lụt.
* **Cách thực hiện an toàn:**
  1. Khởi chạy `wids live` giám sát kênh 6 trong `90 giây`, kết hợp bộ lọc loại bỏ khung nhiễu hỏng CRC vô tuyến (`!(radiotap.flags.badfcs == 1)`):
     ```bash
     sudo .venv/bin/wids live -i wlan0mon -c 6 --duration 90 \
       --trusted-ap "0c:9d:92:54:fe:34=WISE-Lab-24G" \
       -Y "!(radiotap.flags.badfcs == 1)" \
       -o evidence/ar9271_scn1_normal_baseline.json
     ```
  2. Trên `STA 1` (điện thoại/laptop đã kết nối `WISE-Lab-24G`): duyệt web thông thường trong 45 giây, sau đó **tắt Wi-Fi rồi bật kết nối lại 2 lần** (sinh ra các khung `Deauthentication`/`Disassociation` hợp pháp đơn lẻ dưới ngưỡng `8 khung / 5 giây` của `WirelessContextInspector` và các phiên bắt tay `EAPOL 4-Way Handshake` hợp lệ).
* **Tiêu chí đạt:** Không xuất hiện cảnh báo giả `Deauth`, `Disas` hay `Krack` từ thao tác ngắt/kết nối lại hợp lệ của người dùng.

---

### Kịch bản 2 — Kiểm chứng Nhận diện Điểm truy cập Trái phép (`RogueAP`) & Giả mạo SSID (`Evil_Twin`)
* **Mục tiêu học thuật:** Kiểm chứng sự phối hợp giữa mô hình `LightGBM`, bộ đệm `BssidSsidCache` (tương thích TShark 4.x) và danh sách `--trusted-ap` trong việc tách bạch chính xác `RogueAP` và `Evil_Twin`, đồng thời kiểm tra tra cứu hãng phần cứng IEEE OUI.
* **Cách thực hiện an toàn (100% hợp pháp bằng tính năng Mobile Hotspot):**
  1. Khởi chạy `wids live` trên kênh 6 (hoặc bật `--hop-channels` quét toàn bộ 13 kênh 2.4 GHz nếu Hotspot điện thoại tự chọn kênh khác):
     ```bash
     sudo .venv/bin/wids live -i wlan0mon --hop-channels --duration 120 \
       --trusted-ap "0c:9d:92:54:fe:34=WISE-Lab-24G" \
       --alert-cooldown 10 \
       -o evidence/ar9271_scn2_rogue_eviltwin.json
     ```
  2. **Pha 2A (`RogueAP`):** Bật điểm phát sóng cá nhân (*Personal Hotspot* 2.4 GHz) trên một điện thoại thử nghiệm trong phòng Lab với tên mạng mới `Lab-Unauthorized-Test` trong 30 giây rồi tắt.
  3. **Pha 2B (`Evil_Twin`):** Đổi tên *Personal Hotspot* 2.4 GHz trên điện thoại thử nghiệm trùng khít với SSID của AP phòng Lab là `WISE-Lab-24G` (chế độ mở hoặc mật khẩu riêng, không kết nối thiết bị bên ngoài vào), bật trong 30 giây rồi tắt.
* **Tiêu chí đạt:**
  * Pha 2A ghi nhận sự cố **`RogueAP`** kèm đúng địa chỉ BSSID của điện thoại, kênh phát sóng và ghi chú *"Access Point ... không nằm trong danh sách AP tin cậy"*.
  * Pha 2B ghi nhận sự cố **`Evil_Twin`** mức độ **`CRITICAL`**, gắn cờ mạo danh và ghi chú *"BSSID lạ ... phát trùng SSID tin cậy 'WISE-Lab-24G'"*.

---

### Kịch bản 3 — Thực nghiệm Độ chính xác Ước lượng Cự ly Vật lý từ `RSSI (dBm)` trên Atheros AR9271
* **Mục tiêu học thuật:** Cung cấp bảng số liệu thực nghiệm thực tế cho Chương 5 về độ chính xác quy kết vị trí vật lý qua cường độ tín hiệu thu (`radiotap.dbm_antsignal`) của anten `2–5 dBi` trên card AR9271 mà không làm ảnh hưởng đến điểm phân loại của mô hình Học máy (do `RSSI` chỉ đi qua Luồng 2 — Truy vết siêu dữ liệu, đã bị loại khỏi Luồng 1 — Vector đặc trưng 249 chiều).
* **Cách thực hiện:**
  Đặt thiết bị phát thử nghiệm (Hotspot Pha 2A ở Kịch bản 2) lần lượt tại **3 mốc khoảng cách đo bằng thước dây** so với anten Atheros AR9271 trong tầm nhìn thẳng (*Line-of-Sight*):
  1. **Mốc 1 (`1.5 mét`):** Kỳ vọng `RSSI` trung vị khoảng `-32 dBm` đến `-44 dBm` → nhãn cự ly **`Rất gần (< 3m)`**.
  2. **Mốc 2 (`5.0 mét`):** Kỳ vọng `RSSI` trung vị khoảng `-46 dBm` đến `-60 dBm` → nhãn cự ly **`Gần (3m - 10m)`**.
  3. **Mốc 3 (`12.0 mét` hoặc cách 1 tường gạch):** Kỳ vọng `RSSI` trung vị khoảng `-62 dBm` đến `-75 dBm` → nhãn cự ly **`Trung bình (10m - 25m)`**.
* **Dữ liệu thu được:** Lập bảng đối chiếu `Khoảng cách thực tế (m)` — `RSSI trung vị AR9271 (dBm)` — `Độ lệch chuẩn RSSI` — `Nhãn cự ly ước lượng của wids` để đưa thẳng vào **Mục 5.4.3**.

---

### Kịch bản 4 — Kiểm chứng Giải mã Trực tiếp Lưu lượng WPA2-PSK (`--wpa-key`) & Giám sát Đa tầng L3–L7
* **Mục tiêu học thuật:** Chứng minh công cụ `wids` kết hợp AR9271 giải mã trực tiếp khung dữ liệu mã hóa `WPA2-CCMP` thông qua cơ chế `uat:80211_keys` của `tshark` để kiểm tra luồng giao thức tầng Mạng và Ứng dụng (`L3–L7`) kèm khử trùng lặp cảnh báo liên lô `LiveIncidentMerger`.
* **Nguyên lý bắt buộc khi thu gói giải mã WPA2:**
  Để giải mã được khung dữ liệu `CCMP` của một phiên kết nối, cảm biến AR9271 **bắt buộc phải thu được trọn bộ 4 bản tin bắt tay `EAPOL 4-Way Handshake` (`M1`–`M4`)** ngay tại thời điểm `STA 1` kết nối vào `WISE-Lab-24G` (từ đó `tshark` mới dẫn xuất được khóa phiên tạm thời `PTK` từ `PSK:SSID`).
* **Trình tự thao tác chuẩn (4 bước):**
  1. **Bước 4.1:** Tắt tạm thời Wi-Fi trên `STA 1`.
  2. **Bước 4.2:** Khởi chạy `wids live` (hoặc ghi đồng thời tệp `.cap` bằng `tshark`/`airodump-ng` trên `wlan0mon` khóa cứng kênh 6) kèm tham số `--wpa-key`:
     ```bash
     sudo .venv/bin/wids live -i wlan0mon -c 6 --duration 120 \
       --wpa-key "WiseLab2026!:WISE-Lab-24G" \
       --trusted-ap "0c:9d:92:54:fe:34=WISE-Lab-24G" \
       -Y "!(radiotap.flags.badfcs == 1)" \
       -o evidence/ar9271_scn4_wpa2_decryption.json
     ```
  3. **Bước 4.3:** Bật lại Wi-Fi trên `STA 1` để kết nối vào `WISE-Lab-24G` (đảm bảo AR9271 thu trọn `EAPOL M1–M4`). Có thể kiểm tra nhanh bằng mắt nếu thấy các trường `ip.src` / `dns.qry.name` được giải mã trong log.
  4. **Bước 4.4:** Phát sinh các phiên kiểm thử dịch vụ nội bộ được cấp phép giữa `STA 1` và máy chủ dịch vụ giả lập nội bộ (`STA 2` chạy container dịch vụ web/UPnP/SSH cục bộ trong mạng LAN `WISE-Lab-24G`) hoặc phân tích lại tệp `.cap` thu được kèm cờ đối sánh 3 mô hình:
     ```bash
     .venv/bin/wids detect lab_wpa2_session-01.cap \
       --wpa-key "WiseLab2026!:WISE-Lab-24G" \
       --trusted-ap "0c:9d:92:54:fe:34=WISE-Lab-24G" \
       --compare-models \
       -o evidence/ar9271_wpa2_compare_models.json \
       --export-csv evidence/ar9271_wpa2_incidents.csv
     ```
* **Tiêu chí đạt:**
  * Xác nhận giải mã thành công trường `ip.src:port` -> `ip.dst:port` ngay từ luồng bắt sóng thụ động Monitor Mode của AR9271.
  * Xác nhận `LiveIncidentMerger` gộp các lô liên tiếp cùng khóa `(attack, bssid/source_ip)` thành một mã sự cố duy nhất (`INC-0001`), tuân thủ chu kỳ `--alert-cooldown 10s` không gây tràn màn hình console.

---

### Kịch bản 5 — Đối sánh Trực tiếp 3 Mô hình (`LightGBM`, `Random Forest`, `MLP`) trên Tệp Bắt Gói Chuẩn AR9271
* **Mục tiêu học thuật:** Đo kiểm định lượng tốc độ suy luận (`ms/gói`), số lượng sự cố và độ phủ nhận diện giữa 3 kiến trúc Học máy trên dữ liệu thu từ định dạng `Radiotap 26-byte + FCS` của Atheros AR9271.
* **Lệnh thực thi:**
  ```bash
  # Trên tệp .cap thực tế thu từ airodump-ng + AR9271:
  .venv/bin/wids detect <duong_dan_file_ar9271.cap> \
    --trusted-ap "0c:9d:92:54:fe:34=WISE-Lab-24G" \
    --compare-models \
    -o evidence/ar9271_3models_comparison.json
  ```
* **Kết quả kiểm chuẩn tiền trạm đã xác lập (`evidence/ar9271_preflight_report.json`):**
  * **`LightGBM` (Mặc định):** Phát hiện trọn vẹn **`13/13` lớp AWID3** (`14` sự cố chiến dịch, `0` báo giả ngắt kết nối đơn lẻ, độ trễ `~0.23 ms/gói`).
  * **`MLP`:** Phát hiện `11/13` lớp (`12` sự cố, `0` báo giả ngắt kết nối đơn lẻ, độ trễ `~0.16 ms/gói`).
  * **`Random Forest`:** Phát hiện `9/13` lớp (`9` sự cố, `0` báo giả ngắt kết nối đơn lẻ, độ trễ `~0.25 ms/gói`).

---

## 5. THU HỒI GIAO DIỆN MẠNG & CHECKLIST BẰNG CHỨNG CHO BÁO CÁO (MỤC 5.4.3)

### 5.1. Đưa card Atheros AR9271 trở về trạng thái Managed bình thường sau khi kết thúc
```bash
sudo .venv/bin/wids airmon --stop wlan0mon
sudo nmcli device set wlx503eaae31fbe managed yes
.venv/bin/wids airmon --status
```

### 5.2. Danh mục Tư liệu Cần Lưu Trữ Vào `evidence/` Khi Chạy Thực Tế Với Card AR9271
- [ ] **Ảnh chụp màn hình 1:** Kết quả lệnh `.venv/bin/wids airmon --status` và `tools/ar9271_testbench.py --check-env` hiển thị chip **`Qualcomm Atheros AR9271 (2.4 GHz)`** ở chế độ `monitor` trên kênh `6`.
- [ ] **Ảnh chụp màn hình 2 & JSON:** Kết quả `ar9271_live_smoke.json` ghi nhận số khung bắt được, `Radiotap Header` thực tế của `ath9k_htc`, số BSSID xung quanh và độ trễ suy luận trực tiếp.
- [ ] **Bảng số liệu thực địa RSSI:** Kết quả đo 3 mốc khoảng cách (`1.5m`, `5.0m`, `12.0m`) đối chiếu với nhãn cự ly của `wids`.
- [ ] **Ảnh chụp màn hình 3 & JSON/CSV:** Bảng cảnh báo màu của `wids live` / `wids detect --compare-models` khi phát hiện `RogueAP`, `Evil_Twin` và phiên giải mã `WPA2-PSK`, kèm bảng đối sánh 3 mô hình phục vụ trực tiếp **Chương 5 — Mục 5.4.3**.
