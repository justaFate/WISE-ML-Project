# ĐỀ CƯƠNG CHI TIẾT BÁO CÁO ĐỒ ÁN & MA TRẬN DỮ LIỆU THỰC NGHIỆM

**Tên đề tài đề xuất:** Nghiên cứu và ứng dụng Học máy trong phát hiện và truy vết nguồn gốc tấn công mạng không dây IEEE 802.11 trên bộ dữ liệu AWID3  
**Môn học:** An toàn mạng không dây (Wireless Network Security)  
**Định hướng phương pháp luận:**  
1. Huấn luyện và đánh giá đối sánh 3 kiến trúc Học máy đại diện (**Random Forest** — cây tổ hợp Bagging, **LightGBM** — cây tăng cường Gradient Boosting loại bỏ nhiễu phần cứng, **MLP** — mạng nơ-ron đa tầng) trên cùng tập kiểm thử chia theo thời gian (`1,123,085` khung tin AWID3) để chứng minh định lượng sự vượt trội của **LightGBM** cả về độ chính xác lẫn khả năng tổng quát hóa thực địa.  
2. Đóng gói **LightGBM** làm mô hình nhận diện mặc định trong bộ công cụ dòng lệnh hợp nhất **`wids`** (vẫn cho phép tùy chọn chuyển đổi hoặc đối sánh trực tiếp cả 3 mô hình bằng cờ `--compare-models` / lệnh `wids benchmark`), hỗ trợ đầu vào `CSV`, `PCAP/CAP`, giải mã `WPA2` và tích hợp hệ công cụ `aircrack-ng` (`airmon-ng`, `airodump-ng`, `aireplay-ng`) để phát hiện và truy vết nguồn gốc cho toàn bộ **13 loại tấn công** trong AWID3.  
3. Đặt giao diện đồ họa (**GUI / Web SOC Dashboard**), đặc trưng chuỗi cửa sổ thời gian sâu và cơ chế ngăn chặn chủ động WIPS vào **Chương 6 — Hướng phát triển và cải tiến hệ thống**.

---

## PHẦN MỞ ĐẦU (FRONT MATTER)

1. **Trang bìa & Trang phụ bìa.**
2. **Lời cảm ơn & Cam đoan.**
3. **Tóm tắt đồ án (Tiếng Việt & Tiếng Anh).**
4. **Danh mục từ viết tắt** (IEEE 802.11, WLAN, WIDS, AWID3, AP, STA, BSSID, SSID, MAC, OUI, RSSI, PMF, WPA2, EAPOL, KRACK, Kr00k, SSDP, RF, GBDT, LightGBM, MLP, RoE...).
5. **Danh mục bảng biểu.**
6. **Danh mục hình vẽ và sơ đồ.**

---

## CẤU TRÚC NỘI DUNG 6 CHƯƠNG CHI TIẾT

### CHƯƠNG 1: TỔNG QUAN ĐỀ TÀI
* **1.1. Đặt vấn đề và tính cấp thiết của đề tài**
  * Đặc thù môi trường truyền dẫn quảng bá không dây IEEE 802.11 và bề mặt tấn công trải rộng từ khung quản trị tầng 2 không xác thực đến các luồng tấn công tầng mạng/ứng dụng.
  * Hạn chế của WIDS dựa trên chữ ký tĩnh và hai rào cản lớn của các mô hình Học máy hiện tại: **(1) Rò rỉ dữ liệu & phụ thuộc đồng hồ phiên phòng Lab** khiến mô hình sụp đổ khi bắt gói thực tế, và **(2) Thiếu khả năng quy kết nguồn gốc phát sinh tấn công**.
* **1.2. Tình hình nghiên cứu trong và ngoài nước**
  * Quá trình phát triển từ bộ dữ liệu AWID2 (WEP) lên **AWID3 (WPA2-Enterprise, 802.11w PMF)** và các nghiên cứu ứng dụng cây quyết định tổ hợp, mạng nơ-ron trong phát hiện xâm nhập Wi-Fi.
* **1.3. Lý do chọn đề tài**
* **1.4. Mục tiêu, đối tượng, phạm vi nghiên cứu và phương pháp thực hiện**
  * Mục tiêu thực nghiệm đối sánh 3 mô hình để chọn mô hình lõi tối ưu; xây dựng công cụ `wids` hỗ trợ toàn bộ 13 loại tấn công; ranh giới an toàn diễn tập nội bộ (*Rules of Engagement — RoE*).

---

### CHƯƠNG 2: CƠ SỞ LÝ THUYẾT VÀ CÁC CÔNG NGHỆ SỬ DỤNG
* **2.1. Kiến trúc mạng không dây IEEE 802.11 và cơ chế bảo mật**
  * Cấu trúc khung MAC 802.11 (`Frame Control`, `Duration`, `Sequence Control`), cơ chế 4 địa chỉ MAC (`SA`, `DA`, `TA`, `RA`, `BSSID`), khung `Radiotap`, bắt tay 4 bước `EAPOL` WPA2 và chuẩn `802.11w (PMF)`.
* **2.2. Phân tích kỹ thuật 13 loại tấn công trong bộ dữ liệu AWID3**
  * **2.2.1. Nhóm ngập lụt khung quản trị 802.11:** `Deauth`, `Disas`, `(Re)Assoc`.
  * **2.2.2. Nhóm điểm truy cập giả mạo và tấn công mật mã WPA2:** `RogueAP`, `Evil_Twin`, `Krack` (CVE-2017-13077), `Kr00k` (CVE-2019-15126).
  * **2.2.3. Nhóm tấn công tầng mạng và ứng dụng qua WLAN:** `SSH`, `Botnet`, `Malware`, `SQL_Injection`, `SSDP`, `Website_spoofing`.
* **2.3. Đặc tả bộ dữ liệu AWID3 (CSV Version)**
  * Cấu trúc 254 trường trích xuất từ Wireshark, tính chất thưa (sparse), đa kiểu dữ liệu (số, hex `0x...`, cờ, chuỗi phân loại) và mức độ mất cân bằng lớp nghiêm trọng.
* **2.4. Cơ sở toán học 3 kiến trúc Học máy đối sánh**
  * **2.4.1. Random Forest:** Cơ chế Bagging và tiêu chuẩn phân nhánh Gini Impurity.
  * **2.4.2. LightGBM:** Gradient Boosting bậc hai, chiến lược mọc cây theo lá (*Leaf-wise*), gom giỏ Histogram và độ quan trọng đặc trưng theo `Information Gain`.
  * **2.4.3. Multi-Layer Perceptron (MLP):** Mạng truyền thẳng đa tầng kết hợp chuẩn hóa Z-score, kẹp biên ngoại lai và tối ưu hóa `Adam`.
  * **2.4.4. Hệ chỉ số đánh giá dữ liệu mất cân bằng:** `Macro-F1`, `Weighted-F1`, `Precision`, `Recall`, Ma trận nhầm lẫn chuẩn hóa và độ trễ suy luận (`ms/gói`).
* **2.5. Nguyên lý truy vết nguồn gốc tấn công không dây và hệ công cụ `tshark` / `aircrack-ng`**
  * Phân biệt địa chỉ phát thật và địa chỉ bị giả mạo (*AP MAC Impersonation*), cơ sở dữ liệu tiền tố phần cứng **IEEE OUI**, ước lượng khoảng cách qua **RSSI (`dBm`)** và cơ chế giải mã WPA2 theo khóa phiên.

---

### CHƯƠNG 3: PHÂN TÍCH VÀ THIẾT KẾ HỆ THỐNG
* **3.1. Phân tích yêu cầu chức năng và phi chức năng**
* **3.2. Thiết kế kiến trúc tổng thể Luồng kép (*Dual-Path Detection & Attribution Pipeline*)**
  * Luồng 1: Chuẩn hóa vector đặc trưng 249 chiều (`241` đặc trưng giao thức + `8` đặc trưng cửa sổ luồng nhân quả `O(1)` trong `CausalFlowExtractor`) & khử trôi đồng hồ phiên / chuẩn hóa chiều dài `Radiotap`.
  * Luồng 2: Trích xuất song song 44 trường siêu dữ liệu định danh L2/ARP/L3/L4/RF phục vụ quy kết nguồn và gom cụm chiến dịch.
* **3.3. Thiết kế quy trình tiền xử lý dữ liệu lớn AWID3 chống rò rỉ (*Anti-Leakage*)**
  * Chia tập theo trật tự thời gian (`70% Train / 15% Val / 15% Test`), tính đặc trưng luồng nhân quả trên toàn chuỗi thời gian trước khi lấy mẫu dưới, giải mã trường thập lục phân/tổng độ dài IE `wlan.tag.length`/chuỗi `wlan.tag`, cân bằng trọng số lớp dưới tuyến tính và tinh chỉnh ngưỡng `class_priors` trên tập Validation.
  * Loại bỏ triệt để các trường định danh, cường độ sóng phòng Lab (`wlan_radio.signal_dbm`) và đồng hồ phiên (`DROP_COLUMNS`, `EXCLUDED_HARDWARE_FEATURES`).
* **3.4. Thiết kế kiểm chứng trạng thái tầng Liên kết IEEE 802.11 & thuật toán gom cụm truy vết cho 13 loại tấn công**
  * Thiết kế `WirelessContextInspector` thuần giao thức tầng 2 (ngưỡng tần suất ngập lụt quản trị L2 tránh báo nhầm khung Deauth hợp pháp đơn lẻ, đối chiếu `BSSID-SSID` phát hiện `Evil_Twin`/`RogueAP`, phát hiện lặp `EAPOL Replay Counter` cho `Krack`, và phát hiện khung dữ liệu `CCMP` rò rỉ ngay sau ngắt kết nối cho `Kr00k` CVE-2019-15126); toàn bộ phân loại tầng 3–7 hoàn toàn do mô hình Học máy đảm nhiệm.
  * Thiết kế bộ gom cụm chiến dịch (`build_incidents_from_predictions`) theo khóa `(attack, bssid/source_ip)` với cửa sổ `30s`, lọc nhiễu đơn khung (`--min-frames`) và bộ hợp nhất liên lô `LiveIncidentMerger` (`--alert-cooldown`) cho giám sát trực tiếp.
* **3.5. Thiết kế bộ công cụ hợp nhất `wids` (CLI)**
  * Tích hợp 5 phân hệ trong một lệnh duy nhất: `detect` (hỗ trợ `--compare-models`, `--wpa-key`, `--trusted-ap`), `live` (tích hợp `airmon-ng`, nhảy kênh/khóa kênh, hỗ trợ cả Monitor Mode và Managed LAN), `airmon`, `attacks`, và `benchmark`.

---

### CHƯƠNG 4: XÂY DỰNG HỆ THỐNG VÀ HUẤN LUYỆN MÔ HÌNH
* **4.1. Môi trường huấn luyện và triển khai thực nghiệm**
* **4.2. Hiện thực hóa bộ nạp dữ liệu cột Parquet tiết kiệm bộ nhớ (`Columnar Streaming`)**
* **4.3. Quá trình huấn luyện và tinh chỉnh siêu tham số 3 mô hình (`Random Forest`, `LightGBM`, `MLP`)**
* **4.4. Hiện thực hóa công cụ `wids`, tầng giải mã `tshark` (kèm tương thích TShark 4.x & Ethernet-to-802.11 adapter) và bộ truy vết OUI/RSSI**

---

### CHƯƠNG 5: THỰC NGHIỆM, ĐỐI SÁNH MÔ HÌNH VÀ ĐÁNH GIÁ VẬN HÀNH
* **5.1. Quy mô dữ liệu và kịch bản kiểm thử**
* **5.2. Phân tích đối chứng tác động của Kỹ thuật Đặc trưng Luồng Nhân quả và Khử rò rỉ Phần cứng/RSSI**
  * **5.2.1. Đối chứng giải mã đặc trưng (Numeric-only vs Typed Hex/Categorical):** Chứng minh bước nhảy `Macro-F1` của LightGBM từ **73.45% lên 80.30%** (Thế hệ 2 khử sạch RSSI) và mở khóa phát hiện `Botnet` (**52.03% → 99.20%**), `SQL_Injection` (**3.62% → 56.09%**).
  * **5.2.2. Đối chứng Thế hệ 1 (Frame-only) vs Thế hệ 2 (Causal Flow-Window + Anti-RSSI Leakage):** Minh chứng bước nhảy đột phá trên các cuộc tấn công đa gói/mã hóa: `Malware` tăng từ **39.84% lên 98.07%** trên LightGBM (**7.53% → 97.29%** trên Random Forest), `RogueAP` tăng từ **49.44% lên 100.00%**, `SQL_Injection` trên Random Forest tăng từ **1.01% lên 58.08%**; đồng thời khi khử đồng hồ phiên đo sang môi trường PCAP/Live, độ lệch `Accuracy` và `Macro-F1` của LightGBM và Random Forest đạt tuyệt đối **0.00% (`0.0000`)** thay vì sụt giảm `-44%` như Thế hệ 1.
* **5.3. So sánh toàn diện 3 mô hình (`LightGBM`, `Random Forest`, `MLP`) trên `1,123,085` khung tin Test AWID3**
  * Phân tích bảng tổng hợp (`LightGBM` dẫn đầu với Accuracy `96.33%`, Macro-F1 `80.30%`, thời gian huấn luyện nhanh nhất `163.83s`), biểu đồ 4 khung, biểu đồ `F1-score` 14 lớp và 3 ma trận nhầm lẫn chuẩn hóa.
  * Phân tích chuyên sâu hiện tượng giao thoa hai chiều giữa `Disas` và `Kr00k` dưới phép chia thời gian nghiêm ngặt khi loại bỏ rò rỉ `RSSI` (do kịch bản `Kr00k` trong AWID3 phát khung `Disassociation` `subtype=10, reason=7` đồng nhất ở tầng MAC nhưng đảo pha tốc độ gói giữa giai đoạn đầu và cuối, trong khi `0%` gói lọt sang `Normal`), từ đó chứng minh tính tất yếu của sự phối hợp giữa `LightGBM` và bộ kiểm chứng trạng thái tầng 2 `WirelessContextInspector`.
* **5.4. Đánh giá vận hành thực tế công cụ `wids` và độ chính xác Truy vết nguồn trên toàn bộ 13 loại tấn công**
  * **5.4.1. Kiểm thử định lượng và truy vết trên dữ liệu chuẩn CSV 14 lớp (`1,120` khung tin liên tục, kèm chế độ `--compare-models`).**
  * **5.4.2. Kiểm thử toàn diện trên tệp bắt gói `.cap` (`574` khung tin) & `.pcap` Ethernet LAN: Phát hiện và quy kết chính xác trọn vẹn 13/13 loại tấn công AWID3 qua `tshark`.**
  * **5.4.3. Quy trình vận hành thực địa với bộ công cụ `aircrack-ng`, giải mã WPA2 trực tiếp và khử trùng lặp cảnh báo `LiveIncidentMerger`.**
* **5.5. Nhận xét tổng hợp ưu điểm và giới hạn thực tế**

---

### CHƯƠNG 6: KẾT LUẬN VÀ HƯỚNG PHÁT TRIỂN
* **6.1. Kết quả đạt được so với mục tiêu đề ra**
* **6.2. Hạn chế của đề tài**
* **6.3. Hướng phát triển và cải tiến hệ thống**
  * **6.3.1. Phát triển Giao diện Đồ họa Trung tâm Giám sát (Web SOC Dashboard / Desktop GUI):** Hiển thị bản đồ nguồn phát theo thời gian thực, biểu đồ phổ kênh/RSSI và quản lý tập trung nhiều cảm biến thu sóng phân tán.
  * **6.3.2. Mô hình Học sâu Chuỗi Gói tin (Sequence Transformer / Graph Neural Networks):** Học biểu diễn chuỗi nội dung hai chiều dài hạn để nâng cao hơn nữa độ chính xác cấp độ đơn gói trên các phiên bắt tay TLS/TCP rỗng tải trọng (`SQL_Injection` handshake frames).
  * **6.3.3. Mở rộng chuẩn Wi-Fi 6/7 (WPA3-SAE, 802.11be Multi-Link Operation) và phản ứng ngăn chặn chủ động (WIPS).**

---

## MA TRẬN BẰNG CHỨNG DỮ LIỆU PHỤC VỤ VIẾT BÁO CÁO

| Mã | Nội dung Bảng / Hình trong Báo cáo | Chương/Mục | Đường dẫn tệp dữ liệu trong Repo |
| :--- | :--- | :---: | :--- |
| **Bảng 2.1** | Đặc tả kỹ thuật và cơ chế thu thập/truy vết 13 loại tấn công AWID3 | 2.2 & 3.4 | `shared/config.py` (`wids attacks`) & `evidence/cli_runs/attacks_catalog.txt` |
| **Hình 4.1–4.4** | Ảnh chụp quá trình huấn luyện Kaggle & đường cong hội tụ MLP | 4.3 | `models/lightgbm/evidence/log1..4.png`, `models/mlp/evidence/training_curve.png` |
| **Bảng 5.1** | Đối chứng giải mã đặc trưng Numeric-only vs Typed Hex/Categorical | 5.2.1 | `comparison/feature_decoding_ablation.csv` |
| **Bảng 5.2** | Đối chứng Thế hệ 1 (Frame-only) vs Thế hệ 2 (Causal Flow-Window + Anti-Leakage) | 5.2.2 | `comparison/flow_window_ablation.csv` & `evidence/frame_only_baseline/` |
| **Hình 5.1** | Đối chiếu Top 20 Feature Importance giữa Random Forest và LightGBM (nổi bật `frame.len` & `flow.*`) | 5.2.2 | `models/random_forest/evidence/feature_importance.png` & `models/lightgbm/evidence/feature_importance.png` |
| **Bảng 5.3 & Hình 5.2** | Thực nghiệm độ bền vững khi khử đồng hồ phiên đo (`0.00%` độ lệch trên LightGBM & RF) | 5.2.2 | `comparison/clock_drift_generalization.csv` & `comparison/clock_drift_chart.png` |
| **Bảng 5.4 & Hình 5.3** | Bảng và biểu đồ 4 khung so sánh 3 mô hình trên `1,123,085` gói Test AWID3 | 5.3 | `comparison/summary_table.csv` & `comparison/comparison_chart.png` |
| **Bảng 5.5 & Hình 5.4** | Bảng và biểu đồ đối sánh `F1-score` từng lớp trên 14 nhãn | 5.3 | `comparison/f1_per_attack_comparison.csv` & `comparison/f1_per_attack_chart.png` |
| **Hình 5.5–5.7** | Ma trận nhầm lẫn chuẩn hóa của Random Forest, LightGBM và MLP | 5.3 | `models/*/evidence/confusion_matrix.png` |
| **Bảng 5.6** | Kết quả chạy đối sánh trực tiếp 3 mô hình (`--compare-models`) trên tập mẫu `1,120` gói cân bằng 14 lớp | 5.4.1 | `comparison/sample_replay_benchmark.csv` & `evidence/cli_runs/csv_14classes_output.txt` |
| **Bảng 5.7** | Ma trận kết quả nhận diện & truy vết nguồn gốc thực tế trên đủ **13/13** loại tấn công AWID3 | 5.4.1 & 5.4.2 | `evidence/attribution_13_attacks_summary.csv` & `evidence/cli_runs/pcap_multi_attacks_alerts.json` |
| **Bảng 5.8 & Log** | Kết quả kiểm thử tệp bắt gói `.cap` đa kịch bản (phát hiện đủ 13/13 tấn công, 14 sự cố) qua `tshark` | 5.4.2 | `evidence/cli_runs/pcap_multi_attacks_output.txt` & `evidence/cli_runs/pcap_multi_attacks_alerts.csv` |
