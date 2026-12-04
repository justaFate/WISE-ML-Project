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
  * Luồng 1: Chuẩn hóa vector đặc trưng giao thức 241 chiều & khử trôi đồng hồ phiên.
  * Luồng 2: Trích xuất song song 32 trường siêu dữ liệu định danh L2/ARP/L3/L4/RF phục vụ quy kết nguồn.
* **3.3. Thiết kế quy trình tiền xử lý dữ liệu lớn AWID3 chống rò rỉ (*Anti-Leakage*)**
  * Chia tập theo trật tự thời gian (`70% Train / 15% Val / 15% Test`), giải mã trường thập lục phân/đa trị/phân loại, và loại bỏ các trường đồng hồ/phần cứng (`DROP_COLUMNS`, `EXCLUDED_HARDWARE_FEATURES`).
* **3.4. Thiết kế kiểm tra ngữ cảnh giao thức có trạng thái & thuật toán quy kết nguồn cho 13 loại tấn công**
  * Thiết kế `WirelessContextInspector` (ngưỡng tần suất ngập lụt quản trị tránh báo nhầm khung Deauth hợp pháp đơn lẻ, đối chiếu `BSSID-SSID` phát hiện `Evil_Twin`/`RogueAP`, phát hiện lặp `EAPOL` cho `Krack`, khóa toàn 0 cho `Kr00k`, xung đột `ARP` cho `Website_spoofing` và mẫu URI cho `SQL_Injection`).
  * Thiết kế bộ gom cụm sự cố (`Incident Aggregator`) theo cửa sổ `gap_seconds`.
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
* **5.2. Phân tích đối chứng tác động của Tiền xử lý đặc trưng và Khử rò rỉ phần cứng**
  * **5.2.1. Đối chứng giải mã đặc trưng (Numeric-only vs Typed Hex/Categorical):** Chứng minh bước nhảy `Macro-F1` của LightGBM từ **73.45% lên 83.31%** và mở khóa phát hiện `Kr00k` (**0.00% → 95.12%**), `Botnet` (**52.03% → 98.27%**), `SQL_Injection` (**3.62% → 64.34%**).
  * **5.2.2. Đối chiếu `Feature Importance` và Thực nghiệm Khử đồng hồ phiên (`Clock-Drift Generalization`):** Minh chứng lý do chọn **LightGBM** làm mô hình mặc định — khi khử các trường đồng hồ phiên thu thập để mô phỏng bắt gói thời gian thực, `Random Forest` sụt giảm `Macro-F1` từ `74.01%` xuống `36.32%` và `MLP` sụt từ `79.32%` xuống `40.48%`, trong khi **LightGBM không những giữ vững mà còn tăng `Macro-F1` từ `83.62%` lên `85.56%`** (kéo Recall của `Malware` tăng gấp đôi từ `30%` lên `68%`).
* **5.3. So sánh toàn diện 3 mô hình (`LightGBM`, `Random Forest`, `MLP`) trên `1,123,085` khung tin Test AWID3**
  * Phân tích bảng tổng hợp, biểu đồ 4 khung, biểu đồ `F1-score` trên từng lớp tấn công và 3 ma trận nhầm lẫn chuẩn hóa; lý giải ưu/nhược điểm từng kiến trúc và quyết định lựa chọn `LightGBM`.
* **5.4. Đánh giá vận hành thực tế công cụ `wids` và độ chính xác Truy vết nguồn trên toàn bộ 13 loại tấn công**
  * **5.4.1. Kiểm thử định lượng và truy vết trên dữ liệu chuẩn CSV 14 lớp (kèm chế độ `--compare-models`).**
  * **5.4.2. Kiểm thử toàn diện trên tệp bắt gói `.cap` / `.pcap` đa kịch bản bao phủ các họ tấn công L2, Rogue/Evil Twin, EAPOL/Crypto và L3–L7.**
  * **5.4.3. Quy trình vận hành thực địa với bộ công cụ `aircrack-ng` và giải mã WPA2 trực tiếp.**
* **5.5. Nhận xét tổng hợp ưu điểm và giới hạn thực tế**

---

### CHƯƠNG 6: KẾT LUẬN VÀ HƯỚNG PHÁT TRIỂN
* **6.1. Kết quả đạt được so với mục tiêu đề ra**
* **6.2. Hạn chế của đề tài**
* **6.3. Hướng phát triển và cải tiến hệ thống**
  * **6.3.1. Phát triển Giao diện Đồ họa Trung tâm Giám sát (Web SOC Dashboard / Desktop GUI):** Hiển thị bản đồ nguồn phát theo thời gian thực, biểu đồ phổ kênh/RSSI và quản lý tập trung nhiều cảm biến thu sóng.
  * **6.3.2. Đặc trưng luồng theo cửa sổ thời gian (Flow-based Features) và mô hình chuỗi sâu:** Cải thiện tỷ lệ phát hiện các cuộc tấn công tải trọng mã hóa tầng ứng dụng (`Malware`, `SQL_Injection`).
  * **6.3.3. Mở rộng chuẩn Wi-Fi 6/7 (WPA3) và phản ứng ngăn chặn tự động (WIPS).**

---

## MA TRẬN BẰNG CHỨNG DỮ LIỆU PHỤC VỤ VIẾT BÁO CÁO

| Mã | Nội dung Bảng / Hình trong Báo cáo | Chương/Mục | Đường dẫn tệp dữ liệu trong Repo |
| :--- | :--- | :---: | :--- |
| **Bảng 2.1** | Đặc tả kỹ thuật và cơ chế thu thập/truy vết 13 loại tấn công AWID3 | 2.2 & 3.4 | `shared/config.py` (`wids attacks`) & `evidence/cli_runs/attacks_catalog.txt` |
| **Hình 4.1–4.4** | Ảnh chụp log huấn luyện Kaggle & đường cong hội tụ | 4.3 | `models/lightgbm/evidence/log1..4.png`, `models/mlp/evidence/MLP_Kaggle_Train_1..2.png`, `training_curve.png` |
| **Bảng 5.1** | Đối chứng giải mã đặc trưng Numeric-only vs Typed Hex/Categorical | 5.2.1 | `comparison/feature_decoding_ablation.csv` |
| **Hình 5.1** | Đối chiếu Top 20 Feature Importance giữa Random Forest và LightGBM | 5.2.2 | `models/random_forest/evidence/feature_importance.png` & `models/lightgbm/evidence/feature_importance.png` |
| **Bảng 5.2 & Hình 5.2** | Thực nghiệm độ bền vững khi khử đồng hồ phiên đo (Chứng minh lý do chọn LightGBM cho CLI thực tế) | 5.2.2 | `comparison/clock_drift_generalization.csv` & `comparison/clock_drift_chart.png` |
| **Bảng 5.3 & Hình 5.3** | Bảng và biểu đồ 4 khung so sánh 3 mô hình trên `1,123,085` gói Test AWID3 | 5.3 | `comparison/summary_table.csv` & `comparison/comparison_chart.png` |
| **Bảng 5.4 & Hình 5.4** | Bảng và biểu đồ đối sánh `F1-score` từng lớp trên 14 nhãn | 5.3 | `comparison/f1_per_attack_comparison.csv` & `comparison/f1_per_attack_chart.png` |
| **Hình 5.5–5.7** | Ma trận nhầm lẫn chuẩn hóa của Random Forest, LightGBM và MLP | 5.3 | `models/*/evidence/confusion_matrix.png` |
| **Bảng 5.5** | Kết quả chạy đối sánh trực tiếp 3 mô hình (`--compare-models`) trên tập mẫu 700 gói cân bằng 14 lớp | 5.4.1 | `comparison/sample_replay_benchmark.csv` & `evidence/cli_runs/csv_14classes_output.txt` |
| **Bảng 5.6** | Ma trận kết quả nhận diện & truy vết nguồn gốc thực tế trên đủ 13 loại tấn công AWID3 | 5.4.1 & 5.4.2 | `evidence/attribution_13_attacks_summary.csv` & `evidence/cli_runs/csv_14classes_alerts.json` |
| **Bảng 5.7 & Log** | Kết quả kiểm thử tệp bắt gói `.cap` / `.pcap` đa kịch bản (L2 Management, Rogue/Evil Twin, EAPOL Krack, ARP/SQLi/SSDP...) qua `tshark` | 5.4.2 | `evidence/cli_runs/pcap_multi_attacks_output.txt` & `evidence/cli_runs/pcap_multi_attacks_alerts.json` |
