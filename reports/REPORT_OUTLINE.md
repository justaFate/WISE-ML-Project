# ĐỀ CƯƠNG CHI TIẾT BÁO CÁO ĐỒ ÁN & KẾ HOẠCH THU THẬP DỮ LIỆU THỰC NGHIỆM

**Tên đề tài đề xuất:** Nghiên cứu và ứng dụng Học máy trong phát hiện và truy vết nguồn gốc tấn công mạng không dây IEEE 802.11 trên bộ dữ liệu AWID3  
**Môn học:** An toàn mạng không dây (Wireless Network Security)  
**Sản phẩm cốt lõi:**  
1. Hệ thống mô hình Học máy đa lớp (`Random Forest`, `LightGBM`, `MLP`, `Soft-Voting Ensemble`) huấn luyện trên bộ dữ liệu chuẩn **AWID3 (CSV)** với quy trình chia tách theo thời gian chống rò rỉ dữ liệu (*Anti-Leakage Temporal Split*).  
2. Bộ công cụ dòng lệnh thực chiến (**WIDS-CLI**) hỗ trợ đa nguồn đầu vào (`CSV`, tệp bắt gói `.pcap`/`.cap`, và giám sát trực tiếp qua card Wi-Fi Monitor Mode tích hợp bộ công cụ `aircrack-ng`: `airmon-ng`, `airodump-ng`, `aireplay-ng`), tự động gom cụm sự cố và **chỉ rõ nguồn gốc cuộc tấn công** (MAC, IP, BSSID, SSID, Kênh, Cường độ sóng RSSI, Hãng thiết bị OUI, cảnh báo mạo danh AP).  
3. Báo cáo học thuật chuẩn định dạng các trường đại học Việt Nam (tham chiếu cấu trúc từ 3 mẫu báo cáo trong `report-ref/`).

---

## PHẦN MỞ ĐẦU (FRONT MATTER)

1. **Trang bìa & Trang phụ bìa** (Tên trường, Khoa/Bộ môn, Tên đề tài, Giảng viên hướng dẫn, Nhóm sinh viên thực hiện, Thời gian).
2. **Lời cảm ơn / Lời cam đoan.**
3. **Tóm tắt đồ án (Abstract — Tiếng Việt & Tiếng Anh):** Ngắn gọn 250–300 từ nêu bối cảnh, phương pháp luồng kép (*Dual-Path Detection & Attribution*), kết quả thực nghiệm trên `1,123,085` khung tin kiểm thử và khả năng vận hành của công cụ CLI.
4. **Danh mục từ viết tắt:** IEEE 802.11, WLAN, WIDS/WIPS, AWID3, AP, STA, BSSID, SSID, MAC, OUI, RSSI, PMF (802.11w), WPA2/WPA3, EAPOL, KRACK, Kr00k, SSDP, RF, GBDT, LightGBM, MLP, RoE...
5. **Danh mục bảng biểu.**
6. **Danh mục hình vẽ và sơ đồ.**

---

## CẤU TRÚC NỘI DUNG 6 CHƯƠNG CHI TIẾT

### CHƯƠNG 1: TỔNG QUAN ĐỀ TÀI
* **1.1. Đặt vấn đề và tính cấp thiết của đề tài**
  * Sự bùng nổ của hạ tầng mạng không dây IEEE 802.11 trong doanh nghiệp, dịch vụ công và thiết bị IoT; đặc thù môi trường truyền dẫn quảng bá vô tuyến (shared wireless medium) khiến kẻ tấn công có thể nghe lén, chèn khung quản trị giả mạo từ khoảng cách vật lý mà không cần tiếp cận cáp mạng.
  * Hạn chế của các hệ thống phát hiện xâm nhập không dây truyền thống dựa trên luật tĩnh (Signature-based WIDS như Kismet/Snort rules) trước các cuộc tấn công đa tầng từ tầng Liên kết dữ liệu (Deauth, Kr00k, KRACK, Evil Twin) lên tầng Mạng và Ứng dụng (Botnet, SSDP Amplification, SQL Injection, Website Spoofing).
  * Khoảng trống thực tiễn trong các nghiên cứu Học máy hiện hành: phần lớn chỉ dừng lại ở bài toán phân loại gói tin ngoại tuyến mà đánh mất khả năng **truy vết nguồn gốc phát sinh tấn công** và bị suy giảm hiệu năng nghiêm trọng khi đưa ra môi trường bắt gói thực tế do hiện tượng rò rỉ đặc trưng (*Feature Leakage*).
* **1.2. Tình hình nghiên cứu trong và ngoài nước**
  * **1.2.1. Tình hình nghiên cứu ngoài nước:** Sự tiến hóa từ bộ dữ liệu KDD99/NSL-KDD, CICIDS sang bộ dữ liệu chuyên biệt cho Wi-Fi **AWID2 (2015, WEP)** và **AWID3 (Chatzisofroniou et al., 2021 — WPA2-Enterprise & 802.11w PMF)**; tổng quan các công trình áp dụng cây quyết định tổ hợp và học sâu trên AWID3.
  * **1.2.2. Tình hình nghiên cứu trong nước:** Nhu cầu tự chủ công cụ giám sát an ninh không dây nhẹ, chạy trực tiếp bằng giao diện dòng lệnh (CLI) trên nền tảng Linux/nhúng phục vụ kiểm toán an ninh và phòng thủ SOC nội bộ.
* **1.3. Lý do chọn đề tài**
  * Giải quyết đồng thời hai bài toán gắn kết chặt chẽ: **(1) Nhận diện chính xác loại tấn công đa lớp không rò rỉ dữ liệu** và **(2) Quy kết định danh nguồn tấn công theo ngữ cảnh giao thức**, đóng gói thành bộ công cụ CLI tương thích trực tiếp với hệ sinh thái `tshark` và `aircrack-ng`.
* **1.4. Mục tiêu, đối tượng, phạm vi nghiên cứu và phương pháp thực hiện**
  * **1.4.1. Mục tiêu nghiên cứu:** Xây dựng pipeline tiền xử lý chống rò rỉ trên AWID3 CSV; huấn luyện và đối sánh 3 kiến trúc ML đặc trưng (`Random Forest`, `LightGBM`, `MLP`) cùng cơ chế tổ hợp `Ensemble`; phát triển công cụ WIDS-CLI hỗ trợ `CSV`, `PCAP/CAP` và `Live Monitor Mode (aircrack-ng)`.
  * **1.4.2. Đối tượng và phạm vi nghiên cứu:** 13 kịch bản tấn công và lưu lượng bình thường trong AWID3 (254 trường đặc trưng); ranh giới an toàn diễn tập (*Rules of Engagement — RoE*: chỉ phát thử nghiệm khung kiểm thử trong mạng Wi-Fi Lab cô lập thuộc quyền sở hữu của nhóm).
  * **1.4.3. Phương pháp nghiên cứu:** Nghiên cứu lý thuyết giao thức 802.11 → Thực nghiệm định lượng đối chứng có kiểm soát (Pipeline v1 vs Pipeline v2) → Phát triển phần mềm thực nghiệm và kiểm thử hộp đen/hộp trắng.

---

### CHƯƠNG 2: CƠ SỞ LÝ THUYẾT VÀ CÁC CÔNG NGHỆ SỬ DỤNG
* **2.1. Kiến trúc mạng không dây IEEE 802.11 và các cơ chế bảo mật**
  * **2.1.1. Cấu trúc khung tin MAC IEEE 802.11:** Phân tích chi tiết trường `Frame Control` (`Type`, `Subtype`, cờ `To DS`, `From DS`, `Protected Frame`), `Duration/ID`, `Sequence Control` và ý nghĩa cơ chế 4 địa chỉ MAC (`SA`, `DA`, `TA`, `RA`, `BSSID`).
  * **2.1.2. Ba nhóm khung tin 802.11:** Khung quản trị (*Management Frames*: Beacon, Probe, Auth, Assoc/Reassoc, Deauth, Disassoc), Khung điều khiển (*Control Frames*), Khung dữ liệu (*Data Frames*) và thông tin lớp vật lý `Radiotap` / `wlan_radio`.
  * **2.1.3. Cơ chế bảo mật WPA2/WPA3, bắt tay 4 bước EAPOL và chuẩn IEEE 802.11w (PMF):** Giải thích vì sao khung quản trị không mã hóa truyền thống dễ bị giả mạo và cách thức hoạt động của Protected Management Frames trong môi trường WPA2-Enterprise của AWID3.
* **2.2. Phân loại và cơ chế kỹ thuật của 13 cuộc tấn công trong không gian mạng Wi-Fi**
  * **2.2.1. Nhóm tấn công ngập lụt khung quản trị (802.11 Management DoS):** `Deauth` (Deauthentication Flood), `Disas` (Disassociation Flood), `(Re)Assoc` (Reassociation Flood).
  * **2.2.2. Nhóm tấn công điểm truy cập giả mạo và khai thác lỗ hổng mật mã ( Rogue & Crypto Attacks):** `RogueAP`, `Evil_Twin`, `Krack` (Key Reinstallation Attack — CVE-2017-13077), `Kr00k` (khai thác khóa toàn 0 sau ngắt kết nối trên chip Broadcom/Cypress — CVE-2019-15126).
  * **2.2.3. Nhóm tấn công tầng mạng và tầng ứng dụng qua môi trường không dây (Multi-layer Attacks):** `SSH` Brute-force, `Botnet` C2, `Malware` Delivery, `SQL_Injection`, `SSDP` Amplification DDoS, `Website_spoofing` (ARP/DNS Poisoning).
* **2.3. Tổng quan bộ dữ liệu chuẩn AWID3 (CSV Version)**
  * Mô hình phòng Lab thu thập dữ liệu của Đại học Aegean, cấu trúc 254 cột trích xuất từ Wireshark/Tshark, đặc điểm dữ liệu thưa (sparse headers), đa kiểu dữ liệu (số thực, thập lục phân `0x...`, chuỗi cờ, phân loại) và sự mất cân bằng lớp cực đoan (lớp `Normal` và `SSDP` áp đảo lớp `RogueAP`, `SQL_Injection`, `(Re)Assoc`).
* **2.4. Cơ sở toán học các mô hình Học máy và phương pháp đánh giá**
  * **2.4.1. Random Forest (Rừng ngẫu nhiên):** Nguyên lý Bagging, chọn ngẫu nhiên tập con đặc trưng và độ giảm tạp chất Gini Impurity.
  * **2.4.2. LightGBM (Light Gradient Boosting Machine):** Nguyên lý Boosting theo đạo hàm bậc hai, chiến lược mọc cây theo lá (*Leaf-wise growth*), Histogram-based binning và tính độ quan trọng theo `Information Gain`.
  * **2.4.3. Multi-Layer Perceptron (Mạng nơ-ron đa tầng — MLP):** Lan truyền thẳng với hàm kích hoạt `ReLU`, chuẩn hóa đặc trưng Z-score (`StandardScaler`), hàm mất mát `Cross-Entropy` và tối ưu hóa `Adam` kèm điều chuẩn $L_2$.
  * **2.4.4. Tổ hợp mô hình (Weighted Soft-Voting Ensemble) và hệ chỉ số đánh giá dữ liệu mất cân bằng:** Công thức kết hợp xác suất hậu nghiệm có trọng số; phân tích lý do ưu tiên `Macro-F1` song hành cùng `Weighted-F1`, `Precision`, `Recall` từng lớp và độ trễ suy luận (`Latency ms/packet`).
* **2.5. Nguyên lý truy vết nguồn gốc tấn công mạng không dây và hệ công cụ thực thi**
  * Cơ chế phân tách định danh người gửi thật và địa chỉ bị mạo danh (*MAC Spoofing / AP Impersonation*); tra cứu tiền tố **IEEE OUI (Organizationally Unique Identifier)** 24-bit đầu địa chỉ MAC; tương quan chỉ số **RSSI (`dBm`)** với khoảng cách vật lý; vai trò của `tshark` và bộ công cụ `aircrack-ng` (`airmon-ng`, `airodump-ng`, `aireplay-ng`).

---

### CHƯƠNG 3: PHÂN TÍCH VÀ THIẾT KẾ HỆ THỐNG
* **3.1. Phân tích yêu cầu hệ thống**
  * **3.1.1. Yêu cầu chức năng:** Đa nguồn thu thập (`CSV`, `PCAP/CAP`, `Live Interface`); hỗ trợ chuyển đổi 4 chế độ mô hình (`lightgbm`, `random_forest`, `mlp`, `ensemble`); gom cụm sự cố theo cửa sổ thời gian; truy vết đầy đủ nguồn/đích/BSSID/SSID/kênh/RSSI/hãng sản xuất; xuất nhật ký chuẩn JSON/CSV/Log và tự động đối chiếu nhãn khi có Ground Truth.
  * **3.1.2. Yêu cầu phi chức năng:** Chống rò rỉ dữ liệu tuyệt đối khi huấn luyện; suy luận độ trễ thấp dưới `0.1 ms/gói`; tiết kiệm bộ nhớ RAM khi nạp hàng triệu bản ghi; khả năng tổng quát hóa sang phần cứng thu sóng thực tế (như chipset Atheros AR9271 / Intel / MediaTek).
* **3.2. Thiết kế kiến trúc tổng thể Luồng kép (Dual-Path Detection & Attribution Architecture)**
  * Sơ đồ khối kiến trúc chia tách gói tin đầu vào ngay từ tầng thu thập thành 2 nhánh độc lập:
    1. **Nhánh Đặc trưng Hành vi Giao thức (Protocol Feature Vector Path — 241 chiều):** Đã loại bỏ triệt để định danh MAC/IP/SSID/BSSID/số thứ tự khung/thời gian phiên để đưa vào bộ phân loại Học máy.
    2. **Nhánh Siêu dữ liệu Pháp y Mạng (Forensic Attribution Metadata Path):** Bảo toàn nguyên vẹn địa chỉ L2 (`wlan.sa/ta/ra/da/bssid/ssid`), ARP (`arp.src.hw_mac`, `arp.src.proto_ipv4`), L3/L4 (`ip.src/dst`, `ipv6.src/dst`, `tcp/udp.port`) và thông tin vô tuyến (`channel`, `frequency`, `signal_dbm`).
* **3.3. Thiết kế quy trình tiền xử lý dữ liệu lớn AWID3 và kỹ thuật chống rò rỉ (Anti-Leakage Design)**
  * **3.3.1. Chiến lược chia tập dữ liệu theo trật tự thời gian (Temporal Split 70/15/15):** Sắp xếp theo `frame.time_epoch` trên từng lớp tấn công để đảm bảo tập kiểm thử (`1,123,085` gói) nằm hoàn toàn ở tương lai so với tập huấn luyện, ngăn chặn hiện tượng học thuộc các gói tin kề nhau.
  * **3.3.2. Chuẩn hóa đa kiểu dữ liệu (Pipeline v2 cải tiến từ Pipeline v1):** Giải mã chuỗi thập lục phân `0x...` sang số thực 32-bit có kẹp biên $\pm 10^{30}$, tách phần tử đầu của trường đa trị `tshark`, chuyển đổi cờ logic và lập từ điển tần suất Top-K cho trường phân loại (`category_maps`), điền trung vị (`col_defaults`) tính độc lập trên tập Train.
  * **3.3.3. Loại bỏ đặc trưng phụ thuộc phần cứng và đồng hồ phiên thu thập (`DROP_COLUMNS` & `EXCLUDED_FEATURES`):** Phân tích lý do loại bỏ 13 cột định danh gốc và 21 trường đồng hồ/vật lý (`radiotap.timestamp.ts`, `frame.time`, `radiotap.mactime`, `wlan_radio.timestamp`...).
* **3.4. Thiết kế thuật toán Truy vết nguồn gốc đa tầng và Gom cụm sự cố (Incident Aggregation & Attribution)**
  * Thiết kế máy trạng thái gom các khung tin tấn công rời rạc vượt ngưỡng tin cậy $\tau$ thành **Sự cố an ninh (Incident)** dựa trên khoảng cách thời gian `gap_seconds`.
  * Bảng quy tắc xác định nguồn tấn công theo bản chất giao thức:
    * *Nhóm mạo danh tầng liên kết (`Deauth`, `Disas`, `Kr00k`, `RogueAP`, `Evil_Twin`):* Trích xuất `wlan.ta` / `wlan.sa` / `wlan.bssid`, gắn cờ cảnh báo `impersonation` (giải thích rõ trường hợp kẻ tấn công mạo danh MAC của AP hợp pháp trong tấn công Deauth/Disas hoặc nhái SSID trong Evil Twin), kết hợp phân tích độ lệch cường độ tín hiệu `RSSI (dBm)` và tiền tố OUI.
    * *Nhóm tấn công giao thức kết nối (`(Re)Assoc`, `Krack`):* Truy vết thiết bị trạm/điểm phát qua `wlan.sa` → `wlan.da` và `BSSID`.
    * *Nhóm tấn công tầng mạng & ứng dụng (`SSH`, `Botnet`, `Malware`, `SQL_Injection`, `SSDP`, `Website_spoofing`):* Ưu tiên định danh `ip.src:srcport` (hoặc `arp.src.proto_ipv4`) kết hợp địa chỉ phần cứng `wlan.sa` của thiết bị phát tán trong mạng nội bộ.
* **3.5. Thiết kế kiến trúc bộ công cụ dòng lệnh WIDS-CLI và tích hợp `aircrack-ng`**
  * Thiết kế cấu trúc lệnh hợp nhất gồm các phân hệ: `detect` (quét tệp `.csv`, `.parquet`, `.pcap`, `.cap`), `live` (bắt gói thời gian thực qua `tshark` kèm tiện ích quản trị Monitor Mode `airmon-ng` / chuyển kênh), `aircrack-helper` (tự động kiểm tra/khởi tạo giao diện Monitor Mode và đọc đầu ra từ phiên `airodump-ng`), và `benchmark` (tổng hợp đối sánh các mô hình).

---

### CHƯƠNG 4: XÂY DỰNG HỆ THỐNG VÀ HUẤN LUYỆN MÔ HÌNH
* **4.1. Môi trường phát triển, huấn luyện và công cụ thực nghiệm**
  * Hạ tầng huấn luyện đám mây (Kaggle Notebook — CPU đa luồng / GPU NVIDIA T4, định dạng lưu trữ nén cột Apache Parquet ZSTD) và môi trường vận hành thực tế trên Linux (Python, `scikit-learn`, `lightgbm`, `pyarrow`, `rich`, `Wireshark/TShark 4.x`, bộ công cụ `aircrack-ng`, card mạng Wi-Fi hỗ trợ Monitor Mode & Packet Injection).
* **4.2. Hiện thực hóa đường ống nạp dữ liệu tối ưu bộ nhớ (Columnar Streaming Loader)**
  * Kỹ thuật đọc từng cột bằng `pyarrow.parquet` (`to_pylist` kết hợp bộ nhớ đệm memoization), chiến lược lấy mẫu cân bằng tập Train (`normal_keep_ratio`, `CAP_PER_CLASS`) giữ nguyên phân bố thật cho tập Validation và Test (`1,123,085` gói) mà không gây tràn bộ nhớ RAM 16–30 GB.
* **4.3. Quá trình huấn luyện và tinh chỉnh siêu tham số 3 mô hình + Ensemble**
  * **4.3.1. Mô hình Random Forest (`models/random_forest/train.py`):** Đối sánh các cấu hình chiều sâu cây, số lượng cây và trọng số lớp trên tập Validation; đóng gói `model.joblib` và `metadata.json`.
  * **4.3.2. Mô hình LightGBM (`models/lightgbm/train.py`):** Tinh chỉnh `num_leaves`, `max_depth`, `colsample_bytree`, điều chuẩn $L_2$ (`reg_lambda`), dừng sớm (`early_stopping = 30`) và cơ chế triệt tiêu 21 cột nhiễu phần cứng.
  * **4.3.3. Mô hình Mạng nơ-ron đa tầng MLP (`models/mlp/train.py`):** Pipeline kết hợp cắt ngưỡng ngoại lai (`CLIP_VALUE = 10.0`), chuẩn hóa `StandardScaler` và kiến trúc tầng ẩn `[256, 128]`.
  * **4.3.4. Xây dựng bộ dự đoán hợp nhất và mô hình Tổ hợp (`Soft-Voting Ensemble`):** Kết hợp xác suất dự đoán có trọng số từ 3 mô hình đã huấn luyện thông qua giao diện chuẩn hóa thống nhất.
* **4.4. Xây dựng phân hệ Truy vết nguồn gốc và Bộ công cụ dòng lệnh WIDS-CLI**
  * Hiện thực hóa `LiveFeatureProcessor` đồng bộ hóa dữ liệu luồng trực tiếp với dữ liệu huấn luyện.
  * Hiện thực hóa bộ trích xuất `tshark` đa chế độ (giao diện mạng trực tiếp `-i` và tệp `.pcap/.cap` `-r`), tự động ánh xạ các trường đặc trưng hợp lệ của Wireshark 4.x và bổ sung đầy đủ trường định danh truy vết.
  * Xây dựng bộ tra cứu hãng sản xuất card mạng OUI, bộ gom cụm sự cố và giao diện hiển thị bảng trực quan trên Terminal kèm xuất báo cáo sự cố JSON/CSV.

---

### CHƯƠNG 5: THỰC NGHIỆM, ĐÁNH GIÁ VÀ SO SÁNH KẾT QUẢ
* **5.1. Kịch bản và phương pháp đánh giá thực nghiệm**
  * Quy mô tập dữ liệu thực nghiệm (`Train`, `Validation`, `Test = 1,123,085` khung tin thuộc 14 lớp) và các kịch bản kiểm thử đầu cuối từ dữ liệu chuẩn đến luồng gói tin thực tế.
* **5.2. Đánh giá đối chứng tác động của Tiền xử lý đa kiểu và Chống rò rỉ đặc trưng**
  * **5.2.1. Đối chứng Pipeline v1 (chỉ ép số thuần túy) và Pipeline v2 (giải mã Hex `0x...` + Categorical + khử nhiễu phần cứng):** Phân tích bằng số liệu thực tế sự nhảy vọt `Macro-F1` của LightGBM từ **73.45% lên 83.31%**, `Accuracy` từ **94.83% lên 97.85%**, đặc biệt giải quyết triệt để điểm mù ở tấn công `Kr00k` (**F1 từ 0.00% lên 95.12%**), `SQL_Injection` (**F1 từ 3.62% lên 64.34%**) và `Botnet` (**F1 từ 52.03% lên 98.27%**).
  * **5.2.2. Phân tích độ quan trọng đặc trưng (`Feature Importance`) trước và sau khi khử nhiễu phần cứng:** Đối chiếu biểu đồ Top 20 đặc trưng của Random Forest (bị chi phối bởi `radiotap.timestamp.ts`, `frame.time`) với LightGBM (tập trung đúng bản chất giao thức: `ip.ttl`, `wlan.fc.type`, `wlan.fc.subtype`, `wlan.duration`, `wlan.fc.protected`).
* **5.3. So sánh toàn diện hiệu năng các mô hình Học máy trên tập Test AWID3**
  * Bảng tổng hợp và biểu đồ đối sánh 4 chỉ số (`Accuracy`, `Macro-F1`, `Weighted-F1`, `Train Time`, `Predict Latency`) giữa `Random Forest`, `LightGBM`, `MLP` và `Ensemble`.
  * Bảng so sánh chi tiết `F1-score` trên từng loại trong 13 cuộc tấn công + lớp `Normal` và phân tích Ma trận nhầm lẫn chuẩn hóa (*Normalized Confusion Matrix*).
  * Phân tích chuyên sâu nguyên nhân lỗi ở các lớp khó (`Malware`, `SQL_Injection`, `RogueAP`, và điểm mù `Kr00k` trên MLP do mất thông tin biên độ khi chuẩn hóa tuyến tính).
* **5.4. Kết quả kiểm thử công cụ WIDS-CLI và khả năng Truy vết nguồn gốc tấn công**
  * **5.4.1. Kiểm thử trên luồng dữ liệu chuẩn CSV (`shared/test_sample.csv` & tập Test AWID3):** Đánh giá độ chính xác nhận diện, khả năng gom cụm hàng trăm nghìn khung tin tấn công thành các sự cố gọn gàng và độ chính xác quy kết địa chỉ IP/MAC/BSSID/RSSI.
  * **5.4.2. Kiểm thử phân tích tệp bắt gói thực tế `.pcap` / `.cap` (chuẩn đầu ra `airodump-ng` / Wireshark):** Minh chứng khả năng bóc tách trực tiếp khung tin thô 802.11 và tầng IP qua `tshark` để phát hiện và chỉ điểm nguồn phát tấn công.
  * **5.4.3. Kiểm thử quy trình giám sát trực tiếp tích hợp hệ công cụ `aircrack-ng` trong Lab nội bộ:** Minh họa luồng vận hành thực tế: bật Monitor Mode (`airmon-ng`), rà quét kênh mục tiêu (`airodump-ng`), phát kiểm thử có kiểm soát (`aireplay-ng` Deauth / tạo AP thử nghiệm) và kết quả cảnh báo tức thời kèm định danh MAC, hãng phần cứng OUI, kênh phát, cường độ sóng `dBm` và cảnh báo mạo danh AP (`impersonation`).
* **5.5. Đánh giá tổng hợp ưu điểm và giới hạn thực tế**

---

### CHƯƠNG 6: KẾT LUẬN VÀ HƯỚNG PHÁT TRIỂN
* **6.1. Kết quả đạt được so với mục tiêu đề ra**
  * Hoàn thiện pipeline Học máy chống rò rỉ trên AWID3 với độ chính xác cao (`97.85%` Accuracy, `83.31%+` Macro-F1, độ trễ `< 0.07 ms/gói`).
  * Giải quyết trọn vẹn bài toán truy vết nguồn gốc cuộc tấn công đa tầng qua kiến trúc Luồng kép và đóng gói thành bộ công cụ WIDS-CLI hoàn chỉnh hỗ trợ `CSV`, `PCAP/CAP` và `aircrack-ng` Live Monitor Mode.
* **6.2. Những hạn chế còn tồn tại**
  * Phân loại dựa trên từng khung tin đơn lẻ (*Frame-level classification*) chưa khai thác sâu ngữ cảnh chuỗi thời gian dài đối với lưu lượng tải trọng đã mã hóa TLS/WPA2 ở tầng ứng dụng (`Malware`, `SQL_Injection`) và giới hạn môi trường thu thập của bộ dữ liệu phòng Lab.
* **6.3. Hướng phát triển và cải tiến hệ thống trong tương lai**
  * **6.3.1. Xây dựng Giao diện Đồ họa Trực quan Trung tâm Giám sát (WIDS Web SOC Dashboard / Desktop GUI):** Phát triển bảng điều khiển trực quan thời gian thực hiển thị bản đồ tô-pô nguồn tấn công, đồ thị phổ cường độ sóng RSSI theo kênh, luồng cảnh báo trực tiếp và quản lý cấu hình cảm biến từ xa.
  * **6.3.2. Tích hợp đặc trưng cửa sổ thời gian (Windowed Flow Features) và Học sâu chuỗi (1D-CNN / LSTM / Transformer):** Nâng cao năng lực phát hiện `RogueAP`, `Evil_Twin` và `Malware` mã hóa thông qua thống kê tần suất Beacon, độ lệch TSF timestamp và chuỗi kích thước gói tin.
  * **6.3.3. Mở rộng sang chuẩn Wi-Fi 6/6E/7 (WPA3-SAE) và cơ chế ngăn chặn chủ động (WIPS):** Tự động cô lập thiết bị xâm nhập qua tích hợp API bộ điều khiển mạng không dây doanh nghiệp (WLC / OpenWrt / RADIUS CoA).

---

### TÀI LIỆU THAM KHẢO (Chuẩn trích dẫn IEEE `[1], [2]...`)
* Bài báo gốc AWID3: Chatzisofroniou et al. (2021), *IEEE Access* /ชุด dữ liệu Đại học Aegean.
* Tiêu chuẩn IEEE Std 802.11-2020 & IEEE 802.11w (Protected Management Frames).
* Công bố lỗ hổng KRACK (Vanhoef & Piessens, CCS 2017) và Kr00k (ESET Research, CVE-2019-15126).
* Bài báo gốc Random Forest (Breiman, 2001), LightGBM (Ke et al., NeurIPS 2017), Scikit-learn (Pedregosa et al., 2011).
* Tài liệu kỹ thuật Wireshark/TShark Display & Field Reference và Aircrack-ng Suite Documentation.

### PHỤ LỤC
* **Phụ lục A:** Hướng dẫn cài đặt môi trường, kích hoạt card Monitor Mode với `airmon-ng` và sử dụng toàn bộ lệnh của công cụ `WIDS-CLI`.
* **Phụ lục B:** Danh mục các trường đặc trưng giao thức và danh sách cột loại bỏ chống rò rỉ dữ liệu.
* **Phụ lục C:** Cấu trúc tổ chức mã nguồn của dự án hợp nhất và mẫu định dạng bản ghi cảnh báo JSON.

---

## MA TRẬN THU THẬP DỮ LIỆU & BẰNG CHỨNG THỰC NGHIỆM (EVIDENCE COLLECTION CHECKLIST)

> **Mục đích:** Mọi bảng số liệu, biểu đồ và log dưới đây được định nghĩa trước và tự động trích xuất/lưu trữ vào thư mục `evidence/` hoặc `comparison/` trong quá trình hoàn thiện code để khi viết báo cáo không thiếu bất kỳ dữ liệu đối chứng nào.

| Mã định danh | Tên Bảng / Hình / Bằng chứng dự kiến trong Báo cáo | Vị trí Chương/Mục | Nguồn file lưu trong Repo | Trạng thái |
| :--- | :--- | :---: | :--- | :---: |
| **Bảng 2.1** | Phân loại 13 cuộc tấn công trong AWID3 theo tầng OSI/802.11 và dấu hiệu nhận biết | Mục 2.2 | Tổng hợp lý thuyết + phân bố từ `per_class_report.csv` | Sẵn sàng |
| **Bảng 3.1** | Danh sách các cột định danh (`SOURCE_METADATA_COLUMNS`) và cột loại bỏ chống rò rỉ (`DROP_COLUMNS`, `EXCLUDED_FEATURES`) | Mục 3.3 | `shared/config.py` | Sẽ chuẩn hóa ở Bước 2 |
| **Bảng 3.2** | Quy tắc ánh xạ truy vết nguồn tấn công và cờ `impersonation` theo từng nhóm nhãn | Mục 3.4 | `shared/tracer.py` | Sẽ hoàn thiện ở Bước 3 |
| **Hình 3.1** | Sơ đồ kiến trúc Luồng kép (*Dual-Path Detection & Attribution Pipeline*) | Mục 3.2 | Sơ đồ Mermaid / Hình kiến trúc trong `reports/figures/` | Sinh tự động |
| **Hình 4.1–4.3** | Ảnh chụp bằng chứng quá trình huấn luyện thực tế trên Kaggle (Log nạp cột Parquet, tinh chỉnh siêu tham số) | Mục 4.3 | `models/lightgbm/evidence/log1..4.png`, `models/mlp/evidence/MLP_Kaggle_Train_1..2.png` | **Đã có sẵn** |
| **Hình 4.4** | Đường cong hội tụ hàm mất mát và độ chính xác tập Validation của mô hình MLP | Mục 4.3.3 | `models/mlp/evidence/training_curve.png` | **Đã có sẵn** |
| **Bảng 5.1** | Quy mô mẫu từng lớp trên tập Kiểm thử chuẩn chia theo thời gian (`1,123,085` khung tin) | Mục 5.1 | Cột `support` trong `models/*/evidence/per_class_report.csv` | **Đã có sẵn** |
| **Bảng 5.2** | Đối chứng hiệu năng trước và sau khi nâng cấp bộ giải mã đặc trưng (Pipeline v1 vs Pipeline v2 trên LightGBM & MLP) | Mục 5.2.1 | `comparison/pipeline_ablation_v1_vs_v2.csv` (tổng hợp từ Repo 1 & Repo 2) | **Sinh tự động ở Bước 5** |
| **Hình 5.1** | Đối chiếu Top 20 đặc trưng quan trọng nhất giữa Random Forest (chưa lọc trường đồng hồ) và LightGBM (đã lọc trường phần cứng) | Mục 5.2.2 | `models/random_forest/evidence/feature_importance.png` & `models/lightgbm/evidence/feature_importance.png` | **Đã có sẵn** |
| **Bảng 5.3** | Bảng tổng hợp hiệu năng toàn cục các mô hình (`Random Forest`, `LightGBM`, `MLP`, `Ensemble`) | Mục 5.3 | `comparison/summary_table.csv` | **Sinh tự động ở Bước 5** |
| **Hình 5.2** | Biểu đồ 4 khung so sánh Accuracy, Macro-F1, Train Time và Latency giữa các mô hình | Mục 5.3 | `comparison/comparison_chart.png` | **Sinh tự động ở Bước 5** |
| **Bảng 5.4** | Bảng so sánh chi tiết `F1-score` từng lớp của tất cả mô hình trên 14 nhãn | Mục 5.3 | `comparison/f1_per_attack_comparison.csv` & `comparison/f1_per_attack_chart.png` | **Sinh tự động ở Bước 5** |
| **Hình 5.3–5.5** | Ma trận nhầm lẫn chuẩn hóa theo hàng (*Normalized Confusion Matrix*) của RF, LightGBM và MLP | Mục 5.3 | `models/*/evidence/confusion_matrix.png` | **Đã có sẵn** |
| **Bảng 5.5** | Kết quả kiểm thử nhận diện & đối chiếu Ground Truth của 4 chế độ mô hình (gồm `Ensemble`) trên tập mẫu chuẩn `test_sample.csv` (700 gói cân bằng 14 lớp) | Mục 5.4.1 | `comparison/sample_replay_benchmark.csv` & `evidence/cli_runs/csv_replay_report.json` | **Sinh tự động ở Bước 5** |
| **Bảng 5.6** | Thống kê kết quả gom cụm sự cố và truy vết nguồn gốc tấn công trên toàn bộ tập Test AWID3 (`trace_results.json`) | Mục 5.4.1 | `evidence/trace_summary_awid3_test.csv` (tổng hợp từ `trace_results.json`) | **Sinh tự động ở Bước 5** |
| **Hình 5.6 & Log** | Kết quả chạy thực tế công cụ `WIDS-CLI` phân tích tệp bắt gói `.pcap` / `.cap` (gồm cả khung Deauth, Disas, Evil Twin, ARP/IP Attack) kèm truy vết MAC/OUI/IP/BSSID/RSSI | Mục 5.4.2 | `evidence/cli_runs/pcap_detection_output.txt` & `evidence/cli_runs/pcap_alerts.json` | **Sinh tự động ở Bước 5** |
| **Hình 5.7 & Log** | Kịch bản kiểm thử thực địa tích hợp `aircrack-ng` (`airmon-ng`, `airodump-ng`, `aireplay-ng` / giao diện Monitor Mode) | Mục 5.4.3 | Script kiểm chứng + Log mẫu tại `evidence/cli_runs/` & hướng dẫn thu ảnh thực tế trên card Wi-Fi | **Sinh khung & kịch bản chạy ở Bước 4–5** |
