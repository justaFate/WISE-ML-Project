# BÁO CÁO TIẾN ĐỘ DỰ ÁN & BẢN ĐỒ KỸ THUẬT TOÀN BỘ REPOSITORY

> **Mục đích tài liệu:** Tài liệu tổng hợp toàn diện bối cảnh học thuật, quy tắc quản lý dự án, số liệu thực nghiệm đã khóa sổ và chức năng kỹ thuật của từng tệp trong kho mã nguồn, kết hợp trực tiếp với `reports/REPORT_OUTLINE.md` và `reports/AR9271_TEST_PLAN.md` phục vụ triển khai thực nghiệm và biên soạn báo cáo.

---

## 1. THÔNG TIN CỐT LÕI & QUY TẮC BẮT BUỘC CỦA DỰ ÁN

* **Môn học & Đề tài:** Đồ án môn **An toàn mạng không dây (Wireless Network Security)** — Ứng dụng Học máy phát hiện **13 loại tấn công mạng không dây / đa tầng** trên bộ dữ liệu chuẩn **AWID3 (CSV version)** (`14` lớp: `Normal` + `Deauth`, `Disas`, `(Re)Assoc`, `RogueAP`, `Krack`, `Kr00k`, `SSH`, `Botnet`, `Malware`, `SQL_Injection`, `SSDP`, `Evil_Twin`, `Website_spoofing`) kết hợp **Truy vết nguồn gốc tấn công đa tầng** (MAC, hãng phần cứng IEEE OUI, IP:Port, BSSID, SSID, kênh tần số, cự ly ước lượng từ RSSI và cờ cảnh báo `[Mạo danh AP]`).
* **Định hướng mô hình Học máy:**
  * Huấn luyện và đánh giá công bằng **3 mô hình độc lập** (`LightGBM`, `Random Forest`, `MLP`) trên **cùng một không gian 249 đặc trưng** (`241` đặc trưng giao thức chống rò rỉ + `8` đặc trưng cửa sổ luồng nhân quả `1s`).
  * Sử dụng kết quả đối sánh thực nghiệm để chứng minh sự vượt trội của **`LightGBM`** và chọn **`LightGBM`** làm mô hình mặc định cho công cụ dòng lệnh `wids` (vẫn cho phép chuyển đổi qua `-m {lightgbm,random_forest,mlp}` hoặc chạy đối sánh trực tiếp bằng `--compare-models`).
  * **Nguyên tắc liêm chính học thuật:** Không dùng mô hình lai ghép giả tạo (*synthetic ensemble*), **tuyệt đối không gán nhãn cứng theo cổng/URI ở tầng 4–7** (toàn bộ phân loại L3–L7 do ML quyết định; tầng ngữ cảnh `WirelessContextInspector` chỉ kiểm chứng bất biến trạng thái tầng Liên kết dữ liệu IEEE 802.11).
  * **Phạm vi giao diện:** Hoàn thiện trọn vẹn công cụ CLI `wids`; phần giao diện đồ họa (**GUI / Web SOC Dashboard**) được định vị tại **Chương 6 — Hướng phát triển**.
* **Quy tắc quản lý Git bắt buộc:**
  * **CHỈ đẩy code lên remote `wise`:** `https://github.com/justaFate/WISE-ML-Project.git` (nhánh `main`).
  * **TUYỆT ĐỐI KHÔNG push lên remote `origin`** (`git@github.com:HuyDucNguyenn/ML-for-Wireless-Security-Threats-Identification.git`).
  * **KHÔNG commit** thư mục tài liệu tham khảo nội bộ `report-ref/`, môi trường ảo `.venv/` hoặc thư mục nhật ký tạm `logs/`.
* **Môi trường thực thi cục bộ:**
  * Python virtualenv: `.venv` tại thư mục gốc dự án (đã cài đặt editable package `wids`).
  * Lệnh chạy nhanh: `.venv/bin/wids ...` và `MPLCONFIGDIR=/tmp/mpl .venv/bin/python -m pytest -v`.

---

## 2. TRẠNG THÁI TIẾN ĐỘ TỔNG THỂ

- [x] **Giai đoạn 1 — Hợp nhất & Làm sạch Kho mã nguồn:**
  - Hợp nhất thành công 3 nhánh phát triển mô hình (`LightGBM`, `Random Forest`, `MLP`) và tích hợp các điểm mạnh từ cả hai kho mã nguồn (bộ chia dữ liệu theo thời gian `dataset_splitter.py`, số liệu đối chứng `numeric_only_baseline`).
  - Xóa bỏ các kịch bản rời rạc cũ, tệp rác và làm sạch toàn bộ chú thích mã nguồn.
- [x] **Giai đoạn 2 — Nâng cấp Pipeline Thế hệ 2 (Causal Flow-Window + Anti-Leakage) & Huấn luyện lại trên Kaggle CPU:**
  - Kiểm toán bộ dữ liệu `train.parquet` / `val.parquet` / `test.parquet` trên Kaggle (`~7.49M` dòng, giữ trọn 100% `6,575,504` khung tấn công của AWID3 gốc và nguyên vẹn 254 cột thô).
  - Xây dựng bộ trích xuất 8 đặc trưng cửa sổ luồng nhân quả `O(1)` (`shared/flow_features.py`), khôi phục `frame.len`, tính tổng độ dài IE `wlan.tag.length`, bảo toàn chuỗi thẻ `wlan.tag`, loại bỏ triệt để cột gây rò rỉ phần cứng/cường độ sóng phòng Lab (`wlan_radio.signal_dbm`, `tcp.time_relative`, `arp.*`), cân bằng trọng số dưới tuyến tính và tinh chỉnh ngưỡng `class_priors` trên tập Validation.
  - Huấn luyện đồng bộ cả 3 mô hình trên Kaggle CPU bằng `tools/train_all_models.py` và cập nhật toàn bộ `model.joblib`, `metadata.json` cùng biểu đồ đánh giá vào kho mã nguồn.
- [x] **Giai đoạn 3 — Hoàn thiện Công cụ CLI `wids`, Chuẩn hóa Phần cứng Atheros AR9271 & Kiểm chứng 13/13 Loại Tấn công:**
  - Tích hợp 5 lệnh con trong `wids`: `detect`, `live`, `airmon`, `attacks`, `benchmark`; hỗ trợ `.csv`, `.parquet`, `.pcap`, `.pcapng`, `.cap` (`airodump-ng`), giải mã trực tiếp lưu lượng WPA2 (`--wpa-key`), điều khiển `airmon-ng` Monitor Mode và tương thích giao diện Ethernet LAN (`DLT_EN10MB`).
  - Cài đặt cơ chế gom cụm sự cố theo phiên chiến dịch `(attack, bssid/source_ip)` với cửa sổ `30s`, lọc nhiễu đơn khung (`--min-frames`) và bộ hợp nhất liên lô không lặp dòng `LiveIncidentMerger` (`--alert-cooldown 10s`).
  - Chuẩn hóa tương thích phần cứng thu sóng thực tế **Qualcomm Atheros AR9271 (`0cf3:9271`, driver `ath9k_htc`, đơn băng tần 2.4 GHz)**: tự động nhận diện giao diện USB 15 ký tự `wlx<MAC>` sang `wlan0mon`, chặn cấu hình nhầm kênh 5 GHz, bù trừ chính xác cờ `4-byte FCS` (`radiotap.flags.fcs`) trên khung `26-byte Radiotap`, xây dựng công cụ kiểm chuẩn `tools/ar9271_testbench.py` và quy trình thực địa 5 kịch bản `reports/AR9271_TEST_PLAN.md`.
  - Xác nhận phát hiện và quy kết nguồn chính xác cho **trọn vẹn 13/13 loại tấn công AWID3** trên tệp `.cap` mẫu, cấu hình khung `ath9k_htc` 2.4 GHz và `.pcap` Ethernet LAN; vượt qua **`9/9` bài kiểm thử tự động `pytest`**.
- [x] **Giai đoạn 4 — Thu thập Khép kín Dữ liệu, Biểu đồ & Hướng dẫn Triển khai Từ Máy Trắng:**
  - Đã xuất đầy đủ bảng CSV, JSON, log chạy CLI, báo cáo kiểm chuẩn `ar9271_preflight_report.json` và biểu đồ PNG xuyên suốt 3 thế hệ đối chứng (`Numeric-only` -> `Frame-only Gen-1` -> `Causal Flow-Window Gen-2`).
  - Hoàn thiện hướng dẫn cài đặt từ đầu cho máy chưa cài đặt bất kỳ công cụ nào và bảng xử lý sự cố thực tế trên `README.md`.
- [ ] **Giai đoạn 5 — Viết Báo cáo Học thuật 6 Chương *(Bước tiếp theo)*:**
  - Soạn thảo báo cáo chi tiết tiếng Việt bám sát đề cương `reports/REPORT_OUTLINE.md` và định dạng/văn phong học thuật của 3 báo cáo mẫu trong `report-ref/`.

---

## 3. TÓM TẮT SỐ LIỆU CHỐT & LUẬN ĐIỂM PHẢN BIỆN HỌC THUẬT

### 3.1. Bảng hiệu năng 3 mô hình Thế hệ 2 trên tập Test AWID3 (`1,123,085` khung tin)

| Mô hình | Accuracy | Macro-F1 | Weighted-F1 | Độ lệch khi khử Clock (`Live/PCAP`) | Thời gian Train (CPU) | Độ trễ suy luận |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **LightGBM** *(Mặc định)* | **96.33%** | **80.30%** | **96.24%** | **0.00% (`0.0000`)** | **163.83s** | 0.040 ms/gói |
| **Random Forest** | 96.17% | 76.65% | 96.10% | **0.00% (`0.0000`)** | 173.59s | 0.067 ms/gói |
| **MLP** | 95.50% | 75.26% | 95.35% | -0.54% (`-0.0054`) | 393.56s | **0.009 ms/gói** |

### 3.2. Các luận điểm cốt lõi dùng trong Chương 5 & Bảo vệ Đồ án

1. **Bước nhảy F1 nhờ Đặc trưng Luồng nhân quả (`comparison/flow_window_ablation.csv`):**
   * So với Thế hệ 1 (chỉ xét từng gói đơn lẻ), Thế hệ 2 nâng F1 của `Malware` từ `39.84%` lên **`98.07%`** trên LightGBM (`7.53%` -> **`97.29%`** trên Random Forest), `RogueAP` từ `49.44%` lên **`100.00%`**, `SQL_Injection` trên Random Forest từ `1.01%` lên **`58.08%`**, đồng thời giữ vững F1 gần tuyệt đối trên `SSDP` (`100.00%`), `SSH` (`99.89%`), `Website_spoofing` (`99.52%`), `Deauth` (`99.38%`), `Botnet` (`99.20%`), `Evil_Twin` (`92.73%`), `Krack` (`81.33%`), `(Re)Assoc` (`79.07%`).
2. **Tính bất biến môi trường thu sóng (`comparison/clock_drift_generalization.csv`):**
   * Nhờ loại bỏ cường độ sóng cố định phòng Lab (`wlan_radio.signal_dbm`) và các trường đồng hồ phiên (`radiotap.timestamp.ts`, `wlan_radio.timestamp`, `tcp/udp.time_relative`), khi chuyển từ dữ liệu CSV sang chế độ bắt gói thực tế (`PCAP/Live`), `LightGBM` và `Random Forest` đạt **độ lệch `0.0000`** (so với mức sụt giảm `-44%` Macro-F1 ở Thế hệ 1).
3. **Giải thích bản chất giao thức của cặp `{Disas, Kr00k}` & vai trò của `WirelessContextInspector`:**
   * Trên ma trận nhầm lẫn tập Test (`models/lightgbm/evidence/confusion_matrix.png`), **0% khung `Disas` và `Kr00k` bị bỏ lọt thành `Normal`** (tỷ lệ bắt trúng nhóm tấn công ngắt kết nối đạt `>99.9%`), nhưng hai nhãn này giao thoa chéo nhau ở cả 3 mô hình khi đã khử sạch rò rỉ RSSI.
   * **Nguyên nhân vật lý/giao thức:** Để khai thác lỗ hổng `Kr00k` (CVE-2019-15126), kẻ tấn công phát ngập lụt chính khung `802.11 Disassociation` (`wlan.fc.type=0, subtype=10, reason_code=7, frame.len=86`) giống hệt tấn công `Disas` ở tầng header, đồng thời trong bộ dữ liệu AWID3 tốc độ phát gói giữa pha đầu (`Train`) và pha cuối (`Test`) của hai kịch bản đảo chiều nhau.
   * **Giải pháp kiến trúc trong `wids`:** Trên luồng PCAP/Live, `WirelessContextInspector` theo dõi máy trạng thái IEEE 802.11 — nếu ngay sau khung `Disassociation` xuất hiện khung dữ liệu mã hóa `CCMP` (`wlan.fc.protected=1`) rò rỉ trước khi bắt tay lại EAPOL (hoặc khóa `TK=0`), hệ thống định danh chính xác `Kr00k`; ngược lại là `Disas`.
4. **Giải thích F1 đơn gói (`56.09%`) so với tỷ lệ phát hiện phiên (`100%`) của `SQL_Injection`:**
   * Một phiên khai thác HTTP/HTTPS SQLi luôn bao gồm ~40% gói điều khiển TCP (`SYN`, `SYN-ACK`, `ACK`, `FIN`) không mang tải trọng ứng dụng nên xét đơn lẻ từng gói chúng hoàn toàn giống gói TCP bình thường; khi gom cụm theo phiên chiến dịch trong `tracer.py`, **100% phiên tấn công `SQL_Injection` đều được phát hiện và truy vết đúng nguồn**.

---

## 4. BÁO CÁO Ý NGHĨA KỸ THUẬT TỪNG FILE TRONG REPOSITORY

### 4.1. Nhóm Cấu hình Gốc & Tài liệu Hướng dẫn
* [pyproject.toml](file:///home/anhp/Downloads/WISE/tmp/ML-for-Wireless-Security-Threats-Identification/pyproject.toml): Cấu hình đóng gói Python chuẩn PEP 621, đăng ký lệnh thực thi toàn cục `wids = "tools.wids_cli:main"` và cấu hình đường dẫn kiểm thử `pytest`.
* [requirements.txt](file:///home/anhp/Downloads/WISE/tmp/ML-for-Wireless-Security-Threats-Identification/requirements.txt): Danh sách các thư viện phụ thuộc tối thiểu để huấn luyện mô hình và vận hành CLI (`numpy`, `pandas`, `pyarrow`, `scikit-learn`, `lightgbm`, `joblib`, `matplotlib`, `rich`, `pytest`).
* [.gitignore](file:///home/anhp/Downloads/WISE/tmp/ML-for-Wireless-Security-Threats-Identification/.gitignore): Quy tắc loại trừ các tệp sinh tự động (`.venv/`, `__pycache__/`, `.pytest_cache/`, `logs/`, dữ liệu thô `.parquet` dung lượng lớn và thư mục `report-ref/`).
* [README.md](file:///home/anhp/Downloads/WISE/tmp/ML-for-Wireless-Security-Threats-Identification/README.md): Tài liệu tổng quan kiến trúc, bảng hiệu năng Thế hệ 2 của 3 mô hình, hướng dẫn cài đặt từ con số 0 cho máy mới (Ubuntu/Debian/Kali/Fedora/Arch & lưu ý WSL2/VM Passthrough), quy trình vận hành thực tế với USB Atheros AR9271, bảng xử lý sự cố và lệnh huấn luyện đồng bộ trên Kaggle CPU.

### 4.2. Nhóm Thư viện Lõi Dùng chung (`shared/`)
* [config.py](file:///home/anhp/Downloads/WISE/tmp/ML-for-Wireless-Security-Threats-Identification/shared/config.py): Định nghĩa danh sách 14 nhãn chuẩn AWID3 (`LABELS`), 46 cột siêu dữ liệu phục vụ truy vết và chuẩn hóa khung (`METADATA_COLUMNS`, bao gồm `radiotap.length` và `radiotap.flags.fcs`), danh sách cột định danh loại bỏ (`DROP_COLUMNS`), tập cột phần cứng/RSSI/đồng hồ bị triệt tiêu (`EXCLUDED_HARDWARE_FEATURES`), và từ điển đặc tả học thuật 13 loại tấn công (`ATTACK_PROFILES`: tầng giao thức, chế độ thu sóng, cơ chế và trường truy vết chính).
* [dataset_splitter.py](file:///home/anhp/Downloads/WISE/tmp/ML-for-Wireless-Security-Threats-Identification/shared/dataset_splitter.py): Công cụ tiền xử lý dữ liệu thô AWID3 từ CSV sang Parquet và chia tập `70% Train / 15% Validation / 15% Test` theo đúng trật tự thời gian (`assign_temporal_splits`) trên từng lớp nhằm ngăn chặn rò rỉ dữ liệu tương lai.
* [flow_features.py](file:///home/anhp/Downloads/WISE/tmp/ML-for-Wireless-Security-Threats-Identification/shared/flow_features.py): Bộ trích xuất **8 đặc trưng cửa sổ luồng nhân quả suy giảm hàm mũ** độ phức tạp `O(1)` mỗi gói (`CausalFlowExtractor` cho suy luận trực tiếp và `compute_flow_features_from_parquet` cho tiền xử lý Parquet tốc độ cao ~4.7s / 1.12M gói), bao gồm: khoảng cách liên gói `flow.src_iat`, tốc độ gói/byte theo nguồn `flow.src_pkt_rate_1s`, `flow.src_byte_rate_1s`, tốc độ/trung bình/độ lệch chuẩn kích thước gói hội thoại hai chiều `flow.conv_pkt_rate_1s`, `flow.conv_mean_len_1s`, `flow.conv_std_len_1s`, tỷ lệ khung quản trị `flow.src_mgmt_ratio_1s` và biến thiên cổng đích `flow.src_port_churn_1s`.
* [feature_pipeline.py](file:///home/anhp/Downloads/WISE/tmp/ML-for-Wireless-Security-Threats-Identification/shared/feature_pipeline.py): Đường ống chuẩn hóa đặc trưng hợp nhất cho cả huấn luyện và suy luận thời gian thực (`LiveFeatureProcessor`): giải mã số thập lục phân `0x...`, tính tổng chuỗi độ dài IE `wlan.tag.length`, ánh xạ từ điển gạch ngang AWID3 (`wlan.tag`, `http.request.line`), nén biên độ `log_compress_features` cho MLP, khử đồng hồ phiên (`SESSION_CLOCK_COLUMNS`), và điều hợp chiều dài khung `Radiotap` + cờ `4-byte FCS` (`radiotap.flags.fcs`) / khung `Ethernet II` sang chuẩn 802.11 (`adapt_ethernet_row_if_needed`).
* [training_core.py](file:///home/anhp/Downloads/WISE/tmp/ML-for-Wireless-Security-Threats-Identification/shared/training_core.py): Hạt nhân huấn luyện dùng chung cho cả 3 mô hình: tính đặc trưng luồng trên toàn bộ dòng thời gian Parquet trước khi lấy mẫu dưới (`Normal`, `SSDP`), nạp cột tiết kiệm RAM, tính trọng số lớp cân bằng dưới tuyến tính $w_c = (N_{\max}/N_c)^{0.42}$, tối ưu vector `class_priors` trên tập Validation theo chỉ số `Macro-F1`, xuất biểu đồ đánh giá và trích xuất tập mẫu liên tục (`export_contiguous_test_sample`).
* [predictor.py](file:///home/anhp/Downloads/WISE/tmp/ML-for-Wireless-Security-Threats-Identification/shared/predictor.py): Giao diện nạp mô hình và suy luận xác suất thống nhất (`ModelPredictor`, `load_predictor`) cho `lightgbm`, `random_forest` và `mlp`; tự động áp dụng `excluded_columns`, hiệu chỉnh `class_priors`, quản lý trạng thái luồng và kết nối với `WirelessContextInspector`.
* [wireless_context.py](file:///home/anhp/Downloads/WISE/tmp/ML-for-Wireless-Security-Threats-Identification/shared/wireless_context.py): Bộ kiểm chứng trạng thái giao thức **thuần tầng Liên kết dữ liệu IEEE 802.11** (`WirelessContextInspector`) khi đọc PCAP hoặc bắt sống: kiểm tra ngưỡng tốc độ ngập lụt khung quản trị (`Deauth`, `Disas`, `(Re)Assoc`) để không báo giả khung ngắt kết nối đơn lẻ hợp lệ, đối chiếu `BSSID-SSID` với `--trusted-ap` để tách bạch `Evil_Twin` và `RogueAP`, đếm lặp `EAPOL Replay Counter` cho `Krack`, và bắt khung `CCMP` rò rỉ ngay sau ngắt kết nối cho `Kr00k`.
* [oui.py](file:///home/anhp/Downloads/WISE/tmp/ML-for-Wireless-Security-Threats-Identification/shared/oui.py): Thư viện chuẩn hóa địa chỉ MAC/chuỗi đa trị, kiểm tra MAC quảng bá/đa hướng hoặc MAC ngẫu nhiên hóa cục bộ (LAA), tra cứu hãng sản xuất phần cứng qua cơ sở dữ liệu tiền tố **IEEE OUI** (tích hợp sẵn Qualcomm Atheros, Alfa Network, TP-Link TL-WN722N v1, ASUS, Intel...), quy đổi tần số vô tuyến (`MHz`) sang kênh Wi-Fi (2.4 GHz / 5 GHz) và ước lượng khoảng cách vật lý từ `RSSI (dBm)`.
* [tracer.py](file:///home/anhp/Downloads/WISE/tmp/ML-for-Wireless-Security-Threats-Identification/shared/tracer.py): Động cơ quy kết nguồn gốc tấn công đa tầng (`trace_packet_source`), gắn cảnh báo giả mạo địa chỉ AP (`[Mạo danh AP]`), gom cụm các gói tin rời rạc thành sự cố chiến dịch (`build_incidents_from_predictions`) theo khóa phiên `(attack, bssid/source_ip)` kèm lọc nhiễu đơn khung (`min_frames`), và bộ khử trùng lặp cảnh báo trực tiếp theo chu kỳ `LiveIncidentMerger`.
* [compare.py](file:///home/anhp/Downloads/WISE/tmp/ML-for-Wireless-Security-Threats-Identification/shared/compare.py): Công cụ tổng hợp số liệu và vẽ biểu đồ đối sánh 3 mô hình trên tập Test đầy đủ, bảng đối chứng giải mã đặc trưng (`feature_decoding_ablation.csv`), bảng đối chứng Thế hệ 1 vs Thế hệ 2 (`flow_window_ablation.csv`), và thực nghiệm khử đồng hồ phiên (`clock_drift_generalization.csv`).
* [test_sample.csv](file:///home/anhp/Downloads/WISE/tmp/ML-for-Wireless-Security-Threats-Identification/shared/test_sample.csv): Tập mẫu chuẩn gồm `1,120` khung tin (`80` khung liên tục x `14` lớp) trích xuất từ `test.parquet` dùng để kiểm thử nhanh CLI và đo độ lệch đồng hồ phiên.
* [lab_multi_attacks-01.cap](file:///home/anhp/Downloads/WISE/tmp/ML-for-Wireless-Security-Threats-Identification/shared/sample_captures/lab_multi_attacks-01.cap) & [lab_multi_attacks-01.csv](file:///home/anhp/Downloads/WISE/tmp/ML-for-Wireless-Security-Threats-Identification/shared/sample_captures/lab_multi_attacks-01.csv): Cặp tệp bắt gói chuẩn `802.11 Radiotap` (`574` khung tin chứa đủ 13 kịch bản tấn công AWID3) và bảng ánh xạ `airodump-ng` CSV đi kèm để kiểm thử trực tiếp qua `tshark`.

### 4.3. Nhóm Công cụ CLI, Thu thập Gói tin & Điều phối Huấn luyện (`tools/`)
* [wids_cli.py](file:///home/anhp/Downloads/WISE/tmp/ML-for-Wireless-Security-Threats-Identification/tools/wids_cli.py): Chương trình dòng lệnh chính (`wids`) xây dựng với thư viện `rich`, cung cấp 5 phân hệ:
  * `wids detect`: Phân tích tệp `.csv`/`.parquet`/`.pcap`/`.pcapng`/`.cap`, hỗ trợ `--compare-models`, `--wpa-key`, `--trusted-ap`, `--airodump-csv`, xuất báo cáo sự cố ra JSON (`-o`) và CSV (`--export-csv`).
  * `wids live`: Giám sát thời gian thực theo lô trên giao diện Monitor Mode hoặc Managed LAN, tự động hợp nhất cảnh báo qua `LiveIncidentMerger` (`--alert-cooldown`) và ghi nhật ký chuẩn hóa.
  * `wids airmon`: Quản lý trạng thái giao diện mạng, bật/tắt Monitor Mode qua `airmon-ng` / `iw`, khóa kênh cố định hoặc nhảy kênh tự động.
  * `wids attacks`: Hiển thị bảng tra cứu kỹ thuật của 13 loại tấn công AWID3.
  * `wids benchmark`: Tổng hợp toàn bộ bảng đối sánh và biểu đồ vào thư mục `comparison/`.
* [sniffer.py](file:///home/anhp/Downloads/WISE/tmp/ML-for-Wireless-Security-Threats-Identification/tools/sniffer.py): Tầng giao tiếp trực tiếp với `tshark` và `aircrack-ng`: tự động đối chiếu danh sách trường hợp lệ của phiên bản TShark hiện hành (`F` và `P`), truyền luồng PCAP qua `stdin` để tránh xung đột quyền AppArmor, giải mã `wlan.ssid` dạng hex trên TShark 4.x (`BssidSsidCache`), truyền khóa giải mã WPA2 (`uat:80211_keys`), nhận diện phần cứng `ath9k_htc` (`0cf3:9271`), xử lý tên giao diện USB 15 ký tự `wlx<MAC>` và điều khiển kênh thu sóng (`AircrackMonitorManager`).
* [ar9271_testbench.py](file:///home/anhp/Downloads/WISE/tmp/ML-for-Wireless-Security-Threats-Identification/tools/ar9271_testbench.py): Công cụ kiểm toán môi trường phần cứng Atheros AR9271 (`--check-env`), kiểm chuẩn tương thích khung `ath9k_htc` 26-byte Radiotap + 4-byte FCS băng tần 2.4 GHz trên cả 3 mô hình (`--verify-profile`) và đo kiểm thu sóng thụ động trực tiếp (`--live-smoke`).
* [train_all_models.py](file:///home/anhp/Downloads/WISE/tmp/ML-for-Wireless-Security-Threats-Identification/tools/train_all_models.py): Kịch bản điều phối huấn luyện một lượt trên Kaggle CPU — chỉ đọc `train.parquet`, `val.parquet`, `test.parquet` đúng 1 lần vào RAM (~2.2 GB), huấn luyện tuần tự cả `LightGBM`, `Random Forest`, `MLP` trên cùng ma trận đặc trưng, xuất tập mẫu, chạy đối sánh và đóng gói `/kaggle/working/wids_v2_outputs.zip`.

### 4.4. Nhóm Huấn luyện, Trọng số & Bằng chứng Từng Mô hình (`models/`)
* **Mô hình chính `LightGBM` (`models/lightgbm/`):**
  * [models/lightgbm/train.py](file:///home/anhp/Downloads/WISE/tmp/ML-for-Wireless-Security-Threats-Identification/models/lightgbm/train.py): Kịch bản huấn luyện và chọn siêu tham số GBDT (`fit_and_select_lightgbm`, tối ưu `Macro-F1` với dừng sớm và cân bằng trọng số lớp).
  * `artifacts/model.joblib` & `artifacts/metadata.json`: Tệp trọng số cây GBDT đã huấn luyện và siêu dữ liệu 249 đặc trưng, từ điển phân loại, giá trị trung vị mặc định cùng vector `class_priors`.
  * `evidence/`: Gồm [metrics.json](file:///home/anhp/Downloads/WISE/tmp/ML-for-Wireless-Security-Threats-Identification/models/lightgbm/evidence/metrics.json), [per_class_report.csv](file:///home/anhp/Downloads/WISE/tmp/ML-for-Wireless-Security-Threats-Identification/models/lightgbm/evidence/per_class_report.csv), ma trận nhầm lẫn [confusion_matrix.png](file:///home/anhp/Downloads/WISE/tmp/ML-for-Wireless-Security-Threats-Identification/models/lightgbm/evidence/confusion_matrix.png), biểu đồ độ quan trọng đặc trưng [feature_importance.png](file:///home/anhp/Downloads/WISE/tmp/ML-for-Wireless-Security-Threats-Identification/models/lightgbm/evidence/feature_importance.png) và ảnh chụp nhật ký huấn luyện Kaggle (`log1.png`–`log4.png`).
* **Mô hình đối chứng `Random Forest` (`models/random_forest/`):**
  * [models/random_forest/train.py](file:///home/anhp/Downloads/WISE/tmp/ML-for-Wireless-Security-Threats-Identification/models/random_forest/train.py): Kịch bản huấn luyện rừng ngẫu nhiên (`fit_and_select_random_forest` trên cùng 249 đặc trưng).
  * `artifacts/model.joblib` & `artifacts/metadata.json`: Trọng số và cấu hình suy luận của Random Forest.
  * `evidence/`: Gồm `metrics.json`, `per_class_report.csv`, `confusion_matrix.png` và `feature_importance.png`.
* **Mô hình đối chứng `MLP` (`models/mlp/`):**
  * [models/mlp/train.py](file:///home/anhp/Downloads/WISE/tmp/ML-for-Wireless-Security-Threats-Identification/models/mlp/train.py): Kịch bản huấn luyện mạng nơ-ron đa tầng (`FunctionTransformer(log_compress_features) -> StandardScaler -> MLPClassifier(256, 128)` kèm lấy mẫu bù lớp thiểu số).
  * `artifacts/model.joblib` & `artifacts/metadata.json`: Pipeline chuẩn hóa + mạng MLP đã huấn luyện.
  * `evidence/`: Gồm `metrics.json`, `per_class_report.csv`, `confusion_matrix.png`, đường cong hội tụ [training_curve.png](file:///home/anhp/Downloads/WISE/tmp/ML-for-Wireless-Security-Threats-Identification/models/mlp/evidence/training_curve.png) và ảnh chụp huấn luyện (`MLP_Kaggle_Train_1..2.png`).

### 4.5. Nhóm Kiểm thử Tự động (`tests/`)
* [pcap_factory.py](file:///home/anhp/Downloads/WISE/tmp/ML-for-Wireless-Security-Threats-Identification/tests/pcap_factory.py): Bộ sinh tệp bắt gói nhị phân chuẩn `IEEE 802.11 Radiotap (.cap)` (tính đầy đủ checksum IP/TCP/UDP chuẩn RFC 1071 cho cả 13 kịch bản tấn công AWID3) và tệp `Ethernet II (.pcap)` phục vụ kiểm thử hồi quy không phụ thuộc phần cứng thu sóng.
* [test_wids.py](file:///home/anhp/Downloads/WISE/tmp/ML-for-Wireless-Security-Threats-Identification/tests/test_wids.py): Bộ 9 bài kiểm thử tự động `pytest` kiểm tra toàn diện: từ điển 13 tấn công, tra cứu OUI/RSSI/kênh, chuẩn hóa đặc trưng luồng & thẻ IE, chia tập thời gian chống rò rỉ, bộ kiểm chứng L2 `WirelessContextInspector`, gom cụm phiên & `LiveIncidentMerger`, chu trình huấn luyện khép kín 3 mô hình, phát hiện đủ 13/13 tấn công qua CLI trên `.cap`/`.pcap` Ethernet, và tương thích phần cứng `ath9k_htc` (`0cf3:9271`, `26-byte Radiotap + 4-byte FCS`, ràng buộc 2.4 GHz).

### 4.6. Nhóm Bảng số liệu Đối sánh & Bằng chứng Thực nghiệm (`comparison/` & `evidence/`)
* **Thư mục `comparison/` (Số liệu & Biểu đồ dùng trực tiếp cho Chương 5):**
  * [summary_table.csv](file:///home/anhp/Downloads/WISE/tmp/ML-for-Wireless-Security-Threats-Identification/comparison/summary_table.csv) & [comparison_chart.png](file:///home/anhp/Downloads/WISE/tmp/ML-for-Wireless-Security-Threats-Identification/comparison/comparison_chart.png): Bảng và biểu đồ 4 khung so sánh tổng thể Accuracy, Macro-F1, thời gian huấn luyện và độ trễ suy luận của 3 mô hình.
  * [f1_per_attack_comparison.csv](file:///home/anhp/Downloads/WISE/tmp/ML-for-Wireless-Security-Threats-Identification/comparison/f1_per_attack_comparison.csv) & [f1_per_attack_chart.png](file:///home/anhp/Downloads/WISE/tmp/ML-for-Wireless-Security-Threats-Identification/comparison/f1_per_attack_chart.png): Bảng và biểu đồ cột nhóm so sánh `F1-score` trên từng lớp của cả 14 nhãn.
  * [feature_decoding_ablation.csv](file:///home/anhp/Downloads/WISE/tmp/ML-for-Wireless-Security-Threats-Identification/comparison/feature_decoding_ablation.csv): Đối chứng hiệu quả giải mã đặc trưng đa kiểu (`Numeric-only` vs `Typed Pipeline`).
  * [flow_window_ablation.csv](file:///home/anhp/Downloads/WISE/tmp/ML-for-Wireless-Security-Threats-Identification/comparison/flow_window_ablation.csv): Đối chứng bước nhảy hiệu năng từ Thế hệ 1 (`Frame-only`) lên Thế hệ 2 (`Causal Flow-Window`) trên cả 3 mô hình.
  * [sample_replay_benchmark.csv](file:///home/anhp/Downloads/WISE/tmp/ML-for-Wireless-Security-Threats-Identification/comparison/sample_replay_benchmark.csv): Hiệu năng và tốc độ suy luận thực tế trên tập mẫu `1,120` khung tin cân bằng 14 lớp.
  * [clock_drift_generalization.csv](file:///home/anhp/Downloads/WISE/tmp/ML-for-Wireless-Security-Threats-Identification/comparison/clock_drift_generalization.csv) & [clock_drift_chart.png](file:///home/anhp/Downloads/WISE/tmp/ML-for-Wireless-Security-Threats-Identification/comparison/clock_drift_chart.png): Thực nghiệm chứng minh khả năng kháng trôi đồng hồ phiên (`0.00%` độ lệch trên LightGBM & Random Forest).
* **Thư mục `evidence/` (Dữ liệu đối chứng lịch sử & Kết quả chạy thực tế CLI):**
  * [attribution_13_attacks_summary.csv](file:///home/anhp/Downloads/WISE/tmp/ML-for-Wireless-Security-Threats-Identification/evidence/attribution_13_attacks_summary.csv): Bảng tổng hợp kết quả nhận diện và quy kết nguồn gốc thực tế trên đủ **13/13** loại tấn công AWID3 (`verified_in_pcap_suite = True` cả 13 dòng).
  * [ar9271_preflight_report.json](file:///home/anhp/Downloads/WISE/tmp/ML-for-Wireless-Security-Threats-Identification/evidence/ar9271_preflight_report.json): Báo cáo kiểm chuẩn tương thích định dạng khung `ath9k_htc` (`26-byte Radiotap + 4-byte FCS`, băng tần 2.4 GHz) đối sánh cả 3 mô hình (`LightGBM` đạt `13/13` lớp, `0` báo giả ngắt kết nối đơn lẻ).
  * `evidence/cli_runs/`: Lưu trữ nguyên bản đầu ra bảng màu CLI (`.txt`), báo cáo sự cố chi tiết (`.json`) và bảng sự cố phẳng (`.csv`) cho lệnh `wids attacks` (`attacks_catalog.txt`), `wids benchmark` (`benchmark_output.txt`), quét CSV 14 lớp (`csv_14classes_*`) và quét tệp bắt gói `.cap` 13 kịch bản (`pcap_multi_attacks_*`).
  * `evidence/frame_only_baseline/` & `evidence/numeric_only_baseline/`: Lưu trữ kết quả gốc của Thế hệ 1 (chỉ xét khung đơn lẻ) và bản cơ sở chỉ lấy cột số thuần túy, làm tư liệu đối chứng khách quan trong Chương 5.

### 4.7. Nhóm Đề cương & Tài liệu Mẫu Báo cáo (`reports/` & `report-ref/`)
* [REPORT_OUTLINE.md](file:///home/anhp/Downloads/WISE/tmp/ML-for-Wireless-Security-Threats-Identification/reports/REPORT_OUTLINE.md): Đề cương chi tiết 6 chương của báo cáo đồ án kèm **Ma trận ánh xạ Bảng biểu / Hình vẽ** trỏ trực tiếp tới từng tệp dữ liệu trong `comparison/`, `models/*/evidence/` và `evidence/`.
* [AR9271_TEST_PLAN.md](file:///home/anhp/Downloads/WISE/tmp/ML-for-Wireless-Security-Threats-Identification/reports/AR9271_TEST_PLAN.md): Quy trình chuẩn (SOP) và 5 kịch bản kiểm thử thực địa hệ thống `wids` với card thu sóng USB **Qualcomm Atheros AR9271 (`ath9k_htc`, 2.4 GHz)** phục vụ trực tiếp Mục 5.4.3 của báo cáo.
* `report-ref/` *(chỉ lưu cục bộ để tham khảo văn phong & bố cục, không đưa lên Git)*: Chứa 3 báo cáo đồ án mẫu (`Cryptography.md`, `Ethical Hacking.md`, `Web Programming.md`) làm chuẩn định dạng trình bày học thuật khi bước sang Giai đoạn 5 (viết báo cáo).
