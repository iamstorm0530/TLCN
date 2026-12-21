# Kết quả đo bổ sung cho báo cáo

Tài liệu này ghi các số tổng hợp đã đo trên Monitoring Server. Các phép đo sử dụng model 6 đặc trưng có SHA-256 `4aca0f92ef5ad0d64f30f68c2bba7d181c18902e2f6bada91559cdfa3a581544`. Lệnh tái lập nằm trong [README của bộ minh chứng](README.md), mục 8–9. Các tệp log gốc, nhãn theo từng cửa sổ, model và kết quả JSON/CSV mới được giữ ngoài Git.

## FPR trên tập Normal diagnostic

Từ 5.000 cửa sổ Normal đã duyệt, quy trình loại 2.478 cửa sổ chồng lấn và chia 2.522 cửa sổ còn lại thành 1.765 train, 378 calibration và 379 diagnostic. Model 6 đặc trưng cho **FP=0/379, FPR=0,000** trên tập diagnostic đối với Isolation Forest, KNN, One-Class SVM, Hard Voting 2/3 và Soft Voting. Đây là phép đo trong giai đoạn phát triển trên cùng lab; nó không bảo đảm FPR bằng 0 ngoài môi trường đó. Nguồn VM: `report_evidence/2026-12-09/focused_training_summary.json`, `normal_split_summary.json`.

## Ablation 2×2 có kiểm soát

Hai không gian 31 và 6 đặc trưng được fit trên cùng 317 cửa sổ Normal, hiệu chỉnh trên cùng 69 cửa sổ, dùng cùng siêu tham số và seed 42, rồi chấm trên cùng 23 cửa sổ có nhãn Human (15 bất thường, 8 Normal). Bản 6 đặc trưng seed 42 tái tạo model đã khóa. Bản 31 đặc trưng là đối chứng fit lại. Đây là phân tích hậu nghiệm sau khi tập kiểm thử đã được xem, không phải lần nghiệm thu độc lập mới.

| Đặc trưng | Bỏ phiếu | TP | TN | FP | FN | Precision | Recall | F1 | FPR | PR-AUC hình thang | ROC-AUC |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 31 | Hard 2/3 | 15 | 7 | 1 | 0 | 0,938 | 1,000 | 0,968 | 0,125 | — | — |
| 31 | Soft | 15 | 7 | 1 | 0 | 0,938 | 1,000 | 0,968 | 0,125 | 0,991 | 0,983 |
| 6 | Hard 2/3 | 15 | 8 | 0 | 0 | 1,000 | 1,000 | 1,000 | 0,000 | — | — |
| 6 | Soft | 3 | 8 | 0 | 12 | 1,000 | 0,200 | 0,333 | 0,000 | 0,861 | 0,600 |

PR-AUC và ROC-AUC dùng điểm liên tục; không gán AUC cho quyết định Hard Voting nhị phân. Trên 379 cửa sổ Normal diagnostic, đối chứng 31 đặc trưng fit lại có FP=0 (Hard) và FP=1 (Soft). Các số này không nên trộn với kết quả của model 31 đặc trưng cũ, vì nguồn fit khác nhau. Nguồn VM: `controlled_ablation_and_seeds.json`.

### Ngưỡng và kết quả ba mô hình đơn của bản 6 đặc trưng

| Mô hình | Ngưỡng | TP | TN | FP | FN | Precision | Recall | F1 | FPR | PR-AUC hình thang | ROC-AUC |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Isolation Forest | 0,429333 | 3 | 8 | 0 | 12 | 1,000 | 0,200 | 0,333 | 0,000 | 0,861 | 0,600 |
| KNN distance | 0,000000 | 15 | 8 | 0 | 0 | 1,000 | 1,000 | 1,000 | 0,000 | 1,000 | 1,000 |
| One-Class SVM | −0,792569 | 15 | 8 | 0 | 0 | 1,000 | 1,000 | 1,000 | 0,000 | 1,000 | 1,000 |

Ngưỡng được lấy từ 69 cửa sổ calibration, với quy tắc `score > threshold`. Nguồn VM: `focused_training_summary.json`, `heldout_metrics.json`.

### Kiểm tra đa seed

| Seed Isolation Forest | Ngưỡng IF | Hard Voting trên 23 cửa sổ (TP/TN/FP/FN) | FP trên 379 Normal |
|---:|---:|---|---:|
| 7 | 0,426773 | 15/8/0/0 | 0 |
| 42 (model khóa) | 0,429333 | 15/8/0/0 | 0 |
| 2026 | 0,429050 | 15/8/0/0 | 0 |

KNN và One-Class SVM cố định trong phép thử này. Kết quả đa seed là phân tích độ ổn định hậu nghiệm, không dùng để chọn lại model sau khi xem nhãn kiểm thử. Nguồn VM: `controlled_ablation_and_seeds.json`.

## Phát hiện theo lượt S1–S5

Một lượt được tính là phát hiện offline nếu log gốc khớp manifest, có cửa sổ được chọn chứa sự kiện của lượt đó, cửa sổ được Human gán bất thường và Hard Voting của model khóa bật cờ.

| Kịch bản | Lượt có log khớp | Lượt có cửa sổ trong gói | Lượt phát hiện offline |
|---|---:|---:|---:|
| S1 | 10/10 | 10/10 | 10/10 |
| S2 | 10/10 | 10/10 | 10/10 |
| S3 | 10/10 | 10/10 | 10/10 |
| S4 | 10/10 | 8/10 | 8/10 |
| S5 | 10/10 | 8/10 | 8/10 |
| **Tổng** | **50/50** | **46/50** | **46/50** |

Bốn lượt `S4_01`, `S4_02`, `S5_01`, `S5_02` có log gốc nhưng không có cửa sổ trong gói 23 cửa sổ. Chúng xảy ra lúc 06:36:05–06:36:25 UTC; gói bắt đầu tại `2026-12-09T06:36:05.174841Z` và chỉ giữ cửa sổ có mốc bắt đầu từ thời điểm đó trở đi. Cửa sổ đầu được giữ bắt đầu 06:36:30 UTC. Vì vậy bốn lượt không được tính là phát hiện. `46/50` là đối chiếu offline, không chứng minh notifier đã gửi cảnh báo hay đo độ trễ. Các lượt có thể chia sẻ một cửa sổ 60 giây. Nguồn VM: `run_detection.json`, `run_detection.csv`, `scenario_run_coverage.jsonl`.

### Lấy mẫu Normal cho bản 6 đặc trưng

Từ 1.765 cửa sổ train cơ sở, quy trình lấy đều theo vị trí thời gian 280 cửa sổ; từ 378 calibration cơ sở lấy 60 cửa sổ. Các cửa sổ không được chọn trong bước này là 1.485 train và 318 calibration, không đồng nghĩa bị gán bất thường. Gói xác thực đã duyệt bổ sung 31 train và 7 calibration; gói bổ sung thêm 6 train và 2 calibration. Tổng dùng để fit là **317**, để hiệu chỉnh là **69**. Tập **379 diagnostic** giữ nguyên và không tham gia fit scaler hoặc chọn ngưỡng. Nguồn mã: `monitor/evaluation/train_focused_shadow.py`.

## Đồng thuận nhãn của người đánh giá thứ ba

Người dùng cung cấp tệp của người đánh giá thứ ba và xác nhận người này tự đọc log, gán nhãn 23 cửa sổ khi chưa xem nhãn lần đầu, dự đoán model hoặc kết quả AI. Tệp có đủ 23 mã cửa sổ, nhãn và lý do; các cột định danh gốc không đổi. Công cụ đối chiếu với gói Human đã khóa và kiểm tra reviewer khác người duyệt trước.

| Nhãn lần đầu / Nhãn người thứ ba | Normal (0) | Bất thường (1) |
|---|---:|---:|
| Normal (0) | 8 | 0 |
| Bất thường (1) | 0 | 15 |

Tỷ lệ đồng thuận quan sát `p_o = 23/23 = 1,000`; tỷ lệ kỳ vọng `p_e = (8/23)² + (15/23)² = 0,546314`; **Cohen's kappa = (p_o − p_e)/(1 − p_e) = 1,000**. Kết quả này chỉ mô tả gói 23 cửa sổ. Các cửa sổ trượt có thể chia sẻ sự kiện; phần mềm không thể tự chứng minh điều kiện đánh giá mù, nên thông tin này dựa trên xác nhận của người cung cấp tệp. Nguồn VM: `report_evidence/2026-12-09/third_review/kappa.json`; tệp nhãn theo từng cửa sổ được giữ ngoài Git.
