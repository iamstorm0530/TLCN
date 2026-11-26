# Schema sự kiện chuẩn hóa

Đồng bộ với parser.py và báo cáo đã chỉnh sửa ngày 25/10/2026.

| Trường | Kiểu JSON | Ý nghĩa và trạng thái hiện tại |
|---|---|---|
| event_id | string | SHA-256 từ thông tin nguồn, nội dung và số dòng. Duy nhất trong tệp không đồng nghĩa không có log lặp nội dung. |
| event_time | string hoặc null | Timestamp sự kiện nguồn theo ISO 8601 có múi giờ, chuẩn hóa UTC; null nếu không parse được. |
| receive_time | string | Mã hiện tại ghi thời điểm parser xử lý bản ghi, chưa phải thời điểm máy thu nhận log. Không dùng để suy ra độ trễ mạng. |
| host | string hoặc null | Hostname máy phát sinh sự kiện. |
| source_type | string | Nguồn nhật ký, ví dụ ssh, sudo, systemd. |
| facility | string hoặc null | Facility Syslog nếu được trích xuất; parser hiện giữ null. |
| severity | string hoặc null | Mức độ Syslog nếu được trích xuất; parser hiện giữ null. |
| process | string hoặc null | Tiến trình phát sinh log. |
| pid | integer hoặc null | Mã tiến trình, nếu có. |
| user | string hoặc null | Tài khoản liên quan, nếu nhận dạng được. |
| src_ip | string hoặc null | IP nguồn, nếu nhận dạng được. |
| event_type | string | ssh_login, invalid_user, sudo, service hoặc other. |
| outcome | string | success, failure, denied hoặc unknown. |
| message_template | string hoặc null | Mẫu nội dung đã chuẩn hóa, nếu có. |
| raw_message | string | Toàn bộ dòng nguồn được giữ lại để truy vết. |

Tên chính thức là receive_time, src_ip và raw_message. Không dùng các tên received_time, src_id hoặc raw_template trong schema này. Trường không có thông tin được biểu diễn bằng JSON null thay vì chuỗi rỗng.

## Kiểm tra dữ liệu

`python3 -B tests/check_parsed.py` kiểm tra riêng tệp data/parsed/all_events.jsonl; không cộng tệp hợp nhất với các tệp thành phần. Thêm `--components` để kiểm tra các tệp thành phần độc lập và đối chiếu nội dung hợp nhất. Có thể truyền rõ đường dẫn N001 để kiểm tra tập đó. Có lỗi phải trả exit code 1.

Tập mẫu parser hiện có 13 sự kiện (4 ssh, 5 sudo, 4 systemd). N001 là một tập khác, có 15 sự kiện SSH, 11 cửa sổ không rỗng và 11 vector. Tổng lượt sự kiện thuộc các cửa sổ N001 là 27 do chồng lấn. Dữ liệu, manifest và các nhãn gốc không được sửa để thay đổi kết quả đối soát.

## Đợt triển khai thực hành ngày 25/10/2026

Đã triển khai StandardScaler 1.7.2, baseline cố định theo host từ Normal train N001, ánh xạ nhãn sự kiện kiểm thử thành cửa sổ, impstats và timer 10 giây, collector timestamp nhận thực tế. Mã điều phối mới nằm ở src/practical_pipeline.py, tiện ích đọc bằng chứng ở src/show_practical.py. Kết quả mẫu nằm trong results/practical_LAB_20261025T072641.

Các file N001 lịch sử giữ nguyên receive_time là thời điểm parsing. Với dữ liệu mới đi qua collector.jsonl, receive_time lấy từ received_at của rsyslog và có parsed_at riêng. Không hồi tố timestamp nhận của dữ liệu cũ. Baseline và scaler chỉ học từ N001, không học từ AUTH_PROBE. Nhãn mới được ghi riêng, không sửa manifest hoặc nhãn gốc.

Chưa đánh giá chất lượng Isolation Forest, KNN, One-Class SVM và Ensemble trên tập dữ liệu đại diện; không xem thử xác thực có kiểm soát là đầy đủ S1 đến S5. Hướng dẫn thực hành và lệnh chụp minh chứng ở docs/practical_report.md.
