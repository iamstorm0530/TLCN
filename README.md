# TLCN: phát hiện bất thường từ Syslog

Đây là bản mã nguồn được tách từ ba máy ảo của lab để tiếp tục phát triển trên GitHub Private Repository và Codex Cloud. Cấu trúc thư mục giữ nguyên đường dẫn tương đối của mã trên từng máy:

| Thư mục | Nội dung |
| --- | --- |
| `monitor/runtime/` | Detector, mô hình, giao diện AI, dashboard và cấu hình provisioning Grafana không chứa bí mật |
| `monitor/evaluation/` | Script chuẩn bị dữ liệu, kiểm toán nhãn và đánh giá cuối |
| `monitor/src/` và `monitor/tests/` | Parser, cửa sổ, đặc trưng và kiểm thử pipeline |
| `server/scenarios/` | Script tạo log theo kịch bản trên Ubuntu Server |
| `attacker/scenarios/` | Script chạy kịch bản SSH có giới hạn trên Kali |
| `deploy/rsyslog/` | Bản tham chiếu cấu hình chuyển tiếp và nhận Syslog qua TLS đang dùng trên hai VM; không gồm chứng thư hay khóa riêng |

## Thiết lập môi trường phát triển

Trên laptop khác hoặc trong môi trường Codex Cloud, dùng Python tương thích với các phiên bản trong `requirements-dev.txt`:

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements-dev.txt
cd monitor
../.venv/bin/python -m unittest discover -s tests -q
cd runtime
../../.venv/bin/python -m unittest test_week10 -q
../../.venv/bin/python -m unittest test_ai_assistant test_alert_notifier test_human_review -q
```

Trên Windows, thay `.venv/bin/python` bằng `.venv\Scripts\python.exe`. `monitor/runtime/requirements-lock.txt` là bản ghi môi trường của VM, có cả gói hệ thống Ubuntu; không dùng nó để cài trực tiếp trên Codex Cloud.

## Phạm vi có thể chạy trên Codex Cloud

Unit test và thay đổi mã nguồn có thể làm từ bản sao này. Các bài kiểm tra đầu cuối cần ba VM, log gốc, chứng thư TLS và dữ liệu đánh giá đang ở lab; chúng không có trong repository. Dải IP `192.168.10.0/24` là mạng lab riêng, nên Codex Cloud không tự kết nối được với các VM. Script kiểm tra cổng, Grafana, Loki và bài thử SSH chỉ chạy khi đã có môi trường lab được cấp quyền và cấu hình riêng.

`monitor/evaluation/verify_final_gate.py` đọc dữ liệu pilot đã loại khỏi Git; nó là kiểm tra tích hợp và sẽ không chạy nếu thiếu tập dữ liệu đó. Kết quả mô hình, nhãn đánh giá và dữ liệu gốc phải được chuyển bằng kênh riêng có kiểm soát nếu thật sự cần, không thêm vào Git.

## Thành phần bổ sung

- `monitor/runtime/AI_ASSISTANT.md`: trang phân tích cửa sổ, chatbot chỉ trả lời trong phạm vi đề tài và plugin bong bóng chat trên dashboard.
- `monitor/runtime/HUMAN_REVIEW.md`: ghi nhận đánh giá của người vận hành và mô hình học xếp hạng cảnh báo. Phản hồi này không tự sửa nhãn Ground Truth hoặc mô hình phát hiện gốc.
- `monitor/runtime/ALERT_NOTIFICATIONS.md`: gửi thông báo Email/SMS bằng cấu hình riêng trên VM. `alerts.env.example` chỉ chứa giá trị mẫu, không chứa khóa thật.
- `monitor/evaluation/prepare_normal_review.py` và `audit_normal_review.py`: tạo gói ứng viên Normal và kiểm toán kỹ thuật. Tệp review, log và báo cáo sinh ra nằm ngoài Git; đánh giá AI không được ghi là Human review độc lập.

## Dữ liệu và thông tin bí mật

Repository này không chứa mật khẩu Grafana, khóa riêng TLS/SSH, `.env`, log thu thập, dữ liệu có thể chứa tài khoản hoặc IP, nhãn và kết quả thực nghiệm, trạng thái Loki/Grafana hoặc mô hình đã huấn luyện. `.gitignore` chỉ bảo vệ tệp chưa được Git theo dõi; trước mỗi lần đẩy lên GitHub vẫn cần xem `git status`, `git diff --cached --name-only` và rà soát tệp đã stage.

`attacker/scenarios/scenarios.py` và hai script trong `server/scenarios/` có chuỗi `TLCN_intentionally_invalid_password_2026` dùng để tạo **lần đăng nhập thất bại**. Đây là đầu vào kiểm thử cố ý sai, không phải mật khẩu lab. Script Kali hỏi mật khẩu hợp lệ lúc chạy và không lưu mật khẩu vào repository.

Khi triển khai trên VM, cấu hình rsyslog TLS, chứng thư, khóa riêng và mật khẩu dịch vụ phải được quản lý ở từng máy. Không sao chép chúng vào thư mục Git. Mọi thay đổi trên hệ thống hoặc bài thử mạng cần tuân thủ phạm vi được phép của lab.

Các tệp `deploy/rsyslog/` là bản tham chiếu lấy từ cấu hình hiện tại để Codex Cloud có ngữ cảnh về đường truyền. Không chép đè trực tiếp lên VM nếu chưa đối chiếu cấu hình và quyền truy cập hiện tại. Các đường dẫn chứng thư trong cấu hình chỉ là tên tệp; nội dung chứng thư và khóa không nằm trong repository.

Script `deploy/migrate_project_paths.py` chuyển tên thư mục đang hoạt động trên từng VM. Trên Monitoring Server, script cần quyền quản trị vì bốn unit systemd và cấu hình Grafana, Loki chứa đường dẫn tuyệt đối. Script sao lưu cấu hình trước khi chuyển và giữ nguyên các tệp kết quả, log, nhãn và mô hình. Chỉ chạy trong lab sau khi đã kiểm tra trạng thái dịch vụ và có quyền quản trị phù hợp.

Lưu ý khi triển khai lại Grafana: tệp `grafana.ini` đang chạy trên VM có `[plugins] preinstall_auto_update = false`, còn script `monitor/runtime/install_monitor.py` chưa tạo tùy chọn này. Đây là khác biệt cấu hình đang tồn tại, được ghi nhận để xử lý trong một thay đổi riêng; bản mã nguồn ở đây không sửa logic của script triển khai. Không đưa `grafana.ini` thực tế lên Git vì nó chứa `secret_key`.
