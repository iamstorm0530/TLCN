# Trợ lý AI phân tích cửa sổ nhật ký

`ai_assistant.py` là một trang web riêng trên Monitoring Server. Trang chỉ đọc
`live/events.sqlite`; không sửa log, nhãn chuẩn hay kết quả của detector.
Đánh giá của admin được lưu riêng trong `live/human_reviews.sqlite` và có lịch sử.
Mỗi lần bấm **Analyze with AI**, nó gửi một bản rút gọn của tối đa 120 log
trong cửa sổ đã chọn tới DeepSeek. Khóa API chỉ nằm ở máy chủ.
Giao diện dùng tiếng Anh để thống nhất với Grafana. Nội dung phân tích và câu
trả lời của chatbot dùng tiếng Việt; người dùng có thể hỏi bằng tiếng Việt.

## Bong bóng chat trên dashboard

Panel `grafana/plugins/tlcn-chat-panel` hiển thị bong bóng cố định ở góc dưới
bên phải dashboard. Khi mở, người dùng có thể chọn 1, 6 hoặc 24 giờ, bấm
**Tóm tắt** hoặc hỏi bằng tiếng Việt. Phần tóm tắt lấy số log, cửa sổ, mức ưu
tiên và quyết định Human mới nhất trực tiếp từ SQLite; đây là số liệu quan sát,
không phải số sự cố đã xác nhận. Nội dung hỏi đáp chỉ được cấp tổng hợp, tối đa
tám cửa sổ gắn cờ gần nhất, không cấp log gốc, IP, tài khoản hay khóa API.
Câu hỏi ngoài phạm vi đề tài được từ chối trước khi gọi DeepSeek. Đây là giới
hạn dữ liệu và hướng dẫn trả lời, không phải huấn luyện lại trọng số mô hình.
Chat không thay đổi log, điểm mô hình hay nhãn Human.

Widget hoạt động khi Grafana được mở qua `http://127.0.0.1:13000` hoặc
`http://127.0.0.1:3000` (cũng chấp nhận `localhost` tương ứng) và có SSH
tunnel tới `127.0.0.1:8765`. Nếu Windows chặn cổng 3000, dùng hai chuyển tiếp
trong một lệnh:

```powershell
ssh -N -o ExitOnForwardFailure=yes -L 13000:127.0.0.1:3000 -L 8765:127.0.0.1:8765 monitor
```

Sau đó mở `http://127.0.0.1:13000/d/linux-security-log-anomaly/` và giữ
PowerShell chạy. Trình duyệt chỉ được gọi API từ các origin Grafana trên.
Nếu chỉ mở dashboard mà không mở
trợ lý, không có lời gọi DeepSeek.

Khi triển khai lên lab, chép thư mục plugin vào
`~/tlcn/runtime/grafana/plugins/tlcn-chat-panel`, thêm
`allow_loading_unsigned_plugins = tlcn-chat-panel` trong mục `[plugins]` của
`~/tlcn/runtime/grafana/grafana.ini`, rồi khởi động lại Grafana. Đây là thao tác
quản trị dịch vụ theo `C:\Codex-Lab\AGENTS.md` Level 3, cần được phê duyệt
trước khi thực hiện. Cần chạy `build_window_drilldown.py` để tạo lại dashboard
có panel này, hoặc dùng `grafana/dashboards/tlcn.json` đã tạo sẵn.

## Khởi chạy trên Monitoring Server

Tạo tệp `~/.config/tlcn/deepseek.key` chứa đúng khóa API, đặt quyền `0600`.
Không đưa tệp này vào repository hoặc báo cáo. Có thể dùng biến môi trường
`DEEPSEEK_API_KEY` thay tệp khóa.

```bash
cd ~/tlcn/runtime
python3 ai_assistant.py
```

Ứng dụng chỉ lắng nghe `127.0.0.1:8765`. Từ Windows, mở một PowerShell riêng
và giữ cửa sổ đó chạy:

```powershell
ssh -N -L 8765:127.0.0.1:8765 monitor
```

Sau đó mở `http://127.0.0.1:8765/`. Tại dashboard Grafana, bấm số log của một
cửa sổ cảnh báo để mở thẳng trang AI cho đúng `window_id`.

## Cách đánh giá

- Chọn một cửa sổ cần kiểm tra, xem số log gốc và cờ của các phương pháp bỏ phiếu.
- Bấm **Analyze with AI** để nhận tóm tắt, log làm căn cứ, kiểm tra tiếp và cột
  giải thích từng log. Không có yêu cầu API khi chỉ mở trang.
- Hỏi thêm bằng tiếng Việt trong khung chat; câu trả lời vẫn gắn với cùng cửa sổ
  và được yêu cầu bằng tiếng Việt.
- Đối chiếu log gốc trước khi xác nhận sự cố. Kết quả AI không phải
  nhãn chuẩn, không tác động chỉ số nghiệm thu.
- Với cửa sổ Warning hoặc High priority, admin chọn kết luận Human, đánh giá
  cờ của máy và nhận định AI, rồi ghi lý do. Cửa sổ Info không cần đánh giá.
  Xem `HUMAN_REVIEW.md` để biết cách phản hồi được dùng cho huấn luyện ứng viên.
- Nếu kết luận Human mới nhất là **Routine activity**, cửa sổ chuyển khỏi danh
  sách **Needs attention** sang **Reviewed routine**. Kết luận AI một mình không
  thực hiện việc này. Đánh giá Human sau đó có thể đưa cửa sổ trở lại danh sách
  cần xem xét; các lần đánh giá trước vẫn còn trong lịch sử. Cờ máy, log và
  nhãn chuẩn không đổi. **Reviewed routine** chỉ là trạng thái xử lý cảnh báo,
  không tự động tính vào tập Normal dùng huấn luyện hoặc nghiệm thu.

## Kiểm tra không cần API

```bash
cd ~/tlcn/runtime
python3 -m unittest test_ai_assistant -v
curl -s http://127.0.0.1:8765/health
```

Nếu địa chỉ `/health` trả `key_configured: false`, kiểm tra tệp khóa hoặc biến
môi trường. Lỗi DeepSeek `401` thường là khóa không hợp lệ; `402` liên quan
hạn mức/tài khoản. Thông báo API không hiển thị nội dung khóa.
