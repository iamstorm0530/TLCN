# TLCN: Phát hiện bất thường trong nhật ký bảo mật Linux

Đề tài thu thập nhật ký `sshd`, `sudo` và `systemd` từ Ubuntu Server, chuyển tới Monitoring Server bằng Syslog qua **TCP có TLS**, phân tích theo cửa sổ thời gian và dùng ba mô hình học máy để ưu tiên những cửa sổ cần kiểm tra. Grafana hiển thị log và cảnh báo. Một trang AI hỗ trợ giải thích theo yêu cầu, còn người vận hành xem log nguồn và ghi nhận kết luận riêng.

README này hướng dẫn sử dụng **bản mã nguồn đã tách khỏi ba máy ảo**. Repository không chứa log gốc, chứng thư, khóa API, mật khẩu, nhãn đánh giá hoặc mô hình đã huấn luyện. Vì vậy có thể đọc mã và chạy kiểm thử nguồn trên Codex Cloud, nhưng không thể dựng lại toàn bộ kết quả lab chỉ bằng lệnh `git clone`.

Tên script dùng `pilot` cho bước phát triển, `heldout` cho gói kiểm thử sau khóa mô hình và `active` cho trạng thái đang vận hành. Mã chiến dịch `FINAL_...` trong manifest, receipt và đường dẫn minh chứng lịch sử vẫn được giữ nguyên để các checksum và tham chiếu đã khóa không bị sai. Các lệnh dùng tên script mới trong README áp dụng sau khi đồng bộ bản mã nguồn này lên máy ảo; việc cập nhật GitHub không tự thay đổi file đang chạy trên máy ảo.

## 1. Đề tài giải quyết việc gì?

Các log bảo mật thường là từng dòng riêng lẻ. Một chuỗi đăng nhập SSH thất bại, một lệnh `sudo` bị từ chối hoặc sự cố dịch vụ sẽ rõ nghĩa hơn khi được xem cùng máy chủ và cùng khoảng thời gian. Hệ thống gom sự kiện theo **cửa sổ 60 giây, trượt mỗi 30 giây**, rồi trích xuất đặc trưng như số lần xác thực thất bại, tài khoản/IP mới, hoạt động `sudo`, trạng thái dịch vụ và nhịp phát sinh log. Hai cửa sổ liền nhau có thể chứa cùng một sự kiện; không được xem chúng là hai lần tấn công độc lập.

Ba phương pháp phát hiện gồm **Isolation Forest**, **K-Nearest Neighbors (KNN)** và **One-Class SVM**. Baseline theo host và `StandardScaler` được học từ dữ liệu train Normal, không học từ cửa sổ validation/test. Mỗi phương pháp có điểm và ngưỡng riêng. **Hard voting** gắn cờ khi ít nhất hai trong ba phương pháp gắn cờ. **Soft voting** kết hợp điểm đã quy đổi thành thứ hạng rồi so với ngưỡng của nó. Kết quả này là tín hiệu ưu tiên điều tra, chưa phải kết luận có sự cố.

```mermaid
flowchart LR
    A[Kali Attacker<br/>thử nghiệm có giới hạn] -->|SSH trong lab| S[Ubuntu Server]
    S -->|rsyslog TCP + TLS :6514| C[Monitoring Server<br/>collector.jsonl]
    C --> N[Chuẩn hóa và loại log trùng]
    N --> W[Cửa sổ 60 giây / bước 30 giây]
    W --> M[Đặc trưng và ba mô hình]
    M --> D[SQLite trạng thái và Loki]
    D --> G[Grafana dashboard]
    D --> H[Trang AI và đánh giá Human]
    D --> T[Email / cuộc gọi nếu đã cấu hình]
```

Đường truyền vẫn dùng giao thức vận chuyển TCP, nhưng TLS mã hóa dữ liệu và xác thực hai đầu bằng chứng thư. Cấu hình nhận Syslog TCP thuần ở cổng 514 đã bị vô hiệu hóa trong bản tham chiếu. Chứng thư và khóa riêng chỉ nằm trên các máy ảo.

## 2. Vai trò ba máy và cấu trúc repository

| Thành phần | Vai trò và đường dẫn trên máy ảo | Mã nguồn tương ứng trong repository |
| --- | --- | --- |
| Kali Attacker | Chạy thử nghiệm SSH có giới hạn trong `~/tlcn/scenarios/` | `attacker/scenarios/`, `attacker/tools/` |
| Ubuntu Server | Phát sinh log `sshd`, `sudo`, `systemd`; rsyslog chuyển log; thử nghiệm trong `~/tlcn/scenarios/` | `server/scenarios/`, `server/tools/`, `deploy/rsyslog/server/` |
| Monitoring Server | Nhận log, chạy detector, Loki, Grafana, giao diện AI, đánh giá và thông báo trong `~/tlcn/runtime/` | `monitor/runtime/`, `monitor/src/`, `monitor/tests/`, `monitor/evaluation/`, `deploy/rsyslog/monitor/` |

Mã kịch bản hiện dùng địa chỉ lab riêng `192.168.10.10` cho Ubuntu Server, `192.168.10.20` cho Monitoring Server và `192.168.10.30` cho Kali. Đây là cấu hình của lab, không phải địa chỉ có thể truy cập từ Internet hay mặc định cho máy mới.

Các thư mục quan trọng:

| Đường dẫn | Nội dung |
| --- | --- |
| `monitor/src/` | Parser, ghép sự kiện, tạo cửa sổ, trích xuất đặc trưng và pipeline kiểm chứng cơ bản |
| `monitor/runtime/` | Huấn luyện pilot, detector live, dashboard, trang AI, đánh giá Human, học xếp hạng cảnh báo và thông báo |
| `monitor/evaluation/` | Kiểm tra cổng đánh giá cuối, tạo gói duyệt nhãn và kiểm toán ứng viên Normal |
| `monitor/tests/` | Kiểm thử parser, schema và pipeline |
| `deploy/rsyslog/` | Cấu hình **tham chiếu** cho Syslog TLS; không chứa chứng thư hoặc khóa |
| `deploy/migrate_project_paths.py` | Script đã dùng để đổi tên thư mục trên ba máy ảo; không chạy lại trên hệ thống đã di chuyển |

Trên máy ảo còn có các thư mục dữ liệu không nằm trong Git: `data/`, `runtime/active/`, `runtime/live/`, `runtime/results/`, `runtime/manifests/`, `runtime/learning/`, các gói review và dữ liệu Grafana/Loki. `active/` chứa mô hình hiện được triển khai; `live/` chứa trạng thái thu thập và chấm điểm. Không sao chép các thư mục này vào repository.

## 3. Cài môi trường và chạy kiểm thử

**Trên bản GitHub/Codex Cloud:** chạy tại gốc repository, nơi có `README.md`, `monitor/` và `requirements-dev.txt`. Thư mục `monitor/` ở đây chỉ dùng để phân biệt mã nguồn của ba máy ảo trong Git:

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements-dev.txt
cd monitor
../.venv/bin/python -m unittest discover -s tests -q
cd runtime
../../.venv/bin/python -m unittest test_week10 test_ai_assistant test_alert_notifier test_human_review test_alert_policy -q
```

**Trên Monitoring Server đang chạy:** mã trong `monitor/` của Git đã được đặt trực tiếp tại `~/tlcn/`. Máy ảo **không có** `~/tlcn/monitor/`; môi trường ảo ở `~/tlcn/.venv/`. Dùng đúng các lệnh sau, kể cả khi terminal đang ở thư mục khác:

```bash
cd ~/tlcn
.venv/bin/python -m unittest discover -s tests -q
cd ~/tlcn/runtime
../.venv/bin/python -m unittest test_week10 test_ai_assistant test_alert_notifier test_human_review test_alert_policy -q
```

Trên Windows, Python trong môi trường ảo là `.venv\Scripts\python.exe`. Một số mã/kiểm thử sử dụng thư viện Linux như `resource`, nên Linux hoặc Codex Cloud là môi trường phù hợp để kiểm tra đầy đủ. `monitor/runtime/requirements-lock.txt` ghi lại phiên bản trên VM, gồm cả gói phụ thuộc Ubuntu; không dùng tệp này thay cho `requirements-dev.txt` để cài môi trường Cloud.

Đây là **kiểm thử mã nguồn**, không chứng minh ba VM, đường truyền TLS, datasource Grafana, khóa API hoặc dữ liệu test ngoài Git đang hoạt động. Các bước tích hợp dưới đây thực hiện trên lab đã được cấu hình.

## 4. Khởi động và kiểm tra hệ thống lab

Trên Monitoring Server, các dịch vụ chính là `tlcn-detector`, `tlcn-loki`, `tlcn-grafana`, `alert-notifier` và `tlcn-ai-assistant`. `rsyslog` nhận log từ Ubuntu Server. Kiểm tra trạng thái trước khi xem dashboard:

```bash
cd ~/tlcn/runtime
systemctl is-active rsyslog tlcn-detector tlcn-loki tlcn-grafana alert-notifier tlcn-ai-assistant
../.venv/bin/python check_stack.py | jq '{dashboard_panels,loki_query_status,loki_returned_entries,detector:{events_total:.detector.events_total,scored_total:.detector.scored_total,pending_loki:.detector.pending_loki,model_status:.detector.model_status}}'
```

`active` cho biết dịch vụ đang chạy. `loki_query_status: "success"` xác nhận truy vấn thử thành công. `pending_loki: 0` cho biết tại thời điểm kiểm tra không còn cửa sổ đã chấm điểm chờ gửi sang Loki. Các số đếm tăng theo thời gian; không dùng số trong ảnh chụp cũ làm giá trị cố định. `check_stack.py` ghi thêm `stack-check.json` trên VM.

Với model Human đã kích hoạt, lệnh dưới đây chỉ đọc receipt, model, metrics, trạng thái và các cửa sổ gần đây. Nó kiểm tra checksum, chính sách hard voting, độ mới của dữ liệu và hàng đợi Loki; kết quả `healthy: true` xác nhận luồng hiện tại nhất quán, không phải phép thử phát hiện tấn công mới:

```bash
cd ~/tlcn
.venv/bin/python evaluation/check_active_deployment.py
```

Nếu cần kiểm tra kênh thu log, trên Ubuntu Server kiểm tra `rsyslog`; trên Monitoring Server kiểm tra cổng nhận TLS và file collector:

```bash
systemctl is-active rsyslog
ss -ltn | grep ':6514'
sudo test -s /var/log/tlcn/collector.jsonl && echo collector_has_data
```

Lệnh kiểm tra cổng và collector chỉ có ý nghĩa trên Monitoring Server. File `collector.jsonl` có thể chứa IP và tài khoản thật; không đăng nội dung nguyên văn lên GitHub. Cấu hình tham chiếu nằm trong `deploy/rsyslog/`. Không chép đè lên `/etc/rsyslog.d/` khi chưa đối chiếu chứng thư, quyền file và tên máy của lab.

### Xem nhanh kết quả trong terminal

Chạy tại `~/tlcn/runtime`:

```bash
../.venv/bin/python show.py --section summary
../.venv/bin/python show.py --section coverage
../.venv/bin/python show.py --section models
../.venv/bin/python show.py --section voting
../.venv/bin/python show.py --section labels
../.venv/bin/python show.py --section live
```

`summary`, `models` và `voting` đọc kết quả **pilot validation** trong `active/summary.json`; không tự trở thành kết quả test độc lập. `labels` cho biết nhãn ứng viên và mục cần rà soát. `live` cho thấy trạng thái detector cùng các cửa sổ gần nhất. `progress` kiểm tra checksum và mã cửa sổ của gói nhãn Human đã đóng băng trong `runtime/review_packets/`; nó chỉ báo số cửa sổ được gán nhãn, không suy ra chất lượng phát hiện hoặc số quan sát độc lập. Xem trạng thái triển khai thực tế trong `live/status.json` và biên nhận đánh giá trên VM.

### Công cụ nào dùng ở bước nào?

| Công cụ | Khi dùng và đầu vào chính | Lưu ý |
| --- | --- | --- |
| `monitor/src/parser.py` | Đọc từng file Syslog, tạo sự kiện JSONL với `source_type` đã chỉ định | Dùng để kiểm tra pipeline file; không đọc trực tiếp SQLite live |
| `monitor/src/windowing.py` | Tạo cửa sổ JSONL từ sự kiện đã parse | Cửa sổ 60 giây, bước 30 giây; bản minh họa file khác pipeline live |
| `monitor/src/feature_engineering.py` | Trích xuất đặc trưng từ file cửa sổ | Bản chạy độc lập cập nhật tập IP/user đã gặp theo thứ tự file; khi kiểm chứng train-only baseline dùng `practical_pipeline.py` hoặc luồng `runtime/models.py` |
| `monitor/src/practical_pipeline.py` | Kiểm chứng N001, baseline cố định, scaler và probe sau khi đã có `capture.json` | Yêu cầu file capture theo schema của script; tạo thư mục `pipeline/` mới |
| `monitor/src/show_practical.py` | In gọn `summary`, `transport`, `event`, `windows`, `baseline`, `scaler`, `labels`, `latency` của một run thực hành | Chỉ đọc run đã được tạo trong `monitor/results/` |
| `monitor/runtime/prepare_pilot.py` và `pilot_analysis.py` | Tạo và phân tích campaign pilot có đủ manifest, capture và N001 | Có thể thay `active/`; không chạy chỉ để xem dữ liệu |
| `monitor/runtime/live.py` | Detector do `tlcn-detector.service` quản lý trên VM | Đọc collector, chấm cửa sổ mới, ghi SQLite và đẩy Loki; không chạy thêm bản thứ hai song song |
| `monitor/runtime/check_stack.py`, `show.py`, `show_window.py` | Kiểm tra stack, tóm tắt pilot/live và soi một `window_id` | `check_stack.py` cần Grafana/Loki và ghi file kết quả trên VM |
| `monitor/runtime/build_business_dashboard.py`, `build_window_drilldown.py`, `deploy_dashboard_chat.py` | Tạo và cập nhật JSON dashboard hoặc cấu hình plugin khi thay giao diện | Chỉ dùng khi triển khai thay đổi giao diện đã kiểm tra, không phải thao tác xem dashboard hằng ngày |
| `monitor/runtime/review_learning.py`, `alert_notifier.py` | Huấn luyện ứng viên xếp hạng từ review; gửi thông báo từ cảnh báo mới | Xem các mục 6 và 8; không sửa dự đoán gốc |
| `monitor/runtime/audit_pilot_runtime.py`, `smoke_latency.py` | Tạo bằng chứng kiểm thử pilot và đo smoke theo đầu vào đã chuẩn bị | Kết quả pilot không phải kiểm thử độc lập sau khóa mô hình |

Ví dụ cú pháp cho pipeline file độc lập, chạy tại `~/tlcn` **sau khi đặt `INPUT_LOG` tới file SSH được phép sử dụng**:

```bash
mkdir -p results/manual_demo
INPUT_LOG=/duong/dan/log-ssh-cua-lab.log
.venv/bin/python src/parser.py "$INPUT_LOG" results/manual_demo/events.jsonl ssh
.venv/bin/python src/windowing.py results/manual_demo/events.jsonl results/manual_demo/windows.jsonl
.venv/bin/python src/feature_engineering.py results/manual_demo/windows.jsonl results/manual_demo/features.jsonl
```

Các file trong `results/manual_demo/` chỉ phục vụ xem từng bước, không phải tập train/test đã duyệt. Chạy lại parser sẽ ghi đè file đầu ra cùng tên; dùng thư mục run mới nếu cần giữ bằng chứng cũ.

## 5. Mở Grafana, danh sách cửa sổ và trợ lý AI

Grafana và trang AI chỉ lắng nghe trên máy giám sát. Từ Windows, mở PowerShell và giữ cửa sổ SSH này chạy:

```powershell
ssh -N -o ExitOnForwardFailure=yes -L 13000:127.0.0.1:3000 -L 8765:127.0.0.1:8765 monitor
```

Mở dashboard tại `http://127.0.0.1:13000/d/linux-security-log-anomaly/` và trang danh sách cửa sổ tại `http://127.0.0.1:8765/`. Cổng `13000` là cổng **trên laptop** được chuyển tới Grafana cổng `3000` của VM; nó tiện khi cổng 3000 trên Windows không dùng được. Thông tin đăng nhập Grafana lấy từ cấu hình riêng trên VM, không ghi vào README.

Dashboard hiển thị số log mới, số cửa sổ đã phân tích, các mức ưu tiên, bảng cửa sổ gắn cờ, log nguồn và phần kỹ thuật có thể mở rộng. Các biểu đồ lấy dữ liệu từ Loki. Bấm số log của một cửa sổ để mở trang chi tiết theo đúng `window_id`. Cửa sổ **Info** không bị gắn cờ; **Warning** có một phương pháp bỏ phiếu gắn cờ; **High priority** có cả hard và soft voting gắn cờ. Đây là mức ưu tiên xem xét, không phải số sự cố được xác nhận.

Trang chi tiết tách ba giai đoạn **Machine → AI → Human**:

1. Xem host, thời gian UTC, cờ mô hình và log nguồn của cửa sổ.
2. Chỉ khi bấm **Analyze with AI**, trang mới gửi bản rút gọn của tối đa 120 log tới DeepSeek để nhận giải thích tiếng Việt, log làm căn cứ và gợi ý kiểm tra tiếp. Khóa API ở máy chủ; IP/tài khoản nhận dạng được thay bằng bí danh trước khi gửi.
3. Người vận hành đối chiếu log, chọn **Needs response**, **Routine activity** hoặc **Undetermined**, đánh giá độ hữu ích của cờ máy và nhận định AI, rồi ghi tên và lý do. Tên nhập vào form chưa phải danh tính được xác thực.

Danh sách **Needs attention** giữ cảnh báo chưa được Human kết luận là routine. Chỉ kết luận Human mới nhất là **Routine activity** mới đưa cửa sổ sang **Reviewed routine**; một đánh giá sau có thể đưa nó trở lại. Lịch sử, log và cờ mô hình vẫn giữ nguyên. **Reviewed routine không phải nhãn Ground Truth Normal** và không tự được đưa vào tập huấn luyện hoặc mốc 5.000 cửa sổ Normal.

Bong bóng chat cố định trên dashboard cho phép chọn 1, 6 hoặc 24 giờ, bấm **Tóm tắt** và hỏi trong phạm vi log bảo mật của đề tài. Chat dùng thống kê và tối đa tám cửa sổ gắn cờ gần nhất, không nhận log gốc từ dashboard. Giới hạn phạm vi câu hỏi là quy tắc ứng dụng và nội dung nhắc mô hình, **không phải huấn luyện lại DeepSeek**. Chat không sửa điểm, log hoặc nhãn. Xem hướng dẫn và cách kiểm tra API trong `monitor/runtime/AI_ASSISTANT.md`.

Nếu trang AI báo `ERR_CONNECTION_REFUSED`, kiểm tra SSH tunnel rồi trên VM chạy `systemctl is-active tlcn-ai-assistant` và `curl -s http://127.0.0.1:8765/health`. Unit `monitor/runtime/tlcn-ai-assistant.service` chạy trang AI qua systemd và tự khởi động lại khi tiến trình lỗi; việc cài unit vào `/etc/systemd/system/` cần quyền quản trị theo quy định lab. Khóa DeepSeek được cấu hình bằng `~/.config/tlcn/deepseek.key` quyền `0600` hoặc biến môi trường `DEEPSEEK_API_KEY`; không nhập khóa vào trình duyệt hay repository. Không có khóa vẫn có thể xem log và ghi review, nhưng không phân tích bằng DeepSeek.

## 6. Dữ liệu, nhãn và quy trình mô hình

Pipeline có hai phần cần phân biệt:

- `monitor/src/` xử lý dữ liệu mẫu và kiểm chứng parser, schema, cửa sổ, đặc trưng, baseline cố định và độ trễ nhận log. Schema sự kiện được mô tả trong `monitor/docs/schema.md`.
- `monitor/runtime/` chuẩn hóa log collector theo schema live, loại bản ghi trùng theo định danh từ nguồn, tạo cửa sổ theo từng host, học ba mô hình và chấm điểm liên tục. Detector ghi sự kiện, cửa sổ và lỗi parsing vào `live/events.sqlite`, đẩy dòng phù hợp sang Loki rồi ghi `live/status.json`.

`N001` là tập mẫu được chọn làm Normal train để học baseline trong pilot. Tập này khác với dữ liệu live và khác với test cuối; việc dùng N001 không chứng minh đã có 5.000 cửa sổ Normal được duyệt. `prepare_pilot.py` yêu cầu manifest của **5 kịch bản × 10 lần chạy = 50 lần**, file capture và mốc bắt đầu đoạn ứng viên Normal. Nó tạo `results/<campaign>/`, file tách train/validation, nhãn ứng viên, checksums và bản `active/`. Lệnh này **tạo mới và thay bản active hiện có**; chỉ dùng khi chủ đích dựng một pilot mới, sau khi đã sao lưu và kiểm tra đầu vào.

Để xem dữ liệu N001 đang có trên VM mà không sửa nó:

```bash
cd ~/tlcn
wc -l data/dataset/normal/{parsed,windows,features}/N001.jsonl
.venv/bin/python tests/check_parsed.py data/dataset/normal/parsed/N001.jsonl
```

Các kết quả `validation_metrics` dùng chính tập validation để chọn tham số/ngưỡng nên chỉ là **pilot validation**. `monitor/runtime/evaluate.py` chỉ chấp nhận tập test đã đóng băng bằng SHA-256, nhãn có `review_status=reviewed_by_independent_member`, người duyệt và dữ liệu không giao thoa event/time với train/validation. Lệnh `monitor/evaluation/verify_pilot_rejection.py` kiểm tra pilot chưa duyệt bị từ chối; nó cần dữ liệu pilot ngoài Git. Không gọi tập pilot là kiểm thử độc lập chỉ vì có F1 cao.

### Tạo gói ứng viên Normal để duyệt

Trên Monitoring Server, `prepare_normal_review.py` lọc ứng viên khỏi dữ liệu live và tạo CSV cùng template Human trống. Lệnh dưới tạo **thư mục mới** theo thời gian:

```bash
cd ~/tlcn/evaluation
RUN_ID="NORMAL_REVIEW_$(date -u +%Y%m%dT%H%M%SZ)"
../.venv/bin/python prepare_normal_review.py --output "$HOME/tlcn/evaluation/review_packets/$RUN_ID" --limit 5000
../.venv/bin/python audit_normal_review.py --packet "$HOME/tlcn/evaluation/review_packets/$RUN_ID"
```

Kiểm toán kỹ thuật có thể xác định mẫu dịch vụ thường lệ và trường hợp cần điều tra, nhưng kết quả AI-assisted vẫn **không phải 5.000 nhãn Human độc lập**. Cửa sổ trượt dùng lại event nên cũng không phải 5.000 quan sát độc lập. Người duyệt phải xem bằng chứng, ghi kết luận và lý do theo quy trình nhãn riêng trước khi dùng làm Ground Truth. Không sửa nhãn gốc hoặc log để làm đẹp chỉ số.

Sau khi có gói Human review và checksum được khóa, `monitor/evaluation/train_normal_shadow.py` tái dựng cửa sổ từ SQLite, kiểm tra từng `window_id` và hash sự kiện, bỏ các cửa sổ chồng lấn rồi chia theo thời gian thành train, calibration và diagnostic. Script dùng tham số mô hình từ pilot cũ nhưng fit lại baseline, scaler và ba mô hình trên train Normal. Ngưỡng được hiệu chỉnh bằng calibration Normal; diagnostic chỉ cho biết số cờ sai trên Normal. Mô hình mới được lưu riêng trong `runtime/learning/normal_5000_candidates/`, **không thay `runtime/active/models.joblib`**. Chỉ chạy khi đã có gói nhãn Human hoàn chỉnh trong VM:

```bash
cd ~/tlcn/runtime
../.venv/bin/python show.py --section progress
cd ~/tlcn/evaluation
../.venv/bin/python train_normal_shadow.py
```

Không dùng số cờ trên Normal để công bố recall, precision hoặc F1 phát hiện tấn công. Cần một chiến dịch S1–S5 mới sau khi khóa model, nhãn độc lập và chia tập không giao thoa trước khi đánh giá cuối hoặc cân nhắc đổi model đang chạy.

### Rà soát hoạt động xác thực hợp lệ ngoài tập 5.000 Normal

Khi mô hình gắn cờ các cửa sổ SSH/sudo mà Human xác nhận là bình thường, dùng `prepare_auth_normal_review.py` để tạo gói **ứng viên mới** từ SQLite. Script loại các sự kiện đã thuộc tập 5.000 Normal và tập kiểm thử đã khóa, loại khoảng thời gian gần manifest kịch bản, rồi chỉ giữ cửa sổ không chồng lấn theo host. Nó tạo `windows.jsonl`, `review_template.csv` và checksum; cột nhãn, người duyệt và lý do vẫn trống.

```bash
cd ~/tlcn/evaluation
../.venv/bin/python prepare_auth_normal_review.py \
  --output "../runtime/review_packets/normal_auth_candidate_MA_DOT"
```

Người duyệt cần đọc toàn bộ log gốc của từng cửa sổ và xác nhận Normal, bất thường hoặc chưa đủ bằng chứng. **Không đưa tất cả ứng viên vào train theo bộ lọc SSH/sudo.** Tập kiểm thử 44 cửa sổ của chiến dịch `FINAL_20261207_A` đã được dùng để phân tích lỗi; nếu các ví dụ trong đó được đưa vào phát triển mô hình mới, không dùng lại kết quả 44 cửa sổ làm chứng cứ nghiệm thu độc lập cho mô hình mới. Cần một chiến dịch kiểm thử mới sau khi khóa ứng viên mới.

`retrain_knn_ocsvm_dev_20261207.py` là phép thử huấn luyện lại KNN và OCSVM từ 5.000 Normal đã duyệt cùng các cửa sổ Normal không chồng lấn của chiến dịch 44 cửa sổ. Script loại cửa sổ có `sudo` bị từ chối và không dùng chung event ID với cửa sổ bất thường. Chỉ có hai ví dụ SSH Normal độc lập được thêm vào train, nên kết quả trên chiến dịch cũ là **đánh giá phát triển có tái sử dụng dữ liệu**, không phải kiểm thử độc lập. Artifact nằm riêng trong `runtime/learning/` và không được kích hoạt.

Khi nhận một bảng rà soát xác thực đã được Human xác nhận, giữ nguyên Excel gốc ngoài Git và xuất riêng CSV có đúng các cột của `review_template.csv`. `freeze_auth_review.py` kiểm tra mã băm của gói nguồn, từng trường nguồn và `event_id`, nhãn, reviewer, lý do và tệp xác nhận gắn với SHA-256 của CSV. Tệp xác nhận phải ghi đúng việc người duyệt đã trực tiếp rà soát và tính độc lập của họ. Chương trình không thể tự xác minh danh tính người duyệt. Gói `windows.jsonl`, `labels.jsonl`, `freeze.json` sau khi khóa nằm ngoài Git.

```bash
cd ~/tlcn/evaluation
PACKET="$HOME/tlcn/runtime/review_packets/normal_auth_candidate_MA_DOT"
../.venv/bin/python freeze_auth_review.py \
  --packet "$PACKET" --review "$PACKET/human_review_confirmed.csv" \
  --attestation "$PACKET/human_review_attestation.json" \
  --output "$PACKET/human_freeze_MA_DOT"
../.venv/bin/python train_auth_review_shadow.py \
  --auth-frozen "$PACKET/human_freeze_MA_DOT" --context-policy exclude
../.venv/bin/python train_auth_review_shadow.py \
  --auth-frozen "$PACKET/human_freeze_MA_DOT" --context-policy include
```

Hai chính sách trên là phép so sánh phát triển. `exclude` giữ các cửa sổ Human Normal có lỗi dịch vụ hoặc sudo ngoài tập fit và calibration. `include` đưa một phần chúng vào fit/calibration và giữ một phần để kiểm tra. Cả hai dùng tham số KNN/OCSVM từ pilot, chỉ fit baseline và scaler trên train, kiểm tra không trùng `event_id`, hiệu chỉnh ngưỡng trên Normal calibration và ghi số cờ của từng nhóm vào `runtime/learning/auth_review_candidates/`. Chúng không thay model đang chạy. Nếu cửa sổ Normal khó vẫn bị gắn cờ hoặc chưa có chiến dịch mới chưa từng dùng trong phát triển, chưa được kết luận mô hình đã khắc phục cảnh báo nhầm hay đạt nghiệm thu.

Để thu thêm trường hợp `sudo` hợp lệ nhưng thiếu phiên xác thực, script `server/scenarios/benign_auth_controls.py` chạy tối đa 12 lần lệnh chỉ đọc `sudo -n /usr/bin/true`, cách nhau ít nhất 60 giây. Script không nhập mật khẩu, không sửa cấu hình hoặc dịch vụ, và ghi manifest `pending_human_review` vào `~/tlcn/scenarios/control_results/`. Đây chỉ là **ứng viên hoạt động bình thường**. Sau khi log đã tới Monitoring Server, tạo gói mới bằng cách loại cả 61 cửa sổ đã duyệt trước đó. Đặt bản sao manifest kiểm soát trong thư mục `controls/` của gói mới, ngoài `runtime/manifests/` vì thư mục đó được dùng để loại khoảng thời gian của kịch bản tấn công.

```bash
# Trên Ubuntu Server, chạy bằng tài khoản ubuntu.
cd ~/tlcn/scenarios
python3 benign_auth_controls.py --campaign MA_KIEM_SOAT --repeats 8 --spacing 65

# Trên Monitoring Server, tạo PACKET trước rồi chuyển manifest vào PACKET/controls/.
cd ~/tlcn/evaluation
PACKET="$HOME/tlcn/runtime/review_packets/normal_auth_candidate_MA_KIEM_SOAT"
../.venv/bin/python prepare_auth_normal_review.py \
  --exclude-frozen "$HOME/tlcn/runtime/review_packets/normal_auth_candidate_20261207_A_v2/human_freeze_20261207" \
  --output "$PACKET"
# Chép các tệp JSON từ ~/tlcn/scenarios/control_results/MA_KIEM_SOAT/
# trên Ubuntu Server vào "$PACKET/controls/" trước khi chạy lệnh tiếp theo.
../.venv/bin/python verify_auth_controls.py \
  --packet "$PACKET" --manifests "$PACKET/controls" \
  --output "$PACKET/control_coverage.json"
../.venv/bin/python render_auth_review_evidence.py \
  --packet "$PACKET" --output "$PACKET/log_evidence.html"
```

`control_coverage.json` chỉ xác nhận có log khớp từng lượt, còn `log_evidence.html` giúp đọc log gốc theo `window_id`. Chỉ người duyệt độc lập mới được điền nhãn, tên và lý do trong `review_template.csv`. Không được suy ra nhãn Normal từ việc script chạy đúng hoặc từ kết quả AI.

Sau khi gói kiểm soát thứ hai đã được Human duyệt và khóa bằng `freeze_auth_review.py`, `train_auth_supplement_shadow.py` so sánh hai cách dùng gói mới gồm đúng 10 cửa sổ Normal. `exclude` để cả 10 cửa sổ làm tập chẩn đoán. `include` chia theo thời gian thành 6 cửa sổ fit, 2 cửa sổ hiệu chỉnh ngưỡng và 2 cửa sổ chẩn đoán. Script đối chiếu checksum gói nhãn, chặn trùng sự kiện với tập 5.000 Normal và gói xác thực trước, rồi lưu KNN/OCSVM riêng trong `runtime/learning/auth_review_candidates/`. Kết quả này là so sánh phát triển vì các lượt kiểm soát có mẫu lặp và bộ bất thường trước đó đã được dùng khi thiết kế, không phải nghiệm thu độc lập. Không thay `runtime/active/models.joblib`.

```bash
cd ~/tlcn/evaluation
FIRST="$HOME/tlcn/runtime/review_packets/normal_auth_candidate_20261207_A_v2/human_freeze_20261207"
SECOND="$HOME/tlcn/runtime/review_packets/normal_auth_candidate_MA_KIEM_SOAT/human_freeze_MA_DOT"
../.venv/bin/python train_auth_supplement_shadow.py \
  --auth-frozen "$FIRST" --supplement-frozen "$SECOND" --supplement-policy exclude
../.venv/bin/python train_auth_supplement_shadow.py \
  --auth-frozen "$FIRST" --supplement-frozen "$SECOND" --supplement-policy include
```

Khi chiến dịch mới đã có `windows.jsonl`, `labels.jsonl` được người độc lập duyệt và `freeze.json` chứa SHA-256 của hai tệp, chấm ứng viên bằng `monitor/evaluation/evaluate_normal_shadow.py`. Script kiểm tra nguồn của 5.000 cửa sổ Normal, tính toàn vẹn dữ liệu test, nhãn Human, thời gian và sự kiện không giao thoa. Kết quả lưu trong thư mục riêng và không kích hoạt mô hình:

```bash
cd ~/tlcn/evaluation
CANDIDATE="$HOME/tlcn/runtime/learning/normal_5000_candidates/MA_UNG_VIEN"
TEST="$HOME/tlcn/evaluation/heldout_test/MA_CHIEN_DICH"
../.venv/bin/python evaluate_normal_shadow.py \
  --model "$CANDIDATE/models.joblib" \
  --candidate-summary "$CANDIDATE/summary.json" \
  --windows "$TEST/windows.jsonl" --labels "$TEST/labels.jsonl" \
  --test-freeze "$TEST/freeze.json" --output "$TEST/evaluation"
```

Không tạo `review_status=reviewed_by_independent_member` từ nhãn ứng viên của script. Người duyệt độc lập cần đối chiếu manifest và log gốc trước khi khóa tệp nhãn. Các cửa sổ trượt trong tập test có thể dùng chung sự kiện, nên số cửa sổ không đồng nghĩa số lần chạy độc lập.
Chỉ báo cáo chỉ số riêng S1–S5 nếu tệp nhãn Human có trường `scenarios` được người duyệt xác nhận. Nếu chỉ có `candidate_scenarios`, `evaluate.py` ghi trạng thái chưa đủ nhãn theo kịch bản thay vì tạo các chỉ số bằng 0 gây hiểu lầm.

Để chuẩn bị một chiến dịch mới mà **không gọi lại `prepare_pilot.py` và không thay active model**, chuyển manifest từ Kali và Ubuntu Server vào `runtime/manifests/attacker/<campaign>/` và `runtime/manifests/server/<campaign>/`, rồi tạo gói ứng viên từ SQLite:

```bash
cd ~/tlcn/evaluation
CAMPAIGN=MA_CHIEN_DICH
../.venv/bin/python prepare_heldout_review.py --campaign "$CAMPAIGN" --repeats 10 \
  --attacker-manifest "../runtime/manifests/attacker/$CAMPAIGN" \
  --server-manifest "../runtime/manifests/server/$CAMPAIGN" \
  --output "../runtime/review_packets/heldout_candidate_$CAMPAIGN"
../.venv/bin/python probe_heldout_candidate.py \
  --packet "../runtime/review_packets/heldout_candidate_$CAMPAIGN" \
  --shadow "../runtime/learning/normal_5000_candidates/MA_UNG_VIEN/models.joblib"
```

`review_template.csv` được để trống ở các cột Human. Sau khi người độc lập đối chiếu toàn bộ log và manifest, lưu bảng đã điền thành một tệp riêng, rồi mới chạy `freeze_heldout_review.py --packet ... --review ... --output ...`. Công cụ từ chối dòng thiếu nhãn, tên người duyệt, lý do hoặc trạng thái độc lập. `probe_heldout_candidate.py` chỉ đếm cờ trên nhãn **gợi ý** để ưu tiên rà soát, không tính chỉ số nghiệm thu.

`monitor/evaluation/build_review_packet.py` tạo gói bằng chứng pilot và template review từ campaign đã có `windows.jsonl`, `labels.jsonl` và `review.csv`. Ví dụ cú pháp, chỉ chạy khi đã có các file đầu vào:

```bash
cd ~/tlcn/evaluation
../.venv/bin/python build_review_packet.py --campaign "$HOME/tlcn/runtime/results/MA_CAMPAIGN" --output "$HOME/tlcn/evaluation/review_packets/MA_GOI_MOI"
```

`review_learning.py` là luồng **học xếp hạng cảnh báo sau Human review**. Nó không thay mô hình phát hiện đang chạy. Chỉ các review đủ điều kiện mới được dùng; cần đủ hai lớp và chia train/test theo thời gian. Ứng viên mô hình nằm trong `runtime/learning/candidates/`. Kiểm tra thủ công:

```bash
cd ~/tlcn/runtime
../.venv/bin/python review_learning.py
../.venv/bin/python review_learning.py --train-if-ready
```

Xem chính sách lọc, yêu cầu số lượng và lịch chạy trong `monitor/runtime/HUMAN_REVIEW.md`.

## 7. Năm kịch bản thử nghiệm có kiểm soát

Các script chỉ dành cho ba máy ảo được phép trong lab. Chúng giới hạn số lần thử, ghi manifest có thời gian UTC và **không** dùng file mật khẩu để thử hàng loạt. Script Kali hỏi mật khẩu hợp lệ của tài khoản lab khi chạy S3 và không lưu nó vào kết quả.

| Kịch bản | Hành động tạo log | Nguồn log cần đối chiếu |
| --- | --- | --- |
| S1 | Ba lần đăng nhập SSH sai cho tài khoản `ubuntu` | `sshd`: xác thực thất bại |
| S2 | Thử ba tên tài khoản không tồn tại | `sshd`: invalid user / thất bại |
| S3 | Ba lần sai rồi một lần đăng nhập đúng của tài khoản lab | `sshd`: chuỗi thất bại và thành công |
| S4 | Ba lần `sudo` bị từ chối với tài khoản lab hạn chế | `sudo`: từ chối / lỗi xác thực |
| S5 | Khởi động lại dịch vụ demo `tlcn-demo.service` ba lần | `systemd`: trạng thái dịch vụ demo |

Ví dụ chạy **một lượt để quan sát**; đặt cùng mã campaign mới trên hai VM:

```bash
# Trên Kali Attacker
cd ~/tlcn
python3 scenarios/scenarios.py --campaign DEMO_20261206_A --repeats 1

# Trên Ubuntu Server, sau khi kiểm tra phạm vi lab và quyền quản trị
cd ~/tlcn
sudo python3 scenarios/local_scenarios.py --campaign DEMO_20261206_A --repeats 1 --scenario both
```

Script S4/S5 chỉ thao tác với tài khoản và dịch vụ demo, không khởi động lại SSH hoặc rsyslog. Mỗi script tạo thư mục kết quả mới và từ chối ghi đè campaign cũ. **Một lượt cho ra 5 manifest, chưa đủ điều kiện 50 manifest của `prepare_pilot.py`.** Các manifest cần được chuyển vào đúng `runtime/manifests/attacker/<campaign>/` và `runtime/manifests/server/<campaign>/` trên Monitoring Server; sau đó đối chiếu log nguồn, host, thời gian và bằng chứng theo từng run. Đừng lấy số cửa sổ có cờ làm số lần tấn công vì các cửa sổ có thể chồng lấn.

`attacker/tools/auth_probe.py` và `server/tools/emit_latency.py` là các thử nghiệm riêng cho xác thực có kiểm soát và dấu thời gian truyền nhận; chúng không thay thế S1–S5. Dữ liệu đo độ trễ thu thập khác với độ trễ xử lý sau khi cửa sổ kết thúc. Phép smoke test cảnh báo chỉ kiểm tra phản hồi của luồng cảnh báo; nếu nhiều kịch bản cùng góp vào một cửa sổ, các thời gian đó không phải các phép đo phát hiện độc lập theo từng kịch bản.

## 8. Thông báo email/cuộc gọi và theo dõi vận hành

`alert_notifier.py` đọc cửa sổ **mới** từ SQLite, có thể gửi email cho Warning/High priority và cuộc gọi Twilio cho High priority nếu đã cấu hình. Nó hạn chế gửi lặp cùng tín hiệu trong 10 phút. Thông báo yêu cầu kiểm tra, không khẳng định sự cố; AI không cần chạy để gửi thông báo. Lần đầu bật notifier, nó đánh dấu đuôi dữ liệu hiện có để không gửi lại hàng loạt cảnh báo cũ.

Trên Monitoring Server, copy `monitor/runtime/alerts.env.example` thành `~/.config/tlcn/alerts.env`, điền giá trị thật **trực tiếp trên VM** và đặt quyền `0600`. Không đưa file này vào Git. Kiểm tra cấu hình và tạo bản xem trước không gửi:

```bash
cd ~/tlcn/runtime
python3 alert_notifier.py --check-config
# Thay WINDOW_ID bằng ID 24 ký tự hex của cửa sổ đã có
WINDOW_ID=ma_cua_so_can_xem
python3 alert_notifier.py --dry-run "$WINDOW_ID"
systemctl is-active alert-notifier
```

Lệnh `--dry-run` chỉ tạo nội dung xem trước; giá trị `WINDOW_ID` mẫu phải được thay bằng ID thật. Cấu hình, giới hạn gửi và cách kiểm tra nhà cung cấp được ghi trong `monitor/runtime/ALERT_NOTIFICATIONS.md`.

## 9. Bảo mật, giới hạn và nguyên tắc báo cáo kết quả

- `.gitignore` loại trừ khóa, chứng thư, log, dataset, review packet, mô hình, trạng thái dịch vụ và kết quả sinh ra. Trước mỗi lần commit vẫn phải xem `git status` và `git diff --cached --name-only`; `.gitignore` không bảo vệ file đã được Git theo dõi.
- Mật khẩu Grafana, DeepSeek API key, Gmail app password, Twilio Auth Token, khóa TLS và SSH không được ghi vào lệnh, ảnh chụp báo cáo hay repository. Chuỗi `TLCN_intentionally_invalid_password_2026` trong script là **mật khẩu sai cố ý** để tạo log thử nghiệm, không phải thông tin đăng nhập lab.
- AI chỉ hỗ trợ đọc và giải thích. Kết luận Human trên giao diện phục vụ xử lý cảnh báo và học xếp hạng; Ground Truth cho đánh giá chất lượng phải duyệt theo quy trình riêng, độc lập với dự đoán của mô hình.
- Các số đo pilot, live và final held-out phải ghi đúng tên tập dữ liệu, thời điểm, model hash, điều kiện tách tập và giới hạn. Không suy ra chất lượng phát hiện từ việc dịch vụ đang `active` hoặc từ năm phép đo smoke test chồng lấn.
- `monitor/runtime/install_monitor.py` và cấu hình lab có thể khác nhau ở một số tùy chọn Grafana, như `preinstall_auto_update = false` đang dùng trên VM. Không chạy lại installer hay chép đè cấu hình dịch vụ trên hệ thống đang hoạt động chỉ để khớp bản nguồn; kiểm tra và sao lưu cấu hình hiện tại trước khi triển khai thay đổi.

Khi cần làm tiếp bằng Codex Cloud trên laptop khác, kết nối repository private này và chạy kiểm thử nguồn ở mục 3. Muốn kiểm tra tích hợp, cần truy cập ba VM và dữ liệu lab qua kênh được cấp quyền. Repository được thiết kế để tiếp tục phát triển mã, **không** là bản sao chứa toàn bộ trạng thái thực nghiệm của hệ thống đang chạy.

## 10. Ứng viên giảm cảnh báo nhầm và phép thử mới

Sau chiến dịch Human 44 cửa sổ, model active còn 7/26 cửa sổ Normal bị soft voting gắn cờ. Gói đó đã được dùng phân tích lỗi nên không dùng lại để nghiệm thu mô hình được thiết kế từ lỗi ấy. Hai gói Human bổ sung gồm 61 cửa sổ xác thực (45 Normal, 16 bất thường) và 10 cửa sổ Normal; quyết định và người duyệt dựa trên xác nhận của người dùng, phần mềm chỉ kiểm tra cấu trúc và checksum.

`monitor/evaluation/analyze_dev_scores.py` cho thấy nâng ngưỡng cũ để giảm cảnh báo nhầm sẽ bỏ sót hầu hết các bất thường phát triển. `train_focused_shadow.py` vì vậy thử ba thuật toán cũ với sáu đặc trưng tập trung vào lỗi xác thực, sudo và chuỗi khởi động lặp của cùng dịch vụ. Tập fit gồm 317 cửa sổ Normal; tập hiệu chỉnh gồm 69 cửa sổ Normal. **Quy tắc đã chọn trước test mới là hard voting 2/3.** Các nhóm chẩn đoán cũ chỉ là dữ liệu phát triển, dù kết quả có vẻ tốt cũng không được gọi là nghiệm thu độc lập.

Ứng viên trên Monitoring Server nằm trong `runtime/learning/focused_candidates/20261209T063403Z-88195bbe/`; `model_lock.json` ghi SHA-256 của model ứng viên, bản sao model active dùng đối chứng, mã đặc trưng và thời điểm khóa trước khi chạy chiến dịch mới. Kiểm tra nguyên vẹn bằng lệnh:

```bash
cd ~/tlcn
.venv/bin/python evaluation/lock_candidate.py verify \
  --candidate runtime/learning/focused_candidates/20261209T063403Z-88195bbe
sha256sum runtime/active/models.joblib
```

Chiến dịch lịch sử `FINAL_20261209_FOCUSED_A` chạy 10 lượt mỗi S1–S5 sau thời điểm khóa. Chỉ khi đủ 50 manifest có log thực nhận mới chạy `prepare_heldout_review.py` để xuất cửa sổ và `review_template.csv`. Ái Trân/Bảo Trân phải đọc log gốc và tự ghi nhãn, tên, lý do, trạng thái `reviewed_by_independent_member` vào từng cửa sổ. `freeze_heldout_review.py` kiểm tra đủ dòng và giữ checksum. `score_locked_heldout.py` từ chối test trước thời điểm khóa, model bị thay đổi, thiếu nhãn Human hoặc trùng event ID với các gói phát triển. Ngưỡng quyết định đã công bố: Recall ≥ 0,8, F1 ≥ 0,75, FPR ≤ 0,05 trên **hard voting** ở mức cửa sổ. Nếu không đạt, ghi kết quả không đạt; không chỉnh ngưỡng rồi chấm lại chính test này.

Trong lab hiện tại, model được kích hoạt sau khi gói Human và phép chấm qua kiểm tra checksum. `runtime/active/deployment.json` ghi đường dẫn kết quả, checksum model, chính sách nhãn và quy tắc quyết định `hard_voting_two_of_three`. Detector lưu cả hard voting và soft voting để đối chiếu, nhưng notifier và danh sách AI dùng quyết định đã chọn của artifact mới. Bản model/receipt trước khi đổi được giữ trong `runtime/active/deployment_backups/` để khôi phục nếu cần. Có thể kiểm tra trạng thái bằng:

```bash
cd ~/tlcn
.venv/bin/python evaluation/lock_candidate.py verify \
  --candidate runtime/learning/focused_candidates/20261209T063403Z-88195bbe
sha256sum runtime/active/models.joblib
cat runtime/active/deployment.json
systemctl is-active tlcn-detector.service alert-notifier.service
cat runtime/live/status.json
```

`deploy_focused_candidate.py check` chỉ kiểm tra điều kiện kích hoạt; `activate` sao lưu rồi thay artifact và cần khởi động lại dịch vụ để nạp bản mới. Việc khởi động lại cần quyền quản trị theo quy định lab. Không commit manifest, log, nhãn, model hoặc kết quả thử nghiệm lên GitHub. Báo cáo phải phân biệt rõ số lượt thao tác với số cửa sổ trượt có nhãn Human; các cửa sổ có thể chồng lấn hoặc chứa nhiều kịch bản.

## 11. Tên minh chứng và lệnh đối chiếu báo cáo

Các tệp kết quả dùng trong báo cáo có bản sao tên ngắn như `heldout_metrics.json`, `scenario_coverage.json`, `normal_split_summary.json` và bảng dự đoán theo `window_id`. Bản gốc đã khóa vẫn giữ nguyên đường dẫn và SHA-256 trong `deployment.json`. Quy tắc đặt tên, bảng nguồn gốc dữ liệu và lệnh chụp minh chứng cho từng mục 3.1–3.8 nằm trong [tools/report_evidence/README.md](tools/report_evidence/README.md). [Kết quả đo bổ sung](tools/report_evidence/KET_QUA_BO_SUNG.md) ghi FPR diagnostic, ablation 2×2, đa seed, phát hiện theo 50 lượt và Cohen's kappa trên 23 cửa sổ. Các tệp sinh ra, log gốc và nhãn theo từng cửa sổ được giữ ngoài Git.
