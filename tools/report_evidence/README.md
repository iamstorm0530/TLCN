# Bộ tên tệp và lệnh minh chứng cho các mục cần sửa

Các lệnh dưới đây chạy trên **Monitoring Server** trong thư mục `~/tlcn`. Chúng chỉ đọc artifact đã khóa hoặc tạo một snapshot mới có dấu thời gian. Không chạy lại chiến dịch S1–S5, huấn luyện hoặc chấm lại trên chính tập test cũ chỉ để lấy ảnh.

## 1. Tên tệp thống nhất

Các bản dễ đọc nằm tại `~/tlcn/report_evidence/2026-12-09/` trên Monitoring Server và `tools/report_evidence/nguon/` trong bản làm việc Windows sau khi chạy script thu thập. `source_map.json` ghi đường dẫn gốc và SHA-256. Bản gốc, `deployment.json` và các checksum trong biên nhận không bị đổi. Dữ liệu minh chứng và các bảng CSV được `.gitignore` loại khỏi Git.

| Tên dùng trong báo cáo | Nội dung |
| --- | --- |
| `pilot_summary.json` | Đợt pilot, 24 cửa sổ ứng viên và 19 cửa sổ validation |
| `pilot_validation_summary.json` | Bản tên trình bày của pilot, không chứa ngày trong đường dẫn `~/tlcn/report_evidence/pilot_validation_summary.json`; SHA-256 trùng `pilot_summary.json` |
| `pilot_split_manifest.json` | Quy tắc chọn Normal trước chiến dịch và chống trùng/chồng lấn giữa train–validation |
| `normal_review_freeze.json` | Biên nhận 5.000 nhãn Normal đã duyệt |
| `normal_split_summary.json` | Loại chồng lấn và chia 1.765/378/379 |
| `auth_review_61_freeze.json` | Gói xác thực 61 cửa sổ, 45 Normal |
| `auth_review_10_freeze.json` | Gói bổ sung 10 Normal |
| `focused_training_summary.json` | Mô hình 6 đặc trưng, 317 fit và 69 calibration |
| `model_lock.json` | Thời điểm khóa và SHA-256 model |
| `scenario_coverage.json` | 50 lượt S1–S5 và 23 cửa sổ ứng viên của đợt mới |
| `scenario_run_coverage.jsonl` | Số lượt và số bản ghi log khớp theo từng S1–S5; bản sao nguyên vẹn của `coverage.jsonl` |
| `human_review_freeze.json` | 23 nhãn Human độc lập: 15 bất thường, 8 Normal |
| `heldout_metrics.json` | Kết quả nghiệm thu; bản tên ngắn của `final_20261209_A_metrics.json` |
| `heldout_predictions.csv` | Từng window_id và dự đoán, xuất lại từ model/nhãn đã khóa |
| `deployment_receipt.json` | Biên nhận model đang chạy, chính sách và hash kết quả |

Kiểm tra toàn bộ bản tên mới trước khi chụp ảnh:

```bash
cd ~/tlcn/report_evidence/2026-12-09
python3 - <<'PY'
import hashlib, json, pathlib
p = pathlib.Path('.')
for item in json.loads((p/'source_map.json').read_text())['files']:
    actual = hashlib.sha256((p/item['report_name']).read_bytes()).hexdigest()
    assert actual == item['sha256'], item['report_name']
    print(item['report_name'], 'OK')
PY
```

## 2. Mục 3.7.4: nghiệm thu mô hình 6 đặc trưng

```bash
cd ~/tlcn
E=report_evidence/2026-12-09
date -u '+%Y-%m-%dT%H:%M:%SZ'
jq '{locked_at_utc,selection,candidate_sha256}' "$E/model_lock.json"
jq '{status,windows,normal_windows,anomaly_windows}' "$E/human_review_freeze.json"
jq '{campaign,window_count,human_labels,acceptance_criteria,acceptance_passed,
     candidate:.reports.focused_candidate.metrics.hard_voting,
     previous_active:.reports.previous_active.metrics.soft_voting}' "$E/heldout_metrics.json"
jq '{deployed_at_utc,model_sha256,metrics_sha256,decision_policy,test_windows}' "$E/deployment_receipt.json"
sha256sum "$E/heldout_metrics.json" "$E/heldout_predictions.csv"
wc -l "$E/heldout_predictions.csv"
```

`wc -l` phải là 24: một dòng tiêu đề và 23 cửa sổ. Bảng Word lấy từ `bang/bang_nghiem_thu_mo_hinh.csv`; phụ lục theo từng window_id lấy từ `nguon/heldout_predictions.csv`. Kết quả ứng viên: TP=15, TN=8, FP=0, FN=0, Recall=1,00, F1=1,00 và FPR=0,00. Model cũ theo Soft Voting có FP=2/8 Normal. Giới hạn suy luận: 23 cửa sổ trượt trong một chiến dịch lab và một host không đại diện mọi môi trường.

Nếu cần xuất lại bảng dự đoán để đối chứng, dùng **tên tệp mới có mốc UTC** và giữ bản cũ:

```bash
cd ~/tlcn
C=runtime/learning/focused_candidates/20261209T063403Z-88195bbe
F=runtime/review_packets/FINAL_20261209_FOCUSED_A_human_frozen
TS=$(date -u +%Y%m%dT%H%M%SZ)
.venv/bin/python evaluation/export_heldout_predictions_for_report.py \
  --candidate "$C" --frozen "$F" --metrics "$C/final_20261209_A_metrics.json" \
  --output "report_evidence/2026-12-09/heldout_predictions_$TS.csv"
```

**Tên ảnh chụp:** `3_7_4_nghiem_thu_mo_hinh_23_cua_so.png`.

**Chú thích:** *Kết quả khóa mô hình, nhãn Human và các chỉ số nghiệm thu độc lập trên 23 cửa sổ của chiến dịch ngày 09/12/2026.*

## 3. Mục 3.4.1–3.4.2: 24 pilot khác 23 nghiệm thu

```bash
cd ~/tlcn
E=report_evidence/2026-12-09
date -u '+%Y-%m-%dT%H:%M:%SZ'
jq '{campaign,total_runs,runs_with_matching_events,validation_candidate_windows,
     validation_windows,validation_anomaly,validation_normal,train_windows}' "$E/pilot_summary.json"
jq '{train_windows,validation_candidate_windows,validation_windows,validation_normal,validation_anomaly,train_only_scaler,disjoint_event_ids,chronological_splits}' report_evidence/pilot_validation_summary.json
jq '{normal_selection,purge_rule,label_status}' report_evidence/pilot_split_manifest.json
jq '{campaign,manifest_runs,scenario_runs,all_runs_have_matching_log,
     candidate_windows,capture_start_utc,capture_end_utc}' "$E/scenario_coverage.json"
jq -s 'group_by(.scenario) | map({scenario:.[0].scenario,runs:length,matching_runs:(map(select(.matching_events > 0 and .execution_pass == true))|length),matching_events:(map(.matching_events)|add)})' "$E/scenario_run_coverage.jsonl"
jq '{campaign,window_count,human_labels}' "$E/heldout_metrics.json"
```

Đưa `bang/bang_doi_chieu_hai_chien_dich.csv` vào phần diễn giải. 24 là cửa sổ **ứng viên pilot**; 23 là cửa sổ **ứng viên của chiến dịch sau khóa model** và đã được Human duyệt. Mỗi chiến dịch có 50 lượt, nhưng số lượt không phải số cửa sổ độc lập. Nếu Hình 3.9 đang dùng chiến dịch mới, ghi rõ mã `FINAL_20261209_FOCUSED_A` trong chú thích. Hình 3.10 dùng `PILOT_20261025_FINAL`.

**Tên ảnh chụp:** `3_4_doi_chieu_pilot_va_nghiem_thu.png`.

**Chú thích:** *Đối chiếu hai chiến dịch S1–S5: 24 cửa sổ ứng viên pilot và 23 cửa sổ của phép nghiệm thu độc lập.*

## 4. Mục 3.3.3 và 3.7.4: nguồn gốc tập Normal

```bash
cd ~/tlcn
E=report_evidence/2026-12-09
date -u '+%Y-%m-%dT%H:%M:%SZ'
jq '{status,frozen_at_utc,reviewed_normal_windows}' "$E/normal_review_freeze.json"
jq '{reviewed_normal_windows,overlapping_windows_excluded,
     nonoverlapping_windows,split,split_ranges_utc}' "$E/normal_split_summary.json"
jq '{status,windows,normal_windows,anomaly_windows}' "$E/auth_review_61_freeze.json"
jq '{status,windows,normal_windows,anomaly_windows}' "$E/auth_review_10_freeze.json"
jq '{fit_windows,calibration_windows,focused_features,input_sha256}' "$E/focused_training_summary.json"
grep -n -E 'evenly_spaced\(base_fit, 280\)|evenly_spaced\(base_cal, 60\)|supp_fit|supp_cal|auth_fit|auth_cal' evaluation/train_focused_shadow.py
```

Đưa `bang/bang_nguon_goc_tap_normal.csv` vào mục 3.7.4, đồng thời dẫn lại Hình 3.8 tại mục 3.3.3. Trong 5.000 cửa sổ Normal có nhãn, loại 2.478 cửa sổ chồng lấn, còn 2.522 cửa sổ không chồng lấn. Từ phần train 1.765, mã chọn cách đều 280 cửa sổ; từ phần calibration 378 chọn 60. Gói 61 cửa sổ đóng góp 31 Normal cho fit và 7 cho calibration; gói 10 Normal đóng góp 6 và 2. Vì vậy, tập mới có **280+31+6=317 fit** và **60+7+2=69 calibration**. Các cửa sổ còn lại phục vụ chẩn đoán, không tự động trở thành test độc lập mới. `input_sha256` trong summary giúp đối chiếu các gói nguồn.

**Tên ảnh chụp:** `3_7_4_nguon_goc_317_fit_69_calibration.png`.

**Chú thích:** *Đối chiếu nhãn Normal đã đóng băng, tập không chồng lấn và nguồn tạo 317 cửa sổ fit, 69 cửa sổ hiệu chỉnh.*

## 5. Mục 3.1.2 và 3.3.1: sáu dịch vụ, 17+45 bài test

```bash
cd ~/tlcn
date -u '+%Y-%m-%dT%H:%M:%SZ'
systemctl is-active rsyslog tlcn-detector tlcn-loki tlcn-grafana alert-notifier tlcn-ai-assistant
curl -fsS http://127.0.0.1:8765/health
.venv/bin/python -m unittest discover -s tests -q
cd ~/tlcn/runtime
../.venv/bin/python -m unittest test_week10 test_ai_assistant test_alert_notifier test_human_review test_alert_policy -q
```

Chụp cả dòng `Ran 17 tests`, `Ran 45 tests` và `OK`. Một dòng HTTP 403 xuất hiện trong unit test AI là ca kiểm tra từ chối truy cập, không phải lỗi test nếu kết quả cuối là `OK`. Hình 3.3 cũ chỉ kiểm tra năm dịch vụ thì ghi đúng là **năm dịch vụ tại thời điểm chụp**, bổ sung ảnh cho `tlcn-ai-assistant` và `/health` nếu kết luận sáu dịch vụ. Nêu rõ số 17+45 là trên Monitoring Server; checkout nguồn khác thời điểm có thể có 12+15 bài.

Để lưu đầu ra **của lần chạy mới** và mã băm tệp test thành tệp có mốc UTC:

```bash
cd ~/tlcn
TS=$(date -u +%Y%m%dT%H%M%SZ)
{
  date -u '+%Y-%m-%dT%H:%M:%SZ'
  sha256sum tests/test_*.py runtime/test_*.py
  .venv/bin/python -m unittest discover -s tests -q
  (cd runtime && ../.venv/bin/python -m unittest test_week10 test_ai_assistant test_alert_notifier test_human_review test_alert_policy -q)
} > "report_evidence/2026-12-09/unit_tests_$TS.txt" 2>&1
{
  date -u '+%Y-%m-%dT%H:%M:%SZ'
  systemctl is-active rsyslog tlcn-detector tlcn-loki tlcn-grafana alert-notifier tlcn-ai-assistant
  curl -fsS http://127.0.0.1:8765/health
  echo
  .venv/bin/python runtime/check_stack.py
} > "report_evidence/2026-12-09/service_health_$TS.txt" 2>&1
```

**Tên ảnh chụp:** `3_1_2_sau_dich_vu_va_3_3_1_kiem_thu_62_bai.png`.

**Chú thích:** *Trạng thái sáu dịch vụ và kết quả 62 bài kiểm thử trên phiên bản mã đang vận hành ở Monitoring Server.*

## 6. Mục 3.7.1–3.8: số liệu live và phạm vi đếm

```bash
cd ~/tlcn
date -u '+%Y-%m-%dT%H:%M:%SZ'
SNAP=$(ls -1t report_evidence/2026-12-09/live_snapshot_*.json | head -n 1)
jq '{captured_at_utc,range_by_window_end_utc,events_total,
     scored_windows_total,scored_pending_loki,alerts_jsonl_lines,
     alerts_distinct_window_ids,active_model_sha256,active_decision_policy}' "$SNAP"
.venv/bin/python runtime/check_stack.py | jq '{dashboard_panels,loki_query_status,loki_returned_entries,
     detector:{events_total:.detector.events_total,scored_total:.detector.scored_total,
               pending_loki:.detector.pending_loki,model_status:.detector.model_status}}'
jq -r '.panels[] | select(.title | test("Windows analyzed|Info|Warning|High priority")) |
       [.title, (.targets[0].expr // "")] | @tsv' runtime/grafana/dashboards/tlcn.json
```

Để tạo snapshot **mới**, không ghi đè số cũ:

```bash
cd ~/tlcn
TS=$(date -u +%Y%m%dT%H%M%SZ)
.venv/bin/python evaluation/capture_live_snapshot_for_report.py \
  --output "report_evidence/2026-12-09/live_snapshot_$TS.json"
```

`scored_windows_total` là toàn bộ SQLite từ đầu vận hành; `alerts_jsonl_lines` là số dòng lịch sử của tệp cảnh báo, không nhất thiết bằng số `window_id` duy nhất. Các panel Grafana lọc theo `from/to` ở thanh thời gian, đọc từ Loki và có truy vấn riêng. Hình giao diện có 958 cửa sổ phải ghi rõ khoảng UTC và truy vấn/bộ lọc tại lúc chụp; không so trực tiếp 958 với 10.998 cửa sổ SQLite toàn thời gian hoặc 1.213 cửa sổ của phép đo độ trễ cũ. Với từng ví dụ giao diện, đối chiếu `window_end`, `alert_time` và `model_sha256` với thời điểm kích hoạt trong `deployment_receipt.json` trước khi quy cho model mới.

**Tên ảnh chụp:** `3_7_1_so_lieu_sqlite_va_loki_theo_utc.png` và `3_8_pham_vi_do_do_tre.png`.

**Chú thích:** *Snapshot dữ liệu vận hành có dấu thời gian UTC, phạm vi đếm, model đang kích hoạt và trạng thái đẩy Loki.*

## 7. Lệnh lấy lại bộ file tên chuẩn từ PowerShell

Trong PowerShell trên máy Windows có SSH alias `monitor`, từ thư mục repo chạy:

```powershell
.\tools\report_evidence\collect_source_evidence.ps1
```

Script chỉ sao chép dữ liệu tổng hợp để dùng trong báo cáo và kiểm tra SHA-256. Nếu bản gốc trên VM thay đổi, script dừng thay vì âm thầm thay bằng chứng cũ. Tạo thư mục đầu ra mới khi cần lưu một phiên bản khác. Ba bảng CSV được tạo bằng:

```powershell
$env:PYTHONIOENCODING = 'utf-8'
python .\tools\report_evidence\build_report_tables.py
```

## 8. Đo bổ sung trên model 6 đặc trưng đã khóa

Các script dưới đây chỉ đọc model, gói nhãn và log trên Monitoring Server. Chúng tạo tệp tổng hợp mới trong `report_evidence/` và không đổi model đang chạy. Dùng đường dẫn đầu ra mới nếu đã chạy trước vì script từ chối ghi đè bằng chứng.

```bash
cd ~/tlcn
jq '{fit_windows,calibration_windows,base_normal:.diagnostics.base_normal}' \
  report_evidence/2026-12-09/focused_training_summary.json
.venv/bin/python evaluation/report_seed_sensitivity.py \
  --candidate runtime/learning/focused_candidates/20261209T063403Z-88195bbe \
  --auth-frozen runtime/review_packets/normal_auth_candidate_20261207_A_v2/human_freeze_20261207 \
  --supplement-frozen runtime/review_packets/normal_auth_candidate_20261207_B/human_freeze_20261207 \
  --heldout-frozen runtime/review_packets/FINAL_20261209_FOCUSED_A_human_frozen \
  --heldout-metrics report_evidence/2026-12-09/heldout_metrics.json \
  --output report_evidence/2026-12-09/controlled_ablation_and_seeds.json
```

`controlled_ablation_and_seeds.json` ghi ablation 31/6 đặc trưng × Hard/Soft Voting trên cùng 317 cửa sổ fit, 69 cửa sổ calibration và 23 cửa sổ kiểm thử đã khóa. Nó còn ghi PR-AUC, ROC-AUC cho điểm liên tục và ba seed của Isolation Forest. Phép đối chứng 31 đặc trưng và đa seed là phân tích hậu nghiệm, không phải mô hình mới được nghiệm thu độc lập.

```bash
cd ~/tlcn
.venv/bin/python evaluation/report_run_detection.py \
  --candidate runtime/learning/focused_candidates/20261209T063403Z-88195bbe \
  --packet runtime/review_packets/FINAL_20261209_FOCUSED_A_candidate \
  --frozen runtime/review_packets/FINAL_20261209_FOCUSED_A_human_frozen \
  --metrics report_evidence/2026-12-09/heldout_metrics.json \
  --output-csv report_evidence/2026-12-09/run_detection.csv \
  --output-json report_evidence/2026-12-09/run_detection.json
jq '{reviewed_normal_windows,nonoverlapping_windows,split}' \
  report_evidence/2026-12-09/normal_split_summary.json
```

`run_detection.csv` có một dòng cho mỗi lượt S1–S5. Chỉ số phát hiện là điểm **offline** của model đã khóa trên cửa sổ được chọn và có nhãn Human bất thường; nó không đo việc gửi email/thoại hoặc độ trễ live. Lượt có log gốc nhưng không có cửa sổ trong gói được tính là chưa phát hiện.

## 9. Rà soát mù của người thứ ba

```bash
cd ~/tlcn
.venv/bin/python evaluation/blind_review.py prepare \
  --packet runtime/review_packets/FINAL_20261209_FOCUSED_A_candidate \
  --output report_evidence/2026-12-09/third_review/review_template.csv
```

Chỉ cung cấp `third_review/review_template.csv` và `third_review/log_evidence.html` cho người thứ ba được phép xem log. Không cung cấp nhãn lần đầu, dự đoán model hoặc `heldout_metrics.json`. Người này tự điền đủ 23 dòng, giữ nguyên `window_id`, ghi tên thật, nhãn `0`/`1` và lý do dựa trên log. Sau khi nhận bản hoàn chỉnh:

```bash
cd ~/tlcn
.venv/bin/python evaluation/blind_review.py score \
  --frozen runtime/review_packets/FINAL_20261209_FOCUSED_A_human_frozen \
  --third-review report_evidence/2026-12-09/third_review/review_completed.csv \
  --output report_evidence/2026-12-09/third_review/kappa.json
```

Đợt rà soát thứ ba đã được người dùng xác nhận là đánh giá mù và công cụ đã chấm xong; các số tổng hợp, điều kiện diễn giải và bảng đồng thuận nằm trong [KET_QUA_BO_SUNG.md](KET_QUA_BO_SUNG.md). Tệp nhãn theo từng cửa sổ, `kappa.json` và `log_evidence.html` được giữ ngoài Git.
