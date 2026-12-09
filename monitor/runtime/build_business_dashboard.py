"""Build the business-facing Grafana view from the verified operator dashboard.

Usage: python3 build_business_dashboard.py INPUT_JSON OUTPUT_JSON
This only writes OUTPUT_JSON; it does not call Grafana or restart services.
"""

import copy
import json
import sys
from pathlib import Path

from build_window_drilldown import build as add_window_drilldown

SELECTED_ALERT = ('(alert_decision = 1) or (alert_decision = "" and '
                  '(hard_voting = 1 or soft_voting = 1))')
NO_ALERT = ('(alert_decision = 0) or (alert_decision = "" and '
            'hard_voting = 0 and soft_voting = 0)')


def place(panel, x, y, width, height):
    panel["gridPos"] = {"x": x, "y": y, "w": width, "h": height}
    return panel


def stat(panel, ident, title, description, expression, x, color, thresholds=None):
    panel = copy.deepcopy(panel)
    panel.update(id=ident, title=title, description=description)
    place(panel, x, 3, 6, 4)
    panel["targets"][0]["expr"] = expression
    panel["fieldConfig"]["defaults"]["color"] = (
        {"mode": "thresholds"} if thresholds else {"mode": "fixed", "fixedColor": color}
    )
    if thresholds:
        panel["fieldConfig"]["defaults"]["thresholds"] = {
            "mode": "absolute",
            "steps": [{"color": name, "value": value} for name, value in thresholds],
        }
    else:
        panel["fieldConfig"]["defaults"].pop("thresholds", None)
    return panel


def text_panel(ident, title, content, y, height):
    return {
        "id": ident,
        "title": title,
        "type": "text",
        "gridPos": {"x": 0, "y": y, "w": 24, "h": height},
        "options": {"mode": "markdown", "content": content},
    }


def main():
    source, destination = map(Path, sys.argv[1:3])
    dashboard = json.loads(source.read_text(encoding="utf-8"))
    old = {panel["id"]: panel for panel in dashboard["panels"]}
    dashboard["version"] = max(int(dashboard.get("version", 1)) + 1, 4)
    dashboard["description"] = (
        "Giám sát nhật ký máy chủ Linux: màn hình tổng quan cho người vận hành, "
        "chi tiết mô hình và log gốc cho quản trị viên."
    )

    header = text_panel(
        11,
        "Tổng quan giám sát máy chủ",
        "### Giám sát an ninh máy chủ Linux\n"
        "Xem **log đang nhận**, **cửa sổ cần kiểm tra** và **lịch sử hoạt động**. "
        "Chọn khoảng thời gian ở góc trên; dashboard cập nhật mỗi 10 giây.",
        0,
        3,
    )
    source_count = stat(
        old[6], 6, "Nhật ký nhận / 5 phút",
        "Số bản ghi nguồn đã nhận trong 5 phút. Số 0 có thể do máy nguồn tạm im lặng; "
        "hãy kiểm tra luồng thu thập trước khi kết luận lỗi.",
        'sum(count_over_time({job="tlcn",kind="event"}[5m])) or vector(0)',
        0, "green", [("orange", None), ("green", 1)],
    )
    scored = stat(
        old[7], 7, "Cửa sổ đã phân tích",
        "Số cửa sổ log đã được mô hình chấm trong khoảng thời gian đang chọn.",
        'sum(count_over_time({job="tlcn",kind="detection"}[$__range])) or vector(0)',
        6, "blue",
    )
    review = stat(
        old[8], 16, "Cửa sổ cần kiểm tra",
        "Cửa sổ có ít nhất một cách kết hợp đánh dấu bất thường, đếm đúng một lần. "
        "Đây là dấu hiệu cần xác minh, không phải số cuộc tấn công.",
        'sum(count_over_time({job="tlcn",kind="detection"} | json | '
        f'{SELECTED_ALERT} [$__range])) or vector(0)',
        12, "orange", [("green", None), ("orange", 1)],
    )
    unmarked = stat(
        old[7], 17, "Chưa bị đánh dấu",
        "Cửa sổ có cả hai kết quả bằng 0. Đây là kết quả sàng lọc, "
        "không chứng minh máy chủ an toàn tuyệt đối.",
        'sum(count_over_time({job="tlcn",kind="detection"} | json | '
        f'{NO_ALERT} [$__range])) or vector(0)',
        18, "blue",
    )
    guide = text_panel(
        12,
        "Cách xử lý khi thấy cảnh báo",
        "**1.** Xem số log 5 phút để biết có dữ liệu mới. "
        "**2.** Nếu có cửa sổ cần kiểm tra, mở dòng bên dưới để xem thời gian, máy và mã cửa sổ. "
        "**3.** Quản trị viên đối chiếu log gốc trước khi xác nhận sự cố. "
        "*Số ở đây là cửa sổ log, không phải số vụ tấn công; cửa sổ trượt có thể chồng lấn.*",
        7,
        3,
    )
    alerts = copy.deepcopy(old[2])
    alerts.update(
        id=13,
        title="Cần kiểm tra · mới nhất trước",
        description=(
            "Mỗi dòng là một cửa sổ nghi vấn của mô hình. Mở dòng để xem window_id, "
            "thời gian UTC, điểm và phiếu. Không có dòng nào nghĩa là chưa thấy cửa sổ "
            "bị đánh dấu trong khoảng đang chọn, nếu nguồn dữ liệu vẫn hoạt động."
        ),
    )
    place(alerts, 0, 10, 24, 10)
    alerts["targets"][0]["expr"] = (
        '{job="tlcn",kind="detection"} | json | '
        f'{SELECTED_ALERT} | '
        'line_format "Máy {{.host}} | {{.event_count}} bản ghi | Cần xác minh"'
    )
    alerts["options"]["wrapLogMessage"] = True

    trend = copy.deepcopy(old[4])
    trend.update(
        id=14,
        title="Lượng nhật ký nhận theo thời gian",
        description="Mỗi điểm cho biết số log nguồn nhận trong 5 phút ngay trước đó. "
        "Đường bằng 0 cần kiểm tra thêm, không tự chứng minh kết nối TLS hỏng.",
    )
    place(trend, 0, 20, 24, 8)
    trend["targets"] = [{
        "refId": "A",
        "expr": 'sum(count_over_time({job="tlcn",kind="event"}[5m])) or vector(0)',
        "queryType": "range",
        "legendFormat": "Log / 5 phút",
    }]
    trend["fieldConfig"]["defaults"].update(unit="short", decimals=0)
    trend["options"]["legend"]["showLegend"] = False

    admin_intro = text_panel(
        18,
        "Cách đọc phần kỹ thuật",
        "**IF** = Isolation Forest, **KNN** = K-Nearest Neighbors, **SVM** = One-Class SVM. "
        "Phiếu `1` là nghi vấn; **đa số** cần ít nhất 2/3 phiếu, **điểm gộp** dùng ngưỡng riêng. "
        "Độ trễ là từ cuối cửa sổ đến khi ghi kết quả, không phải thời gian phát hiện tấn công. "
        "Thời gian trong chi tiết log là UTC.",
        29,
        3,
    )
    hard_stat = place(copy.deepcopy(old[8]), 0, 32, 12, 4)
    soft_stat = place(copy.deepcopy(old[9]), 12, 32, 12, 4)
    hard_logs = place(copy.deepcopy(old[2]), 0, 36, 12, 9)
    soft_logs = place(copy.deepcopy(old[3]), 12, 36, 12, 9)
    scored_logs = place(copy.deepcopy(old[1]), 0, 45, 12, 9)
    latency = place(copy.deepcopy(old[4]), 12, 45, 12, 9)
    raw_logs = place(copy.deepcopy(old[5]), 0, 54, 24, 10)
    admin_row = {
        "id": 15,
        "type": "row",
        "title": "Chi tiết kỹ thuật dành cho quản trị viên · bấm để mở",
        "description": "Phiếu từng mô hình, cảnh báo theo từng phương pháp, "
        "độ trễ xử lý và log nguồn đầy đủ.",
        "collapsed": True,
        "gridPos": {"x": 0, "y": 28, "w": 24, "h": 1},
        "panels": [admin_intro, hard_stat, soft_stat, hard_logs, soft_logs,
                   scored_logs, latency, raw_logs],
    }
    dashboard["panels"] = [
        header, source_count, scored, review, unmarked, guide, alerts, trend, admin_row
    ]
    dashboard = add_window_drilldown(dashboard)
    destination.write_text(
        json.dumps(dashboard, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    print(f"wrote {destination} with {len(dashboard['panels'])} visible panels and "
          f"{len(admin_row['panels'])} admin panels")


if __name__ == "__main__":
    main()
