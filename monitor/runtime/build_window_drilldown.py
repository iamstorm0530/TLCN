"""Make the operator dashboard readable and link flagged windows to AI.

Usage: python3 build_window_drilldown.py dashboard_business.json MAIN_JSON
Only writes MAIN_JSON.
"""
import copy
import json
import sys
from pathlib import Path

SOURCE_UID = "linux-security-log-anomaly"
AI_WINDOW_LIST = "http://127.0.0.1:8765/"
SELECTED_ALERT = ('(alert_decision = 1) or (alert_decision = "" and '
                  '(hard_voting = 1 or soft_voting = 1))')
ALERT_LINE = (
    '`{"window_start":"{{.window_start}}","host":"{{.host}}",'
    '"event_count":{{.event_count}},"window_id":"{{.window_id}}",'
    '"window_end":"{{.window_end}}",'
    '"start_ms":{{unixEpochMillis (toDateInZone "2006-01-02T15:04:05Z07:00" "UTC" .window_start)}},'
    '"end_ms":{{unixEpochMillis (toDateInZone "2006-01-02T15:04:05Z07:00" "UTC" .window_end)}},'
    '"search_from_ms":{{sub (unixEpochMillis (toDateInZone "2006-01-02T15:04:05Z07:00" "UTC" .window_start)) 300000}},'
    '"search_to_ms":{{add (unixEpochMillis (toDateInZone "2006-01-02T15:04:05Z07:00" "UTC" .window_end)) 300000}}}`'
)
ALERT_QUERY = (
    '{job="tlcn",kind="detection"} | json | '
    f'{SELECTED_ALERT} | line_format ' + ALERT_LINE
)


def override(name, *properties):
    return {
        "matcher": {"id": "byName", "options": name},
        "properties": [{"id": key, "value": value} for key, value in properties],
    }


def json_table(panel, shown, hidden, widths=None):
    panel["type"] = "table"
    panel["options"] = {
        "showHeader": True, "cellHeight": "md", "enablePagination": True,
        "minColumnWidth": 110,
    }
    panel["transformations"] = [
        {"id": "extractFields", "options": {"source": "Line", "format": "json"}},
        {"id": "organize", "options": {
            "excludeByName": {name: True for name in
                              ("Time", "Line", "labels", "tsNs", "labelTypes", "id")},
            "indexByName": {name: i for i, name in enumerate(list(shown) + hidden)},
            "renameByName": {},
        }},
    ]
    panel["fieldConfig"] = {
        "defaults": {"custom": {"align": "auto", "cellOptions": {"type": "auto"}}},
        "overrides": [override(name, ("custom.hidden", True)) for name in hidden],
    }
    for name, title in shown.items():
        properties = [("displayName", title)]
        if widths and name in widths:
            properties.append(("custom.width", widths[name]))
        panel["fieldConfig"]["overrides"].append(override(name, *properties))
    return panel


def build(main):
    assert main["uid"] == SOURCE_UID
    main = copy.deepcopy(main)
    main["version"] = max(int(main.get("version", 1)) + 1, 9)
    main["title"] = "Linux Security Log Monitoring"
    main["links"] = [link for link in main.get("links", [])
                     if link.get("title") != "Window list"]
    if not main["links"]:
        main.pop("links")
    by_id = {p["id"]: p for p in main["panels"]}
    by_id[11]["title"] = "Server security overview"
    by_id[11]["type"] = "tlcn-chat-panel"
    by_id[11]["options"] = {}
    by_id[11]["gridPos"]["h"] = 4
    for ident in (6, 7, 16, 17):
        by_id[ident]["gridPos"]["y"] = 4
    for ident, width, xpos in ((6, 5, 0), (7, 5, 5), (17, 5, 10),
                               (16, 5, 15)):
        by_id[ident]["gridPos"].update(x=xpos, w=width)
    by_id[6]["title"] = "Logs received / 5 min"
    by_id[7]["title"] = "Windows analyzed"
    by_id[17]["title"] = "Info · no selected alert"
    by_id[16]["title"] = "Warning · one flag"
    by_id[16]["description"] = (
        "One detection method flagged this window. Review priority only; not a confirmed incident."
    )
    by_id[16]["targets"][0]["expr"] = (
        'sum(count_over_time({job="tlcn",kind="detection"} | json | '
        f'({SELECTED_ALERT}) and ((hard_voting = 1 and soft_voting = 0) or '
        '(hard_voting = 0 and soft_voting = 1)) [$__range])) or vector(0)'
    )
    by_id[16]["fieldConfig"]["defaults"]["thresholds"] = {
        "mode": "absolute", "steps": [{"color": "green", "value": None},
                                        {"color": "orange", "value": 1}]}
    high = copy.deepcopy(by_id[16])
    high["id"] = 19
    high["title"] = "High priority · both flags"
    high["description"] = (
        "Both detection methods flagged this window. Investigate promptly; "
        "this is not a confirmed incident or a calibrated severity score."
    )
    high["gridPos"].update(x=20, w=4)
    high["targets"][0]["expr"] = (
        'sum(count_over_time({job="tlcn",kind="detection"} | json | '
        f'({SELECTED_ALERT}) and hard_voting = 1 and soft_voting = 1 '
        '[$__range])) or vector(0)'
    )
    high["fieldConfig"]["defaults"]["thresholds"] = {
        "mode": "absolute", "steps": [{"color": "green", "value": None},
                                        {"color": "red", "value": 1}]}
    if 19 in by_id:
        main["panels"] = [high if panel["id"] == 19 else panel
                          for panel in main["panels"]]
    else:
        main["panels"].append(high)
    by_id[12]["title"] = ""
    by_id[12]["gridPos"].update(y=8, h=3)
    by_id[12]["options"]["mode"] = "html"
    by_id[12]["options"]["content"] = (
        '<div style="display:flex;align-items:center;gap:24px;height:100%">'
        '<div style="width:170px;flex-shrink:0;font-size:18px;font-weight:600">'
        'How to respond</div>'
        '<div><p style="margin:0"><strong>Info:</strong> no selected alert. '
        '<strong>Warning:</strong> one flag. '
        '<strong>High priority:</strong> both flags. '
        'Flags are review priorities, not confirmed incidents.</p>'
        '<p style="margin:6px 0 0">Check source logs, host and time. '
        'Sliding windows may overlap.</p></div></div>'
    )

    alerts = by_id[13]
    alerts["title"] = "Flagged windows · select log count to analyze"
    alerts["description"] = (
        "Each row is a flagged window. Select its log count to open the AI analysis. "
        "The count is not the number of attacks."
    )
    alerts["targets"][0]["expr"] = ALERT_QUERY
    alerts["targets"][0]["maxLines"] = 1000
    alerts["gridPos"].update(y=11, h=12)
    alerts["links"] = [{"title": "Window list", "url": AI_WINDOW_LIST,
                        "targetBlank": False}]
    main["panels"] = [panel for panel in main["panels"] if panel["id"] != 20]
    json_table(
        alerts,
        {"window_start": "Window start (UTC)", "host": "Host",
         "event_count": "Logs · select to view"},
        ["window_id", "window_end", "start_ms", "end_ms",
         "search_from_ms", "search_to_ms"],
        {"window_start": 275, "host": 170},
    )
    alerts["fieldConfig"]["overrides"].append(
        override("event_count", ("custom.align", "center"))
    )
    alerts["options"]["sortBy"] = [{"displayName": "Window start (UTC)", "desc": True}]
    link = 'http://127.0.0.1:8765/window/${__data.fields["window_id"]}'
    alerts["fieldConfig"]["overrides"].append(
        override("event_count", ("links", [{"title": "Analyze window", "url": link}]))
    )
    by_id[6]["fieldConfig"]["defaults"]["links"] = []
    by_id[6]["description"] = "Source logs received in the last five minutes."
    by_id[7]["description"] = "Number of scored log windows in the selected time range."
    by_id[17]["description"] = "No selected alert. Model votes remain available for inspection; this does not prove safety."
    by_id[14]["title"] = "Incoming log volume over time"
    by_id[14]["description"] = (
        "Each point counts source logs received in the preceding five minutes. "
        "A zero value needs investigation; it does not prove TLS failure."
    )
    by_id[14]["gridPos"]["y"] = 23
    by_id[15]["title"] = "Technical activity · expand"
    by_id[15]["description"] = (
        "Model votes, detection output, processing latency and source log stream."
    )
    by_id[15]["gridPos"]["y"] = 31
    nested_offset = 36 - min(panel["gridPos"]["y"]
                             for panel in by_id[15]["panels"])
    for panel in by_id[15]["panels"]:
        panel["gridPos"]["y"] += nested_offset
    tech_titles = {
        18: "How to read technical activity", 8: "Majority flags", 9: "Score flags",
        2: "Majority flagged windows", 3: "Score flagged windows",
        1: "Recent scoring results", 4: "Processing latency · p50 and p95",
        5: "Source log stream",
    }
    tech_descriptions = {
        8: "Windows flagged by the majority vote. These require verification.",
        9: "Windows flagged by the score threshold. They may overlap majority flags.",
        2: "Windows with majority=1. Expand a row for scores, votes and window ID.",
        3: "Windows with score=1. Some may also appear in the majority list.",
        1: "All scored windows, whether flagged or not. Expand a row for details.",
        4: "Seconds from window end until scoring was recorded, not attack detection latency.",
        5: "SSH, sudo and service logs received from the Ubuntu Server.",
    }
    for panel in by_id[15]["panels"]:
        panel["title"] = tech_titles[panel["id"]]
        if panel["id"] in tech_descriptions:
            panel["description"] = tech_descriptions[panel["id"]]
        if panel["id"] == 18:
            panel["options"]["content"] = (
                "**IF** = Isolation Forest, **KNN** = K-Nearest Neighbors, "
                "**SVM** = One-Class SVM. A vote of `1` means flagged; majority needs "
                "at least two of three votes. The score method has its own threshold. "
                "Processing latency runs from window end to recorded result."
            )
        if panel["id"] == 1:
            panel["targets"][0]["expr"] = (
                '{job="tlcn",kind="detection"} | json | '
                'line_format "{{.host}} | majority={{.hard_voting}} score={{.soft_voting}}"'
            )

    return main


def main():
    source, target_main = map(Path, sys.argv[1:3])
    dashboard = json.loads(source.read_text(encoding="utf-8"))
    output_main = build(dashboard)
    target_main.write_text(json.dumps(output_main, ensure_ascii=False, indent=2) + "\n",
                           encoding="utf-8")
    print(target_main, output_main["uid"], len(output_main["panels"]), "top-level panels")


if __name__ == "__main__":
    main()
