"""Render a read-only local HTML log viewer for an auth review packet."""
from __future__ import annotations

import argparse
import hashlib
import html
import json
import sys
from pathlib import Path

RUNTIME = Path(__file__).resolve().parents[1] / "runtime"
sys.path.insert(0, str(RUNTIME))
from events import read_jsonl  # noqa: E402


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def render(packet: Path, output: Path) -> dict:
    report = json.loads((packet / "packet_manifest.json").read_text(encoding="utf-8"))
    if report["status"] != "candidate_only_pending_independent_human_review":
        raise ValueError("Expected an unreviewed candidate packet")
    if sha256(packet / "windows.jsonl") != report["source_sha256"]["windows.jsonl"]:
        raise ValueError("Candidate source checksum mismatch")
    windows = read_jsonl(packet / "windows.jsonl")
    esc = lambda value: html.escape(str(value or ""), quote=True)
    sections = []
    for window in windows:
        rows = []
        for event in window["events"]:
            rows.append("<tr>" + "".join(f"<td>{esc(event.get(key))}</td>" for key in
                ("event_time", "process", "source_type", "outcome", "user", "src_ip", "raw_message")) + "</tr>")
        sections.append(
            f"<section id='{esc(window['window_id'])}'><h2>{esc(window['window_id'])}</h2>"
            f"<p>{esc(window['host'])} · {esc(window['window_start'])}–{esc(window['window_end'])} UTC · "
            f"{window['event_count']} log</p><div class='table-wrap'><table><thead><tr>"
            "<th>Time UTC</th><th>Process</th><th>Source</th><th>Outcome</th>"
            "<th>User</th><th>Source IP</th><th>Raw message</th></tr></thead><tbody>"
            + "".join(rows) + "</tbody></table></div></section>")
    links = " ".join(f"<a href='#{esc(w['window_id'])}'>{i+1}. {esc(w['window_id'])}</a>"
                     for i, w in enumerate(windows))
    document = ("<!doctype html><html lang='vi'><meta charset='utf-8'>"
      "<meta name='viewport' content='width=device-width,initial-scale=1'>"
      "<title>TLCN · bằng chứng duyệt xác thực</title>"
      "<style>body{font:15px/1.5 system-ui,sans-serif;background:#101827;color:#ebf1fa;"
      "margin:0;padding:1.5rem}header,section{max-width:1200px;margin:0 auto 1.5rem;"
      "padding:1rem 1.3rem;border:1px solid #354761;border-radius:12px;background:#172338}"
      "nav{display:flex;flex-wrap:wrap;gap:.5rem}a{color:#8fc7ff}"
      "nav a{padding:.3rem .5rem;border:1px solid #354761;border-radius:6px}"
      ".table-wrap{overflow:auto}table{border-collapse:collapse;width:100%;font-size:13px}"
      "th,td{padding:.45rem .6rem;border-bottom:1px solid #354761;text-align:left;"
      "vertical-align:top;min-width:80px}td:last-child{min-width:420px;white-space:pre-wrap}"
      "th{position:sticky;top:0;background:#20324d}p{color:#b8c9df}</style>"
      "<header><h1>Bằng chứng log cho Human review</h1>"
      f"<p>{len(windows)} cửa sổ ứng viên. Đây là dữ liệu nguồn, chưa phải nhãn Normal. "
      "Đối chiếu từng window_id rồi điền review_template.csv. "
      "Tệp chứa log gốc, chỉ lưu cục bộ.</p><nav>" + links + "</nav></header>"
      + "".join(sections) + "</html>")
    output.parent.mkdir(parents=True, exist_ok=True)
    with output.open("x", encoding="utf-8") as stream:
        stream.write(document)
    return {"windows": len(windows), "log_rows": sum(w["event_count"] for w in windows),
            "source_sha256": report["source_sha256"]["windows.jsonl"],
            "html_sha256": sha256(output), "output": str(output)}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--packet", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(render(args.packet, args.output), ensure_ascii=True, indent=2))


if __name__ == "__main__":
    main()
