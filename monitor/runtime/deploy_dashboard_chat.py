"""Activate the TLCN chat panel in the lab's file-provisioned Grafana dashboard.

Run only after copying grafana/plugins/tlcn-chat-panel and receiving approval
for the Grafana configuration change and service restart. This script saves
timestamped copies of both files and never prints secret configuration values.
"""
from __future__ import annotations

import datetime as dt
import json
import re
import shutil
from pathlib import Path

ROOT = Path(__file__).resolve().parent
CONFIG = ROOT / "grafana/grafana.ini"
DASHBOARD = ROOT / "grafana/dashboards/tlcn.json"
PLUGIN = ROOT / "grafana/plugins/tlcn-chat-panel"
PLUGIN_ID = "tlcn-chat-panel"


def update_plugin_config(text: str) -> str:
    match = re.search(r"(?m)^[ \t]*allow_loading_unsigned_plugins[ \t]*=[ \t]*([^\r\n]*)", text)
    if match:
        values = [item.strip() for item in match.group(1).split(",") if item.strip()]
        if PLUGIN_ID not in values:
            values.append(PLUGIN_ID)
        return text[:match.start()] + "allow_loading_unsigned_plugins = " + ",".join(values) + text[match.end():]
    section = re.search(r"(?m)^\[plugins\][ \t]*\r?\n", text)
    line = "allow_loading_unsigned_plugins = " + PLUGIN_ID + "\n"
    if section:
        return text[:section.end()] + line + text[section.end():]
    return text.rstrip() + "\n[plugins]\n" + line


def update_dashboard(data: dict) -> dict:
    if data.get("uid") != "linux-security-log-anomaly":
        raise ValueError("Unexpected dashboard UID")
    panels = [panel for panel in data["panels"] if panel.get("id") == 11]
    if len(panels) != 1:
        raise ValueError("Overview panel not found")
    panels[0]["type"] = PLUGIN_ID
    panels[0]["options"] = {}
    data["version"] = max(10, int(data.get("version", 0)) + 1)
    return data


def main() -> None:
    for name in ("plugin.json", "module.js"):
        if not (PLUGIN / name).is_file():
            raise SystemExit(f"Plugin file missing: {name}")
    old_config = CONFIG.read_text(encoding="utf-8")
    old_dashboard = DASHBOARD.read_text(encoding="utf-8")
    new_config = update_plugin_config(old_config)
    new_dashboard = json.dumps(update_dashboard(json.loads(old_dashboard)),
                               ensure_ascii=False, indent=2) + "\n"
    stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    for path, old, new in ((CONFIG, old_config, new_config),
                           (DASHBOARD, old_dashboard, new_dashboard)):
        if old == new:
            continue
        backup = path.with_name(path.name + ".bak." + stamp)
        shutil.copy2(path, backup)
        path.write_text(new, encoding="utf-8")
        print(f"Updated {path.name}; backup: {backup.name}")


if __name__ == "__main__":
    main()
