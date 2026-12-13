"""Build three traceable report tables from the renamed evidence copies."""

from __future__ import annotations

import csv
import json
from pathlib import Path


ROOT = Path(__file__).resolve().parent
SOURCE = ROOT / "nguon"
TABLES = ROOT / "bang"


def read(name: str) -> dict:
    return json.loads((SOURCE / name).read_text(encoding="utf-8"))


def save(name: str, fields: list[str], rows: list[dict]) -> None:
    path = TABLES / name
    if path.exists():
        with path.open(encoding="utf-8-sig", newline="") as stream:
            existing = list(csv.DictReader(stream))
        if existing != [{key: str(value) for key, value in row.items()} for row in rows]:
            raise ValueError(f"Existing report table differs: {name}")
        print(f"{name}: verified existing {len(rows)} rows")
        return
    with path.open("x", encoding="utf-8-sig", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)
    print(f"{name}: {len(rows)} rows")


def main() -> None:
    TABLES.mkdir(exist_ok=True)
    pilot = read("pilot_summary.json")
    normal_review = read("normal_review_freeze.json")
    normal = read("normal_split_summary.json")
    auth_61 = read("auth_review_61_freeze.json")
    auth_10 = read("auth_review_10_freeze.json")
    focused = read("focused_training_summary.json")
    coverage = read("scenario_coverage.json")
    human = read("human_review_freeze.json")
    metrics = read("heldout_metrics.json")

    assert pilot["validation_candidate_windows"] == 24
    assert coverage["candidate_windows"] == 23
    assert coverage["manifest_runs"] == 50
    assert human["windows"] == metrics["window_count"] == 23
    assert normal_review["reviewed_normal_windows"] == normal["reviewed_normal_windows"] == 5000
    assert normal["overlapping_windows_excluded"] == 2478
    assert normal["nonoverlapping_windows"] == sum(normal["split"].values()) == 2522
    assert auth_61["normal_windows"] == 45 and auth_10["normal_windows"] == 10
    assert focused["fit_windows"] == 317 and focused["calibration_windows"] == 69

    criteria = metrics["acceptance_criteria"]
    rows = []
    for label, method, path in (
        ("Ung vien 6 dac trung", "hard_voting", "focused_candidate"),
        ("Model active truoc do", "soft_voting", "previous_active"),
    ):
        item = metrics["reports"][path]["metrics"][method]
        rows.append({
            "model": label,
            "policy": method,
            "normal_windows": metrics["human_labels"]["0"],
            "anomaly_windows": metrics["human_labels"]["1"],
            **{key: item[key] for key in ("tp", "fp", "fn", "tn", "precision", "recall", "f1", "fpr")},
            "recall_requirement": criteria["recall_min"] if path == "focused_candidate" else "",
            "f1_requirement": criteria["f1_min"] if path == "focused_candidate" else "",
            "fpr_maximum": criteria["fpr_max"] if path == "focused_candidate" else "",
            "accepted": metrics["acceptance_passed"] if path == "focused_candidate" else "not_applicable",
            "source": "heldout_metrics.json",
        })
    fields = list(rows[0])
    save("bang_nghiem_thu_mo_hinh.csv", fields, rows)

    comparison = [
        {
            "phase": "Pilot",
            "campaign": pilot["campaign"],
            "scenario_runs": pilot["total_runs"],
            "candidate_windows": pilot["validation_candidate_windows"],
            "evaluated_windows": pilot["validation_windows"],
            "label_status": "pilot candidate labels",
            "source": "pilot_summary.json",
        },
        {
            "phase": "Independent held-out test",
            "campaign": coverage["campaign"],
            "scenario_runs": coverage["manifest_runs"],
            "candidate_windows": coverage["candidate_windows"],
            "evaluated_windows": human["windows"],
            "label_status": human["status"],
            "source": "scenario_coverage.json; human_review_freeze.json",
        },
    ]
    save("bang_doi_chieu_hai_chien_dich.csv", list(comparison[0]), comparison)

    lineage = [
        ("Human-reviewed Normal", 5000, "normal_review_freeze.json"),
        ("Overlapping windows excluded", 2478, "normal_split_summary.json"),
        ("Non-overlapping windows", 2522, "normal_split_summary.json"),
        ("Base train split", normal["split"]["train"], "normal_split_summary.json"),
        ("Base calibration split", normal["split"]["calibration"], "normal_split_summary.json"),
        ("Base diagnostic split", normal["split"]["diagnostic"], "normal_split_summary.json"),
        ("Focused fit: evenly sampled base", 280, "train_focused_shadow.py"),
        ("Focused fit: clean/auth Normal", 31, "train_focused_shadow.py; auth_review_61_freeze.json"),
        ("Focused fit: supplemental Normal", 6, "train_focused_shadow.py; auth_review_10_freeze.json"),
        ("Focused fit total", focused["fit_windows"], "focused_training_summary.json"),
        ("Focused calibration: sampled base", 60, "train_focused_shadow.py"),
        ("Focused calibration: auth Normal", 7, "train_focused_shadow.py; auth_review_61_freeze.json"),
        ("Focused calibration: supplemental Normal", 2, "train_focused_shadow.py; auth_review_10_freeze.json"),
        ("Focused calibration total", focused["calibration_windows"], "focused_training_summary.json"),
    ]
    save("bang_nguon_goc_tap_normal.csv", ["step", "windows", "source"],
         [dict(zip(("step", "windows", "source"), row)) for row in lineage])


if __name__ == "__main__":
    main()
