"""Evidence-based, local explanation of a scored log window.

This module describes observable log patterns. Model flags are review
priorities; they do not identify an attacker or confirm a compromise.
"""
from __future__ import annotations

from collections import Counter


def explain(scored: dict, events: list[dict]) -> dict:
    hard = bool(scored.get("hard_voting"))
    soft = bool(scored.get("soft_voting"))
    level = "High priority" if hard and soft else "Warning" if hard or soft else "Info"

    failed = [e for e in events if e.get("source_type") == "ssh"
              and e.get("event_type") in ("ssh_login", "invalid_user")
              and e.get("outcome") == "failure" and e.get("src_ip")]
    by_ip = Counter(str(e["src_ip"]) for e in failed)
    source_ip, failure_count = by_ip.most_common(1)[0] if by_ip else (None, 0)
    relevant = [e for e in failed if str(e.get("src_ip")) == source_ip]
    users = sorted({str(e["user"]) for e in relevant if e.get("user")})
    account = users[0] if len(users) == 1 else None
    successes = [e for e in events if e.get("source_type") == "ssh"
                 and e.get("event_type") == "ssh_login"
                 and e.get("outcome") == "success" and e.get("src_ip") == source_ip]

    if failure_count >= 2:
        pattern = "Repeated SSH login failures"
        meaning = "Possible password guessing; inspect the source logs before confirming an attack."
        if successes:
            pattern = "SSH failures followed by a successful login"
            meaning = "A login from this IP also succeeded in this window; investigate promptly."
    elif failure_count:
        pattern = "Failed SSH login"
        meaning = "One rejected login is visible; this alone does not establish brute force."
    else:
        denied_sudo = sum(e.get("source_type") == "sudo" and
                          e.get("outcome") == "failure" for e in events)
        service_errors = sum(e.get("source_type") == "service" and
                             e.get("outcome") == "failure" for e in events)
        if denied_sudo:
            pattern = "Denied sudo activity"
            meaning = f"{denied_sudo} denied sudo record(s) need review. No source IP is identified."
        elif service_errors:
            pattern = "Service errors"
            meaning = f"{service_errors} service error record(s) need review. No source IP is identified."
        else:
            pattern = "Model flag without a specific security pattern"
            meaning = ("No failed SSH login, denied sudo action, or service error was "
                       "identified in the source logs. Routine service activity can also be flagged.")

    return {
        "level": level,
        "pattern": pattern,
        "meaning": meaning,
        "source_ip": source_ip,
        "account": account,
        "failed_ssh": failure_count,
        "successful_ssh_same_ip": len(successes),
        "event_count": int(scored.get("event_count") or len(events)),
        "host": str(scored.get("host") or ""),
        "window_start": str(scored.get("window_start") or ""),
        "window_end": str(scored.get("window_end") or ""),
        "window_id": str(scored.get("window_id") or ""),
        "voice_eligible": level == "High priority",
    }
