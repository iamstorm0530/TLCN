import json
import sys
import math
from datetime import datetime


def parse_time(value):
    return datetime.fromisoformat(
        value.replace("Z", "+00:00")
    )


def safe_ratio(a, b):
    if b == 0:
        return 0.0
    return a / b


def max_events_in_10s(events):
    if not events:
        return 0

    times = sorted(
        parse_time(e["event_time"])
        for e in events
    )

    maximum = 0
    left = 0

    for right in range(len(times)):

        while (
            times[right] - times[left]
        ).total_seconds() >= 10:
            left += 1

        count = right - left + 1
        maximum = max(maximum, count)

    return maximum


def mean_interarrival(events):
    if len(events) < 2:
        return 0.0

    times = sorted(
        parse_time(e["event_time"])
        for e in events
    )

    differences = []

    for i in range(1, len(times)):
        delta = (
            times[i] - times[i - 1]
        ).total_seconds()

        differences.append(delta)

    return sum(differences) / len(differences)


def extract_features(window, known_ips, known_users):

    events = window["events"]

    event_count = len(events)

    auth_count = sum(
        1 for e in events
        if e["source_type"] in ("ssh", "sudo")
    )

    ssh_count = sum(
        1 for e in events
        if e["source_type"] == "ssh"
    )

    failed_login_count = sum(
        1 for e in events
        if e["event_type"] == "ssh_login"
        and e["outcome"] == "failure"
    )

    invalid_user_count = sum(
        1 for e in events
        if e["event_type"] == "invalid_user"
    )

    success_login_count = sum(
        1 for e in events
        if e["event_type"] == "ssh_login"
        and e["outcome"] == "success"
    )

    success_after_fail = 0

    ordered_events = sorted(
        events,
        key=lambda e: parse_time(e["event_time"])
    )

    previous_failures = []

    for event in ordered_events:

        is_failure = (
            event["event_type"] in ("ssh_login", "invalid_user")
            and event["outcome"] == "failure"
        )

        if is_failure:
            previous_failures.append(event)
            continue

        is_success = (
            event["event_type"] == "ssh_login"
            and event["outcome"] == "success"
        )

        if is_success:
            for failed in previous_failures:

                same_ip = (
                    event.get("src_ip") is not None
                    and event.get("src_ip") == failed.get("src_ip")
                )

                same_user = (
                    event.get("user") is not None
                    and event.get("user") == failed.get("user")
                )

                if same_ip or same_user:
                    success_after_fail += 1
                    break

    sudo_count = sum(
        1 for e in events
        if e["source_type"] == "sudo"
    )

    sudo_fail_count = sum(
        1 for e in events
        if e["source_type"] == "sudo"
        and e["outcome"] == "failure"
    )

    service_error_count = sum(
        1 for e in events
        if e["event_type"] == "service"
        and e["outcome"] == "failure"
    )

    restart_count = sum(
        1 for e in events
        if e["event_type"] == "service"
        and e.get("message_template") is not None
        and "restart" in e["message_template"].lower()
    )

    unique_ip = len({
        e["src_ip"]
        for e in events
        if e.get("src_ip")
    })

    unique_user = len({
        e["user"]
        for e in events
        if e.get("user")
    })

    unique_process = len({
        e["process"]
        for e in events
        if e.get("process")
    })

    current_ips = {
        e["src_ip"]
        for e in events
        if e.get("src_ip")
    }

    current_users = {
        e["user"]
        for e in events
        if e.get("user")
    }

    new_ips = current_ips - known_ips
    new_users = current_users - known_users

    new_ip_count = len(new_ips)
    new_user_count = len(new_users)
    login_attempts = (
        failed_login_count
        + invalid_user_count
        + success_login_count
    )

    fail_ratio = safe_ratio(
        failed_login_count + invalid_user_count,
        login_attempts
    )

    invalid_user_ratio = safe_ratio(
        invalid_user_count,
        login_attempts
    )

    max_events_10s = max_events_in_10s(events)

    mean_interarrival_value = mean_interarrival(events)

    start = parse_time(window["window_start"])

    seconds_of_day = (
        start.hour * 3600
        + start.minute * 60
        + start.second
    )

    angle = (
        2 * math.pi * seconds_of_day / 86400
    )

    hour_sin = math.sin(angle)
    hour_cos = math.cos(angle)

    return {
        "window_id": window["window_id"],
        "window_start": window["window_start"],
        "window_end": window["window_end"],

        "event_count": event_count,
        "auth_count": auth_count,
        "ssh_count": ssh_count,

        "failed_login_count": failed_login_count,
        "invalid_user_count": invalid_user_count,
        "success_login_count": success_login_count,
        "success_after_fail": success_after_fail,
        "sudo_count": sudo_count,
        "sudo_fail_count": sudo_fail_count,

        "service_error_count": service_error_count,
        "restart_count": restart_count,

        "unique_ip": unique_ip,
        "unique_user": unique_user,
        "unique_process": unique_process,
        "new_ip_count": new_ip_count,
        "new_user_count": new_user_count,
        "fail_ratio": fail_ratio,
        "invalid_user_ratio": invalid_user_ratio,

        "max_events_10s": max_events_10s,
        "mean_interarrival": mean_interarrival_value,

        "hour_sin": hour_sin,
        "hour_cos": hour_cos
    }


def main():

    if len(sys.argv) != 3:
        print(
            "Usage: python3 feature_engineering.py "
            "<windows.jsonl> <features.jsonl>"
        )
        sys.exit(1)

    input_file = sys.argv[1]
    output_file = sys.argv[2]

    count = 0

    with open(
        input_file,
        "r",
        encoding="utf-8"
    ) as src, open(
        output_file,
        "w",
        encoding="utf-8"
    ) as dst:
        known_ips = set()
        known_users = set()
        for line in src:

            if not line.strip():
                continue

            window = json.loads(line)

            features = extract_features(
                window,
                known_ips,
                known_users
            )
            for event in window["events"]:
                if event.get("src_ip"):
                    known_ips.add(event["src_ip"])

                if event.get("user"):
                    known_users.add(event["user"])

            dst.write(
                json.dumps(
                    features,
                    ensure_ascii=False
                ) + "\n"
            )
            count += 1
    print(f"Input windows : {count}")
    print(f"Output rows   : {count}")
    print(f"Output file   : {output_file}")
if __name__ == "__main__":
    main()
