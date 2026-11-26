import re
import json
import hashlib
import sys
from datetime import datetime, timezone

# ===============================================
# 1. Regex phan tach header chung cua raw log
# ===============================================

HEADER_RE = re.compile(
    r'^(?P<timestamp>\S+) '
    r'(?P<host>\S+) '
    r'(?P<process>\w+)'
    r'(?:\[(?P<pid>\d+)\])?: '
    r'(?P<message>.*)$'
)

# ===============================================
# 2. Ham tao event_id
# ===============================================

def make_event_id(host, event_time_raw, process, pid, source_type, raw_message, line_number=None):
    value = "|".join([
        host or "",
        event_time_raw or "",
        process or "",
        str(pid or ""),
        source_type or "",
        raw_message or "",
        str(line_number or "")
    ])
    return hashlib.sha256(value.encode("utf-8")).hexdigest()

# ===============================================
# 3. Chuan hoa timestamp ve UTC
# ===============================================

def normalized_timestamp(value):
    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
        return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
    except ValueError:
        return None

# ===============================================
# 4. Parser SSH
# ===============================================

def parse_ssh(message):
    result = {
    "user": None,
    "src_ip": None,
    "event_type": "other",
    "outcome": "unknown",
    "message_template": None
    }

    # SSH login thanh cong
    m = re.search(r'Accepted password for (\S+) from (\S+)', message)
    if m:
        result.update({
            "user": m.group(1),
            "src_ip": m.group(2),
            "event_type": "ssh_login",
            "outcome": "success",
            "message_template": "Accepted password for <USER> from <IP>"
        })
        return result

    # SSH login that bai - user ton tai
    m = re.search(r'Failed password for (?!invalid user )(\S+) from (\S+)', message)
    if m:
        result.update({
            "user": m.group(1),
            "src_ip": m.group(2),
            "event_type": "ssh_login",
            "outcome": "failure",
            "message_template": "Failed password for <USER> from <IP>"
        })
        return result

    # Failed password cho invalid user
    m = re.search(r'Failed password for invalid user (\S+) from (\S+)', message)
    if m:
        result.update({
            "user": m.group(1),
            "src_ip": m.group(2),
            "event_type": "invalid_user",
            "outcome": "failure",
            "message_template": "Failed password for invalid user <USER> from <IP>"
        })
        return result

    # Dong Invalid user rieng
    m = re.search(r'Invalid user (\S+) from (\S+)', message)
    if m:
        result.update({
            "user": m.group(1),
            "src_ip": m.group(2),
            "event_type": "invalid_user",
            "outcome": "failure",
            "message_template": "Invalid user <USER> from <IP>"
        })
        return result

    return result

# ===============================================
# 5. Parser sudo
# ===============================================

def parse_sudo(message):
    result = {

        "user": None,
        "src_ip": None,
        "event_type": "sudo",
        "outcome": "unknown",
        "message_template": None
    }

    # Lay user neu co
    m = re.search(r'^(?:\s*)([A-Za-z0-9_.-]+)\s*:', message)
    if m:
        result["user"] = m.group(1)

    # sudo authentication failure
    if "authentication failure" in message:
        result["outcome"] = "failure"
        result["message_template"] = "sudo authentication failure"
        return result

    # sudo sai password
    if "incorrect password attempt" in message:
        result["outcome"] = "failure"
        result["message_template"] = "sudo incorrect password attempts"
        return result
    # Sudo command hop le
    if "COMMAND=" in message:
        result["outcome"] = "success"
        result["message_template"] = "sudo command executed"
        return result

    # session opened/closed khong dong nghia voi mot lan sudo moi
    if "session opened" in message:
        result["message_template"] = "sudo session opened"

    elif "session closed" in message:
        result["message_template"] = "sudo session closed"

    return result

# ===============================================
# 6. Parser systemd/service
# ===============================================

def parse_service(message):
    result = {
        "user": None,
        "src_ip": None,
        "event_type": "service",
        "outcome": "unknown",
        "message_template": None
    }

    if "Failed with result" in message:
        result["outcome"] = "failure"
        result["message_template"] = "<SERVICE>: Failed with result <RESULT>"
        return result

    if "Main process exited" in message:
        result["outcome"] = "failure"
        result["message_template"] = "<SERVICE>: Main process exited"
        return result

    if message.startswith("Started "):
        result["outcome"] = "success"
        result["message_template"] = "Started <SERVICE>"
        return result

    return result

# ===============================================
# 7. Parser mot raw log line
# ===============================================

def parse_line(line, source_type, line_number=None):
    raw_message = line.rstrip("\n")
    m = HEADER_RE.match(raw_message)

    if not m:
        return {
            "event_id": make_event_id(None, None, None, None, source_type, raw_message, line_number),
            "event_time": None,
            "receive_time": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            "host": None,
            "source_type": source_type,
            "facility": None,
            "severity": None,
            "process": None,
            "pid": None,
            "user": None,
            "src_ip": None,
            "event_type": "other",
            "outcome": "unknown",
            "message_template": None,
            "raw_message": raw_message
        }

    event_time_raw = m.group("timestamp")
    host = m.group("host")
    process = m.group("process")
    pid = m.group("pid")
    message = m.group("message")

    if process == "sshd":
        parsed = parse_ssh(message)

    elif process == "sudo":
        parsed = parse_sudo(message)

    elif process == "systemd":
        parsed = parse_service(message)
    else:
        parsed = {
            "user": None,
            "src_ip": None,
            "event_type": "other",
            "outcome": "unknown",
            "message_template": None
        }

    return {
        "event_id": make_event_id(host, event_time_raw, process, pid, source_type, raw_message, line_number),
        "event_time": normalized_timestamp(event_time_raw),
        "receive_time": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "host": host,
        "source_type": source_type,
        "facility": None,
        "severity": None,
        "process": process,
        "pid": int(pid) if pid else None,
        "user": parsed["user"],
        "src_ip": parsed["src_ip"],
        "event_type": parsed["event_type"],
        "outcome": parsed["outcome"],
        "message_template": parsed["message_template"],
        "raw_message": raw_message
    }

# ===============================================
# 8. Doc file va ghi JSON
# ===============================================

def parse_file(input_file, output_file, source_type):
    seen = set()
    total = 0
    duplicates = 0
    written = 0

    with open(input_file, "r", encoding="utf-8") as src, \
         open(output_file, "w", encoding="utf-8") as dst:

        for line_number, line in enumerate(src, start=1):
            if not line.strip():
                continue
            total += 1
            event = parse_line(line, source_type, line_number)
            if event["event_id"] in seen:
                duplicates += 1
                continue
            seen.add(event["event_id"])
            dst.write(json.dumps(event, ensure_ascii=False) + "\n")
            written += 1

    print(f"Input line: {total}")
    print(f"Duplicates: {duplicates}")
    print(f"Output: {written}")


# ================================================
# 9. Main
# ================================================

if __name__ == "__main__":
    if len(sys.argv) != 4:
        print(
            "Usage: python3 parser.py"
            "<input_file> <output_file> <source_type>"
        )
        sys.exit(1)

    parse_file(
        sys.argv[1],
        sys.argv[2],
        sys.argv[3]
    )
