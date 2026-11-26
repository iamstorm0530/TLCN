"""Validate selected datasets without counting merged and source files twice."""
import argparse
import json
import re
import sys
from datetime import datetime
from pathlib import Path

BASE = Path(__file__).resolve().parents[1]
FIELDS = {'event_id','event_time','receive_time','host','source_type','facility','severity','process','pid','user','src_ip','event_type','outcome','message_template','raw_message'}
EVENT_TYPES = {'ssh_login','invalid_user','sudo','service','other'}
OUTCOMES = {'success','failure','denied','unknown'}

def validate_file(path):
    errors, events, ids = [], [], set()
    try:
        with path.open(encoding='utf-8') as stream:
            for number, line in enumerate(stream, 1):
                if not line.strip():
                    continue
                label = f'{path.name}:{number}'
                try:
                    event = json.loads(line)
                except json.JSONDecodeError as exc:
                    errors.append(f'{label}: invalid JSON: {exc.msg}')
                    continue
                if not isinstance(event, dict):
                    errors.append(f'{label}: event must be an object')
                    continue
                events.append(event)
                missing = sorted(FIELDS - event.keys())
                if missing:
                    errors.append(f'{label}: missing fields {missing}')
                event_id = event.get('event_id')
                if not isinstance(event_id, str) or not re.fullmatch(r'[0-9a-f]{64}', event_id):
                    errors.append(f'{label}: invalid SHA-256 event_id')
                elif event_id in ids:
                    errors.append(f'{label}: duplicate event_id within this file')
                else:
                    ids.add(event_id)
                if not isinstance(event.get('event_type'), str) or event['event_type'] not in EVENT_TYPES:
                    errors.append(f'{label}: invalid event_type')
                if not isinstance(event.get('outcome'), str) or event['outcome'] not in OUTCOMES:
                    errors.append(f'{label}: invalid outcome')
                for field in ['event_time','receive_time']:
                    value = event.get(field)
                    if value is None:
                        continue
                    try:
                        if not isinstance(value, str) or datetime.fromisoformat(value.replace('Z','+00:00')).utcoffset() is None:
                            raise ValueError('timestamp must include timezone')
                    except (TypeError, ValueError):
                        errors.append(f'{label}: invalid {field}')
                if not isinstance(event.get('raw_message'), str):
                    errors.append(f'{label}: raw_message must be a string')
                pid = event.get('pid')
                if pid is not None and (type(pid) is not int or pid < 0):
                    errors.append(f'{label}: pid must be a nonnegative integer or null')
    except (OSError, UnicodeError) as exc:
        errors.append(f'{path}: {exc}')
    if not events:
        errors.append(f'{path}: no valid event objects')
    return {'file': str(path), 'events': len(events), 'unique_ids': len(ids), 'errors': errors, 'pass': not errors}, events

def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('files', nargs='*', type=Path, help='Each file is checked independently; default: data/parsed/all_events.jsonl')
    parser.add_argument('--components', action='store_true', help='Also verify three sample components and their exact correspondence to all_events.jsonl')
    args = parser.parse_args(argv)
    files = args.files or [BASE / 'data/parsed/all_events.jsonl']
    results = [validate_file(path)[0] for path in files]
    component_errors = []
    if args.components:
        merged_result, merged = validate_file(BASE / 'data/parsed/all_events.jsonl')
        if merged_result['file'] not in {r['file'] for r in results}:
            results.append(merged_result)
        component_events = []
        for name in ['ssh_auth.jsonl','sudo_auth.jsonl','systemd_service.jsonl']:
            result, events = validate_file(BASE / 'data/parsed' / name)
            results.append(result)
            component_events.extend(events)
        canonical = lambda event: json.dumps(event, ensure_ascii=False, sort_keys=True)
        if sorted(map(canonical, merged)) != sorted(map(canonical, component_events)):
            component_errors.append('Merged dataset differs from the multiset of the three component datasets')
    passed = all(r['pass'] for r in results) and not component_errors
    print(json.dumps({'result':'PASS' if passed else 'FAIL', 'scope':'independent files; component totals are not added to merged totals', 'files':results, 'component_errors':component_errors}, ensure_ascii=False, indent=2))
    return 0 if passed else 1

if __name__ == '__main__':
    sys.exit(main())
