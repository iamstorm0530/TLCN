import json,sqlite3
from pathlib import Path
import numpy as np
from events import read_jsonl,dedup,matches,dt
ROOT=Path(__file__).resolve().parent;manifest=json.loads((ROOT/'smoke-manifest.json').read_text());events,_=dedup(read_jsonl(ROOT/'collector-live-smoke.jsonl'));db=sqlite3.connect(ROOT/'live/events.sqlite');alerts=[json.loads(r[0]) for r in db.execute('select json from scored')];results=[]
for m in manifest:
    proof=[e for e in events if matches(e,m)];candidates=[]
    for r in alerts:
        if not (r['hard_voting'] or r['soft_voting']):continue
        if any(dt(r['window_start'])<=dt(e['event_time'])<dt(r['window_end']) for e in proof):candidates.append(r)
    first=min(candidates,key=lambda r:dt(r['alert_time'])) if candidates else None
    results.append({'attack_id':m['attack_id'],'scenario':m['scenario'],'source_matching_events':len(proof),'detected':first is not None,'first_alert_window':first['window_id'] if first else None,'detection_latency_seconds':(dt(first['alert_time'])-dt(m['start_time_utc'])).total_seconds() if first else None,'alert_time':first['alert_time'] if first else None,'model_sha256':first.get('model_sha256') if first else None})
values=[r['detection_latency_seconds'] for r in results if r['detected']];result={'phase':'post_deployment_smoke_not_final_test','scenarios':results,'detected_scenarios':len(values),'total_scenarios':5,'p50_seconds_detected_only':float(np.percentile(values,50)) if values else None,'p95_seconds_detected_only':float(np.percentile(values,95)) if values else None,'limitations':'One run per scenario; shared windows correlate alerts. No retuning on smoke results; pending human review. Percentiles are conditional on detected scenarios and do not describe a formal test benchmark.'}
(ROOT/'smoke-latency.json').write_text(json.dumps(result,indent=2));print(json.dumps(result,indent=2))
