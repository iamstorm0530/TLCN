import csv,hashlib,json,sqlite3,subprocess,sys,time
from pathlib import Path
from datetime import datetime,timezone
import numpy as np
from events import read_jsonl,dt
ROOT=Path(__file__).resolve().parent
s=json.loads((ROOT/'active/summary.json').read_text());base=ROOT/'results'/s['campaign']
coverage=read_jsonl(base/'coverage.jsonl');labels=read_jsonl(base/'labels.jsonl');split=json.loads((base/'split_manifest.json').read_text())
db=sqlite3.connect(ROOT/'live/events.sqlite');scored=[json.loads(r[0]) for r in db.execute('select json from scored')];sha=hashlib.sha256((ROOT/'active/models.joblib').read_bytes()).hexdigest();current=[r for r in scored if r.get('model_sha256')==sha]
lat=[r['processing_latency_seconds'] for r in current]
all_lat=[r['processing_latency_seconds'] for r in scored];alerts=[r for r in scored if r['hard_voting'] or r['soft_voting']]
manifest=read_jsonl(base/'manifest.jsonl');detected=[]
for m in manifest:
    hits=[r for r in alerts if dt(r['window_start'])<dt(m['end_time_utc']) and dt(m['start_time_utc'])<dt(r['window_end']) and dt(r['alert_time'])>=dt(m['start_time_utc'])]
    if hits:detected.append({'attack_id':m['attack_id'],'scenario':m['scenario'],'latency_seconds':min((dt(r['alert_time'])-dt(m['start_time_utc'])).total_seconds() for r in hits),'qualification':'Temporal overlap only; manifest event evidence must be reviewed. Detector was activated after some scenarios finished.'})
tests=subprocess.run([sys.executable,'-m','unittest','test_week10','-v'],cwd=ROOT,capture_output=True,text=True);(ROOT/'tests-final.txt').write_text(tests.stdout+tests.stderr)
services={n:subprocess.run(['systemctl','is-active',n],capture_output=True,text=True).stdout.strip() for n in ['rsyslog','tlcn-loki','tlcn-grafana','tlcn-detector','tlcn-queue-watch.timer']}
stats=subprocess.run(['systemctl','show','tlcn-detector','tlcn-loki','tlcn-grafana','-p','Id','-p','MemoryCurrent','-p','CPUUsageNSec'],capture_output=True,text=True).stdout
result={'checked_at_utc':datetime.now(timezone.utc).isoformat(),'services':services,'test_pass':tests.returncode==0,'test_count':15,'training':s,'coverage_all_50':len(coverage)==50 and all(c['matching_events']>0 for c in coverage),'live_events':db.execute('select count(*) from events').fetchone()[0],'live_scored_windows':len(scored),'live_alert_windows':len(alerts),'loki_pending':db.execute('select count(*) from scored where pushed=0').fetchone()[0],'rejected_records':db.execute('select count(*) from rejected').fetchone()[0],'current_model_sha256':sha,'processing_latency_current_model':{'samples':len(lat),'p50_seconds':float(np.percentile(lat,50)) if lat else None,'p95_seconds':float(np.percentile(lat,95)) if lat else None},'processing_latency_all_pilot_models':{'samples':len(all_lat),'p50_seconds':float(np.percentile(all_lat,50)) if all_lat else None,'p95_seconds':float(np.percentile(all_lat,95)) if all_lat else None},'scenario_detection_latency_status':'Not a valid full-scenario latency benchmark: detector enabled partway through pilot; do not report temporal overlaps as scenario detection results','resource_snapshot':stats,'formal_completion':{'normal_5000_windows':False,'independently_reviewed_ground_truth':False,'frozen_heldout_test':False,'five_scenarios_ten_runs_with_logs':True,'pipeline_and_dashboard_deployed':all(v=='active' for v in services.values())}}
(ROOT/'audit-final.json').write_text(json.dumps(result,indent=2));print(json.dumps({k:v for k,v in result.items() if k!='training'},indent=2))
assert result['coverage_all_50'] and result['test_pass'] and result['formal_completion']['pipeline_and_dashboard_deployed']
