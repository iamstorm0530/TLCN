import argparse,hashlib,json,shutil
from pathlib import Path
from datetime import datetime,timezone
from events import dedup,windows,labels,read_jsonl,write_jsonl,dt,matches
from models import fit
ROOT=Path(__file__).resolve().parent
p=argparse.ArgumentParser();p.add_argument('--campaign',required=True);p.add_argument('--normal-start',required=True);p.add_argument('--capture',type=Path,required=True);a=p.parse_args()
out=ROOT/'results'/a.campaign;out.mkdir(parents=True,exist_ok=False)
manifest=[]
for host in ('attacker','server'):
    for path in sorted((ROOT/'manifests'/host/a.campaign).glob('*.json')):manifest.append(json.loads(path.read_text()))
assert len(manifest)==50 and all(m['execution_pass'] for m in manifest)
start=min(dt(m['start_time_utc']) for m in manifest);end=max(dt(m['end_time_utc']) for m in manifest)
records=read_jsonl(a.capture);events,duplicates=dedup(records)
selected=[e for e in events if dt(a.normal_start)<=dt(e['event_time']) and dt(e['event_time'])<=end]
ws=windows(selected);labs=labels(ws,manifest);by_id={l['window_id']:l for l in labs}
# Prevent mixed normal/attack boundary windows from being declared clean controls.
val=[];y=[]
for w in ws:
    l=by_id[w['window_id']]
    if l['label']==1:val.append(w);y.append(1)
    elif l['label']==0 and dt(w['window_start'])>=dt(a.normal_start) and dt(w['window_end'])<=start:val.append(w);y.append(0)
legacy=read_jsonl(ROOT.parent/'data/dataset/normal/parsed/N001.jsonl')
train=windows(legacy)
write_jsonl(out/'manifest.jsonl',manifest);write_jsonl(out/'events.jsonl',selected);write_jsonl(out/'windows.jsonl',ws);write_jsonl(out/'labels.jsonl',labs)
split={'version':1,'created_at':datetime.now(timezone.utc).isoformat(),'train_runs':['N001'],'train_window_ids':[w['window_id'] for w in train],'validation_pilot_campaign':a.campaign,'validation_window_ids':[w['window_id'] for w in val],'final_test_runs':[],'final_test_status':'not_collected_or_scored','purge_rule':'No event IDs shared and no window time overlap between train and validation','label_status':'pending_human_review','normal_selection':'pre-campaign captured events; candidate normal, not independently adjudicated'}
(out/'split_manifest.json').write_text(json.dumps(split,indent=2))
coverage=[]
for m in manifest:
    hits=[e for e in selected if matches(e,m)]
    coverage.append({'attack_id':m['attack_id'],'scenario':m['scenario'],'matching_events':len(hits),'execution_pass':m['execution_pass'],'review_status':'pending_human_review'})
write_jsonl(out/'coverage.jsonl',coverage)
if any(c['matching_events']==0 for c in coverage):raise SystemExit('Missing scenario evidence; models not activated')
summary=fit(train,val,y,out/'model')
summary.update(campaign=a.campaign,captured_records=len(records),selected_events=len(selected),duplicates_removed=duplicates,scenario_runs={s:sum(m['scenario']==s for m in manifest) for s in ('S1','S2','S3','S4','S5')},runs_with_matching_events=sum(c['matching_events']>0 for c in coverage),total_runs=len(coverage),validation_candidate_windows=len(ws),review_needed_windows=sum(l['review_needed'] for l in labs),unreviewed_labels=True)
(out/'summary.json').write_text(json.dumps(summary,indent=2))
hashes={str(f.relative_to(out)):hashlib.sha256(f.read_bytes()).hexdigest() for f in out.rglob('*') if f.is_file()}
(out/'checksums.json').write_text(json.dumps(hashes,indent=2))
active=ROOT/'active'
if active.exists():
    active.rename(ROOT/('active-before-'+datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S')))
active.mkdir();shutil.copy2(out/'model/models.joblib',active/'models.joblib');shutil.copy2(out/'summary.json',active/'summary.json')
print(json.dumps(summary,indent=2))
