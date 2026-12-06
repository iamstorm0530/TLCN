"""Evaluation on frozen, independently reviewed held-out data; pilot cannot silently become final."""
import argparse,hashlib,json,resource,time
from pathlib import Path
import joblib,numpy as np
from events import read_jsonl,write_jsonl,dt
from models import predict,metrics,feature
p=argparse.ArgumentParser();p.add_argument('--model',type=Path,required=True);p.add_argument('--windows',type=Path,required=True);p.add_argument('--labels',type=Path,required=True);p.add_argument('--freeze',type=Path,required=True);p.add_argument('--output',type=Path,required=True);a=p.parse_args()
freeze=json.loads(a.freeze.read_text());expected=freeze['sha256']
for path in (a.windows,a.labels):
    if hashlib.sha256(path.read_bytes()).hexdigest()!=expected[path.name]:raise SystemExit('Frozen evidence mismatch: '+path.name)
labs=read_jsonl(a.labels)
if not labs or any(l.get('review_status')!='reviewed_by_independent_member' or l.get('label') not in (0,1) or not l.get('reviewer') for l in labs):raise SystemExit('Independent review is required before final evaluation')
model=joblib.load(a.model);ws=read_jsonl(a.windows);by_id={l['window_id']:l for l in labs}
if len(ws)!=len(labs) or any(w['window_id'] not in by_id for w in ws):raise SystemExit('Window/label mismatch')
ids={e['event_id'] for w in ws for e in w['events']}
if ids&set(model['train_event_ids']+model['validation_event_ids']):raise SystemExit('Event leakage into held-out test')
if min(dt(w['window_start']) for w in ws)<dt(model['validation_end']):raise SystemExit('Held-out test overlaps validation')
if set(l['label'] for l in labs)!={0,1}:raise SystemExit('Test needs both classes')
a.output.mkdir(parents=True,exist_ok=False);started=time.perf_counter();cpu_start=time.process_time();pred=predict(model,ws);elapsed=time.perf_counter()-started;cpu=time.process_time()-cpu_start
y=np.array([by_id[w['window_id']]['label'] for w in ws]);result={}
for name in ['iforest','knn','ocsvm','hard_voting','soft_voting']:
    pp=np.array([r['votes'][name] if name in r['votes'] else r[name] for r in pred]);ss=np.array([r['scores'][name] if name in r['scores'] else r.get('soft_score',r[name]) for r in pred]);result[name]=metrics(y,pp,None if name=='hard_voting' else ss)
    per={}
    for scenario in ('S1','S2','S3','S4','S5'):
        positives=[i for i,w in enumerate(ws) if y[i]==1 and scenario in by_id[w['window_id']].get('scenarios',[])]
        if positives:
            idx=[i for i in range(len(ws)) if y[i]==0]+positives
            per[scenario]=metrics(y[idx],pp[idx],None if name=='hard_voting' else ss[idx])
    result[name]['per_scenario_with_shared_normal_controls']=per
    if not per:result[name]['per_scenario_status']='unavailable_without_independently_reviewed_scenario_labels'
    errors=[]
    for i,w in enumerate(ws):
        if pp[i]!=y[i]:errors.append({'window_id':w['window_id'],'error':'FP' if pp[i] else 'FN','ground_truth':int(y[i]),'prediction':int(pp[i]),'votes':pred[i]['votes'],'features':feature(w,model['baseline']),'raw_events':[e['raw_message'] for e in w['events']]})
    write_jsonl(a.output/(name+'_fp_fn.jsonl'),errors)
write_jsonl(a.output/'predictions.jsonl',pred)
(a.output/'metrics.json').write_text(json.dumps({'test_windows':len(ws),'metrics':result,'scoring_wall_seconds':elapsed,'scoring_cpu_seconds':cpu,'max_rss_kib':resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,'source_freeze':freeze},indent=2))
print(json.dumps(result,indent=2))
