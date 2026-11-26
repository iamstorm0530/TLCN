import argparse,json,sqlite3
from pathlib import Path
from events import read_jsonl
ROOT=Path(__file__).resolve().parent
p=argparse.ArgumentParser();p.add_argument('--section',choices=['summary','coverage','models','voting','labels','live','progress'],default='summary');a=p.parse_args()
summary=json.loads((ROOT/'active/summary.json').read_text()) if (ROOT/'active/summary.json').exists() else {}
base=ROOT/'results'/summary.get('campaign','PILOT_20261025_A')
if a.section=='summary':result=summary
elif a.section=='coverage':
    rows=read_jsonl(base/'coverage.jsonl');result={s:{'runs':sum(r['scenario']==s for r in rows),'runs_with_events':sum(r['scenario']==s and r['matching_events']>0 for r in rows),'matching_events':sum(r['matching_events'] for r in rows if r['scenario']==s)} for s in ['S1','S2','S3','S4','S5']}
elif a.section=='models':result={k:v for k,v in summary['validation_metrics'].items() if k in ('iforest','knn','ocsvm')}
elif a.section=='voting':result={k:v for k,v in summary['validation_metrics'].items() if k in ('hard_voting','soft_voting')}
elif a.section=='labels':
    rows=read_jsonl(base/'labels.jsonl');result={'windows':len(rows),'anomaly':sum(r['label']==1 for r in rows),'normal_candidates':sum(r['label']==0 for r in rows),'review_needed':sum(r['review_needed'] for r in rows),'human_review_complete':False,'split':json.loads((base/'split_manifest.json').read_text())}
elif a.section=='live':
    db=sqlite3.connect(ROOT/'live/events.sqlite');rows=[json.loads(x[0]) for x in db.execute('select json from scored order by window_end desc limit 10')];result={'status':json.loads((ROOT/'live/status.json').read_text()),'last_windows':rows}
else:
    from events import windows
    db=sqlite3.connect(ROOT/'live/events.sqlite');events=[json.loads(x[0]) for x in db.execute('select json from events order by time')];ws=windows(events)
    result={'stored_events':len(events),'observed_nonempty_windows':len(ws),'reviewed_normal_windows':0,'normal_target':5000,'status':'unlabeled_candidate_data_requires_review','minimum_hours_for_5000_contiguous_windows':5000*30/3600,'note':'Observed windows are not automatically labeled Normal; abnormal activity and maintenance must be adjudicated.'}
print(json.dumps(result,indent=2,ensure_ascii=False))
