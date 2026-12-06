import argparse,csv,hashlib,json,sqlite3
from pathlib import Path
from events import read_jsonl
ROOT=Path(__file__).resolve().parent
def reviewed_normal_progress():
    manifests=sorted(ROOT.glob('review_packets/*/human_freeze_*/review_freeze.json'),key=lambda path:path.stat().st_mtime,reverse=True)
    if not manifests:return {'reviewed_normal_windows':0,'review_status':'no_frozen_human_review'}
    manifest_path=manifests[0];review_csv=manifest_path.with_name('human_normal_5000.csv');candidates=manifest_path.parent.parent/'normal_candidates.csv'
    try:
        manifest=json.loads(manifest_path.read_text(encoding='utf-8'))
        hashes=manifest['source_sha256']
        for path,key in ((review_csv,'frozen_review_csv'),(candidates,'candidates_csv')):
            if hashlib.sha256(path.read_bytes()).hexdigest()!=hashes[key]:raise ValueError('SHA-256 mismatch: '+path.name)
        with review_csv.open(encoding='utf-8-sig',newline='') as stream:rows=list(csv.DictReader(stream))
        with candidates.open(encoding='utf-8-sig',newline='') as stream:ids={row['window_id'] for row in csv.DictReader(stream)}
        if len(rows)!=manifest['reviewed_normal_windows'] or len(rows)!=len(ids) or {row['window_id'] for row in rows}!=ids:raise ValueError('Review and candidate window IDs differ')
        if any(row['human_label']!='normal' or not row['reviewer'].strip() or not row['human_reason'].strip() for row in rows):raise ValueError('Incomplete Human Normal review')
    except (OSError,KeyError,ValueError,TypeError) as error:
        return {'reviewed_normal_windows':0,'review_status':'frozen_review_invalid','review_error':str(error)}
    return {'reviewed_normal_windows':len(rows),'review_status':manifest['status'],'review_freeze_sha256':hashlib.sha256(manifest_path.read_bytes()).hexdigest()}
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
    review=reviewed_normal_progress()
    result={'stored_events':len(events),'observed_nonempty_windows':len(ws),**review,'normal_target':5000,'normal_target_met':review['reviewed_normal_windows']>=5000,'minimum_hours_for_5000_contiguous_windows':5000*30/3600,'note':'The 5,000 reviewed windows overlap and cover only two routine service patterns on one host. They are training candidates, not an independent final test.'}
print(json.dumps(result,indent=2,ensure_ascii=False))
