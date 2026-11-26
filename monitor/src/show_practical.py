"""Short read-only outputs intended for reproducible report screenshots."""
import argparse
import json
import re
from pathlib import Path
import numpy as np
import joblib

p=argparse.ArgumentParser();p.add_argument('--run',required=True);p.add_argument('--section',choices=['summary','transport','event','windows','baseline','scaler','labels','latency'],default='summary');a=p.parse_args()
if not re.fullmatch(r'[A-Za-z0-9_]{1,70}',a.run):raise SystemExit('Invalid run')
root=Path(__file__).resolve().parents[1]/'results'/('practical_'+a.run);out=root/'pipeline'
summary=json.loads((out/'summary.json').read_text())
def rows(name):return [json.loads(x) for x in (out/name).read_text().splitlines() if x.strip()]
if a.section=='summary':value=summary
elif a.section=='transport':
    records=json.loads((root/'capture.json').read_text())['records']
    value={'run':a.run,'captured_records':len(records),'programs':sorted({r['program'] for r in records}),'first_marker':next(r for r in records if r['program']=='tlcn-latency')}
elif a.section=='event':value=rows('probe_events.jsonl')[0]
elif a.section=='windows':value=[{k:r[k] for k in ['window_id','window_start','window_end','event_count']} for r in rows('probe_windows.jsonl')]
elif a.section=='baseline':value={'baseline':json.loads((out/'baseline.json').read_text()),'heldout_new_user_counts':summary['heldout_new_user_counts'],'baseline_updates_during_validation':False}
elif a.section=='scaler':
    artifact=joblib.load(out/'preprocessor.joblib');x=np.load(out/'train_scaled.npy');y=np.load(out/'probe_scaled.npy')
    value={'train_runs':artifact['train_runs'],'train_shape':list(x.shape),'validation_shape':list(y.shape),'feature_columns':artifact['feature_columns'],'maximum_absolute_training_mean':float(np.max(np.abs(x.mean(axis=0)))),'all_values_finite':bool(np.isfinite(x).all() and np.isfinite(y).all())}
elif a.section=='labels':
    manifest=json.loads((out/'run_manifest.json').read_text());value={'run':a.run,'scenario':manifest['scenario'],'probe_username':manifest['probe_username'],'independently_induced_events':len(manifest['attack_event_ids']),'rule':manifest['label_rule'],'windows':rows('probe_labels.jsonl')}
else:value=summary['latency']
print(json.dumps(value,ensure_ascii=False,indent=2))
