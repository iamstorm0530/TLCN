import json
from pathlib import Path
import joblib,numpy as np
from events import read_jsonl,write_jsonl,windows
from models import fit,predict,metrics,feature
ROOT=Path(__file__).resolve().parent
summary=json.loads((ROOT/'active/summary.json').read_text());base=ROOT/'results'/summary['campaign'];split=json.loads((base/'split_manifest.json').read_text());all_ws=read_jsonl(base/'windows.jsonl');by_label={l['window_id']:l for l in read_jsonl(base/'labels.jsonl')};ids=set(split['validation_window_ids']);val=[w for w in all_ws if w['window_id'] in ids];y=np.array([by_label[w['window_id']]['label'] for w in val]);artifact=joblib.load(base/'model/models.joblib');pred=predict(artifact,val)
out=base/'analysis'
if out.exists():
    from datetime import datetime,timezone
    out.rename(base/('analysis-before-'+datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S')))
out.mkdir(exist_ok=False);per_scenario={};errors=[]
for name in ('iforest','knn','ocsvm','hard_voting','soft_voting'):
    pp=np.array([r['votes'][name] if name in r['votes'] else r[name] for r in pred]);ss=np.array([r['scores'][name] if name in r['scores'] else r['soft_score'] for r in pred]);per_scenario[name]={}
    for s in ('S1','S2','S3','S4','S5'):
        idx=[i for i,w in enumerate(val) if s in by_label[w['window_id']]['scenarios'] or y[i]==0]
        if idx:per_scenario[name][s]={**metrics(y[idx],pp[idx],None if name=='hard_voting' else ss[idx]),'windows':len(idx),'mixed_scenario_positive_windows':int(sum(y[i]==1 and len(by_label[val[i]['window_id']]['scenarios'])>1 for i in idx))}
    for i,w in enumerate(val):
        if pp[i]!=y[i]:errors.append({'method':name,'window_id':w['window_id'],'error':'FP' if pp[i] else 'FN','label':int(y[i]),'prediction':int(pp[i]),'scenarios':by_label[w['window_id']]['scenarios'],'features':feature(w,artifact['baseline']),'raw_events':[e['raw_message'] for e in w['events']]})
write_jsonl(out/'fp_fn_validation.jsonl',errors);(out/'per_scenario_validation.json').write_text(json.dumps(per_scenario,indent=2))
train=windows(read_jsonl(ROOT.parent/'data/dataset/normal/parsed/N001.jsonl'))
ablation=fit(train,val,list(y),out/'ablation_without_service_features',drop_features=('service_error_count','restart_count'))
comparison={'phase':'pilot_validation_only','removed_features':['service_error_count','restart_count'],'full_feature_count':summary['feature_count'],'reduced_feature_count':ablation['feature_count'],'full_validation':summary['validation_metrics'],'reduced_validation':ablation['validation_metrics'],'interpretation':'Campaigns share sliding windows; service-specific causal effect cannot be isolated. Repeat with separated S5 and maintenance controls on independent held-out data.'}
(out/'ablation_comparison.json').write_text(json.dumps(comparison,indent=2));print(json.dumps({'fp_fn_records':len(errors),'ablation_full_features':summary['feature_count'],'ablation_reduced_features':ablation['feature_count']},indent=2))
