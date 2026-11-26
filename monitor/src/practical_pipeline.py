import argparse
import hashlib
import json
import re
from pathlib import Path
from datetime import datetime, timezone
import numpy as np
import joblib
import sklearn
from sklearn.preprocessing import StandardScaler
from feature_engineering import extract_features
from windowing import create_windows, parse_time
from parser import parse_line, make_event_id

ROOT=Path(__file__).resolve().parents[1]
def read_jsonl(path):return [json.loads(x) for x in path.read_text().splitlines() if x.strip()]
def write_jsonl(path,rows):
    with path.open('x') as f:
        for r in rows:f.write(json.dumps(r,ensure_ascii=False)+'\n')
def label_windows(windows,attack_ids):
    return [{'window_id':w['window_id'],'window_start':w['window_start'],'window_end':w['window_end'],'label':int(any(e['event_id'] in attack_ids for e in w['events']))} for w in windows]
def baseline_of(events):
    result={}
    for e in events:
        row=result.setdefault(e['host'],{'ips':set(),'users':set()})
        if e.get('src_ip'):row['ips'].add(e['src_ip'])
        if e.get('user'):row['users'].add(e['user'])
    return {host:{k:sorted(v) for k,v in values.items()} for host,values in result.items()}
def fixed_features(windows,baseline):
    result=[]
    for w in windows:
        hosts={e['host'] for e in w['events']}
        if len(hosts)!=1:raise ValueError('A feature window must contain one host only')
        known=baseline.get(next(iter(hosts)),{'ips':[],'users':[]})
        result.append(extract_features(w,set(known['ips']),set(known['users'])))
    return result

def main():
    p=argparse.ArgumentParser();p.add_argument('--capture',type=Path);p.add_argument('--expected-markers',type=int,default=10);p.add_argument('--show',type=Path);a=p.parse_args()
    if a.show:print(a.show.read_text());return
    capture=json.loads(a.capture.read_text());out=a.capture.parent/'pipeline';out.mkdir(exist_ok=False)
    training=read_jsonl(ROOT/'data/dataset/normal/parsed/N001.jsonl')
    train_windows=read_jsonl(ROOT/'data/dataset/normal/windows/N001.jsonl')
    baseline=baseline_of(training)
    (out/'baseline.json').write_text(json.dumps({'train_runs':['N001'],'by_host':baseline},indent=2))
    train_features=fixed_features(train_windows,baseline)
    records=capture['records'];username=capture['probe_username'];events=[];attack_ids=set();latencies=[];sequences=[]
    for r in records:
        match=re.search(r'TLCN_LATENCY RUN='+re.escape(capture['run_id'])+r' SEQ=(\d+) SENT_AT=(\S+)',r['message'])
        if match:
            if r['program']!='tlcn-latency':raise ValueError('Marker program was not parsed correctly at the collector')
            sequences.append(int(match.group(1)))
            latencies.append((parse_time(r['received_at'])-parse_time(match.group(2))).total_seconds())
        if r['program']!='sshd':continue
        raw=f"{r['event_time']} {r['host']} {r['program']}: {r['message'].lstrip()}"
        e=parse_line(raw,'ssh',r['collector_line_number'])
        e['raw_message']=r['raw_message'];e['receive_time']=r['received_at'];e['parsed_at']=datetime.now(timezone.utc).isoformat()
        e['facility']=r.get('facility');e['severity']=r.get('severity')
        e['event_id']=make_event_id(e['host'],e['event_time'],e['process'],e['pid'],'ssh',e['raw_message'],r['collector_line_number'])
        events.append(e)
        if r['message'].lstrip().startswith('Invalid user '+username+' from '):attack_ids.add(e['event_id'])
    if len(attack_ids)!=3:raise ValueError(f'Expected 3 independently induced invalid-user records, found {len(attack_ids)}')
    events.sort(key=lambda e:parse_time(e['event_time']));windows=create_windows(events);held_features=fixed_features(windows,baseline)
    labels=label_windows(windows,attack_ids)
    keys=[k for k in train_features[0] if k not in {'window_id','window_start','window_end'}]
    X=np.array([[row[k] for k in keys] for row in train_features],dtype=float)
    Y=np.array([[row[k] for k in keys] for row in held_features],dtype=float)
    scaler=StandardScaler().fit(X);mean_before=scaler.mean_.copy();scaled_train=scaler.transform(X);scaled_held=scaler.transform(Y)
    assert len(keys)==22 and np.isfinite(scaled_train).all() and np.isfinite(scaled_held).all()
    assert np.allclose(scaler.mean_,X.mean(axis=0)) and np.array_equal(mean_before,scaler.mean_)
    assert np.max(np.abs(scaled_train.mean(axis=0)))<1e-10
    assert all(row['new_user_count']>=1 for row in held_features)
    if sorted(sequences)!=list(range(1,a.expected_markers+1)):raise ValueError('Latency markers missing, repeated or unexpected')
    joblib.dump({'scaler':scaler,'feature_columns':keys,'train_runs':['N001']},out/'preprocessor.joblib')
    for name,rows in [('train_fixed_features',train_features),('probe_events',events),('probe_windows',windows),('probe_features',held_features),('probe_labels',labels),('train_labels',label_windows(train_windows,set()))]:write_jsonl(out/(name+'.jsonl'),rows)
    np.save(out/'train_scaled.npy',scaled_train);np.save(out/'probe_scaled.npy',scaled_held)
    manifest={'run_id':capture['run_id'],'scenario':'AUTH_PROBE','role':'held-out controlled validation only','host':'ubuntu-server','probe_username':username,'attack_event_ids':sorted(attack_ids),'start_time':min(e['event_time'] for e in events),'end_time':max(e['event_time'] for e in events),'label_rule':'At least one externally induced event ID in the half-open window; no prediction used.'}
    (out/'run_manifest.json').write_text(json.dumps(manifest,indent=2))
    summary={'run_id':capture['run_id'],'training_run':'N001','train_windows':len(train_features),'feature_count':len(keys),'probe_events':len(events),'probe_windows':len(windows),'induced_events':len(attack_ids),'positive_windows':sum(r['label'] for r in labels),'baseline_fixed':True,'train_only_scaler':True,'max_absolute_train_scaled_mean':float(np.max(np.abs(scaled_train.mean(axis=0)))),'heldout_new_user_counts':[f['new_user_count'] for f in held_features],'latency':{'samples':len(latencies),'mean_seconds':float(np.mean(latencies)),'p95_seconds':float(np.percentile(latencies,95)),'max_seconds':max(latencies),'negative_samples':sum(x<0 for x in latencies),'p95_target_5_seconds_met':bool(np.percentile(latencies,95)<=5),'definition':'Collector timegenerated minus high-precision source SENT_AT, includes logger and forwarding; depends on clock synchronization.'},'versions':{'sklearn':sklearn.__version__,'numpy':np.__version__},'original_input_sha256':{str(p.relative_to(ROOT)):hashlib.sha256(p.read_bytes()).hexdigest() for p in [ROOT/'data/dataset/normal/parsed/N001.jsonl',ROOT/'data/dataset/normal/windows/N001.jsonl',ROOT/'data/dataset/manifests/normal_runs.csv']},'limitation':'Small N001 training example and one controlled probe; no model accuracy, F1 or generalization claim.'}
    (out/'summary.json').write_text(json.dumps(summary,indent=2));print(json.dumps(summary,indent=2))

if __name__=='__main__':main()
