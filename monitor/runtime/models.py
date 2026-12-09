import json,sys,time,hashlib,resource
from collections import defaultdict
from pathlib import Path
import joblib,numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.neighbors import NearestNeighbors
from sklearn.svm import OneClassSVM
from sklearn.preprocessing import StandardScaler
from sklearn.metrics import confusion_matrix,precision_recall_fscore_support,roc_auc_score,average_precision_score,precision_recall_curve,roc_curve,auc
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'src'))
from feature_engineering import extract_features
from events import dt,read_jsonl,write_jsonl

def baseline_of(events):
    hosts={e['host'] for e in events}
    return {h:{'ips':sorted({e['src_ip'] for e in events if e['host']==h and e.get('src_ip')}),'users':sorted({e['user'] for e in events if e['host']==h and e.get('user')})} for h in hosts}
def service_start_burst_10s(window):
    """Largest count of starts of one service in any half-open ten-second span."""
    starts=defaultdict(list)
    for event in window['events']:
        service=event.get('service')
        if service and (event.get('message') or '').startswith('Starting '):
            starts[service].append(dt(event['event_time']))
    maximum=0
    for times in starts.values():
        times.sort();left=0
        for right,stamp in enumerate(times):
            while (stamp-times[left]).total_seconds()>=10:left+=1
            maximum=max(maximum,right-left+1)
    return maximum
def feature(w,baseline):
    b=baseline.get(w['host'],{'ips':[],'users':[]});f=extract_features(w,set(b['ips']),set(b['users']))
    f['sudo_count']=sum(e['event_type']=='sudo' for e in w['events'])
    f['service_start_burst_10s']=service_start_burst_10s(w)
    for t in ['ssh_login','invalid_user','sudo','service','other']:f['event_type_'+t]=int(any(e['event_type']==t for e in w['events']))
    for s in ['ssh','sudo','service','other']:f['source_'+s]=int(any(e['source_type']==s for e in w['events']))
    return {k:v for k,v in f.items() if k not in ('window_id','window_start','window_end')}
def matrix(ws,baseline,keys=None):
    fs=[feature(w,baseline) for w in ws];keys=keys or sorted(fs[0]);return np.array([[f[k] for k in keys] for f in fs],dtype=float),keys
def scores(name,model,x):
    if name=='knn':return model.kneighbors(x,return_distance=True)[0].mean(axis=1)
    return -model.score_samples(x)
def ranks(reference,s):return np.searchsorted(np.sort(reference),s,side='right')/len(reference)
def metrics(y,p,s=None):
    y=np.asarray(y);p=np.asarray(p);tn,fp,fn,tp=confusion_matrix(y,p,labels=[0,1]).ravel();pr,re,f1,_=precision_recall_fscore_support(y,p,average='binary',zero_division=0)
    out={'tn':int(tn),'fp':int(fp),'fn':int(fn),'tp':int(tp),'precision':float(pr),'recall':float(re),'f1':float(f1),'fpr':float(fp/(fp+tn)) if fp+tn else None}
    if s is not None and len(set(y))==2:
        precision,recall,_=precision_recall_curve(y,s);out.update(average_precision=float(average_precision_score(y,s)),pr_auc_trapezoid=float(auc(recall,precision)),roc_auc=float(roc_auc_score(y,s)))
    return out
def threshold(y,s,cap=.05):
    # All choices use validation only, with a strict score > threshold convention.
    candidates=np.unique(np.r_[np.nextafter(np.min(s),-np.inf),s]);choices=[]
    for t in candidates:
        m=metrics(y,s>t)
        if m['fpr'] is not None and m['fpr']<=cap:choices.append((m['f1'],m['recall'],-m['fpr'],float(t),m))
    if not choices:raise ValueError('Validation must include normal windows')
    best=max(choices,key=lambda q:q[:4]);return best[3],best[4]
def fit(train,val,y,out,drop_features=()):
    out=Path(out);out.mkdir(parents=True,exist_ok=False)
    train_ids={e['event_id'] for w in train for e in w['events']};val_ids={e['event_id'] for w in val for e in w['events']}
    if train_ids&val_ids:raise ValueError('Leaking event IDs across splits')
    if max(dt(w['window_end']) for w in train)>min(dt(w['window_start']) for w in val):raise ValueError('Train/validation time overlap')
    if set(y)!={0,1}:raise ValueError('Need both classes in pilot validation')
    baseline=baseline_of([e for w in train for e in w['events']]);xt,keys=matrix(train,baseline)
    keys=[k for k in keys if k not in drop_features];xt,_=matrix(train,baseline,keys);xv,_=matrix(val,baseline,keys)
    scaler=StandardScaler().fit(xt);xt=scaler.transform(xt);xv=scaler.transform(xv)
    if not np.isfinite(xt).all() or not np.isfinite(xv).all():raise ValueError('Nonfinite feature matrix')
    artifact=dict(baseline=baseline,keys=keys,scaler=scaler,models={},thresholds={},references={},status='pilot_not_final',schema_version=2,
      train_event_ids=sorted(train_ids),validation_event_ids=sorted(val_ids),validation_end=max(w['window_end'] for w in val))
    grids={'iforest':[dict(n_estimators=n,max_samples=s,random_state=42,n_jobs=1) for n in (100,200) for s in ('auto',256,512)],'knn':[dict(n_neighbors=k,metric=m) for k in (5,10,20) if k<=len(xt) for m in ('euclidean','manhattan')],'ocsvm':[dict(kernel='rbf',nu=n,gamma=g) for n in (.01,.05,.1) for g in ('scale','auto')]}
    trials=[];best_scores={};validation_metrics={};timings={};began=time.perf_counter()
    import warnings
    with warnings.catch_warnings():
        warnings.simplefilter('ignore',UserWarning)
        for name,grid in grids.items():
            best=None;t0=time.perf_counter()
            for params in grid:
                model={'iforest':IsolationForest,'knn':NearestNeighbors,'ocsvm':OneClassSVM}[name](**params).fit(xt)
                s=scores(name,model,xv);t,m=threshold(y,s);trials.append({'model':name,'params':params,'threshold':t,'validation':m})
                order=(m['f1'],m['recall'],-m['fpr'])
                if best is None or order>best[0]:best=(order,model,t,s,params)
            _,model,t,s,params=best;artifact['models'][name]=model;artifact['thresholds'][name]=t;artifact['references'][name]=s[np.asarray(y)==0]
            best_scores[name]=s;validation_metrics[name]={'parameters':params,'threshold':t,**metrics(y,s>t,s)};timings[name]=time.perf_counter()-t0
    hard=np.sum([best_scores[n]>artifact['thresholds'][n] for n in artifact['models']],axis=0)>=2
    soft=np.mean([ranks(artifact['references'][n],best_scores[n]) for n in artifact['models']],axis=0)
    soft_t,_=threshold(y,soft);artifact['soft_threshold']=soft_t
    validation_metrics['hard_voting']=metrics(y,hard);validation_metrics['soft_voting']={'threshold':soft_t,**metrics(y,soft>soft_t,soft)}
    seed_results=[]
    for seed in (7,42,2026):
        params={**validation_metrics['iforest']['parameters'],'random_state':seed};m=IsolationForest(**params).fit(xt);s=scores('iforest',m,xv);t,_=threshold(y,s)
        seed_results.append({'seed':seed,'threshold':t,**metrics(y,s>t,s)})
    artifact['train_ids_sha256']=hashlib.sha256('\n'.join(sorted(train_ids)).encode()).hexdigest();joblib.dump(artifact,out/'models.joblib')
    np.save(out/'X_train.npy',xt);np.save(out/'X_validation.npy',xv)
    predictions=[]
    for i,w in enumerate(val):
        predictions.append({'window_id':w['window_id'],'label':int(y[i]),'scores':{n:float(s[i]) for n,s in best_scores.items()},'hard_voting':int(hard[i]),'soft_score':float(soft[i]),'soft_voting':int(soft[i]>soft_t)})
    write_jsonl(out/'validation_predictions.jsonl',predictions)
    seed_f1=[m['f1'] for m in seed_results]
    summary={'status':'PILOT_VALIDATION_NOT_FINAL_TEST','train_windows':len(train),'validation_windows':len(val),'validation_normal':int(sum(np.asarray(y)==0)),'validation_anomaly':int(sum(np.asarray(y)==1)),'feature_count':len(keys),'feature_names':keys,'train_only_scaler':True,'disjoint_event_ids':True,'chronological_splits':True,'validation_metrics':validation_metrics,'iforest_seeds':seed_results,'iforest_seed_f1_mean':float(np.mean(seed_f1)),'iforest_seed_f1_std':float(np.std(seed_f1)),'training_seconds':time.perf_counter()-began,'per_model_grid_seconds':timings,'max_process_rss_kib':resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,'knn_skipped_k':[k for k in (5,10,20) if k>len(train)],'final_test_scored':False,'ground_truth_human_review_complete':False,'limitations':['Small training set','Validation used for tuning and metrics; not independent test','Pilot automatic labels await independent human review','Adjacent campaign runs may share windows; no claim of independent replicates']}
    (out/'summary.json').write_text(json.dumps(summary,indent=2));(out/'trials.json').write_text(json.dumps(trials,indent=2))
    try:
        import matplotlib;matplotlib.use('Agg');import matplotlib.pyplot as plt
        for kind in ('pr','roc'):
            fig,ax=plt.subplots(figsize=(6,4))
            for name,s in {**best_scores,'soft_voting':soft}.items():
                if kind=='pr':v,u,_=precision_recall_curve(y,s)
                else:u,v,_=roc_curve(y,s)
                ax.plot(u,v,label=name)
            ax.set_xlabel('Recall' if kind=='pr' else 'False positive rate');ax.set_ylabel('Precision' if kind=='pr' else 'True positive rate');ax.set_title('Pilot validation only');ax.legend();fig.tight_layout();fig.savefig(out/(kind+'_validation.png'),dpi=150);plt.close(fig)
    except ImportError:pass
    return summary
def predict(artifact,ws):
    x,_=matrix(ws,artifact['baseline'],artifact['keys']);x=artifact['scaler'].transform(x)
    ss={n:scores(n,m,x) for n,m in artifact['models'].items()};votes={n:(s>artifact['thresholds'][n]).astype(int) for n,s in ss.items()};soft=np.mean([ranks(artifact['references'][n],s) for n,s in ss.items()],axis=0)
    result=[]
    for i,w in enumerate(ws):result.append({'window_id':w['window_id'],'host':w['host'],'window_start':w['window_start'],'window_end':w['window_end'],'votes':{n:int(v[i]) for n,v in votes.items()},'scores':{n:float(s[i]) for n,s in ss.items()},'hard_voting':int(sum(v[i] for v in votes.values())>=2),'soft_score':float(soft[i]),'soft_voting':int(soft[i]>artifact['soft_threshold']),'model_status':artifact['status']})
    return result
