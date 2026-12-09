"""Incremental event store, closed-window detector and local alert journal."""
import argparse,base64,hashlib,json,sqlite3,time,urllib.request,logging
from pathlib import Path
from datetime import datetime,timezone
import joblib,numpy as np
from events import normalize,windows,dt
from models import predict
from alert_policy import selected_alert

ROOT=Path(__file__).resolve().parent;STATE=ROOT/'live';STATE.mkdir(exist_ok=True)
MODEL_SHA256=None
def push(rows,kind='detection'):
    streams=[];base=time.time_ns()
    for i,r in enumerate(rows):
        labels={'job':'tlcn','host':r['host'],'kind':kind,'model_status':r.get('model_status','pilot_not_final')}
        streams.append({'stream':labels,'values':[[str(base+i),json.dumps(r)]]})
    if streams:
        req=urllib.request.Request('http://127.0.0.1:3100/loki/api/v1/push',data=json.dumps({'streams':streams}).encode(),headers={'Content-Type':'application/json'})
        with urllib.request.urlopen(req,timeout=10) as response:
            if response.status!=204:raise RuntimeError('Loki ingest failed')
def tick(db,source,artifact):
    active_source=source
    st=source.stat();saved=db.execute("select value from state where key='position'").fetchone();inode=f'{st.st_dev}:{st.st_ino}'
    position=json.loads(saved[0]) if saved else {'inode':inode,'offset':st.st_size}
    if position['inode']!=inode:
        # Drain the previous uncompressed rotated file before switching to the replacement.
        previous=None
        for candidate in source.parent.glob(source.name+'.*'):
            if candidate.suffix=='.gz':continue
            cs=candidate.stat()
            if f'{cs.st_dev}:{cs.st_ino}'==position['inode']:previous=candidate;break
        if previous is not None:
            st=previous.stat();source=previous;inode=position['inode']
        else:position={'inode':inode,'offset':0}
    if position['offset']>st.st_size:position={'inode':inode,'offset':0}
    ingested=duplicates=0
    with source.open('rb') as f:
        f.seek(position['offset'])
        while True:
            offset=f.tell();line=f.readline()
            if not line:break
            # An active file may still receive the rest of a line. A rotated
            # file will not: parse its final record or preserve it as rejected,
            # then advance to the replacement instead of waiting forever.
            if not line.endswith(b'\n') and source==active_source:f.seek(offset);break
            try:
                r=json.loads(line)
                if r['program'] in ('sshd','sudo','systemd'):
                    e=normalize(r);cur=db.execute('insert or ignore into events(id,time,host,received,json) values(?,?,?,?,?)',(e['event_id'],dt(e['event_time']).timestamp(),e['host'],e['receive_time'],json.dumps(e)));ingested+=cur.rowcount;duplicates+=1-cur.rowcount
            except (ValueError,KeyError,TypeError) as exc:
                db.execute('insert into rejected(inode,offset,raw_base64,error) values(?,?,?,?)',(inode,offset,base64.b64encode(line).decode(),str(exc)))
            position['offset']=f.tell()
        if source!=active_source and f.tell()>=st.st_size:
            current=active_source.stat();position={'inode':f'{current.st_dev}:{current.st_ino}','offset':0}
    db.execute("insert or replace into state values('position',?)",(json.dumps(position),));db.commit()
    if 'pushed' in {r[1] for r in db.execute('pragma table_info(events)')}:
        event_pending=db.execute('select id,json from events where pushed=0 order by time limit 200').fetchall()
        if event_pending:
            push([json.loads(r[1]) for r in event_pending],kind='event');db.executemany('update events set pushed=1 where id=?',[(r[0],) for r in event_pending]);db.commit()
    now=time.time();cutoff=now-5
    events=[json.loads(row[0]) for row in db.execute('select json from events where time>=? order by time',(now-180,))]
    scored=[]
    for w in windows(events):
        if dt(w['window_end']).timestamp()>cutoff:continue
        if db.execute('select 1 from scored where id=?',(w['window_id'],)).fetchone():continue
        result=predict(artifact,[w])[0];result['alert_time']=datetime.now(timezone.utc).isoformat();result['processing_latency_seconds']=time.time()-dt(w['window_end']).timestamp();result['event_count']=len(w['events']);result['phase']='live_human_heldout_evaluated' if artifact.get('status')=='human_heldout_evaluated' else ('live_ai_heldout_evaluated' if artifact.get('status')=='ai_heldout_evaluated' else 'live_pilot');result['model_sha256']=MODEL_SHA256
        result['decision_policy']=artifact.get('decision_policy','legacy_either_vote')
        result['alert_decision']=int(selected_alert(result))
        db.execute('insert into scored values(?,?,?,0)',(w['window_id'],w['window_end'],json.dumps(result)));scored.append(result)
        if selected_alert(result):
            with (STATE/'alerts.jsonl').open('a') as f:f.write(json.dumps(result)+'\n')
    db.commit()
    pending=db.execute('select id,json from scored where pushed=0 order by window_end limit 500').fetchall()
    if pending:
        push([json.loads(row[1]) for row in pending]);db.executemany('update scored set pushed=1 where id=?',[(row[0],) for row in pending]);db.commit()
    lags=[r['processing_latency_seconds'] for r in scored]
    state={'at_utc':datetime.now(timezone.utc).isoformat(),'ingested':ingested,'duplicate_records_skipped':duplicates,'events_total':db.execute('select count(*) from events').fetchone()[0],'scored_total':db.execute('select count(*) from scored').fetchone()[0],'pending_loki':db.execute('select count(*) from scored where pushed=0').fetchone()[0],'position':position,'model_status':artifact.get('status','pilot_not_final'),'late_event_policy':'Persist all events; finalized windows are not revised; lateness beyond 5s requires offline reconciliation'}
    (STATE/'status.json').write_text(json.dumps(state,indent=2));return state
def main():
    global MODEL_SHA256
    p=argparse.ArgumentParser();p.add_argument('--once',action='store_true');a=p.parse_args();logging.basicConfig(level=logging.INFO)
    artifact=joblib.load(ROOT/'active/models.joblib');MODEL_SHA256=hashlib.sha256((ROOT/'active/models.joblib').read_bytes()).hexdigest()
    receipt_path=ROOT/'active/deployment.json'
    if receipt_path.exists():
        receipt=json.loads(receipt_path.read_text())
        metrics_path=(ROOT.parent/receipt.get('metrics_relative_path','')).resolve()
        metrics_sha256=(hashlib.sha256(metrics_path.read_bytes()).hexdigest()
                        if ROOT.parent.resolve() in metrics_path.parents and metrics_path.is_file() else None)
        if (receipt.get('model_sha256')==MODEL_SHA256 and receipt.get('metrics_sha256')==metrics_sha256
                and receipt.get('label_policy')=='ai_ground_truth_user_approved' and receipt.get('test_windows',0)>0):
            artifact['status']='ai_heldout_evaluated'
        elif (receipt.get('model_sha256')==MODEL_SHA256 and receipt.get('metrics_sha256')==metrics_sha256
              and receipt.get('label_policy')=='independent_human_review'
              and receipt.get('decision_policy')=='hard_voting_two_of_three'
              and receipt.get('test_windows')==23):
            metrics=json.loads(metrics_path.read_text())
            if (metrics.get('status')=='independent_human_window_test_scored'
                    and metrics.get('acceptance_passed') is True
                    and metrics.get('reports',{}).get('focused_candidate',{}).get('model_sha256')==MODEL_SHA256
                    and metrics.get('human_freeze_sha256')==receipt.get('test_freeze_sha256')
                    and metrics.get('model_lock_sha256')==receipt.get('model_lock_sha256')):
                artifact['status']='human_heldout_evaluated'
                artifact['decision_policy']='hard_voting_two_of_three'
            else:
                logging.warning('Human deployment receipt mismatch; retaining artifact status')
        else:
            logging.warning('Deployment receipt mismatch; retaining artifact status')
    db=sqlite3.connect(STATE/'events.sqlite');db.executescript('create table if not exists events(id text primary key,time real,host text,received text,json text);create index if not exists event_time on events(time);create table if not exists state(key text primary key,value text);create table if not exists scored(id text primary key,window_end text,json text,pushed integer);create table if not exists rejected(id integer primary key,inode text,offset integer,raw_base64 text,error text);')
    if 'pushed' not in {r[1] for r in db.execute('pragma table_info(events)')}:db.execute('alter table events add column pushed integer not null default 0');db.commit()
    while True:
        try:logging.info(json.dumps(tick(db,Path('/var/log/tlcn/collector.jsonl'),artifact)))
        except Exception:logging.exception('Detector tick failed; preserved state will be retried')
        if a.once:break
        time.sleep(10)
if __name__=='__main__':main()
