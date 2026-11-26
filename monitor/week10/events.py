"""Version 2 normalization; original parsers and historical evidence stay untouched."""
import hashlib,json,re
from datetime import datetime,timezone
from collections import defaultdict
from pathlib import Path

def dt(s): return datetime.fromisoformat(s.replace('Z','+00:00'))
def iso(t):return t.astimezone(timezone.utc).isoformat().replace('+00:00','Z')
def normalize(r):
    msg=r['message'].lstrip();prog=r['program'];host=r['host'];raw=r['raw_message']
    # Canonical source routing happens before ID creation, so receipt time and line position cannot change the ID.
    source='ssh' if prog=='sshd' else 'sudo' if prog=='sudo' else 'service' if prog=='systemd' else 'other'
    identity=[host,r['event_time'],prog,source,raw]
    e=dict(event_id=hashlib.sha256(json.dumps(identity,ensure_ascii=False,separators=(',',':')).encode()).hexdigest(),
      event_time=iso(dt(r['event_time'])),event_time_raw=r['event_time'],receive_time=r.get('received_at'),host=host,
      source_type=source,facility=r.get('facility'),severity=r.get('severity'),process=prog,pid=None,user=None,src_ip=None,
      event_type='other',outcome='unknown',message_template=None,raw_message=raw,message=msg,service=None,schema_version=2)
    # Extract the RFC5424 PROCID when available.
    m=re.match(r'<\d+>1 \S+ \S+ \S+ (\d+) ',raw)
    if m:e['pid']=int(m[1])
    if prog=='sshd':
        m=re.search(r'Accepted (?:password|publickey|keyboard-interactive/pam) for (\S+) from (\S+)',msg)
        if m:e.update(user=m[1],src_ip=m[2],event_type='ssh_login',outcome='success',message_template='Accepted authentication')
        else:
            m=re.search(r'Failed (?:password|publickey) for (invalid user )?(\S+) from (\S+)',msg)
            if m:e.update(user=m[2],src_ip=m[3],event_type='invalid_user' if m[1] else 'ssh_login',outcome='failure',message_template='Failed authentication')
            else:
                m=re.search(r'Invalid user (\S+) from (\S+)',msg)
                if m:e.update(user=m[1],src_ip=m[2],event_type='invalid_user',outcome='failure',message_template='Invalid user')
    elif prog=='sudo':
        m=re.match(r'([A-Za-z_][A-Za-z0-9_.-]*)\s*:',msg)
        if m:e['user']=m[1]
        else:
            m=re.search(r'(?:ruser|user)=([^ ;]+)',msg)
            if m:e['user']=m[1]
        if any(s in msg.lower() for s in ['not in the sudoers','not in sudoers','not allowed to execute','incorrect password','authentication failure','a password is required','command not allowed']):
            e.update(event_type='sudo',outcome='failure',message_template='sudo denied')
        elif 'COMMAND=' in msg:e.update(event_type='sudo',outcome='success',message_template='sudo command executed')
        # PAM session lines remain other so one command is not counted as three commands.
    elif prog=='systemd':
        m=re.search(r'(tlcn-demo\.service)',msg)
        if m:e['service']=m[1]
        else:
            m=re.search(r'([A-Za-z0-9_.@-]+\.service)',msg)
            if m:e['service']=m[1]
        if any(s in msg for s in ['Failed with result','Main process exited','Failed to start']):
            e.update(event_type='service',outcome='failure',message_template='service error')
        elif 'Scheduled restart job' in msg:
            e.update(event_type='service',outcome='success',message_template='service restart scheduled')
        elif msg.startswith(('Started ','Finished ')):
            e.update(event_type='service',outcome='success',message_template='service restart or start')
        elif msg.startswith(('Stopped ','Stopping ')):
            e.update(event_type='service',message_template='service stopped')
    return e

def dedup(records):
    seen=set();events=[];duplicates=0
    for r in records:
        if r['program'] not in ('sshd','sudo','systemd'):continue
        e=normalize(r)
        if e['event_id'] in seen:duplicates+=1;continue
        seen.add(e['event_id']);events.append(e)
    return sorted(events,key=lambda e:e['event_time']),duplicates

def windows(events):
    groups=defaultdict(list)
    for e in events:
        stamp=dt(e['event_time']).timestamp();aligned=int(stamp//30)*30
        # Both memberships are retained, including the preceding overlapping window.
        for start in (aligned-30,aligned):groups[(e['host'],start)].append(e)
    result=[]
    for (host,start),ev in sorted(groups.items()):
        begin=iso(datetime.fromtimestamp(start,timezone.utc));end=iso(datetime.fromtimestamp(start+60,timezone.utc))
        result.append(dict(window_id=hashlib.sha256((host+'|'+begin).encode()).hexdigest()[:24],host=host,window_start=begin,window_end=end,event_count=len(ev),events=ev))
    return result

def matches(e,m):
    if e['host']!=m['target_host'] or not(dt(m['start_time_utc'])<=dt(e['event_time'])<dt(m['end_time_utc'])):return False
    s=m['scenario']
    if s in ('S1','S2','S3'):return e['process']=='sshd' and e.get('src_ip')==m['source_ip'] and e.get('user') in m['users']
    if s=='S4':return e['process']=='sudo' and e.get('user')==m['user']
    if s=='S5':return e['process']=='systemd' and e.get('service')==m['service']
    return False

def labels(ws,manifest):
    result=[]
    for w in ws:
        runs=[m for m in manifest if dt(w['window_start'])<dt(m['end_time_utc']) and dt(m['start_time_utc'])<dt(w['window_end'])]
        hits=[m for m in runs if any(matches(e,m) for e in w['events'])]
        ambiguous=bool(runs and not hits)
        result.append(dict(window_id=w['window_id'],label=1 if hits else None if ambiguous else 0,
          attack_ids=sorted({m['attack_id'] for m in hits}),scenarios=sorted({m['scenario'] for m in hits}),review_needed=ambiguous,review_status='pending_human_review' if runs else 'candidate_normal'))
    return result

def read_jsonl(p):return [json.loads(s) for s in Path(p).read_text().splitlines() if s.strip()]
def write_jsonl(p,rows):
    with Path(p).open('x') as f:
        for r in rows:f.write(json.dumps(r,ensure_ascii=False)+'\n')
