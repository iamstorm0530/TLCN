"""Root-run bounded sudo denial and disposable service experiments, never SSH/rsyslog restarts."""
import argparse,json,os,pwd,subprocess,time
from pathlib import Path
from datetime import datetime,timezone
def now():return datetime.now(timezone.utc).isoformat().replace('+00:00','Z')
def run(args,entry=None):return subprocess.run(args,input=entry,capture_output=True,text=True,timeout=10)
p=argparse.ArgumentParser();p.add_argument('--campaign',required=True);p.add_argument('--repeats',type=int,default=1);p.add_argument('--scenario',choices=['S4','S5','both'],default='both');a=p.parse_args()
if os.geteuid()!=0 or not 1<=a.repeats<=10 or not a.campaign.replace('_','').isalnum():raise SystemExit('Invalid invocation')
out=Path('/home/ubuntu/tlcn/scenarios/results')/a.campaign;out.mkdir(parents=True,exist_ok=False)
try:pw=pwd.getpwnam('tlcn-lab')
except KeyError:
    subprocess.run(['useradd','--system','--no-create-home','--shell','/usr/sbin/nologin','tlcn-lab'],check=True);pw=pwd.getpwnam('tlcn-lab')
if pw.pw_shell!='/usr/sbin/nologin':raise SystemExit('Unexpected account configuration')
unit=Path('/etc/systemd/system/tlcn-demo.service')
content='[Unit]\nDescription=TLCN isolated demo service\nStartLimitIntervalSec=0\n[Service]\nType=oneshot\nExecStart=/bin/true\nRemainAfterExit=yes\nUser=tlcn-lab\nNoNewPrivileges=yes\nProtectSystem=strict\nProtectHome=yes\n'
if unit.exists() and unit.read_text()!=content:
    old=unit.read_text()
    if old!=content.replace('StartLimitIntervalSec=0\n',''):raise SystemExit('Refusing to overwrite unknown service')
    saved=out/'tlcn-demo.service.before';saved.write_text(old)
unit.write_text(content);subprocess.run(['systemctl','daemon-reload'],check=True);subprocess.run(['systemctl','reset-failed','tlcn-demo.service'])
for rep in range(1,a.repeats+1):
    for scenario in (('S4','S5') if a.scenario=='both' else (a.scenario,)):
        name=f'{a.campaign}_{scenario}_{rep:02d}';m=dict(attack_id=name,campaign=a.campaign,scenario=scenario,repeat=rep,target_host='ubuntu-server',source_ip=None,user='tlcn-lab',service='tlcn-demo.service',users=[],start_time_utc=now(),parameters={'attempts':3},attempts=[],review_status='pending_human_review',split='validation_pilot')
        for i in range(3):
            cmd=['runuser','-u','tlcn-lab','--','sudo','-S','-k','-p','','/usr/bin/id'] if scenario=='S4' else ['systemctl','restart','tlcn-demo.service']
            r=run(cmd,'TLCN_intentionally_invalid_password_2026\n' if scenario=='S4' else None);m['attempts'].append({'time_utc':now(),'code':r.returncode,'stdout':r.stdout,'stderr':r.stderr});time.sleep(.7)
        m['end_time_utc']=now();m['execution_pass']=all(x['code']!=0 and ('incorrect password' in x['stderr'] or 'not allowed' in x['stderr'] or 'not in' in x['stderr']) for x in m['attempts']) if scenario=='S4' else all(x['code']==0 for x in m['attempts'])
        path=out/(name+'.json');path.write_text(json.dumps(m,indent=2));os.chown(path,1000,1000);print(name,m['execution_pass'],flush=True)
subprocess.run(['systemctl','stop','tlcn-demo.service'],check=True);os.chown(out,1000,1000)
