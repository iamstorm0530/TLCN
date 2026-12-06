"""Real maintenance and one mistyped sudo authentication as Normal control candidates."""
import json,os,subprocess,time
from datetime import datetime,timezone
from pathlib import Path
def now():return datetime.now(timezone.utc).isoformat().replace('+00:00','Z')
out=Path('/home/ubuntu/tlcn/scenarios/results/NORMAL_CONTROLS_20261025');out.mkdir(parents=True,exist_ok=False)
for i in range(3):
    r={'run_id':f'NORMAL_CONTROLS_20261025_{i+1}','intended_role':'normal_control_candidate','start_time_utc':now(),'host':'ubuntu-server','service':'tlcn-demo.service','review_status':'pending_human_review','actions':[]}
    p=subprocess.run(['systemctl','restart','tlcn-demo.service'],capture_output=True,text=True,timeout=10);r['actions'].append({'action':'planned_maintenance_restart','returncode':p.returncode})
    if i==0:
        p=subprocess.run(['runuser','-u','ubuntu','--','sudo','-S','-k','-p','','/usr/bin/true'],input='TLCN_intentionally_invalid_password_2026\n',capture_output=True,text=True,timeout=12);r['actions'].append({'action':'one_intentional_typo_by_authorized_user','returncode':p.returncode,'stderr':p.stderr})
    r['end_time_utc']=now();path=out/(r['run_id']+'.json');path.write_text(json.dumps(r,indent=2));os.chown(path,1000,1000);print(r['run_id'],flush=True)
    if i<2:time.sleep(65)
subprocess.run(['systemctl','stop','tlcn-demo.service'],check=True);os.chown(out,1000,1000)
