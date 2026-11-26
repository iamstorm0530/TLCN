"""Three bounded authentication probes against the authorized Ubuntu lab VM."""
import argparse
import json
import re
import subprocess
import time
from datetime import datetime, timezone
from pathlib import Path

p=argparse.ArgumentParser();p.add_argument('--run',required=True);a=p.parse_args()
if not re.fullmatch(r'[A-Za-z0-9_]{1,40}',a.run):raise SystemExit('Invalid run identifier')
username='tlcn_probe_'+a.run.lower()[-25:]
out=Path.home()/'tlcn/results'/a.run;out.mkdir(parents=True,exist_ok=False)
start=datetime.now(timezone.utc).isoformat();attempts=[]
for i in range(3):
    proc=subprocess.run(['ssh','-F','/dev/null','-o','BatchMode=yes','-o','ConnectTimeout=4','-o','ConnectionAttempts=1','-o','StrictHostKeyChecking=yes','-o','PubkeyAuthentication=no','-o','PasswordAuthentication=no','-o','KbdInteractiveAuthentication=no','-o','PreferredAuthentications=none',username+'@192.168.10.10','true'],capture_output=True,text=True,timeout=8)
    attempts.append({'attempt':i+1,'at':datetime.now(timezone.utc).isoformat(),'returncode':proc.returncode,'expected_denial':proc.returncode==255 and 'Permission denied' in proc.stderr,'stderr':proc.stderr.strip()})
    time.sleep(1)
result={'run_id':a.run,'scenario':'AUTH_PROBE','target':'192.168.10.10','username':username,'start_time_utc':start,'end_time_utc':datetime.now(timezone.utc).isoformat(),'attempts':attempts,'pass':all(x['expected_denial'] for x in attempts)}
(out/'probe.json').write_text(json.dumps(result,indent=2));print(json.dumps(result,indent=2))
raise SystemExit(0 if result['pass'] else 1)
