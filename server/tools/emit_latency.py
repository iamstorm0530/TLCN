import argparse
import json
import re
import socket
import subprocess
import time
from datetime import datetime, timezone
from pathlib import Path

p=argparse.ArgumentParser();p.add_argument('--run',required=True);p.add_argument('--count',type=int,default=10);a=p.parse_args()
if not re.fullmatch(r'[A-Za-z0-9_]{1,70}',a.run) or not 1<=a.count<=30:raise SystemExit('Use a short unique run and 1..30 markers')
out=Path.home()/'tlcn/results'/a.run;out.mkdir(parents=True,exist_ok=False)
records=[]
for i in range(1,a.count+1):
    stamp=datetime.now(timezone.utc).isoformat()
    message=f'TLCN_LATENCY RUN={a.run} SEQ={i:03d} SENT_AT={stamp}'
    subprocess.run(['logger','-p','auth.info','-t','tlcn-latency',message],check=True)
    records.append({'sequence':i,'sent_at':stamp,'message':message});time.sleep(0.15)
result={'run_id':a.run,'host':socket.gethostname(),'count':len(records),'records':records}
(out/'sent.json').write_text(json.dumps(result,indent=2))
print(json.dumps(result,indent=2))
