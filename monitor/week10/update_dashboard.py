import json,shutil
from pathlib import Path
from datetime import datetime,timezone
ROOT=Path(__file__).resolve().parent;p=ROOT/'grafana/dashboards/tlcn.json';saved=p.with_name('tlcn.json.before-'+datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S'));shutil.copy2(p,saved)
d=json.loads(p.read_text());d['version']+=1
if not any(x['id']==5 for x in d['panels']):d['panels'].append({'id':5,'title':'Normalized source logs with raw message','type':'logs','gridPos':{'x':0,'y':20,'w':24,'h':10},'datasource':{'type':'loki','uid':'tlcn-loki'},'targets':[{'refId':'A','expr':'{job="tlcn",kind="event"} | json','queryType':'range'}],'options':{'showTime':True,'wrapLogMessage':True}})
p.write_text(json.dumps(d,indent=2));print('Dashboard updated to',len(d['panels']),'panels')
