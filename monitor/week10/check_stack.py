import base64,json,sqlite3,time,urllib.request,urllib.parse
from pathlib import Path
ROOT=Path(__file__).resolve().parent
password=(ROOT/'grafana/admin-password').read_text().strip()
token=base64.b64encode(('tlcnadmin:'+password).encode()).decode()
def grafana(path):
    r=urllib.request.Request('http://127.0.0.1:3000'+path,headers={'Authorization':'Basic '+token})
    with urllib.request.urlopen(r,timeout=15) as f:return json.load(f)
health=grafana('/api/health');dash=grafana('/api/dashboards/uid/linux-security-log-anomaly');ds=grafana('/api/datasources/uid/tlcn-loki/health')
query=urllib.parse.urlencode({'query':'{job="tlcn",kind="detection"}','limit':10,'start':str(time.time_ns()-3600*10**9),'end':str(time.time_ns())})
with urllib.request.urlopen('http://127.0.0.1:3100/loki/api/v1/query_range?'+query) as f:streams=json.load(f)
result={'grafana_health':health,'dashboard_uid':dash['dashboard']['uid'],'dashboard_panels':len(dash['dashboard']['panels']),'datasource_health':ds,'loki_query_status':streams['status'],'loki_returned_entries':sum(len(s['values']) for s in streams['data']['result'])}
if (ROOT/'live/status.json').exists():result['detector']=json.loads((ROOT/'live/status.json').read_text())
print(json.dumps(result,indent=2));(ROOT/'stack-check.json').write_text(json.dumps(result,indent=2))
