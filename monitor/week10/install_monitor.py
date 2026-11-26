"""Install the lab observation stack with explicit backups and unprivileged services."""
import json,os,pwd,grp,secrets,shutil,subprocess
from pathlib import Path
from datetime import datetime,timezone
if os.geteuid()!=0:raise SystemExit('sudo required')
ROOT=Path('/home/monitor/tlcn/week10');stamp=datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S');backup=Path('/var/backups/tlcn-week10')/stamp;backup.mkdir(parents=True)
account=pwd.getpwnam('monitor')
def put(path,text):
    p=Path(path);p.parent.mkdir(parents=True,exist_ok=True)
    if p.exists():
        saved=backup/str(p).lstrip('/');saved.parent.mkdir(parents=True,exist_ok=True);shutil.copy2(p,saved)
    p.write_text(text);p.chmod(0o644)
config=Path('/etc/rsyslog.d/10-tlcn-receiver.conf');original=config.read_text()
needle='file="/var/log/tlcn/collector.jsonl" template="TLCNReceiptJSON"'
if needle not in original:raise SystemExit('Unexpected collector configuration')
put(config,original.replace(needle,needle+' fileGroup="adm" fileCreateMode="0640"'))
check=subprocess.run(['rsyslogd','-N1'],capture_output=True,text=True)
if check.returncode:
    config.write_text(original);raise SystemExit(check.stderr)
directory=Path('/var/log/tlcn');os.chown(directory,pwd.getpwnam('syslog').pw_uid,grp.getgrnam('adm').gr_gid);directory.chmod(0o750)
collector=directory/'collector.jsonl';os.chown(collector,pwd.getpwnam('syslog').pw_uid,grp.getgrnam('adm').gr_gid);collector.chmod(0o640)
subprocess.run(['systemctl','restart','rsyslog'],check=True)
for name in ['loki','grafana']:
    d=ROOT/name;d.mkdir(exist_ok=True);os.chown(d,account.pw_uid,account.pw_gid)
    for child in ['data','logs','plugins','provisioning','provisioning/datasources','provisioning/dashboards','dashboards']:
        p=d/child;p.mkdir(parents=True,exist_ok=True);os.chown(p,account.pw_uid,account.pw_gid)
loki=f'''auth_enabled: false
server:
  http_listen_address: 127.0.0.1
  http_listen_port: 3100
  grpc_listen_address: 127.0.0.1
common:
  instance_addr: 127.0.0.1
  path_prefix: {ROOT}/loki/data
  storage:
    filesystem:
      chunks_directory: {ROOT}/loki/data/chunks
      rules_directory: {ROOT}/loki/data/rules
  replication_factor: 1
  ring:
    kvstore:
      store: inmemory
schema_config:
  configs:
    - from: 2026-01-01
      store: tsdb
      object_store: filesystem
      schema: v13
      index:
        prefix: tlcn_index_
        period: 24h
limits_config:
  reject_old_samples: true
  reject_old_samples_max_age: 168h
analytics:
  reporting_enabled: false
'''
put(ROOT/'loki/loki.yaml',loki)
password=secrets.token_urlsafe(28);credentials=ROOT/'grafana/admin-password';credentials.write_text(password);os.chown(credentials,account.pw_uid,account.pw_gid);credentials.chmod(0o600)
grafana=f'''[paths]
data = {ROOT}/grafana/data
logs = {ROOT}/grafana/logs
plugins = {ROOT}/grafana/plugins
provisioning = {ROOT}/grafana/provisioning
[server]
http_addr = 127.0.0.1
http_port = 3000
domain = localhost
[security]
admin_user = tlcnadmin
admin_password = $__file{{{credentials}}}
secret_key = {secrets.token_urlsafe(40)}
[users]
allow_sign_up = false
[auth.anonymous]
enabled = false
org_role = Viewer
[analytics]
reporting_enabled = false
check_for_updates = false
[log]
mode = console
level = info
'''
put(ROOT/'grafana/grafana.ini',grafana);(ROOT/'grafana/grafana.ini').chmod(0o640);os.chown(ROOT/'grafana/grafana.ini',account.pw_uid,account.pw_gid)
put(ROOT/'grafana/provisioning/datasources/loki.yaml','apiVersion: 1\ndatasources:\n  - name: TLCN Loki\n    uid: tlcn-loki\n    type: loki\n    access: proxy\n    url: http://127.0.0.1:3100\n    isDefault: true\n    editable: false\n')
put(ROOT/'grafana/provisioning/dashboards/tlcn.yaml',f'apiVersion: 1\nproviders:\n  - name: TLCN\n    orgId: 1\n    folder: TLCN Lab\n    type: file\n    disableDeletion: true\n    updateIntervalSeconds: 10\n    options:\n      path: {ROOT}/grafana/dashboards\n')
panels=[]
for i,(title,expr,kind) in enumerate([
 ('Detection results and votes','{job="tlcn",kind="detection"} | json','logs'),
 ('Hard voting alerts','{job="tlcn",kind="detection"} | json | hard_voting = 1','logs'),
 ('Soft voting alerts','{job="tlcn",kind="detection"} | json | soft_voting = 1','logs'),
 ('Processing latency seconds','{job="tlcn",kind="detection"} | json | unwrap processing_latency_seconds','timeseries')]):
    if kind=='timeseries':expr='quantile_over_time(0.95, '+expr+' [5m])'
    panels.append({'id':i+1,'title':title,'type':kind,'gridPos':{'x':0 if i%2==0 else 12,'y':(i//2)*10,'w':12,'h':10},'datasource':{'type':'loki','uid':'tlcn-loki'},'targets':[{'refId':'A','expr':expr,'queryType':'range'}],'options':{'showTime':True,'wrapLogMessage':True}})
dashboard={'uid':'tlcn-week10','title':'TLCN Security Lab Week 10','schemaVersion':39,'version':1,'editable':False,'refresh':'10s','time':{'from':'now-1h','to':'now'},'tags':['TLCN','pilot'],'panels':panels,'annotations':{'list':[]}}
put(ROOT/'grafana/dashboards/tlcn.json',json.dumps(dashboard,indent=2))
def service(name,execstart,work,write,after='network-online.target'):
    text=f'''[Unit]
Description=TLCN {name}
After={after}
[Service]
User=monitor
Group=monitor
SupplementaryGroups=adm
WorkingDirectory={work}
ExecStart={execstart}
Restart=on-failure
RestartSec=5
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=read-only
PrivateTmp=true
ReadWritePaths={write}
UMask=0027
[Install]
WantedBy=multi-user.target
'''
    put('/etc/systemd/system/tlcn-'+name+'.service',text)
service('loki',f'{ROOT}/vendor/loki-linux-amd64 -config.file={ROOT}/loki/loki.yaml',ROOT,f'{ROOT}/loki')
service('grafana',f'{ROOT}/vendor/grafana-13.2.4/bin/grafana server --homepath={ROOT}/vendor/grafana-13.2.4 --config={ROOT}/grafana/grafana.ini',ROOT/'vendor/grafana-13.2.4',ROOT/'grafana','network-online.target tlcn-loki.service')
service('detector',f'/home/monitor/tlcn/.venv/bin/python {ROOT}/live.py',ROOT,f'{ROOT}/live','rsyslog.service tlcn-loki.service')
(ROOT/'live').mkdir(exist_ok=True);os.chown(ROOT/'live',account.pw_uid,account.pw_gid)
subprocess.run(['systemctl','daemon-reload'],check=True)
subprocess.run(['systemctl','enable','--now','tlcn-loki','tlcn-grafana'],check=True)
(ROOT/'install-evidence.json').write_text(json.dumps({'backup':str(backup),'installed_at':stamp,'grafana_url':'http://127.0.0.1:3000/d/tlcn-week10','grafana_access':'Authenticated SSH tunnel only; anonymous disabled','loki_listen':'127.0.0.1:3100','detector_activation':'after_pilot_fit'},indent=2));os.chown(ROOT/'install-evidence.json',account.pw_uid,account.pw_gid)
print('Installed stack; backups:',backup,flush=True)
