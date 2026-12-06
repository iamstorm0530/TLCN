"""Bounded SSH experiments for the three authorized lab VMs only."""
import argparse,getpass,json,time,socket
from datetime import datetime,timezone
from pathlib import Path
import paramiko
def now():return datetime.now(timezone.utc).isoformat().replace('+00:00','Z')
def auth(user,password):
    c=paramiko.SSHClient();c.load_system_host_keys();c.set_missing_host_key_policy(paramiko.RejectPolicy())
    try:
        c.connect('192.168.10.10',username=user,password=password,look_for_keys=False,allow_agent=False,timeout=5,auth_timeout=7,banner_timeout=7)
        _,out,err=c.exec_command('id -un',timeout=4);value=out.read().decode().strip()
        return {'accepted':True,'user_returned':value}
    except paramiko.AuthenticationException:return {'accepted':False,'reason':'authentication_denied'}
    finally:c.close()
def main():
    p=argparse.ArgumentParser();p.add_argument('--campaign',required=True);p.add_argument('--repeats',type=int,default=1);a=p.parse_args()
    if not 1<=a.repeats<=10 or not a.campaign.replace('_','').isalnum():raise SystemExit('Invalid campaign or repeat count')
    secret=getpass.getpass('Existing Ubuntu lab password (not saved): ')
    out=Path.home()/'tlcn/scenarios/results'/a.campaign;out.mkdir(parents=True,exist_ok=False)
    for rep in range(1,a.repeats+1):
        for scenario in ('S1','S2','S3'):
            run=f'{a.campaign}_{scenario}_{rep:02d}';users=['ubuntu'] if scenario!='S2' else [f'tlcn_enum_{rep}_{i}' for i in range(3)]
            record=dict(attack_id=run,campaign=a.campaign,scenario=scenario,repeat=rep,start_time_utc=now(),target_host='ubuntu-server',source_ip='192.168.10.30',users=users,parameters={'failed_attempts':3,'delay_seconds':0.7},attempts=[],review_status='pending_human_review',split='validation_pilot')
            for i in range(3):
                result=auth(users[i] if scenario=='S2' else 'ubuntu','TLCN_intentionally_invalid_password_2026')
                record['attempts'].append({'time_utc':now(),**result});time.sleep(.7)
                if result['accepted']:raise RuntimeError('Wrong password unexpectedly accepted; stopped')
            if scenario=='S3':record['attempts'].append({'time_utc':now(),**auth('ubuntu',secret)})
            record['end_time_utc']=now();record['execution_pass']=all(not x['accepted'] for x in record['attempts'][:3]) and (scenario!='S3' or record['attempts'][-1].get('user_returned')=='ubuntu')
            (out/(run+'.json')).write_text(json.dumps(record,indent=2));print(run,record['execution_pass'],flush=True)
    secret=None
if __name__=='__main__':main()
