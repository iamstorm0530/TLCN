import copy,json,unittest,tempfile,sqlite3
from unittest.mock import patch
from pathlib import Path
import numpy as np
from events import normalize,dedup,windows,labels
from models import ranks,threshold,metrics,baseline_of,feature,fit,service_start_burst_10s

def record(message='Invalid user absent from 192.168.10.30 port 5000',program='sshd',stamp='2026-10-25T10:00:30.100000Z'):
    return {'event_time':stamp,'received_at':'2026-10-25T10:00:31Z','host':'ubuntu-server','program':program,'facility':'auth','severity':'info','message':message,'raw_message':f'<38>1 {stamp} ubuntu-server {program} 123 - - {message}'}
class Tests(unittest.TestCase):
    def test_duplicate_record_does_not_depend_on_position(self):
        r=record();events,n=dedup([r,copy.deepcopy(r)]);self.assertEqual((len(events),n),(1,1))
    def test_receipt_time_not_identity(self):
        a=record();b=copy.deepcopy(a);b['received_at']='2026-10-25T11:00:00Z';self.assertEqual(normalize(a)['event_id'],normalize(b)['event_id'])
    def test_distinct_source_time_not_deduped(self):
        a=record();b=record(stamp='2026-10-25T10:00:30.200000Z');self.assertNotEqual(normalize(a)['event_id'],normalize(b)['event_id'])
    def test_publickey_success(self):
        e=normalize(record('Accepted publickey for ubuntu from 192.168.10.30 port 5000 ssh2'));self.assertEqual((e['user'],e['outcome']),('ubuntu','success'))
    def test_sudo_denied_overrides_command_field(self):
        e=normalize(record('tlcn-lab : user NOT in sudoers ; COMMAND=/usr/bin/id','sudo'));self.assertEqual((e['event_type'],e['outcome']),('sudo','failure'))
    def test_session_not_new_sudo_command(self):
        e=normalize(record('pam_unix(sudo:session): session closed for user root','sudo'));self.assertEqual(e['event_type'],'other')
    def test_service_restart(self):
        e=normalize(record('Started tlcn-demo.service - TLCN isolated demo service.','systemd'));w=windows([e])[0];self.assertEqual(feature(w,{})['restart_count'],1)
    def test_service_start_burst_counts_same_unit_and_half_open_span(self):
        entries=[('2026-10-25T10:00:00Z','demo.service'),
                 ('2026-10-25T10:00:09Z','demo.service'),
                 ('2026-10-25T10:00:10Z','demo.service'),
                 ('2026-10-25T10:00:10Z','other.service')]
        sample={'events':[{'event_time':time,'service':service,
                           'message':'Starting '+service} for time,service in entries]}
        self.assertEqual(service_start_burst_10s(sample),2)
    def test_two_overlapping_memberships_and_host_isolation(self):
        a=normalize(record());b=copy.deepcopy(a);b['host']='other';ws=windows([a,b]);self.assertEqual(len(ws),4);self.assertTrue(all(len({e['host'] for e in w['events']})==1 for w in ws))
    def test_half_open_boundary(self):
        a=normalize(record(stamp='2026-10-25T10:01:00Z'));ws=windows([a]);self.assertEqual({w['window_start'] for w in ws},{'2026-10-25T10:00:30Z','2026-10-25T10:01:00Z'})
    def test_label_time_and_entity_required(self):
        m=dict(attack_id='A',scenario='S2',target_host='ubuntu-server',start_time_utc='2026-10-25T10:00:30Z',end_time_utc='2026-10-25T10:00:40Z',source_ip='192.168.10.30',users=['absent'])
        ws=windows([normalize(record())]);self.assertTrue(all(l['label']==1 for l in labels(ws,[m])))
        m['source_ip']='192.168.10.99';self.assertTrue(all(l['review_needed'] for l in labels(ws,[m])))
    def test_fixed_host_baseline(self):
        a=normalize(record('Accepted password for ubuntu from 192.168.10.30'));b=baseline_of([a]);before=json.dumps(b,sort_keys=True)
        other=normalize(record());other['host']='newhost';f=feature(windows([other])[0],b);self.assertEqual(f['new_ip_count'],1);self.assertEqual(json.dumps(b,sort_keys=True),before)
    def test_rank_scale_and_strict_threshold(self):
        self.assertTrue(np.array_equal(ranks([1,2,3],[0,2,4]),[0,2/3,1]));t,m=threshold([0,0,1,1],np.array([1.,2.,3.,4.]));self.assertEqual(t,2);self.assertEqual(m['fpr'],0);self.assertEqual(m['f1'],1)
    def test_train_validation_shared_events_rejected(self):
        ws=windows([normalize(record())])
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaisesRegex(ValueError,'Leaking'):fit(ws,ws,[0,1],Path(d)/'result')
    def test_live_partial_record_and_invalid_json_preserved(self):
        import live
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);source=root/'collector.jsonl';one=json.dumps(record()).encode()+b'\n';source.write_bytes(one+b'not valid json\n'+b'{"partial":')
            db=sqlite3.connect(':memory:');db.executescript('create table events(id text primary key,time real,host text,received text,json text);create table state(key text primary key,value text);create table scored(id text primary key,window_end text,json text,pushed integer);create table rejected(id integer primary key,inode text,offset integer,raw_base64 text,error text);')
            st=source.stat();db.execute('insert into state values(?,?)',('position',json.dumps({'inode':f'{st.st_dev}:{st.st_ino}','offset':0})))
            with patch.object(live,'STATE',root),patch.object(live,'push'):
                s=live.tick(db,source,{})
            self.assertEqual(s['events_total'],1);self.assertEqual(db.execute('select count(*) from rejected').fetchone()[0],1);self.assertLess(s['position']['offset'],source.stat().st_size)
    def test_live_rotation_drains_previous_inode(self):
        import live
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);source=root/'collector.jsonl';source.write_text(json.dumps(record())+'\n');st=source.stat();position={'inode':f'{st.st_dev}:{st.st_ino}','offset':0};source.rename(root/'collector.jsonl.1');source.write_text(json.dumps(record(stamp='2026-10-25T10:00:31Z'))+'\n')
            db=sqlite3.connect(':memory:');db.executescript('create table events(id text primary key,time real,host text,received text,json text);create table state(key text primary key,value text);create table scored(id text primary key,window_end text,json text,pushed integer);create table rejected(id integer primary key,inode text,offset integer,raw_base64 text,error text);');db.execute('insert into state values(?,?)',('position',json.dumps(position)))
            with patch.object(live,'STATE',root),patch.object(live,'push'):
                live.tick(db,source,{});s=live.tick(db,source,{})
            self.assertEqual(s['events_total'],2)
    def test_live_rotation_rejects_truncated_tail_and_advances(self):
        import live
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);source=root/'collector.jsonl'
            source.write_bytes(json.dumps(record()).encode()+b'\n'+b'{"truncated":')
            old=source.stat();old_inode=f'{old.st_dev}:{old.st_ino}'
            source.rename(root/'collector.jsonl.1')
            source.write_bytes(json.dumps(record(stamp='2026-10-25T10:00:31Z')).encode()+b'\n')
            current=source.stat();current_inode=f'{current.st_dev}:{current.st_ino}'
            db=sqlite3.connect(':memory:')
            db.executescript('create table events(id text primary key,time real,host text,received text,json text);create table state(key text primary key,value text);create table scored(id text primary key,window_end text,json text,pushed integer);create table rejected(id integer primary key,inode text,offset integer,raw_base64 text,error text);')
            db.execute('insert into state values(?,?)',('position',json.dumps({'inode':old_inode,'offset':0})))
            with patch.object(live,'STATE',root),patch.object(live,'push'):
                first=live.tick(db,source,{})
                second=live.tick(db,source,{})
            self.assertEqual(first['position']['inode'],current_inode)
            self.assertEqual(second['events_total'],2)
            self.assertEqual(db.execute('select count(*) from rejected').fetchone()[0],1)
if __name__=='__main__':unittest.main(verbosity=2)
