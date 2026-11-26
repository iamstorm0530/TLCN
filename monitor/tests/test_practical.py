import copy
import sys
import unittest
from pathlib import Path
import numpy as np
from sklearn.preprocessing import StandardScaler
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'src'))
from practical_pipeline import baseline_of,fixed_features,label_windows
from windowing import create_windows

def event(second,user='ubuntu',host='ubuntu-server',event_id='x'):
    return {'event_id':event_id,'event_time':f'2026-10-25T00:{second//60:02d}:{second%60:02d}Z','host':host,'source_type':'ssh','event_type':'ssh_login','outcome':'success','src_ip':'192.168.10.30','user':user,'process':'sshd','message_template':'Accepted password'}

class PracticalTests(unittest.TestCase):
    def test_baseline_separates_hosts(self):
        b=baseline_of([event(0),event(1,'another','other-host')])
        self.assertEqual(b['ubuntu-server']['users'],['ubuntu'])
        self.assertEqual(b['other-host']['users'],['another'])
    def test_validation_never_updates_baseline(self):
        b=baseline_of([event(0)]);before=copy.deepcopy(b)
        windows=create_windows([event(0,'new_user'),event(60,'new_user')])
        features=fixed_features(windows,b)
        self.assertTrue(all(f['new_user_count']==1 for f in features))
        self.assertEqual(b,before)
    def test_boundary_and_overlap_labels(self):
        windows=create_windows([event(0,event_id='normal'),event(60,event_id='injected')])
        self.assertEqual([w['window_start'] for w in windows],[
            '2026-10-24T23:59:30Z',
            '2026-10-25T00:00:00Z',
            '2026-10-25T00:00:30Z',
            '2026-10-25T00:01:00Z',
        ])
        self.assertEqual([r['label'] for r in label_windows(windows,{'injected'})],[0,0,1,1])
    def test_normal_labels_zero(self):
        self.assertTrue(all(r['label']==0 for r in label_windows(create_windows([event(0)]),set())))
    def test_scaler_transform_does_not_fit_validation(self):
        x=np.array([[1.,0.],[3.,0.]]);s=StandardScaler().fit(x);before=s.mean_.copy()
        y=s.transform([[1000.,5.]])
        self.assertTrue(np.array_equal(s.mean_,before));self.assertEqual(y[0,1],5.)
    def test_mixed_hosts_rejected(self):
        with self.assertRaises(ValueError):fixed_features(create_windows([event(0),event(1,host='other')]),{})
if __name__=='__main__':unittest.main()
