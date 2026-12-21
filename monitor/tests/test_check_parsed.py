import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
import subprocess
import sys

path = Path(__file__).with_name('check_parsed.py')
spec = importlib.util.spec_from_file_location('check_parsed', path)
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
class ValidatorTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.event = {
            'event_id': 'a' * 64,
            'event_time': '2026-10-25T00:00:00Z',
            'receive_time': '2026-10-25T00:00:01Z',
            'host': 'test-host',
            'source_type': 'ssh',
            'facility': 'auth',
            'severity': 'info',
            'process': 'sshd',
            'pid': 123,
            'user': 'test-user',
            'src_ip': '192.0.2.1',
            'event_type': 'ssh_login',
            'outcome': 'failure',
            'message_template': 'Failed password',
            'raw_message': 'Synthetic test event',
        }

    def write(self, name, items):
        path = Path(self.temp.name) / name
        path.write_text('\n'.join(json.dumps(x) for x in items) + '\n', encoding='utf-8')
        return path

    def test_same_event_in_separate_files_is_not_a_cross_file_duplicate(self):
        a=self.write('a.jsonl',[self.event]); b=self.write('b.jsonl',[self.event])
        self.assertTrue(module.validate_file(a)[0]['pass'])
        self.assertTrue(module.validate_file(b)[0]['pass'])

    def test_duplicate_inside_file_fails(self):
        self.assertFalse(module.validate_file(self.write('dup.jsonl',[self.event,self.event]))[0]['pass'])

    def test_non_object_json_fails_without_crash(self):
        self.assertFalse(module.validate_file(self.write('array.jsonl',[[]]))[0]['pass'])

    def test_timezone_required(self):
        self.event['event_time']='2026-10-25T00:00:00'
        self.assertFalse(module.validate_file(self.write('time.jsonl',[self.event]))[0]['pass'])

    def test_missing_field_fails(self):
        del self.event['raw_message']
        self.assertFalse(module.validate_file(self.write('missing.jsonl',[self.event]))[0]['pass'])

    def test_cli_returns_nonzero_on_bad_data(self):
        bad=self.write('bad.jsonl',[self.event,self.event])
        result=subprocess.run([sys.executable,'-B',str(path),str(bad)],capture_output=True,text=True)
        self.assertEqual(result.returncode,1)
        self.assertEqual(json.loads(result.stdout)['result'],'FAIL')

if __name__=='__main__':
    unittest.main()
