import argparse,json
from pathlib import Path
from events import read_jsonl
ROOT=Path(__file__).resolve().parent;p=argparse.ArgumentParser();p.add_argument('--id',required=True);a=p.parse_args();s=json.loads((ROOT/'active/summary.json').read_text());base=ROOT/'results'/s['campaign'];w=next(w for w in read_jsonl(base/'windows.jsonl') if w['window_id']==a.id)
print(json.dumps(w,indent=2,ensure_ascii=False))
