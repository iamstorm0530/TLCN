import csv,json
from pathlib import Path
from events import read_jsonl
ROOT=Path(__file__).resolve().parent;s=json.loads((ROOT/'active/summary.json').read_text());base=ROOT/'results'/s['campaign'];ws={w['window_id']:w for w in read_jsonl(base/'windows.jsonl')};rows=read_jsonl(base/'labels.jsonl')
with (base/'review.csv').open('x',newline='') as f:
    writer=csv.DictWriter(f,fieldnames=['window_id','window_start_utc','window_end_utc','event_count','suggested_label','scenarios','reviewer','reviewed_label','reason']);writer.writeheader()
    for l in rows:
        w=ws[l['window_id']];writer.writerow(dict(window_id=l['window_id'],window_start_utc=w['window_start'],window_end_utc=w['window_end'],event_count=w['event_count'],suggested_label=l['label'],scenarios=';'.join(l['scenarios']),reviewer='',reviewed_label='',reason=''))
print('Created review.csv with',len(rows),'windows; reviewer fields remain blank')
