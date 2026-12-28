#!/usr/bin/env python3
"""从成功扫描单元建立可检索的 SQLite 目录，保留原始事件供复核。"""
import sqlite3
import json
import pathlib
import sys
root = pathlib.Path(sys.argv[1])
db = root/'index.sqlite'
con = sqlite3.connect(db)
con.executescript('DROP TABLE IF EXISTS events; CREATE TABLE events(kind TEXT,module TEXT,symbol TEXT,function TEXT,file TEXT,line INTEGER,payload TEXT); CREATE INDEX event_symbol ON events(symbol); CREATE INDEX event_function ON events(function);')
n = 0
for line in (root/'manifest.jsonl').open():
    r = json.loads(line)
    if r.get('scan_returncode') != 0:
        continue
    for event in open(r['index']):
        e = json.loads(event)
        con.execute(
            'INSERT INTO events VALUES(?,?,?,?,?,?,?)',
            (
                e['kind'],
                e.get('module'),
                e.get('symbol'),
                e.get('function'),
                e.get('file'),
                e.get('line'),
                event
            )
        )
        n += 1
con.commit()
con.close()
print('indexed events', n)
