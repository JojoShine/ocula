"""Only the operator-owned, read-only Sigma policy file is compiled."""
import json
import sqlite3
import sys
from collections import defaultdict
from pathlib import Path

from sigma.backends.sqlite import sqliteBackend
from sigma.collection import SigmaCollection

db = sqlite3.connect(':memory:')
db.execute('CREATE TABLE logs (idx INTEGER, method TEXT, status INTEGER)')
rows = json.load(sys.stdin)
db.executemany('INSERT INTO logs VALUES (?,?,?)',
               ((i,r['method'],r['status']) for i,r in enumerate(rows)))
db.execute('PRAGMA query_only=ON')
rules = SigmaCollection.from_yaml(Path('/src/policies.yml').read_text())
queries = sqliteBackend().convert(rules)
assert len(queries) == len(rules.rules)
alerts = []
for rule, query in zip(rules.rules, queries):
    key = str(rule.id)
    groups = defaultdict(list)
    for index, _, _ in db.execute(query):
        r = rows[index]
        groups[r['host'],r['port'],r['method'],r['path']].append(r)
    for group in groups.values():
        if key == 'ffbcb82a-8319-44eb-a1fd-5111a5ac05f2' and len(group)<10:
            continue
        r = group[0]
        alerts.append(dict(rule_id=key, batchHits=len(group), timestamp=r['at'], event_id=r['id'], level='low',
                           **{k:r[k] for k in ('host','port','path','method','status')}))
print(json.dumps(alerts))
