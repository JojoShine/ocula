import shutil
import json
import re
import sqlite3
import subprocess
import sys
from pathlib import Path

import yaml


def run(*args):
    subprocess.run(args, check=True, stdout=sys.stderr)


root = Path('/tmp')
hub = Path('/usr/share/crowdsec/hub')
config = yaml.safe_load(Path('/etc/crowdsec/config.yaml').read_text())
config['common'].update(log_media='stdout', daemonize=False)
config['config_paths'].update(config_dir='/tmp/', data_dir='/tmp/', hub_dir=str(hub),
                              index_path=str(hub / '.index.json'))
config['db_config']['db_path'] = '/tmp/events.db'
config['prometheus']['enabled'] = False
config['api']['server'].pop('online_client', None)
config['api']['server']['profiles_path'] = '/tmp/profiles.yaml'
config['api']['client']['credentials_path'] = '/tmp/client.yaml'
Path('profiles.yaml').write_text('name: observe\nfilters: ["true"]\ndecisions: []\n')
Path('config.yaml').write_text(yaml.safe_dump(config))
Path('patterns').symlink_to('/etc/crowdsec/patterns')
for path in ('parsers/s01-parse', 'parsers/s02-enrich', 'scenarios', 'postoverflows'):
    Path(path).mkdir(parents=True)
shutil.copy('/src/visits.yaml', 'parsers/s01-parse/visits.yaml')
date = 'parsers/s02-enrich/crowdsecurity/dateparse-enrich.yaml'
shutil.copy(hub / date, 'parsers/s02-enrich/date.yaml')
for name in ('http-probing.yaml', 'http-generic-bf.yaml'):
    Path('scenarios', name).symlink_to(hub / 'scenarios/crowdsecurity' / name)
rows = json.load(sys.stdin)
with open('records.log', 'w') as output:
    for r in rows:
        r['status'] = str(r['status'])
        r['static'] = str(bool(re.search(r'\.(?:ico|css|js|png|gif|jpg|woff2?)$', r['path'], re.I))).lower()
        print(json.dumps(r), file=output)
run('cscli', '-c', 'config.yaml', 'machines', 'add', 'batch', '--auto', '-f', '/tmp/client.yaml')
run('crowdsec', '-c', 'config.yaml', '-no-capi', '-dsn', 'file:///tmp/records.log', '-type', 'ocula')
db = sqlite3.connect('events.db')
alerts = []
for scenario, started, ip in db.execute('select scenario,started_at,source_ip from alerts'):
    source = next((r for r in rows if r['ip'] == ip), None)
    if not source:
        raise ValueError('CrowdSec returned an unknown source')
    meta = [{'key':'target_fqdn','value':source['host']}]
    # Scenarios aggregate multiple URLs. Do not attribute an incident to one arbitrary endpoint.
    alerts.append(dict(scenario=scenario, start_at=source['at'],
                       id=source['id'], batchPaths=len({r['path'] for r in rows if r['ip'] == ip}),
                       events=[dict(meta=meta)]))
print(json.dumps(alerts))
