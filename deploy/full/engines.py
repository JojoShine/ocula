"""Bootstrap this fresh host using the same installer and self-tests as the console."""
import base64
import hashlib
import ipaddress
import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path('/opt/ocula-passive')
HERE = Path(__file__).resolve().parent
KEYS = ('sigma', 'crowdsec', 'crs', 'zap', 'suricata')
PACKAGES = ('runtime', 'zap', 'suricata')
SOURCES = ('worker.py', 'sample.py', 'policies.yml', 'visits.yaml', 'passive.yaml', 'evaluate.py',
           'offline.py', 'crowd.py', 'crs.py', 'ocula-passive.service', 'ocula-passive.timer')


def valid_host(name):
    if re.fullmatch(r'[0-9.]+', name):
        try:
            return str(ipaddress.IPv4Address(name)) == name
        except ValueError:
            return False
    return len(name) <= 253 and all(re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', part)
                                    for part in name.split('.'))


def fingerprint():
    data = Path('/etc/ssh/ssh_host_ed25519_key.pub').read_text().split()
    if data[0] != 'ssh-ed25519':
        raise ValueError('host key')
    raw = base64.b64decode(data[1], validate=True)
    return 'SHA256:' + base64.b64encode(hashlib.sha256(raw).digest()).decode().rstrip('=')


def register(host, pin, action, rows=None):
    cmd = ['docker', 'exec', '-i', 'ocula-web', 'node', '--require', 'tsx/cjs', '-',
           host, pin, action, json.dumps(rows)]
    return json.loads(subprocess.check_output(cmd, input=(HERE/'register.cjs').read_bytes()))


def install(host):
    pin = fingerprint()
    installed = (ROOT/'managed.json').is_file()
    if installed and not (HERE/'started').is_file():
        raise ValueError('existing engine')
    if installed and not all((ROOT/'keys'/key).is_file() for key in KEYS):
        raise ValueError('incomplete installation')
    src = HERE/'engines'
    catalog = json.loads((HERE/'engine-catalog.json').read_bytes())
    action = 'verify' if installed else 'install'
    request = dict(keys=KEYS, action=action, mode='relay', catalog=catalog,
                   hub=dict(web='ocula-web', db='ocula-postgres', port=3200, base=''),
                   packages=[] if installed else PACKAGES,
                   files={name: (src/name).read_text() for name in SOURCES})
    if not installed:
        (HERE/'started').touch(mode=0o600)
        request['tokens'] = register(host, pin, 'reserve')
    # Relay locally through a pipe. manage.py validates the catalog, safe extraction,
    # immutable image IDs, service ownership and authorization before committing.
    with subprocess.Popen(['python3', '-I', '-B', str(src/'manage.py')], stdin=subprocess.PIPE,
                          stdout=subprocess.PIPE) as task:
        try:
            with task.stdin as stream:
                stream.write(json.dumps(request).encode()+b'\n')
                stream.flush()
                for package in request['packages']:
                    subprocess.run(['docker', 'exec', 'ocula-web', 'cat',
                                    '/app/deploy/engines/packages/'+package+'.tgz'], stdout=stream,
                                   check=True, timeout=480)
        except BrokenPipeError:
            if task.wait() == 0:
                raise
        report = None
        for line in task.stdout:
            event = json.loads(line)
            if 'step' in event:
                print('引擎任务', event['step'], flush=True)
            if 'report' in event:
                report = event['report']
        if task.wait() or not report:
            raise RuntimeError('installation')
    rows = [r for r in report['rows'] if r['key'] in KEYS]
    register(host, pin, 'finish', rows)
    for row in rows:
        print(row['key'], row['version'], row['rules'], '条规则，自检通过')


if __name__ == '__main__':
    if len(sys.argv) != 3 or not valid_host(sys.argv[2]) or sys.version_info < (3, 8):
        sys.exit('需要 Python 3.8+ 和小写 DNS 名或 IPv4 地址')
    if sys.argv[1] == 'install':
        try:
            install(sys.argv[2])
        except (OSError, ValueError, RuntimeError, KeyError, subprocess.SubprocessError) as exc:
            sys.exit('引擎初始化失败 · '+type(exc).__name__)
    elif sys.argv[1] != 'check':
        sys.exit('未知操作')
