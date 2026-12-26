"""Fixed, non-interactive Ocula installation operations. JSON and packages arrive on stdin."""
import fcntl
import hashlib
import http.client
import json
import os
from pathlib import Path
import platform
import pwd
import re
import shutil
import ssl
import subprocess
import sys
import tarfile
import tempfile
import time
from contextlib import ExitStack

BATCH = Path('/opt/ocula-passive')
LIVE = Path('/opt/ocula-ids')
UNITS = Path('/etc/systemd/system')
KEYS = ('sigma','crowdsec','crs','zap','suricata')
IMAGES = dict(sigma='runtime',crowdsec='runtime',crs='runtime',zap='jre',suricata='eve')
SENSOR = ('ocula-ids-send.service','ocula-ids.service')
TIMER = 'ocula-passive.timer'
WORKER = 'ocula-passive.service'
phase = 'prepare'


def step(value):
    global phase
    phase = value
    print(json.dumps(dict(step=value)),flush=True)


def require(test):
    if not test:
        raise ValueError(phase)


def run(*cmd, optional=False, timeout=35, cwd=None):
    p = subprocess.run(cmd,cwd=cwd,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,
                       stderr=subprocess.DEVNULL,timeout=timeout)
    if p.returncode and not optional:
        raise RuntimeError(phase)
    return p.stdout.decode(errors='replace').strip() if not p.returncode else ''


def interface_ipv4():
    try:
        raw = run('ip','-j','-4','address','show',optional=True,timeout=5)
        if not raw:
            # Older iproute2 releases have one-line output but no JSON support.
            data = run('ip','-o','-4','address','show',optional=True,timeout=5)
            addresses = {}
            for name,ip in re.findall(r'^\d+:\s+([\w.-]+)\s+inet\s+([\d.]+)/',data,re.M):
                addresses.setdefault(name,[]).append(ip)
            return {name:ips[0] for name,ips in addresses.items() if len(ips)==1}
        interfaces = json.loads(raw)
        return {i['ifname']:i['addr_info'][0]['local'] for i in interfaces if len(i.get('addr_info',[]))==1}
    except (OSError,subprocess.TimeoutExpired,ValueError):
        return {}


def active(unit):
    return run('systemctl','is-active',unit,optional=True)=='active'


def read(path):
    return json.loads(path.read_text()) if path.is_file() else {}


def trusted(path):
    for part in (path.resolve(), *path.resolve().parents):
        if part.exists():
            info = part.stat()
            require(info.st_uid==0 and info.st_mode & 0o022==0)


def package_for(key):
    return 'runtime' if key in ('sigma','crowdsec','crs') else key


def batch_settings():
    if (BATCH/'managed.json').is_file():
        return read(BATCH/'managed.json')
    file = BATCH/'src/worker.py'
    names = dict(re.findall(r"^(WEB|DB) = '([A-Za-z0-9_.-]+)'$",file.read_text(),re.M)) if file.exists() else {}
    return dict(web=names.get('WEB','ocula-web'),db=names.get('DB','ocula-postgres'),port=3200,
                enabled=[k for k in KEYS if (BATCH/'keys'/k).is_file()],packages={})


def number(s):
    return int(s) if str(s).isdigit() and int(s)<2**53 else None


def system_name():
    info = Path('/etc/os-release')
    if info.is_file():
        for line in info.read_text().splitlines():
            if line.startswith('PRETTY_NAME='):
                return line.split('=',1)[1].strip('"')[:128]
    return platform.system()+' '+platform.release()


def live_scope():
    cfg = read(LIVE/'relay/config.json')
    routes = cfg.get('Routes')
    if not routes:
        unit = UNITS/SENSOR[1]
        match = re.search(r'--af-packet=([\w.-]+)\s',unit.read_text()) if unit.is_file() else None
        if not match or not all(k in cfg for k in ('Address','Port','Host','Paths')):
            return {}
        routes = [dict(cfg,Iface=match.group(1))]
    scope = dict(routes=[{k:r[k] for k in ('Iface','Address','Port','Host','Paths','Dedicated') if k in r}
                         for r in routes])
    if cfg.get('Routes') or read(LIVE/'managed.json').get('multiPort'):
        scope['revision'] = hashlib.sha256(json.dumps(cfg,sort_keys=True).encode()).hexdigest()
    return scope


def inspect(c):
    step('inspect')
    mem = dict(re.findall(r'^(MemTotal|MemAvailable):\s+(\d+)',Path('/proc/meminfo').read_text(),re.M))
    docker = bool(shutil.which('docker') and run('docker','info','-f','{{.ServerVersion}}',optional=True))
    systemd = bool(shutil.which('systemctl') and Path('/run/systemd/system').is_dir())
    settings = batch_settings()
    state = read(BATCH/'status.json')
    catalog = c['catalog']
    timers = systemd and active(TIMER)
    live = systemd and all(active(u) for u in SENSOR)
    stats = {}
    if systemd:
        for u in (WORKER,SENSOR[1]):
            fields = run('systemctl','show',u,'-p','MemoryCurrent','-p','CPUUsageNSec',optional=True)
            stats[u] = dict((k,number(v)) for k,v in re.findall(r'^(\w+)=(\d+)$',fields,re.M))
    containers = run('docker','ps','--format','{{.Names}}').splitlines() if docker else []
    fresh = not (BATCH/'src/worker.py').exists()
    if fresh and 'ocula' in containers and 'ocula-web' not in containers:
        settings.update(web='ocula',db='ocula')
    if fresh and settings['web'] in containers:
        port = run('docker','port',settings['web'],'3200/tcp',optional=True)
        match = re.search(r'^(?:127[.]0[.]0[.]1|0[.]0[.]0[.]0):(\d+)$',port,re.M)
        if match:
            settings['port'] = int(match[1])
    result = []
    for key in KEYS+('live',):
        edge = key=='live'
        installed = ((LIVE/'relay/send').is_file() and (LIVE/'root/usr/bin/suricata').is_file()
                     if edge else (BATCH/'src/worker.py').is_file() and (BATCH/'keys'/key).is_file())
        row = state.get(key,{})
        pkg = catalog.get(package_for(key),{})
        meta = read(LIVE/'managed.json') if edge else settings['packages'].get(key,{})
        if installed and not edge and not meta and docker:
            image = run('docker','image','inspect','-f','{{.Id}}','ocula-local:'+IMAGES[key],optional=True)
            if image and image==pkg.get('image'):
                meta = pkg
        rules = meta.get('counts',{}).get(key)
        if rules is None and pkg.get('sha256') and meta.get('sha256')==pkg['sha256']:
            rules = pkg['counts'].get(key)
        if key in ('live','suricata') and installed:
            rulesfile = LIVE/'root/etc/suricata/et.rules' if edge else BATCH/'et/et.rules'
            if rulesfile.is_file():
                with rulesfile.open('rb') as f:
                    rules = sum(1 for l in f if l.startswith(b'alert '))
        resource = stats.get(SENSOR[1] if edge else WORKER,{})
        ok = installed and (live if edge else timers and key in settings['enabled'])
        logs = []
        if systemd and installed and c['action']=='logs' and key in c['keys']:
            unit = SENSOR[0] if edge else WORKER
            raw = run('journalctl','-u',unit,'--no-pager','-o','short-iso','-n','60',optional=True)
            for line in raw.splitlines():
                fields = re.findall(r'\b(?:packets|http|kernelDrops|hits|excluded|client|protocol|address|port|domain|path|invalid|sent|added|duplicates|queued|lost|failures)=\d+\b',line)
                flags = re.findall(r'\b(?:Starting|Started|Stopped|Failed|Finished|Succeeded|Deactivated|failed)\b',line)
                if (fields or flags) and re.match(r'^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d',line):
                    logs.append(line[:19]+' '+' '.join(fields or flags))
        result.append(dict(key=key,installed=installed,running=ok,version=meta.get('versions',{}).get(key),
                        rules=rules,at=number(row.get('at')),checked=number(row.get('checked')),
                        alerts=number(row.get('alerts')),memory=resource.get('MemoryCurrent'),
                        cpu=resource.get('CPUUsageNSec'),logs=logs[-10:]))
        if edge and installed:
            result[-1].update(live_scope())
    issues = [v for v in state.get('errors',[]) if re.fullmatch(r'[a-zA-Z.]{1,64}',v)]
    return dict(arch=platform.machine(),os=system_name(),cores=os.cpu_count() or 1,
                free=shutil.disk_usage('/opt').free,ram=int(mem.get('MemAvailable',0))*1024,
                docker=docker,systemd=systemd,web=settings['web'],db=settings['db'],port=settings['port'],
                ready=settings['web'] in containers and settings['db'] in containers,
                conflicts=[u for u in ('suricata.service','crowdsec.service') if systemd and active(u)],
                ifaces=os.listdir('/sys/class/net'),ipv4=interface_ipv4(),errors=issues,rows=result)


def unpack(archive, dest):
    # Only digest-pinned regular files; never restore owners, devices, links or absolute paths.
    with tarfile.open(str(archive),'r:gz') as tar:
        remaining = 4*1024**3
        for entry in tar:
            path = Path(entry.name)
            require(not path.is_absolute() and '..' not in path.parts and path.parts)
            if entry.isdir():
                continue
            remaining -= entry.size
            require(entry.isfile() and remaining>=0)
            out = dest/path
            out.parent.mkdir(parents=True,exist_ok=True)
            with out.open('xb') as target:
                shutil.copyfileobj(tar.extractfile(entry),target)
            out.chmod(0o755 if entry.mode & 0o111 else 0o644)
    for p in dest.rglob('*'):
        if p.is_dir():
            p.chmod(0o755)


class DownloadUnavailable(Exception):
    pass


def embedded(c, name, pkg):
    if not c.get('embedded') or name not in ('runtime','suricata','zap') or 'ticket' not in pkg:
        return None
    web = c['hub']['web']
    require(re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,100}',web))
    path = '/app/deploy/engines/packages/'+name+'.tgz'
    if run('docker','exec',web,'stat','-c','%s',path,optional=True)==str(pkg['size']):
        return ['docker','exec',web,'cat',path]
    return None


def receive(c, folder):
    step('transfer')
    for name in c['packages']:
        pkg = c['catalog'][name]
        require(pkg['arch']==platform.machine())
        file = folder/(name+'.tgz')
        with ExitStack() as stack:
            src = sys.stdin.buffer
            command = embedded(c,name,pkg) if c['mode']=='online' else None
            if command:
                step('embedded')
                proc = stack.enter_context(subprocess.Popen(command,stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE,stderr=subprocess.DEVNULL))
                src = proc.stdout
            elif c['mode']=='online':
                url = pkg['url']
                require(url.startswith('https://'))
                # Download without redirects so scoped headers can't cross hosts.
                from urllib.parse import urlsplit
                uri = urlsplit(url)
                ctx = ssl.create_default_context()
                if c.get('cert'):
                    ctx.load_verify_locations(cadata=c['cert'])
                client = http.client.HTTPSConnection(uri.hostname,uri.port or 443,timeout=90,context=ctx)
                stack.callback(client.close)
                headers = {'Authorization':'Bearer '+pkg['ticket']} if 'ticket' in pkg else {}
                try:
                    client.request('GET',uri.path,headers=headers)
                    src = client.getresponse()
                except ssl.SSLError:
                    raise
                except (OSError,http.client.HTTPException) as exc:
                    raise DownloadUnavailable() from exc
                if src.status!=200:
                    raise DownloadUnavailable()
            length = pkg['size']
            sha = hashlib.sha256()
            with file.open('xb') as f:
                while length:
                    part = src.read(min(1048576,length))
                    require(part)
                    f.write(part)
                    length -= len(part)
                    sha.update(part)
            if c['mode']=='online':
                require(not src.read(1))
            if command:
                require(proc.wait(timeout=15)==0)
            require(sha.hexdigest()==pkg['sha256'])
        step('digest')
        unpack(file,folder/name)
        file.unlink()


class Changes:
    def __init__(self,folder):
        self.folder = folder
        self.saved = []
        self.units = {}
        self.accounts = []

    def backup(self,p):
        require(not p.is_symlink())
        backup = self.folder/('old'+str(len(self.saved)))
        if p.exists():
            shutil.move(str(p),str(backup))
        self.saved.append((p,backup))

    def put(self,p,content,mode=0o600):
        p.parent.mkdir(parents=True,exist_ok=True)
        self.backup(p)
        p.write_text(content)
        p.chmod(mode)

    def move(self,p,src):
        p.parent.mkdir(parents=True,exist_ok=True)
        self.backup(p)
        src.rename(p)

    def record(self,units):
        for u in units:
            self.units[u] = (active(u),bool(run('systemctl','is-enabled',u,optional=True)))

    def undo(self):
        if not self.saved and not self.units and not self.accounts:
            return
        step('rollback')
        for unit in reversed(self.units):
            if active(unit):
                run('systemctl','stop',unit)
            if not self.units[unit][1] and any(p==UNITS/unit and not bak.exists() for p,bak in self.saved):
                run('systemctl','disable',unit)
        for p,bak in reversed(self.saved):
            if bak.exists():
                if p.is_dir():
                    shutil.rmtree(p)
                shutil.move(str(bak),str(p))
            elif p.is_file():
                p.unlink()
            elif p.is_dir():
                shutil.rmtree(p)
        if self.units:
            run('systemctl','daemon-reload')
            for u,(was_on,enabled) in self.units.items():
                if (UNITS/u).exists():
                    run('systemctl','enable' if enabled else 'disable',u)
                    if was_on:
                        run('systemctl','start',u)
        for account in reversed(self.accounts):
            run('userdel',account)
        step('restored')


def image_ids(archive, pinned):
    # Docker's classic image store names the config, containerd names its OCI manifest.
    # Only accept the two IDs linked by the same package, never a tag or docker load output.
    require(re.fullmatch('sha256:[a-f0-9]{64}',pinned))
    with tarfile.open(str(archive),'r:') as tar:
        def read_member(name):
            member = tar.getmember(name)
            require(member.isfile() and member.size<=4*1024**2)
            return tar.extractfile(member).read()
        entries = json.loads(read_member('manifest.json'))
        require(len(entries)==1 and not entries[0].get('RepoTags'))
        config = read_member(entries[0]['Config'])
        config_id = 'sha256:'+hashlib.sha256(config).hexdigest()
        ids = [config_id]
        if 'index.json' in tar.getnames():
            manifests = json.loads(read_member('index.json'))['manifests']
            require(len(manifests)==1)
            digest = manifests[0]['digest']
            require(re.fullmatch('sha256:[a-f0-9]{64}',digest))
            manifest = read_member('blobs/sha256/'+digest[7:])
            require('sha256:'+hashlib.sha256(manifest).hexdigest()==digest)
            require(json.loads(manifest)['config']['digest']==config_id)
            ids.append(digest)
        require(pinned in ids)
        return [pinned]+[v for v in ids if v!=pinned]


def load_image(archive, pinned):
    ids = image_ids(archive,pinned)
    def resolve():
        for image in ids:
            actual = run('docker','image','inspect','-f','{{.Id}}',image,optional=True)
            if actual in ids:
                return actual
    image = resolve()
    if not image:
        run('docker','load','-i',str(archive),timeout=400)
        image = resolve()
    require(image)
    return image


def batch(c, folder, tx, previous):
    action, keys = c['action'],c['keys']
    settings = batch_settings()
    src = BATCH/'src'
    fresh = not (src/'worker.py').exists()
    if action=='verify':
        step('verify')
        # Run the shipped self-test in memory, against the installation's existing adapters.
        for key in keys:
            run('python3','-I','-B','-c',"__file__='/opt/ocula-passive/src/worker.py'\n"+c['files']['worker.py'],
                '--check',key,settings['web'],settings['db'],timeout=300)
        return
    if fresh:
        require(not BATCH.exists() or not any(p.exists() for p in (src,BATCH/'managed.json')))
        require(not any((UNITS/u).exists() for u in (TIMER,WORKER)))
        settings.update(c['hub'])
    elif 'base' not in settings:
        settings['base'] = c['hub']['base']
    if not BATCH.exists():
        tx.backup(BATCH)
    BATCH.mkdir(mode=0o700,exist_ok=True)
    for d in ('inbox','processed','keys','src'):
        (BATCH/d).mkdir(mode=0o700,exist_ok=True)
    if fresh:
        src.chmod(0o755)
    with (BATCH/'run.lock').open('a') as lock:
        step('lock')
        fcntl.flock(lock,fcntl.LOCK_EX)
        tx.record([TIMER])
        # Managed jobs share one timer. Never stop a sibling engine to change a single source.
        enabled = set(settings['enabled'])
        if fresh or not (BATCH/'managed.json').exists() or action=='upgrade':
            for name,script in c['files'].items():
                if '/' not in name and name not in (TIMER,WORKER):
                    path = src/name
                    if not fresh and path.exists() and name!='worker.py' and action!='upgrade':
                        continue
                    tx.put(path,script,0o644)
            if fresh:
                for u in (TIMER,WORKER):
                    tx.put(UNITS/u,c['files'][u],0o644)
                run('systemctl','daemon-reload')
        step('configure')
        for name in c['packages']:
            pkg = c['catalog'][name]
            stage = folder/name
            pkg['image'] = load_image(stage/'image.tar',pkg['image'])
            if name=='suricata':
                tx.move(BATCH/'et/et.rules',stage/'et.rules')
            if name=='zap':
                tx.move(BATCH/'zap/usr/share/zaproxy',stage/'zaproxy')
        for k in keys:
            key = BATCH/'keys'/k
            if action=='install':
                require(not key.exists())
                tx.put(key,c['tokens'][k])
            if action=='remove':
                tx.backup(key)
                settings['packages'].pop(k,None)
            if action in ('stop','remove'):
                enabled.discard(k)
            elif action in ('start','install'):
                enabled.add(k)
            if c['packages']:
                meta = c['catalog'][package_for(k)]
                settings['packages'][k]={f:meta[f] for f in ('versions','image','counts','sha256')}
            if action=='rules' and k=='sigma':
                tx.put(src/'policies.yml',c['files']['policies.yml'],0o644)
        settings['enabled']=sorted(enabled)
        tx.put(BATCH/'managed.json',json.dumps(settings))
        if action in ('start','install','upgrade','rules'):
            step('verify')
            for k in keys:
                run('python3','-I','-B',str(src/'worker.py'),'--check',k,timeout=280)
        if enabled and (action in ('install','start') or tx.units[TIMER][0]):
            run('systemctl','enable','--now',TIMER)
            require(active(TIMER))
        elif not enabled:
            run('systemctl','disable','--now',TIMER)
        if action=='remove':
            for k,p in [('suricata',BATCH/'et/et.rules'),('zap',BATCH/'zap/usr/share/zaproxy')]:
                if k in keys and p.exists():
                    tx.backup(p)
            if not any((BATCH/'keys'/k).is_file() for k in KEYS):
                for u in (TIMER,WORKER):
                    tx.backup(UNITS/u)
                for p in (src,BATCH/'managed.json'):
                    tx.backup(p)
                run('systemctl','daemon-reload')


def sensor_dirs(root):
    # The installer's private umask also applies to intermediate directories.
    for d in ('dev','var','var/log','var/log/suricata','tmp','run'):
        path = root/d
        path.mkdir(exist_ok=True)
        path.chmod(0o755 if d in ('dev','var','var/log') else 0o700)
    shutil.chown(root/'var/log/suricata',user='ocula-ids')


def sensor_unit(text, iface, version):
    if version < 229:
        text = text.replace('AmbientCapabilities=CAP_NET_RAW','Capabilities=cap_net_raw+eip')
    if version < 233:
        text = text.replace('BindReadOnlyPaths=/opt/ocula-ids/root/run:/run\n','')
    if iface is None:
        return text.replace('--af-packet=eth0 --runmode single','--af-packet --runmode workers')
    return text.replace('--af-packet=eth0','--af-packet='+iface)


def wait_sensor(since):
    # systemd reports active while the rules are still loading. The relay logs
    # statistics even on an idle interface, once the whole local path works.
    deadline = time.monotonic()+180
    while time.monotonic()<deadline:
        require(all(active(u) for u in SENSOR))
        logs = run('journalctl','-u',SENSOR[0],'--since=@'+str(since),'--no-pager','-o','cat','-n','10')
        if re.search(r'\bpackets=\d+ kernel=\d+ kernelDrops=\d+',logs):
            return
        time.sleep(3)
    raise TimeoutError('sensor statistics')


def verify_sensor(root, relay):
    step('sensorFeed')
    run('runuser','-u','ocula-send','--','./send','--check',cwd=relay)
    step('sensorRules')
    run('chroot',str(root),'/usr/bin/suricata','-T','-c','/etc/suricata/suricata.yaml','-S','/etc/suricata/et.rules',timeout=210)


def sensor(c, folder, tx, previous):
    action = c['action']
    root = LIVE/'root'
    relay = LIVE/'relay'
    if action=='verify':
        verify_sensor(root,relay)
        return
    if action=='configure' or (action=='install' and c['sensor']['config'].get('Routes')):
        step('scopeCheck')
        routes = c['routes'] if action=='configure' else c['sensor']['config']['Routes']
        require(1 <= len(routes) <= 32 and 'suricata.service' not in previous['conflicts'])
        for r in routes:
            require(r['Iface'] in previous['ifaces'] and previous.get('ipv4',{}).get(r['Iface'],r['Address'])==r['Address'])
        if action=='configure':
            require(c.get('revision') and live_scope().get('revision')==c['revision'])
            cfg = read(relay/'config.json')
            config = dict(Server=cfg['Server'],Base=cfg.get('Base',''),Routes=routes)
            script = folder/'config.py'
            script.write_text(c['files']['live/config.py'])
            path = root/'etc/suricata/suricata.yaml'
            yaml = run(sys.executable,'-I','-B',str(script),'--update-routes',json.dumps(routes),str(path))
            version = int(run('systemctl','--version').split()[1])
    if action=='upgrade' and read(relay/'config.json').get('Routes'):
        require(c['catalog']['live'].get('multiPort'))
    tx.record(SENSOR)
    if action=='install':
        require(not LIVE.exists() and not any((UNITS/u).exists() for u in SENSOR))
    elif action=='remove':
        require(not LIVE.is_symlink())
    if action in ('stop','remove','upgrade','rules','configure'):
        for unit in reversed(SENSOR):
            run('systemctl','disable' if action in ('stop','remove') else 'stop',
                *(['--now'] if action in ('stop','remove') else []),unit)
        if action=='remove':
            for unit in SENSOR:
                tx.backup(UNITS/unit)
            tx.backup(LIVE)
            run('systemctl','daemon-reload')
        if action in ('stop','remove'):
            return
    if action=='configure':
        step('configure')
        tx.put(path,yaml+'\n',0o644)
        tx.put(relay/'config.json',json.dumps(config))
        shutil.chown(relay/'config.json',user='ocula-send')
        tx.put(UNITS/SENSOR[1],sensor_unit(c['files']['live/'+SENSOR[1]],None,version),0o644)
        run('systemctl','daemon-reload')
    if action in ('install','upgrade','rules'):
        step('configure')
        staged = folder/'live'
        pkg = c['catalog']['live']
        if action=='install':
            for user in ('ocula-ids','ocula-send'):
                try:
                    pwd.getpwnam(user)
                    raise ValueError('reserved account')
                except KeyError:
                    run('useradd','-r','-U','-M','-s','/sbin/nologin',user)
                    tx.accounts.append(user)
            tx.backup(LIVE)
            LIVE.mkdir(mode=0o755)
            LIVE.chmod(0o755)
            relay.mkdir(mode=0o755)
            relay.chmod(0o755)
            cfg = c['sensor']
            routes = cfg['config'].get('Routes')
            iface = None if routes else cfg['iface']
            ifaces = {r['Iface'] for r in routes} if routes else {iface}
            require(ifaces.issubset(previous['ifaces']) and not previous['conflicts'].count('suricata.service'))
            version = int(run('systemctl','--version').split()[1])
            for u in SENSOR:
                tx.put(UNITS/u,sensor_unit(c['files']['live/'+u],iface,version),0o644)
            tx.put(relay/'config.json',json.dumps(cfg['config']))
            tx.put(relay/'web.crt',c['cert'])
            tx.put(relay/'feed',c['tokens']['live'])
            for p in relay.iterdir():
                shutil.chown(p,user='ocula-send')
            run('systemctl','daemon-reload')
        if action!='rules':
            newroot = staged/'root'
            unpack(staged/'bin.tgz',newroot)
            for p in newroot.rglob('*'):
                if p.is_dir():
                    p.chmod(0o755)
            newroot.chmod(0o755)
            etc = newroot/'etc/suricata'
            if action=='install':
                script = staged/'config.py'
                script.write_text(c['files']['live/config.py'])
                args = ['--routes',json.dumps(routes)] if routes else [cfg['config']['Address'],str(cfg['config']['Port']),iface]
                yaml = run(sys.executable,'-I','-B',str(script),*args,str(staged/'base.yaml'))
                (etc/'suricata.yaml').write_text(yaml+'\n')
            else:
                script = staged/'config.py'
                script.write_text(c['files']['live/config.py'])
                yaml = run(sys.executable,'-I','-B',str(script),'--update-routes',
                           json.dumps(live_scope()['routes']),str(root/'etc/suricata/suricata.yaml'))
                (etc/'suricata.yaml').write_text(yaml+'\n')
            (etc/'suricata.yaml').chmod(0o644)
            sensor_dirs(newroot)
            for name,minor in [('null',3),('urandom',9),('random',8)]:
                run('mknod','-m','666',str(newroot/'dev'/name),'c','1',str(minor))
            shutil.chown(newroot/'run',user='ocula-send',group='ocula-ids')
            (newroot/'run').chmod(0o2750)
            tx.move(root,newroot)
            tx.move(relay/'send',staged/'send')
            (relay/'send').chmod(0o755)
        tx.move(root/'etc/suricata/et.rules',staged/'et.rules')
        meta = {k:pkg[k] for k in ('versions','counts','sha256')}
        meta['multiPort'] = (read(LIVE/'managed.json') if action=='rules' else pkg).get('multiPort',False)
        tx.put(LIVE/'managed.json',json.dumps(meta))
    verify_sensor(root,relay)
    if action in ('start','install') or tx.units[SENSOR[1]][0]:
        step('sensorStart')
        since = int(time.time())
        for unit in SENSOR:
            run('systemctl','enable','--now',unit)
        if action=='configure' or (action=='install' and pkg.get('relayBase')):
            step('sensorStats')
            wait_sensor(since)
        else:
            time.sleep(4)
            require(all(active(u) for u in SENSOR))


def main():
    os.umask(0o077)
    os.environ['PATH']='/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin'
    c = json.loads(sys.stdin.buffer.readline(512*1024))
    action,keys = c['action'],c['keys']
    require(os.getuid()==0 and set(keys)<=set(KEYS+('live',)))
    for p in (BATCH,BATCH/'src',BATCH/'keys',LIVE,LIVE/'relay',LIVE/'root',UNITS):
        trusted(p)
    if action=='inspect':
        try:
            with open('/run/ocula-engine-install.lock','rb') as guard:
                try:
                    fcntl.flock(guard,fcntl.LOCK_SH|fcntl.LOCK_NB)
                except BlockingIOError:
                    step('busy')
                    raise
                return inspect(c)
        except FileNotFoundError as exc:
            if exc.filename!='/run/ocula-engine-install.lock':
                raise
    previous = inspect(c)
    if action in ('inspect','adopt','logs'):
        return previous
    step('preflight')
    require(keys and previous['systemd'] and ('live' not in keys or keys==['live']))
    require(all(row['installed']==(action!='install') for row in previous['rows'] if row['key'] in keys))
    if 'live' not in keys:
        require(previous['docker'])
        if (BATCH/'src/worker.py').is_file():
            trusted(BATCH/'src/worker.py')
            require((UNITS/WORKER).is_file() and '/opt/ocula-passive' in (UNITS/WORKER).read_text())
    elif action!='install':
        require(all((UNITS/u).is_file() and '/opt/ocula-ids' in (UNITS/u).read_text() for u in SENSOR))
        trusted(LIVE/'relay/send')
    if action=='install' and 'live' not in keys:
        for v in ('web','db'):
            require(run('docker','inspect','--format','{{.State.Running}}',c['hub'][v])=='true')
    if c['packages']:
        require(previous['free']>sum(c['catalog'][n]['size'] for n in c['packages'])*7+512*1024**2)
    with open('/run/ocula-engine-install.lock','a') as guard:
        fcntl.flock(guard,fcntl.LOCK_EX|fcntl.LOCK_NB)
        folder = Path(tempfile.mkdtemp(prefix='.ocula-stage-',dir='/opt'))
        tx = Changes(folder)
        try:
            if c['packages']:
                receive(c,folder)
            if keys==['live']:
                sensor(c,folder,tx,previous)
            else:
                batch(c,folder,tx,previous)
            result = inspect(c)
        except DownloadUnavailable:
            # All downloads precede the first service, account or installation change.
            raise
        except BaseException:
            tx.undo()
            raise
        finally:
            if phase!='rollback':
                shutil.rmtree(folder)
        return result


if __name__=='__main__':
    try:
        print(json.dumps(dict(report=main())),flush=True)
    except DownloadUnavailable:
        print(json.dumps(dict(failed='download')),flush=True)
        sys.exit(1)
    except Exception as exc:
        print(json.dumps(dict(failed=phase,reason=type(exc).__name__)),flush=True)
        sys.exit(1)
