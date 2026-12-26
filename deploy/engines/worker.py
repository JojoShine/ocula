"""Host-side timer. Workers receive data via stdin, never a DB or API credential."""
import fcntl
import hashlib
import http.client
import ipaddress
import json
import os
import re
import subprocess
import sys
import time
import uuid
from pathlib import Path
from urllib.parse import urlencode, urlsplit

ROOT = Path(__file__).resolve().parent.parent
WEB = 'ocula-web'
DB = 'ocula-postgres'
SPOOL = '/dev/shm/ocula-passive'
MODES = ('sigma','crowdsec','zap','crs','suricata')
SETTINGS = ROOT/'managed.json'
config = json.loads(SETTINGS.read_text()) if SETTINGS.exists() else {}
WEB = config.get('web',WEB)
DB = config.get('db',DB)
enabled = set(config.get('enabled',MODES))


def execute(command, data=b'', timeout=20):
    return subprocess.run(command, input=data, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                          timeout=timeout, check=True).stdout


def detect(provider, data):
    name = 'ocula-passive-' + uuid.uuid4().hex
    command = ['docker','run','--rm','-i','--name',name,'--hostname','localhost','--network','none',
               '--user','10001:10001','--cap-drop','ALL','--security-opt','no-new-privileges',
               '--cpus=1','--memory=1536m','--memory-swap=1536m','--pids-limit=180','--log-driver=none',
               '--read-only','--tmpfs','/tmp:rw,exec,size=512m,mode=1777','-e','HOME=/tmp','-w','/tmp',
               '-v',str(ROOT/'src')+':/src:ro']
    image = 'runtime'
    args = ['python3','/src/offline.py',provider]
    if provider=='suricata':
        image = 'eve'
        command += ['-v',str(ROOT/'et/et.rules')+':/et.rules:ro']
    if provider=='zap':
        image = 'jre'
        command += ['-v',str(ROOT/'zap/usr/share/zaproxy')+':/zap:ro']
    if provider=='crowdsec':
        args = ['python3','/src/crowd.py']
    if provider=='sigma':
        args = ['/venv/bin/python','/src/evaluate.py']
    try:
        ref = config.get('packages',{}).get(provider,{}).get('image') or 'ocula-local:'+image
        raw = execute(command+[ref]+args,data,210)
    except subprocess.TimeoutExpired:
        subprocess.run(['docker','rm','-f',name], stdout=subprocess.DEVNULL, check=False)
        raise
    if len(raw)>16*1024*1024:
        raise ValueError('oversize')
    results = json.loads(raw)
    if not isinstance(results,list):
        raise ValueError('invalid result')
    return results


def push(key, rows, check=False):
    if not rows and not check:
        return 0
    token = (ROOT/'keys'/key).read_text().strip()
    if not re.fullmatch(r'ocula_feed_[a-f0-9]{64}',token):
        raise ValueError('invalid feed key')
    added = 0
    for i in range(0,max(1,len(rows)),100):
        client = http.client.HTTPConnection('127.0.0.1',config.get('port',3200),timeout=12)
        try:
            url = config.get('base','')+'/api/v1/external-alerts?provider='+key
            client.request('POST',url+('&check=1' if check else ''),json.dumps(rows[i:i+100]),
                           {'Authorization':'Bearer '+token,'Content-Type':'application/json'})
            res = client.getresponse()
            if res.status!=200:
                raise RuntimeError('Feed not accepted')
            result = json.loads(res.read(4096))
            if check:
                if result.get('authorized') is not True:
                    raise RuntimeError('Endpoint mismatch')
            else:
                added += result['added']
        finally:
            client.close()
    return added


def visits(stop):
    sql = '''BEGIN READ ONLY;
SET LOCAL statement_timeout='4s';
SET LOCAL TIME ZONE 'UTC';
SELECT json_build_object('id',v.id,'at',to_char(v."occurredAt",'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'),
'ip',v.ip,'method',e.method,'host',a.host,'port',e."observedPort",
'path',e."normalizedPath",'status',v."httpStatus")
FROM "ApiVisit" v JOIN "ApiEndpoint" e ON v."endpointId"=e.id JOIN "Asset" a ON e."assetId"=a.id
WHERE NOT a."inventoryExcluded" AND a.status<>'ignored' AND v."httpStatus" IS NOT NULL
AND v."occurredAt">=to_timestamp(%d) AND v."occurredAt"<to_timestamp(%d)
ORDER BY v."occurredAt",v.id LIMIT 5001;
COMMIT;''' % (stop-300,stop)
    cmd = (['-u','postgres',DB,'psql','-h','/run/postgresql','-XqAt','-v','ON_ERROR_STOP=1','-d','ocula']
           if WEB==DB else [DB,'sh','-ec','psql -XqAt -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$POSTGRES_DB"'])
    raw = execute(['docker','exec','-i']+cmd,sql.encode())
    rows = [json.loads(line) for line in raw.splitlines()]
    sources = {}
    for r in rows:
        ip = r.pop('ip')
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            continue
        if not addr.is_unspecified and not addr.is_loopback:
            r['ip'] = sources.setdefault((r["host"],addr),str(ipaddress.ip_address(0xc6120001+len(sources))))
    return rows


def archive(rows):
    entries = []
    for r in rows:
        def part(side):
            h = dict(r[side+'Headers'])
            h.pop('content-length',None)
            body = r.get(side)
            mime = h.get('content-type','').split(';')[0].strip().lower()
            text = '' if body is None else (urlencode(body) if mime=='application/x-www-form-urlencoded'
                                             else json.dumps(body,ensure_ascii=False))
            return h, text, dict(mimeType=mime,text=text)

        def common(h,text):
            return dict(httpVersion='HTTP/1.1',cookies=[],headersSize=-1,bodySize=len(text.encode()),
                        headers=[dict(name=k,value=v) for k,v in h.items()])

        h,text,post = part('request')
        h['host'] = r['host']
        query = r.get('query',{})
        url = 'http://'+r['host']+r['path']+('?' + urlencode(query) if query else '')
        req = dict(common(h,text),method=r['method'],url=url,
                   queryString=[dict(name=k,value=str(v)) for k,v in query.items()])
        if text:
            req['postData'] = post
        h,text,content = part('response')
        res = dict(common(h,text),status=r['status'],statusText='',redirectURL='',
                   content=dict(content,size=len(text.encode())))
        entries.append(dict(startedDateTime=r['at'],time=0,cache={},timings=dict(send=0,wait=0,receive=0),
                            request=req,response=res))
    return json.dumps(dict(log=dict(version='1.2',_filtered=True,
                         creator=dict(name='Ocula filtered HTTP',version='1'),entries=entries))).encode()


def web(*args):
    return execute(['docker','exec',WEB,*args])


def correlate(key, alerts, entries, refs):
    # The untrusted detector never sees the spool handle. ZAP omits query and time.
    def identity(uri, method):
        url = urlsplit(uri)
        return url.hostname, url.path, method

    if len(entries) != len(refs):
        raise ValueError('inconsistent archive')
    lookup = {}
    for entry, ref in zip(entries, refs):
        req = entry['request']
        ident = (hashlib.sha256(json.dumps(entry, sort_keys=True).encode()).hexdigest()
                 if key == 'crs' else identity(req['url'], req['method']))
        lookup[ident] = None if ident in lookup else (ref, entry)
    for hit in alerts:
        if key == 'crs':
            ident = hit['transaction']['unique_id']
        else:
            item = hit['site'][0]['alerts'][0]['instances'][0]
            ident = identity(item['uri'], item.get('method'))
        match = lookup.get(ident)
        if match and match[0]:
            hit['_oculaRef'] = match[0]
            if key == 'zap':
                hit['@generated'] = match[1]['startedDateTime']


def drain(state):
    # Acknowledge each file only after both detectors have accepted it. Replays are idempotent.
    listing = web('node','-e',r"""const fs=require('fs'),dir=process.argv[1];
    if(fs.existsSync(dir))for(const name of fs.readdirSync(dir)){
      if(!/^[0-9a-f-]{36}\.(tmp|json)$/.test(name))continue;
      const file=dir+'/'+name,s=fs.statSync(file);
      if(Date.now()-s.mtimeMs>600000){fs.unlinkSync(file);console.log('expired');}
      else if(name.endsWith('.json'))console.log(s.mtimeMs,name,s.size);
    }""",SPOOL).decode().splitlines()
    state['expiredFiles'] = listing.count('expired')
    files = sorted(line.split() for line in listing if line!='expired')
    state['queuedFiles'] = len(files)
    names, rows = [], []
    total = 0
    for _,name,size in files:
        if not re.fullmatch(r'[0-9a-f-]{36}\.json',name) or int(size)>2*1024*1024:
            raise ValueError('invalid spool')
        if total+int(size)>3*1024*1024 or len(names)>=40:
            break
        names.append(SPOOL+'/'+name)
        total += int(size)
    if not names:
        return
    raw = web('node','-e',"""const fs=require('fs');
    for(const f of process.argv.slice(1))console.log(fs.readFileSync(f,'utf8'))""",*names)
    refs = []
    lines = raw.splitlines()
    if len(lines) != len(names):
        raise ValueError('incomplete queue read')
    for name, line in zip(names, lines):
        batch = json.loads(line)
        rows.extend(batch)
        refs.extend(Path(name).stem + ':' + str(i) if row.get('visitId') else None
                    for i, row in enumerate(batch))
    data = archive(rows)
    for key in sorted(enabled.intersection(('crs','zap'))):
        record(state,key,data,len(rows),refs)
        state.setdefault('httpBatches',{})[key] = dict(checked=len(rows),at=state[key]['at'])
    web('rm','--',*names)
    state['queuedFiles']-=len(names)


def record(state,key,data,count,refs=None):
    alerts = detect(key,data) if count else []
    if alerts and refs:
        correlate(key, alerts, json.loads(data)['log']['entries'], refs)
    added = push(key,alerts)
    prev = state.get(key,{})
    now = int(time.time())
    state[key] = dict(checked=count,alerts=len(alerts),added=added,at=now,
                      since=prev.get('since',now),totalChecked=prev.get('totalChecked',0)+count,
                      totalHits=prev.get('totalHits',0)+len(alerts))


def publish_http_status(state):
    # Only bounded counters enter the Web container. Never expose the worker directory.
    keys = sorted(enabled.intersection(('crs','zap')))
    summary = dict(at=int(time.time()),enabled=keys,batches={},queued=state.get('queuedFiles',0),
                   expired=state.get('expiredFiles',0),failed=any(e.startswith('http.') for e in state['errors']))
    for key in MODES:
        if key not in enabled:
            continue
        prefixes = ('http.', 'har.') if key in ('crs','zap') else ('pcap.',) if key=='suricata' else ('visits.',)
        record = state.get(key,{})
        fields = ('at','checked','alerts','totalChecked','totalHits','since')
        summary['batches'][key] = dict({k:int(record[k]) for k in fields if k in record},
                                       failed=any(e.startswith(prefixes) for e in state['errors']))
    for key in keys:
        batch = state.get('httpBatches',{}).get(key)
        if batch:
            summary[key] = dict(checked=int(batch['checked']),at=int(batch['at']))
    web('node','-e',"""const fs=require('fs'),file='/dev/shm/ocula-http-status.json';
    const tmp=file+'.'+require('crypto').randomUUID();
    fs.writeFileSync(tmp,process.argv[1],{mode:0o600,flag:'wx'});
    fs.renameSync(tmp,file);""",json.dumps(summary))


def save(state):
    temp = ROOT/'status.tmp'
    temp.write_text(json.dumps(state))
    temp.replace(ROOT/'status.json')


def main():
    os.umask(0o077)
    lock = (ROOT/'run.lock').open('a')
    fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
    path = ROOT/'status.json'
    state = json.loads(path.read_text()) if path.exists() else {}
    errors = []
    state['errors'] = errors
    state['checkedAt'] = int(time.time())
    for key in MODES:
        state.setdefault(key,{'waiting':True})
    end = (int(time.time())-60)//300*300
    if enabled.intersection(('sigma','crowdsec')) and state.get('through',0)<end:
        try:
            stop = max(end-3600,state.get('through',end-300)+300)
            batch = visits(stop)
            state['limited'] = len(batch)>5000
            batch = batch[:5000]
            for key in sorted(enabled.intersection(('sigma','crowdsec'))):
                subset = [x for x in batch if key=='sigma' or 'ip' in x]
                record(state,key,json.dumps(subset).encode(),len(subset))
            state['through'] = stop
        except Exception as exc:
            errors.append('visits.'+type(exc).__name__)
    save(state)
    try:
        if enabled.intersection(('crs','zap')):
            drain(state)
    except Exception as exc:
        errors.append('http.'+type(exc).__name__)
    for ext,keys in [('pcap',['suricata']),('har',['crs','zap'])]:
        keys = sorted(enabled.intersection(keys))
        if not keys:
            continue
        for f in sorted((ROOT/'inbox').glob('*.'+ext))[:1]:
            try:
                if f.is_symlink() or not f.is_file() or f.stat().st_size>32*1024*1024:
                    raise ValueError('invalid input')
                data = f.read_bytes()
                count = len(json.loads(data)['log']['entries']) if ext=='har' else 1
                for key in keys:
                    record(state,key,data,count)
                f.rename(ROOT/'processed'/f.name)
            except Exception as exc:
                errors.append(ext+'.'+type(exc).__name__)
    try:
        publish_http_status(state)
    except Exception as exc:
        errors.append('status.'+type(exc).__name__)
    save(state)
    return int(bool(errors))


def verify(key):
    fmt = {'suricata':'pcap','crs':'har','zap':'har'}.get(key,'visits')
    sample = execute([sys.executable,str(ROOT/'src/sample.py'),fmt])
    detect(key,sample)
    push(key,[],check=True)
    if fmt=='visits':
        visits(int(time.time())-60)
    if fmt=='har':
        web('node','-e','process.exit(0)')


if __name__=='__main__':
    if len(sys.argv) in (3,5) and sys.argv[1]=='--check' and sys.argv[2] in MODES:
        if len(sys.argv)==5:
            WEB,DB = sys.argv[3:]
        verify(sys.argv[2])
    else:
        sys.exit(main())
