"""Isolated workers. Only rule identifiers and inventory coordinates leave tmpfs."""
import json
import subprocess
import sys
from pathlib import Path
from urllib.parse import urlsplit


def run(*args):
    subprocess.run(args, stdout=sys.stderr, check=True)


def eve():
    Path('input.pcap').write_bytes(sys.stdin.buffer.read())
    run('suricata','--runmode','single','-r','/tmp/input.pcap','-l','/tmp','-S','/et.rules')
    with open('eve.json') as stream:
        for line in stream:
            r = json.loads(line)
            if r.get('event_type') != 'alert':
                continue
            h = r.get('http', {})
            yield dict(event_type='alert', timestamp=r['timestamp'], dest_ip=r.get('dest_ip'),
                       dest_port=r.get('dest_port'), flow_id=r.get('flow_id'),
                       alert={k:r['alert'][k] for k in ('signature_id','severity','category') if k in r['alert']},
                       http=dict(hostname=h.get('hostname'),url=urlsplit(h.get('url','')).path,
                                 status=h.get('status'),http_method=h.get('http_method')))


def zap(har):
    Path('input.har').write_text(json.dumps(har))
    run('java','-Xmx720m','-Djava.awt.headless=true','-Duser.home=/tmp','-jar',
        '/zap/zap-2.17.1.jar','-installdir','/zap','-dir','/tmp/zaphome',
        '-silent','-cmd','-autorun','/src/passive.yaml')
    report = json.loads(Path('findings.json').read_text())
    for site in report['site']:
        for alert in site['alerts']:
            code = str(alert['pluginid'])
            # For filtered Agent inputs, absence of a header or of TLS proves nothing.
            if har['log'].get('_filtered') and code not in ('10023','10024','10039','10052','10096','50001'):
                continue
            if int(alert['riskcode'])<1:
                continue
            for item in alert.get('instances',[]):
                uri = urlsplit(item['uri'])
                if uri.scheme not in ('https','http') or not uri.hostname:
                    continue
                yield {'site':[{'alerts':[dict(pluginid=code,riskcode=alert['riskcode'],
                    instances=[dict(uri=uri._replace(query='',fragment='',netloc=uri.hostname).geturl(),
                                    method=item.get('method'),
                                    param=item.get('param') if item.get('param') in ('page','pageSize','type','sort','name','title','keyword','search','id','code','query','url') else None)])]}]}


if __name__=='__main__':
    if sys.argv[1]=='suricata':
        hits = eve()
    elif sys.argv[1]=='zap':
        hits = zap(json.load(sys.stdin))
    else:
        from crs import inspect
        hits = inspect(json.load(sys.stdin))
    print(json.dumps(list(hits)))
