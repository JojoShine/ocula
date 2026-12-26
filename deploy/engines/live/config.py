"""Render from the same Suricata 8 package used to run the sensor."""
import ipaddress
import json
import re
import sys
from pathlib import Path

if sys.argv[1] in ('--routes','--update-routes'):
    routes = json.loads(sys.argv[2])
    template = sys.argv[3]
else:
    routes = [dict(Address=sys.argv[1],Port=int(sys.argv[2]),Iface=sys.argv[3])]
    template = sys.argv[4] if len(sys.argv)>4 else '/etc/suricata/suricata.yaml'
text = Path(template).read_text()
filters = {}
if not routes:
    raise ValueError('Missing routes')
for route in routes:
    ip = ipaddress.IPv4Address(route['Address'])
    port = int(route['Port'])
    iface = route['Iface']
    if not 0 < port <= 65535 or not re.fullmatch(r'[a-zA-Z][a-zA-Z0-9_.-]{0,14}', iface):
        raise ValueError("Invalid interface or port")
    term = f'(dst host {ip} and dst port {port}) or (src host {ip} and src port {port})'
    if term not in filters.setdefault(iface,[]):
        filters[iface].append(term)


def replace(key, body):
    global text
    text, count = re.subn('^'+key+r':.*?(?=^[\w.-]+:|\Z)', key+':'+body.rstrip()+'\n',
                          text, flags=re.M|re.S)
    if count != 1:
        raise ValueError(key)


def packet_source(cluster, iface, terms):
    # Loopback can carry 64 KiB frames. Use blocks larger than the loopback MTU.
    ring = 'yes\n    block-size: 1048576\n    block-timeout: 10' if iface=='lo' else 'no'
    return f"""
  - interface: {iface}
    threads: 1
    cluster-id: {cluster}
    cluster-type: cluster_flow
    use-mmap: yes
    tpacket-v3: {ring}
    ring-size: 1024
    disable-promisc: yes
    checksum-checks: kernel
    bpf-filter: "tcp and ({' or '.join(terms)})"
"""


# On a reverse proxy the upstream client and server may share the same IP.
# Only the packet filter below determines which sockets the sensor can read.
addresses = list(dict.fromkeys(r['Address'] for r in routes))
ports = list(dict.fromkeys(str(r['Port']) for r in routes))
for key, value in [('HOME_NET', '['+','.join(addresses)+']'),
                   ('EXTERNAL_NET', 'any' if any(ipaddress.ip_address(a).is_loopback for a in addresses) else '!$HOME_NET'),
                   ('HTTP_PORTS', '['+','.join(ports)+']')]:
    text, count = re.subn(r'^([ \t]+)'+key+r':.*$', r'\g<1>'+key+': "'+value+'"', text, flags=re.M)
    if count != 1:
        raise ValueError(key)

replace('af-packet', ''.join(packet_source(cluster,iface,terms)
                             for cluster,(iface,terms) in enumerate(filters.items(),4871)))
if sys.argv[1]=='--update-routes':
    print(text)
    sys.exit(0)
replace('capture', """
  disable-offloading: false
""")
replace('unix-command', """
  enabled: no
""")
replace('stats', """
  enabled: yes
  interval: 10
""")
replace('outputs', """
  - eve-log:
      enabled: yes
      filetype: unix_dgram
      filename: /run/eve.sock
      buffer-size: 0
      types:
        - alert:
            payload: no
            packet: no
            tagged-packets: no
            http-body: no
            http-body-printable: no
            metadata:
              app-layer: true
              flow: false
              rule:
                metadata: false
                raw: false
        - stats:
            totals: yes
            threads: no
            deltas: no
""")
replace('logging', """
  default-log-level: notice
  outputs:
    - console:
        enabled: yes
""")
replace('threading', """
  set-cpu-affinity: no
  detect-thread-ratio: 1
  stack-size: 2mb
""")
# These VMs may not expose vector instructions supported by the physical CPU.
replace('mpm-algo', ' ac')
replace('spm-algo', ' bm')
replace("coredump", "\n  max-dump: 0")
print(text)
