"""Render from the same Suricata 8 package used to run the sensor."""
import ipaddress
import re
import sys
from pathlib import Path

ip = ipaddress.IPv4Address(sys.argv[1])
port = int(sys.argv[2])
iface = sys.argv[3]
if not 0 < port <= 65535 or not re.fullmatch(r'[a-zA-Z][a-zA-Z0-9_.-]{0,14}', iface):
    raise ValueError("Invalid interface or port")
text = Path(sys.argv[4] if len(sys.argv) > 4 else '/etc/suricata/suricata.yaml').read_text()


def replace(key, body):
    global text
    text, count = re.subn('^'+key+r':.*?(?=^[\w.-]+:|\Z)', key+':'+body.rstrip()+'\n',
                          text, flags=re.M|re.S)
    if count != 1:
        raise ValueError(key)


replace('af-packet', f"""
  - interface: {iface}
    threads: 1
    cluster-id: 4871
    cluster-type: cluster_flow
    use-mmap: yes
    tpacket-v3: no
    ring-size: 1024
    disable-promisc: yes
    checksum-checks: kernel
    bpf-filter: "tcp and ((dst host {ip} and dst port {port}) or (src host {ip} and src port {port}))"
""")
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
