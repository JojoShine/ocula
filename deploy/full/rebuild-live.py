"""Rebuild only the Go relay of the digest-pinned single-port Suricata distribution."""
import hashlib
import io
import json
from pathlib import Path
import sys
import tarfile

# Reviewed Suricata 8.0.8 package in c2273e0. Never reuse its single-port relay.
LEGACY = '2b54a7bd98e44839195d4ade6e57a833779269e25f3c8bfa1d2ba44bdc771a93'


def rebuild(archive, catalog, binary):
    data = json.loads(catalog.read_bytes())
    meta = data['live']
    if (hashlib.sha256(archive.read_bytes()).hexdigest() != LEGACY or
            meta['versions']['live'] != '8.0.8' or meta['arch'] != 'x86_64' or
            not meta['multiPort'] or not meta['relayBase']):
        raise ValueError('Unexpected live package or catalog')
    replacement = binary.read_bytes()
    if not replacement.startswith(b'\x7fELF\x02\x01') or replacement[18:20] != b'\x3e\x00':
        raise ValueError('Expected a Linux amd64 relay')
    output = archive.with_suffix('.new')
    with tarfile.open(archive, 'r:gz') as old, output.open('xb') as raw:
        import gzip
        with gzip.GzipFile(filename='', mode='wb', fileobj=raw, mtime=0, compresslevel=1) as gz, \
                tarfile.open(fileobj=gz, mode='w') as new:
            for name in ('bin.tgz', 'send', 'et.rules', 'base.yaml'):
                part = old.getmember(name)
                payload = replacement if name == 'send' else old.extractfile(part).read()
                part.size = len(payload)
                new.addfile(part, io.BytesIO(payload))
    meta.update(size=output.stat().st_size, sha256=hashlib.sha256(output.read_bytes()).hexdigest())
    output.replace(archive)
    catalog.write_text(json.dumps(data, indent=2)+'\n')


if __name__ == '__main__':
    rebuild(*(Path(value) for value in sys.argv[1:]))
