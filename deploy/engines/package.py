"""Create an operator-approved engine catalog from a prepared Linux build host."""
import hashlib
import json
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import tarfile
import tempfile
import zipfile
import xml.etree.ElementTree as ET


def zap_rules(directory):
    # Count declared scanner classes once, without loading or executing plugins.
    rules = set()
    found = False
    for plugin in directory.glob('*.zap'):
        with zipfile.ZipFile(plugin) as archive:
            if 'ZapAddOn.xml' not in archive.namelist():
                continue
            if archive.getinfo('ZapAddOn.xml').file_size > 2 * 1024 * 1024:
                raise ValueError('ZAP manifest too large')
            manifest = archive.read('ZapAddOn.xml')
            if b'<!DOCTYPE' in manifest.upper():
                raise ValueError('Unexpected ZAP manifest declaration')
            found = True
            for item in ET.fromstring(manifest).iter('pscanrule'):
                if item.text and item.text.strip():
                    rules.add(item.text.strip())
    return len(rules) if found else None


def command(*args):
    return subprocess.check_output(args).decode().strip()


def count_rules(path):
    with path.open('rb') as f:
        return sum(1 for line in f if line.startswith(b'alert '))


def package(name, tag, versions, counts, relay_base=False):
    with tempfile.TemporaryDirectory(dir=OUT) as tmp:
        stage = Path(tmp)
        image = None
        if tag:
            ref = 'ocula-local:' + tag
            image = command('docker','image','inspect','-f','{{.Id}}',ref)
            # Export by immutable ID. Restoring the package must not move existing tags.
            subprocess.run(['docker','save','-o',str(stage/'image.tar'),image],check=True)
        if name == 'zap':
            shutil.copytree(ROOT/'zap/usr/share/zaproxy',stage/'zaproxy')
            declared = zap_rules(stage/'zaproxy/plugin')
            if declared is not None:
                counts[name] = declared
        if name == 'suricata':
            shutil.copyfile(ROOT/'et/et.rules',stage/'et.rules')
        if name == 'live':
            import gzip
            for src,dest in [('bin.tgz','bin.tgz'),('relay-bin','send')]:
                shutil.copyfile(ROOT/'ids-live'/src,stage/dest)
            with gzip.open(ROOT/'ids-live/http.rules.gz','rb') as f, (stage/'et.rules').open('wb') as dst:
                shutil.copyfileobj(f,dst)
            counts[name] = count_rules(stage/'et.rules')
            with (stage/'base.yaml').open('wb') as f:
                subprocess.run(['docker','run','--rm','--network','none','--read-only',
                                'ocula-local:eve','cat','/etc/suricata/suricata.yaml'],stdout=f,check=True)
        path = OUT/(name+'.tgz')
        with tarfile.open(str(path),'w:gz',compresslevel=1) as f:
            for item in stage.iterdir():
                f.add(str(item),arcname=item.name)
        h = hashlib.sha256()
        with path.open('rb') as f:
            for chunk in iter(lambda:f.read(1048576), b''):
                h.update(chunk)
        catalog[name] = dict(image=image,versions=versions,counts=counts,arch=platform.machine(),
                             size=path.stat().st_size,sha256=h.hexdigest())
        if name=='live' and relay_base:
            catalog[name]['relayBase'] = True
            if metadata[name].get('multiPort') is True:
                catalog[name]['multiPort'] = True
        print(name,path.stat().st_size,flush=True)


if __name__ == '__main__':
    ROOT = Path(sys.argv[1]).resolve()
    OUT = Path(sys.argv[2]).resolve()
    OUT.mkdir(mode=0o700, exist_ok=False)
    catalog = {}
    # Version and rule counts for this operator's reviewed input set.
    metadata = json.loads(Path(sys.argv[3]).read_text())
    for key,tag in [('runtime','runtime'),('zap','jre'),('suricata','eve'),('live',None)]:
        if key not in metadata:
            continue
        counts = metadata[key].get('counts',{})
        if key == 'suricata':
            counts[key] = count_rules(ROOT/'et/et.rules')
        package(key,tag,metadata[key]['versions'],counts,metadata[key].get('relayBase') is True)
    (OUT/'catalog.json').write_text(json.dumps(catalog,indent=2))
