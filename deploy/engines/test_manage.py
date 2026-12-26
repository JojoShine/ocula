import io
import os
import json
import tarfile
import tempfile
import zipfile
import unittest
from pathlib import Path
from unittest.mock import patch

import manage
from package import zap_rules


class EngineTests(unittest.TestCase):
    def test_counts_distinct_passive_scanners_only(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            self.assertIsNone(zap_rules(root))
            for n in ('one','two'):
                with zipfile.ZipFile(root/(n+'.zap'),'w') as plugin:
                    plugin.writestr('ZapAddOn.xml','<addon><pscanrule>shared</pscanrule><pscanrule>'+n+
                                    '</pscanrule><ascanrule>ignored</ascanrule></addon>')
            self.assertEqual(zap_rules(root),3)

    def test_edit_routes_preserves_destination_and_rolls_back(self):
        with tempfile.TemporaryDirectory() as folder, patch.object(manage,'LIVE',Path(folder)), \
                patch.object(manage,'UNITS',Path(folder)), patch.object(manage.shutil,'chown'), \
                patch.object(manage,'active',return_value=True), patch.object(manage,'wait_sensor') as wait, \
                patch.object(manage,'verify_sensor'), patch.object(manage,'run',return_value='systemd 249'):
            root = Path(folder)
            cfg = root/'relay/config.json'
            cfg.parent.mkdir()
            old = dict(Iface='lo',Address='127.0.0.1',Port=3218,Host='shop.test',Paths=['/api'])
            cfg.write_text(json.dumps(dict(Server='console.test',Base='/ocula',Routes=[old])))
            unit = root/manage.SENSOR[1]
            unit.write_text('original')
            yaml = root/'root/etc/suricata/suricata.yaml'
            yaml.parent.mkdir(parents=True)
            yaml.write_text('old')
            scope = manage.live_scope()
            routes = [old,dict(old,Port=31012)]
            files = {'live/config.py':'', 'live/'+manage.SENSOR[1]:'--af-packet=eth0 --runmode single'}
            cmd = dict(action='configure',routes=routes,revision=scope['revision'],files=files)
            prev = dict(ifaces=['lo'],ipv4={'lo':'127.0.0.1'},conflicts=[])
            tx = manage.Changes(root)
            manage.sensor(cmd,root,tx,prev)
            wait.assert_called_once()
            self.assertEqual(manage.read(cfg),dict(Server='console.test',Base='/ocula',Routes=routes))
            self.assertIn('workers',unit.read_text())
            stale = manage.Changes(root)
            with self.assertRaises(ValueError):
                manage.sensor(cmd,root,stale,prev)
            self.assertFalse(stale.units)
            tx.undo()
            self.assertEqual(manage.live_scope(),scope)
            self.assertEqual(yaml.read_text(),'old')
            self.assertEqual(unit.read_text(),'original')

    def test_multi_sensor_filters_stay_on_their_interface(self):
        routes = [dict(Iface='lo',Address='127.0.0.1',Port=p) for p in [3218,31012]]
        routes.append(dict(Iface='eth0',Address='192.0.2.1',Port=6002))
        with tempfile.TemporaryDirectory() as folder:
            template = Path(folder)/'base.yaml'
            template.write_text('vars:\n  address-groups:\n    HOME_NET: "10.0.0.0/8"\n    EXTERNAL_NET: "!$HOME_NET"\n  port-groups:\n    HTTP_PORTS: "80"\n'+''.join(k+': {}\n' for k in
                ('af-packet','capture','unix-command','stats','outputs','logging','threading','mpm-algo','spm-algo','coredump')))
            script = Path(__file__).parent/'live/config.py'
            render = lambda: manage.run('python3',str(script),'--routes',json.dumps(routes),str(template))
            lo,eth = render().split('interface: eth0')
            self.assertIn('dst port 3218',lo)
            self.assertIn('src port 31012',lo)
            self.assertIn('tpacket-v3: yes',lo)
            self.assertIn('block-size: 1048576',lo)
            self.assertIn('tpacket-v3: no',eth)
            self.assertNotIn('dst port 6002',lo)
            self.assertIn('HOME_NET: "[127.0.0.1,192.0.2.1]"',lo)
            self.assertIn('EXTERNAL_NET: "any"',lo)
            self.assertIn('HTTP_PORTS: "[3218,31012,6002]"',lo)
            self.assertIn('dst host 192.0.2.1 and dst port 6002',eth)
            self.assertNotIn('31012',eth)
            template.write_text(render()+'\nextra: keep\n')
            routes.pop()
            updated = manage.run('python3',str(script),'--update-routes',json.dumps(routes+[routes[0]]),str(template))
            self.assertNotIn('6002',updated)
            self.assertIn('HTTP_PORTS: "[3218,31012]"',updated)
            self.assertIn('HOME_NET: "[127.0.0.1]"',updated)
            self.assertEqual(updated.count('dst port 3218'),1)
            self.assertIn('extra: keep',updated)
            routes[0]['Iface']='lo\n  - interface: any'
            with self.assertRaises(RuntimeError):
                render()

    def test_sensor_readiness_requires_fresh_statistics_not_traffic(self):
        with patch.object(manage,'active',return_value=True), patch.object(manage.time,'sleep'), \
                patch.object(manage,'run',side_effect=['Started','packets=0 kernel=0 kernelDrops=0']) as log:
            manage.wait_sensor(100)
            self.assertEqual(log.call_count,2)
            self.assertIn('--since=@100',log.call_args.args)
        with patch.object(manage,'active',return_value=False), self.assertRaises(ValueError):
            manage.wait_sensor(100)

    def test_sensor_log_dir_under_installer_umask(self):
        with tempfile.TemporaryDirectory() as folder, patch.object(manage.shutil,'chown') as chown:
            root = Path(folder)
            before = os.umask(0o077)
            try:
                manage.sensor_dirs(root)
            finally:
                os.umask(before)
            for d in ('dev','var','var/log'):
                self.assertEqual((root/d).stat().st_mode & 0o777,0o755)
            self.assertEqual((root/'var/log/suricata').stat().st_mode & 0o777,0o700)
            chown.assert_called_once_with(root/'var/log/suricata',user='ocula-ids')

    def test_sensor_service_matches_systemd(self):
        unit = (Path(__file__).parent/'live/ocula-ids.service').read_text()
        current = manage.sensor_unit(unit,'ens3',249)
        self.assertIn('--af-packet=ens3',current)
        self.assertIn('AmbientCapabilities=CAP_NET_RAW',current)
        self.assertIn('BindReadOnlyPaths=/opt/ocula-ids/root/run:/run',current)
        self.assertNotIn('\nCapabilities=',current)
        legacy = manage.sensor_unit(unit,'eth0',219)
        self.assertIn('\nCapabilities=cap_net_raw+eip',legacy)
        self.assertNotIn('AmbientCapabilities=',legacy)

    def test_rollback_disables_new_service_before_removing_unit(self):
        with tempfile.TemporaryDirectory() as folder, patch.object(manage,'UNITS',Path(folder)), \
                patch.object(manage,'active',return_value=False), patch.object(manage,'run') as run:
            change = manage.Changes(Path(folder))
            unit = manage.SENSOR[1]
            change.units[unit] = (False,False)
            change.put(Path(folder)/unit,'fixture')
            change.undo()
            run.assert_any_call('systemctl','disable',unit)
            self.assertFalse((Path(folder)/unit).exists())

    def test_only_suggest_unambiguous_interface_ipv4(self):
        data = [dict(ifname='eth0',addr_info=[dict(local='192.0.2.1')]),
                dict(ifname='eth1',addr_info=[dict(local='192.0.2.2'),dict(local='192.0.2.3')])]
        with patch.object(manage,'run',return_value=json.dumps(data)):
            self.assertEqual(manage.interface_ipv4(),{'eth0':'192.0.2.1'})
        with patch.object(manage,'run',side_effect=FileNotFoundError):
            self.assertEqual(manage.interface_ipv4(),{})

    def test_legacy_iproute_without_json(self):
        addresses = '1: lo    inet 127.0.0.1/8 scope host lo\n2: eth0 inet 192.0.2.2/24 scope global eth0\n2: eth0 inet 192.0.2.3/24 scope global secondary eth0'
        with patch.object(manage,'run',side_effect=['',addresses]):
            self.assertEqual(manage.interface_ipv4(),{'lo':'127.0.0.1'})

    def test_unsafe_archive(self):
        with tempfile.TemporaryDirectory() as folder:
            stage = Path(folder)
            for name in ('../other','/etc/example','link'):
                with tarfile.open(stage/'a.tgz','w:gz') as tar:
                    member = tarfile.TarInfo(name)
                    if name=='link':
                        member.type = tarfile.SYMTYPE
                        member.linkname = 'elsewhere'
                    tar.addfile(member,io.BytesIO())
                with self.assertRaises(ValueError):
                    manage.unpack(stage/'a.tgz',stage/'dest')

    def test_batch_adoption_and_rollback(self):
        with tempfile.TemporaryDirectory() as folder:
            stage = Path(folder)
            root = stage/'batch'
            units = stage/'units'
            units.mkdir()
            (root/'keys').mkdir(parents=True)
            (root/'src').mkdir()
            for k in ['crs','zap']:
                (root/'keys'/k).write_text('fixture')
            worker = root/'src/worker.py'
            worker.write_text("WEB = 'test-web'\nDB = 'test-pg'")
            args = dict(action='stop',keys=['crs'],files={'worker.py':'new'},packages=[],hub={'base':''})
            with patch.object(manage,'BATCH',root),patch.object(manage,'UNITS',units),patch.object(manage,'run',return_value='active'):
                before = manage.batch_settings()
                self.assertEqual(before['db'],'test-pg')
                self.assertFalse((root/'managed.json').exists())
                change = manage.Changes(stage)
                manage.batch(args,stage,change,{})
                self.assertEqual(manage.batch_settings()['enabled'],['zap'])
                change.undo()
                self.assertEqual(manage.batch_settings(),before)
                self.assertEqual((root/'keys/zap').read_text(),'fixture')

    def test_bad_package_cannot_be_unpacked(self):
        with tempfile.TemporaryDirectory() as folder:
            request = dict(packages=['runtime'],mode='offline',catalog={'runtime':dict(
                arch=manage.platform.machine(),size=3,sha256='0'*64)})
            with patch.object(manage.sys,'stdin') as stream:
                stream.buffer=io.BytesIO(b'bad')
                with self.assertRaises(ValueError):
                    manage.receive(request,Path(folder))
                self.assertFalse((Path(folder)/'runtime').exists())

    def test_online_requires_pinned_bytes_and_no_redirects(self):
        import hashlib
        request = dict(packages=['runtime'],mode='online',catalog={'runtime':dict(
            url='https://example.test/path/runtime',ticket='temporary',
            arch=manage.platform.machine(),size=3,sha256=hashlib.sha256(b'abc').hexdigest())})
        with tempfile.TemporaryDirectory() as folder, patch.object(manage.http.client,'HTTPSConnection') as client,patch.object(manage,'unpack') as unpack:
            conn=client.return_value
            for status,body,failure in [(302,b'abc',manage.DownloadUnavailable),(200,b'abd',ValueError),(200,b'abcd',ValueError),(200,b'abc',None)]:
                response=io.BytesIO(body)
                response.status=status
                conn.getresponse.return_value=response
                with tempfile.TemporaryDirectory(dir=folder) as temp:
                    if failure:
                        with self.assertRaises(failure):
                            manage.receive(request,Path(temp))
                        unpack.assert_not_called()
                    else:
                        manage.receive(request,Path(temp))
                        unpack.assert_called_once()
                    conn.request.assert_called_with('GET','/path/runtime',headers={'Authorization':'Bearer temporary'})

    def test_arch_mismatch_rejected_before_network(self):
        request = dict(packages=['runtime'],mode='online',catalog={'runtime':dict(arch='other')})
        with patch.object(manage.http.client,'HTTPSConnection') as client,self.assertRaises(ValueError):
            try:
                manage.receive(request,Path('/opt'))
            finally:
                client.assert_not_called()

    def test_auto_uses_pinned_local_package_before_https(self):
        import hashlib
        import sys
        body = b'valid package'
        meta = dict(ticket='temporary',size=len(body),arch=manage.platform.machine(),
                    sha256=hashlib.sha256(body).hexdigest())
        request = dict(embedded=True,hub={'web':'ocula-web'},mode='online',
                       packages=['runtime'],catalog={'runtime':meta})
        with tempfile.TemporaryDirectory() as folder,patch.object(manage,'run',return_value=str(len(body))), \
                patch.object(manage,'unpack') as unpack,patch.object(manage.http.client,'HTTPSConnection') as http:
            self.assertEqual(manage.embedded(request,'runtime',meta),
                             ['docker','exec','ocula-web','cat','/app/deploy/engines/packages/runtime.tgz'])
            self.assertIsNone(manage.embedded(request,'runtime',{}))
            with patch.object(manage,'embedded',return_value=[sys.executable,'-c','print("valid package",end="")']):
                manage.receive(request,Path(folder))
                meta['sha256']='0'*64
                with self.assertRaises(ValueError):
                    manage.receive(request,Path(folder))
            unpack.assert_called_once()
            http.assert_not_called()

    def test_docker_stores_must_resolve_to_the_same_oci_manifest(self):
        import hashlib
        def digest(b):
            return 'sha256:'+hashlib.sha256(b).hexdigest()
        config=b'{"os":"linux","architecture":"amd64"}'
        config_id=digest(config)
        with tempfile.TemporaryDirectory() as tmp:
            file=Path(tmp)/'image.tar'
            for ref in [config_id,digest(b'other')]:
                manifest=json.dumps({'config':{'digest':ref}}).encode()
                pinned=digest(manifest)
                with tarfile.open(file,'w') as archive:
                    def add(name,data):
                        member=tarfile.TarInfo(name)
                        member.size=len(data)
                        archive.addfile(member,io.BytesIO(data))
                    add('config.json',config)
                    add('manifest.json',b'[{"Config":"config.json","RepoTags":null}]')
                    add('index.json',json.dumps({'manifests':[{'digest':pinned}]}).encode())
                    add('blobs/sha256/'+pinned[7:],manifest)
                if ref!=config_id:
                    with self.assertRaises(ValueError):
                        manage.image_ids(file,pinned)
                    continue
                self.assertEqual(manage.image_ids(file,pinned),[pinned,config_id])
                with self.assertRaises(ValueError):
                    manage.image_ids(file,digest(b'unrelated'))
                for stored in [config_id,pinned]:
                    with patch.object(manage,'run',side_effect=lambda *cmd,**kw:stored if cmd[-1]==stored else ''):
                        self.assertEqual(manage.load_image(file,pinned),stored)
