import io
import json
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import manage


class EngineTests(unittest.TestCase):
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
