import os, tempfile, unittest, struct, zlib, zipfile, json
from pathlib import Path
from unittest.mock import patch
from dbp import safety_v3 as v

def chunk(t,p): return struct.pack('>I',len(p))+t+p+struct.pack('>I',zlib.crc32(t+p)&0xffffffff)
def png(): return b'\x89PNG\r\n\x1a\n'+chunk(b'IHDR',struct.pack('>IIBBBBB',1,1,8,2,0,0,0))+chunk(b'IDAT',zlib.compress(b'\0\0\0\0'))+chunk(b'IEND',b'')
class V3(unittest.TestCase):
    def test_png(self): self.assertTrue(v.png_valid(png())); self.assertFalse(v.png_valid(png()+b'private')); self.assertFalse(v.png_valid(png()[:-1]))
    def test_png_metadata(self): self.assertFalse(v.png_valid(png()[:-12]+chunk(b'tEXt',b'private')+png()[-12:]))
    def test_scan(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d); (p/'a.png').write_bytes(png()); (p/'b.txt').write_text('ghp_'+'A'*36); r=v.local_scan(p); self.assertEqual(len(r['binary_notes']),1); self.assertTrue(any(x['rule']=='github-token' for x in r['findings']))
    def test_archive(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'a.zip'
            with zipfile.ZipFile(p,'w') as z: z.writestr('a.png',png()); z.writestr('app.exe',b'MZ\0')
            r=v.inspect_archive(p); self.assertEqual(len(r['binary_notes']),1); self.assertEqual(len(r['findings']),1); self.assertFalse(r['release_ready'])
    def test_inventory(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d); (p/'a').write_text('one'); a=v.inventory(p); (p/'a').write_text('two'); self.assertNotEqual(a,v.inventory(p))
    def test_missing(self):
        with patch.object(v,'candidates',return_value=[]): self.assertRaises(v.SafetyError,v.resolve,'git')
    def test_scanners_missing(self):
        with tempfile.TemporaryDirectory() as d, patch.object(v,'run',side_effect=v.SafetyError('missing')):
            r=v.scanners(d); self.assertFalse(r['release_ready']); self.assertTrue(all(x['status']=='unavailable or failed' for x in r['tools'].values()))
    def test_request(self):
        with tempfile.TemporaryDirectory() as d, patch.object(v,'state',return_value=Path(d)),patch.object(v,'deps',return_value={'git':{'status':'missing'}}):
            r=json.loads(Path(v.request_dependencies()).read_text()); self.assertTrue(r['preview_only']); self.assertEqual(r['missing'],['git'])
    def test_build_approval(self): self.assertRaises(v.SafetyError,v.build,'missing','a.ps1','NO')
    def test_stage_remote_mismatch(self):
        with patch.object(v.v2,'audit',return_value={'repository':'a/b','dirty':False,'head_matches_remote':False}): self.assertRaises(v.SafetyError,v.stage,'a','b','a/b')
    def test_catalogue(self):
        import hashlib
        req=v.catalogue_request(['signtool','makeappx','gitleaks']); self.assertEqual(len(req['requests']),2)
        sha=hashlib.sha256(json.dumps(req,sort_keys=True,separators=(',',':'),ensure_ascii=True).encode()).hexdigest()
        rec={'schema_version':1,'app_id':req['app_id'],'request_sha256':sha,'action_performed':False,'steps':[{'provider':'winget','action':'install','target':x['package_id'],'action_performed':False} for x in req['requests']]}
        self.assertEqual(v.validate_catalogue(rec,req)['status'],'PREVIEW_VERIFIED'); rec['steps'][0]['action_performed']=True
        self.assertRaises(v.SafetyError,v.validate_catalogue,rec,req)
    def test_exact_stage(self):
        import subprocess
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)/'repo'; root.mkdir(); dst=Path(d)/'stage'; dst.mkdir()
            def g(*args): subprocess.run(['git','-C',str(root),*args],check=True,capture_output=True)
            g('init'); g('config','user.email','test@example.invalid'); g('config','user.name','Test'); (root/'x').write_text('original'); g('add','x'); g('commit','-m','initial'); (dst/'x').write_text('original')
            head=v.git(root,'rev-parse','HEAD'); self.assertEqual(len(v.validate_stage(dst,root,head)),1); (dst/'x').write_text('modified'); self.assertRaises(v.SafetyError,v.validate_stage,dst,root,head)
    def test_attestation_refusal(self):
        with tempfile.TemporaryDirectory() as d,patch.object(v.v2,'audit',return_value={'repository':'a/b','head':'1'*40,'dirty':False,'head_matches_remote':True,'remote_default':'refs/heads/main'}),patch.object(v,'run') as run,patch.object(v,'state',return_value=Path(d)):
            p=Path(d)/'artifact.zip';p.write_bytes(b'fixture');run.return_value.returncode=1
            r=v.verify_attestation(p,d,'a/b','installer-build.yml');self.assertFalse(r['attestation_verified']);self.assertFalse(r['release_ready']);self.assertIn('--source-digest',run.call_args.args[1]);self.assertIn('1'*40,run.call_args.args[1])
    def test_repo_locator(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d);(p/'installed').mkdir();(p/'source').mkdir();(p/'source/.git').mkdir()
            with patch.object(v.v2,'audit',return_value={'repository':'a/b','dirty':False}): self.assertEqual([x['repository'] for x in v.locate_repositories(p)],['a/b'])
