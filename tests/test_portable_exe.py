import contextlib
import io
import json
import os
from pathlib import Path
from types import SimpleNamespace
import tempfile
import unittest
from unittest.mock import patch

from dbp import distribution_center as dc, portable_exe as pe


class PortableExeTests(unittest.TestCase):
    def setUp(self):
        t=tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.root=Path(t.name)
        self.project=self.root/'project'
        self.project.mkdir()
        self.launcher=self.project/'main.py'
        self.launcher.write_bytes(b'print("demo")\n')
        self.fields=pe.build_metadata('Example Tool','1.2.0','A portable example')
        self.profile={'meta':{'name':'Example Tool','version':'1.2.0'},'channels':{},'artifacts':[]}

    def test_plan_only_regular_python_source_and_local_imports(self):
        (self.project/'package').mkdir()
        for path in ('package/__init__.py','package/helper.py','example.txt','.secret.py'):
            (self.project/path).write_bytes(b'test')
        (self.project/'tests').mkdir()
        (self.project/'tests/something.py').write_bytes(b'test')
        plan=pe.plan_files(self.project,'main.py')
        self.assertEqual({row.path for row in plan},{'main.py','package/__init__.py','package/helper.py'})
        self.assertEqual(pe.local_imports(plan,'main.py'),['package','package.helper'])
        copy=self.root/'copy'
        evidence=pe.snapshot(self.project,copy,plan)
        self.assertEqual(set(evidence),{row.path for row in plan})
        self.assertEqual((copy/'main.py').read_bytes(),self.launcher.read_bytes())
        self.assertFalse((copy/'example.txt').exists())

    def test_plan_refuses_absolute_traversal_reserved_unknown_and_non_python_launchers(self):
        for name in ('../main.py','/main.py','Z:/main.py','AUX.py','absent.py','main.exe','./main.py'):
            with self.subTest(name=name),self.assertRaises(dc.CenterError):
                pe.plan_files(self.project,name)

    def test_snapshot_refuses_changed_size(self):
        plan=pe.plan_files(self.project,'main.py')
        self.launcher.write_bytes(b'changed content')
        with self.assertRaisesRegex(dc.CenterError,'changed size'):
            pe.snapshot(self.project,self.root/'copy',plan)

    @unittest.skipIf(os.name=='nt','Creating symlinks requires local Windows developer privileges')
    def test_linked_source_element_is_rejected(self):
        target=self.root/'external.py'
        target.write_bytes(b'data')
        (self.project/'linked.py').symlink_to(target)
        with self.assertRaises(ValueError):
            pe.plan_files(self.project,'main.py')

    def test_generated_spec_uses_reviewed_snapshot_and_filters_microsoft_runtime(self):
        text=pe.spec_text(self.project,'main.py','test',self.root/'version.txt',[])
        calls=[]
        def analysis(*args,**kwargs):
            calls.append((args,kwargs))
            return SimpleNamespace(binaries=[('VCRUNTIME140_1.dll','','BINARY'),
                                             ('lib/Python314.dll','','BINARY'),
                                             ('lib/MSVCP140.dll','','BINARY'),
                                             ('libssl-3.dll','','BINARY')],
                                   scripts=[],datas=[],pure=[])
        ns={'Analysis':analysis,'PYZ':lambda args:args,'EXE':lambda *args,**kwargs:(args,kwargs)}
        exec(compile(text,'test generated spec','exec'),ns)
        self.assertEqual(calls[0][0],([str(self.launcher)],))
        self.assertEqual([p[0] for p in ns['a'].binaries],['lib/Python314.dll','libssl-3.dll'])
        self.assertEqual(calls[0][1]['hookspath'],[])
        self.assertFalse(ns['exe'][1]['upx'])
        self.assertTrue(ns['exe'][1]['console'])

    def test_metadata_is_encoded_as_data_and_has_correct_number(self):
        metadata=pe.build_metadata("O'Reilly",'1.2.0','a product with "quotes"')
        resource=pe.version_text(metadata,'example.exe')
        compile(resource,'generated Windows version info','exec')
        self.assertIn('filevers=(1, 2, 0, 0)',resource)
        self.assertIn('example.exe',resource)

    def test_inventory_requires_bundled_python_and_refuses_visual_cpp_runtime(self):
        file=self.root/'inventory.txt'
        file.write_text(" 1, 2, 3, 1, 'b', 'python314.dll'\n",encoding='utf-8')
        pe.verify_inventory(file)
        for dll in ('VCRUNTIME140.dll','MSVCP140_ATOMIC_WAIT.dll','concrt140.dll'):
            file.write_text(f" 1, 2, 3, 1, 'b', 'python314.dll'\n 1, 2, 3, 1, 'b', '{dll}'\n",encoding='utf-8')
            with self.assertRaisesRegex(dc.CenterError,'runtime DLL'):
                pe.verify_inventory(file)
        file.write_text('No native members listed',encoding='utf-8')
        with self.assertRaisesRegex(dc.CenterError,'Python runtime'):
            pe.verify_inventory(file)

    def test_build_never_treats_unverified_candidate_as_deliverable(self):
        dest=self.root/'output'
        dest.mkdir()
        python=self.root/'python.exe'
        python.write_bytes(b'fixture')
        calls=[]
        def run(args,cwd,env,log,label,timeout=120):
            calls.append(args)
            if label=='Isolated environment setup':
                b=(dest/'BuildTools'/'Scripts')
                b.mkdir(parents=True)
                (b/'python.exe').write_bytes(b'fixture')
            if label=='Windows EXE build':
                d=dest/'Unverified'
                d.mkdir()
                (d/'Example-Tool-v1.2.0-Windows-x64.exe').write_bytes(b'fixture')
            if label=='Executable inventory check':
                log.write_text(" 1, 2, 3, 1, 'b', 'python314.dll'\n",encoding='utf-8')
        with patch.object(pe,'is_windows',return_value=True),patch.object(pe,'environment',return_value={}),              patch.object(pe,'step',side_effect=run),patch.object(pe,'read_pe',return_value=(b'',SimpleNamespace(architecture='x64',subsystem=3,certificate=False))),              patch.object(pe,'native_verinfo',return_value=(True,self.fields)),contextlib.redirect_stdout(io.StringIO()):
            out,exe,record=pe.build(python,self.project,'main.py',dest,self.fields,pe.plan_files(self.project,'main.py'))
        self.assertIn('--no-deps',calls[2])
        self.assertIn('PyInstaller==6.22.1',calls[2])
        self.assertFalse(record['published'])
        self.assertFalse(record['visual_cpp_runtime_bundled'])
        self.assertFalse(record['clean_machine_tested'])
        self.assertEqual(record['help_smoke'],'Not run')
        self.assertEqual(json.loads((out/'Build-Review.json').read_text())['sha256'],pe.sha(exe))
        self.assertFalse((dest/'Unverified'/exe.name).exists())

    def test_optional_help_smoke_checks_bytes_and_needs_help_output(self):
        out=self.root/'Deliverables'
        out.mkdir()
        exe=out/'demo.exe'
        exe.write_bytes(b'candidate')
        record={'sha256':pe.sha(exe),'help_smoke':'Not run'}
        with patch.object(pe,'environment',return_value={}),patch.object(
                pe,'step',side_effect=lambda args,cwd,env,log,label,timeout: log.write_text('usage: demo\n')):
            pe.smoke(exe,record)
        self.assertIn('Passed',record['help_smoke'])
        exe.write_bytes(b'not the same candidate')
        with self.assertRaisesRegex(dc.CenterError,'changed'):
            pe.smoke(exe,record)

    def test_non_windows_explains_limitation_without_prompting(self):
        with patch.object(pe,'is_windows',return_value=False),patch.object(pe,'ask') as ask,contextlib.redirect_stdout(io.StringIO()) as out:
            pe.menu(self.profile)
        ask.assert_not_called()
        self.assertIn('requires Windows',out.getvalue())

    def test_unconfirmed_menu_does_not_create_outputs_or_run_tools(self):
        python=self.root/'python.exe'
        python.write_bytes(b'fixture')
        with patch.object(pe,'is_windows',return_value=True),patch.object(pe,'prompt_path',side_effect=[self.project,python]),              patch.object(pe,'ask',side_effect=['main.py','','','','no']),patch.object(pe,'fresh') as fresh,              patch.object(pe,'build') as build,contextlib.redirect_stdout(io.StringIO()):
            with patch.object(pe.sys,'version_info',(3,12,3)):
                pe.menu(self.profile)
        fresh.assert_not_called()
        build.assert_not_called()

    def test_missing_or_relative_source_reprompts_before_launcher(self):
        with patch.object(pe,'is_windows',return_value=True), patch.object(
                pe,'prompt_path',side_effect=[Path('project'),self.root/'missing',self.project]), patch.object(
                pe,'ask',return_value='') as ask, patch.object(
                pe,'build') as build, contextlib.redirect_stdout(io.StringIO()) as out:
            pe.menu(self.profile)
        ask.assert_called_once()
        self.assertIn('full path to the source folder',out.getvalue())
        self.assertIn('Source folder not found',out.getvalue())
        self.assertIn(str(self.project),out.getvalue())
        build.assert_not_called()

    def test_launcher_rejects_full_traversal_and_missing_paths_then_accepts_windows_separator(self):
        folder=self.project/'app'
        folder.mkdir()
        (folder/'main.py').write_bytes(b'fixture')
        with patch.object(pe,'ask',side_effect=[str(self.project),r'..\main.py','missing.py',r'app\main.py']), \
                contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(pe.choose_launcher(self.project),'app/main.py')
        self.assertIn('Use a relative path',out.getvalue())
        self.assertIn('Launcher file not found inside',out.getvalue())

    def test_invalid_selected_folder_can_be_replaced(self):
        with patch.object(pe,'ask',return_value='YES'), patch.object(
                pe,'prompt_path',return_value=self.project), contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(pe.choose_source_folder(self.root/'missing'),self.project)
        self.assertIn('Source folder not found',out.getvalue())

    def test_dbp_preparation_menu_reaches_builder_without_renumbering_existing_choices(self):
        with patch.object(pe,'menu') as builder, patch('builtins.input',side_effect=['9']),contextlib.redirect_stdout(io.StringIO()) as out:
            dc.prepare(self.profile,self.project)
        builder.assert_called_once_with(self.profile,self.project)
        self.assertIn('3. Prepare a reviewed standalone Windows installer',out.getvalue())
        self.assertIn('9. Build a portable Windows EXE',out.getvalue())
