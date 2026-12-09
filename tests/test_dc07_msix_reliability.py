import contextlib
import functools
import io
import json
import os
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch
from zipfile import ZipFile

from dbp import cli, msix_store, windows_local_runner


def manifest(*, multiple=None, subsystem='console'):
    desktop = msix_store.CONSOLE_NAMESPACES['desktop4']
    attr = '' if multiple is None else f' desk:SupportsMultipleInstances="{multiple}"'
    return f'''<Package xmlns="{msix_store.PACKAGE_NS}" xmlns:rescap="{msix_store.RESTRICTED_NS}"
 xmlns:al="{msix_store.UAP5_NS}" xmlns:desk="{desktop}" IgnorableNamespaces="al desk rescap">
<Identity Name="Example.ReleaseTool" Publisher="CN=Example" Version="0.4.6.0" ProcessorArchitecture="x64"/>
<Dependencies><TargetDeviceFamily Name="Windows.Desktop" MinVersion="10.0.19041.0"/></Dependencies>
<Applications><Application Id="Cli" Executable="Tool.exe" EntryPoint="Windows.FullTrustApplication"{attr}>
<Extensions><al:Extension Category="windows.appExecutionAlias">
<al:AppExecutionAlias desk:Subsystem="{subsystem}"><al:ExecutionAlias Alias="tool.exe"/></al:AppExecutionAlias>
</al:Extension></Extensions>
</Application></Applications>
<Capabilities><rescap:Capability Name="runFullTrust"/></Capabilities></Package>'''.encode()


class MSIXReliability(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.stage = self.root / 'Source'
        self.stage.mkdir()
        (self.stage / 'Tool.exe').write_bytes(b'not executed')
        self.manifest = self.stage / 'AppxManifest.xml'
        self.manifest.write_bytes(manifest(multiple='true'))
        self.out = self.root / 'Durable output folder'
        self.out.mkdir()
        self.sdk = self.root / 'makeappx.exe'
        self.sdk.touch()

    @staticmethod
    def fixture_packer(_sdk, stage, package):
        with ZipFile(package, 'w') as archive:
            for file in stage.rglob('*'):
                if file.is_file():
                    archive.write(file, file.relative_to(stage).as_posix())
            for name in ('AppxBlockMap.xml', '[Content_Types].xml'):
                archive.writestr(name, 'test fixture')

    def test_preflight_rejects_console_alias_without_true_multiple_instance_flag(self):
        packer = Mock()
        for multiple in (None, 'false'):
            with self.subTest(multiple=multiple):
                self.manifest.write_bytes(manifest(multiple=multiple))
                with self.assertRaisesRegex(ValueError, r'Console AppExecutionAlias in Application Cli.*SupportsMultipleInstances="true"'):
                    msix_store.build(self.stage, self.sdk, self.out, packer)
        packer.assert_not_called()
        self.assertFalse(list(self.out.iterdir()))

    def test_console_alias_accepts_qualified_true_and_gui_needs_no_multiple_instance_flag(self):
        msix_store.parse_manifest(manifest(multiple='true'))
        msix_store.parse_manifest(manifest(subsystem='windows'))

    def test_new_build_folder_is_unique_and_never_created_inside_source(self):
        for invalid in (self.stage, Path('relative')):
            with self.assertRaises(ValueError):
                msix_store.new_build_folder(self.stage, invalid)
        first = msix_store.new_build_folder(self.stage, self.out)
        second = msix_store.new_build_folder(self.stage, self.out)
        self.assertNotEqual(first, second)
        self.assertEqual(first.parent, self.out.resolve())
        self.assertEqual(second.parent, self.out.resolve())

    def test_menu_24_build_respects_selected_folder_and_prints_readback(self):
        build = functools.partial(msix_store.build, packer=self.fixture_packer)
        output = io.StringIO()
        inputs = ('24', '3', str(self.stage), '', str(self.out),
                  'BUILD UNSIGNED MSIX', '0', '0')
        windows = SimpleNamespace(name='nt', walk=os.walk)
        with patch.object(msix_store, 'os', windows), patch.object(msix_store, 'build', build), \
             patch.object(msix_store, 'default_sdk', return_value=self.sdk), \
             patch.object(cli, 'recent_repo', return_value=None), \
             patch('builtins.input', side_effect=inputs), contextlib.redirect_stdout(output):
            self.assertEqual(cli.main([]), 0)
        package, = self.out.glob('DPB-MSIX-*/Store-Candidate-UNSIGNED.msix')
        report = json.loads((package.parent / 'MSIX-Verification.json').read_text())
        self.assertEqual(report['staged_members_verified'], 2)
        self.assertFalse(report['signature_entry_present'])
        self.assertIn(str(package.resolve()), output.getvalue())
        self.assertIn(report['package_sha256'], output.getvalue())
        self.assertEqual(msix_store.inspect(package, report['package_sha256'])['expected_hash_status'], 'MATCH')

    def test_native_pack_loads_the_inbox_security_module_and_checks_signer_before_pack(self):
        with patch.object(msix_store, 'os', SimpleNamespace(name='nt')), \
             patch.object(windows_local_runner, 'checked') as checked:
            msix_store.native_pack(self.sdk, self.stage, self.out / 'x.msix')
        script, args = checked.call_args.args
        self.assertIn(r"Join-Path $PSHOME 'Modules\Microsoft.PowerShell.Security\Microsoft.PowerShell.Security.psd1'", script)
        self.assertIn('Import-Module -Name $security -ErrorAction Stop', script)
        self.assertLess(script.index('Microsoft.PowerShell.Security\\Get-AuthenticodeSignature'),
                        script.index('Status -ne'))
        self.assertLess(script.index('Microsoft Corporation'), script.index('& $a[0] pack'))
        self.assertEqual(args[0], str(self.sdk))

    def test_powershell_module_search_isolated_from_inherited_shell_without_mutating_env(self):
        system = self.root / 'WindowsPowerShell' / 'v1.0' / 'powershell.exe'
        inherited = {'PsModulePath': 'PowerShell 7 modules', 'PSMODULEPATH': 'other', 'SystemRoot': 'Windows'}
        child = windows_local_runner.powershell_env(system, ['a path'], inherited)
        self.assertEqual([k for k in child if k.casefold() == 'psmodulepath'], ['PSModulePath'])
        self.assertEqual(child['PSModulePath'], str(system.parent / 'Modules'))
        self.assertEqual(json.loads(child['DBP_LOCAL_ARGS']), {'values': ['a path']})
        self.assertEqual(inherited['PsModulePath'], 'PowerShell 7 modules')
