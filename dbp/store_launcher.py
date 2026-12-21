"""Build an optional unsigned Windows shortcut EXE for a manually checked Store listing."""
from dataclasses import dataclass, asdict
from pathlib import Path
import os
import subprocess
import tempfile
from urllib.error import URLError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

from .distribution_center import (CenterError, ask, choose, now, prompt_path,
                                  release, require, token)
from .static_tools import sha


@dataclass(frozen=True)
class StoreListing:
    product_id: str
    version: str

    @property
    def web(self):
        return 'https://apps.microsoft.com/detail/' + self.product_id

    @property
    def uri(self):
        return 'ms-windows-store://pdp/?ProductId=' + self.product_id


def listing(profile):
    channel = profile['channels'].get('store', {})
    ident = token(channel.get('id', ''), r'[A-Za-z0-9]{8,20}',
                  'Set the Microsoft Store Product ID in Add or edit a distribution channel first.')
    return StoreListing(ident.upper(), release(channel.get('version') or profile['meta']['version']))


def live(listing, channel):
    record = channel.get('store_live')
    return isinstance(record, dict) and bool(record.get('checked_at')) and all(
        record.get(key) == value for key, value in asdict(listing).items()
    )


def launcher_source(item):
    # Only a validated Store ID is interpolated; no profile-controlled URL or code.
    token(item.product_id, r'[A-Z0-9]{8,20}', 'Invalid Microsoft Store Product ID.')
    return '''using System;
using System.ComponentModel;
using System.Diagnostics;
using System.Windows.Forms;
class StoreListingLauncher {
    static bool Open(string url) {
        try {
            Process.Start(new ProcessStartInfo(url) { UseShellExecute = true });
            return true;
        } catch (Win32Exception) { return false; }
          catch (InvalidOperationException) { return false; }
    }
    [STAThread]
    static void Main() {
        if (!Open("STORE_URI") && !Open("STORE_WEB")) {
            MessageBox.Show("Open this listing manually: STORE_WEB", "Microsoft Store",
                MessageBoxButtons.OK, MessageBoxIcon.Information);
        }
    }
}
'''.replace('STORE_URI', item.uri).replace('STORE_WEB', item.web)


def windows_compiler():
    require(os.name == 'nt', 'Build the launcher on Windows. The public Store link works without an EXE.')
    root = Path(os.environ.get('SystemRoot', ''))
    require(root.is_absolute(), 'Could not locate the Windows .NET Framework compiler.')
    for framework in ('Framework64', 'Framework'):
        compiler = root / 'Microsoft.NET' / framework / 'v4.0.30319' / 'csc.exe'
        if compiler.is_file():
            return compiler
    raise CenterError('The Windows .NET Framework C# compiler was not found. Use the Store link instead.')


def build(profile, output_parent, approval):
    item = listing(profile)
    require(live(item, profile['channels']['store']),
            'Mark this exact Store listing as live before building its launcher.')
    require(approval == 'BUILD STORE LAUNCHER', 'Launcher build was not authorized.')
    compiler = windows_compiler()
    parent = Path(output_parent).resolve()
    require(parent.is_dir() and not str(parent).startswith(('\\\\', '//')),
            'Choose an existing local output folder.')
    name = 'Open-Microsoft-Store-' + item.product_id + '.exe'
    destination = parent / name
    require(not destination.exists() and not destination.is_symlink(),
            'This launcher already exists. Choose another output folder.')
    with tempfile.TemporaryDirectory(prefix='DPB-Store-Launcher-') as work:
        staging = Path(work)
        (staging / 'Launcher.cs').write_text(launcher_source(item), encoding='utf-8')
        try:
            completed = subprocess.run(
                [str(compiler), '/nologo', '/noconfig', '/target:winexe',
                 '/reference:System.dll', '/reference:System.Windows.Forms.dll',
                 '/out:' + name, 'Launcher.cs'],
                cwd=staging, capture_output=True, timeout=60, check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise CenterError('The Windows launcher compiler could not complete.') from exc
        candidate = staging / name
        require(completed.returncode == 0 and candidate.is_file(), 'The Windows compiler did not create a launcher.')
        data = candidate.read_bytes()
        require(data[:2] == b'MZ' and len(data) > 64, 'The compiler output was not a Windows executable.')
        # Exclusive creation avoids overwriting an existing launcher.
        try:
            with destination.open('xb') as handle:
                try:
                    handle.write(data)
                except OSError:
                    handle.close()
                    destination.unlink(missing_ok=True)
                    raise
        except OSError as exc:
            raise CenterError('Could not write a new launcher in the selected folder.') from exc
    return destination


WEB_INSTALLER_LIMIT = 20 * 1024 * 1024


def microsoft_https(url):
    fields = urlsplit(url)
    host = fields.hostname or ''
    return (fields.scheme == 'https' and fields.username is None and
            fields.password is None and fields.port in (None, 443) and
            (host == 'microsoft.com' or host.endswith('.microsoft.com')))


class MicrosoftRedirects(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        require(microsoft_https(newurl), 'Microsoft redirected outside its HTTPS download domain.')
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def fetch_web_installer(item, stage):
    token(item.product_id, r'[A-Z0-9]{8,20}', 'Invalid Microsoft Store Product ID.')
    url = 'https://get.microsoft.com/installer/download/' + item.product_id
    try:
        opener = build_opener(MicrosoftRedirects())
        with opener.open(Request(url, headers={'User-Agent': 'DistributionPackageBuilder'}), timeout=20) as remote:
            require(microsoft_https(remote.geturl()), 'Unexpected installer download address.')
            with stage.open('xb') as dest:
                total = 0
                while True:
                    chunk = remote.read(64 * 1024)
                    if not chunk:
                        break
                    total += len(chunk)
                    require(total <= WEB_INSTALLER_LIMIT, 'The Web Installer exceeded the download size limit.')
                    dest.write(chunk)
    except (OSError, URLError, ValueError) as exc:
        raise CenterError('Could not download a Web Installer from Microsoft for this product.') from exc


def verify_web_installer(stage):
    # PowerShell inspects the file; it never runs the downloaded EXE.
    root = Path(os.environ.get('SystemRoot', ''))
    shell = root / 'System32' / 'WindowsPowerShell' / 'v1.0' / 'powershell.exe'
    require(root.is_absolute() and shell.is_file(), 'Windows PowerShell is required to verify the installer.')
    script = (
        "$ErrorActionPreference = 'Stop'; "
        "$sig = Get-AuthenticodeSignature -LiteralPath $env:DPB_VERIFY_STORE_EXE; "
        "if ($sig.Status -ne 'Valid' -or "
        r"$sig.SignerCertificate.Subject -notmatch '(?:^|,\s*)CN=Microsoft Corporation(?:,|$)') { exit 1 }"
    )
    try:
        result = subprocess.run([str(shell), '-NoLogo', '-NoProfile', '-NonInteractive', '-Command', script],
            cwd=stage.parent, env={**os.environ, 'DPB_VERIFY_STORE_EXE': str(stage)},
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise CenterError('Windows could not verify the installer signature.') from exc
    require(result.returncode == 0, 'The download did not have a valid Microsoft Corporation signature.')


def save_web_installer(profile, output_parent, approval):
    item = listing(profile)
    require(live(item, profile['channels']['store']),
            'Mark this exact Store listing as live before downloading its Web Installer.')
    require(approval == 'SAVE STORE INSTALLER', 'Web Installer download was not authorized.')
    require(os.name == 'nt', 'Save the Web Installer on Windows so its signature can be verified.')
    parent = Path(output_parent).resolve()
    require(parent.is_dir() and not str(parent).startswith(('\\\\', '//')), 'Choose an existing local output folder.')
    name = 'Microsoft-Store-Web-Installer-' + item.product_id + '.exe'
    dest = parent / name
    require(not dest.exists() and not dest.is_symlink(),
            'This installer already exists. Choose another output folder.')
    with tempfile.TemporaryDirectory(prefix='DPB-Web-Installer-') as work:
        stage = Path(work) / name
        fetch_web_installer(item, stage)
        data = stage.read_bytes()
        require(len(data) > 64 and data[:2] == b'MZ', 'Microsoft did not return a Windows executable.')
        verify_web_installer(stage)
        try:
            with dest.open('xb') as handle:
                try:
                    handle.write(data)
                except OSError:
                    handle.close()
                    dest.unlink(missing_ok=True)
                    raise
        except OSError as exc:
            raise CenterError('Could not write a new Web Installer in the selected folder.') from exc
    return dest


def menu(profile):
    item = listing(profile)
    channel = profile['channels']['store']
    print(f'Microsoft Store | {item.product_id} | recorded release {item.version}')
    print(item.web)
    is_live = live(item, channel)
    print('Live: confirmed by you, not checked by DPB.' if is_live else
          'Not marked live. Check the public listing in the intended market first.')
    options = [('mark', 'Mark public Store listing as live')]
    if is_live:
        options.extend([('build', 'Create Windows Store launcher EXE'),
                        ('clear', 'Clear the live confirmation'),
                        ('installer', 'Save Microsoft Store Web Installer')])
    action = choose(options)
    if action == 'mark':
        phrase = 'MARK LIVE ' + item.product_id
        print('Confirm only if the intended public listing offers this release. Partner Center approval alone is not enough.')
        if ask(f'Type {phrase} to save your confirmation: ') == phrase:
            channel['store_live'] = {**asdict(item), 'checked_at': now()}
            print('Saved your live confirmation. No listing was changed.')
    elif action == 'clear':
        if ask('Type CLEAR LIVE to remove your confirmation: ') == 'CLEAR LIVE':
            channel.pop('store_live', None)
            print('Live confirmation cleared. Existing launcher files were not removed.')
    elif action == 'build':
        folder = prompt_path('Launcher output folder', directory=True)
        if folder is None:
            return
        print('Creates an unsigned shortcut EXE, not an installer. It opens this Store page when run.')
        if ask('Type BUILD STORE LAUNCHER to create it locally: ') != 'BUILD STORE LAUNCHER':
            return
        output = build(profile, folder, 'BUILD STORE LAUNCHER')
        print('Created unsigned Store launcher: ' + str(output))
        print('SHA-256: ' + sha(output))
        print('Nothing was installed, opened or published. The Store serves the version currently available.')

    elif action == 'installer':
        folder = prompt_path('Installer output folder', directory=True)
        if folder is None:
            return
        print('Downloads the Microsoft-signed mini installer for this listing. DPB does not run it.')
        phrase = 'SAVE STORE INSTALLER'
        if ask(f'Type {phrase} to download it: ') != phrase:
            return
        output = save_web_installer(profile, folder, phrase)
        print('Saved to folder: ' + str(output.parent))
        print('Installer file: ' + output.name)
        print('SHA-256: ' + sha(output))
        print('Microsoft signature verified. Nothing was installed or published.')
