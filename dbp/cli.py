"""Numbered-menu interface plus automation-friendly non-interactive subcommands."""
from __future__ import annotations
import argparse
import json
import os
import shutil
import sys
import subprocess
from pathlib import Path
from . import VERSION
from .ai_bridge import (ai_status, create_request, invoke_trusted_adapter,
                        read_response, set_ai_folder)
from .builders import build_npm, build_zip, verify_artifact
from .core import GPBError, analyze, npm_command, validate_repo
from .github_signing import GITHUB_SIGNING_NOTE
from .gitops import commit_worktree, create_draft_release, prepare_worktree
from .publisher import npm_publish_preview, publish_npm
from .settings import recent_repo, remember_repo
from .safety import make_contract, functional_contract, package_version_status
from .bootstrap import bootstrap_preview, bootstrap_show, bootstrap_validate, BOOTSTRAP_FILE
from .windows_release import preview_windows_draft, create_windows_draft
from .windows_ghcr import preview_ghcr, publish_ghcr
from .windows_distribution import (recommend_names, msix_plan, build_distribution_zip,
                                   prepare_prebuilt_exe, build_unsigned_msix,
                                   default_prepared_folder)
from .catalogue_bridge import (CatalogueBridgeError, locate_catalogue, configure_root,
                               dependency_status, review_with_catalogue, manual_fallback)
from .ecosystem import (CATALOGUE_NOTICE, PROJECTSHELL_RELEASES, prepared_folder_default,
                        remember_distribution_folder, projectshell_profiles,
                        rename_preview, save_rename_preview)
from .actions import (preview_actions, show_actions_preview, prepare_actions_worktree, commit_actions_worktree,
                      push_actions_review, trigger_workflow, workflow_status,
                      PUBLISH_FILE, VERIFY_FILE)

BANNER = "Distribution Package Builder | Safety DU05UDE13 | CLI v" + VERSION


def as_pretty(data):
    print(json.dumps(data, indent=2, ensure_ascii=False))


def _version_probe(command, label):
    if not command:
        return {'status': 'missing'}
    try:
        from .core import call
        result = call(command + ['--version'], timeout=12)
        if result.returncode:
            return {'status': 'unhealthy', 'detail': (result.stderr or result.stdout)[-400:]}
        return {'status': 'working', 'version': result.stdout.strip().splitlines()[0][:100]}
    except (GPBError, IndexError) as exc:
        return {'status': 'unhealthy', 'detail': str(exc)}


def doctor():
    node_path = shutil.which('node.exe' if sys.platform == 'win32' else 'node')
    node_info = _version_probe([node_path], 'node') if node_path else {'status': 'missing'}
    npm_shell = shutil.which('npm')
    try:
        npm_launch = npm_command()
        npm_info = _version_probe(npm_launch, 'npm')
        npm_launch_description = ('node + npm-cli.js' if len(npm_launch) == 2 else 'native command')
        npm_info['launcher'] = npm_launch_description
    except GPBError as exc:
        npm_info = {'status': 'missing', 'detail': str(exc)}
    npm_info['shell_resolution'] = npm_shell or 'not found'
    # Distinguish GPB's safe bundled npm launcher from a conflicting global npm.
    if sys.platform == 'win32' and npm_shell and node_path:
        shim_path = Path(npm_shell)
        global_cli = shim_path.parent / 'node_modules' / 'npm' / 'bin' / 'npm-cli.js'
        bundled_cli = Path(npm_launch[1]) if 'npm_launch' in locals() and len(npm_launch) == 2 else None
        if global_cli.is_file() and (bundled_cli is None or global_cli.resolve() != bundled_cli.resolve()):
            npm_info['shell_command_health'] = _version_probe([node_path,str(global_cli)], 'global npm')
            if npm_info['shell_command_health']['status'] != 'working':
                npm_info['compatibility_warning'] = ('Global npm is incompatible with the active Node.js. '
                    'DBP uses its selected bundled npm launcher; do not run a broken global npm.')
    if node_info.get('status') == 'working':
        import re
        match = re.search(r'v?(\d+)\.', node_info.get('version',''))
        if match and int(match.group(1)) < 20:
            npm_info['node_recommendation'] = ('Node.js version is older than 20; do not auto-upgrade. '
                'Use a separately tested, supported Node.js installation for new npm tooling.')
    if sys.platform == 'win32' and npm_shell and len(npm_launch if 'npm_launch' in locals() else []) == 2:
        npm_info['note'] = ('DBP launches bundled npm through node + npm-cli.js. '
                            'A global npm command on PATH can differ and may require a newer Node.js version.')
    gh_path = shutil.which('gh')
    gh_info = _version_probe([gh_path], 'gh') if gh_path else {'status':'missing'}
    # Read-only; never return credential contents, only scope names and guidance.
    if gh_path and gh_info.get('status') == 'working':
        from .core import call
        try:
            auth = call([gh_path, 'auth', 'status'], timeout=12)
            output = (auth.stdout or '') + '\n' + (auth.stderr or '')
            import re
            scope_match = re.search(r'Token scopes:\s*([^\r\n]+)', output)
            scopes = sorted(set(re.findall(r"[A-Za-z]+(?::[A-Za-z]+)?", scope_match.group(1)))) if scope_match else []
            gh_info['authenticated'] = auth.returncode == 0
            gh_info['read_packages_scope'] = 'read:packages' in scopes if scope_match else None
            gh_info['auth_guidance'] = ('For private package REST queries, use gh auth refresh -h github.com -s read:packages.'
                                        ' GitHub Actions uses its own workflow-scoped GITHUB_TOKEN.')
        except GPBError:
            gh_info['auth_guidance'] = 'Could not check gh authentication. Read-only registry checks will fail closed.'
    ai = ai_status()
    ai['integration'] = 'optional external directory; no bundled AI model'
    ai['protocol'] = 'gpb-ai-v1'
    return {'version': VERSION, 'python':sys.version.split()[0],
            'git': 'available' if shutil.which('git') else 'missing',
            'node': node_info, 'npm': npm_info,
            'gh': gh_info,
            'github_actions': {'runtime':'Node 24', 'checkout':'v6.0.2 (pinned full SHA)',
                               'setup_node':'v6.0.0 (pinned full SHA)', 'project_node':'22',
                               'runner_requirement':'Node 24-compatible GitHub Actions runner; hosted ubuntu-latest supported',
                               'note':'The Actions runtime is separate from local Node/npm. Existing GitHub workflows are not updated by installing GPB.'},
            'ai': ai,
            'note': 'Diagnostics never install tools, authenticate to GitHub, or execute AI code.'}


def plan(repo):
    assessment, _ = analyze(repo)
    return assessment.as_dict()


def _approve(enabled, message):
    if not enabled:
        raise GPBError(message + ' requires --approve or interactive confirmation.')


def parser():
    p = argparse.ArgumentParser(description=BANNER)
    p.add_argument('--repo', help='Local repository directory (required for project actions)')
    p.add_argument('--licenses', action='store_true', help='Display the application licenses and notices')
    sub = p.add_subparsers(dest='command')
    migration = sub.add_parser('settings-migration', help='Preview or explicitly migrate legacy repository preference')
    migration.add_argument('--approve', action='store_true')
    sub.add_parser('doctor', help='Inspect available tools and AI connection')
    sub.add_parser('ndlog-check', help='Explicit NDlog session smoke test')
    sub.add_parser('ecosystem-status', help='Read-only optional ecosystem readiness report')
    deps = sub.add_parser('dependencies', help='Read-only build prerequisite checks and Catalogue preview')
    deps.add_argument('action', choices=['status', 'review', 'recheck', 'link', 'manual'])
    deps.add_argument('--catalogue', help='Existing Catalogue root, required for link; optional for preview')
    scan = sub.add_parser('scan', help='Read-only deterministic project assessment')
    scan.add_argument('--json', action='store_true', help='Output as JSON (default also prints JSON)')
    sub.add_parser('plan', help='Generate a non-AI packaging plan in terminal')
    build = sub.add_parser('build', help='Build a local artifact outside the source repository')
    build.add_argument('format', choices=['zip','npm'])
    build.add_argument('--out', required=True, help='Artifact output directory outside repository')
    build.add_argument('--approve', action='store_true', help='Acknowledge explicit local build authorization')
    self_release = sub.add_parser('self-release', help='Prepare and review DPB locally; no upload')
    self_release.add_argument('action', choices=['prepare'])
    self_release.add_argument('--resume', help='Recheck a completed DPB-Guided folder without rebuilding')
    self_release.add_argument('--checks', action='store_true',
                              help='Offer local privacy, Defender and packaged smoke checks (Windows)')
    readiness = sub.add_parser('market-readiness', help='Offline release evidence; never publishes')
    readiness.add_argument('files', nargs='+', help='One to eight exact local release files')
    readiness.add_argument('--out', help='New redacted JSON report file')
    readiness.add_argument('--compare', help='Check exact files against a local readiness report')
    sub.add_parser('privacy-settings', help='Review local repository history preferences')
    ver = sub.add_parser('verify', help='Verify saved artifact manifest + SHA-256')
    ver.add_argument('manifest')
    ai = sub.add_parser('ai', help='Manage a separate external AI adapter')
    ai.add_argument('action', choices=['status','set-folder','request','read-response','invoke'])
    ai.add_argument('--folder')
    ai.add_argument('--file', help='Request output or response input')
    ai.add_argument('--request', help='Existing request JSON file for adapter invocation')
    ai.add_argument('--approve', action='store_true')
    git = sub.add_parser('git', help='Prepare or commit an isolated Git worktree')
    git.add_argument('action', choices=['prepare','commit'])
    git.add_argument('--worktree', required=True)
    git.add_argument('--branch')
    git.add_argument('--message', default='docs: add guided package proposal')
    git.add_argument('--approve', action='store_true')
    release = sub.add_parser('release', help='Create an authenticated DRAFT GitHub Release',
                             epilog=GITHUB_SIGNING_NOTE)
    release.add_argument('--manifest', required=True)
    release.add_argument('--owner-repo', required=True)
    release.add_argument('--tag', required=True)
    release.add_argument('--notes', required=True)
    release.add_argument('--approve', action='store_true')
    pub = sub.add_parser('npm-publish', help='Review or explicitly publish a verified npm tarball to GitHub Packages')
    pub.add_argument('--manifest', required=True)
    pub.add_argument('--owner-repo', required=True)
    pub.add_argument('--approve', action='store_true')
    pub.add_argument('--confirm', help='Exact @scope/name@version required for live publication')
    actions = sub.add_parser('actions', help='Preview, stage, commit, dispatch, or inspect GitHub Actions workflows',
                             epilog=GITHUB_SIGNING_NOTE)
    actions.add_argument('action', choices=['preview','show','prepare','commit','push-review','trigger','status','version-check','audit'])
    actions.add_argument('--owner-repo')
    actions.add_argument('--out', help='New preview output directory')
    actions.add_argument('--api-test', help='Declarative functional API test JSON (required for new previews)')
    actions.add_argument('--plan', help='Existing preview plan JSON file')
    actions.add_argument('--worktree', help='Isolated worktree directory')
    actions.add_argument('--branch', help='Review branch (starts with gpb/actions-)')
    actions.add_argument('--message', default='ci: add GPB guided package workflows')
    actions.add_argument('--workflow', default=PUBLISH_FILE)
    actions.add_argument('--confirm', help='Exact package@version for dispatch, or branch for push-review')
    actions.add_argument('--run-id', type=int)
    actions.add_argument('--approve', action='store_true')
    windows = sub.add_parser('windows', help='Optional Windows distribution builder: ZIP, prebuilt EXE, MSIX')
    windows.add_argument('action', choices=['names','plan','zip','exe','msix'])
    windows.add_argument('--app-dir', required=True, help='Prepared, reviewed application folder (not arbitrary source)')
    windows.add_argument('--entry', help='Relative Windows x64 entry EXE inside prepared app folder')
    windows.add_argument('--name', help='Owner-reviewed application display name')
    windows.add_argument('--purpose', default='', help='Optional descriptive phrase for name suggestions')
    windows.add_argument('--version', default='1.0.0')
    windows.add_argument('--out', help='Output folder outside app folder')
    windows.add_argument('--approve', action='store_true', help='Explicit local build/copy approval, NEVER publication')
    windows.add_argument('--standalone-confirmed', action='store_true',
                         help='Owner confirms existing EXE is standalone and needs no companion runtime files')
    windows.add_argument('--identity', help='Exact Microsoft Partner Center Identity/Name')
    windows.add_argument('--publisher', help='Exact Partner Center Identity/Publisher (CN=...)')
    windows.add_argument('--publisher-display', help='Official publisher display name')
    windows.add_argument('--logo44', help='Relative path to Square44x44 PNG')
    windows.add_argument('--logo50', help='Relative path to 50x50 package PNG')
    windows.add_argument('--logo150', help='Relative path to Square150x150 PNG')
    windows.add_argument('--makeappx', help='Explicit reviewed Windows SDK MakeAppx.exe path (no automatic install)')
    ghcr = sub.add_parser('windows-ghcr', help='DBP Windows ZIP/EXE/unsigned MSIX GHCR OCI publishing')
    ghcr.add_argument('action', choices=['preview', 'publish'])
    ghcr.add_argument('--manifests', nargs=3, required=True,
                      help='One DBP manifest each for ZIP, EXE and unsigned MSIX')
    ghcr.add_argument('--owner-repo', required=True, help='Source GitHub owner/repository')
    ghcr.add_argument('--package', required=True, help='Lowercase GHCR package name')
    ghcr.add_argument('--tag', required=True, help='Unique, never-used GHCR test tag')
    ghcr.add_argument('--source-sha', required=True, help='Claimed reviewed Git SHA')
    ghcr.add_argument('--approve', action='store_true', help='Required for registry upload')
    ghcr.add_argument('--confirm', help='Exact ghcr.io/owner/package:tag reference')
    winrelease = sub.add_parser('windows-release', help='Guarded ZIP/EXE/MSIX GitHub DRAFT release (not GHCR)',
                                    epilog=GITHUB_SIGNING_NOTE)
    winrelease.add_argument('action', choices=['preview', 'draft'])
    winrelease.add_argument('--manifests', nargs=3, required=True,
                            help='Exactly one ZIP, EXE and unsigned MSIX .manifest.json')
    winrelease.add_argument('--owner-repo', required=True)
    winrelease.add_argument('--tag', required=True, help='EXISTING source-pinned Git tag')
    winrelease.add_argument('--source-sha', required=True, help='Reviewed 40-character Git commit SHA')
    winrelease.add_argument('--notes', required=True, help='Existing release notes text file')
    winrelease.add_argument('--require-verified-tag-object', metavar='SHA',
                            help='Require GitHub to verify the reviewed annotated tag object and source commit')
    winrelease.add_argument('--approve', action='store_true')
    winrelease.add_argument('--confirm', help='Exact owner/repo@tag required for remote draft creation')
    bootstrap = sub.add_parser('bootstrap', help='Create/view review-only first-time package bootstrap workflow')
    bootstrap.add_argument('action', choices=['preview','show','audit','validate'])
    bootstrap.add_argument('--owner-repo')
    bootstrap.add_argument('--out', help='Fresh output directory outside repository')
    bootstrap.add_argument('--api-test', help='Functional API JSON test contract')
    bootstrap.add_argument('--plan', help='Existing bootstrap plan JSON')
    bootstrap.add_argument('--check-remote', action='store_true', help='Optional explicit read-only GitHub API package/repo checks (never publishes)')
    consolidated = sub.add_parser('consolidated', help='Read-only and local consolidated technical examinations; no publication')
    consolidated.add_argument('--steps', default='all', help='all, numbers, or ranges 1-10')
    consolidated.add_argument('--catalogue', help='Existing Nathan Catalogue folder for dependency examination')
    consolidated.add_argument('--confirm', required=True, help='Exact RUN TECHNICAL EXAMINATIONS confirmation')
    finalization = sub.add_parser('finalization', help='Historical evidence, progress and current-plan review packet; no publication')
    finalization.add_argument('action', choices=['status','run','packet'])
    finalization.add_argument('--receipt', help='Exact local consolidated/checkpoint receipt')
    finalization.add_argument('--steps', default='all')
    finalization.add_argument('--catalogue')
    finalization.add_argument('--confirm')
    execution = sub.add_parser('execution', help='Reviewed ProjectShell GitHub Release and GHCR execution candidate')
    execution.add_argument('action', choices=['signer','templates','validate','publish','recover'])
    execution.add_argument('--destination', choices=['github-release','ghcr'], default='github-release')
    for flag in ('report','signature','reviewer-key','fingerprint','expected-plan-sha256','expected-report-sha256','confirm','checkpoint'):
        execution.add_argument('--'+flag)
    return p


def run_args(args):
    if args.command == "ecosystem-status":
        from .ecosystem_status import readiness
        return readiness()
    if args.command == "settings-migration":
        from .settings import migrate_legacy_settings
        return migrate_legacy_settings(approve=args.approve)
    if args.command == 'execution':
        from . import safety_v37 as execution
        from .distribution_safety import SafetyError
        try:return execution.cli(args)
        except (SafetyError, KeyError, subprocess.SubprocessError) as exc:raise GPBError('Execution blocked; inspect review or remote state before retrying: '+type(exc).__name__) from None
    if args.command == 'finalization':
        from . import safety_v36 as f
        from .distribution_safety import SafetyError
        try:
            if args.action == 'status': return f.historical(args.receipt or f.latest())
            phrase='PREPARE FORMAL REVIEW PACKET' if args.action=='packet' else 'RUN TECHNICAL EXAMINATIONS'
            if args.confirm!=phrase: raise SafetyError('Exact confirmation required')
            root=args.repo or f.old.discovery.p.native.profile.load_profile()
            if args.action=='packet': return f.review_packet(root,args.receipt or f.latest())
            steps=f.old.parse_selection(args.steps)
            if 5 in steps and not args.catalogue: raise SafetyError('Catalogue folder required for examination 5')
            return f.run_selected(root,steps,args.catalogue,args.receipt)
        except SafetyError as exc: raise GPBError(str(exc)) from None
    if args.command == 'consolidated':
        from . import safety_v35 as consolidated
        from .distribution_safety import SafetyError
        try:
            if args.confirm != 'RUN TECHNICAL EXAMINATIONS': raise SafetyError('Explicit technical examination approval required')
            steps=consolidated.parse_selection(args.steps)
            if 5 in steps and not args.catalogue: raise SafetyError('Catalogue folder required for examination 5')
            return consolidated.run_selected(args.repo or consolidated.discovery.p.native.profile.load_profile(),steps,args.catalogue)
        except SafetyError as exc: raise GPBError(str(exc)) from None
    if args.command == 'windows-ghcr':
        if args.action == 'preview':
            return preview_ghcr(args.manifests, args.owner_repo, args.package,
                                args.tag, args.source_sha)
        _approve(args.approve, 'Publishing three Windows files to GHCR')
        return publish_ghcr(args.manifests, args.owner_repo, args.package,
                            args.tag, args.source_sha, args.confirm or '')
    if args.command == 'windows-release':
        if args.action == 'preview':
            preview = preview_windows_draft(args.manifests, args.owner_repo,
                                            args.tag, args.source_sha, args.notes)
            if args.require_verified_tag_object:
                preview['signature_review'] = {
                    'policy': 'strict', 'reviewed_tag_object': args.require_verified_tag_object,
                    'status': 'not_checked_in_preview',
                }
            return preview
        _approve(args.approve, 'Creating source-pinned GitHub draft with three Windows assets')
        return create_windows_draft(args.manifests, args.owner_repo,
                                    args.tag, args.source_sha, args.notes,
                                    args.confirm or '', required_tag_object=args.require_verified_tag_object)
    if args.command == 'dependencies':
        if args.action in ('status', 'recheck'):
            return {'catalogue': locate_catalogue(), 'dependencies': dependency_status(),
                    'note': 'Local read-only check. Versions/publishers require separate verification.'}
        if args.action == 'manual':
            return {'instructions': manual_fallback()}
        if args.action == 'link':
            if not args.catalogue:
                raise CatalogueBridgeError('--catalogue must name an existing Catalogue application folder.')
            return {'linked_root': str(configure_root(args.catalogue)), 'no_installation': True}
        return review_with_catalogue(args.catalogue)
    if args.command == 'windows':
        name = args.name or Path(args.app_dir).name
        if args.action == 'names':
            return recommend_names(args.app_dir, args.purpose)
        if not args.entry:
            raise GPBError('Windows distribution requires a compiled --entry App.exe relative to --app-dir.')
        if args.action == 'plan':
            return {'naming': recommend_names(args.app_dir, args.purpose),
                    'msix': msix_plan(args.app_dir, name, args.version, args.entry,
                                      args.identity, args.publisher, args.publisher_display,
                                      args.logo44, args.logo50, args.logo150)}
        _approve(args.approve, 'Creating a local Windows distribution')
        if not args.out:
            raise GPBError('Windows distribution build requires --out outside application folder.')
        if args.action == 'zip':
            return build_distribution_zip(args.app_dir, args.out, name, args.version, args.entry)
        if args.action == 'exe':
            return prepare_prebuilt_exe(args.app_dir, args.out, name, args.version,
                                        args.entry, args.standalone_confirmed)
        if not args.makeappx:
            raise GPBError('MSIX requires --makeappx pointing to installed Windows SDK MakeAppx.exe. '
                           'Review missing SDK tools through Nathan\'s Catalogue; GPB never installs them.')
        return build_unsigned_msix(args.app_dir, args.out, name, args.version, args.entry,
                                   identity=args.identity or '', publisher=args.publisher or '',
                                   publisher_display=args.publisher_display or '',
                                   logo44=args.logo44 or '', logo50=args.logo50 or '',
                                   logo150=args.logo150 or '', makeappx=args.makeappx)
    if args.command == 'bootstrap':
        if args.action == 'preview':
            if not args.repo or not args.owner_repo or not args.out or not args.api_test:
                raise GPBError('bootstrap preview requires --repo, --owner-repo, --out and --api-test.')
            return bootstrap_preview(args.repo, args.owner_repo, args.out, args.api_test)
        if not args.plan:
            raise GPBError('bootstrap show/audit/validate requires --plan.')
        if args.action == 'validate':
            return bootstrap_validate(args.plan, check_remote=args.check_remote)
        if args.check_remote:
            raise GPBError('--check-remote is only valid with bootstrap validate.')
        value = bootstrap_show(args.plan)
        return value['audit'] if args.action == 'audit' else value
    if args.command == 'actions':
        if args.action == 'preview':
            if not args.repo or not args.owner_repo or not args.out:
                raise GPBError('actions preview requires --repo, --owner-repo and --out.')
            return preview_actions(args.repo, args.owner_repo, args.out, args.api_test)
        if args.action == 'audit':
            if not args.plan:
                raise GPBError('actions audit requires --plan.')
            return show_actions_preview(args.plan)['permission_audit']
        if args.action == 'show':
            if not args.plan:
                raise GPBError('actions show requires --plan.')
            return show_actions_preview(args.plan)
        if args.action == 'prepare':
            _approve(args.approve, 'Preparing Actions worktree')
            if not args.plan or not args.worktree:
                raise GPBError('actions prepare requires --plan and --worktree.')
            return prepare_actions_worktree(args.plan, args.worktree, args.branch)
        if args.action == 'commit':
            _approve(args.approve, 'Committing Actions files')
            if not args.plan or not args.worktree:
                raise GPBError('actions commit requires --plan and --worktree.')
            return commit_actions_worktree(args.worktree, args.plan, args.message)
        if args.action == 'push-review':
            _approve(args.approve, 'Pushing Actions review branch')
            if not args.worktree or not args.owner_repo or not args.confirm:
                raise GPBError('actions push-review requires --worktree, --owner-repo and --confirm BRANCH.')
            return push_actions_review(args.worktree, args.owner_repo, args.confirm)
        if not args.repo or not args.owner_repo:
            raise GPBError('actions trigger/status requires --repo and --owner-repo.')
        if args.action == 'version-check':
            from .actions import _package
            name, version = _package(validate_repo(args.repo), args.owner_repo)
            return package_version_status(args.owner_repo, name, version)
        if args.action == 'trigger':
            _approve(args.approve, 'Dispatching GitHub Actions workflow')
            return trigger_workflow(args.repo, args.owner_repo, args.workflow, args.confirm or '', approve=True)
        return workflow_status(args.repo, args.owner_repo, args.workflow, run_id=args.run_id)
    if args.command == 'doctor':
        return doctor()
    if args.command == 'verify':
        return verify_artifact(args.manifest)
    if args.command == 'ai':
        if args.action == 'status':
            return ai_status()
        if args.action == 'set-folder':
            if not args.folder:
                raise GPBError('--folder must specify an existing AI engine directory.')
            return {'folder': str(set_ai_folder(args.folder)), 'adapter': ai_status()}
        if args.action == 'read-response':
            if not args.file:
                raise GPBError('--file is required.')
            return read_response(args.file)
        if args.action == 'invoke':
            _approve(args.approve, 'Executing external trusted code')
            if not args.request or not args.file:
                raise GPBError('--request and --file response path are required.')
            return invoke_trusted_adapter(args.request, args.file)
        if not args.repo or not args.file:
            raise GPBError('AI request requires --repo and --file.')
        return {'request': str(create_request(args.repo, args.file)), 'status': 'SAVED_FOR_FUTURE_ENGINE'}
    if args.command == 'git' and args.action == 'commit':
        _approve(args.approve, 'Git commit')
        return commit_worktree(args.worktree, args.message)
    if not args.repo:
        raise GPBError('Select a repository with --repo PATH or use interactive mode.')
    if args.command in {'scan','plan'}:
        return plan(args.repo)
    if args.command == 'build':
        _approve(args.approve, 'Building a package')
        return (build_zip if args.format == 'zip' else build_npm)(args.repo, args.out)
    if args.command == 'git' and args.action == 'prepare':
        _approve(args.approve, 'Preparing an isolated Git worktree')
        return prepare_worktree(args.repo, args.worktree, args.branch)
    if args.command == 'npm-publish':
        if args.approve:
            if not args.confirm:
                raise GPBError('Live npm publishing also requires --confirm @scope/name@version.')
            return publish_npm(args.repo, args.manifest, args.owner_repo, args.confirm)
        return npm_publish_preview(args.repo, args.manifest, args.owner_repo)
    if args.command == 'release':
        _approve(args.approve, 'Creating a GitHub draft release')
        return create_draft_release(args.repo, args.manifest, args.owner_repo, args.tag, args.notes)
    raise GPBError('Unsupported command.')


def _ask(prompt, fallback=None, strip_quotes=True):
    try:
        value = input(prompt).strip()
        if strip_quotes:
            value = value.strip('"')
    except (EOFError, KeyboardInterrupt):
        raise GPBError('Input cancelled.')
    return value or fallback


def _required(prompt: str, strip_quotes=True) -> str:
    value = _ask(prompt, strip_quotes=strip_quotes)
    if not value:
        raise GPBError('Nothing entered. Operation cancelled; returning to menu.')
    return value


def _required_local_repo_path(prompt: str) -> str:
    """Prevent common confusion between a GitHub owner/repo and a local path."""
    value = _required(prompt)
    if value.isdecimal():
        raise GPBError(f"'{value}' is a menu number, not a local folder. At 'Number:' select a menu item; here enter a local path (for example C:\\Example\\GPB-Bootstrap-Test).")
    import re
    if re.fullmatch(r'[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+', value):
        raise GPBError('That looks like a GitHub owner/repository, not a local folder. Enter a path such as C:\\Example\\GPB-Bootstrap-Test.')
    return value


def _required_github_repo(prompt: str) -> str:
    value = _required(prompt)
    import re
    if not re.fullmatch(r'[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+', value):
        raise GPBError('Expected GitHub owner/repository, for example NathanVarner27/gpb-bootstrap-test. Menu numbers and local folder paths are not valid here.')
    return value


def _required_bootstrap_plan(prompt: str) -> str:
    value = _required(prompt)
    if Path(value).name.lower() != 'gpb-bootstrap-plan.json':
        raise GPBError('Expected a gpb-bootstrap-plan.json FILE PATH, not a menu number or functional API contract. Choose submenu 13 or 14 at the Number: prompt first.')
    return value


def _required_contract_path(prompt: str) -> str:
    value = _required(prompt)
    if value.isdecimal() or Path(value).name.lower() == 'gpb-bootstrap-plan.json':
        raise GPBError('Expected a functional API contract JSON file path (for example gpb-api-test-015.json), not a menu number or bootstrap plan.')
    return value


def _confirm(word, summary):
    print('\n' + summary)
    return _ask(f'Type {word} to continue (anything else cancels): ') == word


def guided_actions_menu(selected):
    plan_path = None
    worktree = None
    owner_repo = None
    api_test_path = None
    while True:
        print('\n--- Guided GitHub Actions (no AI required; submenu 15) ---')
        print('Repository:', selected or '[not selected]')
        print(' 1. Generate publish + verification workflows (preview files only)')
        print(' 2. VIEW exact proposed workflow contents (read-only)')
        print(' 3. Prepare isolated Git review worktree (no commit)')
        print(' 4. Commit ONLY generated workflows locally')
        print(' 5. Push review branch (no main changes; open PR manually)')
        print(' 6. Trigger existing GitHub workflow (explicit approval)')
        print(' 7. Check GitHub workflow run status')
        print(' 8. External AI engine connection readiness')
        print(' 9. Create functional API test contract (JSON, local)')
        print('10. Check existing GitHub Packages version (read-only)')
        print('11. Audit generated workflow token permissions (read-only)')
        print('12. CREATE first-publication bootstrap preview (enter repository, API contract, NEW folder)')
        print('13. AUDIT existing bootstrap plan (compact, read-only)')
        print('14. VALIDATE existing bootstrap plan (local offline preflight; no publication)')
        print(' 0. Back to main menu (15 is NOT a submenu option)')
        choice = _ask('Number: ')
        if choice == '0':
            return
        try:
            if choice == '15':
                print('You are already in submenu 15. Choose 0–14 here; 0 returns to the main menu.')
            elif choice == '8':
                as_pretty(ai_status())
                print('AI not needed for GitHub Actions. Configure engine folder in main menu 7 when ready.')
            elif choice == '9':
                path = _required('New API assertion JSON path OUTSIDE source repository: ')
                export = _required('Exported CommonJS function name (e.g. add): ')
                args = _required('JSON argument array (e.g. [2,3]): ')
                expected = _required('Expected JSON result (e.g. 5 or \"hello\"): ', strip_quotes=False)
                if selected and Path(path).expanduser().resolve().is_relative_to(selected):
                    print('Use an output folder outside the repository for the contract.')
                else:
                    result = make_contract(path, export, args, expected)
                    api_test_path = result['path']
                    as_pretty(result)
            elif not selected:
                print('Select a repository in main menu option 1 first.')
            elif choice == '12':
                print('CREATE PREVIEW (local only): this needs a GitHub owner/repository, not a Windows folder.')
                github_repo = _required_github_repo('GitHub owner/repository (for example NathanVarner27/gpb-bootstrap-test): ')
                contract = _required_contract_path('Functional API contract JSON file path (NOT bootstrap plan): ')
                output = _required('NEW bootstrap preview folder OUTSIDE repository: ')
                result = bootstrap_preview(selected, github_repo, output, contract)
                as_pretty(result)
                print('REVIEW-ONLY. The generated bootstrap workflow can publish if a human later deliberately merges and dispatches it.')
                print('HTTP 404 is NOT proof of absence. Do not use for an existing package.')
            elif choice in {'13', '14'}:
                print('EXISTING BOOTSTRAP PLAN: do not enter a functional API test contract.')
                filename = _required_bootstrap_plan('Full path to existing gpb-bootstrap-plan.json: ')
                if choice == '13':
                    result = bootstrap_show(filename)
                    as_pretty({'status': result['status'], 'package': result['package'],
                               'version': result['version'], 'github_repository': result['github_repository'],
                               'audit': result['audit'], 'warnings': result['warnings'],
                               'workflow_path': str(Path(filename).expanduser().resolve().parent / BOOTSTRAP_FILE),
                               'note': 'Compact display only. The exact YAML is in workflow_path; CLI bootstrap show gives full content.'})
                else:
                    as_pretty(bootstrap_validate(filename))
            elif choice == '10':
                from .actions import _package
                owner_repo = _ask('Exact GitHub owner/repository' + (f' [{owner_repo}]' if owner_repo else '') + ': ', owner_repo)
                if not owner_repo:
                    print('GitHub repository required; cancelled.')
                else:
                    name, version = _package(selected, owner_repo)
                    status = package_version_status(owner_repo, name, version)
                    as_pretty(status)
                    if status['status'] == 'EXISTS':
                        print('BLOCKED: Version is already published; do not dispatch the publish workflow.')
                    elif status['status'] == 'UNKNOWN':
                        print('BLOCKED: Registry visibility is unknown; publishing is not authorized.')
                    else:
                        print('Version not listed locally; a fresh authenticated workflow preflight is still required.')
            elif choice == '11':
                plan_path = _ask('Existing actions plan JSON' + (f' [{plan_path}]' if plan_path else '') + ': ', plan_path)
                if plan_path:
                    as_pretty(show_actions_preview(plan_path)['permission_audit'])
            elif choice == '1':
                owner_repo = _required('Exact GitHub owner/repository: ')
                api_test_path = _ask('Functional API contract JSON path' + (f' [{api_test_path}]' if api_test_path else '') + ': ', api_test_path)
                if not api_test_path:
                    print('API contract required. Use submenu 9 to create one first.')
                    continue
                output = _required('New preview output folder OUTSIDE repository: ')
                result = preview_actions(selected, owner_repo, output, api_test_path)
                plan_path = result['plan']
                as_pretty(result)
                print('Use option 2 to review YAML, then option 11 to audit token permissions.')
            elif choice in {'2','3','4'}:
                plan_path = _ask('Existing gpb-actions-plan.json path' + (f' [{plan_path}]' if plan_path else '') + ': ', plan_path)
                if not plan_path:
                    print('Plan file required; cancelled.')
                elif choice == '2':
                    as_pretty(show_actions_preview(plan_path))
                elif choice == '3':
                    worktree = _required('New isolated worktree folder (must not exist): ')
                    if _confirm('PREPARE', 'Create a new review branch and copy ONLY the generated workflows; do not commit or push.'):
                        as_pretty(prepare_actions_worktree(plan_path, worktree))
                else:
                    worktree = _ask('Existing Actions worktree folder' + (f' [{worktree}]' if worktree else '') + ': ', worktree)
                    if not worktree:
                        print('Worktree path required; operation cancelled.')
                    elif _confirm('COMMIT', 'Commit exactly the two generated workflow files to the isolated review branch; no push.'):
                        as_pretty(commit_actions_worktree(worktree, plan_path))
            elif choice == '5':
                print(GITHUB_SIGNING_NOTE)
                owner_repo = _ask('Exact GitHub owner/repository' + (f' [{owner_repo}]' if owner_repo else '') + ': ', owner_repo)
                worktree = _ask('Existing Actions worktree folder' + (f' [{worktree}]' if worktree else '') + ': ', worktree)
                branch = _required('Exact gpb/actions-* review branch: ')
                if not owner_repo or not worktree:
                    print('Repository and worktree are required; cancelled.')
                elif _confirm('PUSH REVIEW', f'Push branch {branch} to {owner_repo}. This does NOT merge it or publish a package.'):
                    as_pretty(push_actions_review(worktree, owner_repo, branch))
            elif choice == '6':
                owner_repo = _ask('Exact GitHub owner/repository' + (f' [{owner_repo}]' if owner_repo else '') + ': ', owner_repo)
                print('Supported: gpb-publish-package.yml, gpb-verify-package.yml, publish-package.yml, verify-package.yml')
                filename = _ask('Workflow filename [gpb-publish-package.yml]: ', PUBLISH_FILE)
                ident = _required('Exact package@version to authorize workflow: ')
                if not owner_repo:
                    print('GitHub owner/repository required; cancelled.')
                elif _confirm('RUN WORKFLOW', f'Dispatch {filename} on the default branch of {owner_repo} for {ident}. This can LIVE-PUBLISH a package.'):
                    as_pretty(trigger_workflow(selected, owner_repo, filename, ident, approve=True))
            elif choice == '7':
                owner_repo = _ask('Exact GitHub owner/repository' + (f' [{owner_repo}]' if owner_repo else '') + ': ', owner_repo)
                filename = _ask('Workflow filename [gpb-publish-package.yml]: ', PUBLISH_FILE)
                run = _ask('Run ID (blank lists latest 5): ')
                if not owner_repo:
                    print('GitHub owner/repository required; cancelled.')
                elif run and not run.isdigit():
                    print('Run ID must be a positive number.')
                else:
                    as_pretty(workflow_status(selected, owner_repo, filename, run_id=int(run) if run else None))
            else:
                print('Invalid submenu selection.')
        except (GPBError, OSError, ValueError, TypeError) as exc:
            print('\n[BLOCKED] ' + str(exc))


def guided_windows_distribution_menu():
    print('\n--- Windows Distribution Builder (no publication) ---')
    print('Choose a PREPARED Windows application folder containing its compiled x64 EXE.')
    default = prepared_folder_default()
    print('Suggested folder from ' + default['source'] + ': ' + default['path'])
    folder = _ask('Prepared application folder [' + default['path'] + ']: ', default['path'])
    if not folder or not Path(folder).expanduser().is_dir():
        print('[BLOCKED] Select an existing application folder. Nothing was packaged.')
        return
    print('Press Enter to keep the ProjectShell folder, or enter a different folder when building another app.')
    print('A source folder alone is not a distributable; a compiled Windows x64 EXE is still required.')
    exe = _required('Relative compiled x64 EXE filename (example: ProjectShell.exe): ')
    if not remember_distribution_folder(folder):
        print('Note: folder selected for this session, but the default could not be saved.')
    name = _ask('Owner-reviewed product name [' + Path(folder).name + ']: ', Path(folder).name)
    version = _ask('Distribution version [1.0.0]: ', '1.0.0')
    store = {}
    while True:
        print('\n--- Windows Distribution Builder ---')
        print(' 1. Recommend clear names (advisory)')
        print(' 2. Preview Microsoft Store/MSIX readiness')
        print(' 3. Build distributable Windows ZIP')
        print(' 4. Copy reviewed, standalone prebuilt EXE for distribution')
        print(' 5. Build UNSIGNED MSIX (requires Windows SDK and Partner Center identity)')
        print(' 0. Return to DBP main menu')
        choice = _ask('Number: ')
        if choice == '0':
            return
        try:
            if choice == '1':
                purpose = _ask('Optional purpose description: ')
                as_pretty(recommend_names(folder, purpose))
                alternate = _ask('Replace selected display name? Enter new name or blank to keep: ')
                if alternate:
                    name = alternate
            elif choice in ('2', '5'):
                if not store:
                    print('Partner Center name and publisher MUST match your reserved app identity.')
                    store = {
                        'identity': _ask('Exact Partner Center Identity/Name (blank to report missing): '),
                        'publisher': _ask('Exact Partner Center Publisher DN (CN=...; blank to report missing): '),
                        'publisher_display': _ask('Official publisher display name: '),
                        'logo44': _ask('Relative 44x44 logo PNG: '),
                        'logo50': _ask('Relative 50x50 logo PNG: '),
                        'logo150': _ask('Relative 150x150 logo PNG: '),
                    }
                values = msix_plan(folder, name, version, exe, **store)
                as_pretty(values)
                if choice == '5':
                    if values['blocking']:
                        print('MSIX build blocked; correct the required values first.')
                        store = {}
                        continue
                    tool = _required('Reviewed Windows SDK MakeAppx.exe full path: ')
                    dest = _required('New distribution output folder OUTSIDE app folder: ')
                    if _confirm('BUILD MSIX', 'Create an UNSIGNED MSIX candidate only. No Store submission, install, signature, or certification.'):
                        as_pretty(build_unsigned_msix(folder, dest, name, version, exe,
                            makeappx=tool, **store))
            elif choice == '3':
                dest = _required('Output folder OUTSIDE app folder: ')
                if _confirm('BUILD ZIP', 'Create distributable ZIP from reviewed application files. No installation or publication.'):
                    as_pretty(build_distribution_zip(folder, dest, name, version, exe))
            elif choice == '4':
                dest = _required('Output folder OUTSIDE app folder: ')
                print('Only select this if the EXE ALREADY exists and was independently tested as self-contained.')
                if _confirm('COPY EXE', 'Copy an existing standalone x64 EXE, not compile source or create an installer.'):
                    as_pretty(prepare_prebuilt_exe(folder, dest, name, version, exe, True))
            else:
                print('Invalid choice.')
        except (GPBError, OSError, ValueError, TypeError) as exc:
            print('[BLOCKED] ' + str(exc))


def guided_windows_ghcr_menu():
    """GHCR publishing separate from npm and GitHub draft releases."""
    pass
    pass
    pass
    from .safety_v44 import menu
    menu()


def guided_windows_release_menu():
    """Guided three-format draft upload; no public publication or GHCR push."""
    print('\n--- Windows GitHub DRAFT Release (ZIP + EXE + unsigned MSIX) ---')
    print('This creates a GitHub Releases DRAFT only, not a GHCR package or Store submission.')
    print(GITHUB_SIGNING_NOTE)
    print('Review all three local manifests before authorizing any remote action.')
    zip_manifest = _required('DBP ZIP .manifest.json file: ')
    exe_manifest = _required('DBP prebuilt EXE .manifest.json file: ')
    msix_manifest = _required('DBP unsigned MSIX .manifest.json file: ')
    owner_repo = _required('Exact GitHub owner/repository: ')
    tag = _required('Existing unique Git tag (never v1.2.0): ')
    source_sha = _required('Full source commit SHA (40 hex characters): ')
    notes = _required('Existing local release notes markdown file: ')
    manifests = [zip_manifest, exe_manifest, msix_manifest]
    preview = preview_windows_draft(manifests, owner_repo, tag, source_sha, notes)
    as_pretty(preview)
    print('The existing Git tag must match the requested source SHA and have no Release.')
    if not _confirm('DRAFT', 'Create a NEW draft with these 3 assets? Does not publish publicly.'):
        print('Cancelled: no GitHub Release or registry changes.')
        return
    signed_object = input('Full annotated tag object SHA to enforce GitHub verification (Enter for warning only): ').strip()
    if signed_object:
        print('Strict mode: GitHub must verify this tag object and the reviewed source commit.')
    else:
        print('Warning-only mode: this draft will not verify GitHub signatures.')
    exact = _required('Type EXACTLY ' + owner_repo + '@' + tag + ': ')
    as_pretty(create_windows_draft(manifests, owner_repo, tag, source_sha, notes, exact,
                                   required_tag_object=signed_object or None))


def guided_projectshell_menu():
    """Read-only ProjectShell link, optional folder selection and rename preview."""
    print('\nProjectShell can automate project startup and remember a default folder.')
    print('This feature does not install ProjectShell or modify its profiles.')
    while True:
        print('\n--- ProjectShell Integration ---')
        print(' 1. Check connection and current folder default')
        print(' 2. Choose saved ProjectShell profile as application-folder default')
        print(' 3. ProjectShell download / official GitHub releases')
        print(' 4. Preview future project-name migration (no changes applied)')
        print(' 0. Return to DBP')
        choice = _ask('Number: ')
        if choice == '0':
            return
        try:
            if choice == '1':
                default = prepared_folder_default()
                print('Default prepared folder: ' + default['path'])
                print('Source: ' + default['source'])
                result = projectshell_profiles()
                print('Saved ProjectShell profiles: ' + result['status'])
                print('Valid selectable profiles: ' + str(len(result['profiles'])))
            elif choice in {'2', '4'}:
                result = projectshell_profiles()
                if result['status'] != 'OK' or not result['profiles']:
                    print('No compatible saved ProjectShell profiles found. Install/configure ProjectShell first.')
                    continue
                print('ProjectShell profiles (read-only):')
                for number, profile in enumerate(result['profiles'], 1):
                    print(f" {number}. {profile['name']} — {profile['folder']}")
                raw = _ask('Project number (0 cancels): ')
                if not raw.isdecimal() or int(raw) == 0:
                    print('Cancelled; no changes made.')
                    continue
                index = int(raw) - 1
                if index < 0 or index >= len(result['profiles']):
                    print('Choose a listed project number.')
                    continue
                selected = result['profiles'][index]
                if choice == '2':
                    print('Selected starting folder: ' + selected['folder'])
                    if _confirm('SAVE FOLDER', 'Save this folder for future DBP launches? Active ProjectShell sessions still take precedence.'):
                        if remember_distribution_folder(selected['folder']):
                            print('Saved default application folder. ProjectShell profile was not changed.')
                        else:
                            print('Folder could not be saved; no ProjectShell changes made.')
                else:
                    new_name = _ask("Proposed display name [Distribution Package Builder]: ", "Distribution Package Builder")
                    preview = rename_preview(selected, new_name)
                    as_pretty(preview)
                    print('PREVIEW ONLY. Use ProjectShell manager to perform actual edits.')
                    if _confirm('EXPORT PREVIEW', 'Save a new JSON handoff for future ProjectShell migration?'):
                        dest = _required('New .json path (parent folder must exist; no overwrite): ')
                        print('Saved:', save_rename_preview(preview, dest))
            elif choice == '3':
                print('ProjectShell (standalone accessibility-first project manager):')
                print(PROJECTSHELL_RELEASES)
                print('Review the published release assets and signatures before downloading.')
                if _confirm('OPEN', 'Open the official ProjectShell GitHub releases page in your browser?'):
                    import webbrowser
                    if not webbrowser.open(PROJECTSHELL_RELEASES, new=2):
                        print('Browser could not open automatically. Copy the URL above.')
            else:
                print('Choose one of the listed numbers.')
        except (OSError, ValueError, TypeError, GPBError) as exc:
            print('[BLOCKED] ' + str(exc))


def _display_dependencies(rows):
    for item in rows:
        label = 'Chocolatey' if item['id'] == 'chocolatey' else 'Windows Sandbox'
        print(f"  {label}: {item['status'].upper()} — {item['detail']}")
        if item.get('version'):
            print('    Reported version: ' + item['version'])


def guided_dependencies_menu():
    """Only the bounded, preview-only alpha.17 Catalogue bridge is invoked."""
    last_result = None
    while True:
        print('\n--- Dependencies & Build Prerequisites ---')
        print(' 1. Check installed dependencies (read-only)')
        print(" 2. Review dependencies in Nathan's Catalogue (PREVIEW ONLY)")
        print(' 3. Independently recheck dependency compatibility')
        print(' 4. View last Catalogue receipt and post-review checks')
        print(' 5. Configure Catalogue location')
        print(' 6. Manual fallback / help')
        print(' 0. Return to DBP main menu')
        choice = _ask('Number: ')
        if choice == '0':
            return
        try:
            if choice in ('1', '3'):
                if choice == '1':
                    connection = locate_catalogue()
                    print('Catalogue:', connection['status'])
                    if connection.get('root'):
                        print('  Folder:', connection['root'])
                    if connection.get('reason'):
                        print('  Note:', connection['reason'])
                print('Independent read-only dependency check:')
                _display_dependencies(dependency_status())
            elif choice == '2':
                connection = locate_catalogue()
                print('Catalogue:', connection['status'])
                if not connection.get('root'):
                    print('Catalogue unavailable. No review invoked.')
                    print(manual_fallback())
                    continue
                print('Catalogue bridge:', connection['bridge'])
                print('This sends a bounded JSON request for Chocolatey and Windows Sandbox.')
                print('NO installation, feature changes, background process or automatic admin approval.')
                if not _confirm('REVIEW', 'Launch the existing Catalogue PowerShell bridge in preview-only mode?'):
                    print('Cancelled — no bridge was invoked.')
                    continue
                last_result = review_with_catalogue(connection['root'])
                print('Catalogue receipt: VERIFIED for app github-package-builder; no actions performed.')
                print('Broker review steps (suggestions are NOT proof of installation):')
                for step in last_result['receipt']['steps']:
                    print('  ' + str(step['target']) + ': ' + str(step.get('recommendation', 'unverified')))
                print('Independent post-review dependency check:')
                _display_dependencies(last_result['after'])
                print('Returning to Dependencies & Build Prerequisites (no Python prompt).')
            elif choice == '4':
                if last_result is None:
                    print('No Catalogue review in this session. Select option 2 first.')
                else:
                    print('Last verified preview receipt (no action performed):')
                    as_pretty(last_result['receipt'])
                    print('Independent post-review checks:')
                    _display_dependencies(last_result['after'])
            elif choice == '5':
                current = locate_catalogue()
                if current.get('root'):
                    print('Currently selected:', current['root'])
                folder = _required('Existing Catalogue folder (for example C:\\Example\\catalogue): ')
                if _confirm('LINK', 'Save this Catalogue folder for future dependency previews? No install or launch.'):
                    print('Saved Catalogue root:', configure_root(folder))
            elif choice == '6':
                print(manual_fallback())
            else:
                print('Choose a listed option.')
        except (CatalogueBridgeError, OSError, ValueError, TypeError) as exc:
            print('[BLOCKED] ' + str(exc))
            print('No installation attempted. Check connection or select manual fallback.')


def menu(activity=None):
    selected = recent_repo()
    if selected:
        print('Restored last selected repository from local preferences:', selected)
    last_manifest = None
    if activity is not None:
        note = activity.status_note()
        if note:
            print(note)
    while True:
        print('\n' + '=' * 66)
        print(' ' + BANNER)
        print('=' * 66)
        print('Repository: ' + (str(selected) if selected else '[not selected]'))
        print('Starting a release? Enter 25 for Distribution Center.')
        print(' 1. Select repository folder')
        print(' 2. Inspect repository (read-only)')
        print(' 3. View supported packages and proposed reusable components')
        print(' 4. Build source ZIP and checksum (local)')
        print(' 5. Build npm .tgz package (local, if eligible)')
        print(' 6. Verify an existing artifact manifest')
        print(' 7. External AI engine: choose folder / connection status')
        print(' 8. Export request for future external AI engine')
        print(' 9. Read AI recommendations (advisory JSON only)')
        print('10. Prepare isolated Git worktree with packaging proposal')
        print('11. Commit ONLY generated proposal files in isolated worktree')
        print('12. Create DRAFT GitHub Release (requires artifact manifest; NOT bootstrap)')
        print('13. Diagnostics / tool readiness')
        print('14. Preview / publish verified npm package locally (legacy npm credentials)')
        print('15. Guided GitHub Actions (bootstrap is SUBMENU 12 after selecting 15)')
        print("16. Nathan's Catalogue — Download (Coming Soon)")
        print('17. Windows Distribution Builder (ZIP / prebuilt EXE / MSIX; separate from npm)')
        print('18. ProjectShell — Download / link folders / migration preview')
        print('19. Dependencies & Build Prerequisites (Catalogue preview-only)')
        print('20. Windows GitHub DRAFT Release (3 verified assets; not GHCR)')
        print('21. Integrated distribution lifecycle (native installer / CI / reviewed operations)')
        print('23. Static artwork and distribution verification tools')
        print('24. MSIX Store Preparation (local only)')
        print('25. Distribution Center (start here for an application release)')
        print('26. Settings: Privacy & Security')
        print(' 0. Exit')
        choice = _ask('\nNumber: ')
        if choice == '0':
            print('Exiting; no automatic publication performed.')
            return 0
        try:
            if choice == '1':
                selected = validate_repo(_required_local_repo_path('LOCAL repository folder (for example C:\\Example\\GPB-Bootstrap-Test; NOT owner/repo): '))
                print('Selected:', selected)
                if not remember_repo(selected):
                    print('Note: repository selected for this session; local preferences could not be saved.')
            elif choice in {'2', '3', '4', '5', '8', '10', '12'} and not selected:
                print('First select a repository with option 1.')
            elif choice in {'2', '3'}:
                info = plan(selected)
                if choice == '2':
                    as_pretty(info)
                else:
                    as_pretty({'formats':info['formats'], 'recommend':info['recommend'],
                               'possible_components':info['candidates'],
                               'limitations':'Potential reuse needs human/AI evaluation; not asserted by scanner.'})
            elif choice in {'4','5'}:
                output = _ask('Output folder outside repository [~/GPB-Output]: ', str(Path.home()/'GPB-Output'))
                info = plan(selected)
                print('Available formats:', ', '.join(info['formats']))
                if _confirm('BUILD', f'Read {info["files"]} eligible source files into a separate local build. No source files changed.'):
                    built = (build_zip if choice == '4' else build_npm)(selected, output)
                    last_manifest = built['artifact'] + '.manifest.json'
                    as_pretty(built)
                    print('Saved manifest for option 6:', last_manifest)
            elif choice == '6':
                label = ('Full path to .manifest.json [last successful build]: ' if last_manifest
                         else 'Full path to .manifest.json (blank cancels): ')
                manifest = _ask(label, last_manifest)
                if manifest and manifest.isdigit():
                    print('A menu number was entered instead of a filename. Enter a .manifest.json path, or press Enter to use the last build.')
                else:
                    as_pretty(verify_artifact(manifest))
            elif choice == '7':
                as_pretty(ai_status())
                folder = _ask('Set/change external engine folder? Enter path, or press Enter to keep: ')
                if folder:
                    as_pretty({'folder':str(set_ai_folder(folder)), 'adapter':ai_status()})
            elif choice == '8':
                path = _ask('AI request JSON output path [~/GPB-Output/ai-request.json]: ',
                            str(Path.home()/'GPB-Output'/'ai-request.json'))
                as_pretty({'request':str(create_request(selected, path))})
                print('No AI engine needed to create a request; it contains metadata only.')
            elif choice == '9':
                as_pretty(read_response(_required('External AI response JSON file: ')))
            elif choice == '10':
                path = _ask('New worktree folder [~/GPB-Worktrees/<repo>]: ',
                            str(Path.home()/'GPB-Worktrees'/selected.name))
                if _confirm('PREPARE', 'Creates a new Git branch/worktree and adds packaging proposal files. Original checkout remains untouched.'):
                    as_pretty(prepare_worktree(selected, path))
            elif choice == '11':
                path = _required('Existing GPB worktree folder: ')
                msg = _ask('Commit message [docs: add guided package proposal]: ',
                            'docs: add guided package proposal')
                if _confirm('COMMIT', 'Commits only 2 GPB-generated documentation/plan files locally; no push occurs.'):
                    as_pretty(commit_worktree(path, msg))
            elif choice == '12':
                print('MAIN MENU 12 = GitHub DRAFT RELEASE, not bootstrap. For bootstrap, select main 15 -> submenu 12.')
                print('Draft release requires an artifact .manifest.json and existing remote Git tag.')
                print(GITHUB_SIGNING_NOTE)
                manifest = _required('Artifact .manifest.json file: ')
                repo = _required('Exact GitHub owner/repository (must match origin): ')
                tag = _required('Existing pushed Git tag (e.g., v0.1.1): ')
                notes = _required('Local release notes markdown file: ')
                if _confirm('DRAFT', f'Create a draft Release in {repo} for tag {tag}. This contacts GitHub.'):
                    as_pretty(create_draft_release(selected, manifest, repo, tag, notes))
            elif choice == '13':
                as_pretty(doctor())
            elif choice == '15':
                guided_actions_menu(selected)
            elif choice == '16':
                print('\n' + CATALOGUE_NOTICE)
                print('For the working preview-only dependency integration, choose main menu 19.')
            elif choice == '17':
                guided_windows_distribution_menu()
            elif choice == '18':
                guided_projectshell_menu()
            elif choice == '19':
                guided_dependencies_menu()
            elif choice == '20':
                guided_windows_release_menu()
            elif choice == '21':
                guided_windows_ghcr_menu()
            elif choice == '23':
                from .static_tools import menu as static_tools_menu
                static_tools_menu()
            elif choice == '24':
                from .msix_store import menu as msix_store_menu
                msix_store_menu()
            elif choice == '25':
                from .distribution_center import menu as distribution_center_menu
                distribution_center_menu(selected)
            elif choice == '26':
                from .settings import privacy_menu
                privacy_menu()
            elif choice == '14':
                if not selected:
                    print('First select a repository with option 1.')
                    continue
                manifest = _required('Verified npm artifact .manifest.json: ')
                owner_repo = _required('GitHub owner/repository (must match origin): ')
                preview = npm_publish_preview(selected, manifest, owner_repo)
                as_pretty(preview)
                print('This is LIVE registry publication, not a draft. It cannot be rolled back like a local build.')
                if _confirm('PUBLISH', 'Review target and package version carefully before publishing to GitHub Packages.'):
                    exact = _ask(f'Type exact package@version ({preview["package"]}@{preview["version"]}): ')
                    as_pretty(publish_npm(selected, manifest, owner_repo, exact))
            else:
                print('Invalid selection; enter one of the menu numbers.')
        except GPBError as exc:
            print('\n[BLOCKED] ' + str(exc))
        except (OSError, ValueError, TypeError) as exc:
            print('\n[ERROR] ' + str(exc))


def show_licenses():
    if getattr(sys, 'frozen', False):
        path = Path(sys._MEIPASS) / 'DPB-RELEASE-LICENSES.txt'
        if not path.is_file():
            raise GPBError('Licenses are not embedded in this build; use its accompanying distribution notices.')
        text = path.read_text(encoding='utf-8-sig')
        # Frozen Windows can use a legacy code page for redirected output.
        # Never replace or omit characters in third-party notices.
        reconfigure = getattr(sys.stdout, 'reconfigure', None)
        if callable(reconfigure):
            reconfigure(encoding='utf-8', errors='strict')
        print(text, end='')
        return
    root = Path(__file__).resolve().parent.parent
    names = ('LICENSE', 'NOTICE', 'LICENSE-MIT.txt', 'THIRD_PARTY_NOTICES.txt')
    if not (root / 'pyproject.toml').is_file():
        from importlib.metadata import PackageNotFoundError, distribution
        try:
            installed = distribution('distribution-builder-pilot-cli')
        except PackageNotFoundError as exc:
            raise GPBError('The installed application license files were not found.') from exc
        files = {p.name: installed.locate_file(p) for p in installed.files or ()
                 if len(p.parts) == 3 and p.parts[0].endswith('.dist-info')
                 and p.parts[1] == 'licenses' and p.name in names}
        if set(files) != set(names):
            raise GPBError('The installed application license files are incomplete.')
    else:
        files = {name: root / name for name in names}
    for name in names:
        text = files[name].read_text(encoding='utf-8')
        print(f'=== {name} ===\n{text}')


def main(argv=None):
    args = parser().parse_args(argv)
    if args.licenses:
        if args.command is not None or args.repo is not None:
            print('DBP ERROR: Use --licenses by itself.', file=sys.stderr)
            return 2
        try:
            show_licenses()
            return 0
        except (GPBError, OSError, ValueError) as exc:
            print('DBP ERROR: ' + str(exc), file=sys.stderr)
            return 2
    activity = None
    # Discovery and ordinary automation commands retain their non-attaching behavior.
    if args.command in (None, 'ndlog-check'):
        from .ndlog_integration import Activity
        activity = Activity()
        activity.event('APP_STARTED', 'DBP session started')
    try:
        if args.command is None:
            return menu(activity)
        if args.command == 'self-release':
            from .self_release import prepare_local_release, resume_local_release
            if args.repo is not None:
                raise GPBError('This command uses its reviewed DPB source checkout; do not pass --repo.')
            try:
                options = {'checks': True} if args.checks else {}
                completed = (resume_local_release(VERSION, args.resume, **options) if args.resume is not None
                             else prepare_local_release(VERSION, **options))
                return 0 if completed else 1
            except (EOFError, KeyboardInterrupt):
                print('Cancelled. This command does not upload or publish.')
                return 1
        if args.command == 'market-readiness':
            from .market_readiness import compare, evaluate, export
            if args.repo is not None:
                raise GPBError('Select exact release files; this command does not use --repo.')
            report = evaluate(args.files)
            if args.compare:
                compare(report, args.compare)
            if args.out:
                export(report, args.out)
            as_pretty(report)
            return 2 if report['status'] == 'Blocked' else 0
        if args.command == 'privacy-settings':
            from .settings import privacy_menu
            privacy_menu()
            return 0
        if args.command == 'ndlog-check':
            recorded = activity.event('TASK_COMPLETED', 'DBP integration smoke test')
            as_pretty({'recording': activity.recording, 'event_recorded': recorded})
            return 0 if activity.recording and recorded else 3
        result = run_args(args)
        as_pretty(result)
        return 0
    except (GPBError, CatalogueBridgeError, OSError, ValueError, TypeError) as exc:
        if activity:
            activity.event('OPERATION_FAILED', 'DBP operation failed')
        print('DBP ERROR: ' + str(exc), file=sys.stderr)
        return 2
    finally:
        if activity:
            activity.event('APP_STOPPED', 'DBP session stopped')
            activity.close()

if __name__ == '__main__':
    raise SystemExit(main())
