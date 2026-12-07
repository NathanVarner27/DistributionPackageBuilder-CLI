"""Dependency-free npm archive content safety gate used in generated Actions.

The gate inspects an npm pack dry-run listing produced from the exact checkout
that the workflow would publish. It runs with read-only token permissions.
"""
from __future__ import annotations


def npm_pack_audit_js() -> str:
    """Return auditable Node 16+ CommonJS code; no network or publication."""
    return r'''const assert = require('node:assert/strict');
const fs = require('node:fs');
const packPath = process.argv[2];
const expectedName = process.argv[3];
const expectedVersion = process.argv[4];
const parsed = JSON.parse(fs.readFileSync(packPath, 'utf8'));
assert(Array.isArray(parsed) && parsed.length === 1, 'GPB_PACK_AUDIT: expected one npm package');
const pack = parsed[0];
assert.equal(pack.name, expectedName, 'GPB_PACK_AUDIT: wrong package name');
assert.equal(pack.version, expectedVersion, 'GPB_PACK_AUDIT: wrong package version');
assert(Array.isArray(pack.files) && pack.files.length > 0, 'GPB_PACK_AUDIT: empty package');
const files = pack.files.map(file => file.path);
assert(files.includes('package.json'), 'GPB_PACK_AUDIT: missing package.json');
const manifest = require('./package.json');
if (typeof manifest.main === 'string' && manifest.main.trim()) {
  const entry = manifest.main.replace(/^\.\//, '').replace(/\\/g, '/');
  assert(files.includes(entry), 'GPB_PACK_AUDIT: main entry point missing: ' + entry);
}
const bad = files.filter(file => {
  if (typeof file !== 'string' || !file || file.includes('\\')) return true;
  const parts = file.split('/');
  if (file.startsWith('/') || parts.includes('..') || parts.includes('.git') ||
      parts.includes('.github') || parts.includes('node_modules')) return true;
  return parts.some(part => /^(?:\.env(?:\..*)?|\.npmrc|\.pypirc|\.netrc|id_rsa|id_ed25519|credentials(?:\.json)?|secrets\.json)$/i.test(part) ||
    /\.(?:pem|key|p12|pfx|kdbx)$/i.test(part));
});
if (bad.length) throw new Error('GPB_PACK_CONTENT_BLOCK: forbidden npm archive entries: ' + bad.join(', '));
console.log('GPB_PACK_AUDIT_PASSED: inspected ' + files.length + ' npm package files');'''


# Enforced across local npm pack/publish and newly generated GitHub workflows.
# Explicit user project commands (test, lint, build) remain allowed.
PACKAGING_LIFECYCLE_HOOKS = frozenset({
    'prepublish', 'prepublishOnly', 'prepare', 'prepack', 'postpack',
    'publish', 'postpublish', 'preinstall', 'install', 'postinstall',
    'dependencies', 'pretest', 'posttest',
})


def reject_packaging_lifecycle_hooks(manifest: dict) -> None:
    """Fail closed before npm executes: some legacy npm versions ignore --ignore-scripts."""
    from .core import GPBError
    scripts = manifest.get('scripts', {})
    if scripts is None:
        return
    if not isinstance(scripts, dict):
        raise GPBError('GPB_LIFECYCLE_BLOCK: package.json scripts must be an object.')
    blocked = sorted(PACKAGING_LIFECYCLE_HOOKS.intersection(scripts))
    if blocked:
        raise GPBError('GPB_LIFECYCLE_BLOCK: packaging/installation hooks are not allowed ' +
                       'for safe GPB npm pack/publish: ' + ', '.join(blocked))


def npm_lifecycle_guard_js() -> str:
    """Static pre-execution guard for generated GitHub Actions workflows."""
    import json
    hooks = json.dumps(sorted(PACKAGING_LIFECYCLE_HOOKS))
    return (
        "const p = require('./package.json');\n"
        "const scripts = p.scripts === undefined || p.scripts === null ? {} : p.scripts;\n"
        "if (!scripts || Array.isArray(scripts) || typeof scripts !== 'object') {\n"
        "  console.error('::error::GPB_LIFECYCLE_BLOCK: invalid package scripts object'); process.exit(1);\n"
        "}\n"
        f"const hooks = new Set({hooks});\n"
        "const blocked = Object.keys(scripts).filter(key => hooks.has(key)).sort();\n"
        "if (blocked.length) {\n"
        "  console.error('::error::GPB_LIFECYCLE_BLOCK: dangerous npm hooks: ' + blocked.join(', ')); process.exit(1);\n"
        "}\n"
        "console.log('GPB_LIFECYCLE_AUDIT_PASSED: no pack/install/publish lifecycle hooks');"
    )
