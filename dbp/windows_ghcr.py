"""DBP native GHCR/OCI Windows artifact distribution (not npm or GitHub Releases).

Requires prebuilt, verified ZIP + standalone x64 EXE + unsigned MSIX. No signing,
Store claims, code execution, package installation or automatic overwrite.
Authentication is read from the user's existing gh CLI session into a temporary
ORAS credential configuration, not logged or persisted by DBP.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import time

from .builders import verify_artifact
from .core import GPBError
from .windows_release import EXPECTED_FORMATS, _verify_archive, _verify_x64_exe

_OWNER_REPO = re.compile(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+\Z")
_PACKAGE = re.compile(r"[a-z0-9][a-z0-9._-]{0,79}\Z")
_TAG = re.compile(r"[a-z0-9][a-z0-9._-]{0,79}\Z")
_SHA = re.compile(r"[a-fA-F0-9]{40}\Z")
_DIGEST = re.compile(r"sha256:[a-f0-9]{64}\Z")
_ARTIFACT_TYPE = "application/vnd.dbp.windows-distribution-test.v1"
_MEDIA = {
    "windows-distribution-zip": "application/zip",
    "reviewed-prebuilt-windows-exe": "application/octet-stream",
    "unsigned-store-candidate-msix": "application/vnd.ms-appx",
}


def _checksum(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for block in iter(lambda: f.read(1024 * 1024), b""):
            h.update(block)
    return h.hexdigest()


def preview_ghcr(manifests: list[str], owner_repo: str, package: str,
                 tag: str, source_sha: str) -> dict:
    """Offline-only review; no gh, ORAS, registry or publication."""
    if not _OWNER_REPO.fullmatch(owner_repo or ""):
        raise GPBError("GHCR requires GitHub owner/repository.")
    if not _PACKAGE.fullmatch(package or "") or package in {".", ".."}:
        raise GPBError("Invalid lowercase GHCR package name.")
    if not _TAG.fullmatch(tag or "") or tag in {".", "..", "latest"}:
        raise GPBError("Use a unique, versioned test-only GHCR tag; not latest.")
    if not _SHA.fullmatch(source_sha or ""):
        raise GPBError("Expected full 40-character Git source SHA.")
    if len(manifests) != 3:
        raise GPBError("Supply exactly three DBP-generated Windows manifests.")

    assets = {}
    basenames = set()
    for name in manifests:
        raw = Path(name).expanduser()
        if raw.is_symlink():
            raise GPBError("Linked artifact manifest is not supported.")
        verified = verify_artifact(raw)
        kind = verified["format"]
        if kind not in EXPECTED_FORMATS or kind in assets:
            raise GPBError("Need one Windows ZIP, prebuilt x64 EXE and unsigned MSIX manifest.")
        artifact = Path(verified["artifact"])
        if artifact.is_symlink() or not artifact.is_file():
            raise GPBError("A regular, non-linked file is required.")
        if artifact.suffix.lower() != EXPECTED_FORMATS[kind]:
            raise GPBError("Windows artifact extension disagrees with verified format.")
        if artifact.name.casefold() in basenames:
            raise GPBError("Duplicate Windows filename.")
        if artifact.stat().st_size > 1024 * 1024 * 1024:
            raise GPBError("Artifact exceeds 1 GiB pilot limit.")
        if kind == "reviewed-prebuilt-windows-exe":
            _verify_x64_exe(artifact)
        else:
            _verify_archive(artifact, kind == "unsigned-store-candidate-msix")
        basenames.add(artifact.name.casefold())
        assets[kind] = {
            "name": artifact.name, "path": str(artifact),
            "sha256": verified["sha256"].lower(),
            "size_bytes": artifact.stat().st_size,
            "media_type": _MEDIA[kind],
        }

    if set(assets) != set(EXPECTED_FORMATS):
        raise GPBError("Exactly one ZIP, EXE and unsigned MSIX required.")
    owner = owner_repo.split("/", 1)[0].lower()
    ref = f"ghcr.io/{owner}/{package}:{tag}"
    return {
        "status": "READY_FOR_GHCR_REVIEW",
        "reference": ref, "repository": owner_repo,
        "source_sha_claim": source_sha.lower(),
        "source_attestation_verified": False,
        "artifacts": assets, "asset_count": 3,
        "media_kind": "OCI file artifact, not a runnable container",
        "ghcr_published": False, "ghcr_roundtrip_verified": False,
        "github_release_published": False, "msix_signed": False,
        "msix_installed": False, "msix_store_ready": False,
        "note": "Preview only. Source SHA is a user-provided claim, not build provenance. "
                "GHCR write access and unused tag must be verified before any push.",
    }


def _run(args: list[str], *, cwd: Path | None = None, input: str | None = None,
         timeout: int = 45) -> subprocess.CompletedProcess:
    try:
        return subprocess.run(
            args, cwd=cwd, input=input, capture_output=True,
            text=True, timeout=timeout, check=False, shell=False,
        )
    except (FileNotFoundError, PermissionError, subprocess.TimeoutExpired) as exc:
        raise GPBError("Required GitHub CLI or ORAS command unavailable/timed out.") from exc


def _safe_error(cmd: str, result: subprocess.CompletedProcess) -> GPBError:
    # Do not interpolate subprocess stderr/stdout: untrusted tools might echo tokens.
    return GPBError(cmd + " failed (exit " + str(result.returncode) +
                    "). Review GHCR auth/network access and do not blindly rerun.")


def _read_digest(result: subprocess.CompletedProcess) -> str:
    if result.returncode:
        raise _safe_error("GHCR push", result)
    try:
        digest = json.loads(result.stdout)["digest"]
    except (ValueError, KeyError, TypeError) as exc:
        raise GPBError("GHCR push may have succeeded but returned unreadable receipt. "
                       "Inspect registry before retrying.") from exc
    if not isinstance(digest, str) or not _DIGEST.fullmatch(digest):
        raise GPBError("GHCR push may have succeeded but returned invalid digest. "
                       "Inspect registry before retrying.")
    return digest


def _not_found(result: subprocess.CompletedProcess) -> bool:
    message = (result.stderr or "").lower()
    if "unauthorized" in message or "denied" in message or "forbidden" in message:
        return False
    return any(s in message for s in ("not found", "manifest unknown", "404"))


def publish_ghcr(manifests: list[str], owner_repo: str, package: str,
                 tag: str, source_sha: str, confirmation: str) -> dict:
    """Explicit one-time GHCR push; verify by tag digest and pulled SHA-256.

    Existing tags are never overwritten intentionally. The registry cannot
    promise atomic if-absent tag creation; require uniquely named test tags.
    """
    from .distribution_safety import require_release_gate
    require_release_gate()
    reviewed = preview_ghcr(manifests, owner_repo, package, tag, source_sha)
    ref = reviewed["reference"]
    if confirmation != ref:
        raise GPBError("Live GHCR publish requires EXACT full registry reference confirmation.")

    if not shutil.which("gh") or not shutil.which("oras"):
        raise GPBError("GitHub CLI and ORAS CLI are both required. Review missing "
                       "dependencies in Nathan's Catalogue; DBP will not install them.")

    commit = _run(["gh", "api",
                   f"repos/{owner_repo}/commits/{source_sha}", "--jq", ".sha"])
    if commit.returncode or commit.stdout.strip().lower() != source_sha.lower():
        raise GPBError("Requested source commit could not be verified on GitHub.")

    actor = _run(["gh", "api", "user", "--jq", ".login"])
    if actor.returncode or not re.fullmatch(r"[A-Za-z0-9-]{1,39}", actor.stdout.strip()):
        raise GPBError("Unable to verify authenticated GitHub account.")
    auth = _run(["gh", "auth", "token"])
    if auth.returncode or not auth.stdout.strip():
        raise GPBError("GitHub CLI token unavailable. Authentication required.")
    token = auth.stdout.strip()
    # Never persist the token in our output, manifest, command line, or logs.
    try:
        with tempfile.TemporaryDirectory(prefix="dbp-ghcr-", dir=None) as tmp:
            temporary = Path(tmp)
            credentials = temporary / "oras-auth.json"
            login = _run(
                ["oras", "login", "ghcr.io", "--registry-config",
                 str(credentials), "-u", actor.stdout.strip(), "--password-stdin"],
                input=token + "\n", timeout=45,
            )
            if login.returncode:
                raise GPBError("GHCR login failed. gh credentials may lack write:packages "
                               "or account access. No upload attempted.")
            del token

            known = _run(["oras", "resolve", ref, "--registry-config", str(credentials)])
            if known.returncode == 0:
                raise GPBError("GHCR tag already exists. Refusing to overwrite: " + ref)
            if not _not_found(known):
                raise GPBError("Cannot prove GHCR tag is absent (auth/network error); no upload.")

            stage = temporary / "staging"
            stage.mkdir()
            for kind in EXPECTED_FORMATS:
                asset = reviewed["artifacts"][kind]
                dest = stage / asset["name"]
                shutil.copyfile(asset["path"], dest)
                if _checksum(dest) != asset["sha256"]:
                    raise GPBError("Staged Windows artifact checksum mismatch; no upload.")

            metadata = {
                "schema": "dbp-windows-ghcr-pilot-v1",
                "repository": owner_repo,
                "source_sha_claim": source_sha.lower(),
                "source_attestation_verified": False,
                "test_only": True,
                "not_a_runnable_container": True,
                "msix_signed": False,
                "msix_installed": False,
                "msix_store_ready": False,
                "files": {reviewed["artifacts"][k]["name"]:
                          reviewed["artifacts"][k]["sha256"] for k in EXPECTED_FORMATS},
            }
            (stage / "dbp-ghcr-metadata.json").write_text(
                json.dumps(metadata, sort_keys=True, indent=2) + "\n", encoding="utf-8"
            )
            filenames = list(metadata["files"]) + ["dbp-ghcr-metadata.json"]
            media = [f"{reviewed['artifacts'][kind]['name']}:{_MEDIA[kind]}"
                     for kind in EXPECTED_FORMATS]
            push = _run(
                ["oras", "push", ref, "--artifact-type", _ARTIFACT_TYPE,
                 "--annotation", "org.opencontainers.image.source=https://github.com/" + owner_repo,
                 "--annotation", "org.opencontainers.image.revision=" + source_sha.lower(),
                 *media, "dbp-ghcr-metadata.json:application/json",
                 "--format", "json", "--registry-config", str(credentials), "--no-tty"],
                cwd=stage, timeout=240,
            )
            digest = _read_digest(push)
            # After this point a tag and package may exist. Never retry a push
            # automatically even when registry visibility is eventually consistent.
            base = ref.split(":", 1)[0]
            resolved = False
            for delay in (0, 2, 4, 6, 8, 10):
                if delay:
                    time.sleep(delay)
                lookup = _run(["oras", "resolve", ref, "--registry-config",
                               str(credentials)], timeout=45)
                if lookup.returncode == 0:
                    if lookup.stdout.strip() != digest:
                        raise GPBError("Uploaded tag now resolves to unexpected digest. "
                                       "Stop: do not republish " + ref)
                    resolved = True
                    break
                if not _not_found(lookup):
                    raise GPBError("GHCR upload succeeded at " + digest +
                                   " but readback denied. Do not republish.")
            if not resolved:
                raise GPBError("GHCR upload succeeded at " + digest +
                               " but tag remains unreadable. Use read-only recovery.")
            pulled = temporary / "pulled"
            pulled.mkdir()
            ok = False
            for delay in (0, 2, 4, 6, 8):
                if delay:
                    time.sleep(delay)
                response = _run(
                    ["oras", "pull", base + "@" + digest, "-o",
                     str(pulled), "--registry-config", str(credentials)],
                    timeout=180,
                )
                if response.returncode == 0:
                    ok = True
                    break
                if not _not_found(response):
                    break
            if not ok:
                raise GPBError("GHCR tag uploaded at " + digest +
                               " but digest pull failed. Do not republish.")
            if {p.name for p in pulled.iterdir()} != set(filenames):
                raise GPBError("GHCR pull file inventory mismatch. Do not republish.")
            for name in filenames:
                if _checksum(pulled / name) != _checksum(stage / name):
                    raise GPBError("GHCR pull checksum mismatch for " + name +
                                   ". Do not republish.")
    finally:
        # Do not retain any token reference after this operation.
        token = None

    return {
        "status": "GHCR_WINDOWS_PUBLISHED_AND_VERIFIED",
        "reference": ref, "digest": digest,
        "files_verified": len(filenames),
        "source_sha_claim": source_sha.lower(),
        "source_attestation_verified": False,
        "test_only": True,
        "github_release_published": False,
        "msix_store_ready": False,
        "note": "GHCR OCI file package uploaded, retrieved and SHA-256 verified. "
                "This does not attest the original source, make MSIX installable "
                "or publish a GitHub Release.",
    }
