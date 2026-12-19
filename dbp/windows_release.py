"""Guarded Windows ZIP/EXE/MSIX GitHub *draft* Release publishing.

Independent of npm and GHCR. This module does not make a Release public,
create tags, install MSIX, sign code, or claim Store readiness. It only uploads
three already-verified files to an existing source-pinned tag as a new draft.
"""
from __future__ import annotations

import json
from pathlib import Path
import re
import shutil
import struct
import sys
import tempfile
import zipfile

from .builders import verify_artifact
from .core import GPBError, call

EXPECTED_FORMATS = {
    "windows-distribution-zip": ".zip",
    "reviewed-prebuilt-windows-exe": ".exe",
    "unsigned-store-candidate-msix": ".msix",
}
TAG = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+-]{0,80}\Z")
SHA = re.compile(r"[0-9a-fA-F]{40}\Z")
OWNER_REPO = re.compile(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+\Z")


def _validate_target(owner_repo: str, tag: str, source_sha: str) -> None:
    if not OWNER_REPO.fullmatch(owner_repo or ""):
        raise GPBError("GitHub owner/repository format required.")
    if not TAG.fullmatch(tag or "") or tag in {".", ".."}:
        raise GPBError("Unsafe Git release tag.")
    if not SHA.fullmatch(source_sha or ""):
        raise GPBError("Expected full source commit SHA (40 hexadecimal characters).")


def _verify_x64_exe(path: Path) -> None:
    with path.open("rb") as f:
        data = f.read(64)
        if len(data) != 64 or data[:2] != b"MZ":
            raise GPBError("Windows EXE lacks a valid MZ header.")
        offset = struct.unpack_from("<I", data, 0x3c)[0]
        if offset < 64 or offset > path.stat().st_size - 6:
            raise GPBError("Windows EXE has invalid PE offset.")
        f.seek(offset)
        hdr = f.read(6)
        if hdr[:4] != b"PE\x00\x00" or struct.unpack("<H", hdr[4:6])[0] != 0x8664:
            raise GPBError("Windows EXE is not a valid x64 PE.")


def _verify_archive(path: Path, is_msix: bool) -> None:
    try:
        with zipfile.ZipFile(path) as archive:
            if archive.testzip() is not None:
                raise GPBError("Windows archive failed CRC verification.")
            names = {info.filename.replace("\\", "/") for info in archive.infolist()}
            if is_msix:
                # Validate MSIX packaging metadata without hardcoding one app's
                # entry executable or implying Store readiness.
                required = {"AppxManifest.xml", "AppxBlockMap.xml"}
                if not required.issubset(names):
                    raise GPBError("MSIX structural metadata missing.")
                if "AppxSignature.p7x" in names:
                    raise GPBError("Expected an unsigned test MSIX, found a signature.")
                manifest = archive.read("AppxManifest.xml")
                if b"<Package" not in manifest and b":Package" not in manifest:
                    raise GPBError("MSIX manifest is not recognizable XML.")
    except (zipfile.BadZipFile, EOFError, OSError, ValueError) as exc:
        raise GPBError("Invalid Windows distribution archive: " + path.name) from exc


def preview_windows_draft(manifests: list[str], owner_repo: str,
                          tag: str, source_sha: str,
                          notes_file: str) -> dict:
    """Local-only, no GitHub network, no remote mutation."""
    _validate_target(owner_repo, tag, source_sha)
    if len(manifests) != 3:
        raise GPBError("Supply exactly three Windows artifact manifest files.")

    notes = Path(notes_file).expanduser()
    if notes.is_symlink():
        raise GPBError("Release notes may not be a symbolic link.")
    try:
        notes = notes.resolve(strict=True)
    except OSError as exc:
        raise GPBError("Release notes file missing.") from exc
    if not notes.is_file() or notes.stat().st_size > 128_000:
        raise GPBError("Release notes must be a local file <=128 KiB.")

    records = {}
    names = set()
    for manifest in manifests:
        raw = Path(manifest).expanduser()
        if raw.is_symlink():
            raise GPBError("Artifact manifest may not be a symbolic link.")
        verified = verify_artifact(manifest)
        kind = verified["format"]
        if kind not in EXPECTED_FORMATS or kind in records:
            raise GPBError("Need one verified Windows ZIP, prebuilt EXE, and unsigned MSIX.")
        artifact = Path(verified["artifact"])
        if artifact.is_symlink() or not artifact.is_file():
            raise GPBError("Artifact file must be a real regular file.")
        if artifact.suffix.lower() != EXPECTED_FORMATS[kind]:
            raise GPBError("Artifact extension does not match verified format.")
        if artifact.name.casefold() in names:
            raise GPBError("Duplicate Windows release asset filenames.")
        if artifact.stat().st_size > 1024 * 1024 * 1024:
            raise GPBError("Windows artifact exceeds 1 GiB pilot limit.")
        names.add(artifact.name.casefold())
        if kind == "reviewed-prebuilt-windows-exe":
            _verify_x64_exe(artifact)
        elif kind == "unsigned-store-candidate-msix":
            _verify_archive(artifact, True)
        else:
            _verify_archive(artifact, False)
        records[kind] = {
            "path": str(artifact), "name": artifact.name,
            "sha256": verified["sha256"].lower(),
            "size_bytes": artifact.stat().st_size,
        }
    if set(records) != set(EXPECTED_FORMATS):
        raise GPBError("One ZIP, EXE, and unsigned MSIX manifest is required.")
    return {
        "status": "READY_FOR_DRAFT_RELEASE_REVIEW",
        "repo": owner_repo, "tag": tag,
        "source_sha": source_sha.lower(),
        "notes_file": str(notes),
        "assets": records,
        "artifact_count": 3,
        "releases_are_drafts_only": True,
        "public_release_published": False,
        "ghcr_published": False,
        "msix_signed": False,
        "msix_installed": False,
        "msix_store_ready": False,
        "limitations": [
            "Git tag must already exist and resolve to the exact reviewed source commit.",
            "Draft upload does not publish a GitHub Release or a GitHub Package.",
            "The standalone EXE runtime and MSIX installation remain independent tests.",
        ],
    }


def _gh(argv: list[str], label: str):
    result = call(["gh", *argv], timeout=180)
    if result.returncode:
        raise GPBError(f"{label}: {(result.stderr or result.stdout).strip()[-800:]}")
    return result


def _tag_commit(owner_repo: str, tag: str) -> str:
    """Resolve a lightweight or annotated Git tag without changing it."""
    result = _gh(["api", f"repos/{owner_repo}/git/ref/tags/{tag}"], "Git tag lookup failed")
    try:
        obj = json.loads(result.stdout)["object"]
        for _ in range(4):
            kind, sha = obj["type"], obj["sha"]
            if kind == "commit":
                return sha.lower()
            if kind != "tag":
                break
            item = _gh(["api", f"repos/{owner_repo}/git/tags/{sha}"], "Annotated tag lookup failed")
            obj = json.loads(item.stdout)["object"]
    except (ValueError, KeyError, TypeError) as exc:
        raise GPBError("Git tag response is malformed.") from exc
    raise GPBError("Tag does not resolve to a Git commit.")


def _strict_signature_review(owner_repo, tag, source_sha, tag_sha):
    """Require GitHub's cryptographic verification for the two pinned objects."""
    def record(endpoint):
        result = _gh(["api", "--hostname", "github.com", "--method", "GET",
                      f"repos/{owner_repo}/{endpoint}"], "GitHub signature lookup failed")
        try:
            obj = json.loads(result.stdout)
        except (ValueError, TypeError) as exc:
            raise GPBError("GitHub signature lookup returned invalid data.") from exc
        if not isinstance(obj, dict):
            raise GPBError("GitHub signature lookup returned invalid data.")
        return obj

    def pinned_ref():
        ref = record(f"git/ref/tags/{tag}")
        obj = ref.get("object")
        if (ref.get("ref") != f"refs/tags/{tag}" or not isinstance(obj, dict) or
                obj.get("type") != "tag" or obj.get("sha") != tag_sha):
            raise GPBError("Strict signing blocked: GitHub tag is not the exact reviewed annotated tag.")

    def require_verified(kind, obj):
        verification = obj.get("verification")
        if not isinstance(verification, dict) or verification.get("verified") is not True or verification.get("reason") != "valid":
            raise GPBError(f"Strict signing blocked: GitHub has not verified the {kind} signature.")

    pinned_ref()
    remote_tag = record(f"git/tags/{tag_sha}")
    target = remote_tag.get("object")
    if (remote_tag.get("sha") != tag_sha or remote_tag.get("tag") != tag or
            not isinstance(target, dict) or target.get("type") != "commit" or
            target.get("sha") != source_sha):
        raise GPBError("Strict signing blocked: GitHub tag does not directly name the reviewed commit.")
    require_verified("tag", remote_tag)
    remote_commit = record(f"git/commits/{source_sha}")
    if remote_commit.get("sha") != source_sha:
        raise GPBError("Strict signing blocked: GitHub returned a different commit.")
    require_verified("commit", remote_commit)
    pinned_ref()
    return {"policy": "strict", "commit": source_sha, "tag_object": tag_sha,
            "github_verified_commit": True, "github_verified_tag": True}


def create_windows_draft(manifests: list[str], owner_repo: str,
                         tag: str, source_sha: str,
                         notes_file: str, confirmation: str, *,
                         required_tag_object: str | None = None) -> dict:
    """Create a new, existing-tag-pinned draft, then verify downloaded bytes.

    A failed post-create verification leaves the draft for inspection; never
    retry automatically or overwrite an existing release.
    """
    from .distribution_safety import require_release_gate
    require_release_gate()
    preview = preview_windows_draft(manifests, owner_repo, tag, source_sha, notes_file)
    if confirmation != f"{owner_repo}@{tag}":
        raise GPBError("Draft creation requires exact owner/repo@tag confirmation.")
    if required_tag_object is not None and not SHA.fullmatch(required_tag_object):
        raise GPBError("Strict signing requires the full reviewed annotated tag object SHA.")
    if not shutil.which("gh"):
        raise GPBError("GitHub CLI (gh) was not found.")

    commit = _tag_commit(owner_repo, tag)
    if commit != preview["source_sha"]:
        raise GPBError("Existing tag does not point to the reviewed source SHA.")

    result = call(["gh", "api", f"repos/{owner_repo}/releases/tags/{tag}"], timeout=30)
    if result.returncode == 0:
        raise GPBError("A release already exists for this tag; refusing to replace or upload.")
    if "HTTP 404" not in (result.stderr or ""):
        raise GPBError("Cannot prove no release exists. Refusing draft creation: " +
                       (result.stderr or result.stdout)[-600:])

    # Verify source commit is actually reachable before a remote write.
    _gh(["api", f"repos/{owner_repo}/commits/{source_sha}", "--jq", ".sha"],
        "Reviewed source commit lookup failed")

    if required_tag_object is not None:
        signature_evidence = _strict_signature_review(owner_repo, tag, preview["source_sha"],
                                                       required_tag_object.lower())
    else:
        print("WARNING: GitHub cryptographic signatures were not required or checked for this draft.",
              file=sys.stderr, flush=True)
        signature_evidence = {"policy": "warn", "status": "not_checked"}

    artifacts = [preview["assets"][kind]["path"] for kind in EXPECTED_FORMATS]
    command = ["gh", "release", "create", tag, *artifacts, "--repo", owner_repo,
               "--verify-tag", "--draft", "--title", tag,
               "--notes-file", preview["notes_file"]]
    created = call(command, timeout=180)
    if created.returncode:
        raise GPBError("Draft release operation did not succeed. Inspect remote state; " +
                       "do not automatically repeat. " + (created.stderr or created.stdout)[-700:])

    try:
        view = _gh(["release", "view", tag, "--repo", owner_repo, "--json",
                    "tagName,isDraft,assets,url"], "Draft release verification failed")
        state = json.loads(view.stdout)
        if state.get("tagName") != tag or state.get("isDraft") is not True:
            raise GPBError("Created release is not an intact draft; investigate before retry.")
        assets = state.get("assets") or []
        names = {a.get("name") for a in assets}
        expected_names = {Path(a).name for a in artifacts}
        if names != expected_names or len(assets) != 3:
            raise GPBError("Created draft has incorrect asset inventory; do not retry blindly.")
        with tempfile.TemporaryDirectory(prefix="dbp-release-readback-") as temp:
            _gh(["release", "download", tag, "--repo", owner_repo, "--dir", temp],
                "Draft asset download failed")
            import hashlib
            for kind in EXPECTED_FORMATS:
                record = preview["assets"][kind]
                path = Path(temp) / record["name"]
                if not path.is_file() or hashlib.sha256(path.read_bytes()).hexdigest() != record["sha256"]:
                    raise GPBError("Downloaded draft asset checksum mismatch: " + record["name"])
    except (GPBError, ValueError, KeyError, TypeError) as exc:
        raise GPBError("Draft may exist but remote readback verification failed. "
                       "Inspect its assets without rerunning: " + str(exc)) from exc

    return {
        "status": "DRAFT_WINDOWS_RELEASE_ASSETS_VERIFIED",
        "repo": owner_repo, "tag": tag, "url": state.get("url"),
        "assets_verified": 3, "source_sha": source_sha.lower(),
        "signature_review": signature_evidence,
        "draft": True, "published": False,
        "ghcr_published": False, "store_ready": False,
        "note": "GitHub draft assets round-trip verified; public publication was not attempted.",
    }
