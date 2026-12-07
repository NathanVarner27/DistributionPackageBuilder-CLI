"""Preview-only Catalogue alpha.17 dependency broker client for Distribution Package Builder.

The caller cannot install, elevate, approve, enable Windows features, or reuse a
Catalogue command from a receipt. All execution is restricted to the existing,
user-selected Invoke-CatalogueDependencyReview.ps1 preview-only bridge.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

APP_ID = "github-package-builder"
APP_NAME = "Distribution Package Builder"
BRIDGE_RELATIVE_PATH = Path("scripts") / "Invoke-CatalogueDependencyReview.ps1"
CONFIG_SCHEMA = "gpb-catalogue-link-v1"
RECEIPT_SCHEMA_VERSION = 1
MAX_RECEIPT_BYTES = 128 * 1024

REQUEST = {
    "schema_version": 1,
    "app_id": APP_ID,
    "app_name": APP_NAME,
    "requests": [
        {
            "provider": "winget",
            "action": "install",
            "package_id": "chocolatey.chocolatey",
            "reason": "Optional Chocolatey package manager for build prerequisites; do not reinstall an existing installation.",
        },
        {
            "provider": "windows-feature",
            "action": "enable",
            "feature_id": "windows-sandbox",
            "reason": "Optional isolated Windows application testing on eligible editions only; never enable on Windows Home.",
        },
    ],
}


class CatalogueBridgeError(ValueError):
    """An unavailable, invalid, or unsafe preview-only handoff."""


def settings_path() -> Path:
    base = Path(os.environ["LOCALAPPDATA"]) if os.environ.get("LOCALAPPDATA") else Path.home() / ".config"
    return base / "GitHubPackageBuilder" / "catalogue-bridge.json"


def _validate_root(value: str | Path) -> Path:
    raw = Path(value).expanduser()
    if not raw.is_absolute() or not raw.is_dir():
        raise CatalogueBridgeError("Choose an existing absolute Catalogue application folder.")
    root = raw.resolve()
    if root == Path(root.anchor):
        raise CatalogueBridgeError("Catalogue location cannot be a drive root.")
    script = root / BRIDGE_RELATIVE_PATH
    if not script.is_file() or script.is_symlink() or not script.resolve().is_relative_to(root):
        raise CatalogueBridgeError("Catalogue alpha.17 preview bridge was not found inside the selected folder.")
    return root


def configured_root() -> Path | None:
    path = settings_path()
    if not path.is_file():
        return None
    try:
        if path.stat().st_size > 4096:
            raise CatalogueBridgeError("Catalogue configuration is too large.")
        data = json.loads(path.read_text(encoding="utf-8-sig"))
        if not isinstance(data, dict) or data.get("schema") != CONFIG_SCHEMA or not isinstance(data.get("root"), str):
            raise CatalogueBridgeError("Catalogue configuration has an unknown format.")
        return _validate_root(data["root"])
    except (OSError, UnicodeError, ValueError) as exc:
        raise CatalogueBridgeError("Saved Catalogue location is invalid; choose it again: " + str(exc)) from exc


def configure_root(folder: str | Path) -> Path:
    root = _validate_root(folder)
    dest = settings_path()
    dest.parent.mkdir(parents=True, exist_ok=True)
    temporary = dest.with_name(dest.name + ".tmp")
    try:
        temporary.write_text(
            json.dumps({"schema": CONFIG_SCHEMA, "root": str(root)}, indent=2) + "\n",
            encoding="utf-8",
        )
        os.replace(temporary, dest)
    finally:
        if temporary.is_file():
            temporary.unlink()
    return root


def locate_catalogue() -> dict:
    """Never infer trust/compatibility from a folder name or bridge presence."""
    saved = settings_path()
    try:
        root = configured_root()
        if root is not None:
            return {"status": "linked", "root": str(root), "source": "saved user setting",
                    "bridge": str(root / BRIDGE_RELATIVE_PATH), "version_verified": False}
    except CatalogueBridgeError as exc:
        return {"status": "unverified", "root": None, "source": "saved user setting",
                "reason": str(exc), "version_verified": False}
    candidates = []
    env = os.environ.get("NATHANS_CATALOGUE_ROOT", "")
    if env.strip():
        candidates.append(("environment hint", env))
    for source, hint in candidates:
        try:
            root = _validate_root(hint)
        except (CatalogueBridgeError, OSError, ValueError):
            continue
        return {"status": "detected (not linked)", "root": str(root),
                "source": source, "bridge": str(root / BRIDGE_RELATIVE_PATH),
                "version_verified": False}
    return {"status": "missing", "root": None, "source": "local discovery",
            "reason": "Set the folder containing scripts/Invoke-CatalogueDependencyReview.ps1.",
            "version_verified": False}


def _run_readonly(command: list[str], timeout: int = 12) -> subprocess.CompletedProcess:
    return subprocess.run(command, capture_output=True, text=True, encoding="utf-8",
                          errors="replace", stdin=subprocess.DEVNULL, timeout=timeout,
                          check=False)


def check_chocolatey() -> dict:
    if os.name != "nt":
        return {"id": "chocolatey", "status": "unsupported", "detail": "Requires Windows."}
    exe = shutil.which("choco.exe") or shutil.which("choco")
    if not exe:
        return {"id": "chocolatey", "status": "missing", "detail": "No choco executable located on PATH."}
    result = {"id": "chocolatey", "status": "unverified",
              "detail": "Chocolatey executable located; version/publisher not verified.",
              "path": exe}
    try:
        response = _run_readonly([exe, "--version"], timeout=12)
        value = response.stdout.strip().splitlines()
        if response.returncode == 0 and value and value[0][:1].isdigit():
            result.update({"status": "installed", "version": value[0][:100],
                           "detail": "Chocolatey located and version reported (publisher not verified)."})
    except (OSError, subprocess.TimeoutExpired):
        pass
    return result


def windows_edition() -> str:
    if os.name != "nt":
        return "non-windows"
    try:
        import winreg
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,
                            r"SOFTWARE\Microsoft\Windows NT\CurrentVersion") as key:
            edition, _ = winreg.QueryValueEx(key, "EditionID")
        return str(edition)
    except (OSError, ImportError, ValueError):
        return "unknown"


def check_windows_sandbox() -> dict:
    if os.name != "nt":
        return {"id": "windows-sandbox", "status": "unsupported", "detail": "Requires supported Windows editions."}
    edition = windows_edition()
    # Home/Core variants are unsupported; never query/enable an optional feature on Home.
    if edition.lower().startswith("core") or "home" in edition.lower():
        return {"id": "windows-sandbox", "status": "unsupported",
                "detail": "Windows Home edition does not support Windows Sandbox.", "edition": edition}
    supported = ("professional", "enterprise", "education")
    if not any(edition.lower().startswith(p) for p in supported):
        return {"id": "windows-sandbox", "status": "unverified",
                "detail": "Windows edition eligibility cannot be confirmed.", "edition": edition}
    powershell = shutil.which("powershell.exe") or shutil.which("pwsh.exe")
    if not powershell:
        return {"id": "windows-sandbox", "status": "unverified",
                "detail": "Read-only Windows feature probe unavailable.", "edition": edition}
    command = [
        powershell, "-NoProfile", "-NonInteractive", "-Command",
        "(Get-WindowsOptionalFeature -Online -FeatureName Containers-DisposableClientVM -ErrorAction Stop).State",
    ]
    try:
        response = _run_readonly(command)
        if response.returncode == 0:
            states = [line.strip().lower() for line in response.stdout.splitlines()]
            if "enabled" in states:
                return {"id": "windows-sandbox", "status": "installed",
                        "detail": "Windows Sandbox feature reports Enabled.", "edition": edition}
            if "disabled" in states:
                return {"id": "windows-sandbox", "status": "missing",
                        "detail": "Windows Sandbox feature reports Disabled.", "edition": edition}
    except (OSError, subprocess.TimeoutExpired):
        pass
    return {"id": "windows-sandbox", "status": "unverified",
            "detail": "Could not verify Windows feature state; no change attempted.", "edition": edition}


def dependency_status() -> list[dict]:
    """Separate application-owned verification; never trust preview as install evidence."""
    return [check_chocolatey(), check_windows_sandbox()]


def canonical_request_sha256(request_bytes: bytes) -> str:
    """Match Catalogue alpha.17's normalized JSON request fingerprint.

    Catalogue hashes the validated JSON object with sorted keys and compact
    separators, not the pretty-printed bytes sent through the PowerShell bridge.
    Reject any mutation of this fixed, approved preview-only request.
    """
    try:
        decoded = json.loads(request_bytes.decode("utf-8"))
    except (UnicodeError, ValueError) as exc:
        raise CatalogueBridgeError("Cannot validate the original Catalogue request.") from exc
    if decoded != REQUEST:
        raise CatalogueBridgeError("The Catalogue request changed before receipt validation.")
    canonical = json.dumps(decoded, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def validate_receipt(receipt: object, request_bytes: bytes) -> dict:
    if not isinstance(receipt, dict):
        raise CatalogueBridgeError("Catalogue receipt is not a JSON object.")
    if type(receipt.get("schema_version")) is not int or receipt["schema_version"] != RECEIPT_SCHEMA_VERSION:
        raise CatalogueBridgeError("Catalogue receipt protocol version is not supported.")
    if receipt.get("app_id") != APP_ID:
        raise CatalogueBridgeError("Catalogue receipt app ID mismatch.")
    if receipt.get("request_sha256") != canonical_request_sha256(request_bytes):
        raise CatalogueBridgeError("Catalogue receipt did not match the canonical validated request.")
    if receipt.get("action_performed") is not False:
        raise CatalogueBridgeError("Catalogue did not confirm preview-only action_performed=false.")
    steps = receipt.get("steps")
    if not isinstance(steps, list) or len(steps) != 2:
        raise CatalogueBridgeError("Catalogue receipt has missing or unexpected dependency steps.")
    expected = {
        "chocolatey.chocolatey": ("winget", "install"),
        "windows-sandbox": ("windows-feature", "enable"),
    }
    found = set()
    for step in steps:
        if not isinstance(step, dict) or step.get("target") not in expected:
            raise CatalogueBridgeError("Catalogue receipt contains an unexpected target.")
        target = step["target"]
        if target in found:
            raise CatalogueBridgeError("Catalogue receipt has duplicate dependency targets.")
        found.add(target)
        if (step.get("provider"), step.get("action")) != expected[target]:
            raise CatalogueBridgeError("Catalogue receipt contains unexpected provider/action.")
        if step.get("action_performed") is not False or step.get("execution_permitted_from_service") is True:
            raise CatalogueBridgeError("Catalogue step does not confirm non-execution.")
    return receipt


def _catalogue_powershell7() -> str:
    """Select and verify PowerShell 7+ for Catalogue's #requires -Version 7.

    Never launch the Catalogue bridge using the legacy powershell.exe (5.1).
    The separate Sandbox read-only feature probe can still use 5.1.
    """
    pwsh = shutil.which("pwsh.exe") or shutil.which("pwsh")
    if not pwsh:
        raise CatalogueBridgeError(
            "Catalogue requires PowerShell 7+ (pwsh.exe); Windows PowerShell 5.1 "
            "cannot run its bridge. Install/link PowerShell 7 manually and retry."
        )
    try:
        response = _run_readonly(
            [pwsh, "-NoProfile", "-NonInteractive", "-Command",
             "[int]$PSVersionTable.PSVersion.Major"],
            timeout=12,
        )
    except subprocess.TimeoutExpired as exc:
        raise CatalogueBridgeError("PowerShell 7 version check timed out; no bridge started.") from exc
    except OSError as exc:
        if (getattr(exc, "winerror", None) == 740 or getattr(exc, "errno", None) == 740
                or "requires elevation" in str(exc).lower()):
            raise CatalogueBridgeError(
                "Windows requires elevation to start pwsh.exe in this session. "
                "DBP will not bypass UAC or automatically request administrator rights. "
                "Check PowerShell 7 compatibility settings or your device policy; "
                "the Catalogue preview has not started."
            ) from exc
        raise CatalogueBridgeError(
            "PowerShell 7 could not start; no Catalogue bridge invoked: " + str(exc)
        ) from exc
    values = (response.stdout or "").strip().splitlines()
    if response.returncode != 0 or not values or not values[-1].strip().isdigit():
        raise CatalogueBridgeError("PowerShell version probe did not return a verified major version.")
    if int(values[-1].strip()) < 7:
        raise CatalogueBridgeError("Catalogue requires PowerShell 7+; detected an older PowerShell runtime.")
    return pwsh


def review_with_catalogue(root: str | Path | None = None, timeout: int = 45) -> dict:
    if os.name != "nt":
        raise CatalogueBridgeError("Catalogue Windows dependency broker requires Windows; no changes attempted.")
    if root is None:
        detected = locate_catalogue()
        if not detected.get("root"):
            raise CatalogueBridgeError(detected.get("reason", "Catalogue unavailable; use manual fallback."))
        root = detected["root"]
    actual_root = _validate_root(root)
    powershell = _catalogue_powershell7()
    before = dependency_status()
    with tempfile.TemporaryDirectory(prefix="GHPB-CataloguePreview-") as temporary:
        request_path = Path(temporary) / "request.json"
        receipt_path = Path(temporary) / "receipt.json"
        request_bytes = (json.dumps(REQUEST, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
        request_path.write_bytes(request_bytes)
        argv = [
            powershell, "-NoProfile", "-NonInteractive", "-File",
            str(actual_root / BRIDGE_RELATIVE_PATH),
            "-CatalogueRoot", str(actual_root),
            "-RequestPath", str(request_path),
            "-JsonOut", str(receipt_path),
        ]
        try:
            completed = _run_readonly(argv, timeout=timeout)
        except subprocess.TimeoutExpired as exc:
            raise CatalogueBridgeError("Catalogue bridge timed out. No installation was authorized.") from exc
        except OSError as exc:
            raise CatalogueBridgeError("Cannot start Catalogue preview: " + str(exc)) from exc
        if completed.returncode != 0:
            detail = (completed.stderr or completed.stdout or "unknown error").strip()[-700:]
            raise CatalogueBridgeError("Catalogue preview failed (exit " + str(completed.returncode) +
                                       "): " + detail)
        if not receipt_path.is_file() or receipt_path.stat().st_size > MAX_RECEIPT_BYTES:
            raise CatalogueBridgeError("Catalogue did not return a bounded JSON receipt.")
        try:
            parsed = json.loads(receipt_path.read_text(encoding="utf-8-sig"))
        except (UnicodeError, ValueError, OSError) as exc:
            raise CatalogueBridgeError("Catalogue JSON receipt could not be parsed.") from exc
        validated = validate_receipt(parsed, request_bytes)
    after = dependency_status()   # Independently probe again, not a receipt assertion.
    return {
        "status": "PREVIEW_VERIFIED",
        "catalogue_root": str(actual_root),
        "receipt": validated,
        "before": before,
        "after": after,
        "note": "Read-only review. No installation, feature enablement or admin approval performed.",
    }


def manual_fallback() -> str:
    return (
        "Catalogue is unavailable or not linked. Manual read-only checks:\n"
        " - Chocolatey: use 'Get-Command choco -ErrorAction SilentlyContinue' in PowerShell.\n"
        " - Windows edition: inspect Settings > System > About (Windows Home cannot use Sandbox).\n"
        " - On eligible Windows editions, an administrator may review the feature state separately.\n"
        " - Catalogue installation/repair is never performed by this application.\n"
        " - For help, consult https://docs.chocolatey.org/ and "
        "https://learn.microsoft.com/windows/security/application-security/"
        "application-isolation/windows-sandbox/ ."
    )
