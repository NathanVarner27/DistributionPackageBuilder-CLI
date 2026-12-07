"""Read-only Nathan's Ecosystem integrations and reviewed ProjectShell migration handoff.

This module never downloads applications, edits ProjectShell's profile store,
renames shortcuts, launches an installer, or silently opens a browser.
"""
from __future__ import annotations

import json
import os
from pathlib import Path

CATALOGUE_NOTICE = (
    "Nathan's Catalogue — Coming Soon\n"
    "Nathan's Catalogue is being developed as the standalone, local-first "
    "tool and dependency manager for Nathan's Ecosystem. When its public "
    "distribution is available, this section will provide a reviewed "
    "download and a handoff to Catalogue for optional dependencies.\n"
    "Catalogue is not required to use Distribution Package Builder's existing "
    "local packaging features. No installation, download, or system "
    "change will be performed from this placeholder.\n"
    "For automatic project startup and saved application-folder defaults, "
    "choose menu 18 to review ProjectShell downloads and link a saved project."
)

PROJECTSHELL_REPOSITORY = "https://github.com/NathanVarner27/ProjectShell"
PROJECTSHELL_RELEASES = PROJECTSHELL_REPOSITORY + "/releases"
MIGRATION_SCHEMA = "nrb-projectshell-rename-preview-v1"
FOLDER_SETTINGS_SCHEMA = "dbp-distribution-folder-v1"
LEGACY_FOLDER_SCHEMA = "nrb-distribution-folder-v1"


def _appdata() -> Path:
    local = os.environ.get("LOCALAPPDATA", "").strip()
    return Path(local) if local else Path.home() / ".config"


def folder_settings_file() -> Path:
    # New branding uses a new directory. Read, but never mutate, old GPB settings.
    return _appdata() / "DistributionBuilderPilot" / "distribution.json"


def projectshell_profiles_file() -> Path:
    return _appdata() / "ProjectShell" / "profiles.json"


def _existing_folder(path: str) -> str | None:
    try:
        if not isinstance(path, str) or not path.strip():
            return None
        folder = Path(path).expanduser()
        if not folder.is_absolute() or not folder.is_dir():
            return None
        return str(folder.resolve())
    except (OSError, ValueError):
        return None


def saved_distribution_folder() -> str | None:
    try:
        path = folder_settings_file()
        if not path.exists():
            path = _appdata() / "NathansReleaseBuilder" / "distribution.json"
        if not path.is_file() or path.stat().st_size > 4096:
            return None
        value = json.loads(path.read_text(encoding="utf-8-sig"))
        if not isinstance(value, dict) or value.get("schema") not in (FOLDER_SETTINGS_SCHEMA, LEGACY_FOLDER_SCHEMA):
            return None
        return _existing_folder(value.get("folder", ""))
    except (OSError, ValueError, TypeError):
        return None


def remember_distribution_folder(path: str) -> bool:
    """Save a reviewed folder for later launches. Never write ProjectShell data."""
    confirmed = _existing_folder(path)
    if not confirmed:
        return False
    try:
        target = folder_settings_file()
        target.parent.mkdir(parents=True, exist_ok=True)
        payload = {"schema": FOLDER_SETTINGS_SCHEMA, "folder": confirmed}
        temporary = target.with_name(target.name + ".tmp")
        temporary.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
        os.replace(temporary, target)
        return True
    except OSError:
        return False


def prepared_folder_default() -> dict[str, str]:
    """Active ProjectShell session takes precedence; otherwise last confirmed folder."""
    active = _existing_folder(os.environ.get("PROJECTSHELL_START_DIRECTORY", ""))
    if active:
        return {"path": active, "source": "active ProjectShell starting folder"}
    saved = saved_distribution_folder()
    if saved:
        return {"path": saved, "source": "last selected application folder"}
    return {"path": str(Path.cwd().resolve()), "source": "current working folder"}


def projectshell_profiles() -> dict:
    """Read ProjectShell's supported v1 JSON store only after an explicit menu choice."""
    filename = projectshell_profiles_file()
    if not filename.is_file():
        return {"status": "NOT_FOUND", "profiles": [], "store": str(filename)}
    try:
        if filename.stat().st_size > 1024 * 1024:
            return {"status": "INVALID_STORE", "profiles": [], "store": str(filename)}
        data = json.loads(filename.read_text(encoding="utf-8-sig"))
        if not isinstance(data, dict) or data.get("Version") != 1 or not isinstance(data.get("Profiles"), list):
            return {"status": "UNSUPPORTED_STORE", "profiles": [], "store": str(filename)}
        items = []
        for profile in data["Profiles"][:300]:
            if not isinstance(profile, dict):
                continue
            profile_id, name = profile.get("Id"), profile.get("Name")
            folder = _existing_folder(profile.get("StartDirectory", ""))
            if isinstance(profile_id, str) and profile_id.strip() and isinstance(name, str) and name.strip() and folder:
                items.append({"id": profile_id, "name": name, "folder": folder})
        return {"status": "OK", "profiles": items, "store": str(filename)}
    except (OSError, ValueError, TypeError, UnicodeError):
        return {"status": "INVALID_STORE", "profiles": [], "store": str(filename)}


def rename_preview(profile: dict, proposed_name: str) -> dict:
    """Create a handoff document, never apply a ProjectShell rename."""
    old = profile.get("name", "")
    folder = profile.get("folder", "")
    identifier = profile.get("id", "")
    new = proposed_name.strip() if isinstance(proposed_name, str) else ""
    if not all(isinstance(x, str) and x.strip() for x in (old, folder, identifier)):
        raise ValueError("Select a valid saved ProjectShell profile.")
    if not new or len(new) > 80 or any(ord(ch) < 32 or ord(ch) == 127 for ch in new):
        raise ValueError("Enter a new project display name (1-80 printable characters).")
    if new.casefold() == old.strip().casefold():
        raise ValueError("New name matches the current ProjectShell project name.")
    return {
        "schema": MIGRATION_SCHEMA,
        "status": "PREVIEW_ONLY",
        "source_application": "GitHub Package Builder",
        "target_application": "Distribution Package Builder",
        "project_shell_profile_id": identifier,
        "previous_project_name": old,
        "proposed_project_name": new,
        "starting_directory": folder,
        "applies_changes": False,
        "note": "Review in ProjectShell's existing Edit shortcut/profile flow. This document never renames profiles or shortcuts."
    }


def save_rename_preview(plan: dict, output: str | Path) -> Path:
    """Write only to a new owner-selected file; existing files are never overwritten."""
    if plan.get("schema") != MIGRATION_SCHEMA or plan.get("status") != "PREVIEW_ONLY":
        raise ValueError("Not a supported reviewed migration preview.")
    target = Path(output).expanduser().resolve()
    if target.suffix.lower() != ".json":
        raise ValueError("Choose a new .json output path.")
    if not target.parent.is_dir():
        raise ValueError("The output parent folder must already exist.")
    with target.open("x", encoding="utf-8") as handle:
        json.dump(plan, handle, indent=2, ensure_ascii=False)
        handle.write("\n")
    return target
