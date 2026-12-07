"""Read-only Windows acceptance of the real ProjectShell v1.1.0 standalone Setup EXE.

Verifies the standalone EXE embeds the exact official release ZIP and bootstrap
verification hash. Does NOT execute the EXE, install software, or publish.
This is not a substitute for interactive desktop/UAC verification.
"""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import struct
import sys
import zipfile

SETUP_SHA256 = "b875ffe9aec864fad264cbd857970582a275760b0f56a3b5ce715d41cdff51e9"
ZIP_SHA256 = "c0d1a2202b99f935cfc0f431a28adea7074225e6b138fff33a4bbedf0b887211"

def checked(path: Path, expected: str) -> bytes:
    blob = path.read_bytes()
    actual = hashlib.sha256(blob).hexdigest()
    if actual != expected:
        raise ValueError(f"Official release hash mismatch for {path.name}: {actual}")
    return blob

def main() -> None:
    if sys.platform != "win32":
        raise RuntimeError("Windows-only ProjectShell release acceptance")
    parser = argparse.ArgumentParser()
    parser.add_argument("--setup", required=True, type=Path)
    parser.add_argument("--zip", required=True, type=Path)
    args = parser.parse_args()
    setup = checked(args.setup, SETUP_SHA256)
    archive = checked(args.zip, ZIP_SHA256)
    with zipfile.ZipFile(args.zip) as z:
        if z.testzip() is not None:
            raise RuntimeError("Official ProjectShell ZIP has CRC errors")
    if len(setup) < 512 or setup[:2] != b"MZ":
        raise RuntimeError("Standalone Setup is missing DOS PE signature")
    header = struct.unpack_from("<I", setup, 0x3c)[0]
    if header > len(setup) - 32 or setup[header:header+4] != b"PE\x00\x00":
        raise RuntimeError("Standalone Setup has invalid PE header")
    if struct.unpack_from("<H", setup, header + 4)[0] != 0x8664:
        raise RuntimeError("Standalone Setup must be Windows x64")
    for attr in (b"requestedExecutionLevel", b"level='asInvoker'",
                 b"CreateProcessW", b"KERNEL32.dll", b"USER32.dll"):
        if attr not in setup:
            raise RuntimeError("Missing standalone PE requirement: " + repr(attr))
    occurrences = setup.count(archive)
    if occurrences != 1:
        raise RuntimeError(f"Expected exactly one unmodified embedded release ZIP, found {occurrences}")
    # Source-built bootstrap checks this exact digest BEFORE extraction.
    if ZIP_SHA256.upper().encode("ascii") not in setup:
        raise RuntimeError("Embedded bootstrap lacks expected ZIP digest")
    print(json.dumps({
        "status": "PROJECTSHELL_V1_1_0_STANDALONE_EMBED_VERIFIED",
        "standalone_sha256": SETUP_SHA256,
        "embedded_zip_sha256": ZIP_SHA256,
        "archive_bytes": len(archive),
        "windows_x64_pe": True,
        "as_invoker": True,
        "exact_embedded_archive_count": 1,
        "installer_executed": False,
        "desktop_or_uac_behavior_tested": False,
        "published": False,
    }, indent=2))

if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print("PROJECTSHELL_STANDALONE_PACKAGE_FAILED: " + str(exc), file=sys.stderr)
        sys.exit(1)
