# Distribution Package Builder v0.5.0

Local release review. This file does not announce a published version.

- Distribution Center separates the optional Microsoft Store shortcut from
  Microsoft's Web Installer. The installer download is signature checked,
  and the save step displays its folder, filename and SHA-256.
- GitHub signing guidance explains commit and annotated tag signatures.
  Check the exact objects locally, then use the strict signed-draft route
  to require GitHub verification before a separately approved draft upload.
- Preview the order of linked destinations with Update or Publish Everywhere.
  The offline rehearsal saves an ordered checkpoint and rechecks pinned
  source and private build files on resume. The rehearsal does not submit
  to providers or unlock public release approval.
- Prepare DPB source variants with a version and optional channel label.
  Keep an alternate source folder or create a source ZIP from a temporary
  copy without editing your checkout.

Before release, verify the final signed source, GitHub CI, final artifact
checksums, redistribution notices, Windows installation and channel status.
