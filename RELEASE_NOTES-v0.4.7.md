# Distribution Package Builder v0.4.7

Set up a new release in Distribution Center without re-entering the same listing details and channel identifiers.

- Choose **25 → Add an application or version**, enter the same application name and a new version, then start blank or pick an earlier version to copy.
- Review the proposed channel versions and tags before typing `COPY SETUP`. If DPB cannot infer a custom tag or Scoop branch, enter the exact value or skip that channel.
- The previous version stays unchanged. Release notes, channel URLs, exact asset names, attached files, submission records, and public checks do not carry over. Use option **16** to check the new version separately.

Copying setup from a prior release does not contact providers, upload files, or publish anything. The Windows portable EXE is unsigned and requires the separately installed Microsoft Visual C++ v14 x64 Redistributable.
