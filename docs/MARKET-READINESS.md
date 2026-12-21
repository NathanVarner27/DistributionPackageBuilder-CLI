# Market Readiness and Privacy & Security (private review)

Main menu 26 controls whether DPB remembers the last project. Turning it off
clears the stored path from DPB preferences. The old GitHub Package Builder
preferences file is left intact but cannot restore a forgotten path. The
active project, distribution records, exports and NDLog history are unaffected.

Distribution Center 27 and Update/Publish Everywhere's offline menu offer
the same Market Readiness preview. The queue can review the three already
pinned private GitHub candidate files and compare their hashes against the
pin without changing its order, status or publication permissions.

The noninteractive equivalent is:

    python -m dbp market-readiness candidate.zip app.exe --out New-Review.json
    python -m dbp market-readiness candidate.zip app.exe --compare New-Review.json

Reports omit input names, absolute paths and matched text. File hashes still
identify builds. Use a new local .json output file. Exit 2 means a blocked
check or invalid input. Exit 0 means the examination ran without a blocking
finding; it never means the release is approved. Comparisons reject changed
files and treat reports older than 24 hours as stale.

The preview hashes exact inputs and inspects bounded ZIP-family archive
contents without extracting or executing them. Opaque entries, excessive
member sizes and nested packages are not given a clean result. It cannot
certify secret detection, package safety, licenses or marketplace compliance.
Gitleaks, Syft, Trivy and Defender remain separately scoped local checks that
can be run through the existing safety/review tools. This preview never
installs a tool, updates its DB, contacts a provider, signs or uploads.

DPB's maintainer-only privacy scan runs against its selected reviewed commit
using retained build Python. It stays outside the portable EXE. For Store
submission, use a public policy URL, review the actual package capabilities,
and test the exact package on a clean standard-user Windows machine.
