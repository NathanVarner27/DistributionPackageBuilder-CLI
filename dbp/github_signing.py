"""User guidance only; this module never runs Git or contacts GitHub."""

GITHUB_SIGNING_NOTE = (
    "GitHub signature verification (optional unless required by the repository): "
    "Pushing from the command line does not sign commits or tags. "
    "To get GitHub's Verified badge, first configure a GPG or SSH signing key "
    "and register its public key with GitHub, then sign new commits with "
    "git commit -S and new release tags with git tag -s. "
    "Check the exact commit and tag on GitHub after pushing. "
    "Vigilant Mode displays signature status; it does not sign anything. "
    "This is separate from Windows EXE, installer, and MSIX signing. "
    "Help: https://docs.github.com/en/authentication/managing-commit-signature-verification/"
    "displaying-verification-statuses-for-all-of-your-commits"
)
