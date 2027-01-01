# Distribution Package Builder Privacy Policy

**Publisher:** Nathan Varner (NathanVarner27)  
**Last updated:** January 1, 2027
**Scope:** Distribution Package Builder (DPB), including the Windows Microsoft Store build. Feature availability varies by version.

### What DPB accesses and stores locally

DPB reads the project folders, repositories, and files you select to inspect, package, and verify software. Those files can contain personal information, such as names, email addresses, or usernames in file paths. DPB saves settings, recently selected repository paths, and Distribution Center records on your device. These records can include release metadata, links, attached file paths, and review notes. Reports, logs, and packages you create are saved locally and can contain project details.

DPB does not require a DPB account. Opening or inspecting a local project does not by itself upload its contents.

For versions that support documentation layout preferences, DPB stores the selected single-README or separate-version-note style locally, keyed by the saved application name. Reviewed documentation proposals are written to a separate local folder and may include project information; they do not silently edit or publish the source repository.

For versions with live release coordination, the user chooses a local checkpoint folder. It records application and channel identifiers, exact file paths and hashes, source/recipe commit identifiers, action state, reported receipt URLs and reviewed GitHub Actions run identifiers. Keep these ordinary local JSON records private; they are not separately encrypted. The coordinator does not persist provider credentials in this checkpoint.

### When information leaves your device

- **Online checks and downloads.** When you run an online check or request a download, DPB or the tool it invokes contacts the relevant service. The service can receive your IP address and request details such as a repository name, package identifier, version, or URL. The service handles that information under its own privacy policy.
- **Uploads and publishing.** If you approve an upload or publishing action, the selected provider, such as GitHub or npm, receives the files and release information you submit. These workflows may use credentials already configured in your provider tools. Review packages and metadata before sharing them; a public upload can expose any personal information they contain.
- **Optional integrations.** DPB does not bundle an AI model. Its AI request export creates a local file containing repository metadata, which can include names and paths, rather than source code. If you separately authorize an external adapter, it runs under your user permissions and can handle that data according to its own configuration. If NDlog is available and recording, DPB can pass it basic session events and app version information. DPB’s event messages do not include repository paths, command arguments, or command output.

### Your choices and access

In versions with **Settings → Privacy & Security**, you can turn off remembering the last project folder or forget the saved path. This does not remove the active session selection, earlier exports, Distribution Center records, or data held by another app. **Market Readiness** examines selected files locally; it does not run them or send them anywhere. Its optional report omits the selected paths and matched text but includes file hashes, which can identify known builds.

You can use local preparation and verification without running online checks, uploading files, or invoking an external AI adapter. You can review, copy, or remove local settings and Distribution Center records from your Windows user profile and delete exports from the folders where you saved them. Use the relevant provider’s controls to manage information you uploaded, or NDlog’s controls to manage its records.

### Optional local SSH signing passphrase storage

In versions providing **Settings → Privacy & Security → Local SSH signing**, passphrase storage and revealed input are both off by default. DPB-managed local SSH-signed tag creation uses the existing configured Ed25519 key. You may explicitly enable saving, approve use of a previously stored entry for the exact public-key fingerprint, and separately approve saving after a successful local signature verification. On Windows, DPB uses Windows Credential Manager with local-device, current-user persistence. DPB's own settings record only the save/show preferences; the passphrase is not written to those files, included in release exports, or sent to GitHub. Fingerprints can be listed and saved entries removed without displaying the stored passphrase. Disabling saving stops DPB accessing saved entries but does not erase them; use the removal option or Windows Credential Manager to remove individual entries. On other platforms DPB supports transient masked input without persistent credential storage.

Windows provides the protection for those credentials, not a separate DPB master password. Other programs running as the same account, malware, administrator access, or a compromised account can expose or misuse saved credentials; saving the passphrase can weaken the protection of an encrypted private key. Use this only on a trusted individual computer. It is not a backup or a guaranteed recovery mechanism. The optional reveal setting displays characters on-screen and may expose them through screenshots or terminal recordings. External Git, GPG and SSH prompts are managed by those programs, not by DPB.

Local records other than the protected credentials are kept in your Windows user profile or chosen output folders and are subject to their file permissions; ordinary settings and reports are not separately encrypted by DPB. Only share exports and packages after checking them for private information.

### Privacy questions and support

Email **nvarner05@gmail.com** to ask about this policy or to request access to, correction of, or deletion of information you sent directly to the publisher. If you email for support, your email address and anything you send are used to respond to and resolve your request. Please don’t include passwords, access tokens, private source code, or personal information that isn’t needed to answer your question.

This policy will be updated if DPB’s data practices change.
