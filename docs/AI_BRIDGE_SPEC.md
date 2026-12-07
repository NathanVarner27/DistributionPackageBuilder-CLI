# External AI adapter contract — GPB v1 (reserved)

**Scope:** Defines a handoff interface to an independently developed AI engine, not an implementation of that engine. The engine is expected to remain local-first. GPB has no bundled model, provider dependency, Ollama connection, auto-download, or authority to develop/modify the future engine.

## Current manual connection

1. From the CLI, select **7**, choose a folder that the user trusts.
2. GPB writes only the folder path to per-user settings. No adapter code is executed by setting the folder.
3. The state will read `ENGINE_PENDING` until the external engine supplies a compatible adapter in that folder.
4. Select **8** to export an AI analysis request **containing only metadata**. No repository file contents are sent by default.
5. Later, the adapter can be invoked using the direct command below, **only** when the user has reviewed and approved execution of the separately installed adapter.
6. Select **9** to read recommendations, which are sanitized and display-only. GPB does not execute AI-proposed commands or patches.

## Compatibility files supplied by the future engine (not included here)

At the **external user-selected engine folder**:

`gpb-adapter.json`:

```json
{
  "protocol": "gpb-ai-v1",
  "entrypoint": "gpb_adapter.py"
}
```

`gpb_adapter.py`: an engine-owned Python entrypoint that accepts `--request <absolute path> --response <absolute path>`, reads request JSON, and writes response JSON. The adapter must be developed by the future AI-engine project, not GPB. This is local process execution and must be treated as running trusted code.

Invocation when installed and user-authorized:

```powershell
py -3 -m gpb ai set-folder --folder "C:\Example\NLAE"
py -3 -m gpb --repo "D:\Projects\MyLibrary" ai request --file "D:\GPBOutput\ai-request.json"
py -3 -m gpb ai status
py -3 -m gpb ai invoke --request "D:\GPBOutput\ai-request.json" --file "D:\GPBOutput\ai-response.json" --approve
py -3 -m gpb ai read-response --file "D:\GPBOutput\ai-response.json"
```

The `invoke` operation calls the external Python adapter in a new interpreter (`python -I`, 120-second timeout), without a shell. This boundary does **not** sandbox the adapter: it runs with user permissions, so explicit trust and approval matter.

## Request schema: metadata only

```json
{
  "schema": "gpb-ai-v1",
  "operation": "suggest-library-extractions",
  "source_type": "metadata-only",
  "allow_source_modifications": false,
  "allow_tool_execution": false,
  "allow_publishing": false,
  "repository_metadata": {
    "name": "demo-library",
    "root": "[local path omitted]",
    "formats": ["npm"],
    "candidates": ["src"]
  },
  "questions": ["Which components might become independent reusable libraries?"]
}
```

GPB emits additional scanner metadata: language counts, candidate file paths, warnings, and other recognized formats. No source code is included.

## Response schema

```json
{
  "schema": "gpb-ai-v1",
  "recommendations": [
    {
      "component": "src/audio-identification",
      "rationale": "Potentially self-contained format-identification functionality; check actual imports and license",
      "suggested_format": "npm",
      "confidence": "low",
      "files": ["src/audio-identification/index.js"]
    }
  ]
}
```

Every recommendation is **advisory**, subject to human review. The main application truncates text lengths, validates schema, and does not run arbitrary instructions in responses. In v1 the AI cannot read arbitrary files, access tokens, execute tests, install dependencies, modify a repository, or publish.

## Later Toolkit guided installation (not implemented)

Future Toolkit UI could present: choose engine version/source -> select install directory -> review downloads/signatures/hashes -> explicit approval -> perform installation -> adapter capability check -> test metadata request -> enable integration. Failures should restore the previous selection. This does not authorize coding the separate engine before its existing release gates.

## Planned bridge improvements

- Add explicit capability negotiation, adapter version compatibility, and a built-in interoperability test.
- Offer tightly reviewed source-file selections after the metadata-only scan; require opt-in for each file exposure.
- Obtain structured proposals with verified provenance, file-level rationale, and tests, but never allow AI to auto-execute them.
- Separate AI-generated changes into a reviewable patch/worktree for approval and deterministic testing.
