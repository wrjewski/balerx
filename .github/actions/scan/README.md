# Balerx Gate scan action

Download a pinned `balerx` release, check `SHA256SUMS`, verify the Sigstore bundle when `verify` is true, run `balerx scan --quiet`, and upload SARIF.

Pin this action with a version tag. Do not use `@main`.

```yaml
name: Balerx Gate
on:
  pull_request:
  push:
    branches: [main]
permissions:
  contents: read
  security-events: write
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - name: Check out the project
        uses: actions/checkout@v4

      - name: Install cosign
        uses: sigstore/cosign-installer@6f9f17788090df1f26f669e9d70d6ae9567deba6 # v4.1.2
        with:
          cosign-release: v3.1.4

      - name: Scan
        uses: wrjewski/balerx/.github/actions/scan@v0.2.1
        with:
          path: .
          fail-on: high
          sarif-file: balerx.sarif
```

## Inputs

| Name | Default | Notes |
| --- | --- | --- |
| `version` | `0.2.1` | CLI release without a leading `v`. Empty uses the latest release. |
| `repo` | `wrjewski/balerx` | GitHub `owner/name` that publishes the release. |
| `verify` | `true` | Require `cosign`. The job fails if `cosign` is missing or verification fails. Set `false` to skip the signature check. Checksums still run. |
| `path` | `.` | Directory or file to scan. |
| `fail-on` | `high` | Fail the job when a finding is at or above this severity. |
| `sarif-file` | `balerx.sarif` | SARIF path passed to code scanning. |

Code scanning must be enabled. The workflow needs `security-events: write`. The scan step records the exit code so SARIF still uploads when `--fail-on` exits 1. SARIF is not uploaded when install or verification fails before the scan runs.
