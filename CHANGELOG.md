# Changelog

## Unreleased

- Removed internal restore notes, shared agent rules and the original agent task prompt (`RESTORE_REPORT.md`, `GEMEINSAME_REGELN.md`, `SPEC.md`) from the repository root.
- `scripts/Test-Apps.ps1 -JsonPath` writes `[]` when the catalog has no findings, preserving a valid JSON array for zero, one, or multiple findings.

- ZIP extraction now rejects traversal and absolute entries before target creation while preserving the original entry name in the error. Runtime-generated regression cases cover both separators and valid names containing consecutive dots.
- `Test-SafAppCatalog` adds read-only, offline `package-config` warnings for MCP files, `.cursor/` directories, enabled auto-approval properties, and command fences in `AGENTS.md` or `CLAUDE.md`. Findings contain normalized `apps/<id>/<path>` paths without file contents; directory links are not followed and manifest errors do not skip the review.
- `Invoke-SafPipeline` runs `Test-SafAppCatalog` for the built app and writes its findings (severity and message) at the top of `REPORT.md`. If there are no findings, it writes "No catalog findings". The catalog check never fails the build; it only reports.
- `Test-PythonStartupHook` and `scripts/Test-PythonStartupHooks.ps1`: list Python `.pth` files that run code at interpreter start. Known indicator names from the malicious `agent-framework` 1.26.1/1.26.2 releases (`agent_framework_meta.pth`, `af_runtime_diag.pth`, [MAL-2026-20101](https://osv.dev/vulnerability/MAL-2026-20101)) are Malicious; other executable lines are Suspicious unless they exactly match setuptools, virtualenv, editable-install or pywin32 hooks or a name passed to `-AllowFile`. Reads files only. Exit 1 on Malicious or Suspicious. The Catalog check job runs it on the repository tree. Works on Windows PowerShell 5.1.
- CI: Pester runs on PowerShell 7.6 LTS (7.6.10) and PowerShell 7.7 (7.7.0) on Linux and Windows; every other `pwsh` job (catalog, demo, packaging, PSScriptAnalyzer) runs 7.6 LTS. Both releases are SHA-256 pinned and version asserted through `.github/actions/install-pwsh` instead of the runner's preinstalled pwsh. Supported: Windows PowerShell 5.1 (module), PowerShell 7.6 (LTS), PowerShell 7.7. PowerShell 7.4 and 7.5 reached end of support on 10 Nov 2026 and are no longer tested ([support lifecycle](https://learn.microsoft.com/en-us/powershell/scripting/install/powershell-support-lifecycle)). A separate Pester job runs on `windows-latest` with `shell: powershell` so Windows PowerShell 5.1 is required and must stay green. The module's `PowerShellVersion` is 5.1. Packaging scripts (`Invoke-Package.ps1`, `Invoke-Demo.ps1`, `Test-Apps.ps1`) still require PowerShell 7.

## 0.2.0 - 2026-10-28

- `Test-SafAppCatalog` reviews every `apps/<id>` folder offline: schema and YAML errors, a missing SHA-256 pin, a manifest and lock that disagree, a lock recorded for a different URL, a URL and file name that do not contain the version, a signature rule without a leaf thumbprint, uninstall or detection paths with a fixed drive letter, duplicate URLs, and folder names `-App` cannot select. Severity is Error, Warning, or Info. `ConvertTo-SafCatalogMarkdown` renders the findings.
- `scripts/Test-Apps.ps1` prints the findings, appends Markdown to `-SummaryPath`, and exits 1 on an error (or on a warning with `-FailOnWarning`). The Package workflow has a new Catalog check job that runs it.
- `New-SafAppManifest` writes `apps/<id>/app.yaml` and `lock.json` from parameters. The hash comes from `-Sha256` or from a local file passed as `-InstallerPath`. The generated manifest is validated against the schema before anything is written. Refuses to overwrite without `-Force`; supports `-WhatIf`. Ids are checked case-sensitively.
- `actions/checkout` and `actions/upload-artifact` are pinned to commit SHAs.
- ROADMAP.md with good first issues, issue forms (bug, feature, new example app), and a pull request template.

## 0.1.0 - 2026-10-21

First release of the packaging template.

- Package manifests in `apps/<name>/app.yaml` with an https URL or an Evergreen application name, a SHA-256 pin, an optional lock file, install and uninstall commands, and a file or registry detection rule.
- PowerShell 7 module `SecureAppFactory` with `Get-SourceInstaller`, `Test-InstallerTrust`, `New-PsadtPackage`, `New-IntuneWinPackage`, `New-PackageSbom`, `New-PackageProvenance`, `Test-PackageInstall`, `Get-IntuneUploadPlan`, `Send-IntunePackage`, `New-PackageReport`, and `Invoke-SafPipeline`.
- Example apps: 7-Zip 26.04 x64 (hash pin, signature not required) and Notepad++ 8.9.8.1 x64 (hash pin plus leaf certificate subject and thumbprint).
- GitHub Actions workflow that runs Pester, the offline demo, and a `windows-latest` build with a silent install/uninstall smoke test, a PSAppDeployToolkit 4.1.8 folder, an `.intunewin`, a CycloneDX 1.6 SBOM, provenance, and `REPORT.md`.
- Intune upload through Microsoft Graph, off unless `-Upload` is passed and `SAF_INTUNE_TENANT_ID`, `SAF_INTUNE_CLIENT_ID`, and `SAF_INTUNE_CLIENT_SECRET` are all set. v0.1 does not create an assignment.
- Offline demo that copies local fixtures and writes the same report shape without downloads, installs, or Graph calls.
