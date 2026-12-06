# ZIP-slip regression tests for archive entry paths

Date: 2026-12-01

## Problem

`Expand-SafZip` extracts the pinned toolkit archive and the pinned content-prep archive. An archive entry that traverses out of the destination must not create a file elsewhere, and the error must identify the offending entry so that the rejected archive can be diagnosed.

The current implementation already converts each entry target to a full path and checks it against the destination prefix using platform-appropriate case comparison. Existing Pester coverage verifies one parent traversal entry (`../escaped.txt`) and one valid file name with consecutive dots (`release..old.txt`). The requested topic is therefore only partially implemented; no substitute roadmap item is needed.

The remaining gaps are:

- no regression coverage for `sub/../../evil.txt` or backslash traversal variants;
- no assertion that the error contains the complete original entry name;
- no explicit coverage that a rejected entry creates no outside file, including a partial file;
- no nested valid-name case such as `sub/a..b.txt`;
- no absolute-path cases. The current code strips leading directory separators before validating the target, so slash-rooted entries are relocated under the destination instead of being rejected.

## Goals

- Add deterministic, offline Pester regression tests for forward-slash and backslash traversal entries, including `../evil.txt` and `sub/../../evil.txt`.
- Verify that traversal and absolute entries are rejected before the offending entry creates any file outside the destination.
- Verify that every rejection message contains the exact original archive entry name.
- Preserve valid extraction of `a..b.txt` and `sub/a..b.txt`, including their contents, and retain the existing consecutive-dot case.
- Generate every archive with test setup code at test runtime; commit no ZIP fixtures.
- If the new tests expose a behavior gap, make only the smallest change in the existing extraction helper needed to satisfy them.
- Keep the change within one pull request and below 300 lines of production-and-test code diff.

## Non-goals

- No new public command, parameter, return object, archive format, dependency, or workflow.
- No change to download, hash-pin, packaging, or upload behavior outside archive entry validation.
- No blanket rejection of consecutive dots or other valid file-name characters.
- No transactional rollback of valid entries already extracted inside the destination before a later bad entry is encountered.
- No new defense against pre-existing filesystem links or reparse points inside a caller-supplied destination.
- No general archive size, compression-ratio, encryption, or duplicate-entry policy.

## Behavior for users

The public packaging commands retain their current signatures. When either existing archive-consuming flow encounters a traversal or absolute entry, extraction stops with a terminating error naming that entry. The offending entry must not create or partially create its outside file. Valid entries whose names merely contain consecutive dots continue to extract normally.

There is no new user command to learn. The existing test invocation in the README runs the new regression coverage together with the rest of the suite. The archives exist only under Pester's test drive and require neither network access nor checked-in binary files.

## Proposed approach

Keep the existing single extraction helper and its canonical destination-containment check. Extend its current tests rather than introducing another extraction path. Test rejection, exact diagnostics, outside-file absence, and valid consecutive-dot names as one behavior matrix.

Absolute paths need an explicit syntax check before any leading separator can be discarded. This complements, rather than replaces, canonical target validation: the syntax check rejects rooted input, while the full-path prefix check rejects traversal after path normalization. All validation of an entry must finish before its parent directory or content stream is created.

## Alternatives considered

### Keep only the current canonical target check

This already handles the existing traversal cases, but stripping a leading separator silently turns an absolute entry into a relative one. That does not meet the required rejection behavior and hides malformed archive input. Rejected.

### Reject every entry containing two consecutive dots

This is simpler than path normalization but rejects valid names such as `a..b.txt`. It would reintroduce the false positive addressed by the preceding change. Rejected.

### Replace the helper with native archive expansion

A different expansion API would not provide the project's exact containment and diagnostic contract by itself. It would also replace code shared by both packaging flows and broaden the regression surface without removing the need for these tests. Rejected.

### Stage or roll back the entire extraction

A staging directory or two-pass transaction could remove valid files extracted before a later bad entry. The requirement is that no offending entry write outside the destination, not that the destination be transactional. Staging would add file operations, cleanup cases, and failure modes beyond this small regression change. Rejected.

### Check in prebuilt malicious ZIP files

Binary fixtures are harder to inspect and would duplicate what the standard compression library can create at runtime. Rejected.

## Risks and mitigations

| Risk | Mitigation |
| --- | --- |
| Path rooting and separator behavior differs between Windows and non-Windows systems. | Test both separator forms. Derive absolute entry names from the current test drive so each platform exercises its native absolute form without using a fixed machine path. |
| A regression test could itself write somewhere unintended. | Place the would-be outside file beside the extraction destination within a per-case directory under Pester's test drive, never at a filesystem root, fixed drive path, network path, or user directory. |
| A broad `..` check would reject valid names. | Retain canonical target validation and assert both root and nested consecutive-dot files with exact content checks. |
| Validation after opening an entry stream could leave a partial file. | Require rejection before directory creation or entry extraction and assert that the outside path does not exist after the error. |
| Shared test-drive state could hide an outside write or make archive creation depend on test order. | Give every case its own directory, archive, destination, and outside path; assert that the outside path is absent before extraction as well as afterward. |
| Tests may pass on one supported PowerShell version but fail on another. | Use the existing .NET compression APIs and syntax compatible with Windows PowerShell 5.1; run the full established version matrix. |
| The fix could broaden into unrelated archive hardening. | Limit production edits to rooted-entry recognition and the existing containment path; explicitly exclude transactional extraction and unrelated archive policies. |

## Acceptance criteria

1. Archives containing `../evil.txt`, `sub/../../evil.txt`, `..\evil.txt`, and `sub\..\..\evil.txt` are rejected.
2. Native absolute paths using either directory separator are rejected on each test platform.
3. Each rejection message is the existing containment error followed by the exact original entry name, including its original separators.
4. After every rejection, the computed outside path under the test drive does not exist; no zero-length or partial outside file remains.
5. `a..b.txt` and `sub/a..b.txt` extract to their expected paths with unchanged content. The existing `release..old.txt` coverage remains represented.
6. All ZIP archives are created during test execution, all tests run offline, and no binary fixture is added.
7. Public interfaces are unchanged. The extraction function changes only if a new test demonstrates a real failure, and any such change remains minimal.
8. README, changelog, and the decision record describe the final behavior without claiming unrelated archive protections.
9. The full Pester suite, script analysis, and pre-commit checks pass; CI remains valid on Windows PowerShell 5.1 and PowerShell 7.6 and 7.7.

## Detailed Implementation Plan

### Scope and file boundary

| Repository-relative path | Action | Purpose |
| --- | --- | --- |
| `tests/SecureAppFactory.Tests.ps1` | Modify | Add a runtime ZIP helper and replace the two current extraction tests with the required data-driven regression cases. |
| `src/SecureAppFactory/Private/SafCommon.ps1` | Modify only if Phase 1 is red | Add the smallest rooted-entry guard needed in `Expand-SafZip`; preserve the existing canonical containment check. |
| `README.md` | Modify | Add one short test-section paragraph describing the archive containment coverage next to the existing test command. |
| `CHANGELOG.md` | Modify | Add one `Unreleased` bullet matching the actual test and production changes. |
| `docs/designs/DECISIONS.md` | Create | Record the containment, rooted-path, valid-dot-name, and runtime-fixture decisions. |

This specification is the design input and needs no further edit during implementation. Do not change module manifests, exported functions, versions, external-tool pins, workflows, or other source files. No files are deleted and no dependencies are added. Keep production changes below 15 lines and total production-and-test diff below 300 lines.

### Existing interface and invariants

Retain this private interface exactly:

```powershell
Expand-SafZip [-ZipPath] <string> [-Destination] <string>
```

Do not change its callers, `New-PsadtPackage` or `Resolve-SafContentPrepTool`, and do not add a return value. Keep archive disposal in the existing `finally` block, platform-specific destination case comparison, and the destination-prefix check.

Use one error shape for every traversal or rooted-entry rejection:

```text
Refusing zip entry that escapes the destination: <original entry FullName>
```

The message must use `entry.FullName`, not a normalized or rooted-path-stripped variant. The destination directory itself may already have been created, and valid earlier entries are not rolled back. The offending entry must be rejected before parent-directory creation and before `ExtractToFile` is called for that entry.

### Phase 1: Add the regression tests first

1. In the existing top-level `BeforeAll` in `tests/SecureAppFactory.Tests.ps1`, load `System.IO.Compression` and `System.IO.Compression.FileSystem`, as the current tests already do locally.
2. Add a test helper with this signature:

   ```powershell
   New-SafTestZip [-Path] <string> [-EntryName] <string> [-Content] <string>
   ```

   It must open a new archive with `ZipArchiveMode.Create`, create exactly one file entry using the supplied name verbatim, write the supplied content without appending a newline, and dispose both writer and archive in `finally` blocks. It must not read a fixture or contact the network. Each caller supplies an archive path whose parent directory already exists and whose file name is unused.
3. Replace the current consecutive-dot test with a data-driven `It` using `-ForEach`. Use these cases:

   | Id | Entry name |
   | --- | --- |
   | `existing` | `release..old.txt` |
   | `root` | `a..b.txt` |
   | `nested` | `sub/a..b.txt` |

   For each case, create `$TestDrive/<Id>/payload.zip` and `$TestDrive/<Id>/out`; call `Expand-SafZip` through the existing `InModuleScope SecureAppFactory -Parameters` pattern; assert the expected extracted file exists; assert its raw content is exactly `safe content`. The nested case must also demonstrate creation of the `sub` directory.
4. Replace the current single traversal test with a data-driven rejection test using these exact entries:

   | Id | Entry name |
   | --- | --- |
   | `parent-forward` | `../evil.txt` |
   | `nested-forward` | `sub/../../evil.txt` |
   | `parent-backslash` | `..\evil.txt` |
   | `nested-backslash` | `sub\..\..\evil.txt` |

   For every case, create a fresh `$TestDrive/<Id>` directory with `payload.zip`, destination `out`, and expected outside path `evil.txt` directly under that case directory. Use a non-empty payload of `must not be written`. Assert the outside path is absent before extraction. Capture the exception message inside `InModuleScope` using the established `try`/`catch` pattern, then assert the outside path is still absent. Assert the message with `Should -BeExactly` against the error shape above and the original entry name. A missing exception must therefore fail the test.
5. Add a separate absolute-path test that computes its cases at run time:
   - Determine Windows with `System.Environment.OSVersion.Platform` equal to `System.PlatformID.Win32NT`, not the `$IsWindows` variable alone, so Windows PowerShell 5.1 is included.
   - Iterate over two separators in this order: backslash then forward slash on Windows; forward slash then backslash on non-Windows. Use the loop index to create a fresh `$TestDrive/absolute-<index>` case directory for each variant.
   - In each case directory, set the destination to `out` and the outside path to the full path `evil.txt` under that case directory. Create the archive entry from that outside path. For the backslash variant, replace every forward slash with a backslash; for the forward-slash variant, replace every backslash with a forward slash. This yields a native absolute path and an alternate-separator absolute path on every platform without a fixed root or drive path.
   - Use a fresh `payload.zip` and the same non-empty payload, pre/post outside-path-absence assertions, and exact original-entry message assertion as the traversal cases. On non-Windows, the backslash variant specifically covers rooted input after the helper's separator normalization.
6. Run `pwsh -NoLogo -File ./scripts/Invoke-Tests.ps1` before editing production code. The traversal, backslash, and safe-name cases are expected to pass against the current helper. The absolute cases are expected to expose the current rooted-entry acceptance or an unrelated path-format error instead of the required containment diagnostic. Record the actual failures and use them to authorize Phase 2.

### Phase 2: Apply only the demonstrated minimal production fix

If every new test passes, make no change to `SafCommon.ps1`. If the absolute-path tests fail as expected, make only this change in `Expand-SafZip`:

1. Normalize backslashes to forward slashes without calling `TrimStart` on the entry name.
2. Preserve the existing blank-entry skip before path construction.
3. Before `Join-Path`, directory creation, or extraction, reject a normalized entry that starts with `/` or matches the drive-absolute pattern `^[A-Za-z]:/`. This covers slash-rooted, root-relative, UNC-style rooted, extended rooted, and drive-absolute syntax independently of the host running the test. Throw the exact containment error defined above with the original `entry.FullName`.
4. Leave the existing `GetFullPath`, destination-prefix, platform case-comparison, directory-entry, and extraction logic unchanged. Do not restore a substring check for `..`.

The existing canonical check is expected to handle all required traversal and backslash cases without production edits. If one of those cases fails for a different reason, stop rather than introducing a new extraction design; revisit this plan with the concrete failure before expanding the write scope.

Re-run the full Pester command after the conditional fix. All required cases must be green before documentation is finalized.

### Phase 3: Documentation and decision record

1. **README.md:** In `Tests`, immediately after the existing invocation and before the CI version paragraph, add this two-sentence paragraph: "ZIP extraction tests create archives at runtime to verify that traversal and absolute entries cannot write outside the destination, while valid names with consecutive dots still extract. Run this coverage with `pwsh -NoProfile -File ./scripts/Invoke-Tests.ps1`." Do not document the private helper as a public command.
2. **CHANGELOG.md:** Add one bullet under `Unreleased`. If `Expand-SafZip` changed, state that traversal and absolute entries are rejected and that runtime-generated Pester cases cover both separators and consecutive-dot names. If no production change was needed, phrase the bullet as added regression verification only.
3. **docs/designs/DECISIONS.md:** Create a short dated entry with these decisions:
   - canonical full-path containment remains the traversal defense;
   - rooted syntax is rejected before separator stripping or target construction;
   - consecutive dots alone are not suspicious;
   - the original entry name is retained in diagnostics;
   - tests generate archives at runtime and constrain any would-be outside write to the test drive;
   - transactional extraction and unrelated archive policies are out of scope.

### Phase 4: Verification and pull-request limits

Run the required checks from the repository root:

```powershell
pwsh -NoLogo -File ./scripts/Invoke-Tests.ps1
pwsh -NoProfile -Command "Invoke-ScriptAnalyzer -Path . -Recurse -Severity Error"
pre-commit run --all-files
```

Also verify the following before considering the change complete:

- The new tests pass on Windows PowerShell 5.1 and PowerShell 7.6 and 7.7 through the existing CI matrix; no workflow edit is needed.
- No test performs network access and no `.zip` or other binary fixture appears in the diff.
- Every malicious case asserts both the exact original entry in the message and absence of the computed outside file before and after extraction.
- Both requested safe names are present and have content assertions.
- The diff contains only the allowlisted files and fewer than 300 lines of production-and-test changes.
- No version, release, repository setting, or unrelated documentation changes are included.
