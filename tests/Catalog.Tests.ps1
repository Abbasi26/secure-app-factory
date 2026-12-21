BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '../src/SecureAppFactory/SecureAppFactory.psd1') -Force
    $script:RepoApps = Join-Path $PSScriptRoot '../apps'
    $script:Hash = 'a' * 64

    function New-TestApp {
        param([string]$Root, [string]$Id, [hashtable]$Overrides = @{})
        $p = @{
            Id               = $Id
            Name             = 'Example Tool'
            Version          = '1.2.3'
            Publisher        = 'Example Publisher'
            Url              = 'https://downloads.example.org/tool/1.2.3/tool-1.2.3-x64.exe'
            Sha256           = $script:Hash
            InstallArguments = '/S'
            UninstallPath    = '{ProgramFiles}\Example Tool\uninstall.exe'
            UninstallArguments = '/S'
            DetectionPath    = '{ProgramFiles}\Example Tool\tool.exe'
            AppsPath         = $Root
        }
        foreach ($key in $Overrides.Keys) { $p[$key] = $Overrides[$key] }
        New-SafAppManifest @p
    }

    function Add-TestTextFile {
        param([string]$Root, [string]$RelativePath, [AllowEmptyString()][string]$Text)
        $path = Join-Path $Root $RelativePath
        $parent = Split-Path -Parent $path
        New-Item -ItemType Directory -Path $parent -Force | Out-Null
        Set-Content -LiteralPath $path -Value $Text -NoNewline
        return $path
    }

    function Get-PackageConfigFinding {
        param([string]$Path)
        return @(Test-SafAppCatalog -Path $Path | Where-Object Check -eq 'package-config')
    }
}

Describe 'Test-SafAppCatalog' {
    It 'finds no errors or warnings in the shipped example apps' {
        $findings = @(Test-SafAppCatalog -Path $script:RepoApps)
        @($findings | Where-Object Severity -in 'Error', 'Warning').Count | Should -Be 0
        @($findings | Where-Object { $_.App -eq '7zip' -and $_.Check -eq 'signature' }).Count | Should -Be 1
    }

    It 'rejects a linked app directory without reading its manifest' {
        $root = Join-Path $TestDrive 'links'
        $other = Join-Path $TestDrive 'outside'
        New-TestApp -Root $other -Id 'fixture' | Out-Null
        New-Item -ItemType Directory -Path $root | Out-Null
        try {
            New-Item -ItemType SymbolicLink -Path (Join-Path $root 'linked') -Target (Join-Path $other 'fixture') -ErrorAction Stop | Out-Null
        }
        catch {
            Set-ItResult -Skipped -Because 'The host does not permit symbolic link creation.'
            return
        }
        $findings = @(Test-SafAppCatalog -Path $root)
        $findings.Count | Should -Be 1
        $findings[0].Check | Should -Be 'link'
        $findings[0].Severity | Should -Be 'Error'
    }

    It 'does not parse linked <FileName> files' -ForEach @(
        @{ FileName = 'app.yaml' }
        @{ FileName = 'lock.json' }
    ) {
        $root = Join-Path $TestDrive ('linked-file-' + $FileName)
        New-TestApp -Root $root -Id 'fixture' | Out-Null
        $path = Join-Path $root ('fixture/' + $FileName)
        $target = Join-Path $TestDrive ('external-' + $FileName)
        Move-Item -LiteralPath $path -Destination $target
        try {
            New-Item -ItemType SymbolicLink -Path $path -Target $target -ErrorAction Stop | Out-Null
        }
        catch {
            Set-ItResult -Skipped -Because 'The host does not permit symbolic link creation.'
            return
        }
        $findings = @(Test-SafAppCatalog -Path $root)
        $findings.Count | Should -Be 1
        $findings[0].Check | Should -Be 'link'
        $findings[0].Severity | Should -Be 'Error'
        $findings[0].Message | Should -Not -Match 'external-'
    }

    It 'reports only missing required app IDs, without duplicating missing findings' {
        $root = Join-Path $TestDrive 'required-apps'
        New-TestApp -Root $root -Id 'included' | Out-Null
        $findings = @(Test-SafAppCatalog -Path $root -RequiredApp @('included', 'missing', 'missing'))
        $missing = @($findings | Where-Object Check -eq 'required-app')
        $missing.Count | Should -Be 1
        $missing[0].App | Should -Be 'missing'
        $missing[0].Severity | Should -Be 'Error'
    }

    It 'makes the CLI fail when a required app was removed and still writes valid JSON' {
        $entry = Join-Path $PSScriptRoot '../scripts/Test-Apps.ps1'
        $root = Join-Path $TestDrive 'removed-app'
        $json = Join-Path $TestDrive 'removed-app.json'
        New-TestApp -Root $root -Id 'included' | Out-Null
        & pwsh -NoLogo -NoProfile -File $entry -Path $root -JsonPath $json -RequiredApp 'missing' | Out-Null
        $LASTEXITCODE | Should -Be 1
        $data = @(Get-Content -LiteralPath $json -Raw | ConvertFrom-Json | ForEach-Object { $_ })
        $data.Check | Should -Contain 'required-app'
    }

    It 'reports a manifest and lock hash mismatch as an error' {
        $root = Join-Path $TestDrive 'mismatch'
        New-TestApp -Root $root -Id 'tool' | Out-Null
        $lockPath = Join-Path $root 'tool/lock.json'
        $lock = Get-Content -Raw $lockPath | ConvertFrom-Json
        $lock.value = 'b' * 64
        $lock | ConvertTo-Json | Set-Content $lockPath
        $findings = @(Test-SafAppCatalog -Path $root)
        @($findings | Where-Object { $_.Severity -eq 'Error' -and $_.Check -eq 'pin' }).Count | Should -Be 1
    }

    It 'reports a missing pin as an error' {
        $root = Join-Path $TestDrive 'nopin'
        New-TestApp -Root $root -Id 'tool' | Out-Null
        Remove-Item (Join-Path $root 'tool/lock.json')
        $yamlPath = Join-Path $root 'tool/app.yaml'
        (Get-Content -Raw $yamlPath) -replace "  value: a{64}\n", '' | Set-Content -NoNewline $yamlPath
        $findings = @(Test-SafAppCatalog -Path $root)
        ($findings | Where-Object Check -eq 'pin').Message | Should -Match 'No SHA-256 pin'
    }

    It 'reports schema errors and unparsable files without stopping at the first app' {
        $root = Join-Path $TestDrive 'schema'
        New-TestApp -Root $root -Id 'good' | Out-Null
        New-Item -ItemType Directory -Path (Join-Path $root 'bad') | Out-Null
        Set-Content -Path (Join-Path $root 'bad/app.yaml') -Value "name: x`nsurprise: true"
        New-Item -ItemType Directory -Path (Join-Path $root 'empty') | Out-Null
        $findings = @(Test-SafAppCatalog -Path $root)
        @($findings | Where-Object { $_.App -eq 'bad' -and $_.Check -eq 'schema' }).Count | Should -BeGreaterThan 1
        @($findings | Where-Object { $_.App -eq 'empty' -and $_.Check -eq 'manifest' }).Count | Should -Be 1
        @($findings | Where-Object { $_.App -eq 'good' -and $_.Severity -eq 'Error' }).Count | Should -Be 0
    }

    It 'warns about a URL without the version, a missing thumbprint, a fixed drive letter, and a duplicate URL' {
        $root = Join-Path $TestDrive 'warn'
        New-TestApp -Root $root -Id 'one' -Overrides @{
            Url = 'https://downloads.example.org/tool/latest/tool-x64.exe'
            SignatureSubject = 'Example Publisher'
            DetectionPath = 'C:\Tools\tool.exe'
        } | Out-Null
        New-TestApp -Root $root -Id 'two' -Overrides @{ Url = 'https://downloads.example.org/tool/latest/tool-x64.exe' } | Out-Null
        $warnings = @(Test-SafAppCatalog -Path $root | Where-Object Severity -eq 'Warning')
        ($warnings | Where-Object App -eq 'one').Check | Sort-Object | Should -Be @('path', 'signature', 'version')
        ($warnings | Where-Object App -eq 'two').Check | Sort-Object | Should -Be @('duplicate', 'version')
    }

    It 'does not fold URL paths or queries when detecting duplicates' {
        $entry = Join-Path $PSScriptRoot '../scripts/Test-Apps.ps1'
        $root = Join-Path $TestDrive 'url-case'
        $json = Join-Path $TestDrive 'url-case.json'
        $prefix = 'https://downloads.example.org'
        $suffix = '/1.2.3/tool-1.2.3-x64.exe'
        New-TestApp -Root $root -Id 'one' -Overrides @{ Url = "$prefix/Tool${suffix}?tag=A" } | Out-Null
        New-TestApp -Root $root -Id 'two' -Overrides @{ Url = "$prefix/tool${suffix}?tag=A" } | Out-Null
        New-TestApp -Root $root -Id 'three' -Overrides @{ Url = "$prefix/Tool${suffix}?tag=a" } | Out-Null
        & pwsh -NoLogo -NoProfile -File $entry -Path $root -JsonPath $json -FailOnWarning | Out-Null
        $LASTEXITCODE | Should -Be 0

        New-TestApp -Root $root -Id 'z-alias' -Overrides @{
            Url = "HTTPS://DOWNLOADS.EXAMPLE.ORG/Tool${suffix}?tag=A"
        } | Out-Null
        & pwsh -NoLogo -NoProfile -File $entry -Path $root -JsonPath $json -FailOnWarning | Out-Null
        $LASTEXITCODE | Should -Be 1
        $findings = Get-Content -LiteralPath $json -Raw | ConvertFrom-Json
        $duplicates = @($findings | Where-Object Check -eq 'duplicate')
        $duplicates.Count | Should -Be 1
        $duplicates[0].App | Should -Be 'z-alias'
    }

    It 'warns when the architecture and the file name disagree' {
        $root = Join-Path $TestDrive 'arch'
        New-TestApp -Root $root -Id 'x64' -Overrides @{ Url = 'https://downloads.example.org/tool-1.2.3-x86.exe' } | Out-Null
        New-TestApp -Root $root -Id 'ok'  -Overrides @{ Url = 'https://downloads.example.org/tool-1.2.3-x64.exe' } | Out-Null
        $warnings = @(Test-SafAppCatalog -Path $root | Where-Object Severity -eq 'Warning')
        ($warnings | Where-Object App -eq 'x64').Check | Should -Contain 'architecture'
        ($warnings | Where-Object App -eq 'ok').Check | Should -Not -Contain 'architecture'
    }

    It 'rejects a folder name the packaging script cannot select' {
        $root = Join-Path $TestDrive 'ids'
        New-TestApp -Root $root -Id 'tool' | Out-Null
        # Windows PowerShell 5.1 cannot Rename-Item to a case-only change on NTFS.
        Rename-Item -LiteralPath (Join-Path $root 'tool') -NewName 'tool-tmp-case'
        Rename-Item -LiteralPath (Join-Path $root 'tool-tmp-case') -NewName 'Tool'
        @(Test-SafAppCatalog -Path $root | Where-Object Check -eq 'id').Count | Should -Be 1
    }

    It 'renders Markdown with counts and escaped pipes' {
        $finding = [pscustomobject]@{ App = 'a'; Severity = 'Error'; Check = 'pin'; Message = 'x | y' }
        $md = $finding | ConvertTo-SafCatalogMarkdown -Apps @('a', 'b')
        $md | Should -Match '2 apps, 1 errors, 0 warnings'
        $md | Should -Match 'x \\\| y'
    }

    It 'renders multiline Markdown findings as one table row each' {
        $findings = @(
            [pscustomobject]@{ App = 'lf'; Severity = 'Error'; Check = 'pin'; Message = "first | value`nsecond | value" }
            [pscustomobject]@{ App = 'crlf'; Severity = 'Warning'; Check = 'schema'; Message = "third | value`r`nfourth | value" }
        )

        $md = $findings | ConvertTo-SafCatalogMarkdown
        $lines = $md -split "`n"

        $lines.Count | Should -Be 8
        $lines[6] | Should -Be '| lf | Error | pin | first \| value<br>second \| value |'
        $lines[7] | Should -Be '| crlf | Warning | schema | third \| value<br>fourth \| value |'
        $md.Contains("`r") | Should -BeFalse
    }

    It 'scripts/Test-Apps.ps1 exits 0 for the shipped apps and 1 for a broken catalog' {
        $script = Join-Path $PSScriptRoot '../scripts/Test-Apps.ps1'
        $summary = Join-Path $TestDrive 'summary.md'
        & pwsh -NoLogo -NoProfile -File $script -SummaryPath $summary | Out-Null
        $LASTEXITCODE | Should -Be 0
        Get-Content -Raw $summary | Should -Match 'catalog check'

        $root = Join-Path $TestDrive 'broken'
        New-Item -ItemType Directory -Path (Join-Path $root 'bad') -Force | Out-Null
        Set-Content -Path (Join-Path $root 'bad/app.yaml') -Value 'name: only'
        & pwsh -NoLogo -NoProfile -File $script -Path $root | Out-Null
        $LASTEXITCODE | Should -Be 1
    }

    It 'scripts/Test-Apps.ps1 exits 1 for warnings only with -FailOnWarning' {
        $script = Join-Path $PSScriptRoot '../scripts/Test-Apps.ps1'
        $root = Join-Path $TestDrive 'warning-exit'
        New-TestApp -Root $root -Id 'tool' -Overrides @{
            Url = 'https://downloads.example.test/tool/latest/tool-x64.exe'
        } | Out-Null

        $findings = @(Test-SafAppCatalog -Path $root)
        @($findings | Where-Object Severity -eq 'Error').Count | Should -Be 0
        @($findings | Where-Object { $_.Severity -eq 'Warning' -and $_.Check -eq 'version' }).Count | Should -Be 1

        & pwsh -NoLogo -NoProfile -File $script -Path $root | Out-Null
        $LASTEXITCODE | Should -Be 0

        & pwsh -NoLogo -NoProfile -File $script -Path $root -FailOnWarning | Out-Null
        $LASTEXITCODE | Should -Be 1
    }

    It 'writes a JSON array with <Count> findings and exit code <ExitCode>' -ForEach @(
        @{ Count = 0; ExitCode = 0 }
        @{ Count = 1; ExitCode = 0 }
        @{ Count = 2; ExitCode = 1 }
    ) {
        $script = Join-Path $PSScriptRoot '../scripts/Test-Apps.ps1'
        $root = Join-Path $TestDrive "json-count-$Count"
        $overrides = @{}
        if ($Count -ne 1) {
            $overrides.SignatureSubject = 'Example Publisher'
            $overrides.SignatureThumbprint = ('c' * 40)
        }
        New-TestApp -Root $root -Id 'tool' -Overrides $overrides | Out-Null
        # A signed, pinned app has no findings; an unsigned app adds one Info.
        # Missing manifests each add one Error, but the JSON must still be written.
        if ($Count -eq 2) {
            New-Item -ItemType Directory -Path (Join-Path $root 'missing-one') | Out-Null
            New-Item -ItemType Directory -Path (Join-Path $root 'missing-two') | Out-Null
        }
        $expected = @(Test-SafAppCatalog -Path $root)
        $expected.Count | Should -Be $Count
        if ($Count -eq 1) {
            $expected[0].Severity | Should -Be 'Info'
        }
        $jsonPath = Join-Path $TestDrive "json-count-$Count-output/nested/findings.json"
        & pwsh -NoLogo -NoProfile -File $script -Path $root -JsonPath $jsonPath | Out-Null
        $LASTEXITCODE | Should -Be $ExitCode

        $json = [System.IO.File]::ReadAllText($jsonPath)
        $json.Trim() | Should -Match '^\['
        $json.Trim() | Should -Match '\]$'
        # Windows PowerShell 5.1 emits a JSON array as one object; ForEach-Object enumerates it on 5.1 and 7.
        $data = @(ConvertFrom-Json -InputObject $json | ForEach-Object { $_ })
        $data.Count | Should -Be $Count
        for ($i = 0; $i -lt $Count; $i++) {
            foreach ($field in @('App', 'Severity', 'Check', 'Message')) {
                $data[$i].$field | Should -Be $expected[$i].$field
            }
        }
        if ($Count -eq 0) { $json.Trim() | Should -Be '[]' }
    }

    It 'writes the same findings to -JsonPath as Test-SafAppCatalog returns' {
        $script = Join-Path $PSScriptRoot '../scripts/Test-Apps.ps1'
        $root = Join-Path $TestDrive 'json'
        New-TestApp -Root $root -Id 'good' | Out-Null
        New-Item -ItemType Directory -Path (Join-Path $root 'bad') -Force | Out-Null
        Set-Content -Path (Join-Path $root 'bad/app.yaml') -Value "name: x`nsurprise: true"
        New-TestApp -Root $root -Id 'warn' -Overrides @{ Url = 'https://downloads.example.org/tool/latest/tool-x64.exe' } | Out-Null

        $jsonPath = Join-Path $TestDrive 'findings.json'
        $summaryPath = Join-Path $TestDrive 'summary.md'
        & pwsh -NoLogo -NoProfile -File $script -Path $root -JsonPath $jsonPath -SummaryPath $summaryPath | Out-Null
        $LASTEXITCODE | Should -Be 1

        Test-Path -LiteralPath $jsonPath | Should -BeTrue
        $data = Get-Content -Raw -LiteralPath $jsonPath | ConvertFrom-Json
        $data | Should -Not -Be $null
        @($data).Count | Should -Be (@(Test-SafAppCatalog -Path $root).Count)
        @($data | Where-Object Check -eq 'schema').Count | Should -BeGreaterThan 0
        @($data | Where-Object Check -eq 'version').Count | Should -BeGreaterThan 0
        Get-Content -Raw -LiteralPath $summaryPath | Should -Match 'catalog check'
    }
}

Describe 'Test-SafAppCatalog package configuration review' {
    It 'warns once for each MCP file without exposing its content' {
        $root = Join-Path $TestDrive 'mcp'
        New-TestApp -Root $root -Id 'tool' | Out-Null
        Add-TestTextFile -Root $root -RelativePath 'tool/.mcp.json' -Text '' | Out-Null
        Add-TestTextFile -Root $root -RelativePath 'tool/nested/mcp.json' -Text 'private-content' | Out-Null

        $findings = @(Get-PackageConfigFinding -Path $root)

        $findings.Count | Should -Be 2
        @($findings | Where-Object Severity -ne 'Warning').Count | Should -Be 0
        @($findings | ForEach-Object { $_.Message.Split(':')[0] }) | Should -Be @(
            'apps/tool/.mcp.json', 'apps/tool/nested/mcp.json'
        )
        $findings.Message | Should -Not -Match 'private-content'
    }

    It 'review flags uppercase configuration names' {
        $root = Join-Path $TestDrive 'case-insensitive'
        New-TestApp -Root $root -Id 'tool' | Out-Null
        Add-TestTextFile -Root $root -RelativePath 'tool/.MCP.JSON' -Text '{}' | Out-Null
        New-Item -ItemType Directory -Path (Join-Path $root 'tool/.CURSOR') -Force | Out-Null

        $findings = @(Get-PackageConfigFinding -Path $root)
        $findings.Count | Should -Be 2
        @($findings | Where-Object Severity -ne 'Warning').Count | Should -Be 0
    }

    It 'warns for exact cursor directories but not similar names' {
        $root = Join-Path $TestDrive 'cursor'
        New-TestApp -Root $root -Id 'tool' | Out-Null
        New-Item -ItemType Directory -Path (Join-Path $root 'tool/nested/.cursor') -Force | Out-Null
        New-Item -ItemType Directory -Path (Join-Path $root 'tool/.cursor-notes') -Force | Out-Null

        $findings = @(Get-PackageConfigFinding -Path $root)

        $findings.Count | Should -Be 1
        $findings[0].Message.Split(':')[0] | Should -Be 'apps/tool/nested/.cursor/'
    }

    It 'matches auto approval property suffixes case-insensitively' {
        $root = Join-Path $TestDrive 'approval'
        New-TestApp -Root $root -Id 'tool' | Out-Null
        Add-TestTextFile -Root $root -RelativePath 'tool/.vscode/settings.json' -Text '"autoApprove": true' | Out-Null
        Add-TestTextFile -Root $root -RelativePath 'tool/one/.vscode/settings.json' -Text '  "editor.AuToApPrOvE" : TRUE' | Out-Null
        Add-TestTextFile -Root $root -RelativePath 'tool/two/.vscode/settings.json' -Text '"workspace.auto-approve": true' | Out-Null

        $findings = @(Get-PackageConfigFinding -Path $root)

        $findings.Count | Should -Be 3
        @($findings | ForEach-Object { $_.Message.Split(':')[0] }) | Should -Be @(
            'apps/tool/.vscode/settings.json',
            'apps/tool/one/.vscode/settings.json',
            'apps/tool/two/.vscode/settings.json'
        )
    }

    It 'ignores false, quoted, commented, and unrelated approval values' {
        $root = Join-Path $TestDrive 'approval-negative'
        New-TestApp -Root $root -Id 'tool' | Out-Null
        $text = @(
            '"autoApprove": false',
            '"otherAutoApprove": "true"',
            '// "autoApprove": true',
            '"enabled": true'
        ) -join "`n"
        Add-TestTextFile -Root $root -RelativePath 'tool/.vscode/settings.json' -Text $text | Out-Null

        @(Get-PackageConfigFinding -Path $root).Count | Should -Be 0
    }

    It 'finds commands in shell and PowerShell fences' {
        $root = Join-Path $TestDrive 'commands'
        New-TestApp -Root $root -Id 'tool' | Out-Null
        $agents = @('```sh', '# comment', 'echo example', '```') -join "`n"
        $claude = @('~~~pwsh', 'Write-Output example', '~~~') -join "`n"
        Add-TestTextFile -Root $root -RelativePath 'tool/AGENTS.md' -Text $agents | Out-Null
        Add-TestTextFile -Root $root -RelativePath 'tool/nested/CLAUDE.md' -Text $claude | Out-Null

        $findings = @(Get-PackageConfigFinding -Path $root)

        $findings.Count | Should -Be 2
        @($findings | ForEach-Object { $_.Message.Split(':')[0] }) | Should -Be @(
            'apps/tool/AGENTS.md', 'apps/tool/nested/CLAUDE.md'
        )
    }

    It 'ignores prose, empty or commented fences, other languages, and other Markdown files' {
        $root = Join-Path $TestDrive 'command-negative'
        New-TestApp -Root $root -Id 'tool' | Out-Null
        $agents = @(
            'Prose only.', '```sh', '# comment only', '', '```',
            '```text', 'echo example', '```', '~~~cmd', 'REM example', ':: example', '~~~'
        ) -join "`n"
        Add-TestTextFile -Root $root -RelativePath 'tool/AGENTS.md' -Text $agents | Out-Null
        Add-TestTextFile -Root $root -RelativePath 'tool/README.md' -Text (@('```bash', 'echo example', '```') -join "`n") | Out-Null

        @(Get-PackageConfigFinding -Path $root).Count | Should -Be 0
    }

    It 'assigns, deduplicates, and sorts findings across apps' {
        $root = Join-Path $TestDrive 'sorted'
        New-TestApp -Root $root -Id 'zeta' | Out-Null
        New-TestApp -Root $root -Id 'alpha' | Out-Null
        Add-TestTextFile -Root $root -RelativePath 'zeta/.mcp.json' -Text '' | Out-Null
        Add-TestTextFile -Root $root -RelativePath 'zeta/AGENTS.md' -Text (@('```bash', 'echo example', '```') -join "`n") | Out-Null
        Add-TestTextFile -Root $root -RelativePath 'alpha/mcp.json' -Text '' | Out-Null
        New-Item -ItemType Directory -Path (Join-Path $root 'alpha/nested/.cursor') -Force | Out-Null

        $findings = @(Get-PackageConfigFinding -Path $root)

        @($findings | ForEach-Object { $_.Message.Split(':')[0] }) | Should -Be @(
            'apps/alpha/mcp.json', 'apps/alpha/nested/.cursor/',
            'apps/zeta/.mcp.json', 'apps/zeta/AGENTS.md'
        )
        @($findings.Message | Sort-Object -Unique).Count | Should -Be $findings.Count
        @($findings | Where-Object { $_.App -notin 'alpha', 'zeta' }).Count | Should -Be 0
    }

    It 'reports configuration even when the manifest has schema errors' {
        $root = Join-Path $TestDrive 'invalid-manifest'
        New-Item -ItemType Directory -Path (Join-Path $root 'bad') -Force | Out-Null
        Set-Content -LiteralPath (Join-Path $root 'bad/app.yaml') -Value "name: x`nsurprise: true"
        Add-TestTextFile -Root $root -RelativePath 'bad/.mcp.json' -Text '' | Out-Null

        $findings = @(Test-SafAppCatalog -Path $root)

        @($findings | Where-Object Check -eq 'schema').Count | Should -BeGreaterThan 0
        @($findings | Where-Object Check -eq 'package-config').Count | Should -Be 1
        $findings[0].Check | Should -Be 'package-config'
    }

    It 'does not execute fixture text or change files' {
        $root = Join-Path $TestDrive 'read-only'
        New-TestApp -Root $root -Id 'tool' | Out-Null
        $marker = Join-Path $root 'tool/side-effect.txt'
        $text = @('```pwsh', "New-Item -ItemType File -LiteralPath '$marker'", '```') -join "`n"
        $agents = Add-TestTextFile -Root $root -RelativePath 'tool/AGENTS.md' -Text $text
        $before = @{}
        Get-ChildItem -LiteralPath (Join-Path $root 'tool') -Recurse -Force -File | ForEach-Object {
            $before[$_.FullName] = @($_.LastWriteTimeUtc.Ticks, [System.IO.File]::ReadAllText($_.FullName))
        }

        Get-PackageConfigFinding -Path $root | Out-Null

        Test-Path -LiteralPath $marker | Should -BeFalse
        Get-ChildItem -LiteralPath (Join-Path $root 'tool') -Recurse -Force -File | ForEach-Object {
            $before.ContainsKey($_.FullName) | Should -BeTrue
            $_.LastWriteTimeUtc.Ticks | Should -Be $before[$_.FullName][0]
            [System.IO.File]::ReadAllText($_.FullName) | Should -Be $before[$_.FullName][1]
        }
        (Get-Item -LiteralPath $agents).LastWriteTimeUtc.Ticks | Should -Be $before[$agents][0]
    }

    It 'passes package warnings through exit codes, JSON, and Markdown' {
        $script = Join-Path $PSScriptRoot '../scripts/Test-Apps.ps1'
        $root = Join-Path $TestDrive 'warning-output'
        New-TestApp -Root $root -Id 'tool' | Out-Null
        Add-TestTextFile -Root $root -RelativePath 'tool/.mcp.json' -Text '' | Out-Null
        $jsonPath = Join-Path $TestDrive 'package-findings.json'
        $summaryPath = Join-Path $TestDrive 'package-summary.md'

        & pwsh -NoLogo -NoProfile -File $script -Path $root -JsonPath $jsonPath -SummaryPath $summaryPath | Out-Null
        $LASTEXITCODE | Should -Be 0

        $data = Get-Content -Raw -LiteralPath $jsonPath | ConvertFrom-Json
        $item = @($data | Where-Object Check -eq 'package-config')
        @($item).Count | Should -Be 1
        $logicalPath = $item[0].Message.Split(':')[0]
        $logicalPath | Should -Be 'apps/tool/.mcp.json'
        [System.IO.File]::ReadAllText($summaryPath).Contains($logicalPath) | Should -BeTrue

        & pwsh -NoLogo -NoProfile -File $script -Path $root -FailOnWarning | Out-Null
        $LASTEXITCODE | Should -Be 1
    }

    It 'does not traverse directory links' {
        $root = Join-Path $TestDrive 'links'
        New-TestApp -Root $root -Id 'tool' | Out-Null
        $outside = Join-Path $TestDrive 'outside-links'
        Add-TestTextFile -Root $outside -RelativePath '.mcp.json' -Text '' | Out-Null
        $link = Join-Path $root 'tool/.cursor'
        try {
            if ($PSVersionTable.PSEdition -eq 'Desktop' -or $IsWindows) {
                New-Item -ItemType Junction -Path $link -Target $outside | Out-Null
            }
            else {
                New-Item -ItemType SymbolicLink -Path $link -Target $outside | Out-Null
            }
        }
        catch {
            Set-ItResult -Skipped -Because 'the platform does not permit this directory link fixture'
            return
        }

        $findings = @(Get-PackageConfigFinding -Path $root)

        $findings.Count | Should -Be 1
        $findings[0].Message.Split(':')[0] | Should -Be 'apps/tool/.cursor/'
        $findings.Message | Should -Not -Match 'linked/.mcp'
    }

    It 'turns content read failures into one safe warning' {
        $root = Join-Path $TestDrive 'read-errors'
        New-TestApp -Root $root -Id 'tool' | Out-Null
        Add-TestTextFile -Root $root -RelativePath 'tool/.vscode/settings.json' -Text '"autoApprove": true' | Out-Null
        Mock -CommandName Read-SafAppConfigText -ModuleName SecureAppFactory { throw 'read failure detail' }

        $findings = @(Get-PackageConfigFinding -Path $root)

        $findings.Count | Should -Be 1
        $findings[0].Message.Split(':')[0] | Should -Be 'apps/tool/.vscode/settings.json'
        $findings[0].Message | Should -Not -Match 'read failure detail'
    }
}

Describe 'New-SafAppManifest' {
    It 'writes a manifest that Read-SafManifest accepts and a matching lock' {
        $root = Join-Path $TestDrive 'new'
        $result = New-TestApp -Root $root -Id 'tool' -Overrides @{ SignatureSubject = 'Example "Quoted" Publisher'; SignatureThumbprint = ('c' * 40) }
        $module = Get-Module SecureAppFactory
        $manifest = & $module { param($p) Read-SafManifest -Path $p } $result.ManifestPath
        $manifest.trust.signature.subjectContains | Should -Be 'Example "Quoted" Publisher'
        $manifest.trust.signature.thumbprint | Should -Be ('C' * 40)
        $manifest.uninstall.filePath | Should -Be '{ProgramFiles}\Example Tool\uninstall.exe'
        $manifest.source.fileName | Should -Be 'tool-1.2.3-x64.exe'
        (Get-Content -Raw $result.LockPath | ConvertFrom-Json).value | Should -Be $script:Hash
        @(Test-SafAppCatalog -Path $root | Where-Object Severity -in 'Error', 'Warning').Count | Should -Be 0
    }

    It 'hashes a local installer instead of taking -Sha256' {
        $file = Join-Path $TestDrive 'tool-1.2.3-x64.exe'
        Set-Content -LiteralPath $file -Value 'fixture bytes' -NoNewline
        $expected = (Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash.ToLowerInvariant()
        $p = @{
            Id = 'local'; Name = 'Local'; Version = '1.2.3'; Publisher = 'P'
            Url = 'https://downloads.example.org/tool-1.2.3-x64.exe'; InstallerPath = $file
            InstallArguments = ''; UninstallPath = '{ProgramFiles}\L\u.exe'; DetectionPath = '{ProgramFiles}\L\l.exe'
            AppsPath = (Join-Path $TestDrive 'local')
        }
        (New-SafAppManifest @p).Sha256 | Should -Be $expected
    }

    It 'refuses to overwrite without -Force and honors -WhatIf' {
        $root = Join-Path $TestDrive 'force'
        New-TestApp -Root $root -Id 'tool' | Out-Null
        { New-TestApp -Root $root -Id 'tool' } | Should -Throw '*-Force*'
        { New-TestApp -Root $root -Id 'tool' -Overrides @{ Force = $true; Version = '1.2.4'; Url = 'https://downloads.example.org/tool-1.2.4.exe' } } | Should -Not -Throw
        Get-Content -Raw (Join-Path $root 'tool/app.yaml') | Should -Match '1.2.4'

        $dry = Join-Path $TestDrive 'dry'
        New-TestApp -Root $dry -Id 'tool' -Overrides @{ WhatIf = $true } | Out-Null
        Test-Path (Join-Path $dry 'tool/app.yaml') | Should -BeFalse
    }

    It 'rejects <Label>' -ForEach @(
        @{ Label = 'an http URL'; Overrides = @{ Url = 'http://downloads.example.org/t-1.2.3.exe' }; Message = '*https*' }
        @{ Label = 'a URL with credentials'; Overrides = @{ Url = 'https://user:pw@downloads.example.org/t-1.2.3.exe' }; Message = '*https*' }
        @{ Label = 'a thumbprint without a subject'; Overrides = @{ SignatureThumbprint = ('d' * 40) }; Message = '*SignatureSubject*' }
        @{ Label = 'a registry rule without a value name'; Overrides = @{ DetectionType = 'registry'; DetectionPath = 'HKLM\SOFTWARE\Example' }; Message = '*DetectionName*' }
        @{ Label = 'a file name with a path'; Overrides = @{ FileName = '..\evil.exe' }; Message = '*FileName*' }
    ) {
        { New-TestApp -Root (Join-Path $TestDrive 'reject') -Id 'tool' -Overrides $Overrides } | Should -Throw $Message
    }

    It 'rejects an id with uppercase letters and a short hash at parameter binding' {
        { New-TestApp -Root $TestDrive -Id 'Tool' } | Should -Throw '*lowercase*'
        { New-TestApp -Root $TestDrive -Id 'tool' -Overrides @{ Sha256 = 'abc' } } | Should -Throw
    }
}
