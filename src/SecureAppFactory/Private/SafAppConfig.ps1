# Read-only heuristics for configuration that can carry commands or permissions.

function Read-SafAppConfigText {
    param([Parameter(Mandatory = $true)][string]$Path)
    return [System.IO.File]::ReadAllText($Path)
}

function Test-SafVscodeAutoApproval {
    param([AllowEmptyString()][string]$Text)
    $options = [System.Text.RegularExpressions.RegexOptions]::Multiline -bor
        [System.Text.RegularExpressions.RegexOptions]::IgnoreCase -bor
        [System.Text.RegularExpressions.RegexOptions]::CultureInvariant
    $pattern = '^[ \t]*"[^"\r\n]*(?:autoApprove|auto-approve)"[ \t]*:[ \t]*true(?![A-Za-z0-9_])'
    return [System.Text.RegularExpressions.Regex]::IsMatch($Text, $pattern, $options)
}

function Test-SafMarkdownCommand {
    param([AllowEmptyString()][string]$Text)
    $languages = @('sh', 'bash', 'shell', 'zsh', 'powershell', 'pwsh', 'cmd')
    $inFence = $false
    $watched = $false
    $language = ''
    $fenceChar = ''
    $fenceLength = 0

    foreach ($line in [System.Text.RegularExpressions.Regex]::Split($Text, '\r\n|\n|\r')) {
        if (-not $inFence) {
            $open = [System.Text.RegularExpressions.Regex]::Match(
                $line, '^ {0,3}(?<fence>`{3,}|~{3,})[ \t]*(?<info>.*)$')
            if (-not $open.Success) { continue }
            $fence = $open.Groups['fence'].Value
            $info = $open.Groups['info'].Value.Trim()
            if ($fence[0] -eq '`' -and $info.Contains('`')) { continue }
            $inFence = $true
            $fenceChar = $fence.Substring(0, 1)
            $fenceLength = $fence.Length
            $language = if ($info) { ($info -split '[ \t]+')[0].ToLowerInvariant() } else { '' }
            $watched = $languages -contains $language
            continue
        }

        $closePattern = '^ {0,3}' + [System.Text.RegularExpressions.Regex]::Escape($fenceChar) +
            '{' + $fenceLength + ',}[ \t]*$'
        if ([System.Text.RegularExpressions.Regex]::IsMatch($line, $closePattern)) {
            $inFence = $false
            $watched = $false
            continue
        }
        if (-not $watched) { continue }

        $command = $line.Trim()
        if (-not $command) { continue }
        $isComment = if ($language -eq 'cmd') {
            $command.StartsWith('::') -or $command -match '^(?i:REM)(?:\s|$)'
        }
        else {
            $command.StartsWith('#')
        }
        if (-not $isComment) { return $true }
    }
    return $false
}

function Add-SafAppConfigIssue {
    param($Issues, [string]$Path, [string]$Reason)
    if (-not $Issues.ContainsKey($Path)) {
        $Issues.Add($Path, [pscustomobject]@{ Path = $Path; Reason = $Reason })
    }
}

function Get-SafAppConfigIssue {
    param(
        [Parameter(Mandatory = $true)][string]$AppPath,
        [Parameter(Mandatory = $true)][string]$AppId
    )

    $issues = New-Object 'System.Collections.Generic.SortedDictionary[string,object]' ([System.StringComparer]::Ordinal)
    $root = [System.IO.Path]::GetFullPath($AppPath).TrimEnd('\', '/')
    $rootPrefix = $root + [System.IO.Path]::DirectorySeparatorChar
    $logicalRoot = 'apps/' + $AppId + '/'
    $pending = New-Object System.Collections.Generic.Stack[string]
    $pending.Push($root)

    while ($pending.Count -gt 0) {
        $current = $pending.Pop()
        try {
            $entries = @(Get-ChildItem -LiteralPath $current -Force -ErrorAction Stop)
        }
        catch {
            $relative = if ($current -eq $root) { '' } else { $current.Substring($rootPrefix.Length).Replace('\', '/') }
            Add-SafAppConfigIssue -Issues $issues -Path ($logicalRoot + $relative.TrimEnd('/') + '/') `
                -Reason 'Directory could not be read; review its configuration entries.'
            continue
        }

        foreach ($entry in $entries) {
            $relative = $entry.FullName.Substring($rootPrefix.Length).Replace('\', '/')
            $logicalPath = $logicalRoot + $relative
            $isLink = ($entry.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0
            if ($entry.PSIsContainer) {
                if ($entry.Name -ceq '.cursor') {
                    Add-SafAppConfigIssue -Issues $issues -Path ($logicalPath.TrimEnd('/') + '/') `
                        -Reason 'Configuration directory can carry commands, permissions, or connections.'
                }
                if (-not $isLink) { $pending.Push($entry.FullName) }
                continue
            }

            if ($entry.Name -ceq '.mcp.json' -or $entry.Name -ceq 'mcp.json') {
                Add-SafAppConfigIssue -Issues $issues -Path $logicalPath `
                    -Reason 'Configuration file can carry commands, permissions, or connections.'
                continue
            }

            $isSettings = $entry.Name -ceq 'settings.json' -and $entry.Directory.Name -ceq '.vscode'
            $isMarkdown = $entry.Name -ceq 'AGENTS.md' -or $entry.Name -ceq 'CLAUDE.md'
            if (-not $isSettings -and -not $isMarkdown) { continue }
            if ($isLink) {
                Add-SafAppConfigIssue -Issues $issues -Path $logicalPath `
                    -Reason 'Linked content was not read; review this configuration path.'
                continue
            }

            try {
                $text = Read-SafAppConfigText -Path $entry.FullName
            }
            catch {
                Add-SafAppConfigIssue -Issues $issues -Path $logicalPath `
                    -Reason 'Content could not be read; review this configuration path.'
                continue
            }
            if ($isSettings -and (Test-SafVscodeAutoApproval -Text $text)) {
                Add-SafAppConfigIssue -Issues $issues -Path $logicalPath `
                    -Reason 'An auto-approval property is set to true.'
            }
            elseif ($isMarkdown -and (Test-SafMarkdownCommand -Text $text)) {
                Add-SafAppConfigIssue -Issues $issues -Path $logicalPath `
                    -Reason 'A shell or command fence contains a command line.'
            }
        }
    }

    foreach ($issue in $issues.Values) { $issue }
}
