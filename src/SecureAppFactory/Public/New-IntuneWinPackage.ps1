function Resolve-SafContentPrepTool {
    param(
        [string]$ToolPath,
        [switch]$DownloadTool,
        [string]$ToolCache,
        [scriptblock]$WebClient
    )

    $tools = Get-SafExternalTools
    $expected = ([string]$tools.intuneWinAppUtil.exeSha256).ToLowerInvariant()
    if (-not $ToolCache) {
        $ToolCache = Join-Path ([System.IO.Path]::GetTempPath()) 'secure-app-factory'
    }

    if ($DownloadTool) {
        if (-not (Get-SafIsWindows)) {
            throw 'IntuneWinAppUtil.exe runs on Windows only. -DownloadTool was not executed.'
        }
        $archive = Join-Path $ToolCache 'Microsoft-Win32-Content-Prep-Tool-1.8.7.zip'
        Invoke-SafDownloadFile -Uri ([string]$tools.intuneWinAppUtil.archiveUrl) -Destination $archive -WebClient $WebClient
        $extract = Join-Path $ToolCache 'intunewin-tool'
        if (Test-Path -LiteralPath $extract) {
            Remove-Item -LiteralPath $extract -Recurse -Force
        }
        Expand-SafZip -ZipPath $archive -Destination $extract
        $exe = Get-ChildItem -LiteralPath $extract -Recurse -Filter 'IntuneWinAppUtil.exe' | Select-Object -First 1
        if (-not $exe) {
            throw 'The content prep tool archive did not contain IntuneWinAppUtil.exe.'
        }
        $ToolPath = $exe.FullName
    }

    if ([string]::IsNullOrWhiteSpace($ToolPath)) {
        return $null
    }
    if (-not (Test-Path -LiteralPath $ToolPath)) {
        throw "IntuneWinAppUtil.exe was not found: $ToolPath"
    }
    $observed = Get-SafSha256 -Path $ToolPath
    if ($observed -ne $expected) {
        throw "IntuneWinAppUtil.exe hash mismatch. Expected the pinned 1.8.7 build $expected. Observed $observed. This repository does not redistribute the tool."
    }
    return $ToolPath
}

function Invoke-SafContentPrepProcess {
    param([string]$ToolPath, [string]$Arguments)
    $start = New-Object System.Diagnostics.ProcessStartInfo
    $start.FileName = $ToolPath
    $start.Arguments = $Arguments
    $start.UseShellExecute = $false
    $start.RedirectStandardOutput = $true
    $start.RedirectStandardError = $true
    $start.CreateNoWindow = $true
    $process = [System.Diagnostics.Process]::Start($start)
    $stdoutTask = $process.StandardOutput.ReadToEndAsync()
    $stderrTask = $process.StandardError.ReadToEndAsync()
    $process.WaitForExit()
    $stdout = $stdoutTask.Result
    $stderr = $stderrTask.Result
    return [pscustomobject]@{
        ExitCode = $process.ExitCode
        Stdout = $stdout
        Stderr = $stderr
    }
}

function New-IntuneWinPackage {
    <#
    .SYNOPSIS
        Creates an .intunewin with Microsoft's Win32 Content Prep Tool when that tool is available.

    .DESCRIPTION
        The executable is not part of this repository. Its license is Microsoft's, not MIT.
        Passing -DownloadTool downloads the pinned 1.8.7 archive from the official GitHub tag and checks the executable hash.
        Passing that switch means the operator has reviewed and accepts Microsoft's license terms.
        Returns only the setup-named package. Move any existing package with that name before retrying.
        Without -DownloadTool and without -ToolPath, this command creates nothing and returns Status Skipped.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$SourceFolder,
        [Parameter(Mandatory = $true)]
        [string]$SetupFile,
        [Parameter(Mandatory = $true)]
        [string]$Destination,
        [string]$ToolPath,
        [switch]$DownloadTool,
        [string]$ToolCache,
        [scriptblock]$WebClient
    )

    if (-not $DownloadTool -and [string]::IsNullOrWhiteSpace($ToolPath)) {
        return [pscustomobject]@{
            Status = 'Skipped'
            Path   = ''
            Reason = 'IntuneWinAppUtil was not requested. No .intunewin file was created.'
        }
    }
    if (-not (Get-SafIsWindows)) {
        throw 'IntuneWinAppUtil.exe runs on Windows only. No .intunewin file was created.'
    }

    if (-not (Test-Path -LiteralPath $SourceFolder)) {
        throw "Source folder not found: $SourceFolder"
    }
    if (-not (Test-Path -LiteralPath $SourceFolder -PathType Container)) {
        throw "Source folder is not a directory: $SourceFolder"
    }
    $setupFull = $SetupFile
    if (-not [System.IO.Path]::IsPathRooted($setupFull)) {
        $setupFull = Join-Path $SourceFolder $SetupFile
    }
    if (-not (Test-Path -LiteralPath $setupFull)) {
        throw "Setup file not found: $setupFull"
    }
    if (-not (Test-Path -LiteralPath $setupFull -PathType Leaf)) {
        throw "Setup file is not a file: $setupFull"
    }
    foreach ($pathValue in @($SourceFolder, $setupFull, $Destination)) {
        if ($pathValue.Contains('"')) {
            throw "Paths passed to IntuneWinAppUtil cannot contain quotes: $pathValue"
        }
    }
    if ((Test-Path -LiteralPath $Destination) -and -not (Test-Path -LiteralPath $Destination -PathType Container)) {
        throw "Destination is not a directory: $Destination"
    }

    # Microsoft's tool derives the artifact name from the setup file, not the source folder.
    $expectedOutput = Join-Path $Destination ([System.IO.Path]::GetFileNameWithoutExtension($setupFull) + '.intunewin')
    if (Test-Path -LiteralPath $expectedOutput) {
        throw "Expected package already exists: $expectedOutput. Use a fresh destination or move the existing package."
    }

    $resolved = Resolve-SafContentPrepTool -ToolPath $ToolPath -DownloadTool:$DownloadTool -ToolCache $ToolCache -WebClient $WebClient
    if ([string]::IsNullOrWhiteSpace($resolved)) {
        throw 'IntuneWinAppUtil.exe could not be resolved.'
    }
    if (-not (Test-Path -LiteralPath $Destination)) {
        New-Item -ItemType Directory -Path $Destination -Force | Out-Null
    }

    $argumentString = '-c "{0}" -s "{1}" -o "{2}" -q' -f $SourceFolder, $setupFull, $Destination
    $process = Invoke-SafContentPrepProcess -ToolPath $resolved -Arguments $argumentString
    if ($process.ExitCode -ne 0) {
        throw "IntuneWinAppUtil.exe exited with code $($process.ExitCode). $($process.Stdout) $($process.Stderr)"
    }

    $created = Get-Item -LiteralPath $expectedOutput -ErrorAction SilentlyContinue
    if (-not $created -or $created.PSIsContainer) {
        throw "IntuneWinAppUtil.exe exited 0 but the expected package was not written: $expectedOutput. $($process.Stdout) $($process.Stderr)"
    }
    if ($created.Length -eq 0) {
        throw "IntuneWinAppUtil.exe exited 0 but the expected package is empty: $expectedOutput. Use a fresh destination or move the empty package before retrying."
    }
    return [pscustomobject]@{
        Status     = 'Created'
        Path       = $created.FullName
        Reason     = 'Created with the pinned Microsoft Win32 Content Prep Tool 1.8.7.'
        ToolPath   = $resolved
        ExitCode   = $process.ExitCode
    }
}
