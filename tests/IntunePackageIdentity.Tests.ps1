BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '../src/SecureAppFactory/SecureAppFactory.psd1') -Force
}

Describe 'Intune package identity' {
    BeforeEach {
        $source = Join-Path $TestDrive ([guid]::NewGuid().ToString())
        $destination = Join-Path $TestDrive ([guid]::NewGuid().ToString())
        New-Item -ItemType Directory -Path $source, $destination | Out-Null
        Set-Content -LiteralPath (Join-Path $source 'Setup.Widget.exe') -Value 'fixture'
        $other = Join-Path $destination 'A-previous.intunewin'
        $expected = Join-Path $destination 'Setup.Widget.intunewin'
        Set-Content -LiteralPath $other -Value 'previous package'

        Mock Get-SafIsWindows -ModuleName SecureAppFactory { $true }
        Mock Resolve-SafContentPrepTool -ModuleName SecureAppFactory { 'unused.exe' }
        Mock Invoke-SafContentPrepProcess -ModuleName SecureAppFactory {
            [pscustomobject]@{ ExitCode = 0; Stdout = ''; Stderr = '' }
        }
    }

    It 'rejects success without the expected artifact, even with another package present' {
        { New-IntuneWinPackage -SourceFolder $source -SetupFile 'Setup.Widget.exe' -Destination $destination -ToolPath 'unused.exe' } |
            Should -Throw '*expected package was not written*'
        Get-Content -LiteralPath $other | Should -Be 'previous package'
    }

    It 'returns only the setup-named artifact even when the directory has another package' {
        Mock Invoke-SafContentPrepProcess -ModuleName SecureAppFactory {
            param($ToolPath, $Arguments)
            $outDir = [regex]::Match($Arguments, '-o "([^"]+)"').Groups[1].Value
            Set-Content -LiteralPath (Join-Path $outDir 'Setup.Widget.intunewin') -Value 'new package'
            [pscustomobject]@{ ExitCode = 0; Stdout = ''; Stderr = '' }
        }
        $result = New-IntuneWinPackage -SourceFolder $source -SetupFile 'Setup.Widget.exe' -Destination $destination -ToolPath 'unused.exe'
        $result.Path | Should -Be $expected
        Get-Content -LiteralPath $other | Should -Be 'previous package'
    }

    It 'rejects a zero-byte artifact after successful process exit' {
        Mock Invoke-SafContentPrepProcess -ModuleName SecureAppFactory {
            param($ToolPath, $Arguments)
            $outDir = [regex]::Match($Arguments, '-o "([^"]+)"').Groups[1].Value
            [System.IO.File]::WriteAllBytes((Join-Path $outDir 'Setup.Widget.intunewin'), [byte[]]@())
            [pscustomobject]@{ ExitCode = 0; Stdout = ''; Stderr = '' }
        }
        { New-IntuneWinPackage -SourceFolder $source -SetupFile 'Setup.Widget.exe' -Destination $destination -ToolPath 'unused.exe' } |
            Should -Throw '*expected package is empty*'
        (Get-Item -LiteralPath $expected).Length | Should -Be 0
        Get-Content -LiteralPath $other | Should -Be 'previous package'
    }

    It 'rejects a directory supplied as the setup file before resolving or launching the tool' {
        $setupDir = Join-Path $source 'NotAnInstaller.exe'
        New-Item -ItemType Directory -Path $setupDir | Out-Null
        $fresh = Join-Path $destination 'not-created'

        { New-IntuneWinPackage -SourceFolder $source -SetupFile 'NotAnInstaller.exe' -Destination $fresh -ToolPath 'unused.exe' } |
            Should -Throw '*Setup file is not a file*'
        Should -Invoke Resolve-SafContentPrepTool -ModuleName SecureAppFactory -Times 0 -Exactly
        Should -Invoke Invoke-SafContentPrepProcess -ModuleName SecureAppFactory -Times 0 -Exactly
        Test-Path -LiteralPath $fresh | Should -BeFalse
    }

    It 'rejects a file supplied as the source folder before resolving the tool' {
        $notDirectory = Join-Path $source 'Setup.Widget.exe'
        { New-IntuneWinPackage -SourceFolder $notDirectory -SetupFile $notDirectory -Destination $destination -ToolPath 'unused.exe' } |
            Should -Throw '*Source folder is not a directory*'
        Should -Invoke Resolve-SafContentPrepTool -ModuleName SecureAppFactory -Times 0 -Exactly
        Get-Content -LiteralPath $other | Should -Be 'previous package'
    }

    It 'rejects a file supplied as the output folder before resolving the tool' {
        { New-IntuneWinPackage -SourceFolder $source -SetupFile 'Setup.Widget.exe' -Destination $other -ToolPath 'unused.exe' } |
            Should -Throw '*Destination is not a directory*'
        Should -Invoke Resolve-SafContentPrepTool -ModuleName SecureAppFactory -Times 0 -Exactly
        Get-Content -LiteralPath $other | Should -Be 'previous package'
    }

    It 'preserves an existing setup-named package without starting the tool' {
        Set-Content -LiteralPath $expected -Value 'existing target'
        { New-IntuneWinPackage -SourceFolder $source -SetupFile 'Setup.Widget.exe' -Destination $destination -ToolPath 'unused.exe' } |
            Should -Throw '*expected package already exists*'
        Should -Invoke Invoke-SafContentPrepProcess -ModuleName SecureAppFactory -Times 0 -Exactly
        Get-Content -LiteralPath $expected | Should -Be 'existing target'
    }
}
