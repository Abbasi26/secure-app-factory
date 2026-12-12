BeforeAll {
    . (Join-Path (Split-Path -Parent $PSScriptRoot) 'src/SecureAppFactory/Private/SafCommon.ps1')
}
Describe 'Publishing a complete local file' {
    It 'replaces a prior version and leaves no temporary files' {
        $path = Join-Path $TestDrive 'report.txt'
        Write-SafTextFile -Path $path -Text 'old'
        Write-SafTextFile -Path $path -Text 'new'
        [System.IO.File]::ReadAllText($path).TrimEnd() | Should -Be 'new'
        @(Get-ChildItem -LiteralPath $TestDrive -Force).Count | Should -Be 1
    }
    It 'refuses a directory target without leaving a partial file' {
        $target = Join-Path $TestDrive 'occupied'
        New-Item -ItemType Directory -Path $target | Out-Null
        { Write-SafTextFile -Path $target -Text 'new' -ErrorAction Stop } | Should -Throw
        @(Get-ChildItem -LiteralPath $TestDrive -File -Force | Where-Object Name -ne "report.txt").Count | Should -Be 0
    }
}
