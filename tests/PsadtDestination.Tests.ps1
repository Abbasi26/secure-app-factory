BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '../src/SecureAppFactory/SecureAppFactory.psd1') -Force
}

Describe 'PSADT offline package destination' {
    BeforeEach {
        $installer = Join-Path $TestDrive 'installer.exe'
        Set-Content -LiteralPath $installer -Value 'synthetic installer'
        $destination = Join-Path $TestDrive ([guid]::NewGuid().ToString())
        $manifest = [pscustomobject]@{
            source = [pscustomobject]@{ fileName = 'installer.exe' }
            publisher = 'Example'
            name = 'Example App'
            version = '1.0'
            architecture = 'x64'
            install = [pscustomobject]@{ arguments = '/quiet' }
            uninstall = [pscustomobject]@{ arguments = '/quiet'; filePath = 'C:\Example\uninstall.exe' }
        }
    }

    It 'rejects a stale bundled toolkit before modifying an unbundled destination' {
        $toolkit = Join-Path $destination 'PSAppDeployToolkit'
        New-Item -ItemType Directory -Path $toolkit -Force | Out-Null
        $localModule = Join-Path $toolkit 'PSAppDeployToolkit.psd1'
        Set-Content -LiteralPath $localModule -Value '@{ }'
        $earlierNotice = Join-Path $destination 'PACKAGE-NOTICE.txt'
        Set-Content -LiteralPath $earlierNotice -Value 'prior package'

        { New-PsadtPackage -InstallerPath $installer -Manifest $manifest -Destination $destination } |
            Should -Throw '*already contains PSAppDeployToolkit*'

        Get-Content -LiteralPath $localModule | Should -Be '@{ }'
        Get-Content -LiteralPath $earlierNotice | Should -Be 'prior package'
        Test-Path -LiteralPath (Join-Path $destination 'Files') | Should -BeFalse
        Test-Path -LiteralPath (Join-Path $destination 'Invoke-AppDeployToolkit.ps1') | Should -BeFalse
    }

    It 'builds an unbundled offline package in a fresh destination' {
        $result = New-PsadtPackage -InstallerPath $installer -Manifest $manifest -Destination $destination
        $result.Created | Should -BeTrue
        $result.ToolkitBundled | Should -BeFalse
        Get-Content -LiteralPath $result.InstallerPath | Should -Be 'synthetic installer'
        Test-Path -LiteralPath $result.ScriptPath -PathType Leaf | Should -BeTrue
    }
}
