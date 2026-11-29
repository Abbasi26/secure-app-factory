BeforeAll {
    $script:RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
    Import-Module (Join-Path $script:RepoRoot 'src/SecureAppFactory/SecureAppFactory.psd1') -Force
}

Describe 'Toolkit smoke test' {
    BeforeEach {
        $script:PackageRoot = Join-Path $TestDrive 'package'
        New-Item -ItemType Directory -Path $script:PackageRoot -Force | Out-Null
        Set-Content -LiteralPath (Join-Path $script:PackageRoot 'Invoke-AppDeployToolkit.ps1') -Value '# test fixture'
        $script:Manifest = [pscustomobject]@{
            install = [pscustomobject]@{ arguments = '/install' }
            uninstall = [pscustomobject]@{ filePath = '{ProgramFiles}\Demo\uninstall.exe'; arguments = '/uninstall' }
            detection = [pscustomobject]@{ type = 'file'; path = '{ProgramFiles}\Demo\demo.exe' }
            psadt = [pscustomobject]@{ successExitCodes = @(0); rebootExitCodes = @(3010) }
        }
    }

    It 'runs install, detection, uninstall, and absence detection through PSADT' {
        $calls = [System.Collections.Generic.List[object]]::new()
        $detections = [System.Collections.Generic.Queue[bool]]::new()
        $detections.Enqueue($true)
        $detections.Enqueue($false)

        $result = InModuleScope SecureAppFactory -Parameters @{
            Manifest = $script:Manifest
            PackageRoot = $script:PackageRoot
            Calls = $calls
            Detections = $detections
        } {
            param($Manifest, $PackageRoot, $Calls, $Detections)
            Mock Get-SafIsWindows { $true }
            Mock Get-Command { [pscustomobject]@{ Source = 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe' } }
            Mock Invoke-SafCheckedProcess {
                $Calls.Add([pscustomobject]@{ FilePath = $FilePath; Arguments = $Arguments })
                return 0
            }
            Mock Test-SafDetection { return $Detections.Dequeue() }

            Test-PackageInstall -Manifest $Manifest -InstallerPath 'setup.exe' -Mode Toolkit -PackageRoot $PackageRoot -SmokeTest -DetectionRetries 1 -DetectionDelaySeconds 0
        }

        $result.Status | Should -Be 'Passed'
        $result.Mode | Should -Be 'Toolkit'
        $result.Executed | Should -BeTrue
        $calls.Count | Should -Be 2
        $calls[0].FilePath | Should -Be 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe'
        $calls[0].Arguments | Should -Match '-DeploymentType Install -DeployMode Silent$'
        $calls[1].Arguments | Should -Match '-DeploymentType Uninstall -DeployMode Silent$'
        $detections.Count | Should -Be 0
    }

    It 'fails before execution when the generated toolkit script is missing' {
        Remove-Item -LiteralPath (Join-Path $script:PackageRoot 'Invoke-AppDeployToolkit.ps1')

        InModuleScope SecureAppFactory -Parameters @{
            Manifest = $script:Manifest
            PackageRoot = $script:PackageRoot
        } {
            param($Manifest, $PackageRoot)
            Mock Get-SafIsWindows { $true }
            Mock Invoke-SafCheckedProcess { throw 'must not run' }

            { Test-PackageInstall -Manifest $Manifest -InstallerPath 'setup.exe' -Mode Toolkit -PackageRoot $PackageRoot -SmokeTest } |
                Should -Throw '*Toolkit script not found*'
            Should -Invoke Invoke-SafCheckedProcess -Times 0
        }
    }

    It 'fails when <Stage> returns an unsuccessful exit code' -TestCases @(
        @{ Stage = 'install'; ExitCodes = @(1) }
        @{ Stage = 'uninstall'; ExitCodes = @(0, 1) }
    ) {
        param($Stage, $ExitCodes)
        $exitQueue = [System.Collections.Generic.Queue[int]]::new()
        foreach ($exitCode in $ExitCodes) { $exitQueue.Enqueue($exitCode) }

        InModuleScope SecureAppFactory -Parameters @{
            Manifest = $script:Manifest
            PackageRoot = $script:PackageRoot
            ExitQueue = $exitQueue
            Stage = $Stage
        } {
            param($Manifest, $PackageRoot, $ExitQueue, $Stage)
            Mock Get-SafIsWindows { $true }
            Mock Get-Command { [pscustomobject]@{ Source = 'C:\powershell.exe' } }
            Mock Invoke-SafCheckedProcess { return $ExitQueue.Dequeue() }
            Mock Test-SafDetection { $true }

            { Test-PackageInstall -Manifest $Manifest -InstallerPath 'setup.exe' -Mode Toolkit -PackageRoot $PackageRoot -SmokeTest -DetectionRetries 1 -DetectionDelaySeconds 0 } |
                Should -Throw "*$Stage exit code 1*"
        }
    }

    It 'fails when <Failure> detection does not reach the expected state' -TestCases @(
        @{ Failure = 'post-install'; DetectionStates = @($false); Message = '*Detection did not succeed after install*' }
        @{ Failure = 'post-uninstall'; DetectionStates = @($true, $true); Message = '*Detection still matches after uninstall*' }
    ) {
        param($Failure, $DetectionStates, $Message)
        $detectionQueue = [System.Collections.Generic.Queue[bool]]::new()
        foreach ($state in $DetectionStates) { $detectionQueue.Enqueue($state) }

        InModuleScope SecureAppFactory -Parameters @{
            Manifest = $script:Manifest
            PackageRoot = $script:PackageRoot
            DetectionQueue = $detectionQueue
            ExpectedMessage = $Message
        } {
            param($Manifest, $PackageRoot, $DetectionQueue, $ExpectedMessage)
            Mock Get-SafIsWindows { $true }
            Mock Get-Command { [pscustomobject]@{ Source = 'C:\powershell.exe' } }
            Mock Invoke-SafCheckedProcess { 0 }
            Mock Test-SafDetection { return $DetectionQueue.Dequeue() }

            { Test-PackageInstall -Manifest $Manifest -InstallerPath 'setup.exe' -Mode Toolkit -PackageRoot $PackageRoot -SmokeTest -DetectionRetries 1 -DetectionDelaySeconds 0 } |
                Should -Throw $ExpectedMessage
        }
    }
}
