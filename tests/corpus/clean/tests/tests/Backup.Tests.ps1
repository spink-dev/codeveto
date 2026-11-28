BeforeAll {
    . $PSScriptRoot/../src/Backup.ps1
    Mock Start-Sleep { }
}

Describe 'Invoke-Backup' {
    It 'retries a locked file' {
        Mock Copy-Item { throw 'locked' } -ParameterFilter { $Path -eq 'db.lock' }

        { Invoke-Backup -Path 'db.lock' -Retries 2 } | Should -Throw
        Should -Invoke Start-Sleep -Times 2 -Exactly
    }

    It 'uses VSS snapshots' -Skip:(-not $IsWindows) {
        Invoke-Backup -Path 'C:\data' -Snapshot | Should -Not -BeNullOrEmpty
    }

    It 'writes the manifest' {
        $manifest = Invoke-Backup -Path $TestDrive -WhatIf
        $manifest.Files | Should -HaveCount 0
    }
}
