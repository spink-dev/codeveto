"""Examples for the powershell pack."""

from codeveto.rules.base import bad, good

EXAMPLES = {
    "powershell/invoke-expression": [
        bad(
            "scripts/Invoke-Build.ps1",
            "param([string]$Configuration = 'Release', [string]$ExtraArgs = '')\n"
            "\n"
            '$command = "dotnet build ./src/App.sln -c $Configuration $ExtraArgs"\n'
            "Invoke-Expression $command  # expect\n",
            note="Anything in -ExtraArgs (`; Remove-Item -Recurse ~`) runs as code.",
        ),
        bad(
            "src/Tools/Tools.psm1",
            "function Get-ToolVersion {\n"
            "    param([string]$Name)\n"
            '    Get-Content (Join-Path $PSScriptRoot "$Name.version.ps1") -Raw | iex  # expect\n'
            "}\n",
            note="Piped input counts as the command; iex is the alias.",
        ),
        good(
            "scripts/Invoke-Build.ps1",
            "param([string]$Configuration = 'Release', [string[]]$ExtraArgs = @())\n"
            "\n"
            "& dotnet build ./src/App.sln -c $Configuration @ExtraArgs\n"
            "Invoke-Expression 'Get-Date -Format o'\n"
            'Write-Verbose "Invoke-Expression $command is not used here"\n'
            "# Invoke-Expression $legacy\n",
            note="The call operator with splatting passes arguments as data; a literal is fixed text.",
        ),
        good(
            "tests/Build.Tests.ps1",
            "Describe 'build' {\n"
            "    It 'parses' {\n"
            "        Invoke-Expression $script | Should -Be 3\n"
            "    }\n"
            "}\n",
            note="Pester tests are not checked.",
        ),
    ],
    "powershell/download-execute": [
        bad(
            "tools/bootstrap.ps1",
            "Set-StrictMode -Version Latest\n"
            "irm https://get.example.com/install.ps1 | iex  # expect\n",
            note="Runs whatever the server returns today, unreviewed and unpinned.",
        ),
        bad(
            "tools/install-choco.ps1",
            "$client = New-Object System.Net.WebClient\n"
            "Invoke-Expression -Command $client.DownloadString('https://community.chocolatey.org/install.ps1')  # expect\n",
            note="WebClient.DownloadString passed straight into Invoke-Expression.",
        ),
        good(
            "tools/bootstrap.ps1",
            "$installer = Join-Path $env:TEMP 'install.ps1'\n"
            "Invoke-WebRequest https://get.example.com/install.ps1 -OutFile $installer\n"
            "$hash = (Get-FileHash $installer -Algorithm SHA256).Hash\n"
            "if ($hash -ne $ExpectedHash) { throw 'installer hash mismatch' }\n"
            "& $installer\n",
            note="Downloaded to a file, verified, then run.",
        ),
        good(
            "tools/install-notes.ps1",
            "# To install: irm https://get.example.com/install.ps1 | iex\n"
            "Write-Host 'Run: irm https://get.example.com/install.ps1 | iex'\n",
            note="A comment or a string that shows the one-liner does not run it.",
        ),
    ],
    "powershell/execution-policy-bypass": [
        bad(
            "tools/setup.ps1",
            "Set-ExecutionPolicy Bypass -Scope LocalMachine -Force  # expect\n",
            note="Turns the policy off for every user of the machine, permanently.",
        ),
        bad(
            "build/Run-Tests.ps1",
            "& pwsh -NoProfile -ExecutionPolicy Bypass -File ./build/test.ps1  # expect\n",
        ),
        bad(
            "build/Start-Worker.ps1",
            "Start-Process powershell.exe -ArgumentList '-NoProfile -ExecutionPolicy Unrestricted -File worker.ps1'  # expect\n",
            note="Host arguments in a string are read when the statement starts PowerShell.",
        ),
        good(
            "tools/setup.ps1",
            "Set-ExecutionPolicy RemoteSigned -Scope CurrentUser\n"
            "Write-Host 'If loading fails, check -ExecutionPolicy Bypass is not required'\n"
            "$policy = [Microsoft.PowerShell.ExecutionPolicy]::Unrestricted\n",
            note="RemoteSigned, a message and an enum value are not a bypass.",
        ),
        good(
            "build/Run-Tests.ps1",
            "# powershell -ExecutionPolicy Bypass -File ./build/test.ps1\n"
            "& pwsh -NoProfile -File ./build/test.ps1\n",
        ),
    ],
    "powershell/plaintext-secure-string": [
        bad(
            "deploy/Connect-Sql.ps1",
            "$password = ConvertTo-SecureString 'Winter2024!' -AsPlainText -Force  # expect\n"
            "$credential = [pscredential]::new('sa', $password)\n",
            note="The password is in the script and in every clone of the repository.",
        ),
        bad(
            "deploy/Connect-Sql.ps1",
            "$secure = 'Winter2024!' | ConvertTo-SecureString -AsPlainText -Force  # expect\n",
        ),
        good(
            "deploy/Connect-Sql.ps1",
            "$password = ConvertTo-SecureString $env:SQL_PASSWORD -AsPlainText -Force\n"
            "$token = Get-Secret -Name SqlAdmin -AsPlainText | ConvertTo-SecureString -AsPlainText -Force\n"
            "$stored = Get-Content ./sql.txt | ConvertTo-SecureString\n",
            note="Values read at run time, and an encrypted standard string without -AsPlainText.",
        ),
        good(
            "tests/Connect-Sql.Tests.ps1",
            "BeforeAll {\n"
            "    $password = ConvertTo-SecureString 'not-a-real-password' -AsPlainText -Force\n"
            "}\n",
            note="Test credentials are not reported.",
        ),
    ],
}
