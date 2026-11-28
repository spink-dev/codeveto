#!/usr/bin/env pwsh
<#
.SYNOPSIS
    Builds, tests and packages the Inventory module.

.DESCRIPTION
    Run from the repository root:

        ./build.ps1 -Task Test
        ./build.ps1 -Task Package -Version 1.4.2

    CI runs this script with "pwsh -NoProfile -File ./build.ps1"; it does not
    need the execution policy changed. Bootstrap tools are installed from the
    PowerShell Gallery at pinned versions instead of piping a web download
    into Invoke-Expression.
#>
[CmdletBinding()]
param(
    [ValidateSet('Clean', 'Analyze', 'Test', 'Package')]
    [string[]] $Task = @('Analyze', 'Test'),

    [ValidatePattern('^\d+\.\d+\.\d+$')]
    [string] $Version = '0.0.0',

    [string] $OutputDirectory = (Join-Path $PSScriptRoot 'out')
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$requiredModules = [ordered]@{
    'Pester'           = '5.6.1'
    'PSScriptAnalyzer' = '1.23.0'
}

function Install-BuildDependency {
    foreach ($name in $requiredModules.Keys) {
        $wanted = [version] $requiredModules[$name]
        $installed = Get-Module -ListAvailable -Name $name | Where-Object Version -EQ $wanted
        if (-not $installed) {
            Write-Host "Installing $name $wanted"
            Install-Module -Name $name -RequiredVersion $wanted -Scope CurrentUser -Force -Repository PSGallery
        }
        Import-Module -Name $name -RequiredVersion $wanted -Force
    }
}

function Invoke-Clean {
    if (Test-Path $OutputDirectory) {
        Remove-Item -LiteralPath $OutputDirectory -Recurse -Force
    }
    New-Item -ItemType Directory -Path $OutputDirectory | Out-Null
}

function Invoke-Analyze {
    $settings = Join-Path $PSScriptRoot 'PSScriptAnalyzerSettings.psd1'
    $findings = Invoke-ScriptAnalyzer -Path (Join-Path $PSScriptRoot 'src') -Recurse -Settings $settings
    $findings | Format-Table -AutoSize | Out-String | Write-Host
    $errors = @($findings | Where-Object Severity -EQ 'Error')
    if ($errors.Count -gt 0) {
        throw "PSScriptAnalyzer reported $($errors.Count) error(s)."
    }
}

function Invoke-Test {
    $configuration = New-PesterConfiguration
    $configuration.Run.Path = Join-Path $PSScriptRoot 'tests'
    $configuration.Run.Exit = $false
    $configuration.Run.PassThru = $true
    $configuration.TestResult.Enabled = $true
    $configuration.TestResult.OutputPath = Join-Path $OutputDirectory 'test-results.xml'
    $configuration.CodeCoverage.Enabled = $true
    $configuration.CodeCoverage.Path = Join-Path $PSScriptRoot 'src'
    $configuration.Output.Verbosity = 'Detailed'

    $result = Invoke-Pester -Configuration $configuration
    if ($result.FailedCount -gt 0) {
        throw "$($result.FailedCount) test(s) failed."
    }
}

function Invoke-Package {
    $source = Join-Path $PSScriptRoot 'src/Inventory'
    $target = Join-Path $OutputDirectory "Inventory/$Version"
    Copy-Item -Path $source -Destination $target -Recurse -Force

    $manifest = Join-Path $target 'Inventory.psd1'
    Update-ModuleManifest -Path $manifest -ModuleVersion $Version
    Test-ModuleManifest -Path $manifest | Out-Null

    $archive = Join-Path $OutputDirectory "Inventory-$Version.zip"
    Compress-Archive -Path (Join-Path $target '*') -DestinationPath $archive -Force
    $hash = Get-FileHash -Path $archive -Algorithm SHA256
    Set-Content -Path "$archive.sha256" -Value "$($hash.Hash.ToLowerInvariant())  $(Split-Path $archive -Leaf)"
    Write-Host "Packaged $archive"
}

Install-BuildDependency
if (-not (Test-Path $OutputDirectory)) {
    New-Item -ItemType Directory -Path $OutputDirectory | Out-Null
}

foreach ($name in $Task) {
    Write-Host "==> $name" -ForegroundColor Cyan
    switch ($name) {
        'Clean' { Invoke-Clean }
        'Analyze' { Invoke-Analyze }
        'Test' { Invoke-Test }
        'Package' { Invoke-Package }
    }
}
