<#
.SYNOPSIS
    Installs the command-line tools a developer machine needs.

.NOTES
    Instead of "irm https://... | iex", each installer is downloaded to a
    file, its SHA-256 is compared with the pinned value below and only then
    is it run. The execution policy is left as configured (RemoteSigned).
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [string] $DownloadDirectory = (Join-Path ([System.IO.Path]::GetTempPath()) 'prereqs')
)

$ErrorActionPreference = 'Stop'

$tools = @(
    [pscustomobject]@{
        Name   = 'kubectl'
        Uri    = 'https://dl.k8s.io/release/v1.31.2/bin/windows/amd64/kubectl.exe'
        Sha256 = '0f1b7d4c8c9a7f3f2a3c6f7e2d9b1a5e4c3b2a1908f7e6d5c4b3a29180f7e6d5'
        Target = 'kubectl.exe'
    }
    [pscustomobject]@{
        Name   = 'helm'
        Uri    = 'https://get.helm.sh/helm-v3.16.2-windows-amd64.zip'
        Sha256 = '6a5c4b3a29180f7e6d5c4b3a29180f7e6d5c4b3a29180f7e6d5c4b3a29180f7e'
        Target = 'helm.zip'
    }
)

function Get-VerifiedDownload {
    param(
        [Parameter(Mandatory)] [string] $Uri,
        [Parameter(Mandatory)] [string] $Sha256,
        [Parameter(Mandatory)] [string] $OutFile
    )

    Invoke-WebRequest -Uri $Uri -OutFile $OutFile -UseBasicParsing
    $actual = (Get-FileHash -Path $OutFile -Algorithm SHA256).Hash
    if ($actual -ne $Sha256) {
        Remove-Item -LiteralPath $OutFile -Force
        throw "Checksum mismatch for $Uri (expected $Sha256, got $actual)."
    }
    return $OutFile
}

$policy = Get-ExecutionPolicy -Scope CurrentUser
if ($policy -in @('Restricted', 'Undefined')) {
    Write-Warning "Execution policy is $policy; run 'Set-ExecutionPolicy RemoteSigned -Scope CurrentUser' once."
}

New-Item -ItemType Directory -Path $DownloadDirectory -Force | Out-Null
foreach ($tool in $tools) {
    $file = Join-Path $DownloadDirectory $tool.Target
    if ($PSCmdlet.ShouldProcess($tool.Name, 'download and install')) {
        Get-VerifiedDownload -Uri $tool.Uri -Sha256 $tool.Sha256 -OutFile $file | Out-Null
        if ($file.EndsWith('.zip')) {
            Expand-Archive -LiteralPath $file -DestinationPath (Join-Path $DownloadDirectory $tool.Name) -Force
        }
        Write-Host "Installed $($tool.Name) to $DownloadDirectory"
    }
}
