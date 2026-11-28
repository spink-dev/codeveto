<#
.SYNOPSIS
    Exports orders. Never build -Query "SELECT * FROM orders WHERE name = '$Name'".
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)] [string] $Server,
    [Parameter(Mandatory)] [string] $Name,
    [string] $OutDir = (Join-Path $env:TEMP 'orders')
)

$query = 'SELECT * FROM orders WHERE name = $(Name)'
$rows = Invoke-Sqlcmd -ServerInstance $Server -Query $query -Variable "Name=$Name"
$count = Invoke-Sqlcmd -ServerInstance $Server -Query 'SELECT COUNT(*) AS n FROM orders'

New-Item -ItemType Directory -Path $OutDir -Force | Out-Null
$rows | Export-Csv -Path (Join-Path $OutDir 'orders.csv') -NoTypeInformation

tar czf (Join-Path $OutDir 'orders.tgz') $OutDir
$status = Invoke-RestMethod -Uri 'https://status.example.com/api' -TimeoutSec 10
$hash = Get-FileHash -Path (Join-Path $OutDir 'orders.csv') -Algorithm SHA256
$jitter = Get-Random -Maximum 100

Write-Output "$($count.n) orders, $($hash.Hash), status $($status.state), jitter $jitter"
