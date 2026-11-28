#Requires -Version 7.2
Set-StrictMode -Version Latest

<#
.SYNOPSIS
    Reads and updates the stock ledger kept in a SQL Server database.

.NOTES
    Connection secrets come from SecretManagement (Get-Secret); nothing in
    this module stores a password. Never build commands as strings for
    Invoke-Expression here: call cmdlets directly and pass values as
    parameters.
#>

$script:DefaultVault = 'InventoryVault'
$script:QueryTimeout = 30

function Get-InventoryCredential {
    [CmdletBinding()]
    [OutputType([pscredential])]
    param(
        [Parameter(Mandatory)]
        [ValidatePattern('^[A-Za-z][A-Za-z0-9_-]{0,63}$')]
        [string] $Name,

        [string] $Vault = $script:DefaultVault
    )

    $secret = Get-Secret -Name $Name -Vault $Vault -ErrorAction Stop
    if ($secret -is [pscredential]) {
        return $secret
    }
    $user = Get-SecretInfo -Name $Name -Vault $Vault | ForEach-Object { $_.Metadata['user'] }
    if (-not $user) {
        throw "Secret '$Name' has no 'user' metadata."
    }
    $password = if ($secret -is [securestring]) {
        $secret
    } else {
        ConvertTo-SecureString -String $secret -AsPlainText -Force
    }
    return [pscredential]::new($user, $password)
}

function Invoke-InventoryQuery {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)] [string] $ServerInstance,
        [Parameter(Mandatory)] [string] $Query,
        [hashtable] $Parameters = @{},
        [pscredential] $Credential
    )

    $connection = [System.Data.SqlClient.SqlConnection]::new()
    $connection.ConnectionString = "Server=$ServerInstance;Database=Inventory;Encrypt=True"
    if ($Credential) {
        $Credential.Password.MakeReadOnly()
        $connection.Credential = [System.Data.SqlClient.SqlCredential]::new($Credential.UserName, $Credential.Password)
    } else {
        $connection.ConnectionString += ';Integrated Security=True'
    }

    try {
        $connection.Open()
        $command = $connection.CreateCommand()
        $command.CommandText = $Query
        $command.CommandTimeout = $script:QueryTimeout
        foreach ($key in $Parameters.Keys) {
            [void] $command.Parameters.AddWithValue("@$key", $Parameters[$key])
        }
        if ($Query -match '^\s*(insert|update|delete)\b' -and -not $PSCmdlet.ShouldProcess($ServerInstance, $Query)) {
            return
        }
        $table = [System.Data.DataTable]::new()
        $table.Load($command.ExecuteReader())
        $table.Rows | ForEach-Object { $_ }
    } finally {
        $connection.Dispose()
    }
}

function Get-StockLevel {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [string] $ServerInstance,
        [Parameter(Mandatory, ValueFromPipeline)] [string] $Sku,
        [pscredential] $Credential
    )

    process {
        $rows = Invoke-InventoryQuery -ServerInstance $ServerInstance -Credential $Credential `
            -Query 'SELECT Sku, Warehouse, Quantity FROM dbo.Stock WHERE Sku = @sku' `
            -Parameters @{ sku = $Sku }
        foreach ($row in $rows) {
            [pscustomobject]@{
                PSTypeName = 'Inventory.StockLevel'
                Sku        = $row.Sku
                Warehouse  = $row.Warehouse
                Quantity   = [int] $row.Quantity
            }
        }
    }
}

function Set-StockLevel {
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'Medium')]
    param(
        [Parameter(Mandatory)] [string] $ServerInstance,
        [Parameter(Mandatory)] [string] $Sku,
        [Parameter(Mandatory)] [string] $Warehouse,
        [Parameter(Mandatory)] [ValidateRange(0, 1000000)] [int] $Quantity,
        [pscredential] $Credential
    )

    $query = 'UPDATE dbo.Stock SET Quantity = @quantity WHERE Sku = @sku AND Warehouse = @warehouse'
    if ($PSCmdlet.ShouldProcess("$Sku@$Warehouse", "set quantity to $Quantity")) {
        Invoke-InventoryQuery -ServerInstance $ServerInstance -Credential $Credential -Query $query -Parameters @{
            quantity  = $Quantity
            sku       = $Sku
            warehouse = $Warehouse
        } -Confirm:$false
    }
}

function Export-StockReport {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [string] $ServerInstance,
        [Parameter(Mandatory)] [string] $Path,
        [pscredential] $Credential
    )

    $rows = Invoke-InventoryQuery -ServerInstance $ServerInstance -Credential $Credential `
        -Query 'SELECT Sku, Warehouse, Quantity FROM dbo.Stock ORDER BY Sku, Warehouse'
    $rows |
        Select-Object Sku, Warehouse, Quantity |
        Export-Csv -Path $Path -NoTypeInformation -Encoding utf8
    Write-Verbose "Wrote $(@($rows).Count) rows to $Path"
}

Export-ModuleMember -Function Get-InventoryCredential, Invoke-InventoryQuery, Get-StockLevel, Set-StockLevel, Export-StockReport
