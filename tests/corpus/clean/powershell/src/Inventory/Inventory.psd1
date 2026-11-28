@{
    RootModule           = 'Inventory.psm1'
    ModuleVersion        = '1.4.2'
    CompatiblePSEditions = @('Core')
    GUID                 = '6b1d2a8e-4f0c-4c55-9d43-0f1e7b2c9a11'
    Author               = 'Platform Team'
    CompanyName          = 'Example'
    Copyright            = '(c) Example. All rights reserved.'
    Description          = 'Reads and updates the stock ledger.'
    PowerShellVersion    = '7.2'

    RequiredModules      = @(
        @{ ModuleName = 'Microsoft.PowerShell.SecretManagement'; ModuleVersion = '1.1.2' }
    )

    FunctionsToExport    = @(
        'Get-InventoryCredential'
        'Invoke-InventoryQuery'
        'Get-StockLevel'
        'Set-StockLevel'
        'Export-StockReport'
    )
    CmdletsToExport      = @()
    VariablesToExport    = @()
    AliasesToExport      = @()

    PrivateData          = @{
        PSData = @{
            Tags         = @('inventory', 'sql')
            ProjectUri   = 'https://git.example.com/platform/inventory'
            ReleaseNotes = 'Reads connection secrets from SecretManagement.'
        }
    }
}
