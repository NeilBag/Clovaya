# Clovaya.psm1 — thin wrapper around clovaya-cli for PowerShell users.
# Usage: Import-Module .\Clovaya.psm1 ; Get-ClovayaScan | ...

$script:ClovayaCli = $null

function Find-ClovayaCli {
    if ($script:ClovayaCli) { return $script:ClovayaCli }
    $candidates = @(
        (Join-Path $PSScriptRoot "..\target\release\clovaya-cli.exe"),
        (Join-Path $PSScriptRoot "..\target\debug\clovaya-cli.exe"),
        "clovaya-cli"
    )
    foreach ($c in $candidates) {
        if (Test-Path $c) { $script:ClovayaCli = $c; return $c }
    }
    $script:ClovayaCli = "clovaya-cli"
    return $script:ClovayaCli
}

function Invoke-Clovaya {
    param([Parameter(ValueFromRemainingArguments = $true)][string[]]$ArgList)
    $cli = Find-ClovayaCli
    & $cli @ArgList
}

function Get-ClovayaScan {
    param([switch]$Json)
    $cli = Find-ClovayaCli
    $out = & $cli --analyze --json
    if ($Json) { $out } else { $out | ConvertFrom-Json }
}

function Invoke-ClovayaClean {
    param([switch]$DryRun, [switch]$Yes)
    $cli = Find-ClovayaCli
    $cleanArgs = @("--clean")
    if ($DryRun) { $cleanArgs += "--dry-run" }
    if ($Yes) { $cleanArgs += "--yes" }
    & $cli @cleanArgs
}

function Get-ClovayaRegistryScan {
    $cli = Find-ClovayaCli
    (& $cli --scanreg --json) | ConvertFrom-Json
}

Export-ModuleMember -Function Invoke-Clovaya, Get-ClovayaScan, Invoke-ClovayaClean, Get-ClovayaRegistryScan
