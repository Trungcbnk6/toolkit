[CmdletBinding(SupportsShouldProcess=$true)]
param([switch]$Collect,[switch]$Detect,[switch]$Audit,[switch]$Remediate,[switch]$Verify,
    [string]$OfflineRoot,[string]$OutputPath=(Get-Location).Path,[string]$EvidencePath,[string]$QuarantinePath,
    [string]$BaselinePath,[string[]]$AdditionalRoots=@(),[switch]$NoRestorePoint)
. (Join-Path $PSScriptRoot 'DLeona.Common.ps1')
if ($OfflineRoot) {
    if ($Collect -or $Audit -or $Remediate -or $Verify) { throw 'OfflineRoot is detection-only' }
    & (Join-Path $PSScriptRoot 'Detect-DLeona.ps1') -Full -OfflineRoot $OfflineRoot -OutputPath $OutputPath
    return
}
if ($Audit -and $Remediate) { throw 'Review the audit in a separate invocation before remediation' }
if ($Collect) { $EvidencePath=& (Join-Path $PSScriptRoot 'Collect-DLeonaEvidence.ps1') -OutputPath $OutputPath -IncludeEventLogs -IncludePrefetch -AdditionalRoots $AdditionalRoots -PassThru; Write-Host $EvidencePath }
if ($Detect -or (!$Collect -and !$Audit -and !$Remediate -and !$Verify)) {
    $scan=& (Join-Path $PSScriptRoot 'Detect-DLeona.ps1') -Full -AdditionalRoots $AdditionalRoots -OutputPath $OutputPath -PassThru
    Write-Host "$($scan.Verdict) | $($scan.Directory)"
}
if ($Audit) { & (Join-Path $PSScriptRoot 'Remove-DLeona.ps1') -AuditOnly -AdditionalRoots $AdditionalRoots -OutputPath $OutputPath }
if ($Remediate) {
    $argsToPass=@{Remediate=$true;EvidencePath=$EvidencePath;OutputPath=$OutputPath;AdditionalRoots=$AdditionalRoots;NoRestorePoint=$NoRestorePoint;WhatIf=$WhatIfPreference}
    if ($QuarantinePath) { $argsToPass.QuarantinePath=$QuarantinePath }
    & (Join-Path $PSScriptRoot 'Remove-DLeona.ps1') @argsToPass
}
if ($Verify) {
    if (!$BaselinePath) { throw 'Verify requires BaselinePath' }
    & (Join-Path $PSScriptRoot 'Verify-DLeonaRemoval.ps1') -BaselinePath $BaselinePath -OutputPath $OutputPath -AdditionalRoots $AdditionalRoots
}
