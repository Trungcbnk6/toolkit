[CmdletBinding(SupportsShouldProcess=$true)]
param([switch]$Collect,[switch]$Detect,[switch]$Audit,[switch]$Remediate,[switch]$Verify,
    [string]$OfflineRoot,[string]$OutputPath=(Get-Location).Path,[string]$EvidencePath,[string]$QuarantinePath,
    [string]$BaselinePath,[string[]]$AdditionalRoots=@(),[switch]$NoRestorePoint,[switch]$ScanAllFixedDrives,
    [string]$PreviousVerificationPath,[string]$QuarantineRunPath)
. (Join-Path $PSScriptRoot 'DLeona.Common.ps1')
if ($OfflineRoot) {
    if ($Collect -or $Audit -or $Remediate -or $Verify -or $ScanAllFixedDrives) { throw 'OfflineRoot is detection-only and cannot scan live fixed drives' }
    & (Join-Path $PSScriptRoot 'Detect-DLeona.ps1') -Full -OfflineRoot $OfflineRoot -OutputPath $OutputPath
    return
}
if ($Audit -and $Remediate) { throw 'Review the audit in a separate invocation before remediation' }
if ($Collect) { $EvidencePath=& (Join-Path $PSScriptRoot 'Collect-DLeonaEvidence.ps1') -OutputPath $OutputPath -IncludeEventLogs -IncludePrefetch -AdditionalRoots $AdditionalRoots -PassThru; Write-Host $EvidencePath }
if ($Detect -or (!$Collect -and !$Audit -and !$Remediate -and !$Verify)) {
    $scan=& (Join-Path $PSScriptRoot 'Detect-DLeona.ps1') -Full -ScanAllFixedDrives:$ScanAllFixedDrives -AdditionalRoots $AdditionalRoots -OutputPath $OutputPath -PassThru
    Write-Host "$($scan.Verdict) | $($scan.Directory)"
}
if ($Audit) { & (Join-Path $PSScriptRoot 'Remove-DLeona.ps1') -AuditOnly -ScanAllFixedDrives:$ScanAllFixedDrives -AdditionalRoots $AdditionalRoots -OutputPath $OutputPath }
if ($Remediate) {
    $argsToPass=@{Remediate=$true;EvidencePath=$EvidencePath;OutputPath=$OutputPath;AdditionalRoots=$AdditionalRoots;ScanAllFixedDrives=$ScanAllFixedDrives;NoRestorePoint=$NoRestorePoint;WhatIf=$WhatIfPreference}
    if ($QuarantinePath) { $argsToPass.QuarantinePath=$QuarantinePath }
    & (Join-Path $PSScriptRoot 'Remove-DLeona.ps1') @argsToPass
}
if ($Verify) {
    if (!$BaselinePath) { throw 'Verify requires BaselinePath' }
    & (Join-Path $PSScriptRoot 'Verify-DLeonaRemoval.ps1') -BaselinePath $BaselinePath -OutputPath $OutputPath -AdditionalRoots $AdditionalRoots -ScanAllFixedDrives:$ScanAllFixedDrives -QuarantineRunPath $QuarantineRunPath -PreviousVerificationPath $PreviousVerificationPath -SecondPostBootPass:([bool]$PreviousVerificationPath)
}
