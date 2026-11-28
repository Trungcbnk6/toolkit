[CmdletBinding()]
param([Parameter(Mandatory)][string]$BaselinePath,[string]$OutputPath=(Get-Location).Path,
    [string]$IoCPath=(Join-Path $PSScriptRoot 'DLeona-IoC.json'),[string[]]$AdditionalRoots=@(),
    [switch]$ReimageCriteriaObserved,[switch]$SecondPostBootPass,[string]$QuarantineRunPath)
. (Join-Path $PSScriptRoot 'DLeona.Common.ps1')
Assert-DLManifest $BaselinePath 'detection.json'
$pre=Get-Content -LiteralPath (Join-Path $BaselinePath 'detection.json') -Raw | ConvertFrom-Json
if ($pre.Host -ne $env:COMPUTERNAME -or !$pre.BootUtc) { throw 'Live baseline must belong to this host' }
$scanArgs=@{Full=$true;IoCPath=$IoCPath;OutputPath=$OutputPath;AdditionalRoots=@($pre.Roots)+$AdditionalRoots;ReimageCriteriaObserved=$ReimageCriteriaObserved;QuarantineRunPath=$QuarantineRunPath;PassThru=$true}
$scan=& (Join-Path $PSScriptRoot 'Detect-DLeona.ps1') @scanArgs
$rebooted=$scan.BootUtc -and [DateTimeOffset]::Parse($scan.BootUtc) -gt [DateTimeOffset]::Parse($pre.BootUtc)
$defender=$null
$defenderDetections=@()
$defenderIssue=$null
try {
    $defender=Get-MpComputerStatus | Select-Object AntivirusEnabled,RealTimeProtectionEnabled,IsTamperProtected,FullScanEndTime,AntivirusSignatureLastUpdated
    $defenderDetections=@(Get-MpThreatDetection | Select-Object ThreatID,InitialDetectionTime,ActionSuccess)
} catch { $defenderIssue=$_.ToString() }
$active=@($scan.Findings | Where-Object Level -eq 'Active')
$files=@($scan.Findings | Where-Object Kind -eq 'ExactFile')
$run=@($active | Where-Object Kind -in 'ConfirmedRun','OtherPersistence')
$priorRun=@($pre.Findings | Where-Object Kind -in 'ConfirmedRun','OtherPersistence')
$immediate=$null
if ($QuarantineRunPath) {
    $postPath=Join-Path $QuarantineRunPath 'post-remediation.json'
    if (Test-Path -LiteralPath $postPath -PathType Leaf) {
        $postResult=Get-Content -LiteralPath $postPath -Raw | ConvertFrom-Json
        if ($postResult.Baseline -eq $BaselinePath -and $postResult.Post.Host -eq $pre.Host) { $immediate=$postResult.Post }
    }
}
$unknown=@($scan.Findings | Where-Object Kind -in 'PossibleVariantBundle','WorkerProcess','LocalModuleName','PersistenceReference','UnconfirmedRun')
$verdict='No known active IOC detected'
$state='No evidence of execution'
if ($scan.Code -ge 20) { $state='Execution suspected' }
if ($scan.Code -ge 30 -or $pre.Code -ge 30) { $state='Infection confirmed' }
if ($unknown.Count) { $verdict='Unknown suspicious component remains'; $state='Remediation incomplete' }
if ($active.Count -or $files.Count) { $verdict='Known IOC remains'; $state='Remediation incomplete' }
if (!$rebooted -or !$SecondPostBootPass) {
    if (!$active.Count -and !$files.Count -and !$unknown.Count) { $state='Remediation completed, verification pending' }
}
if ($rebooted -and $immediate -and $run.Count -and $priorRun.Count -and !@($immediate.Findings | Where-Object Kind -in 'ConfirmedRun','OtherPersistence').Count) { $verdict='Persistence returned'; $state='Reimage required' }
$repeatFiles=@()
if ($immediate) {
    $stillPresent=@($immediate.Findings | Where-Object Kind -eq 'ExactFile' | ForEach-Object Path)
    $repeatFiles=@($files | Where-Object { $_.Path -notin $stillPresent -and $_.Path -in @($pre.Findings | Where-Object Kind -eq 'ExactFile' | ForEach-Object Path) -and $_.Detail -match '\.dll' })
}
if ($scan.Code -eq 50 -or ($rebooted -and $repeatFiles.Count) -or
    ($defender -and (!$defender.AntivirusEnabled -or !$defender.RealTimeProtectionEnabled) -and $pre.Code -ge 30)) {
    $verdict='Reimage required'; $state=$verdict
}
if (!$scan.Complete -and $verdict -eq 'No known active IOC detected') { $state='Remediation incomplete' }
Save-DLJson ([pscustomobject]@{Verdict=$verdict;ResponseState=$state;RebootVerified=[bool]$rebooted;SecondPassOperatorAttested=[bool]$SecondPostBootPass;Baseline=$BaselinePath;Defender=$defender;DefenderDetections=$defenderDetections;DefenderIssue=$defenderIssue;RepeatedPaths=$repeatFiles;CoverageIssues=$scan.CoverageIssues}) (Join-Path $scan.Directory 'verification.json')
Write-DLManifest $scan.Directory
Write-Host "$verdict | $state | $($scan.Directory)"
