[CmdletBinding()]
param([Parameter(Mandatory)][string]$BaselinePath,[string]$OutputPath=(Get-Location).Path,
    [string]$IoCPath=(Join-Path $PSScriptRoot 'DLeona-IoC.json'),[string[]]$AdditionalRoots=@(),
    [switch]$ReimageCriteriaObserved,[switch]$SecondPostBootPass,[string]$PreviousVerificationPath,
    [switch]$ScanAllFixedDrives,[string]$QuarantineRunPath)
. (Join-Path $PSScriptRoot 'DLeona.Common.ps1')
Assert-DLManifest $BaselinePath 'detection.json'
$pre=Get-Content -LiteralPath (Join-Path $BaselinePath 'detection.json') -Raw | ConvertFrom-Json
if ($pre.Host -ne $env:COMPUTERNAME -or !$pre.BootUtc) { throw 'Live baseline must belong to this host' }
$allDrives=$ScanAllFixedDrives -or ($pre.PSObject.Properties['AllFixedDrives'] -and $pre.AllFixedDrives)
$scanArgs=@{Full=$true;IoCPath=$IoCPath;OutputPath=$OutputPath;AdditionalRoots=@($pre.Roots)+$AdditionalRoots;ScanAllFixedDrives=$allDrives;ReimageCriteriaObserved=$ReimageCriteriaObserved;QuarantineRunPath=$QuarantineRunPath;PassThru=$true}
if ([bool]$PreviousVerificationPath -ne [bool]$SecondPostBootPass) { throw 'Supply both -SecondPostBootPass and -PreviousVerificationPath for the second verification.' }
$prior=$null
if ($PreviousVerificationPath) {
    Assert-DLManifest $PreviousVerificationPath 'verification.json'
    Assert-DLManifest $PreviousVerificationPath 'detection.json'
    $prior=Get-Content -LiteralPath (Join-Path $PreviousVerificationPath 'detection.json') -Raw | ConvertFrom-Json
    $priorVerify=Get-Content -LiteralPath (Join-Path $PreviousVerificationPath 'verification.json') -Raw | ConvertFrom-Json
    if ($priorVerify.Baseline -ne $BaselinePath -or [string]$priorVerify.QuarantineRun -ne [string]$QuarantineRunPath -or !$priorVerify.RebootVerified -or !$priorVerify.PassClear -or
        $prior.Host -ne $pre.Host -or !$prior.Complete) { throw 'First verification must be a clear post-reboot pass for this host and baseline.' }
}
$scan=& (Join-Path $PSScriptRoot 'Detect-DLeona.ps1') @scanArgs
if ($prior -and ($prior.BootUtc -ne $scan.BootUtc -or
    [DateTimeOffset]::Parse($prior.TimeUtc) -ge [DateTimeOffset]::Parse($scan.TimeUtc) -or
    (Compare-Object @($prior.Roots | Sort-Object -Unique) @($scan.Roots | Sort-Object -Unique)))) { throw 'Repeat both checks in the same boot and scan scope.' }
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
    $postResult=Get-Content -LiteralPath $postPath -Raw | ConvertFrom-Json
    if ($postResult.Baseline -ne $BaselinePath -or $postResult.Post.Host -ne $pre.Host) { throw 'Quarantine and baseline belong to different remediation runs' }
    $immediate=$postResult.Post
}
$unknown=@(Get-DLUnresolved $scan.Findings)
$newDefender=@($scan.Findings | Where-Object {
    $rebooted -and $_.Kind -eq 'DefenderWorkerDetection' -and $_.EventUtc -and
    ([DateTimeOffset]::Parse($_.EventUtc) -ge [DateTimeOffset]::Parse($scan.BootUtc))
})
$verdict='No known active IOC detected'
$state='Remediation completed, verification pending'
if ($unknown.Count -or $newDefender.Count) { $verdict='Unknown suspicious component remains'; $state='Remediation incomplete' }
if ($active.Count -or $files.Count) { $verdict='Known IOC remains'; $state='Remediation incomplete' }
if ($rebooted -and $immediate -and $run.Count -and $priorRun.Count -and !@($immediate.Findings | Where-Object Kind -in 'ConfirmedRun','OtherPersistence').Count) { $verdict='Persistence returned'; $state='Reimage required' }
$repeatFiles=@()
if ($immediate) {
    $stillPresent=@($immediate.Findings | Where-Object Kind -eq 'ExactFile' | ForEach-Object Path)
    $repeatFiles=@($files | Where-Object { $_.Path -notin $stillPresent -and $_.Path -in @($pre.Findings | Where-Object Kind -eq 'ExactFile' | ForEach-Object Path) -and $_.Detail -match '\.dll' })
}
$newExecution=@($scan.Findings | Where-Object {
    $rebooted -and $_.Kind -eq 'HistoricalHash' -and $_.EventUtc -and
    ([DateTimeOffset]::Parse($_.EventUtc) -ge [DateTimeOffset]::Parse($scan.BootUtc))
})
if ($scan.Code -eq 50 -or $newExecution.Count -or ($rebooted -and $repeatFiles.Count) -or
    ($defender -and (!$defender.AntivirusEnabled -or !$defender.RealTimeProtectionEnabled) -and $pre.Code -ge 30)) {
    $verdict='Reimage required'; $state=$verdict
}
$passClear=$false
if ($verdict -eq 'No known active IOC detected') {
    if (!$scan.Complete -or $defenderIssue -or !$defender -or !$defender.AntivirusEnabled -or !$defender.RealTimeProtectionEnabled) {
        $verdict='Verification incomplete'; $state='Remediation incomplete'
    } elseif (!$rebooted) {
        $verdict='Reboot pending'; $state='Remediation completed, verification pending'
    } else {
        $passClear=$true
        if (!$prior) { $verdict='Second verification pending'; $state='Remediation completed, verification pending' }
        else { $state='No known active IOC detected' }
    }
}
Save-DLJson ([pscustomobject]@{Verdict=$verdict;ResponseState=$state;PassClear=$passClear;RebootVerified=[bool]$rebooted;SecondPassOperatorAttested=[bool]$SecondPostBootPass;PreviousVerification=$PreviousVerificationPath;Baseline=$BaselinePath;QuarantineRun=$QuarantineRunPath;Defender=$defender;DefenderDetections=$defenderDetections;DefenderIssue=$defenderIssue;DefenderWorkerAlertsSinceBoot=$newDefender;RepeatedPaths=$repeatFiles;ExecutionSinceBoot=$newExecution;CoverageIssues=$scan.CoverageIssues}) (Join-Path $scan.Directory 'verification.json')
Write-DLManifest $scan.Directory
Write-Host "$verdict | $state | $($scan.Directory)"
