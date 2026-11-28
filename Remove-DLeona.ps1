[CmdletBinding(SupportsShouldProcess=$true,ConfirmImpact='High')]
param([switch]$AuditOnly,[switch]$Remediate,
    [string]$IoCPath=(Join-Path $PSScriptRoot 'DLeona-IoC.json'),
    [string]$QuarantinePath=(Join-Path $env:ProgramData 'DLeonaQuarantine'),
    [string]$EvidencePath,[switch]$ForceConfirmedOnly,[switch]$CreateRestorePoint,
    [switch]$NoRestorePoint,[switch]$VerboseLogging,[switch]$ReimageCriteriaObserved,
    [string]$OutputPath=(Get-Location).Path,[string[]]$AdditionalRoots=@(),[switch]$ScanAllFixedDrives)
. (Join-Path $PSScriptRoot 'DLeona.Common.ps1')
# ShouldProcess gates state mutations. Audit artifacts remain available under WhatIf.
$simulate=[bool]$WhatIfPreference
$WhatIfPreference=$false
if ($Remediate -and $AuditOnly) { throw 'Select one mode' }
if ($CreateRestorePoint -and $NoRestorePoint) { throw 'Select one restore-point option' }
$catalog=@(Get-DLIoc $IoCPath)
$scan=& (Join-Path $PSScriptRoot 'Detect-DLeona.ps1') -Full -IoCPath $IoCPath -AdditionalRoots $AdditionalRoots -OutputPath $OutputPath -ScanAllFixedDrives:$ScanAllFixedDrives -ReimageCriteriaObserved:$ReimageCriteriaObserved -PassThru
$files=@($scan.Findings | Where-Object Kind -in 'ExactFile','BundleHost','BundleCompanion','ProcessHash','LoadedModuleHash','ConfirmedRun' |
    Where-Object { $_.SHA256 -and $_.Path -and !(Test-DLProtected $_.Path) } | Sort-Object Path -Unique)
$run=@($scan.Findings | Where-Object { $_.Kind -eq 'ConfirmedRun' -and $_.Detail -match '^Registry::HKEY_USERS\\S-1-5-21-' })
$actions=[pscustomobject]@{Audit=$true;Detection=$scan.Directory;Files=$files;Registry=$run;ReviewOnly=@(Get-DLUnresolved $scan.Findings);CoverageIssues=$scan.CoverageIssues;AutomaticScope='Exact catalog hashes; exact Run target; signed host only in the matched side-loading bundle'}
Save-DLJson $actions (Join-Path $scan.Directory 'audit-plan.json')
Write-DLManifest $scan.Directory
Write-Host "Audit plan: $($scan.Directory)"
if (!$Remediate -or $simulate) { return }
if (@($scan.Findings | Where-Object Kind -eq 'ConfirmedRun').Count -ne $run.Count) { throw 'Confirmed Run entry outside supported user SID scope' }
if ($scan.Code -eq 50 -or @($scan.Findings | Where-Object Kind -eq 'OtherPersistence').Count) {
    throw 'Reimage required or unsupported confirmed persistence. Preserve evidence and escalate.'
}
$admin=[Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
if (!$admin.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Administrator required' }
if (!$files.Count -and !$run.Count) { Write-Host 'No confirmed remediation candidates.'; return }
Write-Warning 'Isolate the host from the network through your incident response procedure.'
if (!$EvidencePath) {
    $EvidencePath=& (Join-Path $PSScriptRoot 'Collect-DLeonaEvidence.ps1') -OutputPath $OutputPath -IncludeEventLogs -IncludePrefetch -AdditionalRoots $AdditionalRoots -PassThru
}
Assert-DLManifest $EvidencePath 'evidence.json'
$ev=Get-Content -LiteralPath (Join-Path $EvidencePath 'evidence.json') -Raw | ConvertFrom-Json
if (!$ev.PSObject.Properties['Host'] -or @($ev.Host).Count -ne 1 -or $ev.Host[0].Computer -ne $env:COMPUTERNAME -or
    $ev.Host[0].BootUtc -ne $scan.BootUtc -or
    [DateTimeOffset]::UtcNow-[DateTimeOffset]::Parse($ev.Host[0].CollectedUtc) -gt [TimeSpan]::FromHours(4)) { throw 'Evidence snapshot is not from this host and boot within the last four hours' }
if (!$PSCmdlet.ShouldProcess($env:COMPUTERNAME,'Quarantine exact artifacts and remove confirmed Run values')) { return }
$qBase=[IO.Path]::GetFullPath($QuarantinePath)
Assert-DLPath $qBase -AllowMissingLeaf
if (Test-DLProtected $qBase) { throw 'Use a dedicated non-system quarantine directory' }
$driveRoot=[IO.Path]::GetPathRoot($qBase)
if ([IO.DriveInfo]::new($driveRoot).DriveFormat -ne 'NTFS') { throw 'Quarantine requires NTFS' }
foreach ($row in $files) {
    Assert-DLPath $row.Path
    if ([IO.Path]::GetPathRoot($row.Path) -ne $driveRoot) { throw "Use a quarantine path on the same volume as $($row.Path)" }
}
if (!$NoRestorePoint) {
    try { Checkpoint-Computer -Description 'DLeona response' -RestorePointType MODIFY_SETTINGS -ErrorAction Stop }
    catch { throw "Restore point failed. Review the failure before explicitly choosing -NoRestorePoint. $_" }
}
$q=New-DLDir $qBase 'quarantine'
$sec=[Security.AccessControl.DirectorySecurity]::new()
$sec.SetAccessRuleProtection($true,$false)
foreach ($sid in 'S-1-5-18','S-1-5-32-544') {
    $identity=[Security.Principal.SecurityIdentifier]::new($sid)
    $sec.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($identity,'FullControl','ContainerInherit,ObjectInherit','None','Allow'))
}
Set-Acl -LiteralPath $q -AclObject $sec
function Add-Journal($Message) {
    Add-Content -LiteralPath (Join-Path $q 'operations.log') -Value ([DateTime]::UtcNow.ToString('o')+' '+$Message)
    if ($VerboseLogging) { Write-Verbose $Message -Verbose }
}
$planFiles=@(foreach ($row in $files) {
    $item=Get-Item -LiteralPath $row.Path -Force
    if ((Get-DLHash $row.Path) -ne $row.SHA256) { throw "File changed: $($row.Path)" }
    $dest=Join-Path (Join-Path $q ([guid]::NewGuid().ToString('N'))) ($row.SHA256+'.quarantine')
    $links=@(& (Join-Path $env:SystemRoot 'System32\fsutil.exe') hardlink list $row.Path)
    if ($LASTEXITCODE -ne 0 -or $links.Count -ne 1 -or $links[0] -notmatch '^\\') { throw "File has multiple hard links or link count could not be verified: $($row.Path)" }
    $streams=@(Get-DLStreams $row.Path)
    $ioc=@($catalog | Where-Object SHA256 -eq $row.SHA256)[0]
    if ($ioc.Classification -eq 'Legitimate-but-abused' -or $row.Kind -eq 'BundleCompanion') {
        $parent=Split-Path -LiteralPath $row.Path
        foreach ($name in 'dwmapi.dll','PdfEngine.dll') {
            $peer=Join-Path $parent $name
            Assert-DLPath $peer
            $expected=@($catalog | Where-Object Name -eq $name)[0]
            if ((Get-DLHash $peer) -ne $expected.SHA256) { throw "Side-loading evidence changed: $peer" }
        }
    } elseif (!$ioc.SafeForAutomaticQuarantine) { throw 'Catalog does not authorize this artifact' }
    $signer=$ioc.ExpectedSigner
    [pscustomobject]@{Original=$row.Path;Destination=$dest;SHA256=$row.SHA256;Length=$item.Length;Sddl=(Get-Acl -LiteralPath $row.Path).Sddl;ADS=$streams;ExpectedSigner=$signer;CreatedUtc=$item.CreationTimeUtc;ModifiedUtc=$item.LastWriteTimeUtc}
})
$planRun=@(foreach ($row in $run) {
    $path,$name=$row.Detail -split '\|',2
    $r=@(Get-DLRegistry | Where-Object { $_.Path -eq $path -and $_.Name -eq $name })
    if ($r.Count -ne 1 -or $r[0].Kind -ne 'String' -or (Get-DLTarget ([string]$r[0].Data)) -ne $row.Path -or
        (Get-DLHash $row.Path) -ne $row.SHA256) { throw 'Run value changed or could not be verified' }
    $r[0]
})
$plan=[pscustomobject]@{Schema=1;Host=$env:COMPUTERNAME;Quarantine=$q;Baseline=$scan.Directory;Evidence=$EvidencePath;Files=$planFiles;Registry=$planRun}
Save-DLJson $plan (Join-Path $q 'rollback.json')
$planHash=Get-DLHash (Join-Path $q 'rollback.json')
Set-Content -LiteralPath (Join-Path $q 'rollback.sha256') -Value $planHash
Write-Host "Rollback directory: $q"
Write-Host "Record this rollback digest separately: $planHash"
$failed=$false
try {
    foreach ($row in $scan.Findings | Where-Object Kind -in 'ProcessHash','LoadedModuleHash' | Sort-Object PID -Unique) {
        $p=Get-CimInstance Win32_Process -Filter "ProcessId=$($row.PID)"
        if (!$p -or !$p.ExecutablePath) { continue }
        $match=@($planFiles | Where-Object Original -eq $p.ExecutablePath)
        if ($match.Count -ne 1 -or [IO.Path]::GetExtension($p.ExecutablePath) -ne '.exe' -or (Get-DLHash $p.ExecutablePath) -ne $match[0].SHA256) { continue }
        $process=Get-Process -Id $p.ProcessId -ErrorAction Stop
        if ($process.Path -ne $p.ExecutablePath -or [Math]::Abs(($p.CreationDate-$process.StartTime).TotalSeconds) -gt 1) { throw 'Worker identity changed during enumeration' }
        if ($PSCmdlet.ShouldProcess($p.ExecutablePath,"Stop PID $($p.ProcessId)")) {
            Add-Journal "STOP planned PID $($p.ProcessId) $($p.ExecutablePath)"
            Stop-Process -InputObject $process -ErrorAction Stop
            Add-Journal "STOP completed PID $($p.ProcessId)"
        }
    }
    foreach ($r in $planRun) {
        $key=Get-Item -LiteralPath $r.Path
        if ($key.GetValue($r.Name) -cne $r.Data -or $key.GetValueKind($r.Name) -ne [Microsoft.Win32.RegistryValueKind]::String) { throw "Run value changed: $($r.Path)" }
        $target=Get-DLTarget $r.Data
        $entry=@($planFiles | Where-Object Original -eq $target)
        if ($entry.Count -ne 1 -or (Get-DLHash $target) -ne $entry[0].SHA256) { throw 'Run target changed before removal' }
        if ($PSCmdlet.ShouldProcess($r.Path+' '+$r.Name,'Disable verified Run value')) {
            Add-Journal "REG planned $($r.Path) $($r.Name)"
            Remove-ItemProperty -LiteralPath $r.Path -Name $r.Name
            Add-Journal "REG completed $($r.Path) $($r.Name)"
        }
    }
    foreach ($f in $planFiles) {
        if (!$PSCmdlet.ShouldProcess($f.Original,'Move exact file into quarantine')) { continue }
        Assert-DLPath $f.Original
        if ((Get-DLHash $f.Original) -ne $f.SHA256) { throw "Artifact changed: $($f.Original)" }
        New-Item -ItemType Directory -Path (Split-Path -LiteralPath $f.Destination) | Out-Null
        Add-Journal "MOVE planned $($f.Original) => $($f.Destination)"
        [IO.File]::Move($f.Original,$f.Destination)
        $fileAcl=[Security.AccessControl.FileSecurity]::new()
        $fileAcl.SetAccessRuleProtection($true,$false)
        $fileAcl.SetOwner([Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'))
        foreach ($sid in 'S-1-5-18','S-1-5-32-544') {
            $identity=[Security.Principal.SecurityIdentifier]::new($sid)
            $fileAcl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($identity,'FullControl','Allow'))
        }
        Set-Acl -LiteralPath $f.Destination -AclObject $fileAcl
        $streamCheck=@(Get-DLStreams $f.Destination | ForEach-Object { $_.Stream+':'+$_.Length+':'+$_.SHA256 } | Sort-Object)
        $expectedStreams=@($f.ADS | ForEach-Object { $_.Stream+':'+$_.Length+':'+$_.SHA256 } | Sort-Object)
        if (Compare-Object $expectedStreams $streamCheck) { throw 'Quarantine stream digest mismatch' }
        if ((Get-DLHash $f.Destination) -ne $f.SHA256) { throw 'Quarantine hash mismatch' }
        Add-Journal "MOVE completed $($f.Original)"
    }
} catch {
    $failed=$true
    Add-Journal "FAILED $_"
    Write-Warning $_.ToString()
}
try {
    $post=& (Join-Path $PSScriptRoot 'Detect-DLeona.ps1') -Full -IoCPath $IoCPath -OutputPath $OutputPath -AdditionalRoots $scan.Roots -ScanAllFixedDrives:$ScanAllFixedDrives -QuarantineRunPath $q -PassThru
    $verdict='Remediation completed, verification pending'
    if ($failed -or !$post.Complete -or @(Get-DLUnresolved $post.Findings).Count -or @($post.Findings | Where-Object { $_.Level -eq 'Active' -or $_.Kind -eq 'ExactFile' }).Count) { $verdict='Remediation incomplete' }
    if ($post.Code -eq 50) { $verdict='Reimage required' }
    Save-DLJson ([pscustomobject]@{Verdict=$verdict;Baseline=$scan.Directory;Evidence=$EvidencePath;Post=$post;RollbackSHA256=$planHash}) (Join-Path $q 'post-remediation.json')
    Write-Host "$verdict | Reboot manually before verification."
} catch { Add-Journal "Post-check failed: $_"; throw }
