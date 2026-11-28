[CmdletBinding(SupportsShouldProcess=$true,ConfirmImpact='High')]
param(
    [Parameter(Mandatory)][string]$QuarantineRunPath,
    [Parameter(Mandatory)][ValidatePattern('^[0-9a-fA-F]{64}$')][string]$ManifestSHA256,
    [Parameter(Mandatory)][string]$VerificationPath,
    [switch]$PurgeConfirmed
)
. (Join-Path $PSScriptRoot 'DLeona.Common.ps1')
$q=[IO.Path]::GetFullPath($QuarantineRunPath).TrimEnd('\')
Assert-DLPath $q
if (Test-DLProtected $q) { throw 'Protected location' }
$planPath=Join-Path $q 'rollback.json'
Assert-DLPath $planPath
if ((Get-DLHash $planPath) -ne $ManifestSHA256.ToLowerInvariant()) { throw 'Rollback manifest digest mismatch' }
$plan=Get-Content -LiteralPath $planPath -Raw | ConvertFrom-Json
if ($plan.Schema -ne 1 -or $plan.Host -ne $env:COMPUTERNAME -or $plan.Quarantine -ne $q) { throw 'Rollback plan host or path mismatch' }
Assert-DLPath $VerificationPath
Assert-DLManifest $VerificationPath 'verification.json'
Assert-DLManifest $VerificationPath 'detection.json'
$verified=Get-Content -LiteralPath (Join-Path $VerificationPath 'verification.json') -Raw | ConvertFrom-Json
$scan=Get-Content -LiteralPath (Join-Path $VerificationPath 'detection.json') -Raw | ConvertFrom-Json
if ($verified.Baseline -ne $plan.Baseline -or $verified.QuarantineRun -ne $q -or $scan.Host -ne $plan.Host -or
    $verified.Verdict -ne 'No known active IOC detected' -or
    !$verified.RebootVerified -or !$verified.SecondPassOperatorAttested -or !$verified.PassClear -or
    !$verified.PreviousVerification -or !$scan.Complete) {
    throw 'A complete second post-reboot verification for this remediation baseline is required'
}
$boot=(Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToUniversalTime().ToString('o')
if ($scan.BootUtc -ne $boot) { throw 'Verification is from a different boot' }
$allowed=@((Get-DLIoc (Join-Path $PSScriptRoot 'DLeona-IoC.json')) |
    Where-Object { $_.Classification -eq 'Confirmed malicious' -and $_.SafeForAutomaticQuarantine } |
    ForEach-Object SHA256)
$entries=@(foreach ($item in $plan.Files) {
    if ($item.SHA256 -notin $allowed) { continue }
    $path=[IO.Path]::GetFullPath($item.Destination)
    if (!$path.StartsWith($q+'\',[StringComparison]::OrdinalIgnoreCase) -or
        $path.Substring($q.Length+1) -notmatch '^[a-f0-9]{32}\\[a-f0-9]{64}\.quarantine$' -or
        [IO.Path]::GetFileName($path) -ne ($item.SHA256+'.quarantine')) { throw 'Unsafe quarantine plan entry' }
    if (!(Test-Path -LiteralPath $path -PathType Leaf)) { continue }
    Assert-DLPath $path
    if ((Get-DLHash $path) -ne $item.SHA256) { throw "Digest mismatch: $path" }
    $item
})
if (!$PurgeConfirmed) {
    $entries | Select-Object Original,Destination,SHA256
    return
}
$principal=[Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
if (!$principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Administrator required' }
foreach ($item in $entries) {
    $path=$item.Destination
    if (!$PSCmdlet.ShouldProcess($path,'Permanently delete confirmed quarantined sample; rollback for this file ends')) { continue }
    Assert-DLPath $path
    if ((Get-DLHash $path) -ne $item.SHA256) { throw "Digest changed: $path" }
    $log=Join-Path $q 'operations.log'
    Assert-DLPath $log -AllowMissingLeaf
    Add-Content -LiteralPath $log -Value "$([DateTime]::UtcNow.ToString('o')) PURGE planned $($item.SHA256) $path"
    Remove-Item -LiteralPath $path -ErrorAction Stop
    Add-Content -LiteralPath $log -Value "$([DateTime]::UtcNow.ToString('o')) PURGE completed $($item.SHA256) $path"
}
