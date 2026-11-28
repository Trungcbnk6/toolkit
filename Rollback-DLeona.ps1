[CmdletBinding(SupportsShouldProcess=$true,ConfirmImpact='High')]
param([Parameter(Mandatory)][string]$QuarantinePath,[Parameter(Mandatory)][ValidatePattern('^[0-9a-fA-F]{64}$')][string]$ManifestSHA256,
    [switch]$ConfirmRollback)
. (Join-Path $PSScriptRoot 'DLeona.Common.ps1')
if (!$ConfirmRollback) { throw 'Explicit -ConfirmRollback required. Rollback may restore malicious files and autostart.' }
$admin=[Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
if (!$admin.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Administrator required' }
$q=[IO.Path]::GetFullPath($QuarantinePath).TrimEnd('\')
Assert-DLPath $q
$planPath=Join-Path $q 'rollback.json'
Assert-DLPath $planPath
if ((Get-DLHash $planPath) -ne $ManifestSHA256.ToLowerInvariant()) { throw 'Rollback manifest digest mismatch' }
$plan=Get-Content -LiteralPath $planPath -Raw | ConvertFrom-Json
if ($plan.Schema -ne 1 -or $plan.Host -ne $env:COMPUTERNAME -or $plan.Quarantine -ne $q) { throw 'Rollback plan host or path mismatch' }
$pending=[Collections.Generic.List[object]]::new()
foreach ($f in $plan.Files) {
    $dest=[IO.Path]::GetFullPath($f.Destination)
    if (!$dest.StartsWith($q+'\',[StringComparison]::OrdinalIgnoreCase) -or
        $dest.Substring($q.Length+1) -notmatch '^[a-f0-9]{32}\\[a-f0-9]{64}\.quarantine$' -or
        [IO.Path]::GetFileName($dest) -ne ($f.SHA256+'.quarantine') -or (Test-DLProtected $f.Original) -or
        [IO.Path]::GetPathRoot($dest) -ne [IO.Path]::GetPathRoot($f.Original)) { throw 'Unsafe rollback mapping' }
    Assert-DLPath $f.Original -AllowMissingLeaf
    if (!(Test-Path -LiteralPath $dest)) {
        if ((Test-Path -LiteralPath $f.Original -PathType Leaf) -and (Get-DLHash $f.Original) -eq $f.SHA256) { continue }
        throw "Missing quarantine artifact: $dest"
    }
    Assert-DLPath $dest
    if ((Get-DLHash $dest) -ne $f.SHA256 -or (Test-Path -LiteralPath $f.Original)) { throw "Rollback collision or digest mismatch: $dest" }
    $pending.Add($f)
}
foreach ($r in $plan.Registry) {
    if ($r.Name -ne $DLValue -or $r.Kind -ne 'String' -or
        $r.Path -notmatch '^Registry::HKEY_(?:CURRENT_USER|USERS\\S-1-5-21-[0-9-]+)\\Software\\Microsoft\\Windows\\CurrentVersion\\Run$') { throw 'Unexpected registry backup target' }
    $live=(Get-Item -LiteralPath $r.Path).GetValue($r.Name,$null)
    if ($null -ne $live -and $live -cne $r.Data) { throw 'Run value collision' }
}
function Record([string]$Text) { Add-Content -LiteralPath (Join-Path $q 'operations.log') -Value ([DateTime]::UtcNow.ToString('o')+' ROLLBACK '+$Text) }
try {
    foreach ($f in $pending) {
        if (!$PSCmdlet.ShouldProcess($f.Original,'Restore quarantine file with preserved NTFS streams')) { continue }
        if ((Get-DLHash $f.Destination) -ne $f.SHA256) { throw 'Quarantine file changed' }
        $actual=@(Get-DLStreams $f.Destination | ForEach-Object { $_.Stream+':'+$_.Length+':'+$_.SHA256 } | Sort-Object)
        $expected=@($f.ADS | ForEach-Object { $_.Stream+':'+$_.Length+':'+$_.SHA256 } | Sort-Object)
        if (Compare-Object $actual $expected) { throw 'Alternate data stream inventory mismatch' }
        Record "planned $($f.Destination) => $($f.Original)"
        [IO.File]::Move($f.Destination,$f.Original)
        $acl=Get-Acl -LiteralPath $f.Original
        if ($acl.Sddl -ne $f.Sddl) {
            $acl.SetSecurityDescriptorSddlForm($f.Sddl)
            Set-Acl -LiteralPath $f.Original -AclObject $acl
        }
        Record "restored $($f.Original)"
    }
    foreach ($r in $plan.Registry) {
        if (!$PSCmdlet.ShouldProcess($r.Path+' '+$r.Name,'Restore exact REG_SZ including autostart')) { continue }
        $target=Get-DLTarget $r.Data
        $entry=@($plan.Files | Where-Object Original -eq $target)
        if ($entry.Count -ne 1 -or (Get-DLHash $target) -ne $entry[0].SHA256) { throw 'Run target has not been restored and verified' }
        $key=Get-Item -LiteralPath $r.Path
        $live=$key.GetValue($r.Name,$null)
        if ($null -ne $live -and $live -cne $r.Data) { throw 'Run value changed' }
        Record "planned registry restore $($r.Path) $($r.Name)"
        $key.SetValue($r.Name,[string]$r.Data,[Microsoft.Win32.RegistryValueKind]::String)
        Record "restored registry $($r.Path) $($r.Name)"
    }
} catch { Record "failed $_"; throw }
