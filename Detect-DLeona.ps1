[CmdletBinding()]
param([switch]$Quick,[switch]$Full,[string]$OfflineRoot,
    [string]$IoCPath=(Join-Path $PSScriptRoot 'DLeona-IoC.json'),
    [string]$OutputPath=(Get-Location).Path,[switch]$IncludeHistoricalArtifacts,
    [switch]$ScanAllFixedDrives,[string[]]$AdditionalRoots=@(),
    [switch]$ReimageCriteriaObserved,[string]$QuarantineRunPath,[switch]$PassThru)
. (Join-Path $PSScriptRoot 'DLeona.Common.ps1')
try {
    if ($Quick -and $Full) { throw 'Select Quick or Full' }
    if ($OfflineRoot -and $ScanAllFixedDrives) { throw 'OfflineRoot and ScanAllFixedDrives cannot be combined' }
    $catalog = @(Get-DLIoc $IoCPath)
    $quarantined=@{}
    if ($QuarantineRunPath) {
        if ($OfflineRoot) { throw "Quarantine exclusions apply to live scans only" }
        Assert-DLPath $QuarantineRunPath
        $plan=Get-Content -LiteralPath (Join-Path $QuarantineRunPath "rollback.json") -Raw | ConvertFrom-Json
        if ($plan.Host -ne $env:COMPUTERNAME -or $plan.Quarantine -ne $QuarantineRunPath) { throw "Quarantine plan mismatch" }
        foreach ($entry in $plan.Files) {
            if ($entry.Destination.StartsWith($QuarantineRunPath.TrimEnd('\')+'\',[StringComparison]::OrdinalIgnoreCase) -and [IO.Path]::GetFileName($entry.Destination) -eq ($entry.SHA256+'.quarantine')) { $quarantined[$entry.Destination]=$entry.SHA256 }
        }
    }
    $byHash=@{}; $sizes=@{}; $names=@{}; $cache=@{}
    foreach ($ioc in $catalog | Where-Object SHA256) { $byHash[$ioc.SHA256]=$ioc; $sizes[[long]$ioc.ExpectedSize]=$true; $names[$ioc.Name]=$true }
    $rows=[Collections.Generic.List[object]]::new()
    $issues=[Collections.Generic.List[string]]::new()
    $denied=[Collections.Generic.List[string]]::new()
    function Add-Row($Level,$Kind,$Path,$Hash,$Detail,$PidValue=0) {
        $rows.Add([pscustomobject]@{ Level=$Level; Kind=$Kind; Path=[string]$Path; SHA256=[string]$Hash; Detail=(Protect-DLText ([string]$Detail)); PID=$PidValue })
    }
    function Read-Hash([string]$Path) {
        if ($Path -notmatch '^[A-Za-z]:\\[^:]*$' -or $Path -match '^\\') { return }
        if (!$cache.ContainsKey($Path)) {
            try {
                $item=Get-Item -LiteralPath $Path -Force
                if (!$item.PSIsContainer -and !$item.Attributes.HasFlag([IO.FileAttributes]::ReparsePoint) -and $sizes.ContainsKey($item.Length)) {
                    $cache[$Path]=Get-DLHash $Path
                } else { $cache[$Path]='' }
            } catch [System.Management.Automation.ItemNotFoundException] { $cache[$Path]='' }
              catch { $issues.Add("Hashing $Path : $_"); if ($names.ContainsKey([IO.Path]::GetFileName($Path))) { $denied.Add($Path) }; $cache[$Path]='' }
        }
        $cache[$Path]
    }
    function Is-Malware([string]$Hash) {
        $Hash -and $byHash.ContainsKey($Hash) -and $byHash[$Hash].SafeForAutomaticQuarantine
    }
    function Test-DLBundle([string]$File) {
        $folder=Split-Path -LiteralPath $File
        $proxy=Read-Hash (Join-Path $folder 'dwmapi.dll')
        $engine=Read-Hash (Join-Path $folder 'PdfEngine.dll')
        $proxy -and $engine -and $byHash.ContainsKey($proxy) -and $byHash.ContainsKey($engine) -and
            $byHash[$proxy].Name -eq 'dwmapi.dll' -and $byHash[$engine].Name -eq 'PdfEngine.dll'
    }
    $roots=@(Get-DLRoots -Full:$Full -All:$ScanAllFixedDrives -OfflineRoot $OfflineRoot -AdditionalRoots $AdditionalRoots)
    if ($OfflineRoot) {
        $source=[IO.Path]::GetFullPath($roots[0]).TrimEnd('\')
        $destination=[IO.Path]::GetFullPath($OutputPath).TrimEnd('\')
        if ($destination -eq $source -or $destination.StartsWith($source+'\',[StringComparison]::OrdinalIgnoreCase)) { throw 'Write scan results to a different volume or directory outside OfflineRoot' }
    }
    $depth=4
    if ($Full -or $OfflineRoot -or $ScanAllFixedDrives) { $depth=[int]::MaxValue }
    $seen=[Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    Write-Host ('[{0:HH:mm:ss}] Detect: filesystem scan across {1} root(s)' -f (Get-Date),$roots.Count)
    Get-DLTree $roots $depth $issues | ForEach-Object {
        $f=$_
        if ($seen.Add($f.FullName)) {
            $h=''
            if ($sizes.ContainsKey($f.Length)) { $h=Read-Hash $f.FullName }
            if ($h -and $quarantined.ContainsKey($f.FullName) -and $quarantined[$f.FullName] -eq $h) {
                Add-Row 'Contextual' 'QuarantinedFile' $f.FullName $h 'Exact entry from explicitly selected quarantine plan.'
            } elseif (Is-Malware $h) {
                $detail=$byHash[$h].Name+'; size='+$f.Length
                if ($f.Extension -in '.dll','.exe') {
                    $detail+='; product='+$f.VersionInfo.ProductName+'; company='+$f.VersionInfo.CompanyName+'; version='+$f.VersionInfo.FileVersion
                    try {
                        $cert=[Security.Cryptography.X509Certificates.X509Certificate]::CreateFromSignedFile($f.FullName)
                        try { $detail+='; embedded signer='+$cert.Subject } finally { $cert.Dispose() }
                    } catch { $detail+='; no readable embedded signer (no trust query)' }
                }
                try {
                    $streams=@(Get-Item -LiteralPath $f.FullName -Stream '*' | Select-Object -ExpandProperty Stream)
                    $detail += '; ADS='+($streams -join ',')
                } catch { $issues.Add("ADS $($f.FullName): $_") }
                $level='Sample'
                if (!$OfflineRoot -and (Test-DLProtected $f.FullName) -and $f.FullName.StartsWith($env:SystemRoot+'\',[StringComparison]::OrdinalIgnoreCase)) { $level='Critical' }
                Add-Row $level 'ExactFile' $f.FullName $h $detail
            } elseif ($h -and $byHash.ContainsKey($h)) {
                $kind='SignedCompanion'
                $related=Test-DLBundle $f.FullName
                if ($byHash[$h].Classification -eq 'Legitimate-but-abused') {
                    $kind='LegitimateHost'
                    if ($related) { $kind='BundleHost' }
                } elseif ($related -and $f.Name -eq $byHash[$h].Name) {
                    foreach ($n in 'DLeonaBoutique2026.exe','PdfWorker.exe') {
                        $hostHash=Read-Hash (Join-Path $f.DirectoryName $n)
                        if ($hostHash -and $byHash.ContainsKey($hostHash) -and $byHash[$hostHash].Classification -eq 'Legitimate-but-abused') { $kind='BundleCompanion'; break }
                    }
                }
                Add-Row 'Contextual' $kind $f.FullName $h ('Product='+$f.VersionInfo.ProductName+'; Version='+$f.VersionInfo.FileVersion)
            }
            if ($f.Name -ieq 'PdfWorker.exe' -and (!$h -or !$byHash.ContainsKey($h) -or !(Test-DLBundle $f.FullName))) {
                Add-Row 'Suspicious' 'WorkerName' $f.FullName $h 'Name alone. Hash or deployment provenance not established.'
            }
            if ($f.Name -match '^(Discord_Tokens|WindowsKeys|Processes|telegram\.config)\.txt$|_Data\.zip$') {
                Add-Row 'Contextual' 'StagingName' $f.FullName '' ('UTC mtime '+$f.LastWriteTimeUtc.ToString('o'))
            }
            if ($f.Name -ieq 'dwmapi.dll' -and !(Test-DLProtected $f.FullName) -and !(Is-Malware $h) -and
                (Test-Path -LiteralPath (Join-Path $f.DirectoryName 'PdfEngine.dll'))) {
                Add-Row 'Suspicious' 'PossibleVariantBundle' $f.FullName $h 'Local DWM and PdfEngine filenames; manual PE/signature review.'
            }
            if (($IncludeHistoricalArtifacts -or $Full) -and $f.Name -match '^(DLeonaBoutique2026|PdfWorker)\.exe-.*\.pf$') {
                Add-Row 'Suspicious' 'PrefetchName' $f.FullName '' 'Filename only; parse and corroborate independently.'
            }
        }
    }
    if (!$OfflineRoot) {
        Write-Host ('[{0:HH:mm:ss}] Detect: runtime and persistence' -f (Get-Date))
        try {
            foreach ($r in Get-DLRegistry) {
                $target=Get-DLTarget ([string]$r.Data)
                $h=if ($target) { Read-Hash $target }
                if ($r.Path.EndsWith('\'+$DLRun,[StringComparison]::OrdinalIgnoreCase) -and $r.Name -eq $DLValue -and $target -and
                    ((Is-Malware $h) -or ($h -and $byHash.ContainsKey($h) -and $byHash[$h].Classification -eq 'Legitimate-but-abused' -and (Test-DLBundle $target)))) {
                    Add-Row 'Active' 'ConfirmedRun' $target $h ($r.Path+'|'+$r.Name)
                } elseif ($target -and (Is-Malware $h)) { Add-Row 'Active' 'OtherPersistence' $target $h $r.Path }
                elseif ($r.Path.EndsWith('\'+$DLRoute,[StringComparison]::OrdinalIgnoreCase) -and $r.Name -eq 'FirstDone') {
                    Add-Row 'Contextual' 'RouteMarker' $r.Path '' ('FirstDone='+$r.Data)
                } elseif ($r.Name -eq $DLValue -or $r.Data -match 'PdfWorker\.exe|--ce-startup') {
                    Add-Row 'Suspicious' 'UnconfirmedRun' $r.Path $h ($r.Name+'='+$r.Data)
                }
            }
        } catch { $issues.Add("Registry: $_") }
        try {
            foreach ($p in Get-CimInstance Win32_Process) {
                $h=if ($p.ExecutablePath) { Read-Hash $p.ExecutablePath }
                if (Is-Malware $h) {
                    $owner=Invoke-CimMethod -InputObject $p -MethodName GetOwnerSid
                    $level='Active'
                    if ($owner.Sid -eq 'S-1-5-18' -or $owner.ReturnValue -ne 0) { $level='Critical' }
                    Add-Row $level 'ProcessHash' $p.ExecutablePath $h $p.Name $p.ProcessId
                }
                elseif ($p.Name -ieq 'PdfWorker.exe' -or $p.CommandLine -match '--ce-startup') {
                    Add-Row 'Suspicious' 'WorkerProcess' $p.ExecutablePath $h $p.CommandLine $p.ProcessId
                }
                try {
                    foreach ($m in (Get-Process -Id $p.ProcessId -ErrorAction Stop).Modules) {
                        if ($names.ContainsKey($m.ModuleName) -or $p.Name -match '^(chrome|msedge|browser|firefox)\.exe$') {
                            $mh=Read-Hash $m.FileName
                            if (Is-Malware $mh) {
                                $level='Active'
                                $owner=Invoke-CimMethod -InputObject $p -MethodName GetOwnerSid
                                if ($p.Name -ieq 'lsass.exe' -or $p.ProcessId -eq 4 -or $owner.Sid -eq 'S-1-5-18' -or $owner.ReturnValue -ne 0) { $level='Critical' }
                                Add-Row $level 'LoadedModuleHash' $m.FileName $mh ($p.Name+' | '+$p.ExecutablePath) $p.ProcessId
                            } elseif ($m.ModuleName -match '^(Pdf(Engine|Filter|Ext|Search|Preview)|dwmapi)\.dll$' -and !(Test-DLProtected $m.FileName)) {
                                Add-Row 'Suspicious' 'LocalModuleName' $m.FileName $mh $p.Name $p.ProcessId
                            }
                        }
                    }
                } catch {
                    $issues.Add("Modules PID $($p.ProcessId): $_")
                    if ($p.Name -match '^(PdfWorker|DLeonaBoutique2026)\.exe$') { $denied.Add($p.Name) }
                }
            }
        } catch { $issues.Add("Processes: $_") }
        try {
            $mx=$null
            if ([Threading.Mutex]::TryOpenExisting('Local\CookieExtract.DwmapiGate',[ref]$mx)) {
                try { Add-Row 'Suspicious' 'Mutex' 'Local\CookieExtract.DwmapiGate' '' 'Existing current-session object.' } finally { $mx.Dispose() }
            }
        } catch { $issues.Add("Mutex: $_") }
        foreach ($check in 'services','drivers','tasks','wmi','startup','defender') {
            try {
                switch ($check) {
                    services { $targets = @(Get-CimInstance Win32_Service | ForEach-Object PathName) }
                    drivers { $targets = @(Get-CimInstance Win32_SystemDriver | ForEach-Object PathName) }
                    tasks { $targets = @(Get-ScheduledTask | ForEach-Object Actions | ForEach-Object { '"'+$_.Execute+'" '+$_.Arguments }) }
                    wmi { $targets = @(Get-CimInstance -Namespace root/subscription -ClassName CommandLineEventConsumer | ForEach-Object CommandLineTemplate) }
                    startup { $targets = @(foreach ($folder in @([Environment]::GetFolderPath('Startup'),[Environment]::GetFolderPath('CommonStartup'))) { if ($folder) { Get-ChildItem -LiteralPath $folder -File | ForEach-Object { '"' + $_.FullName + '"' } } }) }
                    defender { $targets=@((Get-MpPreference).ExclusionPath) }
                }
                foreach ($cmd in $targets) {
                    if (!$cmd) { continue }
                    $t=Get-DLTarget $cmd
                    $th=if ($t) { Read-Hash $t }
                    if (Is-Malware $th) { Add-Row 'Critical' 'UnsupportedPersistence' $t $th $check }
                    elseif ($cmd -match 'PdfWorker\.exe|DLeonaBoutique2026|--ce-startup|CookieExtract') { Add-Row 'Suspicious' 'PersistenceReference' $check $th $cmd }
                }
            } catch { $issues.Add("Inventory $check : $_") }
        }
        if ($IncludeHistoricalArtifacts -or $Full) {
            try {
                foreach ($entry in Get-DLUserAssist) { Add-Row 'Suspicious' 'UserAssist' $entry.Name '' $entry.Key }
            } catch { $issues.Add("UserAssist: $_") }
            foreach ($log in 'Security','Microsoft-Windows-Sysmon/Operational','Microsoft-Windows-Windows Defender/Operational') {
                try {
                    $ids=switch ($log) { 'Security' {4688}; 'Microsoft-Windows-Sysmon/Operational' {1,7,11,12,13,22}; default {1116,1117,5007} }
                    foreach ($event in Get-WinEvent -FilterHashtable @{LogName=$log;Id=$ids;StartTime=(Get-Date).AddDays(-30)} -MaxEvents 5000 -ErrorAction Stop) {
                        $xml=[xml]$event.ToXml()
                        $d=@{}
                        foreach ($field in $xml.Event.EventData.Data) { if ($field -is [Xml.XmlElement] -and $field.HasAttribute('Name')) { $d[$field.GetAttribute('Name')]=$field.InnerText } }
                        $image=$d['Image']; if (!$image) { $image=$d['NewProcessName'] }
                        $loaded=$d['ImageLoaded']
                        $hash=''
                        if ($d['Hashes'] -match '(?:^|,)SHA256=([a-fA-F0-9]{64})(?:,|$)') { $hash=$Matches[1].ToLowerInvariant() }
                        if ($event.Id -in 1,7 -and (Is-Malware $hash)) {
                            $level='Confirmed'
                            if ($d['User'] -match '(?i)\\SYSTEM$' -or $image -match '(?i)\\lsass\.exe$') { $level='Critical' }
                            Add-Row $level 'HistoricalHash' ($image+' | '+$loaded) $hash ($log+' record '+$event.RecordId) }
                        elseif ($event.ToXml() -match 'PdfWorker\.exe|DLeonaBoutique2026|CookieExtract|--ce-startup') { Add-Row 'Suspicious' 'HistoricalReference' ($image+' | '+$loaded) '' ($log+' record '+$event.RecordId) }
                        elseif ($event.Id -eq 22 -and $d['QueryName'] -eq 'api.telegram.org' -and $image -match 'PdfWorker\.exe|DLeonaBoutique2026\.exe') { Add-Row 'Contextual' 'CorrelatedDNS' $image '' ('Sysmon record '+$event.RecordId) }
                    }
                } catch { $issues.Add("History $log : $_") }
            }
            foreach ($f in Get-DLTree @(Join-Path $env:SystemRoot 'Prefetch') 0 $issues | Where-Object Name -Match '^(DLeonaBoutique2026|PdfWorker)\.exe-.*\.pf$') {
                Add-Row 'Suspicious' 'PrefetchName' $f.FullName '' 'Prefetch basename only.'
            }
        }
    } else { $issues.Add('Limitation: offline disk scan does not assess runtime or interpret hives/event files.') }
    $issues.Add('Limitation: mutex visibility is per session. Named mapping prefixes and process environment blocks are not enumerated.')
    $affectedSids=@($rows | Where-Object Kind -eq 'ConfirmedRun' | ForEach-Object {
        if ($_.Detail -match 'HKEY_USERS\\(S-1-5-21-[0-9-]+)\\') { $Matches[1] }
    } | Sort-Object -Unique)
    if ($affectedSids.Count -gt 1) { Add-Row 'Critical' 'MultipleUserPerspectives' ($affectedSids -join ',') '' 'Confirmed Run values for more than one user SID.' }
    foreach ($p in $denied | Select-Object -Unique) { Add-Row 'Critical' 'InaccessibleIncidentArtifact' $p '' 'Named incident artifact could not be examined.' }
    $summary=Get-DLSummary $rows -Reimage:$ReimageCriteriaObserved
    Write-Host ('[{0:HH:mm:ss}] Detect: write reports' -f (Get-Date))
    $dir=New-DLDir $OutputPath 'detect'
    $boot=if (!$OfflineRoot) { try { (Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToUniversalTime().ToString('o') } catch { $issues.Add("Boot time: $_"); $null } }
    $result=[pscustomobject]@{Host=$env:COMPUTERNAME;TimeUtc=[DateTime]::UtcNow.ToString('o');BootUtc=$boot;OfflineRoot=$OfflineRoot;Roots=$roots;Code=$summary.Code;Verdict=$summary.Verdict;ScoreMethod=$summary.ScoreMethod;Findings=@($rows.ToArray());CoverageIssues=@($issues.ToArray());Complete=(@($issues | Where-Object { $_ -notmatch '^Limitation:' }).Count -eq 0);Directory=$dir}
    Save-DLJson $result (Join-Path $dir 'detection.json')
    if ($rows.Count) { $rows | Export-Csv -LiteralPath (Join-Path $dir 'detection.csv') -NoTypeInformation -Encoding UTF8 }
    else { 'Level,Kind,Path,SHA256,Detail,PID' | Set-Content -LiteralPath (Join-Path $dir 'detection.csv') }
    @($result.Verdict,$summary.ScoreMethod,('Coverage issues: '+$issues.Count),'Clean is an exit-code label for no evidence in the available coverage.') | Set-Content -LiteralPath (Join-Path $dir 'detection.txt') -Encoding UTF8
    Write-DLManifest $dir
    if ($PassThru) { $result; return }
    Write-Host "$($result.Verdict) | $dir"
    exit $result.Code
} catch {
    if ($PassThru) { throw }
    [Console]::Error.WriteLine($_.ToString())
    if ($_.InvocationInfo) { [Console]::Error.WriteLine($_.InvocationInfo.PositionMessage) }
    exit 90
}
