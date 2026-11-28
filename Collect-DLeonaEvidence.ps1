[CmdletBinding()]
param([string]$OutputPath=(Get-Location).Path,[switch]$IncludeEventLogs,[switch]$IncludePrefetch,
    [switch]$VerboseLogging,[string[]]$AdditionalRoots=@(),[switch]$PassThru)
. (Join-Path $PSScriptRoot 'DLeona.Common.ps1')
$dir=New-DLDir $OutputPath 'evidence'
$issues=[Collections.Generic.List[string]]::new()
$data=[ordered]@{}
function Capture([string]$Name,[scriptblock]$Reader) {
    Write-Host ('[{0:HH:mm:ss}] Collect: {1}' -f (Get-Date),$Name)
    if ($VerboseLogging) { Write-Verbose "Evidence directory: $dir" -Verbose }
    try { $data[$Name]=@(& $Reader) }
    catch { $issues.Add("$Name : $_") }
}
Capture Host {
    $os=Get-CimInstance Win32_OperatingSystem
    [pscustomobject]@{Computer=$env:COMPUTERNAME;User=[Security.Principal.WindowsIdentity]::GetCurrent().Name;Build=$os.BuildNumber;BootUtc=$os.LastBootUpTime.ToUniversalTime().ToString('o');TimeZone=(Get-TimeZone).Id;PowerShell=$PSVersionTable.PSVersion.ToString();CollectedUtc=[DateTime]::UtcNow.ToString('o')}
}
Capture Processes {
    foreach ($p in Get-CimInstance Win32_Process) {
        [pscustomobject]@{Name=$p.Name;Path=$p.ExecutablePath;PID=$p.ProcessId;ParentPID=$p.ParentProcessId;CommandLine=(Protect-DLText $p.CommandLine)}
    }
}
Capture Modules {
    foreach ($p in Get-Process) {
        try {
            foreach ($m in $p.Modules) { [pscustomobject]@{PID=$p.Id;Process=$p.ProcessName;Module=$m.ModuleName;Path=$m.FileName} }
        } catch { $issues.Add("Modules PID $($p.Id): $_") }
    }
}
Capture Services { Get-CimInstance Win32_Service | Select-Object Name,State,StartMode,StartName,@{n='Path';e={Protect-DLText $_.PathName}} }
Capture Drivers { Get-CimInstance Win32_SystemDriver | Select-Object Name,State,StartMode,PathName }
Capture Tasks {
    foreach ($t in Get-ScheduledTask) {
        foreach ($a in $t.Actions) { [pscustomobject]@{Task=$t.TaskPath+$t.TaskName;State=[string]$t.State;Execute=$a.Execute;Arguments=(Protect-DLText $a.Arguments)} }
    }
}
Capture Registry {
    Get-DLRegistry | Select-Object Path,Name,Kind,@{n='Data';e={Protect-DLText ([string]$_.Data)}}
}
Capture RegistryExactExport {
    Get-DLRegistry | Where-Object {
        ($_.Name -eq $DLValue -and $_.Path.EndsWith('\'+$DLRun,[StringComparison]::OrdinalIgnoreCase)) -or
        ($_.Name -eq 'FirstDone' -and $_.Path.EndsWith('\'+$DLRoute,[StringComparison]::OrdinalIgnoreCase))
    } | Select-Object Path,Name,Kind,@{n='Data';e={Protect-DLText ([string]$_.Data)}}
}
Capture WMI {
    foreach ($class in '__EventFilter','__FilterToConsumerBinding','CommandLineEventConsumer','ActiveScriptEventConsumer') {
        Get-CimInstance -Namespace root/subscription -ClassName $class | Select-Object @{n='Class';e={$class}},Name,Filter,Consumer,ExecutablePath
    }
}
Capture DefenderStatus { Get-MpComputerStatus | Select-Object AntivirusEnabled,RealTimeProtectionEnabled,IsTamperProtected,AntivirusSignatureVersion,AntivirusSignatureLastUpdated,FullScanEndTime,QuickScanEndTime }
Capture DefenderHistory { Get-MpThreatDetection | Select-Object ThreatID,InitialDetectionTime,LastThreatStatusChangeTime,ActionSuccess,Resources }
Capture DefenderPolicy {
    Get-MpPreference | Select-Object ExclusionPath,ExclusionProcess,ExclusionExtension,DisableRealtimeMonitoring,DisableBehaviorMonitoring
    Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender' | Select-Object DisableAntiSpyware,DisableAntiVirus
}
Capture TCP { Get-NetTCPConnection | Select-Object LocalAddress,LocalPort,RemoteAddress,RemotePort,State,OwningProcess }
Capture DNSCache { Get-DnsClientCache | Select-Object Entry,RecordName,Data,Status,TimeToLive }
Capture DNSSettings { Get-DnsClientServerAddress | Select-Object InterfaceAlias,AddressFamily,ServerAddresses }
Capture Proxy {
    $key=Get-ItemProperty -LiteralPath 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'
    $key | Select-Object ProxyEnable,@{n='ProxyServer';e={Protect-DLText $_.ProxyServer}},@{n='AutoConfigURLConfigured';e={[bool]$_.AutoConfigURL}}
    netsh.exe winhttp show proxy | ForEach-Object { Protect-DLText $_ }
    if ($LASTEXITCODE) { throw 'WinHTTP query failed' }
}
Capture HostsFile { Get-Content -LiteralPath (Join-Path $env:SystemRoot 'System32\drivers\etc\hosts') }
Capture Browsers {
    foreach ($base in 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall','HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall','HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall') {
        if (Test-Path -LiteralPath $base) {
            Get-ChildItem -LiteralPath $base | Get-ItemProperty | Where-Object { $_.PSObject.Properties['DisplayName'] -and $_.DisplayName -match 'Chrome|Firefox|C.c C.c|Microsoft Edge|Brave|Opera|Vivaldi' } | Select-Object DisplayName,DisplayVersion,InstallLocation
        }
    }
}
Capture BrowserProcesses { $data['Processes'] | Where-Object Name -Match '^(chrome|msedge|browser|firefox|brave|opera|vivaldi)\.exe$' }
Capture FileTimeline {
    $roots=@(Get-DLRoots -AdditionalRoots $AdditionalRoots)
    $roots+=@([Environment]::GetFolderPath('Startup'),[Environment]::GetFolderPath('CommonStartup'))
    Get-DLTree $roots 3 $issues | Select-Object FullName,Length,CreationTimeUtc,LastWriteTimeUtc,Attributes
}
Capture HistoricalMetadata {
    $paths=@((Join-Path $env:SystemRoot 'AppCompat\Programs\Amcache.hve'))
    if ($IncludePrefetch) {
        $paths+=@(Get-ChildItem -LiteralPath (Join-Path $env:SystemRoot 'Prefetch') -File | Where-Object Name -match '^(DLeonaBoutique2026|PdfWorker)\.EXE-.*\.pf$' | ForEach-Object FullName)
    }
    foreach ($p in $paths) {
        if (Test-Path -LiteralPath $p) { Get-Item -LiteralPath $p -Force | Select-Object FullName,Length,LastWriteTimeUtc }
    }
}
Capture UserAssist { Get-DLUserAssist }
if ($IncludeEventLogs) {
    foreach ($log in 'Security','Microsoft-Windows-Sysmon/Operational','Microsoft-Windows-Windows Defender/Operational','Microsoft-Windows-PowerShell/Operational') {
        Capture $log {
            $ids=switch ($log) { 'Security' {4688}; 'Microsoft-Windows-Sysmon/Operational' {1,7,11,12,13,22}; 'Microsoft-Windows-PowerShell/Operational' {4103,4104}; default {1000,1001,1116,1117,5007} }
            Get-WinEvent -FilterHashtable @{LogName=$log;Id=$ids;StartTime=(Get-Date).AddDays(-30)} -MaxEvents 5000 | ForEach-Object {
                $xml=$_.ToXml()
                if ($log -match 'Defender' -or $xml -match 'DLeonaBoutique2026|PdfWorker|CookieExtract|--ce-startup') {
                    [pscustomobject]@{Log=$log;Record=$_.RecordId;Id=$_.Id;TimeUtc=$_.TimeCreated.ToUniversalTime();Provider=$_.ProviderName}
                }
            }
        }
    }
}
try {
    Write-Host ('[{0:HH:mm:ss}] Collect: quick IOC scan' -f (Get-Date))
    $scan=& (Join-Path $PSScriptRoot 'Detect-DLeona.ps1') -Quick -OutputPath $OutputPath -AdditionalRoots $AdditionalRoots -IncludeHistoricalArtifacts:$IncludeEventLogs -PassThru
    $data.IocMatches=$scan.Findings
    $data.DetectorCoverage=$scan.CoverageIssues
} catch { $issues.Add("Detection: $_") }
Write-Host ('[{0:HH:mm:ss}] Collect: write evidence files' -f (Get-Date))
$data.CoverageIssues=@($issues.ToArray())
Save-DLJson $data (Join-Path $dir 'evidence.json')
if ($data.Contains('FileTimeline') -and $data.FileTimeline.Count) {
    $data.FileTimeline | Export-Csv -LiteralPath (Join-Path $dir 'timeline.csv') -Encoding UTF8 -NoTypeInformation
} else { 'FullName,Length,CreationTimeUtc,LastWriteTimeUtc,Attributes' | Set-Content -LiteralPath (Join-Path $dir 'timeline.csv') }
if ($data.Contains('IocMatches') -and @($data.IocMatches).Count) {
    $data.IocMatches | Export-Csv -LiteralPath (Join-Path $dir 'ioc-matches.csv') -NoTypeInformation -Encoding UTF8
} else { 'Level,Kind,Path,SHA256,Detail,PID' | Set-Content -LiteralPath (Join-Path $dir 'ioc-matches.csv') }
@("Host: $env:COMPUTERNAME","Issues: $($issues.Count)",'Read-only inventory. No browser databases, memory dumps or sample bytes collected.') + @($issues.ToArray()) | Set-Content -LiteralPath (Join-Path $dir 'summary.txt') -Encoding UTF8
Write-DLManifest $dir
Compress-Archive -LiteralPath @(Get-ChildItem -LiteralPath $dir -File | ForEach-Object FullName) -DestinationPath ($dir+'.zip')
if ($PassThru) { $dir } else { Write-Host "Evidence: $dir" }
