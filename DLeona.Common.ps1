Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$DLRun = 'Software\Microsoft\Windows\CurrentVersion\Run'
$DLValue = 'SumatraPDF Components'
$DLRoute = 'Software\CookieExtract\Route'

function Get-DLHash([string]$Path) {
    (Get-FileHash -LiteralPath $Path -Algorithm SHA256 -ErrorAction Stop).Hash.ToLowerInvariant()
}
function Get-DLIoc([string]$Path) {
    if ((Get-DLHash $Path) -ne '087f924892c9d7cbed2a858f18e580e67b734dfb30f6d1b36bc1b1e61e46a5c5') {
        throw 'IOC catalog hash mismatch. Use the verified catalog shipped with this kit.'
    }
    $catalog = Get-Content -LiteralPath $Path -Raw | ConvertFrom-Json
    if ($catalog.SchemaVersion -ne 1 -or !$catalog.Items.Count) { throw 'Invalid IOC catalog' }
    $catalog.Items
}
function Save-DLJson($Value,[string]$Path) {
    ConvertTo-Json -InputObject $Value -Depth 14 | Set-Content -LiteralPath $Path -Encoding UTF8
}
function New-DLDir([string]$Base,[string]$Prefix) {
    $name = '{0}-{1}-{2}' -f $Prefix,([DateTime]::UtcNow.ToString('yyyyMMdd-HHmmss')),([guid]::NewGuid().ToString('N'))
    (New-Item -ItemType Directory -Path (Join-Path $Base $name) -Force).FullName
}
function Write-DLManifest([string]$Dir) {
    $lines = foreach ($f in Get-ChildItem -LiteralPath $Dir -File | Where-Object Name -ne 'manifest.sha256' | Sort-Object Name) {
        '{0}  {1}' -f (Get-DLHash $f.FullName),$f.Name
    }
    $lines | Set-Content -LiteralPath (Join-Path $Dir 'manifest.sha256') -Encoding UTF8
}
function Assert-DLManifest([string]$Dir,[string]$Required) {
    $seen = @{}
    foreach ($line in Get-Content -LiteralPath (Join-Path $Dir 'manifest.sha256')) {
        if ($line -notmatch '^([0-9a-f]{64})  ([a-zA-Z0-9_.-]+)$') { throw 'Malformed manifest' }
        $hash,$name = $Matches[1],$Matches[2]
        if ($name -in '.', '..' -or $seen.ContainsKey($name)) { throw 'Unsafe manifest entry' }
        if ((Get-DLHash (Join-Path $Dir $name)) -ne $hash) { throw "Manifest mismatch: $name" }
        $seen[$name] = $true
    }
    if (!$seen.ContainsKey($Required)) { throw "Manifest missing $Required" }
}
function Get-DLTarget([string]$Command) {
    if ($Command -match '^\s*"([A-Za-z]:\\[^"]+\.(?:exe|dll))"(?:\s|$)' -or
        $Command -match '^\s*([A-Za-z]:\\[^\s"]+\.(?:exe|dll))(?:\s|$)') { return $Matches[1] }
    if ($Command -match '^\s*("[^"]+"|%[^%]+%\\\S+)') {
        $expanded = [Environment]::ExpandEnvironmentVariables($Command)
        if ($expanded -ne $Command) { return Get-DLTarget $expanded }
    }
}
function Test-DLProtected([string]$Path) {
    $full = [IO.Path]::GetFullPath($Path)
    foreach ($root in @($env:SystemRoot,$env:ProgramFiles,${env:ProgramFiles(x86)},$env:ProgramW6432)) {
        if ($root -and ($full -eq $root -or $full.StartsWith($root.TrimEnd('\')+'\',[StringComparison]::OrdinalIgnoreCase))) { return $true }
    }
    $full -match '(?i)\\(?:System32|SysWOW64|WinSxS)\\'
}
function Assert-DLPath([string]$Path,[switch]$AllowMissingLeaf) {
    if ($Path -notmatch '^[A-Za-z]:\\[^:]*$' -or $Path -match '(?:^|\\)\.\.?($|\\)' -or
        $Path -match '[\x00-\x1f*?"<>|]' -or $Path -match '[ .](?:\\|$)' -or $Path.Contains('/')) { throw "Unsafe path: $Path" }
    $p = [IO.Path]::GetFullPath($Path)
    if ([IO.DriveInfo]::new([IO.Path]::GetPathRoot($p)).DriveType -ne 'Fixed') { throw "Not a fixed local drive: $p" }
    if ($AllowMissingLeaf -and !(Test-Path -LiteralPath $p)) { $p = Split-Path -LiteralPath $p }
    while ($p) {
        $item = Get-Item -LiteralPath $p -Force
        if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw "Reparse path: $p" }
        $p = if ($item.PSIsContainer) { $item.Parent } else { $item.Directory }
        if ($p) { $p = $p.FullName }
    }
}
function Get-DLTree([string[]]$Roots,[int]$Depth,$Issues) {
    $queue = [Collections.Generic.Stack[object]]::new()
    $visited = @{}
    foreach ($root in $Roots | Select-Object -Unique) {
        if ($root) { $queue.Push(@($root,0)) }
    }
    while ($queue.Count) {
        $node = $queue.Pop()
        try {
            $dir = Get-Item -LiteralPath $node[0] -Force
            if (!$dir.PSIsContainer) { throw 'Expected a scan directory' }
            if ($dir.Attributes -band [IO.FileAttributes]::ReparsePoint) {
                if ($node[1] -eq 0) { $Issues.Add("Skipped reparse root: $($dir.FullName)") }
                continue
            }
            $remaining = if ($Depth -eq [int]::MaxValue) { $Depth } else { $Depth - $node[1] }
            if ($visited.ContainsKey($dir.FullName) -and $visited[$dir.FullName] -ge $remaining) { continue }
            $visited[$dir.FullName] = $remaining
            foreach ($item in Get-ChildItem -LiteralPath $dir.FullName -Force) {
                if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { continue }
                if (!$item.PSIsContainer) { $item }
                elseif ($node[1] -lt $Depth) { $queue.Push(@($item.FullName,($node[1]+1))) }
            }
        } catch { $Issues.Add("Enumerating $($node[0]): $_") }
    }
}
function Get-DLRoots([switch]$Full,[switch]$All,[string]$OfflineRoot,[string[]]$AdditionalRoots) {
    if ($OfflineRoot) {
        $drive = Get-Item -LiteralPath $OfflineRoot -Force
        if (!$drive.PSIsContainer -or $drive.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Invalid offline directory' }
        return $drive.FullName
    }
    if ($All) {
        $fixed = @([IO.DriveInfo]::GetDrives() | Where-Object DriveType -eq Fixed | ForEach-Object Name)
        if (!$fixed.Count) { throw 'No fixed drives found' }
        return (($fixed + @($AdditionalRoots)) | Where-Object { $_ } | Select-Object -Unique)
    }
    $roots = @($env:TEMP,$env:LOCALAPPDATA,$env:APPDATA,$env:ProgramData,(Get-Location).Path) + $AdditionalRoots
    if ($Full) { $roots += Join-Path $env:SystemDrive 'Users' }
    elseif ($env:USERPROFILE) { $roots += 'Downloads','Desktop','Documents' | ForEach-Object { Join-Path $env:USERPROFILE $_ } }
    $roots | Where-Object { $_ } | Select-Object -Unique
}
function Get-DLRegistry($Issues) {
    $hives = @('Registry::HKEY_LOCAL_MACHINE')
    $hives += Get-ChildItem Registry::HKEY_USERS | Where-Object PSChildName -Match '^S-1-5-21-[0-9-]+$' | ForEach-Object { 'Registry::'+$_.Name }
    foreach ($hive in $hives) {
        foreach ($part in @($DLRun,($DLRun+'Once'),$DLRoute,('Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run'),('Software\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce'))) {
            $path = "$hive\$part"
            try {
                if (!(Test-Path -LiteralPath $path)) { continue }
                $key = Get-Item -LiteralPath $path
                foreach ($name in $key.GetValueNames()) {
                    [pscustomobject]@{Path=$path; Key=$key.Name; Name=$name; Data=$key.GetValue($name,$null,[Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames); Kind=[string]$key.GetValueKind($name)}
                }
            } catch {
                if ($null -eq $Issues) { throw }
                $Issues.Add("Registry $path : $_")
            }
        }
    }
}
function Get-DLSummary($Rows,[switch]$Reimage) {
    $scores=@{Contextual=0;Sample=10;Suspicious=20;Confirmed=30;Active=40;Critical=50}
    $rank=0
    foreach ($row in $Rows) { $rank=[Math]::Max($rank,$scores[$row.Level]) }
    if ($Reimage) { $rank=50 }
    $label=@{0='Clean';10='Sample present, no execution evidence';20='Execution suspected';30='Infection confirmed';40='Active infection';50='Reimage required'}
    [pscustomobject]@{Code=$rank;Verdict=$label[$rank];ScoreMethod='Maximum evidence tier: context 0, exact sample on disk 10, heuristic or historical 20, confirmed historical 30, active or matched Run 40, critical 50'}
}
# ASCII markers from the PdfSearch and PdfFilter rules in DLeona.yar.
function Get-DLVariantRole([string]$Path) {
    $limit = 2MB
    $stream = [IO.File]::Open($Path,'Open','Read','ReadWrite')
    try {
        if ($stream.Length -lt 2 -or $stream.Length -gt $limit -or
            $stream.ReadByte() -ne 77 -or $stream.ReadByte() -ne 90) { return }
        $reader = [IO.BinaryReader]::new($stream)
        try { $bytes = $reader.ReadBytes([int]$stream.Length - 2) } finally { $reader.Dispose() }
    } finally { $stream.Dispose() }
    $body = [Text.Encoding]::ASCII.GetString($bytes)
    if ($body.Contains('PdfSearch_CommitPackUpload') -and $body.Contains('SendMultipartFile') -and
        $body.Contains('PostWithRetry') -and $body.Contains('upload_document') -and $body.Contains('WinHttpWriteData')) { return 'PdfSearch' }
    if ($body.Contains('PdfFilter_Apply') -and $body.Contains('PdfPreview_RunScreenshot') -and
        $body.Contains('PdfSearch_CommitPackUpload') -and $body.Contains('RunSidePasses@filter_side@pdfx@@') -and
        $body.Contains('RunAuthPass@dc@pdfx@@')) { return 'PdfFilter' }
}
function Get-DLUnresolved($Findings) {
    $Findings | Where-Object Kind -in 'PossibleVariantBundle','VariantMarkers','DeploymentDllName','WorkerName','WorkerProcess','LocalModuleName','PersistenceReference','UnconfirmedRun','Mutex'
}
function Protect-DLText([string]$Text) {
    $Text -replace '\b\d{6,}:[A-Za-z0-9_-]{16,}\b','[redacted bot credential]' -replace '(?i)(\b(?:password|passwd|token|secret|api[_-]?key)\s*(?:=|:)\s*)(?:"[^"]*"|[^\s&;]+)','$1[redacted]'
}
function Get-DLStreams([string]$Path) {
    foreach ($s in Get-Item -LiteralPath $Path -Stream '*') {
        $streamPath=$Path
        if ($s.Stream -ne ':$DATA') { $streamPath += ':'+$s.Stream }
        $stream=[IO.File]::Open($streamPath,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::ReadWrite)
        $sha=[Security.Cryptography.SHA256]::Create()
        try {
            [pscustomobject]@{Stream=$s.Stream;Length=$s.Length;SHA256=([BitConverter]::ToString($sha.ComputeHash($stream)).Replace('-','').ToLowerInvariant())}
        } finally { $stream.Dispose(); $sha.Dispose() }
    }
}
function Get-DLUserAssist {
    foreach ($key in Get-ChildItem -LiteralPath 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist') {
        $count=Join-Path $key.PSPath 'Count'
        if (!(Test-Path -LiteralPath $count)) { continue }
        foreach ($name in (Get-Item -LiteralPath $count).GetValueNames()) {
            $decoded= -join $(foreach ($c in $name.ToCharArray()) {
                $n=[int]$c
                if ($n -ge 65 -and $n -le 90) { [char](65+($n-65+13)%26) }
                elseif ($n -ge 97 -and $n -le 122) { [char](97+($n-97+13)%26) }
                else { $c }
            })
            if ($decoded -match 'DLeonaBoutique2026|PdfWorker|CookieExtract') { [pscustomobject]@{Name=$decoded;Key=$count} }
        }
    }
}
