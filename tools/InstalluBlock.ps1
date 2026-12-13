<#
.SYNOPSIS
  Downloads and installs/updates the latest uBlock Origin release and applies
  RU AdList recommended settings without modifying browser policies.

.DESCRIPTION
  - Resolves $ReleaseTag from the newest GitHub release (releases?per_page=1).
  - Scans running & installed browsers and existing uBlock Origin versions first.
  - Updates only if uBO is missing or older than $ReleaseTag (override with -Force).
  - Fetches settings strictly from the RU AdList wiki (RU-Adlist-links).
  - Installs without confirmation and never touches Policies registry keys or policies.json.

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\InstalluBlock.ps1
  powershell -ExecutionPolicy Bypass -File .\InstalluBlock.ps1 -ScanOnly
  powershell -ExecutionPolicy Bypass -File .\InstalluBlock.ps1 -RestoreOnly
#>
[CmdletBinding()]
param(
    [switch]$ScanOnly,
    [switch]$AllBrowsers,
    [switch]$Force,
    [switch]$DryRun,
    [switch]$NoInstall,
    [switch]$RestoreOnly,
    [switch]$SkipRestore,
    [switch]$AllowRestart,
    [switch]$UseUnpacked,
    [string[]]$BrowserPath = @(),
    [string]$WikiUrl = 'https://github.com/easylist/ruadlist/wiki/RU-Adlist-links',
    [string]$Token = $env:GITHUB_TOKEN
)

if ($Host.Version.Major -eq 5) {
    # Progress bar can significantly impact cmdlet performance
    # https://github.com/PowerShell/PowerShell/issues/2138
    $Script:ProgressPreference = "SilentlyContinue"
}
$ErrorActionPreference = 'Stop'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

""
"**************************************************************"
"   InstalluBlock: Install or update uBlock Origin             "
"**************************************************************"
""

# --- Configuration ------------------------------------------------------------
$FirefoxAddonId    = 'uBlock0@raymondhill.net'
$FirefoxMode       = 'signed-fallback'   # signed-fallback | unsigned
$EnableCloudStorage = $true
$UseUnpackedPref   = $false
$InstallExt        = $true
$SkipRestorePref   = $false
$AllowRestartPref  = $false
$ForcePref         = $false
$AllBrowsersPref   = $false
$AllowedBrowsers   = @('firefox', 'firefoxdev', 'librewolf', 'waterfox', 'floorp', 'cent', 'chromium', 'thorium', 'edge', 'brave', 'vivaldi', 'opera', 'yandex', 'chrome')
$UserAgent         = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36'

if ($NoInstall) { $InstallExt = $false }
if ($UseUnpackedPref -and -not $PSBoundParameters.ContainsKey('UseUnpacked')) { $UseUnpacked = $true }
if ($SkipRestorePref -and -not $PSBoundParameters.ContainsKey('SkipRestore')) { $SkipRestore = $true }
if ($AllowRestartPref -and -not $PSBoundParameters.ContainsKey('AllowRestart')) { $AllowRestart = $true }
if ($ForcePref -and -not $PSBoundParameters.ContainsKey('Force')) { $Force = $true }
if ($AllBrowsersPref -and -not $PSBoundParameters.ContainsKey('AllBrowsers')) { $AllBrowsers = $true }

$StageDir  = Join-Path $env:LOCALAPPDATA 'InstalluBlock'
$Utf8NoBom = New-Object System.Text.UTF8Encoding($false)
$Stamp     = Get-Date -Format 'yyyyMMdd-HHmmss'

function Write-Info([string]$m) { Write-Verbose $m }
function Write-Ok([string]$m)   { Write-Host $m -ForegroundColor Green }
function Write-Warn([string]$m) { Write-Warning $m }

function ConvertTo-UboComparableVersion([string]$TagOrVer) {
    if ([string]::IsNullOrWhiteSpace($TagOrVer)) { return $null }
    $s = $TagOrVer.Trim().TrimStart('v')
    if ($s -match '^(\d+\.\d+\.\d+)b(\d+)$') { $s = "$($Matches[1]).$($Matches[2])" }
    elseif ($s -match '^(\d+\.\d+\.\d+)rc(\d+)$') { $s = "$($Matches[1]).$(100 + [int]$Matches[2])" }
    elseif ($s -match '^\d+\.\d+\.\d+$') { $s = "$s.0" }
    try { return [version]$s } catch { return $null }
}

function Get-RemoteText([string]$Url) {
    $r = Invoke-WebRequest -Uri $Url -UseBasicParsing -TimeoutSec 30 -Headers @{ 'User-Agent' = $UserAgent; 'Accept-Language' = 'ru,en;q=0.8' }
    return [string]$r.Content
}

function Save-PackageFile([string]$Url, [string]$OutFile, [string]$Label) {
    if ($DryRun) { Write-Info "[DryRun] Would download $Label from $Url -> $OutFile"; return $true }
    $tmp = "$OutFile.part"
    try {
        Invoke-WebRequest -Uri $Url -OutFile $tmp -UseBasicParsing -Headers @{ 'User-Agent' = $UserAgent }
    } catch {
        if (Test-Path $tmp) { Remove-Item $tmp -Force }
        Write-Warn "Download failed for $Label ($($_.Exception.Message))"
        return $false
    }
    $size = (Get-Item $tmp).Length
    if ($size -lt 102400) {
        Remove-Item $tmp -Force
        Write-Warn "$Label response too small ($size bytes); skipping."
        return $false
    }
    Move-Item -Path $tmp -Destination $OutFile -Force
    Write-Verbose "Downloaded $Label ($([math]::Round($size / 1MB, 2)) MB)"
    return $true
}

# --- Browser discovery helpers ------------------------------------------------
$BrowserDefs = @(
    @{ Id='firefox';    Name='Mozilla Firefox';      Engine='Gecko';    RegName='^Mozilla Firefox( ESR)?$';            Exes=@("$env:ProgramFiles\Mozilla Firefox\firefox.exe", "${env:ProgramFiles(x86)}\Mozilla Firefox\firefox.exe") },
    @{ Id='firefoxdev'; Name='Firefox Dev/Nightly';  Engine='Gecko';    RegName='Firefox (Developer Edition|Nightly)';   Exes=@("$env:ProgramFiles\Firefox Developer Edition\firefox.exe", "$env:ProgramFiles\Firefox Nightly\firefox.exe") },
    @{ Id='librewolf';  Name='LibreWolf';            Engine='Gecko';    RegName='LibreWolf';                             Exes=@("$env:ProgramFiles\LibreWolf\librewolf.exe") },
    @{ Id='waterfox';   Name='Waterfox';             Engine='Gecko';    RegName='Waterfox';                              Exes=@("$env:ProgramFiles\Waterfox\waterfox.exe") },
    @{ Id='floorp';     Name='Floorp / Zen';         Engine='Gecko';    RegName='(Floorp|Zen Browser)';                  Exes=@("$env:ProgramFiles\Ablaze Floorp\floorp.exe", "$env:ProgramFiles\Zen Browser\zen.exe", "$env:LOCALAPPDATA\Zen Browser\zen.exe") },
    @{ Id='cent';       Name='Cent Browser';         Engine='Chromium'; RegName='Cent\s*Browser';                       Exes=@("$env:LOCALAPPDATA\CentBrowser\Application\chrome.exe", "$env:ProgramFiles\CentBrowser\Application\chrome.exe", "${env:ProgramFiles(x86)}\CentBrowser\Application\chrome.exe") },
    @{ Id='chromium';   Name='Chromium / Ungoogled'; Engine='Chromium'; RegName='(Chromium|Ungoogled)';                  Exes=@("$env:ProgramFiles\Chromium\Application\chrome.exe", "$env:LOCALAPPDATA\Chromium\Application\chrome.exe") },
    @{ Id='thorium';    Name='Thorium / Supermium';  Engine='Chromium'; RegName='(Thorium|Supermium)';                   Exes=@("$env:LOCALAPPDATA\Thorium\Application\thorium.exe", "$env:ProgramFiles\Thorium\Application\thorium.exe", "$env:ProgramFiles\Supermium\chrome.exe", "$env:LOCALAPPDATA\Supermium\Application\chrome.exe") },
    @{ Id='edge';       Name='Microsoft Edge';       Engine='Chromium'; RegName='^Microsoft Edge';                       Exes=@("$env:ProgramFiles\Microsoft\Edge\Application\msedge.exe", "${env:ProgramFiles(x86)}\Microsoft\Edge\Application\msedge.exe") },
    @{ Id='brave';      Name='Brave';                Engine='Chromium'; RegName='^Brave';                                Exes=@("$env:ProgramFiles\BraveSoftware\Brave-Browser\Application\brave.exe", "$env:LOCALAPPDATA\BraveSoftware\Brave-Browser\Application\brave.exe") },
    @{ Id='vivaldi';    Name='Vivaldi';              Engine='Chromium'; RegName='Vivaldi';                               Exes=@("$env:ProgramFiles\Vivaldi\Application\vivaldi.exe", "$env:LOCALAPPDATA\Vivaldi\Application\vivaldi.exe") },
    @{ Id='opera';      Name='Opera';                Engine='Chromium'; RegName='^Opera';                                Exes=@("$env:LOCALAPPDATA\Programs\Opera\opera.exe", "$env:LOCALAPPDATA\Programs\Opera GX\opera.exe", "$env:ProgramFiles\Opera\opera.exe") },
    @{ Id='yandex';     Name='Yandex Browser';       Engine='Chromium'; RegName='Yandex';                                Exes=@("$env:LOCALAPPDATA\Yandex\YandexBrowser\Application\browser.exe") },
    @{ Id='chrome';     Name='Google Chrome';        Engine='Chromium'; RegName='^Google Chrome$';                       Exes=@("$env:ProgramFiles\Google\Chrome\Application\chrome.exe", "${env:ProgramFiles(x86)}\Google\Chrome\Application\chrome.exe") }
)

function Extract-ExeFromCommand([string]$Raw) {
    if ([string]::IsNullOrWhiteSpace($Raw)) { return $null }
    $s = $Raw.Trim()
    if ($s -match '^"([^"]+\.exe)"') { return $Matches[1] }
    if ($s -match '^([^,"]+?\.exe)(?:\s|,|$)') { return $Matches[1].Trim() }
    return $null
}

function Get-RunningBrowserProcesses {
    $map = @{}
    $names = @('chrome','msedge','brave','vivaldi','opera','browser','thorium','supermium','iron','slimjet','catsxp','chromium','cent','centbrowser','centbrowserupdater','firefox','librewolf','waterfox','floorp','zen','mullvadbrowser','mercury')
    $cimOk = $false
    try {
        $procs = Get-CimInstance Win32_Process -ErrorAction Stop | Where-Object { $_.ExecutablePath }
        $cimOk = $true
        foreach ($p in $procs) {
            $base = [System.IO.Path]::GetFileNameWithoutExtension($p.Name).ToLowerInvariant()
            if ($names -notcontains $base) { continue }
            $exe = $p.ExecutablePath
            if ($base -eq 'centbrowserupdater') {
                $sib = Join-Path (Split-Path -Parent $exe) 'chrome.exe'
                if (Test-Path $sib) { $exe = $sib } else { continue }
            }
            $key = $exe.ToLowerInvariant()
            if (-not $map.ContainsKey($key)) { $map[$key] = @{ Exe = $exe; Cmd = [string]$p.CommandLine } }
            elseif ($p.CommandLine -and $p.CommandLine -notmatch '--type=') { $map[$key].Cmd = [string]$p.CommandLine }
        }
    } catch { }
    if (-not $cimOk) {
        foreach ($p in (Get-Process -ErrorAction SilentlyContinue)) {
            $base = $p.ProcessName.ToLowerInvariant()
            if ($names -notcontains $base) { continue }
            $exe = $null
            try { $exe = $p.Path } catch { }
            if (-not $exe) { try { $exe = $p.MainModule.FileName } catch { } }
            if (-not $exe) { continue }
            if ($base -eq 'centbrowserupdater') {
                $sib = Join-Path (Split-Path -Parent $exe) 'chrome.exe'
                if (Test-Path $sib) { $exe = $sib } else { continue }
            }
            $key = $exe.ToLowerInvariant()
            if (-not $map.ContainsKey($key)) { $map[$key] = @{ Exe = $exe; Cmd = '' } }
        }
    }
    return $map
}

function Resolve-BrowserIdentity([string]$ExePath) {
    if (-not $ExePath -or -not (Test-Path -LiteralPath $ExePath -PathType Leaf)) { return $null }
    $dir = Split-Path -Parent $ExePath
    $file = [System.IO.Path]::GetFileName($ExePath).ToLowerInvariant()
    $vi = $null
    try { $vi = (Get-Item -LiteralPath $ExePath).VersionInfo } catch { }
    $prod = if ($vi -and $vi.ProductName) { [string]$vi.ProductName } else { '' }
    $comp = if ($vi -and $vi.CompanyName) { [string]$vi.CompanyName } else { '' }
    $desc = if ($vi -and $vi.FileDescription) { [string]$vi.FileDescription } else { '' }
    $ver  = if ($vi -and $vi.ProductVersion) { [string]$vi.ProductVersion } elseif ($vi -and $vi.FileVersion) { [string]$vi.FileVersion } else { 'unknown' }
    $meta = "$prod | $comp | $desc"
    $isPortable = (Test-Path (Join-Path $dir 'User Data')) -or (Test-Path (Join-Path $dir 'cb_config.ini')) -or (Test-Path (Join-Path $dir 'Data\profile')) -or ($ExePath -match '(?i)portable')
    $mode = if ($isPortable) { 'Portable' } else { 'Installed' }

    $hasCentMarker = (Test-Path (Join-Path $dir 'centbrowserupdater.exe')) -or (Test-Path (Join-Path $dir 'cb_config.ini')) -or (Test-Path (Join-Path $dir 'cb_version.txt')) -or ((Test-Path (Join-Path $dir 'safemode.bat')) -and $file -eq 'chrome.exe')
    if ($hasCentMarker -or $ExePath -match '(?i)cent\s*browser|centbrowser' -or $meta -match '(?i)cent\s*browser|cent\s*studio') {
        $centVerDir = Get-ChildItem -LiteralPath $dir -Directory -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '^\d+\.\d+\.\d+\.\d+$' } | Sort-Object Name -Descending | Select-Object -First 1
        $verMaj = if ($ver -match '^(\d+)\.') { [int]$Matches[1] } else { 0 }
        $displayVer = if ($verMaj -ge 40 -and $centVerDir -and $centVerDir.Name -ne $ver) { "$($centVerDir.Name) (Cr $ver)" } elseif ($ver -ne 'unknown') { $ver } elseif ($centVerDir) { $centVerDir.Name } else { 'unknown' }
        return @{ Id='cent'; Name='Cent Browser'; Engine='Chromium'; Version=$displayVer; Mode=$mode; Mv2Safe=$true }
    }
    if ($file -eq 'librewolf.exe' -or $meta -match '(?i)librewolf' -or $ExePath -match '(?i)\\librewolf\\') {
        return @{ Id='librewolf'; Name='LibreWolf'; Engine='Gecko'; Version=$ver; Mode=$mode; Mv2Safe=$true }
    }
    if ($file -eq 'waterfox.exe' -or $meta -match '(?i)waterfox' -or $ExePath -match '(?i)\\waterfox\\') {
        return @{ Id='waterfox'; Name='Waterfox'; Engine='Gecko'; Version=$ver; Mode=$mode; Mv2Safe=$true }
    }
    if ($file -in @('floorp.exe','zen.exe') -or $meta -match '(?i)floorp|\bzen\b' -or $ExePath -match '(?i)floorp|zen browser') {
        $fn = if ($file -eq 'zen.exe' -or $ExePath -match '(?i)zen') { 'Zen Browser' } else { 'Floorp' }
        return @{ Id='floorp'; Name=$fn; Engine='Gecko'; Version=$ver; Mode=$mode; Mv2Safe=$true }
    }
    if ($file -eq 'firefox.exe' -or $meta -match '(?i)firefox|mullvad browser|mercury') {
        if ($ExePath -match '(?i)developer edition|nightly' -or $meta -match '(?i)developer edition|nightly') {
            return @{ Id='firefoxdev'; Name='Firefox Dev/Nightly'; Engine='Gecko'; Version=$ver; Mode=$mode; Mv2Safe=$true }
        }
        $fn = if ($prod -and $prod -notmatch '(?i)^firefox$') { $prod } else { 'Mozilla Firefox' }
        return @{ Id='firefox'; Name=$fn; Engine='Gecko'; Version=$ver; Mode=$mode; Mv2Safe=$true }
    }
    if ($file -eq 'msedge.exe' -or $meta -match '(?i)microsoft edge') { return @{ Id='edge'; Name='Microsoft Edge'; Engine='Chromium'; Version=$ver; Mode=$mode; Mv2Safe=$false } }
    if ($file -eq 'brave.exe' -or $meta -match '(?i)\bbrave\b') { return @{ Id='brave'; Name='Brave'; Engine='Chromium'; Version=$ver; Mode=$mode; Mv2Safe=$true } }
    if ($file -eq 'vivaldi.exe' -or $meta -match '(?i)vivaldi') { return @{ Id='vivaldi'; Name='Vivaldi'; Engine='Chromium'; Version=$ver; Mode=$mode; Mv2Safe=$false } }
    if ($file -eq 'opera.exe' -or $meta -match '(?i)\bopera\b') { return @{ Id='opera'; Name='Opera'; Engine='Chromium'; Version=$ver; Mode=$mode; Mv2Safe=$false } }
    if ($meta -match '(?i)yandex' -or $ExePath -match '(?i)yandexbrowser') { return @{ Id='yandex'; Name='Yandex Browser'; Engine='Chromium'; Version=$ver; Mode=$mode; Mv2Safe=$false } }
    if ($file -in @('thorium.exe','supermium.exe') -or $meta -match '(?i)thorium|supermium' -or $ExePath -match '(?i)thorium|supermium') {
        $tn = if ($meta -match '(?i)supermium' -or $ExePath -match '(?i)supermium') { 'Supermium' } else { 'Thorium' }
        return @{ Id='thorium'; Name=$tn; Engine='Chromium'; Version=$ver; Mode=$mode; Mv2Safe=$true }
    }
    if ($comp -match '(?i)google' -or $prod -match '(?i)^google chrome' -or $ExePath -match '(?i)\\google\\chrome\\') {
        return @{ Id='chrome'; Name='Google Chrome'; Engine='Chromium'; Version=$ver; Mode=$mode; Mv2Safe=$false }
    }
    $isCrLayout = (Test-Path (Join-Path $dir 'chrome.dll')) -or (Test-Path (Join-Path $dir 'icudtl.dat')) -or (Get-ChildItem -LiteralPath $dir -Directory -ErrorAction SilentlyContinue | Where-Object { Test-Path (Join-Path $_.FullName 'chrome.dll') } | Select-Object -First 1)
    if ($isCrLayout -or $meta -match '(?i)chromium|iron|slimjet|catsxp|cromite|helium') {
        $cn = if ($prod -and $prod -notmatch '(?i)^chrome$') { $prod } else { 'Chromium / Fork' }
        return @{ Id='chromium'; Name=$cn; Engine='Chromium'; Version=$ver; Mode=$mode; Mv2Safe=$true }
    }
    return $null
}

function Find-UserDataDir($BrowserObj) {
    $candidates = @()
    if ($BrowserObj.Dir) {
        $candidates += (Join-Path $BrowserObj.Dir 'User Data')
        $candidates += (Join-Path (Split-Path $BrowserObj.Dir -Parent) 'User Data')
    }
    switch ($BrowserObj.Id) {
        'cent'     { $candidates += (Join-Path $env:LOCALAPPDATA 'CentBrowser\User Data') }
        'chrome'   { $candidates += (Join-Path $env:LOCALAPPDATA 'Google\Chrome\User Data') }
        'edge'     { $candidates += (Join-Path $env:LOCALAPPDATA 'Microsoft\Edge\User Data') }
        'brave'    { $candidates += (Join-Path $env:LOCALAPPDATA 'BraveSoftware\Brave-Browser\User Data') }
        'vivaldi'  { $candidates += (Join-Path $env:LOCALAPPDATA 'Vivaldi\User Data') }
        'chromium' { $candidates += (Join-Path $env:LOCALAPPDATA 'Chromium\User Data') }
        'thorium'  { $candidates += (Join-Path $env:LOCALAPPDATA 'Thorium\User Data') }
        'opera'    { $candidates += (Join-Path $env:APPDATA 'Opera Software\Opera Stable') }
        'yandex'   { $candidates += (Join-Path $env:LOCALAPPDATA 'Yandex\YandexBrowser\User Data') }
    }
    foreach ($c in $candidates) {
        if ($c -and ((Test-Path (Join-Path $c 'Local State')) -or (Test-Path (Join-Path $c 'Default')))) { return $c }
    }
    return $null
}

function Find-InstalledUboInfo([string]$UserDataDir) {
    if (-not $UserDataDir -or -not (Test-Path -LiteralPath $UserDataDir)) { return $null }
    $profiles = @(Get-ChildItem -LiteralPath $UserDataDir -Directory -ErrorAction SilentlyContinue | Where-Object { $_.Name -eq 'Default' -or $_.Name -like 'Profile *' })
    $best = $null; $bestVer = $null
    foreach ($p in $profiles) {
        # Check packed installs under Extensions\<id>\<ver>\manifest.json
        $extRoot = Join-Path $p.FullName 'Extensions'
        if (Test-Path $extRoot) {
            foreach ($idDir in (Get-ChildItem -LiteralPath $extRoot -Directory -ErrorAction SilentlyContinue)) {
                foreach ($mf in (Get-ChildItem -Path (Join-Path $idDir.FullName '*\manifest.json') -ErrorAction SilentlyContinue)) {
                    try {
                        $m = Get-Content -Raw -Encoding UTF8 $mf.FullName | ConvertFrom-Json
                        $nm = [string]$m.name
                        if ($m -and ($nm -eq 'uBlock Origin' -or $nm -eq 'uBlock Origin development build')) {
                            $vStr = [string]$m.version
                            $vObj = ConvertTo-UboComparableVersion $vStr
                            if ($null -eq $best -or ($vObj -and (-not $bestVer -or $vObj -gt $bestVer))) {
                                $bestVer = $vObj
                                $best = @{ Id = $idDir.Name; Version = $vStr; Name = $nm; Profile = $p.Name; IsUnpacked = $false; UnpackedPath = $null }
                            }
                        }
                    } catch { }
                }
            }
        }
        # Also check unpacked installs registered in Preferences (enables silent in-place update)
        $prefFile = Join-Path $p.FullName 'Preferences'
        if (Test-Path -LiteralPath $prefFile) {
            try {
                $prefs = Get-Content -Raw -Encoding UTF8 $prefFile | ConvertFrom-Json
                if ($prefs.extensions -and $prefs.extensions.settings) {
                    foreach ($prop in $prefs.extensions.settings.PSObject.Properties) {
                        $entry = $prop.Value
                        $ep = [string]$entry.path
                        if (-not $ep -or -not [System.IO.Path]::IsPathRooted($ep)) { continue }
                        $mfPath = Join-Path $ep 'manifest.json'
                        if (-not (Test-Path -LiteralPath $mfPath)) { continue }
                        $m = Get-Content -Raw -Encoding UTF8 $mfPath | ConvertFrom-Json
                        $nm = [string]$m.name
                        if ($m -and ($nm -eq 'uBlock Origin' -or $nm -eq 'uBlock Origin development build')) {
                            $vStr = [string]$m.version
                            $vObj = ConvertTo-UboComparableVersion $vStr
                            if ($null -eq $best -or ($vObj -and (-not $bestVer -or $vObj -gt $bestVer))) {
                                $bestVer = $vObj
                                $best = @{ Id = $prop.Name; Version = $vStr; Name = $nm; Profile = $p.Name; IsUnpacked = $true; UnpackedPath = $ep }
                            }
                        }
                    }
                }
            } catch { }
        }
    }
    return $best
}

function Find-InstalledGeckoUboInfo([string]$BrowserId) {
    $roots = switch ($BrowserId) {
        'librewolf' { @("$env:APPDATA\librewolf\Profiles") }
        'waterfox'  { @("$env:APPDATA\Waterfox\Profiles") }
        'floorp'    { @("$env:APPDATA\Floorp\Profiles", "$env:APPDATA\zen\Profiles") }
        default     { @("$env:APPDATA\Mozilla\Firefox\Profiles") }
    }
    $bestVer = $null; $bestStr = $null
    foreach ($r in $roots) {
        if (-not (Test-Path -LiteralPath $r)) { continue }
        foreach ($p in (Get-ChildItem -LiteralPath $r -Directory -ErrorAction SilentlyContinue)) {
            $ej = Join-Path $p.FullName 'extensions.json'
            if (Test-Path -LiteralPath $ej) {
                try {
                    $data = Get-Content -Raw -Encoding UTF8 $ej | ConvertFrom-Json
                    foreach ($a in @($data.addons)) {
                        if ($a.id -eq $FirefoxAddonId -and $a.active -ne $false) {
                            $vStr = [string]$a.version
                            $vObj = ConvertTo-UboComparableVersion $vStr
                            if (-not $bestStr -or ($vObj -and (-not $bestVer -or $vObj -gt $bestVer))) { $bestVer = $vObj; $bestStr = $vStr }
                        }
                    }
                } catch { }
            }
        }
    }
    if ($bestStr) { return @{ Id = $FirefoxAddonId; Version = $bestStr } }
    return $null
}

# --- Live DevTools (CDP) helpers (no browser restart when debug port active) --
$script:CdpSeq = 0
function Test-LoopbackPort([int]$Port, [int]$TimeoutMs = 600) {
    if ($Port -le 0 -or $Port -gt 65535) { return $false }
    $tcp = $null
    try {
        $tcp = New-Object System.Net.Sockets.TcpClient
        $iar = $tcp.BeginConnect('127.0.0.1', $Port, $null, $null)
        if (-not $iar.AsyncWaitHandle.WaitOne($TimeoutMs, $false)) { return $false }
        $tcp.EndConnect($iar)
        return $true
    } catch { return $false }
    finally { if ($tcp) { try { $tcp.Close() } catch { } } }
}

function Find-LiveDevToolsEndpoint([string]$UserDataDir, [string]$CmdLine) {
    if ($UserDataDir) {
        $dap = Join-Path $UserDataDir 'DevToolsActivePort'
        if (Test-Path -LiteralPath $dap -PathType Leaf) {
            $dapLines = @(Get-Content -LiteralPath $dap -ErrorAction SilentlyContinue)
            if ($dapLines.Count -ge 2 -and $dapLines[0] -match '^(\d+)$') {
                $p = [int]$Matches[1]
                $path = $dapLines[1].Trim()
                if ($path -and (Test-LoopbackPort $p)) {
                    return @{ WsUrl = "ws://127.0.0.1:$p$path"; Port = $p; Owned = $false; Proc = $null }
                }
            }
        }
    }
    if ($CmdLine -and $CmdLine -match '--remote-debugging-port=(\d+)') {
        $p = [int]$Matches[1]
        if (Test-LoopbackPort $p) {
            try {
                $ver = Invoke-RestMethod "http://127.0.0.1:$p/json/version" -TimeoutSec 3
                if ($ver -and $ver.webSocketDebuggerUrl) {
                    return @{ WsUrl = [string]$ver.webSocketDebuggerUrl; Port = $p; Owned = $false; Proc = $null }
                }
            } catch { }
        }
    }
    return $null
}

function Start-TempDevToolsBrowser($BrowserObj, [string]$UserDataDir, [string]$StartUrl) {
    $port = 0
    foreach ($candidate in 9333..9348) {
        if (-not (Test-LoopbackPort $candidate 150)) { $port = $candidate; break }
    }
    if ($port -eq 0) { return $null }
    $crArgs = @(('--user-data-dir="' + $UserDataDir + '"'), "--remote-debugging-port=$port", '--no-first-run', '--no-default-browser-check', '--disable-session-crashed-bubble', '--hide-crash-restore-bubble', $StartUrl)
    $proc = $null
    try { $proc = Start-Process -FilePath $BrowserObj.Exe -ArgumentList $crArgs -PassThru } catch { return $null }
    $deadline = (Get-Date).AddSeconds(40)
    while ((Get-Date) -lt $deadline) {
        Start-Sleep -Milliseconds 500
        $ep = Find-LiveDevToolsEndpoint $UserDataDir "--remote-debugging-port=$port"
        if ($ep) { $ep.Owned = $true; $ep.Proc = $proc; return $ep }
        if ($proc.HasExited) { return $null }
    }
    try { Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue } catch { }
    return $null
}

function Send-CdpFrame($Ws, [string]$Json) {
    $bytes = [System.Text.Encoding]::UTF8.GetBytes($Json)
    $seg = New-Object System.ArraySegment[byte] -ArgumentList @(,$bytes)
    [void]$Ws.SendAsync($seg, [System.Net.WebSockets.WebSocketMessageType]::Text, $true, [System.Threading.CancellationToken]::None).GetAwaiter().GetResult()
}

function Receive-CdpFrame($Ws, [int]$SliceTimeoutMs = 8000) {
    $buf = New-Object byte[] 262144
    $ms = New-Object System.IO.MemoryStream
    while ($true) {
        $cts = New-Object System.Threading.CancellationTokenSource($SliceTimeoutMs)
        $seg = New-Object System.ArraySegment[byte] -ArgumentList @(,$buf)
        $res = $null
        try { $res = $Ws.ReceiveAsync($seg, $cts.Token).GetAwaiter().GetResult() } catch { return $null }
        if ($res.MessageType -eq [System.Net.WebSockets.WebSocketMessageType]::Close) { return $null }
        $ms.Write($buf, 0, $res.Count)
        if ($res.EndOfMessage) { return [System.Text.Encoding]::UTF8.GetString($ms.ToArray()) }
    }
}

function Invoke-Cdp($Ws, [string]$Method, $Params = $null, [string]$SessionId = '', [int]$TimeoutMs = 45000) {
    $script:CdpSeq++
    $id = $script:CdpSeq
    $obj = [ordered]@{ id = $id; method = $Method }
    if ($null -ne $Params) { $obj.params = $Params }
    if ($SessionId) { $obj.sessionId = $SessionId }
    Send-CdpFrame $Ws ([string]($obj | ConvertTo-Json -Depth 20 -Compress))
    $end = (Get-Date).AddMilliseconds($TimeoutMs)
    while ((Get-Date) -lt $end) {
        $raw = Receive-CdpFrame $Ws
        if ($null -eq $raw) { return $null }
        try { $msg = $raw | ConvertFrom-Json } catch { continue }
        if ($msg.id -eq $id) { return $msg }
    }
    return $null
}

function Connect-CdpBrowser($Endpoint) {
    try { [void][System.Reflection.Assembly]::LoadWithPartialName('System.Net.WebSockets.Client') } catch { }
    $ws = New-Object System.Net.WebSockets.ClientWebSocket
    $cts = New-Object System.Threading.CancellationTokenSource(12000)
    [void]$ws.ConnectAsync([Uri]$Endpoint.WsUrl, $cts.Token).GetAwaiter().GetResult()
    return $ws
}

function Open-CdpPageSession($Ws, [string]$Url) {
    $ct = Invoke-Cdp $Ws 'Target.createTarget' @{ url = $Url; background = $true } '' 15000
    $tid = if ($ct -and $ct.result -and $ct.result.targetId) { [string]$ct.result.targetId } else { $null }
    if (-not $tid) {
        $gt = Invoke-Cdp $Ws 'Target.getTargets' $null '' 10000
        if ($gt -and $gt.result -and $gt.result.targetInfos) {
            $hit = @($gt.result.targetInfos) | Where-Object { $_.type -eq 'page' -and ([string]$_.url) -like "$Url*" } | Select-Object -First 1
            if ($hit) { $tid = [string]$hit.targetId }
        }
    }
    if (-not $tid) { return $null }
    $att = Invoke-Cdp $Ws 'Target.attachToTarget' @{ targetId = $tid; flatten = $true } '' 15000
    $sid = if ($att -and $att.result -and $att.result.sessionId) { [string]$att.result.sessionId } else { $null }
    if (-not $sid) { try { [void](Invoke-Cdp $Ws 'Target.closeTarget' @{ targetId = $tid } '' 5000) } catch { }; return $null }
    Start-Sleep -Milliseconds 900
    return @{ TargetId = $tid; SessionId = $sid }
}

function Close-CdpPageSession($Ws, $Tab) {
    if (-not $Tab) { return }
    try { [void](Invoke-Cdp $Ws 'Target.closeTarget' @{ targetId = $Tab.TargetId } '' 5000) } catch { }
}

function Close-CdpEndpoint($Ws, $Endpoint) {
    if ($Endpoint -and $Endpoint.Owned -and $Ws) {
        try { [void](Invoke-Cdp $Ws 'Browser.close' $null '' 8000) } catch { }
    }
    if ($Ws) { try { $Ws.Dispose() } catch { } }
    if ($Endpoint -and $Endpoint.Owned -and $Endpoint.Proc) {
        try { Wait-Process -Id $Endpoint.Proc.Id -Timeout 12 -ErrorAction Stop } catch { try { Stop-Process -Id $Endpoint.Proc.Id -Force -ErrorAction SilentlyContinue } catch { } }
    }
}

function Invoke-CdpUpdate($Ws, [string]$UboExtId, [bool]$IsUnpacked) {
    $tab = Open-CdpPageSession $Ws "chrome-extension://$UboExtId/settings.html"
    if (-not $tab) { return 'fail:open-tab' }
    try {
        if ($IsUnpacked) {
            [void](Invoke-Cdp $Ws 'Runtime.evaluate' @{ expression = 'setTimeout(() => chrome.runtime.reload(), 50); "reloading"'; returnByValue = $true } $tab.SessionId 10000)
            Start-Sleep -Seconds 2
            return 'updated'
        }
        $updJs = @'
(async () => {
  if (!chrome || !chrome.runtime || !chrome.runtime.requestUpdateCheck) return 'unsupported';
  const res = await new Promise((resolve) => {
    let done = false;
    const fin = (s, d) => { if (!done) { done = true; resolve(typeof s === 'string' ? { status: s, version: d && d.version } : (s || {})); } };
    try {
      const p = chrome.runtime.requestUpdateCheck(fin);
      if (p && typeof p.then === 'function') p.then(fin, () => fin('error'));
    } catch { fin('error'); }
    setTimeout(() => fin('timeout'), 20000);
  });
  if (res.status === 'update_available') {
    setTimeout(() => chrome.runtime.reload(), 80);
    return 'updated';
  }
  return 'status:' + (res.status || 'unknown');
})()
'@
        $r = Invoke-Cdp $Ws 'Runtime.evaluate' @{ expression = $updJs; awaitPromise = $true; returnByValue = $true } $tab.SessionId 30000
        $v = if ($r -and $r.result -and $r.result.result) { [string]$r.result.result.value } else { 'fail:eval' }
        if ($v -eq 'updated') { Start-Sleep -Seconds 3 }
        return $v
    } finally { Close-CdpPageSession $Ws $tab }
}

function Invoke-CdpRestoreOnWs($Ws, [string]$BackupFile, [string]$UboExtId) {
    $settingsUrl = "chrome-extension://$UboExtId/settings.html"
    $tab = Open-CdpPageSession $Ws $settingsUrl
    if (-not $tab) { return 'fail:open-tab' }
    $backupText = [System.IO.File]::ReadAllText($BackupFile, $Utf8NoBom)
    $backupJs = ConvertTo-Json ([string]$backupText)
    $expectAdv = $null
    try { $expectAdv = ($backupText | ConvertFrom-Json).userSettings.advancedUserEnabled } catch { }
    $expectJs = if ($null -eq $expectAdv) { 'null' } elseif ($expectAdv) { 'true' } else { 'false' }
    $restoreJs = (@'
(async () => {
  for (let i = 0; i < 30 && !(globalThis.vAPI && vAPI.messaging); i++) await new Promise(r => setTimeout(r, 200));
  if (!(globalThis.vAPI && vAPI.messaging)) return 'fail:no-vapi';
  const userData = JSON.parse(__BACKUP__);
  const sendMsg = (msg) => new Promise((resolve) => {
    let settled = false;
    const done = (r) => { if (!settled) { settled = true; resolve(r); } };
    try {
      const r = vAPI.messaging.send('dashboard', msg, done);
      if (r && typeof r.then === 'function') r.then(done, (e) => done('error:' + String(e)));
    } catch (e) { done('error:' + String(e)); }
    setTimeout(() => done('sent'), 10000);
  });
  const r1 = await sendMsg({ what: 'restoreUserData', userData, file: 'uBO_Recommend_Settings.txt' });
  if (typeof r1 === 'string' && r1.indexOf('error:') === 0) return 'fail:' + r1;
  return 'sent';
})()
'@).Replace('__BACKUP__', $backupJs)
    $r = Invoke-Cdp $Ws 'Runtime.evaluate' @{ expression = $restoreJs; awaitPromise = $true; returnByValue = $true } $tab.SessionId 25000
    $val = if ($r -and $r.result -and $r.result.result) { [string]$r.result.result.value } else { 'sent' }

    if ($val -like 'fail:*') {
        # Fallback: drive #restoreFilePicker inside settings.html with confirm() auto-accepted
        [void](Invoke-Cdp $Ws 'Runtime.evaluate' @{ expression = 'window.confirm = () => true; window.alert = () => {}; "ok"'; returnByValue = $true } $tab.SessionId 5000)
        $doc = Invoke-Cdp $Ws 'DOM.getDocument' @{ depth = -1 } $tab.SessionId 15000
        if ($doc -and $doc.result) {
            $q = Invoke-Cdp $Ws 'DOM.querySelector' @{ nodeId = $doc.result.root.nodeId; selector = '#restoreFilePicker' } $tab.SessionId 10000
            if ($q -and $q.result -and $q.result.nodeId -gt 0) {
                [void](Invoke-Cdp $Ws 'DOM.setFileInputFiles' @{ nodeId = $q.result.nodeId; files = @($BackupFile) } $tab.SessionId 10000)
                [void](Invoke-Cdp $Ws 'Runtime.evaluate' @{ expression = 'document.querySelector("#restoreFilePicker")?.dispatchEvent(new Event("change",{bubbles:true})); "ok"'; returnByValue = $true } $tab.SessionId 10000)
                $val = 'sent'
            }
        }
    }
    Close-CdpPageSession $Ws $tab
    if ($val -ne 'sent') { return $val }

    # restoreUserData restarts uBO inside the browser; wait briefly, then verify on a fresh background tab
    Start-Sleep -Seconds 3
    $vTab = Open-CdpPageSession $Ws $settingsUrl
    if (-not $vTab) { return 'ok' }
    try {
        $verifyJs = (@'
(async () => {
  const expectAdv = __EXPECTADV__;
  for (let i = 0; i < 30 && !(globalThis.vAPI && vAPI.messaging); i++) await new Promise(r => setTimeout(r, 200));
  if (!(globalThis.vAPI && vAPI.messaging)) return 'fail:no-vapi';
  const chk = await vAPI.messaging.send('dashboard', { what: 'userSettings' });
  if (!chk || typeof chk !== 'object') return 'fail:verify-unavailable';
  if (expectAdv !== null && chk.advancedUserEnabled !== expectAdv) return 'fail:verify-mismatch';
  try { await vAPI.messaging.send('dashboard', { what: 'forceUpdateAssets' }); } catch { }
  return 'ok';
})()
'@).Replace('__EXPECTADV__', $expectJs)
        $vr = Invoke-Cdp $Ws 'Runtime.evaluate' @{ expression = $verifyJs; awaitPromise = $true; returnByValue = $true } $vTab.SessionId 30000
        $vv = if ($vr -and $vr.result -and $vr.result.result) { [string]$vr.result.result.value } else { 'fail:verify-eval' }
        return $vv
    } finally { Close-CdpPageSession $Ws $vTab }
}

function Sync-UnpackedDir([string]$SourceDir, [string]$DestDir) {
    if (-not (Test-Path -LiteralPath (Join-Path $SourceDir 'manifest.json'))) { throw "Missing manifest.json in $SourceDir" }
    if ($SourceDir.TrimEnd('\','/') -ieq $DestDir.TrimEnd('\','/')) { return }
    Get-ChildItem -LiteralPath $DestDir -Force -ErrorAction SilentlyContinue | Remove-Item -Recurse -Force -ErrorAction SilentlyContinue
    Copy-Item -Path (Join-Path $SourceDir '*') -Destination $DestDir -Recurse -Force
}

# ------------------------------------------------------------------------------
# Newest published release (InstallWinget.ps1 pattern: $releases[0]).
# The REST API is rate-limited per IP, so rate-limit-free public GitHub endpoints
# are used as fallbacks: releases.atom -> /releases HTML -> /releases/latest.
# ------------------------------------------------------------------------------
$ApiHeaders = @{ 'User-Agent' = $UserAgent; 'Accept' = 'application/vnd.github+json' }
if (-not $Token -and $env:GH_TOKEN) { $Token = $env:GH_TOKEN }
if ($Token) { $ApiHeaders['Authorization'] = "Bearer $Token" }

$RepoRoot = 'https://github.com/gorhill/uBlock'
$ReleaseTag = $null
$ReleaseTags = @()
$AssetUrls = @{}
$FeedContent = @()
$ReleaseSource = ''

function Add-FeedAssets([string]$Text) {
    if ([string]::IsNullOrWhiteSpace($Text)) { return }
    foreach ($m in [regex]::Matches($Text, 'https://github\.com/gorhill/uBlock/releases/download/[^"''<>\s\\]+')) {
        $u = $m.Value -replace '&amp;', '&'
        $n = [System.Uri]::UnescapeDataString(($u -split '/')[-1])
        if ($n -and -not $AssetUrls.ContainsKey($n)) { $AssetUrls[$n] = $u }
    }
}

function Get-ExpandedAssetMap([string]$Tag) {
    $map = @{}
    try {
        $r = Invoke-WebRequest -Uri "$RepoRoot/releases/expanded_assets/$Tag" -UseBasicParsing -TimeoutSec 30 -Headers @{ 'User-Agent' = $UserAgent }
        foreach ($m in [regex]::Matches([string]$r.Content, 'href="(/gorhill/uBlock/releases/download/[^"]+)"')) {
            $rel = $m.Groups[1].Value -replace '&amp;', '&'
            $u = 'https://github.com' + $rel
            $n = [System.Uri]::UnescapeDataString(($rel -split '/')[-1])
            if ($n) { $map[$n] = $u }
        }
    } catch { }
    return $map
}

# 1) GitHub REST API (preferred when not rate limited; supports -Token / GITHUB_TOKEN)
try {
    # Invoke-RestMethod returns a JSON array as ONE object on Windows PowerShell 5.1;
    # appending to @() enumerates it so $releases[0] is a single release object.
    $apiResult = Invoke-RestMethod -Uri 'https://api.github.com/repos/gorhill/uBlock/releases?per_page=1' -Headers $ApiHeaders -TimeoutSec 30
    $releases = @(); $releases += $apiResult
    $latest = $releases[0]
    if ($latest -and $latest.tag_name) {
        $ReleaseTag = [string]$latest.tag_name
        $ReleaseTags = @($releases | ForEach-Object { [string]$_.tag_name })
        foreach ($a in $latest.assets) { $AssetUrls[[string]$a.name] = [string]$a.browser_download_url }
        $ReleaseSource = 'GitHub REST API ($releases[0], per_page=1)'
    }
} catch {
    Write-Verbose "GitHub REST API unavailable ($($_.Exception.Message)); falling back to public feed."
}

# Supplement the release-tag list with the Atom feed for signed-XPI fallback (no API cost)
if ($ReleaseTag) {
    try {
        [xml]$feed = (Invoke-WebRequest -Uri "$RepoRoot/releases.atom" -UseBasicParsing -TimeoutSec 30 -Headers @{ 'User-Agent' = $UserAgent }).Content
        $feedEntries = @($feed.feed.entry)
        if ($feedEntries.Count -gt 0) {
            $ReleaseTags = @($feedEntries | ForEach-Object { [string]$_.title })
            foreach ($e in $feedEntries) { $FeedContent += [string]$e.content.'#text' }
        }
    } catch { }
}

# 2) GitHub releases Atom feed — no REST API rate limit, newest published release first (includes pre-releases)
if (-not $ReleaseTag) {
    try {
        $atomRaw = (Invoke-WebRequest -Uri "$RepoRoot/releases.atom" -UseBasicParsing -TimeoutSec 30 -Headers @{ 'User-Agent' = $UserAgent }).Content
        [xml]$feed = $atomRaw
        $entries = @($feed.feed.entry)
        if ($entries.Count -gt 0) {
            $ReleaseTag = [string]$entries[0].title
            $ReleaseTags = @($entries | ForEach-Object { [string]$_.title })
            foreach ($e in $entries) { $FeedContent += [string]$e.content.'#text' }
            Add-FeedAssets ($FeedContent -join "`n")
            $ReleaseSource = 'releases.atom feed (newest published, no API rate limit)'
        }
    } catch { Write-Verbose "releases.atom unavailable: $($_.Exception.Message)" }
}

# 3) Releases HTML page
if (-not $ReleaseTag) {
    try {
        $page = [string](Invoke-WebRequest -Uri "$RepoRoot/releases" -UseBasicParsing -TimeoutSec 30 -Headers @{ 'User-Agent' = $UserAgent }).Content
        $tags = @([regex]::Matches($page, '/gorhill/uBlock/releases/tag/([^"''?/<>\s]+)') | ForEach-Object { [System.Uri]::UnescapeDataString($_.Groups[1].Value) } | Select-Object -Unique)
        if ($tags.Count -gt 0) {
            $ReleaseTag = [string]$tags[0]
            $ReleaseTags = @($tags)
            $ReleaseSource = 'releases HTML page'
        }
    } catch { Write-Verbose "releases page unavailable: $($_.Exception.Message)" }
}

# 4) /releases/latest redirect (stable release only)
if (-not $ReleaseTag) {
    try {
        $r = Invoke-WebRequest -Uri "$RepoRoot/releases/latest" -UseBasicParsing -MaximumRedirection 5 -TimeoutSec 30 -Headers @{ 'User-Agent' = $UserAgent }
        $final = ''
        try { $final = [string]$r.BaseResponse.ResponseUri.AbsoluteUri } catch { }
        if (-not $final) { try { $final = [string]$r.BaseResponse.RequestMessage.RequestUri.AbsoluteUri } catch { } }
        if ($final -match '/releases/tag/([^/?#]+)') {
            $ReleaseTag = [System.Uri]::UnescapeDataString($Matches[1])
            $ReleaseTags = @($ReleaseTag)
            $ReleaseSource = 'releases/latest redirect (stable)'
        }
    } catch { Write-Verbose "releases/latest unavailable: $($_.Exception.Message)" }
}

if (-not $ReleaseTag) { throw 'Could not resolve latest release from GitHub.' }
if ($ReleaseTag -match '\s') { throw "Resolved ReleaseTag is not a single tag: '$ReleaseTag'" }
$VersionAvailable = ConvertTo-UboComparableVersion $ReleaseTag
Write-Verbose "Latest ReleaseTag: $ReleaseTag (source: $ReleaseSource)"

# Keep only asset URLs belonging to the resolved tag (never mix releases)
$cleanAssets = @{}
foreach ($k in @($AssetUrls.Keys)) {
    if ($AssetUrls[$k] -like "*/releases/download/$ReleaseTag/*") { $cleanAssets[$k] = $AssetUrls[$k] }
}
$AssetUrls = $cleanAssets

# Asset URLs: API assets -> Atom feed links -> expanded_assets HTML -> tag-derived names
if ($AssetUrls.Count -eq 0) {
    $ex = Get-ExpandedAssetMap $ReleaseTag
    foreach ($k in $ex.Keys) { $AssetUrls[$k] = $ex[$k] }
}

function New-AssetObj([string]$Name, [string]$Url) {
    return [pscustomobject]@{ name = $Name; browser_download_url = $Url }
}
function Resolve-Asset([string]$Suffix) {
    foreach ($k in @($AssetUrls.Keys)) {
        if ($k -like "*$Suffix") { return (New-AssetObj $k $AssetUrls[$k]) }
    }
    return $null
}

$downloadBase = "$RepoRoot/releases/download/$ReleaseTag"
$derived = @(
    (New-AssetObj "uBlock0_$ReleaseTag.chromium.crx" "$downloadBase/uBlock0_$ReleaseTag.chromium.crx"),
    (New-AssetObj "uBlock0_$ReleaseTag.chromium.zip" "$downloadBase/uBlock0_$ReleaseTag.chromium.zip"),
    (New-AssetObj "uBlock0_$ReleaseTag.firefox.signed.xpi" "$downloadBase/uBlock0_$ReleaseTag.firefox.signed.xpi"),
    (New-AssetObj "uBlock0_$ReleaseTag.firefox.xpi" "$downloadBase/uBlock0_$ReleaseTag.firefox.xpi")
)
foreach ($d in $derived) { if (-not $AssetUrls.ContainsKey($d.name)) { $AssetUrls[$d.name] = $d.browser_download_url } }

$crxAsset      = Resolve-Asset '.chromium.crx'
$zipAsset      = Resolve-Asset '.chromium.zip'
$ffSignedAsset = Resolve-Asset '.firefox.signed.xpi'
$ffUnsignAsset = Resolve-Asset '.firefox.xpi'
if (-not $ffSignedAsset) {
    foreach ($oldTag in $ReleaseTags) {
        if ($oldTag -eq $ReleaseTag) { continue }
        $oldMap = Get-ExpandedAssetMap $oldTag
        foreach ($k in @($oldMap.Keys)) {
            if ($k -like '*.firefox.signed.xpi') { $ffSignedAsset = New-AssetObj $k $oldMap[$k]; break }
        }
        if (-not $ffSignedAsset) { Add-FeedAssets ([string]($FeedContent -join "`n")) }
        if ($ffSignedAsset) { break }
    }
}

# === Scan installed & running browsers + uBO versions =========================
Write-Verbose "Scanning installed and running browsers (latest: $ReleaseTag)..."
$runningMap = Get-RunningBrowserProcesses
$candidates = @()
$script:seenExe = @{}
function Add-Candidate([string]$Path, [string]$Source) {
    if ([string]::IsNullOrWhiteSpace($Path)) { return }
    $p = $Path.Trim().Trim('"')
    if (Test-Path -LiteralPath $p -PathType Container) {
        foreach ($guess in @('chrome.exe','firefox.exe','msedge.exe','brave.exe','vivaldi.exe','opera.exe','thorium.exe','librewolf.exe','waterfox.exe','floorp.exe','zen.exe','browser.exe','Application\chrome.exe')) {
            $g = Join-Path $p $guess
            if (Test-Path -LiteralPath $g -PathType Leaf) { $p = $g; break }
        }
    }
    if (-not (Test-Path -LiteralPath $p -PathType Leaf)) { return }
    try { $p = (Get-Item -LiteralPath $p).FullName } catch { }
    $key = $p.ToLowerInvariant()
    if (-not $script:seenExe.ContainsKey($key)) {
        $script:seenExe[$key] = $true
        $script:candidates += @{ Exe = $p; Source = $Source }
    }
}

foreach ($bp in $BrowserPath) { Add-Candidate $bp 'CustomPath' }
foreach ($rk in $runningMap.Keys) { Add-Candidate $runningMap[$rk].Exe 'Running' }
foreach ($smiRoot in @('HKCU:\SOFTWARE\Clients\StartMenuInternet','HKLM:\SOFTWARE\Clients\StartMenuInternet','HKLM:\SOFTWARE\WOW6432Node\Clients\StartMenuInternet')) {
    if (-not (Test-Path $smiRoot)) { continue }
    foreach ($sub in (Get-ChildItem $smiRoot -ErrorAction SilentlyContinue)) {
        $cmd = (Get-ItemProperty (Join-Path $sub.PSPath 'shell\open\command') -ErrorAction SilentlyContinue).'(default)'
        Add-Candidate (Extract-ExeFromCommand $cmd) 'Registry'
    }
}
foreach ($apRoot in @('HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths','HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths')) {
    foreach ($apName in @('chrome.exe','centbrowser.exe','firefox.exe','msedge.exe','brave.exe','vivaldi.exe','opera.exe','browser.exe','thorium.exe','librewolf.exe','waterfox.exe','floorp.exe','zen.exe')) {
        $apKey = Join-Path $apRoot $apName
        if (Test-Path $apKey) { Add-Candidate (Get-ItemProperty $apKey -ErrorAction SilentlyContinue).'(default)' 'Registry' }
    }
}
foreach ($cbKey in @('HKCU:\SOFTWARE\CentBrowser','HKLM:\SOFTWARE\CentBrowser')) {
    if (Test-Path $cbKey) {
        $props = Get-ItemProperty $cbKey -ErrorAction SilentlyContinue
        foreach ($pn in @('InstallPath','Path','ExePath')) { if ($props.$pn) { Add-Candidate ([string]$props.$pn) 'Registry' } }
    }
}
$regEntries = @()
foreach ($k in @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*','HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*','HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*')) {
    $regEntries += @(Get-ItemProperty $k -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName })
}
foreach ($d in $BrowserDefs) {
    foreach ($re in ($regEntries | Where-Object { $_.DisplayName -match $d.RegName })) {
        if ($re.InstallLocation) { Add-Candidate ([string]$re.InstallLocation) 'Registry' }
        if ($re.DisplayIcon) { Add-Candidate (Extract-ExeFromCommand ([string]$re.DisplayIcon)) 'Registry' }
    }
    foreach ($ex in $d.Exes) { Add-Candidate $ex 'StandardPath' }
}

$inventory = @()
foreach ($cand in $candidates) {
    $info = Resolve-BrowserIdentity $cand.Exe
    if (-not $info) { continue }
    $dir = Split-Path -Parent $cand.Exe
    $rKey = $cand.Exe.ToLowerInvariant()
    $isRun = $runningMap.ContainsKey($rKey)
    $ud = $null; $uboInfo = $null
    if ($info.Engine -eq 'Chromium') {
        $ud = Find-UserDataDir ([pscustomobject]@{ Id = $info.Id; Dir = $dir })
        if ($ud) { $uboInfo = Find-InstalledUboInfo $ud }
    } else {
        $uboInfo = Find-InstalledGeckoUboInfo $info.Id
    }
    $uboVerStr = if ($uboInfo) { $uboInfo.Version } else { 'none' }
    $uboVerCmp = if ($uboInfo) { ConvertTo-UboComparableVersion $uboInfo.Version } else { $null }
    $needsUpdate = $true; $uboAction = 'Install'
    if ($Force) {
        $needsUpdate = $true; $uboAction = if ($uboInfo) { 'ForceReinstall' } else { 'Install' }
    } elseif ($uboVerCmp -and $VersionAvailable) {
        if ($uboVerCmp -ge $VersionAvailable) { $needsUpdate = $false; $uboAction = 'UpToDate' }
        else { $needsUpdate = $true; $uboAction = 'Update' }
    }
    $cmdLine = if ($isRun) { [string]$runningMap[$rKey].Cmd } else { '' }
    $inventory += [pscustomobject]@{
        Id = $info.Id; Name = $info.Name; Engine = $info.Engine; Version = $info.Version
        Mode = $info.Mode; Running = $isRun; CmdLine = $cmdLine; Source = $cand.Source; Exe = $cand.Exe; Dir = $dir
        Mv2Safe = $info.Mv2Safe; UserDataDir = $ud
        UboId = if ($uboInfo) { $uboInfo.Id } else { $null }
        IsUnpacked = if ($uboInfo) { [bool]$uboInfo.IsUnpacked } else { $false }
        UnpackedPath = if ($uboInfo) { $uboInfo.UnpackedPath } else { $null }
        UboVersion = $uboVerStr; NeedsUpdate = $needsUpdate; UboAction = $uboAction
    }
}

if ($inventory.Count -eq 0) {
    $blindProcs = @(Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.ProcessName -in @('chrome','cent','centbrowser','firefox','msedge','brave','vivaldi','opera','thorium','supermium','librewolf','waterfox','floorp','zen','browser') } | Select-Object -ExpandProperty ProcessName -Unique)
    if ($blindProcs.Count -gt 0) {
        Write-Warn "Running browser(s) [$($blindProcs -join ', ')] hid their path (elevated). Re-run elevated or pass -BrowserPath."
    } else {
        Write-Warn 'No supported browsers detected.'
    }
    return
}
$tableText = ($inventory | Select-Object Name, Version, Running, UboVersion, UboAction | Format-Table -AutoSize | Out-String).Trim()
if ($ScanOnly) { Write-Host "Latest: $ReleaseTag"; Write-Host $tableText; return }
Write-Verbose $tableText

if ($AllBrowsers) {
    $targetIds = @($AllowedBrowsers)
} else {
    $detectedIds = @($inventory | ForEach-Object { $_.Id } | Select-Object -Unique)
    $targetIds = @($AllowedBrowsers | Where-Object { $detectedIds -contains $_ })
}
if ($targetIds.Count -eq 0) { Write-Warn 'No matching browsers to configure.'; return }

# Exit early if uBlock Origin is already current in all detected browsers
$activeTargets = @($inventory | Where-Object { $targetIds -contains $_.Id -and $_.Exe })
if (-not $Force -and -not $RestoreOnly) {
    $pending = @($activeTargets | Where-Object { $_.UboAction -ne 'UpToDate' })
    if ($activeTargets.Count -gt 0 -and $pending.Count -eq 0) {
        Write-Ok "uBlock Origin $($activeTargets[0].UboVersion) is already installed, exiting..."
        return
    }
}
if (-not $DryRun -and -not (Test-Path $StageDir)) { New-Item -ItemType Directory -Path $StageDir -Force | Out-Null }

# Fetch settings strictly from the RU AdList wiki
Write-Verbose "Fetching settings index: $WikiUrl"
$wikiHtml = Get-RemoteText $WikiUrl
$cfgMatch = [regex]::Match($wikiHtml, 'https://github\.com/user-attachments/files/\d+/uBO_Recommend_Settings[^"''<>\s)]*\.(?:txt|json)')
if (-not $cfgMatch.Success) { throw "Could not find a uBO_Recommend_Settings link on $WikiUrl" }
$CfgUrl = $cfgMatch.Value
Write-Verbose "Settings file URL: $CfgUrl"
$SettingsJson = (Get-RemoteText $CfgUrl).Trim()
try { $parsedSettings = $SettingsJson | ConvertFrom-Json } catch { throw "Downloaded settings is not valid JSON." }
if ($null -eq $parsedSettings.userSettings -and $null -eq $parsedSettings.selectedFilterLists) { throw "Downloaded file is not a uBlock Origin backup." }
if ($EnableCloudStorage) {
    if ($null -eq $parsedSettings.userSettings) { $parsedSettings | Add-Member -NotePropertyName userSettings -NotePropertyValue ([pscustomobject]@{}) -Force }
    $parsedSettings.userSettings | Add-Member -NotePropertyName cloudStorageEnabled -NotePropertyValue $true -Force
    $SettingsJson = ConvertTo-Json -InputObject $parsedSettings -Depth 40
    Write-Verbose 'Enabled userSettings.cloudStorageEnabled in the downloaded wiki backup.'
}
$BackupPath = Join-Path $StageDir 'uBO_Recommend_Settings.txt'
if (-not $DryRun) { [System.IO.File]::WriteAllText($BackupPath, $SettingsJson, $Utf8NoBom) }

$geckoTargets    = @($activeTargets | Where-Object { $_.Engine -eq 'Gecko' })
$chromiumTargets = @($activeTargets | Where-Object { $_.Engine -eq 'Chromium' -and ($_.Id -ne 'chrome' -or $_.Mv2Safe) })
$geckoNeed       = @($geckoTargets | Where-Object { $_.NeedsUpdate })
$chromiumNeed    = @($chromiumTargets | Where-Object { $_.NeedsUpdate })

$settingsSha = ([System.BitConverter]::ToString((New-Object System.Security.Cryptography.SHA256Managed).ComputeHash($Utf8NoBom.GetBytes($SettingsJson))) -replace '-', '').ToLowerInvariant()
$appliedFile = Join-Path $StageDir 'applied-settings.json'
$appliedState = @{}
if (Test-Path -LiteralPath $appliedFile) {
    try { foreach ($p in (Get-Content -Raw -Encoding UTF8 $appliedFile | ConvertFrom-Json).PSObject.Properties) { $appliedState[$p.Name] = $p.Value } } catch { }
}

# --- Firefox / Gecko (policy-free, no restart) --------------------------------
if ($InstallExt -and -not $RestoreOnly -and $geckoNeed.Count -gt 0) {
    $chosenXpi = if ($FirefoxMode -eq 'unsigned' -and $ffUnsignAsset) { $ffUnsignAsset } elseif ($ffSignedAsset) { $ffSignedAsset } else { $ffUnsignAsset }
    $XpiPath = Join-Path $StageDir 'uBlock0_firefox.xpi'
    if ($chosenXpi -and (Save-PackageFile $chosenXpi.browser_download_url $XpiPath $chosenXpi.name)) {
        foreach ($b in $geckoNeed) {
            Write-Output "Installing uBlock Origin $ReleaseTag for $($b.Name)..."
            if (-not $DryRun) { Start-Process -FilePath $b.Exe -ArgumentList @('"' + $XpiPath + '"') }
        }
        Write-Verbose "Firefox settings (manual restore): $BackupPath"
    }
}

# --- Chromium: lazy downloads (zip fetched only if a browser requires unpacked) ---
$script:UnpackedManifestDir = $null; $script:ZipAttempted = $false
$script:CrxPath = Join-Path $StageDir "uBlock0_$ReleaseTag.chromium.crx"; $script:CrxReady = $false; $script:CrxAttempted = $false
function Get-UnpackedBuild {
    if ($script:ZipAttempted) { return $script:UnpackedManifestDir }
    $script:ZipAttempted = $true
    if (-not $zipAsset) { return $null }
    $zipPath = Join-Path $StageDir $zipAsset.name
    $unpacked = Join-Path $StageDir 'unpacked-chromium'
    if ((Save-PackageFile $zipAsset.browser_download_url $zipPath $zipAsset.name) -and -not $DryRun) {
        if (Test-Path $unpacked) { Remove-Item $unpacked -Recurse -Force }
        Expand-Archive -Path $zipPath -DestinationPath $unpacked -Force
        $mf = Get-ChildItem -Path $unpacked -Filter 'manifest.json' -Recurse -Depth 2 -ErrorAction SilentlyContinue | Select-Object -First 1
        $script:UnpackedManifestDir = if ($mf) { $mf.DirectoryName } else { $unpacked }
    }
    return $script:UnpackedManifestDir
}
function Get-CrxPackage {
    if ($script:CrxAttempted) { return $script:CrxReady }
    $script:CrxAttempted = $true
    if ($crxAsset) { $script:CrxReady = Save-PackageFile $crxAsset.browser_download_url $script:CrxPath $crxAsset.name }
    return $script:CrxReady
}

foreach ($b in $chromiumTargets) {
    $ud = if ($b.UserDataDir) { $b.UserDataDir } else { Find-UserDataDir $b }
    $ep = $null; $ws = $null
    if ($b.Running -and $ud) { $ep = Find-LiveDevToolsEndpoint $ud $b.CmdLine }
    if ($ep) { try { $ws = Connect-CdpBrowser $ep } catch { Write-Verbose "$($b.Name): live CDP attach failed."; $ws = $null; $ep = $null } }

    try {
        $updatedSilently = $false; $promptedCrx = $false
        if ($InstallExt -and -not $RestoreOnly -and $b.NeedsUpdate) {
            $verb = if ($b.UboId) { 'Updating' } else { 'Installing' }
            Write-Output "$verb uBlock Origin $ReleaseTag ($($b.Name))..."
            if ($DryRun) {
                $pkgKind = if ($b.IsUnpacked -and $b.UnpackedPath) { 'chromium.zip (unpacked in-place update)' } elseif ($UseUnpacked -and -not $b.Running) { 'chromium.zip (-UseUnpacked)' } else { 'chromium.crx (skipping zip)' }
                Write-Verbose "[DryRun] $($b.Name): would use $pkgKind"
                continue
            }
            # 1) Unpacked install: download zip on demand, replace files in place & reload over live CDP
            if ($b.IsUnpacked -and $b.UnpackedPath) {
                $unpackedDir = Get-UnpackedBuild
                if ($unpackedDir) {
                    Sync-UnpackedDir $unpackedDir $b.UnpackedPath
                    if ($ws -and $b.UboId -and (Invoke-CdpUpdate $ws $b.UboId $true) -eq 'updated') {
                        Write-Ok "$($b.Name): updated in place (no restart)."
                    } else {
                        Write-Ok "$($b.Name): unpacked files updated on disk (no restart; reload in chrome://extensions)."
                    }
                    $updatedSilently = $true
                }
            }
            # 2) Packed CRX with live DevTools: trigger manifest update check + reload (downloads neither zip nor crx)
            if (-not $updatedSilently -and $b.UboId -and $ws) {
                $uRes = Invoke-CdpUpdate $ws $b.UboId $false
                Write-Verbose "$($b.Name): requestUpdateCheck -> $uRes"
                if ($uRes -eq 'updated') {
                    Write-Ok "$($b.Name): updated via extension updater (no restart)."
                    $updatedSilently = $true
                }
            }
            # 3) Fallback: use zip only when explicitly requested for a closed browser or when .crx is unavailable
            if (-not $updatedSilently) {
                if ($UseUnpacked -and -not $b.Running) {
                    $unpackedDir = Get-UnpackedBuild
                    if ($unpackedDir) {
                        Start-Process -FilePath $b.Exe -ArgumentList @(('--load-extension="' + $unpackedDir + '"'))
                        Write-Ok "$($b.Name): launched with unpacked uBlock Origin $ReleaseTag."
                    }
                } elseif (Get-CrxPackage) {
                    Start-Process -FilePath $b.Exe -ArgumentList @('"' + $script:CrxPath + '"')
                    $promptedCrx = $true
                    Write-Warn "$($b.Name): silent off-store install blocked without live DevTools/policy; opened CRX in browser (no restart)."
                } else {
                    $unpackedDir = Get-UnpackedBuild
                    if ($unpackedDir -and -not $b.Running) {
                        Start-Process -FilePath $b.Exe -ArgumentList @(('--load-extension="' + $unpackedDir + '"'))
                        Write-Ok "$($b.Name): .crx unavailable; launched with unpacked uBlock Origin $ReleaseTag."
                    } elseif ($unpackedDir) {
                        Write-Warn "$($b.Name): .crx unavailable; extracted unpacked build to $unpackedDir"
                    }
                }
            }
        }

        if ($SkipRestore -or $DryRun -or -not $ud) { continue }
        $uboInfo = Find-InstalledUboInfo $ud
        if ($promptedCrx) {
            $prevCmp = if ($b.UboVersion -ne 'none') { ConvertTo-UboComparableVersion $b.UboVersion } else { $null }
            $waitLimit = (Get-Date).AddSeconds(30)
            while ((Get-Date) -lt $waitLimit) {
                $cur = Find-InstalledUboInfo $ud
                $curCmp = if ($cur) { ConvertTo-UboComparableVersion $cur.Version } else { $null }
                if ($cur -and ((-not $prevCmp) -or ($curCmp -and $curCmp -gt $prevCmp))) { $uboInfo = $cur; break }
                Start-Sleep -Seconds 2
            }
        }
        if (-not $uboInfo) { continue }
        $stampKey = ($b.Id + '|' + $ud.ToLowerInvariant())
        $prevStamp = $appliedState[$stampKey]
        if (-not $Force -and -not $RestoreOnly -and $prevStamp -and $prevStamp.settingsSha -eq $settingsSha -and $prevStamp.uboId -eq $uboInfo.Id -and $prevStamp.uboVersion -eq $uboInfo.Version) {
            Write-Verbose "$($b.Name): settings already applied."
            continue
        }

        $relaunchAfter = $false
        if (-not $ws) {
            $isStillRunning = $false
            try { $isStillRunning = [bool](Get-CimInstance Win32_Process -ErrorAction Stop | Where-Object { $_.ExecutablePath -and ($_.ExecutablePath -eq $b.Exe -or ($b.Dir -and $_.ExecutablePath.StartsWith($b.Dir))) } | Select-Object -First 1) } catch { }
            if ($isStillRunning -and -not $AllowRestart) {
                try { Set-Clipboard -Value $BackupPath } catch { }
                Write-Warn "$($b.Name): running without DevTools port; skipped restart to apply settings. Enable chrome://inspect/#remote-debugging or pass -AllowRestart (backup path copied to clipboard)."
                continue
            }
            if ($isStillRunning -and $AllowRestart) {
                $relaunchAfter = $true
                try {
                    Get-CimInstance Win32_Process -ErrorAction Stop | Where-Object { $_.ExecutablePath -and ($_.ExecutablePath -eq $b.Exe -or ($b.Dir -and $_.ExecutablePath.StartsWith($b.Dir))) } | ForEach-Object {
                        try { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue } catch { }
                    }
                } catch { Get-Process -Name ([System.IO.Path]::GetFileNameWithoutExtension($b.Exe)) -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue }
                $waitEnd = (Get-Date).AddSeconds(12)
                while ((Get-Date) -lt $waitEnd) {
                    $still = $null
                    try { $still = Get-CimInstance Win32_Process -ErrorAction Stop | Where-Object { $_.ExecutablePath -and ($_.ExecutablePath -eq $b.Exe -or ($b.Dir -and $_.ExecutablePath.StartsWith($b.Dir))) } | Select-Object -First 1 } catch { }
                    if (-not $still) { break }
                    Start-Sleep -Milliseconds 400
                }
            }
            $ep = Start-TempDevToolsBrowser $b $ud "chrome-extension://$($uboInfo.Id)/settings.html"
            if ($ep) { try { $ws = Connect-CdpBrowser $ep } catch { $ws = $null } }
        }

        if (-not $ws) {
            try { Set-Clipboard -Value $BackupPath } catch { }
            Write-Warn "$($b.Name): could not attach DevTools; backup path copied to clipboard ($BackupPath)."
            continue
        }
        $rRes = Invoke-CdpRestoreOnWs $ws $BackupPath $uboInfo.Id
        if ($rRes -eq 'ok') {
            $suffix = if ($ep.Owned) { '' } else { ' (no restart)' }
            Write-Ok "$($b.Name): settings applied$suffix."
            $appliedState[$stampKey] = [ordered]@{ settingsSha = $settingsSha; uboId = $uboInfo.Id; uboVersion = $uboInfo.Version; timestamp = $Stamp }
            [System.IO.File]::WriteAllText($appliedFile, ($appliedState | ConvertTo-Json -Depth 5), $Utf8NoBom)
        } else {
            try { Set-Clipboard -Value $BackupPath } catch { }
            Write-Warn "$($b.Name): settings restore failed ($rRes); backup path copied to clipboard."
        }
        if ($relaunchAfter) {
            Close-CdpEndpoint $ws $ep; $ws = $null; $ep = $null
            Start-Process -FilePath $b.Exe
        }
    } finally {
        Close-CdpEndpoint $ws $ep
    }
}