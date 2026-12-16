#Requires -Version 5.1
# InstalluBlock.ps1 rev 1.11.1
# Installs/updates uBlock Origin for every detected browser (installed and running portable builds).
# Target version = newest published release on github.com/gorhill/uBlock/releases (?per_page=1,
#                  matching InstallWinget.ps1; pass -Stable for /releases/latest). Never downgrades.
# Payload        = newest signed .chromium.crx from GitHub (self-updates via jsDelivr update_url
#                  since 1.75.0); Edge Add-ons CRX (Edge CDN) is the fallback channel.
# Safe to call from tools/Optimize.ps1 ("& $run_script"), -File, dot-source, or irm | iex.
# Programmatically imports RU AdList settings + cloudStorageEnabled (policy/ManagedStorage,
# live CDP, temporary headless CDP when closed, or Windows UI Automation) with no browser restart.
# Budget: a full run completes in under ~20 seconds (single-release API parse, day-cached
# settings, one CRX downloaded at a time, tightened wait loops).
# Modeled on https://github.com/gtumanyan/windows-tools/blob/master/tools/InstalluBlock.ps1

[CmdletBinding()]
param(
    [ValidateSet('All','Edge','Turbo','Brave','Vivaldi','Opera','Yandex','Cent','Chromium','Thorium','Chrome','Firefox','LibreWolf','Waterfox','Floorp','Zen')]
    [string]   $Browser = 'All',
    [string]   $Version,                                   # pin a release tag, e.g. 1.77.4
    [ValidateSet('Auto','GitHub','Edge')]
    [string]   $Channel = 'Auto',                          # payload source: newest GitHub release, then Edge Add-ons
    [Alias('StableOnly')]
    [switch]   $Stable,                                    # pick /releases/latest (stable) instead of ?per_page=1
    [switch]   $Prerelease,                                # alias/override: include prereleases (default, like InstallWinget.ps1)
    [switch]   $RefreshSettings,                           # re-download RU AdList settings even when today's cache exists
    [string[]] $BrowserPath = @(),                         # extra browser exe or folder path(s)
    [string]   $UserDataDir,                               # override User Data dir (for -Browser or missing)
    [bool]     $Cloud = $true,                             # enable userSettings.cloudStorageEnabled
    [bool]     $Portable = $true,                          # include portable / running-process builds
    [bool]     $NoConfirm = $true,                         # silent install: policy where possible, auto-accept CRX on Turbo
    [switch]   $RequireConfirm,                            # leave the browser's Add extension prompt to the user
    [switch]   $ScanOnly,                                  # list detected browsers + User Data and exit 0
    [switch]   $RestoreOnly,                               # only import RU AdList + cloud settings
    [switch]   $SkipRestore,                               # install/update without importing settings
    [switch]   $NoUiAutomation,                            # disable UI Automation fallback (policy/CDP only)
    [int]      $DebugPort = 0,                             # optional live CDP port on 127.0.0.1
    [int]      $WaitSec = 20,                              # seconds to wait for CRX confirmation
    [switch]   $Force,                                     # reinstall/re-import even when already current
    [switch]   $UseCrx,                                    # prefer signed CRX instead of HKLM force-list
    [switch]   $UseStore,                                  # programmatically install via Edge Add-ons UIA
    [switch]   $UseUnpacked,                               # stage unpacked .chromium.zip in InstalluBlock
    [switch]   $NoFallback,                                # Edge Add-ons only: never touch GitHub releases
    [switch]   $Quiet,                                     # single-line updating progress bar + summary
    [string]   $WikiUrl = 'https://github.com/easylist/ruadlist/wiki/RU-Adlist-links'
)

$ErrorActionPreference = 'Stop'
$ProgressPreference    = 'SilentlyContinue'
try { [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12 } catch { }

$EDGE_ID      = 'odfafepnkmbhccpbejgmiehpchacaeak'
$CWS_ID       = 'cjpalhdlnbpafiamejdnhcphjbkeiagm'
$FF_ID        = 'uBlock0@raymondhill.net'
$LEGACY_TYPO  = 'odafepnkmbhccpbejgmiehpchacaeak'          # 31-char typo from rev 1.4.2-1.5.1
$EDGE_FEED    = 'https://edge.microsoft.com/extensionwebstorebase/v1/crx'   # also the Edge CDN update_url (self-updating builds)
$EDGE_API     = 'https://microsoftedge.microsoft.com/addons/getproductdetailsbycrxid/' + $EDGE_ID
$EDGE_STORE   = 'https://microsoftedge.microsoft.com/addons/detail/ublock-origin/' + $EDGE_ID
$EDGE_CRX_URL = $EDGE_FEED + '?' + (@(
    'response=redirect', 'prod=chromiumcrx', 'prodchannel=',
    ('x=id%3D{0}%26installsource%3Dondemand%26uc' -f $EDGE_ID)
) -join '&')
$GH_RELEASES  = 'https://github.com/gorhill/uBlock/releases'
$GH_API_BASE  = 'https://api.github.com/repos/gorhill/uBlock/releases'
$AMO_XPI      = 'https://addons.mozilla.org/firefox/downloads/latest/ublock-origin/latest.xpi'
$UA           = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/142.0.0.0 Safari/537.36'

$ScriptVersion     = '1.11.1'
$script:SelfFile   = {}.File
$script:RunAsFile  = -not [string]::IsNullOrEmpty($script:SelfFile)
$script:ScriptName = if ($script:RunAsFile) { Split-Path $script:SelfFile -Leaf } else { 'InstalluBlock.ps1' }
$script:Timer      = [System.Diagnostics.Stopwatch]::StartNew()
$StageDir         = Join-Path $env:LOCALAPPDATA 'InstalluBlock'
$Utf8NoBom        = New-Object System.Text.UTF8Encoding($false)
$HasInsecureRedir = (Get-Command Invoke-WebRequest).Parameters.ContainsKey('AllowInsecureRedirect')
$IsAdmin          = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)

$script:IsVsCode    = ($Host.Name -eq 'Visual Studio Code Host') -or ($env:TERM_PROGRAM -eq 'vscode') -or (-not [string]::IsNullOrEmpty($env:VSCODE_PID))
$script:ShowWarn    = ($VerbosePreference -ne 'SilentlyContinue') -or ($script:IsVsCode -and -not $Quiet)
$script:BarOpen     = $false
$script:GhRelease   = $null
$script:GhApiFailed = $false
$script:BlindProcs  = New-Object System.Collections.Generic.List[string]
$script:UnpackedDir = $null
$script:EdgeCrx     = $null
$script:EdgeCrxDone = $false
$script:CdpSeq      = 0
$script:EdgeVerChecked = $false
$script:EdgeVer     = $null

$PROC_NAMES = @(
    'turbo','chrome','msedge','brave','vivaldi','opera','browser','thorium','supermium',
    'chromium','cent','centbrowser','iron','slimjet','catsxp',
    'firefox','librewolf','waterfox','floorp','zen'
)

$INSTALL_ROOTS = @(
    $env:ProgramFiles, ${env:ProgramFiles(x86)},
    "$env:LOCALAPPDATA\Programs", "$env:LOCALAPPDATA\Microsoft\WindowsApps",
    "$env:LOCALAPPDATA\Google\Chrome", "$env:LOCALAPPDATA\Microsoft\Edge",
    "$env:LOCALAPPDATA\BraveSoftware", "$env:LOCALAPPDATA\Vivaldi",
    "$env:LOCALAPPDATA\Turbo", "$env:LOCALAPPDATA\CentBrowser",
    "$env:LOCALAPPDATA\Chromium", "$env:LOCALAPPDATA\Thorium",
    "$env:LOCALAPPDATA\Supermium", "$env:LOCALAPPDATA\Yandex",
    "$env:LOCALAPPDATA\Zen Browser"
) | Where-Object { $_ } | ForEach-Object { $_.TrimEnd('\') + '\' }

$BROWSER_DEFS = @(
    @{ Id='edge';      Reg='^Microsoft Edge(\s+(Beta|Dev|Canary))?$'; Exes=@("$env:ProgramFiles\Microsoft\Edge\Application\msedge.exe","${env:ProgramFiles(x86)}\Microsoft\Edge\Application\msedge.exe") },
    @{ Id='turbo';     Reg='^Turbo(\s*Browser)?(\s*\(Portable.*\))?$'; Exes=@("$env:LOCALAPPDATA\Turbo\Application\turbo.exe","$env:ProgramFiles\Turbo\Application\turbo.exe") },
    @{ Id='brave';     Reg='^Brave';                             Exes=@("$env:ProgramFiles\BraveSoftware\Brave-Browser\Application\brave.exe","$env:LOCALAPPDATA\BraveSoftware\Brave-Browser\Application\brave.exe") },
    @{ Id='vivaldi';   Reg='Vivaldi';                            Exes=@("$env:ProgramFiles\Vivaldi\Application\vivaldi.exe","$env:LOCALAPPDATA\Vivaldi\Application\vivaldi.exe") },
    @{ Id='opera';     Reg='^Opera';                             Exes=@("$env:LOCALAPPDATA\Programs\Opera\opera.exe","$env:LOCALAPPDATA\Programs\Opera GX\opera.exe","$env:ProgramFiles\Opera\opera.exe") },
    @{ Id='yandex';    Reg='Yandex';                             Exes=@("$env:LOCALAPPDATA\Yandex\YandexBrowser\Application\browser.exe") },
    @{ Id='cent';      Reg='Cent\s*Browser';                     Exes=@("$env:LOCALAPPDATA\CentBrowser\Application\chrome.exe","$env:ProgramFiles\CentBrowser\Application\chrome.exe","${env:ProgramFiles(x86)}\CentBrowser\Application\chrome.exe") },
    @{ Id='chromium';  Reg='(Chromium|Ungoogled)';               Exes=@("$env:ProgramFiles\Chromium\Application\chrome.exe","$env:LOCALAPPDATA\Chromium\Application\chrome.exe") },
    @{ Id='thorium';   Reg='(Thorium|Supermium)';                Exes=@("$env:LOCALAPPDATA\Thorium\Application\thorium.exe","$env:ProgramFiles\Thorium\Application\thorium.exe","$env:ProgramFiles\Supermium\chrome.exe","$env:LOCALAPPDATA\Supermium\Application\chrome.exe") },
    @{ Id='chrome';    Reg='^Google Chrome$';                    Exes=@("$env:ProgramFiles\Google\Chrome\Application\chrome.exe","${env:ProgramFiles(x86)}\Google\Chrome\Application\chrome.exe") },
    @{ Id='firefox';   Reg='^(Mozilla )?Firefox';                Exes=@("$env:ProgramFiles\Mozilla Firefox\firefox.exe","${env:ProgramFiles(x86)}\Mozilla Firefox\firefox.exe","$env:ProgramFiles\Firefox Developer Edition\firefox.exe","$env:ProgramFiles\Firefox Nightly\firefox.exe") },
    @{ Id='librewolf'; Reg='LibreWolf';                          Exes=@("$env:ProgramFiles\LibreWolf\librewolf.exe") },
    @{ Id='waterfox';  Reg='Waterfox';                           Exes=@("$env:ProgramFiles\Waterfox\waterfox.exe") },
    @{ Id='floorp';    Reg='Floorp';                             Exes=@("$env:ProgramFiles\Ablaze Floorp\floorp.exe") },
    @{ Id='zen';       Reg='Zen Browser';                        Exes=@("$env:ProgramFiles\Zen Browser\zen.exe","$env:LOCALAPPDATA\Zen Browser\zen.exe") }
)

# ---------------- output helpers ----------------
function Close-Bar {
    if ($script:BarOpen) { Write-Host ''; $script:BarOpen = $false }
}

function Write-Step([string]$Msg, [int]$Pct) {
    $p = [math]::Max(0, [math]::Min(100, $Pct))
    $bar = ('#' * [int][math]::Round($p / 5)).PadRight(20, '.')
    if ($Quiet) {
        Write-Host ("`r[{0}] {1,3}%  " -f $bar, $p) -NoNewline
        $script:BarOpen = $true
        if ($p -ge 100) { Write-Host $Msg; $script:BarOpen = $false }
    } else {
        Write-Host ("[{0}] {1,3}%  {2}" -f $bar, $p, $Msg)
    }
}

function Write-Tag([string]$Tag, [string]$Msg, [string]$Color = 'Yellow') {
    Close-Bar
    Write-Host ("{0,-5} {1}" -f $Tag, $Msg) -ForegroundColor $Color
}

function Write-Warn([string]$Msg) {
    # Warnings print only in verbose mode (-Verbose) or during a VS Code run (unless -Quiet).
    if ($script:ShowWarn) { Write-Tag 'WARN' $Msg 'Yellow' }
}

function Finish([int]$Code) {
    # Closing line on every exit path: script name, version, and monotonic elapsed time (exit code is not printed).
    Close-Bar
    $sec = [math]::Round($script:Timer.Elapsed.TotalSeconds, 1)
    # Invariant culture: a ru-RU console formats 96.1 as "96,1" otherwise.
    $secTxt = $sec.ToString('0.0', [Globalization.CultureInfo]::InvariantCulture)
    $color = if ($Code -eq 0) { 'Green' } elseif ($Code -eq 1) { 'Yellow' } else { 'Red' }
    Write-Host ("{0} {1} - {2}s" -f $script:ScriptName, $ScriptVersion, $secTxt) -ForegroundColor $color
    $global:LASTEXITCODE = $Code
    # Exit only when loaded from a .ps1 file (returns cleanly to Optimize.ps1 on "& $run_script");
    # under irm | iex or ScriptBlock::Create, top-level callers execute "return" so the host stays open.
    if ($script:RunAsFile) { exit $Code }
}

# ---------------- version and network helpers ----------------
function ConvertTo-UboVersion([string]$Raw) {
    if ([string]::IsNullOrWhiteSpace($Raw)) { return $null }
    $s = $Raw.Trim().TrimStart('v')
    if ($s -match '^(\d+\.\d+\.\d+)b(\d+)$')       { $s = "$($Matches[1]).$($Matches[2])" }
    elseif ($s -match '^(\d+\.\d+\.\d+)rc(\d+)$')  { $s = "$($Matches[1]).$(100 + [int]$Matches[2])" }
    elseif ($s -match '^(\d+\.\d+\.\d+)(?:\.0)?$') { $s = "$($Matches[1]).9999" }
    try { return [version]$s } catch { return $null }
}

function Get-ManifestVersion($Manifest) {
    # Edge Add-ons stores a date-coded "version" (e.g. 2026.1127.77.4)
    # and the real uBO release in "version_name" (e.g. 1.77.4).
    $vn = [string]$Manifest.version_name
    if ($vn -match '^\s*v?(\d+\.\d+\.\d+(?:(?:b|rc)\d+|\.\d+)?)') { return $Matches[1] }
    return ([string]$Manifest.version).Trim()
}

function Get-RemoteText([string]$Url, [int]$Timeout = 20) {
    $p = @{ Uri = $Url; TimeoutSec = $Timeout; Headers = @{ 'User-Agent' = $UA; 'Accept-Language' = 'ru,en;q=0.8' } }
    if ($PSVersionTable.PSVersion.Major -lt 6) { $p.UseBasicParsing = $true }
    return [string](Invoke-WebRequest @p).Content
}

function Test-CrxFile([string]$Path) {
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return $false }
    if ((Get-Item -LiteralPath $Path).Length -lt 102400) { return $false }
    $buf = New-Object byte[] 4
    $fs = [IO.File]::OpenRead($Path)
    try { $n = $fs.Read($buf, 0, 4) } finally { $fs.Dispose() }
    return ($n -eq 4 -and [Text.Encoding]::ASCII.GetString($buf, 0, 4) -eq 'Cr24')
}

function Save-Package([string]$Url, [string]$OutFile, [switch]$ExpectCrx, [int]$Timeout = 30) {
    if (-not (Test-Path -LiteralPath $StageDir)) { New-Item -ItemType Directory -Path $StageDir -Force | Out-Null }
    $tmp = "$OutFile.part"
    $p = @{ Uri = $Url; OutFile = $tmp; TimeoutSec = $Timeout; Headers = @{ 'User-Agent' = $UA } }
    if ($PSVersionTable.PSVersion.Major -lt 6) { $p.UseBasicParsing = $true }
    if ($HasInsecureRedir) { $p.AllowInsecureRedirect = $true }
    try {
        Invoke-WebRequest @p | Out-Null
        if (-not (Test-Path -LiteralPath $tmp) -or (Get-Item -LiteralPath $tmp).Length -lt 102400) {
            throw 'response too small'
        }
        if ($ExpectCrx -and -not (Test-CrxFile $tmp)) {
            throw 'invalid CRX header (expected Cr24)'
        }
        Move-Item -LiteralPath $tmp -Destination $OutFile -Force
        return $OutFile
    } catch {
        if (Test-Path -LiteralPath $tmp) { Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue }
        throw
    }
}

function Invoke-GitHubApi([string]$Uri, [int]$Timeout = 10) {
    # Match InstallWinget.ps1: use PowerShell's default User-Agent and Accept headers
    # (custom User-Agent/Accept headers triggered HttpClient timeouts on some networks).
    # Only attach Authorization when GITHUB_TOKEN is explicitly provided.
    $p = @{ Uri = $Uri; TimeoutSec = $Timeout }
    if ($env:GITHUB_TOKEN) { $p.Headers = @{ Authorization = "Bearer $($env:GITHUB_TOKEN)" } }
    if ($PSVersionTable.PSVersion.Major -lt 6) { $p.UseBasicParsing = $true }
    return (Invoke-RestMethod @p)
}

function Get-GitHubRelease([string]$Tag) {
    if ($script:GhRelease -and (-not $Tag -or ($script:GhRelease.tag_name -replace '^v','') -eq $Tag)) {
        return $script:GhRelease
    }
    if ($script:GhApiFailed) { return $null }
    $uri = if ($Tag) { "$GH_API_BASE/tags/$Tag" } else { "$GH_API_BASE/latest" }
    try {
        $script:GhRelease = Invoke-GitHubApi $uri 10
        return $script:GhRelease
    } catch {
        $script:GhApiFailed = $true
        if (-not $Tag) {
            # Fallback when GitHub API is unavailable: read /releases/latest redirect tag
            try {
                $p = @{ Uri = "$GH_RELEASES/latest"; MaximumRedirection = 5; TimeoutSec = 8 }
                if ($PSVersionTable.PSVersion.Major -lt 6) { $p.UseBasicParsing = $true }
                $r = Invoke-WebRequest @p
                $final = ''
                try { $final = [string]$r.BaseResponse.ResponseUri.AbsoluteUri } catch { }
                if (-not $final) { try { $final = [string]$r.BaseResponse.RequestMessage.RequestUri.AbsoluteUri } catch { } }
                if ($final -match '/releases/tag/([^/?#]+)') {
                    $script:GhRelease = [pscustomobject]@{ tag_name = [Uri]::UnescapeDataString($Matches[1]); assets = @() }
                    return $script:GhRelease
                }
            } catch { }
        }
        return $null
    }
}

function Test-ReleaseTag([string]$Tag) {
    # A real uBO tag: 1.77.4, 1.77.5rc2, 1.77.5b9 (optional leading v). Anything else
    # (for example the "?xml" declaration from a malformed feed) is rejected.
    if ([string]::IsNullOrWhiteSpace($Tag)) { return $false }
    return ($Tag.Trim().TrimStart('v') -match '^\d+\.\d+\.\d+(?:(?:rc|b)\d+)?$')
}

function Get-MostRecentRelease {
    # Match InstallWinget.ps1 commit 47829b19: parse strictly 1 newest published release.
    #   default -> GET /releases?per_page=1  (newest published, stable or prerelease)
    #   -Stable -> GET /releases/latest      (newest stable release only)
    $wantStable = [bool]$Stable -and (-not $Prerelease)
    # Braces required: '?' is a valid variable-name char in PowerShell strings, so unbraced "$GH_API_BASE?per_page" yields $null.
    $uri = if ($wantStable) { "$GH_API_BASE/latest" } else { "${GH_API_BASE}?per_page=1" }
    try {
        $rel = Invoke-GitHubApi $uri 10
        $one = if ($wantStable) { $rel } else { @($rel)[0] }
        if ($one -and (Test-ReleaseTag ([string]$one.tag_name))) { return $one }
        Write-Warn 'GitHub API returned no valid release tag'
        return $null
    } catch {
        $script:GhApiFailed = $true
        $apiErr = $_.Exception.Message
        if ($wantStable) {
            try {
                $p = @{ Uri = "$GH_RELEASES/latest"; MaximumRedirection = 5; TimeoutSec = 8 }
                if ($PSVersionTable.PSVersion.Major -lt 6) { $p.UseBasicParsing = $true }
                $r = Invoke-WebRequest @p
                $final = ''
                try { $final = [string]$r.BaseResponse.ResponseUri.AbsoluteUri } catch { }
                if (-not $final) { try { $final = [string]$r.BaseResponse.RequestMessage.RequestUri.AbsoluteUri } catch { } }
                if ($final -match '/releases/tag/([^/?#]+)') {
                    $tag = [Uri]::UnescapeDataString($Matches[1])
                    if (Test-ReleaseTag $tag) {
                        Write-Warn ("GitHub API unavailable ({0}) - using /releases/latest redirect: {1}" -f $apiErr, $tag)
                        return [pscustomobject]@{ tag_name = $tag; assets = @(); prerelease = $false }
                    }
                }
            } catch { }
        } else {
            # Rate-limited or offline API: the releases Atom feed needs no auth and is newest-first.
            # Parse only its first entry; take the tag from the /releases/tag/ link.
            try {
                $p = @{ Uri = "$GH_RELEASES.atom"; TimeoutSec = 8 }
                if ($PSVersionTable.PSVersion.Major -lt 6) { $p.UseBasicParsing = $true }
                $raw = [string](Invoke-WebRequest @p).Content
                $xml = [xml]$raw
                $entry = @($xml.feed.entry)[0]
                $href = ''
                if ($entry) { $href = [string](@($entry.link) | Where-Object { $_.href -match '/releases/tag/' } | Select-Object -First 1).href }
                $tag = ''
                if ($href -match '/releases/tag/([^/?#]+)$') { $tag = [Uri]::UnescapeDataString($Matches[1]) }
                if (Test-ReleaseTag $tag) {
                    Write-Warn ("GitHub API unavailable ({0}) - using releases Atom feed: {1}" -f $apiErr, $tag)
                    return [pscustomobject]@{ tag_name = $tag; assets = @(); prerelease = [bool]($tag -match '(?i)(rc|b)\d+$') }
                }
            } catch { }
        }
        Write-Warn ("GitHub releases unavailable: {0}" -f $apiErr)
        return $null
    }
}

function Resolve-TargetVersion {
    if ($Version) {
        if (-not (Test-ReleaseTag $Version)) { throw ("invalid -Version '{0}' (expected e.g. 1.77.4 or 1.77.5rc2)" -f $Version) }
        $pinPre = [bool]($Version -match '(?i)(rc|b)\d+$')
        return [pscustomobject]@{ Version = $Version.Trim().TrimStart('v'); Source = 'pinned'; Pre = $pinPre }
    }
    # 1) Most recent release on GitHub (InstallWinget.ps1 selection): $releases[0].
    if (-not $NoFallback) {
        $rel = Get-MostRecentRelease
        if ($rel -and (Test-ReleaseTag ([string]$rel.tag_name))) {
            $script:Release   = $rel
            $script:GhRelease = $rel
        return [pscustomobject]@{
            Version = ([string]$rel.tag_name) -replace '^v',''
            Source  = $(if ($rel.prerelease) { 'github-rc' } else { 'github' })
            Pre     = [bool]$rel.prerelease
        }
        }
    }
    # 2) Fallback: Edge Add-ons - the listing whose builds self-update from the Edge CDN.
    try {
        $ed = Invoke-RestMethod -Uri $EDGE_API -Headers @{ 'User-Agent' = $UA; 'Accept' = 'application/json' } -TimeoutSec 12
        $ev = ([string]$ed.version).Trim().TrimStart('v')
        if ($ev -match '^\d+\.\d+\.\d+') {
            Write-Warn 'GitHub releases unreachable - using Edge Add-ons version'
            return [pscustomobject]@{ Version = $ev; Source = 'edge'; Pre = $false }
        }
    } catch { }
    return $null
}

function Get-EdgeChannelVersion {
    # Newest build published on the Edge Add-ons channel: the ceiling for the Edge-id build
    # (odfafep...), which only ever publishes stable. Different host, so it costs no
    # GitHub request. Cached for the run.
    if ($script:EdgeVerChecked) { return $script:EdgeVer }
    $script:EdgeVerChecked = $true
    $script:EdgeVer = $null
    try {
        $ed = Invoke-RestMethod -Uri $EDGE_API -Headers @{ 'User-Agent' = $UA; 'Accept' = 'application/json' } -TimeoutSec 5
        $ev = ([string]$ed.version).Trim().TrimStart('v')
        if ($ev -match '^\d+\.\d+\.\d+') { $script:EdgeVer = $ev }
    } catch { }
    return $script:EdgeVer
}

function Get-UpdateChannel($Ubo) {
    # A store-installed build carries update_url in its manifest, and the browser then
    # pulls newer versions from that CDN on its own (Edge Add-ons builds since 1.75).
    if (-not $Ubo -or -not $Ubo.ExtDir) { return 'unknown' }
    $mf = Join-Path $Ubo.ExtDir 'manifest.json'
    if (-not (Test-Path -LiteralPath $mf -PathType Leaf)) { return 'unknown' }
    try {
        $m = Get-Content -LiteralPath $mf -Raw -Encoding UTF8 | ConvertFrom-Json
        $u = [string]$m.update_url
        if (-not $u) { return 'local' }
        # Since 1.75.0 the signed GitHub-release CRX injects this update_url at publish time,
        # so off-store installs also self-update (omaha XML served by the jsDelivr CDN).
        if ($u -match 'cdn\.jsdelivr\.net/gh/gorhill/uBlock|raw\.githubusercontent\.com/gorhill/uBlock') { return 'github-cdn' }
        if ($u -match 'edge\.microsoft\.com') { return 'edge-cdn' }
        if ($u -match 'clients2\.google\.com|update\.googleapis\.com') { return 'cws-cdn' }
        if ($u -match 'addons\.mozilla\.org|clients2\.firefox\.com') { return 'amo-cdn' }
        return 'custom-cdn'
    } catch { return 'unknown' }
}

function Invoke-CdpRequestUpdate($B, [string]$UboId) {
    # Ask the browser to check its own update_url. The browser then downloads and installs the
    # newer build itself - no prompt, no CRX file, no restart. Requires a DevTools port.
    $ep = Find-LiveDevToolsEndpoint $B.UserDataDir $B.MainCmd
    if (-not $ep) { return $false }
    $ws = $null
    try {
        $ws = Connect-CdpBrowser $ep 'uBO update check'
        $tg = Invoke-Cdp $ws 'Target.getTargets' $null $null 6
        $hit = @($tg.targetInfos | Where-Object { [string]$_.url -like "chrome-extension://$UboId/*" } | Select-Object -First 1)
        if ($hit.Count -eq 0) { return $false }
        $sid = [string](Invoke-Cdp $ws 'Target.attachToTarget' @{ targetId = [string]$hit[0].targetId; flatten = $true } $null 6).sessionId
        $null = Invoke-CdpEval $ws $sid "(function(){ try { if (self.chrome && self.chrome.runtime && self.chrome.runtime.requestUpdateCheck) { self.chrome.runtime.requestUpdateCheck().then(function(){}, function(){}); return 'sent'; } return 'unsupported'; } catch(e) { return 'error'; } })()" $true 6
        return $true
    } catch { return $false }
    finally { if ($ws) { Close-CdpEndpoint $ws $ep } }
}

function Get-GitHubAsset([string]$Suffix, [string]$Ver, [switch]$ExpectCrx) {
    if ($NoFallback) { throw 'GitHub releases disabled by -NoFallback' }
    $name = "uBlock0_$Ver$Suffix"
    $out  = Join-Path $StageDir $name
    if ($ExpectCrx -and (Test-CrxFile $out)) { return $out }
    if (-not $ExpectCrx -and (Test-Path -LiteralPath $out -PathType Leaf) -and (Get-Item -LiteralPath $out).Length -ge 102400) { return $out }
    $url = "$GH_RELEASES/download/$Ver/$name"              # gorhill/uBlock tags have no leading "v"
    $rel = Get-GitHubRelease $Ver
    if ($rel -and $rel.assets -and @($rel.assets).Count -gt 0) {
        # Exact asset name first (InstallWinget.ps1 rule), then a suffix match.
        $hit = @($rel.assets | Where-Object { $_.name -eq $name } | Select-Object -First 1)
        if ($hit.Count -eq 0) {
            $hit = @($rel.assets | Where-Object { $_.name -like "*$Suffix" } | Select-Object -First 1)
        }
        if ($hit.Count -eq 0) { throw "could not find asset $name in release $Ver" }
        $url = [string]$hit[0].browser_download_url
        $out = Join-Path $StageDir ([string]$hit[0].name)
    }
    return (Save-Package -Url $url -OutFile $out -ExpectCrx:$ExpectCrx)
}

function Get-EdgeCrx([string]$Ver) {
    if ($script:EdgeCrxDone) { return $script:EdgeCrx }
    $script:EdgeCrxDone = $true
    # Edge Add-ons serves stable builds only; tag the file with the Edge channel version
    # instead of a GitHub prerelease tag (e.g. 1.77.5rc2).
    $edgeVer = Get-EdgeChannelVersion
    $fileVer = if ($edgeVer) { $edgeVer } else { $Ver }
    $out = Join-Path $StageDir "uBlock0_$fileVer.edge.crx"
    if (Test-CrxFile $out) { $script:EdgeCrx = $out; return $out }
    $urls = @($EDGE_CRX_URL, ((@($EDGE_CRX_URL, 'prodversion=142.0.0.0')) -join '&'))
    foreach ($u in $urls) {
        try {
            $script:EdgeCrx = Save-Package -Url $u -OutFile $out -ExpectCrx -Timeout 20
            return $script:EdgeCrx
        } catch { }
    }
    return $null
}

function Get-CrxChannels([string]$Source, [string]$InstalledId) {
    # Ordered channel NAMES for Chromium-family browsers. Downloads are lazy: each channel's
    # CRX is fetched only when its turn comes, so a first-try success never pays for fallbacks.
    #   github  = signed .chromium.crx from the release (self-updates: its manifest carries
    #             update_url -> https://cdn.jsdelivr.net/gh/gorhill/uBlock@master/dist/chromium/update.xml)
    #   edge    = Microsoft Edge Add-ons CRX (self-updates from the Edge CDN update_url)
    # The two CRX builds carry DIFFERENT extension ids: the GitHub one is the Chrome Web Store
    # build (cjpalhd...), the Edge Add-ons one is the Edge build (odfafep...). Only the channel
    # whose id matches the installed build is used, so a second copy of uBlock is never added.
    switch ($Channel) {
        'Edge'   { return @('edge') }
        'GitHub' { return @('github') }
        default  {
            if ($InstalledId -eq $EDGE_ID) { return @('edge') }
            if ($InstalledId -eq $CWS_ID) { return @('github') }
            if ($Source -eq 'edge') { return @('edge') }
            return @('github','edge')
        }
    }
}

function Get-CrxFromChannel([string]$Ch, [string]$Ver) {
    if ($Ch -eq 'github') {
        $p = Get-GitHubAsset '.chromium.crx' $Ver -ExpectCrx
        return [pscustomobject]@{ Path = $p; Channel = 'github'; ExtId = $CWS_ID }
    }
    $p = Get-EdgeCrx $Ver
    if (-not $p) { return $null }
    return [pscustomobject]@{ Path = $p; Channel = 'edge-cdn'; ExtId = $EDGE_ID }
}

function Get-UnpackedBuild([string]$Ver) {
    if ($script:UnpackedDir) { return $script:UnpackedDir }
    $zip = Get-GitHubAsset '.chromium.zip' $Ver
    $tmp = Join-Path $StageDir 'unpacked-chromium'
    if (Test-Path -LiteralPath $tmp) { Remove-Item -LiteralPath $tmp -Recurse -Force }
    Expand-Archive -LiteralPath $zip -DestinationPath $tmp -Force
    # uBlock0_*.chromium.zip wraps files inside a uBlock0.chromium\ subfolder
    $mf = Get-ChildItem -LiteralPath $tmp -Filter 'manifest.json' -File -Recurse -Depth 2 -ErrorAction SilentlyContinue | Select-Object -First 1
    $script:UnpackedDir = if ($mf) { $mf.DirectoryName } else { $tmp }
    return $script:UnpackedDir
}

function Get-JsonSha256([string]$Text) {
    $sha = [Security.Cryptography.SHA256]::Create()
    try {
        return ([BitConverter]::ToString($sha.ComputeHash($Utf8NoBom.GetBytes($Text))) -replace '-','').ToLowerInvariant()
    } finally { $sha.Dispose() }
}

function Get-RuAdlistSettings([bool]$EnableCloud) {
    $cfg = $null; $src = 'wiki'
    try {
        $html = Get-RemoteText $WikiUrl 20
        $m = [regex]::Match($html, 'https://github\.com/user-attachments/files/\d+/uBO(?:_|%5F)Recommend(?:_|%5F)Settings[^"''\s\x3c\x3e)]*\.(?:txt|json)')
        if ($m.Success) {
            $cfgUrl = [Uri]::UnescapeDataString($m.Value)
            $parsed = (Get-RemoteText $cfgUrl 20).Trim() | ConvertFrom-Json
            if ($null -ne $parsed.userSettings -or $null -ne $parsed.selectedFilterLists) { $cfg = $parsed }
        }
    } catch { }
    if (-not $cfg) {
        $src = 'built-in 2026.2 fallback'
        $bit = 'https://raw.githubusercontent.com/dimisa-RUAdList/bitblock-mirror/refs/heads/main/bitblock.txt'
        $cfg = [pscustomobject]@{
            timeStamp = [int64]1767441110582
            version   = '1.70.0'
            userSettings = [pscustomobject]@{
                advancedUserEnabled = $true; alwaysDetachLogger = $false
                externalLists = $bit; importedLists = @($bit)
                popupPanelSections = 31; showIconBadge = $false; userFiltersTrusted = $true
            }
            selectedFilterLists = @(
                'user-filters','ublock-filters','ublock-badware','ublock-privacy',
                'ublock-quick-fixes','ublock-unbreak','easylist','easyprivacy',
                'fanboy-cookiemonster','ublock-cookies-easylist','ublock-annoyances',
                'RUS-0','RUS-1',$bit
            )
            hiddenSettings = [pscustomobject]@{
                filterAuthorMode = $true
                userResourcesLocation = 'https://raw.githubusercontent.com/ryanbr/TwitchAdSolutions/master/vaft/vaft-ublock-origin.js'
            }
            whitelist = @('about-scheme','chrome-extension-scheme','chrome-scheme','edge-scheme','moz-extension-scheme','opera-scheme','vivaldi-scheme','wyciwyg-scheme')
            dynamicFilteringString = "behind-the-scene * * noop`nbehind-the-scene * inline-script noop`nbehind-the-scene * 1p-script noop`nbehind-the-scene * 3p-script noop`nbehind-the-scene * 3p-frame noop`nbehind-the-scene * image noop`nbehind-the-scene * 3p noop"
            urlFilteringString = ''
            hostnameSwitchesString = 'no-large-media: behind-the-scene false'
            userFilters = ''
        }
    }
    if (-not $cfg.PSObject.Properties['timeStamp'] -or $null -eq $cfg.timeStamp) {
        $cfg | Add-Member -NotePropertyName timeStamp -NotePropertyValue ([DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()) -Force
    }
    if ($null -eq $cfg.userSettings) {
        $cfg | Add-Member -NotePropertyName userSettings -NotePropertyValue ([pscustomobject]@{}) -Force
    }
    $cfg.userSettings | Add-Member -NotePropertyName cloudStorageEnabled -NotePropertyValue $EnableCloud -Force
    $pretty  = $cfg | ConvertTo-Json -Depth 40
    $compact = $cfg | ConvertTo-Json -Depth 40 -Compress
    return [pscustomobject]@{
        Source  = $src
        Pretty  = $pretty
        Compact = $compact
        Sha256  = (Get-JsonSha256 $compact)
    }
}

# ---------------- command-line and process discovery ----------------
function Get-CmdSwitch([string]$Cmd, [string]$Name) {
    if (-not $Cmd) { return $null }
    $n = [regex]::Escape($Name)
    if ($Cmd -match ('"--' + $n + '=([^"]+)"'))           { return $Matches[1].Trim() }
    if ($Cmd -match ('(?:^|\s)--' + $n + '="([^"]+)"'))   { return $Matches[1].Trim() }
    if ($Cmd -match ('(?:^|\s)--' + $n + '=(\S+)'))       { return $Matches[1].Trim('"') }
    if ($Cmd -match ('(?:^|\s)--' + $n + '\s+"([^"]+)"')) { return $Matches[1].Trim() }
    return $null
}

function Get-GeckoProfileArg([string]$Cmd) {
    if (-not $Cmd) { return $null }
    if ($Cmd -match '(?:^|\s)--?profile(?:=|\s+)"([^"]+)"') { return $Matches[1].Trim() }
    if ($Cmd -match '(?:^|\s)--?profile(?:=|\s+)(\S+)')     { return $Matches[1].Trim('"') }
    return $null
}

function Resolve-MaybeRelative([string]$Raw, [string]$BaseDir) {
    if ([string]::IsNullOrWhiteSpace($Raw)) { return $null }
    $s = $Raw.Trim().Trim('"')
    if ($s.Length -gt 3) { $s = $s.TrimEnd('\') }
    try {
        if (-not [IO.Path]::IsPathRooted($s)) { $s = Join-Path $BaseDir $s }
        return [IO.Path]::GetFullPath($s)
    } catch { return $null }
}

function Get-ExeFromCommand([string]$Raw) {
    if ([string]::IsNullOrWhiteSpace($Raw)) { return $null }
    $s = $Raw.Trim()
    if ($s -match '^"([^"]+\.exe)"')          { return $Matches[1] }
    if ($s -match '^([^,"]+?\.exe)(?:\s|,|$)') { return $Matches[1].Trim() }
    return $null
}

function Get-RunningBrowserMap {
    # Single CIM query, grouped by executable path so 20+ Chromium child PIDs become 1 target.
    # Inspects BOTH the main process and --type=crashpad-handler children for the real User Data dir.
    $map = @{}
    $cimOk = $false
    try {
        $rows = Get-CimInstance Win32_Process -Property ProcessId,Name,ExecutablePath,CommandLine -ErrorAction Stop
        $cimOk = $true
        foreach ($r in $rows) {
            $base = [IO.Path]::GetFileNameWithoutExtension([string]$r.Name).ToLowerInvariant()
            if ($PROC_NAMES -notcontains $base) { continue }
            $exe = [string]$r.ExecutablePath
            if (-not $exe) {
                if (-not $script:BlindProcs.Contains($base)) { $script:BlindProcs.Add($base) }
                continue
            }
            $key = $exe.ToLowerInvariant()
            $dir = Split-Path $exe -Parent
            if (-not $map.ContainsKey($key)) {
                $map[$key] = @{
                    Exe = $exe; Count = 0; MainCmd = ''; ExplicitUserData = $null
                    LiveUserData = $null; LiveSource = $null; ProfileDir = $null; GeckoProfile = $null
                }
            }
            $e = $map[$key]
            $e.Count++
            $cmd = [string]$r.CommandLine
            if (-not $cmd) { continue }
            $isChild = ($cmd -match '(?:^|\s)"?--type=') -or ($cmd -match '(?:^|\s)-contentproc(?:\s|$)')
            if (-not $isChild) {
                if (-not $e.MainCmd -or $cmd -match '--user-data-dir') { $e.MainCmd = $cmd }
                $ud = Resolve-MaybeRelative (Get-CmdSwitch $cmd 'user-data-dir') $dir
                if ($ud) { $e.ExplicitUserData = $ud; $e.LiveUserData = $ud; $e.LiveSource = 'cmdline' }
                $pd = Get-CmdSwitch $cmd 'profile-directory'
                if ($pd) { $e.ProfileDir = $pd }
                $gp = Resolve-MaybeRelative (Get-GeckoProfileArg $cmd) $dir
                if ($gp) { $e.GeckoProfile = $gp }
            } elseif (-not $e.LiveUserData) {
                $src = if ($cmd -match 'crashpad-handler') { 'crashpad' } else { 'child-cmd' }
                $ud = Resolve-MaybeRelative (Get-CmdSwitch $cmd 'user-data-dir') $dir
                if (-not $ud) { $ud = Resolve-MaybeRelative (Get-CmdSwitch $cmd 'metrics-dir') $dir }
                if (-not $ud) {
                    $db = Resolve-MaybeRelative (Get-CmdSwitch $cmd 'database') $dir
                    if ($db -and (Split-Path $db -Leaf) -ieq 'Crashpad') { $ud = Split-Path $db -Parent }
                }
                if ($ud) { $e.LiveUserData = $ud; $e.LiveSource = $src }
            }
        }
    } catch { }
    if (-not $cimOk) {
        foreach ($p in (Get-Process -ErrorAction SilentlyContinue)) {
            $base = $p.ProcessName.ToLowerInvariant()
            if ($PROC_NAMES -notcontains $base) { continue }
            $exe = $null
            try { $exe = $p.Path } catch { }
            if (-not $exe) {
                if (-not $script:BlindProcs.Contains($base)) { $script:BlindProcs.Add($base) }
                continue
            }
            $key = $exe.ToLowerInvariant()
            if (-not $map.ContainsKey($key)) {
                $map[$key] = @{
                    Exe = $exe; Count = 0; MainCmd = ''; ExplicitUserData = $null
                    LiveUserData = $null; LiveSource = $null; ProfileDir = $null; GeckoProfile = $null
                }
            }
            $map[$key].Count++
        }
    }
    return $map
}

function Resolve-BrowserIdentity([string]$ExePath) {
    if (-not $ExePath -or -not (Test-Path -LiteralPath $ExePath -PathType Leaf)) { return $null }
    $dir    = Split-Path $ExePath -Parent
    $parent = Split-Path $dir -Parent
    $file   = [IO.Path]::GetFileName($ExePath).ToLowerInvariant()
    $base   = [IO.Path]::GetFileNameWithoutExtension($file)
    if ($PROC_NAMES -notcontains $base) { return $null }   # ignore setup/updater/webview2/helper exes
    $vi = $null; try { $vi = (Get-Item -LiteralPath $ExePath).VersionInfo } catch { }
    $prod = if ($vi -and $vi.ProductName) { [string]$vi.ProductName } else { '' }
    $comp = if ($vi -and $vi.CompanyName) { [string]$vi.CompanyName } else { '' }
    $desc = if ($vi -and $vi.FileDescription) { [string]$vi.FileDescription } else { '' }
    $ver  = if ($vi -and $vi.ProductVersion) { [string]$vi.ProductVersion } elseif ($vi -and $vi.FileVersion) { [string]$vi.FileVersion } else { 'unknown' }
    $maj  = if ($ver -match '^(\d+)\.') { [int]$Matches[1] } else { 0 }
    $meta = "$prod | $comp | $desc"

    $inStd = $false
    foreach ($r in $INSTALL_ROOTS) {
        if ($ExePath.StartsWith($r, [StringComparison]::OrdinalIgnoreCase)) { $inStd = $true; break }
    }
    $hasMarker = (Test-Path -LiteralPath (Join-Path $dir '.portable')) -or
                 (Test-Path -LiteralPath (Join-Path $dir 'cb_config.ini')) -or
                 (Test-Path -LiteralPath (Join-Path $dir 'stp.viv')) -or
                 (Test-Path -LiteralPath (Join-Path $dir 'User Data')) -or
                 (Test-Path -LiteralPath (Join-Path $dir 'Data\profile')) -or
                 ($parent -and (Test-Path -LiteralPath (Join-Path $parent '.portable'))) -or
                 ($parent -and (Test-Path -LiteralPath (Join-Path $parent 'stp.viv'))) -or
                 ($ExePath -match '(?i)portable')
    $mode = if ($hasMarker -or -not $inStd) { 'Portable' } else { 'Installed' }

    # Turbo Browser and other Chromium forks ship chrome.dll / chrome_elf.dll (in root or version subdir).
    $isCr = (Test-Path -LiteralPath (Join-Path $dir 'chrome.dll')) -or
            (Test-Path -LiteralPath (Join-Path $dir 'chrome_elf.dll')) -or
            (Test-Path -LiteralPath (Join-Path $dir 'icudtl.dat')) -or
            (Test-Path -LiteralPath (Join-Path $dir 'resources.pak')) -or
            [bool](Get-ChildItem -LiteralPath $dir -Directory -ErrorAction SilentlyContinue | Where-Object {
                (Test-Path -LiteralPath (Join-Path $_.FullName 'chrome.dll')) -or
                (Test-Path -LiteralPath (Join-Path $_.FullName 'chrome_elf.dll'))
            } | Select-Object -First 1)

    # Turbo strips chrome://policy (tbrowser/Turbo-Browser#724), so PolicyKey is $null.
    # Require Chromium layout/metadata so unrelated turbo.exe tools (e.g. Turborepo) are ignored.
    if (($file -eq 'turbo.exe' -and ($isCr -or $meta -match '(?i)turbo\s*browser|chromium' -or (Test-Path -LiteralPath (Join-Path $dir '.portable')))) -or
        ($file -eq 'chrome.exe' -and ($meta -match '(?i)\bturbo\s*browser\b' -or $ExePath -match '(?i)\\turbo(?:[\s_-]|\\)'))) {
        return @{ Id='turbo'; Name='Turbo Browser'; Engine='Chromium'; PolicyKey=$null; Version=$ver; Major=$maj; Mode=$mode }
    }
    if ((Test-Path -LiteralPath (Join-Path $dir 'cb_config.ini')) -or (Test-Path -LiteralPath (Join-Path $dir 'centbrowserupdater.exe')) -or $meta -match '(?i)cent\s*(browser|studio)' -or $ExePath -match '(?i)cent\s*browser') {
        return @{ Id='cent'; Name='Cent Browser'; Engine='Chromium'; PolicyKey=$null; Version=$ver; Major=$maj; Mode=$mode }
    }
    if ($file -eq 'librewolf.exe' -or $meta -match '(?i)librewolf') { return @{ Id='librewolf'; Name='LibreWolf'; Engine='Gecko'; PolicyKey=$null; Version=$ver; Major=$maj; Mode=$mode } }
    if ($file -eq 'waterfox.exe'  -or $meta -match '(?i)waterfox')  { return @{ Id='waterfox';  Name='Waterfox';  Engine='Gecko'; PolicyKey=$null; Version=$ver; Major=$maj; Mode=$mode } }
    if ($file -eq 'floorp.exe'    -or $meta -match '(?i)floorp')    { return @{ Id='floorp';    Name='Floorp';    Engine='Gecko'; PolicyKey=$null; Version=$ver; Major=$maj; Mode=$mode } }
    if ($file -eq 'zen.exe'       -or $meta -match '(?i)\bzen\b')   { return @{ Id='zen';       Name='Zen Browser'; Engine='Gecko'; PolicyKey=$null; Version=$ver; Major=$maj; Mode=$mode } }
    if ($file -eq 'firefox.exe'   -or $meta -match '(?i)firefox')   { return @{ Id='firefox';   Name='Mozilla Firefox'; Engine='Gecko'; PolicyKey=$null; Version=$ver; Major=$maj; Mode=$mode } }
    if ($file -eq 'msedge.exe') { return @{ Id='edge'; Name='Microsoft Edge'; Engine='Chromium'; PolicyKey='Microsoft\Edge'; Version=$ver; Major=$maj; Mode=$mode } }
    if ($file -eq 'brave.exe'     -or $meta -match '(?i)\bbrave\b') { return @{ Id='brave'; Name='Brave'; Engine='Chromium'; PolicyKey='BraveSoftware\Brave'; Version=$ver; Major=$maj; Mode=$mode } }
    if ($file -eq 'vivaldi.exe'   -or $meta -match '(?i)vivaldi')   { return @{ Id='vivaldi'; Name='Vivaldi'; Engine='Chromium'; PolicyKey='Vivaldi'; Version=$ver; Major=$maj; Mode=$mode } }
    if ($file -eq 'opera.exe'     -or $meta -match '(?i)\bopera\b') {
        $on = if ($ExePath -match '(?i)opera\s*gx') { 'Opera GX' } else { 'Opera' }
        return @{ Id='opera'; Name=$on; Engine='Chromium'; PolicyKey=$null; Version=$ver; Major=$maj; Mode=$mode }
    }
    if ($meta -match '(?i)yandex' -or $ExePath -match '(?i)yandexbrowser') { return @{ Id='yandex'; Name='Yandex Browser'; Engine='Chromium'; PolicyKey=$null; Version=$ver; Major=$maj; Mode=$mode } }
    if ($file -in @('thorium.exe','supermium.exe') -or $meta -match '(?i)thorium|supermium' -or $ExePath -match '(?i)thorium|supermium') {
        $tn = if ($meta -match '(?i)supermium' -or $ExePath -match '(?i)supermium') { 'Supermium' } else { 'Thorium' }
        return @{ Id='thorium'; Name=$tn; Engine='Chromium'; PolicyKey=$null; Version=$ver; Major=$maj; Mode=$mode }
    }
    if ($comp -match '(?i)google' -or $prod -match '(?i)^google chrome' -or $ExePath -match '(?i)\\google\\chrome\\') {
        return @{ Id='chrome'; Name='Google Chrome'; Engine='Chromium'; PolicyKey='Google\Chrome'; Version=$ver; Major=$maj; Mode=$mode }
    }
    if ($isCr -or $meta -match '(?i)chromium|iron|slimjet|catsxp|cromite|helium') {
        $cn = if ($prod -and $prod -notmatch '(?i)^chrome$') { $prod } else { 'Chromium' }
        return @{ Id='chromium'; Name=$cn; Engine='Chromium'; PolicyKey='Chromium'; Version=$ver; Major=$maj; Mode=$mode }
    }
    return $null
}

# ---------------- User Data, profile, and uBO detection ----------------
function Test-ChromiumUserData([string]$Path) {
    if ([string]::IsNullOrWhiteSpace($Path)) { return $false }
    if (-not (Test-Path -LiteralPath $Path -PathType Container)) { return $false }
    foreach ($m in @('Local State','Default\Preferences','Default\Secure Preferences','Default','lockfile','Preferences')) {
        if (Test-Path -LiteralPath (Join-Path $Path $m)) { return $true }
    }
    return $false
}

function Select-BestUserData([string[]]$Candidates, [bool]$PreferLocked) {
    $valid = New-Object System.Collections.Generic.List[string]
    $seen  = @{}
    foreach ($c in $Candidates) {
        if (-not $c) { continue }
        $k = $c.TrimEnd('\').ToLowerInvariant()
        if ($seen.ContainsKey($k)) { continue }
        $seen[$k] = $true
        if (Test-ChromiumUserData $c) { $valid.Add($c) }
    }
    if ($valid.Count -eq 0) { return $null }
    if ($PreferLocked) {
        foreach ($v in $valid) {
            if (Test-Path -LiteralPath (Join-Path $v 'lockfile')) { return $v }
        }
    }
    return $valid[0]
}

function Find-ChromiumUserData([string]$Id, [string]$ExeDir, $RunInfo, [string]$Override, [string]$Mode) {
    # Never falls back to $ExeDir: Chromium stores extensions under (User Data)\(Profile)\Extensions.
    if ($Override -and (Test-Path -LiteralPath $Override -PathType Container)) {
        return @{ Path = [IO.Path]::GetFullPath($Override); Source = 'param' }
    }
    if ($RunInfo -and $RunInfo.LiveUserData -and (Test-Path -LiteralPath $RunInfo.LiveUserData -PathType Container)) {
        return @{ Path = $RunInfo.LiveUserData; Source = $RunInfo.LiveSource }
    }
    $isRun  = [bool]$RunInfo
    $leaf   = Split-Path $ExeDir -Leaf
    $parent = Split-Path $ExeDir -Parent
    $isSub  = $leaf -match '^(?i)(Application|App|bin|Chrome-bin|Chromium-bin|Brave-bin|core|\d+\.\d+\.\d+\.\d+)$'
    $subNames = @('User Data','UserData','Data\profile','Data\Profiles','data','profile\data','profile')

    $rel = New-Object System.Collections.Generic.List[string]
    foreach ($s in $subNames) { $rel.Add((Join-Path $ExeDir $s)) }
    if ($parent -and $parent -ne [IO.Path]::GetPathRoot($parent)) {
        if ($isSub -or (Test-Path -LiteralPath (Join-Path $parent '.portable'))) {
            foreach ($s in $subNames) { $rel.Add((Join-Path $parent $s)) }
        }
        $grand = Split-Path $parent -Parent
        if ($grand -and $grand -ne [IO.Path]::GetPathRoot($grand) -and ((Split-Path $parent -Leaf) -match '^(?i)(App|Application)$')) {
            foreach ($s in @('Data\profile','Data\Profiles','User Data','UserData','data')) { $rel.Add((Join-Path $grand $s)) }
        }
    }
    $hit = Select-BestUserData $rel.ToArray() $isRun
    if ($hit) { return @{ Path = $hit; Source = $(if ($Mode -eq 'Portable') { 'portable-dir' } else { 'app-layout' }) } }

    # Shallow Local State probe (depth 2) for non-standard portable subfolders
    $probeRoots = @($ExeDir)
    if ($isSub -and $parent -and $parent -ne [IO.Path]::GetPathRoot($parent)) { $probeRoots += $parent }
    $found = New-Object System.Collections.Generic.List[string]
    foreach ($pr in $probeRoots) {
        foreach ($ls in @(Get-ChildItem -LiteralPath $pr -Filter 'Local State' -File -Recurse -Depth 2 -ErrorAction SilentlyContinue)) {
            if ($ls.DirectoryName -ine $ExeDir) { $found.Add($ls.DirectoryName) }
        }
    }
    $hit = Select-BestUserData $found.ToArray() $isRun
    if ($hit) { return @{ Path = $hit; Source = 'local-state' } }

    # Standard AppData locations (also covers Turbo extracted without .portable)
    $std = New-Object System.Collections.Generic.List[string]
    switch ($Id) {
        'turbo' {
            foreach ($p in @("$env:LOCALAPPDATA\Turbo\User Data","$env:LOCALAPPDATA\TurboBrowser\User Data","$env:LOCALAPPDATA\Turbo Browser\User Data","$env:APPDATA\Turbo\User Data")) { $std.Add($p) }
            foreach ($d in @(Get-ChildItem -LiteralPath $env:LOCALAPPDATA -Directory -Filter '*Turbo*' -ErrorAction SilentlyContinue)) {
                $std.Add((Join-Path $d.FullName 'User Data')); $std.Add((Join-Path $d.FullName 'UserData'))
            }
        }
        'edge'     { $std.Add("$env:LOCALAPPDATA\Microsoft\Edge\User Data") }
        'chrome'   { $std.Add("$env:LOCALAPPDATA\Google\Chrome\User Data") }
        'brave'    { $std.Add("$env:LOCALAPPDATA\BraveSoftware\Brave-Browser\User Data") }
        'vivaldi'  { $std.Add("$env:LOCALAPPDATA\Vivaldi\User Data") }
        'cent'     { $std.Add("$env:LOCALAPPDATA\CentBrowser\User Data") }
        'chromium' { $std.Add("$env:LOCALAPPDATA\Chromium\User Data") }
        'thorium'  { $std.Add("$env:LOCALAPPDATA\Thorium\User Data"); $std.Add("$env:LOCALAPPDATA\Supermium\User Data") }
        'yandex'   { $std.Add("$env:LOCALAPPDATA\Yandex\YandexBrowser\User Data") }
        'opera'    {
            if ($ExeDir -match '(?i)opera\s*gx') {
                $std.Add("$env:APPDATA\Opera Software\Opera GX Stable"); $std.Add("$env:APPDATA\Opera Software\Opera Stable")
            } else {
                $std.Add("$env:APPDATA\Opera Software\Opera Stable"); $std.Add("$env:APPDATA\Opera Software\Opera GX Stable")
            }
        }
    }
    $hit = Select-BestUserData $std.ToArray() $isRun
    if ($hit) { return @{ Path = $hit; Source = 'appdata' } }
    return $null
}

function Get-ChromiumProfiles([string]$UdDir, [string]$Preferred) {
    $list = New-Object System.Collections.Generic.List[string]
    $seen = @{}
    $add = {
        param([string]$p)
        if (-not $p -or -not (Test-Path -LiteralPath $p -PathType Container)) { return }
        $k = $p.TrimEnd('\').ToLowerInvariant()
        if (-not $seen.ContainsKey($k)) { $seen[$k] = $true; $list.Add($p) }
    }
    if ($Preferred) { . $add (Join-Path $UdDir $Preferred) }
    . $add (Join-Path $UdDir 'Default')
    foreach ($d in @(Get-ChildItem -LiteralPath $UdDir -Directory -Filter 'Profile *' -ErrorAction SilentlyContinue)) {
        . $add $d.FullName
    }
    $ls = Join-Path $UdDir 'Local State'
    if (Test-Path -LiteralPath $ls -PathType Leaf) {
        try {
            $lsObj = Get-Content -LiteralPath $ls -Raw -Encoding UTF8 | ConvertFrom-Json
            if ($lsObj.profile -and $lsObj.profile.info_cache) {
                foreach ($prop in $lsObj.profile.info_cache.PSObject.Properties) {
                    if ($prop.Name -notin @('System Profile','Guest Profile')) { . $add (Join-Path $UdDir $prop.Name) }
                }
            }
        } catch { }
    }
    if ($list.Count -eq 0 -and (Test-Path -LiteralPath (Join-Path $UdDir 'Preferences') -PathType Leaf)) {
        . $add $UdDir                                      # flat Opera profile layout
    }
    return $list.ToArray()
}

function Get-PrefExtensionEntries([string]$Json) {
    $out = New-Object System.Collections.Generic.List[object]
    if ($PSVersionTable.PSVersion.Major -ge 6) {
        $obj = $Json | ConvertFrom-Json -AsHashtable
        $s = if ($obj -and $obj['extensions']) { $obj['extensions']['settings'] } else { $null }
        if ($s -is [System.Collections.IDictionary]) {
            foreach ($k in $s.Keys) {
                $v = $s[$k]
                if ($v -is [System.Collections.IDictionary] -and $v['path']) {
                    $out.Add([pscustomobject]@{ Id = [string]$k; Path = [string]$v['path'] })
                }
            }
        }
    } else {
        $obj = $Json | ConvertFrom-Json
        if ($obj -and $obj.extensions -and $obj.extensions.settings) {
            foreach ($prop in $obj.extensions.settings.PSObject.Properties) {
                if ($prop.Value -and $prop.Value.path) {
                    $out.Add([pscustomobject]@{ Id = [string]$prop.Name; Path = [string]$prop.Value.path })
                }
            }
        }
    }
    return $out.ToArray()
}

function Find-InstalledChromiumUbo([string]$UdDir, [string]$Preferred) {
    if (-not $UdDir -or -not (Test-Path -LiteralPath $UdDir -PathType Container)) { return $null }
    $best = $null; $bestVer = $null
    foreach ($profDir in @(Get-ChromiumProfiles $UdDir $Preferred)) {
        $profName = Split-Path $profDir -Leaf
        $extRoot  = Join-Path $profDir 'Extensions'
        if (Test-Path -LiteralPath $extRoot -PathType Container) {
            foreach ($idDir in @(Get-ChildItem -LiteralPath $extRoot -Directory -ErrorAction SilentlyContinue)) {
                foreach ($verDir in @(Get-ChildItem -LiteralPath $idDir.FullName -Directory -ErrorAction SilentlyContinue)) {
                    $mf = Join-Path $verDir.FullName 'manifest.json'
                    if (-not (Test-Path -LiteralPath $mf -PathType Leaf)) { continue }
                    try {
                        $m = Get-Content -LiteralPath $mf -Raw -Encoding UTF8 | ConvertFrom-Json
                        $isUbo = ($idDir.Name -in @($EDGE_ID, $CWS_ID)) -or
                                 ([string]$m.name -in @('uBlock Origin','uBlock Origin development build'))
                        if (-not $isUbo) { continue }
                        $vStr = Get-ManifestVersion $m
                        $vObj = ConvertTo-UboVersion $vStr
                        if ($null -eq $best -or ($vObj -and (-not $bestVer -or $vObj -gt $bestVer))) {
                            $bestVer = $vObj
                            $best = [pscustomobject]@{
                                Id = $idDir.Name; Version = $vStr; Profile = $profName
                                ProfilePath = $profDir; IsFlatProfile = ($profDir.TrimEnd('\') -ieq $UdDir.TrimEnd('\'))
                                ExtDir = $verDir.FullName; ManifestTimeUtc = (Get-Item -LiteralPath $mf).LastWriteTimeUtc
                                IsUnpacked = $false; UnpackedPath = $null
                            }
                        }
                    } catch { }
                }
            }
        }
        foreach ($pfName in @('Preferences','Secure Preferences')) {
            $pf = Join-Path $profDir $pfName
            if (-not (Test-Path -LiteralPath $pf -PathType Leaf)) { continue }
            try {
                foreach ($e in @(Get-PrefExtensionEntries (Get-Content -LiteralPath $pf -Raw -Encoding UTF8))) {
                    if (-not [IO.Path]::IsPathRooted($e.Path)) { continue }
                    if ($e.Path.StartsWith($extRoot.TrimEnd('\') + '\', [StringComparison]::OrdinalIgnoreCase)) { continue }
                    $mf = Join-Path $e.Path 'manifest.json'
                    if (-not (Test-Path -LiteralPath $mf -PathType Leaf)) { continue }
                    $m = Get-Content -LiteralPath $mf -Raw -Encoding UTF8 | ConvertFrom-Json
                    if ([string]$m.name -notin @('uBlock Origin','uBlock Origin development build')) { continue }
                    $vStr = Get-ManifestVersion $m
                    $vObj = ConvertTo-UboVersion $vStr
                    if ($null -eq $best -or ($vObj -and (-not $bestVer -or $vObj -gt $bestVer))) {
                        $bestVer = $vObj
                        $best = [pscustomobject]@{
                            Id = $e.Id; Version = $vStr; Profile = $profName
                            ProfilePath = $profDir; IsFlatProfile = ($profDir.TrimEnd('\') -ieq $UdDir.TrimEnd('\'))
                            ExtDir = $e.Path; ManifestTimeUtc = (Get-Item -LiteralPath $mf).LastWriteTimeUtc
                            IsUnpacked = $true; UnpackedPath = $e.Path
                        }
                    }
                }
            } catch { }
        }
    }
    return $best
}

function Find-GeckoProfiles([string]$Id, [string]$ExeDir, $RunInfo, [string]$Mode) {
    $out = New-Object System.Collections.Generic.List[string]
    if ($RunInfo -and $RunInfo.GeckoProfile -and (Test-Path -LiteralPath $RunInfo.GeckoProfile -PathType Container)) {
        $out.Add($RunInfo.GeckoProfile)
        return @{ Profiles = $out.ToArray(); Source = 'cmdline' }
    }
    $parent = Split-Path $ExeDir -Parent
    $grand  = if ($parent) { Split-Path $parent -Parent } else { $null }
    $direct = @((Join-Path $ExeDir 'Data\profile'), (Join-Path $ExeDir 'profile'))
    if ($parent) { $direct += @((Join-Path $parent 'Data\profile'), (Join-Path $parent 'profile')) }
    if ($grand)  { $direct += @((Join-Path $grand 'Data\profile')) }   # PortableApps: App\Firefox64\firefox.exe
    foreach ($d in $direct) {
        if ((Test-Path -LiteralPath (Join-Path $d 'prefs.js')) -or (Test-Path -LiteralPath (Join-Path $d 'extensions.json'))) {
            $out.Add($d)
        }
    }
    if ($out.Count -gt 0) { return @{ Profiles = $out.ToArray(); Source = 'portable-dir' } }
    if ($Mode -eq 'Portable') {
        foreach ($r in @((Join-Path $ExeDir 'Profiles'), $(if ($parent) { Join-Path $parent 'Profiles' }))) {
            if ($r -and (Test-Path -LiteralPath $r -PathType Container)) {
                foreach ($sub in @(Get-ChildItem -LiteralPath $r -Directory -ErrorAction SilentlyContinue)) { $out.Add($sub.FullName) }
            }
        }
        if ($out.Count -gt 0) { return @{ Profiles = $out.ToArray(); Source = 'portable-dir' } }
    }
    $appRoot = switch ($Id) {
        'librewolf' { "$env:APPDATA\librewolf\Profiles" }
        'waterfox'  { "$env:APPDATA\Waterfox\Profiles" }
        'floorp'    { "$env:APPDATA\Floorp\Profiles" }
        'zen'       { "$env:APPDATA\zen\Profiles" }
        default     { "$env:APPDATA\Mozilla\Firefox\Profiles" }
    }
    if (Test-Path -LiteralPath $appRoot -PathType Container) {
        foreach ($sub in @(Get-ChildItem -LiteralPath $appRoot -Directory -ErrorAction SilentlyContinue)) { $out.Add($sub.FullName) }
        if ($out.Count -gt 0) { return @{ Profiles = $out.ToArray(); Source = 'appdata' } }
    }
    return @{ Profiles = @(); Source = 'none' }
}

function Find-InstalledGeckoUbo([string[]]$Profiles) {
    $best = $null; $bestVer = $null
    foreach ($profDir in $Profiles) {
        $ej = Join-Path $profDir 'extensions.json'
        if (-not (Test-Path -LiteralPath $ej -PathType Leaf)) { continue }
        try {
            $data = Get-Content -LiteralPath $ej -Raw -Encoding UTF8 | ConvertFrom-Json
            foreach ($a in @($data.addons)) {
                if ($a.id -eq $FF_ID -and $a.active -ne $false) {
                    $vStr = [string]$a.version
                    $vObj = ConvertTo-UboVersion $vStr
                    if ($null -eq $best -or ($vObj -and (-not $bestVer -or $vObj -gt $bestVer))) {
                        $bestVer = $vObj
                        $best = [pscustomobject]@{ Id = $FF_ID; Version = $vStr; Profile = (Split-Path $profDir -Leaf); IsUnpacked = $false; UnpackedPath = $null }
                    }
                }
            }
        } catch { }
    }
    return $best
}

# ---------------- policy and install helpers ----------------
function Set-RegKey([string]$Path) {
    # Guarded so New-Item -Force never wipes an existing registry key and its values.
    if (-not (Test-Path -LiteralPath $Path)) { New-Item -Path $Path -Force | Out-Null }
}

function Get-JsonMember($Parent, [string]$Name) {
    $prop = $Parent.PSObject.Properties[$Name]
    if (-not $prop -or $null -eq $prop.Value) {
        $child = [pscustomobject]@{}
        $Parent | Add-Member -NotePropertyName $Name -NotePropertyValue $child -Force
        return $child
    }
    return $prop.Value
}

function Set-ChromiumPolicy([string]$PolicyKey, [string]$AdminJson, [string[]]$ExtraIds, [bool]$WriteForceList, [string]$Hive = 'HKLM') {
    $root = "${Hive}:\SOFTWARE\Policies\$PolicyKey"
    Set-RegKey $root
    $rk = Get-Item -LiteralPath $root
    if ($Hive -eq 'HKLM') {
        # Clean up the invalid REG_MULTI_SZ value written by rev 1.5.1 if present
        if ($null -ne $rk.GetValue('ExtensionInstallForcelist')) {
            Remove-ItemProperty -LiteralPath $root -Name 'ExtensionInstallForcelist' -ErrorAction SilentlyContinue
        }
        if ($null -eq $rk.GetValue('ExtensionManifestV2Availability')) {
            New-ItemProperty -LiteralPath $root -Name 'ExtensionManifestV2Availability' -Value 2 -PropertyType DWord -Force | Out-Null
        }
    }
    if ($WriteForceList) {
        $flKey = Join-Path $root 'ExtensionInstallForcelist'
        Set-RegKey $flKey
        $entry = "$EDGE_ID;$EDGE_FEED"
        $props = Get-ItemProperty -LiteralPath $flKey -ErrorAction SilentlyContinue
        $max = 0; $exists = $false
        if ($props) {
            foreach ($p in $props.PSObject.Properties) {
                if ($p.Name -like 'PS*') { continue }
                $val = [string]$p.Value
                if ($val -like "$LEGACY_TYPO*") {
                    Remove-ItemProperty -LiteralPath $flKey -Name $p.Name -ErrorAction SilentlyContinue
                    continue
                }
                if ($val -eq $entry -or $val -like "$EDGE_ID;*") { $exists = $true }
                $n = 0
                if ([int]::TryParse($p.Name, [ref]$n) -and $n -gt $max) { $max = $n }
            }
        }
        if (-not $exists) {
            New-ItemProperty -LiteralPath $flKey -Name ([string]($max + 1)) -Value $entry -PropertyType String -Force | Out-Null
        }
    }
    if ($AdminJson) {
        $ids = @($EDGE_ID) + @($ExtraIds | Where-Object { $_ }) | Select-Object -Unique
        foreach ($id in $ids) {
            $pk = Join-Path $root "3rdparty\extensions\$id\policy"
            Set-RegKey $pk
            New-ItemProperty -LiteralPath $pk -Name 'adminSettings' -Value $AdminJson -PropertyType String -Force | Out-Null
        }
    }
    $typoKey = Join-Path $root "3rdparty\extensions\$LEGACY_TYPO"
    if (Test-Path -LiteralPath $typoKey) { Remove-Item -LiteralPath $typoKey -Recurse -Force -ErrorAction SilentlyContinue }
}

function Set-ChromiumAdminSettingsHkcu([string]$PolicyKey, [string]$AdminJson, [string[]]$ExtraIds) {
    # HKCU\SOFTWARE\Policies is writable for some accounts without elevation and restricted for standard users.
    try {
        Set-ChromiumPolicy $PolicyKey $AdminJson $ExtraIds $false 'HKCU'
        return $true
    } catch { return $false }
}

function Test-AdminSettingsPresent($B) {
    if ($B.Engine -eq 'Gecko') {
        $pf = Join-Path $B.Dir 'distribution\policies.json'
        if (Test-Path -LiteralPath $pf -PathType Leaf) {
            try {
                $raw = Get-Content -LiteralPath $pf -Raw -Encoding UTF8
                if ($raw -match 'adminSettings' -and $raw -match [regex]::Escape($FF_ID)) { return $true }
            } catch { }
        }
        $ms = [Microsoft.Win32.Registry]::GetValue("HKEY_CURRENT_USER\SOFTWARE\Mozilla\ManagedStorage\$FF_ID", '', $null)
        if ($ms -and (Test-Path -LiteralPath ([string]$ms) -PathType Leaf)) { return $true }
        return $false
    }
    if (-not $B.PolicyKey) { return $false }
    $id = if ($B.UboId) { $B.UboId } else { $EDGE_ID }
    foreach ($h in @('HKLM','HKCU')) {
        $pk = "${h}:\SOFTWARE\Policies\$($B.PolicyKey)\3rdparty\extensions\$id\policy"
        if (Test-Path -LiteralPath $pk) {
            $v = (Get-ItemProperty -LiteralPath $pk -Name 'adminSettings' -ErrorAction SilentlyContinue).adminSettings
            if ($v) { return $true }
        }
    }
    return $false
}

function Sync-UnpackedDir([string]$Src, [string]$Dst) {
    if (-not (Test-Path -LiteralPath $Dst)) { New-Item -ItemType Directory -Path $Dst -Force | Out-Null }
    $srcNames = @(Get-ChildItem -LiteralPath $Src -Force | Select-Object -ExpandProperty Name)
    foreach ($item in @(Get-ChildItem -LiteralPath $Dst -Force -ErrorAction SilentlyContinue)) {
        if ($srcNames -notcontains $item.Name) {
            Remove-Item -LiteralPath $item.FullName -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
    foreach ($item in @(Get-ChildItem -LiteralPath $Src -Force)) {
        Copy-Item -LiteralPath $item.FullName -Destination $Dst -Recurse -Force
    }
}

function Start-BrowserWithArg($B, [string[]]$ExtraArgs, [string]$ProfileOverride) {
    $argList = New-Object System.Collections.Generic.List[string]
    if ($B.ExplicitUserData) { $argList.Add('"--user-data-dir=' + $B.ExplicitUserData + '"') }
    $pd = if ($ProfileOverride) { $ProfileOverride } else { $B.ProfileDir }
    if ($pd) { $argList.Add('"--profile-directory=' + $pd + '"') }
    foreach ($a in $ExtraArgs) { if ($a) { $argList.Add($a) } }
    Start-Process -FilePath $B.Exe -ArgumentList ($argList -join ' ') | Out-Null
}

function Set-GeckoPolicy([string]$ExeDir, [string]$AdminJson, [bool]$WriteExtension = $true) {
    $dist = Join-Path $ExeDir 'distribution'
    if (-not (Test-Path -LiteralPath $dist)) { New-Item -ItemType Directory -Path $dist -Force | Out-Null }
    $file = Join-Path $dist 'policies.json'
    $pol  = if (Test-Path -LiteralPath $file -PathType Leaf) {
        Get-Content -LiteralPath $file -Raw -Encoding UTF8 | ConvertFrom-Json
    } else { [pscustomobject]@{} }
    $policies = Get-JsonMember $pol 'policies'
    if ($WriteExtension) {
        $extSet = Get-JsonMember $policies 'ExtensionSettings'
        $extSet | Add-Member -NotePropertyName $FF_ID -Force -NotePropertyValue ([pscustomobject]@{
            installation_mode = 'force_installed'
            install_url       = $AMO_XPI
        })
    }
    if ($AdminJson) {
        $tp   = Get-JsonMember $policies '3rdparty'
        $tpEx = Get-JsonMember $tp 'Extensions'
        $tpEx | Add-Member -NotePropertyName $FF_ID -Force -NotePropertyValue ([pscustomobject]@{
            adminSettings = $AdminJson
        })
    }
    [IO.File]::WriteAllText($file, ($pol | ConvertTo-Json -Depth 12), $Utf8NoBom)
}

function Set-GeckoManagedStorage([string]$AdminJson) {
    # Per-user Firefox native managed storage manifest (no admin rights required).
    try {
        if (-not (Test-Path -LiteralPath $StageDir)) { New-Item -ItemType Directory -Path $StageDir -Force | Out-Null }
        $mfPath = Join-Path $StageDir "$FF_ID.json"
        $mfObj  = [ordered]@{
            name        = $FF_ID
            description = 'uBlock Origin RU AdList settings'
            type        = 'storage'
            data        = [ordered]@{ adminSettings = $AdminJson }
        }
        [IO.File]::WriteAllText($mfPath, ($mfObj | ConvertTo-Json -Depth 6), $Utf8NoBom)
        [Microsoft.Win32.Registry]::SetValue(
            "HKEY_CURRENT_USER\SOFTWARE\Mozilla\ManagedStorage\$FF_ID",
            '', $mfPath, [Microsoft.Win32.RegistryValueKind]::String)
        return $true
    } catch { return $false }
}

# ---------------- programmatic settings import (CDP + UIA, no restart) ----------------
function Get-AppliedStampKey($B, $Ubo) {
    $scope = if ($B.UserDataDir) { $B.UserDataDir.TrimEnd('\').ToLowerInvariant() } else { $B.Exe.ToLowerInvariant() }
    $prof  = if ($Ubo -and $Ubo.Profile) { $Ubo.Profile.ToLowerInvariant() } else { 'default' }
    return "$($B.Id)|$scope|$prof"
}

function Read-AppliedState([string]$Path) {
    $st = @{}
    if (Test-Path -LiteralPath $Path -PathType Leaf) {
        try {
            $obj = Get-Content -LiteralPath $Path -Raw -Encoding UTF8 | ConvertFrom-Json
            if ($obj) {
                foreach ($p in $obj.PSObject.Properties) { $st[$p.Name] = $p.Value }
            }
        } catch { }
    }
    return $st
}

function Save-AppliedState([hashtable]$State, [string]$Path) {
    try {
        if (-not (Test-Path -LiteralPath $StageDir)) { New-Item -ItemType Directory -Path $StageDir -Force | Out-Null }
        [IO.File]::WriteAllText($Path, ($State | ConvertTo-Json -Depth 5), $Utf8NoBom)
    } catch { }
}

function Get-ExePids([string]$ExePath) {
    $pids = New-Object System.Collections.Generic.List[int]
    $base = [IO.Path]::GetFileNameWithoutExtension($ExePath)
    $sawNull = $false
    foreach ($p in @(Get-Process -Name $base -ErrorAction SilentlyContinue)) {
        $pp = $null
        try { $pp = $p.Path } catch { }
        if (-not $pp) { $sawNull = $true; continue }
        if ($pp -ieq $ExePath) { $pids.Add([int]$p.Id) }
    }
    if ($pids.Count -eq 0 -and $sawNull) {
        try {
            $fn = [IO.Path]::GetFileName($ExePath).Replace("'","''")
            foreach ($r in @(Get-CimInstance Win32_Process -Filter "Name='$fn'" -Property ProcessId,ExecutablePath -ErrorAction Stop)) {
                if ($r.ExecutablePath -and $r.ExecutablePath -ieq $ExePath) { $pids.Add([int]$r.ProcessId) }
            }
        } catch { }
    }
    return $pids.ToArray()
}

function Get-UboStorageSnapshot([string]$ProfilePath, [string]$UdDir, [string]$UboId, [string]$BackupLeaf) {
    $snap = [pscustomobject]@{
        Dirs = 0; MaxTs = [int64]0; LeafHits = 0; HasLeaf = $false; HasMarker = $false; Signature = ''
    }
    if (-not $UboId) { return $snap }
    $dirs = New-Object System.Collections.Generic.List[string]
    $seen = @{}
    $addProf = {
        param([string]$pp)
        if (-not $pp) { return }
        $ldb = Join-Path $pp "Local Extension Settings\$UboId"
        if (-not (Test-Path -LiteralPath $ldb -PathType Container)) { return }
        $k = $ldb.ToLowerInvariant()
        if (-not $seen.ContainsKey($k)) { $seen[$k] = $true; $dirs.Add($ldb) }
    }
    . $addProf $ProfilePath
    if ($UdDir -and (Test-Path -LiteralPath $UdDir -PathType Container)) {
        foreach ($pd in @(Get-ChromiumProfiles $UdDir $null)) { . $addProf $pd }
    }
    if ($dirs.Count -eq 0) { return $snap }
    $snap.Dirs = $dirs.Count
    $enc   = [Text.Encoding]::GetEncoding(28591)
    $share = [IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete
    $inv   = [Globalization.CultureInfo]::InvariantCulture
    $leafRx = if ($BackupLeaf) { [regex]::Escape($BackupLeaf) } else { '' }
    $sigParts = New-Object System.Collections.Generic.List[string]
    foreach ($ldb in $dirs) {
        $all = @(Get-ChildItem -LiteralPath $ldb -File -ErrorAction SilentlyContinue | Sort-Object Name)
        foreach ($f in $all) {
            $ext = $f.Extension.ToLowerInvariant()
            if ($ext -notin @('.log','.ldb') -and $f.Name -notlike 'MANIFEST-*' -and $f.Name -ne 'CURRENT') { continue }
            $fs = $null
            try {
                $fs = [IO.FileStream]::new($f.FullName, [IO.FileMode]::Open, [IO.FileAccess]::Read, $share)
                $len = $fs.Length
                $sigParts.Add(("{0}:{1}" -f $f.Name, $len))
                if (($ext -eq '.log' -or $ext -eq '.ldb') -and $len -gt 0 -and $len -lt 10485760) {
                    $size = [int]$len
                    $buf  = New-Object byte[] $size
                    $read = 0
                    while ($read -lt $size) {
                        $n = $fs.Read($buf, $read, ($size - $read))
                        if ($n -le 0) { break }
                        $read += $n
                    }
                    $txt = $enc.GetString($buf, 0, $read)
                    # Allow up to 48 bytes between key and value in case a 7-byte LevelDB log block header splits the record.
                    foreach ($m in [regex]::Matches($txt, 'lastRestoreTime.{1,48}?(\d{13}|\d\.\d+[eE]\+\d{2})', [Text.RegularExpressions.RegexOptions]::Singleline)) {
                        $raw = $m.Groups[1].Value
                        $ts = [int64]0
                        if ($raw.Length -eq 13 -and $raw -match '^\d{13}$') {
                            [void][int64]::TryParse($raw, [ref]$ts)
                        } else {
                            $dv = [double]0
                            if ([double]::TryParse($raw, [Globalization.NumberStyles]::Float, $inv, [ref]$dv) -and $dv -ge 1e12) {
                                $ts = [int64][math]::Round($dv)
                            }
                        }
                        if ($ts -gt $snap.MaxTs) { $snap.MaxTs = $ts }
                    }
                    if ($leafRx) {
                        $hits = [regex]::Matches($txt, $leafRx, [Text.RegularExpressions.RegexOptions]::IgnoreCase).Count
                        if ($hits -gt 0) {
                            $snap.LeafHits += $hits
                            $snap.HasLeaf = $true
                        }
                    }
                    if (-not $snap.HasMarker -and ($txt.IndexOf('bitblock-mirror', [StringComparison]::OrdinalIgnoreCase) -ge 0 -or
                        ($txt.IndexOf('RUS-0', [StringComparison]::Ordinal) -ge 0 -and $txt.IndexOf('RUS-1', [StringComparison]::Ordinal) -ge 0))) {
                        $snap.HasMarker = $true
                    }
                }
            } catch { }
            finally { if ($fs) { $fs.Dispose() } }
        }
    }
    $snap.Signature = ($sigParts -join ',')
    return $snap
}

function Test-UboSnapshotRestored($Before, $After, [int64]$MinEpochMs) {
    if (-not $After) { return $null }
    if ($After.MaxTs -gt 0 -and $After.MaxTs -ge ($MinEpochMs - 5000) -and (-not $Before -or $After.MaxTs -gt $Before.MaxTs)) {
        return 'lastRestoreTime'
    }
    if ($Before -and $After.LeafHits -gt $Before.LeafHits) { return 'lastRestoreFile' }
    if ($Before -and (-not $Before.HasMarker) -and $After.HasMarker) { return 'ruadlist-marker' }
    return $null
}

function Test-UboRestoreInLevelDb([string]$ProfilePath, [string]$UboId, [int64]$MinEpochMs, [string]$BackupLeaf, [string]$UdDir = $null) {
    $snap = Get-UboStorageSnapshot $ProfilePath $UdDir $UboId $BackupLeaf
    if ($MinEpochMs -gt 0) {
        return ($snap.MaxTs -ge ($MinEpochMs - 5000))
    }
    return ($snap.HasLeaf -or $snap.MaxTs -gt 0 -or $snap.HasMarker)
}

function Test-ChromiumUboMatch($Cur, $PrevUbo, [DateTime]$SinceUtc, [bool]$AllowSameIfNewer, [bool]$AllowSame) {
    if (-not $Cur) { return $false }
    if (-not $PrevUbo) { return $true }
    $prevCmp = ConvertTo-UboVersion $PrevUbo.Version
    $curCmp  = ConvertTo-UboVersion $Cur.Version
    if ($curCmp -and $prevCmp -and $curCmp -gt $prevCmp) { return $true }
    if ($AllowSameIfNewer -and $Cur.ManifestTimeUtc -ge $SinceUtc.AddSeconds(-1)) { return $true }
    if ($AllowSame -and $curCmp -and $prevCmp -and $curCmp -eq $prevCmp) { return $true }
    return $false
}

function Wait-ForChromiumUbo($B, $PrevUbo, [int]$Seconds, [string]$Label, [DateTime]$SinceUtc, [bool]$AllowSameIfNewer, [bool]$AllowSame = $false) {
    if (-not $B.UserDataDir -or $Seconds -le 0) { return $null }
    $start = Get-Date
    $deadline = $start.AddSeconds($Seconds)
    $announced = $false
    while ((Get-Date) -lt $deadline) {
        $cur = Find-InstalledChromiumUbo $B.UserDataDir $B.ProfileDir
        if (Test-ChromiumUboMatch $cur $PrevUbo $SinceUtc $AllowSameIfNewer $AllowSame) {
            Start-Sleep -Milliseconds 400
            return $cur
        }
        if (-not $announced -and -not $script:WaitSaid -and ((Get-Date) - $start).TotalSeconds -ge 1.5) {
            # Announce once per browser: a second channel attempt must not repeat the line.
            Write-Tag 'WAIT' ("{0}: waiting up to {1}s for uBlock Origin install confirmation..." -f $Label, $Seconds) 'Cyan'
            $announced = $true
            $script:WaitSaid = $true
        }
        Start-Sleep -Milliseconds 400
    }
    return $null
}

function Test-LoopbackPort([int]$Port, [int]$TimeoutMs = 500) {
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

function Resolve-CdpPortEndpoint([int]$Port, [string]$Source) {
    if (-not (Test-LoopbackPort $Port 600)) { return $null }
    try {
        $v = Invoke-RestMethod -Uri "http://127.0.0.1:$Port/json/version" -TimeoutSec 2
        if ($v -and $v.webSocketDebuggerUrl) {
            return @{ WsUrl = [string]$v.webSocketDebuggerUrl; Port = $Port; Owned = $false; Proc = $null; Source = $Source }
        }
    } catch { }
    # Chromium 144+ chrome://inspect/#remote-debugging returns 404 on /json/version and uses /devtools/browser
    return @{ WsUrl = "ws://127.0.0.1:$Port/devtools/browser"; Port = $Port; Owned = $false; Proc = $null; Source = $Source }
}

function Find-LiveDevToolsEndpoint([string]$UdDir, [string]$CmdLine) {
    if ($DebugPort -gt 0) {
        $ep = Resolve-CdpPortEndpoint $DebugPort 'param'
        if ($ep) { return $ep }
    }
    if ($UdDir) {
        $dap = Join-Path $UdDir 'DevToolsActivePort'
        if (Test-Path -LiteralPath $dap -PathType Leaf) {
            $lines = @(Get-Content -LiteralPath $dap -ErrorAction SilentlyContinue)
            if ($lines.Count -ge 2 -and $lines[0].Trim() -match '^(\d+)$') {
                $p = [int]$Matches[1]
                $wsPath = $lines[1].Trim()
                if ($wsPath.StartsWith('/') -and (Test-LoopbackPort $p 600)) {
                    return @{ WsUrl = "ws://127.0.0.1:$p$wsPath"; Port = $p; Owned = $false; Proc = $null; Source = 'DevToolsActivePort' }
                }
            }
        }
    }
    $rp = Get-CmdSwitch $CmdLine 'remote-debugging-port'
    if ($rp -and $rp -match '^(\d+)$' -and [int]$Matches[1] -gt 0) {
        return (Resolve-CdpPortEndpoint ([int]$Matches[1]) 'cmdline')
    }
    return $null
}

function Start-TempDevToolsBrowser($B, [string]$UdDir, $Ubo) {
    $port = 0
    foreach ($cand in 9333..9360) {
        if (-not (Test-LoopbackPort $cand 120)) { $port = $cand; break }
    }
    if ($port -eq 0) { return $null }
    $al = New-Object System.Collections.Generic.List[string]
    $al.Add('--headless=new')
    $al.Add('--remote-debugging-address=127.0.0.1')
    $al.Add("--remote-debugging-port=$port")
    $al.Add('"--user-data-dir=' + $UdDir + '"')
    if ($Ubo -and $Ubo.Profile -and -not $Ubo.IsFlatProfile) {
        $al.Add('"--profile-directory=' + $Ubo.Profile + '"')
    }
    foreach ($f in @('--no-first-run','--no-default-browser-check','--no-service-autorun','--disable-background-mode','--disable-session-crashed-bubble','about:blank')) {
        $al.Add($f)
    }
    $proc = $null
    try { $proc = Start-Process -FilePath $B.Exe -ArgumentList ($al -join ' ') -PassThru }
    catch { return $null }
    $deadline = (Get-Date).AddSeconds(10)
    while ((Get-Date) -lt $deadline) {
        if ($proc.HasExited) { break }
        if (Test-LoopbackPort $port 200) {
            try {
                $v = Invoke-RestMethod -Uri "http://127.0.0.1:$port/json/version" -TimeoutSec 2
                if ($v -and $v.webSocketDebuggerUrl) {
                    return @{ WsUrl = [string]$v.webSocketDebuggerUrl; Port = $port; Owned = $true; Proc = $proc; Source = 'headless-cdp' }
                }
            } catch { }
        }
        Start-Sleep -Milliseconds 250
    }
    # Close only the temporary instance we just launched (e.g. if default-profile CDP was ignored)
    if ($proc -and -not $proc.HasExited) {
        try { $proc.Kill(); $proc.WaitForExit(4000) | Out-Null } catch { }
    }
    return $null
}

function Connect-CdpBrowser($Ep, [string]$Label) {
    $ws = New-Object System.Net.WebSockets.ClientWebSocket
    $timeoutSec = if ($Ep.Owned) { 6 } elseif ($Ep.Source -eq 'DevToolsActivePort') { 12 } else { 6 }
    $cts = New-Object System.Threading.CancellationTokenSource ($timeoutSec * 1000)
    try {
        $task = $ws.ConnectAsync([Uri]$Ep.WsUrl, $cts.Token)
        if (-not $Ep.Owned -and -not $task.Wait(1500)) {
            Write-Tag 'WAIT' ("{0}: approve the remote-debugging prompt in the browser (up to {1}s)..." -f $Label, $timeoutSec) 'Cyan'
        }
        $task.GetAwaiter().GetResult() | Out-Null
        return $ws
    } catch {
        try { $ws.Dispose() } catch { }
        throw
    } finally { $cts.Dispose() }
}

function Receive-CdpMessage($Ws, [int]$TimeoutMs) {
    $buf = New-Object byte[] 65536
    $seg = [System.ArraySegment[byte]]::new($buf, 0, $buf.Length)
    $ms  = New-Object IO.MemoryStream
    $cts = New-Object System.Threading.CancellationTokenSource $TimeoutMs
    try {
        while ($true) {
            $res = $Ws.ReceiveAsync($seg, $cts.Token).GetAwaiter().GetResult()
            if ($res.MessageType -eq [System.Net.WebSockets.WebSocketMessageType]::Close) { return $null }
            if ($res.Count -gt 0) { $ms.Write($buf, 0, $res.Count) }
            if ($res.EndOfMessage) { break }
        }
        return ([Text.Encoding]::UTF8.GetString($ms.ToArray()) | ConvertFrom-Json)
    } finally {
        $ms.Dispose()
        $cts.Dispose()
    }
}

function Invoke-Cdp($Ws, [string]$Method, [hashtable]$Params, [string]$SessionId, [int]$TimeoutSec = 10) {
    $id = ++$script:CdpSeq
    $payload = [ordered]@{ id = $id; method = $Method }
    if ($Params)    { $payload.params = $Params }
    if ($SessionId) { $payload.sessionId = $SessionId }
    $bytes = $Utf8NoBom.GetBytes(($payload | ConvertTo-Json -Depth 10 -Compress))
    $seg   = [System.ArraySegment[byte]]::new($bytes, 0, $bytes.Length)
    $scts  = New-Object System.Threading.CancellationTokenSource 5000
    try {
        $Ws.SendAsync($seg, [System.Net.WebSockets.WebSocketMessageType]::Text, $true, $scts.Token).GetAwaiter().GetResult() | Out-Null
    } finally { $scts.Dispose() }

    $deadline = (Get-Date).AddSeconds($TimeoutSec)
    while ((Get-Date) -lt $deadline) {
        $rem = [math]::Max(300, [int]($deadline - (Get-Date)).TotalMilliseconds)
        $msg = Receive-CdpMessage $Ws $rem
        if (-not $msg) { throw 'CDP socket closed' }
        if ($msg.PSObject.Properties['id'] -and [int]$msg.id -eq $id) {
            if ($msg.PSObject.Properties['error'] -and $msg.error) {
                throw ("CDP {0}: {1}" -f $Method, $msg.error.message)
            }
            return $msg.result
        }
        if ($SessionId -and $msg.method -eq 'Target.detachedFromTarget' -and $msg.params -and [string]$msg.params.sessionId -eq $SessionId) {
            throw 'CDP target detached'
        }
        if ($SessionId -and $msg.method -eq 'Inspector.detached' -and [string]$msg.sessionId -eq $SessionId) {
            throw 'CDP inspector detached'
        }
    }
    throw "CDP timeout on $Method"
}

function Invoke-CdpEval($Ws, [string]$SessionId, [string]$Expr, [bool]$Await = $false, [int]$TimeoutSec = 8) {
    $r = Invoke-Cdp $Ws 'Runtime.evaluate' @{ expression = $Expr; returnByValue = $true; awaitPromise = $Await } $SessionId $TimeoutSec
    if ($r -and $r.PSObject.Properties['exceptionDetails'] -and $r.exceptionDetails) {
        throw ("JS error: {0}" -f $r.exceptionDetails.text)
    }
    if ($r -and $r.result) { return $r.result.value }
    return $null
}

function Close-CdpEndpoint($Ws, $Ep) {
    if ($Ws) {
        if ($Ep -and $Ep.Owned -and $Ws.State -eq [System.Net.WebSockets.WebSocketState]::Open) {
            Start-Sleep -Milliseconds 600
            try { $null = Invoke-Cdp $Ws 'Browser.close' $null $null 4 } catch { }
        }
        try {
            if ($Ws.State -eq [System.Net.WebSockets.WebSocketState]::Open) {
                $cts = New-Object System.Threading.CancellationTokenSource 1500
                try { $Ws.CloseOutputAsync([System.Net.WebSockets.WebSocketCloseStatus]::NormalClosure, '', $cts.Token).GetAwaiter().GetResult() | Out-Null }
                finally { $cts.Dispose() }
            }
        } catch { }
        try { $Ws.Dispose() } catch { }
    }
    if ($Ep -and $Ep.Owned -and $Ep.Proc) {
        try {
            if (-not $Ep.Proc.WaitForExit(6000)) {
                $Ep.Proc.Kill()
                $Ep.Proc.WaitForExit(3000) | Out-Null
            }
        } catch { }
    }
}

function Invoke-CdpReloadExtension($Ws, [string]$UboId) {
    try {
        $tg = Invoke-Cdp $Ws 'Target.getTargets' $null $null 5
        $hit = @($tg.targetInfos | Where-Object { [string]$_.url -like "chrome-extension://$UboId/*" } | Select-Object -First 1)
        if ($hit.Count -eq 0) { return $false }
        $sid = [string](Invoke-Cdp $Ws 'Target.attachToTarget' @{ targetId = [string]$hit[0].targetId; flatten = $true } $null 5).sessionId
        $null = Invoke-CdpEval $Ws $sid "setTimeout(function(){ self.chrome.runtime.reload(); }, 30); 'ok'" $false 5
        Start-Sleep -Milliseconds 1500
        return $true
    } catch { return $false }
}

function Invoke-CdpRestore($Ws, [string]$UboId, [string]$SettingsCompact, [string]$BackupLeaf, [bool]$EnableCloud, [string]$ProfilePath) {
    $url = "chrome-extension://$UboId/settings.html"
    $created = New-Object System.Collections.Generic.List[string]
    $readExpr = "Promise.race([new Promise(function(r){ self.chrome.storage.local.get(['lastRestoreFile','lastRestoreTime','cloudStorageEnabled'], function(v){ r(v ? JSON.stringify({ f: v.lastRestoreFile || '', t: Number(v.lastRestoreTime || 0), c: Boolean(v.cloudStorageEnabled) }) : ''); }); }), new Promise(function(r){ setTimeout(function(){ r(''); }, 2000); })])"
    try {
        # Give freshly started headless instances a moment to register uBO's background page
        $bgWait = (Get-Date).AddSeconds(4)
        while ((Get-Date) -lt $bgWait) {
            try {
                $tg = Invoke-Cdp $Ws 'Target.getTargets' $null $null 5
                if (@($tg.targetInfos | Where-Object { [string]$_.url -like "chrome-extension://$UboId/*" }).Count -gt 0) { break }
            } catch { break }
            Start-Sleep -Milliseconds 300
        }

        $ct = $null
        try { $ct = Invoke-Cdp $Ws 'Target.createTarget' @{ url = $url; background = $true } $null 8 }
        catch { $ct = Invoke-Cdp $Ws 'Target.createTarget' @{ url = $url } $null 8 }
        $tid = [string]$ct.targetId
        if (-not $tid) { throw 'could not open settings.html target' }
        $created.Add($tid)
        $sid = [string](Invoke-Cdp $Ws 'Target.attachToTarget' @{ targetId = $tid; flatten = $true } $null 8).sessionId

        $readyExpr = "Boolean(document.readyState === 'complete' && typeof self.chrome === 'object' && self.chrome.storage && ((typeof self.vAPI === 'object' && self.vAPI.messaging && typeof self.vAPI.messaging.send === 'function') || document.querySelector('#restoreFilePicker')))"
        $ready = $false
        $rdEnd = (Get-Date).AddSeconds(8)
        while ((Get-Date) -lt $rdEnd) {
            try { if (Invoke-CdpEval $Ws $sid $readyExpr $false 5) { $ready = $true; break } } catch { }
            if ($Ws.State -ne [System.Net.WebSockets.WebSocketState]::Open) { throw 'CDP socket aborted' }
            Start-Sleep -Milliseconds 300
        }
        if (-not $ready) { throw 'uBO settings.html did not finish loading' }

        # Wait until uBO background messaging responds and read prior lastRestoreTime
        $pingExpr = "Promise.race([(typeof self.vAPI === 'object' && self.vAPI.messaging ? self.vAPI.messaging.send('dashboard', { what: 'getLocalData' }).then(function(x){ return Boolean(x); }, function(){ return false; }) : Promise.resolve(true)), new Promise(function(r){ setTimeout(function(){ r(false); }, 1500); })])"
        $pgEnd = (Get-Date).AddSeconds(4)
        while ((Get-Date) -lt $pgEnd) {
            try { if (Invoke-CdpEval $Ws $sid $pingExpr $true 5) { break } } catch { }
            Start-Sleep -Milliseconds 300
        }
        $prevTime = [int64]0
        try {
            $prevRaw = [string](Invoke-CdpEval $Ws $sid $readExpr $true 5)
            if ($prevRaw) { $prevTime = [int64](($prevRaw | ConvertFrom-Json).t) }
        } catch { }

        $b64 = [Convert]::ToBase64String($Utf8NoBom.GetBytes($SettingsCompact))
        $safeLeaf = $BackupLeaf.Replace('\','\\').Replace("'","\'")
        $vapiExpr = "(function(){ var arr = Uint8Array.from(atob('$b64'), function(c){ return c.charCodeAt(0); }); var ud = JSON.parse(new TextDecoder('utf-8').decode(arr)); if (typeof self.vAPI === 'object' && self.vAPI.messaging && typeof self.vAPI.messaging.send === 'function') { setTimeout(function(){ self.vAPI.messaging.send('dashboard', { what: 'restoreUserData', userData: ud, file: '$safeLeaf' }); }, 20); return 'vapi'; } return 'none'; })()"
        $pickExpr = "(function(){ var inp = document.querySelector('#restoreFilePicker'); if (!inp) return 'none'; var arr = Uint8Array.from(atob('$b64'), function(c){ return c.charCodeAt(0); }); window.confirm = function(){ return true; }; window.alert = function(){}; var dt = new DataTransfer(); dt.items.add(new File([arr], '$safeLeaf', { type: 'text/plain' })); inp.files = dt.files; setTimeout(function(){ inp.dispatchEvent(new Event('change', { bubbles: true })); }, 20); return 'picker'; })()"

        $startMs = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()
        $mode = [string](Invoke-CdpEval $Ws $sid $vapiExpr $false 8)
        $triedPicker = $false
        if ($mode -ne 'vapi') {
            $mode = [string](Invoke-CdpEval $Ws $sid $pickExpr $false 8)
            $triedPicker = $true
            if ($mode -ne 'picker') { throw 'no restore hook found in settings.html' }
        }

        # uBO restores storage then reloads only itself (vAPI.app.restart), closing settings.html.
        Start-Sleep -Milliseconds 900
        $vStart = Get-Date
        $vEnd   = $vStart.AddSeconds(10)
        $verTid = $null
        while ((Get-Date) -lt $vEnd) {
            if ($Ws.State -eq [System.Net.WebSockets.WebSocketState]::Open) {
                try {
                    $tg = Invoke-Cdp $Ws 'Target.getTargets' $null $null 5
                    $bg = @($tg.targetInfos | Where-Object { [string]$_.url -eq "chrome-extension://$UboId/background.html" } | Select-Object -First 1)
                    $checkTid = $null; $isBg = $false
                    if ($bg.Count -gt 0) {
                        $checkTid = [string]$bg[0].targetId; $isBg = $true
                    } elseif (((Get-Date) - $vStart).TotalSeconds -ge 2.5) {
                        if (-not $verTid) {
                            $vt = $null
                            try { $vt = Invoke-Cdp $Ws 'Target.createTarget' @{ url = $url; background = $true } $null 6 }
                            catch { $vt = Invoke-Cdp $Ws 'Target.createTarget' @{ url = $url } $null 6 }
                            if ($vt -and $vt.targetId) { $verTid = [string]$vt.targetId; $created.Add($verTid) }
                        }
                        $checkTid = $verTid
                    }
                    if ($checkTid) {
                        $vSid = [string](Invoke-Cdp $Ws 'Target.attachToTarget' @{ targetId = $checkTid; flatten = $true } $null 5).sessionId
                        try {
                            $raw = [string](Invoke-CdpEval $Ws $vSid $readExpr $true 5)
                            if ($raw) {
                                $st = $raw | ConvertFrom-Json
                                if ($st.f -eq $BackupLeaf -and [int64]$st.t -gt $prevTime -and [int64]$st.t -ge ($startMs - 5000)) {
                                    if ($EnableCloud -and -not [bool]$st.c) {
                                        try { $null = Invoke-CdpEval $Ws $vSid "new Promise(function(r){ self.chrome.storage.local.set({ cloudStorageEnabled: true }, function(){ r(true); }); })" $true 5 } catch { }
                                    }
                                    return $true
                                }
                            }
                        } finally {
                            if ($isBg) { try { $null = Invoke-Cdp $Ws 'Target.detachFromTarget' @{ sessionId = $vSid } $null 3 } catch { } }
                        }
                    }
                } catch { }
                if (-not $triedPicker -and ((Get-Date) - $vStart).TotalSeconds -ge 4) {
                    $triedPicker = $true
                    try { $null = Invoke-CdpEval $Ws $sid $pickExpr $false 5 } catch { }
                }
            }
            if (Test-UboRestoreInLevelDb $ProfilePath $UboId $startMs $BackupLeaf) { return $true }
            Start-Sleep -Milliseconds 400
        }
        return $false
    } finally {
        if ($Ws -and $Ws.State -eq [System.Net.WebSockets.WebSocketState]::Open) {
            foreach ($cid in $created) {
                try { $null = Invoke-Cdp $Ws 'Target.closeTarget' @{ targetId = $cid } $null 3 } catch { }
            }
        }
    }
}

function Get-CrxConfirmLabels {
    # Browser UI strings (kept ASCII with char codes for non-Latin locales).
    $exact = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    $short = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    foreach ($s in @(
        'Add extension', 'Add extension.', 'Add extension...',
        'Update extension', 'Update', 'Reinstall', 'Install extension',
        'Ajouter l''extension', 'Agregar extension', 'Aggiungi estensione',
        'Adicionar extensao', 'Extensie toevoegen', 'Dodaj rozszerzenie',
        'Uzantiyi ekle', 'Erweiterung hinzufuegen'
    )) { [void]$exact.Add((ConvertTo-UiLabel $s)) }
    foreach ($s in @('Add', 'Update', 'Reinstall', 'Installer', 'Actualizar',
                     'Ajouter', 'Agregar', 'Aggiungi', 'Adicionar', 'Dodaj', 'Ekle', 'OK')) {
        [void]$short.Add((ConvertTo-UiLabel $s))
    }
    # Russian: Add extension / Add / Update (char codes)
    [void]$exact.Add((ConvertTo-UiLabel (([string][char]0x0414)+[char]0x043E+[char]0x0431+[char]0x0430+[char]0x0432+[char]0x0438+[char]0x0442+[char]0x044C+' '+[char]0x0440+[char]0x0430+[char]0x0441+[char]0x0448+[char]0x0438+[char]0x0440+[char]0x0435+[char]0x043D+[char]0x0438+[char]0x0435)))
    [void]$short.Add((ConvertTo-UiLabel (([string][char]0x0414)+[char]0x043E+[char]0x0431+[char]0x0430+[char]0x0432+[char]0x0438+[char]0x0442+[char]0x044C)))
    [void]$short.Add((ConvertTo-UiLabel (([string][char]0x041E)+[char]0x0431+[char]0x043D+[char]0x043E+[char]0x0432+[char]0x0438+[char]0x0442+[char]0x044C)))
    # Chinese: Add extension / Add (char codes)
    [void]$exact.Add((ConvertTo-UiLabel (([string][char]0x6DFB)+[char]0x52A0+[char]0x6269+[char]0x5C55+[char]0x7A0B+[char]0x5E8F)))
    [void]$short.Add((ConvertTo-UiLabel (([string][char]0x6DFB)+[char]0x52A0)))
    # Japanese / Korean: Add extension (char codes)
    [void]$exact.Add((ConvertTo-UiLabel (([string][char]0x62E1)+[char]0x5F35+[char]0x6A5F+[char]0x80FD+[char]0x3092+[char]0x8FFD+[char]0x52A0)))
    [void]$exact.Add((ConvertTo-UiLabel (([string][char]0xD655)+[char]0xC7A5+[char]0x20+[char]0xD504+[char]0xB85C+[char]0xADDC+[char]0xB7A8+[char]0x20+[char]0xCD94+[char]0xAC00)))
    return @{ Exact = $exact; Short = $short }
}

function Get-ChromiumPrefFlags($B) {
    # Read lightweight UI/download prefs from both Preferences and Secure Preferences
    # (non-domain-joined Windows stores extensions.ui.developer_mode in Secure Preferences).
    $res = @{ PromptForDownload = $false; DeveloperMode = $false }
    if (-not $B.UserDataDir) { return $res }
    foreach ($profDir in @(Get-ChromiumProfiles $B.UserDataDir $B.ProfileDir)) {
        foreach ($pfName in @('Preferences','Secure Preferences')) {
            $pf = Join-Path $profDir $pfName
            if (-not (Test-Path -LiteralPath $pf -PathType Leaf)) { continue }
            try {
                $obj = (Get-Content -LiteralPath $pf -Raw -Encoding UTF8) | ConvertFrom-Json
                $dl = $obj.PSObject.Properties['download']
                if ($dl -and $dl.Value -and $dl.Value.PSObject.Properties['prompt_for_download'] -and [bool]$dl.Value.prompt_for_download) {
                    $res.PromptForDownload = $true
                }
                $ex = $obj.PSObject.Properties['extensions']
                if ($ex -and $ex.Value -and $ex.Value.PSObject.Properties['ui'] -and $ex.Value.ui -and $ex.Value.ui.PSObject.Properties['developer_mode'] -and [bool]$ex.Value.ui.developer_mode) {
                    $res.DeveloperMode = $true
                }
            } catch { }
        }
        break
    }
    return $res
}

function Get-CrxCliBlockReason($B, $PrefFlags) {
    # Chromium 137+ routes CLI .crx file paths through file:// -> DownloadManager instead of
    # CrxInstaller, popping a Save As / download dialog. Earlier builds also do this whenever
    # download.prompt_for_download is enabled (PromptForDownload + non-trusted file:// origin).
    if ($B.Major -ge 137) {
        return "Chromium $($B.Major) opens CLI .crx files as downloads instead of installing"
    }
    if ($B.Id -eq 'turbo' -and $B.Major -eq 0) {
        return 'Turbo Browser opens CLI .crx files as downloads instead of installing'
    }
    if ($PrefFlags -and $PrefFlags.PromptForDownload) {
        return 'download.prompt_for_download is enabled (triggers Save As instead of CRX install)'
    }
    return $null
}

function Get-CrxDownloadSnapshot([string]$CrxLeaf) {
    $snap = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    $dlDir = Join-Path $env:USERPROFILE 'Downloads'
    if (-not (Test-Path -LiteralPath $dlDir -PathType Container)) { return $snap }
    $stem = [IO.Path]::GetFileNameWithoutExtension($CrxLeaf)
    if (-not $stem) { return $snap }
    foreach ($f in @(Get-ChildItem -LiteralPath $dlDir -Filter "$stem*" -File -ErrorAction SilentlyContinue)) {
        [void]$snap.Add($f.Name)
    }
    return $snap
}

function Get-ExtensionsUiLabels {
    $mk = { New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase) }
    $dev   = & $mk
    $load  = & $mk
    $store = & $mk
    $extTitle = @('extensions')
    foreach ($s in @('Developer mode','Mode developpeur','Modo de desarrollador','Entwicklermodus','Modalita sviluppatore','Tryb programisty','Gelistirici modu','Modo do desenvolvedor','Ontwikkelaarsmodus')) {
        [void]$dev.Add((ConvertTo-UiLabel $s))
    }
    foreach ($s in @('Load unpacked','Load unpacked extension','Charger l''extension non empaquetee','Cargar descomprimida','Entpackte Erweiterung laden','Carica estensione non pacchettizzata','Zaladuj rozpakowane','Paketlenmemis oge yukle','Carregar sem compactacao')) {
        [void]$load.Add((ConvertTo-UiLabel $s))
    }
    foreach ($s in @('Get','Install','Add','Obtenir','Obtener','Holen','Ottieni','Obter','Pobierz','Al')) {
        [void]$store.Add((ConvertTo-UiLabel $s))
    }
    # Russian (char codes keep PS 5.1 ANSI-safe)
    $ruDev   = ([string][char]0x0420)+[char]0x0435+[char]0x0436+[char]0x0438+[char]0x043C+' '+[char]0x0440+[char]0x0430+[char]0x0437+[char]0x0440+[char]0x0430+[char]0x0431+[char]0x043E+[char]0x0442+[char]0x0447+[char]0x0438+[char]0x043A+[char]0x0430
    $ruLoad1 = ([string][char]0x0417)+[char]0x0430+[char]0x0433+[char]0x0440+[char]0x0443+[char]0x0437+[char]0x0438+[char]0x0442+[char]0x044C+' '+[char]0x0440+[char]0x0430+[char]0x0441+[char]0x043F+[char]0x0430+[char]0x043A+[char]0x043E+[char]0x0432+[char]0x0430+[char]0x043D+[char]0x043D+[char]0x043E+[char]0x0435+' '+[char]0x0440+[char]0x0430+[char]0x0441+[char]0x0448+[char]0x0438+[char]0x0440+[char]0x0435+[char]0x043D+[char]0x0438+[char]0x0435
    $ruLoad2 = ([string][char]0x0417)+[char]0x0430+[char]0x0433+[char]0x0440+[char]0x0443+[char]0x0437+[char]0x0438+[char]0x0442+[char]0x044C+' '+[char]0x0440+[char]0x0430+[char]0x0441+[char]0x043F+[char]0x0430+[char]0x043A+[char]0x043E+[char]0x0432+[char]0x0430+[char]0x043D+[char]0x043D+[char]0x043E+[char]0x0435
    $ruGet   = ([string][char]0x041F)+[char]0x043E+[char]0x043B+[char]0x0443+[char]0x0447+[char]0x0438+[char]0x0442+[char]0x044C
    $ruExt   = ([string][char]0x0420)+[char]0x0430+[char]0x0441+[char]0x0448+[char]0x0438+[char]0x0440+[char]0x0435+[char]0x043D+[char]0x0438+[char]0x044F
    [void]$dev.Add((ConvertTo-UiLabel $ruDev))
    [void]$load.Add((ConvertTo-UiLabel $ruLoad1))
    [void]$load.Add((ConvertTo-UiLabel $ruLoad2))
    [void]$store.Add((ConvertTo-UiLabel $ruGet))
    # Chinese Simplified / Traditional
    $zhDev   = ([string][char]0x5F00)+[char]0x53D1+[char]0x8005+[char]0x6A21+[char]0x5F0F
    $zhTwDev = ([string][char]0x958B)+[char]0x767C+[char]0x4EBA+[char]0x54E1+[char]0x6A21+[char]0x5F0F
    $zhLoad  = ([string][char]0x52A0)+[char]0x8F7D+[char]0x5DF2+[char]0x89E3+[char]0x538B+[char]0x7684+[char]0x6269+[char]0x5C55+[char]0x7A0B+[char]0x5E8F
    $zhTwLd  = ([string][char]0x8F09)+[char]0x5165+[char]0x672A+[char]0x5C01+[char]0x88DD+[char]0x9805+[char]0x76EE
    $zhGet   = ([string][char]0x83B7)+[char]0x53D6
    $zhTwGet = ([string][char]0x53D6)+[char]0x5F97
    $zhExt   = ([string][char]0x6269)+[char]0x5C55+[char]0x7A0B+[char]0x5E8F
    $zhTwExt = ([string][char]0x64F4)+[char]0x5145+[char]0x529F+[char]0x80FD
    [void]$dev.Add((ConvertTo-UiLabel $zhDev)); [void]$dev.Add((ConvertTo-UiLabel $zhTwDev))
    [void]$load.Add((ConvertTo-UiLabel $zhLoad)); [void]$load.Add((ConvertTo-UiLabel $zhTwLd))
    [void]$store.Add((ConvertTo-UiLabel $zhGet)); [void]$store.Add((ConvertTo-UiLabel $zhTwGet))
    # Japanese / Korean
    [void]$dev.Add((ConvertTo-UiLabel (([string][char]0x30C7)+[char]0x30D9+[char]0x30ED+[char]0x30C3+[char]0x30D1+[char]0x30FC+' '+[char]0x30E2+[char]0x30FC+[char]0x30C9)))
    [void]$dev.Add((ConvertTo-UiLabel (([string][char]0xAC1C)+[char]0xBC1C+[char]0xC790+' '+[char]0xBAA8+[char]0xB4DC)))
    [void]$load.Add((ConvertTo-UiLabel (([string][char]0x30D1)+[char]0x30C3+[char]0x30B1+[char]0x30FC+[char]0x30B8+[char]0x5316+[char]0x3055+[char]0x308C+[char]0x3066+[char]0x3044+[char]0x306A+[char]0x3044+[char]0x62E1+[char]0x5F35+[char]0x6A5F+[char]0x80FD+[char]0x3092+[char]0x8AAD+[char]0x307F+[char]0x8FBC+[char]0x3080)))
    $extTitle += @($ruExt, $zhExt, $zhTwExt, 'erweiterungen', 'estensioni', 'rozszerzenia', 'uzantilar')
    return @{ DevMode = $dev; LoadUnpacked = $load; StoreGet = $store; ExtTitles = $extTitle }
}

function Invoke-UiaActivateElement($El, [IntPtr]$WinHwnd, $InvPat, $TogPat, [bool]$WantToggleOn = $false) {
    if (-not $El) { return $false }
    if ($WantToggleOn) {
        $tp = $null
        try {
            if ($El.TryGetCurrentPattern($TogPat, [ref]$tp) -and $tp) {
                if ($tp.Current.ToggleState -eq [System.Windows.Automation.ToggleState]::Off) {
                    $tp.Toggle()
                }
                return $true
            }
        } catch { }
    }
    $ip = $null
    try {
        if ($El.TryGetCurrentPattern($InvPat, [ref]$ip) -and $ip) {
            $ip.Invoke()
            return $true
        }
    } catch { }
    try {
        [UboWin32]::SetForegroundWindow($WinHwnd) | Out-Null
        $El.SetFocus()
        Start-Sleep -Milliseconds 100
        [UboWin32]::TapKey(0x20)
        return $true
    } catch { }
    try {
        [UboWin32]::SetForegroundWindow($WinHwnd) | Out-Null
        $rect = $El.Current.BoundingRectangle
        if (-not $rect.IsEmpty -and $rect.Width -gt 2 -and $rect.Height -gt 2) {
            [UboWin32]::ClickAt([int]($rect.X + $rect.Width / 2), [int]($rect.Y + $rect.Height / 2))
            return $true
        }
    } catch { }
    return $false
}

function Install-ChromiumUnpackedViaUia($B, [string]$Ver, [string]$Label, $PrevUbo = $null, [DateTime]$SinceUtc = [DateTime]::UtcNow, [bool]$AllowSameIfNewer = $false) {
    # 100% programmatic install with zero download dialog and zero manual drag-and-drop:
    # stages unpacked uBlock into a persistent directory, opens chrome://extensions,
    # enables Developer mode via UIA if needed, clicks "Load unpacked", populates the
    # native #32770 Select Folder dialog (Edit 1152/1148 + button 1), and closes only
    # the temporary window it opened. Persists permanently in Secure Preferences.
    if (-not [Environment]::UserInteractive) { return @{ Ok = $false; Ubo = $null; Path = $null; Reason = 'non-interactive session' } }
    if ($NoUiAutomation) { return @{ Ok = $false; Ubo = $null; Path = $null; Reason = 'UIA disabled by -NoUiAutomation' } }

    $extracted = $null
    try { $extracted = Get-UnpackedBuild $Ver }
    catch { return @{ Ok = $false; Ubo = $null; Path = $null; Reason = "unpacked zip unavailable ($($_.Exception.Message))" } }
    $persistentDir = (Join-Path $StageDir 'uBlock0-chromium').TrimEnd('\')
    try { Sync-UnpackedDir $extracted $persistentDir }
    catch { return @{ Ok = $false; Ubo = $null; Path = $null; Reason = "failed to stage $persistentDir ($($_.Exception.Message))" } }

    try {
        Add-Type -AssemblyName UIAutomationClient, UIAutomationTypes, WindowsBase -ErrorAction Stop
        Initialize-UboWin32
        try { [UboWin32]::SetProcessDPIAware() | Out-Null } catch { }
    } catch {
        return @{ Ok = $false; Ubo = $null; Path = $persistentDir; Reason = "UI Automation unavailable ($($_.Exception.Message))" }
    }

    $AE       = [System.Windows.Automation.AutomationElement]
    $TS       = [System.Windows.Automation.TreeScope]
    $CT       = [System.Windows.Automation.ControlType]
    $ctlCond  = New-Object System.Windows.Automation.OrCondition (
        (New-Object System.Windows.Automation.PropertyCondition ($AE::ControlTypeProperty, $CT::Button)),
        (New-Object System.Windows.Automation.PropertyCondition ($AE::ControlTypeProperty, $CT::CheckBox))
    )
    $invPat   = [System.Windows.Automation.InvokePattern]::Pattern
    $togPat   = [System.Windows.Automation.TogglePattern]::Pattern
    $valPat   = [System.Windows.Automation.ValuePattern]::Pattern
    $labels   = Get-ExtensionsUiLabels

    $beforePids = @(Get-ExePids $B.Exe)
    $wasRunning = ($beforePids.Count -gt 0)
    $beforeWins = New-Object 'System.Collections.Generic.HashSet[int64]'
    foreach ($h in [UboWin32]::TopByClass('Chrome_WidgetWin_1')) {
        if ($beforePids -contains ([UboWin32]::PidOf($h))) { [void]$beforeWins.Add($h.ToInt64()) }
    }
    $beforeDlgs = New-Object 'System.Collections.Generic.HashSet[int64]'
    foreach ($d in [UboWin32]::TopByClass('#32770')) { [void]$beforeDlgs.Add($d.ToInt64()) }

    Write-Tag 'WAIT' ("{0}: installing uBlock Origin {1} programmatically via chrome://extensions..." -f $Label, $Ver) 'Cyan'
    $script:WaitSaid = $true

    Start-BrowserWithArg $B @('--new-window', 'chrome://extensions')

    $targetHwnd = [IntPtr]::Zero; $isNewWin = $false; $newWin = [IntPtr]::Zero; $pids = @()
    $navTried = $false
    $wStart = Get-Date; $wEnd = $wStart.AddSeconds(7)
    while ((Get-Date) -lt $wEnd) {
        $pids = @(Get-ExePids $B.Exe)
        $fallback = [IntPtr]::Zero
        foreach ($h in [UboWin32]::TopByClass('Chrome_WidgetWin_1')) {
            if ($pids -notcontains ([UboWin32]::PidOf($h))) { continue }
            $isNew = -not $beforeWins.Contains($h.ToInt64())
            if ($isNew -and $newWin -eq [IntPtr]::Zero) { $newWin = $h }
            $tl = ([UboWin32]::TitleOf($h)).ToLowerInvariant()
            $titleMatch = $false
            foreach ($kw in $labels.ExtTitles) {
                if ($tl -like "*$kw*") { $titleMatch = $true; break }
            }
            if ($titleMatch) {
                if ($isNew) { $targetHwnd = $h; $isNewWin = $true; break }
                if ($fallback -eq [IntPtr]::Zero) { $fallback = $h }
            }
        }
        if ($targetHwnd -ne [IntPtr]::Zero) { break }
        if ($fallback -ne [IntPtr]::Zero -and ((Get-Date) - $wStart).TotalSeconds -ge 1.8) {
            $targetHwnd = $fallback; $isNewWin = $false; break
        }
        if (-not $navTried -and ((Get-Date) - $wStart).TotalSeconds -ge 3.0) {
            if ($newWin -eq [IntPtr]::Zero) {
                Start-BrowserWithArg $B @('--new-window', 'about:blank')
                Start-Sleep -Milliseconds 900
                $pids = @(Get-ExePids $B.Exe)
                foreach ($h in [UboWin32]::TopByClass('Chrome_WidgetWin_1')) {
                    if (($pids -contains ([UboWin32]::PidOf($h))) -and -not $beforeWins.Contains($h.ToInt64())) { $newWin = $h; break }
                }
            }
            $navTried = $true
            if ($newWin -ne [IntPtr]::Zero) {
                try {
                    [UboWin32]::SetForegroundWindow($newWin) | Out-Null
                    Start-Sleep -Milliseconds 150
                    [UboWin32]::TapCtrlKey(0x4C)
                    Start-Sleep -Milliseconds 200
                    $fe = $AE::FocusedElement; $vp = $null
                    if ($fe -and ($pids -contains $fe.Current.ProcessId) -and $fe.TryGetCurrentPattern($valPat, [ref]$vp) -and $vp) {
                        $vp.SetValue('chrome://extensions')
                        Start-Sleep -Milliseconds 120
                        [UboWin32]::TapKey(0x0D)
                    }
                } catch { }
            }
        }
        Start-Sleep -Milliseconds 200
    }
    if ($targetHwnd -eq [IntPtr]::Zero -and $newWin -ne [IntPtr]::Zero) {
        $targetHwnd = $newWin; $isNewWin = $true
    }
    if ($targetHwnd -eq [IntPtr]::Zero) {
        return @{ Ok = $false; Ubo = $null; Path = $persistentDir; Reason = 'chrome://extensions window did not open' }
    }

    $closeOwned = {
        if ($isNewWin -and [UboWin32]::IsWindow($targetHwnd)) {
            [UboWin32]::PostMessage($targetHwnd, 0x0010, [IntPtr]::Zero, [IntPtr]::Zero) | Out-Null
        }
    }

    if ([UboWin32]::IsIconic($targetHwnd)) { [UboWin32]::ShowWindow($targetHwnd, 9) | Out-Null }
    [UboWin32]::SetForegroundWindow($targetHwnd) | Out-Null

    $findExtButtons = {
        $hitLoad = $null; $hitDev = $null
        [UboWin32]::Nudge($targetHwnd)
        $roots = New-Object System.Collections.Generic.List[IntPtr]
        foreach ($rw in @([UboWin32]::ChildrenByClass($targetHwnd, 'Chrome_RenderWidgetHostHWND'))) {
            [UboWin32]::Nudge($rw); $roots.Add($rw)
        }
        $roots.Add($targetHwnd)
        foreach ($rh in $roots) {
            try {
                $el = $AE::FromHandle($rh)
                if (-not $el) { continue }
                foreach ($ctl in $el.FindAll($TS::Descendants, $ctlCond)) {
                    $cur = $ctl.Current
                    if (-not $cur.IsEnabled) { continue }
                    $aid = ([string]$cur.AutomationId).Trim()
                    $nm  = ConvertTo-UiLabel ([string]$cur.Name)
                    if (-not $hitLoad -and ($aid -ieq 'loadUnpacked' -or ($nm -and $labels.LoadUnpacked.Contains($nm)))) {
                        $hitLoad = $ctl
                    } elseif (-not $hitDev -and ($aid -ieq 'devMode' -or ($nm -and $labels.DevMode.Contains($nm)))) {
                        $hitDev = $ctl
                    }
                    if ($hitLoad -and $hitDev) { break }
                }
            } catch { }
            if ($hitLoad) { break }
        }
        return @{ Load = $hitLoad; Dev = $hitDev }
    }

    # Step 1: locate Load unpacked (or enable Developer mode first, then wait for Load unpacked)
    $loadBtn = $null; $devToggled = $false
    $fStart = Get-Date; $fEnd = $fStart.AddSeconds(9)
    while ((Get-Date) -lt $fEnd -and -not $loadBtn) {
        $found = & $findExtButtons
        if ($found.Load) {
            $loadBtn = $found.Load
            break
        }
        if ($found.Dev -and -not $devToggled) {
            [void](Invoke-UiaActivateElement $found.Dev $targetHwnd $invPat $togPat $true)
            $devToggled = $true
            Start-Sleep -Milliseconds 450
            continue
        }
        Start-Sleep -Milliseconds 250
    }
    if (-not $loadBtn) {
        & $closeOwned
        $why = if ($devToggled) { 'Load unpacked button did not appear after enabling Developer mode' } else { 'Developer mode / Load unpacked controls not exposed via UIA' }
        return @{ Ok = $false; Ubo = $null; Path = $persistentDir; Reason = $why }
    }

    # Step 2: invoke Load unpacked and wait for Windows Select Folder dialog (#32770)
    $waitDlg = {
        param([int]$Ms)
        $end = (Get-Date).AddMilliseconds($Ms)
        while ((Get-Date) -lt $end) {
            $curPids = @(Get-ExePids $B.Exe)
            foreach ($d in [UboWin32]::TopByClass('#32770')) {
                if ($beforeDlgs.Contains($d.ToInt64())) { continue }
                if (($curPids -contains ([UboWin32]::PidOf($d))) -or ([UboWin32]::GetWindow($d, 4) -eq $targetHwnd)) { return $d }
            }
            Start-Sleep -Milliseconds 150
        }
        return [IntPtr]::Zero
    }

    $dlg = [IntPtr]::Zero
    $ip = $null
    try {
        if ($loadBtn.TryGetCurrentPattern($invPat, [ref]$ip) -and $ip) {
            $ip.Invoke()
            $dlg = & $waitDlg 2500
        }
    } catch { }
    if ($dlg -eq [IntPtr]::Zero) {
        [void](Invoke-UiaActivateElement $loadBtn $targetHwnd $invPat $togPat $false)
        $dlg = & $waitDlg 2500
    }
    if ($dlg -eq [IntPtr]::Zero) {
        & $closeOwned
        return @{ Ok = $false; Ubo = $null; Path = $persistentDir; Reason = 'Select Folder dialog did not open' }
    }

    # Step 3: populate #32770 Select Folder edit box (1152 for FOS_PICKFOLDERS, 1148 fallback)
    Start-Sleep -Milliseconds 180
    [UboWin32]::SetForegroundWindow($dlg) | Out-Null
    $edit = [UboWin32]::FindChildEditById($dlg, 1152)
    if ($edit -eq [IntPtr]::Zero) { $edit = [UboWin32]::FindChildEditById($dlg, 1148) }
    $filled = $false
    if ($edit -ne [IntPtr]::Zero) {
        [UboWin32]::SetText($edit, $persistentDir)
        Start-Sleep -Milliseconds 120
        $filled = (([UboWin32]::TextOf($edit)).TrimEnd('\') -ieq $persistentDir)
        if (-not $filled) {
            try {
                $vp = $null; $ee = $AE::FromHandle($edit)
                if ($ee -and $ee.TryGetCurrentPattern($valPat, [ref]$vp) -and $vp) {
                    $vp.SetValue($persistentDir); Start-Sleep -Milliseconds 120
                    $filled = (([UboWin32]::TextOf($edit)).TrimEnd('\') -ieq $persistentDir)
                }
            } catch { }
        }
    } else {
        foreach ($cid in @('1152','1148')) {
            try {
                $de = $AE::FromHandle($dlg)
                $ec = New-Object System.Windows.Automation.AndCondition (
                    (New-Object System.Windows.Automation.PropertyCondition ($AE::ControlTypeProperty, $CT::Edit)),
                    (New-Object System.Windows.Automation.PropertyCondition ($AE::AutomationIdProperty, $cid))
                )
                $ee = $de.FindFirst($TS::Descendants, $ec)
                $vp = $null
                if ($ee -and $ee.TryGetCurrentPattern($valPat, [ref]$vp) -and $vp) {
                    $vp.SetValue($persistentDir); $filled = $true; break
                }
            } catch { }
        }
    }
    if (-not $filled) {
        [UboWin32]::PostMessage($dlg, 0x0010, [IntPtr]::Zero, [IntPtr]::Zero) | Out-Null
        & $closeOwned
        return @{ Ok = $false; Ubo = $null; Path = $persistentDir; Reason = 'could not set Select Folder dialog path' }
    }

    $waitDlgClosed = {
        param([int]$Ms)
        $end = (Get-Date).AddMilliseconds($Ms)
        while ((Get-Date) -lt $end) {
            if (-not [UboWin32]::IsWindow($dlg) -or -not [UboWin32]::IsWindowVisible($dlg)) { return $true }
            Start-Sleep -Milliseconds 120
        }
        return $false
    }
    $selBtn = [UboWin32]::GetDlgItem($dlg, 1)
    if ($selBtn -ne [IntPtr]::Zero) { [UboWin32]::PostMessage($selBtn, 0x00F5, [IntPtr]::Zero, [IntPtr]::Zero) | Out-Null }
    $closed = & $waitDlgClosed 1500
    if (-not $closed -and $selBtn -ne [IntPtr]::Zero) {
        [UboWin32]::PostMessage($dlg, 0x0111, [IntPtr]1, $selBtn) | Out-Null
        $closed = & $waitDlgClosed 1200
    }
    if (-not $closed) {
        [UboWin32]::SetForegroundWindow($dlg) | Out-Null
        Start-Sleep -Milliseconds 100
        [UboWin32]::TapKey(0x0D)
        $closed = & $waitDlgClosed 1200
    }
    if (-not $closed -and [UboWin32]::IsWindow($dlg)) {
        [UboWin32]::PostMessage($dlg, 0x0010, [IntPtr]::Zero, [IntPtr]::Zero) | Out-Null
        & $closeOwned
        return @{ Ok = $false; Ubo = $null; Path = $persistentDir; Reason = 'Select Folder dialog did not confirm' }
    }

    # Step 4: verify extension registered in Preferences / Secure Preferences
    $newUbo = $null
    $vEnd = (Get-Date).AddSeconds(6)
    while ((Get-Date) -lt $vEnd) {
        if ($B.UserDataDir) {
            $cur = Find-InstalledChromiumUbo $B.UserDataDir $B.ProfileDir
            if (Test-ChromiumUboMatch $cur $PrevUbo $SinceUtc $AllowSameIfNewer $true) {
                $newUbo = $cur
                break
            }
        }
        Start-Sleep -Milliseconds 250
    }

    # Give Chromium a moment to flush Secure Preferences before closing the temporary window
    Start-Sleep -Milliseconds $(if ($wasRunning) { 250 } else { 850 })
    & $closeOwned

    if ($newUbo) {
        return @{ Ok = $true; Ubo = $newUbo; Path = $persistentDir; Reason = $null }
    }
    return @{ Ok = $false; Ubo = $null; Path = $persistentDir; Reason = 'extension not detected after Select Folder' }
}

function Install-EdgeStoreViaUia($B, [int]$Seconds, [string]$Label, $PrevUbo = $null, [DateTime]$SinceUtc = [DateTime]::UtcNow, [bool]$AllowSameIfNewer = $false) {
    # Programmatic Edge Add-ons store install (zero Developer mode, zero download dialog,
    # self-updates from Edge CDN): opens the detail page, clicks Get, auto-confirms Add extension.
    if (-not [Environment]::UserInteractive) { return @{ Ok = $false; Ubo = $null; Reason = 'non-interactive session' } }
    if ($NoUiAutomation) { return @{ Ok = $false; Ubo = $null; Reason = 'UIA disabled by -NoUiAutomation' } }
    try {
        Add-Type -AssemblyName UIAutomationClient, UIAutomationTypes, WindowsBase -ErrorAction Stop
        Initialize-UboWin32
        try { [UboWin32]::SetProcessDPIAware() | Out-Null } catch { }
    } catch {
        return @{ Ok = $false; Ubo = $null; Reason = "UI Automation unavailable ($($_.Exception.Message))" }
    }

    $AE      = [System.Windows.Automation.AutomationElement]
    $TS      = [System.Windows.Automation.TreeScope]
    $CT      = [System.Windows.Automation.ControlType]
    $btnCond = New-Object System.Windows.Automation.PropertyCondition ($AE::ControlTypeProperty, $CT::Button)
    $invPat  = [System.Windows.Automation.InvokePattern]::Pattern
    $extLbl  = Get-ExtensionsUiLabels
    $cfmLbl  = Get-CrxConfirmLabels

    $beforePids = @(Get-ExePids $B.Exe)
    $wasRunning = ($beforePids.Count -gt 0)
    $beforeWins = New-Object 'System.Collections.Generic.HashSet[int64]'
    foreach ($h in [UboWin32]::TopByClass('Chrome_WidgetWin_1')) {
        if ($beforePids -contains ([UboWin32]::PidOf($h))) { [void]$beforeWins.Add($h.ToInt64()) }
    }

    Write-Tag 'WAIT' ("{0}: installing uBlock Origin programmatically via Edge Add-ons..." -f $Label) 'Cyan'
    $script:WaitSaid = $true

    Start-BrowserWithArg $B @('--new-window', ('"{0}"' -f $EDGE_STORE))

    $targetHwnd = [IntPtr]::Zero; $isNewWin = $false
    $wEnd = (Get-Date).AddSeconds(6)
    while ((Get-Date) -lt $wEnd -and $targetHwnd -eq [IntPtr]::Zero) {
        $pids = @(Get-ExePids $B.Exe)
        foreach ($h in [UboWin32]::TopByClass('Chrome_WidgetWin_1')) {
            if ($pids -notcontains ([UboWin32]::PidOf($h))) { continue }
            if (-not $beforeWins.Contains($h.ToInt64())) { $targetHwnd = $h; $isNewWin = $true; break }
        }
        Start-Sleep -Milliseconds 200
    }
    $closeOwned = {
        if ($isNewWin -and [UboWin32]::IsWindow($targetHwnd)) {
            [UboWin32]::PostMessage($targetHwnd, 0x0010, [IntPtr]::Zero, [IntPtr]::Zero) | Out-Null
        }
    }

    $clickedGet = $false; $clickedAdd = $false
    $deadline = (Get-Date).AddSeconds([math]::Max(10, [math]::Min(25, $Seconds)))
    while ((Get-Date) -lt $deadline) {
        if ($B.UserDataDir) {
            $cur = Find-InstalledChromiumUbo $B.UserDataDir $B.ProfileDir
            if (Test-ChromiumUboMatch $cur $PrevUbo $SinceUtc $AllowSameIfNewer $true) {
                Start-Sleep -Milliseconds $(if ($wasRunning) { 250 } else { 800 })
                & $closeOwned
                return @{ Ok = $true; Ubo = $cur; Reason = $null }
            }
        }
        $pids = @(Get-ExePids $B.Exe)
        foreach ($h in [UboWin32]::TopByClass('Chrome_WidgetWin_1')) {
            if ($pids -notcontains ([UboWin32]::PidOf($h))) { continue }
            $isNew = -not $beforeWins.Contains($h.ToInt64())
            [UboWin32]::Nudge($h)
            $roots = New-Object System.Collections.Generic.List[IntPtr]
            foreach ($rw in @([UboWin32]::ChildrenByClass($h, 'Chrome_RenderWidgetHostHWND'))) {
                [UboWin32]::Nudge($rw); $roots.Add($rw)
            }
            $roots.Add($h)
            foreach ($rh in $roots) {
                try {
                    $el = $AE::FromHandle($rh)
                    if (-not $el) { continue }
                    foreach ($btn in $el.FindAll($TS::Descendants, $btnCond)) {
                        $cur = $btn.Current
                        if (-not $cur.IsEnabled) { continue }
                        $n = ConvertTo-UiLabel ([string]$cur.Name)
                        if (-not $n) { continue }
                        if (-not $clickedAdd -and ($cfmLbl.Exact.Contains($n) -or ($isNew -and $clickedGet -and $cfmLbl.Short.Contains($n)))) {
                            [void](Invoke-UiaActivateElement $btn $h $invPat $invPat $false)
                            $clickedAdd = $true
                            break
                        }
                        if (-not $clickedGet -and $isNew -and $extLbl.StoreGet.Contains($n)) {
                            [void](Invoke-UiaActivateElement $btn $h $invPat $invPat $false)
                            $clickedGet = $true
                            Start-Sleep -Milliseconds 350
                            break
                        }
                    }
                } catch { }
                if ($clickedAdd) { break }
            }
        }
        Start-Sleep -Milliseconds 250
    }
    & $closeOwned
    $why = if (-not $clickedGet) { 'Edge Add-ons Get button not found via UIA' }
           elseif (-not $clickedAdd) { 'Add extension prompt not confirmed via UIA' }
           else { 'extension not detected after Edge Add-ons install' }
    return @{ Ok = $false; Ubo = $null; Reason = $why }
}

function Open-CrxWithAutoConfirm($B, [string]$CrxPath, [int]$Seconds, $PrevUbo = $null, [DateTime]$SinceUtc = [DateTime]::UtcNow, [bool]$AllowSameIfNewer = $false, [bool]$AllowSame = $false) {
    # Opens a signed CRX and, when -NoConfirm is active, invokes the browser's own
    # "Add extension" button over UI Automation. Also watches for #32770 Save As dialogs
    # or duplicate .crx downloads so Chromium download prompts are cancelled immediately
    # instead of stalling or cascading into a second channel. Never touches browser processes.
    $beforeWins = New-Object 'System.Collections.Generic.HashSet[int64]'
    $beforeDlgs = New-Object 'System.Collections.Generic.HashSet[int64]'
    $crxLeaf    = Split-Path $CrxPath -Leaf
    $beforeDls  = Get-CrxDownloadSnapshot $crxLeaf
    $hasWin32   = $false
    $hasUia     = (-not $RequireConfirm) -and $NoConfirm -and (-not $NoUiAutomation) -and [Environment]::UserInteractive
    if ([Environment]::UserInteractive) {
        try {
            Initialize-UboWin32
            $hasWin32 = $true
            foreach ($h in [UboWin32]::TopByClass('Chrome_WidgetWin_1')) { [void]$beforeWins.Add($h.ToInt64()) }
            foreach ($d in [UboWin32]::TopByClass('#32770')) { [void]$beforeDlgs.Add($d.ToInt64()) }
        } catch { $hasWin32 = $false }
    }
    if ($hasUia) {
        try {
            Add-Type -AssemblyName UIAutomationClient, UIAutomationTypes, WindowsBase -ErrorAction Stop
        } catch { $hasUia = $false }
    }
    Start-BrowserWithArg $B @(('"{0}"' -f $CrxPath))
    if (-not $hasUia) { return @{ Clicked = $false; Method = 'user'; Ubo = $null; BlockedByDownload = $false; Reason = $null } }

    $AE      = [System.Windows.Automation.AutomationElement]
    $TS      = [System.Windows.Automation.TreeScope]
    $CT      = [System.Windows.Automation.ControlType]
    $btnCond = New-Object System.Windows.Automation.PropertyCondition ($AE::ControlTypeProperty, $CT::Button)
    $invPat  = [System.Windows.Automation.InvokePattern]::Pattern
    $labels  = Get-CrxConfirmLabels
    $end     = (Get-Date).AddSeconds([math]::Max(3, [math]::Min(10, $Seconds)))
    $tick    = 0

    while ((Get-Date) -lt $end) {
        $tick++
        if ($B.UserDataDir -and ($tick % 2 -eq 0)) {
            $curUbo = Find-InstalledChromiumUbo $B.UserDataDir $B.ProfileDir
            if (Test-ChromiumUboMatch $curUbo $PrevUbo $SinceUtc $AllowSameIfNewer $AllowSame) {
                return @{ Clicked = $false; Method = 'detected'; Ubo = $curUbo; BlockedByDownload = $false; Reason = $null }
            }
        }
        $pids = @(Get-ExePids $B.Exe)
        if ($hasWin32) {
            foreach ($d in [UboWin32]::TopByClass('#32770')) {
                if ($beforeDlgs.Contains($d.ToInt64())) { continue }
                if ($pids -contains ([UboWin32]::PidOf($d))) {
                    # Cancel browser-spawned Save As dialog (WM_CLOSE) and abort CLI .crx launch.
                    try { [void][UboWin32]::PostMessage($d, 0x0010, [IntPtr]::Zero, [IntPtr]::Zero) } catch { }
                    return @{ Clicked = $false; Method = 'download-dialog'; Ubo = $null; BlockedByDownload = $true; Reason = 'browser opened a Save As dialog instead of Add extension' }
                }
            }
        }
        if ($tick % 3 -eq 0) {
            $curDls = Get-CrxDownloadSnapshot $crxLeaf
            foreach ($name in $curDls) {
                if (-not $beforeDls.Contains($name)) {
                    return @{ Clicked = $false; Method = 'download-file'; Ubo = $null; BlockedByDownload = $true; Reason = "browser downloaded $name into Downloads instead of installing" }
                }
            }
        }
        foreach ($h in [UboWin32]::TopByClass('Chrome_WidgetWin_1')) {
            if ($pids -notcontains ([UboWin32]::PidOf($h))) { continue }
            $isNew = -not $beforeWins.Contains($h.ToInt64())
            $roots = New-Object System.Collections.Generic.List[IntPtr]
            [UboWin32]::Nudge($h)
            foreach ($rw in @([UboWin32]::ChildrenByClass($h, 'Chrome_RenderWidgetHostHWND'))) {
                [UboWin32]::Nudge($rw); $roots.Add($rw)
            }
            $roots.Add($h)
            foreach ($rh in $roots) {
                try {
                    $el = $AE::FromHandle($rh)
                    if (-not $el) { continue }
                    foreach ($btn in $el.FindAll($TS::Descendants, $btnCond)) {
                        $cur = $btn.Current
                        if (-not $cur.IsEnabled) { continue }
                        $n = ConvertTo-UiLabel ([string]$cur.Name)
                        if (-not $n) { continue }
                        $match = $labels.Exact.Contains($n) -or ($isNew -and $labels.Short.Contains($n))
                        if (-not $match) { continue }
                        $ip = $null
                        try {
                            if ($btn.TryGetCurrentPattern($invPat, [ref]$ip) -and $ip) { $ip.Invoke() }
                            else { $btn.SetFocus(); [UboWin32]::TapKey(0x0D) }
                            return @{ Clicked = $true; Method = 'UIA'; Ubo = $null; BlockedByDownload = $false; Reason = $null }
                        } catch { }
                    }
                } catch { }
            }
        }
        Start-Sleep -Milliseconds 200
    }
    return @{ Clicked = $false; Method = 'UIA'; Ubo = $null; BlockedByDownload = $false; Reason = $null }
}

function Initialize-UboWin32 {
    if ('UboWin32' -as [type]) { return }
    $src = @'
using System;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
public static class UboWin32 {
    public delegate bool EnumProc(IntPtr hWnd, IntPtr lParam);
    [StructLayout(LayoutKind.Sequential)]
    public struct POINT { public int X; public int Y; }
    [DllImport("user32.dll")] public static extern bool EnumWindows(EnumProc cb, IntPtr lp);
    [DllImport("user32.dll")] public static extern bool EnumChildWindows(IntPtr parent, EnumProc cb, IntPtr lp);
    [DllImport("user32.dll")] public static extern bool IsWindow(IntPtr hWnd);
    [DllImport("user32.dll")] public static extern bool IsWindowVisible(IntPtr hWnd);
    [DllImport("user32.dll")] public static extern bool IsIconic(IntPtr hWnd);
    [DllImport("user32.dll")] public static extern bool ShowWindow(IntPtr hWnd, int cmd);
    [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr hWnd);
    [DllImport("user32.dll")] public static extern IntPtr GetForegroundWindow();
    [DllImport("user32.dll")] public static extern IntPtr GetWindow(IntPtr hWnd, uint cmd);
    [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint pid);
    [DllImport("user32.dll")] public static extern int GetDlgCtrlID(IntPtr hWnd);
    [DllImport("user32.dll")] public static extern IntPtr GetDlgItem(IntPtr hDlg, int id);
    [DllImport("user32.dll")] public static extern bool SetProcessDPIAware();
    [DllImport("user32.dll")] public static extern bool GetCursorPos(out POINT pt);
    [DllImport("user32.dll")] public static extern bool SetCursorPos(int x, int y);
    [DllImport("user32.dll")] public static extern void mouse_event(uint flags, uint dx, uint dy, uint data, UIntPtr extra);
    [DllImport("user32.dll")] public static extern void keybd_event(byte vk, byte scan, uint flags, UIntPtr extra);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern int GetClassName(IntPtr hWnd, StringBuilder sb, int max);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern int GetWindowText(IntPtr hWnd, StringBuilder sb, int max);
    [DllImport("user32.dll", EntryPoint = "SendMessageW", CharSet = CharSet.Unicode)] static extern IntPtr SendMsgStr(IntPtr hWnd, uint msg, IntPtr wp, string lp);
    [DllImport("user32.dll", EntryPoint = "SendMessageW", CharSet = CharSet.Unicode)] static extern IntPtr SendMsgSb(IntPtr hWnd, uint msg, IntPtr wp, StringBuilder lp);
    [DllImport("user32.dll")] public static extern bool PostMessage(IntPtr hWnd, uint msg, IntPtr wp, IntPtr lp);
    [DllImport("oleacc.dll")] static extern int AccessibleObjectFromWindow(IntPtr hWnd, uint id, ref Guid iid, [MarshalAs(UnmanagedType.IUnknown)] out object obj);

    public static string ClassOf(IntPtr h) {
        StringBuilder sb = new StringBuilder(128);
        return GetClassName(h, sb, sb.Capacity) != 0 ? sb.ToString() : "";
    }
    public static string TitleOf(IntPtr h) {
        StringBuilder sb = new StringBuilder(512);
        return GetWindowText(h, sb, sb.Capacity) != 0 ? sb.ToString() : "";
    }
    public static void SetText(IntPtr h, string s) { SendMsgStr(h, 0x000C, IntPtr.Zero, s); }
    public static string TextOf(IntPtr h) {
        StringBuilder sb = new StringBuilder(1024);
        SendMsgSb(h, 0x000D, new IntPtr(sb.Capacity), sb);
        return sb.ToString();
    }
    public static int PidOf(IntPtr h) {
        uint pid;
        GetWindowThreadProcessId(h, out pid);
        return (int)pid;
    }
    public static void Nudge(IntPtr h) {
        try {
            Guid iid = new Guid("618736E0-3C3D-11CF-810C-00AA00389B71");
            object o;
            AccessibleObjectFromWindow(h, 0xFFFFFFFC, ref iid, out o);
            if (o != null && Marshal.IsComObject(o)) { Marshal.ReleaseComObject(o); }
        } catch { }
    }
    public static IntPtr[] TopByClass(string cls) {
        IntPtr[] buf = new IntPtr[64];
        int n = 0;
        EnumWindows(delegate(IntPtr h, IntPtr lp) {
            if (IsWindowVisible(h) && ClassOf(h) == cls) {
                if (n == buf.Length) { IntPtr[] nx = new IntPtr[buf.Length * 2]; Array.Copy(buf, nx, n); buf = nx; }
                buf[n++] = h;
            }
            return true;
        }, IntPtr.Zero);
        IntPtr[] res = new IntPtr[n];
        Array.Copy(buf, res, n);
        return res;
    }
    public static IntPtr[] ChildrenByClass(IntPtr parent, string cls) {
        IntPtr[] buf = new IntPtr[32];
        int n = 0;
        EnumChildWindows(parent, delegate(IntPtr h, IntPtr lp) {
            if (ClassOf(h) == cls) {
                if (n == buf.Length) { IntPtr[] nx = new IntPtr[buf.Length * 2]; Array.Copy(buf, nx, n); buf = nx; }
                buf[n++] = h;
            }
            return true;
        }, IntPtr.Zero);
        IntPtr[] res = new IntPtr[n];
        Array.Copy(buf, res, n);
        return res;
    }
    public static IntPtr FindChildEditById(IntPtr parent, int id) {
        IntPtr found = IntPtr.Zero;
        EnumChildWindows(parent, delegate(IntPtr h, IntPtr lp) {
            if (GetDlgCtrlID(h) == id && ClassOf(h) == "Edit") { found = h; return false; }
            return true;
        }, IntPtr.Zero);
        return found;
    }
    public static void TapKey(byte vk) {
        keybd_event(vk, 0, 0, UIntPtr.Zero);
        Thread.Sleep(25);
        keybd_event(vk, 0, 2, UIntPtr.Zero);
    }
    public static void TapCtrlKey(byte vk) {
        keybd_event(0x11, 0, 0, UIntPtr.Zero);
        keybd_event(vk, 0, 0, UIntPtr.Zero);
        Thread.Sleep(25);
        keybd_event(vk, 0, 2, UIntPtr.Zero);
        keybd_event(0x11, 0, 2, UIntPtr.Zero);
    }
    public static void ClickAt(int x, int y) {
        POINT prev;
        bool hasPrev = GetCursorPos(out prev);
        SetCursorPos(x, y);
        Thread.Sleep(30);
        mouse_event(0x0002, 0, 0, 0, UIntPtr.Zero);
        Thread.Sleep(30);
        mouse_event(0x0004, 0, 0, 0, UIntPtr.Zero);
        Thread.Sleep(30);
        if (hasPrev) { SetCursorPos(prev.X, prev.Y); }
    }
}
'@
    Add-Type -TypeDefinition $src -ErrorAction Stop
}

function ConvertTo-UiLabel([string]$Text) {
    if ([string]::IsNullOrWhiteSpace($Text)) { return '' }
    $s = ($Text -replace '\s+', ' ').Trim()
    $s = $s.TrimEnd('.', [char]0x2026, ' ')
    return $s.ToLowerInvariant()
}

function Get-UboLocaleStrings([string]$ExtDir) {
    $restore = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    $other   = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    [void]$restore.Add('restore from file')
    [void]$other.Add('back up to file')
    [void]$other.Add('reset to default settings')
    if ($ExtDir) {
        $locRoot = Join-Path $ExtDir '_locales'
        if (Test-Path -LiteralPath $locRoot -PathType Container) {
            foreach ($ld in @(Get-ChildItem -LiteralPath $locRoot -Directory -ErrorAction SilentlyContinue)) {
                $mf = Join-Path $ld.FullName 'messages.json'
                if (-not (Test-Path -LiteralPath $mf -PathType Leaf)) { continue }
                try {
                    $raw = Get-Content -LiteralPath $mf -Raw -Encoding UTF8
                    foreach ($k in @('aboutRestoreDataButton','aboutBackupDataButton','aboutResetDataButton')) {
                        $m = [regex]::Match($raw, ('"' + $k + '"\s*:\s*\{[^{}]*?"message"\s*:\s*"((?:\\.|[^"\\])*)"'))
                        if (-not $m.Success) { continue }
                        $val = try { ('"' + $m.Groups[1].Value + '"') | ConvertFrom-Json } catch { $m.Groups[1].Value }
                        $n = ConvertTo-UiLabel ([string]$val)
                        if (-not $n) { continue }
                        if ($k -eq 'aboutRestoreDataButton') { [void]$restore.Add($n) } else { [void]$other.Add($n) }
                    }
                } catch { }
            }
        }
    }
    return @{ Restore = $restore; Other = $other }
}

function Invoke-UiaRestore($B, $Ubo, [string]$BackupPath) {
    if (-not [Environment]::UserInteractive) { return @{ Ok = $false; Reason = 'non-interactive session' } }
    Add-Type -AssemblyName UIAutomationClient, UIAutomationTypes, WindowsBase -ErrorAction Stop
    Initialize-UboWin32
    try { [UboWin32]::SetProcessDPIAware() | Out-Null } catch { }

    $AE      = [System.Windows.Automation.AutomationElement]
    $TS      = [System.Windows.Automation.TreeScope]
    $CT      = [System.Windows.Automation.ControlType]
    $btnCond = New-Object System.Windows.Automation.PropertyCondition ($AE::ControlTypeProperty, $CT::Button)
    $invPat  = [System.Windows.Automation.InvokePattern]::Pattern
    $valPat  = [System.Windows.Automation.ValuePattern]::Pattern
    $scrPat  = [System.Windows.Automation.ScrollItemPattern]::Pattern

    $beforePids = @(Get-ExePids $B.Exe)
    $wasRunning = ($beforePids.Count -gt 0)
    $beforeWins = New-Object 'System.Collections.Generic.HashSet[int64]'
    foreach ($h in [UboWin32]::TopByClass('Chrome_WidgetWin_1')) {
        if ($beforePids -contains ([UboWin32]::PidOf($h))) { [void]$beforeWins.Add($h.ToInt64()) }
    }
    $beforeDlgs = New-Object 'System.Collections.Generic.HashSet[int64]'
    foreach ($d in [UboWin32]::TopByClass('#32770')) { [void]$beforeDlgs.Add($d.ToInt64()) }

    $url        = "chrome-extension://$($Ubo.Id)/settings.html"
    $profArg    = if ($Ubo.Profile -and -not $Ubo.IsFlatProfile) { $Ubo.Profile } else { $null }
    $backupLeaf = Split-Path $BackupPath -Leaf
    $strings    = Get-UboLocaleStrings $Ubo.ExtDir
    $beforeSnap = Get-UboStorageSnapshot $Ubo.ProfilePath $B.UserDataDir $Ubo.Id $backupLeaf
    $startMs    = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()

    Start-BrowserWithArg $B @('--new-window', ('"{0}"' -f $url)) $profArg

    $targetHwnd = [IntPtr]::Zero; $isNewWin = $false; $newWin = [IntPtr]::Zero; $pids = @()
    $navTried = $false
    $wStart = Get-Date; $wEnd = $wStart.AddSeconds(6)
    while ((Get-Date) -lt $wEnd) {
        $pids = @(Get-ExePids $B.Exe)
        $fallbackMatch = [IntPtr]::Zero
        foreach ($h in [UboWin32]::TopByClass('Chrome_WidgetWin_1')) {
            if ($pids -notcontains ([UboWin32]::PidOf($h))) { continue }
            $isNew = -not $beforeWins.Contains($h.ToInt64())
            if ($isNew -and $newWin -eq [IntPtr]::Zero) { $newWin = $h }
            $t = [UboWin32]::TitleOf($h)
            if ($t -like '*uBlock*Settings*') {
                if ($isNew) { $targetHwnd = $h; $isNewWin = $true; break }
                if ($fallbackMatch -eq [IntPtr]::Zero) { $fallbackMatch = $h }
            }
        }
        if ($targetHwnd -ne [IntPtr]::Zero) { break }
        if ($fallbackMatch -ne [IntPtr]::Zero -and ((Get-Date) - $wStart).TotalSeconds -ge 1.2) {
            $targetHwnd = $fallbackMatch; $isNewWin = $false; break
        }
        # If the browser ignored chrome-extension:// on the CLI, open/use a blank window and navigate its omnibox
        if (-not $navTried -and ((Get-Date) - $wStart).TotalSeconds -ge 3.0) {
            if ($newWin -eq [IntPtr]::Zero) {
                Start-BrowserWithArg $B @('--new-window', 'about:blank') $profArg
                Start-Sleep -Milliseconds 900
                $pids = @(Get-ExePids $B.Exe)
                foreach ($h in [UboWin32]::TopByClass('Chrome_WidgetWin_1')) {
                    if (($pids -contains ([UboWin32]::PidOf($h))) -and -not $beforeWins.Contains($h.ToInt64())) { $newWin = $h; break }
                }
            }
            $navTried = $true
            if ($newWin -ne [IntPtr]::Zero) {
                try {
                    [UboWin32]::SetForegroundWindow($newWin) | Out-Null
                    Start-Sleep -Milliseconds 150
                    [UboWin32]::TapCtrlKey(0x4C)
                    Start-Sleep -Milliseconds 200
                    $fe = $AE::FocusedElement
                    $vp = $null
                    if ($fe -and ($pids -contains $fe.Current.ProcessId) -and $fe.TryGetCurrentPattern($valPat, [ref]$vp) -and $vp) {
                        $vp.SetValue($url)
                        Start-Sleep -Milliseconds 120
                        [UboWin32]::TapKey(0x0D)
                    }
                } catch { }
            }
        }
        Start-Sleep -Milliseconds 200
    }
    if ($targetHwnd -eq [IntPtr]::Zero) {
        if ($newWin -ne [IntPtr]::Zero) { [UboWin32]::PostMessage($newWin, 0x0010, [IntPtr]::Zero, [IntPtr]::Zero) | Out-Null }
        return @{ Ok = $false; Reason = 'settings.html window did not open' }
    }

    $closeOwned = {
        if ($isNewWin -and [UboWin32]::IsWindow($targetHwnd)) {
            [UboWin32]::PostMessage($targetHwnd, 0x0010, [IntPtr]::Zero, [IntPtr]::Zero) | Out-Null
        }
    }

    if ([UboWin32]::IsIconic($targetHwnd)) { [UboWin32]::ShowWindow($targetHwnd, 9) | Out-Null }
    [UboWin32]::SetForegroundWindow($targetHwnd) | Out-Null

    # Wake Chromium's lazy accessibility tree and locate #import (Restore from file)
    $importBtn = $null
    $bStart = Get-Date; $bEnd = $bStart.AddSeconds(7)
    while ((Get-Date) -lt $bEnd -and -not $importBtn) {
        [UboWin32]::Nudge($targetHwnd)
        $rws = @([UboWin32]::ChildrenByClass($targetHwnd, 'Chrome_RenderWidgetHostHWND'))
        $roots = New-Object System.Collections.Generic.List[IntPtr]
        foreach ($rw in $rws) { [UboWin32]::Nudge($rw); $roots.Add($rw) }
        if ($roots.Count -eq 0 -or ((Get-Date) - $bStart).TotalSeconds -ge 1.5) { $roots.Add($targetHwnd) }
        foreach ($rh in $roots) {
            try {
                $el = $AE::FromHandle($rh)
                if (-not $el) { continue }
                foreach ($btn in $el.FindAll($TS::Descendants, $btnCond)) {
                    $cur = $btn.Current
                    if (-not $cur.IsEnabled) { continue }
                    $nm = [string]$cur.Name
                    if ($nm -eq '_') { continue }
                    $norm = ConvertTo-UiLabel $nm
                    if ([string]$cur.AutomationId -eq 'import' -or ($norm -and $strings.Restore.Contains($norm) -and -not $strings.Other.Contains($norm))) {
                        $importBtn = $btn; break
                    }
                }
            } catch { }
            if ($importBtn) { break }
        }
        if (-not $importBtn) { Start-Sleep -Milliseconds 200 }
    }
    if (-not $importBtn) {
        & $closeOwned
        return @{ Ok = $false; Reason = 'Restore button not exposed via UIA' }
    }
    Start-Sleep -Milliseconds 150

    $waitDlg = {
        param([int]$Ms)
        $end = (Get-Date).AddMilliseconds($Ms)
        while ((Get-Date) -lt $end) {
            $curPids = @(Get-ExePids $B.Exe)
            foreach ($d in [UboWin32]::TopByClass('#32770')) {
                if ($beforeDlgs.Contains($d.ToInt64())) { continue }
                if (($curPids -contains ([UboWin32]::PidOf($d))) -or ([UboWin32]::GetWindow($d, 4) -eq $targetHwnd)) { return $d }
            }
            Start-Sleep -Milliseconds 150
        }
        return [IntPtr]::Zero
    }

    $sp = $null
    try { if ($importBtn.TryGetCurrentPattern($scrPat, [ref]$sp) -and $sp) { $sp.ScrollIntoView() } } catch { }

    $dlg = [IntPtr]::Zero
    $ip = $null
    try {
        if ($importBtn.TryGetCurrentPattern($invPat, [ref]$ip) -and $ip) {
            $ip.Invoke()
            $dlg = & $waitDlg 1800
        }
    } catch { }
    if ($dlg -eq [IntPtr]::Zero) {
        try {
            [UboWin32]::SetForegroundWindow($targetHwnd) | Out-Null
            $importBtn.SetFocus()
            Start-Sleep -Milliseconds 120
            [UboWin32]::TapKey(0x20)
            $dlg = & $waitDlg 1500
        } catch { }
    }
    if ($dlg -eq [IntPtr]::Zero) {
        try {
            [UboWin32]::SetForegroundWindow($targetHwnd) | Out-Null
            if ($sp) { $sp.ScrollIntoView(); Start-Sleep -Milliseconds 120 }
            $rect = $importBtn.Current.BoundingRectangle
            if (-not $rect.IsEmpty -and $rect.Width -gt 2 -and $rect.Height -gt 2) {
                [UboWin32]::ClickAt([int]($rect.X + $rect.Width / 2), [int]($rect.Y + $rect.Height / 2))
                $dlg = & $waitDlg 1800
            }
        } catch { }
    }
    if ($dlg -eq [IntPtr]::Zero) {
        & $closeOwned
        return @{ Ok = $false; Reason = 'file picker dialog did not open' }
    }

    # Populate Windows common Open dialog (#32770): Edit control ID 1148 (locale-independent)
    Start-Sleep -Milliseconds 150
    [UboWin32]::SetForegroundWindow($dlg) | Out-Null
    $edit = [UboWin32]::FindChildEditById($dlg, 1148)
    if ($edit -eq [IntPtr]::Zero) { $edit = [UboWin32]::FindChildEditById($dlg, 1152) }
    $filled = $false
    if ($edit -ne [IntPtr]::Zero) {
        [UboWin32]::SetText($edit, $BackupPath)
        Start-Sleep -Milliseconds 120
        $filled = (([UboWin32]::TextOf($edit)) -eq $BackupPath)
        if (-not $filled) {
            try {
                $vp = $null
                $ee = $AE::FromHandle($edit)
                if ($ee -and $ee.TryGetCurrentPattern($valPat, [ref]$vp) -and $vp) {
                    $vp.SetValue($BackupPath); Start-Sleep -Milliseconds 120
                    $filled = (([UboWin32]::TextOf($edit)) -eq $BackupPath)
                }
            } catch { }
        }
    } else {
        try {
            $de = $AE::FromHandle($dlg)
            $ec = New-Object System.Windows.Automation.AndCondition (
                (New-Object System.Windows.Automation.PropertyCondition ($AE::ControlTypeProperty, $CT::Edit)),
                (New-Object System.Windows.Automation.PropertyCondition ($AE::AutomationIdProperty, '1148'))
            )
            $ee = $de.FindFirst($TS::Descendants, $ec)
            $vp = $null
            if ($ee -and $ee.TryGetCurrentPattern($valPat, [ref]$vp) -and $vp) { $vp.SetValue($BackupPath); $filled = $true }
        } catch { }
    }
    if (-not $filled) {
        [UboWin32]::PostMessage($dlg, 0x0010, [IntPtr]::Zero, [IntPtr]::Zero) | Out-Null
        & $closeOwned
        return @{ Ok = $false; Reason = 'could not set file picker path' }
    }

    $waitDlgClosed = {
        param([int]$Ms)
        $end = (Get-Date).AddMilliseconds($Ms)
        while ((Get-Date) -lt $end) {
            if (-not [UboWin32]::IsWindow($dlg) -or -not [UboWin32]::IsWindowVisible($dlg)) { return $true }
            Start-Sleep -Milliseconds 120
        }
        return $false
    }
    $openBtn = [UboWin32]::GetDlgItem($dlg, 1)
    if ($openBtn -ne [IntPtr]::Zero) { [UboWin32]::PostMessage($openBtn, 0x00F5, [IntPtr]::Zero, [IntPtr]::Zero) | Out-Null }
    $closed = & $waitDlgClosed 1500
    if (-not $closed -and $openBtn -ne [IntPtr]::Zero) {
        [UboWin32]::PostMessage($dlg, 0x0111, [IntPtr]1, $openBtn) | Out-Null
        $closed = & $waitDlgClosed 1200
    }
    if (-not $closed) {
        [UboWin32]::SetForegroundWindow($dlg) | Out-Null
        Start-Sleep -Milliseconds 100
        [UboWin32]::TapKey(0x0D)
        $closed = & $waitDlgClosed 1200
    }
    if (-not $closed) {
        [UboWin32]::PostMessage($dlg, 0x0010, [IntPtr]::Zero, [IntPtr]::Zero) | Out-Null
        & $closeOwned
        return @{ Ok = $false; Reason = 'file picker did not submit' }
    }

    # Accept uBO's window.confirm() dialog (ASCII-escaped labels for EN/RU/ZH/KO/ES/TR/etc.)
    $okNames = @(
        'OK',
        ([string][char]0x041E + [char]0x041A),
        ([string][char]0x786E + [char]0x5B9A),
        ([string][char]0x78BA + [char]0x5B9A),
        ([string][char]0xD655 + [char]0xC778),
        'Aceptar', 'Tamam', 'Oke'
    )
    $isPageClosed = {
        if (-not [UboWin32]::IsWindow($targetHwnd)) { return $true }
        if (-not $isNewWin) { return (([UboWin32]::TitleOf($targetHwnd)) -notlike '*uBlock*Settings*') }
        return $false
    }

    $confirmed = $false; $confirmedByBtn = $false; $sentEnter = $false; $verifiedBy = $null
    $cStart = Get-Date; $cEnd = $cStart.AddSeconds(5)
    while ((Get-Date) -lt $cEnd) {
        $snap = Get-UboStorageSnapshot $Ubo.ProfilePath $B.UserDataDir $Ubo.Id $backupLeaf
        $hit = Test-UboSnapshotRestored $beforeSnap $snap $startMs
        if ($hit) { $confirmed = $true; $verifiedBy = $hit; break }
        if (& $isPageClosed) { break }
        $pids = @(Get-ExePids $B.Exe)
        try {
            $fe = $AE::FocusedElement
            if ($fe -and ($pids -contains $fe.Current.ProcessId) -and $fe.Current.ControlType -eq $CT::Button -and $fe.Current.IsEnabled) {
                if ($okNames -contains ([string]$fe.Current.Name).Trim()) {
                    $fp = $null
                    if ($fe.TryGetCurrentPattern($invPat, [ref]$fp) -and $fp) { $fp.Invoke() } else { [UboWin32]::TapKey(0x0D) }
                    $confirmed = $true; $confirmedByBtn = $true; break
                }
            }
        } catch { }
        $cands = New-Object System.Collections.Generic.List[IntPtr]
        foreach ($h in [UboWin32]::TopByClass('Chrome_WidgetWin_1')) {
            if ($h -ne $targetHwnd -and (([UboWin32]::GetWindow($h, 4) -eq $targetHwnd) -or (($pids -contains ([UboWin32]::PidOf($h))) -and -not $beforeWins.Contains($h.ToInt64())))) {
                $cands.Add($h)
            }
        }
        $cands.Add($targetHwnd)
        foreach ($ch in $cands) {
            try {
                $ce = $AE::FromHandle($ch)
                if (-not $ce) { continue }
                foreach ($btn in $ce.FindAll($TS::Descendants, $btnCond)) {
                    $cur = $btn.Current
                    if (-not $cur.IsEnabled) { continue }
                    if ([string]$cur.AutomationId -in @('import','export','reset')) { continue }
                    if ($okNames -contains ([string]$cur.Name).Trim()) {
                        $bp = $null
                        if ($btn.TryGetCurrentPattern($invPat, [ref]$bp) -and $bp) { $bp.Invoke() }
                        else { $btn.SetFocus(); [UboWin32]::TapKey(0x0D) }
                        $confirmed = $true; $confirmedByBtn = $true; break
                    }
                }
            } catch { }
            if ($confirmed) { break }
        }
        if ($confirmed) { break }
        if (-not $sentEnter -and ((Get-Date) - $cStart).TotalSeconds -ge 1.8) {
            $fg = [UboWin32]::GetForegroundWindow()
            if ($fg -eq $targetHwnd -or [UboWin32]::GetWindow($fg, 4) -eq $targetHwnd) {
                $safe = $true
                try {
                    $fe = $AE::FocusedElement
                    if ($fe) {
                        $fn = ConvertTo-UiLabel ([string]$fe.Current.Name)
                        if ([string]$fe.Current.AutomationId -in @('import','export','reset') -or $strings.Restore.Contains($fn) -or $strings.Other.Contains($fn)) { $safe = $false }
                    }
                } catch { }
                if ($safe) { [UboWin32]::TapKey(0x0D); $sentEnter = $true; $confirmed = $true; break }
            }
        }
        Start-Sleep -Milliseconds 180
    }

    # Verify restore via LevelDB snapshot (FileStream.Length avoids stale NTFS LastWriteTimeUtc
    # on open LevelDB logs) plus uBO's own settings.html close triggered by vAPI.app.restart().
    $lastSnap = $beforeSnap; $closedAt = $null
    $vStart = Get-Date; $vEnd = $vStart.AddSeconds(7)
    while (-not $verifiedBy -and (Get-Date) -lt $vEnd) {
        $lastSnap = Get-UboStorageSnapshot $Ubo.ProfilePath $B.UserDataDir $Ubo.Id $backupLeaf
        $hit = Test-UboSnapshotRestored $beforeSnap $lastSnap $startMs
        if ($hit) { $verifiedBy = $hit; break }

        $pageClosed = & $isPageClosed
        if ($pageClosed -and -not $closedAt) { $closedAt = Get-Date }
        $ldbChanged = ($lastSnap.Signature -ne $beforeSnap.Signature)

        if ($pageClosed -and $ldbChanged -and ($confirmed -or $lastSnap.HasLeaf -or $lastSnap.HasMarker)) {
            $verifiedBy = 'ldb+reload'; break
        }
        # Clicking OK on window.confirm() only closes settings.html when restoreUserData calls vAPI.app.restart().
        if ($confirmedByBtn -and $pageClosed -and $closedAt -and ((Get-Date) - $closedAt).TotalSeconds -ge 0.9) {
            $verifiedBy = 'ok+reload'; break
        }
        if ($confirmed -and -not $sentEnter -and -not $pageClosed -and ((Get-Date) - $vStart).TotalSeconds -ge 1.8) {
            $fg = [UboWin32]::GetForegroundWindow()
            if ($fg -eq $targetHwnd -or [UboWin32]::GetWindow($fg, 4) -eq $targetHwnd) {
                $safe = $true
                try {
                    $fe = $AE::FocusedElement
                    if ($fe) {
                        $fn = ConvertTo-UiLabel ([string]$fe.Current.Name)
                        if ([string]$fe.Current.AutomationId -in @('import','export','reset') -or $strings.Restore.Contains($fn) -or $strings.Other.Contains($fn)) { $safe = $false }
                    }
                } catch { }
                if ($safe) { [UboWin32]::TapKey(0x0D) }
            }
            $sentEnter = $true
        }
        Start-Sleep -Milliseconds 250
    }

    if ($isNewWin -and [UboWin32]::IsWindow($targetHwnd)) {
        Start-Sleep -Milliseconds $(if ($wasRunning) { 200 } else { 800 })
        & $closeOwned
    }
    if ($verifiedBy) { return @{ Ok = $true; Reason = $verifiedBy } }
    $diag = "confirmed=$confirmed byBtn=$confirmedByBtn closed=$(& $isPageClosed) dirs=$($lastSnap.Dirs) sigChanged=$($lastSnap.Signature -ne $beforeSnap.Signature) leaf=$($lastSnap.HasLeaf) marker=$($lastSnap.HasMarker)"
    return @{ Ok = $false; Reason = "restore not verified ($diag)" }
}

function Import-ChromiumUboSettings($B, $Ubo, $Settings, [string]$BackupPath, [bool]$EnableCloud, [string]$Label, $ExistingWs) {
    $leaf = Split-Path $BackupPath -Leaf
    $reasons = New-Object System.Collections.Generic.List[string]

    # 1) Live CDP (DevToolsActivePort / chrome://inspect/#remote-debugging / --remote-debugging-port)
    if ($ExistingWs -and $ExistingWs.State -eq [System.Net.WebSockets.WebSocketState]::Open) {
        try {
            if (Invoke-CdpRestore $ExistingWs $Ubo.Id $Settings.Compact $leaf $EnableCloud $Ubo.ProfilePath) {
                return @{ Ok = $true; Method = 'live CDP' }
            }
            $reasons.Add('live CDP unverified')
        } catch { $reasons.Add("live CDP: $($_.Exception.Message)") }
    } else {
        $ep = Find-LiveDevToolsEndpoint $B.UserDataDir $B.MainCmd
        if ($ep) {
            $ws = $null
            try {
                $ws = Connect-CdpBrowser $ep $Label
                if (Invoke-CdpRestore $ws $Ubo.Id $Settings.Compact $leaf $EnableCloud $Ubo.ProfilePath) {
                    return @{ Ok = $true; Method = 'live CDP' }
                }
                $reasons.Add('live CDP unverified')
            } catch {
                $reasons.Add("live CDP: $($_.Exception.Message)")
            } finally { Close-CdpEndpoint $ws $ep }
        }
    }

    # 2) Closed browser: temporary headless CDP session on loopback (closes only itself)
    if ((@(Get-ExePids $B.Exe).Count -eq 0) -and $B.UserDataDir) {
        $ep = Start-TempDevToolsBrowser $B $B.UserDataDir $Ubo
        if ($ep) {
            $ws = $null
            try {
                $ws = Connect-CdpBrowser $ep $Label
                if (Invoke-CdpRestore $ws $Ubo.Id $Settings.Compact $leaf $EnableCloud $Ubo.ProfilePath) {
                    return @{ Ok = $true; Method = 'headless CDP' }
                }
                $reasons.Add('headless CDP unverified')
            } catch {
                $reasons.Add("headless CDP: $($_.Exception.Message)")
            } finally { Close-CdpEndpoint $ws $ep }
        } else {
            $reasons.Add('headless CDP port unavailable')
        }
    }

    # 3) Running browser without DevTools port (or CDP blocked): Windows UI Automation, no restart
    if (-not $NoUiAutomation) {
        try {
            $ur = Invoke-UiaRestore $B $Ubo $BackupPath
            if ($ur.Ok) { return @{ Ok = $true; Method = 'UI Automation' } }
            $reasons.Add("UIA: $($ur.Reason)")
        } catch {
            $reasons.Add("UIA: $($_.Exception.Message)")
        }
    } else {
        $reasons.Add('UIA disabled by -NoUiAutomation')
    }

    return @{ Ok = $false; Method = $null; Reason = ($reasons -join '; ') }
}

# ---------------- main ----------------
$verInfo = Resolve-TargetVersion
if (-not $verInfo -and -not $RestoreOnly) {
    Write-Tag 'ERR' 'could not resolve latest uBlock Origin version (pass -Version)' 'Red'
    Finish 2; return
}
$latest    = if ($verInfo) { $verInfo.Version } else { 'installed' }
$latestCmp = if ($verInfo) { ConvertTo-UboVersion $latest } else { $null }
$appliedFile  = Join-Path $StageDir 'applied-settings.json'
$appliedState = Read-AppliedState $appliedFile
$backupLeaf   = 'uBO_Recommend_Settings.txt'

# Discover installed and running browsers (deduplicated by full executable path)
$runMap     = Get-RunningBrowserMap
$candidates = New-Object System.Collections.Generic.List[object]
$seenExe    = @{}
function Add-Candidate([string]$Path, [string]$Source) {
    if ([string]::IsNullOrWhiteSpace($Path)) { return }
    $p = $Path.Trim().Trim('"')
    if (Test-Path -LiteralPath $p -PathType Container) {
        foreach ($g in @('turbo.exe','Application\turbo.exe','chrome.exe','Application\chrome.exe','msedge.exe','Application\msedge.exe','brave.exe','Application\brave.exe','vivaldi.exe','Application\vivaldi.exe','opera.exe','browser.exe','Application\browser.exe','thorium.exe','Application\thorium.exe','firefox.exe','librewolf.exe','waterfox.exe','floorp.exe','zen.exe')) {
            $try = Join-Path $p $g
            if (Test-Path -LiteralPath $try -PathType Leaf) { $p = $try; break }
        }
    }
    if (-not (Test-Path -LiteralPath $p -PathType Leaf)) { return }
    try { $p = (Get-Item -LiteralPath $p).FullName } catch { }
    $k = $p.ToLowerInvariant()
    if (-not $seenExe.ContainsKey($k)) { $seenExe[$k] = $true; $candidates.Add(@{ Exe = $p; Source = $Source }) }
}

foreach ($bp in $BrowserPath) { Add-Candidate $bp 'param' }
foreach ($rk in $runMap.Keys) { Add-Candidate $runMap[$rk].Exe 'running' }
foreach ($smi in @('HKCU:\SOFTWARE\Clients\StartMenuInternet','HKLM:\SOFTWARE\Clients\StartMenuInternet','HKLM:\SOFTWARE\WOW6432Node\Clients\StartMenuInternet')) {
    if (-not (Test-Path -LiteralPath $smi)) { continue }
    foreach ($sub in @(Get-ChildItem -LiteralPath $smi -ErrorAction SilentlyContinue)) {
        $cmd = (Get-ItemProperty -LiteralPath (Join-Path $sub.PSPath 'shell\open\command') -ErrorAction SilentlyContinue).'(default)'
        Add-Candidate (Get-ExeFromCommand $cmd) 'registry'
    }
}
foreach ($ap in @('HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths','HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths')) {
    foreach ($n in @('turbo.exe','msedge.exe','chrome.exe','brave.exe','vivaldi.exe','opera.exe','browser.exe','thorium.exe','firefox.exe','librewolf.exe','waterfox.exe','floorp.exe','zen.exe')) {
        $ak = Join-Path $ap $n
        if (Test-Path -LiteralPath $ak) { Add-Candidate (Get-ItemProperty -LiteralPath $ak -ErrorAction SilentlyContinue).'(default)' 'registry' }
    }
}
$uninst = @()
foreach ($uk in @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*','HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*','HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*')) {
    $uninst += @(Get-ItemProperty -Path $uk -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName })
}
foreach ($d in $BROWSER_DEFS) {
    foreach ($re in @($uninst | Where-Object { $_.DisplayName -match $d.Reg })) {
        if ($re.InstallLocation) { Add-Candidate ([string]$re.InstallLocation) 'registry' }
        if ($re.DisplayIcon)     { Add-Candidate (Get-ExeFromCommand ([string]$re.DisplayIcon)) 'registry' }
    }
    foreach ($ex in $d.Exes) { Add-Candidate $ex 'standard' }
}

$inventory  = New-Object System.Collections.Generic.List[object]
$strayDirs  = New-Object System.Collections.Generic.List[string]
foreach ($c in $candidates) {
    $id = Resolve-BrowserIdentity $c.Exe
    if (-not $id) { continue }
    if ($Browser -ne 'All' -and $id.Id -ine $Browser) { continue }
    if (-not $Portable -and $id.Mode -eq 'Portable') { continue }

    $dir = Split-Path $c.Exe -Parent
    $rk  = $c.Exe.ToLowerInvariant()
    $ri  = if ($runMap.ContainsKey($rk)) { $runMap[$rk] } else { $null }
    $udPath = $null; $udSrc = 'none'; $ubo = $null

    if ($id.Engine -eq 'Chromium') {
        $ov = if ($UserDataDir -and ($Browser -ne 'All' -or $c.Source -eq 'param')) { $UserDataDir } else { $null }
        $ud = Find-ChromiumUserData $id.Id $dir $ri $ov $id.Mode
        if (-not $ud -and $UserDataDir) { $ud = Find-ChromiumUserData $id.Id $dir $ri $UserDataDir $id.Mode }
        if ($ud) {
            $udPath = $ud.Path; $udSrc = $ud.Source
            $ubo = Find-InstalledChromiumUbo $udPath $(if ($ri) { $ri.ProfileDir } else { $null })
        }
        $stray = Join-Path $dir "Extensions\$CWS_ID"
        if ((Test-Path -LiteralPath $stray) -and -not (Test-Path -LiteralPath (Join-Path $dir 'Preferences'))) {
            $extBeside = Join-Path $dir 'Extensions'
            if (-not ($ubo -and $ubo.UnpackedPath -and $ubo.UnpackedPath.StartsWith($extBeside, [StringComparison]::OrdinalIgnoreCase))) {
                $strayDirs.Add($extBeside)
            }
        }
    } else {
        $gp = Find-GeckoProfiles $id.Id $dir $ri $id.Mode
        $udSrc = $gp.Source
        if ($gp.Profiles.Count -gt 0) {
            $udPath = $gp.Profiles[0]
            $ubo = Find-InstalledGeckoUbo $gp.Profiles
        }
    }

    $uboVer = if ($ubo) { $ubo.Version } else { 'none' }
    $uboCmp = if ($ubo) { ConvertTo-UboVersion $ubo.Version } else { $null }
    $wantStable = [bool]$Stable -and (-not $Prerelease)
    # Newest build on the Edge Add-ons channel: the ceiling for the Edge-id build
    # (Edge publishes stable only). Resolved lazily and cached.
    $stableCmp = $null
    if ($ubo -and $ubo.Id -eq $EDGE_ID) {
        $edgeCeiling = Get-EdgeChannelVersion
        if ($edgeCeiling) { $stableCmp = ConvertTo-UboVersion $edgeCeiling }
    }
    $action = 'Install'
    if ($id.Id -eq 'chrome' -and $id.Major -ge 139) { $action = 'Unsupported' }
    elseif ($RestoreOnly) { $action = if ($ubo) { 'Restore' } else { 'Install' } }
    elseif ($Force) { $action = if ($ubo) { 'Reinstall' } else { 'Install' } }
    elseif ($uboCmp -and $latestCmp -and $uboCmp -ge $latestCmp) { $action = 'UpToDate' }
    elseif ($ubo -and $wantStable -and $verInfo -and $verInfo.Pre -and ($ubo.Version -notmatch '(?i)(rc|b)\d')) {
        $action = 'Hold'
    }
    elseif ($ubo -and $ubo.Id -eq $EDGE_ID -and $stableCmp -and $uboCmp -and $uboCmp -ge $stableCmp) {
        # The Edge Add-ons build (odfafep...) publishes stable only, and the GitHub CRX is a
        # different extension id (cjpalhd...) - installing it would add a second uBlock.
        # Held only when it is already at the newest stable for that channel.
        $action = 'Hold'
    }
    elseif ($ubo) { $action = 'Update' }

    $expUd = if ($ri -and $ri.ExplicitUserData) { $ri.ExplicitUserData } elseif ($udSrc -eq 'param') { $udPath } else { $null }
    $entry = [pscustomobject]@{
        Id = $id.Id; Name = $id.Name; Engine = $id.Engine; Mode = $id.Mode
        Version = $id.Version; PolicyKey = $id.PolicyKey; Exe = $c.Exe; Dir = $dir
        Running = [bool]$ri; Pids = $(if ($ri) { $ri.Count } else { 0 })
        MainCmd = $(if ($ri) { $ri.MainCmd } else { '' })
        ExplicitUserData = $expUd
        ProfileDir = $(if ($ri) { $ri.ProfileDir } else { $null })
        UserDataDir = $udPath; UdSource = $udSrc
        UboInfo = $ubo
        UboId = $(if ($ubo) { $ubo.Id } else { $null })
        UboProfile = $(if ($ubo) { $ubo.Profile } else { $null })
        UboVersion = $uboVer; IsUnpacked = $(if ($ubo) { $ubo.IsUnpacked } else { $false })
        UnpackedPath = $(if ($ubo) { $ubo.UnpackedPath } else { $null })
        Channel = $(if ($ubo) { Get-UpdateChannel $ubo } else { '-' })
        Action = $action; Settings = 'pending'
    }
    $sk = Get-AppliedStampKey $entry $ubo
    if ($appliedState.ContainsKey($sk)) { $entry.Settings = [string]$appliedState[$sk].method }
    elseif (Test-AdminSettingsPresent $entry) { $entry.Settings = 'policy' }
    elseif ($id.Engine -eq 'Chromium' -and $ubo -and (Test-UboRestoreInLevelDb $ubo.ProfilePath $ubo.Id 0 $backupLeaf $udPath)) { $entry.Settings = 'restored' }
    elseif ($action -eq 'Unsupported') { $entry.Settings = '-' }
    $inventory.Add($entry)
}

if ($inventory.Count -eq 0) {
    if ($script:BlindProcs.Count -gt 0) {
        Write-Tag 'ERR' ("running browser(s) [{0}] hid their path (elevated); re-run as admin or pass -BrowserPath" -f ($script:BlindProcs -join ', ')) 'Red'
        Finish 3; return
    }
    Write-Tag 'ERR' 'no supported browsers detected' 'Red'
    Finish 4; return
}

if ($ScanOnly) {
    $srcTag = if ($verInfo) { $verInfo.Source } else { 'offline' }
    Write-Host ("{0} {1}  |  Target: uBlock Origin {2} ({3})  |  Admin: {4}" -f $script:ScriptName, $ScriptVersion, $latest, $srcTag, $IsAdmin)
    $inventory | Select-Object Name, Mode, Running, Pids, UboVersion, Channel, Action, Settings, UdSource, UserDataDir | Format-Table -AutoSize
    if (@($inventory | Where-Object { $_.Action -eq 'Hold' }).Count -gt 0) {
        Write-Tag 'NOTE' 'Hold = Edge Add-ons build already at the newest stable for that channel (the GitHub CRX is a different extension id)' 'Cyan'
    }
    foreach ($sd in $strayDirs) { Write-Tag 'NOTE' "stray rev 1.5.1 folder (safe to delete): $sd" 'Cyan' }
    Finish 0; return
}

$supported = @($inventory | Where-Object { $_.Action -ne 'Unsupported' })
# Deferred: printed only on non-clean outcomes (a fully successful run stays quiet).
$mv2Notes = @($inventory | Where-Object { $_.Action -eq 'Unsupported' } |
    ForEach-Object { "{0} {1}: MV2 removed upstream (skipped; use uBlock Origin Lite)" -f $_.Name, $_.Version })
if ($supported.Count -eq 0) {
    foreach ($n in $mv2Notes) { Write-Tag 'NOTE' $n 'Gray' }
    Write-Tag 'ERR' 'no MV2-supported browsers found to install uBlock Origin' 'Red'
    Finish 4; return
}

# Early exit when every supported detected browser is already at or above the target.
# An installed build newer than the most recent release is simply up to date - no warning.
$pending = @($supported | Where-Object { $_.Action -notin @('UpToDate','Hold') })
if (-not $RestoreOnly -and -not $Force -and $pending.Count -eq 0) {
    $ch = $supported[0].Channel
    $selfNote = if ($ch -in @('github-cdn','edge-cdn','cws-cdn','amo-cdn')) { "channel=$ch, browser self-updates" } else { "channel=$ch" }
    $curText  = (@($supported | ForEach-Object { $_.UboVersion } | Where-Object { $_ -and $_ -ne 'none' } | Sort-Object -Unique) -join ', ')
    if (-not $curText) { $curText = $supported[0].UboVersion }
    $newer = @($supported | Where-Object {
        $_.UboVersion -and $_.UboVersion -ne 'none' -and $latestCmp -and
        (ConvertTo-UboVersion $_.UboVersion) -and ((ConvertTo-UboVersion $_.UboVersion) -gt $latestCmp)
    })
    $held = @($supported | Where-Object { $_.Action -eq 'Hold' })
    $stableTxt = $script:EdgeVer
    if (-not $stableTxt) { $stableTxt = 'stable' }
    if ($newer.Count -gt 0) {
        Write-Host ("uBlock Origin {0} already installed - nothing to do (newer than the most recent release {1} from {2}; {3})" -f $curText, $latest, $verInfo.Source, $selfNote) -ForegroundColor Green
    } elseif ($held.Count -gt 0) {
        Write-Host ("uBlock Origin {0} installed - already at the newest stable {1} for this channel; nothing to do (use -Prerelease to install {2})" -f $curText, $stableTxt, $latest) -ForegroundColor Green
    } else {
        Write-Host ("uBlock Origin {0} already installed - nothing to do ({1})" -f $curText, $selfNote) -ForegroundColor Green
    }
    if (-not $SkipRestore) {
        $unstamped = @($supported | Where-Object { $_.Settings -eq 'pending' } | ForEach-Object { $_.Name })
        if ($unstamped.Count -gt 0) {
            Write-Warn ("RU AdList settings not yet recorded for {0}; run with -RestoreOnly to import" -f ($unstamped -join ', '))
        }
    }
    Finish 0; return
}

# Wrap the whole 'if' in @() so $work is ALWAYS an array. A single-element result
# assigned from an 'if' expression is unrolled to a scalar, and a scalar PSCustomObject
# has no .Count in Windows PowerShell 5.1 - which made "$idx / $work.Count" divide by zero.
$work = @(if ($RestoreOnly) {
    $supported
} elseif (-not $SkipRestore) {
    $supported | Where-Object { ($_.Action -notin @('UpToDate','Hold')) -or $_.Settings -eq 'pending' }
} else {
    $pending
})
$workCount = $work.Count

if ($RestoreOnly) {
    Write-Step ("restore-only - {0} browser(s) targeted" -f $workCount) 15
} else {
    # "(github-rc)" in the target line already marks a prerelease; no extra NOTE on success.
    Write-Step ("target {0} ({1}) - {2} of {3} browser(s) to update" -f $latest, $verInfo.Source, $pending.Count, $supported.Count) 15
}

if (-not (Test-Path -LiteralPath $StageDir)) { New-Item -ItemType Directory -Path $StageDir -Force | Out-Null }
$settings = $null; $backupPath = Join-Path $StageDir $backupLeaf; $adminJson = $null
$cloudTag = if ($Cloud) { 'on' } else { 'off' }
if (-not $SkipRestore) {
    # Same-day cache: the wiki backup rarely changes, and re-runs must stay under budget.
    $cacheOk = $false
    if ((Test-Path -LiteralPath $backupPath -PathType Leaf) -and -not $RefreshSettings) {
        try {
            if ((Get-Item -LiteralPath $backupPath).LastWriteTime.Date -eq (Get-Date).Date) {
                $cachedRaw = Get-Content -LiteralPath $backupPath -Raw -Encoding UTF8
                $cachedCfg = $cachedRaw | ConvertFrom-Json
                if ([bool]$cachedCfg.userSettings.cloudStorageEnabled -eq $Cloud) {
                    $compact = $cachedCfg | ConvertTo-Json -Depth 40 -Compress
                    $settings = [pscustomobject]@{ Source = 'cached today'; Pretty = $cachedRaw; Compact = $compact; Sha256 = (Get-JsonSha256 $compact) }
                    $cacheOk = $true
                }
            }
        } catch { }
    }
    if (-not $cacheOk) {
        $settings = Get-RuAdlistSettings $Cloud
        [IO.File]::WriteAllText($backupPath, $settings.Pretty, $Utf8NoBom)
    }
    $adminJson = $settings.Compact
    Write-Step ("RU AdList settings ready ({0}, cloud {1})" -f $settings.Source, $cloudTag) 25
}

$recordStamp = {
    param($B, $Ubo, [string]$Method)
    if (-not $settings) { return }
    $k = Get-AppliedStampKey $B $Ubo
    $appliedState[$k] = [ordered]@{
        settingsSha = $settings.Sha256
        uboId       = $(if ($Ubo) { $Ubo.Id } else { $null })
        uboVersion  = $(if ($Ubo) { $Ubo.Version } else { $latest })
        method      = $Method
        timestamp   = (Get-Date -Format 'yyyy-MM-ddTHH:mm:ss')
    }
    Save-AppliedState $appliedState $appliedFile
}

$policyOk = 0; $installedOk = 0; $prompted = 0; $unpackedOk = 0
$restoredOk = 0; $restoreFailed = 0; $skipped = 0; $idx = 0; $alreadyOk = 0; $selfUpd = 0
$unconfirmedCrx = $null; $needAdminHint = $false; $needFallbackNote = $false
$crxBlockedByDownload = $false

foreach ($b in $work) {
    $idx++
    $pct         = 25 + [int][math]::Round(65 * ($idx / [math]::Max(1, $workCount)))
    $label       = if ($b.Mode -eq 'Portable') { "$($b.Name) (Portable)" } else { $b.Name }
    $needInstall = (-not $RestoreOnly) -and ($b.Action -notin @('UpToDate','Hold'))
    $liveEp = $null; $liveWs = $null
    try {
        if ($b.Engine -eq 'Gecko') {
            $wrote = $false
            try {
                Set-GeckoPolicy $b.Dir $adminJson $needInstall
                $wrote = $true
            } catch {
                if ($IsAdmin) { throw }
            }
            if ($wrote) {
                if ($needInstall) { $policyOk++ }
                if (-not $SkipRestore) { $restoredOk++; & $recordStamp $b $b.UboInfo 'policies.json' }
                $msg = if ($needInstall -and -not $SkipRestore) { 'policies.json + adminSettings written (no restart)' }
                       elseif ($needInstall) { 'policies.json written (no restart)' }
                       else { "settings written to policies.json (cloud $cloudTag, no restart)" }
                Write-Step "$label - $msg" $pct
            } else {
                $msOk = $false
                if (-not $SkipRestore) { $msOk = Set-GeckoManagedStorage $adminJson }
                if ($needInstall) {
                    $xpi = $null
                    try { $xpi = Get-GitHubAsset '.firefox.signed.xpi' $latest } catch { }
                    if (-not $xpi) {
                        $xpi = Save-Package -Url $AMO_XPI -OutFile (Join-Path $StageDir 'uBlock0_latest.firefox.signed.xpi')
                    }
                    Start-Process -FilePath $b.Exe -ArgumentList ('"{0}"' -f $xpi) | Out-Null
                    $prompted++; $needAdminHint = $true
                }
                if (-not $SkipRestore) {
                    if ($msOk) {
                        $restoredOk++; & $recordStamp $b $b.UboInfo 'HKCU ManagedStorage'
                        $msg = if ($needInstall) { "force_installed + HKCU ManagedStorage written (silent, no restart)" }
                               else { "settings written via HKCU ManagedStorage (cloud $cloudTag, no restart)" }
                        Write-Step "$label - $msg" $pct
                    } else {
                        $restoreFailed++; $needFallbackNote = $true
                        Write-Warn ("{0}: could not write policies.json or HKCU ManagedStorage (run elevated)" -f $label)
                    }
                } else {
                    Write-Step "$label - opened $(Split-Path $xpi -Leaf) (no restart)" $pct
                }
            }
            continue
        }

        # Chromium: never guess or write Extensions\ beside the executable
        if ($b.Mode -eq 'Portable' -and -not $b.UserDataDir) {
            throw 'User Data folder not found (check chrome://version or pass -UserDataDir)'
        }

        $ubo = $b.UboInfo
        $settingsViaPolicy = $null
        $promptUtc = [DateTime]::UtcNow
        $crxUsed = $null
        $crxChannels = @()
        $script:WaitSaid = $false
        # A packed store build owns its own updates (update_url -> store/CDN). Opening a CRX
        # over it is refused by Chromium 137+ and turns into a download prompt, so the
        # browser is asked to update itself instead.
        $storeChan = if ($b.UboInfo) { Get-UpdateChannel $b.UboInfo } else { 'unknown' }
        $selfUpdate = ($storeChan -in @('github-cdn','edge-cdn','cws-cdn','amo-cdn'))
        $useSelfUpdate = $false
        $installedThis = $false
        $triedCrx = $false
        $pendingNextStart = $false
        $installNote = ''

        if ($needInstall) {
            if ($b.IsUnpacked -and $b.UnpackedPath) {
                $src = Get-UnpackedBuild $latest
                Sync-UnpackedDir $src $b.UnpackedPath
                $reloaded = $false
                if ($b.Running) {
                    $liveEp = Find-LiveDevToolsEndpoint $b.UserDataDir $b.MainCmd
                    if ($liveEp) {
                        try {
                            $liveWs = Connect-CdpBrowser $liveEp $label
                            $reloaded = Invoke-CdpReloadExtension $liveWs $b.UboId
                        } catch { Close-CdpEndpoint $liveWs $liveEp; $liveWs = $null; $liveEp = $null }
                    }
                }
                $ubo = Find-InstalledChromiumUbo $b.UserDataDir $b.ProfileDir
                $unpackedOk++
                $installNote = if ($reloaded) { 'unpacked updated & reloaded' } else { 'unpacked updated in place' }
            } elseif ($b.PolicyKey -and -not $UseCrx -and -not $UseUnpacked -and $NoConfirm -and -not $RequireConfirm) {
                # Silent route: ExtensionInstallForcelist (id;Edge update feed) installs without
                # an Add extension prompt. HKLM when elevated, HKCU otherwise. Applies on the
                # browser's own next policy refresh/start - the script never restarts it.
                $extra = if ($b.Id -eq 'edge') { @($b.UboId) } else { @($CWS_ID, $b.UboId) }
                $hive = if ($IsAdmin) { 'HKLM' } else { 'HKCU' }
                $silentOk = $false
                try {
                    $null = Set-ChromiumPolicy $b.PolicyKey $adminJson $extra $true $hive
                    $silentOk = $true
                } catch {
                    Write-Warn ("{0}: {1} force-list failed ({2}) - using CRX channel" -f $label, $hive, $_.Exception.Message)
                    $crxChannels = @(Get-CrxChannels $(if ($verInfo) { $verInfo.Source } else { 'github' }) $(if ($b.UboInfo) { $b.UboInfo.Id } else { $null }))
                }
                if ($silentOk) {
                    $policyOk++; $pendingNextStart = $true
                    if (-not $SkipRestore) { $settingsViaPolicy = "$hive policy" }
                    $installNote = "$hive ExtensionInstallForcelist written (silent, no user prompt)"
                }
            } elseif ($UseUnpacked) {
                $src = Get-UnpackedBuild $latest
                if (-not $b.Running) {
                    Start-BrowserWithArg $b ('"--load-extension=' + $src + '"')
                    $installNote = "launched with unpacked build ($src)"
                } else {
                    $installNote = "unpacked staged at $src (load in chrome://extensions)"
                }
                $unpackedOk++
            } elseif ($b.Id -eq 'edge' -and -not $IsAdmin -and -not $UseCrx) {
                $hkcuExt = "HKCU:\Software\Microsoft\Edge\Extensions\$EDGE_ID"
                Set-RegKey $hkcuExt
                New-ItemProperty -LiteralPath $hkcuExt -Name 'update_url' -Value $EDGE_FEED -PropertyType String -Force | Out-Null
                $policyOk++; $pendingNextStart = $true
                $installNote = 'HKCU external extension registered'
            } elseif ($selfUpdate) {
                # Already a store build: let the browser update itself, never open a CRX.
                $useSelfUpdate = $true
                $installNote = "uBlock $($b.UboInfo.Version) self-updates from $storeChan"
            } else {
                # Turbo, Opera, Cent, Thorium, Yandex, or non-elevated Chromium.
                # Channel order only - each CRX is downloaded lazily when its turn comes.
                # The channel whose extension id matches the installed build is used first,
                # so a second copy of uBlock is never installed next to the first.
                $crxChannels = @(Get-CrxChannels $(if ($verInfo) { $verInfo.Source } else { 'github' }) $(if ($b.UboInfo) { $b.UboInfo.Id } else { $null }))
            }
        }

        # Self-update path: trigger the browser's own update check over CDP when a DevTools
        # port is available; otherwise report that the browser updates itself on its schedule.
        if ($useSelfUpdate) {
            $sent = $false
            try { $sent = Invoke-CdpRequestUpdate $b $b.UboInfo.Id } catch { }
            $before = ConvertTo-UboVersion $b.UboInfo.Version
            if ($sent) {
                $newUbo = Wait-ForChromiumUbo $b $b.UboInfo $WaitSec $label $promptUtc $false $false
                $after = if ($newUbo) { ConvertTo-UboVersion $newUbo.Version } else { $null }
                if ($after -and $before -and $after -gt $before) {
                    $ubo = $newUbo; $installedOk++; $installedThis = $true
                    $installNote = "updated $($ubo.Version) via $storeChan (browser's own updater, no prompt)"
                } else {
                    $selfUpd++; $installedThis = $true
                    $installNote = "uBlock $($b.UboInfo.Version) self-updates from $storeChan - browser updates on its own schedule"
                }
            } else {
                $selfUpd++; $installedThis = $true
                $installNote = "uBlock $($b.UboInfo.Version) self-updates from $storeChan - no action needed (enable chrome://inspect/#remote-debugging to trigger it now)"
            }
        }

        # Programmatic install for policy-less Chromium browsers (Turbo, Opera, Cent, Thorium, Yandex).
        # When CLI .crx would pop a Save As / download dialog (Chromium 137+ or prompt_for_download),
        # install programmatically via UI Automation instead of opening a .crx file:
        #   1) chrome://extensions -> Developer mode ON -> Load unpacked -> #32770 Select Folder
        #      (persistent folder %LOCALAPPDATA%\InstalluBlock\uBlock0-chromium, updated in place)
        #   2) Edge Add-ons detail page -> click Get -> auto-confirm Add extension (-UseStore or fallback)
        if ($crxChannels.Count -gt 0) {
            $prefFlags      = Get-ChromiumPrefFlags $b
            $blockReason    = Get-CrxCliBlockReason $b $prefFlags
            $preferStore    = [bool]$UseStore -or ($b.Id -eq 'turbo' -and $Channel -eq 'Edge')
            $allowSameNewer = ($b.Action -eq 'Reinstall')
            $allowStoreAuto = ($Channel -ne 'GitHub') -and (-not $b.UboInfo -or $b.UboInfo.Id -eq $EDGE_ID)
            $runAutoProg    = ($blockReason -and -not $RequireConfirm) -or ($UseStore -and -not $RequireConfirm)
            $progTried      = $false
            $blockedThis    = $false
            $firstCrx       = $null

            if ($runAutoProg) {
                $progTried = $true
                $crxBlockedByDownload = $true
                if ($blockReason) {
                    Write-Warn ("{0}: {1} - installing programmatically via UI Automation" -f $label, $blockReason)
                }
                if ($preferStore -and $allowStoreAuto) {
                    $stRes = Install-EdgeStoreViaUia $b $WaitSec $label $b.UboInfo $promptUtc $allowSameNewer
                    if ($stRes.Ok -and $stRes.Ubo) {
                        $ubo = $stRes.Ubo; $installedOk++; $installedThis = $true
                        $installNote = "installed $($ubo.Version) via edge-store (UIA, self-updates from CDN)"
                    } else {
                        Write-Warn ("{0}: Edge Add-ons UIA install failed ({1})" -f $label, $stRes.Reason)
                    }
                }
                if (-not $installedThis -and -not $UseStore) {
                    $unRes = Install-ChromiumUnpackedViaUia $b $latest $label $b.UboInfo $promptUtc $allowSameNewer
                    if ($unRes.Ok -and $unRes.Ubo) {
                        $ubo = $unRes.Ubo; $unpackedOk++; $installedThis = $true
                        $installNote = "installed $($ubo.Version) programmatically (unpacked via chrome://extensions UIA)"
                    } else {
                        Write-Warn ("{0}: chrome://extensions UIA install failed ({1})" -f $label, $unRes.Reason)
                        if (-not $preferStore -and $allowStoreAuto) {
                            $stRes = Install-EdgeStoreViaUia $b $WaitSec $label $b.UboInfo $promptUtc $allowSameNewer
                            if ($stRes.Ok -and $stRes.Ubo) {
                                $ubo = $stRes.Ubo; $installedOk++; $installedThis = $true
                                $installNote = "installed $($ubo.Version) via edge-store fallback (UIA, self-updates from CDN)"
                            } else {
                                Write-Warn ("{0}: Edge Add-ons UIA fallback failed ({1})" -f $label, $stRes.Reason)
                            }
                        }
                    }
                }
                $triedCrx = $true
                if (-not $installedThis -and -not $ubo) {
                    $skipped++
                    if (-not $SkipRestore) { $restoreFailed++ }
                    $needFallbackNote = $false
                    Write-Warn ("{0}: programmatic install did not complete (no download dialog triggered)" -f $label)
                    continue
                }
            }

            if (-not $progTried) {
                for ($chIdx = 0; $chIdx -lt $crxChannels.Count; $chIdx++) {
                    $chName  = $crxChannels[$chIdx]
                    $hasNext = ($chIdx -lt ($crxChannels.Count - 1))
                    $cand = $null
                    try { $cand = Get-CrxFromChannel $chName $latest }
                    catch {
                        Write-Warn ("{0}: {1} CRX unavailable ({2})" -f $label, $chName, $_.Exception.Message)
                        continue
                    }
                    if (-not $cand) { continue }
                    $triedCrx = $true
                    if ($cand.Path -and -not $firstCrx) { $firstCrx = $cand.Path }
                    $crxUsed = $firstCrx
                    $promptUtc = [DateTime]::UtcNow
                    $allowSame = ($cand.Channel -eq 'edge-cdn')
                    # UIA is best-effort and shares the single $WaitSec budget with Wait-ForChromiumUbo.
                    $opened = @{ Clicked = $false; Method = 'user'; Ubo = $null; BlockedByDownload = $false; Reason = $null }
                    try { $opened = Open-CrxWithAutoConfirm $b $cand.Path $WaitSec $b.UboInfo $promptUtc $allowSameNewer $allowSame }
                    catch { Write-Warn ("{0}: UI Automation unavailable ({1}); confirm the prompt in the browser" -f $label, $_.Exception.Message) }
                    if ($opened.BlockedByDownload) {
                        $blockedThis = $true; $crxBlockedByDownload = $true
                        Write-Warn ("{0}: {1} - switching to programmatic chrome://extensions install" -f $label, $opened.Reason)
                        $unRes = Install-ChromiumUnpackedViaUia $b $latest $label $b.UboInfo $promptUtc $allowSameNewer
                        if ($unRes.Ok -and $unRes.Ubo) {
                            $ubo = $unRes.Ubo; $unpackedOk++; $installedThis = $true
                            $installNote = "installed $($ubo.Version) programmatically (unpacked via chrome://extensions UIA)"
                            break
                        }
                        Write-Warn ("{0}: chrome://extensions UIA install failed ({1})" -f $label, $unRes.Reason)
                        if ($allowStoreAuto) {
                            $stRes = Install-EdgeStoreViaUia $b $WaitSec $label $b.UboInfo $promptUtc $allowSameNewer
                            if ($stRes.Ok -and $stRes.Ubo) {
                                $ubo = $stRes.Ubo; $installedOk++; $installedThis = $true
                                $installNote = "installed $($ubo.Version) via edge-store fallback (UIA, self-updates from CDN)"
                                break
                            }
                        }
                        break
                    }
                    $autoTag = if ($opened.Clicked) { ', auto-confirmed (UIA)' } else { '' }
                    $installNote = "opened $(Split-Path $cand.Path -Leaf) ($($cand.Channel)$autoTag)"
                    $newUbo = $opened.Ubo
                    $remSec = [math]::Max(1, [int][math]::Ceiling($WaitSec - ([DateTime]::UtcNow - $promptUtc).TotalSeconds))
                    if ($newUbo) {
                        Start-Sleep -Milliseconds 300
                    } else {
                        $newUbo = Wait-ForChromiumUbo $b $b.UboInfo $remSec $label $promptUtc $allowSameNewer $allowSame
                    }
                    $elapsedSec = [math]::Max(1, [int][math]::Round(([DateTime]::UtcNow - $promptUtc).TotalSeconds))
                    $beforeId  = if ($b.UboInfo) { $b.UboInfo.Id } else { $null }
                    $beforeVer = if ($b.UboInfo) { $b.UboInfo.Version } else { $null }
                    $afterId   = if ($newUbo) { $newUbo.Id } else { $null }
                    $afterVer  = if ($newUbo) { $newUbo.Version } else { $null }
                    $idOk = if ($newUbo -and $newUbo.IsUnpacked) { $true } else { [bool]($afterId -and $afterId -eq $cand.ExtId) }
                    $grew = $false
                    if ($afterVer) {
                        if (-not $beforeVer) { $grew = $true }
                        else {
                            $bc = ConvertTo-UboVersion $beforeVer; $ac = ConvertTo-UboVersion $afterVer
                            if ($ac -and $bc -and $ac -gt $bc) { $grew = $true }
                        }
                    }
                    if ($newUbo -and $idOk -and ($grew -or $allowSameIfNewer)) {
                        $ubo = $newUbo; $installedOk++; $installedThis = $true
                        $chan = Get-UpdateChannel $ubo
                        $suffix = if ($chan -in @('github-cdn','edge-cdn','cws-cdn','amo-cdn')) { ' (self-updates from CDN)' }
                                  elseif ($chan -eq 'local') { ' (unpacked build: update via InstalluBlock.ps1)' } else { '' }
                        $installNote = "installed $($ubo.Version) via $($cand.Channel)$suffix"
                        break
                    }
                    if ($newUbo -and $idOk -and -not $grew) {
                        # The channel has no newer build (Edge Add-ons publishes stable only).
                        $ubo = $newUbo; $installedThis = $true; $alreadyOk++
                        $installNote = "already $($ubo.Version) via $($cand.Channel) (channel serves no newer build)"
                        break
                    }
                    if ($newUbo -and -not $idOk -and $beforeId) {
                        Write-Warn ("{0}: {1} would add a second uBlock (id {2}) - skipped" -f $label, $cand.Channel, $cand.ExtId)
                    } elseif ($hasNext) {
                        Write-Warn ("{0}: {1} not confirmed within {2}s - trying next channel" -f $label, $cand.Channel, $elapsedSec)
                    } else {
                        Write-Warn ("{0}: {1} not confirmed within {2}s" -f $label, $cand.Channel, $elapsedSec)
                    }
                }
                if (-not $triedCrx) {
                    $src = Get-UnpackedBuild $latest
                    if (-not $b.Running) { Start-BrowserWithArg $b ('"--load-extension=' + $src + '"') }
                    $unpackedOk++
                    $installNote = "CRX unavailable; unpacked staged at $src"
                } elseif (-not $installedThis -and -not $ubo) {
                    if ($blockedThis) {
                        $skipped++
                        if (-not $SkipRestore) { $restoreFailed++ }
                        Write-Warn ("{0}: programmatic install did not complete (no download dialog triggered)" -f $label)
                    } else {
                        $prompted++; $unconfirmedCrx = $crxUsed
                        if (-not $SkipRestore) { $restoreFailed++ }
                        Write-Warn ("{0}: no channel confirmed the install; confirm it, then run -RestoreOnly" -f $label)
                    }
                    continue
                } elseif (-not $installedThis) {
                    $prompted++; $unconfirmedCrx = $crxUsed
                }
            }
        }

        if ($SkipRestore) {
            Write-Step "$label - $installNote (no restart)" $pct
            continue
        }

        # Check whether identical settings were already stamped for this exact install
        $sk = Get-AppliedStampKey $b $ubo
        $prev = if ($appliedState.ContainsKey($sk)) { $appliedState[$sk] } else { $null }
        if (-not $Force -and -not $RestoreOnly -and -not $needInstall -and $prev -and $prev.settingsSha -eq $settings.Sha256) {
            continue
        }

        # Try managed-storage policy (HKLM if admin, HKCU if writable) for policy-capable browsers
        if (-not $settingsViaPolicy -and $b.PolicyKey) {
            $curId = if ($ubo) { $ubo.Id } else { $b.UboId }
            $extra = if ($b.Id -eq 'edge') { @($curId) } else { @($CWS_ID, $curId) }
            if ($IsAdmin) {
                Set-ChromiumPolicy $b.PolicyKey $adminJson $extra $false 'HKLM'
                $settingsViaPolicy = 'HKLM policy'
            } elseif (Set-ChromiumAdminSettingsHkcu $b.PolicyKey $adminJson $extra) {
                $settingsViaPolicy = 'HKCU policy'
            } else {
                $needAdminHint = $true
            }
        }

        # Also apply immediately over live CDP if a debug port is already open on a policy browser
        $impMethod = $settingsViaPolicy
        if ($settingsViaPolicy) {
            if ($ubo -and $b.Running) {
                if ($liveWs -and $liveWs.State -eq [System.Net.WebSockets.WebSocketState]::Open) {
                    try {
                        if (Invoke-CdpRestore $liveWs $ubo.Id $settings.Compact $backupLeaf $Cloud $ubo.ProfilePath) {
                            $impMethod = "$settingsViaPolicy + live CDP"
                        }
                    } catch { }
                } else {
                    $ep = Find-LiveDevToolsEndpoint $b.UserDataDir $b.MainCmd
                    if ($ep) {
                        $ws = $null
                        try {
                            $ws = Connect-CdpBrowser $ep $label
                            if (Invoke-CdpRestore $ws $ubo.Id $settings.Compact $backupLeaf $Cloud $ubo.ProfilePath) {
                                $impMethod = "$settingsViaPolicy + live CDP"
                            }
                        } catch { } finally { Close-CdpEndpoint $ws $ep }
                    }
                }
            }
            $restoredOk++
            & $recordStamp $b $ubo $impMethod
            $prefix = if ($installNote) { "$installNote, " } else { '' }
            Write-Step ("{0} - {1}settings applied via {2} (cloud {3}, no restart)" -f $label, $prefix, $impMethod, $cloudTag) $pct
            continue
        }

        # Policy-less browsers (Turbo, Opera, Cent, Thorium, Yandex) or restricted HKCU: import via CDP / UIA
        if (-not $ubo) {
            if ($pendingNextStart) {
                $restoreFailed++
                Write-Step "$label - $installNote (applies on next start)" $pct
                Write-Warn ("{0}: run elevated for HKLM adminSettings, or re-run -RestoreOnly after Edge installs uBO" -f $label)
            } elseif ($RestoreOnly) {
                throw 'uBlock Origin is not installed in this browser (run without -RestoreOnly)'
            } else {
                $restoreFailed++; $needFallbackNote = $true
                Write-Step "$label - $installNote (no restart)" $pct
                Write-Warn ("{0}: load uBlock Origin first, then run -RestoreOnly to import settings" -f $label)
            }
            continue
        }

        $res = Import-ChromiumUboSettings $b $ubo $settings $backupPath $Cloud $label $liveWs
        if ($res.Ok) {
            $restoredOk++
            & $recordStamp $b $ubo $res.Method
            $prefix = if ($installNote) { "$installNote, " } else { '' }
            Write-Step ("{0} - {1}settings imported via {2} (cloud {3}, no restart)" -f $label, $prefix, $res.Method, $cloudTag) $pct
        } else {
            $restoreFailed++; $needFallbackNote = $true
            if ($installNote) { Write-Step "$label - $installNote (no restart)" $pct }
            Write-Warn ("{0}: settings import failed ({1})" -f $label, $res.Reason)
        }
    } catch {
        $skipped++
        Write-Tag 'SKIP' ("{0}: {1}" -f $label, $_.Exception.Message) 'Yellow'
    } finally {
        if ($liveWs -or $liveEp) { Close-CdpEndpoint $liveWs $liveEp }
    }
}

$done = $policyOk + $installedOk + $prompted + $unpackedOk + $restoredOk
if ($done -eq 0) {
    $why = if ($skipped -gt 0 -or $restoreFailed -gt 0) { "{0} failed/skipped" -f ($skipped + $restoreFailed) } else { 'no targets matched' }
    Write-Tag 'ERR' ("uBlock Origin {0} - nothing completed ({1})" -f $latest, $why) 'Red'
    if ($needFallbackNote) {
        Write-Tag 'NOTE' "enable chrome://inspect/#remote-debugging and re-run -RestoreOnly (backup: $backupPath)" 'Cyan'
    }
    Finish 4; return
}

$parts = New-Object System.Collections.Generic.List[string]
if ($installedOk -gt 0)   { $parts.Add("$installedOk installed") }
if ($alreadyOk -gt 0)     { $parts.Add("$alreadyOk already current") }
if ($selfUpd -gt 0)      { $parts.Add("$selfUpd self-updating") }
if ($policyOk -gt 0)      { $parts.Add("$policyOk policy") }
if ($unpackedOk -gt 0)    { $parts.Add("$unpackedOk unpacked") }
if ($prompted -gt 0)      { $parts.Add("$prompted awaiting confirm") }
if ($restoredOk -gt 0)    { $parts.Add("$restoredOk settings applied") }
if ($restoreFailed -gt 0) { $parts.Add("$restoreFailed settings pending") }
if ($skipped -gt 0)       { $parts.Add("$skipped skipped") }
Write-Step ("uBlock Origin {0} - {1}" -f $latest, ($parts -join ', ')) 100

# Advice lines appear ONLY for the specific step that actually failed.
# A clean success ends with the summary line and the version/time line - zero NOTEs.
if ($unconfirmedCrx) {
    Write-Tag 'NOTE' "drag onto chrome://extensions to finish installing: $unconfirmedCrx" 'Cyan'
}
if ($needFallbackNote -and $restoreFailed -gt 0) {
    $clip = ''
    try { Set-Clipboard -Value $backupPath -ErrorAction Stop; $clip = ' (copied to clipboard)' } catch { }
    Write-Tag 'NOTE' "fallback: enable chrome://inspect/#remote-debugging and run -RestoreOnly, or import $backupPath$clip" 'Cyan'
}
if ($needAdminHint -and $restoreFailed -gt 0) {
    Write-Warn 'run elevated to write HKLM policies and adminSettings silently'
}
if (($prompted -gt 0 -or $unconfirmedCrx) -and $NoConfirm -and -not $RequireConfirm -and -not $crxBlockedByDownload) {
    Write-Warn 'pass -RequireConfirm to confirm the Add extension prompt manually'
}
if ($skipped -gt 0 -or $restoreFailed -gt 0) {
    foreach ($n in $mv2Notes) { Write-Warn $n }
    foreach ($sd in $strayDirs) { Write-Warn "stray rev 1.5.1 folder (safe to delete): $sd" }
}

if ($skipped -gt 0 -or $restoreFailed -gt 0) { Finish 1; return }
Finish 0; return
