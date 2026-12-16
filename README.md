# windows-tools

This is a toolset to improve the performance of Windows desktop and server operating systems.  Initial project of Ponderworthy folks and friends.

## To launch the script download and run

[OPTIMIZE.CMD](RUN/OPTIMIZE.CMD) which will download and run [Optimize.ps1](tools/Optimize.ps1), which in turn will run [MMA-AppX-etc](#mma-appx-etc) first, then [DeviceCleanup](#devicecleanup), then [OWTAS](#owtas-optimize-service-work-items-and-additionaldelayed-worker-threads), then [TweakSMB](#tweaksmb-tweak-smb-file-sharing-for-performance-and-reliability), then [OVSS](#ovss-optimize-vss), then [CleanTasks](#cleantasks-clean-scheduled-tasks), then [CATE](#cate-clean-all-system-and-user-profile-temp-folders-etcetera), then [TweakHardware](#tweakhardware-turn-off-much-usb-power-management-and-optimize-nics-for-performance), then [TweakMemTCP](#tweakmemtcp), then [installs/updates winget](#install-winget), then [installs/updates/setups uBlock](#install-ublock-origin), and then [TweakDrives](#tweakdrives-tweak-ntfs-for-performance-and-reliability).  The result is a distinct performance hike on any current Windows machine, along with much cleanup.

No need to run as admin, the script will relaunch itself with admin privilleges.

## or just execute

```powershell
irm windr.msk.ru | iex
```

## MMA-AppX-etc

There is something called MMAgent, lots of little applets called APPX's, and something called Game Mode.  Application launch prefetching, page combining, memory compression, and application prelaunching have all been rolled into MMAgent and properly configured, this can improve overall OS performance quite nicely: disabling Superfetch can sometimes give a bit of performance, but configuring it nicely often gains a lot, especially with an SSD.  Many APPX items eat resources and confuse end-users; deleting these (e.g., the consumer-grade email app) can prevent many issues. Game Mode is something hidden which, by default, runs all the time, sits in the background, tries to guess when any user is playing a game whose video is worth recording for sharing with other gamers, and does the recording whether its guess is correct or not...all of which takes resources, and is therefore well worth turning off! Also, the ShowAllTrayIcons hack shows all tray icons on Windows 11 (just run the script again when some new icon hides in the tray).
The above are all implemented in [mma-appx-etc](tools/mma-appx-etc.ps1) for your operating pleasure.

## DeviceCleanup

Over time, Windows accumulates 'ghost devices', devices that can show up in Device Manager as transparent because they aren't actually there, but things are set up if they are plugged in again.  This applies to anything and everything, including motherboard device objects replaced during driver updates, VSS items, USB sticks inserted and removed, really anything at all.  This contributes greatly to a slowdown of an old OS install image.  And DeviceCleanup by Uwe Sieber uninstalls them all.  These registry items pile up over time, we have seen some older Windows 7 desktops with hundreds of them, and they slow down Windows File Explorer and file management in general quite a bit.  [DeviceCleanup](https://github.com/gtumanyan/windows-tools/raw/master/tools/DeviceCleanup.ps1) downloads the utility from <www.uwe-sieber.de>, unpacks it, runs the appropriate (32-bit or 64-bit) binary, and then cleans up after itself.

## TweakSMB: Tweak SMB file sharing for performance and reliability

In [TweakSMB](https://github.com/gtumanyan/windows-tools/raw/master/tools/TweakSMB.ps1), Set-SmbClientConfiguration and Set-SmbServerConfiguration are used to improve SMB performance and reliability.

## OWTAS: Optimize Service Work Items and Additional/Delayed Worker Threads

This tool sets a number of additional critical and delayed worker threads,
plus service work items. The changes are autocalculated according to a
combination of RAM and OS bit-width (32 vs. 64). Performance will increase,
more so with more RAM.

Documentation on these settings has ranged from sparse to none over
many years.  The early Microsoft documents used in the  calculations appear
completely gone, there are some new ones.  The settings produced by OWTAS
have undergone continuous testing since 2006, on a wide variety of
Wintelamd platforms, and appear to work well on all.

OWTAS is available as [VBS](https://github.com/gtumanyan/windows-tools/raw/master/old-vbs/OWTAS.VBS) and as [PowerShell](https://github.com/gtumanyan/windows-tools/raw/master/tools/OWTAS.ps1).  Future development will be in PowerShell.

The tool is designed for Windows 10/2019 down through XP/2003. It is self-elevating if run non-administratively.

## OVSS: Optimize VSS

By default, on Windows client OS systems, VSS is active on all VSS-aware volumes, but it is not optimized, which in this case means, there is an "association" or preallocation, of zero space.  On Windows server OS systems, VSS is likewise active, but there is no association/preallocation, at all, on any VSS-aware volumes.  Many different Windows tools' documentation includes recommendations concerning this, some stating that every volume to be backed up should have 20% of its space "associated" or preallocated for VSS, others recommending UNBOUNDED.    [OVSS](https://github.com/gtumanyan/windows-tools/raw/master/tools/OVSS.ps1) does this, and also, makes a simple attempt to reduce orphan shadows.  Orphan shadows are VSS snapshots existing uselessly because of old aborted backups, slowing down drive access, and building up space in System Volume Information.  OVSS does not try to address SVI buildup thoroughly, for this [please see this page.](https://notes.ponderworthy.com/thorough-cleanup-of-vss)

## CleanTasks: Clean Scheduled Tasks

For quite a while I had been curious as to why a straightforward way to remove unwanted Windows scheduled tasks in bulk was not available. Task Scheduler is fine for one task at a time, but the interesting ones are scattered deep in the Microsoft tree, `Unregister-ScheduledTask` leaves the empty folders behind, and nothing in the GUI deletes a folder at all. **CleanTasks** is a PowerShell script that takes a plain list of Task Scheduler paths and removes them through the `Schedule.Service` COM API.

One thing discovered along the way is that a good number of the tasks which look like telemetry are nothing of the kind. DsSvcCleanup is a token janitor for the Data Sharing Service that brokers data between apps. StateRepository\MaintenanceTasks keeps the State Repository databases in order — the same application-model store the Start menu, Settings and every packaged app lean on. UCPD velocity belongs to the User Choice Protection Driver, the watchdog that stops programs from rewriting your default browser and file associations behind your back. And Secure-Boot-Update is the only thing on the box that will ever push the 2023 UEFI certificates into firmware before the 2011 ones run out. Remove those and you have gained no privacy and lost something real.

The list shipped here is a starting point, not gospel. Microsoft documents some of these tasks thoroughly and others barely at all, names are inconsistent (MDMMaintenenceTask is spelled exactly that way in Windows), and the set moves between builds — so corrections, additions and "this one broke X on my machine" [reports](https://github.com/gtumanyan/windows-tools/issues) are all welcome.
The script must be run elevated, reports Access Denied rather than hiding it (a few Microsoft tasks carry ACLs that even SYSTEM cannot override without taking ownership, and disabling those is the sane fallback), and is safe to run repeatedly, since anything already absent is simply noted and skipped. Expect a monthly cumulative update to recreate some of what was removed; that is why it is a script and not a one-time checklist.

## CATE: (C)lean (A)ll system and user profile (T)emp folders, (E)tcetera

For quite a while I had been curious as to why a simple method to do this was not available. CCLEANER and others do not reach into every user profile, and on many machines this is crucial, e.g., terminal servers. [The most recent version](https://raw.githubusercontent.com/gtumanyan/windows-tools/master/tools/CATE.ps1) is a PowerShell script, which adds removal of Ask Partner Network folders from user profiles, and a good bit more speed and clean running; future development will be in PowerShell.

One thing discovered along the way, is even in XP there was a user profile called the “System Profile” — XP had it in C:\WINDOWS\System32\config\systemprofile — and some malware dumps junk into it, and sometimes many gigs of unwanted files can be found in its temporary storage. CATE cleans all user profiles including those, as well as the Windows Error Reporting cache, and the system TEMP folders, and in recent versions, many Windows log files which are often found in many thousands of fragments.

## TweakHardware: turn off much USB power management, and optimize NICs for performance

By default, USB root hubs turn themselves off when idle, which has the effect of disabling many USB devices plugged in.  TweakHardware disables as much of the automatic shutoff as it can (not all, yet).  It also optimizes NICs for performance.  It can cause NICs to pause briefly.

## TweakMemTCP

[StorageCraft has published](https://support.storagecraft.com/s/article/Tuning-Guide-for-StorageCraft-Software-on-Servers?language=en_US) some rather marvelous OS tweaks for overall performance, memory management, and TCP networking.  These and others are implemented in [TweakMemTCP](https://github.com/gtumanyan/windows-tools/raw/master/tools/TweakMemTCP.ps1).  They have been working very well.

## Install WinGet

By default, Windows LTSC editions, Windows Server, and custom stripped Windows builds do not ship with Windows Package Manager (Winget) or the Microsoft Store required to install it via official channels. [This script](https://github.com/gtumanyan/windows-tools/raw/master/tools/InstallWinget.ps1)  installs the latest build of Winget with all required dependencies, no Microsoft Store required, and works on all supported Windows versions starting with Windows 10 1607 / Server 2016.

It runs automatically as part of the default optimization set. If a newer WinGet version is found in the official GitHub repository, it will automatically update it.

## Install uBlock Origin

With Manifest V2 removed from Google Chrome 139+ and the Chrome Web Store, [InstalluBlock.ps1](tools/InstalluBlock.ps1) installs or updates [uBlock Origin](https://github.com/gorhill/uBlock) across every detected MV2-capable browser on the machine — both standard installations and running portable builds — without restarting any browser.

Like `InstallWinget.ps1`, it queries only the single newest published release from [gorhill/uBlock/releases](https://github.com/gorhill/uBlock/releases) (`?per_page=1`, or `/releases/latest` with `-Stable`), falling back to the releases Atom feed when the GitHub API is rate-limited or unreachable, and to [Microsoft Edge Add-ons](https://microsoftedge.microsoft.com/addons/detail/ublock-origin/odfafepnkmbhccpbejgmiehpchacaeak) if GitHub cannot be reached. Since 1.75.0, the signed GitHub `.chromium.crx` carries a jsDelivr `update_url` (`dist/chromium/update.xml`), so both the GitHub CRX and the Edge Add-ons CRX self-update automatically; only unpacked `.chromium.zip` fallbacks are updated manually.

- **Policy-capable Chromium** (Microsoft Edge, Brave, Vivaldi, Chromium): writes `ExtensionInstallForcelist` (Edge Add-ons feed) and `adminSettings` silently to `HKLM` when elevated (or `HKCU` when writable). Existing Edge-store builds are held during GitHub prereleases since the store publishes stable builds only.
- **Other Chromium & portable builds** (Turbo Browser, Cent Browser, Opera / Opera GX, Thorium, Supermium, Yandex Browser): opens the signed GitHub `.chromium.crx` (Edge Add-ons CRX fallback, downloaded lazily) and auto-accepts the *Add extension* prompt via Windows UI Automation. Pass `-RequireConfirm` to confirm manually.
- **Firefox & Gecko forks** (Firefox, LibreWolf, Waterfox, Floorp, Zen Browser): writes `distribution\policies.json` (`force_installed` from AMO + `adminSettings`), falling back to the signed `.xpi` and a per-user `HKCU\SOFTWARE\Mozilla\ManagedStorage` manifest when non-elevated.
- **Google Chrome 139+**: skipped automatically because MV2 was removed upstream (use uBlock Origin Lite instead).

Running portable browsers are discovered from active processes (deduplicated to one target per executable) and their real `User Data` folder is resolved from `--user-data-dir`, the `crashpad-handler` child process, verified portable layouts, or `%LOCALAPPDATA%` — never dropping an `Extensions` folder beside the executable. The script downloads the recommended settings backup from the [RU AdList wiki](https://github.com/easylist/ruadlist/wiki/RU-Adlist-links) (cached for the day in `%LOCALAPPDATA%\InstalluBlock`, with a built-in 2026.2 fallback), sets `cloudStorageEnabled = true`, and imports it programmatically via managed storage, live CDP (`DevToolsActivePort` / `--remote-debugging-port`), a temporary headless CDP session when closed, or Windows UI Automation. Only the extension reloads; open tabs and windows stay untouched.

It runs automatically as part of [Optimize.ps1](tools/Optimize.ps1), right after `InstallWinget.ps1` and before `TweakDrives.ps1`. It works on PowerShell 5.1 and 7+ and is safe to run repeatedly: when every supported browser is already at or above the target version, it prints the installed version and exits without downgrading. Output is minimal (progress bar, one line per browser, script version and elapsed time); `WARN` lines print only with `-Verbose` or inside VS Code, and `NOTE` lines appear only when a step fails.

```powershell
# Standalone run (no file left behind)
& ([ScriptBlock]::Create((irm 'https://raw.githubusercontent.com/gtumanyan/windows-tools/master/tools/InstalluBlock.ps1')))

# Common local options
.\tools\InstalluBlock.ps1 -ScanOnly        # list detected browsers, User Data, and versions
.\tools\InstalluBlock.ps1 -Stable          # newest stable release only (/releases/latest)
.\tools\InstalluBlock.ps1 -Browser Turbo   # target a single browser
.\tools\InstalluBlock.ps1 -RestoreOnly     # import RU AdList + cloud settings only
.\tools\InstalluBlock.ps1 -RequireConfirm  # leave the Add extension prompt to the user
```

## TweakDrives: Tweak NTFS for Performance and Reliability

In [TweakDrives](tools/TweakDrives.ps1), disk-class filter drivers are checked and orphaned ones removed (see [CleanDrivers](tools/CleanDrivers.ps1)), then SSD TRIM is done if SSDs are detected, SysInternals' CONTIG is used to defrag NTFS metafiles, FSUTIL is used to produce a well-balanced NTFS, performance increase with reliability increase too, for all NTFS volumes currently mounted.

## CleanDrivers: Remove orphaned kernel and filter drivers

Uninstallers for filter drivers, especially security-product ones, often leave the driver behind. The service key stays under `CurrentControlSet\Services`, the name stays on a class `UpperFilters` or `LowerFilters` list, a SafeBoot entry can remain, and the `.sys` file sits in `System32\drivers`. Windows still tries to load it. After McAfee Endpoint Security is removed, the usual leftovers are `mfeaacsk`, `mfehck` and `mfedisk`; a disk filter with no product behind it is a good way to get slow I/O, or be considered as incompatible for Native NVME functioning.

The script takes those three by default, which is what `Optimize.ps1` passes by calling it with no arguments, and any other driver name on the command line, with or without `.sys`. For each name it finds the service key and any other service whose `ImagePath` points at the same file, disables and deletes the service, pulls the name out of the class filter lists while leaving the rest of the list alone (`partmgr` and the others stay), and removes matching SafeBoot keys. The binary is deleted immediately when it is not in use. If it is locked, deletion is scheduled for the next boot and the run is reported as needing a reboot. A driver that was never installed, or was already cleaned, is reported as not present: a missing file is not treated as a locked file, and no pending-rename entry is written for it. It must be run elevated, and it is safe to run again.

## TOSC: Turn Off Share Caching

This tool is no longer run automatically by any of the OPTIMIZE items.  Newer Microsoft operating systems handle share caching much better.  But it is still available in the Tools area.

By default, in Windows since XP/2003, if a folder is shared to the network via SMB, so-called "caching" is turned on.  This actually means that the Offline Files service on *other* machines accessing the share, are allowed to retrieve and store copies of files and folders on the machine acting as server.  Turning this off for all shares gives a speed bump for the server machine, and also improves reliability overall, dependence on Offline Files can lead to all sorts of issues including data loss when the server is not available or suddenly becomes available et cetera.  [TOSC](https://github.com/gtumanyan/windows-tools/raw/master/tools/TOSC.ps1) does this very well, for all file shares extant on the machine on which it is run.

### ⚠️ DEPRECATED: GETREDISTS.CMD (Legacy)

> **Status:** Obsolete for Windows 10 1809+, Windows Server 2019+, and all LTSC editions.
>
> This script has been superseded by **[`InstallWinget.ps1`](tools/Optimize.ps1)** + native WinGet commands. Use winget install Microsoft.VCRedist instead

Lots of software uses Microsoft VC++ redistributables.  They get updated fairly often and almost never automatically.  To bring all of yours up to date and install all the newers which Microsoft supports, run [GETREDISTS.CMD](https://raw.githubusercontent.com/gtumanyan/windows-tools/master/RUN/GETREDISTS.CMD) to call GetRedists.ps1.  Requires PowerShell 5.1, and automatically pulls in the VcRedist module.

## Donations

You can support my work on maintaining and further developing the script with [![Boosty](https://boosty.to/favicon.png) Boosty](https://boosty.to/snappydriverinstaller/donate) or [![Bitcoin](https://bitcoin.org/favicon.png) Bitcoin](bitcoin:bc1q4tkryu9gff0p6wfggrl9f7a0hlkk6rup0jfqle?message=support%20SDI).
