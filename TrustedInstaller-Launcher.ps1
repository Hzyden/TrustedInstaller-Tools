#Requires -Version 5.1
<#
.SYNOPSIS
    TrustedInstaller Launcher - WPF GUI (pure PowerShell + inline C#, no DLL).

.DESCRIPTION
    A graphical front-end for running a program, console, or script as
    Administrator, SYSTEM, or TrustedInstaller. Shares the same token-duplication
    core as the console launcher, with an added SYSTEM path and an optional
    "enable all privileges" step.

    CLI / context-menu entry points (same as the console launcher):
      -RunTI "<path>"            Run one file as TrustedInstaller (right-click verb)
      -ImportTI "<path>"         Import a .reg file as TrustedInstaller (right-click verb)
      -RegisterContextMenu       Add the right-click verbs (HKCU, no elevation)
      -UnregisterContextMenu     Remove the right-click verbs

.NOTES
    Windows PowerShell 5.1 x64, elevated. Only run things you trust -
    TrustedInstaller is the most privileged user-mode context on Windows.
#>

[CmdletBinding()]
param(
    [string]$RunTI,
    [string]$ImportTI,
    [switch]$RegisterContextMenu,
    [switch]$UnregisterContextMenu,
    [switch]$Relaunched
)

# ============================================================
#region  CONSTANTS  (context-menu verbs)
# ============================================================

$script:TIMenuVerbs = @(
    [pscustomobject]@{
        VerbName = 'RunAsTrustedInstaller'
        Label    = 'Run as TrustedInstaller'
        Switch   = '-RunTI'
        Classes  = @('exefile', 'batfile', 'cmdfile', 'SystemFileAssociations\.ps1')
    }
    [pscustomobject]@{
        VerbName = 'ImportAsTrustedInstaller'
        Label    = 'Import as TrustedInstaller'
        Switch   = '-ImportTI'
        Classes  = @('SystemFileAssociations\.reg')
    }
)
$script:TILegacyVerbs = @(
    [pscustomobject]@{ Class = 'Microsoft.PowerShellScript.1'; VerbName = 'RunAsTrustedInstaller' }
)

#endregion

# ============================================================
#region  SMALL HELPERS
# ============================================================

function Test-TIAdministrator {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    try {
        $p = New-Object Security.Principal.WindowsPrincipal($id)
        return $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    }
    finally { $id.Dispose() }
}

# Locate a real, launchable 64-bit PowerShell 7 executable - never the MSIX app-
# execution alias (a per-user reparse point under WindowsApps). The alias does NOT
# resolve under a SYSTEM/TrustedInstaller token and can misbehave in some elevated
# contexts, so we always resolve a concrete exe. Order: the running host if this
# session is itself 64-bit PS7 (exact same binary; also covers portable/ZIP), then
# the canonical per-machine MSI path, then the MSIX package's real install location,
# then PATH as a last resort. Returns $null when none is found.
function Find-TIPwsh7 {
    if ($PSVersionTable.PSEdition -eq 'Core' -and $PSHOME -and [Environment]::Is64BitProcess) {
        $running = Join-Path $PSHOME 'pwsh.exe'
        if (Test-Path -LiteralPath $running -PathType Leaf) { return $running }
    }
    $pf = if ($env:ProgramW6432) { $env:ProgramW6432 } else { $env:ProgramFiles }
    if ($pf) {
        $canonical = Join-Path $pf 'PowerShell\7\pwsh.exe'
        if (Test-Path -LiteralPath $canonical -PathType Leaf) { return $canonical }
    }
    # MSIX / Store install: resolve the package's real exe, not the alias. Only
    # reached from Windows PowerShell 5.1 (where Get-AppxPackage is in-box); a PS7
    # caller is already handled by the running-host branch above. Get-AppxPackage may
    # be absent on a stripped build - the try/catch falls through to PATH if so.
    try {
        $pkg = Get-AppxPackage -Name 'Microsoft.PowerShell' -ErrorAction SilentlyContinue |
            Sort-Object -Property @{ Expression = { [version]$_.Version } } -Descending |
            Select-Object -First 1
        if ($pkg -and $pkg.InstallLocation) {
            $msix = Join-Path $pkg.InstallLocation 'pwsh.exe'
            if (Test-Path -LiteralPath $msix -PathType Leaf) { return $msix }
        }
    } catch { }
    $cmd = Get-Command 'pwsh.exe' -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($cmd -and $cmd.Source) { return $cmd.Source }
    return $null
}

# Locate a usable PowerShell host for launching things as TI/SYSTEM/Admin:
# prefer Windows PowerShell 5.1 (what most scripts target today), then a real
# PowerShell 7 exe so it keeps working on machines without 5.1. Returns $null
# when none is found.
function Find-TIPowerShell {
    $win = Join-Path $env:WINDIR 'System32\WindowsPowerShell\v1.0\powershell.exe'
    if (Test-Path -LiteralPath $win) { return $win }
    return (Find-TIPwsh7)
}

function Get-TIPowerShellPath {
    $ps = Find-TIPowerShell
    if (-not $ps) { throw 'No PowerShell host (pwsh.exe or powershell.exe) could be located.' }
    return $ps
}

# The 64-bit PowerShell host to relaunch under for elevation. Prefers 64-bit
# Windows PowerShell 5.1, then a real 64-bit PowerShell 7 exe (via Find-TIPwsh7,
# which avoids the MSIX alias) so it works on a box without 5.1.
function Get-TIElevationHost {
    $sub = if ([Environment]::Is64BitProcess) { 'System32' } else { 'Sysnative' }
    $win = Join-Path $env:WINDIR "$sub\WindowsPowerShell\v1.0\powershell.exe"
    if (Test-Path -LiteralPath $win) { return $win }
    $p7 = Find-TIPwsh7
    if ($p7) { return $p7 }
    throw 'No 64-bit PowerShell host could be located for elevation.'
}

function Get-TICmdPath        { Join-Path $env:WINDIR 'System32\cmd.exe' }

# Resolve a program reference to a full path. A rooted path is returned as-is; a
# bare name (cmd.exe, notepad) is looked up on PATH, because CreateProcessAsUserW
# does not search PATH for a non-null application name and would fail with Win32 2.
function Resolve-TIProgram {
    param([string]$Program)
    if ([string]::IsNullOrWhiteSpace($Program)) { return $Program }
    if ([System.IO.Path]::IsPathRooted($Program)) { return $Program }
    $cmd = Get-Command -Name $Program -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($cmd -and $cmd.Source) { return $cmd.Source }
    return $Program
}

# winlogon PID for token duplication, preferring one in the caller's own session
# so SYSTEM/TI windows target the interactive desktop rather than an arbitrary one.
function Get-TIWinlogonPid {
    $sid = -1
    try { $sid = (Get-Process -Id $PID).SessionId } catch { }
    $wl  = Get-Process -Name 'winlogon' -ErrorAction Stop
    $m   = $wl | Where-Object { $_.SessionId -eq $sid } | Select-Object -First 1
    if (-not $m) { $m = $wl | Select-Object -First 1 }
    return [int]$m.Id
}

# If the TrustedInstaller service is set to Disabled (as on some hardened/stripped
# builds), switch it to demand-start so it can be started. Returns $true when it
# changed the value, so the caller can restore SERVICE_DISABLED afterward.
function Enable-TIServiceIfDisabled {
    try {
        $start = (Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services\TrustedInstaller' -Name Start -ErrorAction Stop).Start
        if ($start -eq 4) {
            Set-Service -Name 'TrustedInstaller' -StartupType Manual -ErrorAction Stop
            return $true
        }
    } catch { }
    return $false
}

function Restore-TIServiceDisabled {
    try { Set-Service -Name 'TrustedInstaller' -StartupType Disabled -ErrorAction Stop } catch { }
}

# Quote a single argument per the Windows (CommandLineToArgvW) rules.
function ConvertTo-TIArg {
    param([string]$Argument)
    if ($null -eq $Argument) { $Argument = '' }
    if ($Argument -ne '' -and $Argument -notmatch '[\s"]') { return $Argument }
    $sb = [System.Text.StringBuilder]::new()
    [void]$sb.Append('"')
    $bs = 0
    foreach ($ch in $Argument.ToCharArray()) {
        if ($ch -eq '\') { $bs++; continue }
        if ($ch -eq '"') {
            [void]$sb.Append([char]'\', ($bs * 2 + 1)); [void]$sb.Append('"'); $bs = 0; continue
        }
        if ($bs -gt 0) { [void]$sb.Append([char]'\', $bs); $bs = 0 }
        [void]$sb.Append($ch)
    }
    if ($bs -gt 0) { [void]$sb.Append([char]'\', ($bs * 2)) }
    [void]$sb.Append('"')
    return $sb.ToString()
}

# Turn a program + raw argument string into { App; ArgTail }, dispatched by extension.
function Build-GuiLaunch {
    param([string]$Program, [string]$ArgString, [switch]$KeepOpen)
    $ext = ([System.IO.Path]::GetExtension($Program)).ToLowerInvariant()
    $extra = if ([string]::IsNullOrWhiteSpace($ArgString)) { '' } else { ' ' + $ArgString.Trim() }
    switch ($ext) {
        '.ps1' {
            $noexit = if ($KeepOpen) { ' -NoExit' } else { '' }
            return [pscustomobject]@{
                App     = (Get-TIPowerShellPath)
                ArgTail = ('-NoLogo -ExecutionPolicy Bypass' + $noexit + ' -File ' + (ConvertTo-TIArg $Program) + $extra)
            }
        }
        { $_ -eq '.bat' -or $_ -eq '.cmd' } {
            $sw = if ($KeepOpen) { '/k' } else { '/c' }
            # Quote the batch path explicitly. cmd /s strips the OUTER quote pair, so
            # the inner quotes keep a path containing &, ^, (, ) from being split.
            return [pscustomobject]@{
                App     = (Get-TICmdPath)
                ArgTail = ('/d /s ' + $sw + ' "' + ('"{0}"' -f $Program) + $extra + '"')
            }
        }
        '.reg' {
            $reg = Join-Path $env:WINDIR 'System32\reg.exe'
            return [pscustomobject]@{ App = $reg; ArgTail = ('import ' + (ConvertTo-TIArg $Program) + $extra) }
        }
        default {
            return [pscustomobject]@{ App = (Resolve-TIProgram $Program); ArgTail = ($ArgString).Trim() }
        }
    }
}

#endregion

# ============================================================
#region  NATIVE CORE  (token duplication + session redirect; TI or SYSTEM)
# ============================================================

function Initialize-TILauncherType {
    if ('TrustedInstallerInterop.Launcher' -as [type]) { return }
    $source = @'
using System;
using System.Text;
using System.Threading;
using System.Diagnostics;
using System.ComponentModel;
using System.Runtime.InteropServices;

#pragma warning disable 0649
#pragma warning disable 0169

namespace TrustedInstallerInterop
{
    public static class Launcher
    {
        public enum LaunchStage { OpenTI, CreateChild }

        public sealed class LaunchStageException : Win32Exception
        {
            public LaunchStage Stage { get; private set; }
            public LaunchStageException(LaunchStage stage, int error, string message)
                : base(error, message) { Stage = stage; }
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        public struct STARTUPINFO
        {
            public int cb;
            public string lpReserved, lpDesktop, lpTitle;
            public int dwX, dwY, dwXSize, dwYSize, dwXCountChars, dwYCountChars, dwFillAttribute, dwFlags;
            public short wShowWindow, cbReserved2;
            public IntPtr lpReserved2, hStdInput, hStdOutput, hStdError;
        }

        [StructLayout(LayoutKind.Sequential)]
        public struct PROCESS_INFORMATION { public IntPtr hProcess, hThread; public int dwProcessId, dwThreadId; }

        [StructLayout(LayoutKind.Sequential)]
        public struct LUID { public uint LowPart; public int HighPart; }

        [StructLayout(LayoutKind.Sequential)]
        public struct TOKEN_PRIVILEGES { public uint PrivilegeCount; public LUID Luid; public uint Attributes; }

        [StructLayout(LayoutKind.Sequential)]
        private struct JOBOBJECT_BASIC_ACCOUNTING_INFORMATION
        {
            public long TotalUserTime, TotalKernelTime, ThisPeriodTotalUserTime, ThisPeriodTotalKernelTime;
            public uint TotalPageFaultCount, TotalProcesses, ActiveProcesses, TotalTerminatedProcesses;
        }

        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern bool OpenProcessToken(IntPtr processHandle, uint access, out IntPtr token);
        [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern bool LookupPrivilegeValue(string systemName, string name, out LUID luid);
        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern bool AdjustTokenPrivileges(IntPtr token, bool disableAll, ref TOKEN_PRIVILEGES newState, uint bufLen, IntPtr prev, IntPtr retLen);
        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern bool DuplicateTokenEx(IntPtr existing, uint access, IntPtr attrs, int impLevel, int tokenType, out IntPtr newToken);
        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern bool ImpersonateLoggedOnUser(IntPtr token);
        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern bool RevertToSelf();
        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern bool SetTokenInformation(IntPtr token, int cls, ref uint info, uint len);
        [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern bool CreateProcessAsUserW(IntPtr token, string app, StringBuilder commandLine,
            IntPtr pa, IntPtr ta, bool inherit, uint flags, IntPtr env, string cwd,
            ref STARTUPINFO si, out PROCESS_INFORMATION pi);

        [DllImport("kernel32.dll")]
        private static extern IntPtr GetCurrentProcess();
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern IntPtr OpenProcess(uint access, bool inherit, int pid);
        [DllImport("kernel32.dll")]
        private static extern uint WTSGetActiveConsoleSessionId();
        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern IntPtr CreateJobObjectW(IntPtr attrs, string name);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool QueryInformationJobObject(IntPtr job, int cls, IntPtr info, uint len, out uint ret);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool AssignProcessToJobObject(IntPtr job, IntPtr process);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool TerminateJobObject(IntPtr job, uint code);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern uint ResumeThread(IntPtr thread);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern uint WaitForSingleObject(IntPtr handle, uint ms);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool GetExitCodeProcess(IntPtr handle, out uint code);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool TerminateProcess(IntPtr handle, uint code);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool CloseHandle(IntPtr handle);

        // --- session targeting, SCM PID lookup, token verification, dynamic privileges ---
        [DllImport("kernel32.dll")]
        private static extern int GetCurrentProcessId();
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool ProcessIdToSessionId(uint pid, out uint sessionId);
        [DllImport("kernel32.dll")]
        private static extern IntPtr LocalFree(IntPtr p);
        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern bool GetTokenInformation(IntPtr token, int cls, IntPtr info, uint len, out uint ret);
        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern bool CheckTokenMembership(IntPtr token, IntPtr sid, out bool isMember);
        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern bool AdjustTokenPrivileges(IntPtr token, bool disableAll, IntPtr newState, uint bufLen, IntPtr prev, IntPtr retLen);
        [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern bool ConvertStringSidToSidW(string sid, out IntPtr psid);
        [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern IntPtr OpenSCManagerW(string machine, string db, uint access);
        [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern IntPtr OpenServiceW(IntPtr scm, string name, uint access);
        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern bool QueryServiceStatusEx(IntPtr svc, int level, IntPtr buf, uint size, out uint needed);
        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern bool CloseServiceHandle(IntPtr h);

        private const int  TokenPrivileges = 3;
        private const uint SC_MANAGER_CONNECT = 0x0001, SERVICE_QUERY_STATUS = 0x0004;
        private const int  SC_STATUS_PROCESS_INFO = 0;
        private const uint SERVICE_RUNNING = 0x00000004;
        private const string TRUSTEDINSTALLER_SID = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";

        [StructLayout(LayoutKind.Sequential)]
        private struct SERVICE_STATUS_PROCESS
        {
            public uint dwServiceType, dwCurrentState, dwControlsAccepted, dwWin32ExitCode;
            public uint dwServiceSpecificExitCode, dwCheckPoint, dwWaitHint, dwProcessId, dwServiceFlags;
        }

        private const uint TOKEN_DUPLICATE = 0x0002, TOKEN_QUERY = 0x0008, TOKEN_ADJUST_PRIVILEGES = 0x0020;
        private const uint MAXIMUM_ALLOWED = 0x02000000;
        private const uint PROCESS_QUERY_INFORMATION = 0x0400;
        private const int  TokenSessionId = 12;
        private const int  SecurityImpersonation = 2, TokenPrimary = 1, TokenImpersonation = 2;
        private const uint SE_PRIVILEGE_ENABLED = 0x00000002;
        private const uint WAIT_OBJECT_0 = 0x0, WAIT_TIMEOUT = 0x102, WAIT_FAILED = 0xFFFFFFFF;
        private const uint CREATE_SUSPENDED = 0x4, CREATE_NEW_CONSOLE = 0x10, CREATE_NO_WINDOW = 0x08000000;
        private const uint STARTF_USESHOWWINDOW = 0x1;
        private const short SW_HIDE = 0, SW_SHOWNORMAL = 1;
        private const int  JobObjectBasicAccountingInformation = 1;
        private const uint INVALID_SESSION = 0xFFFFFFFF;

        // identity values
        public const int ID_TRUSTEDINSTALLER = 0;
        public const int ID_SYSTEM = 1;

        private static void EnablePrivilegeOn(IntPtr token, string name)
        {
            LUID luid;
            if (!LookupPrivilegeValue(null, name, out luid))
                throw new Win32Exception(Marshal.GetLastWin32Error(), "LookupPrivilegeValue(" + name + ")");
            TOKEN_PRIVILEGES tp = new TOKEN_PRIVILEGES { PrivilegeCount = 1, Luid = luid, Attributes = SE_PRIVILEGE_ENABLED };
            bool ok = AdjustTokenPrivileges(token, false, ref tp, 0, IntPtr.Zero, IntPtr.Zero);
            int e = Marshal.GetLastWin32Error();
            if (!ok) throw new Win32Exception(e, "AdjustTokenPrivileges(" + name + ")");
            if (e == 1300) throw new InvalidOperationException(name + " is not held by this token (ERROR_NOT_ALL_ASSIGNED).");
        }

        // Enable every privilege the token actually holds, queried dynamically (so it
        // covers privileges added in newer Windows builds) and applied in one call.
        private static void EnableAllPrivileges(IntPtr token)
        {
            uint len = 0;
            GetTokenInformation(token, TokenPrivileges, IntPtr.Zero, 0, out len);
            if (len == 0) return;
            IntPtr buf = Marshal.AllocHGlobal((int)len);
            try
            {
                if (!GetTokenInformation(token, TokenPrivileges, buf, len, out len)) return;
                int count = Marshal.ReadInt32(buf);
                // TOKEN_PRIVILEGES { DWORD count; LUID_AND_ATTRIBUTES[] { LUID(8); DWORD Attributes(4) } }
                for (int i = 0; i < count; i++)
                {
                    int attrOffset = 4 + (i * 12) + 8;
                    Marshal.WriteInt32(buf, attrOffset, (int)SE_PRIVILEGE_ENABLED);
                }
                AdjustTokenPrivileges(token, false, buf, 0, IntPtr.Zero, IntPtr.Zero); // BufferLength is PreviousState's size (0 when null); ignore NOT_ALL_ASSIGNED
            }
            finally { Marshal.FreeHGlobal(buf); }
        }

        private static void EnableSelfPrivilege(string name)
        {
            IntPtr t;
            if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, out t))
                throw new Win32Exception(Marshal.GetLastWin32Error(), "OpenProcessToken(self)");
            try { EnablePrivilegeOn(t, name); } finally { CloseHandle(t); }
        }

        private static uint JobActiveProcesses(IntPtr job)
        {
            int size = Marshal.SizeOf(typeof(JOBOBJECT_BASIC_ACCOUNTING_INFORMATION));
            IntPtr buf = Marshal.AllocHGlobal(size);
            try
            {
                uint ret;
                if (!QueryInformationJobObject(job, JobObjectBasicAccountingInformation, buf, (uint)size, out ret))
                    throw new Win32Exception(Marshal.GetLastWin32Error(), "QueryInformationJobObject");
                JOBOBJECT_BASIC_ACCOUNTING_INFORMATION info =
                    (JOBOBJECT_BASIC_ACCOUNTING_INFORMATION)Marshal.PtrToStructure(buf, typeof(JOBOBJECT_BASIC_ACCOUNTING_INFORMATION));
                return info.ActiveProcesses;
            }
            finally { Marshal.FreeHGlobal(buf); }
        }

        // Native SCM query for the TrustedInstaller PID (no WMI dependency; works on
        // stripped builds where Winmgmt is disabled).
        public static int GetServiceProcessId(string serviceName)
        {
            IntPtr scm = OpenSCManagerW(null, null, SC_MANAGER_CONNECT);
            if (scm == IntPtr.Zero) throw new Win32Exception(Marshal.GetLastWin32Error(), "OpenSCManagerW");
            try
            {
                IntPtr svc = OpenServiceW(scm, serviceName, SERVICE_QUERY_STATUS);
                if (svc == IntPtr.Zero) throw new Win32Exception(Marshal.GetLastWin32Error(), "OpenServiceW");
                try
                {
                    int size = Marshal.SizeOf(typeof(SERVICE_STATUS_PROCESS));
                    IntPtr buf = Marshal.AllocHGlobal(size);
                    try
                    {
                        uint needed;
                        if (!QueryServiceStatusEx(svc, SC_STATUS_PROCESS_INFO, buf, (uint)size, out needed))
                            throw new Win32Exception(Marshal.GetLastWin32Error(), "QueryServiceStatusEx");
                        SERVICE_STATUS_PROCESS st = (SERVICE_STATUS_PROCESS)Marshal.PtrToStructure(buf, typeof(SERVICE_STATUS_PROCESS));
                        if (st.dwCurrentState != SERVICE_RUNNING || st.dwProcessId == 0) return 0;
                        return unchecked((int)st.dwProcessId);
                    }
                    finally { Marshal.FreeHGlobal(buf); }
                }
                finally { CloseServiceHandle(svc); }
            }
            finally { CloseServiceHandle(scm); }
        }

        // Verify a primary token actually belongs to TrustedInstaller, closing the PID-reuse
        // race between the SCM query and OpenProcess. The TrustedInstaller SID is an enabled
        // GROUP in the token (the user is SYSTEM), so check group membership, not the user.
        private static void AssertTrustedInstallerToken(IntPtr token)
        {
            IntPtr expected;
            if (!ConvertStringSidToSidW(TRUSTEDINSTALLER_SID, out expected))
                throw new Win32Exception(Marshal.GetLastWin32Error(), "ConvertStringSidToSid");
            IntPtr imp = IntPtr.Zero;
            try
            {
                // CheckTokenMembership needs an impersonation token; primToken is primary.
                if (!DuplicateTokenEx(token, TOKEN_QUERY, IntPtr.Zero, SecurityImpersonation, TokenImpersonation, out imp))
                    throw new Win32Exception(Marshal.GetLastWin32Error(), "DuplicateTokenEx(membership check)");
                bool isMember;
                if (!CheckTokenMembership(imp, expected, out isMember))
                    throw new Win32Exception(Marshal.GetLastWin32Error(), "CheckTokenMembership");
                if (!isMember)
                    throw new LaunchStageException(LaunchStage.OpenTI, 0, "The opened token is not TrustedInstaller (possible PID reuse)");
            }
            finally
            {
                if (imp != IntPtr.Zero) CloseHandle(imp);
                LocalFree(expected);
            }
        }

        // identity: 0 = TrustedInstaller (duplicate the TI token), 1 = SYSTEM (duplicate the SYSTEM token).
        // Both become SYSTEM first (needed to open the TI token, and the simplest source of a SYSTEM token).
        public static int Launch(int systemPid, int trustedInstallerPid, string applicationName,
            string commandLine, bool visible, bool wait, uint timeoutMs, string workingDirectory,
            int identity, bool allPrivileges)
        {
            if (commandLine != null && commandLine.Length > 32000)
                throw new ArgumentException("Command line exceeds the Win32 limit of 32767 characters.");

            EnableSelfPrivilege("SeDebugPrivilege");
            EnableSelfPrivilege("SeImpersonatePrivilege");

            IntPtr sys = IntPtr.Zero, sysToken = IntPtr.Zero, sysImp = IntPtr.Zero;
            IntPtr ti = IntPtr.Zero, tiToken = IntPtr.Zero, primToken = IntPtr.Zero, job = IntPtr.Zero;
            PROCESS_INFORMATION pi = new PROCESS_INFORMATION();
            try
            {
                // --- Step 1: become SYSTEM (duplicate + impersonate a SYSTEM process token) ---
                sys = OpenProcess(PROCESS_QUERY_INFORMATION, false, systemPid);
                if (sys == IntPtr.Zero)
                { int e = Marshal.GetLastWin32Error(); throw new LaunchStageException(LaunchStage.OpenTI, e, "OpenProcess(SYSTEM helper)"); }
                if (!OpenProcessToken(sys, TOKEN_DUPLICATE | TOKEN_QUERY, out sysToken))
                { int e = Marshal.GetLastWin32Error(); throw new LaunchStageException(LaunchStage.OpenTI, e, "OpenProcessToken(SYSTEM helper)"); }
                if (!DuplicateTokenEx(sysToken, MAXIMUM_ALLOWED, IntPtr.Zero, SecurityImpersonation, TokenImpersonation, out sysImp))
                { int e = Marshal.GetLastWin32Error(); throw new LaunchStageException(LaunchStage.OpenTI, e, "DuplicateTokenEx(SYSTEM)"); }

                EnablePrivilegeOn(sysImp, "SeDebugPrivilege");
                EnablePrivilegeOn(sysImp, "SeImpersonatePrivilege");
                EnablePrivilegeOn(sysImp, "SeAssignPrimaryTokenPrivilege");
                EnablePrivilegeOn(sysImp, "SeIncreaseQuotaPrivilege");
                EnablePrivilegeOn(sysImp, "SeTcbPrivilege");

                if (!ImpersonateLoggedOnUser(sysImp))
                    throw new Win32Exception(Marshal.GetLastWin32Error(), "ImpersonateLoggedOnUser(SYSTEM)");

                bool created = false;
                int createError = 0;
                try
                {
                    // --- Step 2: obtain the primary token for the requested identity ---
                    if (identity == ID_TRUSTEDINSTALLER)
                    {
                        ti = OpenProcess(PROCESS_QUERY_INFORMATION, false, trustedInstallerPid);
                        if (ti == IntPtr.Zero)
                        { int e = Marshal.GetLastWin32Error(); throw new LaunchStageException(LaunchStage.OpenTI, e, "OpenProcess(TrustedInstaller)"); }
                        if (!OpenProcessToken(ti, TOKEN_DUPLICATE | TOKEN_QUERY, out tiToken))
                        { int e = Marshal.GetLastWin32Error(); throw new LaunchStageException(LaunchStage.OpenTI, e, "OpenProcessToken(TrustedInstaller)"); }
                        if (!DuplicateTokenEx(tiToken, MAXIMUM_ALLOWED, IntPtr.Zero, SecurityImpersonation, TokenPrimary, out primToken))
                        { int e = Marshal.GetLastWin32Error(); throw new LaunchStageException(LaunchStage.OpenTI, e, "DuplicateTokenEx(TrustedInstaller primary)"); }
                    }
                    else
                    {
                        // SYSTEM: duplicate the SYSTEM helper token into a primary token.
                        if (!DuplicateTokenEx(sysToken, MAXIMUM_ALLOWED, IntPtr.Zero, SecurityImpersonation, TokenPrimary, out primToken))
                        { int e = Marshal.GetLastWin32Error(); throw new LaunchStageException(LaunchStage.OpenTI, e, "DuplicateTokenEx(SYSTEM primary)"); }
                    }

                    // Verify the TI token before use, closing the SCM-query/OpenProcess PID-reuse race.
                    if (identity == ID_TRUSTEDINSTALLER)
                        AssertTrustedInstallerToken(primToken);

                    if (allPrivileges) EnableAllPrivileges(primToken);

                    // --- Step 3: startup info + creation flags ---
                    STARTUPINFO si = new STARTUPINFO();
                    si.cb = Marshal.SizeOf(typeof(STARTUPINFO));
                    si.lpDesktop = @"winsta0\default";
                    si.dwFlags = (int)STARTF_USESHOWWINDOW;
                    si.wShowWindow = visible ? SW_SHOWNORMAL : SW_HIDE;

                    uint flags = (visible ? CREATE_NEW_CONSOLE : CREATE_NO_WINDOW);
                    if (wait) flags |= CREATE_SUSPENDED;

                    if (wait)
                    {
                        job = CreateJobObjectW(IntPtr.Zero, null);
                        if (job == IntPtr.Zero)
                            throw new Win32Exception(Marshal.GetLastWin32Error(), "CreateJobObjectW");
                    }

                    StringBuilder cmd = new StringBuilder(commandLine, commandLine.Length + 16);
                    string cwd = String.IsNullOrEmpty(workingDirectory) ? null : workingDirectory;

                    // --- Step 4: retarget the token to the active console session, then create the process ---
                    // Prefer the caller's own session so windows land on the interactive
                    // desktop even over RDP / Fast User Switching; fall back to the console.
                    uint sess;
                    if (!ProcessIdToSessionId((uint)GetCurrentProcessId(), out sess) || sess == 0)
                        sess = WTSGetActiveConsoleSessionId();
                    if (sess == INVALID_SESSION)
                        throw new InvalidOperationException("No interactive session to launch into.");
                    if (!SetTokenInformation(primToken, TokenSessionId, ref sess, sizeof(uint)))
                        throw new Win32Exception(Marshal.GetLastWin32Error(), "SetTokenInformation(TokenSessionId)");

                    created = CreateProcessAsUserW(primToken, applicationName, cmd, IntPtr.Zero, IntPtr.Zero,
                        false, flags, IntPtr.Zero, cwd, ref si, out pi);
                    if (!created) createError = Marshal.GetLastWin32Error();
                }
                finally
                {
                    if (!RevertToSelf())
                        Environment.FailFast("RevertToSelf failed after a privileged launch.");
                }

                if (!created)
                    throw new LaunchStageException(LaunchStage.CreateChild, createError, "CreateProcessAsUserW");

                if (!wait)
                    return pi.dwProcessId;

                if (!AssignProcessToJobObject(job, pi.hProcess))
                {
                    int e = Marshal.GetLastWin32Error();
                    TerminateProcess(pi.hProcess, 1);
                    throw new Win32Exception(e, "AssignProcessToJobObject");
                }
                if (ResumeThread(pi.hThread) == unchecked((uint)-1))
                {
                    int e = Marshal.GetLastWin32Error();
                    TerminateJobObject(job, 1);
                    throw new Win32Exception(e, "ResumeThread");
                }

                uint w = WaitForSingleObject(pi.hProcess, timeoutMs);
                if (w == WAIT_TIMEOUT)
                {
                    if (!TerminateJobObject(job, WAIT_TIMEOUT))
                        throw new Win32Exception(Marshal.GetLastWin32Error(), "TerminateJobObject(timeout)");
                    WaitForSingleObject(pi.hProcess, 5000);
                    Stopwatch sw = Stopwatch.StartNew();
                    while (JobActiveProcesses(job) > 0 && sw.ElapsedMilliseconds < 5000) { Thread.Sleep(25); }
                    if (JobActiveProcesses(job) > 0)
                        throw new TimeoutException("Child exceeded the timeout; some child processes could not be terminated.");
                    throw new TimeoutException("Child exceeded the timeout and was terminated.");
                }
                if (w == WAIT_FAILED)
                    throw new Win32Exception(Marshal.GetLastWin32Error(), "WaitForSingleObject");
                if (w != WAIT_OBJECT_0)
                    throw new InvalidOperationException("Unexpected wait result: " + w);

                uint code;
                if (!GetExitCodeProcess(pi.hProcess, out code))
                    throw new Win32Exception(Marshal.GetLastWin32Error(), "GetExitCodeProcess");
                return unchecked((int)code);
            }
            finally
            {
                if (pi.hThread  != IntPtr.Zero) CloseHandle(pi.hThread);
                if (pi.hProcess != IntPtr.Zero) CloseHandle(pi.hProcess);
                if (job       != IntPtr.Zero) CloseHandle(job);
                if (primToken != IntPtr.Zero) CloseHandle(primToken);
                if (tiToken   != IntPtr.Zero) CloseHandle(tiToken);
                if (ti        != IntPtr.Zero) CloseHandle(ti);
                if (sysImp    != IntPtr.Zero) CloseHandle(sysImp);
                if (sysToken  != IntPtr.Zero) CloseHandle(sysToken);
                if (sys       != IntPtr.Zero) CloseHandle(sys);
            }
        }
    }
}
'@
    Add-Type -TypeDefinition $source -Language CSharp -ErrorAction Stop
}

#endregion

# ============================================================
#region  POWERSHELL WRAPPER
# ============================================================

function Invoke-AsIdentity {
    [CmdletBinding()]
    param(
        [ValidateSet('TrustedInstaller', 'SYSTEM')][string]$Identity,
        [Parameter(Mandatory = $true)][string]$ApplicationPath,
        [string]$CommandLine,
        [switch]$Visible,
        [switch]$Wait,
        [ValidateRange(0, 2147483)][int]$TimeoutSeconds = 0,
        [string]$WorkingDirectory,
        [switch]$AllPrivileges
    )
    $ErrorActionPreference = 'Stop'
    if (-not [Environment]::Is64BitProcess) { throw 'Run in 64-bit PowerShell.' }
    if (-not (Test-TIAdministrator)) { throw 'An elevated Administrator session is required.' }
    Initialize-TILauncherType

    if ([string]::IsNullOrEmpty($CommandLine)) { $CommandLine = ConvertTo-TIArg $ApplicationPath }
    if ($null -eq $WorkingDirectory) { $WorkingDirectory = '' }
    [uint32]$timeoutMs = [uint32]::MaxValue
    if ($TimeoutSeconds -gt 0) { $timeoutMs = [uint32]($TimeoutSeconds * 1000) }

    $idInt = if ($Identity -eq 'SYSTEM') { [TrustedInstallerInterop.Launcher]::ID_SYSTEM } else { [TrustedInstallerInterop.Launcher]::ID_TRUSTEDINSTALLER }

    if ($Identity -eq 'SYSTEM') {
        return [TrustedInstallerInterop.Launcher]::Launch(
            (Get-TIWinlogonPid), 0, $ApplicationPath, $CommandLine, [bool]$Visible, [bool]$Wait, $timeoutMs, $WorkingDirectory, $idInt, [bool]$AllPrivileges)
    }

    # TrustedInstaller: ensure the service can start (temporarily enabling it if the
    # build left it Disabled), bring it up, find its PID, and retry once if it cycles.
    $restoreDisabled = Enable-TIServiceIfDisabled
    try {
        $result = $null
        for ($attempt = 0; $attempt -lt 2; $attempt++) {
            $svc = Get-Service -Name 'TrustedInstaller' -ErrorAction Stop
            if ($svc.Status -eq [System.ServiceProcess.ServiceControllerStatus]::StopPending) {
                $svc.WaitForStatus([System.ServiceProcess.ServiceControllerStatus]::Stopped, [TimeSpan]::FromSeconds(20)); $svc.Refresh()
            }
            if ($svc.Status -ne [System.ServiceProcess.ServiceControllerStatus]::Running) {
                if ($svc.Status -ne [System.ServiceProcess.ServiceControllerStatus]::StartPending) {
                    Start-Service -Name 'TrustedInstaller' -ErrorAction Stop
                }
                $svc.WaitForStatus([System.ServiceProcess.ServiceControllerStatus]::Running, [TimeSpan]::FromSeconds(20))
            }
            $tiPid = [TrustedInstallerInterop.Launcher]::GetServiceProcessId('TrustedInstaller')
            if ($tiPid -le 0) {
                if ($attempt -eq 0) { Start-Sleep -Milliseconds 200; continue }
                throw 'TrustedInstaller service is running but no process ID was reported.'
            }
            try {
                # Re-read winlogon each attempt so a retry never reuses a dead PID.
                $result = [TrustedInstallerInterop.Launcher]::Launch(
                    (Get-TIWinlogonPid), $tiPid, $ApplicationPath, $CommandLine, [bool]$Visible, [bool]$Wait, $timeoutMs, $WorkingDirectory, $idInt, [bool]$AllPrivileges)
                break
            }
            catch {
                $stageEx = if ($_.Exception -is [TrustedInstallerInterop.Launcher+LaunchStageException]) { $_.Exception }
                           elseif ($_.Exception.InnerException -is [TrustedInstallerInterop.Launcher+LaunchStageException]) { $_.Exception.InnerException }
                           else { $null }
                if ($attempt -eq 0 -and $stageEx -and $stageEx.Stage -eq [TrustedInstallerInterop.Launcher+LaunchStage]::OpenTI) {
                    Start-Sleep -Milliseconds 200; continue
                }
                throw
            }
        }
        return $result
    }
    finally {
        if ($restoreDisabled) { Restore-TIServiceDisabled }
    }
}

# Unified launch used by the GUI. Returns @{ Kind='pid'|'exit'; Value=<int> }.
function Invoke-GuiLaunch {
    param(
        [ValidateSet('Administrator', 'SYSTEM', 'TrustedInstaller')][string]$Identity,
        [Parameter(Mandatory = $true)][string]$Program,
        [string]$ArgString,
        [string]$WorkDir,
        [switch]$Hidden,
        [switch]$AllPrivileges
    )
    $keepOpen = -not $Hidden
    $b = Build-GuiLaunch -Program $Program -ArgString $ArgString -KeepOpen:$keepOpen
    $wd = if ([string]::IsNullOrWhiteSpace($WorkDir)) { Join-Path $env:WINDIR 'System32' } else { $WorkDir }

    if ($Identity -eq 'Administrator') {
        if ($Hidden) {
            # Use Diagnostics.Process directly so ExitCode is reliable: PS 5.1's
            # Start-Process -Wait -PassThru can report a null (cast-to-0) exit code.
            # UseShellExecute=$false (targets are already resolved to an .exe) avoids the
            # shell-reuse case where Start() can return $null.
            $psi = New-Object System.Diagnostics.ProcessStartInfo
            $psi.FileName         = $b.App
            $psi.Arguments        = [string]$b.ArgTail
            $psi.WorkingDirectory = $wd
            $psi.UseShellExecute  = $false
            $psi.CreateNoWindow   = $true
            $proc = [System.Diagnostics.Process]::Start($psi)
            if (-not $proc) { throw "Failed to start '$($b.App)'." }
            try {
                $proc.WaitForExit()
                return @{ Kind = 'exit'; Value = [int]$proc.ExitCode }
            }
            finally { $proc.Dispose() }
        }
        $sp = @{ FilePath = $b.App; PassThru = $true; WorkingDirectory = $wd }
        if (-not [string]::IsNullOrWhiteSpace($b.ArgTail)) { $sp.ArgumentList = $b.ArgTail }
        $p = Start-Process @sp -ErrorAction Stop
        return @{ Kind = 'pid'; Value = [int]$p.Id }
    }

    $cl = (ConvertTo-TIArg $b.App) + $(if ([string]::IsNullOrWhiteSpace($b.ArgTail)) { '' } else { ' ' + $b.ArgTail })
    if ($Hidden) {
        $code = Invoke-AsIdentity -Identity $Identity -ApplicationPath $b.App -CommandLine $cl -Wait -WorkingDirectory $wd -AllPrivileges:$AllPrivileges
        return @{ Kind = 'exit'; Value = [int]$code }
    }
    $pidv = Invoke-AsIdentity -Identity $Identity -ApplicationPath $b.App -CommandLine $cl -Visible -WorkingDirectory $wd -AllPrivileges:$AllPrivileges
    return @{ Kind = 'pid'; Value = [int]$pidv }
}

#endregion

# ============================================================
#region  CONTEXT MENU  +  FILE PICKERS  +  CLI ENTRY POINTS
# ============================================================

function Register-TIContextMenu {
    param([Parameter(Mandatory = $true)][string]$LauncherPath)
    $ps = Get-TIPowerShellPath
    foreach ($verb in $script:TIMenuVerbs) {
        $command = '"{0}" -NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File "{1}" {2} "%1"' -f $ps, $LauncherPath, $verb.Switch
        foreach ($class in $verb.Classes) {
            $base = "HKCU:\Software\Classes\$class\shell\$($verb.VerbName)"
            New-Item -Path $base -Force | Out-Null
            Set-ItemProperty -Path $base -Name '(default)' -Value $verb.Label
            Set-ItemProperty -Path $base -Name 'Icon' -Value "$ps,0"
            Set-ItemProperty -Path $base -Name 'Position' -Value 'Bottom'
            New-Item -Path "$base\command" -Force | Out-Null
            Set-ItemProperty -Path "$base\command" -Name '(default)' -Value $command
        }
    }
}

function Unregister-TIContextMenu {
    foreach ($verb in $script:TIMenuVerbs) {
        foreach ($class in $verb.Classes) {
            $base = "HKCU:\Software\Classes\$class\shell\$($verb.VerbName)"
            if (Test-Path -LiteralPath $base) { Remove-Item -LiteralPath $base -Recurse -Force }
        }
    }
    foreach ($legacy in $script:TILegacyVerbs) {
        $base = "HKCU:\Software\Classes\$($legacy.Class)\shell\$($legacy.VerbName)"
        if (Test-Path -LiteralPath $base) { Remove-Item -LiteralPath $base -Recurse -Force }
    }
}

function Test-TIContextMenu {
    foreach ($verb in $script:TIMenuVerbs) {
        foreach ($class in $verb.Classes) {
            if (Test-Path -LiteralPath "HKCU:\Software\Classes\$class\shell\$($verb.VerbName)") { return $true }
        }
    }
    return $false
}

function Select-TIFile {
    param([string]$Title, [string]$Filter)
    Add-Type -AssemblyName System.Windows.Forms -ErrorAction Stop
    $dlg = New-Object System.Windows.Forms.OpenFileDialog
    try {
        $dlg.Title = $Title; $dlg.Filter = $Filter; $dlg.Multiselect = $false; $dlg.CheckFileExists = $true
        if ($dlg.ShowDialog() -ne [System.Windows.Forms.DialogResult]::OK) { return $null }
        return $dlg.FileName
    }
    finally { $dlg.Dispose() }
}

function Select-TIFolder {
    param([string]$Title)
    Add-Type -AssemblyName System.Windows.Forms -ErrorAction Stop
    $dlg = New-Object System.Windows.Forms.FolderBrowserDialog
    try {
        $dlg.Description = $Title
        if ($dlg.ShowDialog() -ne [System.Windows.Forms.DialogResult]::OK) { return $null }
        return $dlg.SelectedPath
    }
    finally { $dlg.Dispose() }
}

function Invoke-TIRegImport {
    param([Parameter(Mandatory = $true)][string]$Path)
    $reg = Join-Path $env:WINDIR 'System32\reg.exe'
    $cl = (ConvertTo-TIArg $reg) + ' import ' + (ConvertTo-TIArg $Path)
    return (Invoke-AsIdentity -Identity 'TrustedInstaller' -ApplicationPath $reg -CommandLine $cl -Wait -TimeoutSeconds 120)
}

#endregion

# ============================================================
#region  ENTRY POINT  (self-elevate, then CLI action or GUI)
# ============================================================

if ($MyInvocation.InvocationName -eq '.') { return }   # dot-source: import functions only

try {
    if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) { throw 'Windows is required.' }

    # HKCU registration needs no elevation.
    if ($RegisterContextMenu)   { Register-TIContextMenu -LauncherPath $PSCommandPath; exit 0 }
    if ($UnregisterContextMenu) { Unregister-TIContextMenu; exit 0 }

    # Everything else needs elevated, 64-bit, STA.
    $needsRelaunch = (-not [Environment]::Is64BitProcess) -or
                     (-not (Test-TIAdministrator)) -or
                     ([System.Threading.Thread]::CurrentThread.GetApartmentState() -ne [System.Threading.ApartmentState]::STA)
    # Guard against an infinite relaunch loop if elevation/STA never takes effect.
    if ($needsRelaunch -and $Relaunched) {
        throw 'Could not obtain an elevated, 64-bit, STA session after relaunching.'
    }
    if ($needsRelaunch) {
        $exe = Get-TIElevationHost
        $argList = @('-NoLogo', '-NoProfile', '-Sta', '-WindowStyle', 'Hidden', '-ExecutionPolicy', 'Bypass', '-File', (ConvertTo-TIArg $PSCommandPath), '-Relaunched')
        if ($PSBoundParameters.ContainsKey('RunTI'))    { $argList += @('-RunTI',    (ConvertTo-TIArg $RunTI)) }
        if ($PSBoundParameters.ContainsKey('ImportTI')) { $argList += @('-ImportTI', (ConvertTo-TIArg $ImportTI)) }
        Start-Process -FilePath $exe -ArgumentList $argList -Verb RunAs -ErrorAction Stop | Out-Null
        exit 0
    }

    # Context-menu "Run as TrustedInstaller".
    if ($PSBoundParameters.ContainsKey('RunTI') -and -not [string]::IsNullOrWhiteSpace($RunTI)) {
        $full = (Resolve-Path -LiteralPath $RunTI -ErrorAction Stop).ProviderPath
        $b = Build-GuiLaunch -Program $full -KeepOpen
        $cl = (ConvertTo-TIArg $b.App) + $(if ([string]::IsNullOrWhiteSpace($b.ArgTail)) { '' } else { ' ' + $b.ArgTail })
        [void](Invoke-AsIdentity -Identity 'TrustedInstaller' -ApplicationPath $b.App -CommandLine $cl -Visible -WorkingDirectory (Split-Path -Parent $full))
        exit 0
    }

    # Context-menu "Import as TrustedInstaller" (hidden; report via dialog).
    if ($PSBoundParameters.ContainsKey('ImportTI') -and -not [string]::IsNullOrWhiteSpace($ImportTI)) {
        $full = (Resolve-Path -LiteralPath $ImportTI -ErrorAction Stop).ProviderPath
        $code = Invoke-TIRegImport -Path $full
        try {
            Add-Type -AssemblyName System.Windows.Forms
            if ($code -eq 0) {
                [void][System.Windows.Forms.MessageBox]::Show("Imported as TrustedInstaller:`n$full", 'TrustedInstaller Import', 'OK', 'Information')
            } else {
                [void][System.Windows.Forms.MessageBox]::Show("Import failed (reg.exe exit code $code):`n$full", 'TrustedInstaller Import', 'OK', 'Warning')
            }
        } catch { }
        exit 0
    }

    # ---------- GUI ----------
    # Hide this instance's console window - the WPF window is the only one we want visible.
    try {
        Add-Type -Namespace TIWin -Name NativeConsole -MemberDefinition '[System.Runtime.InteropServices.DllImport("kernel32.dll")] public static extern System.IntPtr GetConsoleWindow(); [System.Runtime.InteropServices.DllImport("user32.dll")] public static extern bool ShowWindow(System.IntPtr h, int n);' -ErrorAction Stop
        $consoleHandle = [TIWin.NativeConsole]::GetConsoleWindow()
        if ($consoleHandle -ne [IntPtr]::Zero) { [void][TIWin.NativeConsole]::ShowWindow($consoleHandle, 0) }
    } catch { }

    Add-Type -AssemblyName PresentationFramework, PresentationCore, WindowsBase, System.Windows.Forms -ErrorAction Stop

    $xaml = @'
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
        xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Title="TrustedInstaller Launcher" Height="792" Width="1040" MinHeight="700" MinWidth="880"
        WindowStartupLocation="CenterScreen" Background="#FF1B1B1B"
        FontFamily="Segoe UI" TextOptions.TextFormattingMode="Ideal">
  <Window.Resources>
    <Style x:Key="Card" TargetType="Border">
      <Setter Property="Background" Value="#FF242424"/>
      <Setter Property="BorderBrush" Value="#FF333333"/>
      <Setter Property="BorderThickness" Value="1"/>
      <Setter Property="CornerRadius" Value="10"/>
      <Setter Property="Padding" Value="18"/>
      <Setter Property="Margin" Value="0,0,0,14"/>
    </Style>

    <Style x:Key="SectionLabel" TargetType="TextBlock">
      <Setter Property="Foreground" Value="#FF9A9A9A"/>
      <Setter Property="FontSize" Value="12"/>
      <Setter Property="Margin" Value="0,0,0,12"/>
    </Style>

    <Style x:Key="FieldLabel" TargetType="TextBlock">
      <Setter Property="Foreground" Value="#FFCFCFCF"/>
      <Setter Property="FontSize" Value="13"/>
      <Setter Property="VerticalAlignment" Value="Center"/>
    </Style>

    <Style x:Key="HintBox" TargetType="TextBox">
      <Setter Property="Foreground" Value="#FFEDEDED"/>
      <Setter Property="CaretBrush" Value="#FFEDEDED"/>
      <Setter Property="Background" Value="#FF1A1A1A"/>
      <Setter Property="BorderBrush" Value="#FF3A3A3A"/>
      <Setter Property="BorderThickness" Value="1"/>
      <Setter Property="FontSize" Value="13"/>
      <Setter Property="Height" Value="38"/>
      <Setter Property="VerticalContentAlignment" Value="Center"/>
      <Setter Property="Template">
        <Setter.Value>
          <ControlTemplate TargetType="TextBox">
            <Border Background="{TemplateBinding Background}" BorderBrush="{TemplateBinding BorderBrush}"
                    BorderThickness="{TemplateBinding BorderThickness}" CornerRadius="6">
              <Grid>
                <TextBlock x:Name="ph" Text="{TemplateBinding Tag}" Foreground="#FF6E6E6E"
                           Margin="12,0,10,0" VerticalAlignment="Center" IsHitTestVisible="False" Visibility="Collapsed"/>
                <ScrollViewer x:Name="PART_ContentHost" Margin="10,0,8,0" VerticalAlignment="Center"/>
              </Grid>
            </Border>
            <ControlTemplate.Triggers>
              <Trigger Property="Text" Value=""><Setter TargetName="ph" Property="Visibility" Value="Visible"/></Trigger>
              <Trigger Property="IsKeyboardFocused" Value="True"><Setter Property="BorderBrush" Value="#FF3B82F6"/></Trigger>
            </ControlTemplate.Triggers>
          </ControlTemplate>
        </Setter.Value>
      </Setter>
    </Style>

    <Style x:Key="Segment" TargetType="RadioButton">
      <Setter Property="Foreground" Value="#FFCFCFCF"/>
      <Setter Property="FontSize" Value="13"/>
      <Setter Property="Cursor" Value="Hand"/>
      <Setter Property="Template">
        <Setter.Value>
          <ControlTemplate TargetType="RadioButton">
            <Border x:Name="b" Background="#FF2A2A2A" BorderBrush="#FF3A3A3A" BorderThickness="1" CornerRadius="6" Padding="14,11">
              <ContentPresenter HorizontalAlignment="Center" VerticalAlignment="Center"/>
            </Border>
            <ControlTemplate.Triggers>
              <Trigger Property="IsMouseOver" Value="True"><Setter TargetName="b" Property="Background" Value="#FF303030"/></Trigger>
              <Trigger Property="IsChecked" Value="True">
                <Setter TargetName="b" Property="Background" Value="#FF21384A"/>
                <Setter TargetName="b" Property="BorderBrush" Value="#FF3B82F6"/>
                <Setter Property="Foreground" Value="#FFFFFFFF"/>
              </Trigger>
            </ControlTemplate.Triggers>
          </ControlTemplate>
        </Setter.Value>
      </Setter>
    </Style>

    <Style x:Key="Switch" TargetType="CheckBox">
      <Setter Property="Cursor" Value="Hand"/>
      <Setter Property="Template">
        <Setter.Value>
          <ControlTemplate TargetType="CheckBox">
            <Border x:Name="track" Width="44" Height="24" CornerRadius="12" Background="#FF3A3A3A">
              <Ellipse x:Name="thumb" Width="18" Height="18" Fill="White" HorizontalAlignment="Left" Margin="3,0,0,0"/>
            </Border>
            <ControlTemplate.Triggers>
              <Trigger Property="IsChecked" Value="True">
                <Setter TargetName="track" Property="Background" Value="#FF3B82F6"/>
                <Setter TargetName="thumb" Property="HorizontalAlignment" Value="Right"/>
                <Setter TargetName="thumb" Property="Margin" Value="0,0,3,0"/>
              </Trigger>
            </ControlTemplate.Triggers>
          </ControlTemplate>
        </Setter.Value>
      </Setter>
    </Style>

    <Style x:Key="Primary" TargetType="Button">
      <Setter Property="Foreground" Value="White"/>
      <Setter Property="FontSize" Value="14"/>
      <Setter Property="Cursor" Value="Hand"/>
      <Setter Property="Template">
        <Setter.Value>
          <ControlTemplate TargetType="Button">
            <Border x:Name="b" Background="#FF2F6FB0" CornerRadius="6" Padding="34,11">
              <ContentPresenter HorizontalAlignment="Center" VerticalAlignment="Center"/>
            </Border>
            <ControlTemplate.Triggers>
              <Trigger Property="IsMouseOver" Value="True"><Setter TargetName="b" Property="Background" Value="#FF3B82F6"/></Trigger>
              <Trigger Property="IsEnabled" Value="False">
                <Setter TargetName="b" Property="Background" Value="#FF2A4357"/>
                <Setter Property="Foreground" Value="#FF8FA6B8"/>
              </Trigger>
            </ControlTemplate.Triggers>
          </ControlTemplate>
        </Setter.Value>
      </Setter>
    </Style>

    <Style x:Key="Secondary" TargetType="Button">
      <Setter Property="Foreground" Value="#FFE6E6E6"/>
      <Setter Property="FontSize" Value="13"/>
      <Setter Property="Cursor" Value="Hand"/>
      <Setter Property="Template">
        <Setter.Value>
          <ControlTemplate TargetType="Button">
            <Border x:Name="b" Background="#FF2E2E2E" BorderBrush="#FF3A3A3A" BorderThickness="1" CornerRadius="6" Padding="16,9">
              <ContentPresenter HorizontalAlignment="Center" VerticalAlignment="Center"/>
            </Border>
            <ControlTemplate.Triggers>
              <Trigger Property="IsMouseOver" Value="True"><Setter TargetName="b" Property="Background" Value="#FF383838"/></Trigger>
            </ControlTemplate.Triggers>
          </ControlTemplate>
        </Setter.Value>
      </Setter>
    </Style>
  </Window.Resources>

  <Grid Margin="24,20,24,16">
    <Grid.RowDefinitions>
      <RowDefinition Height="Auto"/>
      <RowDefinition Height="Auto"/>
      <RowDefinition Height="Auto"/>
      <RowDefinition Height="Auto"/>
      <RowDefinition Height="Auto"/>
      <RowDefinition Height="Auto"/>
      <RowDefinition Height="*"/>
      <RowDefinition Height="Auto"/>
    </Grid.RowDefinitions>

    <!-- Header -->
    <StackPanel Grid.Row="0" Margin="2,0,0,16">
      <TextBlock Text="TrustedInstaller Launcher" Foreground="#FFF2F2F2" FontSize="26" FontWeight="SemiBold"/>
      <TextBlock Text="Run a program as Administrator, SYSTEM, or TrustedInstaller." Foreground="#FF9A9A9A" FontSize="13" Margin="0,2,0,0"/>
    </StackPanel>

    <!-- Run as -->
    <Border Grid.Row="1" Style="{StaticResource Card}">
      <StackPanel>
        <TextBlock Text="Run as" Style="{StaticResource SectionLabel}"/>
        <Grid>
          <Grid.ColumnDefinitions>
            <ColumnDefinition Width="*"/>
            <ColumnDefinition Width="10"/>
            <ColumnDefinition Width="*"/>
            <ColumnDefinition Width="10"/>
            <ColumnDefinition Width="*"/>
          </Grid.ColumnDefinitions>
          <RadioButton x:Name="rbAdmin"  Grid.Column="0" GroupName="id" Style="{StaticResource Segment}" Content="Administrator"/>
          <RadioButton x:Name="rbSystem" Grid.Column="2" GroupName="id" Style="{StaticResource Segment}" Content="SYSTEM"/>
          <RadioButton x:Name="rbTI"     Grid.Column="4" GroupName="id" Style="{StaticResource Segment}" Content="TrustedInstaller" IsChecked="True"/>
        </Grid>
      </StackPanel>
    </Border>

    <!-- Program form -->
    <Border Grid.Row="2" Style="{StaticResource Card}">
      <Grid>
        <Grid.ColumnDefinitions>
          <ColumnDefinition Width="110"/>
          <ColumnDefinition Width="*"/>
          <ColumnDefinition Width="Auto"/>
        </Grid.ColumnDefinitions>
        <Grid.RowDefinitions>
          <RowDefinition Height="Auto"/>
          <RowDefinition Height="12"/>
          <RowDefinition Height="Auto"/>
          <RowDefinition Height="12"/>
          <RowDefinition Height="Auto"/>
          <RowDefinition Height="18"/>
          <RowDefinition Height="Auto"/>
        </Grid.RowDefinitions>

        <TextBlock Grid.Row="0" Grid.Column="0" Text="Program" Style="{StaticResource FieldLabel}"/>
        <TextBox   Grid.Row="0" Grid.Column="1" x:Name="txtProgram" Style="{StaticResource HintBox}" Tag="e.g. cmd.exe or C:\path\to\app.exe"/>
        <Button    Grid.Row="0" Grid.Column="2" x:Name="btnBrowseProgram" Style="{StaticResource Secondary}" Content="Browse..." Margin="10,0,0,0"/>

        <TextBlock Grid.Row="2" Grid.Column="0" Text="Arguments" Style="{StaticResource FieldLabel}"/>
        <TextBox   Grid.Row="2" Grid.Column="1" Grid.ColumnSpan="2" x:Name="txtArgs" Style="{StaticResource HintBox}" Tag="optional, space-separated"/>

        <TextBlock Grid.Row="4" Grid.Column="0" Text="Working dir" Style="{StaticResource FieldLabel}"/>
        <TextBox   Grid.Row="4" Grid.Column="1" x:Name="txtWorkDir" Style="{StaticResource HintBox}" Tag="optional - defaults to the system directory (System32)"/>
        <Button    Grid.Row="4" Grid.Column="2" x:Name="btnBrowseWorkDir" Style="{StaticResource Secondary}" Content="Browse..." Margin="10,0,0,0"/>

        <Grid Grid.Row="6" Grid.Column="0" Grid.ColumnSpan="3">
          <Grid.ColumnDefinitions>
            <ColumnDefinition Width="Auto"/>
            <ColumnDefinition Width="40"/>
            <ColumnDefinition Width="Auto"/>
            <ColumnDefinition Width="*"/>
          </Grid.ColumnDefinitions>
          <StackPanel Grid.Column="0" Orientation="Horizontal">
            <CheckBox x:Name="chkAllPriv" Style="{StaticResource Switch}" VerticalAlignment="Center"/>
            <TextBlock Text="All privileges" Foreground="#FFCFCFCF" FontSize="13" VerticalAlignment="Center" Margin="10,0,0,0"/>
          </StackPanel>
          <StackPanel Grid.Column="2" Orientation="Horizontal">
            <CheckBox x:Name="chkHidden" Style="{StaticResource Switch}" VerticalAlignment="Center"/>
            <TextBlock Text="Hidden (wait for exit code)" Foreground="#FFCFCFCF" FontSize="13" VerticalAlignment="Center" Margin="10,0,0,0"/>
          </StackPanel>
        </Grid>
      </Grid>
    </Border>

    <!-- Launch -->
    <Button Grid.Row="3" x:Name="btnLaunch" Style="{StaticResource Primary}" Content="Launch"
            HorizontalAlignment="Left" IsEnabled="False" Margin="0,0,0,14"/>

    <!-- Quick launch -->
    <Border Grid.Row="4" Style="{StaticResource Card}">
      <StackPanel>
        <TextBlock Text="Quick launch (uses the identity selected above)" Style="{StaticResource SectionLabel}"/>
        <Grid>
          <Grid.ColumnDefinitions>
            <ColumnDefinition Width="*"/>
            <ColumnDefinition Width="10"/>
            <ColumnDefinition Width="*"/>
            <ColumnDefinition Width="10"/>
            <ColumnDefinition Width="*"/>
            <ColumnDefinition Width="10"/>
            <ColumnDefinition Width="*"/>
          </Grid.ColumnDefinitions>
          <Button x:Name="btnQuickCmd"      Grid.Column="0" Style="{StaticResource Secondary}" Content="Command Prompt"/>
          <Button x:Name="btnQuickPS"       Grid.Column="2" Style="{StaticResource Secondary}" Content="PowerShell"/>
          <Button x:Name="btnQuickRegedit"  Grid.Column="4" Style="{StaticResource Secondary}" Content="Registry Editor"/>
          <Button x:Name="btnQuickExplorer" Grid.Column="6" Style="{StaticResource Secondary}" Content="File Explorer"/>
        </Grid>
      </StackPanel>
    </Border>

    <!-- Context menu -->
    <Border Grid.Row="5" Style="{StaticResource Card}">
      <StackPanel Orientation="Horizontal">
        <CheckBox x:Name="chkContext" Style="{StaticResource Switch}" VerticalAlignment="Center"/>
        <StackPanel Margin="12,0,0,0" VerticalAlignment="Center">
          <TextBlock Text="Add &quot;Run as TrustedInstaller&quot; to the right-click menu" Foreground="#FFE6E6E6" FontSize="13"/>
          <TextBlock Text="For files. On Windows 11 it appears under &quot;Show more options&quot;." Foreground="#FF8A8A8A" FontSize="12" Margin="0,2,0,0"/>
        </StackPanel>
      </StackPanel>
    </Border>

    <!-- Status -->
    <TextBlock Grid.Row="7" x:Name="txtStatus" Text="Ready." Foreground="#FF8A8A8A" FontSize="12" Margin="2,6,0,0" TextTrimming="CharacterEllipsis"/>
  </Grid>
</Window>
'@

    $reader = New-Object System.Xml.XmlNodeReader ([xml]$xaml)
    $window = [Windows.Markup.XamlReader]::Load($reader)

    # Resolve controls
    $rbAdmin   = $window.FindName('rbAdmin')
    $rbSystem  = $window.FindName('rbSystem')
    $rbTI      = $window.FindName('rbTI')
    $txtProgram = $window.FindName('txtProgram')
    $txtArgs    = $window.FindName('txtArgs')
    $txtWorkDir = $window.FindName('txtWorkDir')
    $btnBrowseProgram = $window.FindName('btnBrowseProgram')
    $btnBrowseWorkDir = $window.FindName('btnBrowseWorkDir')
    $chkAllPriv = $window.FindName('chkAllPriv')
    $chkHidden  = $window.FindName('chkHidden')
    $btnLaunch  = $window.FindName('btnLaunch')
    $btnQuickCmd      = $window.FindName('btnQuickCmd')
    $btnQuickPS       = $window.FindName('btnQuickPS')
    $btnQuickRegedit  = $window.FindName('btnQuickRegedit')
    $btnQuickExplorer = $window.FindName('btnQuickExplorer')
    $chkContext = $window.FindName('chkContext')
    $txtStatus  = $window.FindName('txtStatus')

    function Get-SelectedIdentity {
        if ($rbAdmin.IsChecked)  { return 'Administrator' }
        if ($rbSystem.IsChecked) { return 'SYSTEM' }
        return 'TrustedInstaller'
    }
    function Set-Status {
        param([string]$Text, [string]$Color = '#FF8A8A8A')
        $txtStatus.Text = $Text
        $txtStatus.Foreground = (New-Object System.Windows.Media.BrushConverter).ConvertFromString($Color)
    }
    $script:asyncPS = $null
    $script:asyncHandle = $null
    $script:asyncTimer = $null

    function Set-Busy {
        param([bool]$Busy)
        $btnLaunch.IsEnabled = (-not $Busy) -and (-not [string]::IsNullOrWhiteSpace($txtProgram.Text))
        foreach ($b in @($btnQuickCmd, $btnQuickPS, $btnQuickRegedit, $btnQuickExplorer)) { $b.IsEnabled = -not $Busy }
    }

    function Invoke-FromFields {
        param([string]$Program, [string]$ArgString, [switch]$ForceVisible)
        $id = Get-SelectedIdentity
        $allPriv = [bool]$chkAllPriv.IsChecked
        $isReg = ([System.IO.Path]::GetExtension($Program)).ToLowerInvariant() -eq '.reg'
        # A .reg import has no UI - always run it hidden+wait so you get the exit code, toggle aside.
        $hidden = $isReg -or ((-not $ForceVisible) -and [bool]$chkHidden.IsChecked)

        if (-not $hidden) {
            # Visible launches return instantly (just a PID) - safe to run on the UI thread.
            Set-Status ("Launching as $id ...") '#FF8A8A8A'
            try {
                $r = Invoke-GuiLaunch -Identity $id -Program $Program -ArgString $ArgString -WorkDir $txtWorkDir.Text -AllPrivileges:$allPriv
                Set-Status ("Launched as $id  -  PID $($r.Value)") '#FF66BB6A'
            }
            catch {
                $ex = $_.Exception; while ($ex.InnerException) { $ex = $ex.InnerException }
                $code = if ($ex -is [System.ComponentModel.Win32Exception] -and $ex.NativeErrorCode -ne 0) { " (Win32 $($ex.NativeErrorCode))" } else { '' }
                Set-Status ("Error: " + $ex.Message + $code) '#FFE05252'
            }
            return
        }

        # Hidden + wait blocks until the child exits, so run it on a background runspace and poll
        # with a UI-thread timer. A long-running or input-waiting child no longer freezes the window.
        Set-Busy $true
        Set-Status ("Running hidden as $id ...  (window stays responsive)") '#FF8A8A8A'
        $ps = [powershell]::Create()
        [void]$ps.AddScript({
            param($ScriptPath, $Identity, $Program, $ArgString, $WorkDir, $AllPriv)
            . $ScriptPath   # dot-source imports the functions (entry point returns on dot-source)
            Invoke-GuiLaunch -Identity $Identity -Program $Program -ArgString $ArgString -WorkDir $WorkDir -Hidden -AllPrivileges:$AllPriv
        })
        [void]$ps.AddArgument($PSCommandPath)
        [void]$ps.AddArgument($id)
        [void]$ps.AddArgument($Program)
        [void]$ps.AddArgument($ArgString)
        [void]$ps.AddArgument($txtWorkDir.Text)
        [void]$ps.AddArgument([bool]$allPriv)
        $script:asyncPS = $ps
        $script:asyncHandle = $ps.BeginInvoke()

        $timer = New-Object System.Windows.Threading.DispatcherTimer
        $timer.Interval = [TimeSpan]::FromMilliseconds(200)
        $script:asyncTimer = $timer
        $timer.Add_Tick({
            if (-not $script:asyncHandle.IsCompleted) { return }
            $script:asyncTimer.Stop()
            $p = $script:asyncPS
            try {
                $out = $p.EndInvoke($script:asyncHandle)
                if ($p.HadErrors -and $p.Streams.Error.Count -gt 0) { throw $p.Streams.Error[0].Exception }
                $r = $out | Select-Object -Last 1
                if ($r -and $r.Kind -eq 'exit') { Set-Status ("Finished (hidden)  -  exit code $($r.Value)") '#FF66BB6A' }
                else { Set-Status 'Finished (hidden).' '#FF66BB6A' }
            }
            catch {
                $ex = $_.Exception; while ($ex.InnerException) { $ex = $ex.InnerException }
                $code = if ($ex -is [System.ComponentModel.Win32Exception] -and $ex.NativeErrorCode -ne 0) { " (Win32 $($ex.NativeErrorCode))" } else { '' }
                Set-Status ("Error: " + $ex.Message + $code) '#FFE05252'
            }
            finally {
                $p.Dispose(); $script:asyncPS = $null; $script:asyncHandle = $null
                Set-Busy $false
            }
        })
        $timer.Start()
    }

    # Enable Launch only when a program is entered.
    $txtProgram.Add_TextChanged({ $btnLaunch.IsEnabled = ($null -eq $script:asyncPS) -and (-not [string]::IsNullOrWhiteSpace($txtProgram.Text)) })

    $btnBrowseProgram.Add_Click({
        $f = Select-TIFile -Title 'Select a program, script, or .reg' -Filter 'Programs, scripts, and .reg (*.exe;*.ps1;*.bat;*.cmd;*.reg)|*.exe;*.ps1;*.bat;*.cmd;*.reg|All files (*.*)|*.*'
        if ($f) { $txtProgram.Text = $f }
    })
    $btnBrowseWorkDir.Add_Click({
        $d = Select-TIFolder -Title 'Select a working directory'
        if ($d) { $txtWorkDir.Text = $d }
    })

    $btnLaunch.Add_Click({
        # Trim whitespace and surrounding quotes (Explorer "Copy as path") BEFORE the empty
        # check, so a value like "" doesn't bind an empty -Program and throw.
        $prog = $txtProgram.Text.Trim().Trim('"')
        if ([string]::IsNullOrWhiteSpace($prog)) { return }
        Invoke-FromFields -Program $prog -ArgString $txtArgs.Text
    })

    $btnQuickCmd.Add_Click({      Invoke-FromFields -Program (Get-TICmdPath) -ArgString '' -ForceVisible })
    $btnQuickPS.Add_Click({       Invoke-FromFields -Program (Get-TIPowerShellPath) -ArgString '' -ForceVisible })
    $btnQuickRegedit.Add_Click({  Invoke-FromFields -Program (Join-Path $env:WINDIR 'regedit.exe') -ArgString '' -ForceVisible })
    $btnQuickExplorer.Add_Click({ Invoke-FromFields -Program (Join-Path $env:WINDIR 'explorer.exe') -ArgString '' -ForceVisible })

    # Context-menu toggle: set initial state before wiring handlers so init doesn't write the registry.
    $chkContext.IsChecked = Test-TIContextMenu
    $script:suppressContextToggle = $false
    $chkContext.Add_Checked({
        if ($script:suppressContextToggle) { return }
        try { Register-TIContextMenu -LauncherPath $PSCommandPath; Set-Status 'Right-click entries added.' '#FF66BB6A' }
        catch {
            Set-Status ("Error: " + $_.Exception.Message) '#FFE05252'
            # Revert without firing Unchecked (which would clobber the error and run Unregister).
            $script:suppressContextToggle = $true; $chkContext.IsChecked = $false; $script:suppressContextToggle = $false
        }
    })
    $chkContext.Add_Unchecked({
        if ($script:suppressContextToggle) { return }
        try { Unregister-TIContextMenu; Set-Status 'Right-click entries removed.' '#FF8A8A8A' }
        catch {
            Set-Status ("Error: " + $_.Exception.Message) '#FFE05252'
            $script:suppressContextToggle = $true; $chkContext.IsChecked = $true; $script:suppressContextToggle = $false
        }
    })

    # All-privileges applies only to SYSTEM/TrustedInstaller; disable the toggle for
    # Administrator, where it has no effect.
    $syncAllPrivEnabled = { $chkAllPriv.IsEnabled = -not $rbAdmin.IsChecked }
    $rbAdmin.Add_Checked($syncAllPrivEnabled)
    $rbSystem.Add_Checked($syncAllPrivEnabled)
    $rbTI.Add_Checked($syncAllPrivEnabled)
    & $syncAllPrivEnabled

    # Dark title bar (Windows 10/11).
    $window.Add_SourceInitialized({
        try {
            Add-Type -Namespace TIDwm -Name Native -MemberDefinition '[System.Runtime.InteropServices.DllImport("dwmapi.dll")] public static extern int DwmSetWindowAttribute(System.IntPtr h, int a, ref int v, int s);' -ErrorAction Stop
            $h = (New-Object System.Windows.Interop.WindowInteropHelper($window)).Handle
            $on = 1
            if ([TIDwm.Native]::DwmSetWindowAttribute($h, 20, [ref]$on, 4) -ne 0) {
                [void][TIDwm.Native]::DwmSetWindowAttribute($h, 19, [ref]$on, 4)
            }
        } catch { }
    })

    # Clean up an in-flight hidden run if the window is closed mid-task, so the
    # timer and background runspace are not orphaned.
    $window.Add_Closing({
        try { if ($script:asyncTimer) { $script:asyncTimer.Stop() } } catch { }
        try {
            if ($script:asyncPS) {
                if ($script:asyncHandle -and -not $script:asyncHandle.IsCompleted) {
                    # Async stop: a synchronous .Stop() would block the UI thread until the
                    # child (possibly in an uninterruptible WaitForSingleObject) exits.
                    $script:asyncPS.BeginStop($null, $null)
                } else {
                    $script:asyncPS.Dispose()
                }
            }
        } catch { }
        $script:asyncPS = $null; $script:asyncHandle = $null; $script:asyncTimer = $null
    })

    [void]$window.ShowDialog()
    exit 0
}
catch {
    $msg = $_.Exception.Message
    try { Add-Type -AssemblyName System.Windows.Forms; [void][System.Windows.Forms.MessageBox]::Show($msg, 'TrustedInstaller Launcher', 'OK', 'Error') } catch { Write-Host "ERROR: $msg" -ForegroundColor Red }
    exit 1
}

#endregion
