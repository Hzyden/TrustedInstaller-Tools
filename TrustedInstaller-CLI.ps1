#Requires -Version 5.1
<#
.SYNOPSIS
    Standalone TrustedInstaller launcher (pure PowerShell + inline C#, no DLL).

.DESCRIPTION
    Launches programs, consoles, and scripts with the TrustedInstaller token,
    in a REAL visible window in your interactive session.

    Core method: duplicate the TrustedInstaller process token, impersonate it to
    gain SeAssignPrimaryToken/SeTcb, retarget the duplicated primary token to the
    active console session (SetTokenInformation/TokenSessionId), and
    CreateProcessAsUser. This is why windows appear on your desktop instead of the
    invisible Session-0 service desktop.

    Menu options:
      [1] TrustedInstaller PowerShell console
      [2] TrustedInstaller Command Prompt (cmd)
      [3] Run a script as TI (.ps1 / .bat / .cmd)
      [4] Launch a program as TI (regedit, Explorer, Task Manager, or browse)
      [5] Import a .reg file as TI
      [6] Show TrustedInstaller token / identity info
      [7] Toggle right-click menu entries (Run as TI: .exe/.ps1/.bat/.cmd; Import as TI: .reg)
      [8] Exit

    CLI / context-menu entry points:
      -RunTI "<path>"            Launch one file as TI (right-click "Run as TrustedInstaller")
      -ImportTI "<path>"         Import a .reg file as TI (right-click "Import as TrustedInstaller")
      -RegisterContextMenu       Add the right-click verbs (HKCU, no elevation needed)
      -UnregisterContextMenu     Remove the right-click verbs

.NOTES
    Windows PowerShell 5.1 x64 is the supported target. Only run programs,
    scripts, and .reg files you trust - TrustedInstaller is the most privileged
    user-mode context on Windows.
#>

[CmdletBinding()]
param(
    # Launch a single file as TrustedInstaller (visible), then exit. Used by the
    # right-click "Run as TrustedInstaller" verb and available from the command line.
    [string]$RunTI,

    # Import a single .reg file as TrustedInstaller (hidden, waits), then exit. Used
    # by the right-click "Import as TrustedInstaller" verb for .reg files.
    [string]$ImportTI,

    # Install / remove the right-click entries (HKCU).
    [switch]$RegisterContextMenu,
    [switch]$UnregisterContextMenu,

    # Internal: set on the self-elevated relaunch to guard against a relaunch loop.
    [switch]$Relaunched
)

# ============================================================
#region  CONSTANTS
# ============================================================

# Right-click verbs. .exe/.bat/.cmd use their stable system ProgIDs; .ps1 and .reg are anchored to
# the extension via SystemFileAssociations so the verb shows no matter which app currently owns that
# default (editors reassign .ps1 often, which is why a Microsoft.PowerShellScript.1 ProgID verb can
# silently never appear). Executables and scripts get "Run as TrustedInstaller" (-RunTI); .reg files
# get "Import as TrustedInstaller" (-ImportTI), since importing is a different action than running.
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
# Verb keys an earlier build may have written elsewhere; removed on unregister for hygiene.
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

# Locate a usable PowerShell host for launching things as TI/SYSTEM/Admin:
# prefer Windows PowerShell 5.1 (what most scripts target today), then
# PowerShell 7 so it keeps working on machines without 5.1. Returns $null
# when none is found.
function Find-TIPowerShell {
    $win = Join-Path $env:WINDIR 'System32\WindowsPowerShell\v1.0\powershell.exe'
    if (Test-Path -LiteralPath $win) { return $win }
    $cmd = Get-Command 'pwsh.exe' -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($cmd -and $cmd.Source) { return $cmd.Source }
    return $null
}

function Get-TIPowerShellPath {
    $ps = Find-TIPowerShell
    if (-not $ps) { throw 'No PowerShell host (pwsh.exe or powershell.exe) could be located.' }
    return $ps
}

# The 64-bit PowerShell host to relaunch under for elevation. Prefers 64-bit
# Windows PowerShell 5.1, then 64-bit PowerShell 7 so it works on a box
# without 5.1.
function Get-TIElevationHost {
    $sub = if ([Environment]::Is64BitProcess) { 'System32' } else { 'Sysnative' }
    $win = Join-Path $env:WINDIR "$sub\WindowsPowerShell\v1.0\powershell.exe"
    if (Test-Path -LiteralPath $win) { return $win }
    $pf  = if ($env:ProgramW6432) { $env:ProgramW6432 } else { $env:ProgramFiles }
    $p7  = Join-Path $pf 'PowerShell\7\pwsh.exe'
    if (Test-Path -LiteralPath $p7) { return $p7 }
    $cmd = Get-Command 'pwsh.exe' -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($cmd -and $cmd.Source) { return $cmd.Source }
    throw 'No 64-bit PowerShell host could be located for elevation.'
}

function Get-TICmdPath {
    Join-Path $env:WINDIR 'System32\cmd.exe'
}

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

# winlogon PID for token duplication, preferring one in the caller's own session.
function Get-TIWinlogonPid {
    $sid = -1
    try { $sid = (Get-Process -Id $PID).SessionId } catch { }
    $wl  = Get-Process -Name 'winlogon' -ErrorAction Stop
    $m   = $wl | Where-Object { $_.SessionId -eq $sid } | Select-Object -First 1
    if (-not $m) { $m = $wl | Select-Object -First 1 }
    return [int]$m.Id
}

# If the TrustedInstaller service is set to Disabled, switch it to demand-start so
# it can be started. Returns $true when it changed the value, so the caller can
# restore SERVICE_DISABLED afterward.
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
            [void]$sb.Append([char]'\', ($bs * 2 + 1))
            [void]$sb.Append('"')
            $bs = 0
            continue
        }
        if ($bs -gt 0) { [void]$sb.Append([char]'\', $bs); $bs = 0 }
        [void]$sb.Append($ch)
    }
    if ($bs -gt 0) { [void]$sb.Append([char]'\', ($bs * 2)) }
    [void]$sb.Append('"')
    return $sb.ToString()
}

# Build { App; CommandLine } for a target path, dispatched by extension.
#   .ps1        -> powershell.exe [-NoExit] -File "<path>" <args>
#   .bat/.cmd   -> cmd.exe /d /s /c|/k "<path>" <args>
#   anything else (treated as an executable) -> "<path>" <args>
function Resolve-TILaunch {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [string[]]$Arguments,
        [switch]$KeepOpen
    )
    $ext = ([System.IO.Path]::GetExtension($Path)).ToLowerInvariant()
    $argTail = ''
    if ($Arguments) {
        $argTail = ' ' + (($Arguments | ForEach-Object { ConvertTo-TIArg $_ }) -join ' ')
    }

    switch ($ext) {
        '.ps1' {
            $ps = Get-TIPowerShellPath
            $noexit = if ($KeepOpen) { ' -NoExit' } else { '' }
            $cl = (ConvertTo-TIArg $ps) + ' -NoLogo -ExecutionPolicy Bypass' + $noexit +
                  ' -File ' + (ConvertTo-TIArg $Path) + $argTail
            return [pscustomobject]@{ App = $ps; CommandLine = $cl }
        }
        { $_ -eq '.bat' -or $_ -eq '.cmd' } {
            $cmd = Get-TICmdPath
            $runSwitch = if ($KeepOpen) { '/k' } else { '/c' }
            # /s + outer quotes => cmd strips the first and last quote and runs the rest verbatim.
            # Quote the path explicitly so &, ^, (, ) in a space-free path aren't split by cmd.
            $inner = ('"{0}"' -f $Path) + $argTail
            $cl = (ConvertTo-TIArg $cmd) + ' /d /s ' + $runSwitch + ' "' + $inner + '"'
            return [pscustomobject]@{ App = $cmd; CommandLine = $cl }
        }
        default {
            $resolved = Resolve-TIProgram $Path
            $cl = (ConvertTo-TIArg $resolved) + $argTail
            return [pscustomobject]@{ App = $resolved; CommandLine = $cl }
        }
    }
}

#endregion

# ============================================================
#region  NATIVE CORE  (token duplication + session redirect)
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

// Interop structs are populated by P/Invoke marshaling rather than in C#, and some
// compilers run Add-Type with warnings-as-errors; silence the benign field warnings.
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

        // --- session targeting, SCM PID lookup, token verification ---
        [DllImport("kernel32.dll")]
        private static extern int GetCurrentProcessId();
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool ProcessIdToSessionId(uint pid, out uint sessionId);
        [DllImport("kernel32.dll")]
        private static extern IntPtr LocalFree(IntPtr p);
        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern bool CheckTokenMembership(IntPtr token, IntPtr sid, out bool isMember);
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
        private const uint PROCESS_QUERY_INFORMATION = 0x0400; // required by OpenProcessToken (LIMITED is not enough)
        private const int  TokenSessionId = 12;
        private const int  SecurityImpersonation = 2, TokenPrimary = 1, TokenImpersonation = 2;
        private const uint SE_PRIVILEGE_ENABLED = 0x00000002;
        private const uint WAIT_OBJECT_0 = 0x0, WAIT_TIMEOUT = 0x102, WAIT_FAILED = 0xFFFFFFFF;
        private const uint CREATE_SUSPENDED = 0x4, CREATE_NEW_CONSOLE = 0x10, CREATE_NO_WINDOW = 0x08000000;
        private const uint STARTF_USESHOWWINDOW = 0x1;
        private const short SW_HIDE = 0, SW_SHOWNORMAL = 1;
        private const int  JobObjectBasicAccountingInformation = 1;
        private const uint INVALID_SESSION = 0xFFFFFFFF;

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

        // Two-step (matching NSudo / RunAsTI): the TrustedInstaller token's DACL does not grant
        // Administrators access, so we first duplicate a SYSTEM token (from a SYSTEM helper process
        // such as winlogon.exe) and impersonate it. Only while running as SYSTEM can we open and
        // duplicate the TrustedInstaller token.
        //   visible == true : retarget the duplicated token to the active console session and show a window.
        //   wait    == true : wait for exit and return the exit code (Job Object tears the tree down on
        //                     timeout). wait == false: fire-and-forget, return the child PID.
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

        public static int Launch(int systemPid, int trustedInstallerPid, string applicationName,
            string commandLine, bool visible, bool wait, uint timeoutMs, string workingDirectory)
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
                EnablePrivilegeOn(sysImp, "SeTcbPrivilege"); // needed for the session retarget below (always done)

                if (!ImpersonateLoggedOnUser(sysImp))
                    throw new Win32Exception(Marshal.GetLastWin32Error(), "ImpersonateLoggedOnUser(SYSTEM)");

                bool created = false;
                int createError = 0;
                try
                {
                    // --- Step 2: as SYSTEM, open + duplicate the TrustedInstaller token ---
                    ti = OpenProcess(PROCESS_QUERY_INFORMATION, false, trustedInstallerPid);
                    if (ti == IntPtr.Zero)
                    { int e = Marshal.GetLastWin32Error(); throw new LaunchStageException(LaunchStage.OpenTI, e, "OpenProcess(TrustedInstaller)"); }
                    if (!OpenProcessToken(ti, TOKEN_DUPLICATE | TOKEN_QUERY, out tiToken))
                    { int e = Marshal.GetLastWin32Error(); throw new LaunchStageException(LaunchStage.OpenTI, e, "OpenProcessToken(TrustedInstaller)"); }
                    if (!DuplicateTokenEx(tiToken, MAXIMUM_ALLOWED, IntPtr.Zero, SecurityImpersonation, TokenPrimary, out primToken))
                    { int e = Marshal.GetLastWin32Error(); throw new LaunchStageException(LaunchStage.OpenTI, e, "DuplicateTokenEx(TrustedInstaller primary)"); }

                    // Verify the TI token before use, closing the SCM-query/OpenProcess PID-reuse race.
                    AssertTrustedInstallerToken(primToken);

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

                    // --- Step 4: put the token in the user's interactive session, then create the
                    //     process as TrustedInstaller. This retarget is needed for BOTH visible windows
                    //     and hidden processes: lpDesktop is winsta0\default (the interactive desktop),
                    //     and a Session-0 token cannot access it, so CreateProcessAsUser would fail with
                    //     ERROR_ACCESS_DENIED (5) on a hidden launch that skipped the retarget. ---
                    // Prefer the caller's own session so the window lands on the interactive
                    // desktop even over RDP / Fast User Switching; fall back to the console.
                    uint sess;
                    if (!ProcessIdToSessionId((uint)GetCurrentProcessId(), out sess) || sess == 0)
                        sess = WTSGetActiveConsoleSessionId();
                    if (sess == INVALID_SESSION)
                        throw new InvalidOperationException("No interactive session to launch the TrustedInstaller process in.");
                    if (!SetTokenInformation(primToken, TokenSessionId, ref sess, sizeof(uint)))
                        throw new Win32Exception(Marshal.GetLastWin32Error(), "SetTokenInformation(TokenSessionId)");

                    created = CreateProcessAsUserW(primToken, applicationName, cmd, IntPtr.Zero, IntPtr.Zero,
                        false, flags, IntPtr.Zero, cwd, ref si, out pi);
                    if (!created) createError = Marshal.GetLastWin32Error();
                }
                finally
                {
                    if (!RevertToSelf())
                        Environment.FailFast("RevertToSelf failed after a TrustedInstaller launch.");
                }

                if (!created)
                    throw new LaunchStageException(LaunchStage.CreateChild, createError, "CreateProcessAsUserW");

                if (!wait)
                    return pi.dwProcessId; // fire-and-forget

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
                        throw new TimeoutException("TrustedInstaller child exceeded the timeout; some child processes could not be terminated.");
                    throw new TimeoutException("TrustedInstaller child exceeded the timeout and was terminated.");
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
#region  POWERSHELL WRAPPER  (service start + PID + retry)
# ============================================================

function Invoke-AsTrustedInstaller {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$ApplicationPath,
        [string]$CommandLine,
        [switch]$Visible,
        [switch]$Wait,
        [ValidateRange(0, 2147483)][int]$TimeoutSeconds = 0,
        [string]$WorkingDirectory
    )

    $ErrorActionPreference = 'Stop'
    if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) { throw 'Windows only.' }
    if (-not [Environment]::Is64BitProcess) { throw 'Run in 64-bit PowerShell.' }
    if (-not (Test-TIAdministrator)) { throw 'An elevated Administrator session is required.' }

    Initialize-TILauncherType

    if ([string]::IsNullOrEmpty($CommandLine)) { $CommandLine = ConvertTo-TIArg $ApplicationPath }
    if ($null -eq $WorkingDirectory) { $WorkingDirectory = '' }

    [uint32]$timeoutMs = [uint32]::MaxValue
    if ($TimeoutSeconds -gt 0) { $timeoutMs = [uint32]($TimeoutSeconds * 1000) }

    # Temporarily enable the service if the build left it Disabled; restore afterward.
    $restoreDisabled = Enable-TIServiceIfDisabled
    try {
        $result = $null
        for ($attempt = 0; $attempt -lt 2; $attempt++) {
            $svc = Get-Service -Name 'TrustedInstaller' -ErrorAction Stop
            if ($svc.Status -eq [System.ServiceProcess.ServiceControllerStatus]::StopPending) {
                $svc.WaitForStatus([System.ServiceProcess.ServiceControllerStatus]::Stopped, [TimeSpan]::FromSeconds(20))
                $svc.Refresh()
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
                # Re-read winlogon each attempt (session-aware) so a retry never reuses a dead PID.
                $result = [TrustedInstallerInterop.Launcher]::Launch(
                    (Get-TIWinlogonPid), $tiPid, $ApplicationPath, $CommandLine, [bool]$Visible, [bool]$Wait, $timeoutMs, $WorkingDirectory)
                break
            }
            catch {
                $stageEx = if ($_.Exception -is [TrustedInstallerInterop.Launcher+LaunchStageException]) { $_.Exception }
                           elseif ($_.Exception.InnerException -is [TrustedInstallerInterop.Launcher+LaunchStageException]) { $_.Exception.InnerException }
                           else { $null }
                if ($attempt -eq 0 -and $stageEx -and
                    $stageEx.Stage -eq [TrustedInstallerInterop.Launcher+LaunchStage]::OpenTI) {
                    # TrustedInstaller may have cycled between the PID query and the open; retry once with a fresh PID.
                    Start-Sleep -Milliseconds 200
                    continue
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

#endregion

# ============================================================
#region  CONTEXT MENU  (Run as TI: .exe/.ps1/.bat/.cmd; Import as TI: .reg; HKCU)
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
            # Push the verb into the Bottom group for every type, so this powerful action lands in its
            # own section near the bottom of the menu (below the normal verbs) and is hard to misclick.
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

#endregion

# ============================================================
#region  FILE PICKERS
# ============================================================

function Select-TIFile {
    param([string]$Title, [string]$Filter)
    if ([System.Threading.Thread]::CurrentThread.GetApartmentState() -ne [System.Threading.ApartmentState]::STA) {
        throw 'The file picker needs an STA PowerShell session (the launcher relaunches itself with -Sta).'
    }
    Add-Type -AssemblyName System.Windows.Forms -ErrorAction Stop
    $dlg = New-Object System.Windows.Forms.OpenFileDialog
    try {
        $dlg.Title = $Title
        $dlg.Filter = $Filter
        $dlg.Multiselect = $false
        $dlg.CheckFileExists = $true
        $desktop = [Environment]::GetFolderPath('Desktop')
        $dlg.InitialDirectory = if (Test-Path -LiteralPath $desktop) { $desktop } else { $env:WINDIR }
        if ($dlg.ShowDialog() -ne [System.Windows.Forms.DialogResult]::OK) { return $null }
        return $dlg.FileName
    }
    finally { $dlg.Dispose() }
}

#endregion

# ============================================================
#region  MENU ACTIONS
# ============================================================

function Start-TIPowerShell {
    $ps = Get-TIPowerShellPath
    $cl = (ConvertTo-TIArg $ps) + ' -NoLogo -ExecutionPolicy Bypass -NoExit'
    $childPid = Invoke-AsTrustedInstaller -ApplicationPath $ps -CommandLine $cl -Visible -WorkingDirectory (Join-Path $env:WINDIR 'System32')
    Write-Host ("  Launched TrustedInstaller PowerShell console (PID $childPid).")
}

function Start-TICmd {
    $cmd = Get-TICmdPath
    $cl = (ConvertTo-TIArg $cmd) + ' /k title TrustedInstaller'
    $childPid = Invoke-AsTrustedInstaller -ApplicationPath $cmd -CommandLine $cl -Visible -WorkingDirectory (Join-Path $env:WINDIR 'System32')
    Write-Host ("  Launched TrustedInstaller Command Prompt (PID $childPid).")
}

function Start-TIScript {
    $path = Select-TIFile -Title 'Select a script to run as TrustedInstaller' `
        -Filter 'Scripts (*.ps1;*.bat;*.cmd)|*.ps1;*.bat;*.cmd|All files (*.*)|*.*'
    if ([string]::IsNullOrWhiteSpace($path)) { Write-Host '  No script selected.'; return }
    $launch = Resolve-TILaunch -Path $path -KeepOpen
    $childPid = Invoke-AsTrustedInstaller -ApplicationPath $launch.App -CommandLine $launch.CommandLine -Visible `
        -WorkingDirectory (Split-Path -Parent $path)
    Write-Host ("  Running as TrustedInstaller: $path  (PID $childPid)")
}

function Start-TIProgram {
    Write-Host ''
    Write-Host '   [1] Registry Editor (regedit.exe)'
    Write-Host '   [2] File Explorer (explorer.exe)'
    Write-Host '   [3] Task Manager (taskmgr.exe)'
    Write-Host '   [4] Browse for a program (.exe)...'
    Write-Host ''
    $pick = Read-Host '  Choose a program'
    $sys32 = Join-Path $env:WINDIR 'System32'
    $target = switch ($pick.Trim()) {
        '1' { Join-Path $sys32 'regedit.exe' }   # regedit is in %WINDIR%, but System32\regedit.exe also exists; both resolve
        '2' { Join-Path $env:WINDIR 'explorer.exe' }
        '3' { Join-Path $sys32 'taskmgr.exe' }
        '4' { Select-TIFile -Title 'Select a program to run as TrustedInstaller' -Filter 'Programs (*.exe)|*.exe|All files (*.*)|*.*' }
        default { $null }
    }
    if ('1' -eq $pick.Trim() -and -not (Test-Path -LiteralPath $target)) { $target = Join-Path $env:WINDIR 'regedit.exe' }
    if ([string]::IsNullOrWhiteSpace($target) -or -not (Test-Path -LiteralPath $target)) {
        Write-Host '  No valid program selected.'; return
    }
    if ($pick.Trim() -eq '2') {
        Write-Host '  Note: Explorer is single-instance; a new window may open under the existing shell rather than as TI.' -ForegroundColor DarkYellow
    }
    $cl = ConvertTo-TIArg $target
    $childPid = Invoke-AsTrustedInstaller -ApplicationPath $target -CommandLine $cl -Visible `
        -WorkingDirectory (Split-Path -Parent $target)
    Write-Host ("  Launched as TrustedInstaller: $target  (PID $childPid)")
}

function Invoke-TIRegImport {
    # Imports a .reg file as TrustedInstaller (hidden, waits for exit). Returns reg.exe's exit code.
    param([Parameter(Mandatory = $true)][string]$Path)
    $reg = Join-Path $env:WINDIR 'System32\reg.exe'
    $cl = (ConvertTo-TIArg $reg) + ' import ' + (ConvertTo-TIArg $Path)
    Write-Host ("  Importing as TrustedInstaller: $Path")
    $code = Invoke-AsTrustedInstaller -ApplicationPath $reg -CommandLine $cl -Wait -TimeoutSeconds 120
    if ($code -eq 0) { Write-Host '  Import succeeded.' -ForegroundColor Green }
    else { Write-Host ("  Import failed (reg.exe exit code $code).") -ForegroundColor Yellow }
    return $code
}

function Import-TIRegFile {
    $path = Select-TIFile -Title 'Select a .reg file to import as TrustedInstaller' -Filter 'Registry files (*.reg)|*.reg'
    if ([string]::IsNullOrWhiteSpace($path)) { Write-Host '  No registry file selected.'; return }
    [void](Invoke-TIRegImport -Path $path)
}

function Show-TITokenInfo {
    $cmd = Get-TICmdPath
    # Visible TI console that prints the token identity and groups, then stays open.
    $inner = 'echo TrustedInstaller token - identity and groups:& echo.& whoami /user& echo.& whoami /groups'
    $cl = (ConvertTo-TIArg $cmd) + ' /d /s /k "' + $inner + '"'
    $childPid = Invoke-AsTrustedInstaller -ApplicationPath $cmd -CommandLine $cl -Visible -WorkingDirectory (Join-Path $env:WINDIR 'System32')
    Write-Host ("  Opened a TrustedInstaller identity window (PID $childPid). Look for 'NT SERVICE\TrustedInstaller' Enabled.")
}

function Toggle-TIContextMenu {
    param([string]$LauncherPath)
    if (Test-TIContextMenu) {
        Unregister-TIContextMenu
        Write-Host '  Removed the right-click "Run as TrustedInstaller" entry.'
    }
    else {
        Register-TIContextMenu -LauncherPath $LauncherPath
        Write-Host '  Added right-click entries: "Run as TrustedInstaller" (.exe/.ps1/.bat/.cmd) and "Import as TrustedInstaller" (.reg).'
    }
}

#endregion

# ============================================================
#region  MENU LOOP
# ============================================================

function Start-TILauncherMenu {
    param([Parameter(Mandatory = $true)][string]$LauncherPath)
    try { $Host.UI.RawUI.WindowTitle = 'TrustedInstaller Launcher' } catch { }
    while ($true) {
        $state = if (Test-TIContextMenu) { 'On' } else { 'Off' }
        Write-Host ''
        Write-Host '          TrustedInstaller Launcher'
        Write-Host ''
        Write-Host '   [1] TrustedInstaller PowerShell console'
        Write-Host '   [2] TrustedInstaller Command Prompt (cmd)'
        Write-Host '   [3] Run a script as TI (.ps1 / .bat / .cmd)'
        Write-Host '   [4] Launch a program as TI (regedit, Explorer, ...)'
        Write-Host '   [5] Import a .reg file as TI'
        Write-Host '   [6] Show TrustedInstaller token / identity info'
        Write-Host ("   [7] Toggle right-click menu entry  (currently: $state)")
        Write-Host '   [8] Exit'
        Write-Host ''
        $choice = Read-Host '  Select an option'
        if ($null -eq $choice) { return }
        try {
            switch ($choice.Trim()) {
                '1' { Start-TIPowerShell }
                '2' { Start-TICmd }
                '3' { Start-TIScript }
                '4' { Start-TIProgram }
                '5' { Import-TIRegFile }
                '6' { Show-TITokenInfo }
                '7' { Toggle-TIContextMenu -LauncherPath $LauncherPath }
                '8' { return }
                default { Write-Host '  Invalid selection.' }
            }
        }
        catch {
            $ex = $_.Exception
            while ($ex.InnerException) { $ex = $ex.InnerException }
            $code = if ($ex -is [System.ComponentModel.Win32Exception] -and $ex.NativeErrorCode -ne 0) { " (Win32 error $($ex.NativeErrorCode))" } else { '' }
            Write-Host ("  ERROR: " + $ex.Message + $code) -ForegroundColor Red
        }
    }
}

#endregion

# ============================================================
#region  ENTRY POINT
# ============================================================

# Dot-sourcing imports the functions only.
if ($MyInvocation.InvocationName -eq '.') { return }

try {
    if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) { throw 'Windows is required.' }

    # Context-menu registration is a per-user (HKCU) change and needs no elevation.
    if ($RegisterContextMenu)   { Register-TIContextMenu   -LauncherPath $PSCommandPath; Write-Host 'Context-menu entry registered.'; exit 0 }
    if ($UnregisterContextMenu) { Unregister-TIContextMenu; Write-Host 'Context-menu entry removed.'; exit 0 }

    # Everything else needs an elevated, 64-bit, STA console. Self-elevate once, preserving the mode.
    $needsRelaunch = (-not [Environment]::Is64BitProcess) -or
                     (-not (Test-TIAdministrator)) -or
                     ([System.Threading.Thread]::CurrentThread.GetApartmentState() -ne [System.Threading.ApartmentState]::STA)
    # Guard against an infinite relaunch loop if elevation/STA never takes effect.
    if ($needsRelaunch -and $Relaunched) {
        throw 'Could not obtain an elevated, 64-bit, STA session after relaunching.'
    }
    if ($needsRelaunch) {
        $exe = Get-TIElevationHost
        $argList = @('-NoLogo', '-NoProfile', '-Sta', '-ExecutionPolicy', 'Bypass', '-File', (ConvertTo-TIArg $PSCommandPath), '-Relaunched')
        if ($PSBoundParameters.ContainsKey('RunTI'))   { $argList += @('-RunTI',   (ConvertTo-TIArg $RunTI)) }
        if ($PSBoundParameters.ContainsKey('ImportTI')) { $argList += @('-ImportTI', (ConvertTo-TIArg $ImportTI)) }
        Start-Process -FilePath $exe -ArgumentList $argList -Verb RunAs -ErrorAction Stop | Out-Null
        exit 0
    }

    if ($PSBoundParameters.ContainsKey('RunTI') -and -not [string]::IsNullOrWhiteSpace($RunTI)) {
        # Context-menu / CLI single launch.
        $full = (Resolve-Path -LiteralPath $RunTI -ErrorAction Stop).ProviderPath
        $ext = ([System.IO.Path]::GetExtension($full)).ToLowerInvariant()
        $launch = if ($ext -eq '.ps1' -or $ext -eq '.bat' -or $ext -eq '.cmd') {
            Resolve-TILaunch -Path $full -KeepOpen
        } else {
            [pscustomobject]@{ App = $full; CommandLine = (ConvertTo-TIArg $full) }
        }
        [void](Invoke-AsTrustedInstaller -ApplicationPath $launch.App -CommandLine $launch.CommandLine -Visible `
            -WorkingDirectory (Split-Path -Parent $full))
        exit 0
    }

    if ($PSBoundParameters.ContainsKey('ImportTI') -and -not [string]::IsNullOrWhiteSpace($ImportTI)) {
        # Context-menu / CLI .reg import. Runs hidden, so report the result in a dialog.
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

    if ($Host.Name -ne 'ConsoleHost' -or [Console]::IsInputRedirected) {
        throw 'The menu requires an interactive console (Windows PowerShell 5.1).'
    }
    Start-TILauncherMenu -LauncherPath $PSCommandPath
    exit 0
}
catch {
    Write-Host ('ERROR: ' + $_.Exception.Message) -ForegroundColor Red
    if ($Host.Name -eq 'ConsoleHost' -and -not [Console]::IsInputRedirected) {
        [void](Read-Host 'Press Enter to close')
    }
    exit 1
}

#endregion
