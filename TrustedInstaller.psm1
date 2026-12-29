# ============================================================
#  TrustedInstaller.psm1
#  Shared TrustedInstaller launcher helper (Run-Trusted).
#
#  Run-Trusted is unchanged from the in-script version: parent-process
#  token inheritance (does NOT alter the service binPath), SCM PID lookup,
#  Job Object timeout teardown, mid-launch retry, and native exit-code
#  checking. This file only relocates it so consumer scripts don't each
#  embed the full implementation.
#
#  Command mode crosses the Session-0 boundary over "Interconnect": a per-call,
#  ACL-locked ProgramData folder that carries the command in (Command.txt /
#  SuccessExitCodes.txt) and any failure back out (Error.txt).
#
#  USAGE (from any script, elevated 64-bit Windows PowerShell 5.1):
#      Import-Module (Join-Path $PSScriptRoot 'TrustedInstaller.psm1') -Force
#      Run-Trusted -Command "reg delete 'HKLM\...' /f"
#      Run-Trusted -FilePath 'C:\path\worker.ps1' -NoWindow
#
#  The embedded C# type (TrustedInstallerInterop.LauncherV4) is compiled
#  once per session and guarded, so importing from several scripts is safe.
# ============================================================

<#
.SYNOPSIS
    Runs a command or a script/executable with the TrustedInstaller token.

.DESCRIPTION
    Run-Trusted executes a command string (Command mode) or a file (File mode) as
    NT SERVICE\TrustedInstaller, the most privileged user-mode identity on Windows.

    It duplicates the TrustedInstaller process token via parent-process inheritance
    (it does NOT modify the service binPath), looks up the service PID through the
    SCM, tears down the whole child process tree on timeout with a Job Object,
    retries once if the service cycles mid-launch, and verifies the TrustedInstaller
    identity is actually present in the child token before running anything.

    Requires an elevated, 64-bit Windows PowerShell 5.1 (or PowerShell 7) session.
    Also callable as Run-Trusted (an alias; works identically).

.PARAMETER Command
    Command mode. A command string run as TrustedInstaller in a hidden child.

.PARAMETER FilePath
    File mode. Path to a .ps1 script to launch as TrustedInstaller.

.PARAMETER Arguments
    File mode. Arguments for the file, as an array (each quoted individually).

.PARAMETER ArgumentList
    File mode. A raw argument-tail string, as an alternative to -Arguments.

.PARAMETER WorkingDirectory
    File mode. Working directory for the launched process.

.PARAMETER NoWindow
    File mode. Launch the child hidden instead of in a visible window.

.PARAMETER SuccessExitCodes
    Native exit codes treated as success. Defaults to 0. Useful for tools such as
    DISM (3010 = success, reboot required) or robocopy (0-7 = success).

.PARAMETER TimeoutSeconds
    Maximum seconds to wait. Default 120 for -Command, 600 for -FilePath. Pass 0 for
    unlimited (a prompting script runs in an invisible Session-0 console, so an
    unlimited File-mode run can hang indefinitely).

.PARAMETER LegacyNativeExitHandling
    Command mode. Opt out of the automatic intermediate native exit-code checks;
    the final native exit code is still checked.

.PARAMETER ThrowOnNonZeroExit
    File mode. Throw if the process exits with a code outside -SuccessExitCodes.

.EXAMPLE
    Run-Trusted "reg delete 'HKLM\SOFTWARE\SomeLockedKey' /f"
    Deletes a TrustedInstaller-protected registry key.

.EXAMPLE
    Run-Trusted -FilePath 'C:\tools\worker.ps1' -NoWindow -TimeoutSeconds 300
    Runs a script as TrustedInstaller, hidden, with a five-minute timeout.

.EXAMPLE
    Run-Trusted "dism /online /cleanup-image /restorehealth" -SuccessExitCodes 0,3010
    Runs DISM as TrustedInstaller, treating 3010 (reboot required) as success.

.NOTES
    Only run commands, scripts, and files you trust - TrustedInstaller is the most
    privileged user-mode context on Windows.
#>
function Invoke-Trusted {
    [CmdletBinding(DefaultParameterSetName = 'Command')]
    param(
        # Compatible with both Run-Trusted "..." and Run-Trusted -Command "...".
        [Parameter(Mandatory = $true, Position = 0, ParameterSetName = 'Command')]
        [ValidateNotNullOrEmpty()]
        [string]$Command,

        [Parameter(Mandatory = $true, ParameterSetName = 'File')]
        [ValidateNotNullOrEmpty()]
        [string]$FilePath,

        # Use either a raw argument tail or an array of individual values.
        [Parameter(ParameterSetName = 'File')]
        [string]$ArgumentList,

        [Parameter(ParameterSetName = 'File')]
        [string[]]$Arguments,

        [Parameter(ParameterSetName = 'File')]
        [string]$WorkingDirectory,

        # Command mode always uses a hidden child (as before).
        [Parameter(ParameterSetName = 'File')]
        [switch]$NoWindow,

        # Opt out of automatic intermediate native checks; the final native exit code is still checked.
        [Parameter(ParameterSetName = 'Command')]
        [switch]$LegacyNativeExitHandling,

        # Native exit codes treated as success. Defaults to 0 only. Applies to both
        # modes: the Command-mode worker uses it for the automatic and manual native
        # checks; File mode uses it for -ThrowOnNonZeroExit.
        [int[]]$SuccessExitCodes = @(0),

        # Default: 120 seconds for -Command, 600 for -FilePath (pass 0 for unlimited).
        [ValidateRange(0, 2147483)]
        [int]$TimeoutSeconds = 0,

        # File mode returns the exit code unless requested to throw.
        [Parameter(ParameterSetName = 'File')]
        [switch]$ThrowOnNonZeroExit
    )

    $ErrorActionPreference = 'Stop'

    if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) {
        throw 'Run-Trusted runs only on Windows.'
    }
    if (-not [Environment]::Is64BitProcess) {
        throw 'Run Run-Trusted in 64-bit PowerShell.'
    }

    # Dispose the WindowsIdentity used only for the administrator role check.
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    try {
        $principal = New-Object Security.Principal.WindowsPrincipal($identity)
        if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
            throw 'An elevated Administrator PowerShell session is required.'
        }
    }
    finally {
        $identity.Dispose()
    }

    # An empty accepted-codes set would reject everything; fall back to 0.
    if ($null -eq $SuccessExitCodes -or $SuccessExitCodes.Count -eq 0) {
        $SuccessExitCodes = @(0)
    }

    $commandMode = ($PSCmdlet.ParameterSetName -eq 'Command')
    if (-not $commandMode -and $PSBoundParameters.ContainsKey('ArgumentList') -and
            $PSBoundParameters.ContainsKey('Arguments')) {
        throw 'Specify either -ArgumentList (raw text) or -Arguments (array), not both.'
    }

    $workerDir = $null
    $errorFile = $null
    $targetReadLock = $null
    $service = $null
    $restoreTIDisabled = $false
    try {
        if ($commandMode) {
            # Match the original Run-Trusted timeout and no-window behavior.
            $effectiveTimeout = if ($PSBoundParameters.ContainsKey('TimeoutSeconds')) {
                $TimeoutSeconds
            } else { 120 }
            $effectiveNoWindow = $true

            $programData = [Environment]::GetFolderPath('CommonApplicationData')
            if (-not $programData -or -not (Test-Path -LiteralPath $programData -PathType Container)) {
                throw 'Cannot find the ProgramData directory for the TrustedInstaller worker.'
            }
            # Interconnect channel: a per-call folder that carries the command in (Command.txt /
            # SuccessExitCodes.txt) and any failure back out (Error.txt), across the Session-0 boundary.
            $workerDir   = Join-Path $programData ('Interconnect-' + [guid]::NewGuid().ToString('N'))
            $workerFile  = Join-Path $workerDir 'Invoke-Worker.ps1'
            $commandFile = Join-Path $workerDir 'Command.txt'
            $successFile = Join-Path $workerDir 'SuccessExitCodes.txt'
            $errorFile   = Join-Path $workerDir 'Error.txt'

            # Lock down the Interconnect folder as it is created, before writing any
            # code that the TrustedInstaller child will execute.
            $acl = New-Object System.Security.AccessControl.DirectorySecurity
            $acl.SetAccessRuleProtection($true, $false)
            foreach ($sidValue in @('S-1-5-18', 'S-1-5-32-544')) {
                $sid = [System.Security.Principal.SecurityIdentifier]::new($sidValue)
                $rule = [System.Security.AccessControl.FileSystemAccessRule]::new(
                    $sid,
                    [System.Security.AccessControl.FileSystemRights]::FullControl,
                    ([System.Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [System.Security.AccessControl.InheritanceFlags]::ObjectInherit),
                    [System.Security.AccessControl.PropagationFlags]::None,
                    [System.Security.AccessControl.AccessControlType]::Allow
                )
                [void]$acl.AddAccessRule($rule)
            }
            if ($PSVersionTable.PSEdition -eq 'Core') {
                [void][System.IO.FileSystemAclExtensions]::CreateDirectory($acl, $workerDir)
            }
            else {
                [void][System.IO.Directory]::CreateDirectory($workerDir, $acl)
            }

            # Keep executable text separate from the worker template. No placeholder
            # replacement is performed on the supplied command.
            [System.IO.File]::WriteAllText($commandFile, $Command, ([System.Text.UTF8Encoding]::new($true)))
            # Accepted native exit codes for the worker (comma-separated ints).
            $successText = (($SuccessExitCodes | ForEach-Object { [int]$_ }) -join ',')
            [System.IO.File]::WriteAllText($successFile, $successText, ([System.Text.UTF8Encoding]::new($true)))
            if ($LegacyNativeExitHandling) {
                [System.IO.File]::WriteAllText((Join-Path $workerDir 'LegacyNativeExitHandling.flag'), '')
            }
            $worker = @'
$ErrorActionPreference = 'Stop'
$tiErrorFile = Join-Path $PSScriptRoot 'Error.txt'
$tiCommandFile = Join-Path $PSScriptRoot 'Command.txt'
$tiSuccessFile = Join-Path $PSScriptRoot 'SuccessExitCodes.txt'
$tiAccepted = @(0)

# Language-independent TrustedInstaller identity check: match the well-known
# service SID and verify it is enabled in the token via CheckTokenMembership.
function Assert-TIIdentity {
    $tiSid = [System.Security.Principal.SecurityIdentifier]::new(
        'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464')
    $id = [System.Security.Principal.WindowsIdentity]::GetCurrent()
    try {
        $principal = [System.Security.Principal.WindowsPrincipal]::new($id)
        $present = ($id.User -eq $tiSid) -or $principal.IsInRole($tiSid)
    }
    finally { $id.Dispose() }
    if (-not $present) {
        throw 'TrustedInstaller identity not present or not enabled in the current token. Privilege inheritance failed; aborting.'
    }
}

# An explicit check is also available to command blocks with loops, conditionals,
# dynamically selected executables, or pipelines. Call immediately after the native
# invocation: Assert-TINativeExit -Code $LASTEXITCODE -Name 'program.exe'
# -Accepted defaults to the configured success set.
function Assert-TINativeExit {
    param([int]$Code, [string]$Name = 'Native command', [int[]]$Accepted = $tiAccepted)
    if ($Accepted -notcontains $Code) {
        $failure = [System.InvalidOperationException]::new("Native command '$Name' failed with exit code $Code.")
        $failure.Data['TrustedInstaller.NativeExitCode'] = $Code
        throw $failure
    }
}

try {
    Assert-TIIdentity

    # Accepted native exit codes (comma-separated ints). Defaults to 0 only.
    if ([System.IO.File]::Exists($tiSuccessFile)) {
        $parsed = @()
        foreach ($piece in ([System.IO.File]::ReadAllText($tiSuccessFile) -split ',')) {
            $t = $piece.Trim()
            if ($t) { $parsed += [int]$t }
        }
        if ($parsed.Count -gt 0) { $tiAccepted = $parsed }
    }

    $tiText = [System.IO.File]::ReadAllText($tiCommandFile)
    $tiLegacy = Test-Path -LiteralPath (Join-Path $PSScriptRoot 'LegacyNativeExitHandling.flag') -PathType Leaf
    if (-not $tiLegacy) {
        $tiTokens = $null
        $tiParseErrors = $null
        $tiAst = [System.Management.Automation.Language.Parser]::ParseInput(
            $tiText, [ref]$tiTokens, [ref]$tiParseErrors)
        if ($tiParseErrors.Count -gt 0) {
            throw ($tiParseErrors | Out-String)
        }
        # Respect blocks that already explicitly inspect native success or failure.
        # Automatically check only standalone, literal-name, top-level native calls.
        # Do not rewrite control flow, dynamic invocations or multi-command pipelines.
        $tiExplicitCheck = $tiAst.Find({
            param($node)
            $node -is [System.Management.Automation.Language.VariableExpressionAst] -and
                ($node.VariablePath.UserPath -match '(^|:)(LASTEXITCODE|\?)$')
        }, $true)
        if (-not $tiExplicitCheck -and $tiAst.EndBlock) {
            $tiInsertions = @()
            foreach ($statement in $tiAst.EndBlock.Statements) {
                if ($statement -isnot [System.Management.Automation.Language.PipelineAst] -or
                    $statement.PipelineElements.Count -ne 1) { continue }
                $element = $statement.PipelineElements[0]
                if ($element -isnot [System.Management.Automation.Language.CommandAst] -or
                    $element.InvocationOperator -eq [System.Management.Automation.Language.TokenKind]::Dot) { continue }
                $name = $element.GetCommandName()
                if ([string]::IsNullOrWhiteSpace($name)) { continue }
                $resolved = Get-Command -Name ([System.Management.Automation.WildcardPattern]::Escape($name)) -ErrorAction SilentlyContinue |
                    Select-Object -First 1
                if (-not $resolved -or $resolved.CommandType -ne [System.Management.Automation.CommandTypes]::Application) { continue }
                $literalName = "'" + $name.Replace("'", "''") + "'"
                $tiInsertions += [pscustomobject]@{
                    Offset = $statement.Extent.EndOffset
                    Text = "`r`nAssert-TINativeExit -Code `$LASTEXITCODE -Name $literalName`r`n"
                }
            }
            foreach ($insertion in ($tiInsertions | Sort-Object Offset -Descending)) {
                $tiText = $tiText.Insert([int]$insertion.Offset, [string]$insertion.Text)
            }
        }
    }
    $tiBlock = [scriptblock]::Create($tiText)
    $global:LASTEXITCODE = 0
    # Keep -Stop so a failing cmdlet (e.g. Remove-Item access denied) terminates and is
    # reported via Error.txt rather than silently returning exit 0. On PowerShell 7.3+
    # this also stops native stderr from interacting with -Stop; native success is still
    # judged by the exit code (Assert-TINativeExit / the $LASTEXITCODE check below).
    $global:PSNativeCommandUseErrorActionPreference = $false
    & $tiBlock
    if ($tiAccepted -notcontains $LASTEXITCODE) {
        $nativeExitCode = [int]$LASTEXITCODE
        "Native command failed with exit code $nativeExitCode." | Set-Content -LiteralPath $tiErrorFile -Encoding UTF8
        exit $nativeExitCode
    }
}
catch {
    $workerExitCode = 1
    if ($_.Exception.Data.Contains('TrustedInstaller.NativeExitCode')) {
        $workerExitCode = [int]$_.Exception.Data['TrustedInstaller.NativeExitCode']
    }
    ($_ | Out-String) | Set-Content -LiteralPath $tiErrorFile -Encoding UTF8
    exit $workerExitCode
}
exit 0
'@
            [System.IO.File]::WriteAllText($workerFile, $worker, ([System.Text.UTF8Encoding]::new($true)))

            $scriptFile = $workerFile
            $resolvedWorkingDirectory = $workerDir
        }
        else {
            # File mode defaults to a finite timeout so an interactive/prompting script in the
            # invisible Session-0 console can't hang forever; pass -TimeoutSeconds 0 for unlimited.
            $effectiveTimeout = if ($PSBoundParameters.ContainsKey('TimeoutSeconds')) { $TimeoutSeconds } else { 600 }
            $effectiveNoWindow = [bool]$NoWindow

            # Literal script paths; no wildcard expansion.
            $scriptFile = (Resolve-Path -LiteralPath $FilePath -ErrorAction Stop).ProviderPath
            if (-not (Test-Path -LiteralPath $scriptFile -PathType Leaf)) {
                throw "The target is not a file: $scriptFile"
            }
            if ([System.IO.Path]::GetExtension($scriptFile) -ine '.ps1') {
                throw 'FilePath accepts a .ps1 script. For an .exe, .bat/.cmd, or .reg, use -Command (e.g. Run-Trusted -Command "reg import C:\path\file.reg"); for a visible window, use the GUI or CLI launcher.'
            }
            # Hold a read handle until the child exits. Deny ordinary write/delete
            # access while retaining the original script path and PSScriptRoot.
            # This is not a trust check on the script, its directories or dependencies.
            $targetReadLock = [System.IO.File]::Open($scriptFile,
                [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read,
                [System.IO.FileShare]::Read)
            if ([string]::IsNullOrWhiteSpace($WorkingDirectory)) {
                $resolvedWorkingDirectory = Split-Path -Parent $scriptFile
            }
            else {
                $resolvedWorkingDirectory = (Resolve-Path -LiteralPath $WorkingDirectory -ErrorAction Stop).ProviderPath
                if (-not (Test-Path -LiteralPath $resolvedWorkingDirectory -PathType Container)) {
                    throw "WorkingDirectory is not a directory: $resolvedWorkingDirectory"
                }
            }
        }

        # Resolve the PowerShell host that will run the marshalled command as
        # TrustedInstaller. Match the edition of the *calling* session so a command
        # written for the caller's PowerShell isn't silently downgraded to another
        # edition: a PowerShell 7 caller gets a PowerShell 7 worker, a Windows
        # PowerShell 5.1 caller gets 5.1. (This previously always preferred 5.1 when
        # present, so a 7 caller's 7-only syntax - ternary, ??, &&/|| pipelines,
        # $IsWindows - would fail under the 5.1 worker on any machine that still has
        # 5.1, which today is every machine.) We require a 64-bit process above, so
        # $PSHOME, System32 and ProgramW6432 all refer to the 64-bit hosts.

        # Locate a 64-bit PowerShell 7 host: the running host if this very session is
        # PowerShell 7 (the exact same binary - also covers portable/ZIP installs that
        # aren't on PATH), then the canonical per-machine install path, then PATH.
        $findPwsh7 = {
            if ($PSVersionTable.PSEdition -eq 'Core' -and $PSHOME) {
                $running = Join-Path $PSHOME 'pwsh.exe'
                if (Test-Path -LiteralPath $running -PathType Leaf) { return $running }
            }
            $pf = if ($env:ProgramW6432) { $env:ProgramW6432 } else { $env:ProgramFiles }
            if ($pf) {
                $canonical = Join-Path $pf 'PowerShell\7\pwsh.exe'
                if (Test-Path -LiteralPath $canonical -PathType Leaf) { return $canonical }
            }
            $cmd = Get-Command 'pwsh.exe' -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
            if ($cmd -and $cmd.Source) { return $cmd.Source }
            return $null
        }

        # Locate the in-box 64-bit Windows PowerShell 5.1, then PATH as a last resort.
        $findWinPs = {
            $winPs = Join-Path $env:WINDIR 'System32\WindowsPowerShell\v1.0\powershell.exe'
            if (Test-Path -LiteralPath $winPs -PathType Leaf) { return $winPs }
            $cmd = Get-Command 'powershell.exe' -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
            if ($cmd -and $cmd.Source) { return $cmd.Source }
            return $null
        }

        # Prefer the caller's edition; fall back to the other so a box with only one
        # host still works (e.g. a future Windows that ships only PowerShell 7).
        if ($PSVersionTable.PSEdition -eq 'Core') {
            $powershellExe = & $findPwsh7
            if (-not $powershellExe) { $powershellExe = & $findWinPs }
        }
        else {
            $powershellExe = & $findWinPs
            if (-not $powershellExe) { $powershellExe = & $findPwsh7 }
        }
        if (-not $powershellExe) {
            throw 'No PowerShell host (powershell.exe or pwsh.exe) could be located to run the command as TrustedInstaller.'
        }

        # Load one C# type per PowerShell session; do not recompile on repeated calls.
        if (-not ('TrustedInstallerInterop.LauncherV4' -as [type])) {
            $source = @'
    using System;
    using System.Text;
    using System.Threading;
    using System.Diagnostics;
    using System.ComponentModel;
    using System.Runtime.InteropServices;

    namespace TrustedInstallerInterop
    {
        public static class LauncherV4
        {
            public enum LaunchStage
            {
                OpenParent,
                CreateChild
            }

            public sealed class LaunchStageException : Win32Exception
            {
                public LaunchStage Stage { get; private set; }

                public LaunchStageException(LaunchStage stage, int error, string message)
                    : base(error, message)
                {
                    Stage = stage;
                }
            }

            [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
            public struct STARTUPINFO
            {
                public int cb;
                public string lpReserved;
                public string lpDesktop;
                public string lpTitle;
                public int dwX, dwY, dwXSize, dwYSize;
                public int dwXCountChars, dwYCountChars;
                public int dwFillAttribute, dwFlags;
                public short wShowWindow, cbReserved2;
                public IntPtr lpReserved2, hStdInput, hStdOutput, hStdError;
            }

            [StructLayout(LayoutKind.Sequential)]
            public struct STARTUPINFOEX
            {
                public STARTUPINFO StartupInfo;
                public IntPtr lpAttributeList;
            }

            [StructLayout(LayoutKind.Sequential)]
            public struct PROCESS_INFORMATION
            {
                public IntPtr hProcess;
                public IntPtr hThread;
                public int dwProcessId;
                public int dwThreadId;
            }

            [StructLayout(LayoutKind.Sequential)]
            public struct LUID
            {
                public uint LowPart;
                public int HighPart;
            }

            [StructLayout(LayoutKind.Sequential)]
            public struct TOKEN_PRIVILEGES
            {
                public uint PrivilegeCount;
                public LUID Luid;
                public uint Attributes;
            }

            [StructLayout(LayoutKind.Sequential)]
            private struct SERVICE_STATUS_PROCESS
            {
                public uint dwServiceType;
                public uint dwCurrentState;
                public uint dwControlsAccepted;
                public uint dwWin32ExitCode;
                public uint dwServiceSpecificExitCode;
                public uint dwCheckPoint;
                public uint dwWaitHint;
                public uint dwProcessId;
                public uint dwServiceFlags;
            }

            [StructLayout(LayoutKind.Sequential)]
            private struct JOBOBJECT_BASIC_ACCOUNTING_INFORMATION
            {
                public long TotalUserTime;
                public long TotalKernelTime;
                public long ThisPeriodTotalUserTime;
                public long ThisPeriodTotalKernelTime;
                public uint TotalPageFaultCount;
                public uint TotalProcesses;
                public uint ActiveProcesses;
                public uint TotalTerminatedProcesses;
            }

            [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
            private static extern IntPtr OpenSCManagerW(string machineName, string databaseName, uint desiredAccess);

            [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
            private static extern IntPtr OpenServiceW(IntPtr scManager, string serviceName, uint desiredAccess);

            [DllImport("advapi32.dll", SetLastError = true)]
            private static extern bool QueryServiceStatusEx(IntPtr service, int infoLevel, IntPtr buffer,
                uint bufSize, out uint bytesNeeded);

            [DllImport("advapi32.dll", SetLastError = true)]
            private static extern bool CloseServiceHandle(IntPtr scObject);

            [DllImport("advapi32.dll", SetLastError = true)]
            private static extern bool OpenProcessToken(IntPtr processHandle, uint access, out IntPtr token);

            [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
            private static extern bool LookupPrivilegeValue(string systemName, string name, out LUID luid);

            [DllImport("advapi32.dll", SetLastError = true)]
            private static extern bool AdjustTokenPrivileges(IntPtr token, bool disableAll,
                ref TOKEN_PRIVILEGES newState, uint bufferLength, IntPtr previous, IntPtr returnLength);

            [DllImport("kernel32.dll")]
            private static extern IntPtr GetCurrentProcess();

            [DllImport("kernel32.dll", SetLastError = true)]
            private static extern IntPtr OpenProcess(uint access, bool inherit, int processId);

            [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
            private static extern bool QueryFullProcessImageNameW(IntPtr process, int flags, StringBuilder exeName, ref int size);

            [DllImport("kernel32.dll", SetLastError = true)]
            private static extern bool InitializeProcThreadAttributeList(IntPtr list, int count, int flags, ref IntPtr size);

            [DllImport("kernel32.dll", SetLastError = true)]
            private static extern bool UpdateProcThreadAttribute(IntPtr list, uint flags, IntPtr attribute,
                ref IntPtr value, IntPtr size, IntPtr previous, IntPtr returnSize);

            [DllImport("kernel32.dll", SetLastError = true)]
            private static extern void DeleteProcThreadAttributeList(IntPtr list);

            [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
            private static extern IntPtr CreateJobObjectW(IntPtr jobAttributes, string name);

            [DllImport("kernel32.dll", SetLastError = true)]
            private static extern bool QueryInformationJobObject(IntPtr job, int infoClass, IntPtr info,
                uint infoLength, out uint returnLength);

            [DllImport("kernel32.dll", SetLastError = true)]
            private static extern bool AssignProcessToJobObject(IntPtr job, IntPtr process);

            [DllImport("kernel32.dll", SetLastError = true)]
            private static extern bool TerminateJobObject(IntPtr job, uint exitCode);

            [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode, EntryPoint = "CreateProcessW")]
            private static extern bool CreateProcessW(string applicationName, StringBuilder commandLine,
                IntPtr processAttributes, IntPtr threadAttributes, bool inheritHandles,
                uint creationFlags, IntPtr environment, string currentDirectory,
                ref STARTUPINFOEX startup, out PROCESS_INFORMATION processInfo);

            [DllImport("kernel32.dll", SetLastError = true)]
            private static extern uint ResumeThread(IntPtr threadHandle);

            [DllImport("kernel32.dll", SetLastError = true)]
            private static extern uint WaitForSingleObject(IntPtr handle, uint milliseconds);

            [DllImport("kernel32.dll", SetLastError = true)]
            private static extern bool GetExitCodeProcess(IntPtr processHandle, out uint exitCode);

            [DllImport("kernel32.dll", SetLastError = true)]
            private static extern bool TerminateProcess(IntPtr processHandle, uint exitCode);

            [DllImport("kernel32.dll", SetLastError = true)]
            private static extern bool CloseHandle(IntPtr handle);

            private const uint SC_MANAGER_CONNECT = 0x0001;
            private const uint SERVICE_QUERY_STATUS = 0x0004;
            private const int SC_STATUS_PROCESS_INFO = 0;
            private const uint SERVICE_RUNNING = 0x00000004;

            private const uint WAIT_OBJECT_0 = 0x00000000;
            private const uint WAIT_TIMEOUT = 0x00000102;
            private const uint WAIT_FAILED = 0xFFFFFFFF;
            private const uint CREATE_SUSPENDED = 0x00000004;
            private const uint CREATE_NEW_CONSOLE = 0x00000010;
            private const uint EXTENDED_STARTUPINFO_PRESENT = 0x00080000;
            private const uint CREATE_NO_WINDOW = 0x08000000;
            private const int JobObjectBasicAccountingInformation = 1;

            public static int GetServiceProcessId(string serviceName)
            {
                IntPtr scm = OpenSCManagerW(null, null, SC_MANAGER_CONNECT);
                if (scm == IntPtr.Zero)
                    throw new Win32Exception(Marshal.GetLastWin32Error(), "OpenSCManagerW failed");
                try
                {
                    IntPtr svc = OpenServiceW(scm, serviceName, SERVICE_QUERY_STATUS);
                    if (svc == IntPtr.Zero)
                        throw new Win32Exception(Marshal.GetLastWin32Error(), "OpenServiceW failed");
                    try
                    {
                        int size = Marshal.SizeOf(typeof(SERVICE_STATUS_PROCESS));
                        IntPtr buf = Marshal.AllocHGlobal(size);
                        try
                        {
                            uint needed;
                            if (!QueryServiceStatusEx(svc, SC_STATUS_PROCESS_INFO, buf, (uint)size, out needed))
                                throw new Win32Exception(Marshal.GetLastWin32Error(), "QueryServiceStatusEx failed");

                            SERVICE_STATUS_PROCESS status =
                                (SERVICE_STATUS_PROCESS)Marshal.PtrToStructure(buf, typeof(SERVICE_STATUS_PROCESS));
                            if (status.dwCurrentState != SERVICE_RUNNING || status.dwProcessId == 0)
                                return 0;
                            return unchecked((int)status.dwProcessId);
                        }
                        finally { Marshal.FreeHGlobal(buf); }
                    }
                    finally { CloseServiceHandle(svc); }
                }
                finally { CloseServiceHandle(scm); }
            }

            private static uint GetActiveJobProcesses(IntPtr job)
            {
                int size = Marshal.SizeOf(typeof(JOBOBJECT_BASIC_ACCOUNTING_INFORMATION));
                IntPtr buf = Marshal.AllocHGlobal(size);
                try
                {
                    uint returned;
                    if (!QueryInformationJobObject(job, JobObjectBasicAccountingInformation, buf, (uint)size, out returned))
                        throw new Win32Exception(Marshal.GetLastWin32Error(), "QueryInformationJobObject failed");

                    JOBOBJECT_BASIC_ACCOUNTING_INFORMATION info =
                        (JOBOBJECT_BASIC_ACCOUNTING_INFORMATION)Marshal.PtrToStructure(
                            buf, typeof(JOBOBJECT_BASIC_ACCOUNTING_INFORMATION));
                    return info.ActiveProcesses;
                }
                finally { Marshal.FreeHGlobal(buf); }
            }

            private static void EnableDebugPrivilege()
            {
                IntPtr token = IntPtr.Zero;
                if (!OpenProcessToken(GetCurrentProcess(), 0x0028, out token))
                    throw new Win32Exception(Marshal.GetLastWin32Error(), "OpenProcessToken failed");

                try
                {
                    LUID luid;
                    if (!LookupPrivilegeValue(null, "SeDebugPrivilege", out luid))
                        throw new Win32Exception(Marshal.GetLastWin32Error(), "LookupPrivilegeValue failed");

                    TOKEN_PRIVILEGES state = new TOKEN_PRIVILEGES {
                        PrivilegeCount = 1, Luid = luid, Attributes = 0x00000002
                    };

                    bool ok = AdjustTokenPrivileges(token, false, ref state, 0, IntPtr.Zero, IntPtr.Zero);
                    int error = Marshal.GetLastWin32Error();
                    if (!ok)
                        throw new Win32Exception(error, "AdjustTokenPrivileges failed");
                    if (error == 1300)
                        throw new InvalidOperationException("SeDebugPrivilege is not assigned to this token (ERROR_NOT_ALL_ASSIGNED).");
                }
                finally { CloseHandle(token); }
            }

            // Quote one Windows command-line argument (handles embedded quotes and backslashes).
            private static string QuoteArgument(string argument)
            {
                if (argument == null) argument = "";
                StringBuilder result = new StringBuilder("\"");
                int backslashes = 0;
                foreach (char c in argument)
                {
                    if (c == '\\') { backslashes++; continue; }
                    if (c == '"')
                    {
                        result.Append('\\', backslashes * 2 + 1);
                        result.Append('"');
                        backslashes = 0;
                        continue;
                    }
                    result.Append('\\', backslashes);
                    backslashes = 0;
                    result.Append(c);
                }
                result.Append('\\', backslashes * 2);
                result.Append('"');
                return result.ToString();
            }

            // Verify the resolved TrustedInstaller PID is actually TrustedInstaller.exe before using
            // it as the child's parent, closing the SCM-query/OpenProcess PID-reuse race. Opening the
            // TI token to check its SID is denied in this admin context, so verify by image name.
            private static void AssertTrustedInstallerProcess(IntPtr processHandle, int expectedPid)
            {
                StringBuilder sb = new StringBuilder(1024);
                int cap = sb.Capacity;
                if (!QueryFullProcessImageNameW(processHandle, 0, sb, ref cap))
                    throw new LaunchStageException(LaunchStage.OpenParent, Marshal.GetLastWin32Error(), "QueryFullProcessImageName(TrustedInstaller)");
                string actual = sb.ToString();
                string expected = System.IO.Path.Combine(
                    Environment.GetFolderPath(Environment.SpecialFolder.Windows), @"servicing\TrustedInstaller.exe");
                if (!actual.Equals(expected, StringComparison.OrdinalIgnoreCase))
                    throw new LaunchStageException(LaunchStage.OpenParent, 0,
                        "TrustedInstaller PID resolved to '" + actual + "', not '" + expected + "' (possible PID reuse)");
                // The held parent handle blocks PID recycling, so if SCM still reports this PID it is
                // provably the same TrustedInstaller instance - fully closing the query/open race.
                if (GetServiceProcessId("TrustedInstaller") != expectedPid)
                    throw new LaunchStageException(LaunchStage.OpenParent, 0,
                        "TrustedInstaller service PID changed during launch (possible PID reuse)");
            }

            public static int Run(int trustedInstallerPid, string powershellPath, string scriptPath,
                string[] arguments, string rawArgumentList, bool noWindow, uint timeoutMs,
                string workingDirectory)
            {
                EnableDebugPrivilege();

                // PROCESS_CREATE_PROCESS (parent attribute) + PROCESS_QUERY_LIMITED_INFORMATION
                // (verify the image below). Admin + SeDebugPrivilege can obtain both.
                IntPtr parent = OpenProcess(0x0080 | 0x1000, false, trustedInstallerPid);
                if (parent == IntPtr.Zero)
                    throw new LaunchStageException(LaunchStage.OpenParent, Marshal.GetLastWin32Error(),
                        "Cannot open TrustedInstaller process");

                IntPtr list = IntPtr.Zero;
                IntPtr job = IntPtr.Zero;
                bool initialized = false;
                PROCESS_INFORMATION child = new PROCESS_INFORMATION();
                try
                {
                    // Confirm the PID really is TrustedInstaller before inheriting from it (inside the
                    // try so the parent handle is still closed on failure); retryable on a PID change.
                    AssertTrustedInstallerProcess(parent, trustedInstallerPid);

                    // No KILL_ON_JOB_CLOSE: normal completion leaves intentionally detached
                    // grandchildren alive, while timeout tears down the full tree via TerminateJobObject.
                    job = CreateJobObjectW(IntPtr.Zero, null);
                    if (job == IntPtr.Zero)
                        throw new Win32Exception(Marshal.GetLastWin32Error(), "CreateJobObjectW failed");

                    IntPtr size = IntPtr.Zero;
                    InitializeProcThreadAttributeList(IntPtr.Zero, 1, 0, ref size);
                    if (size == IntPtr.Zero)
                        throw new Win32Exception(Marshal.GetLastWin32Error(), "Attribute-list size query failed");
                    list = Marshal.AllocHGlobal(size);
                    if (!InitializeProcThreadAttributeList(list, 1, 0, ref size))
                        throw new Win32Exception(Marshal.GetLastWin32Error(), "Attribute-list initialization failed");
                    initialized = true;

                    // PROC_THREAD_ATTRIBUTE_PARENT_PROCESS
                    if (!UpdateProcThreadAttribute(list, 0, (IntPtr)0x00020000,
                            ref parent, (IntPtr)IntPtr.Size, IntPtr.Zero, IntPtr.Zero))
                        throw new Win32Exception(Marshal.GetLastWin32Error(), "Setting TrustedInstaller parent failed");

                    STARTUPINFOEX startup = new STARTUPINFOEX();
                    startup.StartupInfo.cb = Marshal.SizeOf(typeof(STARTUPINFOEX));
                    startup.lpAttributeList = list;

                    StringBuilder text = new StringBuilder();
                    text.Append(QuoteArgument(powershellPath));
                    text.Append(" -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File ");
                    text.Append(QuoteArgument(scriptPath));
                    if (arguments != null)
                    {
                        foreach (string argument in arguments)
                        {
                            text.Append(' ').Append(QuoteArgument(argument));
                        }
                    }
                    if (!String.IsNullOrWhiteSpace(rawArgumentList))
                        text.Append(' ').Append(rawArgumentList);
                    if (text.Length > 32000)
                        throw new ArgumentException("The resulting command line is too long.");

                    // Writable buffer: CreateProcessW can modify its command-line argument.
                    StringBuilder commandLine = new StringBuilder(text.ToString(), text.Length + 16);
                    uint flags = EXTENDED_STARTUPINFO_PRESENT | CREATE_SUSPENDED |
                        (noWindow ? CREATE_NO_WINDOW : CREATE_NEW_CONSOLE);

                    if (!CreateProcessW(powershellPath, commandLine, IntPtr.Zero, IntPtr.Zero,
                            false, flags, IntPtr.Zero, workingDirectory, ref startup, out child))
                        throw new LaunchStageException(LaunchStage.CreateChild, Marshal.GetLastWin32Error(),
                            "CreateProcessW failed");

                    if (!AssignProcessToJobObject(job, child.hProcess))
                    {
                        int err = Marshal.GetLastWin32Error();
                        TerminateProcess(child.hProcess, 1);
                        throw new Win32Exception(err, "AssignProcessToJobObject failed");
                    }

                    if (ResumeThread(child.hThread) == unchecked((uint)-1))
                    {
                        int err = Marshal.GetLastWin32Error();
                        TerminateJobObject(job, 1);
                        throw new Win32Exception(err, "ResumeThread failed");
                    }

                    uint wait = WaitForSingleObject(child.hProcess, timeoutMs);
                    if (wait == WAIT_TIMEOUT)
                    {
                        // Terminate the entire TrustedInstaller process tree in the job.
                        if (!TerminateJobObject(job, WAIT_TIMEOUT))
                        {
                            int termErr = Marshal.GetLastWin32Error();
                            if (WaitForSingleObject(child.hProcess, 0) != WAIT_OBJECT_0 || GetActiveJobProcesses(job) > 0)
                                throw new Win32Exception(termErr, "Timed-out job could not be terminated");
                        }

                        Stopwatch sw = Stopwatch.StartNew();
                        uint terminated = WaitForSingleObject(child.hProcess, 5000);
                        if (terminated != WAIT_OBJECT_0)
                            throw new InvalidOperationException("The timed-out child did not terminate within 5 seconds.");

                        while (GetActiveJobProcesses(job) > 0)
                        {
                            if (sw.ElapsedMilliseconds >= 5000)
                                throw new InvalidOperationException("Timed-out processes in the job did not terminate within 5 seconds.");
                            Thread.Sleep(25);
                        }

                        throw new TimeoutException("TrustedInstaller child exceeded the timeout and was terminated.");
                    }
                    if (wait == WAIT_FAILED)
                        throw new Win32Exception(Marshal.GetLastWin32Error(), "WaitForSingleObject failed");
                    if (wait != WAIT_OBJECT_0)
                        throw new InvalidOperationException("Unexpected process wait result: " + wait);

                    uint exitCode;
                    if (!GetExitCodeProcess(child.hProcess, out exitCode))
                        throw new Win32Exception(Marshal.GetLastWin32Error(), "GetExitCodeProcess failed");
                    return unchecked((int)exitCode);
                }
                finally
                {
                    if (child.hThread != IntPtr.Zero) CloseHandle(child.hThread);
                    if (child.hProcess != IntPtr.Zero) CloseHandle(child.hProcess);
                    if (job != IntPtr.Zero) CloseHandle(job);
                    if (initialized) DeleteProcThreadAttributeList(list);
                    if (list != IntPtr.Zero) Marshal.FreeHGlobal(list);
                    CloseHandle(parent);
                }
            }
        }
    }
'@
            Add-Type -TypeDefinition $source -Language CSharp -ErrorAction Stop
        }

        [uint32]$timeoutMilliseconds = [uint32]::MaxValue
        if ($effectiveTimeout -gt 0) {
            $timeoutMilliseconds = [uint32]($effectiveTimeout * 1000)
        }

        # Temporarily enable the service if the build left it Disabled; restored in finally.
        try {
            if ((Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services\TrustedInstaller' -Name Start -ErrorAction Stop).Start -eq 4) {
                Set-Service -Name 'TrustedInstaller' -StartupType Manual -ErrorAction Stop
                $restoreTIDisabled = $true
            }
        } catch { }

        $exitCode = $null
        for ($launchAttempt = 0; $launchAttempt -lt 2; $launchAttempt++) {
            if ($service) { $service.Dispose(); $service = $null }

            $service = Get-Service -Name 'TrustedInstaller' -ErrorAction Stop
            if ($service.Status -eq [System.ServiceProcess.ServiceControllerStatus]::StopPending) {
                $service.WaitForStatus([System.ServiceProcess.ServiceControllerStatus]::Stopped, [TimeSpan]::FromSeconds(20))
                $service.Refresh()
            }
            if ($service.Status -ne [System.ServiceProcess.ServiceControllerStatus]::Running) {
                if ($service.Status -ne [System.ServiceProcess.ServiceControllerStatus]::StartPending) {
                    Write-Verbose 'Starting TrustedInstaller service...'
                    Start-Service -Name 'TrustedInstaller' -ErrorAction Stop
                }
                $service.WaitForStatus([System.ServiceProcess.ServiceControllerStatus]::Running, [TimeSpan]::FromSeconds(20))
            }

            $tiPid = [TrustedInstallerInterop.LauncherV4]::GetServiceProcessId('TrustedInstaller')
            if ($tiPid -le 0) {
                if ($launchAttempt -eq 0) {
                    Write-Verbose 'TrustedInstaller stopped before launch; retrying once...'
                    continue
                }
                throw 'TrustedInstaller service is running but SCM did not report an active process ID.'
            }

            Write-Verbose ("TrustedInstaller PID: {0}; target: {1}" -f $tiPid, $scriptFile)
            try {
                $exitCode = [TrustedInstallerInterop.LauncherV4]::Run(
                    $tiPid,
                    $powershellExe,
                    $scriptFile,
                    $Arguments,
                    $ArgumentList,
                    [bool]$effectiveNoWindow,
                    $timeoutMilliseconds,
                    $resolvedWorkingDirectory
                )
                break
            }
            catch {
                $stageEx = if ($_.Exception -is [TrustedInstallerInterop.LauncherV4+LaunchStageException]) {
                    $_.Exception
                }
                elseif ($_.Exception.InnerException -is [TrustedInstallerInterop.LauncherV4+LaunchStageException]) {
                    $_.Exception.InnerException
                }
                else { $null }

                if ($launchAttempt -eq 0 -and $stageEx) {
                    $currentTiPid = [TrustedInstallerInterop.LauncherV4]::GetServiceProcessId('TrustedInstaller')
                    if ($currentTiPid -ne $tiPid -or
                            ($stageEx.Stage -eq [TrustedInstallerInterop.LauncherV4+LaunchStage]::OpenParent -and
                             $stageEx.NativeErrorCode -eq 87)) {
                        Write-Verbose 'TrustedInstaller exited or restarted during launch; retrying once...'
                        continue
                    }
                }
                throw
            }
        }
        Write-Verbose ("TrustedInstaller child exit code: {0}" -f $exitCode)

        if ($commandMode) {
            # The worker normalizes an accepted result to exit 0 and writes Error.txt
            # on any failure (non-accepted native code, identity check, or terminating
            # error), so Error.txt presence is the authoritative failure signal.
            $errorFileExists = Test-Path -LiteralPath $errorFile -PathType Leaf
            $detail = ''
            if ($errorFileExists) {
                $rawDetail = Get-Content -LiteralPath $errorFile -Raw -ErrorAction SilentlyContinue
                if ($null -ne $rawDetail) { $detail = $rawDetail.Trim() }
            }
            if ($errorFileExists -or $exitCode -ne 0) {
                if (-not $detail) { $detail = 'No error details were returned by the child.' }
                throw "TrustedInstaller command failed (exit code $exitCode): $detail"
            }
            # Existing -Command calls have no output when successful.
        }
        else {
            if ($ThrowOnNonZeroExit -and ($SuccessExitCodes -notcontains $exitCode)) {
                throw "TrustedInstaller child script failed with exit code $exitCode`: $scriptFile"
            }
            return [int]$exitCode
        }
    }
    finally {
        if ($targetReadLock) {
            $targetReadLock.Dispose()
        }
        if ($service) {
            $service.Dispose()
        }
        if ($restoreTIDisabled) {
            try { Set-Service -Name 'TrustedInstaller' -StartupType Disabled -ErrorAction Stop } catch { }
        }
        if ($workerDir -and (Test-Path -LiteralPath $workerDir -PathType Container)) {
            try {
                Remove-Item -LiteralPath $workerDir -Recurse -Force -ErrorAction Stop
            }
            catch {
                Write-Warning "Could not remove temporary TrustedInstaller worker directory '$workerDir': $($_.Exception.Message)"
            }
        }
    }
}


# Invoke-Trusted is the exported function (approved verb, so Import-Module raises no
# "unapproved verbs" warning). Run-Trusted is a first-class alias and is called exactly
# the same way - existing Run-Trusted calls keep working unchanged.
Set-Alias -Name Run-Trusted -Value Invoke-Trusted
Export-ModuleMember -Function Invoke-Trusted -Alias Run-Trusted
