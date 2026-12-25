# TrustedInstaller Tools

Run programs, consoles, scripts, and registry files as **`NT SERVICE\TrustedInstaller`** — the most privileged user-mode identity on Windows — in **pure PowerShell**. No compiled EXE, no shipped DLL; the native interop is inline C# compiled on first use via `Add-Type`.

It's my take on a modern, pure-PowerShell answer to utilities like **NSudo** and **PowerRun**: where those ship as compiled binaries you simply have to trust, everything here lives in the script — readable and auditable before you ever run it.

![TrustedInstaller Launcher GUI](assets/gui.png)

Under the hood it doesn't cut the corners most scripts in this space do:

- **Fail-closed and `binPath`-safe.** Impersonation reverts fail-closed — if `RevertToSelf` ever fails, the process `FailFast`s instead of continuing on a leftover elevated token — and it never rewrites the TrustedInstaller service's `binPath` (the fragile hijack that can brick the service).
- **Serious error handling.** Failures are stage-aware and carry the real Win32 error code, a Job Object tears down the entire child process tree on timeout, and a launch retries automatically if the TrustedInstaller service cycles out from under it mid-launch.
- **Interconnect.** The helper marshals commands across the invisible Session-0 boundary over a named, per-call file bridge: ACL-locked to SYSTEM + Administrators *before* anything is written, the command passed **as data** (no command-line injection), the TrustedInstaller identity asserted before it runs, and any failure re-thrown back in your own session instead of vanishing.
- **Real windows, not Session 0.** Token duplication plus a session retarget puts TrustedInstaller consoles and apps on your actual desktop rather than stranding them in the invisible service session.

This repo contains three independent pieces:

| File | What it is |
| --- | --- |
| **`TrustedInstaller-Launcher.ps1`** | **GUI.** A graphical launcher — run any program, script, or `.reg` file as **Administrator, SYSTEM, or TrustedInstaller**, with privilege and hidden/visible options, one-click quick-launch buttons, and the right-click menu toggle. |
| **`TrustedInstaller-CLI.ps1`** | **Console.** An interactive menu launcher — TrustedInstaller consoles and windows, run scripts/programs, import `.reg` files, and add the right-click context-menu entries. |
| **`TrustedInstaller.psm1`** | **Module.** Exposes **`Run-Trusted`** (alias of `Invoke-Trusted`), a helper for running a command or file as TrustedInstaller from inside your own scripts. |

Use the GUI or the console launcher interactively, or drop the module into a script.

---

## Why I built this

I kept wanting TrustedInstaller-level access inside my own PowerShell tools, but the usual options meant shipping or trusting a separate binary — and I hadn't seen anyone pull the whole thing off in pure PowerShell at this level. So I built it. The result is something I can read top to bottom, drop into a script, and actually understand before it runs with that much power.

---

## ⚠️ Security warning

TrustedInstaller is **higher than Administrator** and can modify protected system files, services, and registry keys that even admins cannot touch. Anything launched this way runs with that power.

- **Only run commands, scripts, programs, and `.reg` files you fully trust.**
- A mistake here can damage your Windows installation. There is no "undo."
- This is a tool for advanced users, tinkerers, and developers who understand the risk.

Use at your own risk.

---

## Requirements

- Windows 10 / 11
- **Windows PowerShell 5.1 (64-bit)** or **PowerShell 7+**
- An **elevated (Administrator)** session — both tools self-elevate / require elevation
- Administrator rights on the machine (UAC prompt will appear)

---

## Getting started

1. Download `TrustedInstaller-Launcher.ps1` (the GUI). The console `TrustedInstaller-CLI.ps1` and the `TrustedInstaller.psm1` module are optional.
2. **Unblock the files.** Files downloaded from the internet carry a "Mark of the Web" and PowerShell may refuse to run them, or Windows may show a "publisher could not be verified" prompt. Clear it with:
   ```powershell
   Get-ChildItem *.ps1,*.psm1 | Unblock-File
   ```
   (or right-click each file → **Properties** → check **Unblock** → OK).
3. Run it:
   ```powershell
   powershell -ExecutionPolicy Bypass -File .\TrustedInstaller-Launcher.ps1
   ```
   It prompts for elevation (UAC) and opens the window. Prefer a text menu? Run `TrustedInstaller-CLI.ps1` the same way.

---

## Screenshots

**The CLI menu** (`TrustedInstaller-CLI.ps1`)

![CLI menu](assets/launcher-menu.png)

**A TrustedInstaller PowerShell console** — `whoami /groups` showing `NT SERVICE\TrustedInstaller` enabled:

![TrustedInstaller console](assets/ti-console.png)

**Registry Editor running as TrustedInstaller**, opened on `HKLM\SECURITY` — a key even Administrators can't normally access:

![Regedit on HKLM\SECURITY](assets/regedit-security.png)

**The right-click menu** — "Run as TrustedInstaller" and "Import as TrustedInstaller":

![Right-click menu](assets/context-menu.png)

---

## Antivirus & SmartScreen

Because these tools legitimately manipulate the TrustedInstaller token — the highest-privilege context in Windows — security software may flag that *capability* as "riskware," "HackTool," or "potentially unwanted." That's expected for anything in this category (NSudo, PowerRun, PsExec and similar all trip the same heuristics): it's a reaction to **what the tool can do**, not evidence that it's malicious.

What should actually reassure you: **there are no binaries here.** It's all plain PowerShell with inline C# — you can read exactly what runs before you run it, and verify it yourself. Don't take my word for it; read the source.

Windows SmartScreen or a "publisher could not be verified" prompt can also appear on downloaded scripts because of the Mark of the Web — see [Getting started](#getting-started) for the one-line `Unblock-File` fix.

---

## The GUI (`TrustedInstaller-Launcher.ps1`)

A graphical front-end built on the same core. Pick an identity at the top — **Administrator, SYSTEM, or TrustedInstaller** — then:

- **Program / Arguments / Working dir** with Browse — runs any `.exe`, auto-wraps `.ps1` / `.bat` / `.cmd`, and imports a `.reg` file when you point it at one.
- **All privileges** — enable every privilege the token holds before launching.
- **Hidden (wait for exit code)** — run hidden and get the exit code back; otherwise the program opens in a visible window. Hidden launches run on a background thread, so a long-running or input-waiting process never freezes the window.
- **Quick launch** — one click for Command Prompt, PowerShell, Registry Editor, or File Explorer as the selected identity.
- **Right-click menu toggle** — the same "Run as TrustedInstaller" / "Import as TrustedInstaller" entries as the CLI, and it reflects whether they're already registered when it opens.

Just run it (it self-elevates):
```powershell
powershell -ExecutionPolicy Bypass -File .\TrustedInstaller-Launcher.ps1
```

---

## The CLI (`TrustedInstaller-CLI.ps1`)

`TrustedInstaller-CLI.ps1` presents a menu:

| Option | Action |
| --- | --- |
| **1** | Open a TrustedInstaller **PowerShell** console (a real, visible window) |
| **2** | Open a TrustedInstaller **Command Prompt** (`cmd`) |
| **3** | Run a **script** as TI (`.ps1` / `.bat` / `.cmd`) |
| **4** | Launch a **program** as TI (regedit, Explorer, Task Manager, or browse for any `.exe`) |
| **5** | **Import a `.reg`** file as TI |
| **6** | Show the current TrustedInstaller **token / identity** info |
| **7** | **Toggle** the right-click context-menu entries |
| **8** | Exit |

Verify any launched TI process with:
```powershell
whoami /groups | findstr /i TrustedInstaller
```
You should see `NT SERVICE\TrustedInstaller` listed as **Enabled**.

### Right-click context menu (option 7)

Toggling the context menu on adds two per-user (HKCU — **no elevation needed to register**) entries:

- **Run as TrustedInstaller** — on `.exe`, `.ps1`, `.bat`, and `.cmd` files
- **Import as TrustedInstaller** — on `.reg` files

Both are placed at the **bottom** of the menu (their own group, near *Properties*) so a high-privilege action is hard to click by accident. On Windows 11 they appear under **Show more options**. Launching from the menu triggers a UAC prompt, then runs the item as TI.

### Command-line / automation switches

The launcher also works headlessly (these power the context-menu entries, but you can call them directly):

| Switch | Effect |
| --- | --- |
| `-RunTI "<path>"` | Launch one file as TI (visible), then exit |
| `-ImportTI "<path>"` | Import one `.reg` file as TI (hidden, waits), then exit |
| `-RegisterContextMenu` | Add the right-click entries |
| `-UnregisterContextMenu` | Remove the right-click entries |

---

## The helper module (`Run-Trusted`)

For running things as TrustedInstaller from **inside your own scripts**, import the module and call `Run-Trusted` (or its approved-verb name `Invoke-Trusted` — they're identical):

```powershell
Import-Module .\TrustedInstaller.psm1

# Command mode — run a command string as TI (hidden child)
Run-Trusted "reg delete 'HKLM\SOFTWARE\SomeLockedKey' /f"

# File mode — run a script/exe as TI
$exitCode = Run-Trusted -FilePath 'C:\tools\worker.ps1' -NoWindow -TimeoutSeconds 300

# Treat extra exit codes as success (e.g. DISM 3010 = reboot required)
Run-Trusted "dism /online /cleanup-image /restorehealth" -SuccessExitCodes 0,3010
```

The module's self-test exercising `Run-Trusted` end to end — Command mode, File mode, exit-code handling, the timeout teardown, and the alias:

![Run-Trusted test harness](assets/test-harness.png)

Full help is built in:
```powershell
Get-Help Run-Trusted -Full
Get-Help Run-Trusted -Examples
```

Key parameters: `-Command` / `-FilePath`, `-Arguments` / `-ArgumentList`, `-WorkingDirectory`, `-NoWindow`, `-SuccessExitCodes`, `-TimeoutSeconds`, `-ThrowOnNonZeroExit`.

> **Note:** the function is exported as `Invoke-Trusted` (an approved PowerShell verb, so `Import-Module` raises no "unapproved verbs" warning); `Run-Trusted` is a first-class alias and is called exactly the same way.

### Use it without the module (copy-paste)

You don't have to import the module — the helper is self-contained, so you can embed it straight into your own script. Copy the entire **`Invoke-Trusted` function** from `TrustedInstaller.psm1` (the `<# ... #>` help block through the function's closing `}`) and paste it into your script; then call `Invoke-Trusted ...` as usual.

If you also want the `Run-Trusted` name, copy the alias line too:

```powershell
Set-Alias -Name Run-Trusted -Value Invoke-Trusted
```

Do **not** copy the `Export-ModuleMember` line — that only works inside a module and will error in a plain script.

---

## How it works

The tools share the same starting point: they make sure the **`TrustedInstaller` service is running** (it stops itself a few seconds after going idle, so it's started on demand and waited for), then find its **process ID** via the Service Control Manager. From there they diverge — the two launchers *duplicate* TrustedInstaller's token, while the helper makes the kernel *inherit* it. Each method fits what that tool needs to do.

### Launcher core — token duplication + session redirect

Both the **GUI** and the **CLI** share this core. Its goal is a **real, visible** TrustedInstaller window on your interactive desktop. A service like TrustedInstaller runs in **Session 0**, which is isolated and has no visible desktop, so simply spawning a child there would be invisible. The launcher works around that by duplicating the token and moving it into your session:

1. **Become SYSTEM first.** Enable `SeDebugPrivilege`, open a SYSTEM process (`winlogon.exe`), duplicate its token, and impersonate it. This step exists because the **TrustedInstaller process token's security descriptor grants access to SYSTEM, not to Administrators** — so even an elevated admin with `SeDebugPrivilege` can open the TI *process* but gets `ERROR_ACCESS_DENIED (5)` on `OpenProcessToken`. You have to *be* SYSTEM to open that token.
2. **Duplicate the TrustedInstaller token.** Now running as SYSTEM, open the TrustedInstaller process, `OpenProcessToken`, and `DuplicateTokenEx` it into a new **primary token** suitable for process creation.
3. **Retarget the session.** Read the active console session with `WTSGetActiveConsoleSessionId` and stamp it onto the duplicated token with `SetTokenInformation(TokenSessionId)` (requires `SeTcbPrivilege`). This is the key move: it relocates the token from Session 0 into your interactive session. It's required **even for hidden launches** — the startup info points `lpDesktop` at the interactive `winsta0\default`, and a Session-0 token can't access that desktop, which otherwise fails `CreateProcessAsUser` with access-denied.
4. **Create the process.** `CreateProcessAsUser` with the retargeted primary token, using `CREATE_NEW_CONSOLE` for a visible window or `CREATE_NO_WINDOW` for a hidden one. The impersonation is then reverted **fail-closed**: if `RevertToSelf` ever fails, the process calls `FailFast` and dies rather than keep running on an elevated token.

Privileges enabled along the way: `SeDebugPrivilege` (open the process/token), `SeImpersonatePrivilege` (impersonate SYSTEM), `SeAssignPrimaryTokenPrivilege` + `SeIncreaseQuotaPrivilege` (required by `CreateProcessAsUser`), and `SeTcbPrivilege` (the session retarget).

For **waited** launches (e.g. `.reg` import), the child is created suspended and assigned to a **Job Object**, so a timeout can call `TerminateJobObject` and take down the **entire child process tree**, not just the top process; the real exit code is read back with `GetExitCodeProcess`. **Fire-and-forget** launches just return the new PID. If the service happens to cycle between the PID lookup and opening it, the launch **retries once** with a fresh PID.

The **GUI** reuses this exact core for TrustedInstaller and extends it two ways: **SYSTEM** (it duplicates the SYSTEM token it already borrowed in step 1 into a primary token, instead of opening the TI token) and **Administrator** (launched directly, since the GUI is already elevated). An optional *all privileges* step enables every privilege the chosen token holds before the process is created.

### Helper — parent-process token inheritance

`Run-Trusted` has a different job: run a command or script as TrustedInstaller from **inside another script**, where the output is captured rather than shown in a window. For that it uses **parent-process inheritance** instead of token duplication.

It opens the TrustedInstaller process (with `SeDebugPrivilege`) for `PROCESS_CREATE_PROCESS` access and sets it as the new process's parent via the `PROC_THREAD_ATTRIBUTE_PARENT_PROCESS` startup attribute. The kernel then creates the child **as a child of TrustedInstaller**, and it **inherits TrustedInstaller's token automatically** — no token is ever opened, duplicated, or impersonated. Notably, this **does not touch the service's `binPath`** (a common but fragile and dangerous technique that can brick the service).

Because the child inherits from a Session-0 parent, it also lands in **Session 0** — invisible by design, which is exactly right for a helper that runs hidden. But that isolation is also the catch: the parent-process trick gets a TrustedInstaller process *started*, but it gives you **no live channel to it**. The child is a separate, hidden process in another session — you can't hand it a PowerShell script block, and you can't read its output in-process. So Command mode marshals everything across the boundary with a small file bridge called **Interconnect**.

For each call, `Run-Trusted` stands up an Interconnect channel: a **per-call temp folder** under `ProgramData` whose files pass data in and out:

- **In →** your command is written verbatim to `Command.txt`, and the accepted exit codes to `SuccessExitCodes.txt`. A generic worker script (`Invoke-Worker.ps1`) is what actually runs as TrustedInstaller; it **reads your command as *data* and executes it** (`[scriptblock]::Create` on the file's text). The command is never interpolated into a command line, which sidesteps all the quoting and injection pitfalls of building one.
- **Out ←** the worker normalizes an accepted result to exit 0 and, on *any* failure (a terminating error **or** a disallowed native exit code), writes the details to `Error.txt`. After the child exits, your admin-side `Run-Trusted` call treats **the presence of `Error.txt`** (or a non-zero exit) as the authoritative failure signal, reads it, and **re-throws the failure in your own session** — so a problem deep inside the hidden TI process surfaces as a normal PowerShell error to your script instead of vanishing.

Interconnect is why the helper works at all across the Session-0 boundary, and it's built to be safe:

- The temp folder is **ACL-locked to SYSTEM + Administrators only** *before* `Command.txt` is written, so a non-admin can't race in and swap out what TrustedInstaller is about to execute.
- The worker **asserts the TrustedInstaller identity is actually present and enabled in its token before executing anything** — if the inheritance silently failed, it aborts rather than run your payload as the wrong identity.
- The child tree is torn down on timeout via a Job Object, and the launch retries once on a mid-launch service cycle.

(File mode is simpler — it launches a `.ps1`/`.exe` directly and reads the exit code back, so it doesn't need Interconnect.)

### How they differ

| | **Launcher** (`CreateProcessAsUser`) | **Helper** (`Run-Trusted`) |
| --- | --- | --- |
| Token acquisition | Duplicates TrustedInstaller's token | Inherits it via the parent-process attribute |
| Needs a SYSTEM intermediary? | **Yes** — must be SYSTEM to open the TI token | **No** — never opens the token; the kernel handles inheritance |
| Session | Retargeted into your **interactive** session | Inherits the parent's **Session 0** |
| Visibility | **Real, visible** console/window on your desktop | **Hidden**; output captured to files |
| Privileges used | SeDebug, SeImpersonate, SeAssignPrimaryToken, SeIncreaseQuota, SeTcb | SeDebug only |
| Best for | Interactive consoles, programs, GUIs as TI | Running commands/scripts as TI from within a script |

In short: the launcher does more work (SYSTEM impersonation + session surgery) precisely because it needs a **visible** window in your session; the helper can stay simpler because it only needs to run something **hidden** and read the result.

---

## Notes for contributors

- The native interop is **inline C#** compiled by `Add-Type`. It's compiled **once per PowerShell session** and cached (guarded by a type check), so **if you edit the C#, start a fresh PowerShell process** to recompile — re-running in the same session reuses the cached type.
- Some environments run `Add-Type` with **warnings-as-errors**. The source includes `#pragma warning disable 0649/0169` for the P/Invoke struct fields, and avoids unused locals (which would trip `CS0219`). Keep new C# clean of those warnings.

---

## License

[MIT](LICENSE) © Hzyden

---

## Disclaimer

This software is provided "as is", without warranty of any kind. Running code as TrustedInstaller can irreversibly modify or damage your operating system. You are solely responsible for what you run with it.
