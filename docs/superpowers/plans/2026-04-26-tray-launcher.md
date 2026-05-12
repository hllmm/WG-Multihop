# Tray Launcher Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Start Multihop without a persistent command window, keep it running in the tray after X, and stop tunnels before tray exit.

**Architecture:** Add a VBS launcher that starts the existing PowerShell WinForms script hidden and elevated. Add a WinForms `NotifyIcon`, intercept user close events to hide the form, and parameterize the stop function so tray exit can skip confirmation.

**Tech Stack:** Windows PowerShell 5.1, Windows Forms, VBScript launcher, existing PowerShell test harness.

---

### Task 1: Lock Launcher And Tray Requirements In Tests

**Files:**
- Modify: `tests/Multihop.Core.Tests.ps1`

- [ ] **Step 1: Write the failing tests**

Add assertions that `Multihop-UI.vbs` exists, launches `Start-Multihop-UI.ps1` with `-WindowStyle Hidden` and `-STA`, uses `runas`, and that `Multihop-UI.cmd` delegates to the VBS launcher. Add assertions that `Start-Multihop-UI.ps1` creates a `NotifyIcon`, intercepts form closing, hides the form, and calls `Stop-MultihopFromUi -RequireConfirmation:$false` from the tray exit path.

- [ ] **Step 2: Run tests to verify failure**

Run: `powershell.exe -NoProfile -ExecutionPolicy Bypass -File tests\Multihop.Core.Tests.ps1`

Expected: FAIL entries for missing VBS launcher and missing tray UI behavior.

### Task 2: Add No-Console Launcher

**Files:**
- Create: `Multihop-UI.vbs`
- Modify: `Multihop-UI.cmd`

- [ ] **Step 1: Implement launcher**

Create `Multihop-UI.vbs` with `Shell.Application.ShellExecute` to run `powershell.exe` using:

```text
-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -STA -File "Start-Multihop-UI.ps1"
```

Use the `runas` verb so the UI runs as administrator.

- [ ] **Step 2: Update compatibility wrapper**

Change `Multihop-UI.cmd` to delegate to `wscript.exe "%SCRIPT_DIR%Multihop-UI.vbs"` and exit without waiting for the UI process.

- [ ] **Step 3: Run tests**

Run: `powershell.exe -NoProfile -ExecutionPolicy Bypass -File tests\Multihop.Core.Tests.ps1`

Expected: launcher assertions pass; tray assertions still fail until Task 3.

### Task 3: Add Tray Lifecycle Behavior

**Files:**
- Modify: `Start-Multihop-UI.ps1`

- [ ] **Step 1: Parameterize stop confirmation**

Change `Stop-MultihopFromUi` to accept `[bool]$RequireConfirmation = $true`. Keep the existing confirmation dialog only when `RequireConfirmation` is true. Return `$true` after a complete stop sequence, `$false` after user cancellation or an error.

- [ ] **Step 2: Add tray icon and menu**

Create `NotifyIcon`, `ContextMenuStrip`, `Goster`, and `Kapat` menu items. `Goster` restores and activates the form. `Kapat` calls `Stop-MultihopFromUi -RequireConfirmation:$false`, sets an exit flag, hides/disposes the tray icon, and calls `Application.Exit()` only when stop returns true.

- [ ] **Step 3: Intercept user close**

Add `FormClosing` handler. When close reason is `UserClosing` and the exit flag is false, cancel closing and hide the form.

- [ ] **Step 4: Run tests**

Run: `powershell.exe -NoProfile -ExecutionPolicy Bypass -File tests\Multihop.Core.Tests.ps1`

Expected: all Multihop core/source tests pass.

### Task 4: Syntax Verification

**Files:**
- Verify: `Start-Multihop-UI.ps1`
- Verify: `Multihop.Core.ps1`
- Verify: `Start-Multihop.ps1`

- [ ] **Step 1: Run syntax check**

Run: `powershell.exe -NoProfile -ExecutionPolicy Bypass -File tests\check-syntax.ps1`

Expected: exit code 0.

- [ ] **Step 2: Inspect changed files**

Run: `git diff -- Multihop-UI.cmd Multihop-UI.vbs Start-Multihop-UI.ps1 tests/Multihop.Core.Tests.ps1`

Expected: only launcher, tray behavior, tests, and planned docs changed.
