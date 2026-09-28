# Multihop Single-File Tray UI Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Consolidate the multihop project into a single `Multihop.ps1` file with tray-only UI and DPAPI-encrypted config storage.

**Architecture:** Single PowerShell script containing core VPN functions, DPAPI encryption helpers, and Windows Forms tray UI. Self-elevating, STA-mode auto-relaunch. Configs encrypted at rest in `imported/`, decrypted to `runtime/` only during connection.

**Tech Stack:** PowerShell 5.1, Windows Forms, DPAPI (`System.Security.Cryptography.ProtectedData`), WireGuard for Windows

---

### Task 1: Create DPAPI Encryption Functions

**Files:**
- Modify: `Multihop.ps1` (will create from scratch)
- Test: `tests/Multihop.Tests.ps1`

- [ ] **Step 1: Write failing test for DPAPI roundtrip**

```powershell
# In tests/Multihop.Tests.ps1
$testConfig = Join-Path $tempRoot "test.conf"
$testContent = "[Interface]`r`nPrivateKey = test123`r`n"
Set-Content -LiteralPath $testConfig -Value $testContent -Encoding ASCII -NoNewline

$encryptedPath = Protect-MultihopConfig -SourcePath $testConfig -DestinationPath $testConfig
Assert-Equal -Actual (Test-Path -LiteralPath "$testConfig.encrypted" -PathType Leaf) -Expected $true -Message "Protect-MultihopConfig creates .encrypted file"
Assert-Equal -Actual (Test-Path -LiteralPath $testConfig -PathType Leaf) -Expected $false -Message "Protect-MultihopConfig deletes source plain file"

$decryptedPath = Join-Path $tempRoot "decrypted.conf"
Unprotect-MultihopConfig -EncryptedPath "$testConfig.encrypted" -DestinationPath $decryptedPath
Assert-Equal -Actual (Get-Content -LiteralPath $decryptedPath -Raw) -Expected $testContent -Message "Unprotect-MultihopConfig restores original content"
```

- [ ] **Step 2: Run test to verify it fails**

Run: `powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tests\Multihop.Tests.ps1`
Expected: FAIL with "Protect-MultihopConfig is not recognized"

- [ ] **Step 3: Implement DPAPI functions in Multihop.ps1**

```powershell
# Add to Multihop.ps1 after core functions

function Protect-MultihopConfig {
    param(
        [Parameter(Mandatory = $true)]
        [string]$SourcePath,
        
        [Parameter(Mandatory = $true)]
        [string]$DestinationPath
    )
    
    if (-not (Test-Path -LiteralPath $SourcePath -PathType Leaf)) {
        throw "Source config not found: $SourcePath"
    }
    
    $content = [System.IO.File]::ReadAllBytes($SourcePath)
    $encrypted = [System.Security.Cryptography.ProtectedData]::Protect(
        $content,
        $null,
        [System.Security.Cryptography.DataProtectionScope]::CurrentUser
    )
    
    $encryptedPath = "$DestinationPath.encrypted"
    [System.IO.File]::WriteAllBytes($encryptedPath, $encrypted)
    
    # Delete source plain file
    Remove-Item -LiteralPath $SourcePath -Force
    
    return $encryptedPath
}

function Unprotect-MultihopConfig {
    param(
        [Parameter(Mandatory = $true)]
        [string]$EncryptedPath,
        
        [Parameter(Mandatory = $true)]
        [string]$DestinationPath
    )
    
    if (-not (Test-Path -LiteralPath $EncryptedPath -PathType Leaf)) {
        throw "Encrypted config not found: $EncryptedPath"
    }
    
    $encrypted = [System.IO.File]::ReadAllBytes($EncryptedPath)
    
    try {
        $decrypted = [System.Security.Cryptography.ProtectedData]::Unprotect(
            $encrypted,
            $null,
            [System.Security.Cryptography.DataProtectionScope]::CurrentUser
        )
    }
    catch {
        throw "Failed to decrypt config. It may be corrupted or encrypted by a different user."
    }
    
    $destinationDir = Split-Path -Parent $DestinationPath
    if (-not [string]::IsNullOrWhiteSpace($destinationDir) -and -not (Test-Path -LiteralPath $destinationDir -PathType Container)) {
        New-Item -ItemType Directory -Path $destinationDir -Force | Out-Null
    }
    
    [System.IO.File]::WriteAllBytes($DestinationPath, $decrypted)
    return $true
}

function Test-MultihopConfigEncrypted {
    param([string]$Path)
    return $Path -match '\.encrypted$' -and (Test-Path -LiteralPath $Path -PathType Leaf)
}
```

- [ ] **Step 4: Run test to verify it passes**

Run: `powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tests\Multihop.Tests.ps1`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add Multihop.ps1 tests/Multihop.Tests.ps1
git commit -m "feat: add DPAPI encryption functions for config security"
```

---

### Task 2: Create Secure Import/Runtime Config Functions

**Files:**
- Modify: `Multihop.ps1`
- Test: `tests/Multihop.Tests.ps1`

- [ ] **Step 1: Write failing test for secure import**

```powershell
# In tests/Multihop.Tests.ps1
$importSource = Join-Path $tempRoot "import-test.conf"
$importContent = "[Interface]`r`nPrivateKey = importtest`r`n"
Set-Content -LiteralPath $importSource -Value $importContent -Encoding ASCII -NoNewline

$importedEncrypted = Import-MultihopConfigSecure -Kind "Main" -SourcePath $importSource
Assert-Equal -Actual ($importedEncrypted -match '\.encrypted$') -Expected $true -Message "Import-MultihopConfigSecure returns encrypted path"
Assert-Equal -Actual (Test-Path -LiteralPath $importedEncrypted -PathType Leaf) -Expected $true -Message "Import-MultihopConfigSecure creates encrypted file in imported/"
Assert-Equal -Actual (Test-Path -LiteralPath $importSource -PathType Leaf) -Expected $false -Message "Import-MultihopConfigSecure deletes source plain file"

$runtimePath = Get-MultihopRuntimeConfig -Kind "Main"
Assert-Equal -Actual (Test-Path -LiteralPath $runtimePath -PathType Leaf) -Expected $true -Message "Get-MultihopRuntimeConfig creates plain runtime config"
Assert-Equal -Actual ((Get-Content -LiteralPath $runtimePath -Raw) -like "*PrivateKey = importtest*") -Expected $true -Message "Runtime config contains decrypted content"
```

- [ ] **Step 2: Run test to verify it fails**

Run: `powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tests\Multihop.Tests.ps1`
Expected: FAIL with "Import-MultihopConfigSecure is not recognized"

- [ ] **Step 3: Implement secure import/runtime functions**

```powershell
# Add to Multihop.ps1 after DPAPI functions

function Import-MultihopConfigSecure {
    param(
        [Parameter(Mandatory = $true)]
        [ValidateSet("Main", "Exit")]
        [string]$Kind,
        
        [Parameter(Mandatory = $true)]
        [string]$SourcePath
    )
    
    $importedDir = Join-Path $PSScriptRoot "imported"
    $destPath = Join-Path $importedDir "$Kind.conf"
    
    if (Test-MultihopConfigEncrypted -Path $SourcePath) {
        # Already encrypted, just copy
        $destEncrypted = "$destPath.encrypted"
        Copy-Item -LiteralPath $SourcePath -Destination $destEncrypted -Force
        return $destEncrypted
    }
    
    # Plain config - encrypt it
    $encryptedPath = Protect-MultihopConfig -SourcePath $SourcePath -DestinationPath $destPath
    return $encryptedPath
}

function Get-MultihopRuntimeConfig {
    param(
        [Parameter(Mandatory = $true)]
        [ValidateSet("Main", "Exit")]
        [string]$Kind
    )
    
    $importedDir = Join-Path $PSScriptRoot "imported"
    $runtimeDir = Join-Path $PSScriptRoot "runtime"
    $encryptedPath = Join-Path $importedDir "$Kind.conf.encrypted"
    $runtimePath = Join-Path $runtimeDir "$Kind.conf"
    
    if (-not (Test-Path -LiteralPath $encryptedPath -PathType Leaf)) {
        throw "$Kind config not imported. Please import config first."
    }
    
    Unprotect-MultihopConfig -EncryptedPath $encryptedPath -DestinationPath $runtimePath
    return $runtimePath
}

function Remove-MultihopRuntimeConfigs {
    $runtimeDir = Join-Path $PSScriptRoot "runtime"
    $runtimeMain = Join-Path $runtimeDir "Main.conf"
    $runtimeExit = Join-Path $runtimeDir "Exit.conf"
    
    if (Test-Path -LiteralPath $runtimeMain -PathType Leaf) {
        Remove-Item -LiteralPath $runtimeMain -Force
    }
    if (Test-Path -LiteralPath $runtimeExit -PathType Leaf) {
        Remove-Item -LiteralPath $runtimeExit -Force
    }
}
```

- [ ] **Step 4: Run test to verify it passes**

Run: `powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tests\Multihop.Tests.ps1`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add Multihop.ps1 tests/Multihop.Tests.ps1
git commit -m "feat: add secure config import and runtime decryption"
```

---

### Task 3: Merge Core Functions into Multihop.ps1

**Files:**
- Modify: `Multihop.ps1`
- Test: `tests/check-syntax.ps1`

- [ ] **Step 1: Copy all core functions from Multihop.Core.ps1**

Read `Multihop.Core.ps1` and copy all functions (lines 8-1457) into `Multihop.ps1` at the top, after `#requires -Version 5.1`.

- [ ] **Step 2: Update syntax check for single file**

```powershell
# tests/check-syntax.ps1
$repoRoot = Split-Path -Parent $PSScriptRoot

$tokens = $null; $errors = $null
$null = [System.Management.Automation.Language.Parser]::ParseFile(
    (Join-Path $repoRoot "Multihop.ps1"), [ref]$tokens, [ref]$errors)
if ($errors.Count -eq 0) { Write-Host "Multihop.ps1: OK" } 
else { $errors | ForEach-Object { Write-Host "Multihop.ps1 ERROR: $_" } }
```

- [ ] **Step 3: Run syntax check**

Run: `powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tests\check-syntax.ps1`
Expected: "Multihop.ps1: OK"

- [ ] **Step 4: Run existing tests**

Run: `powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tests\Multihop.Tests.ps1`
Expected: All tests pass (may need to update test references from Multihop.Core.ps1 to Multihop.ps1)

- [ ] **Step 5: Commit**

```bash
git add Multihop.ps1 tests/check-syntax.ps1 tests/Multihop.Tests.ps1
git commit -m "refactor: merge core functions into single Multihop.ps1"
```

---

### Task 4: Create Tray UI (Settings, Dialogs, Menu)

**Files:**
- Modify: `Multihop.ps1`

- [ ] **Step 1: Add settings management functions**

```powershell
# Add to Multihop.ps1 after core/DPAPI functions

$script:settingsPath = Join-Path $PSScriptRoot "multihop-settings.json"
$script:settings = @{
    WireGuardExe = "C:\Program Files\WireGuard\wireguard.exe"
    ExitHost = ""
    WaitSeconds = 4
    ExitMtu = 1280
    ImportedMainConfigPath = Join-Path $PSScriptRoot "imported\Main.conf.encrypted"
    ImportedExitConfigPath = Join-Path $PSScriptRoot "imported\Exit.conf.encrypted"
    RuntimeMainConfigPath = Join-Path $PSScriptRoot "runtime\Main.conf"
    RuntimeExitConfigPath = Join-Path $PSScriptRoot "runtime\Exit.conf"
}

function Load-MultihopSettings {
    if (-not (Test-Path -LiteralPath $script:settingsPath -PathType Leaf)) { return }
    try {
        $loaded = Get-Content -LiteralPath $script:settingsPath -Raw | ConvertFrom-Json
        foreach ($key in @("WireGuardExe", "ExitHost", "ImportedMainConfigPath", "ImportedExitConfigPath")) {
            if ($loaded.PSObject.Properties.Name -contains $key -and -not [string]::IsNullOrWhiteSpace($loaded.$key)) {
                $script:settings[$key] = [string]$loaded.$key
            }
        }
        if ($loaded.PSObject.Properties.Name -contains "WaitSeconds") { $script:settings["WaitSeconds"] = [int]$loaded.WaitSeconds }
        if ($loaded.PSObject.Properties.Name -contains "ExitMtu") { $script:settings["ExitMtu"] = [int]$loaded.ExitMtu }
    } catch { }
}

function Save-MultihopSettings {
    $script:settings | ConvertTo-Json | Set-Content -LiteralPath $script:settingsPath -Encoding UTF8
}
```

- [ ] **Step 2: Add dialog functions**

```powershell
function Show-MultihopSettingsDialog {
    $form = New-Object System.Windows.Forms.Form
    $form.Text = "Multihop Settings"
    $form.Size = New-Object System.Drawing.Size(500, 300)
    $form.StartPosition = "CenterScreen"
    $form.FormBorderStyle = "FixedDialog"
    $form.MaximizeBox = $false
    
    # WireGuard path
    $lblWg = New-Object System.Windows.Forms.Label
    $lblWg.Text = "WireGuard.exe:"
    $lblWg.Location = New-Object System.Drawing.Point(20, 20)
    $lblWg.Size = New-Object System.Drawing.Size(100, 20)
    $form.Controls.Add($lblWg)
    
    $txtWg = New-Object System.Windows.Forms.TextBox
    $txtWg.Text = $script:settings["WireGuardExe"]
    $txtWg.Location = New-Object System.Drawing.Point(120, 20)
    $txtWg.Size = New-Object System.Drawing.Size(250, 20)
    $form.Controls.Add($txtWg)
    
    $btnBrowse = New-Object System.Windows.Forms.Button
    $btnBrowse.Text = "Browse"
    $btnBrowse.Location = New-Object System.Drawing.Point(380, 18)
    $btnBrowse.Size = New-Object System.Drawing.Size(80, 23)
    $btnBrowse.Add_Click({
        $dlg = New-Object System.Windows.Forms.OpenFileDialog
        $dlg.Filter = "wireguard.exe|wireguard.exe"
        if ($dlg.ShowDialog() -eq "OK") { $txtWg.Text = $dlg.FileName }
    })
    $form.Controls.Add($btnBrowse)
    
    # Wait seconds
    $lblWait = New-Object System.Windows.Forms.Label
    $lblWait.Text = "Wait (sec):"
    $lblWait.Location = New-Object System.Drawing.Point(20, 60)
    $lblWait.Size = New-Object System.Drawing.Size(100, 20)
    $form.Controls.Add($lblWait)
    
    $numWait = New-Object System.Windows.Forms.NumericUpDown
    $numWait.Value = $script:settings["WaitSeconds"]
    $numWait.Minimum = 1
    $numWait.Maximum = 30
    $numWait.Location = New-Object System.Drawing.Point(120, 60)
    $numWait.Size = New-Object System.Drawing.Size(60, 20)
    $form.Controls.Add($numWait)
    
    # Exit MTU
    $lblMtu = New-Object System.Windows.Forms.Label
    $lblMtu.Text = "Exit MTU:"
    $lblMtu.Location = New-Object System.Drawing.Point(20, 100)
    $lblMtu.Size = New-Object System.Drawing.Size(100, 20)
    $form.Controls.Add($lblMtu)
    
    $numMtu = New-Object System.Windows.Forms.NumericUpDown
    $numMtu.Value = $script:settings["ExitMtu"]
    $numMtu.Minimum = 576
    $numMtu.Maximum = 1500
    $numMtu.Location = New-Object System.Drawing.Point(120, 100)
    $numMtu.Size = New-Object System.Drawing.Size(80, 20)
    $form.Controls.Add($numMtu)
    
    # Config status
    $lblMainStatus = New-Object System.Windows.Forms.Label
    $lblMainStatus.Text = "Main config: $(if (Test-Path $script:settings['ImportedMainConfigPath']) { 'Imported' } else { 'Not imported' })"
    $lblMainStatus.Location = New-Object System.Drawing.Point(20, 140)
    $lblMainStatus.Size = New-Object System.Drawing.Size(400, 20)
    $form.Controls.Add($lblMainStatus)
    
    $lblExitStatus = New-Object System.Windows.Forms.Label
    $lblExitStatus.Text = "Exit config: $(if (Test-Path $script:settings['ImportedExitConfigPath']) { 'Imported' } else { 'Not imported' })"
    $lblExitStatus.Location = New-Object System.Drawing.Point(20, 170)
    $lblExitStatus.Size = New-Object System.Drawing.Size(400, 20)
    $form.Controls.Add($lblExitStatus)
    
    # Buttons
    $btnOK = New-Object System.Windows.Forms.Button
    $btnOK.Text = "OK"
    $btnOK.DialogResult = "OK"
    $btnOK.Location = New-Object System.Drawing.Point(300, 220)
    $btnOK.Size = New-Object System.Drawing.Size(80, 30)
    $form.Controls.Add($btnOK)
    
    $btnCancel = New-Object System.Windows.Forms.Button
    $btnCancel.Text = "Cancel"
    $btnCancel.DialogResult = "Cancel"
    $btnCancel.Location = New-Object System.Drawing.Point(390, 220)
    $btnCancel.Size = New-Object System.Drawing.Size(80, 30)
    $form.Controls.Add($btnCancel)
    
    $form.AcceptButton = $btnOK
    $form.CancelButton = $btnCancel
    
    if ($form.ShowDialog() -eq "OK") {
        $script:settings["WireGuardExe"] = $txtWg.Text
        $script:settings["WaitSeconds"] = [int]$numWait.Value
        $script:settings["ExitMtu"] = [int]$numMtu.Value
        Save-MultihopSettings
    }
}

function Show-MultihopImportDialog {
    param([ValidateSet("Main", "Exit")] [string]$Kind)
    
    $dlg = New-Object System.Windows.Forms.OpenFileDialog
    $dlg.Title = "Select $Kind config file"
    $dlg.Filter = "WireGuard config (*.conf)|*.conf|All files (*.*)|*.*"
    $dlg.CheckFileExists = $true
    
    if ($dlg.ShowDialog() -eq "OK") {
        try {
            $encryptedPath = Import-MultihopConfigSecure -Kind $Kind -SourcePath $dlg.FileName
            $script:settings["Imported${Kind}ConfigPath"] = $encryptedPath
            Save-MultihopSettings
            
            # Auto-detect ExitHost from Exit config
            if ($Kind -eq "Exit") {
                $runtimePath = Get-MultihopRuntimeConfig -Kind "Exit"
                $endpoint = Get-MultihopWireGuardEndpoint -ConfigPath $runtimePath
                $script:settings["ExitHost"] = $endpoint.Host
                Save-MultihopSettings
                Remove-MultihopRuntimeConfigs
            }
            
            [System.Windows.Forms.MessageBox]::Show("$Kind config imported and encrypted successfully.", "Import Complete", "OK", "Information")
        }
        catch {
            [System.Windows.Forms.MessageBox]::Show("Import failed: $($_.Exception.Message)", "Import Error", "OK", "Error")
        }
    }
}
```

- [ ] **Step 3: Run syntax check**

Run: `powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tests\check-syntax.ps1`
Expected: "Multihop.ps1: OK"

- [ ] **Step 4: Commit**

```bash
git add Multihop.ps1
git commit -m "feat: add settings management and dialog functions for tray UI"
```

---

### Task 5: Create Connection Functions for Tray

**Files:**
- Modify: `Multihop.ps1`

- [ ] **Step 1: Adapt connection functions from Start-Multihop-UI.ps1**

```powershell
# Add to Multihop.ps1

$script:logFile = Join-Path $PSScriptRoot "multihop.log"

function Add-MultihopLog {
    param([string]$Message)
    $timestamp = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
    "$timestamp $Message" | Out-File -FilePath $script:logFile -Append -Encoding UTF8
}

function Show-MultihopNotification {
    param([string]$Title, [string]$Message, [string]$Icon = "Info")
    if ($script:notifyIcon) {
        $script:notifyIcon.ShowBalloonTip(3000, $Title, $Message, [System.Windows.Forms.ToolTipIcon]::$Icon)
    }
}

function Start-MultihopConnection {
    # Check admin
    if (-not (Test-MultihopAdministrator)) {
        [System.Windows.Forms.MessageBox]::Show("Administrator rights required.", "Error", "OK", "Error")
        return
    }
    
    # Check configs imported
    if (-not (Test-Path $script:settings["ImportedMainConfigPath"])) {
        [System.Windows.Forms.MessageBox]::Show("Main config not imported.", "Error", "OK", "Error")
        return
    }
    if (-not (Test-Path $script:settings["ImportedExitConfigPath"])) {
        [System.Windows.Forms.MessageBox]::Show("Exit config not imported.", "Error", "OK", "Error")
        return
    }
    
    # Decrypt to runtime
    try {
        $runtimeMain = Get-MultihopRuntimeConfig -Kind "Main"
        $runtimeExit = Get-MultihopRuntimeConfig -Kind "Exit"
    } catch {
        [System.Windows.Forms.MessageBox]::Show("Failed to decrypt configs: $($_.Exception.Message)", "Error", "OK", "Error")
        return
    }
    
    # Run connection logic (simplified from Start-MultihopFromUi)
    try {
        Add-MultihopLog "Starting multihop connection..."
        
        # [Insert full connection logic from Start-MultihopFromUi here]
        # This includes: IPv6 block, DNS resolution, tunnel start, kill switch, etc.
        # Use $runtimeMain and $runtimeExit instead of $settings paths
        
        Show-MultihopNotification -Title "Multihop" -Message "Connected successfully" -Icon "Info"
        Add-MultihopLog "Connection established"
    }
    catch {
        Add-MultihopLog "Connection failed: $($_.Exception.Message)"
        Show-MultihopNotification -Title "Multihop Error" -Message "Connection failed" -Icon "Error"
        Stop-MultihopConnection  # Cleanup
    }
}

function Stop-MultihopConnection {
    try {
        Add-MultihopLog "Stopping multihop connection..."
        
        # [Insert full stop logic from Stop-MultihopFromUi here]
        
        Remove-MultihopRuntimeConfigs
        Show-MultihopNotification -Title "Multihop" -Message "Disconnected" -Icon "Info"
        Add-MultihopLog "Disconnected"
    }
    catch {
        Add-MultihopLog "Disconnect error: $($_.Exception.Message)"
    }
}
```

- [ ] **Step 2: Run syntax check**

Run: `powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tests\check-syntax.ps1`
Expected: "Multihop.ps1: OK"

- [ ] **Step 3: Commit**

```bash
git add Multihop.ps1
git commit -m "feat: add tray connection functions with logging"
```

---

### Task 6: Create Tray Icon and Main Entry Point

**Files:**
- Modify: `Multihop.ps1`

- [ ] **Step 1: Add tray icon creation**

```powershell
# Add to Multihop.ps1 at the end

$script:notifyIcon = $null
$script:allowExit = $false

function New-MultihopTrayIcon {
    $script:notifyIcon = New-Object System.Windows.Forms.NotifyIcon
    $script:notifyIcon.Icon = [System.Drawing.SystemIcons]::Application
    $script:notifyIcon.Text = "WireGuard Multihop"
    $script:notifyIcon.Visible = $true
    
    # Context menu
    $menu = New-Object System.Windows.Forms.ContextMenuStrip
    
    $connectItem = New-Object System.Windows.Forms.ToolStripMenuItem
    $connectItem.Text = "Connect"
    $connectItem.Add_Click({ Start-MultihopConnection })
    [void]$menu.Items.Add($connectItem)
    
    $disconnectItem = New-Object System.Windows.Forms.ToolStripMenuItem
    $disconnectItem.Text = "Disconnect"
    $disconnectItem.Add_Click({ Stop-MultihopConnection })
    [void]$menu.Items.Add($disconnectItem)
    
    [void]$menu.Items.Add((New-Object System.Windows.Forms.ToolStripSeparator))
    
    $importMainItem = New-Object System.Windows.Forms.ToolStripMenuItem
    $importMainItem.Text = "Import Main Config..."
    $importMainItem.Add_Click({ Show-MultihopImportDialog -Kind "Main" })
    [void]$menu.Items.Add($importMainItem)
    
    $importExitItem = New-Object System.Windows.Forms.ToolStripMenuItem
    $importExitItem.Text = "Import Exit Config..."
    $importExitItem.Add_Click({ Show-MultihopImportDialog -Kind "Exit" })
    [void]$menu.Items.Add($importExitItem)
    
    [void]$menu.Items.Add((New-Object System.Windows.Forms.ToolStripSeparator))
    
    $settingsItem = New-Object System.Windows.Forms.ToolStripMenuItem
    $settingsItem.Text = "Settings..."
    $settingsItem.Add_Click({ Show-MultihopSettingsDialog })
    [void]$menu.Items.Add($settingsItem)
    
    $logItem = New-Object System.Windows.Forms.ToolStripMenuItem
    $logItem.Text = "View Log"
    $logItem.Add_Click({ 
        if (Test-Path $script:logFile) { 
            notepad.exe $script:logFile 
        } else { 
            [System.Windows.Forms.MessageBox]::Show("No log file yet.", "Log", "OK", "Information")
        }
    })
    [void]$menu.Items.Add($logItem)
    
    [void]$menu.Items.Add((New-Object System.Windows.Forms.ToolStripSeparator))
    
    $exitItem = New-Object System.Windows.Forms.ToolStripMenuItem
    $exitItem.Text = "Exit"
    $exitItem.Add_Click({ 
        Stop-MultihopConnection
        $script:allowExit = $true
        $script:notifyIcon.Visible = $false
        [System.Windows.Forms.Application]::Exit()
    })
    [void]$menu.Items.Add($exitItem)
    
    $script:notifyIcon.ContextMenuStrip = $menu
}
```

- [ ] **Step 2: Add main entry point with self-elevation**

```powershell
# Add to very end of Multihop.ps1

# Self-elevation
if (-not (Test-MultihopAdministrator)) {
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = "powershell.exe"
    $psi.Arguments = "-NoProfile -ExecutionPolicy Bypass -STA -File `"$PSCommandPath`""
    $psi.Verb = "RunAs"
    $psi.WorkingDirectory = $PSScriptRoot
    try {
        [System.Diagnostics.Process]::Start($psi) | Out-Null
    } catch {
        [System.Windows.Forms.MessageBox]::Show("Administrator rights required.", "Multihop", "OK", "Error")
    }
    exit
}

# STA check
if ([System.Threading.Thread]::CurrentThread.GetApartmentState() -ne 'STA') {
    powershell.exe -NoProfile -ExecutionPolicy Bypass -STA -File $PSCommandPath
    exit
}

# Load assemblies
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing

# Initialize
Load-MultihopSettings
New-MultihopTrayIcon

# Show ready notification
$script:notifyIcon.ShowBalloonTip(2000, "Multihop", "Ready. Right-click tray icon to connect.", "Info")

# Run message loop
[System.Windows.Forms.Application]::Run()
```

- [ ] **Step 3: Run syntax check**

Run: `powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tests\check-syntax.ps1`
Expected: "Multihop.ps1: OK"

- [ ] **Step 4: Commit**

```bash
git add Multihop.ps1
git commit -m "feat: add tray icon and main entry point with self-elevation"
```

---

### Task 7: Delete Old Files and Update Tests

**Files:**
- Delete: `Multihop.Core.ps1`, `Start-Multihop-UI.ps1`, `Start-Multihop.ps1`, `Multihop-UI.cmd`, `Multihop-UI.vbs`
- Modify: `tests/Multihop.Tests.ps1`

- [ ] **Step 1: Delete old files**

```bash
git rm Multihop.Core.ps1 Start-Multihop-UI.ps1 Start-Multihop.ps1 Multihop-UI.cmd Multihop-UI.vbs
```

- [ ] **Step 2: Update tests to reference Multihop.ps1**

Update `tests/Multihop.Tests.ps1`:
- Change `$corePath = Join-Path $repoRoot "Multihop.Core.ps1"` to `$corePath = Join-Path $repoRoot "Multihop.ps1"`
- Remove or update tests that check for .cmd/.vbs launcher existence
- Remove tests that check UI source code strings (no longer applicable)

- [ ] **Step 3: Run all tests**

Run: `powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tests\check-syntax.ps1`
Run: `powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tests\Multihop.Tests.ps1`
Expected: All pass

- [ ] **Step 4: Commit**

```bash
git add -A
git commit -m "refactor: remove old files, update tests for single-file architecture"
```

---

### Task 8: Update README and Final Validation

**Files:**
- Modify: `README.md`

- [ ] **Step 1: Update README.md**

```markdown
# WG Multihop

Single-file PowerShell tray application for WireGuard multihop on Windows.

## Usage

Run `Multihop.ps1` with PowerShell. The script will:
1. Request Administrator rights (UAC prompt)
2. Minimize to system tray
3. Right-click tray icon for all operations

## Features

- **Tray-only UI**: No windows, just right-click tray icon
- **Encrypted configs**: WireGuard configs encrypted with DPAPI
- **Secure runtime**: Plain configs only exist during connection
- **Kill switch**: Blocks non-VPN traffic when connected
- **DNS leak protection**: Forces DNS through VPN tunnel

## Files

- `Multihop.ps1`: Single-file application
- `imported/`: Encrypted config storage
- `runtime/`: Temporary plain configs (auto-cleaned)
- `multihop-settings.json`: User settings
- `multihop.log`: Connection log

## Security

- Configs encrypted with Windows DPAPI (CurrentUser scope)
- Runtime configs deleted after use
- Admin rights required for tunnel/firewall operations

## Development

Run tests:
```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tests\check-syntax.ps1
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tests\Multihop.Tests.ps1
```
```

- [ ] **Step 2: Final syntax and test run**

Run both test files, ensure all pass.

- [ ] **Step 3: Final commit**

```bash
git add README.md
git commit -m "docs: update README for single-file tray architecture"
```

---

## Self-Review Checklist

- [ ] Spec coverage: All requirements from spec implemented
- [ ] Placeholder scan: No TBD/TODO/placeholder text
- [ ] Type consistency: Function names and signatures match across tasks
- [ ] File paths: All exact and correct
- [ ] Code blocks: Complete and runnable
- [ ] Test commands: Exact and expected output specified
