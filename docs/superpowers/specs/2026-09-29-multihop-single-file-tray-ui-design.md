# Multihop Single-File Tray UI Design

Date: 2026-09-29
Status: Approved

## Goal

Consolidate the multihop project into a single, self-contained PowerShell file that provides a tray-only UI with encrypted config storage.

## Requirements

1. **Single file**: One `Multihop.ps1` contains all code (core + UI + launcher logic)
2. **Tray-only UI**: No main window. Right-click tray icon for all operations
3. **DPAPI encryption**: Imported configs stored encrypted, decrypted only at runtime for WireGuard
4. **Dual import support**: Encrypted storage by default, plain import also works (auto-encrypts)
5. **Self-elevation**: Script requests admin rights automatically if not running as admin

## Architecture

### File Structure (After)

```
multihop/
├── Multihop.ps1          # Single file: Core + UI + Launcher
├── imported/             # Encrypted configs (.encrypted extension)
├── runtime/              # Temporary plain configs for WireGuard
├── examples/             # Sanitized config examples
├── tests/
│   ├── check-syntax.ps1  # Updated for single file
│   └── Multihop.Tests.ps1 # Renamed from Multihop.Core.Tests.ps1
└── docs/
    └── superpowers/
        └── specs/
            └── 2026-09-29-multihop-single-file-tray-ui-design.md
```

### Multihop.ps1 Internal Structure

```
#requires -Version 5.1

# =========================
# 1. Core Functions (from Multihop.Core.ps1)
# =========================
# All existing core functions unchanged:
# - Test-MultihopAdministrator
# - Test-MultihopIPv4Address
# - Get-MultihopIPv4HostRoutePrefix
# - Get-MultihopBestPhysicalIPv4DefaultRoute
# - Get-MultihopRouteForRemoteIPv4
# - Assert-MultihopExitEndpointRoutesThroughMain
# - Clear-MultihopTunnelDnsServers
# - Enable-MultihopDnsLeakProtection
# - Disable-MultihopDnsLeakProtection
# - Get-MultihopInterfaceDnsServers
# - Set-MultihopInterfaceDnsServers
# - Use-MultihopPrimaryDnsServer
# - Assert-MultihopDnsServersRouteThroughTunnel
# - Enable-MultihopMainEndpointBypassRoute
# - Disable-MultihopMainEndpointBypassRoute
# - Resolve-MultihopIPv4Address
# - Test-MultihopAllowedIPsLine
# - Import-MultihopConfig
# - Copy-MultihopConfig
# - New-MultihopRuntimeConfigs
# - Get-MultihopWireGuardEndpoint
# - Update-MultihopEndpointHost
# - Set-MultihopInterfaceMtu
# - Remove-MultihopInterfaceDnsLine
# - Update-MultihopAllowedIPs
# - Update-MultihopAllowedIPsLiteral
# - New-MultihopDnsRuntimeMainConfig
# - Get-MultihopIPv6FirewallRuleName
# - Get-MultihopIPv6FirewallRemoteAddress
# - Enable-MultihopIPv6LeakBlock
# - Disable-MultihopIPv6LeakBlock
# - Get-MultihopKillSwitchRulePrefix
# - Resolve-MultihopFirewallProfileNames
# - Get-MultihopActiveFirewallProfileNames
# - Resolve-MultihopKillSwitchProfileNames
# - Get-MultihopFirewallProfileStates
# - Get-MultihopProfileActionFromStates
# - Get-MultihopProfileStatesFromKillSwitchState
# - Enable-MultihopKillSwitch
# - Disable-MultihopKillSwitch
# - Test-MultihopKillSwitchActive
# - Get-WireGuardTunnelName
# - Get-WireGuardTunnelServiceName
# - Get-WireGuardTunnelService
# - Test-WireGuardTunnelInstalled
# - Test-WireGuardTunnelRunning
# - Wait-WireGuardTunnelInstalledState
# - Wait-WireGuardTunnelRunningState
# - Test-WireGuardInstallCommandSucceeded
# - Test-WireGuardUninstallCommandSucceeded
# - Format-WireGuardExitCode
# - Assert-MultihopWireGuardInputs
# - Install-MultihopWireGuardTunnel
# - Uninstall-MultihopWireGuardTunnel

# =========================
# 2. DPAPI Encryption Functions (NEW)
# =========================

function Protect-MultihopConfig {
    param(
        [Parameter(Mandatory = $true)]
        [string]$SourcePath,
        
        [Parameter(Mandatory = $true)]
        [string]$DestinationPath
    )
    # Reads plain config, encrypts with DPAPI (CurrentUser scope)
    # Writes to $DestinationPath.encrypted
    # Deletes source plain file after successful encryption
}

function Unprotect-MultihopConfig {
    param(
        [Parameter(Mandatory = $true)]
        [string]$EncryptedPath,
        
        [Parameter(Mandatory = $true)]
        [string]$DestinationPath
    )
    # Reads encrypted config, decrypts with DPAPI
    # Writes plain config to $DestinationPath
    # Returns $true if successful
}

function Test-MultihopConfigEncrypted {
    param([string]$Path)
    # Checks if file exists and has .encrypted extension
}

function Import-MultihopConfigSecure {
    param(
        [Parameter(Mandatory = $true)]
        [ValidateSet("Main", "Exit")]
        [string]$Kind,
        
        [Parameter(Mandatory = $true)]
        [string]$SourcePath
    )
    # Imports config file:
    # 1. Copies to imported/ as .conf.encrypted (DPAPI encrypted)
    # 2. If source is already .encrypted, copies as-is
    # 3. Updates settings with encrypted path
    # Returns path to encrypted config
}

function Get-MultihopRuntimeConfig {
    param(
        [Parameter(Mandatory = $true)]
        [ValidateSet("Main", "Exit")]
        [string]$Kind
    )
    # Decrypts imported config to runtime/ as plain .conf
    # Returns path to plain runtime config
    # Throws if encrypted config not found
}

function Remove-MultihopRuntimeConfigs {
    # Deletes plain configs from runtime/ (security cleanup)
}

# =========================
# 3. Tray UI Functions (from Start-Multihop-UI.ps1, simplified)
# =========================

# Settings management (Load-UiSettings, Save-UiSettings)
# Modified to store encrypted config paths instead of plain

# Tray icon and menu creation
function New-MultihopTrayIcon
function Show-MultihopSettingsDialog
function Show-MultihopImportDialog
function Show-MultihopLogDialog  # Optional: View connection log

# Connection operations (adapted from UI)
function Start-MultihopConnection  # Was: Start-MultihopFromUi
function Stop-MultihopConnection   # Was: Stop-MultihopFromUi
function Test-MultihopConnectivity

# Tray event handlers
function Exit-MultihopApplication

# =========================
# 4. Main Entry Point
# =========================

# Self-elevation check
if (-not (Test-MultihopAdministrator)) {
    # Relaunch self with -Verb RunAs
    # Exit current non-elevated instance
}

# STA mode check (required for WinForms)
if ([System.Threading.Thread]::CurrentThread.GetApartmentState() -ne 'STA') {
    # Relaunch self with -STA
    # Exit current instance
}

# Initialize tray icon
# Show notification: "Multihop ready. Right-click tray icon to connect."
# Enter message loop
```

### Tray Menu Structure

```
WireGuard Multihop
├── Connect           -> Start-MultihopConnection
├── Disconnect        -> Stop-MultihopConnection  
├── ─────────────
├── Import Config...  -> Show-MultihopImportDialog
├── Settings...       -> Show-MultihopSettingsDialog
├── View Log...       -> Show-MultihopLogDialog (optional)
├── ─────────────
└── Exit              -> Exit-MultihopApplication (stops tunnels, cleans up)
```

### Settings Dialog Fields

- WireGuard.exe path (textbox + browse)
- Wait seconds (numeric, 1-30)
- Exit MTU (numeric, 576-1500)
- Main config status (label: "Not imported" / "Encrypted" / path)
- Exit config status (label)
- Import Main button
- Import Exit button

### Import Dialog

- Radio: Import as Main config / Import as Exit config
- File path textbox + Browse button
- Checkbox: "Delete source file after import" (default: false)
- OK / Cancel

## Data Flow

### Config Import Flow
```
User selects .conf file
    |
    v
Is file already .encrypted? --Yes--> Copy to imported/ as-is
    | No
    v
Read plain config
    |
    v
Encrypt with DPAPI (CurrentUser)
    |
    v
Save to imported/Main.conf.encrypted or Exit.conf.encrypted
    |
    v
Update settings with encrypted path
```

### Connection Flow
```
User clicks Connect
    |
    v
Check admin rights
    |
    v
Check both configs imported (encrypted files exist)
    |
    v
Decrypt Main config -> runtime/Main.conf (plain)
Decrypt Exit config -> runtime/Exit.conf (plain)
    |
    v
[Existing multihop logic from Start-MultihopFromUi]
- IPv6 leak block
- DNS resolution via Main tunnel
- Runtime config generation
- Main tunnel start
- Exit tunnel start
- DNS leak protection
- Kill switch
    |
    v
Connection complete
    |
    v
[Optional] Remove-MultihopRuntimeConfigs (delete plain configs)
```

### Disconnection Flow
```
User clicks Disconnect
    |
    v
[Existing stop logic from Stop-MultihopFromUi]
- Stop Exit tunnel
- Stop Main tunnel
- Remove DNS leak protection
- Remove IPv6 block
- Remove kill switch
- Remove bypass route
    |
    v
Remove-MultihopRuntimeConfigs (delete plain configs)
    |
    v
Show notification: "Disconnected"
```

## Security Considerations

### DPAPI Scope
- **CurrentUser**: Only the Windows user who encrypted can decrypt
- Configs cannot be copied to another machine/user
- Suitable for single-user VPN scenario

### Runtime Config Cleanup
- Plain configs in `runtime/` are deleted:
  - After successful connection (optional, configurable)
  - After disconnection (always)
  - On application exit (always)
- During connection, plain configs exist temporarily (required by WireGuard.exe)

### File Permissions
- `imported/` and `runtime/` directories created with restrictive ACLs (user-only access)
- Settings file contains only paths, no keys

## Error Handling

### Self-Elevation Failure
- If user denies UAC, show error and exit

### Decryption Failure
- If encrypted config corrupted: "Config corrupted. Please re-import."
- If wrong user: "Config encrypted by different user. Please re-import."

### Connection Failure
- Rollback: stop tunnels, remove protections, delete runtime configs
- Show balloon notification with error

## Testing

### Updated Tests (tests/check-syntax.ps1)
```powershell
# Parse Multihop.ps1 only
$tokens = $null; $errors = $null
$null = [System.Management.Automation.Language.Parser]::ParseFile(
    (Join-Path $repoRoot "Multihop.ps1"), [ref]$tokens, [ref]$errors)
if ($errors.Count -eq 0) { Write-Host "Multihop.ps1: OK" }
```

### New Tests (tests/Multihop.Tests.ps1)
- DPAPI encrypt/decrypt roundtrip
- Import creates .encrypted file
- Import plain config auto-encrypts
- Runtime config decryption produces valid WireGuard config
- Runtime cleanup removes plain configs

### Manual Testing
1. Import Main and Exit configs (verify .encrypted files created)
2. Connect (verify tunnels start, runtime configs created then cleaned)
3. Disconnect (verify all protections removed, runtime cleaned)
4. Exit (verify cleanup)

## Migration from Current Version

1. Delete: `Multihop.Core.ps1`, `Start-Multihop-UI.ps1`, `Start-Multihop.ps1`, `Multihop-UI.cmd`, `Multihop-UI.vbs`
2. Create: `Multihop.ps1` (merged)
3. Update: `tests/check-syntax.ps1`, `tests/Multihop.Tests.ps1`
4. Update: `README.md`
5. Keep: `multihop-settings.json` (new format with encrypted paths)

## Open Questions

None. Design approved by user.

## Implementation Notes

- Self-elevation: Use `Start-Process -Verb RunAs` on self
- STA check: Compare `[System.Threading.Thread]::CurrentThread.GetApartmentState()` to 'STA'
- DPAPI: Use `[System.Security.Cryptography.ProtectedData]::Protect()` and `::Unprotect()`
- Tray icon: `System.Windows.Forms.NotifyIcon` with `System.Drawing.SystemIcons` or custom icon
- Balloon notifications: `$notifyIcon.ShowBalloonTip()`
