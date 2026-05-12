# Kill Switch Recovery

The kill switch changes the Windows Firewall default outbound action for the selected firewall profiles. The UI enables it only after both WireGuard tunnels are running and rolls it back if startup fails before completion.

If PowerShell, Windows Forms, or Windows crashes after the kill switch is enabled, the selected firewall profile can remain blocked until it is restored manually.

Recommended recovery from an Administrator PowerShell:

```powershell
Set-Location "C:\Path\To\WG-Multihop"
. .\Multihop.Core.ps1
Disable-MultihopKillSwitch -StatePath ".\runtime\kill-switch-state.json"
```

If the state file is missing, restore the affected profile explicitly. Choose the active profile shown by `Get-NetConnectionProfile`:

```powershell
Set-NetFirewallProfile -Name Private -DefaultOutboundAction Allow
```

Use `Domain` or `Public` instead of `Private` only when that is the affected active profile.
