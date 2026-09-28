# WG Multihop

Single-file PowerShell tray application for WireGuard multihop on Windows.

## Usage

Run `Multihop-UI.cmd` (double-click) or `Multihop.ps1` with PowerShell. The script will:
1. Request Administrator rights (UAC prompt)
2. Minimize to system tray
3. Right-click tray icon for all operations

`Multihop-UI.cmd` hides the console window. Running `Multihop.ps1` directly leaves a PowerShell window open while the app runs.

Import your own configs from the tray menu: right-click tray icon, then
"Import Main Config..." and "Import Exit Config...". Real WireGuard config
files are intentionally not tracked.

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
- `docs/`: Recovery and design notes (see `docs/kill-switch-recovery.md` for kill switch recovery)

## Examples

Sanitized config examples are in `examples/`. Replace placeholder keys,
addresses, public keys, endpoints, and allowed IPs with your own values.

## Security

- Configs encrypted with Windows DPAPI (CurrentUser scope)
- Runtime configs deleted after use
- Admin rights required for tunnel/firewall operations
- Do not commit real WireGuard `.conf` files. They normally contain private
  keys, addresses, endpoints, and other local connection details.

## Development

Run tests from the repository root:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tests\check-syntax.ps1
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tests\Multihop.Tests.ps1
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tests\Multihop.Core.Tests.ps1
```
