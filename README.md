# WG Multihop

Windows PowerShell helper and tray UI for running a WireGuard multihop setup.

The app imports a main WireGuard config and an exit WireGuard config, prepares
runtime copies, updates routing-related values before connection, and can manage
kill switch and DNS leak protection state.

## Files

- `Multihop.Core.ps1`: core WireGuard, routing, kill switch, and DNS helpers
- `Start-Multihop-UI.ps1`: Windows Forms tray UI
- `Multihop-UI.cmd`: launcher for the UI
- `Start-Multihop.ps1`: older CLI launcher
- `tests/`: PowerShell tests and syntax checks
- `docs/`: recovery and design notes

## Usage

Run `Multihop-UI.cmd` on Windows. The launcher elevates PowerShell because
WireGuard tunnel and firewall operations require Administrator privileges.

Real WireGuard config files are intentionally not tracked. Import your own
`Main.conf` and `Exit.conf` from the UI.

## Examples

Sanitized config examples are in `examples/`. Replace placeholder keys,
addresses, public keys, endpoints, and allowed IPs with your own values.

## Tests

From the repository root:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tests\check-syntax.ps1
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tests\Multihop.Core.Tests.ps1
```

## Security

Do not commit real WireGuard `.conf` files. They normally contain private keys,
addresses, endpoints, and other local connection details.
