# WG Multihop

Single-file PowerShell tray application for WireGuard multihop on Windows.

Supports two or three hops. Use **+ Hop Ekle** in the main window to insert
**Middle** between Main and Exit, then import/select its WireGuard config in
the Middle row. Use **− Hop Çıkar** to return to Main → Exit. Removing the hop
keeps its encrypted configs and selection for later reuse. The hop count and
all three selections persist. Disconnect before adding/removing a hop or
changing configs; existing installations keep their two-hop setup.

In three-hop mode, the chain is Main → Middle → Exit. Middle and Exit each use
a separate local UDP relay bound to the preceding tunnel's IPv4 address and
interface. Main routes only Middle's endpoint; Middle routes only Exit's
endpoint; Exit carries internet traffic. Intermediate tunnels have no general
application traffic allowance. Downstream endpoint hostnames are resolved
through the temporary Main DNS tunnel before the final chain starts. Status
verification checks all three handshakes and both relays. Disconnect and crash
recovery include Middle even when settings currently specify two hops.

## Usage

Run `Multihop.exe` (double-click), `Multihop-UI.cmd`, or `Multihop.ps1` with PowerShell. The application will:
1. Request Administrator rights (UAC prompt)
2. Open the main window with connection, import, and settings controls
3. Keep running in the system tray when the main window is closed

`Multihop-UI.cmd` runs the packaged EXE when it is at least as recent as the script. Otherwise it runs the script without a console. Tor requires the packaged EXE because granting the upstream TCP permission to PowerShell would also grant it to unrelated instances. Running `Multihop.ps1` directly leaves a PowerShell window open while the app runs. Double-click the tray icon or choose "Pencereyi Aç" from its menu to reopen the main window.

`Multihop.exe` is a single x64 Windows GUI executable containing the application
source. It hosts Windows PowerShell 5.1 in-process with no console, temporary
script extraction, or launcher sidecars. Its manifest requests Administrator
rights. It uses the folder containing the EXE for settings, encrypted imports,
runtime state and logs, so the build in this repository reuses the existing data.
Windows PowerShell 5.1/.NET Framework and an installed WireGuard are required;
personal configs and WireGuard binaries are not embedded.

Import your own configs from each role's **İçe Aktar** button in the main
window, or the corresponding tray menu item. Middle import appears after
**+ Hop Ekle** enables three-hop mode. Real WireGuard config
files are intentionally not tracked.

Main's `Endpoint` may be a numeric IPv4 or hostname. A Main hostname is resolved
through the normal network **before** firewall activation, as bootstrap traffic.
The connection confirmation warns about that lookup. Using a numeric IPv4 avoids it. Downstream hostnames are resolved
through Main; runtime tunnel endpoints use numeric addresses. Each config needs
one peer; config hooks and custom routing tables are rejected.

## Features

- **Main window and tray UI**: The window opens at launch; closing it keeps the app in the tray
- **Responsive operations**: Connection, disconnection, service/route queries and firewall audits run in one persistent background PowerShell runspace. The UI renders completed snapshots and progress; operations never overlap. Disconnect stays enabled during connection and requests cancellation between setup steps; firewall transactions finish before serialized cleanup. WireGuard install/uninstall helpers have a 15-second timeout, and `wg show` has a 3-second timeout. Confirmation dialogs stay on the UI thread.
- **Dark interface**: Dark main window, tray menu, settings and config viewer with readable hover, keyboard focus and disabled states. Main actions and live connection details are grouped separately.
- **Integrated Tor full tunnel (`Multihop | Tor` menu & tray)**: A dedicated **Tor** section in the top navigation bar and system tray routes **all** IPv4 TCP and DNS traffic (including `.onion` addresses via `AutomapHostsOnResolve`) through a WinTun virtual interface (`TorTun` via `sing-box.exe` + `wintun.dll`) into `tor.exe`. Works in both **Standalone Tor** (`Device → TorTun → Tor → Internet`) and **Multihop + Tor** (`Device → Main → [Middle] → Exit → Tor → Internet`, with optional auto-chaining). Tor's upstream guard connections are pinned to the active upstream interface (`Exit` in Multihop+Tor or the physical NIC in Standalone Tor) via an authenticated in-process loopback SOCKS5 relay using `IP_UNICAST_IF`, while Windows Firewall Kill Switch blocks direct Exit bypass, non-DNS UDP/QUIC, LAN, and IPv6. Supports live bootstrap progress, exit-country selection, optional `obfs4`/`webtunnel` bridges, and **Yeni Kimlik** (`SIGNAL NEWNYM`) circuit rotation verified against `check.torproject.org`.
- **Config preview**: "Configleri Göster" opens the imported configs for the selected two- or three-hop chain in read-only tabs. Private and preshared keys are masked; preview decrypts in memory without changing runtime files.
- **Config lists**: Import multiple Main, Middle and Exit configs, then select each enabled role from its list in the main window. Each entry shows its config filename and added date/time (the encrypted file's creation time, in local time), with the date kept visible beside long names. Selections persist across restarts. Imports keep their filenames; duplicate names receive a numeric suffix. Existing single-config imports remain available. "Kaldır" removes the selected encrypted copy after confirmation and clears that role's selection. Selection, import and removal are locked while connecting, connected or awaiting recovery.
- **Bound downstream transport**: In two-hop mode, Exit connects to a local UDP relay. The relay binds its source IPv4 and outgoing interface to Main and forwards only to the resolved Exit server. An explicit firewall block also covers the other existing interfaces before Exit starts. It never recreates its socket on a physical interface. Main loss or relay/app termination makes Exit unreachable through this transport. Imported configs stay unchanged. Three-hop mode adds the same protection between Main and Middle, with Exit bound to Middle.
- **Shared server addresses**: Main and Exit may use the same server IP. The relay's route is checked with its bound Main interface; Main's outer transport is checked on the physical interface. WireGuardNT excludes its own adapter for outer transport. An unscoped route query cannot represent both flows to the same IP. An already numeric Exit endpoint skips the temporary DNS tunnel entirely.
- **Live connection details**: Every 5 seconds, shows tunnel services, active endpoints, handshake ages, RX/TX counters and sampled IPv4 routes. "Exit yalnızca Main üzerinden · Son internet testi OK" requires the bound relay, Exit's loopback endpoint, recent handshakes for every selected hop, traffic in both directions, expected routes and a successful connection-time internet test. Missing/stale evidence is unverified; idle tunnels can have old handshakes. See [transport verification](docs/transport-verification.md) for packet capture and a negative test.
- **Internet test results**: Shows the last connection-time ping, DNS and public IPv4 results with a timestamp. Public IP is a last measurement, not a continuous test. Only one application instance runs, and a named Windows mutex serializes firewall activation, audit and recovery across processes. The UI separately audits effective firewall profiles, services, unexpected outbound allowances and the scopes of its own rules every 5 seconds.
- **Encrypted configs**: WireGuard configs encrypted with DPAPI
- **Secure runtime**: Plain keys exist only during setup. Before each tunnel starts, its complete config is encrypted as a WireGuard-compatible `.conf.dpapi` file; the `.conf` file keeps only public routing/DNS metadata. Staging copies are removed after config generation and on setup failure. Encrypted service files remain available for service restarts and are deleted after disconnect.
- **IPv4 full tunnel**: Runtime Exit always covers both halves of IPv4, even if the imported config uses split routes. IPv6 is blocked rather than routed outside the VPN. LAN access is blocked.
- **Route readiness** — Setup checks the expected routes immediately and retries pending routes every 100 ms. The settings field **Rota süresi (sn)** limits retries per stage. Connection and disconnect durations after confirmation appear in `multihop.log`. Firewall setup and recovery each reuse one local rule inventory while effective-policy checks read fresh active rules.
- **Automatic MTU** — Enabled by default, including upgrades. Each WireGuard layer reserves 80 bytes using the [Windows client's convention](https://git.zx2c4.com/wireguard-windows/tree/docs/netquirk.md). A 1500-byte physical interface gives initial Exit limits of 1340 for two hops and 1260 for three. Smaller Main and Middle provider limits apply first. If the physical MTU cannot be read, the calculation starts at 1420.
- **MTU measurement** — After the Exit route and firewall checks, a successful small ping triggers three [IPv4 don't-fragment probes](https://learn.microsoft.com/en-us/dotnet/api/system.net.networkinformation.pingoptions.dontfragment) per size to 1.1.1.1. Candidates include the limit, 64 and 128 bytes below it, and the saved fallback. The largest size with three replies wins. If none qualifies or ICMP is blocked, Exit uses **Yedek MTU** capped at the limit. Results describe this sample path only. The chosen MTU applies to the active Exit interface for this session. A service restart reloads the initial limit. Reconnecting measures again. Turn off automatic MTU in **Ayarlar** for a fixed **Exit MTU**. Chained Tor respects the session value.
- **Dual-stack WARP configs** — Generated Main, Middle, Exit and bootstrap configs keep only IPv4 interface addresses. This avoids WireGuard's Windows IPv6 MTU error when the selected MTU is below 1280. Original encrypted configs remain unchanged.
- **Persistent kill switch**: Enabled before the first tunnel starts on Domain, Private and Public. Previously enabled local outbound allow rules are saved and disabled, because they otherwise override default block. Application traffic is permitted only on Exit; the bound relay transports, Main transport, loopback and the Windows DHCP service have narrow exceptions. New adapters inherit default block.
- **Internet Connection Sharing**: A required outbound block covers all `svchost.exe` traffic tagged as `SharedAccess` on all profiles. Windows' ordinary dynamic sharing allowances are accepted only while that block and its scope pass the active-policy audit; rules with `OverrideBlockRules` never qualify. Sharing services and dependent services keep their running state and startup settings. No service stop or wait is part of new connection setup. Disconnect removes the owned block. Recovery still supports older v1.3.1 journals that recorded a service restart. Unknown managed/dynamic allowances cause a preflight error. [Microsoft documents explicit block precedence over ordinary allow rules](https://learn.microsoft.com/en-us/windows/security/operating-system-security/network-security/windows-firewall/rules).
- **Firewall coverage** — Startup rejects profiles with excluded adapters or local rules disabled. On existing outside adapters, extra explicit blocks cover TCP, ICMPv4 and UDP, except for the Main server address on UDP and DHCP destination port 67. These exceptions still require allow rules. Standalone Tor needs TCP upstream and skips the extra TCP block. Windows [gives explicit blocks priority over ordinary allows](https://learn.microsoft.com/en-us/windows/security/operating-system-security/network-security/windows-firewall/rules).
- **Tor startup** — Auto-start keeps direct Exit access closed. Only an application-scoped MTU probe on Exit is permitted before Tor bootstrap. The Tor API check uses the TorTun source address. The upstream relay requires a fresh session password passed to Tor on standard input. The app authenticates to Tor's [control port](https://spec.torproject.org/control-spec/implementation-notes.html) with a separate 256-bit random secret generated for each session. Multihop keeps the secret in memory and writes only the salted verifier to torrc. No reusable control cookie is created.
- **Failure protection** — Early setup errors roll back the saved firewall settings after confirming that all tunnel services stopped. Verification failures after opening application traffic retain lockdown until explicit disconnect. A surviving tunnel or failed restoration retains protection and recovery records. Tunnel/app failure never automatically restores normal internet. A failed service removal retains protection. Auxiliary DNS/route cleanup errors cannot hold the firewall locked once all tunnel services are stopped. Use **Bağlantıyı Kes** to stop services and restore original settings and allow rules.
- **DNS leak protection**: Startup permits only Windows DNS Client queries to configured DNS servers on Main: UDP/TCP 53 and TCP 443 for DNS over HTTPS (including Windows encrypted-only DNS with plaintext fallback disabled). Those temporary permissions are removed before switching tunnels. Connected DNS uses Exit; physical-network DNS stays blocked. Resolution failures include the underlying DNS errors for diagnosis.

## Files

- `Multihop.ps1`: Single-file application
- `Multihop.exe`: Generated executable, ready to launch
- `Build-Multihop.ps1` and `packaging/`: Reproducible executable build sources
- `imported/`: Encrypted config storage; old plaintext imports/backups are migrated to `legacy-encrypted/` without replacing selected configs
- `runtime/`: Encrypted service configs, public metadata and recovery journals (configs auto-cleaned after disconnect)
- `multihop-settings.json`: User settings
- `multihop.log`: Connection log
- `docs/`: Recovery and design notes (see `docs/kill-switch-recovery.md` for kill switch recovery)

## Examples

Sanitized config examples are in `examples/`. Replace placeholder keys,
addresses, public keys, endpoints, and allowed IPs with your own values.

## IP leak test

In **Multihop**, connect and wait for WireGuard verification with Tor off.
Select **IP Sızıntı Testi** beside the connection details and confirm the
interruption. Stop sensitive work first. The test briefly stops and restarts
each tunnel in turn, keeping the kill switch active. A broken policy could
expose your IP to the test destinations. It does not crash the tray app.

After each restart the test retries route, TCP and protection checks for
up to 20 seconds. It proceeds to the next tunnel only after recovery is
verified. If recovery fails, the app attempts to lock down traffic and
reports which checks were skipped.

The test captures physical adapter traffic using the built-in Windows
[NetEvent packet capture provider](https://learn.microsoft.com/en-us/powershell/module/neteventpacketcapture/add-neteventpacketcaptureprovider).
It probes Cloudflare over IPv4 and IPv6, sends a direct DNS query and checks
the Windows resolver with a fresh name under example.com. The dialog and
`runtime/last-leak-test.txt` show **GEÇTİ**, **KALDI** or **EKSİK ÖLÇÜM**.
An incomplete measurement is inconclusive. See the [Turkish test guide](docs/transport-verification.md)
for limitations and recovery.

### Tor IP leak test

In **Tor**, wait for verification and select **IP Sızıntı Testi**. Stop
sensitive work before confirming. The app temporarily disables Tor networking,
restores and verifies it, then stops and restarts TorTun. The exit IP may
change. Any underlying WireGuard tunnels stay up. The test uses Windows
`curl.exe` without a proxy to check the Tor exit and HTTPS access from a
process outside the relay's firewall exception. It also checks IPv6, DNS
and physical adapter traffic. Standalone Tor expects TCP connections tracked
by its relay. Multihop + Tor expects Main UDP. The Tor report is saved
separately in `runtime/last-tor-leak-test.txt`.

## Security

- Imported configs and historical backups use Windows DPAPI (CurrentUser scope). Migration verifies decryption before deleting a plaintext source; historical revisions remain recoverable in `imported/legacy-encrypted/`.
- Runtime service configs use DPAPI (LocalMachine scope, with WireGuard's tunnel-name description) so the SYSTEM tunnel service can restart. Access is restricted to the importing user, SYSTEM and Administrators. Machine-scope DPAPI requires these ACLs because another local user could decrypt a blob if they obtained it. Imported configs use CurrentUser protection instead.
- Temporary plaintext keys exist during setup under the same restricted ACLs. Installed `.conf` metadata contains no PrivateKey/PresharedKey; encrypted service files and metadata are deleted once tunnel services are removed. A setup crash can leave restricted plaintext until the next startup/disconnect cleanup. Encryption does not protect against code running as the same user or administrator. File deletion does not guarantee erasure from SSDs, filesystem history or backups.
- An already running older version keeps its original service config paths. Disconnect through that version, close it, then start the updated build and reconnect to use encrypted service configs.
- Admin rights are required for tunnel and firewall operations. After starting each WireGuard tunnel, Multihop checks the [Windows service permissions](https://learn.microsoft.com/en-us/windows/win32/services/service-security-and-access-rights). It aborts setup if it cannot read the service access list or finds an explicit or inherited grant to stop, pause, reconfigure, delete or change permissions outside SYSTEM and the local Administrators group. This check leaves service permissions unchanged. It does not protect against an administrator, a privileged service or a program that can modify the running app or its files.
- Changes to firewall profiles, [excluded interfaces](https://learn.microsoft.com/en-us/powershell/module/netsecurity/set-netfirewallprofile#-disabledinterfacealiases) or rule scopes trigger a lockdown attempt on the next UI audit. An adapter excluded from Windows Firewall cannot be protected by its rules. If the app warns about coverage, restore firewall coverage before using the connection. This polling is not protection against a hostile administrator, third-party WFP drivers, or firewall changes during the audit interval. Unsupported managed outbound allowances are detected before changing network settings.
- Do not commit real WireGuard `.conf` files. They normally contain private
  keys, addresses, endpoints, and other local connection details.

## Development

Build with the Windows .NET Framework compiler (no downloaded build dependencies):

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Build-Multihop.ps1
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tests\Multihop.Package.Tests.ps1
```

The package test loads the actual embedded source in an isolated, non-elevated
test host. It verifies the GUI, PowerShell callbacks, data paths, payload freshness,
PE architecture/subsystem and administrator manifest without connecting a VPN or
changing firewall rules. Copy the EXE alone for a fresh installation and import
configs through the UI; keep its folder writable. DPAPI imports remain tied to
the Windows account that encrypted them. Closing the main window keeps the tray
app running; **Çıkış** performs the existing disconnect and recovery procedure.

Run tests from the repository root:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tests\check-syntax.ps1
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tests\Multihop.Tests.ps1
powershell.exe -NoProfile -ExecutionPolicy Bypass -STA -File .\tests\Multihop.ConfigList.Tests.ps1
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tests\Multihop.Core.Tests.ps1
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tests\Multihop.WarpRuntime.Tests.ps1
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tests\Multihop.Mtu.Tests.ps1
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tests\Multihop.Status.Tests.ps1
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tests\Multihop.Relay.Tests.ps1
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tests\Multihop.Security.Tests.ps1
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tests\Multihop.Leak.Tests.ps1
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tests\Multihop.SecretStorage.Tests.ps1
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tests\Multihop.Sharing.Tests.ps1
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tests\Multihop.Native.Tests.ps1
powershell.exe -NoProfile -ExecutionPolicy Bypass -STA -File .\tests\Multihop.ConnectionWorker.Tests.ps1
powershell.exe -NoProfile -ExecutionPolicy Bypass -STA -File .\tests\Multihop.ThreeHop.Tests.ps1
powershell.exe -NoProfile -ExecutionPolicy Bypass -STA -File .\tests\Multihop.Async.Tests.ps1
powershell.exe -NoProfile -ExecutionPolicy Bypass -STA -File .\tests\Multihop.RecoveryRace.Tests.ps1
powershell.exe -NoProfile -ExecutionPolicy Bypass -STA -File .\tests\Multihop.Tor.Tests.ps1
```

The relay tests exchange real UDP datagrams on loopback without installing tunnels or changing firewall settings. They also test config rewriting and verification failures. A live VPN test still requires Administrator rights and valid imported configs.

Security tests model firewall operations without touching the machine's firewall.
They cover existing allow rules, all profiles, rule tampering, partial activation,
failed recovery, failed tunnel removal and late verification failures. Tor tests include loopback proxy authentication and an offline Tor configuration check when the binary is available. Live DNS/IP leak and packet-capture
tests are still required before claiming the setup is leak-free on a particular
Windows installation; see [transport verification](docs/transport-verification.md).

Async tests deliberately delay status and connection operations, verify continued
WinForms timer ticks, confirm that queries run off the UI thread, and exercise
queued operations, relay lifetime, UI dialog responses, failed cleanup and exit.

The policy follows [Microsoft's rule precedence](https://learn.microsoft.com/en-us/windows/security/operating-system-security/network-security/windows-firewall/rules)
and [WireGuard's Windows routing and firewall semantics](https://git.zx2c4.com/wireguard-windows/about/docs/netquirk.md).

The recovery race tests use a real named Windows mutex with mocked firewall
operations to reproduce a stale audit racing with disconnect. They also exercise
the actual startup error path, journal loss/corruption, UI instance ownership,
and missing lower-half routes. They never activate a VPN or modify the live firewall.
