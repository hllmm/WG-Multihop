# Kill Switch Recovery

The kill switch uses **dual-layer enforcement**:

1. **Kernel-level Windows Filtering Platform (WFP)** via a dedicated persistent
   sublayer (maximum weight `0xFFFF`, owned by `WireGuard Multihop Kernel KillSwitch`)
   across all **14** IPv4 and IPv6 layers (`ALE_AUTH_CONNECT`, `ALE_AUTH_RECV_ACCEPT`,
   `OUTBOUND_TRANSPORT`, `INBOUND_TRANSPORT`, `OUTBOUND_IPPACKET`, `INBOUND_IPPACKET`,
   and `OUTBOUND_ICMP_ERROR`). Default-deny filters at weight `1` drop 100% of packets
   on **every** network adapter (Wi-Fi, secondary Ethernet, Hyper-V `vEthernet`,
   WSL, VMware/VirtualBox, USB tethering, Bluetooth, other VPNs, and any adapter
   plugged in or enabled **after** startup). Every permit filter is pinned to an
   immutable 64-bit `NET_LUID` (or kernel loopback flag `127.0.0.0/8`), never a
   wildcard adapter. Because WFP sublayers use veto semantics, no Windows Firewall
   allow rule, Group Policy allow rule, or third-party allow rule can pass packets
   through another network card.
2. **Windows Firewall (`MpsSvc`)** enabled with default outbound block on **all
   three profiles**, explicit outbound and inbound blocks on all non-upstream
   adapters, IPv6 block, and `SharedAccess` block. It saves each profile's original
   enabled/outbound state and the names of enabled local outbound allow rules in
   `runtime/kill-switch-state.json`, with an immutable initial baseline at
   `runtime/kill-switch-state.json.recovery`, then disables those allow rules in a
   batch. LAN has no exception. Runtime Exit covers all IPv4 through two `/1` routes.

Only WireGuard UDP to Main's actual IP/port on the single pinned physical adapter
LUID, loopback (`127.0.0.0/8`), the Windows DHCP service strictly on that same
pinned physical adapter, the upstream-bound relay (LUID-verified), and IPv4 over
Exit (or TCP + DNS 53 over `TorTun` when Tor is active) are allowed. During
endpoint discovery there are temporary DNS Client permissions on the bootstrap
Main adapter. They are removed before the final tunnel switch.

Before activation the app rejects any firewall profile with excluded interfaces,
local rules disabled, or orphan WFP/firewall rules without a recovery journal.
Check all three profiles if that warning appears.

Early startup failure restores the saved firewall settings and removes the WFP
sublayer automatically only after confirming that every tunnel service stopped.
Once Exit or TorTun can carry application traffic, failed verification keeps the
network locked in both WFP (weight-15 all-layer lockdown) and Windows Firewall.
Use **Bağlantıyı Kes** to deliberately restore normal access. If a tunnel survives
or restoration fails, protection and recovery records remain. App crashes, tunnel
loss and sleep/network changes do not intentionally restore internet access.
The relay ends with the app and cannot fall back to a physical interface.
Protection remains until an explicit disconnect. The UI audits effective profiles,
firewall services, rule scopes, and the live WFP sublayer/filter SHA-256
fingerprint every 5 seconds.

## Preferred recovery

Reopen the app and choose **Bağlantıyı Kes**. This stops Tor processes and removes Exit, Middle, Main and a
surviving `Main.dns` service before releasing protection, restores saved DNS and
firewall settings, reenables only previously enabled allow rules, then removes
owned rules and the journal. If a tunnel removal or firewall restoration fails, the
journal is kept and disconnect can be retried. Auxiliary DNS/route cleanup errors
do not prevent firewall restoration after the tunnel services have stopped. Do not delete `runtime/`.

From an Administrator PowerShell, the same operation is available without a UI:

```powershell
Set-Location 'C:\Path\To\WG-Multihop'
. .\Multihop.ps1
Load-MultihopSettings
Stop-MultihopConnection -RequireConfirmation $false -ShowError $false
```

`Disable-MultihopKillSwitch -StatePath '.\runtime\kill-switch-state.json'`
restores just the firewall and intentionally releases the kill switch. Use it
only after tunnel services are stopped; the normal disconnect also handles DNS,
routes and IPv6 protection.

## Missing journal

Connect rejects orphan protection until explicit disconnect. Disconnect removes
only this application's orphan rules if both recovery files are absent. It never
guesses the original profile defaults or reenables unrelated application rules;
without either recovery record those settings cannot be reconstructed reliably.
If only the main journal is missing or corrupt, disconnect restores from the
immutable baseline. Original allow rules that were subsequently deleted are
skipped; already enabled rules are not modified again.

Lockdown cannot be created without a valid recovery record. A named Windows mutex
covers both the journal check and firewall mutation, and also the entire recovery
transaction. A stale audit waiting behind disconnect rechecks the removed record
and cannot recreate the network block. Journal replacement is atomic; completion
is recorded before the recovery files are removed. Close older Multihop versions
before using the new build, because they do not participate in this transaction.
