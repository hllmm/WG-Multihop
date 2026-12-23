# Config storage and audit corrections

## Verified on 2026-11-01

Seven plaintext imports and historical backups were found under `imported/`.
Each revision was encrypted with CurrentUser DPAPI, decrypted again to verify
the exact bytes, then its plaintext source was removed. The recoverable copies
are in `imported/legacy-encrypted/`. The two selected encrypted imports were
verified as decryptable and their SHA-256 hashes remained unchanged.

Unused `runtime/staging/` copies and `runtime/Main.dns.conf` were removed after
checking that the journal was Active, Main and Exit were running and no bootstrap
tunnel service existed. Both active services remained running. Their two legacy
plaintext configs were retained because the running older application still
uses those service paths; access was restricted to the current user, SYSTEM
and Administrators.

All three active firewall profiles still had default outbound Block. There was
an IPv6 `::/0` route, so IPv6 was not disabled on the adapter. Two enabled outbound
firewall blocks covered the complete IPv6 range on all profiles. A direct IPv6
HTTPS probe failed with curl exit code 7. This is a bounded observation, not proof
that every possible traffic path is leak-free. Different ISP/exit ASNs, or one
successful DNS lookup through Exit, also cannot establish absence of all leaks.

## Changes

- On startup and before connection, private storage ACLs are restricted and any
  remaining legacy plaintext imports/backups are archived as verified encrypted
  copies without replacing selected imports.
- Each tunnel is installed from a `.conf.dpapi` file using machine-scope DPAPI
  and the tunnel-name description required by WireGuard. Machine scope permits
  SYSTEM to restart the service; restrictive file ACLs are required. This follows
  [WireGuard's service config format](https://git.zx2c4.com/wireguard-windows/about/docs/enterprise.md)
  and its [DPAPI description validation](https://git.zx2c4.com/wireguard-windows/tree/conf/dpapi/dpapi_windows.go).
- PrivateKey/PresharedKey lines are removed from the plaintext metadata before
  service installation. Staging is deleted after runtime generation and on errors;
  bootstrap configs are deleted after the bootstrap service is removed. Runtime
  metadata, encrypted service configs and known atomic-write temporaries are
  cleaned after tunnel removal.
- Legacy sharing-service recovery explicitly loads the .NET service assembly;
  its retry test exposed a missing type that could otherwise prevent completion.

Plaintext still exists briefly during setup, under restricted ACLs. A process
crash during that interval may leave restricted plaintext until startup or
disconnect cleanup. DPAPI does not defend against code running as the same user
or an administrator. Deletion does not securely erase SSD blocks or older backups.

## Findings that do not require weakening the firewall

The immutable `.recovery` baseline intentionally remains in Preparing while the
mutable journal advances to Active. They represent the same transaction at
different stages; the baseline is used if the mutable journal is lost or corrupt.

Persistent default outbound Block after an application crash is the intended
fail-closed behavior. Reopen the app and disconnect to recover; automatically
restoring unrestricted traffic on a crash would allow a leak.

Global profile defaults and temporary disabling of other outbound allow rules
are necessary for this design: those rules could otherwise bypass default block.
Application traffic, including update traffic, is allowed through the Exit
interface. This policy does not categorically block Windows Update or Store.

## Activate the new runtime format

Disconnect using the running older application, then choose its tray Exit action.
Launch the updated root `Multihop.exe` and reconnect. Until that transition, the
two active legacy runtime configs still contain private keys under restricted
ACLs until the transition completes.

Follow-up after the user's reconnect on 2026-11-01: Main and Exit were both
Running with service paths ending in `.conf.dpapi`. Both encrypted configs
decrypted correctly with their tunnel-name descriptions and their private keys
matched the selected encrypted imports. No key fields remained in the inspected
plaintext config/temporary files under imported/runtime; staging was absent.
Both service config ACLs passed and the effective firewall policy audit passed.
The live public IPv4 was `51.77.200.55`; the IPv6 HTTPS probe failed with curl
exit code 7. A separate service-restart resilience test was not performed.

The secret-storage tests exercise actual Windows DPAPI and ACLs, exact recovery
of archived revisions, collision failures, installer arguments, key removal,
failed installation and cleanup. Other suites mock VPN/firewall mutations;
packet capture and a live reconnect remain separate integration checks.
