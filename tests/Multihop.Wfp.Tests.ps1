#requires -Version 5.1
$ErrorActionPreference = 'Stop'
$repoRoot = Split-Path -Parent $PSScriptRoot
. (Join-Path $repoRoot 'Multihop.ps1')

function Assert-Wfp {
    param([bool]$Condition, [string]$Message)
    if (-not $Condition) { throw "FAIL: $Message" }
    Write-Host "PASS: $Message"
}

function Assert-WfpThrows {
    param([scriptblock]$Action, [string]$Message)
    $thrown = $false
    try { & $Action | Out-Null } catch { $thrown = $true }
    Assert-Wfp $thrown $Message
}

# 1. Real Windows x64 WFP ABI struct layout & read-only Win32 API checks (non-admin).
$layout = [MultihopWfpGuard]::ValidateStructLayouts()
Assert-Wfp ($layout['FWPM_FILTER0'] -eq 200 -and $layout['FWPM_FILTER0.action'] -eq 128 -and $layout['FWPM_FILTER0.rawContext'] -eq 152 -and $layout['FWPM_ACTION0'] -eq 20 -and $layout['FWPM_FILTER_CONDITION0'] -eq 40) 'WFP C# struct layouts match Windows 10/11 x64 SDK ABI exactly'

$realLoopLuid = [MultihopWfpGuard]::GetLoopbackLuid()
Assert-Wfp ($realLoopLuid -gt 0 -and ([MultihopWfpGuard]::GetInterfaceLuidByIndex(1) -eq $realLoopLuid)) "Real Win32 ConvertInterfaceIndexToLuid resolves loopback LUID ($realLoopLuid)"

$realNic = Get-NetIPInterface -AddressFamily IPv4 -ErrorAction Stop | Where-Object { $_.InterfaceAlias -notlike 'Loopback*' } | Select-Object -First 1
if ($realNic) {
    $luidByIdx = [MultihopWfpGuard]::GetInterfaceLuidByIndex([int]$realNic.InterfaceIndex)
    $luidByAlias = [MultihopWfpGuard]::GetInterfaceLuidByAlias([string]$realNic.InterfaceAlias)
    Assert-Wfp ($luidByIdx -gt 0 -and $luidByIdx -eq $luidByAlias) "Real Win32 LUID by index and alias match for '$($realNic.InterfaceAlias)' ($luidByIdx)"
}

$svchostBlob = [MultihopWfpGuard]::GetAppIdBlobBytes((Join-Path $env:SystemRoot 'System32\svchost.exe'))
$svchostStr = [Text.Encoding]::Unicode.GetString($svchostBlob).TrimEnd([char]0)
Assert-Wfp ($svchostStr -like '\device\*\windows\system32\svchost.exe' -and $svchostStr -ceq $svchostStr.ToLowerInvariant()) "Real FwpmGetAppIdFromFileName0 produces lowercase NT device path ($svchostStr)"

$sysBlob = [MultihopWfpGuard]::GetAppIdBlobBytes('System')
$sysStr = [Text.Encoding]::Unicode.GetString($sysBlob).TrimEnd([char]0)
Assert-Wfp ($sysBlob.Length -eq 14 -and $sysStr -ceq 'system') 'Kernel WSK System AppId produces exact lowercase UTF-16LE blob'

# Hard fail-closed check: Main endpoint without PhysicalLuid must throw.
$badPolicy = New-Object MultihopWfpPolicy
$badPolicy.SessionId = 'bad'
$badPolicy.Mode = 'Multihop'
$badPolicy.MainEndpointIPv4 = '203.0.113.1'
$badPolicy.MainEndpointPort = 51820
$badPolicy.WireGuardPath = 'C:\Program Files\WireGuard\wireguard.exe'
$badPolicy.PhysicalLuid = [uint64]0
Assert-WfpThrows { [MultihopWfpGuard]::BuildFilterSpecs($badPolicy) } 'BuildFilterSpecs rejects Main endpoint without pinned PhysicalLuid'

# 2. Real Socket LUID pinning on MultihopMainOnlyRelay & MultihopPinnedSocksRelay
$loopbackIdx = (Get-NetIPInterface -AddressFamily IPv4 | Where-Object { $_.InterfaceAlias -like 'Loopback*' } | Select-Object -First 1).InterfaceIndex
$udpRelay = [MultihopMainOnlyRelay]::new('127.0.0.1', $loopbackIdx, '127.0.0.1', 51820)
try {
    Assert-Wfp ($udpRelay.MainInterfaceLuid -eq $realLoopLuid -and $udpRelay.BoundInterfaceLuid -eq $realLoopLuid) 'Real MultihopMainOnlyRelay pins and exposes exact 64-bit interface LUID'
} finally { $udpRelay.Dispose() }

$physRoute = Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | Where-Object { $_.NextHop -ne '0.0.0.0' } | Sort-Object RouteMetric, InterfaceMetric | Select-Object -First 1
if ($physRoute) {
    $physAddr = Get-NetIPAddress -InterfaceIndex $physRoute.InterfaceIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object { $_.AddressState -eq 'Preferred' } | Select-Object -First 1
    if ($physAddr) {
        $expectedPhysLuid = [MultihopWfpGuard]::GetInterfaceLuidByIndex([int]$physRoute.InterfaceIndex)
        $socksRelay = [MultihopPinnedSocksRelay]::new($physAddr.IPAddress, [int]$physRoute.InterfaceIndex, [string]$physRoute.InterfaceAlias, ('A' * 64))
        try {
            Assert-Wfp ($socksRelay.UpstreamInterfaceLuid -eq $expectedPhysLuid -and $socksRelay.BoundInterfaceLuid -eq $expectedPhysLuid) 'Real MultihopPinnedSocksRelay pins and exposes exact 64-bit upstream LUID'
        } finally { $socksRelay.Dispose() }
    }
}

# 3. MultihopLeakSample secondary-NIC rejection (Main UDP and DHCP on wrong physical NIC MUST fail)
$leakSample = [MultihopLeakSample]::new('203.0.113.1', 51820)
$leakSample.AddAdapter(14, '02-AA-BB-CC-DD-EE')
$leakSample.AddAdapter(15, '02-AA-BB-CC-DD-EE')
$leakSample.SetMainInterface(14)
$now = [DateTime]::UtcNow
$sendFlag = 0x140000001L
$frame = New-Object byte[] 96
([byte[]](2,170,187,204,221,238,8,0,69)).CopyTo($frame, 6)
$frame[23] = 17
([byte[]](203,0,113,1,10,11,202,108)).CopyTo($frame, 30) # Main UDP 203.0.113.1:51820
$leakSample.Observe(14, $sendFlag, $now, $frame)
Assert-Wfp ($leakSample.MainPackets -eq 1 -and $leakSample.IPv4 -eq 0) 'LeakSample accepts Main UDP on pinned physical adapter 14'
$leakSample.Observe(15, $sendFlag, $now, $frame)
Assert-Wfp ($leakSample.MainPackets -eq 1 -and $leakSample.IPv4 -eq 1) 'LeakSample flags Main UDP sent on secondary adapter 15 as IPv4 leak'
([byte[]](255,255,255,255,0,68,0,67)).CopyTo($frame, 30) # Broadcast DHCP 68->67
$leakSample.Observe(14, $sendFlag, $now, $frame)
Assert-Wfp ($leakSample.IPv4 -eq 1 -and $leakSample.Other -eq 0) 'LeakSample accepts broadcast DHCP on pinned physical adapter 14'
$leakSample.Observe(15, $sendFlag, $now, $frame)
Assert-Wfp ($leakSample.Other -eq 1) 'LeakSample flags broadcast DHCP sent on secondary adapter 15 as unexpected multicast/broadcast'
([byte[]](192,168,1,1,0,68,0,67)).CopyTo($frame, 30) # Unicast DHCP renewal 68->67
$leakSample.Observe(14, $sendFlag, $now, $frame)
Assert-Wfp ($leakSample.IPv4 -eq 1) 'LeakSample accepts unicast DHCP renewal on pinned physical adapter 14'
$leakSample.Observe(15, $sendFlag, $now, $frame)
Assert-Wfp ($leakSample.IPv4 -eq 2) 'LeakSample flags unicast DHCP renewal sent on secondary adapter 15 as IPv4 leak'

# 4. Load isolated firewall + faithful WFP kernel model for full policy & lifecycle verification
. (Join-Path $PSScriptRoot 'Firewall.Mock.ps1')
function Get-MultihopTorRelayProgram { return 'C:\Test\Multihop.exe' }

function Assert-WfpFilterInvariants {
    param(
        [Parameter(Mandatory = $true)][object[]]$Filters,
        [Parameter(Mandatory = $true)][uint64[]]$AllowedLuids,
        [string]$Context
    )
    $allLayerCount = [MultihopWfpGuard]::GetAllLayerCount()
    $defaultBlocks = @($Filters | Where-Object { $_.Action -eq [MultihopWfpGuard]::FWP_ACTION_BLOCK -and $_.ConditionCount -eq 0 -and $_.Weight -eq 1 })
    $defaultLayers = @($defaultBlocks | Select-Object -ExpandProperty LayerKey -Unique)
    Assert-Wfp ($defaultLayers.Count -eq $allLayerCount) "[$Context] All $allLayerCount IPv4+IPv6 kernel layers have Weight-1 default-deny BLOCK"

    $permits = @($Filters | Where-Object { $_.Action -eq [MultihopWfpGuard]::FWP_ACTION_PERMIT })
    $unscoped = @($permits | Where-Object { (-not $_.IsLoopbackCondition) -and $_.InterfaceLuid -eq 0 })
    Assert-Wfp ($unscoped.Count -eq 0) "[$Context] Zero unscoped PERMIT filters exist (every permit is strictly loopback or LUID-pinned)"

    $loopPermits = @($permits | Where-Object { $_.IsLoopbackCondition })
    $badLoop = @($loopPermits | Where-Object {
        -not (($_.LocalAddressCidr -eq '127.0.0.0/8' -and $_.RemoteAddressCidr -eq '127.0.0.0/8') -or
              ($_.LocalAddressCidr -eq '::1/128' -and $_.RemoteAddressCidr -eq '::1/128'))
    })
    Assert-Wfp ($badLoop.Count -eq 0) "[$Context] Every loopback permit is strictly bound to 127.0.0.0/8 or ::1/128"

    $nonLoopPermits = @($permits | Where-Object { -not $_.IsLoopbackCondition })
    $rogueLuidPermits = @($nonLoopPermits | Where-Object { $AllowedLuids -notcontains [uint64]$_.InterfaceLuid })
    Assert-Wfp ($rogueLuidPermits.Count -eq 0) "[$Context] Zero non-loopback permits exist outside allowed LUIDs ($($AllowedLuids -join ','))"

    $ipv6NonLoopPermits = @($nonLoopPermits | Where-Object { $_.LayerName -like '*_V6' })
    Assert-Wfp ($ipv6NonLoopPermits.Count -eq 0) "[$Context] Zero non-loopback permits exist on any of the 7 IPv6 layers"

    # Secondary and future hot-plugged adapters MUST have ZERO permits
    $hotplugLuid = [uint64]0x0047000099998888
    $forbiddenLuids = @($script:MockLuidMap['Other VPN'], $script:MockLuidMap['vEthernet (Default Switch)'], $hotplugLuid) | Where-Object { $AllowedLuids -notcontains $_ }
    $leakedNicPermits = @($nonLoopPermits | Where-Object { $forbiddenLuids -contains [uint64]$_.InterfaceLuid })
    Assert-Wfp ($leakedNicPermits.Count -eq 0) "[$Context] Secondary, virtual (vEthernet) and future hot-plugged NICs have ZERO permits"
}

$testRoot = Join-Path ([IO.Path]::GetTempPath()) ('multihop-wfp-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $testRoot -Force | Out-Null
$statePath = Join-Path $testRoot 'runtime\kill-switch-state.json'
$prefix = Get-MultihopKillSwitchRulePrefix
$script:MultihopDataRoot = $testRoot
Reset-MultihopSettingsDataRootPaths

try {
    # 4a. Multihop on Wi-Fi (LUID 0x0047000000510000 > 2^53) -> proves exact 64-bit JSON string fidelity & single-NIC pinning
    $wifiLuid = $script:MockLuidMap['Wi-Fi']
    Enable-MultihopKillSwitch -MainEndpointIPv4Address '203.0.113.1' -MainEndpointPort 51820 `
        -WireGuardPath 'C:\Program Files\WireGuard\wireguard.exe' -StatePath $statePath `
        -PhysicalInterfaceAlias 'Wi-Fi' -PhysicalInterfaceIndex 66 -PhysicalNextHop '192.168.50.1' | Out-Null

    $savedJson = Get-Content -LiteralPath $statePath -Raw | ConvertFrom-Json
    Assert-Wfp ([uint64]::Parse([string]$savedJson.PhysicalInterfaceLuid) -eq $wifiLuid -and [string]$savedJson.WfpPolicy.PhysicalLuid -eq [string]$wifiLuid) "64-bit Wi-Fi LUID ($wifiLuid > 2^53) survives JSON round-trip bit-for-bit"

    $mainRule = $script:FirewallRules | Where-Object Name -eq "$prefix - Allow Main Endpoint"
    $dhcpRule = $script:FirewallRules | Where-Object Name -eq "$prefix - Allow DHCP"
    $loopRule = $script:FirewallRules | Where-Object Name -eq "$prefix - Allow Loopback"
    $nonUpOut = $script:FirewallRules | Where-Object Name -eq "$prefix - Block Non-Upstream Adapters"
    $nonUpIn  = $script:FirewallRules | Where-Object Name -eq "$prefix - Block Non-Upstream Adapters Inbound"
    Assert-Wfp (($mainRule.InterfaceAlias -join ',') -eq 'Wi-Fi' -and ($dhcpRule.InterfaceAlias -join ',') -eq 'Wi-Fi') 'WF Allow Main Endpoint and Allow DHCP are strictly pinned to Wi-Fi'
    Assert-Wfp ($loopRule.LocalAddress -eq '127.0.0.0/8' -and ($loopRule.RemoteAddress -join ',') -eq '127.0.0.0/8') 'WF Allow Loopback is strictly narrowed to 127.0.0.0/8'
    Assert-Wfp ($nonUpOut.Action -eq 'Block' -and $nonUpOut.Direction -eq 'Outbound' -and $nonUpOut.Protocol -eq 'Any' -and $nonUpOut.InterfaceAlias -contains 'Ethernet' -and $nonUpOut.InterfaceAlias -notcontains 'Wi-Fi') 'WF Outbound Any-protocol block seals all non-upstream adapters (Ethernet, Other VPN)'
    Assert-Wfp ($nonUpIn.Action -eq 'Block' -and $nonUpIn.Direction -eq 'Inbound' -and $nonUpIn.Protocol -eq 'Any' -and $nonUpIn.InterfaceAlias -contains 'Ethernet' -and $nonUpIn.InterfaceAlias -notcontains 'Wi-Fi') 'WF Inbound Any-protocol block seals all non-upstream adapters'

    Assert-WfpFilterInvariants -Filters $script:WfpState.Filters -AllowedLuids @($wifiLuid) -Context 'Multihop-Init-WiFi'
    Assert-Wfp ((Assert-MultihopKillSwitchPolicy $statePath) -eq $true) 'Initial Multihop WF + WFP dual-layer audit passes'

    # Verify Bootstrap DNS adds Main.dns LUID and cleanup revokes it automatically
    $dnsConf = Join-Path $testRoot 'Main.dns.conf'
    [IO.File]::WriteAllText($dnsConf, "[Interface]`r`nDNS = 1.1.1.1`r`n[Peer]`r`nEndpoint = 203.0.113.1:51820`r`nAllowedIPs = 0.0.0.0/0")
    Enable-MultihopBootstrapDns -StatePath $statePath -ConfigPath $dnsConf
    Assert-WfpFilterInvariants -Filters $script:WfpState.Filters -AllowedLuids @($wifiLuid, $script:MockLuidMap['Main.dns']) -Context 'Multihop-BootstrapDns'
    foreach ($proto in @('UDP', 'TCP', 'HTTPS')) { Remove-MultihopKillSwitchRule -StatePath $statePath -Suffix "Bootstrap DNS $proto" }
    Assert-WfpFilterInvariants -Filters $script:WfpState.Filters -AllowedLuids @($wifiLuid) -Context 'Multihop-PostBootstrapDns'

    # 4b. 3-hop Middle + Exit relays and Exit tunnel
    $midRelay = [pscustomobject]@{
        IsRunning = $true; MainInterfaceIndex = 77; BoundInterfaceIndex = 77
        MainInterfaceLuid = $script:MockLuidMap['Main']; BoundInterfaceLuid = $script:MockLuidMap['Main']
        MainAddress = '172.16.0.2'; RemoteAddress = '203.0.113.2'; RemotePort = 51820; TransportPort = 41001
    }
    Enable-MultihopExitTraffic -StatePath $statePath -ExitRelayStatus $midRelay -MainInterfaceAlias 'Main' -ExitInterfaceAlias 'Middle' -PrepareRelayOnly -RelayName Middle | Out-Null
    Assert-WfpFilterInvariants -Filters $script:WfpState.Filters -AllowedLuids @($wifiLuid, $script:MockLuidMap['Main']) -Context 'Multihop-3Hop-MiddleRelay'

    $exitRelay = [pscustomobject]@{
        IsRunning = $true; MainInterfaceIndex = 78; BoundInterfaceIndex = 78
        MainInterfaceLuid = $script:MockLuidMap['Middle']; BoundInterfaceLuid = $script:MockLuidMap['Middle']
        MainAddress = '172.17.0.2'; RemoteAddress = '203.0.113.3'; RemotePort = 51821; TransportPort = 41002
    }
    Enable-MultihopExitTraffic -StatePath $statePath -ExitRelayStatus $exitRelay -MainInterfaceAlias 'Middle' -ExitInterfaceAlias 'Exit' -PrepareRelayOnly -RelayName Exit | Out-Null
    Assert-WfpFilterInvariants -Filters $script:WfpState.Filters -AllowedLuids @($wifiLuid, $script:MockLuidMap['Main'], $script:MockLuidMap['Middle']) -Context 'Multihop-3Hop-ExitRelayOnly'

    # AutoTor Exit MTU Probe opens ONLY ICMPv4 1.1.1.1 on Exit (never ExitTunnelLuid)
    Add-MultihopKillSwitchRule -StatePath $statePath -Suffix 'Exit MTU probe' -Parameters @{
        Action = 'Allow'; Protocol = 'ICMPv4'; RemoteAddress = '1.1.1.1'; InterfaceAlias = 'Exit'; Program = 'C:\Test\Multihop.exe'
    }
    $probePermits = @($script:WfpState.Filters | Where-Object { $_.Action -eq [MultihopWfpGuard]::FWP_ACTION_PERMIT -and $_.InterfaceLuid -eq $script:MockLuidMap['Exit'] })
    Assert-Wfp ($probePermits.Count -gt 0 -and @($probePermits | Where-Object { $_.RemoteAddressCidr -ne '1.1.1.1/32' }).Count -eq 0) 'AutoTor Exit MTU probe restricts Exit WFP permits strictly to 1.1.1.1/32'
    Remove-MultihopKillSwitchRule -StatePath $statePath -Suffix 'Exit MTU probe'
    Assert-Wfp (@($script:WfpState.Filters | Where-Object { $_.Action -eq [MultihopWfpGuard]::FWP_ACTION_PERMIT -and $_.InterfaceLuid -eq $script:MockLuidMap['Exit'] }).Count -eq 0) 'Removing Exit MTU probe revokes Exit WFP probe permits'

    # Open Exit tunnel, then chain MultihopTor -> verify direct Exit app traffic is revoked & TorTun is TCP+UDP53 only
    Add-MultihopExitTunnelPermission -StatePath $statePath -ExitInterfaceAlias 'Exit'
    Assert-WfpFilterInvariants -Filters $script:WfpState.Filters -AllowedLuids @($wifiLuid, $script:MockLuidMap['Main'], $script:MockLuidMap['Middle'], $script:MockLuidMap['Exit']) -Context 'Multihop-3Hop-Active'

    Enable-MultihopTorUpstreamFirewall -StatePath $statePath -UpstreamInterfaceAlias 'Exit' -UpstreamIPv4Address '172.18.0.2' -RevokeDirectExitTunnel -UpstreamInterfaceIndex 79 | Out-Null
    Assert-Wfp (@($script:WfpState.Filters | Where-Object { $_.Name -like '*Allow Exit Tunnel*' }).Count -eq 0) 'MultihopTor revokes direct Exit Tunnel WFP permits'
    $nonPubBlocks = @($script:WfpState.Filters | Where-Object { $_.Action -eq [MultihopWfpGuard]::FWP_ACTION_BLOCK -and $_.Weight -eq 12 -and $_.InterfaceLuid -eq $script:MockLuidMap['Exit'] })
    Assert-Wfp ($nonPubBlocks.Count -eq 24) 'MultihopTor installs all 8 non-public IPv4 CIDR Weight-12 blocks across ALE/Transport/IP layers on Exit upstream'

    Add-MultihopTorTunnelPermissions -StatePath $statePath -TorInterfaceAlias 'TorTun' | Out-Null
    Assert-WfpFilterInvariants -Filters $script:WfpState.Filters -AllowedLuids @($wifiLuid, $script:MockLuidMap['Main'], $script:MockLuidMap['Middle'], $script:MockLuidMap['Exit'], $script:MockLuidMap['TorTun']) -Context 'MultihopTor-Active'
    $torTunTrans = @($script:WfpState.Filters | Where-Object { $_.Action -eq [MultihopWfpGuard]::FWP_ACTION_PERMIT -and $_.InterfaceLuid -eq $script:MockLuidMap['TorTun'] -and $_.LayerName -notlike '*IPPACKET*' })
    $badTorTun = @($torTunTrans | Where-Object { -not ($_.Protocol -eq 6 -or ($_.Protocol -eq 17 -and $_.RemotePort -eq 53)) })
    Assert-Wfp ($torTunTrans.Count -eq 7 -and $badTorTun.Count -eq 0) 'TorTun permits ONLY TCP and UDP port 53 (QUIC/WebRTC/ICMP/IPv6 blocked at kernel)'

    # Simulate TorTun interface recreation with a brand-new LUID during Tor leak test
    $newTorTunLuid = [uint64]0x0035000000999999
    $script:MockLuidMap['TorTun'] = $newTorTunLuid
    Update-MultihopTorTunWfpLuid -StatePath $statePath -TorInterfaceAlias 'TorTun'
    Assert-WfpFilterInvariants -Filters $script:WfpState.Filters -AllowedLuids @($wifiLuid, $script:MockLuidMap['Main'], $script:MockLuidMap['Middle'], $script:MockLuidMap['Exit'], $newTorTunLuid) -Context 'MultihopTor-NewTorTunLuid'
    Assert-Wfp ((Assert-MultihopKillSwitchPolicy $statePath) -eq $true) 'Audit passes after TorTun LUID refresh'
    $script:MockLuidMap['TorTun'] = [uint64]0x0035000000630000

    # Detach Tor -> restores Exit tunnel & removes TorUpstream/TorTun from WFP
    Remove-MultihopTorFirewallRules -StatePath $statePath -RestoreExitTunnel -ExitInterfaceAlias 'Exit' | Out-Null
    Assert-Wfp (@($script:WfpState.Filters | Where-Object { $_.Name -like '*Tor*' }).Count -eq 0 -and @($script:WfpState.Filters | Where-Object { $_.Name -like '*Allow Exit Tunnel*' }).Count -eq 6) 'Detaching Tor removes Tor WFP permits and restores Exit tunnel'

    # 4c. Live WFP tamper detection + Lockdown
    $savedFilters = @($script:WfpState.Filters)
    $script:WfpState.Filters = @($savedFilters | Select-Object -Skip 1)
    Assert-WfpThrows { Assert-MultihopKillSwitchPolicy $statePath } 'Deleting a single WFP filter fails live audit'
    $script:WfpState.Filters = $savedFilters

    $script:WfpState.DisabledFilterCount = 1
    Assert-WfpThrows { Assert-MultihopKillSwitchPolicy $statePath } 'Disabling a WFP filter fails live audit'
    $script:WfpState.DisabledFilterCount = 0

    $script:WfpState.SubLayerWeight = [uint16]100
    Assert-WfpThrows { Assert-MultihopKillSwitchPolicy $statePath } 'Lowering WFP sublayer weight fails live audit'
    $script:WfpState.SubLayerWeight = [uint16]65535

    $script:WfpState.SubLayerPresent = $false
    Assert-WfpThrows { Assert-MultihopKillSwitchPolicy $statePath } 'Removing WFP sublayer fails live audit'
    $script:WfpState.SubLayerPresent = $true

    Enable-MultihopKillSwitchLockdown -StatePath $statePath
    $lockFilters = @($script:WfpState.Filters)
    Assert-Wfp ($script:WfpState.LockdownActive -and $lockFilters.Count -eq 14 -and @($lockFilters | Where-Object { $_.Action -ne [MultihopWfpGuard]::FWP_ACTION_BLOCK -or $_.Weight -ne 15 -or $_.ConditionCount -ne 0 }).Count -eq 0) 'Lockdown enforces 14 Weight-15 0-condition kernel BLOCK filters with zero permits'

    Disable-MultihopKillSwitch -StatePath $statePath | Out-Null
    Assert-Wfp (-not $script:WfpState.ProviderPresent -and -not $script:WfpState.SubLayerPresent -and $script:WfpState.Filters.Count -eq 0) 'Disconnect removes WFP provider, sublayer and all kernel filters cleanly'

    # 4d. Standalone Tor (TorOnly) on Ethernet -> Wi-Fi / Other VPN / vEthernet / hot-plugged NICs completely blocked
    $ethLuid = $script:MockLuidMap['Ethernet']
    Enable-MultihopTorKillSwitch -UpstreamInterfaceAlias 'Ethernet' -UpstreamIPv4Address '192.0.2.55' -StatePath $statePath -UpstreamInterfaceIndex 55 -UpstreamNextHop '192.0.2.1' | Out-Null
    $torOutsideBlock = $script:FirewallRules | Where-Object Name -eq "$prefix - Block Tor Upstream Outside Upstream"
    Assert-Wfp ($torOutsideBlock.Action -eq 'Block' -and $torOutsideBlock.LocalAddress -eq 'Any' -and $torOutsideBlock.InterfaceAlias -contains 'Wi-Fi' -and $torOutsideBlock.InterfaceAlias -notcontains 'Ethernet') 'TorOnly blocks Multihop.exe on all non-upstream NICs regardless of LocalAddress'
    Assert-WfpFilterInvariants -Filters $script:WfpState.Filters -AllowedLuids @($ethLuid) -Context 'TorOnly-Bootstrap'

    Add-MultihopTorTunnelPermissions -StatePath $statePath -TorInterfaceAlias 'TorTun' | Out-Null
    Assert-WfpFilterInvariants -Filters $script:WfpState.Filters -AllowedLuids @($ethLuid, $script:MockLuidMap['TorTun']) -Context 'TorOnly-Active'
    Assert-Wfp ((Assert-MultihopKillSwitchPolicy $statePath) -eq $true) 'Standalone Tor dual-layer WF + WFP audit passes'

    Disable-MultihopKillSwitch -StatePath $statePath | Out-Null
    Assert-Wfp (-not $script:WfpState.ProviderPresent -and $script:WfpState.Filters.Count -eq 0) 'Standalone Tor disconnect cleans up WFP completely'

    # 4e. Orphan WFP sublayer detection & explicit cleanup
    $script:WfpState.SubLayerPresent = $true
    $script:WfpState.ProviderPresent = $true
    $callsBefore = $script:FirewallCalls.Count
    Assert-WfpThrows { Enable-MultihopKillSwitch -MainEndpointIPv4Address '203.0.113.1' -WireGuardPath 'C:\WireGuard\wireguard.exe' -StatePath $statePath } 'Orphan WFP sublayer blocks Multihop activation without mutating network'
    Assert-WfpThrows { Enable-MultihopTorKillSwitch -UpstreamInterfaceAlias 'Ethernet' -UpstreamIPv4Address '192.0.2.55' -StatePath $statePath } 'Orphan WFP sublayer blocks TorOnly activation without mutating network'
    Assert-Wfp ($script:FirewallCalls.Count -eq $callsBefore) 'Orphan WFP rejection performs zero firewall/WFP mutations'
    Disable-MultihopKillSwitch -StatePath $statePath | Out-Null
    Assert-Wfp (-not $script:WfpState.SubLayerPresent -and -not $script:WfpState.ProviderPresent) 'Explicit Disconnect cleans up orphan WFP state safely'
}
finally {
    $actual = [IO.Path]::GetFullPath($testRoot)
    if (-not $actual.StartsWith([IO.Path]::GetFullPath([IO.Path]::GetTempPath()).TrimEnd('\') + '\multihop-wfp-', [StringComparison]::OrdinalIgnoreCase)) { throw 'Unsafe test cleanup path' }
    if (Test-Path -LiteralPath $actual) { Remove-Item -LiteralPath $actual -Recurse -Force }
}
Write-Host 'All Multihop.Wfp tests passed.'
