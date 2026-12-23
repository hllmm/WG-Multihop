$ErrorActionPreference = 'Stop'
. (Join-Path (Split-Path -Parent $PSScriptRoot) 'Multihop.ps1')
. (Join-Path $PSScriptRoot 'Firewall.Mock.ps1')
function Assert-Security {
    param([bool]$Condition, [string]$Message)
    if (-not $Condition) { throw "FAIL: $Message" }
    Write-Host "PASS: $Message"
}
function Assert-SecurityThrows {
    param([scriptblock]$Action, [string]$Message)
    $failed = $false
    try { & $Action | Out-Null } catch { $failed = $true }
    Assert-Security $failed $Message
}
$testRoot = Join-Path ([IO.Path]::GetTempPath()) ('multihop-security-' + [guid]::NewGuid())
New-Item -ItemType Directory -Path $testRoot | Out-Null
$statePath = Join-Path $testRoot 'runtime\kill-switch-state.json'
$prefix = Get-MultihopKillSwitchRulePrefix
$script:MultihopDataRoot = $testRoot
Reset-MultihopSettingsDataRootPaths
function Start-TestGuard {
    Enable-MultihopKillSwitch -MainEndpointIPv4Address '203.0.113.1' -MainEndpointPort 1024 `
        -WireGuardPath 'C:\Program Files\WireGuard\wireguard.exe' -StatePath $statePath -ProfileNames Private | Out-Null
}
try {
    $callsBefore = $script:FirewallCalls.Count
    Assert-SecurityThrows { Enable-MultihopKillSwitchLockdown $statePath } 'Missing journal cannot create lockdown'
    Assert-Security ($script:FirewallRules.Count -eq 0 -and $script:FirewallCalls.Count -eq $callsBefore) 'Missing journal never changes rules or profile policies'
    New-NetFirewallRule -Name 'Existing-App' -DisplayName 'Existing App' -Direction Outbound -Action Allow -Protocol Any -Profile Any -Enabled True
    New-NetFirewallRule -Name 'Existing-Disabled' -DisplayName 'Existing Disabled' -Direction Outbound -Action Allow -Protocol Any -Profile Any -Enabled False
    $callsBefore = $script:FirewallCalls.Count
    $script:FirewallProfiles.Public.DisabledInterfaceAliases = @('Wi-Fi')
    Assert-SecurityThrows { Start-TestGuard } 'Excluded physical interface blocks WG before activation'
    Assert-SecurityThrows { Enable-MultihopTorKillSwitch -UpstreamInterfaceAlias Ethernet -UpstreamIPv4Address 192.0.2.5 -StatePath $statePath } 'Tor also rejects excluded interfaces'
    $script:FirewallProfiles.Public.DisabledInterfaceAliases = $null
    $script:FirewallProfiles.Private.AllowLocalFirewallRules = 'False'
    Assert-SecurityThrows { Start-TestGuard } 'Policy ignoring local rules is rejected'
    Assert-Security ($script:FirewallCalls.Count -eq $callsBefore -and -not (Test-Path $statePath)) 'Coverage preflight leaves existing settings untouched'
    $script:FirewallProfiles.Private.AllowLocalFirewallRules = 'True'
    $script:FirewallProfiles.Domain.Enabled = 'False'
    $script:FirewallProfiles.Public.DefaultOutboundAction = 'Block'
    Start-TestGuard
    Assert-Security ((@($script:FirewallProfiles.Values | Where-Object { $_.Enabled -ne 'True' -or $_.DefaultOutboundAction -ne 'Block' })).Count -eq 0) 'All profiles protected, including an initially disabled profile'
    Assert-Security (($script:FirewallRules | Where-Object Name -eq 'Existing-App').Enabled -eq 'False') 'Existing outbound allow cannot bypass default block'
    Assert-Security (-not (@($script:FirewallRules | Where-Object DisplayName -like '*Allow LAN')).Count) 'LAN bypass is removed'
    Assert-Security ((Assert-MultihopKillSwitchPolicy $statePath) -eq $true) 'Effective policy and rule scopes audit successfully'
    $script:FirewallProfiles.Domain.DisabledInterfaceAliases = @('Ethernet')
    Assert-SecurityThrows { Assert-MultihopKillSwitchPolicy $statePath } 'New interface exclusion fails live audit even with default block'
    $script:FirewallProfiles.Domain.DisabledInterfaceAliases = $null
    $uniqueRules = $script:FirewallRules
    $script:FirewallRules += @($uniqueRules | Where-Object Name -eq "$prefix - Allow Main Endpoint")
    Assert-SecurityThrows { Assert-MultihopKillSwitchPolicy $statePath } 'Duplicate enabled rules cannot pass an indexed audit'
    $script:FirewallRules = $uniqueRules
    $script:FirewallServiceRunning = $false
    Assert-SecurityThrows { Assert-MultihopKillSwitchPolicy $statePath } 'Stopped firewall service cannot pass policy verification'
    $script:FirewallServiceRunning = $true
    $endpointRule = $script:FirewallRules | Where-Object Name -eq "$prefix - Allow Main Endpoint"
    Assert-Security ($endpointRule.Protocol -eq 'UDP' -and $endpointRule.RemotePort -eq '1024' -and $endpointRule.Program -like '*wireguard.exe') 'Physical endpoint permission limited to WireGuard UDP and actual endpoint port'
    foreach ($protocol in @('TCP', 'UDP', 'ICMP')) {
        $outside = $script:FirewallRules | Where-Object Name -eq "$prefix - Block Outside $protocol"
        Assert-Security ($outside.Action -eq 'Block' -and ($outside.InterfaceAlias -join ',') -eq 'Ethernet,Wi-Fi,Other VPN') "Explicit $protocol block prevents ordinary late allowances on existing adapters"
    }
    $udpBlock = $script:FirewallRules | Where-Object Name -eq "$prefix - Block Outside UDP"
    Assert-Security (($udpBlock.RemoteAddress -join ',') -eq '0.0.0.0-203.0.113.0,203.0.113.2-255.255.255.255' -and
        ($udpBlock.RemotePort -join ',') -eq '0-66,68-65535') 'Outside UDP block preserves Main transport and DHCP while covering DNS and QUIC'
    $dhcp = $script:FirewallRules | Where-Object Name -eq "$prefix - Allow DHCP"
    Assert-Security ($dhcp.LocalPort -eq '68' -and $dhcp.RemotePort -eq '67' -and $dhcp.Service -eq 'Dhcp') 'DHCP permission cannot be used by arbitrary applications'
    $dnsPath = Join-Path $testRoot 'Main.dns.conf'
    [IO.File]::WriteAllText($dnsPath, "[Interface]`r`nDNS = 1.1.1.1`r`n[Peer]`r`nEndpoint = 203.0.113.1:1024`r`nAllowedIPs = 0.0.0.0/0")
    Enable-MultihopBootstrapDns -StatePath $statePath -ConfigPath $dnsPath
    $dnsRules = @($script:FirewallRules | Where-Object Name -match 'Bootstrap DNS (UDP|TCP)$')
    Assert-Security ($dnsRules.Count -eq 2 -and @($dnsRules | Where-Object { $_.InterfaceAlias -ne 'Main.dns' -or $_.RemotePort -ne '53' -or $_.Service -ne 'Dnscache' }).Count -eq 0) 'Bootstrap permits DNS only through Main, with UDP and TCP fallback'
    $dohRule = @($script:FirewallRules | Where-Object Name -like '*Bootstrap DNS HTTPS')
    Assert-Security ($dohRule.Count -eq 1 -and $dohRule[0].Protocol -eq 'TCP' -and $dohRule[0].RemotePort -eq '443' -and
        $dohRule[0].InterfaceAlias -eq 'Main.dns' -and $dohRule[0].Service -eq 'Dnscache' -and
        $dohRule[0].Program -eq (Join-Path $env:SystemRoot 'System32\svchost.exe') -and
        ($dohRule[0].RemoteAddress -join ',') -eq '1.1.1.1') 'Encrypted-only Windows DNS can reach configured DoH resolver only through Main as DNS Client'
    Assert-Security ((Assert-MultihopKillSwitchPolicy $statePath) -eq $true) 'DoH bootstrap scope is included in the protection audit'
    $dohRule[0].RemoteAddress = @('Any')
    Assert-SecurityThrows { Assert-MultihopKillSwitchPolicy $statePath } 'Widened DoH resolver scope fails protection audit'
    $dohRule[0].RemoteAddress = @('1.1.1.1')
    foreach ($protocol in @('UDP', 'TCP', 'HTTPS')) { Remove-MultihopKillSwitchRule -StatePath $statePath -Suffix "Bootstrap DNS $protocol" }
    Assert-Security (@($script:FirewallRules | Where-Object Name -like '*Bootstrap DNS*').Count -eq 0) 'Bootstrap permissions removed before Main is restarted'
    $bootstrapState = Get-Content -LiteralPath $statePath -Raw | ConvertFrom-Json
    Assert-Security (@($bootstrapState.RequiredRuleNames + $bootstrapState.AllowedRuleNames | Where-Object { $_ -like '*Bootstrap DNS*' }).Count -eq 0) 'Bootstrap DNS cleanup removes DoH permissions from recovery journal as well'
    $relay = [pscustomobject]@{ IsRunning = $true; BoundInterfaceIndex = 10; MainInterfaceIndex = 10; MainAddress = '10.0.0.2'; RemoteAddress = '203.0.113.2'; RemotePort = 51820 }
    Enable-MultihopExitTraffic -StatePath $statePath -ExitRelayStatus $relay -MainInterfaceAlias Main -ExitInterfaceAlias Exit | Out-Null
    $exitRule = $script:FirewallRules | Where-Object Name -eq "$prefix - Allow Exit Tunnel"
    Assert-Security ($exitRule.InterfaceAlias -eq 'Exit' -and $exitRule.RemoteAddress -eq '0.0.0.0-255.255.255.255') 'All IPv4 application traffic allowed only on Exit'
    $exitRule.InterfaceAlias = @('Any')
    Assert-SecurityThrows { Assert-MultihopKillSwitchPolicy $statePath } 'Widened tunnel permission cannot pass protection verification'
    $exitRule.InterfaceAlias = @('Exit')
    New-NetFirewallRule -Name 'Late-App' -DisplayName 'Late App' -Direction Outbound -Action Allow -Protocol Any -Profile Any -Enabled True
    Assert-SecurityThrows { Assert-MultihopKillSwitchPolicy $statePath } 'A new application allowance is detected'
    function Test-WireGuardTunnelRunning { return $false }
    function Stop-MultihopExitRelay { }
    $status = Get-MultihopConnectionStatus
    $lockdown = $script:FirewallRules | Where-Object Name -eq "$prefix - Lockdown"
    Assert-Security (-not $status.ProtectionVerified -and $lockdown.Action -eq 'Block' -and $lockdown.RemoteAddress -eq 'Any') 'Live policy audit triggers lockdown covering IPv4 and IPv6'
    $lockdown.Action = 'Allow'; $lockdown.Enabled = 'False'; $lockdown.RemoteAddress = @('1.1.1.1')
    Enable-MultihopKillSwitchLockdown $statePath
    Assert-Security ($lockdown.Action -eq 'Block' -and $lockdown.Enabled -eq 'True' -and $lockdown.RemoteAddress -eq 'Any') 'Lockdown repairs an altered existing lockdown rule'
    $script:FirewallRules = @($script:FirewallRules | Where-Object Name -ne 'Late-App')
    $script:FirewallProfiles.Public.DefaultOutboundAction = 'Allow'
    Assert-SecurityThrows { Assert-MultihopKillSwitchPolicy $statePath } 'Changed profile policy is detected'
    $script:FirewallProfiles.Public.DefaultOutboundAction = 'Block'
    $script:FirewallFailRestore = 'Private'
    Assert-SecurityThrows { Disable-MultihopKillSwitch $statePath } 'Restoration failures are reported'
    Assert-Security ((Test-Path $statePath) -and @($script:FirewallRules | Where-Object Name -eq "$prefix - Lockdown").Count -eq 1) 'Failed recovery preserves journal and explicit lockdown'
    $script:FirewallFailRestore = ''
    Disable-MultihopKillSwitch $statePath | Out-Null
    Assert-Security (-not (Test-Path $statePath) -and $script:FirewallProfiles.Domain.Enabled -eq 'False' -and $script:FirewallProfiles.Public.DefaultOutboundAction -eq 'Block') 'Original enabled state and previously blocked policy restored'
    Assert-Security (($script:FirewallRules | Where-Object Name -eq 'Existing-App').Enabled -eq 'True' -and ($script:FirewallRules | Where-Object Name -eq 'Existing-Disabled').Enabled -eq 'False') 'Only previously enabled allow rules restored'
    Assert-Security (@($script:FirewallRules | Where-Object Name -like "$prefix*").Count -eq 0) 'Successful disconnect removes owned firewall rules'
    $script:FirewallForeignAllow = $true
    $callsBefore = $script:FirewallCalls.Count
    Assert-SecurityThrows { Start-TestGuard } 'Managed policy allowance rejects activation'
    Assert-Security (-not (Test-Path $statePath) -and $script:FirewallCalls.Count -eq $callsBefore) 'Unsupported managed policy is rejected before changing network settings'
    $script:FirewallForeignAllow = $false
    Disable-MultihopKillSwitch $statePath | Out-Null
    $script:FirewallFailRule = 'Allow DHCP'
    Assert-SecurityThrows { Start-TestGuard } 'Partial firewall rule creation rejects activation'
    Assert-Security (Test-Path $statePath) 'Partial activation keeps the complete restoration journal'
    $script:FirewallFailRule = ''
    Disable-MultihopKillSwitch $statePath | Out-Null
    Start-TestGuard
    $journal = [IO.File]::ReadAllText($statePath)
    Assert-SecurityThrows { Start-TestGuard } 'Repeated activation refuses to overwrite recovery state'
    Assert-SecurityThrows { Disable-MultihopKillSwitch -StatePath $statePath -ExpectedSessionId ([guid]::NewGuid()) } 'A stale setup rollback cannot release a different guard session'
    Assert-Security ($journal -ceq [IO.File]::ReadAllText($statePath)) 'Original recovery journal unchanged by a repeated Connect'
    # Simulate service failure during disconnect: release must never be called.
    function Test-MultihopAdministrator { return $true }
    function Refresh-MultihopMainWindow { }
    & {
        function Get-Service { [CmdletBinding()] param($Name) throw 'service query failed' }
        Assert-SecurityThrows { Test-WireGuardTunnelInstalled $script:settings.RuntimeExitConfigPath } 'Unknown service state cannot be treated as absent'
    }
    function Uninstall-MultihopWireGuardTunnel { throw 'service cannot stop' }
    function Disable-MultihopDnsLeakProtection { return 'DNS mock' }
    function Stop-MultihopExitRelay { }
    $stopped = Stop-MultihopConnection -RequireConfirmation $false -ShowError $false
    Assert-Security (-not $stopped -and (Test-Path $statePath) -and $script:FirewallProfiles.Private.DefaultOutboundAction -eq 'Block') 'Tunnel removal failure retains kill switch'
    function Uninstall-MultihopWireGuardTunnel { return 'service stopped' }
    function Disable-MultihopIPv6LeakBlock { throw 'IPv6 cleanup failed' }
    function Disable-MultihopMainEndpointBypassRoute { return 'route removed' }
    $stopped = Stop-MultihopConnection -RequireConfirmation $false -ShowError $false
    Assert-Security (-not $stopped -and -not (Test-Path $statePath) -and $script:FirewallProfiles.Private.DefaultOutboundAction -eq 'Allow') 'Auxiliary cleanup failure releases firewall once all tunnels are stopped'
    New-NetFirewallRule -Name "$prefix - Orphan" -DisplayName "$prefix - Orphan" -Direction Outbound -Action Block -Protocol Any -Profile Any -Enabled True
    Assert-SecurityThrows { Start-TestGuard } 'Orphan rules never silently discarded by Connect'
    $profileCallCount = $script:FirewallCalls.Count
    Disable-MultihopKillSwitch $statePath | Out-Null
    Assert-Security (@($script:FirewallRules | Where-Object Name -eq "$prefix - Orphan").Count -eq 0) 'Explicit disconnect removes only owned orphan rules'
    Assert-Security (@($script:FirewallCalls | Select-Object -Skip $profileCallCount | Where-Object { $_ -like 'Profile:*' -or $_ -like 'Enable:*' }).Count -eq 0) 'Orphan recovery never guesses profile settings or enables foreign rules'
    Start-TestGuard
    Assert-Security (Test-Path -LiteralPath "$statePath.recovery") 'Immutable recovery baseline saved before activation'
    Remove-Item -LiteralPath $statePath
    $activeRules = $script:FirewallRules
    $script:FirewallRules = @()
    Assert-SecurityThrows { Assert-MultihopKillSwitchPolicy $statePath } 'Empty recovery baseline cannot verify protection after journal and rule loss'
    $script:FirewallRules = @($activeRules | Where-Object Name -ne 'Existing-App')
    Disable-MultihopKillSwitch $statePath | Out-Null
    Assert-Security (-not (Test-Path "$statePath.recovery") -and @($script:FirewallRules | Where-Object Name -like "$prefix*").Count -eq 0) 'Backup restores protection after primary journal loss and deleted original rule'
    $callsBefore = $script:FirewallCalls.Count
    Assert-SecurityThrows { Enable-MultihopKillSwitchLockdown $statePath } 'Stale audit cannot recreate lockdown after completed disconnect'
    Assert-Security ($script:FirewallCalls.Count -eq $callsBefore) 'Stale audit leaves restored network untouched'
    Start-TestGuard
    Set-Content -LiteralPath $statePath -Value '{invalid json'
    Disable-MultihopKillSwitch $statePath | Out-Null
    Assert-Security (-not (Test-Path $statePath) -and -not (Test-Path "$statePath.recovery")) 'Corrupt mutable journal recovers from immutable baseline'
    [pscustomobject]@{ PrivateOutbound = 'Allow' } | ConvertTo-Json | Set-Content -LiteralPath $statePath
    Disable-MultihopKillSwitch $statePath | Out-Null
    Assert-Security (-not (Test-Path $statePath) -and $script:FirewallProfiles.Private.DefaultOutboundAction -eq 'Allow') 'Legacy recovery journal remains supported without reenabling unrelated rules'
    foreach ($bad in @('Table = off', 'PostUp = arbitrary', 'Table = 123')) {
        [IO.File]::WriteAllText($dnsPath, "[Interface]`r`n$bad`r`n[Peer]`r`nEndpoint = 203.0.113.1:1024`r`nAllowedIPs = 0.0.0.0/0")
        Assert-SecurityThrows { Assert-MultihopSafeTunnelConfig $dnsPath } "Unsafe config rejected: $bad"
    }
    [IO.File]::WriteAllText($dnsPath, "[Interface]`r`nTable = auto`r`n[Peer]`r`nEndpoint = 203.0.113.1:0`r`nAllowedIPs = 0.0.0.0/0")
    Assert-MultihopSafeTunnelConfig $dnsPath
    Assert-SecurityThrows { Get-MultihopWireGuardEndpoint $dnsPath } 'Invalid endpoint port rejected'
}
finally {
    # Test-created directory with a fixed absolute root; no live firewall is touched.
    Remove-Item -LiteralPath $testRoot -Recurse -Force
}
Write-Host 'All Multihop.Security tests passed.'
