$ErrorActionPreference = 'Stop'
. (Join-Path (Split-Path -Parent $PSScriptRoot) 'Multihop.ps1')

function Assert-Relay {
    param([bool]$Condition, [string]$Message)
    if (-not $Condition) { throw "FAIL: $Message" }
    Write-Host "PASS: $Message"
}

$testRoot = Join-Path ([IO.Path]::GetTempPath()) ('multihop-relay-' + [guid]::NewGuid())
New-Item -ItemType Directory -Path $testRoot | Out-Null
$script:MultihopDataRoot = $testRoot
Reset-MultihopSettingsDataRootPaths
$relay = $null; $server = $null; $client = $null; $rogue = $null
try {
    $loopbackIndex = (Get-NetIPInterface -AddressFamily IPv4 | Where-Object { $_.InterfaceAlias -like 'Loopback*' } | Select-Object -First 1).InterfaceIndex
    Assert-Relay ($loopbackIndex -gt 0) 'Loopback interface available for isolated UDP integration test'
    $server = [System.Net.Sockets.UdpClient]::new([System.Net.IPEndPoint]::new([System.Net.IPAddress]::Loopback, 0))
    $server.Client.ReceiveTimeout = 2000
    $relay = [MultihopMainOnlyRelay]::new('127.0.0.1', $loopbackIndex, '127.0.0.1', $server.Client.LocalEndPoint.Port)
    Assert-Relay ($relay.IsRunning -and $relay.BoundInterfaceIndex -eq $loopbackIndex) 'Native IP_UNICAST_IF binding is set and read back'
    $client = [System.Net.Sockets.UdpClient]::new([System.Net.IPEndPoint]::new([System.Net.IPAddress]::Loopback, $relay.ExitListenPort))
    $client.Client.ReceiveTimeout = 2000
    $payload = [Text.Encoding]::ASCII.GetBytes('encrypted-wireguard-test-payload')
    [void]$client.Send($payload, $payload.Length, [System.Net.IPEndPoint]::new([System.Net.IPAddress]::Loopback, $relay.LocalPort))
    $remote = [System.Net.IPEndPoint]::new([System.Net.IPAddress]::Any, 0)
    $received = $server.Receive([ref]$remote)
    Assert-Relay (([Convert]::ToBase64String($received)) -eq [Convert]::ToBase64String($payload)) 'Relay forwards encrypted payload without modification'
    Assert-Relay ($remote.Address.ToString() -eq '127.0.0.1') 'Remote server sees the source address bound to the selected interface'
    [void]$server.Send($received, $received.Length, $remote)
    $local = [System.Net.IPEndPoint]::new([System.Net.IPAddress]::Any, 0)
    $reply = $client.Receive([ref]$local)
    Assert-Relay (([Convert]::ToBase64String($reply)) -eq [Convert]::ToBase64String($payload)) 'Relay returns response to the configured Exit listen port'
    Assert-Relay ($relay.SentBytes -eq $payload.Length -and $relay.ReceivedBytes -eq $payload.Length) 'Relay records both directions'

    # Simulate Exit disappearing while the server still sends a reply.
    $client.Dispose()
    [void]$server.Send($payload, $payload.Length, $remote)
    Start-Sleep -Milliseconds 650
    Assert-Relay ($relay.IsRunning -and $relay.ReceivedBytes -ge (2 * $payload.Length)) 'Late UDP response to a closed Exit listener does not tear down the relay'
    $client = [System.Net.Sockets.UdpClient]::new([System.Net.IPEndPoint]::new([System.Net.IPAddress]::Loopback, $relay.ExitListenPort))
    $client.Client.ReceiveTimeout = 2000
    [void]$client.Send($payload, $payload.Length, [System.Net.IPEndPoint]::new([System.Net.IPAddress]::Loopback, $relay.LocalPort))
    $received = $server.Receive([ref]$remote)
    [void]$server.Send($received, $received.Length, $remote)
    $reply = $client.Receive([ref]$local)
    Assert-Relay ($reply.Length -eq $payload.Length) 'Restarted Exit can exchange data on the same loopback port'

    $previous = $relay
    $relay = $previous.RestartPinned($loopbackIndex)
    Assert-Relay (-not $previous.IsRunning -and $relay.IsRunning -and $relay.LocalPort -eq $previous.LocalPort -and
        $relay.TransportPort -eq $previous.TransportPort -and $relay.ExitListenPort -eq $previous.ExitListenPort -and
        $relay.BoundInterfaceIndex -eq $loopbackIndex) 'Test recovery preserves both loopback ports and the exact firewall transport port'
    [void]$client.Send($payload, $payload.Length, [System.Net.IPEndPoint]::new([System.Net.IPAddress]::Loopback, $relay.LocalPort))
    $received = $server.Receive([ref]$remote)
    [void]$server.Send($received, $received.Length, $remote)
    $reply = $client.Receive([ref]$local)
    Assert-Relay ($reply.Length -eq $payload.Length -and $remote.Port -eq $previous.TransportPort) 'Rebound pinned socket forwards both directions'

    $rogue = [System.Net.Sockets.UdpClient]::new([System.Net.IPEndPoint]::new([System.Net.IPAddress]::Loopback, 0))
    [void]$rogue.Send($payload, $payload.Length, [System.Net.IPEndPoint]::new([System.Net.IPAddress]::Loopback, $relay.LocalPort))
    $server.Client.ReceiveTimeout = 300
    $timedOut = $false
    try { $server.Receive([ref]$remote) | Out-Null }
    catch { $timedOut = $_.Exception.InnerException.SocketErrorCode -eq [System.Net.Sockets.SocketError]::TimedOut }
    Assert-Relay ($timedOut -and $relay.RejectedPackets -eq 1) 'Packets from another local port are rejected'
    $relay.Dispose()
    Assert-Relay (-not $relay.IsRunning -and $relay.BoundInterfaceIndex -eq 0) 'Stopped relay cannot silently fall back to another socket'
    [void]$client.Send($payload, $payload.Length, [System.Net.IPEndPoint]::new([System.Net.IPAddress]::Loopback, $relay.LocalPort))
    $timedOut = $false
    try { $server.Receive([ref]$remote) | Out-Null }
    catch { $timedOut = $_.Exception.InnerException.SocketErrorCode -eq [System.Net.Sockets.SocketError]::TimedOut }
    Assert-Relay $timedOut 'Remote server receives no packets after the relay is stopped'
    $relay.Dispose()
    Assert-Relay (-not $relay.IsRunning) 'Relay shutdown is idempotent'
    $invalidRejected = $false
    try { [MultihopMainOnlyRelay]::new('203.0.113.254', $loopbackIndex, '127.0.0.1', 51820).Dispose() }
    catch { $invalidRejected = $true }
    Assert-Relay $invalidRejected 'Unavailable Main source address fails instead of binding to Any'

    $configPath = Join-Path $testRoot 'Exit.conf'
    $original = "[Interface]`r`nPrivateKey = untouched`r`nAddress = 10.0.0.2/32`r`n# ListenPort = 1`r`nListenPort = 51820`r`n[Peer]`r`nPublicKey = public`r`nEndpoint = remote.example:1024`r`nAllowedIPs = 0.0.0.0/0, ::/0"
    [IO.File]::WriteAllText($configPath, $original)
    Set-MultihopRelayExitConfig -ConfigPath $configPath -RelayPort 53001 -ListenPort 53002
    $config = [IO.File]::ReadAllText($configPath)
    Assert-Relay ($config.Contains('Endpoint = 127.0.0.1:53001') -and -not $config.Contains('remote.example')) 'Runtime Exit cannot directly dial its remote server'
    Assert-Relay ($config.Contains('ListenPort = 53002') -and $config.Contains('# ListenPort = 1')) 'Exit listen port is fixed without changing commented lines'
    Assert-Relay ($config.Contains('AllowedIPs = 0.0.0.0/1, 128.0.0.0/1') -and -not $config.Contains('::/0')) 'Full IPv4 routes avoid the built-in /0 firewall while IPv6 stays blocked separately'
    Assert-Relay ($config.Contains('PrivateKey = untouched') -and $config.Contains('PublicKey = public')) 'Relay config preserves WireGuard keys'

    [IO.File]::WriteAllText($configPath, $original.Replace('ListenPort = 51820', "ListenPort = 51820`r`nListenPort = 51821"))
    $invalidRejected = $false
    try { Set-MultihopRelayExitConfig -ConfigPath $configPath -RelayPort 53001 -ListenPort 53002 } catch { $invalidRejected = $true }
    Assert-Relay $invalidRejected 'Ambiguous ListenPort configuration is rejected'

    # Check that loopback endpoint + bound relay + successful internet are all needed.
    function Test-WireGuardTunnelRunning { return $true }
    function Get-MultihopPeerStatus {
        param([string]$TunnelName)
        $endpoint = if ($TunnelName -eq 'Main') { '203.0.113.1:51820' } else { '127.0.0.1:53001' }
        return [pscustomobject]@{ Endpoint = $endpoint; EndpointIPv4 = $endpoint.Split(':')[0]; RecentHandshake = $true; HandshakeAgeSeconds = 10; ReceivedBytes = 5000; SentBytes = 2000 }
    }
    $script:mockRelay = [pscustomobject]@{
        IsRunning = $true; BoundInterfaceIndex = 10; MainInterfaceIndex = 10; MainAddress = '10.0.0.2'
        RemoteAddress = '203.0.113.2'; RemotePort = 1024; LocalPort = 53001; SentBytes = 5000; ReceivedBytes = 3000; LastError = ''
    }
    function Get-MultihopExitRelayStatus { return $script:mockRelay }
    function Get-NetIPAddress { return [pscustomobject]@{ IPAddress = '10.0.0.2'; InterfaceAlias = 'Main'; AddressState = 'Preferred' } }
    function Get-MultihopRouteForRemoteIPv4 {
        param([string]$RemoteIPv4Address)
        $alias = switch ($RemoteIPv4Address) { '203.0.113.1' { 'Ethernet' } '203.0.113.2' { 'Main' } default { 'Exit' } }
        return [pscustomobject]@{ InterfaceAlias = $alias }
    }
    $script:LastConnectivityCheck = [pscustomobject]@{ CheckedAt = Get-Date; PublicIPv4 = '203.0.113.2'; Ping = 'OK'; Dns = 'OK' }
    $statusState = Join-Path $testRoot 'runtime\kill-switch-state.json'
    New-Item -ItemType Directory -Path (Split-Path -Parent $statusState) -Force | Out-Null
    [IO.File]::WriteAllText($statusState, '{}')
    $auditFunction = (Get-Item Function:\Assert-MultihopKillSwitchPolicy).ScriptBlock
    function Assert-MultihopKillSwitchPolicy { return $true }
    Assert-Relay (Get-MultihopConnectionStatus).MainOnlyVerified 'Main-only status requires a bound relay, loopback Exit and working internet'
    $script:mockRelay.BoundInterfaceIndex = 4
    Assert-Relay (-not (Get-MultihopConnectionStatus).MainOnlyVerified) 'Relay on a physical interface cannot pass verification'
    $script:mockRelay.BoundInterfaceIndex = 10
    $script:mockRelay.IsRunning = $false
    Assert-Relay (-not (Get-MultihopConnectionStatus).MainOnlyVerified) 'Stopped relay cannot pass using old handshakes'
    $script:mockRelay.IsRunning = $true
    $script:LastConnectivityCheck.PublicIPv4 = 'Ölçülemedi'
    Assert-Relay (-not (Get-MultihopConnectionStatus).MainOnlyVerified) 'Failed internet test cannot produce Main-only success'
    $script:LastConnectivityCheck.PublicIPv4 = '203.0.113.2'
    $script:mockRelay.ReceivedBytes = 0
    Assert-Relay (-not (Get-MultihopConnectionStatus).MainOnlyVerified) 'One-way UDP forwarding cannot produce Main-only success'

    # Firewall tests capture arguments only; no system firewall changes are made.
    Set-Item Function:\Assert-MultihopKillSwitchPolicy -Value $auditFunction
    Remove-Item -LiteralPath $statusState
    . (Join-Path $PSScriptRoot 'Firewall.Mock.ps1')
    $statePath = Join-Path $testRoot 'relay-firewall.json'
    Enable-MultihopKillSwitch -MainEndpointIPv4Address '203.0.113.1' -StatePath $statePath -ProfileNames Private `
        | Out-Null
    Enable-MultihopExitTraffic -StatePath $statePath -ExitRelayStatus $script:mockRelay -MainInterfaceAlias Main -ExitInterfaceAlias Exit | Out-Null
    $allow = @($script:firewallRules | Where-Object { $_.DisplayName -like '*Main-only Exit Relay' })
    Assert-Relay ($allow.Count -eq 1 -and $allow[0].Protocol -eq 'UDP' -and $allow[0].Action -eq 'Allow' -and
        $allow[0].InterfaceAlias -eq 'Main' -and $allow[0].LocalAddress -eq '10.0.0.2' -and
        $allow[0].RemoteAddress -eq '203.0.113.2' -and $allow[0].RemotePort -eq '1024' -and
        $allow[0].Program -eq [Diagnostics.Process]::GetCurrentProcess().MainModule.FileName) 'Relay firewall permission is restricted to its process, Main source/interface and Exit UDP endpoint'
    $block = @($script:firewallRules | Where-Object { $_.DisplayName -like '*Block Exit Relay Outside Main' })
    Assert-Relay ($block.Count -eq 1 -and $block[0].Action -eq 'Block' -and $block[0].Protocol -eq 'UDP' -and
        ($block[0].InterfaceAlias -join ',') -eq 'Exit,Ethernet,Wi-Fi,Other VPN' -and
        $block[0].RemoteAddress -eq '203.0.113.2' -and $block[0].RemotePort -eq '1024' -and
        $block[0].Profile -eq 'Any' -and $block[0].Program -eq $allow[0].Program) 'Explicit block prevents the relay reaching Exit on other interfaces under any firewall profile'
    Disable-MultihopKillSwitch -StatePath $statePath | Out-Null
    $script:mockRelay.BoundInterfaceIndex = 4
    $invalidRejected = $false
    try {
        Enable-MultihopExitTraffic -StatePath $statePath -ExitRelayStatus $script:mockRelay -MainInterfaceAlias Main -ExitInterfaceAlias Exit | Out-Null
    } catch { $invalidRejected = $true }
    Assert-Relay ($invalidRejected -and $script:firewallRules.Count -eq 0) 'Wrong interface rejects Exit permission before changing firewall'

    # Crash recovery keeps the DNS-stage service config until the service is stopped.
    $dnsConfig = Join-Path $testRoot 'runtime\Main.dns.conf'
    New-Item -ItemType Directory -Path (Split-Path -Parent $dnsConfig) -Force | Out-Null
    [IO.File]::WriteAllText($dnsConfig, 'preserve-until-service-removal')
    function Test-WireGuardTunnelInstalled { param([string]$ConfigPath) return $ConfigPath -eq $dnsConfig }
    Start-MultihopConnection
    Assert-Relay (Test-Path -LiteralPath $dnsConfig) 'Repeated Connect preserves a surviving DNS-stage service config'
    function Test-MultihopAdministrator { return $true }
    $script:stoppedNames = @()
    function Uninstall-MultihopWireGuardTunnel {
        param([string]$WireGuardPath, [string]$ConfigPath)
        $script:stoppedNames += [IO.Path]::GetFileNameWithoutExtension($ConfigPath)
        return 'Mock service removed'
    }
    $stopped = Stop-MultihopConnection -RequireConfirmation $false -ShowError $false
    Assert-Relay ($stopped -and ($script:stoppedNames -join ',') -eq 'Exit,Middle,Main,Main.dns' -and
        -not (Test-Path -LiteralPath $dnsConfig)) 'Disconnect removes Exit, Middle, Main and surviving DNS-stage service before plaintext cleanup'
}
finally {
    foreach ($resource in @($relay, $server, $client, $rogue)) { if ($resource) { $resource.Dispose() } }
    if (-not ([IO.Path]::GetFullPath($testRoot)).StartsWith([IO.Path]::GetFullPath([IO.Path]::GetTempPath()), [StringComparison]::OrdinalIgnoreCase)) { throw 'Invalid test cleanup path' }
    Remove-Item -LiteralPath $testRoot -Recurse -Force
}
Write-Host 'All Multihop.Relay tests passed.'
