# Test-only service/route/relay model. Firewall cmdlets are replaced separately.
    $script:MockInstalled = @{}
    $script:MockOperations = @()
    $script:FirewallSharingRunning = $true
    function Test-MultihopAdministrator { return $true }
    function Test-WireGuardTunnelInstalled { param($ConfigPath) return $script:MockInstalled.ContainsKey((Get-WireGuardTunnelName $ConfigPath)) }
    function Test-WireGuardTunnelRunning { param($ConfigPath) return Test-WireGuardTunnelInstalled $ConfigPath }
    function Install-MultihopWireGuardTunnel {
        param($WireGuardPath, $ConfigPath)
        $name = Get-WireGuardTunnelName $ConfigPath
        $runtime = [IO.File]::ReadAllText($ConfigPath)
        if ($runtime -match '(?m)^Address\s*=.*:' -and $runtime -match '(?m)^MTU\s*=\s*(\d+)' -and [int]$Matches[1] -lt 1280) {
            throw 'Windows rejects an IPv6 interface MTU below 1280'
        }
        if ($name -eq 'Main' -and @($script:FirewallRules | Where-Object Name -like '*Bootstrap DNS*').Count -gt 0) {
            throw 'Bootstrap permissions survived the DNS phase'
        }
        $script:MockOperations += "Start:$name"
        $script:MockInstalled[$name] = $true
        if ($script:settings.FailInstallName -eq $name) { throw 'forced named install failure' }
        if ($script:settings.FailInstall) { throw 'installer timed out after service creation' }
    }
    function Uninstall-MultihopWireGuardTunnel {
        param($WireGuardPath, $ConfigPath)
        $name = Get-WireGuardTunnelName $ConfigPath
        $script:MockOperations += "Stop:$name"
        if ($script:settings.FailUninstallName -eq $name -and $script:MockInstalled.ContainsKey($name)) { throw 'forced named uninstall failure' }
        $script:MockInstalled.Remove($name)
        return 'mock tunnel removed'
    }
    function Enable-MultihopMainEndpointBypassRoute { return 'mock physical route' }
    function Disable-MultihopMainEndpointBypassRoute { return 'mock route restored' }
    function Clear-MultihopTunnelDnsServers { return 'mock DNS reset' }
    function Enable-MultihopDnsLeakProtection { return 'mock DNS guard' }
    function Disable-MultihopDnsLeakProtection { return 'mock DNS restored' }
    function Clear-DnsClientCache { }
    function Get-NetIPAddress {
        [CmdletBinding()] param($InterfaceAlias, $InterfaceIndex, $AddressFamily)
        $middle = $InterfaceAlias -eq 'Middle' -or $InterfaceIndex -eq 78
        [pscustomobject]@{ InterfaceAlias = $(if ($middle) { 'Middle' } else { 'Main' }); InterfaceIndex = $(if ($middle) { 78 } else { 77 }); IPAddress = $(if ($middle) { '172.17.0.2' } else { '172.16.0.2' }); AddressState = 'Preferred'; SkipAsSource = $false }
    }
    function Find-NetRoute {
        [CmdletBinding()] param($RemoteIPAddress, $InterfaceIndex)
        if (($InterfaceIndex -eq 77 -and $script:settings.PendingRoute -eq 'Main') -or
            ($InterfaceIndex -eq 78 -and $script:settings.PendingRoute -eq 'Middle')) { throw 'Route pending' }
        $alias = if ($script:MockInstalled.ContainsKey('Main.dns')) { 'Main.dns' } elseif ($InterfaceIndex -eq 77) { 'Main' } elseif ($InterfaceIndex -eq 78) { 'Middle' } elseif ($InterfaceIndex -eq 55 -or $RemoteIPAddress -eq '203.0.113.1') { 'Ethernet' } else { 'Exit' }
        [pscustomobject]@{ InterfaceAlias = $alias; InterfaceIndex = $(if ($alias -eq 'Ethernet') { 55 } else { $InterfaceIndex }) }
    }
    function Get-NetRoute {
        [CmdletBinding()] param($AddressFamily, $InterfaceAlias, $DestinationPrefix, $PolicyStore)
        if ($DestinationPrefix -eq '0.0.0.0/0') { return [pscustomobject]@{ InterfaceAlias = 'Ethernet'; InterfaceIndex = 55; NextHop = '192.0.2.1'; RouteMetric = 1; InterfaceMetric = 25 } }
        foreach ($prefix in @('0.0.0.0/1', '128.0.0.0/1')) { [pscustomobject]@{ InterfaceAlias = 'Exit'; DestinationPrefix = $prefix } }
    }
    function Start-MultihopExitRelay {
        param($MainConfigPath, $ExitConfigPath, $ExitIPv4Address, $ExitPort, $RelayName = 'Exit', $AllowedIPsValue = '0.0.0.0/1, 128.0.0.0/1')
        $address = Get-NetIPAddress -InterfaceAlias (Get-WireGuardTunnelName $MainConfigPath)
        $port = if ($RelayName -eq 'Middle') { 53100 } else { 53000 }
        Set-MultihopRelayExitConfig -ConfigPath $ExitConfigPath -RelayPort $port -ListenPort ($port + 1) -AllowedIPsValue $AllowedIPsValue
        $relay = [pscustomobject]@{ IsRunning = $true; MainAddress = $address.IPAddress; MainInterfaceIndex = $address.InterfaceIndex; BoundInterfaceIndex = $address.InterfaceIndex; RemoteAddress = $ExitIPv4Address; RemotePort = $ExitPort; LocalPort = $port; TransportPort = ($port + 1000); SentBytes = 1000; ReceivedBytes = 1000; LastError = '' }
        $relay | Add-Member -MemberType ScriptMethod -Name Dispose -Value { $this.IsRunning = $false }
        Set-Variable -Name "${RelayName}Relay" -Scope Script -Value $relay
        $script:MockOperations += "Relay:$RelayName"
        return 'mock relay bound to upstream'
    }
    function Invoke-MultihopWgShow {
        param($TunnelName, $Field)
        switch ($Field) {
            'latest-handshakes' { "peer`t$([DateTimeOffset]::UtcNow.ToUnixTimeSeconds())" }
            'transfer' { "peer`t1000`t1000" }
            'endpoints' { if ($TunnelName -eq 'Main') { "peer`t203.0.113.1:2408" } elseif ($TunnelName -eq 'Middle') { "peer`t127.0.0.1:53100" } else { "peer`t127.0.0.1:53000" } }
        }
    }
    function Test-MultihopInternetPing { return $true }
    function Measure-MultihopMtu {
        param([int[]]$Sizes)
        $counts = @{}
        foreach ($size in $Sizes) {
            $counts[$size] = if ($script:settings.LossAbove -and $size -gt $script:settings.LossAbove) { 2 } else { 3 }
        }
        return $counts
    }
    function Set-NetIPInterface {
        [CmdletBinding()] param($InterfaceAlias, $AddressFamily, $PolicyStore, $NlMtuBytes)
        if ($InterfaceAlias -ne 'Exit' -or $AddressFamily -ne 'IPv4' -or $PolicyStore -ne 'ActiveStore') { throw 'Wrong MTU scope' }
        $script:MockOperations += "Mtu:$NlMtuBytes"
    }
    function Resolve-MultihopIPv4Address {
        param($HostName)
        if (Test-MultihopIPv4Address $HostName) { return $HostName }
        if ($HostName -in @('exit.example.test', 'middle.example.test')) {
            $dohRule = @($script:FirewallRules | Where-Object {
                $_.Protocol -eq 'TCP' -and $_.RemotePort -eq '443' -and $_.Service -eq 'Dnscache' -and
                $_.InterfaceAlias -eq 'Main.dns' -and ($_.RemoteAddress -join ',') -eq '1.1.1.1'
            })
            if (-not $script:MockInstalled.ContainsKey('Main.dns') -or $dohRule.Count -ne 1) {
                throw 'Encrypted-only DNS cannot resolve Exit without a scoped DoH permission on Main'
            }
        }
        return '192.0.2.5'
    }
    function Invoke-RestMethod {
        if ($script:settings.FailPublicIp) { throw 'forced verification failure' }
        return '192.0.2.9'
    }
