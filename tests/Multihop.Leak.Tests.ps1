#requires -Version 5.1
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
. (Join-Path $root 'Multihop.ps1')
. (Join-Path $PSScriptRoot 'Firewall.Mock.ps1')
function Assert-Leak([bool]$ok, [string]$message) {
    if (-not $ok) { throw "FAIL: $message" }
    Write-Host "PASS: $message"
}

# Real packet classifier, synthetic Ethernet frames only. No admin rights required.
$sample = [MultihopLeakSample]::new('203.0.113.1',51820)
$sample.AddAdapter(14,'02-AA-BB-CC-DD-EE')
$time = [DateTime]::UtcNow
$send = 0x140000001L
$bytes = New-Object byte[] 96
([byte[]](2,170,187,204,221,238,8,0,69)).CopyTo($bytes,6)
$bytes[23] = 17
([byte[]](203,0,113,1,10,11,202,108)).CopyTo($bytes,30)
$sample.Observe(14,$send,$time,$bytes)
Assert-Leak ($sample.MainPackets -eq 1 -and $sample.IPv4 -eq 0) 'Exact Main UDP transport is the positive control'
$bytes[33] = 2
$sample.Observe(14,0x240000001L,$time,$bytes)
$sample.Observe(14,($send -bor 0x10000000000L),$time,$bytes)
Assert-Leak ($sample.IPv4 -eq 0) 'Incoming and dropped packets are excluded'
$sample.Observe(14,$send,$time,$bytes)
$bytes[33] = 1
$bytes[37] = 109
$sample.Observe(14,$send,$time,$bytes)
Assert-Leak ($sample.IPv4 -eq 2) 'Different destination or port is outside the Main exception'
$bytes[36] = 0
$bytes[37] = 53
$sample.Observe(14,$send,$time,$bytes)
$bytes[23] = 6
$sample.Observe(14,$send,$time,$bytes)
Assert-Leak ($sample.Dns -eq 2 -and $sample.IPv4 -eq 4) 'TCP and UDP DNS are detected'
$bytes[23] = 17
([byte[]](0,68,0,67)).CopyTo($bytes,34)
$sample.Observe(14,$send,$time,$bytes)
Assert-Leak ($sample.IPv4 -eq 4) 'DHCP renewal does not fail the test'
([byte[]](134,221,96)).CopyTo($bytes,12)
$bytes[20] = 6
$bytes[38] = 38
$sample.Observe(14,$send,$time,$bytes)
Assert-Leak ($sample.IPv6 -eq 1) 'Global IPv6 packet is counted'
$sample.Observe(14,$send,$time,[byte[]](0,0))
$sample.Observe(55,$send,$time,$bytes)
Assert-Leak ($sample.Unsupported -eq 2) 'Unknown adapter or truncated header prevents a pass'

# Standalone Tor can only exempt TCP streams actually opened by the relay.
$torFrames = [MultihopLeakSample]::new('',0)
$torFrames.AddAdapter(14,'02-AA-BB-CC-DD-EE')
$torFrames.AddAdapter(15,'02-AA-BB-CC-DD-EE')
$torFrames.SetTorFlows(14,@('192.0.2.55:2571>203.0.113.1:443'))
$bytes = New-Object byte[] 96
([byte[]](2,170,187,204,221,238,8,0,69)).CopyTo($bytes,6)
$bytes[23] = 6
([byte[]](192,0,2,55,203,0,113,1,10,11,1,187)).CopyTo($bytes,26)
$torFrames.Observe(14,$send,$time,$bytes)
Assert-Leak ($torFrames.MainPackets -eq 1 -and -not $torFrames.IPv4) 'Exact relay TCP flow on its physical NIC is expected'
$torFrames.Observe(15,$send,$time,$bytes)
foreach ($offset in 23,29,33,35,37) {
    $bytes[$offset]++
    $torFrames.Observe(14,$send,$time,$bytes)
    $bytes[$offset]--
}
Assert-Leak ($torFrames.IPv4 -eq 6 -and $torFrames.MainPackets -eq 1) 'Wrong NIC, protocol, source, destination or either port counts as unexpected traffic'

& {
    function Invoke-MultihopNativeCommand {
        param($FilePath,$Arguments)
        if ($FilePath -ne (Join-Path ([Environment]::SystemDirectory) 'curl.exe') -or $Arguments[0] -ne '-q' -or
            '--noproxy' -notin $Arguments -or '--resolve' -notin $Arguments) { throw 'probe isolation missing' }
        [pscustomobject]@{ Output=$response; ExitCode=35 }
    }
    $response = '000/0.000000/0.000000'
    Assert-Leak (-not (Test-MultihopTorLeakHttps NoTun)) 'No handshake reported when blocked'
    $response = '000/0.001000/0.000000'
    Assert-Leak ((Test-MultihopTorLeakHttps NoTun) -and -not (Test-MultihopTorLeakHttps Offline)) 'TCP handshake alone matters after TUN removal, local proxy handshake does not count'
    $response = '301/0.001000/0.512000'
    Assert-Leak (Test-MultihopTorLeakHttps Offline) 'HTTPS during a Tor outage indicates a bypass'
}

# Exercise real policy checks and service sequencing against isolated doubles.
$testRoot = Join-Path $env:TEMP ('multihop-leak-' + [guid]::NewGuid().ToString('N'))
$script:MultihopDataRoot = $testRoot
Reset-MultihopSettingsDataRootPaths
$dir = Join-Path $testRoot runtime
$statePath = Join-Path $dir 'kill-switch-state.json'
function Test-MultihopAdministrator { $true }
function Get-MultihopConnectionStatus { [pscustomobject]@{ MainOnlyVerified=$true; ProtectionVerified=$true } }
function Get-MultihopPeerStatus { [pscustomobject]@{ Endpoint='203.0.113.1:51820' } }
function Get-MultihopLeakAdapters { [pscustomobject]@{ Name='Ethernet'; ifIndex=14; MacAddress='02-AA-BB-CC-DD-EE' } }
function Get-NetRoute {
    param($AddressFamily)
    if ($AddressFamily -eq 'IPv4') {
        foreach ($prefix in '0.0.0.0/1','128.0.0.0/1') { [pscustomobject]@{DestinationPrefix=$prefix;InterfaceAlias='Exit'} }
    }
    elseif ($script:scenario -ne 'NoV6') { [pscustomobject]@{DestinationPrefix='::/0';InterfaceIndex=14} }
}
function Get-NetAdapter {
    param($Name,[switch]$IncludeHidden)
    $guid = if ($script:scenario -eq 'ChangedAdapter' -and 'up-Middle' -in $script:events) { [guid]::NewGuid() } else { $script:adapterId }
    [pscustomobject]@{Name=$Name; InterfaceGuid=$guid; ifIndex=$(if ($Name -eq 'Middle'){22}else{23}); HardwareInterface=$false; Status='Up'}
}
function Get-NetIPAddress {
    param($InterfaceIndex)
    [pscustomobject]@{InterfaceAlias=$(if ($InterfaceIndex -eq 22){'Middle'}else{'Main'}); IPAddress='10.0.0.1'; AddressState='Preferred'}
}
function Find-NetRoute {
    param($InterfaceIndex)
    [pscustomobject]@{InterfaceAlias=$(if ($InterfaceIndex -eq 22){'Middle'}elseif ($InterfaceIndex -eq 23){'Main'}else{'Exit'})}
}
function New-LeakRelayDouble($index) {
    $relay = [pscustomobject]@{ IsRunning=$true; BoundInterfaceIndex=$index; MainAddress='10.0.0.1'; RemoteAddress='203.0.113.2' }
    $relay | Add-Member ScriptMethod RestartPinned { param($verifiedIndex)
        if ($verifiedIndex -ne $this.BoundInterfaceIndex) { throw 'unexpected adapter' }
        $script:rebinds++
        return $this
    }
    $relay | Add-Member ScriptMethod Dispose { $this.IsRunning=$false }
    return $relay
}
function New-NetEventSession {
    param($Name,$LocalFilePath)
    if ($script:scenario -eq 'Existing') { throw 'already running' }
    $script:owned = $Name
    [IO.File]::WriteAllText($LocalFilePath, 'temporary')
}
function Add-NetEventPacketCaptureProvider { }
function Add-NetEventNetworkAdapter { }
function Start-NetEventSession { $script:events += 'capture' }
function Stop-NetEventSession { param($Name) if ($Name -ne $script:owned) { throw 'foreign session' }; $script:events += 'stop' }
function Remove-NetEventSession { param($Name) if ($Name -ne $script:owned) { throw 'foreign session' }; $script:events += 'remove' }
function Test-MultihopLeakIPv4 {
    $script:attempts++
    if ($script:scenario -eq 'Slow') { return ($script:attempts -gt 4) }
    return $true
}
function Get-MultihopLeakProbes {
    $up = -not $script:down
    if (-not $up -and $script:scenario -eq 'ProbeError') { throw 'unexpected socket error' }
    [pscustomobject]@{IPv4=$up; DNS=($up -or $script:scenario -eq 'Bypass'); WindowsDNS=($up -or $script:scenario -eq 'Resolver'); IPv6=$false}
}
function Read-MultihopLeakTrace {
    $result = [MultihopLeakSample]::new('203.0.113.1',51820)
    if ($script:scenario -ne 'Empty') {
        $result.MainPackets = 3
        $result.FirstMainUtc = [DateTime]::UtcNow.AddMinutes(-1)
        $result.LastMainUtc = [DateTime]::UtcNow.AddMinutes(1)
    }
    if ($script:scenario -eq 'IPv6') { $result.IPv6 = 1 }
    if ($script:scenario -eq 'ParseError') { throw 'broken capture' }
    return $result
}
function Get-WireGuardTunnelService {
    param($ConfigPath)
    $name = Get-WireGuardTunnelName $ConfigPath
    $s = [pscustomobject]@{ ServiceName=('WireGuardTunnel$' + $name); Hop=$name; Status='Running' }
    $s | Add-Member ScriptMethod Stop {
        $script:events += "down-$($this.Hop)"
        $script:down = $true
        $this.Status = 'Stopped'
    }
    $s | Add-Member ScriptMethod Refresh {}
    $s | Add-Member ScriptMethod WaitForStatus {param($expected,$timeout) if ($this.Status -ne [string]$expected) { throw 'service timeout' } }
    $s | Add-Member ScriptMethod Start {
        $script:events += "up-$($this.Hop)"
        if ($script:scenario -eq 'Restart') { throw 'restart failure' }
        $script:down = $false
        $this.Status = 'Running'
    }
    return $s
}
try {
    foreach ($scenario in 'Normal','Slow','Empty','NoV6','Existing','ParseError','ProbeError','Restart','ChangedAdapter','Bypass','Resolver','IPv6') {
        $script:adapterId = [guid]::NewGuid()
        $script:attempts = 0
        $script:rebinds = 0
        $script:settings.WaitSeconds = 1
        $script:ExitRelay = New-LeakRelayDouble 22
        $script:MiddleRelay = New-LeakRelayDouble 23
        $script:down = $false
        $script:events = @()
        $script:settings.MiddleEnabled = $true
        Enable-MultihopKillSwitch -MainEndpointIPv4Address '203.0.113.1' -StatePath $statePath -WireGuardPath 'C:\Mock\wg.exe' | Out-Null
        $result = Invoke-MultihopLeakTest
        $expected = if ($scenario -in 'Normal','Slow') { 'GEÇTİ' } elseif ($scenario -in 'Bypass','Resolver','IPv6') { 'KALDI' } else { 'EKSİK ÖLÇÜM' }
        Assert-Leak ($result.Verdict -eq $expected) "$scenario verdict $($result.Text)"
        if ($scenario -eq 'Normal') {
            Assert-Leak (($script:events -join ',') -eq 'capture,down-Exit,up-Exit,down-Middle,up-Middle,down-Main,up-Main,stop,remove') 'Each service restarts before the next stop'
        }
        if ($scenario -eq 'Normal') { Assert-Leak ($script:rebinds -eq 2) 'Rebind downstream relays only after Main and Middle return' }
        if ($scenario -eq 'ChangedAdapter') { Assert-Leak ($script:rebinds -eq 0) 'Changed tunnel identity prevents rebind' }
        if ($scenario -eq 'Restart') { Assert-Leak ($result.Text -match 'son Main karşılaştırması yapılmadı') 'Interrupted test does not blame missing Main packets' }
        if ($scenario -eq 'Existing') { Assert-Leak ($script:events.Count -eq 0) 'Existing session stays untouched' }
        if ($scenario -eq 'ProbeError') { Assert-Leak (-not $script:down) 'Probe error still restarts the service' }
        $locked = @($script:FirewallRules | Where-Object Name -like '* - Lockdown').Count -eq 1
        Assert-Leak ($locked -eq ($scenario -in 'ProbeError','Restart','ChangedAdapter','Bypass','Resolver','IPv6')) "$scenario correct lockdown decision"
        Assert-Leak ((Test-Path $statePath) -and (Test-Path (Join-Path $dir 'last-leak-test.txt')) -and
            @(Get-ChildItem $dir -Filter '*.etl').Count -eq 0) 'Journal retained and raw trace removed'
        Disable-MultihopKillSwitch -StatePath $statePath | Out-Null
    }
}
finally {
    $actual = [IO.Path]::GetFullPath($testRoot)
    if (-not $actual.StartsWith([IO.Path]::GetFullPath($env:TEMP).TrimEnd('\') + '\multihop-leak-', [StringComparison]::OrdinalIgnoreCase)) { throw 'Bad test directory' }
    if (Test-Path -LiteralPath $actual) { Remove-Item -LiteralPath $actual -Recurse -Force }
}
