#requires -Version 5.1
param([string]$SnapshotDir = '')
$ErrorActionPreference = 'Stop'
$repoRoot = Split-Path -Parent $PSScriptRoot
. (Join-Path $repoRoot 'Multihop.ps1')
. (Join-Path $PSScriptRoot 'Firewall.Mock.ps1')
. (Join-Path $PSScriptRoot 'Connection.Mock.ps1')

function Assert-TorTest {
    param([bool]$Condition, [string]$Message)
    if (-not $Condition) { throw "FAIL: $Message" }
    Write-Host "PASS: $Message"
}

function Assert-TorTestThrows {
    param([scriptblock]$Action, [string]$Message)
    $thrown = $false
    try { & $Action | Out-Null } catch { $thrown = $true }
    Assert-TorTest $thrown $Message
}

function Wait-TorWorker {
    param([scriptblock]$Condition, [int]$TimeoutSeconds = 20)
    $deadline = [DateTime]::UtcNow.AddSeconds($TimeoutSeconds)
    while (-not (& $Condition)) {
        if ([DateTime]::UtcNow -gt $deadline) {
            throw "Worker timeout. Action=$($script:UiWorker.Action) Op=$($script:ConnectionOperation) Status=$($script:UiWorker.Status.Details) Tor=$($script:UiWorker.TorStatus.Details)"
        }
        [Windows.Forms.Application]::DoEvents()
        Receive-MultihopUiWorker
        Start-Sleep -Milliseconds 15
    }
}

function Show-MultihopMessage {
    param($Message,$Title,$Buttons,$Icon)
    if ($Title -eq 'IP Sızıntı Testi Sonucu') { $script:LeakDialog = $Message }
    if ($Title -eq 'IP Sızıntı Testi' -and $script:DeclineLeak) { return [Windows.Forms.DialogResult]::No }
    return [Windows.Forms.DialogResult]::Yes
}

$testRoot = Join-Path ([IO.Path]::GetTempPath()) ('multihop-tor-test-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $testRoot -Force | Out-Null
$script:MultihopDataRoot = $testRoot
Reset-MultihopSettingsDataRootPaths
$window = $null
try {
    # 1. Settings, prerequisites, validation & persistence
    $toolsDir = Join-Path $testRoot 'tools'
    New-Item -ItemType Directory -Path $toolsDir -Force | Out-Null
    $script:settings.TorExe = ''
    $script:settings.TorTunExe = Join-Path $toolsDir 'sing-box.exe'
    $prereqEmpty = Test-MultihopTorPrerequisites
    Assert-TorTest (-not $prereqEmpty.Ready -and -not $prereqEmpty.TorExeFound -and -not $prereqEmpty.TorTunExeFound) 'Prerequisites fail when tor.exe and sing-box.exe are missing'

    $mockTorExe = Join-Path $toolsDir 'tor.exe'
    $mockSingBoxExe = Join-Path $toolsDir 'sing-box.exe'
    $mockWintun = Join-Path $toolsDir 'wintun.dll'
    [IO.File]::WriteAllText($mockTorExe, 'mock tor')
    [IO.File]::WriteAllText($mockSingBoxExe, 'mock sing-box')
    $script:settings.TorExe = $mockTorExe
    $prereqNoWintun = Test-MultihopTorPrerequisites
    Assert-TorTest (-not $prereqNoWintun.Ready -and $prereqNoWintun.TorExeFound -and $prereqNoWintun.TorTunExeFound -and -not $prereqNoWintun.WintunFound) 'Prerequisites require wintun.dll next to sing-box.exe'

    [IO.File]::WriteAllText($mockWintun, 'mock wintun')
    $prereqOk = Test-MultihopTorPrerequisites
    Assert-TorTest $prereqOk.Ready 'Prerequisites pass when tor.exe, sing-box.exe and wintun.dll exist'

    Assert-TorTest (Test-MultihopTorExitNodes '') 'Empty TorExitNodes is valid'
    Assert-TorTest (Test-MultihopTorExitNodes '{nl},{de}') 'Valid country codes pass TorExitNodes validation'
    Assert-TorTest (-not (Test-MultihopTorExitNodes "{nl}`nSocksPort 0")) 'TorExitNodes rejects torrc newline injection'
    Assert-TorTest (-not (Test-MultihopTorExitNodes 'nl')) 'TorExitNodes rejects unbraced country codes'

    $bridges = @(Format-MultihopTorBridges "# comment`r`nobfs4 192.0.2.1:443 AAAA`r`nBridge webtunnel 192.0.2.2:443 BBBB`r`n")
    Assert-TorTest ($bridges.Count -eq 2 -and $bridges[0] -eq 'Bridge obfs4 192.0.2.1:443 AAAA' -and $bridges[1] -eq 'Bridge webtunnel 192.0.2.2:443 BBBB') 'Bridge formatting strips comments and normalizes Bridge prefix'

    $script:settings.TorMtu = 1120
    $script:settings.TorExitNodes = '{ch}'
    $script:settings.TorBridges = 'obfs4 192.0.2.1:443 AAAA'
    $script:settings.TorAutoStartWithMultihop = $true
    Save-MultihopSettings
    $script:settings.TorMtu = 1280
    $script:settings.TorExitNodes = ''
    $script:settings.TorBridges = ''
    $script:settings.TorAutoStartWithMultihop = $false
    Load-MultihopSettings
    Assert-TorTest ($script:settings.TorMtu -eq 1120 -and $script:settings.TorExitNodes -eq '{ch}' -and $script:settings.TorBridges -eq 'obfs4 192.0.2.1:443 AAAA' -and $script:settings.TorAutoStartWithMultihop) 'All Tor settings survive save and reload'
    $script:settings.TorExitNodes = ''
    $script:settings.TorBridges = ''
    $script:settings.TorAutoStartWithMultihop = $false
    $script:settings.TorMtu = 1280
    Save-MultihopSettings

    # 2. Real torrc & sing-box.json generation + live binary schema verification
    $genDir = Join-Path $testRoot 'gen-verify'
    $torrcPath = Join-Path $genDir 'torrc'
    $torDataDir = Join-Path $genDir 'data'
    $cookiePath = Join-Path $genDir 'control_auth_cookie'
    $torLogPath = Join-Path $genDir 'tor.log'
    $realTorExe = Join-Path $env:USERPROFILE 'Desktop\Tor Browser\Browser\TorBrowser\Tor\tor.exe'
    $hasRealTor = Test-Path -LiteralPath $realTorExe -PathType Leaf
    $verifyTorExe = if ($hasRealTor) { $realTorExe } else { $mockTorExe }
    New-MultihopTorConfig -ConfigPath $torrcPath -DataDirectory $torDataDir -LogFile $torLogPath `
        -TorExePath $verifyTorExe -SocksPort 19150 -DnsPort 15453 -ControlPort 19151 -UpstreamProxyPort 19155 -ExitNodes '{nl}' | Out-Null
    $torrcContent = Get-Content -LiteralPath $torrcPath -Raw
    Assert-TorTest ($torrcContent -match 'Socks5Proxy 127\.0\.0\.1:19155' -and $torrcContent -match 'AutomapHostsOnResolve 1' -and $torrcContent -match 'ClientUseIPv6 0' -and $torrcContent -match 'ExitNodes \{nl\}' -and $torrcContent -match 'StrictNodes 1') 'Generated torrc enforces loopback Socks5Proxy, AutomapHostsOnResolve, IPv4-only and ExitNodes'
    if ($hasRealTor) {
        $null = & $realTorExe -f $torrcPath --verify-config 2>&1
        Assert-TorTest ($LASTEXITCODE -eq 0) 'Real tor.exe --verify-config accepts generated torrc'
        # Verify the actual stdin handoff with network access disabled in Tor.
        $offlinePort = Get-MultihopFreeLoopbackPort -Protocol TCP
        $offline = $torrcContent -replace '(?m)^SocksPort [^\r\n]+','SocksPort 0' -replace '(?m)^DNSPort [^\r\n]+','DNSPort 0'
        $offline = $offline.Replace('127.0.0.1:19151', "127.0.0.1:$offlinePort")
        [IO.File]::WriteAllText($torrcPath, "DisableNetwork 1`r`n$offline")
        $script:TorRelayPassword = 'F' * 64
        try {
            $proc = Start-MultihopTorProcess $realTorExe $torrcPath
            $deadline = [DateTime]::UtcNow.AddSeconds(5)
            do {
                try {
                    $ack = @(Invoke-MultihopTorControlCommand $offlinePort 'SETCONF DisableNetwork=1')
                    break
                }
                catch {
                    if ($proc.HasExited -or [DateTime]::UtcNow -ge $deadline) { throw }
                    Start-Sleep -Milliseconds 80
                }
            } while ($true)
            $sessionKey = $script:TorControlSecret
            Assert-TorTest ($torrcContent -match 'HashedControlPassword 16:[A-F0-9]{58}' -and $torrcContent -notmatch 'CookieAuth' -and
                -not (Test-Path $cookiePath) -and -not $torrcContent.Contains([BitConverter]::ToString($sessionKey).Replace('-',''))) 'Control secret and cookie are absent from disk'
            $script:TorControlSecret = [byte[]]::new(32)
            Assert-TorTestThrows { Invoke-MultihopTorControlCommand $offlinePort 'GETCONF DisableNetwork' } 'Real Tor refuses a different session key'
            $script:TorControlSecret = $sessionKey
            $disabled = @(Invoke-MultihopTorControlCommand $offlinePort 'GETCONF DisableNetwork')
            Assert-TorTest ('250 OK' -in $ack -and '250 DisableNetwork=1' -in $disabled) 'Real Tor acknowledges the test network switch while offline'
            $values = (Invoke-MultihopTorControlCommand $offlinePort 'GETCONF DisableNetwork Socks5ProxyUsername Socks5ProxyPassword') -join ' '
            Assert-TorTest ($values.Contains('DisableNetwork=1') -and $values.Contains('Socks5ProxyUsername=multihop') -and
                $values.Contains(('F' * 64)) -and -not [IO.File]::ReadAllText($torrcPath).Contains(('F' * 64))) 'Offline Tor accepts the in-memory relay password without writing it to torrc'
        } finally {
            if ($script:TorProcess) {
                if (-not $script:TorProcess.HasExited) { $script:TorProcess.Kill(); $script:TorProcess.WaitForExit() }
                $script:TorProcess.Dispose()
                $script:TorProcess = $null
            }
        }
    }

    $sbPath = Join-Path $genDir 'sing-box.json'
    $sbLog = Join-Path $genDir 'sing-box.log'
    New-MultihopTorSingBoxConfig -ConfigPath $sbPath -LogFile $sbLog -TorSocksPort 19150 -TorDnsPort 15453 -Mtu 1280 | Out-Null
    $sbObj = Get-Content -LiteralPath $sbPath -Raw | ConvertFrom-Json
    Assert-TorTest ($sbObj.inbounds[0].interface_name -eq 'TorTun' -and ($sbObj.inbounds[0].route_address -join ',') -eq '0.0.0.0/0' -and ($sbObj.inbounds[0].route_exclude_address -join ',') -eq '127.0.0.0/8,224.0.0.0/3' -and $sbObj.outbounds[0].server_port -eq 19150 -and $sbObj.dns.servers[0].server_port -eq 15453) 'Generated sing-box.json configures TorTun, split-safe unicast route exclusion, Tor SOCKS5 and Tor DNS hijack'
    $realSingBox = Join-Path $repoRoot 'tools\sing-box.exe'
    if (Test-Path -LiteralPath $realSingBox -PathType Leaf) {
        $null = & $realSingBox check -c $sbPath 2>&1
        Assert-TorTest ($LASTEXITCODE -eq 0) 'Real sing-box.exe check accepts generated sing-box.json'
    }

    # 3. Real MultihopPinnedSocksRelay socket & security tests (loopback rejection, IPv6 rejection, UDP rejection)
    $physRoute = NetTCPIP\Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' | Where-Object { $_.NextHop -ne '0.0.0.0' } | Sort-Object RouteMetric, InterfaceMetric | Select-Object -First 1
    $physAddr = NetTCPIP\Get-NetIPAddress -InterfaceIndex $physRoute.InterfaceIndex -AddressFamily IPv4 | Where-Object { $_.AddressState -eq 'Preferred' } | Select-Object -First 1
    Assert-TorTestThrows { Get-MultihopTorRelayProgram } 'A shared PowerShell host cannot get broad upstream TCP permission'
    $secret = 'A' * 64
    function Test-RelayAuth($stream, $password) {
        $stream.ReadTimeout = 3000
        $stream.Write([byte[]](5, 2, 0, 2), 0, 4)
        if ($stream.ReadByte() -ne 5 -or $stream.ReadByte() -ne 2) { throw 'Relay did not require authentication' }
        $packet = [byte[]](@(1,8) + [Text.Encoding]::ASCII.GetBytes('multihop') + @(64) + [Text.Encoding]::ASCII.GetBytes($password))
        $stream.Write($packet, 0, $packet.Length)
        if ($stream.ReadByte() -ne 1) { throw 'Bad auth version' }
        return $stream.ReadByte()
    }
    $pinnedRelay = [MultihopPinnedSocksRelay]::new($physAddr.IPAddress, [int]$physRoute.InterfaceIndex, [string]$physRoute.InterfaceAlias, $secret)
    try {
        Assert-TorTest ($pinnedRelay.IsRunning -and $pinnedRelay.BoundInterfaceIndex -eq [int]$physRoute.InterfaceIndex -and $pinnedRelay.LocalPort -gt 0) 'Real MultihopPinnedSocksRelay binds IP_UNICAST_IF on host physical interface'
        $pinnedRelay.BeginFlowCapture()
        $unauthorized = [Net.Sockets.TcpClient]::new('127.0.0.1', $pinnedRelay.LocalPort)
        try {
            $stream = $unauthorized.GetStream()
            $stream.ReadTimeout = 3000
            $stream.Write([byte[]](5, 1, 0), 0, 3)
            Assert-TorTest ($stream.ReadByte() -eq 5 -and $stream.ReadByte() -eq 255) 'Unauthenticated local apps cannot use the upstream relay'
        } finally { $unauthorized.Close() }
        $wrong = [Net.Sockets.TcpClient]::new('127.0.0.1', $pinnedRelay.LocalPort)
        try {
            Assert-TorTest ((Test-RelayAuth $wrong.GetStream() ('B' * 64)) -eq 1) 'Wrong relay password rejected'
        } finally { $wrong.Close() }
        # Test 3a: reject loopback destination (127.0.0.1:80) -> reply 0x02
        $c1 = New-Object System.Net.Sockets.TcpClient('127.0.0.1', $pinnedRelay.LocalPort)
        try {
            $s1 = $c1.GetStream()
            Assert-TorTest ((Test-RelayAuth $s1 $secret) -eq 0) 'Relay accepts current session password'
            $s1.Write([byte[]](0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1, 0, 80), 0, 10)
            $rep = New-Object byte[] 10; [void]$s1.Read($rep, 0, 10)
            Assert-TorTest ($rep[1] -eq 0x02) 'PinnedSocksRelay rejects loopback destination to prevent routing loops'
        } finally { $c1.Close() }

        # Test 3b: reject IPv6 ATYP 0x04 -> reply 0x08
        $c2 = New-Object System.Net.Sockets.TcpClient('127.0.0.1', $pinnedRelay.LocalPort)
        try {
            $s2 = $c2.GetStream()
            Assert-TorTest ((Test-RelayAuth $s2 $secret) -eq 0) 'Relay accepts current session password'
            $s2.Write([byte[]](0x05, 0x01, 0x00, 0x04), 0, 4)
            $rep = New-Object byte[] 10; [void]$s2.Read($rep, 0, 10)
            Assert-TorTest ($rep[1] -eq 0x08) 'PinnedSocksRelay rejects IPv6 ATYP to prevent IPv6 leaks'
        } finally { $c2.Close() }

        # Test 3c: reject UDP ASSOCIATE CMD 0x03 -> reply 0x07
        $c3 = New-Object System.Net.Sockets.TcpClient('127.0.0.1', $pinnedRelay.LocalPort)
        try {
            $s3 = $c3.GetStream()
            Assert-TorTest ((Test-RelayAuth $s3 $secret) -eq 0) 'Relay accepts current session password'
            $s3.Write([byte[]](0x05, 0x03, 0x00, 0x01), 0, 4)
            $rep = New-Object byte[] 10; [void]$s3.Read($rep, 0, 10)
            Assert-TorTest ($rep[1] -eq 0x07 -and $pinnedRelay.RejectedConnections -ge 3) 'PinnedSocksRelay rejects UDP ASSOCIATE and counts rejected attempts'
        } finally { $c3.Close() }
        Assert-TorTest ($pinnedRelay.CapturedFlows().Length -eq 0) 'Rejected SOCKS requests never exempt a physical flow'
        $pinnedRelay.EndFlowCapture()
    }
    finally {
        $pinnedRelay.Dispose()
    }
    Assert-TorTest (-not $pinnedRelay.IsRunning -and $pinnedRelay.BoundInterfaceIndex -eq 0) 'PinnedSocksRelay disposes cleanly'

    # 4. Real Tor ControlPort protocol test with live loopback mock server
    $cookieBytes = New-Object byte[] 32
    for ($i = 0; $i -lt 32; $i++) { $cookieBytes[$i] = [byte]($i + 1) }
    Clear-MultihopTorControlSecret
    $script:TorControlSecret = $cookieBytes
    $expectedHex = [BitConverter]::ToString($cookieBytes).Replace('-', '')
    $ctrlListener = New-Object System.Net.Sockets.TcpListener([System.Net.IPAddress]::Loopback, 0)
    $ctrlListener.Start()
    $ctrlPort = ([System.Net.IPEndPoint]$ctrlListener.LocalEndpoint).Port
    $ctrlRunspace = [PowerShell]::Create()
    [void]$ctrlRunspace.AddScript({
        param($listener, $hex)
        for ($n = 0; $n -lt 4; $n++) {
            $client = $listener.AcceptTcpClient()
            try {
                $stream = $client.GetStream()
                $r = New-Object IO.StreamReader($stream, [Text.Encoding]::ASCII)
                $w = New-Object IO.StreamWriter($stream, [Text.Encoding]::ASCII)
                $w.NewLine = "`r`n"; $w.AutoFlush = $true
                $auth = $r.ReadLine()
                if ($auth -ne "AUTHENTICATE $hex") { $w.WriteLine('515 Bad auth'); continue }
                $w.WriteLine('250 OK')
                $cmd = $r.ReadLine()
                if ($cmd -eq 'GETINFO status/bootstrap-phase') {
                    $w.WriteLine('250-status/bootstrap-phase=NOTICE BOOTSTRAP PROGRESS=100 TAG=done SUMMARY="Done"')
                    $w.WriteLine('250 OK')
                }
                elseif ($cmd -eq 'GETINFO circuit-status') {
                    $w.WriteLine('250+circuit-status=')
                    $w.WriteLine('1 BUILT $AAA~Guard,$BBB~Mid,$CCC~Exit PURPOSE=GENERAL')
                    $w.WriteLine('2 BUILT $DDD~Guard,$EEE~Mid,$FFF~Exit PURPOSE=GENERAL')
                    $w.WriteLine('3 LAUNCHED $AAA~Guard PURPOSE=GENERAL')
                    $w.WriteLine('.')
                    $w.WriteLine('250 OK')
                }
                elseif ($cmd -eq 'SIGNAL NEWNYM') {
                    $w.WriteLine('250 OK')
                }
                $null = $r.ReadLine()
            }
            finally { $client.Close() }
        }
    }).AddArgument($ctrlListener).AddArgument($expectedHex)
    $ctrlHandle = $ctrlRunspace.BeginInvoke()
    try {
        $boot = Get-MultihopTorBootstrapStatus -ControlPort $ctrlPort
        Assert-TorTest ($boot.Progress -eq 100 -and $boot.Tag -eq 'done' -and $boot.Summary -eq 'Done') 'Tor ControlPort parses bootstrap progress 100%'
        $circuits = Get-MultihopTorCircuitCount -ControlPort $ctrlPort
        Assert-TorTest ($circuits -eq 2) 'Tor ControlPort parses 250+ multi-line circuit-status and counts BUILT circuits'
        $newnym = Invoke-MultihopTorControlCommand -ControlPort $ctrlPort -Command 'SIGNAL NEWNYM'
        Assert-TorTest (($newnym -join ' ') -match '250 OK') 'Tor ControlPort sends SIGNAL NEWNYM cleanly'
        Clear-MultihopTorControlSecret
        Assert-TorTest (@($cookieBytes | Where-Object { $_ -ne 0 }).Count -eq 0) 'Clearing the session erases its key bytes'
        $script:TorControlSecret = [byte[]]::new(32)
        Assert-TorTestThrows { Invoke-MultihopTorControlCommand -ControlPort $ctrlPort -Command 'SIGNAL NEWNYM' } 'Tor ControlPort rejects invalid session key'
    }
    finally {
        try { $ctrlRunspace.EndInvoke($ctrlHandle) | Out-Null } catch { }
        $ctrlRunspace.Dispose()
        $ctrlListener.Stop()
    }

    # 5. Full Worker Lifecycle: Standalone Tor (TorOnly) + Multihop + Tor (MultihopTor) + Detach + Master Disconnect + Auto-Start
    $script:settings.WaitSeconds = 1
    $script:settings.ExitMtu = 1100
    $script:settings.WireGuardExe = Join-Path $testRoot 'wireguard.exe'
    [IO.File]::WriteAllText($script:settings.WireGuardExe, 'mock wg')
    foreach ($kind in @('Main', 'Exit')) {
        $plain = Join-Path $testRoot "$kind.conf"
        [IO.File]::WriteAllText($plain, "[Interface]`r`nPrivateKey = dummy-key`r`nAddress = 172.16.0.2/32`r`nDNS = 1.1.1.1`r`n[Peer]`r`nPublicKey = dummy-pub`r`nEndpoint = 203.0.113.1:2408`r`nAllowedIPs = 0.0.0.0/0")
        Import-MultihopConfigSecure -Kind $kind -SourcePath $plain | Out-Null
    }

    $torMockFixture = @'
    $script:MockTorRunning = $false
    $script:MockTorTunRunning = $false
    $script:MockTorIdentityCount = 0
    $script:MockTorDnsMap = @{ 'Ethernet' = @('192.168.1.1'); 'Exit' = @('1.1.1.1') }
    $script:MockFailTorTun = $false

    function Get-NetIPAddress {
        [CmdletBinding()] param($InterfaceAlias, $InterfaceIndex, $AddressFamily)
        if ($InterfaceAlias -eq 'TorTun') {
            if ($script:MockTorTunRunning) {
                return [pscustomobject]@{ InterfaceAlias = 'TorTun'; InterfaceIndex = 99; IPAddress = '172.19.0.1'; AddressState = 'Preferred'; SkipAsSource = $false }
            }
            return @()
        }
        if ($InterfaceAlias -eq 'Exit' -or $InterfaceIndex -eq 79) {
            return [pscustomobject]@{ InterfaceAlias = 'Exit'; InterfaceIndex = 79; IPAddress = '172.18.0.2'; AddressState = 'Preferred'; SkipAsSource = $false }
        }
        if ($InterfaceAlias -eq 'Ethernet' -or $InterfaceIndex -eq 55) {
            return [pscustomobject]@{ InterfaceAlias = 'Ethernet'; InterfaceIndex = 55; IPAddress = '192.0.2.55'; AddressState = 'Preferred'; SkipAsSource = $false }
        }
        $middle = $InterfaceAlias -eq 'Middle' -or $InterfaceIndex -eq 78
        [pscustomobject]@{ InterfaceAlias = $(if ($middle) { 'Middle' } else { 'Main' }); InterfaceIndex = $(if ($middle) { 78 } else { 77 }); IPAddress = $(if ($middle) { '172.17.0.2' } else { '172.16.0.2' }); AddressState = 'Preferred'; SkipAsSource = $false }
    }
    function Find-NetRoute {
        [CmdletBinding()] param($RemoteIPAddress, $InterfaceIndex)
        if ($InterfaceIndex -eq 79) { return [pscustomobject]@{ InterfaceAlias = 'Exit'; InterfaceIndex = 79 } }
        if ($InterfaceIndex -eq 77) { return [pscustomobject]@{ InterfaceAlias = 'Main'; InterfaceIndex = 77 } }
        if ($InterfaceIndex -eq 78) { return [pscustomobject]@{ InterfaceAlias = 'Middle'; InterfaceIndex = 78 } }
        if ($InterfaceIndex -eq 55) { return [pscustomobject]@{ InterfaceAlias = 'Ethernet'; InterfaceIndex = 55 } }
        if ($script:MockInstalled.ContainsKey('Main.dns')) { return [pscustomobject]@{ InterfaceAlias = 'Main.dns'; InterfaceIndex = 77 } }
        if ($RemoteIPAddress -eq '203.0.113.1') { return [pscustomobject]@{ InterfaceAlias = 'Ethernet'; InterfaceIndex = 55 } }
        if ($script:MockTorTunRunning) { return [pscustomobject]@{ InterfaceAlias = 'TorTun'; InterfaceIndex = 99 } }
        return [pscustomobject]@{ InterfaceAlias = 'Exit'; InterfaceIndex = 79 }
    }
    function Get-NetRoute {
        [CmdletBinding()] param($AddressFamily, $InterfaceAlias, $DestinationPrefix, $PolicyStore)
        if ($AddressFamily -eq 'IPv6') { return [pscustomobject]@{DestinationPrefix='::/0'; InterfaceIndex=55} }
        if ($DestinationPrefix -eq '0.0.0.0/0') {
            return [pscustomobject]@{ InterfaceAlias = 'Ethernet'; InterfaceIndex = 55; NextHop = '192.0.2.1'; RouteMetric = 1; InterfaceMetric = 25 }
        }
        if ($InterfaceAlias -eq 'TorTun') {
            if (-not $script:MockTorTunRunning) { return @() }
            foreach ($p in @('0.0.0.0/2', '64.0.0.0/3', '96.0.0.0/4', '112.0.0.0/5', '120.0.0.0/6', '124.0.0.0/7', '126.0.0.0/8', '128.0.0.0/2', '192.0.0.0/3')) {
                [pscustomobject]@{ InterfaceAlias = 'TorTun'; DestinationPrefix = $p }
            }
            return
        }
        foreach ($prefix in @('0.0.0.0/1', '128.0.0.0/1')) { [pscustomobject]@{ InterfaceAlias = 'Exit'; DestinationPrefix = $prefix } }
    }
    function Get-DnsClientServerAddress {
        [CmdletBinding()] param($InterfaceAlias)
        foreach ($k in $script:MockTorDnsMap.Keys) {
            if (-not $InterfaceAlias -or $k -eq $InterfaceAlias) {
                [pscustomobject]@{ InterfaceAlias = $k; InterfaceIndex = 55; ServerAddresses = @($script:MockTorDnsMap[$k]) }
            }
        }
    }
    function Set-DnsClientServerAddress {
        [CmdletBinding()] param($InterfaceAlias, $ServerAddresses, [switch]$ResetServerAddresses)
        if ($ResetServerAddresses) { $script:MockTorDnsMap[$InterfaceAlias] = @() }
        else { $script:MockTorDnsMap[$InterfaceAlias] = @($ServerAddresses) }
    }
    function Get-MultihopTorRelayProgram { return 'C:\Test\Multihop.exe' }
    function Get-MultihopLeakAdapters { [pscustomobject]@{ Name='Ethernet'; ifIndex=55; MacAddress='02-AA-BB-CC-DD-EE' } }
    function New-NetEventSession { param($LocalFilePath) [IO.File]::WriteAllText($LocalFilePath, 'test') }
    function Add-NetEventPacketCaptureProvider {}
    function Add-NetEventNetworkAdapter {}
    function Start-NetEventSession {}
    function Stop-NetEventSession {}
    function Remove-NetEventSession {}
    function Read-MultihopLeakTrace {
        $sample = [MultihopLeakSample]::new('',0)
        $sample.MainPackets = 9
        $sample.FirstMainUtc = [DateTime]::UtcNow.AddMinutes(-1)
        $sample.LastMainUtc = [DateTime]::UtcNow.AddMinutes(1)
        if ($script:settings.MockLeak -eq 'Packet') { $sample.IPv4 = 1 }
        return $sample
    }
    function Test-MultihopTorLeakHttps {
        param($Stage)
        if (($Stage -eq 'Offline') -ne ($script:MockTorDisabled -eq 1)) { throw 'unexpected Tor network state' }
        if (($Stage -eq 'NoTun') -eq $script:MockTorTunRunning) { throw 'unexpected TorTun state' }
        return ($Stage -eq 'Online' -or $Stage -eq $script:settings.MockLeak)
    }
    function Test-MultihopTorLeakIPv6 { return $false }
    function Test-MultihopTorLeakDns { return ($script:MockTorTunRunning -and -not $script:MockTorDisabled) }
    function Test-MultihopWindowsDns { return ((Test-MultihopTorLeakDns) -or $script:settings.MockLeak -eq 'Resolver') }
    function Start-MultihopTorUpstreamRelay {
        param($UpstreamIPv4, $UpstreamInterfaceIndex, $UpstreamInterfaceAlias)
        $relay = [pscustomobject]@{
            IsRunning = $true; UpstreamAddress = $UpstreamIPv4; UpstreamInterfaceIndex = $UpstreamInterfaceIndex
            UpstreamInterfaceAlias = $UpstreamInterfaceAlias; BoundInterfaceIndex = $UpstreamInterfaceIndex
            LocalPort = 54900; ActiveConnections = 2; TotalConnections = 5; RejectedConnections = 0
            SentBytes = 2048; ReceivedBytes = 4096; LastError = ''
        }
        $relay | Add-Member -MemberType ScriptMethod -Name Dispose -Value { $this.IsRunning = $false }
        $relay | Add-Member ScriptMethod BeginFlowCapture { $script:capturing = $true }
        $relay | Add-Member ScriptMethod EndFlowCapture { $script:capturing = $false }
        $script:TorUpstreamRelay = $relay
        $script:MockOperations += "TorRelay:$UpstreamInterfaceAlias"
        return "mock Tor relay -> $UpstreamInterfaceAlias"
    }
    function Start-MultihopTorProcess {
        param($TorExePath, $TorrcPath)
        $script:MockTorRunning = $true
        $script:MockTorDisabled = 0
        $proc = [pscustomobject]@{ Id = 41001; HasExited = $false; ExitCode = 0 }
        $proc | Add-Member -MemberType ScriptMethod -Name Kill -Value { $this.HasExited = $true; $script:MockTorRunning = $false }
        $proc | Add-Member -MemberType ScriptMethod -Name WaitForExit -Value { param($ms) $this.HasExited = $true; $script:MockTorRunning = $false; return $true }
        $proc | Add-Member -MemberType ScriptMethod -Name Dispose -Value { }
        $script:TorProcess = $proc
        $script:MockOperations += 'Start:Tor'
        return $proc
    }
    function Start-MultihopTorTunProcess {
        param($SingBoxExePath, $ConfigPath)
        if ($script:settings.FailTorTun) { throw 'simulated TorTun failure' }
        $script:MockTorTunRunning = $true
        $script:tunStarts++
        $proc = [pscustomobject]@{ Id = 41002 + $script:tunStarts; HasExited = $false; ExitCode = 0; MainModule = @{FileName=$SingBoxExePath} }
        $proc | Add-Member -MemberType ScriptMethod -Name Kill -Value { $this.HasExited = $true; $script:MockTorTunRunning = $false }
        $proc | Add-Member -MemberType ScriptMethod -Name WaitForExit -Value { param($ms) $this.HasExited = $true; $script:MockTorTunRunning = $false; return $true }
        $proc | Add-Member -MemberType ScriptMethod -Name Dispose -Value { }
        $script:TorTunProcess = $proc
        $script:MockOperations += 'Start:TorTun'
        return $proc
    }
    function Invoke-MultihopTorControlCommand {
        param($ControlPort, $Command, $TimeoutMilliseconds = 3000)
        if ($Command -eq 'GETINFO status/bootstrap-phase') {
            return @('250-status/bootstrap-phase=NOTICE BOOTSTRAP PROGRESS=100 TAG=done SUMMARY="Done"', '250 OK')
        }
        if ($Command -eq 'GETINFO circuit-status') {
            return @('250+circuit-status=', '1 BUILT $A~G,$B~M,$C~E', '250 OK')
        }
        if ($Command -match '^SETCONF DisableNetwork=([01])$') {
            $script:MockTorDisabled = [int]$Matches[1]
            return '250 OK'
        }
        if ($Command -eq 'GETCONF DisableNetwork') { return "250 DisableNetwork=$script:MockTorDisabled" }
        if ($Command -eq 'SIGNAL NEWNYM') {
            $script:MockTorIdentityCount++
            $script:MockOperations += 'Tor:NEWNYM'
            return @('250 OK')
        }
        if ($Command -eq 'SIGNAL SHUTDOWN') {
            $script:MockTorRunning = $false
            if ($script:TorProcess) { $script:TorProcess.HasExited = $true }
            return @('250 OK')
        }
        return @('250 OK')
    }
    function Get-MultihopTorExitResponse {
        param([switch]$OrdinaryApp)
        if ($OrdinaryApp -and $script:settings.MockLeak -eq 'NonTor') { return [pscustomobject]@{ IsTor=$false; IP='192.0.2.1' } }
        if ($script:settings.FailTorCheck) { return [pscustomobject]@{ IsTor = 'false'; IP = '192.0.2.1' } }
        $octet = 77 + $script:MockTorIdentityCount
        return [pscustomobject]@{ IsTor = $true; IP = "198.51.100.$octet" }
    }
'@

    $source = (Get-Content -LiteralPath (Join-Path $repoRoot 'Multihop.ps1') -Raw) + "`r`n" +
        (Get-Content -LiteralPath (Join-Path $PSScriptRoot 'Firewall.Mock.ps1') -Raw) + "`r`n" +
        (Get-Content -LiteralPath (Join-Path $PSScriptRoot 'Connection.Mock.ps1') -Raw) + "`r`n" +
        $torMockFixture

    Initialize-MultihopUiWorker -Source $source
    New-MultihopTrayIcon
    $window = New-MultihopMainWindow
    $window.Show()
    [Windows.Forms.Application]::DoEvents()
    Wait-TorWorker { $script:UiWorker.Status -and $script:UiWorker.TorStatus -and -not $script:UiWorker.Handle }

    # Verify UI Navigation Bar & Tor Panel & Tray Menu
    Assert-TorTest ($window.Controls['NavBar'] -is [MultihopDarkNavBar] -and $window.Controls['TorPanel'] -is [System.Windows.Forms.Panel]) 'Main window exposes top NavBar and dedicated TorPanel'
    Assert-TorTest (-not $script:torPanel.Visible -and $script:headingLabel.Text -eq 'Multihop') 'Window starts on Multihop tab with TorPanel hidden'
    Assert-TorTest (@($window.Controls | Where-Object { $_ -is [System.Windows.Forms.Button] }).Count -eq 14) 'Multihop includes the leak test button'
    $trayTexts = @($script:notifyIcon.ContextMenuStrip.Items | ForEach-Object { $_.Text })
    Assert-TorTest ($trayTexts -contains 'Tor Bölümünü Aç' -and $trayTexts -contains "Tor'u Aktif Et" -and $trayTexts -contains "Tor'u Durdur" -and $trayTexts -contains 'Tor Yeni Kimlik') 'Tray menu contains dedicated Tor section'

    if ($SnapshotDir) {
        New-Item -ItemType Directory -Path $SnapshotDir -Force | Out-Null
        Refresh-MultihopMainWindow
        [Windows.Forms.Application]::DoEvents()
        $bmp1 = New-Object Drawing.Bitmap($window.ClientSize.Width, $window.ClientSize.Height)
        try { $window.DrawToBitmap($bmp1, $window.ClientRectangle); $bmp1.Save((Join-Path $SnapshotDir 'tab-multihop.png')) } finally { $bmp1.Dispose() }
    }

    # Switch to Tor tab
    $script:navBar.SelectedIndex = 1
    [Windows.Forms.Application]::DoEvents()
    Assert-TorTest ($script:torPanel.Visible -and $script:headingLabel.Text -eq 'Tor' -and $script:torConnectBtn.Enabled -and -not $script:torDisconnectBtn.Enabled) 'Switching NavBar to Tor reveals TorPanel with TorConnect ready'
    if ($SnapshotDir) {
        Refresh-MultihopMainWindow
        [Windows.Forms.Application]::DoEvents()
        $bmpIdle = New-Object Drawing.Bitmap($window.ClientSize.Width, $window.ClientSize.Height)
        try { $window.DrawToBitmap($bmpIdle, $window.ClientRectangle); $bmpIdle.Save((Join-Path $SnapshotDir 'tab-tor-idle.png')) } finally { $bmpIdle.Dispose() }
    }

    # 5a. Standalone Tor (TorOnly) Connect -> Verify -> New Identity -> Disconnect
    Start-MultihopUiOperation -Action TorConnect
    Wait-TorWorker { -not $script:ConnectionOperation }
    Assert-TorTest ($script:UiWorker.TorStatus.Verified -and $script:UiWorker.TorStatus.Mode -eq 'TorOnly' -and $script:UiWorker.TorStatus.IsTorVerified -and $script:UiWorker.TorStatus.ExitIPv4 -eq '198.51.100.77') "Standalone Tor activates and verifies end-to-end: $($script:UiWorker.TorStatus.Summary)"
    Assert-TorTest (-not $window.Controls['Connect'].Enabled -and -not $script:torConnectBtn.Enabled -and $script:torDisconnectBtn.Enabled -and $script:torNewIdBtn.Enabled) 'Active Standalone Tor locks Multihop Connect and enables TorDisconnect + NewIdentity'
    $rules = @($script:UiWorker.Runspace.SessionStateProxy.GetVariable('FirewallRules'))
    Assert-TorTest ((@($rules | Where-Object Name -like '*Allow Tor Tunnel TCP').Count -eq 1) -and (@($rules | Where-Object Name -like '*Allow Tor Tunnel DNS').Count -eq 1) -and (@($rules | Where-Object Name -like '*Allow Tor Upstream').Count -eq 1)) 'Standalone Tor installs scoped TCP, DNS and Upstream firewall rules'

    if ($SnapshotDir) {
        Refresh-MultihopMainWindow
        [Windows.Forms.Application]::DoEvents()
        $bmp2 = New-Object Drawing.Bitmap($window.ClientSize.Width, $window.ClientSize.Height)
        try { $window.DrawToBitmap($bmp2, $window.ClientRectangle); $bmp2.Save((Join-Path $SnapshotDir 'tab-tor-active.png')) } finally { $bmp2.Dispose() }
    }

    Assert-TorTest $script:torLeakBtn.Enabled 'Tor test button enabled after verification'
    $script:DeclineLeak = $true
    Start-MultihopUiOperation -Action TorLeakTest
    Assert-TorTest (-not $script:ConnectionOperation -and -not $script:LeakDialog) 'Declined Tor test has no effects'
    $script:DeclineLeak = $false
    $stateFile = Join-Path $testRoot 'runtime\tor\tor-state.json'
    $oldPid = (Get-Content $stateFile -Raw | ConvertFrom-Json).SingBoxPid
    Start-MultihopUiOperation -Action TorLeakTest
    Wait-TorWorker { -not $script:ConnectionOperation }
    Assert-TorTest ($script:LeakDialog -match 'GEÇTİ' -and $script:LeakDialog -match 'Tor TCP' -and $script:UiWorker.TorStatus.Verified) "Standalone test and recovery: $script:LeakDialog"
    Assert-TorTest ((Get-Content $stateFile -Raw | ConvertFrom-Json).SingBoxPid -ne $oldPid -and -not $script:UiWorker.Runspace.SessionStateProxy.GetVariable('capturing')) 'New TorTun PID saved and flow tracking ended'
    Start-MultihopUiOperation -Action TorNewIdentity
    Wait-TorWorker { -not $script:ConnectionOperation }
    Assert-TorTest ($script:UiWorker.TorStatus.ExitIPv4 -eq '198.51.100.78') "Tor New Identity rotates exit IP: $($script:UiWorker.TorStatus.ExitIPv4)"

    Start-MultihopUiOperation -Action TorDisconnect
    Wait-TorWorker { -not $script:ConnectionOperation }
    $logTail = (Get-Content -LiteralPath (Join-Path $testRoot 'multihop.log') -Tail 12) -join ' | '
    Assert-TorTest (-not $script:UiWorker.TorStatus.IsRunning -and -not $script:UiWorker.Installed -and -not (Test-Path -LiteralPath (Join-Path $testRoot 'runtime\kill-switch-state.json'))) "Stopping Standalone Tor removes processes, Tor state and restores firewall (Installed=$($script:UiWorker.Installed) Log=$logTail)"

    # 5b. Rollback on Standalone Tor failure
    $script:settings.FailTorTun = $true
    Start-MultihopUiOperation -Action TorConnect
    Wait-TorWorker { -not $script:ConnectionOperation }
    Assert-TorTest (-not $script:UiWorker.TorStatus.IsRunning -and -not $script:UiWorker.Installed -and -not (Test-Path -LiteralPath (Join-Path $testRoot 'runtime\kill-switch-state.json'))) 'Failed Standalone Tor rolls back processes and Kill Switch cleanly'
    $script:settings.FailTorTun = $false

    $script:settings.FailTorCheck = $true
    Start-MultihopUiOperation -Action TorConnect
    Wait-TorWorker { -not $script:ConnectionOperation }
    $rules = @($script:UiWorker.Runspace.SessionStateProxy.GetVariable('FirewallRules'))
    Assert-TorTest ($script:UiWorker.Installed -and @($rules | Where-Object { $_.Name -like '* - Lockdown' -and $_.Action -eq 'Block' }).Count -eq 1) 'Tor verification failure retains lockdown after user traffic was allowed'
    Start-MultihopUiOperation -Action Disconnect
    Wait-TorWorker { -not $script:ConnectionOperation }
    $script:settings.FailTorCheck = $false

    foreach ($fault in 'Offline','NoTun','Packet','Resolver','Restart','NonTor') {
        Start-MultihopUiOperation -Action TorConnect
        Wait-TorWorker { -not $script:ConnectionOperation }
        $script:settings.MockLeak = $fault
        $script:settings.FailTorTun = $fault -eq 'Restart'
        $script:LeakDialog = ''
        Start-MultihopUiOperation -Action TorLeakTest
        Wait-TorWorker { -not $script:ConnectionOperation }
        $expected = if ($fault -eq 'Restart') { 'EKSİK ÖLÇÜM' } else { 'KALDI' }
        $rules = @($script:UiWorker.Runspace.SessionStateProxy.GetVariable('FirewallRules'))
        Assert-TorTest ($script:LeakDialog -match $expected -and -not $script:UiWorker.TorStatus.IsRunning -and
            @($rules | Where-Object Name -like '* - Lockdown').Count -eq 1) "$fault triggers $expected and lockdown. $script:LeakDialog"
        $script:settings.FailTorTun = $false
        $script:settings.MockLeak = ''
        Start-MultihopUiOperation -Action Disconnect
        Wait-TorWorker { -not $script:ConnectionOperation }
    }

    # 5c. Multihop + Tor (MultihopTor): Connect Multihop -> Activate Tor -> Verify -> Detach Tor (Multihop survives!) -> Re-activate Tor -> Master Disconnect
    Start-MultihopUiOperation -Action Connect
    Wait-TorWorker { -not $script:ConnectionOperation }
    Assert-TorTest ($script:UiWorker.Status.Verified -and $script:torConnectBtn.Enabled) 'Connected Multihop allows stacking Tor on top of Exit'

    Start-MultihopUiOperation -Action TorConnect
    Wait-TorWorker { -not $script:ConnectionOperation }
    Assert-TorTest ($script:UiWorker.TorStatus.Verified -and $script:UiWorker.TorStatus.Mode -eq 'MultihopTor' -and $script:UiWorker.Status.Verified) "Multihop + Tor verifies BOTH Multihop chain and Tor full tunnel: $($script:UiWorker.Status.Summary)"
    $script:LeakDialog = ''
    Start-MultihopUiOperation -Action TorLeakTest
    Wait-TorWorker { -not $script:ConnectionOperation }
    Assert-TorTest ($script:LeakDialog -match 'GEÇTİ' -and $script:LeakDialog -match 'Main UDP' -and $script:UiWorker.Status.Verified) "Chained test and recovery: $script:LeakDialog"
    $rulesMt = @($script:UiWorker.Runspace.SessionStateProxy.GetVariable('FirewallRules'))
    $torUpRule = $rulesMt | Where-Object Name -like '*Allow Tor Upstream'
    Assert-TorTest ($torUpRule.InterfaceAlias -eq 'Exit' -and (@($rulesMt | Where-Object Name -like '*Allow Exit Tunnel').Count -eq 0)) 'Multihop + Tor pins Tor upstream strictly to Exit and revokes direct Exit app traffic'

    Start-MultihopUiOperation -Action TorDisconnect
    Wait-TorWorker { -not $script:ConnectionOperation }
    $rulesAfterDetach = @($script:UiWorker.Runspace.SessionStateProxy.GetVariable('FirewallRules'))
    Assert-TorTest (-not $script:UiWorker.TorStatus.IsRunning -and $script:UiWorker.Status.Verified -and (@($rulesAfterDetach | Where-Object Name -like '*Allow Exit Tunnel').Count -eq 1)) 'Detaching Tor restores Allow Exit Tunnel and keeps Multihop securely connected'

    Start-MultihopUiOperation -Action TorConnect
    Wait-TorWorker { -not $script:ConnectionOperation }
    Assert-TorTest ($script:UiWorker.TorStatus.Verified -and $script:UiWorker.TorStatus.Mode -eq 'MultihopTor') 'Tor re-attaches cleanly on top of Multihop'

    Start-MultihopUiOperation -Action Disconnect
    Wait-TorWorker { -not $script:ConnectionOperation }
    Assert-TorTest (-not $script:UiWorker.Installed -and -not $script:UiWorker.TorStatus.IsRunning -and -not (Test-Path -LiteralPath (Join-Path $testRoot 'runtime\kill-switch-state.json'))) 'Master Disconnect tears down Tor first, then Multihop tunnels and Kill Switch'

    # 5d. Auto-start Tor with Multihop
    $script:settings.TorAutoStartWithMultihop = $true
    $before = @($script:UiWorker.Runspace.SessionStateProxy.GetVariable('FirewallCalls')).Count
    Start-MultihopUiOperation -Action Connect
    Wait-TorWorker { -not $script:ConnectionOperation }
    Assert-TorTest ($script:UiWorker.Status.Verified -and $script:UiWorker.TorStatus.Verified -and $script:UiWorker.TorStatus.Mode -eq 'MultihopTor') 'Auto-start option chains Multihop -> Tor in one Connect click'
    $calls = @($script:UiWorker.Runspace.SessionStateProxy.GetVariable('FirewallCalls') | Select-Object -Skip $before)
    Assert-TorTest (@($calls | Where-Object { $_ -like 'New:*Allow Exit Tunnel' }).Count -eq 0) 'Auto-start never opens direct Exit traffic during Tor bootstrap'
    Start-MultihopUiOperation -Action Disconnect
    Wait-TorWorker { -not $script:ConnectionOperation }
    Assert-TorTest (-not $script:UiWorker.Installed -and -not $script:UiWorker.TorStatus.IsRunning) 'Auto-chained Multihop + Tor disconnects cleanly'

    $script:UiWorker.NextStatusAt = [DateTime]::MaxValue
    Wait-TorWorker { -not $script:UiWorker.Handle }
    Close-MultihopUiWorker
}
finally {
    if ($script:UiWorker) {
        $script:UiWorker.CancelSignal.Set()
        $script:UiWorker.NextStatusAt = [DateTime]::MaxValue
        try { Wait-TorWorker { -not $script:UiWorker.Handle }; Close-MultihopUiWorker } catch { }
    }
    if ($script:notifyIcon) { try { $script:notifyIcon.Visible = $false; $script:notifyIcon.Dispose() } catch { }; $script:notifyIcon = $null }
    if ($window) { $script:exiting = $true; $window.Close(); $window.Dispose() }
    $absolute = [IO.Path]::GetFullPath($testRoot)
    if (-not $absolute.StartsWith([IO.Path]::GetFullPath([IO.Path]::GetTempPath()).TrimEnd('\') + '\', [StringComparison]::OrdinalIgnoreCase)) { throw 'Unsafe cleanup.' }
    Remove-Item -LiteralPath $absolute -Recurse -Force
}
Write-Host 'All Multihop.Tor tests passed.'
