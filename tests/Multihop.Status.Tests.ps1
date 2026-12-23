$ErrorActionPreference = 'Stop'
. (Join-Path (Split-Path -Parent $PSScriptRoot) 'Multihop.ps1')

function Assert-Status {
    param([bool]$Condition, [string]$Message)
    if (-not $Condition) { throw "FAIL: $Message" }
    Write-Host "PASS: $Message"
}

$testRoot = Join-Path ([IO.Path]::GetTempPath()) ('multihop-status-' + [guid]::NewGuid())
New-Item -ItemType Directory -Path $testRoot | Out-Null
$script:MultihopDataRoot = $testRoot
Reset-MultihopSettingsDataRootPaths
try {
    $source = Join-Path $testRoot 'preview.conf'
    $config = "[Interface]`r`nPrivateKey = private-secret`r`nAddress = 10.0.0.2/32`r`n[Peer]`r`nPublicKey = public-value`r`nPresharedKey = shared-secret`r`n# PrivateKey = commented-secret`r`nEndpoint = example.com:51820"
    [IO.File]::WriteAllText($source, $config)
    $script:settings.ImportedMainConfigPath = Protect-MultihopConfig -SourcePath $source -DestinationPath (Join-Path $testRoot 'Main.conf')
    $runtimeDir = Join-Path $testRoot 'runtime'
    New-Item -ItemType Directory -Path $runtimeDir | Out-Null
    [IO.File]::WriteAllText($script:settings.RuntimeMainConfigPath, 'active runtime sentinel')
    $encryptedBefore = [Convert]::ToBase64String([IO.File]::ReadAllBytes($script:settings.ImportedMainConfigPath))
    $preview = Get-MultihopImportedConfigPreview -Kind Main
    Assert-Status ($preview -notmatch 'private-secret|shared-secret|commented-secret') 'Preview masks private, preshared and commented keys'
    Assert-Status ($preview.Contains('PublicKey = public-value') -and $preview.Contains('Endpoint = example.com:51820')) 'Preview preserves useful config fields'
    Assert-Status (([IO.File]::ReadAllText($script:settings.RuntimeMainConfigPath)) -eq 'active runtime sentinel') 'Preview never overwrites an active runtime config'
    Assert-Status ($encryptedBefore -eq [Convert]::ToBase64String([IO.File]::ReadAllBytes($script:settings.ImportedMainConfigPath))) 'Preview leaves encrypted import unchanged'
    Assert-Status (@(Get-ChildItem -LiteralPath $runtimeDir).Count -eq 1) 'Preview creates no plaintext copies'
    Assert-Status ((Get-MultihopImportedConfigPreview -Kind Exit) -match 'henüz') 'Missing config is reported'
    $previewWindow = New-MultihopImportedConfigsWindow
    try {
        $tabs = $previewWindow.Controls[0]
        Assert-Status ($tabs.TabPages.Count -eq 2) 'Config viewer has Main and Exit tabs'
        Assert-Status ($tabs.TabPages[0].Controls[0].ReadOnly) 'Imported config content is read-only'
        Assert-Status ($tabs.TabPages[0].Controls[0].Text -notmatch 'private-secret|shared-secret') 'Config viewer displays only redacted content'
        Assert-Status ($tabs.TabPages[1].Controls[0].Text -match 'henüz') 'Missing Exit does not prevent Main preview'
    }
    finally { $previewWindow.Dispose() }
    [IO.File]::WriteAllText($script:settings.ImportedMainConfigPath, 'corrupt')
    $failed = $false
    try { Get-MultihopImportedConfigPreview -Kind Main | Out-Null } catch { $failed = $true }
    Assert-Status $failed 'Corrupt DPAPI import is rejected'

    $script:mockMainRunning = $true
    $script:mockExitRunning = $true
    $script:mockAge = 10
    $script:mockReceived = 5000
    $script:mockExitRoute = 'Main'
    $script:mockMainRoute = 'Ethernet'
    $script:mockInternetRoute = 'Exit'
    $script:mockHighRoute = 'Exit'
    $script:mockBadPeer = $false
    $script:mockWgFailure = $false
    $script:mockNoHandshake = $false
    function Test-WireGuardTunnelRunning {
        param([string]$ConfigPath)
        if ((Get-WireGuardTunnelName $ConfigPath) -eq 'Main') { return $script:mockMainRunning }
        return $script:mockExitRunning
    }
    function Invoke-MultihopWgShow {
        param([string]$TunnelName, [string]$Field)
        if ($script:mockWgFailure) { throw 'wg unavailable' }
        $timestamp = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds() - $script:mockAge
        if ($script:mockNoHandshake) { $timestamp = 0 }
        switch ($Field) {
            'latest-handshakes' { return "peer-key`t$timestamp" }
            'transfer' {
                if ($script:mockBadPeer) { return "other-peer`t5000`t2000" }
                return "peer-key`t$($script:mockReceived)`t2000"
            }
            'endpoints' {
                if ($TunnelName -eq 'Main') { return "peer-key`t203.0.113.1:51820" }
                return "peer-key`t203.0.113.2:51820"
            }
        }
    }
    function Get-MultihopRouteForRemoteIPv4 {
        param([string]$RemoteIPv4Address)
        $alias = switch ($RemoteIPv4Address) {
            '203.0.113.1' { $script:mockMainRoute }
            '203.0.113.2' { $script:mockExitRoute }
            '1.1.1.1' { $script:mockInternetRoute }
            '208.67.222.222' { $script:mockHighRoute }
        }
        return [pscustomobject]@{ InterfaceAlias = $alias }
    }
    $status = Get-MultihopConnectionStatus
    Assert-Status $status.Verified 'Two recent handshakes, received traffic and correct routes pass preliminary checks'
    Assert-Status ($status.Summary -eq 'Rota ve handshake kontrolleri geçti' -and $status.Details.Contains('Gerçek paket yolu henüz yakalama ile doğrulanmadı')) 'Successful preliminary checks do not claim packet capture proof'
    Assert-Status ($status.Details.Contains('203.0.113.2:51820') -and $status.Details.Contains('RX:')) 'Live endpoint and counters are displayed'
    $script:mockNoHandshake = $true
    Assert-Status (-not (Get-MultihopConnectionStatus).Verified) 'Running services without handshakes do not verify dual hop'
    $script:mockNoHandshake = $false
    $script:mockAge = 181
    Assert-Status (-not (Get-MultihopConnectionStatus).Verified) 'Stale handshake cannot produce a verified status'
    $script:mockAge = -60
    Assert-Status (-not (Get-MultihopConnectionStatus).Verified) 'Future handshake timestamp is not accepted'
    $script:mockAge = 10
    $script:mockReceived = 0
    Assert-Status (-not (Get-MultihopConnectionStatus).Verified) 'No received packets cannot produce a verified status'
    $script:mockReceived = 5000
    $script:mockExitRoute = 'Ethernet'
    Assert-Status (-not (Get-MultihopConnectionStatus).Verified) 'Exit endpoint bypassing Main is detected'
    $script:mockExitRoute = 'Main'
    $script:mockMainRoute = 'Exit'
    Assert-Status (-not (Get-MultihopConnectionStatus).Verified) 'Main endpoint incorrectly routed through Exit is detected'
    $script:mockMainRoute = 'Ethernet'
    $script:mockHighRoute = 'Ethernet'
    Assert-Status (-not (Get-MultihopConnectionStatus).Verified) 'Internet bypass in the upper IPv4 half is detected'
    $script:mockHighRoute = 'Exit'
    $script:mockBadPeer = $true
    Assert-Status (-not (Get-MultihopConnectionStatus).Verified) 'Transfer evidence from a different peer is rejected'
    $script:mockBadPeer = $false
    $script:mockWgFailure = $true
    Assert-Status (-not (Get-MultihopConnectionStatus).Verified) 'Unavailable WireGuard diagnostics are shown as unverified'
    $script:mockWgFailure = $false
    $script:mockExitRunning = $false
    Assert-Status (-not (Get-MultihopConnectionStatus).Verified) 'One active tunnel is not dual hop'
    $script:mockMainRunning = $false
    $status = Get-MultihopConnectionStatus
    Assert-Status (-not $status.Verified -and $status.Summary -eq 'Bağlantı kapalı') 'Disconnected state comes from actual service status'

    # A repeated Connect must not touch runtime files, even from the tray.
    function Test-WireGuardTunnelInstalled { return $true }
    function Copy-MultihopImportedConfigsToStaging { throw 'Must not stage an active connection' }
    function Refresh-MultihopMainWindow { }
    Start-MultihopConnection
    Assert-Status (([IO.File]::ReadAllText($script:settings.RuntimeMainConfigPath)) -eq 'active runtime sentinel') 'Repeated Connect preserves active configs'

    function Add-MultihopLog { param([string]$Message) }
    function Get-MultihopWireGuardEndpoint { return [pscustomobject]@{ Host = '203.0.113.1' } }
    function Find-NetRoute { return [pscustomobject]@{ InterfaceAlias = 'Exit' } }
    function Resolve-MultihopIPv4Address { return '203.0.113.5' }
    function Test-MultihopInternetPing { return $true }
    function Invoke-RestMethod { return '203.0.113.99' }
    $script:ConnectivityGuardCalls = 0
    function Enable-MultihopKillSwitch {
        $script:ConnectivityGuardCalls++
        throw 'Connectivity checks must never change the firewall'
    }
    Test-MultihopConnectivity
    Assert-Status ($script:ConnectivityGuardCalls -eq 0) 'Connectivity diagnostics never reactivate or change the kill switch'
    Assert-Status ($script:LastConnectivityCheck.PublicIPv4 -eq '203.0.113.99') 'Public IPv4 result is recorded'
    function Invoke-RestMethod { throw 'network unavailable' }
    Test-MultihopConnectivity
    Assert-Status ($script:LastConnectivityCheck.PublicIPv4 -eq 'Ölçülemedi') 'Failed public IPv4 test cannot reuse a previous result'
    function Invoke-RestMethod { return '<html>not an IP</html>' }
    Test-MultihopConnectivity
    Assert-Status ($script:LastConnectivityCheck.PublicIPv4 -eq 'Ölçülemedi') 'Invalid public IPv4 response is rejected'
}
finally {
    # The generated absolute directory is confined to the OS temp directory.
    if (-not ([IO.Path]::GetFullPath($testRoot)).StartsWith([IO.Path]::GetFullPath([IO.Path]::GetTempPath()), [StringComparison]::OrdinalIgnoreCase)) {
        throw 'Unexpected test cleanup path'
    }
    Remove-Item -LiteralPath $testRoot -Recurse -Force
}
Write-Host 'All Multihop.Status tests passed.'
