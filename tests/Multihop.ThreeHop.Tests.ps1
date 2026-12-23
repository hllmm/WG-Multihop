#requires -Version 5.1
param([string]$SnapshotPath = '')
$ErrorActionPreference = 'Stop'
$repoRoot = Split-Path -Parent $PSScriptRoot
. (Join-Path $repoRoot 'Multihop.ps1')
. (Join-Path $PSScriptRoot 'Firewall.Mock.ps1')
. (Join-Path $PSScriptRoot 'Connection.Mock.ps1')
function Assert-ThreeHop([bool]$Condition, [string]$Message) {
    if (-not $Condition) { throw "FAIL: $Message" }
    Write-Host "PASS: $Message"
}
function Assert-ThreeHopThrows([scriptblock]$Action, [string]$Message) {
    $thrown = $false
    try { & $Action | Out-Null } catch { $thrown = $true }
    Assert-ThreeHop $thrown $Message
}
function Wait-ThreeHop([scriptblock]$Condition) {
    $deadline = [DateTime]::UtcNow.AddSeconds(20)
    while (-not (& $Condition)) {
        if ([DateTime]::UtcNow -gt $deadline) { throw "Worker timeout: $($script:UiWorker.Status.Details)" }
        [Windows.Forms.Application]::DoEvents()
        Receive-MultihopUiWorker
        Start-Sleep -Milliseconds 10
    }
}
function Show-MultihopMessage { return [Windows.Forms.DialogResult]::Yes }
$testRoot = Join-Path ([IO.Path]::GetTempPath()) ('multihop-three-hop-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $testRoot | Out-Null
$script:MultihopDataRoot = $testRoot
Reset-MultihopSettingsDataRootPaths
$script:settings.WaitSeconds = 1
$script:settings.ExitMtu = 1100
$script:settings.WireGuardExe = Join-Path $testRoot 'wireguard.exe'
[IO.File]::WriteAllText($script:settings.WireGuardExe, 'mock only')
$window = $null
try {
    Assert-ThreeHop ((@(Get-MultihopActiveKinds) -join ',') -eq 'Main,Exit') 'Existing installations default to two hops'
    foreach ($kind in @('Main', 'Middle', 'Exit')) {
        $plain = Join-Path $testRoot "$kind.conf"
        $endpoint = if ($kind -eq 'Middle') { 'middle.example.test' } else { '203.0.113.1' }
        [IO.File]::WriteAllText($plain, "[Interface]`r`nPrivateKey = private-fixture`r`nAddress = 172.16.0.2/32, 2001:db8::2/128`r`nDNS = 1.1.1.1`r`n[Peer]`r`nPublicKey = public-fixture`r`nEndpoint = ${endpoint}:2408`r`nAllowedIPs = 0.0.0.0/0")
        Import-MultihopConfigSecure -Kind $kind -SourcePath $plain | Out-Null
    }
    $savedMiddle = $script:settings.ImportedMiddleConfigPath
    Set-MultihopMiddleEnabled $true
    Assert-ThreeHop ((@(Get-MultihopActiveKinds) -join ',') -eq 'Main,Middle,Exit') 'Adding a hop inserts Middle between Main and Exit'
    $script:settings.MiddleEnabled = $false
    Load-MultihopSettings
    Assert-ThreeHop ($script:settings.MiddleEnabled -and $script:settings.ImportedMiddleConfigPath -eq $savedMiddle) 'Hop count and Middle selection survive settings reload'
    $staging = Copy-MultihopImportedConfigsToStaging
    Assert-ThreeHop ((Get-Content -LiteralPath $staging.MiddleConfigPath -Raw).Contains('middle.example.test')) 'Staging decrypts the selected Middle config'
    New-MultihopMiddleRuntimeConfig -ImportedConfigPath $staging.MiddleConfigPath -MiddleIPv4 '192.0.2.5' -ExitIPv4 '203.0.113.1'
    Set-MultihopRelayExitConfig -ConfigPath $script:settings.RuntimeMiddleConfigPath -RelayPort 53100 -ListenPort 53101 -AllowedIPsValue '203.0.113.1/32'
    $middleRuntime = Get-Content -LiteralPath $script:settings.RuntimeMiddleConfigPath -Raw
    Assert-ThreeHop ($middleRuntime -match 'Endpoint = 127.0.0.1:53100' -and $middleRuntime -match 'AllowedIPs = 203.0.113.1/32' -and $middleRuntime -notmatch '(?m)^DNS\s*=') 'Middle uses loopback, only routes Exit and supplies no DNS'
    Assert-ThreeHop ((Read-MultihopEncryptedConfig $savedMiddle).Contains('middle.example.test')) 'Runtime rewriting preserves the encrypted import'
    Remove-MultihopRuntimeConfigs
    Assert-ThreeHop (-not (Test-Path $script:settings.RuntimeMiddleConfigPath)) 'Cleanup removes Middle runtime files'

    $window = New-MultihopMainWindow
    $window.Show()
    [Windows.Forms.Application]::DoEvents()
    Assert-ThreeHop ($window.Controls['SelectMiddle'].Visible -and $window.Controls['ToggleMiddle'].Text -like '*Hop Çıkar*') 'Three-hop UI exposes Middle selection and the remove-hop button'
    $window.Controls['ToggleMiddle'].PerformClick()
    Assert-ThreeHop (-not $script:settings.MiddleEnabled -and -not $window.Controls['SelectMiddle'].Visible -and (Test-Path $savedMiddle)) 'Removing a hop preserves its saved config and returns to two hops'
    $window.Controls['ToggleMiddle'].PerformClick()
    Assert-ThreeHop ($script:settings.MiddleEnabled -and $window.Controls['SelectMiddle'].SelectedItem.Path -eq $savedMiddle) 'Re-adding the hop restores the previous selection'
    $script:settings.ImportedMiddleConfigPath = ''
    Refresh-MultihopMainWindow
    Assert-ThreeHop (-not $window.Controls['Connect'].Enabled) 'Three-hop Connect requires a Middle selection'
    Assert-ThreeHopThrows { Copy-MultihopImportedConfigsToStaging } 'A missing Middle config cannot start a connection'
    $script:settings.ImportedMiddleConfigPath = $savedMiddle
    $script:ConnectionOperation = 'Connecting'
    Refresh-MultihopMainWindow
    Assert-ThreeHop (-not $window.Controls['ToggleMiddle'].Enabled -and -not $window.Controls['ImportMiddle'].Enabled) 'Hop changes and import are disabled during connection'
    Assert-ThreeHopThrows { Set-MultihopMiddleEnabled $false } 'The API also rejects changing hop count while busy'
    $script:ConnectionOperation = $null

    $source = (Get-Content -LiteralPath (Join-Path $repoRoot 'Multihop.ps1') -Raw) + "`r`n" +
        (Get-Content -LiteralPath (Join-Path $PSScriptRoot 'Firewall.Mock.ps1') -Raw) + "`r`n" +
        (Get-Content -LiteralPath (Join-Path $PSScriptRoot 'Connection.Mock.ps1') -Raw)
    Initialize-MultihopUiWorker -Source $source
    Wait-ThreeHop { $script:UiWorker.Status -and -not $script:UiWorker.Handle }
    Start-MultihopUiOperation Connect
    Wait-ThreeHop { -not $script:ConnectionOperation }
    Assert-ThreeHop ($script:UiWorker.Status.Verified -and $script:UiWorker.Status.ProtectionVerified -and $script:UiWorker.Status.MiddleRunning) "Three-hop worker verifies all tunnels and the firewall: $($script:UiWorker.Status.Summary)"
    Assert-ThreeHop ($script:LastConnectivityCheck.ExitMtu -eq 1260 -and (Get-Content $script:settings.RuntimeMiddleConfigPath -Raw).Contains('MTU = 1340')) 'Three-hop MTUs account for both nested tunnels'
    $script:UiWorker.NextStatusAt = [DateTime]::MaxValue
    Wait-ThreeHop { -not $script:UiWorker.Handle }
    $operations = @($script:UiWorker.Runspace.SessionStateProxy.GetVariable('MockOperations'))
    Assert-ThreeHop (($operations -join ',').Contains('Start:Main,Relay:Middle,Start:Middle,Relay:Exit,Start:Exit')) 'Tunnels and relays start in Main -> Middle -> Exit order'
    Assert-ThreeHop ($script:MiddleRelay.MainInterfaceIndex -eq 77 -and $script:ExitRelay.MainInterfaceIndex -eq 78) 'Each relay is pinned to its own upstream interface'
    $rules = @($script:UiWorker.Runspace.SessionStateProxy.GetVariable('FirewallRules'))
    $middleAllow = $rules | Where-Object Name -like '*Main-only Middle Relay'
    $exitAllow = $rules | Where-Object Name -like '*Main-only Exit Relay'
    $middleBlock = $rules | Where-Object Name -like '*Block Middle Relay Outside Main'
    $exitBlock = $rules | Where-Object Name -like '*Block Exit Relay Outside Main'
    Assert-ThreeHop ($middleAllow.InterfaceAlias -eq 'Main' -and $exitAllow.InterfaceAlias -eq 'Middle' -and $middleBlock.LocalPort -eq '54100' -and $exitBlock.LocalPort -eq '54000') 'Separate firewall rules bind each relay without cross-blocking shared server endpoints'
    Assert-ThreeHop (@($rules | Where-Object { $_.Name -like '*Allow Exit Tunnel' -and $_.InterfaceAlias -eq 'Exit' }).Count -eq 1 -and @($rules | Where-Object { $_.Action -eq 'Allow' -and $_.Protocol -eq 'Any' -and $_.InterfaceAlias -eq 'Middle' }).Count -eq 0) 'Application traffic is allowed only on the final Exit tunnel'
    Assert-ThreeHop (-not (Test-Path (Join-Path $testRoot 'runtime\Main.dns.conf')) -and @($rules | Where-Object Name -like '*Bootstrap DNS*').Count -eq 0) 'Middle hostname resolution removes the bootstrap tunnel and DNS permissions'
    Assert-ThreeHop (-not $window.Controls['ToggleMiddle'].Enabled) 'Connected sessions cannot change their hop count'
    if ($SnapshotPath) {
        Refresh-MultihopMainWindow
        $bitmap = New-Object Drawing.Bitmap($window.ClientSize.Width, $window.ClientSize.Height)
        try { $window.DrawToBitmap($bitmap, $window.ClientRectangle); $bitmap.Save($SnapshotPath) }
        finally { $bitmap.Dispose() }
    }

    # Simulate failures in the existing runspace without changing live networking.
    $script:MiddleRelay.IsRunning = $false
    Request-MultihopUiStatus
    Wait-ThreeHop { -not $script:UiWorker.Status.Verified -and -not $script:UiWorker.Handle }
    Assert-ThreeHop (-not $script:UiWorker.Status.MainOnlyVerified) 'A stopped Middle relay cannot retain verified status'
    $script:MiddleRelay.IsRunning = $true
    $script:settings.FailUninstallName = 'Middle'
    Start-MultihopUiOperation Disconnect
    Wait-ThreeHop { -not $script:ConnectionOperation }
    Assert-ThreeHop ($script:UiWorker.Installed -and (Test-Path (Join-Path $testRoot 'runtime\kill-switch-state.json')) -and (Test-Path $script:settings.RuntimeMiddleConfigPath)) 'Failed Middle removal retains protection and recovery config'
    $script:settings.FailUninstallName = ''
    Start-MultihopUiOperation Disconnect
    Wait-ThreeHop { -not $script:ConnectionOperation }
    Assert-ThreeHop (-not $script:UiWorker.Installed -and -not (Test-Path (Join-Path $testRoot 'runtime\kill-switch-state.json'))) 'Retry removes all three services before restoring normal networking'

    $script:settings.FailInstallName = 'Middle'
    Start-MultihopUiOperation Connect
    Wait-ThreeHop { -not $script:ConnectionOperation }
    Assert-ThreeHop (-not $script:UiWorker.Installed -and -not (Test-Path (Join-Path $testRoot 'runtime\kill-switch-state.json'))) 'Partial Middle installation rolls back all services and firewall state'
    $script:settings.FailInstallName = ''

    # The same server address/port can appear at multiple hops.
    $middlePlain = Join-Path $testRoot 'Middle.conf'
    Unprotect-MultihopConfig -EncryptedPath $savedMiddle -DestinationPath $middlePlain | Out-Null
    $content = [IO.File]::ReadAllText($middlePlain).Replace('middle.example.test', '203.0.113.1')
    [IO.File]::WriteAllText($middlePlain, $content)
    Protect-MultihopConfig -SourcePath $middlePlain -DestinationPath ($savedMiddle -replace '\.encrypted$', '') | Out-Null
    Start-MultihopUiOperation Connect
    Wait-ThreeHop { -not $script:ConnectionOperation }
    Assert-ThreeHop ($script:UiWorker.Status.Verified -and $script:MiddleRelay.RemoteAddress -eq $script:ExitRelay.RemoteAddress) 'Three numeric hops support the same server IP and port with separate scoped relays'
    Start-MultihopUiOperation Disconnect
    Wait-ThreeHop { -not $script:ConnectionOperation }
    Assert-ThreeHop (-not $script:UiWorker.Installed) 'The shared-address chain disconnects successfully'

    $script:settings.WaitSeconds = 2
    $script:settings.PendingRoute = 'Middle'
    Start-MultihopUiOperation Connect
    Wait-ThreeHop { $script:WorkerProgress -like 'Middle tüneli için*' }
    Start-MultihopUiOperation Disconnect
    Wait-ThreeHop { -not $script:ConnectionOperation }
    Assert-ThreeHop (-not $script:UiWorker.Installed -and -not (Test-Path (Join-Path $testRoot 'runtime\kill-switch-state.json'))) 'Cancellation after Middle starts serializes cleanup of the partial chain'
    $script:UiWorker.NextStatusAt = [DateTime]::MaxValue
    Wait-ThreeHop { -not $script:UiWorker.Handle }
    Close-MultihopUiWorker

    # Recovery checks include Middle even if settings now say two hops.
    $script:settings.MiddleEnabled = $false
    $script:MockInstalled.Middle = $true
    Assert-ThreeHop (-not (Test-MultihopConfigChangesAllowed)) 'A surviving Middle service locks config changes even in two-hop mode'
    [IO.File]::WriteAllText($script:settings.RuntimeMiddleConfigPath, 'recovery sentinel')
    Start-MultihopConnection
    Assert-ThreeHop ((Get-Content $script:settings.RuntimeMiddleConfigPath -Raw) -eq 'recovery sentinel') 'Repeated Connect preserves a surviving Middle service config'
    $script:MockInstalled.Clear()
}
finally {
    if ($script:UiWorker) {
        $script:UiWorker.CancelSignal.Set()
        $script:UiWorker.NextStatusAt = [DateTime]::MaxValue
        try { Wait-ThreeHop { -not $script:UiWorker.Handle }; Close-MultihopUiWorker } catch { }
    }
    if ($window) { $script:exiting = $true; $window.Close(); $window.Dispose() }
    $absolute = [IO.Path]::GetFullPath($testRoot)
    if (-not $absolute.StartsWith([IO.Path]::GetFullPath([IO.Path]::GetTempPath()).TrimEnd('\') + '\', [StringComparison]::OrdinalIgnoreCase)) { throw 'Unsafe cleanup.' }
    Remove-Item -LiteralPath $absolute -Recurse -Force
}
Write-Host 'All Multihop.ThreeHop tests passed.'
