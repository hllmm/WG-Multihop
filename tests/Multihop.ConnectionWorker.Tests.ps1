$ErrorActionPreference = 'Stop'
$repoRoot = Split-Path -Parent $PSScriptRoot
. (Join-Path $repoRoot 'Multihop.ps1')
function Assert-ConnectionWorker([bool]$Condition, [string]$Message) {
    if (-not $Condition) { throw "FAIL: $Message" }
    Write-Host "PASS: $Message"
}
function Wait-ConnectionWorker([scriptblock]$Condition) {
    $deadline = [DateTime]::UtcNow.AddSeconds(20)
    while (-not (& $Condition)) {
        if ([DateTime]::UtcNow -gt $deadline) { throw "Worker timeout: $($script:WorkerProgress); $($script:UiWorker.Status.Details)" }
        [Windows.Forms.Application]::DoEvents()
        Receive-MultihopUiWorker
        Start-Sleep -Milliseconds 10
    }
}
$testRoot = Join-Path ([IO.Path]::GetTempPath()) ('multihop-connection-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $testRoot | Out-Null
New-Item -ItemType Directory -Path (Join-Path $testRoot 'imported') | Out-Null
$script:MultihopDataRoot = $testRoot
Reset-MultihopSettingsDataRootPaths
$script:settings.WaitSeconds = 1
$script:settings.ExitMtu = 1100
$script:settings.WireGuardExe = Join-Path $testRoot 'wireguard.exe'
[IO.File]::WriteAllText($script:settings.WireGuardExe, 'mock only')
foreach ($kind in @('Main', 'Exit')) {
    $plain = Join-Path $testRoot "$kind.conf"
    [IO.File]::WriteAllText($plain, "[Interface]`r`nPrivateKey = dummy`r`nAddress = 172.16.0.2/32, 2001:db8::2/128`r`nDNS = 1.1.1.1`r`n[Peer]`r`nPublicKey = dummy`r`nEndpoint = 203.0.113.1:2408`r`nAllowedIPs = 0.0.0.0/0")
    Protect-MultihopConfig -SourcePath $plain -DestinationPath (Join-Path $testRoot "imported\$kind.conf") | Out-Null
}
$fixture = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'Connection.Mock.ps1') -Raw
$source = (Get-Content -LiteralPath (Join-Path $repoRoot 'Multihop.ps1') -Raw) + "`r`n" +
    (Get-Content -LiteralPath (Join-Path $PSScriptRoot 'Firewall.Mock.ps1') -Raw) + "`r`n" + $fixture
$source += @'

function Get-MultihopLeakAdapters { throw 'mock capture unavailable' }
'@
function Show-MultihopMessage {
    param($Message, $Title, $Buttons, $Icon)
    if ($Title -eq 'IP Sızıntı Testi' -and $script:DeclineLeak) { return [Windows.Forms.DialogResult]::No }
    if ($Title -eq 'IP Sızıntı Testi Sonucu') { $script:LeakDialog = $Message }
    if ($Title -eq 'Multihop Hata') { $script:FailureDialogUiState = $script:ConnectionOperation }
    return [Windows.Forms.DialogResult]::Yes
}
$window = $null
try {
    Initialize-MultihopUiWorker -Source $source
    $window = New-MultihopMainWindow
    Wait-ConnectionWorker { $script:UiWorker.Status -and -not $script:UiWorker.Handle }
    Start-MultihopUiOperation -Action Connect
    Wait-ConnectionWorker { -not $script:ConnectionOperation }
    Assert-ConnectionWorker $script:UiWorker.Status.Verified 'Real worker connection completes with equal endpoints and a dynamic sharing rule'
    Assert-ConnectionWorker ($script:LastConnectivityCheck.ExitMtu -eq 1340 -and $script:UiWorker.Status.Details.Contains('1340 (3/3')) "Two-hop auto MTU uses the stable ceiling and reports the result $script:LastConnectivityCheck"
    Assert-ConnectionWorker ((Get-Content (Join-Path $testRoot 'multihop.log') -Raw).Contains('DNS tüneli gerekmiyor')) 'Numeric Exit skips the bootstrap tunnel'
    Assert-ConnectionWorker $script:UiWorker.Status.ProtectionVerified 'Real policy audit accepts the mocked active guard'
    Assert-ConnectionWorker $window.Controls['LeakTest'].Enabled 'Leak test enabled on verified WireGuard'
    $script:DeclineLeak = $true
    Start-MultihopUiOperation -Action LeakTest
    Assert-ConnectionWorker (-not $script:ConnectionOperation -and -not $script:LeakDialog) 'Declining the interruption prompt does nothing'
    $script:DeclineLeak = $false
    Start-MultihopUiOperation -Action LeakTest
    Wait-ConnectionWorker { -not $script:ConnectionOperation }
    Assert-ConnectionWorker ($script:LeakDialog -like '*EKSİK ÖLÇÜM*mock capture unavailable*' -and $script:UiWorker.Status.Verified) "UI receives the report without releasing protection: $script:LeakDialog"
    Start-MultihopUiOperation -Action Disconnect
    Wait-ConnectionWorker { -not $script:ConnectionOperation }
    if ($script:UiWorker.Installed) { throw "Disconnect failed: $($script:UiWorker.Status.Details)`r`n$((Get-Content (Join-Path $testRoot 'multihop.log') -Tail 18) -join "`r`n")" }
    Assert-ConnectionWorker (-not $script:UiWorker.Installed -and -not (Test-Path (Join-Path $testRoot 'runtime\kill-switch-state.json'))) 'Disconnect restores guard after successful mocked connection'
    $exitPlainPath = Join-Path $testRoot 'Exit.conf'
    Unprotect-MultihopConfig -EncryptedPath (Join-Path $testRoot 'imported\Exit.conf.encrypted') -DestinationPath $exitPlainPath | Out-Null
    $numericExitConfig = [IO.File]::ReadAllText($exitPlainPath)
    [IO.File]::WriteAllText($exitPlainPath, $numericExitConfig.Replace('203.0.113.1:2408', 'exit.example.test:2408'))
    Protect-MultihopConfig -SourcePath $exitPlainPath -DestinationPath (Join-Path $testRoot 'imported\Exit.conf') | Out-Null
    $script:settings.LossAbove = 1280
    Start-MultihopUiOperation -Action Connect
    Wait-ConnectionWorker { -not $script:ConnectionOperation }
    Assert-ConnectionWorker ($script:UiWorker.Status.Verified -and $script:UiWorker.Status.ProtectionVerified) 'Hostname Exit connects with encrypted-only DNS and removes all bootstrap permissions before final tunnels start'
    Assert-ConnectionWorker ($script:LastConnectivityCheck.ExitMtu -eq 1276 -and $script:settings.ExitMtu -eq 1100) 'Loss on large probes reduces the session MTU without overwriting the fallback'
    Assert-ConnectionWorker ('Mtu:1276' -in $script:UiWorker.Runspace.SessionStateProxy.GetVariable('MockOperations')) 'Smaller MTU applied to active Exit only'
    Start-MultihopUiOperation -Action Disconnect
    Wait-ConnectionWorker { -not $script:ConnectionOperation }
    Assert-ConnectionWorker (-not $script:UiWorker.Installed -and -not (Test-Path (Join-Path $testRoot 'runtime\kill-switch-state.json'))) 'Hostname connection disconnect restores the original network policy'
    [IO.File]::WriteAllText($exitPlainPath, $numericExitConfig)
    Protect-MultihopConfig -SourcePath $exitPlainPath -DestinationPath (Join-Path $testRoot 'imported\Exit.conf') | Out-Null
    $script:settings.WaitSeconds = 10
    $script:settings.PendingRoute = 'Main'
    Start-MultihopUiOperation -Action Connect
    Wait-ConnectionWorker { $script:WorkerProgress -like 'Main tüneli için rota bekleniyor*' }
    $stopButton = $window.Controls | Where-Object Name -eq 'Disconnect'
    Assert-ConnectionWorker $stopButton.Enabled 'Disconnect remains enabled while connection is pending'
    $watch = [Diagnostics.Stopwatch]::StartNew()
    Start-MultihopUiOperation -Action Disconnect
    Wait-ConnectionWorker { -not $script:ConnectionOperation -and -not $script:UiWorker.Installed }
    $watch.Stop()
    Assert-ConnectionWorker ($watch.ElapsedMilliseconds -lt 5000) 'Disconnect cancels connection delay and completes serialized cleanup'
    $script:settings.WaitSeconds = 1
    $script:settings.PendingRoute = ''
    $script:settings.FailPublicIp = $true
    Start-MultihopUiOperation -Action Connect
    Wait-ConnectionWorker { -not $script:ConnectionOperation }
    $rules = @($script:UiWorker.Runspace.SessionStateProxy.GetVariable('FirewallRules'))
    Assert-ConnectionWorker ($script:UiWorker.Installed -and @($rules | Where-Object { $_.Name -like '* - Lockdown' -and $_.Action -eq 'Block' }).Count -eq 1) 'Late verification failure cannot reopen the physical network'
    Start-MultihopUiOperation -Action Disconnect
    Wait-ConnectionWorker { -not $script:ConnectionOperation }
    Assert-ConnectionWorker (-not $script:UiWorker.Installed) 'Explicit disconnect releases retained lockdown'
    $script:settings.FailPublicIp = $false
    $script:settings.FailInstall = $true
    Start-MultihopUiOperation -Action Connect
    Wait-ConnectionWorker { -not $script:ConnectionOperation }
    Assert-ConnectionWorker (-not $script:UiWorker.Installed) 'Installer failure after partial service creation also removes that service'
    Assert-ConnectionWorker (-not (Test-Path (Join-Path $testRoot 'runtime\kill-switch-state.json'))) 'Partial installation rollback restores network policy instead of keeping orphan lockdown'
    Assert-ConnectionWorker ($script:UiWorker.Status.Summary -eq 'Bağlantı kurulamadı' -and $script:UiWorker.Status.Details.Contains('normal ağ ayarları geri yüklendi') -and -not $script:UiWorker.Status.Details.Contains('Trafik kilitlendi')) 'UI preserves final restored-network outcome without stale locked/connecting claims'
    Assert-ConnectionWorker ($script:FailureDialogUiState -eq 'Bağlantı kurulamadı') 'Main window stops showing Connecting before the failure dialog appears'
    $script:UiWorker.NextStatusAt = [DateTime]::MaxValue
    Wait-ConnectionWorker { -not $script:UiWorker.Handle }
    Close-MultihopUiWorker
}
finally {
    if ($script:UiWorker) {
        $script:UiWorker.CancelSignal.Set(); $script:UiWorker.NextStatusAt = [DateTime]::MaxValue
        try { Wait-ConnectionWorker { -not $script:UiWorker.Handle }; Close-MultihopUiWorker } catch { }
    }
    if ($window) { $script:exiting = $true; $window.Close(); $window.Dispose() }
    $absolute = [IO.Path]::GetFullPath($testRoot)
    if (-not $absolute.StartsWith([IO.Path]::GetFullPath([IO.Path]::GetTempPath()).TrimEnd('\') + '\', [StringComparison]::OrdinalIgnoreCase)) { throw 'Unsafe cleanup.' }
    Remove-Item -LiteralPath $absolute -Recurse -Force
}
Write-Host 'All Multihop.ConnectionWorker tests passed.'
