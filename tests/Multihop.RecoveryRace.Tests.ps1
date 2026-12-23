$ErrorActionPreference = 'Stop'
$repoRoot = Split-Path -Parent $PSScriptRoot
. (Join-Path $repoRoot 'Multihop.ps1')
. (Join-Path $PSScriptRoot 'Firewall.Mock.ps1')
function Assert-Recovery {
    param([bool]$Condition, [string]$Message)
    if (-not $Condition) { throw "FAIL: $Message" }
    Write-Host "PASS: $Message"
}
$testRoot = Join-Path ([IO.Path]::GetTempPath()) ('multihop-race-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $testRoot | Out-Null
$statePath = Join-Path $testRoot 'runtime\kill-switch-state.json'
$engine = $null; $runspace = $null
$testApplicationMutexName = 'Global\WireGuardMultihop.Application.Test.' + [guid]::NewGuid().ToString('N')
$testEnterSource = (Get-Item Function:\Enter-MultihopApplicationInstance).ScriptBlock.ToString().Replace('Global\WireGuardMultihop.Application', $testApplicationMutexName)
Set-Item Function:\Enter-MultihopApplicationInstance -Value ([scriptblock]::Create($testEnterSource))
try {
    Enable-MultihopKillSwitch -MainEndpointIPv4Address '203.0.113.1' -WireGuardPath 'C:\WireGuard\wireguard.exe' -StatePath $statePath | Out-Null
    $runspace = [Management.Automation.Runspaces.RunspaceFactory]::CreateRunspace()
    $runspace.ThreadOptions = 'ReuseThread'; $runspace.Open()
    $runspace.SessionStateProxy.SetVariable('SourcePath', (Join-Path $repoRoot 'Multihop.ps1'))
    $runspace.SessionStateProxy.SetVariable('MockPath', (Join-Path $PSScriptRoot 'Firewall.Mock.ps1'))
    $runspace.SessionStateProxy.SetVariable('StatePath', $statePath)
    $runspace.SessionStateProxy.SetVariable('TestEnterSource', $testEnterSource)
    $ready = [Threading.ManualResetEventSlim]::new($false)
    $runspace.SessionStateProxy.SetVariable('Ready', $ready)
    $engine = [Management.Automation.PowerShell]::Create(); $engine.Runspace = $runspace
    [void]$engine.AddScript(@'
        $ErrorActionPreference = 'Stop'
        . $SourcePath
        . $MockPath
        Set-Item Function:\Enter-MultihopApplicationInstance -Value ([scriptblock]::Create($TestEnterSource))
        $Ready.Set()
        $failed = $false
        try { Enable-MultihopKillSwitchLockdown -StatePath $StatePath }
        catch { $failed = $true }
        [pscustomobject]@{ Rejected = $failed; Rules = $script:FirewallRules.Count; Mutations = $script:FirewallCalls.Count }
'@)
    # Compete using a REAL named Windows mutex; firewall cmdlets remain mocked.
    $handle = $null
    Invoke-MultihopFirewallTransaction -Operation {
        $handle = $engine.BeginInvoke()
        if (-not $ready.Wait(5000)) { throw 'Competitor initialization timed out.' }
        Start-Sleep -Milliseconds 100
        Assert-Recovery (-not $handle.IsCompleted) 'Concurrent lockdown waits while disconnect owns the transaction'
        Disable-MultihopKillSwitch -StatePath $statePath | Out-Null
        Assert-Recovery (-not (Test-Path $statePath) -and -not (Test-Path "$statePath.recovery")) 'Disconnect commits rule and journal cleanup under one lock'
        $script:raceHandle = $handle
    }
    $result = $engine.EndInvoke($script:raceHandle)[0]
    Assert-Recovery ($result.Rejected -and $result.Rules -eq 0 -and $result.Mutations -eq 0) 'Waiting stale audit rechecks the deleted journal and cannot relock the network'
    Assert-Recovery (Enter-MultihopApplicationInstance) 'First UI acquires lifetime ownership'
    $engine.Commands.Clear()
    [void]$engine.AddScript('Enter-MultihopApplicationInstance')
    $handle = $engine.BeginInvoke()
    $second = $engine.EndInvoke($handle)[0]
    Assert-Recovery (-not [bool]$second) 'A second UI thread cannot acquire the same application instance'
    Exit-MultihopApplicationInstance
    $engine.Commands.Clear()
    [void]$engine.AddScript('$owned = Enter-MultihopApplicationInstance; if ($owned) { Exit-MultihopApplicationInstance }; $owned')
    $handle = $engine.BeginInvoke()
    Assert-Recovery ([bool]($engine.EndInvoke($handle)[0])) 'UI ownership is released for a subsequent clean start'
    $originalResolver = (Get-Item Function:\Resolve-MultihopIPv4Address).ScriptBlock
    function Resolve-MultihopIPv4Address { param([string]$HostName) return '203.0.113.1' }
    Assert-Recovery ((Resolve-MultihopMainEndpointAddress 'main.example.com') -eq '203.0.113.1') 'Main hostname resolves before firewall activation instead of being rejected'
    Set-Item Function:\Resolve-MultihopIPv4Address -Value $originalResolver
    $script:RouteLowMissing = $false
    function Get-NetRoute {
        param($AddressFamily, $InterfaceAlias, $PolicyStore, $ErrorAction)
        if (-not $script:RouteLowMissing) { [pscustomobject]@{ InterfaceAlias = 'Exit'; DestinationPrefix = '0.0.0.0/1' } }
        [pscustomobject]@{ InterfaceAlias = 'Exit'; DestinationPrefix = '128.0.0.0/1' }
    }
    Assert-MultihopFullTunnelRoutes -InterfaceAlias Exit
    $script:RouteLowMissing = $true
    $rejected = $false
    try { Assert-MultihopFullTunnelRoutes -InterfaceAlias Exit } catch { $rejected = $_.Exception.Message.Contains('0.0.0.0/1') }
    Assert-Recovery $rejected 'Missing lower-half route cannot be accepted as full tunnel'
    # Exercise the real connection error/rollback flow with system calls replaced.
    $script:MultihopDataRoot = $testRoot
    Reset-MultihopSettingsDataRootPaths
    $stageMain = Join-Path $testRoot 'stage-Main.conf'
    $stageExit = Join-Path $testRoot 'stage-Exit.conf'
    [IO.File]::WriteAllText($stageMain, "[Interface]`r`nDNS = 1.1.1.1`r`n[Peer]`r`nEndpoint = 203.0.113.1:51820`r`nAllowedIPs = 0.0.0.0/0")
    [IO.File]::WriteAllText($stageExit, "[Interface]`r`nDNS = 1.1.1.1`r`n[Peer]`r`nEndpoint = 203.0.113.2:51820`r`nAllowedIPs = 0.0.0.0/0")
    function Copy-MultihopImportedConfigsToStaging { return [pscustomobject]@{ MainConfigPath = $stageMain; ExitConfigPath = $stageExit } }
    function Assert-MultihopConnectionPreconditions { }
    function Refresh-MultihopMainWindow { }
    function Show-MultihopMessage { return [Windows.Forms.DialogResult]::Yes }
    function Enable-MultihopMainEndpointBypassRoute { return 'mock route' }
    function Disable-MultihopMainEndpointBypassRoute { return 'mock route removed' }
    $script:MockTunnelSurvives = $false
    function Test-WireGuardTunnelInstalled { return $script:MockTunnelSurvives }
    function Uninstall-MultihopWireGuardTunnel { return 'mock uninstall; surviving-service state controlled by test' }
    function Invoke-MultihopNativeCommand { throw 'Native helper execution is forbidden in firewall recovery tests' }
    function Install-MultihopWireGuardTunnel { throw 'forced installer failure' }
    Start-MultihopConnection
    Assert-Recovery (-not (Test-Path $statePath) -and @($script:FirewallRules | Where-Object Name -like 'WireGuard Multihop - KillSwitch*').Count -eq 0) 'Real startup error path restores firewall when no tunnel survives'
    function Install-MultihopWireGuardTunnel { $script:MockTunnelSurvives = $true; throw 'installed service cannot start' }
    Start-MultihopConnection
    Assert-Recovery ((Test-Path $statePath) -and @($script:FirewallRules | Where-Object Name -like '*KillSwitch - Lockdown').Count -eq 1) 'Real startup error path preserves protection if a tunnel service survives'
    $script:MockTunnelSurvives = $false
    Disable-MultihopKillSwitch -StatePath $statePath | Out-Null
}
finally {
    Exit-MultihopApplicationInstance
    if ($engine) { $engine.Dispose() }
    if ($runspace) { $runspace.Dispose() }
    if ($ready) { $ready.Dispose() }
    $absoluteRoot = [IO.Path]::GetFullPath($testRoot)
    if (-not $absoluteRoot.StartsWith([IO.Path]::GetFullPath([IO.Path]::GetTempPath()), [StringComparison]::OrdinalIgnoreCase)) { throw 'Unsafe cleanup path.' }
    Remove-Item -LiteralPath $absoluteRoot -Recurse -Force
}
Write-Host 'All Multihop.RecoveryRace tests passed.'
