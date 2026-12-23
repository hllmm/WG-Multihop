#requires -Version 5.1
$ErrorActionPreference = 'Stop'
. (Join-Path (Split-Path -Parent $PSScriptRoot) 'Multihop.ps1')
function Assert-Mtu([bool]$Condition, [string]$Message) {
    if (-not $Condition) { throw "FAIL: $Message" }
    Write-Host "PASS: $Message"
}
function Add-MultihopLog { param($Message) }
function Get-MultihopRouteForRemoteIPv4 {
    param($RemoteIPv4Address)
    if ($RemoteIPv4Address -eq '1.1.1.1') { return [pscustomobject]@{ InterfaceAlias = $script:TargetAlias } }
    return [pscustomobject]@{ InterfaceIndex = 33; InterfaceAlias = 'Ethernet' }
}
function Get-NetIPInterface {
    [CmdletBinding()] param($AddressFamily, $InterfaceIndex)
    if ($InterfaceIndex -ne 33 -or $AddressFamily -ne 'IPv4') { throw 'Unexpected physical interface' }
    [pscustomobject]@{ NlMtu = $script:PhysicalMtu }
}
function Set-NetIPInterface {
    [CmdletBinding()] param($InterfaceAlias, $AddressFamily, $PolicyStore, $NlMtuBytes)
    if ($InterfaceAlias -ne 'Exit' -or $AddressFamily -ne 'IPv4' -or $PolicyStore -ne 'ActiveStore') { throw 'Wrong adapter or persistence' }
    $script:Applied = $NlMtuBytes
}
$root = Join-Path ([IO.Path]::GetTempPath()) ('multihop-mtu-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $root | Out-Null
$script:MultihopDataRoot = $root
$main = Join-Path $root 'Main.conf'
$middle = Join-Path $root 'Middle.conf'
$configs = [pscustomobject]@{ MainConfigPath = $main; MiddleConfigPath = $middle }
try {
    $script:settings.ExitMtu = 1100
    $script:PhysicalMtu = 1492
    [IO.File]::WriteAllText($main, "[Interface]`r`n# MTU = 1000`r`n")
    [IO.File]::WriteAllText($middle, "[Interface]`r`nmtu = 1220`r`n")
    $plan = Get-MultihopMtuPlan '192.0.2.1' $configs
    Assert-Mtu ($plan.Main -eq 1412 -and $plan.Exit -eq 1332) 'Nonstandard physical MTU and two hops'
    $script:settings.MiddleEnabled = $true
    $plan = Get-MultihopMtuPlan '192.0.2.1' $configs
    Assert-Mtu ($plan.Middle -eq 1220 -and $plan.Exit -eq 1140) 'A smaller provider MTU limits nested packets'
    [IO.File]::WriteAllText($main, "[Interface]`r`nMTU = 1180`r`n")
    $plan = Get-MultihopMtuPlan '192.0.2.1' $configs
    Assert-Mtu ($plan.Main -eq 1180 -and $plan.Middle -eq 1100 -and $plan.Exit -eq 1020) 'Main provider limit propagates to both downstream hops'
    $script:settings.AutoMtu = $false
    Save-MultihopSettings
    $script:settings.AutoMtu = $true
    Load-MultihopSettings
    $plan = Get-MultihopMtuPlan '192.0.2.1' $configs
    Assert-Mtu (-not $script:settings.AutoMtu -and $plan.Main -eq 0 -and $plan.Middle -eq 1180 -and $plan.Exit -eq 1100) 'Manual mode survives restart and preserves legacy MTUs'
    $script:settings.AutoMtu = $true
    $script:LastConnectivityCheck = [pscustomobject]@{ ExitMtu = 0; MtuSource = '' }
    $script:TargetAlias = 'Exit'
    $script:ProbeCalls = 0
    function Measure-MultihopMtu {
        param([int[]]$Sizes)
        $script:ProbeCalls++
        $counts = @{}
        foreach ($s in $Sizes) { $counts[$s] = 2 }
        return $counts
    }
    Select-MultihopExitMtu -Ceiling 1340 -PingOk $false
    Assert-Mtu ($script:Applied -eq 1100 -and $script:ProbeCalls -eq 0) 'Blocked ICMP uses the saved fallback immediately'
    $script:TargetAlias = 'Ethernet'
    Select-MultihopExitMtu -Ceiling 1340 -PingOk $true
    Assert-Mtu ($script:ProbeCalls -eq 0) 'No MTU probes over the wrong interface'
    $script:TargetAlias = 'Exit'
    Select-MultihopExitMtu -Ceiling 1340 -PingOk $true
    Assert-Mtu ($script:ProbeCalls -eq 1 -and $script:LastConnectivityCheck.ExitMtu -eq 1100 -and $script:LastConnectivityCheck.MtuSource -eq 'yedek') 'Intermittent replies cannot qualify as a stable MTU'
    $script:Applied = 0
    Select-MultihopExitMtu -Ceiling 1020 -PingOk $false
    Assert-Mtu ($script:LastConnectivityCheck.ExitMtu -eq 1020 -and $script:Applied -eq 0) 'Fallback cannot exceed the available packet budget'

    $script:settings.WaitSeconds = 10
    $watch = [Diagnostics.Stopwatch]::StartNew()
    $answer = Wait-MultihopRouteReady 'Main' { 'ready' }
    Assert-Mtu ($answer -eq 'ready' -and $watch.ElapsedMilliseconds -lt 1000) 'A ready route bypasses the configured ten-second wait'
    $script:Checks = 0
    $answer = Wait-MultihopRouteReady 'Main' {
        $script:Checks++
        if ($script:Checks -lt 2) { throw 'route pending' }
        'ready'
    }
    Assert-Mtu ($answer -eq 'ready' -and $script:Checks -eq 2) 'Transient route lookup failure retried immediately on the next poll'
    $script:settings.WaitSeconds = 1
    $blocked = $false
    try { Wait-MultihopRouteReady 'Main' { throw 'wrong upstream' } }
    catch { $blocked = $_.Exception.Message -eq 'wrong upstream' }
    Assert-Mtu $blocked 'Persistent route error is propagated at the deadline'
}
finally {
    foreach ($path in @($main, $middle, (Join-Path $root 'multihop-settings.json'))) {
        if (Test-Path -LiteralPath $path) { Remove-Item -LiteralPath $path -Force }
    }
    [IO.Directory]::Delete($root)
}
Write-Host 'All Multihop.Mtu tests passed.'
