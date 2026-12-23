$ErrorActionPreference = 'Stop'
. (Join-Path (Split-Path -Parent $PSScriptRoot) 'Multihop.ps1')
. (Join-Path $PSScriptRoot 'Firewall.Mock.ps1')
function Assert-Sharing([bool]$Condition, [string]$Message) {
    if (-not $Condition) { throw "FAIL: $Message" }
    Write-Host "PASS: $Message"
}
$testRoot = Join-Path ([IO.Path]::GetTempPath()) ('multihop-sharing-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $testRoot | Out-Null
$statePath = Join-Path $testRoot 'kill-switch-state.json'
try {
    $script:FirewallSharingRunning = $true
    $script:FirewallSharingDependents = @([pscustomobject]@{ Name = 'Another-Service'; Status = 'Running' })
    Enable-MultihopKillSwitch -StatePath $statePath -MainEndpointIPv4Address '203.0.113.1' -WireGuardPath 'C:\mock\wireguard.exe' | Out-Null
    $state = Get-MultihopRecoveryState $statePath
    Assert-Sharing (@($state.ServiceStates).Count -eq 0 -and $script:FirewallSharingRunning -and @($script:FirewallCalls | Where-Object { $_ -like 'Service:*' }).Count -eq 0) 'Activation never stops or waits for the sharing service, including its dependents'
    $block = $script:FirewallRules | Where-Object Name -like '*Block Internet Sharing'
    Assert-Sharing ($block.Action -eq 'Block' -and $block.Service -eq 'SharedAccess' -and $block.Program -like '*\svchost.exe' -and $block.RemoteAddress -eq 'Any' -and $block.Protocol -eq 'Any') 'Explicit service block covers all sharing traffic on every profile'
    Assert-Sharing (Assert-MultihopKillSwitchPolicy $statePath) 'Audited sharing block covers the dynamic allowance without disabling the service'
    $block.Enabled = 'False'
    $failed = $false
    try { Assert-MultihopKillSwitchPolicy $statePath | Out-Null } catch { $failed = $true }
    Assert-Sharing $failed 'A disabled sharing block cannot qualify a dynamic allowance'
    $block.Enabled = 'True'; $block.Service = 'Unrelated-Service'
    $failed = $false
    try { Assert-MultihopKillSwitchPolicy $statePath | Out-Null } catch { $failed = $true }
    Assert-Sharing $failed 'Changed service scope is rejected by the active rule fingerprint'
    $block.Service = 'SharedAccess'
    $script:FirewallSharingRule.OverrideBlockRules = $true
    $failed = $false
    try { Assert-MultihopKillSwitchPolicy $statePath | Out-Null } catch { $failed = $true }
    Assert-Sharing $failed 'An allow-bypass rule is never covered by the ordinary service block'
    $script:FirewallSharingRule.OverrideBlockRules = $false
    Remove-Item -LiteralPath $statePath -Force
    Disable-MultihopKillSwitch -StatePath $statePath | Out-Null
    Assert-Sharing ($script:FirewallSharingRunning -and -not (Test-Path "$statePath.recovery") -and @($script:FirewallCalls | Where-Object { $_ -like 'Service:*' }).Count -eq 0) 'Backup recovery removes owned block and preserves the running service'
    $script:FirewallSharingRunning = $false
    Enable-MultihopKillSwitch -StatePath $statePath -MainEndpointIPv4Address '203.0.113.1' -WireGuardPath 'C:\mock\wireguard.exe' | Out-Null
    $script:FirewallSharingRunning = $true
    Assert-Sharing (Assert-MultihopKillSwitchPolicy $statePath) 'Sharing allowance appearing after activation is still covered by the required block'
    # Compatibility: restore an older journal from the version that stopped ICS.
    $state = Get-MultihopRecoveryState $statePath
    $state.ServiceStates = @([pscustomobject]@{ Name = 'SharedAccess'; WasRunning = $true })
    Save-MultihopKillSwitchState -StatePath $statePath -State $state
    $script:FirewallSharingRunning = $false
    $script:FirewallSharingRestoreFails = $true
    $failed = $false
    try { Disable-MultihopKillSwitch -StatePath $statePath | Out-Null } catch { $failed = $true }
    Assert-Sharing ($failed -and (Get-MultihopRecoveryState $statePath).Phase -eq 'Completed') 'Sharing restart failure retains a completed recovery record for retry'
    Assert-Sharing (@($script:FirewallRules).Count -eq 0 -and @($script:FirewallProfiles.Values | Where-Object DefaultOutboundAction -ne 'Allow').Count -eq 0) 'Auxiliary service failure never leaves the restored network locked'
    $script:FirewallSharingRestoreFails = $false
    Disable-MultihopKillSwitch -StatePath $statePath | Out-Null
    Assert-Sharing ($script:FirewallSharingRunning -and -not (Test-Path $statePath)) 'Disconnect retry completes service recovery'
    $script:FirewallSharingRule.OverrideBlockRules = $true
    $callsBefore = $script:FirewallCalls.Count
    $failed = $false
    try { Enable-MultihopKillSwitch -StatePath $statePath -MainEndpointIPv4Address '203.0.113.1' | Out-Null } catch { $failed = $true }
    Assert-Sharing ($failed -and $script:FirewallCalls.Count -eq $callsBefore) 'Allow-bypass rule is rejected at preflight without any network mutation'
    $script:FirewallSharingRule.OverrideBlockRules = $false
    $script:FirewallSharingRule.Service = 'Unrelated-Service'
    $failed = $false
    try { Enable-MultihopKillSwitch -StatePath $statePath -MainEndpointIPv4Address '203.0.113.1' | Out-Null } catch { $failed = $true }
    Assert-Sharing ($failed -and $script:FirewallCalls.Count -eq $callsBefore) 'Unrecognized dynamic service rules remain fail closed before mutation'
}
finally {
    $absolute = [IO.Path]::GetFullPath($testRoot)
    if (-not $absolute.StartsWith([IO.Path]::GetFullPath([IO.Path]::GetTempPath()).TrimEnd('\') + '\', [StringComparison]::OrdinalIgnoreCase)) { throw 'Unsafe cleanup.' }
    Remove-Item -LiteralPath $absolute -Recurse -Force
}
Write-Host 'All Multihop.Sharing tests passed.'
