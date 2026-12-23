# Test-only firewall model. Every mutating native cmdlet is replaced before use.
$script:FirewallRules = @()
$script:FirewallCalls = @()
$script:FirewallProfiles = @{}
$script:FirewallFailProfile = ''
$script:FirewallFailRestore = ''
$script:FirewallFailRule = ''
$script:FirewallForeignAllow = $false
$script:FirewallServiceRunning = $true
$script:FirewallSharingRunning = $false
$script:FirewallSharingRestoreFails = $false
$script:FirewallSharingDependents = @()
$script:FirewallSharingRule = [pscustomobject]@{
    Name = 'Dynamic-Sharing'; DisplayName = 'Internet Connection Sharing'; PolicyStoreSourceType = 'Dynamic'
    Enabled = 'True'; Direction = 'Outbound'; Action = 'Allow'; Service = 'SharedAccess'
    Program = (Join-Path $env:SystemRoot 'System32\svchost.exe'); OverrideBlockRules = $false
}
function Get-Service {
    [CmdletBinding()] param([string]$Name)
    if ($Name -in @('BFE', 'MpsSvc')) {
        return [pscustomobject]@{ Name = $Name; Status = $(if ($script:FirewallServiceRunning) { 'Running' } else { 'Stopped' }) }
    }
    if ($Name -eq 'SharedAccess') {
        $controller = [pscustomobject]@{ Name = $Name; Status = $(if ($script:FirewallSharingRunning) { 'Running' } else { 'Stopped' }); DependentServices = $script:FirewallSharingDependents }
        $controller | Add-Member ScriptMethod Stop { $script:FirewallSharingRunning = $false; $this.Status = 'Stopped'; $script:FirewallCalls += 'Service:SharedAccess=Stopped' }
        $controller | Add-Member ScriptMethod Start {
            if ($script:FirewallSharingRestoreFails) { throw 'sharing restart failed' }
            $script:FirewallSharingRunning = $true; $this.Status = 'Running'; $script:FirewallCalls += 'Service:SharedAccess=Running'
        }
        $controller | Add-Member ScriptMethod WaitForStatus { param($Target, $Timeout) if ([string]$this.Status -ne [string]$Target) { throw 'mock service timeout' } }
        return $controller
    }
    return $null
}
foreach ($name in @('Domain', 'Private', 'Public')) {
    $script:FirewallProfiles[$name] = [pscustomobject]@{ Name = $name; Enabled = 'True'; DefaultOutboundAction = 'Allow'; DisabledInterfaceAliases = $null; AllowLocalFirewallRules = 'True' }
}
function Get-NetFirewallProfile {
    [CmdletBinding()] param([string]$Name, [string]$PolicyStore)
    return $script:FirewallProfiles[$Name]
}
function Set-NetFirewallProfile {
    [CmdletBinding()] param([string]$Name, [string]$Enabled, [string]$DefaultOutboundAction)
    $script:FirewallCalls += "Profile:$Name=$DefaultOutboundAction"
    if ($Name -eq $script:FirewallFailProfile) { throw 'forced profile failure' }
    if ($Name -eq $script:FirewallFailRestore -and $DefaultOutboundAction -eq 'Allow') { throw 'forced restore failure' }
    if ($Enabled) { $script:FirewallProfiles[$Name].Enabled = $Enabled }
    if ($DefaultOutboundAction) { $script:FirewallProfiles[$Name].DefaultOutboundAction = $DefaultOutboundAction }
}
function Get-NetFirewallRule {
    [CmdletBinding()] param([string]$Name, [string]$DisplayName, [string]$PolicyStore)
    $rules = @($script:FirewallRules)
    if ($PolicyStore -eq 'ActiveStore' -and $script:FirewallForeignAllow) {
        $rules += [pscustomobject]@{ Name = 'GPO-Allow'; Enabled = 'True'; Direction = 'Outbound'; Action = 'Allow' }
    }
    if ($PolicyStore -eq 'ActiveStore' -and $script:FirewallSharingRunning) { $rules += $script:FirewallSharingRule }
    if ($Name) { return @($rules | Where-Object { $_.Name -eq $Name }) }
    if ($DisplayName) { return @($rules | Where-Object { $_.DisplayName -eq $DisplayName }) }
    return $rules
}
function New-NetFirewallRule {
    [CmdletBinding()]
    param([string]$Name, [string]$DisplayName, [string]$Direction, [string]$Action, [string]$Protocol,
        [string]$Program = 'Any', [string[]]$InterfaceAlias = @('Any'), [string]$LocalAddress = 'Any',
        [string[]]$RemoteAddress = @('Any'), [string[]]$RemotePort = @('Any'), [string]$LocalPort = 'Any',
        [string[]]$Profile, [string]$Enabled, [string]$Service = 'Any')
    $script:FirewallCalls += "New:$Name"
    if ($Name -like "*$script:FirewallFailRule" -and $script:FirewallFailRule) { throw 'forced rule failure' }
    $script:FirewallRules += [pscustomobject]@{
        Name = $Name; DisplayName = $DisplayName; Direction = $Direction; Action = $Action; Protocol = $Protocol
        Program = $Program; InterfaceAlias = $InterfaceAlias; LocalAddress = $LocalAddress
        RemoteAddress = $RemoteAddress; RemotePort = $RemotePort; LocalPort = $LocalPort
        Profile = $Profile; Enabled = $Enabled; Service = $Service
    }
}
function Remove-NetFirewallRule {
    [CmdletBinding()] param([Parameter(ValueFromPipeline = $true)]$InputObject, [string]$DisplayName)
    process {
        if ($DisplayName) {
            $script:FirewallCalls += "Remove:$DisplayName"
            $script:FirewallRules = @($script:FirewallRules | Where-Object { $_.DisplayName -ne $DisplayName })
            return
        }
        $script:FirewallCalls += "Remove:$($InputObject.Name)"
        $script:FirewallRules = @($script:FirewallRules | Where-Object { $_.Name -ne $InputObject.Name })
    }
}
function Set-NetFirewallRule {
    [CmdletBinding()]
    param([string]$Name, [string]$Direction, [string]$Action, [string]$Enabled, [string[]]$Profile,
        [string]$Protocol, [string]$LocalAddress, [string[]]$RemoteAddress, [string]$LocalPort,
        [string]$RemotePort, [string]$Program, [string]$Service, [string[]]$InterfaceAlias)
    $rule = $script:FirewallRules | Where-Object Name -eq $Name
    foreach ($key in @('Direction', 'Action', 'Enabled', 'Profile', 'Protocol', 'LocalAddress', 'RemoteAddress', 'LocalPort', 'RemotePort', 'Program', 'Service', 'InterfaceAlias')) {
        $rule.$key = $PSBoundParameters[$key]
    }
}
function Disable-NetFirewallRule {
    [CmdletBinding()] param([Parameter(Mandatory)][object[]]$InputObject)
    $script:FirewallCalls += "Disable:$($InputObject.Name -join ',')"
    foreach ($rule in $InputObject) { $rule.Enabled = 'False' }
}
function Enable-NetFirewallRule {
    [CmdletBinding()] param([Parameter(Mandatory)][object[]]$InputObject)
    $script:FirewallCalls += "Enable:$($InputObject.Name -join ',')"
    foreach ($rule in $InputObject) { $rule.Enabled = 'True' }
}
function Get-NetFirewallPortFilter {
    [CmdletBinding()] param($AssociatedNetFirewallRule)
    return $AssociatedNetFirewallRule
}
function Get-NetFirewallAddressFilter {
    [CmdletBinding()] param($AssociatedNetFirewallRule)
    return $AssociatedNetFirewallRule
}
function Get-NetFirewallApplicationFilter {
    [CmdletBinding()] param($AssociatedNetFirewallRule)
    return $AssociatedNetFirewallRule
}
function Get-NetFirewallInterfaceFilter {
    [CmdletBinding()] param($AssociatedNetFirewallRule)
    return $AssociatedNetFirewallRule
}
function Get-NetFirewallServiceFilter {
    [CmdletBinding()] param($AssociatedNetFirewallRule)
    return $AssociatedNetFirewallRule
}
function Get-NetFirewallSecurityFilter {
    [CmdletBinding()] param($AssociatedNetFirewallRule)
    return $AssociatedNetFirewallRule
}
function Get-NetIPInterface {
    [CmdletBinding()] param([string]$AddressFamily, [int]$InterfaceIndex)
    if ($InterfaceIndex -eq 55) { return [pscustomobject]@{ InterfaceAlias = 'Ethernet'; NlMtu = 1500 } }
    return @('Main', 'Exit', 'Ethernet', 'Wi-Fi', 'Other VPN', 'Loopback Pseudo-Interface 1') |
        ForEach-Object { [pscustomobject]@{ InterfaceAlias = $_; InterfaceIndex = $(if ($_ -like 'Loopback*') { 1 } else { 55 }) } }
}

# Faithful in-memory WFP kernel model: runs the REAL MultihopWfpGuard.BuildFilterSpecs
# and ComputeExpectedFingerprint so every test validates real filter invariants.
$script:WfpState = [pscustomobject]@{
    ProviderPresent = $false
    SubLayerPresent = $false
    SubLayerWeight = [uint16]0
    Filters = @()
    DisabledFilterCount = 0
    ForeignSubLayerFilterCount = 0
    Fingerprint = ''
    LockdownActive = $false
    LastPolicy = $null
    ApplyCount = 0
    LockdownCount = 0
    RemoveCount = 0
    FailApply = $false
    FailRemove = $false
}
$script:MockLuidMap = @{
    'Loopback Pseudo-Interface 1' = [uint64]0x0018000000000000
    'Ethernet'                    = [uint64]0x0006000000370000
    'Wi-Fi'                       = [uint64]0x0047000000510000  # > 2^53 to prove exact 64-bit JSON string fidelity
    'Other VPN'                   = [uint64]0x0035000000520000
    'vEthernet (Default Switch)'  = [uint64]0x0006000000530000
    'Main'                        = [uint64]0x00350000004D0000
    'Middle'                      = [uint64]0x00350000004E0000
    'Exit'                        = [uint64]0x00350000004F0000
    'Main.dns'                    = [uint64]0x0035000000500000
    'TorTun'                      = [uint64]0x0035000000630000
}
function Get-MultihopLoopbackLuid { return [uint64]0x0018000000000000 }
function Get-MultihopInterfaceLuid {
    param([string]$InterfaceAlias = '', [int]$InterfaceIndex = 0, [int]$TimeoutMilliseconds = 3000)
    if ($InterfaceAlias -and $script:MockLuidMap.ContainsKey($InterfaceAlias)) { return $script:MockLuidMap[$InterfaceAlias] }
    if ($InterfaceIndex -gt 0) {
        switch ($InterfaceIndex) {
            1  { return [uint64]0x0018000000000000 }
            10 { return [uint64]0x00350000004D0000 }
            14 { return [uint64]0x0006000000370000 }
            55 { return [uint64]0x0006000000370000 }
            77 { return [uint64]0x00350000004D0000 }
            78 { return [uint64]0x00350000004E0000 }
            79 { return [uint64]0x00350000004F0000 }
            99 { return [uint64]0x0035000000630000 }
            default { return ([uint64]0x0006000000000000 + [uint64]$InterfaceIndex) }
        }
    }
    if (-not [string]::IsNullOrWhiteSpace($InterfaceAlias)) {
        $hash = [uint32]([Math]::Abs($InterfaceAlias.GetHashCode()))
        return ([uint64]0x0035000000000000 + [uint64]$hash + [uint64]1)
    }
    throw 'Mock LUID requires InterfaceAlias or InterfaceIndex.'
}
function Get-MultihopPhysicalUpstreamInfo {
    param([string]$InterfaceAlias = '', [int]$InterfaceIndex = 0, [string]$NextHop = '', [string]$IPv4Address = '')
    $alias = if (-not [string]::IsNullOrWhiteSpace($InterfaceAlias)) { $InterfaceAlias } else { 'Ethernet' }
    $idx = if ($InterfaceIndex -gt 0) { $InterfaceIndex } else { 55 }
    $hop = if (-not [string]::IsNullOrWhiteSpace($NextHop)) { $NextHop } else { '192.0.2.1' }
    $ip = if (-not [string]::IsNullOrWhiteSpace($IPv4Address)) { $IPv4Address } else { '192.0.2.55' }
    return [pscustomobject]@{
        InterfaceAlias = $alias
        InterfaceIndex = $idx
        InterfaceLuid = [string](Get-MultihopInterfaceLuid -InterfaceAlias $alias -InterfaceIndex $idx)
        IPv4Address = $ip
        NextHop = $hop
        DhcpServers = @($hop)
        DefaultRoute = $null
    }
}
function Invoke-MultihopWfpApply {
    param([Parameter(Mandatory = $true)][MultihopWfpPolicy]$Policy)
    if ($script:WfpState.FailApply) { throw 'forced WFP apply failure' }
    $specs = [MultihopWfpGuard]::BuildFilterSpecs($Policy)
    $fp = [MultihopWfpGuard]::ComputeExpectedFingerprint($specs)
    $isLock = $Policy.Mode -eq 'Lockdown'
    $script:WfpState.ProviderPresent = $true
    $script:WfpState.SubLayerPresent = $true
    $script:WfpState.SubLayerWeight = [uint16]65535
    $script:WfpState.Filters = @($specs)
    $script:WfpState.DisabledFilterCount = 0
    $script:WfpState.ForeignSubLayerFilterCount = 0
    $script:WfpState.Fingerprint = $fp
    $script:WfpState.LockdownActive = $isLock
    $script:WfpState.LastPolicy = $Policy
    $script:WfpState.ApplyCount++
    $script:FirewallCalls += "WFP:Apply:$($Policy.Mode):$($specs.Length)"
    $res = New-Object MultihopWfpApplyResult
    $res.FilterCount = $specs.Length
    $res.Fingerprint = $fp
    $res.LockdownActive = $isLock
    return $res
}
function Invoke-MultihopWfpLockdown {
    $script:WfpState.LockdownCount++
    $script:FirewallCalls += 'WFP:Lockdown'
    $p = New-Object MultihopWfpPolicy
    $p.SessionId = 'lockdown'
    $p.Mode = 'Lockdown'
    return (Invoke-MultihopWfpApply -Policy $p)
}
function Invoke-MultihopWfpRemoveAll {
    if ($script:WfpState.FailRemove) { throw 'forced WFP remove failure' }
    $script:WfpState.ProviderPresent = $false
    $script:WfpState.SubLayerPresent = $false
    $script:WfpState.SubLayerWeight = [uint16]0
    $script:WfpState.Filters = @()
    $script:WfpState.DisabledFilterCount = 0
    $script:WfpState.ForeignSubLayerFilterCount = 0
    $script:WfpState.Fingerprint = ''
    $script:WfpState.LockdownActive = $false
    $script:WfpState.LastPolicy = $null
    $script:WfpState.RemoveCount++
    $script:FirewallCalls += 'WFP:RemoveAll'
}
function Get-MultihopWfpInspection {
    $info = New-Object MultihopWfpInspection
    $info.ProviderPresent = [bool]$script:WfpState.ProviderPresent
    $info.SubLayerPresent = [bool]$script:WfpState.SubLayerPresent
    $info.SubLayerWeight = [uint16]$script:WfpState.SubLayerWeight
    $filters = @($script:WfpState.Filters)
    $info.FilterCount = $filters.Count
    $info.DisabledFilterCount = [int]$script:WfpState.DisabledFilterCount
    $info.ForeignSubLayerFilterCount = [int]$script:WfpState.ForeignSubLayerFilterCount
    $defaultLayers = @($filters | Where-Object { $_.Action -eq [MultihopWfpGuard]::FWP_ACTION_BLOCK -and $_.ConditionCount -eq 0 -and $_.Weight -ge 1 } | Select-Object -ExpandProperty LayerKey -Unique)
    $lockLayers = @($filters | Where-Object { $_.Action -eq [MultihopWfpGuard]::FWP_ACTION_BLOCK -and $_.ConditionCount -eq 0 -and $_.Weight -ge 15 } | Select-Object -ExpandProperty LayerKey -Unique)
    $info.DefaultBlockLayerCount = $defaultLayers.Count
    $info.LockdownActive = ($lockLayers.Count -eq [MultihopWfpGuard]::GetAllLayerCount())
    $info.Fingerprint = if ($filters.Count -gt 0) { [MultihopWfpGuard]::ComputeExpectedFingerprint([MultihopWfpFilterSpec[]]$filters) } else { '' }
    return $info
}
