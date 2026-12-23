#requires -Version 5.1
param([string]$SnapshotPath = '')
$ErrorActionPreference = 'Stop'
. (Join-Path (Split-Path -Parent $PSScriptRoot) 'Multihop.ps1')

function Assert-ConfigList {
    param([bool]$Condition, [string]$Message)
    if (-not $Condition) { throw "FAIL: $Message" }
    Write-Host "PASS: $Message"
}
function Assert-ConfigListThrows {
    param([scriptblock]$Action, [string]$Message)
    $thrown = $false
    try { & $Action | Out-Null } catch { $thrown = $true }
    Assert-ConfigList $thrown $Message
}
function New-ConfigFixture {
    param([string]$Name, [string]$HostName = '198.51.100.1', [string]$Key = 'fixture-key')
    $path = Join-Path $script:MultihopDataRoot $Name
    [IO.File]::WriteAllText($path, "[Interface]`r`nPrivateKey = $Key`r`nAddress = 10.0.0.2/32`r`n[Peer]`r`nPublicKey = fixture-public`r`nEndpoint = ${HostName}:51820`r`nAllowedIPs = 0.0.0.0/0`r`n")
    return $path
}
function Test-WireGuardTunnelInstalled { return $false }
function Get-MultihopConnectionStatus {
    return [pscustomobject]@{ Summary = 'Connection closed'; Details = 'Isolated config list test'; Verified = $false; MainRunning = $false; ExitRunning = $false }
}
$script:DialogAnswer = [Windows.Forms.DialogResult]::Yes
function Show-MultihopMessage { param($Message, $Title, $Buttons, $Icon) return $script:DialogAnswer }

$testRoot = Join-Path ([IO.Path]::GetTempPath()) ('multihop-config-list-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $testRoot | Out-Null
$script:MultihopDataRoot = $testRoot
Reset-MultihopSettingsDataRootPaths
$window = $null
$originalSave = (Get-Item Function:\Save-MultihopSettings).ScriptBlock
try {
    Assert-ConfigList (@(Get-MultihopConfigs Main).Count -eq 0) 'A fresh installation has an empty list'
    New-Item -ItemType Directory -Path (Join-Path $testRoot 'imported') | Out-Null
    $legacy = Protect-MultihopConfig -SourcePath (New-ConfigFixture 'legacy.conf') -DestinationPath (Join-Path $testRoot 'imported\Main.conf')
    Assert-ConfigList (@(Get-MultihopConfigs Main).Count -eq 1) 'The old single-config layout is listed once'

    $mainA = Import-MultihopConfigSecure Main (New-ConfigFixture 'Istanbul.conf' -Key 'first-main')
    $mainB = Import-MultihopConfigSecure Main (New-ConfigFixture 'Istanbul.conf' -Key 'second-main')
    Assert-ConfigList ($mainA -ne $mainB -and $mainB.EndsWith('Istanbul (2).conf.encrypted')) 'Duplicate filenames get separate encrypted entries'
    Assert-ConfigList ((Read-MultihopEncryptedConfig $mainA) -match 'first-main') 'A second import preserves the first config'
    Assert-ConfigList (@(Get-MultihopConfigs Main).Count -eq 3 -and @(Get-MultihopConfigs Exit).Count -eq 0) 'Main and Exit lists are independent'
    Assert-ConfigList ($script:settings.ImportedMainConfigPath -eq $mainB) 'A new import becomes selected'

    $exitA = Import-MultihopConfigSecure Exit (New-ConfigFixture 'Amsterdam.conf' -HostName 'exit-a.example.test')
    $exitB = Import-MultihopConfigSecure Exit (New-ConfigFixture 'Frankfurt.conf' -HostName 'exit-b.example.test')
    Set-MultihopSelectedConfig Exit $exitA
    Assert-ConfigList ($script:settings.ExitHost -eq 'exit-a.example.test') 'Selecting Exit updates the endpoint host'
    Reset-MultihopSettingsDataRootPaths
    Load-MultihopSettings
    Assert-ConfigList ($script:settings.ImportedMainConfigPath -eq $mainB -and $script:settings.ImportedExitConfigPath -eq $exitA) 'Both selections survive settings reload'

    New-Item -ItemType Directory -Path (Join-Path $testRoot 'runtime') -Force | Out-Null
    [IO.File]::WriteAllText($script:settings.RuntimeMainConfigPath, 'runtime sentinel')
    Set-MultihopSelectedConfig Main $mainA
    Assert-ConfigList ([IO.File]::ReadAllText($script:settings.RuntimeMainConfigPath) -eq 'runtime sentinel') 'Selection leaves runtime files unchanged'
    Assert-ConfigList ((Get-MultihopImportedConfigPreview Main) -notmatch 'first-main') 'The selected preview masks private keys'
    $staging = Copy-MultihopImportedConfigsToStaging
    Assert-ConfigList ([IO.File]::ReadAllText($staging.MainConfigPath) -match 'first-main') 'Connection staging uses the selected Main config'
    Assert-ConfigList ([IO.File]::ReadAllText($staging.ExitConfigPath) -match 'exit-a.example.test') 'Connection staging uses the selected Exit config'

    $invalid = Join-Path $testRoot 'invalid.conf.encrypted'
    [IO.File]::WriteAllBytes($invalid, [byte[]](1,2,3))
    Assert-ConfigListThrows { Import-MultihopConfigSecure Main $invalid } 'Invalid encrypted import is rejected'
    Assert-ConfigList ($script:settings.ImportedMainConfigPath -eq $mainA -and @(Get-MultihopConfigs Main).Count -eq 3) 'A failed import preserves the list and selection'
    Assert-ConfigListThrows { Remove-MultihopSavedConfig Exit $mainA } 'Removal cannot cross role boundaries'
    Assert-ConfigListThrows { Set-MultihopSelectedConfig Exit $mainA } 'Selection cannot cross role boundaries'

    $script:UiWorker = @{ Installed = $true }
    Assert-ConfigListThrows { Set-MultihopSelectedConfig Main $mainB } 'An installed tunnel blocks selection'
    Assert-ConfigListThrows { Remove-MultihopSavedConfig Main $mainA } 'An installed tunnel blocks removal'
    $blockedSource = New-ConfigFixture 'blocked.conf'
    Assert-ConfigListThrows { Import-MultihopConfigSecure Main $blockedSource } 'An installed tunnel blocks import'
    Assert-ConfigList (Test-Path -LiteralPath $blockedSource) 'A blocked import preserves its source file'
    $script:UiWorker = $null
    $script:ConnectionOperation = 'Connecting'
    Assert-ConfigListThrows { Remove-MultihopSavedConfig Main $mainA } 'An in-flight connection blocks removal'
    $script:ConnectionOperation = $null
    $recovery = Join-Path $testRoot 'runtime\kill-switch-state.json.recovery'
    [IO.File]::WriteAllText($recovery, '{}')
    Assert-ConfigListThrows { Set-MultihopSelectedConfig Main $mainB } 'A pending recovery blocks changes'
    Remove-Item -LiteralPath $recovery

    function Save-MultihopSettings { throw 'Simulated settings write failure' }
    Assert-ConfigListThrows { Set-MultihopSelectedConfig Main $mainB } 'Selection reports a settings write failure'
    Assert-ConfigList ($script:settings.ImportedMainConfigPath -eq $mainA) 'A failed selection restores the previous path'
    Assert-ConfigListThrows { Remove-MultihopSavedConfig Main $mainA } 'Removal reports a settings write failure'
    Assert-ConfigList ((Test-Path -LiteralPath $mainA) -and $script:settings.ImportedMainConfigPath -eq $mainA) 'A failed removal restores the encrypted file and selection'
    Set-Item Function:\Save-MultihopSettings $originalSave

    Remove-MultihopSavedConfig Main $mainB
    Assert-ConfigList (-not (Test-Path -LiteralPath $mainB) -and $script:settings.ImportedMainConfigPath -eq $mainA) 'Removing another entry preserves the selected config'
    Remove-MultihopSavedConfig Main $mainA
    Reset-MultihopSettingsDataRootPaths
    Load-MultihopSettings
    Assert-ConfigList ([string]::IsNullOrWhiteSpace($script:settings.ImportedMainConfigPath) -and -not (Test-MultihopSelectedConfigExists Main)) 'Removing the selected config persists an empty selection'
    Assert-ConfigList (@(Get-MultihopConfigs Main).Count -eq 1) 'Unselected legacy configs remain available'
    Set-MultihopSelectedConfig Main $legacy

    $window = New-MultihopMainWindow
    $script:statusTimer.Stop()
    $window.Show()
    [Windows.Forms.Application]::DoEvents()
    Assert-ConfigList ($script:configSelectors.Main.Items.Count -eq 1 -and $script:configSelectors.Exit.Items.Count -eq 2) 'Both lists display the saved configs'
    $exitSelector = $script:configSelectors.Exit
    for ($i = 0; $i -lt $exitSelector.Items.Count; $i++) {
        if ($exitSelector.Items[$i].Path -eq $exitB) { $exitSelector.SelectedIndex = $i }
    }
    $commit = [Windows.Forms.ComboBox].GetMethod('OnSelectionChangeCommitted', [Reflection.BindingFlags]'Instance,NonPublic')
    $commit.Invoke($exitSelector, @([EventArgs]::Empty))
    Assert-ConfigList ($script:settings.ImportedExitConfigPath -eq $exitB) 'A committed UI selection saves the chosen config'
    $script:ConnectionOperation = 'Connecting'
    Refresh-MultihopMainWindow
    Assert-ConfigList (-not $exitSelector.Enabled -and -not $window.Controls['RemoveExit'].Enabled) 'Config controls are disabled while connecting'
    $script:ConnectionOperation = $null
    Refresh-MultihopMainWindow
    $script:DialogAnswer = [Windows.Forms.DialogResult]::No
    $window.Controls['RemoveExit'].PerformClick()
    Assert-ConfigList (Test-Path -LiteralPath $exitB) 'Cancelling removal preserves the saved config'
    $script:DialogAnswer = [Windows.Forms.DialogResult]::Yes
    $window.Controls['RemoveExit'].PerformClick()
    Assert-ConfigList (-not (Test-Path -LiteralPath $exitB) -and $exitSelector.SelectedIndex -eq -1 -and $exitSelector.Items.Count -eq 1) 'Confirmed UI removal deletes only the chosen config and clears selection'
    Assert-ConfigList (-not $window.Controls['Connect'].Enabled -and -not $window.Controls['RemoveExit'].Enabled) 'Missing selection disables Connect and removal'
    $damaged = Join-Path $testRoot 'imported\Exit\damaged.conf.encrypted'
    [IO.File]::WriteAllBytes($damaged, [byte[]](1,2,3))
    Set-MultihopSelectedConfig Exit $damaged
    Refresh-MultihopConfigLists
    Refresh-MultihopMainWindow
    $window.Controls['RemoveExit'].PerformClick()
    Assert-ConfigList (-not (Test-Path -LiteralPath $damaged)) 'A damaged saved config can still be selected and removed'
    Set-MultihopSelectedConfig Exit $exitA
    Refresh-MultihopConfigLists
    Refresh-MultihopMainWindow
    if ($SnapshotPath) {
        $bitmap = New-Object Drawing.Bitmap($window.Width, $window.Height)
        try { $window.DrawToBitmap($bitmap, (New-Object Drawing.Rectangle(0, 0, $window.Width, $window.Height))); $bitmap.Save($SnapshotPath) }
        finally { $bitmap.Dispose() }
    }
    Remove-MultihopSavedConfig Main $legacy
    Refresh-MultihopConfigLists
    Refresh-MultihopMainWindow
    Assert-ConfigList ($script:configSelectors.Main.Items.Count -eq 0 -and -not $script:configSelectors.Main.Enabled) 'Removing the last config leaves a disabled empty list'
    Assert-ConfigList (-not (Test-Path -LiteralPath (Join-Path $testRoot 'runtime\kill-switch-state.json'))) 'Config management never creates firewall protection state'
}
finally {
    Set-Item Function:\Save-MultihopSettings $originalSave
    $script:UiWorker = $null
    if ($window) { $script:exiting = $true; $window.Close(); $window.Dispose() }
    $absoluteRoot = [IO.Path]::GetFullPath($testRoot)
    $tempParent = [IO.Path]::GetFullPath([IO.Path]::GetTempPath()).TrimEnd('\') + '\'
    if (-not $absoluteRoot.StartsWith($tempParent, [StringComparison]::OrdinalIgnoreCase)) { throw 'Unsafe cleanup root.' }
    Remove-Item -LiteralPath $absoluteRoot -Recurse -Force
}
Write-Host 'All Multihop.ConfigList tests passed.'
