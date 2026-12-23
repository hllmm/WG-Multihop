$ErrorActionPreference = 'Stop'
$repoRoot = Split-Path -Parent $PSScriptRoot
. (Join-Path $repoRoot 'Multihop.ps1')
function Assert-Async {
    param([bool]$Condition, [string]$Message)
    if (-not $Condition) { throw "FAIL: $Message" }
    Write-Host "PASS: $Message"
}
function Wait-AsyncCondition {
    param([scriptblock]$Condition)
    $deadline = [DateTime]::UtcNow.AddSeconds(15)
    while (-not (& $Condition)) {
        if ([DateTime]::UtcNow -gt $deadline) { throw "Worker timeout: $($script:UiWorker.Action); $($script:UiWorker.Status.Details)" }
        [Windows.Forms.Application]::DoEvents()
        Receive-MultihopUiWorker
        Start-Sleep -Milliseconds 10
    }
}
$testRoot = Join-Path ([IO.Path]::GetTempPath()) ('multihop-async-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $testRoot | Out-Null
$script:MultihopDataRoot = $testRoot
Reset-MultihopSettingsDataRootPaths
$script:settings.StatusDelay = 1200
$script:settings.OperationDelay = 700
$script:settings.FailStop = $false
$fixture = @'
    $script:WorkerStartupComplete = $true
    $script:MockConnected = $false
    $script:MockJobs = 0
    function Get-MultihopConnectionStatus {
        $script:MockJobs++
        Start-Sleep -Milliseconds $script:settings.StatusDelay
        if ($script:settings.FailStatus) { throw 'forced status failure' }
        [pscustomobject]@{
            Summary = "Snapshot $script:MockJobs"; Details = "Main (Main): mock; Connected: $script:MockConnected"
            Verified = $false; MainRunning = $script:MockConnected; ExitRunning = $script:MockConnected
            WorkerThread = [Threading.Thread]::CurrentThread.ManagedThreadId
        }
    }
    function Test-WireGuardTunnelInstalled { return $script:MockConnected }
    function Start-MultihopConnection {
        $script:ConnectionOperation = 'Connecting'
        Add-MultihopLog 'Connect progress'
        $answer = Show-MultihopMessage 'Test confirmation' 'Test' 'YesNo' 'Question'
        if ($answer -ne [Windows.Forms.DialogResult]::Yes) { throw 'Confirmation bridge failed' }
        Start-Sleep -Milliseconds $script:settings.OperationDelay
        $script:ExitRelay = [IO.MemoryStream]::new()
        $script:MockConnected = $true
        $script:ConnectionOperation = $null
    }
    function Stop-MultihopConnection {
        $script:LastStopCancelled = $false
        Start-Sleep -Milliseconds $script:settings.OperationDelay
        if ($script:settings.FailStop) { $script:LastStopError = 'forced cleanup failure'; return $false }
        if ($script:ExitRelay) { $script:ExitRelay.Dispose(); $script:ExitRelay = $null }
        $script:MockConnected = $false
        $script:LastStopError = $null
        return $true
    }
'@
$source = (Get-Content -LiteralPath (Join-Path $repoRoot 'Multihop.ps1') -Raw) + "`r`n" + $fixture
$mainThread = [Threading.Thread]::CurrentThread.ManagedThreadId
$script:DialogThread = 0
$script:DialogAnswer = [Windows.Forms.DialogResult]::Yes
function Show-MultihopMessage {
    param($Message, $Title, $Buttons, $Icon)
    $script:DialogThread = [Threading.Thread]::CurrentThread.ManagedThreadId
    return $script:DialogAnswer
}
function Get-MultihopConnectionStatus { throw 'UI must not query services/firewall' }
function Test-WireGuardTunnelInstalled { throw 'UI must not query tunnel installation' }
$window = $null; $heartbeat = $null
try {
    Initialize-MultihopUiWorker -Source $source
    $window = New-MultihopMainWindow
    $script:Heartbeats = 0
    $heartbeat = [Windows.Forms.Timer]::new()
    $heartbeat.Interval = 25
    $heartbeat.Add_Tick({ $script:Heartbeats++ })
    $heartbeat.Start()
    Wait-AsyncCondition { $script:UiWorker.Action -eq 'Status' -and -not $script:UiWorker.Handle.IsCompleted }
    $watch = [Diagnostics.Stopwatch]::StartNew()
    Refresh-MultihopMainWindow
    $watch.Stop()
    Assert-Async ($watch.ElapsedMilliseconds -lt 500) 'UI rendering returns immediately during slow status query'
    $watch.Restart()
    Start-MultihopUiOperation -Action Connect
    $watch.Stop()
    Assert-Async ($watch.ElapsedMilliseconds -lt 500 -and $script:UiWorker.PendingAction -eq 'Connect') 'Connect queues behind audit without blocking or interrupting it'
    Start-MultihopUiOperation -Action Connect
    Assert-Async ($script:UiWorker.PendingAction -eq 'Connect') 'Repeated Connect cannot overlap a queued connection'
    Wait-AsyncCondition { -not $script:ConnectionOperation -and $script:UiWorker.Status.MainRunning }
    Assert-Async ($script:Heartbeats -gt 20) 'WinForms message pump remains responsive during status and connection waits'
    Assert-Async ($script:DialogThread -eq $mainThread) 'Worker confirmation is displayed on UI thread'
    Assert-Async ($script:UiWorker.Status.WorkerThread -ne $mainThread) 'Slow status query runs on a separate thread'
    Assert-Async ($script:ExitRelay -is [IO.MemoryStream] -and $script:UiWorker.Installed) 'Relay reference and installed state survive across jobs'
    Assert-Async ((Get-Content -LiteralPath (Join-Path $testRoot 'multihop.log') -Raw).Contains('Connect progress')) 'Worker retains logging and progress reporting'
    $thread = $script:UiWorker.Status.WorkerThread
    $script:settings.StatusDelay = 0
    Start-MultihopUiOperation -Action Disconnect
    Wait-AsyncCondition { -not $script:ConnectionOperation -and -not $script:UiWorker.Status.MainRunning }
    Assert-Async (-not $script:ExitRelay -and -not $script:UiWorker.Installed) 'Disconnect sees and disposes the same relay'
    Assert-Async ($script:UiWorker.Status.WorkerThread -eq $thread) 'One persistent worker serializes operations and status queries'
    $script:settings.FailStatus = $true
    Request-MultihopUiStatus
    Receive-MultihopUiWorker
    Wait-AsyncCondition { $script:UiWorker.Status.Details -eq 'forced status failure' }
    Assert-Async (-not $script:UiWorker.Status.Verified) 'Failed background status is never shown as verified'
    $script:settings.FailStatus = $false
    $script:settings.FailStop = $true
    Start-MultihopUiOperation -Action Disconnect
    Wait-AsyncCondition { -not $script:ConnectionOperation }
    Assert-Async (-not $script:exiting -and -not $script:UiWorker.Failed) 'Failed disconnect does not exit or break the worker'
    $script:DialogAnswer = [Windows.Forms.DialogResult]::No
    Start-MultihopUiOperation -Action Exit
    Wait-AsyncCondition { -not $script:ConnectionOperation }
    Assert-Async (-not $script:exiting -and -not $window.IsDisposed) 'Failed exit cleanup honors cancellation and leaves UI alive'
    $script:DialogAnswer = [Windows.Forms.DialogResult]::Yes
    $script:settings.FailStop = $false
    Start-MultihopUiOperation -Action Exit
    Wait-AsyncCondition { $script:exiting }
    Assert-Async ($window.IsDisposed -and -not $script:UiWorker.Handle) 'Normal exit closes only after background disconnect finishes'
    $script:UiWorker.NextStatusAt = [DateTime]::MaxValue
    Wait-AsyncCondition { -not $script:UiWorker.Handle }
    Close-MultihopUiWorker
    Assert-Async (-not $script:UiWorker) 'Idle worker closes cleanly without aborting operations'
}
finally {
    if ($heartbeat) { $heartbeat.Stop(); $heartbeat.Dispose() }
    if ($script:UiWorker) {
        $script:UiWorker.NextStatusAt = [DateTime]::MaxValue
        try { Wait-AsyncCondition { -not $script:UiWorker.Handle }; Close-MultihopUiWorker } catch { }
    }
    if ($window) { $script:exiting = $true; $window.Close(); $window.Dispose() }
    $absoluteRoot = [IO.Path]::GetFullPath($testRoot)
    $tempParent = [IO.Path]::GetFullPath([IO.Path]::GetTempPath()).TrimEnd('\') + '\'
    if (-not $absoluteRoot.StartsWith($tempParent, [StringComparison]::OrdinalIgnoreCase)) { throw 'Unsafe cleanup root.' }
    Remove-Item -LiteralPath $absoluteRoot -Recurse -Force
}
Write-Host 'All Multihop.Async tests passed.'
