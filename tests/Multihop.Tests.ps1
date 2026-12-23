$ErrorActionPreference = "Stop"

$repoRoot = Split-Path -Parent $PSScriptRoot
$multihopPath = Join-Path $repoRoot "Multihop.ps1"
. $multihopPath

# These config/UI tests must not depend on live tunnels on the developer's PC.
function Test-WireGuardTunnelInstalled { return $false }

$script:Failures = 0

function Assert-Equal {
    param(
        [Parameter(Mandatory = $true)]
        [AllowNull()]
        $Actual,

        [Parameter(Mandatory = $true)]
        [AllowNull()]
        $Expected,

        [Parameter(Mandatory = $true)]
        [string]$Message
    )

    if ($Actual -ne $Expected) {
        $script:Failures++
        Write-Host "FAIL: $Message" -ForegroundColor Red
        Write-Host "  Expected: $Expected" -ForegroundColor Red
        Write-Host "  Actual:   $Actual" -ForegroundColor Red
    }
    else {
        Write-Host "PASS: $Message" -ForegroundColor Green
    }
}

function Assert-Contains {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Actual,

        [Parameter(Mandatory = $true)]
        [string]$ExpectedSubstring,

        [Parameter(Mandatory = $true)]
        [string]$Message
    )

    if (-not $Actual.Contains($ExpectedSubstring)) {
        $script:Failures++
        Write-Host "FAIL: $Message" -ForegroundColor Red
        Write-Host "  Missing: $ExpectedSubstring" -ForegroundColor Red
        Write-Host "  Actual:  $Actual" -ForegroundColor Red
    }
    else {
        Write-Host "PASS: $Message" -ForegroundColor Green
    }
}

function Assert-NotContains {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Actual,

        [Parameter(Mandatory = $true)]
        [string]$UnexpectedSubstring,

        [Parameter(Mandatory = $true)]
        [string]$Message
    )

    if ($Actual.Contains($UnexpectedSubstring)) {
        $script:Failures++
        Write-Host "FAIL: $Message" -ForegroundColor Red
        Write-Host "  Unexpected: $UnexpectedSubstring" -ForegroundColor Red
        Write-Host "  Actual:     $Actual" -ForegroundColor Red
    }
    else {
        Write-Host "PASS: $Message" -ForegroundColor Green
    }
}

function Assert-GreaterThan {
    param(
        [Parameter(Mandatory = $true)]
        [int]$Actual,

        [Parameter(Mandatory = $true)]
        [int]$Threshold,

        [Parameter(Mandatory = $true)]
        [string]$Message
    )

    if ($Actual -le $Threshold) {
        $script:Failures++
        Write-Host "FAIL: $Message" -ForegroundColor Red
        Write-Host "  Expected greater than: $Threshold" -ForegroundColor Red
        Write-Host "  Actual:                $Actual" -ForegroundColor Red
    }
    else {
        Write-Host "PASS: $Message" -ForegroundColor Green
    }
}

function Assert-Throws {
    param(
        [Parameter(Mandatory = $true)]
        [scriptblock]$ScriptBlock,

        [Parameter(Mandatory = $true)]
        [string]$ExpectedSubstring,

        [Parameter(Mandatory = $true)]
        [string]$Message
    )

    try {
        & $ScriptBlock
        $script:Failures++
        Write-Host "FAIL: $Message" -ForegroundColor Red
        Write-Host "  Expected exception containing: $ExpectedSubstring" -ForegroundColor Red
        Write-Host "  Actual: no exception" -ForegroundColor Red
    }
    catch {
        $actualMessage = $_.Exception.Message

        if ($actualMessage -notlike "*$ExpectedSubstring*") {
            $script:Failures++
            Write-Host "FAIL: $Message" -ForegroundColor Red
            Write-Host "  Expected exception containing: $ExpectedSubstring" -ForegroundColor Red
            Write-Host "  Actual: $actualMessage" -ForegroundColor Red
        }
        else {
            Write-Host "PASS: $Message" -ForegroundColor Green
        }
    }
}

function Assert-DoesNotThrow {
    param(
        [Parameter(Mandatory = $true)]
        [scriptblock]$ScriptBlock,

        [Parameter(Mandatory = $true)]
        [string]$Message
    )

    try {
        & $ScriptBlock
        Write-Host "PASS: $Message" -ForegroundColor Green
        return $true
    }
    catch {
        $script:Failures++
        Write-Host "FAIL: $Message" -ForegroundColor Red
        Write-Host "  Unexpected exception: $($_.Exception.Message)" -ForegroundColor Red
        return $false
    }
}

$tempRoot = Join-Path ([IO.Path]::GetTempPath()) ("multihop-tests-" + [guid]::NewGuid())
New-Item -ItemType Directory -Path $tempRoot | Out-Null

try {
    $testConfig = Join-Path $tempRoot "test.conf"
    $testContent = "[Interface]`r`nPrivateKey = test123`r`n"
    Set-Content -LiteralPath $testConfig -Value $testContent -Encoding ASCII -NoNewline

    $encryptedPath = Protect-MultihopConfig -SourcePath $testConfig -DestinationPath $testConfig
    Assert-Equal -Actual (Test-Path -LiteralPath "$testConfig.encrypted" -PathType Leaf) -Expected $true -Message "Protect-MultihopConfig creates .encrypted file"
    Assert-Equal -Actual (Test-Path -LiteralPath $testConfig -PathType Leaf) -Expected $false -Message "Protect-MultihopConfig deletes source plain file"

    $decryptedPath = Join-Path $tempRoot "decrypted.conf"
    Unprotect-MultihopConfig -EncryptedPath "$testConfig.encrypted" -DestinationPath $decryptedPath | Out-Null
    Assert-Equal -Actual (Get-Content -LiteralPath $decryptedPath -Raw) -Expected $testContent -Message "Unprotect-MultihopConfig restores original content"

    Assert-Equal -Actual $encryptedPath -Expected "$testConfig.encrypted" -Message "Protect-MultihopConfig returns the .encrypted path"
    Assert-Equal -Actual (Test-MultihopConfigEncrypted -Path "$testConfig.encrypted") -Expected $true -Message "Test-MultihopConfigEncrypted detects encrypted file"
    Assert-Equal -Actual (Test-MultihopConfigEncrypted -Path $decryptedPath) -Expected $false -Message "Test-MultihopConfigEncrypted rejects non-encrypted path"

    Assert-Throws `
        -ScriptBlock { Protect-MultihopConfig -SourcePath (Join-Path $tempRoot "missing.conf") -DestinationPath (Join-Path $tempRoot "out.conf") } `
        -ExpectedSubstring "Source config not found" `
        -Message "Protect-MultihopConfig throws when source is missing"

    Assert-Throws `
        -ScriptBlock { Unprotect-MultihopConfig -EncryptedPath (Join-Path $tempRoot "missing.encrypted") -DestinationPath (Join-Path $tempRoot "out.conf") } `
        -ExpectedSubstring "Encrypted config not found" `
        -Message "Unprotect-MultihopConfig throws when encrypted file is missing"

    $corruptPath = Join-Path $tempRoot "corrupt.conf.encrypted"
    [System.IO.File]::WriteAllBytes($corruptPath, [byte[]](1, 2, 3, 4, 5))
    Assert-Throws `
        -ScriptBlock { Unprotect-MultihopConfig -EncryptedPath $corruptPath -DestinationPath (Join-Path $tempRoot "out2.conf") } `
        -ExpectedSubstring "Failed to decrypt config" `
        -Message "Unprotect-MultihopConfig throws friendly error on corrupt data"

    # Guvenli import/runtime fonksiyonlari veri kokunu test gecici klasorune yonlendirerek
    # repo kokune yazma yapmadan test edilir. Multihop.ps1 dot-source edildigi icin
    # $script: kapsami bu test dosyasinin script kapsamiyla paylasilir; fonksiyonlar
    # degiskeni once caller (script) kapsaminda bulur.
    $script:MultihopDataRoot = $tempRoot

    $importSource = Join-Path $tempRoot "import-test.conf"
    $importContent = "[Interface]`r`nPrivateKey = importtest`r`n"
    Set-Content -LiteralPath $importSource -Value $importContent -Encoding ASCII -NoNewline

    $importedEncrypted = Import-MultihopConfigSecure -Kind "Main" -SourcePath $importSource
    Assert-Equal -Actual ($importedEncrypted -match '\.encrypted$') -Expected $true -Message "Import-MultihopConfigSecure returns encrypted path"
    Assert-Equal -Actual (Test-Path -LiteralPath $importedEncrypted -PathType Leaf) -Expected $true -Message "Import-MultihopConfigSecure creates encrypted file in imported/"
    Assert-Equal -Actual (Test-Path -LiteralPath $importSource -PathType Leaf) -Expected $false -Message "Import-MultihopConfigSecure deletes source plain file"

    $runtimePath = Get-MultihopRuntimeConfig -Kind "Main"
    Assert-Equal -Actual (Test-Path -LiteralPath $runtimePath -PathType Leaf) -Expected $true -Message "Get-MultihopRuntimeConfig creates plain runtime config"
    Assert-Equal -Actual ((Get-Content -LiteralPath $runtimePath -Raw) -like "*PrivateKey = importtest*") -Expected $true -Message "Runtime config contains decrypted content"

    # Zaten sifreli dosyanin import edilmesi: kaynak kopyalanir (silinmez),
    # hedef imported/ altinda olusur ve runtime cozumleme dogru icerik verir.
    $preEncryptedSource = Join-Path $tempRoot "pre-encrypted-source.conf"
    $preEncryptedContent = "[Interface]`r`nPrivateKey = preencrypted`r`n"
    Set-Content -LiteralPath $preEncryptedSource -Value $preEncryptedContent -Encoding ASCII -NoNewline
    $preEncryptedPath = Protect-MultihopConfig -SourcePath $preEncryptedSource -DestinationPath $preEncryptedSource

    $importedPreEncrypted = Import-MultihopConfigSecure -Kind "Exit" -SourcePath $preEncryptedPath
    Assert-Equal -Actual (Test-Path -LiteralPath $preEncryptedPath -PathType Leaf) -Expected $true -Message "Import-MultihopConfigSecure keeps already-encrypted source file (copy, not move)"
    Assert-Equal -Actual (Test-Path -LiteralPath $importedPreEncrypted -PathType Leaf) -Expected $true -Message "Import-MultihopConfigSecure copies already-encrypted file into imported/"

    $exitRuntimePath = Get-MultihopRuntimeConfig -Kind "Exit"
    Assert-Equal -Actual ((Get-Content -LiteralPath $exitRuntimePath -Raw) -like "*PrivateKey = preencrypted*") -Expected $true -Message "Get-MultihopRuntimeConfig decrypts imported already-encrypted config correctly"

    # Remove-MultihopRuntimeConfigs hem Main hem Exit runtime dosyalarini siler.
    Assert-Equal -Actual (Test-Path -LiteralPath (Join-Path $tempRoot "runtime\Main.conf") -PathType Leaf) -Expected $true -Message "Runtime Main.conf exists before cleanup"
    Assert-Equal -Actual (Test-Path -LiteralPath (Join-Path $tempRoot "runtime\Exit.conf") -PathType Leaf) -Expected $true -Message "Runtime Exit.conf exists before cleanup"
    Remove-MultihopRuntimeConfigs
    Assert-Equal -Actual (Test-Path -LiteralPath (Join-Path $tempRoot "runtime\Main.conf") -PathType Leaf) -Expected $false -Message "Remove-MultihopRuntimeConfigs deletes runtime Main.conf"
    Assert-Equal -Actual (Test-Path -LiteralPath (Join-Path $tempRoot "runtime\Exit.conf") -PathType Leaf) -Expected $false -Message "Remove-MultihopRuntimeConfigs deletes runtime Exit.conf"

    # Import edilmemis config icin runtime istegi "not imported" hatasi firlatmali.
    $script:MultihopDataRoot = Join-Path $tempRoot "empty-root"
    New-Item -ItemType Directory -Path $script:MultihopDataRoot | Out-Null
    Reset-MultihopSettingsDataRootPaths
    Assert-Throws `
        -ScriptBlock { Get-MultihopRuntimeConfig -Kind "Exit" } `
        -ExpectedSubstring "not imported" `
        -Message "Get-MultihopRuntimeConfig throws 'not imported' when Exit config was not imported"

    # Veri koku override'i sayesinde tum yazma islemleri gecici klasor altinda kaldi;
    # repo koku kirletilmedi.
    Assert-Equal -Actual ($script:MultihopDataRoot.StartsWith($tempRoot)) -Expected $true -Message "MultihopDataRoot resolves under temp root (repo root not polluted)"

    # Ayar fonksiyonlari: ayar dosyasi yolu ve varsayilan config yollari
    # fonksiyon cagrisinda $script:MultihopDataRoot uzerinden cozuldugu icin
    # testler gecici klasorde izole calisir.
    $script:MultihopDataRoot = Join-Path $tempRoot "settings-root"
    New-Item -ItemType Directory -Path $script:MultihopDataRoot | Out-Null
    $settingsPath = Join-Path $script:MultihopDataRoot "multihop-settings.json"

    Save-MultihopSettings
    Assert-Equal -Actual (Test-Path -LiteralPath $settingsPath -PathType Leaf) -Expected $true -Message "Save-MultihopSettings writes settings file under MultihopDataRoot"

    $script:settings["WaitSeconds"] = 9
    $script:settings["ExitMtu"] = 1400
    Save-MultihopSettings
    $script:settings["WaitSeconds"] = 4
    $script:settings["ExitMtu"] = 1280
    Load-MultihopSettings
    Assert-Equal -Actual $script:settings["WaitSeconds"] -Expected 9 -Message "Load-MultihopSettings restores persisted WaitSeconds"
    Assert-Equal -Actual $script:settings["ExitMtu"] -Expected 1400 -Message "Load-MultihopSettings restores persisted ExitMtu"

    Reset-MultihopSettingsDataRootPaths
    Assert-Equal -Actual $script:settings["ImportedMainConfigPath"] -Expected (Join-Path $script:MultihopDataRoot "imported\Main.conf.encrypted") -Message "Reset-MultihopSettingsDataRootPaths rebases imported paths onto MultihopDataRoot"

    # Ayar dosyasi yokken Load sessizce donmeli ve mevcut degerleri bozmamali.
    Remove-Item -LiteralPath $settingsPath -Force
    $script:settings["WaitSeconds"] = 7
    Load-MultihopSettings
    Assert-Equal -Actual $script:settings["WaitSeconds"] -Expected 7 -Message "Load-MultihopSettings is a no-op when settings file is missing"

    # Tray baglanti fonksiyonlari: varlik kontrolleri. Tunel baslatma admin ve
    # gercek config gerektirdigi icin burada cagrilmaz.
    foreach ($functionName in @("Start-MultihopConnection", "Stop-MultihopConnection", "Add-MultihopLog", "Show-MultihopNotification", "Test-MultihopConnectivity")) {
        Assert-Equal -Actual ($null -ne (Get-Command $functionName -ErrorAction SilentlyContinue)) -Expected $true -Message "Function exists: $functionName"
    }

    # Add-MultihopLog, veri koku altindaki multihop.log dosyasina zaman damgali
    # satir ekler.
    $script:MultihopDataRoot = Join-Path $tempRoot "log-root"
    New-Item -ItemType Directory -Path $script:MultihopDataRoot | Out-Null
    Add-MultihopLog -Message "test log satiri"
    $logPath = Join-Path $script:MultihopDataRoot "multihop.log"
    Assert-Equal -Actual (Test-Path -LiteralPath $logPath -PathType Leaf) -Expected $true -Message "Add-MultihopLog creates log file under MultihopDataRoot"
    Assert-Contains -Actual (Get-Content -LiteralPath $logPath -Raw) -ExpectedSubstring "test log satiri" -Message "Add-MultihopLog writes the message to the log file"

    # Show-MultihopNotification, tray icon yokken sessizce donmeli (hata atmamali).
    $script:notifyIcon = $null
    Assert-DoesNotThrow -ScriptBlock { Show-MultihopNotification -Title "t" -Message "m" } -Message "Show-MultihopNotification is a no-op when tray icon is missing" | Out-Null

    # Remove-MultihopRuntimeConfigs, DNS asamasi config kopyasini ve staging
    # dizinini de temizlemeli.
    $script:MultihopDataRoot = Join-Path $tempRoot "cleanup-root"
    New-Item -ItemType Directory -Path $script:MultihopDataRoot | Out-Null
    $cleanupRuntimeDir = Join-Path $script:MultihopDataRoot "runtime"
    $cleanupStagingDir = Join-Path $cleanupRuntimeDir "staging"
    New-Item -ItemType Directory -Path $cleanupStagingDir -Force | Out-Null
    Set-Content -LiteralPath (Join-Path $cleanupRuntimeDir "Main.conf") -Value "x"
    Set-Content -LiteralPath (Join-Path $cleanupRuntimeDir "Exit.conf") -Value "x"
    Set-Content -LiteralPath (Join-Path $cleanupRuntimeDir "Main.dns.conf") -Value "x"
    Set-Content -LiteralPath (Join-Path $cleanupStagingDir "Main.conf") -Value "x"
    Remove-MultihopRuntimeConfigs
    Assert-Equal -Actual (Test-Path -LiteralPath (Join-Path $cleanupRuntimeDir "Main.conf") -PathType Leaf) -Expected $false -Message "Remove-MultihopRuntimeConfigs deletes runtime Main.conf"
    Assert-Equal -Actual (Test-Path -LiteralPath (Join-Path $cleanupRuntimeDir "Main.dns.conf") -PathType Leaf) -Expected $false -Message "Remove-MultihopRuntimeConfigs deletes DNS-phase Main.dns.conf"
    Assert-Equal -Actual (Test-Path -LiteralPath $cleanupStagingDir -PathType Container) -Expected $false -Message "Remove-MultihopRuntimeConfigs deletes staging directory"

    # Tray ikonu ve ana giris noktasi: varlik ve kaynak kontrolleri. Giris
    # noktasi (yukseltme, mesaj dongusu) testte ASLA calistirilmaz; sadece
    # betik kaynagi uzerinden guard'in varligi dogrulanir. Betigin bu testte
    # hatasiz dot-source edilmis olmasi, giris noktasinin dot-source sirasinda
    # tetiklenmedigini zaten dolayli olarak kanitlar.
    Assert-Equal -Actual ($null -ne (Get-Command New-MultihopTrayIcon -ErrorAction SilentlyContinue)) -Expected $true -Message "Function exists: New-MultihopTrayIcon"

    # Ana pencere baslangicta gosterilebilir olmali; VPN islemi baslatmadan
    # gercek WinForms formunu olusturup gorunurlugunu dogrula.
    $mainWindow = New-MultihopMainWindow
    try {
        Assert-Equal -Actual $mainWindow.Text -Expected "WireGuard Multihop" -Message "Main window has a title"
        Assert-Equal -Actual (@($mainWindow.Controls | Where-Object { $_ -is [System.Windows.Forms.Button] }).Count) -Expected 14 -Message "Main window includes leak test and connection controls"
        Assert-Equal -Actual $mainWindow.Controls['LeakTest'].Enabled -Expected $false -Message "Leak testing requires a verified connection"
        Assert-Equal -Actual (@($mainWindow.Controls | Where-Object { $_.Text -eq 'Configleri Göster' }).Count) -Expected 1 -Message "Main window offers imported config preview"
        Assert-Contains -Actual $script:connectionDetailsBox.Text -ExpectedSubstring 'Main (Main)' -Message "Main window shows tunnel status"
        $mainWindow.Show()
        [System.Windows.Forms.Application]::DoEvents()
        Assert-Equal -Actual $mainWindow.Visible -Expected $true -Message "Main window opens visibly"
        $mainWindow.Close()
        Assert-Equal -Actual $mainWindow.IsDisposed -Expected $false -Message "Closing main window keeps the app running"
        Show-MultihopMainWindow
        Assert-Equal -Actual $mainWindow.Visible -Expected $true -Message "Main window reopens from tray action"
    }
    finally {
        $script:exiting = $true
        $mainWindow.Close()
        $mainWindow.Dispose()
        $script:mainForm = $null
        $script:mainStatusLabel = $null
        $script:exiting = $false
    }

    # NumericUpDown'da Value, Minimum/Maximum atanmadAN ONCE set edilirse WinForms
    # ArgumentOutOfRangeException firlatir (varsayilan Maximum = 100, MTU 1280 > 100).
    # Bu regresyon Ayarlar diyalogunu acarken uygulamayi cokertiyordu.
    $script:settings["ExitMtu"] = 1280
    $script:settings["WaitSeconds"] = 4
    $numberBox = New-MultihopNumberBox -Value ([int]$script:settings["ExitMtu"]) -Minimum 576 -Maximum 1500
    try {
        Assert-Equal -Actual ([int]$numberBox.Value) -Expected 1280 -Message "New-MultihopNumberBox keeps MTU 1280 above the default Maximum"
        Assert-Equal -Actual ([int]$numberBox.Minimum) -Expected 576 -Message "New-MultihopNumberBox applies Minimum"
        Assert-Equal -Actual ([int]$numberBox.Maximum) -Expected 1500 -Message "New-MultihopNumberBox applies Maximum"
    }
    finally {
        $numberBox.Dispose()
    }

    $waitBox = New-MultihopNumberBox -Value ([int]$script:settings["WaitSeconds"]) -Minimum 1 -Maximum 30
    try {
        Assert-Equal -Actual ([int]$waitBox.Value) -Expected 4 -Message "New-MultihopNumberBox keeps Wait seconds"
    }
    finally {
        $waitBox.Dispose()
    }

    # Ardisik deger atamasi da calismali (ayni kutuya birden fazla deger yazilabilir).
    $multiBox = New-MultihopNumberBox -Value 576 -Minimum 576 -Maximum 1500
    try {
        $multiBox.Value = 1500
        Assert-Equal -Actual ([int]$multiBox.Value) -Expected 1500 -Message "New-MultihopNumberBox range accepts later assignments"
    }
    finally {
        $multiBox.Dispose()
    }

    $multihopSource = Get-Content -LiteralPath $multihopPath -Raw
    Assert-Contains -Actual $multihopSource -ExpectedSubstring '$MyInvocation.InvocationName' -Message "Entry point is guarded by MyInvocation.InvocationName check"
    Assert-Contains -Actual $multihopSource -ExpectedSubstring '-ne ''.''' -Message "Entry point guard skips execution when dot-sourced"

    # $script:notifyIcon testin basinda $null yapildi; New-MultihopTrayIcon
    # testte cagrilmadigi icin hala $null olmali (ikon olusturulmadi).
    Assert-Equal -Actual ($null -eq $script:notifyIcon) -Expected $true -Message "Dot-sourcing Multihop.ps1 does not create a tray icon"
}
finally {
    Remove-Item -LiteralPath $tempRoot -Recurse -Force
}

if ($script:Failures -gt 0) {
    exit 1
}

Write-Host "All Multihop tests passed." -ForegroundColor Green
