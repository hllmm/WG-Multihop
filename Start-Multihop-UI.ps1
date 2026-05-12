#requires -Version 5.1

<#
    WireGuard Multihop UI

    Bu arayuz:
    - Main.conf ve Exit.conf dosyalarini ice aktarir.
    - Import edilen temiz kopyalari imported klasorunde saklar.
    - Baglanti kurulmadan once runtime klasorunde gecici config kopyalari uretir.
    - Sadece runtime Main.conf icindeki AllowedIPs satirini guncel VPNJantit IP/32 olarak duzenler.
    - Mevcut tunel servisleri varsa otomatik uzerine yazmaz; once durdurmanizi ister.
#>

$ErrorActionPreference = "Stop"

Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing

$corePath = Join-Path $PSScriptRoot "Multihop.Core.ps1"
. $corePath

[System.Windows.Forms.Application]::EnableVisualStyles()

$appRoot = $PSScriptRoot
$importedDirectory = Join-Path $appRoot "imported"
$runtimeDirectory = Join-Path $appRoot "runtime"
$settingsPath = Join-Path $appRoot "multihop-settings.json"
$mainEndpointRouteStatePath = Join-Path $runtimeDirectory "main-endpoint-route.json"
$killSwitchStatePath = Join-Path $runtimeDirectory "kill-switch-state.json"
$dnsLeakProtectionStatePath = Join-Path $runtimeDirectory "dns-leak-protection-state.json"
$script:AllowApplicationExit = $false
$script:NotifyIconDisposed = $false

$settings = @{
    WireGuardExe = "C:\Program Files\WireGuard\wireguard.exe"
    ExitHost = "tr1.vpnjantit.com"
    WaitSeconds = 4
    ExitMtu = 1280
    ImportedMainConfigPath = Join-Path $importedDirectory "Main.conf"
    ImportedExitConfigPath = Join-Path $importedDirectory "Exit.conf"
    RuntimeMainConfigPath = Join-Path $runtimeDirectory "Main.conf"
    RuntimeExitConfigPath = Join-Path $runtimeDirectory "Exit.conf"
    LastMainSourcePath = ""
    LastExitSourcePath = ""
}

function Load-UiSettings {
    if (-not (Test-Path -LiteralPath $settingsPath -PathType Leaf)) {
        return
    }

    try {
        $loaded = Get-Content -LiteralPath $settingsPath -Raw | ConvertFrom-Json

        foreach ($key in @("WireGuardExe", "ExitHost", "ImportedMainConfigPath", "ImportedExitConfigPath", "RuntimeMainConfigPath", "RuntimeExitConfigPath", "LastMainSourcePath", "LastExitSourcePath")) {
            if ($loaded.PSObject.Properties.Name -contains $key -and -not [string]::IsNullOrWhiteSpace($loaded.$key)) {
                $settings[$key] = [string]$loaded.$key
            }
        }

        if ($loaded.PSObject.Properties.Name -contains "WaitSeconds") {
            $settings["WaitSeconds"] = [int]$loaded.WaitSeconds
        }

        if ($loaded.PSObject.Properties.Name -contains "ExitMtu") {
            $settings["ExitMtu"] = [int]$loaded.ExitMtu
        }
    }
    catch [System.ArgumentException] {
        $script:LastUiSettingsLoadError = $_.Exception.Message
    }
    catch [System.Management.Automation.RuntimeException] {
        $script:LastUiSettingsLoadError = $_.Exception.Message
    }
}

function Save-UiSettings {
    $settingsObject = [pscustomobject]@{
        WireGuardExe = $settings["WireGuardExe"]
        ExitHost = $settings["ExitHost"]
        WaitSeconds = [int]$settings["WaitSeconds"]
        ExitMtu = [int]$settings["ExitMtu"]
        ImportedMainConfigPath = $settings["ImportedMainConfigPath"]
        ImportedExitConfigPath = $settings["ImportedExitConfigPath"]
        RuntimeMainConfigPath = $settings["RuntimeMainConfigPath"]
        RuntimeExitConfigPath = $settings["RuntimeExitConfigPath"]
        LastMainSourcePath = $settings["LastMainSourcePath"]
        LastExitSourcePath = $settings["LastExitSourcePath"]
    }

    $settingsObject | ConvertTo-Json | Set-Content -LiteralPath $settingsPath -Encoding UTF8
}

function New-Label {
    param(
        [string]$Text,
        [int]$X,
        [int]$Y,
        [int]$Width,
        [int]$Height = 24
    )

    $label = New-Object System.Windows.Forms.Label
    $label.Text = $Text
    $label.Location = New-Object System.Drawing.Point($X, $Y)
    $label.Size = New-Object System.Drawing.Size($Width, $Height)
    $label.TextAlign = [System.Drawing.ContentAlignment]::MiddleLeft
    return $label
}

function New-Button {
    param(
        [string]$Text,
        [int]$X,
        [int]$Y,
        [int]$Width,
        [int]$Height = 32
    )

    $button = New-Object System.Windows.Forms.Button
    $button.Text = $Text
    $button.Location = New-Object System.Drawing.Point($X, $Y)
    $button.Size = New-Object System.Drawing.Size($Width, $Height)
    return $button
}

function Add-Log {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Message
    )

    $timestamp = Get-Date -Format "HH:mm:ss"
    $txtLog.AppendText("[$timestamp] $Message`r`n")
}

function Show-Error {
    param([string]$Message)

    Add-Log "Hata: $Message"
    [System.Windows.Forms.MessageBox]::Show(
        $Message,
        "Multihop Hata",
        [System.Windows.Forms.MessageBoxButtons]::OK,
        [System.Windows.Forms.MessageBoxIcon]::Error
    ) | Out-Null
}

function Save-SettingsFromForm {
    $settings["WireGuardExe"] = $txtWireGuard.Text.Trim()
    $settings["ExitHost"] = $txtExitHost.Text.Trim()
    $settings["WaitSeconds"] = [int]$numWaitSeconds.Value
    $settings["ExitMtu"] = [int]$numExitMtu.Value
    Save-UiSettings
}

function Refresh-FormFromSettings {
    $txtWireGuard.Text = $settings["WireGuardExe"]
    $txtExitHost.Text = $settings["ExitHost"]
    $numWaitSeconds.Value = [decimal]$settings["WaitSeconds"]
    $numExitMtu.Value = [decimal]$settings["ExitMtu"]
    $txtMainConfig.Text = $settings["ImportedMainConfigPath"]
    $txtExitConfig.Text = $settings["ImportedExitConfigPath"]

    if (Test-MultihopAdministrator) {
        $lblAdminStatus.Text = "Administrator: Evet"
        $lblAdminStatus.ForeColor = [System.Drawing.Color]::DarkGreen
    }
    else {
        $lblAdminStatus.Text = "Administrator: Hayır"
        $lblAdminStatus.ForeColor = [System.Drawing.Color]::Firebrick
    }
}

function Set-UiBusy {
    param([bool]$Busy)

    $form.UseWaitCursor = $Busy
    $btnStart.Enabled = -not $Busy
    $btnStop.Enabled = -not $Busy
    $btnRefresh.Enabled = -not $Busy
    $btnSave.Enabled = -not $Busy
    $btnImportMain.Enabled = -not $Busy
    $btnImportExit.Enabled = -not $Busy
    $btnBrowseWireGuard.Enabled = -not $Busy
    [System.Windows.Forms.Application]::DoEvents()
}

function Refresh-TunnelStatus {
    try {
        Save-SettingsFromForm

        foreach ($configPath in @($settings["RuntimeMainConfigPath"], $settings["RuntimeExitConfigPath"])) {
            $tunnelName = Get-WireGuardTunnelName -ConfigPath $configPath
            $service = Get-WireGuardTunnelService -ConfigPath $configPath

            if ($service) {
                Add-Log "$tunnelName servisi: $($service.Status)"
            }
            else {
                Add-Log "$tunnelName servisi kurulu değil."
            }
        }
    }
    catch {
        Show-Error $_.Exception.Message
    }
}

function Test-MultihopConnectivityFromUi {
    try {
        $mainEndpoint = Get-MultihopWireGuardEndpoint -ConfigPath $settings["RuntimeMainConfigPath"]
        $mainEndpointIPv4 = Resolve-MultihopIPv4Address -HostName $mainEndpoint.Host
        $mainRoute = Find-NetRoute -RemoteIPAddress $mainEndpointIPv4 | Select-Object -First 1

        if ($mainRoute) {
            Add-Log "Route testi: Main endpoint $mainEndpointIPv4 -> $($mainRoute.InterfaceAlias)"
        }
    }
    catch {
        Add-Log "Main endpoint route testi atlandı: $($_.Exception.Message)"
    }

    try {
        $exitEndpoint = Get-MultihopWireGuardEndpoint -ConfigPath $settings["RuntimeExitConfigPath"]
        $exitRoute = Find-NetRoute -RemoteIPAddress $exitEndpoint.Host | Select-Object -First 1

        if ($exitRoute) {
            Add-Log "Route testi: Exit endpoint $($exitEndpoint.Host) -> $($exitRoute.InterfaceAlias)"
        }
    }
    catch {
        Add-Log "Exit endpoint route testi atlandı: $($_.Exception.Message)"
    }

    Add-Log "Bağlantı testi: IPv4 ping deneniyor..."
    $pingOk = Test-Connection -ComputerName "1.1.1.1" -Count 1 -Quiet -ErrorAction SilentlyContinue

    if ($pingOk) {
        Add-Log "IPv4 ping başarılı: 1.1.1.1"
    }
    else {
        Add-Log "IPv4 ping başarısız: 1.1.1.1"
    }

    try {
        $dnsIPv4 = Resolve-MultihopIPv4Address -HostName "example.com"
        Add-Log "DNS testi başarılı: example.com -> $dnsIPv4"
    }
    catch {
        Add-Log "DNS testi başarısız: $($_.Exception.Message)"
    }

    try {
        $publicIPv4 = Invoke-RestMethod -Uri "https://api.ipify.org?format=text" -TimeoutSec 8
        Add-Log "Görünen public IPv4: $publicIPv4"
    }
    catch {
        Add-Log "Public IP testi başarısız: $($_.Exception.Message)"
    }
}

function Import-ConfigFromDialog {
    param(
        [Parameter(Mandatory = $true)]
        [ValidateSet("Main", "Exit")]
        [string]$Kind
    )

    $dialog = New-Object System.Windows.Forms.OpenFileDialog
    $dialog.Title = "$Kind config dosyasını seç"
    $dialog.Filter = "WireGuard config (*.conf)|*.conf|Tüm dosyalar (*.*)|*.*"
    $dialog.CheckFileExists = $true
    $dialog.Multiselect = $false

    if ($dialog.ShowDialog($form) -ne [System.Windows.Forms.DialogResult]::OK) {
        return
    }

    try {
        $destinationPath = if ($Kind -eq "Main") { $settings["ImportedMainConfigPath"] } else { $settings["ImportedExitConfigPath"] }
        Import-MultihopConfig -SourcePath $dialog.FileName -DestinationPath $destinationPath

        if ($Kind -eq "Main") {
            $settings["LastMainSourcePath"] = $dialog.FileName
        }
        else {
            $settings["LastExitSourcePath"] = $dialog.FileName

            try {
                $exitEndpoint = Get-MultihopWireGuardEndpoint -ConfigPath $destinationPath
                $settings["ExitHost"] = $exitEndpoint.Host
            }
            catch {
                Add-Log "Exit endpoint okunamadı: $($_.Exception.Message)"
            }
        }

        Save-UiSettings
        Refresh-FormFromSettings

        Add-Log "$Kind config içe aktarıldı. Kaynak: $($dialog.FileName)"
        Add-Log "$Kind import kopyası: $destinationPath"

        if ($Kind -eq "Main" -and -not (Test-MultihopAllowedIPsLine -ConfigPath $destinationPath)) {
            [System.Windows.Forms.MessageBox]::Show(
                "Main.conf içinde aktif bir AllowedIPs satırı bulunamadı. Bağlantı kurulmadan önce bu satır gerekli.",
                "Main.conf Uyarısı",
                [System.Windows.Forms.MessageBoxButtons]::OK,
                [System.Windows.Forms.MessageBoxIcon]::Warning
            ) | Out-Null
        }
    }
    catch {
        Show-Error $_.Exception.Message
    }
}

function Assert-MultihopStartPreconditions {
    if (-not (Test-MultihopAdministrator)) {
        throw "Bu islem icin PowerShell Administrator olarak calismalidir. Multihop-UI.cmd dosyasini Yonetici olarak calistirin."
    }

    if (-not (Test-Path -LiteralPath $settings["ImportedMainConfigPath"] -PathType Leaf)) {
        throw "Main.conf henuz ice aktarilmadi."
    }

    if (-not (Test-Path -LiteralPath $settings["ImportedExitConfigPath"] -PathType Leaf)) {
        throw "Exit.conf henuz ice aktarilmadi."
    }

    if (-not (Test-MultihopAllowedIPsLine -ConfigPath $settings["ImportedMainConfigPath"])) {
        throw "Main.conf icinde aktif AllowedIPs satiri yok. Bu satir guncel cikis IP'si icin gerekli."
    }

    if ((Test-WireGuardTunnelInstalled -ConfigPath $settings["RuntimeMainConfigPath"]) -or (Test-WireGuardTunnelInstalled -ConfigPath $settings["RuntimeExitConfigPath"])) {
        throw "Main veya Exit WireGuard servisi zaten kurulu gorunuyor. Once 'Tunelleri Durdur' butonunu kullanin."
    }
}

function Confirm-MultihopStartFromUi {
    $confirmation = [System.Windows.Forms.MessageBox]::Show(
        "Bu islem once IPv6 sizinti engelini acacak, Main tuneli uzerinden DNS cozumlemesi yapacak, Main + Exit tunellerini baslatacak ve kill switch'i en sonda etkinlestirecek. Devam edilsin mi?",
        "Multihop Baslat",
        [System.Windows.Forms.MessageBoxButtons]::YesNo,
        [System.Windows.Forms.MessageBoxIcon]::Question
    )

    return $confirmation -eq [System.Windows.Forms.DialogResult]::Yes
}

function Start-MultihopFromUi {
    $mainStarted = $false
    $exitStarted = $false
    $ipv6BlockEnabled = $false
    $killSwitchEnabled = $false
    $killSwitchAttempted = $false
    $dnsLeakProtectionEnabled = $false
    $dnsLeakProtectionAttempted = $false
    $mainEndpointRouteEnabled = $false
    $connectionComplete = $false

    try {
        Save-SettingsFromForm

        Assert-MultihopStartPreconditions

        if (-not (Confirm-MultihopStartFromUi)) {
            return
        }

        Set-UiBusy -Busy $true

        $mainEndpoint = Get-MultihopWireGuardEndpoint -ConfigPath $settings["ImportedMainConfigPath"]
        Add-Log "Main endpoint host: $($mainEndpoint.Host):$($mainEndpoint.Port)"
        $mainEndpointIPv4 = Resolve-MultihopIPv4Address -HostName $mainEndpoint.Host
        Add-Log "Main endpoint IPv4: $mainEndpointIPv4"
        Add-Log (Enable-MultihopMainEndpointBypassRoute -EndpointIPv4Address $mainEndpointIPv4 -StatePath $mainEndpointRouteStatePath)
        $mainEndpointRouteEnabled = $true

        Add-Log "IPv6 sızıntı engelleme kuralı etkinleştiriliyor..."
        Add-Log (Enable-MultihopIPv6LeakBlock)
        $ipv6BlockEnabled = $true

        Add-Log "DNS çözümlemesi için Main tüneli IPv4 full-tunnel olarak hazırlanıyor..."
        New-MultihopDnsRuntimeMainConfig `
            -ImportedMainConfigPath $settings["ImportedMainConfigPath"] `
            -RuntimeMainConfigPath $settings["RuntimeMainConfigPath"] `
            -MainEndpointIPv4Address $mainEndpointIPv4
        $dnsMainConfigPath = $settings["RuntimeMainConfigPath"]

        Add-Log "DNS çözümlemesi için Main tüneli başlatılıyor..."
        Install-MultihopWireGuardTunnel -WireGuardPath $settings["WireGuardExe"] -ConfigPath $dnsMainConfigPath
        $mainStarted = $true

        Add-Log "$($settings["WaitSeconds"]) saniye bekleniyor..."
        Start-Sleep -Seconds ([int]$settings["WaitSeconds"])

        try {
            Clear-DnsClientCache
            Add-Log "Windows DNS önbelleği temizlendi."
        }
        catch {
            Add-Log "DNS önbelleği temizlenemedi, çözümlemeye devam ediliyor: $($_.Exception.Message)"
        }

        $exitEndpoint = Get-MultihopWireGuardEndpoint -ConfigPath $settings["ImportedExitConfigPath"]
        $settings["ExitHost"] = $exitEndpoint.Host
        Save-UiSettings
        Refresh-FormFromSettings

        Add-Log "Exit.conf endpoint host: $($exitEndpoint.Host):$($exitEndpoint.Port)"
        Add-Log "$($exitEndpoint.Host) için güncel IPv4 Main tüneli üzerinden çözümleniyor..."
        $exitIPv4 = Resolve-MultihopIPv4Address -HostName $exitEndpoint.Host
        Add-Log "Bulunan IPv4: $exitIPv4"

        Add-Log "DNS aşaması tamamlandı; Main tüneli final rota için kapatılıyor..."
        Add-Log (Uninstall-MultihopWireGuardTunnel -WireGuardPath $settings["WireGuardExe"] -ConfigPath $dnsMainConfigPath)
        $mainStarted = $false

        Add-Log "Final runtime config dosyaları hazırlanıyor..."
        $runtimeConfigs = New-MultihopRuntimeConfigs `
            -ImportedMainConfigPath $settings["ImportedMainConfigPath"] `
            -ImportedExitConfigPath $settings["ImportedExitConfigPath"] `
            -RuntimeMainConfigPath $settings["RuntimeMainConfigPath"] `
            -RuntimeExitConfigPath $settings["RuntimeExitConfigPath"] `
            -ExitIPv4Address $exitIPv4 `
            -MainEndpointIPv4Address $mainEndpointIPv4 `
            -ExitMtu ([int]$settings["ExitMtu"])

        Add-Log "Import edilen Main.conf değişmedi; AllowedIPs sadece runtime Main.conf içinde güncellendi."
        Add-Log "Runtime Main.conf endpoint'i hostname yerine $mainEndpointIPv4 olarak yazıldı."
        Add-Log "Runtime Exit.conf endpoint'i hostname yerine $exitIPv4 olarak yazıldı."
        Add-Log "Runtime Exit.conf MTU değeri: $($settings["ExitMtu"])"

        Add-Log "Main tüneli başlatılıyor..."
        Install-MultihopWireGuardTunnel -WireGuardPath $settings["WireGuardExe"] -ConfigPath $runtimeConfigs.MainConfigPath
        $mainStarted = $true
        Add-Log (Clear-MultihopTunnelDnsServers -InterfaceAlias (Get-WireGuardTunnelName -ConfigPath $runtimeConfigs.MainConfigPath))

        Add-Log "$($settings["WaitSeconds"]) saniye bekleniyor..."
        Start-Sleep -Seconds ([int]$settings["WaitSeconds"])

        Add-Log "Exit endpoint rotası Main tüneli üzerinden doğrulanıyor..."
        Add-Log (Assert-MultihopExitEndpointRoutesThroughMain `
            -ExitIPv4Address $exitIPv4 `
            -MainConfigPath $runtimeConfigs.MainConfigPath)

        Add-Log "Exit tüneli başlatılıyor..."
        Install-MultihopWireGuardTunnel -WireGuardPath $settings["WireGuardExe"] -ConfigPath $runtimeConfigs.ExitConfigPath
        $exitStarted = $true
        Add-Log (Assert-MultihopDnsServersRouteThroughTunnel -ConfigPath $runtimeConfigs.ExitConfigPath)

        Add-Log "DNS sızıntı engeli etkinleştiriliyor..."
        $dnsLeakProtectionAttempted = $true
        $exitDnsServers = @(Get-MultihopInterfaceDnsServers -ConfigPath $runtimeConfigs.ExitConfigPath |
            Where-Object { Test-MultihopIPv4Address -IPAddress $_ })
        Add-Log (Enable-MultihopDnsLeakProtection `
            -StatePath $dnsLeakProtectionStatePath `
            -ExitInterfaceAlias (Get-WireGuardTunnelName -ConfigPath $runtimeConfigs.ExitConfigPath) `
            -DnsServers $exitDnsServers `
            -ExcludedInterfaceAliases @((Get-WireGuardTunnelName -ConfigPath $runtimeConfigs.MainConfigPath)))
        $dnsLeakProtectionEnabled = $true

        try {
            Clear-DnsClientCache
            Add-Log "Final DNS önbelleği temizlendi."
        }
        catch {
            Add-Log "Final DNS önbelleği temizlenemedi: $($_.Exception.Message)"
        }

        Add-Log "Kill switch etkinlestiriliyor (tunel disi trafik engelleniyor)..."
        $killSwitchAttempted = $true
        Add-Log (Enable-MultihopKillSwitch -MainEndpointIPv4Address $mainEndpointIPv4 -StatePath $killSwitchStatePath)
        $killSwitchEnabled = $true
        $connectionComplete = $true

        Add-Log "Multihop bağlantısı başarıyla kuruldu, trafiğiniz Cloudflare üzerinden VPNJantit'e yönlendiriliyor!"
        Test-MultihopConnectivityFromUi

        [System.Windows.Forms.MessageBox]::Show(
            "Multihop bağlantısı başarıyla kuruldu, trafiğiniz Cloudflare üzerinden VPNJantit'e yönlendiriliyor!",
            "Multihop Hazır",
            [System.Windows.Forms.MessageBoxButtons]::OK,
            [System.Windows.Forms.MessageBoxIcon]::Information
        ) | Out-Null
    }
    catch {
        $errorMessage = $_.Exception.Message

        if ($exitStarted) {
            try {
                Add-Log "Hata sonrası Exit tüneli kapatılıyor..."
                Add-Log (Uninstall-MultihopWireGuardTunnel -WireGuardPath $settings["WireGuardExe"] -ConfigPath $settings["RuntimeExitConfigPath"])
            }
            catch {
                Add-Log "Exit tüneli otomatik kapatılamadı: $($_.Exception.Message)"
            }
        }

        if ($mainStarted) {
            try {
                Add-Log "Hata sonrası Main tüneli kapatılıyor..."
                $rollbackMessage = Uninstall-MultihopWireGuardTunnel -WireGuardPath $settings["WireGuardExe"] -ConfigPath $settings["RuntimeMainConfigPath"]
                Add-Log $rollbackMessage
            }
            catch {
                Add-Log "Main tüneli otomatik kapatılamadı: $($_.Exception.Message)"
            }
        }

        if (($dnsLeakProtectionEnabled -or $dnsLeakProtectionAttempted) -and -not $connectionComplete) {
            try {
                Add-Log "Bağlantı tamamlanmadığı için DNS sızıntı engeli kaldırılıyor..."
                Add-Log (Disable-MultihopDnsLeakProtection -StatePath $dnsLeakProtectionStatePath)
            }
            catch {
                Add-Log "DNS sızıntı engeli otomatik kaldırılamadı: $($_.Exception.Message)"
            }
        }

        if (($killSwitchEnabled -or $killSwitchAttempted) -and -not $connectionComplete) {
            try {
                Add-Log "Bağlantı tamamlanmadığı için kill switch devre dışı bırakılıyor..."
                Add-Log (Disable-MultihopKillSwitch -StatePath $killSwitchStatePath)
            }
            catch {
                $recoveryCommand = ". `"$corePath`"; Disable-MultihopKillSwitch -StatePath `"$killSwitchStatePath`""
                $killSwitchRecovery = "Kill switch otomatik kaldirilamadi: $($_.Exception.Message). Yonetici PowerShell'de kurtarma icin: $recoveryCommand"
                Add-Log $killSwitchRecovery
                $errorMessage = "$errorMessage`r`n`r`n$killSwitchRecovery"
            }
        }

        if ($ipv6BlockEnabled -and -not $connectionComplete) {
            try {
                Add-Log "Bağlantı tamamlanmadığı için IPv6 sızıntı engeli kaldırılıyor..."
                Add-Log (Disable-MultihopIPv6LeakBlock)
            }
            catch {
                Add-Log "IPv6 sızıntı engeli otomatik kaldırılamadı: $($_.Exception.Message)"
            }
        }

        if ($mainEndpointRouteEnabled -and -not $connectionComplete) {
            try {
                Add-Log "Bağlantı tamamlanmadığı için Main endpoint bypass route kaldırılıyor..."
                Add-Log (Disable-MultihopMainEndpointBypassRoute -StatePath $mainEndpointRouteStatePath)
            }
            catch {
                Add-Log "Main endpoint bypass route otomatik kaldırılamadı: $($_.Exception.Message)"
            }
        }

        Show-Error $errorMessage
    }
    finally {
        Set-UiBusy -Busy $false
        Refresh-TunnelStatus
    }
}

function Stop-MultihopFromUi {
    param([bool]$RequireConfirmation = $true)

    $stopErrors = New-Object System.Collections.Generic.List[string]

    try {
        Save-SettingsFromForm

        if (-not (Test-MultihopAdministrator)) {
            throw "Bu işlem için PowerShell Administrator olarak çalışmalıdır. Multihop-UI.cmd dosyasını Yönetici olarak çalıştırın."
        }

        if ($RequireConfirmation) {
            $confirmation = [System.Windows.Forms.MessageBox]::Show(
                "Exit ve Main tünel servisleri durdurulacak, kill switch ve IPv6 sızıntı engeli kaldırılacak. Devam edilsin mi?",
                "Tünelleri Durdur",
                [System.Windows.Forms.MessageBoxButtons]::YesNo,
                [System.Windows.Forms.MessageBoxIcon]::Question
            )

            if ($confirmation -ne [System.Windows.Forms.DialogResult]::Yes) {
                return $false
            }
        }

        Set-UiBusy -Busy $true

        # Cikis tuneli once kapatilir; ardindan ilk sicrama kapatilir.
        Add-Log "Exit tüneli durduruluyor..."
        try {
            Add-Log (Uninstall-MultihopWireGuardTunnel -WireGuardPath $settings["WireGuardExe"] -ConfigPath $settings["RuntimeExitConfigPath"])
        }
        catch {
            $message = "Exit tüneli durdurulamadı: $($_.Exception.Message)"
            $stopErrors.Add($message)
            Add-Log $message
        }

        Add-Log "Main tüneli durduruluyor..."
        try {
            Add-Log (Uninstall-MultihopWireGuardTunnel -WireGuardPath $settings["WireGuardExe"] -ConfigPath $settings["RuntimeMainConfigPath"])
        }
        catch {
            $message = "Main tüneli durdurulamadı: $($_.Exception.Message)"
            $stopErrors.Add($message)
            Add-Log $message
        }

        Add-Log "DNS sızıntı engeli kaldırılıyor..."
        try {
            Add-Log (Disable-MultihopDnsLeakProtection -StatePath $dnsLeakProtectionStatePath)
        }
        catch {
            $message = "DNS sızıntı engeli kaldırılamadı: $($_.Exception.Message)"
            $stopErrors.Add($message)
            Add-Log $message
        }

        Add-Log "IPv6 sızıntı engelleme kuralı kaldırılıyor..."
        try {
            Add-Log (Disable-MultihopIPv6LeakBlock)
        }
        catch {
            $message = "IPv6 sızıntı engeli kaldırılamadı: $($_.Exception.Message)"
            $stopErrors.Add($message)
            Add-Log $message
        }

        Add-Log "Main endpoint bypass route kaldırılıyor..."
        try {
            Add-Log (Disable-MultihopMainEndpointBypassRoute -StatePath $mainEndpointRouteStatePath)
        }
        catch {
            $message = "Main endpoint bypass route kaldırılamadı: $($_.Exception.Message)"
            $stopErrors.Add($message)
            Add-Log $message
        }

        Add-Log "Kill switch devre dışı bırakılıyor..."
        try {
            Add-Log (Disable-MultihopKillSwitch -StatePath $killSwitchStatePath)
        }
        catch {
            $message = "Kill switch kaldırılamadı: $($_.Exception.Message)"
            $stopErrors.Add($message)
            Add-Log $message
        }

        if ($stopErrors.Count -gt 0) {
            throw ($stopErrors -join "`r`n")
        }

        return $true
    }
    catch {
        Show-Error $_.Exception.Message
        return $false
    }
    finally {
        Set-UiBusy -Busy $false
        Refresh-TunnelStatus
    }
}

function Show-MultihopWindow {
    if ($form.WindowState -eq [System.Windows.Forms.FormWindowState]::Minimized) {
        $form.WindowState = [System.Windows.Forms.FormWindowState]::Normal
    }

    $form.Show()
    $form.Activate()
}

function Hide-MultihopWindow {
    $form.Hide()
}

function Dispose-MultihopNotifyIcon {
    if (-not $script:NotifyIconDisposed -and $null -ne $notifyIcon) {
        $notifyIcon.Visible = $false
        $notifyIcon.Dispose()
        $script:NotifyIconDisposed = $true
    }
}

function Exit-MultihopFromTray {
    if (-not (Stop-MultihopFromUi -RequireConfirmation:$false)) {
        return
    }

    $script:AllowApplicationExit = $true
    Dispose-MultihopNotifyIcon
    [System.Windows.Forms.Application]::Exit()
}

Load-UiSettings

$form = New-Object System.Windows.Forms.Form
$form.Text = "WireGuard Multihop"
$form.StartPosition = [System.Windows.Forms.FormStartPosition]::CenterScreen
$form.FormBorderStyle = [System.Windows.Forms.FormBorderStyle]::FixedDialog
$form.MaximizeBox = $false
$form.MinimizeBox = $true
$form.ClientSize = New-Object System.Drawing.Size(780, 590)
$form.Font = New-Object System.Drawing.Font("Segoe UI", 9)

$titleFont = New-Object System.Drawing.Font("Segoe UI", 13, [System.Drawing.FontStyle]::Bold)
$title = New-Object System.Windows.Forms.Label
$title.Text = "WireGuard Multihop"
$title.Font = $titleFont
$title.Location = New-Object System.Drawing.Point(16, 14)
$title.Size = New-Object System.Drawing.Size(300, 30)
$form.Controls.Add($title)

$lblAdminStatus = New-Object System.Windows.Forms.Label
$lblAdminStatus.Location = New-Object System.Drawing.Point(585, 18)
$lblAdminStatus.Size = New-Object System.Drawing.Size(175, 24)
$lblAdminStatus.TextAlign = [System.Drawing.ContentAlignment]::MiddleRight
$form.Controls.Add($lblAdminStatus)

$grpSettings = New-Object System.Windows.Forms.GroupBox
$grpSettings.Text = "Ayarlar ve Config Import"
$grpSettings.Location = New-Object System.Drawing.Point(16, 54)
$grpSettings.Size = New-Object System.Drawing.Size(748, 182)
$form.Controls.Add($grpSettings)

$grpSettings.Controls.Add((New-Label -Text "WireGuard.exe" -X 18 -Y 30 -Width 120))
$txtWireGuard = New-Object System.Windows.Forms.TextBox
$txtWireGuard.Location = New-Object System.Drawing.Point(140, 31)
$txtWireGuard.Size = New-Object System.Drawing.Size(468, 24)
$grpSettings.Controls.Add($txtWireGuard)

$btnBrowseWireGuard = New-Button -Text "Gözat" -X 618 -Y 28 -Width 105
$grpSettings.Controls.Add($btnBrowseWireGuard)

$grpSettings.Controls.Add((New-Label -Text "Exit endpoint" -X 18 -Y 66 -Width 120))
$txtExitHost = New-Object System.Windows.Forms.TextBox
$txtExitHost.Location = New-Object System.Drawing.Point(140, 67)
$txtExitHost.Size = New-Object System.Drawing.Size(210, 24)
$txtExitHost.ReadOnly = $true
$grpSettings.Controls.Add($txtExitHost)

$grpSettings.Controls.Add((New-Label -Text "Bekleme" -X 370 -Y 66 -Width 65))
$numWaitSeconds = New-Object System.Windows.Forms.NumericUpDown
$numWaitSeconds.Location = New-Object System.Drawing.Point(438, 67)
$numWaitSeconds.Size = New-Object System.Drawing.Size(70, 24)
$numWaitSeconds.Minimum = 1
$numWaitSeconds.Maximum = 30
$grpSettings.Controls.Add($numWaitSeconds)

$grpSettings.Controls.Add((New-Label -Text "Exit MTU" -X 530 -Y 66 -Width 70))
$numExitMtu = New-Object System.Windows.Forms.NumericUpDown
$numExitMtu.Location = New-Object System.Drawing.Point(602, 67)
$numExitMtu.Size = New-Object System.Drawing.Size(82, 24)
$numExitMtu.Minimum = 576
$numExitMtu.Maximum = 1500
$grpSettings.Controls.Add($numExitMtu)

$grpSettings.Controls.Add((New-Label -Text "Import Main" -X 18 -Y 102 -Width 120))
$txtMainConfig = New-Object System.Windows.Forms.TextBox
$txtMainConfig.Location = New-Object System.Drawing.Point(140, 103)
$txtMainConfig.Size = New-Object System.Drawing.Size(468, 24)
$txtMainConfig.ReadOnly = $true
$grpSettings.Controls.Add($txtMainConfig)

$btnImportMain = New-Button -Text "Main İçe Aktar" -X 618 -Y 99 -Width 105
$grpSettings.Controls.Add($btnImportMain)

$grpSettings.Controls.Add((New-Label -Text "Import Exit" -X 18 -Y 138 -Width 120))
$txtExitConfig = New-Object System.Windows.Forms.TextBox
$txtExitConfig.Location = New-Object System.Drawing.Point(140, 139)
$txtExitConfig.Size = New-Object System.Drawing.Size(468, 24)
$txtExitConfig.ReadOnly = $true
$grpSettings.Controls.Add($txtExitConfig)

$btnImportExit = New-Button -Text "Exit İçe Aktar" -X 618 -Y 135 -Width 105
$grpSettings.Controls.Add($btnImportExit)

$grpActions = New-Object System.Windows.Forms.GroupBox
$grpActions.Text = "İşlemler"
$grpActions.Location = New-Object System.Drawing.Point(16, 248)
$grpActions.Size = New-Object System.Drawing.Size(748, 82)
$form.Controls.Add($grpActions)

$btnStart = New-Button -Text "Bağlantıyı Kur" -X 18 -Y 31 -Width 160
$btnStart.BackColor = [System.Drawing.Color]::FromArgb(223, 245, 228)
$grpActions.Controls.Add($btnStart)

$btnStop = New-Button -Text "Tünelleri Durdur" -X 192 -Y 31 -Width 160
$btnStop.BackColor = [System.Drawing.Color]::FromArgb(252, 231, 231)
$grpActions.Controls.Add($btnStop)

$btnRefresh = New-Button -Text "Durum Yenile" -X 366 -Y 31 -Width 150
$grpActions.Controls.Add($btnRefresh)

$btnSave = New-Button -Text "Ayarları Kaydet" -X 530 -Y 31 -Width 150
$grpActions.Controls.Add($btnSave)

$grpLog = New-Object System.Windows.Forms.GroupBox
$grpLog.Text = "Durum"
$grpLog.Location = New-Object System.Drawing.Point(16, 342)
$grpLog.Size = New-Object System.Drawing.Size(748, 230)
$form.Controls.Add($grpLog)

$txtLog = New-Object System.Windows.Forms.TextBox
$txtLog.Location = New-Object System.Drawing.Point(18, 28)
$txtLog.Size = New-Object System.Drawing.Size(705, 180)
$txtLog.Multiline = $true
$txtLog.ScrollBars = [System.Windows.Forms.ScrollBars]::Vertical
$txtLog.ReadOnly = $true
$txtLog.BackColor = [System.Drawing.Color]::White
$grpLog.Controls.Add($txtLog)

$trayMenu = New-Object System.Windows.Forms.ContextMenuStrip

$trayShowItem = New-Object System.Windows.Forms.ToolStripMenuItem
$trayShowItem.Text = "Göster"
[void]$trayMenu.Items.Add($trayShowItem)

$trayExitItem = New-Object System.Windows.Forms.ToolStripMenuItem
$trayExitItem.Text = "Kapat"
[void]$trayMenu.Items.Add($trayExitItem)

$notifyIcon = New-Object System.Windows.Forms.NotifyIcon
$notifyIcon.Icon = [System.Drawing.SystemIcons]::Application
$notifyIcon.Text = "WireGuard Multihop"
$notifyIcon.ContextMenuStrip = $trayMenu
$notifyIcon.Visible = $true

$btnBrowseWireGuard.Add_Click({
    $dialog = New-Object System.Windows.Forms.OpenFileDialog
    $dialog.Title = "WireGuard.exe seç"
    $dialog.Filter = "WireGuard.exe|wireguard.exe|Tüm dosyalar (*.*)|*.*"
    $dialog.CheckFileExists = $true

    if ($dialog.ShowDialog($form) -eq [System.Windows.Forms.DialogResult]::OK) {
        $txtWireGuard.Text = $dialog.FileName
        Save-SettingsFromForm
        Add-Log "WireGuard yolu güncellendi: $($dialog.FileName)"
    }
})

$btnImportMain.Add_Click({ Import-ConfigFromDialog -Kind "Main" })
$btnImportExit.Add_Click({ Import-ConfigFromDialog -Kind "Exit" })
$btnStart.Add_Click({ Start-MultihopFromUi })
$btnStop.Add_Click({ Stop-MultihopFromUi -RequireConfirmation:$true })
$btnRefresh.Add_Click({ Refresh-TunnelStatus })
$btnSave.Add_Click({
    Save-SettingsFromForm
    Add-Log "Ayarlar kaydedildi."
})

$trayShowItem.Add_Click({ Show-MultihopWindow })
$trayExitItem.Add_Click({ Exit-MultihopFromTray })
$notifyIcon.Add_MouseDoubleClick({
    param($sender, $eventArgs)

    if ($eventArgs.Button -eq [System.Windows.Forms.MouseButtons]::Left) {
        Show-MultihopWindow
    }
})

$form.Add_FormClosing({
    param($sender, $eventArgs)

    if (-not $script:AllowApplicationExit -and $eventArgs.CloseReason -eq [System.Windows.Forms.CloseReason]::UserClosing) {
        $eventArgs.Cancel = $true
        Hide-MultihopWindow
    }
})

$form.Add_FormClosed({
    Dispose-MultihopNotifyIcon
})

$form.Add_Shown({
    Refresh-FormFromSettings
    Add-Log "UI hazır. Önce Main ve Exit config dosyalarını içe aktarın."
    Refresh-TunnelStatus
})

[System.Windows.Forms.Application]::Run($form)
