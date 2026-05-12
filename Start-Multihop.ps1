#requires -Version 5.1

<#
    WireGuard otomatik multihop baslatma scripti

    Akis:
    1. Administrator yetkisini kontrol eder.
    2. tr1.vpnjantit.com adresinin guncel IPv4 adresini bulur.
    3. Main.conf icindeki AllowedIPs satirini bulunan IP/32 olarak gunceller.
    4. Once Main.conf tunelini, sonra Exit.conf tunelini baslatir.
#>

# =========================
# Kullanici ayarlari
# =========================

# WireGuard komut satiri aracinin yolu
$WireGuardExe = "C:\Program Files\WireGuard\wireguard.exe"

# Ilk baglanilacak Cloudflare tuneli
$MainConfigPath = "C:\WireGuard\Main.conf"

# Internete cikis yapacak VPNJantit tuneli
$ExitConfigPath = "C:\WireGuard\Exit.conf"

# IP adresi degisebilen cikis sunucusu alan adi
$ExitHost = "tr1.vpnjantit.com"

# Main tuneli oturduktan sonra Exit tunelini baslatmadan once beklenecek sure
$WaitSeconds = 4

# =========================
# Yardimci fonksiyonlar
# =========================

function Test-IsAdministrator {
    # Mevcut PowerShell oturumunun Administrator yetkisiyle calisip calismadigini kontrol eder.
    $currentIdentity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [Security.Principal.WindowsPrincipal]::new($currentIdentity)

    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Resolve-IPv4Address {
    param(
        [Parameter(Mandatory = $true)]
        [string]$HostName
    )

    # Once Resolve-DnsName ile A kaydi arar.
    try {
        $dnsResult = Resolve-DnsName -Name $HostName -Type A -ErrorAction Stop |
            Where-Object { $_.IPAddress -match '^\d{1,3}(\.\d{1,3}){3}$' } |
            Select-Object -First 1

        if ($dnsResult -and $dnsResult.IPAddress) {
            return $dnsResult.IPAddress
        }
    }
    catch {
        Write-Warning "Resolve-DnsName basarisiz oldu, ping ile deneniyor. Hata: $($_.Exception.Message)"
    }

    try {
        $addresses = [System.Net.Dns]::GetHostAddresses($HostName) |
            Where-Object { $_.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork }

        if ($addresses) {
            return $addresses[0].ToString()
        }
    }
    catch {
        Write-Warning ".NET DNS fallback basarisiz oldu. Hata: $($_.Exception.Message)"
    }

    throw "$HostName icin gecerli bir IPv4 adresi bulunamadi."
}

function Get-WireGuardTunnelName {
    param(
        [Parameter(Mandatory = $true)]
        [string]$ConfigPath
    )

    return [System.IO.Path]::GetFileNameWithoutExtension($ConfigPath)
}

function Get-WireGuardTunnelServiceName {
    param(
        [Parameter(Mandatory = $true)]
        [string]$ConfigPath
    )

    return 'WireGuardTunnel$' + (Get-WireGuardTunnelName -ConfigPath $ConfigPath)
}

function Test-WireGuardTunnelRunning {
    param(
        [Parameter(Mandatory = $true)]
        [string]$ConfigPath
    )

    $serviceName = Get-WireGuardTunnelServiceName -ConfigPath $ConfigPath
    $service = Get-Service -Name $serviceName -ErrorAction SilentlyContinue
    return $null -ne $service -and $service.Status -eq [System.ServiceProcess.ServiceControllerStatus]::Running
}

function Wait-WireGuardTunnelRunningState {
    param(
        [Parameter(Mandatory = $true)]
        [string]$ConfigPath,

        [int]$TimeoutSeconds = 10
    )

    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    $isRunning = Test-WireGuardTunnelRunning -ConfigPath $ConfigPath

    while (-not $isRunning -and (Get-Date) -lt $deadline) {
        Start-Sleep -Milliseconds 250
        $isRunning = Test-WireGuardTunnelRunning -ConfigPath $ConfigPath
    }

    return [pscustomobject]@{
        State = $isRunning
        TimedOut = (-not $isRunning)
    }
}

function Update-AllowedIPs {
    param(
        [Parameter(Mandatory = $true)]
        [string]$ConfigPath,

        [Parameter(Mandatory = $true)]
        [string]$IPv4Address
    )

    # Config dosyasini tek metin olarak okur; satir sonlarini korumak icin -Raw kullanilir.
    $content = Get-Content -LiteralPath $ConfigPath -Raw -ErrorAction Stop
    $newAllowedIPsLine = "AllowedIPs = $IPv4Address/32"

    # Yorum olmayan ilk AllowedIPs satirini yeni cikis IP'siyle degistirir.
    $allowedIPsPattern = '(?m)^(?!\s*#)\s*AllowedIPs\s*=.*$'

    $allowedIPsMatches = [regex]::Matches($content, $allowedIPsPattern)

    if ($allowedIPsMatches.Count -eq 0) {
        throw "$ConfigPath icinde guncellenecek bir AllowedIPs satiri bulunamadi."
    }

    if ($allowedIPsMatches.Count -gt 1) {
        throw "$ConfigPath icinde birden fazla aktif AllowedIPs satiri bulundu. Konsol akisi tek aktif peer bekler."
    }

    $allowedIPsRegex = [System.Text.RegularExpressions.Regex]::new($allowedIPsPattern)
    $updatedContent = $allowedIPsRegex.Replace($content, $newAllowedIPsLine, 1)
    Set-Content -LiteralPath $ConfigPath -Value $updatedContent -Encoding ASCII -NoNewline -ErrorAction Stop
}

function Install-WireGuardTunnel {
    param(
        [Parameter(Mandatory = $true)]
        [string]$WireGuardPath,

        [Parameter(Mandatory = $true)]
        [string]$ConfigPath
    )

    # WireGuard Windows servis tunelini kurar ve baslatir.
    & $WireGuardPath /installtunnelservice $ConfigPath
    $wireGuardExitCode = $LASTEXITCODE
    $runningState = Wait-WireGuardTunnelRunningState -ConfigPath $ConfigPath

    if (-not $runningState.State) {
        $timeoutMessage = if ($runningState.TimedOut) { " Servis Running durumuna gecmedi." } else { "" }
        throw "WireGuard tuneli baslatilamadi: $ConfigPath. Cikis kodu: $wireGuardExitCode.$timeoutMessage"
    }
}

# =========================
# Ana akis
# =========================

try {
    if (-not (Test-IsAdministrator)) {
        Write-Host "Bu script Administrator olarak calistirilmalidir. PowerShell'i Yonetici olarak acip tekrar deneyin." -ForegroundColor Red
        exit 1
    }

    if (-not (Test-Path -LiteralPath $WireGuardExe -PathType Leaf)) {
        throw "WireGuard.exe bulunamadi: $WireGuardExe"
    }

    if (-not (Test-Path -LiteralPath $MainConfigPath -PathType Leaf)) {
        throw "Main.conf bulunamadi: $MainConfigPath"
    }

    if (-not (Test-Path -LiteralPath $ExitConfigPath -PathType Leaf)) {
        throw "Exit.conf bulunamadi: $ExitConfigPath"
    }

    Write-Host "$ExitHost icin guncel IPv4 adresi cozumleniyor..." -ForegroundColor Cyan
    $exitIPv4 = Resolve-IPv4Address -HostName $ExitHost
    Write-Host "Bulunan IPv4 adresi: $exitIPv4" -ForegroundColor Cyan

    Write-Host "Main.conf icindeki AllowedIPs satiri guncelleniyor..." -ForegroundColor Cyan
    Update-AllowedIPs -ConfigPath $MainConfigPath -IPv4Address $exitIPv4

    Write-Host "Ilk tunel baslatiliyor: $MainConfigPath" -ForegroundColor Cyan
    Install-WireGuardTunnel -WireGuardPath $WireGuardExe -ConfigPath $MainConfigPath

    Write-Host "Baglantinin oturmasi icin $WaitSeconds saniye bekleniyor..." -ForegroundColor Cyan
    Start-Sleep -Seconds $WaitSeconds

    Write-Host "Ikinci tunel baslatiliyor: $ExitConfigPath" -ForegroundColor Cyan
    Install-WireGuardTunnel -WireGuardPath $WireGuardExe -ConfigPath $ExitConfigPath

    Write-Host "Multihop bağlantısı başarıyla kuruldu, trafiğiniz Cloudflare üzerinden VPNJantit'e yönlendiriliyor!" -ForegroundColor Green
}
catch {
    Write-Host "Hata: $($_.Exception.Message)" -ForegroundColor Red
    exit 1
}
