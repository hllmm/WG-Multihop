$ErrorActionPreference = "Stop"

$repoRoot = Split-Path -Parent $PSScriptRoot
$corePath = Join-Path $repoRoot "Multihop.Core.ps1"
. $corePath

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

function Test-FileHasUtf8Bom {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path
    )

    $bytes = [System.IO.File]::ReadAllBytes($Path)

    return $bytes.Length -ge 3 -and
        $bytes[0] -eq 0xEF -and
        $bytes[1] -eq 0xBB -and
        $bytes[2] -eq 0xBF
}

$tempRoot = Join-Path ([IO.Path]::GetTempPath()) ("multihop-tests-" + [guid]::NewGuid())
New-Item -ItemType Directory -Path $tempRoot | Out-Null

try {
    foreach ($scriptName in @("Multihop.Core.ps1", "Start-Multihop-UI.ps1", "Start-Multihop.ps1")) {
        Assert-Equal `
            -Actual (Test-FileHasUtf8Bom -Path (Join-Path $repoRoot $scriptName)) `
            -Expected $true `
            -Message "$scriptName Windows PowerShell 5.1 icin UTF-8 BOM ile kaydedilir"
    }

    $mainConfig = Join-Path $tempRoot "Main.conf"
    $configText = @"
[Interface]
PrivateKey = abc
DNS = 1.1.1.1, 1.0.0.1

[Peer]
# AllowedIPs = 10.10.10.10/32
AllowedIPs = 0.0.0.0/0, ::/0
Endpoint = example.com:51820
"@
    Set-Content -LiteralPath $mainConfig -Value $configText -Encoding ASCII -NoNewline

    Update-MultihopAllowedIPs -ConfigPath $mainConfig -IPv4Address "203.0.113.10"
    $updatedConfig = Get-Content -LiteralPath $mainConfig -Raw

    Assert-Contains -Actual $updatedConfig -ExpectedSubstring "# AllowedIPs = 10.10.10.10/32" -Message "yorum satirindaki AllowedIPs aynen kalir"
    Assert-Contains -Actual $updatedConfig -ExpectedSubstring "AllowedIPs = 203.0.113.10/32" -Message "aktif AllowedIPs bulunan IP/32 olarak guncellenir"

    $multiPeerConfig = Join-Path $tempRoot "MultiPeer.conf"
    $multiPeerText = @"
[Interface]
PrivateKey = abc

[Peer]
AllowedIPs = 10.0.0.0/24
Endpoint = peer-a.example:51820

[Peer]
AllowedIPs = 10.1.0.0/24
Endpoint = peer-b.example:51820
"@
    Set-Content -LiteralPath $multiPeerConfig -Value $multiPeerText -Encoding ASCII -NoNewline
    Assert-Throws -ScriptBlock { Update-MultihopAllowedIPs -ConfigPath $multiPeerConfig -IPv4Address "203.0.113.11" } -ExpectedSubstring "birden fazla aktif AllowedIPs" -Message "birden fazla aktif AllowedIPs satiri sessizce guncellenmez"

    $mtuConfig = Join-Path $tempRoot "Mtu.conf"
    Set-Content -LiteralPath $mtuConfig -Value "[Interface]`r`nPrivateKey = mtu" -Encoding ASCII -NoNewline
    Set-MultihopInterfaceMtu -ConfigPath $mtuConfig -Mtu 1420
    Assert-Contains -Actual (Get-Content -LiteralPath $mtuConfig -Raw) -ExpectedSubstring "[Interface]`r`nMTU = 1420`r`nPrivateKey = mtu" -Message "MTU satiri Interface basligindan sonra eklenir"

    $sourceConfig = Join-Path $tempRoot "source.conf"
    $importTarget = Join-Path $tempRoot "configs\Exit.conf"
    Set-Content -LiteralPath $sourceConfig -Value "[Interface]`r`nPrivateKey = xyz" -Encoding ASCII -NoNewline

    Import-MultihopConfig -SourcePath $sourceConfig -DestinationPath $importTarget

    Assert-Equal -Actual (Test-Path -LiteralPath $importTarget -PathType Leaf) -Expected $true -Message "import hedef klasoru olusturur ve dosyayi kopyalar"
    Assert-Equal -Actual (Get-Content -LiteralPath $importTarget -Raw) -Expected (Get-Content -LiteralPath $sourceConfig -Raw) -Message "import config icerigini degistirmeden kopyalar"

    $sameFileImport = Join-Path $tempRoot "same.conf"
    Set-Content -LiteralPath $sameFileImport -Value "[Interface]`r`nPrivateKey = same" -Encoding ASCII -NoNewline
    Import-MultihopConfig -SourcePath $sameFileImport -DestinationPath $sameFileImport
    Assert-Equal -Actual (Get-Content -LiteralPath $sameFileImport -Raw) -Expected "[Interface]`r`nPrivateKey = same" -Message "import kaynak ve hedef ayniysa dosya bozulmadan kalir"

    $backupSource = Join-Path $tempRoot "backup-source.conf"
    $backupTarget = Join-Path $tempRoot "backup-target\Main.conf"
    New-Item -ItemType Directory -Path (Split-Path -Parent $backupTarget) -Force | Out-Null
    Set-Content -LiteralPath $backupSource -Value "[Interface]`r`nPrivateKey = new" -Encoding ASCII -NoNewline
    Set-Content -LiteralPath $backupTarget -Value "[Interface]`r`nPrivateKey = current" -Encoding ASCII -NoNewline

    foreach ($index in 1..3) {
        $backupPath = "$backupTarget.bak-old$index"
        Set-Content -LiteralPath $backupPath -Value "old-$index" -Encoding ASCII -NoNewline
        (Get-Item -LiteralPath $backupPath).LastWriteTimeUtc = [DateTime]::UtcNow.AddMinutes(-10 + $index)
    }

    if (Assert-DoesNotThrow -ScriptBlock { Import-MultihopConfig -SourcePath $backupSource -DestinationPath $backupTarget -MaxBackups 2 } -Message "import yedek sayisi siniri kabul edilir") {
        $backupFiles = @(Get-ChildItem -LiteralPath (Split-Path -Parent $backupTarget) -Filter "Main.conf.bak-*")
        Assert-Equal -Actual $backupFiles.Count -Expected 2 -Message "import eski yedekleri sinir degerine kadar temizler"
    }

    Assert-Equal -Actual (Get-WireGuardTunnelName -ConfigPath "C:\Vpn\Main.conf") -Expected "Main" -Message "tunel adi config dosya adindan uretilir"
    Assert-Equal -Actual (Get-WireGuardTunnelServiceName -ConfigPath "C:\Vpn\Main.conf") -Expected 'WireGuardTunnel$Main' -Message "Windows servis adi WireGuard formatina uygun uretilir"
    Assert-Equal -Actual ((Get-Command Test-WireGuardInstallCommandSucceeded).Parameters.ContainsKey("ExitCode")) -Expected $false -Message "install basari kontrolu kullanilmayan ExitCode parametresi tasimaz"

    Assert-DoesNotThrow -ScriptBlock {
        Assert-Equal -Actual (Test-WireGuardInstallCommandSucceeded -TunnelRunning $true) -Expected $true -Message "install servis Running ise basarili sayilir"
        Assert-Equal -Actual (Test-WireGuardInstallCommandSucceeded -TunnelRunning $false) -Expected $false -Message "install servis Running degilse basarisiz sayilir"
    } -Message "install basari kontrolu Running durumuyla cagrilir" | Out-Null

    Assert-Equal -Actual ((Get-Command Test-WireGuardUninstallCommandSucceeded).Parameters.ContainsKey("ExitCode")) -Expected $false -Message "uninstall basari kontrolu kullanilmayan ExitCode parametresi tasimaz"

    Assert-DoesNotThrow -ScriptBlock {
        Assert-Equal -Actual (Test-WireGuardUninstallCommandSucceeded -TunnelInstalled $false) -Expected $true -Message "uninstall servis kaldirildiysa basarili sayilir"
        Assert-Equal -Actual (Test-WireGuardUninstallCommandSucceeded -TunnelInstalled $true) -Expected $false -Message "uninstall servis hala varsa basarisiz sayilir"
    } -Message "uninstall basari kontrolu servis durumuyla cagrilir" | Out-Null

    Assert-Equal -Actual (Resolve-MultihopIPv4Address -HostName "203.0.113.77") -Expected "203.0.113.77" -Message "cozumleme girdisi zaten IPv4 ise aynen dondurulur"

    $hadResolveDnsNameFunction = Test-Path -LiteralPath "Function:\Resolve-DnsName"
    $originalResolveDnsNameFunction = if ($hadResolveDnsNameFunction) { (Get-Item -LiteralPath "Function:\Resolve-DnsName").ScriptBlock } else { $null }
    $hadPingFunction = Test-Path -LiteralPath "Function:\ping"
    $originalPingFunction = if ($hadPingFunction) { (Get-Item -LiteralPath "Function:\ping").ScriptBlock } else { $null }

    try {
        function Resolve-DnsName { throw "forced Resolve-DnsName failure" }
        function ping { throw "ping fallback should not be used" }

        Assert-DoesNotThrow -ScriptBlock {
            Assert-Equal -Actual (Resolve-MultihopIPv4Address -HostName "localhost") -Expected "127.0.0.1" -Message ".NET DNS fallback localhost IPv4 adresini dondurur"
        } -Message "DNS fallback ping ciktisi ayrismasina bagimli degildir" | Out-Null
    }
    finally {
        if ($hadResolveDnsNameFunction) {
            Set-Item -LiteralPath "Function:\Resolve-DnsName" -Value $originalResolveDnsNameFunction
        }
        else {
            Remove-Item -LiteralPath "Function:\Resolve-DnsName" -ErrorAction SilentlyContinue
        }

        if ($hadPingFunction) {
            Set-Item -LiteralPath "Function:\ping" -Value $originalPingFunction
        }
        else {
            Remove-Item -LiteralPath "Function:\ping" -ErrorAction SilentlyContinue
        }
    }

    Assert-Equal -Actual (Get-MultihopIPv4HostRoutePrefix -IPv4Address "203.0.113.77") -Expected "203.0.113.77/32" -Message "IPv4 host route prefix /32 olarak uretilir"

    $hadGetNetRouteFunction = Test-Path -LiteralPath "Function:\Get-NetRoute"
    $originalGetNetRouteFunction = if ($hadGetNetRouteFunction) { (Get-Item -LiteralPath "Function:\Get-NetRoute").ScriptBlock } else { $null }

    try {
        function Get-NetRoute {
            param(
                [string]$AddressFamily,
                [string]$DestinationPrefix
            )

            return @(
                [pscustomobject]@{ NextHop = "10.0.0.1"; InterfaceAlias = "wg-main"; InterfaceIndex = 10; RouteMetric = 1; InterfaceMetric = 1 },
                [pscustomobject]@{ NextHop = "192.0.2.1"; InterfaceAlias = "Ethernet"; InterfaceIndex = 20; RouteMetric = 10; InterfaceMetric = 10 }
            )
        }

        $physicalRoute = Get-MultihopBestPhysicalIPv4DefaultRoute -ExcludedInterfaceAliases @("wg-main")
        Assert-Equal -Actual $physicalRoute.InterfaceAlias -Expected "Ethernet" -Message "fiziksel varsayilan rota dislanan alias parametresine gore secilir"

        $legacyNamedRoute = Get-MultihopBestPhysicalIPv4DefaultRoute
        Assert-Equal -Actual $legacyNamedRoute.InterfaceAlias -Expected "wg-main" -Message "Main ve Exit disindaki tunel adlari parametreyle dislanmadikca hardcode edilmez"
    }
    finally {
        if ($hadGetNetRouteFunction) {
            Set-Item -LiteralPath "Function:\Get-NetRoute" -Value $originalGetNetRouteFunction
        }
        else {
            Remove-Item -LiteralPath "Function:\Get-NetRoute" -ErrorAction SilentlyContinue
        }
    }

    $hadGetDnsClientServerAddressFunction = Test-Path -LiteralPath "Function:\Get-DnsClientServerAddress"
    $originalGetDnsClientServerAddressFunction = if ($hadGetDnsClientServerAddressFunction) { (Get-Item -LiteralPath "Function:\Get-DnsClientServerAddress").ScriptBlock } else { $null }
    $hadSetDnsClientServerAddressFunction = Test-Path -LiteralPath "Function:\Set-DnsClientServerAddress"
    $originalSetDnsClientServerAddressFunction = if ($hadSetDnsClientServerAddressFunction) { (Get-Item -LiteralPath "Function:\Set-DnsClientServerAddress").ScriptBlock } else { $null }

    try {
        $script:MockSetDnsAlias = $null
        $script:MockSetDnsReset = $false

        function Get-DnsClientServerAddress {
            param([string]$InterfaceAlias)
            return [pscustomobject]@{
                InterfaceAlias = $InterfaceAlias
                ServerAddresses = @("1.1.1.1", "1.0.0.1")
            }
        }

        function Set-DnsClientServerAddress {
            param(
                [string]$InterfaceAlias,
                [switch]$ResetServerAddresses
            )

            $script:MockSetDnsAlias = $InterfaceAlias
            $script:MockSetDnsReset = $ResetServerAddresses.IsPresent
        }

        $clearDnsMessage = Clear-MultihopTunnelDnsServers -InterfaceAlias "Main"
        Assert-Equal -Actual $script:MockSetDnsAlias -Expected "Main" -Message "Main DNS temizleme dogru arayuze uygulanir"
        Assert-Equal -Actual $script:MockSetDnsReset -Expected $true -Message "Main DNS temizleme ResetServerAddresses kullanir"
        Assert-Contains -Actual $clearDnsMessage -ExpectedSubstring "Main DNS sunucuları temizlendi" -Message "Main DNS temizleme log mesaji uretir"

        function Get-DnsClientServerAddress {
            param([string]$InterfaceAlias)
            return [pscustomobject]@{
                InterfaceAlias = $InterfaceAlias
                ServerAddresses = @()
            }
        }

        $script:MockSetDnsAlias = $null
        $script:MockSetDnsReset = $false
        $noDnsMessage = Clear-MultihopTunnelDnsServers -InterfaceAlias "Main"
        Assert-Equal -Actual $script:MockSetDnsAlias -Expected $null -Message "DNS sunucusu yoksa reset cagrisi yapilmaz"
        Assert-Contains -Actual $noDnsMessage -ExpectedSubstring "Main DNS sunucusu zaten yok" -Message "DNS yoksa uygun log mesaji uretir"

        function Get-DnsClientServerAddress {
            param([string]$InterfaceAlias)
            return [pscustomobject]@{
                InterfaceAlias = $InterfaceAlias
                ServerAddresses = @("1.1.1.1")
            }
        }

        function Set-DnsClientServerAddress {
            [CmdletBinding()]
            param(
                [string]$InterfaceAlias,
                [switch]$ResetServerAddresses
            )

            Write-Error "permission denied"
        }

        $previousErrorActionPreference = $ErrorActionPreference
        $ErrorActionPreference = "Continue"

        try {
            Assert-Throws `
                -ScriptBlock { Clear-MultihopTunnelDnsServers -InterfaceAlias "Main" } `
                -ExpectedSubstring "permission denied" `
                -Message "DNS temizleme hatasi basarili gibi raporlanmaz"
        }
        finally {
            $ErrorActionPreference = $previousErrorActionPreference
        }

        $dnsLeakStatePath = Join-Path $tempRoot "runtime\dns-leak-protection-state.json"
        $script:MockDnsSetCalls = @()

        function Get-DnsClientServerAddress {
            return @(
                [pscustomobject]@{
                    InterfaceAlias = "Exit"
                    InterfaceIndex = 22
                    ServerAddresses = @("1.1.1.1")
                },
                [pscustomobject]@{
                    InterfaceAlias = "Ethernet"
                    InterfaceIndex = 18
                    ServerAddresses = @("1.1.1.1", "1.0.0.1")
                },
                [pscustomobject]@{
                    InterfaceAlias = "Main"
                    InterfaceIndex = 21
                    ServerAddresses = @("8.8.8.8")
                },
                [pscustomobject]@{
                    InterfaceAlias = "NoDns"
                    InterfaceIndex = 30
                    ServerAddresses = @()
                }
            )
        }

        function Set-DnsClientServerAddress {
            param(
                [string]$InterfaceAlias,
                [string[]]$ServerAddresses,
                [switch]$ResetServerAddresses
            )

            $script:MockDnsSetCalls += [pscustomobject]@{
                InterfaceAlias = $InterfaceAlias
                ServerAddresses = @($ServerAddresses)
                Reset = $ResetServerAddresses.IsPresent
            }
        }

        $dnsLeakEnableMessage = Enable-MultihopDnsLeakProtection `
            -StatePath $dnsLeakStatePath `
            -ExitInterfaceAlias "Exit" `
            -DnsServers @("1.1.1.1") `
            -ExcludedInterfaceAliases @("Main")

        Assert-Contains -Actual $dnsLeakEnableMessage -ExpectedSubstring "DNS sızıntı engeli aktif edildi" -Message "DNS leak korumasi etkinlestirme log mesaji uretir"
        Assert-Equal -Actual $script:MockDnsSetCalls.Count -Expected 1 -Message "DNS leak korumasi sadece kalici DNS tasiyan arayuzleri degistirir"
        Assert-Equal -Actual (($script:MockDnsSetCalls | Where-Object { $_.InterfaceAlias -eq "Exit" }).Count) -Expected 0 -Message "DNS leak korumasi Exit DNS arayuzunu degistirmez"
        Assert-Equal -Actual (($script:MockDnsSetCalls | Where-Object { $_.InterfaceAlias -eq "Main" }).Count) -Expected 0 -Message "DNS leak korumasi dislanan Main tunel arayuzunu degistirmez"
        Assert-Equal -Actual (($script:MockDnsSetCalls | Where-Object { $_.InterfaceAlias -eq "Ethernet" }).ServerAddresses -join ",") -Expected "1.1.1.1" -Message "DNS leak korumasi fiziksel arayuzu Exit DNS'e sabitler"
        Assert-Equal -Actual (Test-Path -LiteralPath $dnsLeakStatePath -PathType Leaf) -Expected $true -Message "DNS leak korumasi geri yukleme state dosyasi olusturur"

        $dnsLeakState = Get-Content -LiteralPath $dnsLeakStatePath -Raw | ConvertFrom-Json
        Assert-Equal -Actual (($dnsLeakState.Entries | Where-Object { $_.InterfaceAlias -eq "Ethernet" }).ServerAddresses -join ",") -Expected "1.1.1.1,1.0.0.1" -Message "DNS leak korumasi Ethernet DNS adreslerini yedekler"
        Assert-Equal -Actual (($dnsLeakState.Entries | Where-Object { $_.InterfaceAlias -eq "Main" }).Count) -Expected 0 -Message "DNS leak korumasi dislanan Main DNS adreslerini yedeklemez"

        $script:MockDnsSetCalls = @()
        $dnsLeakDisableMessage = Disable-MultihopDnsLeakProtection -StatePath $dnsLeakStatePath

        Assert-Contains -Actual $dnsLeakDisableMessage -ExpectedSubstring "DNS sızıntı engeli kaldırıldı" -Message "DNS leak korumasi kaldirma log mesaji uretir"
        Assert-Equal -Actual (($script:MockDnsSetCalls | Where-Object { $_.InterfaceAlias -eq "Ethernet" }).ServerAddresses -join ",") -Expected "1.1.1.1,1.0.0.1" -Message "DNS leak korumasi Ethernet DNS adreslerini geri yukler"
        Assert-Equal -Actual (($script:MockDnsSetCalls | Where-Object { $_.InterfaceAlias -eq "Main" }).Count) -Expected 0 -Message "DNS leak korumasi dislanan Main DNS adreslerini geri yuklemeye calismaz"
        Assert-Equal -Actual (Test-Path -LiteralPath $dnsLeakStatePath -PathType Leaf) -Expected $false -Message "DNS leak korumasi kaldirilinca state dosyasi silinir"
    }
    finally {
        if ($hadGetDnsClientServerAddressFunction) {
            Set-Item -LiteralPath "Function:\Get-DnsClientServerAddress" -Value $originalGetDnsClientServerAddressFunction
        }
        else {
            Remove-Item -LiteralPath "Function:\Get-DnsClientServerAddress" -ErrorAction SilentlyContinue
        }

        if ($hadSetDnsClientServerAddressFunction) {
            Set-Item -LiteralPath "Function:\Set-DnsClientServerAddress" -Value $originalSetDnsClientServerAddressFunction
        }
        else {
            Remove-Item -LiteralPath "Function:\Set-DnsClientServerAddress" -ErrorAction SilentlyContinue
        }

        Remove-Variable -Name MockSetDnsAlias -Scope Script -ErrorAction SilentlyContinue
        Remove-Variable -Name MockSetDnsReset -Scope Script -ErrorAction SilentlyContinue
        Remove-Variable -Name MockDnsSetCalls -Scope Script -ErrorAction SilentlyContinue
    }

    $hadFindNetRouteFunction = Test-Path -LiteralPath "Function:\Find-NetRoute"
    $originalFindNetRouteFunction = if ($hadFindNetRouteFunction) { (Get-Item -LiteralPath "Function:\Find-NetRoute").ScriptBlock } else { $null }

    try {
        function Find-NetRoute {
            param([string]$RemoteIPAddress)
            return [pscustomobject]@{
                InterfaceAlias = "Main"
                DestinationPrefix = "$RemoteIPAddress/32"
            }
        }

        Assert-DoesNotThrow -ScriptBlock {
            Assert-MultihopExitEndpointRoutesThroughMain -ExitIPv4Address "198.51.100.25" -MainConfigPath "C:\Vpn\Main.conf"
        } -Message "Exit endpoint rotasi Main tuneli uzerinden geciyorsa ikinci tunel baslatilabilir" | Out-Null

        function Find-NetRoute {
            param([string]$RemoteIPAddress)
            return [pscustomobject]@{
                InterfaceAlias = "Ethernet"
                DestinationPrefix = "$RemoteIPAddress/32"
            }
        }

        Assert-Throws `
            -ScriptBlock { Assert-MultihopExitEndpointRoutesThroughMain -ExitIPv4Address "198.51.100.25" -MainConfigPath "C:\Vpn\Main.conf" } `
            -ExpectedSubstring "Main tüneli üzerinden gitmiyor" `
            -Message "Exit endpoint rotasi fiziksel hatta giderse ikinci tunel baslatilmaz"

        $dnsRouteConfig = Join-Path $tempRoot "Exit.conf"
        Set-Content -LiteralPath $dnsRouteConfig -Value "[Interface]`r`nDNS = 1.1.1.1,8.8.8.8`r`n`r`n[Peer]`r`nEndpoint = 198.51.100.25:1024" -Encoding ASCII -NoNewline

        function Find-NetRoute {
            param([string]$RemoteIPAddress)
            return [pscustomobject]@{
                InterfaceAlias = "Exit"
                DestinationPrefix = "$RemoteIPAddress/32"
            }
        }

        Assert-DoesNotThrow -ScriptBlock {
            Assert-MultihopDnsServersRouteThroughTunnel -ConfigPath $dnsRouteConfig
        } -Message "DNS sunucularinin rotasi Exit tuneli uzerinden geciyorsa kabul edilir" | Out-Null

        function Find-NetRoute {
            param([string]$RemoteIPAddress)
            $alias = if ($RemoteIPAddress -eq "8.8.8.8") { "Ethernet" } else { "Exit" }
            return [pscustomobject]@{
                InterfaceAlias = $alias
                DestinationPrefix = "$RemoteIPAddress/32"
            }
        }

        Assert-Throws `
            -ScriptBlock { Assert-MultihopDnsServersRouteThroughTunnel -ConfigPath $dnsRouteConfig } `
            -ExpectedSubstring "DNS sunucusu Exit tüneli üzerinden gitmiyor" `
            -Message "DNS sunucusu fiziksel hatta giderse baglanti tamamlanmis sayilmaz"

        function Find-NetRoute {
            param([string]$RemoteIPAddress)
            return [pscustomobject]@{
                DestinationPrefix = "$RemoteIPAddress/32"
            }
        }

        Assert-Throws `
            -ScriptBlock { Assert-MultihopExitEndpointRoutesThroughMain -ExitIPv4Address "198.51.100.25" -MainConfigPath "C:\Vpn\Main.conf" } `
            -ExpectedSubstring "Route lookup gecersiz sonuc dondurdu: 198.51.100.25 icin InterfaceAlias bos." `
            -Message "Find-NetRoute InterfaceAlias dondurmezse acik hata verilir"

        function Find-NetRoute {
            param([string]$RemoteIPAddress)
            throw "forced route lookup failure"
        }

        Assert-Throws `
            -ScriptBlock { Assert-MultihopDnsServersRouteThroughTunnel -ConfigPath $dnsRouteConfig } `
            -ExpectedSubstring "Route lookup basarisiz oldu: 1.1.1.1" `
            -Message "Find-NetRoute hatasi route dogrulamada fallback mesajiyla raporlanir"
    }
    finally {
        if ($hadFindNetRouteFunction) {
            Set-Item -LiteralPath "Function:\Find-NetRoute" -Value $originalFindNetRouteFunction
        }
        else {
            Remove-Item -LiteralPath "Function:\Find-NetRoute" -ErrorAction SilentlyContinue
        }
    }

    $originalRunningCheck = (Get-Item -LiteralPath "Function:\Test-WireGuardTunnelRunning").ScriptBlock
    $originalInstalledCheck = (Get-Item -LiteralPath "Function:\Test-WireGuardTunnelInstalled").ScriptBlock

    try {
        function Test-WireGuardTunnelRunning { param([string]$ConfigPath) return $false }
        $timedOutRunning = Wait-WireGuardTunnelRunningState -ConfigPath "C:\Vpn\Main.conf" -ExpectedRunning $true -TimeoutSeconds 0
        Assert-Equal -Actual $timedOutRunning.State -Expected $false -Message "running bekleme sonucu son durumu tasir"
        Assert-Equal -Actual $timedOutRunning.TimedOut -Expected $true -Message "running bekleme sonucu zaman asimini tasir"

        function Test-WireGuardTunnelInstalled { param([string]$ConfigPath) return $false }
        $notTimedOutInstalled = Wait-WireGuardTunnelInstalledState -ConfigPath "C:\Vpn\Main.conf" -ExpectedInstalled $false -TimeoutSeconds 0
        Assert-Equal -Actual $notTimedOutInstalled.State -Expected $false -Message "installed bekleme sonucu son durumu tasir"
        Assert-Equal -Actual $notTimedOutInstalled.TimedOut -Expected $false -Message "installed bekleme beklenen durumdaysa timeout sayilmaz"
    }
    finally {
        Set-Item -LiteralPath "Function:\Test-WireGuardTunnelRunning" -Value $originalRunningCheck
        Set-Item -LiteralPath "Function:\Test-WireGuardTunnelInstalled" -Value $originalInstalledCheck
    }

    $importedMain = Join-Path $tempRoot "imported\Main.conf"
    $importedExit = Join-Path $tempRoot "imported\Exit.conf"
    $dnsRuntimeMain = Join-Path $tempRoot "runtime-dns\Main.conf"
    $runtimeMain = Join-Path $tempRoot "runtime\Main.conf"
    $runtimeExit = Join-Path $tempRoot "runtime\Exit.conf"

    Import-MultihopConfig -SourcePath $mainConfig -DestinationPath $importedMain
    Set-Content -LiteralPath $importedExit -Value "[Interface]`r`nPrivateKey = exit`r`nDNS = 1.1.1.1,8.8.8.8`r`n`r`n[Peer]`r`nEndpoint = tr6.vpnjantit.com:1024" -Encoding ASCII -NoNewline
    $importedMainBeforeRuntimeBuild = Get-Content -LiteralPath $importedMain -Raw
    $exitEndpoint = Get-MultihopWireGuardEndpoint -ConfigPath $importedExit

    Assert-Equal -Actual $exitEndpoint.Host -Expected "tr6.vpnjantit.com" -Message "Exit endpoint host Exit.conf icinden okunur"
    Assert-Equal -Actual $exitEndpoint.Port -Expected "1024" -Message "Exit endpoint port Exit.conf icinden okunur"

    $dnsRuntimePath = New-MultihopDnsRuntimeMainConfig `
        -ImportedMainConfigPath $importedMain `
        -RuntimeMainConfigPath $dnsRuntimeMain `
        -MainEndpointIPv4Address "203.0.113.44"

    Assert-Equal -Actual ($null -eq $dnsRuntimePath) -Expected $true -Message "DNS cozumleme runtime Main.conf yolu geri dondurulmez"
    Assert-Equal -Actual (Get-Content -LiteralPath $importedMain -Raw) -Expected $importedMainBeforeRuntimeBuild -Message "DNS runtime uretilirken import edilen Main.conf degismez"
    Assert-Contains -Actual (Get-Content -LiteralPath $dnsRuntimeMain -Raw) -ExpectedSubstring "DNS = 1.1.1.1, 1.0.0.1" -Message "DNS cozumleme runtime Main.conf Main DNS satirini korur"
    Assert-Contains -Actual (Get-Content -LiteralPath $dnsRuntimeMain -Raw) -ExpectedSubstring "AllowedIPs = 0.0.0.0/0" -Message "DNS cozumleme runtime Main.conf IPv4 full tunnel olur"
    Assert-Contains -Actual (Get-Content -LiteralPath $dnsRuntimeMain -Raw) -ExpectedSubstring "Endpoint = 203.0.113.44:51820" -Message "DNS runtime Main.conf endpoint host yerine cozulmus IP kullanir"
    Assert-Equal -Actual ((Get-Content -LiteralPath $dnsRuntimeMain -Raw) -like "*::/0*") -Expected $false -Message "DNS cozumleme runtime Main.conf IPv6 full tunnel icermez"

    $runtimeConfigs = New-MultihopRuntimeConfigs `
        -ImportedMainConfigPath $importedMain `
        -ImportedExitConfigPath $importedExit `
        -RuntimeMainConfigPath $runtimeMain `
        -RuntimeExitConfigPath $runtimeExit `
        -ExitIPv4Address "198.51.100.25" `
        -MainEndpointIPv4Address "203.0.113.44"

    Assert-Equal -Actual $runtimeConfigs.MainConfigPath -Expected $runtimeMain -Message "runtime main config yolu dondurulur"
    Assert-Equal -Actual $runtimeConfigs.ExitConfigPath -Expected $runtimeExit -Message "runtime exit config yolu dondurulur"
    Assert-Equal -Actual (Get-Content -LiteralPath $importedMain -Raw) -Expected $importedMainBeforeRuntimeBuild -Message "runtime uretilirken import edilen Main.conf degismez"
    Assert-Contains -Actual (Get-Content -LiteralPath $runtimeMain -Raw) -ExpectedSubstring "AllowedIPs = 198.51.100.25/32" -Message "sadece runtime Main.conf AllowedIPs guncellenir"
    Assert-Contains -Actual (Get-Content -LiteralPath $runtimeMain -Raw) -ExpectedSubstring "Endpoint = 203.0.113.44:51820" -Message "runtime Main.conf endpoint host yerine cozulmus IP kullanir"
    Assert-NotContains -Actual (Get-Content -LiteralPath $runtimeMain -Raw) -UnexpectedSubstring "DNS =" -Message "final runtime Main.conf DNS sunucusu tasimaz"
    Assert-Contains -Actual (Get-Content -LiteralPath $runtimeExit -Raw) -ExpectedSubstring "Endpoint = 198.51.100.25:1024" -Message "runtime Exit.conf endpoint host yerine cozulmus IP kullanir"
    Assert-Contains -Actual (Get-Content -LiteralPath $runtimeExit -Raw) -ExpectedSubstring "PrivateKey = exit" -Message "runtime Exit.conf diger ayarlari korur"
    Assert-Contains -Actual (Get-Content -LiteralPath $runtimeExit -Raw) -ExpectedSubstring "DNS = 1.1.1.1" -Message "runtime Exit.conf tek DNS resolver kullanir"
    Assert-NotContains -Actual (Get-Content -LiteralPath $runtimeExit -Raw) -UnexpectedSubstring "8.8.8.8" -Message "runtime Exit.conf ikinci public DNS resolver'i tasimaz"
    Assert-Contains -Actual (Get-Content -LiteralPath $runtimeExit -Raw) -ExpectedSubstring "MTU = 1280" -Message "runtime Exit.conf cift WireGuard icin guvenli MTU ekler"
    Assert-Equal -Actual (Get-MultihopIPv6FirewallRuleName) -Expected "WireGuard Multihop - Block IPv6 Leak" -Message "IPv6 sizinti engelleme firewall kural adi sabittir"
    Assert-Equal -Actual (Get-MultihopIPv6FirewallRemoteAddress) -Expected "0000:0000:0000:0000:0000:0000:0000:0000-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff" -Message "IPv6 firewall adres araligi Windows Firewall uyumlu formattadir"

    $hadGetNetFirewallRuleFunction = Test-Path -LiteralPath "Function:\Get-NetFirewallRule"
    $originalGetNetFirewallRuleFunction = if ($hadGetNetFirewallRuleFunction) { (Get-Item -LiteralPath "Function:\Get-NetFirewallRule").ScriptBlock } else { $null }
    $hadGetNetFirewallProfileFunction = Test-Path -LiteralPath "Function:\Get-NetFirewallProfile"
    $originalGetNetFirewallProfileFunction = if ($hadGetNetFirewallProfileFunction) { (Get-Item -LiteralPath "Function:\Get-NetFirewallProfile").ScriptBlock } else { $null }
    $hadNewNetFirewallRuleFunction = Test-Path -LiteralPath "Function:\New-NetFirewallRule"
    $originalNewNetFirewallRuleFunction = if ($hadNewNetFirewallRuleFunction) { (Get-Item -LiteralPath "Function:\New-NetFirewallRule").ScriptBlock } else { $null }
    $hadSetNetFirewallProfileFunction = Test-Path -LiteralPath "Function:\Set-NetFirewallProfile"
    $originalSetNetFirewallProfileFunction = if ($hadSetNetFirewallProfileFunction) { (Get-Item -LiteralPath "Function:\Set-NetFirewallProfile").ScriptBlock } else { $null }
    $hadRemoveNetFirewallRuleFunction = Test-Path -LiteralPath "Function:\Remove-NetFirewallRule"
    $originalRemoveNetFirewallRuleFunction = if ($hadRemoveNetFirewallRuleFunction) { (Get-Item -LiteralPath "Function:\Remove-NetFirewallRule").ScriptBlock } else { $null }

    try {
        $script:MockFirewallRules = @()
        $script:MockProfileSetCalls = @()
        $script:MockSetFirewallProfileUsedAll = $false

        function Get-NetFirewallRule {
            param(
                [string]$DisplayName,
                [string]$ErrorAction
            )

            if ([string]::IsNullOrWhiteSpace($DisplayName)) {
                return $script:MockFirewallRules
            }

            return @($script:MockFirewallRules | Where-Object { $_.DisplayName -eq $DisplayName })
        }

        function Get-NetFirewallProfile {
            param(
                [string]$Name,
                [string]$ErrorAction
            )

            return [pscustomobject]@{
                Name = $Name
                DefaultOutboundAction = "Allow"
            }
        }

        function New-NetFirewallRule {
            param(
                [string]$DisplayName,
                [string]$Direction,
                [string]$Action,
                [string]$RemoteAddress,
                [string]$Protocol,
                [string[]]$Profile,
                [string]$RemotePort,
                [string]$Enabled,
                [string]$ErrorAction
            )

            $script:MockFirewallRules += [pscustomobject]@{
                DisplayName = $DisplayName
                Profile = @($Profile)
            }
        }

        function Set-NetFirewallProfile {
            param(
                [string[]]$Name,
                [switch]$All,
                [string]$DefaultOutboundAction,
                [string]$ErrorAction
            )

            if ($All.IsPresent) {
                $script:MockSetFirewallProfileUsedAll = $true
            }

            foreach ($profileName in @($Name)) {
                $script:MockProfileSetCalls += "$profileName=$DefaultOutboundAction"
            }
        }

        function Remove-NetFirewallRule {
            param(
                [Parameter(ValueFromPipeline = $true)]
                $Rule,

                [string]$DisplayName
            )

            process {
                $nameToRemove = if ($Rule -and $Rule.PSObject.Properties.Name -contains "DisplayName") { $Rule.DisplayName } else { $DisplayName }
                $script:MockFirewallRules = @($script:MockFirewallRules | Where-Object { $_.DisplayName -ne $nameToRemove })
            }
        }

        $killSwitchState = Join-Path $tempRoot "kill-switch-state.json"
        $killSwitchMessage = Enable-MultihopKillSwitch `
            -MainEndpointIPv4Address "203.0.113.44" `
            -StatePath $killSwitchState `
            -ProfileNames @("Private")

        Assert-Contains -Actual $killSwitchMessage -ExpectedSubstring "Kill switch aktif edildi" -Message "kill switch etkinlestirme status mesaji dondurur"
        Assert-Equal -Actual $script:MockSetFirewallProfileUsedAll -Expected $false -Message "kill switch Set-NetFirewallProfile -All kullanmaz"
        Assert-Contains -Actual ($script:MockProfileSetCalls -join "|") -ExpectedSubstring "Private=Block" -Message "kill switch sadece secilen firewall profilini bloklar"
        Assert-NotContains -Actual ($script:MockProfileSetCalls -join "|") -UnexpectedSubstring "Domain=Block" -Message "kill switch secilmeyen profili bloklamaz"
        Assert-Equal -Actual (($script:MockFirewallRules | Select-Object -First 1).Profile -join ",") -Expected "Private" -Message "kill switch allow kurallarini secilen profile scope eder"
        Assert-Contains -Actual (Get-Content -LiteralPath $killSwitchState -Raw) -ExpectedSubstring '"ProfileNames"' -Message "kill switch state secilen profilleri kaydeder"

        $null = Disable-MultihopKillSwitch -StatePath $killSwitchState
        Assert-Equal -Actual (Test-Path -LiteralPath $killSwitchState -PathType Leaf) -Expected $false -Message "kill switch disable state dosyasini temizler"
        Assert-Equal -Actual $script:MockFirewallRules.Count -Expected 0 -Message "kill switch disable allow kurallarini temizler"

        $script:MockFirewallRules = @()
        $script:MockProfileSetCalls = @()
        $missingState = Join-Path $tempRoot "kill-switch-missing-state.json"
        $null = Disable-MultihopKillSwitch -StatePath $missingState -ProfileNames @("Private")
        Assert-Equal -Actual ($script:MockProfileSetCalls -join "|") -Expected "" -Message "kill switch state yoksa firewall profil politikasi Allow'a cekilmez"

        $script:MockFirewallRules = @(
            [pscustomobject]@{
                DisplayName = "WireGuard Multihop - KillSwitch - stale allow rule"
                Profile = @("Private")
            }
        )
        $script:MockProfileSetCalls = @()
        $staleRuleState = Join-Path $tempRoot "kill-switch-stale-rule-state.json"
        $staleRuleMessage = Enable-MultihopKillSwitch `
            -MainEndpointIPv4Address "203.0.113.44" `
            -StatePath $staleRuleState `
            -ProfileNames @("Private")

        Assert-Contains -Actual $staleRuleMessage -ExpectedSubstring "Kill switch aktif edildi" -Message "stale kill switch kurali varsa yeniden etkinlestirme yapilir"
        Assert-Equal -Actual (Test-Path -LiteralPath $staleRuleState -PathType Leaf) -Expected $true -Message "stale kill switch kurali sonrasi state dosyasi yazilir"
        Assert-GreaterThan -Actual @($script:MockProfileSetCalls | Where-Object { $_ -eq "Private=Block" }).Count -Threshold 0 -Message "stale kill switch kurali sonrasi profil bloklanir"
        Assert-Equal -Actual (($script:MockFirewallRules | Where-Object { $_.DisplayName -eq "WireGuard Multihop - KillSwitch - stale allow rule" }).Count) -Expected 0 -Message "stale kill switch kurali temizlenir"

        $script:MockFirewallRules = @()
        $script:MockProfileSetCalls = @()
        $script:MockSetFirewallProfileUsedAll = $false

        function Set-NetFirewallProfile {
            param(
                [string[]]$Name,
                [switch]$All,
                [string]$DefaultOutboundAction,
                [string]$ErrorAction
            )

            if ($All.IsPresent) {
                $script:MockSetFirewallProfileUsedAll = $true
            }

            foreach ($profileName in @($Name)) {
                $script:MockProfileSetCalls += "$profileName=$DefaultOutboundAction"
            }

            if ($DefaultOutboundAction -eq "Block") {
                throw "forced firewall profile failure"
            }
        }

        $rollbackState = Join-Path $tempRoot "kill-switch-rollback-state.json"
        Assert-Throws `
            -ScriptBlock { Enable-MultihopKillSwitch -MainEndpointIPv4Address "203.0.113.44" -StatePath $rollbackState -ProfileNames @("Private") } `
            -ExpectedSubstring "Kill switch etkinlestirilemedi" `
            -Message "kill switch profile bloklama basarisiz olursa hata firlatir"
        Assert-Equal -Actual (Test-Path -LiteralPath $rollbackState -PathType Leaf) -Expected $false -Message "kill switch basarisiz etkinlestirmede state dosyasini temizler"
        Assert-Equal -Actual $script:MockFirewallRules.Count -Expected 0 -Message "kill switch basarisiz etkinlestirmede firewall kurallarini geri alir"
        Assert-Contains -Actual ($script:MockProfileSetCalls -join "|") -ExpectedSubstring "Private=Allow" -Message "kill switch basarisiz etkinlestirmede profil durumunu geri yukler"
    }
    finally {
        if ($hadGetNetFirewallRuleFunction) {
            Set-Item -LiteralPath "Function:\Get-NetFirewallRule" -Value $originalGetNetFirewallRuleFunction
        }
        else {
            Remove-Item -LiteralPath "Function:\Get-NetFirewallRule" -ErrorAction SilentlyContinue
        }

        if ($hadGetNetFirewallProfileFunction) {
            Set-Item -LiteralPath "Function:\Get-NetFirewallProfile" -Value $originalGetNetFirewallProfileFunction
        }
        else {
            Remove-Item -LiteralPath "Function:\Get-NetFirewallProfile" -ErrorAction SilentlyContinue
        }

        if ($hadNewNetFirewallRuleFunction) {
            Set-Item -LiteralPath "Function:\New-NetFirewallRule" -Value $originalNewNetFirewallRuleFunction
        }
        else {
            Remove-Item -LiteralPath "Function:\New-NetFirewallRule" -ErrorAction SilentlyContinue
        }

        if ($hadSetNetFirewallProfileFunction) {
            Set-Item -LiteralPath "Function:\Set-NetFirewallProfile" -Value $originalSetNetFirewallProfileFunction
        }
        else {
            Remove-Item -LiteralPath "Function:\Set-NetFirewallProfile" -ErrorAction SilentlyContinue
        }

        if ($hadRemoveNetFirewallRuleFunction) {
            Set-Item -LiteralPath "Function:\Remove-NetFirewallRule" -Value $originalRemoveNetFirewallRuleFunction
        }
        else {
            Remove-Item -LiteralPath "Function:\Remove-NetFirewallRule" -ErrorAction SilentlyContinue
        }

        Remove-Variable -Name MockFirewallRules -Scope Script -ErrorAction SilentlyContinue
        Remove-Variable -Name MockProfileSetCalls -Scope Script -ErrorAction SilentlyContinue
        Remove-Variable -Name MockSetFirewallProfileUsedAll -Scope Script -ErrorAction SilentlyContinue
    }

    $cmdLauncherSource = Get-Content -LiteralPath (Join-Path $repoRoot "Multihop-UI.cmd") -Raw
    $vbsLauncherPath = Join-Path $repoRoot "Multihop-UI.vbs"
    $vbsLauncherExists = Test-Path -LiteralPath $vbsLauncherPath -PathType Leaf
    $vbsLauncherSource = if ($vbsLauncherExists) { Get-Content -LiteralPath $vbsLauncherPath -Raw } else { "__missing_vbs_launcher__" }

    Assert-Equal -Actual $vbsLauncherExists -Expected $true -Message "VBS baslatici siyah cmd penceresi olmadan UI baslatmak icin bulunur"
    Assert-Contains -Actual $cmdLauncherSource -ExpectedSubstring "wscript.exe" -Message "cmd uyumluluk baslaticisi VBS baslaticiya devreder"
    Assert-Contains -Actual $cmdLauncherSource -ExpectedSubstring "Multihop-UI.vbs" -Message "cmd uyumluluk baslaticisi Multihop-UI.vbs dosyasini acar"
    Assert-Contains -Actual $vbsLauncherSource -ExpectedSubstring "-WindowStyle Hidden" -Message "VBS baslatici PowerShell konsol penceresini gizler"
    Assert-Contains -Actual $vbsLauncherSource -ExpectedSubstring "-STA" -Message "VBS baslatici Windows Forms icin STA modunu kullanir"
    Assert-Contains -Actual $vbsLauncherSource -ExpectedSubstring "Start-Multihop-UI.ps1" -Message "VBS baslatici mevcut UI scriptini calistirir"
    Assert-Contains -Actual $vbsLauncherSource -ExpectedSubstring '"runas"' -Message "VBS baslatici UI scriptini administrator olarak calistirir"

    $uiSource = Get-Content -LiteralPath (Join-Path $repoRoot "Start-Multihop-UI.ps1") -Raw
    $killSwitchEnableIndex = $uiSource.IndexOf("Enable-MultihopKillSwitch -MainEndpointIPv4Address")
    $finalMainInstallIndex = $uiSource.IndexOf('-ConfigPath $runtimeConfigs.MainConfigPath')
    $mainDnsClearIndex = $uiSource.IndexOf("Clear-MultihopTunnelDnsServers")
    $exitRouteAssertIndex = $uiSource.IndexOf("Assert-MultihopExitEndpointRoutesThroughMain")
    $finalExitInstallIndex = $uiSource.IndexOf('-ConfigPath $runtimeConfigs.ExitConfigPath')
    $dnsRouteAssertIndex = $uiSource.IndexOf("Assert-MultihopDnsServersRouteThroughTunnel")
    $dnsLeakStateIndex = $uiSource.IndexOf('$dnsLeakProtectionStatePath')
    $dnsLeakEnableIndex = $uiSource.IndexOf("Enable-MultihopDnsLeakProtection")
    $dnsLeakDisableIndex = $uiSource.IndexOf("Disable-MultihopDnsLeakProtection")
    Assert-GreaterThan -Actual $killSwitchEnableIndex -Threshold -1 -Message "UI kill switch etkinlestirme cagrisi bulunur"
    Assert-GreaterThan -Actual $finalMainInstallIndex -Threshold -1 -Message "UI final Main tuneli baslatma cagrisi bulunur"
    Assert-GreaterThan -Actual $mainDnsClearIndex -Threshold $finalMainInstallIndex -Message "UI final Main tuneli basladiktan sonra Main DNS sunucularini temizler"
    Assert-GreaterThan -Actual $exitRouteAssertIndex -Threshold $finalMainInstallIndex -Message "UI Exit endpoint rotasini final Main tuneli calistiktan sonra dogrular"
    Assert-GreaterThan -Actual $finalExitInstallIndex -Threshold -1 -Message "UI final Exit tuneli baslatma cagrisi bulunur"
    Assert-GreaterThan -Actual $finalExitInstallIndex -Threshold $exitRouteAssertIndex -Message "UI final Exit tunelini rota dogrulamasindan sonra baslatir"
    Assert-GreaterThan -Actual $dnsRouteAssertIndex -Threshold $finalExitInstallIndex -Message "UI final Exit tuneli basladiktan sonra DNS route dogrulaması yapar"
    Assert-GreaterThan -Actual $dnsLeakStateIndex -Threshold -1 -Message "UI DNS leak korumasi state dosyasi yolu tasir"
    Assert-GreaterThan -Actual $dnsLeakEnableIndex -Threshold $dnsRouteAssertIndex -Message "UI DNS leak korumasini final Exit DNS route dogrulamasindan sonra etkinlestirir"
    Assert-Contains -Actual $uiSource -ExpectedSubstring "-ExcludedInterfaceAliases" -Message "UI DNS leak korumasinda Main tunel arayuzunu dislar"
    Assert-GreaterThan -Actual $killSwitchEnableIndex -Threshold $dnsLeakEnableIndex -Message "UI kill switch oncesinde DNS leak korumasi etkinlestirir"
    Assert-GreaterThan -Actual $dnsLeakDisableIndex -Threshold -1 -Message "UI DNS leak korumasini durdurma/rollback akışında geri yukler"
    Assert-GreaterThan -Actual $killSwitchEnableIndex -Threshold $finalExitInstallIndex -Message "kill switch final Exit tuneli calistiktan sonra etkinlestirilir"
    Assert-Contains -Actual $uiSource -ExpectedSubstring "New-Object System.Windows.Forms.NotifyIcon" -Message "UI Windows gizli simgeler alani icin NotifyIcon olusturur"
    Assert-Contains -Actual $uiSource -ExpectedSubstring '$form.Add_FormClosing' -Message "UI X ile kapatma olayini yakalar"
    Assert-Contains -Actual $uiSource -ExpectedSubstring '$eventArgs.Cancel = $true' -Message "UI X ile kapatmada form kapanisini iptal eder"
    Assert-Contains -Actual $uiSource -ExpectedSubstring '$form.Hide()' -Message "UI X ile kapatmada pencereyi gizler"
    Assert-Contains -Actual $uiSource -ExpectedSubstring 'Stop-MultihopFromUi -RequireConfirmation:$false' -Message "tepsi Kapat eylemi tunelleri onaysiz durdurur"

    $consoleSource = Get-Content -LiteralPath (Join-Path $repoRoot "Start-Multihop.ps1") -Raw
    Assert-Contains -Actual $consoleSource -ExpectedSubstring "Wait-WireGuardTunnelRunningState" -Message "konsol scripti WireGuard servisinin Running durumunu bekler"
}
finally {
    Remove-Item -LiteralPath $tempRoot -Recurse -Force
}

if ($script:Failures -gt 0) {
    exit 1
}

Write-Host "All Multihop.Core tests passed." -ForegroundColor Green
