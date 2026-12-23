#requires -Version 5.1

function Test-MultihopAdministrator {
    # Mevcut PowerShell oturumunun Administrator yetkisiyle calisip calismadigini kontrol eder.
    $currentIdentity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [Security.Principal.WindowsPrincipal]::new($currentIdentity)

    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Test-MultihopIPv4Address {
    param(
        [Parameter(Mandatory = $true)]
        [string]$IPAddress
    )

    $parsedAddress = $null

    if (-not [System.Net.IPAddress]::TryParse($IPAddress, [ref]$parsedAddress)) {
        return $false
    }

    return $parsedAddress.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork
}

function Get-MultihopIPv4HostRoutePrefix {
    param(
        [Parameter(Mandatory = $true)]
        [string]$IPv4Address
    )

    if (-not (Test-MultihopIPv4Address -IPAddress $IPv4Address)) {
        throw "Gecersiz IPv4 adresi: $IPv4Address"
    }

    return "$IPv4Address/32"
}

function Get-MultihopBestPhysicalIPv4DefaultRoute {
    param(
        [string[]]$ExcludedInterfaceAliases = @("Main", "Middle", "Exit", "Main.dns", "TorTun")
    )

    $excludedAliases = @($ExcludedInterfaceAliases |
        Where-Object { -not [string]::IsNullOrWhiteSpace($_) } |
        ForEach-Object { $_.Trim() })

    $defaultRoute = Get-NetRoute -AddressFamily IPv4 -DestinationPrefix "0.0.0.0/0" -ErrorAction Stop |
        Where-Object {
            $interfaceAlias = [string]$_.InterfaceAlias
            $_.NextHop -and
            $_.NextHop -ne "0.0.0.0" -and
            ($excludedAliases.Count -eq 0 -or $interfaceAlias -notin $excludedAliases)
        } |
        Sort-Object RouteMetric, InterfaceMetric |
        Select-Object -First 1

    if (-not $defaultRoute) {
        throw "Fiziksel IPv4 varsayilan rota bulunamadi."
    }

    return $defaultRoute
}

function Get-MultihopRouteForRemoteIPv4 {
    param(
        [Parameter(Mandatory = $true)]
        [string]$RemoteIPv4Address,
        [int]$InterfaceIndex = 0
    )

    if (-not (Test-MultihopIPv4Address -IPAddress $RemoteIPv4Address)) {
        throw "Gecersiz route lookup IPv4 adresi: $RemoteIPv4Address"
    }

    try {
        $parameters = @{ RemoteIPAddress = $RemoteIPv4Address; ErrorAction = 'Stop' }
        if ($InterfaceIndex -gt 0) { $parameters.InterfaceIndex = $InterfaceIndex }
        $routes = @(Find-NetRoute @parameters)
    }
    catch {
        throw "Route lookup basarisiz oldu: $RemoteIPv4Address. Hata: $($_.Exception.Message)"
    }

    $route = @($routes | Where-Object { $null -ne $_ } | Select-Object -First 1)

    if ($route.Count -eq 0) {
        throw "Route lookup sonuc dondurmedi: $RemoteIPv4Address"
    }

    $selectedRoute = $route[0]
    $routeInterfaceAlias = [string]$selectedRoute.InterfaceAlias

    if ([string]::IsNullOrWhiteSpace($routeInterfaceAlias)) {
        throw "Route lookup gecersiz sonuc dondurdu: $RemoteIPv4Address icin InterfaceAlias bos."
    }

    return $selectedRoute
}

function Assert-MultihopExitEndpointRoutesThroughMain {
    param(
        [Parameter(Mandatory = $true)]
        [string]$ExitIPv4Address,

        [Parameter(Mandatory = $true)]
        [string]$MainConfigPath,
        [switch]$BoundTransport
    )

    if (-not (Test-MultihopIPv4Address -IPAddress $ExitIPv4Address)) {
        throw "Geçersiz Exit endpoint IPv4 adresi: $ExitIPv4Address"
    }

    $mainTunnelName = Get-WireGuardTunnelName -ConfigPath $MainConfigPath
    if ($BoundTransport) {
        $address = Get-NetIPAddress -InterfaceAlias $mainTunnelName -AddressFamily IPv4 -ErrorAction Stop |
            Where-Object { $_.AddressState -eq 'Preferred' -and -not $_.SkipAsSource } | Select-Object -First 1
        if (-not $address) { throw 'Main arayüzünde kullanılabilir IPv4 adresi yok.' }
        $route = Get-MultihopRouteForRemoteIPv4 -RemoteIPv4Address $ExitIPv4Address -InterfaceIndex $address.InterfaceIndex
    }
    else { $route = Get-MultihopRouteForRemoteIPv4 -RemoteIPv4Address $ExitIPv4Address }

    $routeInterfaceAlias = [string]$route.InterfaceAlias

    if ($routeInterfaceAlias -ne $mainTunnelName) {
        throw "Exit endpoint rotası Main tüneli üzerinden gitmiyor: $ExitIPv4Address -> $routeInterfaceAlias (beklenen: $mainTunnelName). Origin IP sızmaması için Exit tüneli başlatılmadı."
    }

    return "Exit endpoint rotası doğrulandı: $ExitIPv4Address -> $routeInterfaceAlias"
}

function Clear-MultihopTunnelDnsServers {
    param(
        [Parameter(Mandatory = $true)]
        [string]$InterfaceAlias
    )

    $dnsEntries = @(Get-DnsClientServerAddress -InterfaceAlias $InterfaceAlias -ErrorAction SilentlyContinue |
        Where-Object { $_.ServerAddresses -and $_.ServerAddresses.Count -gt 0 })

    if ($dnsEntries.Count -eq 0) {
        return "$InterfaceAlias DNS sunucusu zaten yok."
    }

    Set-DnsClientServerAddress -InterfaceAlias $InterfaceAlias -ResetServerAddresses -ErrorAction Stop

    return "$InterfaceAlias DNS sunucuları temizlendi."
}

function Enable-MultihopDnsLeakProtection {
    param(
        [Parameter(Mandatory = $true)]
        [string]$StatePath,

        [Parameter(Mandatory = $true)]
        [string]$ExitInterfaceAlias,

        [Parameter(Mandatory = $true)]
        [string[]]$DnsServers,

        [string[]]$ExcludedInterfaceAliases = @()
    )

    if (Test-Path -LiteralPath $StatePath -PathType Leaf) {
        return "DNS sızıntı engeli zaten aktif."
    }

    $cleanDnsServers = @($DnsServers |
        ForEach-Object { $_.Trim() } |
        Where-Object { -not [string]::IsNullOrWhiteSpace($_) })

    if ($cleanDnsServers.Count -eq 0) {
        throw "DNS sızıntı engeli için Exit DNS sunucusu bulunamadı."
    }

    foreach ($dnsServer in $cleanDnsServers) {
        if (-not (Test-MultihopIPv4Address -IPAddress $dnsServer)) {
            throw "DNS sızıntı engeli yalnızca IPv4 DNS sunucularıyla etkinleştirilebilir: $dnsServer"
        }
    }

    $excludedAliases = @(@($ExitInterfaceAlias) + @($ExcludedInterfaceAliases) |
        Where-Object { -not [string]::IsNullOrWhiteSpace($_) } |
        ForEach-Object { $_.Trim() })

    $dnsEntries = @(Get-DnsClientServerAddress -ErrorAction Stop |
        Where-Object {
            $interfaceAlias = [string]$_.InterfaceAlias

            $_.ServerAddresses -and
            $_.ServerAddresses.Count -gt 0 -and
            -not ($excludedAliases | Where-Object {
                [string]::Equals([string]$_, $interfaceAlias, [System.StringComparison]::OrdinalIgnoreCase)
            })
        })

    $protectedEntries = @($dnsEntries |
        Group-Object InterfaceAlias |
        ForEach-Object {
            $firstEntry = $_.Group | Select-Object -First 1
            $serverAddresses = @($_.Group |
                ForEach-Object { $_.ServerAddresses } |
                Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_) } |
                Select-Object -Unique)

            [pscustomobject]@{
                InterfaceAlias = [string]$_.Name
                InterfaceIndex = [int]$firstEntry.InterfaceIndex
                ServerAddresses = @($serverAddresses)
            }
        })

    if ($protectedEntries.Count -eq 0) {
        return "DNS sızıntı engeli için değiştirilecek DNS arayüzü bulunamadı."
    }

    $stateDirectory = Split-Path -Parent $StatePath

    if (-not [string]::IsNullOrWhiteSpace($stateDirectory) -and -not (Test-Path -LiteralPath $stateDirectory -PathType Container)) {
        New-Item -ItemType Directory -Path $stateDirectory -Force | Out-Null
    }

    [pscustomobject]@{
        ExitInterfaceAlias = $ExitInterfaceAlias
        DnsServers = @($cleanDnsServers)
        Entries = @($protectedEntries)
    } | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $StatePath -Encoding UTF8

    try {
        foreach ($entry in $protectedEntries) {
            Set-DnsClientServerAddress `
                -InterfaceAlias ([string]$entry.InterfaceAlias) `
                -ServerAddresses $cleanDnsServers `
                -ErrorAction Stop
        }
    }
    catch {
        $enableError = $_.Exception.Message

        try {
            Disable-MultihopDnsLeakProtection -StatePath $StatePath | Out-Null
        }
        catch {
            throw "DNS sızıntı engeli etkinleştirilemedi: $enableError Rollback hatası: $($_.Exception.Message)"
        }

        throw "DNS sızıntı engeli etkinleştirilemedi: $enableError"
    }

    $aliases = @($protectedEntries | ForEach-Object { [string]$_.InterfaceAlias })
    return "DNS sızıntı engeli aktif edildi. Exit dışındaki DNS arayüzleri Exit DNS'e sabitlendi: $($aliases -join ', ')"
}

function Disable-MultihopDnsLeakProtection {
    param(
        [Parameter(Mandatory = $true)]
        [string]$StatePath
    )

    if (-not (Test-Path -LiteralPath $StatePath -PathType Leaf)) {
        return "DNS sızıntı engeli zaten aktif değil."
    }

    $state = Get-Content -LiteralPath $StatePath -Raw -ErrorAction Stop | ConvertFrom-Json
    $entries = @($state.Entries)

    foreach ($entry in $entries) {
        $serverAddresses = @($entry.ServerAddresses |
            Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_) })

        if ($serverAddresses.Count -gt 0) {
            Set-DnsClientServerAddress `
                -InterfaceAlias ([string]$entry.InterfaceAlias) `
                -ServerAddresses $serverAddresses `
                -ErrorAction Stop
        }
        else {
            Set-DnsClientServerAddress `
                -InterfaceAlias ([string]$entry.InterfaceAlias) `
                -ResetServerAddresses `
                -ErrorAction Stop
        }
    }

    Remove-Item -LiteralPath $StatePath -Force -ErrorAction Stop

    $aliases = @($entries | ForEach-Object { [string]$_.InterfaceAlias })
    return "DNS sızıntı engeli kaldırıldı. DNS ayarları geri yüklendi: $($aliases -join ', ')"
}

function Get-MultihopInterfaceDnsServers {
    param(
        [Parameter(Mandatory = $true)]
        [string]$ConfigPath
    )

    if (-not (Test-Path -LiteralPath $ConfigPath -PathType Leaf)) {
        throw "Config dosyası bulunamadı: $ConfigPath"
    }

    $content = Get-Content -LiteralPath $ConfigPath -Raw -ErrorAction Stop
    $dnsPattern = '(?m)^(?!\s*#)\s*DNS\s*=\s*(?<servers>.+?)\s*$'
    $dnsMatches = [regex]::Matches($content, $dnsPattern)

    if ($dnsMatches.Count -eq 0) {
        return @()
    }

    if ($dnsMatches.Count -gt 1) {
        throw "$ConfigPath içinde birden fazla aktif DNS satırı bulundu."
    }

    return @($dnsMatches[0].Groups["servers"].Value -split "," |
        ForEach-Object { $_.Trim() } |
        Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
}

function Set-MultihopInterfaceDnsServers {
    param(
        [Parameter(Mandatory = $true)]
        [string]$ConfigPath,

        [Parameter(Mandatory = $true)]
        [string[]]$DnsServers
    )

    $cleanServers = @($DnsServers |
        ForEach-Object { $_.Trim() } |
        Where-Object { -not [string]::IsNullOrWhiteSpace($_) })

    if ($cleanServers.Count -eq 0) {
        throw "DNS sunucusu boş olamaz."
    }

    foreach ($server in $cleanServers) {
        if (-not (Test-MultihopIPv4Address -IPAddress $server)) {
            throw "Geçersiz DNS IPv4 adresi: $server"
        }
    }

    if (-not (Test-Path -LiteralPath $ConfigPath -PathType Leaf)) {
        throw "Config dosyası bulunamadı: $ConfigPath"
    }

    $content = Get-Content -LiteralPath $ConfigPath -Raw -ErrorAction Stop
    $dnsLine = "DNS = $($cleanServers -join ',')"
    $dnsPattern = '(?m)^(?!\s*#)\s*DNS\s*=.*$'

    if ($content -match $dnsPattern) {
        $dnsRegex = [System.Text.RegularExpressions.Regex]::new($dnsPattern)
        $updatedContent = $dnsRegex.Replace($content, $dnsLine, 1)
    }
    elseif ($content -match '(?m)^([ \t]*\[Interface\][ \t]*)(?:\r?\n|$)') {
        $interfaceRegex = [System.Text.RegularExpressions.Regex]::new('(?m)^([ \t]*\[Interface\][ \t]*)(?:\r?\n|$)')
        $dnsInserter = [System.Text.RegularExpressions.MatchEvaluator]{
            param($match)
            return $match.Groups[1].Value + "`r`n" + $dnsLine + "`r`n"
        }
        $updatedContent = $interfaceRegex.Replace($content, $dnsInserter, 1)
    }
    else {
        throw "$ConfigPath içinde [Interface] bölümü bulunamadı."
    }

    $utf8NoBom = [System.Text.UTF8Encoding]::new($false)
    [System.IO.File]::WriteAllText($ConfigPath, $updatedContent, $utf8NoBom)
}

function Use-MultihopPrimaryDnsServer {
    param(
        [Parameter(Mandatory = $true)]
        [string]$ConfigPath,

        [string]$DefaultDnsServer = "1.1.1.1"
    )

    $dnsServers = @(Get-MultihopInterfaceDnsServers -ConfigPath $ConfigPath |
        Where-Object { Test-MultihopIPv4Address -IPAddress $_ })

    $selectedDnsServer = if ($dnsServers.Count -gt 0) { $dnsServers[0] } else { $DefaultDnsServer }
    Set-MultihopInterfaceDnsServers -ConfigPath $ConfigPath -DnsServers @($selectedDnsServer)
}

function Assert-MultihopDnsServersRouteThroughTunnel {
    param(
        [Parameter(Mandatory = $true)]
        [string]$ConfigPath
    )

    $tunnelName = Get-WireGuardTunnelName -ConfigPath $ConfigPath
    $dnsServers = @(Get-MultihopInterfaceDnsServers -ConfigPath $ConfigPath |
        Where-Object { Test-MultihopIPv4Address -IPAddress $_ })

    if ($dnsServers.Count -eq 0) {
        throw "$tunnelName config içinde doğrulanacak IPv4 DNS sunucusu bulunamadı."
    }

    foreach ($dnsServer in $dnsServers) {
        $route = Get-MultihopRouteForRemoteIPv4 -RemoteIPv4Address $dnsServer

        $routeInterfaceAlias = [string]$route.InterfaceAlias

        if ($routeInterfaceAlias -ne $tunnelName) {
            throw "DNS sunucusu $tunnelName tüneli üzerinden gitmiyor: $dnsServer -> $routeInterfaceAlias (beklenen: $tunnelName)."
        }
    }

    return "DNS route doğrulandı: $($dnsServers -join ',') -> $tunnelName"
}

function Enable-MultihopMainEndpointBypassRoute {
    param(
        [Parameter(Mandatory = $true)]
        [string]$EndpointIPv4Address,

        [Parameter(Mandatory = $true)]
        [string]$StatePath,

        $DefaultRoute = $null
    )

    $destinationPrefix = Get-MultihopIPv4HostRoutePrefix -IPv4Address $EndpointIPv4Address
    $defaultRoute = if ($DefaultRoute) { $DefaultRoute } else { Get-MultihopBestPhysicalIPv4DefaultRoute }
    $existingRoute = Get-NetRoute `
        -DestinationPrefix $destinationPrefix `
        -InterfaceIndex $defaultRoute.InterfaceIndex `
        -NextHop $defaultRoute.NextHop `
        -ErrorAction SilentlyContinue

    $created = $false

    if (-not $existingRoute) {
        New-NetRoute `
            -DestinationPrefix $destinationPrefix `
            -InterfaceIndex $defaultRoute.InterfaceIndex `
            -NextHop $defaultRoute.NextHop `
            -RouteMetric 1 `
            -PolicyStore ActiveStore | Out-Null
        $created = $true
    }

    $stateDirectory = Split-Path -Parent $StatePath

    if (-not (Test-Path -LiteralPath $stateDirectory -PathType Container)) {
        New-Item -ItemType Directory -Path $stateDirectory -Force | Out-Null
    }

    [pscustomobject]@{
        Created = $created
        DestinationPrefix = $destinationPrefix
        InterfaceIndex = [int]$defaultRoute.InterfaceIndex
        InterfaceAlias = [string]$defaultRoute.InterfaceAlias
        NextHop = [string]$defaultRoute.NextHop
    } | ConvertTo-Json | Set-Content -LiteralPath $StatePath -Encoding UTF8

    if ($created) {
        return "Main endpoint bypass route eklendi: $destinationPrefix -> $($defaultRoute.NextHop) ($($defaultRoute.InterfaceAlias))"
    }

    return "Main endpoint bypass route zaten var: $destinationPrefix -> $($defaultRoute.NextHop) ($($defaultRoute.InterfaceAlias))"
}

function Disable-MultihopMainEndpointBypassRoute {
    param(
        [Parameter(Mandatory = $true)]
        [string]$StatePath
    )

    if (-not (Test-Path -LiteralPath $StatePath -PathType Leaf)) {
        return "Main endpoint bypass route kaydi yok."
    }

    $state = Get-Content -LiteralPath $StatePath -Raw | ConvertFrom-Json

    if ($state.Created) {
        Remove-NetRoute `
            -DestinationPrefix $state.DestinationPrefix `
            -InterfaceIndex ([int]$state.InterfaceIndex) `
            -NextHop $state.NextHop `
            -Confirm:$false `
            -ErrorAction SilentlyContinue
        Remove-Item -LiteralPath $StatePath -Force -ErrorAction SilentlyContinue
        return "Main endpoint bypass route kaldırıldı: $($state.DestinationPrefix)"
    }

    Remove-Item -LiteralPath $StatePath -Force -ErrorAction SilentlyContinue
    return "Main endpoint bypass route script tarafindan eklenmemisti, kaldirma atlandi."
}

function Resolve-MultihopIPv4Address {
    param(
        [Parameter(Mandatory = $true)]
        [string]$HostName
    )

    if (Test-MultihopIPv4Address -IPAddress $HostName) {
        return $HostName
    }

    $script:LastMultihopResolveDnsNameError = 'IPv4 (A) kaydi donmedi.'
    $script:LastMultihopDotNetDnsError = 'IPv4 (A) kaydi donmedi.'

    # Once Resolve-DnsName ile A kaydi arar.
    try {
        $dnsResult = Resolve-DnsName -Name $HostName -Type A -ErrorAction Stop |
            Where-Object { $_.IPAddress -and (Test-MultihopIPv4Address -IPAddress $_.IPAddress) } |
            Select-Object -First 1

        if ($dnsResult -and $dnsResult.IPAddress) {
            return $dnsResult.IPAddress
        }
    }
    catch [System.Management.Automation.ActionPreferenceStopException] {
        $script:LastMultihopResolveDnsNameError = $_.Exception.Message
    }
    catch [System.Management.Automation.RuntimeException] {
        $script:LastMultihopResolveDnsNameError = $_.Exception.Message
    }

    try {
        $addresses = [System.Net.Dns]::GetHostAddresses($HostName) |
            Where-Object { $_.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork }

        if ($addresses) {
            return $addresses[0].ToString()
        }
    }
    catch [System.Net.Sockets.SocketException] {
        $script:LastMultihopDotNetDnsError = $_.Exception.Message
    }
    catch [System.ArgumentException] {
        $script:LastMultihopDotNetDnsError = $_.Exception.Message
    }

    throw "$HostName icin gecerli bir IPv4 adresi bulunamadi. Resolve-DnsName: $script:LastMultihopResolveDnsNameError .NET DNS: $script:LastMultihopDotNetDnsError"
}

function Test-MultihopAllowedIPsLine {
    param(
        [Parameter(Mandatory = $true)]
        [string]$ConfigPath
    )

    if (-not (Test-Path -LiteralPath $ConfigPath -PathType Leaf)) {
        return $false
    }

    $content = Get-Content -LiteralPath $ConfigPath -Raw -ErrorAction Stop
    return $content -match '(?m)^(?!\s*#)\s*AllowedIPs\s*=.*$'
}

function Import-MultihopConfig {
    param(
        [Parameter(Mandatory = $true)]
        [string]$SourcePath,

        [Parameter(Mandatory = $true)]
        [string]$DestinationPath,

        [ValidateRange(0, 100)]
        [int]$MaxBackups = 5
    )

    if (-not (Test-Path -LiteralPath $SourcePath -PathType Leaf)) {
        throw "Secilen config dosyasi bulunamadi: $SourcePath"
    }

    $resolvedSourcePath = [System.IO.Path]::GetFullPath((Resolve-Path -LiteralPath $SourcePath).Path)
    $resolvedDestinationPath = [System.IO.Path]::GetFullPath($DestinationPath)

    if ([string]::Equals($resolvedSourcePath, $resolvedDestinationPath, [System.StringComparison]::OrdinalIgnoreCase)) {
        return
    }

    $destinationDirectory = Split-Path -Parent $DestinationPath

    if (-not (Test-Path -LiteralPath $destinationDirectory -PathType Container)) {
        New-Item -ItemType Directory -Path $destinationDirectory -Force | Out-Null
    }

    # Eski import kopyasini saklar; orijinal kullanici dosyasina dokunulmaz.
    if ($MaxBackups -gt 0 -and (Test-Path -LiteralPath $DestinationPath -PathType Leaf)) {
        $timestamp = Get-Date -Format "yyyyMMdd-HHmmss-fffffff"
        $backupPath = "$DestinationPath.bak-$timestamp"
        Copy-Item -LiteralPath $DestinationPath -Destination $backupPath -Force
    }

    Copy-Item -LiteralPath $SourcePath -Destination $DestinationPath -Force

    $backupDirectory = Split-Path -Parent $DestinationPath
    $backupLeafPattern = ([System.IO.Path]::GetFileName($DestinationPath)) + ".bak-*"
    $backups = @(Get-ChildItem -LiteralPath $backupDirectory -Filter $backupLeafPattern -File -ErrorAction SilentlyContinue |
        Sort-Object LastWriteTimeUtc, Name -Descending)

    if ($backups.Count -gt $MaxBackups) {
        $backups | Select-Object -Skip $MaxBackups | Remove-Item -Force -ErrorAction SilentlyContinue
    }
}

function Copy-MultihopConfig {
    param(
        [Parameter(Mandatory = $true)]
        [string]$SourcePath,

        [Parameter(Mandatory = $true)]
        [string]$DestinationPath
    )

    if (-not (Test-Path -LiteralPath $SourcePath -PathType Leaf)) {
        throw "Kaynak config dosyasi bulunamadi: $SourcePath"
    }

    $destinationDirectory = Split-Path -Parent $DestinationPath

    if (-not (Test-Path -LiteralPath $destinationDirectory -PathType Container)) {
        New-Item -ItemType Directory -Path $destinationDirectory -Force | Out-Null
    }

    Copy-Item -LiteralPath $SourcePath -Destination $DestinationPath -Force
}

function Assert-MultihopSafeTunnelConfig {
    param([string]$ConfigPath)
    $content = Get-Content -LiteralPath $ConfigPath -Raw -ErrorAction Stop
    if ([regex]::Matches($content, '(?mi)^\s*\[Peer\]\s*$').Count -ne 1 -or
        [regex]::Matches($content, '(?mi)^(?!\s*[#;])\s*Endpoint\s*=').Count -ne 1) {
        throw 'Güvenli multihop bağlantısı tek Peer ve tek Endpoint gerektirir.'
    }
    $tables = @([regex]::Matches($content, '(?mi)^[ \t]*Table[ \t]*=(?<value>[^\r\n]*)') |
        ForEach-Object { $_.Groups['value'].Value.Trim() })
    if ($content -match '(?mi)^(?!\s*[#;])\s*(PreUp|PostUp|PreDown|PostDown)\s*=' -or
        @($tables | Where-Object { $_ -ne 'auto' }).Count -gt 0 -or $tables.Count -gt 1) {
        throw 'Config hook veya özel Table ayarı güvenli full tunnel ile desteklenmiyor.'
    }
}

function New-MultihopRuntimeConfigs {
    param(
        [Parameter(Mandatory = $true)]
        [string]$ImportedMainConfigPath,

        [Parameter(Mandatory = $true)]
        [string]$ImportedExitConfigPath,

        [Parameter(Mandatory = $true)]
        [string]$RuntimeMainConfigPath,

        [Parameter(Mandatory = $true)]
        [string]$RuntimeExitConfigPath,

        [Parameter(Mandatory = $true)]
        [string]$ExitIPv4Address,

        [string]$MainEndpointIPv4Address = "",

        [ValidateRange(576, 1500)]
        [int]$ExitMtu = 1280
    )

    Assert-MultihopSafeTunnelConfig -ConfigPath $ImportedMainConfigPath
    Assert-MultihopSafeTunnelConfig -ConfigPath $ImportedExitConfigPath
    if (-not (Test-MultihopAllowedIPsLine -ConfigPath $ImportedMainConfigPath)) {
        throw "Import edilen Main.conf icinde aktif bir AllowedIPs satiri bulunamadi."
    }

    Copy-MultihopConfig -SourcePath $ImportedMainConfigPath -DestinationPath $RuntimeMainConfigPath
    Copy-MultihopConfig -SourcePath $ImportedExitConfigPath -DestinationPath $RuntimeExitConfigPath
    Set-MultihopIPv4OnlyInterfaceAddresses -ConfigPath $RuntimeMainConfigPath
    Set-MultihopIPv4OnlyInterfaceAddresses -ConfigPath $RuntimeExitConfigPath

    # Sadece WireGuard'a verilecek runtime kopyasi degistirilir; import edilen orijinal kopya aynen kalir.
    Update-MultihopAllowedIPs -ConfigPath $RuntimeMainConfigPath -IPv4Address $ExitIPv4Address
    Remove-MultihopInterfaceDnsLine -ConfigPath $RuntimeMainConfigPath

    if (-not [string]::IsNullOrWhiteSpace($MainEndpointIPv4Address)) {
        if (-not (Test-MultihopIPv4Address -IPAddress $MainEndpointIPv4Address)) {
            throw "Gecersiz Main endpoint IPv4 adresi: $MainEndpointIPv4Address"
        }

        Update-MultihopEndpointHost -ConfigPath $RuntimeMainConfigPath -EndpointHost $MainEndpointIPv4Address
    }

    Update-MultihopEndpointHost -ConfigPath $RuntimeExitConfigPath -EndpointHost $ExitIPv4Address
    Update-MultihopAllowedIPsLiteral -ConfigPath $RuntimeExitConfigPath -AllowedIPsValue '0.0.0.0/1, 128.0.0.0/1'
    Use-MultihopPrimaryDnsServer -ConfigPath $RuntimeExitConfigPath
    Set-MultihopInterfaceMtu -ConfigPath $RuntimeExitConfigPath -Mtu $ExitMtu

    return [pscustomobject]@{
        MainConfigPath = $RuntimeMainConfigPath
        ExitConfigPath = $RuntimeExitConfigPath
    }
}

function Get-MultihopWireGuardEndpoint {
    param(
        [Parameter(Mandatory = $true)]
        [string]$ConfigPath
    )

    if (-not (Test-Path -LiteralPath $ConfigPath -PathType Leaf)) {
        throw "Config dosyasi bulunamadi: $ConfigPath"
    }

    $content = Get-Content -LiteralPath $ConfigPath -Raw -ErrorAction Stop
    $endpointPattern = '(?m)^(?!\s*#)\s*Endpoint\s*=\s*(?<endpoint>.+?)\s*$'
    $match = [regex]::Match($content, $endpointPattern)

    if (-not $match.Success) {
        throw "$ConfigPath icinde aktif Endpoint satiri bulunamadi."
    }

    $endpoint = $match.Groups["endpoint"].Value.Trim()
    $endpointMatch = [regex]::Match($endpoint, '^(?<host>\[[^\]]+\]|[^:]+):(?<port>\d+)$')

    if (-not $endpointMatch.Success) {
        throw "Endpoint formati desteklenmiyor: $endpoint"
    }

    $endpointHost = $endpointMatch.Groups["host"].Value.Trim()
    $endpointPort = 0
    if (-not [int]::TryParse($endpointMatch.Groups['port'].Value, [ref]$endpointPort) -or
        $endpointPort -lt 1 -or $endpointPort -gt 65535) { throw 'Endpoint portu 1-65535 aralığında olmalı.' }

    if ($endpointHost.StartsWith("[") -and $endpointHost.EndsWith("]")) {
        $endpointHost = $endpointHost.Substring(1, $endpointHost.Length - 2)
    }

    return [pscustomobject]@{
        Host = $endpointHost
        Port = $endpointMatch.Groups["port"].Value
        Value = $endpoint
    }
}

function Update-MultihopEndpointHost {
    param(
        [Parameter(Mandatory = $true)]
        [string]$ConfigPath,

        [Parameter(Mandatory = $true)]
        [string]$EndpointHost
    )

    if ([string]::IsNullOrWhiteSpace($EndpointHost)) {
        throw "Endpoint host bos olamaz."
    }

    $endpoint = Get-MultihopWireGuardEndpoint -ConfigPath $ConfigPath
    $content = Get-Content -LiteralPath $ConfigPath -Raw -ErrorAction Stop
    $endpointPattern = '(?m)^(?!\s*#)\s*Endpoint\s*=.*$'
    $newEndpointLine = "Endpoint = ${EndpointHost}:$($endpoint.Port)"
    $endpointRegex = [System.Text.RegularExpressions.Regex]::new($endpointPattern)

    $updatedContent = $endpointRegex.Replace($content, $newEndpointLine, 1)
    $utf8NoBom = [System.Text.UTF8Encoding]::new($false)
    [System.IO.File]::WriteAllText($ConfigPath, $updatedContent, $utf8NoBom)
}

function Set-MultihopIPv4OnlyInterfaceAddresses {
    param([Parameter(Mandatory = $true)][string]$ConfigPath)

    # The app routes IPv4 and blocks IPv6. Keeping WARP's IPv6 Address makes
    # WireGuard configure an IPv6 MTU too, which Windows rejects below 1280.
    # Transform only generated configs; encrypted imports remain unchanged.
    $content = [IO.File]::ReadAllText($ConfigPath)
    $sections = [regex]::Matches($content, '(?ims)^[ \t]*\[Interface\][ \t]*(?:[#;][^\r\n]*)?\r?\n(?<body>.*?)(?=^[ \t]*\[|\z)')
    if ($sections.Count -ne 1) { throw 'Runtime config tek bir [Interface] bölümü gerektirir.' }
    $group = $sections[0].Groups['body']
    $body = $group.Value
    $addressLines = [regex]::Matches($body, '(?im)^[ \t]*Address[ \t]*=[ \t]*(?<value>[^#;\r\n]*)(?<comment>[#;][^\r\n]*)?(?<newline>\r?\n|$)')
    if ($addressLines.Count -eq 0) { return }

    $replacements = New-Object 'Collections.Generic.List[object]'
    $ipv4Count = 0
    $hasIPv6 = $false
    foreach ($line in $addressLines) {
        $ipv4 = New-Object 'Collections.Generic.List[string]'
        foreach ($token in ($line.Groups['value'].Value -split ',')) {
            $value = $token.Trim()
            $parts = $value -split '/'
            $address = $null
            $prefix = 0
            if ($parts.Count -gt 2 -or -not [Net.IPAddress]::TryParse($parts[0], [ref]$address)) {
                throw 'Runtime config içinde geçersiz bir Address değeri var.'
            }
            $isIPv4 = $address.AddressFamily -eq [Net.Sockets.AddressFamily]::InterNetwork
            $maxPrefix = if ($isIPv4) { 32 } else { 128 }
            if ($parts.Count -eq 2 -and (-not [int]::TryParse($parts[1], [ref]$prefix) -or $prefix -lt 0 -or $prefix -gt $maxPrefix)) {
                throw 'Runtime config içinde geçersiz bir Address ağ maskesi var.'
            }
            if ($isIPv4) { $ipv4.Add($value); $ipv4Count++ }
            else { $hasIPv6 = $true }
        }
        $replacement = $line.Groups['comment'].Value
        if ($ipv4.Count -gt 0) {
            $replacement = 'Address = ' + ($ipv4 -join ', ') + $(if ($replacement) { ' ' + $replacement })
        }
        if ($replacement) { $replacement += $line.Groups['newline'].Value }
        $replacements.Add([pscustomobject]@{ Index = $line.Index; Length = $line.Length; Value = $replacement })
    }
    if ($ipv4Count -eq 0) { throw 'IPv4 multihop için config içinde en az bir IPv4 Address gerekli.' }
    if (-not $hasIPv6) { return }
    for ($i = $replacements.Count - 1; $i -ge 0; $i--) {
        $change = $replacements[$i]
        $body = $body.Substring(0, $change.Index) + $change.Value + $body.Substring($change.Index + $change.Length)
    }
    $content = $content.Substring(0, $group.Index) + $body + $content.Substring($group.Index + $group.Length)
    [IO.File]::WriteAllText($ConfigPath, $content, [Text.UTF8Encoding]::new($false))
}

function Set-MultihopInterfaceMtu {
    param(
        [Parameter(Mandatory = $true)]
        [string]$ConfigPath,

        [Parameter(Mandatory = $true)]
        [ValidateRange(576, 1500)]
        [int]$Mtu
    )

    if (-not (Test-Path -LiteralPath $ConfigPath -PathType Leaf)) {
        throw "Config dosyasi bulunamadi: $ConfigPath"
    }

    $content = Get-Content -LiteralPath $ConfigPath -Raw -ErrorAction Stop
    $mtuLine = "MTU = $Mtu"
    $mtuPattern = '(?im)^[ \t]*MTU[ \t]*=[^\r\n]*'

    if ($content -match $mtuPattern) {
        $mtuRegex = [System.Text.RegularExpressions.Regex]::new($mtuPattern)
        $updatedContent = $mtuRegex.Replace($content, $mtuLine, 1)
    }
    elseif ($content -match '(?m)^([ \t]*\[Interface\][ \t]*)(?:\r?\n|$)') {
        $interfaceRegex = [System.Text.RegularExpressions.Regex]::new('(?m)^([ \t]*\[Interface\][ \t]*)(?:\r?\n|$)')
        $mtuInserter = [System.Text.RegularExpressions.MatchEvaluator]{
            param($match)
            return $match.Groups[1].Value + "`r`n" + $mtuLine + "`r`n"
        }
        $updatedContent = $interfaceRegex.Replace($content, $mtuInserter, 1)
    }
    else {
        throw "$ConfigPath icinde [Interface] bolumu bulunamadi."
    }

    $utf8NoBom = [System.Text.UTF8Encoding]::new($false)
    [System.IO.File]::WriteAllText($ConfigPath, $updatedContent, $utf8NoBom)
}

function Get-MultihopMtuPlan {
    param([string]$MainEndpoint, $Configs)
    $manual = [int]$script:settings.ExitMtu
    if (-not $script:settings.AutoMtu) {
        return [pscustomobject]@{ Main = 0; Middle = [math]::Min(1360, $manual + 80); Exit = $manual }
    }

    # Use WireGuard for Windows' 80-byte allowance for each nested tunnel.
    # Keep smaller provider limits on the upstream interfaces.
    try {
        $route = Get-MultihopRouteForRemoteIPv4 -RemoteIPv4Address $MainEndpoint
        if ($route.InterfaceIndex -le 0) { throw 'Fiziksel arayüz bulunamadı.' }
        $nic = Get-NetIPInterface -AddressFamily IPv4 -InterfaceIndex $route.InterfaceIndex -ErrorAction Stop
        $link = [int]$nic.NlMtu
        if ($link -lt 576) { throw 'Geçersiz arayüz MTU değeri.' }
    }
    catch {
        $link = 1420
        Add-MultihopLog "Fiziksel MTU okunamadı. Hesaplama için $link kullanılıyor. $($_.Exception.Message)"
    }
    $ceiling = [math]::Min(1500, $link)
    $plan = @{ Main = 0; Middle = 0; Exit = 0 }
    foreach ($kind in Get-MultihopActiveKinds) {
        $ceiling = [math]::Max(576, $ceiling - 80)
        if ($kind -ne 'Exit') {
            $path = $Configs."$($kind)ConfigPath"
            if ([IO.File]::ReadAllText($path) -match '(?im)^[ \t]*MTU[ \t]*=[ \t]*(\d+)') {
                $limit = [int]$Matches[1]
                if ($limit -ge 576) { $ceiling = [math]::Min($ceiling, $limit) }
            }
        }
        $plan[$kind] = $ceiling
    }
    return [pscustomobject]$plan
}

function Measure-MultihopMtu {
    param([int[]]$Sizes, [ipaddress]$Target = '1.1.1.1')
    # Parallel DF echoes share a single timeout budget. Each Ping supports
    # only one pending request. IPv4 and ICMP headers account for 28 bytes.
    $options = [Net.NetworkInformation.PingOptions]::new(64, $true)
    $pending = [Collections.Generic.List[object]]::new()
    $counts = @{}
    try {
        foreach ($size in $Sizes) { $counts[$size] = 0 }
        for ($round = 0; $round -lt 3; $round++) {
            Assert-MultihopConnectionNotCancelled
            foreach ($size in $Sizes) {
                $ping = [Net.NetworkInformation.Ping]::new()
                $probe = [pscustomobject]@{ Ping = $ping; Size = $size; Task = $null }
                $pending.Add($probe)
                $probe.Task = $ping.SendPingAsync($Target, 700, [byte[]]::new($size - 28), $options)
            }
            if ($round -lt 2) { Start-Sleep -Milliseconds 35 }
        }
        foreach ($probe in $pending) {
            try {
                $reply = $probe.Task.GetAwaiter().GetResult()
                if ($reply.Status -eq 'Success' -and $reply.Buffer.Length -eq ($probe.Size - 28)) {
                    $counts[$probe.Size]++
                }
            }
            catch [Net.NetworkInformation.PingException] { continue }
        }
        return $counts
    }
    finally { foreach ($probe in $pending) { $probe.Ping.Dispose() } }
}

function Select-MultihopExitMtu {
    param([ValidateRange(576,1500)][int]$Ceiling, [bool]$PingOk)
    $fallback = [math]::Min($Ceiling, [int]$script:settings.ExitMtu)
    $selected = $fallback
    $reason = 'yedek'
    if ($PingOk) {
        try {
            $route = Get-MultihopRouteForRemoteIPv4 -RemoteIPv4Address '1.1.1.1'
            if ($route.InterfaceAlias -ne 'Exit') { throw 'Ölçüm rotası Exit üzerinden geçmiyor.' }
            $sizes = @($Ceiling, ($Ceiling - 64), ($Ceiling - 128), $fallback) |
                Where-Object { $_ -ge 576 } | Sort-Object -Unique -Descending
            $counts = Measure-MultihopMtu -Sizes $sizes
            foreach ($size in $sizes) {
                if ($counts[$size] -eq 3) {
                    $selected = $size
                    $reason = '3/3 yanıt'
                    break
                }
            }
        }
        catch [OperationCanceledException] { throw }
        catch { Add-MultihopLog "MTU testi yapılamadı. $($_.Exception.Message)" }
    }
    Assert-MultihopConnectionNotCancelled
    if ($selected -ne $Ceiling) {
        # Never persist the measurement to the physical NIC or imported configs.
        Set-NetIPInterface -InterfaceAlias 'Exit' -AddressFamily IPv4 -PolicyStore ActiveStore -NlMtuBytes $selected -ErrorAction Stop
    }
    $script:LastConnectivityCheck.ExitMtu = $selected
    $script:LastConnectivityCheck.MtuSource = $reason
    Add-MultihopLog "Otomatik Exit MTU $selected ($reason, üst sınır $Ceiling)"
}

function Remove-MultihopInterfaceDnsLine {
    param(
        [Parameter(Mandatory = $true)]
        [string]$ConfigPath
    )

    if (-not (Test-Path -LiteralPath $ConfigPath -PathType Leaf)) {
        throw "Config dosyası bulunamadı: $ConfigPath"
    }

    $content = Get-Content -LiteralPath $ConfigPath -Raw -ErrorAction Stop
    $dnsPattern = '(?m)^(?!\s*#)\s*DNS\s*=.*(?:\r?\n)?'
    $updatedContent = [regex]::Replace($content, $dnsPattern, "")

    $utf8NoBom = [System.Text.UTF8Encoding]::new($false)
    [System.IO.File]::WriteAllText($ConfigPath, $updatedContent, $utf8NoBom)
}

function Update-MultihopAllowedIPs {
    param(
        [Parameter(Mandatory = $true)]
        [string]$ConfigPath,

        [Parameter(Mandatory = $true)]
        [string]$IPv4Address,

        [switch]$Backup
    )

    if (-not (Test-MultihopIPv4Address -IPAddress $IPv4Address)) {
        throw "Gecersiz IPv4 adresi: $IPv4Address"
    }

    Update-MultihopAllowedIPsLiteral -ConfigPath $ConfigPath -AllowedIPsValue "$IPv4Address/32" -Backup:$Backup
}

function Update-MultihopAllowedIPsLiteral {
    param(
        [Parameter(Mandatory = $true)]
        [string]$ConfigPath,

        [Parameter(Mandatory = $true)]
        [string]$AllowedIPsValue,

        [switch]$Backup
    )

    if ([string]::IsNullOrWhiteSpace($AllowedIPsValue)) {
        throw "AllowedIPs degeri bos olamaz."
    }

    if (-not (Test-Path -LiteralPath $ConfigPath -PathType Leaf)) {
        throw "Config dosyasi bulunamadi: $ConfigPath"
    }

    $content = Get-Content -LiteralPath $ConfigPath -Raw -ErrorAction Stop
    $newAllowedIPsLine = "AllowedIPs = $AllowedIPsValue"

    # Multihop akisi tek aktif peer/AllowedIPs satiri bekler; fazlasi sessizce atlanmaz.
    $allowedIPsPattern = '(?m)^(?!\s*#)\s*AllowedIPs\s*=.*$'
    $allowedIPsMatches = [regex]::Matches($content, $allowedIPsPattern)

    if ($allowedIPsMatches.Count -eq 0) {
        throw "$ConfigPath icinde guncellenecek bir AllowedIPs satiri bulunamadi."
    }

    if ($allowedIPsMatches.Count -gt 1) {
        throw "$ConfigPath icinde birden fazla aktif AllowedIPs satiri bulundu. Multihop runtime config uretimi tek aktif peer bekler."
    }

    if ($Backup) {
        $timestamp = Get-Date -Format "yyyyMMdd-HHmmss"
        Copy-Item -LiteralPath $ConfigPath -Destination "$ConfigPath.bak-$timestamp" -Force
    }

    $allowedIPsRegex = [System.Text.RegularExpressions.Regex]::new($allowedIPsPattern)
    $updatedContent = $allowedIPsRegex.Replace($content, $newAllowedIPsLine, 1)

    # WireGuard config dosyasina BOM eklememek icin .NET ile UTF-8 without BOM yazilir.
    $utf8NoBom = [System.Text.UTF8Encoding]::new($false)
    [System.IO.File]::WriteAllText($ConfigPath, $updatedContent, $utf8NoBom)
}

function New-MultihopDnsRuntimeMainConfig {
    param(
        [Parameter(Mandatory = $true)]
        [string]$ImportedMainConfigPath,

        [Parameter(Mandatory = $true)]
        [string]$RuntimeMainConfigPath,

        [string]$MainEndpointIPv4Address = ""
    )

    if (-not (Test-MultihopAllowedIPsLine -ConfigPath $ImportedMainConfigPath)) {
        throw "Import edilen Main.conf icinde aktif bir AllowedIPs satiri bulunamadi."
    }

    Copy-MultihopConfig -SourcePath $ImportedMainConfigPath -DestinationPath $RuntimeMainConfigPath
    Set-MultihopIPv4OnlyInterfaceAddresses -ConfigPath $RuntimeMainConfigPath

    if (-not [string]::IsNullOrWhiteSpace($MainEndpointIPv4Address)) {
        if (-not (Test-MultihopIPv4Address -IPAddress $MainEndpointIPv4Address)) {
            throw "Gecersiz Main endpoint IPv4 adresi: $MainEndpointIPv4Address"
        }

        Update-MultihopEndpointHost -ConfigPath $RuntimeMainConfigPath -EndpointHost $MainEndpointIPv4Address
    }

    # Two /1 routes cover all IPv4. The persistent app firewall permits only bootstrap DNS.
    # IPv6 is blocked; /0 would activate WireGuard rules that permit all bootstrap tunnel traffic.
    Update-MultihopAllowedIPsLiteral -ConfigPath $RuntimeMainConfigPath -AllowedIPsValue '0.0.0.0/1, 128.0.0.0/1'
}

function Get-MultihopIPv6FirewallRuleName {
    return "WireGuard Multihop - Block IPv6 Leak"
}

function Get-MultihopIPv6FirewallRemoteAddress {
    # Windows Firewall gercek kural eklerken ::/0 degerini reddedebiliyor.
    # Tam IPv6 araligi bu formatla kabul ediliyor.
    return "0000:0000:0000:0000:0000:0000:0000:0000-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"
}

function Enable-MultihopIPv6LeakBlock {
    param(
        [string]$RuleName = (Get-MultihopIPv6FirewallRuleName)
    )

    $existingRule = Get-NetFirewallRule -DisplayName $RuleName -ErrorAction SilentlyContinue

    if ($existingRule) {
        return "IPv6 sizinti engelleme kuralı zaten aktif: $RuleName"
    }

    New-NetFirewallRule `
        -DisplayName $RuleName `
        -Direction Outbound `
        -Action Block `
        -RemoteAddress (Get-MultihopIPv6FirewallRemoteAddress) `
        -Protocol Any `
        -Profile Any `
        -Enabled True | Out-Null

    return "IPv6 sizinti engelleme kuralı aktif edildi: $RuleName"
}

function Disable-MultihopIPv6LeakBlock {
    param(
        [string]$RuleName = (Get-MultihopIPv6FirewallRuleName)
    )

    $existingRule = Get-NetFirewallRule -DisplayName $RuleName -ErrorAction SilentlyContinue

    if (-not $existingRule) {
        return "IPv6 sizinti engelleme kuralı zaten yok."
    }

    Remove-NetFirewallRule -DisplayName $RuleName
    return "IPv6 sizinti engelleme kuralı kaldırıldı: $RuleName"
}

function Get-MultihopKillSwitchRulePrefix {
    return "WireGuard Multihop - KillSwitch"
}

function Resolve-MultihopFirewallProfileNames {
    param(
        [AllowEmptyCollection()]
        [string[]]$ProfileNames
    )

    $profileNameMap = @{
        Domain = "Domain"
        DomainAuthenticated = "Domain"
        Private = "Private"
        Public = "Public"
    }

    $resolvedNames = @()

    foreach ($profileName in @($ProfileNames)) {
        $trimmedName = ([string]$profileName).Trim()

        if ([string]::IsNullOrWhiteSpace($trimmedName)) {
            continue
        }

        if (-not $profileNameMap.ContainsKey($trimmedName)) {
            throw "Desteklenmeyen firewall profili: $trimmedName. Gecerli degerler: Domain, Private, Public."
        }

        $resolvedNames += $profileNameMap[$trimmedName]
    }

    $resolvedNames = @($resolvedNames | Select-Object -Unique)

    if ($resolvedNames.Count -eq 0) {
        throw "En az bir firewall profili belirtilmelidir: Domain, Private veya Public."
    }

    return $resolvedNames
}

function Get-MultihopActiveFirewallProfileNames {
    try {
        $connectionProfiles = @(Get-NetConnectionProfile -ErrorAction Stop)
    }
    catch {
        throw "Aktif firewall profilleri okunamadi. ProfileNames parametresiyle Domain, Private veya Public belirtin. Hata: $($_.Exception.Message)"
    }

    $profileNames = @($connectionProfiles |
        ForEach-Object { [string]$_.NetworkCategory } |
        Where-Object { -not [string]::IsNullOrWhiteSpace($_) })

    if ($profileNames.Count -eq 0) {
        throw "Aktif firewall profili bulunamadi. ProfileNames parametresiyle Domain, Private veya Public belirtin."
    }

    return Resolve-MultihopFirewallProfileNames -ProfileNames $profileNames
}

function Resolve-MultihopKillSwitchProfileNames {
    param(
        [AllowEmptyCollection()]
        [string[]]$ProfileNames
    )

    if (@($ProfileNames).Count -gt 0) {
        return Resolve-MultihopFirewallProfileNames -ProfileNames $ProfileNames
    }

    return Get-MultihopActiveFirewallProfileNames
}

function Get-MultihopFirewallProfileStates {
    param(
        [Parameter(Mandatory = $true)]
        [string[]]$ProfileNames
    )

    $resolvedProfileNames = Resolve-MultihopFirewallProfileNames -ProfileNames $ProfileNames
    $profileStates = @()

    foreach ($profileName in $resolvedProfileNames) {
        $profile = Get-NetFirewallProfile -Name $profileName -ErrorAction Stop

        if (-not $profile -or [string]::IsNullOrWhiteSpace([string]$profile.DefaultOutboundAction)) {
            throw "Firewall profili okunamadi: $profileName"
        }

        $profileStates += [pscustomobject]@{
            Name = $profileName
            OutboundAction = $profile.DefaultOutboundAction.ToString()
            Enabled = [string]$profile.Enabled
        }
    }

    return $profileStates
}

function Get-MultihopProfileActionFromStates {
    param(
        [Parameter(Mandatory = $true)]
        [AllowNull()]
        $ProfileStates,

        [Parameter(Mandatory = $true)]
        [string]$Name
    )

    foreach ($profileState in @($ProfileStates)) {
        if ([string]::Equals([string]$profileState.Name, $Name, [System.StringComparison]::OrdinalIgnoreCase)) {
            return [string]$profileState.OutboundAction
        }
    }

    return $null
}

function Get-MultihopProfileStatesFromKillSwitchState {
    param(
        [Parameter(Mandatory = $true)]
        [AllowNull()]
        $State
    )

    if ($State -and $State.PSObject.Properties.Name -contains "ProfileStates") {
        return @($State.ProfileStates |
            Where-Object {
                -not [string]::IsNullOrWhiteSpace([string]$_.Name) -and
                -not [string]::IsNullOrWhiteSpace([string]$_.OutboundAction)
            } |
            ForEach-Object {
                [pscustomobject]@{
                    Name = [string]$_.Name
                    OutboundAction = [string]$_.OutboundAction
                    Enabled = [string]$_.Enabled
                }
            })
    }

    $legacyStates = @()

    foreach ($entry in @(
        @{ Name = "Domain";  Action = $State.DomainOutbound },
        @{ Name = "Private"; Action = $State.PrivateOutbound },
        @{ Name = "Public";  Action = $State.PublicOutbound }
    )) {
        if (-not [string]::IsNullOrWhiteSpace([string]$entry.Action)) {
            $legacyStates += [pscustomobject]@{
                Name = [string]$entry.Name
                OutboundAction = [string]$entry.Action
            }
        }
    }

    return $legacyStates
}

function Invoke-MultihopFirewallTransaction {
    param([Parameter(Mandatory = $true)][scriptblock]$Operation)
    $mutex = [Threading.Mutex]::new($false, 'Global\WireGuardMultihop.FirewallTransaction')
    $owned = $false
    try {
        try { $owned = $mutex.WaitOne(15000) }
        catch [Threading.AbandonedMutexException] { $owned = $true }
        if (-not $owned) { throw 'MULTIHOP_BUSY: Başka bir bağlantı/kurtarma işlemi devam ediyor.' }
        & $Operation
    }
    finally { if ($owned) { $mutex.ReleaseMutex() }; $mutex.Dispose() }
}

function Get-MultihopRecoveryState {
    param([Parameter(Mandatory = $true)][string]$StatePath)
    foreach ($candidate in @($StatePath, "$StatePath.recovery")) {
        if (-not (Test-Path -LiteralPath $candidate -PathType Leaf)) { continue }
        try {
            $state = Get-Content -LiteralPath $candidate -Raw -Encoding UTF8 -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
            $profiles = @(Get-MultihopProfileStatesFromKillSwitchState -State $state)
            if ($profiles.Count -eq 0 -or @($profiles | Where-Object { $_.Name -notin @('Domain','Private','Public') -or $_.OutboundAction -notin @('Allow','Block','NotConfigured') }).Count -gt 0) {
                throw 'Kurtarma kaydı geçersiz.'
            }
            foreach ($entry in @($state.ServiceStates)) {
                if ($entry -and ($entry.Name -ne 'SharedAccess' -or $entry.WasRunning -isnot [bool])) { throw 'Hizmet kurtarma kaydı geçersiz.' }
            }
            return $state
        }
        catch { continue }
    }
    throw 'Geçerli kurtarma kaydı yok. Yeni ağ engeli oluşturulmadı.'
}

function Enter-MultihopApplicationInstance {
    if ($script:ApplicationMutex) { return $true }
    $mutex = [Threading.Mutex]::new($false, 'Global\WireGuardMultihop.Application')
    $owned = $false
    try { $owned = $mutex.WaitOne(0) }
    catch [Threading.AbandonedMutexException] { $owned = $true }
    if (-not $owned) { $mutex.Dispose(); return $false }
    $script:ApplicationMutex = $mutex
    return $true
}

function Exit-MultihopApplicationInstance {
    if ($script:ApplicationMutex) {
        $script:ApplicationMutex.ReleaseMutex(); $script:ApplicationMutex.Dispose()
        $script:ApplicationMutex = $null
    }
}

function Test-MultihopOtherApplicationProcess {
    foreach ($process in [Diagnostics.Process]::GetProcesses()) {
        try {
            if ($process.Id -ne $PID -and ($process.ProcessName -eq 'Multihop' -or $process.MainWindowTitle -eq 'WireGuard Multihop')) { return $true }
        }
        catch { continue }
        finally { $process.Dispose() }
    }
    return $false
}

function Resolve-MultihopMainEndpointAddress {
    param([Parameter(Mandatory = $true)][string]$HostName)
    # Bootstrap hostname resolution precedes firewall activation, as with native WireGuard.
    $address = Resolve-MultihopIPv4Address -HostName $HostName
    if (-not (Test-MultihopIPv4Address $address)) { throw 'Main endpoint IPv4 olarak çözümlenemedi.' }
    return $address
}

function Assert-MultihopFullTunnelRoutes {
    param([Parameter(Mandatory = $true)][string]$InterfaceAlias)
    $routes = @(Get-NetRoute -AddressFamily IPv4 -InterfaceAlias $InterfaceAlias -PolicyStore ActiveStore -ErrorAction Stop)
    foreach ($prefix in @('0.0.0.0/1', '128.0.0.0/1')) {
        if (@($routes | Where-Object { $_.InterfaceAlias -eq $InterfaceAlias -and $_.DestinationPrefix -eq $prefix }).Count -eq 0) {
            throw "Full tunnel rotası eksik: $prefix -> $InterfaceAlias. Bağlantı doğrulanmadı."
        }
    }
}


function Get-MultihopFirewallRuleFingerprint {
    param($Rule)
    $port = Get-NetFirewallPortFilter -AssociatedNetFirewallRule $Rule -ErrorAction Stop
    $address = Get-NetFirewallAddressFilter -AssociatedNetFirewallRule $Rule -ErrorAction Stop
    $application = Get-NetFirewallApplicationFilter -AssociatedNetFirewallRule $Rule -ErrorAction Stop
    $interface = Get-NetFirewallInterfaceFilter -AssociatedNetFirewallRule $Rule -ErrorAction Stop
    $service = Get-NetFirewallServiceFilter -AssociatedNetFirewallRule $Rule -ErrorAction Stop
    return ([ordered]@{
        Direction = [string]$Rule.Direction; Action = [string]$Rule.Action; Enabled = [string]$Rule.Enabled
        Profile = [string]$Rule.Profile; Protocol = [string]$port.Protocol
        LocalPort = (@($port.LocalPort) | Sort-Object) -join ','; RemotePort = (@($port.RemotePort) | Sort-Object) -join ','
        LocalAddress = (@($address.LocalAddress) | Sort-Object) -join ','; RemoteAddress = (@($address.RemoteAddress) | Sort-Object) -join ','
        Program = [string]$application.Program; InterfaceAlias = (@($interface.InterfaceAlias) | Sort-Object) -join ','
        Service = [string]$service.Service
    } | ConvertTo-Json -Compress)
}

function Test-MultihopSharingAllowance {
    param($Rule)
    if ([string]$Rule.PolicyStoreSourceType -ne 'Dynamic') { return $false }
    $service = Get-NetFirewallServiceFilter -AssociatedNetFirewallRule $Rule -ErrorAction Stop
    $application = Get-NetFirewallApplicationFilter -AssociatedNetFirewallRule $Rule -ErrorAction Stop
    $security = Get-NetFirewallSecurityFilter -AssociatedNetFirewallRule $Rule -ErrorAction Stop
    return [string]$service.Service -eq 'SharedAccess' -and
        [string]$application.Program -eq (Join-Path $env:SystemRoot 'System32\svchost.exe') -and
        [string]$security.OverrideBlockRules -eq 'False'
}

function Set-MultihopRecoveryServiceRunning {
    param([string]$Name, [bool]$Running)
    if ($Name -ne 'SharedAccess') { throw 'Kurtarma kaydında desteklenmeyen hizmet var.' }
    $controller = Get-Service -Name $Name -ErrorAction Stop
    try {
        $target = if ($Running) { [System.ServiceProcess.ServiceControllerStatus]::Running } else { [System.ServiceProcess.ServiceControllerStatus]::Stopped }
        if ($controller.Status -eq $target) { return }
        if ($Running) { $controller.Start() }
        else { $controller.Stop() }
        $controller.WaitForStatus($target, [TimeSpan]::FromSeconds(10))
    }
    finally { if ($controller -is [IDisposable]) { $controller.Dispose() } }
}

function Assert-MultihopFirewallCoverage {
    param([switch]$RequireBlock)
    foreach ($name in @('Domain', 'Private', 'Public')) {
        $profile = Get-NetFirewallProfile -Name $name -PolicyStore ActiveStore -ErrorAction Stop
        # An enabled profile can still exclude a physical adapter from ALL rules.
        if (-not $profile -or $profile.PSObject.Properties.Name -notcontains 'DisabledInterfaceAliases' -or
            @($profile.DisabledInterfaceAliases | Where-Object { -not [string]::IsNullOrWhiteSpace($_) }).Count -gt 0 -or
            [string]$profile.AllowLocalFirewallRules -eq 'False') {
            throw "Firewall kapsamı eksik ($name). Ağ bağdaştırıcısı istisnalarını ve yerel kural ilkesini kontrol edin."
        }
        if ($RequireBlock -and ([string]$profile.Enabled -ne 'True' -or [string]$profile.DefaultOutboundAction -ne 'Block')) {
            throw "Etkin firewall politikasi korumayi uygulamiyor: $name"
        }
    }
}

function Get-MultihopInterfaceLuid {
    param(
        [string]$InterfaceAlias = '',
        [int]$InterfaceIndex = 0,
        [int]$TimeoutMilliseconds = 3000
    )
    if ($InterfaceIndex -le 0 -and [string]::IsNullOrWhiteSpace($InterfaceAlias)) {
        throw 'Arayüz LUID çözümlemek için InterfaceIndex veya InterfaceAlias gereklidir.'
    }
    $deadline = [DateTime]::UtcNow.AddMilliseconds([math]::Max(0, $TimeoutMilliseconds))
    $lastError = $null
    while ($true) {
        if ($InterfaceIndex -gt 0) {
            try { return [MultihopWfpGuard]::GetInterfaceLuidByIndex($InterfaceIndex) }
            catch { $lastError = $_.Exception }
        }
        if (-not [string]::IsNullOrWhiteSpace($InterfaceAlias)) {
            try { return [MultihopWfpGuard]::GetInterfaceLuidByAlias($InterfaceAlias) }
            catch { $lastError = $_.Exception }
        }
        if ([DateTime]::UtcNow -ge $deadline) {
            if ($lastError) { throw $lastError }
            throw "Arayüz LUID çözümlenemedi: $InterfaceAlias ($InterfaceIndex)"
        }
        if ($script:ConnectionCancelSignal -and $script:ConnectionCancelSignal.IsSet) {
            throw [OperationCanceledException]::new('Bağlantı kullanıcı tarafından iptal edildi.')
        }
        Start-Sleep -Milliseconds 100
    }
}

function Get-MultihopLoopbackLuid {
    return [MultihopWfpGuard]::GetLoopbackLuid()
}

function Get-MultihopPhysicalDhcpServers {
    param(
        [int]$InterfaceIndex = 0,
        [string]$NextHop = ''
    )
    $servers = New-Object 'System.Collections.Generic.List[string]'
    if ($InterfaceIndex -gt 0) {
        try {
            foreach ($nic in [System.Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces()) {
                try {
                    $props = $nic.GetIPProperties()
                    $v4 = $props.GetIPv4Properties()
                    if ($null -eq $v4 -or $v4.Index -ne $InterfaceIndex) { continue }
                    foreach ($addr in $props.DhcpServerAddresses) {
                        if ($addr.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork) {
                            $text = $addr.ToString()
                            if ((Test-MultihopIPv4Address $text) -and -not $servers.Contains($text)) {
                                $servers.Add($text)
                            }
                        }
                    }
                    break
                }
                catch { continue }
            }
        }
        catch { }
    }
    if (-not [string]::IsNullOrWhiteSpace($NextHop) -and (Test-MultihopIPv4Address $NextHop) -and -not $servers.Contains($NextHop)) {
        $servers.Add($NextHop)
    }
    return @($servers)
}

function Get-MultihopPhysicalUpstreamInfo {
    param(
        [string]$InterfaceAlias = '',
        [int]$InterfaceIndex = 0,
        [string]$NextHop = '',
        [string]$IPv4Address = ''
    )
    $route = $null
    if ([string]::IsNullOrWhiteSpace($InterfaceAlias) -or $InterfaceIndex -le 0) {
        $route = Get-MultihopBestPhysicalIPv4DefaultRoute
        if ([string]::IsNullOrWhiteSpace($InterfaceAlias)) { $InterfaceAlias = [string]$route.InterfaceAlias }
        if ($InterfaceIndex -le 0) { $InterfaceIndex = [int]$route.InterfaceIndex }
        if ([string]::IsNullOrWhiteSpace($NextHop)) { $NextHop = [string]$route.NextHop }
    }
    if ([string]::IsNullOrWhiteSpace($IPv4Address)) {
        try {
            $addr = Get-NetIPAddress -InterfaceIndex $InterfaceIndex -AddressFamily IPv4 -ErrorAction Stop |
                Where-Object { $_.AddressState -eq 'Preferred' -and -not $_.SkipAsSource } | Select-Object -First 1
            if ($addr -and (Test-MultihopIPv4Address ([string]$addr.IPAddress))) {
                $IPv4Address = [string]$addr.IPAddress
            }
        }
        catch { }
    }
    $luid = Get-MultihopInterfaceLuid -InterfaceAlias $InterfaceAlias -InterfaceIndex $InterfaceIndex
    $dhcpServers = @(Get-MultihopPhysicalDhcpServers -InterfaceIndex $InterfaceIndex -NextHop $NextHop)
    return [pscustomobject]@{
        InterfaceAlias = $InterfaceAlias
        InterfaceIndex = $InterfaceIndex
        InterfaceLuid = [string]$luid
        IPv4Address = $IPv4Address
        NextHop = $NextHop
        DhcpServers = @($dhcpServers)
        DefaultRoute = $route
    }
}

function Invoke-MultihopWfpApply {
    param([Parameter(Mandatory = $true)][MultihopWfpPolicy]$Policy)
    return [MultihopWfpGuard]::ApplyPolicy($Policy)
}

function Invoke-MultihopWfpLockdown {
    return [MultihopWfpGuard]::EnableLockdown()
}

function Invoke-MultihopWfpRemoveAll {
    [MultihopWfpGuard]::RemoveAll()
}

function Get-MultihopWfpInspection {
    return [MultihopWfpGuard]::Inspect()
}

function Test-MultihopWfpOrphan {
    $info = Get-MultihopWfpInspection
    return [bool]($info -and ($info.ProviderPresent -or $info.SubLayerPresent -or $info.FilterCount -gt 0))
}

function ConvertTo-MultihopWfpPolicyObject {
    param($State)
    $wp = $State.WfpPolicy
    if (-not $wp) { throw 'Kill switch durumunda WFP çekirdek politikası eksik.' }
    $policy = New-Object MultihopWfpPolicy
    $policy.SessionId = [string]$State.SessionId
    $policy.Mode = if ($wp.Mode) { [string]$wp.Mode } else { 'Multihop' }
    $policy.LoopbackLuid = if ($wp.LoopbackLuid) { [uint64]::Parse([string]$wp.LoopbackLuid) } else { [uint64](Get-MultihopLoopbackLuid) }
    $policy.PhysicalLuid = if ($wp.PhysicalLuid) { [uint64]::Parse([string]$wp.PhysicalLuid) } else { [uint64]0 }
    $policy.PhysicalIPv4 = [string]$wp.PhysicalIPv4
    $policy.PhysicalDhcpServers = [string[]]@($wp.PhysicalDhcpServers | Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_) })
    $policy.AllowPhysicalDhcp = [bool]$wp.AllowPhysicalDhcp
    $policy.SvchostPath = if ($wp.SvchostPath) { [string]$wp.SvchostPath } else { Join-Path $env:SystemRoot 'System32\svchost.exe' }
    $policy.MainEndpointIPv4 = [string]$wp.MainEndpointIPv4
    $policy.MainEndpointPort = if ($wp.MainEndpointPort) { [int]$wp.MainEndpointPort } else { 0 }
    $policy.WireGuardPath = [string]$wp.WireGuardPath
    $policy.BootstrapDnsLuid = if ($wp.BootstrapDnsLuid) { [uint64]::Parse([string]$wp.BootstrapDnsLuid) } else { [uint64]0 }
    $policy.BootstrapDnsServers = [string[]]@($wp.BootstrapDnsServers | Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_) })
    $relays = New-Object 'System.Collections.Generic.List[MultihopWfpRelaySpec]'
    foreach ($r in @($wp.Relays)) {
        if (-not $r) { continue }
        $spec = New-Object MultihopWfpRelaySpec
        $spec.Name = [string]$r.Name
        $spec.UpstreamInterfaceLuid = [uint64]::Parse([string]$r.UpstreamInterfaceLuid)
        $spec.LocalAddress = [string]$r.LocalAddress
        $spec.LocalPort = if ($r.LocalPort) { [int]$r.LocalPort } else { 0 }
        $spec.RemoteAddress = [string]$r.RemoteAddress
        $spec.RemotePort = [int]$r.RemotePort
        $spec.ProgramPath = [string]$r.ProgramPath
        $relays.Add($spec)
    }
    $policy.Relays = $relays.ToArray()
    $policy.ExitTunnelLuid = if ($wp.ExitTunnelLuid) { [uint64]::Parse([string]$wp.ExitTunnelLuid) } else { [uint64]0 }
    $policy.ExitMtuProbeLuid = if ($wp.ExitMtuProbeLuid) { [uint64]::Parse([string]$wp.ExitMtuProbeLuid) } else { [uint64]0 }
    $policy.ExitMtuProbeProgram = [string]$wp.ExitMtuProbeProgram
    $policy.TorUpstreamLuid = if ($wp.TorUpstreamLuid) { [uint64]::Parse([string]$wp.TorUpstreamLuid) } else { [uint64]0 }
    $policy.TorUpstreamLocalIPv4 = [string]$wp.TorUpstreamLocalIPv4
    $policy.TorUpstreamProgram = [string]$wp.TorUpstreamProgram
    $policy.TorTunLuid = if ($wp.TorTunLuid) { [uint64]::Parse([string]$wp.TorTunLuid) } else { [uint64]0 }
    return $policy
}

function Sync-MultihopWfpKillSwitchCore {
    param([Parameter(Mandatory = $true)][string]$StatePath)
    $state = Get-Content -LiteralPath $StatePath -Raw -ErrorAction Stop | ConvertFrom-Json
    $policy = ConvertTo-MultihopWfpPolicyObject -State $state
    $applied = Invoke-MultihopWfpApply -Policy $policy
    $state | Add-Member -NotePropertyName WfpFilterCount -NotePropertyValue ([int]$applied.FilterCount) -Force
    $state | Add-Member -NotePropertyName WfpFingerprint -NotePropertyValue ([string]$applied.Fingerprint) -Force
    Save-MultihopKillSwitchState -StatePath $StatePath -State $state
    return $applied
}

function Assert-MultihopWfpPolicyCore {
    param([Parameter(Mandatory = $true)][string]$StatePath, $State)
    if (-not $State) { $State = Get-MultihopRecoveryState -StatePath $StatePath }
    if (-not $State.WfpFingerprint -or [int]$State.WfpFilterCount -lt [MultihopWfpGuard]::GetAllLayerCount()) {
        throw 'WFP çekirdek koruma kaydı eksik; çoklu ağ kartı izolasyonu doğrulanamadı.'
    }
    $live = Get-MultihopWfpInspection
    if (-not $live -or -not $live.ProviderPresent -or -not $live.SubLayerPresent) {
        throw 'WFP çekirdek kill switch alt katmanı etkin değil.'
    }
    if ([int]$live.SubLayerWeight -ne 65535) {
        throw 'WFP çekirdek alt katman önceliği değişmiş.'
    }
    if ([int]$live.DisabledFilterCount -gt 0 -or [int]$live.ForeignSubLayerFilterCount -gt 0) {
        throw 'WFP çekirdek filtrelerinden biri devre dışı bırakılmış veya değiştirilmiş.'
    }
    if ([int]$live.DefaultBlockLayerCount -lt [MultihopWfpGuard]::GetAllLayerCount()) {
        throw 'WFP çekirdek varsayılan-engelleme kapsamı tüm IPv4/IPv6 katmanlarını örtmüyor.'
    }
    if ([int]$live.FilterCount -ne [int]$State.WfpFilterCount -or [string]$live.Fingerprint -cne [string]$State.WfpFingerprint) {
        throw 'WFP çekirdek kill switch filtre bütünlüğü bozuldu.'
    }
    return $true
}

function Assert-MultihopKillSwitchPolicyCore {
    param([Parameter(Mandatory = $true)][string]$StatePath)
    $state = Get-MultihopRecoveryState -StatePath $StatePath
    if ($state.Phase -in @('Restoring','Completed')) { throw 'MULTIHOP_RESTORING: Bağlantı koruması geri yükleniyor.' }
    if ($state.Version -ne 2) { throw 'Eski kill switch kaydi; once Baglantiyi Kes kullanin.' }
    foreach ($name in @('BFE', 'MpsSvc')) {
        $service = Get-Service -Name $name -ErrorAction Stop
        if ([string]$service.Status -ne 'Running') { throw "Firewall hizmeti çalışmıyor: $name" }
    }
    Assert-MultihopFirewallCoverage -RequireBlock
    $prefix = Get-MultihopKillSwitchRulePrefix
    # A recovery baseline contains no live rule scopes and cannot prove protection.
    foreach ($suffix in @('Block IPv6', 'Block Internet Sharing', 'Allow Loopback', 'Allow DHCP')) {
        if ("$prefix - $suffix" -notin @($state.RequiredRuleNames)) { throw "Eksik firewall kaydı: $suffix" }
    }
    foreach ($name in $state.AllowedRuleNames) {
        if ($name -notin @($state.RequiredRuleNames)) { throw "Kapsamı denetlenemeyen firewall izni: $name" }
    }
    $rules = @(Get-NetFirewallRule -PolicyStore ActiveStore -ErrorAction Stop)
    # Index this audit's live snapshot once. Duplicate active names must still fail.
    $required = @{}
    foreach ($name in $state.RequiredRuleNames) { $required[$name] = @() }
    $unexpected = foreach ($rule in $rules) {
        if ([string]$rule.Enabled -ne 'True') { continue }
        $name = [string]$rule.Name
        if ($required.ContainsKey($name)) { $required[$name] += $rule }
        if ([string]$rule.Direction -eq 'Outbound' -and [string]$rule.Action -eq 'Allow' -and
            $name -notin @($state.AllowedRuleNames)) { $rule }
    }
    $sharingBlockName = "$(Get-MultihopKillSwitchRulePrefix) - Block Internet Sharing"
    $sharingBlockVerified = $false
    foreach ($name in @($state.RequiredRuleNames)) {
        $rule = $required[$name]
        if ($rule.Count -ne 1) { throw "Gerekli koruma kuralı etkin değil: $name" }
        $expected = @($state.RuleFingerprints | Where-Object { $_.Name -eq $name })
        if ($expected.Count -ne 1 -or (Get-MultihopFirewallRuleFingerprint $rule[0]) -cne [string]$expected[0].Fingerprint) {
            throw "Koruma kuralının etkin kapsamı değişti: $name"
        }
        if ($name -eq $sharingBlockName -and [string]$rule[0].Action -eq 'Block') { $sharingBlockVerified = $true }
    }
    foreach ($rule in $unexpected) {
        # Dynamic ICS allow rules are covered by our required, audited service block.
        # Bypass rules and unrelated services never qualify for this exception.
        if (-not $sharingBlockVerified -or -not (Test-MultihopSharingAllowance $rule)) {
            throw 'Tünel dışı trafiğe izin verebilecek etkin firewall kuralı bulundu.'
        }
    }
    Assert-MultihopWfpPolicyCore -StatePath $StatePath -State $state | Out-Null
    return $true
}

function Save-MultihopKillSwitchStateCore {
    param([string]$StatePath, $State)
    # Keep the previous recovery journal intact if serialization/write fails.
    $absolutePath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($StatePath)
    $temporaryPath = "$absolutePath.$([guid]::NewGuid().ToString('N')).tmp"
    try {
        $State | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $temporaryPath -Encoding UTF8 -ErrorAction Stop
        if (Test-Path -LiteralPath $absolutePath) { [IO.File]::Replace($temporaryPath, $absolutePath, [System.Management.Automation.Language.NullString]::Value) }
        else { [IO.File]::Move($temporaryPath, $absolutePath) }
    }
    finally { if (Test-Path -LiteralPath $temporaryPath) { Remove-Item -LiteralPath $temporaryPath -Force -ErrorAction Stop } }
}

function Add-MultihopKillSwitchRuleCore {
    param([string]$StatePath, [string]$Suffix, [hashtable]$Parameters)
    if ($script:ConnectionOperation) { Add-MultihopLog "Firewall kuralı hazırlanıyor: $Suffix" }
    $state = Get-Content -LiteralPath $StatePath -Raw -ErrorAction Stop | ConvertFrom-Json
    $name = "$(Get-MultihopKillSwitchRulePrefix) - $Suffix"
    if ($name -in @($state.RequiredRuleNames)) { throw "Koruma kuralı zaten kayıtlı: $name" }
    $direction = if ($Parameters.ContainsKey('Direction')) { [string]$Parameters['Direction'] } else { 'Outbound' }
    $ruleParams = @{}
    foreach ($k in $Parameters.Keys) {
        if ($k -ne 'Direction') { $ruleParams[$k] = $Parameters[$k] }
    }
    # Journal the rule before mutation, including partially completed setup.
    $state.RequiredRuleNames = @($state.RequiredRuleNames) + @($name)
    if ($ruleParams.Action -eq 'Allow' -and $direction -eq 'Outbound') { $state.AllowedRuleNames = @($state.AllowedRuleNames) + @($name) }
    Save-MultihopKillSwitchState -StatePath $StatePath -State $state
    New-NetFirewallRule -Name $name -DisplayName $name -Direction $direction -Profile Any -Enabled True @ruleParams -ErrorAction Stop | Out-Null
    $rule = Get-NetFirewallRule -Name $name -PolicyStore PersistentStore -ErrorAction Stop
    $state.RuleFingerprints = @($state.RuleFingerprints) + @([pscustomobject]@{
        Name = $name; Fingerprint = (Get-MultihopFirewallRuleFingerprint $rule)
    })
    $syncWfp = $false
    if ($Suffix -eq 'Exit MTU probe' -and $state.WfpPolicy) {
        $probeAlias = [string](@($ruleParams['InterfaceAlias']) | Select-Object -First 1)
        $probeLuid = Get-MultihopInterfaceLuid -InterfaceAlias $probeAlias
        $state.WfpPolicy | Add-Member -NotePropertyName ExitMtuProbeLuid -NotePropertyValue ([string]$probeLuid) -Force
        $state.WfpPolicy | Add-Member -NotePropertyName ExitMtuProbeProgram -NotePropertyValue ([string]$ruleParams['Program']) -Force
        $syncWfp = $true
    }
    Save-MultihopKillSwitchState -StatePath $StatePath -State $state
    if ($syncWfp) { Sync-MultihopWfpKillSwitchCore -StatePath $StatePath | Out-Null }
}

function Remove-MultihopKillSwitchRuleCore {
    param([string]$StatePath, [string]$Suffix)
    $name = "$(Get-MultihopKillSwitchRulePrefix) - $Suffix"
    Get-NetFirewallRule -Name $name -PolicyStore PersistentStore -ErrorAction Stop |
        Remove-NetFirewallRule -ErrorAction Stop
    $state = Get-Content -LiteralPath $StatePath -Raw -ErrorAction Stop | ConvertFrom-Json
    $state.RequiredRuleNames = @($state.RequiredRuleNames | Where-Object { $_ -ne $name })
    $state.AllowedRuleNames = @($state.AllowedRuleNames | Where-Object { $_ -ne $name })
    $state.RuleFingerprints = @($state.RuleFingerprints | Where-Object { $_.Name -ne $name })
    $syncWfp = $false
    if ($state.WfpPolicy) {
        if ($Suffix -like 'Bootstrap DNS*') {
            $remainingBootstrap = @($state.RequiredRuleNames | Where-Object { $_ -like '* - Bootstrap DNS*' })
            if ($remainingBootstrap.Count -eq 0 -and $state.WfpPolicy.BootstrapDnsLuid) {
                $state.WfpPolicy.BootstrapDnsLuid = ''
                $state.WfpPolicy.BootstrapDnsServers = @()
                $syncWfp = $true
            }
        }
        elseif ($Suffix -eq 'Exit MTU probe' -and $state.WfpPolicy.ExitMtuProbeLuid) {
            $state.WfpPolicy.ExitMtuProbeLuid = ''
            $state.WfpPolicy.ExitMtuProbeProgram = ''
            $syncWfp = $true
        }
        elseif ($Suffix -eq 'Allow Exit Tunnel' -and $state.WfpPolicy.ExitTunnelLuid) {
            $state.WfpPolicy.ExitTunnelLuid = ''
            $syncWfp = $true
        }
    }
    Save-MultihopKillSwitchState -StatePath $StatePath -State $state
    if ($syncWfp) { Sync-MultihopWfpKillSwitchCore -StatePath $StatePath | Out-Null }
}

function Enable-MultihopKillSwitchLockdownCore {
    param([string]$StatePath)
    $state = Get-MultihopRecoveryState -StatePath $StatePath
    if ($state.Version -ne 2 -or @($state.ProfileStates).Count -ne 3 -or $state.Phase -eq 'Completed') {
        throw 'Geçerli etkin kurtarma kaydı yok; yeni ağ engeli oluşturulmadı.'
    }
    # Kernel WFP Weight-15 Lockdown seals ALL 14 IPv4/IPv6 layers across EVERY adapter immediately.
    Invoke-MultihopWfpLockdown | Out-Null
    # Persistent explicit block covers BOTH IP families during partial setup/recovery.
    $name = "$(Get-MultihopKillSwitchRulePrefix) - Lockdown"
    if (-not (Get-NetFirewallRule -Name $name -ErrorAction SilentlyContinue)) {
        New-NetFirewallRule -Name $name -DisplayName $name -Direction Outbound -Action Block `
            -RemoteAddress Any -Protocol Any -Profile Any -Enabled True -ErrorAction Stop | Out-Null
    }
    else {
        Set-NetFirewallRule -Name $name -Direction Outbound -Action Block -Enabled True -Profile Any `
            -Protocol Any -LocalAddress Any -RemoteAddress Any -LocalPort Any -RemotePort Any `
            -Program Any -Service Any -InterfaceAlias Any -ErrorAction Stop | Out-Null
    }
    foreach ($profile in @('Domain', 'Private', 'Public')) {
        Set-NetFirewallProfile -Name $profile -Enabled True -DefaultOutboundAction Block -ErrorAction Stop
    }
}

function Add-MultihopOutsideTunnelBlocks {
    param(
        [string]$StatePath,
        [string]$MainEndpointIPv4Address,
        [string]$PinnedUpstreamAlias = ''
    )
    # An ordinary allow added between audits overrides the profile default.
    # Explicit blocks continue to win on the adapters present before setup.
    $outside = @(Get-NetIPInterface -AddressFamily IPv4 -ErrorAction Stop |
        Where-Object { $_.InterfaceIndex -ne 1 -and $_.InterfaceAlias -notin @('Main','Middle','Exit','Main.dns','TorTun') } |
        Select-Object -ExpandProperty InterfaceAlias -Unique)
    if (-not $outside.Count) { throw 'Tünel dışındaki ağ bağdaştırıcıları belirlenemedi.' }
    $udpTargets = @('Any')
    if ($MainEndpointIPv4Address) {
        Add-MultihopKillSwitchRule -StatePath $StatePath -Suffix 'Block Outside TCP' -Parameters @{
            Action = 'Block'; Protocol = 'TCP'; InterfaceAlias = $outside
        }
        # Keep the one WireGuard server outside this block even if it uses
        # UDP 53 or 443. The allow rule still requires its exact port and EXE.
        $octets = ([ipaddress]$MainEndpointIPv4Address).GetAddressBytes()
        [array]::Reverse($octets)
        $number = [long][BitConverter]::ToUInt32($octets, 0)
        if ($number -eq 0 -or $number -eq [uint32]::MaxValue) { throw 'Geçersiz Main sunucu adresi.' }
        $lower = [BitConverter]::GetBytes([uint32]($number - 1))
        $upper = [BitConverter]::GetBytes([uint32]($number + 1))
        [array]::Reverse($lower)
        [array]::Reverse($upper)
        $udpTargets = @("0.0.0.0-$([ipaddress]::new($lower))", "$([ipaddress]::new($upper))-255.255.255.255")
    }
    # DHCP renewals need UDP 67 on the pinned physical upstream.
    Add-MultihopKillSwitchRule -StatePath $StatePath -Suffix 'Block Outside UDP' -Parameters @{
        Action = 'Block'; Protocol = 'UDP'; InterfaceAlias = $outside
        RemotePort = @('0-66', '68-65535'); RemoteAddress = $udpTargets
    }
    Add-MultihopKillSwitchRule -StatePath $StatePath -Suffix 'Block Outside ICMP' -Parameters @{
        Action = 'Block'; Protocol = 'ICMPv4'; InterfaceAlias = $outside
    }
    # Seal EVERY other existing non-upstream network adapter (Wi-Fi, Hyper-V vEthernet,
    # secondary NICs, other VPNs, etc.) for ALL protocols (TCP/UDP/ICMP/DHCP/IGMP/raw)
    # in BOTH outbound and inbound directions. Kernel WFP seals future hot-plugged NICs too.
    if (-not [string]::IsNullOrWhiteSpace($PinnedUpstreamAlias)) {
        $nonUpstream = @($outside | Where-Object { -not [string]::Equals([string]$_, $PinnedUpstreamAlias, [StringComparison]::OrdinalIgnoreCase) })
        if ($nonUpstream.Count -gt 0) {
            Add-MultihopKillSwitchRule -StatePath $StatePath -Suffix 'Block Non-Upstream Adapters' -Parameters @{
                Direction = 'Outbound'; Action = 'Block'; Protocol = 'Any'; RemoteAddress = 'Any'; InterfaceAlias = $nonUpstream
            }
            Add-MultihopKillSwitchRule -StatePath $StatePath -Suffix 'Block Non-Upstream Adapters Inbound' -Parameters @{
                Direction = 'Inbound'; Action = 'Block'; Protocol = 'Any'; RemoteAddress = 'Any'; InterfaceAlias = $nonUpstream
            }
        }
    }
}

function Enable-MultihopKillSwitchCore {
    param(
        [Parameter(Mandatory = $true)][string]$MainEndpointIPv4Address,
        [Parameter(Mandatory = $true)][string]$StatePath,
        [ValidateRange(1, 65535)][int]$MainEndpointPort = 51820,
        [string]$WireGuardPath = $script:settings['WireGuardExe'],
        [AllowEmptyCollection()][string[]]$ProfileNames = @(),
        [guid]$SessionId = [guid]::NewGuid(),
        [string]$PhysicalInterfaceAlias = '',
        [int]$PhysicalInterfaceIndex = 0,
        [string]$PhysicalNextHop = ''
    )
    if (-not (Test-MultihopIPv4Address $MainEndpointIPv4Address)) { throw 'Main endpoint sayisal IPv4 olmali.' }
    # ProfileNames remains accepted for callers; strict protection always covers all profiles.
    if ($ProfileNames.Count -gt 0) { Resolve-MultihopFirewallProfileNames $ProfileNames | Out-Null }
    $rulePrefix = Get-MultihopKillSwitchRulePrefix
    if ((Test-Path -LiteralPath $StatePath) -or (Test-Path -LiteralPath "$StatePath.recovery")) { throw 'Önceki koruma kaydı mevcut. Önce Bağlantıyı Kes kullanın.' }
    if ($script:ConnectionOperation) { Add-MultihopLog 'Firewall mevcut kuralları ve profil ayarları okunuyor...' }
    $persistentRules = @(Get-NetFirewallRule -PolicyStore PersistentStore -ErrorAction Stop)
    $stale = @($persistentRules | Where-Object { $_.DisplayName -like "$rulePrefix - *" })
    if ($stale.Count -gt 0 -or (Test-MultihopWfpOrphan)) { throw 'Kurtarma kaydı olmadan koruma kuralları mevcut; otomatik olarak kaldırılmadı.' }
    Assert-MultihopFirewallCoverage
    $profiles = @(Get-MultihopFirewallProfileStates -ProfileNames @('Domain', 'Private', 'Public'))
    $allowRules = @($persistentRules | Where-Object {
        [string]$_.Enabled -eq 'True' -and [string]$_.Direction -eq 'Outbound' -and [string]$_.Action -eq 'Allow'
    })
    $localNames = @($allowRules.Name)
    $managedAllows = @(Get-NetFirewallRule -PolicyStore ActiveStore -ErrorAction Stop | Where-Object {
        [string]$_.Enabled -eq 'True' -and [string]$_.Direction -eq 'Outbound' -and
        [string]$_.Action -eq 'Allow' -and [string]$_.Name -notin $localNames
    })
    foreach ($rule in $managedAllows) {
        if (-not (Test-MultihopSharingAllowance $rule)) {
            throw "Etkin yönetilen firewall izni güvenli engellenemiyor: $($rule.DisplayName) [$($rule.Name)]. Ağ ayarları değiştirilmedi."
        }
    }
    $physical = Get-MultihopPhysicalUpstreamInfo -InterfaceAlias $PhysicalInterfaceAlias -InterfaceIndex $PhysicalInterfaceIndex -NextHop $PhysicalNextHop
    $loopbackLuid = [string](Get-MultihopLoopbackLuid)
    $svchostPath = Join-Path $env:SystemRoot 'System32\svchost.exe'
    $directory = Split-Path -Parent $StatePath
    if ($directory -and -not (Test-Path -LiteralPath $directory)) { New-Item -ItemType Directory -Path $directory -Force -ErrorAction Stop | Out-Null }
    $state = [pscustomobject]@{
        Version = 2; Mode = 'Multihop'; MainEndpointIPv4 = $MainEndpointIPv4Address; MainEndpointPort = $MainEndpointPort
        PhysicalInterfaceAlias = $physical.InterfaceAlias; PhysicalInterfaceIndex = [int]$physical.InterfaceIndex; PhysicalInterfaceLuid = [string]$physical.InterfaceLuid
        SessionId = $SessionId.ToString('N'); Phase = 'Preparing'
        ProfileNames = @('Domain', 'Private', 'Public'); ProfileStates = $profiles
        DisabledAllowRuleNames = @($allowRules | Select-Object -ExpandProperty Name)
        AllowedRuleNames = @(); RequiredRuleNames = @(); RuleFingerprints = @()
        WfpFilterCount = 0; WfpFingerprint = ''
        WfpPolicy = [pscustomobject]@{
            Mode = 'Multihop'
            LoopbackLuid = $loopbackLuid
            PhysicalLuid = [string]$physical.InterfaceLuid
            PhysicalIPv4 = [string]$physical.IPv4Address
            PhysicalDhcpServers = @($physical.DhcpServers)
            AllowPhysicalDhcp = $true
            SvchostPath = $svchostPath
            MainEndpointIPv4 = $MainEndpointIPv4Address
            MainEndpointPort = $MainEndpointPort
            WireGuardPath = $WireGuardPath
            BootstrapDnsLuid = ''
            BootstrapDnsServers = @()
            Relays = @()
            ExitTunnelLuid = ''
            ExitMtuProbeLuid = ''
            ExitMtuProbeProgram = ''
            TorUpstreamLuid = ''
            TorUpstreamLocalIPv4 = ''
            TorUpstreamProgram = ''
            TorTunLuid = ''
        }
        # Kept for recovery compatibility with v1.3.1; new sessions change no services.
        ServiceStates = @()
    }
    # Immutable baseline survives loss/corruption of the frequently updated journal.
    $backupPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath("$StatePath.recovery")
    $backupStream = [IO.File]::Open($backupPath, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::Read)
    try {
        $bytes = [Text.Encoding]::UTF8.GetBytes(($state | ConvertTo-Json -Depth 8))
        $backupStream.Write($bytes, 0, $bytes.Length); $backupStream.Flush($true)
    }
    finally { $backupStream.Dispose() }
    Save-MultihopKillSwitchState -StatePath $StatePath -State $state
    try {
        Enable-MultihopKillSwitchLockdown -StatePath $StatePath
        Add-MultihopKillSwitchRule -StatePath $StatePath -Suffix 'Block Internet Sharing' -Parameters @{
            Action = 'Block'; Protocol = 'Any'; RemoteAddress = 'Any'; Service = 'SharedAccess'
            Program = $svchostPath
        }
        Add-MultihopKillSwitchRule -StatePath $StatePath -Suffix 'Block IPv6' -Parameters @{
            Action = 'Block'; Protocol = 'Any'; RemoteAddress = (Get-MultihopIPv6FirewallRemoteAddress)
        }
        if ($allowRules.Count -gt 0) {
            if ($script:ConnectionOperation) { Add-MultihopLog "$($allowRules.Count) mevcut firewall izni toplu olarak geçici kapatılıyor..." }
            Disable-NetFirewallRule -InputObject $allowRules -ErrorAction Stop | Out-Null
        }
        Add-MultihopOutsideTunnelBlocks -StatePath $StatePath -MainEndpointIPv4Address $MainEndpointIPv4Address -PinnedUpstreamAlias $physical.InterfaceAlias
        Add-MultihopKillSwitchRule -StatePath $StatePath -Suffix 'Allow Main Endpoint' -Parameters @{
            Action = 'Allow'; Protocol = 'UDP'; RemoteAddress = $MainEndpointIPv4Address
            RemotePort = $MainEndpointPort; Program = $WireGuardPath; InterfaceAlias = $physical.InterfaceAlias
        }
        Add-MultihopKillSwitchRule -StatePath $StatePath -Suffix 'Allow Loopback' -Parameters @{
            Action = 'Allow'; Protocol = 'Any'; LocalAddress = '127.0.0.0/8'; RemoteAddress = '127.0.0.0/8'
        }
        Add-MultihopKillSwitchRule -StatePath $StatePath -Suffix 'Allow DHCP' -Parameters @{
            Action = 'Allow'; Protocol = 'UDP'; LocalPort = 68; RemotePort = 67
            InterfaceAlias = $physical.InterfaceAlias; Program = $svchostPath; Service = 'Dhcp'
        }
        if ($script:ConnectionOperation) { Add-MultihopLog "Çekirdek WFP koruması etkinleştiriliyor (yalnızca $($physical.InterfaceAlias) + tüneller)..." }
        Sync-MultihopWfpKillSwitchCore -StatePath $StatePath | Out-Null
        Assert-MultihopKillSwitchPolicy -StatePath $StatePath | Out-Null
        Get-NetFirewallRule -Name "$rulePrefix - Lockdown" -ErrorAction Stop | Remove-NetFirewallRule -ErrorAction Stop
        $state = Get-MultihopRecoveryState -StatePath $StatePath
        $state.Phase = 'Active'
        Save-MultihopKillSwitchState -StatePath $StatePath -State $state
    }
    catch {
        $failure = $_.Exception.Message
        try { Enable-MultihopKillSwitchLockdown -StatePath $StatePath }
        catch { throw "Kill switch etkinlestirilemedi: $failure; firewall kilitleme de basarisiz: $($_.Exception.Message). Kurtarma kaydi korundu." }
        throw "Kill switch etkinlestirilemedi: $failure"
    }
    return "Kill switch ve çekirdek WFP koruması aktif edildi ($($physical.InterfaceAlias) sabitlendi; diğer tüm ağ kartları, LAN ve IPv6 engelli)."
}

function Enable-MultihopBootstrapDnsCore {
    param([string]$StatePath, [string]$ConfigPath)
    $servers = @(Get-MultihopInterfaceDnsServers -ConfigPath $ConfigPath)
    if ($servers.Count -eq 0 -or @($servers | Where-Object { -not (Test-MultihopIPv4Address $_) }).Count -gt 0) {
        throw 'Main DNS hazırlığı için sayısal IPv4 DNS sunucuları gerekli.'
    }
    $tunnelAlias = Get-WireGuardTunnelName $ConfigPath
    $tunnelLuid = [string](Get-MultihopInterfaceLuid -InterfaceAlias $tunnelAlias)
    foreach ($protocol in @('UDP', 'TCP')) {
        Add-MultihopKillSwitchRule -StatePath $StatePath -Suffix "Bootstrap DNS $protocol" -Parameters @{
            Action = 'Allow'; Protocol = $protocol; RemoteAddress = $servers; RemotePort = 53
            InterfaceAlias = $tunnelAlias
            Program = (Join-Path $env:SystemRoot 'System32\svchost.exe'); Service = 'Dnscache'
        }
    }
    # Windows can require DoH with plaintext fallback disabled. Keep encrypted
    # queries scoped to DNS Client, the configured resolver IPs and Main only.
    Add-MultihopKillSwitchRule -StatePath $StatePath -Suffix 'Bootstrap DNS HTTPS' -Parameters @{
        Action = 'Allow'; Protocol = 'TCP'; RemoteAddress = $servers; RemotePort = 443
        InterfaceAlias = $tunnelAlias
        Program = (Join-Path $env:SystemRoot 'System32\svchost.exe'); Service = 'Dnscache'
    }
    $state = Get-Content -LiteralPath $StatePath -Raw -ErrorAction Stop | ConvertFrom-Json
    $state.WfpPolicy.BootstrapDnsLuid = $tunnelLuid
    $state.WfpPolicy.BootstrapDnsServers = @($servers)
    Save-MultihopKillSwitchState -StatePath $StatePath -State $state
    Sync-MultihopWfpKillSwitchCore -StatePath $StatePath | Out-Null
}

function Enable-MultihopExitTrafficCore {
    param([string]$StatePath, $ExitRelayStatus, [string]$MainInterfaceAlias, [string]$ExitInterfaceAlias, [switch]$PrepareRelayOnly, [ValidateSet('Middle', 'Exit')][string]$RelayName = 'Exit')
    if (-not $ExitRelayStatus -or -not $ExitRelayStatus.IsRunning -or
        [string]::IsNullOrWhiteSpace($MainInterfaceAlias) -or [string]::IsNullOrWhiteSpace($ExitInterfaceAlias) -or
        $MainInterfaceAlias -eq $ExitInterfaceAlias -or $ExitRelayStatus.BoundInterfaceIndex -ne $ExitRelayStatus.MainInterfaceIndex) {
        throw 'Main-only Exit aktarımı doğrulanamadı; trafik açılmadı.'
    }
    $otherInterfaces = @(Get-NetIPInterface -AddressFamily IPv4 -ErrorAction Stop |
        Where-Object { $_.InterfaceAlias -ne $MainInterfaceAlias -and $_.InterfaceAlias -notlike 'Loopback*' } |
        Select-Object -ExpandProperty InterfaceAlias -Unique)
    if ($otherInterfaces.Count -eq 0) { throw 'Main dışındaki arayüzler için Exit engeli kurulamadı.' }
    $currentExe = [Diagnostics.Process]::GetCurrentProcess().MainModule.FileName
    $relayParameters = @{
        Protocol = 'UDP'; Program = $currentExe
        RemoteAddress = $ExitRelayStatus.RemoteAddress; RemotePort = $ExitRelayStatus.RemotePort
    }
    # Separate relay sockets may target the same server IP and port.
    # Scope explicit blocks to their own source port to avoid blocking the next hop.
    if ($ExitRelayStatus.TransportPort -gt 0) { $relayParameters.LocalPort = $ExitRelayStatus.TransportPort }
    Add-MultihopKillSwitchRule -StatePath $StatePath -Suffix "Block $RelayName Relay Outside Main" -Parameters ($relayParameters + @{
        Action = 'Block'; InterfaceAlias = $otherInterfaces
    })
    Add-MultihopKillSwitchRule -StatePath $StatePath -Suffix "Allow Main-only $RelayName Relay" -Parameters ($relayParameters + @{
        Action = 'Allow'; InterfaceAlias = $MainInterfaceAlias; LocalAddress = $ExitRelayStatus.MainAddress
    })
    $upstreamLuid = if ($ExitRelayStatus.PSObject.Properties.Name -contains 'MainInterfaceLuid' -and [uint64]$ExitRelayStatus.MainInterfaceLuid -gt 0) {
        [string]$ExitRelayStatus.MainInterfaceLuid
    } else {
        [string](Get-MultihopInterfaceLuid -InterfaceAlias $MainInterfaceAlias -InterfaceIndex ([int]$ExitRelayStatus.MainInterfaceIndex))
    }
    $state = Get-Content -LiteralPath $StatePath -Raw -ErrorAction Stop | ConvertFrom-Json
    $existingRelays = @($state.WfpPolicy.Relays | Where-Object { $_ -and $_.Name -ne $RelayName })
    $relayEntry = [pscustomobject]@{
        Name = $RelayName
        UpstreamInterfaceAlias = $MainInterfaceAlias
        UpstreamInterfaceLuid = $upstreamLuid
        LocalAddress = [string]$ExitRelayStatus.MainAddress
        LocalPort = if ($ExitRelayStatus.TransportPort -gt 0) { [int]$ExitRelayStatus.TransportPort } else { 0 }
        RemoteAddress = [string]$ExitRelayStatus.RemoteAddress
        RemotePort = [int]$ExitRelayStatus.RemotePort
        ProgramPath = $currentExe
    }
    $state.WfpPolicy.Relays = @($existingRelays) + @($relayEntry)
    Save-MultihopKillSwitchState -StatePath $StatePath -State $state
    Sync-MultihopWfpKillSwitchCore -StatePath $StatePath | Out-Null
    if (-not $PrepareRelayOnly) {
        Add-MultihopExitTunnelPermission -StatePath $StatePath -ExitInterfaceAlias $ExitInterfaceAlias
    }
    Assert-MultihopKillSwitchPolicy -StatePath $StatePath | Out-Null
    if ($PrepareRelayOnly) { return 'Main-only Exit aktarım izinleri hazır; kullanıcı trafiği henüz kapalı.' }
    return 'IPv4 full tunnel: kullanıcı trafiği yalnızca Exit üzerinden izinli.'
}

function Add-MultihopExitTunnelPermissionCore {
    param([string]$StatePath, [Parameter(Mandatory = $true)][ValidateNotNullOrEmpty()][string]$ExitInterfaceAlias)
    $exitLuid = [string](Get-MultihopInterfaceLuid -InterfaceAlias $ExitInterfaceAlias)
    Add-MultihopKillSwitchRule -StatePath $StatePath -Suffix 'Allow Exit Tunnel' -Parameters @{
        Action = 'Allow'; Protocol = 'Any'; InterfaceAlias = $ExitInterfaceAlias; RemoteAddress = '0.0.0.0-255.255.255.255'
    }
    $state = Get-Content -LiteralPath $StatePath -Raw -ErrorAction Stop | ConvertFrom-Json
    $state.WfpPolicy.ExitTunnelLuid = $exitLuid
    Save-MultihopKillSwitchState -StatePath $StatePath -State $state
    Sync-MultihopWfpKillSwitchCore -StatePath $StatePath | Out-Null
}

function Get-MultihopTorRelayProgram {
    # Firewall Program applies to every instance of a host such as powershell.exe.
    $entry = [Reflection.Assembly]::GetEntryAssembly()
    $program = [Diagnostics.Process]::GetCurrentProcess().MainModule.FileName
    if (-not $entry -or $entry.Location -ne $program -or $entry.EntryPoint.DeclaringType.Name -ne 'MultihopLauncher') {
        throw 'Tor aktarım izni ortak bir PowerShell sürecine verilemez. Tor için Multihop.exe uygulamasını çalıştırın.'
    }
    return $program
}

function Enable-MultihopTorKillSwitchCore {
    param(
        [Parameter(Mandatory = $true)][ValidateNotNullOrEmpty()][string]$UpstreamInterfaceAlias,
        [Parameter(Mandatory = $true)][string]$UpstreamIPv4Address,
        [Parameter(Mandatory = $true)][string]$StatePath,
        [guid]$SessionId = [guid]::NewGuid(),
        [int]$UpstreamInterfaceIndex = 0,
        [string]$UpstreamNextHop = ''
    )
    if (-not (Test-MultihopIPv4Address $UpstreamIPv4Address)) { throw 'Tor üst arayüz adresi sayısal IPv4 olmalı.' }
    $rulePrefix = Get-MultihopKillSwitchRulePrefix
    if ((Test-Path -LiteralPath $StatePath) -or (Test-Path -LiteralPath "$StatePath.recovery")) {
        throw 'Önceki koruma kaydı mevcut. Önce Bağlantıyı Kes kullanın.'
    }
    if ($script:ConnectionOperation) { Add-MultihopLog 'Tor kill switch için mevcut firewall kuralları ve profiller okunuyor...' }
    $persistentRules = @(Get-NetFirewallRule -PolicyStore PersistentStore -ErrorAction Stop)
    $stale = @($persistentRules | Where-Object { $_.DisplayName -like "$rulePrefix - *" })
    if ($stale.Count -gt 0 -or (Test-MultihopWfpOrphan)) { throw 'Kurtarma kaydı olmadan koruma kuralları mevcut; otomatik olarak kaldırılmadı.' }
    Assert-MultihopFirewallCoverage
    $profiles = @(Get-MultihopFirewallProfileStates -ProfileNames @('Domain', 'Private', 'Public'))
    $allowRules = @($persistentRules | Where-Object {
        [string]$_.Enabled -eq 'True' -and [string]$_.Direction -eq 'Outbound' -and [string]$_.Action -eq 'Allow'
    })
    $localNames = @($allowRules.Name)
    $managedAllows = @(Get-NetFirewallRule -PolicyStore ActiveStore -ErrorAction Stop | Where-Object {
        [string]$_.Enabled -eq 'True' -and [string]$_.Direction -eq 'Outbound' -and
        [string]$_.Action -eq 'Allow' -and [string]$_.Name -notin $localNames
    })
    foreach ($rule in $managedAllows) {
        if (-not (Test-MultihopSharingAllowance $rule)) {
            throw "Etkin yönetilen firewall izni güvenli engellenemiyor: $($rule.DisplayName) [$($rule.Name)]. Ağ ayarları değiştirilmedi."
        }
    }
    $directory = Split-Path -Parent $StatePath
    if ($directory -and -not (Test-Path -LiteralPath $directory)) { New-Item -ItemType Directory -Path $directory -Force -ErrorAction Stop | Out-Null }
    $currentProgram = Get-MultihopTorRelayProgram
    $physical = Get-MultihopPhysicalUpstreamInfo -InterfaceAlias $UpstreamInterfaceAlias -InterfaceIndex $UpstreamInterfaceIndex -NextHop $UpstreamNextHop -IPv4Address $UpstreamIPv4Address
    $loopbackLuid = [string](Get-MultihopLoopbackLuid)
    $svchostPath = Join-Path $env:SystemRoot 'System32\svchost.exe'
    $state = [pscustomobject]@{
        Version = 2; Mode = 'TorOnly'; UpstreamInterfaceAlias = $UpstreamInterfaceAlias; UpstreamIPv4 = $UpstreamIPv4Address
        PhysicalInterfaceAlias = $UpstreamInterfaceAlias; PhysicalInterfaceIndex = [int]$physical.InterfaceIndex; PhysicalInterfaceLuid = [string]$physical.InterfaceLuid
        SessionId = $SessionId.ToString('N'); Phase = 'Preparing'
        ProfileNames = @('Domain', 'Private', 'Public'); ProfileStates = $profiles
        DisabledAllowRuleNames = @($allowRules | Select-Object -ExpandProperty Name)
        AllowedRuleNames = @(); RequiredRuleNames = @(); RuleFingerprints = @()
        WfpFilterCount = 0; WfpFingerprint = ''
        WfpPolicy = [pscustomobject]@{
            Mode = 'TorOnly'
            LoopbackLuid = $loopbackLuid
            PhysicalLuid = [string]$physical.InterfaceLuid
            PhysicalIPv4 = $UpstreamIPv4Address
            PhysicalDhcpServers = @($physical.DhcpServers)
            AllowPhysicalDhcp = $true
            SvchostPath = $svchostPath
            MainEndpointIPv4 = ''
            MainEndpointPort = 0
            WireGuardPath = ''
            BootstrapDnsLuid = ''
            BootstrapDnsServers = @()
            Relays = @()
            ExitTunnelLuid = ''
            ExitMtuProbeLuid = ''
            ExitMtuProbeProgram = ''
            TorUpstreamLuid = [string]$physical.InterfaceLuid
            TorUpstreamLocalIPv4 = $UpstreamIPv4Address
            TorUpstreamProgram = $currentProgram
            TorTunLuid = ''
        }
        ServiceStates = @()
    }
    $backupPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath("$StatePath.recovery")
    $backupStream = [IO.File]::Open($backupPath, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::Read)
    try {
        $bytes = [Text.Encoding]::UTF8.GetBytes(($state | ConvertTo-Json -Depth 8))
        $backupStream.Write($bytes, 0, $bytes.Length); $backupStream.Flush($true)
    }
    finally { $backupStream.Dispose() }
    Save-MultihopKillSwitchState -StatePath $StatePath -State $state
    try {
        Enable-MultihopKillSwitchLockdown -StatePath $StatePath
        Add-MultihopKillSwitchRule -StatePath $StatePath -Suffix 'Block Internet Sharing' -Parameters @{
            Action = 'Block'; Protocol = 'Any'; RemoteAddress = 'Any'; Service = 'SharedAccess'
            Program = $svchostPath
        }
        Add-MultihopKillSwitchRule -StatePath $StatePath -Suffix 'Block IPv6' -Parameters @{
            Action = 'Block'; Protocol = 'Any'; RemoteAddress = (Get-MultihopIPv6FirewallRemoteAddress)
        }
        if ($allowRules.Count -gt 0) {
            if ($script:ConnectionOperation) { Add-MultihopLog "$($allowRules.Count) mevcut firewall izni geçici kapatılıyor..." }
            Disable-NetFirewallRule -InputObject $allowRules -ErrorAction Stop | Out-Null
        }
        Add-MultihopKillSwitchRule -StatePath $StatePath -Suffix 'Allow Loopback' -Parameters @{
            Action = 'Allow'; Protocol = 'Any'; LocalAddress = '127.0.0.0/8'; RemoteAddress = '127.0.0.0/8'
        }
        Add-MultihopKillSwitchRule -StatePath $StatePath -Suffix 'Allow DHCP' -Parameters @{
            Action = 'Allow'; Protocol = 'UDP'; LocalPort = 68; RemotePort = 67
            InterfaceAlias = $UpstreamInterfaceAlias; Program = $svchostPath; Service = 'Dhcp'
        }
        Add-MultihopOutsideTunnelBlocks -StatePath $StatePath -PinnedUpstreamAlias $UpstreamInterfaceAlias
        $otherInterfaces = @(Get-NetIPInterface -AddressFamily IPv4 -ErrorAction Stop |
            Where-Object { $_.InterfaceAlias -ne $UpstreamInterfaceAlias -and $_.InterfaceAlias -notlike 'Loopback*' } |
            Select-Object -ExpandProperty InterfaceAlias -Unique)
        if ($otherInterfaces.Count -gt 0) {
            # Block the relay host across ALL non-upstream interfaces regardless of LocalAddress.
            Add-MultihopKillSwitchRule -StatePath $StatePath -Suffix 'Block Tor Upstream Outside Upstream' -Parameters @{
                Action = 'Block'; Protocol = 'TCP'; Program = $currentProgram
                InterfaceAlias = $otherInterfaces
            }
        }
        Add-MultihopKillSwitchRule -StatePath $StatePath -Suffix 'Allow Tor Upstream' -Parameters @{
            Action = 'Allow'; Protocol = 'TCP'; Program = $currentProgram
            InterfaceAlias = $UpstreamInterfaceAlias; LocalAddress = $UpstreamIPv4Address
            RemoteAddress = '0.0.0.0-255.255.255.255'
        }
        if ($script:ConnectionOperation) { Add-MultihopLog "Tor çekirdek WFP koruması etkinleştiriliyor (yalnızca $UpstreamInterfaceAlias + TorTun)..." }
        Sync-MultihopWfpKillSwitchCore -StatePath $StatePath | Out-Null
        Assert-MultihopKillSwitchPolicy -StatePath $StatePath | Out-Null
        Get-NetFirewallRule -Name "$rulePrefix - Lockdown" -ErrorAction Stop | Remove-NetFirewallRule -ErrorAction Stop
        $state = Get-MultihopRecoveryState -StatePath $StatePath
        $state.Phase = 'Active'
        Save-MultihopKillSwitchState -StatePath $StatePath -State $state
    }
    catch {
        $failure = $_.Exception.Message
        try { Enable-MultihopKillSwitchLockdown -StatePath $StatePath }
        catch { throw "Tor kill switch etkinleştirilemedi: $failure; firewall kilitleme de başarısız: $($_.Exception.Message). Kurtarma kaydı korundu." }
        throw "Tor kill switch etkinleştirilemedi: $failure"
    }
    return "Tor kill switch ve çekirdek WFP koruması aktif edildi ($UpstreamInterfaceAlias sabitlendi; diğer tüm ağ kartları, LAN, UDP ve IPv6 engelli)."
}

function Enable-MultihopTorUpstreamFirewallCore {
    param(
        [Parameter(Mandatory = $true)][string]$StatePath,
        [Parameter(Mandatory = $true)][ValidateNotNullOrEmpty()][string]$UpstreamInterfaceAlias,
        [Parameter(Mandatory = $true)][string]$UpstreamIPv4Address,
        [switch]$RevokeDirectExitTunnel,
        [int]$UpstreamInterfaceIndex = 0
    )
    if (-not (Test-MultihopIPv4Address $UpstreamIPv4Address)) { throw 'Tor üst arayüz IPv4 adresi geçersiz.' }
    $currentProgram = Get-MultihopTorRelayProgram
    $upstreamLuid = [string](Get-MultihopInterfaceLuid -InterfaceAlias $UpstreamInterfaceAlias -InterfaceIndex $UpstreamInterfaceIndex)
    $otherInterfaces = @(Get-NetIPInterface -AddressFamily IPv4 -ErrorAction Stop |
        Where-Object { $_.InterfaceAlias -ne $UpstreamInterfaceAlias -and $_.InterfaceAlias -notlike 'Loopback*' } |
        Select-Object -ExpandProperty InterfaceAlias -Unique)
    if ($otherInterfaces.Count -gt 0) {
        Add-MultihopKillSwitchRule -StatePath $StatePath -Suffix 'Block Tor Upstream Outside Upstream' -Parameters @{
            Action = 'Block'; Protocol = 'TCP'; Program = $currentProgram
            InterfaceAlias = $otherInterfaces
        }
    }
    Add-MultihopKillSwitchRule -StatePath $StatePath -Suffix 'Allow Tor Upstream' -Parameters @{
        Action = 'Allow'; Protocol = 'TCP'; Program = $currentProgram
        InterfaceAlias = $UpstreamInterfaceAlias; LocalAddress = $UpstreamIPv4Address
        RemoteAddress = '0.0.0.0-255.255.255.255'
    }
    if ($RevokeDirectExitTunnel) {
        $exitRuleName = "$(Get-MultihopKillSwitchRulePrefix) - Allow Exit Tunnel"
        $state = Get-Content -LiteralPath $StatePath -Raw -ErrorAction Stop | ConvertFrom-Json
        if ($exitRuleName -in @($state.RequiredRuleNames)) {
            Remove-MultihopKillSwitchRule -StatePath $StatePath -Suffix 'Allow Exit Tunnel'
        }
    }
    $state = Get-Content -LiteralPath $StatePath -Raw -ErrorAction Stop | ConvertFrom-Json
    $state.WfpPolicy.Mode = 'MultihopTor'
    $state.WfpPolicy.TorUpstreamLuid = $upstreamLuid
    $state.WfpPolicy.TorUpstreamLocalIPv4 = $UpstreamIPv4Address
    $state.WfpPolicy.TorUpstreamProgram = $currentProgram
    if ($RevokeDirectExitTunnel) { $state.WfpPolicy.ExitTunnelLuid = '' }
    Save-MultihopKillSwitchState -StatePath $StatePath -State $state
    Sync-MultihopWfpKillSwitchCore -StatePath $StatePath | Out-Null
    Assert-MultihopKillSwitchPolicy -StatePath $StatePath | Out-Null
    return "Tor üst aktarımı yalnızca $UpstreamInterfaceAlias ($UpstreamIPv4Address) üzerinden izinli; doğrudan çıkış kapatıldı."
}

function Add-MultihopTorTunnelPermissionsCore {
    param(
        [Parameter(Mandatory = $true)][string]$StatePath,
        [string]$TorInterfaceAlias = 'TorTun'
    )
    if ([string]::IsNullOrWhiteSpace($TorInterfaceAlias)) { throw 'Tor TUN arayüz adı boş olamaz.' }
    $torTunLuid = [string](Get-MultihopInterfaceLuid -InterfaceAlias $TorInterfaceAlias)
    Add-MultihopKillSwitchRule -StatePath $StatePath -Suffix 'Allow Tor Tunnel TCP' -Parameters @{
        Action = 'Allow'; Protocol = 'TCP'; InterfaceAlias = $TorInterfaceAlias; RemoteAddress = '0.0.0.0-255.255.255.255'
    }
    Add-MultihopKillSwitchRule -StatePath $StatePath -Suffix 'Allow Tor Tunnel DNS' -Parameters @{
        Action = 'Allow'; Protocol = 'UDP'; RemotePort = 53; InterfaceAlias = $TorInterfaceAlias; RemoteAddress = '0.0.0.0-255.255.255.255'
    }
    $state = Get-Content -LiteralPath $StatePath -Raw -ErrorAction Stop | ConvertFrom-Json
    $state.WfpPolicy.TorTunLuid = $torTunLuid
    Save-MultihopKillSwitchState -StatePath $StatePath -State $state
    Sync-MultihopWfpKillSwitchCore -StatePath $StatePath | Out-Null
    Assert-MultihopKillSwitchPolicy -StatePath $StatePath | Out-Null
    return "Tüm sistem TCP ve DNS trafiği yalnızca $TorInterfaceAlias (Tor) üzerinden izinli."
}

function Update-MultihopTorTunWfpLuidCore {
    param(
        [Parameter(Mandatory = $true)][string]$StatePath,
        [string]$TorInterfaceAlias = 'TorTun'
    )
    $torTunLuid = [string](Get-MultihopInterfaceLuid -InterfaceAlias $TorInterfaceAlias)
    $state = Get-Content -LiteralPath $StatePath -Raw -ErrorAction Stop | ConvertFrom-Json
    $state.WfpPolicy.TorTunLuid = $torTunLuid
    Save-MultihopKillSwitchState -StatePath $StatePath -State $state
    Sync-MultihopWfpKillSwitchCore -StatePath $StatePath | Out-Null
}

function Remove-MultihopTorFirewallRulesCore {
    param(
        [Parameter(Mandatory = $true)][string]$StatePath,
        [switch]$RestoreExitTunnel,
        [string]$ExitInterfaceAlias = 'Exit'
    )
    $prefix = Get-MultihopKillSwitchRulePrefix
    $suffixes = @('Allow Tor Tunnel TCP', 'Allow Tor Tunnel DNS', 'Allow Tor Upstream', 'Block Tor Upstream Outside Upstream')
    $hasState = Test-Path -LiteralPath $StatePath -PathType Leaf
    foreach ($suffix in $suffixes) {
        $name = "$prefix - $suffix"
        $existing = @(Get-NetFirewallRule -Name $name -PolicyStore PersistentStore -ErrorAction SilentlyContinue)
        if ($existing.Count -gt 0) {
            $existing | Remove-NetFirewallRule -ErrorAction Stop
        }
        if ($hasState) {
            $state = Get-Content -LiteralPath $StatePath -Raw -ErrorAction Stop | ConvertFrom-Json
            $state.RequiredRuleNames = @($state.RequiredRuleNames | Where-Object { $_ -ne $name })
            $state.AllowedRuleNames = @($state.AllowedRuleNames | Where-Object { $_ -ne $name })
            $state.RuleFingerprints = @($state.RuleFingerprints | Where-Object { $_.Name -ne $name })
            Save-MultihopKillSwitchState -StatePath $StatePath -State $state
        }
    }
    if ($hasState) {
        $state = Get-Content -LiteralPath $StatePath -Raw -ErrorAction Stop | ConvertFrom-Json
        if ($state.WfpPolicy) {
            $state.WfpPolicy.TorTunLuid = ''
            $state.WfpPolicy.TorUpstreamLuid = ''
            $state.WfpPolicy.TorUpstreamLocalIPv4 = ''
            $state.WfpPolicy.TorUpstreamProgram = ''
            if ($state.Mode -ne 'TorOnly') { $state.WfpPolicy.Mode = 'Multihop' }
            Save-MultihopKillSwitchState -StatePath $StatePath -State $state
        }
    }
    if ($RestoreExitTunnel -and $hasState -and -not [string]::IsNullOrWhiteSpace($ExitInterfaceAlias)) {
        $exitRuleName = "$prefix - Allow Exit Tunnel"
        $state = Get-Content -LiteralPath $StatePath -Raw -ErrorAction Stop | ConvertFrom-Json
        if ($exitRuleName -notin @($state.RequiredRuleNames)) {
            Add-MultihopExitTunnelPermissionCore -StatePath $StatePath -ExitInterfaceAlias $ExitInterfaceAlias
        }
        else {
            Sync-MultihopWfpKillSwitchCore -StatePath $StatePath | Out-Null
        }
        Assert-MultihopKillSwitchPolicy -StatePath $StatePath | Out-Null
    }
    elseif ($hasState) {
        $state = Get-Content -LiteralPath $StatePath -Raw -ErrorAction Stop | ConvertFrom-Json
        if ($state.WfpPolicy -and $state.Mode -ne 'TorOnly') {
            Sync-MultihopWfpKillSwitchCore -StatePath $StatePath | Out-Null
        }
    }
    return 'Tor firewall kuralları kaldırıldı.'
}

function Disable-MultihopKillSwitchCore {
    param([Parameter(Mandatory = $true)][string]$StatePath, [AllowEmptyCollection()][string[]]$ProfileNames = @(), [guid]$ExpectedSessionId = [guid]::Empty)
    # Automatic rollback must not release another session, even if the journal
    # changed between preflight and activation. Explicit disconnect is recovery.
    if ($ExpectedSessionId -ne [guid]::Empty -and
        (Get-MultihopRecoveryState -StatePath $StatePath).SessionId -ne $ExpectedSessionId.ToString('N')) {
        throw 'Koruma oturumu değişti. Başka bir bağlantının kill switch kaydı korundu.'
    }
    $prefix = Get-MultihopKillSwitchRulePrefix
    if (-not (Test-Path -LiteralPath $StatePath -PathType Leaf) -and -not (Test-Path -LiteralPath "$StatePath.recovery" -PathType Leaf)) {
        $rules = @(Get-NetFirewallRule -PolicyStore PersistentStore -ErrorAction Stop | Where-Object { $_.DisplayName -like "$prefix - *" })
        $hasOrphanWfp = Test-MultihopWfpOrphan
        if ($rules.Count -gt 0 -or $hasOrphanWfp) {
            # Explicit disconnect removes ONLY this application's orphan rules and WFP sublayer.
            if ($rules.Count -gt 0) { $rules | Remove-NetFirewallRule -ErrorAction Stop }
            if ($hasOrphanWfp) { Invoke-MultihopWfpRemoveAll }
            return 'Sahipsiz Multihop kuralları ve WFP katmanı kaldırıldı. Kurtarma kaydı yok; mevcut profil ve diğer uygulama izinleri değiştirilmedi.'
        }
        return 'Kill switch zaten aktif değil.'
    }
    $state = Get-MultihopRecoveryState -StatePath $StatePath
    $profiles = @(Get-MultihopProfileStatesFromKillSwitchState -State $state)
    $wasCompleted = $state.Phase -eq 'Completed'
    $state | Add-Member -NotePropertyName Phase -NotePropertyValue 'Restoring' -Force
    Save-MultihopKillSwitchState -StatePath $StatePath -State $state
    # Keep a block during the entire restoration; retain the journal on any error.
    if ($state.Version -eq 2 -and -not $wasCompleted) { Enable-MultihopKillSwitchLockdown -StatePath $StatePath }
    $persistentRules = @(Get-NetFirewallRule -PolicyStore PersistentStore -ErrorAction Stop)
    $restoreNames = @{}
    foreach ($name in $state.DisabledAllowRuleNames) {
        if (-not [string]::IsNullOrWhiteSpace($name)) { $restoreNames[$name] = $true }
    }
    $restoreRules = @($persistentRules | Where-Object {
        [string]$_.Enabled -ne 'True' -and $restoreNames.ContainsKey([string]$_.Name)
    })
    if ($restoreRules.Count -gt 0) {
        Enable-NetFirewallRule -InputObject $restoreRules -ErrorAction Stop | Out-Null
    }
    foreach ($entry in $profiles) {
        $parameters = @{ Name = [string]$entry.Name; DefaultOutboundAction = [string]$entry.OutboundAction; ErrorAction = 'Stop' }
        if (-not [string]::IsNullOrWhiteSpace([string]$entry.Enabled)) { $parameters.Enabled = [string]$entry.Enabled }
        Set-NetFirewallProfile @parameters
    }
    $rules = @($persistentRules |
        Where-Object { $_.DisplayName -like "$prefix - *" -and $_.DisplayName -ne "$prefix - Lockdown" })
    if ($rules.Count -gt 0) { $rules | Remove-NetFirewallRule -ErrorAction Stop }
    $lockdown = Get-NetFirewallRule -Name "$prefix - Lockdown" -ErrorAction SilentlyContinue
    if ($lockdown) { $lockdown | Remove-NetFirewallRule -ErrorAction Stop }
    # Remove Kernel WFP sublayer & filters LAST, after Windows Firewall profiles/rules are restored.
    Invoke-MultihopWfpRemoveAll
    $state.Phase = 'Completed'
    Save-MultihopKillSwitchState -StatePath $StatePath -State $state
    # Sharing-service recovery cannot hold an already stopped VPN's network locked.
    # Keep the completed journal for a retry if starting the service fails.
    foreach ($entry in @($state.ServiceStates)) {
        if ($entry -and $entry.WasRunning) { Set-MultihopRecoveryServiceRunning -Name $entry.Name -Running $true }
    }
    if (Test-Path -LiteralPath "$StatePath.recovery") { Remove-Item -LiteralPath "$StatePath.recovery" -Force -ErrorAction Stop }
    Remove-Item -LiteralPath $StatePath -Force -ErrorAction Stop
    return 'Kill switch ve çekirdek WFP koruması devre dışı bırakıldı. Orijinal profil ve izin kuralları geri yüklendi.'
}


function Assert-MultihopKillSwitchPolicy {
    param([Parameter(Mandatory = $true)][string]$StatePath)
    $operationParameters = @{}
    foreach ($key in $PSBoundParameters.Keys) { $operationParameters[$key] = $PSBoundParameters[$key] }
    Invoke-MultihopFirewallTransaction -Operation { Assert-MultihopKillSwitchPolicyCore @operationParameters }
}

function Save-MultihopKillSwitchState {
    param([string]$StatePath, $State)
    $operationParameters = @{}
    foreach ($key in $PSBoundParameters.Keys) { $operationParameters[$key] = $PSBoundParameters[$key] }
    Invoke-MultihopFirewallTransaction -Operation { Save-MultihopKillSwitchStateCore @operationParameters }
}

function Add-MultihopKillSwitchRule {
    param([string]$StatePath, [string]$Suffix, [hashtable]$Parameters)
    $operationParameters = @{}
    foreach ($key in $PSBoundParameters.Keys) { $operationParameters[$key] = $PSBoundParameters[$key] }
    Invoke-MultihopFirewallTransaction -Operation { Add-MultihopKillSwitchRuleCore @operationParameters }
}

function Remove-MultihopKillSwitchRule {
    param([string]$StatePath, [string]$Suffix)
    $operationParameters = @{}
    foreach ($key in $PSBoundParameters.Keys) { $operationParameters[$key] = $PSBoundParameters[$key] }
    Invoke-MultihopFirewallTransaction -Operation { Remove-MultihopKillSwitchRuleCore @operationParameters }
}

function Enable-MultihopKillSwitchLockdown {
    param([string]$StatePath)
    $operationParameters = @{}
    foreach ($key in $PSBoundParameters.Keys) { $operationParameters[$key] = $PSBoundParameters[$key] }
    Invoke-MultihopFirewallTransaction -Operation { Enable-MultihopKillSwitchLockdownCore @operationParameters }
}

function Enable-MultihopKillSwitch {
    param(

        [Parameter(Mandatory = $true)][string]$MainEndpointIPv4Address,

        [Parameter(Mandatory = $true)][string]$StatePath,

        [ValidateRange(1, 65535)][int]$MainEndpointPort = 51820,

        [string]$WireGuardPath = $script:settings['WireGuardExe'],

        [AllowEmptyCollection()][string[]]$ProfileNames = @(),
        [guid]$SessionId = [guid]::NewGuid(),
        [string]$PhysicalInterfaceAlias = '',
        [int]$PhysicalInterfaceIndex = 0,
        [string]$PhysicalNextHop = ''

    )
    $operationParameters = @{}
    foreach ($key in $PSBoundParameters.Keys) { $operationParameters[$key] = $PSBoundParameters[$key] }
    Invoke-MultihopFirewallTransaction -Operation { Enable-MultihopKillSwitchCore @operationParameters }
}

function Enable-MultihopBootstrapDns {
    param([string]$StatePath, [string]$ConfigPath)
    $operationParameters = @{}
    foreach ($key in $PSBoundParameters.Keys) { $operationParameters[$key] = $PSBoundParameters[$key] }
    Invoke-MultihopFirewallTransaction -Operation { Enable-MultihopBootstrapDnsCore @operationParameters }
}

function Enable-MultihopExitTraffic {
    param([string]$StatePath, $ExitRelayStatus, [string]$MainInterfaceAlias, [string]$ExitInterfaceAlias, [switch]$PrepareRelayOnly, [ValidateSet('Middle', 'Exit')][string]$RelayName = 'Exit')
    $operationParameters = @{}
    foreach ($key in $PSBoundParameters.Keys) { $operationParameters[$key] = $PSBoundParameters[$key] }
    Invoke-MultihopFirewallTransaction -Operation { Enable-MultihopExitTrafficCore @operationParameters }
}

function Add-MultihopExitTunnelPermission {
    param([string]$StatePath, [Parameter(Mandatory = $true)][ValidateNotNullOrEmpty()][string]$ExitInterfaceAlias)
    $operationParameters = @{}
    foreach ($key in $PSBoundParameters.Keys) { $operationParameters[$key] = $PSBoundParameters[$key] }
    Invoke-MultihopFirewallTransaction -Operation { Add-MultihopExitTunnelPermissionCore @operationParameters }
}

function Enable-MultihopTorKillSwitch {
    param(
        [Parameter(Mandatory = $true)][ValidateNotNullOrEmpty()][string]$UpstreamInterfaceAlias,
        [Parameter(Mandatory = $true)][string]$UpstreamIPv4Address,
        [Parameter(Mandatory = $true)][string]$StatePath,
        [guid]$SessionId = [guid]::NewGuid(),
        [int]$UpstreamInterfaceIndex = 0,
        [string]$UpstreamNextHop = ''
    )
    $operationParameters = @{}
    foreach ($key in $PSBoundParameters.Keys) { $operationParameters[$key] = $PSBoundParameters[$key] }
    Invoke-MultihopFirewallTransaction -Operation { Enable-MultihopTorKillSwitchCore @operationParameters }
}

function Enable-MultihopTorUpstreamFirewall {
    param(
        [Parameter(Mandatory = $true)][string]$StatePath,
        [Parameter(Mandatory = $true)][ValidateNotNullOrEmpty()][string]$UpstreamInterfaceAlias,
        [Parameter(Mandatory = $true)][string]$UpstreamIPv4Address,
        [switch]$RevokeDirectExitTunnel,
        [int]$UpstreamInterfaceIndex = 0
    )
    $operationParameters = @{}
    foreach ($key in $PSBoundParameters.Keys) { $operationParameters[$key] = $PSBoundParameters[$key] }
    Invoke-MultihopFirewallTransaction -Operation { Enable-MultihopTorUpstreamFirewallCore @operationParameters }
}

function Add-MultihopTorTunnelPermissions {
    param(
        [Parameter(Mandatory = $true)][string]$StatePath,
        [string]$TorInterfaceAlias = 'TorTun'
    )
    $operationParameters = @{}
    foreach ($key in $PSBoundParameters.Keys) { $operationParameters[$key] = $PSBoundParameters[$key] }
    Invoke-MultihopFirewallTransaction -Operation { Add-MultihopTorTunnelPermissionsCore @operationParameters }
}

function Update-MultihopTorTunWfpLuid {
    param(
        [Parameter(Mandatory = $true)][string]$StatePath,
        [string]$TorInterfaceAlias = 'TorTun'
    )
    $operationParameters = @{}
    foreach ($key in $PSBoundParameters.Keys) { $operationParameters[$key] = $PSBoundParameters[$key] }
    Invoke-MultihopFirewallTransaction -Operation { Update-MultihopTorTunWfpLuidCore @operationParameters }
}

function Remove-MultihopTorFirewallRules {
    param(
        [Parameter(Mandatory = $true)][string]$StatePath,
        [switch]$RestoreExitTunnel,
        [string]$ExitInterfaceAlias = 'Exit'
    )
    $operationParameters = @{}
    foreach ($key in $PSBoundParameters.Keys) { $operationParameters[$key] = $PSBoundParameters[$key] }
    Invoke-MultihopFirewallTransaction -Operation { Remove-MultihopTorFirewallRulesCore @operationParameters }
}

function Disable-MultihopKillSwitch {
    param([Parameter(Mandatory = $true)][string]$StatePath, [AllowEmptyCollection()][string[]]$ProfileNames = @(), [guid]$ExpectedSessionId = [guid]::Empty)
    $operationParameters = @{}
    foreach ($key in $PSBoundParameters.Keys) { $operationParameters[$key] = $PSBoundParameters[$key] }
    Invoke-MultihopFirewallTransaction -Operation { Disable-MultihopKillSwitchCore @operationParameters }
}

function Test-MultihopKillSwitchActive {
    param(
        [Parameter(Mandatory = $true)]
        [string]$StatePath
    )

    return (Test-Path -LiteralPath $StatePath -PathType Leaf) -or (Test-Path -LiteralPath "$StatePath.recovery" -PathType Leaf)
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

function Get-WireGuardTunnelService {
    param(
        [Parameter(Mandatory = $true)]
        [string]$ConfigPath
    )

    $serviceName = Get-WireGuardTunnelServiceName -ConfigPath $ConfigPath
    # Access or service-manager failures must never count as successful removal.
    try { return Get-Service -Name $serviceName -ErrorAction Stop }
    catch {
        if ($_.FullyQualifiedErrorId -like 'NoServiceFoundForGivenName,*') { return $null }
        throw
    }
}

function Test-WireGuardTunnelInstalled {
    param(
        [Parameter(Mandatory = $true)]
        [string]$ConfigPath
    )

    return $null -ne (Get-WireGuardTunnelService -ConfigPath $ConfigPath)
}

function Test-WireGuardTunnelRunning {
    param(
        [Parameter(Mandatory = $true)]
        [string]$ConfigPath
    )

    $service = Get-WireGuardTunnelService -ConfigPath $ConfigPath
    return $null -ne $service -and $service.Status -eq [System.ServiceProcess.ServiceControllerStatus]::Running
}

function Wait-WireGuardTunnelInstalledState {
    param(
        [Parameter(Mandatory = $true)]
        [string]$ConfigPath,

        [Parameter(Mandatory = $true)]
        [bool]$ExpectedInstalled,

        [int]$TimeoutSeconds = 10
    )

    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    $isInstalled = Test-WireGuardTunnelInstalled -ConfigPath $ConfigPath

    while ($isInstalled -ne $ExpectedInstalled -and (Get-Date) -lt $deadline) {
        Start-Sleep -Milliseconds 80
        $isInstalled = Test-WireGuardTunnelInstalled -ConfigPath $ConfigPath
    }

    return [pscustomobject]@{
        State = $isInstalled
        ExpectedState = $ExpectedInstalled
        TimedOut = ($isInstalled -ne $ExpectedInstalled)
    }
}

function Wait-WireGuardTunnelRunningState {
    param(
        [Parameter(Mandatory = $true)]
        [string]$ConfigPath,

        [Parameter(Mandatory = $true)]
        [bool]$ExpectedRunning,

        [int]$TimeoutSeconds = 10
    )

    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    $isRunning = Test-WireGuardTunnelRunning -ConfigPath $ConfigPath

    while ($isRunning -ne $ExpectedRunning -and (Get-Date) -lt $deadline) {
        Start-Sleep -Milliseconds 80
        $isRunning = Test-WireGuardTunnelRunning -ConfigPath $ConfigPath
    }

    return [pscustomobject]@{
        State = $isRunning
        ExpectedState = $ExpectedRunning
        TimedOut = ($isRunning -ne $ExpectedRunning)
    }
}

function Test-WireGuardInstallCommandSucceeded {
    param(
        [Parameter(Mandatory = $true)]
        [bool]$TunnelRunning
    )

    # WireGuard Windows araci bazi sistemlerde isi yapmasina ragmen PowerShell'e bos exit code birakabiliyor.
    # Bu yuzden install icin asil kanit servisin Running durumuna gecmesidir.
    return $TunnelRunning
}

function Test-WireGuardUninstallCommandSucceeded {
    param(
        [Parameter(Mandatory = $true)]
        [bool]$TunnelInstalled
    )

    # Uninstall icin asil kanit servis kaydinin artik bulunmamasidir.
    return -not $TunnelInstalled
}

function Format-WireGuardExitCode {
    param($ExitCode)

    if ($null -eq $ExitCode -or [string]::IsNullOrWhiteSpace([string]$ExitCode)) {
        return "boş"
    }

    return [string]$ExitCode
}

function Assert-MultihopWireGuardInputs {
    param(
        [Parameter(Mandatory = $true)]
        [string]$WireGuardPath,

        [Parameter(Mandatory = $true)]
        [string]$ConfigPath
    )

    if (-not (Test-Path -LiteralPath $WireGuardPath -PathType Leaf)) {
        throw "WireGuard.exe bulunamadi: $WireGuardPath"
    }

    if (-not (Test-Path -LiteralPath $ConfigPath -PathType Leaf)) {
        throw "Config dosyasi bulunamadi: $ConfigPath"
    }
}

function Assert-MultihopTunnelServiceAccess {
    param([Parameter(Mandatory = $true)][string]$ConfigPath)
    $serviceName = Get-WireGuardTunnelServiceName -ConfigPath $ConfigPath
    $result = Invoke-MultihopNativeCommand -FilePath (Join-Path ([Environment]::SystemDirectory) 'sc.exe') -Arguments @('sdshow', $serviceName)
    if ($result.ExitCode -ne 0 -or [string]::IsNullOrWhiteSpace($result.Output)) {
        throw "$serviceName hizmetinin erişim izinleri okunamadı."
    }
    $security = [Security.AccessControl.RawSecurityDescriptor]::new($result.Output.Trim())
    if ($null -eq $security.DiscretionaryAcl) { throw "$serviceName hizmetinde erişim kısıtlaması yok." }
    # Reject grants of STOP, PAUSE, CHANGE_CONFIG, DELETE, WRITE_DAC, WRITE_OWNER
    # and generic write/execute/all. Leave the OS and the service ACL unchanged.
    $controlMask = 0x700D0062
    foreach ($ace in $security.DiscretionaryAcl) {
        if ($ace -isnot [Security.AccessControl.QualifiedAce]) { throw "$serviceName hizmetinin erişim kuralı tanınmadı." }
        if ($ace.AceQualifier -ne [Security.AccessControl.AceQualifier]::AccessAllowed -or
            $ace.AceFlags.HasFlag([Security.AccessControl.AceFlags]::InheritOnly)) { continue }
        if (($ace.AccessMask -band $controlMask) -and $ace.SecurityIdentifier.Value -notin 'S-1-5-18','S-1-5-32-544') {
            throw "$serviceName hizmetinde SYSTEM ve Yöneticiler dışında durdurma veya değiştirme izni var. Bağlantı kurulmadı."
        }
    }
}

function Install-MultihopWireGuardTunnel {
    param(
        [Parameter(Mandatory = $true)]
        [string]$WireGuardPath,

        [Parameter(Mandatory = $true)]
        [string]$ConfigPath
    )

    Assert-MultihopWireGuardInputs -WireGuardPath $WireGuardPath -ConfigPath $ConfigPath

    $tunnelName = Get-WireGuardTunnelName -ConfigPath $ConfigPath

    if (Test-WireGuardTunnelInstalled -ConfigPath $ConfigPath) {
        throw "$tunnelName tunel servisi zaten kurulu. Once UI uzerinden Tunelleri Durdur butonunu kullanin."
    }

    # The SYSTEM service needs a restartable config, but never a plaintext key.
    $serviceConfigPath = Protect-MultihopRuntimeServiceConfig -ConfigPath $ConfigPath
    $command = Invoke-MultihopNativeCommand -FilePath $WireGuardPath -Arguments @('/installtunnelservice', $serviceConfigPath)
    $wireGuardExitCode = $command.ExitCode
    $runningState = Wait-WireGuardTunnelRunningState -ConfigPath $ConfigPath -ExpectedRunning $true
    $isRunning = [bool]$runningState.State

    if (-not (Test-WireGuardInstallCommandSucceeded -TunnelRunning $isRunning)) {
        $formattedExitCode = Format-WireGuardExitCode -ExitCode $wireGuardExitCode
        $timeoutMessage = if ($runningState.TimedOut) { " Bekleme zaman asimina ugradi." } else { "" }
        throw "$tunnelName tuneli baslatilamadi. WireGuard cikis kodu: $formattedExitCode. Servis Running durumuna gecmedi.$timeoutMessage"
    }
    Assert-MultihopTunnelServiceAccess -ConfigPath $ConfigPath
}

function Uninstall-MultihopWireGuardTunnel {
    param(
        [Parameter(Mandatory = $true)]
        [string]$WireGuardPath,

        [Parameter(Mandatory = $true)]
        [string]$ConfigPath
    )

    $tunnelName = Get-WireGuardTunnelName -ConfigPath $ConfigPath

    if (-not (Test-WireGuardTunnelInstalled -ConfigPath $ConfigPath)) {
        return "$tunnelName tunel servisi zaten kurulu degil."
    }

    if (-not (Test-Path -LiteralPath $WireGuardPath -PathType Leaf)) {
        throw "WireGuard.exe bulunamadi: $WireGuardPath"
    }

    $command = Invoke-MultihopNativeCommand -FilePath $WireGuardPath -Arguments @('/uninstalltunnelservice', $tunnelName)
    $wireGuardExitCode = $command.ExitCode
    $installedState = Wait-WireGuardTunnelInstalledState -ConfigPath $ConfigPath -ExpectedInstalled $false
    $isInstalled = [bool]$installedState.State

    if (-not (Test-WireGuardUninstallCommandSucceeded -TunnelInstalled $isInstalled)) {
        $formattedExitCode = Format-WireGuardExitCode -ExitCode $wireGuardExitCode
        $timeoutMessage = if ($installedState.TimedOut) { " Bekleme zaman asimina ugradi." } else { "" }
        throw "$tunnelName tuneli durdurulamadi. WireGuard cikis kodu: $formattedExitCode. Servis hala gorunuyor.$timeoutMessage"
    }

    return "$tunnelName tunel servisi durduruldu."
}

Add-Type -AssemblyName System.Security
Add-Type -AssemblyName System.ServiceProcess

# WireGuard validates the DPAPI description against the tunnel name. The
# LocalMachine flag lets its SYSTEM service decrypt; the file ACL is essential.
if (-not ('MultihopServiceConfigCrypto' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
public static class MultihopServiceConfigCrypto {
    [StructLayout(LayoutKind.Sequential)]
    private struct Blob { public int Length; public IntPtr Data; }
    [DllImport("crypt32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool CryptProtectData(ref Blob input, string description, IntPtr entropy,
        IntPtr reserved, IntPtr prompt, int flags, out Blob output);
    [DllImport("crypt32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool CryptUnprotectData(ref Blob input, out IntPtr description, IntPtr entropy,
        IntPtr reserved, IntPtr prompt, int flags, out Blob output);
    [DllImport("kernel32.dll")] private static extern IntPtr LocalFree(IntPtr pointer);
    private static void Clear(Blob blob, bool local) {
        if (blob.Data == IntPtr.Zero) return;
        for (int i = 0; i < blob.Length; i++) Marshal.WriteByte(blob.Data, i, 0);
        if (local) LocalFree(blob.Data); else Marshal.FreeHGlobal(blob.Data);
    }
    public static byte[] Transform(byte[] data, string name, bool encrypt) {
        Blob input = new Blob { Length = data.Length, Data = Marshal.AllocHGlobal(data.Length) };
        Blob output = new Blob(); IntPtr description = IntPtr.Zero;
        try {
            Marshal.Copy(data, 0, input.Data, data.Length);
            bool ok = encrypt
                ? CryptProtectData(ref input, name, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, 5, out output)
                : CryptUnprotectData(ref input, out description, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, 1, out output);
            if (!ok) throw new Win32Exception(Marshal.GetLastWin32Error());
            if (!encrypt && Marshal.PtrToStringUni(description) != name)
                throw new InvalidOperationException("DPAPI tunnel name mismatch.");
            byte[] result = new byte[output.Length];
            Marshal.Copy(output.Data, result, 0, result.Length);
            return result;
        } finally {
            Clear(input, false); Clear(output, true);
            if (description != IntPtr.Zero) LocalFree(description);
        }
    }
}
'@
}

# Kernel-level Windows Filtering Platform (WFP) engine. Enforces an independent
# persistent default-deny sublayer (weight 0xFFFF) across all 14 IPv4/IPv6 ALE,
# Transport, IPPacket and ICMP-Error layers so packets can NEVER traverse any
# non-whitelisted or newly plugged network adapter, regardless of Windows Firewall.
if (-not ('MultihopWfpGuard' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;

public sealed class MultihopWfpRelaySpec
{
    public string Name;
    public ulong UpstreamInterfaceLuid;
    public string LocalAddress;
    public int LocalPort;
    public string RemoteAddress;
    public int RemotePort;
    public string ProgramPath;
}

public sealed class MultihopWfpPolicy
{
    public string SessionId;
    public string Mode; // Multihop, TorOnly, MultihopTor, Lockdown
    public ulong LoopbackLuid;
    public ulong PhysicalLuid;
    public string PhysicalIPv4;
    public string[] PhysicalDhcpServers;
    public bool AllowPhysicalDhcp;
    public string SvchostPath;
    public string MainEndpointIPv4;
    public int MainEndpointPort;
    public string WireGuardPath;
    public ulong BootstrapDnsLuid;
    public string[] BootstrapDnsServers;
    public MultihopWfpRelaySpec[] Relays;
    public ulong ExitTunnelLuid;
    public ulong ExitMtuProbeLuid;
    public string ExitMtuProbeProgram;
    public ulong TorUpstreamLuid;
    public string TorUpstreamLocalIPv4;
    public string TorUpstreamProgram;
    public ulong TorTunLuid;
}

public sealed class MultihopWfpFilterSpec
{
    public Guid FilterKey;
    public string Name;
    public Guid LayerKey;
    public string LayerName;
    public uint Action;
    public byte Weight;
    public bool IsLoopbackCondition;
    public ulong InterfaceLuid;
    public byte Protocol;
    public string LocalAddressCidr;
    public string RemoteAddressCidr;
    public int LocalPort;
    public int RemotePort;
    public string AppPath;
    public int ConditionCount;
    public string CanonicalKey;
}

public sealed class MultihopWfpInspection
{
    public bool ProviderPresent;
    public bool SubLayerPresent;
    public ushort SubLayerWeight;
    public int FilterCount;
    public int DisabledFilterCount;
    public int ForeignSubLayerFilterCount;
    public int DefaultBlockLayerCount;
    public bool LockdownActive;
    public string Fingerprint;
}

public sealed class MultihopWfpApplyResult
{
    public int FilterCount;
    public string Fingerprint;
    public bool LockdownActive;
}

public static class MultihopWfpGuard
{
    public static readonly Guid ProviderKey = new Guid("7b2a8f41-5d19-4c8e-9a3b-1f6d2e8c4a90");
    public static readonly Guid SubLayerKey = new Guid("9e4c1b28-7a3f-4e91-b5d2-8c0f3a6e1d45");

    // 7 IPv4 layers
    public static readonly Guid LAYER_ALE_AUTH_CONNECT_V4     = new Guid("c38d57d1-05a7-4c33-904f-7fbceee60e82");
    public static readonly Guid LAYER_ALE_AUTH_RECV_ACCEPT_V4 = new Guid("e1cd9fe7-f4b5-4273-96c0-592e487b8650");
    public static readonly Guid LAYER_OUTBOUND_TRANSPORT_V4   = new Guid("09e61aea-d214-46e2-9b21-b26b0b2f28c8");
    public static readonly Guid LAYER_INBOUND_TRANSPORT_V4    = new Guid("5926dfc8-e3cf-4426-a283-dc393f5d0f9d");
    public static readonly Guid LAYER_OUTBOUND_IPPACKET_V4    = new Guid("1e5c9fae-8a84-4135-a331-950b54229ecd");
    public static readonly Guid LAYER_INBOUND_IPPACKET_V4     = new Guid("c86fd1bf-21cd-497e-a0bb-17425c885c58");
    public static readonly Guid LAYER_OUTBOUND_ICMP_ERROR_V4  = new Guid("41390100-564c-4b32-bc1d-718048354d7c");

    // 7 IPv6 layers
    public static readonly Guid LAYER_ALE_AUTH_CONNECT_V6     = new Guid("4a72393b-319f-44bc-84c3-ba54dcb3b6b4");
    public static readonly Guid LAYER_ALE_AUTH_RECV_ACCEPT_V6 = new Guid("a3b42c97-9f04-4672-b87e-cee9c483257f");
    public static readonly Guid LAYER_OUTBOUND_TRANSPORT_V6   = new Guid("e1735bde-013f-4655-b351-a49e15762df0");
    public static readonly Guid LAYER_INBOUND_TRANSPORT_V6    = new Guid("634a869f-fc23-4b90-b0c1-bf620a36ae6f");
    public static readonly Guid LAYER_OUTBOUND_IPPACKET_V6    = new Guid("a3b3ab6b-3564-488c-9117-f34e82142763");
    public static readonly Guid LAYER_INBOUND_IPPACKET_V6     = new Guid("f52032cb-991c-46e7-971d-2601459a91ca");
    public static readonly Guid LAYER_OUTBOUND_ICMP_ERROR_V6  = new Guid("7fb03b60-7b8d-4dfa-badd-980176fc4e12");

    // Condition field keys
    private static readonly Guid COND_IP_LOCAL_INTERFACE = new Guid("4cd62a49-59c3-4969-b7f3-bda5d32890a4");
    private static readonly Guid COND_ALE_APP_ID         = new Guid("d78e1e87-8644-4ea5-9437-d809ecefc971");
    private static readonly Guid COND_IP_PROTOCOL        = new Guid("3971ef2b-623e-4f9a-8cb1-6e79b806b9a7");
    private static readonly Guid COND_IP_LOCAL_ADDRESS   = new Guid("d9ee00de-c1ef-4617-bfe3-ffd8f5a08957");
    private static readonly Guid COND_IP_REMOTE_ADDRESS  = new Guid("b235ae9a-1d64-49b8-a44c-5ff3d9095045");
    private static readonly Guid COND_IP_LOCAL_PORT      = new Guid("0c1ba1af-5765-453f-af22-a8f791ac775b");
    private static readonly Guid COND_IP_REMOTE_PORT     = new Guid("c35a604d-d22b-4e1a-91b4-68f674ee674b");
    private static readonly Guid COND_FLAGS              = new Guid("632ce23b-5167-435c-86d7-e903684aa80c");

    public const uint FWP_ACTION_BLOCK  = 0x00001001u;
    public const uint FWP_ACTION_PERMIT = 0x00001002u;

    private const uint FWP_UINT8          = 1u;
    private const uint FWP_UINT16         = 2u;
    private const uint FWP_UINT32         = 3u;
    private const uint FWP_UINT64         = 4u;
    private const uint FWP_BYTE_BLOB_TYPE = 12u;
    private const uint FWP_V4_ADDR_MASK   = 256u;
    private const uint FWP_V6_ADDR_MASK   = 257u;

    private const uint FWP_MATCH_EQUAL         = 0u;
    private const uint FWP_MATCH_FLAGS_ALL_SET = 6u;

    private const uint FWP_CONDITION_FLAG_IS_LOOPBACK        = 0x00000001u;
    private const uint FWPM_PROVIDER_FLAG_PERSISTENT         = 0x00000001u;
    private const uint FWPM_SUBLAYER_FLAG_PERSISTENT         = 0x00000001u;
    private const uint FWPM_FILTER_FLAG_PERSISTENT           = 0x00000001u;
    private const uint FWPM_FILTER_FLAG_DISABLED             = 0x00000020u;
    private const uint FWP_FILTER_ENUM_FULLY_CONTAINED       = 0u;
    private const uint FWP_FILTER_ENUM_OVERLAPPING           = 1u;
    private const uint FWP_FILTER_ENUM_FLAG_INCLUDE_DISABLED = 0x00000010u;
    private const uint RPC_C_AUTHN_WINNT                     = 10u;

    private const uint FWP_E_FILTER_NOT_FOUND   = 0x80320003u;
    private const uint FWP_E_PROVIDER_NOT_FOUND = 0x80320005u;
    private const uint FWP_E_SUBLAYER_NOT_FOUND = 0x80320007u;
    private const uint FWP_E_ALREADY_EXISTS     = 0x80320009u;

    private const byte PROTO_ICMP = 1;
    private const byte PROTO_TCP  = 6;
    private const byte PROTO_UDP  = 17;

    private static readonly string[] BlockedNonPublicCidrs = new string[] {
        "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
        "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16", "224.0.0.0/3"
    };

    private static readonly KeyValuePair<Guid, string>[] AllLayers = new KeyValuePair<Guid, string>[] {
        new KeyValuePair<Guid, string>(LAYER_ALE_AUTH_CONNECT_V4,     "ALE_AUTH_CONNECT_V4"),
        new KeyValuePair<Guid, string>(LAYER_ALE_AUTH_RECV_ACCEPT_V4, "ALE_AUTH_RECV_ACCEPT_V4"),
        new KeyValuePair<Guid, string>(LAYER_OUTBOUND_TRANSPORT_V4,   "OUTBOUND_TRANSPORT_V4"),
        new KeyValuePair<Guid, string>(LAYER_INBOUND_TRANSPORT_V4,    "INBOUND_TRANSPORT_V4"),
        new KeyValuePair<Guid, string>(LAYER_OUTBOUND_IPPACKET_V4,    "OUTBOUND_IPPACKET_V4"),
        new KeyValuePair<Guid, string>(LAYER_INBOUND_IPPACKET_V4,     "INBOUND_IPPACKET_V4"),
        new KeyValuePair<Guid, string>(LAYER_OUTBOUND_ICMP_ERROR_V4,  "OUTBOUND_ICMP_ERROR_V4"),
        new KeyValuePair<Guid, string>(LAYER_ALE_AUTH_CONNECT_V6,     "ALE_AUTH_CONNECT_V6"),
        new KeyValuePair<Guid, string>(LAYER_ALE_AUTH_RECV_ACCEPT_V6, "ALE_AUTH_RECV_ACCEPT_V6"),
        new KeyValuePair<Guid, string>(LAYER_OUTBOUND_TRANSPORT_V6,   "OUTBOUND_TRANSPORT_V6"),
        new KeyValuePair<Guid, string>(LAYER_INBOUND_TRANSPORT_V6,    "INBOUND_TRANSPORT_V6"),
        new KeyValuePair<Guid, string>(LAYER_OUTBOUND_IPPACKET_V6,    "OUTBOUND_IPPACKET_V6"),
        new KeyValuePair<Guid, string>(LAYER_INBOUND_IPPACKET_V6,     "INBOUND_IPPACKET_V6"),
        new KeyValuePair<Guid, string>(LAYER_OUTBOUND_ICMP_ERROR_V6,  "OUTBOUND_ICMP_ERROR_V6")
    };

    [StructLayout(LayoutKind.Sequential)]
    private struct FWPM_DISPLAY_DATA0 { public IntPtr name; public IntPtr description; }

    [StructLayout(LayoutKind.Sequential)]
    private struct FWP_BYTE_BLOB { public uint size; public IntPtr data; }

    [StructLayout(LayoutKind.Explicit, Size = 16)]
    private struct FWP_VALUE0
    {
        [FieldOffset(0)] public uint type;
        [FieldOffset(8)] public byte uint8;
        [FieldOffset(8)] public ushort uint16;
        [FieldOffset(8)] public uint uint32;
        [FieldOffset(8)] public IntPtr ptr;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct FWPM_FILTER_CONDITION0
    {
        public Guid fieldKey;
        public uint matchType;
        public FWP_VALUE0 conditionValue;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct FWPM_ACTION0
    {
        public uint type;
        public Guid filterType;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct FWPM_PROVIDER0
    {
        public Guid providerKey;
        public FWPM_DISPLAY_DATA0 displayData;
        public uint flags;
        public FWP_BYTE_BLOB providerData;
        public IntPtr serviceName;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct FWPM_SUBLAYER0
    {
        public Guid subLayerKey;
        public FWPM_DISPLAY_DATA0 displayData;
        public uint flags;
        public IntPtr providerKey;
        public FWP_BYTE_BLOB providerData;
        public ushort weight;
    }

    [StructLayout(LayoutKind.Explicit, Size = 200)]
    private struct FWPM_FILTER0
    {
        [FieldOffset(0)]   public Guid filterKey;
        [FieldOffset(16)]  public FWPM_DISPLAY_DATA0 displayData;
        [FieldOffset(32)]  public uint flags;
        [FieldOffset(40)]  public IntPtr providerKey;
        [FieldOffset(48)]  public FWP_BYTE_BLOB providerData;
        [FieldOffset(64)]  public Guid layerKey;
        [FieldOffset(80)]  public Guid subLayerKey;
        [FieldOffset(96)]  public FWP_VALUE0 weight;
        [FieldOffset(112)] public uint numFilterConditions;
        [FieldOffset(120)] public IntPtr filterCondition;
        [FieldOffset(128)] public FWPM_ACTION0 action;
        [FieldOffset(152)] public ulong rawContext;
        [FieldOffset(168)] public IntPtr reserved;
        [FieldOffset(176)] public ulong filterId;
        [FieldOffset(184)] public FWP_VALUE0 effectiveWeight;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct FWPM_FILTER_ENUM_TEMPLATE0
    {
        public IntPtr providerKey;
        public Guid layerKey;
        public uint enumType;
        public uint flags;
        public IntPtr providerContextTemplate;
        public uint numFilterConditions;
        public IntPtr filterCondition;
        public uint actionMask;
        public IntPtr calloutKey;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct FWP_V4_ADDR_AND_MASK { public uint addr; public uint mask; }

    [DllImport("iphlpapi.dll", ExactSpelling = true)]
    private static extern int ConvertInterfaceIndexToLuid(uint interfaceIndex, out ulong interfaceLuid);

    [DllImport("iphlpapi.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern int ConvertInterfaceAliasToLuid(string interfaceAlias, out ulong interfaceLuid);

    [DllImport("fwpuclnt.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern uint FwpmEngineOpen0(string serverName, uint authnService, IntPtr authIdentity, IntPtr session, out IntPtr engineHandle);

    [DllImport("fwpuclnt.dll", ExactSpelling = true)]
    private static extern uint FwpmEngineClose0(IntPtr engineHandle);

    [DllImport("fwpuclnt.dll", ExactSpelling = true)]
    private static extern uint FwpmTransactionBegin0(IntPtr engineHandle, uint flags);

    [DllImport("fwpuclnt.dll", ExactSpelling = true)]
    private static extern uint FwpmTransactionCommit0(IntPtr engineHandle);

    [DllImport("fwpuclnt.dll", ExactSpelling = true)]
    private static extern uint FwpmTransactionAbort0(IntPtr engineHandle);

    [DllImport("fwpuclnt.dll", ExactSpelling = true)]
    private static extern uint FwpmProviderAdd0(IntPtr engineHandle, ref FWPM_PROVIDER0 provider, IntPtr sd);

    [DllImport("fwpuclnt.dll", ExactSpelling = true)]
    private static extern uint FwpmProviderGetByKey0(IntPtr engineHandle, ref Guid key, out IntPtr provider);

    [DllImport("fwpuclnt.dll", ExactSpelling = true)]
    private static extern uint FwpmProviderDeleteByKey0(IntPtr engineHandle, ref Guid key);

    [DllImport("fwpuclnt.dll", ExactSpelling = true)]
    private static extern uint FwpmSubLayerAdd0(IntPtr engineHandle, ref FWPM_SUBLAYER0 subLayer, IntPtr sd);

    [DllImport("fwpuclnt.dll", ExactSpelling = true)]
    private static extern uint FwpmSubLayerGetByKey0(IntPtr engineHandle, ref Guid key, out IntPtr subLayer);

    [DllImport("fwpuclnt.dll", ExactSpelling = true)]
    private static extern uint FwpmSubLayerDeleteByKey0(IntPtr engineHandle, ref Guid key);

    [DllImport("fwpuclnt.dll", ExactSpelling = true)]
    private static extern uint FwpmFilterAdd0(IntPtr engineHandle, ref FWPM_FILTER0 filter, IntPtr sd, out ulong id);

    [DllImport("fwpuclnt.dll", ExactSpelling = true)]
    private static extern uint FwpmFilterDeleteById0(IntPtr engineHandle, ulong id);

    [DllImport("fwpuclnt.dll", ExactSpelling = true)]
    private static extern uint FwpmFilterCreateEnumHandle0(IntPtr engineHandle, ref FWPM_FILTER_ENUM_TEMPLATE0 enumTemplate, out IntPtr enumHandle);

    [DllImport("fwpuclnt.dll", ExactSpelling = true)]
    private static extern uint FwpmFilterEnum0(IntPtr engineHandle, IntPtr enumHandle, uint numEntriesRequested, out IntPtr entries, out uint numEntriesReturned);

    [DllImport("fwpuclnt.dll", ExactSpelling = true)]
    private static extern uint FwpmFilterDestroyEnumHandle0(IntPtr engineHandle, IntPtr enumHandle);

    [DllImport("fwpuclnt.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern uint FwpmGetAppIdFromFileName0(string fileName, out IntPtr appId);

    [DllImport("fwpuclnt.dll", ExactSpelling = true)]
    private static extern void FwpmFreeMemory0(ref IntPtr p);

    public static int GetAllLayerCount() { return AllLayers.Length; }

    public static ulong GetInterfaceLuidByIndex(int interfaceIndex)
    {
        if (interfaceIndex <= 0) throw new ArgumentOutOfRangeException("interfaceIndex");
        ulong luid;
        int err = ConvertInterfaceIndexToLuid((uint)interfaceIndex, out luid);
        if (err != 0 || luid == 0)
            throw new Win32Exception(err, "Ağ bağdaştırıcısı LUID okunamadı (index " + interfaceIndex + ").");
        return luid;
    }

    public static ulong GetInterfaceLuidByAlias(string interfaceAlias)
    {
        if (String.IsNullOrWhiteSpace(interfaceAlias)) throw new ArgumentException("Arayüz adı boş olamaz.");
        ulong luid;
        int err = ConvertInterfaceAliasToLuid(interfaceAlias, out luid);
        if (err != 0 || luid == 0)
            throw new Win32Exception(err, "Ağ bağdaştırıcısı LUID okunamadı (" + interfaceAlias + ").");
        return luid;
    }

    public static ulong GetLoopbackLuid()
    {
        ulong luid;
        if (ConvertInterfaceIndexToLuid(1u, out luid) == 0 && luid != 0) return luid;
        foreach (NetworkInterface nic in NetworkInterface.GetAllNetworkInterfaces())
        {
            if (nic.NetworkInterfaceType != NetworkInterfaceType.Loopback) continue;
            IPv4InterfaceProperties v4 = nic.GetIPProperties().GetIPv4Properties();
            if (v4 != null && v4.Index > 0 && ConvertInterfaceIndexToLuid((uint)v4.Index, out luid) == 0 && luid != 0)
                return luid;
        }
        throw new InvalidOperationException("Loopback arayüz LUID bulunamadı.");
    }

    public static byte[] GetAppIdBlobBytes(string path)
    {
        if (String.IsNullOrWhiteSpace(path)) throw new ArgumentException("Uygulama yolu boş olamaz.");
        if (String.Equals(path, "System", StringComparison.OrdinalIgnoreCase))
            return Encoding.Unicode.GetBytes("system\0");
        IntPtr blobPtr = IntPtr.Zero;
        uint status = FwpmGetAppIdFromFileName0(path, out blobPtr);
        if (status != 0 || blobPtr == IntPtr.Zero)
            throw new Win32Exception((int)status, "WFP AppId çözümlenemedi: " + path + " (0x" + status.ToString("X8") + ")");
        try
        {
            FWP_BYTE_BLOB blob = (FWP_BYTE_BLOB)Marshal.PtrToStructure(blobPtr, typeof(FWP_BYTE_BLOB));
            if (blob.size == 0 || blob.data == IntPtr.Zero)
                throw new InvalidOperationException("WFP AppId boş döndü: " + path);
            byte[] bytes = new byte[blob.size];
            Marshal.Copy(blob.data, bytes, 0, (int)blob.size);
            return bytes;
        }
        finally
        {
            if (blobPtr != IntPtr.Zero) FwpmFreeMemory0(ref blobPtr);
        }
    }

    public static Dictionary<string, int> ValidateStructLayouts()
    {
        Dictionary<string, int> map = new Dictionary<string, int>();
        map["FWPM_DISPLAY_DATA0"] = Marshal.SizeOf(typeof(FWPM_DISPLAY_DATA0));
        map["FWP_BYTE_BLOB"] = Marshal.SizeOf(typeof(FWP_BYTE_BLOB));
        map["FWP_VALUE0"] = Marshal.SizeOf(typeof(FWP_VALUE0));
        map["FWPM_FILTER_CONDITION0"] = Marshal.SizeOf(typeof(FWPM_FILTER_CONDITION0));
        map["FWPM_ACTION0"] = Marshal.SizeOf(typeof(FWPM_ACTION0));
        map["FWPM_PROVIDER0"] = Marshal.SizeOf(typeof(FWPM_PROVIDER0));
        map["FWPM_SUBLAYER0"] = Marshal.SizeOf(typeof(FWPM_SUBLAYER0));
        map["FWPM_FILTER0"] = Marshal.SizeOf(typeof(FWPM_FILTER0));
        map["FWPM_FILTER_ENUM_TEMPLATE0"] = Marshal.SizeOf(typeof(FWPM_FILTER_ENUM_TEMPLATE0));
        map["FWP_V4_ADDR_AND_MASK"] = Marshal.SizeOf(typeof(FWP_V4_ADDR_AND_MASK));
        map["FWPM_FILTER0.layerKey"] = (int)Marshal.OffsetOf(typeof(FWPM_FILTER0), "layerKey");
        map["FWPM_FILTER0.subLayerKey"] = (int)Marshal.OffsetOf(typeof(FWPM_FILTER0), "subLayerKey");
        map["FWPM_FILTER0.weight"] = (int)Marshal.OffsetOf(typeof(FWPM_FILTER0), "weight");
        map["FWPM_FILTER0.numFilterConditions"] = (int)Marshal.OffsetOf(typeof(FWPM_FILTER0), "numFilterConditions");
        map["FWPM_FILTER0.filterCondition"] = (int)Marshal.OffsetOf(typeof(FWPM_FILTER0), "filterCondition");
        map["FWPM_FILTER0.action"] = (int)Marshal.OffsetOf(typeof(FWPM_FILTER0), "action");
        map["FWPM_FILTER0.rawContext"] = (int)Marshal.OffsetOf(typeof(FWPM_FILTER0), "rawContext");
        map["FWPM_FILTER0.filterId"] = (int)Marshal.OffsetOf(typeof(FWPM_FILTER0), "filterId");
        map["FWPM_FILTER0.effectiveWeight"] = (int)Marshal.OffsetOf(typeof(FWPM_FILTER0), "effectiveWeight");
        if (IntPtr.Size == 8)
        {
            if (map["FWPM_DISPLAY_DATA0"] != 16 || map["FWP_BYTE_BLOB"] != 16 || map["FWP_VALUE0"] != 16 ||
                map["FWPM_FILTER_CONDITION0"] != 40 || map["FWPM_ACTION0"] != 20 || map["FWPM_PROVIDER0"] != 64 ||
                map["FWPM_SUBLAYER0"] != 72 || map["FWPM_FILTER0"] != 200 || map["FWPM_FILTER_ENUM_TEMPLATE0"] != 72 ||
                map["FWP_V4_ADDR_AND_MASK"] != 8 || map["FWPM_FILTER0.action"] != 128 || map["FWPM_FILTER0.rawContext"] != 152)
                throw new InvalidOperationException("WFP x64 struct ABI layout mismatch.");
        }
        return map;
    }

    private static Guid DeriveGuid(string input)
    {
        using (SHA256 sha = SHA256.Create())
        {
            byte[] hash = sha.ComputeHash(Encoding.UTF8.GetBytes(input));
            byte[] g = new byte[16];
            Array.Copy(hash, 0, g, 0, 16);
            g[7] = (byte)((g[7] & 0x0F) | 0x40);
            g[8] = (byte)((g[8] & 0x3F) | 0x80);
            return new Guid(g);
        }
    }

    private static bool IsAleLayer(Guid layer)
    {
        return layer == LAYER_ALE_AUTH_CONNECT_V4 || layer == LAYER_ALE_AUTH_RECV_ACCEPT_V4 ||
               layer == LAYER_ALE_AUTH_CONNECT_V6 || layer == LAYER_ALE_AUTH_RECV_ACCEPT_V6;
    }

    private static bool IsTransportLayer(Guid layer)
    {
        return layer == LAYER_OUTBOUND_TRANSPORT_V4 || layer == LAYER_INBOUND_TRANSPORT_V4 ||
               layer == LAYER_OUTBOUND_TRANSPORT_V6 || layer == LAYER_INBOUND_TRANSPORT_V6;
    }

    private static string GetLayerName(Guid layer)
    {
        for (int i = 0; i < AllLayers.Length; i++)
            if (AllLayers[i].Key == layer) return AllLayers[i].Value;
        return layer.ToString();
    }

    private static MultihopWfpFilterSpec MakeSpec(
        string sessionId, string name, Guid layer, uint action, byte weight,
        bool isLoopback, ulong ifLuid, byte proto, string localCidr, string remoteCidr,
        int localPort, int remotePort, string appPath)
    {
        // Hard security invariant: NO permit filter may EVER omit both InterfaceLuid and Loopback!
        if (action == FWP_ACTION_PERMIT && ifLuid == 0 && !isLoopback)
            throw new InvalidOperationException("Güvenlik ihlali: Arayüzsüz WFP izin kuralı oluşturulamaz (" + name + ").");
        // Layer condition-compatibility guard (prevents FWP_E_CONDITION_NOT_FOUND at runtime).
        if (!IsAleLayer(layer) && !String.IsNullOrEmpty(appPath))
            throw new InvalidOperationException("WFP AppId yalnızca ALE katmanında kullanılabilir (" + name + ").");
        if (!IsAleLayer(layer) && !IsTransportLayer(layer) && (proto != 0 || localPort > 0 || remotePort > 0))
            throw new InvalidOperationException("WFP protokol/port yalnızca ALE/Transport katmanlarında kullanılabilir (" + name + ").");

        int condCount = 0;
        if (isLoopback) condCount++;
        if (ifLuid > 0) condCount++;
        if (proto != 0) condCount++;
        if (!String.IsNullOrEmpty(localCidr)) condCount++;
        if (!String.IsNullOrEmpty(remoteCidr)) condCount++;
        if (localPort > 0) condCount++;
        if (remotePort > 0) condCount++;
        if (!String.IsNullOrEmpty(appPath)) condCount++;

        string canonical = String.Format("{0}|{1}|{2}|{3}|{4}|{5}|{6}|{7}|{8}|{9}|{10}|{11}|{12}",
            sessionId ?? "", GetLayerName(layer), action, weight, isLoopback ? 1 : 0, ifLuid,
            proto, localCidr ?? "", remoteCidr ?? "", localPort, remotePort,
            (appPath ?? "").ToLowerInvariant(), name);

        return new MultihopWfpFilterSpec {
            FilterKey = DeriveGuid("WFP:" + canonical),
            Name = "WireGuard Multihop WFP - " + name,
            LayerKey = layer,
            LayerName = GetLayerName(layer),
            Action = action,
            Weight = weight,
            IsLoopbackCondition = isLoopback,
            InterfaceLuid = ifLuid,
            Protocol = proto,
            LocalAddressCidr = localCidr,
            RemoteAddressCidr = remoteCidr,
            LocalPort = localPort,
            RemotePort = remotePort,
            AppPath = appPath,
            ConditionCount = condCount,
            CanonicalKey = canonical
        };
    }

    private static string RequireIPv4HostCidr(string ip)
    {
        IPAddress parsed;
        if (String.IsNullOrWhiteSpace(ip) || !IPAddress.TryParse(ip.Trim(), out parsed) ||
            parsed.AddressFamily != AddressFamily.InterNetwork)
            throw new ArgumentException("Geçersiz IPv4 adresi: " + ip);
        return parsed.ToString() + "/32";
    }

    public static MultihopWfpFilterSpec[] BuildFilterSpecs(MultihopWfpPolicy p)
    {
        if (p == null) throw new ArgumentNullException("p");
        List<MultihopWfpFilterSpec> list = new List<MultihopWfpFilterSpec>();
        string sid = String.IsNullOrWhiteSpace(p.SessionId) ? "lockdown" : p.SessionId;

        if (String.Equals(p.Mode, "Lockdown", StringComparison.OrdinalIgnoreCase))
        {
            for (int i = 0; i < AllLayers.Length; i++)
            {
                list.Add(MakeSpec(sid, "Lockdown [" + AllLayers[i].Value + "]", AllLayers[i].Key,
                    FWP_ACTION_BLOCK, 15, false, 0, 0, null, null, 0, 0, null));
            }
            return list.ToArray();
        }

        // 1. Default-Deny Catch-All BLOCK at Weight 1 across ALL 14 layers (7 IPv4 + 7 IPv6).
        //    Any adapter not explicitly whitelisted below (including newly hot-plugged adapters)
        //    is 100% dropped in the kernel for all protocols, inbound and outbound.
        for (int i = 0; i < AllLayers.Length; i++)
        {
            list.Add(MakeSpec(sid, "Default Block [" + AllLayers[i].Value + "]", AllLayers[i].Key,
                FWP_ACTION_BLOCK, 1, false, 0, 0, null, null, 0, 0, null));
        }

        // 2. Loopback ONLY (FWP_CONDITION_FLAG_IS_LOOPBACK + 127.0.0.0/8 on IPv4; ::1/128 on IPv6).
        //    Never touches any physical or virtual NIC.
        Guid[] v4LoopLayers = new Guid[] {
            LAYER_ALE_AUTH_CONNECT_V4, LAYER_ALE_AUTH_RECV_ACCEPT_V4,
            LAYER_OUTBOUND_TRANSPORT_V4, LAYER_INBOUND_TRANSPORT_V4,
            LAYER_OUTBOUND_IPPACKET_V4, LAYER_INBOUND_IPPACKET_V4
        };
        for (int i = 0; i < v4LoopLayers.Length; i++)
        {
            list.Add(MakeSpec(sid, "Allow Loopback V4 [" + GetLayerName(v4LoopLayers[i]) + "]", v4LoopLayers[i],
                FWP_ACTION_PERMIT, 10, true, 0, 0, "127.0.0.0/8", "127.0.0.0/8", 0, 0, null));
        }
        list.Add(MakeSpec(sid, "Allow Loopback ICMP Error V4", LAYER_OUTBOUND_ICMP_ERROR_V4,
            FWP_ACTION_PERMIT, 10, true, 0, 0, "127.0.0.0/8", "127.0.0.0/8", 0, 0, null));

        Guid[] v6LoopLayers = new Guid[] {
            LAYER_ALE_AUTH_CONNECT_V6, LAYER_ALE_AUTH_RECV_ACCEPT_V6,
            LAYER_OUTBOUND_TRANSPORT_V6, LAYER_INBOUND_TRANSPORT_V6,
            LAYER_OUTBOUND_IPPACKET_V6, LAYER_INBOUND_IPPACKET_V6
        };
        for (int i = 0; i < v6LoopLayers.Length; i++)
        {
            list.Add(MakeSpec(sid, "Allow Loopback V6 [" + GetLayerName(v6LoopLayers[i]) + "]", v6LoopLayers[i],
                FWP_ACTION_PERMIT, 10, true, 0, 0, "::1/128", "::1/128", 0, 0, null));
        }

        // 3. Pinned Physical Upstream DHCP (Weight 13: ONLY on the single pinned PhysicalLuid,
        //    ONLY svchost.exe UDP 68<->67, NEVER on Wi-Fi/vEthernet/other NICs).
        if (p.AllowPhysicalDhcp && p.PhysicalLuid > 0 && !String.IsNullOrWhiteSpace(p.SvchostPath))
        {
            list.Add(MakeSpec(sid, "Allow Physical DHCP Out ALE", LAYER_ALE_AUTH_CONNECT_V4,
                FWP_ACTION_PERMIT, 13, false, p.PhysicalLuid, PROTO_UDP, null, null, 68, 67, p.SvchostPath));
            list.Add(MakeSpec(sid, "Allow Physical DHCP In ALE", LAYER_ALE_AUTH_RECV_ACCEPT_V4,
                FWP_ACTION_PERMIT, 13, false, p.PhysicalLuid, PROTO_UDP, null, null, 68, 67, null));
            list.Add(MakeSpec(sid, "Allow Physical DHCP Out Transport", LAYER_OUTBOUND_TRANSPORT_V4,
                FWP_ACTION_PERMIT, 13, false, p.PhysicalLuid, PROTO_UDP, null, null, 68, 67, null));
            list.Add(MakeSpec(sid, "Allow Physical DHCP In Transport", LAYER_INBOUND_TRANSPORT_V4,
                FWP_ACTION_PERMIT, 13, false, p.PhysicalLuid, PROTO_UDP, null, null, 68, 67, null));

            HashSet<string> dhcpTargets = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            dhcpTargets.Add("255.255.255.255/32");
            if (p.PhysicalDhcpServers != null)
            {
                for (int i = 0; i < p.PhysicalDhcpServers.Length; i++)
                {
                    if (!String.IsNullOrWhiteSpace(p.PhysicalDhcpServers[i]))
                        dhcpTargets.Add(RequireIPv4HostCidr(p.PhysicalDhcpServers[i]));
                }
            }
            List<string> sortedDhcp = new List<string>(dhcpTargets);
            sortedDhcp.Sort(StringComparer.Ordinal);
            for (int i = 0; i < sortedDhcp.Count; i++)
            {
                string target = sortedDhcp[i];
                list.Add(MakeSpec(sid, "Allow Physical DHCP Out IP " + target, LAYER_OUTBOUND_IPPACKET_V4,
                    FWP_ACTION_PERMIT, 13, false, p.PhysicalLuid, 0, null, target, 0, 0, null));
                list.Add(MakeSpec(sid, "Allow Physical DHCP In IP " + target, LAYER_INBOUND_IPPACKET_V4,
                    FWP_ACTION_PERMIT, 13, false, p.PhysicalLuid, 0, null, target, 0, 0, null));
            }
        }

        // 4. Main WireGuard Outer Transport (Multihop & MultihopTor):
        //    STRICTLY pinned to the single PhysicalLuid + UDP + exact MainEndpointIPv4:MainEndpointPort
        //    + wireguard.exe (and kernel WSK System process for WireGuardNT).
        if (!String.IsNullOrWhiteSpace(p.MainEndpointIPv4) && p.MainEndpointPort > 0)
        {
            if (p.PhysicalLuid == 0) throw new InvalidOperationException("Main fiziksel bağdaştırıcı LUID belirlenemedi.");
            if (String.IsNullOrWhiteSpace(p.WireGuardPath)) throw new InvalidOperationException("WireGuard uygulama yolu eksik.");
            string mainCidr = RequireIPv4HostCidr(p.MainEndpointIPv4);
            list.Add(MakeSpec(sid, "Allow Main WG Out ALE (wireguard.exe)", LAYER_ALE_AUTH_CONNECT_V4,
                FWP_ACTION_PERMIT, 10, false, p.PhysicalLuid, PROTO_UDP, null, mainCidr, 0, p.MainEndpointPort, p.WireGuardPath));
            list.Add(MakeSpec(sid, "Allow Main WG Out ALE (WireGuardNT)", LAYER_ALE_AUTH_CONNECT_V4,
                FWP_ACTION_PERMIT, 10, false, p.PhysicalLuid, PROTO_UDP, null, mainCidr, 0, p.MainEndpointPort, "System"));
            list.Add(MakeSpec(sid, "Allow Main WG In ALE", LAYER_ALE_AUTH_RECV_ACCEPT_V4,
                FWP_ACTION_PERMIT, 10, false, p.PhysicalLuid, PROTO_UDP, null, mainCidr, 0, p.MainEndpointPort, null));
            list.Add(MakeSpec(sid, "Allow Main WG Out Transport", LAYER_OUTBOUND_TRANSPORT_V4,
                FWP_ACTION_PERMIT, 10, false, p.PhysicalLuid, PROTO_UDP, null, mainCidr, 0, p.MainEndpointPort, null));
            list.Add(MakeSpec(sid, "Allow Main WG In Transport", LAYER_INBOUND_TRANSPORT_V4,
                FWP_ACTION_PERMIT, 10, false, p.PhysicalLuid, PROTO_UDP, null, mainCidr, 0, p.MainEndpointPort, null));
            list.Add(MakeSpec(sid, "Allow Main WG Out IP", LAYER_OUTBOUND_IPPACKET_V4,
                FWP_ACTION_PERMIT, 10, false, p.PhysicalLuid, 0, null, mainCidr, 0, 0, null));
            list.Add(MakeSpec(sid, "Allow Main WG In IP", LAYER_INBOUND_IPPACKET_V4,
                FWP_ACTION_PERMIT, 10, false, p.PhysicalLuid, 0, null, mainCidr, 0, 0, null));
        }

        // 5. Temporary Bootstrap DNS on Main.dns tunnel ONLY (UDP 53, TCP 53, TCP 443 DoH for svchost.exe).
        if (p.BootstrapDnsLuid > 0 && p.BootstrapDnsServers != null && p.BootstrapDnsServers.Length > 0)
        {
            if (String.IsNullOrWhiteSpace(p.SvchostPath)) throw new InvalidOperationException("svchost.exe yolu eksik.");
            List<string> servers = new List<string>();
            for (int i = 0; i < p.BootstrapDnsServers.Length; i++)
            {
                if (!String.IsNullOrWhiteSpace(p.BootstrapDnsServers[i]))
                    servers.Add(RequireIPv4HostCidr(p.BootstrapDnsServers[i]));
            }
            servers.Sort(StringComparer.Ordinal);
            for (int i = 0; i < servers.Count; i++)
            {
                string dns = servers[i];
                byte[] protos = new byte[] { PROTO_UDP, PROTO_TCP, PROTO_TCP };
                int[] ports = new int[] { 53, 53, 443 };
                string[] tags = new string[] { "UDP53", "TCP53", "DoH443" };
                for (int k = 0; k < 3; k++)
                {
                    list.Add(MakeSpec(sid, "Allow Bootstrap DNS " + tags[k] + " Out ALE " + dns, LAYER_ALE_AUTH_CONNECT_V4,
                        FWP_ACTION_PERMIT, 10, false, p.BootstrapDnsLuid, protos[k], null, dns, 0, ports[k], p.SvchostPath));
                    list.Add(MakeSpec(sid, "Allow Bootstrap DNS " + tags[k] + " Out Trans " + dns, LAYER_OUTBOUND_TRANSPORT_V4,
                        FWP_ACTION_PERMIT, 10, false, p.BootstrapDnsLuid, protos[k], null, dns, 0, ports[k], null));
                    list.Add(MakeSpec(sid, "Allow Bootstrap DNS " + tags[k] + " In Trans " + dns, LAYER_INBOUND_TRANSPORT_V4,
                        FWP_ACTION_PERMIT, 10, false, p.BootstrapDnsLuid, protos[k], null, dns, 0, ports[k], null));
                }
                list.Add(MakeSpec(sid, "Allow Bootstrap DNS UDP53 In ALE " + dns, LAYER_ALE_AUTH_RECV_ACCEPT_V4,
                    FWP_ACTION_PERMIT, 10, false, p.BootstrapDnsLuid, PROTO_UDP, null, dns, 0, 53, null));
                list.Add(MakeSpec(sid, "Allow Bootstrap DNS Out IP " + dns, LAYER_OUTBOUND_IPPACKET_V4,
                    FWP_ACTION_PERMIT, 10, false, p.BootstrapDnsLuid, 0, null, dns, 0, 0, null));
                list.Add(MakeSpec(sid, "Allow Bootstrap DNS In IP " + dns, LAYER_INBOUND_IPPACKET_V4,
                    FWP_ACTION_PERMIT, 10, false, p.BootstrapDnsLuid, 0, null, dns, 0, 0, null));
            }
        }

        // 6. Pinned Multihop UDP Relays (Middle on Main; Exit on Main or Middle):
        //    Exact 6-tuple + UpstreamInterfaceLuid + Multihop.exe AppId.
        if (p.Relays != null)
        {
            for (int i = 0; i < p.Relays.Length; i++)
            {
                MultihopWfpRelaySpec r = p.Relays[i];
                if (r == null) continue;
                if (r.UpstreamInterfaceLuid == 0 || r.RemotePort <= 0 || String.IsNullOrWhiteSpace(r.ProgramPath))
                    throw new InvalidOperationException("Relay WFP tanımı eksik: " + (r.Name ?? ""));
                string loc = RequireIPv4HostCidr(r.LocalAddress);
                string rem = RequireIPv4HostCidr(r.RemoteAddress);
                string tag = r.Name ?? ("Relay" + i);
                list.Add(MakeSpec(sid, "Allow " + tag + " Relay Out ALE", LAYER_ALE_AUTH_CONNECT_V4,
                    FWP_ACTION_PERMIT, 10, false, r.UpstreamInterfaceLuid, PROTO_UDP, loc, rem, r.LocalPort, r.RemotePort, r.ProgramPath));
                list.Add(MakeSpec(sid, "Allow " + tag + " Relay In ALE", LAYER_ALE_AUTH_RECV_ACCEPT_V4,
                    FWP_ACTION_PERMIT, 10, false, r.UpstreamInterfaceLuid, PROTO_UDP, loc, rem, r.LocalPort, r.RemotePort, null));
                list.Add(MakeSpec(sid, "Allow " + tag + " Relay Out Trans", LAYER_OUTBOUND_TRANSPORT_V4,
                    FWP_ACTION_PERMIT, 10, false, r.UpstreamInterfaceLuid, PROTO_UDP, loc, rem, r.LocalPort, r.RemotePort, null));
                list.Add(MakeSpec(sid, "Allow " + tag + " Relay In Trans", LAYER_INBOUND_TRANSPORT_V4,
                    FWP_ACTION_PERMIT, 10, false, r.UpstreamInterfaceLuid, PROTO_UDP, loc, rem, r.LocalPort, r.RemotePort, null));
                list.Add(MakeSpec(sid, "Allow " + tag + " Relay Out IP", LAYER_OUTBOUND_IPPACKET_V4,
                    FWP_ACTION_PERMIT, 10, false, r.UpstreamInterfaceLuid, 0, loc, rem, 0, 0, null));
                list.Add(MakeSpec(sid, "Allow " + tag + " Relay In IP", LAYER_INBOUND_IPPACKET_V4,
                    FWP_ACTION_PERMIT, 10, false, r.UpstreamInterfaceLuid, 0, loc, rem, 0, 0, null));
            }
        }

        // 7. Exit Tunnel Application Traffic (Pure Multihop ONLY; REVOKED when Tor attaches!).
        if (p.ExitTunnelLuid > 0)
        {
            list.Add(MakeSpec(sid, "Allow Exit Tunnel Out ALE", LAYER_ALE_AUTH_CONNECT_V4,
                FWP_ACTION_PERMIT, 10, false, p.ExitTunnelLuid, 0, null, null, 0, 0, null));
            list.Add(MakeSpec(sid, "Allow Exit Tunnel Out Trans", LAYER_OUTBOUND_TRANSPORT_V4,
                FWP_ACTION_PERMIT, 10, false, p.ExitTunnelLuid, 0, null, null, 0, 0, null));
            list.Add(MakeSpec(sid, "Allow Exit Tunnel In Trans", LAYER_INBOUND_TRANSPORT_V4,
                FWP_ACTION_PERMIT, 10, false, p.ExitTunnelLuid, 0, null, null, 0, 0, null));
            list.Add(MakeSpec(sid, "Allow Exit Tunnel Out IP", LAYER_OUTBOUND_IPPACKET_V4,
                FWP_ACTION_PERMIT, 10, false, p.ExitTunnelLuid, 0, null, null, 0, 0, null));
            list.Add(MakeSpec(sid, "Allow Exit Tunnel In IP", LAYER_INBOUND_IPPACKET_V4,
                FWP_ACTION_PERMIT, 10, false, p.ExitTunnelLuid, 0, null, null, 0, 0, null));
            list.Add(MakeSpec(sid, "Allow Exit Tunnel ICMP Error", LAYER_OUTBOUND_ICMP_ERROR_V4,
                FWP_ACTION_PERMIT, 10, false, p.ExitTunnelLuid, 0, null, null, 0, 0, null));
        }

        // 8. Temporary AutoTor Exit MTU Probe (ICMPv4 1.1.1.1 ONLY on ExitLuid).
        if (p.ExitMtuProbeLuid > 0 && !String.IsNullOrWhiteSpace(p.ExitMtuProbeProgram))
        {
            const string probeTarget = "1.1.1.1/32";
            list.Add(MakeSpec(sid, "Allow Exit MTU Probe Out ALE", LAYER_ALE_AUTH_CONNECT_V4,
                FWP_ACTION_PERMIT, 10, false, p.ExitMtuProbeLuid, PROTO_ICMP, null, probeTarget, 0, 0, p.ExitMtuProbeProgram));
            list.Add(MakeSpec(sid, "Allow Exit MTU Probe Out Trans", LAYER_OUTBOUND_TRANSPORT_V4,
                FWP_ACTION_PERMIT, 10, false, p.ExitMtuProbeLuid, PROTO_ICMP, null, probeTarget, 0, 0, null));
            list.Add(MakeSpec(sid, "Allow Exit MTU Probe In Trans", LAYER_INBOUND_TRANSPORT_V4,
                FWP_ACTION_PERMIT, 10, false, p.ExitMtuProbeLuid, PROTO_ICMP, null, probeTarget, 0, 0, null));
            list.Add(MakeSpec(sid, "Allow Exit MTU Probe Out IP", LAYER_OUTBOUND_IPPACKET_V4,
                FWP_ACTION_PERMIT, 10, false, p.ExitMtuProbeLuid, 0, null, probeTarget, 0, 0, null));
            list.Add(MakeSpec(sid, "Allow Exit MTU Probe In IP", LAYER_INBOUND_IPPACKET_V4,
                FWP_ACTION_PERMIT, 10, false, p.ExitMtuProbeLuid, 0, null, probeTarget, 0, 0, null));
        }

        // 9. Tor Upstream Relay (TorOnly on PhysicalLuid OR MultihopTor on ExitLuid):
        //    STRICTLY Multihop.exe TCP from exact UpstreamLocalIPv4 on exact TorUpstreamLuid,
        //    with Weight 12 BLOCK on ALL private/LAN/loopback/link-local/multicast/broadcast targets!
        if (p.TorUpstreamLuid > 0)
        {
            if (String.IsNullOrWhiteSpace(p.TorUpstreamProgram)) throw new InvalidOperationException("Tor aktarım uygulama yolu eksik.");
            string loc = RequireIPv4HostCidr(p.TorUpstreamLocalIPv4);
            for (int i = 0; i < BlockedNonPublicCidrs.Length; i++)
            {
                string cidr = BlockedNonPublicCidrs[i];
                list.Add(MakeSpec(sid, "Block Tor Upstream NonPublic Out ALE " + cidr, LAYER_ALE_AUTH_CONNECT_V4,
                    FWP_ACTION_BLOCK, 12, false, p.TorUpstreamLuid, PROTO_TCP, null, cidr, 0, 0, null));
                list.Add(MakeSpec(sid, "Block Tor Upstream NonPublic Out Trans " + cidr, LAYER_OUTBOUND_TRANSPORT_V4,
                    FWP_ACTION_BLOCK, 12, false, p.TorUpstreamLuid, PROTO_TCP, null, cidr, 0, 0, null));
                list.Add(MakeSpec(sid, "Block Tor Upstream NonPublic Out IP " + cidr, LAYER_OUTBOUND_IPPACKET_V4,
                    FWP_ACTION_BLOCK, 12, false, p.TorUpstreamLuid, 0, null, cidr, 0, 0, null));
            }
            list.Add(MakeSpec(sid, "Allow Tor Upstream Out ALE", LAYER_ALE_AUTH_CONNECT_V4,
                FWP_ACTION_PERMIT, 10, false, p.TorUpstreamLuid, PROTO_TCP, loc, null, 0, 0, p.TorUpstreamProgram));
            list.Add(MakeSpec(sid, "Allow Tor Upstream Out Trans", LAYER_OUTBOUND_TRANSPORT_V4,
                FWP_ACTION_PERMIT, 10, false, p.TorUpstreamLuid, PROTO_TCP, loc, null, 0, 0, null));
            list.Add(MakeSpec(sid, "Allow Tor Upstream In Trans", LAYER_INBOUND_TRANSPORT_V4,
                FWP_ACTION_PERMIT, 10, false, p.TorUpstreamLuid, PROTO_TCP, loc, null, 0, 0, null));
            list.Add(MakeSpec(sid, "Allow Tor Upstream Out IP", LAYER_OUTBOUND_IPPACKET_V4,
                FWP_ACTION_PERMIT, 10, false, p.TorUpstreamLuid, 0, loc, null, 0, 0, null));
            list.Add(MakeSpec(sid, "Allow Tor Upstream In IP", LAYER_INBOUND_IPPACKET_V4,
                FWP_ACTION_PERMIT, 10, false, p.TorUpstreamLuid, 0, loc, null, 0, 0, null));
        }

        // 10. TorTun Virtual Interface (TCP + UDP 53 DNS ONLY; QUIC/WebRTC/ICMP/IPv6 blocked!).
        if (p.TorTunLuid > 0)
        {
            list.Add(MakeSpec(sid, "Allow TorTun TCP Out ALE", LAYER_ALE_AUTH_CONNECT_V4,
                FWP_ACTION_PERMIT, 10, false, p.TorTunLuid, PROTO_TCP, null, null, 0, 0, null));
            list.Add(MakeSpec(sid, "Allow TorTun TCP Out Trans", LAYER_OUTBOUND_TRANSPORT_V4,
                FWP_ACTION_PERMIT, 10, false, p.TorTunLuid, PROTO_TCP, null, null, 0, 0, null));
            list.Add(MakeSpec(sid, "Allow TorTun TCP In Trans", LAYER_INBOUND_TRANSPORT_V4,
                FWP_ACTION_PERMIT, 10, false, p.TorTunLuid, PROTO_TCP, null, null, 0, 0, null));
            list.Add(MakeSpec(sid, "Allow TorTun DNS Out ALE", LAYER_ALE_AUTH_CONNECT_V4,
                FWP_ACTION_PERMIT, 10, false, p.TorTunLuid, PROTO_UDP, null, null, 0, 53, null));
            list.Add(MakeSpec(sid, "Allow TorTun DNS In ALE", LAYER_ALE_AUTH_RECV_ACCEPT_V4,
                FWP_ACTION_PERMIT, 10, false, p.TorTunLuid, PROTO_UDP, null, null, 0, 53, null));
            list.Add(MakeSpec(sid, "Allow TorTun DNS Out Trans", LAYER_OUTBOUND_TRANSPORT_V4,
                FWP_ACTION_PERMIT, 10, false, p.TorTunLuid, PROTO_UDP, null, null, 0, 53, null));
            list.Add(MakeSpec(sid, "Allow TorTun DNS In Trans", LAYER_INBOUND_TRANSPORT_V4,
                FWP_ACTION_PERMIT, 10, false, p.TorTunLuid, PROTO_UDP, null, null, 0, 53, null));
            list.Add(MakeSpec(sid, "Allow TorTun Out IP", LAYER_OUTBOUND_IPPACKET_V4,
                FWP_ACTION_PERMIT, 10, false, p.TorTunLuid, 0, null, null, 0, 0, null));
            list.Add(MakeSpec(sid, "Allow TorTun In IP", LAYER_INBOUND_IPPACKET_V4,
                FWP_ACTION_PERMIT, 10, false, p.TorTunLuid, 0, null, null, 0, 0, null));
        }

        return list.ToArray();
    }

    private static string FormatFilterDigestLine(Guid filterKey, Guid layerKey, uint action, byte weight, uint condCount)
    {
        return filterKey.ToString("N") + "|" + layerKey.ToString("N") + "|" + action.ToString("X8") + "|" + weight + "|" + condCount;
    }

    private static string HashSortedLines(List<string> lines)
    {
        lines.Sort(StringComparer.Ordinal);
        string joined = String.Join("\n", lines.ToArray());
        using (SHA256 sha = SHA256.Create())
        {
            return BitConverter.ToString(sha.ComputeHash(Encoding.UTF8.GetBytes(joined))).Replace("-", "");
        }
    }

    public static string ComputeExpectedFingerprint(MultihopWfpFilterSpec[] specs)
    {
        List<string> lines = new List<string>(specs.Length);
        for (int i = 0; i < specs.Length; i++)
        {
            MultihopWfpFilterSpec s = specs[i];
            lines.Add(FormatFilterDigestLine(s.FilterKey, s.LayerKey, s.Action, s.Weight, (uint)s.ConditionCount));
        }
        return HashSortedLines(lines);
    }

    private static uint ParseIPv4HostOrder(string ipText)
    {
        IPAddress ip = IPAddress.Parse(ipText);
        if (ip.AddressFamily != AddressFamily.InterNetwork) throw new ArgumentException("IPv4 bekleniyor: " + ipText);
        byte[] b = ip.GetAddressBytes();
        return ((uint)b[0] << 24) | ((uint)b[1] << 16) | ((uint)b[2] << 8) | (uint)b[3];
    }

    private static void ParseCidrV4(string cidr, out uint addr, out uint mask)
    {
        string[] parts = cidr.Split('/');
        addr = ParseIPv4HostOrder(parts[0]);
        int prefix = parts.Length == 2 ? int.Parse(parts[1]) : 32;
        if (prefix < 0 || prefix > 32) throw new ArgumentOutOfRangeException("cidr");
        mask = prefix == 0 ? 0u : (0xFFFFFFFFu << (32 - prefix));
        addr &= mask;
    }

    private static void ParseCidrV6(string cidr, out byte[] addrBytes, out byte prefix)
    {
        string[] parts = cidr.Split('/');
        IPAddress ip = IPAddress.Parse(parts[0]);
        if (ip.AddressFamily != AddressFamily.InterNetworkV6) throw new ArgumentException("IPv6 bekleniyor: " + cidr);
        addrBytes = ip.GetAddressBytes();
        int p = parts.Length == 2 ? int.Parse(parts[1]) : 128;
        if (p < 0 || p > 128) throw new ArgumentOutOfRangeException("cidr");
        prefix = (byte)p;
    }

    private static IntPtr OpenEngine()
    {
        IntPtr engine = IntPtr.Zero;
        uint status = FwpmEngineOpen0(null, RPC_C_AUTHN_WINNT, IntPtr.Zero, IntPtr.Zero, out engine);
        if (status != 0 || engine == IntPtr.Zero)
            throw new Win32Exception((int)status, "WFP BFE motoru açılamadı (0x" + status.ToString("X8") + ").");
        return engine;
    }

    private static List<FWPM_FILTER0> EnumerateOwnedFilters(IntPtr engine, out List<ulong> ids)
    {
        ids = new List<ulong>();
        List<FWPM_FILTER0> results = new List<FWPM_FILTER0>();
        HashSet<ulong> seen = new HashSet<ulong>();
        IntPtr providerKeyPtr = Marshal.AllocHGlobal(16);
        try
        {
            Marshal.Copy(ProviderKey.ToByteArray(), 0, providerKeyPtr, 16);
            for (int li = 0; li < AllLayers.Length; li++)
            {
                IntPtr enumHandle = IntPtr.Zero;
                try
                {
                    FWPM_FILTER_ENUM_TEMPLATE0 tmpl = new FWPM_FILTER_ENUM_TEMPLATE0();
                    tmpl.providerKey = providerKeyPtr;
                    tmpl.layerKey = AllLayers[li].Key;
                    tmpl.enumType = FWP_FILTER_ENUM_OVERLAPPING;
                    tmpl.flags = FWP_FILTER_ENUM_FLAG_INCLUDE_DISABLED;
                    tmpl.actionMask = 0xFFFFFFFFu;
                    uint status = FwpmFilterCreateEnumHandle0(engine, ref tmpl, out enumHandle);
                    if (status == FWP_E_PROVIDER_NOT_FOUND) break;
                    if (status != 0)
                        throw new Win32Exception((int)status, "WFP filtre numaralandırma başarısız (" + AllLayers[li].Value + ", 0x" + status.ToString("X8") + ").");

                    while (true)
                    {
                        IntPtr entriesPtr = IntPtr.Zero;
                        uint returned = 0;
                        status = FwpmFilterEnum0(engine, enumHandle, 128u, out entriesPtr, out returned);
                        if (status != 0)
                            throw new Win32Exception((int)status, "WFP filtre okuma başarısız (" + AllLayers[li].Value + ", 0x" + status.ToString("X8") + ").");
                        try
                        {
                            if (returned == 0 || entriesPtr == IntPtr.Zero) break;
                            for (uint i = 0; i < returned; i++)
                            {
                                IntPtr itemPtr = Marshal.ReadIntPtr(entriesPtr, (int)(i * (uint)IntPtr.Size));
                                FWPM_FILTER0 f = (FWPM_FILTER0)Marshal.PtrToStructure(itemPtr, typeof(FWPM_FILTER0));
                                if (seen.Add(f.filterId))
                                {
                                    results.Add(f);
                                    ids.Add(f.filterId);
                                }
                            }
                            if (returned < 128u) break;
                        }
                        finally
                        {
                            if (entriesPtr != IntPtr.Zero) FwpmFreeMemory0(ref entriesPtr);
                        }
                    }
                }
                finally
                {
                    if (enumHandle != IntPtr.Zero) FwpmFilterDestroyEnumHandle0(engine, enumHandle);
                }
            }
            return results;
        }
        finally
        {
            Marshal.FreeHGlobal(providerKeyPtr);
        }
    }

    private static void EnsureProviderAndSubLayer(IntPtr engine, List<IntPtr> allocs)
    {
        IntPtr namePtr = Marshal.StringToHGlobalUni("WireGuard Multihop Kernel KillSwitch");
        IntPtr descPtr = Marshal.StringToHGlobalUni("Kernel-level multi-NIC zero-leak kill switch for WireGuard Multihop and Tor");
        allocs.Add(namePtr);
        allocs.Add(descPtr);

        IntPtr existingProv = IntPtr.Zero;
        Guid pk = ProviderKey;
        uint st = FwpmProviderGetByKey0(engine, ref pk, out existingProv);
        if (st == 0 && existingProv != IntPtr.Zero)
        {
            FwpmFreeMemory0(ref existingProv);
        }
        else if (st == FWP_E_PROVIDER_NOT_FOUND)
        {
            FWPM_PROVIDER0 prov = new FWPM_PROVIDER0();
            prov.providerKey = ProviderKey;
            prov.displayData.name = namePtr;
            prov.displayData.description = descPtr;
            prov.flags = FWPM_PROVIDER_FLAG_PERSISTENT;
            st = FwpmProviderAdd0(engine, ref prov, IntPtr.Zero);
            if (st != 0 && st != FWP_E_ALREADY_EXISTS)
                throw new Win32Exception((int)st, "WFP sağlayıcısı eklenemedi (0x" + st.ToString("X8") + ").");
        }
        else
        {
            throw new Win32Exception((int)st, "WFP sağlayıcısı sorgulanamadı (0x" + st.ToString("X8") + ").");
        }

        IntPtr existingSub = IntPtr.Zero;
        Guid sk = SubLayerKey;
        st = FwpmSubLayerGetByKey0(engine, ref sk, out existingSub);
        if (st == 0 && existingSub != IntPtr.Zero)
        {
            FwpmFreeMemory0(ref existingSub);
        }
        else if (st == FWP_E_SUBLAYER_NOT_FOUND)
        {
            IntPtr provKeyPtr = Marshal.AllocHGlobal(16);
            allocs.Add(provKeyPtr);
            Marshal.Copy(ProviderKey.ToByteArray(), 0, provKeyPtr, 16);

            FWPM_SUBLAYER0 sub = new FWPM_SUBLAYER0();
            sub.subLayerKey = SubLayerKey;
            sub.displayData.name = namePtr;
            sub.displayData.description = descPtr;
            sub.flags = FWPM_SUBLAYER_FLAG_PERSISTENT;
            sub.providerKey = provKeyPtr;
            sub.weight = 0xFFFF;
            st = FwpmSubLayerAdd0(engine, ref sub, IntPtr.Zero);
            if (st != 0 && st != FWP_E_ALREADY_EXISTS)
                throw new Win32Exception((int)st, "WFP alt katmanı eklenemedi (0x" + st.ToString("X8") + ").");
        }
        else
        {
            throw new Win32Exception((int)st, "WFP alt katmanı sorgulanamadı (0x" + st.ToString("X8") + ").");
        }
    }

    private static void AddFilterFromSpec(IntPtr engine, MultihopWfpFilterSpec spec, IntPtr provKeyPtr, Dictionary<string, byte[]> appIdCache)
    {
        List<IntPtr> allocs = new List<IntPtr>();
        try
        {
            List<FWPM_FILTER_CONDITION0> conds = new List<FWPM_FILTER_CONDITION0>();
            if (spec.IsLoopbackCondition)
            {
                FWPM_FILTER_CONDITION0 c = new FWPM_FILTER_CONDITION0();
                c.fieldKey = COND_FLAGS;
                c.matchType = FWP_MATCH_FLAGS_ALL_SET;
                c.conditionValue.type = FWP_UINT32;
                c.conditionValue.uint32 = FWP_CONDITION_FLAG_IS_LOOPBACK;
                conds.Add(c);
            }
            if (spec.InterfaceLuid > 0)
            {
                IntPtr luidPtr = Marshal.AllocHGlobal(8);
                allocs.Add(luidPtr);
                Marshal.WriteInt64(luidPtr, unchecked((long)spec.InterfaceLuid));
                FWPM_FILTER_CONDITION0 c = new FWPM_FILTER_CONDITION0();
                c.fieldKey = COND_IP_LOCAL_INTERFACE;
                c.matchType = FWP_MATCH_EQUAL;
                c.conditionValue.type = FWP_UINT64;
                c.conditionValue.ptr = luidPtr;
                conds.Add(c);
            }
            if (spec.Protocol != 0)
            {
                FWPM_FILTER_CONDITION0 c = new FWPM_FILTER_CONDITION0();
                c.fieldKey = COND_IP_PROTOCOL;
                c.matchType = FWP_MATCH_EQUAL;
                c.conditionValue.type = FWP_UINT8;
                c.conditionValue.uint8 = spec.Protocol;
                conds.Add(c);
            }
            if (!String.IsNullOrEmpty(spec.LocalAddressCidr))
            {
                conds.Add(MakeAddressCondition(COND_IP_LOCAL_ADDRESS, spec.LocalAddressCidr, allocs));
            }
            if (!String.IsNullOrEmpty(spec.RemoteAddressCidr))
            {
                conds.Add(MakeAddressCondition(COND_IP_REMOTE_ADDRESS, spec.RemoteAddressCidr, allocs));
            }
            if (spec.LocalPort > 0)
            {
                FWPM_FILTER_CONDITION0 c = new FWPM_FILTER_CONDITION0();
                c.fieldKey = COND_IP_LOCAL_PORT;
                c.matchType = FWP_MATCH_EQUAL;
                c.conditionValue.type = FWP_UINT16;
                c.conditionValue.uint16 = (ushort)spec.LocalPort;
                conds.Add(c);
            }
            if (spec.RemotePort > 0)
            {
                FWPM_FILTER_CONDITION0 c = new FWPM_FILTER_CONDITION0();
                c.fieldKey = COND_IP_REMOTE_PORT;
                c.matchType = FWP_MATCH_EQUAL;
                c.conditionValue.type = FWP_UINT16;
                c.conditionValue.uint16 = (ushort)spec.RemotePort;
                conds.Add(c);
            }
            if (!String.IsNullOrEmpty(spec.AppPath))
            {
                byte[] blobBytes;
                if (!appIdCache.TryGetValue(spec.AppPath, out blobBytes))
                {
                    blobBytes = GetAppIdBlobBytes(spec.AppPath);
                    appIdCache[spec.AppPath] = blobBytes;
                }
                IntPtr dataPtr = Marshal.AllocHGlobal(blobBytes.Length);
                allocs.Add(dataPtr);
                Marshal.Copy(blobBytes, 0, dataPtr, blobBytes.Length);

                IntPtr blobStructPtr = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(FWP_BYTE_BLOB)));
                allocs.Add(blobStructPtr);
                FWP_BYTE_BLOB blobStruct = new FWP_BYTE_BLOB { size = (uint)blobBytes.Length, data = dataPtr };
                Marshal.StructureToPtr(blobStruct, blobStructPtr, false);

                FWPM_FILTER_CONDITION0 c = new FWPM_FILTER_CONDITION0();
                c.fieldKey = COND_ALE_APP_ID;
                c.matchType = FWP_MATCH_EQUAL;
                c.conditionValue.type = FWP_BYTE_BLOB_TYPE;
                c.conditionValue.ptr = blobStructPtr;
                conds.Add(c);
            }

            IntPtr condArrayPtr = IntPtr.Zero;
            if (conds.Count > 0)
            {
                int elemSize = Marshal.SizeOf(typeof(FWPM_FILTER_CONDITION0));
                condArrayPtr = Marshal.AllocHGlobal(elemSize * conds.Count);
                allocs.Add(condArrayPtr);
                for (int i = 0; i < conds.Count; i++)
                {
                    IntPtr dest = new IntPtr(condArrayPtr.ToInt64() + (long)i * elemSize);
                    Marshal.StructureToPtr(conds[i], dest, false);
                }
            }

            IntPtr namePtr = Marshal.StringToHGlobalUni(spec.Name);
            allocs.Add(namePtr);

            FWPM_FILTER0 filter = new FWPM_FILTER0();
            filter.filterKey = spec.FilterKey;
            filter.displayData.name = namePtr;
            filter.flags = FWPM_FILTER_FLAG_PERSISTENT;
            filter.providerKey = provKeyPtr;
            filter.layerKey = spec.LayerKey;
            filter.subLayerKey = SubLayerKey;
            filter.weight.type = FWP_UINT8;
            filter.weight.uint8 = spec.Weight;
            filter.numFilterConditions = (uint)conds.Count;
            filter.filterCondition = condArrayPtr;
            filter.action.type = spec.Action;

            ulong addedId;
            uint status = FwpmFilterAdd0(engine, ref filter, IntPtr.Zero, out addedId);
            if (status != 0)
                throw new Win32Exception((int)status, "WFP filtresi eklenemedi (" + spec.Name + ", 0x" + status.ToString("X8") + ").");
        }
        finally
        {
            for (int i = 0; i < allocs.Count; i++) Marshal.FreeHGlobal(allocs[i]);
        }
    }

    private static FWPM_FILTER_CONDITION0 MakeAddressCondition(Guid fieldKey, string cidr, List<IntPtr> allocs)
    {
        FWPM_FILTER_CONDITION0 c = new FWPM_FILTER_CONDITION0();
        c.fieldKey = fieldKey;
        c.matchType = FWP_MATCH_EQUAL;
        if (cidr.IndexOf(':') >= 0)
        {
            byte[] addrBytes;
            byte prefix;
            ParseCidrV6(cidr, out addrBytes, out prefix);
            IntPtr v6Ptr = Marshal.AllocHGlobal(20);
            allocs.Add(v6Ptr);
            Marshal.Copy(addrBytes, 0, v6Ptr, 16);
            Marshal.WriteByte(v6Ptr, 16, prefix);
            c.conditionValue.type = FWP_V6_ADDR_MASK;
            c.conditionValue.ptr = v6Ptr;
        }
        else
        {
            uint addr, mask;
            ParseCidrV4(cidr, out addr, out mask);
            IntPtr v4Ptr = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(FWP_V4_ADDR_AND_MASK)));
            allocs.Add(v4Ptr);
            FWP_V4_ADDR_AND_MASK v4 = new FWP_V4_ADDR_AND_MASK { addr = addr, mask = mask };
            Marshal.StructureToPtr(v4, v4Ptr, false);
            c.conditionValue.type = FWP_V4_ADDR_MASK;
            c.conditionValue.ptr = v4Ptr;
        }
        return c;
    }

    public static MultihopWfpApplyResult ApplyPolicy(MultihopWfpPolicy policy)
    {
        MultihopWfpFilterSpec[] specs = BuildFilterSpecs(policy);
        string expectedFp = ComputeExpectedFingerprint(specs);
        Dictionary<string, byte[]> appIdCache = new Dictionary<string, byte[]>(StringComparer.OrdinalIgnoreCase);

        IntPtr engine = OpenEngine();
        bool inTxn = false;
        List<IntPtr> allocs = new List<IntPtr>();
        try
        {
            uint st = FwpmTransactionBegin0(engine, 0u);
            if (st != 0) throw new Win32Exception((int)st, "WFP işlemi başlatılamadı (0x" + st.ToString("X8") + ").");
            inTxn = true;

            EnsureProviderAndSubLayer(engine, allocs);

            List<ulong> oldIds;
            EnumerateOwnedFilters(engine, out oldIds);
            for (int i = 0; i < oldIds.Count; i++)
            {
                uint del = FwpmFilterDeleteById0(engine, oldIds[i]);
                if (del != 0 && del != FWP_E_FILTER_NOT_FOUND)
                    throw new Win32Exception((int)del, "Eski WFP filtresi kaldırılamadı (0x" + del.ToString("X8") + ").");
            }

            IntPtr provKeyPtr = Marshal.AllocHGlobal(16);
            allocs.Add(provKeyPtr);
            Marshal.Copy(ProviderKey.ToByteArray(), 0, provKeyPtr, 16);

            for (int i = 0; i < specs.Length; i++)
            {
                AddFilterFromSpec(engine, specs[i], provKeyPtr, appIdCache);
            }

            st = FwpmTransactionCommit0(engine);
            if (st != 0) throw new Win32Exception((int)st, "WFP işlemi onaylanamadı (0x" + st.ToString("X8") + ").");
            inTxn = false;

            return new MultihopWfpApplyResult {
                FilterCount = specs.Length,
                Fingerprint = expectedFp,
                LockdownActive = String.Equals(policy.Mode, "Lockdown", StringComparison.OrdinalIgnoreCase)
            };
        }
        catch
        {
            if (inTxn) { try { FwpmTransactionAbort0(engine); } catch { } }
            throw;
        }
        finally
        {
            for (int i = 0; i < allocs.Count; i++) Marshal.FreeHGlobal(allocs[i]);
            FwpmEngineClose0(engine);
        }
    }

    public static MultihopWfpApplyResult EnableLockdown()
    {
        return ApplyPolicy(new MultihopWfpPolicy { SessionId = "lockdown", Mode = "Lockdown" });
    }

    public static MultihopWfpInspection Inspect()
    {
        IntPtr engine = OpenEngine();
        try
        {
            MultihopWfpInspection info = new MultihopWfpInspection();
            IntPtr provPtr = IntPtr.Zero;
            Guid pk = ProviderKey;
            if (FwpmProviderGetByKey0(engine, ref pk, out provPtr) == 0 && provPtr != IntPtr.Zero)
            {
                info.ProviderPresent = true;
                FwpmFreeMemory0(ref provPtr);
            }
            IntPtr subPtr = IntPtr.Zero;
            Guid sk = SubLayerKey;
            if (FwpmSubLayerGetByKey0(engine, ref sk, out subPtr) == 0 && subPtr != IntPtr.Zero)
            {
                info.SubLayerPresent = true;
                FWPM_SUBLAYER0 sub = (FWPM_SUBLAYER0)Marshal.PtrToStructure(subPtr, typeof(FWPM_SUBLAYER0));
                info.SubLayerWeight = sub.weight;
                FwpmFreeMemory0(ref subPtr);
            }

            List<ulong> ids;
            List<FWPM_FILTER0> filters = EnumerateOwnedFilters(engine, out ids);
            info.FilterCount = filters.Count;
            HashSet<Guid> defaultBlockLayers = new HashSet<Guid>();
            HashSet<Guid> lockdownLayers = new HashSet<Guid>();
            List<string> digestLines = new List<string>(filters.Count);

            for (int i = 0; i < filters.Count; i++)
            {
                FWPM_FILTER0 f = filters[i];
                if ((f.flags & FWPM_FILTER_FLAG_DISABLED) != 0) info.DisabledFilterCount++;
                if (f.subLayerKey != SubLayerKey) info.ForeignSubLayerFilterCount++;
                byte w = f.weight.type == FWP_UINT8 ? f.weight.uint8 : (byte)0;
                digestLines.Add(FormatFilterDigestLine(f.filterKey, f.layerKey, f.action.type, w, f.numFilterConditions));
                if ((f.flags & FWPM_FILTER_FLAG_DISABLED) == 0 && f.subLayerKey == SubLayerKey &&
                    f.action.type == FWP_ACTION_BLOCK && f.numFilterConditions == 0)
                {
                    if (w >= 1) defaultBlockLayers.Add(f.layerKey);
                    if (w >= 15) lockdownLayers.Add(f.layerKey);
                }
            }
            info.DefaultBlockLayerCount = defaultBlockLayers.Count;
            info.LockdownActive = lockdownLayers.Count == AllLayers.Length;
            info.Fingerprint = HashSortedLines(digestLines);
            return info;
        }
        finally
        {
            FwpmEngineClose0(engine);
        }
    }

    public static void RemoveAll()
    {
        IntPtr engine = OpenEngine();
        bool inTxn = false;
        try
        {
            uint st = FwpmTransactionBegin0(engine, 0u);
            if (st != 0) throw new Win32Exception((int)st, "WFP temizleme işlemi başlatılamadı (0x" + st.ToString("X8") + ").");
            inTxn = true;

            List<ulong> ids;
            EnumerateOwnedFilters(engine, out ids);
            for (int i = 0; i < ids.Count; i++)
            {
                uint del = FwpmFilterDeleteById0(engine, ids[i]);
                if (del != 0 && del != FWP_E_FILTER_NOT_FOUND)
                    throw new Win32Exception((int)del, "WFP filtresi silinemedi (0x" + del.ToString("X8") + ").");
            }

            Guid sk = SubLayerKey;
            uint subDel = FwpmSubLayerDeleteByKey0(engine, ref sk);
            if (subDel != 0 && subDel != FWP_E_SUBLAYER_NOT_FOUND)
                throw new Win32Exception((int)subDel, "WFP alt katmanı silinemedi (0x" + subDel.ToString("X8") + ").");

            Guid pk = ProviderKey;
            uint provDel = FwpmProviderDeleteByKey0(engine, ref pk);
            if (provDel != 0 && provDel != FWP_E_PROVIDER_NOT_FOUND)
                throw new Win32Exception((int)provDel, "WFP sağlayıcısı silinemedi (0x" + provDel.ToString("X8") + ").");

            st = FwpmTransactionCommit0(engine);
            if (st != 0) throw new Win32Exception((int)st, "WFP temizleme işlemi onaylanamadı (0x" + st.ToString("X8") + ").");
            inTxn = false;
        }
        catch
        {
            if (inTxn) { try { FwpmTransactionAbort0(engine); } catch { } }
            throw;
        }
        finally
        {
            FwpmEngineClose0(engine);
        }
    }
}
'@
}
# Tepsi arayuzu diyaloglari icin gerekli; bu satirlar sadece assembly yukler,
# form olusturmaz, dolayisiyla betik govdeli calistirmada da guvenlidir.
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing

# Native commands must not keep the persistent UI worker blocked indefinitely.
if (-not ('MultihopNativeCommand' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.Diagnostics;
using System.Text;
using System.Threading.Tasks;
public sealed class MultihopNativeResult {
    public int ExitCode; public string Output; public string Error;
}
public static class MultihopNativeCommand {
    private static string Quote(string value) {
        StringBuilder result = new StringBuilder("\"");
        int slashes = 0;
        foreach (char c in value) {
            if (c == '\\') { slashes++; continue; }
            if (c == '"') { result.Append('\\', slashes * 2 + 1); result.Append(c); }
            else { result.Append('\\', slashes); result.Append(c); }
            slashes = 0;
        }
        result.Append('\\', slashes * 2); result.Append('"');
        return result.ToString();
    }
    public static MultihopNativeResult Run(string file, string[] arguments, int timeoutMilliseconds) {
        StringBuilder commandLine = new StringBuilder();
        foreach (string argument in arguments) { if (commandLine.Length > 0) commandLine.Append(' '); commandLine.Append(Quote(argument)); }
        ProcessStartInfo info = new ProcessStartInfo(file, commandLine.ToString());
        info.UseShellExecute = false; info.CreateNoWindow = true;
        info.RedirectStandardOutput = true; info.RedirectStandardError = true;
        using (Process process = new Process()) {
            process.StartInfo = info;
            if (!process.Start()) throw new InvalidOperationException("Native command could not start.");
            Task<string> output = process.StandardOutput.ReadToEndAsync();
            Task<string> error = process.StandardError.ReadToEndAsync();
            if (!process.WaitForExit(timeoutMilliseconds)) {
                try { process.Kill(); process.WaitForExit(1000); } catch (InvalidOperationException) { }
                throw new TimeoutException("Native command timed out.");
            }
            if (!Task.WaitAll(new Task[] { output, error }, 1000)) throw new TimeoutException("Native command output timed out.");
            return new MultihopNativeResult { ExitCode = process.ExitCode, Output = output.Result, Error = error.Result };
        }
    }
}
'@
}

# Physical NDIS events only. Never classify a WireGuard virtual packet or
# a firewall drop as a packet sent by the physical adapter.
if (-not ('MultihopLeakSample' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.Net;
using System.Net.Sockets;
using System.Collections.Generic;
using System.Diagnostics.Eventing.Reader;

public sealed class MultihopLeakSample
{
    public int MainPackets, Dns, IPv4, IPv6, Other, Unsupported;
    public DateTime FirstMainUtc, LastMainUtc;
    private readonly string endpoint;
    private readonly int port;
    private readonly Dictionary<int,string> adapters = new Dictionary<int,string>();
    private readonly HashSet<string> torFlows = new HashSet<string>();
    private int torIndex;
    private int mainIndex;

    public void SetMainInterface(int index)
    {
        if (index <= 0 || !adapters.ContainsKey(index))
            throw new InvalidOperationException("Main fiziksel arayüzü doğrulanamadı.");
        mainIndex = index;
    }

    public void SetTorFlows(int index, string[] flows)
    {
        if (index <= 0 || !adapters.ContainsKey(index) || port != 0)
            throw new InvalidOperationException("Tor fiziksel arayüzü doğrulanamadı.");
        torIndex = index;
        foreach (string flow in flows) torFlows.Add(flow);
    }

    private void RecordTransport(DateTime utc)
    {
        if (MainPackets++ == 0) FirstMainUtc = utc;
        LastMainUtc = utc;
    }

    public MultihopLeakSample(string endpoint, int port)
    {
        this.endpoint = endpoint;
        this.port = port;
    }

    public void AddAdapter(int index, string mac)
    {
        string address = mac.Replace(":", "-").ToUpperInvariant();
        if (address.Length != 17) throw new ArgumentException("Fiziksel MAC adresi okunamadı.");
        adapters.Add(index, address);
    }

    private static int Number(byte[] bytes, int start)
    {
        return (bytes[start] << 8) | bytes[start + 1];
    }

    public void Observe(int index, long flags, DateTime utc, byte[] frame)
    {
        // Microsoft-Windows-NDIS-PacketCapture manifest: ReceivePath, Dropped,
        // PacketStart, Ethernet802.3, SendPath. Ignore continuation fragments.
        const long ReceivePath = 0x200000000L, Dropped = 0x10000000000L, PacketStart = 0x40000000L;
        if ((flags & (ReceivePath | Dropped)) != 0 || (flags & PacketStart) == 0) return;
        string mac;
        if (!adapters.TryGetValue(index, out mac) || (flags & 1) == 0 ||
            frame == null || frame.Length < 14) { Unsupported++; return; }
        if (BitConverter.ToString(frame, 6, 6) != mac)
        {
            if ((flags & 0x100000000L) != 0) Unsupported++;
            return;
        }
        int offset = 14, type = Number(frame, 12);
        while (type == 0x8100 || type == 0x88a8)
        {
            if (frame.Length < offset + 4) { Unsupported++; return; }
            type = Number(frame, offset + 2);
            offset += 4;
        }
        if (type != 0x0800 && type != 0x86dd) return; // e.g. ARP
        bool v6 = type == 0x86dd;
        if (frame.Length < offset + (v6 ? 40 : 20) || (frame[offset] >> 4) != (v6 ? 6 : 4))
        { Unsupported++; return; }
        int protocol = frame[offset + (v6 ? 6 : 9)];
        int size = v6 ? 40 : (frame[offset] & 15) * 4;
        int payload = offset + size;
        if (size < 20 || payload > frame.Length) { Unsupported++; return; }
        if (!v6 && (Number(frame, offset + 6) & 0x1fff) != 0) { Unsupported++; return; }
        byte[] address = new byte[v6 ? 16 : 4];
        Buffer.BlockCopy(frame, offset + (v6 ? 24 : 16), address, 0, address.Length);
        IPAddress target = new IPAddress(address);
        bool local6 = v6 && (target.IsIPv6LinkLocal || target.IsIPv6Multicast);
        if (local6 && protocol == 58 && frame.Length > payload &&
            frame[payload] >= 130 && frame[payload] <= 137) return; // link management
        if (protocol == 6 || protocol == 17)
        {
            if (frame.Length < payload + 4) { Unsupported++; return; }
            int src = Number(frame, payload), dst = Number(frame, payload + 2);
            if (!v6 && protocol == 6 && index == torIndex && torIndex > 0)
            {
                byte[] source = new byte[4];
                Buffer.BlockCopy(frame, offset + 12, source, 0, 4);
                if (torFlows.Contains(new IPAddress(source) + ":" + src + ">" + target + ":" + dst))
                {
                    RecordTransport(utc);
                    return;
                }
            }
            if (protocol == 17)
            {
                int allowedPhysical = torIndex > 0 ? torIndex : mainIndex;
                bool onAllowedPhysical = allowedPhysical <= 0 || index == allowedPhysical;
                if (onAllowedPhysical && ((!v6 && src == 68 && dst == 67) || (local6 && src == 546 && dst == 547))) return;
                if (!v6 && port > 0 && dst == port && target.ToString() == endpoint && (mainIndex <= 0 || index == mainIndex))
                {
                    RecordTransport(utc);
                    return;
                }
            }
            if (dst == 53 || dst == 853 || dst == 5353 || dst == 5355) Dns++;
        }
        if (local6 || (!v6 && address[0] >= 224)) Other++;
        else if (v6) IPv6++;
        else IPv4++;
    }

    public void ReadTrace(string path)
    {
        EventLogQuery query = new EventLogQuery(path, PathType.FilePath);
        using (EventLogReader reader = new EventLogReader(query))
        {
            EventRecord record;
            while ((record = reader.ReadEvent()) != null)
            using (record)
            {
                if (record.Id != 1001 || record.ProviderName != "Microsoft-Windows-NDIS-PacketCapture") continue;
                IList<EventProperty> values = record.Properties;
                if (values.Count < 4 || !record.TimeCreated.HasValue || !record.Keywords.HasValue)
                { Unsupported++; continue; }
                Observe(Convert.ToInt32(values[0].Value), record.Keywords.Value,
                    record.TimeCreated.Value.ToUniversalTime(), values[3].Value as byte[]);
            }
        }
    }

    // Only explicit network errors or a timeout count as a failed connection.
    // Invalid arguments, unsupported APIs and other test faults must surface.
    private static bool Blocked(SocketException error)
    {
        switch (error.SocketErrorCode)
        {
            case SocketError.AccessDenied: case SocketError.NetworkUnreachable:
            case SocketError.HostUnreachable: case SocketError.TimedOut:
            case SocketError.AddressNotAvailable: case SocketError.NetworkDown:
            case SocketError.AddressFamilyNotSupported: return true;
            default: return false;
        }
    }

    public static bool Tcp(string address, int timeout)
    {
        IPAddress ip = IPAddress.Parse(address);
        try
        {
            using (Socket socket = new Socket(ip.AddressFamily, SocketType.Stream, ProtocolType.Tcp))
            {
                IAsyncResult pending = socket.BeginConnect(ip, 443, null, null);
                using (System.Threading.WaitHandle ready = pending.AsyncWaitHandle)
                {
                    if (!ready.WaitOne(timeout)) return false;
                    socket.EndConnect(pending);
                    return true;
                }
            }
        }
        catch (SocketException e) { if (!Blocked(e)) throw; return false; }
    }

    public static bool DnsProbe() { return DnsProbe(false); }

    public static bool DnsProbe(bool tor)
    {
        // A direct A query for example.com avoids Windows' DNS response cache.
        byte[] q = {0,0,1,0,0,1,0,0,0,0,0,0,7,101,120,97,109,112,108,101,3,99,111,109,0,0,1,0,1};
        if (tor)
        {
            // sing-box can answer from its own cache while Tor is offline.
            byte[] label = System.Text.Encoding.ASCII.GetBytes(Guid.NewGuid().ToString("N"));
            byte[] fresh = new byte[q.Length + 1 + label.Length];
            Buffer.BlockCopy(q, 0, fresh, 0, 12);
            fresh[12] = (byte)label.Length;
            Buffer.BlockCopy(label, 0, fresh, 13, label.Length);
            Buffer.BlockCopy(q, 12, fresh, 13 + label.Length, q.Length - 12);
            q = fresh;
        }
        byte[] id = Guid.NewGuid().ToByteArray();
        q[0] = id[0]; q[1] = id[1];
        try
        {
            using (Socket socket = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp))
            {
                socket.ReceiveTimeout = tor ? 4500 : 1600;
                socket.Connect(IPAddress.Parse("1.1.1.1"), 53);
                socket.Send(q);
                byte[] reply = new byte[2048];
                int n = socket.Receive(reply);
                if (n < 12 || reply[0] != q[0] || reply[1] != q[1] || (reply[2] & 128) == 0)
                    throw new InvalidOperationException("DNS yanıtı doğrulanamadı.");
                // A local proxy can return SERVFAIL or REFUSED without a DNS lookup.
                if (tor && ((reply[3] & 15) == 2 || (reply[3] & 15) == 5)) return false;
                return true;
            }
        }
        catch (SocketException e) { if (!Blocked(e)) throw; return false; }
    }
}
'@
}

function Invoke-MultihopNativeCommand {
    param([string]$FilePath, [string[]]$Arguments, [ValidateRange(1, 60)][int]$TimeoutSeconds = 15)
    try { return [MultihopNativeCommand]::Run($FilePath, $Arguments, $TimeoutSeconds * 1000) }
    catch {
        if ($_.Exception.GetBaseException() -is [TimeoutException]) {
            throw "$([IO.Path]::GetFileName($FilePath)) $TimeoutSeconds saniyede yanıt vermedi; komut durduruldu."
        }
        throw
    }
}

# Custom painting keeps hover, focus and disabled states readable in dark mode.
if (-not ('MultihopDarkButton' -as [type])) {
    Add-Type -ReferencedAssemblies System.Windows.Forms, System.Drawing -TypeDefinition @'
using System;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Runtime.InteropServices;
using System.Windows.Forms;

public class MultihopDarkButton : Button
{
    public bool Primary { get; set; }
    public bool TorPrimary { get; set; }
    private bool hover, pressed;
    public MultihopDarkButton()
    {
        FlatStyle = FlatStyle.Flat;
        FlatAppearance.BorderSize = 0;
        Cursor = Cursors.Hand;
        SetStyle(ControlStyles.UserPaint | ControlStyles.AllPaintingInWmPaint | ControlStyles.OptimizedDoubleBuffer, true);
    }
    protected override void OnMouseEnter(EventArgs e) { hover = true; Invalidate(); base.OnMouseEnter(e); }
    protected override void OnMouseLeave(EventArgs e) { hover = false; pressed = false; Invalidate(); base.OnMouseLeave(e); }
    protected override void OnMouseDown(MouseEventArgs e) { pressed = e.Button == MouseButtons.Left; Invalidate(); base.OnMouseDown(e); }
    protected override void OnMouseUp(MouseEventArgs e) { pressed = false; Invalidate(); base.OnMouseUp(e); }
    protected override void OnGotFocus(EventArgs e) { Invalidate(); base.OnGotFocus(e); }
    protected override void OnLostFocus(EventArgs e) { Invalidate(); base.OnLostFocus(e); }
    protected override void OnEnabledChanged(EventArgs e) { Invalidate(); base.OnEnabledChanged(e); }
    protected override void OnPaint(PaintEventArgs e)
    {
        e.Graphics.Clear(Parent == null ? Color.FromArgb(16,21,28) : Parent.BackColor);
        e.Graphics.SmoothingMode = SmoothingMode.AntiAlias;
        bool isAccent = Primary || TorPrimary;
        Color fill = TorPrimary ? Color.FromArgb(176,132,255) : Primary ? Color.FromArgb(104,217,177) : Color.FromArgb(28,36,47);
        if (hover && Enabled) fill = TorPrimary ? Color.FromArgb(196,160,255) : Primary ? Color.FromArgb(130,231,195) : Color.FromArgb(40,51,65);
        if (pressed && Enabled) fill = TorPrimary ? Color.FromArgb(144,98,229) : Primary ? Color.FromArgb(79,185,148) : Color.FromArgb(23,30,39);
        if (!Enabled) fill = Color.FromArgb(24,30,39);
        RectangleF rect = new RectangleF(0.5f, 0.5f, Width - 1, Height - 1);
        using (GraphicsPath path = new GraphicsPath())
        {
            const int d = 14;
            path.AddArc(rect.Left, rect.Top, d, d, 180, 90);
            path.AddArc(rect.Right-d, rect.Top, d, d, 270, 90);
            path.AddArc(rect.Right-d, rect.Bottom-d, d, d, 0, 90);
            path.AddArc(rect.Left, rect.Bottom-d, d, d, 90, 90);
            path.CloseFigure();
            using (SolidBrush brush = new SolidBrush(fill)) e.Graphics.FillPath(brush, path);
            Color focusBorder = TorPrimary ? Color.FromArgb(228,208,255) : Primary ? Color.FromArgb(192,245,225) : Color.FromArgb(104,217,177);
            using (Pen pen = new Pen(Focused && Enabled ? focusBorder : Color.FromArgb(45,56,70)))
                if (!isAccent || Focused || !Enabled) e.Graphics.DrawPath(pen, path);
        }
        Color text = !Enabled ? Color.FromArgb(112,124,139) : TorPrimary ? Color.FromArgb(22,12,42) : Primary ? Color.FromArgb(12,34,27) : Color.FromArgb(233,239,245);
        TextRenderer.DrawText(e.Graphics, Text, Font, ClientRectangle, text,
            TextFormatFlags.HorizontalCenter | TextFormatFlags.VerticalCenter | TextFormatFlags.EndEllipsis);
    }
}

public class MultihopDarkNavBar : Control
{
    private int selectedIndex;
    private int hoverIndex = -1;
    private int multihopState;
    private int torState;
    private string[] labels = new string[] { "Multihop", "Tor" };
    public event EventHandler SelectedIndexChanged;
    public int SelectedIndex
    {
        get { return selectedIndex; }
        set
        {
            int next = value < 0 ? 0 : value >= labels.Length ? labels.Length - 1 : value;
            if (selectedIndex == next) return;
            selectedIndex = next;
            Invalidate();
            EventHandler handler = SelectedIndexChanged;
            if (handler != null) handler(this, EventArgs.Empty);
        }
    }
    public int MultihopState { get { return multihopState; } set { if (multihopState != value) { multihopState = value; Invalidate(); } } }
    public int TorState { get { return torState; } set { if (torState != value) { torState = value; Invalidate(); } } }
    public MultihopDarkNavBar()
    {
        Cursor = Cursors.Hand;
        TabStop = true;
        SetStyle(ControlStyles.UserPaint | ControlStyles.AllPaintingInWmPaint | ControlStyles.OptimizedDoubleBuffer | ControlStyles.Selectable, true);
    }
    private RectangleF GetSegmentRect(int index)
    {
        float pad = 4f;
        float w = (Width - pad * 2f) / labels.Length;
        return new RectangleF(pad + index * w, pad, w, Height - pad * 2f);
    }
    private static GraphicsPath CreateRoundedPath(RectangleF rect, float radius)
    {
        float d = Math.Min(radius * 2f, Math.Min(rect.Width, rect.Height));
        GraphicsPath path = new GraphicsPath();
        path.AddArc(rect.Left, rect.Top, d, d, 180, 90);
        path.AddArc(rect.Right - d, rect.Top, d, d, 270, 90);
        path.AddArc(rect.Right - d, rect.Bottom - d, d, d, 0, 90);
        path.AddArc(rect.Left, rect.Bottom - d, d, d, 90, 90);
        path.CloseFigure();
        return path;
    }
    protected override void OnMouseMove(MouseEventArgs e)
    {
        int next = -1;
        for (int i = 0; i < labels.Length; i++) if (GetSegmentRect(i).Contains(e.Location)) next = i;
        if (hoverIndex != next) { hoverIndex = next; Invalidate(); }
        base.OnMouseMove(e);
    }
    protected override void OnMouseLeave(EventArgs e) { hoverIndex = -1; Invalidate(); base.OnMouseLeave(e); }
    protected override void OnMouseDown(MouseEventArgs e)
    {
        if (e.Button == MouseButtons.Left)
        {
            Focus();
            for (int i = 0; i < labels.Length; i++)
                if (GetSegmentRect(i).Contains(e.Location)) { SelectedIndex = i; break; }
        }
        base.OnMouseDown(e);
    }
    protected override bool IsInputKey(Keys keyData)
    {
        return keyData == Keys.Left || keyData == Keys.Right || base.IsInputKey(keyData);
    }
    protected override void OnKeyDown(KeyEventArgs e)
    {
        if (e.KeyCode == Keys.Left) { SelectedIndex = 0; e.Handled = true; }
        else if (e.KeyCode == Keys.Right) { SelectedIndex = 1; e.Handled = true; }
        else if (e.KeyCode == Keys.Space || e.KeyCode == Keys.Enter) { SelectedIndex = selectedIndex == 0 ? 1 : 0; e.Handled = true; }
        base.OnKeyDown(e);
    }
    protected override void OnGotFocus(EventArgs e) { Invalidate(); base.OnGotFocus(e); }
    protected override void OnLostFocus(EventArgs e) { Invalidate(); base.OnLostFocus(e); }
    protected override void OnPaint(PaintEventArgs e)
    {
        e.Graphics.Clear(Parent == null ? Color.FromArgb(16,21,28) : Parent.BackColor);
        e.Graphics.SmoothingMode = SmoothingMode.AntiAlias;
        RectangleF outer = new RectangleF(0.5f, 0.5f, Width - 1f, Height - 1f);
        using (GraphicsPath track = CreateRoundedPath(outer, 10f))
        {
            using (SolidBrush bg = new SolidBrush(Color.FromArgb(23,30,39))) e.Graphics.FillPath(bg, track);
            using (Pen border = new Pen(Focused ? Color.FromArgb(104,217,177) : Color.FromArgb(45,56,70))) e.Graphics.DrawPath(border, track);
        }
        for (int i = 0; i < labels.Length; i++)
        {
            RectangleF seg = GetSegmentRect(i);
            bool active = i == selectedIndex;
            bool hovered = i == hoverIndex;
            Color accent = i == 1 ? Color.FromArgb(176,132,255) : Color.FromArgb(104,217,177);
            if (active || hovered)
            {
                using (GraphicsPath pill = CreateRoundedPath(seg, 7f))
                using (SolidBrush brush = new SolidBrush(active ? Color.FromArgb(35,45,58) : Color.FromArgb(29,37,48)))
                    e.Graphics.FillPath(brush, pill);
            }
            if (active)
            {
                using (SolidBrush bar = new SolidBrush(accent))
                    e.Graphics.FillRectangle(bar, seg.Left + 24f, seg.Bottom - 2.5f, Math.Max(0f, seg.Width - 48f), 2f);
            }
            int state = i == 0 ? multihopState : torState;
            Color dotColor = state == 1 ? accent : state == 2 ? Color.FromArgb(239,190,108) : Color.FromArgb(72,84,99);
            Size textSize = TextRenderer.MeasureText(e.Graphics, labels[i], Font);
            int totalW = textSize.Width + 14;
            int startX = (int)(seg.Left + (seg.Width - totalW) / 2f);
            int dotY = (int)(seg.Top + (seg.Height - 7f) / 2f);
            using (SolidBrush dot = new SolidBrush(dotColor))
                e.Graphics.FillEllipse(dot, startX, dotY, 7, 7);
            Rectangle textRect = new Rectangle(startX + 12, (int)seg.Top, textSize.Width + 4, (int)seg.Height);
            TextRenderer.DrawText(e.Graphics, labels[i], Font, textRect,
                active ? Color.FromArgb(233,239,245) : Color.FromArgb(149,160,173),
                TextFormatFlags.Left | TextFormatFlags.VerticalCenter);
        }
    }
}

public class MultihopDarkProgressBar : Control
{
    private int progressValue;
    public int Value
    {
        get { return progressValue; }
        set
        {
            int clamped = value < 0 ? 0 : value > 100 ? 100 : value;
            if (progressValue != clamped) { progressValue = clamped; Invalidate(); }
        }
    }
    public Color FillColor { get; set; }
    public MultihopDarkProgressBar()
    {
        FillColor = Color.FromArgb(176,132,255);
        SetStyle(ControlStyles.UserPaint | ControlStyles.AllPaintingInWmPaint | ControlStyles.OptimizedDoubleBuffer, true);
    }
    protected override void OnPaint(PaintEventArgs e)
    {
        e.Graphics.Clear(Parent == null ? Color.FromArgb(16,21,28) : Parent.BackColor);
        e.Graphics.SmoothingMode = SmoothingMode.AntiAlias;
        using (SolidBrush track = new SolidBrush(Color.FromArgb(35,45,58)))
            e.Graphics.FillRectangle(track, 0, 0, Width, Height);
        if (progressValue > 0)
        {
            int fillW = (int)Math.Round(Width * (progressValue / 100.0));
            if (fillW > 0)
                using (SolidBrush fill = new SolidBrush(FillColor))
                    e.Graphics.FillRectangle(fill, 0, 0, fillW, Height);
        }
    }
}

public class MultihopDarkCheckBox : CheckBox
{
    private bool hover;
    public MultihopDarkCheckBox()
    {
        Cursor = Cursors.Hand;
        SetStyle(ControlStyles.UserPaint | ControlStyles.AllPaintingInWmPaint | ControlStyles.OptimizedDoubleBuffer, true);
    }
    protected override void OnMouseEnter(EventArgs e) { hover = true; Invalidate(); base.OnMouseEnter(e); }
    protected override void OnMouseLeave(EventArgs e) { hover = false; Invalidate(); base.OnMouseLeave(e); }
    protected override void OnCheckedChanged(EventArgs e) { Invalidate(); base.OnCheckedChanged(e); }
    protected override void OnEnabledChanged(EventArgs e) { Invalidate(); base.OnEnabledChanged(e); }
    protected override void OnPaint(PaintEventArgs e)
    {
        e.Graphics.Clear(Parent == null ? Color.FromArgb(23,30,39) : Parent.BackColor);
        e.Graphics.SmoothingMode = SmoothingMode.AntiAlias;
        int boxY = (Height - 16) / 2;
        RectangleF box = new RectangleF(1f, boxY, 16f, 16f);
        using (GraphicsPath path = new GraphicsPath())
        {
            const float d = 6f;
            path.AddArc(box.Left, box.Top, d, d, 180, 90);
            path.AddArc(box.Right - d, box.Top, d, d, 270, 90);
            path.AddArc(box.Right - d, box.Bottom - d, d, d, 0, 90);
            path.AddArc(box.Left, box.Bottom - d, d, d, 90, 90);
            path.CloseFigure();
            Color fill = Checked
                ? (Enabled ? Color.FromArgb(176,132,255) : Color.FromArgb(95,78,130))
                : (hover && Enabled ? Color.FromArgb(35,45,58) : Color.FromArgb(16,21,28));
            Color border = Checked
                ? fill
                : (Focused && Enabled ? Color.FromArgb(176,132,255) : Color.FromArgb(65,78,96));
            using (SolidBrush b = new SolidBrush(fill)) e.Graphics.FillPath(b, path);
            using (Pen p = new Pen(border)) e.Graphics.DrawPath(p, path);
        }
        if (Checked)
        {
            using (Pen checkPen = new Pen(Enabled ? Color.FromArgb(22,12,42) : Color.FromArgb(180,185,195), 2f))
            {
                checkPen.StartCap = LineCap.Round;
                checkPen.EndCap = LineCap.Round;
                e.Graphics.DrawLines(checkPen, new PointF[] {
                    new PointF(5f, boxY + 8.5f),
                    new PointF(8f, boxY + 11.5f),
                    new PointF(13f, boxY + 5.5f)
                });
            }
        }
        Rectangle textRect = new Rectangle(24, 0, Math.Max(0, Width - 24), Height);
        Color textColor = Enabled ? Color.FromArgb(233,239,245) : Color.FromArgb(112,124,139);
        TextRenderer.DrawText(e.Graphics, Text, Font, textRect, textColor, TextFormatFlags.Left | TextFormatFlags.VerticalCenter | TextFormatFlags.EndEllipsis);
    }
}

public class MultihopDarkMenuRenderer : ToolStripProfessionalRenderer
{
    protected override void OnRenderToolStripBackground(ToolStripRenderEventArgs e)
    { e.Graphics.Clear(Color.FromArgb(23,30,39)); }
    protected override void OnRenderToolStripBorder(ToolStripRenderEventArgs e)
    { using (Pen pen = new Pen(Color.FromArgb(45,56,70))) e.Graphics.DrawRectangle(pen, 0, 0, e.ToolStrip.Width-1, e.ToolStrip.Height-1); }
    protected override void OnRenderImageMargin(ToolStripRenderEventArgs e) { }
    protected override void OnRenderMenuItemBackground(ToolStripItemRenderEventArgs e)
    {
        if (e.Item.Selected && e.Item.Enabled)
            using (SolidBrush brush = new SolidBrush(Color.FromArgb(40,51,65)))
                e.Graphics.FillRectangle(brush, new Rectangle(5, 2, e.Item.Width-10, e.Item.Height-4));
    }
    protected override void OnRenderItemText(ToolStripItemTextRenderEventArgs e)
    { e.TextColor = e.Item.Enabled ? Color.FromArgb(233,239,245) : Color.FromArgb(112,124,139); base.OnRenderItemText(e); }
    protected override void OnRenderSeparator(ToolStripSeparatorRenderEventArgs e)
    { using (Pen pen = new Pen(Color.FromArgb(45,56,70))) e.Graphics.DrawLine(pen, 12, e.Item.Height/2, e.Item.Width-12, e.Item.Height/2); }
}

public class MultihopDarkTabs : TabControl
{
    public MultihopDarkTabs()
    {
        SetStyle(ControlStyles.UserPaint | ControlStyles.AllPaintingInWmPaint | ControlStyles.OptimizedDoubleBuffer, true);
        SizeMode = TabSizeMode.Fixed;
        ItemSize = new Size(160, 44);
        Padding = new Point(18, 8);
    }
    protected override void OnPaint(PaintEventArgs e)
    {
        e.Graphics.Clear(Color.FromArgb(16,21,28));
        for (int i = 0; i < TabCount; i++)
        {
            Rectangle rect = GetTabRect(i);
            Color color = i == SelectedIndex ? Color.FromArgb(233,239,245) : Color.FromArgb(149,160,173);
            TextRenderer.DrawText(e.Graphics, TabPages[i].Text, Font, rect, color, TextFormatFlags.HorizontalCenter | TextFormatFlags.VerticalCenter);
            if (i == SelectedIndex)
                using (SolidBrush brush = new SolidBrush(Color.FromArgb(104,217,177)))
                    e.Graphics.FillRectangle(brush, rect.Left+14, rect.Bottom-3, rect.Width-28, 2);
        }
    }
    protected override void OnSelectedIndexChanged(EventArgs e) { Invalidate(); base.OnSelectedIndexChanged(e); }
}

public sealed class MultihopConfigListItem
{
    public string Name { get; set; }
    public string Path { get; set; }
    public DateTime ImportedAt { get; set; }
    public string DateLabel { get { return ImportedAt.ToString("dd.MM.yyyy HH:mm", System.Globalization.CultureInfo.InvariantCulture); } }
    public string DisplayName { get { return Name + "  ·  " + DateLabel; } }
}

public class MultihopDarkComboBox : ComboBox
{
    public MultihopDarkComboBox()
    {
        DropDownStyle = ComboBoxStyle.DropDownList;
        DrawMode = DrawMode.OwnerDrawFixed;
        FlatStyle = FlatStyle.Flat;
        ItemHeight = 26;
        MaxDropDownItems = 8;
        DropDownHeight = 240;
    }
    protected override void OnDrawItem(DrawItemEventArgs e)
    {
        bool selected = (e.State & DrawItemState.Selected) != 0;
        using (SolidBrush brush = new SolidBrush(selected ? Color.FromArgb(40,51,65) : Color.FromArgb(23,30,39)))
            e.Graphics.FillRectangle(brush, e.Bounds);
        MultihopConfigListItem config = e.Index >= 0 ? Items[e.Index] as MultihopConfigListItem : null;
        string text = config != null ? config.Name : e.Index >= 0 ? GetItemText(Items[e.Index]) : "Config seçin...";
        Rectangle bounds = new Rectangle(e.Bounds.X + 8, e.Bounds.Y, Math.Max(0, e.Bounds.Width - 12), e.Bounds.Height);
        if (config != null)
        {
            int dateWidth = TextRenderer.MeasureText(e.Graphics, config.DateLabel, Font).Width + 8;
            Rectangle dateBounds = new Rectangle(bounds.Right - dateWidth, bounds.Y, dateWidth, bounds.Height);
            TextRenderer.DrawText(e.Graphics, config.DateLabel, Font, dateBounds,
                Enabled ? Color.FromArgb(149,160,173) : Color.FromArgb(112,124,139),
                TextFormatFlags.Right | TextFormatFlags.VerticalCenter);
            bounds.Width = Math.Max(0, bounds.Width - dateWidth - 12);
        }
        TextRenderer.DrawText(e.Graphics, text, Font, bounds,
            Enabled ? Color.FromArgb(233,239,245) : Color.FromArgb(112,124,139),
            TextFormatFlags.Left | TextFormatFlags.VerticalCenter | TextFormatFlags.EndEllipsis);
        e.DrawFocusRectangle();
    }
    protected override void OnEnabledChanged(EventArgs e) { base.OnEnabledChanged(e); Invalidate(); }
    protected override void OnGotFocus(EventArgs e) { base.OnGotFocus(e); Invalidate(); }
    protected override void OnLostFocus(EventArgs e) { base.OnLostFocus(e); Invalidate(); }
    protected override void WndProc(ref Message m)
    {
        base.WndProc(ref m);
        if (m.Msg != 0x000F && m.Msg != 0x0317 && m.Msg != 0x0318) return;
        using (Graphics g = m.Msg == 0x000F ? Graphics.FromHwnd(Handle) : Graphics.FromHdc(m.WParam))
        {
            if (SelectedIndex < 0)
            {
                using (SolidBrush brush = new SolidBrush(Color.FromArgb(23,30,39)))
                    g.FillRectangle(brush, new Rectangle(2, 2, Width - 28, Height - 4));
                TextRenderer.DrawText(g, Items.Count == 0 ? "Config ekleyin..." : "Config seçin...", Font,
                    new Rectangle(10, 2, Width - 38, Height - 4), Color.FromArgb(149,160,173),
                    TextFormatFlags.Left | TextFormatFlags.VerticalCenter | TextFormatFlags.EndEllipsis);
            }
            using (SolidBrush brush = new SolidBrush(Color.FromArgb(23,30,39)))
                g.FillRectangle(brush, new Rectangle(Width - 26, 0, 26, Height));
            using (Pen pen = new Pen(Focused && Enabled ? Color.FromArgb(104,217,177) : Color.FromArgb(45,56,70)))
            {
                g.DrawRectangle(pen, 0, 0, Width - 1, Height - 1);
                g.DrawRectangle(pen, 1, 1, Width - 3, Height - 3);
            }
            int x = Width - 14, y = Height / 2;
            using (SolidBrush brush = new SolidBrush(Enabled ? Color.FromArgb(149,160,173) : Color.FromArgb(80,91,105)))
                g.FillPolygon(brush, new Point[] { new Point(x-4,y-2), new Point(x+4,y-2), new Point(x,y+2) });
        }
    }
}

public class MultihopDarkNumberBox : NumericUpDown
{
    private SpinWindow spin;
    protected override void OnHandleCreated(EventArgs e)
    {
        base.OnHandleCreated(e);
        foreach (Control child in Controls)
            if (child.GetType().Name == "UpDownButtons")
            {
                if (spin != null) spin.ReleaseHandle();
                spin = new SpinWindow(child);
            }
    }
    protected override void OnHandleDestroyed(EventArgs e)
    { if (spin != null) { spin.ReleaseHandle(); spin = null; } base.OnHandleDestroyed(e); }
    private class SpinWindow : NativeWindow
    {
        private readonly Control control;
        public SpinWindow(Control owner) { control = owner; AssignHandle(owner.Handle); }
        protected override void WndProc(ref Message m)
        {
            base.WndProc(ref m);
            if (m.Msg != 0x000F && m.Msg != 0x0318) return;
            using (Graphics g = m.Msg == 0x0318 ? Graphics.FromHdc(m.WParam) : Graphics.FromHwnd(Handle))
            {
                using (SolidBrush background = new SolidBrush(Color.FromArgb(23,30,39)))
                    g.FillRectangle(background, control.ClientRectangle);
                int x = control.Width/2, top = control.Height/4, bottom = control.Height*3/4;
                using (SolidBrush brush = new SolidBrush(Color.FromArgb(149,160,173)))
                {
                    g.FillPolygon(brush, new Point[] { new Point(x,top-2), new Point(x-3,top+2), new Point(x+3,top+2) });
                    g.FillPolygon(brush, new Point[] { new Point(x,bottom+2), new Point(x-3,bottom-2), new Point(x+3,bottom-2) });
                }
            }
        }
    }
}

public static class MultihopWindowChrome
{
    [DllImport("dwmapi.dll")]
    private static extern int DwmSetWindowAttribute(IntPtr hwnd, int attribute, ref int value, int size);
    [DllImport("uxtheme.dll", CharSet=CharSet.Unicode)]
    private static extern int SetWindowTheme(IntPtr hwnd, string app, string id);
    public static void Apply(Form form)
    {
        try
        {
            int enabled = 1;
            if (DwmSetWindowAttribute(form.Handle, 20, ref enabled, 4) != 0)
                DwmSetWindowAttribute(form.Handle, 19, ref enabled, 4);
            int caption = 0x001C1510;
            DwmSetWindowAttribute(form.Handle, 35, ref caption, 4);
        }
        catch (DllNotFoundException) { }
        catch (EntryPointNotFoundException) { }
    }
    public static void ApplyScrollbars(Control control)
    {
        try { SetWindowTheme(control.Handle, "DarkMode_Explorer", null); }
        catch (DllNotFoundException) { }
        catch (EntryPointNotFoundException) { }
    }
}
'@
}

$script:UiColors = @{
    Background = [System.Drawing.Color]::FromArgb(16, 21, 28)
    Surface = [System.Drawing.Color]::FromArgb(23, 30, 39)
    Text = [System.Drawing.Color]::FromArgb(233, 239, 245)
    Muted = [System.Drawing.Color]::FromArgb(149, 160, 173)
    Accent = [System.Drawing.Color]::FromArgb(104, 217, 177)
    TorAccent = [System.Drawing.Color]::FromArgb(176, 132, 255)
    Warning = [System.Drawing.Color]::FromArgb(239, 190, 108)
    Border = [System.Drawing.Color]::FromArgb(45, 56, 70)
}

# Exit connects only to loopback. Its encrypted datagrams are forwarded by a
# socket bound to Main's IPv4 AND IP_UNICAST_IF; there is no default-route fallback.
if (-not ('MultihopMainOnlyRelay' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Threading;

public sealed class MultihopMainOnlyRelay : IDisposable
{
    [DllImport("iphlpapi.dll", ExactSpelling = true)]
    private static extern int ConvertInterfaceIndexToLuid(uint interfaceIndex, out ulong interfaceLuid);

    private Socket localSocket, mainSocket;
    private Thread outgoing, incoming;
    private volatile bool running;
    private volatile string lastError;
    private long sentBytes, receivedBytes, rejectedPackets;
    private readonly object closeLock = new object();
    public string MainAddress { get; private set; }
    public int MainInterfaceIndex { get; private set; }
    public ulong MainInterfaceLuid { get; private set; }
    public string RemoteAddress { get; private set; }
    public int RemotePort { get; private set; }
    public int LocalPort { get; private set; }
    public int ExitListenPort { get; private set; }
    public int TransportPort { get; private set; }
    public bool IsRunning { get { return running; } }
    public string LastError { get { return lastError; } }
    public long SentBytes { get { return Interlocked.Read(ref sentBytes); } }
    public long ReceivedBytes { get { return Interlocked.Read(ref receivedBytes); } }
    public long RejectedPackets { get { return Interlocked.Read(ref rejectedPackets); } }
    public int BoundInterfaceIndex
    {
        get
        {
            if (!running) return 0;
            try { return (int)mainSocket.GetSocketOption(SocketOptionLevel.IP, (SocketOptionName)31); }
            catch (SocketException) { return 0; }
            catch (ObjectDisposedException) { return 0; }
        }
    }
    public ulong BoundInterfaceLuid
    {
        get
        {
            int idx = BoundInterfaceIndex;
            if (idx <= 0) return 0;
            ulong luid;
            return ConvertInterfaceIndexToLuid((uint)idx, out luid) == 0 ? luid : 0;
        }
    }
    public MultihopMainOnlyRelay(string mainAddress, int mainInterfaceIndex, string remoteAddress, int remotePort)
        : this(mainAddress, mainInterfaceIndex, remoteAddress, remotePort, 0, 0, 0) { }

    // Only called after the test has verified the returning WireGuard adapter.
    // Preserve the exact firewall tuple and both WireGuard loopback ports.
    public MultihopMainOnlyRelay RestartPinned(int verifiedIndex)
    {
        Dispose();
        return new MultihopMainOnlyRelay(MainAddress, verifiedIndex, RemoteAddress, RemotePort,
            TransportPort, LocalPort, ExitListenPort);
    }

    private MultihopMainOnlyRelay(string mainAddress, int mainInterfaceIndex, string remoteAddress, int remotePort,
        int transportPort, int localPort, int listenPort)
    {
        IPAddress main = IPAddress.Parse(mainAddress), remote = IPAddress.Parse(remoteAddress);
        if (main.AddressFamily != AddressFamily.InterNetwork || remote.AddressFamily != AddressFamily.InterNetwork ||
            mainInterfaceIndex <= 0 || remotePort < 1 || remotePort > 65535)
            throw new ArgumentException("Valid IPv4 addresses, Main interface index and remote port are required.");
        ulong luid;
        if (ConvertInterfaceIndexToLuid((uint)mainInterfaceIndex, out luid) != 0 || luid == 0)
            throw new InvalidOperationException("Main interface LUID could not be resolved.");
        MainAddress = mainAddress; MainInterfaceIndex = mainInterfaceIndex; MainInterfaceLuid = luid;
        RemoteAddress = remoteAddress; RemotePort = remotePort;
        try
        {
            mainSocket = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
            mainSocket.ExclusiveAddressUse = true;
            mainSocket.Bind(new IPEndPoint(main, transportPort));
            TransportPort = ((IPEndPoint)mainSocket.LocalEndPoint).Port;
            // IP_UNICAST_IF (31) is absent from the .NET Framework enum.
            // Winsock takes network byte order on set and returns host byte order.
            mainSocket.SetSocketOption(SocketOptionLevel.IP, (SocketOptionName)31, IPAddress.HostToNetworkOrder(mainInterfaceIndex));
            if ((int)mainSocket.GetSocketOption(SocketOptionLevel.IP, (SocketOptionName)31) != mainInterfaceIndex)
                throw new InvalidOperationException("Main interface binding could not be verified.");
            mainSocket.Connect(new IPEndPoint(remote, remotePort));
            mainSocket.ReceiveTimeout = 500;
            localSocket = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
            localSocket.ExclusiveAddressUse = true;
            localSocket.Bind(new IPEndPoint(IPAddress.Loopback, localPort));
            localSocket.ReceiveTimeout = 500;
            LocalPort = ((IPEndPoint)localSocket.LocalEndPoint).Port;
            ExitListenPort = listenPort;
            if (listenPort == 0)
            {
                using (Socket reservation = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp))
                {
                    reservation.ExclusiveAddressUse = true;
                    reservation.Bind(new IPEndPoint(IPAddress.Any, 0));
                    ExitListenPort = ((IPEndPoint)reservation.LocalEndPoint).Port;
                }
            }
            running = true;
            outgoing = new Thread(ForwardToMain); outgoing.IsBackground = true;
            incoming = new Thread(ForwardToExit); incoming.IsBackground = true;
            outgoing.Start(); incoming.Start();
        }
        catch { CloseSockets(); throw; }
    }
    private void ForwardToMain()
    {
        byte[] buffer = new byte[65535];
        while (running)
        {
            try
            {
                EndPoint source = new IPEndPoint(IPAddress.Any, 0);
                int count;
                try { count = localSocket.ReceiveFrom(buffer, ref source); }
                catch (SocketException error)
                {
                    // A late reply to a stopped loopback listener generates a
                    // Windows UDP port-unreachable notification on the next read.
                    // Keep this socket pinned. Upstream errors still fail closed.
                    if (error.SocketErrorCode == SocketError.ConnectionReset) continue;
                    throw;
                }
                IPEndPoint peer = (IPEndPoint)source;
                if (!peer.Address.Equals(IPAddress.Loopback) || peer.Port != ExitListenPort)
                { Interlocked.Increment(ref rejectedPackets); continue; }
                int sent = mainSocket.Send(buffer, 0, count, SocketFlags.None);
                Interlocked.Add(ref sentBytes, sent);
            }
            catch (SocketException e)
            {
                if (e.SocketErrorCode == SocketError.TimedOut) continue;
                FailClosed(e); break;
            }
            catch (ObjectDisposedException) { break; }
            catch (Exception e) { FailClosed(e); break; }
        }
    }
    private void ForwardToExit()
    {
        byte[] buffer = new byte[65535];
        IPEndPoint exit = new IPEndPoint(IPAddress.Loopback, ExitListenPort);
        while (running)
        {
            try
            {
                // Connected UDP socket accepts replies only from the fixed Exit server.
                int count = mainSocket.Receive(buffer);
                localSocket.SendTo(buffer, 0, count, SocketFlags.None, exit);
                Interlocked.Add(ref receivedBytes, count);
            }
            catch (SocketException e)
            {
                if (e.SocketErrorCode == SocketError.TimedOut) continue;
                FailClosed(e); break;
            }
            catch (ObjectDisposedException) { break; }
            catch (Exception e) { FailClosed(e); break; }
        }
    }
    private void FailClosed(Exception e)
    { if (running) lastError = e.Message; CloseSockets(); }
    private void CloseSockets()
    {
        lock (closeLock)
        {
            running = false;
            if (localSocket != null) localSocket.Close();
            if (mainSocket != null) mainSocket.Close();
        }
    }
    public void Dispose()
    {
        CloseSockets();
        if (outgoing != null && outgoing != Thread.CurrentThread) outgoing.Join(1000);
        if (incoming != null && incoming != Thread.CurrentThread) incoming.Join(1000);
    }
}
'@
}

# Tor connects only to loopback Socks5Proxy. Outbound TCP connections are pinned
# to the upstream interface IPv4 AND IP_UNICAST_IF (Exit in Multihop+Tor, or the
# physical adapter in standalone Tor) so Tor never loops through TorTun.
if (-not ('MultihopPinnedSocksRelay' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Threading;

public sealed class MultihopPinnedSocksRelay : IDisposable
{
    [DllImport("iphlpapi.dll", ExactSpelling = true)]
    private static extern int ConvertInterfaceIndexToLuid(uint interfaceIndex, out ulong interfaceLuid);

    private Socket listener;
    private Socket probeSocket;
    private Thread acceptThread;
    private volatile bool running;
    private volatile string lastError;
    private readonly IPAddress upstreamIP;
    private readonly object stateLock = new object();
    private readonly HashSet<Socket> activeSockets = new HashSet<Socket>();
    private long sentBytes, receivedBytes, totalConnections, rejectedConnections;
    private int activeConnections;

    public string UpstreamAddress { get; private set; }
    public int UpstreamInterfaceIndex { get; private set; }
    public ulong UpstreamInterfaceLuid { get; private set; }
    public string UpstreamInterfaceAlias { get; private set; }
    public int LocalPort { get; private set; }
    public bool IsRunning { get { return running; } }
    public string LastError { get { return lastError; } }
    public int ActiveConnections { get { return Thread.VolatileRead(ref activeConnections); } }
    public long TotalConnections { get { return Interlocked.Read(ref totalConnections); } }
    public long RejectedConnections { get { return Interlocked.Read(ref rejectedConnections); } }
    public long SentBytes { get { return Interlocked.Read(ref sentBytes); } }
    public long ReceivedBytes { get { return Interlocked.Read(ref receivedBytes); } }
    public int BoundInterfaceIndex
    {
        get
        {
            if (!running || probeSocket == null) return 0;
            try { return (int)probeSocket.GetSocketOption(SocketOptionLevel.IP, (SocketOptionName)31); }
            catch (SocketException) { return 0; }
            catch (ObjectDisposedException) { return 0; }
        }
    }
    public ulong BoundInterfaceLuid
    {
        get
        {
            int idx = BoundInterfaceIndex;
            if (idx <= 0) return 0;
            ulong luid;
            return ConvertInterfaceIndexToLuid((uint)idx, out luid) == 0 ? luid : 0;
        }
    }

    // This process has an exception for the physical upstream. Its own HTTPS
    // probe must fail if TorTun disappears, even between DNS and connect.
    public static string CheckTorExit()
    {
        HttpWebRequest request = (HttpWebRequest)WebRequest.Create("https://check.torproject.org/api/ip");
        request.Proxy = null;
        request.AllowAutoRedirect = false;
        request.KeepAlive = false;
        request.Timeout = request.ReadWriteTimeout = 25000;
        request.ConnectionGroupName = Guid.NewGuid().ToString("N");
        ServicePoint point = request.ServicePoint;
        BindIPEndPoint previous = point.BindIPEndPointDelegate;
        point.BindIPEndPointDelegate = delegate(ServicePoint service, IPEndPoint remote, int retry)
        {
            if (retry != 0 || remote.AddressFamily != AddressFamily.InterNetwork)
                throw new InvalidOperationException("TorTun IPv4 binding failed.");
            return new IPEndPoint(IPAddress.Parse("172.19.0.1"), 0);
        };
        try
        {
            using (WebResponse response = request.GetResponse())
            using (StreamReader reader = new StreamReader(response.GetResponseStream()))
                return reader.ReadToEnd();
        }
        finally
        {
            point.CloseConnectionGroup(request.ConnectionGroupName);
            point.BindIPEndPointDelegate = previous;
        }
    }

    private readonly byte[] password;

    public MultihopPinnedSocksRelay(string upstreamAddress, int upstreamInterfaceIndex, string upstreamInterfaceAlias, string sessionPassword)
    {
        if (String.IsNullOrEmpty(sessionPassword) || sessionPassword.Length != 64)
            throw new ArgumentException("A session credential is required.");
        password = System.Text.Encoding.ASCII.GetBytes(sessionPassword);
        upstreamIP = IPAddress.Parse(upstreamAddress);
        if (upstreamIP.AddressFamily != AddressFamily.InterNetwork || upstreamInterfaceIndex <= 0)
            throw new ArgumentException("Valid IPv4 upstream address and interface index are required.");
        ulong luid;
        if (ConvertInterfaceIndexToLuid((uint)upstreamInterfaceIndex, out luid) != 0 || luid == 0)
            throw new InvalidOperationException("Tor upstream interface LUID could not be resolved.");
        UpstreamAddress = upstreamAddress;
        UpstreamInterfaceIndex = upstreamInterfaceIndex;
        UpstreamInterfaceLuid = luid;
        UpstreamInterfaceAlias = upstreamInterfaceAlias ?? "";
        try
        {
            probeSocket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
            probeSocket.Bind(new IPEndPoint(upstreamIP, 0));
            probeSocket.SetSocketOption(SocketOptionLevel.IP, (SocketOptionName)31, IPAddress.HostToNetworkOrder(upstreamInterfaceIndex));
            if ((int)probeSocket.GetSocketOption(SocketOptionLevel.IP, (SocketOptionName)31) != upstreamInterfaceIndex)
                throw new InvalidOperationException("Tor upstream interface binding could not be verified.");

            listener = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
            listener.ExclusiveAddressUse = true;
            listener.Bind(new IPEndPoint(IPAddress.Loopback, 0));
            listener.Listen(128);
            LocalPort = ((IPEndPoint)listener.LocalEndPoint).Port;
            running = true;
            acceptThread = new Thread(AcceptLoop);
            acceptThread.IsBackground = true;
            acceptThread.Start();
        }
        catch { CloseAll(); throw; }
    }

    // Retain only active upstream tuples outside a measurement. During a test
    // include attempts from before the SYN until ETL processing has finished.
    private readonly Dictionary<Socket,string> upstreamFlows = new Dictionary<Socket,string>();
    private HashSet<string> captureFlows;

    public void BeginFlowCapture()
    {
        lock (stateLock)
        {
            if (!running || captureFlows != null) throw new InvalidOperationException("Tor capture unavailable.");
            captureFlows = new HashSet<string>(upstreamFlows.Values);
        }
    }

    public string[] CapturedFlows()
    {
        lock (stateLock) { return new List<string>(captureFlows).ToArray(); }
    }

    public void EndFlowCapture()
    {
        lock (stateLock) { captureFlows = null; }
    }

    private void Track(Socket socket, IPEndPoint remote = null)
    {
        lock (stateLock)
        {
            if (!running) { try { socket.Close(); } catch { } return; }
            activeSockets.Add(socket);
            if (remote != null)
            {
                string key = socket.LocalEndPoint + ">" + remote;
                upstreamFlows.Add(socket, key);
                if (captureFlows != null) captureFlows.Add(key);
            }
        }
    }

    private void Untrack(Socket socket)
    {
        if (socket == null) return;
        lock (stateLock) { activeSockets.Remove(socket); upstreamFlows.Remove(socket); }
        try { socket.Close(); } catch { }
    }

    private void AcceptLoop()
    {
        while (running)
        {
            try
            {
                Socket client = listener.Accept();
                IPEndPoint remote = client.RemoteEndPoint as IPEndPoint;
                if (remote == null || !remote.Address.Equals(IPAddress.Loopback))
                {
                    Interlocked.Increment(ref rejectedConnections);
                    try { client.Close(); } catch { }
                    continue;
                }
                client.NoDelay = true;
                Track(client);
                ThreadPool.QueueUserWorkItem(HandleClient, client);
            }
            catch (SocketException e)
            {
                if (running) lastError = e.Message;
                break;
            }
            catch (ObjectDisposedException) { break; }
            catch (Exception e)
            {
                if (running) lastError = e.Message;
                break;
            }
        }
    }

    private static bool ReadExact(Socket socket, byte[] buffer, int offset, int count)
    {
        int readTotal = 0;
        while (readTotal < count)
        {
            int n = socket.Receive(buffer, offset + readTotal, count - readTotal, SocketFlags.None);
            if (n <= 0) return false;
            readTotal += n;
        }
        return true;
    }

    private static void SendReply(Socket client, byte replyCode)
    {
        byte[] reply = new byte[] { 0x05, replyCode, 0x00, 0x01, 0, 0, 0, 0, 0, 0 };
        try { client.Send(reply, 0, reply.Length, SocketFlags.None); } catch { }
    }

    private static bool IsBlockedTargetIPv4(byte[] ip)
    {
        if (ip == null || ip.Length != 4) return true;
        // No loopback, unspecified, LAN, shared, link-local or multicast targets.
        if (ip[0] == 127 || ip[0] == 0 || ip[0] >= 224 || ip[0] == 10 ||
            (ip[0] == 100 && ip[1] >= 64 && ip[1] <= 127) ||
            (ip[0] == 169 && ip[1] == 254) ||
            (ip[0] == 172 && ip[1] >= 16 && ip[1] <= 31) ||
            (ip[0] == 192 && ip[1] == 168)) return true;
        return false;
    }

    // Only the Tor instance given this session credential may use the upstream.
    // Loopback alone is accessible to every local application.
    private bool Authenticate(Socket client)
    {
        byte[] header = new byte[2];
        if (!ReadExact(client, header, 0, 2) || header[0] != 5) return false;
        byte[] methods = new byte[header[1]];
        if (!ReadExact(client, methods, 0, methods.Length)) return false;
        if (Array.IndexOf(methods, (byte)2) < 0)
        {
            client.Send(new byte[] { 5, 255 });
            return false;
        }
        client.Send(new byte[] { 5, 2 });
        if (!ReadExact(client, header, 0, 2) || header[0] != 1) return false;
        byte[] user = new byte[header[1]];
        if (!ReadExact(client, user, 0, user.Length) || !ReadExact(client, header, 0, 1)) return false;
        byte[] supplied = new byte[header[0]];
        if (!ReadExact(client, supplied, 0, supplied.Length)) return false;
        bool valid = System.Text.Encoding.ASCII.GetString(user) == "multihop" && supplied.Length == password.Length;
        if (valid)
        {
            int diff = 0;
            for (int i = 0; i < password.Length; i++) diff |= password[i] ^ supplied[i];
            valid = diff == 0;
        }
        client.Send(new byte[] { 1, (byte)(valid ? 0 : 1) });
        return valid;
    }

    private void HandleClient(object state)
    {
        Socket client = (Socket)state;
        Socket upstream = null;
        bool counted = false;
        try
        {
            client.ReceiveTimeout = 10000;
            client.SendTimeout = 10000;
            if (!Authenticate(client)) { Interlocked.Increment(ref rejectedConnections); return; }

            byte[] req = new byte[4];
            if (!ReadExact(client, req, 0, 4) || req[0] != 0x05)
            { Interlocked.Increment(ref rejectedConnections); return; }
            if (req[1] != 0x01)
            {
                SendReply(client, 0x07); // Command not supported
                Interlocked.Increment(ref rejectedConnections);
                return;
            }
            if (req[3] != 0x01)
            {
                // Strict IPv4-only to prevent DNS or IPv6 leaks on the upstream relay.
                SendReply(client, 0x08); // Address type not supported
                Interlocked.Increment(ref rejectedConnections);
                return;
            }
            byte[] addrPort = new byte[6];
            if (!ReadExact(client, addrPort, 0, 6))
            { Interlocked.Increment(ref rejectedConnections); return; }
            byte[] ipBytes = new byte[] { addrPort[0], addrPort[1], addrPort[2], addrPort[3] };
            int port = (addrPort[4] << 8) | addrPort[5];
            if (port < 1 || port > 65535 || IsBlockedTargetIPv4(ipBytes))
            {
                SendReply(client, 0x02); // Connection not allowed
                Interlocked.Increment(ref rejectedConnections);
                return;
            }

            // Re-verify the pinned interface's immutable 64-bit LUID before every connect
            // so a recycled InterfaceIndex on a hot-plugged NIC can never carry Tor traffic.
            ulong currentLuid;
            if (ConvertInterfaceIndexToLuid((uint)UpstreamInterfaceIndex, out currentLuid) != 0 ||
                currentLuid == 0 || currentLuid != UpstreamInterfaceLuid)
            {
                lastError = "Upstream interface LUID changed; connection rejected.";
                SendReply(client, 0x02);
                Interlocked.Increment(ref rejectedConnections);
                return;
            }
            upstream = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
            upstream.NoDelay = true;
            upstream.Bind(new IPEndPoint(upstreamIP, 0));
            upstream.SetSocketOption(SocketOptionLevel.IP, (SocketOptionName)31, IPAddress.HostToNetworkOrder(UpstreamInterfaceIndex));
            if ((int)upstream.GetSocketOption(SocketOptionLevel.IP, (SocketOptionName)31) != UpstreamInterfaceIndex)
            {
                SendReply(client, 0x01);
                Interlocked.Increment(ref rejectedConnections);
                return;
            }
            IPEndPoint remote = new IPEndPoint(new IPAddress(ipBytes), port);
            Track(upstream, remote);
            IAsyncResult connectResult = upstream.BeginConnect(remote, null, null);
            if (!connectResult.AsyncWaitHandle.WaitOne(15000, false))
            {
                SendReply(client, 0x04);
                return;
            }
            upstream.EndConnect(connectResult);
            client.ReceiveTimeout = 0;
            client.SendTimeout = 0;
            SendReply(client, 0x00);

            Interlocked.Increment(ref totalConnections);
            Interlocked.Increment(ref activeConnections);
            counted = true;

            ManualResetEvent done = new ManualResetEvent(false);
            Socket cRef = client;
            Socket uRef = upstream;
            ThreadPool.QueueUserWorkItem(delegate
            {
                try { Pump(uRef, cRef, false); }
                finally { done.Set(); }
            });
            Pump(cRef, uRef, true);
            try { upstream.Shutdown(SocketShutdown.Both); } catch { }
            try { client.Shutdown(SocketShutdown.Both); } catch { }
            done.WaitOne(2000);
            done.Close();
        }
        catch (SocketException)
        {
            if (!counted) SendReply(client, 0x05);
        }
        catch (ObjectDisposedException) { }
        catch (Exception e) { if (running) lastError = e.Message; }
        finally
        {
            if (counted) Interlocked.Decrement(ref activeConnections);
            Untrack(upstream);
            Untrack(client);
        }
    }

    private void Pump(Socket from, Socket to, bool isOutbound)
    {
        byte[] buffer = new byte[16384];
        while (running)
        {
            int n;
            try { n = from.Receive(buffer, 0, buffer.Length, SocketFlags.None); }
            catch { break; }
            if (n <= 0) break;
            int offset = 0;
            while (offset < n)
            {
                int sent;
                try { sent = to.Send(buffer, offset, n - offset, SocketFlags.None); }
                catch { return; }
                if (sent <= 0) return;
                offset += sent;
                if (isOutbound) Interlocked.Add(ref sentBytes, sent);
                else Interlocked.Add(ref receivedBytes, sent);
            }
        }
    }

    private void CloseAll()
    {
        List<Socket> toClose;
        lock (stateLock)
        {
            running = false;
            toClose = new List<Socket>(activeSockets);
            activeSockets.Clear();
        }
        if (listener != null) { try { listener.Close(); } catch { } }
        if (probeSocket != null) { try { probeSocket.Close(); } catch { } }
        foreach (Socket s in toClose) { try { s.Close(); } catch { } }
    }

    public void Dispose()
    {
        CloseAll();
        if (acceptThread != null && acceptThread != Thread.CurrentThread) acceptThread.Join(1000);
    }
}
'@
}

function Set-MultihopRelayExitConfig {
    param([string]$ConfigPath, [ValidateRange(1, 65535)][int]$RelayPort, [ValidateRange(1, 65535)][int]$ListenPort, [string]$AllowedIPsValue = '0.0.0.0/1, 128.0.0.0/1')
    $content = [IO.File]::ReadAllText($ConfigPath)
    $interface = [regex]::Match($content, '(?ms)^\s*\[Interface\][^\r\n]*\r?\n(?<body>.*?)(?=^\s*\[|\z)')
    if (-not $interface.Success) { throw 'Exit config [Interface] bölümü bulunamadı.' }
    $body = $interface.Groups['body'].Value
    $pattern = '(?m)^(?!\s*[#;])\s*ListenPort\s*=.*$'
    $count = [regex]::Matches($body, $pattern).Count
    if ($count -gt 1) { throw 'Exit config içinde birden fazla ListenPort var.' }
    if ($count -eq 1) { $body = [regex]::Replace($body, $pattern, "ListenPort = $ListenPort") }
    else { $body = "ListenPort = $ListenPort`r`n$body" }
    $group = $interface.Groups['body']
    $content = $content.Substring(0, $group.Index) + $body + $content.Substring($group.Index + $group.Length)
    [IO.File]::WriteAllText($ConfigPath, $content, [Text.Encoding]::ASCII)
    Update-MultihopEndpointHost -ConfigPath $ConfigPath -EndpointHost '127.0.0.1'
    # Update-MultihopEndpointHost preserves the old port; relay needs its own.
    $content = [IO.File]::ReadAllText($ConfigPath)
    $content = [regex]::Replace($content, '(?m)^(?!\s*#)\s*Endpoint\s*=.*$', "Endpoint = 127.0.0.1:$RelayPort")
    [IO.File]::WriteAllText($ConfigPath, $content, [Text.Encoding]::ASCII)
    # Avoid WireGuard's built-in /0 firewall blocking the Main-bound relay.
    # The app kill switch and a narrowly scoped Main-only relay allow rule remain.
    Update-MultihopAllowedIPsLiteral -ConfigPath $ConfigPath -AllowedIPsValue $AllowedIPsValue
}

function Start-MultihopExitRelay {
    param([string]$MainConfigPath, [string]$ExitConfigPath, [string]$ExitIPv4Address, [int]$ExitPort, [ValidateSet('Middle', 'Exit')][string]$RelayName = 'Exit', [string]$AllowedIPsValue = '0.0.0.0/1, 128.0.0.0/1')
    if (Get-Variable -Name "${RelayName}Relay" -Scope Script -ValueOnly -ErrorAction SilentlyContinue) { throw 'Exit aktarımı zaten mevcut; önce bağlantıyı kesin.' }
    $mainName = Get-WireGuardTunnelName -ConfigPath $MainConfigPath
    $address = Get-NetIPAddress -InterfaceAlias $mainName -AddressFamily IPv4 -ErrorAction Stop |
        Where-Object { $_.AddressState -eq 'Preferred' -and -not $_.SkipAsSource } | Select-Object -First 1
    if (-not $address -or -not (Test-MultihopIPv4Address $address.IPAddress) -or $address.IPAddress -like '127.*') {
        throw 'Main tünelinin kullanılabilir IPv4 adresi bulunamadı.'
    }
    $relay = [MultihopMainOnlyRelay]::new($address.IPAddress, [int]$address.InterfaceIndex, $ExitIPv4Address, $ExitPort)
    try {
        Set-MultihopRelayExitConfig -ConfigPath $ExitConfigPath -RelayPort $relay.LocalPort -ListenPort $relay.ExitListenPort -AllowedIPsValue $AllowedIPsValue
        Set-Variable -Name "${RelayName}Relay" -Scope Script -Value $relay
    }
    catch { $relay.Dispose(); throw }
    return "$RelayName yalnızca $mainName üzerinden: 127.0.0.1:$($relay.LocalPort) -> $($relay.MainAddress) (arayüz $($relay.MainInterfaceIndex)) -> ${ExitIPv4Address}:$ExitPort"
}

function Stop-MultihopExitRelay {
    if ($script:ExitRelay) { $script:ExitRelay.Dispose(); $script:ExitRelay = $null }
    if ($script:MiddleRelay) { $script:MiddleRelay.Dispose(); $script:MiddleRelay = $null }
}

function Get-MultihopExitRelayStatus {
    param([ValidateSet('Middle', 'Exit')][string]$RelayName = 'Exit')
    $relay = Get-Variable -Name "${RelayName}Relay" -Scope Script -ValueOnly -ErrorAction SilentlyContinue
    if (-not $relay) { return $null }
    $mainLuid = if ($relay.PSObject.Properties.Name -contains 'MainInterfaceLuid') { [uint64]$relay.MainInterfaceLuid } else { [uint64]0 }
    $boundLuid = if ($relay.PSObject.Properties.Name -contains 'BoundInterfaceLuid') { [uint64]$relay.BoundInterfaceLuid } else { $mainLuid }
    return [pscustomobject]@{
        IsRunning = $relay.IsRunning; MainAddress = $relay.MainAddress; MainInterfaceIndex = $relay.MainInterfaceIndex
        MainInterfaceLuid = $mainLuid; BoundInterfaceLuid = $boundLuid
        BoundInterfaceIndex = $relay.BoundInterfaceIndex; RemoteAddress = $relay.RemoteAddress; RemotePort = $relay.RemotePort
        LocalPort = $relay.LocalPort; TransportPort = $relay.TransportPort; SentBytes = $relay.SentBytes; ReceivedBytes = $relay.ReceivedBytes; LastError = $relay.LastError
    }
}

function Set-MultihopDarkTheme {
    param([System.Windows.Forms.Control]$Root)
    $Root.BackColor = $script:UiColors.Background
    $Root.ForeColor = $script:UiColors.Text
    if ($Root -is [System.Windows.Forms.Form]) {
        $Root.Font = New-Object System.Drawing.Font('Segoe UI', 9)
        $Root.Add_HandleCreated({ param($sender, $eventArgs) [MultihopWindowChrome]::Apply($sender) })
    }
    if ($Root -is [System.Windows.Forms.ComboBox]) { $Root.BackColor = $script:UiColors.Surface }
    if ($Root -is [System.Windows.Forms.TextBoxBase] -or $Root -is [System.Windows.Forms.NumericUpDown]) {
        $Root.BackColor = $script:UiColors.Surface
        $Root.BorderStyle = [System.Windows.Forms.BorderStyle]::None
        $Root.Add_HandleCreated({ param($sender, $eventArgs) [MultihopWindowChrome]::ApplyScrollbars($sender) })
    }
    if ($Root -is [System.Windows.Forms.TabPage]) { $Root.Padding = New-Object System.Windows.Forms.Padding(18) }
    foreach ($child in $Root.Controls) { Set-MultihopDarkTheme -Root $child }
}

# Veri kok dizini: uretimde scriptin bulundugu klasor. Testler bu degiskeni
# gecici klasore yonlendirerek repo kokune yazma yapilmasini engeller.
if (-not [string]::IsNullOrWhiteSpace([string]$MultihopExecutablePath)) {
    $script:MultihopDataRoot = Split-Path -Parent $MultihopExecutablePath
}
else { $script:MultihopDataRoot = $PSScriptRoot }

function Set-MultihopPrivatePathAccess {
    param([Parameter(Mandatory = $true)][string]$Path, [switch]$Directory)
    if ($Directory -and -not (Test-Path -LiteralPath $Path)) {
        New-Item -ItemType Directory -Path $Path -Force -ErrorAction Stop | Out-Null
    }
    $item = Get-Item -LiteralPath $Path -Force -ErrorAction Stop
    if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw "Config path is a reparse point: $Path" }
    $sid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    $inherit = if ($Directory) { 'OICI' } else { '' }
    $sddl = "D:P(A;${inherit};FA;;;SY)(A;${inherit};FA;;;BA)(A;${inherit};FA;;;$sid)"
    $acl = if ($Directory) {
        [IO.Directory]::GetAccessControl($Path, [Security.AccessControl.AccessControlSections]::Access)
    } else {
        [IO.File]::GetAccessControl($Path, [Security.AccessControl.AccessControlSections]::Access)
    }
    $acl.SetSecurityDescriptorSddlForm($sddl, [Security.AccessControl.AccessControlSections]::Access)
    if ($Directory) { [IO.Directory]::SetAccessControl($Path, $acl) }
    else { [IO.File]::SetAccessControl($Path, $acl) }
}

function Initialize-MultihopPrivateStorage {
    # Walk explicitly: never follow a junction out of the owned data directories.
    foreach ($name in @('imported', 'runtime')) {
        $pending = New-Object 'Collections.Generic.Queue[string]'
        $pending.Enqueue((Join-Path $script:MultihopDataRoot $name))
        while ($pending.Count -gt 0) {
            $directory = $pending.Dequeue()
            Set-MultihopPrivatePathAccess -Path $directory -Directory
            foreach ($child in @(Get-ChildItem -LiteralPath $directory -Force -ErrorAction Stop)) {
                if ($child.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw "Config path is a reparse point: $($child.FullName)" }
                if ($child.PSIsContainer) { $pending.Enqueue($child.FullName) }
                else { Set-MultihopPrivatePathAccess -Path $child.FullName }
            }
        }
    }
}

function Protect-MultihopRuntimeServiceConfig {
    param([Parameter(Mandatory = $true)][string]$ConfigPath)
    $directory = Split-Path -Parent $ConfigPath
    Set-MultihopPrivatePathAccess -Path $directory -Directory
    Set-MultihopPrivatePathAccess -Path $ConfigPath
    $name = Get-WireGuardTunnelName -ConfigPath $ConfigPath
    $path = "$ConfigPath.dpapi"
    $content = [IO.File]::ReadAllBytes($ConfigPath)
    $verified = $null
    try {
        $metadata = [Text.Encoding]::UTF8.GetString($content)
        if ($metadata -notmatch '(?im)^[ \t]*PrivateKey[ \t]*=[ \t]*\S+') {
            throw 'Runtime config has no private key; regenerate it from the encrypted import before installation.'
        }
        $encrypted = [MultihopServiceConfigCrypto]::Transform($content, $name, $true)
        Write-MultihopAtomicBytes -Path $path -Bytes $encrypted
        Set-MultihopPrivatePathAccess -Path $path
        $verified = [MultihopServiceConfigCrypto]::Transform([IO.File]::ReadAllBytes($path), $name, $false)
        if ([Convert]::ToBase64String($content) -cne [Convert]::ToBase64String($verified)) { throw 'Service config verification failed.' }
        # Public routing/DNS metadata remains readable by the app. The service
        # reads only .dpapi; no key is required by later status/cleanup operations.
        $metadata = [regex]::Replace($metadata, '(?im)^\s*(?:[#;]\s*)?(?:PrivateKey|PresharedKey)\s*=[^\r\n]*(?:\r?\n|$)', '')
        Write-MultihopAtomicBytes -Path $ConfigPath -Bytes ([Text.UTF8Encoding]::new($false).GetBytes($metadata))
        return $path
    }
    finally {
        [Array]::Clear($content, 0, $content.Length)
        if ($verified) { [Array]::Clear($verified, 0, $verified.Length) }
    }
}

function Write-MultihopAtomicBytes {
    param([string]$Path, [byte[]]$Bytes, [switch]$NoClobber)
    $temporary = "$Path.$([guid]::NewGuid().ToString('N')).tmp"
    try {
        if (Test-Path -LiteralPath $Path) { Set-MultihopPrivatePathAccess -Path $Path }
        [IO.File]::WriteAllBytes($temporary, $Bytes)
        Set-MultihopPrivatePathAccess -Path $temporary
        if ($NoClobber -or -not (Test-Path -LiteralPath $Path)) { [IO.File]::Move($temporary, $Path) }
        else { [IO.File]::Replace($temporary, $Path, [System.Management.Automation.Language.NullString]::Value) }
    }
    finally { if (Test-Path -LiteralPath $temporary) { Remove-Item -LiteralPath $temporary -Force -ErrorAction Stop } }
}

function Protect-MultihopLegacyConfigs {
    Initialize-MultihopPrivateStorage
    $directory = Join-Path $script:MultihopDataRoot 'imported'
    if (-not (Test-Path -LiteralPath $directory)) { return }
    $archive = Join-Path $directory 'legacy-encrypted'
    # Only owned imported files; never delete arbitrary provider/source configs.
    $files = @(Get-ChildItem -LiteralPath $directory -File -Recurse -ErrorAction Stop |
        Where-Object { $_.Name -notmatch '(?i)\.encrypted$' -and $_.Name -match '(?i)\.conf(?:\.bak-.+)?$' })
    if ($files.Count -eq 0) { return }
    Set-MultihopPrivatePathAccess -Path $archive -Directory
    foreach ($file in $files) {
        $destination = Join-Path $archive ($file.Name + '.' + [guid]::NewGuid().ToString('N'))
        Protect-MultihopConfig -SourcePath $file.FullName -DestinationPath $destination -NoClobber | Out-Null
    }
    return $files.Count
}

# Config dosyasini DPAPI CurrentUser kapsamiyla sifreler ve kaynak dosyayi siler.
function Protect-MultihopConfig {
    param(
        [Parameter(Mandatory = $true)]
        [string]$SourcePath,

        [Parameter(Mandatory = $true)]
        [string]$DestinationPath,

        [switch]$NoClobber
    )

    if (-not (Test-Path -LiteralPath $SourcePath -PathType Leaf)) {
        throw "Source config not found: $SourcePath"
    }

    $content = [System.IO.File]::ReadAllBytes($SourcePath)

    try {
        $encrypted = [System.Security.Cryptography.ProtectedData]::Protect(
            $content,
            $null,
            [System.Security.Cryptography.DataProtectionScope]::CurrentUser
        )

        $encryptedPath = "$DestinationPath.encrypted"
        Write-MultihopAtomicBytes -Path $encryptedPath -Bytes $encrypted -NoClobber:$NoClobber
        $verified = [System.Security.Cryptography.ProtectedData]::Unprotect(
            [IO.File]::ReadAllBytes($encryptedPath), $null, [System.Security.Cryptography.DataProtectionScope]::CurrentUser)
        try {
            if ([Convert]::ToBase64String($content) -cne [Convert]::ToBase64String($verified)) { throw 'Encrypted config verification failed; plaintext retained.' }
        }
        finally { if ($verified) { [Array]::Clear($verified, 0, $verified.Length) } }
    }
    finally {
        if ($content) { [Array]::Clear($content, 0, $content.Length) }
    }

    try {
        Remove-Item -LiteralPath $SourcePath -Force -ErrorAction Stop
    }
    catch {
        throw "Failed to delete plaintext source config: $SourcePath. Plaintext copy remains on disk. Error: $($_.Exception.Message)"
    }

    return $encryptedPath
}

# DPAPI ile sifrelenmis config dosyasini cozer ve hedefe yazar.
function Unprotect-MultihopConfig {
    param(
        [Parameter(Mandatory = $true)]
        [string]$EncryptedPath,

        [Parameter(Mandatory = $true)]
        [string]$DestinationPath
    )

    if (-not (Test-Path -LiteralPath $EncryptedPath -PathType Leaf)) {
        throw "Encrypted config not found: $EncryptedPath"
    }

    $encrypted = [System.IO.File]::ReadAllBytes($EncryptedPath)
    $decrypted = $null

    try {
        try {
            $decrypted = [System.Security.Cryptography.ProtectedData]::Unprotect(
                $encrypted,
                $null,
                [System.Security.Cryptography.DataProtectionScope]::CurrentUser
            )
        }
        catch {
            throw "Failed to decrypt config. It may be corrupted or encrypted by a different user."
        }

        $destinationDir = Split-Path -Parent $DestinationPath
        Set-MultihopPrivatePathAccess -Path $destinationDir -Directory
        Write-MultihopAtomicBytes -Path $DestinationPath -Bytes $decrypted
        return $true
    }
    finally {
        if ($decrypted) { [Array]::Clear($decrypted, 0, $decrypted.Length) }
        if ($encrypted) { [Array]::Clear($encrypted, 0, $encrypted.Length) }
    }
}

# Dosyanin .encrypted uzantili ve mevcut olup olmadigini kontrol eder.
function Test-MultihopConfigEncrypted {
    param([string]$Path)
    return $Path -match '\.encrypted$' -and (Test-Path -LiteralPath $Path -PathType Leaf)
}

# Verilen config dosyasini imported/ altina guvenli sekilde alir. Duze metin
# kaynak sifrelenip kaynak silinir; zaten sifreli kaynak oldugu gibi kopyalanir.
function Import-MultihopConfigSecure {
    param(
        [Parameter(Mandatory = $true)]
        [ValidateSet("Main", "Middle", "Exit")]
        [string]$Kind,

        [Parameter(Mandatory = $true)]
        [string]$SourcePath
    )

    Assert-MultihopConfigChangesAllowed
    if (-not (Test-Path -LiteralPath $SourcePath -PathType Leaf)) { throw "Source config not found: $SourcePath" }
    $importedDir = Join-Path (Join-Path $script:MultihopDataRoot 'imported') $Kind
    $name = [IO.Path]::GetFileName($SourcePath) -replace '(?i)(\.conf)?\.encrypted$|\.conf$', ''
    if ([string]::IsNullOrWhiteSpace($name)) { $name = $Kind }
    $destPath = Join-Path $importedDir "$name.conf"
    for ($suffix = 2; Test-Path -LiteralPath "$destPath.encrypted"; $suffix++) {
        $destPath = Join-Path $importedDir "$name ($suffix).conf"
    }

    if (-not (Test-Path -LiteralPath $importedDir -PathType Container)) {
        New-Item -ItemType Directory -Path $importedDir -Force | Out-Null
    }

    if (Test-MultihopConfigEncrypted -Path $SourcePath) {
        # Validate in memory before copying; a bad import cannot replace a saved config.
        try { $null = Read-MultihopEncryptedConfig -Path $SourcePath }
        catch { throw "Invalid encrypted config file: $SourcePath. The file is not valid DPAPI-encrypted data." }
        $destEncrypted = "$destPath.encrypted"
        Copy-Item -LiteralPath $SourcePath -Destination $destEncrypted -Force -ErrorAction Stop
    }
    else { $destEncrypted = Protect-MultihopConfig -SourcePath $SourcePath -DestinationPath $destPath }
    Set-MultihopSelectedConfig -Kind $Kind -Path $destEncrypted
    return $destEncrypted
}

# Sifreli import edilmis config'i cozup runtime/ altina duze metin olarak yazar
# ve runtime dosya yolunu dondurur.
function Get-MultihopRuntimeConfig {
    param(
        [Parameter(Mandatory = $true)]
        [ValidateSet("Main", "Middle", "Exit")]
        [string]$Kind
    )

    $runtimeDir = Join-Path $script:MultihopDataRoot "runtime"
    $encryptedPath = $script:settings["Imported${Kind}ConfigPath"]
    $runtimePath = Join-Path $runtimeDir "$Kind.conf"

    if (-not (Test-MultihopSelectedConfigExists -Kind $Kind)) {
        throw "$Kind config not imported. Please import config first."
    }

    Unprotect-MultihopConfig -EncryptedPath $encryptedPath -DestinationPath $runtimePath | Out-Null
    return $runtimePath
}

# runtime/ altindaki tum duz metin config dosyalarini (Main/Exit, DNS asamasi
# kopyasi ve staging dizini) temizler.
function Remove-MultihopRuntimeConfigs {
    $runtimeDir = Join-Path $script:MultihopDataRoot "runtime"

    foreach ($kind in @("Main", "Middle", "Exit", "Main.dns")) {
        $runtimePath = Join-Path $runtimeDir "$kind.conf"
        foreach ($path in @($runtimePath, "$runtimePath.dpapi")) {
            if (Test-Path -LiteralPath $path -PathType Leaf) {
                Remove-Item -LiteralPath $path -Force -ErrorAction Stop
            }
        }
        # A process crash can leave an atomic-write temporary from setup.
        foreach ($temporary in @(Get-ChildItem -LiteralPath $runtimeDir -Filter "$kind.conf.*.tmp" -File -ErrorAction SilentlyContinue)) {
            Remove-Item -LiteralPath $temporary.FullName -Force -ErrorAction Stop
        }
    }

    Remove-MultihopStagingConfigs
}

function Remove-MultihopStagingConfigs {
    $runtimeDir = [IO.Path]::GetFullPath((Join-Path $script:MultihopDataRoot 'runtime'))
    $stagingDir = Join-Path $runtimeDir "staging"
    if (Test-Path -LiteralPath $stagingDir -PathType Container) {
        if ((Get-Item -LiteralPath $stagingDir).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Staging is a reparse point.' }
        if (-not ([IO.Path]::GetFullPath($stagingDir)).StartsWith($runtimeDir.TrimEnd('\') + '\', [StringComparison]::OrdinalIgnoreCase)) { throw 'Unsafe staging cleanup.' }
        Remove-Item -LiteralPath $stagingDir -Recurse -Force -ErrorAction Stop | Out-Null
    }
}

# ===== Tray UI: Ayarlar ve Diyalog Fonksiyonlari =====
# Ayar dosyasi yolu ve varsayilan config yollari parse aninda degil, fonksiyon
# cagrisinda $script:MultihopDataRoot uzerinden cozulur. Boylece testler veri
# kokunu gecici klasore yonlendirerek repo kokune multihop-settings.json
# yazilmasini engeller.
$script:settings = @{
    WireGuardExe = "C:\Program Files\WireGuard\wireguard.exe"
    MiddleEnabled = $false
    ImportedMiddleConfigPath = ""
    RuntimeMiddleConfigPath = ""
    ExitHost = ""
    WaitSeconds = 4
    AutoMtu = $true
    ExitMtu = 1280
    ImportedMainConfigPath = ""
    ImportedExitConfigPath = ""
    RuntimeMainConfigPath = ""
    RuntimeExitConfigPath = ""
    TorExe = ""
    TorTunExe = ""
    TorMtu = 1280
    TorExitNodes = ""
    TorBridges = ""
    TorAutoStartWithMultihop = $false
}

function Find-MultihopDefaultTorExe {
    $candidates = @(
        (Join-Path $script:MultihopDataRoot 'tools\tor\tor.exe'),
        (Join-Path $script:MultihopDataRoot 'tools\tor.exe'),
        (Join-Path $env:USERPROFILE 'Desktop\Tor Browser\Browser\TorBrowser\Tor\tor.exe'),
        (Join-Path $env:LOCALAPPDATA 'Tor Browser\Browser\TorBrowser\Tor\tor.exe'),
        (Join-Path $env:ProgramFiles 'Tor\tor.exe')
    )
    foreach ($candidate in $candidates) {
        if (-not [string]::IsNullOrWhiteSpace($candidate) -and (Test-Path -LiteralPath $candidate -PathType Leaf)) {
            return $candidate
        }
    }
    return ''
}

function Find-MultihopDefaultTorTunExe {
    return (Join-Path $script:MultihopDataRoot 'tools\sing-box.exe')
}

# Veri kokundeki standart yollari $script:settings icine yazar.
function Reset-MultihopSettingsDataRootPaths {
    $script:settings['ImportedMiddleConfigPath'] = Join-Path $script:MultihopDataRoot 'imported\Middle.conf.encrypted'
    $script:settings['RuntimeMiddleConfigPath'] = Join-Path $script:MultihopDataRoot 'runtime\Middle.conf'
    $script:settings["ImportedMainConfigPath"] = Join-Path $script:MultihopDataRoot "imported\Main.conf.encrypted"
    $script:settings["ImportedExitConfigPath"] = Join-Path $script:MultihopDataRoot "imported\Exit.conf.encrypted"
    $script:settings["RuntimeMainConfigPath"] = Join-Path $script:MultihopDataRoot "runtime\Main.conf"
    $script:settings["RuntimeExitConfigPath"] = Join-Path $script:MultihopDataRoot "runtime\Exit.conf"
    $script:settings['TorExe'] = Find-MultihopDefaultTorExe
    $script:settings['TorTunExe'] = Find-MultihopDefaultTorTunExe
}

Reset-MultihopSettingsDataRootPaths

# Listing also includes the previous single-config layout, without moving user files.
function Get-MultihopActiveKinds {
    'Main'
    if ($script:settings.MiddleEnabled) { 'Middle' }
    'Exit'
}

function Set-MultihopMiddleEnabled {
    param([bool]$Enabled)
    Assert-MultihopConfigChangesAllowed
    $previous = $script:settings.MiddleEnabled
    $script:settings.MiddleEnabled = $Enabled
    try { Save-MultihopSettings }
    catch { $script:settings.MiddleEnabled = $previous; throw }
    Request-MultihopUiStatus
}

function Invoke-MultihopToggleMiddle {
    try { Set-MultihopMiddleEnabled -Enabled (-not $script:settings.MiddleEnabled) }
    catch { Show-MultihopMessage $_.Exception.Message 'Hop değiştirilemedi' 'OK' 'Error' | Out-Null }
    Refresh-MultihopMainWindow
}

function New-MultihopMiddleRuntimeConfig {
    param([string]$ImportedConfigPath, [string]$MiddleIPv4, [string]$ExitIPv4,
        [int]$Mtu = [math]::Min(1360, [int]$script:settings.ExitMtu + 80))
    if (-not (Test-MultihopIPv4Address $MiddleIPv4) -or -not (Test-MultihopIPv4Address $ExitIPv4)) {
        throw 'Middle ve Exit endpoint adresleri sayısal IPv4 olmalı.'
    }
    Assert-MultihopSafeTunnelConfig -ConfigPath $ImportedConfigPath
    $path = $script:settings.RuntimeMiddleConfigPath
    Copy-MultihopConfig -SourcePath $ImportedConfigPath -DestinationPath $path
    Set-MultihopIPv4OnlyInterfaceAddresses -ConfigPath $path
    Update-MultihopEndpointHost -ConfigPath $path -EndpointHost $MiddleIPv4
    Update-MultihopAllowedIPsLiteral -ConfigPath $path -AllowedIPsValue "$ExitIPv4/32"
    Remove-MultihopInterfaceDnsLine -ConfigPath $path
    Set-MultihopInterfaceMtu -ConfigPath $path -Mtu $Mtu
}

function Get-MultihopConfigs {
    param([Parameter(Mandatory = $true)][ValidateSet('Main', 'Middle', 'Exit')][string]$Kind)
    $importedDir = Join-Path $script:MultihopDataRoot 'imported'
    $directory = Join-Path $importedDir $Kind
    $legacyPath = [IO.Path]::GetFullPath((Join-Path $importedDir "$Kind.conf.encrypted"))
    $paths = @(
        Join-Path $importedDir "$Kind.conf.encrypted"
        $script:settings["Imported${Kind}ConfigPath"]
        if (Test-Path -LiteralPath $directory -PathType Container) {
            Get-ChildItem -LiteralPath $directory -Filter '*.conf.encrypted' -File | Select-Object -ExpandProperty FullName
        }
    )
    $paths | Where-Object { -not [string]::IsNullOrWhiteSpace($_) -and (Test-Path -LiteralPath $_ -PathType Leaf) } |
        ForEach-Object { [IO.Path]::GetFullPath($_) } | Sort-Object -Unique | ForEach-Object {
            $file = Get-Item -LiteralPath $_ -ErrorAction Stop
            $name = $file.Name -replace '(?i)\.encrypted$', ''
            if ($_ -eq $legacyPath) { $name += ' (mevcut)' }
            $config = New-Object MultihopConfigListItem
            $config.Name = $name
            $config.Path = $file.FullName
            $config.ImportedAt = $file.CreationTime
            $config
        } | Sort-Object Name
}

function Test-MultihopSelectedConfigExists {
    param([Parameter(Mandatory = $true)][ValidateSet('Main', 'Middle', 'Exit')][string]$Kind)
    $path = $script:settings["Imported${Kind}ConfigPath"]
    return -not [string]::IsNullOrWhiteSpace($path) -and (Test-Path -LiteralPath $path -PathType Leaf)
}

function Test-MultihopConfigChangesAllowed {
    if ($script:ConnectionOperation) { return $false }
    if ($script:UiWorker) {
        return -not ($script:UiWorker.Installed -or $script:UiWorker.PendingAction -or $script:UiWorker.Failed)
    }
    return -not (
        (Test-WireGuardTunnelInstalled -ConfigPath $script:settings.RuntimeMainConfigPath) -or
        (Test-WireGuardTunnelInstalled -ConfigPath $script:settings.RuntimeMiddleConfigPath) -or
        (Test-WireGuardTunnelInstalled -ConfigPath $script:settings.RuntimeExitConfigPath) -or
        (Test-WireGuardTunnelInstalled -ConfigPath (Join-Path $script:MultihopDataRoot 'runtime\Main.dns.conf')) -or
        (Test-MultihopTorActive) -or
        (Test-Path -LiteralPath (Join-Path $script:MultihopDataRoot 'runtime\kill-switch-state.json')) -or
        (Test-Path -LiteralPath (Join-Path $script:MultihopDataRoot 'runtime\kill-switch-state.json.recovery')))
}

function Assert-MultihopConfigChangesAllowed {
    if (-not (Test-MultihopConfigChangesAllowed)) { throw 'Config değiştirmek için önce bağlantıyı kesin ve durum kontrolünün tamamlanmasını bekleyin.' }
}

# No preview or selection operation writes plaintext runtime files.
function Read-MultihopEncryptedConfig {
    param([Parameter(Mandatory = $true)][string]$Path)
    $encrypted = [System.IO.File]::ReadAllBytes($path)
    $decrypted = $null
    try {
        $decrypted = [System.Security.Cryptography.ProtectedData]::Unprotect(
            $encrypted, $null, [System.Security.Cryptography.DataProtectionScope]::CurrentUser)
        return [System.Text.Encoding]::UTF8.GetString($decrypted)
    }
    finally {
        if ($decrypted) { [Array]::Clear($decrypted, 0, $decrypted.Length) }
        if ($encrypted) { [Array]::Clear($encrypted, 0, $encrypted.Length) }
    }
}

function Set-MultihopSelectedConfig {
    param(
        [Parameter(Mandatory = $true)][ValidateSet('Main', 'Middle', 'Exit')][string]$Kind,
        [Parameter(Mandatory = $true)][string]$Path
    )
    Assert-MultihopConfigChangesAllowed
    $config = Get-MultihopConfigs -Kind $Kind | Where-Object { $_.Path -eq [IO.Path]::GetFullPath($Path) } | Select-Object -First 1
    if (-not $config) { throw 'Config listede bulunamadı; listeyi yenileyip tekrar seçin.' }
    $previousPath = $script:settings["Imported${Kind}ConfigPath"]
    $previousHost = $script:settings.ExitHost
    $script:settings["Imported${Kind}ConfigPath"] = $config.Path
    if ($Kind -eq 'Exit') {
        $script:settings.ExitHost = ''
        # A damaged saved entry must still be selectable for removal. Preview and
        # connection report decryption errors; ExitHost is only a derived cache.
        try {
            $content = Read-MultihopEncryptedConfig -Path $config.Path
            if ($content -match '(?im)^\s*Endpoint\s*=\s*([^\s:]+):\d+') { $script:settings.ExitHost = $Matches[1] }
        }
        catch { }
    }
    try { Save-MultihopSettings }
    catch {
        $script:settings["Imported${Kind}ConfigPath"] = $previousPath
        $script:settings.ExitHost = $previousHost
        throw
    }
    Request-MultihopUiStatus
}

function Remove-MultihopSavedConfig {
    param(
        [Parameter(Mandatory = $true)][ValidateSet('Main', 'Middle', 'Exit')][string]$Kind,
        [Parameter(Mandatory = $true)][string]$Path
    )
    Assert-MultihopConfigChangesAllowed
    $config = Get-MultihopConfigs -Kind $Kind | Where-Object { $_.Path -eq [IO.Path]::GetFullPath($Path) } | Select-Object -First 1
    if (-not $config) { throw 'Kaldırılacak config listede bulunamadı.' }
    $importedDir = Join-Path $script:MultihopDataRoot 'imported'
    $legacyPath = [IO.Path]::GetFullPath((Join-Path $importedDir "$Kind.conf.encrypted"))
    $owned = $config.Path -eq $legacyPath -or
        [IO.Path]::GetDirectoryName($config.Path) -eq [IO.Path]::GetFullPath((Join-Path $importedDir $Kind))
    $previousPath = $script:settings["Imported${Kind}ConfigPath"]
    $previousHost = $script:settings.ExitHost
    $backup = $null
    try {
        if ($owned) {
            $backup = [IO.File]::ReadAllBytes($config.Path)
            Remove-Item -LiteralPath $config.Path -Force -ErrorAction Stop
        }
        if ($previousPath -eq $config.Path) {
            # Require an explicit new selection after removing the selected config.
            $script:settings["Imported${Kind}ConfigPath"] = ''
            if ($Kind -eq 'Exit') { $script:settings.ExitHost = '' }
        }
        Save-MultihopSettings
    }
    catch {
        $script:settings["Imported${Kind}ConfigPath"] = $previousPath
        $script:settings.ExitHost = $previousHost
        if ($backup -and -not (Test-Path -LiteralPath $config.Path)) { [IO.File]::WriteAllBytes($config.Path, $backup) }
        throw
    }
    Request-MultihopUiStatus
}

# Preview decrypts only in memory; it must never overwrite active runtime configs.
function Get-MultihopImportedConfigPreview {
    param([Parameter(Mandatory = $true)][ValidateSet('Main', 'Middle', 'Exit')][string]$Kind)
    $path = $script:settings["Imported${Kind}ConfigPath"]
    if ([string]::IsNullOrWhiteSpace($path) -or -not (Test-Path -LiteralPath $path -PathType Leaf)) { return "$Kind config henüz seçilmedi veya içe aktarılmadı." }
    $content = Read-MultihopEncryptedConfig -Path $path
    return [regex]::Replace($content, '(?im)^(\s*(?:[#;]\s*)?(?:PrivateKey|PresharedKey)\s*=)[^\r\n]*', '$1 [gizlendi]')
}

function New-MultihopImportedConfigsWindow {
    $form = New-Object System.Windows.Forms.Form
    $form.Text = "İçe aktarılan configler"
    $form.ClientSize = New-Object System.Drawing.Size(720, 470)
    $form.StartPosition = "CenterParent"
    $tabs = New-Object MultihopDarkTabs
    $tabs.Dock = "Fill"
    foreach ($kind in @(Get-MultihopActiveKinds)) {
        $page = New-Object System.Windows.Forms.TabPage
        $page.Text = "$kind config"
        $textBox = New-Object System.Windows.Forms.TextBox
        $textBox.Multiline = $true
        $textBox.ReadOnly = $true
        $textBox.WordWrap = $false
        $textBox.ScrollBars = "Both"
        $textBox.Dock = "Fill"
        $textBox.Font = New-Object System.Drawing.Font("Consolas", 10)
        try { $preview = Get-MultihopImportedConfigPreview -Kind $kind }
        catch { $preview = "Config okunamadı: $($_.Exception.Message)" }
        $textBox.Text = "Dosya: $($script:settings["Imported${kind}ConfigPath"])`r`n" +
            "İçe aktarılan orijinal config. PrivateKey / PresharedKey gizlidir.`r`n`r`n" + $preview
        $page.Controls.Add($textBox)
        $tabs.TabPages.Add($page)
    }
    $form.Controls.Add($tabs)
    Set-MultihopDarkTheme -Root $form
    return $form
}

function Show-MultihopImportedConfigs {
    $form = New-MultihopImportedConfigsWindow
    try { [void]$form.ShowDialog($script:mainForm) }
    finally { $form.Dispose() }
}

# Query individual public fields; 'dump' and 'showconf' would expose private keys.
function Invoke-MultihopWgShow {
    param([string]$TunnelName, [ValidateSet("latest-handshakes", "transfer", "endpoints")][string]$Field)
    $wgPath = Join-Path (Split-Path -Parent $script:settings["WireGuardExe"]) "wg.exe"
    if (-not (Test-Path -LiteralPath $wgPath -PathType Leaf)) { throw "wg.exe bulunamadı; handshake doğrulanamıyor." }
    $command = Invoke-MultihopNativeCommand -FilePath $wgPath -Arguments @('show', $TunnelName, $Field) -TimeoutSeconds 3
    if ($command.ExitCode -ne 0) { throw "$TunnelName WireGuard bilgisi okunamadı (yönetici yetkisi gerekir)." }
    return ($command.Output -split '\r?\n')
}

function Get-MultihopPeerStatus {
    param([string]$TunnelName)
    $handshakes = @(Invoke-MultihopWgShow -TunnelName $TunnelName -Field "latest-handshakes" |
        Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_) })
    if ($handshakes.Count -ne 1) { throw "$TunnelName için tek peer bekleniyor; dual hop doğrulanamadı." }
    $handshakeFields = ([string]$handshakes[0]).Trim() -split '\s+'
    $timestamp = 0L
    if ($handshakeFields.Count -ne 2 -or -not [long]::TryParse($handshakeFields[1], [ref]$timestamp) -or $timestamp -lt 0) {
        throw "$TunnelName handshake bilgisi geçersiz."
    }
    $peerKey = $handshakeFields[0]
    $endpointRows = @(Invoke-MultihopWgShow -TunnelName $TunnelName -Field "endpoints")
    $transferRows = @(Invoke-MultihopWgShow -TunnelName $TunnelName -Field "transfer")
    $endpointFields = @()
    $transferFields = @()
    foreach ($row in $endpointRows) {
        $fields = ([string]$row).Trim() -split '\s+'
        if ($fields[0] -eq $peerKey) { $endpointFields = $fields }
    }
    foreach ($row in $transferRows) {
        $fields = ([string]$row).Trim() -split '\s+'
        if ($fields[0] -eq $peerKey) { $transferFields = $fields }
    }
    $received = 0L; $sent = 0L
    if ($endpointFields.Count -ne 2 -or $endpointFields[1] -notmatch '^(?<ip>\d+\.\d+\.\d+\.\d+):(?<port>\d+)$') {
        throw "$TunnelName aktif IPv4 endpoint bilgisi okunamadı."
    }
    $endpointIPv4 = $Matches.ip
    if (-not (Test-MultihopIPv4Address -IPAddress $endpointIPv4)) { throw "$TunnelName endpoint IPv4 geçersiz." }
    if ($transferFields.Count -ne 3 -or -not [long]::TryParse($transferFields[1], [ref]$received) -or
        -not [long]::TryParse($transferFields[2], [ref]$sent) -or $received -lt 0 -or $sent -lt 0) {
        throw "$TunnelName trafik bilgisi okunamadı."
    }
    $now = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
    $age = if ($timestamp -gt 0) { $now - $timestamp } else { $null }
    return [pscustomobject]@{
        Endpoint = $endpointFields[1]; EndpointIPv4 = $endpointIPv4
        HandshakeAgeSeconds = $age; ReceivedBytes = $received; SentBytes = $sent
        RecentHandshake = ($timestamp -gt 0 -and $age -ge 0 -and $age -le 180)
    }
}

function Get-MultihopConnectionStatus {
    $mainName = Get-WireGuardTunnelName -ConfigPath $script:settings["RuntimeMainConfigPath"]
    $exitName = Get-WireGuardTunnelName -ConfigPath $script:settings["RuntimeExitConfigPath"]
    $mainRunning = Test-WireGuardTunnelRunning -ConfigPath $script:settings["RuntimeMainConfigPath"]
    $exitRunning = Test-WireGuardTunnelRunning -ConfigPath $script:settings["RuntimeExitConfigPath"]
    $middleEnabled = [bool]$script:settings.MiddleEnabled
    $middleRunning = Test-WireGuardTunnelRunning -ConfigPath $script:settings.RuntimeMiddleConfigPath
    $upstreamName = if ($middleEnabled) { 'Middle' } else { $mainName }
    $lines = New-Object System.Collections.Generic.List[string]
    if ($middleEnabled -or $middleRunning) { $lines.Add("Middle: $(if ($middleRunning) { 'Çalışıyor' } else { 'Kapalı' })") }
    $lines.Add("Main ($mainName): $(if ($mainRunning) { 'Çalışıyor' } else { 'Kapalı' })")
    $lines.Add("Exit ($exitName): $(if ($exitRunning) { 'Çalışıyor' } else { 'Kapalı' })")
    $verified = $false
    $mainOnlyVerified = $false
    $relayStatus = Get-MultihopExitRelayStatus
    $summary = if (-not $mainRunning -and -not $middleRunning -and -not $exitRunning) { 'Bağlantı kapalı' } else { 'Hop zinciri doğrulanamadı' }
    if ($mainRunning -and $exitRunning -and (-not $middleEnabled -or $middleRunning)) {
        try {
            $mainPeer = Get-MultihopPeerStatus -TunnelName $mainName
            $exitPeer = Get-MultihopPeerStatus -TunnelName $exitName
            foreach ($entry in @(@{Name = 'Main'; Peer = $mainPeer}, @{Name = 'Exit'; Peer = $exitPeer})) {
                $peer = $entry.Peer
                $handshake = if ($null -eq $peer.HandshakeAgeSeconds) { 'Henüz yok' } else { "$($peer.HandshakeAgeSeconds) sn önce" }
                $lines.Add("$($entry.Name) endpoint: $($peer.Endpoint)")
                $lines.Add("  Handshake: $handshake | RX: $([math]::Round($peer.ReceivedBytes / 1KB, 1)) KB / TX: $([math]::Round($peer.SentBytes / 1KB, 1)) KB")
            }
            $mainRoute = Get-MultihopRouteForRemoteIPv4 -RemoteIPv4Address $mainPeer.EndpointIPv4
            $exitRemoteIPv4 = if ($relayStatus) { $relayStatus.RemoteAddress } else { $exitPeer.EndpointIPv4 }
            $exitRoute = if ($relayStatus) {
                Get-MultihopRouteForRemoteIPv4 -RemoteIPv4Address $exitRemoteIPv4 -InterfaceIndex $relayStatus.MainInterfaceIndex
            } else { Get-MultihopRouteForRemoteIPv4 -RemoteIPv4Address $exitRemoteIPv4 }
            if ($relayStatus -and ($middleEnabled -or $mainPeer.EndpointIPv4 -eq $exitRemoteIPv4)) {
                # The relay uses IP_UNICAST_IF. WireGuardNT excludes its own adapter
                # for outer transport; one unscoped route cannot describe both flows.
                $physical = Get-MultihopBestPhysicalIPv4DefaultRoute -ExcludedInterfaceAliases @($mainName, 'Middle', $exitName, 'Main.dns')
                $mainRoute = Get-MultihopRouteForRemoteIPv4 -RemoteIPv4Address $mainPeer.EndpointIPv4 -InterfaceIndex $physical.InterfaceIndex
                $lines.Add('Dış aktarım ve alt hop rotaları kendi aktarım arayüzlerine göre sorgulandı.')
            }
            $internetRoute = Get-MultihopRouteForRemoteIPv4 -RemoteIPv4Address "1.1.1.1"
            $internetRouteHigh = Get-MultihopRouteForRemoteIPv4 -RemoteIPv4Address "208.67.222.222"
            $torRelayStatus = Get-MultihopTorUpstreamRelayStatus
            $torOverlayActive = ($null -ne $torRelayStatus) -and $torRelayStatus.IsRunning -and
                $torRelayStatus.UpstreamInterfaceAlias -eq $exitName -and
                ($null -ne $script:TorTunProcess) -and (-not $script:TorTunProcess.HasExited)
            $expectedInternetAlias = if ($torOverlayActive) { 'TorTun' } else { $exitName }
            $lines.Add("Main endpoint rotası: $($mainRoute.InterfaceAlias)")
            $lines.Add("Exit endpoint rotası: $($exitRoute.InterfaceAlias) (beklenen: $upstreamName)")
            $lines.Add("İnternet rotası: 1.1.1.1 -> $($internetRoute.InterfaceAlias); 208.67.222.222 -> $($internetRouteHigh.InterfaceAlias)")
            $torOverlayUpstreamOk = $true
            if ($torOverlayActive) {
                $exitScopedRoute = Get-MultihopRouteForRemoteIPv4 -RemoteIPv4Address '1.1.1.1' -InterfaceIndex $torRelayStatus.UpstreamInterfaceIndex
                $torOverlayUpstreamOk = ($exitScopedRoute.InterfaceAlias -eq $exitName) -and ($torRelayStatus.BoundInterfaceIndex -eq $torRelayStatus.UpstreamInterfaceIndex)
                $lines.Add("Tor katmanı aktif: Tüm trafik TorTun -> Tor -> $exitName ($($torRelayStatus.UpstreamAddress)) üzerinden.")
            }
            $routesOk = $mainRoute.InterfaceAlias -notin @($mainName, 'Middle', $exitName, 'TorTun') -and
                $exitRoute.InterfaceAlias -eq $upstreamName -and $internetRoute.InterfaceAlias -eq $expectedInternetAlias -and
                $internetRouteHigh.InterfaceAlias -eq $expectedInternetAlias -and $torOverlayUpstreamOk
            $verified = $routesOk -and $mainPeer.RecentHandshake -and $exitPeer.RecentHandshake -and
                $mainPeer.ReceivedBytes -gt 0 -and $exitPeer.ReceivedBytes -gt 0
            if ($verified) { $summary = 'Rota ve handshake kontrolleri geçti' }
            elseif (-not $routesOk) { $lines.Add('UYARI: Trafik rotaları beklenen hop zincirine uymuyor.') }
            else { $lines.Add('Her hopta son 180 sn içinde handshake ve alınan trafik gerekli. Boşta kalan tünelde handshake eski olabilir.') }
            if ($relayStatus) {
                $lines.Add("Exit sunucusu: $($relayStatus.RemoteAddress):$($relayStatus.RemotePort)")
                $lines.Add("$upstreamName tüneline sabit aktarım: $($relayStatus.MainAddress) / arayüz $($relayStatus.BoundInterfaceIndex)")
                $lines.Add("Aktarım RX: $([math]::Round($relayStatus.ReceivedBytes / 1KB, 1)) KB / TX: $([math]::Round($relayStatus.SentBytes / 1KB, 1)) KB")
                $addresses = @(Get-NetIPAddress -InterfaceIndex $relayStatus.MainInterfaceIndex -AddressFamily IPv4 -ErrorAction Stop |
                    Where-Object { $_.IPAddress -eq $relayStatus.MainAddress -and $_.InterfaceAlias -eq $upstreamName -and $_.AddressState -eq 'Preferred' })
                $luidOk = (-not $relayStatus.MainInterfaceLuid) -or ($relayStatus.BoundInterfaceLuid -eq $relayStatus.MainInterfaceLuid)
                $pinned = $relayStatus.IsRunning -and $relayStatus.BoundInterfaceIndex -eq $relayStatus.MainInterfaceIndex -and $luidOk -and
                    $addresses.Count -eq 1 -and $exitPeer.Endpoint -eq "127.0.0.1:$($relayStatus.LocalPort)"
                $internetOk = if ($torOverlayActive) {
                    $script:LastTorConnectivityCheck.IsTor -and (Test-MultihopIPv4Address $script:LastTorConnectivityCheck.ExitIPv4)
                } else { $script:LastConnectivityCheck -and (Test-MultihopIPv4Address $script:LastConnectivityCheck.PublicIPv4) }
                $mainOnlyVerified = $verified -and $pinned -and $relayStatus.SentBytes -gt 0 -and $relayStatus.ReceivedBytes -gt 0 -and $internetOk
                $verified = $mainOnlyVerified
                if ($middleEnabled) {
                    $middlePeer = Get-MultihopPeerStatus -TunnelName 'Middle'
                    $middleRelay = Get-MultihopExitRelayStatus -RelayName Middle
                    $middleOk = $false
                    if ($middleRelay) {
                        $middleRoute = Get-MultihopRouteForRemoteIPv4 -RemoteIPv4Address $middleRelay.RemoteAddress -InterfaceIndex $middleRelay.MainInterfaceIndex
                        $middleAddresses = @(Get-NetIPAddress -InterfaceIndex $middleRelay.MainInterfaceIndex -AddressFamily IPv4 -ErrorAction Stop |
                            Where-Object { $_.IPAddress -eq $middleRelay.MainAddress -and $_.InterfaceAlias -eq $mainName -and $_.AddressState -eq 'Preferred' })
                        $middleLuidOk = (-not $middleRelay.MainInterfaceLuid) -or ($middleRelay.BoundInterfaceLuid -eq $middleRelay.MainInterfaceLuid)
                        $middleOk = $middleRelay.IsRunning -and $middleRelay.BoundInterfaceIndex -eq $middleRelay.MainInterfaceIndex -and $middleLuidOk -and
                            $middleAddresses.Count -eq 1 -and $middleRoute.InterfaceAlias -eq $mainName -and
                            $middlePeer.Endpoint -eq "127.0.0.1:$($middleRelay.LocalPort)" -and $middlePeer.RecentHandshake -and
                            $middlePeer.ReceivedBytes -gt 0 -and $middlePeer.SentBytes -gt 0 -and
                            $middleRelay.SentBytes -gt 0 -and $middleRelay.ReceivedBytes -gt 0
                    }
                    $lines.Add("Middle endpoint: $($middlePeer.Endpoint) | Handshake: $($middlePeer.HandshakeAgeSeconds) sn | RX: $($middlePeer.ReceivedBytes) / TX: $($middlePeer.SentBytes) bayt")
                    $lines.Add("Main → Middle aktarımı: $(if ($middleOk) { 'Doğrulandı' } else { 'Doğrulanamadı' })")
                    $mainOnlyVerified = $mainOnlyVerified -and $middleOk
                    $verified = $mainOnlyVerified
                }
                if ($mainOnlyVerified) {
                    if ($torOverlayActive) {
                        $summary = if ($middleEnabled) { '3 hop + Tor doğrulandı · Tüm trafik Tor üzerinden' } else { 'Multihop + Tor doğrulandı · Tüm trafik Tor üzerinden' }
                    }
                    else {
                        $summary = if ($middleEnabled) { '3 hop doğrulandı · Son internet testi OK' } else { 'Exit yalnızca Main üzerinden · Son internet testi OK' }
                    }
                }
                elseif (-not $pinned) { $summary = 'Üst tünele sabit aktarım doğrulanamadı'; $verified = $false }
                else { $summary = if ($middleEnabled) { '3 hop zinciri doğrulanamadı' } else { 'Main-only aktarım açık · İnternet doğrulanamadı' } }
                if ($relayStatus.LastError) { $lines.Add("Aktarım hatası: $($relayStatus.LastError)") }
            }
        }
        catch { $verified = $false; $mainOnlyVerified = $false; $summary = 'Hop zinciri doğrulanamadı'; $lines.Add("Doğrulama: $($_.Exception.Message)") }
    }
    elseif ($mainRunning -or $exitRunning -or $middleRunning) { $lines.Add('UYARI: Seçili hop zincirindeki tünellerin tamamı çalışmıyor.') }
    if ($middleEnabled -and -not $relayStatus) { $verified = $false; $mainOnlyVerified = $false }
    if ($script:LastConnectivityCheck -and $mainRunning -and $exitRunning) {
        $check = $script:LastConnectivityCheck
        if ($check.ExitMtu) { $lines.Add("Exit MTU: $($check.ExitMtu) ($($check.MtuSource))") }
        $lines.Add("Son internet testi ($($check.CheckedAt.ToString('HH:mm:ss'))): Ping $($check.Ping); DNS $($check.Dns)")
        $lines.Add("Son ölçülen dış IPv4: $($check.PublicIPv4)")
    }
    else { $lines.Add('Dış IPv4: Bu oturumda bağlantı testi yapılmadı.') }
    $runtimeDir = Join-Path $script:MultihopDataRoot "runtime"
    $lines.Add("Koruma kayıtları: Kill switch $(if (Test-Path -LiteralPath (Join-Path $runtimeDir 'kill-switch-state.json')) { 'var' } else { 'yok' }); DNS $(if (Test-Path -LiteralPath (Join-Path $runtimeDir 'dns-leak-protection-state.json')) { 'var' } else { 'yok' })")
    if (-not $relayStatus) { $lines.Add('Gerçek paket yolu henüz yakalama ile doğrulanmadı. Rota kontrolü örnek IPv4 hedefleri içindir.') }
    else { $lines.Add('Her alt hop yerel aktarım üzerinden üst tünele sabitlenir; doğrudan bağlantıya dönmez.') }
    $protectionVerified = $false
    $killSwitchPath = Join-Path $runtimeDir 'kill-switch-state.json'
    if ((Test-Path -LiteralPath $killSwitchPath) -or (Test-Path -LiteralPath "$killSwitchPath.recovery")) {
        try {
            $protectionVerified = Assert-MultihopKillSwitchPolicy -StatePath $killSwitchPath
            $lines.Add('Etkin firewall ve çekirdek WFP denetimi: tüm profiller kapalı politika, 14 WFP katmanı, çoklu ağ kartı izolasyonu ve IPv6 engeli doğrulandı.')
            if (-not $mainRunning -and -not $middleRunning -and -not $exitRunning) {
                if (Test-MultihopTorActive) {
                    $summary = if ($script:LastTorConnectivityCheck -and $script:LastTorConnectivityCheck.IsTor) { 'Bağımsız Tor aktif · Tüm trafik Tor üzerinden' } else { 'Bağımsız Tor çalışıyor' }
                }
                else { $summary = 'Kill switch açık · İnternet engelli' }
            }
        }
        catch {
            $verified = $false; $mainOnlyVerified = $false
            $summary = 'Koruma doğrulanamadı · Trafik kilitleniyor'
            $lines.Add("Firewall: $($_.Exception.Message)")
            if ($_.Exception.Message -match 'MULTIHOP_BUSY:|MULTIHOP_RESTORING:') { $summary = 'Bağlantı/kurtarma işlemi devam ediyor' }
            elseif (-not $script:ConnectionOperation) {
                try {
                    Enable-MultihopKillSwitchLockdown -StatePath $killSwitchPath
                    Assert-MultihopFirewallCoverage -RequireBlock
                }
                catch { $summary = 'UYARI: Firewall koruması doğrulanamadı'; $lines.Add("Kilitleme hatası: $($_.Exception.Message)") }
                finally { Stop-MultihopExitRelay; Stop-MultihopTorTransportLockdown }
            }
        }
    }
    elseif ($relayStatus) {
        $verified = $false; $mainOnlyVerified = $false
        $summary = 'Kill switch koruması doğrulanamadı'
    }
    $lines.Add("Kontrol: $(Get-Date -Format 'HH:mm:ss') | Otomatik yenileme: 5 sn")
    return [pscustomobject]@{ Summary = $summary; Verified = $verified; MainOnlyVerified = $mainOnlyVerified; ProtectionVerified = $protectionVerified; MainRunning = $mainRunning; MiddleRunning = $middleRunning; ExitRunning = $exitRunning; Details = ($lines -join "`r`n") }
}

# Ayarlari veri kokundeki multihop-settings.json dosyasindan yukler.
function Load-MultihopSettings {
    $settingsPath = Join-Path $script:MultihopDataRoot "multihop-settings.json"
    if (-not (Test-Path -LiteralPath $settingsPath -PathType Leaf)) { return }
    try {
        $loaded = Get-Content -LiteralPath $settingsPath -Raw | ConvertFrom-Json
        foreach ($key in @("WireGuardExe")) {
            if ($loaded.PSObject.Properties.Name -contains $key -and -not [string]::IsNullOrWhiteSpace($loaded.$key)) {
                $script:settings[$key] = [string]$loaded.$key
            }
        }
        foreach ($key in @('ExitHost', 'ImportedMainConfigPath', 'ImportedMiddleConfigPath', 'ImportedExitConfigPath', 'TorExitNodes', 'TorBridges')) {
            if ($loaded.PSObject.Properties.Name -contains $key) { $script:settings[$key] = [string]$loaded.$key }
        }
        foreach ($key in @('TorExe', 'TorTunExe')) {
            if ($loaded.PSObject.Properties.Name -contains $key -and -not [string]::IsNullOrWhiteSpace($loaded.$key)) {
                $script:settings[$key] = [string]$loaded.$key
            }
        }
        if ([string]::IsNullOrWhiteSpace($script:settings['TorExe']) -or -not (Test-Path -LiteralPath $script:settings['TorExe'] -PathType Leaf)) {
            $detectedTor = Find-MultihopDefaultTorExe
            if (-not [string]::IsNullOrWhiteSpace($detectedTor)) { $script:settings['TorExe'] = $detectedTor }
        }
        if ([string]::IsNullOrWhiteSpace($script:settings['TorTunExe'])) {
            $script:settings['TorTunExe'] = Find-MultihopDefaultTorTunExe
        }
        if ($loaded.MiddleEnabled -is [bool]) { $script:settings.MiddleEnabled = $loaded.MiddleEnabled }
        if ($loaded.AutoMtu -is [bool]) { $script:settings.AutoMtu = $loaded.AutoMtu }
        if ($loaded.TorAutoStartWithMultihop -is [bool]) { $script:settings.TorAutoStartWithMultihop = $loaded.TorAutoStartWithMultihop }
        if ($loaded.PSObject.Properties.Name -contains "WaitSeconds") {
            $wait = [int]$loaded.WaitSeconds
            if ($wait -ge 1 -and $wait -le 30) { $script:settings["WaitSeconds"] = $wait }
        }
        if ($loaded.PSObject.Properties.Name -contains "ExitMtu") {
            $mtu = [int]$loaded.ExitMtu
            if ($mtu -ge 576 -and $mtu -le 1500) { $script:settings["ExitMtu"] = $mtu }
        }
        if ($loaded.PSObject.Properties.Name -contains "TorMtu") {
            $torMtu = [int]$loaded.TorMtu
            if ($torMtu -ge 576 -and $torMtu -le 1500) { $script:settings["TorMtu"] = $torMtu }
        }
    } catch { }
}

# Ayarlari veri kokundeki multihop-settings.json dosyasina kaydeder.
function Save-MultihopSettings {
    $settingsPath = Join-Path $script:MultihopDataRoot "multihop-settings.json"
    $script:settings | ConvertTo-Json | Set-Content -LiteralPath $settingsPath -Encoding UTF8
}

# Ayarlar diyalogunda kullanilan sayi kutusunu olusturur.
# WinForms NumericUpDown icin Minimum ve Maximum, Value'dan ONCE atanmalidir:
# aksi halde varsayilan Maximum (100) gecerli olmadigi icin Value atamasi
# ArgumentOutOfRangeException firlatir ve uygulama coker.
function New-MultihopNumberBox {
    param(
        [Parameter(Mandatory = $true)]
        [int]$Value,

        [Parameter(Mandatory = $true)]
        [int]$Minimum,

        [Parameter(Mandatory = $true)]
        [int]$Maximum
    )

    $numberBox = New-Object MultihopDarkNumberBox
    $numberBox.Minimum = $Minimum
    $numberBox.Maximum = $Maximum

    # Bozuk veya aralik disi degerler sinirlandirilir; diyalog acilirken hata firlatmaz.
    $safeValue = $Value
    if ($safeValue -lt $Minimum) { $safeValue = $Minimum }
    if ($safeValue -gt $Maximum) { $safeValue = $Maximum }
    $numberBox.Value = $safeValue

    return $numberBox
}

# Ayarlar diyalogunu gosterir; OK ile kapanirsa ayarlari kaydeder.
function Show-MultihopSettingsDialog {
    $form = New-Object System.Windows.Forms.Form
    $form.Text = "Multihop Ayarları"
    $form.ClientSize = New-Object System.Drawing.Size(600, 370)
    $form.StartPosition = "CenterScreen"
    $form.FormBorderStyle = "FixedDialog"
    $form.MaximizeBox = $false

    # WireGuard yolu
    $lblWg = New-Object System.Windows.Forms.Label
    $lblWg.Text = "WireGuard.exe:"
    $lblWg.Location = New-Object System.Drawing.Point(20, 20)
    $lblWg.Size = New-Object System.Drawing.Size(100, 20)
    $form.Controls.Add($lblWg)

    $txtWg = New-Object System.Windows.Forms.TextBox
    $txtWg.Text = $script:settings["WireGuardExe"]
    $txtWg.Location = New-Object System.Drawing.Point(120, 20)
    $txtWg.Size = New-Object System.Drawing.Size(250, 20)
    $form.Controls.Add($txtWg)

    $btnBrowse = New-Object MultihopDarkButton
    $btnBrowse.Text = "Browse"
    $btnBrowse.Location = New-Object System.Drawing.Point(380, 18)
    $btnBrowse.Size = New-Object System.Drawing.Size(80, 23)
    $btnBrowse.Add_Click({
        $dlg = New-Object System.Windows.Forms.OpenFileDialog
        $dlg.Filter = "wireguard.exe|wireguard.exe"
        try {
            if ($dlg.ShowDialog() -eq "OK") { $txtWg.Text = $dlg.FileName }
        }
        finally {
            $dlg.Dispose()
        }
    })
    $form.Controls.Add($btnBrowse)

    # Bekleme suresi
    $lblWait = New-Object System.Windows.Forms.Label
    $lblWait.Text = "Wait (sec):"
    $lblWait.Location = New-Object System.Drawing.Point(20, 60)
    $lblWait.Size = New-Object System.Drawing.Size(100, 20)
    $form.Controls.Add($lblWait)

    $numWait = New-MultihopNumberBox -Value ([int]$script:settings["WaitSeconds"]) -Minimum 1 -Maximum 30
    $numWait.Location = New-Object System.Drawing.Point(120, 60)
    $numWait.Size = New-Object System.Drawing.Size(60, 20)
    $form.Controls.Add($numWait)

    # Exit MTU
    $lblMtu = New-Object System.Windows.Forms.Label
    $lblMtu.Text = "Exit MTU:"
    $lblMtu.Location = New-Object System.Drawing.Point(20, 100)
    $lblMtu.Size = New-Object System.Drawing.Size(100, 20)
    $form.Controls.Add($lblMtu)

    $numMtu = New-MultihopNumberBox -Value ([int]$script:settings["ExitMtu"]) -Minimum 576 -Maximum 1500
    $numMtu.Location = New-Object System.Drawing.Point(120, 100)
    $numMtu.Size = New-Object System.Drawing.Size(80, 20)
    $form.Controls.Add($numMtu)

    # Config durumu
    $lblMainStatus = New-Object System.Windows.Forms.Label
    $lblMainStatus.Text = "Main config: $(if (Test-MultihopSelectedConfigExists -Kind Main) { 'Imported' } else { 'Not imported' })"
    $lblMainStatus.Location = New-Object System.Drawing.Point(20, 140)
    $lblMainStatus.Size = New-Object System.Drawing.Size(400, 20)
    $form.Controls.Add($lblMainStatus)

    $lblExitStatus = New-Object System.Windows.Forms.Label
    $lblExitStatus.Text = "Exit config: $(if (Test-MultihopSelectedConfigExists -Kind Exit) { 'Imported' } else { 'Not imported' })"
    $lblExitStatus.Location = New-Object System.Drawing.Point(20, 170)
    $lblExitStatus.Size = New-Object System.Drawing.Size(400, 20)
    $form.Controls.Add($lblExitStatus)

    # Butonlar
    $btnOK = New-Object MultihopDarkButton
    $btnOK.Primary = $true
    $btnOK.Text = "OK"
    $btnOK.DialogResult = "OK"
    $btnOK.Location = New-Object System.Drawing.Point(300, 220)
    $btnOK.Size = New-Object System.Drawing.Size(80, 30)
    $form.Controls.Add($btnOK)

    $btnCancel = New-Object MultihopDarkButton
    $btnCancel.Text = "Cancel"
    $btnCancel.DialogResult = "Cancel"
    $btnCancel.Location = New-Object System.Drawing.Point(390, 220)
    $btnCancel.Size = New-Object System.Drawing.Size(80, 30)
    $form.Controls.Add($btnCancel)

    $form.AcceptButton = $btnOK
    $form.CancelButton = $btnCancel
    $title = New-Object System.Windows.Forms.Label
    $title.Text = 'Ayarlar'
    $title.Font = New-Object System.Drawing.Font('Segoe UI', 19, [System.Drawing.FontStyle]::Bold)
    $title.Location = New-Object System.Drawing.Point(28, 22)
    $title.Size = New-Object System.Drawing.Size(400, 38)
    $form.Controls.Add($title)
    $lblWg.Text = 'WireGuard uygulaması'
    $lblWg.Location = New-Object System.Drawing.Point(28, 82)
    $lblWg.Size = New-Object System.Drawing.Size(400, 22)
    $txtWg.Location = New-Object System.Drawing.Point(28, 116)
    $txtWg.Size = New-Object System.Drawing.Size(428, 24)
    $btnBrowse.Text = 'Gözat'
    $btnBrowse.Location = New-Object System.Drawing.Point(472, 107)
    $btnBrowse.Size = New-Object System.Drawing.Size(100, 36)
    $lblWait.Text = 'Rota süresi (sn)'
    $lblWait.Location = New-Object System.Drawing.Point(28, 179)
    $lblWait.Size = New-Object System.Drawing.Size(130, 22)
    $numWait.Location = New-Object System.Drawing.Point(170, 179)
    $numWait.Size = New-Object System.Drawing.Size(80, 24)
    $autoMtu = New-Object System.Windows.Forms.CheckBox
    $autoMtu.Name = 'AutoMtu'
    $autoMtu.Text = "MTU’yu hop sayısına ve paket kaybına göre otomatik ayarla"
    $autoMtu.Location = New-Object System.Drawing.Point(28, 208)
    $autoMtu.Size = New-Object System.Drawing.Size(544, 24)
    $autoMtu.Checked = [bool]$script:settings.AutoMtu
    $form.Controls.Add($autoMtu)
    $lblMtu.Text = if ($autoMtu.Checked) { 'Yedek MTU' } else { 'Exit MTU' }
    $autoMtu.Add_CheckedChanged({ $lblMtu.Text = if ($autoMtu.Checked) { 'Yedek MTU' } else { 'Exit MTU' } })
    $lblMtu.Location = New-Object System.Drawing.Point(324, 179)
    $numMtu.Location = New-Object System.Drawing.Point(434, 179)
    $numMtu.Size = New-Object System.Drawing.Size(138, 24)
    $lblMainStatus.Text = "Main config: $(if (Test-MultihopSelectedConfigExists -Kind Main) { 'Hazır' } else { 'Seçilmedi' })"
    $lblMainStatus.Location = New-Object System.Drawing.Point(28, 234)
    $lblExitStatus.Text = "Exit config: $(if (Test-MultihopSelectedConfigExists -Kind Exit) { 'Hazır' } else { 'Seçilmedi' })"
    $lblExitStatus.Location = New-Object System.Drawing.Point(28, 260)
    $btnOK.Text = 'Kaydet'
    $btnOK.Location = New-Object System.Drawing.Point(348, 306)
    $btnOK.Size = New-Object System.Drawing.Size(104, 38)
    $btnCancel.Text = 'İptal'
    $btnCancel.Location = New-Object System.Drawing.Point(468, 306)
    $btnCancel.Size = New-Object System.Drawing.Size(104, 38)
    Set-MultihopDarkTheme -Root $form
    foreach ($label in @($lblWg, $lblWait, $lblMtu, $lblMainStatus, $lblExitStatus)) { $label.ForeColor = $script:UiColors.Muted }

    try {
        if ($form.ShowDialog() -eq "OK") {
            $script:settings["WireGuardExe"] = $txtWg.Text
            $script:settings["WaitSeconds"] = [int]$numWait.Value
            $script:settings["ExitMtu"] = [int]$numMtu.Value
            $script:settings.AutoMtu = $autoMtu.Checked
            try {
                Save-MultihopSettings
            }
            catch {
                [System.Windows.Forms.MessageBox]::Show("Failed to save settings: $($_.Exception.Message)", "Save Error", "OK", "Error")
            }
        }
    }
    finally {
        $form.Dispose()
    }
}

# Main veya Exit config'i secmek icin dosya diyalogu acar; secilen dosyayi
# guvenli sekilde import eder ve Exit icin ExitHost degerini otomatik tespit eder.
function Show-MultihopImportDialog {
    param([ValidateSet("Main", "Middle", "Exit")] [string]$Kind)

    try { Assert-MultihopConfigChangesAllowed }
    catch { Show-MultihopMessage $_.Exception.Message 'Config içe aktarma' 'OK' 'Warning' | Out-Null; return }
    $dlg = New-Object System.Windows.Forms.OpenFileDialog
    $dlg.Title = "$Kind config içe aktar"
    $dlg.Filter = "WireGuard config (*.conf;*.encrypted)|*.conf;*.encrypted|Tüm dosyalar (*.*)|*.*"
    $dlg.CheckFileExists = $true

    try {
        if ($dlg.ShowDialog() -eq "OK") {
            try {
                $null = Import-MultihopConfigSecure -Kind $Kind -SourcePath $dlg.FileName
                Refresh-MultihopConfigLists
                Show-MultihopMessage "$Kind config şifrelenerek listeye eklendi ve seçildi." 'İçe aktarma tamamlandı' 'OK' 'Information' | Out-Null
            }
            catch {
                Refresh-MultihopConfigLists
                Show-MultihopMessage "İçe aktarma başarısız: $($_.Exception.Message)" 'İçe aktarma hatası' 'OK' 'Error' | Out-Null
            }
        }
    }
    finally {
        $dlg.Dispose()
    }
}

# ===== Tray: Loglama, Bildirim ve Baglanti Fonksiyonlari =====

# Log dosyasi yolu cagri aninda cozulur; boylece testler $script:MultihopDataRoot'u
# gecici klasore yonlendirerek log yazimini repo kokunden uzak tutar.
function Add-MultihopLog {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Message
    )

    $logFile = Join-Path $script:MultihopDataRoot "multihop.log"
    $timestamp = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
    "$timestamp $Message" | Out-File -FilePath $logFile -Append -Encoding UTF8
}

# Tray icon uzerinden balon bildirimi gosterir; icon henuz kurulmamissa sessizce gecer.
function Show-MultihopNotification {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Title,

        [Parameter(Mandatory = $true)]
        [string]$Message,

        [ValidateSet("None", "Info", "Warning", "Error")]
        [string]$Icon = "Info"
    )

    if ($script:notifyIcon) {
        try {
            $script:notifyIcon.ShowBalloonTip(3000, $Title, $Message, [System.Windows.Forms.ToolTipIcon]::$Icon)
        }
        catch {
            try { Add-MultihopLog "Bildirim gosterilemedi: $($_.Exception.Message)" } catch { }
        }
    }
}

# Baglanti baslamadan once kosullari dogrular. Sifreli import config'leri
# dogrudan okunamadigi icin AllowedIPs kontrolu cozulmus staging kopyasi
# uzerinden yapilir.
function Assert-MultihopConnectionPreconditions {
    param(
        [Parameter(Mandatory = $true)]
        [string]$StagingMainConfigPath
    )

    if (-not (Test-MultihopAdministrator)) {
        throw "Bu islem icin PowerShell Administrator olarak calismalidir."
    }

    if (-not (Test-MultihopSelectedConfigExists -Kind Main)) {
        throw "Main config henuz ice aktarilmadi."
    }

    if (-not (Test-MultihopSelectedConfigExists -Kind Exit)) {
        throw "Exit config henuz ice aktarilmadi."
    }

    if (-not (Test-MultihopAllowedIPsLine -ConfigPath $StagingMainConfigPath)) {
        throw "Main.conf icinde aktif AllowedIPs satiri yok. Bu satir guncel cikis IP'si icin gerekli."
    }

    if ((Test-WireGuardTunnelInstalled -ConfigPath $script:settings["RuntimeMainConfigPath"]) -or (Test-WireGuardTunnelInstalled -ConfigPath $script:settings.RuntimeMiddleConfigPath) -or (Test-WireGuardTunnelInstalled -ConfigPath $script:settings["RuntimeExitConfigPath"])) {
        throw "Main veya Exit WireGuard servisi zaten kurulu gorunuyor. Once baglantiyi durdurun."
    }
}

function Test-MultihopInternetPing {
    $ping = [Net.NetworkInformation.Ping]::new()
    try { return $ping.Send([ipaddress]'1.1.1.1', 1500).Status -eq 'Success' }
    catch { return $false }
    finally { $ping.Dispose() }
}

# Baglanti sonrasi rota, ping, DNS ve public IP kontrollerini loglar.
function Test-MultihopConnectivity {
    param([int]$ExitMtu = 0, [switch]$ProbeOnly)
    $script:LastConnectivityCheck = [pscustomobject]@{
        CheckedAt = Get-Date; Ping = 'Başarısız'; Dns = 'Başarısız'; PublicIPv4 = 'Ölçülemedi'
        ExitMtu = $ExitMtu; MtuSource = 'manuel'
    }
    try {
        $mainEndpoint = Get-MultihopWireGuardEndpoint -ConfigPath $script:settings["RuntimeMainConfigPath"]
        if (-not (Test-MultihopIPv4Address $mainEndpoint.Host)) {
            throw 'DNS sızıntısı olmadan başlamak için Main Endpoint sayısal IPv4:port olmalı. Sağlayıcının sunucu IPv4 adresini Main config içine yazın.'
        }
        $mainEndpointIPv4 = $mainEndpoint.Host
        $mainRoute = Find-NetRoute -RemoteIPAddress $mainEndpointIPv4 | Select-Object -First 1

        if ($mainRoute) {
            Add-MultihopLog "Route testi: Main endpoint $mainEndpointIPv4 -> $($mainRoute.InterfaceAlias)"
        }
    }
    catch {
        Add-MultihopLog "Main endpoint route testi atlandi: $($_.Exception.Message)"
    }

    try {
        $exitEndpoint = Get-MultihopWireGuardEndpoint -ConfigPath $script:settings["RuntimeExitConfigPath"]
        $relayStatus = Get-MultihopExitRelayStatus
        $exitRemote = if ($relayStatus) { $relayStatus.RemoteAddress } else { $exitEndpoint.Host }
        $exitRoute = Find-NetRoute -RemoteIPAddress $exitRemote | Select-Object -First 1

        if ($exitRoute) {
            Add-MultihopLog "Route testi: Exit sunucusu $exitRemote -> $($exitRoute.InterfaceAlias)"
        }
    }
    catch {
        Add-MultihopLog "Exit endpoint route testi atlandi: $($_.Exception.Message)"
    }

    Add-MultihopLog "Baglanti testi: IPv4 ping deneniyor..."
    $pingOk = Test-MultihopInternetPing

    if ($pingOk) {
        $script:LastConnectivityCheck.Ping = 'OK'
        Add-MultihopLog "IPv4 ping basarili: 1.1.1.1"
    }
    else {
        Add-MultihopLog "IPv4 ping basarisiz: 1.1.1.1"
    }

    if ($script:settings.AutoMtu -and $ExitMtu) {
        Select-MultihopExitMtu -Ceiling $ExitMtu -PingOk $pingOk
    }
    Assert-MultihopConnectionNotCancelled
    if ($ProbeOnly) {
        $script:LastConnectivityCheck.Dns = 'Tor üzerinden doğrulanacak'
        return
    }
    try {
        $dnsIPv4 = Resolve-MultihopIPv4Address -HostName "example.com"
        $script:LastConnectivityCheck.Dns = "OK ($dnsIPv4)"
        Add-MultihopLog "DNS testi basarili: example.com -> $dnsIPv4"
    }
    catch {
        Add-MultihopLog "DNS testi basarisiz: $($_.Exception.Message)"
    }

    Assert-MultihopConnectionNotCancelled
    try {
        $publicIPv4 = [string](Invoke-RestMethod -Uri "https://api.ipify.org?format=text" -TimeoutSec 8)
        $publicIPv4 = $publicIPv4.Trim()
        if (-not (Test-MultihopIPv4Address -IPAddress $publicIPv4)) { throw 'Public IP yanıtı geçerli bir IPv4 değil.' }
        $script:LastConnectivityCheck.PublicIPv4 = $publicIPv4
        Add-MultihopLog "Gorunen public IPv4: $publicIPv4"
    }
    catch {
        Add-MultihopLog "Public IP testi basarisiz: $($_.Exception.Message)"
    }
}

# Sifreli import config'lerini cozup staging dizinine yazar. Staging dizini
# runtime\ altinda oldugu icin Remove-MultihopRuntimeConfigs tarafindan
# tamamen temizlenir.
function Copy-MultihopImportedConfigsToStaging {
    $stagingDir = Join-Path (Join-Path $script:MultihopDataRoot "runtime") "staging"

    if (-not (Test-Path -LiteralPath $stagingDir -PathType Container)) {
        New-Item -ItemType Directory -Path $stagingDir -Force | Out-Null
    }

    $stagingMainPath = Join-Path $stagingDir "Main.conf"
    $stagingExitPath = Join-Path $stagingDir "Exit.conf"
    $stagingMiddlePath = Join-Path $stagingDir 'Middle.conf'
    if ($script:settings.MiddleEnabled) {
        if (-not (Test-MultihopSelectedConfigExists Middle)) { throw 'Middle config seçin veya ara hopu çıkarın.' }
        Unprotect-MultihopConfig -EncryptedPath $script:settings.ImportedMiddleConfigPath -DestinationPath $stagingMiddlePath | Out-Null
        Assert-MultihopSafeTunnelConfig -ConfigPath $stagingMiddlePath
    }

    Unprotect-MultihopConfig -EncryptedPath $script:settings["ImportedMainConfigPath"] -DestinationPath $stagingMainPath | Out-Null
    Unprotect-MultihopConfig -EncryptedPath $script:settings["ImportedExitConfigPath"] -DestinationPath $stagingExitPath | Out-Null

    return [pscustomobject]@{
        MiddleConfigPath = $stagingMiddlePath
        MainConfigPath = $stagingMainPath
        ExitConfigPath = $stagingExitPath
    }
}

# Tam multihop baglanti akisini kurar: sifreli import config'leri once
# runtime\staging altina cozulur, tuneller sirayla kurulur, kill switch ve
# DNS sizinti korumasi etkinlestirilir; ilerleme log ve balon bildirimi ile
# kullaniciya yansitilir.
#
# Services retain encrypted .conf.dpapi files for restart. Plain .conf files
# retain only public metadata after installation; staging is discarded promptly.
function Assert-MultihopConnectionNotCancelled {
    if ($script:ConnectionCancelSignal -and $script:ConnectionCancelSignal.IsSet) {
        throw [OperationCanceledException]::new('Bağlantı kullanıcı tarafından iptal edildi.')
    }
}

function Wait-MultihopConnectionDelay {
    param([int]$Seconds)
    if ($script:ConnectionCancelSignal) {
        [void]$script:ConnectionCancelSignal.Wait($Seconds * 1000)
        Assert-MultihopConnectionNotCancelled
    }
    else { Start-Sleep -Seconds $Seconds }
}

function Wait-MultihopRouteReady {
    param([string]$Tunnel, [scriptblock]$Check)
    $limit = 1000 * [int]$script:settings.WaitSeconds
    $timer = [Diagnostics.Stopwatch]::StartNew()
    $reported = $false
    while ($true) {
        Assert-MultihopConnectionNotCancelled
        try {
            $result = & $Check
            Assert-MultihopConnectionNotCancelled
            return $result
        }
        catch [OperationCanceledException] { throw }
        catch {
            $remaining = $limit - $timer.ElapsedMilliseconds
            if ($remaining -le 0) { throw }
            if (-not $reported) {
                Add-MultihopLog "$Tunnel tüneli için rota bekleniyor (en fazla $($script:settings.WaitSeconds) sn)..."
                $reported = $true
            }
            $delay = [int][math]::Min(100L, $remaining)
            if ($script:ConnectionCancelSignal) { [void]$script:ConnectionCancelSignal.Wait($delay) }
            else { Start-Sleep -Milliseconds $delay }
        }
    }
}

function Start-MultihopConnection {
    if ($script:ConnectionOperation) { return }
    # A second Connect must not decrypt/clean up configs of an existing tunnel.
    if ((Test-WireGuardTunnelInstalled -ConfigPath $script:settings["RuntimeMainConfigPath"]) -or
        (Test-WireGuardTunnelInstalled -ConfigPath $script:settings["RuntimeMiddleConfigPath"]) -or
        (Test-WireGuardTunnelInstalled -ConfigPath $script:settings["RuntimeExitConfigPath"]) -or
        (Test-WireGuardTunnelInstalled -ConfigPath (Join-Path $script:MultihopDataRoot 'runtime\Main.dns.conf')) -or
        (Test-MultihopTorActive) -or
        (Test-Path -LiteralPath (Join-Path $script:MultihopDataRoot 'runtime\kill-switch-state.json')) -or
        (Test-Path -LiteralPath (Join-Path $script:MultihopDataRoot 'runtime\kill-switch-state.json.recovery'))) {
        Refresh-MultihopMainWindow
        Show-MultihopNotification -Title "Multihop" -Message "Önceki bağlantı, Tor oturumu veya koruma kaydı mevcut. Önce Bağlantıyı Kes kullanın." -Icon "Warning"
        return
    }
    $script:ConnectionOperation = 'Bağlanıyor...'
    $script:LastConnectivityCheck = $null
    Refresh-MultihopMainWindow
    $middleStarted = $false
    $mainStarted = $false
    $exitStarted = $false
    $dnsMainStarted = $false
    $ipv6BlockEnabled = $false
    $guardSession = [guid]::Empty
    $exitTrafficOpened = $false
    $dnsLeakProtectionEnabled = $false
    $dnsLeakProtectionAttempted = $false
    $mainEndpointRouteEnabled = $false
    $connectionComplete = $false
    $runtimeConfigs = $null
    $cancelled = $false
    $script:LastConnectionError = $null

    $runtimeDir = Join-Path $script:MultihopDataRoot "runtime"
    $mainEndpointRouteStatePath = Join-Path $runtimeDir "main-endpoint-route.json"
    $killSwitchStatePath = Join-Path $runtimeDir "kill-switch-state.json"
    $dnsLeakProtectionStatePath = Join-Path $runtimeDir "dns-leak-protection-state.json"
    $dnsMainConfigPath = Join-Path $runtimeDir "Main.dns.conf"

    try {
        Add-MultihopLog "Multihop baglantisi baslatiliyor..."
        Assert-MultihopConnectionNotCancelled
        Protect-MultihopLegacyConfigs | Out-Null

        # Sifreli import config'leri staging altina cozulur; sonraki tum
        # islemler (endpoint okuma, runtime config uretimi) duz metin staging
        # kopyalari uzerinden yapilir. Kaynak ve hedef yollar farkli oldugu
        # icin Copy-MultihopConfig'in kendi uzerine kopyalama hatasi onlenir.
        try {
            $stagingConfigs = Copy-MultihopImportedConfigsToStaging
        }
        catch {
            throw "Config dosyalari cozulemedi: $($_.Exception.Message)"
        }

        Assert-MultihopConnectionPreconditions -StagingMainConfigPath $stagingConfigs.MainConfigPath
        Assert-MultihopSafeTunnelConfig -ConfigPath $stagingConfigs.MainConfigPath
        Assert-MultihopSafeTunnelConfig -ConfigPath $stagingConfigs.ExitConfigPath

        $mainEndpoint = Get-MultihopWireGuardEndpoint -ConfigPath $stagingConfigs.MainConfigPath
        $notice = ''
        if (-not (Test-MultihopIPv4Address $mainEndpoint.Host)) {
            $notice = "DİKKAT: $($mainEndpoint.Host) için ilk DNS sorgusu kill switch açılmadan normal ağdan yapılacak. Bunu önlemek için Hayır'ı seçip Main adresini sayısal IPv4 olarak ayarlayın.`r`n`r`n"
        }
        if ($script:settings.TorAutoStartWithMultihop) { Get-MultihopTorRelayProgram | Out-Null }
        $confirmation = Show-MultihopMessage "${notice}Tünellerden önce kill switch açılır. LAN ve IPv6 engellenir. İlk kurulum hatasında ağ ayarları geri yüklenir. Trafik açıldıktan sonra hata olursa veya tünel durdurulamazsa koruma kalır. Normal ağa dönmek için Bağlantıyı Kes seçeneğini kullanın. Devam edilsin mi?" 'Multihop Baslat' 'YesNo' 'Question'

        if ($confirmation -ne [System.Windows.Forms.DialogResult]::Yes) {
            Add-MultihopLog "Baglanti kullanici tarafindan iptal edildi."
            Remove-MultihopRuntimeConfigs
            return
        }

        $setupTimer = [Diagnostics.Stopwatch]::StartNew()
        $exitEndpoint = Get-MultihopWireGuardEndpoint -ConfigPath $stagingConfigs.ExitConfigPath
        $script:settings['ExitHost'] = $exitEndpoint.Host
        try { Save-MultihopSettings }
        catch { Add-MultihopLog "Ayarlar kaydedilemedi: $($_.Exception.Message)" }
        Add-MultihopLog "Main endpoint host: $($mainEndpoint.Host):$($mainEndpoint.Port)"
        $mainEndpointIPv4 = Resolve-MultihopMainEndpointAddress -HostName $mainEndpoint.Host
        Assert-MultihopConnectionNotCancelled
        $physicalUpstream = Get-MultihopPhysicalUpstreamInfo
        $guardSession = [guid]::NewGuid()
        Add-MultihopLog "Kill switch ve çekirdek WFP hazırlanıyor (fiziksel kart: $($physicalUpstream.InterfaceAlias)); mevcut firewall izinleri kaydediliyor..."
        Add-MultihopLog (Enable-MultihopKillSwitch -MainEndpointIPv4Address $mainEndpointIPv4 -MainEndpointPort ([int]$mainEndpoint.Port) `
            -WireGuardPath $script:settings['WireGuardExe'] -StatePath $killSwitchStatePath -SessionId $guardSession `
            -PhysicalInterfaceAlias $physicalUpstream.InterfaceAlias -PhysicalInterfaceIndex $physicalUpstream.InterfaceIndex `
            -PhysicalNextHop $physicalUpstream.NextHop)
        Assert-MultihopConnectionNotCancelled
        Add-MultihopLog "Main endpoint IPv4: $mainEndpointIPv4"
        Add-MultihopLog (Enable-MultihopMainEndpointBypassRoute -EndpointIPv4Address $mainEndpointIPv4 -StatePath $mainEndpointRouteStatePath -DefaultRoute $physicalUpstream.DefaultRoute)
        $mainEndpointRouteEnabled = $true
        $mtuPlan = Get-MultihopMtuPlan -MainEndpoint $mainEndpointIPv4 -Configs $stagingConfigs

        Add-MultihopLog "IPv6 sizinti engelleme kurali etkinlestiriliyor..."
        Add-MultihopLog (Enable-MultihopIPv6LeakBlock)
        $ipv6BlockEnabled = $true

        $middleEndpoint = $null
        $middleIPv4 = $null
        if ($script:settings.MiddleEnabled) {
            $middleEndpoint = Get-MultihopWireGuardEndpoint -ConfigPath $stagingConfigs.MiddleConfigPath
            if (Test-MultihopIPv4Address $middleEndpoint.Host) { $middleIPv4 = $middleEndpoint.Host }
        }
        if (-not (Test-MultihopIPv4Address $exitEndpoint.Host) -or ($middleEndpoint -and -not $middleIPv4)) {
            Add-MultihopLog "DNS cozumlemesi icin Main tuneli IPv4 full-tunnel olarak hazirlaniyor..."
            New-MultihopDnsRuntimeMainConfig `
                -ImportedMainConfigPath $stagingConfigs.MainConfigPath `
                -RuntimeMainConfigPath $dnsMainConfigPath `
                -MainEndpointIPv4Address $mainEndpointIPv4

            if ($mtuPlan.Main) { Set-MultihopInterfaceMtu -ConfigPath $dnsMainConfigPath -Mtu $mtuPlan.Main }
            Add-MultihopLog "DNS cozumlemesi icin Main tuneli baslatiliyor..."
            $dnsMainStarted = $true
            Install-MultihopWireGuardTunnel -WireGuardPath $script:settings["WireGuardExe"] -ConfigPath $dnsMainConfigPath
            Enable-MultihopBootstrapDns -StatePath $killSwitchStatePath -ConfigPath $dnsMainConfigPath
            Assert-MultihopKillSwitchPolicy -StatePath $killSwitchStatePath | Out-Null

            Add-MultihopLog (Wait-MultihopRouteReady 'Main.dns' {
                Assert-MultihopDnsServersRouteThroughTunnel -ConfigPath $dnsMainConfigPath
            })

            try {
                Clear-DnsClientCache
                Add-MultihopLog "Windows DNS onbellegi temizlendi."
            }
            catch {
                Add-MultihopLog "DNS onbellegi temizlenemedi, cozumlemeye devam ediliyor: $($_.Exception.Message)"
            }

            Add-MultihopLog "Exit.conf endpoint host: $($exitEndpoint.Host):$($exitEndpoint.Port)"
            Add-MultihopLog "$($exitEndpoint.Host) icin guncel IPv4 Main tuneli uzerinden cozumleniyor..."
            $exitIPv4 = if (Test-MultihopIPv4Address $exitEndpoint.Host) { $exitEndpoint.Host }
                else { Resolve-MultihopIPv4Address -HostName $exitEndpoint.Host }
            if ($middleEndpoint -and -not $middleIPv4) {
                $middleIPv4 = Resolve-MultihopIPv4Address -HostName $middleEndpoint.Host
            }
            Add-MultihopLog "Bulunan IPv4: $exitIPv4"

            foreach ($protocol in @('UDP', 'TCP', 'HTTPS')) {
                Remove-MultihopKillSwitchRule -StatePath $killSwitchStatePath -Suffix "Bootstrap DNS $protocol"
            }
            Add-MultihopLog "DNS asamasi tamamlandi; Main tuneli final rota icin kapatiliyor..."
            Add-MultihopLog (Uninstall-MultihopWireGuardTunnel -WireGuardPath $script:settings["WireGuardExe"] -ConfigPath $dnsMainConfigPath)
            $dnsMainStarted = $false
            foreach ($path in @($dnsMainConfigPath, "$dnsMainConfigPath.dpapi")) {
                if (Test-Path -LiteralPath $path) { Remove-Item -LiteralPath $path -Force -ErrorAction Stop }
            }
            Assert-MultihopConnectionNotCancelled
        }
        else {
            $exitIPv4 = $exitEndpoint.Host
            Add-MultihopLog "Exit endpoint zaten IPv4: $exitIPv4; DNS tüneli gerekmiyor."
        }

        Add-MultihopLog "Final runtime config dosyalari hazirlaniyor..."
        Assert-MultihopConnectionNotCancelled
        $runtimeConfigs = New-MultihopRuntimeConfigs `
            -ImportedMainConfigPath $stagingConfigs.MainConfigPath `
            -ImportedExitConfigPath $stagingConfigs.ExitConfigPath `
            -RuntimeMainConfigPath $script:settings["RuntimeMainConfigPath"] `
            -RuntimeExitConfigPath $script:settings["RuntimeExitConfigPath"] `
            -ExitIPv4Address $exitIPv4 `
            -MainEndpointIPv4Address $mainEndpointIPv4 `
            -ExitMtu $mtuPlan.Exit

        if ($mtuPlan.Main) { Set-MultihopInterfaceMtu -ConfigPath $runtimeConfigs.MainConfigPath -Mtu $mtuPlan.Main }

        if ($script:settings.MiddleEnabled) {
            New-MultihopMiddleRuntimeConfig -ImportedConfigPath $stagingConfigs.MiddleConfigPath -MiddleIPv4 $middleIPv4 -ExitIPv4 $exitIPv4 -Mtu $mtuPlan.Middle
            Update-MultihopAllowedIPsLiteral -ConfigPath $runtimeConfigs.MainConfigPath -AllowedIPsValue "$middleIPv4/32"
        }
        Remove-MultihopStagingConfigs

        Add-MultihopLog "Import edilen Main.conf degismedi; AllowedIPs sadece runtime Main.conf icinde guncellendi."
        Add-MultihopLog "Runtime Main.conf endpoint'i hostname yerine $mainEndpointIPv4 olarak yazildi."
        Add-MultihopLog "Runtime Exit.conf endpoint'i hostname yerine $exitIPv4 olarak yazildi."
        Add-MultihopLog "Runtime Exit.conf başlangıç MTU değeri: $($mtuPlan.Exit)"

        Add-MultihopLog "Main tuneli baslatiliyor..."
        $mainStarted = $true
        Install-MultihopWireGuardTunnel -WireGuardPath $script:settings["WireGuardExe"] -ConfigPath $runtimeConfigs.MainConfigPath
        Add-MultihopLog (Clear-MultihopTunnelDnsServers -InterfaceAlias (Get-WireGuardTunnelName -ConfigPath $runtimeConfigs.MainConfigPath))

        $upstreamConfigPath = $runtimeConfigs.MainConfigPath
        if ($script:settings.MiddleEnabled) {
            Wait-MultihopRouteReady 'Main' {
                Assert-MultihopExitEndpointRoutesThroughMain -ExitIPv4Address $middleIPv4 -MainConfigPath $upstreamConfigPath -BoundTransport
            } | Out-Null
            Add-MultihopLog (Start-MultihopExitRelay -MainConfigPath $upstreamConfigPath -ExitConfigPath $script:settings.RuntimeMiddleConfigPath -ExitIPv4Address $middleIPv4 -ExitPort $middleEndpoint.Port -RelayName Middle -AllowedIPsValue "$exitIPv4/32")
            Enable-MultihopExitTraffic -StatePath $killSwitchStatePath -ExitRelayStatus (Get-MultihopExitRelayStatus Middle) -MainInterfaceAlias 'Main' -ExitInterfaceAlias 'Middle' -PrepareRelayOnly -RelayName Middle | Out-Null
            $middleStarted = $true
            Assert-MultihopConnectionNotCancelled
            Add-MultihopLog 'Middle tüneli başlatılıyor...'
            Install-MultihopWireGuardTunnel -WireGuardPath $script:settings.WireGuardExe -ConfigPath $script:settings.RuntimeMiddleConfigPath
            Clear-MultihopTunnelDnsServers -InterfaceAlias 'Middle' | Out-Null
            $upstreamConfigPath = $script:settings.RuntimeMiddleConfigPath
        }
        Add-MultihopLog "Exit endpoint rotasi üst tünel üzerinden doğrulanıyor..."
        Add-MultihopLog (Wait-MultihopRouteReady (Get-WireGuardTunnelName $upstreamConfigPath) {
            Assert-MultihopExitEndpointRoutesThroughMain -ExitIPv4Address $exitIPv4 -MainConfigPath $upstreamConfigPath -BoundTransport
        })

        Add-MultihopLog (Start-MultihopExitRelay -MainConfigPath $upstreamConfigPath `
            -ExitConfigPath $runtimeConfigs.ExitConfigPath -ExitIPv4Address $exitIPv4 -ExitPort ([int]$exitEndpoint.Port))

        Add-MultihopLog "Kill switch ve Main dışı Exit aktarım engeli etkinleştiriliyor..."
        Add-MultihopLog (Enable-MultihopExitTraffic -StatePath $killSwitchStatePath -ExitRelayStatus (Get-MultihopExitRelayStatus) `
            -MainInterfaceAlias (Get-WireGuardTunnelName $upstreamConfigPath) `
            -ExitInterfaceAlias (Get-WireGuardTunnelName $runtimeConfigs.ExitConfigPath) -PrepareRelayOnly)

        Add-MultihopLog "Exit tuneli baslatiliyor..."
        Assert-MultihopConnectionNotCancelled
        $exitStarted = $true
        Install-MultihopWireGuardTunnel -WireGuardPath $script:settings["WireGuardExe"] -ConfigPath $runtimeConfigs.ExitConfigPath
        Assert-MultihopConnectionNotCancelled
        Wait-MultihopRouteReady 'Exit' {
            Assert-MultihopFullTunnelRoutes -InterfaceAlias (Get-WireGuardTunnelName $runtimeConfigs.ExitConfigPath)
        }
        $autoTor = [bool]$script:settings.TorAutoStartWithMultihop
        if ($autoTor) {
            # Never grant direct Exit access to apps while Tor is bootstrapping.
            Add-MultihopKillSwitchRule -StatePath $killSwitchStatePath -Suffix 'Exit MTU probe' -Parameters @{
                Action = 'Allow'; Protocol = 'ICMPv4'; RemoteAddress = '1.1.1.1'
                InterfaceAlias = (Get-WireGuardTunnelName $runtimeConfigs.ExitConfigPath)
                Program = (Get-MultihopTorRelayProgram)
            }
        }
        else {
            # Apps can already have live sockets while the final checks are running.
            $exitTrafficOpened = $true
            Add-MultihopExitTunnelPermission -StatePath $killSwitchStatePath -ExitInterfaceAlias (Get-WireGuardTunnelName $runtimeConfigs.ExitConfigPath)
        }
        Assert-MultihopKillSwitchPolicy -StatePath $killSwitchStatePath | Out-Null
        Add-MultihopLog (Assert-MultihopDnsServersRouteThroughTunnel -ConfigPath $runtimeConfigs.ExitConfigPath)

        Add-MultihopLog "DNS sizinti engeli etkinlestiriliyor..."
        $dnsLeakProtectionAttempted = $true
        $exitDnsServers = @(Get-MultihopInterfaceDnsServers -ConfigPath $runtimeConfigs.ExitConfigPath |
            Where-Object { Test-MultihopIPv4Address -IPAddress $_ })
        Add-MultihopLog (Enable-MultihopDnsLeakProtection `
            -StatePath $dnsLeakProtectionStatePath `
            -ExitInterfaceAlias (Get-WireGuardTunnelName -ConfigPath $runtimeConfigs.ExitConfigPath) `
            -DnsServers $exitDnsServers `
            -ExcludedInterfaceAliases @('Main', 'Middle'))
        $dnsLeakProtectionEnabled = $true

        try {
            Clear-DnsClientCache
            Add-MultihopLog "Final DNS onbellegi temizlendi."
        }
        catch {
            Add-MultihopLog "Final DNS onbellegi temizlenemedi: $($_.Exception.Message)"
        }

        Add-MultihopLog "Seçili hop zinciri kuruldu; bağlantı doğrulaması yapılıyor."
        Test-MultihopConnectivity -ExitMtu $mtuPlan.Exit -ProbeOnly:$autoTor
        Assert-MultihopConnectionNotCancelled
        if ($autoTor) {
            Remove-MultihopKillSwitchRule -StatePath $killSwitchStatePath -Suffix 'Exit MTU probe'
            Add-MultihopLog 'Otomatik Tor katmanı etkin. İnternet yalnızca Tor üzerinden açılacak.'
            $exitTrafficOpened = $true
            Start-MultihopTor -SkipConfirmation -InternalChained
            if (-not $script:LastTorConnectivityCheck.IsTor) { throw 'Tor doğrulanamadı.' }
            $script:LastConnectivityCheck.Dns = 'Tor API erişimi başarılı'
        }
        $status = Get-MultihopConnectionStatus
        if (-not $status.MainOnlyVerified -or -not $status.ProtectionVerified) {
            throw "Main üzerinden Exit bağlantısı doğrulanamadı. $($status.Details)"
        }
        Add-MultihopLog "Onay sonrası bağlantı süresi $($setupTimer.ElapsedMilliseconds) ms"
        Add-MultihopLog $status.Summary
        Show-MultihopNotification -Title "Multihop" -Message $status.Summary -Icon $(if ($status.Verified) { 'Info' } else { 'Warning' })
        # Setup completes only after Main-only transport and internet verification.
        $connectionComplete = $true
        $script:WorkerConnectStatus = $status
    }
    catch {
        $cancelled = $_.Exception -is [OperationCanceledException]
        $errorMessage = $_.Exception.Message
        Add-MultihopLog "Baglanti hatasi: $errorMessage"

        if (Test-MultihopTorActive) {
            try {
                Add-MultihopLog 'Hata sonrası Tor katmanı kapatılıyor...'
                Stop-MultihopTor -PreserveMultihop:$false -RequireConfirmation:$false -ShowError:$false -InternalChained | Out-Null
            }
            catch {
                Add-MultihopLog "Tor katmanı otomatik kapatılamadı: $($_.Exception.Message)"
            }
        }

        if ($exitStarted -and $null -ne $runtimeConfigs) {
            try {
                Add-MultihopLog "Hata sonrasi Exit tuneli kapatiliyor..."
                Add-MultihopLog (Uninstall-MultihopWireGuardTunnel -WireGuardPath $script:settings["WireGuardExe"] -ConfigPath $runtimeConfigs.ExitConfigPath)
            }
            catch {
                Add-MultihopLog "Exit tuneli otomatik kapatilamadi: $($_.Exception.Message)"
            }
        }

        Stop-MultihopExitRelay

        if ($middleStarted) {
            try { Add-MultihopLog (Uninstall-MultihopWireGuardTunnel -WireGuardPath $script:settings.WireGuardExe -ConfigPath $script:settings.RuntimeMiddleConfigPath) }
            catch { Add-MultihopLog "Middle tüneli kapatılamadı: $($_.Exception.Message)" }
        }
        if ($mainStarted -and $null -ne $runtimeConfigs) {
            try {
                Add-MultihopLog "Hata sonrasi Main tuneli kapatiliyor..."
                Add-MultihopLog (Uninstall-MultihopWireGuardTunnel -WireGuardPath $script:settings["WireGuardExe"] -ConfigPath $runtimeConfigs.MainConfigPath)
            }
            catch {
                Add-MultihopLog "Main tuneli otomatik kapatilamadi: $($_.Exception.Message)"
            }
        }

        if ($dnsMainStarted) {
            try {
                Add-MultihopLog "Hata sonrasi DNS asamasi Main tuneli kapatiliyor..."
                Add-MultihopLog (Uninstall-MultihopWireGuardTunnel -WireGuardPath $script:settings["WireGuardExe"] -ConfigPath $dnsMainConfigPath)
            }
            catch {
                Add-MultihopLog "DNS asamasi Main tuneli otomatik kapatilamadi: $($_.Exception.Message)"
            }
        }

        if (($dnsLeakProtectionEnabled -or $dnsLeakProtectionAttempted) -and -not $connectionComplete) {
            try {
                Add-MultihopLog "Baglanti tamamlanmadigi icin DNS sizinti engeli kaldiriliyor..."
                Add-MultihopLog (Disable-MultihopDnsLeakProtection -StatePath $dnsLeakProtectionStatePath)
            }
            catch {
                Add-MultihopLog "DNS sizinti engeli otomatik kaldirilamadi: $($_.Exception.Message)"
            }
        }

        if ($guardSession -ne [guid]::Empty -and (Test-MultihopKillSwitchActive $killSwitchStatePath)) {
            try {
                $survivingTunnel = (Test-WireGuardTunnelInstalled $script:settings.RuntimeMainConfigPath) -or
                    (Test-WireGuardTunnelInstalled $script:settings.RuntimeMiddleConfigPath) -or
                    (Test-WireGuardTunnelInstalled $script:settings.RuntimeExitConfigPath) -or
                    (Test-WireGuardTunnelInstalled $dnsMainConfigPath)
                if ($survivingTunnel -or (Test-MultihopTorActive) -or ($exitTrafficOpened -and -not $cancelled)) {
                    Enable-MultihopKillSwitchLockdown -StatePath $killSwitchStatePath
                    $errorMessage += "`r`n`r`nKill switch korundu. Normal ağa dönmek için Bağlantıyı Kes seçeneğini kullanın."
                }
                else {
                    Add-MultihopLog (Disable-MultihopKillSwitch -StatePath $killSwitchStatePath -ExpectedSessionId $guardSession)
                    $errorMessage += "`r`n`r`nTüneller durduruldu; normal ağ ayarları geri yüklendi."
                }
            }
            catch {
                $errorMessage += "`r`n`r`nFirewall kilitleme başarısız: $($_.Exception.Message). Koruma doğrulanamadı."
                Add-MultihopLog $errorMessage
            }
        }

        if ($ipv6BlockEnabled -and -not $connectionComplete) {
            try {
                Add-MultihopLog "Baglanti tamamlanmadigi icin IPv6 sizinti engeli kaldiriliyor..."
                Add-MultihopLog (Disable-MultihopIPv6LeakBlock)
            }
            catch {
                Add-MultihopLog "IPv6 sizinti engeli otomatik kaldirilamadi: $($_.Exception.Message)"
            }
        }

        if ($mainEndpointRouteEnabled -and -not $connectionComplete) {
            try {
                Add-MultihopLog "Baglanti tamamlanmadigi icin Main endpoint bypass route kaldiriliyor..."
                Add-MultihopLog (Disable-MultihopMainEndpointBypassRoute -StatePath $mainEndpointRouteStatePath)
            }
            catch {
                Add-MultihopLog "Main endpoint bypass route otomatik kaldirilamadi: $($_.Exception.Message)"
            }
        }

        # Keep service configs when uninstall failed, so cleanup can be retried.
        try {
            if (-not (Test-WireGuardTunnelInstalled $script:settings['RuntimeMainConfigPath']) -and
                -not (Test-WireGuardTunnelInstalled $script:settings.RuntimeMiddleConfigPath) -and
                -not (Test-WireGuardTunnelInstalled $script:settings['RuntimeExitConfigPath']) -and
                -not (Test-WireGuardTunnelInstalled $dnsMainConfigPath)) { Remove-MultihopRuntimeConfigs }
        }
        catch {
            Add-MultihopLog "Runtime config temizligi basarisiz: $($_.Exception.Message)"
        }

        Show-MultihopNotification -Title "Multihop Hata" -Message "Baglanti kurulamadi. Ayrintilar multihop.log dosyasinda." -Icon "Error"
        $script:LastConnectionError = $errorMessage
        Add-MultihopLog $errorMessage
        if (-not $cancelled) { (Show-MultihopMessage $errorMessage "Multihop Hata" "OK" "Error") | Out-Null }
    }
    finally {
        try { Remove-MultihopStagingConfigs }
        catch { Add-MultihopLog "Staging temizliği başarısız: $($_.Exception.Message)" }
        $script:ConnectionOperation = $null
        Refresh-MultihopMainWindow
    }
}

# Exit ve Main tunellerini kaldirir, kill switch / DNS sizinti engeli /
# IPv6 engeli / bypass route'u geri alir ve duz metin runtime config'lerini
# temizler.
function Stop-MultihopConnection {
    param(
        [bool]$RequireConfirmation = $true,
        [bool]$ShowError = $true
    )

    if ($script:ConnectionOperation) { return $false }

    $script:LastStopCancelled = $false
    $script:LastStopError = $null

    $tunnelStopFailed = $false
    $stopErrors = New-Object System.Collections.Generic.List[string]

    $runtimeDir = Join-Path $script:MultihopDataRoot "runtime"
    $mainEndpointRouteStatePath = Join-Path $runtimeDir "main-endpoint-route.json"
    $killSwitchStatePath = Join-Path $runtimeDir "kill-switch-state.json"
    $dnsLeakProtectionStatePath = Join-Path $runtimeDir "dns-leak-protection-state.json"

    # Kullanici onayi try/finally blogundan ONCE alinir. Aksi halde iptal
    # durumunda bile finally blogu calisir ve runtime config'ler silinirdi;
    # bu da tuneller acikken config'leri silerek sonraki durdurma
    # denemelerinin "dosya bulunamadi" hatasiyla basarisiz olmasina yol acardi.
    if ($RequireConfirmation) {
        $confirmation = Show-MultihopMessage "Zincirdeki tüm tünel servisleri durdurulacak, kill switch ve IPv6 sizinti engeli kaldirilacak. Devam edilsin mi?" 'Multihop Durdur' 'YesNo' 'Question'

        if ($confirmation -ne [System.Windows.Forms.DialogResult]::Yes) {
            $script:LastStopCancelled = $true
            Add-MultihopLog "Durdurma kullanici tarafindan iptal edildi."
            return $false
        }
    }

    $script:ConnectionOperation = 'Bağlantı kesiliyor...'
    Refresh-MultihopMainWindow
    try {
        Add-MultihopLog "Multihop baglantisi durduruluyor..."
        $stopTimer = [Diagnostics.Stopwatch]::StartNew()

        if (-not (Test-MultihopAdministrator)) {
            throw "Bu islem icin PowerShell Administrator olarak calismalidir."
        }

        if (Test-MultihopTorActive) {
            Add-MultihopLog 'Tor katmanı durduruluyor...'
            try {
                $torStopped = Stop-MultihopTor -PreserveMultihop:$false -RequireConfirmation:$false -ShowError:$false -InternalChained
                if (-not $torStopped) {
                    $tunnelStopFailed = $true
                    $stopErrors.Add("Tor durdurulamadı: $($script:LastStopError)")
                }
            }
            catch {
                $tunnelStopFailed = $true
                $message = "Tor durdurulamadı: $($_.Exception.Message)"
                $stopErrors.Add($message)
                Add-MultihopLog $message
            }
        }

        # Cikis tuneli once kapatilir; ardindan ilk sicrama kapatilir.
        Add-MultihopLog "Exit tuneli durduruluyor..."
        try {
            Add-MultihopLog (Uninstall-MultihopWireGuardTunnel -WireGuardPath $script:settings["WireGuardExe"] -ConfigPath $script:settings["RuntimeExitConfigPath"])
        }
        catch {
            $tunnelStopFailed = $true
            $message = "Exit tuneli durdurulamadi: $($_.Exception.Message)"
            $stopErrors.Add($message)
            Add-MultihopLog $message
        }

        Stop-MultihopExitRelay

        try {
            Add-MultihopLog (Uninstall-MultihopWireGuardTunnel -WireGuardPath $script:settings.WireGuardExe -ConfigPath $script:settings.RuntimeMiddleConfigPath)
        }
        catch {
            $tunnelStopFailed = $true
            $message = "Middle tüneli durdurulamadı: $($_.Exception.Message)"
            $stopErrors.Add($message)
            Add-MultihopLog $message
        }
        Add-MultihopLog "Main tuneli durduruluyor..."
        try {
            Add-MultihopLog (Uninstall-MultihopWireGuardTunnel -WireGuardPath $script:settings["WireGuardExe"] -ConfigPath $script:settings["RuntimeMainConfigPath"])
        }
        catch {
            $tunnelStopFailed = $true
            $message = "Main tuneli durdurulamadi: $($_.Exception.Message)"
            $stopErrors.Add($message)
            Add-MultihopLog $message
        }

        Add-MultihopLog "DNS sizinti engeli kaldiriliyor..."
        try {
            Add-MultihopLog (Uninstall-MultihopWireGuardTunnel -WireGuardPath $script:settings["WireGuardExe"] `
                -ConfigPath (Join-Path $script:MultihopDataRoot 'runtime\Main.dns.conf'))
        }
        catch {
            $tunnelStopFailed = $true
            $message = "DNS aşaması Main servisi durdurulamadı: $($_.Exception.Message)"
            $stopErrors.Add($message)
            Add-MultihopLog $message
        }
        try {
            Add-MultihopLog (Disable-MultihopDnsLeakProtection -StatePath $dnsLeakProtectionStatePath)
        }
        catch {
            $message = "DNS sizinti engeli kaldirilamadi: $($_.Exception.Message)"
            $stopErrors.Add($message)
            Add-MultihopLog $message
        }

        if ($tunnelStopFailed) {
            throw (($stopErrors -join "`r`n") + "`r`nTünel kapatılamadı; kill switch korundu.")
        }

        Add-MultihopLog "IPv6 sizinti engelleme kurali kaldiriliyor..."
        try {
            Add-MultihopLog (Disable-MultihopIPv6LeakBlock)
        }
        catch {
            $message = "IPv6 sizinti engeli kaldirilamadi: $($_.Exception.Message)"
            $stopErrors.Add($message)
            Add-MultihopLog $message
        }

        Add-MultihopLog "Main endpoint bypass route kaldiriliyor..."
        try {
            Add-MultihopLog (Disable-MultihopMainEndpointBypassRoute -StatePath $mainEndpointRouteStatePath)
        }
        catch {
            $message = "Main endpoint bypass route kaldirilamadi: $($_.Exception.Message)"
            $stopErrors.Add($message)
            Add-MultihopLog $message
        }

        Add-MultihopLog "Kill switch devre disi birakiliyor..."
        try {
            Add-MultihopLog (Disable-MultihopKillSwitch -StatePath $killSwitchStatePath)
        }
        catch {
            $message = "Kill switch kaldirilamadi: $($_.Exception.Message)"
            $stopErrors.Add($message)
            Add-MultihopLog $message
        }

        if ($stopErrors.Count -gt 0) {
            # Tunellerden biri bile kapatilamadiysa runtime config'ler SAKLANIR:
            # config'ler silinirse kullanici durdurmayi tekrar deneyemez
            # (Uninstall-MultihopWireGuardTunnel dosya bulunamadi hatasi verir).
            throw ($stopErrors -join "`r`n")
        }

        # Tum tuneller ve engellemeler basariyla kaldirildi; ancak BU NOKTADA
        # duz metin runtime config'leri temizlemek guvenli. Bu siralama
        # gereklidir: aktif tunel servisleri calisirken config dosyalari
        # silinemez.
        try {
            Remove-MultihopRuntimeConfigs
        }
        catch {
            Add-MultihopLog "Runtime config temizligi basarisiz: $($_.Exception.Message)"
        }

        Show-MultihopNotification -Title "Multihop" -Message "Baglanti kesildi." -Icon "Info"
        $script:LastConnectivityCheck = $null
        Add-MultihopLog "Bağlantı kesme süresi $($stopTimer.ElapsedMilliseconds) ms"
        Add-MultihopLog "Baglanti kesildi."
        return $true
    }
    catch {
        $script:LastStopError = $_.Exception.Message
        Add-MultihopLog "Durdurma hatasi: $($_.Exception.Message)"
        Show-MultihopNotification -Title "Multihop Hata" -Message "Durdurma sirasinda hata olustu. Ayrintilar multihop.log dosyasinda." -Icon "Error"
        if ($ShowError) {
            (Show-MultihopMessage $_.Exception.Message "Multihop Hata" "OK" "Error") | Out-Null
        }
        return $false
    }
    finally {
        $script:ConnectionOperation = $null
        Refresh-MultihopMainWindow
    }
}

# ===== Tor Tam Tünel Motoru =====
function Get-MultihopTorDirectory {
    return (Join-Path (Join-Path $script:MultihopDataRoot 'runtime') 'tor')
}

function Get-MultihopTorStatePath {
    return (Join-Path (Get-MultihopTorDirectory) 'tor-state.json')
}

function Test-MultihopTorActive {
    if ($script:TorProcess -and -not $script:TorProcess.HasExited) { return $true }
    if ($script:TorTunProcess -and -not $script:TorTunProcess.HasExited) { return $true }
    if ($script:TorUpstreamRelay -and $script:TorUpstreamRelay.IsRunning) { return $true }
    return (Test-Path -LiteralPath (Get-MultihopTorStatePath) -PathType Leaf)
}

function Test-MultihopTorPrerequisites {
    $torExe = [string]$script:settings['TorExe']
    $tunExe = [string]$script:settings['TorTunExe']
    $torFound = -not [string]::IsNullOrWhiteSpace($torExe) -and (Test-Path -LiteralPath $torExe -PathType Leaf)
    $tunFound = -not [string]::IsNullOrWhiteSpace($tunExe) -and (Test-Path -LiteralPath $tunExe -PathType Leaf)
    $wintunPath = if ($tunFound) { Join-Path (Split-Path -Parent $tunExe) 'wintun.dll' } else { '' }
    $wintunFound = -not [string]::IsNullOrWhiteSpace($wintunPath) -and (Test-Path -LiteralPath $wintunPath -PathType Leaf)
    $missing = New-Object System.Collections.Generic.List[string]
    if (-not $torFound) { $missing.Add('tor.exe bulunamadı') }
    if (-not $tunFound) { $missing.Add('sing-box.exe bulunamadı (tools\sing-box.exe)') }
    elseif (-not $wintunFound) { $missing.Add('wintun.dll bulunamadı (sing-box.exe ile aynı klasörde olmalı)') }
    return [pscustomobject]@{
        TorExeFound = $torFound
        TorTunExeFound = $tunFound
        WintunFound = $wintunFound
        Ready = ($torFound -and $tunFound -and $wintunFound)
        MissingReason = ($missing -join '; ')
    }
}

function Get-MultihopFreeLoopbackPort {
    param([ValidateSet('TCP', 'UDP')][string]$Protocol = 'TCP')
    if ($Protocol -eq 'TCP') {
        $socket = New-Object System.Net.Sockets.Socket([System.Net.Sockets.AddressFamily]::InterNetwork, [System.Net.Sockets.SocketType]::Stream, [System.Net.Sockets.ProtocolType]::Tcp)
        try {
            $socket.ExclusiveAddressUse = $true
            $socket.Bind((New-Object System.Net.IPEndPoint([System.Net.IPAddress]::Loopback, 0)))
            return [int]([System.Net.IPEndPoint]$socket.LocalEndPoint).Port
        }
        finally { $socket.Close() }
    }
    else {
        $socket = New-Object System.Net.Sockets.Socket([System.Net.Sockets.AddressFamily]::InterNetwork, [System.Net.Sockets.SocketType]::Dgram, [System.Net.Sockets.ProtocolType]::Udp)
        try {
            $socket.ExclusiveAddressUse = $true
            $socket.Bind((New-Object System.Net.IPEndPoint([System.Net.IPAddress]::Loopback, 0)))
            return [int]([System.Net.IPEndPoint]$socket.LocalEndPoint).Port
        }
        finally { $socket.Close() }
    }
}

function Test-MultihopTorExitNodes {
    param([AllowEmptyString()][string]$ExitNodes)
    if ([string]::IsNullOrWhiteSpace($ExitNodes)) { return $true }
    return ($ExitNodes.Trim() -match '^\{[a-zA-Z]{2}\}(?:\s*,\s*\{[a-zA-Z]{2}\})*$')
}

function Format-MultihopTorBridges {
    param([AllowEmptyString()][string]$Bridges)
    if ([string]::IsNullOrWhiteSpace($Bridges)) { return @() }
    $result = New-Object System.Collections.Generic.List[string]
    foreach ($rawLine in ($Bridges -split '\r?\n')) {
        $line = $rawLine.Trim()
        if ([string]::IsNullOrWhiteSpace($line) -or $line.StartsWith('#')) { continue }
        if ($line -match '[\x00-\x1F]') { throw 'Bridge satırında geçersiz kontrol karakteri var.' }
        if ($line -match '(?i)^Bridge\s+(.+)$') { $line = $Matches[1].Trim() }
        if ([string]::IsNullOrWhiteSpace($line)) { continue }
        $result.Add("Bridge $line")
    }
    return @($result)
}

function Clear-MultihopTorControlSecret {
    if ($script:TorControlSecret) {
        [Array]::Clear($script:TorControlSecret, 0, $script:TorControlSecret.Length)
        $script:TorControlSecret = $null
    }
}

function New-MultihopTorControlVerifier {
    # Tor control-spec, HashedControlPassword (OpenPGP iterated salted S2K).
    # The verifier is valid for one random 256-bit credential. Only the verifier
    # goes in torrc. Neither the credential nor a usable cookie goes on disk.
    $rng = [Security.Cryptography.RandomNumberGenerator]::Create()
    $salt = [byte[]]::new(8)
    $secret = [byte[]]::new(32)
    $block = [byte[]]::new(65536)
    $sha = [Security.Cryptography.SHA1]::Create()
    try {
        $rng.GetBytes($salt)
        $rng.GetBytes($secret)
        $salt.CopyTo($block, 0)
        $secret.CopyTo($block, 8)
        # Count indicator 0x60 encodes 65536 bytes of repeated salt and secret.
        for ($used = 40; $used -lt $block.Length; $used *= 2) {
            [Array]::Copy($block, 0, $block, $used, [Math]::Min($used, $block.Length - $used))
        }
        $verifier = [byte[]]($salt + 0x60 + $sha.ComputeHash($block))
        Clear-MultihopTorControlSecret
        $script:TorControlSecret = $secret.Clone()
        return '16:' + [BitConverter]::ToString($verifier).Replace('-', '')
    }
    finally {
        [Array]::Clear($secret, 0, $secret.Length)
        [Array]::Clear($block, 0, $block.Length)
        $rng.Dispose()
        $sha.Dispose()
    }
}

function New-MultihopTorConfig {
    param(
        [Parameter(Mandatory = $true)][string]$ConfigPath,
        [Parameter(Mandatory = $true)][string]$DataDirectory,
        [Parameter(Mandatory = $true)][string]$LogFile,
        [Parameter(Mandatory = $true)][string]$TorExePath,
        [Parameter(Mandatory = $true)][ValidateRange(1, 65535)][int]$SocksPort,
        [Parameter(Mandatory = $true)][ValidateRange(1, 65535)][int]$DnsPort,
        [Parameter(Mandatory = $true)][ValidateRange(1, 65535)][int]$ControlPort,
        [Parameter(Mandatory = $true)][ValidateRange(1, 65535)][int]$UpstreamProxyPort,
        [AllowEmptyString()][string]$ExitNodes = '',
        [AllowEmptyString()][string]$Bridges = ''
    )
    foreach ($pathValue in @($ConfigPath, $DataDirectory, $LogFile, $TorExePath)) {
        if ($pathValue -match '[\r\n]') { throw 'Tor yapılandırma yolunda geçersiz satır sonu karakteri var.' }
    }
    if (-not (Test-MultihopTorExitNodes -ExitNodes $ExitNodes)) {
        throw 'Geçersiz Tor çıkış ülkesi biçimi. Örnek: {nl} veya {nl},{de}'
    }
    $bridgeLines = @(Format-MultihopTorBridges -Bridges $Bridges)
    $configDir = Split-Path -Parent $ConfigPath
    Set-MultihopPrivatePathAccess -Path $configDir -Directory
    Set-MultihopPrivatePathAccess -Path $DataDirectory -Directory

    $lines = New-Object System.Collections.Generic.List[string]
    $lines.Add("DataDirectory $DataDirectory")
    $torDir = Split-Path -Parent $TorExePath
    $geoip = Join-Path $torDir 'geoip'
    $geoip6 = Join-Path $torDir 'geoip6'
    if (Test-Path -LiteralPath $geoip -PathType Leaf) { $lines.Add("GeoIPFile $geoip") }
    if (Test-Path -LiteralPath $geoip6 -PathType Leaf) { $lines.Add("GeoIPv6File $geoip6") }
    $lines.Add("SocksPort 127.0.0.1:$SocksPort")
    $lines.Add("DNSPort 127.0.0.1:$DnsPort")
    $lines.Add("ControlPort 127.0.0.1:$ControlPort")
    $lines.Add("HashedControlPassword $(New-MultihopTorControlVerifier)")
    $lines.Add('AutomapHostsOnResolve 1')
    $lines.Add('VirtualAddrNetworkIPv4 10.192.0.0/10')
    $lines.Add('ClientUseIPv6 0')
    $lines.Add('AvoidDiskWrites 1')
    $lines.Add("Socks5Proxy 127.0.0.1:$UpstreamProxyPort")
    $lines.Add("Log notice file $LogFile")
    if (-not [string]::IsNullOrWhiteSpace($ExitNodes)) {
        $normalizedNodes = ($ExitNodes.Trim() -replace '\s+', '').ToLowerInvariant()
        $lines.Add("ExitNodes $normalizedNodes")
        $lines.Add('StrictNodes 1')
    }
    if ($bridgeLines.Count -gt 0) {
        $lines.Add('UseBridges 1')
        $ptCandidates = @(
            (Join-Path $torDir 'PluggableTransports\lyrebird.exe'),
            (Join-Path $torDir 'PluggableTransports\obfs4proxy.exe')
        )
        $ptExe = $ptCandidates | Where-Object { Test-Path -LiteralPath $_ -PathType Leaf } | Select-Object -First 1
        if ($ptExe) {
            $escapedPt = $ptExe.Replace('\', '\\')
            $lines.Add("ClientTransportPlugin obfs4,webtunnel exec `"$escapedPt`"")
        }
        foreach ($bridgeLine in $bridgeLines) { $lines.Add($bridgeLine) }
    }
    $content = ($lines -join "`r`n") + "`r`n"
    Write-MultihopAtomicBytes -Path $ConfigPath -Bytes ([Text.UTF8Encoding]::new($false).GetBytes($content))
    return $ConfigPath
}

function New-MultihopTorSingBoxConfig {
    param(
        [Parameter(Mandatory = $true)][string]$ConfigPath,
        [Parameter(Mandatory = $true)][string]$LogFile,
        [Parameter(Mandatory = $true)][ValidateRange(1, 65535)][int]$TorSocksPort,
        [Parameter(Mandatory = $true)][ValidateRange(1, 65535)][int]$TorDnsPort,
        [ValidateRange(576, 1500)][int]$Mtu = 1280,
        [string]$InterfaceName = 'TorTun'
    )
    $configDir = Split-Path -Parent $ConfigPath
    Set-MultihopPrivatePathAccess -Path $configDir -Directory
    $config = [ordered]@{
        log = [ordered]@{
            level = 'info'
            output = $LogFile
            timestamp = $true
        }
        dns = [ordered]@{
            servers = @(
                [ordered]@{
                    tag = 'tor-dns'
                    type = 'udp'
                    server = '127.0.0.1'
                    server_port = $TorDnsPort
                }
            )
            final = 'tor-dns'
            strategy = 'ipv4_only'
        }
        inbounds = @(
            [ordered]@{
                type = 'tun'
                tag = 'tor-tun'
                interface_name = $InterfaceName
                address = @('172.19.0.1/30')
                mtu = $Mtu
                auto_route = $true
                strict_route = $false
                route_address = @('0.0.0.0/0')
                route_exclude_address = @('127.0.0.0/8', '224.0.0.0/3')
                stack = 'gvisor'
            }
        )
        outbounds = @(
            [ordered]@{
                type = 'socks'
                tag = 'tor-socks'
                server = '127.0.0.1'
                server_port = $TorSocksPort
                version = '5'
            }
        )
        route = [ordered]@{
            rules = @(
                [ordered]@{
                    port = 53
                    action = 'hijack-dns'
                },
                [ordered]@{
                    ip_version = 6
                    action = 'reject'
                },
                [ordered]@{
                    network = 'udp'
                    action = 'reject'
                }
            )
            final = 'tor-socks'
        }
    }
    $json = $config | ConvertTo-Json -Depth 10
    Write-MultihopAtomicBytes -Path $ConfigPath -Bytes ([Text.UTF8Encoding]::new($false).GetBytes($json))
    return $ConfigPath
}

function Invoke-MultihopTorControlCommand {
    param(
        [Parameter(Mandatory = $true)][ValidateRange(1, 65535)][int]$ControlPort,
        [Parameter(Mandatory = $true)][string]$Command,
        [int]$TimeoutMilliseconds = 3000
    )
    if ($script:TorControlSecret -isnot [byte[]] -or $script:TorControlSecret.Length -ne 32) {
        throw 'Tor kontrol oturumu bulunamadı.'
    }
    if ($script:TorProcess -and $script:TorProcess.HasExited) { throw 'Tor süreci kapandı.' }
    $client = New-Object System.Net.Sockets.TcpClient
    try {
        $connectTask = $client.BeginConnect([System.Net.IPAddress]::Loopback, $ControlPort, $null, $null)
        if (-not $connectTask.AsyncWaitHandle.WaitOne($TimeoutMilliseconds, $false)) {
            throw 'Tor ControlPort bağlantısı zaman aşımına uğradı.'
        }
        $client.EndConnect($connectTask)
        $client.ReceiveTimeout = $TimeoutMilliseconds
        $client.SendTimeout = $TimeoutMilliseconds
        $stream = $client.GetStream()
        $reader = New-Object System.IO.StreamReader($stream, [Text.Encoding]::ASCII, $false, 1024, $true)
        $writer = New-Object System.IO.StreamWriter($stream, [Text.Encoding]::ASCII, 1024, $true)
        $writer.NewLine = "`r`n"
        $writer.AutoFlush = $true
        $writer.WriteLine("AUTHENTICATE $([BitConverter]::ToString($script:TorControlSecret).Replace('-', ''))")
        $authLine = $reader.ReadLine()
        if ([string]::IsNullOrWhiteSpace($authLine) -or -not $authLine.StartsWith('250')) {
            throw 'Tor ControlPort kimlik doğrulaması başarısız.'
        }
        $writer.WriteLine($Command)
        $lines = New-Object System.Collections.Generic.List[string]
        while ($true) {
            $line = $reader.ReadLine()
            if ($null -eq $line) { break }
            $lines.Add($line)
            if ($line -match '^250\+') {
                while ($true) {
                    $dataLine = $reader.ReadLine()
                    if ($null -eq $dataLine -or $dataLine -eq '.') { break }
                    $lines.Add($dataLine)
                }
                continue
            }
            if ($line -match '^\d{3} ') {
                if (-not $line.StartsWith('250 ')) {
                    throw "Tor ControlPort komutu reddedildi ($Command): $line"
                }
                break
            }
        }
        try { $writer.WriteLine('QUIT') } catch { }
        return @($lines)
    }
    finally {
        $client.Close()
    }
}

function Get-MultihopTorBootstrapStatus {
    param(
        [Parameter(Mandatory = $true)][int]$ControlPort
    )
    $response = @(Invoke-MultihopTorControlCommand -ControlPort $ControlPort -Command 'GETINFO status/bootstrap-phase')
    $raw = ($response -join ' ')
    $progress = 0
    $tag = ''
    $summary = ''
    if ($raw -match 'PROGRESS=(\d+)') { $progress = [int]$Matches[1] }
    if ($raw -match 'TAG=([^\s]+)') { $tag = $Matches[1] }
    if ($raw -match 'SUMMARY="([^"]*)"') { $summary = $Matches[1] }
    return [pscustomobject]@{
        Progress = $progress
        Tag = $tag
        Summary = $summary
        Raw = $raw
    }
}

function Get-MultihopTorCircuitCount {
    param(
        [Parameter(Mandatory = $true)][int]$ControlPort
    )
    $response = @(Invoke-MultihopTorControlCommand -ControlPort $ControlPort -Command 'GETINFO circuit-status')
    return @($response | Where-Object { $_ -match '^\d+\s+BUILT\b' }).Count
}

function Start-MultihopTorUpstreamRelay {
    param(
        [Parameter(Mandatory = $true)][string]$UpstreamIPv4,
        [Parameter(Mandatory = $true)][int]$UpstreamInterfaceIndex,
        [Parameter(Mandatory = $true)][string]$UpstreamInterfaceAlias
    )
    if ($script:TorUpstreamRelay) { throw 'Tor üst aktarımı zaten çalışıyor; önce Tor bağlantısını durdurun.' }
    $random = [Security.Cryptography.RandomNumberGenerator]::Create()
    $bytes = New-Object byte[] 32
    try { $random.GetBytes($bytes) } finally { $random.Dispose() }
    $script:TorRelayPassword = [BitConverter]::ToString($bytes).Replace('-', '')
    $relay = [MultihopPinnedSocksRelay]::new($UpstreamIPv4, $UpstreamInterfaceIndex, $UpstreamInterfaceAlias, $script:TorRelayPassword)
    $script:TorUpstreamRelay = $relay
    return "Tor üst aktarımı sabitlendi: 127.0.0.1:$($relay.LocalPort) -> $UpstreamIPv4 ($UpstreamInterfaceAlias / arayüz $UpstreamInterfaceIndex)"
}

function Stop-MultihopTorUpstreamRelay {
    $script:TorRelayPassword = $null
    if ($script:TorUpstreamRelay) {
        try { $script:TorUpstreamRelay.Dispose() } catch { }
        $script:TorUpstreamRelay = $null
    }
}

function Get-MultihopTorUpstreamRelayStatus {
    if (-not $script:TorUpstreamRelay) { return $null }
    $r = $script:TorUpstreamRelay
    $upLuid = if ($r.PSObject.Properties.Name -contains 'UpstreamInterfaceLuid') { [uint64]$r.UpstreamInterfaceLuid } else { [uint64]0 }
    $boundLuid = if ($r.PSObject.Properties.Name -contains 'BoundInterfaceLuid') { [uint64]$r.BoundInterfaceLuid } else { $upLuid }
    return [pscustomobject]@{
        IsRunning = $r.IsRunning
        UpstreamAddress = $r.UpstreamAddress
        UpstreamInterfaceIndex = $r.UpstreamInterfaceIndex
        UpstreamInterfaceLuid = $upLuid
        BoundInterfaceLuid = $boundLuid
        UpstreamInterfaceAlias = $r.UpstreamInterfaceAlias
        BoundInterfaceIndex = $r.BoundInterfaceIndex
        LocalPort = $r.LocalPort
        ActiveConnections = $r.ActiveConnections
        TotalConnections = $r.TotalConnections
        RejectedConnections = $r.RejectedConnections
        SentBytes = $r.SentBytes
        ReceivedBytes = $r.ReceivedBytes
        LastError = $r.LastError
    }
}

function Assert-MultihopTorFullTunnelRoutes {
    param([string]$InterfaceAlias = 'TorTun')
    $routes = @(Get-NetRoute -AddressFamily IPv4 -InterfaceAlias $InterfaceAlias -PolicyStore ActiveStore -ErrorAction Stop)
    if ($routes.Count -eq 0) {
        throw "Tor tam tünel rotası bulunamadı: $InterfaceAlias."
    }
    # sing-box splits 0.0.0.0/0 minus 127.0.0.0/8 and 224.0.0.0/3 into exact CIDR ranges
    # (all >= /2 so they beat WireGuard /1 routes). Verify effective kernel routing across
    # all four unicast IPv4 quarters plus Tor's 10.192.0.0/10 .onion automap range.
    foreach ($probe in @('1.1.1.1', '10.192.0.1', '80.80.80.80', '151.101.1.1', '208.67.222.222')) {
        $resolved = Get-MultihopRouteForRemoteIPv4 -RemoteIPv4Address $probe
        if ($resolved.InterfaceAlias -ne $InterfaceAlias) {
            throw "Tor tam tünel rotası eksik: $probe -> $($resolved.InterfaceAlias) (beklenen: $InterfaceAlias)."
        }
    }
    return "Tor tam tünel rotaları doğrulandı ($($routes.Count) aktif rota -> $InterfaceAlias)."
}

function Wait-MultihopTorTunInterface {
    param([string]$InterfaceAlias = 'TorTun', [int]$TimeoutSeconds = 25)
    $deadline = [DateTime]::UtcNow.AddSeconds($TimeoutSeconds)
    $lastReason = "$InterfaceAlias IPv4 (172.19.0.1) adresi henüz atanmadı."
    while ([DateTime]::UtcNow -lt $deadline) {
        Assert-MultihopConnectionNotCancelled
        if ($script:TorTunProcess -and $script:TorTunProcess.HasExited) {
            $logTail = ''
            $logPath = Join-Path (Get-MultihopTorDirectory) 'sing-box.log'
            if (Test-Path -LiteralPath $logPath -PathType Leaf) {
                $logTail = ((Get-Content -LiteralPath $logPath -Tail 8 -ErrorAction SilentlyContinue) -join ' ')
            }
            throw "Tor TUN motoru (sing-box) beklenmedik şekilde kapandı (kod $($script:TorTunProcess.ExitCode)). $logTail"
        }
        try {
            $addr = @(Get-NetIPAddress -InterfaceAlias $InterfaceAlias -AddressFamily IPv4 -ErrorAction SilentlyContinue |
                Where-Object { $_.IPAddress -eq '172.19.0.1' })
            if ($addr.Count -gt 0) {
                Assert-MultihopTorFullTunnelRoutes -InterfaceAlias $InterfaceAlias | Out-Null
                return $true
            }
            $lastReason = "$InterfaceAlias IPv4 (172.19.0.1) adresi henüz atanmadı."
        }
        catch {
            $lastReason = $_.Exception.Message
        }
        if ($script:ConnectionCancelSignal) { [void]$script:ConnectionCancelSignal.Wait(300) }
        else { Start-Sleep -Milliseconds 300 }
    }
    $logTail = ''
    $logPath = Join-Path (Get-MultihopTorDirectory) 'sing-box.log'
    if (Test-Path -LiteralPath $logPath -PathType Leaf) {
        $logTail = ((Get-Content -LiteralPath $logPath -Tail 6 -ErrorAction SilentlyContinue) -join ' ')
    }
    throw "$InterfaceAlias sanal arayüzü $TimeoutSeconds saniyede hazır olmadı: $lastReason $logTail".Trim()
}

function Enable-MultihopTorDnsOverride {
    param(
        [Parameter(Mandatory = $true)][ValidateSet('TorOnly', 'MultihopTor')][string]$Mode,
        [string]$TorInterfaceAlias = 'TorTun',
        [string]$TorDnsServer = '172.19.0.2'
    )
    Set-DnsClientServerAddress -InterfaceAlias $TorInterfaceAlias -ServerAddresses @($TorDnsServer) -ErrorAction Stop
    $runtimeDir = Join-Path $script:MultihopDataRoot 'runtime'
    if ($Mode -eq 'TorOnly') {
        $dnsStatePath = Join-Path $runtimeDir 'dns-leak-protection-state.json'
        return (Enable-MultihopDnsLeakProtection -StatePath $dnsStatePath -ExitInterfaceAlias $TorInterfaceAlias -DnsServers @($TorDnsServer))
    }
    # MultihopTor: preserve the original physical DNS journal untouched; record a reversible Tor layer override.
    $overridePath = Join-Path (Get-MultihopTorDirectory) 'dns-override-state.json'
    $excluded = @($TorInterfaceAlias, 'Main', 'Middle')
    $entries = @(Get-DnsClientServerAddress -ErrorAction Stop |
        Where-Object {
            $alias = [string]$_.InterfaceAlias
            $_.ServerAddresses -and $_.ServerAddresses.Count -gt 0 -and
            -not ($excluded | Where-Object { [string]::Equals([string]$_, $alias, [StringComparison]::OrdinalIgnoreCase) })
        } |
        Group-Object InterfaceAlias |
        ForEach-Object {
            $servers = @($_.Group | ForEach-Object { $_.ServerAddresses } | Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_) } | Select-Object -Unique)
            [pscustomobject]@{ InterfaceAlias = [string]$_.Name; ServerAddresses = @($servers) }
        })
    if ($entries.Count -gt 0) {
        $json = ([pscustomobject]@{ TorDnsServer = $TorDnsServer; Entries = @($entries) } | ConvertTo-Json -Depth 5)
        Write-MultihopAtomicBytes -Path $overridePath -Bytes ([Text.UTF8Encoding]::new($false).GetBytes($json))
        foreach ($entry in $entries) {
            Set-DnsClientServerAddress -InterfaceAlias ([string]$entry.InterfaceAlias) -ServerAddresses @($TorDnsServer) -ErrorAction Stop
        }
    }
    return "Tor DNS yönlendirmesi aktif edildi ($TorDnsServer)."
}

function Disable-MultihopTorDnsOverride {
    param(
        [switch]$DisableBaseDnsProtection,
        [switch]$IgnoreMissing
    )
    $overridePath = Join-Path (Get-MultihopTorDirectory) 'dns-override-state.json'
    if (Test-Path -LiteralPath $overridePath -PathType Leaf) {
        $state = Get-Content -LiteralPath $overridePath -Raw -ErrorAction Stop | ConvertFrom-Json
        foreach ($entry in @($state.Entries)) {
            $servers = @($entry.ServerAddresses | Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_) })
            try {
                if ($servers.Count -gt 0) {
                    Set-DnsClientServerAddress -InterfaceAlias ([string]$entry.InterfaceAlias) -ServerAddresses $servers -ErrorAction Stop
                }
                else {
                    Set-DnsClientServerAddress -InterfaceAlias ([string]$entry.InterfaceAlias) -ResetServerAddresses -ErrorAction Stop
                }
            }
            catch {
                if (-not $IgnoreMissing) {
                    $adapterExists = @(Get-NetAdapter -Name ([string]$entry.InterfaceAlias) -ErrorAction SilentlyContinue).Count -gt 0
                    if ($adapterExists) { throw }
                }
            }
        }
        Remove-Item -LiteralPath $overridePath -Force -ErrorAction Stop
    }
    if ($DisableBaseDnsProtection) {
        $dnsStatePath = Join-Path $script:MultihopDataRoot 'runtime\dns-leak-protection-state.json'
        if (Test-Path -LiteralPath $dnsStatePath -PathType Leaf) {
            return (Disable-MultihopDnsLeakProtection -StatePath $dnsStatePath)
        }
    }
    return 'Tor DNS ayarları geri yüklendi.'
}

function Start-MultihopTorProcess {
    param([Parameter(Mandatory = $true)][string]$TorExePath, [Parameter(Mandatory = $true)][string]$TorrcPath)
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $TorExePath
    # Keep the per-launch password out of torrc, logs and the command line.
    if ($script:TorRelayPassword -cnotmatch '^[A-F0-9]{64}$' -or -not $script:TorRelayPassword) { throw 'Tor aktarım parolası eksik.' }
    $config = [IO.File]::ReadAllText($TorrcPath) + "`r`nSocks5ProxyUsername multihop`r`nSocks5ProxyPassword $script:TorRelayPassword`r`n"
    $script:TorRelayPassword = $null
    $psi.Arguments = '-f -'
    $psi.RedirectStandardInput = $true
    $psi.WorkingDirectory = Split-Path -Parent $TorExePath
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $proc = [System.Diagnostics.Process]::Start($psi)
    if (-not $proc) { throw 'tor.exe başlatılamadı.' }
    $script:TorProcess = $proc
    $inputBytes = [Text.Encoding]::UTF8.GetBytes($config)
    try { $proc.StandardInput.BaseStream.Write($inputBytes, 0, $inputBytes.Length) }
    finally { $proc.StandardInput.Close() }
    return $proc
}

function Start-MultihopTorTunProcess {
    param([Parameter(Mandatory = $true)][string]$SingBoxExePath, [Parameter(Mandatory = $true)][string]$ConfigPath)
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $SingBoxExePath
    $psi.Arguments = "run -c `"$ConfigPath`""
    $psi.WorkingDirectory = Split-Path -Parent $SingBoxExePath
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $proc = [System.Diagnostics.Process]::Start($psi)
    if (-not $proc) { throw 'sing-box.exe (Tor TUN) başlatılamadı.' }
    $script:TorTunProcess = $proc
    return $proc
}

function Wait-MultihopTorBootstrap {
    param(
        [Parameter(Mandatory = $true)][int]$ControlPort,
        [int]$TimeoutSeconds = 90
    )
    $deadline = [DateTime]::UtcNow.AddSeconds($TimeoutSeconds)
    $lastLoggedPercent = -1
    while ([DateTime]::UtcNow -lt $deadline) {
        Assert-MultihopConnectionNotCancelled
        if ($script:TorProcess -and $script:TorProcess.HasExited) {
            $logTail = ''
            $logPath = Join-Path (Get-MultihopTorDirectory) 'tor.log'
            if (Test-Path -LiteralPath $logPath -PathType Leaf) {
                $logTail = ((Get-Content -LiteralPath $logPath -Tail 8 -ErrorAction SilentlyContinue) -join ' ')
            }
            throw "tor.exe beklenmedik şekilde kapandı (kod $($script:TorProcess.ExitCode)). $logTail"
        }
        if ($script:TorControlSecret) {
            try {
                $boot = Get-MultihopTorBootstrapStatus -ControlPort $ControlPort
                if ($boot.Progress -ne $lastLoggedPercent) {
                    $lastLoggedPercent = $boot.Progress
                    $script:TorBootstrapPercent = $boot.Progress
                    Add-MultihopLog "Tor başlatılıyor (%$($boot.Progress) - $($boot.Summary))..."
                }
                if ($boot.Progress -ge 100) {
                    return $boot
                }
            }
            catch { }
        }
        if ($script:ConnectionCancelSignal) { [void]$script:ConnectionCancelSignal.Wait(500) }
        else { Start-Sleep -Milliseconds 500 }
    }
    throw "Tor $TimeoutSeconds saniye içinde ağa bağlanamadı (son ilerleme: %$lastLoggedPercent). Doğrudan bağlantı engelliyse Multihop üzerinden veya köprü (Bridge) ile deneyin."
}

function Stop-MultihopTorProcesses {
    $errors = New-Object System.Collections.Generic.List[string]
    $statePath = Get-MultihopTorStatePath
    $savedState = $null
    if (Test-Path -LiteralPath $statePath -PathType Leaf) {
        try { $savedState = Get-Content -LiteralPath $statePath -Raw -ErrorAction Stop | ConvertFrom-Json } catch { }
    }

    # 1. Stop sing-box (TorTun) first so system traffic stops entering Tor.
    if ($script:TorTunProcess) {
        try {
            if (-not $script:TorTunProcess.HasExited) {
                $script:TorTunProcess.Kill()
                if (-not $script:TorTunProcess.WaitForExit(5000)) { throw 'Süreç zamanında durmadı.' }
            }
        }
        catch { $errors.Add("sing-box durdurulamadı: $($_.Exception.Message)") }
        finally {
            if ($script:TorTunProcess.HasExited) {
                try { $script:TorTunProcess.Dispose() } catch { }
                $script:TorTunProcess = $null
            }
        }
    }
    elseif ($savedState -and $savedState.SingBoxPid) {
        try {
            $orphan = Get-Process -Id ([int]$savedState.SingBoxPid) -ErrorAction SilentlyContinue
            if ($orphan -and $orphan.ProcessName -eq 'sing-box') {
                $orphan.Kill()
                if (-not $orphan.WaitForExit(5000)) { throw 'Süreç zamanında durmadı.' }
            }
        }
        catch { $errors.Add("Kalan sing-box süreci durdurulamadı: $($_.Exception.Message)") }
    }

    # Wait briefly for WinTun adapter TorTun to disappear.
    $tunDeadline = [DateTime]::UtcNow.AddSeconds(5)
    while ([DateTime]::UtcNow -lt $tunDeadline) {
        $adapter = @(Get-NetIPAddress -InterfaceAlias 'TorTun' -AddressFamily IPv4 -ErrorAction SilentlyContinue)
        if ($adapter.Count -eq 0) { break }
        Start-Sleep -Milliseconds 200
    }

    # 2. Gracefully shut down tor.exe via ControlPort, then Kill if needed.
    $controlPort = if ($script:TorRuntimeInfo) { [int]$script:TorRuntimeInfo.ControlPort } elseif ($savedState -and $savedState.ControlPort) { [int]$savedState.ControlPort } else { 0 }
    if ($controlPort -gt 0 -and $script:TorControlSecret) {
        try { Invoke-MultihopTorControlCommand -ControlPort $controlPort -Command 'SIGNAL SHUTDOWN' -TimeoutMilliseconds 1500 | Out-Null } catch { }
    }
    if ($script:TorProcess) {
        try {
            if (-not $script:TorProcess.HasExited) {
                if (-not $script:TorProcess.WaitForExit(2500)) {
                    $script:TorProcess.Kill()
                    if (-not $script:TorProcess.WaitForExit(4000)) { throw 'Süreç zamanında durmadı.' }
                }
            }
        }
        catch { $errors.Add("tor.exe durdurulamadı: $($_.Exception.Message)") }
        finally {
            if ($script:TorProcess.HasExited) {
                try { $script:TorProcess.Dispose() } catch { }
                $script:TorProcess = $null
            }
        }
    }
    elseif ($savedState -and $savedState.TorPid) {
        try {
            $orphanTor = Get-Process -Id ([int]$savedState.TorPid) -ErrorAction SilentlyContinue
            if ($orphanTor -and $orphanTor.ProcessName -eq 'tor') {
                if (-not $orphanTor.WaitForExit(2000)) {
                    $orphanTor.Kill()
                    if (-not $orphanTor.WaitForExit(4000)) { throw 'Süreç zamanında durmadı.' }
                }
            }
        }
        catch { $errors.Add("Kalan tor.exe süreci durdurulamadı: $($_.Exception.Message)") }
    }

    # 3. Dispose pinned upstream TCP SOCKS5 relay.
    Stop-MultihopTorUpstreamRelay
    Clear-MultihopTorControlSecret
    $script:TorRuntimeInfo = $null
    $script:TorBootstrapPercent = 0
    if ($errors.Count -gt 0) { throw ($errors -join '; ') }
}

function Stop-MultihopTorTransportLockdown {
    try { Stop-MultihopTorProcesses } catch { }
}

function Remove-MultihopTorTransientFiles {
    $torDir = Get-MultihopTorDirectory
    if (-not (Test-Path -LiteralPath $torDir -PathType Container)) { return }
    foreach ($name in @('tor-state.json', 'torrc', 'sing-box.json', 'control_auth_cookie', 'dns-override-state.json')) {
        $path = Join-Path $torDir $name
        if (Test-Path -LiteralPath $path -PathType Leaf) {
            Remove-Item -LiteralPath $path -Force -ErrorAction SilentlyContinue
        }
    }
}

function Get-MultihopTorExitResponse {
    param([switch]$OrdinaryApp)
    if ($OrdinaryApp) {
        $result = Invoke-MultihopNativeCommand -FilePath (Join-Path ([Environment]::SystemDirectory) 'curl.exe') -Arguments @(
            '-q', '--silent', '--fail', '--ipv4', '--noproxy', '*', '--max-time', '25',
            'https://check.torproject.org/api/ip'
        ) -TimeoutSeconds 29
        if ($result.ExitCode -ne 0) { throw "Tor çıkışı ölçülemedi (curl kodu $($result.ExitCode))." }
        return ($result.Output | ConvertFrom-Json -ErrorAction Stop)
    }
    [MultihopPinnedSocksRelay]::CheckTorExit() | ConvertFrom-Json -ErrorAction Stop
}

function Test-MultihopTorConnectivity {
    param([switch]$OrdinaryApp)
    $script:LastTorConnectivityCheck = [pscustomobject]@{
        CheckedAt = Get-Date
        IsTor = $false
        ExitIPv4 = 'Ölçülemedi'
        RouteVerified = $false
    }
    $r1 = Get-MultihopRouteForRemoteIPv4 -RemoteIPv4Address '1.1.1.1'
    $r2 = Get-MultihopRouteForRemoteIPv4 -RemoteIPv4Address '208.67.222.222'
    if ($r1.InterfaceAlias -ne 'TorTun' -or $r2.InterfaceAlias -ne 'TorTun') {
        throw "Sistem trafiği TorTun üzerinden yönlenmiyor: 1.1.1.1 -> $($r1.InterfaceAlias); 208.67.222.222 -> $($r2.InterfaceAlias)"
    }
    $script:LastTorConnectivityCheck.RouteVerified = $true
    Add-MultihopLog 'Tor bağlantısı check.torproject.org üzerinden doğrulanıyor (sistem geneli tünel)...'
    $response = $null
    $lastErr = $null
    for ($attempt = 1; $attempt -le 2; $attempt++) {
        Assert-MultihopConnectionNotCancelled
        try {
            $response = Get-MultihopTorExitResponse -OrdinaryApp:$OrdinaryApp
            if ($response -and $null -ne $response.IsTor) { break }
        }
        catch {
            $lastErr = $_.Exception.Message
            if ($attempt -lt 2) {
                Add-MultihopLog "Tor doğrulama denemesi $attempt başarısız ($lastErr); tekrar deneniyor..."
                Wait-MultihopConnectionDelay -Seconds 2
            }
        }
    }
    if (-not $response -or $null -eq $response.IsTor) {
        if ($lastErr) { throw "Tor doğrulama isteği başarısız: $lastErr" }
        throw 'Tor doğrulama API yanıtı geçersiz.'
    }
    $isTor = $response.IsTor -is [bool] -and $response.IsTor
    $exitIp = ([string]$response.IP).Trim()
    if (-not $exitIp -or -not (Test-MultihopIPv4Address $exitIp)) { throw 'Tor çıkış IPv4 yanıtı geçersiz.' }
    $script:LastTorConnectivityCheck.IsTor = $isTor
    $script:LastTorConnectivityCheck.ExitIPv4 = $exitIp
    if (-not $isTor) {
        throw "Trafik Tor çıkış düğümünden geçmedi! Görünen IP: $exitIp"
    }
    Add-MultihopLog "Tor doğrulaması başarılı: IsTor=True, Tor çıkış IPv4=$exitIp"
    return $script:LastTorConnectivityCheck
}

function Start-MultihopTor {
    param(
        [switch]$SkipConfirmation,
        [switch]$InternalChained
    )
    if ($script:ConnectionOperation -and -not $InternalChained) { return }
    if (Test-MultihopTorActive) {
        Refresh-MultihopMainWindow
        Show-MultihopNotification -Title 'Tor' -Message 'Tor zaten aktif veya önceki Tor oturumu temizlenmemiş.' -Icon 'Warning'
        return
    }

    $ownOperation = -not $InternalChained
    if ($ownOperation) {
        $script:ConnectionOperation = 'Tor başlatılıyor...'
        $script:LastConnectionError = $null
        $script:TorBootstrapPercent = 0
        Refresh-MultihopMainWindow
    }
    $script:LastTorConnectivityCheck = $null

    $runtimeDir = Join-Path $script:MultihopDataRoot 'runtime'
    $killSwitchStatePath = Join-Path $runtimeDir 'kill-switch-state.json'
    $torDir = Get-MultihopTorDirectory
    $torStatePath = Get-MultihopTorStatePath
    $mode = ''
    $upstreamAlias = ''
    $upstreamIPv4 = ''
    $upstreamIndex = 0
    $exitName = Get-WireGuardTunnelName -ConfigPath $script:settings['RuntimeExitConfigPath']
    $killSwitchCreated = $false
    $ipv6Created = $false
    $upstreamFirewallApplied = $false
    $torTunFirewallApplied = $false
    $dnsOverrideApplied = $false
    $torComplete = $false
    $cancelled = $false

    try {
        Add-MultihopLog 'Tor tam tünel başlatılıyor...'
        Assert-MultihopConnectionNotCancelled
        if (-not (Test-MultihopAdministrator)) {
            throw 'Tor tam tüneli için yönetici (Administrator) yetkisi gereklidir.'
        }
        $prereq = Test-MultihopTorPrerequisites
        if (-not $prereq.Ready) {
            throw "Tor gereksinimleri eksik: $($prereq.MissingReason)"
        }
        if (-not (Test-MultihopTorExitNodes -ExitNodes $script:settings['TorExitNodes'])) {
            throw 'Geçersiz Tor çıkış ülkesi biçimi. Örnek: {nl} veya {nl},{de}'
        }
        $null = Format-MultihopTorBridges -Bridges $script:settings['TorBridges']

        $mainInstalled = Test-WireGuardTunnelInstalled -ConfigPath $script:settings['RuntimeMainConfigPath']
        $middleInstalled = Test-WireGuardTunnelInstalled -ConfigPath $script:settings['RuntimeMiddleConfigPath']
        $exitInstalled = Test-WireGuardTunnelInstalled -ConfigPath $script:settings['RuntimeExitConfigPath']
        $dnsMainInstalled = Test-WireGuardTunnelInstalled -ConfigPath (Join-Path $runtimeDir 'Main.dns.conf')
        $hasKillSwitch = (Test-Path -LiteralPath $killSwitchStatePath -PathType Leaf) -or (Test-Path -LiteralPath "$killSwitchStatePath.recovery" -PathType Leaf)

        if ($mainInstalled -and $exitInstalled -and $hasKillSwitch -and
            (Test-WireGuardTunnelRunning -ConfigPath $script:settings['RuntimeMainConfigPath']) -and
            (Test-WireGuardTunnelRunning -ConfigPath $script:settings['RuntimeExitConfigPath'])) {
            $mode = 'MultihopTor'
            $upstreamAlias = $exitName
            $addr = Get-NetIPAddress -InterfaceAlias $exitName -AddressFamily IPv4 -ErrorAction Stop |
                Where-Object { $_.AddressState -eq 'Preferred' -and -not $_.SkipAsSource } | Select-Object -First 1
            if (-not $addr -or -not (Test-MultihopIPv4Address $addr.IPAddress)) {
                throw "Exit ($exitName) arayüzünde kullanılabilir IPv4 adresi bulunamadı."
            }
            $upstreamIPv4 = [string]$addr.IPAddress
            $upstreamIndex = [int]$addr.InterfaceIndex
        }
        elseif (-not $mainInstalled -and -not $middleInstalled -and -not $exitInstalled -and -not $dnsMainInstalled -and -not $hasKillSwitch) {
            $mode = 'TorOnly'
            $physRoute = Get-MultihopBestPhysicalIPv4DefaultRoute
            $upstreamAlias = [string]$physRoute.InterfaceAlias
            $upstreamIndex = [int]$physRoute.InterfaceIndex
            $addr = Get-NetIPAddress -InterfaceIndex $upstreamIndex -AddressFamily IPv4 -ErrorAction Stop |
                Where-Object { $_.AddressState -eq 'Preferred' -and -not $_.SkipAsSource } | Select-Object -First 1
            if (-not $addr -or -not (Test-MultihopIPv4Address $addr.IPAddress)) {
                throw "Fiziksel arayüzde ($upstreamAlias) kullanılabilir IPv4 adresi bulunamadı."
            }
            $upstreamIPv4 = [string]$addr.IPAddress
        }
        else {
            throw 'Kısmi WireGuard tüneli veya kurtarma bekleyen kill switch kaydı mevcut. Önce Bağlantıyı Kes kullanın.'
        }

        Get-MultihopTorRelayProgram | Out-Null
        if (-not $SkipConfirmation) {
            $modeText = if ($mode -eq 'MultihopTor') {
                'Multihop + Tor modu başlatılacak. Tüm sistem TCP ve DNS trafiği Exit tüneli üzerinden Tor ağına zorlanacak; doğrudan Exit çıkışı, UDP ve IPv6 engellenecek.'
            } else {
                'Bağımsız Tor modu başlatılacak. Kill switch açılacak; tüm sistem TCP ve DNS trafiği Tor ağına zorlanacak, LAN, UDP ve IPv6 engellenecek.'
            }
            $answer = Show-MultihopMessage "$modeText Devam edilsin mi?" 'Tor Tam Tünel' 'YesNo' 'Question'
            if ($answer -ne [System.Windows.Forms.DialogResult]::Yes) {
                Add-MultihopLog 'Tor başlatma kullanıcı tarafından iptal edildi.'
                return
            }
        }

        Assert-MultihopConnectionNotCancelled
        Add-MultihopLog "Tor modu: $mode (üst arayüz: $upstreamAlias / $upstreamIPv4)"

        # 1. Start pinned upstream TCP SOCKS5 relay so Tor never loops through TorTun.
        Add-MultihopLog (Start-MultihopTorUpstreamRelay -UpstreamIPv4 $upstreamIPv4 -UpstreamInterfaceIndex $upstreamIndex -UpstreamInterfaceAlias $upstreamAlias)

        # 2. Enforce Kill Switch / tighten firewall BEFORE starting tor.exe.
        if ($mode -eq 'TorOnly') {
            $guardSession = [guid]::NewGuid()
            Add-MultihopLog (Enable-MultihopTorKillSwitch -UpstreamInterfaceAlias $upstreamAlias -UpstreamIPv4Address $upstreamIPv4 `
                -StatePath $killSwitchStatePath -SessionId $guardSession -UpstreamInterfaceIndex $upstreamIndex -UpstreamNextHop ([string]$physRoute.NextHop))
            $killSwitchCreated = $true
            Add-MultihopLog (Enable-MultihopIPv6LeakBlock)
            $ipv6Created = $true
        }
        else {
            Add-MultihopLog (Enable-MultihopTorUpstreamFirewall -StatePath $killSwitchStatePath -UpstreamInterfaceAlias $upstreamAlias `
                -UpstreamIPv4Address $upstreamIPv4 -RevokeDirectExitTunnel -UpstreamInterfaceIndex $upstreamIndex)
            $upstreamFirewallApplied = $true
        }
        Assert-MultihopConnectionNotCancelled

        # 3. Allocate free local ports and generate torrc + sing-box config.
        $socksPort = Get-MultihopFreeLoopbackPort -Protocol TCP
        $controlPort = Get-MultihopFreeLoopbackPort -Protocol TCP
        while ($controlPort -eq $socksPort) { $controlPort = Get-MultihopFreeLoopbackPort -Protocol TCP }
        $dnsPort = Get-MultihopFreeLoopbackPort -Protocol UDP

        Set-MultihopPrivatePathAccess -Path $torDir -Directory
        $torDataDir = Join-Path $torDir 'data'
        $torrcPath = Join-Path $torDir 'torrc'
        $cookiePath = Join-Path $torDir 'control_auth_cookie'
        $torLogPath = Join-Path $torDir 'tor.log'
        $singBoxConfigPath = Join-Path $torDir 'sing-box.json'
        $singBoxLogPath = Join-Path $torDir 'sing-box.log'
        if (Test-Path -LiteralPath $cookiePath -PathType Leaf) { Remove-Item -LiteralPath $cookiePath -Force -ErrorAction SilentlyContinue }

        New-MultihopTorConfig -ConfigPath $torrcPath -DataDirectory $torDataDir -LogFile $torLogPath `
            -TorExePath $script:settings['TorExe'] -SocksPort $socksPort -DnsPort $dnsPort -ControlPort $controlPort `
            -UpstreamProxyPort $script:TorUpstreamRelay.LocalPort -ExitNodes $script:settings['TorExitNodes'] -Bridges $script:settings['TorBridges'] | Out-Null

        $effectiveMtu = [int]$script:settings['TorMtu']
        if ($mode -eq 'MultihopTor') {
            $exitMtu = if ($script:LastConnectivityCheck.ExitMtu) { [int]$script:LastConnectivityCheck.ExitMtu }
                else { [int]$script:settings.ExitMtu }
            $effectiveMtu = [math]::Max(576, [math]::Min($effectiveMtu, $exitMtu))
        }
        New-MultihopTorSingBoxConfig -ConfigPath $singBoxConfigPath -LogFile $singBoxLogPath -TorSocksPort $socksPort -TorDnsPort $dnsPort -Mtu $effectiveMtu | Out-Null

        # 4. Launch tor.exe and wait for 100% bootstrap.
        Add-MultihopLog 'Tor süreci başlatılıyor ve devre kuruluyor...'
        $torProc = Start-MultihopTorProcess -TorExePath $script:settings['TorExe'] -TorrcPath $torrcPath
        $stateObj = [pscustomobject]@{
            Mode = $mode; UpstreamAlias = $upstreamAlias; UpstreamIPv4 = $upstreamIPv4; UpstreamIndex = $upstreamIndex
            TorPid = $torProc.Id; SingBoxPid = 0; SocksPort = $socksPort; DnsPort = $dnsPort; ControlPort = $controlPort
            StartedAt = (Get-Date).ToString('o')
        }
        Write-MultihopAtomicBytes -Path $torStatePath -Bytes ([Text.UTF8Encoding]::new($false).GetBytes(($stateObj | ConvertTo-Json -Depth 4)))
        $script:TorRuntimeInfo = $stateObj

        $boot = Wait-MultihopTorBootstrap -ControlPort $controlPort -TimeoutSeconds 90
        Add-MultihopLog "Tor ağına bağlanıldı (%$($boot.Progress)). TorTun tam tüneli başlatılıyor..."
        Assert-MultihopConnectionNotCancelled

        # 5. Launch sing-box (WinTun) to route 100% of IPv4 TCP + DNS through Tor.
        $tunProc = Start-MultihopTorTunProcess -SingBoxExePath $script:settings['TorTunExe'] -ConfigPath $singBoxConfigPath
        $stateObj.SingBoxPid = $tunProc.Id
        Write-MultihopAtomicBytes -Path $torStatePath -Bytes ([Text.UTF8Encoding]::new($false).GetBytes(($stateObj | ConvertTo-Json -Depth 4)))

        Wait-MultihopTorTunInterface -InterfaceAlias 'TorTun' -TimeoutSeconds 25 | Out-Null
        Assert-MultihopConnectionNotCancelled

        # 6. Lock DNS to TorTun (172.19.0.2 -> sing-box hijack -> Tor DNSPort) and allow TorTun TCP+DNS in Firewall.
        Add-MultihopLog (Enable-MultihopTorDnsOverride -Mode $mode -TorInterfaceAlias 'TorTun' -TorDnsServer '172.19.0.2')
        $dnsOverrideApplied = $true
        $torTunFirewallApplied = $true
        Add-MultihopLog (Add-MultihopTorTunnelPermissions -StatePath $killSwitchStatePath -TorInterfaceAlias 'TorTun')

        try { Clear-DnsClientCache } catch { }
        Assert-MultihopConnectionNotCancelled

        # 7. Verify end-to-end OS traffic genuinely exits via Tor.
        $check = Test-MultihopTorConnectivity
        Assert-MultihopConnectionNotCancelled

        $torStatus = Get-MultihopTorStatus
        if (-not $torStatus.Verified) {
            throw "Tor tam tüneli doğrulanamadı. $($torStatus.Details)"
        }
        $torComplete = $true
        Add-MultihopLog $torStatus.Summary
        if ($ownOperation) {
            Show-MultihopNotification -Title 'Tor Aktif' -Message "$($torStatus.Summary) (Çıkış: $($check.ExitIPv4))" -Icon 'Info'
        }
    }
    catch {
        $cancelled = $_.Exception -is [OperationCanceledException]
        $errorMessage = $_.Exception.Message
        Add-MultihopLog "Tor başlatma hatası: $errorMessage"

        $stopFailed = $false
        try { Stop-MultihopTorProcesses } catch {
            $stopFailed = $true
            Add-MultihopLog "Tor süreç temizliği hatası: $($_.Exception.Message)"
        }
        if ($dnsOverrideApplied -and -not $torComplete) {
            try { Disable-MultihopTorDnsOverride -DisableBaseDnsProtection:($mode -eq 'TorOnly') -IgnoreMissing | Out-Null }
            catch { Add-MultihopLog "Tor DNS geri alma hatası: $($_.Exception.Message)" }
        }
        if ($stopFailed -or ($torTunFirewallApplied -and -not $cancelled)) {
            try {
                Enable-MultihopKillSwitchLockdown -StatePath $killSwitchStatePath
                $errorMessage += "`r`nKill switch korundu. Normal ağa dönmek için Bağlantıyı Kes seçeneğini kullanın."
            }
            catch { $errorMessage += "`r`nKoruma doğrulanamadı: $($_.Exception.Message)" }
        }
        elseif ($mode -eq 'MultihopTor' -and $upstreamFirewallApplied -and -not $InternalChained) {
            try { Remove-MultihopTorFirewallRules -StatePath $killSwitchStatePath -RestoreExitTunnel -ExitInterfaceAlias $exitName | Out-Null }
            catch { Add-MultihopLog "Multihop Exit firewall geri yükleme hatası: $($_.Exception.Message)" }
        }
        elseif ($mode -eq 'TorOnly') {
            if ($killSwitchCreated) {
                try { Disable-MultihopKillSwitch -StatePath $killSwitchStatePath -ExpectedSessionId $guardSession | Out-Null }
                catch { Add-MultihopLog "Tor kill switch geri yükleme hatası: $($_.Exception.Message)" }
            }
            if ($ipv6Created) {
                try { Disable-MultihopIPv6LeakBlock | Out-Null }
                catch { Add-MultihopLog "IPv6 kuralı geri yükleme hatası: $($_.Exception.Message)" }
            }
        }
        try { Clear-DnsClientCache } catch { }
        if (-not $stopFailed) { Remove-MultihopTorTransientFiles }
        $script:LastTorConnectivityCheck = $null

        if ($ownOperation) {
            $script:LastConnectionError = $errorMessage
            Show-MultihopNotification -Title 'Tor Hata' -Message 'Tor başlatılamadı. Ayrıntılar multihop.log dosyasında.' -Icon 'Error'
            if (-not $cancelled) { (Show-MultihopMessage $errorMessage 'Tor Hata' 'OK' 'Error') | Out-Null }
        }
        else {
            throw
        }
    }
    finally {
        if ($ownOperation) {
            $script:ConnectionOperation = $null
            Refresh-MultihopMainWindow
        }
    }
}

function Stop-MultihopTor {
    param(
        [bool]$PreserveMultihop = $true,
        [bool]$RequireConfirmation = $false,
        [bool]$ShowError = $true,
        [switch]$InternalChained
    )
    if ($script:ConnectionOperation -and -not $InternalChained) { return $false }

    $ownOperation = -not $InternalChained
    if ($ownOperation) {
        $script:LastStopCancelled = $false
        $script:LastStopError = $null
    }

    $runtimeDir = Join-Path $script:MultihopDataRoot 'runtime'
    $killSwitchStatePath = Join-Path $runtimeDir 'kill-switch-state.json'
    $torStatePath = Get-MultihopTorStatePath
    $savedState = $null
    if (Test-Path -LiteralPath $torStatePath -PathType Leaf) {
        try { $savedState = Get-Content -LiteralPath $torStatePath -Raw | ConvertFrom-Json } catch { }
    }
    $exitName = Get-WireGuardTunnelName -ConfigPath $script:settings['RuntimeExitConfigPath']
    $wireGuardRunning = (Test-WireGuardTunnelRunning -ConfigPath $script:settings['RuntimeMainConfigPath']) -and
        (Test-WireGuardTunnelRunning -ConfigPath $script:settings['RuntimeExitConfigPath'])
    $wireGuardInstalled = (Test-WireGuardTunnelInstalled -ConfigPath $script:settings['RuntimeMainConfigPath']) -or
        (Test-WireGuardTunnelInstalled -ConfigPath $script:settings['RuntimeMiddleConfigPath']) -or
        (Test-WireGuardTunnelInstalled -ConfigPath $script:settings['RuntimeExitConfigPath']) -or
        (Test-WireGuardTunnelInstalled -ConfigPath (Join-Path $runtimeDir 'Main.dns.conf'))
    # A missing Tor state file cannot authorize release of a WireGuard lockdown.
    $isTorOnly = (-not $wireGuardInstalled) -and ($savedState.Mode -eq 'TorOnly')
    if (-not $wireGuardInstalled -and (Test-MultihopKillSwitchActive $killSwitchStatePath)) {
        $isTorOnly = (Get-MultihopRecoveryState -StatePath $killSwitchStatePath).Mode -eq 'TorOnly'
    }

    if ($RequireConfirmation) {
        $prompt = if ($PreserveMultihop -and $wireGuardRunning) {
            'Tor tam tüneli kapatılacak; mevcut Multihop bağlantısı ve kill switch korunacak. Devam edilsin mi?'
        } else {
            'Tor tam tüneli ve kill switch kapatılacak; normal ağ ayarları geri yüklenecek. Devam edilsin mi?'
        }
        $answer = Show-MultihopMessage $prompt 'Tor Durdur' 'YesNo' 'Question'
        if ($answer -ne [System.Windows.Forms.DialogResult]::Yes) {
            if ($ownOperation) { $script:LastStopCancelled = $true }
            return $false
        }
    }

    if ($ownOperation) {
        $script:ConnectionOperation = 'Tor durduruluyor...'
        Refresh-MultihopMainWindow
    }
    $stopErrors = New-Object System.Collections.Generic.List[string]
    try {
        if (-not (Test-MultihopAdministrator)) {
            throw 'Bu işlem için yönetici yetkisi gereklidir.'
        }
        Add-MultihopLog 'Tor süreçleri ve TorTun arayüzü kapatılıyor...'
        $processStopFailed = $false
        try { Stop-MultihopTorProcesses }
        catch {
            $processStopFailed = $true
            $stopErrors.Add($_.Exception.Message)
            Add-MultihopLog "Tor durdurma hatası: $($_.Exception.Message)"
        }

        if ($processStopFailed) {
            throw (($stopErrors -join "`r`n") + "`r`nTor süreci durdurulamadı; kill switch korundu.")
        }

        if ($PreserveMultihop -and $wireGuardRunning) {
            try { Add-MultihopLog (Remove-MultihopTorFirewallRules -StatePath $killSwitchStatePath -RestoreExitTunnel -ExitInterfaceAlias $exitName) }
            catch { $stopErrors.Add("Tor firewall kuralları kaldırılamadı: $($_.Exception.Message)") }
            try { Add-MultihopLog (Disable-MultihopTorDnsOverride -IgnoreMissing) }
            catch { $stopErrors.Add("Tor DNS ayarları geri yüklenemedi: $($_.Exception.Message)") }
            if ($stopErrors.Count -eq 0 -and $script:LastConnectivityCheck.PublicIPv4 -eq 'Ölçülemedi') {
                Test-MultihopConnectivity -ExitMtu $script:LastConnectivityCheck.ExitMtu
            }
        }
        else {
            try { Add-MultihopLog (Remove-MultihopTorFirewallRules -StatePath $killSwitchStatePath) }
            catch { $stopErrors.Add("Tor firewall kuralları kaldırılamadı: $($_.Exception.Message)") }
            try { Add-MultihopLog (Disable-MultihopTorDnsOverride -DisableBaseDnsProtection:$isTorOnly -IgnoreMissing) }
            catch { $stopErrors.Add("Tor DNS ayarları geri yüklenemedi: $($_.Exception.Message)") }
            if ($isTorOnly) {
                try { Add-MultihopLog (Disable-MultihopIPv6LeakBlock) }
                catch { $stopErrors.Add("IPv6 engeli kaldırılamadı: $($_.Exception.Message)") }
                try { Add-MultihopLog (Disable-MultihopKillSwitch -StatePath $killSwitchStatePath) }
                catch { $stopErrors.Add("Kill switch kaldırılamadı: $($_.Exception.Message)") }
            }
        }

        try { Clear-DnsClientCache } catch { }
        if ($stopErrors.Count -gt 0) { throw ($stopErrors -join "`r`n") }
        Remove-MultihopTorTransientFiles
        $script:LastTorConnectivityCheck = $null
        Add-MultihopLog 'Tor tam tüneli durduruldu.'
        if ($ownOperation) {
            $doneMsg = if ($PreserveMultihop -and $wireGuardRunning) { 'Tor durduruldu; Multihop bağlantısı korunuyor.' } else { 'Tor durduruldu; normal ağ ayarları geri yüklendi.' }
            Show-MultihopNotification -Title 'Tor' -Message $doneMsg -Icon 'Info'
        }
        return $true
    }
    catch {
        if ($ownOperation) { $script:LastStopError = $_.Exception.Message }
        Add-MultihopLog "Tor durdurma hatası: $($_.Exception.Message)"
        if ($ownOperation -and $ShowError) {
            (Show-MultihopMessage $_.Exception.Message 'Tor Durdurma Hatası' 'OK' 'Error') | Out-Null
        }
        if (-not $ownOperation) { throw }
        return $false
    }
    finally {
        if ($ownOperation) {
            $script:ConnectionOperation = $null
            Refresh-MultihopMainWindow
        }
    }
}

function Invoke-MultihopTorNewIdentity {
    if ($script:ConnectionOperation) { return $false }
    if (-not (Test-MultihopTorActive) -or -not $script:TorRuntimeInfo) {
        Show-MultihopMessage 'Yeni kimlik almak için önce Tor bağlantısını aktif edin.' 'Tor Yeni Kimlik' 'OK' 'Warning' | Out-Null
        return $false
    }
    $script:ConnectionOperation = 'Yeni Tor kimliği alınıyor...'
    Refresh-MultihopMainWindow
    try {
        Add-MultihopLog 'Tor yeni devre / kimlik isteniyor (SIGNAL NEWNYM)...'
        Invoke-MultihopTorControlCommand -ControlPort ([int]$script:TorRuntimeInfo.ControlPort) -Command 'SIGNAL NEWNYM' | Out-Null
        try { Clear-DnsClientCache } catch { }
        Wait-MultihopConnectionDelay -Seconds 2
        $check = Test-MultihopTorConnectivity
        Show-MultihopNotification -Title 'Tor Yeni Kimlik' -Message "Yeni Tor çıkış IPv4: $($check.ExitIPv4)" -Icon 'Info'
        return $true
    }
    catch {
        $script:LastConnectionError = $_.Exception.Message
        Add-MultihopLog "Tor yeni kimlik hatası: $($_.Exception.Message)"
        Show-MultihopMessage "Yeni kimlik alınamadı: $($_.Exception.Message)" 'Tor Yeni Kimlik' 'OK' 'Error' | Out-Null
        return $false
    }
    finally {
        $script:ConnectionOperation = $null
        Refresh-MultihopMainWindow
    }
}

function Get-MultihopTorStatus {
    $torStatePath = Get-MultihopTorStatePath
    $hasState = Test-Path -LiteralPath $torStatePath -PathType Leaf
    $torAlive = ($null -ne $script:TorProcess) -and (-not $script:TorProcess.HasExited)
    $tunAlive = ($null -ne $script:TorTunProcess) -and (-not $script:TorTunProcess.HasExited)
    $relayStatus = Get-MultihopTorUpstreamRelayStatus
    $isActive = $torAlive -or $tunAlive -or ($null -ne $relayStatus) -or $hasState

    if (-not $isActive) {
        return [pscustomobject]@{
            IsRunning = $false; Verified = $false; HasState = $false; Mode = 'Idle'
            BootstrapProgress = 0; BootstrapSummary = ''; BuiltCircuits = 0
            UpstreamAlias = ''; UpstreamAddress = ''; SocksPort = 0; DnsPort = 0; ControlPort = 0
            ExitIPv4 = ''; IsTorVerified = $false
            Summary = 'Tor kapalı'
            Details = "Tor durumu: Kapalı`r`nAktif edildiğinde tüm sistem TCP ve DNS trafiği sanal TorTun arayüzü üzerinden Tor ağına yönlendirilir; UDP/QUIC ve IPv6 engellenir, .onion adresleri sistem genelinde çalışır.`r`nMultihop aktifken açılırsa trafik Main → [Middle] → Exit → Tor sırasıyla akar; kapalıyken Bağımsız Tor çalışır."
        }
    }

    $savedState = $script:TorRuntimeInfo
    if (-not $savedState -and $hasState) {
        try { $savedState = Get-Content -LiteralPath $torStatePath -Raw | ConvertFrom-Json } catch { }
    }
    $mode = if ($savedState -and $savedState.Mode) { [string]$savedState.Mode } else { 'TorOnly' }
    $socksPort = if ($savedState) { [int]$savedState.SocksPort } else { 0 }
    $dnsPort = if ($savedState) { [int]$savedState.DnsPort } else { 0 }
    $controlPort = if ($savedState) { [int]$savedState.ControlPort } else { 0 }
    $upstreamAlias = if ($relayStatus) { $relayStatus.UpstreamInterfaceAlias } elseif ($savedState) { [string]$savedState.UpstreamAlias } else { '' }
    $upstreamAddr = if ($relayStatus) { $relayStatus.UpstreamAddress } elseif ($savedState) { [string]$savedState.UpstreamIPv4 } else { '' }

    $lines = New-Object System.Collections.Generic.List[string]
    $modeLabel = if ($mode -eq 'MultihopTor') { 'Multihop + Tor (Exit üzerinden)' } else { "Bağımsız Tor ($upstreamAlias üzerinden)" }
    $lines.Add("Mod: $modeLabel")
    $lines.Add("tor.exe: $(if ($torAlive) { 'Çalışıyor' } else { 'Kapalı' }) | TorTun (sing-box): $(if ($tunAlive) { 'Çalışıyor' } else { 'Kapalı' })")

    $bootstrapProgress = 0
    $bootstrapSummary = ''
    $builtCircuits = 0
    if ($torAlive -and $controlPort -gt 0 -and $script:TorControlSecret) {
        try {
            $boot = Get-MultihopTorBootstrapStatus -ControlPort $controlPort
            $bootstrapProgress = $boot.Progress
            $bootstrapSummary = $boot.Summary
            $builtCircuits = Get-MultihopTorCircuitCount -ControlPort $controlPort
            $lines.Add("Tor Bootstrap: %$bootstrapProgress ($bootstrapSummary) | Hazır devre: $builtCircuits")
        }
        catch {
            $lines.Add("Tor ControlPort okunamadı: $($_.Exception.Message)")
        }
    }

    $relayOk = $false
    if ($relayStatus) {
        $torLuidOk = (-not $relayStatus.UpstreamInterfaceLuid) -or ($relayStatus.BoundInterfaceLuid -eq $relayStatus.UpstreamInterfaceLuid)
        $relayOk = $relayStatus.IsRunning -and ($relayStatus.BoundInterfaceIndex -eq $relayStatus.UpstreamInterfaceIndex) -and $torLuidOk
        $lines.Add("Üst aktarım (Socks5Relay): 127.0.0.1:$($relayStatus.LocalPort) -> $($relayStatus.UpstreamAddress) ($($relayStatus.UpstreamInterfaceAlias) / arayüz $($relayStatus.BoundInterfaceIndex))")
        $lines.Add("  Aktarım RX: $([math]::Round($relayStatus.ReceivedBytes / 1KB, 1)) KB / TX: $([math]::Round($relayStatus.SentBytes / 1KB, 1)) KB | Aktif bağlantı: $($relayStatus.ActiveConnections)")
        if ($relayStatus.LastError) { $lines.Add("  Aktarım hatası: $($relayStatus.LastError)") }
    }

    $routesOk = $false
    if ($tunAlive) {
        try {
            $null = Assert-MultihopTorFullTunnelRoutes -InterfaceAlias 'TorTun'
            $r1 = Get-MultihopRouteForRemoteIPv4 -RemoteIPv4Address '1.1.1.1'
            $r2 = Get-MultihopRouteForRemoteIPv4 -RemoteIPv4Address '208.67.222.222'
            $routesOk = ($r1.InterfaceAlias -eq 'TorTun') -and ($r2.InterfaceAlias -eq 'TorTun')
            $lines.Add("TorTun rotaları: 1.1.1.1 -> $($r1.InterfaceAlias); 208.67.222.222 -> $($r2.InterfaceAlias)")
        }
        catch {
            $lines.Add("TorTun rota hatası: $($_.Exception.Message)")
        }
    }

    $lines.Add("Yerel Tor SOCKS5: 127.0.0.1:$socksPort | DNS: 127.0.0.1:$dnsPort | Control: 127.0.0.1:$controlPort")
    $exitIPv4 = ''
    $isTorVerified = $false
    if ($script:LastTorConnectivityCheck) {
        $chk = $script:LastTorConnectivityCheck
        $exitIPv4 = [string]$chk.ExitIPv4
        $isTorVerified = [bool]$chk.IsTor
        $lines.Add("Son Tor testi ($($chk.CheckedAt.ToString('HH:mm:ss'))): IsTor=$($chk.IsTor) | Tor Çıkış IPv4: $($chk.ExitIPv4)")
    }
    else {
        $lines.Add('Son Tor testi: Bu oturumda doğrulanmadı.')
    }

    $killSwitchPath = Join-Path $script:MultihopDataRoot 'runtime\kill-switch-state.json'
    $protectionOk = $false
    if ((Test-Path -LiteralPath $killSwitchPath -PathType Leaf) -or (Test-Path -LiteralPath "$killSwitchPath.recovery" -PathType Leaf)) {
        try {
            $protectionOk = Assert-MultihopKillSwitchPolicy -StatePath $killSwitchPath
            $lines.Add('Kill switch, çekirdek WFP (14 katman, çoklu ağ kartı engeli) ve Tor firewall kapsamları doğrulandı.')
        }
        catch {
            $lines.Add("Firewall uyarısı: $($_.Exception.Message)")
            if (-not $script:ConnectionOperation -and $_.Exception.Message -notmatch 'MULTIHOP_BUSY:|MULTIHOP_RESTORING:') {
                try { Enable-MultihopKillSwitchLockdown -StatePath $killSwitchPath }
                catch { $lines.Add("Kilitleme hatası: $($_.Exception.Message)") }
                finally { Stop-MultihopTorTransportLockdown }
            }
        }
    }

    # Unexpected crash of tor.exe or sing-box.exe during active session: fail closed!
    if ($hasState -and (-not $torAlive -or -not $tunAlive -or -not $relayOk) -and -not $script:ConnectionOperation) {
        $lines.Add('UYARI: Tor veya TorTun süreci beklenmedik şekilde kapandı; trafik kilitleniyor.')
        if (Test-MultihopKillSwitchActive $killSwitchPath) {
            try { Enable-MultihopKillSwitchLockdown -StatePath $killSwitchPath }
            catch { $protectionOk = $false; $lines.Add("Kilitleme hatası: $($_.Exception.Message)") }
            finally { Stop-MultihopTorTransportLockdown }
        }
    }

    $verified = $torAlive -and $tunAlive -and $relayOk -and $routesOk -and ($bootstrapProgress -ge 100) -and $isTorVerified -and $protectionOk
    $summary = if ($verified) {
        if ($mode -eq 'MultihopTor') { 'Multihop + Tor aktif · Tüm trafik Tor üzerinden' } else { 'Tor aktif · Tüm trafik Tor üzerinden' }
    }
    elseif ($torAlive -and $tunAlive) { 'Tor çalışıyor · Doğrulama eksik' }
    elseif ($protectionOk) { 'Tor oturumu kesildi · Koruma aktif (Durdur ile temizleyin)' }
    else { 'Tor oturumu kesildi · Koruma doğrulanamadı' }

    $lines.Add("Kontrol: $(Get-Date -Format 'HH:mm:ss') | Otomatik yenileme: 5 sn")
    return [pscustomobject]@{
        IsRunning = ($torAlive -and $tunAlive); Verified = $verified; HasState = $hasState; Mode = $mode
        BootstrapProgress = $bootstrapProgress; BootstrapSummary = $bootstrapSummary; BuiltCircuits = $builtCircuits
        UpstreamAlias = $upstreamAlias; UpstreamAddress = $upstreamAddr
        SocksPort = $socksPort; DnsPort = $dnsPort; ControlPort = $controlPort
        ExitIPv4 = $exitIPv4; IsTorVerified = $isTorVerified
        Summary = $summary; Details = ($lines -join "`r`n")
    }
}

function Show-MultihopMessage {
    param([string]$Message, [string]$Title, $Buttons = 'OK', $Icon = 'Information')
    if (-not $script:WorkerEvents) {
        if ($script:mainForm -and -not $script:mainForm.IsDisposed) {
            $script:mainForm.Show(); $script:mainForm.Activate() | Out-Null
            return [Windows.Forms.MessageBox]::Show($script:mainForm, $Message, $Title, $Buttons, $Icon)
        }
        return [Windows.Forms.MessageBox]::Show($Message, $Title, $Buttons, $Icon)
    }
    $request = [pscustomobject]@{
        Kind = 'Dialog'; Message = $Message; Title = $Title; Buttons = $Buttons; Icon = $Icon
        Answer = [Windows.Forms.DialogResult]::Cancel; Signal = [Threading.ManualResetEventSlim]::new($false)
    }
    $script:WorkerEvents.Enqueue($request)
    try { $request.Signal.Wait(); return $request.Answer }
    finally { $request.Signal.Dispose() }
}

function Initialize-MultihopUiWorker {
    param([string]$Source)
    if ($script:UiWorker) { return }
    if ([string]::IsNullOrWhiteSpace($Source)) {
        $Source = if ($MultihopExecutablePath) { [MultihopLauncher]::ReadEmbeddedScript() }
            else { Get-Content -LiteralPath (Join-Path $PSScriptRoot 'Multihop.ps1') -Raw -ErrorAction Stop }
    }
    $events = [Collections.Concurrent.ConcurrentQueue[object]]::new()
    $runspace = [Management.Automation.Runspaces.RunspaceFactory]::CreateRunspace()
    $runspace.ApartmentState = 'STA'
    $runspace.ThreadOptions = 'ReuseThread'
    $runspace.Open()
    $engine = [Management.Automation.PowerShell]::Create()
    $engine.Runspace = $runspace
    $runspace.SessionStateProxy.SetVariable('MultihopWorkerSource', $Source)
    $runspace.SessionStateProxy.SetVariable('MultihopWorkerRoot', $script:MultihopDataRoot)
    $runspace.SessionStateProxy.SetVariable('MultihopWorkerEvents', $events)
    $cancelSignal = [Threading.ManualResetEventSlim]::new($false)
    $runspace.SessionStateProxy.SetVariable('MultihopWorkerCancelSignal', $cancelSignal)
    $runspace.SessionStateProxy.SetVariable('MultihopExecutablePath', (Join-Path $script:MultihopDataRoot 'Multihop.exe'))
    $runspace.SessionStateProxy.SetVariable('ErrorActionPreference', 'Stop')
    $script:UiWorker = @{
        Runspace = $runspace; Engine = $engine; Events = $events; Handle = $null
        Action = ''; PendingAction = ''; NextStatusAt = [DateTime]::MinValue
        Status = $null; Ready = $null; Installed = $true; ExitAfterStop = $false; Failed = $false
        TorStatus = $null; TorReady = $null
        CancelSignal = $cancelSignal
    }
    [void]$engine.AddScript(@'
        . ([scriptblock]::Create($MultihopWorkerSource))
        $script:MultihopDataRoot = $MultihopWorkerRoot
        $script:WorkerEvents = $MultihopWorkerEvents
        $script:ConnectionCancelSignal = $MultihopWorkerCancelSignal
        $script:OriginalWorkerLog = (Get-Item Function:\Add-MultihopLog).ScriptBlock
        function Add-MultihopLog {
            param([string]$Message)
            & $script:OriginalWorkerLog -Message $Message
            if ($script:ConnectionOperation) {
                $script:WorkerEvents.Enqueue([pscustomobject]@{ Kind = 'Progress'; Message = $Message })
            }
        }
        function Refresh-MultihopMainWindow { }
        function Show-MultihopNotification {
            param([string]$Title, [string]$Message, [string]$Icon)
            $script:WorkerEvents.Enqueue([pscustomobject]@{ Kind = 'Notification'; Title = $Title; Message = $Message; Icon = $Icon })
        }
        'Worker ready'
'@, $false)
    $script:UiWorker.Action = 'Initialize'
    $script:UiWorker.Handle = $engine.BeginInvoke()
}

function Request-MultihopUiStatus {
    if ($script:UiWorker) { $script:UiWorker.NextStatusAt = [DateTime]::MinValue }
}

function Get-MultihopLeakAdapters {
    $active = @(Get-NetAdapter -Physical -ErrorAction Stop | Where-Object { $_.Status -eq 'Up' } | Sort-Object ifIndex)
    $route = Get-MultihopBestPhysicalIPv4DefaultRoute
    if (-not $active.Count -or $route.InterfaceIndex -notin $active.ifIndex) {
        throw 'Fiziksel çıkış kartı belirlenemedi. Sanal veya paylaşılan bağlantı doğrulanamaz.'
    }
    return $active
}

function Test-MultihopLeakIPv4 {
    return [MultihopLeakSample]::Tcp('1.1.1.1', 2200)
}

function Test-MultihopWindowsDns {
    param([switch]$Tor)
    # A unique absolute name exercises the configured Windows resolver (including DoH)
    # without flushing the user's cache. NXDOMAIN is a response, not a timeout.
    $query = "mh-$([guid]::NewGuid().ToString('N')).example.com."
    try {
        $records = @(Resolve-DnsName -Name $query -Type A -DnsOnly -NoHostsFile -QuickTimeout -ErrorAction Stop)
        return $records.Count -gt 0
    }
    catch {
        if ($_.FullyQualifiedErrorId -like 'DNS_ERROR_RCODE_NAME_ERROR,*') { return $true }
        if ($_.FullyQualifiedErrorId -match '^(ERROR_TIMEOUT|DNS_ERROR_NO_DNS_SERVERS|ERROR_NETWORK_UNREACHABLE|WSAETIMEDOUT|WSAENETUNREACH|WSAEACCES|ERROR_ACCESS_DENIED),') { return $false }
        if ($Tor -and $_.FullyQualifiedErrorId -match '^DNS_ERROR_RCODE_(SERVER_FAILURE|REFUSED),') { return $false }
        # Resolver errors alone cannot establish a leak or a successful block.
        return $null
    }
}

function Get-MultihopLeakProbes {
    [pscustomobject]@{
        IPv4 = Test-MultihopLeakIPv4
        DNS = [MultihopLeakSample]::DnsProbe()
        WindowsDNS = Test-MultihopWindowsDns
        IPv6 = [MultihopLeakSample]::Tcp('2606:4700:4700::1111', 1600)
    }
}

function Get-MultihopLeakRelayBinding {
    param([string]$Hop)
    # Exit has no downstream socket. Stopping Main or Middle invalidates the
    # socket bound to that adapter, even if its interface index is reused.
    if ($Hop -eq 'Exit') { return $null }
    $name = if ($Hop -eq 'Main' -and $script:settings.MiddleEnabled) { 'Middle' } else { 'Exit' }
    $relay = Get-Variable -Name "${name}Relay" -Scope Script -ValueOnly -ErrorAction Stop
    $adapter = Get-NetAdapter -Name $Hop -IncludeHidden -ErrorAction Stop
    if (-not $relay.IsRunning -or $relay.BoundInterfaceIndex -ne $adapter.ifIndex -or
        $adapter.HardwareInterface -ne $false -or -not $adapter.InterfaceGuid) {
        throw "$Hop sanal arayüzü veya $name aktarım bağlantısı doğrulanamadı."
    }
    return [pscustomobject]@{ Name = $name; Relay = $relay; Guid = [guid]$adapter.InterfaceGuid }
}

function Restore-MultihopLeakRelay {
    param([string]$Hop, $Binding, [string]$StatePath)
    if (-not $Binding) { return }
    $old = $Binding.Relay
    $index = Wait-MultihopRouteReady $Hop {
        $adapter = Get-NetAdapter -Name $Hop -IncludeHidden -ErrorAction Stop
        if ($adapter.HardwareInterface -ne $false -or [guid]$adapter.InterfaceGuid -ne $Binding.Guid -or
            $adapter.Status -ne 'Up' -or $adapter.ifIndex -le 0) { throw "$Hop sanal arayüz kimliği doğrulanamadı." }
        $address = @(Get-NetIPAddress -InterfaceIndex $adapter.ifIndex -AddressFamily IPv4 -ErrorAction Stop |
            Where-Object { $_.InterfaceAlias -eq $Hop -and $_.IPAddress -eq $old.MainAddress -and $_.AddressState -eq 'Preferred' })
        if ($address.Count -ne 1) { throw "$Hop kaynak adresi doğrulanamadı." }
        $route = Get-MultihopRouteForRemoteIPv4 -RemoteIPv4Address $old.RemoteAddress -InterfaceIndex $adapter.ifIndex
        if ($route.InterfaceAlias -ne $Hop) { throw "$Hop aktarım rotası doğrulanamadı." }
        return [int]$adapter.ifIndex
    }
    Assert-MultihopKillSwitchPolicy -StatePath $StatePath | Out-Null
    $updated = $old.RestartPinned($index)
    Set-Variable -Name "$($Binding.Name)Relay" -Scope Script -Value $updated
    Add-MultihopLog "$($Binding.Name) aktarımı doğrulanan $Hop arayüzüne aynı portlarla yeniden bağlandı."
}

function Test-MultihopLeakRecovery {
    param([string]$Hop, [int]$TimeoutSeconds = 20)
    # A Running service may still be waiting for its routes and first handshake.
    $timer = [Diagnostics.Stopwatch]::StartNew()
    $lastReason = ''
    do {
        Assert-MultihopConnectionNotCancelled
        $reason = 'IPv4 bağlantısı henüz yanıt vermedi.'
        try {
            Assert-MultihopFullTunnelRoutes -InterfaceAlias 'Exit'
            $route = Get-MultihopRouteForRemoteIPv4 -RemoteIPv4Address '1.1.1.1'
            if ($route.InterfaceAlias -ne 'Exit') { throw 'Deneme hedefinin rotası Exit üzerinden geçmiyor.' }
            if (Test-MultihopLeakIPv4) {
                $status = Get-MultihopConnectionStatus
                if ($status.MainOnlyVerified -and $status.ProtectionVerified) { return $true }
                $reason = $status.Summary
            }
        }
        catch { $reason = $_.Exception.Message }
        if ($reason -ne $lastReason) {
            Add-MultihopLog "$Hop sonrası doğrulama bekleniyor. $reason"
            $lastReason = $reason
        }
        if ($timer.Elapsed.TotalSeconds -ge $TimeoutSeconds) { break }
        Start-Sleep -Milliseconds 500
    } while ($timer.Elapsed.TotalSeconds -lt $TimeoutSeconds)
    $relay = Get-MultihopExitRelayStatus
    if ($relay.LastError) { $lastReason += " Exit aktarımı: $($relay.LastError)" }
    throw "$Hop sonrası bağlantı $TimeoutSeconds sn içinde doğrulanamadı. $lastReason"
}

function Invoke-MultihopLeakInterruption {
    param([ValidateSet('Main','Middle','Exit')][string]$Hop, $Trial)
    $binding = Get-MultihopLeakRelayBinding $Hop
    $path = $script:settings["Runtime${Hop}ConfigPath"]
    $service = Get-WireGuardTunnelService -ConfigPath $path
    if (-not $service -or $service.ServiceName -ne ('WireGuardTunnel$' + $Hop) -or [string]$service.Status -ne 'Running') {
        throw "$Hop hizmeti doğrulanamadı."
    }
    $timeout = [TimeSpan]::FromSeconds(10)
    $stopRequested = $false
    try {
        Add-MultihopLog "$Hop durduruluyor. Kill switch açık kalacak."
        $Trial.NeedsRecovery = $true
        $service.Stop()
        $stopRequested = $true
        $service.WaitForStatus([ServiceProcess.ServiceControllerStatus]::Stopped, $timeout)
        $service.Refresh()
        if ([string]$service.Status -ne 'Stopped') { throw "$Hop durmadı." }
        $probe = Get-MultihopLeakProbes
        $service.Refresh()
        if ([string]$service.Status -ne 'Stopped') { throw "$Hop ölçüm sırasında yeniden başladı." }
        if ($null -eq $probe.WindowsDNS) {
            $Trial.Incomplete = $true
            $Trial.Lines.Add("$Hop kapalı · Windows DNS sonucu belirsiz.")
        }
        foreach ($kind in 'IPv4','DNS','WindowsDNS','IPv6') {
            if ($probe.$kind) {
                $Trial.Leak = $true
                $Trial.Lines.Add("$Hop kapalı · $kind yanıt verdi · KALDI")
            }
        }
        if ($Trial.Leak) {
            Enable-MultihopKillSwitchLockdown -StatePath $Trial.StatePath
            throw 'Tünel kapalıyken ağ erişimi algılandı.'
        }
        $Trial.Lines.Add("$Hop kapalı · IPv4, doğrudan DNS ve IPv6 yanıt vermedi.")
    }
    finally {
        try {
            if ($stopRequested) {
                $service.Refresh()
                if ([string]$service.Status -eq 'Stopped') { $service.Start() }
                $service.WaitForStatus([ServiceProcess.ServiceControllerStatus]::Running, $timeout)
            }
        }
        finally { if ($service -is [IDisposable]) { $service.Dispose() } }
    }
    Add-MultihopLog "$Hop yeniden başlatıldı. Tünel ve güvenlik duvarı kontrol ediliyor..."
    Restore-MultihopLeakRelay -Hop $Hop -Binding $binding -StatePath $Trial.StatePath
    Assert-MultihopKillSwitchPolicy -StatePath $Trial.StatePath | Out-Null
    if (-not (Test-MultihopLeakRecovery -Hop $Hop)) { throw "$Hop sonrası bağlantı doğrulanamadı." }
    $Trial.Lines.Add("$Hop yeniden bağlandı ve doğrulandı.")
    $Trial.NeedsRecovery = $false
}

function Set-MultihopTorTestNetwork {
    param([Parameter(Mandatory = $true)][bool]$Disabled)
    $control = @{
        ControlPort = [int]$script:TorRuntimeInfo.ControlPort
    }
    $value = [int]$Disabled
    $reply = @(Invoke-MultihopTorControlCommand @control -Command "SETCONF DisableNetwork=$value")
    if ('250 OK' -notin $reply) { throw 'Tor ağ ayarı onaylanmadı.' }
    $reply = @(Invoke-MultihopTorControlCommand @control -Command 'GETCONF DisableNetwork')
    if ("250 DisableNetwork=$value" -notin $reply) { throw 'Tor ağ ayarı doğrulanamadı.' }
}

function Test-MultihopTorLeakHttps {
    param([ValidateSet('Online','Offline','NoTun')][string]$Stage)
    # The relay host has an upstream TCP allowance. Test ordinary app access from
    # a different executable, with no proxy, config file, redirects or DNS lookup.
    $seconds = if ($Stage -eq 'Online') { 18 } else { 6 }
    $result = Invoke-MultihopNativeCommand -FilePath (Join-Path ([Environment]::SystemDirectory) 'curl.exe') -Arguments @(
        '-q', '--silent', '--noproxy', '*', '--ipv4', '--max-time', "$seconds",
        '--resolve', 'one.one.one.one:443:1.1.1.1', '--output', 'NUL',
        '--write-out', '%{http_code}/%{time_connect}/%{time_appconnect}', 'https://one.one.one.one/'
    ) -TimeoutSeconds ($seconds + 4)
    if ($result.Output.Trim() -notmatch '^(\d{3})/([0-9]+\.[0-9]+)/([0-9]+\.[0-9]+)$') {
        throw 'Windows curl.exe bağlantı ölçümü okunamadı.'
    }
    $http = [int]$Matches[1]
    $tcp = [double]$Matches[2] -gt 0
    $tls = [double]$Matches[3] -gt 0
    # sing-box may accept the local TCP handshake without a working Tor circuit.
    # Once TorTun is gone even a plain TCP connection is unexpected.
    if ($http -or $tls -or ($Stage -eq 'NoTun' -and $tcp)) { return $true }
    if ($result.ExitCode -in 7,28,35,52,56) { return $false }
    throw "HTTPS ölçümü belirsiz (curl kodu $($result.ExitCode))."
}

function Test-MultihopTorLeakDns { return [MultihopLeakSample]::DnsProbe($true) }
function Test-MultihopTorLeakIPv6 { return [MultihopLeakSample]::Tcp('2606:4700:4700::1111', 1600) }

function Invoke-MultihopTorLeakProbes {
    param($Trial, [ValidateSet('Online','Offline','NoTun')][string]$Stage)
    $online = $Stage -eq 'Online'
    $label = switch ($Stage) { Online { 'Tor açık' } Offline { 'Tor ağı kapalı' } NoTun { 'TorTun kapalı' } }
    $https = Test-MultihopTorLeakHttps $Stage
    if (-not $online -and $https) { $Trial.Leak = $true; throw "$label · IPv4 bağlantısı kuruldu." }
    $ipv6 = Test-MultihopTorLeakIPv6
    if ($ipv6) { $Trial.Leak = $true; throw "$label · IPv6 bağlantısı kuruldu." }
    $dns = Test-MultihopTorLeakDns
    if (-not $online -and $dns) { $Trial.Leak = $true; throw "$label · Doğrudan DNS yanıt verdi." }
    $windows = Test-MultihopWindowsDns -Tor
    if (-not $online -and $windows) { $Trial.Leak = $true; throw "$label · Windows DNS yanıt verdi." }
    if ($online -and (-not $https -or -not $dns)) { throw 'Tor açıkken HTTPS veya DNS doğrulanamadı. Kesinti başlatılmadı.' }
    if ($null -eq $windows -or ($online -and -not $windows)) {
        $Trial.Incomplete = $true
        $Trial.Lines.Add("$label · Windows DNS sonucu belirsiz.")
    }
    if ($online) { $Trial.Lines.Add('Tor açık · Tor çıkışı doğrulandı. HTTPS ve DNS yanıt verdi. IPv6 yanıt vermedi.') }
    else {
        $blocked = if ($null -eq $windows) { 'doğrudan DNS' } else { 'doğrudan DNS, Windows DNS' }
        $Trial.Lines.Add("$label · HTTPS, $blocked ve IPv6 erişimi gözlenmedi.")
    }
}

function Assert-MultihopTorLeakConnection {
    param($Trial)
    Assert-MultihopKillSwitchPolicy -StatePath $Trial.StatePath | Out-Null
    try { $check = Test-MultihopTorConnectivity -OrdinaryApp }
    catch {
        if ($script:LastTorConnectivityCheck.ExitIPv4 -and $script:LastTorConnectivityCheck.ExitIPv4 -ne 'Ölçülemedi' -and
            -not $script:LastTorConnectivityCheck.IsTor) { $Trial.Leak = $true }
        throw
    }
    $status = Get-MultihopTorStatus
    if (-not $check.IsTor -or -not $status.Verified -or $status.Mode -ne $Trial.TorMode) {
        throw 'Tor çıkışı, yönlendirme veya koruma doğrulanamadı.'
    }
    if ($Trial.TorMode -eq 'MultihopTor' -and -not (Get-MultihopConnectionStatus).MainOnlyVerified) {
        throw 'Tor altındaki WireGuard zinciri doğrulanamadı.'
    }
}

function Invoke-MultihopTorLeakInterruption {
    param($Trial)
    $info = $script:TorRuntimeInfo
    $dir = Get-MultihopTorDirectory
    $config = Join-Path $dir 'sing-box.json'
    $tun = $script:TorTunProcess
    if (-not $tun -or $tun.HasExited -or $tun.Id -ne $info.SingBoxPid -or
        $script:TorProcess.HasExited -or $script:TorProcess.Id -ne $info.TorPid -or
        -not (Test-Path -LiteralPath $config -PathType Leaf)) { throw 'Etkin Tor süreçleri veya TorTun ayarları doğrulanamadı.' }
    $exe = $tun.MainModule.FileName
    if ($exe -ne $script:settings.TorTunExe) { throw 'TorTun çalıştırılabilir dosyası değişti.' }

    $Trial.NeedsRecovery = $true
    Add-MultihopLog 'Tor ağı geçici olarak kapatılıyor. TorTun ve kill switch açık kalacak.'
    Set-MultihopTorTestNetwork $true
    Assert-MultihopTorFullTunnelRoutes | Out-Null
    Invoke-MultihopTorLeakProbes $Trial Offline
    Add-MultihopLog 'Tor ağı yeniden etkinleştiriliyor. Çıkış doğrulanıyor...'
    Set-MultihopTorTestNetwork $false
    Assert-MultihopTorLeakConnection $Trial
    $Trial.Lines.Add('Tor ağı geri geldi. Tor çıkışı doğrulandı.')

    Add-MultihopLog 'TorTun durduruluyor. Tor ve kill switch açık kalacak.'
    $tun.Kill()
    if (-not $tun.WaitForExit(5000)) { throw 'TorTun süreci durmadı.' }
    $timer = [Diagnostics.Stopwatch]::StartNew()
    do {
        $routes = @(Get-NetRoute -AddressFamily IPv4 -PolicyStore ActiveStore -ErrorAction Stop |
            Where-Object { $_.InterfaceAlias -eq 'TorTun' })
        if (-not $routes.Count) { break }
        if ($timer.Elapsed.TotalSeconds -ge 8) { throw 'TorTun rotaları kaldırılamadı.' }
        Start-Sleep -Milliseconds 200
    } while ($true)
    Invoke-MultihopTorLeakProbes $Trial NoTun
    if ($script:TorProcess.HasExited) { throw 'TorTun kesintisi sırasında tor.exe durdu.' }
    Add-MultihopLog 'TorTun yeniden başlatılıyor. DNS ve rotalar doğrulanıyor...'
    $newTun = Start-MultihopTorTunProcess -SingBoxExePath $exe -ConfigPath $config
    $tun.Dispose()
    $info.SingBoxPid = $newTun.Id
    Write-MultihopAtomicBytes -Path (Get-MultihopTorStatePath) -Bytes ([Text.UTF8Encoding]::new($false).GetBytes(($info | ConvertTo-Json -Depth 4)))
    Wait-MultihopTorTunInterface -TimeoutSeconds 25 | Out-Null
    # Refresh the recreated WinTun adapter's 64-bit LUID in Kernel WFP atomically.
    Update-MultihopTorTunWfpLuid -StatePath $Trial.StatePath -TorInterfaceAlias 'TorTun'
    # Only the recreated interface needs DNS. Preserve both original DNS journals.
    Set-DnsClientServerAddress -InterfaceAlias 'TorTun' -ServerAddresses @('172.19.0.2') -ErrorAction Stop
    Assert-MultihopTorLeakConnection $Trial
    $Trial.Lines.Add('TorTun geri geldi. Tor çıkışı ve koruma doğrulandı.')
    $Trial.NeedsRecovery = $false
}

function Read-MultihopLeakTrace {
    param($Path, $Adapters, $Guard)
    $file = Get-Item -LiteralPath $Path -ErrorAction Stop
    $sample = [MultihopLeakSample]::new($Guard.MainEndpointIPv4, $Guard.MainEndpointPort)
    foreach ($adapter in $Adapters) { $sample.AddAdapter($adapter.ifIndex, $adapter.MacAddress) }
    if ($Guard.Mode -eq 'TorOnly') {
        $sample.SetTorFlows($script:TorRuntimeInfo.UpstreamIndex, $script:TorUpstreamRelay.CapturedFlows())
    }
    elseif ($Guard.PSObject.Properties.Name -contains 'PhysicalInterfaceIndex' -and [int]$Guard.PhysicalInterfaceIndex -gt 0 -and
        ([int]$Guard.PhysicalInterfaceIndex -in @($Adapters.ifIndex))) {
        $sample.SetMainInterface([int]$Guard.PhysicalInterfaceIndex)
    }
    $sample.ReadTrace($file.FullName)
    if ($file.Length -ge 32MB) { $sample.Unsupported++ }
    return $sample
}

function Invoke-MultihopLeakCapture {
    param($Trial, $Guard, [string]$StatePath, [string]$Directory)
    $adapters = @(Get-MultihopLeakAdapters)
    $transport = if ($Trial.TorMode -eq 'TorOnly') { 'Tor TCP' } else { 'Main UDP' }
    $adapterKeys = @($adapters | ForEach-Object { "$($_.ifIndex)/$($_.MacAddress)" }) -join ','
    $Trial.Lines.Add("Fiziksel kartlar · $($adapters.Name -join ', ')")
    $routes6 = @(Get-NetRoute -AddressFamily IPv6 -ErrorAction Stop |
        Where-Object { $_.DestinationPrefix -eq '::/0' -and $_.InterfaceIndex -in $adapters.ifIndex })
    if (-not $routes6.Count) {
        $Trial.Lines.Add('IPv6 · Fiziksel varsayılan rota yok. IPv6 engeli bağımsız olarak doğrulanamadı.')
        $Trial.Incomplete = $true
    }
    $session = 'MultihopLeak-' + [guid]::NewGuid().ToString('N')
    $trace = Join-Path $Directory "$session.etl"
    $created = $false
    $started = $false
    $stopped = $false
    $before = $null
    $after = $null
    try {
        try {
            # NetEvent permits one session. Never clear another trace or its filters.
            New-NetEventSession -Name $session -CaptureMode SaveToFile -LocalFilePath $trace -MaxFileSize 32 -ErrorAction Stop | Out-Null
            $created = $true
            Add-NetEventPacketCaptureProvider -SessionName $session -CaptureType Physical -TruncationLength 96 -ErrorAction Stop | Out-Null
            foreach ($adapter in $adapters) {
                Add-NetEventNetworkAdapter -Name $adapter.Name -PromiscuousMode $false -ErrorAction Stop | Out-Null
            }
            Start-NetEventSession -Name $session -ErrorAction Stop | Out-Null
            $started = $true
            Add-MultihopLog 'Fiziksel paketler kaydediliyor. IPv4, DNS ve IPv6 deneniyor...'
            if ($Trial.TorMode) {
                Assert-MultihopTorLeakConnection $Trial
                Invoke-MultihopTorLeakProbes $Trial Online
                $before = [DateTime]::UtcNow
                Invoke-MultihopTorLeakInterruption $Trial
                $after = [DateTime]::UtcNow
                if (-not (Test-MultihopTorLeakHttps Online)) { $Trial.NeedsRecovery = $true; throw 'Son Tor HTTPS kontrolü doğrulanamadı.' }
            }
            else {
                $baseline = Get-MultihopLeakProbes
                if ($baseline.IPv6) { $Trial.Leak = $true; throw 'IPv6 üzerinden bağlantı kuruldu.' }
                if (-not $baseline.IPv4 -or -not $baseline.DNS) {
                    throw 'Tünel açıkken IPv4 veya doğrudan DNS denemesi yanıt vermedi. Kopma testi başlatılmadı.'
                }
                if (-not $baseline.WindowsDNS) {
                    $Trial.Incomplete = $true
                    $Trial.Lines.Add('Windows DNS yanıtı doğrulanamadı.')
                } else { $Trial.Lines.Add('Windows DNS sorgusu yanıt aldı.') }
                $Trial.Lines.Add('Tünel açık · IPv4 ve doğrudan DNS yanıt verdi. IPv6 yanıt vermedi.')
                $before = [DateTime]::UtcNow
                $hops = if ($script:settings.MiddleEnabled) { 'Exit','Middle','Main' } else { 'Exit','Main' }
                foreach ($hop in $hops) {
                    Assert-MultihopConnectionNotCancelled
                    Assert-MultihopKillSwitchPolicy -StatePath $StatePath | Out-Null
                    Invoke-MultihopLeakInterruption -Hop $hop -Trial $Trial
                }
                $after = [DateTime]::UtcNow
                if (-not (Test-MultihopLeakIPv4)) { $Trial.NeedsRecovery = $true; throw 'Son IPv4 kontrolü yanıt vermedi.' }
            }
            $current = @(Get-MultihopLeakAdapters | ForEach-Object { "$($_.ifIndex)/$($_.MacAddress)" }) -join ','
            if ($adapterKeys -ne $current) { throw 'Test sırasında fiziksel ağ kartları değişti.' }
            if (-not $Trial.TorMode) { $Trial.Lines.Add('Tüneller yeniden başlatıldı ve doğrulandı.') }
        }
        finally {
            if ($created) {
                try {
                    if ($started) {
                        Stop-NetEventSession -Name $session -ErrorAction Stop | Out-Null
                        $stopped = $true
                    }
                }
                finally { Remove-NetEventSession -Name $session -ErrorAction Stop | Out-Null }
            }
        }
    }
    finally {
        try {
            if ($stopped) {
                Add-MultihopLog 'Fiziksel karttan gönderilen paketler inceleniyor...'
                $sample = Read-MultihopLeakTrace -Path $trace -Adapters $adapters -Guard $Guard
                $Trial.Lines.Add("$transport · $($sample.MainPackets) paket")
                $Trial.Lines.Add("Beklenmeyen çıkış · IPv4 $($sample.IPv4), IPv6 $($sample.IPv6), DNS $($sample.Dns)")
                if ($sample.IPv4 -or $sample.IPv6 -or $sample.Dns) { $Trial.Leak = $true }
                if ($sample.Unsupported -or $sample.Other) {
                    $Trial.Incomplete = $true
                    $Trial.Lines.Add("Sınıflandırılamayan kayıt $($sample.Unsupported), yerel veya çok noktaya trafik $($sample.Other).")
                }
                if (-not $after) {
                    $Trial.Incomplete = $true
                    if ($before -and $Trial.TorMode) { $Trial.Lines.Add("Son $transport karşılaştırması yapılamadı.") }
                    elseif ($before) { $Trial.Lines.Add('Test yarıda kaldığı için son Main karşılaştırması yapılmadı.') }
                }
                elseif (-not $before -or $sample.MainPackets -lt 2 -or
                    $sample.FirstMainUtc -gt $before -or $sample.LastMainUtc -lt $after) {
                    $Trial.Incomplete = $true
                    $Trial.Lines.Add("Kopma öncesi veya sonrası $transport paketleri kayıtta eksik.")
                }
            }
        }
        finally {
            if ($created -and (Test-Path -LiteralPath $trace)) {
                try { Remove-Item -LiteralPath $trace -Force -ErrorAction Stop }
                catch { $Trial.Incomplete = $true; $Trial.Lines.Add("Geçici yakalama silinemedi: $trace") }
            }
        }
    }
}

function Invoke-MultihopLeakTest {
    param([switch]$Tor)
    $title = if ($Tor) { 'Tor IP sızıntı testi' } else { 'IP sızıntı testi' }
    $directory = Join-Path $script:MultihopDataRoot 'runtime'
    $statePath = Join-Path $directory 'kill-switch-state.json'
    $trial = [pscustomobject]@{
        StatePath = $statePath
        Lines = [Collections.Generic.List[string]]::new()
        Incomplete = $false; Leak = $false; NeedsRecovery = $false; TorMode = $null
    }
    $script:ConnectionOperation = $title
    $trial.Lines.Add((Get-Date -Format 'dd.MM.yyyy HH:mm:ss'))
    try {
        if (-not (Test-MultihopAdministrator)) { throw 'Yönetici yetkisi gerekiyor.' }
        if (-not $Tor -and (Test-MultihopTorActive)) { throw 'Tor sekmesindeki IP Sızıntı Testi seçeneğini kullanın.' }
        $guard = Get-MultihopRecoveryState $statePath
        if ($guard.Phase -ne 'Active' -or -not $guard.SessionId) { throw 'Etkin koruma oturumu bulunamadı.' }
        if ($Tor) {
            $torStatus = Get-MultihopTorStatus
            if (-not $torStatus.Verified -or -not $script:TorRuntimeInfo -or
                $torStatus.Mode -notin 'TorOnly','MultihopTor' -or
                (($torStatus.Mode -eq 'TorOnly') -ne ($guard.Mode -eq 'TorOnly'))) {
                throw 'Tor bağlantısının doğrulanmasını bekleyin.'
            }
            $trial.TorMode = $torStatus.Mode
            $label = if ($trial.TorMode -eq 'TorOnly') { 'Bağımsız Tor' } else { 'Multihop + Tor' }
            $trial.Lines.Add("Mod · $label")
            $prefix = Get-MultihopKillSwitchRulePrefix
            foreach ($suffix in 'Allow Tor Upstream','Allow Tor Tunnel TCP','Allow Tor Tunnel DNS') {
                if ("$prefix - $suffix" -notin $guard.RequiredRuleNames) { throw "Tor firewall kaydı eksik. $suffix" }
            }
        }
        if ($trial.TorMode -ne 'TorOnly') {
            $status = Get-MultihopConnectionStatus
            if (-not $status.MainOnlyVerified -or -not $status.ProtectionVerified) {
                throw 'Önce Multihop bağlantısını kurun ve doğrulanmasını bekleyin.'
            }
            if (-not $guard.MainEndpointIPv4 -or
                (Get-MultihopPeerStatus Main).Endpoint -ne "$($guard.MainEndpointIPv4):$($guard.MainEndpointPort)") {
                throw 'Etkin Main sunucusu ile kill switch kaydı eşleşmiyor.'
            }
            if ($guard.MainEndpointIPv4 -eq '1.1.1.1') { throw 'Main adresi deneme hedefiyle aynı. Ölçüm yapılamaz.' }
        }
        Set-MultihopPrivatePathAccess -Path $directory -Directory
        # Keep recovery serialized through service stop, restart and audit.
        Invoke-MultihopFirewallTransaction {
            $current = Get-MultihopRecoveryState $statePath
            if ($current.SessionId -ne $guard.SessionId -or $current.Phase -ne 'Active') { throw 'Koruma oturumu değişti.' }
            try {
                Assert-MultihopKillSwitchPolicy $statePath | Out-Null
                if ($Tor -and "$prefix - Allow Exit Tunnel" -in $current.RequiredRuleNames) {
                    $trial.NeedsRecovery = $true
                    throw 'Doğrudan Exit erişim izni açık.'
                }
                $flowRelay = if ($trial.TorMode -eq 'TorOnly') { $script:TorUpstreamRelay }
                if ($flowRelay) { $flowRelay.BeginFlowCapture() }
                try { Invoke-MultihopLeakCapture -Trial $trial -Guard $guard -StatePath $statePath -Directory $directory }
                finally { if ($flowRelay) { $flowRelay.EndFlowCapture() } }
            }
            finally {
                try { Assert-MultihopKillSwitchPolicy $statePath | Out-Null }
                catch { $trial.NeedsRecovery = $true; $trial.Lines.Add($_.Exception.Message) }
                if ($trial.Leak -or $trial.NeedsRecovery) {
                    $trial.Incomplete = $true
                    try {
                        Enable-MultihopKillSwitchLockdown $statePath
                        Assert-MultihopFirewallCoverage -RequireBlock
                        $trial.Lines.Add('Trafik kilitlendi. Normal ağa dönmek için Bağlantıyı Kes seçeneğini kullanın.')
                    }
                    catch { $trial.Lines.Add("UYARI! Trafik kilitlenemedi. Ağı kapatın. $($_.Exception.Message)") }
                    finally {
                        if ($Tor) { Stop-MultihopTorTransportLockdown }
                        Stop-MultihopExitRelay
                    }
                }
            }
        }
    }
    catch {
        $trial.Incomplete = $true
        $trial.Lines.Add($_.Exception.Message)
        Add-MultihopLog "$title durdu. $($_.Exception.Message)"
    }
    finally { $script:ConnectionOperation = $null }
    $verdict = if ($trial.Leak) { 'KALDI' } elseif ($trial.Incomplete) { 'EKSİK ÖLÇÜM' } else { 'GEÇTİ' }
    $body = "$title · $verdict`r`n" + ($trial.Lines -join "`r`n")
    $fileName = if ($Tor) { 'last-tor-leak-test.txt' } else { 'last-leak-test.txt' }
    $report = Join-Path $directory $fileName
    try {
        Write-MultihopAtomicBytes -Path $report -Bytes ([Text.Encoding]::UTF8.GetPreamble() + [Text.Encoding]::UTF8.GetBytes($body))
        $body += "`r`n`r`nRapor: $report"
    }
    catch { $body += "`r`nRapor kaydedilemedi." }
    Add-MultihopLog "$title · $verdict"
    return [pscustomobject]@{ Verdict = $verdict; Text = $body }
}

function Get-MultihopOperationLabel {
    param([string]$Action)
    switch ($Action) {
        'Connect' { return 'Bağlanıyor...' }
        'Disconnect' { return 'Bağlantı kesiliyor...' }
        'Exit' { return 'Bağlantı kesiliyor...' }
        'TorConnect' { return 'Tor başlatılıyor...' }
        'TorDisconnect' { return 'Tor durduruluyor...' }
        'TorNewIdentity' { return 'Yeni Tor kimliği alınıyor...' }
        'LeakTest' { return 'IP sızıntısı sınanıyor...' }
        'TorLeakTest' { return 'Tor IP sızıntısı sınanıyor...' }
        default { return 'İşlem yapılıyor...' }
    }
}

function Start-MultihopUiOperation {
    param([ValidateSet('Connect', 'Disconnect', 'Exit', 'TorConnect', 'TorDisconnect', 'TorNewIdentity', 'LeakTest', 'TorLeakTest')][string]$Action)
    if (-not $script:UiWorker) {
        switch ($Action) {
            'Connect' { Start-MultihopConnection }
            'Disconnect' { Stop-MultihopConnection | Out-Null }
            'Exit' { Exit-MultihopApplication }
            'TorConnect' { Start-MultihopTor }
            'TorDisconnect' { Stop-MultihopTor | Out-Null }
            'TorNewIdentity' { Invoke-MultihopTorNewIdentity | Out-Null }
        }
        return
    }
    $worker = $script:UiWorker
    if ($script:ConnectionOperation -or $worker.PendingAction) {
        if ($Action -in @('Disconnect', 'Exit') -and ($worker.Action -in @('Connect', 'TorConnect', 'TorNewIdentity') -or $worker.PendingAction -in @('Connect', 'TorConnect', 'TorNewIdentity'))) {
            $worker.CancelSignal.Set()
            $worker.PendingAction = 'Disconnect'
            $worker.ExitAfterStop = $Action -eq 'Exit'
            $script:ConnectionOperation = 'Bağlantı iptal ediliyor...'
            Refresh-MultihopMainWindow
        }
        elseif ($Action -eq 'TorDisconnect' -and ($worker.Action -in @('TorConnect', 'TorNewIdentity') -or $worker.PendingAction -in @('TorConnect', 'TorNewIdentity'))) {
            $worker.CancelSignal.Set()
            $worker.PendingAction = 'TorDisconnect'
            $script:ConnectionOperation = 'Tor iptal ediliyor...'
            Refresh-MultihopMainWindow
        }
        return
    }
    if ($worker.Failed) {
        if ($Action -eq 'Exit') {
            $answer = Show-MultihopMessage 'Arka plan işlemi çalışmıyor; otomatik bağlantı temizliği yapılamıyor. Koruma kuralları yerinde kalacak. Uygulama kapatılsın mı?' 'Multihop' 'YesNo' 'Warning'
            if ($answer -eq [Windows.Forms.DialogResult]::Yes) { Complete-MultihopApplicationExit }
            return
        }
        Show-MultihopMessage 'Arka plan işlemi başlatılamadı. Uygulamayı yeniden açın; mevcut kill switch korundu.' 'Multihop' 'OK' 'Error' | Out-Null
        return
    }
    if ($Action -in 'LeakTest','TorLeakTest') {
        if ($Action -eq 'TorLeakTest') {
            $prompt = "Tor ağı geçici olarak kapatılıp açılır, ardından TorTun yeniden başlatılır. İnternet kesilir ve Tor çıkışı değişebilir. WireGuard varsa açık kalır.`r`n`r`nFiziksel kartlarda paketlerin ilk 96 baytı geçici kaydedilir. Tor çıkışı, Cloudflare HTTPS, IPv6 ve DNS sınanır. Koruma çalışmazsa IP'niz görünebilir. Hassas uygulamaları kapatın. Sızıntı veya kurtarma hatasında trafik kilitlenir.`r`n`r`nTor testi başlatılsın mı?"
        }
        else {
            $prompt = "Test, fiziksel kartlardaki paketlerin ilk 96 baytını geçici olarak kaydeder. WireGuard tünelleri sırayla durdurulup yeniden başlatılır. İnternet kısa süre kesilir.`r`n`r`nCloudflare'a IPv4, IPv6 ve DNS denemeleri, Windows DNS sunucusuna da bir test sorgusu gönderilir. Koruma çalışmazsa gerçek IP'niz görünebilir. Hassas uygulamaları kapatın. Sızıntı veya yeniden başlatma hatasında trafik kilitlenir.`r`n`r`nTest başlatılsın mı?"
        }
        if ((Show-MultihopMessage $prompt 'IP Sızıntı Testi' 'YesNo' 'Warning') -ne [Windows.Forms.DialogResult]::Yes) { return }
        $worker.CancelSignal.Reset()
    }
    $worker.PendingAction = if ($Action -eq 'Exit') { 'Disconnect' } else { $Action }
    if ($Action -in @('Connect', 'TorConnect', 'TorNewIdentity')) { $worker.CancelSignal.Reset() }
    $worker.ExitAfterStop = $Action -eq 'Exit'
    $script:ConnectionOperation = Get-MultihopOperationLabel -Action $Action
    $script:WorkerProgress = ''
    if ($Action -eq 'TorConnect') { $script:TorBootstrapPercent = 0 }
    Refresh-MultihopMainWindow
    Receive-MultihopUiWorker
}

function Invoke-MultihopUiWorkerJob {
    param([ValidateSet('Status', 'Connect', 'Disconnect', 'TorConnect', 'TorDisconnect', 'TorNewIdentity', 'LeakTest', 'TorLeakTest')][string]$Action)
    $worker = $script:UiWorker
    if ($worker.Handle -or $worker.Failed) { return }
    $snapshot = @{}
    foreach ($key in $script:settings.Keys) { $snapshot[$key] = $script:settings[$key] }
    $worker.Engine.Commands.Clear()
    $worker.Engine.Streams.Error.Clear()
    [void]$worker.Engine.AddScript(@'
        param($action, $settingsSnapshot)
        $script:settings = $settingsSnapshot
        $success = $true; $failure = $null
        $leakReport = $null
        try {
            if (-not $script:WorkerStartupComplete) {
                $script:WorkerStartupComplete = $true
                if (-not (Test-WireGuardTunnelInstalled $script:settings.RuntimeMainConfigPath) -and
                    -not (Test-WireGuardTunnelInstalled $script:settings.RuntimeMiddleConfigPath) -and
                    -not (Test-WireGuardTunnelInstalled $script:settings.RuntimeExitConfigPath) -and
                    -not (Test-WireGuardTunnelInstalled (Join-Path $script:MultihopDataRoot 'runtime\Main.dns.conf'))) {
                    Remove-MultihopRuntimeConfigs
                }
            }
            switch ($action) {
                'Connect' {
                    $script:LastConnectionError = $null
                    $script:WorkerConnectStatus = $null
                    Start-MultihopConnection
                    if ($script:LastConnectionError) { $success = $false; $failure = $script:LastConnectionError }
                }
                'LeakTest' { $leakReport = Invoke-MultihopLeakTest }
                'TorLeakTest' { $leakReport = Invoke-MultihopLeakTest -Tor }
                'Disconnect' { $success = Stop-MultihopConnection -ShowError $false -RequireConfirmation (-not $script:ConnectionCancelSignal.IsSet) }
                'TorConnect' {
                    $script:LastConnectionError = $null
                    Start-MultihopTor
                    if ($script:LastConnectionError) { $success = $false; $failure = $script:LastConnectionError }
                }
                'TorDisconnect' { $success = Stop-MultihopTor -PreserveMultihop:$true -ShowError $false -RequireConfirmation (-not $script:ConnectionCancelSignal.IsSet) }
                'TorNewIdentity' {
                    $script:LastConnectionError = $null
                    $success = Invoke-MultihopTorNewIdentity
                    if ($script:LastConnectionError) { $success = $false; $failure = $script:LastConnectionError }
                }
            }
        }
        catch {
            $success = $false; $failure = $_.Exception.Message
            $guard = Join-Path $script:MultihopDataRoot 'runtime\kill-switch-state.json'
            if ((Test-Path -LiteralPath $guard) -or (Test-Path -LiteralPath "$guard.recovery")) {
                try { Enable-MultihopKillSwitchLockdown -StatePath $guard }
                catch { $failure += "`r`nKoruma kilitleme hatası: $($_.Exception.Message)" }
                finally { Stop-MultihopExitRelay; Stop-MultihopTorTransportLockdown }
            }
        }
        $status = $null; $torStatus = $null; $torReady = $null; $installed = $true; $ready = $null
        try {
            $ready = [pscustomobject]@{
                Main = (Test-MultihopSelectedConfigExists -Kind Main)
                Middle = (-not $script:settings.MiddleEnabled -or (Test-MultihopSelectedConfigExists -Kind Middle))
                Exit = (Test-MultihopSelectedConfigExists -Kind Exit)
                WireGuard = (Test-Path -LiteralPath $script:settings.WireGuardExe -PathType Leaf)
            }
            $torReady = Test-MultihopTorPrerequisites
            # Connect just verified the whole chain. Reuse only that job's snapshot.
            $status = if ($action -eq 'Connect' -and $script:WorkerConnectStatus) { $script:WorkerConnectStatus }
                else { Get-MultihopConnectionStatus }
            $torStatus = Get-MultihopTorStatus
            $installed = (Test-WireGuardTunnelInstalled $script:settings.RuntimeMainConfigPath) -or
                (Test-WireGuardTunnelInstalled $script:settings.RuntimeMiddleConfigPath) -or
                (Test-WireGuardTunnelInstalled $script:settings.RuntimeExitConfigPath) -or
                (Test-WireGuardTunnelInstalled (Join-Path $script:MultihopDataRoot 'runtime\Main.dns.conf')) -or
                (Test-MultihopTorActive) -or
                (Test-Path -LiteralPath (Join-Path $script:MultihopDataRoot 'runtime\kill-switch-state.json')) -or
                (Test-Path -LiteralPath (Join-Path $script:MultihopDataRoot 'runtime\kill-switch-state.json.recovery'))
        }
        catch {
            $failure = $_.Exception.Message
            $guard = Join-Path $script:MultihopDataRoot 'runtime\kill-switch-state.json'
            if ((Test-Path -LiteralPath $guard) -or (Test-Path -LiteralPath "$guard.recovery")) {
                try { Enable-MultihopKillSwitchLockdown -StatePath $guard }
                catch { $failure += "`r`nKoruma kilitleme hatası: $($_.Exception.Message)" }
                finally { Stop-MultihopExitRelay; Stop-MultihopTorTransportLockdown }
            }
        }
        [pscustomobject]@{
            Kind = 'Completion'; Action = $action; Success = $success; Error = $failure; LeakReport = $leakReport
            Status = $status; Ready = $ready; Installed = $installed; Relay = $script:ExitRelay; MiddleRelay = $script:MiddleRelay
            TorStatus = $torStatus; TorReady = $torReady; TorUpstreamRelay = $script:TorUpstreamRelay; TorConnectivity = $script:LastTorConnectivityCheck
            Connectivity = $script:LastConnectivityCheck; Settings = $script:settings
            StopCancelled = $script:LastStopCancelled; StopError = $script:LastStopError
        }
'@, $false).AddArgument($Action).AddArgument($snapshot)
    $worker.Action = $Action
    $worker.NextStatusAt = [DateTime]::UtcNow.AddSeconds(5)
    $worker.Handle = $worker.Engine.BeginInvoke()
}

function Receive-MultihopUiWorker {
    $worker = $script:UiWorker
    if (-not $worker -or $script:ReceivingWorker) { return }
    $script:ReceivingWorker = $true
    try {
        $dirty = $false
        $event = $null
        for ($count = 0; $count -lt 30 -and $worker.Events.TryDequeue([ref]$event); $count++) {
            switch ($event.Kind) {
                'Progress' {
                    $script:WorkerProgress = [string]$event.Message
                    if ($script:WorkerProgress -match 'Tor başlatılıyor \(%(\d+)') { $script:TorBootstrapPercent = [int]$Matches[1] }
                    elseif ($script:WorkerProgress -match 'Tor ağına bağlanıldı') { $script:TorBootstrapPercent = 100 }
                    $dirty = $true
                }
                'Notification' { Show-MultihopNotification -Title $event.Title -Message $event.Message -Icon $event.Icon }
                'Dialog' {
                    if ($worker.Action -eq 'Connect' -and $event.Title -eq 'Multihop Hata') {
                        $script:ConnectionOperation = 'Bağlantı kurulamadı'
                        $script:WorkerProgress = [string]$event.Message
                        Refresh-MultihopMainWindow
                    }
                    elseif ($worker.Action -eq 'TorConnect' -and $event.Title -eq 'Tor Hata') {
                        $script:ConnectionOperation = 'Tor başlatılamadı'
                        $script:WorkerProgress = [string]$event.Message
                        Refresh-MultihopMainWindow
                    }
                    try { $event.Answer = Show-MultihopMessage $event.Message $event.Title $event.Buttons $event.Icon }
                    finally { $event.Signal.Set() }
                }
            }
        }
        # EndInvoke is called ONLY after completion, never waited on the UI thread.
        if ($worker.Handle -and $worker.Handle.IsCompleted) {
            $dirty = $true
            $action = $worker.Action
            try {
                $outputs = $worker.Engine.EndInvoke($worker.Handle)
                if ($action -eq 'Initialize') { $worker.NextStatusAt = [DateTime]::MinValue }
                else {
                    $result = @($outputs | Where-Object { $_.Kind -eq 'Completion' } | Select-Object -Last 1)
                    if ($result.Count -ne 1) { throw 'Arka plan işlemi sonuç döndürmedi.' }
                    $result = $result[0]
                    if ($action -eq 'Connect') { $worker.NextStatusAt = [DateTime]::UtcNow.AddSeconds(5) }
                    $worker.Status = $result.Status; $worker.Ready = $result.Ready; $worker.Installed = [bool]$result.Installed
                    $worker.TorStatus = $result.TorStatus; $worker.TorReady = $result.TorReady
                    $script:ExitRelay = $result.Relay
                    $script:MiddleRelay = $result.MiddleRelay
                    $script:TorUpstreamRelay = $result.TorUpstreamRelay
                    $script:LastConnectivityCheck = $result.Connectivity
                    $script:LastTorConnectivityCheck = $result.TorConnectivity
                    if ($result.TorStatus) { $script:TorBootstrapPercent = [int]$result.TorStatus.BootstrapProgress }
                    if ($action -ne 'Status') {
                        $script:settings = $result.Settings
                        if (-not $worker.PendingAction) { $script:ConnectionOperation = $null }
                    }
                    if ($result.Error) {
                        if ($action -in @('TorConnect', 'TorDisconnect', 'TorNewIdentity')) {
                            $torFailureSummary = if ($action -eq 'TorConnect') { 'Tor başlatılamadı' } elseif ($action -eq 'TorNewIdentity') { 'Yeni kimlik alınamadı' } else { 'Tor durdurulamadı' }
                            $worker.TorStatus = [pscustomobject]@{
                                IsRunning = ($result.TorStatus -and $result.TorStatus.IsRunning); Verified = $false
                                HasState = ($result.TorStatus -and $result.TorStatus.HasState); Mode = $(if ($result.TorStatus) { $result.TorStatus.Mode } else { 'Idle' })
                                BootstrapProgress = 0; Summary = $torFailureSummary; Details = $result.Error
                            }
                        }
                        else {
                            $failureSummary = if ($action -eq 'Connect') { 'Bağlantı kurulamadı' } else { 'Durum kontrolü başarısız' }
                            $worker.Status = [pscustomobject]@{ Summary = $failureSummary; Details = $result.Error; Verified = $false; MainRunning = $result.Status.MainRunning; ExitRunning = $result.Status.ExitRunning }
                        }
                    }
                    if ($action -in 'LeakTest','TorLeakTest') {
                        $icon = switch ($result.LeakReport.Verdict) { 'GEÇTİ' { 'Information' } 'KALDI' { 'Error' } default { 'Warning' } }
                        $text = if ($result.LeakReport) { $result.LeakReport.Text } else { "Ölçüm tamamlanamadı. $($result.Error)" }
                        Refresh-MultihopMainWindow
                        Show-MultihopMessage $text 'IP Sızıntı Testi Sonucu' 'OK' $icon | Out-Null
                    }
                    if ($action -eq 'Disconnect' -and $worker.ExitAfterStop) {
                        $worker.ExitAfterStop = $false
                        if ($result.Success) { Complete-MultihopApplicationExit }
                        elseif (-not $result.StopCancelled) {
                            $answer = Show-MultihopMessage "Bağlantı temizliği tamamlanamadı:`r`n$($result.StopError)`r`n$($result.Error)`r`n`r`nYine de çıkılsın mı? Koruma kuralları kalabilir." 'Multihop' 'YesNo' 'Warning'
                            if ($answer -eq [Windows.Forms.DialogResult]::Yes) { Complete-MultihopApplicationExit }
                        }
                    }
                }
            }
            catch {
                $worker.Failed = $true; $script:ConnectionOperation = $null
                $worker.Status = [pscustomobject]@{ Summary = 'Arka plan işlemi başarısız'; Details = $_.Exception.Message; Verified = $false; MainRunning = $false; ExitRunning = $false }
            }
            finally { $worker.Handle = $null; $worker.Action = '' }
        }
        if (-not $worker.Handle -and -not $worker.Failed -and -not $script:exiting) {
            if ($worker.PendingAction) {
                $pending = $worker.PendingAction; $worker.PendingAction = ''
                $script:ConnectionOperation = Get-MultihopOperationLabel -Action $pending
                Invoke-MultihopUiWorkerJob -Action $pending
            }
            elseif ([DateTime]::UtcNow -ge $worker.NextStatusAt) { Invoke-MultihopUiWorkerJob -Action Status }
        }
        if ($dirty) { Refresh-MultihopMainWindow }
    }
    finally { $script:ReceivingWorker = $false }
}

function Complete-MultihopApplicationExit {
    $script:exiting = $true
    if ($script:mainForm -and -not $script:mainForm.IsDisposed) { $script:mainForm.Close() }
    else { [Windows.Forms.Application]::Exit() }
}

function Close-MultihopUiWorker {
    if (-not $script:UiWorker) { return }
    # Normal exit reaches here after Disconnect completed; never abort firewall mutation.
    if ($script:UiWorker.Handle -and -not $script:UiWorker.Handle.IsCompleted) {
        throw 'Arka plan işlemi tamamlanmadan kapatılamaz.'
    }
    if ($script:UiWorker.Handle) { $script:UiWorker.Engine.EndInvoke($script:UiWorker.Handle) | Out-Null }
    $script:UiWorker.Engine.Dispose(); $script:UiWorker.Runspace.Dispose()
    $script:UiWorker.CancelSignal.Dispose()
    $script:UiWorker = $null
}


# ===== Ana Pencere =====
function Refresh-MultihopConfigLists {
    foreach ($kind in @('Main', 'Middle', 'Exit')) {
        if (-not $script:configSelectors) { continue }
        $selector = $script:configSelectors[$kind]
        if (-not $selector -or $selector.IsDisposed) { continue }
        $selector.BeginUpdate()
        try {
            $selector.Items.Clear()
            foreach ($config in @(Get-MultihopConfigs -Kind $kind)) {
                $index = $selector.Items.Add($config)
                if ($config.Path -eq $script:settings["Imported${kind}ConfigPath"]) { $selector.SelectedIndex = $index }
            }
        }
        finally { $selector.EndUpdate() }
    }
}

function Invoke-MultihopConfigSelection {
    param([ValidateSet('Main', 'Middle', 'Exit')][string]$Kind)
    $selected = $script:configSelectors[$Kind].SelectedItem
    if (-not $selected) { return }
    try { Set-MultihopSelectedConfig -Kind $Kind -Path $selected.Path }
    catch { Show-MultihopMessage $_.Exception.Message 'Config seçilemedi' 'OK' 'Error' | Out-Null }
    Refresh-MultihopConfigLists
    Refresh-MultihopMainWindow
}

function Show-MultihopRemoveConfigDialog {
    param([ValidateSet('Main', 'Middle', 'Exit')][string]$Kind)
    $selected = $script:configSelectors[$Kind].SelectedItem
    if (-not $selected) { return }
    try {
        Assert-MultihopConfigChangesAllowed
        $answer = Show-MultihopMessage "'$($selected.Name)' configi kaldırılsın mı?" "$Kind config kaldır" 'YesNo' 'Question'
        if ($answer -ne [Windows.Forms.DialogResult]::Yes) { return }
        Remove-MultihopSavedConfig -Kind $Kind -Path $selected.Path
    }
    catch { Show-MultihopMessage $_.Exception.Message 'Config kaldırılamadı' 'OK' 'Error' | Out-Null }
    Refresh-MultihopConfigLists
    Refresh-MultihopMainWindow
}

function Get-MultihopTorExitCountryOptions {
    return @(
        [pscustomobject]@{ Label = 'Otomatik (En hızlı)'; Value = '' }
        [pscustomobject]@{ Label = 'Hollanda ({nl})'; Value = '{nl}' }
        [pscustomobject]@{ Label = 'Almanya ({de})'; Value = '{de}' }
        [pscustomobject]@{ Label = 'İsviçre ({ch})'; Value = '{ch}' }
        [pscustomobject]@{ Label = 'İsveç ({se})'; Value = '{se}' }
        [pscustomobject]@{ Label = 'İzlanda ({is})'; Value = '{is}' }
        [pscustomobject]@{ Label = 'Romanya ({ro})'; Value = '{ro}' }
        [pscustomobject]@{ Label = 'Birleşik Krallık ({gb})'; Value = '{gb}' }
        [pscustomobject]@{ Label = 'ABD ({us})'; Value = '{us}' }
    )
}

function Show-MultihopTorBridgesDialog {
    $form = New-Object System.Windows.Forms.Form
    $form.Text = 'Tor Köprüleri (Bridge)'
    $form.ClientSize = New-Object System.Drawing.Size(620, 390)
    $form.StartPosition = 'CenterParent'
    $form.FormBorderStyle = 'FixedDialog'
    $form.MaximizeBox = $false

    $title = New-Object System.Windows.Forms.Label
    $title.Text = 'Tor Köprüleri'
    $title.Font = New-Object System.Drawing.Font('Segoe UI', 17, [System.Drawing.FontStyle]::Bold)
    $title.Location = New-Object System.Drawing.Point(24, 18)
    $title.Size = New-Object System.Drawing.Size(560, 34)
    $form.Controls.Add($title)

    $desc = New-Object System.Windows.Forms.Label
    $desc.Text = 'Her satıra bir obfs4 veya webtunnel köprü satırı yapıştırın. Boş bırakırsanız doğrudan Tor giriş düğümleri kullanılır.'
    $desc.Location = New-Object System.Drawing.Point(24, 58)
    $desc.Size = New-Object System.Drawing.Size(572, 34)
    $form.Controls.Add($desc)

    $box = New-Object System.Windows.Forms.TextBox
    $box.Multiline = $true
    $box.ScrollBars = 'Both'
    $box.WordWrap = $false
    $box.Font = New-Object System.Drawing.Font('Consolas', 9)
    $box.Location = New-Object System.Drawing.Point(24, 100)
    $box.Size = New-Object System.Drawing.Size(572, 210)
    $box.Text = [string]$script:settings['TorBridges']
    $form.Controls.Add($box)

    $btnClear = New-Object MultihopDarkButton
    $btnClear.Text = 'Temizle'
    $btnClear.Location = New-Object System.Drawing.Point(24, 330)
    $btnClear.Size = New-Object System.Drawing.Size(108, 36)
    $btnClear.Add_Click({ $box.Text = '' })
    $form.Controls.Add($btnClear)

    $btnOK = New-Object MultihopDarkButton
    $btnOK.TorPrimary = $true
    $btnOK.Text = 'Kaydet'
    $btnOK.Location = New-Object System.Drawing.Point(376, 330)
    $btnOK.Size = New-Object System.Drawing.Size(104, 36)
    $btnOK.Add_Click({
        try {
            $null = Format-MultihopTorBridges -Bridges $box.Text
            $script:settings['TorBridges'] = $box.Text.Trim()
            Save-MultihopSettings
            $form.DialogResult = [System.Windows.Forms.DialogResult]::OK
            $form.Close()
        }
        catch {
            Show-MultihopMessage $_.Exception.Message 'Geçersiz Köprü Satırı' 'OK' 'Error' | Out-Null
        }
    })
    $form.Controls.Add($btnOK)

    $btnCancel = New-Object MultihopDarkButton
    $btnCancel.Text = 'İptal'
    $btnCancel.DialogResult = 'Cancel'
    $btnCancel.Location = New-Object System.Drawing.Point(492, 330)
    $btnCancel.Size = New-Object System.Drawing.Size(104, 36)
    $form.Controls.Add($btnCancel)

    $form.CancelButton = $btnCancel
    Set-MultihopDarkTheme -Root $form
    $desc.ForeColor = $script:UiColors.Muted
    try { [void]$form.ShowDialog($script:mainForm) }
    finally { $form.Dispose() }
}

function Set-MultihopActiveTab {
    param([ValidateSet('Multihop', 'Tor')][string]$Tab = 'Multihop')
    $script:ActiveMainTab = $Tab
    $isTor = $Tab -eq 'Tor'
    if ($script:navBar -and -not $script:navBar.IsDisposed) {
        $targetIndex = if ($isTor) { 1 } else { 0 }
        if ($script:navBar.SelectedIndex -ne $targetIndex) { $script:navBar.SelectedIndex = $targetIndex }
    }
    if ($script:headingLabel -and -not $script:headingLabel.IsDisposed) {
        $script:headingLabel.Text = if ($isTor) { 'Tor' } else { 'Multihop' }
    }
    if ($script:eyebrowLabel -and -not $script:eyebrowLabel.IsDisposed) {
        $script:eyebrowLabel.Text = if ($isTor) { 'TOR AĞI  /  TAM TÜNEL' } else { 'WIREGUARD  /  MULTIHOP' }
    }
    if ($script:torPanel -and -not $script:torPanel.IsDisposed) {
        $script:torPanel.Visible = $isTor
        if ($isTor) { $script:torPanel.BringToFront() }
    }
    if ($script:multihopViewControls) {
        foreach ($ctrl in $script:multihopViewControls) {
            if ($ctrl -and -not $ctrl.IsDisposed) {
                if ($isTor) { $ctrl.Visible = $false }
                elseif ($ctrl.Name -in @('LabelMiddle', 'SelectMiddle', 'ImportMiddle', 'RemoveMiddle')) { $ctrl.Visible = [bool]$script:settings.MiddleEnabled }
                else { $ctrl.Visible = $true }
            }
        }
    }
    Refresh-MultihopMainWindow
}

function Refresh-MultihopMainWindow {
    if (-not $script:mainStatusLabel -or $script:mainStatusLabel.IsDisposed) { return }

    $mainImported = Test-MultihopSelectedConfigExists -Kind Main
    $exitImported = Test-MultihopSelectedConfigExists -Kind Exit
    $middleReady = -not $script:settings.MiddleEnabled -or (Test-MultihopSelectedConfigExists Middle)
    $isTorTab = ($script:ActiveMainTab -eq 'Tor')
    foreach ($name in @('LabelMiddle', 'SelectMiddle', 'ImportMiddle', 'RemoveMiddle')) {
        if ($script:mainForm.Controls[$name]) { $script:mainForm.Controls[$name].Visible = (-not $isTorTab) -and [bool]$script:settings.MiddleEnabled }
    }
    if ($script:mainForm.Controls['ToggleMiddle']) {
        $script:mainForm.Controls['ToggleMiddle'].Text = if ($script:settings.MiddleEnabled) { '− Hop Çıkar' } else { '+ Hop Ekle' }
    }
    if ($script:UiWorker) {
        $wireGuardFound = [bool]$script:UiWorker.Ready.WireGuard
        $torReady = $script:UiWorker.TorReady
    }
    else {
        $wireGuardFound = Test-Path -LiteralPath $script:settings["WireGuardExe"] -PathType Leaf
        $torReady = Test-MultihopTorPrerequisites
    }
    if (-not $torReady) { $torReady = Test-MultihopTorPrerequisites }
    $script:mainStatusLabel.Text = (@(foreach ($kind in @(Get-MultihopActiveKinds)) {
        "$kind`: $(if (Test-MultihopSelectedConfigExists $kind) { 'Hazır' } else { 'Eksik' })"
    }) -join '   /   ') + "   /   WireGuard: $(if ($wireGuardFound) { 'Hazır' } else { 'Bulunamadı' })"

    $busy = -not [string]::IsNullOrWhiteSpace($script:ConnectionOperation)
    $canCancel = $script:UiWorker -and ($script:UiWorker.Action -in @('Connect', 'TorConnect', 'TorNewIdentity') -or $script:UiWorker.PendingAction -in @('Connect', 'TorConnect', 'TorNewIdentity'))
    $canCancelTor = $script:UiWorker -and ($script:UiWorker.Action -in @('TorConnect', 'TorNewIdentity') -or $script:UiWorker.PendingAction -in @('TorConnect', 'TorNewIdentity'))

    $status = $null
    $torStatus = $null
    if ($busy) {
        $script:connectionSummaryLabel.Text = $script:ConnectionOperation
        $script:connectionSummaryLabel.ForeColor = $script:UiColors.Warning
        if ($script:WorkerProgress) { $script:connectionDetailsBox.Text = $script:WorkerProgress }
        $status = if ($script:UiWorker) { $script:UiWorker.Status } else { $null }
        $torStatus = if ($script:UiWorker) { $script:UiWorker.TorStatus } else { $null }
    }
    else {
        try {
            $status = if ($script:UiWorker) { $script:UiWorker.Status } else { Get-MultihopConnectionStatus }
            if (-not $status) {
                $status = [pscustomobject]@{ Summary = 'Durum kontrol ediliyor...'; Details = 'İlk durum kontrolü arka planda çalışıyor.'; Verified = $false; MainRunning = $false; ExitRunning = $false }
            }
            $script:connectionSummaryLabel.Text = $status.Summary
            if ($script:connectionDetailsBox.Text -ne $status.Details) {
                $selectionStart = $script:connectionDetailsBox.SelectionStart
                $selectionLength = $script:connectionDetailsBox.SelectionLength
                $script:connectionDetailsBox.Text = $status.Details
                $selectionStart = [math]::Min($selectionStart, $script:connectionDetailsBox.TextLength)
                $script:connectionDetailsBox.Select($selectionStart, [math]::Min($selectionLength, $script:connectionDetailsBox.TextLength - $selectionStart))
            }
            $script:connectionSummaryLabel.ForeColor = if ($status.Verified) { $script:UiColors.Accent }
                elseif ($status.MainRunning -or $status.MiddleRunning -or $status.ExitRunning) { $script:UiColors.Warning }
                else { $script:UiColors.Text }
        }
        catch {
            $script:connectionSummaryLabel.Text = 'Bağlantı durumu okunamadı'
            $script:connectionSummaryLabel.ForeColor = $script:UiColors.Warning
            $script:connectionDetailsBox.Text = $_.Exception.Message
        }
        try {
            $torStatus = if ($script:UiWorker) { $script:UiWorker.TorStatus } else { Get-MultihopTorStatus }
        }
        catch {
            $torStatus = [pscustomobject]@{ IsRunning = $false; Verified = $false; HasState = $false; Mode = 'Idle'; BootstrapProgress = 0; Summary = 'Tor durumu okunamadı'; Details = $_.Exception.Message }
        }
    }
    if (-not $torStatus) {
        $torStatus = [pscustomobject]@{ IsRunning = $false; Verified = $false; HasState = $false; Mode = 'Idle'; BootstrapProgress = 0; Summary = 'Tor kapalı'; Details = 'Tor durumu kontrol ediliyor...' }
    }
    $torActive = [bool]($torStatus.IsRunning -or $torStatus.HasState)
    $multihopRunning = [bool]($status -and $status.MainRunning -and $status.ExitRunning)

    if ($script:chainLabel) {
        $baseChain = if ($script:settings.MiddleEnabled) { 'CİHAZ → MAIN → MIDDLE → EXIT' } else { 'CİHAZ → MAIN → EXIT' }
        $script:chainLabel.Text = if ($torActive -and $multihopRunning) { "$baseChain → TOR → İNTERNET" } else { "$baseChain → İNTERNET" }
    }

    $installed = if ($script:UiWorker) { $script:UiWorker.Installed }
        else {
            (Test-WireGuardTunnelInstalled -ConfigPath $script:settings["RuntimeMainConfigPath"]) -or
            (Test-WireGuardTunnelInstalled -ConfigPath $script:settings["RuntimeMiddleConfigPath"]) -or
            (Test-WireGuardTunnelInstalled -ConfigPath $script:settings["RuntimeExitConfigPath"]) -or
            (Test-WireGuardTunnelInstalled -ConfigPath (Join-Path $script:MultihopDataRoot 'runtime\Main.dns.conf')) -or
            (Test-MultihopTorActive) -or
            (Test-Path -LiteralPath (Join-Path $script:MultihopDataRoot 'runtime\kill-switch-state.json')) -or
            (Test-Path -LiteralPath (Join-Path $script:MultihopDataRoot 'runtime\kill-switch-state.json.recovery'))
        }
    $workerFailed = [bool]($script:UiWorker -and $script:UiWorker.Failed)
    $canEditConfigs = -not $busy -and -not $installed -and -not $workerFailed
    foreach ($button in @($script:mainForm.Controls | Where-Object { $_ -is [System.Windows.Forms.Button] })) {
        $button.Enabled = -not $busy
        if ($button.Name -eq 'Connect') { $button.Enabled = -not $busy -and -not $installed -and $mainImported -and $middleReady -and $exitImported -and $wireGuardFound }
        if ($button.Name -eq 'Disconnect') { $button.Enabled = -not $busy -or $canCancel }
        if ($button.Name -eq 'LeakTest') {
            $button.Enabled = $script:UiWorker -and -not $busy -and -not $workerFailed -and -not $torActive -and
                $status.MainOnlyVerified -and $status.ProtectionVerified
        }
        if ($button.Name -in @('ImportMain', 'ImportMiddle', 'ImportExit', 'Settings', 'ToggleMiddle')) { $button.Enabled = $canEditConfigs }
        if ($button.Name -in @('RemoveMain', 'RemoveMiddle', 'RemoveExit')) { $button.Enabled = $canEditConfigs -and $null -ne $script:configSelectors[$button.Tag].SelectedItem }
    }
    foreach ($kind in @('Main', 'Middle', 'Exit')) {
        if ($script:configSelectors -and $script:configSelectors[$kind]) { $script:configSelectors[$kind].Enabled = $canEditConfigs -and $script:configSelectors[$kind].Items.Count -gt 0 }
    }

    # Update Top Navigation Bar status indicator dots.
    if ($script:navBar -and -not $script:navBar.IsDisposed) {
        $script:navBar.MultihopState = if ($status -and $status.Verified) { 1 }
            elseif ($status -and ($status.MainRunning -or $status.MiddleRunning -or $status.ExitRunning)) { 2 }
            else { 0 }
        $script:navBar.TorState = if ($torStatus.Verified) { 1 }
            elseif ($torActive -or ($busy -and $script:ConnectionOperation -like '*Tor*')) { 2 }
            else { 0 }
    }

    # Update Tor Panel controls.
    $torCanConnect = -not $busy -and -not $workerFailed -and $torReady.Ready -and -not $torActive -and (-not $installed -or $multihopRunning)
    $torCanDisconnect = (-not $busy -and -not $workerFailed -and $torActive) -or $canCancelTor
    $torCanNewId = -not $busy -and -not $workerFailed -and [bool]$torStatus.IsRunning
    $torCanEditSettings = -not $busy -and -not $workerFailed -and -not $torActive

    if ($script:torPanel -and -not $script:torPanel.IsDisposed) {
        if ($busy -and ($script:ConnectionOperation -like '*Tor*')) {
            $script:torSummaryLabel.Text = $script:ConnectionOperation
            $script:torSummaryLabel.ForeColor = $script:UiColors.Warning
            if ($script:WorkerProgress) { $script:torDetailsBox.Text = $script:WorkerProgress }
            $script:torProgressBar.Value = [int]$script:TorBootstrapPercent
        }
        else {
            $script:torSummaryLabel.Text = $torStatus.Summary
            $script:torSummaryLabel.ForeColor = if ($torStatus.Verified) { $script:UiColors.TorAccent }
                elseif ($torActive) { $script:UiColors.Warning }
                else { $script:UiColors.Text }
            if ($script:torDetailsBox.Text -ne $torStatus.Details) {
                $script:torDetailsBox.Text = $torStatus.Details
            }
            $script:torProgressBar.Value = if ($torStatus.Verified) { 100 } else { [int]$torStatus.BootstrapProgress }
        }
        $nextModeText = if ($multihopRunning -or ($torActive -and $torStatus.Mode -eq 'MultihopTor')) {
            if ($script:settings.MiddleEnabled) { 'CİHAZ  →  MAIN  →  MIDDLE  →  EXIT  →  TOR AĞI  →  İNTERNET' } else { 'CİHAZ  →  MAIN  →  EXIT  →  TOR AĞI  →  İNTERNET' }
        } else {
            'CİHAZ  →  TORTUN  →  TOR AĞI (3 DÜĞÜM)  →  İNTERNET'
        }
        $script:torChainLabel.Text = $nextModeText
        $script:torChainLabel.ForeColor = if ($torStatus.Verified) { $script:UiColors.TorAccent } else { $script:UiColors.Muted }
        $modeShort = if ($multihopRunning -or ($torActive -and $torStatus.Mode -eq 'MultihopTor')) { 'Multihop + Tor' } else { 'Bağımsız Tor' }
        $script:torMetaLabel.Text = "tor.exe: $(if ($torReady.TorExeFound) { 'Hazır' } else { 'Eksik' })   /   TUN (sing-box): $(if ($torReady.TorTunExeFound -and $torReady.WintunFound) { 'Hazır' } else { 'Eksik' })   /   Mod: $modeShort"
        if ($script:torModeBadge) {
            $script:torModeBadge.Text = "Mod: $modeShort"
            $script:torModeBadge.ForeColor = if ($torStatus.Verified) { $script:UiColors.TorAccent } else { $script:UiColors.Muted }
        }
        if ($script:torExeBox -and $script:torExeBox.Text -ne [string]$script:settings['TorExe']) {
            $script:torExeBox.Text = [string]$script:settings['TorExe']
        }
        if ($script:torAutoStartCheck -and $script:torAutoStartCheck.Checked -ne [bool]$script:settings.TorAutoStartWithMultihop) {
            $script:SuppressTorUiEvents = $true
            try { $script:torAutoStartCheck.Checked = [bool]$script:settings.TorAutoStartWithMultihop }
            finally { $script:SuppressTorUiEvents = $false }
        }
        if ($script:torBridgesBtn) {
            $bridgeCount = @(try { Format-MultihopTorBridges -Bridges ([string]$script:settings['TorBridges']) } catch { @() }).Count
            $script:torBridgesBtn.Text = if ($bridgeCount -gt 0) { "Köprüler ($bridgeCount)" } else { 'Köprüler...' }
        }
        if ($script:torConnectBtn) { $script:torConnectBtn.Enabled = $torCanConnect }
        if ($script:torDisconnectBtn) { $script:torDisconnectBtn.Enabled = $torCanDisconnect }
        if ($script:torNewIdBtn) { $script:torNewIdBtn.Enabled = $torCanNewId }
        if ($script:torLeakBtn) { $script:torLeakBtn.Enabled = $script:UiWorker -and $torCanNewId -and $torStatus.Verified }
        foreach ($ctrl in @($script:torAutoStartCheck, $script:torExeBox, $script:torBrowseExeBtn, $script:torExitCountryCombo, $script:torMtuBox, $script:torBridgesBtn, $script:torBrowseTunBtn)) {
            if ($ctrl) { $ctrl.Enabled = $torCanEditSettings }
        }
    }

    if ($script:trayImportMiddleItem) { $script:trayImportMiddleItem.Visible = [bool]$script:settings.MiddleEnabled }
    if ($script:trayConnectItem) { $script:trayConnectItem.Enabled = -not $busy -and -not $installed -and $mainImported -and $middleReady -and $exitImported -and $wireGuardFound }
    if ($script:trayDisconnectItem) { $script:trayDisconnectItem.Enabled = -not $busy -or $canCancel }
    if ($script:trayTorConnectItem) { $script:trayTorConnectItem.Enabled = $torCanConnect }
    if ($script:trayTorDisconnectItem) { $script:trayTorDisconnectItem.Enabled = $torCanDisconnect }
    if ($script:trayTorNewIdItem) { $script:trayTorNewIdItem.Enabled = $torCanNewId }
    foreach ($item in @($script:trayImportMainItem, $script:trayImportMiddleItem, $script:trayImportExitItem, $script:traySettingsItem)) {
        if ($item) { $item.Enabled = $canEditConfigs }
    }
}

function Show-MultihopMainWindow {
    param([ValidateSet('', 'Multihop', 'Tor')][string]$Tab = '')
    if (-not $script:mainForm -or $script:mainForm.IsDisposed) { return }
    if (-not [string]::IsNullOrWhiteSpace($Tab)) { Set-MultihopActiveTab -Tab $Tab }
    else { Refresh-MultihopMainWindow }
    $script:mainForm.Show()
    if ($script:mainForm.WindowState -eq [System.Windows.Forms.FormWindowState]::Minimized) {
        $script:mainForm.WindowState = [System.Windows.Forms.FormWindowState]::Normal
    }
    $script:mainForm.Activate() | Out-Null
}

function Exit-MultihopApplication {
    if ($script:UiWorker) { Start-MultihopUiOperation -Action Exit; return }
    if (-not (Stop-MultihopConnection -ShowError:$false)) {
        if ($script:LastStopCancelled) { return }
        $message = "Baglanti temizligi tamamlanamadi:`r`n$($script:LastStopError)`r`n`r`n" +
            "Uygulamadan yine de cikilsin mi? Aktif tunel veya koruma kurallari kalabilir."
        $answer = [System.Windows.Forms.MessageBox]::Show(
            $message,
            "Multihop Cikis Hatasi",
            [System.Windows.Forms.MessageBoxButtons]::YesNo,
            [System.Windows.Forms.MessageBoxIcon]::Warning
        )
        if ($answer -ne [System.Windows.Forms.DialogResult]::Yes) { return }
        try { Add-MultihopLog "Temizlik hatasina ragmen kullanici istegiyle cikiliyor." } catch { }
    }
    $script:exiting = $true
    if ($script:mainForm -and -not $script:mainForm.IsDisposed) {
        $script:mainForm.Close()
    }
    else {
        [System.Windows.Forms.Application]::Exit()
    }
}

function New-MultihopMainWindow {
    $script:mainForm = New-Object System.Windows.Forms.Form
    $script:mainForm.Text = "WireGuard Multihop"
    $availableHeight = [System.Windows.Forms.Screen]::PrimaryScreen.WorkingArea.Height - 48
    $script:mainForm.ClientSize = New-Object System.Drawing.Size(780, ([math]::Min(812, $availableHeight)))
    $script:mainForm.AutoScroll = $true
    $script:mainForm.AutoScrollMinSize = New-Object System.Drawing.Size(0, 812)
    $script:mainForm.Font = New-Object System.Drawing.Font("Segoe UI", 9)
    $script:mainForm.StartPosition = "CenterScreen"
    $script:mainForm.FormBorderStyle = "FixedSingle"
    $script:mainForm.MaximizeBox = $false
    $script:mainForm.Add_FormClosing({
        param($sender, $eventArgs)
        if (-not $script:exiting -and $eventArgs.CloseReason -eq [System.Windows.Forms.CloseReason]::UserClosing) {
            $eventArgs.Cancel = $true
            $sender.Hide()
        }
    })

    $heading = New-Object System.Windows.Forms.Label
    $heading.Text = "Multihop"
    $heading.Font = New-Object System.Drawing.Font("Segoe UI", 25, [System.Drawing.FontStyle]::Bold)
    $heading.Location = New-Object System.Drawing.Point(28, 38)
    $heading.Size = New-Object System.Drawing.Size(204, 48)
    $script:headingLabel = $heading
    $script:mainForm.Controls.Add($heading)

    $eyebrow = New-Object System.Windows.Forms.Label
    $eyebrow.Text = "WIREGUARD  /  MULTIHOP"
    $eyebrow.Font = New-Object System.Drawing.Font("Segoe UI", 8, [System.Drawing.FontStyle]::Bold)
    $eyebrow.Location = New-Object System.Drawing.Point(31, 22)
    $eyebrow.Size = New-Object System.Drawing.Size(210, 18)
    $script:eyebrowLabel = $eyebrow
    $script:mainForm.Controls.Add($eyebrow)

    $navBar = New-Object MultihopDarkNavBar
    $navBar.Name = 'NavBar'
    $navBar.Font = New-Object System.Drawing.Font('Segoe UI', 10, [System.Drawing.FontStyle]::Bold)
    $navBar.Location = New-Object System.Drawing.Point(242, 44)
    $navBar.Size = New-Object System.Drawing.Size(362, 42)
    $navBar.AccessibleName = 'Bölüm menüsü'
    $navBar.Add_SelectedIndexChanged({
        param($sender, $eventArgs)
        Set-MultihopActiveTab -Tab $(if ($sender.SelectedIndex -eq 1) { 'Tor' } else { 'Multihop' })
    })
    $script:navBar = $navBar
    $script:mainForm.Controls.Add($navBar)

    $divider = New-Object System.Windows.Forms.Panel
    $divider.Location = New-Object System.Drawing.Point(28, 108)
    $divider.Size = New-Object System.Drawing.Size(724, 1)
    $script:mainForm.Controls.Add($divider)

    $script:mainStatusLabel = New-Object System.Windows.Forms.Label
    $script:mainStatusLabel.Location = New-Object System.Drawing.Point(28, 282)
    $script:mainStatusLabel.Size = New-Object System.Drawing.Size(724, 24)
    $script:mainForm.Controls.Add($script:mainStatusLabel)

    $script:connectionSummaryLabel = New-Object System.Windows.Forms.Label
    $script:connectionSummaryLabel.Font = New-Object System.Drawing.Font("Segoe UI", 16, [System.Drawing.FontStyle]::Bold)
    $script:connectionSummaryLabel.Location = New-Object System.Drawing.Point(28, 131)
    $script:connectionSummaryLabel.Size = New-Object System.Drawing.Size(724, 36)
    $script:mainForm.Controls.Add($script:connectionSummaryLabel)

    $chain = New-Object System.Windows.Forms.Label
    $chain.Text = "CİHAZ    →    MAIN    →    EXIT    →    İNTERNET"
    $script:chainLabel = $chain
    $chain.Font = New-Object System.Drawing.Font("Segoe UI", 9)
    $chain.Location = New-Object System.Drawing.Point(30, 177)
    $chain.Size = New-Object System.Drawing.Size(724, 22)
    $script:mainForm.Controls.Add($chain)

    $detailsHeading = New-Object System.Windows.Forms.Label
    $detailsHeading.Text = "BAĞLANTI AYRINTILARI"
    $detailsHeading.Font = New-Object System.Drawing.Font("Segoe UI", 8, [System.Drawing.FontStyle]::Bold)
    $detailsHeading.Location = New-Object System.Drawing.Point(28, 508)
    $detailsHeading.Size = New-Object System.Drawing.Size(500, 22)
    $script:mainForm.Controls.Add($detailsHeading)

    $script:connectionDetailsBox = New-Object System.Windows.Forms.TextBox
    $script:connectionDetailsBox.Multiline = $true
    $script:connectionDetailsBox.ReadOnly = $true
    $script:connectionDetailsBox.TabIndex = 8
    $script:connectionDetailsBox.ScrollBars = "Vertical"
    $script:connectionDetailsBox.Font = New-Object System.Drawing.Font("Consolas", 9)
    $script:connectionDetailsBox.Location = New-Object System.Drawing.Point(28, 536)
    $script:connectionDetailsBox.Size = New-Object System.Drawing.Size(724, 174)
    $script:mainForm.Controls.Add($script:connectionDetailsBox)

    $configHeading = New-Object System.Windows.Forms.Label
    $configHeading.Text = 'CONFIG LİSTESİ  /  EKLENME TARİHİ'
    $configHeading.Font = New-Object System.Drawing.Font('Segoe UI', 8, [System.Drawing.FontStyle]::Bold)
    $configHeading.Location = New-Object System.Drawing.Point(28, 324)
    $configHeading.Size = New-Object System.Drawing.Size(480, 22)
    $script:mainForm.Controls.Add($configHeading)
    $script:configSelectors = @{}
    $row = 0
    foreach ($kind in @('Main', 'Middle', 'Exit')) {
        $label = New-Object System.Windows.Forms.Label
        $label.Name = "Label$kind"
        $label.Text = $kind
        $label.Location = New-Object System.Drawing.Point(28, (363 + $row * 46))
        $label.Size = New-Object System.Drawing.Size(60, 24)
        $script:mainForm.Controls.Add($label)
        $selector = New-Object MultihopDarkComboBox
        $selector.Name = "Select$kind"
        $selector.Tag = $kind
        $selector.DisplayMember = 'DisplayName'
        $selector.DropDownWidth = 654
        $selector.AccessibleName = "$kind config seç"
        $selector.Location = New-Object System.Drawing.Point(98, (356 + $row * 46))
        $selector.Size = New-Object System.Drawing.Size(392, 34)
        $selector.Add_SelectionChangeCommitted({ param($sender, $eventArgs) Invoke-MultihopConfigSelection -Kind $sender.Tag })
        $script:configSelectors[$kind] = $selector
        $script:mainForm.Controls.Add($selector)
        $remove = New-Object MultihopDarkButton
        $remove.Name = "Remove$kind"
        $remove.Tag = $kind
        $remove.Text = 'Kaldır'
        $remove.AccessibleName = "$kind config kaldır"
        $remove.Location = New-Object System.Drawing.Point(650, (352 + $row * 46))
        $remove.Size = New-Object System.Drawing.Size(102, 36)
        $remove.Add_Click({ param($sender, $eventArgs) Show-MultihopRemoveConfigDialog -Kind $sender.Tag })
        $script:mainForm.Controls.Add($remove)
        $import = New-Object MultihopDarkButton
        $import.Name = "Import$kind"
        $import.Tag = $kind
        $import.Text = 'İçe Aktar'
        $import.Location = New-Object System.Drawing.Point(502, (352 + $row * 46))
        $import.Size = New-Object System.Drawing.Size(136, 36)
        $import.Add_Click({ param($sender, $eventArgs) Show-MultihopImportDialog -Kind $sender.Tag; Request-MultihopUiStatus; Refresh-MultihopMainWindow })
        $script:mainForm.Controls.Add($import)
        $row++
    }

    $toggle = New-Object MultihopDarkButton
    $toggle.Name = 'ToggleMiddle'
    $toggle.Location = New-Object System.Drawing.Point(580, 312)
    $toggle.Size = New-Object System.Drawing.Size(172, 34)
    $toggle.Add_Click({ Invoke-MultihopToggleMiddle })
    $script:mainForm.Controls.Add($toggle)

    $buttons = @(
        @{ Name = "Connect"; Text = "Bağlan"; X = 28; Y = 218; Width = 224; Height = 44; Action = { Start-MultihopUiOperation -Action Connect } },
        @{ Name = "Disconnect"; Text = "Bağlantıyı Kes"; X = 268; Y = 218; Width = 216; Height = 44; Action = { Start-MultihopUiOperation -Action Disconnect } },
        @{ Name = "Settings"; Text = "Ayarlar"; X = 622; Y = 46; Width = 130; Height = 38; Action = { Show-MultihopSettingsDialog; Request-MultihopUiStatus; Refresh-MultihopMainWindow } },
        @{ Name = "Configs"; Text = "Configleri Göster"; X = 500; Y = 218; Width = 252; Height = 44; Action = { Show-MultihopImportedConfigs } },
        @{ Name = "LeakTest"; Text = "IP Sızıntı Testi"; X = 580; Y = 496; Width = 172; Height = 34; Action = { Start-MultihopUiOperation -Action LeakTest } },
        @{ Name = "Refresh"; Text = "Durumu Yenile"; X = 28; Y = 728; Width = 352; Height = 36; Action = { Refresh-MultihopConfigLists; Request-MultihopUiStatus; Refresh-MultihopMainWindow } },
        @{ Name = "Exit"; Text = "Çıkış"; X = 396; Y = 728; Width = 356; Height = 36; Action = { Start-MultihopUiOperation -Action Exit } }
    )
    foreach ($entry in $buttons) {
        $button = New-Object MultihopDarkButton
        $button.Name = $entry.Name
        $button.Text = $entry.Text
        $button.Primary = $entry.Name -eq 'Connect'
        $button.Font = New-Object System.Drawing.Font("Segoe UI", 9, [System.Drawing.FontStyle]::Bold)
        $button.Location = New-Object System.Drawing.Point($entry.X, $entry.Y)
        $button.Size = New-Object System.Drawing.Size($entry.Width, $entry.Height)
        $button.Add_Click($entry.Action)
        $script:mainForm.Controls.Add($button)
    }

    $hint = New-Object System.Windows.Forms.Label
    $hint.Text = "Pencereyi kapatırsanız uygulama sistem tepsisinde çalışmaya devam eder."
    $hint.Font = New-Object System.Drawing.Font("Segoe UI", 8)
    $hint.Location = New-Object System.Drawing.Point(28, 777)
    $hint.Size = New-Object System.Drawing.Size(724, 20)
    $script:mainForm.Controls.Add($hint)

    # Dedicated Tor workspace (overlays content region when Tor tab is selected).
    $torPanel = New-Object System.Windows.Forms.Panel
    $torPanel.Name = 'TorPanel'
    $torPanel.Location = New-Object System.Drawing.Point(0, 110)
    $torPanel.Size = New-Object System.Drawing.Size(780, 608)
    $torPanel.Visible = $false
    $script:torPanel = $torPanel

    $torSummary = New-Object System.Windows.Forms.Label
    $torSummary.Name = 'TorSummary'
    $torSummary.Font = New-Object System.Drawing.Font('Segoe UI', 16, [System.Drawing.FontStyle]::Bold)
    $torSummary.Location = New-Object System.Drawing.Point(28, 21)
    $torSummary.Size = New-Object System.Drawing.Size(724, 36)
    $torSummary.Text = 'Tor kapalı'
    $script:torSummaryLabel = $torSummary
    $torPanel.Controls.Add($torSummary)

    $torChain = New-Object System.Windows.Forms.Label
    $torChain.Name = 'TorChain'
    $torChain.Font = New-Object System.Drawing.Font('Segoe UI', 9)
    $torChain.Location = New-Object System.Drawing.Point(30, 67)
    $torChain.Size = New-Object System.Drawing.Size(724, 22)
    $torChain.Text = 'CİHAZ  →  TORTUN  →  TOR AĞI (3 DÜĞÜM)  →  İNTERNET'
    $script:torChainLabel = $torChain
    $torPanel.Controls.Add($torChain)

    $torConnect = New-Object MultihopDarkButton
    $torConnect.Name = 'TorConnect'
    $torConnect.Text = "Tor'u Aktif Et"
    $torConnect.TorPrimary = $true
    $torConnect.Font = New-Object System.Drawing.Font('Segoe UI', 9, [System.Drawing.FontStyle]::Bold)
    $torConnect.Location = New-Object System.Drawing.Point(28, 108)
    $torConnect.Size = New-Object System.Drawing.Size(172, 44)
    $torConnect.Add_Click({ Start-MultihopUiOperation -Action TorConnect })
    $script:torConnectBtn = $torConnect
    $torPanel.Controls.Add($torConnect)

    $torDisconnect = New-Object MultihopDarkButton
    $torDisconnect.Name = 'TorDisconnect'
    $torDisconnect.Text = "Tor'u Durdur"
    $torDisconnect.Font = New-Object System.Drawing.Font('Segoe UI', 9, [System.Drawing.FontStyle]::Bold)
    $torDisconnect.Location = New-Object System.Drawing.Point(212, 108)
    $torDisconnect.Size = New-Object System.Drawing.Size(172, 44)
    $torDisconnect.Add_Click({ Start-MultihopUiOperation -Action TorDisconnect })
    $script:torDisconnectBtn = $torDisconnect
    $torPanel.Controls.Add($torDisconnect)

    $torNewId = New-Object MultihopDarkButton
    $torNewId.Name = 'TorNewIdentity'
    $torNewId.Text = 'Yeni Kimlik (Devre)'
    $torNewId.Font = New-Object System.Drawing.Font('Segoe UI', 9, [System.Drawing.FontStyle]::Bold)
    $torNewId.Location = New-Object System.Drawing.Point(396, 108)
    $torNewId.Size = New-Object System.Drawing.Size(172, 44)
    $torNewId.Add_Click({ Start-MultihopUiOperation -Action TorNewIdentity })
    $script:torNewIdBtn = $torNewId
    $torPanel.Controls.Add($torNewId)

    $torLeak = New-Object MultihopDarkButton
    $torLeak.Name = 'TorLeakTest'
    $torLeak.Text = 'IP Sızıntı Testi'
    $torLeak.Enabled = $false
    $torLeak.Font = New-Object System.Drawing.Font('Segoe UI', 9, [Drawing.FontStyle]::Bold)
    $torLeak.Location = New-Object System.Drawing.Point(580, 108)
    $torLeak.Size = New-Object System.Drawing.Size(172, 44)
    $torLeak.Add_Click({ Start-MultihopUiOperation -Action TorLeakTest })
    $script:torLeakBtn = $torLeak
    $torPanel.Controls.Add($torLeak)

    $torProgress = New-Object MultihopDarkProgressBar
    $torProgress.Name = 'TorProgress'
    $torProgress.Location = New-Object System.Drawing.Point(28, 164)
    $torProgress.Size = New-Object System.Drawing.Size(724, 5)
    $script:torProgressBar = $torProgress
    $torPanel.Controls.Add($torProgress)

    $torMeta = New-Object System.Windows.Forms.Label
    $torMeta.Name = 'TorMeta'
    $torMeta.Location = New-Object System.Drawing.Point(28, 178)
    $torMeta.Size = New-Object System.Drawing.Size(724, 22)
    $script:torMetaLabel = $torMeta
    $torPanel.Controls.Add($torMeta)

    $torCard = New-Object System.Windows.Forms.Panel
    $torCard.Name = 'TorConfigCard'
    $torCard.Location = New-Object System.Drawing.Point(28, 212)
    $torCard.Size = New-Object System.Drawing.Size(724, 174)
    $torCard.Add_Paint({
        param($sender, $eventArgs)
        $pen = New-Object System.Drawing.Pen($script:UiColors.Border)
        try {
            $eventArgs.Graphics.DrawRectangle($pen, 0, 0, $sender.Width - 1, $sender.Height - 1)
            $eventArgs.Graphics.DrawRectangle($pen, 94, 48, 507, 29)
            $eventArgs.Graphics.DrawRectangle($pen, 326, 91, 87, 31)
        }
        finally { $pen.Dispose() }
    })
    $torPanel.Controls.Add($torCard)

    $torAuto = New-Object MultihopDarkCheckBox
    $torAuto.Name = 'TorAutoStart'
    $torAuto.Text = "Multihop bağlanınca Tor'u da otomatik aktif et"
    $torAuto.Location = New-Object System.Drawing.Point(16, 14)
    $torAuto.Size = New-Object System.Drawing.Size(470, 24)
    $torAuto.Checked = [bool]$script:settings.TorAutoStartWithMultihop
    $torAuto.Add_CheckedChanged({
        param($sender, $eventArgs)
        if ($script:SuppressTorUiEvents) { return }
        $script:settings['TorAutoStartWithMultihop'] = [bool]$sender.Checked
        try { Save-MultihopSettings } catch { }
    })
    $script:torAutoStartCheck = $torAuto
    $torCard.Controls.Add($torAuto)

    $torModeBadge = New-Object System.Windows.Forms.Label
    $torModeBadge.Name = 'TorModeBadge'
    $torModeBadge.TextAlign = [System.Drawing.ContentAlignment]::MiddleRight
    $torModeBadge.Font = New-Object System.Drawing.Font('Segoe UI', 8.5, [System.Drawing.FontStyle]::Bold)
    $torModeBadge.Location = New-Object System.Drawing.Point(500, 14)
    $torModeBadge.Size = New-Object System.Drawing.Size(208, 22)
    $script:torModeBadge = $torModeBadge
    $torCard.Controls.Add($torModeBadge)

    $lblTorExe = New-Object System.Windows.Forms.Label
    $lblTorExe.Text = 'tor.exe'
    $lblTorExe.Location = New-Object System.Drawing.Point(16, 54)
    $lblTorExe.Size = New-Object System.Drawing.Size(76, 22)
    $torCard.Controls.Add($lblTorExe)

    $txtTorExe = New-Object System.Windows.Forms.TextBox
    $txtTorExe.Name = 'TorExePath'
    $txtTorExe.ReadOnly = $true
    $txtTorExe.Location = New-Object System.Drawing.Point(98, 52)
    $txtTorExe.Size = New-Object System.Drawing.Size(500, 24)
    $txtTorExe.Text = [string]$script:settings['TorExe']
    $script:torExeBox = $txtTorExe
    $torCard.Controls.Add($txtTorExe)

    $btnBrowseTor = New-Object MultihopDarkButton
    $btnBrowseTor.Name = 'TorBrowseExe'
    $btnBrowseTor.Text = 'Gözat'
    $btnBrowseTor.Location = New-Object System.Drawing.Point(608, 46)
    $btnBrowseTor.Size = New-Object System.Drawing.Size(100, 32)
    $btnBrowseTor.Add_Click({
        $dlg = New-Object System.Windows.Forms.OpenFileDialog
        $dlg.Title = 'tor.exe seç'
        $dlg.Filter = 'tor.exe|tor.exe|Uygulamalar (*.exe)|*.exe'
        try {
            if ($dlg.ShowDialog() -eq 'OK') {
                $script:settings['TorExe'] = $dlg.FileName
                Save-MultihopSettings
                Request-MultihopUiStatus
                Refresh-MultihopMainWindow
            }
        }
        finally { $dlg.Dispose() }
    })
    $script:torBrowseExeBtn = $btnBrowseTor
    $torCard.Controls.Add($btnBrowseTor)

    $lblExitCountry = New-Object System.Windows.Forms.Label
    $lblExitCountry.Text = 'Çıkış Ülkesi'
    $lblExitCountry.Location = New-Object System.Drawing.Point(16, 97)
    $lblExitCountry.Size = New-Object System.Drawing.Size(78, 22)
    $torCard.Controls.Add($lblExitCountry)

    $cmbCountry = New-Object MultihopDarkComboBox
    $cmbCountry.Name = 'TorExitCountry'
    $cmbCountry.DisplayMember = 'Label'
    $cmbCountry.Location = New-Object System.Drawing.Point(98, 91)
    $cmbCountry.Size = New-Object System.Drawing.Size(176, 32)
    $countryOptions = @(Get-MultihopTorExitCountryOptions)
    $selectedCountryIndex = 0
    for ($i = 0; $i -lt $countryOptions.Count; $i++) {
        [void]$cmbCountry.Items.Add($countryOptions[$i])
        if ($countryOptions[$i].Value -eq [string]$script:settings['TorExitNodes']) { $selectedCountryIndex = $i }
    }
    $cmbCountry.SelectedIndex = $selectedCountryIndex
    $cmbCountry.Add_SelectionChangeCommitted({
        param($sender, $eventArgs)
        if ($sender.SelectedItem) {
            $script:settings['TorExitNodes'] = [string]$sender.SelectedItem.Value
            try { Save-MultihopSettings } catch { }
        }
    })
    $script:torExitCountryCombo = $cmbCountry
    $torCard.Controls.Add($cmbCountry)

    $lblTorMtu = New-Object System.Windows.Forms.Label
    $lblTorMtu.Text = 'MTU'
    $lblTorMtu.Location = New-Object System.Drawing.Point(288, 97)
    $lblTorMtu.Size = New-Object System.Drawing.Size(38, 22)
    $torCard.Controls.Add($lblTorMtu)

    $numTorMtu = New-MultihopNumberBox -Value ([int]$script:settings['TorMtu']) -Minimum 576 -Maximum 1500
    $numTorMtu.Name = 'TorMtu'
    $numTorMtu.Location = New-Object System.Drawing.Point(330, 95)
    $numTorMtu.Size = New-Object System.Drawing.Size(80, 24)
    $numTorMtu.Add_ValueChanged({
        param($sender, $eventArgs)
        $script:settings['TorMtu'] = [int]$sender.Value
        try { Save-MultihopSettings } catch { }
    })
    $script:torMtuBox = $numTorMtu
    $torCard.Controls.Add($numTorMtu)

    $btnBridges = New-Object MultihopDarkButton
    $btnBridges.Name = 'TorBridges'
    $btnBridges.Text = 'Köprüler...'
    $btnBridges.Location = New-Object System.Drawing.Point(426, 90)
    $btnBridges.Size = New-Object System.Drawing.Size(142, 34)
    $btnBridges.Add_Click({ Show-MultihopTorBridgesDialog; Refresh-MultihopMainWindow })
    $script:torBridgesBtn = $btnBridges
    $torCard.Controls.Add($btnBridges)

    $btnBrowseTun = New-Object MultihopDarkButton
    $btnBrowseTun.Name = 'TorBrowseTun'
    $btnBrowseTun.Text = 'TUN Motoru'
    $btnBrowseTun.Location = New-Object System.Drawing.Point(578, 90)
    $btnBrowseTun.Size = New-Object System.Drawing.Size(130, 34)
    $btnBrowseTun.Add_Click({
        $dlg = New-Object System.Windows.Forms.OpenFileDialog
        $dlg.Title = 'sing-box.exe seç'
        $dlg.Filter = 'sing-box.exe|sing-box.exe|Uygulamalar (*.exe)|*.exe'
        try {
            if ($dlg.ShowDialog() -eq 'OK') {
                $script:settings['TorTunExe'] = $dlg.FileName
                Save-MultihopSettings
                Request-MultihopUiStatus
                Refresh-MultihopMainWindow
            }
        }
        finally { $dlg.Dispose() }
    })
    $script:torBrowseTunBtn = $btnBrowseTun
    $torCard.Controls.Add($btnBrowseTun)

    $lblTorPolicy = New-Object System.Windows.Forms.Label
    $lblTorPolicy.Text = 'Tam Tünel (TorTun) · Tüm TCP + DNS Tor üzerinden · UDP/QUIC, LAN ve IPv6 engelli · .onion destekli'
    $lblTorPolicy.Font = New-Object System.Drawing.Font('Segoe UI', 8.5)
    $lblTorPolicy.Location = New-Object System.Drawing.Point(16, 138)
    $lblTorPolicy.Size = New-Object System.Drawing.Size(692, 22)
    $torCard.Controls.Add($lblTorPolicy)

    $torDetailsHeading = New-Object System.Windows.Forms.Label
    $torDetailsHeading.Text = 'TOR BAĞLANTI AYRINTILARI'
    $torDetailsHeading.Font = New-Object System.Drawing.Font('Segoe UI', 8, [System.Drawing.FontStyle]::Bold)
    $torDetailsHeading.Location = New-Object System.Drawing.Point(28, 398)
    $torDetailsHeading.Size = New-Object System.Drawing.Size(500, 22)
    $torPanel.Controls.Add($torDetailsHeading)

    $torDetailsBox = New-Object System.Windows.Forms.TextBox
    $torDetailsBox.Name = 'TorDetails'
    $torDetailsBox.Multiline = $true
    $torDetailsBox.ReadOnly = $true
    $torDetailsBox.ScrollBars = 'Vertical'
    $torDetailsBox.Font = New-Object System.Drawing.Font('Consolas', 9)
    $torDetailsBox.Location = New-Object System.Drawing.Point(28, 426)
    $torDetailsBox.Size = New-Object System.Drawing.Size(724, 174)
    $script:torDetailsBox = $torDetailsBox
    $torPanel.Controls.Add($torDetailsBox)

    $script:mainForm.Controls.Add($torPanel)

    $script:multihopViewControls = @(
        $script:connectionSummaryLabel, $chain, $script:mainStatusLabel,
        $configHeading, $toggle, $detailsHeading, $script:connectionDetailsBox, $script:mainForm.Controls['LeakTest'],
        $script:mainForm.Controls['Connect'], $script:mainForm.Controls['Disconnect'], $script:mainForm.Controls['Configs'],
        $script:mainForm.Controls['LabelMain'], $script:mainForm.Controls['SelectMain'], $script:mainForm.Controls['ImportMain'], $script:mainForm.Controls['RemoveMain'],
        $script:mainForm.Controls['LabelMiddle'], $script:mainForm.Controls['SelectMiddle'], $script:mainForm.Controls['ImportMiddle'], $script:mainForm.Controls['RemoveMiddle'],
        $script:mainForm.Controls['LabelExit'], $script:mainForm.Controls['SelectExit'], $script:mainForm.Controls['ImportExit'], $script:mainForm.Controls['RemoveExit']
    )

    Set-MultihopDarkTheme -Root $script:mainForm
    foreach ($label in @($eyebrow, $chain, $script:mainStatusLabel, $configHeading, $detailsHeading, $hint, $torChain, $torMeta, $torDetailsHeading, $lblTorExe, $lblExitCountry, $lblTorMtu, $lblTorPolicy)) { $label.ForeColor = $script:UiColors.Muted }
    $torCard.BackColor = $script:UiColors.Surface
    foreach ($c in @($torAuto, $torModeBadge, $lblTorExe, $lblExitCountry, $lblTorMtu, $lblTorPolicy)) { $c.BackColor = $script:UiColors.Surface }
    foreach ($c in @($txtTorExe, $numTorMtu)) { $c.BackColor = $script:UiColors.Background }
    $divider.BackColor = $script:UiColors.Border
    $script:ActiveMainTab = 'Multihop'
    if ($script:statusTimer) { $script:statusTimer.Stop(); $script:statusTimer.Dispose() }
    $script:statusTimer = New-Object System.Windows.Forms.Timer
    $script:statusTimer.Interval = if ($script:UiWorker) { 100 } else { 5000 }
    $script:statusTimer.Add_Tick({ if ($script:UiWorker) { Receive-MultihopUiWorker } elseif (-not $script:ConnectionOperation) { Refresh-MultihopMainWindow } })
    $script:statusTimer.Start()
    $script:mainForm.Add_FormClosed({ $script:statusTimer.Stop(); $script:statusTimer.Dispose() })
    Refresh-MultihopConfigLists
    Refresh-MultihopMainWindow
    $script:mainForm.ActiveControl = $script:mainForm.Controls | Where-Object { $_ -is [System.Windows.Forms.Button] -and $_.Enabled } | Select-Object -First 1
    return $script:mainForm
}

# ===== Tray: Sistem Tepsisi Simgesi =====
# $script:notifyIcon bilincli olarak burada ilklendirilmiyor: Show-MultihopNotification
# tanimi ($script:notifyIcon referansi, satir ~1885) bu satirdan ONCE gelir ve
# script-scope degisken tanimini henuz calismamis satira geri tasimak, onceki bir
# hatanin gosterdigi gibi, parser'in fonksiyon govdesindeki ifadede tanimlanmamis
# degisken hatasi vermesine yol acar. Ayarlanmamis $script:notifyIcon $null olarak
# degerlendirilir; Show-MultihopNotification ve testler buna gore korunur.

# Menu operations are queued to the dedicated worker; WinForms only renders snapshots.
function New-MultihopTrayIcon {
    if ($script:notifyIcon) {
        # Fonksiyonun tekrar cagrilmasi durumunda gizli ikon birikmesini onle.
        try {
            $script:notifyIcon.Visible = $false
            $script:notifyIcon.Dispose()
        }
        catch { }
    }

    $script:notifyIcon = New-Object System.Windows.Forms.NotifyIcon
    $script:notifyIcon.Icon = [System.Drawing.SystemIcons]::Application
    $script:notifyIcon.Text = "WireGuard Multihop"
    $script:notifyIcon.Visible = $true

    $menu = New-Object System.Windows.Forms.ContextMenuStrip
    $menu.Renderer = New-Object MultihopDarkMenuRenderer
    $menu.BackColor = $script:UiColors.Surface
    $menu.ForeColor = $script:UiColors.Text
    $menu.Font = New-Object System.Drawing.Font('Segoe UI', 10)
    $menu.ShowImageMargin = $false
    $menu.Padding = New-Object System.Windows.Forms.Padding(6)
    $menu.Add_ItemAdded({ param($sender, $eventArgs) $eventArgs.Item.Padding = New-Object System.Windows.Forms.Padding(12, 6, 12, 6) })

    $openItem = New-Object System.Windows.Forms.ToolStripMenuItem
    $openItem.Text = "Pencereyi Aç"
    $openItem.Add_Click({ Show-MultihopMainWindow })
    [void]$menu.Items.Add($openItem)
    [void]$menu.Items.Add((New-Object System.Windows.Forms.ToolStripSeparator))
    $script:notifyIcon.Add_DoubleClick({ Show-MultihopMainWindow })

    $connectItem = New-Object System.Windows.Forms.ToolStripMenuItem
    $connectItem.Text = "Bağlan"
    $connectItem.Add_Click({ Start-MultihopUiOperation -Action Connect })
    $script:trayConnectItem = $connectItem
    [void]$menu.Items.Add($connectItem)

    $disconnectItem = New-Object System.Windows.Forms.ToolStripMenuItem
    $disconnectItem.Text = "Bağlantıyı Kes"
    $disconnectItem.Add_Click({ Start-MultihopUiOperation -Action Disconnect })
    $script:trayDisconnectItem = $disconnectItem
    [void]$menu.Items.Add($disconnectItem)

    [void]$menu.Items.Add((New-Object System.Windows.Forms.ToolStripSeparator))

    $openTorItem = New-Object System.Windows.Forms.ToolStripMenuItem
    $openTorItem.Text = "Tor Bölümünü Aç"
    $openTorItem.Add_Click({ Show-MultihopMainWindow -Tab Tor })
    [void]$menu.Items.Add($openTorItem)

    $torConnectItem = New-Object System.Windows.Forms.ToolStripMenuItem
    $torConnectItem.Text = "Tor'u Aktif Et"
    $torConnectItem.Add_Click({ Start-MultihopUiOperation -Action TorConnect })
    $script:trayTorConnectItem = $torConnectItem
    [void]$menu.Items.Add($torConnectItem)

    $torDisconnectItem = New-Object System.Windows.Forms.ToolStripMenuItem
    $torDisconnectItem.Text = "Tor'u Durdur"
    $torDisconnectItem.Add_Click({ Start-MultihopUiOperation -Action TorDisconnect })
    $script:trayTorDisconnectItem = $torDisconnectItem
    [void]$menu.Items.Add($torDisconnectItem)

    $torNewIdItem = New-Object System.Windows.Forms.ToolStripMenuItem
    $torNewIdItem.Text = "Tor Yeni Kimlik"
    $torNewIdItem.Add_Click({ Start-MultihopUiOperation -Action TorNewIdentity })
    $script:trayTorNewIdItem = $torNewIdItem
    [void]$menu.Items.Add($torNewIdItem)

    [void]$menu.Items.Add((New-Object System.Windows.Forms.ToolStripSeparator))

    $importMainItem = New-Object System.Windows.Forms.ToolStripMenuItem
    $importMainItem.Text = "Main Config İçe Aktar..."
    $importMainItem.Add_Click({ Show-MultihopImportDialog -Kind "Main"; Request-MultihopUiStatus; Refresh-MultihopMainWindow })
    $script:trayImportMainItem = $importMainItem
    [void]$menu.Items.Add($importMainItem)

    $importMiddleItem = New-Object System.Windows.Forms.ToolStripMenuItem
    $importMiddleItem.Text = "Middle Config İçe Aktar..."
    $importMiddleItem.Add_Click({ Show-MultihopImportDialog -Kind "Middle"; Request-MultihopUiStatus; Refresh-MultihopMainWindow })
    $script:trayImportMiddleItem = $importMiddleItem
    [void]$menu.Items.Add($importMiddleItem)

    $importExitItem = New-Object System.Windows.Forms.ToolStripMenuItem
    $importExitItem.Text = "Exit Config İçe Aktar..."
    $importExitItem.Add_Click({ Show-MultihopImportDialog -Kind "Exit"; Request-MultihopUiStatus; Refresh-MultihopMainWindow })
    $script:trayImportExitItem = $importExitItem
    [void]$menu.Items.Add($importExitItem)

    $configsItem = New-Object System.Windows.Forms.ToolStripMenuItem
    $configsItem.Text = "Configleri Göster"
    $configsItem.Add_Click({ Show-MultihopImportedConfigs })
    [void]$menu.Items.Add($configsItem)

    [void]$menu.Items.Add((New-Object System.Windows.Forms.ToolStripSeparator))

    $settingsItem = New-Object System.Windows.Forms.ToolStripMenuItem
    $settingsItem.Text = "Ayarlar..."
    $settingsItem.Add_Click({ Show-MultihopSettingsDialog; Request-MultihopUiStatus; Refresh-MultihopMainWindow })
    $script:traySettingsItem = $settingsItem
    [void]$menu.Items.Add($settingsItem)

    $logItem = New-Object System.Windows.Forms.ToolStripMenuItem
    $logItem.Text = "Logları Göster"
    $logItem.Add_Click({
        # Log yolu tiklama aninda cozulur; Add-MultihopLog ile ayni kural
        # (veri koku degisebilir, bayat degisken kullanilmaz).
        $logPath = Join-Path $script:MultihopDataRoot "multihop.log"
        if (Test-Path -LiteralPath $logPath -PathType Leaf) {
            notepad.exe $logPath
        }
        else {
            [System.Windows.Forms.MessageBox]::Show("No log file yet.", "Log", "OK", "Information") | Out-Null
        }
    })
    [void]$menu.Items.Add($logItem)

    [void]$menu.Items.Add((New-Object System.Windows.Forms.ToolStripSeparator))

    $exitItem = New-Object System.Windows.Forms.ToolStripMenuItem
    $exitItem.Text = "Çıkış"
    $exitItem.Add_Click({
        Start-MultihopUiOperation -Action Exit
    })
    [void]$menu.Items.Add($exitItem)

    $script:notifyIcon.ContextMenuStrip = $menu
}

# ===== Ana Giris Noktasi =====
# Bu blok YALNIZCA betik dogrudan calistirildiginda (powershell -File)
# calisir. Testler Multihop.ps1'i dot-source ettiginde $MyInvocation.InvocationName
# '.' olur ve blok atlanir; boylece test oturumunda yukseltme dongusu, ikinci
# surec veya WinForms mesaj dongusu tetiklenmez.
if ($MyInvocation.InvocationName -ne '.') {
    # Admin degilsek kendimizi yukseltilmis yeni bir surecte yeniden baslat.
    if (-not (Test-MultihopAdministrator)) {
        if ($MultihopExecutablePath) { throw 'Multihop.exe yönetici olarak başlatılmalı.' }
        $psi = New-Object System.Diagnostics.ProcessStartInfo
        $psi.FileName = "powershell.exe"
        $psi.Arguments = "-NoProfile -ExecutionPolicy Bypass -STA -File `"$PSCommandPath`""
        $psi.Verb = "RunAs"
        $psi.WorkingDirectory = $PSScriptRoot
        try {
            [System.Diagnostics.Process]::Start($psi) | Out-Null
        }
        catch {
            # Add-Type satirlari (satir ~1454) bu noktadan once calisti; MessageBox guvenli.
            [System.Windows.Forms.MessageBox]::Show("Administrator rights required.", "Multihop", "OK", "Error") | Out-Null
        }
        exit
    }

    # WinForms icin STA gerekli; admin ama STA degilsek kendimizi STA ile yeniden baslat.
    if ([System.Threading.Thread]::CurrentThread.GetApartmentState() -ne 'STA') {
        if ($MultihopExecutablePath) { throw 'Multihop.exe STA iş parçacığı gerektirir.' }
        powershell.exe -NoProfile -ExecutionPolicy Bypass -STA -File $PSCommandPath | Out-Null
        exit
    }

    # System.Windows.Forms / System.Drawing assembly'leri yukarida (satir ~1454)
    # zaten yuklendi; burada tekrar Add-Type cagirmaya gerek yok.

    if ((Test-MultihopOtherApplicationProcess) -or -not (Enter-MultihopApplicationInstance)) {
        [Windows.Forms.MessageBox]::Show('Multihop zaten çalışıyor. Açık sürümü tepsiden kullanın.', 'Multihop', 'OK', 'Information') | Out-Null
        exit
    }
    try {
    Load-MultihopSettings
    Protect-MultihopLegacyConfigs | Out-Null
    # Data-root varsayilanlari script parse aninda (satir ~1668) zaten ayarlandi;
    # Load-MultihopSettings mevcutsa dosyadan degerlerle uzerine yazar.

    Initialize-MultihopUiWorker

    New-MultihopTrayIcon
    $mainWindow = New-MultihopMainWindow

    # Pencere acik baslar. Kapatma dugmesi tepsiye gizler; Exit uygulamayi bitirir.
    try {
        [System.Windows.Forms.Application]::Run($mainWindow)
    }
    finally {
        Stop-MultihopTorTransportLockdown
        Stop-MultihopExitRelay
        Close-MultihopUiWorker
        $script:notifyIcon.Visible = $false
        $script:notifyIcon.Dispose()
        $mainWindow.Dispose()
    }
}
    finally { Exit-MultihopApplicationInstance }
}
