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
        [string[]]$ExcludedInterfaceAliases = @("Main", "Exit")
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
        [string]$RemoteIPv4Address
    )

    if (-not (Test-MultihopIPv4Address -IPAddress $RemoteIPv4Address)) {
        throw "Gecersiz route lookup IPv4 adresi: $RemoteIPv4Address"
    }

    try {
        $routes = @(Find-NetRoute -RemoteIPAddress $RemoteIPv4Address)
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
        [string]$MainConfigPath
    )

    if (-not (Test-MultihopIPv4Address -IPAddress $ExitIPv4Address)) {
        throw "Geçersiz Exit endpoint IPv4 adresi: $ExitIPv4Address"
    }

    $mainTunnelName = Get-WireGuardTunnelName -ConfigPath $MainConfigPath
    $route = Get-MultihopRouteForRemoteIPv4 -RemoteIPv4Address $ExitIPv4Address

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
        [string]$StatePath
    )

    $destinationPrefix = Get-MultihopIPv4HostRoutePrefix -IPv4Address $EndpointIPv4Address
    $defaultRoute = Get-MultihopBestPhysicalIPv4DefaultRoute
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

    throw "$HostName icin gecerli bir IPv4 adresi bulunamadi."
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

    if (-not (Test-MultihopAllowedIPsLine -ConfigPath $ImportedMainConfigPath)) {
        throw "Import edilen Main.conf icinde aktif bir AllowedIPs satiri bulunamadi."
    }

    Copy-MultihopConfig -SourcePath $ImportedMainConfigPath -DestinationPath $RuntimeMainConfigPath
    Copy-MultihopConfig -SourcePath $ImportedExitConfigPath -DestinationPath $RuntimeExitConfigPath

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
    $mtuPattern = '(?m)^(?!\s*#)\s*MTU\s*=.*$'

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

    if (-not [string]::IsNullOrWhiteSpace($MainEndpointIPv4Address)) {
        if (-not (Test-MultihopIPv4Address -IPAddress $MainEndpointIPv4Address)) {
            throw "Gecersiz Main endpoint IPv4 adresi: $MainEndpointIPv4Address"
        }

        Update-MultihopEndpointHost -ConfigPath $RuntimeMainConfigPath -EndpointHost $MainEndpointIPv4Address
    }

    # DNS cozumleme asamasi icin sadece IPv4 full tunnel acilir.
    # IPv6 firewall kuralıyla bloklanacagi icin burada ::/0 eklenmez.
    Update-MultihopAllowedIPsLiteral -ConfigPath $RuntimeMainConfigPath -AllowedIPsValue "0.0.0.0/0"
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

function Enable-MultihopKillSwitch {
    param(
        [Parameter(Mandatory = $true)]
        [string]$MainEndpointIPv4Address,

        [Parameter(Mandatory = $true)]
        [string]$StatePath,

        [AllowEmptyCollection()]
        [string[]]$ProfileNames = @()
    )

    $rulePrefix = Get-MultihopKillSwitchRulePrefix
    $stateExists = Test-Path -LiteralPath $StatePath -PathType Leaf
    $existingRules = @(Get-NetFirewallRule -ErrorAction SilentlyContinue |
        Where-Object { $_.DisplayName -like "$rulePrefix - *" }
    )

    if ($existingRules -and $stateExists) {
        return "Kill switch zaten aktif."
    }

    if ($existingRules -and -not $stateExists) {
        $existingRules | Remove-NetFirewallRule
    }

    $resolvedProfileNames = Resolve-MultihopKillSwitchProfileNames -ProfileNames $ProfileNames
    $profileStates = @(Get-MultihopFirewallProfileStates -ProfileNames $resolvedProfileNames)
    $blockedProfiles = @($profileStates |
        Where-Object { [string]$_.OutboundAction -eq "Block" } |
        ForEach-Object { [string]$_.Name })

    $stateDirectory = Split-Path -Parent $StatePath

    if (-not (Test-Path -LiteralPath $stateDirectory -PathType Container)) {
        New-Item -ItemType Directory -Path $stateDirectory -Force | Out-Null
    }

    try {
        [pscustomobject]@{
            DomainOutbound  = Get-MultihopProfileActionFromStates -ProfileStates $profileStates -Name "Domain"
            PrivateOutbound = Get-MultihopProfileActionFromStates -ProfileStates $profileStates -Name "Private"
            PublicOutbound  = Get-MultihopProfileActionFromStates -ProfileStates $profileStates -Name "Public"
            MainEndpointIPv4 = $MainEndpointIPv4Address
            ProfileNames = @($resolvedProfileNames)
            ProfileStates = @($profileStates)
            PreviouslyBlockedProfiles = $blockedProfiles
        } | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $StatePath -Encoding UTF8

        # WireGuard servisi WFP sublayer uzerinden calisir; Windows Firewall'dan bagimsizdir.
        # Bu Allow kurallari sadece WireGuard disindaki temel trafik icindir.
        New-NetFirewallRule `
            -DisplayName "$rulePrefix - Allow Main Endpoint" `
            -Direction Outbound -Action Allow `
            -RemoteAddress "$MainEndpointIPv4Address/32" `
            -Protocol Any -Profile $resolvedProfileNames -Enabled True `
            -ErrorAction Stop | Out-Null

        New-NetFirewallRule `
            -DisplayName "$rulePrefix - Allow Loopback" `
            -Direction Outbound -Action Allow `
            -RemoteAddress "127.0.0.0/8" `
            -Protocol Any -Profile $resolvedProfileNames -Enabled True `
            -ErrorAction Stop | Out-Null

        New-NetFirewallRule `
            -DisplayName "$rulePrefix - Allow LAN" `
            -Direction Outbound -Action Allow `
            -RemoteAddress "LocalSubnet" `
            -Protocol Any -Profile $resolvedProfileNames -Enabled True `
            -ErrorAction Stop | Out-Null

        New-NetFirewallRule `
            -DisplayName "$rulePrefix - Allow DHCP" `
            -Direction Outbound -Action Allow `
            -Protocol UDP -RemotePort 67 `
            -Profile $resolvedProfileNames -Enabled True `
            -ErrorAction Stop | Out-Null

        # Varsayilan giden trafik politikasini secilen profillerde Block olarak ayarlar.
        # Yukaridaki Allow kurallari ve WireGuard WFP kurallari disindaki tum trafik engellenir.
        foreach ($profileName in $resolvedProfileNames) {
            Set-NetFirewallProfile -Name $profileName -DefaultOutboundAction Block -ErrorAction Stop
        }
    }
    catch {
        $enableError = $_.Exception.Message

        try {
            if (Test-Path -LiteralPath $StatePath -PathType Leaf) {
                Disable-MultihopKillSwitch -StatePath $StatePath -ProfileNames $resolvedProfileNames | Out-Null
            }
            else {
                $rules = Get-NetFirewallRule -ErrorAction SilentlyContinue |
                    Where-Object { $_.DisplayName -like "$rulePrefix - *" }

                if ($rules) {
                    $rules | Remove-NetFirewallRule
                }
            }
        }
        catch {
            throw "Kill switch etkinlestirilemedi: $enableError Rollback hatasi: $($_.Exception.Message)"
        }

        throw "Kill switch etkinlestirilemedi: $enableError"
    }

    if ($blockedProfiles.Count -gt 0) {
        return "Kill switch aktif edildi. Tunel disi tum giden trafik engelleniyor. Uyari: su firewall profilleri zaten Block durumundaydi: $($blockedProfiles -join ', '). Durdurma islemi bu profilleri yine Block olarak geri yukler."
    }

    return "Kill switch aktif edildi. Tünel dışı tüm giden trafik engelleniyor."
}

function Disable-MultihopKillSwitch {
    param(
        [Parameter(Mandatory = $true)]
        [string]$StatePath,

        [AllowEmptyCollection()]
        [string[]]$ProfileNames = @()
    )

    $rulePrefix = Get-MultihopKillSwitchRulePrefix
    $restoredProfileState = $false

    # Orijinal profil durumunu geri yukler.
    if (Test-Path -LiteralPath $StatePath -PathType Leaf) {
        $state = Get-Content -LiteralPath $StatePath -Raw | ConvertFrom-Json
        $profileStates = @(Get-MultihopProfileStatesFromKillSwitchState -State $state)

        foreach ($entry in $profileStates) {
            if (-not [string]::IsNullOrWhiteSpace([string]$entry.OutboundAction)) {
                Set-NetFirewallProfile -Name ([string]$entry.Name) -DefaultOutboundAction ([string]$entry.OutboundAction) -ErrorAction Stop
            }
        }

        Remove-Item -LiteralPath $StatePath -Force -ErrorAction SilentlyContinue
        $restoredProfileState = $true
    }

    # Kill switch Allow kurallarini temizler.
    $rules = Get-NetFirewallRule -ErrorAction SilentlyContinue |
        Where-Object { $_.DisplayName -like "$rulePrefix - *" }

    if ($rules) {
        $rules | Remove-NetFirewallRule
    }

    if ($restoredProfileState) {
        return "Kill switch devre dışı bırakıldı. Orijinal giden trafik politikası geri yüklendi."
    }

    return "Kill switch kuralları temizlendi. State dosyası olmadığı için firewall profil politikası değiştirilmedi."
}

function Test-MultihopKillSwitchActive {
    param(
        [Parameter(Mandatory = $true)]
        [string]$StatePath
    )

    return (Test-Path -LiteralPath $StatePath -PathType Leaf)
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
    return Get-Service -Name $serviceName -ErrorAction SilentlyContinue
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
        Start-Sleep -Milliseconds 250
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
        Start-Sleep -Milliseconds 250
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

    & $WireGuardPath /installtunnelservice $ConfigPath
    $wireGuardExitCode = $LASTEXITCODE
    $runningState = Wait-WireGuardTunnelRunningState -ConfigPath $ConfigPath -ExpectedRunning $true
    $isRunning = [bool]$runningState.State

    if (-not (Test-WireGuardInstallCommandSucceeded -TunnelRunning $isRunning)) {
        $formattedExitCode = Format-WireGuardExitCode -ExitCode $wireGuardExitCode
        $timeoutMessage = if ($runningState.TimedOut) { " Bekleme zaman asimina ugradi." } else { "" }
        throw "$tunnelName tuneli baslatilamadi. WireGuard cikis kodu: $formattedExitCode. Servis Running durumuna gecmedi.$timeoutMessage"
    }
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

    & $WireGuardPath /uninstalltunnelservice $tunnelName
    $wireGuardExitCode = $LASTEXITCODE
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
# Tepsi arayuzu diyaloglari icin gerekli; bu satirlar sadece assembly yukler,
# form olusturmaz, dolayisiyla betik govdeli calistirmada da guvenlidir.
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing

# Veri kok dizini: uretimde scriptin bulundugu klasor. Testler bu degiskeni
# gecici klasore yonlendirerek repo kokune yazma yapilmasini engeller.
$script:MultihopDataRoot = $PSScriptRoot

# Config dosyasini DPAPI CurrentUser kapsamiyla sifreler ve kaynak dosyayi siler.
function Protect-MultihopConfig {
    param(
        [Parameter(Mandatory = $true)]
        [string]$SourcePath,

        [Parameter(Mandatory = $true)]
        [string]$DestinationPath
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
        [System.IO.File]::WriteAllBytes($encryptedPath, $encrypted)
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
        if (-not [string]::IsNullOrWhiteSpace($destinationDir) -and -not (Test-Path -LiteralPath $destinationDir -PathType Container)) {
            New-Item -ItemType Directory -Path $destinationDir -Force | Out-Null
        }

        [System.IO.File]::WriteAllBytes($DestinationPath, $decrypted)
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
        [ValidateSet("Main", "Exit")]
        [string]$Kind,

        [Parameter(Mandatory = $true)]
        [string]$SourcePath
    )

    $importedDir = Join-Path $script:MultihopDataRoot "imported"
    $destPath = Join-Path $importedDir "$Kind.conf"

    if (-not (Test-Path -LiteralPath $importedDir -PathType Container)) {
        New-Item -ItemType Directory -Path $importedDir -Force | Out-Null
    }

    if (Test-MultihopConfigEncrypted -Path $SourcePath) {
        $destEncrypted = "$destPath.encrypted"
        Copy-Item -LiteralPath $SourcePath -Destination $destEncrypted -Force -ErrorAction Stop

        # Kopyalanan dosyanin gercekten DPAPI verisi oldugunu dogrula; aksi halde
        # hata ancak baglanti aninda anlasilmaz bir mesajla ortaya cikardi.
        $validationTemp = Join-Path $importedDir ("validate-" + [guid]::NewGuid() + ".tmp")
        try {
            Unprotect-MultihopConfig -EncryptedPath $destEncrypted -DestinationPath $validationTemp | Out-Null
        }
        catch {
            Remove-Item -LiteralPath $destEncrypted -Force -ErrorAction Stop
            throw "Invalid encrypted config file: $SourcePath. The file is not valid DPAPI-encrypted data."
        }
        finally {
            if (Test-Path -LiteralPath $validationTemp -PathType Leaf) {
                Remove-Item -LiteralPath $validationTemp -Force -ErrorAction Stop
            }
        }

        return $destEncrypted
    }

    $encryptedPath = Protect-MultihopConfig -SourcePath $SourcePath -DestinationPath $destPath
    return $encryptedPath
}

# Sifreli import edilmis config'i cozup runtime/ altina duze metin olarak yazar
# ve runtime dosya yolunu dondurur.
function Get-MultihopRuntimeConfig {
    param(
        [Parameter(Mandatory = $true)]
        [ValidateSet("Main", "Exit")]
        [string]$Kind
    )

    $importedDir = Join-Path $script:MultihopDataRoot "imported"
    $runtimeDir = Join-Path $script:MultihopDataRoot "runtime"
    $encryptedPath = Join-Path $importedDir "$Kind.conf.encrypted"
    $runtimePath = Join-Path $runtimeDir "$Kind.conf"

    if (-not (Test-Path -LiteralPath $encryptedPath -PathType Leaf)) {
        throw "$Kind config not imported. Please import config first."
    }

    Unprotect-MultihopConfig -EncryptedPath $encryptedPath -DestinationPath $runtimePath | Out-Null
    return $runtimePath
}

# runtime/ altindaki tum duz metin config dosyalarini (Main/Exit, DNS asamasi
# kopyasi ve staging dizini) temizler.
function Remove-MultihopRuntimeConfigs {
    $runtimeDir = Join-Path $script:MultihopDataRoot "runtime"

    foreach ($kind in @("Main", "Exit")) {
        $runtimePath = Join-Path $runtimeDir "$kind.conf"
        if (Test-Path -LiteralPath $runtimePath -PathType Leaf) {
            Remove-Item -LiteralPath $runtimePath -Force -ErrorAction Stop
        }
    }

    $dnsConfigPath = Join-Path $runtimeDir "Main.dns.conf"
    if (Test-Path -LiteralPath $dnsConfigPath -PathType Leaf) {
        Remove-Item -LiteralPath $dnsConfigPath -Force -ErrorAction Stop
    }

    $stagingDir = Join-Path $runtimeDir "staging"
    if (Test-Path -LiteralPath $stagingDir -PathType Container) {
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
    ExitHost = ""
    WaitSeconds = 4
    ExitMtu = 1280
    ImportedMainConfigPath = ""
    ImportedExitConfigPath = ""
    RuntimeMainConfigPath = ""
    RuntimeExitConfigPath = ""
}

# Veri kokundeki standart yollari $script:settings icine yazar.
function Reset-MultihopSettingsDataRootPaths {
    $script:settings["ImportedMainConfigPath"] = Join-Path $script:MultihopDataRoot "imported\Main.conf.encrypted"
    $script:settings["ImportedExitConfigPath"] = Join-Path $script:MultihopDataRoot "imported\Exit.conf.encrypted"
    $script:settings["RuntimeMainConfigPath"] = Join-Path $script:MultihopDataRoot "runtime\Main.conf"
    $script:settings["RuntimeExitConfigPath"] = Join-Path $script:MultihopDataRoot "runtime\Exit.conf"
}

Reset-MultihopSettingsDataRootPaths

# Ayarlari veri kokundeki multihop-settings.json dosyasindan yukler.
function Load-MultihopSettings {
    $settingsPath = Join-Path $script:MultihopDataRoot "multihop-settings.json"
    if (-not (Test-Path -LiteralPath $settingsPath -PathType Leaf)) { return }
    try {
        $loaded = Get-Content -LiteralPath $settingsPath -Raw | ConvertFrom-Json
        foreach ($key in @("WireGuardExe", "ExitHost", "ImportedMainConfigPath", "ImportedExitConfigPath")) {
            if ($loaded.PSObject.Properties.Name -contains $key -and -not [string]::IsNullOrWhiteSpace($loaded.$key)) {
                $script:settings[$key] = [string]$loaded.$key
            }
        }
        if ($loaded.PSObject.Properties.Name -contains "WaitSeconds") {
            $wait = [int]$loaded.WaitSeconds
            if ($wait -ge 1 -and $wait -le 30) { $script:settings["WaitSeconds"] = $wait }
        }
        if ($loaded.PSObject.Properties.Name -contains "ExitMtu") {
            $mtu = [int]$loaded.ExitMtu
            if ($mtu -ge 576 -and $mtu -le 1500) { $script:settings["ExitMtu"] = $mtu }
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

    $numberBox = New-Object System.Windows.Forms.NumericUpDown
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
    $form.Text = "Multihop Settings"
    $form.Size = New-Object System.Drawing.Size(500, 300)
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

    $btnBrowse = New-Object System.Windows.Forms.Button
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
    $lblMainStatus.Text = "Main config: $(if (Test-Path -LiteralPath $script:settings['ImportedMainConfigPath']) { 'Imported' } else { 'Not imported' })"
    $lblMainStatus.Location = New-Object System.Drawing.Point(20, 140)
    $lblMainStatus.Size = New-Object System.Drawing.Size(400, 20)
    $form.Controls.Add($lblMainStatus)

    $lblExitStatus = New-Object System.Windows.Forms.Label
    $lblExitStatus.Text = "Exit config: $(if (Test-Path -LiteralPath $script:settings['ImportedExitConfigPath']) { 'Imported' } else { 'Not imported' })"
    $lblExitStatus.Location = New-Object System.Drawing.Point(20, 170)
    $lblExitStatus.Size = New-Object System.Drawing.Size(400, 20)
    $form.Controls.Add($lblExitStatus)

    # Butonlar
    $btnOK = New-Object System.Windows.Forms.Button
    $btnOK.Text = "OK"
    $btnOK.DialogResult = "OK"
    $btnOK.Location = New-Object System.Drawing.Point(300, 220)
    $btnOK.Size = New-Object System.Drawing.Size(80, 30)
    $form.Controls.Add($btnOK)

    $btnCancel = New-Object System.Windows.Forms.Button
    $btnCancel.Text = "Cancel"
    $btnCancel.DialogResult = "Cancel"
    $btnCancel.Location = New-Object System.Drawing.Point(390, 220)
    $btnCancel.Size = New-Object System.Drawing.Size(80, 30)
    $form.Controls.Add($btnCancel)

    $form.AcceptButton = $btnOK
    $form.CancelButton = $btnCancel

    try {
        if ($form.ShowDialog() -eq "OK") {
            $script:settings["WireGuardExe"] = $txtWg.Text
            $script:settings["WaitSeconds"] = [int]$numWait.Value
            $script:settings["ExitMtu"] = [int]$numMtu.Value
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
    param([ValidateSet("Main", "Exit")] [string]$Kind)

    $dlg = New-Object System.Windows.Forms.OpenFileDialog
    $dlg.Title = "Select $Kind config file"
    $dlg.Filter = "WireGuard config (*.conf)|*.conf|All files (*.*)|*.*"
    $dlg.CheckFileExists = $true

    try {
        if ($dlg.ShowDialog() -eq "OK") {
            try {
                $encryptedPath = Import-MultihopConfigSecure -Kind $Kind -SourcePath $dlg.FileName
                $script:settings["Imported${Kind}ConfigPath"] = $encryptedPath
                Save-MultihopSettings

                # Exit config'inden ExitHost degerini otomatik tespit et
                if ($Kind -eq "Exit") {
                    $runtimePath = Get-MultihopRuntimeConfig -Kind "Exit"
                    try {
                        $endpoint = Get-MultihopWireGuardEndpoint -ConfigPath $runtimePath
                        $script:settings["ExitHost"] = $endpoint.Host
                        Save-MultihopSettings
                    }
                    finally {
                        Remove-MultihopRuntimeConfigs
                    }
                }

                [System.Windows.Forms.MessageBox]::Show("$Kind config imported and encrypted successfully.", "Import Complete", "OK", "Information")
            }
            catch {
                [System.Windows.Forms.MessageBox]::Show("Import failed: $($_.Exception.Message)", "Import Error", "OK", "Error")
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

    if (-not (Test-Path -LiteralPath $script:settings["ImportedMainConfigPath"] -PathType Leaf)) {
        throw "Main config henuz ice aktarilmadi."
    }

    if (-not (Test-Path -LiteralPath $script:settings["ImportedExitConfigPath"] -PathType Leaf)) {
        throw "Exit config henuz ice aktarilmadi."
    }

    if (-not (Test-MultihopAllowedIPsLine -ConfigPath $StagingMainConfigPath)) {
        throw "Main.conf icinde aktif AllowedIPs satiri yok. Bu satir guncel cikis IP'si icin gerekli."
    }

    if ((Test-WireGuardTunnelInstalled -ConfigPath $script:settings["RuntimeMainConfigPath"]) -or (Test-WireGuardTunnelInstalled -ConfigPath $script:settings["RuntimeExitConfigPath"])) {
        throw "Main veya Exit WireGuard servisi zaten kurulu gorunuyor. Once baglantiyi durdurun."
    }
}

# Baglanti sonrasi rota, ping, DNS ve public IP kontrollerini loglar.
function Test-MultihopConnectivity {
    try {
        $mainEndpoint = Get-MultihopWireGuardEndpoint -ConfigPath $script:settings["RuntimeMainConfigPath"]
        $mainEndpointIPv4 = Resolve-MultihopIPv4Address -HostName $mainEndpoint.Host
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
        $exitRoute = Find-NetRoute -RemoteIPAddress $exitEndpoint.Host | Select-Object -First 1

        if ($exitRoute) {
            Add-MultihopLog "Route testi: Exit endpoint $($exitEndpoint.Host) -> $($exitRoute.InterfaceAlias)"
        }
    }
    catch {
        Add-MultihopLog "Exit endpoint route testi atlandi: $($_.Exception.Message)"
    }

    Add-MultihopLog "Baglanti testi: IPv4 ping deneniyor..."
    $pingOk = Test-Connection -ComputerName "1.1.1.1" -Count 1 -Quiet -ErrorAction SilentlyContinue

    if ($pingOk) {
        Add-MultihopLog "IPv4 ping basarili: 1.1.1.1"
    }
    else {
        Add-MultihopLog "IPv4 ping basarisiz: 1.1.1.1"
    }

    try {
        $dnsIPv4 = Resolve-MultihopIPv4Address -HostName "example.com"
        Add-MultihopLog "DNS testi basarili: example.com -> $dnsIPv4"
    }
    catch {
        Add-MultihopLog "DNS testi basarisiz: $($_.Exception.Message)"
    }

    try {
        $publicIPv4 = Invoke-RestMethod -Uri "https://api.ipify.org?format=text" -TimeoutSec 8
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

    Unprotect-MultihopConfig -EncryptedPath $script:settings["ImportedMainConfigPath"] -DestinationPath $stagingMainPath | Out-Null
    Unprotect-MultihopConfig -EncryptedPath $script:settings["ImportedExitConfigPath"] -DestinationPath $stagingExitPath | Out-Null

    return [pscustomobject]@{
        MainConfigPath = $stagingMainPath
        ExitConfigPath = $stagingExitPath
    }
}

# Tam multihop baglanti akisini kurar: sifreli import config'leri once
# runtime\staging altina cozulur, tuneller sirayla kurulur, kill switch ve
# DNS sizinti korumasi etkinlestirilir; ilerleme log ve balon bildirimi ile
# kullaniciya yansitilir.
#
# Guvenlik notu: duz metin runtime config'leri baglanti aktifken SILINMEZ.
# WireGuard tunel servisleri config dosyasini servis kurulumunda okur ancak
# temiz kaldirma ve servis yeniden baslatma senaryolari icin dosyalarin yerinde
# kalmasi gerekir. Tum duz metin kopyalar ancak Stop-MultihopConnection ile
# (tuneller kaldirildiktan sonra) temizlenir.
function Start-MultihopConnection {
    $mainStarted = $false
    $exitStarted = $false
    $dnsMainStarted = $false
    $ipv6BlockEnabled = $false
    $killSwitchEnabled = $false
    $killSwitchAttempted = $false
    $dnsLeakProtectionEnabled = $false
    $dnsLeakProtectionAttempted = $false
    $mainEndpointRouteEnabled = $false
    $connectionComplete = $false
    $runtimeConfigs = $null

    $runtimeDir = Join-Path $script:MultihopDataRoot "runtime"
    $mainEndpointRouteStatePath = Join-Path $runtimeDir "main-endpoint-route.json"
    $killSwitchStatePath = Join-Path $runtimeDir "kill-switch-state.json"
    $dnsLeakProtectionStatePath = Join-Path $runtimeDir "dns-leak-protection-state.json"
    $dnsMainConfigPath = Join-Path $runtimeDir "Main.dns.conf"

    try {
        Add-MultihopLog "Multihop baglantisi baslatiliyor..."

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

        $confirmation = [System.Windows.Forms.MessageBox]::Show(
            "Bu islem once IPv6 sizinti engelini acacak, Main tuneli uzerinden DNS cozumlemesi yapacak, Main + Exit tunellerini baslatacak ve kill switch'i en sonda etkinlestirecek. Devam edilsin mi?",
            "Multihop Baslat",
            [System.Windows.Forms.MessageBoxButtons]::YesNo,
            [System.Windows.Forms.MessageBoxIcon]::Question
        )

        if ($confirmation -ne [System.Windows.Forms.DialogResult]::Yes) {
            Add-MultihopLog "Baglanti kullanici tarafindan iptal edildi."
            Remove-MultihopRuntimeConfigs
            return
        }

        $mainEndpoint = Get-MultihopWireGuardEndpoint -ConfigPath $stagingConfigs.MainConfigPath
        Add-MultihopLog "Main endpoint host: $($mainEndpoint.Host):$($mainEndpoint.Port)"
        $mainEndpointIPv4 = Resolve-MultihopIPv4Address -HostName $mainEndpoint.Host
        Add-MultihopLog "Main endpoint IPv4: $mainEndpointIPv4"
        Add-MultihopLog (Enable-MultihopMainEndpointBypassRoute -EndpointIPv4Address $mainEndpointIPv4 -StatePath $mainEndpointRouteStatePath)
        $mainEndpointRouteEnabled = $true

        Add-MultihopLog "IPv6 sizinti engelleme kurali etkinlestiriliyor..."
        Add-MultihopLog (Enable-MultihopIPv6LeakBlock)
        $ipv6BlockEnabled = $true

        Add-MultihopLog "DNS cozumlemesi icin Main tuneli IPv4 full-tunnel olarak hazirlaniyor..."
        New-MultihopDnsRuntimeMainConfig `
            -ImportedMainConfigPath $stagingConfigs.MainConfigPath `
            -RuntimeMainConfigPath $dnsMainConfigPath `
            -MainEndpointIPv4Address $mainEndpointIPv4

        Add-MultihopLog "DNS cozumlemesi icin Main tuneli baslatiliyor..."
        Install-MultihopWireGuardTunnel -WireGuardPath $script:settings["WireGuardExe"] -ConfigPath $dnsMainConfigPath
        $dnsMainStarted = $true

        Add-MultihopLog "$($script:settings["WaitSeconds"]) saniye bekleniyor..."
        Start-Sleep -Seconds ([int]$script:settings["WaitSeconds"])

        try {
            Clear-DnsClientCache
            Add-MultihopLog "Windows DNS onbellegi temizlendi."
        }
        catch {
            Add-MultihopLog "DNS onbellegi temizlenemedi, cozumlemeye devam ediliyor: $($_.Exception.Message)"
        }

        $exitEndpoint = Get-MultihopWireGuardEndpoint -ConfigPath $stagingConfigs.ExitConfigPath
        $script:settings["ExitHost"] = $exitEndpoint.Host
        try {
            Save-MultihopSettings
        }
        catch {
            Add-MultihopLog "Ayarlar kaydedilemedi: $($_.Exception.Message)"
        }

        Add-MultihopLog "Exit.conf endpoint host: $($exitEndpoint.Host):$($exitEndpoint.Port)"
        Add-MultihopLog "$($exitEndpoint.Host) icin guncel IPv4 Main tuneli uzerinden cozumleniyor..."
        $exitIPv4 = Resolve-MultihopIPv4Address -HostName $exitEndpoint.Host
        Add-MultihopLog "Bulunan IPv4: $exitIPv4"

        Add-MultihopLog "DNS asamasi tamamlandi; Main tuneli final rota icin kapatiliyor..."
        Add-MultihopLog (Uninstall-MultihopWireGuardTunnel -WireGuardPath $script:settings["WireGuardExe"] -ConfigPath $dnsMainConfigPath)
        $dnsMainStarted = $false

        Add-MultihopLog "Final runtime config dosyalari hazirlaniyor..."
        $runtimeConfigs = New-MultihopRuntimeConfigs `
            -ImportedMainConfigPath $stagingConfigs.MainConfigPath `
            -ImportedExitConfigPath $stagingConfigs.ExitConfigPath `
            -RuntimeMainConfigPath $script:settings["RuntimeMainConfigPath"] `
            -RuntimeExitConfigPath $script:settings["RuntimeExitConfigPath"] `
            -ExitIPv4Address $exitIPv4 `
            -MainEndpointIPv4Address $mainEndpointIPv4 `
            -ExitMtu ([int]$script:settings["ExitMtu"])

        Add-MultihopLog "Import edilen Main.conf degismedi; AllowedIPs sadece runtime Main.conf icinde guncellendi."
        Add-MultihopLog "Runtime Main.conf endpoint'i hostname yerine $mainEndpointIPv4 olarak yazildi."
        Add-MultihopLog "Runtime Exit.conf endpoint'i hostname yerine $exitIPv4 olarak yazildi."
        Add-MultihopLog "Runtime Exit.conf MTU degeri: $($script:settings["ExitMtu"])"

        Add-MultihopLog "Main tuneli baslatiliyor..."
        Install-MultihopWireGuardTunnel -WireGuardPath $script:settings["WireGuardExe"] -ConfigPath $runtimeConfigs.MainConfigPath
        $mainStarted = $true
        Add-MultihopLog (Clear-MultihopTunnelDnsServers -InterfaceAlias (Get-WireGuardTunnelName -ConfigPath $runtimeConfigs.MainConfigPath))

        Add-MultihopLog "$($script:settings["WaitSeconds"]) saniye bekleniyor..."
        Start-Sleep -Seconds ([int]$script:settings["WaitSeconds"])

        Add-MultihopLog "Exit endpoint rotasi Main tuneli uzerinden dogrulaniyor..."
        Add-MultihopLog (Assert-MultihopExitEndpointRoutesThroughMain `
            -ExitIPv4Address $exitIPv4 `
            -MainConfigPath $runtimeConfigs.MainConfigPath)

        Add-MultihopLog "Exit tuneli baslatiliyor..."
        Install-MultihopWireGuardTunnel -WireGuardPath $script:settings["WireGuardExe"] -ConfigPath $runtimeConfigs.ExitConfigPath
        $exitStarted = $true
        Add-MultihopLog (Assert-MultihopDnsServersRouteThroughTunnel -ConfigPath $runtimeConfigs.ExitConfigPath)

        Add-MultihopLog "DNS sizinti engeli etkinlestiriliyor..."
        $dnsLeakProtectionAttempted = $true
        $exitDnsServers = @(Get-MultihopInterfaceDnsServers -ConfigPath $runtimeConfigs.ExitConfigPath |
            Where-Object { Test-MultihopIPv4Address -IPAddress $_ })
        Add-MultihopLog (Enable-MultihopDnsLeakProtection `
            -StatePath $dnsLeakProtectionStatePath `
            -ExitInterfaceAlias (Get-WireGuardTunnelName -ConfigPath $runtimeConfigs.ExitConfigPath) `
            -DnsServers $exitDnsServers `
            -ExcludedInterfaceAliases @((Get-WireGuardTunnelName -ConfigPath $runtimeConfigs.MainConfigPath)))
        $dnsLeakProtectionEnabled = $true

        try {
            Clear-DnsClientCache
            Add-MultihopLog "Final DNS onbellegi temizlendi."
        }
        catch {
            Add-MultihopLog "Final DNS onbellegi temizlenemedi: $($_.Exception.Message)"
        }

        Add-MultihopLog "Kill switch etkinlestiriliyor (tunel disi trafik engelleniyor)..."
        $killSwitchAttempted = $true
        Add-MultihopLog (Enable-MultihopKillSwitch -MainEndpointIPv4Address $mainEndpointIPv4 -StatePath $killSwitchStatePath)
        $killSwitchEnabled = $true

        Add-MultihopLog "Multihop baglantisi basariyla kuruldu, trafiginiz Cloudflare uzerinden VPNJantit'e yonlendiriliyor!"
        Test-MultihopConnectivity

        # Baglanti ancak tum asamalar (kill switch dahil) basarili olduktan
        # SONRA tamamlanmis sayilir. Aksi halde connectivity testi firlatirsa
        # catch blogu kill switch / DNS sizinti engelini / IPv6 engelini /
        # bypass route'u acik birakip kullanicinin baglantisini bozardi.
        $connectionComplete = $true

        Show-MultihopNotification -Title "Multihop" -Message "Baglanti basariyla kuruldu." -Icon "Info"
    }
    catch {
        $errorMessage = $_.Exception.Message
        Add-MultihopLog "Baglanti hatasi: $errorMessage"

        if ($exitStarted -and $null -ne $runtimeConfigs) {
            try {
                Add-MultihopLog "Hata sonrasi Exit tuneli kapatiliyor..."
                Add-MultihopLog (Uninstall-MultihopWireGuardTunnel -WireGuardPath $script:settings["WireGuardExe"] -ConfigPath $runtimeConfigs.ExitConfigPath)
            }
            catch {
                Add-MultihopLog "Exit tuneli otomatik kapatilamadi: $($_.Exception.Message)"
            }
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

        if (($killSwitchEnabled -or $killSwitchAttempted) -and -not $connectionComplete) {
            try {
                Add-MultihopLog "Baglanti tamamlanmadigi icin kill switch devre disi birakiliyor..."
                Add-MultihopLog (Disable-MultihopKillSwitch -StatePath $killSwitchStatePath)
            }
            catch {
                $killSwitchRecovery = "Kill switch otomatik kaldirilamadi: $($_.Exception.Message). Yonetici PowerShell'de kurtarma icin: . `".\Multihop.ps1`"; Disable-MultihopKillSwitch -StatePath `"$killSwitchStatePath`""
                Add-MultihopLog $killSwitchRecovery
                $errorMessage = "$errorMessage`r`n`r`n$killSwitchRecovery"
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

        # Geri alma sonrasi hicbir duz metin config kalmamalidir.
        try {
            Remove-MultihopRuntimeConfigs
        }
        catch {
            Add-MultihopLog "Runtime config temizligi basarisiz: $($_.Exception.Message)"
        }

        Show-MultihopNotification -Title "Multihop Hata" -Message "Baglanti kurulamadi. Ayrintilar multihop.log dosyasinda." -Icon "Error"
        [System.Windows.Forms.MessageBox]::Show($errorMessage, "Multihop Hata", "OK", "Error") | Out-Null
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

    $script:LastStopCancelled = $false
    $script:LastStopError = $null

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
        $confirmation = [System.Windows.Forms.MessageBox]::Show(
            "Exit ve Main tunel servisleri durdurulacak, kill switch ve IPv6 sizinti engeli kaldirilacak. Devam edilsin mi?",
            "Multihop Durdur",
            [System.Windows.Forms.MessageBoxButtons]::YesNo,
            [System.Windows.Forms.MessageBoxIcon]::Question
        )

        if ($confirmation -ne [System.Windows.Forms.DialogResult]::Yes) {
            $script:LastStopCancelled = $true
            Add-MultihopLog "Durdurma kullanici tarafindan iptal edildi."
            return $false
        }
    }

    try {
        Add-MultihopLog "Multihop baglantisi durduruluyor..."

        if (-not (Test-MultihopAdministrator)) {
            throw "Bu islem icin PowerShell Administrator olarak calismalidir."
        }

        # Cikis tuneli once kapatilir; ardindan ilk sicrama kapatilir.
        Add-MultihopLog "Exit tuneli durduruluyor..."
        try {
            Add-MultihopLog (Uninstall-MultihopWireGuardTunnel -WireGuardPath $script:settings["WireGuardExe"] -ConfigPath $script:settings["RuntimeExitConfigPath"])
        }
        catch {
            $message = "Exit tuneli durdurulamadi: $($_.Exception.Message)"
            $stopErrors.Add($message)
            Add-MultihopLog $message
        }

        Add-MultihopLog "Main tuneli durduruluyor..."
        try {
            Add-MultihopLog (Uninstall-MultihopWireGuardTunnel -WireGuardPath $script:settings["WireGuardExe"] -ConfigPath $script:settings["RuntimeMainConfigPath"])
        }
        catch {
            $message = "Main tuneli durdurulamadi: $($_.Exception.Message)"
            $stopErrors.Add($message)
            Add-MultihopLog $message
        }

        Add-MultihopLog "DNS sizinti engeli kaldiriliyor..."
        try {
            Add-MultihopLog (Disable-MultihopDnsLeakProtection -StatePath $dnsLeakProtectionStatePath)
        }
        catch {
            $message = "DNS sizinti engeli kaldirilamadi: $($_.Exception.Message)"
            $stopErrors.Add($message)
            Add-MultihopLog $message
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
        Add-MultihopLog "Baglanti kesildi."
        return $true
    }
    catch {
        $script:LastStopError = $_.Exception.Message
        Add-MultihopLog "Durdurma hatasi: $($_.Exception.Message)"
        Show-MultihopNotification -Title "Multihop Hata" -Message "Durdurma sirasinda hata olustu. Ayrintilar multihop.log dosyasinda." -Icon "Error"
        if ($ShowError) {
            [System.Windows.Forms.MessageBox]::Show($_.Exception.Message, "Multihop Hata", "OK", "Error") | Out-Null
        }
        return $false
    }
}

# ===== Ana Pencere =====
function Refresh-MultihopMainWindow {
    if (-not $script:mainStatusLabel) { return }

    $mainImported = Test-Path -LiteralPath $script:settings["ImportedMainConfigPath"] -PathType Leaf
    $exitImported = Test-Path -LiteralPath $script:settings["ImportedExitConfigPath"] -PathType Leaf
    $wireGuardFound = Test-Path -LiteralPath $script:settings["WireGuardExe"] -PathType Leaf
    $script:mainStatusLabel.Text = "Main config: $(if ($mainImported) { 'Imported' } else { 'Missing' })`r`n" +
        "Exit config: $(if ($exitImported) { 'Imported' } else { 'Missing' })`r`n" +
        "WireGuard.exe: $(if ($wireGuardFound) { 'Found' } else { 'Missing - check Settings' })"
}

function Show-MultihopMainWindow {
    if (-not $script:mainForm -or $script:mainForm.IsDisposed) { return }
    Refresh-MultihopMainWindow
    $script:mainForm.Show()
    if ($script:mainForm.WindowState -eq [System.Windows.Forms.FormWindowState]::Minimized) {
        $script:mainForm.WindowState = [System.Windows.Forms.FormWindowState]::Normal
    }
    $script:mainForm.Activate() | Out-Null
}

function Exit-MultihopApplication {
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
    $script:mainForm.ClientSize = New-Object System.Drawing.Size(400, 258)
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
    $heading.Text = "WireGuard Multihop"
    $heading.Font = New-Object System.Drawing.Font("Segoe UI", 14, [System.Drawing.FontStyle]::Bold)
    $heading.Location = New-Object System.Drawing.Point(20, 16)
    $heading.Size = New-Object System.Drawing.Size(350, 32)
    $script:mainForm.Controls.Add($heading)

    $script:mainStatusLabel = New-Object System.Windows.Forms.Label
    $script:mainStatusLabel.Location = New-Object System.Drawing.Point(20, 56)
    $script:mainStatusLabel.Size = New-Object System.Drawing.Size(360, 56)
    $script:mainForm.Controls.Add($script:mainStatusLabel)
    Refresh-MultihopMainWindow

    $buttons = @(
        @{ Text = "Connect"; X = 20; Y = 126; Action = { Start-MultihopConnection; Refresh-MultihopMainWindow } },
        @{ Text = "Disconnect"; X = 144; Y = 126; Action = { Stop-MultihopConnection | Out-Null; Refresh-MultihopMainWindow } },
        @{ Text = "Settings"; X = 268; Y = 126; Action = { Show-MultihopSettingsDialog; Refresh-MultihopMainWindow } },
        @{ Text = "Import Main"; X = 20; Y = 172; Action = { Show-MultihopImportDialog -Kind "Main"; Refresh-MultihopMainWindow } },
        @{ Text = "Import Exit"; X = 144; Y = 172; Action = { Show-MultihopImportDialog -Kind "Exit"; Refresh-MultihopMainWindow } },
        @{ Text = "Exit"; X = 268; Y = 172; Action = { Exit-MultihopApplication } }
    )
    foreach ($entry in $buttons) {
        $button = New-Object System.Windows.Forms.Button
        $button.Text = $entry.Text
        $button.Location = New-Object System.Drawing.Point($entry.X, $entry.Y)
        $button.Size = New-Object System.Drawing.Size(112, 34)
        $button.Add_Click($entry.Action)
        $script:mainForm.Controls.Add($button)
    }

    $hint = New-Object System.Windows.Forms.Label
    $hint.Text = "Closing this window keeps the app in the system tray."
    $hint.Location = New-Object System.Drawing.Point(20, 225)
    $hint.Size = New-Object System.Drawing.Size(360, 20)
    $script:mainForm.Controls.Add($hint)
    return $script:mainForm
}

# ===== Tray: Sistem Tepsisi Simgesi =====
# $script:notifyIcon bilincli olarak burada ilklendirilmiyor: Show-MultihopNotification
# tanimi ($script:notifyIcon referansi, satir ~1885) bu satirdan ONCE gelir ve
# script-scope degisken tanimini henuz calismamis satira geri tasimak, onceki bir
# hatanin gosterdigi gibi, parser'in fonksiyon govdesindeki ifadede tanimlanmamis
# degisken hatasi vermesine yol acar. Ayarlanmamis $script:notifyIcon $null olarak
# degerlendirilir; Show-MultihopNotification ve testler buna gore korunur.

# Sistem tepsisi simgesini ve sag tik menusunu olusturur. Menu tiklemeleri
# WinForms mesaj dongusu uzerinde calistigi icin uzun suren Connect/Disconnect
# islemleri UI'yi dondurur; bu bilinen bir sinirlama olarak kabul edilmistir.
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

    $openItem = New-Object System.Windows.Forms.ToolStripMenuItem
    $openItem.Text = "Open Window"
    $openItem.Add_Click({ Show-MultihopMainWindow })
    [void]$menu.Items.Add($openItem)
    [void]$menu.Items.Add((New-Object System.Windows.Forms.ToolStripSeparator))
    $script:notifyIcon.Add_DoubleClick({ Show-MultihopMainWindow })

    $connectItem = New-Object System.Windows.Forms.ToolStripMenuItem
    $connectItem.Text = "Connect"
    $connectItem.Add_Click({ Start-MultihopConnection })
    [void]$menu.Items.Add($connectItem)

    $disconnectItem = New-Object System.Windows.Forms.ToolStripMenuItem
    $disconnectItem.Text = "Disconnect"
    $disconnectItem.Add_Click({ Stop-MultihopConnection | Out-Null })
    [void]$menu.Items.Add($disconnectItem)

    [void]$menu.Items.Add((New-Object System.Windows.Forms.ToolStripSeparator))

    $importMainItem = New-Object System.Windows.Forms.ToolStripMenuItem
    $importMainItem.Text = "Import Main Config..."
    $importMainItem.Add_Click({ Show-MultihopImportDialog -Kind "Main" })
    [void]$menu.Items.Add($importMainItem)

    $importExitItem = New-Object System.Windows.Forms.ToolStripMenuItem
    $importExitItem.Text = "Import Exit Config..."
    $importExitItem.Add_Click({ Show-MultihopImportDialog -Kind "Exit" })
    [void]$menu.Items.Add($importExitItem)

    [void]$menu.Items.Add((New-Object System.Windows.Forms.ToolStripSeparator))

    $settingsItem = New-Object System.Windows.Forms.ToolStripMenuItem
    $settingsItem.Text = "Settings..."
    $settingsItem.Add_Click({ Show-MultihopSettingsDialog })
    [void]$menu.Items.Add($settingsItem)

    $logItem = New-Object System.Windows.Forms.ToolStripMenuItem
    $logItem.Text = "View Log"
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
    $exitItem.Text = "Exit"
    $exitItem.Add_Click({
        Exit-MultihopApplication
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
        powershell.exe -NoProfile -ExecutionPolicy Bypass -STA -File $PSCommandPath | Out-Null
        exit
    }

    # System.Windows.Forms / System.Drawing assembly'leri yukarida (satir ~1454)
    # zaten yuklendi; burada tekrar Add-Type cagirmaya gerek yok.

    Load-MultihopSettings
    # Data-root varsayilanlari script parse aninda (satir ~1668) zaten ayarlandi;
    # Load-MultihopSettings mevcutsa dosyadan degerlerle uzerine yazar.

    # Onceki oturumdan kalan (ornegin cokme sonrasi) duz metin runtime
    # config'lerini temizle. Temizlik hatasi baslamayi engellememeli.
    try {
        Remove-MultihopRuntimeConfigs
        try { Add-MultihopLog "Baslangicta eski runtime config'ler temizlendi." } catch { }
    }
    catch {
        try { Add-MultihopLog "Baslangic runtime temizligi basarisiz: $($_.Exception.Message)" } catch { }
    }

    New-MultihopTrayIcon
    $mainWindow = New-MultihopMainWindow

    # Pencere acik baslar. Kapatma dugmesi tepsiye gizler; Exit uygulamayi bitirir.
    try {
        [System.Windows.Forms.Application]::Run($mainWindow)
    }
    finally {
        $script:notifyIcon.Visible = $false
        $script:notifyIcon.Dispose()
        $mainWindow.Dispose()
    }
}
