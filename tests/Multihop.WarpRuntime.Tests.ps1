#requires -Version 5.1
$ErrorActionPreference = 'Stop'
. (Join-Path (Split-Path -Parent $PSScriptRoot) 'Multihop.ps1')
function Assert-WarpRuntime([bool]$Condition, [string]$Message) {
    if (-not $Condition) { throw "FAIL: $Message" }
    Write-Host "PASS: $Message"
}
$testRoot = Join-Path ([IO.Path]::GetTempPath()) ('multihop-warp-runtime-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $testRoot | Out-Null
$script:MultihopDataRoot = $testRoot
Reset-MultihopSettingsDataRootPaths
$script:settings.ExitMtu = 1100
try {
    $path = Join-Path $testRoot 'Address.conf'
    $fixtures = @(
        @{ Address = 'Address = 172.16.0.2/32, 2001:db8::2/128'; Expected = 'Address = 172.16.0.2/32' },
        @{ Address = 'Address = 2001:db8::2/128, 172.16.0.2/32 # keep comment'; Expected = 'Address = 172.16.0.2/32 # keep comment' },
        @{ Address = "Address = 2001:db8::2/128`r`nAddress = 172.16.0.2/32, 10.10.0.2/24"; Expected = 'Address = 172.16.0.2/32, 10.10.0.2/24' }
    )
    foreach ($fixture in $fixtures) {
        [IO.File]::WriteAllText($path, "[Interface]`r`nPrivateKey = fixture-secret`r`n$($fixture.Address)`r`n# Address = 2001:db8::99/128`r`nMTU = 1100`r`n[Peer]`r`nPublicKey = fixture-public`r`nEndpoint = 127.0.0.1:12345`r`nAllowedIPs = 0.0.0.0/1, 128.0.0.0/1")
        Set-MultihopIPv4OnlyInterfaceAddresses $path
        $result = [IO.File]::ReadAllText($path)
        Assert-WarpRuntime ($result.Contains($fixture.Expected) -and $result -notmatch '(?m)^Address\s*=.*2001:db8::2') 'Mixed or repeated Address fields retain every IPv4 address and remove active IPv6 addresses'
        Assert-WarpRuntime ($result.Contains('# Address = 2001:db8::99/128') -and $result.Contains('PrivateKey = fixture-secret') -and $result.Contains('MTU = 1100') -and $result.Contains('PublicKey = fixture-public')) 'Address normalization preserves comments, keys and the selected low MTU'
        Set-MultihopIPv4OnlyInterfaceAddresses $path
        Assert-WarpRuntime ([IO.File]::ReadAllText($path) -ceq $result) 'Address normalization is idempotent'
    }
    foreach ($address in @('2001:db8::2/128', '172.16.0.2/33, 2001:db8::2/128', '172.16.0.2/32, not-an-address')) {
        $original = "[Interface]`r`nAddress = $address`r`nPrivateKey = fixture-secret`r`n[Peer]`r`nPublicKey = fixture-public"
        [IO.File]::WriteAllText($path, $original)
        $thrown = $false
        try { Set-MultihopIPv4OnlyInterfaceAddresses $path } catch { $thrown = $true }
        Assert-WarpRuntime ($thrown -and [IO.File]::ReadAllText($path) -ceq $original) 'IPv6-only or invalid addresses fail without partially rewriting the config'
    }
    $original = "[Interface]`r`n  Address = 172.16.0.2/32`r`nPrivateKey = fixture-secret`r`n[Peer]`r`nPublicKey = fixture-public"
    [IO.File]::WriteAllText($path, $original)
    Set-MultihopIPv4OnlyInterfaceAddresses $path
    Assert-WarpRuntime ([IO.File]::ReadAllText($path) -ceq $original) 'An IPv4-only config remains byte-for-byte unchanged'

    $source = Join-Path $testRoot 'Warp.conf'
    $original = "[Interface]`r`nPrivateKey = fixture-private`r`nAddress = 172.16.0.2/32, 2001:db8::2/128`r`nDNS = 1.1.1.1, 1.0.0.1`r`nMTU = 1420`r`n[Peer]`r`nPublicKey = fixture-public`r`nEndpoint = engage.cloudflareclient.com:2408`r`nAllowedIPs = 0.0.0.0/0, ::/0`r`nPersistentKeepalive = 25"
    [IO.File]::WriteAllText($source, $original)
    New-MultihopRuntimeConfigs -ImportedMainConfigPath $source -ImportedExitConfigPath $source `
        -RuntimeMainConfigPath $script:settings.RuntimeMainConfigPath -RuntimeExitConfigPath $script:settings.RuntimeExitConfigPath `
        -MainEndpointIPv4Address '192.0.2.1' -ExitIPv4Address '162.159.192.2' -ExitMtu 1100 | Out-Null
    New-MultihopMiddleRuntimeConfig -ImportedConfigPath $source -MiddleIPv4 '192.0.2.2' -ExitIPv4 '162.159.192.2'
    $dnsPath = Join-Path $testRoot 'runtime\Main.dns.conf'
    New-MultihopDnsRuntimeMainConfig -ImportedMainConfigPath $source -RuntimeMainConfigPath $dnsPath -MainEndpointIPv4Address '192.0.2.1'
    foreach ($runtime in @($script:settings.RuntimeMainConfigPath, $script:settings.RuntimeMiddleConfigPath, $script:settings.RuntimeExitConfigPath, $dnsPath)) {
        $result = [IO.File]::ReadAllText($runtime)
        Assert-WarpRuntime ($result.Contains('Address = 172.16.0.2/32') -and -not $result.Contains('2001:db8::2')) "WARP dual-stack import produces an IPv4-only runtime config: $([IO.Path]::GetFileName($runtime))"
    }
    Assert-WarpRuntime (([IO.File]::ReadAllText($script:settings.RuntimeExitConfigPath)).Contains('MTU = 1100')) 'Exit keeps the configured MTU 1100 instead of silently raising it'
    Assert-WarpRuntime (([IO.File]::ReadAllText($script:settings.RuntimeMiddleConfigPath)).Contains('MTU = 1180')) 'Middle can use an MTU below 1280 after IPv6 addresses are removed'
    Assert-WarpRuntime ([IO.File]::ReadAllText($source) -ceq $original) 'All runtime generation paths preserve the original WARP config'

    # Verify the exact bytes given to the SYSTEM tunnel service, without installing it.
    $encryptedPath = Protect-MultihopRuntimeServiceConfig $script:settings.RuntimeExitConfigPath
    $bytes = [MultihopServiceConfigCrypto]::Transform([IO.File]::ReadAllBytes($encryptedPath), 'Exit', $false)
    try {
        $serviceConfig = [Text.Encoding]::UTF8.GetString($bytes)
        Assert-WarpRuntime ($serviceConfig.Contains('MTU = 1100') -and $serviceConfig.Contains('Address = 172.16.0.2/32') -and -not $serviceConfig.Contains('2001:db8::2')) 'Encrypted service config contains the corrected IPv4-only low-MTU settings'
        Assert-WarpRuntime ($serviceConfig.Contains('PrivateKey = fixture-private') -and -not ([IO.File]::ReadAllText($script:settings.RuntimeExitConfigPath)).Contains('fixture-private')) 'Encryption retains the key only in protected service data'
    }
    finally { [Array]::Clear($bytes, 0, $bytes.Length) }
}
finally {
    $absolute = [IO.Path]::GetFullPath($testRoot)
    if (-not $absolute.StartsWith([IO.Path]::GetFullPath([IO.Path]::GetTempPath()).TrimEnd('\') + '\', [StringComparison]::OrdinalIgnoreCase)) { throw 'Unsafe cleanup.' }
    Remove-Item -LiteralPath $absolute -Recurse -Force
}
Write-Host 'All Multihop.WarpRuntime tests passed.'
