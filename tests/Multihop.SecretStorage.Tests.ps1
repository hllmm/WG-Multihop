$ErrorActionPreference = 'Stop'
. (Join-Path (Split-Path -Parent $PSScriptRoot) 'Multihop.ps1')
function Assert-Storage([bool]$Condition, [string]$Message) {
    if (-not $Condition) { throw "FAIL: $Message" }
    Write-Host "PASS: $Message"
}
function Assert-StorageThrows([scriptblock]$Action, [string]$Message) {
    $failed = $false
    try { & $Action | Out-Null } catch { $failed = $true }
    Assert-Storage $failed $Message
}
$testRoot = Join-Path ([IO.Path]::GetTempPath()) ('multihop-secrets-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $testRoot | Out-Null
$script:MultihopDataRoot = $testRoot
Reset-MultihopSettingsDataRootPaths
$fixture = "[Interface]`r`nPrivateKey = test-private-secret`r`n# PrivateKey = old-secret`r`nAddress = 172.16.0.2/32`r`nDNS = 1.1.1.1`r`n[Peer]`r`nPublicKey = public`r`nPresharedKey = test-preshared-secret`r`nEndpoint = 203.0.113.1:51820`r`nAllowedIPs = 0.0.0.0/0`r`n"
try {
    Initialize-MultihopPrivateStorage
    $imported = Join-Path $testRoot 'imported'
    $legacy = Join-Path $imported 'Main.conf'
    $backup = Join-Path $imported 'Exit.conf.bak-old'
    [IO.File]::WriteAllText($legacy, $fixture)
    [IO.File]::WriteAllText($backup, $fixture + '# historical')
    $saved = Join-Path $testRoot 'saved.conf'
    [IO.File]::WriteAllText($saved, 'existing selected config')
    $selected = Protect-MultihopConfig $saved (Join-Path $imported 'Main.conf')
    $before = [IO.File]::ReadAllBytes($selected)
    $script:settings.ImportedMainConfigPath = $selected
    Assert-Storage ((Protect-MultihopLegacyConfigs) -eq 2) 'Legacy config and backup are migrated'
    Assert-Storage (-not (Test-Path $legacy) -and -not (Test-Path $backup)) 'Verified migration removes both plaintext copies'
    $archives = @(Get-ChildItem (Join-Path $imported 'legacy-encrypted') -File)
    $restored = @($archives | ForEach-Object { Read-MultihopEncryptedConfig $_.FullName })
    Assert-Storage ($restored -ccontains $fixture -and $restored -ccontains ($fixture + '# historical')) 'Every legacy revision remains recoverable without exposing keys'
    Assert-Storage ([Convert]::ToBase64String($before) -ceq [Convert]::ToBase64String([IO.File]::ReadAllBytes($selected))) 'Migration never replaces the selected encrypted config'
    Assert-Storage ($script:settings.ImportedMainConfigPath -eq $selected) 'Migration preserves selection'
    $again = @(Protect-MultihopLegacyConfigs)
    Assert-Storage ($again.Count -eq 0 -or ($again.Count -eq 1 -and $again[0] -eq 0)) 'Migration is idempotent'
    [IO.File]::WriteAllText($saved, 'do not lose me')
    Assert-StorageThrows { Protect-MultihopConfig $saved (Join-Path $imported 'Main.conf') -NoClobber } 'Collision rejects migration instead of overwriting'
    Assert-Storage (([IO.File]::ReadAllText($saved)) -eq 'do not lose me') 'Failed encryption leaves the source intact'

    $runtime = Join-Path $testRoot 'runtime'
    $path = Join-Path $runtime 'Main.conf'
    [IO.File]::WriteAllText($path, $fixture)
    $servicePath = Protect-MultihopRuntimeServiceConfig $path
    $protected = [IO.File]::ReadAllBytes($servicePath)
    $plain = [MultihopServiceConfigCrypto]::Transform($protected, 'Main', $false)
    Assert-Storage ([Text.Encoding]::UTF8.GetString($plain) -ceq $fixture) 'WireGuard-compatible DPAPI preserves the complete config and tunnel description'
    [Array]::Clear($plain, 0, $plain.Length)
    # LocalMachine blobs can be opened independently of the application helper.
    $plain = [Security.Cryptography.ProtectedData]::Unprotect($protected, $null, [Security.Cryptography.DataProtectionScope]::LocalMachine)
    Assert-Storage ([Text.Encoding]::UTF8.GetString($plain) -ceq $fixture) 'SYSTEM-readable machine DPAPI uses standard Windows protection'
    [Array]::Clear($plain, 0, $plain.Length)
    Assert-StorageThrows { [MultihopServiceConfigCrypto]::Transform($protected, 'Exit', $false) } 'A mismatched tunnel description is rejected'
    Assert-StorageThrows { Protect-MultihopRuntimeServiceConfig $path } 'Metadata cannot overwrite an existing complete encrypted service config'
    Assert-Storage ([Convert]::ToBase64String([IO.File]::ReadAllBytes($servicePath)) -ceq [Convert]::ToBase64String($protected)) 'Failed repeated protection preserves the service key'
    $metadata = [IO.File]::ReadAllText($path)
    Assert-Storage ($metadata -notmatch 'test-private-secret|test-preshared-secret|old-secret|PrivateKey|PresharedKey') 'Runtime metadata contains no private or preshared keys, including commented copies'
    Assert-Storage ((Get-MultihopWireGuardEndpoint $path).Host -eq '203.0.113.1' -and (Get-MultihopInterfaceDnsServers $path) -eq '1.1.1.1') 'Status and DNS readers still work after key removal'
    $allowedSids = @('S-1-5-18', 'S-1-5-32-544', [Security.Principal.WindowsIdentity]::GetCurrent().User.Value)
    foreach ($item in @($runtime, $path, $servicePath)) {
        $acl = Get-Acl -LiteralPath $item
        $unexpected = @($acl.Access | Where-Object { $_.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value -notin $allowedSids })
        Assert-Storage ($acl.AreAccessRulesProtected -and $unexpected.Count -eq 0) 'Private storage ACL excludes other users and inherited access'
    }

    # Exercise the real installer wrapper without installing any service.
    $script:CapturedInstallPath = $null
    function Test-WireGuardTunnelInstalled { return $false }
    function Invoke-MultihopNativeCommand {
        param($FilePath, $Arguments)
        if ($Arguments[0] -eq 'sdshow') {
            $script:CheckedTunnel = $Arguments[1]
            return [pscustomobject]@{ ExitCode = 0; Output = $script:TestSddl }
        }
        $script:CapturedInstallPath = $Arguments[1]
        return [pscustomobject]@{ ExitCode = 0 }
    }
    function Wait-WireGuardTunnelRunningState { return [pscustomobject]@{ State = $true; TimedOut = $false } }
    $exe = Join-Path $testRoot 'mock-wireguard.exe'
    [IO.File]::WriteAllText($exe, 'not executed')
    $exit = Join-Path $runtime 'Exit.conf'
    [IO.File]::WriteAllText($exit, $fixture)
    $script:TestSddl = 'D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWLOCRRC;;;IU)(A;;CCLCSWLOCRRC;;;SU)'
    Install-MultihopWireGuardTunnel $exe $exit
    Assert-Storage ($script:CheckedTunnel -ceq 'WireGuardTunnel$Exit') 'Installer audits the new tunnel service without modifying service rights'
    foreach ($rights in 'WP','DT','DC','WD','WO','SD','GA','GW','GX') {
        $script:TestSddl = "D:(A;;GA;;;BA)(A;;$rights;;;AU)"
        Assert-StorageThrows { Assert-MultihopTunnelServiceAccess $exit } "Reject broad service control grant $rights"
    }
    $script:TestSddl = 'D:(D;;WP;;;IU)(A;;GA;;;BA)(A;;GR;;;AU)'
    Assert-MultihopTunnelServiceAccess $exit
    $script:TestSddl = ''
    Assert-StorageThrows { Assert-MultihopTunnelServiceAccess $exit } 'Missing descriptor cannot pass the audit'
    Assert-Storage ($script:CapturedInstallPath -eq "$exit.dpapi" -and ([IO.File]::ReadAllText($exit)) -notmatch 'test-private-secret') 'Installer passes only the encrypted config to WireGuard'
    [IO.File]::WriteAllText($exit, $fixture)
    function Invoke-MultihopNativeCommand { throw 'installer failure' }
    Assert-StorageThrows { Install-MultihopWireGuardTunnel $exe $exit } 'Installer failures propagate'
    Assert-Storage ((Test-Path "$exit.dpapi") -and ([IO.File]::ReadAllText($exit)) -notmatch 'test-private-secret') 'Failed install retains encrypted recovery config without plaintext keys'
    $dns = Join-Path $runtime 'Main.dns.conf'
    [IO.File]::WriteAllText($dns, $fixture)
    Protect-MultihopRuntimeServiceConfig $dns | Out-Null
    $staging = Join-Path $runtime 'staging'
    New-Item -ItemType Directory -Path $staging | Out-Null
    [IO.File]::WriteAllText((Join-Path $staging 'Main.conf'), $fixture)
    Remove-MultihopStagingConfigs
    Assert-Storage (-not (Test-Path $staging) -and (Test-Path $servicePath)) 'Staging can be deleted while service config remains available'
    [IO.File]::WriteAllText((Join-Path $runtime 'Main.conf.crash.tmp'), $fixture)
    Remove-MultihopRuntimeConfigs
    Assert-Storage (@(Get-ChildItem $runtime -File).Count -eq 0) 'Disconnect cleanup removes metadata and all encrypted service configs'
}
finally {
    $absolute = [IO.Path]::GetFullPath($testRoot)
    if (-not $absolute.StartsWith([IO.Path]::GetFullPath([IO.Path]::GetTempPath()).TrimEnd('\') + '\', [StringComparison]::OrdinalIgnoreCase)) { throw 'Unsafe test cleanup.' }
    Remove-Item -LiteralPath $absolute -Recurse -Force
}
Write-Host 'All Multihop.SecretStorage tests passed.'
