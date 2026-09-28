#requires -Version 5.1

Add-Type -AssemblyName System.Security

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

# runtime/ altindaki duze metin config dosyalarini temizler.
function Remove-MultihopRuntimeConfigs {
    $runtimeDir = Join-Path $script:MultihopDataRoot "runtime"

    foreach ($kind in @("Main", "Exit")) {
        $runtimePath = Join-Path $runtimeDir "$kind.conf"
        if (Test-Path -LiteralPath $runtimePath -PathType Leaf) {
            Remove-Item -LiteralPath $runtimePath -Force -ErrorAction Stop
        }
    }
}
