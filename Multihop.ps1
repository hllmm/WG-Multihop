#requires -Version 5.1

Add-Type -AssemblyName System.Security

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
