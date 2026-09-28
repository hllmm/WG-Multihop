Add-Type -AssemblyName System.Security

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
    $encrypted = [System.Security.Cryptography.ProtectedData]::Protect(
        $content,
        $null,
        [System.Security.Cryptography.DataProtectionScope]::CurrentUser
    )

    $encryptedPath = "$DestinationPath.encrypted"
    [System.IO.File]::WriteAllBytes($encryptedPath, $encrypted)

    Remove-Item -LiteralPath $SourcePath -Force

    return $encryptedPath
}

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

function Test-MultihopConfigEncrypted {
    param([string]$Path)
    return $Path -match '\.encrypted$' -and (Test-Path -LiteralPath $Path -PathType Leaf)
}
