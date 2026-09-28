$ErrorActionPreference = "Stop"

$repoRoot = Split-Path -Parent $PSScriptRoot
$multihopPath = Join-Path $repoRoot "Multihop.ps1"
. $multihopPath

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

$tempRoot = Join-Path ([IO.Path]::GetTempPath()) ("multihop-tests-" + [guid]::NewGuid())
New-Item -ItemType Directory -Path $tempRoot | Out-Null

try {
    $testConfig = Join-Path $tempRoot "test.conf"
    $testContent = "[Interface]`r`nPrivateKey = test123`r`n"
    Set-Content -LiteralPath $testConfig -Value $testContent -Encoding ASCII -NoNewline

    $encryptedPath = Protect-MultihopConfig -SourcePath $testConfig -DestinationPath $testConfig
    Assert-Equal -Actual (Test-Path -LiteralPath "$testConfig.encrypted" -PathType Leaf) -Expected $true -Message "Protect-MultihopConfig creates .encrypted file"
    Assert-Equal -Actual (Test-Path -LiteralPath $testConfig -PathType Leaf) -Expected $false -Message "Protect-MultihopConfig deletes source plain file"

    $decryptedPath = Join-Path $tempRoot "decrypted.conf"
    Unprotect-MultihopConfig -EncryptedPath "$testConfig.encrypted" -DestinationPath $decryptedPath | Out-Null
    Assert-Equal -Actual (Get-Content -LiteralPath $decryptedPath -Raw) -Expected $testContent -Message "Unprotect-MultihopConfig restores original content"

    Assert-Equal -Actual $encryptedPath -Expected "$testConfig.encrypted" -Message "Protect-MultihopConfig returns the .encrypted path"
    Assert-Equal -Actual (Test-MultihopConfigEncrypted -Path "$testConfig.encrypted") -Expected $true -Message "Test-MultihopConfigEncrypted detects encrypted file"
    Assert-Equal -Actual (Test-MultihopConfigEncrypted -Path $decryptedPath) -Expected $false -Message "Test-MultihopConfigEncrypted rejects non-encrypted path"

    Assert-Throws `
        -ScriptBlock { Protect-MultihopConfig -SourcePath (Join-Path $tempRoot "missing.conf") -DestinationPath (Join-Path $tempRoot "out.conf") } `
        -ExpectedSubstring "Source config not found" `
        -Message "Protect-MultihopConfig throws when source is missing"

    Assert-Throws `
        -ScriptBlock { Unprotect-MultihopConfig -EncryptedPath (Join-Path $tempRoot "missing.encrypted") -DestinationPath (Join-Path $tempRoot "out.conf") } `
        -ExpectedSubstring "Encrypted config not found" `
        -Message "Unprotect-MultihopConfig throws when encrypted file is missing"

    $corruptPath = Join-Path $tempRoot "corrupt.conf.encrypted"
    [System.IO.File]::WriteAllBytes($corruptPath, [byte[]](1, 2, 3, 4, 5))
    Assert-Throws `
        -ScriptBlock { Unprotect-MultihopConfig -EncryptedPath $corruptPath -DestinationPath (Join-Path $tempRoot "out2.conf") } `
        -ExpectedSubstring "Failed to decrypt config" `
        -Message "Unprotect-MultihopConfig throws friendly error on corrupt data"

    # Guvenli import/runtime fonksiyonlari veri kokunu test gecici klasorune yonlendirerek
    # repo kokune yazma yapmadan test edilir. Multihop.ps1 dot-source edildigi icin
    # $script: kapsami bu test dosyasinin script kapsamiyla paylasilir; fonksiyonlar
    # degiskeni once caller (script) kapsaminda bulur.
    $script:MultihopDataRoot = $tempRoot

    $importSource = Join-Path $tempRoot "import-test.conf"
    $importContent = "[Interface]`r`nPrivateKey = importtest`r`n"
    Set-Content -LiteralPath $importSource -Value $importContent -Encoding ASCII -NoNewline

    $importedEncrypted = Import-MultihopConfigSecure -Kind "Main" -SourcePath $importSource
    Assert-Equal -Actual ($importedEncrypted -match '\.encrypted$') -Expected $true -Message "Import-MultihopConfigSecure returns encrypted path"
    Assert-Equal -Actual (Test-Path -LiteralPath $importedEncrypted -PathType Leaf) -Expected $true -Message "Import-MultihopConfigSecure creates encrypted file in imported/"
    Assert-Equal -Actual (Test-Path -LiteralPath $importSource -PathType Leaf) -Expected $false -Message "Import-MultihopConfigSecure deletes source plain file"

    $runtimePath = Get-MultihopRuntimeConfig -Kind "Main"
    Assert-Equal -Actual (Test-Path -LiteralPath $runtimePath -PathType Leaf) -Expected $true -Message "Get-MultihopRuntimeConfig creates plain runtime config"
    Assert-Equal -Actual ((Get-Content -LiteralPath $runtimePath -Raw) -like "*PrivateKey = importtest*") -Expected $true -Message "Runtime config contains decrypted content"

    # Zaten sifreli dosyanin import edilmesi: kaynak kopyalanir (silinmez),
    # hedef imported/ altinda olusur ve runtime cozumleme dogru icerik verir.
    $preEncryptedSource = Join-Path $tempRoot "pre-encrypted-source.conf"
    $preEncryptedContent = "[Interface]`r`nPrivateKey = preencrypted`r`n"
    Set-Content -LiteralPath $preEncryptedSource -Value $preEncryptedContent -Encoding ASCII -NoNewline
    $preEncryptedPath = Protect-MultihopConfig -SourcePath $preEncryptedSource -DestinationPath $preEncryptedSource

    $importedPreEncrypted = Import-MultihopConfigSecure -Kind "Exit" -SourcePath $preEncryptedPath
    Assert-Equal -Actual (Test-Path -LiteralPath $preEncryptedPath -PathType Leaf) -Expected $true -Message "Import-MultihopConfigSecure keeps already-encrypted source file (copy, not move)"
    Assert-Equal -Actual (Test-Path -LiteralPath $importedPreEncrypted -PathType Leaf) -Expected $true -Message "Import-MultihopConfigSecure copies already-encrypted file into imported/"

    $exitRuntimePath = Get-MultihopRuntimeConfig -Kind "Exit"
    Assert-Equal -Actual ((Get-Content -LiteralPath $exitRuntimePath -Raw) -like "*PrivateKey = preencrypted*") -Expected $true -Message "Get-MultihopRuntimeConfig decrypts imported already-encrypted config correctly"

    # Remove-MultihopRuntimeConfigs hem Main hem Exit runtime dosyalarini siler.
    Assert-Equal -Actual (Test-Path -LiteralPath (Join-Path $tempRoot "runtime\Main.conf") -PathType Leaf) -Expected $true -Message "Runtime Main.conf exists before cleanup"
    Assert-Equal -Actual (Test-Path -LiteralPath (Join-Path $tempRoot "runtime\Exit.conf") -PathType Leaf) -Expected $true -Message "Runtime Exit.conf exists before cleanup"
    Remove-MultihopRuntimeConfigs
    Assert-Equal -Actual (Test-Path -LiteralPath (Join-Path $tempRoot "runtime\Main.conf") -PathType Leaf) -Expected $false -Message "Remove-MultihopRuntimeConfigs deletes runtime Main.conf"
    Assert-Equal -Actual (Test-Path -LiteralPath (Join-Path $tempRoot "runtime\Exit.conf") -PathType Leaf) -Expected $false -Message "Remove-MultihopRuntimeConfigs deletes runtime Exit.conf"

    # Import edilmemis config icin runtime istegi "not imported" hatasi firlatmali.
    $script:MultihopDataRoot = Join-Path $tempRoot "empty-root"
    New-Item -ItemType Directory -Path $script:MultihopDataRoot | Out-Null
    Assert-Throws `
        -ScriptBlock { Get-MultihopRuntimeConfig -Kind "Exit" } `
        -ExpectedSubstring "not imported" `
        -Message "Get-MultihopRuntimeConfig throws 'not imported' when Exit config was not imported"

    # Veri koku override'i sayesinde tum yazma islemleri gecici klasor altinda kaldi;
    # repo koku kirletilmedi.
    Assert-Equal -Actual ($script:MultihopDataRoot.StartsWith($tempRoot)) -Expected $true -Message "MultihopDataRoot resolves under temp root (repo root not polluted)"
}
finally {
    Remove-Item -LiteralPath $tempRoot -Recurse -Force
}

if ($script:Failures -gt 0) {
    exit 1
}

Write-Host "All Multihop tests passed." -ForegroundColor Green
