#requires -Version 5.1
[CmdletBinding()]
param([string]$ExecutablePath = '')
$ErrorActionPreference = 'Stop'
$repoRoot = Split-Path -Parent $PSScriptRoot
if (-not $ExecutablePath) { $ExecutablePath = Join-Path $repoRoot 'Multihop.exe' }
$ExecutablePath = (Resolve-Path -LiteralPath $ExecutablePath).Path
$compiler = Join-Path $env:SystemRoot 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
$automation = Get-ChildItem -LiteralPath (Join-Path $env:SystemRoot 'Microsoft.NET\assembly\GAC_MSIL\System.Management.Automation') `
    -Filter System.Management.Automation.dll -Recurse | Select-Object -First 1 -ExpandProperty FullName
$testRoot = Join-Path ([IO.Path]::GetTempPath()) ('multihop-package-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $testRoot | Out-Null
try {
    Copy-Item -LiteralPath $ExecutablePath -Destination (Join-Path $testRoot ([IO.Path]::GetFileName($ExecutablePath)))
    $runnerPath = Join-Path $testRoot 'PackageSmoke.exe'
    & $compiler '/nologo' '/target:exe' '/platform:x64' "/out:$runnerPath" "/reference:$ExecutablePath" `
        "/reference:$automation" '/reference:System.Core.dll' (Join-Path $PSScriptRoot 'Multihop.Package.Smoke.cs')
    if ($LASTEXITCODE -ne 0) { throw 'Package test runner compilation failed.' }
    # The test runner has no administrator manifest and never invokes production Main.
    & $runnerPath $testRoot (Join-Path $repoRoot 'Multihop.ps1')
    if ($LASTEXITCODE -ne 0) { throw 'Embedded application smoke test failed.' }
    $manifest = [xml](Get-Content -LiteralPath (Join-Path $repoRoot 'packaging\app.manifest') -Raw)
    if ($manifest.assembly.trustInfo.security.requestedPrivileges.requestedExecutionLevel.level -ne 'requireAdministrator') {
        throw 'Administrator manifest missing.'
    }
    Write-Host 'PASS: Build manifest requests administrator rights'
    # Inspect the actual PE, including its embedded Windows manifest.
    $bytes = [IO.File]::ReadAllBytes($ExecutablePath)
    $peOffset = [BitConverter]::ToInt32($bytes, 0x3c)
    $machine = [BitConverter]::ToUInt16($bytes, $peOffset + 4)
    $subsystem = [BitConverter]::ToUInt16($bytes, $peOffset + 24 + 68)
    if ($machine -ne 0x8664 -or $subsystem -ne 2) { throw 'Expected x64 Windows GUI executable.' }
    if (-not [Text.Encoding]::UTF8.GetString($bytes).Contains('level="requireAdministrator"')) { throw 'EXE manifest missing.' }
    Write-Host 'PASS: Actual EXE is x64 GUI with embedded administrator manifest'
}
finally {
    $resolvedRoot = [IO.Path]::GetFullPath($testRoot)
    $tempParent = [IO.Path]::GetFullPath([IO.Path]::GetTempPath()).TrimEnd('\') + '\'
    if (-not $resolvedRoot.StartsWith($tempParent, [StringComparison]::OrdinalIgnoreCase)) { throw 'Unsafe test cleanup path.' }
    Remove-Item -LiteralPath $resolvedRoot -Recurse -Force
}
Write-Host 'All Multihop.Package tests passed.'
