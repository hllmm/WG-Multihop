#requires -Version 5.1
[CmdletBinding()]
param([string]$OutputPath = '')
$ErrorActionPreference = 'Stop'
if ([string]::IsNullOrWhiteSpace($OutputPath)) { $OutputPath = Join-Path $PSScriptRoot 'Multihop.exe' }
$compiler = Join-Path $env:SystemRoot 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
$automationRoot = Join-Path $env:SystemRoot 'Microsoft.NET\assembly\GAC_MSIL\System.Management.Automation'
$automation = Get-ChildItem -LiteralPath $automationRoot -Filter System.Management.Automation.dll -Recurse |
    Select-Object -First 1 -ExpandProperty FullName
if (-not (Test-Path -LiteralPath $compiler) -or -not $automation) {
    throw 'Windows PowerShell 5.1 and the 64-bit .NET Framework compiler are required.'
}
$scriptPath = Join-Path $PSScriptRoot 'Multihop.ps1'
$tokens = $null; $parseErrors = $null
$null = [System.Management.Automation.Language.Parser]::ParseFile($scriptPath, [ref]$tokens, [ref]$parseErrors)
if ($parseErrors.Count -gt 0) { throw ($parseErrors -join "`r`n") }
$OutputPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputPath)
$directory = Split-Path -Parent $OutputPath
if (-not (Test-Path -LiteralPath $directory)) { New-Item -ItemType Directory -Path $directory -Force | Out-Null }
$temporaryDirectory = Join-Path $directory ('.multihop-build-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $temporaryDirectory | Out-Null
$temporaryOutput = Join-Path $temporaryDirectory ([IO.Path]::GetFileName($OutputPath))
try {
    $arguments = @(
        '/nologo', '/target:winexe', '/platform:x64', '/optimize+', '/utf8output', '/codepage:65001',
        "/out:$temporaryOutput",
        "/win32manifest:$(Join-Path $PSScriptRoot 'packaging\app.manifest')",
        "/resource:$scriptPath,Multihop.ps1",
        "/reference:$automation", '/reference:System.Windows.Forms.dll', '/reference:System.Core.dll',
        (Join-Path $PSScriptRoot 'packaging\MultihopLauncher.cs')
    )
    & $compiler @arguments
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $temporaryOutput)) { throw 'EXE compilation failed.' }
    Move-Item -LiteralPath $temporaryOutput -Destination $OutputPath -Force
}
finally {
    if (Test-Path -LiteralPath $temporaryOutput) { Remove-Item -LiteralPath $temporaryOutput -Force }
    # Only an empty directory is removed; no recursive or computed-tree deletion.
    if (Test-Path -LiteralPath $temporaryDirectory) { Remove-Item -LiteralPath $temporaryDirectory }
}
$file = Get-Item -LiteralPath $OutputPath
Write-Output "EXE: $($file.FullName) ($($file.Length) bytes)"
Write-Output "SHA256: $((Get-FileHash -LiteralPath $OutputPath -Algorithm SHA256).Hash)"
