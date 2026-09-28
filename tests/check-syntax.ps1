$repoRoot = Split-Path -Parent $PSScriptRoot

$tokens = $null; $errors = $null
$null = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $repoRoot "Multihop.ps1"), [ref]$tokens, [ref]$errors)
if ($errors.Count -eq 0) { Write-Host "Multihop.ps1: OK" } else { $errors | ForEach-Object { Write-Host "Multihop.ps1 ERROR: $_" }; exit 1 }
