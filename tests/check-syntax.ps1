$repoRoot = Split-Path -Parent $PSScriptRoot

$tokens = $null; $errors = $null
$null = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $repoRoot "Multihop.ps1"), [ref]$tokens, [ref]$errors)
if ($errors.Count -eq 0) { Write-Host "Multihop.ps1: OK" } else { $errors | ForEach-Object { Write-Host "Multihop.ps1 ERROR: $_" } }
$tokens2 = $null; $errors2 = $null
$null = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $repoRoot "Start-Multihop-UI.ps1"), [ref]$tokens2, [ref]$errors2)
if ($errors2.Count -eq 0) { Write-Host "UI: OK" } else { $errors2 | ForEach-Object { Write-Host "UI ERROR: $_" } }
$tokens3 = $null; $errors3 = $null
$null = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $repoRoot "Start-Multihop.ps1"), [ref]$tokens3, [ref]$errors3)
if ($errors3.Count -eq 0) { Write-Host "Console: OK" } else { $errors3 | ForEach-Object { Write-Host "Console ERROR: $_" } }
