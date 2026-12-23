$ErrorActionPreference = 'Stop'
. (Join-Path (Split-Path -Parent $PSScriptRoot) 'Multihop.ps1')
function Assert-Native([bool]$Condition, [string]$Message) {
    if (-not $Condition) { throw "FAIL: $Message" }
    Write-Host "PASS: $Message"
}
$testRoot = Join-Path ([IO.Path]::GetTempPath()) ('multihop-native-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $testRoot | Out-Null
try {
    $fixture = Join-Path $testRoot 'native fixture.exe'
    Add-Type -OutputAssembly $fixture -OutputType ConsoleApplication -TypeDefinition @'
using System;
using System.IO;
using System.Diagnostics;
using System.Threading;
public static class NativeFixture {
    public static int Main(string[] args) {
        if (args[0] == "delay") { File.WriteAllText(args[1], Process.GetCurrentProcess().Id.ToString()); Thread.Sleep(10000); return 0; }
        if (args[0] == "noise") { Console.Write(new string('x', 100000)); Console.Error.Write(new string('y', 100000)); return 7; }
        foreach (string arg in args) Console.WriteLine(Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes(arg)));
        return 0;
    }
}
'@
    $arguments = @('echo', 'C:\path with space\', 'embedded"quote', 'two\\"quoted', 'plain')
    $result = Invoke-MultihopNativeCommand -FilePath $fixture -Arguments $arguments -TimeoutSeconds 3
    $expected = ($arguments | ForEach-Object { [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($_)) }) -join "`r`n"
    Assert-Native ($result.Output.TrimEnd("`r", "`n") -ceq $expected) 'Native argument quoting preserves spaces, quotes and trailing backslashes'
    $result = Invoke-MultihopNativeCommand -FilePath $fixture -Arguments @('noise') -TimeoutSeconds 3
    Assert-Native ($result.ExitCode -eq 7 -and $result.Output.Length -eq 100000 -and $result.Error.Length -eq 100000) 'Both output streams drain without pipe deadlock and retain exit code'
    $pidFile = Join-Path $testRoot 'helper.pid'
    $watch = [Diagnostics.Stopwatch]::StartNew()
    $failed = $false
    try { Invoke-MultihopNativeCommand -FilePath $fixture -Arguments @('delay', $pidFile) -TimeoutSeconds 1 | Out-Null }
    catch { $failed = $_.Exception.Message.Contains('1 saniyede') }
    $watch.Stop()
    Assert-Native ($failed -and $watch.ElapsedMilliseconds -lt 4000) 'Unresponsive native helper returns a bounded timeout error'
    $helperId = [int][IO.File]::ReadAllText($pidFile)
    Assert-Native (-not (Get-Process -Id $helperId -ErrorAction SilentlyContinue)) 'Timeout terminates only the helper process that this invocation started'
}
finally {
    $absolute = [IO.Path]::GetFullPath($testRoot)
    if (-not $absolute.StartsWith([IO.Path]::GetFullPath([IO.Path]::GetTempPath()).TrimEnd('\') + '\', [StringComparison]::OrdinalIgnoreCase)) { throw 'Unsafe cleanup.' }
    Remove-Item -LiteralPath $absolute -Recurse -Force
}
Write-Host 'All Multihop.Native tests passed.'
