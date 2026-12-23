using System;
using System.IO;
using System.Management.Automation;
using System.Management.Automation.Runspaces;

public static class MultihopPackageSmoke
{
    [STAThread]
    public static int Main(string[] arguments)
    {
        Runspace previousRunspace = Runspace.DefaultRunspace;
        try
        {
            if (arguments.Length != 2) throw new ArgumentException("Expected temporary directory and source script.");
            string source = MultihopLauncher.ReadEmbeddedScript();
            if (source != File.ReadAllText(arguments[1], System.Text.Encoding.UTF8))
                throw new InvalidOperationException("Embedded script does not match current source.");
            Console.WriteLine("PASS: EXE contains the current application source");
            if (typeof(MultihopLauncher).Assembly.GetManifestResourceNames().Length != 1)
                throw new InvalidOperationException("Unexpected embedded files.");
            Console.WriteLine("PASS: Only application source embedded, no personal config payload");
            using (Runspace runspace = MultihopLauncher.CreateApplicationRunspace(Path.Combine(arguments[0], "Multihop.exe")))
            using (PowerShell engine = PowerShell.Create())
            {
                Runspace.DefaultRunspace = runspace;
                engine.Runspace = runspace;
                runspace.SessionStateProxy.SetVariable("MultihopEmbeddedSource", source);
                runspace.SessionStateProxy.SetVariable("SmokeRoot", arguments[0]);
                // Dot-source skips production startup and isolates all data in a temporary directory.
                engine.AddScript(". ([scriptblock]::Create($MultihopEmbeddedSource))", false);
                engine.Invoke();
                engine.Commands.Clear();
                engine.AddScript(@"
                    if ($script:MultihopDataRoot -ne $SmokeRoot) { throw 'Wrong embedded data root' }
                    if ($script:settings.RuntimeMainConfigPath -ne (Join-Path $SmokeRoot 'runtime\Main.conf')) { throw 'Wrong runtime path' }
                    if ([Threading.Thread]::CurrentThread.GetApartmentState() -ne 'STA') { throw 'Wrong apartment' }
                    if ($script:notifyIcon) { throw 'Dot-source unexpectedly started tray app' }
                    'PASS: Embedded app uses EXE directory instead of caller working directory'
                    'PASS: Hosted PowerShell is STA and dot-source skips startup'
                    $form = New-MultihopMainWindow
                    try {
                        if ($form.Text -ne 'WireGuard Multihop') { throw 'Main form failed' }
                        if (@($form.Controls | Where-Object { $_ -is [Windows.Forms.Button] }).Count -ne 14 -or -not $form.Controls['LeakTest']) { throw 'Missing controls' }
                        if ($script:configSelectors.Count -ne 3) { throw 'Missing config selectors' }
                        'PASS: Main window created from embedded source'
                        $button = New-Object Windows.Forms.Button
                        $script:SmokeClicked = $false
                        try {
                            $button.Add_Click({ $script:SmokeClicked = $true })
                            $button.PerformClick()
                            if (-not $script:SmokeClicked) { throw 'PowerShell event callback failed' }
                            'PASS: WinForms callbacks run in the embedded PowerShell runspace'
                        } finally { $button.Dispose() }
                    } finally {
                        $script:exiting = $true
                        $form.Close(); $form.Dispose()
                    }
                    Save-MultihopSettings
                    if (-not (Test-Path -LiteralPath (Join-Path $SmokeRoot 'multihop-settings.json'))) { throw 'Settings write failed' }
                    'PASS: Settings saved next to EXE in isolated test directory'
                    if (Test-Path -LiteralPath (Join-Path $SmokeRoot 'runtime\kill-switch-state.json')) { throw 'Test touched protection state' }
                    'PASS: Package smoke test creates no VPN or firewall state'
                    $script:exiting = $false
                    Initialize-MultihopUiWorker
                    $asyncForm = New-MultihopMainWindow
                    try {
                        $deadline = [DateTime]::UtcNow.AddSeconds(15)
                        while (-not $script:UiWorker.Status) {
                            if ($script:UiWorker.Failed) { throw $script:UiWorker.Status.Details }
                            if ([DateTime]::UtcNow -gt $deadline) { throw 'Embedded worker timed out' }
                            [Windows.Forms.Application]::DoEvents()
                            Receive-MultihopUiWorker
                            Start-Sleep -Milliseconds 10
                        }
                        if ($script:UiWorker.Failed -or $script:UiWorker.Handle) { throw 'Embedded worker failed' }
                        'PASS: EXE loads its embedded source into the asynchronous status worker'
                        $script:UiWorker.NextStatusAt = [DateTime]::MaxValue
                        Close-MultihopUiWorker
                    } finally {
                        $script:exiting = $true
                        $asyncForm.Close(); $asyncForm.Dispose()
                    }
                ", false);
                foreach (PSObject result in engine.Invoke()) Console.WriteLine(result.ToString());
            }
            return 0;
        }
        catch (Exception error) { Console.Error.WriteLine(error.ToString()); return 1; }
        finally { Runspace.DefaultRunspace = previousRunspace; }
    }
}
