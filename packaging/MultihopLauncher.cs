using System;
using System.IO;
using System.Management.Automation;
using System.Management.Automation.Runspaces;
using System.Reflection;
using System.Threading;
using System.Windows.Forms;

[assembly: AssemblyTitle("WireGuard Multihop")]
[assembly: AssemblyDescription("WireGuard multihop tray application with persistent kill switch")]
[assembly: AssemblyProduct("WireGuard Multihop")]
[assembly: AssemblyVersion("1.3.5.0")]
[assembly: AssemblyFileVersion("1.3.5.0")]

public static class MultihopLauncher
{
    // The only embedded payload is reviewed application source, never user configs.
    public static string ReadEmbeddedScript()
    {
        using (Stream resource = typeof(MultihopLauncher).Assembly.GetManifestResourceStream("Multihop.ps1"))
        {
            if (resource == null) throw new InvalidOperationException("Embedded application is missing.");
            using (StreamReader reader = new StreamReader(resource, System.Text.Encoding.UTF8, true))
                return reader.ReadToEnd();
        }
    }

    public static Runspace CreateApplicationRunspace(string executablePath)
    {
        Runspace runspace = RunspaceFactory.CreateRunspace();
        runspace.ApartmentState = ApartmentState.STA;
        runspace.ThreadOptions = PSThreadOptions.UseCurrentThread;
        try
        {
            runspace.Open();
            runspace.SessionStateProxy.SetVariable("MultihopExecutablePath", Path.GetFullPath(executablePath));
            runspace.SessionStateProxy.SetVariable("ErrorActionPreference", "Stop");
            return runspace;
        }
        catch { runspace.Dispose(); throw; }
    }

    [STAThread]
    public static int Main()
    {
        Runspace previousRunspace = Runspace.DefaultRunspace;
        try
        {
            string executablePath = typeof(MultihopLauncher).Assembly.Location;
            using (Runspace runspace = CreateApplicationRunspace(executablePath))
            using (PowerShell engine = PowerShell.Create())
            {
                Runspace.DefaultRunspace = runspace;
                engine.Runspace = runspace;
                // Synchronous STA invocation keeps WinForms callbacks in this runspace.
                // No powershell.exe process or extracted .ps1 file is needed.
                engine.AddScript(ReadEmbeddedScript(), false);
                engine.Invoke();
            }
            return 0;
        }
        catch (Exception error)
        {
            MessageBox.Show("Multihop başlatılamadı:\r\n\r\n" + error.Message,
                "WireGuard Multihop", MessageBoxButtons.OK, MessageBoxIcon.Error);
            return 1;
        }
        finally { Runspace.DefaultRunspace = previousRunspace; }
    }
}
