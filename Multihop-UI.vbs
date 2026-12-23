Option Explicit

Dim fileSystem
Dim shellApplication
Dim scriptDirectory
Dim uiScriptPath
Dim packagedPath
Dim powershellArguments

Set fileSystem = CreateObject("Scripting.FileSystemObject")
Set shellApplication = CreateObject("Shell.Application")

scriptDirectory = fileSystem.GetParentFolderName(WScript.ScriptFullName)
uiScriptPath = fileSystem.BuildPath(scriptDirectory, "Multihop.ps1")
packagedPath = fileSystem.BuildPath(scriptDirectory, "Multihop.exe")
' A shared powershell.exe host cannot safely receive the Tor upstream firewall rule.
If fileSystem.FileExists(packagedPath) Then
    If Not fileSystem.FileExists(uiScriptPath) Then
        shellApplication.ShellExecute packagedPath, "", scriptDirectory, "runas", 1
        WScript.Quit
    End If
    If fileSystem.GetFile(packagedPath).DateLastModified >= fileSystem.GetFile(uiScriptPath).DateLastModified Then
        shellApplication.ShellExecute packagedPath, "", scriptDirectory, "runas", 1
        WScript.Quit
    End If
End If
powershellArguments = "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -STA -File " & Quote(uiScriptPath)

shellApplication.ShellExecute "powershell.exe", powershellArguments, scriptDirectory, "runas", 0

Function Quote(value)
    Quote = Chr(34) & value & Chr(34)
End Function
