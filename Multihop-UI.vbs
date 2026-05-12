Option Explicit

Dim fileSystem
Dim shellApplication
Dim scriptDirectory
Dim uiScriptPath
Dim powershellArguments

Set fileSystem = CreateObject("Scripting.FileSystemObject")
Set shellApplication = CreateObject("Shell.Application")

scriptDirectory = fileSystem.GetParentFolderName(WScript.ScriptFullName)
uiScriptPath = fileSystem.BuildPath(scriptDirectory, "Start-Multihop-UI.ps1")
powershellArguments = "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -STA -File " & Quote(uiScriptPath)

shellApplication.ShellExecute "powershell.exe", powershellArguments, scriptDirectory, "runas", 0

Function Quote(value)
    Quote = Chr(34) & value & Chr(34)
End Function
