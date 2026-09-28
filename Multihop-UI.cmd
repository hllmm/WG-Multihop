@echo off
setlocal

set "SCRIPT_DIR=%~dp0"
wscript.exe "%SCRIPT_DIR%Multihop-UI.vbs"
exit /b %errorlevel%
