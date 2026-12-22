<# :
@echo off
rem vitals @VERSION@ for @EMULATOR@ on Windows: double-click this file. It runs the PowerShell below,
rem which is the rest of this file up to its files (a .bat, so that no execution policy stops it)
setlocal
set "VITALS_SELF=%~f0"
set "VITALS_ARGS=%*"
powershell -NoProfile -ExecutionPolicy Bypass -Command "$t = [IO.File]::ReadAllText($env:VITALS_SELF); $i = $t.IndexOf([char]10 + '__VITALS_' + 'PAYLOAD__'); Invoke-Expression $t.Substring(0, $i)"
if errorlevel 1 pause
exit /b %errorlevel%
#>
