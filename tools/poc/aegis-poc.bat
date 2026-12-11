@echo off
rem aegis POC check tool for Windows. Runs aegis-poc.ps1 with the same arguments.
rem   aegis-poc.bat            all scenarios, asks before starting
rem   aegis-poc.bat r01 r07    selected scenarios
rem   aegis-poc.bat -Yes all   no confirmation
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0aegis-poc.ps1" %*
exit /b %ERRORLEVEL%
