@echo off
rem getzilla: one command for the Getzilla tools; see `getzilla help`.
if /i "%~1"=="self-uninstall" (
  "%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoLogo -NoProfile -ExecutionPolicy Bypass -File "%~dp0..\scripts\uninstall.ps1" %*
  exit /b
)
if exist "%~dp0..\.venv\Scripts\python.exe" (
  "%~dp0..\.venv\Scripts\python.exe" "%~dp0..\scripts\getzilla_cli.py" %*
) else (
  python "%~dp0..\scripts\getzilla_cli.py" %*
)
exit /b %ERRORLEVEL%
