@echo off
rem getzilla: one command for the Getzilla tools; see `getzilla help`.
if /i "%~1"=="self-uninstall" (
  setlocal DisableDelayedExpansion
  set "ERRORLEVEL="
  "%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoLogo -NoProfile -ExecutionPolicy Bypass -File "%~dp0..\scripts\uninstall.ps1" %*
  rem Read the child's numeric status after it exits. Its arguments were expanded with ! disabled.
  call set "getzilla_status=%%ERRORLEVEL%%"
  setlocal EnableDelayedExpansion
  exit /b !getzilla_status!
)
if exist "%~dp0..\.venv\Scripts\python.exe" (
  "%~dp0..\.venv\Scripts\python.exe" "%~dp0..\scripts\getzilla_cli.py" %*
) else (
  python "%~dp0..\scripts\getzilla_cli.py" %*
)
exit /b %ERRORLEVEL%
