@echo off
cd /d "%~dp0"
if not exist "runtime\pythonw.exe" (
  echo Please extract the whole ZIP file first, then open this file again.
  pause
  exit /b 1
)
start "" "runtime\pythonw.exe" "app\main.py"
