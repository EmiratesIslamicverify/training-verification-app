@echo off
chcp 65001 >nul
cd /d "%~dp0"
title Company Document Verification Portal
echo Starting Document Verification Portal on http://127.0.0.1:8000 ...
echo Close this window or press Ctrl+C to stop the server.
python "%~dp0app.py" --open
if errorlevel 1 (
  echo.
  echo Failed to start with "python". Trying "py -3"...
  py -3 "%~dp0app.py" --open
)
pause
