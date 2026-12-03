@echo off
rem Double-click on Windows to start Capsight Capture. Needs Npcap (https://npcap.com) and admin rights.
rem Extra options pass through, e.g. --daemon (keep running without this window) or --install-service (start with Windows).
cd /d "%~dp0"
net session >nul 2>&1
if %errorlevel% neq 0 (
  powershell -Command "Start-Process '%~f0' -Verb RunAs"
  exit /b
)
where py >nul 2>&1 && (set PY=py) || (set PY=python)
%PY% -c "import scapy" 2>nul && goto run
if exist wheels\scapy-*.whl (
  echo Using the scapy that came with Capsight Capture ^(no internet needed^).
  goto run
)
%PY% -m pip install --quiet scapy
:run
%PY% capsight_capture.py %*
pause
