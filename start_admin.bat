@echo off
NET SESSION >nul 2>&1
IF %ERRORLEVEL% NEQ 0 (
    powershell -Command "Start-Process '%~f0' -Verb RunAs"
    exit /b
)
cd /d "e:\ai monitor"
echo ============================================================
echo  CYBERSEC SOC - Running as Administrator
echo  Full Quarantine Enforcement: ARP Poisoning ACTIVE
echo  Open browser: http://172.16.17.222:8000
echo ============================================================
python -m uvicorn main:app --host 0.0.0.0 --port 8000
pause
