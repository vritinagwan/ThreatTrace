@echo off
setlocal
cd /d "%~dp0"
where py >nul 2>nul
if errorlevel 1 (set "PYTHON=python") else (set "PYTHON=py -3")
if not exist ".venv\Scripts\python.exe" (
  echo Creating a private Python environment...
  %PYTHON% -m venv .venv
  if errorlevel 1 goto setup_error
)
echo Checking Flask and scikit-learn dependencies...
".venv\Scripts\python.exe" -m pip install -r requirements.txt --disable-pip-version-check
if errorlevel 1 goto setup_error
".venv\Scripts\python.exe" app.py
if errorlevel 1 goto app_error
goto end
:setup_error
echo.
echo Setup failed. Check your internet connection and Python installation, then run run.bat again.
pause
goto end
:app_error
echo.
echo ThreatTrace stopped. If port 8000 is busy, close the other running ThreatTrace window and retry.
pause
:end
endlocal
