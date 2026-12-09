@echo off
REM RUN_ME.bat - starts the DFIR collector as Administrator from the USB.
REM Output goes into Case_<ID> next to this file (on the USB), not onto the suspect machine.
setlocal
set "HERE=%~dp0"

REM 1. Not admin? Relaunch this same file elevated.
net session >nul 2>&1
if %errorlevel% neq 0 (
    echo Requesting Administrator rights...
    powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)

REM 2. Work from the USB folder so Case_<ID> is created there.
cd /d "%HERE%"

REM 3. Prefer the packaged exe, else portable Python.
if exist "%HERE%collect.exe" goto run_exe
if exist "%HERE%python\python.exe" goto run_py
echo ERROR: collect.exe or python\python.exe not found next to RUN_ME.bat.
goto end

:run_exe
"%HERE%collect.exe"
goto end

:run_py
"%HERE%python\python.exe" "%HERE%collect.py"
goto end

:end
echo.
echo Finished. Open Case_^<ID^>\report\report.html
pause