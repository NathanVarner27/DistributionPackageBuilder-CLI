@echo off
setlocal
cd /d "%~dp0"
set "DBP_PYTHON="
where py >nul 2>nul
if not errorlevel 1 (
    py -3 --version >nul 2>nul
    if not errorlevel 1 set "DBP_PYTHON=py"
)
if not defined DBP_PYTHON (
    where python >nul 2>nul
    if not errorlevel 1 set "DBP_PYTHON=python"
)
if not defined DBP_PYTHON (
    echo Python 3.10+ was not found. Install Python and try again.
    if "%~1"=="" pause
    endlocal & exit /b 1
)
if "%DBP_PYTHON%"=="py" (
    py -3 -m dbp %*
) else (
    python -m dbp %*
)
set "DBP_EXIT_CODE=%errorlevel%"
if not "%DBP_EXIT_CODE%"=="0" (
    echo.
    echo DBP exited with code %DBP_EXIT_CODE%. See the specific error above.
    echo This does not necessarily mean Python is missing.
    if "%~1"=="" pause
)
endlocal & exit /b %DBP_EXIT_CODE%
