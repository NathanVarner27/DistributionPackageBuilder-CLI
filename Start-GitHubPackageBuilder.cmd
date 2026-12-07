@echo off
setlocal
cd /d "%~dp0"
set "GPB_PYTHON="
where py >nul 2>nul
if not errorlevel 1 (
    py -3 --version >nul 2>nul
    if not errorlevel 1 set "GPB_PYTHON=py"
)
if not defined GPB_PYTHON (
    where python >nul 2>nul
    if not errorlevel 1 set "GPB_PYTHON=python"
)
if not defined GPB_PYTHON (
    echo Python 3.10+ was not found. Install Python and try again.
    if "%~1"=="" pause
    endlocal & exit /b 1
)
if "%GPB_PYTHON%"=="py" (
    py -3 -m gpb %*
) else (
    python -m gpb %*
)
set "GPB_EXIT_CODE=%errorlevel%"
if not "%GPB_EXIT_CODE%"=="0" (
    echo.
    echo GPB exited with code %GPB_EXIT_CODE%. See the specific error above.
    echo This does not necessarily mean Python is missing.
    if "%~1"=="" pause
)
endlocal & exit /b %GPB_EXIT_CODE%
