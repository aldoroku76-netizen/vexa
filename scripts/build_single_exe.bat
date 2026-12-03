@echo off
setlocal
pushd "%~dp0.."

echo [VEXA] Terminating any running VEXA_Forensic_Suite.exe processes...
taskkill /F /IM VEXA_Forensic_Suite.exe >nul 2>&1
ping -n 2 127.0.0.1 >nul

echo [VEXA] Checking Python dependencies and PyInstaller...
python -c "import pefile, psutil, capstone, win32api, webview, PyInstaller" >nul 2>&1
if errorlevel 1 (
    echo [VEXA] Installing dependencies from requirements.txt...
    python -m pip install -r requirements.txt pyinstaller
    if errorlevel 1 (
        echo [VEXA] ERROR: Failed to install required Python packages.
        popd
        exit /b 1
    )
)

echo [VEXA] Removing legacy/duplicate EXE build outputs in dist\...
if exist "dist\VEXA_Forensic_Suite.exe" del /F /Q "dist\VEXA_Forensic_Suite.exe" >nul 2>&1
for /d %%D in ("dist\v*") do (
    echo [VEXA] Cleaning leftover versioned directory %%~fD...
    rmdir /S /Q "%%~fD"
)

echo [VEXA] Checking external native engines inside bin\...
if not exist "bin\die\diec.exe" if not exist "bin\Detect It Easy\diec.exe" echo [VEXA] WARNING: diec.exe not found in bin\die\ or bin\Detect It Easy\.
if not exist "bin\pe-sieve\pe-sieve64.exe" if not exist "bin\pe-sieve64.exe" echo [VEXA] WARNING: pe-sieve64.exe not found in bin\pe-sieve\ or bin\.
if not exist "bin\pe-bear\PE-bear.exe" if not exist "bin\PE - Bear\PE-bear.exe" echo [VEXA] WARNING: PE-bear.exe not found in bin\pe-bear\ or bin\PE - Bear\.

echo [VEXA] Building Single-EXE directly into project root (.\VEXA_Forensic_Suite.exe)...
python -m PyInstaller --clean --noconfirm --distpath . vexa_onefile.spec
if errorlevel 1 (
    echo [VEXA] ERROR: PyInstaller build failed.
    popd
    exit /b 1
)

if not exist "VEXA_Forensic_Suite.exe" (
    echo [VEXA] ERROR: Expected output .\VEXA_Forensic_Suite.exe was not created.
    popd
    exit /b 1
)

for %%F in ("VEXA_Forensic_Suite.exe") do echo [VEXA] Build finished! Single EXE is located at .\VEXA_Forensic_Suite.exe ^(%%~zF bytes^)
popd
exit /b 0
