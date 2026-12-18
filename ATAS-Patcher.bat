@echo off
setlocal EnableExtensions DisableDelayedExpansion
title ATAS X automatic patcher

set "SCRIPT_DIR=%~dp0"
set "PATCHER=%SCRIPT_DIR%patch_atas.py"
if not defined ATAS_TARGET_DIR set "ATAS_TARGET_DIR=C:\Program Files\ATAS X"
set "TARGET_DIR=%ATAS_TARGET_DIR%"
set "PLATFORM_DLL=%TARGET_DIR%\OFT.Platform.Core.dll"
set "CORE_DLL=%TARGET_DIR%\OFT.Core.dll"

if not defined ATAS_SKIP_ELEVATION (
    fltmc >nul 2>&1
    if errorlevel 1 (
        echo Requesting administrator access...
        powershell -NoProfile -ExecutionPolicy Bypass -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
        if errorlevel 1 (
            echo ERROR: Administrator access was not granted.
            pause
            exit /b 1
        )
        exit /b 0
    )
)

echo.
echo ATAS X automatic patcher
echo Target: %TARGET_DIR%
echo.

if not exist "%PATCHER%" (
    echo ERROR: patch_atas.py was not found beside this launcher.
    goto :failed
)

where py >nul 2>&1
if not errorlevel 1 (
    set "PYTHON=py"
) else (
    where python >nul 2>&1
    if errorlevel 1 (
        echo ERROR: Python 3 was not found. Install Python or enable the py launcher.
        goto :failed
    )
    set "PYTHON=python"
)

if not exist "%TARGET_DIR%\" (
    echo ERROR: ATAS X folder does not exist: %TARGET_DIR%
    goto :failed
)
if not exist "%PLATFORM_DLL%" (
    echo ERROR: Missing %PLATFORM_DLL%
    goto :failed
)
if not exist "%CORE_DLL%" (
    echo ERROR: Missing %CORE_DLL%
    goto :failed
)

powershell -NoProfile -ExecutionPolicy Bypass -Command ^
    "$root=[IO.Path]::GetFullPath('%TARGET_DIR%').TrimEnd('\') + '\';" ^
    "$running=[Collections.Generic.List[object]]::new();" ^
    "foreach($process in (Get-Process -ErrorAction SilentlyContinue)){ try { if($process.Path -and [IO.Path]::GetFullPath($process.Path).StartsWith($root,[StringComparison]::OrdinalIgnoreCase)){ $running.Add($process) } } catch {} };" ^
    "if($running.Count){ Write-Host 'ERROR: Close ATAS X completely before patching:' -ForegroundColor Red; foreach($process in $running){ Write-Host ('  ' + $process.ProcessName + ' (PID ' + $process.Id + ')') }; exit 1 }"
if errorlevel 1 goto :failed

for /f %%I in ('powershell -NoProfile -Command "Get-Date -Format yyyyMMdd-HHmmss"') do set "STAMP=%%I"
set "BACKUP_DIR=%TARGET_DIR%\patch-backups\%STAMP%"
set "WORK_DIR=%TEMP%\atas-patcher-%RANDOM%-%RANDOM%"

mkdir "%BACKUP_DIR%" >nul 2>&1
if errorlevel 1 (
    echo ERROR: Could not create backup folder: %BACKUP_DIR%
    goto :failed
)
mkdir "%WORK_DIR%" >nul 2>&1
if errorlevel 1 (
    echo ERROR: Could not create temporary folder: %WORK_DIR%
    goto :failed
)

echo [1/5] Backing up installed DLLs...
copy /y "%PLATFORM_DLL%" "%BACKUP_DIR%\OFT.Platform.Core.dll" >nul
if errorlevel 1 goto :rollback
copy /y "%CORE_DLL%" "%BACKUP_DIR%\OFT.Core.dll" >nul
if errorlevel 1 goto :rollback

echo [2/5] Building patched DLLs...
"%PYTHON%" "%PATCHER%" "%PLATFORM_DLL%" --output "%WORK_DIR%\OFT.Platform.Core.patched.dll"
if errorlevel 1 goto :rollback
"%PYTHON%" "%PATCHER%" "%CORE_DLL%" --output "%WORK_DIR%\OFT.Core.patched.dll"
if errorlevel 1 goto :rollback

echo [3/5] Validating generated DLLs...
"%PYTHON%" "%PATCHER%" "%WORK_DIR%\OFT.Platform.Core.patched.dll" --dry-run
if errorlevel 1 goto :rollback
"%PYTHON%" "%PATCHER%" "%WORK_DIR%\OFT.Core.patched.dll" --dry-run
if errorlevel 1 goto :rollback

echo [4/5] Installing patched DLLs...
copy /y "%WORK_DIR%\OFT.Platform.Core.patched.dll" "%PLATFORM_DLL%" >nul
if errorlevel 1 goto :rollback
copy /y "%WORK_DIR%\OFT.Core.patched.dll" "%CORE_DLL%" >nul
if errorlevel 1 goto :rollback

echo [5/5] Verifying installed DLLs...
"%PYTHON%" "%PATCHER%" "%PLATFORM_DLL%" --dry-run
if errorlevel 1 goto :rollback
"%PYTHON%" "%PATCHER%" "%CORE_DLL%" --dry-run
if errorlevel 1 goto :rollback

call :cleanup
echo.
echo SUCCESS: ATAS X was patched and verified.
echo Backup: %BACKUP_DIR%
echo You can start ATAS X now.
echo.
pause
exit /b 0

:rollback
echo.
echo ERROR: The operation failed. Restoring both DLLs from the backup...
if exist "%BACKUP_DIR%\OFT.Platform.Core.dll" copy /y "%BACKUP_DIR%\OFT.Platform.Core.dll" "%PLATFORM_DLL%" >nul
if exist "%BACKUP_DIR%\OFT.Core.dll" copy /y "%BACKUP_DIR%\OFT.Core.dll" "%CORE_DLL%" >nul
call :cleanup
echo Restore attempted from: %BACKUP_DIR%
goto :failed

:cleanup
if defined WORK_DIR (
    del /q "%WORK_DIR%\OFT.Platform.Core.patched.dll" >nul 2>&1
    del /q "%WORK_DIR%\OFT.Core.patched.dll" >nul 2>&1
    rmdir "%WORK_DIR%" >nul 2>&1
)
exit /b 0

:failed
echo.
echo Nothing was intentionally left half-installed. Read the error above.
echo.
pause
exit /b 1
