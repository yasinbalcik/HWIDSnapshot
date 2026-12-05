@echo off
REM HWID Snapshot - derle ve calistir
cd /d "%~dp0"
dotnet build -c Release -o dist -v q
if errorlevel 1 (
    echo Derleme basarisiz.
    pause
    exit /b 1
)
start "" "dist\HWIDSnapshot.exe"
