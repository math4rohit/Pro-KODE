@echo off
if not exist "bin\pro_kode.exe" (
    echo [INFO] Binary not found. Building first...
    call scripts\build.bat
)
echo =====================================================================
echo   Executing Pro-KODE Benchmark Suite
echo =====================================================================
bin\pro_kode.exe
