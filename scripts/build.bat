@echo off
echo =====================================================================
echo   Compiling Pro-KODE Reference Implementation (C++20, -O3)
echo =====================================================================
if not exist "bin" mkdir bin
g++ -Wall -Wextra -O3 -std=c++20 src\pro_kode.cpp -o bin\pro_kode.exe
if %ERRORLEVEL% EQU 0 (
    echo [SUCCESS] Binary compiled to bin\pro_kode.exe
) else (
    echo [ERROR] Compilation failed with error code %ERRORLEVEL%
)
