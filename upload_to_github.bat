@echo off
set "PATH=C:\Users\rupadhya\mingit\cmd;C:\Users\rupadhya\mingit\ucrt64\bin;%PATH%"
cd /d "C:\Users\rupadhya\Desktop\work with Pierre-Alain\pro-kode-code"

echo =====================================================================
echo   Pushing All Folders to GitHub Repository
echo   Target: https://github.com/math4rohit/Pro-kode
echo =====================================================================
echo.

git remote remove origin 2>nul
git remote add origin https://github.com/math4rohit/Pro-kode.git
git branch -M main

echo Uploading all folders (src, demo, mpc, scripts)...
git push -f -u origin main

echo.
if %ERRORLEVEL% EQU 0 (
    echo =====================================================================
    echo   SUCCESS! All folders are now live on GitHub:
    echo   https://github.com/math4rohit/Pro-kode
    echo =====================================================================
) else (
    echo [ERROR] Push failed.
)
echo.
pause
