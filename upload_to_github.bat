@echo off
set "PATH=C:\Users\rupadhya\mingit\cmd;C:\Users\rupadhya\mingit\ucrt64\bin;%PATH%"
cd /d "C:\Users\rupadhya\Desktop\work with Pierre-Alain\pro-kode-code"

echo =====================================================================
echo   Connecting to GitHub Repository: https://github.com/math4rohit/Pro-kode
echo =====================================================================
git init
git remote remove origin 2>nul
git remote add origin https://github.com/math4rohit/Pro-kode.git
git branch -M main

echo.
echo [1/3] Syncing with GitHub repository...
git pull origin main --rebase

echo.
echo [2/3] Adding all folders: src/, demo/, mpc/, scripts/, bin/...
git add src demo mpc scripts bin

echo.
echo [3/3] Pushing all folders to GitHub...
git commit -m "Upload Pro-KODE source code, MP-SPDZ harness, demo, and scripts"
git push -u origin main

echo.
echo =====================================================================
echo   SUCCESS! All folders are now live on GitHub:
echo   https://github.com/math4rohit/Pro-kode
echo =====================================================================
echo.
pause
