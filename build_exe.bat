@echo off
rem Dong goi thanh SurfProxyManager.exe (khong can cai Python tren may chay)
cd /d "%~dp0"
set "PYTHON_CMD=py -3"
py -3 --version >nul 2>nul || set "PYTHON_CMD=python"
%PYTHON_CMD% -m pip install --upgrade pyinstaller cryptography || goto :err
%PYTHON_CMD% -m PyInstaller --noconfirm --noconsole --onefile --name SurfProxyManager --add-data "web;web" app.py || goto :err
copy /y dist\SurfProxyManager.exe . >nul
echo Xong: SurfProxyManager.exe (dat cung thu muc voi bin\ va data\)
pause
exit /b 0
:err
echo Dong goi that bai.
pause
