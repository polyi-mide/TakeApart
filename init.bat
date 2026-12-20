@echo off
chcp 65001 >nul
setlocal
cd /d "%~dp0"
if not exist "%~dp0init.ps1" (
  echo [TakeApart] 缺少 init.ps1，请确认整个 TakeApart 目录完整。
  pause
  exit /b 1
)
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0init.ps1" %*
set "RC=%ERRORLEVEL%"
echo.
if "%RC%"=="0" (
  echo [TakeApart] 初始化完成：双击 start.bat 或 TakeApart.exe 即可启动（缺少环境时也会自动初始化）。
) else (
  echo [TakeApart] 初始化未完成（错误码 %RC%），请查看上方输出。
)
pause
exit /b %RC%
