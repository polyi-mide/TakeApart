@echo off
chcp 65001 >nul
setlocal
cd /d "%~dp0"
if not exist "%~dp0takeapart\desktop.py" (
  echo [TakeApart] 缺少 takeapart\desktop.py，请确认整个 TakeApart 目录完整。
  pause
  exit /b 1
)
call :env_ready
if not errorlevel 1 goto :launch
echo [TakeApart] 首次使用或运行环境不完整，正在自动初始化...
echo [TakeApart] 仅首次需要联网下载（约 1~2 GB）；只安装到本目录 vendor\，不修改系统 Python、PATH 或注册表。
if not exist "%~dp0init.ps1" (
  echo [TakeApart] 缺少 init.ps1，无法自动初始化，请确认整个 TakeApart 目录完整。
  pause
  exit /b 1
)
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0init.ps1"
if errorlevel 1 goto :initfailed
call :env_ready
if errorlevel 1 goto :initfailed
:launch
start "" "%~dp0vendor\python\pythonw.exe" "%~dp0takeapart\desktop.py"
exit /b 0
:env_ready
if not exist "%~dp0vendor\python\pythonw.exe" exit /b 1
if not exist "%~dp0vendor\python\Lib\site-packages\fastapi" exit /b 1
if not exist "%~dp0vendor\python\Lib\site-packages\pypdf\__init__.py" exit /b 1
if not exist "%~dp0vendor\python\Lib\site-packages\pypdf-7.2.0.dist-info\METADATA" exit /b 1
exit /b 0
:initfailed
echo.
echo [TakeApart] 初始化未完成，请查看上方输出；解决网络等问题后可再次双击本文件重试。
pause
exit /b 1
