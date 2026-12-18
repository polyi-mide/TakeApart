@echo off
setlocal
cd /d "%~dp0"
if not exist "%~dp0vendor\python\pythonw.exe" (
  echo [TakeApart] 缺少 vendor\python，项目不完整，请确认整个 TakeApart 目录被完整复制。
  pause
  exit /b 1
)
start "" "%~dp0vendor\python\pythonw.exe" "%~dp0takeapart\desktop.py"
