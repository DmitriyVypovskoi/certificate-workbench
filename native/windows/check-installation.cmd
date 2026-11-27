@echo off
setlocal
chcp 65001 >nul
"%~dp0workbench-check.exe"
set "workbench_result=%ERRORLEVEL%"
echo.
if not "%workbench_result%"=="0" echo Some checks failed. The report path is printed above.
pause
exit /b %workbench_result%
