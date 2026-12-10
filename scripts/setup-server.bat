@echo off
setlocal
set "SCRIPT_DIR=%~dp0"
node "%SCRIPT_DIR%setup.mjs" %*
exit /b %ERRORLEVEL%
