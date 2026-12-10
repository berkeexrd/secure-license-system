@echo off
setlocal
set "SCRIPT_DIR=%~dp0"
node "%SCRIPT_DIR%start-all.mjs" %*
exit /b %ERRORLEVEL%
