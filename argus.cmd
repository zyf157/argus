@echo off
rem Argus launcher for Windows cmd / PowerShell:  argus list ^| report ^| watch ^| dashboard ^| install ^| doctor ^| demo ...
rem Equivalent to:  set PYTHONPATH=<this dir> ^&^& python -X utf8 -m argus %*
rem Keep this file ASCII-only: cmd.exe decodes batch files in the OEM code page and mis-parses UTF-8 comments.
rem -X utf8 makes stdio UTF-8 so Chinese text and redaction marks never crash on a GBK console.
setlocal
set "PYTHONPATH=%~dp0;%PYTHONPATH%"
where python >nul 2>nul
if errorlevel 1 (
    py -3 -X utf8 -m argus %*
) else (
    python -X utf8 -m argus %*
)
endlocal & exit /b %ERRORLEVEL%
