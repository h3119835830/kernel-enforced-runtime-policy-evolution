@echo off
setlocal
where py >nul 2>nul
if errorlevel 1 goto use_python
py -3 "%~dp0serve.py" --open %*
goto done

:use_python
python "%~dp0serve.py" --open %*

:done
set "result=%errorlevel%"
if not "%result%"=="0" pause
exit /b %result%
