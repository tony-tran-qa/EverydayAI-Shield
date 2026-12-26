@echo off
setlocal EnableExtensions DisableDelayedExpansion
rem  setup.bat check   only looks at this PC and changes nothing
rem  setup.bat         looks, installs and does a first scan
rem  setup.bat start   the same, and starts Shield at the end
rem  "quiet" as the last word: no key has to be pressed at the end.
rem  This part needs no Python. What it finds goes into the log too, so there is one also when Python is missing.

set "ES_WORDS="
set "ES_QUIET="
:words
if "%~1"=="" goto begin
if /i "%~1"=="quiet" (set "ES_QUIET=1") else set "ES_WORDS=%ES_WORDS% %~1"
shift /1
goto words

:begin
set "ES_LOG=%LOCALAPPDATA%\EverydayAI-Shield\setup"
md "%ES_LOG%" 2>nul
if not exist "%ES_LOG%\" set "ES_LOG=%TEMP%"
set "ES_LOG=%ES_LOG%\setup_start.log"
>"%ES_LOG%" echo Setup started %DATE% %TIME%
>>"%ES_LOG%" ver
>>"%ES_LOG%" echo Processor: %PROCESSOR_ARCHITECTURE%

echo.
echo  EverydayAI-Shield - Setup
echo.

pushd "%~dp0" 2>nul
if errorlevel 1 (
    call :stop "This folder cannot be opened. Copy it to this PC, for example to C:\EverydayAI-Shield."
    exit /b 1
)
if not exist "first_setup\__main__.py" (
    call :stop "Files are missing. Right-click the ZIP file, choose Extract All, and start setup.bat in the new folder."
    exit /b 1
)

set "ES_PY="
set "ES_ARG="
call :try py -3
call :try python
call :try python3
for /d %%D in ("%LOCALAPPDATA%\Programs\Python\Python3*" "%ProgramFiles%\Python3*" "%SystemDrive%\Python3*") do call :try "%%~D\python.exe"
call :try "%LOCALAPPDATA%\Python\bin\python.exe"
if not defined ES_PY (
    call :stop "Python 3.11 or newer was not found."
    exit /b 1
)

"%ES_PY%" %ES_ARG% -B -m first_setup%ES_WORDS%
set "ES_END=%ERRORLEVEL%"
>>"%ES_LOG%" echo Ended with %ES_END%
popd
if not defined ES_QUIET pause
exit /b %ES_END%

:try
rem  The first Python that is new enough. The "python" of the Microsoft Store that only opens the Store does not answer, so it is passed over.
if defined ES_PY goto :eof
"%~1" %~2 -c "import sys; sys.exit(0 if sys.version_info >= (3, 11) else 3)" >nul 2>nul
set "ES_CODE=%ERRORLEVEL%"
>>"%ES_LOG%" echo Python tried: %~nx1 %~2: %ES_CODE%
if not "%ES_CODE%"=="0" goto :eof
set "ES_PY=%~1"
set "ES_ARG=%~2"
goto :eof

:stop
echo  STOP  %~1
>>"%ES_LOG%" echo STOP %~1
if not defined ES_PY if exist "first_setup\__main__.py" (
    echo.
    echo  To get Python: open a command window, type   winget install 9NQ7512CXL7T   and press Enter,
    echo  then type   py install default   and press Enter. Or get it at https://www.python.org/downloads/
    echo  Then start setup.bat again.
)
echo.
echo  Log: %ES_LOG%
if not defined ES_QUIET pause
goto :eof
