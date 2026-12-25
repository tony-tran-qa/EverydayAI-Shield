@echo off
rem  Starts EverydayAI-Shield with the Python that setup.bat made for it.
cd /d "%~dp0"
if exist ".venv\Scripts\pythonw.exe" (
    start "" ".venv\Scripts\pythonw.exe" "%~dp0everydayai-shield.py" %*
) else (
    echo  Please start setup.bat first.
    pause
)
