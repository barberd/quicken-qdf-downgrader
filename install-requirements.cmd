@echo off
REM Installs the Python packages qdf_downgrade.py needs.
echo Installing required Python packages (pycryptodome, olefile)...
python -m pip install -r "%~dp0requirements.txt"
if errorlevel 1 (
  echo.
  echo Something went wrong. Make sure Python is installed from python.org
  echo and that you checked "Add python.exe to PATH" during install.
)
echo.
echo Done. You can now run qdf_downgrade.py.
pause
