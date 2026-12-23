@echo off
rem Build standalone executables: dist\TimeAnchor.exe (GUI), dist\TimeAnchor-cli.exe (CLI)
cd /d "%~dp0"
python -m pip install -r requirements.txt pyinstaller || exit /b 1
python -m PyInstaller --noconfirm --clean --onefile --windowed --name TimeAnchor --paths . --collect-submodules dissect packaging\gui_entry.py || exit /b 1
python -m PyInstaller --noconfirm --clean --onefile --console --name TimeAnchor-cli --paths . --collect-submodules dissect packaging\cli_entry.py || exit /b 1
echo.
echo Done: dist\TimeAnchor.exe, dist\TimeAnchor-cli.exe
