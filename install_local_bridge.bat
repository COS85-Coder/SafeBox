@echo off
chcp 65001 >nul
cd /d "%~dp0"
echo [SafeBox] Creating venv and installing the local MCP bridge...
py -m venv .venv || python -m venv .venv
call .venv\Scripts\activate.bat
python -m pip install -e ".[gui]"
echo.
echo Creating the desktop app shortcut...
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0create_desktop_app_shortcut.ps1"
echo.
echo Done. See docs\LOCAL_MCP_BRIDGE.md
echo GUI app:              safebox bridge gui
echo Start stdio bridge:   python -m safebox.mcp_bridge serve
echo Approval console:     safebox bridge watch
pause
