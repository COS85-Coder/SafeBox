# Creates ONE desktop shortcut "SafeBox桥.lnk" for the SafeBox Local MCP Bridge GUI app,
# and removes the old start/stop .bat files from the Desktop.
# Run:  powershell -ExecutionPolicy Bypass -File .\create_desktop_app_shortcut.ps1
$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $Root

$VenvPython = Join-Path $Root ".venv\Scripts\python.exe"
$VenvPythonW = Join-Path $Root ".venv\Scripts\pythonw.exe"

if (-not (Test-Path $VenvPython)) {
    Write-Host "[SafeBox] Creating .venv ..."
    if (Get-Command py -ErrorAction SilentlyContinue) { py -m venv .venv } else { python -m venv .venv }
}

& $VenvPython -c "import safebox.bridge_gui, customtkinter" 2>$null
if ($LASTEXITCODE -ne 0) {
    Write-Host "[SafeBox] Installing safebox with the native GUI (pip install -e .[gui]) ..."
    & $VenvPython -m pip install -e ".[gui]"
    if ($LASTEXITCODE -ne 0) { throw "pip install failed" }
}
if (-not (Test-Path $VenvPythonW)) { $VenvPythonW = $VenvPython }

$Launcher = Join-Path $Root "SafeBox_Bridge_App.pyw"
if (-not (Test-Path $Launcher)) { throw "SafeBox_Bridge_App.pyw not found in $Root" }

$Desktop = [Environment]::GetFolderPath("Desktop")
$ShortcutPath = Join-Path $Desktop "SafeBox桥.lnk"
$Shell = New-Object -ComObject WScript.Shell
$Shortcut = $Shell.CreateShortcut($ShortcutPath)
$Shortcut.TargetPath = $VenvPythonW
$Shortcut.Arguments = '"' + $Launcher + '"'
$Shortcut.WorkingDirectory = $Root
$Shortcut.WindowStyle = 1
$Shortcut.Description = "SafeBox Local MCP Bridge"
$Icon = Join-Path $Root "assets\safebox.ico"
if (Test-Path $Icon) { $Shortcut.IconLocation = $Icon }
$Shortcut.Save()
Write-Host "[SafeBox] Created shortcut: $ShortcutPath"

foreach ($Old in @("启动SafeBox桥.bat", "关闭SafeBox桥.bat")) {
    $OldPath = Join-Path $Desktop $Old
    if (Test-Path $OldPath) {
        Remove-Item -LiteralPath $OldPath -Force
        Write-Host "[SafeBox] Removed old desktop file: $Old"
    }
}
Write-Host "[SafeBox] Done. Double-click the SafeBox shortcut on your Desktop."
