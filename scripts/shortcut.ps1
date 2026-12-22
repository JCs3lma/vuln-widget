$ErrorActionPreference = 'Stop'

$app = Split-Path $PSScriptRoot -Parent
$exe = Join-Path $app 'node_modules\electron\dist\electron.exe'
if (-not (Test-Path -LiteralPath $exe)) {
    Write-Host 'Run "npm install" first: the Electron runtime is missing.'
    exit 1
}

$path = Join-Path ([Environment]::GetFolderPath('Desktop')) 'Project versions.lnk'
$link = (New-Object -ComObject WScript.Shell).CreateShortcut($path)
$link.TargetPath = $exe
$link.Arguments = "`"$app`""
$link.WorkingDirectory = $app
$link.IconLocation = "$app\assets\icon.ico,0"
$link.Description = 'Project versions widget'
$link.Save()
Write-Host "Shortcut saved: $path"
