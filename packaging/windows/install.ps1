# Установка gezprobe на Windows (запускается через install.cmd с правами администратора).
# Рядом должны лежать config.toml и gezprobe-guard.exe (иначе guard скачивается из последнего релиза).
$ErrorActionPreference = "Stop"
$Repo = if ($env:GEZPROBE_REPO) { $env:GEZPROBE_REPO } else { "haitomoa/gezprobe" }
$Here = Split-Path -Parent $MyInvocation.MyCommand.Path
$Home_ = Join-Path $env:ProgramData "gezprobe"
if (-not (Test-Path (Join-Path $Here "config.toml"))) { throw "нет config.toml рядом с установщиком" }
New-Item -ItemType Directory -Force -Path $Home_ | Out-Null
# 1) исключение Defender ДО того, как туда попадут исполняемые файлы
try { Add-MpPreference -ExclusionPath $Home_ } catch { Write-Warning "Defender: не удалось добавить исключение: $_" }
# 2) файлы
Copy-Item (Join-Path $Here "config.toml") (Join-Path $Home_ "config.toml") -Force
$Guard = Join-Path $Home_ "gezprobe-guard.exe"
$Local = Join-Path $Here "gezprobe-guard.exe"
$svc = Get-Service gezprobe -ErrorAction SilentlyContinue
if ($svc) { & $Guard uninstall | Out-Null; Start-Sleep 2 }
if (Test-Path $Local) { Copy-Item $Local $Guard -Force }
else { Invoke-WebRequest -UseBasicParsing "https://github.com/$Repo/releases/latest/download/gezprobe-guard.exe" -OutFile $Guard }
# 3) доступ к папке: только SYSTEM и администраторы (там токен пробы)
icacls $Home_ /inheritance:r /grant:r "SYSTEM:(OI)(CI)F" "Administrators:(OI)(CI)F" | Out-Null
# 4) служба
& $Guard install
Write-Host "Готово. gezprobe работает в фоне как служба Windows и сам обновляется. Это окно можно закрыть."
Start-Sleep 5
