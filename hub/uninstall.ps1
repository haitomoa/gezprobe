# gezprobe — удаление (Windows, PowerShell от администратора):  irm https://probe.gezzolith.com/u | iex
function Uninstall-Gezprobe {
    try { [Console]::OutputEncoding = [Text.Encoding]::UTF8 } catch {}
    $me = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
    if (-not $me.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        Start-Process powershell -Verb RunAs -ArgumentList '-NoProfile', '-ExecutionPolicy', 'Bypass', '-Command', "`$GezElevated=1; irm 'https://probe.gezzolith.com/u' | iex"
        return
    }
    $Data = Join-Path $env:ProgramData 'gezprobe'
    $Bin = Join-Path $env:ProgramFiles 'gezprobe'
    $Guard = Join-Path $Bin 'gezprobe-guard.exe'
    if (Test-Path $Guard) { & $Guard uninstall | Out-Null }
    elseif (Get-Service gezprobe -ErrorAction SilentlyContinue) { sc.exe stop gezprobe | Out-Null; Start-Sleep 3; sc.exe delete gezprobe | Out-Null }
    Get-Process gezprobe, xray -ErrorAction SilentlyContinue | Where-Object { $_.Path -like "$Data*" } | Stop-Process -Force
    try { Remove-MpPreference -ExclusionPath $Data, $Bin -ErrorAction Stop } catch {}
    Remove-Item -Recurse -Force $Data, $Bin -ErrorAction SilentlyContinue
    Write-Host 'gezprobe удалён.' -ForegroundColor Green
}
Uninstall-Gezprobe
if ($GezElevated) { Read-Host 'Нажмите Enter, чтобы закрыть окно' | Out-Null }
