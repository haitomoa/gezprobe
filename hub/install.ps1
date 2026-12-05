# gezprobe — установка одной командой (Windows). Выдаётся приёмником по одноразовой ссылке:
#   irm @@PUBLIC@@/i/<код> | iex
function Install-Gezprobe {
    $ErrorActionPreference = 'Stop'
    try { [Console]::OutputEncoding = [Text.Encoding]::UTF8 } catch {}
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    $Code = '@@CODE@@'
    $Url = "@@PUBLIC@@/i/$Code"

    function Say($t, $c = 'Gray') { Write-Host $t -ForegroundColor $c }

    $me = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
    if (-not $me.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        Say 'Для установки нужны права администратора. Сейчас Windows спросит разрешение — нажмите «Да».' Yellow
        $cmd = "`$GezElevated=1; irm '$Url' | iex"
        try {
            Start-Process powershell -Verb RunAs -ArgumentList '-NoProfile', '-ExecutionPolicy', 'Bypass', '-Command', $cmd
            Say 'Установка продолжается в новом окне.'
        } catch {
            Say 'Разрешение не дано — установка отменена.' Red
        }
        return
    }

    Say ''
    Say '  gezprobe — проверка доступности VPN из вашей сети' Cyan
    Say '  Программа раз в 10 минут проверяет наши серверы и отправляет владельцу короткий отчёт.'
    Say '  Ваши файлы, пароли и история браузера не читаются и никуда не отправляются.'
    Say ''

    $Data = Join-Path $env:ProgramData 'gezprobe'
    $Bin = Join-Path $env:ProgramFiles 'gezprobe'
    $Guard = Join-Path $Bin 'gezprobe-guard.exe'

    # 1. старая установка — остановить (ждёт настоящей остановки службы)
    if (Get-Service gezprobe -ErrorAction SilentlyContinue) {
        Say '[1/5] Найдена прошлая установка — останавливаю…'
        if (Test-Path $Guard) { & $Guard uninstall | Out-Null }
        else { sc.exe stop gezprobe | Out-Null; Start-Sleep 3; sc.exe delete gezprobe | Out-Null }
        for ($i = 0; $i -lt 30 -and (Get-Service gezprobe -ErrorAction SilentlyContinue); $i++) { Start-Sleep 1 }
    } else {
        Say '[1/5] Подготовка…'
    }

    # 2. папки: программа — только администраторы; данные — SYSTEM, администраторы и сама служба
    New-Item -ItemType Directory -Force -Path $Bin, $Data | Out-Null
    # SID-ы, а не имена: на русской Windows группа называется «Администраторы»
    # права ставим только на папку (флаги наследования (OI)(CI) к файлам неприменимы — с /T файлы остались бы без прав),
    # а всему внутри возвращаем наследование от папки (заодно чинит файлы прошлых попыток)
    icacls $Data /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' /Q | Out-Null
    if ($LASTEXITCODE -ne 0) { Say 'Не удалось выставить права на папку данных.' Red; return }
    if (Get-ChildItem $Data -Force) { icacls "$Data\*" /reset /T /C /Q | Out-Null }
    try { Add-MpPreference -ExclusionPath $Data, $Bin -ErrorAction Stop } catch { Say '      (Защитник Windows выключен или занят другим антивирусом — исключение не добавлено, это не страшно)' DarkGray }

    # 3. сторож: скачать и сверить контрольную сумму
    Say '[2/5] Скачиваю программу…'
    $want = '@@GUARD_SHA256@@'
    $tmp = Join-Path $Bin ('gezprobe-guard.' + [Guid]::NewGuid().ToString('N') + '.part')
    $ok = $false
    foreach ($src in @('https://github.com/@@REPO@@/releases/latest/download/gezprobe-guard.exe', '@@PUBLIC@@/dl/gezprobe-guard.exe')) {
        try {
            Invoke-WebRequest -UseBasicParsing -Uri $src -OutFile $tmp
            if ((Get-FileHash $tmp -Algorithm SHA256).Hash -ieq $want) { $ok = $true; break }
            Say '      контрольная сумма не совпала, пробую другой источник' DarkGray
        } catch { Say "      источник недоступен, пробую другой" DarkGray }
    }
    if (-not $ok) { Remove-Item $tmp -ErrorAction SilentlyContinue; Say 'Не удалось скачать программу. Проверьте интернет и запустите команду ещё раз.' Red; return }
    Move-Item -Force $tmp $Guard

    # 4. настройки (внутри — ключ пробы, поэтому папка закрыта)
    Say '[3/5] Записываю настройки…'
    $cfg = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('@@CONFIG_B64@@'))
    [IO.File]::WriteAllText((Join-Path $Data 'config.toml'), $cfg, (New-Object Text.UTF8Encoding($false)))

    # 5. служба под своей ограниченной учёткой; права на папку данных — до запуска
    Say '[4/5] Регистрирую службу Windows…'
    & $Guard install | Out-Null
    if ($LASTEXITCODE -ne 0) { Say 'Не удалось зарегистрировать службу.' Red; return }
    icacls $Data /grant 'NT SERVICE\gezprobe:(OI)(CI)M' /Q | Out-Null  # наследуется вниз само
    if ($LASTEXITCODE -ne 0) { Say 'Не удалось выдать службе права на папку данных.' Red; return }
    Start-Service gezprobe

    Say '[5/5] Жду первый отчёт (до 3 минут; можно закрыть окно — всё уже работает)…'
    $done = $false
    for ($i = 0; $i -lt 36; $i++) {
        Start-Sleep 5
        try { if ((Invoke-RestMethod "@@PUBLIC@@/s/$Code") -eq 'ok') { $done = $true; break } } catch {}
    }
    Say ''
    if ($done) { Say 'Готово! Первый отчёт получен. Программа работает в фоне и сама обновляется.' Green }
    else { Say 'Установлено. Первый отчёт придёт в течение 15 минут — программа работает в фоне и сама обновляется.' Green }
    Say 'Удалить: irm @@PUBLIC@@/u | iex  (в PowerShell от администратора)' DarkGray
}
Install-Gezprobe
if ($GezElevated) { Write-Host ''; Read-Host 'Нажмите Enter, чтобы закрыть окно' | Out-Null }
