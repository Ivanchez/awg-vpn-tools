#requires -Version 5.1
<#
  VPN-tools: стоп-лист, туннель-лист (AmneziaWG), шифрованный DNS, проверки, расписание.
  Автор: Ivanchez, hz90@proton.me. Лицензия MIT.

  Запуск с меню:            VPN-tools.cmd
  Обновление без вопросов:  powershell -ExecutionPolicy Bypass -File vpn-tools.ps1 -Auto
                            (так его запускает задание из Планировщика)
  Адаптеры в правилах:      powershell -ExecutionPolicy Bypass -File vpn-tools.ps1 -SyncAdapters
                            (так его запускает задание по событию «сеть подключена», от SYSTEM)

  Проверка VPN после входа: powershell -ExecutionPolicy Bypass -File vpn-tools.ps1 -CheckTunnel
                            (так его запускает задание при входе в Windows, от SYSTEM)
  Присмотр за VPN:          powershell -ExecutionPolicy Bypass -File vpn-tools.ps1 -WatchTunnel
                            (так его раз в 10 минут запускает задание, от SYSTEM: новый адрес сервера, обрывы, конец паузы)
  Для других скриптов:      VPN-tools.cmd on, off, off 10, restart, status - или просто vpn on, если включён 4-11

  Стоп-лист    - адреса, которые НИКОГДА не ходят напрямую (правила брандмауэра на физических адаптерах).
  Туннель-лист - адреса, которые идут в туннель AmneziaWG (строка AllowedIPs в конфиге).
#>
param([switch]$Auto, [switch]$Retry, [switch]$SyncAdapters, [switch]$CheckTunnel, [switch]$WatchTunnel, [string]$VpnCommand)

$Version = '4.3.4 (2026-12-30)'      # увеличивать при каждой правке

# Команду vpn (4-11) выполняет задание от SYSTEM, а запустить его и передать сюда что угодно может любая программа. Поэтому вместе с
# -VpnCommand других ключей не бывает, и пустой она не бывает: код 4, дальше скрипт не идёт. Проверка - раньше всего остального
if ($PSBoundParameters.Keys -contains 'VpnCommand' -and ($PSBoundParameters.Count -gt 1 -or $args.Count -or -not "$VpnCommand".Trim())) { exit 4 }

# Пути Windows - у самой Windows, а не из переменных среды: их может поменять любая программа без прав администратора.
# Эта строка - до первой команды: по PSModulePath уже первая команда ищет свой модуль
$env:PSModulePath = "$PSHOME\Modules"
if ($ExecutionContext.SessionState.LanguageMode -ne 'FullLanguage') {
    Write-Host '  Политика этого ПК разрешает PowerShell только простые команды, VPN-tools здесь не заработает. Спроси администратора организации.' -ForegroundColor Yellow
    if (-not ($Auto -or $SyncAdapters -or $CheckTunnel -or $WatchTunnel -or $VpnCommand)) { Read-Host '  Enter - закрыть' | Out-Null }
    exit 1
}
$Sys32 = [Environment]::SystemDirectory
$env:windir = [Environment]::GetFolderPath('Windows'); $env:SystemRoot = $env:windir
$env:ProgramFiles = [Environment]::GetFolderPath('ProgramFiles')
$env:PATH = "$Sys32;$env:windir;$Sys32\Wbem;$Sys32\WindowsPowerShell\v1.0"
$env:PSModulePath += ";$Sys32\WindowsPowerShell\v1.0\Modules"      # для PowerShell 7: сетевые модули лежат только здесь

# ================= НАСТРОЙКИ =================
$Root          = $PSScriptRoot
$DataDir       = Join-Path $Root 'data'
$SecureDir     = Join-Path $DataDir 'secure'          # конфиги с ключами: доступ только администраторам и SYSTEM
$ImportDir     = Join-Path $DataDir 'import'          # сюда кладёшь .conf для импорта (после импорта файл удаляется)
$LogDir        = Join-Path $Root 'logs'
$LogFile       = Join-Path $LogDir 'vpn-tools.log'
$AwgExe        = Join-Path $env:ProgramFiles 'AmneziaWG\amneziawg.exe'
$PsExe         = Join-Path $Sys32 'WindowsPowerShell\v1.0\powershell.exe'
$AwgStoreDir   = Join-Path $env:ProgramFiles 'AmneziaWG\Data\Configurations'   # туннели, которые видит окно AmneziaWG
$TunnelName    = 'vpntools'                           # имя туннеля = имя файла конфига = имя адаптера
$StopGroup     = 'VPN-tools: стоп-лист'
$SysGroup      = 'VPN-tools: система'
$StopPrefix    = 'VPN-tools стоп'
$RuleDns53     = @('VPN-tools - DNS 53 UDP', 'VPN-tools - DNS 53 TCP')     # без '|' - брандмауэр его не принимает
$RuleLockdown  = 'VPN-tools - аварийная блокировка'
$RuleProbe     = 'VPN-tools - проверка брандмауэра'       # живёт пару секунд: действуют ли правила на самом деле
$RuleNames     = 'VPN-tools - DNS имён стоп-листа'        # эти DNS - только через VPN
$RuleNamesProbe = 'VPN-tools - проверка имён'             # живёт пару секунд
$ChunkSize     = 500                                  # адресов в одном правиле брандмауэра
$AllowedPerLine = 100                                 # адресов в одной строке AllowedIPs
$TunnelPattern = 'Wintun|WireGuard|Amnezia|TAP-Windows|OpenVPN|Loopback'
$DohServers    = @(
    @{ Ip = '9.9.9.9';         Tpl = 'https://dns.quad9.net/dns-query' },
    @{ Ip = '149.112.112.112'; Tpl = 'https://dns.quad9.net/dns-query'; Reserve = $true },
    @{ Ip = '1.1.1.1';         Tpl = 'https://cloudflare-dns.com/dns-query' },
    @{ Ip = '1.0.0.1';         Tpl = 'https://cloudflare-dns.com/dns-query'; Reserve = $true },
    @{ Ip = '8.8.8.8';         Tpl = 'https://dns.google/dns-query' },
    @{ Ip = '8.8.4.4';         Tpl = 'https://dns.google/dns-query'; Reserve = $true }
)
$DohStandard   = $DohServers                          # свой список задаётся в 4-3 и лежит в settings.json
# Запасной DNS (Reserve): вторые адреса тех же служб. Они никогда не в туннеле: VPN завис - Windows, не дождавшись
# ответа первых, спросит эти напрямую, тоже только шифрованно. Без VPN напрямую идут и те и другие
$DnsMain       = @($DohServers | Where-Object { -not $_.Reserve } | ForEach-Object { $_.Ip })
$DnsReserve    = @($DohServers | Where-Object { $_.Reserve } | ForEach-Object { $_.Ip })
# DNS только для имён сайтов стоп-листа: всегда в туннеле, а напрямую закрыты брандмауэром. Нет VPN - имя не найти.
# Это отдельные адреса (без фильтрации), чтобы запрет не задел DNS, который стоит на адаптере
$NameDns       = @(
    @{ Ip = '9.9.9.10';      Tpl = 'https://dns10.quad9.net/dns-query' },
    @{ Ip = '94.140.14.140'; Tpl = 'https://unfiltered.adguard-dns.com/dns-query' }
)
$NameMark      = 'VPN-tools: стоп-лист'               # по этому комментарию скрипт узнаёт свои записи в таблице имён Windows
$NameProbe     = 'example.net'                        # проверочное имя: добавляется к именам стоп-листа,
$NameControl   = 'example.org'                        # а это - нет: должно находиться всегда
$NamesPerRule  = 50                                   # имён в одной записи таблицы
$NamesMax      = 2000                                 # больше - имена не закрываются, только адреса
# Общие сервисы: закрывать их целиком нельзя (сломаются чужие сайты) - берутся только точные имена из списка
$SharedDomains = @('google.com', 'googleapis.com', 'gstatic.com', 'googleusercontent.com', 'gvt1.com', 'gvt2.com', 'microsoft.com', 'windows.net',
                   'windows.com', 'live.com', 'office.com', 'apple.com', 'icloud.com', 'amazonaws.com', 'amazon.com', 'cloudfront.net', 'cloudflare.com',
                   'akamaihd.net', 'akamaized.net', 'akamai.net', 'fastly.net', 'azureedge.net', 'azure.com', 'jsdelivr.net', 'github.com',
                   'githubusercontent.com', 'facebook.com', 'fbcdn.net', 'yandex.ru', 'yandex.net')
# Обычные сайты для «Проверить сайт: напрямую» (6-3): берётся первый, чьих адресов нет ни в одном списке
$DirectSites   = @('ya.ru', 'mail.ru', 'rzd.ru', 'gosuslugi.ru', 'vk.com')
# Через какие DNS узнавать IP своих доменов (кроме системного). Запрос идёт обычным DNS через туннель,
# поэтому только при включённом VPN. Адреса этих DNS всегда добавляются в туннель-лист.
$Resolvers     = @(
    @{ Name = 'Quad9';      Ip = '9.9.9.9' },
    @{ Name = 'Cloudflare'; Ip = '1.1.1.1' },
    @{ Name = 'Google';     Ip = '8.8.8.8' },
    @{ Name = 'AdGuard';    Ip = '94.140.14.140' },     # без фильтрации рекламы
    @{ Name = 'Control D';  Ip = '76.76.2.0' }          # без фильтрации
)
$TunnelExtraHosts = @('ifconfig.me')                  # всегда в туннель (для проверки «мой IP через VPN»)
$IpViaVpnUrl   = 'https://ifconfig.me/ip'
$IpDirectUrls  = @('https://api.ipify.org', 'https://ipv4.icanhazip.com', 'https://checkip.amazonaws.com', 'https://v4.ident.me')   # первый, что идёт не через туннель
$DnsPort       = 53                                   # другой порт нужен только тестам
$HandshakeMaxAge = 180                                # секунд: рукопожатие старше - туннель считается мёртвым
$TaskPath      = '\VPN-tools\'
$TaskName      = 'Обновление туннель-листа'
$GuardTaskName = 'Страховка - снять аварийную блокировку'      # есть только во время применения (от SYSTEM)
$AdapterTaskName = 'Адаптеры под защитой'             # по событию «сеть подключена» (от SYSTEM)
$TunnelTaskName = 'VPN после входа'                   # при входе в Windows: сменился IP сервера - переподключить (от SYSTEM)
$WatchTaskName = 'Присмотр за VPN'                    # раз в 10 минут: новый адрес сервера, обрывы, запасной возврат после паузы (от SYSTEM)
$WatchMinutes  = 10
$RetryTaskName = 'Повтор обновления'                  # автообновление не вышло - ещё раз через час, до трёх раз
$PauseTaskName = 'Конец паузы'                        # защита или шифрованный DNS выключены на время: вернуть минута в минуту
$VpnTaskName   = 'Команда vpn'                        # 4-11: vpn on и vpn off из окна без прав администратора (от SYSTEM)
$OpenTaskName  = 'Open VPN-tools'                     # открыть окно без вопроса UAC (4-9); латиницей - его вызывает VPN-tools.cmd
$PcName        = "$env:COMPUTERNAME"                    # видно в первой строке и в отчёте: где запускали
$AuditGuid     = '{0CCE9226-69AE-11D9-BED3-505054503030}'    # аудит «Подключение платформы фильтрации» (4-4-2)
$SnapKeepSec   = 30                                   # сколько секунд меню не переспрашивает Windows, если ничего не делали
$GuardMinutes  = 5                                    # через сколько минут страховка снимет блокировку сама
$LockdownMaxSec = 240                                 # предел всей блокировки вместе с откатом; меньше $GuardMinutes
$ApplyTrySec   = 120                                  # из них: до этой секунды - новый список,
$RollbackSec   = 200                                  # до этой - откат, остаток - остановка туннеля
$AwgTimeoutSec = 30                                   # сколько ждать amneziawg.exe
$LockName      = 'Global\VPN-tools-apply'             # замок: применяет только одна копия скрипта
$StateLockName = 'Global\VPN-tools-state'             # пишет state.json только одна копия за раз
$VpnQueueName  = 'Global\VPN-tools-vpn'               # команды vpn, набранные одновременно, выполняются по очереди
# =============================================

$F = @{
    StopUrl   = Join-Path $DataDir 'stop-url.txt'
    StopList  = Join-Path $DataDir 'stop-list.json'
    TunUrl    = Join-Path $DataDir 'tunnel-url.txt'
    TunSource = Join-Path $DataDir 'tunnel-source.json'
    MyDomains = Join-Path $DataDir 'my-domains.txt'
    MyIps     = Join-Path $DataDir 'my-ips.txt'
    State     = Join-Path $DataDir 'state.json'
    DnsBackup = Join-Path $DataDir 'dns-backup.json'
    Settings  = Join-Path $DataDir 'settings.json'
    DnsServers = Join-Path $DataDir 'dns-servers.txt'        # список DNS для правки (4-3); принятый лежит в settings.json
    StopNames = Join-Path $DataDir 'stop-names.json'         # имена сайтов стоп-листа, скачанные по ссылке
    Outages   = Join-Path $DataDir 'outages.json'            # обрывы VPN
    HostsBak  = Join-Path $DataDir 'hosts.bak'               # файл hosts, каким он был до последней правки из меню (8)
    StopDomains = Join-Path $DataDir 'stop-domains.txt'
    StopIps   = Join-Path $DataDir 'stop-ips.txt'
    StopExclude = Join-Path $DataDir 'stop-exclude.txt'      # адреса, которые стоп-лист никогда не блокирует
    Secret    = Join-Path $SecureDir 'domains.dat'           # домены, добавленные из меню (2-4): зашифрованы DPAPI
    DnsCache  = Join-Path $SecureDir 'dns-cache.dat'         # последние найденные IP своих доменов: зашифрованы DPAPI
    Base      = Join-Path $SecureDir 'base.conf'
    BaseGood  = Join-Path $SecureDir 'base-good.conf'        # прежний рабочий base.conf; есть, пока новый не подтверждён
    BaseOld   = Join-Path $SecureDir 'base-old.conf'         # конфиг, который был до последнего удачного импорта
    BaseFailed = Join-Path $SecureDir 'base-failed.conf'     # импортированный конфиг, который не подключился
    Current   = Join-Path $SecureDir "$TunnelName.conf"
    Previous  = Join-Path $SecureDir 'previous.conf'
    New       = Join-Path $SecureDir 'new.conf'
}
$TunnelService = "AmneziaWGTunnel`$$TunnelName"
$Utf8NoBom = New-Object System.Text.UTF8Encoding $false
# Кто пишет в журнал: окно, автообновление или фоновое задание. Номер процесса различает два окна
$LogWho = "$(if ($Auto) { 'авто' } elseif ($SyncAdapters) { 'адаптеры' } elseif ($CheckTunnel) { 'вход' } elseif ($WatchTunnel) { 'присмотр' } elseif ($VpnCommand) { 'команда' } else { 'окно' }) $PID"

# ---------------- права администратора ----------------
$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
$IsAdmin = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $IsAdmin -and -not $VpnCommand) {               # команде vpn права нужны не всегда, она разберётся сама
    if ($Auto -or $SyncAdapters -or $CheckTunnel -or $WatchTunnel) { exit 5 }
    Start-Process $PsExe -Verb RunAs -ArgumentList "-NoProfile -ExecutionPolicy Bypass -File `"$PSCommandPath`""
    exit
}

# ---------------- вывод и журнал ----------------
# Копия всего, что напечатано после запуска или последней очистки экрана, - для команды copy.
# Только в памяти: ни в файл, ни в журнал не попадает
$ScreenMax = 2000000                                  # знаков; больше - старое начало отбрасывается
$script:ScreenText = New-Object System.Text.StringBuilder
function Add-ScreenText ([string]$Text) {
    [void]$script:ScreenText.Append($Text)
    if ($script:ScreenText.Length -gt $ScreenMax) { [void]$script:ScreenText.Remove(0, [int]($ScreenMax / 4)) }
}
function Write-Host {
    param([Parameter(Position = 0)]$Object = '', [switch]$NoNewline, $ForegroundColor, $BackgroundColor)
    $p = @{ Object = $Object; NoNewline = [bool]$NoNewline }
    if ($ForegroundColor) { $p.ForegroundColor = $ForegroundColor }
    if ($BackgroundColor) { $p.BackgroundColor = $BackgroundColor }
    Microsoft.PowerShell.Utility\Write-Host @p
    Add-ScreenText $(if ($NoNewline) { "$Object" } else { "$Object`r`n" })
}
function Read-Host ([string]$Prompt) {
    $a = if ($Prompt) { Microsoft.PowerShell.Utility\Read-Host $Prompt } else { Microsoft.PowerShell.Utility\Read-Host }
    Add-ScreenText "$(if ($Prompt) { "${Prompt}: " })$a`r`n"
    return $a
}
function Copy-ScreenText {
    $x = $script:ScreenText.ToString().Trim()
    if (-not $x) { Write-Warn 'Копировать нечего'; return }
    try { Set-Clipboard -Value $x -ErrorAction Stop } catch { Write-ErrDetail 'Не скопировалось' $_; return }
    Write-Ok "Скопировано строк: $(@($x -split "`n").Count) - всё с запуска или с последней очистки экрана. Вставить: Ctrl+V"
    Write-Info 'В тексте могут быть имя ПК, твои домены, IP сервера и твой IP - проверь, прежде чем отправлять.'
}
$LogMaxBytes = 1MB
function Write-Log ([string]$Level, [string]$Msg) {
    try {
        if (-not (Test-Path $LogDir)) { New-Item -ItemType Directory -Path $LogDir -Force | Out-Null }
        # больше 1 МБ - в .old (одна прошлая копия), журнал начинается заново
        if ([System.IO.File]::Exists($LogFile) -and (New-Object System.IO.FileInfo($LogFile)).Length -gt $LogMaxBytes) {
            try { [System.IO.File]::Delete("$LogFile.old"); [System.IO.File]::Move($LogFile, "$LogFile.old") } catch { }
        }
        $line = '{0} [{1}] {2} | {3}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $Level, $LogWho, (($Msg -replace '\s*[\r\n]+\s*', ' ').Trim())
        [System.IO.File]::AppendAllText($LogFile, $line + "`r`n", $Utf8NoBom)
    } catch { }
}
function Write-Ok   ($m) { Write-Host "  [OK] $m" -ForegroundColor Green;  Write-Log 'OK' $m }
# Что случилось за один шаг очереди (5-1-y,2,...): по этому составляется её итог. $null - очередь не идёт
$script:PlanStep = $null
$script:ErrCount = 0                                  # сколько было ошибок: фоновое задание с ошибкой кончается кодом 1
function Write-Warn ($m) { Write-Host "  [!]  $m" -ForegroundColor Yellow; Write-Log 'WARN' $m; if ($script:PlanStep) { $script:PlanStep.Warn += "$m" } }
function Write-Err  ($m) { $m = "$m".Trim(); $script:ErrCount++; Write-Host "  [X]  $m" -ForegroundColor Red; Write-Log 'ERROR' $m; if ($script:PlanStep) { $script:PlanStep.Err += "$m" } }
function Write-Info ($m) { Write-Host "       $m" }

# Ошибка: коротко на экран, подробно в журнал
function Write-ErrDetail ([string]$Context, $E) {
    $ex = $E.Exception
    Write-Err "$Context : $($ex.Message)"
    $d = @("тип=$($ex.GetType().FullName)")
    if ($ex.HResult) { $d += ('HResult=0x{0:X8}' -f $ex.HResult) }
    foreach ($pn in @('NativeErrorCode', 'StatusCode', 'ErrorCode')) {
        $pv = $ex.PSObject.Properties[$pn]
        if ($pv -and $pv.Value) { $d += "$pn=$($pv.Value)" }
    }
    if ($E.FullyQualifiedErrorId) { $d += "id=$($E.FullyQualifiedErrorId)" }
    if ($E.CategoryInfo) { $d += "категория=$($E.CategoryInfo.Category)" }
    if ($ex.InnerException) { $d += "внутр.=$($ex.InnerException.Message)" }
    if ($E.InvocationInfo -and $E.InvocationInfo.ScriptLineNumber) { $d += "строка=$($E.InvocationInfo.ScriptLineNumber)" }
    Write-Log 'DETAIL' ($d -join '; ')
}
# Итог проверки одной заметной строкой: ok - зелёная, info - голубая, warn - жёлтая, bad - белым по красному
function Write-Verdict ([ValidateSet('ok', 'info', 'warn', 'bad')][string]$Level, [string]$Text) {
    if ($script:PlanStep) { $script:PlanStep.Level = $Level; $script:PlanStep.Text = $Text }
    $v = switch ($Level) {
        'ok'   { @('ВСЁ В ПОРЯДКЕ', 'Black', 'Green') }
        'info' { @('ДЛЯ СВЕДЕНИЯ', 'Black', 'Cyan') }
        'warn' { @('ЕСТЬ ЗАМЕЧАНИЯ', 'Black', 'Yellow') }
        'bad'  { @('НЕ В ПОРЯДКЕ', 'White', 'Red') }
    }
    Write-Host ''
    Write-Host "  ИТОГ: $($v[0]). $Text  " -ForegroundColor $v[1] -BackgroundColor $v[2]
    Write-Log $(switch ($Level) { 'ok' { 'OK' } 'info' { 'INFO' } 'warn' { 'WARN' } 'bad' { 'ERROR' } }) "ИТОГ: $($v[0]). $Text"
}
function Write-Head ($m) { Write-Host ''; Write-Host "--- $m" -ForegroundColor Cyan; Write-Log 'STEP' "--- $m" }
# То же, что Write-Info, но и в журнал: цифры, по которым потом разбираются
function Write-Note ($m) { Write-Info $m; Write-Log 'INFO' $m }
# 1 адрес, 2 адреса, 5 адресов
function Get-CountText ($N, [string]$One, [string]$Few, [string]$Many) {
    $n1 = [math]::Abs([int]"0$N")
    $w = if ($n1 % 100 -in 11..14) { $Many } elseif ($n1 % 10 -eq 1) { $One } elseif ($n1 % 10 -in 2..4) { $Few } else { $Many }
    return "$n1 $w"
}
# Вопрос с вариантами. $Map: что набрали (regex) -> значение. Непонятный ответ - переспросить, Enter - ''
function Read-Choice ([string]$Prompt, $Map, [string]$Hint) {
    while ($true) {
        $a = "$(Read-Host $Prompt)".Trim()
        if (-not $a) { return '' }
        foreach ($k in @($Map.Keys)) { if ($a -match $k) { return $Map[$k] } }
        Write-Host "  [X]  Не понял «$a». $Hint" -ForegroundColor Red
    }
}
# То, что дописали к номеру пункта (2-9-y, 4-2-3, 5-2-7-23:00): ответ да/нет, вариант и второй вариант.
# Каждый пункт берёт отсюда ответ только на свой главный вопрос; остальные вопросы, удаление и сброс задаются как обычно
$script:PreAnswer = ''
$script:PreChoice = ''
$script:PreExtra = ''
function Confirm-Apply ($q) {
    $a = $script:PreAnswer
    if (-not $a -or $Auto) { return (Confirm-Action $q) }
    $script:PreAnswer = ''
    Write-Host "  $q (y/n): $a   <- ответ из меню"
    Write-Log 'INFO' "Ответ из меню: $a"
    return ($a -eq 'y')
}
# Вопрос с вариантами, ответ на который могли набрать прямо в меню ($Given)
function Read-LineChoice ([string]$Given, [string]$Prompt, $Map, [string]$Hint) {
    if ($Given) {
        foreach ($k in @($Map.Keys)) { if ($Given -match $k) { Write-Host "${Prompt}: $Given   <- ответ из меню"; return $Map[$k] } }
    }
    return (Read-Choice $Prompt $Map $Hint)
}
# Взять из строки меню вариант (Choice), второй вариант (Extra) или ответ (Answer): каждый используется один раз
function Pop-Line ([ValidateSet('Choice', 'Extra', 'Answer')][string]$What) {
    $v = "$(Get-Variable -Scope Script -Name "Pre$What" -ValueOnly)"
    Set-Variable -Scope Script -Name "Pre$What" -Value ''
    return $v
}
function Confirm-Action ($q) {
    if ($Auto) { return $true }
    while ($true) {
        $a = "$(Read-Host "  $q (y/n)")".Trim()
        if ($a -match '^(y|yes|н|д|да)$') { return $true }     # н и т - клавиши y и n на русской раскладке; регистр не важен
        if ($a -match '^(n|no|т|нет)$')   { return $false }
        Write-Host '       Ответь y (да) или n (нет). На русской раскладке - н или т.' -ForegroundColor DarkGray
    }
}

function Send-Notify ([string]$Title, [string]$Text) {
    Write-Log 'NOTIFY' "$Title - $Text"
    try {
        [void][Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime]
        $xml = [Windows.UI.Notifications.ToastNotificationManager]::GetTemplateContent([Windows.UI.Notifications.ToastTemplateType]::ToastText02)
        $nodes = $xml.GetElementsByTagName('text')
        [void]$nodes.Item(0).AppendChild($xml.CreateTextNode($Title))
        [void]$nodes.Item(1).AppendChild($xml.CreateTextNode($Text))
        $toast = [Windows.UI.Notifications.ToastNotification]::new($xml)
        $appId = '{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\WindowsPowerShell\v1.0\powershell.exe'
        [Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier($appId).Show($toast)
    } catch { Write-Log 'DETAIL' "Уведомление не показано: $($_.Exception.Message)" }
}

# ---------------- свои задания Планировщика от SYSTEM ----------------
function Get-OwnArgs ([string]$Switches) { return "-NoProfile -NonInteractive -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$PSCommandPath`" $Switches" }
# Задание запускает именно то, что нужно: программу, этот файл и с тем же пределом времени. Иначе его надо создать заново
function Test-OwnTask ($Task, [string]$Switches, [int]$Minutes = 15) {
    if (-not $Task) { return $false }
    $a = @($Task.Actions)[0]
    try { $lim = $Task.Settings.ExecutionTimeLimit; if ($lim -isnot [timespan]) { $lim = [System.Xml.XmlConvert]::ToTimeSpan("$lim") } } catch { $lim = [timespan]::Zero }
    return ("$($a.Execute)" -eq $PsExe -and "$($a.Arguments)" -eq (Get-OwnArgs $Switches) -and $lim.TotalMinutes -eq $Minutes)
}
# Без окна и вопросов, работает и от батареи
function Register-OwnTask ([string]$Name, [string]$Switches, $Trigger, [string]$About, [int]$Minutes = 15, [string]$Many = 'IgnoreNew') {
    $x = @{ TaskPath = $TaskPath; TaskName = $Name; Description = "VPN-tools: $About"; Force = $true; ErrorAction = 'Stop' }
    if ($Trigger) { $x.Trigger = $Trigger }
    $x.Action = New-ScheduledTaskAction -Execute $PsExe -Argument (Get-OwnArgs $Switches)
    $x.Principal = New-ScheduledTaskPrincipal -UserId 'S-1-5-18' -LogonType ServiceAccount -RunLevel Highest
    $x.Settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -DontStopOnIdleEnd -MultipleInstances $Many -ExecutionTimeLimit (New-TimeSpan -Minutes $Minutes)
    Register-ScheduledTask @x | Out-Null
}
# Запуск один раз. Конец срока нужен: без него Windows не запустит задание позже, если в ту минуту ПК был выключен
function New-OnceTrigger ([datetime]$At) {
    $t = New-ScheduledTaskTrigger -Once -At $At
    $t.EndBoundary = $At.AddDays(1).ToString('yyyy-MM-ddTHH:mm:ss', [cultureinfo]::InvariantCulture)
    return $t
}

# ---------------- итог автообновления ----------------
$script:AutoProblems = New-Object System.Collections.Generic.List[object]
$AutoWords = @{ ok = 'успешно'; warn = 'с замечаниями'; skip = 'пропущено'; error = 'ошибка' }
# $Level: warn, skip, error. Вне автообновления ничего не запоминается
function Add-AutoProblem ([string]$Level, [string]$Reason) {
    if ($Auto) { $script:AutoProblems.Add([pscustomobject]@{ Level = $Level; Reason = $Reason }) }
}
# Записать начало: если конца потом не окажется, значит, автообновление прервали
function Start-AutoRun {
    $script:AutoProblems.Clear()
    Set-StateValue 'AutoStart' (Get-Date -Format 'yyyy-MM-dd HH:mm')
    Set-StateValue 'AutoEnd' ''
    Set-StateValue 'AutoResult' ''
    Set-StateValue 'AutoReason' ''
}
# Записать конец. Возвращает код выхода для Планировщика: 1 - списки не обновились
function Complete-AutoRun {
    $res = 'ok'
    foreach ($lv in @('warn', 'skip', 'error')) { if (@($script:AutoProblems | Where-Object { $_.Level -eq $lv }).Count) { $res = $lv } }
    Set-StateValue 'AutoEnd' (Get-Date -Format 'yyyy-MM-dd HH:mm')
    Set-StateValue 'AutoResult' $res
    Set-StateValue 'AutoReason' (@($script:AutoProblems | ForEach-Object { $_.Reason } | Select-Object -Unique) -join '; ')
    Write-Log 'INFO' "Итог автообновления: $($AutoWords[$res])"
    try { Set-AutoRetry $res } catch { Write-ErrDetail "Задание «$RetryTaskName»" $_ }
    if ($res -in 'skip', 'error') { return 1 }
    return 0
}
# Автообновление пропущено (VPN был выключен) или не вышло - повторить через час, до трёх раз, а не ждать неделю
function Set-AutoRetry ([string]$Result) {
    $n = if ($Retry) { [int]"0$((Get-State).AutoTry)" } else { 0 }
    if ($Result -notin 'skip', 'error' -or $n -ge 3) {
        if ($Result -in 'skip', 'error') { Write-Log 'WARN' 'Автообновление не вышло и с третьего повтора. Следующая попытка - по расписанию.' }
        Set-StateValue 'AutoTry' 0
        Remove-AutoRetry
        return
    }
    Set-StateValue 'AutoTry' ($n + 1)
    $at = (Get-Date).AddHours(1)
    $act = New-ScheduledTaskAction -Execute $PsExe -Argument "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$PSCommandPath`" -Auto -Retry"
    $pr = New-ScheduledTaskPrincipal -UserId (Get-Me).Name -LogonType Interactive -RunLevel Highest
    $set = New-ScheduledTaskSettingsSet -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -DontStopOnIdleEnd -ExecutionTimeLimit (New-TimeSpan -Minutes 30)
    Register-ScheduledTask -TaskPath $TaskPath -TaskName $RetryTaskName -Action $act -Trigger (New-OnceTrigger $at) -Principal $pr -Settings $set `
        -Description 'VPN-tools: повтор автообновления, которое не вышло. Удаляется само.' -Force -ErrorAction Stop | Out-Null
    Set-StateValue 'AutoRetryAt' $at.ToString('yyyy-MM-dd HH:mm')
    Write-Log 'INFO' "Автообновление повторится в $($at.ToString('HH:mm')) (попытка $($n + 1) из 3)"
}
function Remove-AutoRetry {
    if ((Get-State).AutoRetryAt) { Set-StateValue 'AutoRetryAt' '' }
    if (Get-ScheduledTask -TaskPath $TaskPath -TaskName $RetryTaskName -ErrorAction SilentlyContinue) { Unregister-ScheduledTask -TaskPath $TaskPath -TaskName $RetryTaskName -Confirm:$false -ErrorAction SilentlyContinue }
}
function Get-RetryText {
    $t = [datetime]::MinValue
    if (-not [datetime]::TryParse("$((Get-State).AutoRetryAt)", [ref]$t) -or $t -lt (Get-Date).AddHours(-12)) { return '' }
    return "повтор $(if ($t.Date -eq (Get-Date).Date) { "в $($t.ToString('HH:mm'))" } else { $t.ToString('dd.MM HH:mm') })"
}
# Чем кончилось последнее автообновление: из записи скрипта, а если он её не оставил - из Планировщика
function Get-AutoResult ($Info) {
    $st = Get-State
    $code = $Info.LastTaskResult
    $start = [datetime]::MinValue
    $has = [bool]$st.AutoStart -and [datetime]::TryParse("$($st.AutoStart)", [ref]$start)
    $r = [pscustomobject]@{ Text = 'ещё не запускалось'; Reason = ''; Bad = $false }
    if (-not $has -and $code -eq 267011) { return $r }
    $ran = $Info.LastRunTime -as [datetime]
    $unrecorded = -not $has -or ($ran -and ($ran - $start).TotalMinutes -gt 5)
    $when = if ($unrecorded) { $ran } else { $start }
    $word = 'последнее'
    if ($when -and $when.Year -gt 2000) { $word += " $($when.ToString('dd.MM HH:mm'))" }
    if ($code -eq 267009) { $r.Text = "$word - идёт сейчас"; return $r }
    if ($unrecorded) {
        if ($code -eq 0 -or $code -eq 267011) { $r.Text = "$word - результат неизвестен"; return $r }
        $r.Text = "$word - ошибка"; $r.Reason = "скрипт не записал итог, код задания $code"; $r.Bad = $true
        return $r
    }
    if (-not $st.AutoEnd) { $r.Text = "$word - прервано"; $r.Reason = 'автообновление не дошло до конца (ПК выключили, закрыли окно или Windows остановила задание)'; $r.Bad = $true; return $r }
    $r.Text = "$word - $($AutoWords["$($st.AutoResult)"])"
    $r.Reason = "$($st.AutoReason)"
    $r.Bad = "$($st.AutoResult)" -ne 'ok'
    return $r
}

# ---------------- замок: применяет только одна копия ----------------
$LockBusyText = 'Другая копия VPN-tools сейчас применяет списки (окно или автообновление). Подожди пару минут и повтори.'
$script:LockDepth = 0
$script:LockHandle = $null

# Замок, который видят все копии: SYSTEM и Администраторы
function New-Lock ([string]$Name) {
    try {
        $sec = New-Object System.Security.AccessControl.MutexSecurity
        foreach ($sid in @('S-1-5-18', 'S-1-5-32-544')) {
            $sec.AddAccessRule((New-Object System.Security.AccessControl.MutexAccessRule((New-Object System.Security.Principal.SecurityIdentifier $sid), 'FullControl', 'Allow')))
        }
        $created = $false
        return [System.Threading.Mutex]::new($false, $Name, [ref]$created, $sec)
    } catch { return [System.Threading.Mutex]::new($false, $Name) }
}
# Дождаться замка. $true - взят; прежний хозяин умер, не отдав, - тоже взят
function Wait-Lock ($Lock, [int]$Ms) {
    try { return $Lock.WaitOne($Ms) }
    catch {
        $ex = $_.Exception
        if ($ex -is [System.Threading.AbandonedMutexException] -or $ex.InnerException -is [System.Threading.AbandonedMutexException]) { return $true }
        throw
    }
}
# $true - замок взят (можно вкладывать). Копия с замком умерла - Windows отдаёт замок следующей
function Enter-ApplyLock ([int]$WaitSec = 5) {
    if ($script:LockDepth -gt 0) { $script:LockDepth++; return $true }
    $m = $null
    try {
        $m = New-Lock $LockName
        $n = 0
        while ($true) {
            if (Wait-Lock $m 1000) { $script:LockHandle = $m; $script:LockDepth = 1; return $true }
            $n++
            if ($n -ge $WaitSec) { break }
        }
    } catch { Write-Log 'DETAIL' "Замок ${LockName}: $($_.Exception.Message)" }
    if ($m) { $m.Dispose() }
    return $false
}
function Exit-ApplyLock {
    if ($script:LockDepth -eq 0) { return }
    $script:LockDepth--
    if ($script:LockDepth -gt 0) { return }
    try { $script:LockHandle.ReleaseMutex() } catch { Write-Log 'DETAIL' "Замок не отдан: $($_.Exception.Message)" }
    $script:LockHandle.Dispose()
    $script:LockHandle = $null
}
function Get-LockWait { if ($Auto -or $VpnCommand) { return 120 } else { return 5 } }

# Пока действует аварийная блокировка, все ожидания укладываются в общий предел
$script:LockdownStart = $null
$script:ApplyUntil = $null
function Set-ApplyDeadline ([int]$Sec) {
    $script:ApplyUntil = if ($Sec -gt 0 -and $script:LockdownStart) { $script:LockdownStart.AddSeconds($Sec) } else { $null }
}
# Сколько секунд можно ждать: $Want, но не дольше остатка предела
function Get-WaitSec ([int]$Want) {
    if (-not $script:ApplyUntil) { return $Want }
    $left = [int][math]::Floor(($script:ApplyUntil - (Get-Date)).TotalSeconds)
    return [int][math]::Max(0, [math]::Min($Want, $left))
}

# Имя сервера для экрана и журнала: white-cat-42.example.net -> white-...-example.net
function Hide-Host ([string]$Name) {
    if (-not $Name) { return $Name }
    if ($Name -match '^(.+):(\d+)$' -and $Name -notmatch '^\[') { $hn = $Matches[1]; $port = $Matches[2]; return "$(Hide-Host $hn):$port" }
    if ((Get-EntryFamily $Name) -or $Name -notmatch '\.') { return $Name }
    $labels = $Name.Split('.')
    if ($labels.Count -lt 3) { return $Name }
    $first = $labels[0].Split('-')[0]
    return "$first-...-$($labels[-2]).$($labels[-1])"
}

# ---------------- снимок состояния для одного экрана меню ----------------
# Пока рисуется меню, одинаковые вопросы к Windows задаются один раз. Снимок живёт только до конца отрисовки:
# действия и проверки всегда видят свежие данные
$script:Snap = $null
$script:SnapKeep = $null          # ответы с прошлой отрисовки: переход по разделам не спрашивает Windows заново
$script:SnapKeepAt = [datetime]::MinValue
function Clear-MenuCache { $script:SnapKeep = $null }
function Get-Snap ([string]$SnapKey, [scriptblock]$SnapGet) {
    if ($null -eq $script:Snap) { return (& $SnapGet) }
    if (-not $script:Snap.ContainsKey($SnapKey)) {
        $script:Snap[$SnapKey] = @(& $SnapGet)
    }
    return $script:Snap[$SnapKey]
}

# ---------------- папки, состояние ----------------
function Initialize-Dirs {
    foreach ($d in @($DataDir, $SecureDir, $LogDir)) {
        if (-not (Test-Path $d)) { New-Item -ItemType Directory -Path $d -Force | Out-Null }
    }
    # конфиги с ключами: только Администраторы (S-1-5-32-544) и SYSTEM (S-1-5-18)
    & icacls.exe $SecureDir /inheritance:r /grant:r '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-18:(OI)(CI)F' | Out-Null
    if (-not (Test-Path $F.MyDomains)) {
        [System.IO.File]::WriteAllText($F.MyDomains, "# Мои домены для туннеля. По одному на строку (или через запятую/пробел). # - комментарий.`r`n# Поддомены не добавляются сами: www.example.com пиши отдельно.`r`n# example.com`r`n", $Utf8NoBom)
    }
    if (-not (Test-Path $F.MyIps)) {
        [System.IO.File]::WriteAllText($F.MyIps, "# Мои IP и подсети для туннеля (только IPv4). По одному на строку (или через запятую/пробел). # - комментарий.`r`n# Примеры: 1.2.3.4   1.2.3.0/24   1.2.3.10-1.2.3.20`r`n", $Utf8NoBom)
    }
    if (-not (Test-Path $F.StopDomains)) {
        [System.IO.File]::WriteAllText($F.StopDomains, "# Мои домены для стоп-листа: эти сайты НИКОГДА не открываются без VPN.`r`n# По одному на строку (или через запятую/пробел). # - комментарий. Поддомены (www.) - отдельно.`r`n# example.com`r`n", $Utf8NoBom)
    }
    if (-not (Test-Path $F.StopIps)) {
        [System.IO.File]::WriteAllText($F.StopIps, "# Мои IP для стоп-листа: эти адреса НИКОГДА не открываются без VPN.`r`n# Примеры: 1.2.3.4   1.2.3.0/24   1.2.3.10-1.2.3.20`r`n", $Utf8NoBom)
    }
    if (-not (Test-Path $F.StopExclude)) {
        [System.IO.File]::WriteAllText($F.StopExclude, "# Исключения: эти адреса стоп-лист НЕ блокирует, даже если они есть в списках.`r`n# Например, IP сервера другого VPN на этом ПК - иначе тот VPN не подключится.`r`n# Примеры: 1.2.3.4   1.2.3.0/24   1.2.3.10-1.2.3.20 (только IPv4)`r`n# Домен (example.com) - его имя будет находиться и без VPN. Адреса сайта при этом остаются закрыты.`r`n", $Utf8NoBom)
    }
    Repair-ImportDir
    try { Protect-UserFiles } catch { Write-ErrDetail 'Права на свои списки' $_ }
}

# Права такие, какие даёт папка. Сначала владелец: иначе /reset унаследует право «СОЗДАТЕЛЬ-ВЛАДЕЛЕЦ» на прежнего владельца
function Reset-FileRights ([string]$Path) {
    & icacls.exe $Path /setowner '*S-1-5-32-544' | Out-Null
    & icacls.exe $Path /reset | Out-Null
}
# Свои списки меняет только администратор: по ним скрипт со своими правами решает, что закрыто без VPN. До 4.3.4 писать в них
# мог и пользователь, а значит, любая программа: вписала бы сайт в исключения, и ближайшее обновление сняло бы с него защиту
function Protect-UserFiles {
    $fix = @($DataDir, $F.MyDomains, $F.MyIps, $F.StopDomains, $F.StopIps, $F.StopExclude, $F.DnsServers | Where-Object { (Test-Path -LiteralPath $_) -and @(Test-FolderSafe $_).Count })
    if (-not $fix.Count) { return }
    foreach ($p in $fix) { Reset-FileRights $p }
    if (-not @($fix | Where-Object { @(Test-FolderSafe $_).Count }).Count) { Write-Ok 'Свои списки теперь может изменить только администратор. Править их - в меню: 2-5, 2-6, 4-3.' }
}

# Ссылка (junction или symlink) вместо обычной папки или файла
function Test-Link ([string]$Path) {
    $it = Get-Item -LiteralPath $Path -Force -ErrorAction SilentlyContinue
    return [bool]($it -and ($it.Attributes -band [System.IO.FileAttributes]::ReparsePoint))
}
# Удалить саму ссылку. То, на что она указывает, не трогается
function Remove-Link ([string]$Path) {
    $it = Get-Item -LiteralPath $Path -Force
    if ($it.PSIsContainer) { [System.IO.Directory]::Delete($Path) } else { [System.IO.File]::Delete($Path) }
}

# Папку import может менять обычный пользователь, значит, и подменить ссылкой на чужую папку. Поэтому права
# выдаются только при создании, а ссылка на этом месте удаляется
function Repair-ImportDir {
    if (Test-Link $ImportDir) {
        Remove-Link $ImportDir
        Write-Warn 'Вместо папки data\import стояла ссылка - ссылку удалил, папку создаю заново'
    }
    if (Test-Path -LiteralPath $ImportDir) { return }
    New-Item -ItemType Directory -Path $ImportDir -Force | Out-Null
    $me = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    & icacls.exe $ImportDir /inheritance:r /grant:r '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-18:(OI)(CI)F' "*${me}:(OI)(CI)M" | Out-Null
}

# Открыть файл, чтобы прочитать: программой по умолчанию от имени пользователя (через Проводник, без прав администратора).
# -Edit - чтобы изменить: в Блокноте с правами VPN-tools, иначе он не сохранит
function Open-UserFile ([string]$Path, [switch]$Edit) {
    if (-not (Test-Path $Path)) { Write-Err "Нет файла $Path"; return }
    if ($Edit) { Start-Process -FilePath (Join-Path $env:WINDIR 'System32\notepad.exe') -ArgumentList "`"$Path`"" }
    else { Start-Process -FilePath (Join-Path $env:WINDIR 'explorer.exe') -ArgumentList "`"$Path`"" }
    Write-Info "Открываю$(if ($Edit) { ' в Блокноте с правами администратора' }): $Path"
}

# Пункт меню «открыть файл»: ждём сохранения, чтобы меню перерисовалось уже с новыми числами и «пора»
function Edit-UserFile ([string]$Path) {
    if (-not (Test-Path $Path)) { Write-Err "Нет файла $Path"; return }
    $was = @(Read-TextLines $Path)
    Open-UserFile $Path -Edit
    [void](Read-Host '  Поправь, сохрани файл и нажми Enter')
    $side = if ($Path -in $F.MyDomains, $F.MyIps) { 'Tun' } elseif ($Path -in $F.StopDomains, $F.StopIps, $F.StopExclude) { 'Stop' } else { return }
    $now = @(Read-TextLines $Path)
    $plus = @($now | Where-Object { $was -notcontains $_ }).Count; $minus = @($was | Where-Object { $now -notcontains $_ }).Count
    if ($plus + $minus) { Write-Note "Записей: было $($was.Count), стало $($now.Count) (+$plus / -$minus)" }
    Invoke-AfterEdit $side -Changed:([bool]($plus + $minus))
}

# Правка списка сама не действует: его надо применить. Предложить сразу; $Changed - список только что изменился
function Invoke-AfterEdit ([ValidateSet('Tun', 'Stop', 'Both')][string]$Side, [switch]$Changed) {
    if (-not $Changed -and "$((Get-RepeatReason $(if ($Side -eq 'Both') { 'Tun' } else { $Side })).Short)" -notlike 'пора: списки изменились*') { Write-Info 'Список не изменился - применять нечего.'; return }
    if (-not $Changed) { Write-Info 'Прошлая правка этого списка ещё не применена.' }
    if ($Side -eq 'Tun' -and -not (Test-Path $F.Base)) { Write-Info 'Заработает после подключения VPN: файл подключения - 4-1.'; return }
    $q = if (Test-StopOnly) { 'Применить сейчас?' }
         elseif ($Side -eq 'Stop') { 'Применить сейчас? VPN перезапустится, только если появятся новые адреса' }
         elseif (Test-TunnelRunning) { 'Применить сейчас? VPN перезапустится, интернет закроется на 10-60 с' }
         else { 'Применить сейчас? VPN выключен - он включится, интернет закроется на 10-60 с' }
    if (-not (Confirm-Apply $q)) { Write-Info 'Пока не действует. Применить позже: 2-9-y'; return }
    $script:PreAnswer = 'y'                                  # второй раз не спрашивать
    try { switch ($Side) { 'Tun' { Invoke-ApplyTunnel } 'Stop' { Invoke-ApplyStop } 'Both' { Invoke-ApplyLists } } } finally { $script:PreAnswer = '' }
}

function Get-State { return (Get-Snap 'состояние' { Read-State }) }
function Read-State {
    foreach ($p in $F.State, "$($F.State).bak") {                    # испорчен или его нет (обрыв питания, полный диск) - прошлая копия
        if (-not (Test-Path $p)) { continue }
        try { $j = Get-Content $p -Raw -Encoding UTF8 -ErrorAction Stop | ConvertFrom-Json; if ($j -is [System.Management.Automation.PSCustomObject]) { return $j } } catch { }
    }
    return [pscustomobject]@{}
}
function Set-StateValue ([string]$Name, $Value) {
    if ($Value -is [array]) { $Value = $Value.PSObject.BaseObject }
    # прочитать, поменять и записать - под замком: иначе две копии стирали бы записи друг друга. Замка нет - писать всё равно
    $m = $null; $mine = $false
    try { $m = New-Lock $StateLockName; $mine = Wait-Lock $m 5000 } catch { Write-Log 'DETAIL' "Замок ${StateLockName}: $($_.Exception.Message)" }
    try {
        $s = Read-State
        $s | Add-Member -NotePropertyName $Name -NotePropertyValue $Value -Force
        if ($null -ne $script:Snap) { $script:Snap['состояние'] = @($s) }
        # сначала новый файл целиком, потом подмена: обрыв посередине ничего не испортит
        $new = "$($F.State).new"
        [System.IO.File]::WriteAllText($new, ($s | ConvertTo-Json -Depth 5), $Utf8NoBom)
        for ($i = 0; $i -lt 5; $i++) {
            try { if (Test-Path $F.State) { [System.IO.File]::Replace($new, $F.State, "$($F.State).bak") } else { [System.IO.File]::Move($new, $F.State) }; return }
            catch { if ($i -eq 4) { throw }; Start-Sleep -Milliseconds 100 }      # файл в эту секунду читает другая копия
        }
    } finally {
        if ($mine) { try { $m.ReleaseMutex() } catch { } }
        if ($m) { $m.Dispose() }
    }
}

function Get-StateList ([string]$Name) {
    $v = (Get-State).$Name
    if ($v -is [System.Management.Automation.PSCustomObject] -and $v.PSObject.Properties['value'] -and $v.PSObject.Properties['Count']) { $v = $v.value }
    return @($v | Where-Object { $_ })
}

function Read-TextLines ([string]$Path) {
    if (-not (Test-Path $Path)) { return @() }
    # по одному на строку; в строке можно и через запятую, точку с запятой или пробел; # - комментарий
    return @(Get-Content $Path -Encoding UTF8 | ForEach-Object { ($_ -replace '#.*$', '') -split '[,;\s]+' } | Where-Object { $_ })
}

# ---------------- адреса и диапазоны ----------------
function Get-IPv4Int ([string]$ip) {
    $b = ([System.Net.IPAddress]::Parse($ip)).GetAddressBytes()
    [Array]::Reverse($b)
    return [uint64][BitConverter]::ToUInt32($b, 0)
}
function Format-IPv4 ([uint64]$n) {
    return '{0}.{1}.{2}.{3}' -f (($n -shr 24) -band 255), (($n -shr 16) -band 255), (($n -shr 8) -band 255), ($n -band 255)
}

# IPv4-запись (адрес, CIDR, маска, диапазон) -> объект @{S; E} или $null
function Get-V4Bounds ([string]$e) {
    $q = '(?:\d{1,3}\.){3}\d{1,3}'
    try {
        if ($e -match "^($q)-($q)$") {
            return [pscustomobject]@{ S = (Get-IPv4Int $Matches[1]); E = (Get-IPv4Int $Matches[2]) }
        }
        if ($e -match "^($q)(?:/(\d{1,2}|$q))?$") {
            $addr = $Matches[1]; $suffix = $Matches[2]
            $base = Get-IPv4Int $addr
            $len = 32
            if ($suffix) {
                if ($suffix -match '\.') {
                    $m = Get-IPv4Int $suffix; $len = 0
                    for ($bit = 31; $bit -ge 0; $bit--) {
                        if ($m -band ([uint64]1 -shl $bit)) { $len++ } else { break }
                    }
                } else { $len = [int]$suffix }
            }
            if ($len -gt 32) { return $null }
            $size  = [uint64]1 -shl (32 - $len)
            $start = [uint64]($base - ($base % $size))
            return [pscustomobject]@{ S = $start; E = [uint64]($start + $size - 1) }
        }
    } catch { }
    return $null
}

function Test-V6In ([string]$ip, [string]$cidr) {
    try {
        $p = $cidr -split '/'
        $len = 128; if ($p.Count -gt 1) { $len = [int]$p[1] }
        $a = ([System.Net.IPAddress]::Parse($ip)).GetAddressBytes()
        $b = ([System.Net.IPAddress]::Parse($p[0])).GetAddressBytes()
        $full = [int][math]::Floor($len / 8)
        for ($i = 0; $i -lt $full; $i++) { if ($a[$i] -ne $b[$i]) { return $false } }
        $rem = $len % 8
        if ($rem) {
            $mask = (0xFF -shl (8 - $rem)) -band 0xFF
            if (($a[$full] -band $mask) -ne ($b[$full] -band $mask)) { return $false }
        }
        return $true
    } catch { return $false }
}

# 'v4', 'v6' или $null (не IP)
function Get-EntryFamily ([string]$e) {
    $q = '(?:\d{1,3}\.){3}\d{1,3}'
    if ($e -match "^$q(/\d{1,2})?$" -or $e -match "^$q-$q$") {
        foreach ($x in (($e -split '/')[0] -split '-')) {
            $t = $null
            if (-not [System.Net.IPAddress]::TryParse($x, [ref]$t)) { return $null }
        }
        if ($e -match '/(\d+)$' -and [int]$Matches[1] -gt 32) { return $null }
        return 'v4'
    }
    if ($e -match ':') {
        foreach ($x in (($e -split '/')[0] -split '-')) {
            $t = $null
            if (-not [System.Net.IPAddress]::TryParse($x, [ref]$t)) { return $null }
            if ($t.AddressFamily -ne [System.Net.Sockets.AddressFamily]::InterNetworkV6) { return $null }
        }
        if ($e -match '/(\d+)$' -and [int]$Matches[1] -gt 128) { return $null }
        return 'v6'
    }
    return $null
}

$PrivateV4 = @(@('0.0.0.0/8', '10.0.0.0/8', '100.64.0.0/10', '127.0.0.0/8', '169.254.0.0/16',
                 '172.16.0.0/12', '192.168.0.0/16', '224.0.0.0/3') | ForEach-Object { Get-V4Bounds $_ })

function Test-V4Overlap ($a, $b) { return ($a.S -le $b.E) -and ($b.S -le $a.E) }

# Почему запись нельзя использовать (или $null)
function Get-UnsafeReason ([string]$e, [string]$fam) {
    if ($fam -eq 'v4') {
        $bd = Get-V4Bounds $e
        if (-not $bd) { return 'не разобрать адрес' }
        if ($bd.E -lt $bd.S) { return 'диапазон задом наперёд' }      # брандмауэр отверг бы всё правило
        if (($bd.E - $bd.S) -ge 67108864) { return 'слишком широкий диапазон (шире /6)' }
        if (($bd.E - $bd.S) -ge 16777216) { return 'wide' }        # /7, /6 - только с подтверждением (Approve-WideRange)
        foreach ($p in $PrivateV4) { if ($bd.S -le $p.E -and $p.S -le $bd.E) { return 'частная или служебная сеть' } }
        return $null
    }
    $l = $e.ToLower()
    if ($l -match '/(\d+)$' -and [int]$Matches[1] -lt 16) { return 'слишком широкий диапазон IPv6' }
    if ($l -match '^(fe[89ab]|f[cd]|ff|::)') { return 'служебный IPv6-адрес' }
    return $null
}

function Merge-Ranges ($ranges) {
    $out = New-Object System.Collections.Generic.List[object]
    foreach ($r in @($ranges | Where-Object { $_ } | Sort-Object S, E)) {
        if ($out.Count -gt 0 -and $r.S -le ($out[$out.Count - 1].E + 1)) {
            if ($r.E -gt $out[$out.Count - 1].E) { $out[$out.Count - 1].E = $r.E }
        } else {
            $out.Add([pscustomobject]@{ S = [uint64]$r.S; E = [uint64]$r.E })
        }
    }
    return , $out
}

function Remove-Ranges ($ranges, $cuts) {
    $cur = New-Object System.Collections.Generic.List[object]
    foreach ($r in $ranges) { $cur.Add([pscustomobject]@{ S = [uint64]$r.S; E = [uint64]$r.E }) }
    foreach ($c in @($cuts | Where-Object { $_ })) {
        $next = New-Object System.Collections.Generic.List[object]
        foreach ($r in $cur) {
            if ($c.E -lt $r.S -or $c.S -gt $r.E) { $next.Add($r); continue }
            if ($c.S -gt $r.S) { $next.Add([pscustomobject]@{ S = $r.S; E = [uint64]($c.S - 1) }) }
            if ($c.E -lt $r.E) { $next.Add([pscustomobject]@{ S = [uint64]($c.E + 1); E = $r.E }) }
        }
        $cur = $next
    }
    return , $cur
}

# $Alone - адреса, которые нельзя оставлять последними в подсети шире /32: последний адрес Windows считает
# широковещательным и не соединяется с ним. Такая подсеть делится, пока адрес не останется отдельно
function ConvertTo-Cidrs ($ranges, $Alone) {
    if ($Alone -and $Alone.Count) {
        $out = New-Object System.Collections.Generic.List[string]
        $todo = New-Object System.Collections.Generic.Stack[object]
        foreach ($c in (ConvertTo-Cidrs $ranges)) {
            $b = Get-V4Bounds $c
            $todo.Push($b)
            while ($todo.Count) {
                $x = $todo.Pop()
                if ($x.S -eq $x.E -or -not $Alone.Contains([uint64]$x.E)) {
                    $len = 32; $t = [uint64]($x.E - $x.S + 1); while ($t -gt 1) { $t = $t -shr 1; $len-- }
                    $out.Add("$(Format-IPv4 $x.S)/$len"); continue
                }
                $mid = [uint64]($x.S + ($x.E - $x.S + 1) / 2)
                $todo.Push(@{ S = $mid; E = [uint64]$x.E }); $todo.Push(@{ S = [uint64]$x.S; E = [uint64]($mid - 1) })
            }
        }
        return , $out
    }
    $out = New-Object System.Collections.Generic.List[string]
    foreach ($r in $ranges) {
        $s = [uint64]$r.S; $e = [uint64]$r.E
        while ($s -le $e) {
            $size = [uint64]4294967296
            while (($s % $size) -ne 0) { $size = $size -shr 1 }
            while (($s + $size - 1) -gt $e) { $size = $size -shr 1 }
            $len = 32; $t = $size
            while ($t -gt 1) { $t = $t -shr 1; $len-- }
            $out.Add("$(Format-IPv4 $s)/$len")
            $s = [uint64]($s + $size)
        }
    }
    return , $out
}

# ---------------- сеть ----------------
# Настройки (data\settings.json): какие адаптеры защищать
# Mode: vpn - VPN + стоп-лист; stoponly - только стоп-лист (VPN этим скриптом не управляется)
# DnsMode: куда идёт шифрованный DNS (4-2): vpn - через VPN, direct - напрямую. DnsServers: свой список (4-3), пусто - стандартный
# SystemDns: спрашивать ли системный DNS про свои домены: auto (только при шифрованном DNS в Windows) / yes / no
function Get-Settings { return (Get-Snap 'настройки' { Read-Settings }) }
$script:SettingsWarned = $false
function Read-SettingsFile ([string]$Path) {
    if (-not (Test-Path $Path)) { return $null }
    try {
        $j = Get-Content $Path -Raw -Encoding UTF8 | ConvertFrom-Json
        if ($j -is [System.Management.Automation.PSCustomObject]) { return $j }
    } catch { }
    return $null
}
function Read-Settings {
    $d = [pscustomobject]@{ AdapterMode = 'auto'; Adapters = @(); Mode = 'vpn'; SystemDns = 'auto'; RouterDns = 'unknown'; RouterNets = @(); WideAllowed = @(); WideDenied = @(); DnsMode = 'vpn'; DnsServers = @(); WslMode = '' }
    if (Test-Path $F.Settings) {
        $j = Read-SettingsFile $F.Settings
        if (-not $j) {
            # повреждён: берём прошлую копию, а не молча значения по умолчанию
            $j = Read-SettingsFile "$($F.Settings).bak"
            try { Copy-Item $F.Settings "$($F.Settings).broken" -Force } catch { }
            if (-not $script:SettingsWarned) {
                $script:SettingsWarned = $true
                Write-Warn "Файл настроек повреждён. $(if ($j) { 'Взята прошлая копия.' } else { 'Прошлой копии нет - настройки по умолчанию.' }) Проверь режим (4-8) и адаптеры (4-6)."
            }
        }
        if ($j) {
            if ($j.AdapterMode) { $d.AdapterMode = "$($j.AdapterMode)" }
            if ($j.Adapters) { $d.Adapters = @($j.Adapters) }
            if ($j.Mode -in 'vpn', 'stoponly') { $d.Mode = "$($j.Mode)" }
            if ($j.SystemDns -in 'auto', 'yes', 'no') { $d.SystemDns = "$($j.SystemDns)" }
            if ($j.RouterDns -in 'unknown', 'dontknow', 'yes', 'no') { $d.RouterDns = "$($j.RouterDns)" }
            if ($j.RouterNets) { $d.RouterNets = @($j.RouterNets | Where-Object { $_.Net -and $_.Answer -in 'dontknow', 'yes', 'no' }) }
            if ($j.WideAllowed) { $d.WideAllowed = @($j.WideAllowed) }
            if ($j.WideDenied) { $d.WideDenied = @($j.WideDenied) }
            if ($j.DnsMode -in 'vpn', 'direct') { $d.DnsMode = "$($j.DnsMode)" }
            if ($j.WslMode -in 'close', 'leave') { $d.WslMode = "$($j.WslMode)" }
            if ($j.DnsServers) { $d.DnsServers = @($j.DnsServers | Where-Object { $_.Ip -and $_.Tpl }) }
        }
    }
    return $d
}
function Save-Settings ($Obj) {
    if (Read-SettingsFile $F.Settings) { Copy-Item $F.Settings "$($F.Settings).bak" -Force }       # копия только с целого файла
    [System.IO.File]::WriteAllText($F.Settings, ($Obj | ConvertTo-Json -Depth 3), $Utf8NoBom)
}
function Set-SettingValue ([string]$Name, $Value) { $c = Get-Settings; $c.$Name = $Value; Save-Settings $c }

function Test-StopOnly { return ((Get-Settings).Mode -eq 'stoponly') }
function Get-ModeText { if (Test-StopOnly) { return 'только стоп-лист' } else { return 'VPN + стоп-лист' } }

function Test-SystemDnsAllowed {
    switch ((Get-Settings).SystemDns) {
        'yes'   { return $true }
        'no'    { return $false }
        default { return ((Get-DnsEncryption) -in 'policy', 'adapter', 'router') }
    }
}
function Get-SystemDnsText {
    switch ((Get-Settings).SystemDns) {
        'yes'   { return 'да' }
        'no'    { return 'нет' }
        default { return "авто (сейчас: $(if (Test-SystemDnsAllowed) { 'да' } else { 'нет' }))" }
    }
}
# К каким сетям подключены защищаемые адаптеры (номера сетей Windows: у дома, работы и гостиницы разные)
function Get-NetworkIds {
    return @(Get-Snap 'сеть' {
        try {
            $phys = @(Get-PhysicalAdapters)
            Get-NetConnectionProfile -ErrorAction Stop | Where-Object { $phys -contains $_.InterfaceAlias -and $_.InstanceID } | ForEach-Object { "$($_.InstanceID)" } | Sort-Object -Unique
        } catch { Write-Log 'DETAIL' "Номер сети: $($_.Exception.Message)" }
    } | Where-Object { $_ })
}
# Шифрует ли DNS роутер этой сети - по твоему ответу. В другой сети прежний ответ не действует
function Get-RouterDns {
    $cfg = Get-Settings
    $ids = @(Get-NetworkIds)
    if (-not $ids.Count -or -not @($cfg.RouterNets).Count) { return $cfg.RouterDns }
    $ans = @(foreach ($id in $ids) { $x = @($cfg.RouterNets | Where-Object { $_.Net -eq $id }); if ($x.Count) { "$($x[-1].Answer)" } else { 'unknown' } })
    foreach ($w in 'unknown', 'no', 'dontknow') { if ($ans -contains $w) { return $w } }
    return 'yes'
}
function Save-RouterDns ([string]$Answer) {
    $cfg = Get-Settings
    $ids = @(Get-NetworkIds)
    $cfg.RouterDns = $Answer
    $cfg.RouterNets = @(@($cfg.RouterNets | Where-Object { $ids -notcontains $_.Net }) + @($ids | ForEach-Object { [pscustomobject]@{ Net = $_; Answer = $Answer } }))
    Save-Settings $cfg
    if ($null -ne $script:Snap) { $script:Snap.Remove('DNS') }
}
# Ответ, данный до версии 2.11, относится к сети, в которой ПК сейчас
function Convert-RouterAnswer {
    $cfg = Get-Settings
    if ($cfg.RouterDns -ne 'unknown' -and -not @($cfg.RouterNets).Count -and @(Get-NetworkIds).Count) { Save-RouterDns $cfg.RouterDns }
}
# Нужно ли спрашивать про роутер. Нет - если DNS шифрует сама Windows или если ПК спрашивает не роутер. Текст причины - в Why
function Get-RouterQuestion {
    if ((Get-DnsEncryption) -in 'policy', 'adapter') { return [pscustomobject]@{ Need = $false; Why = 'DNS уже шифрует сама Windows - спрашивать про роутер не нужно.' } }
    $srv = @(Get-AdapterDohState | ForEach-Object { $_.Servers } | ForEach-Object { $_.Ip })
    $gw = "$((Get-ProbeTarget).Ip)"
    $local = @($srv | Where-Object { $ip = $_; $b = Get-V4Bounds $ip; $ip -eq $gw -or ($b -and @($PrivateV4 | Where-Object { Test-V4Overlap $b $_ }).Count) })
    if ($srv.Count -and -not $local.Count) { return [pscustomobject]@{ Need = $false; Why = "ПК спрашивает не роутер, а $(($srv | Select-Object -Unique) -join ', '), и без шифрования. Зашифровать - 4-2-3." } }
    return [pscustomobject]@{ Need = $true; Why = '' }
}
# В другой сети роутер шифровал DNS, а про эту ещё не сказано: сеть новая или подключилась вторая (Wi-Fi)
function Test-RouterAsk { return ((Get-RouterDns) -eq 'unknown' -and @((Get-Settings).RouterNets | Where-Object { $_.Answer -eq 'yes' }).Count -and (Get-RouterQuestion).Need) }
function Get-RouterDnsText {
    if ((Get-DnsEncryption) -in 'policy', 'adapter') { return 'не нужно: DNS шифрует Windows' }
    switch (Get-RouterDns) { 'yes' { 'да' } 'no' { 'нет' } 'dontknow' { 'не знаю' } default { "не указано для этой сети$(if (Test-RouterAsk) { '. В другой ты отвечал «да» - ответь и для этой' })" } }
}

# 4-7-1: роутер отдаёт этому ПК шифрованный DNS (DoH/DoT/DNSCrypt настроены на роутере)
function Set-RouterDns ([switch]$Ask) {
    if (-not $Ask) {
        Write-Head 'Роутер отдаёт этому ПК шифрованный DNS?'
        Write-Info 'Если на роутере DNS настроен через DoH / DoT / DNSCrypt (например, AdGuard Home или DNS роутера),'
        Write-Info 'провайдер запросов не видит, хотя Windows спрашивает роутер обычным способом.'
        Write-Info 'Да - полная проверка не предупреждает про незашифрованный DNS, в шапке «шифрует роутер»,'
        Write-Info '     а свои домены можно узнавать через системный DNS («авто» в 4-7-2).'
        Write-Info 'Ответ запоминается для этой сети. В другой (гостиница, чужой Wi-Fi) он не действует.'
        Write-Info "Сейчас: $(Get-RouterDnsText)"
    }
    $v = Read-LineChoice (Pop-Line Extra) '  Роутер шифрует DNS для этого ПК? (y - да, n - нет, ? - не знаю, Enter - не менять)' ([ordered]@{ '^(y|н|д|да)$' = 'yes'; '^(n|т|нет)$' = 'no'; '^(\?|,|не знаю)$' = 'dontknow' }) 'Ответь y, n или ?.'
    if (-not $v) { return }
    Save-RouterDns $v
    Write-Ok "Роутер шифрует DNS: $(switch ($v) { 'yes' { 'да' } 'no' { 'нет' } default { 'не знаю' } }) (для этой сети; поменять - 4-7-1)"
}

# Зашифровать / расшифровать текст для текущей учётной записи Windows (DPAPI)
function Protect-Text ([string]$Text, [string]$Path) {
    Add-Type -AssemblyName System.Security
    $b = [Security.Cryptography.ProtectedData]::Protect([Text.Encoding]::UTF8.GetBytes($Text), $null, [Security.Cryptography.DataProtectionScope]::CurrentUser)
    [System.IO.File]::WriteAllBytes($Path, $b)
}
function Unprotect-Text ([string]$Path) {
    if (-not (Test-Path $Path)) { return $null }
    Add-Type -AssemblyName System.Security
    $b = [Security.Cryptography.ProtectedData]::Unprotect([System.IO.File]::ReadAllBytes($Path), $null, [Security.Cryptography.DataProtectionScope]::CurrentUser)
    return [Text.Encoding]::UTF8.GetString($b)
}

# Домены, добавленные из меню (2-4). Ни в файлы, ни в журнал, ни на экран (кроме самого пункта) они не попадают.
$script:SecretLogged = $false
function Get-SecretDomains {
    $r = [pscustomobject]@{ Tunnel = @(); Stop = @(); Broken = $false }          # Broken - файл есть, а прочитать его нельзя
    try {
        $t = Unprotect-Text $F.Secret
        if ($t) {
            $j = $t | ConvertFrom-Json
            $r.Tunnel = @($j.Tunnel | Where-Object { $_ })
            $r.Stop   = @($j.Stop | Where-Object { $_ })
        }
    } catch { $r.Broken = $true; if (-not $script:SecretLogged) { $script:SecretLogged = $true; Write-Log 'DETAIL' "Зашифрованный список доменов: $($_.Exception.Message)" } }
    return $r
}
$SecretBrokenText = 'Зашифрованный список доменов (2-4) не читается: он сделан в другой учётной записи Windows, или её пароль сбросили.'
function Save-SecretDomains ($Obj) { Protect-Text (@{ Tunnel = @($Obj.Tunnel); Stop = @($Obj.Stop) } | ConvertTo-Json -Depth 3) $F.Secret }

# Отпечаток того, из чего собирается список раздела. Изменился после применения - пора применить снова
function Get-SourceSignature ([ValidateSet('Tun', 'Stop')][string]$Side) {
    $sec = Get-SecretDomains
    $files = if ($Side -eq 'Tun') { @($F.TunSource, $F.MyDomains, $F.MyIps) } else { @($F.StopList, $F.StopDomains, $F.StopIps, $F.StopExclude) }
    $sb = New-Object System.Text.StringBuilder
    foreach ($p in $files) {
        [void]$sb.Append('|')
        if (-not (Test-Path $p)) { continue }
        if ($p -eq $F.TunSource -or $p -eq $F.StopList) { [void]$sb.Append([System.IO.File]::ReadAllText($p)) }
        else { [void]$sb.Append((@(Read-TextLines $p) -join ' ')) }       # комментарии и пустые строки не считаются
    }
    $own = if ($Side -eq 'Tun') { $sec.Tunnel } else { $sec.Stop }
    [void]$sb.Append('|' + (@($own) -join ' '))
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try { return [BitConverter]::ToString($sha.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($sb.ToString()))) -replace '-' }
    finally { $sha.Dispose() }
}

# Пауза 2-7 кончилась, адреса закрыты, а имена - ещё нет
function Test-NamesLost { return ("$((Get-State).NamesReal)" -eq 'paused' -and -not @(Get-GroupRules $StopGroup | Where-Object { "$($_.Enabled)" -ne 'True' }).Count -and -not @(Get-NameRules).Count) }

# Почему список раздела стоит применить ещё раз; пусто - не нужно. Short - для меню, Text - для полной проверки
function Get-RepeatReason ([ValidateSet('Tun', 'Stop')][string]$Side) {
    $st = Get-State
    $saved = "$(if ($Side -eq 'Tun') { $st.TunSig } else { $st.StopSig })"
    $changed = $saved -and $saved -ne (Get-SourceSignature $Side)
    if ($Side -eq 'Tun') {
        if (Test-StopOnly) { return }
        if ($changed) { return [pscustomobject]@{ Short = 'пора: списки изменились (повтори 2-9-y)'; Text = 'Списки для VPN изменились после применения' } }
        if ($st.TunnelCount -and "$($st.TunDns)" -ne (Get-TunDnsKey)) {
            return [pscustomobject]@{ Short = 'пора: сменились DNS-серверы (повтори 2-9-y)'; Text = 'Сменился набор DNS-серверов, которые идут через VPN и мимо него (обновление скрипта или 4-3)' }
        }
        if ($st.TunNoVpn) { return [pscustomobject]@{ Short = 'пора: применён без VPN (повтори 2-9-y)'; Text = 'Туннель-лист применён при выключенном VPN: свои домены узнаны только системным DNS или взяты с прошлого раза' } }
    } elseif ($changed -and @(Get-GroupRules $StopGroup).Count) {
        return [pscustomobject]@{ Short = 'пора: списки изменились (повтори 2-9-y)'; Text = 'Списки стоп-листа изменились после применения' }
    } elseif (-not (Test-StopOnly) -and ("$($st.NamesReal)" -in '', 'later', 'dead', 'error' -or ("$($st.NamesReal)" -eq 'ok' -and -not @(Get-NameRules).Count) -or (Test-NamesLost)) -and @(Get-GroupRules $StopGroup).Count -and (Test-NamesPossible)) {
        return [pscustomobject]@{ Short = 'пора: закрыть и имена сайтов (повтори 2-9-y)'; Text = 'Имена сайтов стоп-листа ещё находятся без VPN: закрыты только адреса' }
    }
}

# Найденные IP своих доменов: домен -> { Ips - последний ответ, Date, Seen - «адрес дата» за прошлые ответы }
$OwnIpDays = 7                       # столько дней адрес остаётся в списках: большие сайты каждый раз отдают разные
function Get-DnsCache {
    $h = @{}
    try {
        $t = Unprotect-Text $F.DnsCache
        if ($t) { foreach ($p in ($t | ConvertFrom-Json).PSObject.Properties) { $h[$p.Name] = [pscustomobject]@{ Ips = @($p.Value.Ips); Date = "$($p.Value.Date)"; Seen = @($p.Value.Seen | Where-Object { $_ }) } } }
    } catch { }
    return $h
}
# Записать новый ответ, прежние адреса не терять. Старше двух месяцев - забыть
function Set-DnsCacheEntry ($Cache, [string]$Key, [string[]]$Ips) {
    $now = Get-Date
    $seen = @{}
    $old = $Cache[$Key]
    if ($old) {
        if ($old.Date) { foreach ($ip in @($old.Ips)) { $seen["$ip"] = "$($old.Date)" } }
        foreach ($x in @($old.Seen)) { $p = "$x" -split ' ', 2; if ($p.Count -eq 2 -and $p[1] -gt "$($seen[$p[0]])") { $seen[$p[0]] = $p[1] } }
    }
    foreach ($ip in $Ips) { $seen[$ip] = $now.ToString('yyyy-MM-dd HH:mm') }
    $from = $now.AddDays(-60).ToString('yyyy-MM-dd HH:mm')
    $Cache[$Key] = [pscustomobject]@{ Ips = @($Ips); Date = $now.ToString('yyyy-MM-dd HH:mm'); Seen = @($seen.Keys | Where-Object { $seen[$_] -ge $from } | Sort-Object | ForEach-Object { "$_ $($seen[$_])" }) }
}
# Адреса, которые домен отдавал раньше: Fresh - за последние 7 дней (и полдня запаса на недельное обновление), Old - остальные
function Get-SeenIps ($Entry) {
    $edge = (Get-Date).AddDays(-$OwnIpDays).AddHours(-12).ToString('yyyy-MM-dd HH:mm')
    $r = [pscustomobject]@{ Fresh = @(); Old = @() }
    foreach ($x in @($Entry.Seen | Where-Object { $_ })) { $p = "$x" -split ' ', 2; if ($p.Count -lt 2) { continue }; if ($p[1] -ge $edge) { $r.Fresh += $p[0] } else { $r.Old += $p[0] } }
    return $r
}
function Save-DnsCache ($h) { try { Protect-Text ($h | ConvertTo-Json -Depth 4) $F.DnsCache } catch { Write-ErrDetail 'Сохранение найденных адресов' $_ } }

# Домен из ввода: ссылка, site/path, site:443, кириллица -> example.com / xn--...
function ConvertTo-HostName ([string]$t) {
    $t = "$t".Trim()
    if ($t -match '://') { try { $t = ([uri]$t).Host } catch { } }
    elseif ($t -notmatch '^\[?[0-9a-fA-F:]+\]?$') { $t = ($t -split '/')[0] -replace ':\d+$', '' }
    $t = $t.TrimEnd('.').ToLowerInvariant()
    if ($t -match '[^\x00-\x7F]') { try { $t = (New-Object Globalization.IdnMapping).GetAscii($t) } catch { } }
    return $t
}

# Настоящие сетевые карты. Не «Get-NetAdapter -Physical»: он пропускает карту, которой сейчас нет (выключенный Wi-Fi)
function Get-HardwareAdapters { return @(Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object { $_.HardwareInterface }) }

# Адаптеры, которые брандмауэр примет: включены и с TCP/IP. -All - не только физические
function Get-UsableAdapters ([switch]$All) {
    $list = if ($All) { Get-NetAdapter -ErrorAction SilentlyContinue } else { Get-HardwareAdapters }
    $withIp = @(Get-NetIPInterface -ErrorAction SilentlyContinue | ForEach-Object { $_.InterfaceIndex })
    return @($list | Where-Object { $_.InterfaceDescription -notmatch $TunnelPattern -and $_.Name -ne $TunnelName -and $withIp -contains $_.ifIndex } |
             Select-Object -ExpandProperty Name)
}

# Адаптеры, на которые ставятся правила: авто (все подходящие физические) или выбранные вручную
function Get-PhysicalAdapters { return (Get-Snap 'адаптеры' { Find-PhysicalAdapters }) }
function Find-PhysicalAdapters {
    $cfg = Get-Settings
    if ($cfg.AdapterMode -eq 'manual' -and @($cfg.Adapters).Count) {
        $chosen = @($cfg.Adapters)
        return @(Get-UsableAdapters -All | Where-Object { $chosen -contains $_ })
    }
    return @(Get-UsableAdapters)
}

# Код ошибки сокета из исключения (10013 = AccessDenied: соединение запретил брандмауэр этого ПК)
$script:TcpError = ''
function Get-SocketCode ($Ex) {
    while ($Ex) {
        if ($Ex -is [System.Net.Sockets.SocketException]) { return "$($Ex.SocketErrorCode)" }
        $Ex = $Ex.InnerException
    }
    return 'error'
}
# $From - с какого адреса ПК: с адреса туннеля соединение уйдёт только через VPN
function Test-Tcp ([string]$ip, [int]$port, [int]$ms, [string]$From = '') {
    $script:TcpError = ''
    try {
        $af = ([System.Net.IPAddress]::Parse($ip)).AddressFamily
        $c = if ($From) { New-Object System.Net.Sockets.TcpClient((New-Object System.Net.IPEndPoint([System.Net.IPAddress]::Parse($From), 0))) } else { New-Object System.Net.Sockets.TcpClient($af) }
        try {
            $ar = $c.BeginConnect($ip, $port, $null, $null)
            if (-not $ar.AsyncWaitHandle.WaitOne($ms)) { $script:TcpError = 'timeout'; return $false }
            $c.EndConnect($ar)                                # при отказе бросает исключение с кодом
            return $c.Connected
        } finally { $c.Close() }
    } catch { $script:TcpError = Get-SocketCode $_.Exception; return $false }
}

# Сторонние файрволы, о которых знает Windows (имя и состояние)
function Get-ThirdFirewalls {
    try { return @(Get-CimInstance -Namespace 'root/SecurityCenter2' -ClassName FirewallProduct -ErrorAction Stop | Where-Object { $_.displayName }) }
    catch { Write-Log 'DETAIL' "Список файрволов: $($_.Exception.Message)"; return @() }
}
function Get-ThirdFirewallNames { return ((@(Get-ThirdFirewalls) | ForEach-Object { $_.displayName } | Select-Object -Unique) -join ', ') }

# С кем проверять: роутер (шлюз) защищаемого адаптера - наружу ничего не уходит
function Get-ProbeTarget {
    $phys = @(Get-PhysicalAdapters)
    foreach ($ni in [System.Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces()) {
        if ("$($ni.OperationalStatus)" -ne 'Up' -or $phys -notcontains $ni.Name) { continue }
        foreach ($g in $ni.GetIPProperties().GatewayAddresses) {
            if ("$($g.Address.AddressFamily)" -eq 'InterNetwork' -and "$($g.Address)" -ne '0.0.0.0') { return [pscustomobject]@{ Alias = $ni.Name; Ip = "$($g.Address)" } }
        }
    }
    return $null
}

function Remove-ProbeRule { Get-NetFirewallRule -DisplayName $RuleProbe -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue }

# Правила брандмауэра могут стоять, но не действовать: соединения фильтрует другой файрвол. Проверка делом: на пару
# секунд запретить один порт роутера и постучаться. ok - запрет сработал, bad - нет, unknown - по ответам не понять
function Test-FirewallReal {
    $g = Get-ProbeTarget
    if (-not $g) { return 'unknown' }
    $port = 0; $was = ''
    foreach ($p in 80, 443, 53, 22) {
        $was = if (Test-Tcp $g.Ip $p 1000) { 'open' } else { $script:TcpError }
        if ($was -in 'open', 'ConnectionRefused') { $port = $p; break }          # порт отвечает - разница будет видна
    }
    if (-not $port) { $port = 443; $was = 'silent' }
    if (-not (Enter-ApplyLock (Get-LockWait))) { return 'unknown' }
    try {
        Remove-ProbeRule
        New-NetFirewallRule -DisplayName $RuleProbe -Group $SysGroup -Direction Outbound -Action Block -Profile Any -InterfaceAlias $g.Alias `
            -RemoteAddress $g.Ip -Protocol TCP -RemotePort $port -Description 'Проверка VPN-tools, удаляется сразу' -ErrorAction Stop | Out-Null
        for ($i = 0; $i -lt 4; $i++) {
            Start-Sleep -Milliseconds 400
            $now = if (Test-Tcp $g.Ip $port 1000) { 'open' } else { $script:TcpError }
            if ($now -eq 'AccessDenied') { return 'ok' }
        }
        Write-Log 'DETAIL' "Проверка брандмауэра: порт роутера $port, до запрета $was, с запретом $now"
        if ($was -eq 'silent') { return 'unknown' }
        if ($now -eq $was) { return 'bad' }
        if ($now -eq 'timeout') { return 'ok' }                                    # запрет без ответа
        return 'unknown'
    } catch { Write-Log 'DETAIL' "Проверка брандмауэра: $($_.Exception.Message)"; return 'unknown' }
    finally { Remove-ProbeRule; Exit-ApplyLock }
}

# Что фильтрует сеть: сторонние файрволы и профили, где брандмауэр Windows выключен. Изменилось - проверить делом заново
function Get-FirewallSig ($Third) {
    $k = 'HKLM:\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy'
    $off = @('StandardProfile', 'PublicProfile', 'DomainProfile' | Where-Object { (Get-RegValue "$k\$_" 'EnableFirewall') -eq 0 })
    return ((@($Third | ForEach-Object { "$($_.displayName):$($_.productState)" }) | Sort-Object) + $off) -join ';'
}
# Проверить и запомнить. Возвращает ok, bad, unknown
function Update-FirewallReal {
    $r = Test-FirewallReal
    $third = @(Get-ThirdFirewalls)
    Set-StateValue 'FwReal' $r
    Set-StateValue 'FwThird' ((@($third | ForEach-Object { $_.displayName }) | Select-Object -Unique) -join ', ')
    Set-StateValue 'FwSig' (Get-FirewallSig $third)
    return $r
}
function Test-FirewallBad { return ("$((Get-State).FwReal)" -eq 'bad') }
function Get-FirewallBadText {
    $who = "$((Get-State).FwThird)"
    return "правила брандмауэра Windows не действуют$(if ($who) { ": соединения фильтрует $who" })"
}
# Без лишних проверок: только если есть сторонний файрвол и он изменился, или в прошлый раз было плохо
function Confirm-FirewallReal {
    $st = Get-State
    $sig = Get-FirewallSig @(Get-ThirdFirewalls)
    if ("$($st.FwReal)" -ne 'bad' -and $sig -eq "$($st.FwSig)") { return }
    if (-not (@(Get-GroupRules $StopGroup).Count -or @(Get-Dns53Rules).Count)) { return }      # правил нет - проверять нечего
    if ((Update-FirewallReal) -eq 'bad') {
        Write-Err "Стоп-лист НЕ РАБОТАЕТ: $(Get-FirewallBadText). Подробно: 3 (Проверить всё)."
        Add-AutoProblem 'warn' "стоп-лист не работает: $(Get-FirewallBadText)"
    }
}
# Проверку прервали посередине - убрать её правило (если сейчас не проверяет другая копия)
function Clear-StaleProbe {
    if (-not @($RuleProbe, $RuleNamesProbe | ForEach-Object { Get-NetFirewallRule -DisplayName $_ -ErrorAction SilentlyContinue }).Count) { return }
    if (-not (Enter-ApplyLock 1)) { return }
    try { Remove-ProbeRule; Remove-NamesProbe } finally { Exit-ApplyLock }
}

function Get-RouteAlias ([string]$ip, $Routes) {
    $ib = Get-V4Bounds $ip
    if (-not $ib) {
        $r = Find-NetRoute -RemoteIPAddress $ip -ErrorAction SilentlyContinue | Where-Object { $_.InterfaceAlias } | Select-Object -First 1
        if ($r) { return $r.InterfaceAlias }
        return $null
    }
    $best = $null; $bestLen = -1; $bestMetric = [int]::MaxValue
    if ($null -eq $Routes) { $Routes = @(Get-NetRoute -AddressFamily IPv4 -ErrorAction SilentlyContinue) }
    foreach ($r in $Routes) {
        $len = [int](($r.DestinationPrefix -split '/')[1])
        if ($len -lt $bestLen) { continue }
        $rb = Get-V4Bounds $r.DestinationPrefix
        if (-not $rb -or $ib.S -lt $rb.S -or $ib.S -gt $rb.E) { continue }
        $metric = [int]"0$($r.RouteMetric)" + [int]"0$($r.InterfaceMetric)"
        if ($len -gt $bestLen -or $metric -lt $bestMetric) { $best = $r; $bestLen = $len; $bestMetric = $metric }
    }
    if ($best) { return $best.InterfaceAlias }
    return $null
}

function Resolve-A ([string]$Name, [string]$Server) {
    try {
        $p = @{ Name = $Name; Type = 'A'; DnsOnly = $true; QuickTimeout = $true; ErrorAction = 'Stop' }
        if ($Server) { $p.Server = $Server }
        return @(Resolve-DnsName @p | Where-Object { "$($_.Type)" -eq 'A' } | Select-Object -ExpandProperty IPAddress -Unique)
    } catch { return @() }
}

function Get-UrlText ([string]$Url) {
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    $Url = $Url -replace '^http://', 'https://'            # ссылка из прошлых версий: по http список могли бы подменить
    $resp = Invoke-WebRequest -Uri $Url -UseBasicParsing -TimeoutSec 60 -ErrorAction Stop
    return [Text.Encoding]::UTF8.GetString($resp.RawContentStream.ToArray())
}

function Show-IplistHint ([switch]$Stop) {
    Write-Info 'Ссылка - это готовый список адресов сайтов с https://iplist.opencck.org'
    Write-Info 'Отметь там нужные сайты или категории, скопируй ссылку и вставь сюда. Формат любой: скрипт сам возьмёт нужный.'
    if ($Stop) { Write-Info 'Без VPN закроются и адреса этих сайтов, и их имена.' }
    Write-Info 'Ссылка с другого сайта подойдёт в формате amnezia или json.'
}

# Ссылка iplist (и других сайтов на той же программе): из неё берётся только выбор сайтов, остальное ставим сами.
# Не iplist - пустая строка. Для адресов нужен amnezia: json отдаёт вместо точного списка крупные блоки (3.0.0.0/9 -
# восемь миллионов адресов Amazon), и стоп-лист закрыл бы много посторонних сайтов
function Get-IplistUrl ([string]$Url, [string]$Data, [string]$Format = 'json') {
    $u = $null
    if (-not [uri]::TryCreate($Url, [UriKind]::Absolute, [ref]$u)) { return '' }
    $q = @($u.Query.TrimStart('?') -split '&' | Where-Object { $_ })
    $keep = @($q | Where-Object { $_ -match '^(site|group|exclude)' })
    if ($u.Host -ne 'iplist.opencck.org' -and -not ($keep.Count -and @($q | Where-Object { $_ -match '^format=' }).Count)) { return '' }
    $out = "https://$($u.Authority)$($u.AbsolutePath)?format=$Format&data=$Data"
    if ($keep.Count) { $out += '&' + ($keep -join '&') }
    return $out
}
function Get-IplistSites ([string]$Url) {
    $u = $null
    if (-not [uri]::TryCreate($Url, [UriKind]::Absolute, [ref]$u)) { return }
    foreach ($p in ($u.Query.TrimStart('?') -split '&')) { if ($p -match '^(site|group)[^=]*=(.+)$') { [uri]::UnescapeDataString($Matches[2]) } }
}

# Список по ссылке. iplist в любом формате, кроме json, превращается в amnezia; -V6 - ещё и адреса IPv6.
# Ссылка с format=json работает как написана: её выбирают нарочно, чтобы правило было на каждый сайт
function Get-ListText ([string]$Url, [switch]$V6) {
    $u4 = if ($Url -match '[?&]format=json(&|$)') { '' } else { Get-IplistUrl $Url 'cidr4' 'amnezia' }
    if (-not $u4) { return (Get-UrlText $Url) }
    $text = Get-UrlText $u4
    if (-not $V6) { return $text }
    try {
        $a = $text | ConvertFrom-Json
        $b = (Get-UrlText (Get-IplistUrl $Url 'cidr6' 'amnezia')) | ConvertFrom-Json
        $all = @(@($a) + @($b) | Where-Object { $_.hostname } | ForEach-Object { [pscustomobject]@{ hostname = "$($_.hostname)"; ip = '' } })
        return (ConvertTo-Json -InputObject $all -Compress)
    } catch { Write-Log 'DETAIL' "Адреса IPv6 по ссылке не скачались: $($_.Exception.Message)"; return $text }
}

# Спросить ссылку: непонятную - переспросить. Enter - ''
# $Zero - принимать «0» (убрать ссылку)
function Read-ListLink ([string]$Prompt, [switch]$Zero) {
    while ($true) {
        $t = "$(Read-Host $Prompt)".Trim().Trim('"')
        if (-not $t) { return '' }
        if ($Zero -and $t -eq '0') { return '0' }
        if ($t -match '^(http://)?(www\.)?iplist\.opencck\.org') { $t = 'https://' + ($t -replace '^http://', '') }
        $u = $null
        if ($t -match '^https://' -and [uri]::TryCreate($t, [UriKind]::Absolute, [ref]$u)) {
            $sites = @(Get-IplistSites $t)
            if (Get-IplistUrl $t 'cidr4') { Write-Info $(if ($sites.Count) { "Сайтов и категорий в ссылке: $($sites.Count) ($(($sites | Select-Object -First 8) -join ', ')$(if ($sites.Count -gt 8) { ', ...' }))" } else { 'В ссылке не выбраны сайты: список будет на все сайты iplist' }) }
            return $t
        }
        Write-Host '  [X]  Это не ссылка https://. Скопируй её целиком и вставь ещё раз, Enter - отмена.' -ForegroundColor Red
    }
}

function Read-UrlSetting ([string]$File) {
    $saved = if (Test-Path $File) { (Get-Content $File -Raw -Encoding UTF8).Trim() } else { '' }
    Show-IplistHint -Stop:($File -eq $F.StopUrl)
    if ($saved) { Write-Info "Сохранённая ссылка: $saved" }
    $url = Read-ListLink '  Новая ссылка (Enter - оставить сохранённую)'
    if (-not $url) { $url = $saved -replace '^http:', 'https:' }
    if (-not $url) { Write-Err 'Ссылка не задана'; return $null }
    [System.IO.File]::WriteAllText($File, $url, $Utf8NoBom)
    return $url
}

# ---------------- файлы списков (iplist / Amnezia) ----------------
function ConvertTo-Sets ($data, [string]$DefaultName) {
    $sets = New-Object System.Collections.Generic.List[object]
    if ($null -eq $data) { return @() }
    if ($data -is [array] -or ($data.PSObject.Properties.Name -contains 'hostname')) {
        $vals = foreach ($i in @($data)) { $i.hostname; $i.ip }
        $sets.Add([pscustomobject]@{ Group = 'amnezia'; Name = $DefaultName; Raw = @($vals | Where-Object { $_ }) })
    } else {
        foreach ($prop in $data.PSObject.Properties) {
            $v = $prop.Value
            if ($v -is [array]) {
                $sets.Add([pscustomobject]@{ Group = 'iplist'; Name = $prop.Name; Raw = @($v) })
            } elseif ($v -is [System.Management.Automation.PSCustomObject]) {
                $raw = @()
                if ($v.cidr4) { $raw += $v.cidr4 } elseif ($v.ip4) { $raw += $v.ip4 }
                if ($v.cidr6) { $raw += $v.cidr6 } elseif ($v.ip6) { $raw += $v.ip6 }
                $name  = if ($v.name)  { $v.name }  else { $prop.Name }
                $group = if ($v.group) { $v.group } else { '-' }
                $sets.Add([pscustomobject]@{ Group = $group; Name = $name; Raw = $raw })
            }
        }
    }
    return $sets.ToArray()
}

function Read-ListFile ([string]$Path) {
    if (-not (Test-Path $Path)) { Write-Err "Нет файла $(Split-Path $Path -Leaf)"; return @() }
    try { $data = Get-Content $Path -Raw -Encoding UTF8 | ConvertFrom-Json }
    catch { Write-Err "Файл $(Split-Path $Path -Leaf) не читается как JSON"; return @() }
    return @(ConvertTo-Sets $data ([IO.Path]::GetFileNameWithoutExtension($Path)) | Where-Object { $_ })
}

# Широкий диапазон (/7, /6): спросить один раз и запомнить ответ. Автообновление не спрашивает.
function Approve-WideRange ([string]$Entry, [string]$Where) {
    $bd = Get-V4Bounds $Entry
    $mln = [math]::Round(($bd.E - $bd.S + 1) / 1000000, 1)
    $cfg = Get-Settings
    if ($cfg.WideAllowed -contains $Entry) { Write-Info "${Where}: широкий диапазон $Entry ($mln млн адресов) - разрешён раньше"; return $true }
    if ($cfg.WideDenied -contains $Entry) { Write-Info "${Where}: широкий диапазон $Entry ($mln млн адресов) - пропущен (так ответил раньше)"; return $false }
    if ($Auto) { Write-Warn "${Where}: пропущен широкий диапазон $Entry ($mln млн адресов) - решить можно при ручном применении"; return $false }
    Write-Warn "${Where}: широкий диапазон $Entry - $mln млн адресов. Обычно задевает и посторонние сайты."
    if ($Where -match '^amnezia') { Write-Info 'В этом списке нет названий сайтов. Чей это диапазон, покажет ссылка с iplist.opencck.org.' }
    $yes = Confirm-Action 'Добавить его всё равно? (ответ запомнится; сбросить - 7-9)'
    $c = Get-Settings
    if ($yes) { $c.WideAllowed = @($c.WideAllowed) + $Entry } else { $c.WideDenied = @($c.WideDenied) + $Entry }
    Save-Settings $c
    return $yes
}

function Get-CleanAddresses ($set, [switch]$Quiet, [switch]$V4Only, [switch]$AskWide) {
    $clean = New-Object System.Collections.Generic.List[string]
    $domains = 0
    foreach ($e in ($set.Raw | ForEach-Object { "$_".Trim() } | Where-Object { $_ } | Select-Object -Unique)) {
        $fam = Get-EntryFamily $e
        if (-not $fam) { $domains++; continue }
        if ($V4Only -and $fam -ne 'v4') { continue }
        $why = Get-UnsafeReason $e $fam
        if ($why -eq 'wide') {
            if ($AskWide -and (Approve-WideRange $e "$($set.Group) / $($set.Name)")) { foreach ($x in (Remove-ExcludedV4 @($e) $PrivateV4)) { $clean.Add($x) } }     # без локальной сети и самого ПК
            continue
        }
        if ($why) { if (-not $Quiet) { Write-Warn "$($set.Name): пропущено $e - $why" }; continue }
        $clean.Add($e)
    }
    if ($domains -and -not $Quiet) { Write-Warn "$($set.Name): пропущено записей-доменов: $domains" }
    return , $clean
}


# Сколько адресов в наборах списка и какие (для сравнения старого списка с новым)
function Get-SetsInfo ($Sets) {
    $all = New-Object System.Collections.Generic.List[string]
    foreach ($s in $Sets) { foreach ($a in (Get-CleanAddresses $s -Quiet)) { $all.Add($a) } }
    return [pscustomobject]@{ Count = $all.Count; Key = (($all.ToArray() | Sort-Object -Unique) -join ' ') }
}
# Сколько всего адресов накрывает список
function Get-SetsSize ($Sets) {
    $sum = [uint64]0
    foreach ($r in (Merge-Ranges @(foreach ($s in @($Sets | Where-Object { $_ })) { foreach ($a in (Get-CleanAddresses $s -Quiet -V4Only)) { Get-V4Bounds $a } }))) { $sum += $r.E - $r.S + 1 }
    return $sum
}
# То же для сохранённого файла. Нет файла или не читается - 0
function Get-ListFileInfo ([string]$Path) {
    if (Test-Path $Path) {
        try { return (Get-SetsInfo @(ConvertTo-Sets (Get-Content $Path -Raw -Encoding UTF8 | ConvertFrom-Json) 'list' | Where-Object { $_ })) }
        catch { Write-Log 'DETAIL' "Прежний список не читается: $($_.Exception.Message)" }
    }
    return [pscustomobject]@{ Count = 0; Key = '' }
}

# Без вопросов: скачать по ссылке, проверить, сохранить
function Save-ListFromUrl ([string]$url, [string]$ListPath) {
    $v6 = $ListPath -eq $F.StopList -and (Get-IplistUrl $url 'cidr6') -and @(Get-PhysV6On).Count
    try { $text = Get-ListText $url -V6:$v6 } catch { Write-ErrDetail "Не скачалось" $_; return $false }
    try { $data = $text | ConvertFrom-Json }
    catch {
        if ("$text".TrimStart() -match '^[\[{]') {
            Write-ErrDetail 'Ответ похож на JSON, но PowerShell его не разобрал' $_
            Write-Info "Размер ответа: $([math]::Round($text.Length / 1MB, 1)) млн знаков. Если он большой, отметь меньше сайтов."
        } else { Write-Err 'Ответ не похож на список. С iplist.opencck.org подойдёт любая ссылка, с других сайтов - формат amnezia или json.' }
        return $false
    }
    $sets = @(ConvertTo-Sets $data 'list' | Where-Object { $_ })
    $cnt = 0
    foreach ($s in $sets) { $cnt += (Get-CleanAddresses $s -Quiet).Count }
    if ($cnt -eq 0) { Write-Err 'В ответе нет ни одного IP-адреса - файл не тронут.'; return $false }
    $script:ListKept = $false
    $old = Get-ListFileInfo $ListPath
    if ($old.Count -gt 0 -and ($cnt * 2) -lt $old.Count) {
        $leaf = Split-Path $ListPath -Leaf
        Write-Warn "Список $leaf усох: было адресов $($old.Count), стало $cnt - меньше половины"
        if ($Auto -or -not (Confirm-Action 'Всё равно заменить? (y - если сам выбрал меньше сайтов)')) {
            Write-Info 'Оставляю прежний список.'
            Add-AutoProblem 'warn' "список $leaf усох ($($old.Count) -> $cnt), оставлен прежний"
            if ($Auto) { Send-Notify 'Список усох - оставлен прежний' "${leaf}: было $($old.Count), стало $cnt" }
            $script:ListKept = $true
            return $false
        }
    }
    $huge = [uint64]268435456                                  # 268 млн адресов - 1/16 всего интернета
    $size = Get-SetsSize $sets
    if ($size -gt $huge -and $size -gt 4 * (Get-SetsSize @(if (Test-Path $ListPath) { try { ConvertTo-Sets (Get-Content $ListPath -Raw -Encoding UTF8 | ConvertFrom-Json) 'list' } catch { } }))) {
        $leaf = Split-Path $ListPath -Leaf
        Write-Warn "Список $leaf вырос до $([int]($size / 42949673)) % всех адресов интернета. Похоже на ошибку в списке."
        if ($Auto -or -not (Confirm-Action 'Всё равно взять его?')) { Write-Info 'Оставляю прежний список.'; Add-AutoProblem 'warn' "список $leaf слишком вырос, оставлен прежний"; $script:ListKept = $true; return $false }
    }
    # копия для 7-8 обновляется, только когда адреса изменились: повторное скачивание её не затирает
    if ((Test-Path $ListPath) -and (Get-SetsInfo $sets).Key -ne $old.Key) { Copy-Item $ListPath "$ListPath.bak" -Force }
    [System.IO.File]::WriteAllText($ListPath, $text, $Utf8NoBom)
    Write-Ok "Файл $(Split-Path $ListPath -Leaf) обновлён: сайтов $($sets.Count), адресов $cnt (старый - в .bak)"
    foreach ($s in $sets) { Write-Info "$($s.Group) / $($s.Name)" }
    if ($ListPath -eq $F.StopList) { Save-StopNames $url }
    return $true
}

# =====================================================================
#   СТОП-ЛИСТ
# =====================================================================
function Get-GroupRules ([string]$Group) {
    if ($null -eq $script:Snap) { return @(Get-NetFirewallRule -Group $Group -ErrorAction SilentlyContinue) }
    return @(Get-Snap 'брандмауэр' { Get-NetFirewallRule -Group $StopGroup, $SysGroup -ErrorAction SilentlyContinue } | Where-Object { $_.Group -eq $Group })
}

function Get-StopSets {
    return @(Get-GroupRules $StopGroup | Group-Object { $_.DisplayName -replace '\s\(\d+/\d+\)$', '' } | Sort-Object Name)
}

function Get-StopEntries {
    $list = New-Object System.Collections.Generic.List[object]
    foreach ($r in (Get-GroupRules $StopGroup)) {
        foreach ($a in @(($r | Get-NetFirewallAddressFilter).RemoteAddress)) {
            $list.Add([pscustomobject]@{ Rule = $r.DisplayName; Entry = $a; On = ("$($r.Enabled)" -eq 'True') })
        }
    }
    return $list.ToArray()
}

# Собрать стоп-лист, НЕ трогая брандмауэр. $null - собирать нечего или нельзя (причина уже на экране).
# -HaveOld: правила уже стоят; тогда неполный набор не собирается - лучше оставить прежний целиком
# Исключения (2-6) диапазонами. Опечатка вроде 1.2.3.4/2 вырезала бы четверть стоп-листа, поэтому шире /6 - никогда,
# шире /16 - только с подтверждением (ответ запоминается). $Say - предупредить о непонятных записях
function Get-ExcludeCuts ([switch]$Say) {
    foreach ($e in (Read-TextLines $F.StopExclude)) {
        $b = Get-V4Bounds $e
        $why = ''
        if (-not $b) { if (Test-DnsName (ConvertTo-HostName $e)) { continue }; $why = 'нужен IPv4 или домен' }
        elseif ($b.E -lt $b.S) { $why = 'диапазон задом наперёд' }
        elseif (($b.E - $b.S) -ge 67108864) { $why = 'слишком широкий диапазон (шире /6)' }
        elseif (($b.E - $b.S) -ge 65536 -and -not (Approve-WideExclude $e $b)) { continue }
        if ($why) { if ($Say) { Write-Warn "Исключения (2-6): пропущено $e - $why" }; continue }
        $b
    }
}
function Approve-WideExclude ([string]$Entry, $Bounds) {
    $key = "исключение $Entry"
    $cfg = Get-Settings
    if ($cfg.WideAllowed -contains $key) { return $true }
    if ($cfg.WideDenied -contains $key) { return $false }
    $n = '{0:N0}' -f ($Bounds.E - $Bounds.S + 1)
    if ($Auto) { Write-Warn "Исключения (2-6): пропущено широкое $Entry ($n адресов) - решить можно при ручном применении"; return $false }
    Write-Warn "Исключения (2-6): $Entry - это $n адресов. Сайты стоп-листа на них откроются без VPN."
    $yes = Confirm-Action 'Всё равно исключить? (ответ запомнится; сбросить - 7-9)'
    $c = Get-Settings
    if ($yes) { $c.WideAllowed = @($c.WideAllowed) + $key } else { $c.WideDenied = @($c.WideDenied) + $key }
    Save-Settings $c
    return $yes
}

function Get-StopPlan ([switch]$HaveOld) {
    $sets = @()
    if (Test-Path $F.StopList) {
        $ls = @(Read-ListFile $F.StopList)
        $n = 0
        foreach ($s in $ls) { $n += (Get-CleanAddresses $s -Quiet).Count }
        if ($n) { $sets += $ls }
        else {
            Write-Err 'Скачанный стоп-лист повреждён или пуст. Скачай его заново: 5-1'
            if ($HaveOld) { return $null }
        }
    } elseif (Get-ListUrl $F.StopUrl) {
        Write-Warn 'Стоп-лист: ссылка задана, но список не скачан - 5-1 (обновить сейчас)'
        if ($HaveOld) { return $null }
    }
    $own = @(Read-TextLines $F.StopIps)
    $sec = Get-SecretDomains
    if ($sec.Broken) {
        Write-Err $SecretBrokenText
        Write-Info 'Стоп-лист без этих доменов был бы неполным, поэтому прежние правила остаются. Начать этот список заново: 2-4-2.'
        if ($HaveOld) { return $null }
    }
    $res = Resolve-OwnDomains @(Read-TextLines $F.StopDomains) @($sec.Stop) 'Свои домены стоп-листа'
    $own += @($res.Ips)
    if ($own.Count) { $sets += [pscustomobject]@{ Group = 'мои'; Name = 'домены и IP'; Raw = $own } }
    # не блокировать: IP своего VPN-сервера и исключения - вырезаются из диапазонов
    $st = Get-State
    $cuts = New-Object System.Collections.Generic.List[object]
    if (-not (Test-StopOnly)) { foreach ($x in @(@($st.EndpointIp) + @(Get-StateList 'EndpointIps') | Where-Object { $_ } | Select-Object -Unique)) { $cuts.Add((Get-V4Bounds $x)) } }
    foreach ($b in (Get-ExcludeCuts -Say)) { $cuts.Add($b) }
    $parts = New-Object System.Collections.Generic.List[object]
    $total = 0
    foreach ($s in $sets) {
        $clean = Get-CleanAddresses $s -AskWide
        # запасной DNS должен отвечать без VPN: вырезать его, если запись его задевает
        $dns = @($DnsReserve | ForEach-Object { Get-V4Bounds $_ })
        $dns = @($dns | Where-Object { $d = $_; @($clean | Where-Object { $e = Get-V4Bounds $_; $e -and (Test-V4Overlap $e $d) } | Select-Object -First 1).Count })
        if ($cuts.Count + $dns.Count) { $clean = Remove-ExcludedV4 $clean ($cuts.ToArray() + $dns) }
        if ($clean.Count -eq 0) { Write-Warn "$($s.Group) / $($s.Name): нет адресов, правило не создано"; continue }
        $chunks = [int][math]::Ceiling($clean.Count / $ChunkSize)
        for ($i = 0; $i -lt $chunks; $i++) {
            $part = $clean.GetRange($i * $ChunkSize, [math]::Min($ChunkSize, $clean.Count - $i * $ChunkSize)).ToArray()
            $dn = "$StopPrefix - $($s.Group -replace '\|', '/') / $($s.Name -replace '\|', '/')"
            if ($chunks -gt 1) { $dn += " ($($i + 1)/$chunks)" }
            $parts.Add([pscustomobject]@{ DisplayName = $dn; Addresses = $part })
        }
        $total += $clean.Count
        Write-Info "$($s.Group) / $($s.Name): записей $($clean.Count)"
    }
    if ($parts.Count -eq 0) { Write-Warn 'В стоп-листе не нашлось ни одного адреса'; return $null }
    return [pscustomobject]@{ Parts = $parts.ToArray(); Total = $total }
}

# Какие DNS-серверы адаптеров попадают в новые правила
function Get-BlockedDnsServers ($Aliases, $Parts) {
    $srv = @(foreach ($a in $Aliases) { (Get-DnsClientServerAddress -InterfaceAlias $a -AddressFamily IPv4 -ErrorAction SilentlyContinue).ServerAddresses })
    $srv = @($srv | Where-Object { $_ -and (Get-EntryFamily $_) -eq 'v4' } | Select-Object -Unique)
    if (-not $srv.Count) { return @() }
    $want = @(foreach ($x in $srv) { [pscustomobject]@{ Ip = $x; N = (Get-V4Bounds $x).S } })
    $hit = @{}
    foreach ($p in $Parts) {
        foreach ($e in $p.Addresses) {
            $b = Get-V4Bounds $e
            if (-not $b) { continue }
            foreach ($w in $want) { if ($w.N -ge $b.S -and $w.N -le $b.E) { $hit[$w.Ip] = $true } }
        }
    }
    return @($hit.Keys | Sort-Object)
}

# Одинаковый вид записи: Windows отдаёт 1.2.3.0/255.255.255.0 вместо 1.2.3.0/24
function Get-EntryKey ([string]$e) { $b = Get-V4Bounds $e; if ($b) { return "$($b.S)-$($b.E)" }; return $e.ToLowerInvariant() }

# Заменить правила без окна без защиты: создать новые -> сверить -> только потом удалить старые.
# Возвращает $true, если новый набор действует. Не вышло - прежние правила остаются нетронутыми
function Install-StopRules {
    $sig = Get-SourceSignature 'Stop'                       # до чтения списков: правка во время сборки даст «пора повторить»
    $plan = Get-StopPlan -HaveOld:(@(Get-GroupRules $StopGroup).Count -gt 0)
    if (-not (Enter-ApplyLock (Get-LockWait))) { Write-Err $LockBusyText; return $false }
    try {
        $old = @(Get-GroupRules $StopGroup)
        $paused = $old.Count -and -not @($old | Where-Object { "$($_.Enabled)" -eq 'True' }).Count       # выключен через 2-7
        $was = @(Get-StopEntries | ForEach-Object { Get-EntryKey $_.Entry })
        $keep = "Прежний стоп-лист не тронут и действует: правил $($old.Count)"
        if (-not $plan) { if ($old.Count) { Write-Warn $keep }; return $false }
        $phys = @(Get-PhysicalAdapters)
        if ($phys.Count -eq 0) {
            Write-Err 'Не найдено подходящих адаптеров - 4-6 (адаптеры)'
            if ($old.Count) { Write-Warn $keep }
            return $false
        }
        Write-Info "Адаптеры: $($phys -join ', ')"
        $dnsHit = @()
        try { $dnsHit = @(Get-BlockedDnsServers $phys $plan.Parts) } catch { Write-Log 'DETAIL' "Проверка DNS адаптеров: $($_.Exception.Message)" }
        if ((Get-RegValue $DnsPolicyKey 'DoHPolicy') -eq 3) { $dnsHit = @($dnsHit | Where-Object { $DnsMain -notcontains $_ }) }     # их заменит запасной DNS
        if ($dnsHit.Count) { Write-Warn "Стоп-лист закрывает DNS-сервер этого ПК: $($dnsHit -join ', ') - без VPN имена сайтов не будут находиться. Добавь адрес в исключения (2-6) или смени DNS." }
        $hash  = if (Test-Path $F.StopList) { (Get-FileHash $F.StopList -Algorithm SHA256).Hash.Substring(0, 16) } else { '-' }
        $stamp = Get-Date -Format 'yyyy-MM-dd HH:mm'
        # внутреннее имя нового набора: по нему новые правила отличаются от старых (названия на экране одинаковые)
        $gen = "VPN-tools-stop-$(Get-Date -Format 'yyyyMMddHHmmss')-$([guid]::NewGuid().ToString('N').Substring(0, 6))"
        $k = 0
        foreach ($p in $plan.Parts) {
            $k++
            try {
                New-NetFirewallRule -Name "$gen-$k" -DisplayName $p.DisplayName -Group $StopGroup -Direction Outbound -Action Block `
                    -Profile Any -InterfaceAlias $phys -RemoteAddress $p.Addresses `
                    -Description "sha=$hash; date=$stamp" -ErrorAction Stop | Out-Null
            } catch { Write-ErrDetail $p.DisplayName $_ }
        }
        # сверка: сколько новых правил есть на самом деле и у каждого ли есть адреса («Any» закрыло бы весь интернет)
        $new = @(Get-GroupRules $StopGroup | Where-Object { $_.Name -like "$gen-*" })
        $good = @($new | Where-Object {
            $ra = @(($_ | Get-NetFirewallAddressFilter).RemoteAddress)
            "$($_.Enabled)" -eq 'True' -and $ra.Count -gt 0 -and $ra -notcontains 'Any'
        })
        $bad = @($new | Where-Object { $good -notcontains $_ })
        if ($good.Count -ne $plan.Parts.Count) {
            Write-Err "Создалось правил: $($good.Count) из $($plan.Parts.Count) (подробности в журнале)"
            if ($old.Count) {
                if ($new.Count) { $new | Remove-NetFirewallRule -ErrorAction SilentlyContinue }
                Write-Warn $keep
                return $false
            }
            if ($bad.Count) { $bad | Remove-NetFirewallRule -ErrorAction SilentlyContinue }
            if ($good.Count -eq 0) { return $false }
            Write-Warn 'Раньше правил не было, поэтому оставляю то, что создалось. Защита НЕПОЛНАЯ - повтори 2-9'
            Add-AutoProblem 'error' 'стоп-лист создан не полностью'
        }
        if ($old.Count) {
            $old | Remove-NetFirewallRule -ErrorAction SilentlyContinue
            $left = @(Get-GroupRules $StopGroup | Where-Object { $_.Name -notlike "$gen-*" }).Count
            if ($left) { Write-Warn "Не удалились старые правила: $left. Новые действуют; лишнее уберёт следующее применение (2-9)" }
        }
        if ($paused) {
            # сам человек выключил - автообновление включать не должно; применил руками - значит, снова нужен
            if ($Auto) { $good | Disable-NetFirewallRule; Write-Warn "Стоп-лист обновлён, но остаётся выключенным$(Get-PauseText 'StopPause'), как ты выбрал (2-7)" }
            else { Clear-Pause 'StopPause'; Write-Warn 'Стоп-лист был выключен (2-7), теперь он снова включён' }
        }
        $cnt = 0
        foreach ($p in $plan.Parts) { if (@($good | Where-Object { $_.DisplayName -eq $p.DisplayName }).Count) { $cnt += @($p.Addresses).Count } }
        $script:StopApplied = @($plan.Parts | ForEach-Object { $_.Addresses })
        $h1 = New-Object 'System.Collections.Generic.HashSet[string]'; foreach ($x in $was) { [void]$h1.Add("$x") }
        $h2 = New-Object 'System.Collections.Generic.HashSet[string]'; foreach ($x in $script:StopApplied) { [void]$h2.Add((Get-EntryKey $x)) }
        $plus = @($h2 | Where-Object { -not $h1.Contains($_) }).Count; $minus = @($h1 | Where-Object { -not $h2.Contains($_) }).Count
        Write-Ok "Стоп-лист обновлён без перерыва в защите: правил $($good.Count), записей $cnt (+$plus / -$minus)"
        Set-StateValue 'StopCount' $cnt
        Set-StateValue 'StopSig' $sig
        Set-StateValue 'StopUpdated' (Get-Date -Format 'yyyy-MM-dd HH:mm')
        return $true
    } finally { Exit-ApplyLock }
}

# Вырезать из адресов (IPv4) исключённые диапазоны; IPv6 остаются как есть
function Remove-ExcludedV4 ($List, $Cuts) {
    $v4 = New-Object System.Collections.Generic.List[object]
    $out = New-Object System.Collections.Generic.List[string]
    foreach ($e in $List) { $b = Get-V4Bounds $e; if ($b) { $v4.Add($b) } else { $out.Add($e) } }
    if ($v4.Count) { foreach ($c in (ConvertTo-Cidrs (Remove-Ranges (Merge-Ranges $v4) $Cuts))) { $out.Add($c) } }
    return , $out
}

function Show-StopRules {
    Write-Head 'Стоп-лист: текущие правила'
    $g = @(Get-StopSets)
    if ($g.Count -eq 0) { Write-Warn 'Правил нет'; return @() }
    $first = $g[0].Group[0]
    Write-Info "Адаптеры: $((@(($first | Get-NetFirewallInterfaceFilter).InterfaceAlias)) -join ', ')"
    if ("$($first.Description)" -match 'date=(\d{4})-(\d\d)-(\d\d) (\d\d:\d\d)') { Write-Info "Обновлено $($Matches[3]).$($Matches[2]).$($Matches[1]) $($Matches[4])" }
    $n = 0
    foreach ($x in $g) {
        $n++
        $cnt = 0
        foreach ($r in $x.Group) { $cnt += @(($r | Get-NetFirewallAddressFilter).RemoteAddress).Count }
        $on = @($x.Group | Where-Object { "$($_.Enabled)" -eq 'True' }).Count
        $state = if ($on -eq $x.Count) { 'вкл' } elseif ($on -eq 0) { 'ВЫКЛ' } else { 'частично' }
        $parts = if ($x.Count -gt 1) { ", частей: $($x.Count)" } else { '' }
        Write-Host ("  {0,3}) {1}  [записей: {2}{3}, {4}]" -f $n, $x.Name, $cnt, $parts, $state)
    }
    return $g
}

function Remove-OneStopRule {
    $g = @(Show-StopRules)
    if ($g.Count -eq 0) { return }
    $k = 0
    while ($true) {
        $num = "$(Read-Host "`n  Номер правила для удаления или часть названия, «все» - удалить все (Enter - отмена)")".Trim()
        if (-not $num) { return }
        if ($num -match '^(все|all|dct|фдд)$') {
            if (Remove-AllStopRules) {
                Write-Info 'Ссылка и свои списки остались: следующее «Применить» (2-9) или автообновление создаст правила заново.'
                Write-Info 'Чтобы правил не было совсем - убери ссылку (2-3-2, ответ 0) и свои сайты (2-2, 2-4-2).'
            }
            return
        }
        if ([int]::TryParse($num, [ref]$k) -and $k -ge 1 -and $k -le $g.Count) { break }
        $hit = @(if ($num -notmatch '^\d+$') { Find-ByPart @($g | ForEach-Object { $_.Name }) $num })
        if ($hit.Count -eq 1) { $k = $hit[0] + 1; break }
        if ($hit.Count) { foreach ($i in $hit) { Write-Host ('  {0,3}) {1}' -f ($i + 1), $g[$i].Name) }; continue }
        Write-Host "  [X]  Нет правила «$num». Введи номер от 1 до $($g.Count), часть названия, «все» или Enter." -ForegroundColor Red
    }
    $sel = $g[$k - 1]
    if (Confirm-Action "Удалить '$($sel.Name)'?") {
        $gone = 0
        foreach ($r in $sel.Group) { $gone += @(($r | Get-NetFirewallAddressFilter).RemoteAddress).Count }
        $sel.Group | Remove-NetFirewallRule
        Set-StateValue 'StopCount' ([math]::Max(0, [int](Get-State).StopCount - $gone))
        Write-Ok "Удалено: $($sel.Name)"
        [void](Update-WslRules)
        if (@(Get-NameRules).Count) {
            $rest = @(Get-StopSets | ForEach-Object { ($_.Name -split ' / ', 2)[-1] })
            if ($rest.Count) { Update-StopNames $rest } else { Remove-StopNames 'off' }
        }
    }
}

function Remove-AllStopRules ([switch]$NoPrompt) {
    $r = @(Get-GroupRules $StopGroup)
    if ($r.Count -eq 0) { if (-not $NoPrompt) { Write-Warn 'Правил стоп-листа нет' }; return $true }
    if (-not $NoPrompt -and -not (Confirm-Action "Удалить все правила стоп-листа ($($r.Count))?")) { return $false }
    Remove-NetFirewallRule -Group $StopGroup
    if (@(Get-NameRules).Count) { Remove-StopNames 'off' }
    [void](Remove-WslRules)
    $left = @(Get-GroupRules $StopGroup).Count
    if ($left) { Write-Err "Удалились не все правила: осталось $left из $($r.Count). Повтори."; return $false }
    Write-Ok "Удалено правил: $($r.Count)"
    return $true
}

# 2-7: включить, выключить на время или пока не включишь сам
function Switch-StopRules {
    $ans = Pop-Line Answer; $min = Pop-Line Choice
    $r = @(Get-GroupRules $StopGroup)
    if ($r.Count -eq 0) { Write-Warn 'Выключать нечего: сайтов «только через VPN» нет или список ещё не применён (2-9)'; return }
    $on = @($r | Where-Object { "$($_.Enabled)" -eq 'True' }).Count
    if ($on -eq $r.Count) {
        if ($ans -eq 'y') { Write-Ok 'Защита уже включена'; return }
        if ($ans -eq 'n') { Write-Info 'Защита включена, оставляю.'; return }
        $m = Read-Minutes '  На сколько минут выключить? (Enter - 30, 0 - пока не включишь сам, n - не выключать)' $min -Zero
        if ($m -lt 0) { Write-Info 'Не выключаю.'; return }
    } else {
        Write-Info "Сейчас: $(if ($on) { "включена не вся: действует правил $on из $($r.Count)" } else { "выключена$(Get-PauseText 'StopPause')" })"
        if ($ans -eq 'n') { return }
        if ($ans -ne 'y' -and -not $min) {
            $min = "$(Read-Host '  Enter - включить, число - оставить выключенной ещё на столько минут, 0 - пока не включишь сам, n - не менять')".Trim()
            if ($min -match '^(n|no|т|нет)$') { return }
        }
        if (-not $min -or $min -match '^(y|yes|н|д|да)$') { [void](Enable-StopRules); return }
        $m = Read-Minutes '  На сколько минут? (Enter - 30, 0 - пока не включишь сам, n - не менять)' $min -Zero
        if ($m -lt 0) { return }
    }
    if ($m) { Set-Pause 'StopPause' $m } else { Clear-Pause 'StopPause' 'off' }       # сначала срок: прервут - защита всё равно вернётся
    if ($on) { $r | Disable-NetFirewallRule }
    $left = @(Get-GroupRules $StopGroup | Where-Object { "$($_.Enabled)" -eq 'True' }).Count
    if ($left) { Write-Err "Выключились не все правила: ещё действует $left из $($r.Count). Повтори 2-7."; return }
    if (@(Get-NameRules).Count) { Remove-StopNames 'paused' }
    Set-WslRules $false
    Write-Warn "Защита ВЫКЛЮЧЕНА$(Get-PauseText 'StopPause') - сайты «только через VPN» открываются и без VPN. Включить: 2-7-y"
}
# Сколько минут. $Given - набрано прямо в меню (2-7-45). Enter - 30, -1 - отмена; -Zero: 0 тоже годится
function Read-Minutes ([string]$Prompt, [string]$Given, [switch]$Zero) {
    while ($true) {
        if ($Given) { $a = $Given; Write-Host "${Prompt}: $a   <- ответ из меню" } else { $a = "$(Read-Host $Prompt)".Trim() }
        if (-not $a) { return $PauseMinutes }
        if ($a -match '^(n|no|т|нет)$') { return -1 }
        if ($a -match '^\d{1,4}$' -and [int]$a -le 1440 -and ([int]$a -gt 0 -or $Zero)) { return [int]$a }
        Write-Host "  [X]  Не понял «$a». Нужно число минут от $(if ($Zero) { 0 } else { 1 }) до 1440 (сутки)." -ForegroundColor Red
        $Given = ''
    }
}
function Enable-StopRules {
    $r = @(Get-GroupRules $StopGroup)
    $r | Enable-NetFirewallRule
    $now = @(Get-GroupRules $StopGroup)
    $on = @($now | Where-Object { "$($_.Enabled)" -eq 'True' }).Count
    if ($on -ne $now.Count) { Write-Err "Включились не все правила: $on из $($now.Count). Повтори 2-7."; return $false }
    Set-WslRules $true
    Write-Ok 'Стоп-лист включён'
    if (Test-NamesPossible) { try { Update-StopNames } catch { Write-ErrDetail 'Имена сайтов стоп-листа' $_ } }
    # имена не закрылись (сетевые карты сейчас выключены): адреса уже закрыты, а за именами фоновое задание вернётся позже
    if (-not (Test-StopOnly) -and (Test-NamesPossible) -and (Test-NamesLost)) { Set-Pause 'StopPause' $WatchMinutes } else { Clear-Pause 'StopPause' }
    return $true
}
# ---------------- на время: защита возвращается сама ----------------
# Когда вернуть, записано в state.json: StopPause (2-7), DnsPause (7-2), VpnPause (vpn off 10). Возвращает задание «Конец паузы» в ту же минуту;
# запасные варианты - «Присмотр за VPN» (раз в 10 минут) и само окно
$PauseMinutes = 30
function Get-PauseEnd ([string]$Name) {
    $t = [datetime]::MinValue
    if ([datetime]::TryParseExact("$((Get-State).$Name)", 'yyyy-MM-dd HH:mm', [cultureinfo]::InvariantCulture, 'None', [ref]$t)) { return $t }
    return $null
}
function Get-PauseText ([string]$Name, [string]$Word = 'до') {
    $t = Get-PauseEnd $Name
    if ($t) { return " $Word $($t.ToString($(if ($t.Date -eq (Get-Date).Date) { 'HH:mm' } else { 'dd.MM HH:mm' })))" }
    return ''
}
function Test-PauseTask { return [bool]@($PauseTaskName, $WatchTaskName | Where-Object { Get-ScheduledTask -TaskPath $TaskPath -TaskName $_ -ErrorAction SilentlyContinue }).Count }
# -NoTask - только записать срок: вернёт «Присмотр», если работу прервут
function Set-Pause ([string]$Name, [int]$Minutes, [switch]$NoTask) {
    $end = (Get-Date).AddMinutes($Minutes)
    if ($end.Second) { $end = $end.AddSeconds(60 - $end.Second) }              # в state.json - с точностью до минуты
    Set-StateValue $Name $end.ToString('yyyy-MM-dd HH:mm', [cultureinfo]::InvariantCulture)
    if ($WatchTunnel -or $NoTask) { return }                                    # фоновое задание переставит себя последним
    Update-PauseTask
    Confirm-WatchTask
    if ($Name -ne 'VpnPause' -and -not (Test-PauseTask)) { Write-Warn 'Задание Планировщика не создалось, поэтому само вернётся, только если VPN-tools будет открыт.' }
}
function Clear-Pause ([string]$Name, [string]$Value = '') { Set-StateValue $Name $Value; if (-not $WatchTunnel) { Update-PauseTask } }      # фоновое задание убирает себя последним
# Задание на ближайший конец паузы. Пауз нет - задания тоже
function Update-PauseTask {
    $next = @(@('StopPause', 'DnsPause', 'VpnPause' | ForEach-Object { Get-PauseEnd $_ }) | Where-Object { $_ } | Sort-Object)[0]
    try {
        if (-not $next) {
            if (Get-ScheduledTask -TaskPath $TaskPath -TaskName $PauseTaskName -ErrorAction SilentlyContinue) { Unregister-ScheduledTask -TaskPath $TaskPath -TaskName $PauseTaskName -Confirm:$false -ErrorAction SilentlyContinue }
            return
        }
        if (@(Test-FolderSafe).Count) { return }
        # срок уже прошёл, а вернуть не вышло - не чаще раза в минуту
        $soon = (Get-Date).AddSeconds($(if ($WatchTunnel -and $next -le (Get-Date)) { 60 } else { 5 }))
        $at = $next.AddSeconds(1); if ($at -lt $soon) { $at = $soon }
        Register-OwnTask $PauseTaskName '-WatchTunnel' (New-OnceTrigger $at) 'возвращает то, что выключено на время: защиту, шифрованный DNS, VPN. Удаляется само.'
    } catch { Write-ErrDetail "Задание «$PauseTaskName»" $_ }
}
function Resume-Pauses {
    $now = Get-Date
    if (-not @('StopPause', 'DnsPause', 'VpnPause' | ForEach-Object { Get-PauseEnd $_ } | Where-Object { $_ -and $_ -le $now }).Count) { return }
    if (-not (Enter-ApplyLock 5)) { return }
    try {
        $a = Get-PauseEnd 'StopPause'; $b = Get-PauseEnd 'DnsPause'; $c = Get-PauseEnd 'VpnPause'          # пока ждали, могла вернуть другая копия
        if ($a -and $a -le $now) { Write-Head 'Время вышло: включаю стоп-лист'; if (@(Get-GroupRules $StopGroup).Count) { [void](Enable-StopRules) } else { Clear-Pause 'StopPause' } }
        if ($c -and $c -le $now) {                                           # раньше DNS: в варианте 3 он идёт через VPN
            if ((Test-StopOnly) -or (Test-TunnelRunning)) { Clear-Pause 'VpnPause' }
            else {
                Write-Head 'Время вышло: включаю VPN'
                if ((Connect-Tunnel $false) -eq 1) { Set-Pause 'VpnPause' $WatchMinutes; Write-Warn "VPN не включился. Попробую ещё раз$(Get-PauseText 'VpnPause' 'в')." }
            }
        }
        if ($b -and $b -le $now) { Write-Head 'Время вышло: возвращаю шифрованный DNS'; Resume-Dns }
    } finally { Exit-ApplyLock }
}

# =====================================================================
#   ИМЕНА СТОП-ЛИСТА: находятся только через VPN
# =====================================================================
# Таблица имён Windows (NRPT) отправляет запросы про эти имена на отдельные DNS ($NameDns). Они всегда в туннеле, а на
# сетевых картах закрыты брандмауэром. VPN нет или завис - имя сайта не находится, и открывать нечего, даже если адрес
# сайта сменился и его нет в списке. Остальные имена это не касается.
# Домены из зашифрованного списка (2-4-2) сюда не попадают: таблицу может прочитать любая программа
function Test-DnsName ([string]$n) { return ($n.Length -le 253 -and $n -match '^([a-z0-9_]([a-z0-9_-]*[a-z0-9_])?\.)+[a-z]([a-z0-9-]*[a-z0-9])$') }

# Само имя или его родители из набора: a.b.com -> a.b.com, b.com
function Get-ParentName ([string]$Name, $Set) {
    $n = $Name
    while ($n -match '\.') { if ($Set.Contains($n)) { return $n }; $n = $n.Substring($n.IndexOf('.') + 1) }
    return ''
}

# Имена сайтов по той же ссылке, что и адреса. Основные домены закрываются вместе с поддоменами, а у общих сервисов
# (google.com и т.п.) берутся только точные имена из списка
function Save-StopNames ([string]$Url) {
    $u = Get-IplistUrl $Url 'domains'
    if (-not $u) { [System.IO.File]::Delete($F.StopNames); return }
    try {
        $short = (Get-UrlText "$u&wildcard=1") | ConvertFrom-Json
        $full = $null
        $out = [ordered]@{}; $n = 0
        foreach ($p in $short.PSObject.Properties) {
            $list = New-Object 'System.Collections.Generic.HashSet[string]'
            foreach ($x in @($p.Value)) {
                $d = ConvertTo-HostName "$x"
                if (-not (Test-DnsName $d)) { continue }
                if ($SharedDomains -notcontains $d) { [void]$list.Add($d); continue }
                if ($null -eq $full) { $full = (Get-UrlText $u) | ConvertFrom-Json }
                foreach ($e in @($full.($p.Name) | ForEach-Object { ConvertTo-HostName "$_" } | Where-Object { $_ -like "*.$d" -and (Test-DnsName $_) } | Select-Object -First 200)) { [void]$list.Add($e) }
            }
            if ($list.Count) { $out[$p.Name] = @($list); $n += $list.Count }
        }
        if (-not $n) { throw 'в ответе нет ни одного имени' }
        [System.IO.File]::WriteAllText($F.StopNames, ([pscustomobject]$out | ConvertTo-Json -Depth 4), $Utf8NoBom)
        Write-Note "Имена сайтов стоп-листа скачаны: $n"
    } catch {
        Write-Warn "Имена сайтов стоп-листа не скачались$(if (Test-Path $F.StopNames) { ' - остаются прежние' })"
        Write-Log 'DETAIL' "Имена сайтов: $($_.Exception.Message)"
    }
}

# Есть ли откуда взять имена
function Test-NamesPossible { return ((Test-Path $F.StopNames) -or [bool](Get-IplistUrl (Get-ListUrl $F.StopUrl) 'domains') -or @(Read-TextLines $F.StopDomains).Count -gt 0) }

# Какие имена закрывать. $Sites - только эти источники (после удаления правила в 2-8), пусто - все.
# Shared - точные имена общих сервисов, Inside - исключения, которые целиком не исключить
function Get-StopNames ([string[]]$Sites) {
    $r = [pscustomobject]@{ Names = @(); Shared = @(); Inside = @() }
    $set = New-Object 'System.Collections.Generic.HashSet[string]'
    if (Test-Path $F.StopNames) {
        $j = $null
        try { $j = Get-Content $F.StopNames -Raw -Encoding UTF8 | ConvertFrom-Json } catch { Write-Log 'DETAIL' "stop-names.json: $($_.Exception.Message)" }
        if ($j) {
            # вернули прошлый список (7-8): имена сайтов, которых в нём нет, не берём
            $inList = @(if (Test-Path $F.StopList) { Read-ListFile $F.StopList | Where-Object { $_.Group -ne 'amnezia' } | ForEach-Object { $_.Name } })
            $whole = $Sites -contains [IO.Path]::GetFileNameWithoutExtension($F.StopList)      # список без названий сайтов - одно правило на всех
            foreach ($p in $j.PSObject.Properties) {
                if (($Sites.Count -and -not $whole -and $Sites -notcontains $p.Name) -or ($inList.Count -and $inList -notcontains $p.Name)) { continue }
                foreach ($x in @($p.Value)) { if (Test-DnsName "$x") { [void]$set.Add("$x") } }
            }
        }
    }
    if (-not $Sites.Count -or $Sites -contains 'домены и IP') {
        foreach ($x in @(Read-TextLines $F.StopDomains | ForEach-Object { ConvertTo-HostName $_ })) { if (Test-DnsName $x) { [void]$set.Add($x) } }
    }
    if (-not $Sites.Count -and (Test-Path $F.StopList)) {        # список с другого сайта: домены бывают прямо в нём
        foreach ($s in @(Read-ListFile $F.StopList)) { foreach ($x in $s.Raw) { $d = "$x".ToLowerInvariant(); if (Test-DnsName $d) { [void]$set.Add($d) } } }
    }
    # исключения (2-6) и имя VPN-сервера: его надо уметь найти и без VPN
    $skip = New-Object 'System.Collections.Generic.HashSet[string]'
    foreach ($x in @(Read-TextLines $F.StopExclude)) { if (-not (Get-EntryFamily $x)) { $d = ConvertTo-HostName $x; if (Test-DnsName $d) { [void]$skip.Add($d) } } }
    $srv = if (Test-Path $F.Base) { "$((Read-AwgConf $F.Base).EpHost)".ToLowerInvariant() } else { '' }
    $names = @($set | Where-Object { -not (Get-ParentName $_ $skip) -and -not ($srv -and ($srv -eq $_ -or $srv.EndsWith(".$_"))) })
    $left = New-Object 'System.Collections.Generic.HashSet[string]'
    foreach ($n in $names) { [void]$left.Add($n) }
    $r.Inside = @($skip | ForEach-Object { $p = Get-ParentName $_ $left; if ($p) { "$_ (входит в $p)" } })
    # поддомен закрытого домена отдельно не нужен
    $r.Names = @($names | Where-Object { -not (Get-ParentName ($_.Substring($_.IndexOf('.') + 1)) $left) } | Sort-Object)
    $r.Shared = @($r.Names | Where-Object { $n = $_; @($SharedDomains | Where-Object { $n -eq $_ -or $n.EndsWith(".$_") }).Count })
    return $r
}

function Get-NameRules { return @(Get-DnsClientNrptRule -ErrorAction SilentlyContinue | Where-Object { "$($_.Comment)" -eq $NameMark }) }
function Get-NameFwRule { return @(Get-GroupRules $SysGroup | Where-Object { $_.DisplayName -eq $RuleNames }) }
# Закрыто ли имя сайта (или его родитель) прямо сейчас
function Test-StopName ([string]$Name) {
    $set = New-Object 'System.Collections.Generic.HashSet[string]'
    foreach ($r in (Get-NameRules)) { foreach ($n in @($r.Namespace)) { [void]$set.Add("$n".TrimStart('.').ToLowerInvariant()) } }
    return [bool](Get-ParentName $Name $set)
}
# DNS для имён стоп-листа. Стоит на адаптере - не подходит: его пришлось бы закрыть
function Get-NameServers {
    $used = @(foreach ($a in (Get-PhysicalAdapters)) { (Get-DnsClientServerAddress -InterfaceAlias $a -AddressFamily IPv4 -ErrorAction SilentlyContinue).ServerAddresses })
    return @($NameDns | Where-Object { $used -notcontains $_.Ip } | ForEach-Object { $_.Ip })
}

# Добавить DNS в список Windows «знает DoH». Чего там не было - запомнить: полный сброс уберёт
function Add-DohTemplates ($List) {
    foreach ($d in $List) {
        try {
            $was = Get-DnsClientDohServerAddress -ServerAddress $d.Ip -ErrorAction SilentlyContinue | Select-Object -First 1
            if ($was) {
                # как было до скрипта: вернут 4-2-1 и полный сброс
                $saved = @(Get-StateList 'DohWas' | Where-Object { $_.Ip })
                if (@($saved | ForEach-Object { $_.Ip }) -notcontains $d.Ip -and @(Get-StateList 'DohAdded') -notcontains $d.Ip) {
                    Set-StateValue 'DohWas' @($saved + [pscustomobject]@{ Ip = $d.Ip; Tpl = $(if ($was.DohTemplate) { "$($was.DohTemplate)" } else { $d.Tpl }); Fallback = [bool]$was.AllowFallbackToUdp; Auto = [bool]$was.AutoUpgrade })
                }
                Set-DnsClientDohServerAddress -ServerAddress $d.Ip -DohTemplate $d.Tpl -AllowFallbackToUdp $false -AutoUpgrade $true -ErrorAction Stop | Out-Null
            } else {
                Add-DnsClientDohServerAddress -ServerAddress $d.Ip -DohTemplate $d.Tpl -AllowFallbackToUdp $false -AutoUpgrade $true -ErrorAction Stop | Out-Null
                Set-StateValue 'DohAdded' @(@(Get-StateList 'DohAdded') + $d.Ip | Select-Object -Unique)
            }
        } catch { Write-ErrDetail "DoH $($d.Ip)" $_ }
    }
}

# Снять защиту имён: сначала записи таблицы, потом запрет - иначе имена не находились бы совсем
function Remove-StopNames ([string]$State) {
    $had = @(Get-NameRules).Count
    Get-NameRules | ForEach-Object { try { $_ | Remove-DnsClientNrptRule -Force -ErrorAction Stop } catch { Write-ErrDetail 'Таблица имён Windows' $_ } }
    Get-NameFwRule | Remove-NetFirewallRule -ErrorAction SilentlyContinue
    if ($had) { Clear-DnsClientCache; Write-Log 'INFO' "Имена сайтов стоп-листа: защита снята ($State)" }
    Set-StateValue 'NamesReal' $State
    Set-StateValue 'NamesSig' ''
    Set-StateValue 'NamesCount' 0
}
function Remove-NamesProbe { Get-NetFirewallRule -DisplayName $RuleNamesProbe -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue }

# Проверка делом. На пару секунд закрыть DNS для имён стоп-листа совсем (VPN это не трогает): проверочное имя должно
# перестать находиться, а обычное - нет. Потом открыть: с VPN проверочное имя должно найтись.
# ok; bad - имя находится в обход; dead - с VPN не находится; unknown - нет интернета, судить не по чему
function Test-StopNamesReal {
    if (-not (Enter-ApplyLock (Get-LockWait))) { return 'unknown' }
    $alive = Test-TunnelAlive
    try {
        Remove-NamesProbe
        # без VPN эти DNS и так закрыты постоянным правилом - проверяется оно
        if ($alive) { New-NetFirewallRule -DisplayName $RuleNamesProbe -Group $SysGroup -Direction Outbound -Action Block -Profile Any `
            -RemoteAddress @($NameDns | ForEach-Object { $_.Ip }) -Description 'Проверка VPN-tools, удаляется сразу' -ErrorAction Stop | Out-Null }
        $leak = $true; $ctl = $false
        for ($i = 0; $i -lt 4 -and $leak; $i++) {                  # старое соединение с DNS закрывается не сразу
            Start-Sleep -Milliseconds 700
            Clear-DnsClientCache
            $leak = @(Resolve-A $NameProbe).Count -gt 0
        }
        $ctl = @(Resolve-A $NameControl).Count -gt 0
    } catch { Write-Log 'DETAIL' "Проверка имён: $($_.Exception.Message)"; return 'unknown' }
    finally { Remove-NamesProbe; Clear-DnsClientCache; Exit-ApplyLock }
    if ($leak) { return 'bad' }
    if (-not $alive) { if ($ctl) { return 'ok' } else { return 'unknown' } }
    for ($i = 0; $i -lt 4; $i++) {
        if (@(Resolve-A $NameProbe).Count) { if ($ctl) { return 'ok' } else { return 'unknown' } }
        Start-Sleep -Seconds 1
        Clear-DnsClientCache
    }
    if ($ctl) { return 'dead' } else { return 'unknown' }
}

# Поставить имена стоп-листа в таблицу Windows и проверить делом. Не вышло - снять: сайты остаются закрыты по адресам
function Update-StopNames ([string[]]$Sites) {
    if (Test-StopOnly) {
        if (@(Get-NameRules).Count) { Remove-StopNames 'off' }
        return
    }
    $n = Get-StopNames $Sites
    if (-not $n.Names.Count) { Remove-StopNames 'none'; Write-Info 'Имён для стоп-листа нет - сайты закрыты по адресам'; return }
    if ($n.Names.Count -gt $NamesMax) { Remove-StopNames 'none'; Write-Warn "Имён в стоп-листе слишком много ($($n.Names.Count)) - сайты закрыты только по адресам"; return }
    $st = Get-State
    if (-not (Test-TunnelAlive) -and "$($st.NamesReal)" -notin 'ok', 'paused') {        # paused - до паузы уже проверено
        Set-StateValue 'NamesReal' 'later'
        Write-Warn 'VPN выключен: имена сайтов стоп-листа закрою, когда применишь при включённом VPN (2-9-y). Пока сайты закрыты по адресам.'
        return
    }
    $phys = @(Get-PhysicalAdapters)
    $srv = @(Get-NameServers)
    if (-not $phys.Count) { return }
    if (-not $srv.Count) { Remove-StopNames 'none'; Write-Warn "DNS для имён стоп-листа ($(@($NameDns | ForEach-Object { $_.Ip }) -join ', ')) стоят на адаптере - закрыты только адреса"; return }
    if (-not (Enter-ApplyLock (Get-LockWait))) { Write-Err $LockBusyText; return }
    $sig = "$($n.Names -join ' ')|$($srv -join ' ')"
    try {
        $old = @(Get-NameRules)
        Add-DohTemplates @($NameDns | Where-Object { $srv -contains $_.Ip })
        $fw = @(Get-NameFwRule)
        New-NetFirewallRule -DisplayName $RuleNames -Group $SysGroup -Direction Outbound -Action Block -Profile Any -InterfaceAlias $phys `
            -RemoteAddress $srv -Description 'DNS для имён стоп-листа - только через VPN' -ErrorAction Stop | Out-Null
        $fw | Remove-NetFirewallRule -ErrorAction SilentlyContinue
        if (-not $old.Count -or "$($st.NamesSig)" -ne $sig) {
            # сначала убрать старые: две записи на одно имя Windows может не принять. Адреса всё это время закрыты
            foreach ($r in $old) { $r | Remove-DnsClientNrptRule -Force -ErrorAction Stop }
            $all = @($NameProbe) + $n.Names
            for ($i = 0; $i -lt $all.Count; $i += $NamesPerRule) {
                $part = @($all[$i..([math]::Min($i + $NamesPerRule, $all.Count) - 1)] | ForEach-Object { $_; ".$_" })
                Add-DnsClientNrptRule -Namespace $part -NameServers $srv -Comment $NameMark -DisplayName "$NameMark $([int][math]::Floor($i / $NamesPerRule) + 1)" -ErrorAction Stop | Out-Null
            }
        }
    } catch {
        Write-ErrDetail 'Имена сайтов стоп-листа' $_
        Exit-ApplyLock
        Remove-StopNames 'error'
        Write-Warn 'Имена сайтов без VPN находятся, как раньше. Сайты закрыты по адресам.'
        return
    }
    Exit-ApplyLock
    Clear-DnsClientCache
    $r = if (Test-FirewallBad) { 'firewall' } else { Test-StopNamesReal }
    Write-Log 'INFO' "Проверка имён стоп-листа: $r; имён $($n.Names.Count), DNS $($srv -join ', ')"
    if ($r -in 'bad', 'dead', 'firewall') {
        Remove-StopNames $r
        Write-Warn $(switch ($r) {
            'bad'  { 'Имена сайтов стоп-листа закрыть не вышло: Windows находит их в обход (обычно мешает групповая политика). Сайты закрыты только по адресам.' }
            'dead' { 'DNS для имён стоп-листа не ответил через VPN, поэтому имена не закрываю. Сайты закрыты по адресам. Повторить: 2-9-y.' }
            default { 'Имена сайтов не закрыты: правила брандмауэра Windows не действуют (причину покажет 2).' }
        })
        if ($Auto) { Add-AutoProblem 'warn' 'имена сайтов стоп-листа не закрыты, только адреса' }
        return
    }
    Set-StateValue 'NamesReal' $(if ($r -eq 'ok') { 'ok' } else { "$($st.NamesReal)" -replace '^(paused)?$', 'later' })
    Set-StateValue 'NamesCount' $n.Names.Count
    Set-StateValue 'NamesSig' $sig
    if ($r -eq 'ok') { Write-Ok "Имена сайтов стоп-листа: $($n.Names.Count), без VPN не находятся - проверено делом" }
    else { Write-Warn "Имена сайтов стоп-листа закрыты ($($n.Names.Count)), но проверить это сейчас не вышло: DNS не отвечает" }
    if ($n.Shared.Count) { Write-Info "Среди них имена общих сервисов: $(($n.Shared | Select-Object -First 6) -join ', ')$(if ($n.Shared.Count -gt 6) { " и ещё $($n.Shared.Count - 6)" }). Без VPN они не найдутся и у других сайтов. Лишние впиши в 2-6." }
    if ($n.Inside.Count) { Write-Warn "Исключения не сработали: $($n.Inside -join ', '). Исключить можно только домен целиком." }
    $sec = @((Get-SecretDomains).Stop).Count
    if ($sec) { Write-Info "Домены из 2-4-2 ($sec) закрыты только по адресам: таблицу имён Windows может прочитать любая программа." }
}

# =====================================================================
#   ТУННЕЛЬ: конфиг AmneziaWG
# =====================================================================
function Split-Endpoint ([string]$ep) {
    if ($ep -match '^\[(.+)\]:(\d+)$') { return @($Matches[1], [int]$Matches[2]) }
    if ($ep -match '^(.+):(\d+)$')     { return @($Matches[1], [int]$Matches[2]) }
    return @($null, 0)
}

function Read-AwgConf ([string]$Path) {
    $lines = [System.IO.File]::ReadAllLines($Path)
    $section = ''; $peers = 0; $iface = $false; $ep = $null; $hasKey = $false; $priv = ''; $pub = ''
    $allowed = New-Object System.Collections.Generic.List[string]
    foreach ($raw in $lines) {
        $line = $raw -replace '\s*#.*$', ''                 # AmneziaWG принимает комментарии, в том числе «[Peer] # имя»
        if ($line -match '^\s*\[(\w+)\]\s*$') {
            $section = $Matches[1].ToLower()
            if ($section -eq 'peer') { $peers++ }
            if ($section -eq 'interface') { $iface = $true }
            continue
        }
        if ($line -match '^\s*([A-Za-z0-9]+)\s*=\s*(.*?)\s*$') {
            $k = $Matches[1].ToLower(); $v = $Matches[2]
            if ($section -eq 'interface' -and $k -eq 'privatekey') { $hasKey = $true; $priv = $v }
            if ($section -eq 'peer' -and $k -eq 'publickey') { $pub = $v }
            if ($section -eq 'peer' -and $k -eq 'endpoint') { $ep = $v }
            if ($section -eq 'peer' -and $k -eq 'allowedips') {
                foreach ($a in ($v -split ',')) { if ($a.Trim()) { $allowed.Add($a.Trim()) } }
            }
        }
    }
    $hp = Split-Endpoint "$ep"
    return [pscustomobject]@{
        Lines = $lines; Peers = $peers; HasInterface = $iface; HasKey = $hasKey
        Endpoint = $ep; EpHost = $hp[0]; EpPort = $hp[1]; Allowed = $allowed.ToArray()
        Id = "$priv|$pub"          # чьи это ключи; только для сравнения - не выводить и не писать в журнал
    }
}

# Файл подключения, из которого собран рабочий конфиг: с теми же ключами. Сначала прежний (base-good.conf):
# пока он есть, рабочий конфиг собран из него, а у нового при тех же ключах может быть другой адрес сервера
function Get-BaseForConf ($Conf) {
    foreach ($p in @($F.BaseGood, $F.Base)) {
        if (-not (Test-Path $p)) { continue }
        $b = Read-AwgConf $p
        if ($b.Id -ceq $Conf.Id) { return $b }
    }
    return $null
}

# Импортированный конфиг ещё ни разу не подключился
function Test-BasePending { return (Test-Path $F.BaseGood) }

# Сервер ответил: новый конфиг принят, прежний остаётся последней копией
function Confirm-BaseConf {
    if (-not (Test-BasePending)) { return }
    Move-Item $F.BaseGood $F.BaseOld -Force
    Write-Ok 'Импортированный конфиг подключился и принят (прежний сохранён: data\secure\base-old.conf)'
}
# Сервер не ответил: вернуть прежний файл подключения, новый не терять
function Restore-BaseConf {
    if (-not (Test-BasePending)) { return }
    Copy-Item $F.Base $F.BaseFailed -Force
    Move-Item $F.BaseGood $F.Base -Force
    Write-Warn 'Импортированный конфиг не подключился - вернул прежний файл подключения.'
    Write-Info "Новый не потерян. Попробовать его ещё раз: 4-1, путь $($F.BaseFailed)"
}

# Собрать текст конфига: убрать DNS, заменить AllowedIPs и Endpoint, остальное - как есть
function Build-AwgText ($Lines, [string[]]$Allowed, [string]$EndpointValue, [switch]$KeepAllowed) {
    $out = New-Object System.Collections.Generic.List[string]
    $section = ''
    foreach ($line in $Lines) {
        if ($line -match '^\s*\[(\w+)\]\s*(#.*)?$') {
            $section = $Matches[1].ToLower()
            $out.Add($line)
            if ($section -eq 'peer' -and -not $KeepAllowed) {
                for ($i = 0; $i -lt $Allowed.Count; $i += $AllowedPerLine) {
                    $chunk = $Allowed[$i..([math]::Min($i + $AllowedPerLine, $Allowed.Count) - 1)]
                    $out.Add('AllowedIPs = ' + ($chunk -join ', '))
                }
            }
            continue
        }
        if ($line -match '^\s*([A-Za-z0-9]+)\s*=') {
            $k = $Matches[1].ToLower()
            if ($section -eq 'interface' -and $k -eq 'dns') { continue }
            if ($section -eq 'peer' -and $k -eq 'allowedips' -and -not $KeepAllowed) { continue }
            if ($section -eq 'peer' -and $k -eq 'endpoint' -and $EndpointValue) { $out.Add("Endpoint = $EndpointValue"); continue }
        }
        $out.Add($line)
    }
    return (($out -join "`r`n") + "`r`n")
}

# =====================================================================
#   ТУННЕЛЬ: служба и состояние
# =====================================================================
function Get-TunnelService { return (Get-Service -Name $TunnelService -ErrorAction SilentlyContinue) }

# Состояние через UAPI-канал службы: время рукопожатия, трафик, адрес сервера
function Get-AwgStatus { return (Get-Snap 'туннель' { Read-LiveStatus }) }
function Test-FreshHandshake ($St) { return [bool]($St.Up -and $null -ne $St.HandshakeAge -and $St.HandshakeAge -lt $HandshakeMaxAge) }
# Без трафика рукопожатие стареет, хотя сервер на месте (ПК простаивал или только проснулся). Поэтому, прежде чем сказать
# «связи нет», скрипт отправляет в туннель один запрос и спрашивает службу ещё раз. Не чаще раза в 20 с
$script:WokeAt = [datetime]::MinValue
function Read-LiveStatus {
    $st = Read-AwgStatus
    if (-not $st.Up -or (Test-FreshHandshake $st) -or ((Get-Date) - $script:WokeAt).TotalSeconds -lt 20) { return $st }
    $script:WokeAt = Get-Date
    [void](Test-Tcp $DnsMain[0] 443 1500)
    for ($i = 0; $i -lt 6; $i++) {
        $st = Read-AwgStatus
        if (Test-FreshHandshake $st) { break }
        Start-Sleep -Milliseconds 300
    }
    return $st
}
function Read-AwgStatus {
    $res = [pscustomobject]@{ Running = $false; Up = $false; HandshakeAge = $null; Rx = [int64]0; Tx = [int64]0; Endpoint = $null }
    $svc = Get-TunnelService
    if (-not $svc -or $svc.Status -ne 'Running') { return $res }
    $res.Running = $true
    $pipe = $null
    try {
        # асинхронно: зависшая служба не должна повесить скрипт (на всё - 4 с). Ответ читается большими кусками:
        # в нём тысячи строк allowed_ip, построчно это долго
        $sw = [System.Diagnostics.Stopwatch]::StartNew()
        $pipe = New-Object System.IO.Pipes.NamedPipeClientStream('.', "ProtectedPrefix\Administrators\AmneziaWG\$TunnelName", [System.IO.Pipes.PipeDirection]::InOut, [System.IO.Pipes.PipeOptions]::Asynchronous)
        $pipe.Connect(1500)
        $bytes = [Text.Encoding]::ASCII.GetBytes("get=1`n`n")
        if (-not $pipe.WriteAsync($bytes, 0, $bytes.Length).Wait(1500)) { throw 'служба не принимает запрос' }
        $res.Up = $true
        $buf = New-Object byte[] 65536
        $all = New-Object System.IO.MemoryStream
        $tail = ''
        while ($true) {
            $task = $pipe.ReadAsync($buf, 0, $buf.Length)
            if (-not $task.Wait([int][math]::Max(1, 4000 - $sw.ElapsedMilliseconds))) { throw 'служба не ответила за 4 с' }
            $n = $task.Result
            if ($n -le 0) { break }
            $all.Write($buf, 0, $n)
            $tail = "$tail$([Text.Encoding]::ASCII.GetString($buf, [math]::Max(0, $n - 2), [math]::Min(2, $n)))"
            if ($tail.EndsWith("`n`n")) { break }                    # пустая строка - конец ответа
        }
        # в ответе есть и ключи: наружу берутся только четыре поля
        foreach ($m in [regex]::Matches([Text.Encoding]::ASCII.GetString($all.ToArray()), '(?m)^(last_handshake_time_sec|rx_bytes|tx_bytes|endpoint)=([^\r\n]*)')) {
            $v = $m.Groups[2].Value
            switch ($m.Groups[1].Value) {
                'last_handshake_time_sec' { if ([int64]$v -gt 0) { $res.HandshakeAge = [int]([DateTimeOffset]::UtcNow.ToUnixTimeSeconds() - [int64]$v) } }
                'rx_bytes' { $res.Rx = [int64]$v }
                'tx_bytes' { $res.Tx = [int64]$v }
                'endpoint' { $res.Endpoint = $v }
            }
        }
    } catch { Write-Log 'DETAIL' "Состояние туннеля: $($_.Exception.Message)" } finally { if ($pipe) { $pipe.Dispose() } }
    return $res
}

# Работает ли служба туннеля. Сама служба может остаться и остановленной (её остановили не из VPN-tools)
function Test-TunnelRunning { return ("$((Get-TunnelService).Status)" -in 'Running', 'StartPending', 'ContinuePending') }

function Test-TunnelAlive {
    $st = Get-AwgStatus
    return (Test-FreshHandshake $st)
}

# Запустить amneziawg.exe и подождать, но не вечно: при ошибке она показывает окно, а запущена скрыто. -1 = не дождались
function Invoke-Awg ([string[]]$Arguments) {
    $sec = [math]::Max(5, (Get-WaitSec $AwgTimeoutSec))
    $p = Start-Process -FilePath $AwgExe -ArgumentList $Arguments -PassThru -WindowStyle Hidden -ErrorAction Stop
    [void]$p.Handle                                      # без этого PowerShell 5.1 не отдаёт код выхода
    if (-not $p.WaitForExit($sec * 1000)) {
        try { $p.Kill(); [void]$p.WaitForExit(3000) } catch { Write-Log 'DETAIL' "Завершение amneziawg.exe: $($_.Exception.Message)" }
        Write-Warn "amneziawg.exe не закончила работу за $sec с - завершаю её"
        return -1
    }
    return $p.ExitCode
}

# Windows пометила службу на удаление, но её что-то держит (обычно окно «Службы»)
function Test-TunnelDeletePending { return ((Get-RegValue "HKLM:\SYSTEM\CurrentControlSet\Services\$TunnelService" 'DeleteFlag') -eq 1) }

# Служба туннеля создаётся один раз. Выключить VPN - остановить её, перезапустить - остановить, заменить конфиг, запустить.
# Раньше она каждый раз удалялась, а Windows не удаляет службу, пока её держит открытой хоть одна программа: VPN не
# включался до перезагрузки. Служба читает конфиг при запуске, поэтому удалять её незачем.
# Конфиг, с которым создана служба: в строке запуска «amneziawg.exe /tunnelservice путь»
function Test-TunnelServicePath ([string]$ConfPath) {
    $cmd = "$(Get-RegValue "HKLM:\SYSTEM\CurrentControlSet\Services\$TunnelService" 'ImagePath')".ToLowerInvariant()
    $want = $ConfPath.ToLowerInvariant()
    return ($cmd -and $want -and ($cmd.EndsWith($want) -or $cmd.EndsWith("$want`"")))
}
# Остановить и дождаться. Зависла - завершить процесс. $true - остановлена или её нет
function Stop-TunnelSvc ([int]$Sec = 15) {
    $s = Get-TunnelService
    if (-not $s -or "$($s.Status)" -eq 'Stopped') { return $true }
    if ("$($s.Status)" -ne 'StopPending') { try { $s.Stop() } catch { Write-Log 'DETAIL' "Остановка службы туннеля: $($_.Exception.Message)" } }
    $n = [math]::Max(6, 4 * (Get-WaitSec $Sec))
    for ($i = 0; $i -lt $n; $i++) {
        if ("$((Get-TunnelService).Status)" -in '', 'Stopped') { return $true }
        Start-Sleep -Milliseconds 250
    }
    $id = 0
    try { $id = [int](Get-CimInstance -ClassName Win32_Service -Filter "Name='$TunnelService'" -ErrorAction Stop).ProcessId } catch { Write-Log 'DETAIL' "Процесс туннеля: $($_.Exception.Message)" }
    if ($id) {
        Write-Log 'WARN' "Служба туннеля не остановилась за $Sec с - завершаю её процесс"
        Stop-Process -Id $id -Force -ErrorAction SilentlyContinue
        for ($i = 0; $i -lt 12; $i++) { if ("$((Get-TunnelService).Status)" -in '', 'Stopped') { return $true }; Start-Sleep -Milliseconds 250 }
    }
    return $false
}
function Start-TunnelSvc { try { (Get-TunnelService).Start(); return $true } catch { Write-Log 'DETAIL' "Запуск службы туннеля: $($_.Exception.Message)"; return $false } }
# Включать ли VPN вместе с Windows. Не «отключена»: отключённую службу AmneziaWG удаляет сама
function Set-TunnelAuto ([bool]$On) {
    try { Set-Service -Name $TunnelService -StartupType $(if ($On) { 'Automatic' } else { 'Manual' }) -ErrorAction Stop } catch { Write-Log 'DETAIL' "Запуск VPN вместе с Windows: $($_.Exception.Message)" }
}
# VPN оставили включённым: служба есть и запускается вместе с Windows
function Test-TunnelWanted { $s = Get-TunnelService; return ($s -and "$($s.StartType)" -ne 'Manual') }

# Выключить VPN. Служба остаётся, но сама не запустится. -Keep - выключить на время: после перезагрузки ПК VPN включится, как обычно
function Stop-Tunnel ([switch]$Keep) {
    if (-not (Get-TunnelService)) { return $true }
    if (-not (Stop-TunnelSvc)) { Write-Warn 'VPN не выключился: служба туннеля не останавливается. Повтори vpn; не помогло - перезагрузи ПК.'; return $false }
    if (-not $Keep -and -not (Test-TunnelDeletePending)) { Set-TunnelAuto $false }
    Write-Log 'INFO' 'Служба туннеля остановлена'
    return $true
}
# Удалить службу совсем: сброс, смена режима, другой путь к конфигу
function Remove-Tunnel {
    if (-not (Get-TunnelService)) { return $true }
    if (-not (Test-TunnelDeletePending)) {
        [void](Stop-TunnelSvc)
        $code = Invoke-Awg @('/uninstalltunnelservice', $TunnelName)
        Write-Log 'DETAIL' "amneziawg /uninstalltunnelservice: код $code"
    }
    return (Clear-DeletePending)
}
function Wait-TunnelGone ([int]$Sec) {
    $n = [math]::Max(4, 2 * (Get-WaitSec $Sec))
    for ($i = 0; $i -lt $n; $i++) {
        if (-not (Get-TunnelService)) { Write-Log 'INFO' 'Служба туннеля удалена'; return $true }
        Start-Sleep -Milliseconds 500
    }
    return (-not (Get-TunnelService))
}
# Служба помечена на удаление, но её кто-то держит. Дождаться; не ушла - закрыть программу AmneziaWG и ждать ещё
function Clear-DeletePending {
    if (Wait-TunnelGone 5) { return $true }
    if (Stop-AwgManager) {
        Write-Info 'Старую службу VPN держит другая программа. Закрываю окно AmneziaWG и жду ещё...'
        if (Wait-TunnelGone 8) { return $true }
    }
    Write-Warn 'Windows не может удалить старую службу VPN: её держит открытой другая программа. Пока она не отпустит, VPN не включить.'
    $who = @(foreach ($p in $HolderNames.Keys) { if (@(Get-Process -Name $p -ErrorAction SilentlyContinue).Count) { $HolderNames[$p] } }) | Select-Object -Unique
    if ($who) { Write-Info "Сейчас открыто: $($who -join ', '). Закрой и повтори vpn. Не помогло - перезагрузи ПК, потом vpn." }
    else { Write-Info 'Какая именно - не видно. Перезагрузи ПК, потом vpn: списки и настройки останутся.' }
    return $false
}
$HolderNames = [ordered]@{ mmc = 'окно «Службы» или другая консоль управления'; Taskmgr = 'Диспетчер задач'; procexp64 = 'Process Explorer'; procexp = 'Process Explorer'; SystemInformer = 'System Informer'; ProcessHacker = 'Process Hacker'; ServerManager = 'Диспетчер серверов' }
# Остановить программу AmneziaWG: окно и значок закроются, включённые туннели продолжат работать
function Stop-AwgManager {
    $m = Get-Service -Name 'AmneziaWGManager' -ErrorAction SilentlyContinue
    if (-not $m -or "$($m.Status)" -ne 'Running') { return $false }
    try { $m.Stop() } catch { Write-Log 'DETAIL' "Остановка AmneziaWG: $($_.Exception.Message)"; return $false }
    for ($i = 0; $i -lt 20; $i++) { $m.Refresh(); if ("$($m.Status)" -eq 'Stopped') { return $true }; Start-Sleep -Milliseconds 250 }
    return $false
}
# AmneziaWG следит за туннелем, только если его служба создана заново. После запуска прежней службы её окно и значок
# показывали бы «выключен»: перезапустить программу, чтобы она увидела туннель. Сами туннели это не трогает
function Update-AwgWindow {
    if (-not (Stop-AwgManager)) { return }
    try { (Get-Service -Name 'AmneziaWGManager' -ErrorAction Stop).Start() } catch { Write-Log 'DETAIL' "Перезапуск AmneziaWG: $($_.Exception.Message)" }
}

# Удалить файл из хранилища AmneziaWG. Не Remove-Item -Force: та сначала меняет атрибуты, а у администраторов
# на .conf.dpapi есть право только удалить - и файл остаётся. $true - файла нет
function Remove-StoreFile ([string]$Path) {
    if (-not (Test-Path $Path)) { return $true }
    try { [System.IO.File]::Delete($Path) } catch { Write-Log 'DETAIL' "Не удалён $(Split-Path $Path -Leaf): $($_.Exception.Message)" }
    return (-not (Test-Path $Path))
}

# Служба-менеджер AmneziaWG существует, только пока запущена программа. Запускается ДО блокировки: это до 20 с
function Start-AwgManager {
    $mgr = Get-Service -Name 'AmneziaWGManager' -ErrorAction SilentlyContinue
    if (-not $mgr -and (Test-Path $AwgExe)) {
        # служба-менеджер существует, только пока запущена программа: запустить программу (создаст службу и значок в трее)
        Write-Log 'INFO' 'Службы AmneziaWGManager нет - запускаю программу AmneziaWG'
        try { Start-Process -FilePath $AwgExe -ErrorAction Stop } catch { Write-ErrDetail 'Запуск программы AmneziaWG' $_ }
        $n = 2 * (Get-WaitSec 10)
        for ($i = 0; $i -lt $n; $i++) {
            Start-Sleep -Milliseconds 500
            $mgr = Get-Service -Name 'AmneziaWGManager' -ErrorAction SilentlyContinue
            if ($mgr -and $mgr.Status -eq 'Running') { Write-Log 'INFO' 'Менеджер AmneziaWG запущен'; break }
        }
    }
    if ($mgr -and $mgr.Status -ne 'Running') {
        Write-Log 'INFO' 'Запускаю менеджер AmneziaWG (служба AmneziaWGManager)'
        try { $mgr.Start() } catch { Write-ErrDetail 'Запуск менеджера AmneziaWG' $_ }       # не Start-Service: та ждёт без предела
        $n = 2 * (Get-WaitSec 10)
        for ($i = 0; $i -lt $n; $i++) { $mgr.Refresh(); if ($mgr.Status -eq 'Running') { break }; Start-Sleep -Milliseconds 500 }
    }
    return $mgr
}

# Положить конфиг в хранилище AmneziaWG: её служба-менеджер шифрует его (.conf.dpapi),
# и туннель появляется в окне и в трее. Не вышло - вернуть $null (запуск из папки VPN-tools)
function Publish-ToAwgStore {
    $mgr = Start-AwgManager
    if (-not $mgr -or $mgr.Status -ne 'Running' -or -not (Test-Path $AwgStoreDir)) {
        Write-Log 'DETAIL' "Менеджер AmneziaWG недоступен ($(if ($mgr) { $mgr.Status } else { 'службы нет' })) - туннель запускается из папки VPN-tools (в окне AmneziaWG его не будет)"
        return $null
    }
    $dp = Join-Path $AwgStoreDir "$TunnelName.conf.dpapi"
    $plain = Join-Path $AwgStoreDir "$TunnelName.conf"
    if (-not (Remove-StoreFile $dp)) {       # поверх старого AmneziaWG новый не примет - не ждать впустую
        Write-Warn 'Прежний конфиг не удалился из хранилища AmneziaWG: туннель запускается из папки VPN-tools.'
        Write-Info 'В окне AmneziaWG остался СТАРЫЙ список - включай VPN только пунктом 1.'
        return $null
    }
    Copy-Item $F.Current $plain -Force
    $n = [math]::Max(4, 2 * (Get-WaitSec 10))
    for ($i = 0; $i -lt $n; $i++) {
        if ((Test-Path $dp) -and -not (Test-Path $plain)) { return $dp }
        Start-Sleep -Milliseconds 500
    }
    [void](Remove-StoreFile $plain)      # не оставлять ключ в открытом виде
    Write-Log 'DETAIL' 'AmneziaWG не принял конфиг в хранилище за 10 с - туннель запускается из папки VPN-tools'
    return $null
}

# Стоп-лист не должен закрывать сервер, к которому сейчас подключаемся: IP мог смениться после того, как правила
# создавались. Правила меняются на месте, без перерыва в защите остальных адресов
function Open-StopForServer {
    if (Test-StopOnly) { return }
    $ip = Get-ConfEndpointIp $F.Current
    if (-not $ip) { return }
    if (-not (Enter-ApplyLock (Get-LockWait))) { Write-Warn $LockBusyText; return }
    try {
        $cut = Get-V4Bounds $ip
        $n = 0
        foreach ($r in @(Get-NetFirewallRule -Group $StopGroup -ErrorAction SilentlyContinue)) {
            $old = @(($r | Get-NetFirewallAddressFilter).RemoteAddress)
            $hit = @($old | Where-Object { $b = Get-V4Bounds $_; $b -and $b.S -le $cut.S -and $b.E -ge $cut.S })
            if ($hit.Count -eq 0) { continue }
            $rest = Remove-ExcludedV4 $hit @($cut)
            $new = @($old | Where-Object { $hit -notcontains $_ }) + @($rest.ToArray())
            try {
                # пустой список адресов Windows понимает как «любой», поэтому такое правило удаляется
                if ($new.Count) { $r | Set-NetFirewallRule -RemoteAddress $new -ErrorAction Stop }
                else { $r | Remove-NetFirewallRule -ErrorAction Stop }
                $n++
            } catch { Write-ErrDetail "IP сервера не убран из правила «$($r.DisplayName)»" $_ }
        }
        if ($n) { Write-Ok "IP сервера $ip убран из стоп-листа (правил изменено: $n)" }
    } finally { Exit-ApplyLock }
}

# Причина неудачи Start-Tunnel: 'stuck' - старая служба не удалилась (новый туннель ставить нельзя), 'fail' - остальное
$script:StartFail = ''
# Пока служба перезапускается, в state.json стоит срок VpnPause. Прервут посередине (закроют окно, программа зависнет) - VPN не
# останется выключенным: через 5 минут аварийную блокировку снимет страховка, а VPN включит «Присмотр»
function Start-Tunnel {
    $was = "$((Get-State).VpnPause)"
    Set-Pause 'VpnPause' $GuardMinutes -NoTask
    $ok = Start-TunnelNow
    if ($ok -and $was) { Clear-Pause 'VpnPause' } else { Set-StateValue 'VpnPause' $(if ($ok) { '' } else { $was }) }
    return $ok
}
function Start-TunnelNow {
    $script:StartFail = 'fail'
    if (-not (Test-Path $AwgExe)) { Write-Err "Не найден AmneziaWG: $AwgExe"; return $false }
    if (-not (Test-Path $F.Current)) { Write-Err 'Нет собранного конфига туннеля'; return $false }
    $free = if ((Get-TunnelService) -and (Test-TunnelDeletePending)) { Clear-DeletePending } else { Stop-TunnelSvc }
    if (-not $free) { $script:StartFail = 'stuck'; Write-Err 'VPN не включаю: старая служба ещё занята'; return $false }
    try { Open-StopForServer } catch { Write-ErrDetail 'IP сервера в стоп-листе' $_ }
    $confPath = Publish-ToAwgStore
    if ($confPath) { Write-Log 'INFO' 'Туннель запускается из хранилища AmneziaWG (виден в окне и в трее)' } else { $confPath = $F.Current }
    if ((Get-TunnelService) -and (Test-TunnelServicePath $confPath)) {
        Set-TunnelAuto $true
        if ((Start-TunnelSvc) -and (Wait-TunnelUp)) { Update-AwgWindow; return $true }
        Write-Log 'WARN' 'Прежняя служба туннеля не запустилась - создаю её заново'
        [void](Stop-TunnelSvc)
    }
    # первый запуск, другой путь к конфигу или прежняя служба неисправна
    if (-not (Remove-Tunnel)) { $script:StartFail = 'stuck'; Write-Err 'VPN не включаю: старая служба ещё не удалена'; return $false }
    $code = Invoke-Awg @('/installtunnelservice', "`"$confPath`"")
    if ($code -gt 0) { Write-Warn "amneziawg.exe вернул код $code" }
    if (Wait-TunnelUp) { return $true }
    Write-Err 'Служба туннеля не запустилась'
    return $false
}
function Wait-TunnelUp {
    $n = [math]::Max(4, 2 * (Get-WaitSec 15))
    for ($i = 0; $i -lt $n; $i++) {
        $s = "$((Get-TunnelService).Status)"
        if ($s -eq 'Running') { $script:StartFail = ''; Add-ServerIpLog; return $true }
        if ($i -gt 3 -and $s -eq 'Stopped') { return $false }
        Start-Sleep -Milliseconds 500
    }
    return $false
}
# С какого времени VPN работает через этот адрес сервера: по записям видно, на каком адресе были обрывы (7-10)
function Add-ServerIpLog {
    $ip = Get-ConfEndpointIp $F.Current
    $log = @(Get-StateList 'ServerIps')
    if (-not $ip -or ($log.Count -and ($log[-1] -split ' ')[-1] -eq $ip)) { return }
    Set-StateValue 'ServerIps' @(@($log) + "$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss') $ip" | Select-Object -Last 60)
}

# Рукопожатие + маршрут к первому DoH через туннель + TCP 443 (любой из DoH) + DNS. Ждёт, пока появятся маршруты
function Test-TunnelHealthy ([int]$WaitSec = 60) {
    $targets = @($DnsMain)
    $hs = $false; $via = $false; $tcpWho = $null; $route = $null
    $deadline = (Get-Date).AddSeconds((Get-WaitSec $WaitSec))      # под аварийной блокировкой - не дольше общего предела
    do {
        $tcpWho = $null
        foreach ($t in $targets) { if (Test-Tcp $t 443 2000) { $tcpWho = $t; break } }   # трафик заодно запускает рукопожатие
        $st = Get-AwgStatus
        $hs = Test-FreshHandshake $st
        $route = Get-RouteAlias $targets[0]
        $via = ($route -eq $TunnelName)
        if ($hs -and $via -and $tcpWho) { break }
        Start-Sleep -Seconds 2
    } while ((Get-Date) -lt $deadline)
    Clear-DnsClientCache
    # один потерянный ответ - ещё не поломка: до четырёх попыток. Под аварийной блокировкой - одна: там DNS может быть
    # закрыт самой блокировкой, и каждая попытка только продлила бы её; потом он проверяется ещё раз
    $dns = $false
    for ($i = 0; $i -lt $(if ($script:LockdownStart) { 1 } else { 4 }) -and -not $dns; $i++) {
        if ($i) { if (-not $hs -or (Get-WaitSec 2) -lt 2) { break }; Start-Sleep -Seconds 1; Clear-DnsClientCache }
        $dns = @(Resolve-A 'example.com').Count -gt 0
    }
    $rc = @(Get-NetRoute -InterfaceAlias $TunnelName -AddressFamily IPv4 -ErrorAction SilentlyContinue).Count
    Write-Log 'DETAIL' "Проверка туннеля: рукопожатие=$hs, маршрутов в туннеле=$rc, $($targets[0]) через '$route', TCP443=$tcpWho, DNS=$dns"
    $msg = @()
    $msg += if ($hs)     { 'сервер отвечает' } else { 'НЕТ связи с сервером' }
    $msg += if ($via)    { "DNS-серверы скрипта через туннель (маршрутов $rc)" } else { "DNS-серверы скрипта через '$route' (маршрутов в туннеле $rc)" }
    $msg += if ($tcpWho) { "TCP 443 OK ($tcpWho)" } else { 'TCP 443 не отвечает' }
    $msg += if ($dns)    { 'DNS OK' } else { 'DNS не отвечает' }
    return [pscustomobject]@{ Ok = ($hs -and $via -and [bool]$tcpWho -and $dns); Handshake = $hs; ViaTunnel = $via; Tcp = [bool]$tcpWho; Dns = $dns; Message = ($msg -join ', ') }
}

function Get-FallbackDnsServers {
    $list = @()
    if (Test-Path $F.DnsBackup) {
        try {
            $b = Get-Content $F.DnsBackup -Raw -Encoding UTF8 | ConvertFrom-Json
            foreach ($a in @($b.Adapters)) { $list += @($a.Servers) }
        } catch { }
    }
    $list += @(Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue |
               Where-Object { $_.NextHop -and $_.NextHop -ne '0.0.0.0' -and $_.InterfaceAlias -ne $TunnelName } |
               Select-Object -ExpandProperty NextHop)
    $doh = @($DohServers | ForEach-Object { $_.Ip })
    return @($list | Where-Object { $_ -and $doh -notcontains $_ -and (Get-EntryFamily $_) -eq 'v4' } | Select-Object -Unique)
}

# DNS через туннель, к которым можно обращаться сейчас (VPN работает и маршрут к ним идёт в туннель)
function Get-TunnelResolvers {
    if (-not (Test-TunnelAlive)) { return @() }
    $all = @(Get-NetRoute -AddressFamily IPv4 -ErrorAction SilentlyContinue)      # маршрутов тысячи: читаются один раз на все DNS
    return @($Resolvers | Where-Object { (Get-RouteAlias $_.Ip $all) -eq $TunnelName })
}

# IP своих доменов. $Names - из файла (о них можно писать), $Silent - из зашифрованного списка и служебные
# (о них ни слова ни на экране, ни в журнале). Не ответил ни один DNS - берутся адреса с прошлого раза.
# Найденное за одно действие: домен из обоих списков получает одни и те же IP (у CDN ответы разные)
$script:DnsMemo = @{}
$script:AgedIps = @{}                 # адреса своих доменов, которых не было в ответах больше недели: в новый список они не входят
function Clear-DnsMemo { $script:DnsMemo = @{}; $script:AgedIps = @{} }

function Resolve-OwnDomains ([string[]]$Names, [string[]]$Silent, [string]$Label) {
    $out = [pscustomobject]@{ Ips = (New-Object System.Collections.Generic.List[string]); Ok = 0; Cached = @(); Fail = @(); Sources = @() }
    $all = @(@($Names | Where-Object { $_ } | ForEach-Object { @{ N = $_; S = $false } }) + @($Silent | Where-Object { $_ } | ForEach-Object { @{ N = $_; S = $true } }))
    if ($all.Count -eq 0) { return $out }
    $tr = @(Get-TunnelResolvers)
    $sys = Test-SystemDnsAllowed
    if ($sys) { $out.Sources += 'системный DNS' }
    $out.Sources += @($tr | ForEach-Object { $_.Name })
    if ($out.Sources.Count -eq 0) {
        if (Test-StopOnly) { Write-Warn "${Label}: узнать IP нечем - в режиме «только стоп-лист» DNS через VPN нет, а системный DNS выключен (4-7-2: $(Get-SystemDnsText); DNS $(Get-DnsEncText -Short)). Варианты: 4-7-2 = да или впиши IP в 2-5-4. Беру адреса с прошлого раза." }
        else { Write-Warn "${Label}: спросить некого - VPN выключен, а системный DNS не используется (4-7-2). Беру адреса с прошлого раза." }
    }
    elseif (@($Names | Where-Object { $_ }).Count) { Write-Info "${Label}: узнаю IP через $($out.Sources -join ', ')$(if (-not $tr.Count) { ' (VPN выключен - DNS через VPN недоступны)' })" }
    $cache = Get-DnsCache
    $kept = 0; $shut = 0
    # все неизвестные имена спрашиваются сразу, а не по одному
    $ask = @($all | ForEach-Object { ConvertTo-HostName $_.N } | Where-Object { $_ -and -not $script:DnsMemo.ContainsKey($_) } | Select-Object -Unique)
    $found = @{}
    if ($ask.Count -and $out.Sources.Count) {
        $clock = [System.Diagnostics.Stopwatch]::StartNew()
        $m = Resolve-Many $ask $tr -UseSystem:$sys
        $found = $m.Ips
        if (@($Names | Where-Object { $_ }).Count) {
            $sec = [int][math]::Ceiling($clock.Elapsed.TotalSeconds)
            Write-Note "${Label}: опрос DNS занял $sec с$(if (@($m.Silent).Count) { ". Не ответили ни разу: $($m.Silent -join ', ')$(if (@($m.Silent).Count -lt $out.Sources.Count) { ' - хватило остальных' })" })"
        }
    }
    foreach ($x in $all) {
        $key = (ConvertTo-HostName $x.N)
        $ips = if ($script:DnsMemo.ContainsKey($key)) { @($script:DnsMemo[$key]) } else { @($found[$key] | Where-Object { $_ }) }
        if ($ips.Count) { $script:DnsMemo[$key] = $ips }
        if ($ips.Count) { Set-DnsCacheEntry $cache $key $ips; if (-not $x.S) { $out.Ok++ } }
        elseif ($cache.ContainsKey($key)) { $ips = @($cache[$key].Ips); if (-not $x.S) { if (-not $tr.Count -and (Test-StopName $key)) { $shut++ } else { $out.Cached += $x.N } } }
        elseif (-not $x.S) { $out.Fail += $x.N }
        $was = Get-SeenIps $cache[$key]
        $more = @($was.Fresh | Where-Object { $ips -notcontains $_ -and -not (Get-UnsafeReason $_ 'v4') })
        $kept += $more.Count
        foreach ($ip in @($was.Old)) { $script:AgedIps[$ip] = $true }
        foreach ($ip in @($ips) + $more) { $out.Ips.Add($ip) }
    }
    Save-DnsCache $cache
    if ($sys) { Clear-DnsClientCache }       # не оставлять имена в кэше DNS Windows
    if ($kept) { Write-Info "${Label}: и ещё $(Get-CountText $kept 'адрес' 'адреса' 'адресов'), $(if ($kept % 10 -eq 1 -and $kept % 100 -ne 11) { 'который' } else { 'которые' }) эти сайты отдавали за последние $OwnIpDays дней" }
    if ($shut) { Write-Info "Без VPN имена этих сайтов закрыты, так и должно быть. Взяты их прежние адреса: сайтов $shut" }
    if ($out.Cached.Count) { Write-Info "Не ответили - взяты адреса с прошлого раза: $($out.Cached -join ', ')" }
    if ($out.Fail.Count) { Write-Warn "${Label}: не разрешились (и адресов с прошлого раза нет): $($out.Fail -join ', ')" }
    return $out
}

# Простой DNS-запрос типа A по UDP напрямую к серверу (мимо DNS-клиента Windows)
function Skip-DnsName ($r, [int]$pos) {
    while ($true) {
        $l = [int]$r[$pos]
        if ($l -eq 0) { return $pos + 1 }
        if (($l -band 0xC0) -eq 0xC0) { return $pos + 2 }
        $pos += $l + 1
    }
}
function New-DnsQuery ([int]$Id, [string]$Name) {
    $q = New-Object System.Collections.Generic.List[byte]
    $q.AddRange([byte[]]@((($Id -shr 8) -band 255), ($Id -band 255), 1, 0, 0, 1, 0, 0, 0, 0, 0, 0))
    foreach ($label in $Name.TrimEnd('.').Split('.')) {
        $lb = [Text.Encoding]::ASCII.GetBytes($label)
        $q.Add([byte]$lb.Length); $q.AddRange($lb)
    }
    $q.AddRange([byte[]]@(0, 0, 1, 0, 1))
    return , $q.ToArray()
}
function Read-DnsReply ([byte[]]$r) {
    $out = [pscustomobject]@{ Id = [int]$r[0] * 256 + [int]$r[1]; Rcode = [int]$r[3] -band 15; Ips = @() }
    $an = [int]$r[6] * 256 + [int]$r[7]
    $pos = (Skip-DnsName $r 12) + 4
    for ($i = 0; $i -lt $an -and $pos -lt $r.Length; $i++) {
        $pos = Skip-DnsName $r $pos
        $type  = [int]$r[$pos] * 256 + [int]$r[$pos + 1]
        $rdlen = [int]$r[$pos + 8] * 256 + [int]$r[$pos + 9]
        $pos += 10
        if ($type -eq 1 -and $rdlen -eq 4) { $out.Ips += ('{0}.{1}.{2}.{3}' -f $r[$pos], $r[$pos + 1], $r[$pos + 2], $r[$pos + 3]) }
        $pos += $rdlen
    }
    return $out
}
# Спросить много имён у нескольких DNS сразу: все запросы уходят одной пачкой, ответы собираются по мере прихода.
# Кто не ответил - один повтор. DNS, не ответивший ни разу, в следующих пачках не спрашивается: иначе каждый стоил бы секунд.
# $From - адрес ПК в туннеле: VPN выключили посередине - запросы не уйдут мимо него. Ips: имя -> адреса, Silent - молчуны
function Invoke-RawDnsBatch ([string[]]$Names, [string[]]$Servers, [string]$From = '', [scriptblock]$OnStep, [int]$Port = $DnsPort, [int]$WaitMs = 1500, [int]$Pack = 40) {
    $res = [pscustomobject]@{ Ips = @{}; Silent = @() }
    $got = @{}; $asked = @{}; foreach ($s in $Servers) { $got[$s] = 0; $asked[$s] = 0 }
    $live = @($Servers); $done = 0; $total = [math]::Max(1, $Names.Count * $Servers.Count)
    for ($n = 0; $n -lt $Names.Count -and $live.Count; $n += $Pack) {
        if (-not $From) { $live = @($live | Where-Object { (Get-RouteAlias $_) -eq $TunnelName }); if (-not $live.Count) { break } }
        $wait = @{}
        foreach ($name in $Names[$n..([math]::Min($n + $Pack, $Names.Count) - 1)]) {
            foreach ($s in $live) {
                do { $id = Get-Random -Minimum 1 -Maximum 65535 } while ($wait.ContainsKey($id))
                $wait[$id] = @{ N = $name; S = $s }; $asked[$s]++
            }
        }
        $all = $wait.Count
        $udp = $null
        try {
            $udp = if ($From) { New-Object System.Net.Sockets.UdpClient (New-Object System.Net.IPEndPoint ([System.Net.IPAddress]::Parse($From)), 0) } else { New-Object System.Net.Sockets.UdpClient 0 }
            $udp.Client.ReceiveBufferSize = 1MB
            try { [void]$udp.Client.IOControl(-1744830452, [byte[]](0, 0, 0, 0), $null) } catch { }      # чужое «порт закрыт» не должно обрывать приём остальных
            for ($try = 0; $try -lt 2 -and $wait.Count; $try++) {
                foreach ($id in @($wait.Keys)) { $w = $wait[$id]; $pkt = New-DnsQuery $id $w.N; [void]$udp.Send($pkt, $pkt.Length, $w.S, $Port) }
                $end = [datetime]::UtcNow.AddMilliseconds($WaitMs); $bad = 0
                while ($wait.Count -and $bad -lt 50) {
                    $left = ($end - [datetime]::UtcNow).TotalMilliseconds
                    if ($left -le 0 -or -not $udp.Client.Poll([int]($left * 1000), [System.Net.Sockets.SelectMode]::SelectRead)) { break }
                    try {
                        $ep = New-Object System.Net.IPEndPoint([System.Net.IPAddress]::Any, 0)
                        $r = $udp.Receive([ref]$ep)
                        if ($r.Length -lt 12) { $bad++; continue }
                        $w = $wait[[int]$r[0] * 256 + [int]$r[1]]
                        if (-not $w -or $w.S -ne "$($ep.Address)") { $bad++; continue }             # чужой пакет за ответ не принимается
                        $a = Read-DnsReply $r
                        [void]$wait.Remove($a.Id); $got[$w.S]++
                        if (-not $res.Ips.ContainsKey($w.N)) { $res.Ips[$w.N] = @() }
                        foreach ($ip in $a.Ips) { if ($res.Ips[$w.N] -notcontains $ip) { $res.Ips[$w.N] += $ip } }
                        if ($OnStep) { & $OnStep ([int][math]::Floor(($done + $all - $wait.Count) * $Names.Count / $total)) }
                    } catch { $bad++ }
                }
            }
        } catch { Write-Log 'DETAIL' "Опрос DNS: $($_.Exception.Message)" } finally { if ($udp) { $udp.Close() } }
        $done += $all
        $live = @($live | Where-Object { $got[$_] -or $asked[$_] -lt 3 })
    }
    $res.Silent = @($Servers | Where-Object { $asked[$_] -and -not $got[$_] })
    return $res
}
# Заранее попросить Windows узнать все имена разом: потом Resolve-A берёт их из её кэша, а не ждёт по одному
function Start-SystemLookup ([string[]]$Names) {
    try {
        $w = 0; $io = 0
        [System.Threading.ThreadPool]::GetMinThreads([ref]$w, [ref]$io)
        if ($w -lt 32) { [void][System.Threading.ThreadPool]::SetMinThreads(32, $io) }
        return @($Names | ForEach-Object { [System.Net.Dns]::GetHostAddressesAsync($_) })
    } catch { return @() }
}
# Счётчик в одной строке. В copy и журнал не попадает
function Show-Count ([string]$Text) {
    if ($Auto -or -not (Test-KeyInput)) { return }
    Microsoft.PowerShell.Utility\Write-Host "`r$($Text.PadRight(70))" -NoNewline -ForegroundColor DarkGray
    if (-not $Text) { Microsoft.PowerShell.Utility\Write-Host "`r" -NoNewline }
}
# Адреса многих имён: DNS через туннель и, по настройке, системный. Возвращает Ips: имя -> адреса, Silent - какие DNS молчали
function Resolve-Many ([string[]]$Names, $TunnelResolvers, [switch]$UseSystem) {
    $out = [pscustomobject]@{ Ips = @{}; Silent = @() }
    $allNames = $Names.Count
    $tasks = if ($UseSystem) { @(Start-SystemLookup $Names) } else { @() }
    $raw = $null
    if (@($TunnelResolvers).Count) {
        $raw = Invoke-RawDnsBatch $Names @($TunnelResolvers | ForEach-Object { $_.Ip }) (Get-TunnelAddress) { param($k) Show-Count "       узнаю адреса: $k из $allNames" }
        $out.Silent = @($TunnelResolvers | Where-Object { $raw.Silent -contains $_.Ip } | ForEach-Object { $_.Name })
    }
    if ($tasks.Count) { try { [void][System.Threading.Tasks.Task]::WaitAll([System.Threading.Tasks.Task[]]$tasks, 6000) } catch { } }
    $i = 0
    foreach ($x in $Names) {
        $i++
        $set = New-Object 'System.Collections.Generic.HashSet[string]'
        if ($UseSystem) { Show-Count "       системный DNS: $i из $allNames"; foreach ($ip in @(Resolve-A $x)) { [void]$set.Add($ip) } }
        if ($raw) { foreach ($ip in @($raw.Ips[$x])) { if ($ip) { [void]$set.Add($ip) } } }
        $out.Ips[$x] = @($set | Where-Object { -not (Get-UnsafeReason $_ 'v4') })
    }
    Show-Count ''
    return $out
}
function Invoke-RawDnsA ([string]$Name, [string]$Server, [string]$From = '') { return @((Get-RawDnsAnswer $Name $Server $From).Ips) }

# Адрес этого ПК в туннеле. Запрос с него уходит только в туннель: VPN выключили посередине - запрос не уйдёт вовсе
function Get-TunnelAddress {
    $a = @(Get-NetIPAddress -InterfaceAlias $TunnelName -AddressFamily IPv4 -ErrorAction SilentlyContinue | ForEach-Object { "$($_.IPAddress)" } | Where-Object { $_ -and $_ -notlike '169.254.*' })
    if ($a.Count) { return $a[0] }
    return ''
}
# Свой UDP-запрос A: { Answered, Rcode (0 - ок, 3 - нет такого домена), Ips }. $From - с какого адреса ПК спрашивать
function Get-RawDnsAnswer ([string]$Name, [string]$Server, [string]$From = '') {
    $out = [pscustomobject]@{ Answered = $false; Rcode = -1; Ips = @() }
    $udp = $null
    try {
        $pkt = New-DnsQuery (Get-Random -Minimum 1 -Maximum 65535) $Name
        $udp = if ($From) { New-Object System.Net.Sockets.UdpClient (New-Object System.Net.IPEndPoint ([System.Net.IPAddress]::Parse($From)), 0) } else { New-Object System.Net.Sockets.UdpClient }
        $udp.Client.ReceiveTimeout = 2000
        [void]$udp.Send($pkt, $pkt.Length, $Server, 53)
        $ep = New-Object System.Net.IPEndPoint([System.Net.IPAddress]::Any, 0)
        $r = $udp.Receive([ref]$ep)
        # чужой пакет (другой номер запроса или отправитель) за ответ не принимается
        if ($r.Length -lt 12 -or $r[0] -ne $pkt[0] -or $r[1] -ne $pkt[1] -or "$($ep.Address)" -ne $Server) { return $out }
        $a = Read-DnsReply $r
        $out.Answered = $true; $out.Rcode = $a.Rcode; $out.Ips = $a.Ips
        return $out
    } catch { return $out } finally { if ($udp) { $udp.Close() } }
}

# IP сервера: обычный DNS, а если не вышло - один открытый запрос к DNS провайдера/роутера (порт 53 открывается на секунды)
# Все адреса сервера VPN. 0.0.0.0 и адреса самого ПК - это ответ DNS-фильтра, а не сервера; частные - только если других нет
$script:EndpointIps = @()             # адреса, найденные последним Resolve-Endpoint; первый - тот, который он вернул
function Select-ServerIps ([string[]]$Ips) {
    $junk = @('0.0.0.0/8', '127.0.0.0/8', '169.254.0.0/16', '224.0.0.0/3' | ForEach-Object { Get-V4Bounds $_ })
    $ok = @($Ips | Where-Object { $b = Get-V4Bounds $_; $b -and -not @($junk | Where-Object { Test-V4Overlap $b $_ }).Count } | Select-Object -Unique)
    $pub = @($ok | Where-Object { -not (Get-UnsafeReason $_ 'v4') })
    if ($pub.Count) { return $pub }
    return $ok
}
function Resolve-EndpointAll ([string]$Name) {
    if ((Get-EntryFamily $Name) -eq 'v4') { return @($Name) }
    $ips = @(Select-ServerIps (Resolve-A $Name))
    if ($ips.Count) { return $ips }
    $servers = @(Get-FallbackDnsServers)
    if ($servers.Count -eq 0) { Write-Err 'Нет запасного DNS (роутер/провайдер), чтобы узнать IP сервера'; return @() }
    $rules = @($RuleDns53 | ForEach-Object { Get-NetFirewallRule -DisplayName $_ -ErrorAction SilentlyContinue } |
               Where-Object { "$($_.Enabled)" -eq 'True' })
    Write-Warn "Имя сервера не нашлось обычным путём - $(if ($rules.Count) { 'открываю порт 53 для одного запроса' } else { 'спрашиваю DNS роутера или провайдера' })"
    try {
        if ($rules.Count) { $rules | Disable-NetFirewallRule }
        foreach ($s in $servers) {
            $ips = @(Select-ServerIps (Invoke-RawDnsA $Name $s))            # свой UDP-запрос: не зависит от политики DoH Windows
            if (-not $ips.Count) { $ips = @(Select-ServerIps (Resolve-A $Name $s)) }
            if ($ips.Count) { break }
        }
    } finally {
        if ($rules.Count) { $rules | Enable-NetFirewallRule }
    }
    if ($ips.Count) { Write-Ok "IP сервера: $($ips -join ', ')$(if ($rules.Count) { ' (порт 53 снова закрыт)' })" }
    return $ips
}
# Адрес сервера для конфига. Сервер отвечает по нынешнему адресу - адрес не меняется, даже если в ответе DNS его сейчас
# нет: у больших VPN-сервисов DNS каждый раз отдаёт другие адреса того же сервера
function Resolve-Endpoint ([string]$Name) {
    $ips = @(Resolve-EndpointAll $Name)
    $cur = Get-ConfEndpointIp $F.Current
    if ($cur -and ($ips -contains $cur -or "$((Get-State).EndpointHost)" -eq $Name) -and (Test-TunnelAlive)) { $ips = @($cur) + @($ips | Where-Object { $_ -ne $cur }) }
    $script:EndpointIps = $ips
    if (-not $ips.Count) { return $null }
    return $ips[0]
}

# =====================================================================
#   ТУННЕЛЬ: сборка, блокировка, применение
# =====================================================================
# Адреса стоп-листа (IPv4) для туннель-листа: «только через VPN» должно означать, что через VPN они открываются.
# Исключения (2-6) не берутся - например, это сервер другого VPN
$script:StopSingles = @()             # отдельные адреса (не подсети) из этих диапазонов
function Get-StopTunnelRanges {
    $ranges = New-Object System.Collections.Generic.List[object]
    $sets = @()
    if (Test-Path $F.StopList) { $sets += @(Read-ListFile $F.StopList) }
    $own = @(Read-TextLines $F.StopIps)
    $sec = Get-SecretDomains
    $res = Resolve-OwnDomains @(Read-TextLines $F.StopDomains) @($sec.Stop) 'Свои домены стоп-листа'
    $own += @($res.Ips)
    if ($own.Count) { $sets += [pscustomobject]@{ Group = 'мои'; Name = 'домены и IP'; Raw = $own } }
    foreach ($s in $sets) {
        foreach ($a in (Get-CleanAddresses $s -Quiet -V4Only -AskWide)) { $b = Get-V4Bounds $a; if ($b) { $ranges.Add($b) } }
    }
    $script:StopSingles = @($ranges | Where-Object { $_.S -eq $_.E } | ForEach-Object { $_.S })
    $cuts = @(Get-ExcludeCuts)
    $merged = Merge-Ranges $ranges
    if ($cuts.Count) { $merged = Remove-Ranges $merged $cuts }
    return , $merged
}

# Сколько диапазонов из этих адресов стоп-листа нет в рабочем туннель-листе
function Get-StopGapCount ([string[]]$Addresses) {
    if (-not (Test-Path $F.Current)) { return 0 }
    $need = Merge-Ranges @($Addresses | ForEach-Object { Get-V4Bounds $_ } | Where-Object { $_ })
    $allowed = @((Read-AwgConf $F.Current).Allowed)
    $ip = Get-ConfEndpointIp $F.Current
    foreach ($x in @(@($ip) + @(Get-StateList 'EndpointIps') | Where-Object { $_ })) { $allowed += $x }     # сам сервер в туннель не идёт никогда
    $have = Merge-Ranges @($allowed | ForEach-Object { Get-V4Bounds $_ } | Where-Object { $_ })
    return (Remove-Ranges $need $have).Count
}

# После применения стоп-листа: новые адреса должны попасть и в туннель
function Sync-TunnelWithStop {
    if ((Test-StopOnly) -or -not $script:StopApplied -or -not (Test-Path $F.Current) -or -not (Test-Path $F.Base)) { return }
    if (-not (Get-StopGapCount $script:StopApplied)) { return }
    if (-not (Test-TunnelRunning)) { Write-Warn 'Новые адреса стоп-листа ещё не в туннеле: включи VPN и применить: vpn,2-9-y'; return }
    Write-Info 'Часть адресов стоп-листа ещё не в туннеле - без этого они не откроются и с VPN. Обновляю туннель-лист.'
    Update-TunnelList
}

function Build-TunnelConf {
    if (-not (Test-Path $F.Base)) { Write-Err 'Нет конфига подключения - 4-1 (файл подключения)'; return $null }
    $base = Read-AwgConf $F.Base
    if (-not $base.EpHost) { Write-Err 'В базовом конфиге нет Endpoint'; return $null }
    Write-Info "Сервер: $(Hide-Host $base.EpHost)"
    $script:EndpointIps = @()
    $epIp = Resolve-Endpoint $base.EpHost
    # другие адреса того же сервера: из ответа DNS и тот, по которому он отвечал в прошлый раз
    $st = Get-State
    $epAll = @(@($epIp) + @($script:EndpointIps) + $(if ("$($st.EndpointHost)" -eq $base.EpHost) { "$($st.EndpointIp)" }) | Where-Object { $_ } | Select-Object -Unique)
    if (-not $epIp) { Write-Err "Не удалось узнать IP сервера $(Hide-Host $base.EpHost)"; return $null }

    $ranges = New-Object System.Collections.Generic.List[object]
    $srcCount = 0
    if (Test-Path $F.TunSource) {
        foreach ($s in (Read-ListFile $F.TunSource)) {
            foreach ($a in (Get-CleanAddresses $s -Quiet -V4Only -AskWide)) {
                $b = Get-V4Bounds $a
                if ($b) { $ranges.Add($b); $srcCount++ }
            }
        }
    } else { Write-Warn 'Нет скачанного списка-источника - собираю только из своих файлов' }

    $myIp = 0
    foreach ($e in (Read-TextLines $F.MyIps)) {
        if ((Get-EntryFamily $e) -ne 'v4') { Write-Warn "my-ips: пропущено $e (не IPv4)"; continue }
        $why = Get-UnsafeReason $e 'v4'
        if ($why -eq 'wide') { if (-not (Approve-WideRange $e 'my-ips')) { continue } }
        elseif ($why) { Write-Warn "my-ips: пропущено $e - $why"; continue }
        $ranges.Add((Get-V4Bounds $e)); $myIp++
    }

    $sec = Get-SecretDomains
    if ($sec.Broken) {
        Write-Err $SecretBrokenText
        if (Test-Path $F.Current) { Write-Info 'Список без этих доменов был бы неполным, поэтому VPN остаётся с прежним. Начать этот список заново: 2-4-1.'; return $null }
    }
    $sig = Get-SourceSignature 'Tun'                        # по тому, что сейчас читается в сборку
    $noVpn = [bool](@(Read-TextLines $F.MyDomains).Count + @($sec.Tunnel).Count) -and -not (Test-TunnelAlive)
    $res = Resolve-OwnDomains @(Read-TextLines $F.MyDomains) (@($sec.Tunnel) + $TunnelExtraHosts) 'Свои домены'
    foreach ($ip in $res.Ips) { $b = Get-V4Bounds $ip; if ($b) { $ranges.Add($b) } }
    $domOk = $res.Ok; $domFail = @($res.Fail)
    Write-Log 'DETAIL' "Свои домены туннеля (из файла): разрешились $domOk, с прошлого раза $(@($res.Cached).Count), DNS: $(if ($res.Sources.Count) { $res.Sources -join ', ' } else { 'нет' })"
    $stopRanges = Get-StopTunnelRanges
    foreach ($b in $stopRanges) { $ranges.Add($b) }
    if ($stopRanges.Count) { Write-Info "Из стоп-листа в туннель: диапазонов $($stopRanges.Count)" }
    foreach ($d in @($DnsMain) + @($NameDns | ForEach-Object { $_.Ip })) { $ranges.Add((Get-V4Bounds $d)) }
    foreach ($d in $Resolvers)  { $ranges.Add((Get-V4Bounds $d.Ip)) }

    $merged = Merge-Ranges $ranges
    $final  = Remove-Ranges $merged (@(@($epAll) + $DnsReserve | ForEach-Object { Get-V4Bounds $_ }) + $PrivateV4)     # сервер VPN, запасной DNS и локальная сеть - никогда не в туннель
    # отдельные адреса сайтов не должны оказаться последними в подсети: Windows с такими не соединяется
    $alone = New-Object 'System.Collections.Generic.HashSet[uint64]'
    foreach ($r in $ranges) { if ($r.S -eq $r.E) { [void]$alone.Add([uint64]$r.S) } }
    foreach ($r in $script:StopSingles) { [void]$alone.Add([uint64]$r) }
    $cidrs  = ConvertTo-Cidrs $final $alone
    if ($cidrs.Count -eq 0) { Write-Err 'Список получился пустым'; return $null }

    $old = @()
    if (Test-Path $F.Current) { $old = @((Read-AwgConf $F.Current).Allowed) }
    $oldSet = New-Object 'System.Collections.Generic.HashSet[string]'
    foreach ($o in $old) { [void]$oldSet.Add($o) }
    $newSet = New-Object 'System.Collections.Generic.HashSet[string]'
    foreach ($c in $cidrs) { [void]$newSet.Add($c) }
    $added = 0; foreach ($c in $cidrs) { if (-not $oldSet.Contains($c)) { $added++ } }
    $removed = 0; foreach ($o in $old) { if (-not $newSet.Contains($o)) { $removed++ } }

    $text = Build-AwgText $base.Lines $cidrs.ToArray() "${epIp}:$($base.EpPort)"
    return [pscustomobject]@{ Sig = $sig; NoVpn = $noVpn;
        Text = $text; Count = $cidrs.Count; OldCount = $old.Count; Added = $added; Removed = $removed
        EndpointIp = $epIp; EndpointIps = $epAll; EndpointHost = $base.EpHost; SrcCount = $srcCount; MyIp = $myIp
        DomOk = $domOk; DomFail = $domFail
    }
}

function Show-BuildSummary ($b) {
    Write-Head 'Собранный туннель-лист'
    Write-Note "Подсетей: было $($b.OldCount), стало $($b.Count) (+$($b.Added) / -$($b.Removed))"
    Write-Note "Из источника: $($b.SrcCount) записей, мои IP: $($b.MyIp), мои домены из файла: $($b.DomOk) разрешились"
    Write-Info "Сервер: $(Hide-Host $b.EndpointHost) -> $($b.EndpointIp)"
}

function Test-LockdownActive {
    if ($null -ne $script:Snap) { return (@(Get-GroupRules $SysGroup | Where-Object { $_.DisplayName -eq $RuleLockdown }).Count -gt 0) }
    return [bool](Get-NetFirewallRule -DisplayName $RuleLockdown -ErrorAction SilentlyContinue)
}

# Страховка: задание от SYSTEM снимет блокировку, если скрипт прервали. Через netsh - работает и без папки VPN-tools.
# «При входе» нужно вместе с «при старте»: с быстрым запуском Windows триггер «при старте» срабатывает не всегда
function Register-LockdownGuard {
    try {
        $act = New-ScheduledTaskAction -Execute (Join-Path $env:WINDIR 'System32\netsh.exe') -Argument "advfirewall firewall delete rule name=`"$RuleLockdown`""
        $once = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes($GuardMinutes)
        $boot = New-ScheduledTaskTrigger -AtStartup
        $boot.Delay = 'PT30S'                                # брандмауэру нужно время, чтобы запуститься
        $logon = New-ScheduledTaskTrigger -AtLogOn
        $pr = New-ScheduledTaskPrincipal -UserId 'S-1-5-18' -LogonType ServiceAccount -RunLevel Highest
        $set = New-ScheduledTaskSettingsSet -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -DontStopOnIdleEnd -ExecutionTimeLimit (New-TimeSpan -Minutes 5)
        Register-ScheduledTask -TaskPath $TaskPath -TaskName $GuardTaskName -Action $act -Trigger @($once, $boot, $logon) -Principal $pr -Settings $set `
            -Description 'VPN-tools: снимает аварийную блокировку, если применение прервали. Удаляется само после применения.' -Force -ErrorAction Stop | Out-Null
        return $true
    } catch { Write-ErrDetail 'Страховочное задание не создалось' $_; return $false }
}
function Unregister-LockdownGuard {
    if (Get-ScheduledTask -TaskPath $TaskPath -TaskName $GuardTaskName -ErrorAction SilentlyContinue) {
        Unregister-ScheduledTask -TaskPath $TaskPath -TaskName $GuardTaskName -Confirm:$false -ErrorAction SilentlyContinue
    }
}

# При запуске: блокировка осталась от прерванного применения - снять (если сейчас не применяет другая копия)
function Clear-StaleLockdown {
    $active = Test-LockdownActive
    if (-not $active -and -not (Get-ScheduledTask -TaskPath $TaskPath -TaskName $GuardTaskName -ErrorAction SilentlyContinue)) { return }
    if (-not (Enter-ApplyLock 1)) { Write-Log 'INFO' 'Аварийную блокировку держит другая копия VPN-tools - не трогаю'; return }
    try {
        if (-not (Remove-Lockdown)) { return }
        if ($active) { Write-Warn 'Снята аварийная блокировка: прошлое применение списков прервали на середине. Проверь: 3 (Проверить всё).' }
        Unregister-LockdownGuard
    } finally { Exit-ApplyLock }
}

# Подсети самих адаптеров. Адреса в локальной сети бывают и «белыми» (45.67.89.0/24): принтер и соседние ПК
function Get-LocalSubnets ($Aliases) {
    foreach ($a in $Aliases) {
        foreach ($x in @(Get-NetIPAddress -InterfaceAlias $a -AddressFamily IPv4 -ErrorAction SilentlyContinue)) {
            if ($x.IPAddress -and $x.PrefixLength -ge 16 -and $x.PrefixLength -le 30) { "$($x.IPAddress)/$($x.PrefixLength)" }     # шире /16 - уже не «соседи»
        }
    }
}

function Enable-Lockdown ([string[]]$AllowIps) {
    [void](Remove-Lockdown)
    $phys = @(Get-PhysicalAdapters)
    if ($phys.Count -eq 0) { Write-Err 'Нет физических адаптеров для блокировки'; return $false }
    $lan = @(try { Get-LocalSubnets $phys } catch { Write-Log 'DETAIL' "Подсети адаптеров: $($_.Exception.Message)" })
    $allow = @($PrivateV4) + @(@($AllowIps) + $lan | Where-Object { $_ } | ForEach-Object { Get-V4Bounds $_ })
    $full  = @([pscustomobject]@{ S = [uint64]0; E = [uint64]4294967295 })
    $block = Remove-Ranges $full (Merge-Ranges $allow)
    $cidrs = ConvertTo-Cidrs $block
    if (-not (Register-LockdownGuard)) {
        Write-Warn 'Без страховки обрыв на середине (закрытое окно, выключенный ПК) оставит тебя без интернета до 7-1-y.'
        if ($Auto) { return $false }
        if (-not (Confirm-Action 'Продолжить без страховки?')) { return $false }
    }
    Write-Log 'INFO' "Блокировка: адаптеры=$($phys -join ', '); диапазонов=$($cidrs.Count); открыты: LAN, $((@($AllowIps) + $lan) -join ', ')"
    $script:LockdownStart = Get-Date
    try {
        New-NetFirewallRule -DisplayName $RuleLockdown -Group $SysGroup -Direction Outbound -Action Block -Profile Any `
            -InterfaceAlias $phys -RemoteAddress (@($cidrs.ToArray()) + '2000::/3') `
            -Description 'Временная полная блокировка на время перезапуска туннеля' -ErrorAction Stop | Out-Null
    } catch {
        Write-ErrDetail "Блокировка не включилась" $_
        if (Remove-Lockdown) { Unregister-LockdownGuard }
        return $false
    }
    if (Test-FirewallBad) { Write-Err "Блокировка на время перезапуска НЕ РАБОТАЕТ: $(Get-FirewallBadText). Часть трафика может пройти мимо VPN." }
    else { Write-Note "Полная блокировка включена (открыто только: локальная сеть и сервер $($AllowIps -join ', '))" }
    return $true
}

# $true - блокировки нет (проверено). Не снялась - $false, страховочное задание остаётся
function Remove-Lockdown {
    if (-not (Test-LockdownActive)) { return $true }
    try { Get-NetFirewallRule -DisplayName $RuleLockdown -ErrorAction Stop | Remove-NetFirewallRule -ErrorAction Stop }
    catch { Write-Log 'DETAIL' "Remove-NetFirewallRule: $($_.Exception.Message)" }
    if (Test-LockdownActive) { & netsh.exe advfirewall firewall delete rule "name=$RuleLockdown" | Out-Null }
    if (Test-LockdownActive) { Write-Err 'Аварийная блокировка НЕ снялась - попробуй 7-1-y или удали правило в wf.msc'; return $false }
    Write-Log 'INFO' 'Блокировка снята'
    return $true
}

function Get-ConfEndpointIp ([string]$Path) {
    if (-not (Test-Path $Path)) { return $null }
    $c = Read-AwgConf $Path
    if ($c.EpHost -and (Get-EntryFamily $c.EpHost) -eq 'v4') { return $c.EpHost }
    return $null
}

# Запомнить адрес сервера и список после удачного применения
function Save-ApplyState ($Build) {
    Set-StateValue 'TunnelCount' $Build.Count
    Set-StateValue 'TunnelUpdated' (Get-Date -Format 'yyyy-MM-dd HH:mm')
    Set-StateValue 'TunSig' $Build.Sig
    Set-StateValue 'TunNoVpn' ([bool]$Build.NoVpn)
    Set-StateValue 'TunReserve' ($DnsReserve -join ' ')
    Set-StateValue 'TunDns' (Get-TunDnsKey)
    Set-StateValue 'EndpointIp' $Build.EndpointIp
    Set-StateValue 'EndpointIps' @($Build.EndpointIps | Where-Object { $_ })
    Set-StateValue 'EndpointHost' $Build.EndpointHost
}
# Запустить туннель и проверить. Служба не запустилась - не ждать минуту впустую
function Start-AndTestTunnel ([int]$WaitSec = 60) {
    if (Start-Tunnel) { return (Test-TunnelHealthy $WaitSec) }
    return [pscustomobject]@{ Ok = $false; Handshake = $false; ViaTunnel = $false; Tcp = $false; Dns = $false; Message = 'служба туннеля не запустилась' }
}

# Сервер молчит, VPN остался включённым: что это значит для человека
function Write-WaitText {
    Write-Info 'VPN оставляю включённым: сервер ответит - связь появится сама. Раз в 10 минут скрипт проверяет, не сменился ли его адрес.'
    Write-Info 'Пока связи нет, сайты из списка VPN не открываются, остальные работают. Выключить VPN: vpn. Долго не отвечает - свежий конфиг: 4-1.'
}
# Применить собранный конфиг: замок -> блокировка -> перезапуск -> проверка -> откат при неудаче -> снять блокировку.
# ok, warn - работает; rolledback - вернулся прошлый; aborted, busy - ничего не трогали; stuck - служба не удаляется;
# waiting - сервер молчит, VPN остался включён и ждёт его; failed - VPN выключен
function Invoke-TunnelApply ($Build) {
    if (-not (Enter-ApplyLock (Get-LockWait))) { Write-Err $LockBusyText; return 'busy' }
    try { return (Invoke-TunnelApplyLocked $Build) } finally { Exit-ApplyLock }
}
function Invoke-TunnelApplyLocked ($Build) {
    [System.IO.File]::WriteAllText($F.New, $Build.Text, $Utf8NoBom)
    # previous.conf - последний конфиг, с которым сервер отвечал. Непроверенный текущий на его место не попадает
    $unproven = [bool](Get-State).ConfUnproven -and -not (Test-TunnelAlive)       # отвечает сейчас - значит, уже проверен
    if ((Test-Path $F.Current) -and -not $unproven) { Copy-Item $F.Current $F.Previous -Force }
    # адрес для отката узнаётся заранее (под блокировкой DNS может не ответить) - и у того сервера, чьи ключи в прошлом конфиге
    $prev = $null; $prevIp = $null; $prevPort = 0; $prevHost = $null
    if (Test-Path $F.Previous) {
        $prev = Read-AwgConf $F.Previous
        $pb = Get-BaseForConf $prev
        if ($pb) {
            $prevHost = $pb.EpHost; $prevPort = $pb.EpPort
            $prevIp = if ($pb.EpHost -eq $Build.EndpointHost) { $Build.EndpointIp } else { Resolve-Endpoint $pb.EpHost }
        }
        if (-not $prevIp) { $prevHost = $prev.EpHost; $prevIp = $prev.EpHost; $prevPort = $prev.EpPort }
    }
    $saved = if (Test-Path $F.Current) { [System.IO.File]::ReadAllText($F.Current) } else { $null }
    $newId = (Read-AwgConf $F.New).Id
    # тот же сервер, что и в прошлом рабочем конфиге: молчит - значит, дело не в списке, и откат не поможет
    $same = $prev -and $prev.Id -ceq $newId -and -not (Test-BasePending)
    $other = @(@($Build.EndpointIps) + $(if ($same) { $prevIp; $prev.EpHost }) | Where-Object { $_ -and $_ -ne $Build.EndpointIp -and (Get-EntryFamily $_) -eq 'v4' } | Select-Object -Unique)
    $allowIps = @($Build.EndpointIp) + $other + @( (Get-ConfEndpointIp $F.Current), (Get-ConfEndpointIp $F.Previous), $prevIp) | Where-Object { $_ } | Select-Object -Unique
    # старая служба ещё не удалена - VPN не поднять: сказать сразу, не закрывая интернет
    if ((Get-TunnelService) -and (Test-TunnelDeletePending) -and -not (Clear-DeletePending)) { Write-Err 'Применение отменено: старая служба VPN ещё не удалена'; return 'stuck' }
    try { [void](Start-AwgManager) } catch { Write-ErrDetail 'Менеджер AmneziaWG' $_ }
    if (-not (Enable-Lockdown @($allowIps))) { Write-Err 'Применение отменено, туннель не трогали'; return 'aborted' }
    $result = 'failed'
    $dnsLater = ''
    try {
        Set-ApplyDeadline $ApplyTrySec
        Set-StateValue 'ConfUnproven' $true
        Copy-Item $F.New $F.Current -Force
        Write-Info 'Перезапуск туннеля...'
        $h = Start-AndTestTunnel $(if ($other.Count) { 30 } else { 60 })
        $ipNow = $Build.EndpointIp
        foreach ($alt in $other) {
            if ($h.Handshake -or $script:StartFail -eq 'stuck' -or (Get-WaitSec 30) -lt 10) { break }
            Write-Info "Сервер молчит по адресу $ipNow - пробую другой его адрес: $alt"
            Set-ConfEndpoint $alt (Read-AwgConf $F.Current).EpPort
            $ipNow = $alt
            $h = Start-AndTestTunnel 30
        }
        $Build.EndpointIp = $ipNow
        if ($script:StartFail -eq 'stuck') {
            # мешает не конфиг, а служба: вернуть файл как был, откат не поможет
            if ($null -ne $saved) { [System.IO.File]::WriteAllText($F.Current, $saved, $Utf8NoBom); Set-StateValue 'ConfUnproven' $unproven }
            else { Remove-Item $F.Current -Force }
            $result = 'stuck'
        } elseif ($h.Handshake) {
            if ($h.Ok) { Write-Ok "Новый туннель-лист работает ($($h.Message))"; $result = 'ok' }
            elseif ($h.ViaTunnel -and $h.Tcp -and -not $h.Dns) { $dnsLater = $h.Message; $result = 'ok' }     # DNS провайдера закрыт самой блокировкой
            elseif (-not $h.Tcp -and $same -and (@($prev.Allowed) -join ' ') -ne (@((Read-AwgConf $F.New).Allowed) -join ' ') -and (Get-WaitSec 30) -ge 0) {
                # сервер отвечает, а сайты через VPN не открываются: попробовать прошлый список
                Write-Warn "Сервер отвечает, но сайты через VPN не открываются ($($h.Message)). Пробую прошлый список."
                Set-ApplyDeadline $RollbackSec
                [System.IO.File]::WriteAllText($F.Current, (Build-AwgText $prev.Lines @() "${ipNow}:$((Read-AwgConf $F.New).EpPort)" -KeepAllowed), $Utf8NoBom)
                $h2 = Start-AndTestTunnel 30
                if ($h2.Handshake -and $h2.Tcp) { Write-Ok 'С прошлым списком сайты открываются - оставляю его'; $result = 'rolledback' }
                else {
                    Write-Warn 'С прошлым списком то же самое: дело не в нём. Возвращаю новый.'
                    Set-ApplyDeadline $LockdownMaxSec
                    [System.IO.File]::WriteAllText($F.Current, (Build-AwgText (Read-AwgConf $F.New).Lines @() "${ipNow}:$((Read-AwgConf $F.New).EpPort)" -KeepAllowed), $Utf8NoBom)
                    $h2 = Start-AndTestTunnel 15
                    Write-Info 'Проверь: 3 (Проверить всё).'
                    $result = 'warn'
                }
            }
            else {
                Write-Warn "Туннель работает, но не всё проверилось: $($h.Message)"
                Write-Info 'Оставляю как есть. Проверь: 3 (Проверить всё).'
                $result = 'warn'
            }
            Set-StateValue 'ConfUnproven' $false
            if ($result -eq 'rolledback') { Set-StateValue 'EndpointIp' $ipNow }
            else {
                Copy-Item $F.Current $F.Previous -Force
                Confirm-BaseConf
                Save-ApplyState $Build
            }
        } elseif ($same) {
            # список ни при чём: сервер не отвечает и по прежнему адресу. VPN не выключается - дождётся сервера сам
            Write-Err "Сервер VPN не отвечает ($($h.Message))"
            Write-WaitText
            Save-ApplyState $Build
            $result = 'waiting'
        } else {
            Write-Err "Проверка не прошла: $($h.Message)"
            if ($prev) {
                Set-ApplyDeadline $RollbackSec
                Write-Warn "Откат к прошлому рабочему конфигу (сервер $(Hide-Host $prevHost), IP $prevIp)"
                [System.IO.File]::WriteAllText($F.Current, (Build-AwgText $prev.Lines @() "${prevIp}:$prevPort" -KeepAllowed), $Utf8NoBom)
                Set-StateValue 'ConfUnproven' $false
                Set-StateValue 'EndpointIp' $prevIp
                Set-StateValue 'EndpointHost' $prevHost
                $h2 = Start-AndTestTunnel
                if ($h2.Handshake) { Write-Ok "Откат удался ($($h2.Message))"; $result = 'rolledback' }
                else {
                    Write-Err "Прежний сервер тоже не отвечает: $($h2.Message)"
                    if ($script:StartFail -eq 'stuck') { Set-ApplyDeadline $LockdownMaxSec; [void](Stop-Tunnel) } else { Write-WaitText; $result = 'waiting' }
                }
            } else { [void](Stop-Tunnel) }
            Restore-BaseConf
        }
    } catch {
        Write-ErrDetail "Ошибка при применении" $_
        if ($result -eq 'failed' -and $null -ne $saved) { [System.IO.File]::WriteAllText($F.Current, $saved, $Utf8NoBom); Set-StateValue 'ConfUnproven' $unproven }
    } finally {
        Set-ApplyDeadline 0
        if (Remove-Lockdown) { Unregister-LockdownGuard; Write-Info 'Блокировка снята' }
        $script:LockdownStart = $null
    }
    if ($dnsLater -and $result -eq 'ok') {
        Clear-DnsClientCache
        for ($i = 0; $i -lt 3 -and -not @(Resolve-A 'example.com').Count; $i++) { Start-Sleep -Seconds 1; Clear-DnsClientCache }
        if ($i -lt 3) { Write-Ok "Новый туннель-лист работает (DNS проверен после снятия блокировки)" }
        else {
            Write-Warn "Туннель работает, но не всё проверилось: $dnsLater"
            Write-Info 'Оставляю как есть. Проверь: 3 (Проверить всё).'
            $result = 'warn'
        }
    }
    return $result
}

# Что есть в $From и чего нет в $Minus. Оба отсортированы и склеены (Merge-Ranges), поэтому хватает одного прохода
function Get-RangeGap ($From, $Minus) {
    $j = 0
    foreach ($r in $From) {
        $s = [uint64]$r.S; $e = [uint64]$r.E; $done = $false
        while ($j -lt $Minus.Count -and $Minus[$j].E -lt $s) { $j++ }
        for ($k = $j; $k -lt $Minus.Count -and $Minus[$k].S -le $e; $k++) {
            if ($Minus[$k].S -gt $s) { [pscustomobject]@{ S = $s; E = [uint64]($Minus[$k].S - 1) } }
            if ($Minus[$k].E -ge $e) { $done = $true; break }
            $s = [uint64]($Minus[$k].E + 1)
        }
        if (-not $done) { [pscustomobject]@{ S = $s; E = $e } }
    }
}
# Собранный конфиг не отличается от работающего - перезапускать VPN незачем. Сервер при этом должен отвечать.
# Если ушли только адреса своих доменов, которых сайт давно не отдаёт, это тоже не повод: уйдут со следующим перезапуском
function Test-SameTunnel ($Build) {
    if (-not (Test-Path $F.Current) -or (Get-State).ConfUnproven -or (Test-BasePending) -or -not (Test-TunnelAlive)) { return $false }
    $cur = Read-AwgConf $F.Current
    if (@($Build.EndpointIps) -notcontains $cur.EpHost) { return $false }                        # у сервера новый адрес
    $rest = { param($Lines) @($Lines | Where-Object { $_.Trim() -and $_ -notmatch '^\s*(AllowedIPs|Endpoint)\s*=' }) -join "`n" }
    $lines = @($Build.Text -split "`r?`n")
    if ((& $rest $lines) -cne (& $rest $cur.Lines)) { return $false }
    $port = @($lines | Where-Object { $_ -match '^\s*Endpoint\s*=\s*.*:(\d+)\s*$' } | ForEach-Object { $Matches[1] })[0]
    if ("$port" -ne "$($cur.EpPort)") { return $false }
    $list = @($lines | Where-Object { $_ -match '^\s*AllowedIPs\s*=' } | ForEach-Object { ($_ -replace '^\s*AllowedIPs\s*=') -split ',' } | ForEach-Object { $_.Trim() } | Where-Object { $_ })
    if ((@($list | Sort-Object) -join ' ') -ceq (@($cur.Allowed | Sort-Object) -join ' ')) { return $true }
    $new = Merge-Ranges @($list | ForEach-Object { Get-V4Bounds $_ } | Where-Object { $_ })
    $was = Merge-Ranges @($cur.Allowed | ForEach-Object { Get-V4Bounds $_ } | Where-Object { $_ })
    if (@(Get-RangeGap $new $was).Count) { return $false }
    foreach ($g in @(Get-RangeGap $was $new)) {
        if ($g.E - $g.S -gt 16) { return $false }
        for ($i = [uint64]$g.S; $i -le $g.E; $i++) { if (-not $script:AgedIps[(Format-IPv4 $i)]) { return $false } }
    }
    return $true
}

function Update-TunnelList ([switch]$NoPrompt) {
    $script:TunDeclined = $false                             # $true - человек ответил «нет», применять дальше нечего
    Write-Head 'Туннель-лист (что идёт через VPN)'
    if (-not (Test-Path $AwgExe)) { Write-Err "Не найден AmneziaWG: $AwgExe"; Add-AutoProblem 'error' 'не найден AmneziaWG'; if ($Auto) { Send-Notify 'Туннель-лист не обновлён' 'Не найден AmneziaWG.' }; return }
    if (-not (Test-Path $F.Base)) { Write-Err 'Нет конфига подключения - 4-1 (файл подключения)'; Add-AutoProblem 'error' 'нет конфига подключения'; return }
    if (-not (Test-TunnelAlive)) {
        Write-Info 'Связи с VPN сейчас нет: DNS через VPN недоступны. Свои домены - через системный DNS, если он разрешён (4-7-2),'
        Write-Info 'иначе берутся адреса с прошлого раза. Лучше повторить 2-9 (Применить) при включённом VPN.'
    }
    $b = Build-TunnelConf
    if (-not $b) { Add-AutoProblem 'error' 'конфиг туннеля не собрался'; if ($Auto) { Send-Notify 'Туннель-лист не обновлён' 'Сборка конфига не удалась, см. журнал.' }; return }
    Show-BuildSummary $b
    Write-SecretGap 'Tunnel'
    if (Test-SameTunnel $b) {
        $cur = Read-AwgConf $F.Current
        $b.EndpointIp = $cur.EpHost; $b.Count = @($cur.Allowed).Count
        Save-ApplyState $b
        Write-Ok "Адреса для VPN не изменились - VPN не перезапускаю"
        try { Confirm-TunnelTask; Confirm-WatchTask } catch { Write-ErrDetail 'Задание Планировщика' $_ }
        return
    }
    # первое применение, а туннель с нашим именем в AmneziaWG уже есть - его создавал не скрипт
    if (-not $Auto -and -not (Test-Path $F.Current) -and (Test-Path (Join-Path $AwgStoreDir "$TunnelName.conf.dpapi"))) {
        if (-not (Confirm-Action "В AmneziaWG уже есть туннель «$TunnelName», созданный не этой установкой VPN-tools. Заменить его?")) { return }
    }
    if (-not $Auto -and -not $NoPrompt -and -not (Confirm-Apply 'Применить? На время перезапуска интернет будет полностью закрыт (10-60 с)')) { $script:TunDeclined = $true; return }
    $r = Invoke-TunnelApply $b
    if ($r -in 'ok', 'warn', 'waiting') {
        Write-Log 'INFO' "Туннель-лист применён: $($b.Count) подсетей ($r)"
        try { Confirm-TunnelTask; Confirm-WatchTask } catch { Write-ErrDetail 'Задание Планировщика' $_ }
        if ($b.NoVpn -and -not $Auto -and $r -ne 'waiting') { Write-Warn 'Свои домены узнавались без VPN. Теперь он включён - повтори 2-9, чтобы узнать их через все DNS.' }
    }
    if (-not $Auto) { return }
    switch ($r) {
        'ok'         { }
        'warn'       { Add-AutoProblem 'warn' 'VPN работает, но не все проверки прошли' }
        'rolledback' { Add-AutoProblem 'error' 'новый список для VPN не прошёл проверку, вернул прежний' }
        'aborted'    { Add-AutoProblem 'error' 'не включилась блокировка, туннель не трогали' }
        'busy'       { Add-AutoProblem 'skip' 'списки применяла другая копия VPN-tools' }
        'waiting'    { Add-AutoProblem 'warn' 'список применён, но сервер VPN не отвечает; VPN включён и ждёт его' }
        'stuck'      { Add-AutoProblem 'error' 'служба туннеля не удаляется' }
        default      { Add-AutoProblem 'error' 'туннель не поднялся даже после отката, VPN выключен' }
    }
    switch ($r) {
        'ok'         { }
        'warn'       { Send-Notify 'Туннель-лист обновлён с предупреждением' 'VPN работает, но не все проверки прошли. См. журнал.' }
        'rolledback' { Send-Notify 'Туннель-лист: откат' 'Новый список не прошёл проверку, вернул предыдущий.' }
        'aborted'    { Send-Notify 'Туннель-лист не обновлён' 'Не удалось включить блокировку, туннель не трогали. См. журнал.' }
        'waiting'    { Send-Notify 'VPN: сервер не отвечает' 'Список применён, VPN остался включён и ждёт сервер. Сайты из списка VPN пока не открываются.' }
        'busy'       { Send-Notify 'Туннель-лист не обновлён' 'Списки применяла другая копия VPN-tools, туннель не трогали.' }
        'stuck'      { Send-Notify 'VPN: служба не удаляется' 'Закрой окно «Службы» или перезагрузи ПК, потом примени списки: 2-9.' }
        default      { Send-Notify 'Туннель-лист: ошибка' 'Туннель не поднялся даже после отката. VPN выключен, блокировка снята.' }
    }
}

# С этим файлом подключения VPN уже работал: рабочий конфиг собран из него
function Test-BaseProven {
    $id = (Read-AwgConf $F.Base).Id
    if ((Test-Path $F.Previous) -and (Read-AwgConf $F.Previous).Id -ceq $id) { return $true }
    return ((Test-Path $F.Current) -and -not (Get-State).ConfUnproven -and (Read-AwgConf $F.Current).Id -ceq $id)
}

# Почему файл не годится для подключения; пусто - годится
function Get-ConfProblem ([string]$Path) {
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return "Файл не найден: $Path" }
    if ((Split-Path $Path -Parent) -eq $ImportDir -and (Test-Link $Path)) { return 'В папке import лежит ссылка, а не файл - не импортирую' }
    $c = Read-AwgConf $Path
    if (-not $c.HasInterface -or -not $c.HasKey) { return 'Это не конфиг AmneziaWG: нет [Interface] или PrivateKey' }
    if ($c.Peers -ne 1) { return "Поддерживается ровно один [Peer], а в файле: $($c.Peers)" }
    if (-not $c.EpHost) { return 'В конфиге нет Endpoint' }
    if ($c.EpHost -match ':') { return 'Адрес сервера в конфиге задан по IPv6, а VPN-tools работает только с IPv4. Нужен конфиг с IPv4 или именем сервера.' }
    return ''
}
# Спрашивать файл .conf, пока не найдётся подходящий. Пусто - отмена
function Select-ConfFile {
    $offered = $false
    for ($n = 0; $n -lt 30; $n++) {                         # предел - на случай окна без клавиатуры: пустые ответы без конца
        $p = "$(Read-Host '  Путь к .conf (Enter - взять из папки import, 0 - отмена)')".Trim().Trim('"')
        if ($p -eq '0') { return '' }
        try { Repair-ImportDir } catch { Write-ErrDetail 'Папка import' $_; return '' }     # пока ждали ответа, папку могли подменить
        if (-not $p) {
            $files = @(Get-ChildItem -Path $ImportDir -Filter '*.conf' -File -ErrorAction SilentlyContinue | Where-Object { -not (Test-Link $_.FullName) })
            if ($files.Count -eq 0) {
                Write-Warn 'В папке import нет .conf'
                if (-not $offered) {
                    $offered = $true
                    if (Confirm-Action 'Открыть папку import в Проводнике?') { Start-Process -FilePath (Join-Path $env:WINDIR 'explorer.exe') -ArgumentList "`"$ImportDir`"" }
                }
                Write-Info 'Положи файл в папку и нажми Enter - проверю ещё раз. Передумал - 0.'
                continue
            }
            if ($files.Count -eq 1) { $p = $files[0].FullName }
            else {
                for ($i = 0; $i -lt $files.Count; $i++) { Write-Host ('  {0,2}) {1}' -f ($i + 1), $files[$i].Name) }
                $k = 0
                if (-not [int]::TryParse((Read-Host '  Номер файла'), [ref]$k) -or $k -lt 1 -or $k -gt $files.Count) { Write-Err 'Нет такого номера'; continue }
                $p = $files[$k - 1].FullName
            }
            Write-Info "Файл: $(Split-Path $p -Leaf)"
        }
        $why = Get-ConfProblem $p
        if (-not $why) { return $p }
        Write-Err $why
        Write-Info 'Можно попробовать ещё раз: Enter - снова из папки import, или вставь путь к другому файлу. Передумал - 0.'
    }
    return ''
}

function Import-AwgConf ([switch]$NoBuild) {
    Write-Head 'Импорт конфига AmneziaWG (.conf)'
    Write-Info 'Подойдёт конфиг от любого источника: свой сервер, Amnezia Premium, другой провайдер.'
    Write-Info 'Перетаскивание сюда не работает: окно запущено от администратора, Windows это запрещает.'
    Write-Info 'Два способа:'
    Write-Info "  1) положи .conf в папку $ImportDir и нажми Enter (после импорта файл оттуда удалится);"
    Write-Info '  2) ПКМ по файлу -> «Копировать как путь» (или Ctrl+Shift+C), вставь сюда (ПКМ или Ctrl+V).'
    $p = Select-ConfFile
    if (-not $p) { Write-Info 'Импорт отменён, ничего не изменилось.'; return }
    $c = Read-AwgConf $p
    $text = [System.IO.File]::ReadAllText($p)
    # прежний файл подключения не терять: рабочий - в base-good.conf до первого ответа нового сервера
    if ((Test-Path $F.Base) -and [System.IO.File]::ReadAllText($F.Base) -cne $text) {
        if (-not (Test-BasePending) -and (Test-BaseProven)) { Copy-Item $F.Base $F.BaseGood -Force -ErrorAction Stop }
        else { Copy-Item $F.Base $F.BaseFailed -Force -ErrorAction Stop }       # прежний сам ни разу не подключался
    }
    [System.IO.File]::WriteAllText($F.Base, $text, $Utf8NoBom)
    if ([System.IO.File]::ReadAllText($F.Base) -cne $text) { Write-Err 'Конфиг не записался - файл импорта не удаляю'; return }
    Write-Ok "Конфиг сохранён в защищённую папку (сервер $(Hide-Host $c.EpHost):$($c.EpPort))"
    if ((Split-Path $p -Parent) -eq $ImportDir) {
        Remove-Item -LiteralPath $p -Force
        Write-Ok 'Файл из папки import удалён (ключ остался только в защищённой папке)'
    } else {
        Write-Warn "В исходном файле $p лежит приватный ключ - удали его, если он больше не нужен."
    }
    if (Test-BasePending) { Write-Info 'Прежний рабочий конфиг сохранён: если новый не подключится, скрипт вернёт его сам.' }
    if ($NoBuild) { return }
    if (Confirm-Apply 'Собрать списки и подключить VPN сейчас?') { Invoke-ApplyChanges }
    elseif (Test-BasePending) { Write-Info 'Новый конфиг заработает после 2-9 (Применить). До этого пункт 1 включает VPN с прежним.' }
}

# Записать в рабочий конфиг свежий адрес сервера. У сервера их несколько и текущий молчит - берётся следующий
function Update-EndpointIp {
    if (-not (Test-Path $F.Current)) { Write-Err 'Нет конфига'; return $false }
    $cur = Read-AwgConf $F.Current
    $base = Get-BaseForConf $cur            # адрес берётся у того сервера, чьи ключи в рабочем конфиге
    if (-not $base) { Write-Err 'Рабочий конфиг собран из другого файла подключения - примени новый: 2-9'; return $false }
    if (-not (Stop-TunnelSvc)) { return $false }
    $script:EndpointIps = @()
    $ip = Resolve-Endpoint $base.EpHost
    if (-not $ip) { Write-Err "Не удалось узнать IP сервера $(Hide-Host $base.EpHost)"; return $false }
    $all = @($script:EndpointIps)
    if ($all.Count -gt 1 -and $all -contains $cur.EpHost) { $ip = $all[([array]::IndexOf($all, $cur.EpHost) + 1) % $all.Count] }
    Set-ConfEndpoint $ip $base.EpPort
    Set-StateValue 'EndpointIp' $ip
    Write-Ok "IP сервера$(if ($ip -eq $cur.EpHost) { " прежний: $ip" } else { " обновлён: $ip" })"
    return $true
}
function Set-ConfEndpoint ([string]$Ip, $Port) {
    [System.IO.File]::WriteAllText($F.Current, (Build-AwgText (Read-AwgConf $F.Current).Lines @() "${Ip}:$Port" -KeepAllowed), $Utf8NoBom)
}

$script:ShownVpn = $null          # что про VPN было написано в меню: $true - работает
function Switch-Tunnel {
    if (-not (Enter-ApplyLock 3)) { Write-Err $LockBusyText; return }
    try { Switch-TunnelLocked } finally { Exit-ApplyLock }
}
# Пункт 1. 1-y - подключить заново, 1-n - выключить: что бы ни было сейчас. vpn on, vpn off, vpn off 10, vpn restart - то же, что снаружи (4-11)
function Switch-TunnelLocked {
    $on = Test-TunnelRunning
    $ans = Pop-Line Answer; $c = Pop-Line Choice; $x = Pop-Line Extra
    if ($c) {
        $w = Get-VpnWord "$c $x"
        if ($w) { [void](Set-VpnState $w.Word $w.Min) } else { Write-Err 'Минут может быть от 1 до 1440 (сутки)' }
        return
    }
    if (-not $ans -and $null -ne $script:ShownVpn -and $script:ShownVpn -ne $on) {
        # в меню было другое: VPN включили или выключили в окне AmneziaWG или командой vpn. Сделать наоборот было бы неожиданно
        Write-Info "VPN уже $(if ($on) { 'включён' } else { 'выключен' }): это сделали не в этом окне, пока меню было на экране."
        $script:ShownVpn = $on
        if (-not (Confirm-Action $(if ($on) { 'Выключить его?' } else { 'Включить его?' }))) { return }
    }
    [void](Set-VpnState $(if ($ans -eq 'y') { 'restart' } elseif ($ans -eq 'n' -or $on) { 'off' } else { 'on' }))
}
# Что набрали после vpn: «off 10», «off-10», «щаа». Word - on, off, restart или status, Min - минуты. Пусто - не понял
function Get-VpnWord ([string]$Text) {
    if ("$Text".Trim() -notmatch '^(on|off|restart|status|щт|щаа|куыефке|ыефегы)(?:[\s-]+(\d{1,4}))?$') { return }
    $w = switch ($Matches[1]) { 'щт' { 'on' } 'щаа' { 'off' } 'куыефке' { 'restart' } 'ыефегы' { 'status' } default { "$_".ToLowerInvariant() } }
    $m = [int]"0$($Matches[2])"
    if ($Matches[2] -and ($w -ne 'off' -or $m -lt 1 -or $m -gt 1440)) { return }
    return [pscustomobject]@{ Word = $w; Min = $m }
}
# Одним словом: on - работает, wait - включён, но сервер молчит, off - выключен. Прав администратора не нужно
function Get-VpnState {
    if (-not (Test-TunnelRunning)) { return 'off' }
    $me = Get-TunnelAddress
    if ($me) { foreach ($ip in $DnsMain) { if (Test-Tcp $ip 443 2000 $me) { return 'on' } } }
    return 'wait'
}
# $Word: on - включить, restart - подключить заново, off - выключить; $Min - на сколько минут, 0 - пока не включат.
# Возвращает 0 - готово, 1 - не вышло, 2 - включён, но сервер молчит
function Set-VpnState ([string]$Word, [int]$Min = 0) {
    $run = Test-TunnelRunning
    $was = Get-PauseEnd 'VpnPause'
    if ($Word -eq 'off') {
        if (-not $run -and -not ($Min -and $was)) {
            if ($was) { Clear-Pause 'VpnPause'; Set-TunnelAuto $false }             # был выключен на время, а теперь - пока не включат
            Write-Ok "VPN и так выключен$(if ($Min) { ', сам не включится' })"
            return 0
        }
        if ($Min) { Set-Pause 'VpnPause' $Min }                                   # сначала срок: прервут - VPN всё равно вернётся
        if ($Min -and $run -and -not (Test-PauseTask)) {
            Clear-Pause 'VpnPause'
            Write-Err 'VPN не выключаю: включить его обратно будет некому, задание Планировщика не создалось. Открой окно VPN-tools: оно напишет причину.'
            return 1
        }
        if ($run -and -not (Stop-Tunnel -Keep:($Min -gt 0))) { if ($Min) { Clear-Pause 'VpnPause' }; return 1 }
        if (-not $Min -and $was) { Clear-Pause 'VpnPause' }
        Clear-DnsClientCache                                                      # без старых ответов DNS, полученных через VPN
        Write-Ok "VPN отключён$(if ($Min) { "$(Get-PauseText 'VpnPause'), потом включится сам" })"
        return 0
    }
    if ($Word -eq 'on' -and $run -and (Get-VpnState) -eq 'on') { if ($was) { Clear-Pause 'VpnPause' }; Write-Ok 'VPN и так работает'; return 0 }
    return (Connect-Tunnel $run)
}
# Включить VPN или подключить заново ($Again). Возвращает то же, что Set-VpnState
function Connect-Tunnel ([bool]$Again) {
    if (-not (Test-Path $F.Current)) { Write-Err 'Нет собранного конфига - 2-9 (применить); если нет файла подключения - 4-1'; return 1 }
    Confirm-StopAmneziaVpn
    foreach ($c in (Get-Conflicts)) { Write-Warn $c }
    if (Test-BasePending) { Write-Info 'Импортированный конфиг ещё не применён - подключаю с прежним. Применить новый: 2-9.' }
    Write-Info $(if ($Again) { 'Подключаю заново...' } else { 'Подключаю...' })
    if (-not (Start-Tunnel)) { return 1 }
    $h = Test-TunnelHealthy 40
    if (-not $h.Handshake) {
        Write-Warn 'Сервер не ответил. Узнаю его адрес заново и пробую ещё раз.'
        $h = Connect-OtherIp $h 40
    }
    if ($h.Ok) { Write-Ok "VPN подключён ($($h.Message))"; return 0 }
    if ($h.Handshake) { Write-Warn "VPN подключён, но не всё в порядке: $($h.Message)"; return $(if ($h.ViaTunnel -and $h.Tcp) { 0 } else { 2 }) }
    Write-Err "Сервер VPN не отвечает ($($h.Message))"
    if (-not (Test-TunnelRunning)) { return 1 }
    Write-WaitText
    return 2
}

# ---------------- 4-11: команда vpn для других скриптов ----------------
# VPN-tools.cmd on, off, off 10, restart, status. Возвращает код выхода: 0 - готово (status: работает), 1 - не вышло (status:
# выключен), 2 - сервер молчит, 3 - VPN-tools занят, 4 - команда не понята, 5 - нет прав администратора
function Invoke-VpnCommand ([string]$Text) {
    $w = Get-VpnWord $Text
    if (-not $w) { Write-Host 'vpn on | vpn off | vpn off 10 (минут, до 1440) | vpn restart | vpn status'; return 4 }
    if (Test-StopOnly) { Write-Err 'VPN управляет другая программа: режим «только стоп-лист» (4-8)'; return 1 }
    if ($w.Word -eq 'status') { $st = Get-VpnState; Write-Host $st; return @{ on = 0; off = 1; wait = 2 }[$st] }
    if (-not $IsAdmin) { return (Invoke-VpnByTask $w) }
    Write-Log 'MENU' ">>> vpn $($w.Word)$(if ($w.Min) { " $($w.Min)" })"
    try { Clear-StaleLockdown } catch { Write-ErrDetail 'Аварийная блокировка' $_ }
    if (-not (Enter-ApplyLock (Get-LockWait))) { Write-Err $LockBusyText; return 3 }
    try { return (Set-VpnState $w.Word $w.Min) } finally { Exit-ApplyLock }
}
# Задание «Команда vpn». Через корень: на саму папку «VPN-tools» у обычного окна прав может не быть
function Get-ComTask {
    $sch = New-Object -ComObject Schedule.Service
    $sch.Connect()
    return $sch.GetFolder('\').GetTask("$($TaskPath.Trim('\'))\$VpnTaskName")
}
# Окно без прав администратора. Команды, набранные одновременно, идут по очереди: у задания один итог на всех, и вторая прочла бы чужой
function Invoke-VpnByTask ($W) {
    $m = $null; $mine = $true
    try { $m = New-Object System.Threading.Mutex($false, $VpnQueueName); $mine = Wait-Lock $m (1000 * (Get-LockWait)) } catch { Write-Log 'DETAIL' "Очередь команд vpn: $($_.Exception.Message)" }
    if (-not $mine) { $m.Dispose(); Write-Err $LockBusyText; return 3 }
    try { return (Invoke-VpnTaskRun $W) } finally { if ($m) { try { $m.ReleaseMutex() } catch { }; $m.Dispose() } }
}
# Команду выполняет задание от SYSTEM. Его нет - разрешение спросит Windows
function Invoke-VpnTaskRun ($W) {
    $arg = "$($W.Word)$(if ($W.Min) { "-$($W.Min)" })"
    $why = ''
    $t = try { Get-ComTask } catch { $why = $_.Exception.Message.Trim(); $null }
    $code = 1
    if ($t) {
        $was = $t.LastRunTime; $at = Get-Date
        [void]$t.Run($arg)
        while ($true) {
            Start-Sleep -Milliseconds 300
            $t = Get-ComTask; $sec = ((Get-Date) - $at).TotalSeconds
            if ($t.LastRunTime -ne $was -and $t.State -notin 2, 4) { $code = [int]$t.LastTaskResult; break }      # 2 - в очереди, 4 - идёт
            if ($sec -gt 600 -or ($sec -gt 30 -and $t.LastRunTime -eq $was)) { Write-Err "Задание «$VpnTaskName» не запустилось или не кончилось. Включи 4-11 заново."; return 1 }
        }
    } else {
        Write-Info "Задание «$VpnTaskName» недоступно ($why), поэтому разрешение спросит Windows. Чтобы не спрашивала - 4-11-y в окне VPN-tools."
        try { $code = (Start-Process -FilePath $PsExe -Verb RunAs -WindowStyle Hidden -Wait -PassThru -ErrorAction Stop -ArgumentList (Get-OwnArgs "-VpnCommand $arg")).ExitCode }
        catch { Write-Err 'Без разрешения VPN не переключить.'; return 5 }
    }
    if ($code -notin 0..5) { Write-Log 'DETAIL' "Команда vpn прервана, код Windows $code"; $code = 1 }      # задание оборвали: у Windows свои коды, бывают и отрицательные
    switch ($code) {
        0       { Write-Ok $(if ($W.Word -eq 'off') { "VPN отключён$(Get-PauseText 'VpnPause')" } else { 'VPN подключён' }) }
        2       { Write-Warn 'VPN включён, но сервер не отвечает' }
        3       { Write-Err $LockBusyText }
        default { Write-Err 'Не вышло. Причина - в журнале VPN-tools (7-4)' }
    }
    return $code
}

# Узнать адреса сервера заново и попробовать каждый по разу. Возвращает последнюю проверку
function Connect-OtherIp ($Health, [int]$WaitSec) {
    for ($i = 0; $i -lt 4; $i++) {
        if (-not (Update-EndpointIp)) { [void](Start-Tunnel); break }           # адрес узнать не вышло - ждать по прежнему
        if (-not (Start-Tunnel)) { break }
        $Health = Test-TunnelHealthy $WaitSec
        if ($Health.Handshake -or @($script:EndpointIps).Count -le $i + 1) { break }
    }
    return $Health
}

# Другие включённые туннели AmneziaWG и WireGuard. Имя туннеля - это и имя его адаптера
function Get-OtherTunnels {
    return (Get-Snap 'другие туннели' {
        @(Get-Service -ErrorAction SilentlyContinue | Where-Object { "$($_.Status)" -eq 'Running' -and $_.Name -match '^(AmneziaWGTunnel|WireGuardTunnel)\$.+$' -and $_.Name -ne $TunnelService -and $_.Name -notmatch 'AmneziaVPN' } | ForEach-Object { $_.Name -replace '^[^$]+\$' })
    })
}
# Забирает ли другой туннель адреса, которые нужны VPN-tools. Смотрит маршруты, а не конфиг: ключи не читаются
function Get-TunnelClash ([string]$Alias) {
    $r = [pscustomobject]@{ Name = $Alias; Known = $false; Full = $false; Hits = @() }
    $own = @(Get-NetIPAddress -InterfaceAlias $Alias -AddressFamily IPv4 -ErrorAction SilentlyContinue | ForEach-Object { "$($_.IPAddress)/32" })
    $rt = @(Get-NetRoute -InterfaceAlias $Alias -AddressFamily IPv4 -ErrorAction SilentlyContinue | ForEach-Object { "$($_.DestinationPrefix)" } |
            Where-Object { $_ -and $_ -notlike '224.*' -and $_ -ne '255.255.255.255/32' -and $own -notcontains $_ } | Select-Object -Unique)
    if (-not $rt.Count) { return $r }
    $r.Known = $true
    if ($rt -contains '0.0.0.0/0' -or ($rt -contains '0.0.0.0/1' -and $rt -contains '128.0.0.0/1')) { $r.Full = $true; return $r }
    $need = @($DnsReserve | ForEach-Object { Get-V4Bounds $_ })
    if (Test-Path $F.Current) { $need += @((Read-AwgConf $F.Current).Allowed | ForEach-Object { Get-V4Bounds $_ } | Where-Object { $_ }) }
    foreach ($x in @($rt | Select-Object -First 300)) {
        $b = Get-V4Bounds $x
        if ($b) { foreach ($n in $need) { if ($b.S -le $n.E -and $n.S -le $b.E) { $r.Hits += $x; break } } }
    }
    return $r
}
# Что не так и что делать; пусто - туннели друг другу не мешают
function Get-ClashText ($Clash) {
    if ($Clash.Full) { return @("Туннель «$($Clash.Name)» забирает весь трафик - вместе с VPN-tools он работать не может", 'выключи один из них или оставь в строке AllowedIPs того туннеля только его сеть') }
    if ($Clash.Hits.Count) {
        $few = @($Clash.Hits | Select-Object -First 5 | ForEach-Object { $_ -replace '/32$' }) -join ', '
        return @("Туннель «$($Clash.Name)» забирает адреса, которые нужны VPN-tools: $few$(if ($Clash.Hits.Count -gt 5) { " и ещё $($Clash.Hits.Count - 5)" })", 'убери их из строки AllowedIPs того туннеля: из-за общих адресов окно AmneziaWG выключает один из туннелей')
    }
    return @()
}

function Get-Conflicts {
    $out = @()
    foreach ($s in @(Get-Service -ErrorAction SilentlyContinue | Where-Object { $_.Status -eq 'Running' })) {
        if ($s.Name -match 'AmneziaVPN') { $out += "Запущена служба AmneziaVPN ($($s.Name)) - её KillSwitch и маршруты могут мешать (7-6-1 - остановить)" }
    }
    foreach ($n in @(Get-OtherTunnels)) { $t = @(Get-ClashText (Get-TunnelClash $n)); if ($t.Count) { $out += "$($t[0]): $($t[1])" } }
    return $out
}

function Test-AmneziaVpnRunning {
    return (@(Get-Service -ErrorAction SilentlyContinue | Where-Object { $_.Name -match 'AmneziaVPN' -and $_.Status -eq 'Running' }).Count -gt 0) -or
           (@(Get-Process -Name 'AmneziaVPN' -ErrorAction SilentlyContinue).Count -gt 0)
}

# Предложить остановить AmneziaVPN перед работой с туннелем
function Confirm-StopAmneziaVpn {
    if ($Auto -or $VpnCommand -or $WatchTunnel -or $SyncAdapters -or $CheckTunnel -or -not (Test-AmneziaVpnRunning)) { return }      # спросить некого
    Write-Warn 'Запущена AmneziaVPN - её KillSwitch и маршруты могут мешать'
    if (Confirm-Action 'Остановить AmneziaVPN сейчас?') { Stop-AmneziaVpn }
}

function Stop-ServiceHard ([string]$Name) {
    $svc = Get-Service -Name $Name -ErrorAction SilentlyContinue
    if (-not $svc -or $svc.Status -ne 'Running') { return $true }
    try { Stop-Service -Name $Name -Force -ErrorAction Stop } catch { Write-Log 'DETAIL' "Stop-Service ${Name}: $($_.Exception.Message)" }
    for ($i = 0; $i -lt 10; $i++) { $svc.Refresh(); if ($svc.Status -eq 'Stopped') { return $true }; Start-Sleep -Milliseconds 500 }
    $cim = Get-CimInstance -ClassName Win32_Service -Filter "Name='$Name'" -ErrorAction SilentlyContinue
    Write-Log 'DETAIL' "Служба $Name штатно не остановилась: CanStop=$($svc.CanStop), состояние=$($svc.Status), PID=$($cim.ProcessId), запуск=$($cim.StartMode) - завершаю процесс"
    if ($cim -and $cim.ProcessId) {
        try { Stop-Process -Id $cim.ProcessId -Force -ErrorAction Stop } catch { Write-ErrDetail "Завершение процесса службы $Name (PID $($cim.ProcessId))" $_; return $false }
    }
    Start-Sleep -Seconds 3
    $svc.Refresh()
    if ($svc.Status -eq 'Running') {
        Write-Log 'DETAIL' "Служба $Name снова запущена - вероятно, в её свойствах настроен перезапуск при сбое"
        return $false
    }
    return $true
}

function Stop-AmneziaVpn {
    Write-Head 'Остановка AmneziaVPN'
    $procs = @(Get-Process -Name 'AmneziaVPN' -ErrorAction SilentlyContinue)
    if ($procs.Count) {
        if (Confirm-Action 'Приложение AmneziaVPN запущено. Закрыть его?') { $procs | Stop-Process -Force; Write-Ok 'Приложение закрыто' }
    }
    $svcs = @(Get-Service -ErrorAction SilentlyContinue | Where-Object { $_.Name -match 'AmneziaVPN' })
    if ($svcs.Count -eq 0) { Write-Ok 'Служб AmneziaVPN нет'; return }
    foreach ($s in $svcs) {
        if ($s.Status -ne 'Running') { Write-Info "$($s.Name): уже остановлена"; continue }
        if (Stop-ServiceHard $s.Name) { Write-Ok "Служба $($s.Name) остановлена" }
        else {
            Write-Err "Служба $($s.Name) не останавливается или сразу запускается снова (подробности в журнале)"
            Write-Info 'Если она перезапускается сама: 7-6-2 (выключить автозапуск), потом снова 7-6-1. Надёжнее всего - удалить AmneziaVPN.'
        }
    }
    $autoSvc = @($svcs | Where-Object { "$($_.StartType)" -eq 'Automatic' })
    if ($autoSvc.Count) { Write-Info 'Автозапуск службы включён - после перезагрузки она снова запустится. Выключить: 7-6-2.' }
}

function Get-StatusText ($Status) {
    switch ("$Status") {
        'Up' { 'подключён' } 'Disconnected' { 'не подключён' } 'Disabled' { 'отключён' } 'Not Present' { 'нет устройства' }
        'Running' { 'работает' } 'Stopped' { 'остановлена' } 'StartPending' { 'запускается' } 'StopPending' { 'останавливается' }
        default { "$Status" }
    }
}
function Get-StartTypeText ($Type) {
    switch ("$Type") { 'Automatic' { 'автоматический' } 'Manual' { 'вручную' } 'Disabled' { 'отключён' } default { "$Type" } }
}
function Set-ServiceStart ([string]$Name, [string]$Type) {
    try { Set-Service -Name $Name -StartupType $Type -ErrorAction Stop } catch { Write-ErrDetail "$Name" $_; return }
    $now = "$((Get-Service -Name $Name -ErrorAction SilentlyContinue).StartType)"
    if ($now -and $now -ne $Type) { Write-Err "$Name : тип запуска не изменился ($(Get-StartTypeText $now))"; return }
    Write-Ok "$Name : автозапуск $(if ($Type -eq 'Automatic') { 'включён' } else { 'выключен' })"
}
# 7-6
function Set-AmneziaVpnMenu {
    Write-Head 'Программа AmneziaVPN'
    Write-Info "1 - остановить её. Сейчас: $(Get-AvText)"
    Write-Info "2 - включить или выключить её автозапуск. Сейчас: $(Get-AvText -Autostart)"
    $a = Read-LineChoice (Pop-Line Choice) '  Выбор (1/2, Enter - ничего)' ([ordered]@{ '^1$' = '1'; '^2$' = '2' }) 'Нужна цифра 1 или 2.'
    if ($a -eq '1') { Stop-AmneziaVpn } elseif ($a) { Switch-AmneziaVpnAutostart }
}

function Switch-AmneziaVpnAutostart {
    Write-Head 'Автозапуск службы AmneziaVPN'
    $svcs = @(Get-Service -ErrorAction SilentlyContinue | Where-Object { $_.Name -match 'AmneziaVPN' -and $_.Name -notlike 'AmneziaWGTunnel*' })
    if ($svcs.Count -eq 0) { Write-Ok 'Служб AmneziaVPN нет'; return }
    foreach ($s in $svcs) { Write-Info "$($s.Name): запуск $(Get-StartTypeText $s.StartType), $(Get-StatusText $s.Status)" }
    $autoSvc = @($svcs | Where-Object { "$($_.StartType)" -eq 'Automatic' })
    if ($autoSvc.Count) {
        if (Confirm-Action 'Выключить автозапуск (тип запуска «Вручную»)?') {
            foreach ($s in $autoSvc) { Set-ServiceStart $s.Name 'Manual' }
            Set-StateValue 'AmneziaAutostartWas' 'Automatic'
        }
    } elseif (Confirm-Action 'Включить автозапуск обратно (тип запуска «Автоматически»)?') {
        foreach ($s in $svcs) { Set-ServiceStart $s.Name 'Automatic' }
        Set-StateValue 'AmneziaAutostartWas' ''
    }
}


# =====================================================================
#   DNS
# =====================================================================
$DnsPolicyKey = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient'

function Get-RegValue ([string]$Path, [string]$Name) {
    try { return (Get-ItemProperty -Path $Path -Name $Name -ErrorAction Stop).$Name } catch { return $null }
}
function Set-RegDword ([string]$Path, [string]$Name, [int]$Value) {
    if (-not (Test-Path $Path)) { New-Item -Path $Path -Force | Out-Null }
    New-ItemProperty -Path $Path -Name $Name -Value $Value -PropertyType DWord -Force | Out-Null
}

# Шифрование DNS, настроенное в параметрах адаптера (Параметры -> Сеть -> DNS: «зашифровано»).
# Флаги DohFlags: 1 - DoH (авто-шаблон), 2 - DoH (свой шаблон), 4 - разрешён откат на незашифрованный.
function Get-AdapterDohState {
    $out = @()
    foreach ($alias in (Get-PhysicalAdapters)) {
        $na = Get-NetAdapter -Name $alias -ErrorAction SilentlyContinue
        if (-not $na) { continue }
        $servers = @((Get-DnsClientServerAddress -InterfaceAlias $alias -AddressFamily IPv4 -ErrorAction SilentlyContinue).ServerAddresses)
        # DNS по IPv6 - только если IPv6 на адаптере включён; fec0:... Windows подставляет сама, таких серверов нет
        if ((Get-NetAdapterBinding -Name $alias -ComponentID ms_tcpip6 -ErrorAction SilentlyContinue).Enabled) {
            $servers += @((Get-DnsClientServerAddress -InterfaceAlias $alias -AddressFamily IPv6 -ErrorAction SilentlyContinue).ServerAddresses | Where-Object { $_ -match ':' -and $_ -notlike 'fec0:*' })
        }
        if ($servers.Count -eq 0) { continue }
        $base = "HKLM:\SYSTEM\CurrentControlSet\Services\Dnscache\InterfaceSpecificParameters\$($na.InterfaceGuid)\DohInterfaceSettings\Doh"
        $list = @()
        foreach ($srv in $servers) {
            $fl = Get-RegValue "$base$(if ($srv -match ':') { '6' })\$srv" 'DohFlags'
            $mode = 'нет'
            if ($null -ne $fl) { $fl = [int64]$fl; if ($fl -band 3) { $mode = if ($fl -band 4) { 'откат' } else { 'да' } } }
            else {
                # на адаптере не настроено, но Windows сама переходит на DoH у серверов с AutoUpgrade
                $g = Get-DnsClientDohServerAddress -ServerAddress $srv -ErrorAction SilentlyContinue | Select-Object -First 1
                if ($g.AutoUpgrade) { $mode = if ($g.AllowFallbackToUdp) { 'откат' } else { 'да' } }
            }
            $list += [pscustomobject]@{ Ip = $srv; Mode = $mode }
        }
        $out += [pscustomobject]@{ Alias = $alias; Servers = $list }
    }
    return $out
}

# policy - VPN-tools (4-2, политика требует DoH); adapter - на адаптерах, все серверы без отката; partial; none
function Get-DnsEncryption { return (Get-Snap 'DNS' { Find-DnsEncryption }) }
function Find-DnsEncryption {
    $pol = Get-RegValue $DnsPolicyKey 'DoHPolicy'
    if ($pol -eq 3) { return 'policy' }
    if ($pol -eq 1) { if ((Get-RouterDns) -eq 'yes') { return 'router' }; return 'none' }              # политика запрещает DoH - настройки адаптеров не действуют
    $st = @(Get-AdapterDohState)
    if ($st.Count -eq 0) { if ((Get-RouterDns) -eq 'yes') { return 'router' }; return 'none' }
    $all = @($st | ForEach-Object { $_.Servers })
    $yes = @($all | Where-Object { $_.Mode -eq 'да' }).Count
    if ($yes -eq $all.Count) { return 'adapter' }
    if (@($all | Where-Object { $_.Mode -ne 'нет' }).Count) { return 'partial' }
    if ((Get-RouterDns) -eq 'yes') { return 'router' }
    return 'none'
}
function Get-DnsEncText ([switch]$Short) {
    switch (Get-DnsEncryption) {
        'policy'  {
            if ((Get-DnsVariant) -eq 2) { return 'шифрованный, напрямую' }
            if (Test-TunnelAlive) { return 'шифрованный, через VPN' }
            return "шифрованный, напрямую ($(if ((Get-AwgStatus).Running) { 'VPN не отвечает' } else { 'VPN выключен' }))"
        }
        'adapter' { if ($Short) { return 'шифрованный (на адаптере)' } else { return 'шифрованный - настроен на адаптере (Параметры Windows -> Сеть -> DNS)' } }
        'router'  { if ($Short) { return 'шифрует роутер' } else { return 'шифрует роутер (по твоему ответу, 4-7-1)' } }
        'partial' { if ($Short) { return 'шифруется НЕ ВЕЗДЕ' } else { return 'шифруется не везде (часть серверов без шифрования или с откатом на обычный)' } }
        default   {
            if (Get-PauseEnd 'DnsPause') { return "обычный$(Get-PauseText 'DnsPause'), потом шифрованный" }
            if (Test-RouterAsk) { return 'обычный; шифрует ли его роутер в этой сети, не сказано: 4-7-1' }
            return 'обычный, не шифруется'
        }
    }
}

# Отвечает ли DoH-сервер: соединение и TLS с проверкой сертификата. TCP может проходить, а TLS сеть - обрывать
function Test-DohServer ([string]$Ip, [string]$HostName, [int]$Ms = 2000) {
    $c = $null; $s = $null
    try {
        $c = New-Object System.Net.Sockets.TcpClient
        $ar = $c.BeginConnect($Ip, 443, $null, $null)
        if (-not $ar.AsyncWaitHandle.WaitOne($Ms)) { return $false }
        $c.EndConnect($ar)
        $c.ReceiveTimeout = $Ms; $c.SendTimeout = $Ms
        $s = New-Object System.Net.Security.SslStream($c.GetStream(), $false)
        $s.AuthenticateAsClient($HostName, $null, [System.Security.Authentication.SslProtocols]::Tls12, $false)
        return [bool]$s.IsAuthenticated
    } catch { Write-Log 'DETAIL' "DoH ${Ip}: $($_.Exception.Message)"; return $false }
    finally { if ($s) { $s.Dispose() }; if ($c) { $c.Close() } }
}

function Get-Dns53Rules {
    if ($null -ne $script:Snap) { return @(Get-GroupRules $SysGroup | Where-Object { $RuleDns53 -contains $_.DisplayName }) }
    return @($RuleDns53 | ForEach-Object { Get-NetFirewallRule -DisplayName $_ -ErrorAction SilentlyContinue })
}

function Get-Dns53State {
    $r = @(Get-Dns53Rules)
    if ($r.Count -eq 0) { return 'нет правил' }
    $on = @($r | Where-Object { "$($_.Enabled)" -eq 'True' }).Count
    if ($on -eq $r.Count) { return 'закрыт' }
    if ($on -eq 0) { return 'ОТКРЫТ' }
    return 'частично'
}

# Исходный DNS одного адаптера - для возврата (4-2-1)
function Get-DnsBackupItem ([string]$Alias) {
    $na = Get-NetAdapter -Name $Alias -ErrorAction SilentlyContinue
    if (-not $na) { return }
    $static = Get-RegValue "HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\$($na.InterfaceGuid)" 'NameServer'
    $servers = @((Get-DnsClientServerAddress -InterfaceAlias $Alias -AddressFamily IPv4 -ErrorAction SilentlyContinue).ServerAddresses)
    $v6 = (Get-NetAdapterBinding -Name $Alias -ComponentID ms_tcpip6 -ErrorAction SilentlyContinue).Enabled
    return [pscustomobject]@{ Alias = $Alias; Guid = "$($na.InterfaceGuid)"; Static = "$static"; Servers = $servers; IPv6 = [bool]$v6 }
}
function Save-DnsBackup {
    $left = @()
    if (Test-Path $F.DnsBackup) {                   # исходные настройки сохраняются один раз
        $old = $null
        try { $old = Get-Content $F.DnsBackup -Raw -Encoding UTF8 | ConvertFrom-Json } catch { Write-Log 'DETAIL' "dns-backup.json: $($_.Exception.Message)" }
        if (-not $old -or -not $old.Partial) { return }
        $left = @($old.Adapters)                    # адаптеры, которым 4-2-1 ещё не вернул DNS (их не было): их записи нужны
    }
    $b = [pscustomobject]@{
        Date = (Get-Date -Format 'yyyy-MM-dd HH:mm')
        KeyExisted = [bool](Test-Path $DnsPolicyKey)
        DoHPolicy = Get-RegValue $DnsPolicyKey 'DoHPolicy'
        DisableSmart = Get-RegValue $DnsPolicyKey 'DisableSmartNameResolution'
        Adapters = @(foreach ($alias in (Get-PhysicalAdapters)) { if (@($left | ForEach-Object { $_.Alias }) -notcontains $alias) { Get-DnsBackupItem $alias } }) + $left
    }
    [System.IO.File]::WriteAllText($F.DnsBackup, ($b | ConvertTo-Json -Depth 5), $Utf8NoBom)
    Write-Ok 'Прежние настройки DNS сохранены (вернуть - 4-2-1)'
}

# В 4-2 вариант 2 или 3, а адаптер появился позже (Wi-Fi, другой порт): политика требует шифрования на всех адаптерах, а DNS там
# обычный - имена не находились бы. Ставим те же серверы; прежние запоминаем, чтобы 4-2-1 их вернул.
# Адаптеры, которые уже есть в сохранённых настройках, не трогаются: DNS на них могли сменить вручную
function Sync-DnsAdapters {
    # IPv6 выключил скрипт - выключить и на новом адаптере, при любом варианте DNS. V6Keep - человек включил его сам (4-5-y)
    if (@(Get-StateList 'V6Off').Count -and -not (Get-State).V6Keep) { foreach ($a in @(Get-PhysicalAdapters | Where-Object { (Get-NetAdapterBinding -Name $_ -ComponentID ms_tcpip6 -ErrorAction SilentlyContinue).Enabled })) { Set-IPv6Binding $a $false } }
    if (-not (Test-Path $F.DnsBackup)) { return }
    if ((Get-RegValue $DnsPolicyKey 'DoHPolicy') -ne 3) { Complete-DnsRestore; return }
    $b = $null
    try { $b = Get-Content $F.DnsBackup -Raw -Encoding UTF8 | ConvertFrom-Json } catch { Write-Log 'DETAIL' "Сохранённые настройки DNS не читаются: $($_.Exception.Message)" }
    if (-not $b) { return }
    $known = @($b.Adapters | ForEach-Object { $_.Alias })
    $phys = @(Get-PhysicalAdapters)
    foreach ($alias in @($phys | Where-Object { $known -notcontains $_ })) {
        $item = Get-DnsBackupItem $alias
        if (-not $item) { continue }
        $old = @($b.Adapters)
        try {
            $b.Adapters = @($old) + @($item)                  # сначала копия, потом замена: обрыв посередине ничего не потеряет
            [System.IO.File]::WriteAllText($F.DnsBackup, ($b | ConvertTo-Json -Depth 5), $Utf8NoBom)
            Set-DnsClientServerAddress -InterfaceAlias $alias -ServerAddresses @(Get-VariantServers (Get-DnsVariant)) -ErrorAction Stop
            Write-Ok "${alias}: поставлен шифрованный DNS, как на остальных (4-2)"
        } catch {
            Write-ErrDetail "${alias}: DNS" $_
            $b.Adapters = $old
            try { [System.IO.File]::WriteAllText($F.DnsBackup, ($b | ConvertTo-Json -Depth 5), $Utf8NoBom) } catch { Write-Log 'DETAIL' "dns-backup.json: $($_.Exception.Message)" }
            continue
        }
        # IPv6 - как на остальных: везде выключен - выключить и здесь, иначе сайты пойдут мимо VPN и стоп-листа
        $rest = @($phys | Where-Object { $_ -ne $alias })
        if ($item.IPv6 -and $rest.Count -and -not @($rest | Where-Object { (Get-NetAdapterBinding -Name $_ -ComponentID ms_tcpip6 -ErrorAction SilentlyContinue).Enabled }).Count) { Set-IPv6Binding $alias $false }
        Clear-DnsClientCache
    }
}

function Set-Dns53Rules {
    $phys = @(Get-PhysicalAdapters)
    if ($phys.Count -eq 0) { Write-Err 'Нет физических адаптеров'; return }
    $protos = @('UDP', 'TCP')
    for ($i = 0; $i -lt 2; $i++) {
        $name = $RuleDns53[$i]
        $r = Get-NetFirewallRule -DisplayName $name -ErrorAction SilentlyContinue
        if ($r) {
            $r | Set-NetFirewallRule -InterfaceAlias $phys
            $r | Enable-NetFirewallRule
        } else {
            try {
                New-NetFirewallRule -DisplayName $name -Group $SysGroup -Direction Outbound -Action Block -Profile Any `
                    -Protocol $protos[$i] -RemotePort 53 -InterfaceAlias $phys `
                    -Description 'Открытый DNS запрещён: только шифрованный (DoH)' -ErrorAction Stop | Out-Null
            } catch { Write-ErrDetail $name $_; return }
        }
    }
    if ((Get-Dns53State) -eq 'закрыт') { Write-Ok "Порт 53 закрыт на: $($phys -join ', ')"; if (Test-FirewallBad) { Write-Err "Но запрет не работает: $(Get-FirewallBadText)" } } else { Write-Err "Порт 53 закрыт не полностью: $(Get-Dns53State)" }
}

# ---------------- 4-2: варианты DNS ----------------
$DnsVariantName = @{ 1 = 'как в настройках Windows'; 2 = 'шифрованный, напрямую'; 3 = 'шифрованный, через VPN' }
# 1 - DNS настраивает сама Windows, 2 - шифрованный напрямую, 3 - шифрованный через VPN
function Get-DnsVariant {
    if ((Get-RegValue $DnsPolicyKey 'DoHPolicy') -ne 3) { return 1 }
    if ((Test-StopOnly) -or (Get-Settings).DnsMode -eq 'direct') { return 2 }
    return 3
}
# Что ставить на адаптеры. Вариант 2 - только запасные: их никогда нет в туннеле, и VPN перезапускать не нужно
function Get-VariantServers ([int]$Variant) {
    if ($Variant -eq 2 -and -not (Test-StopOnly)) { return $DnsReserve }
    return @($DohServers | ForEach-Object { $_.Ip })
}
# Что должно лежать в туннеле и мимо него: изменилось - пора применить 2-9
function Get-TunDnsKey { return "$($DnsMain -join ' ')|$($DnsReserve -join ' ')|$(@($NameDns | ForEach-Object { $_.Ip }) -join ' ')" }

function Set-DnsOnAdapters ([int]$Variant) {
    $servers = @(Get-VariantServers $Variant)
    foreach ($alias in (Get-PhysicalAdapters)) {
        try { Set-DnsClientServerAddress -InterfaceAlias $alias -ServerAddresses $servers -ErrorAction Stop; Write-Ok "${alias}: DNS $($servers -join ', ')" }
        catch { Write-ErrDetail "$alias" $_ }
    }
    Set-StateValue 'DnsApplied' ($servers -join ' ')
    Clear-DnsClientCache
}

# 4-2
function Set-DnsVariant {
    $choice = $script:PreChoice; $script:PreChoice = ''
    $cur = Get-DnsVariant
    $so = Test-StopOnly
    Write-Head 'DNS: как Windows узнаёт адреса сайтов'
    Write-Info "Сейчас: $(Get-DnsEncText)"
    Write-Host ''
    $m = @{ 1 = '   '; 2 = '   '; 3 = '   ' }; $m[$cur] = '[*]'
    $byRouter = (Get-RouterDns) -eq 'yes'
    Write-Host "  1) $($m[1]) Как в настройках Windows   $(if ($byRouter) { 'рекомендуется: DNS шифрует роутер, и домашние имена знает он' } else { 'скрипт DNS не меняет; шифрованный на адаптере, если был, остаётся' })"
    Write-Host "  2) $($m[2]) Шифрованный                $(if ($so) { 'напрямую или через твой VPN' } else { 'напрямую, мимо VPN' })"
    if (-not $so) {
        Write-Host "  3) $($m[3]) Шифрованный, через VPN     $(if ($byRouter) { 'мимо роутера' } elseif (Test-RouterAsk) { 'мимо роутера; сначала ответь, шифрует ли DNS он сам: 4-7-1' } else { 'рекомендуется' })"
        Write-Host '                                     VPN не отвечает - временно как в варианте 2'
    }
    $map = [ordered]@{ '^1$' = 1; '^2$' = 2 }
    if (-not $so) { $map['^3$'] = 3 }
    if ($choice) {
        Write-Host "  Выбор: $choice   <- ответ из меню"
        if ($so -and $choice -eq '3') { Write-Warn 'Вариант 3 недоступен в режиме «только стоп-лист»: VPN управляет не скрипт'; return }
        $v = [int]$choice
    } else {
        $v = Read-Choice "  Выбор ($(if ($so) { '1/2' } else { '1/2/3' }), Enter - не менять)" $map "Нужен номер варианта: $(if ($so) { '1 или 2' } else { '1, 2 или 3' })."
        if (-not $v) { return }
    }
    if ($v -eq 1) { if (Get-PauseEnd 'DnsPause') { Clear-Pause 'DnsPause' }; Restore-Dns } else { Enable-EncryptedDns $v }
}

# Пропускает ли сеть шифрованный DNS напрямую
function Test-ReserveDoh { return [bool]@($DohServers | Where-Object { $_.Reserve } | Where-Object { Test-DohServer $_.Ip ([uri]$_.Tpl).Host }).Count }
# $V6: ask - спросить про IPv6, off - выключить, keep - не трогать (возврат после паузы)
function Enable-EncryptedDns ([int]$Variant = 3, [ValidateSet('ask', 'off', 'keep')][string]$V6 = 'ask') {
    if ($Variant -eq 3 -and (Test-StopOnly)) { $Variant = 2 }
    Write-Head "DNS: $($DnsVariantName[$Variant])"
    if (-not (Get-Command Get-DnsClientDohServerAddress -ErrorAction SilentlyContinue)) { Write-Err 'Эта Windows не умеет шифрованный DNS: нужна Windows 11. Ничего не изменено.'; return }
    if (-not @(Get-PhysicalAdapters).Count) { Write-Err 'Нет подходящих сетевых адаптеров, DNS поставить некуда. Ничего не изменено. Выбрать адаптеры - 4-6.'; return }
    if ((Get-DnsVariant) -eq 1 -and $V6 -eq 'ask') {
        $cs = Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction SilentlyContinue
        if ($cs.PartOfDomain) {
            Write-Warn "ПК в домене организации ($($cs.Domain)). С шифрованным DNS он может перестать находить её серверы, диски и принтеры."
            if (-not (Confirm-Action 'Всё равно включить?')) { return }
        }
        elseif ((Get-RouterQuestion).Need) { Write-Warn 'Сейчас имена узнаёт роутер. Дальше ПК не будет его спрашивать: домашние имена (NAS, умный дом), которые знает только он, перестанут находиться. Вернуть: 4-2-1. Нужны одно-два имени - впиши их в hosts: 8.' }
    }
    if (Test-StopOnly) { Write-Info 'Режим «только стоп-лист»: запросы идут напрямую или через твой VPN. Напрямую иностранный DNS могут замедлять.' }
    elseif ($Variant -eq 3) {
        Write-Info "Через VPN: $($DnsMain -join ', '). Если VPN не отвечает - напрямую: $($DnsReserve -join ', ')."
        if ($V6 -eq 'ask' -and -not (Test-TunnelAlive) -and -not @($DohServers | Where-Object { Test-DohServer $_.Ip ([uri]$_.Tpl).Host }).Count) {
            Write-Warn 'VPN сейчас не подключён, а напрямую эта сеть шифрованный DNS не пропускает: пока VPN не подключён, сайты не откроются.'
            if (-not (Confirm-Action 'Всё равно включить?')) { return }
        }
    }
    else {
        Write-Info "Напрямую: $($DnsReserve -join ', '). Проверяю, пропускает ли их эта сеть..."
        if (-not (Test-ReserveDoh)) {
            Write-Warn 'Эта сеть не пропускает шифрованный DNS напрямую: сайты по имени могут не открываться.'
            if (-not (Confirm-Action 'Всё равно включить?')) { return }
        }
    }
    Save-DnsBackup
    Add-DohTemplates $DohServers
    Set-RegDword $DnsPolicyKey 'DoHPolicy' 3                     # 3 = требовать DoH
    Set-RegDword $DnsPolicyKey 'DisableSmartNameResolution' 1    # не опрашивать DNS всех адаптеров сразу
    if (-not (Test-StopOnly)) { Set-SettingValue 'DnsMode' $(if ($Variant -eq 2) { 'direct' } else { 'vpn' }) }
    Write-Ok 'Только шифрованный DNS, без отката на обычный'
    Set-DnsOnAdapters $Variant
    $v6on = @(Get-PhysicalAdapters | Where-Object { (Get-NetAdapterBinding -Name $_ -ComponentID ms_tcpip6 -ErrorAction SilentlyContinue).Enabled })
    if ($V6 -ne 'keep' -and $v6on.Count -and ($V6 -eq 'off' -or (Confirm-Action "Отключить IPv6 на $($v6on -join ', ')? (рекомендуется: туннель не несёт IPv6)"))) {
        Set-StateValue 'V6Keep' $false
        foreach ($a in $v6on) { Set-IPv6Binding $a $false }
    }
    Set-Dns53Rules
    Clear-DnsClientCache
    if (Get-PauseEnd 'DnsPause') { Clear-Pause 'DnsPause' }
    if (@(Resolve-A 'example.com').Count) { Write-Ok 'DNS отвечает' }
    else { Write-Warn 'DNS сейчас не отвечает. VPN выключен - значит, сеть не пропускает шифрованный DNS напрямую: включи VPN. VPN включён - может понадобиться перезагрузка ПК.' }
    if ($V6 -eq 'ask' -and -not @(Resolve-A 'example.com').Count -and (Test-TunnelAlive)) {
        # VPN работает, а имена не находятся: оставлять так нельзя
        if (Confirm-Action 'Вернуть DNS, как в настройках Windows (4-2-1)?') { Restore-Dns -NoPrompt; return }
    }
    if ($Variant -eq 3 -and (Get-State).TunnelCount -and "$((Get-State).TunDns)" -ne (Get-TunDnsKey)) { Write-Warn 'Не все эти DNS ещё идут через VPN - примени список: 2-9-y' }
}

# ---------------- 4-3: список DNS-серверов ----------------
# В дело идёт список из settings.json, принятый в 4-3. Файл - только для правки: его может изменить любая программа
function Set-DnsServerVars ($List) {
    $script:DohServers = @($List)
    $script:DnsMain    = @($List | Where-Object { -not $_.Reserve } | ForEach-Object { $_.Ip })
    $script:DnsReserve = @($List | Where-Object { $_.Reserve } | ForEach-Object { $_.Ip })
}
function Initialize-DnsServers {
    $own = @((Get-Settings).DnsServers)
    Set-DnsServerVars $(if (@($own | Where-Object { $_.Reserve }).Count -and @($own | Where-Object { -not $_.Reserve }).Count) { $own } else { $DohStandard })
}
function Get-DnsListText { if (@((Get-Settings).DnsServers).Count) { return "свои: $($DohServers.Count)" } else { return 'стандартные' } }
function Get-Me { return [Security.Principal.WindowsIdentity]::GetCurrent() }
function Save-DnsFile {
    $l = @('# DNS-серверы для 4-2. Одна строка - один сервер: IPv4-адрес и ссылка DoH через пробел. # - комментарий.',
           '# Windows спрашивает их по порядку: первый через VPN, первый напрямую, второй через VPN и так далее.',
           '# Вернуть стандартные: сотри здесь всё, сохрани и нажми Enter в окне VPN-tools.', '', '[через VPN]')
    $l += @($DohServers | Where-Object { -not $_.Reserve } | ForEach-Object { '{0,-17}{1}' -f $_.Ip, $_.Tpl })
    $l += @('', '# запасные: когда VPN не отвечает, и для варианта 2', '[напрямую]')
    $l += @($DohServers | Where-Object { $_.Reserve } | ForEach-Object { '{0,-17}{1}' -f $_.Ip, $_.Tpl })
    [System.IO.File]::WriteAllText($F.DnsServers, (($l -join "`r`n") + "`r`n"), $Utf8NoBom)
}
# Разобрать файл. List - серверы в порядке опроса, Errors - что не так
function ConvertFrom-DnsText ([string[]]$Lines) {
    $r = [pscustomobject]@{ List = @(); Errors = @(); Empty = $true }
    $main = @(); $direct = @(); $seen = @{}; $sec = ''
    foreach ($raw in $Lines) {
        $t = ("$raw" -replace '(^|\s)#.*$', '').Trim()
        if (-not $t) { continue }
        $r.Empty = $false
        if ($t -match '^\[\s*(через\s+vpn|vpn)\s*\]$') { $sec = 'vpn'; continue }
        if ($t -match '^\[\s*(напрямую|direct)\s*\]$') { $sec = 'direct'; continue }
        $p = $t -split '\s+'
        $ip = $p[0]; $tpl = if ($p.Count -gt 1) { $p[1] } else { "$(@($DohStandard | Where-Object { $_.Ip -eq $ip } | ForEach-Object { $_.Tpl })[0])" }
        $u = $null
        if (-not $sec) { $r.Errors += "«$t» стоит до [через VPN] и [напрямую]"; continue }
        if ($ip -notmatch '^\d{1,3}(\.\d{1,3}){3}$' -or -not (Get-EntryFamily $ip)) { $r.Errors += "«$ip» - не IPv4-адрес"; continue }
        if ($seen.ContainsKey($ip)) { $r.Errors += "$ip записан дважды"; continue }
        $seen[$ip] = $true
        if (@($NameDns | ForEach-Object { $_.Ip }) -contains $ip) { $r.Errors += "$ip занят: через него узнаются имена стоп-листа"; continue }
        if ($tpl -notmatch '^https://' -or -not [uri]::TryCreate($tpl, [UriKind]::Absolute, [ref]$u)) { $r.Errors += "${ip}: нужна ссылка DoH, например https://dns.quad9.net/dns-query"; continue }
        $why = Get-UnsafeReason $ip 'v4'
        if ($sec -eq 'vpn' -and $why) { $r.Errors += "$ip нельзя отправить через VPN: $why"; continue }
        if ($sec -eq 'vpn') { $main += [pscustomobject]@{ Ip = $ip; Tpl = $tpl; Reserve = $false } } else { $direct += [pscustomobject]@{ Ip = $ip; Tpl = $tpl; Reserve = $true } }
    }
    if ($r.Empty) { return $r }
    if (-not $main.Count) { $r.Errors += 'в [через VPN] нужен хотя бы один сервер' }
    if (-not $direct.Count) { $r.Errors += 'в [напрямую] нужен хотя бы один сервер' }
    for ($i = 0; $i -lt [math]::Max($main.Count, $direct.Count); $i++) {
        if ($i -lt $main.Count) { $r.List += $main[$i] }
        if ($i -lt $direct.Count) { $r.List += $direct[$i] }
    }
    return $r
}
function Get-DnsListKey { return (@($DohServers | ForEach-Object { "$($_.Ip) $($_.Tpl) $([bool]$_.Reserve)" }) -join '|') }

function Edit-DnsServers {
    Write-Head 'DNS-серверы'
    Write-Info "Сейчас через VPN: $($DnsMain -join ', '); напрямую: $($DnsReserve -join ', ')"
    if (-not (Test-Path $F.DnsServers)) { Save-DnsFile }
    $was = Get-DnsListKey; $tun = Get-TunDnsKey
    $new = $null
    Open-UserFile $F.DnsServers -Edit
    while ($true) {
        $a = "$(Read-Host '  Поправь, сохрани файл и нажми Enter (0 - отмена)')".Trim()
        if ($a -eq '0') { Save-DnsFile; Write-Info 'Отменено: список прежний, файл возвращён к нему.'; return }
        $r = ConvertFrom-DnsText @(Get-Content $F.DnsServers -Encoding UTF8)
        if ($r.Empty) { $new = $DohStandard; break }
        if ($r.Errors.Count) {
            foreach ($e in $r.Errors) { Write-Host "  [X]  $e" -ForegroundColor Red }
            Write-Info 'Список не принят, работает прежний. Исправь файл и нажми Enter ещё раз.'
            continue
        }
        Write-Info 'Проверяю, отвечают ли серверы...'
        $dead = @($r.List | Where-Object { -not (Test-DohServer $_.Ip ([uri]$_.Tpl).Host) } | ForEach-Object { $_.Ip })
        if ($dead.Count) {
            Write-Warn "Не отвечают: $($dead -join ', ')"
            if (-not (Confirm-Action 'Всё равно принять список?')) { Write-Info 'Исправь файл и нажми Enter ещё раз.'; continue }
        }
        $new = $r.List
        break
    }
    $std = -not $r -or $r.Empty
    Set-DnsServerVars $new
    if ((Get-DnsListKey) -eq $was) { Save-DnsFile; Write-Info 'Список не изменился'; return }
    $cfg = Get-Settings
    if ($std) { $cfg.DnsServers = @() } else { $cfg.DnsServers = @($new) }
    Save-Settings $cfg
    Save-DnsFile
    Write-Ok "DNS-серверы приняты: через VPN $($DnsMain -join ', '); напрямую $($DnsReserve -join ', ')"
    $v = Get-DnsVariant
    if ($v -gt 1) { Add-DohTemplates $DohServers; Set-DnsOnAdapters $v }
    if (-not (Test-StopOnly) -and (Test-Path $F.Current) -and (Get-TunDnsKey) -ne $tun) {
        if (Confirm-Apply 'Чтобы новые серверы пошли через VPN, его надо перезапустить (10-60 с без интернета). Сделать сейчас?') { Update-TunnelList -NoPrompt }
        else { Write-Info 'Сделать позже: 2-9-y' }
    }
}

# 4-4: 1 - открыть или закрыть, 2 - кто им пользуется
function Set-Port53Menu {
    Write-Head 'Порт 53: обычный DNS без шифрования'
    Write-Info "Сейчас порт 53: $(Get-Dns53State). DNS Windows: $(Get-DnsEncText)"
    $closed = (Get-Dns53State) -eq 'закрыт'
    Write-Host "  1) $(if ($closed) { 'открыть для программ со своим DNS; сама Windows останется на шифрованном' } else { 'закрыть' })"
    Write-Host '  2) показать, какие программы пытаются ходить через него'
    $a = Read-LineChoice (Pop-Line Choice) '  Выбор (1/2, Enter - не менять)' ([ordered]@{ '^1$' = '1'; '^2$' = '2' }) 'Нужна цифра 1 или 2.'
    if ($a -eq '2') { Watch-Port53 } elseif ($a) { Switch-Port53 }
}
function Switch-Port53 {
    $r = @(Get-Dns53Rules)
    if ($r.Count -eq 0) { Set-Dns53Rules; return }
    if ((Get-Dns53State) -eq 'закрыт') {
        $r | Disable-NetFirewallRule
        if ((Get-Dns53State) -eq 'ОТКРЫТ') { Write-Warn 'Порт 53 ОТКРЫТ - программы со своим DNS снова могут спрашивать открыто. Не забудь закрыть: 4-4-1.' }
        else { Write-Err "Порт 53 открыть не получилось, сейчас: $(Get-Dns53State)" }
    } else {
        $r | Enable-NetFirewallRule
        if ((Get-Dns53State) -eq 'закрыт') { Write-Ok 'Порт 53 закрыт'; if (Test-FirewallBad) { Write-Err "Но запрет не работает: $(Get-FirewallBadText)" } } else { Write-Err "Порт 53 закрыт не полностью: $(Get-Dns53State)" }
    }
}
# 7-2: обычный DNS на время - для Wi-Fi со страницей входа
function Switch-PlainDns {
    $ans = Pop-Line Answer; $min = Pop-Line Choice
    Write-Head 'Wi-Fi со страницей входа: обычный DNS на время'
    if (Get-PauseEnd 'DnsPause') {
        Write-Info "Обычный DNS включён$(Get-PauseText 'DnsPause'), потом шифрованный вернётся сам."
        if ($ans -eq 'n') { return }
        if ($ans -ne 'y' -and -not $min) {
            $min = "$(Read-Host '  Enter - вернуть шифрованный сейчас, число - продлить на столько минут, n - не менять')".Trim()
            if ($min -match '^(n|no|т|нет)$') { return }
        }
        if (-not $min -or $min -match '^(y|yes|н|д|да)$') { Resume-Dns -Ask; return }
        $m = Read-Minutes '  На сколько минут? (Enter - 30, n - не менять)' $min
        if ($m -gt 0) { Set-Pause 'DnsPause' $m; Write-Ok "Обычный DNS$(Get-PauseText 'DnsPause')" }
        return
    }
    if ((Get-DnsVariant) -eq 1) { Write-Ok "DNS и так обычный: $(Get-DnsEncText). Страница входа должна открываться сама."; return }
    if ($ans) { Write-Info 'Сейчас шифрованный DNS, возвращать нечего.'; return }
    $m = Read-Minutes '  На сколько минут включить обычный DNS? (Enter - 30, n - не включать)' $min
    if ($m -le 0) { Write-Info 'Ничего не изменено.'; return }
    Suspend-Dns $m
    Write-Info 'Открой в браузере http://neverssl.com - страница входа должна появиться. Не появилась - переподключись к этой сети Wi-Fi.'
}
# Обычный DNS на время и обратно
function Suspend-Dns ([int]$Minutes = $PauseMinutes) {
    $v = Get-DnsVariant
    $v6 = @(Get-PhysV6On).Count
    Set-StateValue 'DnsPauseMode' $v
    Set-StateValue 'DnsPauseV6' $(if ($v6) { 'keep' } else { 'off' })
    Set-Pause 'DnsPause' $Minutes                             # сначала срок: прервут - шифрованный DNS всё равно вернётся
    Restore-Dns -NoPrompt
    if ((Get-DnsVariant) -ne 1) { Clear-Pause 'DnsPause'; return }
    if ((Get-DnsEncryption) -in 'adapter', 'partial') { Write-Warn 'В Параметрах Windows на адаптере настроен свой шифрованный DNS. Страница входа может не открыться: поставь там на время «Автоматически (DHCP)».' }
    Write-Warn "Обычный DNS$(Get-PauseText 'DnsPause'): провайдер видит, какие сайты ты ищешь. Вернуть раньше: 7-2-y"
}
# $Ask - вернуть попросил человек (7-2-y): сеть не пропускает - решает он. Время вышло само - подождать ещё, а не оставить ПК без DNS
function Resume-Dns ([switch]$Ask) {
    $st = Get-State
    $v = [int]"0$($st.DnsPauseMode)"
    if ($v -lt 2) { Clear-Pause 'DnsPause'; return }
    if (-not $Ask) {
        Set-Pause 'DnsPause' $WatchMinutes                    # сначала новый срок: не выйдет (нет сетевых карт, ошибка) - попробую снова
        if ($v -eq 2 -and -not (Test-ReserveDoh)) { Write-Info "Эта сеть не пропускает шифрованный DNS. Обычный остаётся$(Get-PauseText 'DnsPause'), потом попробую снова."; return }
    }
    Enable-EncryptedDns $v $(if ("$($st.DnsPauseV6)" -eq 'keep') { 'keep' } else { 'off' })       # срок уберёт сама, когда всё поставит
}

# Снять политику и запрет порта 53. DNS-серверы на адаптерах не трогаются
function Remove-DnsPolicy ($Backup) {
    foreach ($x in @(@('DoHPolicy', $Backup.DoHPolicy), @('DisableSmartNameResolution', $Backup.DisableSmart))) {
        if ($null -eq $x[1]) { Remove-ItemProperty -Path $DnsPolicyKey -Name $x[0] -ErrorAction SilentlyContinue } else { Set-RegDword $DnsPolicyKey $x[0] ([int]$x[1]) }
    }
    if ($Backup -and $Backup.KeyExisted -eq $false -and (Test-Path $DnsPolicyKey)) {
        $k = Get-Item $DnsPolicyKey
        if ($k.ValueCount -eq 0 -and $k.SubKeyCount -eq 0) { Remove-Item $DnsPolicyKey -ErrorAction SilentlyContinue; Write-Ok 'Раздел политики DNS в реестре удалён (его создал скрипт)' }
    }
    Get-Dns53Rules | Remove-NetFirewallRule
    Clear-DnsClientCache
}

# Вариант 1: вернуть DNS таким, каким он был до скрипта. -Final - полный сброс: потом возвращать будет некому
function Restore-Dns ([switch]$NoPrompt, [switch]$Final) {
    Write-Head 'DNS: как в настройках Windows'
    $b = $null
    $have = Test-Path $F.DnsBackup
    if ($have) { try { $b = Get-Content $F.DnsBackup -Raw -Encoding UTF8 | ConvertFrom-Json } catch { Write-ErrDetail 'Сохранённые настройки DNS не читаются' $_ } }
    if (-not $b -or -not @($b.Adapters).Count) {
        if (-not $have -and (Get-DnsVariant) -eq 1 -and -not @(Get-Dns53Rules).Count) { Write-Ok 'Уже так: DNS настраивает Windows, скрипт его не менял'; return }
        Write-Warn "Прежние настройки DNS $(if ($have) { 'повреждены' } else { 'не сохранились' }): серверы на адаптерах оставлю какие есть, уберу только политику и запрет обычного DNS."
        if (-not $NoPrompt -and -not (Confirm-Action 'Сделать так?')) { return }
        Remove-DnsPolicy $null
        if ($have) { Move-Item $F.DnsBackup "$($F.DnsBackup).broken-$(Get-Date -Format 'yyyyMMdd-HHmm')" -Force }
        Write-Ok "Готово. Сейчас DNS: $(Get-DnsEncText)"
        Write-Info 'Другие серверы можно поставить в Параметрах Windows -> Сеть -> DNS. IPv6 не менялся (4-5).'
        return
    }
    Write-Info "Прежние настройки сохранены $($b.Date)"
    $left = @(foreach ($a in @($b.Adapters)) { if (-not (Restore-AdapterDns $a)) { $a } })
    if ($Final) { foreach ($a in $left) { Restore-OffDns $a }; $left = @() }
    Remove-DnsPolicy $b
    Restore-DohTemplates
    Save-DnsLeft $b $left
    if ($left.Count) { Write-Warn "DNS не возвращён: $(($left | ForEach-Object { $_.Alias }) -join ', ') (сейчас выключено). Настройки сохранены: включишь - DNS вернётся сам." }
    Write-Ok "Готово. Сейчас DNS: $(Get-DnsEncText)"
}
# Вернуть одному адаптеру его DNS и IPv6. $false - адаптера сейчас нет или не вышло: запись надо сохранить
function Restore-AdapterDns ($Item, [switch]$Quiet) {
    $na = Get-NetAdapter -Name $Item.Alias -ErrorAction SilentlyContinue | Select-Object -First 1
    if (-not $na -and $Item.Guid) { $na = Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object { "$($_.InterfaceGuid)" -eq "$($Item.Guid)" } | Select-Object -First 1 }     # переименовали
    if (-not $na) { return $false }
    $al = $na.Name
    $dns = @(Get-DnsClientServerAddress -InterfaceAlias $al -AddressFamily IPv4 -ErrorAction SilentlyContinue)
    if (-not $dns.Count) { return $false }                       # выключен: Windows не даст поставить на него DNS
    # списки, которые мог поставить скрипт. На адаптере другой - значит, DNS сменили вручную, его не трогаем
    $ours = @("$((Get-State).DnsApplied)", (@($DohServers | ForEach-Object { $_.Ip }) -join ' '), (@($DohStandard | ForEach-Object { $_.Ip }) -join ' '), ($DnsReserve -join ' '))
    try {
        $cur = "$(@($dns.ServerAddresses) -join ' ')"
        if ($cur -and $ours -notcontains $cur) { Write-Info "${al}: DNS сменили вручную ($($cur -replace ' ', ', ')) - оставляю" }
        else {
            $was = @("$($Item.Static)" -split '[ ,;]+' | Where-Object { $_ })
            if ($was.Count) { Set-DnsClientServerAddress -InterfaceAlias $al -ServerAddresses $was -ErrorAction Stop }
            else { Set-DnsClientServerAddress -InterfaceAlias $al -ResetServerAddresses -ErrorAction Stop }
            Write-Ok "${al}: вернул DNS $(if ($was.Count) { $was -join ', ' } else { '«автоматически» (от роутера)' })"
        }
        # Пока стоит стоп-лист, IPv6 не включать: сайты «только через VPN» пошли бы через него мимо VPN. Полный сброс вернёт его по списку V6Off
        if ($Item.IPv6 -and -not @(Get-GroupRules $StopGroup).Count) { Enable-NetAdapterBinding -Name $al -ComponentID ms_tcpip6 -ErrorAction SilentlyContinue; Set-V6Mark $al $false; Write-Info "${al}: IPv6 снова включён, как было" }
        elseif ($Item.IPv6 -and -not $Quiet) { Write-Info "${al}: IPv6 оставляю выключенным, иначе сайты «только через VPN» пойдут мимо VPN. Включить: 4-5-y" }
        return $true
    } catch { Write-ErrDetail $al $_; return $false }
}
# Карта выключена или вынута, а сброс ждать не может: Windows хранит её DNS в реестре и прочитает, когда карту включат
function Restore-OffDns ($Item) {
    $k = "HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\$($Item.Guid)"
    if (-not $Item.Guid -or -not (Test-Path $k)) { return }                       # Windows о ней уже забыла
    $cur = @("$(Get-RegValue $k 'NameServer')" -split '[ ,;]+' | Where-Object { $_ })
    $ours = @(@($DohServers) + @($DohStandard) | ForEach-Object { $_.Ip })
    if (-not $cur.Count -or @($cur | Where-Object { $ours -notcontains $_ }).Count) { return }      # DNS не наш - не трогать
    $was = @("$($Item.Static)" -split '[ ,;]+' | Where-Object { $_ })
    try {
        Set-ItemProperty -Path $k -Name 'NameServer' -Value ($was -join ',') -ErrorAction Stop
        Write-Ok "$($Item.Alias): вернул DNS $(if ($was.Count) { $was -join ', ' } else { '«автоматически» (от роутера)' }), подействует при следующем включении адаптера"
    } catch {
        Write-ErrDetail "$($Item.Alias): DNS" $_
        Write-Warn "$($Item.Alias): остались серверы $($cur -join ', '). Включишь адаптер - поставь в Параметрах Windows: Сеть -> DNS -> «Автоматически (DHCP)»."
    }
}
# Что осталось вернуть - записать; ничего - убрать копию
function Save-DnsLeft ($Backup, $Left) {
    if (@($Left).Count) {
        $Backup | Add-Member -NotePropertyName 'Partial' -NotePropertyValue $true -Force
        $Backup.Adapters = @($Left)
        [System.IO.File]::WriteAllText($F.DnsBackup, ($Backup | ConvertTo-Json -Depth 5), $Utf8NoBom)
    } else {
        Get-ChildItem -Path $DataDir -Filter 'dns-backup.json.restored*' -File -ErrorAction SilentlyContinue | Remove-Item -Force -ErrorAction SilentlyContinue
        Move-Item $F.DnsBackup "$($F.DnsBackup).restored" -Force                    # хранится одна прошлая копия
    }
}
# Адаптера не было, когда возвращали DNS (4-2-1), а теперь он появился
function Complete-DnsRestore {
    $b = $null
    try { $b = Get-Content $F.DnsBackup -Raw -Encoding UTF8 | ConvertFrom-Json } catch { Write-Log 'DETAIL' "dns-backup.json: $($_.Exception.Message)" }
    if (-not $b -or -not $b.Partial) { return }
    $left = @(foreach ($a in @($b.Adapters)) { if (-not (Restore-AdapterDns $a -Quiet)) { $a } })
    if ($left.Count -ne @($b.Adapters).Count) { Save-DnsLeft $b $left }
}
# Вернуть настройки известных Windows DoH-серверов, какие были до скрипта. DNS для имён стоп-листа не трогается, пока он нужен
function Restore-DohTemplates ([switch]$All) {
    $keep = if (-not $All -and @(Get-NameRules).Count) { @($NameDns | ForEach-Object { $_.Ip }) } else { @() }
    $was = @(Get-StateList 'DohWas' | Where-Object { $_.Ip })
    $add = @(Get-StateList 'DohAdded')
    foreach ($x in @($was | Where-Object { $keep -notcontains $_.Ip })) {
        try { Set-DnsClientDohServerAddress -ServerAddress $x.Ip -DohTemplate $x.Tpl -AllowFallbackToUdp ([bool]$x.Fallback) -AutoUpgrade ([bool]$x.Auto) -ErrorAction Stop | Out-Null }
        catch { Write-Log 'DETAIL' "DoH $($x.Ip): $($_.Exception.Message)" }
    }
    foreach ($ip in @($add | Where-Object { $keep -notcontains $_ })) { Remove-DnsClientDohServerAddress -ServerAddress $ip -ErrorAction SilentlyContinue }
    Set-StateValue 'DohWas' @($was | Where-Object { $keep -contains $_.Ip })
    Set-StateValue 'DohAdded' @($add | Where-Object { $keep -contains $_ })
}

# =====================================================================
#   ПРОВЕРКИ
# =====================================================================
# Включить / выключить IPv6 на адаптере и проверить, что получилось
function Set-IPv6Binding ([string]$Alias, [bool]$On) {
    if ($On) { Enable-NetAdapterBinding -Name $Alias -ComponentID ms_tcpip6 -ErrorAction SilentlyContinue }
    else { Disable-NetAdapterBinding -Name $Alias -ComponentID ms_tcpip6 -ErrorAction SilentlyContinue }
    $b = Get-NetAdapterBinding -Name $Alias -ComponentID ms_tcpip6 -ErrorAction SilentlyContinue
    $word = if ($On) { 'включить' } else { 'отключить' }
    if (-not $b -or [bool]$b.Enabled -ne $On) { Write-Err "$Alias : IPv6 $word не получилось"; return }
    Set-V6Mark $Alias (-not $On)
    if ($On) { Write-Warn "$Alias : IPv6 включён" } else { Write-Ok "$Alias : IPv6 отключён" }
}
# Помнить, на каких адаптерах IPv6 выключил скрипт: полный сброс включит его обратно
function Set-V6Mark ([string]$Alias, [bool]$Off) {
    $l = @(Get-StateList 'V6Off')
    if ($Off -eq ($l -contains $Alias)) { return }
    Set-StateValue 'V6Off' @($(if ($Off) { $l + $Alias } else { $l | Where-Object { $_ -ne $Alias } }))
}

function Get-PhysV6On { return @(Get-Snap 'IPv6' { Get-PhysicalAdapters | Where-Object { (Get-NetAdapterBinding -Name $_ -ComponentID ms_tcpip6 -ErrorAction SilentlyContinue).Enabled } }) }

function Invoke-CheckIPv6 {
    Write-Head 'IPv6 на физических адаптерах'
    foreach ($a in (Get-PhysicalAdapters)) {
        $on = (Get-NetAdapterBinding -Name $a -ComponentID ms_tcpip6 -ErrorAction SilentlyContinue).Enabled
        $glob = @(Get-NetIPAddress -InterfaceAlias $a -AddressFamily IPv6 -ErrorAction SilentlyContinue | Where-Object { $_.IPAddress -notmatch '^(fe80|::1)' })
        $g = if ($glob.Count) { "внешние адреса: $(($glob | ForEach-Object { $_.IPAddress }) -join ', ')" } else { 'внешних адресов нет' }
        if ($on) { Write-Warn "$a : IPv6 включён, $g" } else { Write-Ok "$a : IPv6 выключен" }
    }
    $v6 = Get-PhysV6On
    $ans = Pop-Line Answer                                   # 4-5-n - выключить, 4-5-y - включить: что бы ни было сейчас
    $off = @(Get-PhysicalAdapters | Where-Object { $v6 -notcontains $_ })
    if ($ans) { Set-StateValue 'V6Keep' ($ans -eq 'y') }
    if (($ans -eq 'y' -and -not $off.Count) -or ($ans -eq 'n' -and -not $v6.Count)) { Write-Ok "IPv6 уже $(if ($ans -eq 'y') { 'включён' } else { 'выключен' })"; return }
    if ($v6.Count -and $ans -ne 'y') {
        if ($ans -or (Confirm-Action 'Отключить IPv6 на этих адаптерах?')) {
            Set-StateValue 'V6Keep' $false
            foreach ($a in $v6) { Set-IPv6Binding $a $false }
        }
    } elseif ($ans -or (Confirm-Action 'Включить IPv6 обратно?')) {
        Set-StateValue 'V6Keep' $true
        foreach ($a in $off) { Set-IPv6Binding $a $true }
    }
}

# Что не так с адаптерами в правилах: Missing - нужен, но не закрыт; Extra - закрыт, есть на ПК, но не выбран.
# Вынутый адаптер (USB-модем) не считается: его запись не мешает
function Get-AdapterDiff {
    $stop = @(Get-GroupRules $StopGroup)
    $probe = @($stop | Select-Object -First 1) + @($stop | Select-Object -Last 1) + @(Get-Dns53Rules | Select-Object -First 1) + @(Get-NameFwRule)
    $out = [pscustomobject]@{ HasRules = ($probe.Count -gt 0); Want = @(Get-PhysicalAdapters); Covered = @(); Missing = @(); Extra = @() }
    if (-not $out.HasRules) { return $out }
    $here = @(Get-NetAdapter -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Name)
    foreach ($r in $probe) {
        $c = @(($r | Get-NetFirewallInterfaceFilter).InterfaceAlias)
        $out.Covered += $c
        $out.Missing += @($out.Want | Where-Object { $c -notcontains $_ })
        $out.Extra   += @($c | Where-Object { $out.Want -notcontains $_ -and $here -contains $_ })
    }
    foreach ($k in 'Covered', 'Missing', 'Extra') { $out.$k = @($out.$k | Select-Object -Unique) }
    return $out
}

# Каких адаптеров нет хотя бы в одном правиле стоп-листа или порта 53
function Get-UncoveredAdapters ($Want) {
    $miss = @()
    foreach ($r in @(Get-GroupRules $StopGroup) + @(Get-Dns53Rules) + @(Get-NameFwRule)) {
        if (-not $r) { continue }
        $c = @(($r | Get-NetFirewallInterfaceFilter).InterfaceAlias)
        $miss += @($Want | Where-Object { $c -notcontains $_ })
    }
    return @($miss | Select-Object -Unique)
}

# Подключённые к сети адаптеры (есть шлюз IPv4). Через .NET: у Windows около 4000 маршрутов, их запрос долгий
function Get-GatewayAdapters {
    foreach ($ni in [System.Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces()) {
        if ("$($ni.OperationalStatus)" -ne 'Up') { continue }
        $gw = @($ni.GetIPProperties().GatewayAddresses | Where-Object { "$($_.Address.AddressFamily)" -eq 'InterNetwork' -and "$($_.Address)" -ne '0.0.0.0' })
        if ($gw.Count) { [pscustomobject]@{ Name = $ni.Name; Description = $ni.Description } }
    }
}

# Подключённый к сети адаптер, на котором нет правил ('' - всё в порядке). Адаптеры VPN не считаются
function Get-UnprotectedAdapter {
    $rule = @(Get-GroupRules $StopGroup) + @(Get-Dns53Rules) | Select-Object -First 1
    if (-not $rule) { return '' }
    $covered = @(($rule | Get-NetFirewallInterfaceFilter).InterfaceAlias)
    foreach ($g in @(Get-GatewayAdapters)) {
        if ($g.Name -eq $TunnelName -or $g.Description -match $TunnelPattern -or $covered -contains $g.Name) { continue }
        $na = Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object { $_.Name -eq $g.Name } | Select-Object -First 1
        if ($na -and ($na.HardwareInterface -or $na.InterfaceDescription -match 'Hyper-V')) { return $g.Name }
    }
    return ''
}

# Поставить в правила стоп-листа и порта 53 текущий набор адаптеров
function Sync-RuleAdapters {
    if (-not (Enter-ApplyLock (Get-LockWait))) { Write-Err $LockBusyText; return }
    try {
        $phys = @(Get-PhysicalAdapters)
        $rules = @(Get-GroupRules $StopGroup) + @(Get-Dns53Rules) + @(Get-NameFwRule)
        if ($rules.Count -eq 0) { return }
        if ($phys.Count -eq 0) {
            $c = @($rules | ForEach-Object { ($_ | Get-NetFirewallInterfaceFilter).InterfaceAlias } | Select-Object -Unique)
            Write-Warn "Выбранные адаптеры сейчас выключены, а совсем без адаптера правил не бывает. Пока правила остаются на прежних: $($c -join ', ')"
            return
        }
        try { $rules | Set-NetFirewallRule -InterfaceAlias $phys -ErrorAction Stop; Write-Ok "Адаптеры в правилах обновлены: $($phys -join ', ')" }
        catch { Write-ErrDetail 'Адаптеры в правилах обновились не везде' $_ }
    } finally { Exit-ApplyLock }
}

# Совпадают ли адаптеры в правилах с выбором; если нет - поправить (при запуске скрипта)
function Invoke-AdapterAutoSync ([int]$WaitSec = 5) {
    if (-not (Enter-ApplyLock $WaitSec)) { Write-Log 'INFO' 'Адаптеры не сверены: списки применяет другая копия VPN-tools'; return }
    try {
        $d = Get-AdapterDiff
        if (-not $d.HasRules) { return }
        if ($d.Want.Count -eq 0) { Write-Log 'WARN' "Выбранные адаптеры выключены - правила остаются на прежних: $($d.Covered -join ', ')"; return }
        if ($d.Missing.Count -or $d.Extra.Count) {
            Write-Log 'INFO' "Адаптеры изменились: было $($d.Covered -join ', '), стало $($d.Want -join ', ')"
            Sync-RuleAdapters
        } elseif ($SyncAdapters) { Write-Log 'INFO' "Подключение к сети: адаптеры те же ($($d.Want -join ', ')), менять нечего" }
    } finally { Exit-ApplyLock }
}

# Задание от SYSTEM: при подключении к сети сверить адаптеры в правилах. Создаётся, только если скрипт не может
# подменить обычная программа - иначе она получила бы права SYSTEM
function Confirm-AdapterTask {
    $t = Get-ScheduledTask -TaskPath $TaskPath -TaskName $AdapterTaskName -ErrorAction SilentlyContinue
    if (-not $t -and -not (@(Get-GroupRules $StopGroup).Count -or @(Get-Dns53Rules).Count)) { return }      # защищать нечего
    $bad = @(Test-FolderSafe)
    if ($bad.Count) {
        if ($t) { Unregister-ScheduledTask -TaskPath $TaskPath -TaskName $AdapterTaskName -Confirm:$false -ErrorAction SilentlyContinue }
        Write-Warn "Задание «$AdapterTaskName» не создано: скрипт могут изменить не только администраторы ($($bad -join ', '))."
        Write-Info 'Новый адаптер получит защиту только при следующем запуске VPN-tools. Как исправить - README, «Установка».'
        return
    }
    if (Test-OwnTask $t '-SyncAdapters') { return }
    try {
        $cls = Get-CimClass -Namespace 'Root/Microsoft/Windows/TaskScheduler' -ClassName 'MSFT_TaskEventTrigger' -ErrorAction Stop
        $net = New-CimInstance -CimClass $cls -ClientOnly
        $net.Enabled = $true
        $net.Subscription = '<QueryList><Query Id="0" Path="Microsoft-Windows-NetworkProfile/Operational"><Select Path="Microsoft-Windows-NetworkProfile/Operational">*[System[(EventID=10000)]]</Select></Query></QueryList>'
        $boot = New-ScheduledTaskTrigger -AtStartup
        $boot.Delay = 'PT30S'
        Register-OwnTask $AdapterTaskName '-SyncAdapters' @($net, $boot) 'ставит стоп-лист и запрет порта 53 на новые сетевые адаптеры при подключении к сети.' 15 Queue
        Write-Ok "Создано задание «$AdapterTaskName»: новый сетевой адаптер получит защиту сам, без запуска VPN-tools"
    } catch { Write-ErrDetail "Задание «$AdapterTaskName» не создалось" $_ }
}

# Windows хранит несколько записей об одной и той же отсутствующей карте («Беспроводная сеть», «... 4», «... 5»):
# сложить их в одну строку. Names - все имена, Card - первая запись
function Join-SameCards ($List) {
    $out = @(); $seen = @{}
    foreach ($a in $List) {
        $id = "$($a.PnPDeviceID)"
        if ($id -and "$($a.Status)" -eq 'Not Present') {
            if ($seen.ContainsKey($id)) { $seen[$id].Names += $a.Name; continue }
            $g = [pscustomobject]@{ Names = @($a.Name); Card = $a; Text = '' }
            $seen[$id] = $g; $out += $g
        } else { $out += [pscustomobject]@{ Names = @($a.Name); Card = $a; Text = '' } }
    }
    foreach ($g in $out) { $g.Text = "$($g.Names[0])$(if ($g.Names.Count -gt 1) { " (и ещё записей той же карты: $($g.Names.Count - 1))" })" }
    return $out
}

# Кто под защитой. Active - в правилах и подключён; Idle - в правилах, сети нет; Later - выбран, но выключен или
# отсутствует: такой адаптер брандмауэр в правило не принимает; Open - подключён, но не защищается;
# Kept - не выбран, но правила на нём ещё стоят: выбранный адаптер выключен, и перенести их некуда
function Get-AdapterView {
    $cfg = Get-Settings
    $manual = $cfg.AdapterMode -eq 'manual' -and @($cfg.Adapters).Count
    $cur = @(Get-PhysicalAdapters)
    $phys = @(Get-HardwareAdapters | ForEach-Object { $_.Name })
    $v = [pscustomobject]@{ Active = @(); Idle = @(); Later = @(); Open = @(); Kept = @(); LaterText = @() }
    $later = @()
    $held = @(if (-not $cur.Count) { (Get-AdapterDiff).Covered })          # выбранные выключены: правила остались на прежних
    foreach ($a in @(Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object { $_.InterfaceDescription -notmatch $TunnelPattern -and $_.Name -ne $TunnelName } | Sort-Object Name)) {
        $want = if ($manual) { @($cfg.Adapters) -contains $a.Name } else { $phys -contains $a.Name }
        if ($cur -contains $a.Name) { if ("$($a.Status)" -eq 'Up') { $v.Active += $a.Name } else { $v.Idle += $a.Name } }
        elseif ($want) { $v.Later += $a.Name; $later += $a }
        elseif ("$($a.Status)" -eq 'Up') { if ($held -contains $a.Name) { $v.Kept += $a.Name } else { $v.Open += $a.Name } }
    }
    $v.LaterText = @(Join-SameCards $later | ForEach-Object { $_.Text })
    return $v
}
function Show-AdapterView ([switch]$NoOpen) {
    $v = Get-AdapterView
    if ($v.Active.Count) {
        if (Test-FirewallBad) { Write-Err "Подключены, правила есть, но НЕ действуют: $($v.Active -join ', ') ($(Get-FirewallBadText))" }
        else { Write-Ok "Защищены и подключены: $($v.Active -join ', ')" }
    }
    if ($v.Idle.Count) { Write-Info "Защищены, сейчас без сети: $($v.Idle -join ', ')" }
    if ($v.Later.Count) {
        $task = [bool](Get-ScheduledTask -TaskPath $TaskPath -TaskName $AdapterTaskName -ErrorAction SilentlyContinue)
        Write-Info "Выбраны, сейчас выключены или отсутствуют: $($v.LaterText -join ', ')"
        Write-Info "    защита включится $(if ($task) { 'сама через несколько секунд после подключения к сети' } else { 'при следующем запуске VPN-tools' })"
    }
    if ($v.Open.Count -and -not $NoOpen) { Write-Warn "Подключены, но НЕ защищены: $($v.Open -join ', ') - через них стоп-лист и запрет DNS не работают" }
    if ($v.Kept.Count) { Write-Warn "Пока ещё защищены прежними правилами: $($v.Kept -join ', '). Защита с них уйдёт, когда подключится выбранный адаптер. Защищать все - 4-6-a" }
    if (-not ($v.Active.Count + $v.Idle.Count + $v.Kept.Count)) { Write-Warn 'Сейчас не защищается ни один адаптер: подходящие выключены' }
}

function Select-Adapters {
    Write-Head 'Адаптеры: какие защищать'
    $cfg = Get-Settings
    $all = @(Join-SameCards @(Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object { $_.InterfaceDescription -notmatch $TunnelPattern -and $_.Name -ne $TunnelName } | Sort-Object Name))
    $cur = @(Get-PhysicalAdapters)
    $kept = @((Get-AdapterView).Kept)
    Write-Info "Режим: $(if ($cfg.AdapterMode -eq 'manual') { "вручную ($(@($cfg.Adapters) -join ', '))" } else { 'авто - все подходящие физические' })"
    Write-Host ''
    for ($i = 0; $i -lt $all.Count; $i++) {
        $a = $all[$i].Card
        $chosen = ($cfg.AdapterMode -eq 'manual' -and @($all[$i].Names | Where-Object { @($cfg.Adapters) -contains $_ }).Count)
        $want = $chosen -or ($cfg.AdapterMode -ne 'manual' -and $a.HardwareInterface)
        $mark = if ($cur -contains $a.Name -or $kept -contains $a.Name) { '[x]' } elseif ($want) { '[*]' } else { '[ ]' }
        $kind = if ($a.HardwareInterface) { 'физ.' } else { 'вирт.' }
        $ipOk = [bool](Get-NetIPInterface -InterfaceIndex $a.ifIndex -ErrorAction SilentlyContinue)
        Write-Host ('  {0,2}) {1} {2,-24} {3,-13} {4,-5} {5}' -f ($i + 1), $mark, $a.Name, (Get-StatusText $a.Status), $kind, $a.InterfaceDescription)
        if ($all[$i].Names.Count -gt 1) { Write-Info "         (та же карта записана в Windows ещё как: $(@($all[$i].Names | Select-Object -Skip 1) -join ', '))" }
        if (-not $ipOk -and -not $want) { Write-Info '         (выключен, отсутствует или без TCP/IP)' }
    }
    Write-Host ''
    Write-Info '[x] - защищается.  [*] - выбран, но сейчас выключен или отсутствует: защита включится, когда подключится к сети.'
    Write-Info '[ ] - не выбран, защищаться не будет.'
    Write-Info 'A - авто: все подходящие физические (рекомендуется: кабель в другой порт или Wi-Fi не обойдут защиту).'
    Write-Info 'Номера через запятую - выбрать вручную, например 1,2. Enter - не менять.'
    $names = @()
    $given = (Pop-Line Choice) -replace '\+', ','                  # 4-6-a, 4-6-1+3
    while ($true) {
        if ($given) { $ans = $given; $given = ''; Write-Host "  Выбор: $ans   <- ответ из меню" } else { $ans = "$(Read-Host '  Выбор')".Trim() }
        if (-not $ans) { return }
        if ($ans -match '^[aаф]$') { $names = @(); break }          # и русская «а», и клавиша A на русской раскладке
        $sel = @(); $wrong = @(); $k = 0
        foreach ($t in ($ans -split '[,;\s]+' | Where-Object { $_ })) {
            if ([int]::TryParse($t, [ref]$k) -and $k -ge 1 -and $k -le $all.Count) { $sel += $all[$k - 1].Names } else { $wrong += $t }
        }
        if ($wrong.Count -or -not $sel.Count) {
            Write-Host "  [X]  Нет такого: $($wrong -join ', '). Введи номера от 1 до $($all.Count), A или Enter." -ForegroundColor Red
            continue
        }
        $names = @($sel | Select-Object -Unique)
        $open = @($all | Where-Object { "$($_.Card.Status)" -eq 'Up' -and $_.Card.HardwareInterface -and $names -notcontains $_.Card.Name } | ForEach-Object { $_.Card.Name })
        if (-not $open.Count -or (Confirm-Action "Подключённый адаптер $($open -join ', ') останется без защиты: стоп-лист на нём не действует. Точно?")) { break }
        Write-Info 'Выбери ещё раз. A - защищать все.'
    }
    if ($names.Count) { $cfg.AdapterMode = 'manual'; $cfg.Adapters = $names } else { $cfg.AdapterMode = 'auto'; $cfg.Adapters = @() }
    Save-Settings $cfg
    Write-Ok "Сохранено: $(if ($cfg.AdapterMode -eq 'manual') { "вручную ($(@($cfg.Adapters) -join ', '))" } else { 'авто - все физические адаптеры, и новые тоже' })"
    Sync-RuleAdapters
    Sync-DnsAdapters
    Show-AdapterView
}

function Get-Port53Hits ([datetime]$Since) {
    $hits = @{}
    foreach ($ev in @(Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 5157; StartTime = $Since } -ErrorAction SilentlyContinue)) {
        $x = [xml]$ev.ToXml()
        $d = @{}
        foreach ($n in $x.Event.EventData.Data) { $d[$n.Name] = $n.'#text' }
        if ($d['DestPort'] -ne '53') { continue }
        $app = $d['Application']
        if (-not $hits.ContainsKey($app)) { $hits[$app] = New-Object System.Collections.Generic.List[string] }
        $hits[$app].Add($d['DestAddress'])
    }
    return $hits
}

function Test-KeyPressed {
    try { if ([Console]::KeyAvailable) { while ([Console]::KeyAvailable) { [void][Console]::ReadKey($true) }; return $true } } catch { }
    return $false
}

# Задание при входе в Windows: туннель стартует сам со старым IP сервера; если сервер не отвечает - узнать IP заново.
# От SYSTEM, поэтому, как и задание для адаптеров, - только если скрипт не может подменить обычная программа
function Confirm-TunnelTask {
    $t = Get-ScheduledTask -TaskPath $TaskPath -TaskName $TunnelTaskName -ErrorAction SilentlyContinue
    $want = -not (Test-StopOnly) -and (Test-Path $F.Current)
    $bad = @(if ($want) { Test-FolderSafe })
    if (-not $want -or $bad.Count) {
        if ($t) { Unregister-ScheduledTask -TaskPath $TaskPath -TaskName $TunnelTaskName -Confirm:$false -ErrorAction SilentlyContinue }
        if ($bad.Count) { Write-Warn "Задание «$TunnelTaskName» не создано: скрипт могут изменить не только администраторы - README, «Установка»" }
        return
    }
    if (Test-OwnTask $t '-CheckTunnel') { return }
    try {
        $logon = New-ScheduledTaskTrigger -AtLogOn
        $logon.Delay = 'PT1M'                                # сеть и служба туннеля должны успеть подняться
        Register-OwnTask $TunnelTaskName '-CheckTunnel' $logon 'после входа в Windows проверяет VPN и при смене IP сервера переподключает.'
        Write-Ok "Создано задание «$TunnelTaskName»: если после перезагрузки сервер не ответит, его IP будет узнан заново"
    } catch { Write-ErrDetail "Задание «$TunnelTaskName» не создалось" $_ }
}

# Что делает это задание. VPN выключен (службы туннеля нет) - ничего: выключенный человеком VPN не включается
function Invoke-TunnelCheck {
    if (Test-StopOnly) { return }
    if (-not (Test-TunnelRunning) -and (Get-PauseEnd 'VpnPause')) { Write-Log 'INFO' "После входа: VPN выключен$(Get-PauseText 'VpnPause') командой vpn - не трогаю"; return }
    for ($try = 1; $try -le 3; $try++) {
        if (-not (Test-TunnelWanted)) { Write-Log 'INFO' 'После входа: VPN был выключен - не включаю'; return }
        if ((Test-TunnelHealthy 30).Handshake) { Write-Log 'INFO' 'После входа: сервер VPN отвечает'; return }
        if (-not (Enter-ApplyLock 60)) { Write-Log 'INFO' 'После входа: списки применяет другая копия VPN-tools - не трогаю'; return }
        try {
            if (-not (Test-TunnelWanted)) { return }
            if (-not (Test-Path $F.Current) -or -not (Get-BaseForConf (Read-AwgConf $F.Current))) { Write-Log 'WARN' 'После входа: сервер не отвечает, а файла подключения для рабочего конфига нет'; return }
            Write-Log 'INFO' "После входа: сервер не отвечает - узнаю его IP заново (попытка $try)"
            $h = Connect-OtherIp $null 30                    # и когда IP узнать не вышло, VPN остаётся включённым
        } finally { Exit-ApplyLock }
        if ($h.Handshake) { Write-Log 'OK' 'После входа: VPN переподключён'; return }
        if ($try -lt 3) { Start-Sleep -Seconds 60 }
    }
    Write-Log 'WARN' 'После входа: сервер VPN так и не ответил'
}

# Раз в 10 минут (задание от SYSTEM): VPN включён, а сервер молчит - не сменился ли его адрес. Адрес тот же и единственный -
# ничего не делать: служба сама повторяет попытки, и связь вернётся без перезапуска
function Invoke-TunnelRetry {
    if ((Test-StopOnly) -or -not (Test-TunnelRunning) -or -not (Test-Path $F.Current)) { return }
    if (Test-TunnelAlive) { if ((Get-State).RetryIp) { Write-Log 'OK' 'Присмотр: сервер VPN снова отвечает'; Set-StateValue 'RetryIp' '' }; return }
    if (-not @(Get-GatewayAdapters | Where-Object { $_.Name -ne $TunnelName }).Count) { return }      # нет самой сети
    if (-not (Enter-ApplyLock 5)) { return }
    try {
        $cur = Read-AwgConf $F.Current
        $base = Get-BaseForConf $cur
        if (-not $base) { return }
        $ips = @(Resolve-EndpointAll $base.EpHost)
        if (-not $ips.Count) { return }
        if ($ips.Count -eq 1 -and $ips[0] -eq $cur.EpHost) {
            if ("$((Get-State).RetryIp)" -ne $cur.EpHost) { Write-Log 'WARN' "Присмотр: сервер VPN не отвечает, адрес прежний ($($cur.EpHost)) - жду"; Set-StateValue 'RetryIp' $cur.EpHost }
            return
        }
        Write-Log 'INFO' "Присмотр: сервер VPN не отвечает по адресу $($cur.EpHost), пробую другие: $($ips -join ', ')"
        $h = Connect-OtherIp $null 30
        if ($h.Handshake) { Write-Log 'OK' 'Присмотр: VPN переподключён'; Set-StateValue 'RetryIp' '' } else { Set-StateValue 'RetryIp' "$((Read-AwgConf $F.Current).EpHost)" }
    } finally { Exit-ApplyLock }
}

# ---------------- обрывы VPN: из журнала AmneziaWG в наш ----------------
# AmneziaWG хранит последние 2048 строк: это около суток спокойной работы или полтора часа без связи. Поэтому раз в час
# задание от SYSTEM переносит обрывы сюда
function Get-AwgLogLines {
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $AwgExe; $psi.Arguments = '/dumplog'; $psi.UseShellExecute = $false; $psi.CreateNoWindow = $true
    $psi.RedirectStandardOutput = $true; $psi.StandardOutputEncoding = [Text.Encoding]::UTF8
    $p = [System.Diagnostics.Process]::Start($psi)
    try {
        $t = $p.StandardOutput.ReadToEndAsync()
        if (-not $t.Wait(15000)) { $p.Kill(); throw 'amneziawg.exe /dumplog не ответила за 15 с' }
        return @($t.Result -split "`r?`n" | Where-Object { $_ })
    } finally { $p.Dispose() }
}
# Разобрать строки журнала после момента $After. $Open - с какого времени уже нет связи ('' - связь есть).
# Done - законченные обрывы, Open - незаконченный, Last - последняя разобранная строка
function Get-OutageList ([string[]]$Lines, [string]$After, [string]$Open) {
    $r = [pscustomobject]@{ Done = @(); Open = $Open; Last = $After }
    $re = '^(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d\.\d+): \[TUN\] \[' + [regex]::Escape($TunnelName) + '\] (.*)$'
    foreach ($l in $Lines) {
        if ($l -notmatch $re) { continue }
        $at = $Matches[1]; $m = $Matches[2]
        if ([string]::CompareOrdinal($at, $r.Last) -le 0) { continue }
        $r.Last = $at
        if ($m -match 'did not complete after|stopped hearing back') { if (-not $r.Open) { $r.Open = $at } }
        elseif ($r.Open -and $m -match 'handshake response|Startup complete|Shutting down') {
            $r.Done += [pscustomobject]@{ From = $r.Open; To = $at; Back = ($m -match 'handshake response') }
            $r.Open = ''
        }
    }
    return $r
}
function Get-SpanText ([datetime]$From, [datetime]$To) {
    $s = [int][math]::Round(($To - $From).TotalSeconds)
    if ($s -lt 60) { return "$s с" }
    if ($s -lt 3600) { return "$([int][math]::Floor($s / 60)) мин $($s % 60) с" }
    return "$([int][math]::Floor($s / 3600)) ч $([int][math]::Floor($s % 3600 / 60)) мин"
}
function ConvertFrom-AwgTime ([string]$t) { return [datetime]::ParseExact($t.Substring(0, 19), 'yyyy-MM-dd HH:mm:ss', [cultureinfo]::InvariantCulture) }
function Read-Outages {
    if (Test-Path $F.Outages) { try { return (Get-Content $F.Outages -Raw -Encoding UTF8 | ConvertFrom-Json) } catch { Write-Log 'DETAIL' "outages.json: $($_.Exception.Message)" } }
    return [pscustomobject]@{ Last = ''; Open = ''; Checked = ''; List = @() }
}
# Журнал AmneziaWG разбирается раз в час, хотя задание идёт чаще
function Test-OutagesDue {
    $t = [datetime]::MinValue
    return (-not [datetime]::TryParse("$((Read-Outages).Checked)", [ref]$t) -or ((Get-Date) - $t).TotalMinutes -ge 50)
}
function Update-Outages {
    if ((Test-StopOnly) -or -not (Test-Path $AwgExe)) { return }
    $o = Read-Outages
    $r = Get-OutageList (Get-AwgLogLines) "$($o.Last)" "$($o.Open)"
    $dns = if ((Get-DnsVariant) -eq 3) { '; имена сайтов узнавались напрямую, через запасной DNS' } else { '' }
    $new = @()
    foreach ($d in $r.Done) {
        $a = ConvertFrom-AwgTime $d.From; $b = ConvertFrom-AwgTime $d.To
        if (($b - $a).TotalSeconds -lt 10) { continue }                    # одна потерянная попытка - ещё не обрыв
        $new += [pscustomobject]@{ From = $a.ToString('yyyy-MM-dd HH:mm:ss'); To = $b.ToString('yyyy-MM-dd HH:mm:ss') }
        Write-Log 'WARN' "VPN был без связи с $($a.ToString('dd.MM HH:mm:ss')) до $($b.ToString('dd.MM HH:mm:ss')) ($(Get-SpanText $a $b))$(if (-not $d.Back) { ', потом его перезапустили или выключили' })$dns"
    }
    if ($r.Open -and $r.Open -ne "$($o.Open)") { Write-Log 'WARN' "VPN без связи с $((ConvertFrom-AwgTime $r.Open).ToString('dd.MM HH:mm:ss')) и пока не восстановился$dns" }
    $list = @(@($o.List | Where-Object { $_ }) + $new | Select-Object -Last 50)
    [System.IO.File]::WriteAllText($F.Outages, ([pscustomobject]@{ Last = $r.Last; Open = $r.Open; Checked = (Get-Date -Format 'yyyy-MM-dd HH:mm'); List = $list } | ConvertTo-Json -Depth 4), $Utf8NoBom)
}
# Строка для полной проверки
function Get-OutageText {
    $o = Read-Outages
    if ($o.Open) { return "Связи с сервером нет с $((ConvertFrom-AwgTime $o.Open).ToString('dd.MM HH:mm'))" }
    $week = @($o.List | Where-Object { $_ -and [datetime]$_.From -gt (Get-Date).AddDays(-7) })
    if (-not $week.Count) { return 'Обрывов связи за 7 дней не записано' }
    $l = $week[-1]
    return "Обрывов связи за 7 дней: $($week.Count), последний $(([datetime]$l.From).ToString('dd.MM HH:mm')) ($(Get-SpanText ([datetime]$l.From) ([datetime]$l.To))). Все - 7-10"
}
# 7-10: последние обрывы, новые сверху
$OutagesMany = 5                      # столько обрывов за сутки на нынешнем адресе - пора пробовать другой
function Get-OutageCount { return @((Read-Outages).List | Where-Object { $_ -and [datetime]$_.From -gt (Get-Date).AddDays(-7) }).Count }
# Через какой адрес сервера шёл VPN в это время. Пусто - записей тогда ещё не было
function Get-ServerIpAt ([datetime]$At, $Log) {
    $ip = ''; $key = $At.ToString('yyyy-MM-dd HH:mm:ss')
    foreach ($x in $Log) { if ([string]::CompareOrdinal($x.Substring(0, 19), $key) -gt 0) { break }; $ip = $x.Substring(20) }
    return $ip
}
# Сколько обрывов было на каждом адресе за последние $Hours часов
function Get-OutagesByIp ([int]$Hours) {
    $h = @{}; $log = @(Get-StateList 'ServerIps')
    foreach ($x in @((Read-Outages).List | Where-Object { $_ })) {
        $a = [datetime]$x.From
        if ($a -lt (Get-Date).AddHours(-$Hours)) { continue }
        $ip = Get-ServerIpAt $a $log
        if ($ip) { $h[$ip] = 1 + [int]$h[$ip] }
    }
    return $h
}
# Нынешний адрес сервера, если связь на нём рвётся слишком часто
function Get-BadServerIp {
    $ip = Get-ConfEndpointIp $F.Current
    if (-not $ip -or -not (Test-TunnelRunning)) { return }
    $n = [int](Get-OutagesByIp 24)[$ip]
    if ($n -ge $OutagesMany) { return [pscustomobject]@{ Ip = $ip; Count = $n } }
}
function Show-Outages {
    $go = Pop-Line Answer
    Write-Head 'Обрывы VPN'
    try { Update-Outages } catch { Write-Log 'DETAIL' "Обрывы VPN: $($_.Exception.Message)" }
    $o = Read-Outages
    $log = @(Get-StateList 'ServerIps')
    $all = @($o.List | Where-Object { $_ })
    if ($o.Open) { Write-Warn "Связи с сервером нет с $((ConvertFrom-AwgTime $o.Open).ToString('dd.MM HH:mm:ss')) и до сих пор" }
    if (-not $all.Count) { Write-Ok 'Обрывов не записано'; Write-Info 'Обрыв - сервер не отвечал 10 секунд и дольше.' }
    else {
        $sum = 0; $week = 0
        foreach ($x in $all) { if ([datetime]$x.From -gt (Get-Date).AddDays(-7)) { $week++; $sum += ([datetime]$x.To - [datetime]$x.From).TotalSeconds } }
        Write-Info "За 7 дней: $week$(if ($week) { ", всего без связи $(Get-SpanText ([datetime]'2000-01-01') ([datetime]'2000-01-01').AddSeconds($sum))" }). Ниже последние $($all.Count), новые сверху."
        Write-Host ''
        Write-Host '  Начало            Конец             Сколько        Адрес сервера' -ForegroundColor DarkGray
        for ($i = $all.Count - 1; $i -ge 0; $i--) {
            $a = [datetime]$all[$i].From; $b = [datetime]$all[$i].To
            $ip = Get-ServerIpAt $a $log
            Write-Host ('  {0,-17} {1,-17} {2,-14} {3}' -f $a.ToString('dd.MM HH:mm:ss'), $b.ToString('dd.MM HH:mm:ss'), (Get-SpanText $a $b), $(if ($ip) { $ip } else { '?' }))
        }
        Write-Host ''
        Write-Info 'Обрыв - сервер не отвечал 10 секунд и дольше. Сайты «только через VPN» в это время закрыты.'
        Write-Info 'Сон ПК и перезагрузка роутера тоже попадают сюда. «?» - адрес тогда ещё не записывался.'
    }
    $cur = Get-ConfEndpointIp $F.Current
    if ($cur) { Write-Info "Сейчас адрес сервера: $cur, обрывов на нём за сутки: $([int](Get-OutagesByIp 24)[$cur])" }
    if ($go -eq 'y') { Switch-ServerIp }
    elseif ($go -ne 'n' -and (Get-BadServerIp)) { Write-Warn 'Связь на этом адресе рвётся часто. Перейти на другой адрес сервера: 7-10-y' }
    elseif ($cur) { Write-Info 'Перейти на другой адрес сервера: 7-10-y' }
}
# 7-10-y: другой адрес того же сервера. Сначала те, где обрывов было меньше
function Switch-ServerIp {
    if (-not (Enter-ApplyLock 3)) { Write-Err $LockBusyText; return }
    try {
        Write-Head 'Другой адрес сервера'
        if (-not (Test-TunnelRunning)) { Write-Warn 'VPN выключен. Включи его: vpn'; return }
        $cur = Read-AwgConf $F.Current
        $base = Get-BaseForConf $cur
        if (-not $base) { Write-Err 'Рабочий конфиг собран из другого файла подключения - примени новый: 2-9'; return }
        $bad = Get-OutagesByIp 168
        $ips = @(Resolve-EndpointAll $base.EpHost | Where-Object { $_ -ne $cur.EpHost } | Sort-Object { [int]$bad[$_] })
        if (-not $ips.Count) { Write-Info "Других адресов у сервера сейчас нет: остаётся $($cur.EpHost)"; return }
        Write-Info 'VPN пропадёт на несколько секунд: сайты «через VPN» это время пойдут напрямую, «только через VPN» закрыты.'
        foreach ($ip in @($ips | Select-Object -First 4)) {
            Write-Info "Пробую $ip..."
            if (-not (Stop-TunnelSvc)) { Write-Err 'Служба туннеля не останавливается'; return }
            Set-ConfEndpoint $ip $base.EpPort
            if (-not (Start-Tunnel)) { if ($script:StartFail -eq 'stuck') { Set-ConfEndpoint $cur.EpHost $cur.EpPort; return }; continue }
            $h = Test-TunnelHealthy 30
            if (-not $h.Handshake) { continue }
            Set-StateValue 'EndpointIp' $ip
            Copy-Item $F.Current $F.Previous -Force
            if ($h.Ok) { Write-Ok "Адрес сервера сменён: $($cur.EpHost) -> $ip" } else { Write-Warn "Адрес сервера сменён на $ip, но не всё в порядке: $($h.Message)" }
            return
        }
        Write-Warn "Другие адреса не ответили, возвращаю прежний: $($cur.EpHost)"
        [void](Stop-TunnelSvc)
        Set-ConfEndpoint $cur.EpHost $cur.EpPort
        if (Start-Tunnel) { $h = Test-TunnelHealthy 30; if ($h.Handshake) { Write-Ok 'VPN снова работает' } else { Write-WaitText } }
    } finally { Exit-ApplyLock }
}
function Confirm-WatchTask {
    $t = Get-ScheduledTask -TaskPath $TaskPath -TaskName $WatchTaskName -ErrorAction SilentlyContinue
    $want = (-not (Test-StopOnly) -and (Test-Path $F.Current)) -or (Get-PauseEnd 'StopPause') -or (Get-PauseEnd 'DnsPause') -or (Get-PauseEnd 'VpnPause')
    if (-not $want -or @(Test-FolderSafe).Count) {          # о правах уже написало задание «VPN после входа»
        if ($t) { Unregister-ScheduledTask -TaskPath $TaskPath -TaskName $WatchTaskName -Confirm:$false -ErrorAction SilentlyContinue }
        return
    }
    if (Test-OwnTask $t '-WatchTunnel') { return }
    try {
        $tr = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes($WatchMinutes) -RepetitionInterval (New-TimeSpan -Minutes $WatchMinutes)
        Register-OwnTask $WatchTaskName '-WatchTunnel' $tr 'если сервер VPN молчит, пробует его новый адрес; записывает обрывы; возвращает то, что выключено на время.'
        Write-Ok "Создано задание «$WatchTaskName»: раз в 10 минут проверяет связь с сервером"
    } catch { Write-ErrDetail "Задание «$WatchTaskName» не создалось" $_ }
}

# ---------------- 4-9: запуск без вопроса UAC ----------------
# Задание Планировщика открывает окно сразу с правами администратора. Ярлыки и VPN-tools.cmd запускают это задание
function Get-OpenTask { return (Get-ScheduledTask -TaskPath $TaskPath -TaskName $OpenTaskName -ErrorAction SilentlyContinue) }
function Get-ShortcutPaths {
    $desk = [Environment]::GetFolderPath('Desktop')
    return @(@($(if ($desk) { Join-Path $desk 'VPN-tools.lnk' })) + (Join-Path $Root 'VPN-tools.lnk') | Where-Object { $_ })
}
function Save-Shortcut ([string]$Path) {
    $sh = New-Object -ComObject WScript.Shell
    $l = $sh.CreateShortcut($Path)
    $l.TargetPath = Join-Path $env:WINDIR 'System32\schtasks.exe'
    $l.Arguments = "/run /tn `"$TaskPath$OpenTaskName`""
    $l.WorkingDirectory = $Root
    $l.WindowStyle = 7                                    # свёрнуто: окно schtasks мелькает и закрывается
    $l.IconLocation = "$PsExe,0"
    $l.Description = 'Открыть VPN-tools'
    $l.Save()
}
function Register-OpenTask {
    $act = New-ScheduledTaskAction -Execute $PsExe -Argument "-NoProfile -ExecutionPolicy Bypass -File `"$PSCommandPath`""
    $pr = New-ScheduledTaskPrincipal -UserId (Get-Me).Name -LogonType Interactive -RunLevel Highest
    # без предела времени: иначе Windows закрыла бы окно через 3 дня. Приоритет 5 - обычный, у заданий он понижен
    $set = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -DontStopOnIdleEnd -MultipleInstances Parallel -ExecutionTimeLimit ([TimeSpan]::Zero) -Priority 5
    Register-ScheduledTask -TaskPath $TaskPath -TaskName $OpenTaskName -Action $act -Principal $pr -Settings $set `
        -Description 'VPN-tools: открывает окно программы без вопроса UAC (пункт 4-9).' -Force -ErrorAction Stop | Out-Null
}
function Remove-OpenTask {
    if (Get-OpenTask) { Unregister-ScheduledTask -TaskPath $TaskPath -TaskName $OpenTaskName -Confirm:$false -ErrorAction SilentlyContinue }
    foreach ($p in (Get-ShortcutPaths)) { if (Test-Path -LiteralPath $p) { try { [System.IO.File]::Delete($p) } catch { Write-ErrDetail 'Ярлык не удалился' $_ } } }
}
function Get-OpenTaskText { if (Get-OpenTask) { return 'включён' } else { return 'выключен' } }

# Почему включить нельзя; пусто - можно
function Get-OpenTaskProblem {
    $bad = @(Test-FolderSafe)
    if ($bad.Count) { return "скрипт могут изменить не только администраторы ($($bad -join ', ')), и подмена получила бы их права. Как исправить - README, «Установка»." }
    return (Get-OtherUserText)
}
# Окно открыто не от той учётной записи, что вошла в Windows. Пусто - от той же
function Get-OtherUserText {
    $me = (Get-Me).Name
    $who = "$((Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction SilentlyContinue).UserName)"
    if ($who -and $who -ne $me) { return "в Windows вошёл $who, а окно открыто от $me. Нужна одна и та же учётная запись." }
    return ''
}
function Enable-OpenTask {
    try { Register-OpenTask } catch { Write-ErrDetail 'Задание не создалось' $_; return }
    foreach ($p in (Get-ShortcutPaths)) { try { Save-Shortcut $p; Write-Ok "Ярлык: $p" } catch { Write-ErrDetail "Ярлык $p" $_ } }
    Write-Ok 'Включено. Без вопроса Windows VPN-tools теперь открывают:'
    Write-Info "  - ярлык на рабочем столе или в папке программы, его можно копировать куда угодно на этом ПК;"
    Write-Info "  - файл $(Join-Path $Root 'VPN-tools.cmd');"
    Write-Info '  - команда vpn (4-11).'
    Write-Info 'С вопросом по-прежнему: vpn-tools.ps1 напрямую и копия VPN-tools.cmd в другой папке.'
}
# 4-9
function Switch-OpenTask {
    $ans = Pop-Line Answer                                   # 4-9-y - включить, 4-9-n - выключить: что бы ни было сейчас
    Write-Head 'Ярлык и запуск без вопроса Windows (UAC)'
    if (Get-OpenTask) {
        if ($ans -eq 'y') { Write-Ok 'Уже включено'; foreach ($p in @(Get-ShortcutPaths | Where-Object { -not (Test-Path -LiteralPath $_) })) { try { Save-Shortcut $p; Write-Ok "Ярлыка не было, сделан: $p" } catch { Write-ErrDetail "Ярлык $p" $_ } }; return }
        Write-Info 'Сейчас включено: ярлык, VPN-tools.cmd из папки программы и команда vpn открывают окно без вопроса.'
        if ($ans -or (Confirm-Action 'Выключить? Ярлыки на рабочем столе и в папке VPN-tools удалятся')) { Remove-OpenTask; Write-Ok 'Выключено: Windows снова будет спрашивать разрешение' }
        return
    }
    if ($ans -eq 'n') { Write-Ok 'Уже выключено'; return }
    Write-Info 'Windows перестанет спрашивать разрешение при каждом запуске VPN-tools. У других программ всё останется как было.'
    Write-Info 'Цена: любая программа на этом ПК тоже сможет открыть его без вопроса. Обычная ничего этим не добьётся, а вредная может попробовать получить так права администратора.'
    $why = Get-OpenTaskProblem
    if ($why) { Write-Err "Нельзя: $why"; return }
    if (-not $ans -and -not (Confirm-Action 'Включить?')) { return }
    Enable-OpenTask
}
# Один раз при запуске. «Нет» запоминается, включить потом - 4-9
function Invoke-OpenTaskOffer {
    if ((Get-State).OpenAsked -or (Get-OpenTask) -or (Get-OpenTaskProblem)) { return }
    Write-Host ''
    Write-Host '  Сделать ярлык VPN-tools на рабочем столе и открывать его без вопроса Windows «Разрешить приложению...»?' -ForegroundColor Cyan
    Write-Info 'Цена: любая программа на этом ПК тоже сможет открыть его без вопроса. Спрашиваю один раз; передумать - пункт 4-9.'
    $yes = Confirm-Action 'Сделать?'
    Set-StateValue 'OpenAsked' $true
    if ($yes) { Enable-OpenTask }
}
# При запуске: папку сделали небезопасной - убрать задание, скрипт перенесли - поправить путь
function Confirm-OpenTask {
    $t = Get-OpenTask
    if (-not $t) { return }
    $bad = @(Test-FolderSafe)
    if ($bad.Count) { Remove-OpenTask; Write-Warn "Запуск без вопроса UAC выключен: скрипт могут изменить не только администраторы ($($bad -join ', '))"; return }
    $a = @($t.Actions)[0]
    if ("$($a.Arguments)" -notlike "*`"$PSCommandPath`"*" -or "$($a.Execute)" -ne $PsExe) { Register-OpenTask; Write-Ok 'Запуск без вопроса UAC: путь к скрипту обновлён' }
}

# ---------------- 4-11: включить и выключить команду vpn ----------------
# Задание от SYSTEM умеет только on, off и restart: всё лишнее отсекает проверка в самом начале скрипта. Запустить его может эта учётная
# запись, изменить - только администраторы
$VpnTaskArgs = '-VpnCommand $(Arg0)'                  # вместо $(Arg0) Планировщик подставит то, с чем задание запустили
# Файл лежит в папке Windows: там его сразу видят все окна и службы, и раньше, чем свою команду vpn из папки пользователя
$VpnCmdFile  = Join-Path $env:WINDIR 'vpn.cmd'
$VpnCmdText  = "@echo off`r`nrem VPN-tools, item 4-11: vpn on, vpn off 10, vpn status. Inside .cmd files: call vpn on`r`n`"$Root\VPN-tools.cmd`" %*`r`n"
function Get-VpnTask { return (Get-ScheduledTask -TaskPath $TaskPath -TaskName $VpnTaskName -ErrorAction SilentlyContinue) }
function Get-VpnCommandText { if (Get-VpnTask) { return 'включена' } else { return 'выключена' } }
function Test-VpnCmd { try { return ([System.IO.File]::ReadAllText($VpnCmdFile) -ceq $VpnCmdText) } catch { return $false } }
function Save-VpnCmd {
    if ((Test-Path -LiteralPath $VpnCmdFile) -and -not (Test-OwnDoc $VpnCmdFile 'VPN-tools')) { throw "уже есть чужой файл $VpnCmdFile, его не трогаю" }
    if ($Root -match '[^ -~]|%') { throw "в пути $Root не только латинские буквы, команда там не заработает" }
    [System.IO.File]::WriteAllText($VpnCmdFile, $VpnCmdText, [System.Text.Encoding]::ASCII)
    Reset-FileRights $VpnCmdFile
}
function Enable-VpnCommand ([switch]$Quiet) {
    try {
        Save-VpnCmd
        Register-OwnTask $VpnTaskName $VpnTaskArgs $null 'выполняет vpn on, vpn off и vpn restart для окон без прав администратора (пункт 4-11).' 15 Parallel
        $t = Get-ComTask
        $sid = (Get-Me).User.Value
        $sd = $t.GetSecurityDescriptor(7) -replace "\([^()]*;$sid\)", ''      # владелец, группа, права - без прежних прав этой учётной записи
        $t.SetSecurityDescriptor("$sd(A;;FRFX;;;$sid)", 0)
    } catch { Write-ErrDetail 'Команда vpn не включилась' $_; Disable-VpnCommand; return }
    if ($Quiet) { return }
    Write-Ok 'Команда vpn включена. Работает во всех окнах PowerShell и cmd, в уже открытых тоже.'
    Write-Info 'vpn on       включить и дождаться ответа сервера'
    Write-Info 'vpn off 10   выключить на 10 минут, потом VPN включится сам; просто vpn off - пока не включишь'
    Write-Info 'vpn restart  подключить заново'
    Write-Info 'vpn status   on, off или wait: включён, но сервер молчит'
    Write-Info 'В файлах .cmd пиши call vpn on. Коды выхода и примеры - README, «Команда vpn».'
}
function Disable-VpnCommand {
    if (Get-VpnTask) { Unregister-ScheduledTask -TaskPath $TaskPath -TaskName $VpnTaskName -Confirm:$false -ErrorAction SilentlyContinue }
    if (Test-OwnDoc $VpnCmdFile 'VPN-tools') { [void](Remove-StoreFile $VpnCmdFile) }
}
# 4-11
function Switch-VpnCommand {
    $ans = Pop-Line Answer                                   # 4-11-y - включить, 4-11-n - выключить: что бы ни было сейчас
    Write-Head 'Команда vpn для других скриптов'
    if (Get-VpnTask) {
        if ($ans -eq 'n' -or (-not $ans -and (Confirm-Action 'Сейчас включена. Выключить?'))) { Disable-VpnCommand; Write-Ok 'Команда vpn выключена' }
        elseif ($ans) { Enable-VpnCommand }
        return
    }
    if ($ans -eq 'n') { Write-Ok 'Уже выключена'; return }
    Write-Info 'Другие скрипты смогут включать и выключать VPN: vpn on, vpn off, vpn off 10. Из любого окна, без вопроса Windows.'
    Write-Info 'Цена: любая программа на этом ПК сможет молча выключить VPN. Сайты «только через VPN» и тогда останутся закрыты.'
    Write-Info 'В папке Windows появится файл vpn.cmd, три строки текста. 4-11-n его удалит.'
    $why = Get-OpenTaskProblem
    if ($why) { Write-Err "Нельзя: $why"; return }
    if (-not $ans -and -not (Confirm-Action 'Включить?')) { return }
    Enable-VpnCommand
}
# При запуске: папку сделали небезопасной - выключить, скрипт перенесли или поставили заново - починить
function Confirm-VpnCommand {
    $t = Get-VpnTask
    if (-not $t) { return }
    $bad = @(Test-FolderSafe)
    if ($bad.Count) { Disable-VpnCommand; Write-Warn "Команда vpn выключена: скрипт могут изменить не только администраторы ($($bad -join ', '))"; return }
    if (-not (Test-OwnTask $t $VpnTaskArgs) -or -not (Test-VpnCmd)) { Enable-VpnCommand -Quiet }
}

# Строка состояния аудита: последняя непустая (вторая строка отчёта auditpol пустая)
function Get-AuditLine { return "$(@(& auditpol.exe /get /subcategory:$AuditGuid /r | Where-Object { "$_".Trim() }) | Select-Object -Last 1)" }
# Аудит, включённый пунктом 4-4-2, остался (окно закрыли) - выключить
function Repair-Audit {
    if (-not (Get-State).AuditOn) { return }
    & auditpol.exe /set /subcategory:$AuditGuid /failure:disable | Out-Null
    Set-StateValue 'AuditOn' $false
    Write-Log 'INFO' 'Аудит брандмауэра, оставшийся после 4-4-2, выключен'
}

function Watch-Port53 ([int]$MaxMinutes = 10) {
    Write-Head 'Кто стучится на закрытый порт 53 (обычный DNS)'
    Write-Info "Слушаю, пока не нажмёшь любую клавишу (не дольше $MaxMinutes мин). Пользуйся ПК как обычно."
    if ((Get-Dns53State) -ne 'закрыт') { Write-Warn 'Порт 53 сейчас не закрыт - заблокированных попыток не будет видно' }
    $ours = [bool](Get-State).AuditOn            # остался включённым после прошлого раза
    $before = Get-AuditLine
    Set-StateValue 'AuditOn' $true               # до включения: если окно закроют, выключит следующий запуск
    & auditpol.exe /set /subcategory:$AuditGuid /failure:enable | Out-Null
    $wasOn = (-not $ours) -and ($before -eq (Get-AuditLine))
    if ($wasOn) { Set-StateValue 'AuditOn' $false }
    $start = Get-Date
    $hits = @{}
    [void](Test-KeyPressed)                     # сбросить случайно нажатое раньше
    try {
        $tick = 0
        while ($true) {
            $el = (Get-Date) - $start
            if ($tick % 5 -eq 0) { $hits = Get-Port53Hits $start }
            Write-Host ("`r  Идёт {0}:{1:00}, программ найдено: {2}. Любая клавиша - стоп   " -f [int][math]::Floor($el.TotalMinutes), $el.Seconds, $hits.Count) -NoNewline
            if (Test-KeyPressed) { break }
            if ($el.TotalMinutes -ge $MaxMinutes) { Write-Host ''; Write-Info "Прошло $MaxMinutes мин - останавливаюсь сам"; break }
            Start-Sleep -Seconds 1
            $tick++
        }
        Write-Host ''
    } finally {
        if (-not $wasOn) { & auditpol.exe /set /subcategory:$AuditGuid /failure:disable | Out-Null; Set-StateValue 'AuditOn' $false }
    }
    $hits = Get-Port53Hits $start
    if ($hits.Count -eq 0) { Write-Ok 'Никто не пытался выйти на порт 53'; return }
    foreach ($k in $hits.Keys) {
        $dst = @($hits[$k] | Select-Object -Unique) -join ', '
        Write-Warn "$(Split-Path $k -Leaf): попыток $($hits[$k].Count), куда: $dst"
        Write-Info $k
    }
}

function Test-InAllowed ([string]$ip, $allowedBounds) {
    $ib = Get-V4Bounds $ip
    if (-not $ib) { return $false }
    foreach ($b in $allowedBounds) { if (Test-V4Overlap $ib $b) { return $true } }
    return $false
}

# Ответ каждого DNS отдельно. Системный спрашивается всегда: браузер его уже спросил, когда ты открывал сайт.
# Возвращает все рабочие IP (без 0.0.0.0 и т.п.). Домен в журнал не пишется.
function Show-TargetDns ([string]$Name) {
    $set = New-Object 'System.Collections.Generic.HashSet[string]'
    $rows = @(); $odd = $false                               # подробности: всегда, если сайт один, иначе - если кто-то не ответил
    $sysIps = @()
    $sysTxt = ''
    try {
        $sysIps = @(Resolve-DnsName -Name $Name -Type A -DnsOnly -ErrorAction Stop | Where-Object { "$($_.Type)" -eq 'A' } | Select-Object -ExpandProperty IPAddress -Unique)
        $sysTxt = if ($sysIps.Count) { $sysIps -join ', ' } else { 'адресов нет' }
    } catch {
        $none = $_.Exception.NativeErrorCode -eq 9003 -or "$($_.FullyQualifiedErrorId)" -match 'DNS_ERROR_RCODE_NAME_ERROR'
        $sysTxt = if ($none) { 'нет такого домена' } else { 'нет ответа' }
    }
    $rows += "       {0,-28} {1}" -f 'системный (как у браузера):', $sysTxt
    if (-not $sysIps.Count) { $odd = $true }
    $blocked = @($sysIps | Where-Object { $_ -in '0.0.0.0', '127.0.0.1' -or $_ -like '0.*' }).Count -gt 0
    $script:TargetLocal = @($sysIps | Where-Object { $_ -notlike '0.*' -and $_ -notlike '127.*' -and (Get-UnsafeReason $_ 'v4') })
    foreach ($ip in $sysIps) { if (-not (Get-UnsafeReason $ip 'v4')) { [void]$set.Add($ip) } }
    $tr = @(Get-TunnelResolvers)
    if (Test-StopOnly) { }
    elseif (-not $tr.Count) { $rows += '       DNS через VPN:               недоступны (VPN выключен)' }
    $others = 0
    $from = if ($tr.Count) { Get-TunnelAddress } else { '' }
    foreach ($r in $tr) {
        $a = Get-RawDnsAnswer $Name $r.Ip $from
        $txt = if (-not $a.Answered) { 'нет ответа' } elseif ($a.Rcode -eq 3) { "нет такого домена$(if ($r.Name -eq 'Quad9') { ' (фильтр Quad9?)' })" } elseif ($a.Ips.Count) { $a.Ips -join ', ' } else { 'адресов нет' }
        $rows += "       {0,-28} {1}" -f "$($r.Name) (через VPN):", $txt
        if (-not $a.Ips.Count) { $odd = $true }
        foreach ($ip in $a.Ips) { if (-not (Get-UnsafeReason $ip 'v4')) { [void]$set.Add($ip); $others++ } }
    }
    if ($script:BriefSites -and -not $odd -and -not $blocked) { Write-Info "DNS: ответили все ($(1 + $tr.Count)), $(Get-CountText $set.Count 'адрес' 'адреса' 'адресов')" }
    else { Write-Host ''; Write-Host '  DNS-ответы:'; foreach ($x in $rows) { Write-Host $x } }
    if ($blocked) {
        Write-Warn 'Системный DNS отвечает 0.0.0.0 - так DNS-фильтр (AdGuard на роутере, программа-блокировщик) блокирует домен.'
        Write-Info 'Браузер этот сайт не откроет, с VPN или без. Разреши домен в фильтре (белый список) - или так и задумано.'
    } elseif (-not $sysIps.Count -and $others) {
        Write-Warn 'Системный DNS не дал адрес, а DNS через VPN дали - браузер сайт не найдёт. Проверь DNS роутера / адаптера.'
    }
    return @($set)
}

# Открывается ли страница так, как её открыл бы браузер (системный DNS, текущие маршруты)
function Show-TargetHttps ([string]$Name) {
    try {
        [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
        $r = Invoke-WebRequest -Uri "https://$Name/" -Method Head -UseBasicParsing -TimeoutSec 10 -ErrorAction Stop
        Write-Host "       HTTPS (как браузер):         отвечает, код $([int]$r.StatusCode)"
    } catch {
        $resp = $_.Exception.Response
        if ($resp) { Write-Host "       HTTPS (как браузер):         отвечает, код $([int]$resp.StatusCode) (сервер работает, страница вернула ошибку)" }
        else { Write-Host "       HTTPS (как браузер):         не открывается - $(($_.Exception.Message -split "`n")[0].Trim())" -ForegroundColor Yellow }
    }
}

# Одна проверка адреса: списки, маршрут, соединение. Возвращает, что нашла.
# Виртуальный адаптер вне защиты (другой VPN). Hyper-V и всё, чего Windows не показывает (PPPoE), - это прямой путь
function Test-OtherAdapter ([string]$Name) {
    if (-not $Name -or (@(Get-PhysicalAdapters) -contains $Name)) { return $false }
    $na = Get-NetAdapter -Name $Name -ErrorAction SilentlyContinue | Select-Object -First 1
    return [bool]($na -and -not $na.HardwareInterface -and $na.InterfaceDescription -notmatch 'Hyper-V')
}

function Test-TargetIp ([string]$ip, $Stop, $Allowed, [string]$Mode) {
    $rule = $null
    $paused = $null                                # правило есть, но выключено (2-7): оно не действует
    foreach ($en in $Stop) {
        $hit = if ($ip -match ':') { $en.Entry -match ':' -and (Test-V6In $ip $en.Entry) }
               else { $eb = Get-V4Bounds $en.Entry; $eb -and (Test-V4Overlap (Get-V4Bounds $ip) $eb) }
        if (-not $hit) { continue }
        if ($en.On -eq $false) { $paused = $en.Rule } else { $rule = $en.Rule; break }
    }
    $inTun = ($ip -notmatch ':') -and (Test-InAllowed $ip $Allowed)
    $route = Get-RouteAlias $ip
    $isTun = ($route -eq $TunnelName)
    $script:TcpError = ''
    $ok = Test-Tcp $ip 443 3000
    $blockedHere = ($script:TcpError -eq 'AccessDenied')
    $other = -not $isTun -and (Test-OtherAdapter $route)
    # чем кончилось: уровень и одна фраза
    $end = if ($isTun -and $ok)                          { 'ok', 'идёт через VPN, открывается' }
        elseif ($rule -and -not $isTun -and -not $ok -and $blockedHere) { 'ok', 'без VPN закрыт, так и задумано' }
        elseif ($rule -and -not $isTun -and -not $ok)    { 'warn', 'Правило стоп-листа есть, но это не похоже на запрет брандмауэра: сайт не отвечает или нет интернета. Блокировка этим не доказана.' }
        elseif ($other -and $rule -and $ok)              { 'warn', "Идёт через другой VPN («$route»), а не напрямую через провайдера. Стоп-лист на нём не действует." }
        elseif ($other)                                  { $(if ($ok) { 'ok' } else { 'info' }), "идёт через туннель «$route»$(if ($ok) { ', открывается' } else { ', порт 443 не отвечает' })" }
        elseif ($rule -and -not $isTun -and $ok)         { 'bad', 'Идёт напрямую и НЕ заблокировано' }
        elseif ($paused -and -not $isTun -and $ok)       { 'warn', 'Идёт напрямую: стоп-лист выключен. Включить - 2-7-y' }
        elseif ($inTun -and -not $isTun -and $Mode -like '*VPN выключен' -and -not (Test-TunnelAlive)) { 'info', $(if ($ok) { 'открывается напрямую' } else { 'напрямую не отвечает' }) }
        elseif ($inTun -and -not $isTun)                 { 'warn', 'Адрес в туннель-листе, но идёт напрямую - VPN выключен?' }
        elseif ($isTun -and -not $ok)                    { 'warn', 'Идёт через VPN, но 443 не отвечает' }
        elseif ($ok)                                     { 'info', 'идёт напрямую, открывается' }
        else                                             { 'info', 'идёт напрямую, порт 443 не отвечает' }
    if ($script:BriefSites -and $end[0] -in 'ok', 'info') {
        Write-Host ("  {0} {1,-16} {2}{3}" -f $(if ($end[0] -eq 'ok' -or $ok) { '[OK]' } else { '    ' }), $ip, $(if ($Mode) { "$Mode - " }), $end[1]) -ForegroundColor $(if ($end[0] -eq 'ok') { 'Green' } else { 'Gray' })
    } else {
        Write-Host ''
        Write-Host "  $ip$(if ($Mode) { "   [$Mode]" })"
        Write-Info "стоп-лист:    $(if ($rule) { "да ($rule)" } elseif ($paused) { "да ($paused), но правило выключено (2-7)" } else { 'нет' })"
        if (-not (Test-StopOnly)) { Write-Info "туннель-лист: $(if ($inTun) { 'да' } else { 'нет' })" }
        Write-Info "маршрут:      $(if ($route) { $route } else { '?' })$(if ($isTun) { ' (туннель)' } else { '' })"
        Write-Info "TCP 443:      $(if ($ok) { 'соединяется' } elseif ($blockedHere) { 'запрещено брандмауэром этого ПК' } else { 'нет соединения' })"
        $say = "$($end[1].Substring(0, 1).ToUpper())$($end[1].Substring(1))"
        switch ($end[0]) { 'ok' { Write-Ok $say } 'warn' { Write-Warn $say } 'bad' { Write-Err $say } default { Write-Info $say } }
    }
    return [pscustomobject]@{ Ip = $ip; Rule = $rule; Paused = $paused; InTun = $inTun; Ok = $ok; IsTun = $isTun
        Blocked = $blockedHere; Other = $other; Route = "$route" }
}

# Итог проверки сайта. $On - что вышло при включённом VPN, $Off - при выключенном (пусто - не проверялось)
function Get-TargetVerdict ($On, $Off, [switch]$Named, $NameOff, [switch]$Direct) {
    $On = @($On | Where-Object { $_ }); $Off = @($Off | Where-Object { $_ })
    $any = if ($On.Count) { $On } else { $Off }
    $n = $any.Count
    $so = Test-StopOnly
    if ($n -and -not @($any | Where-Object { -not $_.Other -or $_.Rule -or $_.InTun }).Count) {       # домашняя сеть через свой туннель и т.п.
        $up = @($any | Where-Object { $_.Ok }).Count
        return [pscustomobject]@{ Level = $(if ($up) { 'ok' } else { 'info' }); Text = "Идёт через туннель «$($any[0].Route)»$(if ($up) { ' и открывается' } else { ', порт 443 не отвечает' }). От VPN-tools не зависит." }
    }
    # молчит и так и так, и закрывать его нечему: сломан сам сайт
    if ($On.Count -and $Off.Count -and -not $Named -and -not @(@($On) + @($Off) | Where-Object { $_.Ok -or $_.Rule -or $_.Paused }).Count) {
        return [pscustomobject]@{ Level = 'warn'; Text = 'Не отвечает ни через VPN, ни напрямую: похоже, не работает сам сайт.'; Dead = $true }
    }
    $bad = @(); $warn = @(); $good = @()
    $inRule = @($any | Where-Object { $_.Rule }).Count
    $paused = @($any | Where-Object { $_.Paused }).Count
    $inTun = @($any | Where-Object { $_.InTun -or $_.IsTun }).Count
    if ($On.Count) {
        $tun = @($On | Where-Object { $_.IsTun }).Count
        $tunOk = @($On | Where-Object { $_.IsTun -and $_.Ok }).Count
        $lost = @($On | Where-Object { $_.Rule -and -not $_.IsTun }).Count
        $past = @(if ($Named) { $On | Where-Object { -not $_.IsTun -and -not $_.Other -and -not $_.Rule } })
        $cuts = @(if ($past.Count) { Get-ExcludeCuts })                             # адреса из исключений (2-6) идут напрямую по воле человека
        $own = @($past | Where-Object { Test-InAllowed $_.Ip $cuts }).Count
        $past = $past.Count - $own
        if ($own) { $good += "адресов из исключений (2-6), идут напрямую: $own" }
        if ($past) { $bad += "сайт сменил адрес: $past из $n нет в списках, туда он идёт НАПРЯМУЮ, мимо VPN. Обнови списки: 5-1-y; не помогло - добавь сам сайт: 2-1, способ 2" }
        if ($lost) { $bad += "в стоп-листе, но не идёт через VPN: $lost из $n адресов - не откроются и с VPN. Примени 2-9" }
        if ($tun -and $tunOk -eq $tun) { $good += 'с VPN открывается' }
        elseif ($tun) { $warn += "с VPN отвечает $tunOk из $tun адресов" }
    }
    if ($Off.Count) {
        $r = @($Off | Where-Object { $_.Rule })
        $open = @($r | Where-Object { $_.Ok -and -not $_.Other }).Count
        $shut = @($r | Where-Object { -not $_.Ok -and $_.Blocked }).Count
        $via = @($r | Where-Object { $_.Ok -and $_.Other }).Count
        if ($open) { $bad += "стоп-лист НЕ закрывает сайт: без VPN открылось $open из $($r.Count) адресов$(if (Test-FirewallBad) { " - $(Get-FirewallBadText)" }). Причину покажет 3" }
        if ($via) { $warn += 'сайт идёт через другой VPN, блокировка не проверена: выключи тот VPN и повтори' }
        if ($r.Count -and $shut -eq $r.Count) { $good += 'без VPN закрыт' }
        elseif ($r.Count -and -not $open -and -not $via) { $warn += 'без VPN сайт не ответил, но запрет брандмауэра не доказан' }
    }
    elseif ($inRule) {
        if (Test-FirewallBad) { $bad += "стоп-лист не работает: $(Get-FirewallBadText)" }
        else { $good += 'без VPN должен быть закрыт (делом сейчас не проверено)' }
    }
    if ($paused) { $warn += 'стоп-лист выключен (2-7) - без VPN сайт открывается' }
    if ($NameOff -eq $false) { $warn += 'имя сайта находится и без VPN, хотя должно быть закрыто: причину покажет 3' }
    elseif ($Named) { $good += "имя без VPN не находится$(if ($null -eq $NameOff) { ' (стоп-лист)' })" }
    elseif ($inRule -and $inRule -lt $n) { $warn += "в стоп-листе только $inRule из $n адресов - без VPN сайт может открыться" }
    if (-not $Named -and -not $inRule -and -not $paused -and $inTun) { $good += 'в стоп-листе его нет - без VPN пойдёт напрямую' }
    $lvl = if ($bad.Count) { 'bad' } elseif ($warn.Count) { 'warn' } elseif ($inRule -or $inTun -or $Named) { 'ok' } else { 'info' }
    if ($Direct -and $lvl -eq 'info') {          # обычный сайт для сравнения: должен открываться, есть VPN или нет
        if (-not @(@($On) + @($Off) | Where-Object { -not $_.Ok }).Count) { return [pscustomobject]@{ Level = 'ok'; Text = "Идёт напрямую и открывается$(if ($On.Count -and $Off.Count) { ' - с VPN и без него' })." } }
        return [pscustomobject]@{ Level = 'warn'; Text = 'Сайта нет в списках, но напрямую он не отвечает.' }
    }
    $msg = if ($lvl -eq 'info') { "Сайта нет $(if ($so) { 'в стоп-листе' } else { 'ни в одном списке' }): идёт обычным путём" } else { (@($bad) + @($warn) + @($good)) -join '; ' }
    return [pscustomobject]@{ Level = $lvl; Text = "$($msg.Substring(0, 1).ToUpper())$($msg.Substring(1))." }
}

# Готовые сайты для проверки. Берутся только из файлов и ссылок: домены из зашифрованного списка (2-4) на экран не попадают
function Get-SiteSample ([ValidateSet('tun', 'stop', 'direct')][string]$Kind, [string[]]$Skip = @()) {
    $names = @(); $from = ''
    if ($Kind -eq 'direct') {
        $stop = @(Get-StopEntries | ForEach-Object { Get-V4Bounds $_.Entry } | Where-Object { $_ })
        $tun = if (Test-Path $F.Current) { @((Read-AwgConf $F.Current).Allowed | ForEach-Object { Get-V4Bounds $_ } | Where-Object { $_ }) } else { @() }
        foreach ($n in $DirectSites) {
            if ($Skip -contains $n -or (Test-StopName $n)) { continue }
            $ips = @(Resolve-A $n)
            if ($ips.Count -and -not @($ips | Where-Object { (Test-InAllowed $_ $stop) -or (Test-InAllowed $_ $tun) }).Count) { return [pscustomobject]@{ Name = $n; Kind = $Kind; From = 'нет ни в одном списке' } }
        }
        return $null
    }
    $file = if ($Kind -eq 'tun') { $F.MyDomains } else { $F.StopDomains }
    $names = @(Read-TextLines $file | ForEach-Object { ConvertTo-HostName $_ } | Where-Object { (Test-DnsName $_) -and $Skip -notcontains $_ })
    if ($Kind -eq 'tun') {
        $mine = @(Read-TextLines $F.StopDomains | ForEach-Object { ConvertTo-HostName $_ })
        $names = @($names | Where-Object { $mine -notcontains $_ -and -not (Test-StopName $_) })
    }
    $from = 'из моих сайтов'
    if (-not $names.Count) {
        $url = if ($Kind -eq 'tun') { $F.TunUrl } else { $F.StopUrl }
        $names = @(Get-IplistSites (Get-ListUrl $url) | ForEach-Object { "$_".ToLowerInvariant() } | Where-Object { (Test-DnsName $_) -and $Skip -notcontains $_ })
        if ($Kind -eq 'tun') { $names = @($names | Where-Object { -not (Test-StopName $_) }) }
        $from = 'из готового списка'
    }
    if (-not $names.Count) { return $null }
    if ($Kind -eq 'tun') {
        # лучше такой, у которого и адреса не закрыты стоп-листом: видно, что без VPN он идёт напрямую
        $shut = @(Get-StopEntries | ForEach-Object { Get-V4Bounds $_.Entry } | Where-Object { $_ })
        foreach ($x in @($names | Select-Object -First 12)) {
            $ips = @(Resolve-A $x)
            if ($ips.Count -and -not @($ips | Where-Object { Test-InAllowed $_ $shut }).Count) { return [pscustomobject]@{ Name = $x; Kind = $Kind; From = $from } }
        }
    }
    $live = $names | Select-Object -First 5 | Where-Object { @(Resolve-A $_).Count } | Select-Object -First 1      # в файле может быть и мёртвый домен
    return [pscustomobject]@{ Name = $(if ($live) { $live } else { $names[0] }); Kind = $Kind; From = $from }
}

$script:LastSite = ''                 # что проверяли последним, введя домен руками; помнится, пока окно открыто
# Какие сайты проверять: номер из списка или свой домен. $Pick - набрано прямо в меню (6-2-y). Пусто - отмена
function Select-Sites ([string]$Pick) {
    $so = Test-StopOnly
    $opt = [ordered]@{}
    if (-not $Pick -or $Pick -match '^[1-5]$') {
        if (-not $so -and (-not $Pick -or $Pick -in '1', '4')) { $opt['1'] = Get-SiteSample 'tun' }
        if (-not $Pick -or $Pick -in '2', '4') { $opt['2'] = Get-SiteSample 'stop' }
        if (-not $Pick -or $Pick -in '3', '4') { $opt['3'] = Get-SiteSample 'direct' }
    }
    if (-not $Pick) {
        $title = @{ '1' = 'через VPN'; '2' = 'только через VPN'; '3' = 'напрямую' }
        foreach ($k in @($opt.Keys)) { $o = $opt[$k]; Write-Host ("  {0}) {1,-17} {2,-24} {3}" -f $k, $title[$k], $(if ($o) { $o.Name } else { '-' }), $(if ($o) { $o.From } else { 'нечего предложить' })) }
        Write-Host ("  4) {0,-17} {1}" -f $(if ($so) { 'оба подряд' } else { 'все три подряд' }), $(if ($so) { '' } else { 'VPN выключится один раз' }))
        if ($script:LastSite) { Write-Host ("  5) {0,-17} {1}" -f 'последний', $script:LastSite) }
    }
    while ($true) {
        $a = if ($Pick) { $Pick } else { "$(Read-Host '  Номер или свой домен, IP, ссылка (Enter - отмена)')".Trim() }
        if (-not $a) { return }
        $why = ''
        if ($a -eq '4') { $all = @($opt.Values | Where-Object { $_ }); if ($all.Count) { return $all }; $why = 'Списки пустые, предложить нечего' }
        elseif ($a -eq '5') { if ($script:LastSite) { return [pscustomobject]@{ Name = $script:LastSite; Kind = ''; From = '' } }; $why = 'В этом окне ещё ничего не проверяли' }
        elseif ($a -match '^\d$') { if ($opt[$a]) { return $opt[$a] }; $why = "Для $a сайта нет: список пуст или номер не тот" }
        else {
            $n = ConvertTo-HostName $a
            if ($n -match '\.|:') { $script:LastSite = $n; return [pscustomobject]@{ Name = $n; Kind = ''; From = '' } }
            $why = "«$a» не похоже на домен или IP"
        }
        if ($Pick) { Write-Err $why; return }
        Write-Host "  [X]  $why. Введи номер из списка или домен." -ForegroundColor Red
    }
}

function Test-Target {
    $pick = Pop-Line Choice
    Write-Head 'Проверить сайт'
    $sites = @(Select-Sites $pick)
    if (-not $sites.Count) { return }
    Test-Sites $sites
}

# Один сайт в текущем режиме: DNS, страница, адреса
function Get-SiteFacts ($Site, $Stop, $Allowed, [bool]$Alive) {
    $t = $Site.Name
    Write-Info "Проверяю: $t"
    $tmp = $null
    $script:TargetLocal = @()
    if ($t -match '^[\d.]+$|:' -and [System.Net.IPAddress]::TryParse($t, [ref]$tmp)) { $ips = @($t) }
    else {
        $ips = @(Show-TargetDns $t)
        Show-TargetHttps $t
    }
    $named = $t -notmatch '^[\d.:]+$' -and (Test-StopName $t)
    if ($named) { Write-Info 'имя:          в стоп-листе - без VPN не находится' }
    $res = @(foreach ($ip in $ips) { Test-TargetIp $ip $Stop $Allowed $(if ($Alive) { 'VPN включён' } else { 'VPN выключен' }) })
    return [pscustomobject]@{ Name = $t; Kind = $Site.Kind; Ips = $ips; Named = $named; Local = @($script:TargetLocal); Res = $res
        On = @(if ($Alive) { $res }); Off = @(if (-not $Alive) { $res }); NameOff = $null }      # NameOff: $true - без VPN имя не находится (проверено)
}

$script:SwitchFail = ''                # почему проверка в другом режиме не получилась: итог тогда не может быть «всё в порядке»
$script:BriefSites = $false            # $true - по строке на адрес, подробности только где что-то не так
$SiteTries = 3                          # сколько раз брать другие три сайта, если все молчат
# Молчат ли все. Сайт «только через VPN» при выключенном VPN и должен молчать, он не в счёт
function Test-AllSilent ($Facts, [bool]$Alive) {
    $f1 = @($Facts | Where-Object { $Alive -or $_.Kind -ne 'stop' })
    return ($f1.Count -gt 0 -and -not @($f1 | ForEach-Object { $_.Res } | Where-Object { $_.Ok }).Count)
}
# Проверить один или несколько сайтов; VPN при этом выключается или включается не больше одного раза
function Test-Sites ($Sites) {
    $script:BriefSites = @($Sites).Count -gt 1 -or [bool]$script:PlanStep
    $script:SwitchFail = ''
    $stop = Get-StopEntries
    $allowed = @()
    if (Test-Path $F.Current) { $allowed = @((Read-AwgConf $F.Current).Allowed | ForEach-Object { Get-V4Bounds $_ } | Where-Object { $_ }) }
    $alive = Test-TunnelAlive
    $seen = @()
    for ($try = 1; $true; $try++) {
        $facts = @(foreach ($x in $Sites) { if (@($Sites).Count -gt 1) { Write-Host ''; Write-Host "--- $($x.Name)" -ForegroundColor Cyan }; Get-SiteFacts $x $stop $allowed $alive })
        if (@($Sites).Count -lt 2 -or -not (Test-AllSilent $facts $alive)) { break }
        $seen += @($Sites | ForEach-Object { $_.Name })
        Write-Host ''
        $next = if ($try -lt $SiteTries) { @(foreach ($x in $Sites) { Get-SiteSample $x.Kind $seen }) } else { @() }
        if (@($next | Where-Object { $_ }).Count -lt 2) { Write-Warn 'Не ответил ни один сайт: похоже, дело в интернете или VPN. Проверить - 7-1.'; break }
        Write-Info "Молчат все. Беру другие сайты, попытка $($try + 1) из $SiteTries."
        $Sites = @($next | Where-Object { $_ })
    }
    $want = "$($script:PreAnswer)" -eq 'y'
    if (-not (Test-StopOnly)) {
        if (@($facts | Where-Object { $_.Res.Count }).Count) { Write-Host '' }
        foreach ($f1 in $facts) {
            $n = $f1.Res.Count
            if (-not $n -or -not @($f1.Res | Where-Object { -not $_.Other }).Count) { continue }         # другому туннелю всё равно, включён ли VPN
            $inStop = @($f1.Res | Where-Object { $_.Rule }).Count
            $inTun  = @($f1.Res | Where-Object { $_.InTun }).Count
            $who = if ($facts.Count -gt 1) { "$($f1.Name): " } else { '' }
            if ($alive) {
                $txt = if ($f1.Named -or $inStop -eq $n) { 'будет закрыт стоп-листом' } elseif ($inStop -eq 0) { 'пойдёт напрямую, через провайдера' } else { "закрыто $inStop из $n адресов - сайт может открыться частично" }
                Write-Info "${who}Прогноз без VPN: $txt"
            } else {
                $txt = if ($inTun -eq $n) { 'пойдёт через VPN' } elseif ($inTun -eq 0) { 'пойдёт напрямую (адресов нет в туннель-листе)' } else { "через VPN пойдут $inTun из $n адресов" }
                Write-Info "${who}Прогноз с VPN: $txt"
                $stuck = @($f1.Res | Where-Object { $_.Rule -and -not $_.InTun }).Count
                if ($stuck) { Write-Warn "${who}Адресов в стоп-листе, но не в туннель-листе: $stuck - они не откроются и с VPN. Примени 2-9: туннель-лист обновится." }
            }
        }
        $listed = @($facts | Where-Object { $_.Named -or @($_.Res | Where-Object { $_.Rule -or $_.InTun }).Count })
        if ((Test-Path $F.Current) -and ($listed.Count -or $want)) {
            $q = if ($alive) { 'Проверить по-настоящему без VPN? VPN выключится на 10-20 с (сайты не из стоп-листа это время пойдут напрямую), потом включится' }
                 else { 'Проверить по-настоящему через VPN? VPN включится на 15-60 с, потом выключится' }
            if (Confirm-Apply $q) {
                $script:SwitchFail = ''
                if ($alive) { Test-SitesOff $facts $stop $allowed } else { Test-SitesOn $facts $stop $allowed }
            }
        }
    }
    $own = @(@(Read-TextLines $F.MyDomains) + @(Read-TextLines $F.StopDomains) | ForEach-Object { ConvertTo-HostName $_ })
    if (@($facts | Where-Object { -not $_.Kind -and $own -notcontains $_.Name -and $_.Name -notmatch '^[\d.:]+$' -and @($_.Res | Where-Object { -not $_.Rule -and -not $_.Paused -and -not $_.Other }).Count }).Count) {
        Write-Host ''
        Write-Info 'Если этот сайт должен быть в стоп-листе, а его адресов там нет: сайты на CDN (Cloudflare и т.п.) часто'
        Write-Info 'меняют IP, и готовый список их не покрывает. Добавь сам сайт: 2-1.'
        Write-Info 'Скрипт узнаёт адреса своих доменов заново при каждом применении и автообновлении (5-2).'
    }
    # сайт открылся мимо запрета - сразу выяснить, действуют ли правила вообще
    if (@($facts | ForEach-Object { $_.Off } | Where-Object { $_.Rule -and $_.Ok -and -not $_.Other }).Count) { [void](Update-FirewallReal) }
    $v = @(foreach ($f1 in $facts) { Get-SiteVerdict $f1 })
    # один мёртвый сайт - не поломка, если через VPN открылся другой
    $works = @($facts | ForEach-Object { $_.On } | Where-Object { $_.IsTun -and $_.Ok }).Count
    if ($v.Count -gt 1 -and $works) { foreach ($x in $v) { if ($x.Dead) { $x.Level = 'info' } } }
    $fail = $script:SwitchFail
    if ($v.Count -eq 1) {
        if ($fail) { Write-Verdict $(if ($v[0].Level -eq 'bad') { 'bad' } else { 'warn' }) "$($v[0].Text) Но $fail." } else { Write-Verdict $v[0].Level $v[0].Text }
        return
    }
    Write-Host ''
    for ($i = 0; $i -lt $v.Count; $i++) {
        $mark = switch ($v[$i].Level) { 'ok' { '[OK]'; 'Green' } 'warn' { '[!] '; 'Yellow' } 'bad' { '[X] '; 'Red' } default { '    '; 'Gray' } }
        Write-Host "  $($mark[0]) $($facts[$i].Name): $($v[$i].Text)" -ForegroundColor $mark[1]
        Write-Log 'INFO' "Сайт $($i + 1) из $($v.Count): $($v[$i].Level). $($v[$i].Text)"
    }
    $worst = @('bad', 'warn', 'ok', 'info' | Where-Object { @($v | ForEach-Object { $_.Level }) -contains $_ })[0]
    if ($fail -and $worst -ne 'bad') { $worst = 'warn' }
    $dead = @($v | Where-Object { $_.Dead -and $_.Level -eq 'info' }).Count
    $good = @($v | Where-Object { $_.Level -in 'ok', 'info' }).Count - $dead
    Write-Verdict $worst "Сайтов проверено: $($v.Count), в порядке: $good$(if ($dead) { ", не работает сам сайт: $dead" })$(if ($good + $dead -lt $v.Count) { '. Что не так - выше' }).$(if ($fail) { " Но $fail." })"
}
function Test-SitesOff ($Facts, $Stop, $Allowed) {
    # разбудить WSL заранее, чтобы VPN не ждал выключенным, пока она запускается
    if ((Get-GuestText) -match 'WSL' -and @($Facts | ForEach-Object { $_.Res } | Where-Object { $_.Rule }).Count) { try { [void](Invoke-Wsl 'echo rc=0') } catch { Write-Log 'DETAIL' "WSL: $($_.Exception.Message)" } }
    try {
        Set-Pause 'VpnPause' $WatchMinutes                   # окно закроют посередине - VPN включится сам
        if (Stop-Tunnel -Keep) {
            Start-Sleep -Seconds 2; Clear-DnsClientCache
            foreach ($f1 in $Facts) {
                if ($f1.Named) { $f1.NameOff = @(Resolve-A $f1.Name).Count -eq 0 }
                $f1.Off = @(foreach ($ip in $f1.Ips) { Test-TargetIp $ip $Stop $Allowed "$(if ($Facts.Count -gt 1) { "$($f1.Name), " })VPN выключен" })
            }
            $hit = @($Facts | ForEach-Object { $_.Off } | Where-Object { $_.Rule -and $_.Blocked })[0]
            $free = @($Facts | ForEach-Object { $_.Off } | Where-Object { $_.Ok -and -not $_.Rule -and -not $_.Other })[0]
            if ($hit) { Test-WslStop $hit.Ip $(if ($free) { $free.Ip } else { $DnsReserve[0] }) }
        } else { $script:SwitchFail = 'VPN не выключился, без него не проверено'; Write-Warn 'VPN не выключился - проверка без VPN не получилась' }
    }
    finally {
        Write-Info 'Включаю VPN обратно...'
        if (Start-Tunnel) { $h = Test-TunnelHealthy 60; if ($h.Ok) { Write-Ok 'VPN снова включён' } else { if (-not $h.Handshake) { $script:SwitchFail = 'VPN включён, но сервер пока не отвечает' }; Write-Warn "VPN включён, но: $($h.Message)" } }
        else { $script:SwitchFail = 'VPN не включился обратно: vpn' }
        if (Test-TunnelRunning) { Clear-Pause 'VpnPause' }
    }
}
function Test-SitesOn ($Facts, $Stop, $Allowed) {
    Confirm-StopAmneziaVpn
    if (-not (Start-Tunnel)) { $script:SwitchFail = 'VPN не включился, через него не проверено'; return }
    try {
        $h = Test-TunnelHealthy 60
        if (-not $h.Handshake) { $script:SwitchFail = 'сервер VPN не ответил, через него не проверено'; Write-Warn 'Сервер не ответил - проверка через VPN не получилась'; return }
        foreach ($f1 in $Facts) {
            # без VPN имя стоп-листа не нашлось - адреса узнаются только теперь
            if (-not $f1.Ips.Count -and $f1.Named) { $f1.NameOff = $true; $f1.Ips = @(Show-TargetDns $f1.Name) }
            $f1.On = @(foreach ($ip in $f1.Ips) { Test-TargetIp $ip $Stop $Allowed "$(if ($Facts.Count -gt 1) { "$($f1.Name), " })VPN включён" })
        }
    } finally { [void](Stop-Tunnel); Clear-DnsClientCache; Write-Info 'VPN снова выключен' }
}
function Get-SiteVerdict ($Fact) {
    if (-not @($Fact.On).Count -and -not @($Fact.Off).Count) {
        if ($Fact.Named -and -not (Test-TunnelAlive)) { return [pscustomobject]@{ Level = 'ok'; Text = 'Без VPN закрыт: имя сайта не находится.' } }
        if (@($Fact.Local).Count) { return [pscustomobject]@{ Level = 'ok'; Text = "Адрес локальный ($(@($Fact.Local) -join ', ')): сайт открывается внутри сети, VPN и стоп-лист не нужны." } }
        return [pscustomobject]@{ Level = 'bad'; Text = 'Рабочих адресов нет - ни один DNS не дал IP.' }
    }
    return (Get-TargetVerdict $Fact.On $Fact.Off -Named:$Fact.Named -NameOff $Fact.NameOff -Direct:($Fact.Kind -eq 'direct'))
}

# Узнать IP через сервис: имя -> маршрут -> соединение -> ответ. Причина, если не вышло.
function Get-IpProbe ([string]$Url) {
    $hostName = ([uri]$Url).Host
    $r = [pscustomobject]@{ Host = $hostName; Route = ''; Answer = ''; Why = '' }
    $ips = @(Resolve-A $hostName)
    if (-not $ips.Count) {
        $r.Why = 'имя не нашлось (DNS не ответил)'
        if ((Get-RegValue $DnsPolicyKey 'DoHPolicy') -eq 3 -and -not (Test-TunnelAlive) -and -not (Test-StopOnly)) { $r.Why += ' - VPN выключен, а напрямую сеть шифрованный DNS не пропускает' }
        return $r
    }
    $r.Route = Get-RouteAlias $ips[0]
    if (-not (Test-Tcp $ips[0] 443 4000)) { $r.Why = "нет соединения с $($ips[0])$(if (Test-LockdownActive) { ' - активна аварийная блокировка (7-1)' })"; return $r }
    $proxy = [System.Net.WebRequest]::DefaultWebProxy
    try {
        [System.Net.WebRequest]::DefaultWebProxy = $null      # системный прокси показал бы свой адрес
        $text = (Invoke-RestMethod -Uri $Url -TimeoutSec 8 -UseBasicParsing).ToString().Trim()
        $ipa = $null
        if ($text -match '^[0-9a-fA-F.:]{2,45}$' -and [System.Net.IPAddress]::TryParse($text, [ref]$ipa)) { $r.Answer = $text }
        else { $r.Why = 'вместо IP пришло что-то другое (страница входа в сеть?)' }
    } catch { $r.Why = 'соединяется, но ответа нет за 8 с' }
    finally { [System.Net.WebRequest]::DefaultWebProxy = $proxy }
    return $r
}

# Прямой IP: первый сервис, который идёт через сетевую карту, а не через туннель
function Get-DirectProbe ([string[]]$VpnIps = @()) {
    $skipped = @()
    $same = $null
    $allowed = @()
    if ((Test-Path $F.Current) -and (Test-TunnelAlive)) { $allowed = @((Read-AwgConf $F.Current).Allowed | ForEach-Object { Get-V4Bounds $_ } | Where-Object { $_ }) }
    foreach ($u in $IpDirectUrls) {
        $h = ([uri]$u).Host
        $ip = @(Resolve-A $h)
        # у сервиса несколько IP: хоть один в туннель-листе - запрос может уйти через VPN
        $tun = @($ip | Where-Object { Test-InAllowed $_ $allowed }).Count
        if ($tun -or ($ip.Count -and (Get-RouteAlias $ip[0]) -eq $TunnelName)) { $skipped += $h; continue }
        $p = Get-IpProbe $u
        $p | Add-Member -NotePropertyName Skipped -NotePropertyValue $skipped
        $p | Add-Member -NotePropertyName Same -NotePropertyValue ([bool]($p.Answer -and $VpnIps -contains $p.Answer))
        if ($p.Same) { if (-not $same) { $same = $p }; continue }          # ответил адресом VPN - спросить следующий
        if ($p.Answer) { return $p }
        if ($u -eq $IpDirectUrls[-1] -and -not $same) { return $p }
    }
    if ($same) { return $same }
    return [pscustomobject]@{ Host = ''; Route = ''; Answer = ''; Why = "все сервисы для прямого IP попали в туннель-лист ($($skipped -join ', '))"; Skipped = $skipped; Same = $false }
}

# DNS-сервер может передавать сайтам подсеть того, кто спрашивает. Беда, только если это правда твоя подсеть:
# некоторые серверы подставляют чужую
$script:DirectIp = ''
function Show-SubnetLeak ([string]$Subnet, [string]$MyIp) {
    $b = Get-V4Bounds $Subnet; $m = Get-V4Bounds $MyIp
    if ($b -and $m -and (Test-V4Overlap $b $m)) { Add-Note "DNS-сервер передаёт сайтам подсеть твоего IP: $Subnet" 'Quad9 (9.9.9.9) и Cloudflare этого не делают: 4-2-3 или смени DNS на роутере' }
    elseif ($b -and $m) { Write-Info "DNS-сервер сообщает сайтам подсеть $Subnet - это не твой адрес ($MyIp), делать ничего не нужно" }
    else { Write-Info "DNS-сервер сообщает сайтам подсеть $Subnet. Твоя ли она, не проверить: прямой IP узнать не вышло" }
}

function Show-MyIp ([switch]$NoHead) {
    if (-not $NoHead) { Write-Head 'Мой внешний IP' }
    $srv = (Get-State).EndpointIp
    $v = $null
    if (-not (Test-StopOnly) -and (Test-TunnelAlive)) { $v = Get-IpProbe $IpViaVpnUrl }
    $d = Get-DirectProbe @(if ($v) { @($srv, $(if ($v.Route -eq $TunnelName) { $v.Answer })) | Where-Object { $_ } })
    if (@($d.Skipped).Count) { Write-Info "Для прямого IP пропущены (идут через туннель): $(@($d.Skipped) -join ', ')" }
    if (Test-StopOnly) {
        if ($d.Answer) { Write-Ok "Внешний IP: $($d.Answer) ($($d.Host), маршрут: $($d.Route))" }
        else { Write-Warn "Внешний IP: не узнать - $($d.Why) ($($d.Host))" }
        Write-Info 'Если включён твой VPN, здесь будет IP его сервера, иначе - IP провайдера.'
        return
    }
    if (-not $v) { Write-Info 'Через VPN: не проверяется - VPN выключен' }
    else {
        if (-not $v.Answer) { Write-Warn "Через VPN: не узнать - $($v.Why) ($($v.Host)$(if ($v.Route) { ", маршрут: $($v.Route)" }))" }
        elseif ($v.Route -ne $TunnelName) { Write-Warn "Через VPN: $($v.Answer) - запрос пошёл мимо туннеля (через $($v.Route)): у $($v.Host) сменился IP, примени список заново: 2-9"; Add-CheckNote 'Внешний IP: запрос «через VPN» пошёл мимо туннеля  ->  2-9' }
        elseif ($d.Answer -and $d.Route -ne $TunnelName -and $v.Answer -eq $d.Answer -and $d.Answer -ne $srv) { Write-Warn "Через VPN: $($v.Answer) - совпадает с прямым IP, VPN адрес не меняет"; Add-CheckNote 'Внешний IP: VPN адрес не меняет' }
        elseif ($srv -and $v.Answer -eq $srv) { Write-Ok "Через VPN: $($v.Answer) - это IP VPN-сервера, всё верно" }
        else { Write-Ok "Через VPN: $($v.Answer) - через туннель; выходной IP VPN-сервиса (может отличаться от адреса подключения $srv)" }
    }
    if ($d.Same -and $d.Answer -eq $srv) { Write-Info "Напрямую: не узнать - запросы к $($d.Host) ушли через VPN (это не ошибка)" }
    elseif (-not $d.Answer) { Write-Warn "Напрямую: не узнать - $($d.Why) ($($d.Host)$(if ($d.Route) { ", маршрут: $($d.Route)" }))" }
    elseif (Test-OtherAdapter $d.Route) { Write-Warn "Напрямую: $($d.Answer) - идёт через «$($d.Route)» (похоже на другой VPN), это его адрес, а не провайдера ($($d.Host))"; Add-CheckNote "Внешний IP: вместо прямого пути - «$($d.Route)»" }
    else { $script:DirectIp = $d.Answer; Write-Ok "Напрямую: $($d.Answer) - твой IP у провайдера ($($d.Host), $($d.Route))" }
}

# =====================================================================
#   РАСПИСАНИЕ
# =====================================================================
# Кто, кроме администраторов, может изменить папку скрипта или сам скрипт (права или владелец). $Paths - проверить другие файлы
function Test-FolderSafe ([string[]]$Paths = (Get-GuardedPaths)) {
    # менять могут только SYSTEM, Администраторы, установщик Windows и «СОЗДАТЕЛЬ-ВЛАДЕЛЕЦ» (это заготовка для новых файлов)
    $trusted = @('S-1-5-18', 'S-1-5-32-544', 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464', 'S-1-3-0')
    $bad = @()
    foreach ($p in $Paths) {
        $acl = Get-Acl -LiteralPath $p
        $leaf = Split-Path $p -Leaf
        foreach ($ace in $acl.Access) {
            if ($ace.AccessControlType -ne 'Allow') { continue }
            if (([int]$ace.FileSystemRights -band 0xD0116) -eq 0) { continue }       # запись/дозапись/атрибуты, удаление, смена прав и владельца
            try { $sid = $ace.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value } catch { continue }
            if ($trusted -notcontains $sid) { $bad += "${leaf}: $($ace.IdentityReference)" }
        }
        try { $own = $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value } catch { $own = '' }
        if ($trusted -notcontains $own) { $bad += "${leaf}: владелец $($acl.Owner)" }
    }
    return @($bad | Select-Object -Unique)
}

# Что проверяется и исправляется: папка, сам скрипт и запускатель
function Get-GuardedPaths {
    $cmd = Join-Path $Root 'VPN-tools.cmd'
    return @(@($Root, $PSCommandPath) + @($cmd | Where-Object { Test-Path -LiteralPath $_ }) + @($VpnCmdFile | Where-Object { Test-OwnDoc $_ 'VPN-tools' }))      # чужой vpn.cmd не наше дело
}

# При запуске с меню: права вернуть такими, какие даёт Program Files (после копирования они часто остаются пользовательскими)
function Confirm-FixRights {
    if ($Auto) { return }
    $bad = @(Test-FolderSafe)
    if ($bad.Count -eq 0) { return }
    Write-Warn "Скрипт могут изменить не только администраторы: $($bad -join ', ')"
    $pf = $env:ProgramFiles.TrimEnd('\') + [System.IO.Path]::DirectorySeparatorChar
    if (-not "$Root".StartsWith($pf, [System.StringComparison]::OrdinalIgnoreCase)) {
        Write-Info "Здесь права исправлять бесполезно: папка не в $env:ProgramFiles. Перенеси скрипт - README, «Установка»."
        return
    }
    if (-not (Confirm-Action 'Исправить права?')) { return }
    foreach ($p in (Get-GuardedPaths)) { Reset-FileRights $p }
    $bad = @(Test-FolderSafe)
    if ($bad.Count) { Write-Err "Права не исправились: $($bad -join ', ') - README, «Установка»" }
    else { Write-Ok 'Права исправлены' }
}

# Дни недели задания - битовая маска Windows: 1 - вс, 2 - пн, 4 - вт ... 64 - сб
function Get-DayText ($Mask) {
    $names = 'по воскресеньям', 'по понедельникам', 'по вторникам', 'по средам', 'по четвергам', 'по пятницам', 'по субботам'
    $m = $Mask -as [int]
    $days = @(for ($i = 0; $i -lt 7; $i++) { if ($m -band (1 -shl $i)) { $names[$i] } })
    if ($days.Count) { return $days -join ', ' }
    return "$Mask"
}

function Show-Schedule {
    Write-Head 'Расписание'
    $t = Get-ScheduledTask -TaskPath $TaskPath -TaskName $TaskName -ErrorAction SilentlyContinue
    if (-not $t) { Write-Info 'Не настроено'; return }
    $ti = $t | Get-ScheduledTaskInfo
    $word = switch ("$($t.State)") { 'Ready' { 'готово' } 'Running' { 'выполняется' } 'Disabled' { 'отключено' } 'Queued' { 'в очереди' } default { "$($t.State)" } }
    Write-Info "Задание: $TaskPath$TaskName ($word)"
    foreach ($tr in $t.Triggers) { Write-Info "Когда: $(Get-DayText $tr.DaysOfWeek) в $(([datetime]$tr.StartBoundary).ToString('HH:mm'))" }
    Write-Info "Следующий запуск: $(if ($ti.NextRunTime) { ([datetime]$ti.NextRunTime).ToString('dd.MM.yyyy HH:mm') } else { '?' })"
    $a = Get-AutoResult $ti
    Write-Info "Итог: $($a.Text)"
    if ($a.Reason) { Write-Info "Причина: $($a.Reason)" }
    if (Get-RetryText) { Write-Info "Будет $(Get-RetryText)" }
    if ($t.Settings.RunOnlyIfIdle) { Write-Info 'Условие: только когда ты не работаешь за ПК' }
    Write-Info "Журнал: $LogFile"
}

function Enable-Schedule {
    Write-Head 'Включить обновление по расписанию'
    $bad = Test-FolderSafe
    if ($bad.Count) {
        Write-Err "Папку или файл скрипта могут изменить не только администраторы: $($bad -join ', ')"
        Write-Info 'Задание запускается с правами администратора, поэтому подмена файла = захват прав.'
        Write-Info 'Скрипт должен лежать в C:\Program Files\VPN-tools\. Уже там - исправь права: README, «Установка».'
        if (-not (Confirm-Action 'Всё равно создать задание (не рекомендуется)?')) { return }
    }
    $who = Get-OtherUserText
    if ($who) { Write-Err "Само обновляться не будет: $who Списки обновляй вручную: 5-1-y."; return }
    $days = @{ '1' = 'Monday'; '2' = 'Tuesday'; '3' = 'Wednesday'; '4' = 'Thursday'; '5' = 'Friday'; '6' = 'Saturday'; '7' = 'Sunday' }
    $day = Pop-Line Choice; $time = (Pop-Line Extra) -replace '\.', ':'       # 5-2-7-23:00-y
    while ($true) {
        if ($day) { $d = $day; $day = ''; Write-Host "  День недели: $d   <- ответ из меню" } else { $d = "$(Read-Host '  День недели (1 - пн ... 7 - вс, Enter - отмена)')".Trim() }
        if (-not $d) { return }
        if ($days.ContainsKey($d)) { break }
        Write-Err 'Неверный день: нужна цифра от 1 до 7'
    }
    $at = [datetime]::MinValue
    while ($true) {
        if ($time) { $tm = $time; $time = ''; Write-Host "  Время: $tm   <- ответ из меню" } else { $tm = "$(Read-Host '  Время (например 9:30, Enter - отмена)')".Trim() }
        if (-not $tm) { return }
        if ([datetime]::TryParseExact($tm, [string[]]@('H:mm', 'HH:mm'), [cultureinfo]::InvariantCulture, 'None', [ref]$at)) { break }
        Write-Err 'Неверное время: часы и минуты через двоеточие'
    }
    $idle = Confirm-Apply 'Запускать, только когда ты не работаешь за ПК? (чтобы пауза в интернете не попала на звонок)'
    $action = New-ScheduledTaskAction -Execute $PsExe -Argument "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$PSCommandPath`" -Auto"
    $trigger = New-ScheduledTaskTrigger -Weekly -DaysOfWeek $days[$d] -At $at
    $principalTask = New-ScheduledTaskPrincipal -UserId ([Security.Principal.WindowsIdentity]::GetCurrent().Name) -LogonType Interactive -RunLevel Highest
    $sp = @{ StartWhenAvailable = $true; ExecutionTimeLimit = (New-TimeSpan -Minutes 30); RunOnlyIfNetworkAvailable = $true
             DontStopOnIdleEnd = $true; DontStopIfGoingOnBatteries = $true; AllowStartIfOnBatteries = $true }        # не обрывать на середине: двинули мышь, отключили питание
    if ($idle) { $sp.RunOnlyIfIdle = $true; $sp.IdleDuration = (New-TimeSpan -Minutes 10); $sp.IdleWaitTimeout = (New-TimeSpan -Hours 4) }
    $settings = New-ScheduledTaskSettingsSet @sp
    try {
        Register-ScheduledTask -TaskPath $TaskPath -TaskName $TaskName -Action $action -Trigger $trigger -Principal $principalTask -Settings $settings -Force -ErrorAction Stop | Out-Null
        Write-Ok 'Задание создано (запуск от твоей учётки с наивысшими правами, только когда ты вошёл в систему)'
        Show-Schedule
    } catch { Write-ErrDetail "Не удалось создать задание" $_ }
}

# Задание, созданное прошлыми версиями: Windows не запускала его от батареи и обрывала, когда простой закончился, а программа была
# записана без полного пути
function Repair-Schedule {
    $t = Get-ScheduledTask -TaskPath $TaskPath -TaskName $TaskName -ErrorAction SilentlyContinue
    if (-not $t) { return }
    $x = $t.Settings; $a = @($t.Actions)[0]
    if ((-not $a -or "$($a.Execute)" -eq $PsExe) -and -not $x.DisallowStartIfOnBatteries -and -not $x.StopIfGoingOnBatteries -and -not $x.IdleSettings.StopOnIdleEnd) { return }
    if ($a) { $a.Execute = $PsExe }
    $x.DisallowStartIfOnBatteries = $false
    $x.StopIfGoingOnBatteries = $false
    $x.IdleSettings.StopOnIdleEnd = $false
    $t | Set-ScheduledTask -ErrorAction Stop | Out-Null
    Write-Ok 'Задание автообновления исправлено'
}

function Disable-Schedule {
    $t = Get-ScheduledTask -TaskPath $TaskPath -TaskName $TaskName -ErrorAction SilentlyContinue
    if (-not $t) { Write-Warn 'Задания нет'; return }
    if (Confirm-Apply 'Удалить задание из Планировщика?') {
        Unregister-ScheduledTask -TaskPath $TaskPath -TaskName $TaskName -Confirm:$false
        Remove-AutoRetry
        Write-Ok 'Задание удалено'
    }
}

function Invoke-ScheduleNow {
    $t = Get-ScheduledTask -TaskPath $TaskPath -TaskName $TaskName -ErrorAction SilentlyContinue
    if (-not $t) { Write-Warn 'Задания нет. Настроить - 5-2'; return }
    Start-ScheduledTask -TaskPath $TaskPath -TaskName $TaskName
    $s = ''
    for ($i = 0; $i -lt 10; $i++) {
        $s = "$((Get-ScheduledTask -TaskPath $TaskPath -TaskName $TaskName -ErrorAction SilentlyContinue).State)"
        if ($s -eq 'Running') { break }
        Start-Sleep -Milliseconds 500
    }
    if ($s -eq 'Queued') {
        Write-Warn "Задание ждёт: $(if ($t.Settings.RunOnlyIfIdle) { 'оно запускается, только когда ты не работаешь за ПК' } else { 'Windows ещё не готова его запустить (сеть или питание)' })."
        Write-Info 'Обновить сейчас, не дожидаясь: 5-1-y. Убрать это условие: 5-2.'
        return
    }
    Write-Ok "$(if ($s -eq 'Running') { 'Обновление идёт' } else { 'Задание запущено' }). Чем кончилось, будет видно у пункта 5-2 и в журнале (7-4)."
}

# =====================================================================
#   ОСНОВНЫЕ ДЕЙСТВИЯ
# =====================================================================

# Обновить правила стоп-листа из файла и своих адресов (старые удаляются, только когда новые уже действуют)
function Update-StopRules {
    $hasSrc = (Test-Path $F.StopList) -or [bool](Get-ListUrl $F.StopUrl) -or @(Read-TextLines $F.StopIps).Count -or @(Read-TextLines $F.StopDomains).Count -or @((Get-SecretDomains).Stop).Count
    if (-not $hasSrc) {
        # источников нет совсем - значит, их убрали нарочно
        if (@(Get-GroupRules $StopGroup).Count) { [void](Remove-AllStopRules -NoPrompt) }
        Write-Info 'Стоп-лист пуст (нет ни ссылки, ни своих адресов) - пропускаю'
        return
    }
    if (-not (Test-Path $F.StopNames) -and (Get-IplistUrl (Get-ListUrl $F.StopUrl) 'domains') -and -not (Test-StopOnly)) { Save-StopNames (Get-ListUrl $F.StopUrl) }
    Write-SecretGap 'Stop'
    if (Install-StopRules) {
        Confirm-AdapterTask; Confirm-FirewallReal
        if (@(Get-GroupRules $StopGroup | Where-Object { "$($_.Enabled)" -eq 'True' }).Count) { try { Update-StopNames } catch { Write-ErrDetail 'Имена сайтов стоп-листа' $_ } }
        try { Sync-Wsl } catch { Write-ErrDetail 'Защита внутри WSL' $_ }
    }
    elseif ($Auto) { Add-AutoProblem 'error' 'стоп-лист не обновлён'; Send-Notify 'Стоп-лист не обновлён' 'Новые правила не созданы. Прежние, если были, действуют. См. журнал.' }
}

# 5-1 «Обновить сейчас» (-Download), импорт конфига (без скачивания); так же работает автообновление
function Invoke-ApplyChanges ([switch]$Download) {
    if ($Download) { Write-Head 'Обновление списков из интернета' } else { Write-Head 'Применение изменений' }
    $so = Test-StopOnly
    if ($Auto -and -not $so -and -not (Test-TunnelAlive)) {
        Write-Warn 'VPN выключен - автообновление пропущено: применение включило бы его без спроса'
        Add-AutoProblem 'skip' 'VPN не был подключён'
        if (-not $Retry) { Send-Notify 'Списки не обновлены' 'Во время автообновления VPN не был подключён. Скрипт повторит через час.' }
        return
    }
    if (-not $so) { Confirm-StopAmneziaVpn }
    if (-not $Download) {
        if (-not $so) { Save-MissingList $F.TunUrl $F.TunSource 'сайты через VPN' }
        Save-MissingList $F.StopUrl $F.StopList 'сайты только через VPN'
    }
    if ($Download) {
        $pairs = @(, @($F.StopUrl, $F.StopList, 'сайты только через VPN'))
        if (-not $so) { $pairs = @(, @($F.TunUrl, $F.TunSource, 'сайты через VPN')) + $pairs }
        foreach ($pair in $pairs) {
            $url = if (Test-Path $pair[0]) { (Get-Content $pair[0] -Raw -Encoding UTF8).Trim() } else { '' }
            if (-not $url) { Write-Info "Ссылка для «$($pair[2])» не задана - пропускаю"; continue }
            Write-Info "Скачиваю список: $($pair[2])"
            $script:ListKept = $false
            if (-not (Save-ListFromUrl $url $pair[1]) -and -not $script:ListKept) {
                Write-Warn "Список «$($pair[2])» не скачался - использую прежний файл"
                Add-AutoProblem 'error' "список «$($pair[2])» не скачался"
                if ($Auto) { Send-Notify 'Список не скачался' "$($pair[2]): см. журнал" }
            }
        }
    }
    if ($so) { }
    elseif (Test-Path $F.Base) {
        Update-TunnelList
        if ($script:TunDeclined) {
            Write-Warn "Отменено: ни VPN, ни стоп-лист не менялись.$(if ($Download) { ' Скачанные списки сохранены.' }) Применить позже: 2-9."
            return
        }
    }
    else { Write-Warn 'Нет конфига подключения - туннель пропущен (4-1 - файл подключения)'; Add-AutoProblem 'error' 'нет конфига подключения' }
    Write-Head 'Сайты только через VPN (стоп-лист)'
    Update-StopRules
}

function Get-ListUrl ([string]$UrlFile) {
    if (Test-Path $UrlFile) { return (Get-Content $UrlFile -Raw -Encoding UTF8).Trim() }
    return ''
}

# Ссылка задана, а список ещё ни разу не скачивался - скачать
function Save-MissingList ([string]$UrlFile, [string]$ListFile, [string]$Label) {
    if (Test-Path $ListFile) { return }
    $url = Get-ListUrl $UrlFile
    if ($url) { Write-Info "Список «$Label» ещё не скачивался - скачиваю"; [void](Save-ListFromUrl $url $ListFile) }
}

# 2-9: включить все правки. VPN перезапускается, только если изменились его адреса
function Invoke-ApplyLists {
    if (Test-StopOnly) { Invoke-ApplyStop; return }
    if ((Test-Path $F.Base) -and (Test-Path $F.Current) -and -not (Test-TunnelRunning) -and -not (Test-BasePending) -and -not (Get-RepeatReason 'Tun')) {
        Write-Info 'VPN выключен, и его список не менялся: применяю только защиту, VPN не включаю.'
        Invoke-ApplyStop
        return
    }
    Invoke-ApplyChanges
}

# Собрать туннель-лист из файлов и перезапустить VPN
function Invoke-ApplyTunnel {
    Confirm-StopAmneziaVpn
    Save-MissingList $F.TunUrl $F.TunSource 'сайты через VPN'
    Update-TunnelList
}

# Пересоздать правила стоп-листа; VPN перезапускается, только если появились адреса, которых нет в туннеле
function Invoke-ApplyStop {
    Write-Head 'Сайты только через VPN: применение'
    Save-MissingList $F.StopUrl $F.StopList 'сайты только через VPN'
    $script:StopApplied = $null
    Update-StopRules
    Sync-TunnelWithStop
}

# 7-8: поменять местами текущие и прошлые скачанные списки и применить
function Restore-PreviousLists {
    Write-Head 'Вернуть списки, скачанные в прошлый раз'
    $so = Test-StopOnly
    $pairs = @(, @($F.StopList, 'Сайты только через VPN'))
    if (-not $so) { $pairs = @(, @($F.TunSource, 'Сайты через VPN')) + $pairs }
    $any = $false
    foreach ($p in $pairs) {
        $bak = "$($p[0]).bak"
        if (Test-Path $bak) {
            $any = $true
            $cur = if (Test-Path $p[0]) { (Get-Item $p[0]).LastWriteTime.ToString('yyyy-MM-dd HH:mm') } else { 'нет' }
            Write-Info ("{0}: сейчас список от {1}, вернётся список от {2}" -f $p[1], $cur, (Get-Item $bak).LastWriteTime.ToString('yyyy-MM-dd HH:mm'))
        } else { Write-Info "$($p[1]): прошлого списка нет" }
    }
    if (-not $any) { Write-Warn 'Возвращать нечего: прошлый список появляется после второго скачивания'; return }
    Write-Info "Свои домены и IP не меняются$(if (-not $so) { ', IP сервера берётся свежий' }). Повторный возврат вернёт нынешние списки."
    if (-not (Confirm-Apply "Вернуть и применить?$(if (-not $so) { ' VPN перезапустится на 10-60 с' })")) { return }
    foreach ($p in $pairs) {
        $bak = "$($p[0]).bak"
        if (-not (Test-Path $bak)) { continue }
        if (Test-Path $p[0]) {
            Move-Item $p[0] "$($p[0]).swap" -Force
            Move-Item $bak $p[0] -Force
            Move-Item "$($p[0]).swap" $bak -Force
        } else { Move-Item $bak $p[0] -Force }
        Write-Ok "$($p[1]): возвращён прошлый список"
    }
    if (-not $so -and (Test-Path $F.Base)) { Update-TunnelList -NoPrompt }
    Write-Head 'Сайты только через VPN (стоп-лист)'
    Update-StopRules
}

function Get-ListDateText ([string]$ListFile) {
    if (Test-Path $ListFile) { return 'скачан ' + (Get-Item $ListFile).LastWriteTime.ToString('dd.MM HH:mm') }
    return 'не скачан'
}

function Show-OwnEntries ([string]$Label, [string]$Path) {
    $e = @(Read-TextLines $Path)
    if ($e.Count -eq 0) { Write-Info "${Label}: нет"; return }
    $shown = @($e | Select-Object -First 30) -join ', '
    Write-Info "${Label} ($($e.Count)): $shown$(if ($e.Count -gt 30) { ', ...' })"
}

# В конце «Показать»: поменять ссылку на готовый список
function Edit-ListUrl ([string]$UrlFile, [string]$ListFile) {
    Write-Host ''
    Write-Head 'Сменить ссылку iplist.opencck.org'
    $side = if ($UrlFile -eq $F.StopUrl) { 'Stop' } else { 'Tun' }
    Show-IplistHint -Stop:($side -eq 'Stop')
    $have = [bool](Get-ListUrl $UrlFile) -or (Test-Path $ListFile)
    $new = Read-ListLink "  $(if ($have) { 'Вставь новую ссылку. Enter - оставить как есть, 0 - убрать ссылку и скачанный список' } else { 'Вставь ссылку или Enter - пропустить' })" -Zero:$have
    if (-not $new) { return }
    if ($new -eq '0') {
        if (-not (Confirm-Action "Убрать ссылку и скачанный список? $(if ($side -eq 'Stop') { 'В стоп-листе' } else { 'Через VPN' }) останутся только свои домены и IP")) { return }
        foreach ($p in @($UrlFile, $ListFile) + $(if ($side -eq 'Stop') { $F.StopNames })) { if (Test-Path $p) { Remove-Item $p -Force } }
        Write-Ok 'Ссылка и скачанный список убраны'
        Invoke-AfterEdit $side -Changed
        return
    }
    [System.IO.File]::WriteAllText($UrlFile, $new, $Utf8NoBom)
    Write-Ok 'Ссылка сохранена'
    if (Confirm-Action 'Скачать список сейчас?') {
        if (Save-ListFromUrl $new $ListFile) { Invoke-AfterEdit $side -Changed }
    } else { Write-Info "Список пока прежний. Скачать и применить: 5-1-y" }
}

# 2-3-1
function Show-TunnelInfo {
    Write-Head 'Сайты через VPN: что сейчас'
    $st = Get-State
    if ($st.TunnelCount) { Write-Ok "Подсетей в VPN: $($st.TunnelCount), применено $($st.TunnelUpdated)" } else { Write-Warn 'Список ещё не применялся - 2-9' }
    $u = Get-ListUrl $F.TunUrl
    Write-Info "Ссылка на готовый список: $(if ($u) { $u } else { 'нет' })"
    Write-Info "Скачанный список: $(if (Test-Path $F.TunSource) { (Get-Item $F.TunSource).LastWriteTime.ToString('yyyy-MM-dd HH:mm') } else { 'нет' })$(if (Test-Path "$($F.TunSource).bak") { ', прошлый тоже есть (7-8)' })"
    Show-OwnEntries 'Свои домены (файл)' $F.MyDomains
    Show-OwnEntries 'Свои IP (файл)' $F.MyIps
    Write-Info "Всегда в VPN: DNS-серверы $((@($DnsMain) + @(@($NameDns) + @($Resolvers) | ForEach-Object { $_.Ip }) | Select-Object -Unique) -join ', ') и $($TunnelExtraHosts -join ', ')"
    Write-Info "Всегда напрямую: запасной DNS $($DnsReserve -join ', ')"
    Write-Info "Системный DNS для своих доменов: $(Get-SystemDnsText) (4-7-2)"
    if (Test-Path $F.Base) { Write-Info "Сервер: $(Hide-Host (Read-AwgConf $F.Base).EpHost) -> $($st.EndpointIp)" }
    if (Test-TunnelRunning) { Write-Info "Маршрутов через туннель сейчас: $(Get-TunnelRouteCount)" }
    Edit-ListUrl $F.TunUrl $F.TunSource
}

# 2-3-2
function Show-StopInfo {
    [void](Show-StopRules)
    $st = Get-State
    if ($st.StopUpdated) { Write-Info "Записей (адресов и диапазонов): $($st.StopCount), применено $($st.StopUpdated)" }
    $u = Get-ListUrl $F.StopUrl
    Write-Info "Ссылка на готовый список: $(if ($u) { $u } else { 'нет' })"
    Write-Info "Скачанный список: $(if (Test-Path $F.StopList) { (Get-Item $F.StopList).LastWriteTime.ToString('yyyy-MM-dd HH:mm') } else { 'нет' })$(if (Test-Path "$($F.StopList).bak") { ', прошлый тоже есть (7-8)' })"
    Show-OwnEntries 'Свои домены (файл)' $F.StopDomains
    Show-OwnEntries 'Свои IP (файл)' $F.StopIps
    Show-OwnEntries 'Исключения (не блокировать)' $F.StopExclude
    if (-not (Test-StopOnly)) {
        $n = Get-StopNames; $on = @(Get-NameRules).Count
        Write-Info "Имена сайтов: $(if ($on) { "$($st.NamesCount), без VPN не находятся$(if ($st.NamesReal -eq 'ok') { ' (проверено)' })" } else { 'не закрыты, закрыты только адреса' })"
        if ($n.Names.Count) { Write-Info "    $(@($n.Names | Select-Object -First 30) -join ', ')$(if ($n.Names.Count -gt 30) { ", ... всего $($n.Names.Count)" })" }
    }
    Write-Info "Системный DNS для своих доменов: $(Get-SystemDnsText) (4-7-2)"
    Edit-ListUrl $F.StopUrl $F.StopList
}

# 2-4-1, 2-4-2: домены в зашифрованном списке. Всё выводится только на экран (Write-Host), в журнал - ничего.
function Edit-SecretDomains ([string]$Kind) {
    Write-Head "$(if ($Kind -eq 'Tunnel') { 'Сайты через VPN' } else { 'Сайты только через VPN' }): домены в зашифрованном списке"
    Write-Info 'Хранятся зашифрованными для твоей учётной записи Windows (data\secure\domains.dat), в обычные файлы'
    Write-Info 'и журнал не пишутся. IP узнаются при каждом применении и смешиваются с остальными адресами.'
    $changed = $false; $only = $null
    while ($true) {
        $all = Get-SecretDomains
        if ($all.Broken) {
            Write-Err $SecretBrokenText
            Write-Info 'Добавлять в него нельзя: прежние домены пропали бы. Открой VPN-tools из той учётной записи, где список делали.'
            if (-not (Confirm-Action 'Начать список заново? Старый файл останется рядом (domains.dat.old)')) { return }
            Move-Item $F.Secret "$($F.Secret).old" -Force
            Write-Ok 'Старый список отложен, новый пуст'
            $changed = $true
            continue
        }
        $list = @($all.$Kind)
        $cache = Get-DnsCache
        Write-Host ''
        if ($list.Count -eq 0) { Write-Info 'Список пуст' }
        for ($i = 0; $i -lt $list.Count; $i++) {
            if ($null -ne $only -and $only -notcontains $i) { continue }
            $c = $cache[(ConvertTo-HostName $list[$i])]
            $info = if ($c) { "$(@($c.Ips).Count) адр., найдены $($c.Date)" } else { 'адреса ещё не найдены' }
            Write-Host ('  {0,3}) {1}   [{2}]' -f ($i + 1), $list[$i], $info)
        }
        if ($null -ne $only) { Write-Info "Подошло: $($only.Count) из $($list.Count). Enter - весь список." }
        Write-Info 'Домен или ссылка - добавить (можно несколько через пробел или запятую).  -N - удалить номер N.  Часть имени без точки -'
        Write-Info 'найти.  Enter - готово.'
        $a = (Read-Host '  Ввод').Trim()
        if (-not $a) { if ($null -ne $only) { $only = $null; continue }; break }
        if ($a -match '^[^\s.,;/:]{2,}$' -and $a -notmatch '^-?\d+$') {
            $hit = @(Find-ByPart $list $a)
            if ($hit.Count) { $only = $hit } else { Write-Host "  [X]  В списке нет имён с «$a»" -ForegroundColor Red }
            continue
        }
        $only = $null
        if ($a -match '^-(\d+)$') {
            $k = [int]$Matches[1]
            if ($k -lt 1 -or $k -gt $list.Count) { Write-Host '  [X]  Нет такого номера' -ForegroundColor Red; continue }
            $gone = $list[$k - 1]
            $all.$Kind = @($list | Where-Object { $_ -ne $gone })
            $other = if ($Kind -eq 'Tunnel') { @($all.Stop) } else { @($all.Tunnel) }
            if ($other -notcontains $gone) { [void]$cache.Remove((ConvertTo-HostName $gone)); Save-DnsCache $cache }
            Save-SecretDomains $all
            Write-Host "  [OK] Удалено: $gone" -ForegroundColor Green
            $changed = $true
            continue
        }
        $tr = @(Get-TunnelResolvers)
        $sys = Test-SystemDnsAllowed
        foreach ($tok in ($a -split '[,;\s]+' | Where-Object { $_ })) {
            if ($tok -match '^\d{1,3}(\.\d{1,3}){3}(/\d{1,2})?$') {
                Write-Host "  [X]  $tok - это IP-адрес, а не домен. Добавь его в «Мои IP» ($(if ($Kind -eq 'Tunnel') { '2-5-3' } else { '2-5-4' }))." -ForegroundColor Red; continue
            }
            $d = ConvertTo-HostName $tok
            if ($d -notmatch '^([a-z0-9-]+\.)+[a-z0-9-]{2,}$') { Write-Host "  [X]  Не похоже на домен: $tok" -ForegroundColor Red; continue }
            if ($list -contains $d) { Write-Host "       $d - уже есть"; continue }
            $ips = if ($sys -or $tr.Count) { @((Resolve-Many @($d) $tr -UseSystem:$sys).Ips[$d]) } else { @() }
            if ($ips.Count) {
                Set-DnsCacheEntry $cache $d $ips
                Write-Host "  [OK] $d : $($ips -join ', ')" -ForegroundColor Green
            } else {
                Write-Host "  [!]  $d : IP пока не узнать (VPN выключен или домен не отвечает) - добавлю, адреса найдутся при применении" -ForegroundColor Yellow
            }
            $list += $d
            $changed = $true
        }
        $all.$Kind = $list
        Save-SecretDomains $all
        Save-DnsCache $cache
        if ($sys) { Clear-DnsClientCache }
    }
    if (@($all.$Kind).Count -or $changed) { Invoke-ClearOffer }
    if ($changed) { Invoke-AfterEdit $(if ($Kind -eq 'Tunnel') { 'Tun' } else { 'Stop' }) -Changed }
}

# 4-7: два вопроса про DNS роутера
function Set-RouterMenu {
    Write-Head 'DNS роутера'
    Write-Info "1 - шифрует ли роутер DNS для этого ПК. Сейчас: $(Get-RouterDnsText)"
    Write-Info "2 - узнавать ли адреса своих сайтов ещё и у роутера или провайдера. Сейчас: $(Get-SystemDnsText)"
    $a = Read-LineChoice (Pop-Line Choice) '  Что изменить (1/2, Enter - ничего)' ([ordered]@{ '^1$' = '1'; '^2$' = '2' }) 'Нужна цифра 1 или 2.'
    if ($a -eq '1') { Set-RouterDns } elseif ($a) { Set-SystemDnsMode }
}

# 4-7-2
function Set-SystemDnsMode {
    Write-Head 'Системный DNS для своих доменов'
    Write-Info 'IP своих доменов скрипт узнаёт через DNS-серверы в туннеле (Quad9, Cloudflare, Google, AdGuard, Control D)'
    Write-Info 'и, по этой настройке, ещё через системный DNS (роутер или провайдер). Если системный DNS не шифруется,'
    Write-Info 'провайдер увидит запросы ко всем твоим доменам разом, одной пачкой.'
    Write-Info 'Если роутер сам шифрует DNS и что-то переадресует (AdGuard, DNS rewrite) - системный DNS как раз нужен:'
    Write-Info 'браузер подключается к тем адресам, которые даёт роутер.'
    Write-Info '  A - авто: только если DNS шифруется (4-2 или роутер, 4-7-1);'
    Write-Info '  Y - да: роутер шифрует DNS (или ты согласен, что запросы видны);'
    Write-Info '  N - нет: только DNS через VPN; при выключенном VPN берутся адреса с прошлого раза.'
    Write-Info "Сейчас: $(Get-SystemDnsText)"
    $v = Read-LineChoice (Pop-Line Extra) '  Выбор (A/Y/N, Enter - не менять)' ([ordered]@{ '^[aаф]$' = 'auto'; '^(y|н|д|да)$' = 'yes'; '^(n|т|нет)$' = 'no' }) 'Нужна буква A, Y или N.'
    if (-not $v) { return }
    Set-SettingValue 'SystemDns' $v
    Write-Ok "Системный DNS для своих доменов: $(Get-SystemDnsText)"
}

# 4-8
function Set-WorkMode {
    Write-Head 'Режим работы'
    Write-Info '1 - VPN + стоп-лист: скрипт управляет туннелем AmneziaWG (сайты через VPN), стоп-листом и DNS.'
    Write-Info '2 - только стоп-лист: VPN скриптом не управляется - он может быть любой (со своим адаптером) или никакого.'
    Write-Info '    Скрываются пункты про VPN, туннель и AmneziaVPN; автообновление обновляет только стоп-лист и'
    Write-Info '    работает без VPN. IP сервера другого VPN впиши в исключения (2-6), иначе тот VPN может не подключиться.'
    Write-Info "Сейчас: $(Get-ModeText)"
    $a = Read-LineChoice (Pop-Line Choice) '  Выбор (1/2, Enter - не менять)' ([ordered]@{ '^1$' = '1'; '^2$' = '2' }) 'Нужна цифра 1 или 2.'
    if (-not $a) { return }
    if ($a -eq '1') { Set-SettingValue 'Mode' 'vpn' }
    else {
        if (Test-TunnelRunning) {
            Write-Warn 'Туннель VPN-tools сейчас запущен'
            if (Confirm-Action 'Выключить его?') { [void](Remove-Tunnel); Clear-DnsClientCache; Write-Ok 'VPN-tools: туннель выключен' }
        } elseif (Get-TunnelService) { [void](Remove-Tunnel) }
        Set-SettingValue 'Mode' 'stoponly'
        if ((Get-DnsVariant) -ne 1) { Write-Info 'DNS остаётся шифрованным, но теперь идёт напрямую или через твой VPN. Вернуть DNS из настроек Windows: 4-2-1.' }
        if (@(Get-NameRules).Count) { Remove-StopNames 'off'; Write-Info 'Имена сайтов стоп-листа больше не закрываются: для этого нужен VPN под управлением скрипта. Адреса закрыты.' }
    }
    Write-Ok "Режим: $(Get-ModeText)"
    try { Confirm-TunnelTask; Confirm-WatchTask } catch { Write-ErrDetail 'Задание Планировщика' $_ }
}

# =====================================================================
#   МОИ САЙТЫ (2-1, 2-2)
# =====================================================================
# Один и тот же сайт, записанный по-разному: ссылка и домен, адрес и диапазон
function Get-SiteKey ([string]$Text) { if ((Get-EntryFamily $Text) -or $Text -match '^[\d.]+-[\d.]+$') { return (Get-EntryKey $Text) } else { return (ConvertTo-HostName $Text) } }
# Что ввёл человек -> домен или адрес. Why - почему не годится
function ConvertTo-SiteEntry ([string]$Text) {
    $r = [pscustomobject]@{ Name = ''; Ip = $false; Why = '' }
    $t = "$Text".Trim().Trim('"', "'", '«', '»')
    $fam = Get-EntryFamily $t
    if ($fam -eq 'v4' -or $t -match '^\d{1,3}(\.\d{1,3}){3}-\d{1,3}(\.\d{1,3}){3}$') {
        $r.Name = $t; $r.Ip = $true
        $why = Get-UnsafeReason $t 'v4'
        if ($why -and $why -ne 'wide') { $r.Why = $why }
        return $r
    }
    if ($fam) { $r.Why = 'это IPv6, а VPN его не передаёт'; return $r }
    $r.Name = ConvertTo-HostName $t
    if ($r.Name -notmatch '^([a-z0-9_-]+\.)+[a-z0-9-]{2,}$' -or $r.Name -match '^[\d.]+$') { $r.Why = 'не похоже на домен, ссылку или IP' }
    return $r
}
# Добавить строку в файл. $false - такая запись уже есть
function Add-FileEntry ([string]$Path, [string]$Entry) {
    $key = Get-SiteKey $Entry
    if (@(Read-TextLines $Path | Where-Object { (Get-SiteKey $_) -eq $key }).Count) { return $false }
    $t = if (Test-Path $Path) { [System.IO.File]::ReadAllText($Path) } else { '' }
    if ($t -and -not $t.EndsWith("`n")) { $t += "`r`n" }
    [System.IO.File]::WriteAllText($Path, "$t$Entry`r`n", $Utf8NoBom)
    return $true
}
# Убрать запись из файла: комментарии и остальные записи остаются. $false - её там не было
function Remove-FileEntry ([string]$Path, [string]$Entry) {
    if (-not (Test-Path $Path)) { return $false }
    $key = Get-SiteKey $Entry
    $hit = $false
    $out = foreach ($line in @([System.IO.File]::ReadAllLines($Path))) {
        $note = if ($line -match '#.*$') { $Matches[0] } else { '' }
        $all = @(($line -replace '#.*$', '') -split '[,;\s]+' | Where-Object { $_ })
        $left = @($all | Where-Object { (Get-SiteKey $_) -ne $key })
        if ($left.Count -eq $all.Count) { $line; continue }
        $hit = $true
        if ($left.Count) { "$($left -join ', ')$(if ($note) { "   $note" })" }          # строка была только про этот сайт - уходит целиком
    }
    if ($hit) { [System.IO.File]::WriteAllText($Path, "$(@($out) -join "`r`n")`r`n", $Utf8NoBom) }
    return $hit
}
# Свои сайты из файлов. Сайт из обоих списков - «только через VPN»: такие адреса и так идут через VPN
function Get-OwnSites {
    $seen = @{}
    $out = foreach ($p in @(@($F.StopDomains, 'Stop'), @($F.StopIps, 'Stop'), @($F.MyDomains, 'Tun'), @($F.MyIps, 'Tun'))) {
        if ($p[1] -eq 'Tun' -and (Test-StopOnly)) { continue }
        foreach ($e in @(Read-TextLines $p[0])) {
            $k = Get-SiteKey $e
            if ($seen[$k]) { continue }
            $seen[$k] = $true
            [pscustomobject]@{ Name = $e; Side = $p[1] }
        }
    }
    return @($out | Sort-Object @{ Expression = 'Side'; Descending = $true }, Name)
}
$SideText = @{ Tun = 'через VPN'; Stop = 'только через VPN' }
# Записать сайт в нужный список и убрать из другого. '' - убрать отовсюду. $true - что-то изменилось
function Set-SiteSide ([string]$Name, [string]$Side) {
    $ip = [bool]((Get-EntryFamily $Name) -or $Name -match '^[\d.]+-[\d.]+$')
    $files = if ($ip) { @{ Tun = $F.MyIps; Stop = $F.StopIps } } else { @{ Tun = $F.MyDomains; Stop = $F.StopDomains } }
    $done = $false
    foreach ($s in 'Tun', 'Stop') {
        if ($s -eq $Side) { if (Add-FileEntry $files[$s] $Name) { $done = $true } }
        elseif (Remove-FileEntry $files[$s] $Name) { $done = $true }
    }
    return $done
}

# Добавить домен в зашифрованный список. $false - уже есть
function Add-SecretDomain ([string]$Kind, [string]$Name) {
    $all = Get-SecretDomains
    if ($all.Broken) { throw $SecretBrokenText }
    if (@($all.$Kind) -contains $Name) { return $false }
    $all.$Kind = @($all.$Kind) + $Name
    Save-SecretDomains $all
    return $true
}

# 2-1
function Add-Site {
    $given = Pop-Line Choice; $way = Pop-Line Extra; $ans = Pop-Line Answer
    $so = Test-StopOnly
    Write-Head 'Добавить сайт'
    $list = @()
    while (-not $list.Count) {
        $t = if ($given) { $given } else { "$(Read-Host '  Сайт: домен, ссылка или IP; можно несколько через пробел (Enter - отмена)')".Trim() }
        if (-not $t) { return }
        $bad = $false
        $list = @(foreach ($x in @($t -split '[,;\s]+' | Where-Object { $_ })) {
            $e = ConvertTo-SiteEntry $x
            if ($e.Why) { Write-Host "  [X]  $x - $($e.Why)" -ForegroundColor Red; $bad = $true } else { $e }
        })
        if ($bad) { $list = @(); if ($given) { return } }
    }
    $names = @($list | ForEach-Object { $_.Name } | Select-Object -Unique)
    $ip = [bool]@($list | Where-Object { $_.Ip }).Count
    Write-Host "  Как открывать $($names -join ', ')?"
    $map = [ordered]@{}
    if (-not $so) { Write-Host '    1) через VPN; когда VPN выключен - напрямую'; $map['^1$'] = '1' }
    Write-Host '    2) только через VPN; когда VPN выключен - не открывать совсем'; $map['^2$'] = '2'
    if (-not $ip) {
        if (-not $so) { Write-Host '    3) как 1, но имя хранить зашифрованным'; $map['^3$'] = '3' }
        Write-Host '    4) как 2, но имя хранить зашифрованным'; $map['^4$'] = '4'
    }
    $w = Read-LineChoice $way "  Выбор ($((@($map.Keys) -replace '\D') -join '/'), Enter - отмена)" $map 'Нужна цифра из списка.'
    if (-not $w) { Write-Info 'Ничего не добавлено.'; return }
    $side = if ($w -in '1', '3') { 'Tun' } else { 'Stop' }
    $new = 0
    foreach ($n in $names) {
        if ($w -in '3', '4') {
            try { $ok = Add-SecretDomain $(if ($side -eq 'Tun') { 'Tunnel' } else { 'Stop' }) $n } catch { Write-Err "$($_.Exception.Message) Начать этот список заново - 2-4."; return }
            [void](Set-SiteSide $n '')                       # из обычных файлов имя уходит: иначе шифровать его незачем
            Write-Host "  [OK] $n - $(if ($ok) { "$($SideText[$side]), в зашифрованном списке" } else { 'уже есть в зашифрованном списке' })" -ForegroundColor Green
        } else {
            $ok = Set-SiteSide $n $side
            Write-Host "  [OK] $n - $(if ($ok) { $SideText[$side] } else { "уже есть, $($SideText[$side])" })" -ForegroundColor Green
        }
        if ($ok) { $new++ }
    }
    Write-Log 'INFO' "Добавлено сайтов: $new, $($SideText[$side])$(if ($w -in '3', '4') { ', в зашифрованный список' })"
    if ($new -and $w -in '3', '4') { Invoke-ClearOffer }
    $script:PreAnswer = $ans
    Invoke-AfterEdit $side -Changed:([bool]$new)
}

# 2-2
# Какие имена содержат то, что набрали: номера в списке, с нуля
function Find-ByPart ([string[]]$Names, [string]$Part) {
    $p = $Part.Trim().ToLowerInvariant()
    for ($i = 0; $i -lt $Names.Count; $i++) { if ("$($Names[$i])".ToLowerInvariant().Contains($p)) { $i } }
}
function Edit-Sites {
    $given = Pop-Line Choice; $way = Pop-Line Extra; $ans = Pop-Line Answer
    $so = Test-StopOnly
    Write-Head 'Мои сайты'
    $sides = @(); $only = $null                              # $only - номера, найденные по части имени
    while ($true) {
        $s = @(Get-OwnSites)
        Write-Host ''
        if (-not $s.Count) { Write-Info 'Своих сайтов пока нет. Добавить - 2-1.' }
        for ($i = 0; $i -lt $s.Count; $i++) { if ($null -ne $only -and $only -notcontains $i) { continue }; Write-Host ('  {0,3}) {1,-40} {2}' -f ($i + 1), $s[$i].Name, $SideText[$s[$i].Side]) }
        $sec = Get-SecretDomains
        $n = if ($so) { @($sec.Stop).Count } else { @($sec.Tunnel).Count + @($sec.Stop).Count }
        if ($null -ne $only) { Write-Info "Подошло: $($only.Count) из $($s.Count). Enter - весь список." }
        elseif ($n) { Write-Info "И ещё в зашифрованном списке: $n (2-4)" }
        if (-not $s.Count) { break }
        $a = if ($given) { $given } else { "$(Read-Host '  Номер или часть имени (Enter - готово)')".Trim() }
        if (-not $a) { if ($null -ne $only) { $only = $null; continue }; break }
        $k = 0
        $x = if ([int]::TryParse($a, [ref]$k)) { if ($k -ge 1 -and $k -le $s.Count) { $s[$k - 1] } } else { @($s | Where-Object { (Get-SiteKey $_.Name) -eq (Get-SiteKey $a) })[0] }
        if (-not $x -and $k -eq 0) {
            $hit = @(Find-ByPart @($s | ForEach-Object { $_.Name }) $a)
            if ($hit.Count -eq 1) { $x = $s[$hit[0]] } elseif ($hit.Count -and -not $given) { $only = $hit; continue }
        }
        if (-not $x) { Write-Host "  [X]  Нет такого: $a. Введи номер от 1 до $($s.Count), часть имени или Enter." -ForegroundColor Red; if ($given) { return }; continue }
        $only = $null
        $map = [ordered]@{}
        $txt = @()
        if (-not $so) { $map['^1$'] = '1'; $txt += '1 - через VPN' }
        $map['^2$'] = '2'; $map['^3$'] = '3'; $txt += '2 - только через VPN', '3 - убрать из списка'
        $w = Read-LineChoice $way "  $($x.Name): $($txt -join ', ') (Enter - не менять)" $map 'Нужна цифра из списка.'
        if ($w -eq '3') { if (Confirm-Action "Убрать $($x.Name)?") { [void](Set-SiteSide $x.Name ''); $sides += $x.Side; Write-Ok "Убран: $($x.Name)" } }
        elseif ($w) {
            $to = if ($w -eq '1') { 'Tun' } else { 'Stop' }
            if (Set-SiteSide $x.Name $to) { $sides += $x.Side, $to; Write-Ok "$($x.Name): $($SideText[$to])" } else { Write-Info "$($x.Name): и так $($SideText[$to])" }
        }
        if ($given) { break }
    }
    if (-not $sides.Count) { return }
    $script:PreAnswer = $ans
    Invoke-AfterEdit $(if ($sides -contains 'Tun' -and $sides -contains 'Stop') { 'Both' } else { $sides[0] }) -Changed
}

# 1 - через VPN, 2 - только через VPN. В режиме «только стоп-лист» спрашивать не о чем. '' - отмена
function Select-Side ([string]$Prompt) {
    $given = Pop-Line Choice
    if (Test-StopOnly) { return 'Stop' }
    Write-Host '    1) через VPN'
    Write-Host '    2) только через VPN'
    return (Read-LineChoice $given "  $Prompt (1/2, Enter - отмена)" ([ordered]@{ '^1$' = 'Tun'; '^2$' = 'Stop' }) 'Нужна цифра 1 или 2.')
}
# 2-3
function Show-ReadyList {
    Write-Head 'Готовые списки'
    switch (Select-Side 'Какой список') { 'Tun' { Show-TunnelInfo } 'Stop' { Show-StopInfo } }
}
# 2-4
function Edit-SecretList {
    Write-Head 'Зашифрованный список'
    switch (Select-Side 'Какие сайты') { 'Tun' { Edit-SecretDomains 'Tunnel' } 'Stop' { Edit-SecretDomains 'Stop' } }
}
# 2-5
function Edit-ListFile {
    Write-Head 'Мои сайты в Блокноте'
    $f4 = @(@('1', $F.MyDomains, 'домены через VPN'), @('2', $F.StopDomains, 'домены только через VPN'), @('3', $F.MyIps, 'IP через VPN'), @('4', $F.StopIps, 'IP только через VPN'))
    if (Test-StopOnly) { $f4 = @($f4[1], $f4[3]) }
    $map = [ordered]@{}
    foreach ($x in $f4) { Write-Host ('    {0}) {1,-26} записей: {2}' -f $x[0], $x[2], @(Read-TextLines $x[1]).Count); $map["^$($x[0])`$"] = $x[1] }
    $p = Read-LineChoice (Pop-Line Choice) "  Какой файл открыть ($(@($f4 | ForEach-Object { $_[0] }) -join '/'), Enter - отмена)" $map 'Нужна цифра из списка.'
    if ($p) { Edit-UserFile $p }
}
# Домены из зашифрованного списка не должны попасть в copy
function Invoke-ClearOffer {
    if (-not (Confirm-Action 'Очистить экран, чтобы эти имена не попали в copy?')) { return }
    Clear-Host; [void]$script:ScreenText.Clear()
    Write-Host '  [OK] Экран очищен' -ForegroundColor Green
}
# У скольких доменов из зашифрованного списка нет ни одного адреса. Имена не называются
function Get-SecretGap ([ValidateSet('Tunnel', 'Stop')][string]$Kind) {
    $names = @((Get-SecretDomains).$Kind | Where-Object { $_ })
    if (-not $names.Count) { return }
    $c = Get-DnsCache
    return [pscustomobject]@{ All = $names.Count; Empty = @($names | Where-Object { -not @($c[(ConvertTo-HostName $_)].Ips | Where-Object { $_ }).Count }).Count }
}
function Write-SecretGap ([string]$Kind) {
    $g = Get-SecretGap $Kind
    if (-not $g -or -not $g.Empty) { return }
    $t = "Зашифрованный список: сайтов $($g.All), из них без адресов $($g.Empty) - $(if ($Kind -eq 'Stop') { 'они не закрыты' } else { 'через VPN они не пойдут' })"
    Write-Warn "$t. Какие - видно в $(if ($Kind -eq 'Stop') { '2-4-2' } else { '2-4-1' })."
    Add-CheckNote "$t  ->  $(if ($Kind -eq 'Stop') { '2-4-2' } else { '2-4-1' }) (посмотреть, какие)"
}

# =====================================================================
#   ПОЛНАЯ ПРОВЕРКА
# =====================================================================
function Add-Issue ([string]$Text, [string]$Fix) {
    Write-Err $Text
    if ($Fix) { Write-Info "-> $Fix" }
    $script:CheckIssues.Add($(if ($Fix) { "$Text  ->  $Fix" } else { $Text }))
}
function Add-Note ([string]$Text, [string]$Fix) {
    Write-Warn $Text
    if ($Fix) { Write-Info "-> $Fix" }
    Add-CheckNote $(if ($Fix) { "$Text  ->  $Fix" } else { $Text })
}
# Замечание попадает в итог, только если идёт полная проверка
$script:CheckNotes = $null
function Add-CheckNote ([string]$Text) { if ($null -ne $script:CheckNotes) { $script:CheckNotes.Add($Text) } }

function Get-SourcesText ([string]$UrlFile, [string]$ListFile, [string]$DomFile, [string]$IpFile) {
    $u = if (Test-Path $UrlFile) { 'есть' } else { 'нет' }
    $l = if (Test-Path $ListFile) { 'скачан ' + (Get-Item $ListFile).LastWriteTime.ToString('yyyy-MM-dd HH:mm') } else { 'нет' }
    return "Источники: ссылка - $u, список - $l, свои домены - $(@(Read-TextLines $DomFile).Count), свои IP - $(@(Read-TextLines $IpFile).Count)"
}

# Шифрования в Windows нет: спросить один раз, шифрует ли роутер (ответ - в настройках, 4-7-1)
function Invoke-RouterDnsAdvice ($Resolver) {
    if (Get-PauseEnd 'DnsPause') { return }
    $q = Get-RouterQuestion
    if (-not $q.Need) { Add-Note "DNS не шифруется: $($q.Why)" 'провайдер видит, какие сайты ты открываешь'; return }
    if ((Get-RouterDns) -eq 'unknown' -and -not $script:PlanStep) {
        Write-Info 'Шифрует ли роутер DNS (DoH / DoT / DNSCrypt в его настройках), по проверке не видно - это знаешь ты.'
        Set-RouterDns -Ask
    }
    if ((Get-RouterDns) -eq 'yes') { Write-Info 'DNS шифрует роутер - по твоему ответу, скрипт это не проверял (поменять - 4-7-1)'; return }
    if ((Get-RouterDns) -eq 'unknown') { Add-Note 'Шифрует ли роутер DNS в этой сети, не сказано (сеть новая, или подключилась вторая - Wi-Fi)' '4-7-1-y, если шифрует; если нет - 4-2-3'; return }
    Add-Note 'DNS не шифруется: в Windows не настроено, а про роутер нет ответа «да» - провайдер видит, какие сайты ты открываешь' '4-2-3 (шифрованный через VPN), шифрование на адаптере, или DoH на роутере (потом 4-7-1 = да)'
}

# Совет: роутер шифрует DNS (4-7-2 = да), а в Windows включён свой шифрованный DNS
function Invoke-EncryptedDnsAdvice {
    Write-Host ''
    Write-Info 'Ты указал, что роутер шифрует DNS (4-7-1 или 4-7-2 = да), а в Windows тоже включён шифрованный DNS (4-2).'
    Write-Info 'Тогда этот ПК ходит мимо роутера: сам спрашивает DNS-серверы из 4-3.'
    Write-Info '                                    Только роутер          Шифрованный DNS в Windows'
    Write-Info '  Фильтрация и переадресации роутера   есть                   нет'
    Write-Info '  Локальные имена (NAS, роутер)         есть                   нет'
    Write-Info '  Защита DNS вне дома                   нет                    есть'
    Write-Info '  DNS без VPN                           работает               работает, если сеть пропускает DoH'
    if ($script:PlanStep) { Add-CheckNote 'DNS роутера и шифрованный DNS в Windows включены вместе  ->  вернуть DNS роутера: 4-2-1'; return }
    if (Confirm-Action 'Вернуть DNS роутера (то же, что 4-2-1)?') { Restore-Dns -NoPrompt }
}

# Браузеры со своим шифрованным DNS: таблицу имён Windows они могут обходить, и тогда сайт стоп-листа закрыт только по адресам
function Get-BrowserDns {
    $found = @()
    if (-not $env:LOCALAPPDATA -or -not $env:APPDATA) { return $found }
    foreach ($b in @(@('Chrome', 'Google\Chrome'), @('Edge', 'Microsoft\Edge'), @('Яндекс Браузер', 'Yandex\YandexBrowser'), @('Brave', 'BraveSoftware\Brave-Browser'))) {
        $p = Join-Path $env:LOCALAPPDATA "$($b[1])\User Data\Local State"
        if (-not (Test-Path -LiteralPath $p)) { continue }
        try { if ([System.IO.File]::ReadAllText($p) -match '"dns_over_https"\s*:\s*\{[^{}]*"mode"\s*:\s*"secure"') { $found += $b[0] } } catch { Write-Log 'DETAIL' "$($b[0]): $($_.Exception.Message)" }
    }
    foreach ($p in @(Get-ChildItem -Path (Join-Path $env:APPDATA 'Mozilla\Firefox\Profiles') -Filter 'prefs.js' -Recurse -Depth 1 -File -ErrorAction SilentlyContinue)) {
        try { if ([System.IO.File]::ReadAllText($p.FullName) -match 'user_pref\("network\.trr\.mode",\s*[23]\)') { $found += 'Firefox'; break } } catch { Write-Log 'DETAIL' "Firefox: $($_.Exception.Message)" }
    }
    return $found
}
# Фоновые задания: сработали ли в прошлый раз
function Test-BackgroundTasks {
    $bad = @(); $n = 0
    foreach ($tn in @($AdapterTaskName, $TunnelTaskName, $WatchTaskName, $PauseTaskName)) {
        $t = Get-ScheduledTask -TaskPath $TaskPath -TaskName $tn -ErrorAction SilentlyContinue
        if (-not $t) { continue }
        $n++
        $c = ($t | Get-ScheduledTaskInfo -ErrorAction SilentlyContinue).LastTaskResult
        if ($null -ne $c -and $c -notin 0, 267009, 267011, 267014) { $bad += "«$tn» (код $c)" }      # идёт, ещё не запускалось, остановлено
    }
    if ($bad.Count) { Add-Note "Фоновые задания кончились ошибкой: $($bad -join ', ')" '7-4 (журнал): причина там' }
    elseif ($n) { Write-Ok "Фоновые задания: $n, ошибок нет" }
}

# Системы внутри Windows, которых правила брандмауэра могут не касаться: WSL и виртуальные машины Hyper-V. Пусто - нет
function Get-GuestText {
    $g = @()
    if (@(Get-ChildItem 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Lxss' -ErrorAction SilentlyContinue).Count) { $g += 'WSL' }
    # у запущенной WSL тоже есть процесс vmwp: это не отдельная виртуальная машина
    $vm = @(Get-Process -Name 'vmwp' -ErrorAction SilentlyContinue).Count
    if ($g.Count -and $vm -and @(Get-Process -Name 'vmmemWSL', 'vmmem' -ErrorAction SilentlyContinue).Count) { $vm-- }
    if ($vm -gt 0) { $g += 'запущенные виртуальные машины (Hyper-V, «песочница»)' }
    return ($g -join ' и ')
}
# Выполнить строку sh внутри WSL и вернуть её вывод. Строка передаётся через ввод: кавычки в аргументах Windows портит
function Invoke-Wsl ([string]$Script, [int]$Sec = 25) {
    $exe = Join-Path $env:WINDIR 'System32\wsl.exe'
    if (-not (Test-Path $exe)) { return '' }
    $si = New-Object System.Diagnostics.ProcessStartInfo
    $si.FileName = $exe; $si.Arguments = '--exec sh'
    $si.UseShellExecute = $false; $si.CreateNoWindow = $true
    $si.RedirectStandardInput = $true; $si.RedirectStandardOutput = $true; $si.RedirectStandardError = $true
    $p = [System.Diagnostics.Process]::Start($si)
    try {
        $out = $p.StandardOutput.ReadToEndAsync()
        [void]$p.StandardError.ReadToEndAsync()
        $p.StandardInput.Write("`n$Script #`n"); $p.StandardInput.Close()          # первая строка пустая: перед ней .NET может вставить метку кодировки
        if (-not $p.WaitForExit($Sec * 1000)) { $p.Kill(); return '' }
        if ($out.Wait(2000)) { return ($out.Result -replace "`0") }
        return ''
    } finally { $p.Dispose() }
}
# Открывается ли адрес изнутри WSL: open, shut; пусто - узнать нечем
function Test-WslTcp ([string]$Ip) {
    $o = Invoke-Wsl "if command -v bash >/dev/null; then timeout 4 bash -c 'exec 3<>/dev/tcp/$Ip/443' 2>/dev/null; echo rc=`$?; elif command -v nc >/dev/null; then nc -z -w 4 $Ip 443; echo rc=`$?; else echo rc=x; fi"
    if ("$o" -match 'rc=(\d+)') { if ($Matches[1] -eq '0') { return 'open' } else { return 'shut' } }
    return ''
}
# ---- правила внутри WSL (4-10) ----
# У WSL и Docker Desktop своя сеть: правила на сетевых картах Windows их не касаются. Для них есть отдельный брандмауэр
# (Hyper-V Firewall, Windows 11 22H2 и WSL 2.0.9 или новее). Привязать его правило к сетевой карте нельзя, поэтому адреса
# закрыты там всегда, а не только без VPN: так при обрыве VPN не остаётся ни секунды без защиты
$WslGuid = '{40E0AC32-46A5-438A-A0B2-2B479E8F2E90}'      # так Windows называет WSL
$WslName = 'VPN-tools-wsl'
function Test-WslFirewall { return [bool](Get-Command New-NetFirewallHyperVRule -ErrorAction Ignore) }
function Get-WslRules {
    if (-not (Test-WslFirewall)) { return @() }
    return @(Get-NetFirewallHyperVRule -VMCreatorId $WslGuid -ErrorAction SilentlyContinue | Where-Object { "$($_.Name)" -like "$WslName-*" })
}
function Test-WslRulesOn { return @(Get-WslRules | Where-Object { "$($_.Enabled)" -in 'True', '1' }).Count -gt 0 }
function Remove-WslRules {
    $r = @(Get-WslRules)
    foreach ($x in $r) { Remove-NetFirewallHyperVRule -Name $x.Name -ErrorAction SilentlyContinue }
    if ($r.Count) { Set-StateValue 'WslSig' '' }
    return $r.Count
}
# Вместе с паузой защиты (2-7): выключить и включить снова. Работает и в фоновом задании
function Set-WslRules ([bool]$On) {
    try { foreach ($x in @(Get-WslRules)) { Set-NetFirewallHyperVRule -Name $x.Name -Enabled $(if ($On) { 'True' } else { 'False' }) -ErrorAction Stop } }
    catch { Write-ErrDetail 'Правила для WSL' $_ }
}
# Привести правила WSL к стоп-листу: сначала новые, потом удаляются старые. $true - правила стоят и свежие
function Update-WslRules {
    if ((Get-Settings).WslMode -ne 'close' -or -not (Test-WslFirewall)) { return $false }
    $en = @(Get-StopEntries)
    if (-not $en.Count) { [void](Remove-WslRules); return $false }
    $list = @($en | ForEach-Object { "$($_.Entry)" } | Where-Object { $_ -and $_ -ne 'Any' } | Sort-Object -Unique)
    $on = $(if (@($en | Where-Object { $_.On }).Count) { 'True' } else { 'False' })
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try { $sig = [BitConverter]::ToString($sha.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($list -join ' '))) -replace '-' } finally { $sha.Dispose() }
    $old = @(Get-WslRules)
    if ($old.Count -and "$((Get-State).WslSig)" -eq $sig) { Set-WslRules ($on -eq 'True'); return $true }
    $gen = "$WslName-$(Get-Date -Format 'yyyyMMddHHmmss')-$([guid]::NewGuid().ToString('N').Substring(0, 6))"
    $made = @()
    try {
        for ($i = 0; $i -lt $list.Count; $i += $ChunkSize) {
            $name = "$gen-$([int]($i / $ChunkSize) + 1)"
            New-NetFirewallHyperVRule -Name $name -DisplayName "$StopPrefix - WSL ($([int]($i / $ChunkSize) + 1))" -VMCreatorId $WslGuid -Direction Outbound -Action Block `
                -RemoteAddresses @($list[$i..([math]::Min($i + $ChunkSize, $list.Count) - 1)]) -Enabled $on -ErrorAction Stop | Out-Null
            $made += $name
        }
    } catch {
        foreach ($n in $made) { Remove-NetFirewallHyperVRule -Name $n -ErrorAction SilentlyContinue }
        Write-ErrDetail 'Правила для WSL' $_
        Write-Warn "Сайты «только через VPN» в WSL не закрыты$(if ($old.Count) { ' по-новому: действуют прежние правила' }). Самой Windows это не касается."
        return $false
    }
    foreach ($x in $old) { Remove-NetFirewallHyperVRule -Name $x.Name -ErrorAction SilentlyContinue }
    Set-StateValue 'WslSig' $sig
    if (-not $old.Count) { Set-StateValue 'WslStop' '' }     # правил раньше не было - прежняя проверка не в счёт
    Write-Ok "В WSL закрыто адресов: $($list.Count)"
    return $true
}
# После применения стоп-листа: обновить правила WSL, а если ещё не спрашивали - спросить. Проверка идёт сама
function Sync-Wsl {
    $mode = (Get-Settings).WslMode
    if ($mode -eq 'leave') { return }
    if (-not $mode) {
        if ($Auto -or (Get-GuestText) -notmatch 'WSL' -or -not (Test-WslFirewall) -or -not @(Get-GroupRules $StopGroup).Count) { return }
        Write-Host ''
        Write-Info 'На этом ПК есть WSL (Linux в Windows). Обычная защита на неё и на Docker не действует.'
        if ($script:PlanStep) { Write-Info 'Закрыть там сайты «только через VPN»: 4-10-y. Не нужно: 4-10-n.'; return }
        $k = Read-Choice '  Закрыть там сайты «только через VPN» совсем, даже при включённом VPN? (Enter - закрыть, n - не трогать)' ([ordered]@{ '^(y|yes|н|д|да)$' = 'close'; '^(n|no|т|нет)$' = 'leave' }) 'Нажми Enter или ответь n (нет).'
        if (-not $k) { $k = 'close' }
        Set-SettingValue 'WslMode' $k
        if ($k -eq 'leave') { Write-Info 'Не трогаю. Закрыть позже: 4-10-y.'; return }
    }
    if ((Update-WslRules) -and -not $Auto -and "$((Get-State).WslStop)" -notlike 'ok *') { Test-WslClosed }
}
# Закрыты ли сайты внутри WSL: адрес стоп-листа, который из Windows сейчас открывается, и обычный адрес для сравнения
function Test-WslClosed {
    if ((Get-GuestText) -notmatch 'WSL' -or -not (Test-WslRulesOn)) { return }
    Write-Info 'Проверяю изнутри WSL...'
    $stop = ''; $free = ''
    $x = Get-SiteSample 'stop'
    if ($x) {
        $en = @(Get-StopEntries | ForEach-Object { Get-V4Bounds $_.Entry } | Where-Object { $_ })
        foreach ($ip in @(Resolve-A $x.Name | Select-Object -First 3)) { if ((Test-InAllowed $ip $en) -and (Test-Tcp $ip 443 3000)) { $stop = $ip; break } }
    }
    $y = Get-SiteSample 'direct'
    if ($y) { $free = @(Resolve-A $y.Name)[0] }
    if (-not $stop) { Write-Info 'Правила стоят. Проверю делом в следующий раз, когда VPN включён: сейчас сравнить не с чем.'; return }
    Test-WslStop $stop $(if ($free) { $free } else { $DnsReserve[0] }) -Quiet
}
function Get-WslText {
    switch ((Get-Settings).WslMode) {
        'close' { if (Test-WslRulesOn) { 'сайты «только через VPN» там закрыты' } else { 'включена, но правила не стоят: 2-9-y' } }
        'leave' { 'не трогать, так выбрано' }
        default { 'не настроена' }
    }
}
# 4-10
function Switch-Wsl {
    Write-Head 'Защита внутри WSL'
    if (-not (Test-WslFirewall)) { Write-Err 'В этой Windows нет брандмауэра для WSL. Нужна Windows 11 22H2 или новее.'; return }
    Write-Info "Сейчас: $(Get-WslText)"
    Write-Info 'Закрыть - сайты «только через VPN» не откроются в WSL и Docker никогда, даже при включённом VPN.'
    Write-Info 'Не трогать - откроются всегда, даже без VPN. Подходит, если они нужны там для работы.'
    $yes = Confirm-Apply 'Закрыть?'
    Set-SettingValue 'WslMode' $(if ($yes) { 'close' } else { 'leave' })
    if (-not $yes) { $n = Remove-WslRules; Set-StateValue 'WslStop' ''; Write-Ok "Не трогаю$(if ($n) { ', правила для WSL удалены' })"; return }
    if (-not @(Get-GroupRules $StopGroup).Count) { Write-Info 'Сайтов «только через VPN» пока нет. Закроются вместе с ними при «Применить» (2-9).'; return }
    if (Update-WslRules) { Test-WslClosed }
}
# $StopIp - адрес из стоп-листа, $Direct - обычный: он должен открываться, иначе у WSL просто нет сети
function Test-WslStop ([string]$StopIp, [string]$Direct, [switch]$Quiet) {
    if ((Get-GuestText) -notmatch 'WSL') { return }
    if (-not $Quiet) { Write-Info 'Проверяю то же изнутри WSL...' }
    $r = 'unknown'
    try {
        if ((Test-WslTcp $Direct) -eq 'open') { $x = Test-WslTcp $StopIp; if ($x) { $r = $(if ($x -eq 'shut') { 'ok' } else { 'bad' }) } }
    } catch { Write-Log 'DETAIL' "WSL: $($_.Exception.Message)" }
    Set-StateValue 'WslStop' "$r $(Get-Date -Format 'dd.MM HH:mm')"
    $mode = (Get-Settings).WslMode
    switch ($r) {
        'ok'  { Write-Ok "Внутри WSL сайт из стоп-листа закрыт$(if ($mode -ne 'close') { ' без VPN' })" }
        'bad' {
            if ($mode -eq 'close') { Write-Warn 'Правила для WSL стоят, но сайт там открывается. Обнови WSL (wsl --update) и повтори 4-10-y' }
            elseif ($mode -eq 'leave') { Write-Info 'Внутри WSL этот сайт открывается и без VPN: так выбрано в 4-10' }
            else { Write-Warn 'Внутри WSL сайт из стоп-листа открывается и без VPN. Закрыть: 4-10-y' }
        }
        default { Write-Info 'Внутри WSL проверить не вышло: там нет сети или нет bash и nc.' }
    }
}
# Подключения, которые набирает сама Windows (PPPoE, L2TP): среди сетевых адаптеров их нет, и правила на них не ставятся
function Get-DialRoutes {
    $names = @(Get-NetAdapter -ErrorAction SilentlyContinue | ForEach-Object { $_.Name })
    return @(Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | ForEach-Object { $_.InterfaceAlias } | Where-Object { $_ -and $_ -ne $TunnelName -and $names -notcontains $_ } | Select-Object -Unique)
}

function Get-TunnelRouteCount { return @(Get-NetRoute -InterfaceAlias $TunnelName -AddressFamily IPv4 -ErrorAction SilentlyContinue).Count }

function Invoke-FullCheck {
    $script:CheckIssues = New-Object System.Collections.Generic.List[string]
    $script:CheckNotes = New-Object System.Collections.Generic.List[string]
    $st = Get-State
    $so = Test-StopOnly
    Write-Host "  ПК: $PcName, VPN-tools $Version"
    if ($so) { Write-Info 'Режим: только стоп-лист - VPN этим скриптом не управляется (пункты про VPN ниже - для сведения)' }

    Write-Head '1. Программы'
    if (Test-Path $AwgExe) { Write-Ok 'AmneziaWG установлен' } elseif ($so) { Write-Info 'AmneziaWG не установлен - в этом режиме не нужен' }
    else { Add-Issue 'AmneziaWG не установлен' 'установи AmneziaWG 3.1 или новее с amnezia.org' }
    $avSvc = @(Get-Service -ErrorAction SilentlyContinue | Where-Object { $_.Name -match 'AmneziaVPN' -and $_.Name -notlike 'AmneziaWGTunnel*' })
    $avAuto = @($avSvc | Where-Object { "$($_.StartType)" -eq 'Automatic' }).Count
    if ($so) { Write-Info "AmneziaVPN: $(if (Test-AmneziaVpnRunning) { 'запущена' } elseif ($avSvc.Count) { 'не запущена' } else { 'не установлена' }) - в этом режиме не мешает" }
    elseif (Test-AmneziaVpnRunning) { Add-Issue 'Запущена AmneziaVPN - её KillSwitch и маршруты мешают' '7-6-1 (остановить AmneziaVPN), 7-6-2 (выключить её автозапуск)' }
    elseif ($avSvc.Count -eq 0) { Write-Ok 'AmneziaVPN не установлена' }
    elseif ($avAuto) { Add-Note 'AmneziaVPN не запущена, но автозапуск включён - после перезагрузки запустится снова' '7-6-2 (выключить автозапуск)' }
    else { Write-Ok 'AmneziaVPN не запущена, автозапуск выключен' }
    foreach ($n in @(Get-OtherTunnels)) {
        $c = Get-TunnelClash $n
        $t = @(Get-ClashText $c)
        if ($t.Count) { Add-Note $t[0] $t[1] }
        elseif ($c.Known) { Write-Ok "Рядом включён туннель «$n»: общих адресов с VPN-tools нет, не мешает" }
        else { Write-Info "Рядом включён туннель «$n», его адреса узнать не вышло" }
    }

    Write-Head '2. Брандмауэр Windows'
    $prof = @()
    try { $prof = @(Get-NetFirewallProfile -PolicyStore ActiveStore -ErrorAction Stop) }     # то, что действует на самом деле
    catch { Write-Log 'DETAIL' "Действующие профили: $($_.Exception.Message)" }
    if (-not $prof.Count) { $prof = @(Get-NetFirewallProfile) }
    $off = @($prof | Where-Object { "$($_.Enabled)" -ne 'True' })
    if ($off.Count) { Add-Issue "Брандмауэр выключен в профилях: $(($off | ForEach-Object { $_.Name }) -join ', ') - правила там не работают" 'включи брандмауэр: Безопасность Windows -> Брандмауэр' }
    else { Write-Ok 'Включён во всех профилях' }
    $noLocal = @($prof | Where-Object { "$($_.AllowLocalFirewallRules)" -eq 'False' })
    if ($noLocal.Count) { Add-Issue "Групповая политика запрещает местные правила в профилях: $(($noLocal | ForEach-Object { $_.Name }) -join ', ') - правила VPN-tools там не действуют" 'это настройка администратора сети' }
    $third = Get-ThirdFirewallNames
    $fw = Update-FirewallReal
    if ($fw -eq 'ok') { Write-Ok "Правила действуют: проверено делом$(if ($third) { " (есть и сторонний файрвол: $third)" })" }
    elseif ($fw -eq 'bad') {
        Add-Issue "Правила Windows НЕ действуют$(if ($third) { " - соединения фильтрует $third" }). Стоп-лист, запрет порта 53 и аварийная блокировка сейчас НЕ РАБОТАЮТ" `
            $(if ($third) { "выключи файрвол в $third (антивирус можно оставить) - фильтровать начнёт Windows; потом снова 3. Если программу ставила организация - это решает её администратор" } else { 'найди программу, которая фильтрует сеть вместо Windows (антивирус с файрволом), и выключи в ней файрвол; потом снова 3' })
    }
    elseif ($third) { Add-Note "Есть сторонний файрвол: $third - он может фильтровать вместо Windows, а проверить это сейчас не вышло" 'проверь делом: 6-2-y' }
    else { Write-Info 'Проверить делом, действуют ли правила, не вышло (роутер не отвечает). Проверить ещё раз: 6-2-y' }

    Write-Head '3. Подключение VPN'
    if (-not (Test-Path $F.Base)) {
        if ($so) { Write-Info 'Конфига подключения нет - в этом режиме не нужен' }
        else { Add-Issue 'Нет конфига подключения' '4-1 (файл подключения) или M (мастер)' }
    }
    if (Test-BasePending) { Add-Note 'Импортированный конфиг ещё ни разу не подключился, работает прежний' '2-9 (применить новый)' }
    $aw = Get-AwgStatus
    if (-not (Test-TunnelRunning)) { Add-Note "VPN выключен$(Get-PauseText 'VpnPause')$(if (Get-PauseEnd 'VpnPause') { ', потом включится сам' })" 'vpn (включить)' }
    elseif (-not (Test-FreshHandshake $aw)) {
        Add-Issue 'VPN включён, но сервер не отвечает' 'раз в 10 минут скрипт сам пробует новый адрес сервера; не ждать - vpn два раза (выключить и включить); не помогло - свежий конфиг: 4-1'
    } else {
        Write-Ok ("Подключён: рукопожатие {0} с назад, сервер {1}, принято {2} МБ, отправлено {3} МБ" -f $aw.HandshakeAge, $aw.Endpoint, [math]::Round($aw.Rx / 1MB, 1), [math]::Round($aw.Tx / 1MB, 1))
        $exp = if (Test-Path $F.Current) { @((Read-AwgConf $F.Current).Allowed).Count } else { 0 }
        Write-Info "Маршрутов через туннель: $(Get-TunnelRouteCount) (в конфиге $exp)"
        $r9 = Get-RouteAlias $DnsMain[0]
        if ($r9 -eq $TunnelName) { Write-Ok 'DNS-серверы скрипта доступны через VPN' }
        else { Add-Issue "DNS-серверы идут мимо туннеля (через '$r9')" '2-9-y (применить)' }
    }
    if (-not $so -and (Test-Path $F.Current)) {
        try { Update-Outages; Write-Info (Get-OutageText); $bs = Get-BadServerIp; if ($bs) { Add-Note "Связь с сервером рвётся часто: за сутки $($bs.Count) раз на адресе $($bs.Ip)" '7-10-y (перейти на другой адрес)' } } catch { Write-Log 'DETAIL' "Обрывы VPN: $($_.Exception.Message)" }
    }

    Write-Head '4. Сайты через VPN (туннель-лист)'
    if ($st.TunnelCount) { Write-Ok "Подсетей: $($st.TunnelCount), применено $($st.TunnelUpdated)" } else { Add-Note 'Туннель-лист ещё не собирался' '2-9-y (применить)' }
    Write-Info (Get-SourcesText $F.TunUrl $F.TunSource $F.MyDomains $F.MyIps)
    $age = @(foreach ($x in @(if (-not $so) { $F.TunSource }) + $F.StopList) { if (Test-Path $x) { [int]((Get-Date) - (Get-Item $x).LastWriteTime).TotalDays } }) | Sort-Object -Descending | Select-Object -First 1
    if ($age -gt 21) { Add-Note "Списки не обновлялись дней: $age. Сайты успели сменить адреса" '5-1-y (обновить)' }
    if (-not (Test-Path $F.TunUrl)) { Add-Note 'Не задана ссылка на список сайтов для VPN' '2-3-1 (готовый список)' }
    Write-Info "Системный DNS для своих доменов: $(Get-SystemDnsText) (4-7-2)"
    Write-SecretGap 'Tunnel'
    $rr = Get-RepeatReason 'Tun'
    if ($rr) { Add-Note $rr.Text '2-9-y при включённом VPN' }

    Write-Head '5. Сайты только через VPN (стоп-лист)'
    $sr = @(Get-GroupRules $StopGroup)
    if ($sr.Count -eq 0) {
        if ((Test-Path $F.StopList) -or @(Read-TextLines $F.StopIps).Count -or @(Read-TextLines $F.StopDomains).Count) { Add-Note 'Правила не установлены' '2-9-y (применить)' }
        else { Add-Note 'Стоп-лист не настроен' '2-3-2 (готовый список) или 2-1 (добавить сайт)' }
    } else {
        $srOff = @($sr | Where-Object { "$($_.Enabled)" -ne 'True' }).Count
        if ($srOff -and (Get-PauseEnd 'StopPause')) { Add-Note "Стоп-лист выключен$(Get-PauseText 'StopPause'), потом включится сам" '2-7-y (включить сейчас)' }
        elseif ($srOff) { Add-Issue "Стоп-лист выключен ($srOff из $($sr.Count) правил)" '2-7-y (включить)' }
        elseif ($fw -eq 'bad') { Write-Err "Правил: $($sr.Count), записей: $($st.StopCount) - но они НЕ действуют (причина в разделе 2)" }
        else { Write-Ok "Правил: $($sr.Count), записей: $($st.StopCount), применено $($st.StopUpdated)" }
    }
    if (-not $so -and @(Get-NameRules).Count) {
        $nr = if ($fw -eq 'bad') { 'skip' } elseif (-not @(Get-NameFwRule | Where-Object { "$($_.Enabled)" -eq 'True' }).Count) { 'bad' } else { Test-StopNamesReal }
        if ($nr -in 'ok', 'bad', 'dead') { Set-StateValue 'NamesReal' $nr }
        switch ($nr) {
            'ok'   { Write-Ok "Имена сайтов: $($st.NamesCount), без VPN не находятся - проверено делом" }
            'bad'  { Add-Issue 'Имена сайтов стоп-листа находятся и без VPN' '2-9-y (настроить заново)' }
            'dead' { Add-Issue 'Имена сайтов стоп-листа не находятся и с VPN: DNS для них не отвечает' '2-9-y; не помогло - 2-7 (выключить защиту на время)' }
            default { Write-Info "Имена сайтов: $($st.NamesCount), проверить делом сейчас не вышло" }
        }
    } elseif (-not $so -and $sr.Count -and "$($st.NamesReal)" -in 'bad', 'dead', 'error', 'firewall') {
        Add-Note 'Имена сайтов стоп-листа не закрыты, закрыты только адреса: сайт на новом адресе может открыться без VPN' '2-9-y (попробовать ещё раз)'
    }
    if (@(Get-NameRules).Count) {
        $br = @(Get-BrowserDns)
        if ($br.Count) { Add-Note "Свой шифрованный DNS включён в браузере: $($br -join ', '). Он обходит защиту по именам, сайты стоп-листа там закрыты только по адресам" 'в настройках браузера найди «безопасный DNS» («DNS через HTTPS» в Firefox) и выключи' }
    }
    Write-Info (Get-SourcesText $F.StopUrl $F.StopList $F.StopDomains $F.StopIps)
    Write-SecretGap 'Stop'
    $rr = Get-RepeatReason 'Stop'
    if ($rr) { Add-Note $rr.Text '2-9-y (применить)' }
    $ex = @(Read-TextLines $F.StopExclude).Count
    if ($ex) { Write-Info "Исключения (не блокируются): $ex (2-6)" }
    $sec = Get-SecretDomains
    if ($sec.Broken) { Add-Issue $SecretBrokenText '2-4 (начать список заново) или открыть VPN-tools из прежней учётной записи' }
    $guest = if ($sr.Count) { Get-GuestText } else { '' }
    $wm = (Get-Settings).WslMode
    if ($guest -match 'WSL') {
        $seen = if ("$($st.WslStop)" -match '^(ok|bad) (.+)$') { $Matches[1]; $Matches[2] } else { ''; '' }
        if ($wm -eq 'close') {
            if (@($sr | Where-Object { "$($_.Enabled)" -eq 'True' }).Count -and -not (Test-WslRulesOn)) { Add-Issue 'Защита внутри WSL включена, но её правил нет' '4-10-y' }
            elseif ($seen[0] -eq 'bad') { Add-Note "Правила для WSL стоят, но сайт там открылся (проверено $($seen[1]))" 'обнови WSL (wsl --update) и повтори 4-10-y' }
            elseif ($seen[0] -eq 'ok') { Write-Ok "Внутри WSL эти сайты тоже закрыты (проверено делом $($seen[1]))" }
            else { Write-Info 'Внутри WSL эти сайты закрыты правилами. Проверить делом - 6-2-y.' }
        }
        elseif ($wm -eq 'leave') { Write-Info 'WSL не защищается: так выбрано в 4-10' }
        elseif ($seen[0] -eq 'ok') { Write-Ok "Внутри WSL стоп-лист тоже действует (проверено $($seen[1]))" }
        elseif (Test-WslFirewall) { Add-Note 'Внутри WSL (Linux в Windows) сайты стоп-листа не закрыты' '4-10-y - закрыть, 4-10-n - так и нужно' }
        else { Write-Info 'На этом ПК есть WSL. Там своя сеть, и стоп-лист внутри не действует, а брандмауэра для WSL в этой Windows нет.' }
        $guest = if ($guest -match ' и (.+)$') { $Matches[1] } else { '' }
    }
    if ($guest) { Write-Info "На этом ПК есть $guest. Там своя сеть, и стоп-лист внутри может не действовать." }
    $ownStop = @(Read-TextLines $F.StopDomains).Count + @($sec.Stop).Count
    if ($ownStop -and $so -and -not (Test-SystemDnsAllowed)) {
        Add-Issue "Свои домены стоп-листа ($ownStop) не превращаются в IP: в режиме «только стоп-лист» DNS через VPN нет, а системный DNS выключен" '4-7-2 = да, или впиши IP в 2-5-4'
    }

    Write-Head '6. Адаптеры'
    $want = @(Get-PhysicalAdapters)
    $cfg = Get-Settings
    Write-Info "Режим: $(if ($cfg.AdapterMode -eq 'manual') { 'выбраны вручную' } else { 'авто - все физические' })"
    Show-AdapterView -NoOpen
    $ad = Get-AdapterDiff
    $diff = @($ad.Missing) + @($ad.Extra)
    $short = @(Get-UncoveredAdapters $want)
    if ($diff.Count) { Add-Issue "В правилах другие адаптеры: $($ad.Covered -join ', ')" 'перезапусти VPN-tools (обновит сам) или 4-6-a (защищать все)' }
    elseif ($short.Count) { Add-Issue "Не во всех правилах есть адаптеры: $($short -join ', ')" '2-9-y создаст правила заново; не помогло - перезапусти VPN-tools' }
    if ($ad.HasRules -and -not (Get-ScheduledTask -TaskPath $TaskPath -TaskName $AdapterTaskName -ErrorAction SilentlyContinue)) {
        Add-Note "Нет задания «$AdapterTaskName»: новый адаптер будет без защиты до запуска VPN-tools" 'перезапусти VPN-tools - создаст само или напишет, что мешает'
    }
    $upOut = @(Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object { $_.Status -eq 'Up' -and $_.InterfaceDescription -notmatch $TunnelPattern -and $_.Name -ne $TunnelName -and $want -notcontains $_.Name } | Select-Object -ExpandProperty Name)
    # проблема - только путь в интернет без правил; прочие виртуальные адаптеры (другой VPN и т.п.) - замечание
    $defOut = @(Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | ForEach-Object { $_.InterfaceAlias })
    $bad = @($upOut | Where-Object { $na = Get-NetAdapter -Name $_ -ErrorAction SilentlyContinue | Select-Object -First 1
                                     $defOut -contains $_ -or $na.HardwareInterface -or $na.InterfaceDescription -match 'Hyper-V' })
    $dial = @(Get-DialRoutes)
    if ($dial.Count) { Add-Issue "Интернет идёт через «$($dial -join '», «')» - это подключение набирает сама Windows (PPPoE, L2TP). Стоп-лист и запрет порта 53 на нём не действуют" 'если это подключение провайдера - пусть его набирает роутер; если другой VPN - так и должно быть' }
    $bad = @($bad | Select-Object -Unique)
    $other = @($upOut | Where-Object { $bad -notcontains $_ })
    if ($bad.Count) { Add-Issue "Подключены, но не защищаются: $($bad -join ', ')" '4-6-a (защищать все)' }
    if ($other.Count) { Write-Info "Без правил (виртуальные, не путь в интернет по умолчанию): $($other -join ', ') - обычно это нормально" }
    if ($fw -ne 'bad' -and -not $dial.Count -and -not $bad.Count -and -not $diff.Count -and -not $short.Count) { Write-Ok 'Все подключённые адаптеры защищены' }

    Write-Head '7. DNS'
    $enc = Get-DnsEncryption
    foreach ($ad in @(Get-AdapterDohState)) {
        Write-Info ("{0}: {1}" -f $ad.Alias, (($ad.Servers | ForEach-Object { $sv = $_; "$($_.Ip) ($(switch ($_.Mode) { 'да' { 'шифр.' } 'откат' { 'шифр. с откатом на обычный' } default { if ($enc -eq 'policy' -and @($DohServers | ForEach-Object { $_.Ip }) -contains $sv.Ip) { 'шифр.' } else { 'без шифрования' } } }))" }) -join ', '))
    }
    if (@(Get-AdapterDohState | ForEach-Object { $_.Servers } | Where-Object { $_.Ip -like '127.*' -or $_.Ip -eq '::1' }).Count) { Write-Info 'DNS-сервер 127.0.0.1 - это программа на этом ПК. Шифрует ли она запросы, скрипт не видит.' }
    if ($enc -eq 'adapter') {
        Write-Ok 'DNS шифруется - настроено на адаптере (Параметры Windows -> Сеть -> DNS), без отката на обычный'
        Write-Info 'Порт 53 на ПК при этом открыт: программы со своим DNS могут идти мимо шифрования (кто - покажет 4-4-2).'
    }
    elseif ($enc -eq 'partial') {
        Add-Issue 'DNS шифруется не везде: часть серверов без шифрования или с откатом на обычный (список выше)' 'Параметры Windows -> Сеть -> DNS: «Только зашифрованные» для всех серверов, или 4-2-3'
    }
    elseif ($enc -eq 'router') {
        Write-Info 'DNS шифрует роутер - по твоему ответу, скрипт это не проверял (поменять - 4-7-1). Windows спрашивает роутер обычным способом.'
    }
    elseif ($enc -ne 'policy' -and (Get-PauseEnd 'DnsPause')) { Add-Note "Обычный DNS$(Get-PauseText 'DnsPause'): шифрованный потом вернётся сам" '7-2-y (вернуть сейчас)' }
    elseif ($enc -ne 'policy') {
        Write-Info 'Шифрование DNS в Windows не настроено: ПК спрашивает DNS обычным способом (кто отвечает - ниже).'
    }
    else {
        $dv = Get-DnsVariant
        Write-Ok "Только шифрованный DNS. Сейчас: $(Get-DnsEncText)"
        if ((Get-RouterDns) -eq 'yes' -or (Get-Settings).SystemDns -eq 'yes') { Invoke-EncryptedDnsAdvice }
        $badDoh = @($DohServers | Where-Object { $e = Get-DnsClientDohServerAddress -ServerAddress $_.Ip -ErrorAction SilentlyContinue; -not $e -or $e.AllowFallbackToUdp })
        if ($badDoh.Count) { Add-Issue "DoH настроен не для всех серверов: $(($badDoh | ForEach-Object { $_.Ip }) -join ', ')" "4-2-$dv (настроить заново)" }
        foreach ($ad in @(Get-AdapterDohState)) {
            if (-not @($ad.Servers | Where-Object { $_.Mode -eq 'да' -or @($DohServers | ForEach-Object { $_.Ip }) -contains $_.Ip }).Count) {
                Add-Issue "$($ad.Alias): DNS без шифрования ($(($ad.Servers | ForEach-Object { $_.Ip }) -join ', ')), а обычный запрещён (4-2) - имена через этот адаптер не находятся" "4-2-$dv (настроить заново)"
            }
        }
        if (-not $so) {
            if ($dv -eq 3) { Write-Info "Через VPN: $($DnsMain -join ', '); запасные, напрямую: $($DnsReserve -join ', ')" }
            if ("$($st.TunReserve)" -eq ($DnsReserve -join ' ')) {
                $okRes = @($DohServers | Where-Object { $_.Reserve } | Where-Object { Test-DohServer $_.Ip ([uri]$_.Tpl).Host } | ForEach-Object { $_.Ip })
                if ($okRes.Count) { Write-Ok $(if ($dv -eq 3) { "Запасной DNS отвечает напрямую: $($okRes -join ', ') - если VPN зависнет, имена будут находиться" } else { "DNS отвечает напрямую: $($okRes -join ', ')" }) }
                elseif ($dv -eq 3) { Write-Info 'Запасной DNS напрямую не отвечает: эта сеть не пропускает иностранный DoH. С VPN всё работает, без VPN имена могут не находиться.' }
                else { Add-Note 'Эта сеть не пропускает шифрованный DNS напрямую' '4-2-3 (через VPN) или 4-2-1 (как в настройках Windows)' }
            }
        }
        $p53 = Get-Dns53State
        if ($p53 -eq 'закрыт' -and $fw -eq 'bad') { Write-Err 'Порт 53: запрет есть, но НЕ действует (причина в разделе 2)' }
        elseif ($p53 -eq 'закрыт') { Write-Ok 'Порт 53 закрыт' } else { Add-Issue "Порт 53: $p53 - открытый DNS может уходить провайдеру" '4-4-1 (порт 53: закрыть)' }
    }
    Clear-DnsClientCache
    $ecs = @()
    try {
        $txt = Resolve-DnsName 'o-o.myaddr.l.google.com' -Type TXT -DnsOnly -ErrorAction Stop | Where-Object { "$($_.Type)" -eq 'TXT' }
        $strs = @($txt | ForEach-Object { $_.Strings })
        $ecs = @($strs | Where-Object { $_ -match 'edns0-client-subnet' })
        $res = @($strs | Where-Object { $_ -notmatch 'edns0-client-subnet' })
        Write-Ok "DNS отвечает. Запрос пришёл к Google от резолвера: $($res -join ', ')"
        Write-Info 'Чужой резолвер (Quad9, Cloudflare, Google и т.п.) ещё не значит «скрыто»: без шифрования провайдер видит запросы целиком.'
        if ($enc -eq 'none') { Invoke-RouterDnsAdvice $res }
    } catch {
        if ($enc -eq 'none') { Invoke-RouterDnsAdvice @() }
        if (Test-TunnelAlive) {
            if ($enc -eq 'policy') { Add-Issue 'DNS не отвечает при включённом VPN' "перезагрузи ПК; не помогло - 4-2-1 (как в Windows), потом снова 4-2-$dv" }
            else { Add-Issue 'DNS не отвечает при включённом VPN' 'перезагрузи ПК; не помогло - проверь DNS на адаптере и на роутере' }
        }
        elseif ($enc -eq 'policy') { Add-Note 'DNS не отвечает: VPN выключен, а напрямую эта сеть шифрованный DNS не пропускает' 'vpn (включить VPN). Нужен интернет без VPN - 4-2-1' }
        else { Add-Issue 'DNS не отвечает' 'проверь интернет (кабель, Wi-Fi, роутер) и DNS адаптера' }
    }

    Write-Head '8. IPv6'
    $v6 = @(Get-PhysV6On)
    if ($v6.Count) {
        Add-Issue "IPv6 включён на: $($v6 -join ', ') - сайты с IPv6 могут идти мимо VPN" '4-5-n (выключить)'
        if (@(Get-GroupRules $StopGroup).Count -and -not @(Get-StopEntries | Where-Object { $_.Entry -match ':' }).Count) {
            Add-Issue 'В стоп-листе нет ни одного IPv6-адреса - сайты с IPv6 откроются без VPN через IPv6' '4-5-n (выключить IPv6)'
        }
        elseif (@((Get-SecretDomains).Stop).Count -or ($so -and @(Read-TextLines $F.StopDomains).Count)) {
            Add-Issue "Свои домены стоп-листа ($(if ($so) { '2-5-2, 2-4-2' } else { '2-4-2' })) закрыты только по IPv4, а IPv6 включён - без VPN они могут открыться" '4-5-n (выключить IPv6)'
        }
    } else { Write-Ok 'Выключен на защищаемых адаптерах' }

    Write-Head '9. Внешний IP'
    $script:DirectIp = ''
    Show-MyIp -NoHead
    if ($ecs.Count) { Show-SubnetLeak ((($ecs -join ' ') -replace 'edns0-client-subnet\s*', '').Trim()) $script:DirectIp }

    Write-Head '10. Прочее'
    if (Test-LockdownActive) { Add-Issue 'Активна аварийная блокировка - интернет закрыт' '7-1-y (снять)' } else { Write-Ok 'Аварийной блокировки нет' }
    $t = Get-ScheduledTask -TaskPath $TaskPath -TaskName $TaskName -ErrorAction SilentlyContinue
    if ($t) {
        $ti = $t | Get-ScheduledTaskInfo
        Write-Info "Автообновление: $(Get-ScheduleText)"
        $a = Get-AutoResult $ti
        if ($a.Bad) { Add-Note "Автообновление: $($a.Text): $($a.Reason)" $(if ("$($st.AutoResult)" -eq 'skip') { 'включи VPN и запусти сейчас: 5-4' } else { 'повторить: 5-4; подробности: 7-4 (журнал)' }) }
    } else { Write-Info 'Автообновление выключено (5-2 - настроить)' }
    Test-BackgroundTasks
    if (Get-OpenTask) {
        $lost = @(Get-ShortcutPaths | Where-Object { -not (Test-Path -LiteralPath $_) })
        if ($lost.Count) { Write-Info "Запуск без вопроса UAC включён, но нет ярлыка: $($lost -join ', '). Сделать заново: 4-9-y." } else { Write-Ok 'Запуск без вопроса UAC включён, ярлыки на месте' }
    }
    if ((Get-RegValue 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' 'EnableLUA') -eq 0) {
        Add-Note 'Контроль учётных записей (UAC) выключен: любая программа сразу получает права администратора и может отключить защиту' 'Пуск -> «Изменение параметров контроля учётных записей», ползунок вверх, потом перезагрузка. Чтобы VPN-tools открывался без вопроса - 4-9'
    }

    Write-Head 'Итог'
    $nn = $script:CheckNotes.Count
    $ni = $script:CheckIssues.Count
    if ($ni) {
        Write-Host '  Проблемы:' -ForegroundColor Red
        foreach ($i in $script:CheckIssues) { Write-Host "       - $i" -ForegroundColor Red }
    }
    if ($nn) {
        Write-Host '  Замечания:' -ForegroundColor Yellow
        foreach ($i in $script:CheckNotes) { Write-Info "- $i" }
    }
    $lvl = if ($ni) { 'bad' } elseif ($nn) { 'warn' } else { 'ok' }
    $txt = if ($ni) { "Найдено проблем: $ni$(if ($nn) { ", замечаний: $nn" }), список выше." } elseif ($nn) { "Проблем не найдено, замечаний: $nn, список выше." } else { 'Проблем не найдено.' }
    Write-Verdict $lvl $txt
    $script:CheckNotes = $null
}

# =====================================================================
#   НЕТ ИНТЕРНЕТА (7-1)
# =====================================================================
# Путь в интернет мимо туннелей: адаптер и роутер. Пусто - ПК ни к чему не подключён
function Get-NetPath {
    $tun = @($TunnelName) + @(Get-OtherTunnels)
    return @(Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | Where-Object { $tun -notcontains $_.InterfaceAlias } |
             Sort-Object { [int]$_.RouteMetric + [int]$_.InterfaceMetric } | ForEach-Object { [pscustomobject]@{ Alias = "$($_.InterfaceAlias)"; Router = "$($_.NextHop)" } })[0]
}
function Test-Ping ([string]$Ip) {
    try { return [bool](Test-Connection -ComputerName $Ip -Count 2 -Quiet -ErrorAction Stop) } catch { return $false }
}
# Есть ли интернет, если не спрашивать имена: отвечает ли хоть один известный адрес (идут мимо VPN)
$NetProbeIps = @('77.88.8.8', '77.88.8.1') + $DnsReserve
function Test-NetByIp { foreach ($ip in $NetProbeIps) { if (Test-Tcp $ip 443 2500) { return $true } }; return $false }
function Test-NetByName {
    Clear-DnsClientCache
    foreach ($n in @('example.org') + @($DirectSites | Select-Object -First 2)) { if (@(Resolve-A $n).Count) { return $true } }
    return $false
}
# Предложить исправление. $All (7-1-y) - делать без вопросов; -Always - этот вопрос задаётся всё равно
function Confirm-Fix ([string]$Question, [bool]$All, [switch]$Always) {
    if ($All -and -not $Always) { Write-Host "  $Question (y/n): y   <- ответ из меню"; return $true }
    return (Confirm-Action $Question)
}
function Repair-Internet {
    $all = (Pop-Line Answer) -eq 'y'
    $so = Test-StopOnly
    Write-Head '1. Аварийная блокировка'
    if (Test-LockdownActive) {
        Write-Err 'Интернет закрыла аварийная блокировка VPN-tools: применение списков прервали на середине.'
        if (Confirm-Fix 'Снять её?' $all) { if (Remove-Lockdown) { Unregister-LockdownGuard; Write-Ok 'Блокировка снята' } }
        if (Test-LockdownActive) { Write-Verdict 'bad' 'Блокировка не снята, интернет закрыт. Перезагрузи ПК: при входе в Windows её снимет страховочное задание.'; return }
    } else { Write-Ok 'Её нет' }

    Write-Head '2. Кабель, Wi-Fi, роутер'
    $path = Get-NetPath
    if (-not $path) {
        Write-Err 'ПК не подключён к сети: нет ни кабеля, ни Wi-Fi.'
        Write-Verdict 'bad' 'Проверь кабель или подключись к Wi-Fi. VPN-tools тут ни при чём.'
        return
    }
    Write-Ok "Подключение: $($path.Alias), роутер $($path.Router)"
    $ping = $path.Router -match '^\d' -and (Test-Ping $path.Router)
    if ($ping) { Write-Ok 'Роутер отвечает' } else { Write-Info 'Роутер не отвечает на ping. Некоторые так настроены, проверяю дальше.' }

    Write-Head '3. Интернет без имён сайтов'
    if (-not (Test-NetByIp)) {
        Write-Err "Ни один известный адрес не отвечает$(if (-not $ping) { ', роутер тоже' })."
        if ((Get-DnsVariant) -ne 1) {
            Write-Info 'Если это чужой Wi-Fi (гостиница, поезд, кафе), сначала нужна его страница входа, а для неё - обычный DNS.'
            if (-not $all -and (Confirm-Action 'Это Wi-Fi со страницей входа?')) { Switch-PlainDns; Write-Verdict 'warn' 'Войди на странице этой сети и проверь снова: 7-1.'; return }
        }
        Write-Verdict 'bad' 'Интернета нет за пределами этого ПК: перезагрузи роутер. Не помогло - звони провайдеру. VPN-tools тут ни при чём.'
        return
    }
    Write-Ok 'Интернет есть'

    Write-Head '4. Имена сайтов (DNS)'
    $names = Test-NetByName
    if ($names) { Write-Ok "Находятся. DNS: $(Get-DnsEncText)" }
    else { Write-Err "Не находятся. DNS: $(Get-DnsEncText)"; $names = Repair-Names $all }
    if (-not $names) {
        Write-Verdict 'bad' $(if ((Get-DnsVariant) -eq 1) { 'Имена сайтов не находятся: DNS роутера или провайдера не отвечает. Перезагрузи роутер или включи шифрованный DNS: 4-2-3.' } else { 'Имена сайтов не находятся. Верни DNS из настроек Windows: 4-2-1.' })
        return
    }

    Write-Head '5. VPN'
    if ($so) { Write-Info 'VPN управляет другая программа, её скрипт не проверяет.' }
    elseif (-not (Test-TunnelRunning)) { Write-Info 'Выключен. Сайты «только через VPN» без него закрыты, так задумано. Включить: vpn.' }
    elseif (Test-TunnelAlive) { Write-Ok "Работает: $(Get-VpnStateText)" }
    else {
        Write-Err 'Включён, но сервер не отвечает: сайты из списка VPN не открываются, остальные работают.'
        if (Confirm-Fix 'Переподключить?' $all) {
            Invoke-WithLock { [void](Connect-OtherIp (Test-TunnelHealthy 5) 30) }
            if (Test-TunnelAlive) { Write-Ok 'VPN снова работает' }
            else { Write-Verdict 'warn' 'Интернет работает, а сервер VPN молчит. Подожди или возьми у VPN-сервиса свежий файл: 4-1. Выключить VPN: vpn.'; return }
        } else { Write-Verdict 'warn' 'Интернет работает, а сервер VPN не отвечает.'; return }
    }
    Write-Verdict 'ok' 'Интернет работает. Не открывается один сайт - проверь его: 6.'
}
# Выключать и включать VPN может только одна копия скрипта
function Invoke-WithLock ([scriptblock]$Do) {
    if (-not (Enter-ApplyLock 3)) { Write-Err $LockBusyText; return }
    try { & $Do } finally { Exit-ApplyLock }
}
# Имена не находятся, а интернет есть: VPN завис, выключен или сеть не пропускает шифрованный DNS. $true - починилось
function Repair-Names ([bool]$All) {
    if (-not (Test-StopOnly)) {
        if (Test-TunnelRunning) {
            if (Test-TunnelAlive) {
                if (Confirm-Fix 'VPN работает, а DNS через него нет. Перезапустить VPN?' $All) { Invoke-WithLock { [void](Start-Tunnel); [void](Test-TunnelHealthy 30) }; if (Test-NetByName) { Write-Ok 'Имена снова находятся'; return $true } }
            } elseif (Confirm-Fix 'Сервер VPN не отвечает, а DNS идёт через него. Выключить VPN?' $All) {
                Invoke-WithLock { if (Stop-Tunnel) { Write-Ok 'VPN выключен' } }
                if (Test-NetByName) { Write-Ok 'Имена снова находятся'; return $true }
            }
        } elseif ((Get-DnsVariant) -eq 3 -and (Test-Path $F.Current)) {
            if (Confirm-Fix 'Эта сеть не пропускает шифрованный DNS напрямую, а VPN выключен. Включить VPN?' $All) { Switch-Tunnel; if (Test-NetByName) { Write-Ok 'Имена снова находятся'; return $true } }
        }
    }
    if ((Get-DnsVariant) -eq 1) { return $false }
    if (Confirm-Fix "Включить обычный DNS на $PauseMinutes минут? Провайдер увидит, какие сайты ты ищешь; потом шифрованный вернётся сам" $All -Always) {
        Suspend-Dns
        if (Test-NetByName) { Write-Ok 'Имена снова находятся'; return $true }
    }
    return $false
}

# =====================================================================
#   ПЕРЕНОС СПИСКОВ НА ДРУГОЙ ПК (7-7)
# =====================================================================
$ListsFileName = 'VPN-tools-lists.txt'
$ListsMark = '# VPN-tools: списки сайтов'
# Разделы файла: заголовок -> откуда берётся. Конфига, ключей и доменов из зашифрованного списка здесь нет
function Get-ListParts {
    return @(
        @{ Name = 'ссылка: через VPN';        File = $F.TunUrl;      Url = $true;  Side = 'Tun' }
        @{ Name = 'ссылка: только через VPN'; File = $F.StopUrl;     Url = $true;  Side = 'Stop' }
        @{ Name = 'домены: через VPN';        File = $F.MyDomains;   Url = $false; Side = 'Tun' }
        @{ Name = 'IP: через VPN';            File = $F.MyIps;       Url = $false; Side = 'Tun' }
        @{ Name = 'домены: только через VPN'; File = $F.StopDomains; Url = $false; Side = 'Stop' }
        @{ Name = 'IP: только через VPN';     File = $F.StopIps;     Url = $false; Side = 'Stop' }
        @{ Name = 'не закрывать';             File = $F.StopExclude; Url = $false; Side = 'Stop' }
    )
}
function Move-Lists {
    $c = Pop-Line Choice
    Write-Head 'Перенести списки на другой ПК'
    Write-Host '    1) сохранить списки этого ПК в файл на рабочем столе'
    Write-Host '    2) добавить списки из файла к тем, что уже есть здесь'
    $a = Read-LineChoice $c '  Выбор (1/2, Enter - отмена)' ([ordered]@{ '^1$' = '1'; '^2$' = '2' }) 'Нужна цифра 1 или 2.'
    if ($a -eq '1') { Export-Lists } elseif ($a) { Import-Lists }
}
function Export-Lists {
    $desk = [Environment]::GetFolderPath('Desktop')
    if (-not $desk) { $desk = $DataDir }
    $path = Join-Path $desk $ListsFileName
    if (Test-Path -LiteralPath $path) {
        if ((Test-Link $path) -or -not (Test-OwnDoc $path 'VPN-tools: списки сайтов')) { Write-Err "На рабочем столе уже есть другой файл $ListsFileName. Переименуй его и повтори 7-7-1."; return }
    }
    $l = @("$ListsMark, $(Get-Date -Format 'dd.MM.yyyy HH:mm'). Ключей и файла подключения здесь нет.", '# На другом ПК: положи файл на рабочий стол и набери 7-7-2. Списки добавятся к тем, что там есть, ничего не удаляя.')
    $n = 0
    foreach ($p in (Get-ListParts)) {
        $v = if ($p.Url) { @(Get-ListUrl $p.File | Where-Object { $_ }) } else { @(Read-TextLines $p.File) }
        $l += '', "[$($p.Name)]"; $l += $v
        if ($v.Count) { Write-Info "$($p.Name): $(if ($p.Url) { 'есть' } else { $v.Count })"; $n += $v.Count }
    }
    if (-not $n) { Write-Warn 'Сохранять нечего: списки пустые'; return }
    [System.IO.File]::WriteAllText($path, ($l -join "`r`n") + "`r`n", (New-Object System.Text.UTF8Encoding $true))
    Write-Ok "Сохранено: $path"
    $s = Get-SecretDomains
    $k = @($s.Tunnel).Count + @($s.Stop).Count
    if ($k) { Write-Warn "Сайтов в зашифрованном списке: $k. В файл они не попали: добавь их на другом ПК сам (2-4)." }
}
# Разобрать файл. Errors - строки, которые не подошли
function Read-ListsFile ([string]$Path) {
    $r = [pscustomobject]@{ Own = $false; Parts = @{}; Errors = @() }
    $lines = @([System.IO.File]::ReadAllLines($Path))
    $r.Own = "$($lines[0])" -like "$ListsMark*"
    if (-not $r.Own) { return $r }
    $cur = $null
    foreach ($x in $lines) {
        $t = $x.Trim()
        if (-not $t -or $t.StartsWith('#')) { continue }
        if ($t -match '^\[(.+)\]$') {
            $name = $Matches[1].Trim()
            $cur = @(Get-ListParts | Where-Object { $_.Name -eq $name })[0]
            if ($cur) { if (-not $r.Parts[$name]) { $r.Parts[$name] = @() } } else { $r.Errors += "неизвестный раздел «$name»" }
            continue
        }
        if (-not $cur) { continue }
        if ($cur.Url) { if ($t -match '^https?://\S+$') { $r.Parts[$cur.Name] = @($t) } else { $r.Errors += "не ссылка: $t" }; continue }
        foreach ($e in @(($t -replace '#.*$', '') -split '[,;\s]+' | Where-Object { $_ })) {
            $s = ConvertTo-SiteEntry $e
            $wantIp = $cur.Name -like 'IP:*'
            if ($cur.Name -eq 'не закрывать' -and (Get-V4Bounds $e)) { $r.Parts[$cur.Name] += $e; continue }        # сюда годятся и частные адреса
            if ($s.Why) { $r.Errors += "$e - $($s.Why)" }
            elseif ($cur.Name -ne 'не закрывать' -and $s.Ip -ne $wantIp) { $r.Errors += "$e - не в том разделе ($($cur.Name))" }
            else { $r.Parts[$cur.Name] += $s.Name }
        }
    }
    return $r
}
# «Загрузки» могут быть перенесены на другой диск
function Get-DownloadsDir {
    try { $p = "$((New-Object -ComObject Shell.Application).NameSpace('shell:Downloads').Self.Path)"; if ($p) { return $p } } catch { Write-Log 'DETAIL' "Загрузки: $($_.Exception.Message)" }
    if ($env:USERPROFILE) { return (Join-Path $env:USERPROFILE 'Downloads') }
}
function Import-Lists {
    $ans = Pop-Line Answer
    $dirs = @([Environment]::GetFolderPath('Desktop'), (Get-DownloadsDir), $ImportDir) | Where-Object { $_ }
    $path = @($dirs | ForEach-Object { Join-Path $_ $ListsFileName } | Where-Object { Test-Path -LiteralPath $_ -PathType Leaf })[0]
    if ($path) { Write-Info "Нашёл файл: $path" }
    else {
        Write-Info "Файла $ListsFileName нет ни на рабочем столе, ни в «Загрузках»."
        $path = "$(Read-Host '  Путь к файлу (правой кнопкой по нему -> «Копировать как путь»; Enter - отмена)')".Trim().Trim('"')
        if (-not $path) { return }
        if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { Write-Err "Нет файла $path"; return }
    }
    if ((Get-Item -LiteralPath $path).Length -gt 5MB) { Write-Err 'Файл слишком большой, это не списки VPN-tools.'; return }
    $r = Read-ListsFile $path
    if (-not $r.Own) { Write-Err 'Это не файл списков VPN-tools: его делает пункт 7-7-1.'; return }
    foreach ($e in @($r.Errors | Select-Object -First 5)) { Write-Host "  [!]  Пропускаю: $e" -ForegroundColor Yellow }
    if ($r.Errors.Count -gt 5) { Write-Info "... и ещё пропущено: $($r.Errors.Count - 5)" }

    $so = Test-StopOnly
    $todo = @(); $links = @()
    foreach ($p in (Get-ListParts)) {
        if ($so -and $p.Side -eq 'Tun') { continue }
        $v = @($r.Parts[$p.Name] | Where-Object { $_ })
        if (-not $v.Count) { continue }
        if ($p.Url) {
            $have = Get-ListUrl $p.File
            if (-not $have) { $links += @{ Part = $p; Url = $v[0] }; Write-Info "$($p.Name): будет поставлена" }
            elseif ($have -ne $v[0]) { $links += @{ Part = $p; Url = $v[0]; Ask = $true }; Write-Info "$($p.Name): здесь другая, спрошу отдельно" }
            continue
        }
        $keys = @(Read-TextLines $p.File | ForEach-Object { Get-SiteKey $_ })
        $add = @($v | Where-Object { $keys -notcontains (Get-SiteKey $_) } | Select-Object -Unique)
        Write-Info "$($p.Name): в файле $($v.Count), новых $($add.Count)"
        if ($add.Count) { $todo += @{ Part = $p; Add = $add } }
    }
    if (-not $todo.Count -and -not $links.Count) { Write-Ok 'Всё из файла здесь уже есть'; return }
    $script:PreAnswer = $ans
    if (-not (Confirm-Apply 'Добавить?')) { Write-Info 'Ничего не изменено.'; return }
    $sides = @()
    foreach ($t in $todo) { foreach ($e in $t.Add) { [void](Add-FileEntry $t.Part.File $e) }; $sides += $t.Part.Side }
    foreach ($l in $links) {
        if ($l.Ask -and -not (Confirm-Action "Заменить $($l.Part.Name) на ту, что в файле?")) { continue }
        [System.IO.File]::WriteAllText($l.Part.File, $l.Url, $Utf8NoBom)
        [void](Save-ListFromUrl $l.Url $(if ($l.Part.Side -eq 'Tun') { $F.TunSource } else { $F.StopList }))
        $sides += $l.Part.Side
    }
    if (-not $sides.Count) { Write-Info 'Ничего не изменено.'; return }
    Write-Ok 'Списки добавлены'
    $script:PreAnswer = $ans
    Invoke-AfterEdit $(if ($sides -contains 'Tun' -and $sides -contains 'Stop') { 'Both' } else { $sides[0] }) -Changed
}

# =====================================================================
#   ФАЙЛ HOSTS
# =====================================================================
# Имена из hosts Windows берёт до любого DNS, поэтому домашние сайты находятся и при шифрованном DNS, и с VPN
$HostsFile = Join-Path $env:WINDIR 'System32\drivers\etc\hosts'
# Разобрать файл: Rows - «адрес имя», Bad - что не так и в какой строке
function Read-HostsFile ([string]$Path) {
    $r = [pscustomobject]@{ Rows = @(); Bad = @() }
    if (-not (Test-Path -LiteralPath $Path)) { return $r }
    $bytes = [System.IO.File]::ReadAllBytes($Path)
    if ($bytes.Length -ge 2 -and (($bytes[0] -eq 0xFF -and $bytes[1] -eq 0xFE) -or ($bytes[0] -eq 0xFE -and $bytes[1] -eq 0xFF))) {
        $r.Bad = @('файл сохранён в кодировке UTF-16, Windows его не прочитает: в Блокноте «Сохранить как», кодировка UTF-8')
        return $r
    }
    $seen = @{}; $n = 0
    foreach ($line in [System.IO.File]::ReadAllLines($Path)) {
        $n++
        $w = @(($line -replace '#.*$', '') -split '\s+' | Where-Object { $_ })
        if (-not $w.Count) { continue }
        $ip = $null
        if ($w[0] -notmatch '^(\d{1,3}(\.\d{1,3}){3}|[0-9a-fA-F:.]*:[0-9a-fA-F:.%]*)$' -or -not [System.Net.IPAddress]::TryParse($w[0], [ref]$ip)) { $r.Bad += "строка ${n}: сначала нужен адрес, потом имя"; continue }
        if ($w.Count -lt 2) { $r.Bad += "строка ${n}: адрес без имени"; continue }
        foreach ($h in @($w | Select-Object -Skip 1)) {
            $name = $h.ToLowerInvariant()
            if ($name -match '[/\\:*]' -or $name.Length -gt 253) { $r.Bad += "строка ${n}: имя пишется без https://, порта, * и /"; continue }
            $key = "$($ip.AddressFamily) $name"
            if ($seen[$key] -and $seen[$key].Ip -ne "$ip") { $r.Bad += "строка ${n}: это же имя уже есть в строке $($seen[$key].Line) с другим адресом" }
            elseif (-not $seen[$key]) { $seen[$key] = @{ Ip = "$ip"; Line = $n } }
            $r.Rows += "$ip $name"
        }
    }
    return $r
}
function Get-HostsCount { return (Get-Snap 'hosts' { try { @((Read-HostsFile $HostsFile).Rows).Count } catch { '?' } }) }
# 8: открыть в Блокноте. VPN-tools уже работает с правами администратора, поэтому и Блокнот сможет сохранить файл
function Edit-HostsFile {
    Write-Head 'Файл hosts'
    Write-Info $HostsFile
    $was = $null
    if (Test-Path -LiteralPath $HostsFile) { $was = [System.IO.File]::ReadAllBytes($HostsFile) }
    else { Write-Info 'Файла нет, создаю пустой'; [System.IO.File]::WriteAllText($HostsFile, "# адрес  имя`r`n# 192.168.1.10  nas.example.com`r`n", $Utf8NoBom) }
    $old = @((Read-HostsFile $HostsFile).Rows)
    Start-Process -FilePath (Join-Path $env:WINDIR 'System32\notepad.exe') -ArgumentList "`"$HostsFile`""
    [void](Read-Host '  Поправь, сохрани файл и нажми Enter')
    if (-not (Test-Path -LiteralPath $HostsFile)) { Write-Err 'Файл hosts пропал'; if ($was) { [System.IO.File]::WriteAllBytes($HostsFile, $was); Write-Ok 'Вернул прежний' }; return }
    $now = Read-HostsFile $HostsFile
    foreach ($b in $now.Bad) { Write-Warn "hosts: $b" }
    if ($was -and [Convert]::ToBase64String($was) -ceq [Convert]::ToBase64String([System.IO.File]::ReadAllBytes($HostsFile))) {
        if (-not $now.Bad.Count) { Write-Ok "Файл не изменился, записей: $($old.Count)" }
        return
    }
    if ($was) { [System.IO.File]::WriteAllBytes($F.HostsBak, $was); Write-Info "Прежний файл: $($F.HostsBak)" }
    Clear-DnsClientCache
    $plus = @($now.Rows | Where-Object { $old -notcontains $_ }).Count; $minus = @($old | Where-Object { $now.Rows -notcontains $_ }).Count
    Write-Ok "Записей: было $($old.Count), стало $(@($now.Rows).Count) (+$plus / -$minus). Кэш DNS сброшен."
    if ($plus + $minus) { Write-Info 'Имена уже действуют. Браузер может помнить старое: открой сайт в новой вкладке или перезапусти его.' }
}

# =====================================================================
#   ПОЛНЫЙ СБРОС
# =====================================================================
function Invoke-FullReset {
    Write-Head 'Полный сброс'
    Write-Info '1 - очистить систему. Вернёт настройки Windows, как до VPN-tools:'
    Write-Info '    правила брандмауэра, DNS, IPv6, политика DoH, VPN, задания Планировщика, автозапуск AmneziaVPN,'
    Write-Info '    собранные конфиги и состояние. Твои настройки, списки и конфиг с ключом остаются.'
    Write-Info '2 - удалить все следы: то же, плюс файлы VPN-tools, включая твои настройки, списки и конфиг с ключом.'
    Write-Info '    Посторонние файлы в папке не трогаются.'
    $k = Read-Choice '  Что сделать? (1, 2, Enter - отмена)' ([ordered]@{ '^1$' = '1'; '^2$' = '2' }) 'Нужна цифра 1 или 2.'
    if (-not $k) { return }
    $all = $k -eq '2'
    $q = if ($all) { 'Удалить все следы, включая твои настройки и списки? Вернуть будет нельзя' } else { 'Очистить систему?' }
    if (-not (Confirm-Action $q)) { return }
    if (-not (Enter-ApplyLock 5)) { Write-Err $LockBusyText; return }
    try { Invoke-FullResetSteps -All:$all } finally { Exit-ApplyLock }
}

# Наши ли это документы: в папке может лежать чужой README.md (скрипт запустили из «Загрузок»)
function Test-OwnDoc ([string]$Path, [string]$Mark) {
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return $false }
    return "$(Get-Content -LiteralPath $Path -TotalCount 3 -Encoding UTF8)" -match $Mark
}

# Всё, что осталось в папке. Внутрь ссылок не заходит
function Get-LeftItems ([string]$Dir) {
    foreach ($i in @(Get-ChildItem -LiteralPath $Dir -Force -ErrorAction SilentlyContinue)) {
        if ($i.PSIsContainer -and -not (Test-Link $i.FullName)) { Get-LeftItems $i.FullName } else { $i.FullName }
    }
}

# Удалить свои файлы по списку, затем опустевшие папки. Никакого удаления папки со всем содержимым.
# VPN-tools.cmd и саму папку убирает команда после выхода. Возвращает, что не удалилось
function Remove-OwnFiles {
    $failed = @()
    # папка-ссылка: удаляется только ссылка, внутрь не заходим. Порядок - сначала вложенные
    $dirs = @($SecureDir, $ImportDir, $DataDir, $LogDir)
    foreach ($d in @($DataDir, $LogDir, $SecureDir, $ImportDir)) { if (Test-Link $d) { try { Remove-Link $d } catch { $failed += $d } } }

    $files = @()
    $files += @($F.Values)
    $files += @("$($F.TunSource).bak", "$($F.StopList).bak", "$($F.TunSource).swap", "$($F.StopList).swap", "$($F.State).bak", "$($F.State).new")
    if (Test-Path -LiteralPath $SecureDir) { $files += @(Get-ChildItem -LiteralPath $SecureDir -File -Force | ForEach-Object { $_.FullName }) }
    if (Test-Path -LiteralPath $DataDir) { $files += @(Get-ChildItem -LiteralPath $DataDir -Filter 'dns-backup.json*' -File -Force | ForEach-Object { $_.FullName }) }
    if (Test-Path -LiteralPath $ImportDir) { $files += @(Get-ChildItem -LiteralPath $ImportDir -Filter '*.conf' -File -Force | ForEach-Object { $_.FullName }) }
    $files += @(Get-ShortcutPaths | Where-Object { $_ -like "$Root*" })
    $files += @($LogFile, "$LogFile.old", "$($F.Settings).bak", "$($F.Settings).broken")
    foreach ($doc in @('README.md', 'CHANGELOG.md', 'LICENSE', 'CONTEXT.md', 'AUDIT-PROMPT.md', 'test-log.txt')) {
        $path = Join-Path $Root $doc
        if (Test-OwnDoc $path 'VPN-tools') { $files += $path }
    }
    $files += $PSCommandPath

    foreach ($f1 in @($files | Select-Object -Unique)) { if (Test-Path -LiteralPath $f1) { if (-not (Remove-StoreFile $f1)) { $failed += $f1 } } }
    foreach ($d in $dirs) {
        if ((Test-Path -LiteralPath $d) -and @(Get-ChildItem -LiteralPath $d -Force).Count -eq 0) {
            try { [System.IO.Directory]::Delete($d) } catch { $failed += $d }
        }
    }
    return $failed
}

function Invoke-FullResetSteps ([switch]$All) {
    $st = Get-State
    Write-Log 'INFO' '=== Полный сброс: начало ==='
    Repair-Audit
    [void](Remove-Lockdown)
    if (Get-TunnelService) { if (Remove-Tunnel) { Write-Ok 'VPN отключён, его служба удалена' } }
    Remove-StopNames 'off'
    if (Get-OpenTask) { Remove-OpenTask; Write-Ok 'Запуск без вопроса UAC и его ярлыки убраны' }
    if ((Get-VpnTask) -or (Test-OwnDoc $VpnCmdFile 'VPN-tools')) { Disable-VpnCommand; Write-Ok 'Команда vpn убрана' }
    foreach ($tn in @($TaskName, $RetryTaskName, $AdapterTaskName, $TunnelTaskName, $WatchTaskName, $PauseTaskName, $VpnTaskName, $GuardTaskName)) {
        if (-not (Get-ScheduledTask -TaskPath $TaskPath -TaskName $tn -ErrorAction SilentlyContinue)) { continue }
        if ($tn -eq $GuardTaskName -and (Test-LockdownActive)) { continue }          # блокировка не снялась - страховка ещё нужна
        Unregister-ScheduledTask -TaskPath $TaskPath -TaskName $tn -Confirm:$false
        Write-Ok "Задание «$tn» удалено"
    }
    try {
        $sch = New-Object -ComObject Schedule.Service
        $sch.Connect()
        $fName = $TaskPath.Trim('\')
        $fd = $sch.GetFolder("\$fName")
        if ($fd.GetTasks(1).Count -eq 0 -and $fd.GetFolders(0).Count -eq 0) { $sch.GetFolder('\').DeleteFolder($fName, 0); Write-Ok "Папка «$fName» в Планировщике удалена" }
    } catch { }
    foreach ($g in @($StopGroup, $SysGroup)) {
        $r = @(Get-NetFirewallRule -Group $g -ErrorAction SilentlyContinue)
        if ($r.Count) { $r | Remove-NetFirewallRule; Write-Ok "Удалены правила «$g»: $($r.Count)" }
    }
    $n = Remove-WslRules
    if ($n) { Write-Ok "Удалены правила для WSL: $n" }
    $lost = -not (Test-Path $F.DnsBackup) -and (Get-DnsVariant) -ne 1            # папку data удаляли: прежние настройки неизвестны
    if ($lost) { foreach ($a in (Get-HardwareAdapters)) { $i = [pscustomobject]@{ Alias = $a.Name; Guid = "$($a.InterfaceGuid)"; Static = ''; IPv6 = $false }; if (-not (Restore-AdapterDns $i)) { Restore-OffDns $i } } }
    if ((Test-Path $F.DnsBackup) -or $lost) { Restore-Dns -NoPrompt -Final } else { Write-Info 'DNS в Windows сейчас настраивает она сама - возвращать нечего' }
    if ($lost -and -not @(Get-PhysV6On).Count) { Write-Warn 'IPv6 на сетевых картах выключен. Выключал не ты, а VPN-tools - включи: 4-5-y' }
    Restore-DohTemplates -All
    foreach ($al in @(Get-StateList 'V6Off')) {
        Enable-NetAdapterBinding -Name $al -ComponentID ms_tcpip6 -ErrorAction SilentlyContinue
        if ((Get-NetAdapterBinding -Name $al -ComponentID ms_tcpip6 -ErrorAction SilentlyContinue).Enabled) { Write-Ok "${al}: IPv6 снова включён, как было до VPN-tools" }
        elseif (Get-NetAdapter -Name $al -ErrorAction SilentlyContinue) { Write-Warn "${al}: IPv6 не включился. Включи сам: Win+R -> ncpa.cpl -> свойства адаптера -> галочка «IP версии 6 (TCP/IPv6)»." }
    }
    if ($st.AmneziaAutostartWas -eq 'Automatic') {
        foreach ($s in @(Get-Service -ErrorAction SilentlyContinue | Where-Object { $_.Name -match 'AmneziaVPN' -and $_.Name -notlike 'AmneziaWGTunnel*' })) {
            Set-Service -Name $s.Name -StartupType Automatic -ErrorAction SilentlyContinue
            Write-Ok "$($s.Name): автозапуск возвращён"
        }
    }
    $del = @($F.State, "$($F.State).bak", "$($F.State).new", $F.Outages, $F.StopNames, $F.Settings, "$($F.Settings).bak", "$($F.Settings).broken", $F.DnsCache, $F.TunSource, "$($F.TunSource).bak", "$($F.StopList).bak", $F.Current, $F.Previous, $F.New, "$($F.TunSource).swap", "$($F.StopList).swap",
             (Join-Path $AwgStoreDir "$TunnelName.conf.dpapi"), (Join-Path $AwgStoreDir "$TunnelName.conf"))
    $del += @(Get-ChildItem -Path $DataDir -Filter 'dns-backup.json*' -File -ErrorAction SilentlyContinue | ForEach-Object { $_.FullName })
    $n = 0
    $left = @()
    foreach ($d in $del) { if (Test-Path $d) { if (Remove-StoreFile $d) { $n++ } else { $left += $d } } }
    Write-Ok "Удалено служебных файлов: $n"
    if ($left.Count) { Write-Warn "Не удалились: $($left -join ', ')" }
    Write-Log 'INFO' '=== Полный сброс: готово ==='
    Write-Ok 'Система очищена.'
    Write-Host ''
    if (-not $All) {
        Write-Info "В папке ${Root} остались ссылки, конфиг подключения (с ключом), свои домены и IP, исключения, журнал."
        Write-Ok 'Чтобы настроить заново - мастер (M в главном меню).'
        return
    }
    if ((Test-LockdownActive) -or (Get-TunnelService)) {
        Write-Err 'Файлы не удаляю: блокировка или туннель не убрались. Перезагрузи ПК и повтори сброс.'
        return
    }
    $failed = @(Remove-OwnFiles)
    # дальше только Write-Host: запись в журнал создала бы его заново
    $cmdFile = Join-Path $Root 'VPN-tools.cmd'
    $delCmd = ''
    if (Test-OwnDoc $cmdFile 'vpn-tools\.ps1') { $delCmd = "del /f /q `"$cmdFile`" & " }
    $left = @(Get-LeftItems $Root | Where-Object { -not ($delCmd -and $_ -eq $cmdFile) })
    if ($failed.Count) { Write-Host "  [!]  Не удалились: $($failed -join ', ')" -ForegroundColor Yellow }
    if ($left.Count) {
        Write-Host "  [!]  Посторонние файлы не тронуты ($($left.Count)), папка ${Root} остаётся:" -ForegroundColor Yellow
        foreach ($x in @($left | Select-Object -First 10)) { Write-Host "       $x" }
    }
    Write-Host '  [OK] Файлы VPN-tools удалены. Скрипт закроется через 3 секунды.' -ForegroundColor Green
    Write-Host '       AmneziaWG остаётся. Удалить его: winget uninstall --id Amnezia.AmneziaWG --exact'
    Start-Process -FilePath (Join-Path $env:WINDIR 'System32\cmd.exe') -WorkingDirectory $env:windir -WindowStyle Hidden `
        -ArgumentList "/c `"$Sys32\timeout.exe`" /t 3 /nobreak >nul & ${delCmd}rmdir `"$Root`""
    Start-Sleep -Seconds 1
    exit
}

# =====================================================================
#   МАСТЕР ПЕРВОЙ НАСТРОЙКИ
# =====================================================================
function Write-Step ([int]$N, [int]$Total, [string]$Title, [string[]]$Explain) {
    Write-Host ''
    Set-StateValue 'WizardStep' $N
    Write-Host "=== Шаг $N$(if ($Total -gt 0) { " из $Total" }). $Title ===" -ForegroundColor Cyan
    foreach ($l in $Explain) { Write-Info $l }
}

function Invoke-WizardStopList ([int]$N, [int]$Total) {
    Write-Step $N $Total 'Стоп-лист' @('Сайты, которые НИКОГДА не должны открываться напрямую - даже если VPN упал или выключен.',
        'Например, сервисы, которые блокируют аккаунт за вход из России. Источники: ссылка на список и свои домены и IP.')
    if (Confirm-Action 'Задать ссылку на стоп-лист?') {
        $u = Read-UrlSetting $F.StopUrl
        if ($u) { [void](Save-ListFromUrl $u $F.StopList) }
    }
    if (Confirm-Action 'Открыть свои файлы стоп-листа (домены и IP)?') {
        Open-UserFile $F.StopDomains -Edit; Open-UserFile $F.StopIps -Edit
        [void](Read-Host '  Сохрани файлы и нажми Enter')
    }
    if (Test-StopOnly) {
        Write-Info 'Если на этом ПК есть другой VPN, впиши IP его сервера в исключения - иначе он может не подключиться.'
        if (Confirm-Action 'Открыть файл исключений?') { Open-UserFile $F.StopExclude -Edit; [void](Read-Host '  Сохрани файл и нажми Enter') }
    }
    $script:StopApplied = $null
    Update-StopRules
    Sync-TunnelWithStop
}

function Invoke-Wizard {
    Write-Head 'Мастер первой настройки'
    Write-Info 'Проведу по шагам. На каждом объясню, зачем он нужен. Любой шаг можно пропустить и сделать потом из меню.'
    $from = 1
    $last = [int]"0$((Get-State).WizardStep)"
    if ($last -gt 1) { Write-Host ''; if (Confirm-Action "В прошлый раз мастер остановился на шаге $last. Продолжить с него?") { $from = $last } }

    if ($from -le 1) {
    Write-Step 1 0 'Режим работы' @('VPN + стоп-лист - скрипт управляет VPN (AmneziaWG): нужные сайты через VPN, остальное напрямую.',
        'Только стоп-лист - VPN скриптом не управляется (другой VPN или никакого); только запрет сайтов без VPN.')
    Set-WorkMode
    }
    $so = Test-StopOnly
    $total = if ($so) { 5 } else { 12 }

    if ($so) {
        if ($from -le 2) {
            Write-Step 2 $total 'DNS: роутер и свои домены' @('Через какой DNS узнавать IP своих доменов стоп-листа.',
                'В этом режиме DNS через VPN нет: свои домены можно узнать только через системный DNS. Без него работают только свои IP.',
                "Сейчас DNS $(Get-DnsEncText). Если он не шифруется, провайдер увидит запросы к этим доменам.")
            $q = Get-RouterQuestion
            if ($q.Need) { Set-RouterDns } else { Write-Info $q.Why }
            Set-SystemDnsMode
        }
        if ($from -le 3) {
            Write-Step 3 $total 'Сетевые адаптеры' @('На какие адаптеры (Ethernet, Wi-Fi) ставить стоп-лист. По умолчанию - на все физические.',
                'Адаптеры других VPN не трогаются - через них сайты из стоп-листа открываются.')
            Show-AdapterView -NoOpen
            if (Confirm-Action 'Изменить выбор?') { Select-Adapters }
        }
        if ($from -le 4) { Invoke-WizardStopList 4 $total }
        Write-Step 5 $total 'Автообновление' @('Раз в неделю скрипт сам скачает свежий стоп-лист и применит его (только когда ты вошёл в Windows).')
        if (Confirm-Action 'Включить автообновление?') { Enable-Schedule }
        Set-StateValue 'WizardStep' 0
        Write-Head 'Готово. Итоговая проверка'
        Invoke-FullCheck
        return
    }

    if ($from -le 2) {
        Write-Step 2 $total 'AmneziaVPN' @('Если на этом ПК стоит AmneziaVPN, её KillSwitch и маршруты мешают туннелю VPN-tools.')
        if (Test-AmneziaVpnRunning) { if (Confirm-Action 'AmneziaVPN запущена. Остановить?') { Stop-AmneziaVpn } }
        else { Write-Ok 'AmneziaVPN не запущена' }
        if (@(Get-Service -ErrorAction SilentlyContinue | Where-Object { $_.Name -match 'AmneziaVPN' -and "$($_.StartType)" -eq 'Automatic' }).Count) { Switch-AmneziaVpnAutostart }
    }
    if ($from -le 3) {
        Write-Step 3 $total 'AmneziaWG' @('VPN-tools управляет туннелем через программу AmneziaWG (версия 3.1 или новее).')
        if (-not (Test-Path $AwgExe)) { Write-Err "Не найден $AwgExe. Установи AmneziaWG с amnezia.org и запусти мастер снова: он продолжит с этого шага."; return }
        Write-Ok 'AmneziaWG установлен'
    }
    if ($from -le 4) {
        Write-Step 4 $total 'Конфиг подключения' @('Файл .conf от VPN-сервиса или своего сервера: в нём адрес сервера и ключи.',
            'Скрипт сохранит его в защищённую папку и дальше будет менять только список адресов.')
        if (Test-Path $F.Base) {
            Write-Ok "Конфиг уже есть (сервер $(Hide-Host (Read-AwgConf $F.Base).EpHost))"
            if (Confirm-Action 'Заменить на другой?') { Import-AwgConf -NoBuild }
        } else { Import-AwgConf -NoBuild }
        if (-not (Test-Path $F.Base)) { Write-Err 'Мастер остановлен: без конфига дальше нельзя. Появится файл .conf - запусти мастер снова (M): он продолжит с этого шага.'; return }
    }
    if ($from -le 5) {
        Write-Step 5 $total 'Список сайтов для VPN' @('Ссылка на готовый список адресов сайтов, которые должны идти через VPN (например, с iplist.opencck.org).',
            'Всё, чего нет в списке, идёт напрямую - так быстрее и не ломает российские сайты.')
        if (Test-Path $F.TunUrl) { Write-Info "Сейчас: $(Get-ListUrl $F.TunUrl)" }
        if (Confirm-Action 'Задать или изменить ссылку?') { [void](Read-UrlSetting $F.TunUrl) }
    }
    if ($from -le 6) {
        Write-Step 6 $total 'Свои домены и IP для VPN' @('Если нужного сайта нет в списке - впиши его домен или IP в свой файл.',
            'По одному на строку; поддомены (www.) - отдельной строкой. Домены можно добавить и в зашифрованный список: 2-4-1.')
        if (Confirm-Action 'Открыть файлы сейчас?') {
            Open-UserFile $F.MyDomains -Edit; Open-UserFile $F.MyIps -Edit
            [void](Read-Host '  Сохрани файлы и нажми Enter')
        }
    }
    if ($from -le 7) {
        Write-Step 7 $total 'DNS: роутер и свои домены' @('Шифрует ли роутер DNS и через какой DNS узнавать IP своих доменов, кроме DNS-серверов в туннеле.')
        $q = Get-RouterQuestion
        if ($q.Need) { Set-RouterDns } else { Write-Info $q.Why }
        Set-SystemDnsMode
    }
    if ($from -le 8) {
        Write-Step 8 $total 'Сетевые адаптеры' @('На какие адаптеры (Ethernet, Wi-Fi) ставить защиту. По умолчанию - на все подходящие.')
        Show-AdapterView -NoOpen
        if (Confirm-Action 'Изменить выбор?') { Select-Adapters }
    }
    if ($from -le 9) {
        Write-Step 9 $total 'Подключение' @('Скачаю список, соберу конфиг и подключу VPN.',
            'На 10-60 секунд интернет будет полностью закрыт, чтобы ничего не ушло мимо VPN.')
        if (Confirm-Action 'Подключить сейчас?') {
            $url = Get-ListUrl $F.TunUrl
            if ($url) { [void](Save-ListFromUrl $url $F.TunSource) }
            Update-TunnelList -NoPrompt
            if (-not (Test-TunnelAlive)) {
                Write-Err 'VPN не подключился. Смотри сообщения выше и журнал (7-4). Частые причины:'
                Write-Info 'запущена AmneziaVPN (7-6-1); конфиг устарел или сервер не работает (новый конфиг - 4-1).'
                Write-Info 'Исправишь - запусти мастер снова (M): он продолжит с этого шага.'
                return
            }
        }
    }
    if ($from -le 10) { Invoke-WizardStopList 10 $total }
    if ($from -le 11) {
        Write-Step 11 $total 'Автообновление' @('Раз в неделю скрипт сам скачает свежие списки и применит их (только когда ты вошёл в Windows).')
        if (Confirm-Action 'Включить автообновление?') { Enable-Schedule }
    }
    # DNS - последним: к этому шагу всё скачано, а VPN уже проверен
    Write-Step 12 $total 'DNS' @('DNS - это «телефонная книга» интернета: по имени сайта узнаётся его адрес.',
        'Обычный DNS видит и подменяет провайдер. Вариант 3 шифрует запросы и отправляет их через VPN.',
        'Если роутер сам шифрует DNS и фильтрует (AdGuard и т.п.), оставь вариант 1: иначе ПК пойдёт мимо роутера.')
    if (Test-TunnelAlive) { Set-DnsVariant } else { Write-Info 'VPN не подключён, поэтому DNS пока не меняю. Подключишь - выбери вариант: 4-2.' }
    Set-StateValue 'WizardStep' 0

    Write-Head 'Готово. Итоговая проверка'
    Invoke-FullCheck
}

# =====================================================================
#   СПРАВКА (H в каждом разделе)
# =====================================================================
function Show-Help ([string]$Topic) {
    $h = @{}
    $h['main'] = @'
VPN-tools - справка
  Что делает программа. Нужные сайты идут через VPN, остальные - напрямую. Сайты «только через VPN» без VPN не
  открываются никогда, даже если VPN упал. DNS можно зашифровать, списки сайтов обновляются сами.

  Как набирать
    2-9      раздел 2, пункт 9. Можно из любого раздела: сначала сотри номер, который уже стоит в строке (Backspace).
    2-9-y    то же с ответом «да». На русской раскладке - 2-9-н. С ответом «нет» (n или т) пункт отменяется.
    4-2-3    то же с вариантом. Что можно дописать, написано под названием пункта, когда он запускается.
    5-1-y,3  несколько пунктов подряд, через запятую. Ошибка в строке - не запускается ничего. Esc останавливает между
             пунктами, в конце - итог по каждому. Удаление и сброс всегда спрашивают сами.
  Слова (работают в любом разделе)
    vpn      включить или выключить VPN. Точнее: vpn on, vpn off, vpn off 10 (на 10 минут), vpn restart (подключить заново)
    test     3,6-4-y,copy: проверить всё, потом три сайта с VPN и без него, отчёт - в буфер обмена
    copy     скопировать всё, что на экране с запуска или с последней очистки. В тексте могут быть твои сайты и IP
    c  очистить экран    cl  очистить журнал    m  мастер    h  справка    q  выход
    Русские буквы на тех же клавишах тоже годятся: мзт, еуые, сщзн, с, сд, ь, р, й.
  Просто Enter - показать меню. После отчётов и copy оно само не печатается, чтобы итог остался на виду. Прокрутка: колесо мыши или Ctrl+Shift+PgUp / PgDn.

  1 VPN                Туннель «vpntools» программы AmneziaWG. При включении ждёт сервер до минуты и проверяет, что сайты и
                       DNS идут через туннель. Сервер молчит - пробует все его адреса, VPN остаётся включённым и ждёт.
                       Раз в 10 минут задание «Присмотр за VPN» проверяет, не сменился ли адрес сервера.
                       1-y или vpn-y - подключить заново, 1-n - выключить: что бы ни было сейчас.
                       vpn off 10 - выключить на 10 минут. Потом VPN включится сам, даже если окно закрыто.
                       Выключать и включать можно и в окне AmneziaWG: скрипт это заметит и переспросит.
  2 Сайты              Что идёт через VPN, а что без VPN закрыто. Подробно - зайди в раздел и нажми H.
  3 Проверить всё      Программы, брандмауэр, VPN, списки, адаптеры, DNS, IPv6, внешний IP. У каждой проблемы - номер
                       пункта, где её исправить. Правила брандмауэра проверяются делом: на пару секунд запрещается один порт
                       роутера и скрипт стучится в него.
  4 Настройки          Файл подключения, DNS, порт 53, IPv6, адаптеры, режим работы, ярлык.
  5 Обновить списки    Сейчас или по расписанию.
  6 Проверить сайт     Номер из предложенных или свой домен, IP, ссылка. Показывает, что ответил каждый DNS, есть ли адреса
                       в списках, куда идёт маршрут и открывается ли сайт. Может проверить и с VPN, и без него: VPN на
                       10-20 секунд выключится и включится снова. Имена из зашифрованных списков не предлагаются.
  7 Помощь и ремонт    Нет интернета, Wi-Fi со страницей входа, мой IP, журнал, обрывы, перенос списков, сброс.
  8 Файл hosts         Свои имена для адресов: домашние сайты, NAS. Действует при любом DNS, с VPN и без него. Открывается в
                       Блокноте, прежний файл сохраняется, ошибки в строках скрипт покажет.

  Вверху экрана: VPN, через какую сетевую карту идёт обычный интернет, защита сайтов «только через VPN», DNS и списки.
  Зелёное - в порядке. Красные и жёлтые строки со знаками !!! - то, на что надо обратить внимание, с номером пункта.
  В режиме «только стоп-лист» (4-8) пункты про VPN скрыты.
'@
    $h['sites'] = @'
2 Сайты - справка
  Два способа открывать сайт:
    через VPN         с VPN идёт через него, без VPN - напрямую
    только через VPN  с VPN идёт через него, без VPN не открывается совсем. Другое название - стоп-лист
  Любая правка действует после «Применить» (9). Скрипт сам предлагает это сразу после правки.

  1 Добавить сайт
    Домен, ссылка или IP (1.2.3.4, 1.2.3.0/24, 1.2.3.10-1.2.3.20), можно несколько через пробел. www.example.com и другие
    поддомены - отдельно. Имя можно хранить зашифрованным: тогда его нет ни в файлах, ни в журнале.
  2 Мои сайты
    Все, что добавил ты сам, кроме зашифрованных. Номер - сменить способ или убрать. Часть имени - найти: git, claude.
  3 Готовые списки
    Ссылка с iplist.opencck.org: отмечаешь там сайты или категории и копируешь ссылку. Формат любой, скрипт сам возьмёт
    нужный. С других сайтов - формат amnezia или json. Enter - оставить ссылку, 0 - убрать её вместе со списком.
    Для списка «только через VPN» здесь же видны правила, адаптеры, закрытые имена и исключения.
  4 Зашифрованный список
    Домены хранятся зашифрованными для твоей учётной записи Windows (data\secure\domains.dat). -N - удалить номер N.
    Имена из него не попадают в файлы, журнал и подсказки. «Только через VPN» закрываются по адресам, а не по именам:
    таблицу имён Windows может прочитать любая программа.
  5 Мои сайты в Блокноте
    1 - домены через VPN, 2 - домены только через VPN, 3 - IP через VPN, 4 - IP только через VPN.
    По одному на строку или через запятую, # - комментарий.
    Блокнот открывается с правами администратора, и только так: по этим файлам скрипт решает, что закрыто без VPN. Если бы
    их мог менять кто угодно, любая программа сняла бы защиту с сайта одной строкой. Поэтому файл, открытый из Проводника,
    не сохранится: открывай его здесь. То же с исключениями (6) и DNS-серверами (4-3).
  6 Никогда не закрывать
    Адреса, которые не закрываются, даже если они есть в списках: например, IP сервера другого VPN на этом ПК.
    Домен здесь - его имя находится и без VPN. Шире /16 - только с подтверждением, шире /6 - никогда.
  7 Выключить защиту на время
    Сайты «только через VPN» открываются без VPN. Enter - 30 минут, 0 - пока не включишь сам. Потом защиту включит задание
    Планировщика, даже если окно закрыто. Обновление по расписанию выключенную защиту не включает.
  8 Удалить правила защиты
    По номеру или все. Ссылка и свои сайты остаются, поэтому следующее «Применить» создаст правила заново.
  9 Применить изменения
    Собирает адреса: готовый список, свои IP и свои домены. Домены узнаются через все DNS сразу; адреса, которые сайт отдавал за
    последние 7 дней, тоже остаются - у больших сайтов они всё время разные. Адреса не изменились - VPN не перезапускается.
    Изменились - интернет на 10-60 секунд закрывается, чтобы ничего не ушло мимо VPN; сервер не ответил - откат.
    Потом ставятся правила брандмауэра (сначала новые, затем удаляются старые) и закрываются имена.

  Как закрыты сайты «только через VPN». Правила Брандмауэра Windows (группа «VPN-tools: стоп-лист») запрещают соединения с их
  адресами через сетевые карты. Имена этих сайтов Windows спрашивает только через VPN (DNS 9.9.9.10 и 94.140.14.140), поэтому
  без VPN сайт не найдётся, даже если переехал на новый адрес. А с VPN новый адрес пойдёт мимо него, пока не обновишь
  списки: 5-1. Увидеть это можно в «Проверить сайт» (6). Браузер со своим «безопасным DNS» таблицу имён обходит.
  Файрвол антивируса (ESET и другие) может отменить правила Windows: тогда вверху красная строка.
'@
    $h['settings'] = @'
4 Настройки - справка
  1 Подключение
    Файл .conf от VPN-сервиса или своего сервера. Положи его в data\import и нажми Enter - после импорта файл оттуда удалится.
    Или вставь путь: правой кнопкой по файлу -> «Копировать как путь». Прежний рабочий файл сохраняется: новый сервер не
    ответил - скрипт вернёт прежний, а новый оставит в data\secure\base-failed.conf.
  2 DNS
    1 Как в настройках Windows. Возвращает DNS и политику, какие были до скрипта. Лучший вариант, если DNS шифрует роутер
      или нужны домашние имена, которые знает только он. IPv6 остаётся выключенным, пока стоит стоп-лист: включить - 4-5-y.
    2 Шифрованный, напрямую. Провайдер не видит, какие сайты ты ищешь, но видит, к какому DNS ты обращаешься.
    3 Шифрованный, через VPN. Лучший вариант, если роутер DNS не шифрует. VPN завис или выключен - Windows спросит запасные
      серверы напрямую.
    В вариантах 2 и 3 Windows не обращается к DNS без шифрования ни через какой адаптер (политика DoHPolicy = 3), порт 53
    закрыт, новый адаптер получает тот же DNS сам. ПК идёт мимо DNS роутера: имена домашних устройств не находятся, их
    можно вписать в файл hosts (пункт 8 главного меню).
  3 DNS-серверы
    Файл dns-servers.txt: раздел [через VPN] и раздел [напрямую]. После правки скрипт проверит серверы; ошибка - работает
    прежний список. Стёр всё - вернутся стандартные: Quad9, Cloudflare, Google.
  4 Порт 53
    1 - открыть или закрыть. Нужен программам со своим DNS; сама Windows остаётся на шифрованном.
    2 - слушать до 10 минут, какие программы стучатся на закрытый порт 53.
  5 IPv6 - VPN его не передаёт, поэтому лучше выключить.
  6 Адаптеры
    A - авто: все физические, и новые тоже. Номера - вручную. [x] защищается, [*] выбран, но сейчас выключен, [ ] не выбран.
    Адаптеры VPN не трогаются никогда.
  7 DNS роутера
    1 - шифрует ли роутер DNS (AdGuard Home и т.п.): скрипт этого не видит. Ответ действует
        в той сети, где дан, а кабель и Wi-Fi одного роутера - две разные: подключи оба и набери 4-7-1-y один раз.
    2 - узнавать ли адреса своих сайтов ещё и через него. A - только если DNS шифруется, Y - да, N - нет.
  8 Режим работы
    VPN и стоп-лист или только стоп-лист: тогда VPN любой другой, а скрипт только закрывает сайты без VPN.
  9 Ярлык и запуск без вопроса Windows
    Задание Планировщика «Open VPN-tools» открывает окно сразу с правами администратора. Без вопроса сработают ярлык,
    VPN-tools.cmd в папке программы и команда vpn (11). С вопросом - vpn-tools.ps1 напрямую и копия VPN-tools.cmd в другой
    папке.
  10 Защита внутри WSL
    Есть, только если установлена WSL (Linux в Windows). Обычные правила на неё и на Docker не действуют, поэтому ставятся
    отдельные: сайты «только через VPN» закрыты там всегда, даже при включённом VPN. Y - закрыть, N - не трогать.
  11 Команда vpn для других скриптов
    vpn on, vpn off, vpn off 10, vpn restart и vpn status в любом окне и в других скриптах, без вопроса Windows.
    Команда ничего не спрашивает, ждёт результата и возвращает код выхода: 0 - готово. Просто vpn открывает это окно.
    Цена: любая программа на этом ПК сможет молча выключить VPN. Сайты «только через VPN» и тогда закрыты. Подробно - README.
'@
    $h['update'] = @'
5 Обновить списки - справка
  1 Обновить сейчас
    Скачивает оба готовых списка и применяет. Не скачалось - остаётся прежний файл. Адресов стало меньше половины - спросит.
    Адреса для VPN не изменились - VPN не перезапускается.
  2 Обновлять по расписанию
    День недели и время. Работает, когда ты вошёл в Windows; пропущенный запуск - при следующем входе. VPN выключен -
    пропускает и повторяет через час, до трёх раз. Ошибка - уведомление Windows. Можно запускать, только когда ты не за ПК.
    Итог последнего запуска - справа от пункта, причина - на его экране и в «Проверить всё» (3).
  3 Выключить - удаляет задание.
  4 Запустить задание сейчас - проверить, что оно работает. Ждёт, когда ты отойдёшь от ПК, - так и напишет.
'@
    $h['repair'] = @'
7 Помощь и ремонт - справка
  1 Нет интернета
    По шагам: аварийная блокировка, кабель и Wi-Fi, роутер, интернет по адресу, имена сайтов, VPN. На каждой поломке -
    что случилось и что сделать; то, что скрипт умеет, он предложит сделать сам.
    Аварийная блокировка - правило брандмауэра на время перезапуска VPN: закрывает интернет, чтобы ничего не ушло мимо VPN.
    Снимается сама; прервали посередине - её снимет задание Планировщика через 5 минут или при входе в Windows.
  2 Wi-Fi со страницей входа
    На 30 минут (или сколько скажешь) включает обычный DNS, иначе страница входа гостиницы или поезда не откроется.
  3 Мой внешний IP
    Через VPN и напрямую, с выводом: «это IP VPN-сервера», «запрос пошёл мимо туннеля» или почему не вышло.
  4 Журнал
    В строке: время, важность, кто писал (окно, авто, адаптеры, вход, присмотр) и что. Ключи не пишутся.
  6 Программа AmneziaVPN
    Её запрет интернета и маршруты мешают этому VPN. 1 - закрыть её и остановить службу, 2 - автозапуск.
  7 Перенести списки
    Файл VPN-tools-lists.txt на рабочем столе: ссылки, свои сайты, исключения. На другом ПК они добавятся к тому, что там
    есть, ничего не удаляя. Домены из зашифрованного списка в файл не попадают: скрипт напишет, сколько их.
  8 Вернуть прошлые списки - меняет местами текущий и прошлый скачанные списки. Повтор вернёт нынешние.
  9 Полный сброс
    1 - очистить систему: правила, DNS, IPv6, VPN и задания - как до скрипта. Твои списки и файл подключения остаются.
    2 - удалить все следы: то же и файлы VPN-tools вместе с твоими списками. Посторонние файлы не трогаются.
  10 Обрывы VPN
    Когда сервер не отвечал 10 секунд и дольше: начало, конец, сколько и на каком адресе сервера. Последние 50 и итог за неделю.
    7-10-y - перейти на другой адрес того же сервера: сначала пробуются те, где обрывов было меньше.
'@
    Write-Host ''
    Write-Host $h[$Topic]
}

# =====================================================================
#   СОСТОЯНИЕ ДЛЯ МЕНЮ
# =====================================================================
function Clear-LogFile {
    Write-Head 'Очистка журнала'
    if (-not (Test-Path $LogFile)) { Write-Ok 'Журнал и так пуст'; return }
    Write-Info ("Размер: {0:N0} КБ" -f ((Get-Item $LogFile).Length / 1KB))
    if (Confirm-Action 'Очистить журнал?') {
        Remove-Item $LogFile -Force
        Remove-Item "$LogFile.old" -Force -ErrorAction SilentlyContinue
        Write-Log 'INFO' 'Журнал очищен'
        Write-Host '  [OK] Журнал очищен' -ForegroundColor Green
    }
}

function Open-Readme {
    $rd = Join-Path $Root 'README.md'
    if (-not (Test-Path $rd)) { Write-Err "Нет файла $rd"; return }
    if (Test-Path 'Registry::HKEY_CLASSES_ROOT\.md') { Open-UserFile $rd } else { Start-Process notepad.exe -ArgumentList "`"$rd`"" }
}

# Через что идёт обычный интернет. Запасной DNS никогда не бывает в туннеле, поэтому маршрут к нему и есть прямой путь
function Get-DirectText { return (Get-Snap 'прямой путь' { Find-DirectText }) }
function Find-DirectText {
    $a = "$((Find-NetRoute -RemoteIPAddress $DnsReserve[0] -ErrorAction SilentlyContinue | Where-Object { $_.InterfaceAlias } | Select-Object -First 1).InterfaceAlias)"
    if (-not $a) { return 'сети нет' }
    $more = @(Get-GatewayAdapters | Where-Object { $_.Name -ne $a -and $_.Name -ne $TunnelName -and $_.Description -notmatch $TunnelPattern } | ForEach-Object { $_.Name })
    return "$a$(if (Test-OtherAdapter $a) { ' - это другой VPN' })$(if ($more.Count) { ". Подключены ещё: $($more -join ', ')" })"
}
function Get-VpnStateText {
    $aw = Get-AwgStatus
    if (-not $aw.Up) { if ($aw.Running) { return 'СЛУЖБА НЕ ОТВЕЧАЕТ' } else { return "выключен$(Get-PauseText 'VpnPause')" } }
    if (Test-FreshHandshake $aw) { return "подключён, сервер ответил $($aw.HandshakeAge) с назад" }
    return 'СЕРВЕР НЕ ОТВЕЧАЕТ, жду его'
}

function Get-ScheduleText { return (Get-Snap 'расписание' { Find-ScheduleText }) }
function Find-ScheduleText {
    $t = Get-ScheduledTask -TaskPath $TaskPath -TaskName $TaskName -ErrorAction SilentlyContinue
    if (-not $t) { return 'автообновление выключено' }
    $ti = $t | Get-ScheduledTaskInfo
    $next = if ($ti.NextRunTime) { $ti.NextRunTime.ToString('dd.MM HH:mm') } else { '?' }
    $rt = Get-RetryText
    return "$(if ($rt) { "$rt, " })следующее $next, $((Get-AutoResult $ti).Text)"
}

function Get-AvText ([switch]$Autostart) { return (Get-Snap "amnezia $Autostart" { Find-AvText -Autostart:$Autostart }) }
function Find-AvText ([switch]$Autostart) {
    $svc = @(Get-Service -ErrorAction SilentlyContinue | Where-Object { $_.Name -match 'AmneziaVPN' -and $_.Name -notlike 'AmneziaWGTunnel*' })
    if ($svc.Count -eq 0) { if ($Autostart) { return 'нет' } else { return 'не установлена' } }
    if ($Autostart) { if (@($svc | Where-Object { "$($_.StartType)" -eq 'Automatic' }).Count) { return 'включён' } else { return 'выключен' } }
    if (Test-AmneziaVpnRunning) { return 'ЗАПУЩЕНА' }
    return 'не запущена'
}

function Get-StopStateText {
    $r = @(Get-GroupRules $StopGroup)
    if ($r.Count -eq 0) { return 'не настроена' }
    if (@($r | Where-Object { "$($_.Enabled)" -ne 'True' }).Count) { return "ВЫКЛЮЧЕНА$(Get-PauseText 'StopPause')" }
    if (Test-FirewallBad) { return 'НЕ РАБОТАЕТ' }
    $st = Get-State
    return "включена, без VPN закрыто: $(Get-CountText $st.StopCount 'адрес' 'адреса' 'адресов')$(if ($st.NamesCount -and "$($st.NamesReal)" -in 'ok', 'unknown', 'skip') { ", $(Get-CountText $st.NamesCount 'имя' 'имени' 'имён')" })"
}

function Get-ReadyListText {
    $a = "только через VPN: $(if (Get-ListUrl $F.StopUrl) { Get-ListDateText $F.StopList } else { 'нет' })"
    if (Test-StopOnly) { return $a }
    return "через VPN: $(if (Get-ListUrl $F.TunUrl) { Get-ListDateText $F.TunSource } else { 'нет' }), $a"
}
function Get-OwnSitesText { return (Get-Snap 'мои сайты' { $s = @(Get-OwnSites); "через VPN: $(@($s | Where-Object { $_.Side -eq 'Tun' }).Count), только через VPN: $(@($s | Where-Object { $_.Side -eq 'Stop' }).Count)" }) }
function Get-SecretText { return (Get-Snap 'зашифрованные' { $s = Get-SecretDomains; if ($s.Broken) { 'НЕ ЧИТАЕТСЯ' } else { "сайтов: $(@($s.Tunnel).Count + @($s.Stop).Count)" } }) }
# Что не применено: одна причина для меню и шапки. Пусто - всё применено
function Get-ApplyReason { return (Get-Snap 'правки' { $r = Get-RepeatReason 'Tun'; if (-not $r) { $r = Get-RepeatReason 'Stop' }; $r }) }
function Get-ApplyHint {
    $r = @(Get-ApplyReason | Where-Object { $_ })
    if ($r.Count) { return $r[0].Short }
    return 'всё применено'
}

# Строка шапки: название, что с ним сейчас, цвет
function Write-HeadLine ([string]$Name, [string]$Text, [string]$Color) {
    Write-Host ('  {0,-9} ' -f $Name) -NoNewline -ForegroundColor DarkGray
    Write-Host $Text -ForegroundColor $Color
}
function Show-Header {
    $so = Test-StopOnly
    $st = Get-State
    $fwBad = (Test-FirewallBad) -and (@(Get-GroupRules $StopGroup).Count -or @(Get-Dns53Rules).Count)
    if ($so) { Write-HeadLine 'VPN' 'управляет другая программа (режим «только стоп-лист»)' 'DarkGray' }
    else {
        $vpn = Get-VpnStateText
        $script:ShownVpn = [bool](Get-AwgStatus).Running
        $near = @(Get-OtherTunnels)
        Write-HeadLine 'VPN' "$vpn$(if ($near.Count) { ". Рядом включён $($near -join ', ')" })" $(if ($vpn -like 'подключён*') { 'Green' } else { 'Yellow' })
    }
    $net = Get-DirectText
    Write-HeadLine 'Интернет' $net $(if ($net -eq 'сети нет') { 'Yellow' } else { 'Gray' })
    $stop = Get-StopStateText
    Write-HeadLine 'Защита' $stop $(if ($fwBad -or $stop -cmatch '^(ВЫКЛЮЧЕНА|НЕ РАБОТАЕТ)') { 'Red' } elseif ($stop -eq 'не настроена') { 'Yellow' } else { 'Green' })
    $v6 = @(Get-PhysV6On).Count
    $p53 = Get-Dns53State
    if ($fwBad -and $p53 -eq 'закрыт') { $p53 = 'запрет НЕ РАБОТАЕТ' }
    $enc = Get-DnsEncryption
    Write-HeadLine 'DNS' "$(Get-DnsEncText -Short)$(if ($p53 -ne 'нет правил') { "; порт 53: $p53" }); IPv6 $(if ($v6) { 'ВКЛЮЧЁН' } else { 'выключен' })" $(if ($v6 -or $enc -in 'none', 'partial' -or $p53 -notin 'закрыт', 'нет правил') { 'Yellow' } else { 'Green' })
    $when = if ($so) { $st.StopUpdated } else { @(@($st.TunnelUpdated, $st.StopUpdated) | Where-Object { $_ } | Sort-Object)[-1] }
    $d = [datetime]::MinValue
    $when = if ($when -and [datetime]::TryParse("$when", [ref]$d)) { "применены $($d.ToString('dd.MM HH:mm'))" } else { 'ещё не применялись' }
    Write-HeadLine 'Списки' "$(if (-not $so -and $st.TunnelCount) { "через VPN $(Get-CountText $st.TunnelCount 'подсеть' 'подсети' 'подсетей'); " })$when; $(Get-ScheduleText)" 'Gray'

    if ($st.AutoResult -in 'error', 'skip') { Write-Host "  Последнее автообновление ($($st.AutoEnd)): $($AutoWords["$($st.AutoResult)"]) - $($st.AutoReason)" -ForegroundColor Yellow }
    $todo = @(Get-ApplyReason | Where-Object { $_ })
    if ($todo.Count) { Write-Host "  !!! $($todo[0].Text). Применить: 2-9-y !!!" -ForegroundColor Yellow }
    if (-not $so -and -not (Test-Path $AwgExe)) { Write-Host '  !!! Не установлен AmneziaWG, без него VPN не включить. Скачать: amnezia.org !!!' -ForegroundColor Yellow }
    if (-not $so -and (Get-AvText) -ceq 'ЗАПУЩЕНА') { Write-Host '  !!! Запущена программа AmneziaVPN, она мешает этому VPN. Остановить: 7-6-1 !!!' -ForegroundColor Yellow }
    if (Test-LockdownActive) { Write-Host '  !!! АКТИВНА АВАРИЙНАЯ БЛОКИРОВКА: интернет закрыт. Снять: 7-1-y !!!' -ForegroundColor Red }
    if ($stop -clike 'ВЫКЛЮЧЕНА*') { Write-Host "  !!! Сайты «только через VPN» сейчас открываются и без VPN$(if (Get-PauseEnd 'StopPause') { ", защита включится сама$(Get-PauseText 'StopPause' 'в')" }). Включить сейчас: 2-7-y !!!" -ForegroundColor Red }
    if ($fwBad) { Write-Host "  !!! ЗАЩИТА НЕ РАБОТАЕТ: $(Get-FirewallBadText). Что делать: 3 !!!" -ForegroundColor White -BackgroundColor Red }
    $open = Get-Snap 'незащищённый адаптер' { Get-UnprotectedAdapter }
    if ($open) { Write-Host "  !!! К сети подключён «$open», а защиты на нём нет. Исправить: $(if (@(Get-HardwareAdapters | ForEach-Object { $_.Name }) -contains $open) { '4-6-a' } else { '4-6, выбрать его номер' }) !!!" -ForegroundColor Red }
    if (-not (Test-Path $F.Settings) -and -not (Test-Path $F.Base)) { Write-Host '  Первый запуск? Набери M: мастер проведёт по всей настройке.' -ForegroundColor Yellow }
}

# =====================================================================
#   МЕНЮ
# =====================================================================
# Пункт: @(клавиша, название, действие, [что справа - блок], [показывать ли - блок]). Название может быть блоком: «VPN: выключить»
function Test-ItemVisible ($it) { return -not ($it.Count -gt 4 -and $it[4] -and -not (& $it[4])) }
function Get-ItemTitle ($it) { if ($it[1] -is [scriptblock]) { return "$(& $it[1])" } else { return $it[1] } }

function Show-MenuItems ($Items, [string]$Path) {
    $wide = if ($Path) { 50 } else { 24 }
    foreach ($it in $Items) {
        if (-not (Test-ItemVisible $it)) { continue }
        $state = ''
        if ($it.Count -gt 3 -and $it[3]) { try { $state = "$(& $it[3])" } catch { $state = '' } }
        Write-Host ('  {0,4}  ' -f $(if ($Path) { "$Path-$($it[0])" } else { $it[0] })) -NoNewline -ForegroundColor Cyan
        $title = Get-ItemTitle $it
        if ($state) {
            Write-Host "$($title.PadRight($wide)) " -NoNewline
            Write-Host $state -ForegroundColor $(if ($state -like 'пора:*') { 'Yellow' } else { 'DarkGray' })
        } else { Write-Host $title }
    }
}

# Выполнить пункт меню и показать, что выбрано (в истории окна видно «>>> 4-5 ...»)
function Invoke-MenuItem ($Item, [string]$Path) {
    $isSection = (-not $Path) -and $Submenus.ContainsKey($Item[0])     # открыть раздел - ничего не менять
    $main = -not $Path -or $Path -eq '0'                               # пункт главного меню
    $where = if (-not $main -and $Submenus.ContainsKey($Path)) { "$($Submenus[$Path].Title): " } else { '' }
    $title = Get-ItemTitle $Item
    $id = "$(if ($main) { '0' } else { $Path })-$($Item[0])"
    Write-Host ''
    Write-Host ">>> $(if (-not $main) { "$Path-" })$($Item[0]) $where$title" -ForegroundColor White
    if (-not $isSection) {
        # сайт, набранный в строке, в журнал не пишется: он может быть из зашифрованного списка
        $pick = if ($script:PreChoice -match '^[\d:]{1,5}$|^[\d+]+$|^[aаф]$') { $script:PreChoice } elseif ($script:PreChoice) { 'свой сайт' } else { '' }
        Write-Log 'MENU' ">>> $id $where$title$(if ($pick) { " (вариант: $pick)" })$(if ($script:PreAnswer) { " (ответ: $($script:PreAnswer))" })"
        foreach ($l in @($ItemNotes[$id] | Where-Object { $_ })) { Write-Host "    $l" -ForegroundColor Gray }
        Clear-DnsMemo; Clear-MenuCache
    }
    try { & $Item[2] } catch { Write-ErrDetail 'Ошибка' $_ }
    if (-not $isSection) { Clear-MenuCache }
}

# Открыть раздел главного меню
function Open-Submenu ([string]$Key) {
    $mi = @($MenuMain | Where-Object { $_[0] -eq $Key })[0]
    if (-not $mi -or -not $Submenus.ContainsKey($Key)) { Write-Warn 'Нет такого раздела'; return }
    $sm = $Submenus[$Key]
    Invoke-Menu $sm.Title $sm.Items $sm.Help $sm.Intro -Path $Key
}

# ---------------- что набрали в строке «Выбор» ----------------
# Что можно дописать к номеру пункта, чтобы он не спрашивал: 2-9-y, 4-2-3, 2-7-45, 6-4-y.
#   c - вариант, x - второй вариант, a - ответ да или нет. Нет в таблице - пункт всегда спрашивает сам (удаление, сброс)
$YesNoRx = '(?<a>y|yes|н|д|да|n|no|т|нет)'
$TailRx = @{
    '0-1' = "^$YesNoRx$", '^(?<c>on|restart|щт|куыефке)$', '^(?<c>off|щаа)(-(?<x>\d{1,4}))?$'
    '0-6' = "^$YesNoRx$", "^(?<c>[1-5]|.*[.:].*?)(-$YesNoRx)?$"
    '2-1' = "^(?<c>.*[.:].*?)(-(?<x>[1-4]))?(-$YesNoRx)?$", ''
    '2-2' = "^(?<c>\d{1,3}|.*[.:].*?)(-(?<x>[12]))?(-$YesNoRx)?$", ''
    '2-3' = '^(?<c>[12])$', ''
    '2-4' = '^(?<c>[12])$', ''
    '2-5' = "^(?<c>[1-4])(-$YesNoRx)?$", ''
    '2-6' = "^$YesNoRx$", ''
    '2-7' = "^$YesNoRx$", '^(?<c>\d{1,4})$'
    '2-9' = "^$YesNoRx$", ''
    '4-1' = "^$YesNoRx$", ''
    '4-2' = '^(?<c>[1-3])$', ''
    '4-3' = "^$YesNoRx$", ''
    '4-4' = '^(?<c>[12])$', ''
    '4-5' = "^$YesNoRx$", ''
    '4-6' = '^(?<c>[aаф]|\d{1,2}(\+\d{1,2})*)$', ''
    '4-7' = '^(?<c>[12])(-(?<x>[aаф?]|y|yes|н|д|да|n|no|т|нет))?$', ''
    '4-8' = '^(?<c>[12])$', ''
    '4-9' = "^$YesNoRx$", ''
    '4-10' = "^$YesNoRx$", ''
    '4-11' = "^$YesNoRx$", ''
    '5-1' = "^$YesNoRx$", ''
    '5-2' = "^(?<c>[1-7])-(?<x>\d{1,2}[:.]\d\d)(-$YesNoRx)?$", ''
    '5-3' = "^$YesNoRx$", ''
    '7-1' = "^$YesNoRx$", ''
    '7-10' = "^$YesNoRx$", ''
    '7-2' = "^$YesNoRx$", '^(?<c>\d{1,4})$'
    '7-6' = '^(?<c>[12])$', ''
    '7-7' = "^(?<c>[12])(-$YesNoRx)?$", ''
    '7-8' = "^$YesNoRx$", ''
}
# Как это выглядит - для подсказки, если дописали не то
$TailHint = @{
    '0-1' = 'y - подключить заново, n - выключить; vpn off 10 - выключить на 10 минут'
    '0-6' = 'номер сайта или сам сайт: 6-4-y, 6-example.com-y'; '2-1' = 'сайт и как его открывать: 2-1-example.com-2-y'
    '2-2' = 'номер сайта и 1 или 2: 2-2-5-1-y'; '2-3' = '1 или 2'; '2-4' = '1 или 2'; '2-5' = 'номер файла: 2-5-1-y'; '2-6' = 'y - применить сразу после правки'
    '2-7' = 'минуты: 2-7-45; 0 - пока не включишь сам; y - включить'; '2-9' = 'y'; '4-1' = 'y - подключить сразу'; '4-2' = '1, 2 или 3'; '4-3' = 'y - перезапустить VPN сразу'
    '4-4' = '1 или 2'; '4-5' = 'y - включить, n - выключить'; '4-6' = 'a или номера через плюс: 4-6-1+3'; '4-7' = '4-7-1-y или 4-7-2-a'; '4-8' = '1 или 2'
    '4-9' = 'y - включить, n - выключить'; '4-10' = 'y - закрыть, n - не трогать'; '4-11' = 'y - включить, n - выключить'; '5-1' = 'y'; '5-2' = 'день и время: 5-2-7-23:00-y'; '5-3' = 'y'; '7-1' = 'y - исправлять без вопросов'; '7-10' = 'y - перейти на другой адрес сервера'
    '7-2' = 'минуты: 7-2-45; y - вернуть шифрованный'; '7-6' = '1 или 2'; '7-7' = '1 или 2'; '7-8' = 'y'
}
# n сразу после номера отменяет пункт целиком: ничего не скачивается и не меняется
$CancelItems = @('2-9', '5-1', '5-3', '7-8')
$OnlyStopText = 'скрыт в режиме «только стоп-лист» (режим работы - 4-8)'

function New-Input ([string]$Kind) { return [pscustomobject]@{ Kind = $Kind; Word = ''; Path = ''; Item = $null; Id = ''; Choice = ''; Extra = ''; Answer = ''; Why = '' } }
# Пункт раздела $Path ('0' - главного меню): «9-y» -> пункт 9, ответ y. $null - нет такого номера
function Find-MenuItem ([string]$Path, [string]$Text) {
    if ($Text -notmatch '^(\d{1,2})(?:-(.+))?$') { return }
    $num = $Matches[1]; $tail = "$($Matches[2])"
    $items = if ($Path -eq '0') { $MenuMain } else { $Submenus[$Path].Items }
    $it = $null
    foreach ($i in $items) { if ($i[0] -eq $num) { $it = $i; break } }
    if (-not $it) { return }
    $r = New-Input 'item'
    $r.Path = $Path; $r.Item = $it; $r.Id = "$Path-$num"
    if (-not (Test-ItemVisible $it)) { $r.Why = $(if ($r.Id -eq '4-10') { 'на этом ПК нет WSL, защищать там нечего' } else { $OnlyStopText }); return $r }
    if (-not $tail) { return $r }
    foreach ($rx in @($TailRx[$r.Id] | Where-Object { $_ })) {
        if ($tail -notmatch $rx) { continue }
        $r.Choice = "$($Matches['c'])"; $r.Extra = "$($Matches['x'])"
        $r.Answer = if (-not $Matches['a']) { '' } elseif ($Matches['a'] -match '^(y|yes|н|д|да)$') { 'y' } else { 'n' }
        return $r
    }
    $r.Why = if ($TailHint[$r.Id]) { "после номера можно дописать: $($TailHint[$r.Id])" } else { 'этот пункт всегда спрашивает сам, ответ в строке не действует' }
    return $r
}
# Номер от главного меню: «3», «2-9-y», «0-3»
function Find-Absolute ([string]$Text) {
    $t = $Text -replace '^0-(?=\d)', '' -replace '^(\d)\.(\d)$', '$1-$2'
    if ($t -notmatch '^(\d)(?:-(.*))?$') { return }
    $sec = $Matches[1]; $rest = "$($Matches[2])"
    if (-not $Submenus.ContainsKey($sec)) { return (Find-MenuItem '0' $t) }
    if ($rest) { return (Find-MenuItem $sec $rest) }
    $r = New-Input 'section'; $r.Path = $sec
    return $r
}
# Разобрать ввод. $Path - текущий раздел ('' - главное меню). В разделе в строке уже стоит его номер, например «2-»:
#   «2-9-y» - пункт 9 этого раздела; стёр «2-» и набрал «5-1» - пункт 1 раздела 5, «3» - пункт 3 главного меню
function Split-MenuInput ([string]$Text, [string]$Path) {
    $c = (Join-VpnWords $Text) -replace '\s', ''
    $own = $Path -and $c -match "^$Path-(.*)$"
    $rest = if ($own) { $Matches[1] } else { $c }
    if (-not $rest) { return (New-Input 'empty') }
    $word = switch -Regex ($rest) {
        '^(q|й|00)$'               { 'exit' }
        '^0$'                      { 'back' }
        '^(c|с)$'                  { 'clear' }
        '^(h|р|\?)$'               { 'help' }
        '^(m|ь)$'                  { 'wizard' }
        '^(cl|сд)$'                { 'clearlog' }
        '^(copy|сщзн)$'            { 'copy' }
        '^(vpn|мзт)(-.+)?$'        { 'vpn' }
        '^(test|тест|еуые)$'       { 'test' }
    }
    if ($word -eq 'vpn') { return (Find-MenuItem '0' ($rest -replace '^\D+?(?=-|$)', '1')) }
    if ($word) { $r = New-Input 'word'; $r.Word = $word; return $r }
    $abs = Find-Absolute $rest
    if (-not $own) { if ($abs) { return $abs } }
    else {
        $rel = Find-MenuItem $Path $rest
        # выполняется то, что видно в строке: «2-7-3» - пункт 2-7 с ответом 3. Такого нет - значит, забыли стереть «2-»
        if ($rel -and -not $rel.Why) { return $rel }
        if ($abs -and -not $abs.Why -and $rest -match '-') { return $abs }
        if ($rel) { return $rel }
        if ($abs -and $rest -match '-') { return $abs }
    }
    $r = New-Input 'none'; $r.Why = 'нет такого пункта'
    return $r
}
# Как пункт записывается: 2-7, 6
function Get-IdText ([string]$Id) { return ($Id -replace '^0-', '') }

# Можно ли читать клавиши по одной (обычное окно). Нет - остаётся Read-Host
function Test-KeyInput { try { [void][Console]::KeyAvailable; return (-not [Console]::IsInputRedirected) } catch { return $false } }

$MenuPrompt = 'Выбор (Enter - меню): '
# Строка ввода, в которой «2-» уже набрано: Backspace его стирает, Esc стирает всё. Возвращает всю строку
function Read-MenuLine ([string]$Prefill) {
    if (-not $Prefill -or -not (Test-KeyInput)) {
        Write-Host "  $MenuPrompt$Prefill" -NoNewline
        return "$Prefill$("$(Read-Host)".Trim())"
    }
    # печатать через Write-Host, а не [Console]::Write: тот портит русские буквы, если кодовая страница окна не русская
    Microsoft.PowerShell.Utility\Write-Host "  $MenuPrompt$Prefill" -NoNewline
    $line = Read-KeyLine $Prefill { while (-not [Console]::KeyAvailable) { Start-Sleep -Milliseconds 20 }; [Console]::ReadKey($true) } { param($x) Microsoft.PowerShell.Utility\Write-Host $x -NoNewline }
    Add-ScreenText "  $MenuPrompt$line`r`n"
    return $line
}
# $GetKey отдаёт нажатую клавишу, $Out печатает (отдельно - чтобы проверять тестами)
function Read-KeyLine ([string]$Prefill, [scriptblock]$GetKey, [scriptblock]$Out) {
    $s = $Prefill
    while ($true) {
        $k = & $GetKey
        if ("$($k.Key)" -eq 'Enter') { & $Out "`r`n"; return $s.Trim() }
        if ("$($k.Key)" -eq 'Backspace') { if ($s.Length) { $s = $s.Substring(0, $s.Length - 1); & $Out "`b `b" }; continue }
        if ("$($k.Key)" -eq 'Escape') { if ($s.Length) { & $Out ("`b `b" * $s.Length); $s = '' }; continue }
        $add = if ([int]$k.KeyChar -eq 22) { try { "$(Get-Clipboard -Raw)" } catch { '' } } else { "$($k.KeyChar)" }      # 22 - Ctrl+V
        $add = $add -replace '[\x00-\x1F\x7F]', ''
        if ($add.Length -gt 110 - $s.Length) { $add = $add.Substring(0, [math]::Max(0, 110 - $s.Length)) }
        if ($add) { $s += $add; & $Out $add }
    }
}

# Нарисовать экран меню: шапка и пункты берут состояние из одного снимка
function Show-Menu ([string]$Title, $Items, [string[]]$Intro, [switch]$Main, [string]$Path, [switch]$HeadOnly) {
    $script:Snap = @{}
    if ($script:SnapKeep -and ((Get-Date) - $script:SnapKeepAt).TotalSeconds -lt $SnapKeepSec) {
        foreach ($k in $script:SnapKeep.Keys) { $script:Snap[$k] = $script:SnapKeep[$k] }
    }
    $fresh = ($script:Snap.Count -eq 0)
    try {
        Write-Host ''
        Write-Host ('-' * 100) -ForegroundColor DarkGray
        Show-Header
        if ($HeadOnly) { return }
        Write-Host ''
        if (-not $Main) {
            Write-Host "  $Path. $Title" -ForegroundColor White
            foreach ($l in $Intro) { Write-Host "  $l" -ForegroundColor DarkGray }
        }
        Show-MenuItems $Items $Path
        Write-Host ''
        if ($Main) {
            Write-Host "  TEST  проверить всё и скопировать отчёт     COPY  скопировать экран     H  справка" -ForegroundColor DarkGray
            Write-Host "  M     мастер настройки по шагам             C     очистить экран        Q  выход" -ForegroundColor DarkGray
        } else {
            Write-Host "  0  назад    H  справка    COPY  скопировать экран    Q  выход" -ForegroundColor DarkGray
            Write-Host "  Другой раздел: сотри «$Path-» и набери номер, например $(if ($Path -eq '5') { '2-9' } else { '5-1' })." -ForegroundColor DarkGray
        }
    } finally {
        $keep = @{}
        foreach ($k in $script:Snap.Keys) {
            # защита (правила, блокировка) и туннель - всегда свежие; состояние и настройки читаются быстро
            if ($k -in 'брандмауэр', 'туннель', 'состояние', 'настройки') { continue }
            if ($k -eq 'расписание' -and "$($script:Snap[$k])" -match 'идёт сейчас') { continue }
            $keep[$k] = $script:Snap[$k]
        }
        $script:SnapKeep = $keep
        if ($fresh) { $script:SnapKeepAt = Get-Date }
        $script:Snap = $null
    }
}

# ---------------- очередь: «5-1-y,3,6-4-y,copy» ----------------
$PlanTest = @('3', '6-4-y')          # что значит слово test; copy добавляется в самый конец очереди
# «vpn off 10» -> «vpn-off-10»: пробел в строке разделяет пункты
function Join-VpnWords ([string]$Text) { return ($Text -replace '(?i)(vpn|мзт)\s+(?=(on|off|restart|щт|щаа|куыефке)(\W|$))', '$1-' -replace '(?i)((?:vpn|мзт)-(?:off|щаа))\s+(?=\d{1,4}(?![\d-]))', '$1-') }
# Разбить строку на шаги. Пусто - это обычный ввод, не очередь
function Split-Plan ([string]$Text, [string]$Path) {
    $t = (Join-VpnWords $Text).Trim() -replace '\s*-\s*', '-'
    # забыли сменить раскладку: на клавише с запятой - «б»
    $t = $t -replace '(?i)[б?](?=\d-\d|\d(?:[б?,;\s]|$)|copy|сщзн|test|тест|еуые|vpn|мзт|[qй]$)', ','
    $p = @($t -split '[,;\s]+' | Where-Object { $_ })
    $isTest = { param($x) $x -match '^(\d-)?(test|тест|еуые)$' }
    if ($p.Count -lt 2 -and -not ($p.Count -and (& $isTest $p[0]))) { return }
    # только пробелы и что-то непохожее на номера - это не очередь
    if ($t -notmatch '[,;]' -and @($p | Where-Object { $_ -notmatch '^(\d(-.+)?|\d?-?(copy|сщзн|test|тест|еуые|(vpn|мзт)(-[ynнт]|-\p{L}{2,}(-\d+)?)?|c|с|q|й))$' }).Count) { return }
    $out = @(); $test = $false
    foreach ($x in $p) { if (& $isTest $x) { $test = $true; $out += $PlanTest } else { $out += $x } }
    if ($test) {                                   # отчёт копируется последним: в него попадёт всё, что было в очереди
        $quit = $out[-1] -match '^(q|й)$'
        if ($quit) { $out = @($out[0..($out.Count - 2)]) }
        if ($out[-1] -notmatch '^(copy|сщзн)$') { $out += 'copy' }
        if ($quit) { $out += 'q' }
    }
    return $out
}
# Один шаг: какой пункт выполнить. Why - почему нельзя
function Resolve-PlanStep ([string]$Text, [string]$Path) {
    $in = Split-MenuInput $Text $Path
    $kind = switch ($in.Word) { 'copy' { 'copy' } 'exit' { 'exit' } 'clear' { 'clear' } default { $in.Kind } }
    $why = $in.Why
    if ($kind -eq 'section') { $why = 'это раздел, а нужен пункт' }
    elseif ($kind -in 'word', 'empty') { $why = 'в очереди не работает' }
    return [pscustomobject]@{ Text = $Text; Kind = $kind; Path = $in.Path; Item = $in.Item; Id = $in.Id; Answer = $in.Answer; Choice = $in.Choice; Extra = $in.Extra; Why = $why }
}
function Test-EscPressed {
    $esc = $false
    try { while ([Console]::KeyAvailable) { if ("$([Console]::ReadKey($true).Key)" -eq 'Escape') { $esc = $true } } } catch { }
    return $esc
}
function Show-PlanResult ($Results) {
    if (-not @($Results).Count) { return }
    Write-Host ''
    Write-Host '=== Итог очереди ===' -ForegroundColor Cyan
    foreach ($r in $Results) {
        $m = switch ($r.Level) { 'ok' { '[OK]'; 'Green' } 'info' { '[OK]'; 'Green' } 'warn' { '[!] '; 'Yellow' } 'bad' { '[X] '; 'Red' } default { '    '; 'Gray' } }
        Write-Host ("  {0} {1,-10} {2}" -f $m[0], $r.Step, $r.Text) -ForegroundColor $m[1]
    }
    Write-Log 'INFO' "Итог очереди: $(@($Results | ForEach-Object { "$($_.Id) $($_.Level)" }) -join ', ')"
}
# Выполнить пункт с тем, что набрали после его номера. $false - «n»: пункт отменён
function Invoke-Answered ($In) {
    if ($In.Answer -eq 'n' -and $CancelItems -contains $In.Id) { Write-Host ''; Write-Note "$(Get-IdText $In.Id) отменено: ничего не скачано и не изменено."; return $false }
    $script:PreAnswer = $In.Answer; $script:PreChoice = $In.Choice; $script:PreExtra = $In.Extra
    try { Invoke-MenuItem $In.Item $In.Path | Out-Null } finally { $script:PreAnswer = ''; $script:PreChoice = ''; $script:PreExtra = '' }
    return $true
}
# Выполнить шаги по порядку. Ошибка в шаге очередь не останавливает: следующие проверки покажут причину
function Invoke-Plan ([string[]]$Steps, [string]$Path) {
    $k = 0
    $plan = @(foreach ($x in $Steps) { Resolve-PlanStep $x $(if ($k++ -eq 0) { $Path } else { '' }) })
    $bad = @($plan | Where-Object { $_.Why })
    if ($bad.Count) {
        foreach ($b in $bad) { Write-Host "  [X]  «$($b.Text)» - $($b.Why)" -ForegroundColor Red }          # не в журнал: тут может быть сайт из 2-4
        Write-Info 'Ничего не запущено. Поправь строку и введи снова.'
        return
    }
    Write-Host ''
    Write-Host "Очередь, шагов: $($plan.Count). Остановить после текущего шага - Esc." -ForegroundColor Cyan
    $res = @(); $shown = $false; $quit = $false
    for ($i = 0; $i -lt $plan.Count; $i++) {
        $p = $plan[$i]
        if ($i -and (Test-EscPressed)) { Write-Host "  [!]  Очередь остановлена. Не выполнено: $(@($plan[$i..($plan.Count - 1)] | ForEach-Object { $_.Text }) -join ', ')" -ForegroundColor Yellow; break }      # не в журнал: тут может быть сайт из 2-4
        $last = -not @($plan | Select-Object -Skip ($i + 1) | Where-Object { $_.Kind -eq 'item' }).Count
        if ($p.Kind -ne 'item' -and $last -and -not $shown) { Show-PlanResult $res; $shown = $true }      # итог должен попасть и в copy
        if ($p.Kind -eq 'copy') { Copy-ScreenText; continue }
        if ($p.Kind -eq 'exit') { $quit = $true; break }
        if ($p.Kind -eq 'clear') { Clear-Host; [void]$script:ScreenText.Clear(); $script:PlanPart = 'full'; continue }
        Write-Host ''
        Write-Host "=== Шаг $($i + 1) из $($plan.Count): $($p.Text) ===" -ForegroundColor Cyan
        $step = [pscustomobject]@{ Err = @(); Warn = @(); Level = ''; Text = '' }
        $script:PlanStep = $step
        $script:ShownVpn = $null                          # меню между шагами не рисуется: «VPN уже выключен» было бы неправдой
        try { if (-not (Invoke-Answered $p)) { $step.Level = 'info'; $step.Text = 'Отменено.' } elseif ((Get-MenuPart $p.Id $p.Answer) -eq 'head') { $script:PlanPart = 'head' } } finally { $script:PlanStep = $null }
        if (-not $step.Level) {
            $step.Level = if ($step.Err.Count) { 'bad' } elseif ($step.Warn.Count) { 'warn' } else { 'ok' }
            $step.Text = if ($step.Err.Count) { $step.Err[0] } elseif ($step.Warn.Count) { $step.Warn[0] } else { 'Готово.' }
        }
        $res += [pscustomobject]@{ Step = $p.Text; Id = $p.Id; Level = $step.Level; Text = $step.Text }
    }
    if (-not $shown) { Show-PlanResult $res }
    if ($quit) { exit }
}

# Меню без очистки экрана: история действий остаётся выше. Целиком оно печатается при входе в раздел и по Enter.
# После пункта, который что-то меняет, - только шапка; после отчёта, copy или ошибки ввода - ничего: итог остаётся на виду
$ReadOnlyItems = @('0-3', '0-6', '7-3', '7-4', '7-5', '7-10')
function Get-MenuPart ([string]$Id, [string]$Answer) {
    if ($Id -eq '7-10' -and $Answer -eq 'y') { return 'head' }
    return $(if ($ReadOnlyItems -contains $Id) { 'none' } else { 'head' })
}
$script:PlanPart = 'none'      # что печатать после очереди: были изменения - шапку
$script:Jump = ''              # раздел, в который перейти из другого раздела, минуя показ главного меню
function Invoke-Menu ([string]$Title, $Items, [string]$Help, [string[]]$Intro = @(), [switch]$Main, [string]$Path = '') {
    $part = 'full'
    while ($true) {
        if ($Main -and $script:Jump) { $to = $script:Jump; $script:Jump = ''; Open-Submenu $to; $part = 'full'; continue }
        try { Resume-Pauses } catch { Write-ErrDetail 'Возврат защиты после паузы' $_ }
        if ($part -eq 'full') { Show-Menu $Title $Items $Intro -Main:$Main -Path $Path }
        elseif ($part -eq 'head') { Show-Menu $Title $Items $Intro -Main:$Main -Path $Path -HeadOnly }
        if ($part -ne 'full') { Write-Host '' }
        $part = 'none'
        $c = "$(Read-MenuLine $(if ($Path) { "$Path-" } else { '' }))".Trim()
        $steps = @(Split-Plan $c $Path)
        if ($steps.Count) {
            $script:PlanPart = 'none'
            Invoke-Plan $steps $Path
            Clear-MenuCache
            $part = $script:PlanPart
            continue
        }
        $in = Split-MenuInput $c $Path
        if ($in.Why) { Write-Host "  [!]  «$c»: $($in.Why)" -ForegroundColor Yellow; continue }
        if ($in.Kind -eq 'empty') { Clear-MenuCache; $part = 'full'; continue }          # просто Enter - показать меню со свежим состоянием
        if ($in.Kind -eq 'item') { if (Invoke-Answered $in) { $part = Get-MenuPart $in.Id $in.Answer }; continue }        # после пункта остаёмся в своём разделе
        if ($in.Kind -eq 'section') {
            if ($Main) { Open-Submenu $in.Path; $part = 'full'; continue }
            if ($in.Path -eq $Path) { $part = 'full'; continue }
            $script:Jump = $in.Path; return
        }
        switch ($in.Word) {
            'exit'     { exit }
            'back'     { if ($Main) { exit } else { return } }
            'clear'    { Clear-Host; [void]$script:ScreenText.Clear(); Clear-MenuCache; $part = 'full' }
            'copy'     { Copy-ScreenText }
            'clearlog' { Clear-LogFile }
            'help'     { Show-Help $Help }
            'wizard'   { Clear-DnsMemo; Write-Log 'MENU' '>>> M Мастер'; try { Invoke-Wizard } catch { Write-ErrDetail 'Мастер' $_ }; Clear-MenuCache; $part = 'full' }
        }
    }
}

$VpnMode  = { -not (Test-StopOnly) }

# Что делает пункт: до трёх строк, печатаются при запуске пункта - его могли набрать, не заходя в раздел
$ItemNotes = @{
    '0-1' = @('Включает или выключает VPN. Сервер молчит - скрипт пробует все его адреса и ждёт.', 'Без VPN сайты «только через VPN» закрыты, остальные идут напрямую.', 'Одной строкой: 1-y - подключить заново, 1-n - выключить, vpn off 10 - выключить на 10 минут.')
    '0-3' = @('Проверяет программы, брандмауэр, VPN, списки, адаптеры, DNS и внешний IP. Ничего не меняет.', 'Итог и что нажать - в самом конце.')
    '0-6' = @('Показывает, откроется ли сайт и каким путём: через VPN, напрямую или закрыт. Списки не меняет.', 'Сразу, без вопросов: 6-4-y - три сайта с VPN и без него, 6-example.com-y - свой.')
    '2-1' = @('Добавляет сайт в твой список и предлагает сразу применить.', 'Одной строкой: 2-1-example.com-1-y (через VPN) или 2-1-example.com-2-y (только через VPN).')
    '2-2' = @('Сайты, которые ты добавил сам. Можно сменить способ или убрать.', 'Одной строкой: 2-2-5-1-y - сайт номер 5 открывать через VPN и сразу применить.')
    '2-3' = @('Готовые списки сайтов по ссылке с iplist.opencck.org: 1 - через VPN, 2 - только через VPN.', 'Показывает, что в списке сейчас, и даёт сменить ссылку.')
    '2-4' = @('Сайты, имена которых хранятся зашифрованными, а не в обычном файле: 1 - через VPN, 2 - только через VPN.', 'Работают так же, как остальные.')
    '2-5' = @('То же, что «Мои сайты», но в Блокноте: удобно, когда сайтов много.', 'По одному на строку, www. - отдельной строкой. После сохранения скрипт предложит применить.', 'Блокнот открывается с правами администратора: иначе список могла бы изменить любая программа.')
    '2-6' = @('Адреса, которые не закрываются никогда, например IP сервера другого VPN.', 'Домен здесь - его имя будет находиться и без VPN.')
    '2-7' = @('На время открывает сайты «только через VPN» без VPN. Потом защита включится сама.', 'Одной строкой: 2-7-45 - на 45 минут, 2-7-0 - пока не включишь сам, 2-7-y - включить.')
    '2-8' = @('Удаляет правила: эти сайты начнут открываться и без VPN.', 'Ссылка и свои сайты остаются: следующее «Применить» создаст правила заново.')
    '2-9' = @('Включает все изменения в списках.', 'VPN перезапускается на 10-60 секунд, только если изменились его адреса; интернет в это время закрыт.')
    '4-1' = @('Подключает VPN-tools к твоему VPN-сервису: адрес сервера и ключи берутся из файла .conf.')
    '4-2' = @('Кто узнаёт адреса сайтов: 1 - как в Windows, 2 - шифрованный DNS напрямую, 3 - шифрованный через VPN.', 'VPN не перезапускается. В вариантах 2 и 3 обычный DNS закрывается.')
    '4-3' = @('Какие серверы DNS спрашивать через VPN, а какие напрямую (варианты 2 и 3 в 4-2).', 'Стандартные стоят сразу, менять не обязательно.')
    '4-4' = @('Порт 53 - обычный DNS без шифрования. 1 - открыть или закрыть его для программ со своим DNS,', '2 - показать, какие программы пытаются его использовать.')
    '4-5' = @('VPN не передаёт IPv6: пока IPv6 включён, часть сайтов может идти мимо VPN.', 'Одной строкой: 4-5-n - выключить, 4-5-y - включить.')
    '4-6' = @('На какие сетевые карты ставить защиту. Одной строкой: 4-6-a - на все.')
    '4-7' = @('1 - сказать скрипту, шифрует ли роутер DNS (сам он этого не видит).', '2 - узнавать ли адреса своих сайтов ещё и у DNS роутера или провайдера.')
    '4-8' = @('1 - скрипт управляет VPN и защитой, 2 - только защитой, а VPN другой или никакого.')
    '4-9' = @('Ярлык на рабочем столе и запуск без вопроса Windows «Разрешить приложению...».', 'Без вопроса откроют ярлык, VPN-tools.cmd из папки программы и команда vpn (4-11).', 'У других программ ничего не меняется. Одной строкой: 4-9-y - включить, 4-9-n - выключить.')
    '5-1' = @('Скачивает списки по ссылкам и применяет их.', 'VPN перезапустится на 10-60 секунд, только если его адреса изменились.')
    '5-2' = @('День и время, когда скрипт сам скачает и применит свежие списки.', 'Одной строкой: 5-2-7-23:00-y - по воскресеньям в 23:00, когда ты не за ПК.')
    '5-3' = @('Удаляет задание: списки будут обновляться только вручную (5-1).')
    '5-4' = @('Проверяет, что задание работает.', 'Если VPN управляет скрипт, сначала включи VPN: без него обновление пропускается.')
    '7-1' = @('Проверяет по шагам: блокировку, кабель и Wi-Fi, роутер, интернет, DNS, VPN - и предлагает исправление.', 'Одной строкой: 7-1-y - исправлять без вопросов (обычный DNS всё равно спросит).')
    '7-2' = @('Для гостиницы, поезда, кафе: страница входа в Wi-Fi не открывается при шифрованном DNS.', 'На время включает обычный DNS, потом шифрованный вернётся сам. Сайты «только через VPN» остаются закрыты.')
    '7-3' = @('Показывает, какой адрес видят сайты через VPN и напрямую.')
    '7-4' = @('Записи о том, что делал скрипт и чем это кончилось. Очистить журнал: cl.')
    '7-5' = @('Подробная инструкция к VPN-tools.')
    '7-6' = @('Программа AmneziaVPN мешает этому VPN. 1 - остановить её, 2 - включить или выключить её автозапуск.')
    '7-7' = @('1 - сохранить ссылки, свои сайты и исключения в файл, 2 - добавить их из файла к тем, что уже есть.', 'Конфиг VPN, ключи и настройки в файл не попадают.')
    '7-8' = @('Возвращает списки, скачанные в прошлый раз, и применяет их. Свои сайты не трогает.', 'Следующее обновление (5-1 или по расписанию) снова скачает свежие.')
    '7-9' = @('Убирает из Windows всё, что настроил VPN-tools. По выбору - вместе с твоими списками и конфигом.')
    '7-10' = @('Когда пропадала связь с сервером VPN и на сколько: последние 50 раз и итог за неделю.', 'Одной строкой: 7-10-y - перейти на другой адрес того же сервера.')
    '0-8' = @('Файл hosts: свои имена для адресов, например для домашних сайтов и NAS. Открывается в Блокноте.', 'Строка в нём: 192.168.1.10  nas.example.com. Прежний файл сохраняется, кэш DNS сбрасывается сам.')
    '4-10' = @('Закрывать ли сайты «только через VPN» внутри WSL (Linux в Windows) и Docker: там правила Windows не действуют.', 'Одной строкой: 4-10-y - закрыть совсем, даже при включённом VPN, 4-10-n - не трогать.')
    '4-11' = @('Другие скрипты и тесты смогут включать и выключать VPN: vpn on, vpn off, vpn off 10, vpn status.', 'Одной строкой: 4-11-y - включить, 4-11-n - выключить.')
}

$MenuSites = @(
    @('1', 'Добавить сайт',                            { Add-Site },                      { 'через VPN или только через VPN' }),
    @('2', 'Мои сайты: сменить способ, убрать',        { Edit-Sites },                    { Get-OwnSitesText }),
    @('3', 'Готовые списки (iplist.opencck.org)',      { Show-ReadyList },                { Get-ReadyListText }),
    @('4', 'Зашифрованный список',                     { Edit-SecretList },               { Get-SecretText }),
    @('5', 'Мои сайты в Блокноте',                     { Edit-ListFile },                 { 'удобно, когда сайтов много' }),
    @('6', 'Никогда не закрывать',                     { Edit-UserFile $F.StopExclude },  { "исключений: $(@(Read-TextLines $F.StopExclude).Count)" }),
    @('7', { if ((Get-StopStateText) -like 'ВЫКЛЮЧЕН*') { 'Включить защиту «только через VPN»' } else { 'Выключить защиту на время' } }, { Switch-StopRules }, { Get-StopStateText }),
    @('8', 'Удалить правила защиты',                   { Remove-OneStopRule }),
    @('9', 'Применить изменения',                      { Invoke-ApplyLists },             { Get-ApplyHint })
)
$MenuSettings = @(
    @('1', 'Подключение: файл VPN-сервиса (.conf)',    { Import-AwgConf },                { if (Test-BasePending) { 'НОВЫЙ НЕ ПОДТВЕРЖДЁН, применить - 2-9' } elseif (Test-Path $F.Base) { "сервер $(Hide-Host (Read-AwgConf $F.Base).EpHost)" } else { 'файла нет' } }, $VpnMode),
    @('2', 'DNS: кто узнаёт адреса сайтов',            { Set-DnsVariant },                { Get-DnsEncText -Short }),
    @('3', 'DNS-серверы',                              { Edit-DnsServers },               { Get-DnsListText }),
    @('4', 'Порт 53: обычный DNS для программ',        { Set-Port53Menu },                { Get-Dns53State }),
    @('5', 'IPv6',                                     { Invoke-CheckIPv6 },              { if ((Get-PhysV6On).Count) { 'включён' } else { 'выключен' } }),
    @('6', 'Сетевые адаптеры под защитой',             { Select-Adapters },               { (Get-PhysicalAdapters) -join ', ' }),
    @('7', 'DNS роутера',                              { Set-RouterMenu },                { "узнавать у него адреса своих сайтов: $(Get-SystemDnsText)" }),
    @('8', 'Режим работы',                             { Set-WorkMode },                  { Get-ModeText }),
    @('9', 'Ярлык и запуск без вопроса Windows',       { Switch-OpenTask },               { Get-OpenTaskText }),
    @('10', 'Защита внутри WSL',                       { Switch-Wsl },                    { Get-WslText }, { (Get-GuestText) -match 'WSL' -or (Get-Settings).WslMode -eq 'close' }),
    @('11', 'Команда vpn для других скриптов',         { Switch-VpnCommand },             { Get-VpnCommandText }, $VpnMode)
)
$MenuUpdate = @(
    @('1', 'Обновить сейчас',                          { Invoke-ApplyChanges -Download }, { 'скачать и применить' }),
    @('2', 'Обновлять по расписанию: настроить',       { Show-Schedule; Enable-Schedule }, { Get-ScheduleText }),
    @('3', 'Обновлять по расписанию: выключить',       { Disable-Schedule }),
    @('4', 'Запустить задание сейчас',                 { Invoke-ScheduleNow },            { 'проверить, что расписание работает' })
)
$MenuRepair = @(
    @('1', 'Нет интернета',                            { Repair-Internet },               { if (Test-LockdownActive) { 'ИНТЕРНЕТ ЗАКРЫТ БЛОКИРОВКОЙ' } else { 'проверка по шагам и исправление' } }),
    @('2', 'Wi-Fi со страницей входа',                 { Switch-PlainDns },               { if (Get-PauseEnd 'DnsPause') { "обычный DNS$(Get-PauseText 'DnsPause')" } else { 'обычный DNS на время' } }),
    @('3', 'Мой внешний IP',                           { Show-MyIp },                     { if (Test-StopOnly) { '' } else { 'через VPN и напрямую' } }),
    @('4', 'Журнал',                                   { Open-UserFile $LogFile },        { 'что делал скрипт; очистить - cl' }),
    @('5', 'Инструкция',                               { Open-Readme }),
    @('6', 'Программа AmneziaVPN',                     { Set-AmneziaVpnMenu },            { $av = Get-AvText; if ($av -eq 'не установлена') { $av } else { "$av, автозапуск: $(Get-AvText -Autostart)" } }, $VpnMode),
    @('7', 'Перенести списки на другой ПК',            { Move-Lists },                    { 'одним файлом, без ключей' }),
    @('8', 'Вернуть прошлые списки',                   { Restore-PreviousLists }),
    @('9', 'Полный сброс и удаление',                  { Invoke-FullReset }),
    @('10', 'Обрывы VPN',                              { Show-Outages },                  { "за 7 дней: $(Get-OutageCount)" }, $VpnMode)
)
$Submenus = @{
    '2' = @{ Title = 'Сайты';            Items = $MenuSites;    Help = 'sites';    Intro = @('Через VPN - сайт открывается через VPN. Только через VPN - ещё и закрыт, когда VPN выключен.', 'Всё, чего нет в списках, идёт напрямую.') }
    '4' = @{ Title = 'Настройки';        Items = $MenuSettings; Help = 'settings'; Intro = @('Настроить всё по порядку поможет мастер: M.') }
    '5' = @{ Title = 'Обновить списки';  Items = $MenuUpdate;   Help = 'update';   Intro = @('Свежие адреса сайтов из готовых списков.') }
    '7' = @{ Title = 'Помощь и ремонт';  Items = $MenuRepair;   Help = 'repair';   Intro = @() }
}
$MenuMain = @(
    @('1', { if ((Get-AwgStatus).Running) { 'VPN: выключить' } else { 'VPN: включить' } }, { Switch-Tunnel }, { 'из любого раздела - слово vpn' }, $VpnMode),
    @('2', 'Сайты',                                    { Open-Submenu '2' },              { 'добавить, убрать, готовые списки' }),
    @('3', 'Проверить всё',                            { Invoke-FullCheck },              { 'что не так и что нажать' }),
    @('4', 'Настройки',                                { Open-Submenu '4' },              { 'подключение, DNS, адаптеры, ярлык' }),
    @('5', 'Обновить списки',                          { Open-Submenu '5' },              { 'сейчас или по расписанию' }),
    @('6', 'Проверить сайт',                           { Test-Target },                   { 'откроется ли и каким путём' }),
    @('7', 'Помощь и ремонт',                          { Open-Submenu '7' },              { 'нет интернета, журнал, удаление' }),
    @('8', 'Файл hosts',                               { Edit-HostsFile },                { "имена домашних сайтов, записей: $(Get-HostsCount)" })
)

# =====================================================================
#   ЗАПУСК
# =====================================================================
try { Initialize-DnsServers } catch { Write-ErrDetail 'Список DNS-серверов' $_ }
if ($VpnCommand) {
    # vpn on, vpn off 10, vpn status... из другого скрипта: без меню и вопросов, ответ - код выхода
    $code = 1
    try { foreach ($x in @(Invoke-VpnCommand $VpnCommand)) { $code = [int]$x } } catch { Write-ErrDetail 'Команда vpn' $_ }
    exit $code
}
if ($WatchTunnel) {
    # задание раз в 10 минут: пишет в журнал, только если что-то случилось
    try { Clear-StaleLockdown } catch { Write-ErrDetail 'Аварийная блокировка' $_ }
    try { Resume-Pauses } catch { Write-ErrDetail 'Возврат защиты после паузы' $_ }
    try { if (Test-OutagesDue) { Update-Outages } } catch { Write-ErrDetail 'Обрывы VPN' $_ }
    try { Invoke-TunnelRetry } catch { Write-ErrDetail 'Присмотр за VPN' $_ }
    try { Update-PauseTask } catch { Write-ErrDetail 'Конец паузы' $_ }
    exit ([int]($script:ErrCount -gt 0))
}
if ($SyncAdapters) {
    # задание по событию «сеть подключена»: без вопросов, без вывода
    try { Clear-StaleLockdown } catch { Write-ErrDetail 'Аварийная блокировка' $_ }
    try { Invoke-AdapterAutoSync 600 } catch { Write-ErrDetail 'Синхронизация адаптеров' $_ }
    try { Sync-DnsAdapters } catch { Write-ErrDetail 'DNS на новом адаптере' $_ }
    try { Resume-Pauses } catch { Write-ErrDetail 'Возврат защиты после паузы' $_ }
    exit ([int]($script:ErrCount -gt 0))
}
if ($CheckTunnel) {
    # задание при входе в Windows: без вопросов и вывода
    try { Clear-StaleLockdown } catch { Write-ErrDetail 'Аварийная блокировка' $_ }
    try { Resume-Pauses } catch { Write-ErrDetail 'Возврат защиты после паузы' $_ }
    try { Invoke-TunnelCheck } catch { Write-ErrDetail 'Проверка VPN после входа' $_ }
    exit ([int]($script:ErrCount -gt 0))
}
Initialize-Dirs
Write-Log 'INFO' "Запуск VPN-tools $Version$(if ($Auto) { ' (автообновление)' })"
try { if ($Auto) { Start-AutoRun } } catch { Write-ErrDetail 'Итог автообновления' $_ }
try { Clear-StaleLockdown } catch { Write-ErrDetail 'Аварийная блокировка' $_ }
try { Clear-StaleProbe } catch { Write-ErrDetail 'Проверка брандмауэра' $_ }
try { Invoke-AdapterAutoSync } catch { Write-ErrDetail 'Синхронизация адаптеров' $_ }
try { Sync-DnsAdapters } catch { Write-ErrDetail 'DNS на новом адаптере' $_ }
try { Repair-Schedule } catch { Write-ErrDetail 'Исправление автообновления' $_ }
if (-not $Auto) { try { Confirm-FixRights } catch { Write-ErrDetail 'Права на скрипт' $_ } }
try { Confirm-AdapterTask } catch { Write-ErrDetail 'Задание для адаптеров' $_ }
try { Confirm-TunnelTask } catch { Write-ErrDetail 'Задание после входа' $_ }
try { Resume-Pauses } catch { Write-ErrDetail 'Возврат защиты после паузы' $_ }
try { Confirm-WatchTask } catch { Write-ErrDetail 'Задание «Присмотр за VPN»' $_ }
if (-not $Auto) { try { Confirm-OpenTask } catch { Write-ErrDetail 'Запуск без вопроса UAC' $_ } }
if (-not $Auto) { try { Confirm-VpnCommand } catch { Write-ErrDetail 'Команда vpn' $_ } }
try { Convert-RouterAnswer } catch { Write-ErrDetail 'Ответ про роутер' $_ }
if (-not $Auto) { try { Repair-Audit } catch { Write-ErrDetail 'Аудит брандмауэра' $_ } }
if (-not $Auto) { try { Confirm-FirewallReal } catch { Write-ErrDetail 'Проверка брандмауэра' $_ } }
if ($Auto) {
    Write-Log 'INFO' '=== Автообновление: старт ==='
    try { Invoke-ApplyChanges -Download }
    catch { Add-AutoProblem 'error' $_.Exception.Message; Write-ErrDetail 'Автообновление' $_; Clear-StaleLockdown; Send-Notify 'Списки: ошибка' $_.Exception.Message }
    $code = 1
    try { $code = Complete-AutoRun } catch { Write-ErrDetail 'Итог автообновления' $_ }
    Write-Log 'INFO' '=== Автообновление: конец ==='
    exit $code
}
$host.UI.RawUI.WindowTitle = "VPN-tools $Version - $PcName"
Write-Host "  VPN-tools $Version. Нужные сайты - через VPN, остальные - напрямую. ПК: $PcName" -ForegroundColor Cyan
if ([Environment]::OSVersion.Version.Build -lt 22000) { Write-Warn 'Это не Windows 11, а VPN-tools сделан для неё. Здесь он не проверялся, шифрованный DNS (варианты 2 и 3 в 4-2) не включится.' }
try { $who = Get-OtherUserText; if ($who) { Write-Warn "Учётные записи разные: $who Иначе расписание, ярлык и команда vpn не заработают." } } catch { Write-ErrDetail 'Учётная запись' $_ }
try { Invoke-OpenTaskOffer } catch { Write-ErrDetail 'Ярлык' $_ }
Invoke-Menu 'Главное меню' $MenuMain 'main' -Main
