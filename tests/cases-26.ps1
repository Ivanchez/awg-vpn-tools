# Версия 2.6: права на файлы, IP сервера в стоп-листе, итог автообновления, полный сброс, папка import
$global:icacls=@()
function icacls.exe { $global:icacls+=,($args -join ' '); if($args -contains '/setowner' -and -not $global:icaclsFails){$global:unsafe=@()} }
$me='[Security.Principal.WindowsIdentity]::GetCurrent().User.Value'
foreach($n in 'Initialize-Dirs','Repair-ImportDir'){ $fn=Get-Item "function:$n" -ErrorAction SilentlyContinue; if($fn){ Set-Item "function:$n" ([scriptblock]::Create($(if($n -eq 'Initialize-Dirs'){'param() '}else{''})+$fn.ScriptBlock.ToString().Replace($me,"'S-1-5-21-1'"))) } }
$full=[IO.File]::ReadAllText($Src); $blk=$full.Substring($full.LastIndexOf('#   ЗАПУСК'))
$start=$blk.Substring($blk.IndexOf('Initialize-Dirs'))
$start=$start -replace '(?m)^(\s*)exit (\$code|0)\s*$','$1$$global:exit=$2; return' -replace '(?m)^Invoke-Menu .*$','' -replace '(?m)^\$host\.UI.*$',''
function Run-Start([switch]$AutoRun){ $script:Auto=[bool]$AutoRun; $global:exit=$null; . ([scriptblock]::Create($start)); $script:Auto=$false }
function Has($rx){ [bool]($global:screen -match $rx) }
function Covered($ip){ $v=Get-IPv4Int $ip; [bool]@(Get-GroupRules $StopGroup | %{$_.RemoteAddress} | ?{ $b=Get-V4Bounds $_; $b -and $b.S -le $v -and $b.E -ge $v }).Count }
function Put-Rule($name,$addr){ [void](New-NetFirewallRule -Name $name -DisplayName $name -Group $StopGroup -InterfaceAlias 'Ethernet 4' -RemoteAddress $addr) }
function Get-NetIPAddress{}

S '1. Права на скрипт'
$env:ProgramFiles=Split-Path $dir -Parent
try {
 Reset-All; W $F.StopIps '5.5.5.5'; Put-Rule 'r' @('5.5.5.5'); $global:unsafe=@('vpn-tools.ps1: PC\User'); $global:icacls=@(); $global:answers.Enqueue('y'); Run-Start
 T 'запуск: по y права исправлены и задание создано' ([bool]$global:tasks[$AdapterTaskName] -and @($global:icacls|?{$_ -match '/reset'}).Count -ge 2 -and @($global:icacls|?{$_ -match '/setowner \*S-1-5-32-544'}).Count -ge 2) ($global:icacls -join ' | ')
} catch { T 'запуск: по y права исправлены и задание создано' $false "$_" }
try { Reset-All; $global:unsafe=@('x'); $global:icacls=@(); $global:answers.Enqueue('n'); Confirm-FixRights; T 'по n ничего не меняется' (@($global:icacls|?{$_ -match 'reset|setowner'}).Count -eq 0 -and $global:answers.Count -eq 0) } catch { T 'по n ничего не меняется' $false "$_" }
try { Reset-All; $global:unsafe=@('x'); $global:icaclsFails=$true; $global:answers.Enqueue('y'); Confirm-FixRights; T 'не исправилось - сказано честно' (Has 'не исправились') ; $global:icaclsFails=$false } catch { $global:icaclsFails=$false; T 'не исправилось - сказано честно' $false "$_" }
try { Reset-All; $global:unsafe=@('x'); $script:Auto=$true; Confirm-FixRights; $script:Auto=$false; T 'в автообновлении не спрашивает' ($global:screen.Count -eq 0) } catch { $script:Auto=$false; T 'в автообновлении не спрашивает' $false "$_" }
try { Reset-All; $global:unsafe=@('x'); $env:ProgramFiles="$dir/pf"; $global:icacls=@(); Confirm-FixRights; T 'не в Program Files: не спрашивает, советует перенести' ((Has 'Перенеси') -and $global:icacls.Count -eq 0) } catch { T 'не в Program Files: не спрашивает, советует перенести' $false "$_" }
$env:ProgramFiles="$dir/pf"
# настоящая Test-FolderSafe: чужие права только на VPN-tools.cmd
$ast=[Management.Automation.Language.Parser]::ParseFile($Src,[ref]$null,[ref]$null)
foreach($d in $ast.FindAll({param($a) $a -is [Management.Automation.Language.FunctionDefinitionAst] -and $a.Name -in 'Test-FolderSafe','Get-GuardedPaths'},$true)){ . ([scriptblock]::Create($d.Extent.Text.Replace($me,"'S-1-5-21-1'").Replace('$PSCommandPath','$Src'))) }
function Get-Acl { param($LiteralPath)
 $sid=if($LiteralPath -like '*VPN-tools.cmd'){'S-1-5-32-545'}else{'S-1-5-32-544'}
 $id=[pscustomobject]@{Sid=$sid}; $id|Add-Member ScriptMethod Translate { param($t) [pscustomobject]@{Value=$this.Sid} }
 $o=[pscustomobject]@{Access=@([pscustomobject]@{AccessControlType='Allow';FileSystemRights=0x1F01FF;IdentityReference=$id});Owner='Admins'}; $o|Add-Member ScriptMethod GetOwner { param($t) [pscustomobject]@{Value='S-1-5-32-544'} }; $o }
W "$dir/VPN-tools.cmd" "@echo off`r`npowershell.exe -File `"%~dp0vpn-tools.ps1`"`r`n"
$bad=@(Test-FolderSafe); T 'права проверяются и у VPN-tools.cmd' ($bad.Count -eq 1 -and $bad[0] -like 'VPN-tools.cmd*') "$bad"
function Test-FolderSafe { @($global:unsafe) }

S '2. IP сервера в стоп-листе'
function Cur($ip){ W $F.Current (Conf 'KEYa=' 'PUBa=' "${ip}:443") }
Reset-All; Put-Rule 'wide' @('198.51.100.0/255.255.255.0','9.9.9.9','2001:db8::/32'); Put-Rule 'only' @('198.51.100.77'); Put-Rule 'other' @('5.5.5.5')
Cur '198.51.100.77'; $global:watch='9.9.9.9'; $global:gap=$false; [void](Start-Tunnel)
T 'адрес сервера вырезан до запуска туннеля' (-not (Covered '198.51.100.77'))
T 'соседние адреса остались закрыты, IPv6 цел' ((Covered '198.51.100.76') -and (Covered '198.51.100.78') -and (Covered '198.51.100.0') -and (Covered '198.51.100.255') -and (Covered '5.5.5.5') -and -not $global:gap -and @($global:fw|%{$_.RemoteAddress}) -contains '2001:db8::/32')
T 'правило с одним этим адресом удалено, пустых и Any нет' (@($global:fw|?{$_.DisplayName -eq 'only'}).Count -eq 0 -and @($global:fw|?{-not @($_.RemoteAddress).Count -or $_.RemoteAddress -contains 'Any'}).Count -eq 0 -and $script:LockDepth -eq 0 -and -not (Covered '198.51.100.77'))
Reset-All; W $F.Settings '{"Mode":"stoponly"}'; Put-Rule 'r' @('198.51.100.77'); Cur '198.51.100.77'; [void](Start-Tunnel); T 'режим «только стоп-лист»: правила не меняются' (Covered '198.51.100.77')
# импорт нового конфига: сервер отвечает, только если его IP не закрыт стоп-листом
$realHealth=${function:Test-TunnelHealthy}
function Test-TunnelHealthy($w=60){ $e=((RunKey) -split '@')[1] -replace ':\d+$'; $hs=($global:svc -eq 'Running' -and $global:aliveKeys -contains (RunKey) -and -not (Covered $e)); [pscustomobject]@{Ok=$hs;Handshake=$hs;ViaTunnel=$hs;Tcp=$hs;Dns=$hs;Message="hs=$hs"} }
Reset-All; $A=Conf 'KEYa=' 'PUBa=' 'old.example.net:1'; $B=Conf 'KEYb=' 'PUBb=' 'new.example.org:443'
$global:aliveKeys=@('KEYa=@198.51.100.10:1','KEYb=@198.51.100.77:443')
function Bld { $bs=Read-AwgConf $F.Base; $ip=Resolve-Endpoint $bs.EpHost; [pscustomobject]@{Text=(Build-AwgText $bs.Lines @('1.1.1.0/24') "${ip}:$($bs.EpPort)");Count=1;EndpointIp=$ip;EndpointHost=$bs.EpHost} }
W $F.Base $A; [void](Invoke-TunnelApply (Bld)); Put-Rule 's' @('198.51.100.64/26'); $imp=Join-Path $ImportDir 'b.conf'; W $imp $B; $global:answers.Enqueue(''); $global:answers.Enqueue('n'); Import-AwgConf
$r=Invoke-TunnelApply (Bld)
T 'исправный конфиг не отклоняется из-за стоп-листа' ($r -eq 'ok' -and [IO.File]::ReadAllText($F.Base) -ceq $B) "$r"
${function:Test-TunnelHealthy}=$realHealth

S '3. Итог автообновления'
$global:ri=$null
function Get-ScheduledTaskInfo{param([Parameter(ValueFromPipeline)]$i)process{ $global:ri }}
function Info($code,$when=(Get-Date)){ $global:ri=[pscustomobject]@{NextRunTime=(Get-Date).AddDays(4);LastRunTime=$when;LastTaskResult=$code} }
function Get-UrlText($u){ if($global:netFail){throw 'сайт не ответил'}; '[{"hostname":"5.5.5.5"}]' }
function Auto-Case([bool]$vpn,[bool]$net){ Reset-All; $global:netFail=-not $net; W $F.StopUrl 'https://x/'; W $F.TunUrl 'https://x/'; $script:tun=$vpn
 W $F.Base (Conf 'KEYa=' 'PUBa=' 'old.example.net:1'); $global:tasks[$TaskName]=[pscustomobject]@{TaskName=$TaskName;Actions=@();Triggers=@();State='Ready'} }
function Repair-Schedule {}
function Update-TunnelList { param([switch]$NoPrompt) }
function Test-TunnelAlive { $script:tun }
Auto-Case $false $true; Run-Start -AutoRun; Info $global:exit; $x=Get-ScheduleText
T 'VPN выключен: пропущено, код не 0' ($x -match 'пропущено' -and $global:exit -eq 1) "$x / $($global:exit)"
Auto-Case $true $false; Run-Start -AutoRun; Info $global:exit; $x=Get-ScheduleText
T 'список не скачался: ошибка с датой' ($x -match 'последнее \d\d\.\d\d \d\d:\d\d - ошибка$' -and $global:exit -eq 1) "$x"
$global:screen.Clear(); Show-Schedule; T 'в расписании названа причина' (Has 'Причина: .*не скачался') ($global:screen -join '|')
Auto-Case $true $true; Run-Start -AutoRun; Info $global:exit; $x=Get-ScheduleText
T 'всё удалось: успешно, код 0' ($x -match '\d\d:\d\d - успешно$' -and $global:exit -eq 0) "$x"
Auto-Case $true $true; W $F.State ('{"AutoStart":"'+(Get-Date -Format 'yyyy-MM-dd HH:mm')+'","AutoEnd":""}'); Info 0; $x=Get-ScheduleText; T 'начато и не закончено: прервано' ($x -match 'прервано') "$x"
Info 267009; $x=Get-ScheduleText; T 'идёт сейчас' ($x -match 'идёт сейчас') "$x"
W $F.State '{"AutoStart":"2026-12-01 20:36","AutoEnd":"2026-12-01 20:37","AutoResult":"ok"}'; Info 1; $x=Get-ScheduleText; T 'запуск позже записи с кодом 1: ошибка, а не старое «успешно»' ($x -match 'ошибка') "$x"
W $F.State '{}'; Info 0; $x=Get-ScheduleText; T 'запуск версии 2.5: результат неизвестен' ($x -match 'неизвестен') "$x"
Info 267011 ([datetime]'1999-11-30'); $x=Get-ScheduleText; T 'ещё не запускалось' ($x -match 'ещё не запускалось') "$x"

S '4. Полный сброс'
function Restore-Dns{param([switch]$NoPrompt)}
function Start-Process { param($FilePath,$ArgumentList,$WorkingDirectory,$WindowStyle,$Verb) $global:started+="$ArgumentList" }
function Read-Host { param($p) if($p -match 'Что сделать'){return $global:choice}; 'y' }
${function:Invoke-FullResetSteps}=[scriptblock]::Create((${function:Invoke-FullResetSteps}.ToString() -replace '(?m)^\s*exit\s*$','return'))
function Seed { Reset-All; $global:started=@(); Initialize-Dirs
 foreach($v in $F.Values){ if(-not (Test-Path $v)){ W $v 'x' } }; W $F.State '{}'; W $F.Settings '{}'
 W "$($F.StopList).bak" 'x'; W (Join-Path $SecureDir 'base.conf.bak') 'x'; W (Join-Path $ImportDir 'k.conf') 'key'
 W "$dir/README.md" "# VPN-tools`r`n"; W "$dir/CONTEXT.md" "# VPN-tools - x`r`n"; W "$dir/AUDIT-PROMPT.md" "# Промт: аудит VPN-tools`r`n"; W "$dir/test-log.txt" "# вывод VPN-tools`r`n"
 W "$dir/VPN-tools.cmd" "@echo off`r`npowershell.exe -File `"%~dp0vpn-tools.ps1`"`r`n" }
$script:snapshot=[IO.File]::ReadAllBytes("$dir/s.ps1")
Seed; $global:choice='1'; Invoke-FullReset
T 'вариант 1: настройки, конфиг, документы и скрипт на месте' ((Test-Path $F.Base) -and (Test-Path $F.MyDomains) -and (Test-Path $F.StopUrl) -and (Test-Path "$dir/README.md") -and (Test-Path "$dir/s.ps1") -and $global:started.Count -eq 0 -and -not (Test-Path $F.State))
Seed; W "$dir/my-photo.jpg" 'x'; New-Item -ItemType Directory "$dir/work" -Force|Out-Null; W "$dir/work/plan.txt" 'x'; W (Join-Path $ImportDir 'notes.txt') 'x'; W "$dir/test-log.txt" 'мой журнал'
$global:choice='2'; Invoke-FullReset
$cmd="$($global:started)"
T 'вариант 2: чужие файлы целы' ((Test-Path "$dir/my-photo.jpg") -and (Test-Path "$dir/work/plan.txt") -and (Test-Path (Join-Path $ImportDir 'notes.txt')) -and (Test-Path "$dir/test-log.txt"))
T 'вариант 2: папка не удаляется целиком' ($cmd -match 'rmdir' -and $cmd -notmatch 'rmdir /s') $cmd
T 'вариант 2: свои файлы, настройки и ключи удалены' (-not (Test-Path $SecureDir) -and -not (Test-Path $F.MyDomains) -and -not (Test-Path $F.StopUrl) -and -not (Test-Path (Join-Path $ImportDir 'k.conf')) -and -not (Test-Path $LogDir) -and -not (Test-Path "$dir/README.md") -and -not (Test-Path "$dir/CONTEXT.md") -and -not (Test-Path "$dir/AUDIT-PROMPT.md") -and -not (Test-Path "$dir/s.ps1") -and $cmd -match 'del /f /q ".*VPN-tools\.cmd"') "$(Get-ChildItem $dir -Recurse -File)"
[IO.File]::WriteAllBytes("$dir/s.ps1",$script:snapshot)
# data\import - ссылка на чужую папку
$ext="$dir-ext"; New-Item -ItemType Directory $ext -Force|Out-Null; W "$ext/their.conf" 'чужое'
Seed; Remove-Item $ImportDir -Recurse -Force; New-Item -ItemType SymbolicLink -Path $ImportDir -Target $ext|Out-Null; $global:choice='2'; Invoke-FullReset
T 'вариант 2: по ссылке ничего не удаляется' ((Test-Path "$ext/their.conf") -and -not (Get-Item -LiteralPath $ImportDir -Force -ErrorAction SilentlyContinue))
[IO.File]::WriteAllBytes("$dir/s.ps1",$script:snapshot)

S '5. Папка import'
function Fresh { if(Get-Item -LiteralPath $ImportDir -Force -ErrorAction SilentlyContinue){ if((Get-Item -LiteralPath $ImportDir -Force).LinkType){[IO.Directory]::Delete($ImportDir)}else{Remove-Item $ImportDir -Recurse -Force} } }
Reset-All; New-Item -ItemType Directory $DataDir -Force|Out-Null; Fresh; $global:icacls=@(); Initialize-Dirs
T 'права на import выданы при создании' (@($global:icacls|?{$_ -like "$ImportDir *"}).Count -eq 1)
$global:icacls=@(); Initialize-Dirs; T 'при следующем запуске не выдаются' (@($global:icacls|?{$_ -like "$ImportDir *"}).Count -eq 0) ($global:icacls -join '|')
Fresh; New-Item -ItemType SymbolicLink -Path $ImportDir -Target $ext|Out-Null; Initialize-Dirs
T 'ссылка вместо import убрана, чужая папка цела' (-not (Get-Item -LiteralPath $ImportDir -Force).LinkType -and (Test-Path "$ext/their.conf"))
function Read-Host { param($p) if($global:answers.Count){return $global:answers.Dequeue()}; 'n' }
W "$ext/their.conf" (Conf 'KEYz=' 'PUBz=' 'new.example.org:9')
Reset-All; Fresh; $global:swap=$true; function Read-Host { param($p) if($p -match 'Путь к'){ Fresh; New-Item -ItemType SymbolicLink -Path $ImportDir -Target $ext|Out-Null; return '' }; 'n' }
New-Item -ItemType Directory $ImportDir -Force|Out-Null; Import-AwgConf
T 'подмена во время вопроса: чужой конфиг не взят и не удалён' (-not (Test-Path $F.Base) -and (Test-Path "$ext/their.conf"))
function Read-Host { param($p) if($p -match 'Путь к'){ return '' }; 'n' }
Reset-All; Fresh; New-Item -ItemType Directory $ImportDir -Force|Out-Null; New-Item -ItemType SymbolicLink -Path (Join-Path $ImportDir 'l.conf') -Target "$ext/their.conf"|Out-Null; Import-AwgConf
T 'файл-ссылка в import пропускается' (-not (Test-Path $F.Base) -and (Test-Path "$ext/their.conf"))
Fresh; Remove-Item $ext -Recurse -Force
