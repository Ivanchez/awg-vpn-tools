# Версия 4.0: меню и шапка, ответы в строке, паузы в минутах, ярлык, мои сайты, память адресов, VPN без перезапуска, второй туннель, короткая проверка, WSL, нет интернета, перенос
$ast=[Management.Automation.Language.Parser]::ParseFile($Src,[ref]$null,[ref]$null)
function Load([string[]]$names){ foreach($d in $ast.FindAll({param($a) $a -is [Management.Automation.Language.FunctionDefinitionAst] -and $a.Name -in $names},$true)){ . ([scriptblock]::Create(($d.Extent.Text -replace '^function ','function script:'))) } }
function Has($rx){ [bool]($global:screen -match $rx) }
function LogHas($rx){ (Test-Path $LogFile) -and [IO.File]::ReadAllText($LogFile) -match $rx }
function Try-T($name,[scriptblock]$b){ $global:screen.Clear(); $global:answers.Clear(); try { $r=& $b; T $name ([bool]($r|Select-Object -Last 1)) } catch { T $name $false "$_" } }
function Ask([string[]]$a){ $global:answers.Clear(); $a|%{$global:answers.Enqueue($_)} }
function icacls.exe {}
function Get-Me { [pscustomobject]@{Name='PC\User';User=[pscustomobject]@{Value='S-1-5-21-1'}} }
$global:pol=$null; $global:dohOn=@()
function Get-RegValue($p,$n){ if($n -eq 'DoHPolicy'){$global:pol}elseif($n -eq 'NameServer'){$global:static}elseif($n -eq 'DohFlags'){ if($global:dohOn -contains (Split-Path $p -Leaf)){1} } }
function Set-RegDword($p,$n,$v){ if($n -eq 'DoHPolicy'){$global:pol=$v} }
function Remove-ItemProperty { [CmdletBinding()]param($Path,$Name) if($Name -eq 'DoHPolicy'){$global:pol=$null} }
$global:static='9.9.9.9,1.1.1.1'; $global:srv=@{}
function Get-DnsClientServerAddress{ [CmdletBinding()]param($InterfaceAlias,$AddressFamily) [pscustomobject]@{ServerAddresses=@($global:srv[$InterfaceAlias]|?{$_})} }
function Set-DnsClientServerAddress{ [CmdletBinding()]param($InterfaceAlias,$ServerAddresses,[switch]$ResetServerAddresses) $global:srv[$InterfaceAlias]=@($ServerAddresses) }
$global:v6=@{}
function Get-NetAdapterBinding { [CmdletBinding()]param($Name,$ComponentID) [pscustomobject]@{Enabled=[bool]$global:v6[$Name]} }
function Enable-NetAdapterBinding { [CmdletBinding()]param($Name,$ComponentID) $global:v6[$Name]=$true }
function Disable-NetAdapterBinding { [CmdletBinding()]param($Name,$ComponentID) $global:v6[$Name]=$false }
$global:deadDoh=@(); function Test-DohServer($Ip,$HostName,$Ms){ $global:deadDoh -notcontains $Ip }
function Test-TunnelAlive { $global:svc -eq 'Running' -and $global:link }; $global:link=$true
function Read-AwgStatus { [pscustomobject]@{Running=($global:svc -eq 'Running');Up=($global:svc -eq 'Running');HandshakeAge=$(if($global:link){5});Rx=0;Tx=0;Endpoint='x'} }
function Open-UserFile($p){ $global:opened=$p; if($global:edit){ & $global:edit $p } }
# DNS «как в Windows»: таблица имён + брандмауэр + туннель
$global:gpo=$false; $global:nameDead=$false; $global:netOk=$true
function Resolve-A($n,$s){
  $hit=@($global:nrpt|?{ $ns=$_.Namespace; @($ns|?{ $_ -eq $n -or ($_ -like '.*' -and $n.EndsWith($_)) }).Count })
  if(-not $hit.Count -or $global:gpo){ if($global:netOk){return @('203.0.113.9')}; return @() }
  $all=@($global:fw|?{$_.DisplayName -eq $RuleNamesProbe}|%{$_.RemoteAddress}); $phys=@($global:fw|?{$_.DisplayName -eq $RuleNames}|%{$_.RemoteAddress}); $up=Test-TunnelAlive
  foreach($x in $hit[0].NameServers){ if($all -contains $x -or (-not $up -and $phys -contains $x) -or $global:nameDead){continue}; return @('203.0.113.10') }
  return @() }
function Fresh { Reset-All; if(Test-Path $LogFile){Remove-Item $LogFile}; $global:pol=$null; $global:srv=@{'Ethernet 4'=@('10.20.0.1')}; $global:svc='Running'; $global:link=$true; $global:gpo=$false; $global:nameDead=$false; $global:netOk=$true; $global:nrptFail=$false; $global:deadDoh=@(); $global:edit=$null; $global:v6=@{}; $global:static='9.9.9.9,1.1.1.1'; Set-DnsServerVars $DohStandard }
$global:dns['vpn.srv.example']='198.51.100.10'
function Base { W $F.Base (Conf 'KEYa=' 'PUBa=' 'vpn.srv.example:443'); W $F.Current (Conf 'KEYa=' 'PUBa=' '198.51.100.10:443') }
$global:urls=@(); $global:web=@{}
function Get-UrlText($u){ $global:urls+=$u; foreach($k in $global:web.Keys){ if($u -match $k){ if($global:web[$k] -eq 'FAIL'){throw 'нет ответа'}; return $global:web[$k] } }; throw "нет заглушки $u" }
$ipUrl='https://iplist.opencck.org/?format=text&data=ip4&site=claude.ai&site=yt.com'
$jsUrl='https://iplist.opencck.org/?format=json&data=cidr4&site=claude.ai&site=yt.com'
$global:webOk=@{ 'format=amnezia&data=cidr4'='[{"hostname":"5.5.5.0\/24","ip":""},{"hostname":"6.6.6.0\/24","ip":""},{"hostname":"6.6.7.1\/32","ip":""}]'; 'format=amnezia&data=cidr6'='[{"hostname":"2a00:1::\/32","ip":""}]'; 'format=json&data=cidr4'='{"claude.ai":["5.5.5.0/24"],"yt.com":["6.6.6.0/24","6.6.7.1/32"]}'; 'data=domains&site=claude.ai&site=yt.com&wildcard=1'='{"claude.ai":["claude.ai","anthropic.com","5.5.5.5","bad"],"yt.com":["yt.com","google.com"]}'; 'data=domains&site=claude.ai&site=yt.com$'='{"claude.ai":["x.claude.ai"],"yt.com":["yt.com","accounts.google.com","google.com","www.notgoogle.com"]}' }
function Web { $global:web=[ordered]@{}; foreach($k in ($global:webOk.Keys|Sort-Object Length -Descending)){ $global:web[$k]=$global:webOk[$k] } }
function Names { Fresh; Base; Web; [void](Save-ListFromUrl $ipUrl $F.StopList); W $F.StopDomains "мой.рф`nopen.spotify.com"; $global:ops=@() }


# сервер отвечает, если ключ и адрес из upIps
$global:epDns=@{'vpn.srv.example'=@('198.51.100.10')}; $global:upIps=@('198.51.100.10')
Load 'Resolve-Endpoint','Select-ServerIps','Test-FreshHandshake'
function Resolve-EndpointAll($n){ if($n -match '^[\d.]+$'){return @($n)}; @($global:epDns[$n]|?{$_}) }
function Test-TunnelHealthy($w=60){ $ok=Test-TunnelAlive; [pscustomobject]@{Ok=$ok;Handshake=$ok;ViaTunnel=$ok;Tcp=$ok;Dns=$ok;Message="hs=$ok"} }
function Test-TunnelAlive { $ip=((RunKey) -split '@')[1] -replace ':\d+$'; $global:svc -eq 'Running' -and $global:upIps -contains $ip }
function Up { Fresh; Base; $global:epDns['vpn.srv.example']=@('198.51.100.10'); $global:upIps=@('198.51.100.10'); $global:svc='Running'; $global:run=[IO.File]::ReadAllText($F.Current); $script:PreAnswer=''; $script:PreChoice=''; $script:PreExtra=''; $script:PlanStep=$null; $script:AgedIps=@{}; $global:other=@(); $global:screen.Clear() }
function Scr { $global:screen -join "`n" }
$global:other=@()
function Get-Service { [CmdletBinding()]param($Name) if(-not $Name){ foreach($o in $global:other){[pscustomobject]@{Name=$o;Status='Running';StartType='Automatic'}} } }
function Disable-NetFirewallRule { param([Parameter(ValueFromPipeline)]$i) process{$i.Enabled='False'} }; function Enable-NetFirewallRule { param([Parameter(ValueFromPipeline)]$i) process{$i.Enabled='True'} }
function Line($c,$x,$a){ $script:PreChoice=$c; $script:PreExtra=$x; $script:PreAnswer=$a }
function Clear-Host { $global:cleared++ }
$global:sec=[pscustomobject]@{Tunnel=@();Stop=@();Broken=$false}; function Get-SecretDomains { [pscustomobject]@{Tunnel=@($global:sec.Tunnel);Stop=@($global:sec.Stop);Broken=$false} }; function Save-SecretDomains($o){ $global:sec=$o }
function NoSec { $global:sec=[pscustomobject]@{Tunnel=@();Stop=@();Broken=$false} }
$global:cacheText=$null; function Protect-Text($t,$p){ if($p -eq $F.DnsCache){$global:cacheText=$t} }; function Unprotect-Text($p){ if($p -eq $F.DnsCache){$global:cacheText} }

S '1. Меню и шапка'
Try-T 'порядок главного меню - как просили' { ($MenuMain|%{ if($_[1] -is [scriptblock]){'VPN'}else{$_[1]} }) -join '|' -eq 'VPN|Сайты|Проверить всё|Настройки|Обновить списки|Проверить сайт|Помощь и ремонт|Файл hosts' }
Try-T 'первый пункт называет действие: выключить или включить' { Up; $a=Get-ItemTitle $MenuMain[0]; $global:svc=$null; $a -eq 'VPN: выключить' -and (Get-ItemTitle $MenuMain[0]) -eq 'VPN: включить' }
Try-T 'шапка: четыре строки, у каждой своё название' { Up; Show-Header; (Has '^  VPN ') -and (Has '^  Защита ') -and (Has '^  DNS ') -and (Has '^  Списки ') -and (Has 'подключён, сервер ответил 5 с назад') -and (Has '^не настроена$') }
Try-T 'число со словом: 1 адрес, 2 адреса, 5, 11 и 268 адресов, 21 адрес' { (@(1,2,5,11,268,21,474)|%{Get-CountText $_ 'адрес' 'адреса' 'адресов'}) -join ',' -eq '1 адрес,2 адреса,5 адресов,11 адресов,268 адресов,21 адрес,474 адреса' }
Try-T 'правка не применена - жёлтая строка в шапке с готовым ответом' { Up; W $F.StopIps '5.5.5.5'; [void](Install-StopRules); Show-Header; $a=Has 'Применить: 2-9-y'; W $F.StopIps '5.5.5.5 6.6.6.6'; Show-Header; -not $a -and (Has 'Применить: 2-9-y') }
Try-T 'в разделе видно, как перейти в другой' { Up; Show-Menu 'Сайты' $MenuSites @() -Path '2'; (Has 'сотри «2-»') -and (Has '^\s+2-9\s') }
Try-T 'у каждого пункта с ответом в строке есть подсказка, и наоборот' { -not @(Compare-Object @($TailRx.Keys) @($TailHint.Keys)).Count }
Try-T 'удаление и сброс ответа в строке не принимают' { -not $TailRx.ContainsKey('2-8') -and -not $TailRx.ContainsKey('7-9') }
Try-T 'справка есть для каждого раздела' { $n=@(); foreach($k in $Submenus.Keys){ $global:screen.Clear(); Show-Help $Submenus[$k].Help; $n+=(Scr).Length }; $global:screen.Clear(); Show-Help 'main'; @($n|?{$_ -lt 300}).Count -eq 0 -and (Has 'vpn      включить') }
Try-T 'сайт из строки меню в журнал не пишется' { Up; Line 'tajna.example' '' ''; Invoke-MenuItem @('6','Проверить сайт',{}) '0'; (LogHas 'свой сайт') -and -not (LogHas 'tajna') }


S '2. Очередь'
function SPL($t,$p=''){ @(Split-Plan $t $p) -join '|' }
Try-T 'copy из test - всегда последним' { (SPL 'test,7-3') -eq '3|6-4-y|7-3|copy' -and (SPL '5-1-y,test,4-6') -eq '5-1-y|3|6-4-y|4-6|copy' }
Try-T 'copy после test не двоится, выход остаётся последним' { (SPL 'test,copy') -eq '3|6-4-y|copy' -and (SPL 'test,q') -eq '3|6-4-y|copy|q' }
Try-T 'без test порядок не меняется' { (SPL '3,copy,7-3') -eq '3|copy|7-3' }
Try-T 'строка проверок с ответами принимается целиком' { $p=@(Split-Plan '4-9-y,2-5-1-y,2-7-45,7-2-15,4-7-1-y,4-6-a,5-2-7-23:00-y,test' ''); -not @($p|%{Resolve-PlanStep $_ ''}|?{$_.Why}).Count -and $p.Count -eq 10 }
Try-T 'лишний ответ - вся строка не запускается, сказано почему' { $r=Resolve-PlanStep '7-9-y' ''; $q=Resolve-PlanStep '2-3-7' ''; $r.Why -match 'всегда спрашивает' -and $q.Why -match '1 или 2' }

S '3. Паузы в минутах'
function StopOn { Up; W $F.StopIps '6.6.6.6'; [void](Install-StopRules); $global:screen.Clear() }
function Left($n){ [math]::Round(((Get-PauseEnd $n)-(Get-Date)).TotalMinutes) }
Try-T 'Enter - 30 минут' { StopOn; Ask ''; Switch-StopRules; $global:fw[0].Enabled -eq 'False' -and (Left 'StopPause') -in 30,31 }
Try-T '2-7-45 - без вопросов' { StopOn; Line '45' '' ''; Switch-StopRules; (Left 'StopPause') -in 45,46 -and (Has 'ответ из меню') }
Try-T 'спрашивает именно минуты; чепуха и 2000 переспрашиваются' { StopOn; Ask 'abc','2000','10'; Switch-StopRules; (Left 'StopPause') -in 10,11 -and (Has 'Не понял «abc»') -and (Has 'Не понял «2000»') }
Try-T '0 - пока не включу сам: времени и задания нет' { StopOn; Line '0' '' ''; Switch-StopRules; $null -eq (Get-PauseEnd 'StopPause') -and $global:fw[0].Enabled -eq 'False' -and -not $global:tasks.Contains($PauseTaskName) }
Try-T 'задание «Конец паузы» стоит на эту самую минуту' { StopOn; Line '20' '' ''; Switch-StopRules; $t=$global:tasks[$PauseTaskName]; $at=@($t.Triggers)[0].At; $e=Get-PauseEnd 'StopPause'; $e.Second -eq 0 -and [math]::Abs(($at-$e).TotalSeconds) -le 2 }
Try-T '2-7-y включает и убирает задание; если включено - не трогает' { StopOn; Line '20' '' ''; Switch-StopRules; Line '' '' 'y'; Switch-StopRules; $a=$global:fw[0].Enabled -eq 'True' -and -not $global:tasks.Contains($PauseTaskName) -and "$((Get-State).StopPause)" -eq ''; Line '' '' 'y'; Switch-StopRules; $a -and $global:fw[0].Enabled -eq 'True' -and (Has 'уже включена') }
Try-T 'выключена: число продлевает, n оставляет, Enter включает' { StopOn; Line '10' '' ''; Switch-StopRules; Ask '90'; Switch-StopRules; $a=(Left 'StopPause') -in 90,91; Ask 'n'; Switch-StopRules; $b=$global:fw[0].Enabled -eq 'False'; Ask ''; Switch-StopRules; $a -and $b -and $global:fw[0].Enabled -eq 'True' }
Try-T 'время вышло: фоновое задание включает защиту и только потом убирает себя' { StopOn; Line '20' '' ''; Switch-StopRules; Set-StateValue 'StopPause' (Get-Date).AddMinutes(-1).ToString('yyyy-MM-dd HH:mm'); $script:WatchTunnel=$true; Resume-Pauses; $a=$global:fw[0].Enabled -eq 'True' -and $global:tasks.Contains($PauseTaskName); $script:WatchTunnel=$null; Update-PauseTask; $a -and -not $global:tasks.Contains($PauseTaskName) }
Try-T 'две паузы сразу: задание - на ближайшую, потом на вторую' { StopOn; Set-Pause 'StopPause' 60; Set-Pause 'DnsPause' 10; $a=$global:tasks[$PauseTaskName]; Clear-Pause 'DnsPause'; $a -and $global:tasks.Contains($PauseTaskName) -and (Get-PauseEnd 'StopPause') }
Try-T 'папка скрипта небезопасна - задания нет, человек предупреждён' { StopOn; $global:unsafe=@('x'); $global:tasks.Clear(); Line '20' '' ''; Switch-StopRules; $global:unsafe=@(); -not $global:tasks.Contains($PauseTaskName) -and (Has 'только если VPN-tools будет открыт') }
Try-T 'шапка говорит, во сколько включится, и чем включить сейчас' { StopOn; Line '20' '' ''; Switch-StopRules; $global:screen.Clear(); Show-Header; (Has 'защита включится сама в ') -and (Has '2-7-y') }
function DnsOn { Up; Enable-EncryptedDns 3 'keep'; $global:screen.Clear() }
Try-T '7-2-15: обычный DNS на 15 минут, 7-2-y возвращает' { DnsOn; Line '15' '' ''; Switch-PlainDns; $a=$null -eq $global:pol -and (Left 'DnsPause') -in 15,16; Line '' '' 'y'; Switch-PlainDns; $a -and $global:pol -eq 3 -and $null -eq (Get-PauseEnd 'DnsPause') }
Try-T '7-2, когда DNS и так обычный: ничего не делает' { Up; Switch-PlainDns; (Has 'DNS и так обычный') -and $null -eq (Get-PauseEnd 'DnsPause') }
Try-T '7-2-0 не годится: бессрочно обычный DNS - это 4-2-1' { DnsOn; Line '0' '' ''; Ask 'n'; Switch-PlainDns; (Has 'от 1 до 1440') -and $global:pol -eq 3 }

S '4. Ответы в строке'
Try-T '4-5-n и 4-5-y - к чему привести, а не «наоборот»' { Up; $global:v6=@{'Ethernet 4'=$true}; Line '' '' 'n'; Invoke-CheckIPv6; $a=-not $global:v6['Ethernet 4']; Line '' '' 'n'; Invoke-CheckIPv6; $b=-not $global:v6['Ethernet 4'] -and (Has 'IPv6 уже выключен'); Line '' '' 'y'; Invoke-CheckIPv6; $a -and $b -and $global:v6['Ethernet 4'] }
Try-T '4-6-a и 4-6-1' { Up; Line 'a' '' ''; Select-Adapters; $a=(Get-Settings).AdapterMode -eq 'auto'; Line '1' '' ''; Select-Adapters; $b=(Get-Settings).AdapterMode; Line 'a' '' ''; Select-Adapters; $a -and $b -eq 'manual' }
Try-T '4-7-1-y и 4-7-2-n' { Up; Line '1' 'y' ''; Set-RouterMenu; Line '2' 'n' ''; Set-RouterMenu; (Get-Settings).SystemDns -eq 'no' -and (Has 'Роутер шифрует DNS: да') }
Try-T '4-8-2 и обратно 4-8-1' { Up; $global:svc=$null; Line '2' '' ''; Set-WorkMode; $a=Test-StopOnly; Line '1' '' ''; Set-WorkMode; $a -and -not (Test-StopOnly) }
function New-ScheduledTaskTrigger { param([switch]$Weekly,$DaysOfWeek,$At,[switch]$Once,[switch]$AtStartup,[switch]$AtLogOn,$RepetitionInterval) if($Weekly){$global:weekly="$DaysOfWeek $($At.ToString('HH:mm'))"}; [pscustomobject]@{Delay='';At=$At} }
function New-ScheduledTaskSettingsSet { param([switch]$StartWhenAvailable,[switch]$AllowStartIfOnBatteries,[switch]$DontStopIfGoingOnBatteries,[switch]$DontStopOnIdleEnd,$MultipleInstances,$ExecutionTimeLimit,$Priority,[switch]$RunOnlyIfNetworkAvailable,[switch]$RunOnlyIfIdle,$IdleDuration,$IdleWaitTimeout) $global:idle=[bool]$RunOnlyIfIdle; 1 }
function Show-Schedule {}
Try-T '5-2-7-23:00-y: воскресенье, 23:00, когда не за ПК' { Up; Line '7' '23:00' 'y'; try{Enable-Schedule}catch{}; $global:weekly -eq 'Sunday 23:00' -and (Has 'не работаешь за ПК.*: y   <- ответ из меню') }
Try-T '5-2-1-9.30-n: понедельник, 9:30, в любое время' { Up; Line '1' '9.30' 'n'; try{Enable-Schedule}catch{}; $global:weekly -eq 'Monday 09:30' -and (Has 'не работаешь за ПК.*: n   <- ответ из меню') }
Try-T '4-4-1 закрывает и открывает порт 53' { Up; Line '1' '' ''; Set-Port53Menu; $a=Get-Dns53State; Line '1' '' ''; Set-Port53Menu; $a -eq 'закрыт' -and (Get-Dns53State) -eq 'ОТКРЫТ' }

S '5. Ярлык и запуск без вопроса Windows'
$global:links=@(); function Save-Shortcut($p){ $global:links+=$p; W $p 'lnk' }; function Get-ShortcutPaths { @("$dir/d.lnk","$dir/r.lnk") }
function OT { Up; $global:links=@(); Remove-Item "$dir/d.lnk","$dir/r.lnk" -ErrorAction SilentlyContinue }
Try-T 'при запуске спрашивает один раз; «да» включает' { OT; Ask 'y'; Invoke-OpenTaskOffer; $a=$global:tasks.Contains($OpenTaskName) -and $global:links.Count -eq 2; Invoke-OpenTaskOffer; $a }
Try-T '«нет» запоминается' { OT; Ask 'n'; Invoke-OpenTaskOffer; Invoke-OpenTaskOffer; -not $global:tasks.Contains($OpenTaskName) -and (Get-State).OpenAsked }
Try-T 'нельзя включить - не спрашивает' { OT; $global:unsafe=@('x'); Invoke-OpenTaskOffer; $global:unsafe=@(); -not $global:tasks.Contains($OpenTaskName) }
Try-T '4-9-y включает, повтор ничего не ломает и возвращает пропавший ярлык' { OT; Line '' '' 'y'; Switch-OpenTask; Remove-Item "$dir/d.lnk"; Line '' '' 'y'; Switch-OpenTask; $global:tasks.Contains($OpenTaskName) -and (Has 'Уже включено') -and (Test-Path "$dir/d.lnk") }
Try-T '4-9-n выключает, повтор спокойно' { Line '' '' 'n'; Switch-OpenTask; $a=-not $global:tasks.Contains($OpenTaskName); Line '' '' 'n'; Switch-OpenTask; $a -and (Has 'Уже выключено') }
Try-T 'сказано, что именно открывается без вопроса: ярлык, .cmd из папки, vpn' { OT; Line '' '' 'y'; Switch-OpenTask; (Has 'ярлык на рабочем столе') -and (Has 'файл .*VPN-tools\.cmd') -and (Has 'команда vpn') -and (Has 'vpn-tools\.ps1 напрямую') }

S '6. Мои сайты'
function Ap { $global:applied=@(); function script:Invoke-ApplyTunnel { $global:applied+='tun' }; function script:Invoke-ApplyStop { $global:applied+='stop' }; function script:Invoke-ApplyLists { $global:applied+='all' } }
function UnAp { Load 'Invoke-ApplyTunnel','Invoke-ApplyStop','Invoke-ApplyLists' }
Try-T 'домен, ссылка и IP уходят в свои файлы' { Up; Ap; Ask 'site.example https://www.Two.example/path 1.2.3.0/24','1','n'; Add-Site; $d=@(Read-TextLines $F.MyDomains); ($d -join ',') -eq 'site.example,www.two.example' -and (@(Read-TextLines $F.MyIps) -join ',') -eq '1.2.3.0/24' }
Try-T 'для IP зашифрованный список не предлагается' { Up; Ap; Ask '1.2.3.4','3','2','n'; Add-Site; (Has 'Не понял «3»') -and @(Read-TextLines $F.StopIps) -contains '1.2.3.4' }
Try-T 'не сайт и частный адрес - переспрос с причиной' { Up; Ap; Ask 'ерунда','192.168.1.1','2001:db8::1','ok.example','1','n'; Add-Site; (Has 'не похоже на домен') -and (Has '192\.168\.1\.1 - частная') -and (Has 'IPv6') -and @(Read-TextLines $F.MyDomains) -contains 'ok.example' }
Try-T '2-1-site.example-2-y: одной строкой, с применением' { Up; Ap; Line 'site.example' '2' 'y'; Add-Site; @(Read-TextLines $F.StopDomains) -contains 'site.example' -and ($global:applied -join ',') -eq 'stop' }
Try-T 'добавили другим способом - из прежнего списка сайт уходит' { Up; Ap; W $F.MyDomains "# мои`nsite.example, other.example # два`nthird.example`n"; Line 'site.example' '2' 'n'; Add-Site; $t=[IO.File]::ReadAllText($F.MyDomains); $t -match '# мои' -and $t -match 'other\.example\s+# два' -and $t -notmatch 'site\.example' -and $t -match 'third' -and @(Read-TextLines $F.StopDomains) -contains 'site.example' }
Try-T 'повторное добавление ничего не меняет' { Up; Ap; W $F.MyDomains 'site.example'; Line 'https://site.example/x' '1' 'y'; Add-Site; @(Read-TextLines $F.MyDomains).Count -eq 1 -and (Has 'уже есть') -and -not $global:applied.Count }
Try-T 'зашифрованный: имени нет ни в файлах, ни в журнале, экран предлагается очистить' { Up; Ap; NoSec; $global:cleared=0; W $F.MyDomains 'tajna.example'; Ask 'tajna.example','4','y','n'; Add-Site; $global:sec.Stop -contains 'tajna.example' -and -not @(Read-TextLines $F.MyDomains).Count -and -not (LogHas 'tajna') -and $global:cleared -eq 1 }
NoSec
Try-T 'обычный сайт в журнале тоже не назван' { Up; Ap; Line 'moy.example' '1' 'n'; Add-Site; -not (LogHas 'moy\.example') -and (LogHas 'Добавлено сайтов: 1') }
Try-T 'список: каждый сайт один раз, со способом' { Up; W $F.MyDomains "a.example`nb.example"; W $F.StopDomains 'b.example'; W $F.MyIps '1.2.3.4'; $s=@(Get-OwnSites); $s.Count -eq 3 -and ($s|?{$_.Name -eq 'b.example'}).Side -eq 'Stop' }
Try-T 'сменить способ и убрать; убрать всегда переспрашивает' { Up; Ap; W $F.MyDomains "a.example`nb.example"; Ask '1','2','2','3','y','','y'; Edit-Sites; (@(Read-TextLines $F.StopDomains)+@(Read-TextLines $F.MyDomains)).Count -eq 1 -and ($global:applied -join ',') -eq 'all' }
Try-T '2-2-1-2-y: одной строкой' { Up; Ap; W $F.MyDomains 'a.example'; Line '1' '2' 'y'; Edit-Sites; @(Read-TextLines $F.StopDomains) -contains 'a.example' -and ($global:applied -join ',') -eq 'all' }
Try-T 'диапазон и подсеть не путаются с одним адресом' { Up; W $F.MyIps '1.2.3.0/24 1.2.3.0'; [void](Remove-FileEntry $F.MyIps '1.2.3.0'); (@(Read-TextLines $F.MyIps) -join ',') -eq '1.2.3.0/24' }
Try-T '«только стоп-лист»: способ один, списки VPN не показаны' { Up; Ap; Set-SettingValue 'Mode' 'stoponly'; W $F.MyDomains 'a.example'; Ask 'c.example','1','2','n'; Add-Site; $s=@(Get-OwnSites); Set-SettingValue 'Mode' 'vpn'; (Has 'Не понял «1»') -and $s.Count -eq 1 -and $s[0].Name -eq 'c.example' }
Try-T '2-5-3 открывает нужный файл' { Up; Ap; W $F.MyIps ''; $global:opened=''; Line '3' '' ''; Ask ''; Edit-ListFile; $global:opened -eq $F.MyIps }
Try-T '2-5-1-y: после сохранения применяет без вопроса' { Up; Ap; W $F.MyDomains ''; $global:edit={ param($p) W $p 'new.example' }; Line '1' '' 'y'; Ask ''; Edit-ListFile; $global:edit=$null; ($global:applied -join ',') -eq 'tun' }
UnAp

S '7. Применить и VPN без лишнего перезапуска'
function Bld([string[]]$ips){ Up; W $F.MyIps ($ips -join ' '); function script:Resolve-OwnDomains { param($a,$b,$l) [pscustomobject]@{Ips=[Collections.Generic.List[string]]::new();Ok=0;Cached=@();Fail=@();Sources=@()} }; $script:PreAnswer='y'; Update-TunnelList; $script:PreAnswer=''; $global:ops=@(); $global:screen.Clear() }
Try-T 'адреса те же - VPN не перезапускается, вопроса нет, «пора» снято' { Bld '1.2.3.0/24'; W $F.MyIps "# просто комментарий`n1.2.3.0/25 1.2.3.128/25"; Update-TunnelList; -not @($global:ops -match 'awg').Count -and (Has 'VPN не перезапускаю') -and -not (Get-RepeatReason 'Tun') }
Try-T 'адрес добавился - перезапускается' { Bld '1.2.3.0/24'; W $F.MyIps '1.2.3.0/24 5.6.7.8'; $script:PreAnswer='y'; Update-TunnelList; @($global:ops -match 'awg').Count -gt 0 }
Try-T 'адрес убрали - перезапускается' { Bld '1.2.3.0/24 5.6.7.8'; W $F.MyIps '1.2.3.0/24'; $script:PreAnswer='y'; Update-TunnelList; @($global:ops -match 'awg').Count -gt 0 }
Try-T 'у сервера новый адрес, а прежний молчит - перезапускается' { Bld '1.2.3.0/24'; $global:epDns['vpn.srv.example']=@('198.51.100.77'); Set-StateValue 'EndpointIp' ''; $global:upIps=@('198.51.100.77'); $script:PreAnswer='y'; Update-TunnelList; @($global:ops -match 'awg').Count -gt 0 }
Try-T 'сервер молчит - перезапускается' { Bld '1.2.3.0/24'; $global:upIps=@(); $script:PreAnswer='y'; Update-TunnelList; @($global:ops -match 'awg').Count -gt 0 }
Try-T 'VPN выключен - применение его включает' { Bld '1.2.3.0/24'; $global:svc=$null; $script:PreAnswer='y'; Update-TunnelList; $global:svc -eq 'Running' }
Try-T 'другие ключи в файле подключения - перезапускается' { Bld '1.2.3.0/24'; W $F.Base (Conf 'KEYb=' 'PUBb=' 'vpn.srv.example:443'); -not (Test-SameTunnel (Build-TunnelConf)) }
Try-T 'ушли только давно не виденные адреса своих сайтов - не повод' { Bld '1.2.3.0/24 5.6.7.8 5.6.7.9'; W $F.MyIps '1.2.3.0/24'; $b=Build-TunnelConf; $a=Test-SameTunnel $b; $script:AgedIps=@{'5.6.7.8'=$true;'5.6.7.9'=$true}; -not $a -and (Test-SameTunnel $b) }
Try-T '2-9: VPN выключен и его список прежний - только защита, VPN не включается' { Bld '1.2.3.0/24'; $global:svc=$null; W $F.StopIps '6.6.6.6'; Invoke-ApplyLists; $null -eq $global:svc -and @(Get-GroupRules $StopGroup).Count -eq 1 -and (Has 'VPN не включаю') }
Try-T '2-9-y при включённом VPN: и защита, и список VPN' { Bld '1.2.3.0/24'; W $F.StopIps '6.6.6.6'; $script:PreAnswer='y'; Invoke-ApplyLists; @(Get-GroupRules $StopGroup).Count -eq 1 -and (Read-AwgConf $F.Current).Allowed -contains '6.6.6.6/32' }
Load 'Resolve-OwnDomains'

Try-T 'сравнение списков: тот же ответ, что у вычитания диапазонов' { $r=[Random]::new(7); $ok=$true; for($i=0;$i -lt 40;$i++){ $mk={ Merge-Ranges @(1..12|%{ $s=$r.Next(0,400); [pscustomobject]@{S=[uint64]$s;E=[uint64]($s+$r.Next(0,30))} }) }; $x=& $mk; $y=& $mk; $g=@(Get-RangeGap $x $y|%{"$($_.S)-$($_.E)"}) -join ','; $w=@((Remove-Ranges $x $y)|%{"$($_.S)-$($_.E)"}) -join ','; if($g -ne $w){$ok=$false} }; $ok }
Try-T 'сравнение двух списков по 3000 подсетей - быстрее 3 секунд' { $x=Merge-Ranges @(0..2999|%{[pscustomobject]@{S=[uint64]($_*1000);E=[uint64]($_*1000+255)}}); $y=Merge-Ranges @(0..2999|%{[pscustomobject]@{S=[uint64]($_*1000);E=[uint64]($_*1000+254)}}); $w=[Diagnostics.Stopwatch]::StartNew(); $n=@(Get-RangeGap $x $y).Count; $n -eq 3000 -and $w.Elapsed.TotalSeconds -lt 3 }

S '8. Адреса своих сайтов за 7 дней'
$global:dnsNow=@(); function Resolve-Many($n,$t,[switch]$UseSystem){ $h=@{}; foreach($x in $n){ $h[$x]=@($global:dnsNow) }; [pscustomobject]@{Ips=$h;Silent=@()} }; function Get-TunnelResolvers { [pscustomobject]@{Name='Q';Ip='9.9.9.9'} }; function Test-SystemDnsAllowed{$false}
function Ago($d){ (Get-Date).AddDays(-$d).ToString('yyyy-MM-dd HH:mm') }
function Own { Clear-DnsMemo; $r=Resolve-OwnDomains @('cdn.example') @() 'x'; (@($r.Ips)|Sort-Object) -join ',' }
Try-T 'прежние адреса остаются рядом с новыми' { Up; $global:cacheText=$null; $global:dnsNow=@('1.1.1.10'); [void](Own); $global:dnsNow=@('1.1.1.20'); (Own) -eq '1.1.1.10,1.1.1.20' -and (Has 'ещё 1 адрес') }
Try-T 'старше 7 дней - уходят из списка, но известны как старые' { Up; $global:cacheText="{`"cdn.example`":{`"Ips`":[`"1.1.1.20`"],`"Date`":`"$(Ago 1)`",`"Seen`":[`"1.1.1.10 $(Ago 9)`",`"1.1.1.20 $(Ago 1)`"]}}"; $global:dnsNow=@('1.1.1.20'); (Own) -eq '1.1.1.20' -and $script:AgedIps['1.1.1.10'] }
Try-T 'недельное обновление: адреса прошлой недели ещё в списке' { Up; $global:cacheText="{`"cdn.example`":{`"Ips`":[`"1.1.1.10`"],`"Date`":`"$(Ago 7)`",`"Seen`":[`"1.1.1.10 $(Ago 7)`"]}}"; $global:dnsNow=@('1.1.1.20'); (Own) -eq '1.1.1.10,1.1.1.20' }
Try-T 'записи без Seen читаются' { Up; $global:cacheText="{`"cdn.example`":{`"Ips`":[`"1.1.1.10`"],`"Date`":`"$(Ago 2)`"}}"; $global:dnsNow=@('1.1.1.20'); (Own) -eq '1.1.1.10,1.1.1.20' }
Try-T 'DNS не ответил - берётся всё, что известно' { Up; $global:cacheText="{`"cdn.example`":{`"Ips`":[`"1.1.1.10`"],`"Date`":`"$(Ago 20)`",`"Seen`":[`"1.1.1.10 $(Ago 20)`",`"1.1.1.30 $(Ago 3)`"]}}"; $global:dnsNow=@(); (Own) -eq '1.1.1.10,1.1.1.30' }
Try-T 'старше двух месяцев - забываются совсем' { $c=@{'x.example'=[pscustomobject]@{Ips=@('1.1.1.1');Date=(Ago 90);Seen=@("1.1.1.1 $(Ago 90)")}}; Set-DnsCacheEntry $c 'x.example' @('2.2.2.2'); -not ($c['x.example'].Seen -match '1\.1\.1\.1 ') }

S '9. Второй туннель'
$realRoute=${function:Get-NetRoute}; $global:rt=@{}
function Get-NetRoute { [CmdletBinding()]param($DestinationPrefix,$InterfaceAlias,$AddressFamily) if($InterfaceAlias){ foreach($x in @($global:rt[$InterfaceAlias]|?{$_})){[pscustomobject]@{DestinationPrefix=$x;InterfaceAlias=$InterfaceAlias}} } else { [pscustomobject]@{InterfaceAlias='Ethernet 4';NextHop='192.168.0.1';RouteMetric=0;InterfaceMetric=25} } }
function Two([string[]]$r){ Up; W $F.Current ((Conf 'KEYa=' 'PUBa=' '198.51.100.10:443') -replace '0\.0\.0\.0/0','1.1.1.1/32, 5.5.0.0/16'); $global:run=[IO.File]::ReadAllText($F.Current); $global:other=@('AmneziaWGTunnel$OfficeNet','AmneziaWGTunnel$vpntools','AmneziaWGTunnel$AmneziaVPN'); $global:rt=@{OfficeNet=$r} }
Try-T 'находит только чужие туннели' { Two '10.20.0.0/24'; (@(Get-OtherTunnels) -join ',') -eq 'OfficeNet' }
Try-T 'общих адресов нет - не мешает' { Two '10.20.0.0/24','10.8.0.4/32','224.0.0.0/4','255.255.255.255/32'; $c=Get-TunnelClash 'OfficeNet'; $c.Known -and -not $c.Hits.Count -and -not @(Get-ClashText $c).Count }
Try-T 'общий DNS - назван адрес и что с ним делать' { Two '10.20.0.0/24','1.1.1.1/32','1.0.0.1/32'; $t=@(Get-ClashText (Get-TunnelClash 'OfficeNet')); $t[0] -match '1\.1\.1\.1' -and $t[0] -match '1\.0\.0\.1' -and $t[1] -match 'AllowedIPs' }
Try-T 'туннель на весь трафик' { Two '0.0.0.0/1','128.0.0.0/1'; @(Get-ClashText (Get-TunnelClash 'OfficeNet'))[0] -match 'весь трафик' }
Load 'Get-Conflicts'
Try-T 'перед включением VPN предупреждает только о настоящей помехе' { Two '10.20.0.0/24'; $global:other=@('AmneziaWGTunnel$OfficeNet'); $a=@(Get-Conflicts).Count; Two '1.1.1.1/32'; $global:other=@('AmneziaWGTunnel$OfficeNet'); $a -eq 0 -and @(Get-Conflicts).Count -eq 1 }
Try-T 'в шапке видно, что рядом включён другой туннель' { Two '10.20.0.0/24'; Show-Header; Has 'Рядом включён OfficeNet' }

S '10. Проверка сайта коротко'
function Show-TargetHttps($n){}
$global:names=@{}; function Resolve-A($n,$s){ if((Test-StopName $n) -and -not (Test-TunnelAlive)){return @()}; if($global:names.Contains($n)){return @($global:names[$n])}; if($n -in 'example.net','example.org'){return @('203.0.113.9')}; @() }
function Resolve-DnsName { [CmdletBinding()]param($Name,$Type,[switch]$DnsOnly) foreach($x in @($global:names[$Name]|?{$_})){[pscustomobject]@{Type='A';IPAddress=$x}} }
$global:rawDead=''; function Get-RawDnsAnswer($n,$s,$f){ if($s -eq $global:rawDead){[pscustomobject]@{Answered=$false;Rcode=0;Ips=@()}}else{[pscustomobject]@{Answered=$true;Rcode=0;Ips=@($global:names[$n]|?{$_})}} }
function Get-TunnelResolvers { if(Test-TunnelAlive){ $Resolvers } }
function Test-Tcp($ip,$p,$ms){ if($global:tcpDead -contains $ip){$script:TcpError='';return $false}; $r=@($global:fw|?{$_.Group -eq $StopGroup -and $_.Enabled -eq 'True' -and $_.RemoteAddress -contains $ip}).Count; if($r -and -not (Test-TunnelAlive)){$script:TcpError='AccessDenied';return $false}; $script:TcpError=''; $true }; $global:tcpDead=@()
function Get-RouteAlias($ip){ if($ip -like '10.20.*'){return 'OfficeNet'}; $t=@('5.5.5.5','6.6.6.6','5.5.5.9') -contains $ip; if($t -and (Test-TunnelAlive)){'vpntools'}else{'Ethernet 4'} }
$naWas=$global:na; $global:na=@($naWas)+[pscustomobject]@{Name='OfficeNet';InterfaceDescription='AmneziaWG Tunnel';ifIndex=40;HardwareInterface=$false;Status='Up'}
function Sites { Up; W $F.Current ((Conf 'KEYa=' 'PUBa=' '198.51.100.10:443') -replace '0\.0\.0\.0/0','5.5.5.5/32, 5.5.5.9/32, 6.6.6.6/32'); $global:run=[IO.File]::ReadAllText($F.Current); W $F.MyDomains "shared.example`nyt.example"; W $F.StopDomains 'stop.example'; W $F.StopIps '6.6.6.6'; $global:names=@{'yt.example'=@('5.5.5.5','5.5.5.9');'shared.example'='6.6.6.6';'stop.example'='6.6.6.6';'ya.ru'='7.7.7.7'}; $global:tcpDead=@(); $global:rawDead=''; [void](Install-StopRules); Update-StopNames; $global:screen.Clear() }
Try-T '«через VPN» - сайт, чьи адреса не закрыты стоп-листом' { Sites; (Get-SiteSample 'tun').Name -eq 'yt.example' }
Try-T 'такого нет - берётся любой свой' { Sites; W $F.MyDomains 'shared.example'; (Get-SiteSample 'tun').Name -eq 'shared.example' }
Try-T '6-4-y: на каждый адрес одна строка' { Sites; Line '4' '' 'y'; Test-Target; (Has '^  \[OK\] 5\.5\.5\.5\s+VPN включён - идёт через VPN, открывается') -and (Has '^  \[OK\] 6\.6\.6\.6\s+stop\.example, VPN выключен - без VPN закрыт') -and -not (Has 'туннель-лист:') -and -not (Has 'DNS-ответы:') -and (Has 'DNS: ответили все \(6\)') -and (Has 'ИТОГ: ВСЁ В ПОРЯДКЕ') }
Try-T 'один DNS молчит - ответы показаны подробно' { Sites; $global:rawDead='1.1.1.1'; Line '4' '' 'y'; Test-Target; (Has 'DNS-ответы:') -and (Has 'Cloudflare.*нет ответа') }
Try-T 'адрес не отвечает - по нему подробности, по остальным нет' { Sites; $global:tcpDead=@('5.5.5.9'); Line '4' '' 'y'; Test-Target; (Has '5\.5\.5\.9   \[VPN включён\]') -and (Has 'маршрут:') -and (Has '^  \[OK\] 5\.5\.5\.5') }
Try-T 'один сайт руками - подробно, как раньше' { Sites; Line 'yt.example' '' 'n'; Test-Target; (Has 'DNS-ответы:') -and (Has 'туннель-лист:') }
Try-T 'домашний адрес через OfficeNet: «идёт через туннель», без ложного прогноза' { Sites; Line '10.20.0.1' '' ''; Test-Target; (Has 'Идёт через туннель «OfficeNet» и открывается') -and -not (Has 'Прогноз') -and -not (Has 'пойдёт напрямую') -and (Has 'ВСЁ В ПОРЯДКЕ') }
Try-T 'сайт стоп-листа через другой VPN - по-прежнему предупреждение' { Sites; $r=${function:Get-RouteAlias}; function script:Get-RouteAlias($ip){'OfficeNet'}; Line '6.6.6.6' '' 'n'; Test-Target; Set-Item function:script:Get-RouteAlias $r; Has 'через другой VPN' }

S '11. WSL'
Load 'Test-WslTcp'
$global:wslOut={'rc=1'}; function Invoke-Wsl($s,$sec){ & $global:wslOut $s }
function Get-GuestText { $global:guest }; $global:guest='WSL'
Try-T 'закрыт и внутри WSL' { Sites; $global:wslOut={ param($s) if($s -match '7\.7\.7\.7|5\.5\.5'){'rc=0'}else{'rc=124'} }; Line '4' '' 'y'; Test-Target; (Has 'Внутри WSL сайт из стоп-листа закрыт без VPN') -and (Get-State).WslStop -like 'ok *' }
Try-T 'внутри WSL открывается - предупреждение' { Sites; $global:wslOut={'rc=0'}; Line '4' '' 'y'; Test-Target; (Has 'открывается и без VPN. Закрыть: 4-10-y') -and (Get-State).WslStop -like 'bad *' }
Try-T 'в WSL нет сети - «проверить не вышло», а не «закрыт»' { Sites; $global:wslOut={'rc=1'}; Line '4' '' 'y'; Test-Target; (Has 'Внутри WSL проверить не вышло') -and (Get-State).WslStop -like 'unknown *' }
Try-T 'WSL нет - его не запускают' { Sites; $global:guest=''; $global:ran=0; $global:wslOut={$global:ran++}; Line '4' '' 'y'; Test-Target; $global:ran -eq 0 }

S '12. Зашифрованный список'
Try-T 'сколько без адресов - числом, без имён' { Up; $global:sec=[pscustomobject]@{Tunnel=@('a.tajna','b.tajna');Stop=@()}; $global:cacheText="{`"a.tajna`":{`"Ips`":[`"1.1.1.1`"],`"Date`":`"$(Ago 1)`"}}"; Write-SecretGap 'Tunnel'; (Has 'сайтов 2, из них без адресов 1') -and (Has '2-4-1') -and -not (Has 'tajna') }
Try-T 'у всех есть адреса - молчит' { Up; $global:sec=[pscustomobject]@{Tunnel=@('a.tajna');Stop=@()}; Write-SecretGap 'Tunnel'; -not $global:screen.Count }
Try-T 'после правки списка предлагает очистить экран, copy пуст' { Up; Ap; $global:sec=[pscustomobject]@{Tunnel=@();Stop=@()}; $global:cleared=0; [void]$script:ScreenText.Append('tajna.example'); Ask 'tajna.example','','y','n'; Edit-SecretDomains 'Stop'; UnAp; $global:cleared -eq 1 -and $script:ScreenText.ToString() -notmatch 'tajna' }
NoSec

S '13. Нет интернета'
$global:byIp=$true; $global:byName=@(); $global:ping=$true; $global:path=$true
function Test-NetByIp { $global:byIp }; function Test-NetByName { if($global:byName.Count -gt 1){ $x=$global:byName[0]; $global:byName=@($global:byName|Select-Object -Skip 1); return $x }; $global:byName[0] }; function Test-Ping { $global:ping }
function Get-NetPath { if($global:path){[pscustomobject]@{Alias='Ethernet 4';Router='192.168.0.1'}} }
function Net { Up; $global:byIp=$true; $global:byName=@($true); $global:ping=$true; $global:path=$true }
Try-T 'всё работает - зелёный итог и куда дальше' { Net; Repair-Internet; (Has 'ИТОГ: ВСЁ В ПОРЯДКЕ. Интернет работает') -and (Has 'проверь его: 6') }
Try-T 'осталась блокировка - предлагает снять и снимает' { Net; [void](Enable-Lockdown @('198.51.100.10')); $a=Test-LockdownActive; Ask 'y'; Repair-Internet; $a -and -not (Test-LockdownActive) -and (Has 'Блокировка снята') }
Try-T '7-1-y снимает без вопроса' { Net; [void](Enable-Lockdown @('198.51.100.10')); Line '' '' 'y'; Repair-Internet; -not (Test-LockdownActive) }
Try-T 'кабеля нет - так и сказано, дальше не проверяет' { Net; $global:path=$false; Repair-Internet; (Has 'ПК не подключён к сети') -and -not (Has '3\. Интернет') }
Try-T 'интернета нет за роутером - перезагрузить роутер' { Net; $global:byIp=$false; Repair-Internet; Has 'перезагрузи роутер' }
Try-T 'чужой Wi-Fi: предлагает страницу входа и обычный DNS' { Net; Enable-EncryptedDns 3 'keep'; $global:byIp=$false; Ask 'y',''; Repair-Internet; $null -ne (Get-PauseEnd 'DnsPause') -and (Has 'neverssl') }
Try-T 'VPN завис, имена не находятся: предлагает выключить VPN' { Net; $global:upIps=@(); $global:byName=@($false,$true); Ask 'y'; Repair-Internet; $null -eq $global:svc -and (Has 'Имена снова находятся') -and (Has 'Интернет работает') }
Try-T 'VPN выключен, шифрованный DNS не проходит: предлагает включить VPN' { Net; Enable-EncryptedDns 3 'keep'; $global:svc=$null; $global:byName=@($false,$true); Ask 'y'; Repair-Internet; $global:svc -eq 'Running' }
Try-T 'обычный DNS без вопроса не включается даже с -y' { Net; Enable-EncryptedDns 2 'keep'; $global:svc=$null; $global:byName=@($false); Line '' '' 'y'; Ask 'n'; Repair-Internet; $null -eq (Get-PauseEnd 'DnsPause') -and -not $global:answers.Count -and (Has 'НЕ В ПОРЯДКЕ') }
Try-T 'имена находятся, а сервер VPN молчит: жёлтый итог, VPN не выключен' { Net; $global:upIps=@(); Ask 'y'; Repair-Internet; $global:svc -eq 'Running' -and (Has 'ЕСТЬ ЗАМЕЧАНИЯ') }
Load 'Get-NetPath'
Try-T 'путь в интернет: туннели не в счёт' { Up; $global:other=@('AmneziaWGTunnel$OfficeNet'); function script:Get-NetRoute { param($DestinationPrefix,$InterfaceAlias,$AddressFamily) [pscustomobject]@{InterfaceAlias='OfficeNet';NextHop='0.0.0.0';RouteMetric=0;InterfaceMetric=5},[pscustomobject]@{InterfaceAlias='Ethernet 4';NextHop='192.168.0.1';RouteMetric=0;InterfaceMetric=25} }; (Get-NetPath).Alias -eq 'Ethernet 4' }

S '13а. Инструкция'
$readme=Join-Path (Split-Path $Src) 'README.md'; $rd=[IO.File]::ReadAllText($readme)
Try-T 'README: все названные номера пунктов существуют' { function script:Get-GuestText{'WSL'}; $n=@([regex]::Matches($rd,'(?<![\d.\-:/{A-Za-z])([1-8]-(?:10|[1-9])(?:-(?:\d{1,2}(?::\d\d)?|[yna]|example\.com))*)(?![\d.\-/:%])')|%{$_.Value}|Select-Object -Unique); $bad=@($n|?{ $r=Split-MenuInput $_ ''; $r.Kind -ne 'item' -or $r.Why }); if($bad.Count){throw ($bad -join ' ')}; $n.Count -gt 40 }
Try-T 'README: аварийные команды - для тех имён, что ставит скрипт' { $rd -match [regex]::Escape($StopGroup) -and $rd -match [regex]::Escape($SysGroup) -and $rd -match "Comment -eq '$([regex]::Escape($NameMark))'" -and $rd -match "uninstalltunnelservice $TunnelName" -and $rd -match 'DoHPolicy,DisableSmartNameResolution' }

S '14. Перенос списков'
$global:desk="$dir/desk"; New-Item -ItemType Directory $global:desk -Force|Out-Null
$desktopWas=${function:Export-Lists}
foreach($n in 'Export-Lists','Import-Lists'){ $d=$ast.Find({param($a) $a -is [Management.Automation.Language.FunctionDefinitionAst] -and $a.Name -eq $n},$true); . ([scriptblock]::Create((($d.Extent.Text -replace '^function ','function script:') -replace [regex]::Escape("[Environment]::GetFolderPath('Desktop')"),'$global:desk'))) }
$global:got=@(); function Save-ListFromUrl($u,$p){ $global:got+=$u; $true }
$file="$dir/desk/VPN-tools-lists.txt"
Try-T 'сохраняются ссылки, свои сайты и исключения; ключей и зашифрованных имён нет' { Up; Remove-Item $file -ErrorAction SilentlyContinue; $global:sec=[pscustomobject]@{Tunnel=@('tajna.example');Stop=@()}; W $F.TunUrl 'https://iplist.opencck.org/?a=1'; W $F.MyDomains 'a.example'; W $F.StopIps '6.6.6.6'; W $F.StopExclude '10.0.0.1'; Line '1' '' ''; Move-Lists; $t=[IO.File]::ReadAllText($file); $t -match 'a\.example' -and $t -match '6\.6\.6\.6' -and $t -match '10\.0\.0\.1' -and $t -match 'iplist' -and $t -notmatch 'KEYa|tajna|srv\.example' -and (Has 'зашифрованном списке: 1') }
NoSec
Try-T 'на другом ПК добавляется к тому, что есть' { Up; Ap; W $F.MyDomains "мой.рф`na.example"; Remove-Item $F.TunUrl,$F.StopIps,$F.StopExclude -ErrorAction SilentlyContinue; $global:got=@(); Line '2' '' 'y'; Move-Lists; $d=@(Read-TextLines $F.MyDomains); $d.Count -eq 2 -and @(Read-TextLines $F.StopIps) -contains '6.6.6.6' -and @(Read-TextLines $F.StopExclude) -contains '10.0.0.1' -and $global:got.Count -eq 1 -and ($global:applied -join ',') -eq 'all' }
Try-T 'второй раз - «всё уже есть»' { $global:screen.Clear(); Line '2' '' 'y'; Move-Lists; Has 'здесь уже есть' }
Try-T 'другая ссылка заменяется только с согласия' { Up; Ap; W $F.TunUrl 'https://iplist.opencck.org/?b=2'; Line '2' '' ''; Ask 'y','n','n'; Move-Lists; (Get-ListUrl $F.TunUrl) -eq 'https://iplist.opencck.org/?b=2' }
Try-T 'чужой файл не принимается' { Up; W "$dir/x.txt" "a.example"; Remove-Item $file; Line '2' '' ''; Ask "$dir/x.txt"; Move-Lists; (Has 'Это не файл списков') -and -not @(Read-TextLines $F.MyDomains).Count }
Try-T 'мусор в файле пропускается с причиной' { Up; Ap; W $file "# VPN-tools: списки сайтов`n[домены: через VPN]`nok.example`n192.168.1.1`n;calc`n[ссылка: через VPN]`nfile:///c:/x`n[лишний]`nz.example"; Line '2' '' 'y'; Move-Lists; (@(Read-TextLines $F.MyDomains) -join ',') -eq 'ok.example' -and -not (Get-ListUrl $F.TunUrl) -and (Has 'не ссылка') -and (Has 'неизвестный раздел') }
Try-T 'чужой файл с таким именем на рабочем столе не затирается' { Up; W $file 'важное'; W $F.MyDomains 'a.example'; Line '1' '' ''; Move-Lists; [IO.File]::ReadAllText($file) -eq 'важное' -and (Has 'уже есть другой файл') }
UnAp
