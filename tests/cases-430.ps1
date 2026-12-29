# Версия 4.3.2: команды vpn on, off, off 10, restart, status (4-11), «выключен до 14:35», строка «Интернет», мелочи аудита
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


# служба туннеля «как в Windows»: остановка, запуск, тип запуска, путь к конфигу, пометка на удаление
Load 'Stop-TunnelSvc','Stop-AwgManager','Set-TunnelAuto','Update-AwgWindow','Start-TunnelSvc','Get-TunnelService'
$global:sv=$null; $global:held=0; $global:noStop=$false; $global:noStart=0; $global:killed=0
function NewSv($path){ $o=[pscustomobject]@{Status='Running';StartType='Automatic';Path=$path}
  $o|Add-Member ScriptMethod Stop { $global:ops+='svc stop'; if(-not $global:noStop){$this.Status='Stopped'} }
  $o|Add-Member ScriptMethod Start { $global:ops+='svc start'; if($global:sv.Del){throw '1072'}; if($global:noStart -gt 0){$global:noStart--}else{$this.Status='Running'; $global:run=[IO.File]::ReadAllText($F.Current)} }
  $o|Add-Member NoteProperty Del $false; $o }
$global:mgr=[pscustomobject]@{Status='Running'}; $global:mgr|Add-Member ScriptMethod Stop { $global:ops+='mgr stop'; $this.Status='Stopped'; if($global:heldBy -eq 'mgr' -and $global:sv.Del){$global:sv=$null} }; $global:mgr|Add-Member ScriptMethod Start { $global:ops+='mgr start'; $this.Status='Running' }; $global:mgr|Add-Member ScriptMethod Refresh {}
function Get-Service { [CmdletBinding()]param($Name) if($Name -eq $TunnelService){return $global:sv}; if($Name -eq 'AmneziaWGManager'){return $global:mgr}; if(-not $Name){ foreach($o in $global:other){[pscustomobject]@{Name=$o;Status='Running';StartType='Automatic'}} } }
function Set-Service { [CmdletBinding()]param($Name,$StartupType) $global:ops+="auto $StartupType"; if($global:sv){$global:sv.StartType=$StartupType} }
function Stop-Process { [CmdletBinding()]param($Id,[switch]$Force) $global:killed=$Id; if($global:sv){$global:sv.Status='Stopped'} }
function Get-CimInstance { [CmdletBinding()]param($Namespace,$ClassName,$Filter) if($ClassName -eq 'Win32_Service'){[pscustomobject]@{ProcessId=4242}} }
function Get-RegValue($p,$n){ if($n -eq 'ImagePath' -and $global:sv){return "`"C:\Program Files\AmneziaWG\amneziawg.exe`" /tunnelservice `"$($global:sv.Path)`""}; if($n -eq 'DoHPolicy'){$global:pol} }
function Test-TunnelDeletePending { [bool]($global:sv -and $global:sv.Del) }
$global:heldBy=''
function Invoke-Awg($x){ $global:ops+="awg $($x[0])"; if($x[0] -match 'uninstall'){ if($global:heldBy){$global:sv.Status='Stopped';$global:sv.Del=$true}else{$global:sv=$null}; 0 } else { $global:sv=NewSv ($x[1].Trim('"')); $global:run=[IO.File]::ReadAllText($F.Current); 0 } }
function RunIp { ((RunKey) -split '@')[1] -replace ':\d+$' }
function Test-TunnelAlive { $global:sv -and $global:sv.Status -eq 'Running' -and $global:upIps -contains (RunIp) }
function Test-TunnelHealthy($w=60){ $ok=Test-TunnelAlive; [pscustomobject]@{Ok=$ok;Handshake=$ok;ViaTunnel=$ok;Tcp=$ok;Dns=$ok;Message="hs=$ok"} }
function Read-AwgStatus { $r=[bool](Test-TunnelRunning); [pscustomobject]@{Running=$r;Up=$r;HandshakeAge=$(if(Test-TunnelAlive){5});Rx=0;Tx=0;Endpoint='x'} }
function Get-Process { [CmdletBinding()]param($Name) foreach($n in @($Name)){ if($global:procs -contains $n){[pscustomobject]@{Name=$n}} } }; $global:procs=@()
function Go2 { Up; $global:sv=NewSv $F.Current; $global:mgr.Status='Running'; $global:heldBy=''; $global:noStop=$false; $global:noStart=0; $global:killed=0; $global:procs=@(); $global:run=[IO.File]::ReadAllText($F.Current); $global:epDns['vpn.srv.example']=@('198.51.100.10'); Set-StateValue 'EndpointHost' 'vpn.srv.example'; $global:ops=@(); $global:screen.Clear() }

$IsAdmin=$true; function On { [bool]($global:sv -and $global:sv.Status -eq 'Running') }; function Auto { "$($global:sv.StartType)" }
function Past($m){ (Get-Date).AddMinutes(-$m).ToString('yyyy-MM-dd HH:mm') }
function Mins($n){ $e=Get-PauseEnd $n; if($e){ [math]::Round(($e-(Get-Date)).TotalMinutes) } else { -1 } }
function Kit { Go2; $global:me='10.8.0.2'; $global:tcp=$true; $global:from=@(); $script:Snap=$null; $script:ErrCount=0; $script:IsAdmin=$true; $global:com=$null; Set-SettingValue 'Mode' 'vpn' }
function Get-TunnelAddress { $global:me }
function Test-Tcp($ip,$port,$ms,$From=''){ $global:from+=$From; [bool]($global:tcp -and (On)) }
function Ran($rx){ @($global:ops -match $rx).Count }

S '1. Слова команды'
foreach($x in @(@('on','on:0'),@('off','off:0'),@('off 10','off:10'),@('off-10','off:10'),@(' OFF  1440 ','off:1440'),@('restart','restart:0'),@('status ','status:0'),@('щаа 5','off:5'),@('щт','on:0'),@('ыефегы','status:0'),@('куыефке','restart:0'),
  @('',''),@('off 1441',''),@('off -5','off:5'),@('off x',''),@('on 10',''),@('restart 5',''),@('of',''),@('off 10 20',''),@('on;calc',''),@('offf',''))){ $w=Get-VpnWord $x[0]; $s=$(if($w){"$($w.Word):$($w.Min)"}else{''}); T "«$($x[0])» -> «$($x[1])»" ($s -ceq $x[1]) $s }

S '2. Включить и выключить'
Try-T 'off: выключен, сам не включится, код 0' { Kit; $r=@(Set-VpnState 'off'); $r.Count -eq 1 -and $r[0] -eq 0 -and -not (On) -and (Auto) -eq 'Manual' -and -not (Get-PauseEnd 'VpnPause') -and (Has 'VPN отключён') }
Try-T 'off 10: срок записан, задание создано, после перезагрузки ПК VPN включится, как обычно' { Kit; $r=@(Set-VpnState 'off' 10); $t=$global:tasks[$PauseTaskName]; $r.Count -eq 1 -and $r[0] -eq 0 -and -not (On) -and (Auto) -eq 'Automatic' -and (Mins 'VpnPause') -in 10,11 -and $t -and $t.Triggers.EndBoundary -and (Has 'VPN отключён до \d\d:\d\d.*, потом включится сам') }
Try-T 'off 10: срок записывается раньше, чем выключается VPN' { Kit; $real=${function:Stop-TunnelSvc}; $global:seen=''; function script:Stop-TunnelSvc($sec){ $global:seen="$([IO.File]::ReadAllText($F.State))"; & $real $sec }; [void](Set-VpnState 'off' 10); Set-Item function:script:Stop-TunnelSvc $real; $global:seen -match '"VpnPause":\s*"\d{4}-' }
Try-T 'off 10: туннель не останавливается - код 1, срока нет, VPN так и работает' { Kit; $real=${function:Stop-TunnelSvc}; function script:Stop-TunnelSvc($sec){ $false }; $r=@(Set-VpnState 'off' 10); Set-Item function:script:Stop-TunnelSvc $real; $r.Count -eq 1 -and $r[0] -eq 1 -and -not (Get-PauseEnd 'VpnPause') -and (On) -and (Auto) -eq 'Automatic' }
Try-T 'off 10, а VPN уже выключен: не включится через 10 минут сам' { Kit; [void](Set-VpnState 'off'); $r=Set-VpnState 'off' 10; $r -eq 0 -and -not (Get-PauseEnd 'VpnPause') -and (Has 'и так выключен, сам не включится') }
Try-T 'off после off 10: срок убран, сам не включится' { Kit; [void](Set-VpnState 'off' 10); $r=Set-VpnState 'off'; $r -eq 0 -and -not (Get-PauseEnd 'VpnPause') -and (Auto) -eq 'Manual' -and -not $global:tasks[$PauseTaskName] }
Try-T 'off 30 после off 10: срок переставлен' { Kit; [void](Set-VpnState 'off' 10); $r=Set-VpnState 'off' 30; $r -eq 0 -and (Mins 'VpnPause') -in 30,31 }
Try-T 'on после off 10: включён, срок убран, задания нет' { Kit; [void](Set-VpnState 'off' 10); $r=@(Set-VpnState 'on'); $r.Count -eq 1 -and $r[0] -eq 0 -and (On) -and -not (Get-PauseEnd 'VpnPause') -and -not $global:tasks[$PauseTaskName] -and (Has 'VPN подключён') }
Try-T 'on, а VPN работает: не перезапускается' { Kit; $global:ops=@(); $r=@(Set-VpnState 'on'); $r.Count -eq 1 -and $r[0] -eq 0 -and -not (Ran '^(awg|svc start)') -and (Has 'и так работает') }
Try-T '... и проверяется именно через туннель' { $global:from.Count -gt 0 -and -not @($global:from|?{$_ -ne '10.8.0.2'}).Count }
Try-T 'on, служба включена, а сервер молчит: подключает заново' { Kit; $global:tcp=$false; $global:ops=@(); $r=Set-VpnState 'on'; $r -eq 0 -and (Ran '^(awg|svc start)') -gt 0 -and (Has 'Подключаю заново') }
Try-T 'on, сервер не ответил ни на одном адресе: код 2, VPN остаётся ждать' { Kit; [void](Set-VpnState 'off'); $global:upIps=@(); $r=@(Set-VpnState 'on'); $r.Count -eq 1 -and $r[0] -eq 2 -and (On) }
Try-T 'on без конфига: код 1' { Kit; [void](Set-VpnState 'off'); Remove-Item $F.Current; $r=Set-VpnState 'on'; $r -eq 1 -and (Has 'Нет собранного конфига') }
Try-T 'restart: перезапускает и работающий' { Kit; $global:ops=@(); $r=Set-VpnState 'restart'; $r -eq 0 -and (Ran '^(awg|svc start)') -gt 0 }
Try-T 'пункт 1 в меню работает как раньше: включён - выключает, выключен - включает' { Kit; $script:ShownVpn=$true; Switch-TunnelLocked; $a=-not (On); $script:ShownVpn=$false; Switch-TunnelLocked; $a -and (On) }
Try-T 'с неверным числом минут ничего не переключается' { Kit; Line 'off' '5000' ''; Switch-TunnelLocked; (On) -and (Has 'от 1 до 1440') }

S '3. Время вышло'
Try-T 'срок не вышел - не трогается' { Kit; [void](Set-VpnState 'off' 10); Resume-Pauses; -not (On) }
Try-T 'срок вышел - VPN включён, срока и задания нет' { Kit; [void](Set-VpnState 'off' 10); Set-StateValue 'VpnPause' (Past 1); Resume-Pauses; (On) -and -not (Get-PauseEnd 'VpnPause') -and -not $global:tasks[$PauseTaskName] }
Try-T 'не включился - повтор через 10 минут' { Kit; [void](Set-VpnState 'off' 10); Set-StateValue 'VpnPause' (Past 1); $c=[IO.File]::ReadAllText($F.Current); Remove-Item $F.Current; Resume-Pauses; $m=Mins 'VpnPause'; W $F.Current $c; $m -in 10,11 }
Try-T 'за это время включили сами - второй раз не перезапускается' { Kit; [void](Set-VpnState 'off' 10); $global:sv.Status='Running'; Set-StateValue 'VpnPause' (Past 1); $global:ops=@(); Resume-Pauses; -not (Ran '^(awg|svc start)') -and -not (Get-PauseEnd 'VpnPause') }
Try-T 'перешли на «только стоп-лист» - VPN не включается' { Kit; [void](Set-VpnState 'off' 10); Set-SettingValue 'Mode' 'stoponly'; Set-StateValue 'VpnPause' (Past 1); Resume-Pauses; $a=-not (On) -and -not (Get-PauseEnd 'VpnPause'); Set-SettingValue 'Mode' 'vpn'; $a }
Try-T 'вход в Windows во время паузы: VPN не включается раньше срока' { Kit; [void](Set-VpnState 'off' 10); $global:ops=@(); Invoke-TunnelCheck; -not (On) -and -not (Ran '^(awg|svc start)') }
Try-T 'присмотр во время паузы VPN не включает' { Kit; [void](Set-VpnState 'off' 10); $global:ops=@(); Invoke-TunnelRetry; -not (On) }
Try-T 'в шапке видно, до какого времени выключен' { Kit; [void](Set-VpnState 'off' 10); (Get-VpnStateText) -match '^выключен до \d\d:\d\d|^выключен до \d\d\.\d\d \d\d:\d\d' }
Try-T 'ближайшая из трёх пауз ставит задание' { Kit; Set-Pause 'StopPause' 60; Set-Pause 'VpnPause' 5; $m=([datetime]$global:tasks[$PauseTaskName].Triggers.At-(Get-Date)).TotalMinutes; $m -gt 4 -and $m -lt 7 }

S '4. status'
Try-T 'работает: on, код 0, на экране только слово' { Kit; $r=Invoke-VpnCommand 'status '; $r -eq 0 -and $global:screen.Count -eq 1 -and $global:screen[0] -ceq 'on' }
Try-T 'выключен: off, код 1' { Kit; $global:sv.Status='Stopped'; $r=Invoke-VpnCommand 'status'; $r -eq 1 -and $global:screen.Count -eq 1 -and $global:screen[0] -ceq 'off' }
Try-T 'сервер молчит: wait, код 2' { Kit; $global:tcp=$false; $r=Invoke-VpnCommand 'status'; $r -eq 2 -and $global:screen[0] -ceq 'wait' }
Try-T 'у туннеля нет адреса: wait, а не ответ через обычный интернет' { Kit; $global:me=''; $r=Invoke-VpnCommand 'status'; $r -eq 2 -and -not $global:from.Count }
Try-T 'status не спрашивает права и ничего не меняет' { Kit; $script:IsAdmin=$false; $global:ops=@(); $r=Invoke-VpnCommand 'status'; $script:IsAdmin=$true; $r -eq 0 -and -not $global:ops.Count }
Try-T 'настоящее соединение привязано к адресу ПК' { Load 'Test-Tcp'; $l=[Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback,0); $l.Start(); $p=$l.LocalEndpoint.Port; $a=Test-Tcp '127.0.0.1' $p 1000 '127.0.0.5'; $c=$l.AcceptTcpClient(); $w="$($c.Client.RemoteEndPoint.Address)"; $c.Close(); $b=Test-Tcp '127.0.0.1' $p 1000; $l.Stop(); $a -and $b -and $w -eq '127.0.0.5' }
function Test-Tcp($ip,$port,$ms,$From=''){ $global:from+=$From; [bool]($global:tcp -and (On)) }

S '5. Команда с правами администратора'
Try-T 'непонятное слово: подсказка, код 4, ничего не сделано' { Kit; $global:ops=@(); $r=Invoke-VpnCommand 'stop'; $r -eq 4 -and (Has 'vpn on \| vpn off') -and (On) }
Try-T '«только стоп-лист»: код 1 и причина' { Kit; Set-SettingValue 'Mode' 'stoponly'; $r=Invoke-VpnCommand 'off'; Set-SettingValue 'Mode' 'vpn'; $r -eq 1 -and (Has 'другая программа') }
Try-T 'off 10 и on: коды 0, команда записана в журнал' { Kit; $a=Invoke-VpnCommand 'off 10'; $b=Invoke-VpnCommand 'on'; $a -eq 0 -and $b -eq 0 -and (LogHas '>>> vpn off 10') -and $script:LockDepth -eq 0 }
Try-T 'VPN-tools занят: ждёт две минуты, код 3' { Kit; $VpnCommand='off'; $w=Get-LockWait; $e=${function:Enter-ApplyLock}; function script:Enter-ApplyLock($s){ $global:lockSec=$s; $false }; $r=Invoke-VpnCommand 'off'; Set-Item function:script:Enter-ApplyLock $e; $r -eq 3 -and $w -eq 120 -and $global:lockSec -eq 120 -and (On) }
Try-T 'запущена AmneziaVPN: вопроса нет' { Kit; $was=${function:Test-AmneziaVpnRunning}; function script:Test-AmneziaVpnRunning{$true}; $VpnCommand='on'; [void](Set-VpnState 'off'); $r=Set-VpnState 'on'; Set-Item function:script:Test-AmneziaVpnRunning $was; $r -eq 0 }

S '6. Команда из обычного окна'
function ComNew($code,$polls=0){ $o=[pscustomobject]@{State=3;LastRunTime=[datetime]'2026-12-29 10:00:00';LastTaskResult=77;Ran=@();Sd='O:BAG:BAD:(A;;FA;;;BA)(A;;FA;;;SY)(A;;FR;;;S-1-5-21-1)';Code=$code;Polls=$polls;Stuck=$false}
  $o|Add-Member ScriptMethod Run { param($a) $this.Ran+=$a; if(-not $this.Stuck){ $this.State=4 } }
  $o|Add-Member ScriptMethod GetSecurityDescriptor { param($f) $this.Sd }; $o|Add-Member ScriptMethod SetSecurityDescriptor { param($s,$f) $this.Sd=$s }; $global:com=$o }
function Get-ComTask { if(-not $global:com){throw 'Не удается найти указанный файл'}; if($global:com.State -eq 4){ if($global:com.Polls -gt 0){$global:com.Polls--}else{ $global:com.State=3; $global:com.LastRunTime=[datetime]'2026-12-29 10:05:00'; $global:com.LastTaskResult=$global:com.Code } }; $global:com }
$global:spCode=0; $global:spFail=$false; $global:sp=@(); function Start-Process { [CmdletBinding()]param($FilePath,$Verb,$WindowStyle,[switch]$Wait,[switch]$PassThru,$ArgumentList) $global:sp+="$Verb|$FilePath|$ArgumentList"; if($global:spFail){throw 'Операция была отменена пользователем'}; [pscustomobject]@{ExitCode=$global:spCode} }
function User($text){ $script:IsAdmin=$false; $global:sp=@(); try { Invoke-VpnCommand $text } finally { $script:IsAdmin=$true } }
Try-T 'off 10: задание получает «off-10», ответ ждут до конца' { Kit; ComNew 0 3; $global:ops=@(); $r=@(User 'off 10'); $r.Count -eq 1 -and $r[0] -eq 0 -and "$($global:com.Ran)" -eq 'off-10' -and -not $global:sp.Count -and -not (Ran '^(awg|svc start)') -and (Has 'VPN отключён') }
Try-T 'on: сервер молчит - код 2' { Kit; ComNew 2; $r=User 'on'; $r -eq 2 -and "$($global:com.Ran)" -eq 'on' -and (Has 'сервер не отвечает') }
Try-T 'restart: занято - код 3' { Kit; ComNew 3; (User 'restart') -eq 3 }
Try-T 'не вышло - код 1 и где искать причину' { Kit; ComNew 1; $r=User 'on'; $r -eq 1 -and (Has 'журнале') }
Try-T 'задание не запустилось: код 1, а не вечное ожидание' { Kit; ComNew 0; $global:com.Stuck=$true; $global:shift=0; function script:Get-Date { if($args.Count){ Microsoft.PowerShell.Utility\Get-Date @args }else{ [datetime]::Now.AddSeconds($global:shift) } }; $sl=${function:Start-Sleep}; function script:Start-Sleep { param([Parameter(Position=0)]$Seconds,$Milliseconds) $global:shift+=$(if($Milliseconds){$Milliseconds/1000}else{$Seconds}) }; $r=User 'on'; Remove-Item function:Get-Date; Set-Item function:script:Start-Sleep $sl; $r -eq 1 -and $global:shift -lt 40 -and (Has 'Включи 4-11 заново') }
Try-T '4-11 не включён: разрешение спрашивает Windows, код возвращается' { Kit; $global:spCode=2; $r=User 'off 5'; $r -eq 2 -and $global:sp.Count -eq 1 -and $global:sp[0] -match '^RunAs\|.*powershell\.exe\|.*-VpnCommand off-5$' }
Try-T '... в разрешении отказали: код 5 и подсказка про 4-11' { Kit; $global:spFail=$true; $r=User 'off'; $global:spFail=$false; $r -eq 5 -and (Has '4-11') }

S '7. Пункт 4-11'
[void](New-Item -ItemType Directory $env:WINDIR -Force)
function Cmd411($a){ $script:PreAnswer=$a; Switch-VpnCommand }
Try-T '4-11-y: задание от SYSTEM, только со своим словом, для двух команд сразу' { Kit; ComNew 0; Cmd411 'y'; $t=$global:tasks[$VpnTaskName]; $t -and $t.Principal.UserId -eq 'S-1-5-18' -and $t.Actions[0].Execute -eq $PsExe -and $t.Actions[0].Arguments.EndsWith('-VpnCommand $(Arg0)') -and $t.Settings.MultipleInstances -eq 'Parallel' -and -not $t.Triggers }
Try-T 'запускать может своя учётная запись, прежнее право «только читать» заменено, чужие не тронуты' { $global:com.Sd -ceq 'O:BAG:BAD:(A;;FA;;;BA)(A;;FA;;;SY)(A;;FRFX;;;S-1-5-21-1)' }
Try-T 'второй раз прав не прибавляется' { Cmd411 'y'; ([regex]::Matches($global:com.Sd,'S-1-5-21-1')).Count -eq 1 }
Try-T 'vpn.cmd - в папке Windows: её видят все окна и службы, и раньше, чем папку пользователя' { (Split-Path $VpnCmdFile) -eq $env:WINDIR -and (Test-Path $VpnCmdFile) }
Try-T 'vpn.cmd: только ASCII, концы строк Windows, вызывает VPN-tools.cmd полным путём и передаёт слова' { $b=[IO.File]::ReadAllBytes($VpnCmdFile); $x=[Text.Encoding]::ASCII.GetString($b); -not @($b|?{$_ -gt 127}).Count -and ($x -replace "`r`n",'') -notmatch "[`r`n]" -and $x.Contains("`"$Root\VPN-tools.cmd`" %*") }
Try-T 'права проверяются и у vpn.cmd' { @(Get-GuardedPaths) -contains $VpnCmdFile }
Try-T 'переменная Path не меняется' { [IO.File]::ReadAllText($Src) -notmatch 'Session Manager' }
Try-T '4-11-n: задания и файла нет' { Cmd411 'n'; -not $global:tasks[$VpnTaskName] -and -not (Test-Path $VpnCmdFile) }
Try-T '4-11-n второй раз - «уже выключена»' { Cmd411 'n'; Has 'Уже выключена' }
Try-T 'без ответа: названа цена и сказано, куда ляжет файл; «нет» - ничего не сделано' { Kit; ComNew 0; Ask 'n'; Cmd411 ''; (Has 'Цена: любая программа') -and (Has 'В папке Windows появится файл vpn\.cmd') -and -not $global:tasks[$VpnTaskName] }
Try-T 'папку программы могут менять не только администраторы: не включается' { Kit; ComNew 0; $global:unsafe=@('папка'); Cmd411 'y'; $global:unsafe=@(); (Has 'Нельзя') -and -not $global:tasks[$VpnTaskName] }
Try-T 'сбой посередине: убрано всё, что успело появиться' { Kit; ComNew 0; $global:failTask=$true; Cmd411 'y'; $global:failTask=$false; (Has 'не включилась') -and -not $global:tasks[$VpnTaskName] -and -not (Test-Path $VpnCmdFile) }
Try-T 'в папке Windows уже есть чужой vpn.cmd: не тронут, сказано почему' { Kit; ComNew 0; W $VpnCmdFile "@echo off`r`necho чужой"; Cmd411 'y'; $a=(Has 'чужой файл') -and -not $global:tasks[$VpnTaskName] -and [IO.File]::ReadAllText($VpnCmdFile) -match 'чужой'; [void](Invoke-FullResetSteps); $b=Test-Path $VpnCmdFile; [IO.File]::Delete($VpnCmdFile); $a -and $b }
Try-T 'при запуске всё на месте - молча, ничего не пересоздаётся' { Kit; ComNew 0; Cmd411 'y'; $global:screen.Clear(); $global:ops=@(); Confirm-VpnCommand; -not $global:ops.Count -and -not $global:screen.Count }
Try-T 'при запуске: пропал vpn.cmd - вернулся' { Remove-Item $VpnCmdFile; Confirm-VpnCommand; Test-VpnCmd }
Try-T 'при запуске: в vpn.cmd прежний путь - исправлен' { W $VpnCmdFile "@echo off`r`nrem VPN-tools`r`n`"D:\old\VPN-tools.cmd`" %*`r`n"; Confirm-VpnCommand; Test-VpnCmd }
Try-T 'при запуске: скрипт перенесли - задание исправлено' { $global:tasks[$VpnTaskName].Actions[0].Arguments='-File "D:\old\vpn-tools.ps1" -VpnCommand $(Arg0)'; Confirm-VpnCommand; $global:tasks[$VpnTaskName].Actions[0].Arguments -eq (Get-OwnArgs $VpnTaskArgs) }
Try-T 'при запуске: папка стала небезопасной - команда выключена, сказано почему' { $global:unsafe=@('папка'); Confirm-VpnCommand; $global:unsafe=@(); -not $global:tasks[$VpnTaskName] -and -not (Test-Path $VpnCmdFile) -and (Has 'Команда vpn выключена') }
Try-T 'справа от пункта - включена или нет; в «только стоп-лист» пункта нет' { Kit; ComNew 0; $it=@($MenuSettings|?{$_[0] -eq '11'})[0]; $a=& $it[3]; Cmd411 'y'; $b=& $it[3]; Set-SettingValue 'Mode' 'stoponly'; $v=Test-ItemVisible $it; Set-SettingValue 'Mode' 'vpn'; $a -eq 'выключена' -and $b -eq 'включена' -and -not $v }
Try-T 'полный сброс убирает и команду, даже если задание удалили руками' { Kit; ComNew 0; Cmd411 'y'; $global:tasks.Remove($VpnTaskName); [void](Invoke-FullResetSteps); -not (Test-Path $VpnCmdFile) }
Try-T 'в пути к программе русские буквы: не включается, а не ломается молча' { Kit; ComNew 0; $was=$Root; $Root='D:\Мои программы\VPN-tools'; Cmd411 'y'; $Root=$was; (Has 'латинские буквы') -and -not $global:tasks[$VpnTaskName] -and -not (Test-Path $VpnCmdFile) }

S '8. Меню'
function P($t,$path){ $r=Split-MenuInput $t $path; if($r.Kind -ne 'item'){return "$($r.Kind):$($r.Word)"}; "$($r.Id)|$($r.Choice)|$($r.Extra)|$($r.Answer)|$(if($r.Why){'!'})" }
foreach($x in @(@('vpn off 10','','0-1|off|10||'),@('vpn off','','0-1|off|||'),@('vpn on','4','0-1|on|||'),@('4-vpn restart','4','0-1|restart|||'),@('мзт щаа 5','','0-1|щаа|5||'),@('vpn-off-10','','0-1|off|10||'),@('VPN  OFF  10','','0-1|OFF|10||'),@('vpn','','0-1||||'),@('vpn-y','','0-1|||y|'),@('1-n','','0-1|||n|'),@('1-off-10','','0-1|off|10||'),@('vpn off abc','','0-1||||!'),@('4-11-y','','4-11|||y|'),@('4-11','4','4-11||||'))){ $r=P $x[0] $x[1]; T "«$($x[0])»$(if($x[1]){" в разделе $($x[1])"}) -> $($x[2])" ($r -ceq $x[2]) $r }
foreach($x in @(@('vpn off 10,test','vpn-off-10|3|6-4-y|copy'),@('vpn off 10 test','vpn-off-10|3|6-4-y|copy'),@('vpn off 5-1','vpn-off|5-1'),@('5-1-y, vpn on','5-1-y|vpn-on'),@('4-11-y,5-1-y,test','4-11-y|5-1-y|3|6-4-y|copy'))){ $r=@(Split-Plan $x[0] '') -join '|'; T "очередь «$($x[0])»" ($r -ceq $x[1]) $r }
Try-T 'очередь «vpn off 10, 6-4»: VPN выключен на 10 минут' { Kit; $global:lines=[Collections.Queue]::new(); Line 'off' '10' ''; Switch-Tunnel; -not (On) -and (Mins 'VpnPause') -in 10,11 }

S '9. Шапка: через что идёт интернет'
$naWas=$global:na; $dr=$global:defroute
function Net($route,$gw){ $global:defroute=$route; $global:gw=$gw; $script:Snap=$null; Get-DirectText }
function Get-GatewayAdapters { $global:na|?{$global:gw -contains $_.Name}|%{[pscustomobject]@{Name=$_.Name;Description=$_.InterfaceDescription}} }
$global:na=@(@($naWas)+@([pscustomobject]@{Name='Wi-Fi';PermanentAddress='AABBCC000002';MacAddress='AA-BB-CC-00-00-02';InterfaceDescription='MediaTek';ifIndex=9;HardwareInterface=$true;Status='Up'},[pscustomobject]@{Name='OtherVPN';PermanentAddress='';MacAddress='';InterfaceDescription='WireGuard Tunnel';ifIndex=20;HardwareInterface=$false;Status='Up'}))
T 'только кабель' ((Net 'Ethernet 4' @('Ethernet 4')) -ceq 'Ethernet 4') (Get-DirectText)
T 'кабель и Wi-Fi: выбранный и рядом второй' ((Net 'Ethernet 4' @('Ethernet 4','Wi-Fi')) -ceq 'Ethernet 4. Подключены ещё: Wi-Fi') (Get-DirectText)
T 'весь трафик забрал другой VPN' ((Net 'OtherVPN' @('Ethernet 4','OtherVPN')) -ceq 'OtherVPN - это другой VPN. Подключены ещё: Ethernet 4') (Get-DirectText)
T 'сети нет' ((Net 'нет такого' @()) -ceq 'сети нет') (Get-DirectText)
$global:na=$naWas; $global:defroute=$dr

S '10. Мелочи аудита'
Try-T '(М3) пока сайты проверяются без VPN, срок возврата записан; потом убран' { Kit; $global:mid=$null; $ra=${function:Resolve-A}; function script:Resolve-A($n,$s){ $global:mid="$(Get-PauseEnd 'VpnPause')|$(Auto)"; @('203.0.113.10') }; Test-SitesOff @([pscustomobject]@{Name='a.example';Named=$true;Ips=@();NameOff=$null;Off=$null;Res=@()}) @() @(); Set-Item function:script:Resolve-A $ra; $global:mid -match '^\S.*\|Automatic$' -and -not (Get-PauseEnd 'VpnPause') -and (On) }
Try-T '(М5) у задания на один раз есть конец срока: ПК был выключен - Windows запустит его позже' { $at=[datetime]'2026-12-29 14:35:00'; (New-OnceTrigger $at).EndBoundary -ceq '2026-12-30T14:35:00' }
Try-T '(М6) ошибка внутри фонового задания видна по его коду' { $script:ErrCount=0; Write-Err 'проба'; $b=[IO.File]::ReadAllText($Src); $script:ErrCount -eq 1 -and ([regex]::Matches($b,'exit \(\[int\]\(\$script:ErrCount -gt 0\)\)')).Count -eq 3 }
Try-T '(М8) правила не удалились - так и сказано' { Kit; W $F.StopIps '5.5.5.5'; [void](Install-StopRules); $rm=${function:Remove-NetFirewallRule}; function script:Remove-NetFirewallRule { [CmdletBinding()]param([Parameter(ValueFromPipeline)]$InputObject,$Group) process{} }; $r=Remove-AllStopRules -NoPrompt; Set-Item function:script:Remove-NetFirewallRule $rm; -not $r -and -not (Has '\[OK\] Удалено') }
Try-T '(М9) Windows 10: варианты 2 и 3 не включаются, DNS не тронут' { Kit; $g=${function:Get-DnsClientDohServerAddress}; Remove-Item function:Get-DnsClientDohServerAddress; Enable-EncryptedDns 3 'off'; Set-Item function:script:Get-DnsClientDohServerAddress $g; (Has 'не умеет шифрованный DNS') -and $null -eq $global:pol }
Try-T '(М11) msg.exe не вызывается: в Windows Home его нет' { [IO.File]::ReadAllText($Src) -notmatch 'msg\.exe' }
Try-T '(М12) прошлая копия настроек DNS одна, а не по файлу на каждую паузу' { Kit; '20261201-1000','20261202-1100'|%{ W "$($F.DnsBackup).restored-$_" '{}' }; Enable-EncryptedDns 2 'off'; Restore-Dns -NoPrompt; @(Get-ChildItem $DataDir -Filter 'dns-backup.json*').Count -eq 1 }

S '11. Скрипт целиком, отдельным процессом'
# права администратора и пути Windows в Linux не узнать: эти два блока заменяются, остальное - как есть
$t=[IO.File]::ReadAllText($Src); $a=$t.IndexOf('# ---------------- права администратора'); $b=$t.IndexOf('# ---------------- вывод и журнал'); $z=$t.LastIndexOf("# =====================================================================`n#   ЗАПУСК")
$t=$t.Substring(0,$a)+"`$IsAdmin=`$false`n"+$t.Substring($b,$z-$b)+"function Get-TunnelService { }`n"+$t.Substring($z)
$t=$t -replace '(?m)^\$env:PSModulePath = [^\r\n]+','' -replace '(?s)\$Sys32 = \[Environment\]::SystemDirectory.*?\$env:PSModulePath \+= [^\r\n]+','$Sys32="$env:WINDIR/System32"' -replace "\\'?([A-Za-z])",'\$1'
$one="$dir/one.ps1"; [IO.File]::WriteAllText($one,$t,[Text.UTF8Encoding]::new($true)); $pw=[Environment]::ProcessPath
function Run1([string[]]$x){ $o=@(& $pw -NoProfile -NonInteractive -File $one @x 2>&1|%{"$_"}); "$LASTEXITCODE|$($o -join '/')" }
$r=Run1 '-VpnCommand','status '; T 'VPN-tools.cmd status: одно слово и код 1' ($r -ceq '1|off') $r
$r=Run1 '-VpnCommand','что-то 5'; T 'непонятное слово: код 4' ($r -match '^4\|vpn on') $r
$r="$(& $pw -NoProfile -NonInteractive -Command "`$ExecutionContext.SessionState.LanguageMode='ConstrainedLanguage'; & '$one' -VpnCommand on; exit `$LASTEXITCODE" 2>&1)"; $c=$LASTEXITCODE; T '(М10) политика урезала PowerShell: понятное сообщение, код 1' ($c -eq 1 -and $r -match 'Политика этого ПК' -and $r -notmatch 'Cannot|Error') "$c|$r"
