# Версия 4.2: служба туннеля не удаляется, адрес сервера, 1-y, 7-10-y, итог проверки, печать меню, поиск в списках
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

S '1. Служба туннеля не удаляется'
Try-T 'применение: остановить, заменить конфиг, запустить - ни удаления, ни создания' { Go2; W $F.MyIps '9.8.7.0/24'; $script:PreAnswer='y'; Update-TunnelList; $o=$global:ops -join ','; $o -match 'svc stop.*svc start' -and $o -notmatch 'awg ' -and $global:run -match '9\.8\.7\.0/24' -and (Has 'работает') }
Try-T 'выключили: служба остаётся, но с Windows не запускается' { Go2; Switch-Tunnel; $global:sv.Status -eq 'Stopped' -and $global:sv.StartType -eq 'Manual' -and -not ($global:ops -match 'awg ') -and (Has 'VPN отключён') }
Try-T 'включили снова: та же служба, запуск с Windows возвращён' { $global:ops=@(); $global:screen.Clear(); Switch-Tunnel; $global:sv.Status -eq 'Running' -and $global:sv.StartType -eq 'Automatic' -and -not ($global:ops -match 'awg ') -and (Has 'VPN подключён') }
Try-T 'окно AmneziaWG узнаёт о запуске: программа перезапускается после туннеля' { $o=$global:ops -join ','; $o -match 'svc start.*mgr stop,mgr start' }
Try-T 'службы нет - создаётся, программу AmneziaWG не трогает' { Go2; $global:sv=$null; Switch-Tunnel; ($global:ops -join ',') -match 'installtunnelservice' -and -not ($global:ops -match '^mgr') -and $global:sv.Status -eq 'Running' }
Try-T 'другой путь к конфигу - служба создаётся заново' { Go2; $global:sv.Path='C:\old\vpntools.conf.dpapi'; [void](Start-Tunnel); ($global:ops -join ',') -match 'uninstalltunnelservice.*awg /installtunnelservice' -and $global:sv.Path -eq $F.Current }
Try-T 'прежняя служба не запускается - создаётся заново' { Go2; $global:noStart=1; $r=Start-Tunnel; $r -and ($global:ops -join ',') -match 'svc start.*uninstalltunnelservice.*awg /installtunnelservice' }
Try-T 'служба зависла при остановке - завершается её процесс' { Go2; $global:noStop=$true; $r=Stop-TunnelSvc 2; $r -and $global:killed -eq 4242 }
Try-T 'путь сравнивается с кавычками и без учёта регистра' { Go2; $global:sv.Path='C:\Program Files\AmneziaWG\Data\Configurations\VPNtools.conf.dpapi'; (Test-TunnelServicePath 'c:\program files\amneziawg\data\configurations\vpntools.conf.dpapi') -and -not (Test-TunnelServicePath 'C:\x\vpntools.conf') -and -not (Test-TunnelServicePath '') }
Try-T 'службу держит AmneziaWG - программа закрывается, VPN включается' { Go2; $global:sv.Status='Stopped'; $global:sv.Del=$true; $global:heldBy='mgr'; $r=Start-Tunnel; $r -and ($global:ops -match 'mgr stop').Count -ge 1 -and $global:sv.Status -eq 'Running' -and (Has 'Закрываю окно AmneziaWG') }
Try-T 'держит кто-то другой: интернет не закрывается, конфиг прежний, сказано, что закрыть' { Go2; $global:sv.Status='Stopped'; $global:sv.Del=$true; $global:heldBy='x'; $global:procs=@('Taskmgr'); $c=[IO.File]::ReadAllText($F.Current); W $F.MyIps '9.8.7.0/24'; $b=Build-TunnelConf; $r=Invoke-TunnelApply $b; $r -eq 'stuck' -and -not (Has 'блокировка включена') -and [IO.File]::ReadAllText($F.Current) -ceq $c -and (Has 'Сейчас открыто: Диспетчер задач') }
Try-T 'после входа: выключенный VPN не включается' { Go2; $global:sv.Status='Stopped'; $global:sv.StartType='Manual'; Invoke-TunnelCheck; $global:sv.Status -eq 'Stopped' -and -not ($global:ops -match 'start') }
Try-T 'после входа: включённый, но не поднявшийся - подключается' { Go2; $global:sv.Status='Stopped'; Invoke-TunnelCheck; $global:sv.Status -eq 'Running' }
Try-T 'сброс и режим «только стоп-лист» удаляют службу совсем' { Go2; $r=Remove-Tunnel; $s=[IO.File]::ReadAllText($Src); $r -and -not $global:sv -and $s -match 'if \(Remove-Tunnel\) \{ Write-Ok ''VPN отключён, его служба удалена' }

S '2. Рабочий адрес сервера'
Try-T 'в ответе DNS нынешнего адреса нет, а сервер отвечает - адрес прежний, VPN не перезапускается' { Go2; W $F.MyIps '9.8.7.0/24'; $script:PreAnswer='y'; Update-TunnelList; $global:ops=@(); $global:epDns['vpn.srv.example']=@('198.51.100.77','198.51.100.78'); Update-TunnelList; -not ($global:ops -match 'svc|awg') -and (RunIp) -eq '198.51.100.10' -and (Has 'VPN не перезапускаю') }
Try-T 'сервер замолчал - берётся новый' { Go2; $global:epDns['vpn.srv.example']=@('198.51.100.77'); $global:upIps=@('198.51.100.77'); (Resolve-Endpoint 'vpn.srv.example') -eq '198.51.100.77' }
Try-T 'другой сервер (новый файл подключения) - адрес от прежнего не берётся' { Go2; $global:epDns['new.srv.example']=@('198.51.100.90'); (Resolve-Endpoint 'new.srv.example') -eq '198.51.100.90' }
Try-T 'DNS не ответил, а VPN работает - остаётся нынешний' { Go2; $global:epDns['vpn.srv.example']=@(); (Resolve-Endpoint 'vpn.srv.example') -eq '198.51.100.10' }

S '3. Подключить заново: 1-y'
Try-T '1-y, vpn-y, мзт-н, 1-n: разбор' { $x=@('1-y','vpn-y','мзт-н','1-n','vpn-n','vpn'|%{ $r=Split-MenuInput $_ '4'; "$($r.Id)/$($r.Answer)" }) -join ' '; $x -eq '0-1/y 0-1/y 0-1/y 0-1/n 0-1/n 0-1/' }
Try-T 'в очереди тоже, и через пробел' { (Split-Plan 'vpn-y,3' '').Count -eq 2 -and (Split-Plan 'vpn-y 3' '').Count -eq 2 -and (Resolve-PlanStep 'vpn-y' '').Answer -eq 'y' }
Try-T 'VPN включён: 1-y перезапускает' { Go2; $script:PreAnswer='y'; Switch-Tunnel; ($global:ops -join ',') -match 'svc stop.*svc start' -and $global:sv.Status -eq 'Running' -and (Has 'Подключаю заново') }
Try-T 'VPN выключен: 1-y включает, а не наоборот' { Go2; [void](Stop-Tunnel); $script:PreAnswer='y'; Switch-Tunnel; $global:sv.Status -eq 'Running' }
Try-T '1-y при устаревшей шапке не переспрашивает' { Go2; $script:ShownVpn=$false; $script:PreAnswer='y'; Switch-Tunnel; $global:sv.Status -eq 'Running' }
Try-T '1-n: выключает; уже выключен - так и говорит' { Go2; $script:PreAnswer='n'; Switch-Tunnel; $a=$global:sv.Status; $script:PreAnswer='n'; Switch-Tunnel; $a -eq 'Stopped' -and $global:sv.Status -eq 'Stopped' -and (Has 'и так выключен') }
Try-T '1-y, а сервер сменил адрес - находит новый' { Go2; $global:epDns['vpn.srv.example']=@('198.51.100.77'); $global:upIps=@('198.51.100.77'); $script:PreAnswer='y'; Switch-Tunnel; (RunIp) -eq '198.51.100.77' -and (Has 'VPN подключён') }

S '4. Обрывы и адрес сервера'
function Update-Outages {}
function Out($h,$sec){ $a=(Get-Date).AddHours(-$h); [pscustomobject]@{From=$a.ToString('yyyy-MM-dd HH:mm:ss');To=$a.AddSeconds($sec).ToString('yyyy-MM-dd HH:mm:ss')} }
function OutFile($l){ [IO.File]::WriteAllText($F.Outages,([pscustomobject]@{Last='';Open='';Checked='';List=@($l)}|ConvertTo-Json -Depth 4)) }
function At($h){ (Get-Date).AddHours(-$h).ToString('yyyy-MM-dd HH:mm:ss') }
Try-T 'адрес записывается при запуске, повтор - нет' { Go2; [void](Start-Tunnel); [void](Start-Tunnel); $l=@(Get-StateList 'ServerIps'); $l.Count -eq 1 -and $l[0] -match '^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d 198\.51\.100\.10$' }
Try-T 'у каждого обрыва - адрес, который действовал тогда; раньше записей - «?»' { Go2; Set-StateValue 'ServerIps' @("$(At 10) 198.51.100.99","$(At 4) 198.51.100.10"); OutFile @((Out 20 60),(Out 6 30),(Out 1 11)); Show-Outages; $r=@($global:screen -match '^  \d\d\.\d\d \d\d:'); $r[0] -match '198\.51\.100\.10$' -and $r[1] -match '198\.51\.100\.99$' -and $r[2] -match '\?$' -and (Has 'обрывов на нём за сутки: 1') }
Try-T 'пять обрывов за сутки на нынешнем адресе - совет перейти; на прежнем - нет' { Go2; Set-StateValue 'ServerIps' @("$(At 10) 198.51.100.10"); OutFile @(1..5|%{Out $_ 20}); $a=Get-BadServerIp; Set-StateValue 'ServerIps' @("$(At 10) 198.51.100.99","$(At 0) 198.51.100.10"); $b=Get-BadServerIp; $a.Count -eq 5 -and -not $b }
Try-T '7-10-y: переходит на адрес, где обрывов меньше' { Go2; $global:epDns['vpn.srv.example']=@('198.51.100.10','198.51.100.99','198.51.100.77'); $global:upIps=@('198.51.100.10','198.51.100.99','198.51.100.77'); Set-StateValue 'ServerIps' @("$(At 10) 198.51.100.99","$(At 4) 198.51.100.10"); OutFile @((Out 6 30),(Out 5 30)); $script:PreAnswer='y'; Show-Outages; (RunIp) -eq '198.51.100.77' -and (Has 'сменён: 198\.51\.100\.10 -> 198\.51\.100\.77') -and (Get-State).EndpointIp -eq '198.51.100.77' }
Try-T 'другие адреса молчат - возвращается прежний' { Go2; $global:epDns['vpn.srv.example']=@('198.51.100.10','198.51.100.77'); $script:PreAnswer='y'; Show-Outages; (RunIp) -eq '198.51.100.10' -and $global:sv.Status -eq 'Running' -and (Has 'возвращаю прежний') }
Try-T 'адрес один - VPN не трогается' { Go2; $script:PreAnswer='y'; Show-Outages; -not ($global:ops -match 'svc') -and (Has 'Других адресов у сервера сейчас нет') }
Try-T 'VPN выключен - 7-10-y его не включает' { Go2; [void](Stop-Tunnel); $global:ops=@(); $script:PreAnswer='y'; Show-Outages; -not ($global:ops -match 'svc start') -and (Has 'VPN выключен') }

S '5. Итог проверки сайтов'
function Show-TargetHttps($n){}
$global:names=@{}; function Resolve-A($n,$s){ if((Test-StopName $n) -and -not (Test-TunnelAlive)){return @()}; if($global:names.Contains($n)){return @($global:names[$n])}; if($n -in 'example.net','example.org'){return @('203.0.113.9')}; @() }
function Resolve-DnsName { [CmdletBinding()]param($Name,$Type,[switch]$DnsOnly) foreach($x in @($global:names[$Name]|?{$_})){[pscustomobject]@{Type='A';IPAddress=$x}} }
$global:rawDead=''; function Get-RawDnsAnswer($n,$s,$f){ if($s -eq $global:rawDead){[pscustomobject]@{Answered=$false;Rcode=0;Ips=@()}}else{[pscustomobject]@{Answered=$true;Rcode=0;Ips=@($global:names[$n]|?{$_})}} }
function Get-TunnelResolvers { if(Test-TunnelAlive){ $Resolvers } }
function Test-Tcp($ip,$p,$ms){ if($global:tcpDead -contains $ip){$script:TcpError='';return $false}; $r=@($global:fw|?{$_.Group -eq $StopGroup -and $_.Enabled -eq 'True' -and $_.RemoteAddress -contains $ip}).Count; if($r -and -not (Test-TunnelAlive)){$script:TcpError='AccessDenied';return $false}; $script:TcpError=''; $true }; $global:tcpDead=@()
function Get-RouteAlias($ip){ if($ip -like '10.20.*'){return 'OfficeNet'}; $t=@('5.5.5.5','6.6.6.6','5.5.5.9') -contains $ip; if($t -and (Test-TunnelAlive)){'vpntools'}else{'Ethernet 4'} }
$naWas=$global:na; $global:na=@($naWas)+[pscustomobject]@{Name='OfficeNet';InterfaceDescription='AmneziaWG Tunnel';ifIndex=40;HardwareInterface=$false;Status='Up'}
function Sites { Up; W $F.Current ((Conf 'KEYa=' 'PUBa=' '198.51.100.10:443') -replace '0\.0\.0\.0/0','5.5.5.5/32, 5.5.5.9/32, 6.6.6.6/32'); $global:run=[IO.File]::ReadAllText($F.Current); W $F.MyDomains "shared.example`nyt.example"; W $F.StopDomains 'stop.example'; W $F.StopIps '6.6.6.6'; $global:names=@{'yt.example'=@('5.5.5.5','5.5.5.9');'shared.example'='6.6.6.6';'stop.example'='6.6.6.6';'ya.ru'='7.7.7.7'}; $global:tcpDead=@(); $global:rawDead=''; [void](Install-StopRules); Update-StopNames; $global:screen.Clear() }

function Test-TunnelAlive { $global:sv -and $global:sv.Status -eq 'Running' -and $global:upIps -contains (RunIp) }
$sitesUp=${function:Sites}
function Sites { & $sitesUp; $global:sv=NewSv $F.Current; $global:heldBy=''; $global:noStop=$false; $global:noStart=0; $script:PlanStep=$null; $global:procs=@(); Update-StopNames; $global:screen.Clear() }
Try-T 'VPN не включился для проверки - итог не «всё в порядке»' { Sites; $global:sv.Status='Stopped'; $global:sv.Del=$true; $global:heldBy='x'; Line '4' '' 'y'; Test-Target; -not (Has 'ВСЁ В ПОРЯДКЕ') -and (Has 'ЕСТЬ ЗАМЕЧАНИЯ.*Но VPN не включился, через него не проверено') }
Try-T 'VPN не включился обратно - сказано, чем включить' { Sites; $script:n9=0; $rs=${function:Start-Tunnel}; function script:Start-Tunnel { $false }; Line '4' '' 'y'; Test-Target; Set-Item function:script:Start-Tunnel $rs; -not (Has 'ВСЁ В ПОРЯДКЕ') -and (Has 'VPN не включился обратно: vpn') }
Try-T 'один сайт: то же самое' { Sites; $global:sv.Status='Stopped'; $global:sv.Del=$true; $global:heldBy='x'; Line 'yt.example' '' 'y'; Test-Target; -not (Has 'ВСЁ В ПОРЯДКЕ') -and (Has 'Но VPN не включился') }
Try-T 'всё сработало - «всё в порядке», как раньше' { Sites; Line '4' '' 'y'; Test-Target; (Has 'ВСЁ В ПОРЯДКЕ') -and -not (Has ' Но ') -and $global:sv.Status -eq 'Running' }

S '6. Когда печатается меню'
Try-T 'отчёты - ничего, остальное - шапка, 7-10-y - шапка' { (@('0-3','0-6','7-3','7-4','7-5','7-10'|?{(Get-MenuPart $_ '') -ne 'none'}).Count -eq 0) -and (@('0-1','0-8','2-1','2-9','4-2','5-1','7-1','7-2'|?{(Get-MenuPart $_ '') -ne 'head'}).Count -eq 0) -and (Get-MenuPart '7-10' 'y') -eq 'head' }
$global:lines=[Collections.Queue]::new(); $global:seen=@()
function Read-MenuLine($p){ if($global:lines.Count){ return $global:lines.Dequeue() }; throw 'конец' }
function Show-Menu { param($Title,$Items,$Intro,[switch]$Main,$Path,[switch]$HeadOnly) $global:seen+=$(if($HeadOnly){'шапка'}else{'меню'}) }
function Invoke-MenuItem($Item,$Path){ $global:seen+="$Path-$($Item[0])" }
function Copy-ScreenText { $global:seen+='copy' }; function Clear-LogFile { $global:seen+='cl' }; function Show-Help($x){ $global:seen+='h' }
function Loop([string[]]$l){ $global:seen=@(); $global:lines.Clear(); $l|%{$global:lines.Enqueue($_)}; $script:Jump=''; try{ Invoke-Menu 'Главное' $MenuMain 'main' -Main }catch{ if("$_" -notmatch 'конец'){throw} }; $global:seen -join ' ' }
Try-T 'copy, cl, h, ошибка ввода, отмена - меню не печатается' { (Loop 'copy','cl','h','чепуха','2-9-n') -eq 'меню copy cl h' }
Try-T 'Enter и c - меню целиком' { (Loop '','c') -eq 'меню меню меню' }
Try-T 'отчёт - только он, изменение - шапка' { (Loop '3','2-9-y') -eq 'меню 0-3 2-9 шапка' }
Try-T 'очередь из отчётов - только итог' { (Loop '3,6-4-y,copy') -eq 'меню 0-3 0-6 copy' }
Try-T 'в очереди были изменения - шапка после итога' { (Loop '5-1-y,test') -eq 'меню 5-1 0-3 0-6 copy шапка' }
Try-T 'в очереди всё отменено - ничего' { (Loop '2-9-n,copy') -eq 'меню copy' }
Try-T 'строка ввода подсказывает про Enter' { $MenuPrompt -eq 'Выбор (Enter - меню): ' -and $ast.Find({param($a) $a -is [Management.Automation.Language.FunctionDefinitionAst] -and $a.Name -eq 'Read-MenuLine'},$true).Extent.Text -notmatch 'Выбор:' }
Load 'Show-Menu'
Try-T 'шапка без пунктов и подсказок' { Go2; Show-Menu 'x' $MenuMain @() -Main -HeadOnly; (Has '^  VPN ') -and (Has '^  Списки ') -and -not (Has 'Проверить всё') -and -not (Has 'TEST') }

S '7. Тексты'
Load 'Resolve-OwnDomains'
function Test-SystemDnsAllowed{$true}; function Get-TunnelResolvers{ @() }; function Resolve-Many($n,$t,[switch]$UseSystem){ [pscustomobject]@{Ips=@{};Silent=@()} }
Try-T 'без VPN: закрытые имена - «так и должно быть», а не «не ответили»' { Go2; $global:sv.Status='Stopped'; Clear-DnsMemo; $rs=${function:Test-StopName}; function script:Test-StopName($n){ $n -eq 'stop.example' }; $global:cacheText='{"stop.example":{"Ips":["1.1.1.10"],"Date":"2026-12-26 10:00"},"dead.example":{"Ips":["1.1.1.20"],"Date":"2026-12-26 10:00"}}'; [void](Resolve-OwnDomains @('stop.example','dead.example') @() 'x'); Set-Item function:script:Test-StopName $rs; (Has 'так и должно быть.*сайтов 1$') -and (Has 'Не ответили.*: dead\.example$') }
Try-T '1 адрес, который; 2 адреса, которые; 11 - которые' { $s=[IO.File]::ReadAllText($Src); $f={ param($kept) if ($kept % 10 -eq 1 -and $kept % 100 -ne 11) { 'который' } else { 'которые' } }; $s.Contains('$kept % 10 -eq 1 -and $kept % 100 -ne 11') -and "$(& $f 1) $(& $f 2) $(& $f 11) $(& $f 21)" -eq 'который которые которые который' }
Load 'Get-GuestText'
Try-T 'запущенная WSL - не «виртуальная машина»' { Set-Item function:global:Get-ChildItem { [CmdletBinding()]param($Path) 'x' }; $global:procs=@('vmwp','vmmemWSL'); $a=Get-GuestText; $global:procs=@('vmwp'); $b=Get-GuestText; Remove-Item function:Get-ChildItem; $a -eq 'WSL' -and $b -match 'WSL и запущенные' }

S '8. Поиск по части имени'
function Own3 { Go2; W $F.MyDomains "github.com`napi.github.com`nmysite.org"; W $F.StopDomains "claude.ai`nclaude.com"; $global:screen.Clear() }
Try-T 'порядок прежний: сначала «через VPN», внутри - по алфавиту' { Own3; (@(Get-OwnSites|%{$_.Name}) -join ',') -eq 'api.github.com,github.com,mysite.org,claude.ai,claude.com' }
Try-T 'подошло несколько - показаны только они, номера прежние; Enter - весь список' { Own3; Ask 'claude','',''; Edit-Sites; $r=@($global:screen -match '^\s+\d+\) '); $r.Count -eq 12 -and $r[5] -match '^\s+4\) claude\.ai' -and $r[6] -match '^\s+5\) claude\.com' -and (Has 'Подошло: 2 из 5') }
Try-T 'подошёл один - сразу спрашивает о нём' { Own3; $global:edit=$null; Ask 'mysi','3','y','','n'; Edit-Sites; (Has 'Убран: mysite\.org') }
Try-T 'не нашлось - сказано' { Own3; Ask 'qqq',''; Edit-Sites; Has 'Нет такого: qqq' }
Try-T 'полное имя важнее части: github.com, а не api.github.com' { Own3; Ask 'github.com','3','y','','n'; Edit-Sites; Has 'Убран: github\.com' }
Try-T 'зашифрованный список: слово без точки - поиск, домен - добавить' { Go2; $global:sec=[pscustomobject]@{Tunnel=@('one.example','two.example','twin.example');Stop=@();Broken=$false}; Ask 'tw','','four.example','','n','n'; Edit-SecretDomains 'Tunnel'; $r=$global:sec.Tunnel -contains 'four.example'; NoSec; $r -and (Has 'Подошло: 2 из 3') }
Try-T 'правила защиты: по части названия' { Go2; $global:fw.Clear(); $null=New-NetFirewallRule -DisplayName "$StopPrefix - g / alpha.example" -Group $StopGroup -RemoteAddress '5.5.5.5' -InterfaceAlias 'Ethernet 4'; $null=New-NetFirewallRule -DisplayName "$StopPrefix - g / beta.example" -Group $StopGroup -RemoteAddress '6.6.6.6' -InterfaceAlias 'Ethernet 4'; Ask 'beta','y'; Remove-OneStopRule; @($global:fw|?{$_.Group -eq $StopGroup}).Count -eq 1 -and @($global:fw|?{$_.Group -eq $StopGroup})[0].DisplayName -match 'alpha' }
