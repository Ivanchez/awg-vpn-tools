# Перепроверка 4.3.2 (30.12.2026). Каждая проверка описывает, как ДОЛЖНО быть: на 4.3.2 часть не проходит, с 4.3.3 проходят все.
# Проверки со словом «верно» проходят и на 4.3.2: это подозрения, которые не подтвердились, и функции, которые раньше тесты не запускали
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


function ComNew($code,$polls=0){ $o=[pscustomobject]@{State=3;LastRunTime=[datetime]'2026-12-29 10:00:00';LastTaskResult=77;Ran=@();Sd='O:BAG:BAD:(A;;FA;;;BA)(A;;FA;;;SY)(A;;FR;;;S-1-5-21-1)';Code=$code;Polls=$polls;Stuck=$false}
  $o|Add-Member ScriptMethod Run { param($a) $this.Ran+=$a; if(-not $this.Stuck){ $this.State=4 } }
  $o|Add-Member ScriptMethod GetSecurityDescriptor { param($f) $this.Sd }; $o|Add-Member ScriptMethod SetSecurityDescriptor { param($s,$f) $this.Sd=$s }; $global:com=$o }
function Get-ComTask { if(-not $global:com){throw 'Не удается найти указанный файл'}; if($global:com.State -eq 4){ if($global:com.Polls -gt 0){$global:com.Polls--}else{ $global:com.State=3; $global:com.LastRunTime=[datetime]'2026-12-29 10:05:00'; $global:com.LastTaskResult=$global:com.Code } }; $global:com }
$global:spCode=0; $global:spFail=$false; $global:sp=@(); function Start-Process { [CmdletBinding()]param($FilePath,$Verb,$WindowStyle,[switch]$Wait,[switch]$PassThru,$ArgumentList) $global:sp+="$Verb|$FilePath|$ArgumentList"; if($global:spFail){throw 'Операция была отменена пользователем'}; [pscustomobject]@{ExitCode=$global:spCode} }
function User($text){ $script:IsAdmin=$false; $global:sp=@(); try { Invoke-VpnCommand $text } finally { $script:IsAdmin=$true } }

S '1. Команда vpn: что можно передать заданию от SYSTEM'
# скрипт целиком, отдельным процессом. Права администратора и пути Windows в Linux не узнать: эти два блока заменяются
$t=[IO.File]::ReadAllText($Src); $a=$t.IndexOf('# ---------------- права администратора'); $b=$t.IndexOf('# ---------------- вывод и журнал'); $z=$t.LastIndexOf("# =====================================================================`n#   ЗАПУСК")
$t=$t.Substring(0,$a)+"`$IsAdmin=`$false`n"+$t.Substring($b,$z-$b)+"function Get-TunnelService { }`nfunction Start-AutoRun { [Console]::WriteLine('АВТООБНОВЛЕНИЕ'); exit 77 }`nfunction Resume-Pauses { [Console]::WriteLine('ФОНОВОЕ ЗАДАНИЕ'); exit 78 }`nfunction Initialize-Dirs { if (-not `$Auto) { [Console]::WriteLine('ОБЫЧНОЕ ОКНО'); exit 79 } }`n"+$t.Substring($z)
$t=$t -replace '(?m)^\$env:PSModulePath = [^\r\n]+','' -replace '(?s)\$Sys32 = \[Environment\]::SystemDirectory.*?\$env:PSModulePath \+= [^\r\n]+','$Sys32="$env:WINDIR/System32"' -replace "\\'?([A-Za-z])",'\$1'
$one="$dir/one433.ps1"; [IO.File]::WriteAllText($one,$t,[Text.UTF8Encoding]::new($true)); $pw=[Environment]::ProcessPath
function Run1([string[]]$x){ $o=@(& $pw -NoProfile -NonInteractive -File $one @x 2>&1|%{"$_"}); "$LASTEXITCODE|$($o -join '/')" }
foreach($x in @(,@('-VpnCommand','','-Auto'))+@(,@('-VpnCommand',''))+@(,@('-VpnCommand','','-WatchTunnel'))+@(,@('-VpnCommand','on','-Auto'))+@(,@('-VpnCommand','off-10','-WatchTunnel'))+@(,@('-VpnCommand','off','10'))+@(,@('-Auto','-VpnCommand',''))){ $r=Run1 $x; T "(К1) «$(($x|%{if($_){$_}else{'""'}}) -join ' ')»: код 4, ничего не запущено" ($r -match '^4\|' -and $r -notmatch 'АВТООБНОВЛЕНИЕ|ФОНОВОЕ|ОКНО') $r }
$r=Run1 '-VpnCommand','status '; T 'верно: обычная команда работает' ($r -ceq '1|off') $r
$r=Run1 '-Auto'; T 'верно: автообновление по расписанию запускается' ($r -match '^77\|') $r
$r=Run1 '-WatchTunnel'; T 'верно: фоновое задание запускается' ($r -match '^78\|') $r

S '2. Команда vpn: коды выхода'
foreach($c in 267014,-2147020576,-1073741510){ Kit; ComNew $c; $r=User 'on'; T "(М1) задание прервано, Windows вернула $c - код 1, как в README" ($r -eq 1) $r }
Kit; $global:spCode=-1073741510; $r=User 'on'; $global:spCode=0; T '(М1) то же без 4-11, через вопрос Windows' ($r -eq 1) $r
foreach($c in 0,2,3){ Kit; ComNew $c; $r=User 'on'; T "верно: код $c доходит без изменений" ($r -eq $c) $r }
T '(М2) «off 0» - ошибка в команде, а не «выключить, пока не включат»' (-not (Get-VpnWord 'off 0')) "$((Get-VpnWord 'off 0')|Out-String)".Trim()
T 'верно: off 1 и off 1440 годятся' ((Get-VpnWord 'off 1').Min -eq 1 -and (Get-VpnWord 'off 1440').Min -eq 1440)
# первая команда ещё идёт (в другом процессе), вторая должна дождаться её конца
if($VpnQueueName){ $VpnQueueName="Global\vtq-"+[guid]::NewGuid().ToString('N') }
$hold=[PowerShell]::Create(); [void]$hold.AddScript({ param($n) $m=[Threading.Mutex]::new($false,$n); [void]$m.WaitOne(); [Threading.Thread]::Sleep(1500); $m.ReleaseMutex(); $m.Dispose() }).AddArgument("$(if($VpnQueueName){$VpnQueueName}else{'Global\vtq-none'})"); $h=$hold.BeginInvoke(); [Threading.Thread]::Sleep(400)
Kit; ComNew 0; $sw=[Diagnostics.Stopwatch]::StartNew(); $r=User 'on'; $ms=$sw.ElapsedMilliseconds; [void]$hold.EndInvoke($h); T '(М3) две команды сразу: вторая ждёт первую, а не читает её итог' ($r -eq 0 -and $ms -gt 700) "ждала $ms мс, код $r"
Kit; $global:unsafe=@('vpn-tools.ps1: PC\User'); $global:screen.Clear(); $r=Set-VpnState 'off' 10; $global:unsafe=@(); T '(В5) «off 10», а вернуть VPN будет некому (задания не создаются): не выключает, код 1' ($r -eq 1 -and (On) -and -not (Get-PauseEnd 'VpnPause')) "код $r, VPN $(if(On){'включён'}else{'ВЫКЛЮЧЕН'}), заданий: $($global:tasks.Count)"
Kit; $global:unsafe=@('x'); $r=Set-VpnState 'off'; $global:unsafe=@(); T 'верно: просто «off» выключает и тогда' ($r -eq 0 -and -not (On))
Kit; $real=${function:Start-TunnelSvc}; function script:Start-TunnelSvc { throw 'задание остановили' }; try { [void](Set-VpnState 'restart') } catch { }; Set-Item function:script:Start-TunnelSvc $real
T '(М4) «restart» прервали посередине: записано, что VPN надо вернуть' (-not (On) -and (Get-PauseEnd 'VpnPause')) "VPN $(if(On){'включён'}else{'выключен'}), срок: $((Get-State).VpnPause)"
if(Get-PauseEnd 'VpnPause'){ Set-StateValue 'VpnPause' (Past 1) }; Resume-Pauses; T '(М4) и он возвращается сам' (On)
Kit; $r=Set-VpnState 'restart'; T 'верно: после удачного restart срока не остаётся' ($r -eq 0 -and (On) -and -not (Get-PauseEnd 'VpnPause'))

S '3. state.json: два процесса сразу и обрыв между переименованиями'
$job=@'
param($Src,$Dir,$Who,$N)
$Utf8NoBom=New-Object System.Text.UTF8Encoding $false; $F=@{State="$Dir/state.json"}; $script:Snap=$null; $StateLockName="Global\vts-$(Split-Path $Dir -Leaf)"
$ast=[Management.Automation.Language.Parser]::ParseFile($Src,[ref]$null,[ref]$null)
foreach($d in $ast.FindAll({param($a) $a -is [Management.Automation.Language.FunctionDefinitionAst]},$true)){ . ([scriptblock]::Create($d.Extent.Text)) }
function Write-Log {}
[IO.File]::WriteAllText("$Dir/r$Who",'x'); while(-not ([IO.File]::Exists("$Dir/r1") -and [IO.File]::Exists("$Dir/r2"))){ [Threading.Thread]::Sleep(2) }       # начинают вместе
$err=0; $lost=0
for($i=1;$i -le $N;$i++){ try { Set-StateValue "K$Who" $i } catch { $err++; continue }; if((Read-State)."K$Who" -ne $i){ $lost++ } }
"$err $lost"
'@
$sd="$dir/st"; [void](New-Item -ItemType Directory $sd -Force); [IO.File]::WriteAllText("$sd/job.ps1",$job,[Text.UTF8Encoding]::new($true)); $pw=[Environment]::ProcessPath
$ps=1..2|%{ $i=[Diagnostics.ProcessStartInfo]::new($pw); $i.RedirectStandardOutput=$true; $i.UseShellExecute=$false; foreach($x in '-NoProfile','-File',"$sd/job.ps1",$Src,$sd,"$_",'400'){ $i.ArgumentList.Add($x) }; [Diagnostics.Process]::Start($i) }
$o=@($ps|%{ $x=$_.StandardOutput.ReadToEnd().Trim(); $_.WaitForExit(); $x }); $e=0;$l=0; foreach($x in $o){ $p=$x -split ' '; $e+=[int]$p[0]; $l+=[int]$p[1] }
T '(В4) два процесса пишут по 400 раз: ни одной ошибки, ни одна запись не потеряна' ($o.Count -eq 2 -and $e -eq 0 -and $l -eq 0) "ошибок $e, потеряно $l"
Kit; Set-Pause 'StopPause' 30; Set-StateValue 'Другое' 1; Move-Item $F.State "$($F.State).bak" -Force
T '(В4) ПК выключился между двумя переименованиями, остался только state.json.bak: пауза не забыта' (Get-PauseEnd 'StopPause')
Kit; W $F.State ''; Set-StateValue 'X' 1; T 'верно: пустой state.json чинится' ((Get-State).X -eq 1)

S '4. Пауза кончилась, когда сетевых карт нет (Wi-Fi выключен, режим полёта)'
$wasNa=$global:na; function NoCards { $global:na=@($wasNa|?{ -not $_.HardwareInterface }) }; function Cards { $global:na=$wasNa }
Load 'Get-SecretDomains'; function script:Get-SecretDomains { [pscustomobject]@{Tunnel=@();Stop=@();Broken=$false} }
function NamesUp { Kit; Web; [void](Save-ListFromUrl $ipUrl $F.StopList); W $F.StopDomains 'open.spotify.com'; Update-StopRules; $global:screen.Clear() }
NamesUp; T 'условие: имена сайтов закрыты' (@(Get-NameRules).Count -and (Get-State).NamesReal -eq 'ok')
Line '30' '' ''; Switch-StopRules; Set-StateValue 'StopPause' (Past 1); NoCards; Resume-Pauses; Cards
T 'верно: адреса закрылись' (@($global:fw|?{$_.Group -eq $StopGroup -and $_.Enabled -eq 'True'}).Count)
if(Get-PauseEnd 'StopPause'){ Set-StateValue 'StopPause' (Past 1) }; Resume-Pauses
T '(В1) Wi-Fi включили - имена сайтов закрылись сами' (@(Get-NameRules).Count) "NamesReal=$((Get-State).NamesReal), шапка: $(Get-ApplyHint); $(Get-StopStateText)"
NamesUp; Line '30' '' ''; Switch-StopRules; $global:nrpt.Clear(); foreach($r in $global:fw){ $r.Enabled='True' }; Set-StateValue 'StopPause' ''
T '(В1) адреса закрыты, а имена после паузы нет: шапка просит 2-9-y' ((Get-ApplyHint) -like 'пора*') "сейчас: $(Get-ApplyHint)"
NamesUp; Line '30' '' ''; Switch-StopRules; T 'верно: пока идёт пауза, лишней подсказки нет' ((Get-ApplyHint) -eq 'всё применено') (Get-ApplyHint)
$c2=$global:web; Kit; Enable-EncryptedDns 3 'off'; Suspend-Dns 30; T 'условие: обычный DNS на время' ((Get-DnsVariant) -eq 1 -and (Get-PauseEnd 'DnsPause'))
Set-StateValue 'DnsPause' (Past 1); NoCards; try { Resume-Pauses } catch { }; Cards
if(Get-PauseEnd 'DnsPause'){ Set-StateValue 'DnsPause' (Past 1) }; try { Resume-Pauses } catch { }
T '(В1) шифрованный DNS вернулся сам, когда карта появилась' ((Get-DnsVariant) -eq 3) "сейчас вариант $(Get-DnsVariant), пауза: $((Get-State).DnsPause)"
NamesUp; Line '30' '' ''; Switch-StopRules; Set-StateValue 'StopPause' (Past 1); $global:netOk=$false; $global:nameDead=$true; Resume-Pauses; $global:netOk=$true; $global:nameDead=$false
T '(М5) пауза кончилась, а интернета ещё нет (ПК только проснулся): шапка не показывает зелёное «всё применено»' ((Get-ApplyHint) -like 'пора*') "NamesReal=$((Get-State).NamesReal); $(Get-ApplyHint)"

S '5. Паузу DNS (7-2) прервали посередине'
Kit; Enable-EncryptedDns 3 'off'; $rp=${function:Remove-DnsPolicy}; function script:Remove-DnsPolicy($b){ & $rp $b; throw 'окно закрыли' }; try { Suspend-Dns 30 } catch { }; Set-Item function:script:Remove-DnsPolicy $rp
T '(М6) обычный DNS уже включён - срок возврата записан' ((Get-DnsVariant) -ne 1 -or (Get-PauseEnd 'DnsPause')) "вариант $(Get-DnsVariant), срок: $((Get-State).DnsPause)"
if(Get-PauseEnd 'DnsPause'){ Set-StateValue 'DnsPause' (Past 1) }; try { Resume-Pauses } catch { }; T '(М6) и шифрованный возвращается в том же варианте' ((Get-DnsVariant) -eq 3) "вариант $(Get-DnsVariant)"

S '6. Возврат не удаётся раз за разом'
Kit; W $F.StopIps '5.5.5.5'; [void](Install-StopRules); Line '30' '' ''; Switch-StopRules; Set-StateValue 'StopPause' (Past 1)
$en=${function:Enable-NetFirewallRule}; function script:Enable-NetFirewallRule { param([Parameter(ValueFromPipeline)]$i) process{} }
$WatchTunnel=$true; try { Resume-Pauses } catch { }; Update-PauseTask; $WatchTunnel=$false; Set-Item function:script:Enable-NetFirewallRule $en
$s=([datetime]$global:tasks[$PauseTaskName].Triggers.At-(Get-Date)).TotalSeconds; T '(М7) фоновое задание повторит не раньше чем через минуту, а не каждые 5 секунд' ($s -gt 50) "через $([int]$s) с"
Kit; Set-Pause 'StopPause' 1; $WatchTunnel=$true; Update-PauseTask; $WatchTunnel=$false; $s=([datetime]$global:tasks[$PauseTaskName].Triggers.At-(Get-PauseEnd 'StopPause')).TotalSeconds; T 'верно: будущий конец паузы - минута в минуту' ($s -ge 0 -and $s -le 6) "$s"

S '7. IPv6: включил сам, а выключенная карта осталась в списке'
$gi=${function:Get-NetIPInterface}; $sd=${function:Set-DnsClientServerAddress}; $gd=${function:Get-DnsClientServerAddress}
function IsOff($a){ [bool]@($global:na|?{$_.Name -eq $a -and $_.Status -eq 'Disabled'}).Count }
function script:Get-DnsClientServerAddress{ [CmdletBinding()]param($InterfaceAlias,$AddressFamily) if(-not (IsOff $InterfaceAlias)){ [pscustomobject]@{ServerAddresses=@($global:srv[$InterfaceAlias]|?{$_})} } }
function WifiCard($st){ [pscustomobject]@{Name='Wi-Fi 2';InterfaceGuid='{W}';PermanentAddress='AABBCC000009';MacAddress='';InterfaceDescription='Intel Wi-Fi';ifIndex=11;HardwareInterface=$true;Status=$st;PnPDeviceID='w'} }
function script:Get-NetIPInterface { [CmdletBinding()]param($InterfaceIndex,$AddressFamily) $global:na|?{$_.Status -ne 'Disabled' -and (-not $InterfaceIndex -or $_.ifIndex -eq $InterfaceIndex)}|%{[pscustomobject]@{InterfaceIndex=$_.ifIndex}} }
function script:Set-DnsClientServerAddress{ [CmdletBinding()]param($InterfaceAlias,$ServerAddresses,[switch]$ResetServerAddresses) if(IsOff $InterfaceAlias){ throw 'MSFT_ нет объекта' }; $global:srv[$InterfaceAlias]=if($ResetServerAddresses){@('192.168.1.1')}else{@($ServerAddresses)} }
$global:regDns=@{}; $gr=${function:Get-RegValue}
function script:Get-RegValue($p,$n){ if($n -eq 'NameServer' -and $p -match '(\{W\})$'){ return $global:regDns['{W}'] }; & $gr $p $n }
function script:Set-ItemProperty { [CmdletBinding()]param($Path,$Name,$Value) if($Name -eq 'NameServer' -and $Path -match '(\{W\})$'){ $global:regDns['{W}']=$Value } }
function script:Test-Path { param([Parameter(Position=0)]$Path,$LiteralPath,$PathType) $x=$(if($LiteralPath){$LiteralPath}else{$Path}); if("$x" -match '^HKLM:'){ return ("$x" -match '\{W\}$') }; if($PathType){ Microsoft.PowerShell.Management\Test-Path -LiteralPath $x -PathType $PathType }else{ Microsoft.PowerShell.Management\Test-Path $x } }
function Two($st){ Kit; $global:static=''; $global:na=@($wasNa)+(WifiCard 'Up'); $global:srv=@{'Ethernet 4'=@('192.168.1.1');'Wi-Fi 2'=@('192.168.1.1')}; $global:v6=@{'Ethernet 4'=$true;'Wi-Fi 2'=$true}; $global:regDns=@{'{W}'=''}; W $F.StopIps '5.5.5.5'; [void](Install-StopRules); Enable-EncryptedDns 3 'off'; $global:regDns['{W}']=($DohStandard|%{$_.Ip}) -join ','; $global:na=@($wasNa)+(WifiCard $st); $global:screen.Clear() }
Two 'Disabled'; T 'условие: 4-2-3 выключил IPv6 на кабеле и Wi-Fi, потом Wi-Fi выключили' (-not $global:v6['Ethernet 4'] -and @(Get-StateList 'V6Off').Count -eq 2)
Line '' '' 'y'; Invoke-CheckIPv6; T 'условие: 4-5-y включил IPv6 на кабеле' $global:v6['Ethernet 4']
Sync-DnsAdapters; T '(В2) следующий запуск или подключение к сети не выключает его снова' $global:v6['Ethernet 4']
$global:na=@($wasNa)+(WifiCard 'Up'); Line '' '' 'y'; Invoke-CheckIPv6; T '(В2) Wi-Fi включили и повторили 4-5-y: IPv6 включился и на нём, а не «уже включён»' $global:v6['Wi-Fi 2']
Two 'Disabled'; Line '' '' 'y'; Invoke-CheckIPv6; Line '' '' 'n'; Invoke-CheckIPv6; $global:na=@($wasNa)+(WifiCard 'Up'); $global:v6['Wi-Fi 2']=$true; Sync-DnsAdapters; T 'верно: передумал и выключил (4-5-n) - на новой карте IPv6 снова выключается сам' (-not $global:v6['Wi-Fi 2'])
Two 'Up'; $global:v6['Wi-Fi 2']=$true; Sync-DnsAdapters; T 'верно: человек ничего не включал - IPv6 на карте выключается' (-not $global:v6['Wi-Fi 2'])

S '8. Полный сброс, пока Wi-Fi выключен'
Two 'Disabled'; Invoke-FullResetSteps
T 'верно: на кабеле DNS вернулся, правил и политики нет' (($global:srv['Ethernet 4'] -join ',') -eq '192.168.1.1' -and -not $global:fw.Count -and $null -eq $global:pol)
$left=@("$($global:regDns['{W}'])" -split '[ ,;]+'|?{ @($DohStandard|%{$_.Ip}) -contains $_ }).Count
T '(В3) на Wi-Fi не остались DNS-серверы скрипта' (-not $left) "в реестре: $($global:regDns['{W}'])"
T '(В3) не обещает, что DNS вернётся сам: возвращать после сброса некому' (-not (Has 'DNS вернётся сам')) "$(@($global:screen -match 'вернётся сам')[0])"
Two 'Disabled'; $global:regDns['{W}']='77.88.8.8'; Invoke-FullResetSteps; T 'верно: DNS, который человек поставил сам, сброс не трогает' ($global:regDns['{W}'] -eq '77.88.8.8')
Two 'Disabled'; $b=Get-Content $F.DnsBackup -Raw|ConvertFrom-Json; foreach($x in $b.Adapters){ if($x.Alias -eq 'Wi-Fi 2'){ $x.Static='192.168.1.5,192.168.1.6' } }; W $F.DnsBackup ($b|ConvertTo-Json -Depth 5); Invoke-FullResetSteps; T '(В3) прежний ручной DNS выключенной карты возвращается' ($global:regDns['{W}'] -eq '192.168.1.5,192.168.1.6') $global:regDns['{W}']
Two 'Disabled'; Remove-Item $F.DnsBackup; Remove-Item "$($F.State)*"; Invoke-FullResetSteps; $left=@("$($global:regDns['{W}'])" -split '[ ,;]+'|?{ @($DohStandard|%{$_.Ip}) -contains $_ }).Count; T '(В3) то же, если папку data удаляли' (-not $left) "в реестре: $($global:regDns['{W}'])"
Two 'Disabled'; Restore-Dns -NoPrompt; Invoke-FullResetSteps; $left=@("$($global:regDns['{W}'])" -split '[ ,;]+'|?{ @($DohStandard|%{$_.Ip}) -contains $_ }).Count; T '(В3) то же, если перед сбросом DNS уже вернули через 4-2-1' (-not $left) "в реестре: $($global:regDns['{W}'])"
Two 'Disabled'; $eb=${function:Enable-NetAdapterBinding}; function script:Enable-NetAdapterBinding { [CmdletBinding()]param($Name,$ComponentID) if($Name -ne 'Wi-Fi 2'){ $global:v6[$Name]=$true } }; Invoke-FullResetSteps; Set-Item function:script:Enable-NetAdapterBinding $eb
T '(М8) IPv6 на карте не включился - так и сказано' (-not (Has '\[OK\] Wi-Fi 2: IPv6 снова включён')) "$(@($global:screen -match 'Wi-Fi 2.*IPv6')[0])"
Two 'Disabled'; Restore-Dns -NoPrompt; T 'верно: обычный 4-2-1 по-прежнему обещает вернуть DNS и хранит настройки' ((Has 'DNS вернётся сам') -and (Test-Path $F.DnsBackup))
$global:na=$wasNa; Set-Item function:script:Get-NetIPInterface $gi; Set-Item function:script:Set-DnsClientServerAddress $sd; Set-Item function:script:Get-DnsClientServerAddress $gd; Set-Item function:script:Get-RegValue $gr; Remove-Item function:Test-Path,function:Set-ItemProperty

S '9. Чужой vpn.cmd в папке Windows'
[void](New-Item -ItemType Directory $env:WINDIR -Force)
W $VpnCmdFile "@echo off`r`necho чужой"; T '(М9) чужой C:\Windows\vpn.cmd не проверяется и его права не меняются' (@(Get-GuardedPaths) -notcontains $VpnCmdFile)
W $VpnCmdFile $VpnCmdText; T 'верно: свой - проверяется' (@(Get-GuardedPaths) -contains $VpnCmdFile); [IO.File]::Delete($VpnCmdFile)

S '10. Обновление с 4.2 поверх'
function OldTask($exe){ $global:tasks[$TaskName]=[pscustomobject]@{TaskName=$TaskName;Actions=@([pscustomobject]@{Execute=$exe;Arguments="-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$PSCommandPath`" -Auto"});Settings=[pscustomobject]@{DisallowStartIfOnBatteries=$true;StopIfGoingOnBatteries=$false;IdleSettings=[pscustomobject]@{StopOnIdleEnd=$false}}} }
Kit; OldTask 'powershell.exe'; $global:ops=@(); Repair-Schedule; $t1=$global:tasks[$TaskName]
T 'верно: старое расписание разрешено и от батареи' (-not $t1.Settings.DisallowStartIfOnBatteries -and (Ran 'task fix'))
T '(М10) и программа в нём - полным путём, как у новых заданий' ($t1.Actions[0].Execute -eq $PsExe) $t1.Actions[0].Execute
OldTask 'powershell.exe'; $global:tasks[$TaskName].Settings.DisallowStartIfOnBatteries=$false; $global:ops=@(); Repair-Schedule; T '(М10) то же, если батарею уже исправила 4.3.2' ($global:tasks[$TaskName].Actions[0].Execute -eq $PsExe -and (Ran 'task fix'))
$global:ops=@(); $global:screen.Clear(); Repair-Schedule; T 'верно: исправленное второй раз не трогается' (-not $global:ops.Count -and -not $global:screen.Count)
foreach($x in @(@($AdapterTaskName,'-SyncAdapters'),@($TunnelTaskName,'-CheckTunnel'),@($WatchTaskName,'-WatchTunnel'))){ $o=[pscustomobject]@{Actions=@([pscustomobject]@{Execute=$PsExe.ToUpperInvariant();Arguments=(Get-OwnArgs $x[1])});Settings=[pscustomobject]@{ExecutionTimeLimit='PT5M'}}; T "верно: «$($x[0])» от 4.2 с пределом 5 минут будет создано заново, с пределом 15 - нет" (-not (Test-OwnTask $o $x[1]) -and $(
  $o.Settings.ExecutionTimeLimit='PT15M'; Test-OwnTask $o $x[1])) }

S '11. «Проверить сайт»: адрес, который человек сам вписал в исключения (2-6)'
function Fact($ip,$tun,$rule){ [pscustomobject]@{Ip=$ip;Rule=$rule;Paused=$null;InTun=$tun;Ok=$true;IsTun=$tun;Blocked=$false;Other=$false;Route=$(if($tun){'vpntools'}else{'Ethernet 4'})} }
Kit; W $F.StopExclude '5.5.5.77'; $v=Get-TargetVerdict @((Fact '5.5.5.1' $true 'r'),(Fact '5.5.5.77' $false $null)) $null -Named
T '(М11) исключённый адрес - не «сайт сменил адрес», 5-1-y его не вернёт' ($v.Text -notmatch 'сменил адрес') "$($v.Level): $($v.Text)"
$v=Get-TargetVerdict @((Fact '5.5.5.1' $true 'r'),(Fact '7.7.7.7' $false $null)) $null -Named; T 'верно: настоящий новый адрес - по-прежнему красный' ($v.Level -eq 'bad' -and $v.Text -match 'сменил адрес: 1 из 2') "$($v.Level): $($v.Text)"

S '12. Режим «только стоп-лист»: старый список для VPN'
function AgeNote { $t=$ast.FindAll({param($a) $a -is [Management.Automation.Language.FunctionDefinitionAst] -and $a.Name -eq 'Invoke-FullCheck'},$true)[0].Extent.Text; $l=@($t -split "`n"|?{ $_ -match '^\s*(\$age = |if \(\$age)' }) -join "`n"; $script:CheckNotes=[Collections.Generic.List[string]]::new(); $so=Test-StopOnly; . ([scriptblock]::Create($l)); $n="$($script:CheckNotes -join ';')"; $script:CheckNotes=$null; $n }
Kit; W $F.TunSource '[]'; W $F.StopList '[]'; (Get-Item $F.TunSource).LastWriteTime=(Get-Date).AddDays(-90); T 'верно: в обычном режиме старый список замечен' ((AgeNote) -match 'дней: 90')
Set-SettingValue 'Mode' 'stoponly'; $n=AgeNote; Set-SettingValue 'Mode' 'vpn'; T '(М12) в «только стоп-лист» его никто не обновляет - и замечания нет' (-not $n) $n

S '13. Журнал'
Kit; $global:esc=$true; $te=${function:Test-EscPressed}; function script:Test-EscPressed { $true }; $ia=${function:Invoke-Answered}; function script:Invoke-Answered($In){ $true }; Invoke-Plan @('3','6-secret.example-y') ''; Set-Item function:script:Test-EscPressed $te; Set-Item function:script:Invoke-Answered $ia
T '(М13) очередь остановили клавишей Esc: сайт из неё не попал в журнал' (-not (LogHas 'secret\.example'))
T 'верно: на экране он есть' (Has 'secret\.example')

S '14. Функции, которые раньше тесты не запускали'
# 7-8
Load 'Restore-PreviousLists'
Kit; W $F.TunSource 'новый-vpn'; W "$($F.TunSource).bak" 'старый-vpn'; W $F.StopList 'новый-стоп'; W "$($F.StopList).bak" 'старый-стоп'; $global:calls=@(); $ut=${function:Update-TunnelList}; $us=${function:Update-StopRules}; function script:Update-TunnelList([switch]$NoPrompt){ $global:calls+="tun $NoPrompt" }; function script:Update-StopRules { $global:calls+='stop' }
Line '' '' 'y'; Restore-PreviousLists; T 'верно: 7-8 меняет местами оба списка и применяет' ([IO.File]::ReadAllText($F.TunSource) -eq 'старый-vpn' -and [IO.File]::ReadAllText("$($F.TunSource).bak") -eq 'новый-vpn' -and [IO.File]::ReadAllText($F.StopList) -eq 'старый-стоп' -and [IO.File]::ReadAllText("$($F.StopList).bak") -eq 'новый-стоп' -and "$($global:calls)" -eq 'tun True stop')
Line '' '' 'y'; Restore-PreviousLists; T 'верно: второй раз - обратно, лишних файлов нет' ([IO.File]::ReadAllText($F.TunSource) -eq 'новый-vpn' -and -not @(Get-ChildItem $DataDir -Filter '*.swap').Count)
Ask 'n'; $script:PreAnswer=''; $global:calls=@(); Restore-PreviousLists; T 'верно: «нет» - ничего не изменилось' ([IO.File]::ReadAllText($F.TunSource) -eq 'новый-vpn' -and -not $global:calls.Count)
Kit; W $F.TunSource 'a'; $global:screen.Clear(); Restore-PreviousLists; T 'верно: прошлых списков нет - так и сказано, без вопроса' (Has 'Возвращать нечего')
Set-SettingValue 'Mode' 'stoponly'; W "$($F.TunSource).bak" 'b'; W "$($F.StopList).bak" 'старый-стоп'; W $F.StopList 'новый-стоп'; $global:calls=@(); Line '' '' 'y'; Restore-PreviousLists; Set-SettingValue 'Mode' 'vpn'; T 'верно: в «только стоп-лист» список для VPN не трогается' ([IO.File]::ReadAllText($F.TunSource) -eq 'a' -and [IO.File]::ReadAllText($F.StopList) -eq 'старый-стоп' -and "$($global:calls)" -eq 'stop')
Set-Item function:script:Update-TunnelList $ut; Set-Item function:script:Update-StopRules $us
# запасной DNS для адреса сервера
Load 'Get-FallbackDnsServers','Invoke-RawDnsA'; $ra=${function:Resolve-A}; $re=${function:Resolve-EndpointAll}; Load 'Resolve-EndpointAll'
$nr=${function:Get-NetRoute}; function script:Get-NetRoute { [CmdletBinding()]param($DestinationPrefix,$InterfaceAlias,$AddressFamily) @([pscustomobject]@{NextHop='192.168.1.1';InterfaceAlias='Ethernet 4'},[pscustomobject]@{NextHop='10.8.0.1';InterfaceAlias=$TunnelName},[pscustomobject]@{NextHop='0.0.0.0';InterfaceAlias='ppp'}) }
Kit; W $F.DnsBackup '{"Adapters":[{"Alias":"Ethernet 4","Servers":["192.0.2.53","9.9.9.9"]},{"Alias":"Wi-Fi","Servers":["192.0.2.54","fe80::1"]}]}'
T 'верно: запасной DNS - прежние серверы и роутер, без DoH-серверов, туннеля и IPv6' ((@(Get-FallbackDnsServers) -join ' ') -eq '192.0.2.53 192.0.2.54 192.168.1.1') "$(@(Get-FallbackDnsServers) -join ' ')"
W $F.DnsBackup '{обрыв'; T 'верно: копия настроек испорчена - остаётся роутер' ((@(Get-FallbackDnsServers) -join ' ') -eq '192.168.1.1')
Remove-Item $F.DnsBackup; Set-Dns53Rules; $global:mid=''; $global:asked=@(); function script:Resolve-A($n,$s){ if($s){ $global:asked+="A $s" }; @() }; $gd=${function:Get-RawDnsAnswer}; function script:Get-RawDnsAnswer($n,$s,$f){ $global:asked+=$s; $global:mid=Get-Dns53State; [pscustomobject]@{Answered=$true;Rcode=0;Ips=@('0.0.0.0','198.51.100.10')} }
$ip=@(Resolve-EndpointAll 'vpn.srv.example'); T 'верно: порт 53 открыт только на время запроса и закрыт снова, 0.0.0.0 не принят' (($ip -join ' ') -eq '198.51.100.10' -and $global:mid -eq 'ОТКРЫТ' -and (Get-Dns53State) -eq 'закрыт') "$($ip -join ' ') | $($global:mid) | $(Get-Dns53State)"
function script:Get-RawDnsAnswer($n,$s,$f){ throw 'сеть пропала' }; try { [void](Resolve-EndpointAll 'vpn.srv.example') } catch { }; T 'верно: и после ошибки порт 53 закрыт' ((Get-Dns53State) -eq 'закрыт')
T 'верно: адрес цифрами не спрашивается' ((@(Resolve-EndpointAll '198.51.100.9') -join '') -eq '198.51.100.9')
Set-Item function:script:Get-RawDnsAnswer $gd; Set-Item function:script:Resolve-A $ra; Set-Item function:script:Resolve-EndpointAll $re; Set-Item function:script:Get-NetRoute $nr
# зашифрованный список: сама расшифровка Windows (DPAPI) в Linux недоступна, вместо неё - обратимая замена
Add-Type -TypeDefinition 'public static class FakeDpapi { public static byte[] Flip(byte[] b, object e, object s){ var r=new byte[b.Length]; for(int i=0;i<b.Length;i++) r[i]=(byte)(b[i]^0x5A); return r; } }' -ErrorAction SilentlyContinue
foreach($n in 'Protect-Text','Unprotect-Text'){ $x=$ast.FindAll({param($a) $a -is [Management.Automation.Language.FunctionDefinitionAst] -and $a.Name -eq $n},$true)[0].Extent.Text -replace 'Add-Type -AssemblyName System.Security','' -replace '\[Security\.Cryptography\.ProtectedData\]::(Unprotect|Protect)','[FakeDpapi]::Flip' -replace '\[Security\.Cryptography\.DataProtectionScope\]::CurrentUser','$null'; . ([scriptblock]::Create(($x -replace '^function ','function script:'))) }
Load 'Get-SecretDomains','Save-SecretDomains'
Kit; $r=Get-SecretDomains; T 'верно: зашифрованного списка нет - пусто, и это не ошибка' (-not $r.Broken -and -not @($r.Stop).Count -and -not @($r.Tunnel).Count)
Save-SecretDomains ([pscustomobject]@{Tunnel=@('один.рф');Stop=@('two.example','three.example')}); $r=Get-SecretDomains; T 'верно: записано и прочитано без потерь, кириллица цела, в файле имён не видно' ($r.Tunnel[0] -eq 'один.рф' -and @($r.Tunnel).Count -eq 1 -and ($r.Stop -join ' ') -eq 'two.example three.example' -and [Text.Encoding]::UTF8.GetString([IO.File]::ReadAllBytes($F.Secret)) -notmatch 'example')
[IO.File]::WriteAllBytes($F.Secret,[byte[]](1,2,3)); $script:SecretLogged=$false; $r=Get-SecretDomains; T 'верно: файл не расшифровывается - «не читается», а не «пустой»' $r.Broken
W $F.StopIps '5.5.5.5'; [void](Install-StopRules); $n0=@($global:fw|?{$_.Group -eq $StopGroup}).Count; Remove-Item $F.Secret; [void](Install-StopRules); $n1=@($global:fw|?{$_.Group -eq $StopGroup}); [IO.File]::WriteAllBytes($F.Secret,[byte[]](1,2,3)); W $F.StopIps ''; $x=Install-StopRules; T 'верно: и прежние правила тогда остаются' (-not $x -and @($global:fw|?{$_.Group -eq $StopGroup}).Count -eq $n1.Count -and $n1.Count); Remove-Item $F.Secret
function script:Get-SecretDomains { [pscustomobject]@{Tunnel=@();Stop=@();Broken=$false} }
# мастер: шаг «Стоп-лист»
Load 'Invoke-WizardStopList'; $ru=${function:Read-UrlSetting}; $global:opened=@(); $of=${function:Open-UserFile}; function script:Open-UserFile($p){ $global:opened+=(Split-Path $p -Leaf) }; $st=${function:Sync-TunnelWithStop}; $global:synced=0; function script:Sync-TunnelWithStop { $global:synced++ }
Kit; Web; function script:Read-UrlSetting($f){ W $f $ipUrl; $ipUrl }; Ask 'y','y',''; Invoke-WizardStopList 10 12; T 'верно: мастер: ссылка скачана, файлы открыты, правила стоят, туннель сверен, шаг записан' ((Test-Path $F.StopList) -and "$($global:opened)" -eq 'stop-domains.txt stop-ips.txt' -and @(Get-GroupRules $StopGroup).Count -and $global:synced -eq 1 -and (Get-State).WizardStep -eq 10)
Kit; Ask 'n','n'; $global:synced=0; Invoke-WizardStopList 10 12; T 'верно: на всё ответили «нет» - правил нет, ошибки нет' (-not @(Get-GroupRules $StopGroup).Count -and -not (Has '\[X\]'))
Set-Item function:script:Read-UrlSetting $ru; Set-Item function:script:Open-UserFile $of; Set-Item function:script:Sync-TunnelWithStop $st
# выбор карты с выходом в интернет: настоящие карты этого компьютера
Load 'Get-GatewayAdapters','Get-ProbeTarget'; $gw=@(Get-GatewayAdapters); $all=@([Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces()|%{$_.Name})
T 'верно: карты со шлюзом - только из настоящих, без петли' (-not @($gw|?{ $all -notcontains $_.Name -or $_.Name -eq 'lo' }).Count) "$($gw.Name -join ',')"
$gp=${function:Get-PhysicalAdapters}; function script:Get-PhysicalAdapters { @($gw|%{$_.Name}) }; $p=Get-ProbeTarget; T 'верно: роутер для проверки брандмауэра - у защищаемой карты' ((-not $gw.Count -and -not $p) -or ($p.Alias -eq $gw[0].Name -and $p.Ip -match '^\d+(\.\d+){3}$')) "$($p.Alias) $($p.Ip)"
function script:Get-PhysicalAdapters { @('нет такой') }; T 'верно: у незащищаемой карты роутер не берётся' (-not (Get-ProbeTarget)); Set-Item function:script:Get-PhysicalAdapters $gp
Load 'Test-V6In'; T 'верно: IPv6-адрес в подсети' ((Test-V6In '2a00:1::5' '2a00:1::/32') -and -not (Test-V6In '2a01:1::5' '2a00:1::/32') -and (Test-V6In '2a00:1:8000::1' '2a00:1:8000::/33') -and -not (Test-V6In '2a00:1:7fff::1' '2a00:1:8000::/33'))
