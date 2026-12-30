# Версия 4.3.4 (30.12.2026): права на свои списки, возврат VPN после прерванного применения. На 4.3.3 часть проверок не проходит.
# Проверки со словом «верно» проходят и на 4.3.3: они следят, чтобы правка не сломала остальное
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

S '1. Свои списки меняет только администратор'
$rights=@('stop-exclude.txt','stop-domains.txt','stop-ips.txt','my-domains.txt','my-ips.txt')
foreach($d in $ast.FindAll({param($a) $a -is [Management.Automation.Language.FunctionDefinitionAst] -and $a.Name -in 'Initialize-Dirs','Repair-ImportDir','Test-FolderSafe'},$true)){ . ([scriptblock]::Create(($d.Extent.Text.Replace('[Security.Principal.WindowsIdentity]::GetCurrent().User.Value',"'S-1-5-21-1'") -replace '^function ','function script:'))) }
$script:canWrite=@{}; $script:owner=@{}; $global:ic=@(); $global:icFail=$false
function MkRef($sid){ $o=[pscustomobject]@{Value=$sid}; $o|Add-Member ScriptMethod Translate { param($t) $this }; $o|Add-Member ScriptMethod ToString { $this.Value } -Force; $o }
function Ace($sid,$r){ [pscustomobject]@{AccessControlType='Allow';FileSystemRights=$r;IdentityReference=(MkRef $sid)} }
# права «как в Program Files»: пользователи только читают; кому дали запись - тот в $canWrite
function script:Get-Acl { param($LiteralPath) $n=Split-Path $LiteralPath -Leaf; $a=[pscustomobject]@{Owner=$(if($script:owner[$n]){$script:owner[$n]}else{'S-1-5-32-544'});Access=@((Ace 'S-1-5-18' 0x1F01FF),(Ace 'S-1-5-32-544' 0x1F01FF),(Ace 'S-1-5-32-545' 0x1200A9))}
  if($script:canWrite[$n]){ $a.Access+=Ace 'S-1-5-21-1' 0x1301BF }; $a|Add-Member ScriptMethod GetOwner { param($t) [pscustomobject]@{Value=$this.Owner} }; $a }
function icacls.exe { $global:ic+=$args -join ' '; if($global:icFail){return}; $n=Split-Path $args[0] -Leaf
  if($args -contains '/grant' -and "$args" -match 'S-1-5-21-1:M'){ $script:canWrite[$n]=$true }; if($args -contains '/reset'){ $script:canWrite.Remove($n) }; if($args -contains '/setowner'){ $script:owner.Remove($n) } }
function Writable { @($rights+'dns-servers.txt','data'|?{ $script:canWrite[$_] -or $script:owner[$_] }) }
Kit; Remove-Item "$DataDir/*.txt" -ErrorAction SilentlyContinue; Initialize-Dirs
T 'новая установка: ни один свой список пользователь изменить не может' (-not @(Writable).Count -and -not @($rights|?{ -not (Test-Path (Join-Path $DataDir $_)) }).Count) "может: $(@(Writable) -join ', ')"
$global:screen.Clear(); $global:ic=@(); Initialize-Dirs; T 'обычный запуск: права не трогаются, лишних строк нет' (-not @($global:ic|?{$_ -notlike "$SecureDir*"}).Count -and -not $global:screen.Count) ($global:ic -join ' | ')
foreach($n in $rights+'dns-servers.txt'){ if(-not (Test-Path (Join-Path $DataDir $n))){ W (Join-Path $DataDir $n) '' }; $script:canWrite[$n]=$true }
$global:screen.Clear(); Initialize-Dirs; T 'обновление с прошлой версии: права на запись забраны у всех шести файлов' (-not @(Writable).Count) "осталось: $(@(Writable) -join ', ')"
T 'и об этом одна понятная строка' (@($global:screen -match 'может изменить только администратор').Count -eq 1) (Scr)
$script:owner['stop-exclude.txt']='S-1-5-21-1'; Initialize-Dirs; T 'владелец-пользователь тоже исправляется: он может вернуть себе права' (-not @(Writable).Count)
$script:canWrite['data']=$true; Initialize-Dirs; T 'и папка data: иначе файл можно подменить целиком' (-not @(Writable).Count)
$script:canWrite['stop-ips.txt']=$true; $global:icFail=$true; $global:screen.Clear(); Initialize-Dirs; $global:icFail=$false; T 'права не исправились - неправды на экране нет' (-not (Has 'только администратор'))
$script:canWrite.Clear(); Remove-Item $F.DnsServers -ErrorAction SilentlyContinue; Save-DnsFile; T 'файл DNS-серверов создаётся тоже без прав для пользователя' ((Test-Path $F.DnsServers) -and -not @(Writable).Count)
T 'содержимое файла исключений при этом не меняется' $(W $F.StopExclude "1.2.3.4`n"; $script:canWrite['stop-exclude.txt']=$true; Initialize-Dirs; [IO.File]::ReadAllText($F.StopExclude) -ceq "1.2.3.4`n")

S '2. Чем открываются файлы'
Load 'Open-UserFile'
Kit; W $F.StopExclude ''; $global:sp=@(); Ask ''; Edit-UserFile $F.StopExclude; T '2-6: Блокнот с правами VPN-tools' ("$($global:sp)" -match 'notepad\.exe' -and "$($global:sp)" -notmatch 'explorer') "$($global:sp)"
Kit; W $F.StopDomains ''; $global:sp=@(); $script:PreChoice='2'; Ask ''; Edit-ListFile; T '2-5: Блокнот с правами VPN-tools' ("$($global:sp)" -match 'notepad\.exe.*stop-domains') "$($global:sp)"
Kit; Save-DnsFile; $global:sp=@(); Ask '0'; Edit-DnsServers; T '4-3: Блокнот с правами VPN-tools' ("$($global:sp)" -match 'notepad\.exe') "$($global:sp)"
W $LogFile 'x'; $global:sp=@(); Open-UserFile $LogFile; T 'верно: журнал и инструкция открываются без прав администратора' ("$($global:sp)" -match 'explorer\.exe' -and "$($global:sp)" -notmatch 'notepad') "$($global:sp)"
$txt=[IO.File]::ReadAllText($Src); $calls=@([regex]::Matches($txt,'(?m)Open-UserFile \$(F\.\w+|Path)\b(?! -Edit)')|%{$_.Value}); T 'в скрипте не осталось списков, которые открываются без прав' (-not $calls.Count) ($calls -join ', ')
$global:screen.Clear(); Show-Help 'sites'; T 'справка (H) объясняет, зачем права администратора' ((Has 'с правами администратора') -and (Has 'сняла бы защиту'))
$rd=[IO.File]::ReadAllText((Join-Path (Split-Path $Src) 'README.md')); T 'README объясняет то же' ($rd -match 'Почему свои списки открываются только с правами администратора')

S '3. Применение списков прервали посередине'
function Build434($ip='198.51.100.10'){ [pscustomobject]@{Text=(Conf 'KEYa=' 'PUBa=' "${ip}:443");Count=1;Sig='s';NoVpn=$false;EndpointIp=$ip;EndpointIps=@($ip);EndpointHost='vpn.srv.example'} }
function Cut([scriptblock]$b){ $real=${function:Start-TunnelSvc}; function script:Start-TunnelSvc { throw 'окно закрыли' }; try { & $b } catch { } finally { Set-Item function:script:Start-TunnelSvc $real } }
Kit; Cut { [void](Start-AndTestTunnel 5) }
T 'VPN выключен, но записано, что его надо вернуть' (-not (On) -and (Get-PauseEnd 'VpnPause')) "срок: $((Get-State).VpnPause)"
T 'срок - 5-6 минут: сначала страховка откроет интернет' ((Mins 'VpnPause') -in 5,6) (Mins 'VpnPause')
if(Get-PauseEnd 'VpnPause'){ Set-StateValue 'VpnPause' (Past 1) }; Resume-Pauses; T '«Присмотр» возвращает VPN сам, срок стёрт' ((On) -and -not (Get-PauseEnd 'VpnPause'))
Kit; Cut { [void](Invoke-TunnelApply (Build434)) }; $p=Get-PauseEnd 'VpnPause'; if($p){ Set-StateValue 'VpnPause' (Past 1) }; Resume-Pauses; T 'то же при полном применении (2-9, 5-1): VPN возвращается, блокировки нет' ($p -and (On) -and -not (Test-LockdownActive))
Kit; $global:epDns['vpn.srv.example']=@('198.51.100.20'); $global:upIps=@('198.51.100.20'); Cut { [void](Connect-OtherIp $null 5) }; $p=Get-PauseEnd 'VpnPause'; if($p){ Set-StateValue 'VpnPause' (Past 1) }; Resume-Pauses; T 'то же при смене адреса сервера (присмотр, 7-10-y)' ($p -and (On))
Kit; $r=Invoke-TunnelApply (Build434); T 'верно: удачное применение срока не оставляет' ($r -eq 'ok' -and (On) -and -not (Get-PauseEnd 'VpnPause')) "$r"
Kit; $r=Set-VpnState 'restart'; T 'верно: и удачный restart тоже' ($r -eq 0 -and (On) -and -not (Get-PauseEnd 'VpnPause'))
Kit; [void](Set-VpnState 'off'); T 'верно: после обычного «off» VPN сам не включится' (-not (On) -and -not (Get-PauseEnd 'VpnPause'))
Kit; [void](Set-VpnState 'off' 10); $w=(Get-State).VpnPause; $rs=${function:Start-Tunnel}; $ti=if($ast.Find({param($a) $a -is [Management.Automation.Language.FunctionDefinitionAst] -and $a.Name -eq 'Start-TunnelNow'},$true)){'Start-TunnelNow'}else{'Start-Tunnel'}; $keep=(Get-Item "function:$ti").ScriptBlock; Set-Item "function:script:$ti" { $false }; $r=Set-VpnState 'on'; Set-Item "function:script:$ti" $keep
T 'верно: «off 10», потом неудачный «on» - прежний срок остаётся' ($r -eq 1 -and (Get-State).VpnPause -eq $w) "$r, $((Get-State).VpnPause)"
Kit; Set-Item "function:script:$ti" { $false }; $r=Set-VpnState 'restart'; Set-Item "function:script:$ti" $keep; T 'верно: неудачный запуск без паузы срока не оставляет' ($r -eq 1 -and -not (Get-PauseEnd 'VpnPause'))
Kit; [void](Set-VpnState 'off' 10); $r=Set-VpnState 'on'; T 'верно: «off 10», потом «on» - срок и задание убраны' ($r -eq 0 -and (On) -and -not (Get-PauseEnd 'VpnPause') -and -not $global:tasks[$PauseTaskName])

S '4. Сообщение про автообновление'
Kit; $global:tasks[$TaskName]=[pscustomobject]@{Actions=@([pscustomobject]@{Execute='powershell.exe';Arguments='x'});Settings=[pscustomobject]@{DisallowStartIfOnBatteries=$false;StopIfGoingOnBatteries=$false;IdleSettings=[pscustomobject]@{StopOnIdleEnd=$false}}}
$global:screen.Clear(); Repair-Schedule; T 'исправлен только путь к программе - про батарею ни слова' ((Has 'автообновления исправлено') -and -not (Has 'батаре')) (Scr)
