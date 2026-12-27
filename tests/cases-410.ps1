# Версия 4.1: без старых номеров, файл hosts, имя ПК, замена молчащих сайтов, защита внутри WSL, обрывы, опрос DNS одной пачкой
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


S '1. Старые номера убраны'
Try-T 'слова old больше нет' { (Split-MenuInput 'old' '').Kind -eq 'none' -and (Split-MenuInput '2-щдв' '2').Kind -ne 'word' }
Try-T 'старый номер - просто «нет такого пункта»' { (Split-MenuInput '8-4' '').Why -notmatch '4\.0|old' -and (Split-MenuInput '9-1' '').Why -eq 'нет такого пункта' }
Try-T 'справка и запуск про старые номера не говорят' { Show-Help 'main'; -not (Has 'старые номера') -and [IO.File]::ReadAllText($Src) -notmatch 'Show-NewMenuOnce|OldNumbers' }
Try-T 'пункты 8, 4-10 и 7-10 набираются из любого раздела' { (Split-MenuInput '8' '4').Id -eq '0-8' -and (Split-MenuInput '7-10' '').Id -eq '7-10' -and (Split-MenuInput '7-1-y' '').Id -eq '7-1' }
Try-T '4-10-y: ответ в строке; без WSL пункта нет' { $script:g=''; function script:Get-GuestText { $script:g }; $a=(Split-MenuInput '4-10-y' '').Why; $script:g='WSL'; $b=Split-MenuInput '4-10-y' ''; $a -match 'нет WSL' -and $b.Id -eq '4-10' -and $b.Answer -eq 'y' }
Try-T 'у каждого пункта есть пояснение не длиннее трёх строк' { $bad=@(); foreach($k in $Submenus.Keys){ foreach($i in $Submenus[$k].Items){ $n=@($ItemNotes["$k-$($i[0])"]|?{$_}).Count; if($n -lt 1 -or $n -gt 3){$bad+="$k-$($i[0])"} } }; $n=@($ItemNotes['0-8']).Count; -not $bad.Count -and $n -ge 1 -and $n -le 3 }

S '2. Имя ПК'
Try-T 'в первой строке - в самом конце' { [IO.File]::ReadAllText($Src) -match 'остальные - напрямую\. ПК: \$PcName"' }
Try-T 'в отчёте «Проверить всё» - первой строкой' { Up; $PcName='TESTPC'; try { Invoke-FullCheck } catch {}; "$($global:screen[0])" -match 'ПК: TESTPC, VPN-tools \d' }

S '3. Файл hosts'
$F.HostsBak=Join-Path $DataDir 'hosts.bak'; $HostsFile="$dir/hosts"
Try-T 'записи считаются по именам, комментарии и пустые строки нет' { W $HostsFile "# c`n127.0.0.1 localhost`n`n192.168.1.10  nas.example.com files.example.com # два`n::1 localhost`n"; $r=Read-HostsFile $HostsFile; $r.Rows.Count -eq 4 -and -not $r.Bad.Count }
Try-T 'адрес без имени, имя вместо адреса, ссылка - назван номер строки' { W $HostsFile "192.168.1.10`nnas.example.com 192.168.1.10`n192.168.1.10 https://nas.example.com`n"; $b=(Read-HostsFile $HostsFile).Bad; $b.Count -eq 3 -and $b[0] -match 'строка 1: адрес без имени' -and $b[1] -match 'строка 2' -and $b[2] -match 'строка 3.*https' }
Try-T 'одно имя на двух адресах - ошибка; IPv4 и IPv6 рядом - нет' { W $HostsFile "192.168.1.10 nas.example.com`n192.168.1.11 NAS.example.com`nfd00::1 nas.example.com`n"; $b=(Read-HostsFile $HostsFile).Bad; $b.Count -eq 1 -and $b[0] -match 'строка 2.*в строке 1' }
Try-T 'UTF-16 - сказано, что Windows файл не прочитает' { [IO.File]::WriteAllText($HostsFile,"192.168.1.10 nas.example.com",[Text.Encoding]::Unicode); (Read-HostsFile $HostsFile).Bad[0] -match 'UTF-16' }
$global:started=$null; function Start-Process { param($FilePath,$ArgumentList,$Verb) $global:started="$FilePath $ArgumentList $Verb"; if($global:edit){& $global:edit} }
$global:flush=0; function Clear-DnsClientCache { $global:flush++ }
Try-T 'правка: Блокнот, прежний файл в hosts.bak, кэш сброшен, видно сколько' { Up; W $HostsFile "192.168.1.10 a.example`n"; $global:flush=0; $global:edit={ W $HostsFile "192.168.1.10 a.example`n192.168.1.11 b.example`n" }; Ask ''; Edit-HostsFile; $global:edit=$null; $global:started -match 'notepad\.exe "' -and $global:started -notmatch 'RunAs' -and [IO.File]::ReadAllText($F.HostsBak) -eq "192.168.1.10 a.example`n" -and $global:flush -eq 1 -and (Has 'было 1, стало 2 \(\+1 / -0\)') }
Try-T 'ничего не меняли - копия и кэш не трогаются' { Up; W $HostsFile "192.168.1.10 a.example`n"; $global:flush=0; Ask ''; Edit-HostsFile; -not (Test-Path $F.HostsBak) -and $global:flush -eq 0 -and (Has 'не изменился, записей: 1') }
Try-T 'ошибка в строке - предупреждение сразу после правки' { Up; W $HostsFile "192.168.1.10 a.example`n"; $global:edit={ W $HostsFile "192.168.1.10`n" }; Ask ''; Edit-HostsFile; $global:edit=$null; Has 'hosts: строка 1: адрес без имени' }
Try-T 'файла нет - создаётся' { Up; Remove-Item $HostsFile; Ask ''; Edit-HostsFile; (Test-Path $HostsFile) -and (Has 'создаю пустой') }
function Clear-DnsClientCache {}

S '4. Опрос DNS одной пачкой'
Load 'Resolve-OwnDomains','Resolve-A'
$srvCode={ param($ip,$port,$mode,$state)
  $u=New-Object Net.Sockets.UdpClient (New-Object Net.IPEndPoint ([Net.IPAddress]::Parse($ip)),$port); $u.Client.ReceiveTimeout=300; $seen=@{}
  $state.ready++
  while(-not $state.stop){ try{ $ep=New-Object Net.IPEndPoint ([Net.IPAddress]::Any),0; $q=$u.Receive([ref]$ep) }catch{continue}
    $state["n$ip"]++
    if($mode -eq 'mute'){continue}
    $p=12; $name=@(); while($q[$p]){ $name+=[Text.Encoding]::ASCII.GetString($q,$p+1,$q[$p]); $p+=$q[$p]+1 }; $name=$name -join '.'
    if($mode -eq 'lossy' -and -not $seen[$name]){ $seen[$name]=1; continue }
    if($mode -eq 'slow'){ Start-Sleep -Milliseconds 40 }
    $num=0; [void][int]::TryParse(($name -replace '\D'),[ref]$num); $last=[byte]([int]($ip.Split('.')[3]))
    $a=New-Object Collections.Generic.List[byte]; $a.AddRange([byte[]]($q[0],$q[1],0x81,0x80,0,1,0,1,0,0,0,0)); $a.AddRange([byte[]]$q[12..($q.Length-1)]); $a.AddRange([byte[]](0xC0,12,0,1,0,1,0,0,0,60,0,4,5,6,$last,[byte]($num%250)))
    if($mode -eq 'spoof'){ $a[0]=$a[0] -bxor 0xFF }
    [void]$u.Send($a.ToArray(),$a.Count,$ep) }
  $u.Close() }
$global:dnsJobs=@(); $DP=5353
function Dns([hashtable]$who){ $global:st=[hashtable]::Synchronized(@{stop=$false;ready=0}); $global:dnsJobs=@(foreach($ip in $who.Keys){ $global:st["n$ip"]=0; $ps=[powershell]::Create(); [void]$ps.AddScript($srvCode).AddArgument($ip).AddArgument($DP).AddArgument($who[$ip]).AddArgument($global:st); [void]$ps.BeginInvoke(); $ps }); $w=[Diagnostics.Stopwatch]::StartNew(); while($global:st.ready -lt $who.Count -and $w.Elapsed.TotalSeconds -lt 10){[Threading.Thread]::Sleep(20)} }
function DnsStop { $global:st.stop=$true; [Threading.Thread]::Sleep(400); $global:dnsJobs|%{$_.Dispose()} }
$names32=@(1..32|%{"site$_.example"})
Try-T '32 сайта у трёх медленных DNS - вместе, а не по очереди' { Dns @{'127.0.0.2'='slow';'127.0.0.3'='slow';'127.0.0.4'='slow'}; $w=[Diagnostics.Stopwatch]::StartNew(); $r=Invoke-RawDnsBatch $names32 '127.0.0.2','127.0.0.3','127.0.0.4' '127.0.0.1' -Port $DP; $s=$w.Elapsed.TotalSeconds; DnsStop; $s -lt 3 -and $r.Ips.Count -eq 32 -and (($r.Ips['site7.example']|Sort-Object) -join ',') -eq '5.6.2.7,5.6.3.7,5.6.4.7' -and -not $r.Silent.Count }
Try-T 'один DNS молчит: ответы остальных есть, он назван, ждать недолго' { Dns @{'127.0.0.2'='ok';'127.0.0.3'='mute'}; $w=[Diagnostics.Stopwatch]::StartNew(); $r=Invoke-RawDnsBatch $names32 '127.0.0.2','127.0.0.3' '127.0.0.1' -Port $DP; $s=$w.Elapsed.TotalSeconds; DnsStop; $s -lt 5 -and $r.Ips.Count -eq 32 -and "$($r.Silent)" -eq '127.0.0.3' }
Try-T 'молчун во второй пачке больше не спрашивается' { Dns @{'127.0.0.2'='ok';'127.0.0.3'='mute'}; $r=Invoke-RawDnsBatch $names32 '127.0.0.2','127.0.0.3' '127.0.0.1' -Port $DP -Pack 8 -WaitMs 400; $n=$global:st['n127.0.0.3']; DnsStop; $n -eq 16 -and $r.Ips.Count -eq 32 }
Try-T 'первый ответ потерялся - хватает повтора' { Dns @{'127.0.0.2'='lossy'}; $r=Invoke-RawDnsBatch $names32 '127.0.0.2' '127.0.0.1' -Port $DP -WaitMs 700; DnsStop; $r.Ips.Count -eq 32 -and -not $r.Silent.Count }
Try-T 'чужой ответ (не тот номер запроса) не принимается' { Dns @{'127.0.0.2'='spoof'}; $r=Invoke-RawDnsBatch 'a1.example' '127.0.0.2' '127.0.0.1' -Port $DP -WaitMs 300; DnsStop; -not $r.Ips.Count }
Try-T 'адреса ПК в туннеле нет и маршрут не в туннель - запрос не отправляется' { Dns @{'127.0.0.2'='ok'}; $ra=${function:Get-RouteAlias}; function script:Get-RouteAlias { 'Ethernet 4' }; $r=Invoke-RawDnsBatch 'a1.example' '127.0.0.2' '' -Port $DP; Set-Item function:script:Get-RouteAlias $ra; $n=$global:st['n127.0.0.2']; DnsStop; $n -eq 0 -and -not $r.Ips.Count }
Try-T 'туннель пропал: запрос с его адреса не уходит, ошибки нет' { $r=Invoke-RawDnsBatch 'a1.example','a2.example' '127.0.0.2' '203.0.113.77' -Port $DP; -not $r.Ips.Count }
Try-T 'счётчик доходит до числа сайтов' { Dns @{'127.0.0.2'='ok';'127.0.0.3'='ok'}; $global:cnt=@(); [void](Invoke-RawDnsBatch $names32 '127.0.0.2','127.0.0.3' '127.0.0.1' { param($k) $global:cnt+=$k } -Port $DP); DnsStop; $global:cnt[-1] -eq 32 -and $global:cnt[0] -lt 32 }
Try-T 'на экране «узнаю адреса: N из 32», адреса из туннельных DNS' { Dns @{'127.0.0.2'='ok';'127.0.0.3'='mute'}; $global:cnt=@(); function script:Show-Count($t){ $global:cnt+=$t }; function script:Get-TunnelAddress{'127.0.0.1'}; $script:DnsPort=$DP; $r=Resolve-Many $names32 @([pscustomobject]@{Name='A';Ip='127.0.0.2'},[pscustomobject]@{Name='B';Ip='127.0.0.3'}); $script:DnsPort=53; DnsStop; @($global:cnt -match 'узнаю адреса: \d+ из 32').Count -gt 5 -and $global:cnt[-1] -eq '' -and "$($r.Silent)" -eq 'B' -and "$($r.Ips['site9.example'])" -eq '5.6.2.9' }
Try-T 'системный DNS добавляет свои адреса, частные отбрасываются' { $ra=${function:Resolve-A}; function script:Start-SystemLookup { @() }; function script:Resolve-A($n){ '7.7.7.7','192.168.1.5' }; $r=Resolve-Many @('a.example') @() -UseSystem; Set-Item function:script:Resolve-A $ra; "$($r.Ips['a.example'])" -eq '7.7.7.7' }
function Get-TunnelResolvers { [pscustomobject]@{Name='Quad9';Ip='9.9.9.9'},[pscustomobject]@{Name='AdGuard';Ip='94.140.14.140'} }; function Test-SystemDnsAllowed{$false}
Try-T 'свои сайты: одно обращение на весь список, сказано, сколько заняло и кто молчал' { Up; Clear-DnsMemo; $global:cacheText=$null; $global:calls=0; function script:Resolve-Many($n,$t,[switch]$UseSystem){ $global:calls++; $h=@{}; foreach($x in $n){$h[$x]=@('1.1.1.10')}; [pscustomobject]@{Ips=$h;Silent=@('AdGuard')} }; $r=Resolve-OwnDomains @('a.example','b.example') @('tajna.example') 'Свои домены'; $global:calls -eq 1 -and $r.Ok -eq 2 -and (Has 'опрос DNS занял \d+ с\. Не ответили ни разу: AdGuard - хватило остальных') -and -not (Has 'tajna') }
Try-T 'второй раз за то же действие DNS не спрашивается' { $global:calls=0; [void](Resolve-OwnDomains @('a.example') @() 'x'); $global:calls -eq 0 -and -not (Has 'опрос DNS занял') }
Try-T 'маршруты читаются один раз на все DNS' { Load 'Get-TunnelResolvers','Get-RouteAlias'; $global:nr=0; $rr=${function:Get-NetRoute}; function script:Test-TunnelAlive{$true}; function script:Get-NetRoute { [CmdletBinding()]param($AddressFamily,$DestinationPrefix,$InterfaceAlias) $global:nr++; [pscustomobject]@{InterfaceAlias='vpntools';RouteMetric=0;InterfaceMetric=5;DestinationPrefix='0.0.0.0/0'} }; $n=@(Get-TunnelResolvers).Count; Set-Item function:script:Get-NetRoute $rr; $n -eq 5 -and $global:nr -eq 1 }
function Test-TunnelAlive { $ip=((RunKey) -split '@')[1] -replace ':\d+$'; $global:svc -eq 'Running' -and $global:upIps -contains $ip }

S '5. Проверка сайтов: замена молчащих'
function Show-TargetHttps($n){}
$global:names=@{}; function Resolve-A($n,$s){ if((Test-StopName $n) -and -not (Test-TunnelAlive)){return @()}; if($global:names.Contains($n)){return @($global:names[$n])}; if($n -in 'example.net','example.org'){return @('203.0.113.9')}; @() }
function Resolve-DnsName { [CmdletBinding()]param($Name,$Type,[switch]$DnsOnly) foreach($x in @($global:names[$Name]|?{$_})){[pscustomobject]@{Type='A';IPAddress=$x}} }
$global:rawDead=''; function Get-RawDnsAnswer($n,$s,$f){ if($s -eq $global:rawDead){[pscustomobject]@{Answered=$false;Rcode=0;Ips=@()}}else{[pscustomobject]@{Answered=$true;Rcode=0;Ips=@($global:names[$n]|?{$_})}} }
function Get-TunnelResolvers { if(Test-TunnelAlive){ $Resolvers } }
function Test-Tcp($ip,$p,$ms){ if($global:tcpDead -contains $ip){$script:TcpError='';return $false}; $r=@($global:fw|?{$_.Group -eq $StopGroup -and $_.Enabled -eq 'True' -and $_.RemoteAddress -contains $ip}).Count; if($r -and -not (Test-TunnelAlive)){$script:TcpError='AccessDenied';return $false}; $script:TcpError=''; $true }; $global:tcpDead=@()
function Get-RouteAlias($ip){ if($ip -like '10.20.*'){return 'OfficeNet'}; $t=@('5.5.5.5','6.6.6.6','5.5.5.9') -contains $ip; if($t -and (Test-TunnelAlive)){'vpntools'}else{'Ethernet 4'} }
$naWas=$global:na; $global:na=@($naWas)+[pscustomobject]@{Name='OfficeNet';InterfaceDescription='AmneziaWG Tunnel';ifIndex=40;HardwareInterface=$false;Status='Up'}
function Sites { Up; W $F.Current ((Conf 'KEYa=' 'PUBa=' '198.51.100.10:443') -replace '0\.0\.0\.0/0','5.5.5.5/32, 5.5.5.9/32, 6.6.6.6/32'); $global:run=[IO.File]::ReadAllText($F.Current); W $F.MyDomains "shared.example`nyt.example"; W $F.StopDomains 'stop.example'; W $F.StopIps '6.6.6.6'; $global:names=@{'yt.example'=@('5.5.5.5','5.5.5.9');'shared.example'='6.6.6.6';'stop.example'='6.6.6.6';'ya.ru'='7.7.7.7'}; $global:tcpDead=@(); $global:rawDead=''; [void](Install-StopRules); Update-StopNames; $global:screen.Clear() }

function Net3 { Sites; W $F.MyDomains "yt.example`nyt2.example`nyt3.example"; W $F.StopDomains "stop.example`nstop2.example`nstop3.example"; $global:names=@{'yt.example'='5.5.5.5';'yt2.example'='5.5.5.9';'yt3.example'='5.5.5.5';'stop.example'='6.6.6.6';'stop2.example'='6.6.6.6';'stop3.example'='6.6.6.6';'ya.ru'='7.7.7.7';'mail.ru'='7.7.7.8';'rzd.ru'='7.7.7.9'}; Update-StopNames; $global:screen.Clear() }
Try-T 'молчат все три - берутся другие три' { Net3; $global:tcpDead=@('5.5.5.5','6.6.6.6','7.7.7.7'); Line '4' '' 'n'; Test-Target; (Has 'попытка 2 из 3') -and (Has '^--- yt2\.example') -and (Has '^--- mail\.ru') -and -not (Has 'попытка 3') }
Try-T 'молчат всегда - не больше трёх попыток, и сказано, где искать' { Net3; $global:tcpDead=@('5.5.5.5','5.5.5.9','6.6.6.6','7.7.7.7','7.7.7.8','7.7.7.9'); Line '4' '' 'n'; Test-Target; (Has 'попытка 3 из 3') -and -not (Has 'попытка 4') -and (Has 'дело в интернете или VPN') -and @($global:screen -match '^--- \S+\.\S+$').Count -eq 9 }
Try-T 'молчит один или два - повтора нет' { Net3; $global:tcpDead=@('5.5.5.5','6.6.6.6'); Line '4' '' 'n'; Test-Target; -not (Has 'попытка 2') -and @($global:screen -match '^--- \S+\.\S+$').Count -eq 3 }
Try-T 'мёртвый сайт: «ни через VPN, ни напрямую», итог не портит' { Net3; $global:tcpDead=@('5.5.5.5'); Line '4' '' 'y'; Test-Target; (Has 'yt\.example: Не отвечает ни через VPN, ни напрямую') -and (Has 'ВСЁ В ПОРЯДКЕ.*в порядке: 2, не работает сам сайт: 1') }
Try-T 'через VPN не открылся ни один - это уже замечание' { Net3; $global:tcpDead=@('5.5.5.5','6.6.6.6'); Line '4' '' 'y'; Test-Target; Has 'ИТОГ: ЕСТЬ ЗАМЕЧАНИЯ' }
Try-T 'без VPN открылся - так и написано' { Net3; Line '4' '' 'y'; Test-Target; (Has '5\.5\.5\.5\s+yt\.example, VPN выключен - открывается напрямую') }
Try-T 'VPN выключен: закрытый сайт стоп-листа молчащим не считается' { $f=@([pscustomobject]@{Kind='stop';Res=@([pscustomobject]@{Ok=$false})},[pscustomobject]@{Kind='direct';Res=@([pscustomobject]@{Ok=$true})}); $g=@($f[0]); -not (Test-AllSilent $f $false) -and -not (Test-AllSilent $g $false) -and (Test-AllSilent $g $true) }
Try-T 'про свой сайт из списка не советует добавить его в стоп-лист' { Net3; Line 'yt.example' '' 'n'; Test-Target; $a=Has 'Если этот сайт должен быть в стоп-листе'; $global:screen.Clear(); $global:names['new.example']='5.5.5.5'; Line 'new.example' '' 'n'; Test-Target; -not $a -and (Has 'Если этот сайт должен быть в стоп-листе') }

S '6. Защита внутри WSL'
Load 'Test-WslTcp'
$global:hv=[Collections.Generic.List[object]]::new(); $global:hvFail=$false; $global:hvLog=@()
function New-NetFirewallHyperVRule { [CmdletBinding()]param($Name,$DisplayName,$VMCreatorId,$Direction,$Action,$RemoteAddresses,$Enabled) if($global:hvFail){throw 'не поддерживается'}; $global:hvLog+='+'; $global:hv.Add([pscustomobject]@{Name=$Name;Enabled=$Enabled;RemoteAddresses=@($RemoteAddresses);Direction=$Direction;Action=$Action;VM=$VMCreatorId}) }
function Get-NetFirewallHyperVRule { [CmdletBinding()]param($VMCreatorId) @($global:hv|?{$_.VM -eq $VMCreatorId}) }
function Set-NetFirewallHyperVRule { [CmdletBinding()]param($Name,$Enabled) $global:hv|?{$_.Name -eq $Name}|%{$_.Enabled=$Enabled} }
function Remove-NetFirewallHyperVRule { [CmdletBinding()]param($Name) $global:hvLog+='-'; foreach($x in @($global:hv|?{$_.Name -eq $Name})){[void]$global:hv.Remove($x)} }
$global:guest='WSL'; function Get-GuestText { $global:guest }
# в WSL закрыто то, что закрывает правило; остальное открывается
$global:wslDeaf=$false; function Invoke-Wsl($s,$sec){ if($s -notmatch '/dev/tcp/([\d.]+)/'){return 'rc=0'}; $ip=$Matches[1]; $shut=-not $global:wslDeaf -and @($global:hv|?{$_.Enabled -eq 'True' -and $_.RemoteAddresses -contains $ip}).Count; if($shut){'rc=124'}else{'rc=0'} }
function Wsl0 { Sites; $global:hv.Clear(); $global:hvLog=@(); $global:hvFail=$false; $global:wslDeaf=$false; $global:guest='WSL'; $script:PlanStep=$null; $script:Snap=$null; $global:screen.Clear() }
Try-T 'первое применение: один вопрос, Enter - закрыть, и сразу проверено делом' { Wsl0; Ask ''; Update-StopRules; $global:hv.Count -eq 1 -and $global:hv[0].RemoteAddresses -contains '6.6.6.6' -and $global:hv[0].Direction -eq 'Outbound' -and $global:hv[0].Action -eq 'Block' -and (Get-Settings).WslMode -eq 'close' -and (Has 'Внутри WSL сайт из стоп-листа закрыт$') }
Try-T 'второй раз не спрашивает и правила не пересоздаёт' { $global:hvLog=@(); $global:screen.Clear(); Update-StopRules; -not $global:hvLog.Count -and -not (Has 'Проверяю изнутри WSL') }
Try-T 'список изменился - сначала новое правило, потом удаляется старое' { W $F.StopIps '6.6.6.6 6.6.6.7'; $global:hvLog=@(); Update-StopRules; ($global:hvLog -join '') -eq '+-' -and $global:hv.Count -eq 1 -and $global:hv[0].RemoteAddresses -contains '6.6.6.7' }
Try-T 'ответ n - не трогает и больше не спрашивает' { Wsl0; Ask 'n'; Update-StopRules; $a=$global:hv.Count; Update-StopRules; $a -eq 0 -and $global:hv.Count -eq 0 -and (Get-Settings).WslMode -eq 'leave' }
Try-T 'в очереди не спрашивает, а подсказывает 4-10-y' { Wsl0; $script:PlanStep=[pscustomobject]@{Err=@();Warn=@()}; Update-StopRules; $script:PlanStep=$null; -not (Get-Settings).WslMode -and (Has '4-10-y') }
Try-T 'автообновление не спрашивает, но правила обновляет' { Wsl0; $script:Auto=$true; Update-StopRules; $a=$global:hv.Count; Set-SettingValue 'WslMode' 'close'; Update-StopRules; $script:Auto=$false; $a -eq 0 -and $global:hv.Count -eq 1 }
Try-T 'WSL нет - ни вопроса, ни правил' { Wsl0; $global:guest=''; Update-StopRules; $global:hv.Count -eq 0 -and -not (Has 'WSL') }
Try-T 'пауза защиты выключает и включает правила WSL вместе с остальными' { Wsl0; Set-SettingValue 'WslMode' 'close'; Update-StopRules; Line '15' '' ''; Switch-StopRules; $a=$global:hv[0].Enabled; Line '' '' 'y'; Switch-StopRules; $a -eq 'False' -and $global:hv[0].Enabled -eq 'True' }
Try-T 'удалили правила стоп-листа - правила WSL тоже' { Wsl0; Set-SettingValue 'WslMode' 'close'; Update-StopRules; $a=$global:hv.Count; [void](Remove-AllStopRules -NoPrompt); $a -eq 1 -and $global:hv.Count -eq 0 }
Try-T 'Windows не приняла правило - прежнее остаётся, обычная защита цела' { Wsl0; Set-SettingValue 'WslMode' 'close'; Update-StopRules; W $F.StopIps '6.6.6.8'; $global:hvFail=$true; Update-StopRules; $global:hv.Count -eq 1 -and @(Get-GroupRules $StopGroup).Count -ge 1 -and (Has 'действуют прежние правила') }
Try-T 'WSL правил не слушает - сказано, что делать' { Wsl0; $global:wslDeaf=$true; Line '' '' 'y'; Switch-Wsl; Has 'wsl --update' }
Try-T '4-10-n убирает правила' { Wsl0; Line '' '' 'y'; Switch-Wsl; $a=$global:hv.Count; Line '' '' 'n'; Switch-Wsl; $a -eq 1 -and $global:hv.Count -eq 0 -and (Has 'правила для WSL удалены') }
Try-T 'VPN выключен: правила стоят, а «проверено» не пишет' { Wsl0; $global:svc=$null; Set-SettingValue 'WslMode' 'close'; Update-StopRules; $global:hv.Count -eq 1 -and "$((Get-State).WslStop)" -notlike 'ok*' -and (Has 'когда VPN включён') }
Try-T 'в этой Windows нет брандмауэра для WSL - понятный отказ' { Wsl0; $f0=${function:Test-WslFirewall}; function script:Test-WslFirewall{$false}; Line '' '' 'y'; Switch-Wsl; $r=Has 'Windows 11 22H2'; Set-Item function:script:Test-WslFirewall $f0; $r }
Try-T 'сброс считает и убирает правила WSL' { Wsl0; Line '' '' 'y'; Switch-Wsl; (Remove-WslRules) -eq 1 -and $global:hv.Count -eq 0 -and [IO.File]::ReadAllText($Src) -match 'Удалены правила для WSL' }

S '7. Обрывы'
function Out($h,$sec){ $a=(Get-Date).AddHours(-$h); [pscustomobject]@{From=$a.ToString('yyyy-MM-dd HH:mm:ss');To=$a.AddSeconds($sec).ToString('yyyy-MM-dd HH:mm:ss')} }
Try-T 'список: новые сверху, длительность, итог за неделю' { Up; [IO.File]::WriteAllText($F.Outages,([pscustomobject]@{Last='';Open='';Checked='';List=@((Out 400 60),(Out 5 75),(Out 1 11))}|ConvertTo-Json -Depth 4)); Show-Outages; $r=@($global:screen -match '^  \d\d\.\d\d \d\d:'); $r.Count -eq 3 -and $r[0] -match '11 с +\?$' -and $r[2] -match '1 мин 0 с +\?$' -and (Has 'За 7 дней: 2, всего без связи 1 мин 26 с') -and (Get-OutageCount) -eq 2 }
Try-T 'обрывов нет - так и сказано' { Up; Show-Outages; (Has 'Обрывов не записано') -and (Get-OutageCount) -eq 0 }
Try-T 'в полной проверке - отсылка к списку' { Up; [IO.File]::WriteAllText($F.Outages,([pscustomobject]@{Last='';Open='';Checked='';List=@((Out 5 75))}|ConvertTo-Json -Depth 4)); (Get-OutageText) -match 'Все - 7-10' }

S '8. Публикация'
Try-T 'новые пункты видны на экране, у каждого справа - состояние' { Up; W $HostsFile "192.168.1.10 a.example`n"; function script:Get-GuestText{'WSL'}; Show-MenuItems $MenuMain ''; Show-MenuItems $MenuSettings '4'; Show-MenuItems $MenuRepair '7'; (Has '^имена домашних сайтов, записей: 1$') -and (Has '^  4-10  $') -and (Has '^не настроена$') -and (Has '^  7-10  $') -and (Has '^за 7 дней: 0$') }
Try-T 'README: автор, форматы, версии до 4.0 не упоминаются' { $t=[IO.File]::ReadAllText((Join-Path (Split-Path $Src) 'README.md')); $t -match 'Ivanchez' -and $t -match 'hz90@proton\.me' -and $t -match 'vpn://' -and $t -notmatch 'С версии [23]|VPN-tools [23]\.\d|старые номера' }
Try-T 'полный сброс узнаёт CHANGELOG и LICENSE как свои' { $d=Split-Path $Src; (Test-OwnDoc (Join-Path $d 'CHANGELOG.md') 'VPN-tools') -and (Test-OwnDoc (Join-Path $d 'LICENSE') 'VPN-tools') }
