# Версия 2.12: варианты DNS, файл серверов, имена стоп-листа, ссылка iplist, vpn, адаптеры, переспросы, журнал, обрывы, запуск без UAC
$ast=[Management.Automation.Language.Parser]::ParseFile($Src,[ref]$null,[ref]$null)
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

S '1. Ссылка iplist в любом формате'
Try-T 'адреса - всегда точный список amnezia, сайты и группы сохраняются' { (Get-IplistUrl 'https://iplist.opencck.org/?format=clashx&data=ip4&site=claude.ai&group=ai' 'cidr4' 'amnezia') -eq 'https://iplist.opencck.org/?format=amnezia&data=cidr4&site=claude.ai&group=ai' }
Try-T 'исключения сохраняются, лишнее (wildcard, filesave) убирается' { (Get-IplistUrl 'https://iplist.opencck.org/?format=text&data=ip4&site=a.com&exclude[domain]=b.com&wildcard=1&filesave=1' 'domains') -eq 'https://iplist.opencck.org/?format=json&data=domains&site=a.com&exclude[domain]=b.com' }
Try-T 'та же программа на другом адресе' { (Get-IplistUrl 'https://my.example/?format=clashx&site=a.com' 'cidr4') -like 'https://my.example/?format=json*site=a.com' }
Try-T 'чужая ссылка не меняется' { (Get-IplistUrl 'https://raw.example/list.json?site=1' 'cidr4') -eq '' -and (Get-IplistUrl 'чушь' 'cidr4') -eq '' }
$global:urls=@(); $global:web=@{}
function Get-UrlText($u){ $global:urls+=$u; foreach($k in $global:web.Keys){ if($u -match $k){ if($global:web[$k] -eq 'FAIL'){throw 'нет ответа'}; return $global:web[$k] } }; throw "нет заглушки $u" }
$ipUrl='https://iplist.opencck.org/?format=text&data=ip4&site=claude.ai&site=yt.com'
$jsUrl='https://iplist.opencck.org/?format=json&data=cidr4&site=claude.ai&site=yt.com'
$global:webOk=@{ 'format=amnezia&data=cidr4'='[{"hostname":"5.5.5.0\/24","ip":""},{"hostname":"6.6.6.0\/24","ip":""},{"hostname":"6.6.7.1\/32","ip":""}]'; 'format=amnezia&data=cidr6'='[{"hostname":"2a00:1::\/32","ip":""}]'; 'format=json&data=cidr4'='{"claude.ai":["5.5.5.0/24"],"yt.com":["6.6.6.0/24","6.6.7.1/32"]}'; 'data=domains&site=claude.ai&site=yt.com&wildcard=1'='{"claude.ai":["claude.ai","anthropic.com","5.5.5.5","bad"],"yt.com":["yt.com","google.com"]}'; 'data=domains&site=claude.ai&site=yt.com$'='{"claude.ai":["x.claude.ai"],"yt.com":["yt.com","accounts.google.com","google.com","www.notgoogle.com"]}' }
function Web { $global:web=[ordered]@{}; foreach($k in ($global:webOk.Keys|Sort-Object Length -Descending)){ $global:web[$k]=$global:webOk[$k] } }
Try-T 'ссылка text: скачан список amnezia и отдельно имена' { Fresh; Web; $global:urls=@(); $r=Save-ListFromUrl $ipUrl $F.StopList; $r -and $global:urls[0] -match 'format=amnezia&data=cidr4' -and @(Read-ListFile $F.StopList)[0].Group -eq 'amnezia' -and (Test-Path $F.StopNames) }
Try-T 'ссылка json работает как написана: правило на каждый сайт' { Fresh; Web; $global:urls=@(); $r=Save-ListFromUrl $jsUrl $F.StopList; $r -and $global:urls[0] -eq $jsUrl -and @(Read-ListFile $F.StopList).Count -eq 2 }
Try-T 'google.com целиком не закрывается, берутся только точные имена' { $n=(Get-StopNames).Names; $n -contains 'accounts.google.com' -and $n -notcontains 'google.com' -and $n -notcontains 'www.notgoogle.com' -and (Get-StopNames).Shared -contains 'accounts.google.com' }
Try-T 'адреса и мусор среди имён отбрасываются' { $n=(Get-StopNames).Names; $n -contains 'anthropic.com' -and $n -notcontains '5.5.5.5' -and $n -notcontains 'bad' }
Try-T 'IPv6 включён - докачиваются и адреса IPv6' { Fresh; Web; $global:v6['Ethernet 4']=$true; [void](Save-ListFromUrl $ipUrl $F.StopList); (@(Read-ListFile $F.StopList)[0].Raw -join ' ') -eq '5.5.5.0/24 6.6.6.0/24 6.6.7.1/32 2a00:1::/32' }
Try-T 'имена не скачались - список всё равно принят, прежние имена целы' { Fresh; Web; [void](Save-ListFromUrl $ipUrl $F.StopList); $global:web['data=domains&site=claude.ai&site=yt.com&wildcard=1']='FAIL'; $r=Save-ListFromUrl $ipUrl $F.StopList; $r -and (Get-StopNames).Names -contains 'claude.ai' -and (Has 'остаются прежние') }
Try-T 'для туннель-листа имена не нужны' { Fresh; Web; $global:urls=@(); [void](Save-ListFromUrl $ipUrl $F.TunSource); -not ($global:urls -match 'domains') }
Try-T 'ввод: без https:// дополняется, чепуха переспрашивается' { Ask 'чепуха','http://x/y','iplist.opencck.org/?format=amnezia&site=a.com'; (Read-ListLink 'x') -eq 'https://iplist.opencck.org/?format=amnezia&site=a.com' -and (Has 'Сайтов и категорий в ссылке: 1 \(a.com\)') }

S '2. Имена стоп-листа'
function Names { Fresh; Base; Web; [void](Save-ListFromUrl $ipUrl $F.StopList); W $F.StopDomains "мой.рф`nopen.spotify.com"; $global:ops=@() }
Try-T 'после применения имена закрыты, проверено делом' { Names; Update-StopRules; (Has '\[OK\] Имена сайтов стоп-листа: \d+, без VPN не находятся') -and (Get-State).NamesReal -eq 'ok' -and $global:nrpt.Count -eq 1 }
Try-T 'в записи и имя, и поддомены; кириллица - в punycode' { $n=$global:nrpt[0].Namespace; $n -contains 'open.spotify.com' -and $n -contains '.open.spotify.com' -and @($n -like 'xn--*').Count -eq 1 -and $n -contains 'example.net' }
Try-T 'DNS для них закрыт на сетевой карте, проверочный запрет убран' { $f=@($global:fw|?{$_.DisplayName -eq $RuleNames}); $f.Count -eq 1 -and $f[0].InterfaceAlias -contains 'Ethernet 4' -and $f[0].RemoteAddress -contains '9.9.9.10' -and -not @($global:fw|?{$_.DisplayName -eq $RuleNamesProbe}).Count }
Try-T 'VPN выключен: имя и поддомен не находятся, остальные находятся' { $global:svc=$null; $r=-not @(Resolve-A 'claude.ai').Count -and -not @(Resolve-A 'new.claude.ai').Count -and @(Resolve-A 'ya.ru').Count; $global:svc='Running'; $r -and @(Resolve-A 'claude.ai').Count }
Try-T 'эти DNS всегда в туннеле' { $a=(Build-TunnelConf).Text; $a -match '9\.9\.9\.10/32|9\.9\.9\.8/' -and $a -match '94\.140\.14\.140' }
Try-T 'повторное применение без изменений таблицу не трогает' { $global:ops=@(); Update-StopNames; -not ($global:ops -match 'nrpt') -and $global:nrpt.Count -eq 1 }
Try-T 'список изменился - таблица заменяется, двойных записей нет' { W $F.StopDomains 'new.example.com'; $global:ops=@(); Update-StopNames; $global:nrpt.Count -eq 1 -and $global:nrpt[0].Namespace -contains 'new.example.com' -and $global:nrpt[0].Namespace -notcontains 'open.spotify.com' }
Try-T 'домены из 2-4-2 в таблицу не попадают' { function script:Get-SecretDomains { [pscustomobject]@{Tunnel=@();Stop=@('tajna.example')} }; Update-StopNames; $r=-not ($global:nrpt.Namespace -match 'tajna') -and (Has 'Домены из 2-4-2 \(1\) закрыты только по адресам') -and -not (LogHas 'tajna'); function script:Get-SecretDomains { [pscustomobject]@{Tunnel=@();Stop=@()} }; $r }
Try-T 'исключение убирает домен с поддоменами, адреса не трогает' { Names; W $F.StopExclude "anthropic.com`n1.2.3.4"; Update-StopRules; $global:nrpt[0].Namespace -notcontains 'anthropic.com' -and -not (Has 'не разобрать') -and $global:nrpt[0].Namespace -contains 'claude.ai' }
Try-T 'исключить только поддомен нельзя - скрипт говорит' { Names; W $F.StopExclude 'api.claude.ai'; Update-StopRules; Has 'Исключения не сработали: api.claude.ai \(входит в claude.ai\)' }
Try-T 'имя VPN-сервера не закрывается никогда' { Names; W $F.StopDomains "srv.example`nvpn.srv.example"; $n=(Get-StopNames).Names; $n -notcontains 'srv.example' -and $n -notcontains 'vpn.srv.example' }
Try-T 'поддомен закрытого домена отдельно не пишется' { Names; W $F.StopDomains "a.claude.ai"; (Get-StopNames).Names -notcontains 'a.claude.ai' }
Try-T 'Windows находит имена в обход - защита снята, честно сказано' { Names; $global:gpo=$true; Update-StopRules; $global:nrpt.Count -eq 0 -and (Has 'закрыть не вышло') -and (Get-State).NamesReal -eq 'bad' -and @(Get-GroupRules $StopGroup).Count -gt 0 }
Try-T 'DNS через VPN не ответил - имена не закрываются, сайты с VPN работают' { Names; $global:nameDead=$true; Update-StopRules; $global:nrpt.Count -eq 0 -and (Has 'не ответил через VPN') -and -not @($global:fw|?{$_.DisplayName -eq $RuleNames}).Count }
Try-T 'таблица не принимает записи - откат, адреса закрыты' { Names; $global:nrptFail=$true; Update-StopRules; $global:nrpt.Count -eq 0 -and (Get-State).NamesReal -eq 'error' -and (Has 'закрыты по адресам') }
Try-T 'VPN выключен при первом применении - отложено, есть «пора»' { Names; $global:svc=$null; Update-StopRules; $global:nrpt.Count -eq 0 -and (Get-State).NamesReal -eq 'later' -and (Get-RepeatReason 'Stop').Short -match 'имена сайтов.*2-9-y' }
Try-T 'после обновления с 2.11 - «пора», после применения - нет' { Names; [void](Install-StopRules); $a=(Get-RepeatReason 'Stop').Short -match '2-9-y'; Set-StateValue 'StopSig' (Get-SourceSignature 'Stop'); Update-StopRules; $a -and -not (Get-RepeatReason 'Stop') }
Try-T 'нет интернета - проверка «неизвестно», а не «плохо»' { Names; Update-StopRules; $global:netOk=$false; (Test-StopNamesReal) -eq 'unknown' }
Try-T '2-7 выключает и имена, повтор возвращает' { Names; Update-StopRules; function script:Disable-NetFirewallRule { param([Parameter(ValueFromPipeline)]$i) process{$i.Enabled='False'} }; function script:Enable-NetFirewallRule { param([Parameter(ValueFromPipeline)]$i) process{$i.Enabled='True'} }; Ask '0',''; Switch-StopRules; $a=$global:nrpt.Count; Switch-StopRules; $a -eq 0 -and $global:nrpt.Count -eq 1 }
Try-T '2-8 с одним сайтом убирает только его имена' { Names; [void](Save-ListFromUrl $jsUrl $F.StopList); Update-StopRules; $g=@(Get-StopSets); $i=0; for($k=0;$k -lt $g.Count;$k++){ if($g[$k].Name -match 'claude'){$i=$k+1} }; Ask '99',"$i",'y'; Remove-OneStopRule; (Has 'Нет правила «99»') -and $global:nrpt[0].Namespace -notcontains 'claude.ai' -and $global:nrpt[0].Namespace -contains 'yt.com' }
Try-T '2-8 со списком без названий сайтов: своё правило удалено - имена списка остаются' { Names; W $F.StopIps '9.8.7.6'; Update-StopRules; $g=@(Get-StopSets); $i=0; for($k=0;$k -lt $g.Count;$k++){ if($g[$k].Name -match 'мои'){$i=$k+1} }; Ask "$i",'y'; Remove-OneStopRule; $global:nrpt[0].Namespace -contains 'claude.ai' -and $global:nrpt[0].Namespace -notcontains 'open.spotify.com' }
Try-T '2-8 «все» снимает и имена' { Names; Update-StopRules; Ask 'все','y'; Remove-OneStopRule; $global:nrpt.Count -eq 0 }
Try-T 'режим «только стоп-лист»: имена не закрываются' { Names; Update-StopRules; Ask '7','2','n'; Set-WorkMode; $r=$global:nrpt.Count -eq 0 -and (Has 'Не понял «7»'); Set-SettingValue 'Mode' 'vpn'; $r }
Try-T 'новый адаптер: запрет DNS для имён ставится и на него' { Names; Update-StopRules; $was=$global:na; $global:na=@($was)+[pscustomobject]@{Name='Wi-Fi 7';InterfaceDescription='MediaTek';ifIndex=77;HardwareInterface=$true;Status='Up'}; Sync-RuleAdapters; $global:na=$was; $c=@($global:fw|?{$_.DisplayName -eq $RuleNames})[0].InterfaceAlias; $c -contains 'Wi-Fi 7' }
Try-T 'DNS для имён стоит на адаптере - берётся другой' { Names; $global:srv['Ethernet 4']=@('9.9.9.10'); (Get-NameServers) -eq '94.140.14.140' }
Try-T 'больше 50 имён - несколько записей' { Names; W $F.StopDomains ((1..120|%{"s$_.example.com"}) -join "`n"); Update-StopRules; $global:nrpt.Count -eq 3 -and (Get-State).NamesReal -eq 'ok' }
Try-T 'проверка сайта: имя в стоп-листе узнаётся' { Names; Update-StopRules; (Test-StopName 'deep.sub.claude.ai') -and -not (Test-StopName 'ai') -and -not (Test-StopName 'notclaude.ai') }
Try-T 'итог проверки сайта учитывает имя' { $x=[pscustomobject]@{Rule=$null;Paused=$null;InTun=$true;IsTun=$true;Ok=$true;Blocked=$false;Other=$false}; $a=Get-TargetVerdict @($x) @() -Named -NameOff $true; $b=Get-TargetVerdict @($x) @() -Named -NameOff $false; $a.Level -eq 'ok' -and $a.Text -match 'имя без VPN не находится' -and $b.Level -eq 'warn' }

S '3. Варианты DNS (4-2)'
Try-T '4-2-2: только запасные серверы, без перезапуска VPN' { Fresh; Set-SettingValue 'DnsMode' 'vpn'; $script:PreChoice='2'; Set-DnsVariant; ($global:srv['Ethernet 4'] -join ' ') -eq '149.112.112.112 1.0.0.1 8.8.4.4' -and (Get-DnsVariant) -eq 2 -and $global:pol -eq 3 -and -not ($global:ops -match 'awg') }
Try-T 'шапка: «шифрованный, напрямую» и при включённом VPN' { (Get-DnsEncText -Short) -eq 'шифрованный, напрямую' }
Try-T '4-2-3: все серверы, шапка говорит, как DNS идёт сейчас' { $script:PreChoice='3'; Set-DnsVariant; $a=Get-DnsEncText -Short; $global:link=$false; $b=Get-DnsEncText -Short; $global:svc=$null; $c=Get-DnsEncText -Short; @($global:srv['Ethernet 4']).Count -eq 6 -and $a -eq 'шифрованный, через VPN' -and $b -match 'не отвечает' -and $c -match 'выключен' }
Try-T '4-2-1: возвращает серверы, что были на адаптере' { $global:svc='Running'; $global:link=$true; $global:dohOn='9.9.9.9','1.1.1.1'; $script:PreChoice='1'; Set-DnsVariant; $r=($global:srv['Ethernet 4'] -join ' ') -eq '9.9.9.9 1.1.1.1' -and (Get-DnsVariant) -eq 1 -and (Get-DnsEncryption) -eq 'adapter'; $global:dohOn=@(); $r }
Try-T 'DNS сменили вручную после скрипта - 4-2-1 его не трогает' { Fresh; Enable-EncryptedDns 3; $global:srv['Ethernet 4']=@('77.88.8.8'); Restore-Dns; $global:srv['Ethernet 4'] -eq '77.88.8.8' -and (Has 'сменили вручную') -and $null -eq $global:pol }
Try-T 'поставленный версией 2.11 список узнаётся и возвращается' { Fresh; Enable-EncryptedDns 3; $s=Get-State; $s.PSObject.Properties.Remove('DnsApplied'); W $F.State ($s|ConvertTo-Json); Restore-Dns; ($global:srv['Ethernet 4'] -join ' ') -eq '9.9.9.9 1.1.1.1' }
Try-T 'прежние настройки испорчены - адаптер остаётся как есть' { Fresh; Enable-EncryptedDns 3; W $F.DnsBackup '{'; Ask 'y'; Restore-Dns; @($global:srv['Ethernet 4']).Count -eq 6 -and $null -eq $global:pol }
Try-T 'скрипт DNS не менял - 4-2-1 так и говорит' { Fresh; Restore-Dns; Has 'Уже так' }
Try-T 'сеть не пропускает DNS напрямую - 4-2-2 предупреждает, «n» ничего не меняет' { Fresh; $global:deadDoh=$DnsReserve; $script:PreChoice='2'; Ask 'n'; Set-DnsVariant; (Has 'не пропускает') -and $null -eq $global:pol }
Try-T 'непонятный ответ переспрашивается, Enter не меняет' { Fresh; Ask '9','два',''; Set-DnsVariant; (Has 'Не понял «9»') -and (Has 'Не понял «два»') -and $null -eq $global:pol }
Try-T '«только стоп-лист»: вариантов два, 4-2-3 отвергается' { Fresh; Set-SettingValue 'Mode' 'stoponly'; $script:PreChoice='3'; Set-DnsVariant; $r=(Has 'Вариант 3 недоступен') -and -not (Has '3\) ') -and $null -eq $global:pol; Remove-Item $F.Settings; $r }
Try-T 'новый адаптер получает DNS выбранного варианта' { Fresh; Enable-EncryptedDns 2; $was=$global:na; $global:na=@($was)+[pscustomobject]@{Name='Wi-Fi 7';InterfaceDescription='MediaTek';ifIndex=77;InterfaceGuid='g';HardwareInterface=$true;Status='Up'}; $global:srv['Wi-Fi 7']=@('192.168.0.1'); Sync-DnsAdapters; $global:na=$was; $r=@($global:srv['Wi-Fi 7']).Count -eq 3; Remove-Item $F.Settings; $r }
Try-T 'ввод 4-2-3 из главного меню, раздела 4 и чужого раздела' { @(@('4-2-3',''),@('4-2-3','4'),@('2-4-2-3','2'),@('4-2-3','2')|%{ $r=Split-MenuInput $_[0] $_[1]; "$($r.Id):$($r.Choice)" }|Select-Object -Unique) -join ',' -eq '4-2:3' }
Try-T 'ввод с ответом и без' { (Split-MenuInput '2-9-н' '').Answer -eq 'y' -and (Split-MenuInput '4-2' '').Id -eq '4-2' -and (Split-MenuInput '4-4-1' '4').Choice -eq '1' }

S '4. Файл DNS-серверов (4-3)'
$good="[через VPN]`n9.9.9.9`n208.67.222.222 https://doh.opendns.com/dns-query`n[напрямую]`n1.0.0.1 https://cloudflare-dns.com/dns-query # запас"
Try-T 'разбор: порядок опроса чередуется, ссылка известных серверов необязательна' { $r=ConvertFrom-DnsText ($good -split "`n"); -not $r.Errors.Count -and ($r.List.Ip -join ' ') -eq '9.9.9.9 1.0.0.1 208.67.222.222' -and $r.List[0].Tpl -like '*quad9*' }
Try-T 'ошибки: не адрес, нет ссылки, повтор, занятый, частный в VPN, пустой раздел' { $r=ConvertFrom-DnsText @('[через VPN]','dns.google','5.6.7.8','9.9.9.9','9.9.9.9','9.9.9.10','192.168.1.1 https://x/y'); $e=$r.Errors -join '|'; $e -match 'не IPv4' -and $e -match 'нужна ссылка' -and $e -match 'дважды' -and $e -match 'занят' -and $e -match 'частная' -and $e -match 'напрямую\] нужен' }
Try-T 'файл с пояснениями читается обратно без изменений' { Fresh; Save-DnsFile; $r=ConvertFrom-DnsText @(Get-Content $F.DnsServers -Encoding UTF8); -not $r.Errors.Count -and ($r.List.Ip -join ' ') -eq (@($DohStandard|%{$_.Ip}) -join ' ') }
Try-T 'ошибка в файле: работает прежний список, потом принимается исправленный' { Fresh; Base; $global:edit={param($p) W $p 'чушь'}; $n=0; $global:answers.Clear(); $script:step=0; function script:Read-Host($p){ $script:step++; if($script:step -eq 1){return ''}; if($script:step -eq 2){ $script:mid=($DnsMain -join ' '); W $F.DnsServers $good; return '' }; return 'n' }; Edit-DnsServers; $r=$script:mid -eq '9.9.9.9 1.1.1.1 8.8.8.8' -and ($DnsMain -join ' ') -eq '9.9.9.9 208.67.222.222' -and @((Get-Settings).DnsServers).Count -eq 3; function script:Read-Host { param($p) if($global:answers.Count){return $global:answers.Dequeue()}; throw "НЕОЖИДАННЫЙ ВОПРОС: $p" }; $r }
Try-T 'при запуске берётся принятый список; туннель-лист просит применить' { Set-DnsServerVars $DohStandard; Initialize-DnsServers; Set-StateValue 'TunnelCount' 5; ($DnsMain -join ' ') -eq '9.9.9.9 208.67.222.222' -and (Get-RepeatReason 'Tun').Short -match '2-9-y' }
Try-T 'правка файла без Enter ничего не меняет' { W $F.DnsServers '[через VPN]'; Initialize-DnsServers; ($DnsMain -join ' ') -eq '9.9.9.9 208.67.222.222' }
Try-T 'стёр всё - вернулись стандартные' { $global:edit={param($p) W $p "# только комментарий`n"}; Ask '','n'; Edit-DnsServers; ($DnsMain -join ' ') -eq '9.9.9.9 1.1.1.1 8.8.8.8' -and @((Get-Settings).DnsServers).Count -eq 0 -and (Get-DnsListText) -eq 'стандартные' }
Try-T 'сервер не отвечает - вопрос; «n», потом 0 - отмена' { Fresh; $global:edit={param($p) W $p $good}; $global:deadDoh=@('208.67.222.222'); Ask '','n','0'; Edit-DnsServers; (Has 'Не отвечают: 208') -and ($DnsMain -join ' ') -eq '9.9.9.9 1.1.1.1 8.8.8.8' }
Try-T 'при включённом 4-2 новые серверы сразу на адаптере' { Fresh; Enable-EncryptedDns 3; $global:edit={param($p) W $p $good}; Ask ''; Edit-DnsServers; $r=($global:srv['Ethernet 4'] -join ' ') -eq '9.9.9.9 1.0.0.1 208.67.222.222' -and $global:dohKnown.Contains('208.67.222.222') -and @((Get-State).DohAdded) -contains '208.67.222.222'; Remove-Item $F.Settings; $r }

S '5. vpn'
function Switchable { Fresh; Base; $global:aliveKeys=@('KEYa=@198.51.100.10:443') }
Try-T 'служба осталась остановленной - включается с первого раза' { Switchable; $global:svc='Stopped'; $script:ShownVpn=$false; Switch-Tunnel; $global:svc -eq 'Running' -and (Has 'осталась, но остановлена') -and (Has 'VPN подключён') }
Try-T 'в меню «подключён», а VPN уже выключили - вопрос, «n» ничего не делает' { Switchable; $global:svc=$null; $script:ShownVpn=$true; Ask 'n'; Switch-Tunnel; (Has 'VPN уже выключен') -and $null -eq $global:svc }
Try-T '... «y» включает' { Switchable; $global:svc=$null; $script:ShownVpn=$true; Ask 'y'; Switch-Tunnel; $global:svc -eq 'Running' }
Try-T 'обычное выключение - без вопросов' { Switchable; $script:ShownVpn=$true; Switch-Tunnel; $null -eq $global:svc -and (Has 'VPN отключён') }
Try-T 'застрявшая служба: названа причина и что делать' { Switchable; $global:svc='Stopped'; $global:stuck=$true; $script:ShownVpn=$false; Switch-Tunnel; $global:stuck=$false; (Has 'держит другая программа') -and (Has 'перезагрузи ПК, потом vpn') }
Try-T 'шапка запоминает, что показала' { Switchable; function script:Get-AppsStatus {''}; $global:svc='Stopped'; $script:ShownVpn=$null; Show-Header; $script:ShownVpn -eq $false }

S '6. Адаптеры и переспросы'
function Get-NetIPInterface { [CmdletBinding()]param($InterfaceIndex) $global:na|?{$_.Status -ne 'Not Present' -and (-not $InterfaceIndex -or $_.ifIndex -eq $InterfaceIndex)}|%{[pscustomobject]@{InterfaceIndex=$_.ifIndex}} }
$naWas=$global:na
function Two { Fresh; if(Test-Path $F.Settings){Remove-Item $F.Settings}; $global:na=@([pscustomobject]@{Name='Ethernet 4';PnPDeviceID='A';InterfaceDescription='Intel';ifIndex=4;HardwareInterface=$true;Status='Up'},[pscustomobject]@{Name='Wi-Fi';PnPDeviceID='B';InterfaceDescription='MediaTek';ifIndex=9;HardwareInterface=$true;Status='Not Present'}); W $F.StopIps '5.5.5.5'; [void](Install-StopRules); $global:screen.Clear() }
Try-T 'русская «а», «ф» и A - авто' { Two; $r=$true; foreach($x in 'а','А','ф','A'){ Set-SettingValue 'AdapterMode' 'manual'; Ask $x; Select-Adapters; if((Get-Settings).AdapterMode -ne 'auto'){$r=$false} }; $r }
Try-T 'нет такого номера - переспрашивает, а не выкидывает' { Two; Ask '7','x','1'; Select-Adapters; (Has 'Нет такого: 7') -and (Has 'Нет такого: x') -and (Get-Settings).AdapterMode -eq 'manual' }
Try-T 'подключённый адаптер останется без защиты - вопрос; «n» и A' { Two; Ask '2','n','A'; Select-Adapters; (Get-Settings).AdapterMode -eq 'auto' }
Try-T '«y»: правила остаются на прежнем, и скрипт говорит правду' { Two; Ask '2','y'; Select-Adapters; (Has 'правила остаются на прежних: Ethernet 4') -and (Has 'Пока ещё защищены прежними правилами: Ethernet 4') -and -not (Has 'НЕ защищены') -and @($global:fw[0].InterfaceAlias) -contains 'Ethernet 4' }
Try-T 'в таблице такой адаптер отмечен [x]' { Ask ''; Select-Adapters; Has '\[x\] Ethernet 4' }
$global:na=$naWas; if(Test-Path $F.Settings){Remove-Item $F.Settings}
Try-T '4-7-2 и 4-7-1 переспрашивают' { Fresh; Ask 'x','а'; Set-SystemDnsMode; $a=(Get-Settings).SystemDns -eq 'auto'; Ask 'может','т'; Set-RouterDns; $a -and (Has 'Не понял «x»') -and (Has 'Не понял «может»') -and (Get-Settings).RouterDns -eq 'no' }
Try-T '7-9 переспрашивает, Enter отменяет' { Fresh; Ask '5',''; Invoke-FullReset; Has 'Не понял «5»' }

S '7. Меню'
$global:lines=[Collections.Queue]::new(); function Read-MenuLine($p){ if(-not $global:lines.Count){$global:ended=$true;throw 'конец ввода'}; $global:lines.Dequeue() }
$realItem=${function:Invoke-MenuItem}
function Go([string[]]$l){ $global:did=@(); $script:Jump=$null; $global:screen.Clear(); $global:lines.Clear(); $l|%{$global:lines.Enqueue($_)}; function script:Invoke-MenuItem($Item,$Path){ $global:did+="$Path-$($Item[0])$(if($script:PreChoice){":$($script:PreChoice)"})" }; function script:Invoke-Wizard{$global:did+='M'}; function script:Clear-LogFile{$global:did+='CL'}; try{Invoke-Menu 'Главное' $MenuMain 'main' -Main}catch{}; Set-Item function:script:Invoke-MenuItem $realItem; $global:did -join ' ' }
Try-T 'vpn и мзт - из главного меню и из раздела' { Fresh; (Go 'vpn','4-','мзт','4-vpn') -eq '0-1 0-1 0-1' }
Try-T 'm, ь, cl, сд - в любом разделе' { (Go '4-','m','ь','cl','4-сд') -eq 'M M CL CL' }
Try-T '4-2-2 доходит до пункта с вариантом' { (Go '4-2-2') -eq '4-2:2' -and (Go '4-','4-2-3','4-2-1') -eq '4-2:3 4-2:1' }
Try-T '4-2-y не выполняется, подсказан верный вид' { (Go '4-2-y') -eq '' -and (Has '1, 2 или 3') }

S '8. Журнал'
Try-T 'в строке есть, кто писал' { Fresh; Write-Ok 'проба'; LogHas '\d\d:\d\d:\d\d \[OK\] окно \d+ \| проба' }
Try-T 'пишется пункт меню и вариант' { Fresh; $script:PreChoice='1'; Invoke-MenuItem $MenuSettings[1] '4'; LogHas '\[MENU\].*>>> 4-2 Настройки: DNS.*вариант: 1' }
Try-T 'пишутся шаги и цветной итог' { Fresh; Write-Head 'Шаг'; Write-Verdict 'warn' 'Замечаний: 1.'; (LogHas '\[STEP\].*--- Шаг') -and (LogHas '\[WARN\].*ИТОГ: ЕСТЬ ЗАМЕЧАНИЯ. Замечаний: 1') }
Try-T 'стоп-лист: сколько добавилось и убрано; маска Windows не путает' { Fresh; W $F.StopIps "5.5.5.0/24`n6.6.6.6"; [void](Install-StopRules); $global:fw[0].RemoteAddress=@('5.5.5.0/255.255.255.0','6.6.6.6'); W $F.StopIps "5.5.5.0/24`n7.7.7.7`n8.8.9.9"; [void](Install-StopRules); LogHas 'записей 3 \(\+2 / -1\)' }

S '9. Обрывы VPN'
$awg=@'
2026-12-25 09:00:00.100000: [TUN] [vpntools] peer(YZ) - Received handshake response
2026-12-25 09:02:00.100000: [TUN] [vpntools] peer(YZ) - Retrying handshake because we stopped hearing back after 15 seconds
2026-12-25 09:02:05.200000: [TUN] [vpntools] peer(YZ) - Handshake did not complete after 5 seconds, retrying (try 2)
2026-12-25 09:02:06.000000: [TUN] [OfficeNet] peer(AB) - Received handshake response
2026-12-25 09:09:21.300000: [TUN] [vpntools] peer(YZ) - Received handshake response
2026-12-25 09:20:00.000000: [TUN] [vpntools] peer(YZ) - Handshake did not complete after 5 seconds, retrying (try 2)
2026-12-25 09:20:03.000000: [TUN] [vpntools] peer(YZ) - Received handshake response
'@ -split "`r?`n"
Try-T 'обрыв найден, чужой туннель не мешает, потерянная попытка не в счёт' { Fresh; Set-SettingValue 'DnsMode' 'vpn'; $global:pol=3; $global:awgLog=$awg; Update-Outages; $o=Read-Outages; @($o.List).Count -eq 1 -and (LogHas 'VPN был без связи с 25.12 09:02:00 до 25.12 09:09:21 \(7 мин 21 с\).*запасной DNS') }
Try-T 'второй запуск не повторяет' { Update-Outages; ([regex]::Matches([IO.File]::ReadAllText($LogFile),'был без связи')).Count -eq 1 }
Try-T 'обрыв ещё идёт: одна запись, потом - чем кончился' { $global:awgLog=$awg+'2026-12-25 10:00:00.000000: [TUN] [vpntools] peer(YZ) - Handshake did not complete after 5 seconds, retrying (try 2)'; Update-Outages; Update-Outages; $a=([regex]::Matches([IO.File]::ReadAllText($LogFile),'пока не восстановился')).Count; $global:awgLog+='2026-12-25 11:05:00.000000: [TUN] [vpntools] Shutting down'; Update-Outages; $a -eq 1 -and (LogHas '1 ч 5 мин\), потом его перезапустили') }
Try-T 'строка для полной проверки' { W $F.Outages (@{Last='';Open='';List=@(@{From=(Get-Date).AddHours(-2).ToString('yyyy-MM-dd HH:mm:ss');To=(Get-Date).AddHours(-1).ToString('yyyy-MM-dd HH:mm:ss')})}|ConvertTo-Json -Depth 4); (Get-OutageText) -match 'за 7 дней: 1, последний .*1 ч 0 мин' }
Try-T 'задание раз в час создаётся; без VPN или с опасными правами - нет' { Fresh; Base; Confirm-WatchTask; $a=$global:tasks.Contains($WatchTaskName); $global:unsafe=@('x'); Confirm-WatchTask; $b=$global:tasks.Contains($WatchTaskName); $global:unsafe=@(); $a -and -not $b }

S '10. Запуск без вопроса UAC (4-9)'
$global:links=@(); function Save-Shortcut($p){ $global:links+=$p; W $p 'lnk' }
$desk=Join-Path $dir 'desk'; [void](New-Item -ItemType Directory $desk -Force); function Get-ShortcutPaths { @((Join-Path $desk 'VPN-tools.lnk'),(Join-Path $dir 'VPN-tools.lnk')) }
$global:pcUser=''; function Get-CimInstance { [CmdletBinding()]param($Namespace,$ClassName,$Filter) if($ClassName -eq 'Win32_ComputerSystem'){[pscustomobject]@{UserName=$global:pcUser}} }
Try-T 'включение: задание с правами администратора и два ярлыка' { Fresh; Ask 'y'; Switch-OpenTask; $global:tasks.Contains($OpenTaskName) -and @(Get-ShortcutPaths|?{Test-Path $_}).Count -eq 2 -and (Get-OpenTaskText) -eq 'включён' }
Try-T 'повтор выключает и удаляет ярлыки' { Ask 'y'; Switch-OpenTask; -not $global:tasks.Contains($OpenTaskName) -and -not @(Get-ShortcutPaths|?{Test-Path $_}).Count }
Try-T 'скрипт могут подменить - отказ' { Fresh; $global:unsafe=@('папка: User'); Switch-OpenTask; $global:unsafe=@(); (Has 'Нельзя: скрипт могут изменить') -and -not $global:tasks.Contains($OpenTaskName) }
Try-T 'окно от другой учётной записи - отказ' { Fresh; $global:pcUser='PC\Drugoy'; Switch-OpenTask; $global:pcUser=''; (Has 'вошёл PC\\Drugoy') -and -not $global:tasks.Contains($OpenTaskName) }
Try-T 'права испортились позже - при запуске задание убирается' { Fresh; Ask 'y'; Switch-OpenTask; $global:unsafe=@('x'); Confirm-OpenTask; $global:unsafe=@(); -not $global:tasks.Contains($OpenTaskName) }
Try-T 'VPN-tools.cmd: только ASCII, то же имя задания, окно PowerShell' { $c=[IO.File]::ReadAllBytes((Join-Path (Split-Path (Resolve-Path $Src)) 'VPN-tools.cmd')); $x=[Text.Encoding]::ASCII.GetString($c); -not @($c|?{$_ -gt 126}).Count -and $x.Contains("$TaskPath$OpenTaskName") -and $x -match 'start "%PS%" "%PS%".*-File "%~dp0vpn-tools.ps1"' -and (($x -split "`n")[0..1] -join '') -match 'vpn-tools\.ps1' }

S '11. Полная проверка'
function Get-NetFirewallProfile { [CmdletBinding()]param($PolicyStore) [pscustomobject]@{Name='Private';Enabled='True'} }
function Get-NetIPAddress { [CmdletBinding()]param($InterfaceAlias,$AddressFamily) }
function Show-MyIp { param([switch]$NoHead) $script:DirectIp='45.67.89.152' }
function Get-ScheduledTaskInfo { [CmdletBinding()]param([Parameter(ValueFromPipeline)]$i) process{ [pscustomobject]@{LastTaskResult=0;LastRunTime=$null;NextRunTime=$null} } }
function Resolve-DnsName { [CmdletBinding()]param([Parameter(Position=0)]$Name,$Type,[switch]$DnsOnly,[switch]$QuickTimeout,$Server) [pscustomobject]@{Type='TXT';Strings=@('172.70.1.1')} }
function Test-FirewallReal { $global:fwReal }; $global:fwReal='ok'
function Full { Set-SettingValue 'RouterDns' 'yes'; Set-SettingValue 'SystemDns' 'auto'; if($global:pol -eq 3){ Set-SettingValue 'RouterDns' 'no' }; $global:screen.Clear(); Invoke-FullCheck }
Try-T 'имена проверяются делом и видны в разделе 5' { Names; Update-StopRules; Full; (Has '\[OK\] Имена сайтов: \d+, без VPN не находятся - проверено делом') }
Try-T 'имена находятся в обход - проблема с номером пункта' { $global:gpo=$true; Full; $global:gpo=$false; Has '- Имена сайтов стоп-листа находятся и без VPN  ->  2-9-y' }
Try-T 'запрет DNS для имён пропал - проблема' { $x=@($global:fw|?{$_.DisplayName -eq $RuleNames})[0]; [void]$global:fw.Remove($x); Full; $global:fw.Add($x); Has '- Имена сайтов стоп-листа находятся и без VPN' }
Try-T 'не закрылись при применении - замечание, а не молчание' { Names; $global:gpo=$true; Update-StopRules; $global:gpo=$false; Full; Has '- Имена сайтов стоп-листа не закрыты, закрыты только адреса' }
Try-T 'вариант 2: сказано «напрямую», про VPN для DNS не пишет' { Fresh; Base; Enable-EncryptedDns 2; Set-StateValue 'TunReserve' ($DnsReserve -join ' '); Full; $r=(Has 'Сейчас: шифрованный, напрямую') -and (Has '\[OK\] DNS отвечает напрямую: 149') -and -not (Has 'Через VPN: 9\.9'); Remove-Item $F.Settings; $r }
Try-T 'обрывы за неделю показаны' { Fresh; Base; $global:awgLog=@(); W $F.Outages (@{Last='';Open='';List=@(@{From=(Get-Date).AddHours(-2).ToString('yyyy-MM-dd HH:mm:ss');To=(Get-Date).AddHours(-1).ToString('yyyy-MM-dd HH:mm:ss')})}|ConvertTo-Json -Depth 4); Full; Has 'Обрывов связи за 7 дней: 1' }
Try-T 'служба остановлена - «VPN выключен», а не «сервер не отвечает»' { Fresh; Base; $global:svc='Stopped'; Full; (Has '- VPN выключен  ->  vpn') -and -not (Has 'сервер не отвечает') }
if($env:VT_SHOW){ Names; Enable-EncryptedDns 3; Update-StopRules; $script:ShownVpn=$null; $global:screen.Clear(); Show-Menu 'DNS и защита сети' $MenuDns $Submenus['6'].Intro -Path '6'; Ask ''; Set-DnsVariant; Full; $global:screen|%{[Console]::WriteLine($_)}; [Console]::WriteLine('=== ЖУРНАЛ'); [Console]::WriteLine([IO.File]::ReadAllText($LogFile)) }
