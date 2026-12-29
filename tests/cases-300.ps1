# Версия 3.0: очередь команд, выбор сайта, применение после правки, адреса сервера, ожидание связи, стоп-лист, DNS, автообновление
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

S '1. Очередь команд'
function SPL($t,$p=''){ @(Split-Plan $t $p) -join '|' }
Try-T 'запятая, пробелы, точка с запятой' { (SPL '5-1-y,3,6-4-y,copy') -eq '5-1-y|3|6-4-y|copy' -and (SPL '5-1-y 3 copy') -eq '5-1-y|3|copy' -and (SPL '2-9-y; 3') -eq '2-9-y|3' }
Try-T 'русская раскладка: запятая набралась как «б»' { (SPL '5-1-нб3б6-4-нбсщзн') -eq '5-1-н|3|6-4-н|сщзн' }
Try-T '«б» внутри домена не разделяет' { (SPL '6-дуб.рф-y,3') -eq '6-дуб.рф-y|3' }
Try-T 'обычный ввод - не очередь' { (SPL '2-9-y') -eq '' -and (SPL '4 - 5') -eq '' -and (SPL 'copy') -eq '' -and (SPL '') -eq '' -and (SPL '6-https://a.com/?b=1') -eq '' }
Try-T 'test, тест, еуые - готовая очередь; вместе с 5-1-y' { (SPL 'test') -eq '3|6-4-y|copy' -and (SPL '4-тест' '4') -eq '3|6-4-y|copy' -and (SPL '5-1-y,еуые') -eq '5-1-y|3|6-4-y|copy' }
function ST($t,$p=''){ $r=Resolve-PlanStep $t $p; "$($r.Kind):$($r.Path)-$(if($r.Item){$r.Item[0]}):$($r.Answer):$($r.Choice)$(if($r.Why){'!'})" }
Try-T 'шаги: раздел, пункт, ответ, вариант' { (ST '5-1-н') -eq 'item:5-1:y:' -and (ST '3') -eq 'item:0-3::' -and (ST '6-4-y') -eq 'item:0-6:y:4' -and (ST '4-2-3') -eq 'item:4-2::3' -and (ST '6-example.com-y') -eq 'item:0-6:y:example.com' }
Try-T 'первый шаг из раздела 4: приставка на месте и стёрта' { (ST '4-5-y' '4') -eq 'item:4-5:y:' -and (ST '2-9-y' '4') -eq 'item:2-9:y:' -and (ST '3' '4') -eq 'item:0-3::' }
Try-T 'ошибки видны: раздел, нет пункта, лишний ответ, мастер' { (ST '2') -like '*!' -and (ST '5-9') -like '*!' -and (ST '2-8-y') -like '*!' -and (ST 'm') -like '*!' }
Try-T 'режим «только стоп-лист»: пункты про VPN нельзя' { Fresh; Set-SettingValue 'Mode' 'stoponly'; $a=(ST '4-1') -like '*!' -and (ST 'vpn') -like '*!' -and (ST '2-9-y') -notlike '*!'; Set-SettingValue 'Mode' 'vpn'; $a }
$realItem=${function:Invoke-MenuItem}; $realCopy=${function:Copy-ScreenText}
$global:lines=[Collections.Queue]::new(); function Read-MenuLine($p){ if(-not $global:lines.Count){throw 'конец ввода'}; $global:lines.Dequeue() }
function Fake { $global:did=@(); $global:screen.Clear(); function script:Invoke-MenuItem($Item,$Path){ $global:did+="$Path-$($Item[0]):$($script:PreAnswer):$($script:PreChoice)"; if($global:act[$Item[0]]){ & $global:act[$Item[0]] } }; function script:Copy-ScreenText { $global:did+='copy'; $global:atCopy=($global:screen -join "`n") } }
function Real { Set-Item function:script:Invoke-MenuItem $realItem; Set-Item function:script:Copy-ScreenText $realCopy }
$global:act=@{}
function Go([string[]]$l){ Fake; $script:Jump=$null; $global:lines.Clear(); $l|%{$global:lines.Enqueue($_)}; try{Invoke-Menu 'Главное' $MenuMain 'main' -Main}catch{}; Real; $global:did -join ' ' }
Try-T 'вся очередь одной строкой, по порядку' { Fresh; (Go '5-1-y,3,6-4-y,copy') -eq '5-1:y: 0-3:: 0-6:y:4 copy' }
Try-T 'из раздела 4, приставка «4-» не стёрта' { (Go '4-','4-5-y,3') -eq '4-5:y: 0-3::' }
Try-T 'ошибка в строке: не запущено ничего' { (Go '5-1-y,5-99,3') -eq '' -and (Has '«5-99» - нет такого пункта') -and (Has 'Ничего не запущено') }
Try-T 'ошибка в шаге: очередь идёт дальше, в итоге видна первая причина' { $global:act=@{'1'={Write-Err 'нет интернета'; Write-Err 'потом'}; '3'={Write-Verdict 'ok' 'Проблем не найдено.'}}; $r=Go '5-1-y,3,copy'; $r -eq '5-1:y: 0-3:: copy' -and (Has '\[X\]\s+5-1-y\s+нет интернета') -and (Has '\[OK\] 3\s+Проблем не найдено') }
Try-T 'итог напечатан до copy и попадает в неё' { $global:atCopy -match 'Итог очереди' }
Try-T 'ответ и вариант не остаются на следующий пункт' { $script:PreAnswer -eq '' -and $script:PreChoice -eq '' -and $null -eq $script:PlanStep }
Try-T 'Esc останавливает между шагами' { $global:act=@{}; function script:Test-EscPressed{$true}; $r=Go '5-1-y,3,copy'; function script:Test-EscPressed{$false}; $r -eq '5-1:y:' -and (Has 'Не выполнено: 3, copy') }
Try-T 'vpn,vpn: второй раз не удивляется, что VPN переключён' { Fresh; $script:ShownVpn=$true; $global:shown=@(); $global:act=@{'1'={ $global:shown+="[$($script:ShownVpn)]"; $script:ShownVpn=$true }}; $r=Go 'vpn,vpn'; $global:act=@{}; $r -eq '0-1:: 0-1::' -and ($global:shown -join '') -eq '[][]' }
Try-T '5-1-n в очереди: шаг отменён, остальные идут' { (Go '5-1-n,3') -eq '0-3::' -and (Has '5-1 отменено') }
Try-T 'строка ввода вмещает длинную очередь' { $q=[Collections.Queue]::new(); ('5-1-y,3,6-4-y,'+('x'*80)).ToCharArray()|%{$q.Enqueue([pscustomobject]@{Key='A';KeyChar=$_})}; $q.Enqueue([pscustomobject]@{Key='Enter';KeyChar=[char]13}); (Read-KeyLine '' {$q.Dequeue()} {}).Length -eq 94 }
Try-T 'в очереди полная проверка не задаёт вопросов про роутер' { Fresh; $script:PlanStep=[pscustomobject]@{Err=@();Warn=@();Level='';Text=''}; $script:CheckNotes=New-Object System.Collections.Generic.List[string]; Invoke-EncryptedDnsAdvice; $n=$script:CheckNotes.Count; $script:PlanStep=$null; $script:CheckNotes=$null; $n -eq 1 }

S '2. Выбор сайта: 6, 6, 6'
$global:names=@{}; $global:outs=@{}
function Show-TargetDns($n){ if($global:nrpt.Count -and (Test-StopName $n) -and -not (Test-TunnelAlive)){return @()}; @($global:names[$n]) }
function Show-TargetHttps($n){}
$resolveWas=${function:Resolve-A}
function Resolve-A($n,$s){ if((Test-StopName $n) -and -not (Test-TunnelAlive)){return @()}; if($global:names.Contains($n)){return @($global:names[$n])}; if($n -in 'example.net','example.org'){return @('203.0.113.9')}; @() }
function Test-Tcp($ip,$p,$ms){ $r=@($global:fw|?{$_.Group -eq $StopGroup -and $_.Enabled -eq 'True' -and $_.RemoteAddress -contains $ip}).Count; if($r -and -not (Test-TunnelAlive)){$script:TcpError='AccessDenied';return $false}; $script:TcpError=''; $true }
function Get-RouteAlias($ip){ $t=@('5.5.5.5','6.6.6.6') -contains $ip; if($t -and (Test-TunnelAlive)){'vpntools'}else{'Ethernet 4'} }
function Test-TunnelHealthy($w){ [pscustomobject]@{Ok=$true;Handshake=$true;ViaTunnel=$true;Tcp=$true;Dns=$true;Message='ok'} }
function Sites { Fresh; Base; W $F.Current ((Conf 'KEYa=' 'PUBa=' '198.51.100.10:443') -replace '0\.0\.0\.0/0','5.5.5.5/32, 6.6.6.6/32'); W $F.MyDomains "yt.example`nboth.example"; W $F.StopDomains "both.example`nstop.example"; W $F.StopIps '6.6.6.6'; $global:names=@{'yt.example'='5.5.5.5';'both.example'='6.6.6.6';'stop.example'='6.6.6.6';'ya.ru'='6.6.6.6';'mail.ru'='7.7.7.7';'my.example'='7.7.7.8'}; [void](Install-StopRules); $global:nrpt.Add([pscustomobject]@{Namespace=@('both.example','.both.example','stop.example','.stop.example');NameServers=@('9.9.9.10');Comment=$NameMark}); $script:LastSite=''; $global:screen.Clear() }
Try-T 'список: сайт через VPN (не из стоп-листа), из стоп-листа и прямой' { Sites; Ask ''; Test-Target; (Has '1\) через VPN\s+yt\.example\s+из моих сайтов') -and (Has '2\) только через VPN\s+both\.example\s+из моих сайтов') -and (Has '3\) напрямую\s+mail\.ru\s+нет ни в одном списке') -and (Has '4\) все три подряд') }
Try-T 'прямой сайт: чьи адреса попали в список, пропускается' { -not (Has '3\).*ya\.ru') }
Try-T 'домены из зашифрованного списка не предлагаются' { function script:Get-SecretDomains{[pscustomobject]@{Tunnel=@('tajna.example');Stop=@('tajna2.example')}}; Sites; Remove-Item $F.MyDomains,$F.StopDomains; Ask ''; Test-Target; function script:Get-SecretDomains{[pscustomobject]@{Tunnel=@();Stop=@()}}; -not (Has 'tajna') }
Try-T 'файл пуст - сайт берётся из ссылки iplist' { Sites; Remove-Item $F.MyDomains; W $F.TunUrl 'https://iplist.opencck.org/?format=amnezia&data=cidr4&site=yt.example&group=ai'; $s=Get-SiteSample 'tun'; $s.Name -eq 'yt.example' -and $s.From -match 'готового списка' }
Try-T 'номер вместо домена; чепуха переспрашивается' { Sites; Ask '9','ерунда','2','n'; Test-Target; (Has 'Для 9 сайта нет') -and (Has 'не похоже на домен') -and (Has 'Проверяю: both.example') -and (Has 'ИТОГ: ВСЁ В ПОРЯДКЕ') }
Try-T '6-2-y: без вопросов, VPN выключен и включён обратно' { Sites; $script:PreChoice='2'; $script:PreAnswer='y'; Test-Target; (Has 'ответ из меню') -and (Has 'VPN снова включён') -and (Has 'без VPN закрыт; имя без VPN не находится') -and $global:svc -eq 'Running' }
Try-T '6-4-y: три сайта, VPN выключился один раз, один общий итог' { Sites; $script:PreChoice='4'; $script:PreAnswer='y'; Test-Target; $u=@($global:ops -match 'uninstall').Count; $script:PreAnswer=''; $u -eq 1 -and (Has 'yt.example: .*[Сс] VPN открывается') -and (Has 'both.example: .*без VPN закрыт') -and (Has 'mail.ru: Идёт напрямую и открывается - с VPN и без него') -and (Has 'ИТОГ: ВСЁ В ПОРЯДКЕ. Сайтов проверено: 3, в порядке: 3') }
Try-T 'домены из этой проверки не попали в журнал' { -not (LogHas 'yt\.example|both\.example|mail\.ru') -and (LogHas 'Сайт 1 из 3: ok') }
Try-T 'стоп-лист не закрыл - общий итог красный и названо, что не так' { Sites; $global:fw[0].RemoteAddress=@('1.2.3.4'); W $F.StopIps '1.2.3.4'; $global:nrpt.Clear(); $script:PreChoice='4'; $script:PreAnswer='y'; Test-Target; $script:PreAnswer=''; (Has 'ИТОГ: ') -and (Has 'both.example:') }
Try-T 'VPN был выключен: сайт стоп-листа проверяется и с VPN, потом VPN снова выключен' { Sites; $global:svc=$null; $script:PreChoice='2'; $script:PreAnswer='y'; Test-Target; (Has 'VPN снова выключен') -and (Has 'С VPN открывается') -and $null -eq $global:svc }
Try-T 'свой домен в строке меню; потом он пункт 5' { Sites; $script:PreChoice='my.example'; Test-Target; Ask '5'; Test-Target; ([regex]::Matches(($global:screen -join "`n"),'Проверяю: my\.example')).Count -eq 2 }
Try-T '6-n не отменяет пункт, а отвечает «нет» на вопрос' { Sites; Ask '2'; $script:PreAnswer='n'; Test-Target; $script:PreAnswer=''; (Has 'ИТОГ') -and $global:svc -eq 'Running' -and -not @($global:ops -match 'uninstall').Count }
Try-T 'ввод в разделе 4: 6-2-y - сайт, 5-1-y - раздел 5' { $a=Split-MenuInput '6-2-y' '4'; $b=Split-MenuInput '4-6-2-н' '4'; $c=Split-MenuInput '5-1-y' '4'; $a.Id -eq '0-6' -and $a.Choice -eq '2' -and $a.Answer -eq 'y' -and $b.Id -eq '0-6' -and $b.Answer -eq 'y' -and $c.Id -eq '5-1' }
Try-T 'домен с дефисом и ссылка' { $a=Split-MenuInput '6-my-site.co.uk-n' ''; $a.Choice -eq 'my-site.co.uk' -and $a.Answer -eq 'n' -and (Split-MenuInput '6-1.2.3.4' '2').Choice -eq '1.2.3.4' -and (Split-MenuInput '6-https://a.com/x-y' '').Choice -eq 'https://a.com/x' }
Set-Item function:Resolve-A $resolveWas

S '3. После правки списка'
function Invoke-ApplyTunnel { $global:applied+="tun:$(Confirm-Apply 'Применить?')" }
function Invoke-ApplyStop { $global:applied+='stop' }
function Ed($file,$text,[string[]]$a){ Fresh; Base; $global:applied=@(); W $file "a.example`nb.example"; $global:edit={ param($p) if($null -ne $global:newText){W $p $global:newText} }.GetNewClosure(); $global:newText=$text; Ask $a; Edit-UserFile $file; $global:edit=$null }
Try-T '2-5-1 изменён: предлагает применить, второй раз не спрашивает' { Ed $F.MyDomains "a.example`nc.example`nd.example" '','y'; (Has 'было 2, стало 3 \(\+2 / -1\)') -and ($global:applied -join ',') -eq 'tun:True' -and $script:PreAnswer -eq '' }
Try-T 'ответ «n»: сказано, что пока не действует и чем применить' { Ed $F.MyDomains 'c.example' '','n'; -not $global:applied.Count -and (Has 'Пока не действует. Применить позже: 2-9-y') }
Try-T 'файл не изменился - вопроса нет' { Ed $F.MyDomains $null @(''); (Has 'Список не изменился') -and -not $global:applied.Count }
Try-T '2-5-2, 2-5-4 и 2-6 предлагают 2-9' { Ed $F.StopDomains 'c.example' '','y'; $a=$global:applied -join ','; Ed $F.StopIps '1.1.1.1' '','y'; $b=$global:applied -join ','; Ed $F.StopExclude '1.1.1.1' '','n'; $a -eq 'stop' -and $b -eq 'stop' -and (Has '2-9-y') }
Try-T 'VPN выключен: вопрос предупреждает, что он включится' { Ed $F.MyDomains 'c.example' '','n'; $global:svc=$null; $global:q=''; function script:Confirm-Action($q){$global:q=$q;$false}; Invoke-AfterEdit 'Tun' -Changed; $global:q -match 'он включится' }
Load 'Invoke-ApplyTunnel','Invoke-ApplyStop','Confirm-Action'

S '4. Адреса сервера и ожидание связи'
Load 'Resolve-Endpoint','Select-ServerIps','Test-FreshHandshake'
$global:epDns=@{}; $global:alone=@()
function Resolve-EndpointAll($n){ if($n -match '^[\d.]+$'){return @($n)}; @($global:epDns[$n]|?{$_}) }
function Test-TunnelHealthy($w=60){ $global:waits+=,(Get-WaitSec $w); $ip=((RunKey) -split '@')[1] -replace ':\d+$'; $hs=($global:svc -eq 'Running' -and $global:upIps -contains $ip); $tcp=$hs -and -not ($global:badList -and ([IO.File]::ReadAllText($F.Current) -match [regex]::Escape($global:badList))); [pscustomobject]@{Ok=$tcp;Handshake=$hs;ViaTunnel=$hs;Tcp=$tcp;Dns=$tcp;Message="hs=$hs tcp=$tcp"} }
function Test-TunnelAlive { $ip=((RunKey) -split '@')[1] -replace ':\d+$'; $global:svc -eq 'Running' -and $global:upIps -contains $ip }
$global:badList=''
function Srv([string[]]$dns,[string[]]$up){ Fresh; Base; $global:svc=$null; $global:run=''; $global:epDns['vpn.srv.example']=$dns; $global:upIps=$up; $global:badList='' }
function Bld2([string]$list='1.1.1.0/24'){ $bs=Read-AwgConf $F.Base; $script:EndpointIps=@(); $ip=Resolve-Endpoint $bs.EpHost; [pscustomobject]@{Text=(Build-AwgText $bs.Lines @($list) "${ip}:$($bs.EpPort)");Count=1;EndpointIp=$ip;EndpointIps=@($script:EndpointIps);EndpointHost=$bs.EpHost;Sig='s';NoVpn=$false} }
Try-T 'ответ DNS-фильтра 0.0.0.0 и адрес самого ПК отбрасываются' { (Select-ServerIps @('0.0.0.0','127.0.0.1','198.51.100.10','10.0.0.5')) -join ',' -eq '198.51.100.10' -or ((Select-ServerIps @('0.0.0.0','127.0.0.1','198.51.100.10','10.0.0.5')) -join ',') -eq '198.51.100.10' }
Try-T 'сервер только в локальной сети - годится' { ((Select-ServerIps @('0.0.0.0','192.168.1.5')) -join ',') -eq '192.168.1.5' }
Try-T 'vpn: первый адрес молчит - подключился по второму' { Srv @('198.51.100.10','198.51.100.20') @('198.51.100.20'); Switch-Tunnel; (Read-AwgConf $F.Current).EpHost -eq '198.51.100.20' -and (Has 'VPN подключён') }
Try-T 'vpn: сервер молчит - VPN остаётся включённым и сказано, что дальше' { Srv @('198.51.100.10') @(); Switch-Tunnel; $global:svc -eq 'Running' -and (Has 'VPN оставляю включённым') -and (Has 'Раз в 10 минут') }
Try-T 'vpn: сервер ответил, а DNS нет - VPN не гасится' { Srv @('198.51.100.10') @('198.51.100.10'); $global:badList='KEYa='; Switch-Tunnel; $global:svc -eq 'Running' -and (Has 'VPN подключён, но не всё в порядке') }
Try-T 'адрес узнать не вышло - VPN всё равно включён' { Srv @() @(); Switch-Tunnel; $global:svc -eq 'Running' }
Try-T 'действующий адрес не меняется, если он ещё в ответе DNS' { Srv @('198.51.100.20','198.51.100.10') @('198.51.100.10'); $global:svc='Running'; $global:run=[IO.File]::ReadAllText($F.Current); (Resolve-Endpoint 'vpn.srv.example') -eq '198.51.100.10' }
Try-T 'применение: другой адрес того же сервера вместо отката' { Srv @('198.51.100.10') @('198.51.100.10'); $r1=Invoke-TunnelApply (Bld2); $global:epDns['vpn.srv.example']=@('198.51.100.30','198.51.100.31'); $global:upIps=@('198.51.100.31'); $global:svc=$null; $r=Invoke-TunnelApply (Bld2 '2.2.2.0/24'); $r1 -eq 'ok' -and $r -eq 'ok' -and (Read-AwgConf $F.Current).EpHost -eq '198.51.100.31' -and (Read-AwgConf $F.Current).Allowed -contains '2.2.2.0/24' -and (Get-State).EndpointIp -eq '198.51.100.31' }
Try-T 'блокировка пропускает все адреса сервера' { Srv @('198.51.100.10','198.51.100.20') @('198.51.100.20'); [void](Invoke-TunnelApply (Bld2)); Has 'сервер .*198\.51\.100\.10, 198\.51\.100\.20|сервер .*198\.51\.100\.20' }
Try-T 'сервер отвечает, а сайты с новым списком - нет: вернулся прошлый список' { Srv @('198.51.100.10') @('198.51.100.10'); [void](Invoke-TunnelApply (Bld2)); $global:badList='2.2.2.0/24'; $r=Invoke-TunnelApply (Bld2 '2.2.2.0/24'); $r -eq 'rolledback' -and (Read-AwgConf $F.Current).Allowed -contains '1.1.1.0/24' -and (Has 'С прошлым списком сайты открываются') }
Try-T 'и с прошлым не открываются: остаётся новый, дело не в списке' { Srv @('198.51.100.10') @('198.51.100.10'); [void](Invoke-TunnelApply (Bld2)); $global:badList='KEYa='; $r=Invoke-TunnelApply (Bld2 '2.2.2.0/24'); $r -eq 'warn' -and (Read-AwgConf $F.Current).Allowed -contains '2.2.2.0/24' -and (Has 'дело не в нём') -and -not (Test-LockdownActive) }
Try-T 'самое первое подключение не удалось - VPN выключен, как раньше' { Srv @('198.51.100.10') @(); Remove-Item $F.Current; $r=Invoke-TunnelApply (Bld2); $r -eq 'failed' -and $null -eq $global:svc }
Try-T 'автообновление: сервер молчит - «с замечаниями», VPN включён' { Srv @('198.51.100.10') @('198.51.100.10'); [void](Invoke-TunnelApply (Bld2)); $global:upIps=@(); $script:Auto=$true; $script:AutoProblems.Clear(); function script:Build-TunnelConf{Bld2 '3.3.3.0/24'}; function script:Show-BuildSummary{}; Update-TunnelList; $script:Auto=$false; Load 'Build-TunnelConf','Show-BuildSummary'; $script:AutoProblems[0].Level -eq 'warn' -and $script:AutoProblems[0].Reason -match 'ждёт' -and $global:svc -eq 'Running' }

Try-T 'другие адреса сервера вырезаны и из стоп-листа; лишнего перезапуска VPN из-за них нет' { Srv @('198.51.100.10','198.51.100.20') @('198.51.100.10'); W $F.StopIps '198.51.100.0/24'; $b=Build-TunnelConf; [void](Invoke-TunnelApply $b); $global:screen.Clear(); $p=Get-StopPlan; $x=@($p.Parts[0].Addresses|%{Get-V4Bounds $_}); -not (Test-InAllowed '198.51.100.20' $x) -and -not (Test-InAllowed '198.51.100.10' $x) -and (Test-InAllowed '198.51.100.21' $x) -and (Get-StopGapCount $p.Parts[0].Addresses) -eq 0 }

S '5. Присмотр за VPN (раз в 10 минут)'
Try-T 'сервер отвечает - ничего не делает' { Srv @('198.51.100.10') @('198.51.100.10'); $global:svc='Running'; $global:run=[IO.File]::ReadAllText($F.Current); $global:ops=@(); Invoke-TunnelRetry; -not @($global:ops -match 'awg').Count }
Try-T 'VPN выключен - не включает' { Srv @('198.51.100.10') @(); $global:ops=@(); Invoke-TunnelRetry; $null -eq $global:svc -and -not @($global:ops -match 'awg').Count }
Try-T 'адрес прежний и единственный - ждёт без перезапуска, в журнале одна запись' { Srv @('198.51.100.10') @(); $global:svc='Running'; $global:run=[IO.File]::ReadAllText($F.Current); $global:ops=@(); Invoke-TunnelRetry; Invoke-TunnelRetry; -not @($global:ops -match 'awg').Count -and ([regex]::Matches([IO.File]::ReadAllText($LogFile),'адрес прежний')).Count -eq 1 }
Try-T 'адрес сменился - переподключён' { Srv @('198.51.100.40') @('198.51.100.40'); $global:svc='Running'; $global:run=[IO.File]::ReadAllText($F.Current); Invoke-TunnelRetry; (Read-AwgConf $F.Current).EpHost -eq '198.51.100.40' -and (LogHas 'VPN переподключён') }
Try-T 'нет самой сети - не трогает' { Srv @('198.51.100.40') @('198.51.100.40'); $global:svc='Running'; $global:run=[IO.File]::ReadAllText($F.Current); $global:defroute=''; $global:ops=@(); Invoke-TunnelRetry; $global:defroute='Ethernet 4'; -not @($global:ops -match 'awg').Count }
Try-T 'задание одно, раз в 10 минут, второй раз не создаётся' { Fresh; Base; Confirm-WatchTask; Confirm-WatchTask; $global:tasks.Contains($WatchTaskName) -and @($global:ops -match 'task\+ ').Count -eq 1 -and $WatchMinutes -eq 10 }
Try-T 'журнал AmneziaWG при этом читается раз в час' { Fresh; $a=Test-OutagesDue; W $F.Outages (@{Last='';Open='';Checked=(Get-Date).AddMinutes(-20).ToString('yyyy-MM-dd HH:mm');List=@()}|ConvertTo-Json); $a -and -not (Test-OutagesDue) }

S '6. Простой, DNS через туннель, последний адрес подсети'
$readWas=${function:Read-AwgStatus}
$global:ages=[Collections.Queue]::new(); function Read-AwgStatus { $a=if($global:ages.Count -gt 1){$global:ages.Dequeue()}else{$global:ages.Peek()}; [pscustomobject]@{Running=$true;Up=$true;HandshakeAge=$a;Rx=0;Tx=0;Endpoint='x'} }
$global:tcpN=0; function Test-Tcp($ip,$p,$ms){ $global:tcpN++; $true }
Try-T 'рукопожатие старое, но сервер на месте: связь есть' { $script:WokeAt=[datetime]::MinValue; $global:ages.Clear(); 400,400,2|%{$global:ages.Enqueue($_)}; $global:tcpN=0; $s=Get-AwgStatus; $s.HandshakeAge -eq 2 -and $global:tcpN -eq 1 -and (Test-FreshHandshake $s) }
Try-T 'связи правда нет: так и сказано, и не проверяется при каждой отрисовке' { $script:WokeAt=[datetime]::MinValue; $global:ages.Clear(); $global:ages.Enqueue(400); $global:tcpN=0; $a=Get-AwgStatus; $b=Get-AwgStatus; $a.HandshakeAge -eq 400 -and $global:tcpN -eq 1 -and (Get-VpnStateText) -match 'СЕРВЕР НЕ ОТВЕЧАЕТ' }
Set-Item function:Read-AwgStatus $readWas
Load 'Test-TunnelHealthy'
Try-T 'один потерянный ответ DNS - ещё не «DNS не отвечает»' { Fresh; Base; $global:link=$true; function script:Get-RouteAlias{'vpntools'}; $global:try=0; function script:Resolve-A($n,$s){ $global:try++; if($global:try -lt 3){@()}else{@('203.0.113.9')} }; function script:Read-AwgStatus{[pscustomobject]@{Running=$true;Up=$true;HandshakeAge=3;Rx=0;Tx=0;Endpoint='x'}}; $h=Test-TunnelHealthy 5; $h.Ok -and $global:try -eq 3 }
Try-T 'под аварийной блокировкой DNS спрашивается один раз: блокировка не затягивается' { $global:try=0; function script:Resolve-A($n,$s){ $global:try++; @() }; $script:LockdownStart=Get-Date; [void](Test-TunnelHealthy 5); $script:LockdownStart=$null; $global:try -eq 1 }
Load 'Invoke-RawDnsBatch'; $batch=${function:Invoke-RawDnsBatch}
Try-T 'запрос о своём домене привязан к адресу туннеля' { $global:from=@(); function script:Get-NetIPAddress($InterfaceAlias,$AddressFamily){ if($InterfaceAlias -eq 'vpntools'){[pscustomobject]@{IPAddress='10.8.0.2'}} }; function script:Invoke-RawDnsBatch($n,$s,$f){ $global:from+=$f; [pscustomobject]@{Ips=@{'a.example'=@('203.0.113.5')};Silent=@()} }; $r=Resolve-Many @('a.example') @([pscustomobject]@{Name='Q';Ip='9.9.9.9'}); Set-Item function:script:Invoke-RawDnsBatch $batch; $r.Ips['a.example'] -contains '203.0.113.5' -and ($global:from -join ',') -eq '10.8.0.2' }
Try-T 'туннель пропал посередине - запрос не отправляется' { function script:Get-NetIPAddress{}; function script:Get-RouteAlias{'Ethernet 4'}; $r=Resolve-Many @('a.example') @([pscustomobject]@{Name='Q';Ip='9.9.9.9'}); @($r.Ips['a.example']).Count -eq 0 -and @($r.Silent).Count -eq 0 }
Try-T 'запрос с чужого адреса не уходит вовсе' { Load 'Get-RawDnsAnswer'; -not (Get-RawDnsAnswer 'a.example' '127.0.0.1' '203.0.113.77').Answered }
function Set64([string[]]$ips){ $h=New-Object 'System.Collections.Generic.HashSet[uint64]'; $ips|%{[void]$h.Add([uint64](Get-V4Bounds $_).S)}; ,$h }
Try-T 'соседние адреса сайтов не склеиваются так, что последний недоступен' { $c=ConvertTo-Cidrs (Merge-Ranges @((Get-V4Bounds '5.5.5.4'),(Get-V4Bounds '5.5.5.5'))) (Set64 '5.5.5.4','5.5.5.5'); ($c -join ',') -eq '5.5.5.4/32,5.5.5.5/32' }
Try-T 'сайт на конце чужой подсети выделен, подсеть цела' { $c=ConvertTo-Cidrs @(Get-V4Bounds '5.5.5.0/24') (Set64 '5.5.5.255'); $m=Merge-Ranges @($c|%{Get-V4Bounds $_}); $c -contains '5.5.5.255/32' -and $c.Count -eq 9 -and $m.Count -eq 1 -and (Format-IPv4 $m[0].S) -eq '5.5.5.0' -and (Format-IPv4 $m[0].E) -eq '5.5.5.255' }
Try-T 'остальные подсети не дробятся' { ((ConvertTo-Cidrs @((Get-V4Bounds '5.5.5.0/24'),(Get-V4Bounds '7.0.0.0/8')) (Set64 '5.5.5.7')) -join ',') -eq '5.5.5.0/24,7.0.0.0/8' }
$pol=${function:Resolve-A}
Load 'Get-RouteAlias'

S '7. Стоп-лист: 2-7, исключения, широкие диапазоны, источники'
function Disable-NetFirewallRule { param([Parameter(ValueFromPipeline)]$i) process{ $i.Enabled='False' } }
function Enable-NetFirewallRule { param([Parameter(ValueFromPipeline)]$i) process{ $i.Enabled='True' } }
function Resolve-A($n,$s){ @('203.0.113.9') }
function StopOn { Fresh; Base; W $F.StopIps '6.6.6.6'; [void](Install-StopRules); $global:screen.Clear() }
Try-T 'на время: правила выключены, время записано, задания есть, шапка красная' { StopOn; Ask ''; Switch-StopRules; $global:fw[0].Enabled -eq 'False' -and [math]::Abs(((Get-PauseEnd 'StopPause')-(Get-Date)).TotalMinutes-30) -le 1 -and $global:tasks.Contains($WatchTaskName) -and (Get-StopStateText) -match 'ВЫКЛЮЧЕНА до ' }
Try-T 'час прошёл - включается сам' { Set-StateValue 'StopPause' (Get-Date).AddMinutes(-1).ToString('yyyy-MM-dd HH:mm'); Resume-Pauses; $global:fw[0].Enabled -eq 'True' -and "$((Get-State).StopPause)" -eq '' -and (Has 'Стоп-лист включён') }
Try-T 'время не вышло - не трогается' { StopOn; Ask '10'; Switch-StopRules; Resume-Pauses; $global:fw[0].Enabled -eq 'False' }
Try-T 'пока не включу сам: времени нет, потом Enter - включить' { StopOn; Ask '0'; Switch-StopRules; Resume-Pauses; $a=$global:fw[0].Enabled -eq 'False' -and (Get-StopStateText) -eq 'ВЫКЛЮЧЕНА'; Ask ''; Switch-StopRules; $a -and $global:fw[0].Enabled -eq 'True' }
Try-T 'часть правил выключена: «включить» включает, а не выключает остальные' { StopOn; W $F.StopList '{"a.com":["7.7.7.7"]}'; [void](Install-StopRules); $global:fw[0].Enabled='False'; Ask ''; Switch-StopRules; (Has 'включена не вся') -and -not @($global:fw|?{$_.Group -eq $StopGroup -and $_.Enabled -ne 'True'}).Count }
Try-T 'n ничего не меняет' { StopOn; Ask 'n'; Switch-StopRules; $global:fw[0].Enabled -eq 'True' }
Try-T 'автообновление не включает выключенный стоп-лист, ручное применение - включает и говорит об этом' { StopOn; Ask '3'; Switch-StopRules; $script:Auto=$true; [void](Install-StopRules); $script:Auto=$false; $a=$global:fw[0].Enabled; $global:screen.Clear(); [void](Install-StopRules); $a -eq 'False' -and @($global:fw|?{$_.Group -eq $StopGroup})[0].Enabled -eq 'True' -and (Has 'теперь он снова включён') }
Try-T 'исключение 0.0.0.0/0 и 1.2.3.4/2 не вырезает стоп-лист' { Fresh; Base; W $F.StopIps '6.6.6.6'; W $F.StopExclude "0.0.0.0/0`n1.2.3.4/2"; $p=Get-StopPlan; $p.Total -eq 1 -and (Has 'пропущено 0.0.0.0/0') }
Try-T 'исключение шире /16 - вопрос, ответ запоминается' { Fresh; Base; W $F.StopIps '6.6.6.6'; W $F.StopExclude '6.0.0.0/8'; Ask 'n'; $p=Get-StopPlan; $q=Get-StopPlan; $p.Total -eq 1 -and $q.Total -eq 1 -and $global:answers.Count -eq 0 }
Try-T 'обычное исключение работает как раньше' { Fresh; Base; W $F.StopIps '6.6.6.0/30'; W $F.StopExclude '6.6.6.1'; (Get-StopPlan).Parts[0].Addresses -notcontains '6.6.6.0/30' }
Try-T 'разрешённый 126.0.0.0/7: адреса самого ПК 127.x вырезаны' { Fresh; Set-SettingValue 'WideAllowed' @('126.0.0.0/7'); $c=Get-CleanAddresses ([pscustomobject]@{Group='g';Name='n';Raw=@('126.0.0.0/7')}) -AskWide; ($c -join ',') -eq '126.0.0.0/8' }
Try-T 'разрешённый 192.0.0.0/7 не закрывает роутер' { Set-SettingValue 'WideAllowed' @('192.0.0.0/7'); $c=Get-CleanAddresses ([pscustomobject]@{Group='g';Name='n';Raw=@('192.0.0.0/7')}) -AskWide; -not (Test-InAllowed '192.168.1.1' @($c|%{Get-V4Bounds $_})) -and (Test-InAllowed '193.1.1.1' @($c|%{Get-V4Bounds $_})) }
Try-T 'ссылку и список можно убрать: 0, потом предложено применить' { StopOn; W $F.StopUrl 'https://iplist.opencck.org/?format=amnezia&data=cidr4&site=a.com'; W $F.StopList '{"a.com":["7.7.7.7"]}'; W $F.StopNames '{"a.com":["a.com"]}'; Ask '0','y','n'; Edit-ListUrl $F.StopUrl $F.StopList; -not (Test-Path $F.StopUrl) -and -not (Test-Path $F.StopList) -and -not (Test-Path $F.StopNames) -and (Has '2-9-y') }
Try-T 'ссылки нет - «0» не предлагается' { Fresh; $global:p=''; function script:Read-ListLink($p,[switch]$Zero){$global:p="$p|$Zero";''}; Edit-ListUrl $F.TunUrl $F.TunSource; Load 'Read-ListLink'; $global:p -match 'False$' -and $global:p -notmatch '0 - убрать' }
Load 'Get-SecretDomains'
function Unprotect-Text($p){ if(-not (Test-Path $p)){return $null}; throw 'Ключ не найден' }
Try-T 'зашифрованный список не читается: добавить нельзя, старый файл цел' { Fresh; W $F.Secret 'xxx'; Ask 'n'; Edit-SecretDomains 'Stop'; [IO.File]::ReadAllText($F.Secret) -eq 'xxx' -and (Has 'не читается') }
Try-T '... «начать заново» откладывает старый, а не стирает' { Ask 'y','','n'; $global:act2=0; function script:Invoke-AfterEdit{$global:act2++}; Edit-SecretDomains 'Stop'; Load 'Invoke-AfterEdit'; (Test-Path "$($F.Secret).old") -and -not (Test-Path $F.Secret) -and $global:act2 -eq 1 }
Try-T 'правила без этих доменов не пересоздаются, прежние целы' { StopOn; $n=$global:fw[0].Name; W $F.Secret 'xxx'; $r=Install-StopRules; -not $r -and $global:fw[0].Name -eq $n -and (Has 'прежние правила остаются') }
Try-T 'туннель без них тоже не собирается' { $null -eq (Build-TunnelConf) -and (Has 'VPN остаётся с прежним') }
Remove-Item $F.Secret
function Get-SecretDomains { [pscustomobject]@{Tunnel=@();Stop=@()} }

S '8. DNS: возврат, IPv6, условия, обычный DNS на час'
$global:doh=@{}; function Get-DnsClientDohServerAddress { [CmdletBinding()]param($ServerAddress) $global:doh[$ServerAddress] }
function Set-DnsClientDohServerAddress { [CmdletBinding()]param($ServerAddress,$DohTemplate,$AllowFallbackToUdp,$AutoUpgrade) $global:doh[$ServerAddress]=[pscustomobject]@{ServerAddress=$ServerAddress;DohTemplate=$DohTemplate;AllowFallbackToUdp=$AllowFallbackToUdp;AutoUpgrade=$AutoUpgrade} }
function Add-DnsClientDohServerAddress { [CmdletBinding()]param($ServerAddress,$DohTemplate,$AllowFallbackToUdp,$AutoUpgrade) Set-DnsClientDohServerAddress $ServerAddress $DohTemplate $AllowFallbackToUdp $AutoUpgrade }
function Remove-DnsClientDohServerAddress { [CmdletBinding()]param($ServerAddress) $global:doh.Remove($ServerAddress) }
function DnsOn($v=3){ Fresh; Base; $global:svc='Running'; $global:run=[IO.File]::ReadAllText($F.Current); $global:upIps=@('198.51.100.10'); $global:doh=@{}; foreach($d in $DohStandard){ Set-DnsClientDohServerAddress $d.Ip $d.Tpl $true $false }; $global:static=''; Enable-EncryptedDns $v; $global:screen.Clear() }
Try-T '4-2-1 возвращает и настройки DoH-серверов Windows' { DnsOn; $a=$global:doh['9.9.9.9'].AutoUpgrade; Restore-Dns -NoPrompt; $a -eq $true -and $global:doh['9.9.9.9'].AutoUpgrade -eq $false -and $global:doh['9.9.9.9'].AllowFallbackToUdp -eq $true }
Try-T 'адаптер переименовали - DNS вернулся на него по номеру' { DnsOn; $j=Get-Content $F.DnsBackup -Raw|ConvertFrom-Json; $j.Adapters[0].Guid='{G1}'; W $F.DnsBackup ($j|ConvertTo-Json -Depth 5); $o=$global:na[0]; $o.Name='LAN'; $o|Add-Member InterfaceGuid '{G1}' -Force; $global:srv['LAN']=$global:srv['Ethernet 4']; Restore-Dns -NoPrompt; $r=(Has 'LAN: вернул DNS') -and -not (Test-Path $F.DnsBackup); $o.Name='Ethernet 4'; $r }
Try-T 'адаптера сейчас нет: запись сохранена, появится - DNS вернётся сам' { DnsOn; $w=$global:na; $global:na=@($w|?{$_.Name -ne 'Ethernet 4'}); Restore-Dns -NoPrompt; $a=(Test-Path $F.DnsBackup) -and (Has 'DNS не возвращён: Ethernet 4'); $global:na=$w; $global:screen.Clear(); Sync-DnsAdapters; $a -and (Has 'Ethernet 4: вернул DNS') -and -not (Test-Path $F.DnsBackup) }
Try-T '... а новое включение 4-2 эту запись не теряет' { DnsOn; $w=$global:na; $global:na=@($w|?{$_.Name -ne 'Ethernet 4'})+[pscustomobject]@{Name='Wi-Fi';ifIndex=7;HardwareInterface=$true;InterfaceDescription='w';Status='Up';MacAddress='';PermanentAddress=''}; Restore-Dns -NoPrompt; Enable-EncryptedDns 3; $al=@((Get-Content $F.DnsBackup -Raw|ConvertFrom-Json).Adapters.Alias); $global:na=$w; $al -contains 'Ethernet 4' -and $al -contains 'Wi-Fi' }
Try-T 'IPv6, выключенный через 4-5, помнится для полного сброса' { Fresh; $global:v6['Ethernet 4']=$true; Ask 'y'; Invoke-CheckIPv6; $a=@((Get-State).V6Off) -contains 'Ethernet 4'; Ask 'y'; Invoke-CheckIPv6; $a -and -not @((Get-State).V6Off|?{$_}).Count }
Try-T 'полный сброс включает его обратно' { Fresh; $global:v6['Ethernet 4']=$true; Ask 'y'; Invoke-CheckIPv6; Invoke-FullResetSteps; $global:v6['Ethernet 4'] -eq $true }
Try-T 'нет адаптеров: политика не пишется' { Fresh; $w=$global:na; $global:na=@(); Enable-EncryptedDns 3; $global:na=$w; $null -eq $global:pol -and (Has 'Ничего не изменено') }
Try-T 'ПК в домене: предупреждение и вопрос, «n» ничего не меняет' { Fresh; function script:Get-CimInstance { [CmdletBinding()]param($ClassName,$Namespace,$Filter) [pscustomobject]@{PartOfDomain=$true;Domain='corp.example'} }; Ask 'n'; Enable-EncryptedDns 3; function script:Get-CimInstance { [CmdletBinding()]param($ClassName,$Namespace,$Filter) }; $null -eq $global:pol -and (Has 'в домене организации') }
Try-T 'DNS не ответил при работающем VPN: предложено вернуть' { Fresh; Base; $global:svc='Running'; $global:run=[IO.File]::ReadAllText($F.Current); $global:upIps=@('198.51.100.10'); function script:Resolve-A{@()}; Ask 'y'; Enable-EncryptedDns 3; function script:Resolve-A{@('203.0.113.9')}; $null -eq $global:pol }
Try-T '7-2: обычный DNS на время, стоп-лист не тронут' { DnsOn; W $F.StopIps '6.6.6.6'; [void](Install-StopRules); Ask ''; Switch-PlainDns; $null -eq $global:pol -and [math]::Abs(((Get-PauseEnd 'DnsPause')-(Get-Date)).TotalMinutes-30) -le 1 -and (Get-DnsEncText) -match 'обычный до .*потом шифрованный' -and @($global:fw|?{$_.Group -eq $StopGroup -and $_.Enabled -eq 'True'}).Count -eq 1 }
Try-T 'час прошёл - вернулся прежний вариант, без вопросов' { Set-StateValue 'DnsPause' (Get-Date).AddMinutes(-1).ToString('yyyy-MM-dd HH:mm'); Resume-Pauses; $global:pol -eq 3 -and (Get-DnsVariant) -eq 3 -and "$((Get-State).DnsPause)" -eq '' }
Try-T 'вернуть раньше: 4-4-1 предлагает, 4-2-1 отменяет возврат' { DnsOn; Ask '2'; Switch-Port53; Ask 'y'; Switch-Port53; $a=$global:pol -eq 3; Ask '2'; Switch-Port53; $script:PreChoice='1'; Set-DnsVariant; $a -and "$((Get-State).DnsPause)" -eq '' }
Try-T '4-4-1, ответ 1: порт 53 открыт, Windows остаётся на шифрованном' { DnsOn; Ask '1'; Switch-Port53; (Get-Dns53State) -eq 'ОТКРЫТ' -and $global:pol -eq 3 }
Try-T 'сервер с автоматическим DoH - «шифруется», DNS по IPv6 тоже учтён' { Fresh; $global:doh=@{'9.9.9.9'=[pscustomobject]@{AutoUpgrade=$true;AllowFallbackToUdp=$false}}; $global:srv['Ethernet 4']=@('9.9.9.9'); $a=(Get-DnsEncryption) -eq 'adapter'; $global:v6['Ethernet 4']=$true; function script:Get-DnsClientServerAddress{ [CmdletBinding()]param($InterfaceAlias,$AddressFamily) [pscustomobject]@{ServerAddresses=$(if($AddressFamily -eq 'IPv6'){@('2a00::53','fec0:0:0:ffff::1')}else{@('9.9.9.9')})} }; $b=Get-DnsEncryption; $n=@((Get-AdapterDohState).Servers).Count; function script:Get-DnsClientServerAddress{ [CmdletBinding()]param($InterfaceAlias,$AddressFamily) [pscustomobject]@{ServerAddresses=@($global:srv[$InterfaceAlias]|?{$_})} }; $a -and $b -eq 'partial' -and $n -eq 2 }

S '9. Автообновление'
$global:state='Ready'; function Start-ScheduledTask { param($TaskPath,$TaskName) }
Try-T 'пропущено - повтор через час, и так до трёх раз' { Fresh; $script:Auto=$true; $script:Retry=$false; Start-AutoRun; Add-AutoProblem 'skip' 'VPN выключен'; [void](Complete-AutoRun); $a=$global:tasks[$RetryTaskName].Actions[0].Arguments -match '-Auto -Retry$'; $script:Retry=$true; $n=1; while($global:tasks.Contains($RetryTaskName) -and $n -lt 9){ $global:tasks.Remove($RetryTaskName); $n++; Start-AutoRun; Add-AutoProblem 'skip' 'x'; [void](Complete-AutoRun) }; $script:Auto=$false; $script:Retry=$false; $a -and $n -eq 4 -and (Get-RetryText) -eq '' }
Try-T 'удалось - повтор убран' { Fresh; $script:Auto=$true; Start-AutoRun; Add-AutoProblem 'skip' 'x'; [void](Complete-AutoRun); $a=(Get-RetryText) -match '^повтор'; Start-AutoRun; [void](Complete-AutoRun); $script:Auto=$false; $a -and -not $global:tasks.Contains($RetryTaskName) -and (Get-RetryText) -eq '' }
function TaskWith($st,$idle){ Fresh; $global:tasks[$TaskName]=[pscustomobject]@{State=$st;Settings=[pscustomobject]@{RunOnlyIfIdle=$idle}} }
Try-T '5-4: задание ждёт простоя - так и сказано' { TaskWith 'Queued' $true; Invoke-ScheduleNow; (Has 'Задание ждёт: .*не работаешь за ПК') -and (Has '5-1-y') -and -not (Has '\[OK\]') }
Try-T '5-4: запустилось' { TaskWith 'Running' $false; Invoke-ScheduleNow; Has 'Обновление идёт' }

S '10. Полная проверка: браузеры и задания'
Try-T 'браузер со своим DNS найден; обычный - нет' { $b="$dir/la"; $env:LOCALAPPDATA=$b; $env:APPDATA="$dir/ra"; foreach($x in 'Google/Chrome','Microsoft/Edge'){[void](New-Item -ItemType Directory "$b/$x/User Data" -Force)}; Load 'Get-BrowserDns'; $txt=(${function:Get-BrowserDns}).ToString() -replace '\\\\','/' -replace "(Google|Microsoft|Yandex|BraveSoftware|Mozilla|Firefox)\\",'$1/' -replace '\\User Data\\Local State','/User Data/Local State'; $fn=[scriptblock]::Create($txt); W "$b/Google/Chrome/User Data/Local State" '{"a":1,"dns_over_https":{"mode":"secure","templates":"https://x/"}}'; W "$b/Microsoft/Edge/User Data/Local State" '{"dns_over_https":{"mode":"automatic"}}'; [void](New-Item -ItemType Directory "$dir/ra/Mozilla/Firefox/Profiles/p1" -Force); W "$dir/ra/Mozilla/Firefox/Profiles/p1/prefs.js" 'user_pref("network.trr.mode", 3);'; ((& $fn) -join ',') -match 'Chrome' -and ((& $fn) -join ',') -notmatch 'Edge' }
$global:taskCode=0; function Get-ScheduledTaskInfo { param([Parameter(ValueFromPipeline)]$i) process{ [pscustomobject]@{LastTaskResult=$global:taskCode} } }
Try-T 'фоновое задание кончилось ошибкой - замечание; работает или ещё не запускалось - нет' { Fresh; $global:tasks[$WatchTaskName]=[pscustomobject]@{x=1}; $script:CheckNotes=New-Object System.Collections.Generic.List[string]; $global:taskCode=1; Test-BackgroundTasks; $a=$script:CheckNotes.Count; $global:taskCode=267011; Test-BackgroundTasks; $n=$script:CheckNotes.Count; $script:CheckNotes=$null; $a -eq 1 -and $n -eq 1 }

S '11. Мастер'
Load 'Invoke-Wizard'
$global:did=@()
foreach($fn1 in 'Set-WorkMode','Set-RouterDns','Set-SystemDnsMode','Select-Adapters','Show-AdapterView','Enable-Schedule','Set-DnsVariant','Import-AwgConf','Update-TunnelList','Invoke-FullCheck'){ Set-Item "function:script:$fn1" ([scriptblock]::Create("`$global:did+='$fn1'")) }
function Invoke-WizardStopList($a,$b){ Write-Step $a $b 'Стоп-лист' @(); $global:did+='Стоп' }
function Get-RouterQuestion { [pscustomobject]@{Need=$false;Why='x'} }
Try-T 'DNS - последним, после стоп-листа и автообновления' { Fresh; Base; $global:svc='Running'; $global:run=[IO.File]::ReadAllText($F.Current); $global:upIps=@('198.51.100.10'); $global:did=@(); function script:Confirm-Action($q){ $q -match 'автообновление' }; Invoke-Wizard; $o=$global:did -join ','; $o -match 'Стоп,Enable-Schedule,Set-DnsVariant,Invoke-FullCheck' -and [int](Get-State).WizardStep -eq 0 }
Try-T 'обрыв: мастер продолжает с того же шага' { Fresh; Base; $global:did=@(); Set-StateValue 'WizardStep' 10; function script:Confirm-Action($q){ $global:lastQ+=$q; $q -match 'Продолжить с него|автообновление' }; $global:lastQ=''; $global:svc='Running'; $global:run=[IO.File]::ReadAllText($F.Current); Invoke-Wizard; $global:lastQ -match 'остановился на шаге 10' -and ($global:did -join ',') -eq 'Стоп,Enable-Schedule,Set-DnsVariant,Invoke-FullCheck' }
Try-T 'VPN не подключён - DNS мастер не меняет' { Fresh; Base; $global:did=@(); $global:svc=$null; Set-StateValue 'WizardStep' 12; function script:Confirm-Action($q){ $q -match 'Продолжить' }; Invoke-Wizard; $global:did -notcontains 'Set-DnsVariant' -and (Has 'поэтому DNS пока не меняю') }
