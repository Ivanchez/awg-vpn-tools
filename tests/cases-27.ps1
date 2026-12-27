# Версия 2.7: «vpn», порядок прав, задание «VPN после входа», стоп-лист в туннеле, один IP, «Проверить сайт», аудит, усохший список, скорость меню
$realResolve=$null
$ast=[Management.Automation.Language.Parser]::ParseFile($Src,[ref]$null,[ref]$null)
function Load([string[]]$names){ foreach($d in $ast.FindAll({param($a) $a -is [Management.Automation.Language.FunctionDefinitionAst] -and $a.Name -in $names},$true)){ . ([scriptblock]::Create(($d.Extent.Text -replace "^function ",'function script:'))) } }
function Has($rx){ [bool]($global:screen -match $rx) }
function Try-T($name,[scriptblock]$b){ try { $r=& $b; T $name ([bool]($r|Select-Object -Last 1)) } catch { T $name $false "$_" } }
function Get-NetIPAddress{}
$script:SnapLogged=$true

S '1. vpn из подменю'
$global:did=@(); function Show-Menu { param($Title,$Items,$Intro,[switch]$Main,$Path,[switch]$HeadOnly) if($global:ended){return}; $global:did+="$(if($HeadOnly){"шапка"}else{"экран"}):$(if($Path){$Path}else{'главное'})" }
$global:lines=[Collections.Queue]::new(); function Read-MenuLine($p){ if(-not $global:lines.Count){$global:ended=$true;throw 'конец ввода'}; $global:lines.Dequeue() }
function Switch-Tunnel{$global:did+='VPN'}; function Invoke-FullCheck{$global:did+='проверка'}
function Go([string[]]$l){ $global:ended=$false; $global:did=@(); $script:Jump=$null; $global:lines.Clear(); $l|%{$global:lines.Enqueue($_)}; try{Invoke-Menu 'Главное' $MenuMain 'main' -Main}catch{}; $global:did -join ' ' }
Reset-All
Try-T 'vpn в разделе 7: VPN переключён, остаёмся в 7' { (Go '7','vpn') -eq 'экран:главное экран:7 VPN шапка:7' }
Try-T 'с приставкой «7-0-1» то же самое' { (Go '7','7-0-1') -eq 'экран:главное экран:7 VPN шапка:7' }
Try-T '3 запускает проверку, не выходя' { (Go '4','3') -eq 'экран:главное экран:4 проверка' }
Try-T '0-2 открывает раздел 2, 0-3 - проверка' { (Go '7','0-2') -eq 'экран:главное экран:7 экран:2' -and (Go '7','0-3') -eq 'экран:главное экран:7 проверка' }
Try-T '«0» по-прежнему назад' { (Go '7','0') -eq 'экран:главное экран:7 экран:главное' }
Try-T '«vpn» в главном меню = пункт 1' { (Go 'vpn') -eq 'экран:главное VPN шапка:главное' }
W $F.Settings '{"Mode":"stoponly"}'
Try-T 'в режиме «только стоп-лист» vpn отклоняется' { (Go '7','vpn') -eq 'экран:главное экран:7' -and (Has 'скрыт') }

S '2. Порядок исправления прав'
Reset-All; $env:ProgramFiles=Split-Path $dir -Parent
$global:icacls=@(); function icacls.exe { $global:icacls+=,($args -join ' '); $global:unsafe=@() }
$global:unsafe=@('x'); $global:answers.Enqueue('y'); Confirm-FixRights
$o=$global:icacls|?{$_ -match ([regex]::Escape($dir))}|Select-Object -First 2
Try-T 'сначала /setowner, потом /reset' { $o[0] -match '/setowner' -and $o[1] -match '/reset' }
$env:ProgramFiles="$dir/pf"

S '3. Задание «VPN после входа»'
function Cur($ip){ W $F.Current (Conf 'KEYa=' 'PUBa=' "${ip}:443") }
function Base($h){ W $F.Base (Conf 'KEYa=' 'PUBa=' "${h}:443") }
Reset-All; Base 'new.example.org'; Cur '198.51.100.10'; $global:svc='Running'; $global:run=[IO.File]::ReadAllText($F.Current); $global:aliveKeys=@('KEYa=@198.51.100.77:443')
Try-T 'сменился IP: узнан заново, VPN переподключён' { Invoke-TunnelCheck; (Read-AwgConf $F.Current).EpHost -eq '198.51.100.77' -and $global:svc -eq 'Running' }
$global:ops=@()
Try-T 'сервер отвечает: ничего не трогает' { Invoke-TunnelCheck; @($global:ops|?{$_ -match 'awg'}).Count -eq 0 }
$global:svc=$null; $global:ops=@()
Try-T 'VPN выключен: не включает' { Invoke-TunnelCheck; $null -eq $global:svc -and @($global:ops|?{$_ -match 'awg'}).Count -eq 0 }
Cur '198.51.100.10'; $global:svc='Running'; $global:run=[IO.File]::ReadAllText($F.Current); $global:aliveKeys=@(); $global:dns['new.example.org']=$null
Try-T 'IP узнать не вышло: VPN остаётся включённым' { Invoke-TunnelCheck; $global:svc -eq 'Running' }
$global:dns['new.example.org']='198.51.100.77'
Try-T 'задание создаётся при входе от SYSTEM' { Confirm-TunnelTask; $t=$global:tasks['VPN после входа']; $t -and $t.Principal.UserId -eq 'S-1-5-18' -and $t.Actions[0].Arguments -match '-CheckTunnel' }
$global:unsafe=@('x')
Try-T 'скрипт могут подменить: задание убирается' { Confirm-TunnelTask; -not $global:tasks['VPN после входа'] }

S '4. Стоп-лист в туннель-листе'
function Allowed($b){ $v=Get-IPv4Int $b; $c=(Build-TunnelConf); $al=@(($c.Text -split "`r?`n"|?{$_ -match '^AllowedIPs'}) -replace '^AllowedIPs\s*=\s*' -split '\s*,\s*'); [bool]@($al|?{$x=Get-V4Bounds $_; $x -and $x.S -le $v -and $x.E -ge $v}).Count }
Reset-All; Base 'new.example.org'; W $F.StopIps '203.0.113.5 203.0.113.9'; W $F.StopExclude '203.0.113.9'
Try-T 'адрес только из раздела 4 идёт в туннель' { Allowed '203.0.113.5' }
Try-T 'исключение (2-6) в туннель не идёт' { -not (Allowed '203.0.113.9') }
W $F.Current ((Conf 'KEYa=' 'PUBa=' '198.51.100.77:443') -replace 'AllowedIPs = \S+','AllowedIPs = 9.9.9.0/24'); $global:upd=0; function Update-TunnelList([switch]$NoPrompt){ $global:upd++ }
$global:svc='Running'
Try-T '2-9 с новым адресом обновляет туннель' { Invoke-ApplyStop; $global:upd -eq 1 }
W $F.Current ((Conf 'KEYa=' 'PUBa=' '198.51.100.77:443') -replace 'AllowedIPs = \S+','AllowedIPs = 203.0.113.0/24')
$global:upd=0
Try-T '2-9 без новых адресов VPN не трогает' { Invoke-ApplyStop; $global:upd -eq 0 -and (Has 'Стоп-лист обновлён') }
W $F.StopIps '192.0.2.200'; $global:svc=$null; $global:upd=0
Try-T 'VPN выключен: не включает, напоминает про 2-9' { Invoke-ApplyStop; $global:upd -eq 0 -and (Has 'vpn,2-9-y') }

S '5. Один IP на оба списка'
Load 'Resolve-OwnDomains','Clear-DnsMemo'
$global:q=0; function Get-TunnelResolvers{ @() }; function Test-SystemDnsAllowed{$true}; function Resolve-Many($n,$t,[switch]$UseSystem){ $h=@{}; foreach($x in $n){ $global:q++; $h[$x]=@("203.0.113.$($global:q)") }; [pscustomobject]@{Ips=$h;Silent=@()} }; function Get-DnsCache{@{}}; function Save-DnsCache($h){}
$script:DnsMemo=@{}
Try-T 'домен из обоих списков получает один IP' { $a=Resolve-OwnDomains @('a.example') @() 't'; $b=Resolve-OwnDomains @('a.example') @() 's'; $global:q -eq 1 -and "$($a.Ips)" -eq "$($b.Ips)" }

S '6. Проверить сайт'
$global:na+=[pscustomobject]@{Name='othervpn';PermanentAddress='';MacAddress='';InterfaceDescription='TAP adapter';ifIndex=11;HardwareInterface=$false;Status='Up'}
$global:route='Ethernet 4'; function Get-RouteAlias($ip){ $global:route }; function Test-Tcp($a,$b,$c){ $true }
function Ti($stop){ $global:screen.Clear(); [void](Test-TargetIp '203.0.113.5' $stop @() 'm') }
Reset-All
$on=@([pscustomobject]@{Rule='r';Entry='203.0.113.5';On=$true}); $off=@([pscustomobject]@{Rule='r';Entry='203.0.113.5';On=$false})
Try-T 'напрямую при включённом правиле - красное, как было' { Ti $on; Has 'НЕ заблокировано' }
Try-T 'Л3: пауза стоп-листа названа паузой' { Ti $off; (Has 'стоп-лист выключен') -and -not (Has 'НЕ заблокировано') }
$global:route='othervpn'
Try-T 'Л2: другой VPN - без ложного красного' { Ti $on; (Has 'другой VPN') -and -not (Has 'НЕ заблокировано') }
$global:route=$TunnelName
Try-T 'Л1: через VPN и не в стоп-листе - «работает»' { Ti @(); Has 'Идёт через VPN, открывается' }

S '7. Аудит 4-4-2'
$global:audit='No Auditing'; function auditpol.exe { if($args -contains '/get'){ 'Machine Name,Policy Target,Subcategory'; ''; "PC,System,x,$($global:audit)" } elseif($args -contains '/failure:enable'){$global:audit='Failure'} else {$global:audit='No Auditing'} }
function Get-Port53Hits($s){ @{} }; function Test-KeyPressed{ $true }; function Get-Dns53State{'закрыт'}
Reset-All
Try-T 'после 4-4-2 аудит выключен' { Watch-Port53; $global:audit -eq 'No Auditing' }
$global:audit='Failure'
Try-T 'чужой включённый аудит не трогается' { Watch-Port53; $global:audit -eq 'Failure' }
Try-T 'окно закрыли посередине: следующий запуск выключает' { Set-StateValue 'AuditOn' $true; Repair-Audit; $global:audit -eq 'No Auditing' -and -not (Get-State).AuditOn }

S '8. Усохший список'
function J($n){ '{"s":['+((1..$n|%{'"203.0.113.'+$_+'"'}) -join ',')+']}' }
$global:json=''; function Get-UrlText($u){ $global:json }
$lp=$F.StopList
function Put($n){ $global:json=J $n; Save-ListFromUrl 'http://x' $lp }
Reset-All; Remove-Item "$lp*" -ErrorAction SilentlyContinue; [void](Put 10); $first=[IO.File]::ReadAllText($lp)
$script:Auto=$true
Try-T 'автообновление: урезанный список не принят' { -not (Put 3) -and [IO.File]::ReadAllText($lp) -eq $first }
$script:Auto=$false; $global:answers.Enqueue('n')
Try-T 'вручную спрашивает; «n» оставляет прежний' { -not (Put 3) -and [IO.File]::ReadAllText($lp) -eq $first -and $global:answers.Count -eq 0 }
[void](Put 9); [void](Put 9)
Try-T 'повторное скачивание не стирает копию для 7-8' { [IO.File]::ReadAllText("$lp.bak") -eq $first }
$global:answers.Enqueue('y')
Try-T '«y» заменяет' { (Put 2) -and [IO.File]::ReadAllText($lp) -eq (J 2) }

S '9. Меню запоминает медленные ответы'
Load 'Show-Menu','Get-Snap'
function Show-Header { [void](Get-GroupRules $StopGroup); [void](Get-ScheduleText) }
Reset-All
$global:slow=0; function Find-ScheduleText { $global:slow++; 'x' }
$script:SnapKeep=$null
Try-T 'повторная отрисовка не переспрашивает' { Show-Menu 'x' @() @() -Path '7'; Show-Menu 'x' @() @() -Path '7'; $global:slow -eq 1 }
Try-T 'после действия спрашивает заново' { $global:slow=0; $script:SnapKeep=$null; Show-Menu 'x' @() @() -Path '7'; Invoke-MenuItem @('1','t',{}) '7'; Show-Menu 'x' @() @() -Path '7'; $global:slow -eq 2 }
Try-T 'правила брандмауэра всегда свежие' { $script:SnapKeep=$null; Show-Menu 'x' @() @() -Path '4'; $script:SnapKeep -and -not $script:SnapKeep.ContainsKey('брандмауэр') }
