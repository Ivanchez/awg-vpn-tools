S 'Расчётные функции'
T 'границы /24' ((Get-V4Bounds '1.2.3.77/24').S -eq (Get-IPv4Int '1.2.3.0') -and (Get-V4Bounds '1.2.3.77/24').E -eq (Get-IPv4Int '1.2.3.255'))
T 'маска 255.255.254.0' ((Get-V4Bounds '10.1.3.4/255.255.254.0').E -eq (Get-IPv4Int '10.1.3.255'))
T 'диапазон задом наперёд отклонён' ((Get-UnsafeReason '1.2.3.20-1.2.3.10' 'v4') -match 'наперёд')
T 'нормальный диапазон принят' ($null -eq (Get-UnsafeReason '1.2.3.10-1.2.3.20' 'v4'))
T '/7 спросить, /5 никогда, частная нет' ((Get-UnsafeReason '38.0.0.0/7' 'v4') -eq 'wide' -and (Get-UnsafeReason '32.0.0.0/5' 'v4') -match 'широкий' -and (Get-UnsafeReason '192.168.1.0/24' 'v4') -match 'частная')
$rnd=[Random]::new(7); $okc=$true
for($n=0;$n -lt 60;$n++){ $r=@(1..15|%{$s=[uint64]$rnd.Next(0,3000)+[uint64]16909056;[pscustomobject]@{S=$s;E=[uint64]($s+$rnd.Next(0,300))}}); $c=@(1..5|%{$s=[uint64]$rnd.Next(0,3000)+[uint64]16909056;[pscustomobject]@{S=$s;E=[uint64]($s+$rnd.Next(0,200))}})
 $want=[Collections.Generic.HashSet[uint64]]::new(); foreach($x in $r){for($i=$x.S;$i -le $x.E;$i++){[void]$want.Add($i)}}; foreach($x in $c){for($i=$x.S;$i -le $x.E;$i++){[void]$want.Remove($i)}}
 $got=[Collections.Generic.HashSet[uint64]]::new(); $dup=$false; foreach($q in (ConvertTo-Cidrs (Remove-Ranges (Merge-Ranges $r) $c))){$bb=Get-V4Bounds $q; for($i=$bb.S;$i -le $bb.E;$i++){if(-not $got.Add($i)){$dup=$true}}}
 if($dup -or -not $want.SetEquals($got)){$okc=$false} }
T '60 случайных наборов: склейка, вырезание, CIDR точны до адреса' $okc
T 'вся сеть 0.0.0.0/0' ((ConvertTo-Cidrs @([pscustomobject]@{S=[uint64]0;E=[uint64]4294967295})) -join ',' -eq '0.0.0.0/0')
W "$dir/a.conf" (Conf 'KEYa=' 'PUBa=' 'old.example.net:54123')
$ca=Read-AwgConf "$dir/a.conf"
T 'разбор конфига' ($ca.Peers -eq 1 -and $ca.HasKey -and $ca.EpHost -eq 'old.example.net' -and $ca.EpPort -eq 54123 -and $ca.Id -ceq 'KEYa=|PUBa=')
$bt=Build-AwgText $ca.Lines @('1.1.1.1/32','2.2.2.0/24') '198.51.100.10:54123'
T 'сборка: DNS убран, адреса заменены, Jc цел' ($bt -notmatch 'DNS' -and $bt -match 'AllowedIPs = 1.1.1.1/32, 2.2.2.0/24' -and $bt -match 'Jc = 5' -and $bt -notmatch '0\.0\.0\.0/0' -and $bt -match 'Endpoint = 198.51.100.10:54123')
Set-ApplyDeadline 0; T 'предел времени: без блокировки полный' ((Get-WaitSec 60) -eq 60)
$script:LockdownStart=(Get-Date).AddSeconds(-110); Set-ApplyDeadline 120; $q=Get-WaitSec 60; T 'предел времени: остаток' ($q -ge 8 -and $q -le 10) $q
$script:LockdownStart=(Get-Date).AddSeconds(-500); Set-ApplyDeadline 120; T 'предел времени: не меньше 0' ((Get-WaitSec 60) -eq 0); Set-ApplyDeadline 0; $script:LockdownStart=$null
T 'предел блокировки меньше страховки' ($ApplyTrySec -lt $RollbackSec -and $RollbackSec -lt $LockdownMaxSec -and $LockdownMaxSec -lt 60*$GuardMinutes)

S 'К3: стоп-лист'
Reset-All; W $F.StopList '[{"hostname":"8.8.4.0/24"},{"hostname":"9.9.9.9/32"}]'
T 'первое создание' ((Install-StopRules) -eq $true -and @(Get-GroupRules $StopGroup).Count -eq 1)
$global:watch='9.9.9.9/32'; $global:gap=$false; $global:ops=@(); $nm=(Get-GroupRules $StopGroup)[0].Name
$r=Install-StopRules
T 'обновление без окна: адрес закрыт на каждом шаге' ($r -eq $true -and -not $global:gap -and @(Get-GroupRules $StopGroup).Count -eq 1 -and (Get-GroupRules $StopGroup)[0].Name -ne $nm)
T 'порядок: сначала add, потом del' (($global:ops|?{$_ -match '^(add|del)'}|%{$_.Substring(0,3)}) -join ',' -eq 'add,del')
$keep=(Get-GroupRules $StopGroup)[0].Name
function Same { $x=@(Get-GroupRules $StopGroup); $x.Count -eq 1 -and $x[0].Name -eq $keep -and -not $global:gap }
$global:failAdd=1; T 'правило не создалось: прежнее цело' ((Install-StopRules) -eq $false -and (Same))
$global:anyAdd=$true; T 'адрес превратился в Any: новое убрано, прежнее цело' ((Install-StopRules) -eq $false -and (Same)); $global:anyAdd=$false
$sl=[IO.File]::ReadAllText($F.StopList); W $F.StopList '{bad json'; T 'повреждённый список: прежние целы' ((Install-StopRules) -eq $false -and (Same))
W $F.StopList '{}'; T 'пустой список: прежние целы' ((Install-StopRules) -eq $false -and (Same))
Remove-Item $F.StopList; W $F.StopUrl 'https://x/'; W $F.StopIps '5.5.5.5'; Update-StopRules; T 'ссылка есть, списка нет: прежние целы' (Same)
W $F.StopList $sl; $n0=$global:na; $global:na=@(); T 'нет адаптеров: прежние целы' ((Install-StopRules) -eq $false -and (Same)); $global:na=$n0
W $F.StopIps '1.2.3.20-1.2.3.10 5.5.5.5'; $global:watch=$null; T 'опечатка в диапазоне не мешает' ((Install-StopRules) -eq $true -and (Get-GroupRules $StopGroup).RemoteAddress -contains '5.5.5.5')
$out=@(Update-StopRules); T 'Update-StopRules ничего не возвращает в меню' ($out.Count -eq 0) "$out"
Get-ChildItem $DataDir -File | Remove-Item; Update-StopRules; T 'источники убраны нарочно: правила сняты' (@(Get-GroupRules $StopGroup).Count -eq 0)
Reset-All; W $F.StopList ('['+((1..1200|%{"{`"hostname`":`"20.$([math]::Floor($_/250)).$($_%250).0/24`"}"}) -join ',')+']'); [void](Install-StopRules); T '1200 подсетей = 3 правила' (@(Get-GroupRules $StopGroup).Count -eq 3 -and (Get-State).StopCount -eq 1200)
Reset-All; W $F.StopList ('['+((1..1200|%{"{`"hostname`":`"20.$([math]::Floor($_/250)).$($_%250).0/24`"}"}) -join ',')+']'); $global:failAdd=1; $r=Install-StopRules; T 'первая установка с ошибкой: остаётся часть и предупреждение' ($r -eq $true -and @(Get-GroupRules $StopGroup).Count -eq 2 -and ($global:screen -match 'НЕПОЛНАЯ') -and (Get-State).StopCount -eq 700)

S 'К4: адаптеры'
Reset-All; W $F.StopIps '5.5.5.5'; [void](Install-StopRules)
$global:na+=[pscustomobject]@{Name='Ethernet 7';PermanentAddress='AABBCC000007';MacAddress='AA-BB-CC-00-00-07';InterfaceDescription='Remote NDIS';ifIndex=7;HardwareInterface=$true;Status='Up'}
$global:defroute='Ethernet 7'; T 'шапка: интернет через незащищённый' ((Get-UnprotectedAdapter) -eq 'Ethernet 7')
Invoke-AdapterAutoSync; T 'авто: новый адаптер добавлен в правила' ((Get-GroupRules $StopGroup)[0].InterfaceAlias -contains 'Ethernet 7' -and (Get-UnprotectedAdapter) -eq '')
$global:na=@($global:na|?{$_.Name -ne 'Ethernet 7'}); $global:ops=@(); Invoke-AdapterAutoSync; T 'вынули: правила не дёргаются' ($global:ops -notcontains 'set')
$global:defroute='Ethernet 4'
W $F.Settings '{"AdapterMode":"manual","Adapters":["Ethernet 4"],"AdapterIds":[{"Name":"Ethernet 4","Mac":"AABBCC000001"}]}'
T 'настройки от 2.4 с MAC читаются' ((Get-Settings).AdapterMode -eq 'manual' -and @(Get-PhysicalAdapters) -contains 'Ethernet 4'); Set-SettingValue 'RouterDns' 'yes'; T 'MAC из настроек убран при сохранении' ([IO.File]::ReadAllText($F.Settings) -notmatch 'AdapterIds|AABB')
$global:na[0].Name='Ethernet 5'; $global:na[0].ifIndex=5; $global:defroute='Ethernet 5'; $global:ops=@(); Invoke-AdapterAutoSync
T 'вручную, адаптер переименован: правила не тронуты, шапка краснеет' ($global:ops -notcontains 'set' -and (Get-UnprotectedAdapter) -eq 'Ethernet 5' -and @(Get-GroupRules $StopGroup).Count -eq 1)
$c=Get-Settings; $c.Adapters=@('Ethernet 5'); Save-Settings $c; Invoke-AdapterAutoSync
$global:na+=[pscustomobject]@{Name='Wi-Fi';PermanentAddress='AABBCC000009';MacAddress='x';InterfaceDescription='Intel Wi-Fi';ifIndex=11;HardwareInterface=$true;Status='Up'}; $global:defroute='Wi-Fi'; Invoke-AdapterAutoSync
T 'вручную: новый не добавлен, но шапка видит' ((Get-GroupRules $StopGroup)[0].InterfaceAlias -notcontains 'Wi-Fi' -and (Get-UnprotectedAdapter) -eq 'Wi-Fi')
$global:na[-1].InterfaceDescription='TAP-Windows Adapter'; T 'другой VPN не считается дырой' ((Get-UnprotectedAdapter) -eq '')
$global:na=@($n0); $global:na[0].Name='Ethernet 4'; $global:na[0].ifIndex=4; $global:defroute='Ethernet 4'
Confirm-AdapterTask; $tk=$global:tasks[$AdapterTaskName]; T 'задание: SYSTEM, событие + старт, -SyncAdapters' ($tk.Principal.UserId -eq 'S-1-5-18' -and (@($tk.Triggers).Kind -join ',') -eq 'event,boot' -and $tk.Actions[0].Arguments -match '-SyncAdapters$')
$global:unsafe=@('vpn-tools.ps1: User'); Confirm-AdapterTask; T 'права на скрипт открыты: задание убрано' (-not $global:tasks[$AdapterTaskName])

S 'К1/К2/К5: применение'
$A=Conf 'KEYa=' 'PUBa=' 'old.example.net:54123'; $B=Conf 'KEYb=' 'PUBb=' 'new.example.org:443'
function Bld([string]$list='1.1.1.0/24'){ $bs=Read-AwgConf $F.Base; $ip=Resolve-Endpoint $bs.EpHost; [pscustomobject]@{Text=(Build-AwgText $bs.Lines @($list) "${ip}:$($bs.EpPort)");Count=1;EndpointIp=$ip;EndpointHost=$bs.EpHost} }
$liveA='KEYa=@198.51.100.10:54123'; $liveB='KEYb=@198.51.100.77:443'
Reset-All; W $F.Base $A; $global:aliveKeys=@($liveA)
$r=@(Invoke-TunnelApply (Bld)); T 'первое применение: ok, одно значение' ($r.Count -eq 1 -and $r[0] -eq 'ok') "$r"
T 'блокировка снята, страховка удалена' (-not (Test-LockdownActive) -and -not $global:tasks[$GuardTaskName])
$i1=[array]::IndexOf($global:ops,"task+ $GuardTaskName"); $i2=[array]::IndexOf($global:ops,"add $RuleLockdown"); $i3=[array]::IndexOf($global:ops,'awg /installtunnelservice'); $i4=[array]::IndexOf($global:ops,"del $RuleLockdown"); $i5=[array]::IndexOf($global:ops,"task- $GuardTaskName")
T 'порядок: страховка, блокировка, туннель, снятие, удаление страховки' ($i1 -ge 0 -and $i1 -lt $i2 -and $i2 -lt $i3 -and $i3 -lt $i4 -and $i4 -lt $i5) "$i1 $i2 $i3 $i4 $i5"
T 'замок отдан' ($script:LockDepth -eq 0)
# импорт нерабочего
$imp=Join-Path $ImportDir 'b.conf'; W $imp $B; $global:answers.Enqueue(''); $global:answers.Enqueue('n'); Import-AwgConf
T 'импорт: прежний сохранён, новый на месте, файл import удалён' ([IO.File]::ReadAllText($F.BaseGood) -ceq $A -and [IO.File]::ReadAllText($F.Base) -ceq $B -and -not (Test-Path $imp))
$global:svc=$null; $global:screen.Clear(); Switch-Tunnel; T 'ответил «нет», нажал 1: включился прежний' ((RunKey) -eq $liveA -and ($global:screen -match 'VPN подключён') -and (Test-BasePending))
$global:svc=$null; $global:aliveKeys=@(); $global:dns['old.example.net']='198.51.100.11'; $global:aliveKeys=@('KEYa=@198.51.100.11:54123'); Switch-Tunnel; T 'сменился IP: ключи и сервер не смешались' ((RunKey) -eq 'KEYa=@198.51.100.11:54123') (RunKey)
$r=Invoke-TunnelApply (Bld); T 'новый не ответил: откат на прежний с его адресом' ($r -eq 'rolledback' -and (RunKey) -eq 'KEYa=@198.51.100.11:54123') "$r $(RunKey)"
T 'base.conf вернулся, новый в base-failed.conf' ([IO.File]::ReadAllText($F.Base) -ceq $A -and [IO.File]::ReadAllText($F.BaseFailed) -ceq $B -and -not (Test-BasePending))
T 'адрес сервера в state - прежнего' ((Get-State).EndpointIp -eq '198.51.100.11')
# повторный импорт из base-failed, сервер ожил
$global:aliveKeys+=$liveB; $global:answers.Enqueue($F.BaseFailed); $global:answers.Enqueue('n'); Import-AwgConf; $r=Invoke-TunnelApply (Bld)
T 'повторный импорт из base-failed.conf удался' ($r -eq 'ok' -and (RunKey) -eq $liveB -and [IO.File]::ReadAllText($F.Base) -ceq $B -and [IO.File]::ReadAllText($F.BaseOld) -ceq $A -and -not (Test-BasePending))
T 'previous.conf = рабочий' ((Read-AwgConf $F.Previous).Id -ceq 'KEYb=|PUBb=')
# два неудачных применения подряд не теряют рабочий
$global:aliveKeys=@(); $r1=Invoke-TunnelApply (Bld '2.2.2.0/24'); $r2=Invoke-TunnelApply (Bld '3.3.3.0/24')
T 'сервер молчит дважды: previous цел, VPN включён и ждёт' ($r1 -eq 'waiting' -and $r2 -eq 'waiting' -and (Read-AwgConf $F.Previous).Allowed -contains '1.1.1.0/24' -and $global:svc -eq 'Running' -and -not (Test-LockdownActive)) "$r1 $r2"
# две неподтверждённых подряд
Reset-All; W $F.Base $A; $global:aliveKeys=@($liveA); $global:dns['old.example.net']='198.51.100.10'; [void](Invoke-TunnelApply (Bld))
W $imp $B; $global:answers.Enqueue('');$global:answers.Enqueue('n'); Import-AwgConf; $C2=Conf 'KEYc=' 'PUBc=' 'new.example.org:444'; W $imp $C2; $global:answers.Enqueue('');$global:answers.Enqueue('n'); Import-AwgConf
T 'два импорта подряд: рабочий по-прежнему сохранён' ([IO.File]::ReadAllText($F.BaseGood) -ceq $A -and [IO.File]::ReadAllText($F.BaseFailed) -ceq $B)
# те же ключи, другой адрес/порт
foreach($bad in 'old.example.net:1','new.example.org:54123'){
 Reset-All; W $F.Base $A; $global:aliveKeys=@($liveA); [void](Invoke-TunnelApply (Bld)); W $imp (Conf 'KEYa=' 'PUBa=' $bad); $global:answers.Enqueue('');$global:answers.Enqueue('n'); Import-AwgConf
 $global:svc=$null; Switch-Tunnel; $k1=RunKey; $r=Invoke-TunnelApply (Bld); T "те же ключи, сервер $bad`: включение и откат на прежний адрес" ($k1 -eq $liveA -and $r -eq 'rolledback' -and (RunKey) -eq $liveA -and [IO.File]::ReadAllText($F.Base) -ceq $A) "$k1 $r $(RunKey)" }
# обычный откат списка без импорта: адрес свежий
Reset-All; W $F.Base $A; $global:aliveKeys=@($liveA); [void](Invoke-TunnelApply (Bld)); $global:dns['old.example.net']='198.51.100.12'; $global:aliveKeys=@(); [void](Invoke-TunnelApply (Bld '2.2.2.0/24')); $pc=Read-AwgConf $F.Current
T 'сервер молчит: новый список остаётся, проверены новый и прежний адреса' ($pc.EpHost -eq '198.51.100.10' -and $pc.Allowed -contains '2.2.2.0/24' -and ($global:screen -match 'Сервер молчит по адресу 198.51.100.12')); $global:dns['old.example.net']='198.51.100.10'
# обрыв посреди применения
Reset-All; W $F.Base $A; $global:aliveKeys=@($liveA); [void](Invoke-TunnelApply (Bld)); $gp=[IO.File]::ReadAllText($F.Previous)
W $F.Current (Bld '7.7.7.0/24').Text; Set-StateValue 'ConfUnproven' $true; $global:aliveKeys=@(); [void](Invoke-TunnelApply (Bld '6.6.6.0/24')); T 'обрыв, потом неудача: previous.conf цел' ([IO.File]::ReadAllText($F.Previous) -ceq $gp)
# служба застряла
Reset-All; W $F.Base $A; $global:aliveKeys=@($liveA); [void](Invoke-TunnelApply (Bld)); $cur=[IO.File]::ReadAllText($F.Current); $global:stuck=$true; $global:ops=@()
$r=Invoke-TunnelApply (Bld '4.4.4.0/24'); T 'служба не удаляется: stuck, новый туннель не ставился, конфиг прежний' ($r -eq 'stuck' -and $global:ops -notcontains 'awg /installtunnelservice' -and [IO.File]::ReadAllText($F.Current) -ceq $cur -and -not (Test-LockdownActive)) "$r"
$global:stuck=$false; $global:hang=$true; $r=Invoke-TunnelApply (Bld '4.4.4.0/24'); T 'amneziawg.exe зависла: stuck, блокировка снята' ($r -eq 'stuck' -and -not (Test-LockdownActive)); $global:hang=$false
# страховка
$global:failTask=$true; $script:Auto=$true; $r=Invoke-TunnelApply (Bld); T 'нет страховки, авто: отмена до блокировки' ($r -eq 'aborted' -and -not (Test-LockdownActive)); $script:Auto=$false
$global:answers.Enqueue('n'); $r=Invoke-TunnelApply (Bld); T 'нет страховки, вручную: спросил' ($r -eq 'aborted' -and $global:answers.Count -eq 0); $global:failTask=$false
[void](Register-LockdownGuard); $g=$global:tasks[$GuardTaskName]; T 'страховка: SYSTEM, netsh, 5 мин + старт + вход' ($g.Principal.UserId -eq 'S-1-5-18' -and $g.Actions[0].Execute -match 'netsh' -and (@($g.Triggers).Kind -join ',') -eq 'once,boot,logon' -and $g.Actions[0].Arguments -eq "advfirewall firewall delete rule name=`"$RuleLockdown`"")
[void](Enable-Lockdown @('198.51.100.10')); $script:LockdownStart=$null; $global:screen.Clear(); Clear-StaleLockdown; T 'забытая блокировка снята при старте вместе со страховкой' (-not (Test-LockdownActive) -and -not $global:tasks[$GuardTaskName] -and ($global:screen -match 'прервали'))
[void](Enable-Lockdown @('198.51.100.10')); $global:failDel=$true; T 'обычное удаление не сработало: снял netsh' ((Remove-Lockdown) -eq $true -and $global:ops -contains 'netsh'); $global:failDel=$false
$blk=@((ConvertTo-Cidrs (Remove-Ranges @([pscustomobject]@{S=[uint64]0;E=[uint64]4294967295}) (Merge-Ranges (@($PrivateV4)+@(Get-V4Bounds '198.51.100.10')))))|%{Get-V4Bounds $_})
T 'блокировка: LAN и сервер открыты, остальное закрыто' (-not (Test-InAllowed '192.168.1.1' $blk) -and -not (Test-InAllowed '10.20.0.1' $blk) -and -not (Test-InAllowed '198.51.100.10' $blk) -and (Test-InAllowed '198.51.100.11' $blk) -and (Test-InAllowed '8.8.8.8' $blk))
$global:tasks[$TaskName]=[pscustomobject]@{Settings=[pscustomobject]@{StopIfGoingOnBatteries=$true;IdleSettings=[pscustomobject]@{StopOnIdleEnd=$true}}}; Repair-Schedule; T 'старое задание исправлено' (-not $global:tasks[$TaskName].Settings.StopIfGoingOnBatteries -and -not $global:tasks[$TaskName].Settings.IdleSettings.StopOnIdleEnd)
# исключение внутри
$cur=[IO.File]::ReadAllText($F.Current); $sv=${function:Start-AndTestTunnel}; function Start-AndTestTunnel { throw 'сбой' }; $r=Invoke-TunnelApply (Bld '4.4.4.0/24'); T 'исключение: блокировка снята, конфиг прежний, замок отдан' ($r -eq 'failed' -and -not (Test-LockdownActive) -and [IO.File]::ReadAllText($F.Current) -ceq $cur -and $script:LockDepth -eq 0); ${function:Start-AndTestTunnel}=$sv
$lg=[IO.File]::ReadAllText($LogFile); T 'в журнале нет ключей и полного имени сервера' ($lg -notmatch 'KEY[abc]=|PUB[abc]=' -and $lg -notmatch 'old\.example\.net:')

S 'Замок между двумя процессами'
$ln=$LockName; $hold=Start-Process -FilePath ([Environment]::ProcessPath) -ArgumentList '-NoProfile','-c',"`$m=[Threading.Mutex]::new(`$false,'$ln');[void]`$m.WaitOne();[IO.File]::WriteAllText('$dir/held','1');[Threading.Thread]::Sleep(60000)" -PassThru
while(-not (Test-Path "$dir/held")){[Threading.Thread]::Sleep(100)}
$global:ops=@(); $script:Auto=$false; $r=Invoke-TunnelApply (Bld); T 'вторая копия: busy, ничего не тронуто' ($r -eq 'busy' -and $global:ops.Count -eq 0) "$r $($global:ops)"
$hold.Kill(); $hold.WaitForExit(); T 'первая копия убита: замок достаётся второй' (Enter-ApplyLock 5); Exit-ApplyLock

S 'К2: настоящие ожидания'
$sh="$dir/slow.sh"; W $sh "#!/bin/sh`nsleep 100`n"; & chmod +x $sh; $q2="$dir/q.sh"; W $q2 "#!/bin/sh`nexit 3`n"; & chmod +x $q2
function Start-Process { [CmdletBinding()]param($FilePath,$ArgumentList,[switch]$PassThru,$WindowStyle) Microsoft.PowerShell.Management\Start-Process -FilePath $FilePath -ArgumentList $ArgumentList -PassThru }
$AwgExe=$sh; $AwgTimeoutSec=2; $sw=[Diagnostics.Stopwatch]::StartNew(); $rc=& $realInvoke @('/x'); T 'зависшая программа завершена' ($rc -eq -1 -and $sw.Elapsed.TotalSeconds -lt 9) "$rc $($sw.Elapsed.TotalSeconds)"
$AwgExe=$q2; T 'код выхода отдаётся' ((& $realInvoke @('/x')) -eq 3)
$pn="ProtectedPrefix\Administrators\AmneziaWG\$TunnelName"; $global:svc='Running'
foreach($mode in 'answer','silent'){
 $srv=[IO.Pipes.NamedPipeServerStream]::new($pn,'InOut',1,'Byte','Asynchronous'); $wt=$srv.WaitForConnectionAsync()
 $ps=[PowerShell]::Create().AddScript({param($s,$m,$w)$w.Wait();$b=[byte[]]::new(64);[void]$s.Read($b,0,64); if($m -eq 'answer'){$o="private_key=00`nendpoint=1.2.3.4:5`nlast_handshake_time_sec=$([DateTimeOffset]::UtcNow.ToUnixTimeSeconds()-7)`nrx_bytes=100`ntx_bytes=200`n"+((1..2500|%{"allowed_ip=10.0.0.$($_%255)/32"}) -join "`n")+"`nerrno=0`n`n"; $x=[Text.Encoding]::ASCII.GetBytes($o); $s.Write($x,0,$x.Length)}; [Threading.Thread]::Sleep(8000)}).AddArgument($srv).AddArgument($mode).AddArgument($wt); $h=$ps.BeginInvoke()
 $sw=[Diagnostics.Stopwatch]::StartNew(); $st=& $realStatus; $el=$sw.Elapsed.TotalSeconds
 if($mode -eq 'answer'){T 'канал: ответ с 2500 адресами разобран' ($st.Up -and $st.HandshakeAge -in 7,8 -and $st.Rx -eq 100 -and $st.Endpoint -eq '1.2.3.4:5' -and $el -lt 3) "$el"}else{T 'канал молчит: вышли по таймауту' ($el -lt 6 -and $null -eq $st.HandshakeAge) "$el"}
 $srv.Dispose() }
