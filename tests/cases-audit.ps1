# Аудит 4.2 (28.12.2026; В10, В14, В15 и М16 - по проверке на домашнем ПК). Каждая проверка описывает, как ДОЛЖНО быть.
# На 4.2 часть из них не проходит: это и есть находки отчёта, номер в скобках - тот же. С 4.3 должны проходить все.
# Проверки со словом «верно» проходят и на 4.2: это подозрения, которые не подтвердились.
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
function FnText($n){ ($ast.FindAll({param($a) $a -is [Management.Automation.Language.FunctionDefinitionAst] -and $a.Name -eq $n},$true)|Select-Object -First 1).Extent.Text }
function LoadAs($n,[hashtable]$swap){ $s=FnText $n; if(-not $s){return}; foreach($k in $swap.Keys){$s=$s.Replace($k,$swap[$k])}; . ([scriptblock]::Create(($s -replace '^function ','function script:'))) }
function Alive { $global:run=[IO.File]::ReadAllText($F.Current); $global:svc='Running'; $global:upIps=@('198.51.100.10') }
function StopOn { @($global:fw|?{$_.Group -eq $StopGroup -and $_.Enabled -eq 'True'}).Count }
function Past($m){ (Get-Date).AddMinutes(-$m).ToString('yyyy-MM-dd HH:mm',[cultureinfo]::InvariantCulture) }
# запуск скрипта: что делает ветка задания (-SyncAdapters, -CheckTunnel, -WatchTunnel)
function Branch($sw){ $i=$ast.EndBlock.Statements|?{ $_ -is [Management.Automation.Language.IfStatementAst] -and $_.Clauses[0].Item1.Extent.Text -eq "`$$sw" }|Select-Object -Last 1; "$($i.Extent.Text)" }

S 'К1. VPN включён, сайт «только через VPN» отдал адрес, которого нет в списках'
Load 'Test-TargetIp','Get-SiteFacts','Test-Sites','Get-SiteVerdict','Get-TargetVerdict'
$rr=${function:Get-RouteAlias}; $tt=${function:Test-Tcp}
function Get-RouteAlias($ip,$r){ $b=Get-V4Bounds $ip; if($global:svc -eq 'Running'){ foreach($a in (Read-AwgConf $F.Current).Allowed){ if(Test-V4Overlap $b (Get-V4Bounds $a)){ return $TunnelName } } }; 'Ethernet 4' }
function Test-Tcp($ip,$port,$ms){ $script:TcpError=''; if((Get-RouteAlias $ip) -eq $TunnelName){ return $true }
  $b=Get-V4Bounds $ip; foreach($r in $global:fw){ if($r.Enabled -eq 'True'){ foreach($a in $r.RemoteAddress){ $x=Get-V4Bounds $a; if($x -and (Test-V4Overlap $b $x)){ $script:TcpError='AccessDenied'; return $false } } } }; return $true }
function Show-TargetDns($n){ $script:TargetLocal=@(); @(Resolve-A $n) }; function Show-TargetHttps($n){}
Names; Alive; $c=Build-TunnelConf; W $F.Current $c.Text; $global:run=$c.Text; Update-StopRules
$new=@(Resolve-A 'claude.ai')[0]
T 'верно: имя сайта закрыто таблицей, а с VPN находится' (@(Get-NameRules).Count -and $new)
T 'условие: новый адрес идёт напрямую и открывается' ((Get-RouteAlias $new) -eq 'Ethernet 4' -and (Test-Tcp $new 443 1000))
$global:screen.Clear(); Ask 'n'; $script:PlanStep=[pscustomobject]@{Err=@();Warn=@();Level='';Text=''}
Test-Sites @([pscustomobject]@{Name='claude.ai';Kind='stop';From=''}); $lv=$script:PlanStep.Level; $tx=$script:PlanStep.Text; $script:PlanStep=$null
T '(К1) «Проверить сайт» не пишет «ВСЁ В ПОРЯДКЕ», когда сайт стоп-листа идёт мимо VPN' ($lv -eq 'bad') "сейчас: $lv - $tx"
$global:svc=$null; T 'верно: без VPN имя не находится, на новом адресе сайт не откроется' (-not @(Resolve-A 'claude.ai').Count)
Set-Item function:script:Get-RouteAlias $rr; Set-Item function:script:Test-Tcp $tt

S 'К2. Окно с правами администратора не берёт пути у пользователя'
$first=$ast.EndBlock.Statements; $cmdAt=[int]::MaxValue; $set=@{}
foreach($st in $first){ foreach($a in $st.FindAll({param($x) $x -is [Management.Automation.Language.AssignmentStatementAst]},$true)){ $n="$($a.Left.Extent.Text)".ToLowerInvariant(); if($n -match '^\$env:' -and -not $set[$n]){ $set[$n]=$a.Extent.StartOffset } } }
# сообщение про политику (LanguageMode) печатается раньше остальных путей: ему хватает PSModulePath
$cl=@($first|?{ $_ -is [Management.Automation.Language.IfStatementAst] -and $_.Extent.Text -match 'LanguageMode' })[0]; $anyAt=[int]::MaxValue
foreach($x in $ast.EndBlock.FindAll({param($a) $a -is [Management.Automation.Language.CommandAst]},$false)){ $o=$x.Extent.StartOffset; if($o -lt $anyAt){ $anyAt=$o }; if($o -lt $cmdAt -and -not ($cl -and $o -ge $cl.Extent.StartOffset -and $o -lt $cl.Extent.EndOffset)){ $cmdAt=$o } }
foreach($v in 'psmodulepath','path','windir','programfiles'){ $e=$(if($v -eq 'psmodulepath'){$anyAt}else{$cmdAt}); T "(К2) `$env:$v задана самим скриптом до первой команды" ($set["`$env:$v"] -and $set["`$env:$v"] -lt $e) }
Fresh; Base; Alive; W $F.StopIps '5.5.5.5'; [void](Install-StopRules); $keep=$env:WINDIR; $env:WINDIR='/temp/evil'; Confirm-AdapterTask; Confirm-TunnelTask; Confirm-WatchTask; $env:WINDIR=$keep; Confirm-AdapterTask; Confirm-TunnelTask; Confirm-WatchTask
T '(К2) чужой путь к программе в задании SYSTEM исправляется при следующем запуске' ($global:tasks.Count -eq 3 -and -not @($global:tasks.Values|?{ $_.Actions[0].Execute -like '/temp/evil*' }).Count)
T '(К2) timeout при удалении вызывается полным путём' ((FnText 'Invoke-FullResetSteps') -notmatch '/c timeout ')

S 'К3. Скрипт может менять обычная учётка, а окно открыто от другой, с правами администратора'
LoadAs 'Test-FolderSafe' @{ '[Security.Principal.WindowsIdentity]::GetCurrent().User.Value'='$global:meSid'; '(Get-Me).User.Value'='$global:meSid' }
$rp=${function:Get-GuardedPaths}; function script:Get-GuardedPaths { @('C:\Program Files\VPN-tools','C:\Program Files\VPN-tools\vpn-tools.ps1') }
function MkRef($sid){ $o=[pscustomobject]@{V=$sid;Value=$sid}; $o|Add-Member ScriptMethod Translate { param($t) [pscustomobject]@{Value=$this.V} }; $o|Add-Member ScriptMethod ToString { $this.V } -Force; $o }
function Ace($sid,$rights){ [pscustomobject]@{AccessControlType='Allow';FileSystemRights=$rights;IdentityReference=(MkRef $sid);PropagationFlags='None'} }
$adm='S-1-5-21-1-2-3-1000'; $bob='S-1-5-21-1-2-3-1001'; $ti='S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464'
function script:Get-Acl { param($LiteralPath) $a=[pscustomobject]@{Owner=$global:own;Access=$null}; $a|Add-Member ScriptMethod GetOwner { param($t) [pscustomobject]@{Value=$this.Owner} }; $a.Access=@((Ace 'S-1-5-18' 0x1F01FF),(Ace 'S-1-5-32-544' 0x1F01FF),(Ace $ti 0x1F01FF),(Ace 'S-1-3-0' 0x10000000),(Ace 'S-1-5-32-545' 0x1200A9),(Ace 'S-1-15-2-1' 0x1200A9))+@($global:extra); $a }
$global:own='S-1-5-32-544'; $global:extra=@(); $global:meSid=$adm
T 'верно: права как в Program Files - безопасно' (-not @(Test-FolderSafe).Count) "$(@(Test-FolderSafe) -join '; ')"
$global:own=$adm; $global:extra=@(Ace $adm 0x1F01FF); T 'верно: права той же учётной записи - небезопасно' @(Test-FolderSafe).Count
$global:own=$bob; $global:extra=@(Ace $bob 0x1F01FF); T '(К3) права ДРУГОЙ обычной учётной записи - тоже небезопасно' @(Test-FolderSafe).Count
Remove-Item function:Get-Acl; Set-Item function:script:Get-GuardedPaths $rp; function script:Test-FolderSafe { @($global:unsafe) }

S 'В1. Пауза 2-7 кончилась, когда VPN был выключен'
Names; Alive; Update-StopRules; Line '30' '' ''; Switch-StopRules; T 'верно: на паузе открыты и адреса, и имена' ((StopOn) -eq 0 -and -not $global:nrpt.Count)
$global:svc=$null; Set-StateValue 'StopPause' (Past 1); Resume-Pauses
T 'верно: адреса закрылись' (StopOn)
T '(В1) имена тоже закрылись' $global:nrpt.Count
T '(В1) и находятся ли они без VPN - проверено' (-not @(Resolve-A 'claude.ai').Count)

S 'В2. Имена стоп-листа открыты, а шапка молчит'
Names; Alive; Update-StopRules; $script:Auto=$true; $Auto=$true; Start-AutoRun
W $F.StopDomains "мой.рф`nnew.example.com"; $global:nameDead=$true; Update-StopRules; $global:nameDead=$false; [void](Complete-AutoRun); $Auto=$false; $script:Auto=$false
T 'условие: DNS для имён один раз не ответил, имена открыты' (-not $global:nrpt.Count)
T '(В2) шапка просит применить списки ещё раз' ((Get-ApplyHint) -ne 'всё применено') "сейчас: $(Get-ApplyHint); $(Get-StopStateText)"
Names; Alive; Update-StopRules; $global:nrpt.Clear()
T '(В2) то же, если записи таблицы имён стёрла другая программа' ((Get-ApplyHint) -ne 'всё применено') "сейчас: $(Get-ApplyHint); $(Get-StopStateText)"

S 'В3. Пауза 2-7 не должна остаться без конца'
Names; Alive; Update-StopRules; $rs=${function:Set-WslRules}; function script:Set-WslRules($on){ throw 'обрыв' }
Line '30' '' ''; try { Switch-StopRules } catch { }; Set-Item function:script:Set-WslRules $rs
T '(В3) прервали посередине: либо защита действует, либо записано, когда вернётся' ((StopOn) -or (Get-PauseEnd 'StopPause'))
$cc=[cultureinfo]::CurrentCulture; foreach($c in 'fi-FI','da-DK','id-ID','ru-RU'){ [cultureinfo]::CurrentCulture=[cultureinfo]::GetCultureInfo($c); Fresh; Set-Pause 'StopPause' 30; T "$(if($c -ne 'ru-RU'){'(В3) '}else{'верно: '})конец паузы читается при региональном формате $c" (Get-PauseEnd 'StopPause') "записано: $((Get-State).StopPause)" }; [cultureinfo]::CurrentCulture=$cc
Names; Alive; Update-StopRules; W $F.State ''; Line '30' '' ''; try { Switch-StopRules 2>$null } catch { }
T '(В3) state.json пуст: пауза всё равно с концом' ((StopOn) -or (Get-PauseEnd 'StopPause'))

S 'В4. state.json испорчен'
foreach($x in @(@('пустой',''),@('слово null','null'),@('массив','[]'))){ Fresh; W $F.State $x[1]; try { Set-StateValue 'StopCount' 7 2>$null } catch { }; T "(В4) $($x[0]): следующая запись сохраняется" ((Get-State).StopCount -eq 7) }
Fresh; W $F.State '{"StopCount":5,"Sto'; Set-StateValue 'StopCount' 7; T 'верно: обрезанный файл чинится сам' ((Get-State).StopCount -eq 7)
Fresh; Set-SettingValue 'WslMode' 'leave'; Set-SettingValue 'WslMode' 'close'; W $F.Settings ''; T 'верно: пустой settings.json берётся из копии' ((Get-Settings).WslMode -eq 'leave')

S 'В5. Вариант DNS 2, пауза 7-2 кончилась в сети, которая не пропускает шифрованный DNS'
Fresh; Base; Alive; Enable-EncryptedDns 2 'off'; Suspend-Dns 30; $global:deadDoh=@($DnsReserve); Set-StateValue 'DnsPause' (Past 1)
try { Resume-Pauses } catch { }; $global:deadDoh=@(); if(Get-PauseEnd 'DnsPause'){ Set-StateValue 'DnsPause' (Past 1) }; try { Resume-Pauses } catch { }
T '(В5) сеть снова пропускает - шифрованный DNS вернулся сам' ((Get-DnsVariant) -eq 2) "сейчас вариант $(Get-DnsVariant)"

S 'В6. Полный сброс, когда data\dns-backup.json нет'
Fresh; Base; Alive; Enable-EncryptedDns 3 'off'; Get-ChildItem $DataDir -File -Recurse|Remove-Item -Force
$sd=${function:Set-DnsClientServerAddress}; function Set-DnsClientServerAddress{ [CmdletBinding()]param($InterfaceAlias,$ServerAddresses,[switch]$ResetServerAddresses) if($ResetServerAddresses){ $global:srv[$InterfaceAlias]=@('10.20.0.1') } else { $global:srv[$InterfaceAlias]=@($ServerAddresses) } }
$global:screen.Clear(); Invoke-FullResetSteps
T '(В6) политика «только шифрованный DNS» снята' ($null -eq $global:pol) "DoHPolicy=$($global:pol)"
T '(В6) DNS-серверы, которые поставил скрипт, убраны с адаптера' (-not @($global:srv['Ethernet 4']|?{ @($DohServers|%{$_.Ip}) -contains $_ }).Count) "$($global:srv['Ethernet 4'] -join ', ')"
T '(В6) не пишет, что DNS не менял' (-not (Has 'DNS скрипт не менял'))
Set-Item function:script:Set-DnsClientServerAddress $sd

S 'В7. Брандмауэр Windows выключили после установки'
Load 'Confirm-FirewallReal','Update-FirewallReal','Test-FirewallBad'; function script:Get-ThirdFirewalls { @() }
$global:fwOff=$false; function script:Test-FirewallReal { if($global:fwOff){'bad'}else{'ok'} }
function script:Get-NetFirewallProfile { [CmdletBinding()]param($PolicyStore,$Name) foreach($n in 'Domain','Private','Public'){ [pscustomobject]@{Name=$n;Enabled=$(if($global:fwOff){'False'}else{'True'});AllowLocalFirewallRules='True'} } }
$gr=${function:Get-RegValue}; function script:Get-RegValue($p,$n){ if($n -eq 'EnableFirewall'){ return $(if($global:fwOff){0}else{1}) }; & $gr $p $n }
Names; Alive; Update-StopRules; [void](Update-FirewallReal); Confirm-FirewallReal; T 'верно: брандмауэр включён - защита включена' ((Get-StopStateText) -like 'включена*')
$global:fwOff=$true; Confirm-FirewallReal; T '(В7) при следующем запуске шапка пишет «НЕ РАБОТАЕТ»' ((Get-StopStateText) -eq 'НЕ РАБОТАЕТ') "сейчас: $(Get-StopStateText)"
$global:fwOff=$false; Confirm-FirewallReal; T 'верно: включили обратно - снова зелёная' ((Get-StopStateText) -like 'включена*'); Set-Item function:script:Get-RegValue $gr; Set-StateValue 'FwReal' 'ok'

S 'В8. Автообновление на ноутбуке'
$global:sets=@(); $ns=${function:New-ScheduledTaskSettingsSet}; $nt=${function:New-ScheduledTaskTrigger}
function script:New-ScheduledTaskSettingsSet { param([switch]$StartWhenAvailable,[switch]$AllowStartIfOnBatteries,[switch]$DontStopIfGoingOnBatteries,[switch]$DontStopOnIdleEnd,$MultipleInstances,$ExecutionTimeLimit,$Priority,[switch]$RunOnlyIfNetworkAvailable,[switch]$RunOnlyIfIdle,$IdleDuration,$IdleWaitTimeout) $global:sets+=[pscustomobject]@{Bat=[bool]$AllowStartIfOnBatteries;Min=([timespan]$ExecutionTimeLimit).TotalMinutes}; 1 }
function script:New-ScheduledTaskTrigger { param([switch]$Once,$At,[switch]$AtStartup,[switch]$AtLogOn,$RepetitionInterval,[switch]$Weekly,$DaysOfWeek) [pscustomobject]@{Kind=$(if($Weekly){'weekly'}elseif($RepetitionInterval){'hour'}elseif($Once){'once'}elseif($AtStartup){'boot'}else{'logon'});At=$At;Delay='';DaysOfWeek=1;StartBoundary="$At";EndBoundary=''} }
LoadAs 'Enable-Schedule' @{ '[Security.Principal.WindowsIdentity]::GetCurrent().Name'="'PC\User'" }; function script:Show-Schedule {}
Fresh; Base; Line '7' '23:00' 'n'; Enable-Schedule; T '(В8) еженедельное обновление запускается и от батареи' $global:sets[-1].Bat

S 'В9. Окно открыто не от той учётной записи, что вошла в Windows'
$ci=${function:Get-CimInstance}; function script:Get-CimInstance { [CmdletBinding()]param($Namespace,$ClassName,$Filter) if($ClassName -eq 'Win32_ComputerSystem'){ [pscustomobject]@{UserName='PC\Friend';PartOfDomain=$false;Domain=''} } }
Fresh; Base; $global:screen.Clear(); Line '7' '23:00' 'n'; Ask 'n'; try { Enable-Schedule } catch { }
T '(В9) 5-2 предупреждает, что такое задание не запустится' (Has 'Friend|другой учётн|другая учётн|одна и та же учётн') "$(@($global:screen|Select-Object -Last 2) -join ' | ')"
Set-Item function:script:Get-CimInstance $ci

S 'В10. Новый адаптер, вариант DNS 1, IPv6 на прежнем выключил скрипт'
Fresh; Base; Alive; W $F.StopIps '5.5.5.5'; [void](Install-StopRules); $global:v6['Ethernet 4']=$true; Set-IPv6Binding 'Ethernet 4' $false; $was=$global:na
$global:na=@($global:na)+[pscustomobject]@{Name='Ethernet 7';PermanentAddress='AABBCC000007';MacAddress='';InterfaceDescription='USB LAN';ifIndex=7;HardwareInterface=$true;Status='Up'}; $global:v6['Ethernet 7']=$true
Invoke-AdapterAutoSync 5; Sync-DnsAdapters
T 'верно: правила на новом адаптере встали' ((Get-GroupRules $StopGroup)[0].InterfaceAlias -contains 'Ethernet 7')
T '(В10) IPv6 на новом адаптере выключен, как на остальных' (-not $global:v6['Ethernet 7'])
$global:v6['Ethernet 4']=$true; Set-IPv6Binding 'Ethernet 4' $true; Set-IPv6Binding 'Ethernet 7' $true; Sync-DnsAdapters
T 'верно: IPv6 включён человеком (4-5-y) - скрипт его не выключает' ($global:v6['Ethernet 4'] -and $global:v6['Ethernet 7']); $global:na=$was

# адаптер, который сейчас выключен: Windows не даёт поставить на него DNS
$wasNa=$global:na; $gi=${function:Get-NetIPInterface}; $sd=${function:Set-DnsClientServerAddress}; $gd=${function:Get-DnsClientServerAddress}
function IsOff($a){ [bool]@($global:na|?{$_.Name -eq $a -and $_.Status -eq 'Disabled'}).Count }
function script:Get-DnsClientServerAddress{ [CmdletBinding()]param($InterfaceAlias,$AddressFamily) if(-not (IsOff $InterfaceAlias)){ [pscustomobject]@{ServerAddresses=@($global:srv[$InterfaceAlias]|?{$_})} } }
function WifiCard($st){ [pscustomobject]@{Name='Wi-Fi 2';InterfaceGuid='{W}';PermanentAddress='AABBCC000009';MacAddress='';InterfaceDescription='Intel Wi-Fi';ifIndex=11;HardwareInterface=$true;Status=$st;PnPDeviceID='w'} }
function script:Get-NetIPInterface { [CmdletBinding()]param($InterfaceIndex,$AddressFamily) $global:na|?{$_.Status -ne 'Disabled' -and (-not $InterfaceIndex -or $_.ifIndex -eq $InterfaceIndex)}|%{[pscustomobject]@{InterfaceIndex=$_.ifIndex}} }
function script:Set-DnsClientServerAddress{ [CmdletBinding()]param($InterfaceAlias,$ServerAddresses,[switch]$ResetServerAddresses)
  if(IsOff $InterfaceAlias){ throw "Не найдены объекты MSFT_DNSClientServerAddress со свойством InterfaceAlias, равным $InterfaceAlias" }
  $global:srv[$InterfaceAlias]=if($ResetServerAddresses){@('192.168.1.1')}else{@($ServerAddresses)} }
# кабель (IPv6 выключен через 4-5-n) и Wi-Fi (IPv6 включён), стоп-лист стоит, DNS даёт роутер
function TwoCards { Fresh; Base; Alive; $global:static=''; $global:na=@($wasNa)+(WifiCard 'Up'); $global:srv=@{'Ethernet 4'=@('192.168.1.1');'Wi-Fi 2'=@('192.168.1.1')}; $global:v6=@{'Ethernet 4'=$false;'Wi-Fi 2'=$true}; Set-StateValue 'V6Off' @('Ethernet 4'); W $F.StopIps '5.5.5.5'; [void](Install-StopRules) }
TwoCards; Enable-EncryptedDns 3 'off'; T 'условие: 4-2-3 выключил IPv6 на Wi-Fi' (-not $global:v6['Wi-Fi 2'])
Restore-Dns -NoPrompt; T '(В10) 4-2-1 не включает IPv6 молча, пока стоит стоп-лист' (-not $global:v6['Wi-Fi 2'])
TwoCards; Enable-EncryptedDns 3 'off'; Suspend-Dns 30; T '(В10) пауза 7-2 тоже' (-not $global:v6['Wi-Fi 2'])
TwoCards; Enable-EncryptedDns 3 'off'; $global:na=@($wasNa)+(WifiCard 'Disabled'); $global:screen.Clear(); $script:PlanStep=[pscustomobject]@{Err=@();Warn=@();Level='';Text=''}; Restore-Dns -NoPrompt; $ps=$script:PlanStep; $script:PlanStep=$null
T '(М16) Wi-Fi выключен: 4-2-1 не показывает красную ошибку Windows' (-not $ps.Err.Count -and -not (Has 'MSFT_')) "$($ps.Err -join '; ')"
T 'верно: и пишет, что DNS вернётся сам' (Has 'DNS вернётся')
$global:screen.Clear(); Sync-DnsAdapters; T '(М16) и не повторяет её при каждом запуске, пока Wi-Fi выключен' (-not (Has 'MSFT_')) "$(@($global:screen) -join ' ')"
$global:na=@($wasNa)+(WifiCard 'Up'); Invoke-AdapterAutoSync 5; Sync-DnsAdapters
T 'верно: Wi-Fi включили - DNS роутера вернулся сам' (($global:srv['Wi-Fi 2'] -join ',') -eq '192.168.1.1' -and -not (Test-Path $F.DnsBackup))
T '(В10) а IPv6 без спроса не включился' (-not $global:v6['Wi-Fi 2'])
TwoCards; Enable-EncryptedDns 3 'off'; Invoke-FullResetSteps; T 'верно: полный сброс возвращает IPv6, где его выключил скрипт' $global:v6['Wi-Fi 2']

S 'В14. Ответ «роутер шифрует DNS» относится к сети Windows'
$gn=${function:Get-NetConnectionProfile}; Load 'Get-NetworkIds','Get-RouterDns','Get-RouterQuestion'
function Net($a,$id){ [pscustomobject]@{InterfaceAlias=$a;InstanceID=$id;Name="Сеть $id"} }; $global:nets=@(); function script:Get-NetConnectionProfile { [CmdletBinding()]param($InterfaceAlias) $global:nets }
TwoCards; $global:nets=@(Net 'Ethernet 4' 'A'); Save-RouterDns 'yes'; T 'верно: ответил «да» - шапка пишет «шифрует роутер»' ((Get-DnsEncText -Short) -eq 'шифрует роутер')
$global:nets=@((Net 'Ethernet 4' 'A'),(Net 'Wi-Fi 2' 'W')); T '(В14) подключился ещё и Wi-Fi: шапка говорит, что нужен ответ, а не «не шифруется»' ((Get-DnsEncText -Short) -match '4-7-1') "сейчас: $(Get-DnsEncText -Short)"
$script:CheckNotes=[Collections.Generic.List[string]]::new(); $script:PlanStep=[pscustomobject]@{Err=@();Warn=@();Level='';Text=''}; Invoke-RouterDnsAdvice; $script:PlanStep=$null; $nt="$($script:CheckNotes -join ' ')"; $script:CheckNotes=$null
T '(В14) «Проверить всё» сначала советует ответить про роутер, потом 4-2-3' ($nt -match '4-7-1' -and $nt.IndexOf('4-7-1') -lt $nt.IndexOf('4-2-3')) $nt
Save-RouterDns 'yes'; T 'верно: один ответ при двух сетях запоминается для обеих' ((Get-RouterDns) -eq 'yes'); $global:nets=@(Net 'Wi-Fi 2' 'W'); T 'верно: и действует, когда остался только Wi-Fi' ((Get-RouterDns) -eq 'yes')
$global:nets=@(Net 'Ethernet 4' 'B'); T '(В14) Windows сочла сеть новой: шапка тоже просит ответить' ((Get-DnsEncText -Short) -match '4-7-1') "сейчас: $(Get-DnsEncText -Short)"
TwoCards; $global:nets=@(Net 'Ethernet 4' 'A'); T 'верно: про роутер не отвечали ни разу - шапка пишет «не шифруется»' ((Get-DnsEncText -Short) -eq 'обычный, не шифруется')

S 'В15. 4-2-3, когда имена узнаёт роутер'
TwoCards; $global:nets=@(Net 'Ethernet 4' 'A'); $global:screen.Clear(); Ask 'y'; Enable-EncryptedDns 3; $x=(@($global:screen) -join ' ')
T '(В15) предупреждает про домашние имена и сразу пишет, как вернуть' ($x -match 'роутер' -and $x -match 'домашн' -and $x -match '4-2-1')
TwoCards; $global:srv=@{'Ethernet 4'=@('77.88.8.8');'Wi-Fi 2'=@('77.88.8.8')}; $global:screen.Clear(); Ask 'y'; Enable-EncryptedDns 3; T 'верно: DNS не роутер - лишнего предупреждения нет' (-not (Has 'домашн'))
function Advice { $global:screen.Clear(); Ask ''; Set-DnsVariant; $l=@($global:screen -match '^\s*[123].*рекомендуется'); "$($l[0])".Trim() }
TwoCards; T 'верно: про роутер не сказано - пункт 4-2 советует вариант 3' ((Advice) -like '3)*')
Save-RouterDns 'yes'; $ad=Advice; T '(В15) роутер шифрует DNS - пункт 4-2 советует вариант 1, а не 3' ($ad -like '1)*') "сейчас: $ad"
$global:nets=@(Net 'Ethernet 4' 'B'); $ad=Advice; T '(В15) в другой сети роутер шифровал, про эту не сказано - вариант 3 не «рекомендуется»' ($ad -notlike '3)*') "сейчас: $ad"
Set-Item function:script:Get-NetConnectionProfile $gn; Set-Item function:script:Get-NetIPInterface $gi; Set-Item function:script:Set-DnsClientServerAddress $sd; Set-Item function:script:Get-DnsClientServerAddress $gd; $global:na=$wasNa

S 'В11. Скачанный список вдруг накрыл почти весь интернет'
Fresh; Base; Alive; W $F.TunSource '[{"hostname":"5.5.5.0/24","ip":""},{"hostname":"6.6.6.0/24","ip":""}]'
$big='['+((@(1..9)+@(11..99)+@(101..126)+@(128..171)+@(173..191)+@(193..223)|%{ "{""hostname"":""$_.0.0.0/8"",""ip"":""""}" }) -join ',')+']'; $global:web=@{'x.example'=$big}
$script:Auto=$true; $Auto=$true; $ok=Save-ListFromUrl 'https://x.example/list.json' $F.TunSource; $Auto=$false; $script:Auto=$false
T '(В11) автообновление такой список само не принимает' (-not $ok -and [IO.File]::ReadAllText($F.TunSource) -match '5\.5\.5\.0')
W $F.TunSource '[{"hostname":"5.5.5.0/24","ip":""},{"hostname":"6.6.6.0/24","ip":""}]'; $global:web=@{'x.example'='[{"hostname":"7.7.0.0/16","ip":""},{"hostname":"8.10.0.0/16","ip":""}]'}; $script:Auto=$true; $Auto=$true; $ok=Save-ListFromUrl 'https://x.example/list.json' $F.TunSource; $Auto=$false; $script:Auto=$false
T 'верно: обычный рост списка принимается' $ok
$global:web=@{'x.example'='[{"hostname":"7.7.7.7","ip":""}]'}; W $F.TunSource ('['+((1..9|%{"{""hostname"":""5.5.$_.0/24"",""ip"":""""}"}) -join ',')+']'); $script:Auto=$true; $Auto=$true; $ok=Save-ListFromUrl 'https://x.example/list.json' $F.TunSource; $Auto=$false; $script:Auto=$false
T 'верно: усохший список не принимается' (-not $ok)

S 'В12. Пауза кончилась, пока ПК спал или был выключен'
foreach($b in 'SyncAdapters','CheckTunnel'){ T "(В12) задание -$b возвращает защиту сразу" ((Branch $b) -match 'Resume-Pauses') }
T '(В12) «Присмотр» снимает и забытую аварийную блокировку' ((Branch 'WatchTunnel') -match 'Clear-StaleLockdown')

S 'В13. «Присмотр» перебирает адреса сервера'
Fresh; Base; Alive; $global:sets=@(); Confirm-WatchTask; T '(В13) предел времени задания не меньше 10 минут' ($global:sets[-1].Min -ge 10) "сейчас: $($global:sets[-1].Min) мин"
Set-Item function:script:New-ScheduledTaskSettingsSet $ns; Set-Item function:script:New-ScheduledTaskTrigger $nt

S 'Мелочи'
$wasNa=$global:na; $global:na=@([pscustomobject]@{Name='Wi-Fi';PermanentAddress='AABBCC000009';MacAddress='';InterfaceDescription='Intel Wi-Fi';ifIndex=11;HardwareInterface=$true;Status='Disconnected';PnPDeviceID='y'},[pscustomobject]@{Name='vEthernet (LAN)';PermanentAddress='';MacAddress='';InterfaceDescription='Hyper-V Virtual Ethernet Adapter';ifIndex=20;HardwareInterface=$false;Status='Up';PnPDeviceID='x'})
Fresh; Base; Alive; $global:defroute='vEthernet (LAN)'; W $F.StopIps '5.5.5.5'; [void](Install-StopRules); $global:screen.Clear(); Show-Header; $line="$(@($global:screen -match 'защиты на нём')[0])"
T '(М1) у коммутатора Hyper-V шапка не советует 4-6-a: он не поможет' ($line -and $line -notmatch '4-6-a') $line; $global:na=$wasNa; $global:defroute='Ethernet 4'
Fresh; Base; Invoke-Plan @('2-4-1-secret.example','3') ''
T '(М2) сайт, набранный с ошибкой, не попадает в журнал: он может быть из зашифрованного списка' (-not (LogHas 'secret\.example'))

S 'Подозрения, которые не подтвердились'
$script:Auto=$true; $Auto=$true; T 'верно: скрытое автообновление не зависнет на вопросе' (Confirm-Action 'Точно?'); $Auto=$false; $script:Auto=$false
Names; Alive; Update-StopRules; $n0=StopOn; W $F.StopList '{"claude.ai":["5.5'; $global:screen.Clear(); Update-StopRules; T 'верно: повреждённый стоп-лист - действуют прежние правила' ((StopOn) -eq $n0 -and $n0)
Names; Alive; Update-StopRules; $global:watch='5.5.5.0/24'; $global:gap=$false; W $F.StopIps '9.9.8.8'; Update-StopRules; T 'верно: при замене правил нет перерыва в защите' (-not $global:gap); $global:watch=$null
Fresh; Base; W $F.TunSource '[{"hostname":"5.5.5.0/24\nPostUp = calc.exe","ip":"$(calc)"},{"hostname":"6.6.6.0/24","ip":""}]'; Alive; $c=Build-TunnelConf; T 'верно: из списка в конфиг попадают только адреса' ($c.Text -notmatch 'PostUp|calc')
