S 'Снимок меню'
Reset-All
function Get-ScheduledTaskInfo{param([Parameter(ValueFromPipeline)]$i)process{[pscustomobject]@{NextRunTime=(Get-Date);LastTaskResult=0}}}
W $F.StopIps '5.5.5.5'; [void](Install-StopRules)
$global:cnt=[ordered]@{}
foreach($n in 'Get-DnsClientServerAddress','Get-NetAdapterBinding','Get-Service','Get-Process'){ Set-Item "function:global:$n" ([scriptblock]::Create("param(`$Name,`$InterfaceAlias,`$AddressFamily,`$ComponentID,`$ErrorAction) $(if($n -eq 'Get-DnsClientServerAddress'){'[pscustomobject]@{ServerAddresses=@(''10.20.0.1'')}'}elseif($n -eq 'Get-NetAdapterBinding'){'[pscustomobject]@{Enabled=$false}'})")) }
foreach($n in 'Get-NetFirewallRule','Get-NetFirewallInterfaceFilter','Get-NetAdapter','Get-NetIPInterface','Get-NetRoute','Get-ScheduledTask','Get-DnsClientServerAddress','Get-NetAdapterBinding','Get-Service','Get-Process','Read-AwgStatus'){ [void](Set-PSBreakpoint -Command $n -Action ([scriptblock]::Create("`$global:cnt['$n']++"))) }
function Read-AwgStatus{ [pscustomobject]@{Up=$true;HandshakeAge=5} }
foreach($w in @(@('главное меню',$MenuMain,''),@('раздел 4',$MenuStopSites,'4'),@('раздел 6',$MenuDns,'6'))){ $global:cnt.Clear(); $global:screen.Clear(); Show-Menu 'x' $w[1] @() -Main:($w[2] -eq '') -Path $w[2]; $sum=($global:cnt.Values|Measure-Object -Sum).Sum; [Console]::WriteLine("$($w[0]): всего $sum  " + (($global:cnt.GetEnumerator()|%{"$($_.Key)=$($_.Value)"}) -join ', ')); T "$($w[0]): брандмауэр спрошен один раз" ($global:cnt['Get-NetFirewallRule'] -eq 1) }
Get-PSBreakpoint|Remove-PSBreakpoint
T 'снимок закрыт после отрисовки' ($null -eq $script:Snap)
$lg=[IO.File]::ReadAllText($LogFile); T 'время отрисовки в журнал не пишется' ($lg -notmatch 'Меню нарисовано|Меню из запомненного')
function Scr { $global:screen.Clear(); Show-Menu 'x' $MenuStopSites @() -Path '4'; $global:screen -join "`n" }
T 'действие сразу видно: блокировка' ((Scr) -notmatch 'АВАРИЙНАЯ'); [void](New-NetFirewallRule -DisplayName $RuleLockdown -Group $SysGroup -InterfaceAlias 'Ethernet 4' -RemoteAddress '1.1.1.1'); T '... включена' ((Scr) -match 'АВАРИЙНАЯ'); [void](Remove-Lockdown); T '... снята' ((Scr) -notmatch 'АВАРИЙНАЯ')
W $F.StopIps '5.5.5.5 6.6.6.6'; [void](Install-StopRules); T 'число адресов обновилось' ((Scr) -match 'закрыто: 2 адреса')
[void](New-NetFirewallRule -DisplayName $RuleDns53[0] -Group $SysGroup -InterfaceAlias 'Ethernet 4' -RemoteAddress 'x'); [void](New-NetFirewallRule -DisplayName $RuleDns53[1] -Group $SysGroup -InterfaceAlias 'Ethernet 4' -RemoteAddress 'x'); T 'порт 53 закрыт' ((Scr) -match 'порт 53: закрыт')
W $F.Base 'x'; W $F.BaseGood 'y'; $global:screen.Clear(); Show-Menu 'x' $MenuSettings @() -Path '4'; T '4-1 показывает неподтверждённый конфиг' (($global:screen -join '') -match 'НЕ ПОДТВЕРЖДЁН')
