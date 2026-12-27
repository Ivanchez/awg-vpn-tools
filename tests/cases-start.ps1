function Get-CimInstance { [CmdletBinding()]param($Namespace,$ClassName,$Filter) }
S 'Запуск, шапка, полная проверка, сброс'
Reset-All
function icacls.exe {}; function Get-DnsClientServerAddress{[CmdletBinding()]param($InterfaceAlias,$AddressFamily)[pscustomobject]@{ServerAddresses=@('10.20.0.1')}}
function Get-NetAdapterBinding{[CmdletBinding()]param($Name,$ComponentID)[pscustomobject]@{Enabled=$false}}
function Get-NetFirewallProfile{[pscustomobject]@{Name='Private';Enabled='True'}}; function Resolve-DnsName{[CmdletBinding()]param([Parameter(Position=0)]$Name,$Type,[switch]$DnsOnly,[switch]$QuickTimeout,$Server) throw 'нет сети'}
function Get-ScheduledTaskInfo{param([Parameter(ValueFromPipeline)]$i)process{[pscustomobject]@{NextRunTime=(Get-Date);LastRunTime=(Get-Date);LastTaskResult=0}}}
function Show-MyIp{param([switch]$NoHead)}; function Read-AwgStatus{[pscustomobject]@{Up=$false;HandshakeAge=$null;Rx=0;Tx=0;Endpoint=$null}}
function Get-NetIPAddress{}
W $F.StopIps '5.5.5.5'; [void](Install-StopRules); [void](Enable-Lockdown @('1.2.3.4')); W $F.Settings '{"AdapterMode":"manual","Adapters":["Ethernet 4"],"RouterDns":"no"}'
$full=[IO.File]::ReadAllText($Src); $blk=$full.Substring($full.LastIndexOf('#   ЗАПУСК')); $m1=$blk.IndexOf('Initialize-Dirs'); $m2=$blk.IndexOf("`nif (`$Auto) {")
$Error.Clear(); $global:screen.Clear(); . ([scriptblock]::Create($blk.Substring($m1,$m2-$m1)))
T 'запуск: забытая блокировка снята, задание адаптеров создано' (-not (Test-LockdownActive) -and $global:tasks[$AdapterTaskName] -and -not ($global:screen -match '\[X\]')) ($global:screen -join '|')
$global:screen.Clear(); . ([scriptblock]::Create($blk.Substring($m1,$m2-$m1))); T 'второй запуск: молча' ($global:screen.Count -eq 0) ($global:screen -join '|')
$global:na+=[pscustomobject]@{Name='USB';PermanentAddress='AABBCC0000AA';MacAddress='x';InterfaceDescription='Remote NDIS';ifIndex=12;HardwareInterface=$true;Status='Up'}; $global:defroute='USB'
$global:screen.Clear(); Show-Header; T 'шапка: красная строка' ([bool]($global:screen -match 'К сети подключён «USB»')) ($global:screen -join '|'); $global:defroute='Ethernet 4'
$global:screen.Clear(); Show-Header; T 'шапка: строки нет, когда всё в порядке' (-not ($global:screen -match '!!!'))
W $F.Base (Conf 'KEYb=' 'PUBb=' 'new.example.org:443'); W $F.BaseGood (Conf 'KEYa=' 'PUBa=' 'old.example.net:1')
$global:screen.Clear(); Invoke-FullCheck; T 'полная проверка прошла до конца' ([bool]($global:screen -match '--- Итог') -and [bool]($global:screen -match 'ни разу не подключился') -and -not ($global:screen -match 'другие адаптеры')) (($global:screen|select -Last 8) -join '|')
'main','vpn','stop','conn','dns','update','tools'|%{Show-Help $_}
$global:answers.Enqueue('1');$global:answers.Enqueue('y'); $global:tasks[$TaskName]=1; function Restore-Dns{param([switch]$NoPrompt)}; Invoke-FullReset
T 'сброс: правил и заданий нет, конфиг и копия остались, замок отдан' ($global:fw.Count -eq 0 -and $global:tasks.Count -eq 0 -and (Test-Path $F.Base) -and (Test-Path $F.BaseGood) -and $script:LockDepth -eq 0) "$($global:fw.Count) $($global:tasks.Keys)"
$own=@($Error|?{$_.Exception.Message -notmatch 'нет сети|нет правила|Cannot find path|does not exist|COM|supported|Cannot find drive|Unable to find type'}); T 'посторонних ошибок нет' ($own.Count -eq 0) (($own|select -First 4|%{"$($_.InvocationInfo.ScriptLineNumber): $($_.Exception.Message)"}) -join ' || ')
