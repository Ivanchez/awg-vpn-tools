# Версия 2.8: «пора повторить», подпись 2-9, день недели, дата, состояния по-русски
$realResolve=$null
$ast=[Management.Automation.Language.Parser]::ParseFile($Src,[ref]$null,[ref]$null)
function Load([string[]]$names){ foreach($d in $ast.FindAll({param($a) $a -is [Management.Automation.Language.FunctionDefinitionAst] -and $a.Name -in $names},$true)){ . ([scriptblock]::Create(($d.Extent.Text -replace "^function ",'function script:'))) } }
function Has($rx){ [bool]($global:screen -match $rx) }
function Try-T($name,[scriptblock]$b){ try { $r=& $b; T $name ([bool]($r|Select-Object -Last 1)) } catch { T $name $false "$_" } }
function Get-NetIPAddress{}
function Base($h){ W $F.Base (Conf 'KEYa=' 'PUBa=' "${h}:443") }
function Why($s){ "$((Get-RepeatReason $s).Short)" }

S '1. Туннель: пора повторить 2-9'
Reset-All; Base 'new.example.org'; W $F.MyDomains 'a.example'; $global:alive=$true
function Test-TunnelAlive { $global:alive }
Try-T 'старое состояние без отпечатка: не пристаёт' { (Why 'Tun') -eq '' -and -not @(Get-ApplyReason|?{$_}).Count }
Try-T 'сразу после применения повторять не нужно' { Save-ApplyState (Build-TunnelConf); (Why 'Tun') -eq '' }
W $F.MyDomains "a.example`n# комментарий"
Try-T 'комментарий в своём файле не считается' { (Get-State).TunSig -and (Why 'Tun') -eq '' }
W $F.MyDomains 'a.example b.example'
Try-T 'добавлен домен: пора, списки изменились' { (Why 'Tun') -eq 'пора: списки изменились (повтори 2-9-y)' }
$global:alive=$false
Try-T 'применён при выключенном VPN: пора' { Save-ApplyState (Build-TunnelConf); (Why 'Tun') -eq 'пора: применён без VPN (повтори 2-9-y)' }
$global:alive=$true
Try-T 'повторён с VPN: пометка снята' { Save-ApplyState (Build-TunnelConf); (Why 'Tun') -eq '' }
W $F.MyDomains ''; $global:alive=$false
Try-T 'без своих доменов выключенный VPN не важен' { Save-ApplyState (Build-TunnelConf); (Why 'Tun') -eq '' }

S '2. Стоп-лист: пора повторить 2-9'
Reset-All; $global:alive=$true; W $F.StopIps '203.0.113.5'
Try-T 'после 2-9 повторять не нужно' { [void](Install-StopRules); (Get-State).StopSig -and (Why 'Stop') -eq '' }
W $F.StopIps '203.0.113.5 203.0.113.6'
Try-T 'изменился свой IP: пора' { (Why 'Stop') -eq 'пора: списки изменились (повтори 2-9-y)' }
Try-T 'пункт 2-9 в меню это показывает' { (& $MenuSites[8][3]) -eq 'пора: списки изменились (повтори 2-9-y)' }
Try-T 'после 2-9 подпись обычная' { [void](Install-StopRules); (& $MenuSites[8][3]) -eq 'всё применено' }
W $F.StopExclude '203.0.113.6'
Try-T 'изменились исключения: пора' { (Why 'Stop') -eq 'пора: списки изменились (повтори 2-9-y)' }
function icacls.exe {}; function Get-DnsClientServerAddress{[CmdletBinding()]param($InterfaceAlias,$AddressFamily)[pscustomobject]@{ServerAddresses=@('10.20.0.1')}}
function Get-NetAdapterBinding{[CmdletBinding()]param($Name,$ComponentID)[pscustomobject]@{Enabled=$false}}
function Get-NetFirewallProfile{[pscustomobject]@{Name='Private';Enabled='True'}}; function Resolve-DnsName{[CmdletBinding()]param([Parameter(Position=0)]$Name,$Type,[switch]$DnsOnly,[switch]$QuickTimeout,$Server) throw 'нет сети'}
function Show-MyIp{param([switch]$NoHead)}; function Read-AwgStatus{[pscustomobject]@{Up=$false;HandshakeAge=$null;Rx=0;Tx=0;Endpoint=$null}}
function Get-NetIPAddress{}
W $F.Settings '{"RouterDns":"no"}'
Try-T 'полная проверка советует 2-9' { $global:screen.Clear(); Invoke-FullCheck; Has 'Списки стоп-листа изменились' }

S '3. Расписание и состояния по-русски'
Try-T 'день недели словом' { (Get-DayText 1) -eq 'по воскресеньям' -and (Get-DayText 2) -eq 'по понедельникам' -and (Get-DayText 8) -eq 'по средам' }
Reset-All
function Get-ScheduledTask { [pscustomobject]@{State='Ready';Triggers=@([pscustomobject]@{DaysOfWeek=2;StartBoundary='2026-12-28T05:45:00'})} }
function Get-ScheduledTaskInfo { param([Parameter(ValueFromPipeline)]$i) [pscustomobject]@{NextRunTime=[datetime]'2026-12-28T05:45:00';LastRunTime=$null;LastTaskResult=267011} }
Try-T '5-2: понедельник, дата по-русски, «готово»' { $global:screen.Clear(); Show-Schedule; (Has 'по понедельникам в 05:45') -and (Has '28\.12\.2026 05:45') -and (Has '\(готово\)') }
Try-T 'тип запуска службы по-русски' { (Get-StartTypeText 'Manual') -eq 'вручную' -and (Get-StartTypeText 'Disabled') -eq 'отключён' }
