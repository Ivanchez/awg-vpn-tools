# Версия 2.9: ответ в меню, жёлтое «пора», Enter после открытия файла, находки «Л» и «М»
$ast=[Management.Automation.Language.Parser]::ParseFile($Src,[ref]$null,[ref]$null)
function Load([string[]]$names){ foreach($d in $ast.FindAll({param($a) $a -is [Management.Automation.Language.FunctionDefinitionAst] -and $a.Name -in $names},$true)){ . ([scriptblock]::Create(($d.Extent.Text -replace "^function ",'function script:'))) } }
function Has($rx){ [bool]($global:screen -match $rx) }
function Try-T($name,[scriptblock]$b){ try { $r=& $b; T $name ([bool]($r|Select-Object -Last 1)) } catch { T $name $false "$_" } }
function icacls.exe {}
function Get-Me { [pscustomobject]@{Name='PC\User';User=[pscustomobject]@{Value='S-1-5-21-1'}} }

S '1. Ответ прямо в меню'
function P($t,$path){ $r=Split-MenuInput $t $path; "$($r.Id)|$($r.Choice)|$($r.Answer)" }
Try-T '2-9-y в разделе 2' { (P '2-9-y' '2') -eq '2-9||y' }
Try-T 'русские буквы: н = да, т = нет' { (P '2-9-н' '2') -eq '2-9||y' -and (P '2-9-т' '2') -eq '2-9||n' -and (P '2-9-да' '') -eq '2-9||y' }
Try-T 'из главного меню и из чужого раздела - то же' { (P '2-9-y' '') -eq '2-9||y' -and (P '2-9-y' '7') -eq '2-9||y' }
Try-T 'без ответа' { (P '2-9' '2') -eq '2-9||' -and (P '2-9' '') -eq '2-9||' }
function Show-Menu {}
$global:ran=@()
function Run-Menu([string[]]$lines,$path){ $global:q=[Collections.Queue]::new(); foreach($l in $lines){$global:q.Enqueue($l)}; $global:screen.Clear(); $global:ran=@()
  $was=$Submenus['2'].Items
  $Submenus['2'].Items=@(@('2','файл',{ $global:ran+='2' }),@('8','удалить',{ $global:ran+='8' }),@('9','Применить',{ $global:ran+="9:$(Confirm-Apply 'Применить?')" }))
  try { Invoke-Menu 'x' $Submenus['2'].Items 'sites' -Path $path } finally { $Submenus['2'].Items=$was } }
function Read-MenuLine($p){ if($global:q.Count){$global:q.Dequeue()}else{'0'} }
Try-T '2-9-y: пункт выполнен, вопрос отвечен сам' { $global:answers.Clear(); Run-Menu @('2-9-y') '2'; ($global:ran -join ',') -eq '9:True' -and (Has 'ответ из меню') }
Try-T '2-9-n: ответ «нет» - пункт не выполняется' { Run-Menu @('2-9-n') '2'; $global:ran.Count -eq 0 -and (Has 'отменено') }
Try-T 'обычный 2-9 спрашивает' { $global:answers.Enqueue('y'); Run-Menu @('2-9') '2'; ($global:ran -join ',') -eq '9:True' -and -not (Has 'ответ из меню') }
Try-T 'ответ не остаётся на следующий пункт' { $global:answers.Enqueue('n'); Run-Menu @('2-9-y','2-9') '2'; ($global:ran -join ',') -eq '9:True,9:False' }
Try-T 'удаление ответ в строке не принимает и ничего не делает' { Run-Menu @('2-8-y','7-9-y') '2'; $global:ran.Count -eq 0 -and (Has 'всегда спрашивает сам') }

S '2. «Пора» жёлтым'
function Write-Host { param([Parameter(Position=0)]$Object='',$ForegroundColor,$BackgroundColor,[switch]$NoNewline) $global:screen.Add("$Object"); if($ForegroundColor){$global:colors["$Object"]="$ForegroundColor"} }
$global:colors=@{}
Try-T 'пометка «пора» жёлтая, обычная - серая' { Show-MenuItems @(@('5','Применить',{},{ 'пора: списки изменились (повтори 2-9-y)' }),@('2','Файл',{},{ '3 шт.' })) '3'; $global:colors['пора: списки изменились (повтори 2-9-y)'] -eq 'Yellow' -and $global:colors['3 шт.'] -eq 'DarkGray' }

S '3. После открытия файла ждём Enter'
function Open-UserFile($p){ $global:opened=$p }
Try-T '2-5-1 открывает файл и ждёт Enter' { Reset-All; W $F.MyDomains 'a.example'; $global:answers.Enqueue('1'); $global:answers.Enqueue(''); & $MenuSites[4][2]; $global:opened -eq $F.MyDomains -and $global:answers.Count -eq 0 }

S '4. Конфиг: комментарии и IPv6'
Try-T '[Peer] с комментарием считается' { W "$dir/c.conf" "[Interface] # я`nPrivateKey = k`n[Peer] # сервер`nPublicKey = p`nEndpoint = 1.2.3.4:5 # дом`n"; $c=Read-AwgConf "$dir/c.conf"; $c.Peers -eq 1 -and $c.HasInterface -and $c.Endpoint -eq '1.2.3.4:5' }
Try-T 'Build-AwgText: AllowedIPs после [Peer] с комментарием' { (Build-AwgText @('[Peer] # x','PublicKey = p') @('10.0.0.0/8') '') -match 'AllowedIPs = 10\.0\.0\.0/8' }

S '5. Ссылки только https'
Reset-All
Try-T 'http не сохраняется, скрипт переспрашивает' { $global:screen.Clear(); $global:answers.Enqueue('http://x/list'); $global:answers.Enqueue(''); Edit-ListUrl $F.TunUrl $F.TunSource '2-9'; -not (Test-Path $F.TunUrl) -and (Has 'https') }

S '6. Расписание: 9:30 и переспрос'
Reset-All
function Show-Schedule {}
function New-ScheduledTaskTrigger { param([switch]$Weekly,$DaysOfWeek,$At,[switch]$Once,[switch]$AtStartup,[switch]$AtLogOn) if($Weekly){$global:at="$DaysOfWeek $($At.ToString('HH:mm'))"}; [pscustomobject]@{Delay=''} }
Try-T 'неверный день и время переспрашиваются, 9:30 принят' { foreach($a in '8','1','25:00','9:30','n'){$global:answers.Enqueue($a)}; try { Enable-Schedule } catch {}; $global:at -eq 'Monday 09:30' }

S '7. Свои домены: IP не принимается за домен'
Reset-All; $global:sec=[pscustomobject]@{Tunnel=@();Stop=@()}
function Get-SecretDomains { $global:sec }; function Save-SecretDomains($o){ $global:sec=$o }; function Get-TunnelResolvers { @() }; function Get-DnsCache { @{} }; function Save-DnsCache {}; function Test-SystemDnsAllowed { $false }
Try-T '1.2.3.44 не добавлен, предложены «Мои IP»' { $global:screen.Clear(); $global:answers.Enqueue('1.2.3.44'); $global:answers.Enqueue(''); Edit-SecretDomains 'Tunnel'; @($global:sec.Tunnel).Count -eq 0 -and (Has '2-5-3') }

S '8. Настройки: повреждённый файл'
Reset-All
Try-T 'берётся прошлая копия, а не значения по умолчанию' { Set-SettingValue 'Mode' 'stoponly'; Set-SettingValue 'RouterDns' 'yes'; W $F.Settings '{обрыв'; (Get-Settings).Mode -eq 'stoponly' }
Try-T '«не знаю» запоминается и не переспрашивается' { Reset-All; $global:answers.Enqueue('?'); Set-RouterDns -Ask; (Get-Settings).RouterDns -eq 'dontknow' }

S '9. Журнал: ротация'
Try-T 'больше 1 МБ - переносится в .old' { W $LogFile ('x'*1100000); Write-Log 'INFO' 'после'; (Test-Path "$LogFile.old") -and (Get-Item $LogFile).Length -lt 1000 }

S '10. Проверка сайта'
Reset-All; $global:route='Ethernet 4'
function Get-RouteAlias($ip){ $global:route }
$stop=@([pscustomobject]@{Rule='r';Entry='203.0.113.5';On=$true})
Try-T 'таймаут - не «так и задумано»' { $global:screen.Clear(); function script:Test-Tcp($a,$b,$c){ $script:TcpError='timeout'; $false }; [void](Test-TargetIp '203.0.113.5' $stop @() ''); -not (Has 'так и задумано') -and (Has 'не доказана') }
Try-T 'запрет брандмауэра (AccessDenied) - «так и задумано»' { $global:screen.Clear(); function script:Test-Tcp($a,$b,$c){ $script:TcpError='AccessDenied'; $false }; [void](Test-TargetIp '203.0.113.5' $stop @() ''); Has 'так и задумано' }
Try-T 'код ошибки достаётся из исключения' { (Get-SocketCode ([Exception]::new('x',[Net.Sockets.SocketException]::new(10013)))) -eq 'AccessDenied' }

S '11. Проверки состояния после команд'
Reset-All
function Disable-NetAdapterBinding{[CmdletBinding()]param($Name,$ComponentID)}; function Get-NetAdapterBinding{[CmdletBinding()]param($Name,$ComponentID)[pscustomobject]@{Enabled=$true}}
Try-T 'IPv6 не отключился - не пишет [OK]' { $global:screen.Clear(); Set-IPv6Binding 'Ethernet 4' $false; (Has 'не получилось') -and -not (Has '\[OK\]') }

S '12. Удаление правила уменьшает число записей'
Reset-All; W $F.StopIps '203.0.113.5 203.0.113.9'
function Get-DnsClientServerAddress{[CmdletBinding()]param($InterfaceAlias,$AddressFamily)[pscustomobject]@{ServerAddresses=@('203.0.113.9')}}
Try-T 'предупреждение: стоп-лист закрывает DNS ПК' { [void](Install-StopRules); Has 'закрывает DNS-сервер' }
Try-T 'после удаления правила записей 0' { $global:answers.Enqueue('1'); $global:answers.Enqueue('y'); Remove-OneStopRule; (Get-State).StopCount -eq 0 }

S '13. DNS провайдера, закрытый блокировкой'
Reset-All; W $F.Base (Conf 'KEYa=' 'PUBa=' 'old.example.net:443'); $global:aliveKeys=@('KEYa=@198.51.100.10:443')
function Test-TunnelHealthy($w=60){ [pscustomobject]@{Ok=$false;Handshake=$true;ViaTunnel=$true;Tcp=$true;Dns=$false;Message='DNS не отвечает'} }
function Resolve-A($n,$s){ if(Test-LockdownActive){@()}else{'203.0.113.1'} }
Try-T 'после снятия блокировки DNS отвечает - без предупреждения' { $b=Build-TunnelConf; $r=Invoke-TunnelApply $b; $r -eq 'ok' -and (Has 'после снятия блокировки') }

S '14. Полная проверка, шапка и повреждённая копия DNS без посторонних ошибок'
Reset-All; $global:aliveKeys=@()
function Get-CimInstance { [CmdletBinding()]param($Namespace,$ClassName,$Filter) }
function Get-NetFirewallProfile { [pscustomobject]@{Name='Private';Enabled='True';AllowLocalFirewallRules='False'} }
function Resolve-DnsName { [CmdletBinding()]param([Parameter(Position=0)]$Name,$Type,[switch]$DnsOnly,[switch]$QuickTimeout,$Server) throw 'нет сети' }
function Show-MyIp { param([switch]$NoHead) }; function Read-AwgStatus { [pscustomobject]@{Up=$false;HandshakeAge=$null;Rx=0;Tx=0;Endpoint=$null} }
function Get-NetIPAddress {}; function Get-DnsClientServerAddress { [CmdletBinding()]param($InterfaceAlias,$AddressFamily) [pscustomobject]@{ServerAddresses=@('10.20.0.1')} }
function Get-NetAdapterBinding { [CmdletBinding()]param($Name,$ComponentID) [pscustomobject]@{Enabled=$false} }
$global:na += [pscustomobject]@{Name='Tailscale';PermanentAddress='';MacAddress='';InterfaceDescription='Tailscale Tunnel';ifIndex=12;HardwareInterface=$false;Status='Up'}
W $F.Settings '{"RouterDns":"no"}'
Try-T 'чужой виртуальный адаптер - не проблема; итог с замечаниями' { $Error.Clear(); $global:screen.Clear(); Invoke-FullCheck; (Has 'Без правил \(виртуальные.*Tailscale') -and -not (Has 'не защищаются') -and (Has 'замечаний: \d+') -and (Has 'запрещает местные правила') -and @($Error | Where-Object { "$_" -ne 'нет сети' }).Count -eq 0 }
Try-T 'в режиме «только стоп-лист» нет AmneziaWG и конфига в проблемах' { Set-SettingValue 'Mode' 'stoponly'; $global:screen.Clear(); Invoke-FullCheck; -not (Has 'Нет конфига подключения  ->') }
Try-T 'адаптера нет во втором правиле - найдено' { Reset-All; [void](New-NetFirewallRule -DisplayName a -Group $StopGroup -InterfaceAlias 'Ethernet 4' -RemoteAddress '1.1.1.1'); [void](New-NetFirewallRule -DisplayName b -Group $StopGroup -InterfaceAlias 'x' -RemoteAddress '1.1.1.2'); (Get-UncoveredAdapters @('Ethernet 4')) -contains 'Ethernet 4' }
Try-T 'шапка показывает последнюю ошибку автообновления' { Reset-All; W $F.State '{"AutoResult":"error","AutoEnd":"2026-12-28 05:46","AutoReason":"список не скачался"}'; $global:screen.Clear(); Show-Header; Has 'Последнее автообновление.*список не скачался' }
function Set-DnsClientServerAddress { [CmdletBinding()]param($InterfaceAlias,[switch]$ResetServerAddresses,$ServerAddresses) $global:ops+="dns reset $InterfaceAlias" }
function Remove-ItemProperty { [CmdletBinding()]param($Path,$Name) }
Try-T 'повреждённый dns-backup.json: DNS на адаптере остаётся, без обрыва' { Reset-All; W $F.DnsBackup '{обрыв'; Restore-Dns -NoPrompt; ($global:ops -notcontains 'dns reset Ethernet 4') -and -not (Test-Path $F.DnsBackup) }
