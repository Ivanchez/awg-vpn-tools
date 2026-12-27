# Версия 2.11: запасной DNS мимо VPN, DNS на новом адаптере, вопрос про роутер, адаптеры, своя подсеть в блокировке, замечания
$ast=[Management.Automation.Language.Parser]::ParseFile($Src,[ref]$null,[ref]$null)
function Has($rx){ [bool]($global:screen -match $rx) }
function Try-T($name,[scriptblock]$b){ try { $r=& $b; T $name ([bool]($r|Select-Object -Last 1)) } catch { T $name $false "$_" } }
function icacls.exe {}
$global:pol=$null; $global:uac=1
function Get-RegValue($p,$n){ if($n -eq 'DoHPolicy'){$global:pol}elseif($n -eq 'EnableLUA'){$global:uac}elseif($n -eq 'DohFlags'){ if($global:dohOn -contains (Split-Path $p -Leaf)){1} } }
$global:dohOn=@(); $global:srv=@{'Ethernet 4'=@('10.20.0.1')}
function Get-DnsClientServerAddress{ [CmdletBinding()]param($InterfaceAlias,$AddressFamily) [pscustomobject]@{ServerAddresses=@($global:srv[$InterfaceAlias]|?{$_})} }
function Set-DnsClientServerAddress{ [CmdletBinding()]param($InterfaceAlias,$ServerAddresses,[switch]$ResetServerAddresses) if($global:failDns){throw 'нельзя'}; $global:srv[$InterfaceAlias]=@($ServerAddresses) }
$global:v6=@{}
function Get-NetAdapterBinding { [CmdletBinding()]param($Name,$ComponentID) [pscustomobject]@{Enabled=[bool]$global:v6[$Name]} }
function Disable-NetAdapterBinding { [CmdletBinding()]param($Name,$ComponentID) $global:v6[$Name]=$false }
$mainDns='9.9.9.9','1.1.1.1','8.8.8.8'; $resDns='149.112.112.112','1.0.0.1','8.8.4.4'
function InList($list,$ip){ $v=(Get-V4Bounds $ip).S; [bool]@($list|%{Get-V4Bounds $_}|?{$_ -and $_.S -le $v -and $_.E -ge $v}).Count }
function AllowedNow { @(((Build-TunnelConf).Text -split "`r?`n"|?{$_ -match '^AllowedIPs'}) -replace '^AllowedIPs\s*=\s*' -split '\s*,\s*') }
function Base { W $F.Base (Conf 'KEYa=' 'PUBa=' 'old.example.net:443') }

S '1. Запасной DNS мимо туннеля'
Reset-All; Base
Try-T 'первые адреса - в туннеле, вторые - напрямую' { $a=AllowedNow; -not @($mainDns|?{-not (InList $a $_)}).Count -and -not @($resDns|?{InList $a $_}).Count }
Try-T 'даже если список сайтов или стоп-лист их накрывает' { W $F.MyIps '8.8.4.0/24'; W $F.StopIps '1.0.0.0/24'; $a=AllowedNow; (InList $a '8.8.4.5') -and (InList $a '1.0.0.2') -and -not @($resDns|?{InList $a $_}).Count }
Try-T 'стоп-лист не закрывает запасной DNS, соседний адрес закрывает' { [void](Install-StopRules); $r=@($global:fw|?{$_.Group -eq $StopGroup}|%{$_.RemoteAddress}); (InList $r '1.0.0.2') -and -not (InList $r '1.0.0.1') }
Try-T 'это не считается «адресов нет в туннеле»' { W $F.Current (Build-TunnelConf).Text; (Get-StopGapCount $script:StopApplied) -eq 0 }
Try-T 'записи, которые его не задевают, не меняются' { Reset-All; W $F.StopIps "203.0.113.0`n203.0.113.1"; [void](Install-StopRules); @($global:fw[0].RemoteAddress).Count -eq 2 }
Try-T 'после обновления скрипта - «пора 2-9-y»: набор DNS в туннеле другой' { Reset-All; Base; W $F.State '{"TunnelCount":5}'; $global:pol=3; (Get-RepeatReason 'Tun').Short -match 'DNS-серверы.*2-9-y' }
Try-T 'после применения подсказка исчезает' { $global:pol=3; $b=Build-TunnelConf; Save-ApplyState $b; -not (Get-RepeatReason 'Tun') }
Try-T 'в шапке без VPN - «напрямую (VPN выключен)»' { (Get-DnsEncText -Short) -match 'напрямую \(VPN выключен\)' }
Try-T 'сервер недоступен - $false без ошибки' { -not (Test-DohServer '127.0.0.1' 'dns.example' 500) }

S '2. 4-2 и новый адаптер'
$wifi=[pscustomobject]@{Name='Wi-Fi';InterfaceGuid='{2}';InterfaceDescription='MediaTek';ifIndex=20;HardwareInterface=$true;Status='Up';PnPDeviceID='PCI\1'}
$naBase=$global:na
function Six1 { Reset-All; $global:na=$naBase; $global:pol=$null; $global:failDns=$false; $global:srv=@{'Ethernet 4'=@('10.20.0.1');'Wi-Fi'=@('192.168.0.1')}; $global:v6=@{'Ethernet 4'=$false;'Wi-Fi'=$true}; Save-DnsBackup; $global:srv['Ethernet 4']=@('9.9.9.9'); $global:pol=3; $global:na=@($naBase)+$wifi }
Try-T 'включил Wi-Fi: DNS тот же, прежний запомнен, IPv6 выключен как на остальных' { Six1; Sync-DnsAdapters; $b=Get-Content $F.DnsBackup -Raw|ConvertFrom-Json; $w=@($b.Adapters|?{$_.Alias -eq 'Wi-Fi'})[0]; $global:srv['Wi-Fi'][0] -eq '9.9.9.9' -and $global:srv['Wi-Fi'].Count -eq 6 -and "$($w.Servers)" -eq '192.168.0.1' -and $w.IPv6 -and -not $global:v6['Wi-Fi'] }
Try-T 'известный адаптер не трогается: DNS могли сменить вручную' { $global:srv['Ethernet 4']=@('77.1.1.1'); $global:srv['Wi-Fi']=@('77.1.1.2'); Sync-DnsAdapters; "$($global:srv['Ethernet 4']) $($global:srv['Wi-Fi'])" -eq '77.1.1.1 77.1.1.2' }
Try-T 'не поставился - в копии его нет, попробует снова' { Six1; $global:failDns=$true; Sync-DnsAdapters; $n=@((Get-Content $F.DnsBackup -Raw|ConvertFrom-Json).Adapters).Count; $global:failDns=$false; Sync-DnsAdapters; $n -eq 1 -and $global:srv['Wi-Fi'][0] -eq '9.9.9.9' }
Try-T 'IPv6 на остальных включён - не трогается' { Six1; $global:v6['Ethernet 4']=$true; Sync-DnsAdapters; $global:v6['Wi-Fi'] }
Try-T '4-2 выключен - ничего не меняет' { Six1; $global:pol=$null; Sync-DnsAdapters; $global:srv['Wi-Fi'][0] -eq '192.168.0.1' }
Try-T 'задание «Адаптеры под защитой» и запуск это вызывают' { @([regex]::Matches($ast.Extent.Text,'try \{ Sync-DnsAdapters \}')).Count -eq 2 }

S '3. Вопрос про роутер'
$global:nets=@{'Ethernet 4'='{home}'}
function Get-NetConnectionProfile { [CmdletBinding()]param($InterfaceAlias) $global:nets.Keys|%{[pscustomobject]@{InterfaceAlias=$_;InstanceID=$global:nets[$_]}} }
function Get-ProbeTarget { [pscustomobject]@{Alias='Ethernet 4';Ip='10.20.0.1'} }
function Home1 { Reset-All; $global:na=$naBase; $global:pol=$null; $global:dohOn=@(); $global:srv=@{'Ethernet 4'=@('10.20.0.1')}; $global:nets=@{'Ethernet 4'='{home}'} }
Try-T 'прежний ответ «да» привязан к текущей сети' { Home1; W $F.Settings '{"RouterDns":"yes"}'; Convert-RouterAnswer; (Get-RouterDns) -eq 'yes' -and (Get-DnsEncryption) -eq 'router' }
Try-T 'другая сеть: ответ не действует, DNS «не шифруется», свои домены туда не уходят' { $global:nets=@{'Ethernet 4'='{hotel}'}; (Get-RouterDns) -eq 'unknown' -and (Get-DnsEncryption) -eq 'none' -and -not (Test-SystemDnsAllowed) }
Try-T 'в новой сети свой ответ; вернулся домой - прежний' { Save-RouterDns 'no'; $a=Get-RouterDns; $global:nets=@{'Ethernet 4'='{home}'}; $a -eq 'no' -and (Get-RouterDns) -eq 'yes' }
Try-T 'номер сети неизвестен - по-старому' { $global:nets=@{}; W $F.Settings '{"RouterDns":"yes"}'; (Get-RouterDns) -eq 'yes' }
Try-T 'DNS шифрует Windows (адаптер или 4-2) - не спрашивает' { Home1; $global:srv=@{'Ethernet 4'=@('9.9.9.9','1.1.1.1')}; $global:dohOn='9.9.9.9','1.1.1.1'; $a=Get-RouterQuestion; $global:dohOn=@(); $global:pol=3; $b=Get-RouterQuestion; $global:pol=$null; -not $a.Need -and -not $b.Need }
Try-T 'DNS - не роутер: не спрашивает и говорит, что не шифруется' { Home1; $global:srv=@{'Ethernet 4'=@('77.88.8.8')}; $q=Get-RouterQuestion; -not $q.Need -and $q.Why -match '77\.88\.8\.8' }
Try-T 'DNS - роутер без шифрования в Windows: спрашивает' { Home1; (Get-RouterQuestion).Need }
Try-T 'роутер с «белым» адресом тоже роутер' { function script:Get-ProbeTarget { [pscustomobject]@{Alias='Ethernet 4';Ip='45.67.89.1'} }; $global:srv=@{'Ethernet 4'=@('45.67.89.1')}; (Get-RouterQuestion).Need }

S '4. Адаптеры'
$global:naAll=@($naBase[0],[pscustomobject]@{Name='Беспроводная сеть';InterfaceDescription='MediaTek';ifIndex=20;HardwareInterface=$true;Status='Not Present';PnPDeviceID='PCI\X'},[pscustomobject]@{Name='Беспроводная сеть 4';InterfaceDescription='MediaTek';ifIndex=21;HardwareInterface=$true;Status='Not Present';PnPDeviceID='PCI\X'},[pscustomobject]@{Name='Bluetooth';InterfaceDescription='Bluetooth Device';ifIndex=22;HardwareInterface=$false;Status='Not Present';PnPDeviceID='BTH\1'})
# как в Windows: -Physical пропускает отсутствующие карты
function script:Get-NetAdapter { [CmdletBinding()]param([switch]$Physical,$Name) $global:naAll|?{(-not $Physical -or ($_.HardwareInterface -and $_.Status -ne 'Not Present')) -and (-not $Name -or $_.Name -eq $Name)} }
function script:Get-NetIPInterface { [CmdletBinding()]param($InterfaceIndex) $global:naAll|?{$_.Status -ne 'Not Present' -and (-not $InterfaceIndex -or $_.ifIndex -eq $InterfaceIndex)}|%{[pscustomobject]@{InterfaceIndex=$_.ifIndex}} }
Try-T 'отсутствующий Wi-Fi в «авто» показан, Bluetooth - нет' { Home1; $v=Get-AdapterView; "$($v.Active)|$($v.Later -join ',')" -eq 'Ethernet 4|Беспроводная сеть,Беспроводная сеть 4' }
Try-T 'одна карта - одна строка' { $v=Get-AdapterView; @($v.LaterText).Count -eq 1 -and $v.LaterText[0] -match 'той же карты: 1' }
Try-T 'в списке 4-6 она одна; выбор берёт все её записи' { $global:screen.Clear(); $global:answers.Enqueue('2,3'); Select-Adapters; $c=Get-Settings; (Has '3\) \[\*\] Беспроводная сеть ') -and -not (Has '\) \[.\] Беспроводная сеть 4') -and @($c.Adapters) -contains 'Беспроводная сеть 4' -and @($c.Adapters).Count -eq 3 }

S '5. Блокировка не закрывает свою подсеть'
${function:script:Get-NetAdapter}={ [CmdletBinding()]param([switch]$Physical,$Name) $global:na|?{-not $Name -or $_.Name -eq $Name} }; ${function:script:Get-NetIPInterface}={ [CmdletBinding()]param($InterfaceIndex) $global:na|%{[pscustomobject]@{InterfaceIndex=$_.ifIndex}} }
function script:Get-NetIPAddress { [CmdletBinding()]param($InterfaceAlias,$AddressFamily) [pscustomobject]@{IPAddress='45.67.89.15';PrefixLength=$global:len} }
Try-T 'принтер в «белой» подсети доступен, соседняя сеть закрыта' { Home1; $global:len=24; [void](Enable-Lockdown @('1.2.3.4')); $r=@($global:fw|?{$_.DisplayName -eq $RuleLockdown})[0].RemoteAddress; -not (InList $r '45.67.89.19') -and (InList $r '45.67.90.1') -and (InList $r '8.8.8.8') }
Try-T 'слишком широкая подсеть не открывается' { [void](Remove-Lockdown); $global:len=8; [void](Enable-Lockdown @('1.2.3.4')); $r=@($global:fw|?{$_.DisplayName -eq $RuleLockdown})[0].RemoteAddress; [void](Remove-Lockdown); InList $r '45.67.89.19' }

S '6. Замечания'
Try-T 'подсеть своя - замечание; чужая - «делать ничего не нужно»; IP неизвестен - честно' { $script:CheckNotes=[Collections.Generic.List[string]]::new(); Show-SubnetLeak '45.67.89.0/24' '45.67.89.152'; $a=$script:CheckNotes.Count; Show-SubnetLeak '91.92.93.0/24' '45.67.89.152'; $b=$script:CheckNotes.Count; $c=Has 'не твой адрес'; Show-SubnetLeak '91.92.93.0/24' ''; $a -eq 1 -and $b -eq 1 -and $c -and (Has 'не проверить') }
function Get-NetFirewallProfile { [pscustomobject]@{Name='Private';Enabled='True'} }
function Show-MyIp { param([switch]$NoHead) $script:DirectIp='45.67.89.152' }; function Read-AwgStatus { [pscustomobject]@{Up=$false;HandshakeAge=$null;Rx=0;Tx=0;Endpoint=$null} }
function Get-DnsClientDohServerAddress { [CmdletBinding()]param($ServerAddress) [pscustomobject]@{AllowFallbackToUdp=$false} }
function Get-ScheduledTaskInfo { [CmdletBinding()]param([Parameter(ValueFromPipeline)]$i) process{ [pscustomobject]@{LastTaskResult=1;LastRunTime=[datetime]'2026-12-24 16:03';NextRunTime=$null} } }
function Resolve-DnsName { [CmdletBinding()]param([Parameter(Position=0)]$Name,$Type,[switch]$DnsOnly,[switch]$QuickTimeout,$Server) if($global:dnsDead){throw 'нет сети'}; [pscustomobject]@{Type='TXT';Strings=@('172.70.1.1')}; [pscustomobject]@{Type='TXT';Strings=@('edns0-client-subnet 91.92.93.0/24')} }
function script:Test-DohServer { $global:resOk }
function Full { $global:screen.Clear(); Invoke-FullCheck }
$global:len=24
Try-T 'UAC выключен - замечание; автообновление названо по-человечески' { Home1; W $F.Settings '{"RouterDns":"no"}'; $global:uac=0; $global:tasks[$TaskName]=[pscustomobject]@{State='Ready';Triggers=@()}; W $F.State '{"AutoStart":"2026-12-24 16:03","AutoEnd":"2026-12-24 16:03","AutoResult":"skip","AutoReason":"VPN не был подключён"}'; Full; (Has '- Контроль учётных записей \(UAC\) выключен') -and (Has '- Автообновление: последнее 24\.12 16:03 - пропущено: VPN не был подключён.*5-4') -and -not (Has '- Причина') }
Try-T 'UAC включён - молчит; чужая подсеть - не замечание' { $global:uac=1; Full; -not (Has 'UAC') -and (Has 'не твой адрес') -and -not (Has '- DNS-сервер передаёт') }
function Pol { Home1; $global:pol=3; $global:srv=@{'Ethernet 4'=@('9.9.9.9','149.112.112.112')}; W $F.State (@{TunnelCount=5;TunReserve=($DnsReserve -join ' ')}|ConvertTo-Json) }
Try-T '4-2: запасной DNS проверен напрямую' { Pol; $global:resOk=$true; Full; $a=Has 'Запасной DNS отвечает напрямую: 149'; $global:resOk=$false; Full; $a -and (Has 'напрямую не отвечает') -and -not (Has '- Запасной DNS напрямую') }
Try-T '4-2, а на адаптере обычный DNS - проблема' { Pol; $global:srv=@{'Ethernet 4'=@('192.168.0.1')}; Full; Has '- Ethernet 4: DNS без шифрования' }
Try-T '4-2 без VPN и без ответа - замечание, а не «так и должно быть»' { Pol; $global:dnsDead=$true; Full; $global:dnsDead=$false; (Has '- DNS не отвечает: VPN выключен') -and -not (Has 'нормально: шифрованный') }
Try-T 'нигде не осталось «без VPN DNS не работает»' { $ast.Extent.Text -notmatch 'Без VPN DNS работать не будет|без VPN не работает|сайты по имени открываться не будут|без VPN имена не работают|имя сайта просто не находится' }
