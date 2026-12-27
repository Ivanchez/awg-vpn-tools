# Версия 2.10: проверка брандмауэра делом, ответ n, номер без «4-», copy, импорт с повтором, итоги, адаптеры, внешний IP, пояснения
$ast=[Management.Automation.Language.Parser]::ParseFile($Src,[ref]$null,[ref]$null)
function Load([string[]]$names){ foreach($d in $ast.FindAll({param($a) $a -is [Management.Automation.Language.FunctionDefinitionAst] -and $a.Name -in $names},$true)){ . ([scriptblock]::Create(($d.Extent.Text -replace "^function ",'function script:'))) } }
function Has($rx){ [bool]($global:screen -match $rx) }
function Try-T($name,[scriptblock]$b){ try { $r=& $b; T $name ([bool]($r|Select-Object -Last 1)) } catch { T $name $false "$_" } }
function icacls.exe {}
function Read-AwgStatus { [pscustomobject]@{Up=$false;HandshakeAge=$null;Rx=0;Tx=0;Endpoint=$null} }
function Get-NetIPAddress {}; function Get-DnsClientServerAddress { [CmdletBinding()]param($InterfaceAlias,$AddressFamily) [pscustomobject]@{ServerAddresses=@('10.20.0.1')} }
function Get-NetAdapterBinding { [CmdletBinding()]param($Name,$ComponentID) [pscustomobject]@{Enabled=$false} }
$global:colors=@{}
function Write-Host { param([Parameter(Position=0)]$Object='',$ForegroundColor,$BackgroundColor,[switch]$NoNewline) $global:screen.Add("$Object"); $global:colors["$Object"]="$ForegroundColor/$BackgroundColor" }
function Color($rx){ $k=@($global:colors.Keys|?{$_ -match $rx})[0]; if($k){$global:colors[$k]} }

S '1. Проверка брандмауэра делом'
$global:probe=[pscustomobject]@{Alias='Ethernet 4';Ip='10.20.0.1'}; function Get-ProbeTarget { $global:probe }
$global:third=@(); function Get-CimInstance { [CmdletBinding()]param($Namespace,$ClassName,$Filter) $global:third }
$global:enforce=$true; $global:plain='open'; $global:denied='AccessDenied'
function script:Test-Tcp($ip,$port,$ms){ $hit=@($global:fw|?{$_.DisplayName -eq $RuleProbe -and $_.RemoteAddress -contains $ip}).Count
  $r=if($hit -and $global:enforce){$global:denied}else{$global:plain}; $script:TcpError=$(if($r -eq 'open'){''}else{$r}); $r -eq 'open' }
Reset-All
Try-T 'запрет сработал - ok, пробное правило убрано' { $r=Test-FirewallReal; $r -eq 'ok' -and -not @($global:fw|?{$_.DisplayName -eq $RuleProbe}).Count -and ($global:ops -match 'add').Count }
Try-T 'соединение прошло мимо запрета - bad' { $global:enforce=$false; $r=Test-FirewallReal; $r -eq 'bad' -and $global:fw.Count -eq 0 }
Try-T 'порт закрыт, но отвечает - разница видна' { $global:plain='ConnectionRefused'; $a=Test-FirewallReal; $global:enforce=$true; $b=Test-FirewallReal; $a -eq 'bad' -and $b -eq 'ok' }
Try-T 'роутер молчит, запрет не виден - unknown, не bad' { $global:plain='timeout'; $global:enforce=$false; (Test-FirewallReal) -eq 'unknown' }
Try-T 'роутер молчит, но запрет виден - ok' { $global:enforce=$true; (Test-FirewallReal) -eq 'ok' }
Try-T 'нет роутера - unknown' { $global:probe=$null; $r=Test-FirewallReal; $global:probe=[pscustomobject]@{Alias='Ethernet 4';Ip='10.20.0.1'}; $r -eq 'unknown' }
Try-T 'оставшееся пробное правило убирается при запуске' { Reset-All; [void](New-NetFirewallRule -DisplayName $RuleProbe -Group $SysGroup); Clear-StaleProbe; $global:fw.Count -eq 0 }
$eset=[pscustomobject]@{displayName='ESET Firewall';productState=266256}
Try-T 'без стороннего файрвола лишних проверок нет' { Reset-All; $global:third=@(); W $F.StopIps '5.5.5.5'; [void](Install-StopRules); $global:ops=@(); Confirm-FirewallReal; -not ($global:ops -match 'проверка') }
Try-T 'ESET фильтрует сам: красная строка в шапке, стоп-лист НЕ РАБОТАЕТ' { $global:third=@($eset); $global:plain='open'; $global:enforce=$false; $global:screen.Clear(); Confirm-FirewallReal; $a=Has 'НЕ РАБОТАЕТ.*ESET'; $global:screen.Clear(); Show-Header; $a -and (Has '!!! ЗАЩИТА НЕ РАБОТАЕТ.*ESET') -and (Has '^НЕ РАБОТАЕТ$') -and (Color '  !!! ЗАЩИТА') -eq 'White/Red' }
Try-T 'аварийная блокировка честно названа неработающей' { $global:screen.Clear(); [void](Enable-Lockdown @('1.2.3.4')); $r=(Has 'НЕ РАБОТАЕТ') -and -not (Has 'Полная блокировка включена'); [void](Remove-Lockdown); $r }
Try-T 'файрвол выключили - следующая проверка снимает тревогу' { $global:enforce=$true; Confirm-FirewallReal; $global:screen.Clear(); Show-Header; -not (Has '!!! ЗАЩИТА') -and (Has 'закрыто: 1 адрес') }

S '2. Полная проверка'
function Get-NetFirewallProfile { [pscustomobject]@{Name='Private';Enabled='True'} }
function Resolve-DnsName { [CmdletBinding()]param([Parameter(Position=0)]$Name,$Type,[switch]$DnsOnly,[switch]$QuickTimeout,$Server) throw 'нет сети' }
$realMyIp=${function:Show-MyIp}; function Show-MyIp { param([switch]$NoHead) }; function Read-AwgStatus { [pscustomobject]@{Up=$false;HandshakeAge=$null;Rx=0;Tx=0;Endpoint=$null} }
W $F.Settings '{"RouterDns":"no"}'
Try-T 'правила не действуют: проблема, а не «Проблем не найдено»; итог красный' { $global:enforce=$false; $global:screen.Clear(); $global:colors=@{}; Invoke-FullCheck; (Has 'НЕ действуют - соединения фильтрует ESET') -and (Has 'но они НЕ действуют') -and -not (Has 'Проблем не найдено') -and (Color 'ИТОГ: НЕ В ПОРЯДКЕ') -eq 'White/Red' -and $global:screen[$global:screen.Count-1] -match 'ИТОГ' }
Try-T 'правила действуют при ESET: проблемы нет' { $global:enforce=$true; $global:screen.Clear(); Invoke-FullCheck; (Has 'Правила действуют: проверено делом') -and -not (Has 'НЕ действуют') }

S '3. Проверить сайт: итог'
function TR($rule,$tun,$ok,$isTun,$blk=$false,$oth=$false,$pau=$null){ [pscustomobject]@{Ip='1.1.1.1';Rule=$rule;Paused=$pau;InTun=$tun;Ok=$ok;IsTun=$isTun;Blocked=$blk;Other=$oth} }
Reset-All
Try-T 'с VPN открыт, без VPN закрыт - зелёный' { (Get-TargetVerdict @(TR 'r' $true $true $true) @(TR 'r' $true $false $false $true)).Level -eq 'ok' }
Try-T 'без VPN открылся - красный' { $v=Get-TargetVerdict @(TR 'r' $true $true $true) @(TR 'r' $true $true $false); $v.Level -eq 'bad' -and $v.Text -match 'НЕ закрывает' }
Try-T 'нет ответа без доказанного запрета - жёлтый' { (Get-TargetVerdict @() @(TR 'r' $true $false $false $false)).Level -eq 'warn' }
Try-T 'в стоп-листе часть адресов - жёлтый' { (Get-TargetVerdict @((TR 'r' $true $true $true),(TR $null $true $true $true)) @()).Level -eq 'warn' }
Try-T 'в стоп-листе, но не через VPN - красный' { (Get-TargetVerdict @(TR 'r' $false $false $false $true) @()).Level -eq 'bad' }
Try-T 'другой VPN - жёлтый' { (Get-TargetVerdict @() @(TR 'r' $false $true $false $false $true)).Level -eq 'warn' }
Try-T 'нет ни в одном списке - для сведения' { (Get-TargetVerdict @(TR $null $false $true $false) @()).Level -eq 'info' }
Try-T 'правила не действуют, проверен только режим с VPN - красный' { Set-StateValue 'FwReal' 'bad'; (Get-TargetVerdict @(TR 'r' $true $true $true) @()).Level -eq 'bad' }
Try-T '6 целиком: последняя строка - итог' { Reset-All; W $F.StopIps '203.0.113.5'; [void](Install-StopRules); function script:Get-RouteAlias($ip){'Ethernet 4'}; $global:plain='open'; $global:enforce=$false; $global:third=@($eset); $global:answers.Enqueue('203.0.113.5'); $global:screen.Clear(); Test-Target; $global:screen[$global:screen.Count-1] -match 'ИТОГ: НЕ В ПОРЯДКЕ.*ESET' }

S '4. Меню'
function P($t,$path){ $r=Split-MenuInput $t $path; "$($r.Section)|$($r.Item)|$($r.Answer)" }
$global:did=@(); function Show-Menu { param($Title,$Items,$Intro,[switch]$Main,$Path,[switch]$HeadOnly) if($global:ended){return}; $global:did+="$(if($HeadOnly){"шапка"}else{"экран"}):$(if($Path){$Path}else{'главное'})" }
$global:lines=[Collections.Queue]::new(); function Read-MenuLine($p){ if(-not $global:lines.Count){$global:ended=$true;throw 'конец ввода'}; $global:lines.Dequeue() }
function Invoke-ApplyTunnel{$global:did+='2-9'}; function Invoke-ApplyLists{$global:did+='2-9'}; function Edit-UserFile($p){$global:did+='файл'}
$realFull=${function:Invoke-FullCheck}; function Invoke-FullCheck{$global:did+='проверка'}
function Go([string[]]$l){ $global:ended=$false; $global:did=@(); $script:Jump=$null; $global:screen.Clear(); $global:lines.Clear(); $l|%{$global:lines.Enqueue($_)}; try{Invoke-Menu 'Главное' $MenuMain 'main' -Main}catch{}; $global:did -join ' ' }
Reset-All
Try-T 'в разделе 4 стёр «4-», ввёл 3 - полная проверка' { (Go '4','3') -eq 'экран:главное экран:4 проверка' }
Try-T 'пункт другого раздела: выполнен, остаёмся в своём' { (Go '4','2-5-2') -eq 'экран:главное экран:4 файл шапка:4' }
Try-T 'стёр «4-», ввёл 2 - раздел 2; 0 - назад; из главного 2-5-2 - пункт' { (Go '4','2') -eq 'экран:главное экран:4 экран:2' -and (Go '4','0') -eq 'экран:главное экран:4 экран:главное' -and (Go '2-5-2') -eq 'экран:главное файл шапка:главное' }
Try-T '2-9-n и 2-9-т: ничего не выполняется' { (Go '4','2-9-n') -eq 'экран:главное экран:4' -and (Has 'отменено') -and (Go '4','2-9-т') -eq 'экран:главное экран:4' -and (Go '2-9-n') -notmatch '2-9' }
Try-T '2-9-y выполняется' { (Go '4','2-9-y') -eq 'экран:главное экран:4 2-9 шапка:4' }
Try-T 'стёр «4-», ввёл 5-y: у раздела ответа нет, ничего не выполняется' { (Go '4','5-y') -eq 'экран:главное экран:4' -and (Has 'нет такого пункта') }
Try-T '«4-h» и «4-с» в разделе - по-прежнему справка и очистка' { $global:h=0; $script:cl=0; function script:Show-Help($x){$global:h++}; function script:Clear-Host{$global:h+=10}; [void](Go '4','4-h','4-с'); $global:h -eq 11 -and -not (Has 'Нет такого') }
Try-T 'набрал 2-5 из главного меню - видно раздел и что меняется' { [void](Go '2-5'); (Has '>>> 2-5 Сайты: Мои сайты в Блокноте') -and (Has 'По одному на строку') }
Try-T 'пояснение есть у каждого пункта, до 3 строк и до 100 знаков' { $bad=@(); foreach($k in $Submenus.Keys){ foreach($i in $Submenus[$k].Items){ $n=@($ItemNotes["$k-$($i[0])"]|?{$_}); if($n.Count -lt 1 -or $n.Count -gt 3 -or @($n|?{$_.Length -gt 112}).Count){$bad+="$k-$($i[0])"} } }; foreach($k in '0-1','0-3','0-6'){ if(-not $ItemNotes[$k]){$bad+=$k} }; if($bad.Count){throw ($bad -join ' ')}; $true }

S '5. 5-1: «нет» оставляет всё как есть'
$realUpd=${function:Update-TunnelList}
Try-T 'ответ n на «Применить?»: стоп-лист тоже не меняется' { Reset-All; W $F.Base (Conf 'KEYa=' 'PUBa=' 'old.example.net:443'); W $F.StopIps '5.5.5.5'; $global:stopRan=$false; function script:Update-StopRules { $global:stopRan=$true }; $global:answers.Enqueue('n'); Invoke-ApplyChanges; -not $global:stopRan -and (Has 'не менялись') }

S '6. Копирование экрана'
Load 'Write-Host','Read-Host','Add-ScreenText'
Try-T 'копируется всё напечатанное и ответы' { [void]$script:ScreenText.Clear(); $script:null1=(Write-Host 'раз' 6>$null); Write-Host 'два' -NoNewline 6>$null; Write-Host '!' 6>$null; $script:ScreenText.ToString() -eq "раз`r`nдва!`r`n" }
Try-T 'в буфер попадает то, что после очистки' { $global:clip=''; function script:Set-Clipboard { [CmdletBinding()]param($Value) $global:clip=$Value }; [void]$script:ScreenText.Clear(); Add-ScreenText "строка`r`n"; Copy-ScreenText 6>$null; $global:clip -eq 'строка' }
Try-T 'длинный текст не растёт без предела' { [void]$script:ScreenText.Clear(); 1..5|%{ Add-ScreenText ('x'*600000) }; $script:ScreenText.Length -le 2000000 }
function Write-Host { param([Parameter(Position=0)]$Object='',$ForegroundColor,$BackgroundColor,[switch]$NoNewline) $global:screen.Add("$Object") }
function script:Write-Host { param([Parameter(Position=0)]$Object='',$ForegroundColor,$BackgroundColor,[switch]$NoNewline) $global:screen.Add("$Object") }
function script:Read-Host { param($p) if($global:answers.Count){return $global:answers.Dequeue()}; throw "НЕОЖИДАННЫЙ ВОПРОС: $p" }
Try-T 'команда copy и та же на русской раскладке' { $global:cp=0; function script:Copy-ScreenText { $global:cp++ }; $w=Go 'copy','4','4-сщзн','copy'; if($global:cp -ne 3){throw "$($global:cp): $w $($global:screen -join '|')"}; $true }

S '7. Импорт конфига: повтор и отмена'
Reset-All; function script:Repair-ImportDir {}; New-Item -ItemType Directory $ImportDir -Force|Out-Null; Get-ChildItem $ImportDir|Remove-Item -Force
function script:Start-Process {}
Try-T 'файла нет, положил, Enter - импортирован без нового захода' { $global:step=0; function script:Read-Host { param($p) if($p -match 'Путь к'){ $global:step++; if($global:step -eq 2){ W (Join-Path $ImportDir 'a.conf') (Conf 'KEYa=' 'PUBa=' 'old.example.net:443') }; return '' }; 'n' }; Import-AwgConf -NoBuild; $global:step -eq 2 -and (Test-Path $F.Base) }
Try-T '0 - отмена, ничего не изменилось' { Reset-All; function script:Read-Host { param($p) '0' }; $global:screen.Clear(); Import-AwgConf -NoBuild; -not (Test-Path $F.Base) -and (Has 'отменён') }
Try-T 'файл не подошёл - спрашивает снова' { $bad=Join-Path $dir 'bad.conf'; W $bad 'мусор'; $global:step=0; function script:Read-Host { param($p) $global:step++; if($global:step -eq 1){$bad}else{'0'} }; $global:screen.Clear(); Import-AwgConf -NoBuild; $global:step -eq 2 -and (Has 'не конфиг') }
function script:Read-Host { param($p) if($global:answers.Count){return $global:answers.Dequeue()}; throw "НЕОЖИДАННЫЙ ВОПРОС: $p" }

S '8. Адаптеры'
Reset-All; $global:naAll=@($global:na[0],[pscustomobject]@{Name='Wi-Fi';InterfaceDescription='MediaTek';ifIndex=20;HardwareInterface=$true;Status='Not Present';NoIp=$true},[pscustomobject]@{Name='Ethernet 2';InterfaceDescription='Realtek';ifIndex=21;HardwareInterface=$true;Status='Disconnected'},[pscustomobject]@{Name='vEth';InterfaceDescription='Hyper-V Virtual';ifIndex=22;HardwareInterface=$false;Status='Up'})
function script:Get-NetAdapter { [CmdletBinding()]param([switch]$Physical,$Name) $global:naAll|?{(-not $Physical -or $_.HardwareInterface) -and (-not $Name -or $_.Name -eq $Name)} }
function script:Get-NetIPInterface { [CmdletBinding()]param($InterfaceIndex) $global:naAll|?{-not $_.NoIp -and (-not $InterfaceIndex -or $_.ifIndex -eq $InterfaceIndex)}|%{[pscustomobject]@{InterfaceIndex=$_.ifIndex}} }
Try-T 'подключён / без сети / отсутствует / не защищён - разные строки' { $v=Get-AdapterView; "$($v.Active)|$($v.Idle)|$($v.Later)|$($v.Open)" -eq 'Ethernet 4|Ethernet 2|Wi-Fi|vEth' }
Try-T '4-6, выбор «A»: отсутствующий Wi-Fi помечен [*], сказано, когда включится защита' { $global:tasks[$AdapterTaskName]=1; $global:answers.Enqueue('a'); $global:screen.Clear(); Select-Adapters; (Has '\[\*\] Wi-Fi') -and (Has '\[x\] Ethernet 4') -and (Has 'Защищены и подключены: Ethernet 4') -and (Has 'отсутствуют: Wi-Fi') -and (Has 'сама через несколько секунд') }

S '9. Внешний IP'
Reset-All; ${function:script:Show-MyIp}=$realMyIp; Set-StateValue 'EndpointIp' '198.51.100.77'
function script:Test-TunnelAlive { $true }; function script:Resolve-A($n,$s){ if($n -eq 'v4.ident.me'){'203.0.113.200'}elseif($n -eq 'checkip.amazonaws.com'){'203.0.113.10','203.0.113.11'}else{'203.0.113.20'} }
function script:Get-RouteAlias($ip){ if($global:ifc){$global:ifc=$false;$TunnelName}else{'Ethernet 4'} }
function script:Get-IpProbe($u){ $h=([uri]$u).Host; [pscustomobject]@{Host=$h;Route=$(if($h -eq 'ifconfig.me'){$TunnelName}else{'Ethernet 4'});Answer=$(if($h -eq 'v4.ident.me'){'192.0.2.55'}else{'198.51.100.77'});Why=''} }
Try-T 'сервис ответил адресом VPN - спрошен следующий, ложной тревоги нет' { $global:screen.Clear(); Show-MyIp; -not (Has 'не меняет') -and (Has 'Напрямую: 192\.0\.2\.55') }
W $F.Current ((Conf 'KEYa=' 'PUBa=' '198.51.100.77:443') -replace 'AllowedIPs = \S+','AllowedIPs = 203.0.113.11/32')
Try-T 'второй IP сервиса в туннеле - сервис пропущен' { $d=Get-DirectProbe @(); $d.Host -ne 'checkip.amazonaws.com' -or $false; $script:IpDirectUrls=@('https://checkip.amazonaws.com','https://v4.ident.me'); $d=Get-DirectProbe @(); $d.Host -eq 'v4.ident.me' -and @($d.Skipped) -contains 'checkip.amazonaws.com' }
Try-T 'все ответили адресом сервера - сказано, что ушли через VPN' { $script:IpDirectUrls=@('https://api.ipify.org'); $global:screen.Clear(); Show-MyIp; (Has 'ушли через VPN') -and -not (Has 'не меняет') }

S '10. Ввод русских букв'
Try-T 'строка ввода печатает через Write-Host, а не [Console]::Write' { ($ast.Extent.Text -notmatch '\[Console\]::Write\(') }
