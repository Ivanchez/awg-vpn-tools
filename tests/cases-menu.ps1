S 'Разбор ввода'
function P($t,$p){$r=Split-MenuInput $t $p; "$($r.Kind)$($r.Word)|$($r.Id)$(if($r.Kind -eq 'section'){$r.Path})|$($r.Choice)|$($r.Extra)|$($r.Answer)$(if($r.Why){'!'})"}
$tab=@(@('2-9','2','','item|2-9|||'),@('2-9-y','','','item|2-9|||y'),@('2-9-н','2','','item|2-9|||y'),@('2-9-т','','','item|2-9|||n'),
 @('2-','2','','empty||||'),@('','','','empty||||'),@('2-0','2','','wordback||||'),@('0','4','','wordback||||'),@('2-00','2','','wordexit||||'),@('00','','','wordexit||||'),@('2-h','2','','wordhelp||||'),@('4-с','4','','wordclear||||'),
 @('cl','','','wordclearlog||||'),@('ь','7','','wordwizard||||'),@('vpn','4','','item|0-1|||'),@('4-мзт','4','','item|0-1|||'),
 @('5','','','section|5|||'),@('3','2','','item|0-3|||'),@('0-3','2','','item|0-3|||'),@('2-0-3','2','','item|0-3|||'),@('5-','2','','section|5|||'),@('2.4','','','item|2-4|||'),@(' 2 - 9 ','','','item|2-9|||'),
 @('8','','','item|0-8|||'),@('2-abc','2','','none||||!'),@('9-1','4','','none||||!'),
 @('4-2-3','','','item|4-2|3||'),@('4-2-y','','','item|4-2|||!'),@('6-4-y','','','item|0-6|4||y'),@('6-4-y','5','','item|0-6|4||y'),@('6-my-site.co.uk-n','','','item|0-6|my-site.co.uk||n'),@('6-1.2.3.4','','','item|0-6|1.2.3.4||'),
 @('2-7-45','','','item|2-7|45||'),@('2-7-0','2','','item|2-7|0||'),@('2-7-y','2','','item|2-7|||y'),@('2-1-example.com-2-y','','','item|2-1|example.com|2|y'),@('2-1-my-site.com','2','','item|2-1|my-site.com||'),
 @('5-2-7-23:00-н','','','item|5-2|7|23:00|y'),@('4-6-1+3','','','item|4-6|1+3||'),@('4-7-2-a','4','','item|4-7|2|a|'),@('7-9-y','','','item|7-9|||!'),@('2-8-y','2','','item|2-8|||!'))
foreach($x in $tab){ T "«$($x[0])» в «$($x[1])» -> $($x[3])" ((P $x[0] $x[1]) -eq $x[3]) (P $x[0] $x[1]) }
T '«2-7-3» в разделе 2 - то, что видно в строке: 2-7 с ответом 3' ((P '2-7-3' '2') -eq 'item|2-7|3||') (P '2-7-3' '2')
T '«2-4-6» в разделе 2: у 2-4 нет варианта 6 - это 4-6' ((P '2-4-6' '2') -eq 'item|4-6|||') (P '2-4-6' '2')
S 'Строка ввода'
function K($pre,[object[]]$keys){ $script:q=[Collections.Queue]::new(); foreach($k in $keys){ $script:q.Enqueue($(if($k -is [string] -and $k.Length -gt 1){[pscustomobject]@{Key=$k;KeyChar=[char]0}}else{[pscustomobject]@{Key='X';KeyChar=[char]$k}})) }; $script:scr=''; $res=Read-KeyLine $pre {$script:q.Dequeue()} {param($x)$script:scr+=$x}; "$res" }
T 'дописать 5' ((K '4-' @('5','Enter')) -eq '4-5')
T 'стереть «4-», ввести 2-9' ((K '4-' @('Backspace','Backspace','2','-','9','Enter')) -eq '2-9')
T 'лишний Backspace безвреден' ((K '4-' @('Backspace','Backspace','Backspace','Backspace','7','Enter')) -eq '7')
T 'Esc стирает всё' ((K '4-' @('1','Escape','2','-','9','Enter')) -eq '2-9')
T 'стрелки не портят строку' ((K '4-' @('LeftArrow','UpArrow','5','Enter')) -eq '4-5')
T 'просто Enter' ((K '4-' @('Enter')) -eq '4-')
S 'Переходы между разделами'
Reset-All; $script:SnapLogged=$true
$global:did=@(); function Show-Menu { param($Title,$Items,$Intro,[switch]$Main,$Path,[switch]$HeadOnly) if($global:ended){return}; $global:did+="$(if($HeadOnly){"шапка"}else{"экран"}):$(if($Path){$Path}else{'главное'})" }
$global:lines=[Collections.Queue]::new(); function Read-MenuLine($p){ if(-not $global:lines.Count){$global:ended=$true;throw 'конец ввода'}; $global:lines.Dequeue() }
function Invoke-ApplyLists{$global:did+='2-9'}; function Set-WorkMode{$global:did+='4-8'}; function Import-AwgConf{$global:did+='4-1'}; function Invoke-FullCheck{$global:did+='3'}; function Show-MyIp{$global:did+='7-3'}
function Switch-StopRules{$global:did+="2-7:$($script:PreChoice)"}
function Go([string[]]$l,[string[]]$a){ $global:ended=$false; $global:did=@(); $script:Jump=''; $global:answers.Clear(); $a|?{$_}|%{$global:answers.Enqueue($_)}; $global:lines.Clear(); $l|%{$global:lines.Enqueue($_)}; try{Invoke-Menu 'Главное' $MenuMain 'main' -Main}catch{}; $global:did -join ' ' }
$w=Go '4','2-9'; T 'из раздела 4 пункт другого раздела: выполнен, остаёмся в 4' ($w -eq 'экран:главное экран:4 2-9 шапка:4') $w
$w=Go '4','4-8','4-0'; T 'пункт раздела и назад' ($w -eq 'экран:главное экран:4 4-8 шапка:4 экран:главное') $w
$w=Go '4','9-1','4-8'; T 'нет раздела: остаёмся в 4' ($w -eq 'экран:главное экран:4 4-8 шапка:4') $w
$w=Go '4','2'; T 'стёр «4-», набрал 2 - раздел 2, минуя главное меню' ($w -eq 'экран:главное экран:4 экран:2') $w
$w=Go '4','3'; T 'стёр «4-», набрал 3 - «Проверить всё», остаёмся в 4' ($w -eq 'экран:главное экран:4 3') $w
$w=Go '2-9'; T 'пункт раздела из главного меню: остаёмся в главном' ($w -eq 'экран:главное 2-9 шапка:главное') $w
$w=Go '2','2-7-3','2-4-8'; T 'забыл стереть «2-»: 2-4-8 - пункт 4-8' ($w -eq 'экран:главное экран:2 2-7:3 шапка:2 4-8 шапка:2') $w
W $F.Settings '{"Mode":"stoponly"}'; $w=Go '4','4-1','vpn'; T 'скрытый пункт: отказ, остаёмся' ($w -eq 'экран:главное экран:4') $w
S 'Хранилище AmneziaWG'
Reset-All; $global:svcM='Running'
function Get-Service { [CmdletBinding()]param($Name) if($Name -eq 'AmneziaWGManager'){[pscustomobject]@{Status='Running'}} }
$dp=Join-Path $AwgStoreDir "$TunnelName.conf.dpapi"; $pl=Join-Path $AwgStoreDir "$TunnelName.conf"; W $dp 'старый'; W $F.Current 'новый'
# менеджер, как настоящий: новый принимает, только если старого файла нет
function Start-Sleep { param([Parameter(Position=0)]$Seconds,$Milliseconds) if((Test-Path $pl) -and -not (Test-Path $dp)){ Move-Item $pl $dp } }
$r=& $realPublish; T 'старый заменён новым' ($r -eq $dp -and [IO.File]::ReadAllText($dp) -eq 'новый' -and -not (Test-Path $pl)) "$r"
$keepRemove=${function:Remove-StoreFile}; function Remove-StoreFile($p){$false}; $global:screen.Clear(); $r=& $realPublish; T 'не удаляется: сразу из своей папки и предупреждение, ключ открыто не лежит' ($null -eq $r -and -not (Test-Path $pl) -and ($global:screen -match 'только пунктом 1')); ${function:Remove-StoreFile}=$keepRemove
