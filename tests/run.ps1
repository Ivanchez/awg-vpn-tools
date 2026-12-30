param([Parameter(Mandatory)][string]$Src, [string]$Cases='cases.ps1')
$global:pass=0;$global:fail=0
function T($name,$cond,$info=''){ if($cond){$global:pass++; [Console]::WriteLine("  ok   $name")}else{$global:fail++; [Console]::WriteLine("  FAIL $name  $info")} }
function S($n){ [Console]::WriteLine("== $n") }
# --- загрузка скрипта без проверки прав и без меню
$dir=Join-Path ([IO.Path]::GetTempPath()) ("vt"+[guid]::NewGuid().ToString('N')); New-Item -ItemType Directory $dir|Out-Null
$env:ProgramFiles="$dir/pf"; $env:WINDIR="$dir/win"; New-Item -ItemType Directory "$dir/pf/AmneziaWG/Data/Configurations" -Force|Out-Null; Set-Content "$dir/pf/AmneziaWG/amneziawg.exe" 'x'
$txt=[IO.File]::ReadAllText($Src)
$a=$txt.IndexOf('# ---------------- права администратора'); $b=$txt.IndexOf('# ---------------- вывод и журнал'); $z=$txt.LastIndexOf("#   ЗАПУСК")
$txt=$txt.Substring(0,$a)+$txt.Substring($b,$z-$b)
# пути Windows скрипт берёт у самой Windows - в Linux их нет, поэтому вместо этого блока папка из заглушек
$txt=$txt -replace '(?m)^\$env:PSModulePath = [^\r\n]+','' -replace '(?s)\$Sys32 = \[Environment\]::SystemDirectory.*?\$env:PSModulePath \+= [^\r\n]+','$Sys32="$env:WINDIR/System32"'
$txt=$txt -replace "\\'?([A-Za-z])",'\$1'
[IO.File]::WriteAllText("$dir/s.ps1",$txt,[Text.UTF8Encoding]::new($true))
. "$dir/s.ps1"
$AwgExe="$dir/pf/AmneziaWG/amneziawg.exe"; $LogDir="$dir/logs"; $LogFile="$dir/logs/l.log"
New-Item -ItemType Directory $SecureDir,$ImportDir -Force|Out-Null
$LockName="Global\vt-"+[guid]::NewGuid().ToString('N'); $StateLockName="$LockName-s"; $VpnQueueName="$LockName-v"
function New-Lock($n){ [Threading.Mutex]::new($false,$n) }      # прав у замка в Linux не бывает
$global:screen=[Collections.Generic.List[string]]::new()
function Write-Host { param([Parameter(Position=0)]$Object='',$ForegroundColor,$BackgroundColor,[switch]$NoNewline) $global:screen.Add("$Object") }
$global:answers=[Collections.Queue]::new()
function Read-Host { param($p) if($global:answers.Count){return $global:answers.Dequeue()}; throw "НЕОЖИДАННЫЙ ВОПРОС: $p" }
function Send-Notify($a,$b){ $global:notes+=,"$a|$b" }
function Start-Sleep { param([Parameter(Position=0)]$Seconds,$Milliseconds) $global:slept += $(if($Milliseconds){$Milliseconds/1000}else{$Seconds}) }
function Clear-DnsClientCache {}
# --- брандмауэр в памяти
$global:fw=[Collections.Generic.List[object]]::new(); $global:gap=$false; $global:watch=$null; $global:ops=@(); $global:failAdd=0; $global:anyAdd=$false; $global:failDel=$false
function Check-Gap { if($global:watch){ $c=@($global:fw|?{$_.Enabled -eq 'True' -and $_.Group -eq $StopGroup -and $_.RemoteAddress -contains $global:watch}).Count; if(-not $c){$global:gap=$true} } }
function Get-NetFirewallRule { [CmdletBinding()]param($DisplayName,$Group) $r=@($global:fw|?{(-not $DisplayName -or $_.DisplayName -eq $DisplayName) -and (-not $Group -or $Group -contains $_.Group)}); if(-not $r.Count -and $ErrorActionPreference -eq 'Stop'){throw 'нет правила'}; $r }
function New-NetFirewallRule { [CmdletBinding()]param($Name,$DisplayName,$Group,$Direction,$Action,$Profile,$InterfaceAlias,$RemoteAddress,$Description,$Protocol,$RemotePort)
  $global:ops+="add $DisplayName"; if($global:failAdd -gt 0 -and $Group -eq $StopGroup){$global:failAdd--; throw 'адрес отвергнут'}
  if(-not $Name){$Name="{$([guid]::NewGuid())}"}; $o=[pscustomobject]@{Name=$Name;DisplayName=$DisplayName;Group=$Group;Enabled='True';InterfaceAlias=@($InterfaceAlias);RemoteAddress=@(if($global:anyAdd){'Any'}else{$RemoteAddress});Description=$Description}; $global:fw.Add($o); Check-Gap; $o }
function Remove-NetFirewallRule { [CmdletBinding()]param([Parameter(ValueFromPipeline)]$InputObject,$Group) begin{if($Group){foreach($x in @($global:fw|?{$_.Group -eq $Group})){[void]$global:fw.Remove($x)};Check-Gap}} process{ if($InputObject){ if($global:failDel){throw 'нельзя'}; $global:ops+="del $($InputObject.DisplayName)"; [void]$global:fw.Remove($InputObject); Check-Gap } } }
function Set-NetFirewallRule { [CmdletBinding()]param([Parameter(ValueFromPipeline)]$InputObject,$InterfaceAlias,$RemoteAddress) process{ if($null -ne $InterfaceAlias){$InputObject.InterfaceAlias=@($InterfaceAlias)}; if($null -ne $RemoteAddress){$InputObject.RemoteAddress=@($RemoteAddress)}; $global:ops+='set'; Check-Gap } }
function Get-NetFirewallAddressFilter { param([Parameter(ValueFromPipeline)]$i) process{$i} }
function Get-NetFirewallInterfaceFilter { param([Parameter(ValueFromPipeline)]$i) process{$i} }
function netsh.exe { $n=($args|?{$_ -like 'name=*'}) -replace '^name='; foreach($x in @($global:fw|?{$_.DisplayName -eq $n})){[void]$global:fw.Remove($x)}; $global:ops+='netsh' }
# --- адаптеры
$global:na=@([pscustomobject]@{Name='Ethernet 4';PermanentAddress='AABBCC000001';MacAddress='AA-BB-CC-00-00-01';InterfaceDescription='Intel';ifIndex=4;HardwareInterface=$true;Status='Up'},[pscustomobject]@{Name='vpntools';PermanentAddress='';MacAddress='';InterfaceDescription='AmneziaWG Tunnel';ifIndex=9;HardwareInterface=$false;Status='Up'})
function Get-NetAdapter { [CmdletBinding()]param([switch]$Physical,$Name,$InterfaceIndex) $global:na|?{(-not $Physical -or $_.HardwareInterface) -and (-not $Name -or $_.Name -eq $Name) -and (-not $InterfaceIndex -or $_.ifIndex -eq $InterfaceIndex)} }
function Get-NetIPInterface { [CmdletBinding()]param($InterfaceIndex) $global:na|?{-not $InterfaceIndex -or $_.ifIndex -eq $InterfaceIndex}|%{[pscustomobject]@{InterfaceIndex=$_.ifIndex}} }
function Get-CimInstance { [CmdletBinding()]param($Namespace,$ClassName,$Filter) }
function Get-ProbeTarget { $null }
function Get-NetConnectionProfile { [CmdletBinding()]param($InterfaceAlias) }
function Get-NetIPAddress { [CmdletBinding()]param($InterfaceAlias,$AddressFamily) }
function Find-NetRoute { [CmdletBinding()]param($RemoteIPAddress) $global:na|?{$_.Name -eq $global:defroute}|%{[pscustomobject]@{InterfaceAlias=$_.Name}} }
function Get-GatewayAdapters { $global:na|?{$_.Name -eq $global:defroute}|%{[pscustomobject]@{Name=$_.Name;Description=$_.InterfaceDescription}} }
$global:defroute='Ethernet 4'
function Get-NetRoute { [CmdletBinding()]param($DestinationPrefix,$InterfaceAlias,$AddressFamily) $x=$global:na|?{$_.Name -eq $global:defroute}; if($x){[pscustomobject]@{InterfaceAlias=$x.Name;InterfaceIndex=$x.ifIndex;RouteMetric=0;InterfaceMetric=25;NextHop='10.20.0.1';DestinationPrefix='0.0.0.0/0'}} }
# --- планировщик
$global:tasks=@{}; $global:failTask=$false
function New-ScheduledTaskAction { param($Execute,$Argument) [pscustomobject]@{Execute=$Execute;Arguments=$Argument} }
function New-ScheduledTaskTrigger { param([switch]$Once,$At,[switch]$AtStartup,[switch]$AtLogOn,$RepetitionInterval) [pscustomobject]@{Kind=$(if($RepetitionInterval){'hour'}elseif($Once){'once'}elseif($AtStartup){'boot'}else{'logon'});At=$At;Delay='';EndBoundary=''} }
function New-ScheduledTaskPrincipal { param($UserId,$LogonType,$RunLevel) [pscustomobject]@{UserId=$UserId} }
function New-ScheduledTaskSettingsSet { param([switch]$StartWhenAvailable,[switch]$AllowStartIfOnBatteries,[switch]$DontStopIfGoingOnBatteries,[switch]$DontStopOnIdleEnd,$MultipleInstances,$ExecutionTimeLimit,$Priority) [pscustomobject]@{ExecutionTimeLimit=$ExecutionTimeLimit;AllowStartIfOnBatteries=[bool]$AllowStartIfOnBatteries;MultipleInstances="$MultipleInstances"} }
function Register-ScheduledTask { [CmdletBinding()]param($TaskPath,$TaskName,$Action,$Trigger,$Principal,$Settings,$Description,[switch]$Force) if($global:failTask){throw 'запрещено'}; $global:ops+="task+ $TaskName"; $global:tasks[$TaskName]=[pscustomobject]@{TaskName=$TaskName;Actions=@($Action);Triggers=$Trigger;Principal=$Principal;Settings=$Settings;Description=$Description}; 1 }
function Unregister-ScheduledTask { [CmdletBinding()]param($TaskPath,$TaskName,[switch]$Confirm) $global:ops+="task- $TaskName"; $global:tasks.Remove($TaskName) }
function Get-ScheduledTask { [CmdletBinding()]param($TaskPath,$TaskName) $global:tasks[$TaskName] }
function Get-CimClass { [CmdletBinding()]param($Namespace,$ClassName) 1 }
function New-CimInstance { param($CimClass,[switch]$ClientOnly) [pscustomobject]@{Enabled=$false;Subscription='';Kind='event'} }
function Set-ScheduledTask { [CmdletBinding()]param([Parameter(ValueFromPipeline)]$i) process{$global:ops+='task fix';$i} }
# --- таблица имён Windows и список DoH
$global:nrpt=[Collections.Generic.List[object]]::new(); $global:dohKnown=[Collections.Generic.HashSet[string]]::new([string[]]('9.9.9.9','149.112.112.112','1.1.1.1','1.0.0.1','8.8.8.8','8.8.4.4')); $global:nrptFail=$false
function Get-DnsClientNrptRule { [CmdletBinding()]param() @($global:nrpt) }
function Add-DnsClientNrptRule { [CmdletBinding()]param($Namespace,$NameServers,$Comment,$DisplayName) if($global:nrptFail){throw 'политика запрещает'}; $global:ops+='nrpt+'; $global:nrpt.Add([pscustomobject]@{Name="{$([guid]::NewGuid())}";Namespace=@($Namespace);NameServers=@($NameServers);Comment=$Comment;DisplayName=$DisplayName}) }
function Remove-DnsClientNrptRule { [CmdletBinding()]param([Parameter(ValueFromPipeline)]$i,[switch]$Force) process{ $global:ops+='nrpt-'; [void]$global:nrpt.Remove($i) } }
function Get-DnsClientDohServerAddress { [CmdletBinding()]param($ServerAddress) if($global:dohKnown.Contains($ServerAddress)){[pscustomobject]@{ServerAddress=$ServerAddress;AllowFallbackToUdp=$false}} }
function Set-DnsClientDohServerAddress { [CmdletBinding()]param($ServerAddress,$DohTemplate,$AllowFallbackToUdp,$AutoUpgrade) }
function Add-DnsClientDohServerAddress { [CmdletBinding()]param($ServerAddress,$DohTemplate,$AllowFallbackToUdp,$AutoUpgrade) [void]$global:dohKnown.Add($ServerAddress) }
function Remove-DnsClientDohServerAddress { [CmdletBinding()]param($ServerAddress) [void]$global:dohKnown.Remove($ServerAddress) }
function Get-DnsClientServerAddress { [CmdletBinding()]param($InterfaceAlias,$AddressFamily) [pscustomobject]@{ServerAddresses=@()} }
function Get-AwgLogLines { @($global:awgLog) }; $global:awgLog=@()
# --- туннель: сервер «живой», если ключ+адрес из $alive
$global:svc=$null; $global:stuck=$false; $global:hang=$false; $global:aliveKeys=@(); $global:run=''
$realInvoke=${function:Invoke-Awg}; $realStatus=${function:Read-AwgStatus}; $realPublish=${function:Publish-ToAwgStore}
function Get-TunnelService { if($global:svc){[pscustomobject]@{Status=$global:svc}} }
function Test-TunnelDeletePending { $global:stuck }
function Stop-TunnelSvc($sec){ if(-not $global:svc -or $global:svc -eq 'Stopped'){return $true}; $global:ops+='awg /uninstalltunnelservice'; if($global:hang){return $false}; $global:svc=$(if($global:stuck){'Stopped'}else{$null}); $true }
function Update-AwgWindow {}; function Stop-AwgManager { $false }; function Set-TunnelAuto($on){}
function Invoke-Awg($x){ $global:ops+="awg $($x[0])"; if($x[0] -match 'uninstall'){ if(-not $global:stuck -and -not $global:hang){$global:svc=$null}; return $(if($global:hang){-1}else{0}) } else { $global:svc='Running'; $global:run=[IO.File]::ReadAllText($F.Current); return 0 } }
function Publish-ToAwgStore { $null }
function RunKey { if($global:run -match 'PrivateKey = (\S+)'){$k=$Matches[1]}; if($global:run -match 'Endpoint = (\S+)'){$e=$Matches[1]}; "$k@$e" }
function Test-TunnelHealthy($w=60){ $global:waits+=,(Get-WaitSec $w); $hs=($global:svc -eq 'Running' -and $global:aliveKeys -contains (RunKey)); [pscustomobject]@{Ok=$hs;Handshake=$hs;ViaTunnel=$hs;Tcp=$hs;Dns=$hs;Message="hs=$hs"} }
function Test-TunnelAlive { $global:svc -eq 'Running' -and $global:aliveKeys -contains (RunKey) }
function Get-RegValue { $null }
$global:dns=@{'old.example.net'='198.51.100.10';'new.example.org'='198.51.100.77'}
function Resolve-Endpoint($n){ if($n -match '^[\d.]+$'){$n}else{$global:dns[$n]} }
function Resolve-OwnDomains { param($a,$b,$l) [pscustomobject]@{Ips=[Collections.Generic.List[string]]::new();Ok=0;Cached=@();Fail=@();Sources=@()} }
function Get-SecretDomains { [pscustomobject]@{Tunnel=@();Stop=@()} }
function Test-FolderSafe { @($global:unsafe) }; $global:unsafe=@()
function Get-Service { [CmdletBinding()]param($Name) }
function Get-Process { [CmdletBinding()]param($Name) }
function Get-Conflicts { @() }
function Conf($key,$pub,$hostp,$extra=''){ "[Interface]`r`nPrivateKey = $key`r`nJc = 5`r`nDNS = 1.1.1.1`r`n$extra[Peer]`r`nPublicKey = $pub`r`nEndpoint = $hostp`r`nAllowedIPs = 0.0.0.0/0`r`n" }
function Reset-All { $global:nrpt.Clear(); $script:ShownVpn=$null; $script:PreChoice=''; $global:fw.Clear(); $global:gap=$false;$global:watch=$null;$global:ops=@();$global:failAdd=0;$global:anyAdd=$false;$global:failDel=$false;$global:tasks.Clear();$global:failTask=$false;$global:svc=$null;$global:stuck=$false;$global:hang=$false;$global:notes=@();$global:screen.Clear();$global:waits=@();$global:slept=0;$global:answers.Clear();$global:unsafe=@();$script:Auto=$false; Get-ChildItem $DataDir -File -Recurse | Remove-Item -Force; $global:defroute='Ethernet 4' }
function W($p,$s){ [IO.File]::WriteAllText($p,$s) }
. (Join-Path $PSScriptRoot $Cases)
[Console]::WriteLine("`nИтого: прошло $($global:pass), не прошло $($global:fail)")
Remove-Item $dir -Recurse -Force
