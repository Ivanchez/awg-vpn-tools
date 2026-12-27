# Синтаксис + PSScriptAnalyzer + совместимость с PowerShell 5.1
param([Parameter(Mandatory)][string]$Src, [Parameter(Mandatory)][string]$Analyzer)
$e=$null; [void][Management.Automation.Language.Parser]::ParseFile($Src,[ref]$null,[ref]$e)
"Ошибок синтаксиса: $($e.Count)"; $e | Select-Object -First 10 | ForEach-Object { "$($_.Extent.StartLineNumber): $($_.Message)" }
Import-Module $Analyzer
Invoke-ScriptAnalyzer -Path $Src | Group-Object Severity,RuleName | ForEach-Object { "$($_.Count) $($_.Name)" }
$p='win-48_x64_10.0.17763.0_5.1.17763.316_x64_4.0.30319.42000_framework'
$s=@{ Rules=@{ PSUseCompatibleSyntax=@{Enable=$true;TargetVersions=@('5.1')}; PSUseCompatibleCommands=@{Enable=$true;TargetProfiles=@($p)}; PSUseCompatibleTypes=@{Enable=$true;TargetProfiles=@($p)} }; IncludeRules=@('PSUseCompatibleSyntax','PSUseCompatibleCommands','PSUseCompatibleTypes') }
"Несовместимое с 5.1 (Write-Log, Clear-Host и ProtectedData - ложные срабатывания, отброшены):"
Invoke-ScriptAnalyzer -Path $Src -Settings $s | Where-Object { $_.Message -notmatch 'Write-Log|Clear-Host|Cryptography' } | ForEach-Object { "$($_.Line) $($_.Message)" }
