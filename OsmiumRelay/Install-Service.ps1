#Requires -RunAsAdministrator
param([string]$TaskName = 'Osmium Community Relay')

$ErrorActionPreference = 'Stop'
$node = (Get-Command node.exe -CommandType Application).Source
& $node -e 'if (Number(process.versions.node.split(".")[0]) < 24) process.exit(1)'
if ($LASTEXITCODE) { throw 'Install Node.js 24 or later.' }
if (!(Test-Path -LiteralPath (Join-Path $PSScriptRoot 'src/node.mjs')) -or
    !(Test-Path -LiteralPath (Join-Path $PSScriptRoot 'node_modules/ws'))) {
    throw 'Run npm ci --omit=dev --ignore-scripts in the deployment directory first.'
}

$existing = Get-ScheduledTask -TaskName $TaskName -TaskPath '\' -ErrorAction SilentlyContinue
if ($existing -and $existing.Actions.WorkingDirectory -ne $PSScriptRoot) {
    throw 'The existing relay task points to another directory. Use a different task name.'
}
$action = New-ScheduledTaskAction -Execute $node -Argument '--env-file-if-exists=.env src/node.mjs' -WorkingDirectory $PSScriptRoot
$trigger = New-ScheduledTaskTrigger -AtStartup
$serviceAccount = [Security.Principal.WindowsIdentity]::GetCurrent().Name
$principal = New-ScheduledTaskPrincipal -UserId $serviceAccount -LogonType S4U -RunLevel Limited
$settings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit ([TimeSpan]::Zero) -MultipleInstances IgnoreNew `
    -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) -StartWhenAvailable `
    -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
if ($existing.State -eq 'Running') { Stop-ScheduledTask -InputObject $existing }
Register-ScheduledTask -TaskName $TaskName -TaskPath '\' -Action $action -Trigger $trigger `
    -Principal $principal -Settings $settings -Force | Out-Null
Start-ScheduledTask -TaskName $TaskName -TaskPath '\'
