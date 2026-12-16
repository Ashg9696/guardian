<#
.SYNOPSIS
    Registra y activa la tarea "Guardian-Daemon" sin requerir elevación UAC (vigilancia cada 1 min con mutex
    kernel NT + auto-arranque silencioso en Inicio de sesión de usuario).
#>
[CmdletBinding()]
param(
    [string[]]$LegacyTasksToDisable = @(),
    [switch]$Desinstalar
)

$ErrorActionPreference = 'Stop'
$TaskName = 'Guardian-Daemon'
$GuardianDir = $PSScriptRoot
$PythonwExe = Join-Path $GuardianDir '.venv\Scripts\pythonw.exe'
$StartupFolder = [Environment]::GetFolderPath('Startup')
$StartupVbs = Join-Path $StartupFolder 'Guardian-Daemon.vbs'

if ($Desinstalar) {
    if (Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue) {
        Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
        Write-Host "Tarea $TaskName desinstalada."
    }
    if (Test-Path -LiteralPath $StartupVbs) {
        Remove-Item -LiteralPath $StartupVbs -Force
    }
    return
}

$action = New-ScheduledTaskAction -Execute $PythonwExe -Argument '-B -m guardian.daemon' -WorkingDirectory $GuardianDir
$trigWatch = New-ScheduledTaskTrigger -Once -At (Get-Date).AddSeconds(15) -RepetitionInterval (New-TimeSpan -Minutes 1)
$settings = New-ScheduledTaskSettingsSet `
    -StartWhenAvailable `
    -MultipleInstances Parallel `
    -ExecutionTimeLimit ([TimeSpan]::Zero) `
    -AllowStartIfOnBatteries `
    -DontStopIfGoingOnBatteries

Register-ScheduledTask `
    -TaskName $TaskName `
    -Action $action `
    -Trigger $trigWatch `
    -Settings $settings `
    -Description 'GUARDIAN: Single resident multi-AI daemon (Named Pipe IPC Bus, Elastic 5-Rail Router, Event-Driven Watchdog & Kernel Shield).' `
    -Force | Out-Null

$vbsContent = "CreateObject(""WScript.Shell"").Run """"""$PythonwExe"""" -B -m guardian.daemon"", 0, False"
Set-Content -LiteralPath $StartupVbs -Value $vbsContent -Encoding ASCII

Start-ScheduledTask -TaskName $TaskName
Write-Host "Tarea '$TaskName' (cada 1 min) + AutoStart en login activados en $GuardianDir."

foreach ($legacy in $LegacyTasksToDisable) {
    $t = Get-ScheduledTask -TaskName $legacy -ErrorAction SilentlyContinue
    if ($t -and $t.State -ne 'Disabled') {
        Disable-ScheduledTask -TaskName $legacy -ErrorAction SilentlyContinue | Out-Null
        Stop-ScheduledTask -TaskName $legacy -ErrorAction SilentlyContinue | Out-Null
        Write-Host "Tarea heredada '$legacy' deshabilitada."
    }
}
