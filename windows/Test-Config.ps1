$ErrorActionPreference = 'Stop'
$config = & "$PSScriptRoot/Start-Aegis.ps1" -Action Config -GuardPath '/home/demo/agent guard' -Project '/home/demo/my project' -FilesOnly -Dialog -Policy '/home/demo/policy.json' | ConvertFrom-Json
$server = $config.mcpServers.aegis
$expected = @('--distribution','Debian','--cd','/home/demo/agent guard','--exec','/bin/sh','./aegis','serve','--root','/home/demo/my project','--policy','/home/demo/policy.json','--files-only','--dialog')
if ($server.command -ne 'wsl.exe' -or ($server.args -join '|') -cne ($expected -join '|')) { throw 'Incorrect WSL config' }
$blocked = $false
try { & "$PSScriptRoot/Start-Aegis.ps1" -Action Config -GuardPath '/home/demo/guard' -Project '/mnt/c/test' }
catch { $blocked = $true }
if (!$blocked) { throw 'Expected Linux project path validation' }
'Config OK'
