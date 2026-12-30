[CmdletBinding()]
param(
    [ValidateSet('Config','Doctor','Build')][string]$Action = 'Doctor',
    [ValidatePattern('^[a-zA-Z0-9._-]+$')][string]$Distro = 'Debian',
    [Parameter(Mandatory)][string]$GuardPath,
    [string]$Project,
    [string]$Policy,
    [switch]$FilesOnly,
    [switch]$Dialog
)
$ErrorActionPreference = 'Stop'
if ($Action -ne 'Build' -and !$Project) { throw 'Specify -Project /home/user/project' }
foreach ($item in @($GuardPath,$Project,$Policy)) {
    if ($item -and ($item -notmatch '^/home/[^/]+/.+' -or $item -match '[\x00-\x1f"\\]|/\.\.(/|$)')) {
        throw 'Use absolute Linux paths under /home/user/.'
    }
}
$launch = @('--distribution',$Distro,'--cd',$GuardPath,'--exec','/bin/sh')
if ($Action -eq 'Build') {
    $launch += './build.sh'
    if ($FilesOnly) { $launch += '--files-only' }
} else {
    $mode = if ($Action -eq 'Config') { 'serve' } else { 'doctor' }
    $launch += @('./aegis',$mode,'--root',$Project)
    if ($Policy) { $launch += @('--policy',$Policy) }
    if ($FilesOnly) { $launch += '--files-only' }
    if ($Dialog -and $Action -eq 'Config') { $launch += '--dialog' }
}
if ($Action -eq 'Config') {
    # Connect the client directly. PowerShell must never transcode the MCP stream.
    @{mcpServers=@{aegis=@{command='wsl.exe';args=$launch}}} | ConvertTo-Json -Depth 8
    return
}
& wsl.exe @launch
exit $LASTEXITCODE
