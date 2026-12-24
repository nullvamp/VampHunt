$Evidence = '/evidence'
$OutputDirectory = '/work'
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
$ProgressPreference = 'SilentlyContinue'
$PSStyle.OutputRendering = 'PlainText'
function Read-VHRows([string]$Name, [string[]]$Arguments = @()) {
    & /usr/bin/vh $Name @Arguments | ForEach-Object { ConvertFrom-Json -InputObject $_ -DateKind String }
    if ($LASTEXITCODE) { throw "Could not read $Name from this case." }
}
function Get-VHEvent { Read-VHRows events }
function Get-VHMftRecord { Read-VHRows mft }
function Get-VHRegistry { Read-VHRows registry }
function Get-VHConnection { Read-VHRows connections }
function Get-VHRuleMatch { Read-VHRows matches }
function Read-VHEvtx([string]$Path) { Read-VHRows evtx @($Path) }
function Read-VHHive([string]$Path, [string]$Key = '') { Read-VHRows hive @($Path, $Key) }
function Read-VHPlist([string]$Path) { Read-VHRows plist @($Path) }
function Get-VHFileHash([string]$Path) { Get-FileHash -Algorithm SHA256 -LiteralPath $Path }
& /run/search.ps1 | ForEach-Object {
    # A plain string does not load Microsoft.PowerShell.Utility. Resolve optional
    # output types by name so reading a text file works in a fresh session.
    if ($null -eq $_) { return }
    $typeName = $_.GetType().FullName
    if ($_ -is [System.IO.FileSystemInfo]) {
        $_ | Select-Object FullName,Length,LastWriteTimeUtc | ConvertTo-Json -Compress
    } elseif ($typeName -eq 'Microsoft.PowerShell.Commands.GroupInfo') {
        $_ | Select-Object Name,Count | ConvertTo-Json -Compress
    } elseif ($typeName -eq 'Microsoft.PowerShell.Commands.MatchInfo') {
        $_ | Select-Object Path,LineNumber,Line | ConvertTo-Json -Compress
    } elseif ($_ -isnot [string] -and $_ -isnot [ValueType]) {
        $_ | ConvertTo-Json -Compress -Depth 6 -WarningAction SilentlyContinue
    } else { [string]$_ }
}
$completed = $?
if ($LASTEXITCODE) { exit $LASTEXITCODE }
if (-not $completed) { exit 1 }

