$Evidence = '/evidence'
$OutputDirectory = '/work'
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
$ProgressPreference = 'SilentlyContinue'
$PSStyle.OutputRendering = 'PlainText'
$vhRoots = @{}
if ($env:VH_DRIVE) {
    foreach ($item in (ConvertFrom-Json -AsHashtable $env:VH_ROOTS).GetEnumerator()) {
        $letter = $item.Key
        $root = $item.Value
        $null = New-PSDrive -Name $letter -PSProvider FileSystem -Root $root -Scope Global
        $vhRoots[$letter] = $root
    }
    $env:SystemDrive = $env:VH_DRIVE + ':'
    $env:SystemRoot = $env:SystemDrive + '\Windows'
    $env:windir = $env:SystemRoot
    $env:ProgramData = $env:SystemDrive + '\ProgramData'
    $env:ProgramFiles = $env:SystemDrive + '\Program Files'
    Set-Location -LiteralPath ($env:SystemDrive + '\' + $env:VH_START)
    Set-Alias ls Get-ChildItem
    Set-Alias cat Get-Content
    Set-Alias pwd Get-Location
    function Get-Process { throw 'A disk does not contain live processes. Use Get-VHEvent to review recorded launches.' }
    Set-Alias ps Get-Process
    function Get-Service { throw 'For offline services, inspect the SYSTEM hive with Read-VHHive.' }
}
function Get-VHDisplayPath([string]$Value) {
    foreach ($letter in $vhRoots.Keys) {
        $root = $vhRoots[$letter]
        if ($Value -ceq $root -or $Value.StartsWith($root + '/', [StringComparison]::Ordinal)) {
            if ($Value -ceq $root) { return $letter + ':\' }
            return ($letter + ':' + $Value.Substring($root.Length)).Replace('/','\')
        }
    }
    if ($Value -match '^[A-Za-z]:/') { return $Value.Replace('/','\') }
    return $Value
}
function Read-VHRows([string]$Name, [string[]]$Arguments = @()) {
    if ($Arguments.Count) {
        $Arguments[0] = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Arguments[0])
    }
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
if ($env:VH_TERMINAL) {
    while ($null -ne ($vhLine = [Console]::ReadLine())) {
        $vhStatus = 0
        $global:LASTEXITCODE = 0
        try {
            $vhText = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($vhLine))
            . ([ScriptBlock]::Create($vhText)) | ForEach-Object {
                if ($null -eq $_) { return }
                if ($_ -is [System.IO.FileSystemInfo]) {
                    [pscustomobject]@{
                        Mode = $_.Mode
                        LastWriteTimeUtc = $_.LastWriteTimeUtc
                        Length = if (-not $_.PSIsContainer) { $_.Length }
                        Name = $_.Name
                    }
                } elseif ($_.GetType().FullName -eq 'System.Management.Automation.PathInfo') {
                    Get-VHDisplayPath $_.Path
                } else { $_ }
            } | Out-String -Stream -Width 160 | ForEach-Object { [Console]::WriteLine($_) }
            if (-not $?) { $vhStatus = 1 }
            if ($LASTEXITCODE) { $vhStatus = $LASTEXITCODE }
        } catch {
            [Console]::Error.WriteLine($_.Exception.Message)
            $vhStatus = 1
        }
        $vhDir = Get-VHDisplayPath $PWD.Path
        [Console]::Write([char]0x1e + $env:VH_MARK + ' ' + $vhStatus + ' ' + $vhDir + [char]0x1f)
    }
    exit
}
& /run/search.ps1 | ForEach-Object {
    # A plain string does not load Microsoft.PowerShell.Utility. Resolve optional
    # output types by name so reading a text file works in a fresh session.
    if ($null -eq $_) { return }
    $typeName = $_.GetType().FullName
    if ($_ -is [System.IO.FileSystemInfo]) {
        $_ | Select-Object @{Name='FullName'; Expression={ Get-VHDisplayPath $_.FullName }}, Length, LastWriteTimeUtc | ConvertTo-Json -Compress
    } elseif ($typeName -eq 'System.Management.Automation.PathInfo') {
        Get-VHDisplayPath $_.Path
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

