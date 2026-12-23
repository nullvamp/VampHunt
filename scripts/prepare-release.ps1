param(
    [string]$OutputDirectory,
    [string]$SigningKey = (Join-Path $env:LOCALAPPDATA 'VampHunt\Signing\release.key.dpapi')
)
# Produces release assets locally. Publishing is a separate step.
$ErrorActionPreference = 'Stop'
$repo = Split-Path -Parent $PSScriptRoot
$bin = Join-Path $repo 'src-tauri\target\release'
$version = (Get-Content -LiteralPath (Join-Path $repo 'src-tauri\tauri.conf.json') -Raw | ConvertFrom-Json).version
if (!$OutputDirectory) { $OutputDirectory = Join-Path $repo "src-tauri\target\release-assets\v$version" }
$dest = [IO.Directory]::CreateDirectory($OutputDirectory).FullName
if (Get-ChildItem -LiteralPath $dest -Force) { throw 'Use an empty output directory to preserve existing builds.' }
$exe = Join-Path $dest 'VampHunt.exe'
Copy-Item -LiteralPath (Join-Path $bin 'vamphunt.exe') -Destination $exe
if ((Get-Item -LiteralPath $exe).VersionInfo.ProductVersion -notlike "$version*") { throw 'Build the current release first.' }
Add-Type -AssemblyName System.Security
$keyBytes = [Security.Cryptography.ProtectedData]::Unprotect([IO.File]::ReadAllBytes($SigningKey),$null,'CurrentUser')
$oldKey = $env:TAURI_SIGNING_PRIVATE_KEY
$oldPassword = $env:TAURI_SIGNING_PRIVATE_KEY_PASSWORD
try {
    $env:TAURI_SIGNING_PRIVATE_KEY = [Text.Encoding]::UTF8.GetString($keyBytes).Trim()
    $env:TAURI_SIGNING_PRIVATE_KEY_PASSWORD = ''
    # Windows PowerShell removes empty environment variables. The CLI needs
    # this one present to skip its interactive passphrase prompt.
    & node.exe -e "process.env.TAURI_SIGNING_PRIVATE_KEY_PASSWORD='';require(process.argv[1])" (Join-Path $repo 'node_modules\@tauri-apps\cli\tauri.js') signer sign $exe *> $null
    if ($LASTEXITCODE -ne 0 -or !(Test-Path -LiteralPath "$exe.sig")) {throw 'Signing failed.'}
} finally {
    [Array]::Clear($keyBytes,0,$keyBytes.Length)
    $env:TAURI_SIGNING_PRIVATE_KEY = $oldKey
    $env:TAURI_SIGNING_PRIVATE_KEY_PASSWORD = $oldPassword
}
$zip = Join-Path $dest "VampHunt-v$version-windows-x64.zip"
# Only bundled dependencies. No user-created rules, cases, caches or signing material.
$files = @('vamphunt.exe','vamparser.exe','rules/manifest.json','rules/vamphunt/correlations.json',
    'rules/active/yara-core','rules/active/yara-x','rules/active/sigma-core','rules/active/hayabusa-engine',
    'rules/active/hayabusa-rules','rules/active/chainsaw-engine','rules/active/chainsaw-rules')
& tar.exe -a -cf $zip -C $bin @files -C (Join-Path $repo 'docs') SOOTMARK-LICENSE.txt JOURNAL-LICENSES.txt SLEUTHKIT-LICENSES.txt DISK-IMAGE-LICENSES.txt
if ($LASTEXITCODE -ne 0) { throw 'Packaging failed.' }
Get-FileHash -LiteralPath $exe,"$exe.sig",$zip | ForEach-Object { "$($_.Hash)  $(Split-Path -Leaf $_.Path)" } |
    Set-Content -LiteralPath (Join-Path $dest 'SHA256SUMS.txt') -Encoding Ascii
Write-Output "Prepared v$version locally at $dest"
