#Requires -RunAsAdministrator
$ErrorActionPreference = 'Stop'
$Name = 'OculaWindows'
$Root = Join-Path $env:ProgramFiles 'OculaWindows'
$Exe = Join-Path $Root 'ocula-windows.exe'
if ((Get-Service $Name -ErrorAction SilentlyContinue) -or (Test-Path -LiteralPath $Root)) {
    throw "Service or directory already exists. Check $Root before installing."
}
$cfg = Get-Content (Join-Path $PSScriptRoot 'config.example.json') -Raw -Encoding UTF8 | ConvertFrom-Json
if (!$cfg.server -or $cfg.server -like '*example.com*' -or $cfg.server -notlike 'https://*') {
    throw 'Set server in config.example.json to your HTTPS console URL first.'
}
$secret = Read-Host 'Unified Agent token' -AsSecureString
if ($secret.Length -lt 16) { throw 'Token required' }
New-Item -Type Directory -Path $Root | Out-Null
$registered = $false
try {
    & icacls.exe $Root /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
    if ($LASTEXITCODE) { throw 'Failed to secure installation folder' }
    Copy-Item (Join-Path $PSScriptRoot 'ocula-windows.exe') $Exe
    if (Test-Path (Join-Path $PSScriptRoot 'ca.pem')) {
        Copy-Item (Join-Path $PSScriptRoot 'ca.pem') $Root
    }
    $state = New-Item -Type Directory -Path (Join-Path $Root 'state')
    $cfg | Add-Member -NotePropertyName token -NotePropertyValue ([System.Net.NetworkCredential]::new('', $secret).Password)
    [IO.File]::WriteAllText((Join-Path $Root 'config.json'), ($cfg | ConvertTo-Json -Depth 4), [Text.UTF8Encoding]::new($false))
    & $Exe --install
    if ($LASTEXITCODE) { throw 'Cannot register Windows service. Check configuration.' }
    $registered = $true
    & icacls.exe $Root /grant 'NT SERVICE\OculaWindows:(OI)(CI)RX' | Out-Null
    if ($LASTEXITCODE) { throw 'Failed to grant read access' }
    & icacls.exe $state.FullName /grant 'NT SERVICE\OculaWindows:(OI)(CI)M' | Out-Null
    if ($LASTEXITCODE) { throw 'Failed to grant checkpoint access' }
    Start-Service $Name
    Get-Service $Name
} catch {
    if ($registered) {
        Stop-Service $Name -ErrorAction SilentlyContinue
        & sc.exe delete $Name | Out-Null
    }
    Remove-Item -LiteralPath $Root -Recurse -Force
    throw
} finally {
    $secret.Dispose()
    Remove-Variable cfg
}
