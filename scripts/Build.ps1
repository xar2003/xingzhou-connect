#requires -Version 7.0
[CmdletBinding()]
param([switch]$Offline)
$ErrorActionPreference='Stop'
$root=Split-Path $PSScriptRoot -Parent
if(-not $IsWindows){throw 'Build on Windows x64 with the .NET Desktop SDK.'}
$stage=Join-Path $root artifacts
$desktop=Join-Path $stage desktop
$preview=Join-Path $stage preview
$env:DOTNET_CLI_TELEMETRY_OPTOUT='1'
$env:DOTNET_NOLOGO='1'
$env:DOTNET_CLI_DO_NOT_USE_MSBUILD_SERVER='1'
$env:UseSharedCompilation='false'
$env:GOTELEMETRY='off'
function Invoke-Required {
    param([string]$Program,[string[]]$Params)
    & $Program @Params | Out-Host
    if($LASTEXITCODE){throw "$Program exited with $LASTEXITCODE"}
}
Push-Location $root
try {
    foreach($tool in 'node','dotnet','go'){ $null=Get-Command $tool -CommandType Application -ErrorAction Stop }
    & "$PSScriptRoot/Build-Engines.ps1" -Offline:$Offline
    & "$PSScriptRoot/Build-Server.ps1" -Offline:$Offline
    Invoke-Required node @('--test','tests/browser.test.mjs')
    $restore=@('--nologo','-v','quiet')
    if($Offline){
        $source=Join-Path $stage 'offline-feed'
        $null=New-Item -ItemType Directory -Path $source -Force
        $restore+=@('--source',$source,'-p:NuGetAudit=false')
    }
    foreach($proj in 'tests/Xingzhou.Tests.csproj','src/Xingzhou.Desktop/Xingzhou.Desktop.csproj','validation/ServiceUi/ServiceUi.csproj'){
        Invoke-Required dotnet (@('restore',$proj)+$restore)
    }
    Invoke-Required dotnet @('build','tests/Xingzhou.Tests.csproj','--no-restore','-c','Release','--nologo','-v','quiet')
    Invoke-Required dotnet @('tests/bin/Release/net10.0-windows/Xingzhou.Tests.dll',(Join-Path $stage 'packages'))
    Invoke-Required dotnet @('publish','src/Xingzhou.Desktop/Xingzhou.Desktop.csproj','-c','Release','-r','win-x64','--self-contained','false','--no-restore','--nologo','-v','quiet','-o',$desktop)
    # Smoke the WPF event wiring with no remote target or live network operation.
    Invoke-Required dotnet @('build','validation/ServiceUi/ServiceUi.csproj','-m:1','--no-restore','-c','Release','--nologo','-v','quiet')
    Invoke-Required dotnet @('validation/ServiceUi/bin/Release/net10.0-windows/win-x64/ServiceUi.dll','--controls')
    $exe=Join-Path $desktop 'Xingzhou.Connect.exe'
    Invoke-Required $exe @('--verify-packages')
    Invoke-Required $exe @('--render',$preview)
    & "$PSScriptRoot/Package.ps1"
}finally{Pop-Location}
