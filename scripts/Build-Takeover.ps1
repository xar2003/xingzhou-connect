#requires -Version 7.0
[CmdletBinding()]
param([switch]$Offline,[switch]$ReuseEngines,[switch]$OnlyEngines,[ValidateSet('isolated','portable','both')][string]$Scope='both')
$ErrorActionPreference='Stop'
$root=Split-Path $PSScriptRoot -Parent
$out=Join-Path $root 'artifacts/takeover'
$env:GOENV='off';$env:GOWORK='off';$env:GOTOOLCHAIN='local';$env:GOSUMDB='sum.golang.org'
$env:GONOSUMDB='none';$env:GOPRIVATE='';$env:GOFLAGS='';$env:CGO_ENABLED='0';$env:GOAMD64='v1'
$env:GOOS='windows';$env:GOARCH='amd64';$env:GOTELEMETRY='off'
$env:DOTNET_CLI_TELEMETRY_OPTOUT='1';$env:DOTNET_NOLOGO='1'
$env:DOTNET_CLI_DO_NOT_USE_MSBUILD_SERVER='1';$env:UseSharedCompilation='false'
if($Offline){$env:GOPROXY='off'}
$tags='with_gvisor,with_wireguard,http2legacy,badlinkname,tfogo_checklinkname0'
function Invoke-CheckedBuild {
    param([string]$Image,[string[]]$Parameters)
    & $Image @Parameters | Out-Host
    if($LASTEXITCODE -ne 0){throw "Build failed ($Image $LASTEXITCODE)"}
}
function Write-LabEngineZip {
    param([string]$Image,[string]$Zip,[string]$Name)
    $archive=[IO.Compression.ZipFile]::Open($Zip,[IO.Compression.ZipArchiveMode]::Create)
    try{
        $item=$archive.CreateEntry($Name,[IO.Compression.CompressionLevel]::Optimal)
        $item.LastWriteTime=[DateTimeOffset]::new(2000,1,1,0,0,0,[TimeSpan]::Zero)
        $inputFile=[IO.File]::OpenRead($Image)
        try {
            $outputFile=$item.Open()
            try { $inputFile.CopyTo($outputFile) } finally { $outputFile.Dispose() }
        } finally { $inputFile.Dispose() }
    }finally{$archive.Dispose()}
}
Push-Location (Join-Path $root 'engine')
try {
    $null=New-Item -ItemType Directory -Path $out -Force
    $targets=if($Scope -eq 'both'){'isolated';'portable'}else{$Scope}
    foreach($target in $targets){
        $folder=Join-Path $out $target
        $packages=Join-Path $folder packages
        $null=New-Item -ItemType Directory -Path $packages -Force
        $catalog=@()
        foreach($mode in 'wg','awg'){
            $name="xz-$mode.exe"
            $exe=Join-Path $out "xz-$target-$mode.exe"
            if(!$ReuseEngines){
                Invoke-CheckedBuild go @('build','-p','5','-trimpath','-buildvcs=false','-mod=readonly','-tags',"$tags,xz_$mode,xz_$target",'-ldflags=-s -w -checklinkname=0 -buildid=','-o',$exe,'.')
            }
            $label=if($target -eq 'isolated'){'lan'}else{'offline'}
            if((& $exe version) -cne "XZ-LAB $label $mode"){throw "Wrong lab image $mode"}
            $zip=Join-Path $packages "xz-$mode.zip"
            $temp=$zip+'.'+[guid]::NewGuid().ToString('N')+'.tmp'
            Write-LabEngineZip $exe $temp $name
            [IO.File]::Move($temp,$zip,$true)
            $catalog+=[ordered]@{Mode=$mode;Size=(Get-Item -LiteralPath $exe).Length;Hash=(Get-FileHash -LiteralPath $exe).Hash;ZipHash=(Get-FileHash -LiteralPath $zip).Hash}
        }
        $catalog | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath (Join-Path $packages 'catalog.json') -Encoding utf8NoBOM
        if($OnlyEngines){continue}
        $proj=Join-Path $root 'validation/Windows/Xingzhou.Lab.csproj'
        $flags=@("-p:TestScope=$target",'-r','win-x64','--nologo','-v','quiet')
        $restore=if($Offline){$feed=Join-Path $root 'artifacts/offline-feed'; $null=New-Item -ItemType Directory -Path $feed -Force; @('--source',$feed,'-p:NuGetAudit=false')}else{@()}
        Invoke-CheckedBuild dotnet (@('restore',$proj)+$flags+$restore)
        $app=Join-Path $folder 'app'
        Invoke-CheckedBuild dotnet (@('publish',$proj,'--no-restore','-c','Release','-o',$app)+$flags)
        $file=if($target -eq 'isolated'){'Xingzhou.Isolated.exe'}else{'Xingzhou.Takeover.exe'}
        $program=Join-Path $app $file
        Invoke-CheckedBuild $program @('--selfcheck')
        Get-FileHash -LiteralPath $program | Select-Object Hash,Path
    }
    if(!$ReuseEngines -and $Scope -ne 'portable'){
        $env:GOARCH='arm64';$env:GOOS='linux'
        Invoke-CheckedBuild go @('build','-p','4','-trimpath','-buildvcs=false','-mod=readonly','-ldflags=-s -w -checklinkname=0 -buildid=','-o',(Join-Path $out 'xz-lab-arm64'),'./cmd/xz-server')
    }
}finally{Pop-Location}
