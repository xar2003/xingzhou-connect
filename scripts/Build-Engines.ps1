#requires -Version 7.0
[CmdletBinding()]
param([switch]$Offline,[switch]$SkipTests)
$ErrorActionPreference='Stop'
$root=Split-Path $PSScriptRoot -Parent
$stage=Join-Path $root 'artifacts'
$pkgs=Join-Path $stage 'packages'
$body=Join-Path $stage 'engines'
$null=New-Item -ItemType Directory -Force -Path $pkgs,$body
$tags='with_gvisor,with_wireguard,http2legacy,badlinkname,tfogo_checklinkname0'
$env:GOENV='off'
$env:GOWORK='off'
$env:GOSUMDB='sum.golang.org'
$env:GOPRIVATE=''
$env:GONOSUMDB='none'
$env:GOFLAGS=''
$env:GOTOOLCHAIN='local'
$env:GOOS='windows'
$env:GOARCH='amd64'
$env:GOAMD64='v1'
$env:CGO_ENABLED='0'
if($Offline){$env:GOPROXY='off'}
function Invoke-GoChecked {
    & go @args
    if($LASTEXITCODE){throw 'Go build or verification failed.'}
}
Push-Location (Join-Path $root 'engine')
try {
    Invoke-GoChecked version
    if(-not $Offline){ Invoke-GoChecked mod download }
    Invoke-GoChecked mod verify
    $catalog=@()
    foreach($mode in 'wg','awg','tcp'){
        $exe=Join-Path $body "xz-$mode.exe"
        if(-not $SkipTests){
            Invoke-GoChecked test -mod=readonly -p 4 -count=1 -timeout=60s -trimpath -buildvcs=false -tags "$tags,xz_$mode,xz_test" -ldflags='-checklinkname=0' .
            Invoke-GoChecked vet -mod=readonly -p 4 -tags "$tags,xz_$mode,xz_test" .
        }
        Invoke-GoChecked build -mod=readonly -p 4 -trimpath -buildvcs=false -tags "$tags,xz_$mode" -ldflags='-s -w -checklinkname=0 -buildid=' -o $exe .
        if((& $exe version) -cne "XINGZHOU 0.1.0-preview.3 $mode"){throw 'Unexpected engine version'}
        $archive=Join-Path $pkgs "xz-$mode.zip"
        $stream=[IO.File]::Open($archive,[IO.FileMode]::Create)
        try{
            $zip=[IO.Compression.ZipArchive]::new($stream,[IO.Compression.ZipArchiveMode]::Create)
            try {
                $entry=$zip.CreateEntry("xz-$mode.exe",[IO.Compression.CompressionLevel]::Optimal)
                $entry.LastWriteTime=[DateTimeOffset]::new(2000,1,1,0,0,0,[TimeSpan]::Zero)
                $zin=[IO.File]::OpenRead($exe)
                try {
                    $zout=$entry.Open()
                    try { $zin.CopyTo($zout) } finally { $zout.Dispose() }
                } finally { $zin.Dispose() }
            } finally { $zip.Dispose() }
        }finally { $stream.Dispose() }
        $catalog+=[ordered]@{
            Mode=$mode
            Size=(Get-Item -LiteralPath $exe).Length
            Hash=(Get-FileHash -LiteralPath $exe).Hash
            ZipHash=(Get-FileHash -LiteralPath $archive).Hash
        }
    }
    Invoke-GoChecked mod verify
    $catalog | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath (Join-Path $pkgs 'catalog.json') -Encoding utf8NoBOM
} finally { Pop-Location }
