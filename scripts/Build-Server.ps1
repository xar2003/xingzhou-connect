#requires -Version 7.0
[CmdletBinding()]
param([switch]$Offline)
$ErrorActionPreference='Stop'
$root=Split-Path $PSScriptRoot -Parent
$dir=Join-Path $root 'artifacts/server'
$null=New-Item -ItemType Directory -Path $dir -Force
$oldOS=$env:GOOS
$oldArch=$env:GOARCH
$env:CGO_ENABLED='0';$env:GOSUMDB='sum.golang.org';$env:GOWORK='off'
$env:GOPRIVATE='';$env:GONOSUMDB='none';$env:GOENV='off';$env:GOTOOLCHAIN='local'
$env:GOFLAGS='';$env:GOAMD64='v1';$env:GOARM64='v8.0'
if($Offline){$env:GOPROXY='off'}
Push-Location (Join-Path $root 'engine')
try {
    & go vet -mod=readonly -p 4 ./internal/... ./cmd/xz-server
    if($LASTEXITCODE){throw 'Go vet failed for the server'}
    & go test -mod=readonly -p 4 -count=1 -trimpath -buildvcs=false -timeout=60s -ldflags='-checklinkname=0' ./internal/gateway ./internal/tdtls ./cmd/xz-server
    if($LASTEXITCODE){throw 'Server test failed'}
    $env:GOOS='linux'
    foreach($arch in 'amd64','arm64'){
        $env:GOARCH=$arch
        & go vet -mod=readonly -p 4 ./internal/... ./cmd/xz-server
        if($LASTEXITCODE){throw "Linux vet failed ($arch)"}
        & go build -p 4 -mod=readonly -trimpath -buildvcs=false -ldflags='-s -w -checklinkname=0 -buildid=' -o (Join-Path $dir "xz-server-linux-$arch") ./cmd/xz-server
        if($LASTEXITCODE){throw "Server build failed ($arch)"}
    }
    & go mod verify
    if($LASTEXITCODE){throw 'Server modules failed integrity check'}
}
finally{$env:GOOS=$oldOS;$env:GOARCH=$oldArch;Pop-Location}
