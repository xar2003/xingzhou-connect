#requires -Version 7.0
[CmdletBinding()]
param([Parameter(Mandatory)][string]$Destination,[switch]$Portable)
$ErrorActionPreference='Stop'
$root=Split-Path $PSScriptRoot -Parent
$stage=Join-Path $root artifacts
$cache=(& go env GOMODCACHE)
if($LASTEXITCODE){throw 'Go module cache unavailable'}
$goRoot=(& go env GOROOT)
if($LASTEXITCODE){throw 'Go toolchain unavailable'}
$modules=@{}
$images=@('engines/xz-wg.exe','engines/xz-awg.exe','engines/xz-tcp.exe','engines/xz-tls.exe','server/xz-server-linux-arm64','server/xz-server-linux-amd64')
if($Portable){$images=@('takeover/xz-portable-wg.exe','takeover/xz-portable-awg.exe')}
foreach($image in $images){
    $meta=& go version -m (Join-Path $stage $image)
    if($LASTEXITCODE){throw "Missing build information for $image"}
    foreach($line in $meta){
        if($line -match '^\s*=>\s+'){throw 'Review replaced modules before packaging.'}
        if($line -notmatch '^\s*dep\s+(\S+)\s+(\S+)\s+(\S+)'){continue}
        $name,$version,$hash=$Matches[1],$Matches[2],$Matches[3]
        if($name -notmatch '^[a-z0-9./_~-]+$' -or $name.Contains('..') -or $version -notmatch '^v[0-9A-Za-z.+-]+$'){throw 'Unsupported module path'}
        $modules[$name+'@'+$version]=$hash
    }
}
if($modules.Count -eq 0){throw 'No module metadata'}
$lines=[Collections.Generic.List[string]]::new()
$lines.Add('Xingzhou Connect | Third-party notices')
$lines.Add('This project integrates upstream code. It is independently built. Refer to the source tree for modifications, exact versions and build scripts.')
$lines.Add('Go standard library')
$lines.Add([IO.File]::ReadAllText((Join-Path $goRoot 'LICENSE')))
foreach($key in ($modules.Keys|Sort-Object)){
    $escaped=[regex]::Replace($key,'[A-Z]',{param($m)'!'+$m.Value.ToLowerInvariant()})
    $folder=Join-Path $cache $escaped
    $notices=@(Get-ChildItem -LiteralPath $folder -File|Where-Object Name -match '^(license|licence|copying|notice|copyright)([.-].*)?$'|Sort-Object Name)
    if($notices.Count -eq 0){throw "No top-level license for $key"}
    $lines.Add("$key  $($modules[$key])")
    foreach($file in $notices){
        $lines.Add($file.Name)
        $lines.Add([IO.File]::ReadAllText($file.FullName))
    }
}
$tun=@($modules.Keys | Where-Object { $_.StartsWith('github.com/sagernet/sing-tun@') })
if($tun.Count -ne 1){throw 'Review the driver before continuing.'}
$dll=Join-Path $cache ($tun[0]+'/internal/wintun/amd64/wintun.dll')
if((Get-FileHash -LiteralPath $dll).Hash -cne 'E5DA8447DC2C320EDC0FC52FA01885C103DE8C118481F683643CACC3220DAFCE'){
    throw 'Unexpected Wintun version. Verify its origin and corresponding terms.'
}
$srs=Join-Path $root 'engine/data/geosite-cn.srs'
if((Get-FileHash -LiteralPath $srs -Algorithm SHA256).Hash -cne 'E99F29156970C493A7D9D66031A3EA1C6D6A4A237647F7DBF70A0C67EDF24EC3'){
    throw 'Unexpected geosite-cn.srs version. Verify its origin and corresponding terms.'
}
foreach($notice in @('GPL-3.0.txt','Wintun-0.14.1-LICENSE.txt','geosite-cn-LICENSE.txt')){
    $lines.Add($notice)
    $lines.Add([IO.File]::ReadAllText((Join-Path $root ('third_party/'+$notice))))
}
[IO.File]::WriteAllText($Destination,($lines -join [Environment]::NewLine+[Environment]::NewLine),[Text.UTF8Encoding]::new($false))
Write-Output "Notices include $($modules.Count) linked Go modules, the Go runtime, GPL, Wintun and geosite-cn."
