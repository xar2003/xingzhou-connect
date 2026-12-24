#requires -Version 7.4
[CmdletBinding()]
param([string]$RuntimeRoot=(Join-Path $env:ProgramFiles 'dotnet'),[ValidatePattern('^10\.0\.[0-9]+$')][string]$RuntimeVersion='10.0.16')
$ErrorActionPreference='Stop'
$root=Split-Path $PSScriptRoot -Parent
$stage=Join-Path $root artifacts/takeover
$label='Xingzhou-Windows-Check-0.2.0-preview.1-x64'
$release=Join-Path $stage $label
$i=1
while((Test-Path -LiteralPath $release) -or (Test-Path -LiteralPath "$release.zip") -or (Test-Path -LiteralPath "$release.zip.sha256")){
    $i++;$release=Join-Path $stage "$label-$i"
}
$null=New-Item -ItemType Directory -Path $release
$archive="$release.zip"
$exe=Join-Path $release Xingzhou.Takeover.exe
Copy-Item -LiteralPath (Join-Path $stage 'portable/app/Xingzhou.Takeover.exe') -Destination $exe
Copy-Item -LiteralPath (Join-Path $root docs/TAKEOVER.md) -Destination (Join-Path $release 'README.md')
$instructions=@'
行舟 Windows 接管验收  ·  0.2.0-preview.1  ·  x64

1. 在没有重要业务的 Windows 10/11 x64 测试机上解压整个 ZIP 到本机可写文件夹。
2. 保持一张有 IPv4 默认网关的网卡在线。无需连接树莓派，无需安装 .NET。
3. 退出其他 VPN，结束远程桌面、会议和下载。测试时会临时接管路由和 DNS，互联网会短暂不可用。
4. 普通双击 Xingzhou.Takeover.exe，选择「两种协议」，点「开始接管测试」。
5. 每种协议请求一次管理员权限。应使用同一 Windows 账户。不要用另一个账户代为授权。
6. 期间行舟窗口会自动隐藏、恢复、断开。结束前请保留程序窗口。需要中止可点「停止并恢复」。
7. 结束后点「复制摘要」，发回这一行即可。失败时可从「查看结果」取同一轮的 results.json 或 summary.txt。
8. 如显示「恢复待核实」，先停止下一轮。等待约 80 秒，检查测试网卡是否已移除。不要删除或重置原有网卡。
   请保留本轮结果。没有 END 记录表示运行未完成。

工具使用仅在本机回环地址上的临时加密对端。公网连通性、异地性能和真实浏览器扩展均不在本包验收范围内。
不需要填写密钥或服务器信息。不注册开机启动，也不会上传报告。驱动首次使用可能由 Windows 保留安装记录。
程序未做代码签名。请核对 ZIP 的 SHA-256，不要关闭系统安全功能。常用电脑上的原 VPN 保持原样。
'@
[IO.File]::WriteAllText((Join-Path $release '使用说明.txt'),$instructions,[Text.UTF8Encoding]::new($true))
& "$PSScriptRoot/Write-Notices.ps1" -Portable -Destination (Join-Path $release 'THIRD-PARTY-NOTICES.txt')
$runtime=Join-Path $release runtime
$null=New-Item -ItemType Directory -Path $runtime
foreach($license in 'LICENSE.txt','ThirdPartyNotices.txt'){
    Copy-Item -LiteralPath (Join-Path $RuntimeRoot $license) -Destination $runtime
}
foreach($part in 'host/fxr','shared/Microsoft.NETCore.App','shared/Microsoft.WindowsDesktop.App'){
    $sub="$part/$RuntimeVersion"
    $source=Join-Path $RuntimeRoot $sub
    if(!(Test-Path -LiteralPath $source -PathType Container)){throw "Missing x64 runtime $sub"}
    $place=Join-Path $runtime $sub
    foreach($file in (Get-ChildItem -LiteralPath $source -File -Recurse -Force)){
        $rel=[IO.Path]::GetRelativePath($source,$file.FullName)
        if($rel -notmatch '^([a-zA-Z-]+[\\/])?([a-zA-Z0-9._-]+\.(dll|json)|\.version|createdump\.exe)$' -or $file.Attributes.HasFlag([IO.FileAttributes]::ReparsePoint)){throw "Unexpected runtime entry $rel"}
        $dest=Join-Path $place $rel
        $null=[IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($dest))
        [IO.File]::Copy($file.FullName,$dest,$false)
    }
}
foreach($dll in "host/fxr/$RuntimeVersion/hostfxr.dll","shared/Microsoft.NETCore.App/$RuntimeVersion/coreclr.dll","shared/Microsoft.WindowsDesktop.App/$RuntimeVersion/PresentationFramework.dll"){
    $dllPath=Join-Path $runtime $dll
    if((Get-AuthenticodeSignature -FilePath $dllPath).Status -ne 'Valid'){throw "Invalid runtime signature $dll"}
}
$manifest=[ordered]@{}
[string[]]$paths=Get-ChildItem -LiteralPath $release -Recurse -File -Force | ForEach-Object{[IO.Path]::GetRelativePath($release,$_.FullName).Replace('\','/')}
[Array]::Sort($paths,[StringComparer]::Ordinal)
foreach($path in $paths){$manifest[$path]=(Get-FileHash -LiteralPath (Join-Path $release $path)).Hash.ToLowerInvariant()}
$sum=Join-Path $release SHA256SUMS
[IO.File]::WriteAllText($sum,(($manifest.Keys|ForEach-Object {$manifest[$_]+'  '+$_}) -join [char]10)+[char]10,[Text.UTF8Encoding]::new($false))
$manifest['SHA256SUMS']=(Get-FileHash -LiteralPath $sum).Hash.ToLowerInvariant()
$trace=Join-Path $stage ("runtime-"+[guid]::NewGuid().ToString('N')+".log")
$original=$env:DOTNET_HOST_TRACE
$originalPath=$env:DOTNET_HOST_TRACEFILE
try{
    $env:DOTNET_HOST_TRACE='1';$env:DOTNET_HOST_TRACEFILE=$trace
    & $exe --selfcheck | Out-Host
    if($LASTEXITCODE){throw "Portable selfcheck failed: $LASTEXITCODE"}
    $checks=@(Get-ChildItem -Path (Join-Path $release 'selfcheck/*/result.txt') -File)
    if($checks.Count -ne 1 -or [IO.File]::ReadAllText($checks[0].FullName).Trim() -cne 'XZ2 本机离线 · WG 仅自检 · AWG 仅自检'){
        throw 'Portable selfcheck summary does not match both protocols'
    }
    $report=Get-Content -LiteralPath (Join-Path $checks[0].DirectoryName 'results.json') -Raw -Encoding utf8 | ConvertFrom-Json
    if(!$report.passed -or !$report.finished -or $report.scope -ne 'offline' -or
      ($report.events.Where({$_.check -ceq 'DRY_NO_TUN' -and $_.state -ceq 'PASS'}).mode -join ',') -cne 'wg,awg'){
        throw 'Portable selfcheck JSON does not match both protocols'
    }
    $evidence=[IO.File]::ReadAllText($trace)
    foreach($module in @("host\fxr\$RuntimeVersion\hostfxr.dll","shared\Microsoft.NETCore.App\$RuntimeVersion\coreclr.dll","shared\Microsoft.WindowsDesktop.App\$RuntimeVersion\PresentationFramework.dll")){
        if(!$evidence.Contains((Join-Path $runtime $module),[StringComparison]::OrdinalIgnoreCase)){throw "App-local load not verified for $module"}
    }
    Write-Output "App-local .NET desktop $RuntimeVersion and both encrypted loopback peers verified"
}finally{
    $env:DOTNET_HOST_TRACE=$original
    $env:DOTNET_HOST_TRACEFILE=$originalPath
}
# Whitelist sealed entries only. The dry-run audit and runtime trace stay local.
$writer=[IO.Compression.ZipFile]::Open($archive,[IO.Compression.ZipArchiveMode]::Create)
try{
    foreach($path in $manifest.Keys) {
        $entry=$writer.CreateEntry($label+'/'+$path,[IO.Compression.CompressionLevel]::Optimal)
        $entry.LastWriteTime=[DateTimeOffset]::new(2000,1,1,0,0,0,[TimeSpan]::Zero)
        $body=$entry.Open()
        try{
            $f=[IO.File]::OpenRead((Join-Path $release $path))
            try{$f.CopyTo($body)}finally{$f.Dispose()}
        }finally{$body.Dispose()}
    }
}finally{$writer.Dispose()}
$reader=[IO.Compression.ZipFile]::OpenRead($archive)
try{
    $seen=@{}
    foreach($item in $reader.Entries){
        if(!$item.FullName.StartsWith($label+'/')){throw 'Archive prefix mismatch'}
        $path=$item.FullName.Substring($label.Length+1)
        if(!$manifest.Contains($path) -or $seen.ContainsKey($path)){throw 'Unexpected file in archive'}
        $f=$item.Open()
        try{$hash=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($f))}finally{$f.Dispose()}
        if($hash -ne $manifest[$path]){throw "Member checksum failed: $path"}
        $seen[$path]=$true
    }
    if($seen.Count -ne $manifest.Count){throw 'Incomplete archive'}
}finally{$reader.Dispose()}
$hash=(Get-FileHash -LiteralPath $archive).Hash.ToLowerInvariant()
[IO.File]::WriteAllText("$archive.sha256",$hash+'  '+[IO.Path]::GetFileName($archive)+[char]10,[Text.UTF8Encoding]::new($false))
"Verified $($manifest.Count) Windows package members. $archive"
"SHA-256 $hash"
