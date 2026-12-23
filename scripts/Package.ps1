#requires -Version 7.0
[CmdletBinding()]
param()
$ErrorActionPreference='Stop'
$root=Split-Path $PSScriptRoot -Parent
$stage=Join-Path $root artifacts
$label='Xingzhou-Connect-0.1.0-preview.2'
$release=Join-Path $stage $label
$i=1
while((Test-Path -LiteralPath $release) -or (Test-Path -LiteralPath "$release.zip") -or (Test-Path -LiteralPath "$release.zip.sha256")){
    $i++
    $release=Join-Path $stage "$label-$i"
}
$archive="$release.zip"
$null=New-Item -ItemType Directory -Path $release
foreach($dir in 'server','browser','docs'){
    $null=New-Item -ItemType Directory -Path (Join-Path $release $dir)
}
# Only explicit release files, never a recursive copy of the working tree.
foreach($file in 'Xingzhou.Connect.exe'){
    Copy-Item -LiteralPath (Join-Path $stage "desktop/$file") -Destination $release
}
foreach($file in 'ask.css','ask.html','ask.js','manifest.json','sail-16.png','sail-32.png','sail-48.png','sail-128.png','worker.js'){
    $inputPath=Join-Path $stage "desktop/browser/$file"
    if((Get-FileHash -LiteralPath $inputPath).Hash -ne (Get-FileHash -LiteralPath (Join-Path $root "browser/$file")).Hash){
        throw "Stale browser file: $file"
    }
    Copy-Item -LiteralPath $inputPath -Destination (Join-Path $release browser)
}
foreach($arch in 'amd64','arm64'){
    $binary=Join-Path $stage "server/xz-server-linux-$arch"
    $data=[IO.File]::ReadAllBytes($binary)
    if([Convert]::ToHexString($data,0,6) -ne '7F454C460201' -or [BitConverter]::ToUInt16($data,18) -ne (@{amd64=62;arm64=183}[$arch])){throw 'Invalid Linux executable'}
    Copy-Item -LiteralPath $binary -Destination (Join-Path $release server)
}
Copy-Item -LiteralPath (Join-Path $root 'assets/sail.ico') -Destination $release
Copy-Item -LiteralPath (Join-Path $root 'START.md') -Destination (Join-Path $release 'README.md')
foreach($doc in 'SERVER.md','DEPENDENCIES.md'){
    Copy-Item -LiteralPath (Join-Path $root "docs/$doc") -Destination (Join-Path $release docs)
}
& "$PSScriptRoot/Write-Notices.ps1" -Destination (Join-Path $release 'THIRD-PARTY-NOTICES.txt')
& (Join-Path $release 'Xingzhou.Connect.exe') --verify-packages | Out-Host
if($LASTEXITCODE){throw 'Invalid embedded components'}
$hashes=[ordered]@{}
[string[]]$members=Get-ChildItem -LiteralPath $release -Recurse -File | ForEach-Object {
    [IO.Path]::GetRelativePath($release,$_.FullName).Replace('\','/')
}
[Array]::Sort($members,[StringComparer]::Ordinal)
foreach($relative in $members){
    $hashes[$relative]=(Get-FileHash -LiteralPath (Join-Path $release $relative)).Hash.ToLowerInvariant()
}
$manifest=Join-Path $release SHA256SUMS
$body=($hashes.Keys|ForEach-Object { $hashes[$_]+'  '+$_ }) -join [char]10
[IO.File]::WriteAllText($manifest,$body+[char]10,[Text.UTF8Encoding]::new($false))
$hashes['SHA256SUMS']=(Get-FileHash -LiteralPath $manifest).Hash.ToLowerInvariant()
# Keep the envelope independent of checkout location, staging suffix and mtime.
$writer=[IO.Compression.ZipFile]::Open($archive,[IO.Compression.ZipArchiveMode]::Create)
try{
    foreach($name in $hashes.Keys){
        $entry=$writer.CreateEntry($label+'/'+$name,[IO.Compression.CompressionLevel]::Optimal)
        $entry.LastWriteTime=[DateTimeOffset]::new(2000,1,1,0,0,0,[TimeSpan]::Zero)
        $inputFile=[IO.File]::OpenRead((Join-Path $release $name))
        try{
            $payload=$entry.Open()
            try{$inputFile.CopyTo($payload)}finally{$payload.Dispose()}
        }finally{$inputFile.Dispose()}
    }
}finally{$writer.Dispose()}
$zip=[IO.Compression.ZipFile]::OpenRead($archive)
try{
    $seen=@{}
    foreach($file in $zip.Entries){
        $prefix=$label+'/'
        if(!$file.FullName.StartsWith($prefix)){throw 'Unexpected archive layout'}
        $name=$file.FullName.Substring($prefix.Length)
        if($seen.ContainsKey($name) -or !$hashes.Contains($name)){throw 'Unexpected archive member'}
        $inStream=$file.Open()
        try{$actual=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($inStream))}finally{$inStream.Dispose()}
        if($actual -ne $hashes[$name]){throw "Archive integrity failure: $name"}
        $seen[$name]=$true
    }
    if($seen.Count -ne $hashes.Count){throw 'Incomplete archive'}
}finally{$zip.Dispose()}
$hash=(Get-FileHash -LiteralPath $archive).Hash.ToLowerInvariant()
[IO.File]::WriteAllText("$archive.sha256",$hash+'  '+[IO.Path]::GetFileName($archive)+[char]10,[Text.UTF8Encoding]::new($false))
Write-Output "Checked $($hashes.Count) files. Local package $archive"
Write-Output "SHA-256 $hash"
