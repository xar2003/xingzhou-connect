#requires -Version 7.0
[CmdletBinding()]
param([string]$Source=(Split-Path -Parent $PSScriptRoot))
$ErrorActionPreference='Stop'
$root=(Resolve-Path -LiteralPath $Source).ProviderPath
$patterns=[ordered]@{
    'User profile path'='(?i)(?:[a-z]:[\\/]+Users[\\/]+[a-z0-9_.-]+|/home/[a-z0-9_-]+/\.ssh)'
    'Private key material'='(?im)^-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----\s*$'
    'Tunnel identity'='(?im)^\s*(?:PrivateKey|PresharedKey|PublicKey)\s*=\s*[a-zA-Z0-9+/]{43}='
    'SSH identity'='(?m)^\S*\s*ssh-(?:ed25519|rsa)\s+[A-Za-z0-9+/]{56,}'
    'Personal token'='(?i)\b(?:gh[pousr]_[a-z0-9]{28,}|github_pat_[a-z0-9_]{28,}|sk-(?:proj-)?[a-z0-9_-]{30,}|AKIA[A-Z0-9]{16})\b'
    'Auth in URL'='(?i)https?://[^/\s:@]+:[^/\s@]{3,}@'
    'Bearer header'='(?i)Authorization\s*[:=]\s*Bearer\s+[a-zA-Z0-9._=-]{18,}'
    'Plaintext secrets'='(?im)^\s*"?(?:password|access_token|client_secret|ServerSecret|SSHKey)"?\s*[:=]\s*"[^"]{8,}"'
}
$bad=[Collections.Generic.List[string]]::new()
$expected='^(\.editorconfig|\.gitattributes|\.gitignore|\.github/workflows/[a-z0-9_-]+\.yml|Directory\.Build\.props|LICENSE|NuGet\.Config|README\.md|README_EN\.md|START\.md|assets/sail\.ico|browser/(?:sail-(?:16|32|48|128)\.png|manifest\.json|ask\.(?:css|js|html)|worker\.js)|engine/(?:[a-z0-9_/-]+\.go|data/geosite-cn\.srs|go\.mod|go\.sum)|src/[A-Za-z0-9._/-]+\.(?:cs|xaml|csproj)|scripts/[A-Za-z0-9_-]+\.ps1|tests/[A-Za-z0-9._/-]+\.(?:cs|csproj|mjs)|third_party/(?:GPL-3\.0|Wintun-0\.14\.1-LICENSE|geosite-cn-LICENSE)\.txt|docs/(?:[A-Z0-9_-]+\.md|images/[a-z-]+\.png|mirror/index\.html))$'
$expected=$expected.Replace('src/[A-Za-z0-9._/-]+','validation/(?:(?:Core|Windows|ServiceUi)/[A-Za-z0-9._-]+\.(?:cs|csproj)|Invoke-LanTest\.ps1)|src/[A-Za-z0-9._/-]+')
Push-Location $root
try{
    if(Test-Path -LiteralPath (Join-Path $root '.git')){
        $files=@(git -c core.quotepath=false ls-files --cached --others --exclude-standard)
        if($LASTEXITCODE){throw 'Cannot enumerate Git sources'}
    }else{
        $files=@(Get-ChildItem -LiteralPath $root -Force -File -Recurse|ForEach-Object{[IO.Path]::GetRelativePath($root,$_.FullName).Replace('\','/')})
    }
    foreach($required in @('engine/go.mod','engine/go.sum','engine/cmd/xz-server/main.go','engine/cmd/xz-server/install_linux.go',
        'engine/cmd/xz-server/service.go','engine/cmd/xz-server/managed.go','engine/cmd/xz-server/managed_test.go',
        'engine/cmd/xz-server/files_linux.go','engine/cmd/xz-server/lifecycle_linux.go','engine/cmd/xz-server/install_other.go','engine/cmd/xz-server/main_test.go',
        'engine/cmd/xz-server/tls_linux.go','engine/cmd/xz-server/tls_reality_linux.go','engine/cmd/xz-server/tls_other.go','engine/cmd/xz-server/tls_service.go',
        'engine/cmd/xz-server/tls_members.go','engine/cmd/xz-server/tls_members_linux.go','engine/cmd/xz-server/tls_members_other.go','engine/cmd/xz-server/tls_members_test.go',
        'engine/internal/tdtls/protocol.go','engine/internal/tdtls/reality.go','engine/internal/tdtls/reality_test.go','engine/internal/tdtls/padding.go','engine/internal/tdtls/client.go','engine/internal/tdtls/server.go','engine/internal/tdtls/genconfig.go','engine/internal/tdtls/telem.go',
        'engine/internal/tdtls/members.go','engine/internal/tdtls/members_test.go','engine/internal/tdtls/subscription.go','engine/internal/tdtls/subscription_test.go',
        'engine/main.go','engine/entry.go','engine/tls.go','engine/tracker.go','engine/telemetry_ipc.go','engine/geosite_cn.go','engine/data/geosite-cn.srs','third_party/geosite-cn-LICENSE.txt',
        'engine/internal/gateway/gateway.go','engine/internal/udpbind/bind.go','src/Xingzhou.Desktop/App.xaml',
        'engine/lab_isolated_windows.go','engine/lab_portable_windows.go','engine/lab_windows.go','validation/Windows/LabEntry.cs',
        'validation/Windows/Xingzhou.Lab.csproj','validation/Core/Xingzhou.LabCore.csproj','validation/Core/LabGuard.cs',
        'src/Xingzhou.Core/Deployment.cs','src/Xingzhou.Core/ServerLink.cs','src/Xingzhou.Core/Subscription.cs','src/Xingzhou.Core/StorageCleaner.cs','src/Xingzhou.Desktop/ServerPage.cs','src/Xingzhou.Desktop/AppCatalog.cs',
        'src/Xingzhou.Core/FailoverSupervisor.cs','src/Xingzhou.Core/HealthJournal.cs','src/Xingzhou.Core/TelemetryClient.cs','src/Xingzhou.Core/DiagnosticReport.cs',
        'src/Xingzhou.Core/RulePresets.cs','src/Xingzhou.Core/Updater.cs','src/Xingzhou.Core/NodeSwitchPolicy.cs','src/Xingzhou.Desktop/UpdateDialog.cs','src/Xingzhou.Desktop/MemberDialogs.cs','scripts/Sign-Release.ps1','validation/ServiceUi/ServiceUi.csproj','validation/ServiceUi/ServiceUi.cs','tests/ServiceLab.cs','tests/CoreV030Tests.cs','tests/CoreV040Tests.cs','tests/CoreV041Tests.cs','tests/CoreV050Tests.cs','tests/CoreV060Tests.cs','tests/CoreV070Tests.cs','tests/CoreV071Tests.cs','tests/CoreV072Tests.cs','tests/CoreV080Tests.cs','tests/CoreV096Tests.cs','tests/CoreV097Tests.cs','tests/CoreV098Tests.cs',
        'src/Xingzhou.Core/Engine.cs','assets/sail.ico','browser/manifest.json','scripts/Build.ps1','tests/Program.cs','LICENSE','README.md','README_EN.md','START.md','docs/PRIVACY.md','docs/mirror/index.html','.github/workflows/build.yml')){
        if($files -cnotcontains $required){throw "Incomplete source tree. Missing $required"}
    }
    foreach($rel in $files){
        if($rel -cnotmatch $expected -or $rel -match '(^|/)(bin|obj|\.local|artifacts|profiles|private|secrets|\.git)/'){
            $bad.Add("Review path $rel");continue
        }
        $path=Join-Path $root $rel
        $item=Get-Item -LiteralPath $path -Force
        if($item.Attributes.HasFlag([IO.FileAttributes]::ReparsePoint) -or $item.Length -gt 2MB){$bad.Add("Unexpected item $rel");continue}
        if($rel.EndsWith('.ico') -or $rel.EndsWith('.png') -or $rel.EndsWith('.srs')){continue}
        $content=[IO.File]::ReadAllText($path,[Text.UTF8Encoding]::new($false,$true))
        foreach($phrase in $patterns.Keys){
            if($content -cmatch $patterns[$phrase]){$bad.Add("$phrase in $rel")}
        }
    }
    if($bad.Count){$bad|Write-Output; throw "Review $($bad.Count) potential issues. No file contents shown."}
    Write-Output "PASS $($files.Count) source paths and $($patterns.Count) sensitive text checks. Review image content separately."
}finally{Pop-Location}
