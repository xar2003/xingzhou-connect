#requires -Version 7.0
<#
.SYNOPSIS
    Offline DPAPI-sealed ECDSA P-256 release signing tool for Xingzhou Connect (xingzhou-update/v1).

.DESCRIPTION
    Generates an offline ECDSA P-256 release signing key sealed with Windows CurrentUser DPAPI
    (never written in plaintext, never printed), or signs a packaged Xingzhou-Connect-x.y.z.zip
    archive to produce deterministic latest.json and latest.json.sig manifests.

    Upload the three release artifacts (Xingzhou-Connect-x.y.z.zip, latest.json, latest.json.sig)
    to GitHub Releases and/or any domestic HTTPS static mirror directory (for example Nginx or Caddy
    serving https://dl.xiao.uno/xingzhou/ or a community mirror). Because clients verify every
    manifest and archive against the embedded ECDSA P-256 public key and SHA-256 digest, mirrors
    remain completely untrusted static file hosts.

.EXAMPLE
    pwsh -NoProfile -File ./scripts/Sign-Release.ps1 -GenerateKey

.EXAMPLE
    pwsh -NoProfile -File ./scripts/Sign-Release.ps1 `
        -Archive ./artifacts/Xingzhou-Connect-0.7.0.zip `
        -MinClientVersion 0.6.0 `
        -Notes "新增多成员凭据签发与一键吊销","优化 AnyTLS 服务端热重载"
#>
[CmdletBinding()]
param(
    [switch]$GenerateKey,
    [switch]$Force,
    [string]$Archive = '',
    [string]$Version = '',
    [string]$MinClientVersion = '0.6.0',
    [string[]]$Notes = @(),
    [string]$OutputDir = '',
    [string]$KeyPath = ''
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
if ([string]::IsNullOrWhiteSpace($OutputDir)) {
    $OutputDir = Join-Path $root 'artifacts\update'
}
if ([string]::IsNullOrWhiteSpace($KeyPath)) {
    if ([string]::IsNullOrWhiteSpace($env:LOCALAPPDATA)) {
        throw 'LOCALAPPDATA is not set. Specify -KeyPath explicitly.'
    }
    $KeyPath = Join-Path $env:LOCALAPPDATA 'XingzhouReleaseKeys\xingzhou-release-p256.key'
}

$officialPublicKeySpki = 'MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEG1ooBk6e/aEVCoE8IDJHYl86hUhQphGXmUMJa9wLQSJJfITG4HkyHLob+6X0RQ4f6jZUOiegwmQN3LSPXY/xhg=='
$semVerPattern = '^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-((?:0|[1-9]\d*|\d*[A-Za-z-][0-9A-Za-z-]*)(?:\.(?:0|[1-9]\d*|\d*[A-Za-z-][0-9A-Za-z-]*))*))?$'

if (-not ([Management.Automation.PSTypeName]'XingzhouReleaseSigner').Type) {
    Add-Type -ReferencedAssemblies System.Memory, System.Security.Cryptography, System.Security.Cryptography.ProtectedData, System.Text.Json, System.Text.Encodings.Web -TypeDefinition @'
using System;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;

public static class XingzhouReleaseSigner
{
    static readonly byte[] KeyEntropy = Encoding.UTF8.GetBytes("Xingzhou.Connect/release-signing-key/v1");
    static readonly byte[] DomainPrefix = Encoding.UTF8.GetBytes("xingzhou-update/v1\n");

    public static (byte[] SealedKey, string PublicKeySpkiBase64, string FingerprintHex) GenerateKey()
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        byte[] pkcs8 = ecdsa.ExportPkcs8PrivateKey();
        try
        {
            byte[] spki = ecdsa.ExportSubjectPublicKeyInfo();
            byte[] sealedKey = ProtectedData.Protect(pkcs8, KeyEntropy, DataProtectionScope.CurrentUser);
            string fp = Convert.ToHexString(SHA256.HashData(spki)).ToLowerInvariant();
            return (sealedKey, Convert.ToBase64String(spki), fp);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(pkcs8);
        }
    }

    public static byte[] BuildManifestBytes(
        string version,
        string publishedUtc,
        string assetName,
        long assetSize,
        string assetSha256,
        string minClientVersion,
        string[] notes)
    {
        using var ms = new MemoryStream(512);
        var options = new JsonWriterOptions
        {
            Indented = true,
            Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping
        };
        using (var writer = new Utf8JsonWriter(ms, options))
        {
            writer.WriteStartObject();
            writer.WriteString("schema", "xingzhou-update/v1");
            writer.WriteString("version", version);
            writer.WriteString("published_utc", publishedUtc);
            writer.WriteString("asset_name", assetName);
            writer.WriteNumber("asset_size", assetSize);
            writer.WriteString("asset_sha256", assetSha256);
            writer.WriteString("min_client_version", minClientVersion);
            writer.WriteStartArray("notes");
            if (notes != null)
            {
                foreach (string item in notes)
                {
                    if (!string.IsNullOrWhiteSpace(item))
                        writer.WriteStringValue(item.Trim());
                }
            }
            writer.WriteEndArray();
            writer.WriteEndObject();
        }
        string normalized = Encoding.UTF8.GetString(ms.GetBuffer(), 0, checked((int)ms.Length))
            .Replace("\r\n", "\n", StringComparison.Ordinal) + "\n";
        return Encoding.UTF8.GetBytes(normalized);
    }

    public static (string SignatureBase64, string PublicKeySpkiBase64, string FingerprintHex) SignManifest(
        byte[] sealedKey,
        byte[] manifestBytes)
    {
        byte[] pkcs8 = ProtectedData.Unprotect(sealedKey, KeyEntropy, DataProtectionScope.CurrentUser);
        try
        {
            using var ecdsa = ECDsa.Create();
            ecdsa.ImportPkcs8PrivateKey(pkcs8, out int read);
            if (read != pkcs8.Length || ecdsa.KeySize != 256)
                throw new CryptographicException("Invalid ECDSA P-256 private key.");

            byte[] spki = ecdsa.ExportSubjectPublicKeyInfo();
            byte[] payload = new byte[DomainPrefix.Length + manifestBytes.Length];
            Buffer.BlockCopy(DomainPrefix, 0, payload, 0, DomainPrefix.Length);
            Buffer.BlockCopy(manifestBytes, 0, payload, DomainPrefix.Length, manifestBytes.Length);

            byte[] sig = ecdsa.SignData(payload, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
            if (sig.Length != 64)
                throw new CryptographicException("Unexpected ECDSA P-256 signature length.");

            string fp = Convert.ToHexString(SHA256.HashData(spki)).ToLowerInvariant();
            return (Convert.ToBase64String(sig), Convert.ToBase64String(spki), fp);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(pkcs8);
        }
    }

    public static bool VerifyManifest(byte[] manifestBytes, string signatureBase64, string publicKeySpkiBase64)
    {
        byte[] sig = Convert.FromBase64String(signatureBase64.Trim());
        if (sig.Length != 64) return false;
        byte[] spki = Convert.FromBase64String(publicKeySpkiBase64.Trim());
        using var verifier = ECDsa.Create();
        verifier.ImportSubjectPublicKeyInfo(spki, out int read);
        if (read != spki.Length || verifier.KeySize != 256) return false;

        byte[] payload = new byte[DomainPrefix.Length + manifestBytes.Length];
        Buffer.BlockCopy(DomainPrefix, 0, payload, 0, DomainPrefix.Length);
        Buffer.BlockCopy(manifestBytes, 0, payload, DomainPrefix.Length, manifestBytes.Length);
        return verifier.VerifyData(payload, sig, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
    }
}
'@
}

function Set-OwnerOnlyAcl {
    param(
        [Parameter(Mandatory)][string]$Path,
        [switch]$IsDirectory
    )
    $currentSid = [Security.Principal.WindowsIdentity]::GetCurrent().User
    if ($null -eq $currentSid) {
        throw 'Unable to resolve current Windows user SID.'
    }
    if ($IsDirectory) {
        $acl = [Security.AccessControl.DirectorySecurity]::new()
        $acl.SetAccessRuleProtection($true, $false)
        $rule = [Security.AccessControl.FileSystemAccessRule]::new(
            $currentSid,
            [Security.AccessControl.FileSystemRights]::FullControl,
            [Security.AccessControl.InheritanceFlags]'ContainerInherit,ObjectInherit',
            [Security.AccessControl.PropagationFlags]::None,
            [Security.AccessControl.AccessControlType]::Allow)
        $acl.AddAccessRule($rule)
        [IO.FileSystemAclExtensions]::SetAccessControl([IO.DirectoryInfo]::new($Path), $acl)
    }
    else {
        $acl = [Security.AccessControl.FileSecurity]::new()
        $acl.SetAccessRuleProtection($true, $false)
        $rule = [Security.AccessControl.FileSystemAccessRule]::new(
            $currentSid,
            [Security.AccessControl.FileSystemRights]::FullControl,
            [Security.AccessControl.InheritanceFlags]::None,
            [Security.AccessControl.PropagationFlags]::None,
            [Security.AccessControl.AccessControlType]::Allow)
        $acl.AddAccessRule($rule)
        [IO.FileSystemAclExtensions]::SetAccessControl([IO.FileInfo]::new($Path), $acl)
    }
}

$fullKeyPath = [IO.Path]::GetFullPath($KeyPath)

if ($GenerateKey) {
    if ((Test-Path -LiteralPath $fullKeyPath) -and (-not $Force)) {
        throw "Signing key already exists at $fullKeyPath. Refusing to overwrite without -Force."
    }
    $keyDir = Split-Path -Parent $fullKeyPath
    if (-not (Test-Path -LiteralPath $keyDir)) {
        $null = New-Item -ItemType Directory -Path $keyDir -Force
    }
    Set-OwnerOnlyAcl -Path $keyDir -IsDirectory

    $generated = [XingzhouReleaseSigner]::GenerateKey()
    $tmpKey = "$fullKeyPath.tmp.$([Guid]::NewGuid().ToString('N'))"
    try {
        [IO.File]::WriteAllBytes($tmpKey, $generated.Item1)
        Set-OwnerOnlyAcl -Path $tmpKey
        [IO.File]::Move($tmpKey, $fullKeyPath, $true)
        Set-OwnerOnlyAcl -Path $fullKeyPath
    }
    finally {
        if (Test-Path -LiteralPath $tmpKey) {
            Remove-Item -LiteralPath $tmpKey -Force -ErrorAction SilentlyContinue
        }
    }

    Write-Output "Generated DPAPI-sealed ECDSA P-256 signing key (owner-only ACL)."
    Write-Output "KeyPath            : $fullKeyPath"
    Write-Output "PublicKeySpkiBase64: $($generated.Item2)"
    Write-Output "PublicKeySha256    : $($generated.Item3)"
    if ([string]::IsNullOrWhiteSpace($Archive)) {
        return
    }
}

if ([string]::IsNullOrWhiteSpace($Archive)) {
    $artifactsDir = Join-Path $root 'artifacts'
    if (-not (Test-Path -LiteralPath $artifactsDir)) {
        throw "Artifacts directory not found: $artifactsDir. Specify -Archive explicitly."
    }
    $candidates = @(Get-ChildItem -LiteralPath $artifactsDir -File -Filter 'Xingzhou-Connect-*.zip' |
        Where-Object { $_.Name -cmatch '^Xingzhou-Connect-\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?\.zip$' } |
        Sort-Object LastWriteTimeUtc -Descending)
    if ($candidates.Count -eq 0) {
        throw "No release archive matching Xingzhou-Connect-x.y.z.zip found in $artifactsDir. Specify -Archive explicitly."
    }
    $Archive = $candidates[0].FullName
}

$archivePath = (Resolve-Path -LiteralPath $Archive).ProviderPath
$archiveItem = Get-Item -LiteralPath $archivePath
if ($archiveItem.Attributes.HasFlag([IO.FileAttributes]::ReparsePoint)) {
    throw "Archive must not be a symbolic link or reparse point: $archivePath"
}
if ($archiveItem.Length -lt 256) {
    throw "Archive is unexpectedly small ($($archiveItem.Length) bytes): $archivePath"
}

$assetName = $archiveItem.Name
if ([string]::IsNullOrWhiteSpace($Version)) {
    if ($assetName -cmatch '^Xingzhou-Connect-([0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?)\.zip$') {
        $Version = $Matches[1]
    }
    else {
        throw "Cannot infer SemVer from filename '$assetName'. Pass -Version explicitly."
    }
}

if ($Version -cnotmatch $semVerPattern) {
    throw "Invalid SemVer for -Version: '$Version'"
}
if ($MinClientVersion -cnotmatch $semVerPattern) {
    throw "Invalid SemVer for -MinClientVersion: '$MinClientVersion'"
}
$expectedAssetName = "Xingzhou-Connect-$Version.zip"
if ($assetName -cne $expectedAssetName) {
    throw "Archive filename '$assetName' must match '$expectedAssetName' for version $Version."
}

$cleanNotes = @($Notes | ForEach-Object { $_.Trim() } | Where-Object { $_.Length -gt 0 })
if ($cleanNotes.Count -gt 12) {
    throw 'At most 12 release note lines are permitted by xingzhou-update/v1.'
}
foreach ($line in $cleanNotes) {
    if ($line.Length -gt 160) {
        throw "Release note exceeds 160 characters: $line"
    }
}

if (-not (Test-Path -LiteralPath $fullKeyPath)) {
    throw "DPAPI-sealed signing key not found at $fullKeyPath. Run with -GenerateKey first."
}
$keyItem = Get-Item -LiteralPath $fullKeyPath
if ($keyItem.Attributes.HasFlag([IO.FileAttributes]::ReparsePoint)) {
    throw "Signing key path must not be a reparse point: $fullKeyPath"
}

$assetSize = [long]$archiveItem.Length
$assetSha256 = (Get-FileHash -LiteralPath $archivePath -Algorithm SHA256).Hash.ToLowerInvariant()
$publishedUtc = [DateTimeOffset]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture)

$manifestBytes = [XingzhouReleaseSigner]::BuildManifestBytes(
    $Version,
    $publishedUtc,
    $assetName,
    $assetSize,
    $assetSha256,
    $MinClientVersion,
    [string[]]$cleanNotes)

$sealedKey = [IO.File]::ReadAllBytes($fullKeyPath)
$signed = [XingzhouReleaseSigner]::SignManifest($sealedKey, $manifestBytes)
$sigBase64 = $signed.Item1
$pubSpki = $signed.Item2
$pubFp = $signed.Item3

$fullOutDir = [IO.Path]::GetFullPath($OutputDir)
$null = New-Item -ItemType Directory -Path $fullOutDir -Force
$manifestPath = Join-Path $fullOutDir 'latest.json'
$sigPath = Join-Path $fullOutDir 'latest.json.sig'
$utf8NoBom = [Text.UTF8Encoding]::new($false)

[IO.File]::WriteAllBytes($manifestPath, $manifestBytes)
[IO.File]::WriteAllText($sigPath, $sigBase64 + "`n", $utf8NoBom)

# Self-verify exact persisted bytes on disk against the exported SPKI public key.
$diskManifestBytes = [IO.File]::ReadAllBytes($manifestPath)
$diskSigText = [IO.File]::ReadAllText($sigPath, $utf8NoBom).Trim()
if (-not [XingzhouReleaseSigner]::VerifyManifest($diskManifestBytes, $diskSigText, $pubSpki)) {
    throw 'Self-verification of persisted latest.json + latest.json.sig failed.'
}

$manifestSha256 = (Get-FileHash -LiteralPath $manifestPath -Algorithm SHA256).Hash.ToLowerInvariant()
$sigSha256 = (Get-FileHash -LiteralPath $sigPath -Algorithm SHA256).Hash.ToLowerInvariant()

Write-Output "PASS Signed and self-verified Xingzhou Connect $Version (xingzhou-update/v1)"
Write-Output "Archive        : $archivePath ($assetSize bytes)"
Write-Output "Archive SHA256 : $assetSha256"
Write-Output "Manifest       : $manifestPath (SHA256 $manifestSha256)"
Write-Output "Signature      : $sigPath (SHA256 $sigSha256)"
Write-Output "Signer SPKI    : $pubSpki"
Write-Output "Signer FP256   : $pubFp"
if ($pubSpki -cne $officialPublicKeySpki) {
    Write-Warning 'Signer public key differs from OfficialReleasePublicKeySpki embedded in Updater.cs.'
}
Write-Output ''
Write-Output 'Upload guide (upload all 3 files together):'
Write-Output "  1) GitHub Releases : gh release upload v$Version `"$archivePath`" `"$manifestPath`" `"$sigPath`" --clobber"
Write-Output "  2) Domestic Mirror : Upload $assetName, latest.json, and latest.json.sig to your HTTPS Nginx/Caddy static root (e.g. https://dl.xiao.uno/xingzhou/ with short/no-cache headers on latest.json and latest.json.sig)."
