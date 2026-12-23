#requires -Version 7.4
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateSet('wg','awg')][string]$Protocol,
    [Parameter(Mandatory)][ipaddress]$Client,
    [Parameter(Mandatory)][ipaddress]$HostIp,
    [Parameter(Mandatory)][ValidatePattern('^[a-z_][a-z0-9_]{0,28}$')][string]$User,
    [Parameter(Mandatory)][ValidatePattern('^[a-zA-Z0-9-]{1,40}$')][string]$ExpectedHost,
    [Parameter(Mandatory)][string]$Key,
    [Parameter(Mandatory)][string]$KnownHosts,
    [ValidateRange(1024,65535)][int]$Port=45176
)
$ErrorActionPreference='Stop'
$target="$User@$HostIp"
$loc=$Client.IPAddressToString
$dest=$HostIp.IPAddressToString
function Test-LanV4([string]$Value){
    return $Value -match '^(10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.)' -and [ipaddress]::Parse($Value).AddressFamily -eq 'InterNetwork'
}
if(!(Test-LanV4 $loc) -or !(Test-LanV4 $dest) -or $loc -eq $dest){throw 'Dedicated private LAN required'}
$root=Split-Path $PSScriptRoot -Parent
$bin=Join-Path $root artifacts/takeover
$exe=Join-Path $bin 'isolated/app/Xingzhou.Isolated.exe'
$server=Join-Path $bin 'xz-lab-arm64'
foreach($file in $exe,$server,$Key,$KnownHosts){
    if(!(Test-Path -LiteralPath $file -PathType Leaf)){throw "Missing $file"}
}
$ssh=(Get-Command ssh.exe -CommandType Application).Source
$scp=(Get-Command scp.exe -CommandType Application).Source
$options=@('-4','-F','none','-o','BatchMode=yes','-o','IdentitiesOnly=yes','-o','IdentityAgent=none','-o',"UserKnownHostsFile=$KnownHosts",'-o','StrictHostKeyChecking=yes','-o','ConnectTimeout=7','-o','ServerAliveInterval=4','-o','ServerAliveCountMax=3','-i',$Key,'-o',"BindAddress=$loc")
function Invoke-SshChecked([string]$Command){
    $result=& $ssh -T @options $target $Command
    if($LASTEXITCODE){throw "SSH failed ($LASTEXITCODE)"}
    return $result
}
$hostCheck=Invoke-SshChecked 'hostname; id -un; uname -m; sudo -n id -u'
if(($hostCheck -join '/') -cne "$ExpectedHost/$User/aarch64/0"){throw 'Unexpected lab host or sudo unavailable'}
$hash=(Get-FileHash -LiteralPath $server -Algorithm SHA256).Hash.ToLowerInvariant()
$nonce=[guid]::NewGuid().ToString('N').Substring(0,16)
$unit="xz-check-$nonce"
$labTemp="/tmp/$unit"
$installed="/opt/$unit"
Write-Output "LAN $Protocol $unit"
$prior=(Invoke-SshChecked 'ip -o -4 address show | sha256sum; ip -4 route show table main | sha256sum')
Invoke-SshChecked "test -z `"`$(ss -Hlun 'sport = :$Port')`" && test ! -e $installed && umask 077 && mkdir -m 700 $labTemp"
$launched=$false
try {
    & $scp -B -q @options $server "${target}:$labTemp/gateway"
    if($LASTEXITCODE){throw 'Transfer failed'}
    $script=@'
set -eu
cd __temp__
umask 077
printf '%s  gateway\n' '__hash__' | sha256sum --check --status -
chmod 700 gateway
./gateway plan --mode __mode__ --host __host__ --port __port__
./gateway trial __client__ --mode __mode__ --host __host__ --port __port__
sudo -n mkdir -m 755 __dir__
sudo -n install -o root -g root -m 755 gateway __dir__/gateway
printf '%s  __dir__/gateway\n' '__hash__' | sha256sum --check --status -
sudo -n systemd-run --unit=__unit__ --service-type=notify --collect --quiet \
 --property=RuntimeMaxSec=210s --property=TimeoutStopSec=9s --property=TimeoutStartSec=18s \
 --property=DynamicUser=yes --property=NoNewPrivileges=yes --property=PrivateDevices=yes \
 --property=ProtectKernelTunables=yes --property=ProtectControlGroups=yes \
 --property=ProtectSystem=strict --property=PrivateTmp=yes --property=ProtectHome=yes \
 --property=LimitCORE=0 --property=CapabilityBoundingSet= --property=UMask=0077 \
 --property=IPAccounting=yes --property=LoadCredential=profile:__temp__/trial-__mode__/service.json \
 __dir__/gateway serve
test "$(systemctl is-active __unit__)" = active
ss -Hlun 'sport = :__port__' | grep -F '__host__:__port__'
'@
    $vars=@{temp=$labTemp;hash=$hash;mode=$Protocol;host=$dest;port=$Port;client=$loc;dir=$installed;unit=$unit}
    foreach($name in $vars.Keys){$script=$script.Replace("__${name}__",[string]$vars[$name])}
    Invoke-SshChecked ($script.Replace("`r",""))
    $launched=$true
    Write-Output 'READY. Opening the isolated client. Accept the Windows UAC prompt.'
    $reportRoot=Join-Path (Split-Path $exe -Parent) 'reports'
    $before=@(Get-ChildItem -Path "$reportRoot/*/summary.txt" -File -ErrorAction SilentlyContinue | ForEach-Object FullName)
    # Read only the dedicated test identity. PowerShell 7.4+ preserves bytes
    # between two native programs. No secrets are placed in command lines.
    & $ssh -T @options $target "cat $labTemp/trial-$Protocol/client.conf" | & $exe --lan $Protocol | Out-Host
    $result=$LASTEXITCODE
    $output=@(Get-ChildItem -Path "$reportRoot/*/summary.txt" -File | Where-Object FullName -notin $before)
    if($output.Count -eq 1){
        Get-Content -LiteralPath $output[0].FullName -Encoding utf8
        "Result: $($output[0].DirectoryName)"
    }
    if($result -ne 0 -or $output.Count -ne 1){throw "Lab client exit $result"}
}
finally{
    if($launched){
        try{Invoke-SshChecked "systemctl show $unit.service -p ActiveState -p IPIngressBytes -p IPEgressBytes -p NRestarts"}catch{Write-Warning 'Unable to collect counters'}
    }
    $cleanup=@'
set -eu
if systemctl is-active --quiet __unit__.service; then sudo -n systemctl stop __unit__.service; fi
test -z "$(ss -Hlun 'sport = :__port__')"
if [ -d __dir__ ]; then
  sudo -n rm -f -- __dir__/gateway
  sudo -n rmdir -- __dir__
fi
if [ -d __temp__/trial-__mode__ ]; then
  rm -f -- __temp__/trial-__mode__/service.json __temp__/trial-__mode__/client.conf
  rmdir -- __temp__/trial-__mode__
fi
rm -f -- __temp__/gateway
rmdir -- __temp__
test ! -e __dir__
test ! -e __temp__
test "$(systemctl show __unit__.service -p LoadState --value)" = not-found
echo CLEAN_UNIT_PORT_FILES
'@
    foreach($item in (@{temp=$labTemp;dir=$installed;port=$Port;mode=$Protocol;unit=$unit}).GetEnumerator()){
        $cleanup=$cleanup.Replace('__'+$item.Key+'__',[string]$item.Value)
    }
    Invoke-SshChecked ($cleanup.Replace("`r",""))
    $after=Invoke-SshChecked 'ip -o -4 address show | sha256sum; ip -4 route show table main | sha256sum'
    if(($prior -join '/') -ne ($after -join '/')){throw 'Check host IPv4 and route table'}
    'PI_NETWORK_RECHECK_OK'
}
