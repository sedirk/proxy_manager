# Windows x64. Installs a Microsoft-attested packet filter and FlowDesk's pipe
# helper. Uses the upstream runtime archive, without installing another GUI.
param([string] $DownloadDirectory)
$ErrorActionPreference = 'Stop'
$principal = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    # Elevate only this fixed installer. User-provided paths are not forwarded.
    $psExe = Join-Path ([Environment]::SystemDirectory) 'WindowsPowerShell\v1.0\powershell.exe'
    try {
        $child = Start-Process -FilePath $psExe -Verb RunAs -WindowStyle Hidden -Wait -PassThru -ArgumentList (
            '-NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -File "' + $PSCommandPath + '"')
    } catch {
        if ($_.Exception.NativeErrorCode -eq 1223 -or $_.Exception.InnerException.NativeErrorCode -eq 1223) { exit 1223 }
        throw
    }
    exit $child.ExitCode
}
if (-not [Environment]::Is64BitProcess) { throw 'Windows x64 is required.' }
$root = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'FlowDesk'
$dest = Join-Path $root 'PacketFilter-2.7'
foreach ($dir in @($root,$dest)) {
    if ([IO.Directory]::Exists($dir) -and ((Get-Item -LiteralPath $dir -Force).Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'Engine folder cannot be a link.'
    }
    $null = [IO.Directory]::CreateDirectory($dir)
}
$stage = Join-Path $dest ('setup-' + [Guid]::NewGuid().ToString('N'))
$null = [IO.Directory]::CreateDirectory($stage)
$product = '{4EC4289E-7F4B-424C-8EA9-B7AC9850FFBE}'
$owner = Join-Path $root 'packet-filter-owner.json'
$driverFile = Join-Path ([Environment]::SystemDirectory) 'drivers\ndisrd.sys'
$msiexec = Join-Path ([Environment]::SystemDirectory) 'msiexec.exe'
$addedDriver = $false
$addedFirewall = $false
$firewallName = 'FlowDesk.ProcessRouting.Tcp.v1'
$publisher = 'Cert:\LocalMachine\TrustedPublisher\FDB7CFFE05417C221025E753BC3999E44D10C22A'
$trustedBefore = Test-Path -LiteralPath $publisher
function Get-VerifiedPackage([string]$Name,[string]$Uri,[string]$Hash) {
    $file = Join-Path $stage $Name
    if ($DownloadDirectory -and (Test-Path -LiteralPath (Join-Path $DownloadDirectory $Name) -PathType Leaf)) {
        [IO.File]::Copy((Join-Path $DownloadDirectory $Name), $file)
    } else {
        [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
        Invoke-WebRequest -UseBasicParsing -Uri $Uri -OutFile $file -TimeoutSec 90
    }
    if ((Get-FileHash -LiteralPath $file).Hash -ne $Hash) { throw ('Package checksum mismatch: ' + $Name) }
    return $file
}
try {
    $lib = Join-Path $stage 'socksify.dll'
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'vendor\runtime\socksify.dll') -Destination $lib
    if ((Get-FileHash -LiteralPath $lib).Hash -ne '2D7B0B308F0EFF53D3018E0C5098D34A03A4A320E57457F9EDAD2EF113378737') { throw 'Incorrect FlowDesk capture library.' }
    $csc = Join-Path ([Environment]::GetFolderPath('Windows')) 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
    $bridge = Join-Path $stage 'FlowDeskBridge.exe'
    $source = Join-Path $PSScriptRoot 'FlowDeskBridge.cs'
    & $csc /nologo /target:exe /platform:x64 /optimize+ "/reference:$lib" /reference:System.Web.Extensions.dll "/out:$bridge" $source
    if ($LASTEXITCODE -ne 0) { throw 'Could not build the .NET Framework helper.' }
    $driver = Get-Service -Name ndisrd -ErrorAction SilentlyContinue
    if ($driver -and (-not (Test-Path -LiteralPath $owner) -or
        (Get-Content -Raw -LiteralPath $owner | ConvertFrom-Json).product -ne $product)) {
        throw 'An existing packet filter belongs to another installation. Its filter table cannot be shared.'
    }
    if (-not $driver) {
        $before = @(Get-NetIPInterface -ConnectionState Connected -ErrorAction Stop)
        $overMtu = @($before | Where-Object {$_.NlMtu -gt 1500} | Select-Object -ExpandProperty InterfaceIndex -Unique)
        $msi = Get-VerifiedPackage 'Windows.Packet.Filter.3.6.2.1.x64.msi' 'https://github.com/wiresock/ndisapi/releases/download/v3.6.2/Windows.Packet.Filter.3.6.2.1.x64.msi' '9C388C0B7F189F7FA98720BAE2CAECF7D64F30910838B80B438ECF8956B8502C'
        if ((Get-AuthenticodeSignature -LiteralPath $msi).Status -ne 'Valid') { throw 'Windows Packet Filter installer signature is invalid.' }
        $result = Start-Process -FilePath $msiexec -ArgumentList ('/i "' + $msi + '" /qn /norestart REBOOT=ReallySuppress') -WindowStyle Hidden -Wait -PassThru
        if ($result.ExitCode -notin @(0,3010)) { throw ('Packet filter install failed: ' + $result.ExitCode) }
        $addedDriver = $true
        # The public driver advertises a 1500-byte maximum even before capture
        # starts. Remove only our new binding on virtual and jumbo adapters.
        foreach ($nic in @(Get-NetAdapter -IncludeHidden | Where-Object {-not $_.HardwareInterface -or $_.Virtual -or $_.ifIndex -in $overMtu})) {
            $binding = @(Get-NetAdapterBinding -IncludeHidden -InterfaceDescription $nic.InterfaceDescription -ComponentID nt_ndisrd -ErrorAction SilentlyContinue | Where-Object Enabled)
            if ($binding) { $binding | Disable-NetAdapterBinding -Confirm:$false -ErrorAction Stop }
        }
        foreach ($ip in $before) {
            $fresh = Get-NetIPInterface -InterfaceIndex $ip.InterfaceIndex -AddressFamily $ip.AddressFamily -ErrorAction Stop
            if ($fresh.InterfaceAlias -ne $ip.InterfaceAlias -or $fresh.NlMtu -ne $ip.NlMtu) { throw 'Adapter identity or MTU failed the post-install check.' }
            if ($ip.AutomaticMetric -eq 'Disabled' -and $fresh.InterfaceMetric -ne $ip.InterfaceMetric) {
                $fresh | Set-NetIPInterface -InterfaceMetric $ip.InterfaceMetric -PolicyStore ActiveStore -ErrorAction Stop
            }
        }
        [IO.File]::WriteAllText($owner, (@{product=$product;version='3.6.2.1'} | ConvertTo-Json -Compress))
    }
    if ((Get-FileHash -LiteralPath $driverFile).Hash -ne '8623A9C34531CF73DE4286AD518B84AF03A331C78959769A1CA38723E3258984' -or
        (Get-AuthenticodeSignature -LiteralPath $driverFile).Status -ne 'Valid') { throw 'Unexpected x64 packet filter driver.' }
    foreach ($name in @('socksify.dll','FlowDeskBridge.exe')) {
        $file = Join-Path $dest $name
        if ((Test-Path -LiteralPath $file) -and ((Get-Item -LiteralPath $file -Force).Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'Unexpected link in engine folder.' }
        Copy-Item -LiteralPath (Join-Path $stage $name) -Destination $file -Force
    }
    # New inbound packets are the return leg of the NDIS redirection. The
    # helper accepts only sockets already mapped to a selected local process.
    $program = Join-Path $dest 'FlowDeskBridge.exe'
    $firewall = Get-NetFirewallRule -PolicyStore PersistentStore -Name $firewallName -ErrorAction SilentlyContinue
    if ($firewall) {
        $app = @($firewall | Get-NetFirewallApplicationFilter)
        $port = @($firewall | Get-NetFirewallPortFilter)
        if ($app.Count -ne 1 -or $app[0].Program -ne $program -or $port.Count -ne 1 -or
            $port[0].Protocol -ne 'TCP' -or ($port[0].LocalPort -join ',') -ne '45200-45455' -or
            $firewall.Direction -ne 'Inbound' -or $firewall.Action -ne 'Allow' -or $firewall.Enabled -ne 'True') {
            throw 'The existing FlowDesk firewall entry was changed. Review it in Windows Firewall.'
        }
    } else {
        $null = New-NetFirewallRule -PolicyStore PersistentStore -Name $firewallName -DisplayName 'FlowDesk application TCP routing' -Group 'FlowDesk' -Direction Inbound -Action Allow -Program $program -Protocol TCP -LocalPort '45200-45455' -InterfaceType Wired,Wireless -Profile Any -EdgeTraversalPolicy Block -Enabled True -ErrorAction Stop
        $addedFirewall = $true
    }
    $record = @{source=(Get-FileHash -LiteralPath $source).Hash; bridge=(Get-FileHash -LiteralPath $bridge).Hash; library=(Get-FileHash -LiteralPath $lib).Hash}
    [IO.File]::WriteAllText((Join-Path $dest 'installed.json'), ($record | ConvertTo-Json -Compress))
} catch {
    if ($addedFirewall) { Remove-NetFirewallRule -PolicyStore PersistentStore -Name $firewallName -ErrorAction SilentlyContinue }
    if ($addedDriver) {
        $null = Start-Process -FilePath $msiexec -ArgumentList ('/x ' + $product + ' /qn /norestart REBOOT=ReallySuppress') -WindowStyle Hidden -Wait -PassThru
        if (Test-Path -LiteralPath $owner) { Remove-Item -LiteralPath $owner }
    }
    throw
} finally {
    if (-not $trustedBefore -and (Test-Path -LiteralPath $publisher)) { Remove-Item -LiteralPath $publisher }
    $verifiedStage = [IO.Path]::GetFullPath($stage)
    if ([IO.Path]::GetDirectoryName($verifiedStage) -eq $dest -and [IO.Path]::GetFileName($verifiedStage) -match '^setup-[a-f0-9]{32}$') {
        Remove-Item -LiteralPath $verifiedStage -Recurse -Force
    }
}
