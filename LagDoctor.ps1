#requires -Version 5.1
<#
.SYNOPSIS
    LagDoctor - figures out WHERE your packet loss / lag in online games comes from.

.DESCRIPTION
    1. Checks this PC's network setup (Wi-Fi vs cable, link speed, power saving, VPNs,
       traffic-shaping software, network card errors).
    2. Traces the path out of your home: PC -> router -> modem/ISP -> internet.
    3. Measures how much your ping rises when the line is busy (bufferbloat).
    4. Pings every link in that chain once a second while you play.
       Packet loss that starts at one link and carries on all the way to the internet
       is where the problem is. Loss that only shows up further out is not your PC.
    Writes a plain-English report (and raw CSV data) to the Desktop.

.PARAMETER Minutes
    How long to monitor while you play. Default 10.
.PARAMETER NoLoadTest
    Skip the busy-line test (it downloads/uploads test data for ~25 s; skip on metered data).
.PARAMETER LoadSeconds
    Length of each busy-line phase in seconds. Default 10.
.PARAMETER OutDir
    Where to save the report. Default: Desktop.
#>
[CmdletBinding()]
param(
    [double]$Minutes = 10,
    [switch]$NoLoadTest,
    [ValidateRange(3, 30)][int]$LoadSeconds = 10,
    [string]$OutDir
)

$ErrorActionPreference = 'Continue'
$ProgressPreference    = 'SilentlyContinue'

if (-not $OutDir) { $OutDir = [Environment]::GetFolderPath('Desktop') }
if (-not $OutDir -or -not (Test-Path -LiteralPath $OutDir)) { $OutDir = $PSScriptRoot }
$stamp = Get-Date -Format 'yyyy-MM-dd_HH-mm'

# ----------------------------------------------------------------------------------------
# Known troublemakers
# ----------------------------------------------------------------------------------------
$VpnPattern = 'TAP-|TAP Adapter|Wintun|WireGuard|OpenVPN|Hamachi|ZeroTier|Tailscale|Radmin|Cloudflare WARP|NordLynx|ProtonVPN|Mullvad|Surfshark|Windscribe|ExpressVPN|AnyConnect|Fortinet|GlobalProtect|SoftEther|PANGP'

$Interferers = @(
    @{ P = '^cfos';      N = 'cFosSpeed';      W = 'Traffic-shaping driver bundled with many MSI/ASUS/Gigabyte motherboards. A well-known cause of lag spikes and packet loss in games.'; F = 'Uninstall cFosSpeed from Settings > Apps, then reboot.' }
    @{ P = 'GameFirst';  N = 'ASUS GameFirst'; W = 'ASUS traffic shaper (built on cFosSpeed). Known to cause lag and packet loss.';                                       F = 'Uninstall GameFirst from Settings > Apps (and Armoury Crate''s GameFirst module), then reboot.' }
    @{ P = 'Killer';     N = 'Killer networking software'; W = 'Killer''s traffic prioritisation has a long history of causing latency spikes.';                         F = 'Uninstall Killer Control Center / Killer Intelligence Center, keep only the plain network driver.' }
    @{ P = '^SmartByte'; N = 'Dell SmartByte'; W = 'Dell traffic shaper that can throttle game traffic.';                                                               F = 'Uninstall SmartByte from Settings > Apps.' }
)

$Hogs = @(
    @{ P = '^(qbittorrent|utorrent|bittorrent|deluge|transmission|tixati|vuze)'; N = 'Torrent client' }
    @{ P = '^steam$';                           N = 'Steam (downloads updates in the background)' }
    @{ P = '^EpicGamesLauncher$';               N = 'Epic Games Launcher' }
    @{ P = '^Battle\.net$';                     N = 'Battle.net' }
    @{ P = '^EADesktop$';                       N = 'EA app' }
    @{ P = '^(OneDrive|Dropbox|GoogleDriveFS)$'; N = 'Cloud sync (OneDrive / Dropbox / Google Drive)' }
    @{ P = '^obs(64|32)?$';                     N = 'OBS (streaming uses upload bandwidth)' }
)

# ----------------------------------------------------------------------------------------
# Output helpers
# ----------------------------------------------------------------------------------------
$script:Report   = New-Object System.Collections.Generic.List[string]
$script:Findings = New-Object System.Collections.Generic.List[object]

function Out-Line {
    param([string]$Text = '', [string]$Color = 'Gray')
    Write-Host $Text -ForegroundColor $Color
    $script:Report.Add($Text)
}

function Out-Section {
    param([string]$Title)
    Out-Line ''
    Out-Line ('=== ' + $Title + ' ' + ('=' * [Math]::Max(3, 70 - $Title.Length))) 'Cyan'
}

function Format-Wrap {
    param([string]$Text, [int]$Width = 88)
    $lines = New-Object System.Collections.Generic.List[string]
    $cur = ''
    foreach ($word in ($Text -split '\s+')) {
        if (-not $word) { continue }
        if ($cur.Length -and ($cur.Length + 1 + $word.Length) -gt $Width) { $lines.Add($cur); $cur = $word }
        elseif ($cur.Length) { $cur += ' ' + $word }
        else { $cur = $word }
    }
    if ($cur.Length) { $lines.Add($cur) }
    return , $lines
}

function Add-Finding {
    param(
        [ValidateSet('PROBLEM', 'WARNING', 'INFO')][string]$Severity,
        [string]$Title,
        [string]$Detail,
        [string]$Fix
    )
    $script:Findings.Add([pscustomobject]@{ Severity = $Severity; Title = $Title; Detail = $Detail; Fix = $Fix })
}

# ----------------------------------------------------------------------------------------
# Network helpers
# ----------------------------------------------------------------------------------------
function Get-Ipv4Bytes {
    param([string]$Ip)
    $addr = $null
    if ([System.Net.IPAddress]::TryParse($Ip, [ref]$addr) -and
        $addr.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork) {
        return , $addr.GetAddressBytes()
    }
    return $null
}

function Test-PrivateIp {
    # RFC1918 + link-local: addresses that live inside a home/ISP network, not on the public internet
    param([string]$Ip)
    $b = Get-Ipv4Bytes $Ip
    if ($null -eq $b) { return $false }
    return ($b[0] -eq 10) -or
           ($b[0] -eq 172 -and $b[1] -ge 16 -and $b[1] -le 31) -or
           ($b[0] -eq 192 -and $b[1] -eq 168) -or
           ($b[0] -eq 169 -and $b[1] -eq 254)
}

$script:Pingers = @{}
function Invoke-PingRound {
    # Pings every IP at the same time; returns an int[] of round-trip ms (-1 = lost).
    param([string[]]$Ips, [int]$TimeoutMs = 1000)
    $tasks = New-Object object[] $Ips.Count
    for ($i = 0; $i -lt $Ips.Count; $i++) {
        $ip = $Ips[$i]
        if (-not $script:Pingers.ContainsKey($ip)) { $script:Pingers[$ip] = New-Object System.Net.NetworkInformation.Ping }
        try { $tasks[$i] = $script:Pingers[$ip].SendPingAsync($ip, $TimeoutMs) }
        catch {
            # previous ping still in flight: replace the pinger and count this one as lost
            $script:Pingers[$ip] = New-Object System.Net.NetworkInformation.Ping
            $tasks[$i] = $null
        }
    }
    $valid = [System.Threading.Tasks.Task[]]@($tasks | Where-Object { $null -ne $_ })
    if ($valid.Count -gt 0) {
        try { [void][System.Threading.Tasks.Task]::WaitAll($valid, $TimeoutMs + 500) } catch { }
    }
    $rtts = New-Object int[] $Ips.Count
    for ($i = 0; $i -lt $Ips.Count; $i++) {
        $t = $tasks[$i]
        $rtts[$i] = -1
        if ($null -ne $t -and $t.Status -eq 'RanToCompletion' -and $t.Result.Status -eq 'Success') {
            $rtts[$i] = [int]$t.Result.RoundtripTime
        }
    }
    return , $rtts
}

function Get-NicBytes {
    param([string]$Name)
    try {
        $s = Get-NetAdapterStatistics -Name $Name -ErrorAction Stop
        return @([double]$s.ReceivedBytes, [double]$s.SentBytes)
    } catch { return $null }
}

function Get-WifiInfo {
    $raw = @(netsh wlan show interfaces 2>$null)
    if ($raw.Count -eq 0) { return $null }
    if (($raw -join "`n") -match 'location permission|location services') {
        return [pscustomobject]@{ Blocked = $true }
    }
    $kv = @{}
    foreach ($line in $raw) {
        if ($line -match '^\s{2,}(\S[^:]*?)\s*:\s(.+)$') {
            $k = $matches[1].Trim()
            if (-not $kv.ContainsKey($k)) { $kv[$k] = $matches[2].Trim() }
        }
    }
    if ($kv.Count -eq 0) { return $null }
    $signal = $null;  if ($kv['Signal']  -match '(\d+)') { $signal  = [int]$matches[1] }
    $channel = $null; if ($kv['Channel'] -match '(\d+)') { $channel = [int]$matches[1] }
    $band = $kv['Band']
    if (-not $band -and $channel) { if ($channel -le 14) { $band = '2.4 GHz' } else { $band = '5 GHz' } }
    $bssid = $kv['AP BSSID']; if (-not $bssid) { $bssid = $kv['BSSID'] }
    [pscustomobject]@{
        Blocked = $false; Ssid = $kv['SSID']; Bssid = $bssid; Signal = $signal
        Channel = $channel; Band = $band; Radio = $kv['Radio type']
    }
}

function Get-RttStats {
    param([int[]]$Rtts)
    $n = $Rtts.Count
    $ok = @($Rtts | Where-Object { $_ -ge 0 } | Sort-Object)
    $o = [ordered]@{ Sent = $n; Lost = $n - $ok.Count; LossPct = 0.0; Median = $null; P95 = $null; Max = $null; Jitter = $null }
    if ($n -gt 0) { $o.LossPct = [Math]::Round(100.0 * $o.Lost / $n, 2) }
    if ($ok.Count -gt 0) {
        $o.Median = $ok[[int][Math]::Floor(($ok.Count - 1) / 2)]
        $o.P95    = $ok[[int][Math]::Floor(($ok.Count - 1) * 0.95)]
        $o.Max    = $ok[-1]
    }
    # jitter = mean change between consecutive successful replies (what games feel as "rubber-banding")
    $prev = $null; $sum = 0.0; $cnt = 0
    foreach ($r in $Rtts) {
        if ($r -ge 0) {
            if ($null -ne $prev) { $sum += [Math]::Abs($r - $prev); $cnt++ }
            $prev = $r
        }
    }
    if ($cnt -gt 0) { $o.Jitter = [Math]::Round($sum / $cnt, 1) }
    [pscustomobject]$o
}

function Invoke-LoadPhase {
    # Pings the given IPs every 250 ms while keeping 4 downloads or uploads running.
    param([ValidateSet('idle', 'download', 'upload')][string]$Mode, [int]$Seconds, [string[]]$Ips, [string]$NicName, [string]$UploadFile)
    $procs   = New-Object System.Collections.Generic.List[object]
    $samples = New-Object System.Collections.Generic.List[object]
    $starts  = 0
    $maxStarts = 8; if ($Mode -eq 'upload') { $maxStarts = 16 }   # caps data use on very fast lines
    $before = Get-NicBytes $NicName
    $sw = [Diagnostics.Stopwatch]::StartNew()
    try {
        do {
            if ($Mode -ne 'idle') {
                for ($i = $procs.Count - 1; $i -ge 0; $i--) { if ($procs[$i].HasExited) { $procs.RemoveAt($i) } }
                $leftMs = $Seconds * 1000 - $sw.ElapsedMilliseconds
                while ($procs.Count -lt 4 -and $starts -lt $maxStarts -and $leftMs -gt 1500) {
                    $maxTime = [Math]::Max(2, [int][Math]::Ceiling($leftMs / 1000.0))
                    if ($Mode -eq 'download') {
                        $curlArgs = "-s -o NUL --max-time $maxTime `"https://speed.cloudflare.com/__down?bytes=100000000`""
                    } else {
                        $curlArgs = "-s -o NUL --max-time $maxTime -X POST -H `"Content-Type: application/octet-stream`" --data-binary `"@$UploadFile`" `"https://speed.cloudflare.com/__up`""
                    }
                    try { $procs.Add((Start-Process -FilePath 'curl.exe' -ArgumentList $curlArgs -WindowStyle Hidden -PassThru)) } catch { }
                    $starts++
                }
            }
            $t0 = $sw.ElapsedMilliseconds
            $r = Invoke-PingRound -Ips $Ips -TimeoutMs 1000
            # ignore the first 2 s of a loaded phase while transfers ramp up
            if ($Mode -eq 'idle' -or $t0 -ge 2000) { $samples.Add($r) }
            $wait = 250 - ($sw.ElapsedMilliseconds - $t0)
            if ($wait -gt 0) { Start-Sleep -Milliseconds $wait }
        } while ($sw.ElapsedMilliseconds -lt $Seconds * 1000)
    } finally {
        foreach ($p in $procs) { try { if (-not $p.HasExited) { $p.Kill() } } catch { } }
    }
    $after = Get-NicBytes $NicName
    $mbps = $null
    if ($before -and $after) {
        $k = 0; if ($Mode -eq 'upload') { $k = 1 }
        $mbps = [Math]::Round(($after[$k] - $before[$k]) * 8 / 1e6 / ($sw.ElapsedMilliseconds / 1000.0), 1)
    }
    [pscustomobject]@{ Samples = $samples; Mbps = $mbps }
}

function Get-Column {
    param($Rows, [int]$Index)
    return , [int[]]@($Rows | ForEach-Object { $_[$Index] })
}

# ========================================================================================
Out-Line ''
Out-Line '  LagDoctor  -  finds where your lag / packet loss comes from' 'White'
Out-Line ('  ' + (Get-Date -Format 'yyyy-MM-dd HH:mm')) 'DarkGray'

# ----------------------------------------------------------------------------------------
Out-Section '1/5  Your connection'
# ----------------------------------------------------------------------------------------
$route = $null
try {
    $route = @(Find-NetRoute -RemoteIPAddress '1.1.1.1' -ErrorAction Stop) |
        Where-Object { $_.CimClass.CimClassName -eq 'MSFT_NetRoute' } | Select-Object -First 1
} catch { }
if (-not $route) {
    $route = Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue |
        Sort-Object RouteMetric | Select-Object -First 1
}
if (-not $route) {
    Out-Line '  No route to the internet found. Is this PC connected?' 'Red'
    exit 1
}

$nic     = Get-NetAdapter -InterfaceIndex $route.InterfaceIndex -ErrorAction SilentlyContinue
$nicName = $nic.Name
$gateway = [string]$route.NextHop
if ($gateway -eq '0.0.0.0' -or -not $gateway) { $gateway = $null }

$isVpn  = [bool]($nic.InterfaceDescription -match $VpnPattern)
$isWifi = (-not $isVpn) -and (($nic.NdisPhysicalMedium -eq 9) -or ($nic.InterfaceDescription -match 'Wi-?Fi|Wireless|WLAN|802\.11'))
$connType = if ($isVpn) { 'VPN / virtual adapter' } elseif ($isWifi) { 'Wi-Fi' } else { 'Ethernet (cable)' }

Out-Line ('  Adapter    : {0}  ({1})' -f $nicName, $nic.InterfaceDescription)
Out-Line ('  Type       : {0}' -f $connType) $(if ($isWifi -or $isVpn) { 'Yellow' } else { 'Green' })
Out-Line ('  Link speed : {0}' -f $nic.LinkSpeed)
Out-Line ('  Driver     : {0} {1}  (dated {2})' -f $nic.DriverProvider, $nic.DriverVersion, $nic.DriverDate)

if ($isVpn) {
    Add-Finding PROBLEM 'All your internet traffic goes through a VPN' `
        ("Traffic is routed via '{0}'. VPNs add distance and can drop or delay the UDP packets games use." -f $nic.InterfaceDescription) `
        'Disconnect the VPN (or exclude VALORANT from it) and run this test again.'
}

$wifiStart = $null
if ($isWifi) {
    Add-Finding WARNING 'Playing on Wi-Fi' `
        'Wi-Fi is the most common cause of packet-loss bursts in online games. Walls, microwaves, neighbours'' networks and other devices cause short dropouts that a speed test never shows. A faster PC cannot fix this.' `
        'Use an Ethernet cable if at all possible. If the router is far away: powerline or MoCA adapters, or a mesh node with an Ethernet port next to the PC.'
    $wifiStart = Get-WifiInfo
    if ($wifiStart -and $wifiStart.Blocked) {
        Out-Line '  Wi-Fi info : hidden by Windows (turn on Settings > Privacy > Location to let this tool read signal strength)' 'DarkGray'
    } elseif ($wifiStart) {
        Out-Line ('  Wi-Fi      : "{0}", signal {1}%, {2}, channel {3}, {4}' -f $wifiStart.Ssid, $wifiStart.Signal, $wifiStart.Band, $wifiStart.Channel, $wifiStart.Radio)
        if ($null -ne $wifiStart.Signal) {
            if ($wifiStart.Signal -lt 50) {
                Add-Finding PROBLEM ("Weak Wi-Fi signal ({0}%)" -f $wifiStart.Signal) `
                    'Below ~50% signal, Wi-Fi retransmits constantly and drops packets in bursts.' `
                    'Move the PC or router, raise the router off the floor, make sure the Wi-Fi antennas on the back of the PC are attached and not behind the case - or use a cable.'
            } elseif ($wifiStart.Signal -lt 75) {
                Add-Finding WARNING ("Mediocre Wi-Fi signal ({0}%)" -f $wifiStart.Signal) `
                    'Usable for browsing, but marginal for competitive games - small interference pushes it into packet loss.' `
                    'Get closer to the router, or check that the PC''s Wi-Fi antennas are attached and positioned upright.'
            }
        }
        if ($wifiStart.Band -match '2\.4') {
            Add-Finding WARNING 'Connected on 2.4 GHz Wi-Fi' `
                '2.4 GHz is shared with neighbours, Bluetooth and microwaves and is far more crowded than 5 GHz.' `
                'Connect to the router''s 5 GHz network (often the name ending in "5G"), or split the bands in the router settings.'
        }
    }
}

if (-not $isWifi -and -not $isVpn) {
    if ($nic.Speed -gt 0 -and $nic.Speed -lt 1000000000) {
        Add-Finding WARNING ("Ethernet link is only {0}" -f $nic.LinkSpeed) `
            'A gigabit port that connects at 100 Mbps almost always means a damaged or cheap cable (only 4 of its 8 wires working) or a bad port.' `
            'Try a different Cat5e/Cat6 cable and a different port on the router.'
    }
    if ($nic.FullDuplex -eq $false) {
        Add-Finding PROBLEM 'Ethernet link is running in half duplex' `
            'Half duplex causes collisions and packet loss. It is almost always a bad cable or a forced speed setting.' `
            'Replace the cable. In Device Manager > Network adapters > (your adapter) > Advanced, set "Speed & Duplex" to Auto Negotiation.'
    }
    $adv = @(Get-NetAdapterAdvancedProperty -Name $nicName -ErrorAction SilentlyContinue)
    $eee = @($adv | Where-Object {
        $_.DisplayName -match 'Energy.?Efficient|Green Ethernet|EEE|Power Saving|Gigabit Lite|Power Down|Ultra Low Power' -and
        $_.DisplayValue -match '^(On|Enabled?)$' })
    if ($eee.Count) {
        $names = ($eee | ForEach-Object { '"' + $_.DisplayName + '"' }) -join ', '
        Add-Finding WARNING 'Ethernet power-saving features are on' `
            ("{0} enabled. These let the network card nap between packets and are a known cause of micro-dropouts, especially on Intel I225/I226 and Realtek 2.5G cards." -f $names) `
            ("Device Manager > Network adapters > {0} > Advanced tab > set each of {1} to Disabled/Off." -f $nic.InterfaceDescription, $names)
    }
    if ($nic.InterfaceDescription -match 'I225-V') {
        Add-Finding WARNING 'Intel I225-V network chip' `
            'Early revisions of the I225-V had a hardware bug that causes random packet loss and disconnects.' `
            'Install the newest Intel driver and the motherboard vendor''s LAN firmware/NVM update. If it persists, set "Speed & Duplex" to 1.0 Gbps Full Duplex.'
    }
    if ($nic.InterfaceDescription -match 'Realtek.*2\.5G|RTL8125') {
        Add-Finding INFO 'Realtek 2.5G network chip' `
            'These work fine with current drivers but older Windows Update drivers have had packet-drop bugs.' `
            'Install the latest driver directly from Realtek''s website or the motherboard support page.'
    }
}

if ($nic.InterfaceDescription -match 'Killer') {
    Add-Finding WARNING 'Killer network adapter' `
        'Killer adapters ship with traffic-prioritisation software that frequently causes lag spikes.' `
        'Uninstall Killer Control Center / Intelligence Center and use the driver-only package.'
}

$dd = [datetime]::MinValue
if ($nic.DriverDate -and [datetime]::TryParse([string]$nic.DriverDate, [ref]$dd) -and $dd -lt (Get-Date).AddYears(-2)) {
    Add-Finding INFO 'Network driver is more than 2 years old' `
        ("Driver dated {0}." -f $dd.ToString('yyyy-MM-dd')) `
        'Download the latest driver from your motherboard (or Wi-Fi card) manufacturer''s support page.'
}

$statsStart = $null
try { $statsStart = Get-NetAdapterStatistics -Name $nicName -ErrorAction Stop } catch { }
if ($statsStart) {
    $pk = [double]$statsStart.ReceivedUnicastPackets + [double]$statsStart.ReceivedMulticastPackets + [double]$statsStart.ReceivedBroadcastPackets
    $rxErr = [double]$statsStart.ReceivedPacketErrors
    if ($pk -gt 10000 -and ($rxErr / $pk) -gt 0.0001) {
        Add-Finding WARNING ("Network card has logged {0:N0} receive errors" -f $rxErr) `
            'Receive errors are corrupted packets that arrived at the card - usually a bad cable, a bad router port, or a driver/firmware problem.' `
            'Swap the cable and router port first, then update the network driver.'
    }
}

$otherUp = @(Get-NetAdapter -Physical -ErrorAction SilentlyContinue | Where-Object { $_.Status -eq 'Up' -and $_.ifIndex -ne $nic.ifIndex })
if ($otherUp.Count) {
    Add-Finding INFO 'More than one network connection is active' `
        ("Also connected: {0}. Windows can switch between them mid-game." -f (($otherUp | ForEach-Object { $_.Name }) -join ', ')) `
        'If you use a cable, turn Wi-Fi off while gaming.'
}

$vpnUp = @(Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object { $_.Status -eq 'Up' -and $_.InterfaceDescription -match $VpnPattern -and $_.ifIndex -ne $nic.ifIndex })
if ($vpnUp.Count) {
    Add-Finding INFO 'VPN / virtual network adapters are active' `
        ("Connected: {0}. Not carrying your main traffic right now, but some VPN clients still hook into game traffic." -f (($vpnUp | ForEach-Object { $_.InterfaceDescription }) -join ', ')) `
        'Quit VPN apps (Hamachi, Radmin, ZeroTier, etc.) while gaming and re-test.'
}

# ----------------------------------------------------------------------------------------
Out-Section '2/5  Background software'
# ----------------------------------------------------------------------------------------
$procNames = @(Get-Process -ErrorAction SilentlyContinue | Select-Object -ExpandProperty ProcessName -Unique)
$svcNames  = @(Get-Service -ErrorAction SilentlyContinue | Where-Object { $_.Status -eq 'Running' } | Select-Object -ExpandProperty Name)
$found = 0
foreach ($i in $Interferers) {
    $hit = @(($procNames + $svcNames) | Where-Object { $_ -match $i.P })
    if ($hit.Count) {
        $found++
        Out-Line ('  ! {0} is running' -f $i.N) 'Red'
        Add-Finding PROBLEM ('{0} is running' -f $i.N) $i.W $i.F
    }
}
$hogHits = @()
foreach ($h in $Hogs) { if (@($procNames | Where-Object { $_ -match $h.P }).Count) { $hogHits += $h.N } }
if ($hogHits.Count) { Out-Line ('  Can use bandwidth in the background: {0}' -f ($hogHits -join ', ')) 'DarkGray' }
if ($found -eq 0) { Out-Line '  Nothing known to interfere with game traffic is running.' 'Green' }

# ----------------------------------------------------------------------------------------
Out-Section '3/5  Path out of your home'
# ----------------------------------------------------------------------------------------
Out-Line '  Tracing route (about 10 seconds)...' 'DarkGray'
$hops = New-Object System.Collections.Generic.List[object]
$trace = @(& tracert.exe -d -h 6 -w 700 1.1.1.1 2>$null)
foreach ($line in $trace) {
    if ($line -match '^\s*(\d+)\s.*?(\d{1,3}(?:\.\d{1,3}){3})\s*$') {
        $hops.Add([pscustomobject]@{ Hop = [int]$matches[1]; Ip = $matches[2] })
    }
}
if (-not $gateway -and $hops.Count) { $gateway = $hops[0].Ip }

$modemIp = $null; $ispIp = $null
foreach ($h in $hops) {
    if ($h.Ip -eq $gateway -or $h.Ip -eq '1.1.1.1') { continue }
    if (Test-PrivateIp $h.Ip) { if (-not $modemIp -and -not $ispIp) { $modemIp = $h.Ip } }
    elseif (-not $ispIp) { $ispIp = $h.Ip }
}

$cands = @()
if ($gateway) { $cands += [pscustomobject]@{ Key = 'router'; Label = 'Your router';           Short = 'Router'; Ip = $gateway } }
if ($modemIp) { $cands += [pscustomobject]@{ Key = 'modem';  Label = 'Modem / ISP box';       Short = 'Modem';  Ip = $modemIp } }
if ($ispIp)   { $cands += [pscustomobject]@{ Key = 'isp';    Label = 'ISP network';           Short = 'ISP';    Ip = $ispIp } }
$cands += [pscustomobject]@{ Key = 'cf'; Label = 'Internet (Cloudflare)'; Short = 'Cloudflare'; Ip = '1.1.1.1' }
$cands += [pscustomobject]@{ Key = 'gg'; Label = 'Internet (Google)';     Short = 'Google';     Ip = '8.8.8.8' }

# Drop hops that simply ignore ping, so they aren't mistaken for packet loss
$answered = @{}
for ($k = 0; $k -lt 4; $k++) {
    $r = Invoke-PingRound -Ips @($cands | ForEach-Object { $_.Ip }) -TimeoutMs 800
    for ($i = 0; $i -lt $cands.Count; $i++) { if ($r[$i] -ge 0) { $answered[$cands[$i].Ip] = $true } }
}
$Targets = @($cands | Where-Object { $answered.ContainsKey($_.Ip) -or $_.Key -in @('cf', 'gg') })
$idx = @{}
for ($i = 0; $i -lt $Targets.Count; $i++) { $idx[$Targets[$i].Key] = $i }

Out-Line ('  This PC -> ' + (($Targets | Where-Object { $_.Key -notin @('cf', 'gg') } | ForEach-Object { '{0} ({1})' -f $_.Label, $_.Ip }) + @('Internet') -join ' -> '))
if ($gateway -and -not $idx.ContainsKey('router')) {
    Out-Line '  Note: your router ignores ping, so Wi-Fi/cable problems can''t be separated from modem problems.' 'DarkGray'
}

# ----------------------------------------------------------------------------------------
Out-Section '4/5  Busy-line test (bufferbloat)'
# ----------------------------------------------------------------------------------------
$bloat = $null
if ($NoLoadTest) {
    Out-Line '  Skipped (-NoLoadTest).' 'DarkGray'
} elseif (-not (Get-Command curl.exe -ErrorAction SilentlyContinue)) {
    Out-Line '  Skipped - curl.exe not found (needs Windows 10 1803 or newer).' 'DarkGray'
} else {
    Out-Line ('  Checks how much your ping rises while the line is busy. Takes ~{0} s and' -f (8 + 2 * $LoadSeconds))
    Out-Line '  downloads/uploads test data from Cloudflare. Don''t start the game yet.' 'Yellow'
    $loadTargets = @($Targets | Where-Object { $_.Key -in @('router', 'cf') })
    $loadIps = @($loadTargets | ForEach-Object { $_.Ip })
    $li = @{}; for ($i = 0; $i -lt $loadTargets.Count; $i++) { $li[$loadTargets[$i].Key] = $i }
    $upFile = Join-Path $env:TEMP 'lagdoctor-upload.bin'
    try {
        [IO.File]::WriteAllBytes($upFile, (New-Object byte[] (25MB)))
        Write-Host '  measuring idle ping...' -ForegroundColor DarkGray
        $pIdle = Invoke-LoadPhase -Mode idle -Seconds 8 -Ips $loadIps -NicName $nicName
        Write-Host '  measuring while downloading...' -ForegroundColor DarkGray
        $pDown = Invoke-LoadPhase -Mode download -Seconds $LoadSeconds -Ips $loadIps -NicName $nicName
        Write-Host '  measuring while uploading...' -ForegroundColor DarkGray
        $pUp   = Invoke-LoadPhase -Mode upload -Seconds $LoadSeconds -Ips $loadIps -NicName $nicName -UploadFile $upFile
    } finally {
        Remove-Item -LiteralPath $upFile -Force -ErrorAction SilentlyContinue
    }

    $c = $li['cf']
    $sIdle = Get-RttStats (Get-Column $pIdle.Samples $c)
    $sDown = Get-RttStats (Get-Column $pDown.Samples $c)
    $sUp   = Get-RttStats (Get-Column $pUp.Samples $c)

    if ($null -ne $sIdle.Median) {
        $dDelta = if ($null -ne $sDown.Median) { $sDown.Median - $sIdle.Median } else { 999 }
        $uDelta = if ($null -ne $sUp.Median)   { $sUp.Median   - $sIdle.Median } else { 999 }
        $worst = [Math]::Max($dDelta, $uDelta)
        $bloat = [pscustomobject]@{ Idle = $sIdle.Median; Down = $dDelta; Up = $uDelta; Worst = $worst; DownMbps = $pDown.Mbps; UpMbps = $pUp.Mbps }

        Out-Line ('  Idle ping          : {0} ms' -f $sIdle.Median)
        Out-Line ('  While downloading  : {0} ms  (+{1} ms)   ~{2} Mbps   loss {3}%' -f $sDown.Median, $dDelta, $pDown.Mbps, $sDown.LossPct)
        Out-Line ('  While uploading    : {0} ms  (+{1} ms)   ~{2} Mbps   loss {3}%' -f $sUp.Median, $uDelta, $pUp.Mbps, $sUp.LossPct)

        $grade = if ($worst -lt 30) { 'GOOD' } elseif ($worst -lt 100) { 'SO-SO' } else { 'BAD' }
        $gc    = if ($worst -lt 30) { 'Green' } elseif ($worst -lt 100) { 'Yellow' } else { 'Red' }
        Out-Line ('  Bufferbloat        : {0}' -f $grade) $gc

        $which = if ($uDelta -gt $dDelta) { 'uploads' } else { 'downloads' }
        $bloatFix = 'Turn on SQM / "Smart Queue" / "Adaptive QoS" / bandwidth control in your router and set it to ~85-90% of your real speeds. If the router has no such option, a router that supports SQM (cake/fq_codel, e.g. OpenWrt) fixes this for good. Short term: pause downloads, cloud sync and 4K streams on the network while you play.'
        if ($worst -ge 100) {
            Add-Finding PROBLEM ("Bufferbloat: ping rises by {0} ms when the line is busy" -f $worst) `
                ("Whenever anything on your network {0} (a Steam update, someone streaming, a phone backing up photos, OBS), game packets get stuck in a queue behind it. In Valorant that shows up as lag spikes and packet loss, worst on the {1} side." -f $which, $(if ($which -eq 'uploads') { 'outgoing' } else { 'incoming' })) `
                $bloatFix
        } elseif ($worst -ge 30) {
            Add-Finding WARNING ("Moderate bufferbloat: ping rises by {0} ms when the line is busy" -f $worst) `
                'Other traffic on your network adds noticeable delay to game packets.' $bloatFix
        }
        if ($sDown.LossPct -ge 2 -or $sUp.LossPct -ge 2) {
            Add-Finding WARNING 'Packets drop when the line is busy' `
                ('Loss while downloading {0}%, while uploading {1}%. Your router or line can''t keep up with full load.' -f $sDown.LossPct, $sUp.LossPct) `
                'Same fix as bufferbloat: SQM/QoS on the router, and avoid saturating the line while playing.'
        }
        if ($isWifi -and $li.ContainsKey('router')) {
            $rIdle = Get-RttStats (Get-Column $pIdle.Samples $li['router'])
            $rDown = Get-RttStats (Get-Column $pDown.Samples $li['router'])
            if ($null -ne $rIdle.Median -and $null -ne $rDown.Median -and ($rDown.Median - $rIdle.Median) -ge 30) {
                Add-Finding WARNING 'Your Wi-Fi link itself chokes under load' `
                    ('Ping to the router went from {0} ms to {1} ms while downloading - the delay is on the Wi-Fi hop, not the ISP.' -f $rIdle.Median, $rDown.Median) `
                    'Use a cable, or move to 5 GHz / closer to the router.'
            }
        }
    } else {
        Out-Line '  Could not measure (no replies from the internet during the test).' 'Red'
    }
}

# ----------------------------------------------------------------------------------------
Out-Section ('5/5  Live monitoring ({0} min)' -f $Minutes)
# ----------------------------------------------------------------------------------------
Out-Line '  >> START VALORANT NOW and play normally (deathmatch / unrated is perfect).' 'Yellow'
Out-Line '  >> Leave this window open. Press Q in this window to stop early.' 'Yellow'
Out-Line '  Tip: in Valorant set Settings > Video > Stats > "Network Packet Loss" to Text and Graph,' 'DarkGray'
Out-Line '       so you can compare what the game shows with what this tool sees.' 'DarkGray'
Out-Line ''

$ips     = @($Targets | ForEach-Object { $_.Ip })
$mon     = New-Object System.Collections.Generic.List[object]
$events  = New-Object System.Collections.Generic.List[string]
$lostCnt = New-Object int[] $ips.Count
$durMs   = [int]($Minutes * 60000)
$total   = [TimeSpan]::FromMilliseconds($durMs)
$cfI = $idx['cf']; $ggI = $idx['gg']; $rI = $idx['router']
$lastBytes = Get-NicBytes $nicName; $lastBytesT = 0L
$rx = 0.0; $tx = 0.0; $sig = $null; $bssid = $null; $val = $false
$tick = 0
$width = 119; try { $width = [Console]::WindowWidth - 1 } catch { }

$sw = [Diagnostics.Stopwatch]::StartNew()
while ($sw.ElapsedMilliseconds -lt $durMs) {
    $t0 = $sw.ElapsedMilliseconds
    $r = Invoke-PingRound -Ips $ips -TimeoutMs 1000

    if ($tick % 2 -eq 0) {
        $b = Get-NicBytes $nicName
        $now = $sw.ElapsedMilliseconds
        if ($b -and $lastBytes -and $now -gt $lastBytesT) {
            $dt = ($now - $lastBytesT) / 1000.0
            $rx = ($b[0] - $lastBytes[0]) * 8 / 1e6 / $dt
            $tx = ($b[1] - $lastBytes[1]) * 8 / 1e6 / $dt
        }
        $lastBytes = $b; $lastBytesT = $now
    }
    if ($isWifi -and $tick % 5 -eq 0) {
        $w = Get-WifiInfo
        if ($w -and -not $w.Blocked) { $sig = $w.Signal; $bssid = $w.Bssid }
    }
    if ($tick % 10 -eq 0) { $val = [bool](Get-Process -Name 'VALORANT-Win64-Shipping' -ErrorAction SilentlyContinue) }

    $clock = (Get-Date).ToString('HH:mm:ss')
    $mon.Add([pscustomobject]@{
        Time = $clock; T = [Math]::Round($t0 / 1000.0, 1); Rtts = $r
        RxMbps = [Math]::Round($rx, 2); TxMbps = [Math]::Round($tx, 2)
        Signal = $sig; Bssid = $bssid; Valorant = $val
    })
    for ($i = 0; $i -lt $ips.Count; $i++) { if ($r[$i] -lt 0) { $lostCnt[$i]++ } }

    # print a permanent line for every internet-loss moment, so it can be matched to in-game lag
    if ($r[$cfI] -lt 0 -or $r[$ggI] -lt 0) {
        $where = @(for ($i = 0; $i -lt $ips.Count; $i++) { if ($r[$i] -lt 0) { $Targets[$i].Short } })
        $ev = '  [{0}] packet lost to: {1}' -f $clock, ($where -join ', ')
        $events.Add($ev)
        Write-Host ("`r" + $ev.PadRight($width)) -ForegroundColor Red
    }

    $el = [TimeSpan]::FromMilliseconds($sw.ElapsedMilliseconds)
    $parts = foreach ($i in 0..($ips.Count - 1)) {
        $rt = if ($r[$i] -ge 0) { '{0}ms' -f $r[$i] } else { 'LOST' }
        '{0} {1} ({2:N1}%)' -f $Targets[$i].Short, $rt, (100.0 * $lostCnt[$i] / ($tick + 1))
    }
    $status = '  {0:mm\:ss}/{1:mm\:ss}  {2}{3}' -f $el, $total, ($parts -join ' | '), $(if ($val) { '  [Valorant running]' } else { '' })
    if ($status.Length -gt $width) { $status = $status.Substring(0, $width) }
    Write-Host ("`r" + $status.PadRight($width)) -NoNewline

    $tick++
    $stop = $false
    try { if ([Console]::KeyAvailable) { $key = [Console]::ReadKey($true); if ($key.Key -eq [ConsoleKey]::Q) { $stop = $true } } } catch { }
    if ($stop) { break }
    $wait = 1000 - ($sw.ElapsedMilliseconds - $t0)
    if ($wait -gt 0) { Start-Sleep -Milliseconds $wait }
}
Write-Host ''
Out-Line ('  Monitored for {0:N1} min, {1} samples per target.' -f ($sw.ElapsedMilliseconds / 60000.0), $mon.Count)
if ($events.Count) {
    Out-Line ('  Moments with internet packet loss ({0}):' -f $events.Count)
    foreach ($e in ($events | Select-Object -First 40)) { Out-Line $e 'DarkGray' }
    if ($events.Count -gt 40) { Out-Line ('  ...and {0} more (see CSV)' -f ($events.Count - 40)) 'DarkGray' }
}

# ========================================================================================
Out-Section 'Results'
# ========================================================================================
$n = $mon.Count
$st = @{}
Out-Line ('  {0,-24}{1,-17}{2,8}{3,10}{4,8}{5,8}{6,9}' -f 'Link', 'IP', 'Loss', 'Ping', 'P95', 'Max', 'Jitter')
foreach ($t in $Targets) {
    $i = $idx[$t.Key]
    $s = Get-RttStats ([int[]]@($mon | ForEach-Object { $_.Rtts[$i] }))
    $st[$t.Key] = $s
    $lc = if ($s.LossPct -ge 1) { 'Red' } elseif ($s.LossPct -gt 0) { 'Yellow' } else { 'Green' }
    Out-Line ('  {0,-24}{1,-17}{2,7}%{3,7} ms{4,8}{5,8}{6,9}' -f $t.Label, $t.Ip, $s.LossPct, $s.Median, $s.P95, $s.Max, $s.Jitter) $lc
}

$netLoss = 0.0
if ($n -gt 0) { $netLoss = ($st['cf'].LossPct + $st['gg'].LossPct) / 2.0 }

# Where does the loss start? The first link whose loss already explains most of the internet loss.
$origin = $null
if ($n -ge 10 -and $netLoss -ge 0.5) {
    foreach ($k in @('router', 'modem', 'isp')) {
        if ($st.ContainsKey($k) -and $st[$k].LossPct -ge [Math]::Max(0.3, 0.5 * $netLoss)) { $origin = $k; break }
    }
    if (-not $origin) { $origin = 'beyond' }
}

# Dropouts (several seconds of total loss) and lag spikes
$run = 0; $longest = 0; $dropouts = 0
$cfMed = $st['cf'].Median
$rMed = $null; if ($null -ne $rI) { $rMed = $st['router'].Median }
$spikes = 0; $spikesTraffic = 0
# for each home/ISP hop: how many internet spikes also showed up on that hop
$hopKeys = @(@('router', 'modem', 'isp') | Where-Object { $idx.ContainsKey($_) })
$coSpike = @{}; foreach ($k in $hopKeys) { $coSpike[$k] = 0 }
$maxRx = 0.0; $maxTx = 0.0
$bssidChanges = 0; $prevB = $null; $minSig = $null
$valSecs = 0
foreach ($s in $mon) {
    $bothLost = ($s.Rtts[$cfI] -lt 0 -and $s.Rtts[$ggI] -lt 0)
    if ($bothLost) { $run++; if ($run -gt $longest) { $longest = $run } } else { if ($run -ge 3) { $dropouts++ }; $run = 0 }
    if ($null -ne $cfMed -and $s.Rtts[$cfI] -ge 0 -and $s.Rtts[$cfI] -gt $cfMed + 50) {
        $spikes++
        foreach ($k in $hopKeys) {
            $hv = $s.Rtts[$idx[$k]]; $hm = $st[$k].Median
            if ($null -ne $hm -and ($hv -lt 0 -or $hv -gt $hm + 30)) { $coSpike[$k]++ }
        }
        if ($s.RxMbps -gt 5 -or $s.TxMbps -gt 2) { $spikesTraffic++ }
    }
    if ($s.Valorant) { $valSecs++; if ($s.RxMbps -gt $maxRx) { $maxRx = $s.RxMbps }; if ($s.TxMbps -gt $maxTx) { $maxTx = $s.TxMbps } }
    if ($s.Bssid) { if ($prevB -and $s.Bssid -ne $prevB) { $bssidChanges++ }; $prevB = $s.Bssid }
    if ($null -ne $s.Signal -and ($null -eq $minSig -or $s.Signal -lt $minSig)) { $minSig = $s.Signal }
}
if ($run -ge 3) { $dropouts++ }
$spikePct = 0.0; if ($n -gt 0) { $spikePct = 100.0 * $spikes / $n }
# where do the spikes start? first hop that already shows most of them
$spikeOrigin = $null
if ($spikes -gt 0) {
    foreach ($k in $hopKeys) { if ($coSpike[$k] / $spikes -ge 0.5) { $spikeOrigin = $k; break } }
    if (-not $spikeOrigin) { $spikeOrigin = 'beyond' }
}

if ($dropouts -gt 0) {
    Add-Finding PROBLEM ("{0} full dropout(s) - up to {1} s with no connection at all" -f $dropouts, $longest) `
        'Several seconds of 100% loss is a disconnect, not congestion: Wi-Fi reconnecting, the network card resetting, or the modem losing its line.' `
        $(if ($isWifi) { 'Use a cable. If it still happens on a cable, check the modem''s lights/logs during a dropout.' } else { 'Check Event Viewer > Windows Logs > System for network adapter "link down" events at those times; swap cable/port; disable Energy-Efficient Ethernet.' })
}
if ($isWifi -and $bssidChanges -gt 0) {
    Add-Finding PROBLEM ("Wi-Fi switched access points {0} time(s) during the test" -f $bssidChanges) `
        'With a mesh system or extender, the PC hops between access points. Every hop is a short dropout - in game, a burst of packet loss.' `
        'Use a cable to the nearest mesh node, or lock the PC to one access point (set "Roaming Aggressiveness" to Lowest in the Wi-Fi adapter''s Advanced settings).'
}
if ($isWifi -and $null -ne $minSig -and $minSig -lt 50 -and ($null -eq $wifiStart -or $wifiStart.Blocked -or $wifiStart.Signal -ge 50)) {
    Add-Finding WARNING ("Wi-Fi signal dropped to {0}% during the test" -f $minSig) 'Signal fluctuates during play - each dip is a chance for packet loss.' 'Use a cable, or reposition the router / PC antennas.'
}
if ($valSecs -gt 0 -and ($maxRx -gt 20 -or $maxTx -gt 5)) {
    $hogList = if ($hogHits.Count) { ' Running apps that may be responsible: ' + ($hogHits -join ', ') + '.' } else { '' }
    Add-Finding WARNING ("This PC was transferring data while you played (up to {0:N0} Mbps down / {1:N1} Mbps up)" -f $maxRx, $maxTx) `
        ("Valorant itself only uses well under 1 Mbps, so something else on this PC was downloading or uploading.{0}" -f $hogList) `
        'In Steam: Settings > Downloads > untick "Allow downloads during gameplay". Pause cloud sync and close launchers/torrents while playing.'
}
if ($null -ne $st['cf'].Jitter -and $st['cf'].Jitter -ge 15) {
    Add-Finding WARNING ("High jitter ({0} ms)" -f $st['cf'].Jitter) `
        'Ping keeps jumping around. Valorant feels this as rubber-banding and shots not registering.' `
        'Usually Wi-Fi or bufferbloat - see the other findings. In Valorant, Settings > General > Network Buffering = Moderate can smooth it out.'
}
if ($n -ge 10 -and $statsStart) {
    try {
        $statsEnd = Get-NetAdapterStatistics -Name $nicName -ErrorAction Stop
        $newErr = ([double]$statsEnd.ReceivedPacketErrors - [double]$statsStart.ReceivedPacketErrors) + ([double]$statsEnd.OutboundPacketErrors - [double]$statsStart.OutboundPacketErrors)
        if ($newErr -gt 0) {
            Add-Finding PROBLEM ("Network card logged {0:N0} new errors during the test" -f $newErr) `
                'Packets were arriving corrupted at this PC''s network card while you played.' `
                'Replace the cable, use another router port, update the network driver (from the manufacturer, not Windows Update).'
        }
    } catch { }
}

# ----------------------------------------------------------------------------------------
# Verdict
# ----------------------------------------------------------------------------------------
$headline = ''; $explain = ''; $fixes = @()
$lossTxt = 'Internet loss {0:N1}%' -f $netLoss
switch ($origin) {
    'router' {
        if ($isWifi) {
            $headline = 'The packet loss starts on your Wi-Fi - between this PC and the router.'
            $explain  = ('Router {0}% vs internet {1:N1}%: packets are already being lost on the very first hop, so the ISP and Riot''s servers are not the cause, and no amount of new PC hardware will fix it.' -f $st['router'].LossPct, $netLoss)
            $fixes = @('Plug in an Ethernet cable (or use powerline/MoCA adapters if the router is far).',
                       'If Wi-Fi is the only option: use 5 GHz, get closer to the router, attach/position the PC''s Wi-Fi antennas, and update the Wi-Fi driver.')
        } else {
            $headline = 'The packet loss starts between this PC and the router - cable, router port, or network card.'
            $explain  = ('Router {0}% vs internet {1:N1}%: packets are already lost on the first hop, so the ISP and Riot are not the cause.' -f $st['router'].LossPct, $netLoss)
            $fixes = @('Swap the Ethernet cable for a known-good Cat5e/Cat6 one and try a different port on the router.',
                       'Disable Energy-Efficient Ethernet / Green Ethernet on the network card and update its driver from the manufacturer.',
                       'Reboot the router. If a laptop on the same cable also loses packets, the router is the problem.')
        }
    }
    'modem' {
        $headline = 'The packet loss starts right after your router - at the modem / ISP box or the cable between them.'
        $explain  = ('Router {0}% loss, but {1} already {2}% - the home part of the network is fine up to the router.' -f $st['router'].LossPct, $Targets[$idx['modem']].Label, $st['modem'].LossPct)
        $fixes = @('Power-cycle the modem and router (unplug both for 30 s).',
                   'Replace the cable between router and modem.',
                   'If it continues, call your ISP and send them this report - the loss is on their equipment or line.')
    }
    'isp' {
        $headline = 'The packet loss starts at your ISP - the first hop outside your home.'
        $explain  = ('Your router is clean ({0}% loss) but the first ISP hop already shows {1}% loss. This is the ISP''s line or equipment.' -f $(if ($st.ContainsKey('router')) { $st['router'].LossPct } else { '?' }), $st['isp'].LossPct)
        $fixes = @('Power-cycle the modem. Check the fibre/coax/phone cable into the modem for kinks or loose connectors.',
                   'Call your ISP and send them this report: it shows exactly which hop is losing packets.',
                   'Run this test at different times of day - if it is worst in the evening, the ISP''s network is congested.')
    }
    'beyond' {
        $headline = 'Your home network is clean - the packet loss happens further out, in the ISP''s network or beyond.'
        $explain  = ('Router and first ISP hop show little or no loss, but the internet shows {0:N1}%. Nothing on this PC causes this.' -f $netLoss)
        $fixes = @('Report it to your ISP with this file attached - it proves the loss is outside your home.',
                   'Test at different times of day; evening-only loss means ISP congestion.')
    }
    default {
        $bad = $bloat -and $bloat.Worst -ge 100
        if ($bad) {
            $headline = 'No steady packet loss - but your connection lags badly whenever it''s busy (bufferbloat).'
            $explain  = ('Ping jumps by {0} ms when anything else downloads or uploads. In game, that shows up as lag spikes and packet loss whenever another device or app uses the internet.' -f $bloat.Worst)
            $fixes = @('Enable SQM / Smart Queue / Adaptive QoS on the router (set to ~85-90% of your speeds).',
                       'Pause downloads, cloud backups and streams on the network while playing.')
        } elseif ($spikePct -ge 2 -and $spikes -ge 3) {
            $trafficNote = if ($spikesTraffic -ge $spikes / 2) { ' Most spikes happened while this PC itself was downloading/uploading.' } else { '' }
            switch ($spikeOrigin) {
                'router' {
                    $headline = ('No packet loss, but frequent lag spikes that start between this PC and the router ({0}).' -f $(if ($isWifi) { 'Wi-Fi' } else { 'cable / router' }))
                    $explain  = ('{0} spikes of 50+ ms to the internet, and {1} of them were already visible on the router hop.{2}' -f $spikes, $coSpike['router'], $trafficNote)
                    $fixes = @($(if ($isWifi) { 'Use an Ethernet cable, or at least 5 GHz close to the router.' } else { 'Swap the cable and router port; reboot the router.' }))
                }
                'modem' {
                    $headline = 'No packet loss, but frequent lag spikes that start right after your router - at the modem / ISP box or the link to it.'
                    $explain  = ('{0} spikes of 50+ ms. Your router stayed calm, but {1} of them already appear at {2} ({3}). You have two routers in a row (double NAT); the spikes come from the second box or the cable between them, or from congestion on the line it feeds.{4}' -f $spikes, $coSpike['modem'], $Targets[$idx['modem']].Label, $Targets[$idx['modem']].Ip, $trafficNote)
                    $fixes = @('Find out what is using the internet when spikes happen - other devices on the ISP box''s Wi-Fi/ports bypass your own router''s QoS entirely.',
                               'Put the ISP box in bridge mode (or your router in access-point mode) so only one device routes and queues traffic, then enable SQM/QoS on it.',
                               'Power-cycle both boxes and replace the cable between them.')
                }
                'isp' {
                    $headline = 'No packet loss, but frequent lag spikes that start in your ISP''s network.'
                    $explain  = ('{0} spikes of 50+ ms; your home equipment stayed calm but the first ISP hop already shows {1} of them.{2}' -f $spikes, $coSpike['isp'], $trafficNote)
                    $fixes = @('Note the times and report them to your ISP with this file.',
                               'Test at different times of day - evening-only spikes mean ISP congestion.')
                }
                default {
                    $headline = 'No packet loss, but frequent lag spikes beyond your home network.'
                    $explain  = ('{0} spikes of 50+ ms to the internet while your home hops stayed calm.{1}' -f $spikes, $trafficNote)
                    $fixes = @('Check what else uses the internet while you play (other PCs, consoles, TVs, phones backing up).',
                               'Enable SQM / QoS on the router.')
                }
            }
        } else {
            $headline = 'Your connection was clean during this test.'
            if ($valSecs -ge 60) {
                $explain = ('Valorant was running for {0:N0} min and there was no meaningful loss to your router, ISP or the internet. If the game still showed packet loss during that time, the problem is on the route between your ISP and Riot''s servers - nothing on this PC or in your home.' -f ($valSecs / 60.0))
                $fixes = @('Watch the in-game graph: note whether the loss is incoming or outgoing and at what times.',
                           'Send this report and those times to your ISP and to Riot support - it rules out your home network.',
                           'As an experiment, a game-routing service (free trial) that takes a different path to Riot: if the loss disappears, that confirms a routing problem.')
            } else {
                $explain = 'But Valorant was not running for most of the monitoring, so the problem may simply not have happened yet.'
                $fixes = @('Run LagDoctor again and play a full match while it monitors, ideally at the time of day the lag usually happens.')
            }
        }
    }
}

if ($script:Findings.Count) {
    Out-Section 'Findings'
    $order  = @{ PROBLEM = 0; WARNING = 1; INFO = 2 }
    $colors = @{ PROBLEM = 'Red'; WARNING = 'Yellow'; INFO = 'Gray' }
    foreach ($f in ($script:Findings | Sort-Object { $order[$_.Severity] })) {
        Out-Line ''
        Out-Line ('  [{0}] {1}' -f $f.Severity, $f.Title) $colors[$f.Severity]
        foreach ($l in (Format-Wrap $f.Detail 86)) { Out-Line ('      ' + $l) }
        if ($f.Fix) {
            $first = $true
            foreach ($l in (Format-Wrap $f.Fix 81)) {
                if ($first) { Out-Line ('      Fix: ' + $l) 'White'; $first = $false } else { Out-Line ('           ' + $l) 'White' }
            }
        }
    }
}

Out-Section 'VERDICT'
foreach ($l in (Format-Wrap $headline 86)) { Out-Line ('  ' + $l) 'White' }
Out-Line ''
foreach ($l in (Format-Wrap $explain 86)) { Out-Line ('  ' + $l) }
if ($fixes.Count) {
    Out-Line ''
    Out-Line '  What to do, in order:' 'White'
    $num = 1
    foreach ($fx in $fixes) {
        $first = $true
        foreach ($l in (Format-Wrap $fx 82)) {
            if ($first) { Out-Line ('   {0}. {1}' -f $num, $l) 'Green'; $first = $false } else { Out-Line ('      ' + $l) 'Green' }
        }
        $num++
    }
}
$probs = @($script:Findings | Where-Object { $_.Severity -eq 'PROBLEM' })
if ($probs.Count) { Out-Line ''; Out-Line ('  Also fix the {0} PROBLEM item(s) listed above.' -f $probs.Count) 'Yellow' }

# ----------------------------------------------------------------------------------------
# Save
# ----------------------------------------------------------------------------------------
$reportPath = Join-Path $OutDir ('LagDoctor-Report-{0}.txt' -f $stamp)
$csvPath    = Join-Path $OutDir ('LagDoctor-Data-{0}.csv' -f $stamp)
try {
    $script:Report | Set-Content -LiteralPath $reportPath -Encoding UTF8
    $mon | ForEach-Object {
        $row = [ordered]@{ Time = $_.Time; Seconds = $_.T }
        for ($i = 0; $i -lt $Targets.Count; $i++) {
            $row[$Targets[$i].Short + '_ms'] = $(if ($_.Rtts[$i] -ge 0) { $_.Rtts[$i] } else { 'LOST' })
        }
        $row['Down_Mbps'] = $_.RxMbps; $row['Up_Mbps'] = $_.TxMbps
        $row['WiFi_Signal'] = $_.Signal; $row['Valorant'] = $_.Valorant
        [pscustomobject]$row
    } | Export-Csv -LiteralPath $csvPath -NoTypeInformation -Encoding UTF8
    Write-Host ''
    Write-Host ('  Report saved: {0}' -f $reportPath) -ForegroundColor Cyan
    Write-Host ('  Raw data    : {0}' -f $csvPath) -ForegroundColor Cyan
    Write-Host '  Send the report file to whoever is helping you.' -ForegroundColor Cyan
} catch {
    Write-Host ('  Could not save the report: {0}' -f $_.Exception.Message) -ForegroundColor Red
}
