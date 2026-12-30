<#
Home capture for the NIDS "home" sensor (Windows).

Docker Desktop cannot sniff this PC's Wi-Fi/Ethernet, so this script captures with Npcap (dumpcap,
installed with Wireshark) into 30-second files and hands every finished file to the two engines:
  data\home-pcaps\incoming  dumpcap writes here
  data\home-pcaps\suricata  sensor-home (Suricata) reads and deletes
  data\home-pcaps\zeek      zeek-home (Zeek) reads and deletes
If the engines are stopped, at most -MaxQueued files wait per engine (oldest dropped), so the disk never fills.

Usage (normally started by tools\deploy.py start):
  powershell -ExecutionPolicy Bypass -File tools\home_capture.ps1 [-Interface <name or \Device\NPF_{GUID}>]
#>
param(
    [string]$Interface = "",
    [int]$Seconds = 30,
    [int]$MaxQueued = 240
)
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
$base = Join-Path $root "data\home-pcaps"
$incoming = Join-Path $base "incoming"
$out = @{ suricata = (Join-Path $base "suricata"); zeek = (Join-Path $base "zeek") }
$tmp = Join-Path $base ".tmp"
$logFile = Join-Path $base "capture.log"
foreach ($d in @($incoming, $out.suricata, $out.zeek, $tmp)) { New-Item -ItemType Directory -Force $d | Out-Null }

function Write-Log([string]$msg) {
    $line = "{0:yyyy-MM-dd HH:mm:ss} {1}" -f (Get-Date), $msg
    Add-Content -Path $logFile -Value $line -Encoding utf8
}

# one instance only
$mutex = New-Object System.Threading.Mutex($false, "Global\NIDS-home-capture")
if (-not $mutex.WaitOne(0)) { Write-Log "already running, exiting"; exit 0 }

$dumpcap = @("$env:ProgramFiles\Wireshark\dumpcap.exe", "${env:ProgramFiles(x86)}\Wireshark\dumpcap.exe") |
    Where-Object { Test-Path $_ } | Select-Object -First 1
if (-not $dumpcap) { Write-Log "dumpcap.exe not found: install Wireshark with Npcap"; exit 2 }

function Get-CaptureInterface {
    if ($Interface) {
        if ($Interface -like "\Device\*") { return $Interface }
        $a = Get-NetAdapter -Name $Interface -ErrorAction Stop
        return "\Device\NPF_$($a.InterfaceGuid)"
    }
    # the adapter that carries the default route (skips VPN tunnels such as Tailscale, which have none)
    $route = Get-NetRoute -DestinationPrefix "0.0.0.0/0" -ErrorAction SilentlyContinue |
        Sort-Object { $_.RouteMetric + (Get-NetIPInterface -InterfaceIndex $_.ifIndex -AddressFamily IPv4).InterfaceMetric } |
        Select-Object -First 1
    if (-not $route) { return $null }
    $a = Get-NetAdapter -InterfaceIndex $route.ifIndex
    return "\Device\NPF_$($a.InterfaceGuid)"
}

function Start-Dumpcap([string]$iface) {
    $dcArgs = @("-i", $iface, "-F", "pcap", "-q", "-b", "duration:$Seconds", "-w", (Join-Path $incoming "home.pcap"))
    $p = Start-Process -FilePath $dumpcap -ArgumentList $dcArgs -WindowStyle Hidden -PassThru `
        -RedirectStandardError (Join-Path $base "dumpcap.err")
    Write-Log "dumpcap started (pid $($p.Id)) on $iface, $Seconds s files"
    return $p
}

function Limit-Queue([string]$dir) {
    $files = @(Get-ChildItem $dir -Filter *.pcap | Sort-Object LastWriteTime)
    if ($files.Count -gt $MaxQueued) {
        $files | Select-Object -First ($files.Count - $MaxQueued) | Remove-Item -Force -ErrorAction SilentlyContinue
        Write-Log "queue $dir over $MaxQueued files: dropped the oldest (is the NIDS running?)"
    }
}

function Test-Finished([string]$path) {
    # dumpcap keeps the file it is writing open; a file we can open exclusively is complete
    try { $h = [System.IO.File]::Open($path, 'Open', 'ReadWrite', 'None'); $h.Close(); return $true }
    catch { return $false }
}

function Move-Finished([bool]$all) {
    $files = @(Get-ChildItem $incoming -Filter *.pcap | Sort-Object LastWriteTime)
    foreach ($f in $files) {
        if (-not (Test-Finished $f.FullName)) { continue }                       # still being written
        try {
            if ($f.Length -le 24) { Remove-Item $f.FullName -Force; continue }   # header only, no packets
            $z = Join-Path $tmp $f.Name
            Copy-Item $f.FullName $z -Force
            Move-Item $z (Join-Path $out.zeek $f.Name) -Force                    # rename: appears complete
            Move-Item $f.FullName (Join-Path $out.suricata $f.Name) -Force
        } catch {
            Write-Log "could not hand over $($f.Name): $($_.Exception.Message)"
        }
    }
    Limit-Queue $out.suricata
    Limit-Queue $out.zeek
}

$proc = $null
$iface = $null
Move-Finished $true          # files left by an earlier run are complete: hand them over first
try {
    while ($true) {
        $want = Get-CaptureInterface
        if (-not $want) {
            if ($proc -and -not $proc.HasExited) { Stop-Process -Id $proc.Id -Force; Write-Log "network down, capture paused" }
            $proc = $null; $iface = $null
            Start-Sleep 5; continue
        }
        if ($want -ne $iface -and $proc -and -not $proc.HasExited) {
            Write-Log "default network changed, restarting capture"
            Stop-Process -Id $proc.Id -Force; Start-Sleep 1; $proc = $null
        }
        if (-not $proc -or $proc.HasExited) {
            if ($proc) {
                $err = Get-Content (Join-Path $base "dumpcap.err") -Raw -ErrorAction SilentlyContinue
                Write-Log "dumpcap exited ($($proc.ExitCode)): $err"
                Move-Finished $true
                Start-Sleep 5
            }
            $iface = $want
            $proc = Start-Dumpcap $iface
        }
        Move-Finished $false
        Start-Sleep 2
    }
} finally {
    if ($proc -and -not $proc.HasExited) { Stop-Process -Id $proc.Id -Force }
    $mutex.ReleaseMutex()
}
