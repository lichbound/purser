# Make the Purser or Bosun demo listener in WSL reachable from the Mac.
#
#   powershell -ExecutionPolicy Bypass -File .\forward.ps1 -ListenPort 8743 -TargetPort 8742
#   powershell -ExecutionPolicy Bypass -File .\forward.ps1 -ListenPort 8745 -TargetPort 8744
#
# Listens on this PC's port 8743 and passes each connection through to the
# gateway at localhost:8742 (WSL). It only moves bytes: TLS runs end to end
# between the Mac and the gateway, so this sees nothing readable.
# Windows Firewall will ask once: allow it on Private networks only.
# Ctrl-C stops it.

param([int]$ListenPort = 8743, [int]$TargetPort = 8742)

$listener = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Any, $ListenPort)
$listener.Start()
$ips = (Get-NetIPAddress -AddressFamily IPv4 -PrefixOrigin Dhcp, Manual -ErrorAction SilentlyContinue |
        Where-Object { $_.IPAddress -notlike '169.254.*' }).IPAddress -join ', '
Write-Host "Forwarding port $ListenPort -> localhost:$TargetPort. This PC: $ips"

$pipe = {
    param($client, $port)
    try {
        $upstream = [System.Net.Sockets.TcpClient]::new('127.0.0.1', $port)
        $a = $client.GetStream(); $b = $upstream.GetStream()
        $t1 = $a.CopyToAsync($b); $t2 = $b.CopyToAsync($a)
        [System.Threading.Tasks.Task]::WaitAny(@($t1, $t2)) | Out-Null
    } catch {
    } finally {
        if ($upstream) { $upstream.Close() }
        $client.Close()
    }
}

try {
    while ($true) {
        $client = $listener.AcceptTcpClient()
        Write-Host "Connection from $($client.Client.RemoteEndPoint)"
        $ps = [PowerShell]::Create().AddScript($pipe).AddArgument($client).AddArgument($TargetPort)
        $null = $ps.BeginInvoke()
    }
} finally {
    $listener.Stop()
}
