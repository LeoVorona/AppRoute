# Read-only diagnostic. Run before connecting Amnezia, with AppRoute stopped.
param([string]$Ethernet = 'Ethernet')
$server = (Read-Host 'Rocket.Chat server hostname only (no https:// or path)').Trim()
if ($server -notmatch '^[a-zA-Z0-9._-]+$') { throw 'Enter a hostname only' }
function Lookup-IPv4([string]$resolver) {
    $options = @{Name=$server; Type='A'; DnsOnly=$true; QuickTimeout=$true; ErrorAction='SilentlyContinue'}
    if ($resolver) { $options.Server=$resolver }
    Resolve-DnsName @options | Where-Object Type -eq A | Select-Object -ExpandProperty IPAddress -First 1
}
function Test-WorkHttps([string]$address) {
    $client = New-Object System.Net.Sockets.TcpClient
    try {
        $task = $client.ConnectAsync([string]$address,443)
        return ($task.Wait(4000) -and $client.Connected)
    } catch { return $false } finally { $client.Dispose() }
}
$baseline = Lookup-IPv4
if (!$baseline) { throw 'Baseline DNS failed. Check hostname and disconnect VPN first.' }
$dns = (Get-DnsClientServerAddress -InterfaceAlias $Ethernet -AddressFamily IPv4 -ErrorAction SilentlyContinue).ServerAddresses | Select-Object -First 1
foreach ($phase in 'Baseline','Amnezia','AppRoute') {
    if ($phase -eq 'Amnezia') { [void](Read-Host 'Connect Amnezia only, wait until connected, press Enter') }
    if ($phase -eq 'AppRoute') { [void](Read-Host 'Start AppRoute routing, wait 5 seconds, press Enter') }
    $current = Lookup-IPv4
    $nic = Find-NetRoute -RemoteIPAddress $baseline -ErrorAction SilentlyContinue | Select-Object -ExpandProperty InterfaceAlias -First 1
    $ethernetResult = 'Unavailable'
    if ($dns) { $ethernetResult = [bool](Lookup-IPv4 $dns) }
    [pscustomobject]@{
        Phase=$phase
        SystemDNS=[bool]$current
        SameAddress=($baseline -eq $current)
        EthernetDnsQuery=$ethernetResult
        WindowsRoute=$nic
        BaselineTCP443=(Test-WorkHttps $baseline)
    } | Format-List
}
