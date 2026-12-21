using System;
class IPv4Test {
    static void Main() {
        var p = new Preferences { Internet="Ethernet", Vpn="AmneziaVPN", Default="direct" };
        p.Apps[@"C:\Chrome\chrome.exe"]="vpn";
        foreach (bool g in new[]{false,true}) {
            p.UseGVisor=g;
            string config=Configuration.Build(p,false,"10.20.1.2");
            if (!config.Contains("10.20.1.2") || !config.Contains("hijack-dns") || !config.Contains("\"ip_cidr\""))
                throw new Exception("Missing Ethernet DNS or LAN route");
            if(config.Contains("::") || !config.Contains("172.30.251.1/30") ||
               !config.Contains(@"chrome\\.exe") || !config.Contains(g?"gvisor":"mixed"))
                throw new Exception("Invalid TUN configuration");
            int service = config.IndexOf("AmneziaVPN-service.exe", StringComparison.Ordinal);
            int apps = config.IndexOf("process_path_regex", StringComparison.Ordinal);
            if (service < 0 || apps <= service || !config.Substring(service, apps-service).Contains("\"outbound\":\"direct\""))
                throw new Exception("Missing direct Amnezia service rule before application rules");
            Console.WriteLine(config);
        }
        string browser=Configuration.Build(p,true);
        if(browser.Contains("app-tun")) throw new Exception("Unexpected TUN");
        Console.WriteLine(browser);
        string fallback = Configuration.Build(p);
        if (fallback.Contains("hijack-dns")) throw new Exception("Unexpected DNS interception");
        Console.WriteLine(fallback);
        p.Default = "vpn";
        string vpn = Configuration.Build(p,false,"10.20.1.2");
        if (vpn.Contains("10.20.1.2") || vpn.Contains("hijack-dns")) throw new Exception("Unexpected direct DNS");
        Console.WriteLine(vpn);
    }
}
