using System;
class IPv4Test {
    static void Main() {
        var p = new Preferences { Internet="Ethernet", Vpn="AmneziaVPN", Default="direct" };
        p.Apps[@"C:\Chrome\chrome.exe"]="vpn";
        foreach (bool g in new[]{false,true}) {
            p.UseGVisor=g;
            string config=Configuration.Build(p);
            if(config.Contains("::") || !config.Contains("172.30.251.1/30") ||
               !config.Contains(@"chrome\\.exe") || !config.Contains(g?"gvisor":"mixed"))
                throw new Exception("Invalid TUN configuration");
            Console.WriteLine(config);
        }
        string browser=Configuration.Build(p,true);
        if(browser.Contains("app-tun")) throw new Exception("Unexpected TUN");
        Console.WriteLine(browser);
    }
}
