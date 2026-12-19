using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Net.NetworkInformation;
using System.Runtime.InteropServices;
using System.Text;
using System.Web.Script.Serialization;
using System.Windows.Forms;

class Preferences {
    public Dictionary<string, string[]> Groups;
    public bool LeagueUngrouped;
    public bool? ChromeOnly;
    public string Internet = "", Vpn = "", Default = "vpn";
    public Dictionary<string, string> Apps = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
}

static class Configuration {
    public static readonly string[] Protected = { "openvpn.exe", "OpenVPNConnect.exe", "agent_ovpnconnect.exe", "ovpnhelper_service.exe", "ovpnagent.exe", "sing-box.exe" };
    static Dictionary<string, object> Obj(params object[] entries) {
        var result = new Dictionary<string, object>();
        for (int i = 0; i < entries.Length; i += 2) result.Add((string)entries[i], entries[i + 1]);
        return result;
    }
    static string Pattern(string path) {
        var s = new StringBuilder("(?i)^");
        foreach (char c in path) {
            if ("\\.^$|?*+()[]{}".IndexOf(c) >= 0) s.Append('\\');
            s.Append(c);
        }
        return s.Append('$').ToString();
    }
    static object Resolver(string route) {
        return Obj("type", "https", "tag", "dns-" + route, "server", "1.1.1.1",
            "tls", Obj("enabled", true, "server_name", "cloudflare-dns.com"), "detour", route);
    }
    static object BrowserProxy(string route, int port) {
        return Obj("type", "http", "tag", "chrome-" + route, "listen", "127.0.0.1", "listen_port", port);
    }
    public static string Build(Preferences p, bool browserOnly = false) {
        var rules = new List<object> {
            Obj("inbound", "chrome-direct", "action", "route", "outbound", "direct"),
            Obj("inbound", "chrome-vpn", "action", "route", "outbound", "vpn"),
            Obj("port", 53, "action", "hijack-dns"),
            Obj("process_name", Protected, "action", "route", "outbound", "direct")
        };
        foreach (string route in new[] { "direct", "vpn" }) {
            string[] paths = p.Apps.Where(x => x.Value == route).Select(x => Pattern(x.Key)).ToArray();
            if (paths.Length > 0) rules.Add(Obj("process_path_regex", paths, "action", "route", "outbound", route));
        }
        var inbounds = new List<object> { BrowserProxy("direct", 38871), BrowserProxy("vpn", 38872) };
        if (!browserOnly) {
            inbounds.Add(Obj("type", "tun", "tag", "app-tun", "interface_name", "AppRoute", "address", new[] { "172.30.251.1/30", "fdfe:dcba:9876::1/126" }, "mtu", 1500, "auto_route", true, "stack", "mixed",
                "route_address", new[] { "0.0.0.0/2", "64.0.0.0/2", "128.0.0.0/2", "192.0.0.0/2", "::/2", "4000::/2", "8000::/2", "c000::/2" },
                "route_exclude_address", new[] { "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16", "224.0.0.0/4", "255.255.255.255/32", "fc00::/7", "fe80::/10", "ff00::/8" }));
        }
        return new JavaScriptSerializer().Serialize(Obj(
            "log", Obj("level", "info", "timestamp", true),
            "dns", Obj("servers", new[] {
                Obj("type", "udp", "tag", "upstream", "server", "9.9.9.9", "detour", p.Default),
                Resolver("direct"), Resolver("vpn")
            }, "final", "upstream"),
            "inbounds", inbounds,
            "outbounds", new[] { Obj("type", "direct", "tag", "direct", "domain_resolver", Obj("server", "dns-direct", "strategy", "ipv4_only"), "bind_interface", p.Internet), Obj("type", "direct", "tag", "vpn", "domain_resolver", Obj("server", "dns-vpn", "strategy", "ipv4_only"), "bind_interface", p.Vpn) },
            "route", Obj("rules", rules, "final", p.Default)));
    }
}

class AppEntry {
    public string Name;
    public string[] Paths;
    public int Count;
    public bool IsGroup { get { return Paths.Length > 1; } }
}

class Adapter {
    public NetworkInterface Nic;
    public override string ToString() { return Nic.Name + " · " + Nic.Description; }
}

static class LogonTask {
    static readonly string UserId = System.Security.Principal.WindowsIdentity.GetCurrent().User.Value;
    static readonly string Name = "AppRoute-" + UserId;
    static dynamic Connect() {
        dynamic scheduler = Activator.CreateInstance(Type.GetTypeFromProgID("Schedule.Service", true));
        scheduler.Connect();
        return scheduler;
    }
    public static bool Enabled() {
        try {
            dynamic task = Connect().GetFolder(@"\").GetTask(Name);
            dynamic action = task.Definition.Actions[1];
            return task.Enabled && string.Equals((string)action.Path, Application.ExecutablePath, StringComparison.OrdinalIgnoreCase)
                && action.Arguments == "--startup";
        } catch (FileNotFoundException) { return false; }
        catch (COMException e) {
            if (e.ErrorCode == unchecked((int)0x80070002)) return false;
            throw;
        }
    }
    public static void Set(bool enabled) {
        dynamic scheduler = Connect();
        dynamic root = scheduler.GetFolder(@"\");
        if (!enabled) {
            if (Enabled()) root.DeleteTask(Name, 0);
            return;
        }
        dynamic task = scheduler.NewTask(0);
        task.RegistrationInfo.Description = "AppRoute — запуск в трее при входе в Windows";
        task.Principal.UserId = UserId;
        task.Principal.LogonType = 3; // Interactive token
        task.Principal.RunLevel = 1; // Highest available
        task.Settings.DisallowStartIfOnBatteries = false;
        task.Settings.StopIfGoingOnBatteries = false;
        task.Settings.ExecutionTimeLimit = "PT0S";
        task.Settings.MultipleInstances = 2;
        dynamic trigger = task.Triggers.Create(9); // Logon
        trigger.UserId = UserId;
        dynamic action = task.Actions.Create(0);
        action.Path = Application.ExecutablePath;
        action.Arguments = "--startup";
        action.WorkingDirectory = AppDomain.CurrentDomain.BaseDirectory;
        root.RegisterTaskDefinition(Name, task, 6, UserId, null, 3, null);
        if (!Enabled()) throw new InvalidOperationException("Проверьте задание AppRoute в Планировщике Windows.");
    }
}

class RouterForm : Form {
    const string Auto = "По умолчанию", Direct = "Напрямую", Vpn = "VPN", Mixed = "Разные маршруты";
    Button groupButton;
    readonly Color ink = Color.FromArgb(25, 38, 63), blue = Color.FromArgb(37, 99, 235), muted = Color.FromArgb(92, 109, 133);
    readonly string folder = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "AppRoute");
    readonly string engine = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "sing-box.exe");
    readonly ComboBox internet = new ComboBox(), vpn = new ComboBox(), fallback = new ComboBox();
    readonly DataGridView grid = new DataGridView();
    readonly TextBox search = new TextBox(), log = new TextBox();
    readonly Label state = new Label(), count = new Label();
    readonly Timer timer = new Timer();
    Button start, stop, apply;
    readonly CheckBox browserOnly = new CheckBox { Text = "Только Chrome", AutoSize = true, Margin = new Padding(6, 7, 0, 0) };
    Preferences prefs = new Preferences();
    List<AppEntry> apps = new List<AppEntry>();
    Process child;
    bool loading, dirty;
    IntPtr job;

    readonly NotifyIcon tray = new NotifyIcon();
    readonly ContextMenuStrip menu = new ContextMenuStrip();
    readonly CheckBox startup = new CheckBox { Text = "Автозапуск с Windows", AutoSize = true, Anchor = AnchorStyles.Right };
    bool exiting, waiting;
    public RouterForm(string testFolder = null, bool atLogon = false) {
        if (testFolder != null) folder = testFolder;
        Directory.CreateDirectory(folder);
        LoadPrefs();
        Text = "AppRoute 1.4 — маршрутизация приложений";
        Font = new Font("Segoe UI", 10); ForeColor = ink; BackColor = Color.FromArgb(245, 247, 251);
        StartPosition = FormStartPosition.CenterScreen; Size = new Size(1160, 800); MinimumSize = new Size(950, 690);
        LayoutUi();
        loading = true;
        browserOnly.Checked = prefs.ChromeOnly ?? PreviousChromeMode();
        loading = false;
        SetupTray();
        waiting = atLogon;
        if (atLogon) {
            ShowInTaskbar = false;
            WindowState = FormWindowState.Minimized;
            Shown += delegate { Hide(); TryStartup(); };
        } else {
            LoadAdapters();
            RefreshApps();
        }
        timer.Interval = 5000;
        timer.Tick += delegate {
            if (waiting) TryStartup();
            if (Visible && !grid.ContainsFocus && grid.SelectedRows.Count < 2) RefreshApps();
        };
        timer.Start();
        job = Native.KillJob();
        FormClosing += delegate(object sender, FormClosingEventArgs e) {
            if (!exiting && e.CloseReason == CloseReason.UserClosing) {
                e.Cancel = true;
                Hide();
                return;
            }
            timer.Stop();
            tray.Visible = false;
            SavePrefs();
            StopEngine();
        };
    }
    protected override void WndProc(ref Message message) {
        const int WmSize = 5, SizeMinimized = 1;
        base.WndProc(ref message);
        if (message.Msg == WmSize && message.WParam.ToInt32() == SizeMinimized && IsHandleCreated) {
            BeginInvoke(new Action(delegate {
                if (!IsDisposed && WindowState == FormWindowState.Minimized) Hide();
            }));
        }
    }
    bool PreviousChromeMode() {
        try {
            var data = File.ReadAllText(Path.Combine(folder, "routing.json"));
            var config = new JavaScriptSerializer().Deserialize<Dictionary<string, object>>(data);
            var inputs = ((System.Collections.IEnumerable)config["inbounds"]).Cast<Dictionary<string, object>>();
            return inputs.Any() && inputs.All(x => (string)x["type"] == "http");
        } catch { return false; }
    }
    void RestoreWindow() {
        ShowInTaskbar = true;
        Show();
        WindowState = FormWindowState.Normal;
        Activate();
        RefreshApps();
    }
    void SetupTray() {
        try { startup.Checked = LogonTask.Enabled(); }
        catch (Exception ex) { Append("Автозапуск: " + ex.Message); }
        startup.Click += delegate {
            try { LogonTask.Set(startup.Checked); }
            catch (Exception ex) {
                startup.Checked = !startup.Checked;
                MessageBox.Show(this, ex.Message, "Автозапуск AppRoute");
            }
        };
        menu.Items.Add("Открыть AppRoute", null, delegate { RestoreWindow(); });
        var toggle = menu.Items.Add("Включить маршрутизацию");
        menu.Opening += delegate {
            toggle.Text = waiting ? "Отменить ожидание VPN" : child == null ? "Включить маршрутизацию" : "Выключить маршрутизацию";
        };
        toggle.Click += delegate {
            if (waiting || child != null) StopEngine();
            else { waiting = true; TryStartup(); }
        };
        menu.Items.Add(new ToolStripSeparator());
        menu.Items.Add("Выход", null, delegate { exiting = true; Close(); });
        tray.Icon = Icon.ExtractAssociatedIcon(Application.ExecutablePath) ?? SystemIcons.Application;
        tray.ContextMenuStrip = menu;
        tray.DoubleClick += delegate { RestoreWindow(); };
        tray.Text = "AppRoute · Неактивна";
        tray.Visible = true;
    }
    void TryStartup() {
        LoadAdapters();
        if (internet.SelectedItem == null || vpn.SelectedItem == null || prefs.Internet == prefs.Vpn) {
            Status("Ожидание сети и VPN", muted);
            stop.Enabled = true;
            return;
        }
        waiting = false;
        StartEngine();
    }
    Label Caption(string text, int size, bool bold) {
        return new Label { Text = text, AutoSize = true, Font = new Font("Segoe UI", size, bold ? FontStyle.Bold : FontStyle.Regular), ForeColor = bold ? ink : muted, Margin = new Padding(0, 0, 0, 4) };
    }
    Button Action(string text, EventHandler handler, bool main = false) {
        var b = new Button { Text = text, AutoSize = true, Height = 35, FlatStyle = FlatStyle.Flat, BackColor = main ? blue : Color.White, ForeColor = main ? Color.White : ink, Cursor = Cursors.Hand, Margin = new Padding(0, 0, 8, 0), Padding = new Padding(6, 0, 6, 0) };
        b.FlatAppearance.BorderColor = main ? blue : Color.FromArgb(209, 218, 231); b.Click += handler; return b;
    }
    FlowLayoutPanel Row() { return new FlowLayoutPanel { Dock = DockStyle.Fill, WrapContents = false, Padding = new Padding(0, 5, 0, 0) }; }
    void LayoutUi() {
        var root = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 1, RowCount = 7, Padding = new Padding(22, 16, 22, 15) };
        foreach (int h in new[] { 82, 95, 50, 50 }) root.RowStyles.Add(new RowStyle(SizeType.Absolute, h));
        root.RowStyles.Add(new RowStyle(SizeType.Percent, 100)); root.RowStyles.Add(new RowStyle(SizeType.Absolute, 48)); root.RowStyles.Add(new RowStyle(SizeType.Absolute, 104)); Controls.Add(root);
        var title = new FlowLayoutPanel { Dock = DockStyle.Fill, FlowDirection = FlowDirection.TopDown, WrapContents = false };
        title.Controls.Add(Caption("AppRoute", 24, true)); title.Controls.Add(Caption("Выберите интернет-маршрут для каждого приложения Windows", 10, false));
        var header = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 2, RowCount = 1 };
        header.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        header.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        header.Controls.Add(title, 0, 0);
        header.Controls.Add(startup, 1, 0);
        root.Controls.Add(header, 0, 0);
        var network = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 3, RowCount = 2, BackColor = Color.White, Padding = new Padding(12) };
        network.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 40)); network.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 40)); network.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 20)); network.RowStyles.Add(new RowStyle(SizeType.Absolute, 28));
        network.Controls.Add(Caption("Обычный интернет", 10, true), 0, 0); network.Controls.Add(Caption("VPN-интерфейс", 10, true), 1, 0); network.Controls.Add(Caption("Маршрут по умолчанию", 10, true), 2, 0);
        foreach (var box in new[] { internet, vpn, fallback }) { box.DropDownStyle = ComboBoxStyle.DropDownList; box.Dock = DockStyle.Fill; box.SelectedIndexChanged += delegate { if (!loading) { CaptureSelection(); Changed(); } }; }
        network.Controls.Add(internet, 0, 1); network.Controls.Add(vpn, 1, 1); network.Controls.Add(fallback, 2, 1); root.Controls.Add(network, 0, 1);
        var actions = Row(); start = Action("Включить", delegate { StartEngine(); }, true); stop = Action("Выключить", delegate { StopEngine(); }); apply = Action("Применить", delegate { if (child != null) { StopEngine(); StartEngine(); } }); stop.Enabled = apply.Enabled = false;
        state.AutoSize = true; state.Margin = new Padding(12, 8, 0, 0); state.Text = "Неактивна"; state.ForeColor = muted;
        browserOnly.CheckedChanged += delegate { if (!loading) { Changed(); UpdateSummary(); } };
        actions.Controls.AddRange(new Control[] { start, stop, apply, Action("Обновить сеть", delegate { LoadAdapters(); Changed(); }), browserOnly, state }); root.Controls.Add(actions, 0, 2);
        var tools = Row(); tools.Controls.Add(Caption("Приложения", 13, true)); search.Width = 210; search.Margin = new Padding(12, 0, 10, 0); search.TextChanged += delegate { Render(); }; tools.Controls.Add(search);
        tools.Controls.Add(Action("Обновить", delegate { RefreshApps(); })); tools.Controls.Add(Action("Все → VPN", delegate { All("vpn"); })); tools.Controls.Add(Action("Все → Интернет", delegate { All("direct"); })); tools.Controls.Add(Action("Сброс правил", delegate { All("auto"); })); root.Controls.Add(tools, 0, 3);
        grid.Dock = DockStyle.Fill; grid.BackgroundColor = Color.White; grid.BorderStyle = BorderStyle.None; grid.RowHeadersVisible = false; grid.AllowUserToAddRows = false; grid.AllowUserToDeleteRows = false; grid.SelectionMode = DataGridViewSelectionMode.FullRowSelect; grid.MultiSelect = true; grid.RowTemplate.Height = 34; grid.ColumnHeadersHeight = 38; grid.EnableHeadersVisualStyles = false;
        grid.ColumnHeadersDefaultCellStyle.BackColor = Color.FromArgb(225, 232, 243); grid.ColumnHeadersDefaultCellStyle.ForeColor = ink; grid.DefaultCellStyle.ForeColor = ink; grid.DefaultCellStyle.SelectionBackColor = Color.FromArgb(219, 234, 254); grid.DefaultCellStyle.SelectionForeColor = ink; grid.AlternatingRowsDefaultCellStyle.BackColor = Color.FromArgb(249, 250, 253);
        grid.Columns.Add(new DataGridViewTextBoxColumn { HeaderText = "Приложение", Width = 225, ReadOnly = true }); grid.Columns.Add(new DataGridViewTextBoxColumn { HeaderText = "Проц.", Width = 65, ReadOnly = true });
        grid.Columns.Add(new DataGridViewComboBoxColumn { HeaderText = "Маршрут", Width = 170, Items = { Auto, Vpn, Direct }, FlatStyle = FlatStyle.Flat });
        grid.Columns.Add(new DataGridViewTextBoxColumn { HeaderText = "Файлы приложения", AutoSizeMode = DataGridViewAutoSizeColumnMode.Fill, ReadOnly = true });
        grid.CurrentCellDirtyStateChanged += delegate { if (grid.IsCurrentCellDirty) grid.CommitEdit(DataGridViewDataErrorContexts.Commit); };
        grid.CellValueChanged += delegate(object sender, DataGridViewCellEventArgs e) {
            if (loading || e.RowIndex < 0 || e.ColumnIndex != 2) return;
            var row = grid.Rows[e.RowIndex];
            var app = (AppEntry)row.Tag;
            if (app == null) return;
            string selected = Convert.ToString(row.Cells[2].Value);
            if (selected != Auto && selected != Vpn && selected != Direct) return;
            foreach (string path in app.Paths) {
                if (selected == Auto) prefs.Apps.Remove(path);
                else prefs.Apps[path] = selected == Vpn ? "vpn" : "direct";
            }
            Changed();
            UpdateSummary();
        };
        grid.DataError += delegate(object sender, DataGridViewDataErrorEventArgs e) { e.ThrowException = false; };
        root.Controls.Add(grid, 0, 4);
        var footer = Row();
        groupButton = Action("Объединить", delegate { EditGroup(); });
        footer.Controls.Add(groupButton);
        count.AutoSize = true;
        count.Margin = new Padding(6, 8, 0, 0);
        count.ForeColor = muted;
        footer.Controls.Add(count);
        root.Controls.Add(footer, 0, 5);
        grid.SelectionChanged += delegate { if (!loading) UpdateSummary(); };
        log.Dock = DockStyle.Fill; log.Multiline = true; log.ReadOnly = true; log.ScrollBars = ScrollBars.Vertical; log.BackColor = Color.White; log.ForeColor = muted; log.Font = new Font("Consolas", 9); log.Text = "Журнал подключения\r\nСначала подключите OpenVPN, затем нажмите «Включить».\r\n"; root.Controls.Add(log, 0, 6);
    }
    void LoadPrefs() {
        try {
            string file = Path.Combine(folder, "settings.json");
            if (File.Exists(file)) { prefs = new JavaScriptSerializer().Deserialize<Preferences>(File.ReadAllText(file)); prefs.Apps = new Dictionary<string, string>(prefs.Apps, StringComparer.OrdinalIgnoreCase); }
        } catch { prefs = new Preferences(); }
        if (prefs.Default != "direct") prefs.Default = "vpn";
        if (prefs.Groups == null) {
            prefs.Groups = new Dictionary<string, string[]>();
            foreach (var file in prefs.Apps.Keys) {
                if (AddLeagueGroup(file)) break;
            }
        }
    }
    void SavePrefs() {
        prefs.ChromeOnly = browserOnly.Checked;
        try { File.WriteAllText(Path.Combine(folder, "settings.json"), new JavaScriptSerializer().Serialize(prefs), new UTF8Encoding(false)); }
        catch (Exception ex) { Append("Ошибка сохранения: " + ex.Message); }
    }
    void CaptureSelection() {
        if (internet.SelectedItem is Adapter) prefs.Internet = ((Adapter)internet.SelectedItem).Nic.Name;
        if (vpn.SelectedItem is Adapter) prefs.Vpn = ((Adapter)vpn.SelectedItem).Nic.Name;
        if (fallback.SelectedItem != null) prefs.Default = Convert.ToString(fallback.SelectedItem) == Direct ? "direct" : "vpn";
    }
    void LoadAdapters() {
        loading = true;
        var list = NetworkInterface.GetAllNetworkInterfaces().Where(n => n.OperationalStatus == OperationalStatus.Up && n.NetworkInterfaceType != NetworkInterfaceType.Loopback && n.Name != "AppRoute" && n.GetIPProperties().UnicastAddresses.Any(a => a.Address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork)).Select(n => new Adapter { Nic = n }).ToList();
        Func<Adapter, bool> isVpn = a => a.Nic.Description.IndexOf("OpenVPN", StringComparison.OrdinalIgnoreCase) >= 0 || a.Nic.Description.IndexOf("TAP-Windows", StringComparison.OrdinalIgnoreCase) >= 0;
        internet.Items.Clear(); vpn.Items.Clear(); fallback.Items.Clear(); fallback.Items.AddRange(new object[] { Vpn, Direct });
        foreach (var a in list) { internet.Items.Add(a); vpn.Items.Add(a); }
        internet.SelectedItem = list.FirstOrDefault(a => a.Nic.Name == prefs.Internet);
        vpn.SelectedItem = list.FirstOrDefault(a => a.Nic.Name == prefs.Vpn);
        if (internet.SelectedItem == null && (!waiting || string.IsNullOrEmpty(prefs.Internet))) {
            internet.SelectedItem = list.FirstOrDefault(a => a.Nic.GetIPProperties().GatewayAddresses.Any(g => g.Address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork) && !isVpn(a) && !a.Nic.Description.Contains("Radmin"));
        }
        if (vpn.SelectedItem == null && (!waiting || string.IsNullOrEmpty(prefs.Vpn))) {
            vpn.SelectedItem = list.FirstOrDefault(isVpn);
        }
        fallback.SelectedItem = prefs.Default == "direct" ? Direct : Vpn;
        loading = false;
        CaptureSelection();
        if (!waiting) SavePrefs();
    }
    static readonly StringComparer FileNames = StringComparer.OrdinalIgnoreCase;
    static readonly string[] LeagueFiles = {
        "LeagueClient.exe", "LeagueClientUx.exe", "LeagueClientUxRender.exe",
        @"Game\League of Legends.exe", @"Game\LeagueCrashHandler64.exe"
    };
    bool AddLeagueGroup(string path) {
        string suffix = LeagueFiles.FirstOrDefault(name => path.EndsWith(@"\" + name, StringComparison.OrdinalIgnoreCase));
        if (suffix == null) return false;
        string root = path.Substring(0, path.Length - suffix.Length);
        string[] paths = LeagueFiles.Select(name => Path.Combine(root, name)).ToArray();
        if (!paths.All(p => prefs.Apps.ContainsKey(p) || File.Exists(p))) return false;
        if (prefs.Groups.Values.SelectMany(group => group).Intersect(paths, FileNames).Any()) return false;
        prefs.Groups.Add("League of Legends", paths);
        return true;
    }
    static bool HiddenPath(string path) {
        if (string.IsNullOrWhiteSpace(path)) return true;
        string name = Path.GetFileName(path);
        return FileNames.Equals(name, "AppRoute.exe") || Configuration.Protected.Contains(name, FileNames);
    }
    void RefreshApps() {
        var counts = new Dictionary<string, int>(FileNames);
        var services = new HashSet<string>(FileNames);
        foreach (var process in Process.GetProcesses()) {
            using (process) {
                try {
                    string path = Native.GetProcessImagePath(process.Id);
                    if (HiddenPath(path)) continue;
                    if (process.SessionId == 0) {
                        services.Add(path);
                        continue;
                    }
                    int existing;
                    counts.TryGetValue(path, out existing);
                    counts[path] = existing + 1;
                } catch (InvalidOperationException) { }
                catch (System.ComponentModel.Win32Exception) { }
            }
        }
        if (!prefs.LeagueUngrouped && !prefs.Groups.ContainsKey("League of Legends")) {
            foreach (string file in counts.Keys) {
                if (AddLeagueGroup(file)) { SavePrefs(); break; }
            }
        }
        foreach (string path in prefs.Apps.Keys) {
            if (!counts.ContainsKey(path) && !services.Contains(path) && !HiddenPath(path)) counts[path] = 0;
        }
        var entries = new List<AppEntry>();
        foreach (var group in prefs.Groups) {
            int total = 0;
            foreach (string path in group.Value) {
                int running;
                if (counts.TryGetValue(path, out running)) total += running;
                counts.Remove(path);
            }
            entries.Add(new AppEntry { Name = group.Key, Paths = group.Value, Count = total });
        }
        foreach (var pair in counts) {
            entries.Add(new AppEntry { Name = Path.GetFileName(pair.Key), Paths = new[] { pair.Key }, Count = pair.Value });
        }
        apps = entries.OrderByDescending(a => a.IsGroup).ThenByDescending(a => a.Count > 0).ThenBy(a => a.Name).ToList();
        Render();
    }
    string Choice(string path) {
        string route;
        if (!prefs.Apps.TryGetValue(path, out route)) return Auto;
        return route == "vpn" ? Vpn : Direct;
    }
    void Render() {
        if (loading) return;
        loading = true;
        grid.Rows.Clear();
        string query = search.Text.Trim();
        foreach (var app in apps) {
            if (app.Name.IndexOf(query, StringComparison.OrdinalIgnoreCase) < 0 &&
                !app.Paths.Any(path => path.IndexOf(query, StringComparison.OrdinalIgnoreCase) >= 0)) continue;
            var choices = app.Paths.Select(Choice).Distinct().ToList();
            string files = app.IsGroup ? app.Paths.Length + " EXE · " + string.Join(", ", app.Paths.Select(Path.GetFileName)) : app.Paths[0];
            var row = grid.Rows[grid.Rows.Add(app.Name, app.Count, null, files)];
            row.Tag = app;
            row.Cells[3].ToolTipText = string.Join(Environment.NewLine, app.Paths);
            var cell = (DataGridViewComboBoxCell)row.Cells[2];
            if (choices.Count > 1) cell.Items.Add(Mixed);
            cell.Value = choices.Count > 1 ? Mixed : choices[0];
        }
        loading = false;
        UpdateSummary();
    }
    void UpdateSummary() {
        var selected = grid.SelectedRows.Cast<DataGridViewRow>().Select(r => r.Tag as AppEntry).Where(a => a != null).ToList();
        bool split = selected.Count == 1 && selected[0].IsGroup;
        groupButton.Text = split ? "Разгруппировать" : "Объединить";
        groupButton.Enabled = split || (selected.Count > 1 && selected.All(a => !a.IsGroup));
        count.Text = "Ctrl + щелчок для выбора нескольких EXE · Правил " + prefs.Apps.Count;
        if (browserOnly.Checked) count.Text += " · Для приложений снимите «Только Chrome»";
    }
    void EditGroup() {
        var selected = grid.SelectedRows.Cast<DataGridViewRow>().Select(r => (AppEntry)r.Tag).ToList();
        if (selected.Count == 1 && selected[0].IsGroup) {
            prefs.Groups.Remove(selected[0].Name);
            if (selected[0].Name == "League of Legends") prefs.LeagueUngrouped = true;
        } else {
            if (selected.Count < 2 || selected.Any(a => a.IsGroup)) return;
            using (var dialog = new Form { Text = "Название группы", Font = Font, ClientSize = new Size(390, 105),
                    FormBorderStyle = FormBorderStyle.FixedDialog, StartPosition = FormStartPosition.CenterParent,
                    MinimizeBox = false, MaximizeBox = false }) {
                var name = new TextBox { Left = 15, Top = 14, Width = 360, MaxLength = 70 };
                var ok = new Button { Left = 160, Top = 55, Width = 105, Height = 34, Text = "Создать", DialogResult = DialogResult.OK };
                var cancel = new Button { Left = 270, Top = 55, Width = 105, Height = 34, Text = "Отмена", DialogResult = DialogResult.Cancel };
                dialog.Controls.AddRange(new Control[] { name, ok, cancel });
                dialog.AcceptButton = ok;
                dialog.CancelButton = cancel;
                while (dialog.ShowDialog(this) == DialogResult.OK) {
                    string label = name.Text.Trim();
                    if (label.Length > 0 && !prefs.Groups.Keys.Contains(label, FileNames)) {
                        prefs.Groups.Add(label, selected.Select(a => a.Paths[0]).OrderBy(p => p).ToArray());
                        break;
                    }
                    MessageBox.Show(this, "Введите уникальное название группы.");
                }
                if (dialog.DialogResult != DialogResult.OK) return;
            }
        }
        SavePrefs();
        search.Clear();
        RefreshApps();
    }

    void All(string mode) {
        prefs.Apps.Clear(); if (mode != "auto") { prefs.Default = mode; loading = true; fallback.SelectedItem = mode == "vpn" ? Vpn : Direct; loading = false; }
        Changed(); RefreshApps();
    }
    void Changed() {
        dirty = true; SavePrefs(); apply.Enabled = child != null;
        if (child != null) Status("Есть неприменённые изменения", Color.DarkGoldenrod);
    }
    void Status(string text, Color color) {
        state.Text = text;
        state.ForeColor = color;
        tray.Text = "AppRoute · " + text;
    }
    void Append(string line) {
        if (IsDisposed || Disposing) return;
        if (InvokeRequired) { try { BeginInvoke(new Action<string>(Append), line); } catch { } return; }
        if (log.TextLength > 50000) log.Text = log.Text.Substring(log.TextLength - 25000);
        log.AppendText(line + Environment.NewLine);
    }
    void StartEngine() {
        if (child != null) return;
        waiting = false;
        CaptureSelection();
        if (internet.SelectedItem == null || vpn.SelectedItem == null || prefs.Internet == prefs.Vpn) { MessageBox.Show(this, "Подключите VPN и выберите два разных активных интерфейса.", Text); return; }
        if (!File.Exists(engine)) { MessageBox.Show(this, "Не найден sing-box.exe. Распакуйте весь архив.", Text); return; }
        SavePrefs();
        try {
            string config = Path.Combine(folder, "routing.json"); File.WriteAllText(config, Configuration.Build(prefs, browserOnly.Checked), new UTF8Encoding(false));
            string args = " -c \"" + config + "\"";
            using (var check = Process.Start(new ProcessStartInfo(engine, "check" + args) { UseShellExecute = false, CreateNoWindow = true, RedirectStandardError = true })) {
                string error = check.StandardError.ReadToEnd(); check.WaitForExit(); if (check.ExitCode != 0) throw new InvalidOperationException(error);
            }
            var p = new Process {
                StartInfo = new ProcessStartInfo(engine, "run" + args) {
                    UseShellExecute = false,
                    CreateNoWindow = true,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true,
                    WorkingDirectory = AppDomain.CurrentDomain.BaseDirectory
                },
                EnableRaisingEvents = true
            };
            p.OutputDataReceived += delegate(object s, DataReceivedEventArgs e) { EngineLine(p, e.Data); }; p.ErrorDataReceived += delegate(object s, DataReceivedEventArgs e) { EngineLine(p, e.Data); };
            p.Exited += delegate { try { BeginInvoke(new Action(delegate { if (child == p) { child = null; start.Enabled = true; stop.Enabled = apply.Enabled = false; Status("Движок остановился", Color.Firebrick); Append("Код завершения: " + p.ExitCode); p.Dispose(); } })); } catch { } };
            child = p; p.Start(); if (job != IntPtr.Zero) Native.AssignProcessToJobObject(job, p.Handle); p.BeginOutputReadLine(); p.BeginErrorReadLine();
            start.Enabled = false; stop.Enabled = true; apply.Enabled = false; dirty = false; Status("Запуск…", muted); Append("Интерфейсы: " + prefs.Internet + " / " + prefs.Vpn);
        } catch (Exception ex) { StopEngine(); Status("Ошибка запуска", Color.Firebrick); Append(ex.Message); MessageBox.Show(this, ex.Message, Text, MessageBoxButtons.OK, MessageBoxIcon.Error); }
    }
    void EngineLine(Process p, string line) {
        if (line == null) return; Append(line);
        if (line.IndexOf("sing-box started", StringComparison.OrdinalIgnoreCase) >= 0) try { BeginInvoke(new Action(delegate { if (child == p && !dirty) Status(browserOnly.Checked ? "Chrome активен" : "Активна · Chrome + ПК", Color.SeaGreen); })); } catch { }
    }
    void StopEngine() {
        waiting = false;
        var p = child; child = null;
        if (p != null) try { if (!p.HasExited) { Native.Interrupt(p.Id); if (!p.WaitForExit(3500)) { p.Kill(); p.WaitForExit(3500); } } } catch (Exception ex) { Append(ex.Message); } finally { p.Dispose(); }
        start.Enabled = true; stop.Enabled = apply.Enabled = false; Status("Неактивна", muted);
    }
    protected override void Dispose(bool disposing) {
        if (disposing && !IsDisposed) {
            StopEngine();
            if (job != IntPtr.Zero) { Native.CloseHandle(job); job = IntPtr.Zero; }
            timer.Dispose();
            tray.Visible = false;
            tray.Dispose();
            menu.Dispose();
        }
        base.Dispose(disposing);
    }
}

static class Native {
    const uint ProcessQueryLimitedInformation = 0x1000;
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern IntPtr OpenProcess(uint desiredAccess, bool inheritHandle, int processId);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern bool QueryFullProcessImageName(IntPtr process, uint flags, StringBuilder image, ref int size);
    public static string GetProcessImagePath(int processId) {
        IntPtr process = OpenProcess(ProcessQueryLimitedInformation, false, processId);
        if (process == IntPtr.Zero) return null;
        try {
            int size = 32768;
            var image = new StringBuilder(size);
            return QueryFullProcessImageName(process, 0, image, ref size) ? image.ToString() : null;
        } finally {
            CloseHandle(process);
        }
    }

    [StructLayout(LayoutKind.Sequential)] struct Basic { public long a, b; public uint flags; public UIntPtr c, d; public uint e; public UIntPtr f; public uint g, h; }
    [StructLayout(LayoutKind.Sequential)] struct IO { public ulong a, b, c, d, e, f; }
    [StructLayout(LayoutKind.Sequential)] struct Limits { public Basic Basic; public IO IO; public UIntPtr a, b, c, d; }
    [DllImport("kernel32.dll")] static extern IntPtr CreateJobObject(IntPtr attributes, string name);
    [DllImport("kernel32.dll")] static extern bool SetInformationJobObject(IntPtr job, int type, ref Limits data, uint length);
    [DllImport("kernel32.dll")] public static extern bool AssignProcessToJobObject(IntPtr job, IntPtr process);
    [DllImport("kernel32.dll")] public static extern bool CloseHandle(IntPtr handle);
    [DllImport("kernel32.dll")] static extern bool AttachConsole(uint id);
    [DllImport("kernel32.dll")] static extern bool FreeConsole();
    [DllImport("kernel32.dll")] static extern bool SetConsoleCtrlHandler(IntPtr handler, bool add);
    [DllImport("kernel32.dll")] static extern bool GenerateConsoleCtrlEvent(uint signal, uint group);
    public static IntPtr KillJob() { var job = CreateJobObject(IntPtr.Zero, null); if (job == IntPtr.Zero) return job; var limits = new Limits(); limits.Basic.flags = 0x2000; if (SetInformationJobObject(job, 9, ref limits, (uint)Marshal.SizeOf(limits))) return job; CloseHandle(job); return IntPtr.Zero; }
    public static void Interrupt(int id) { if (!AttachConsole((uint)id)) return; try { SetConsoleCtrlHandler(IntPtr.Zero, true); GenerateConsoleCtrlEvent(0, 0); System.Threading.Thread.Sleep(120); } finally { FreeConsole(); SetConsoleCtrlHandler(IntPtr.Zero, false); } }
}

static class Program {
    [STAThread] static void Main(string[] args) {
#if SMOKE_TEST
        if (args.Length == 2 && args[0] == "--process-test") {
            var paths = new List<string>();
            foreach (var process in Process.GetProcesses()) {
                using (process) {
                    if (process.ProcessName.StartsWith("League", StringComparison.OrdinalIgnoreCase)) {
                        paths.Add(process.ProcessName + " | " + (Native.GetProcessImagePath(process.Id) ?? "Unavailable"));
                    }
                }
            }
            File.WriteAllLines(args[1], paths, new UTF8Encoding(false));
            return;
        }
        if (args.Length == 2 && args[0] == "--ui-test") {
            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);
            using (var form = new RouterForm(Path.Combine(Path.GetDirectoryName(Path.GetFullPath(args[1])), "ui-test-settings"))) {
                form.StartPosition = FormStartPosition.Manual;
                form.Location = new Point(-24000, -24000);
                form.ShowInTaskbar = false;
                form.Show(); Application.DoEvents(); form.PerformLayout();
                using (var bitmap = new Bitmap(form.Width, form.Height)) {
                    form.DrawToBitmap(bitmap, new Rectangle(0, 0, bitmap.Width, bitmap.Height));
                    bitmap.Save(args[1], System.Drawing.Imaging.ImageFormat.Png);
                }
            }
            return;
        }
        if (args.Length == 2 && (args[0] == "--config-test" || args[0] == "--browser-test")) {
            var p = new Preferences { Internet = "Ethernet", Vpn = "Подключение по локальной сети" };
            p.Apps.Add(@"C:\Program Files\Test App\example.exe", "direct"); File.WriteAllText(args[1], Configuration.Build(p, args[0] == "--browser-test"), new UTF8Encoding(false)); return;
        }
#endif
        Application.EnableVisualStyles(); Application.SetCompatibleTextRenderingDefault(false);
        if (args.Length == 1 && args[0] == "--enable-startup") {
            try { LogonTask.Set(true); }
            catch (Exception ex) {
                MessageBox.Show(ex.Message, "Автозапуск AppRoute");
                Environment.ExitCode = 1;
            }
            return;
        }
        bool atLogon = args.Length == 1 && args[0] == "--startup";
        bool first;
        using (var mutex = new System.Threading.Mutex(true, "Local\\AppRoute-OneInstance", out first)) {
            if (!first) {
                if (!atLogon) MessageBox.Show("AppRoute уже запущен. Откройте его двойным щелчком по значку в трее.");
                return;
            }
            Application.Run(new RouterForm(null, atLogon));
        }
    }
}


