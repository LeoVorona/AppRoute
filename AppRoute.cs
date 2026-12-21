using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.IO;
using System.Linq;
using System.Net.NetworkInformation;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Web.Script.Serialization;
using System.Windows.Forms;

[assembly: System.Reflection.AssemblyTitle("AppRoute")]
[assembly: System.Reflection.AssemblyProduct("AppRoute")]
[assembly: System.Reflection.AssemblyVersion("2.0.0.0")]
[assembly: System.Reflection.AssemblyFileVersion("2.0.0.0")]
[assembly: System.Reflection.AssemblyInformationalVersion("2.0")]

static class Bundle {
    static readonly string Root = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "AppRoute");
    public static readonly string Chrome = Path.Combine(Root, "Chrome");
    public static readonly string Engine = Path.Combine(Root, "Runtime", "sing-box.exe");

    static void CheckPath(string path) {
        if ((File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0)
            throw new IOException("Обнаружена ссылка вместо папки или файла AppRoute. Проверьте " + path);
    }

    static void Extract(string directory, params string[] names) {
        Directory.CreateDirectory(directory);
        CheckPath(directory);
        foreach (string name in names) {
            string path = Path.Combine(directory, name);
            using (var input = typeof(Bundle).Assembly.GetManifestResourceStream(name)) {
                if (input == null) throw new InvalidDataException("В сборке отсутствует " + name);
                bool exists = File.Exists(path);
                if (exists) {
                    CheckPath(path);
                    using (var file = File.OpenRead(path))
                    using (var sha = SHA256.Create()) {
                        if (file.Length == input.Length && sha.ComputeHash(file).SequenceEqual(sha.ComputeHash(input))) continue;
                    }
                    input.Position = 0;
                }
                string temp = Path.Combine(directory, Path.GetRandomFileName());
                try {
                    using (var output = new FileStream(temp, FileMode.CreateNew, FileAccess.Write, FileShare.None))
                        input.CopyTo(output);
                    if (exists) File.Replace(temp, path, null);
                    else File.Move(temp, path);
                } finally { if (File.Exists(temp)) File.Delete(temp); }
            }
        }
    }

    public static void Install(string root) {
        Directory.CreateDirectory(root);
        CheckPath(root);
        Extract(Path.Combine(root, "Runtime"), "sing-box.exe", "wintun.dll", "LICENSE-sing-box.txt", "LICENSE-wintun.txt");
        Extract(Path.Combine(root, "Chrome"), "popup.html", "popup.js", "routing.js", "worker.js", "manifest.json");
    }
    public static void Prepare() { Install(Root); }
}

class CatalogItem {
    public string Name;
    public string Family;
    public bool Separate;
}

class Preferences {
    public Dictionary<string, CatalogItem> Catalog;
    public Dictionary<string, string[]> Groups;
    public bool LeagueUngrouped;
    public bool? ChromeOnly;
    public bool ShowSystem, ShowLog, DarkTheme, UseGVisor;
    public bool CloseToTray = true;
    public string Internet = "", Vpn = "", Default = "direct";
    public Dictionary<string, string> Apps = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
}

static class Configuration {
    public static readonly string[] Protected = { "AmneziaVPN-service.exe", "openvpn.exe", "OpenVPNConnect.exe", "agent_ovpnconnect.exe", "ovpnhelper_service.exe", "ovpnagent.exe", "sing-box.exe" };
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
    public static string Build(Preferences p, bool browserOnly = false, string ethernetDns = null) {
        bool direct = p.Default == "direct";
        bool useEthernetDns = direct && !browserOnly && !String.IsNullOrEmpty(ethernetDns);
        var rules = new List<object> {
            Obj("inbound", "chrome-direct", "action", "route", "outbound", "direct"),
            Obj("inbound", "chrome-vpn", "action", "route", "outbound", "vpn"),
            Obj("process_name", Protected, "action", "route", "outbound", "direct")
        };
        var inbounds = new List<object> { BrowserProxy("direct", 38871), BrowserProxy("vpn", 38872) };
        if (!browserOnly) {
            var privateNetworks = new[] { "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16" };
            var exclude = new List<string> { "127.0.0.0/8", "169.254.0.0/16", "224.0.0.0/4", "255.255.255.255/32" };
            if (useEthernetDns)
                rules.Add(Obj("inbound", "app-tun", "port", 53, "action", "hijack-dns"));
            if (direct)
                rules.Add(Obj("ip_cidr", privateNetworks, "action", "route", "outbound", "direct"));
            else
                exclude.AddRange(privateNetworks);
            foreach (string route in new[] { "direct", "vpn" }) {
                string[] paths = p.Apps.Where(x => x.Value == route).Select(x => Pattern(x.Key)).ToArray();
                if (paths.Length > 0) rules.Add(Obj("process_path_regex", paths, "action", "route", "outbound", route));
            }
            inbounds.Add(Obj("type", "tun", "tag", "app-tun", "interface_name", "AppRoute", "address", new[] { "172.30.251.1/30" }, "mtu", 1500, "auto_route", true, "stack", p.UseGVisor ? "gvisor" : "mixed",
                "route_address", new[] { "0.0.0.0/2", "64.0.0.0/2", "128.0.0.0/2", "192.0.0.0/2" },
                "route_exclude_address", exclude));
        }
        return new JavaScriptSerializer().Serialize(Obj(
            "log", Obj("level", "info", "timestamp", true),
            "dns", Obj("servers", new[] {
                useEthernetDns ? Obj("type", "udp", "tag", "dns-direct", "server", ethernetDns, "detour", "direct") : Resolver("direct"),
                Resolver("vpn")
            }, "final", "dns-" + p.Default),
            "inbounds", inbounds,
            "outbounds", new[] { Obj("type", "direct", "tag", "direct", "domain_resolver", Obj("server", "dns-direct", "strategy", "ipv4_only"), "bind_interface", p.Internet), Obj("type", "direct", "tag", "vpn", "domain_resolver", Obj("server", "dns-vpn", "strategy", "ipv4_only"), "bind_interface", p.Vpn) },
            "route", Obj("rules", rules, "final", p.Default)));
    }
}

class AppEntry {
    public string Name;
    public string[] Paths;
    public int Count;
    public string Group;
    public string Product;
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
    readonly FlowLayoutPanel bulk = new FlowLayoutPanel { AutoSize = true, WrapContents = false, Margin = Padding.Empty };
    Button groupButton, applicationsTab, processesTab, refreshButton;
    readonly Dictionary<string, Bitmap> icons = new Dictionary<string, Bitmap>(StringComparer.OrdinalIgnoreCase);
    bool processesPage;
    string otherSearch = "";
    TableLayoutPanel detailPanel;
    Label selectionHint;
    readonly Color blue = Color.FromArgb(37, 99, 235);
    Color statusColor;
    Color ink { get { return prefs.DarkTheme ? Color.FromArgb(233, 239, 249) : Color.FromArgb(25, 38, 63); } }
    Color muted { get { return prefs.DarkTheme ? Color.FromArgb(171, 187, 211) : Color.FromArgb(92, 109, 133); } }
    Color surface { get { return prefs.DarkTheme ? Color.FromArgb(32, 41, 57) : Color.White; } }
    Color edge { get { return prefs.DarkTheme ? Color.FromArgb(71, 86, 109) : Color.FromArgb(209, 218, 231); } }
    Color selectionColor { get { return prefs.DarkTheme ? Color.FromArgb(41, 76, 125) : Color.FromArgb(219, 234, 254); } }
    readonly string folder = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "AppRoute");
    readonly string engine = Bundle.Engine;
    List<Adapter> adapters = new List<Adapter>();
    sealed class ProcessGrid : DataGridView {
        public ProcessGrid() {
            DoubleBuffered = true;
            BackgroundColor = Color.White;
        }
    }
    readonly DataGridView grid = new ProcessGrid();
    readonly TreeView tree = new TreeView();
    readonly ImageList treeIcons = new ImageList { ImageSize = new Size(22, 22), ColorDepth = ColorDepth.Depth32Bit };
    readonly TableLayoutPanel appView = new TableLayoutPanel();
    readonly TableLayoutPanel root = new TableLayoutPanel();
    readonly ComboBox treeRoute = new RouteCombo();
    readonly Label detailName = new Label(), detailInfo = new Label();
    readonly TextBox details = new TextBox();
    readonly HashSet<TreeNode> marked = new HashSet<TreeNode>();
    readonly Dictionary<string, AppEntry> destinations = new Dictionary<string, AppEntry>(StringComparer.OrdinalIgnoreCase);
    const string Separate = "Отдельное приложение", Unassigned = "Не назначено";
    readonly TextBox search = new TextBox(), log = new TextBox();
    readonly Label state = new Label(), count = new Label();
    readonly Timer startupTimer = new Timer();
    readonly RoutingSwitch routing = new RoutingSwitch();
    readonly Timer reloadTimer = new Timer { Interval = 300 };
    string activeConfig;
    bool activeBrowserOnly;
    readonly ChromeCheckBox browserOnly = new ChromeCheckBox { Text = "Только Chrome" };
    Preferences prefs = new Preferences();
    List<AppEntry> apps = new List<AppEntry>();
    Process child;
    bool loading;
    IntPtr job;

    readonly NotifyIcon tray = new NotifyIcon();
    readonly ContextMenuStrip menu = new ContextMenuStrip();
    bool exiting, waiting;
    public RouterForm(string testFolder = null, bool atLogon = false) {
        if (testFolder != null) folder = testFolder;
        Directory.CreateDirectory(folder);
        LoadPrefs();
        Text = "AppRoute 2.1 IPv4 — маршрутизация приложений";
        Font = new Font("Segoe UI", 10); ForeColor = ink; BackColor = Color.FromArgb(245, 247, 251);
        StartPosition = FormStartPosition.CenterScreen; Size = new Size(1160, 800); MinimumSize = new Size(950, 690);
        LayoutUi();
        ApplyTheme();
        HandleCreated += delegate { ThemeTitle(this); };
        loading = true;
        browserOnly.Checked = prefs.ChromeOnly ?? PreviousChromeMode();
        loading = false;
        SetupTray();
        waiting = atLogon;
        ReadProcesses();
        RefreshApps();
        if (atLogon) {
            ShowInTaskbar = false;
            WindowState = FormWindowState.Minimized;
            Shown += delegate { Hide(); TryStartup(); };
        } else {
            LoadAdapters();
        }
        reloadTimer.Tick += delegate {
            reloadTimer.Stop();
            if (child != null) StartEngine(true);
        };
        startupTimer.Interval = 5000;
        startupTimer.Tick += delegate { if (waiting && Enabled) TryStartup(); };
        job = Native.KillJob();
        FormClosing += delegate(object sender, FormClosingEventArgs e) {
            if (prefs.CloseToTray && !exiting && e.CloseReason == CloseReason.UserClosing) {
                e.Cancel = true;
                Hide();
                return;
            }
            startupTimer.Stop();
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
    }
    void SetupTray() {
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
        Status("Маршрутизация выключена", muted);
        tray.Visible = true;
    }
    void TryStartup() {
        LoadAdapters();
        if (!NetworkReady()) {
            startupTimer.Start();
            Status("Ожидание сети и VPN", muted);
            return;
        }
        StartEngine();
    }
    Label Caption(string text, int size, bool bold) {
        return new Label { Text = text, AutoSize = true, Font = new Font("Segoe UI", size, bold ? FontStyle.Bold : FontStyle.Regular), ForeColor = bold ? ink : muted, Margin = new Padding(0, 0, 0, 4) };
    }
    Button Action(string text, EventHandler handler, bool main = false) {
        var b = new Button { Text = text, AutoSize = true, Height = 35, FlatStyle = FlatStyle.Flat, BackColor = main ? blue : Color.White, ForeColor = main ? Color.White : ink, Cursor = Cursors.Hand, Margin = new Padding(0, 0, 8, 0), Padding = new Padding(6, 0, 6, 0) };
        b.FlatAppearance.BorderColor = main ? blue : edge;
        b.Paint += delegate(object sender, PaintEventArgs e) {
            if (!prefs.DarkTheme || b.Enabled) return;
            var bounds = Rectangle.Inflate(b.ClientRectangle, -1, -1);
            using (var fill = new SolidBrush(surface)) e.Graphics.FillRectangle(fill, bounds);
            TextRenderer.DrawText(e.Graphics, b.Text, b.Font, bounds, muted,
                TextFormatFlags.HorizontalCenter | TextFormatFlags.VerticalCenter | TextFormatFlags.SingleLine);
        };
        b.Click += handler;
        return b;
    }
    abstract class PaintedCheckBox : CheckBox {
        protected bool Hovered;
        protected PaintedCheckBox() {
            AutoSize = false;
            Cursor = Cursors.Hand;
            UseVisualStyleBackColor = false;
            SetStyle(ControlStyles.UserPaint | ControlStyles.AllPaintingInWmPaint | ControlStyles.Opaque |
                ControlStyles.OptimizedDoubleBuffer | ControlStyles.ResizeRedraw, true);
        }
        protected override void OnMouseEnter(EventArgs e) { base.OnMouseEnter(e); Hovered = true; Invalidate(); }
        protected override void OnMouseLeave(EventArgs e) { base.OnMouseLeave(e); Hovered = false; Invalidate(); }
        protected override void OnCheckedChanged(EventArgs e) { base.OnCheckedChanged(e); Invalidate(); }
        protected sealed override void OnPaint(PaintEventArgs e) {
            // Paint the entire surface, including the corners outside the rounded shape.
            var g = e.Graphics;
            g.Clear(Parent == null ? BackColor : Parent.BackColor);
            g.SmoothingMode = SmoothingMode.AntiAlias;
            DrawControl(g);
            if (Focused && ShowFocusCues) ControlPaint.DrawFocusRectangle(g, ClientRectangle, ForeColor, BackColor);
        }
        protected abstract void DrawControl(Graphics g);
        protected static GraphicsPath Rounded(int x, int y, int width, int height, int radius) {
            int d = radius * 2;
            var path = new GraphicsPath();
            path.AddArc(x, y, d, d, 180, 90);
            path.AddArc(x + width - d, y, d, d, 270, 90);
            path.AddArc(x + width - d, y + height - d, d, d, 0, 90);
            path.AddArc(x, y + height - d, d, d, 90, 90);
            path.CloseFigure();
            return path;
        }
    }
    sealed class RoutingSwitch : PaintedCheckBox {
        public Color Track;
        public RoutingSwitch() {
            AutoCheck = false;
            AccessibleName = "Маршрутизация AppRoute";
            Margin = Padding.Empty;
        }
        protected override void DrawControl(Graphics g) {
            int diameter = Height - 8;
            var color = Checked ? Color.FromArgb(37, 99, 235) : Track;
            using (var shape = Rounded(4, 4, Width - 8, diameter, diameter / 2))
            using (var fill = new SolidBrush(Hovered ? ControlPaint.Light(color, 0.15f) : color))
                g.FillPath(fill, shape);
            g.FillEllipse(Brushes.White, Checked ? Width - diameter - 1 : 7, 7, diameter - 6, diameter - 6);
        }
    }
    sealed class ChromeCheckBox : PaintedCheckBox {
        public Color Outline, Surface;
        public ChromeCheckBox() { Margin = new Padding(6, 0, 0, 0); }
        protected override void DrawControl(Graphics g) {
            int size = Height - 14, x = 4, y = 7;
            var accent = Color.FromArgb(37, 99, 235);
            using (var shape = Rounded(x, y, size, size, 5))
            using (var fill = new SolidBrush(Checked ? accent : Surface))
            using (var pen = new Pen(Checked || Hovered ? accent : Outline, 1.5f)) {
                g.FillPath(fill, shape);
                g.DrawPath(pen, shape);
            }
            if (Checked) {
                using (var tick = new Pen(Color.White, 2.2f) { StartCap = LineCap.Round, EndCap = LineCap.Round, LineJoin = LineJoin.Round })
                    g.DrawLines(tick, new[] { new PointF(x + size * .23f, y + size * .51f),
                        new PointF(x + size * .43f, y + size * .71f), new PointF(x + size * .78f, y + size * .30f) });
            }
            TextRenderer.DrawText(g, Text, Font, new Rectangle(size + 11, 0, Width - size - 11, Height),
                ForeColor, TextFormatFlags.VerticalCenter | TextFormatFlags.SingleLine | TextFormatFlags.NoPrefix);
        }
    }
    FlowLayoutPanel Row() { return new FlowLayoutPanel { Dock = DockStyle.Fill, WrapContents = false, Padding = new Padding(0, 5, 0, 0) }; }
    void LayoutUi() {
        root.Dock = DockStyle.Fill;
        root.ColumnCount = 1;
        root.RowCount = 6;
        root.Padding = new Padding(22, 16, 22, 15);
        var title = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 1, RowCount = 2, Margin = Padding.Empty };
        var heading = Caption("AppRoute", 24, true);
        var subtitle = Caption("Выберите маршрут для каждого приложения Windows", 10, false);
        title.Controls.Add(heading, 0, 0);
        title.Controls.Add(subtitle, 0, 1);
        int titleHeight = heading.PreferredSize.Height + subtitle.PreferredSize.Height + 20;
        int toolsHeight = Math.Max(50, Font.Height + 33);
        foreach (int h in new[] { titleHeight, toolsHeight, toolsHeight }) root.RowStyles.Add(new RowStyle(SizeType.Absolute, h));
        root.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
        root.RowStyles.Add(new RowStyle(SizeType.Absolute, toolsHeight));
        root.RowStyles.Add(new RowStyle(SizeType.Absolute, 104));
        Controls.Add(root);
        var header = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 2, RowCount = 1 };
        header.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        header.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        header.Controls.Add(title, 0, 0);
        var settings = Action("⚙  Настройки", delegate { ShowSettings(); });
        settings.Anchor = AnchorStyles.Right;
        header.Controls.Add(settings, 1, 0);
        root.Controls.Add(header, 0, 0);
        var actions = Row();
        routing.Click += delegate {
            if (waiting || child != null) StopEngine();
            else StartEngine();
        };
        int controlHeight = Math.Max(32, (Font.Height + 13) / 2 * 2);
        routing.Size = new Size(controlHeight + 22, controlHeight);
        browserOnly.Size = new Size(TextRenderer.MeasureText(browserOnly.Text, Font).Width + controlHeight + 4, controlHeight);
        // Reserve space for the longest status, including transitions and errors.
        state.Size = new Size(TextRenderer.MeasureText("Маршрутизация остановлена", Font).Width + 8, controlHeight);
        state.TextAlign = ContentAlignment.MiddleLeft;
        state.Margin = new Padding(6, 0, 20, 0);
        browserOnly.CheckedChanged += delegate { if (!loading) { Changed(); UpdateSummary(); } };
        actions.Controls.AddRange(new Control[] { routing, state, browserOnly });
        root.Controls.Add(actions, 0, 1);
        var tools = Row();
        applicationsTab = Action("Приложения", delegate { SwitchPage(false); }, true);
        processesTab = Action("Процессы", delegate { SwitchPage(true); });
        search.Font = Font;
        search.Width = 200;
        search.Margin = new Padding(6, 0, 10, 0);
        search.TextChanged += delegate { Render(); };
        refreshButton = Action("Обновить список", delegate { ReadProcesses(); RefreshApps(!processesPage); });
        var searchLabel = Caption("Поиск", 10, false);
        searchLabel.Margin = new Padding(12, 7, 0, 0);
        selectionHint = Caption("Ctrl + щелчок для объединения", 10, false);
        selectionHint.Margin = new Padding(6, 7, 0, 0);
        var searchFrame = new FieldFrame(search);
        tools.Controls.AddRange(new Control[] { applicationsTab, processesTab, searchLabel, searchFrame, refreshButton, selectionHint });
        refreshButton.SizeChanged += delegate { AlignSearch(searchFrame); };
        tools.SizeChanged += delegate {
            selectionHint.Text = tools.ClientSize.Width < 46 * Font.Height ? "Выбор с Ctrl" : "Ctrl + щелчок для объединения";
        };
        root.Controls.Add(tools, 0, 2);
        AlignSearch(searchFrame);
        grid.Dock = DockStyle.Fill; grid.BackgroundColor = Color.White; grid.BorderStyle = BorderStyle.None; grid.RowHeadersVisible = false; grid.AllowUserToAddRows = false; grid.AllowUserToDeleteRows = false; grid.SelectionMode = DataGridViewSelectionMode.FullRowSelect; grid.MultiSelect = true; grid.AllowUserToResizeRows = false; grid.RowTemplate.Height = 34; grid.ColumnHeadersHeight = 38; grid.EnableHeadersVisualStyles = false;
        grid.Columns.Add(new DataGridViewTextBoxColumn { HeaderText = "Процесс", Width = 235, ReadOnly = true });
        grid.Columns.Add(new DataGridViewComboBoxColumn { HeaderText = "Приложение", Width = 235, DropDownWidth = 390, FlatStyle = FlatStyle.Flat });
        grid.Columns.Add(new DataGridViewComboBoxColumn { HeaderText = "Маршрут", Width = 170, Items = { Auto, Vpn, Direct }, FlatStyle = FlatStyle.Flat });
        grid.Columns.Add(new DataGridViewTextBoxColumn { HeaderText = "Расположение EXE", AutoSizeMode = DataGridViewAutoSizeColumnMode.Fill, ReadOnly = true });
        grid.CellPainting += delegate(object sender, DataGridViewCellPaintingEventArgs e) {
            if (!prefs.DarkTheme || e.RowIndex < 0 || (e.ColumnIndex != 1 && e.ColumnIndex != 2)) return;
            // Paint only the visible cell area. The native combo button uses a light background.
            var bounds = e.CellBounds;
            var clip = Rectangle.Intersect(bounds, e.ClipBounds);
            if (clip.IsEmpty) return;
            var saved = e.Graphics.Save();
            try {
                e.Graphics.SetClip(clip, System.Drawing.Drawing2D.CombineMode.Intersect);
                e.PaintBackground(clip, true);
                int width = SystemInformation.VerticalScrollBarWidth + 3;
                var arrow = new Rectangle(bounds.Right - width - 1, bounds.Y + 1, width, bounds.Height - 2);
                bool selected = (e.State & DataGridViewElementStates.Selected) != 0;
                var color = selected ? e.CellStyle.SelectionForeColor : e.CellStyle.ForeColor;
                var text = new Rectangle(bounds.X + 3, bounds.Y, Math.Max(0, bounds.Width - width - 5), bounds.Height - 1);
                TextRenderer.DrawText(e.Graphics, Convert.ToString(e.FormattedValue), e.CellStyle.Font, text, color,
                    TextFormatFlags.PreserveGraphicsClipping | TextFormatFlags.SingleLine | TextFormatFlags.VerticalCenter |
                    TextFormatFlags.NoPrefix | TextFormatFlags.EndEllipsis);
                DrawArrow(e.Graphics, arrow, selected ? selectionColor : e.CellStyle.BackColor, muted);
            } finally { e.Graphics.Restore(saved); }
            e.Handled = true;
        };
        grid.EditingControlShowing += delegate(object sender, DataGridViewEditingControlShowingEventArgs e) {
            ThemeNative(e.Control);
        };
        grid.CurrentCellDirtyStateChanged += delegate { if (grid.IsCurrentCellDirty) grid.CommitEdit(DataGridViewDataErrorContexts.Commit); };
        grid.CellValueChanged += delegate(object sender, DataGridViewCellEventArgs e) {
            if (loading || e.RowIndex < 0 || (e.ColumnIndex != 1 && e.ColumnIndex != 2)) return;
            var row = grid.Rows[e.RowIndex];
            var app = row.Tag as AppEntry;
            if (app == null) return;
            string selected = Convert.ToString(row.Cells[e.ColumnIndex].Value);
            if (e.ColumnIndex == 2) SetRoute(app.Paths, selected);
            else if (selected != app.Product && selected != Unassigned) {
                AppEntry target;
                if (!destinations.TryGetValue(selected, out target) && selected != Separate) return;
                AssignProcess(app.Paths[0], target);
                // Rebuild the choices after the combo box has finished committing its edit.
                BeginInvoke(new Action(delegate {
                    if (IsDisposed || !processesPage) return;
                    grid.EndEdit();
                    RefreshApps();
                    foreach (DataGridViewRow updated in grid.Rows)
                        if (FileNames.Equals(((AppEntry)updated.Tag).Paths[0], app.Paths[0])) {
                            grid.CurrentCell = updated.Cells[0];
                            break;
                        }
                }));
            }
        };
        grid.DataError += delegate(object sender, DataGridViewDataErrorEventArgs e) { e.ThrowException = false; };
        var pages = new Panel { Dock = DockStyle.Fill };
        SetupTree();
        grid.Visible = false;
        pages.Controls.AddRange(new Control[] { grid, appView });
        root.Controls.Add(pages, 0, 3);
        var footer = Row();
        groupButton = Action("Объединить", delegate { EditGroup(); });
        bulk.Controls.Add(groupButton);
        bulk.Controls.Add(Action("Все → VPN", delegate { All("vpn"); }));
        bulk.Controls.Add(Action("Все → Интернет", delegate { All("direct"); }));
        footer.Controls.Add(bulk);
        count.AutoSize = true;
        count.Margin = new Padding(6, 8, 0, 0);
        count.ForeColor = muted;
        footer.Controls.Add(count);
        root.Controls.Add(footer, 0, 4);
        grid.SelectionChanged += delegate { if (!loading) UpdateSummary(); };
        log.Dock = DockStyle.Fill; log.Multiline = true; log.ReadOnly = true; log.ScrollBars = ScrollBars.Vertical; log.BackColor = Color.White; log.ForeColor = muted; log.Font = new Font("Consolas", 9); log.Text = "Журнал подключения\r\nПодключите VPN и включите маршрутизацию.\r\n"; root.Controls.Add(new FieldFrame(log) { Dock = DockStyle.Fill }, 0, 5);
        UpdateLogVisibility();
    }
    void AlignSearch(FieldFrame frame) {
        frame.Height = refreshButton.Height;
        int inset = Math.Max(1, (frame.Height - search.Font.Height) / 2);
        frame.Padding = new Padding(6, inset, 6, 2);
    }
    void UpdateLogVisibility() {
        log.Parent.Visible = prefs.ShowLog;
        root.RowStyles[5].Height = prefs.ShowLog ? 104 : 0;
    }
    [DllImport("dwmapi.dll")]
    static extern int DwmSetWindowAttribute(IntPtr hwnd, int attribute, ref int value, int size);
    void ThemeTitle(Form window) {
        if (!window.IsHandleCreated) return;
        int dark = prefs.DarkTheme ? 1 : 0;
        if (DwmSetWindowAttribute(window.Handle, 20, ref dark, sizeof(int)) != 0)
            DwmSetWindowAttribute(window.Handle, 19, ref dark, sizeof(int));
    }
    Color StatusColor() {
        if (statusColor == Color.Firebrick) return prefs.DarkTheme ? Color.LightSalmon : statusColor;
        if (statusColor == Color.SeaGreen) return prefs.DarkTheme ? Color.LightGreen : statusColor;
        if (statusColor == Color.DarkGoldenrod) return prefs.DarkTheme ? Color.Gold : statusColor;
        return muted;
    }
    void StyleButton(Button button, bool primary) {
        button.FlatStyle = FlatStyle.Flat;
        button.BackColor = primary ? blue : surface;
        button.ForeColor = primary ? Color.White : ink;
        button.FlatAppearance.BorderColor = primary ? blue : edge;
    }
    void UpdateTabs() {
        StyleButton(applicationsTab, !processesPage);
        StyleButton(processesTab, processesPage);
        selectionHint.Visible = !processesPage;
    }
    static void DrawArrow(Graphics graphics, Rectangle area, Color background, Color foreground) {
        using (var fill = new SolidBrush(background)) graphics.FillRectangle(fill, area);
        int x = area.Left + area.Width / 2, y = area.Top + area.Height / 2;
        using (var pen = new Pen(foreground, 1.5f))
            graphics.DrawLines(pen, new[] { new Point(x - 4, y - 2), new Point(x, y + 2), new Point(x + 4, y - 2) });
    }
    class RouteCombo : ComboBox {
        Color outline;
        public Color Outline {
            set {
                outline = value;
                SetStyle(ControlStyles.UserPaint | ControlStyles.OptimizedDoubleBuffer, !value.IsEmpty);
                Invalidate();
            }
        }
        protected override void OnPaint(PaintEventArgs e) {
            if (outline.IsEmpty) { base.OnPaint(e); return; }
            // Use the graphics owned by WinForms for this paint, including print and preview.
            var bounds = ClientRectangle;
            int width = SystemInformation.VerticalScrollBarWidth + 2;
            e.Graphics.Clear(BackColor);
            var text = new Rectangle(5, 0, Math.Max(0, bounds.Width - width - 7), bounds.Height);
            TextRenderer.DrawText(e.Graphics, Text, Font, text, ForeColor,
                TextFormatFlags.VerticalCenter | TextFormatFlags.SingleLine | TextFormatFlags.EndEllipsis | TextFormatFlags.NoPrefix);
            DrawArrow(e.Graphics, new Rectangle(bounds.Right - width, 0, width, bounds.Height), BackColor, ForeColor);
            using (var pen = new Pen(Focused ? Color.CornflowerBlue : outline))
                e.Graphics.DrawRectangle(pen, 0, 0, bounds.Width - 1, bounds.Height - 1);
        }
        protected override void OnSelectedIndexChanged(EventArgs e) {
            base.OnSelectedIndexChanged(e);
            Invalidate();
        }
        protected override void OnGotFocus(EventArgs e) { base.OnGotFocus(e); Invalidate(); }
        protected override void OnLostFocus(EventArgs e) { base.OnLostFocus(e); Invalidate(); }
    }
    class FieldFrame : Panel {
        public Color Outline;
        public FieldFrame(TextBox field) {
            SetStyle(ControlStyles.ResizeRedraw | ControlStyles.OptimizedDoubleBuffer, true);
            field.AutoSize = false;
            Size = new Size(field.Width, Math.Max(30, field.Font.Height + 12));
            Location = field.Location;
            Margin = field.Margin;
            Padding = new Padding(5, 5, 5, 4);
            field.BorderStyle = BorderStyle.None;
            field.Dock = DockStyle.Fill;
            field.GotFocus += delegate { Invalidate(); };
            field.LostFocus += delegate { Invalidate(); };
            Controls.Add(field);
        }
        protected override void OnPaint(PaintEventArgs e) {
            base.OnPaint(e);
            using (var pen = new Pen(ContainsFocus ? Color.CornflowerBlue : Outline))
                e.Graphics.DrawRectangle(pen, 0, 0, Width - 1, Height - 1);
        }
    }
    void DrawChoice(object sender, DrawItemEventArgs e) {
        var box = (ComboBox)sender;
        bool selected = (e.State & DrawItemState.Selected) != 0;
        using (var fill = new SolidBrush(selected ? selectionColor : surface))
            e.Graphics.FillRectangle(fill, e.Bounds);
        if (e.Index < 0 || e.Index >= box.Items.Count) return;
        TextRenderer.DrawText(e.Graphics, box.GetItemText(box.Items[e.Index]), box.Font, e.Bounds, ink,
            TextFormatFlags.VerticalCenter | TextFormatFlags.NoPrefix | TextFormatFlags.SingleLine | TextFormatFlags.EndEllipsis);
        e.DrawFocusRectangle();
    }
    [DllImport("uxtheme.dll", CharSet = CharSet.Unicode)]
    static extern int SetWindowTheme(IntPtr window, string name, string classes);
    [StructLayout(LayoutKind.Sequential)]
    struct ComboInfo {
        public int size;
        public Rectangle item, button;
        public int state;
        public IntPtr combo, edit, list;
    }
    [DllImport("user32.dll")]
    static extern bool GetComboBoxInfo(IntPtr combo, ref ComboInfo info);
    void ThemeNative(Control control) {
        control.HandleCreated -= NativeCreated;
        control.HandleCreated += NativeCreated;
        if (control.IsHandleCreated) NativeCreated(control, EventArgs.Empty);
    }
    void NativeCreated(object sender, EventArgs e) {
        var control = (Control)sender;
        string theme = prefs.DarkTheme ? "DarkMode_Explorer" : null;
        SetWindowTheme(control.Handle, theme, null);
        if (control is ComboBox) {
            var info = new ComboInfo { size = Marshal.SizeOf(typeof(ComboInfo)) };
            if (GetComboBoxInfo(control.Handle, ref info) && info.list != IntPtr.Zero)
                SetWindowTheme(info.list, theme, null);
        }
    }
    void ThemeControls(Control parent, Button primary) {
        foreach (Control control in parent.Controls) {
            if (control is Button) StyleButton((Button)control, control == primary);
            else if (control is Label) control.ForeColor = control.Font.Bold ? ink : muted;
            else if (control is TextBox || control is ComboBox || control is TreeView) {
                ThemeNative(control);
                control.BackColor = surface;
                control.ForeColor = control == log ? muted : ink;
                var combo = control as ComboBox;
                if (combo != null) {
                    var field = combo as RouteCombo;
                    if (field != null) field.Outline = prefs.DarkTheme ? edge : Color.Empty;
                    combo.DrawItem -= DrawChoice;
                    if (prefs.DarkTheme) combo.DrawItem += DrawChoice;
                    combo.DrawMode = prefs.DarkTheme ? DrawMode.OwnerDrawFixed : DrawMode.Normal;
                    combo.ItemHeight = combo.Font.Height + 2;
                    var style = prefs.DarkTheme ? FlatStyle.Flat : FlatStyle.Standard;
                    if (combo.FlatStyle != style) combo.FlatStyle = style;
                }
            } else if (control is Panel) {
                var frame = control as FieldFrame;
                if (frame != null) {
                    frame.BackColor = surface;
                    frame.Outline = prefs.DarkTheme ? edge : Color.FromArgb(180, 191, 208);
                }
                ThemeControls(control, primary);
            }
        }
    }
    void ThemeDialog(Form dialog, Button primary) {
        dialog.ForeColor = ink;
        dialog.BackColor = surface;
        ThemeControls(dialog, primary);
        dialog.HandleCreated += delegate { ThemeTitle(dialog); };
    }
    void ApplyTheme() {
        SuspendLayout();
        BackColor = prefs.DarkTheme ? Color.FromArgb(19, 26, 38) : Color.FromArgb(245, 247, 251);
        ForeColor = ink;
        detailPanel.BackColor = surface;
        ThemeControls(this, null);
        browserOnly.Outline = muted;
        browserOnly.Surface = surface;
        routing.Track = prefs.DarkTheme ? Color.FromArgb(94, 112, 138) : Color.FromArgb(115, 131, 153);
        UpdateTabs();
        state.ForeColor = StatusColor();
        foreach (var node in marked) node.BackColor = selectionColor;
        foreach (var scroll in grid.Controls.OfType<ScrollBar>()) ThemeNative(scroll);
        grid.BackgroundColor = grid.DefaultCellStyle.BackColor = surface;
        grid.ColumnHeadersBorderStyle = prefs.DarkTheme ? DataGridViewHeaderBorderStyle.Single : DataGridViewHeaderBorderStyle.Raised;
        grid.GridColor = prefs.DarkTheme ? edge : SystemColors.ControlDark;
        grid.ColumnHeadersDefaultCellStyle.BackColor = prefs.DarkTheme ? Color.FromArgb(48, 61, 83) : Color.FromArgb(225, 232, 243);
        grid.ColumnHeadersDefaultCellStyle.ForeColor = grid.DefaultCellStyle.ForeColor = ink;
        grid.DefaultCellStyle.SelectionBackColor = selectionColor;
        grid.DefaultCellStyle.SelectionForeColor = ink;
        grid.AlternatingRowsDefaultCellStyle.BackColor = prefs.DarkTheme ? Color.FromArgb(37, 47, 65) : Color.FromArgb(249, 250, 253);
        menu.BackColor = surface;
        menu.ForeColor = ink;
        menu.RenderMode = prefs.DarkTheme ? ToolStripRenderMode.System : ToolStripRenderMode.ManagerRenderMode;
        ThemeTitle(this);
        ResumeLayout(true);
        Invalidate(true);
    }
    void ResetGroups() {
        prefs.Groups.Clear();
        prefs.LeagueUngrouped = false;
        foreach (var pair in prefs.Catalog.ToArray()) {
            pair.Value.Separate = false;
            // Earlier versions erased the original family on split. Recover it from the EXE.
            if (pair.Value.Family != "") continue;
            prefs.Catalog.Remove(pair.Key);
            Remember(pair.Key, pair.Value.Name);
        }
        RestoreLeagueGroup();
        SavePrefs();
        RefreshApps();
    }
    void ConfirmReset(Form owner, bool groups) {
        using (var dialog = new Form { Text = groups ? "Сброс группировок" : "Сброс правил", Font = Font,
            ClientSize = new Size(484, 182), FormBorderStyle = FormBorderStyle.FixedDialog,
            StartPosition = FormStartPosition.CenterParent, MinimizeBox = false, MaximizeBox = false }) {
            var message = new Label { Location = new Point(20, 16), Size = new Size(444, 104),
                Text = groups
                    ? "Отменить ручное объединение, разделение и перенос EXE? Приложения снова сгруппируются автоматически. Список программ и правила маршрутизации сохранятся."
                    : "Удалить все индивидуальные правила, включая скрытые? Приложения будут использовать маршрут по умолчанию. Группировки сохранятся." };
            var confirm = Action("Сбросить", delegate { dialog.DialogResult = DialogResult.OK; });
            var cancel = Action("Отмена", delegate { dialog.DialogResult = DialogResult.Cancel; });
            cancel.DialogResult = DialogResult.Cancel;
            var buttons = new FlowLayoutPanel { FlowDirection = FlowDirection.RightToLeft, Location = new Point(12, 125), Size = new Size(460, 45) };
            buttons.Controls.AddRange(new Control[] { cancel, confirm });
            dialog.Controls.AddRange(new Control[] { buttons, message });
            dialog.AcceptButton = dialog.CancelButton = cancel;
            ThemeDialog(dialog, cancel);
            message.ForeColor = ink;
            if (dialog.ShowDialog(owner) != DialogResult.OK) return;
        }
        if (groups) ResetGroups();
        else All("auto");
    }
    void ShowSettings() {
        using (var dialog = new Form { Text = "Настройки", Font = Font, ClientSize = new Size(680, 584),
            FormBorderStyle = FormBorderStyle.FixedDialog, StartPosition = FormStartPosition.CenterParent,
            MinimizeBox = false, MaximizeBox = false, BackColor = Color.White, ForeColor = ink }) {
            var system = new CheckBox { Text = "Показать системные процессы", Checked = prefs.ShowSystem };
            var startup = new CheckBox { Text = "Автозапуск с Windows" };
            var close = new CheckBox { Text = "Сворачивать в трей при закрытии", Checked = prefs.CloseToTray };
            var journal = new CheckBox { Text = "Показать лог", Checked = prefs.ShowLog };
            var dark = new CheckBox { Text = "Тёмная тема", Checked = prefs.DarkTheme };
            bool enabled = false;
            try { enabled = startup.Checked = LogonTask.Enabled(); }
            catch (Exception ex) { startup.Enabled = false; Append("Автозапуск: " + ex.Message); }
            foreach (int y in new[] { 254, 397 }) {
                dialog.Controls.Add(new Panel { BackColor = edge, Location = new Point(22, y), Size = new Size(636, 1) });
            }
            var heading = Caption("Сеть", 13, true);
            heading.Location = new Point(20, 19);
            dialog.Controls.Add(heading);
            var internet = new RouteCombo { Name = "Internet" };
            var vpn = new RouteCombo { Name = "Vpn" };
            var fallback = new RouteCombo { Name = "Default" };
            var stack = new RouteCombo { Name = "TunStack" };
            var labels = new[] { "Обычный интернет", "VPN-интерфейс", "Маршрут по умолчанию", "Стек TUN" };
            int index = 0;
            foreach (var field in new[] { internet, vpn, fallback, stack }) {
                int y = 67 + index * 46;
                var label = Caption(labels[index++], 10, false);
                label.Location = new Point(20, y + 3);
                field.DropDownStyle = ComboBoxStyle.DropDownList;
                field.Location = new Point(237, y);
                field.Width = 421;
                field.DropDownWidth = 620;
                dialog.Controls.AddRange(new Control[] { label, field });
            }
            fallback.Items.AddRange(new object[] { Vpn, Direct });
            fallback.SelectedItem = prefs.Default == "direct" ? Direct : Vpn;
            fallback.DropDownWidth = fallback.Width;
            stack.Items.AddRange(new object[] { "Mixed (по умолчанию)", "gVisor" });
            stack.SelectedIndex = prefs.UseGVisor ? 1 : 0;
            stack.DropDownWidth = stack.Width;
            stack.Enabled = !browserOnly.Checked;
            var choices = adapters;
            FillAdapters(internet, choices, prefs.Internet, false, true);
            FillAdapters(vpn, choices, prefs.Vpn, true, true);
            var refresh = Action("Обновить сеть", delegate {
                choices = ActiveAdapters();
                FillAdapters(internet, choices, AdapterName(internet, prefs.Internet), false, waiting);
                FillAdapters(vpn, choices, AdapterName(vpn, prefs.Vpn), true, waiting);
            });
            refresh.Location = new Point(488, 14);
            refresh.MinimumSize = new Size(170, 35);
            dialog.Controls.Add(refresh);
            int pos = 0;
            foreach (var box in new[] { system, startup, close, journal, dark }) {
                box.AutoSize = true;
                box.Location = new Point(pos < 3 ? 22 : 390, 275 + 34 * (pos % 3));
                dialog.Controls.Add(box);
                pos++;
            }
            var cancel = Action("Отмена", delegate { dialog.Close(); });
            cancel.DialogResult = DialogResult.Cancel;
            var resetRules = Action("Сброс правил", delegate { ConfirmReset(dialog, false); });
            var resetGroups = Action("Сброс группировок", delegate { ConfirmReset(dialog, true); });
            var resetRow = new FlowLayoutPanel { Location = new Point(22, 418), Size = new Size(635, 48), WrapContents = false };
            var chromeFolder = Action("Папка расширения", delegate {
                try {
                    Bundle.Prepare();
                    Process.Start(new ProcessStartInfo(Bundle.Chrome) { UseShellExecute = true });
                } catch (Exception ex) { MessageBox.Show(dialog, ex.Message, "Расширение Chrome"); }
            });
            resetRow.Controls.AddRange(new Control[] { resetRules, resetGroups, chromeFolder });
            var note = Caption("Сброс выполняется сразу после подтверждения.", 10, false);
            note.Location = new Point(20, 466);
            dialog.Controls.AddRange(new Control[] { resetRow, note });
            var save = Action("Сохранить", delegate {
                if (startup.Checked != enabled) {
                    try { LogonTask.Set(startup.Checked); }
                    catch (Exception ex) { MessageBox.Show(dialog, ex.Message, "Автозапуск AppRoute"); return; }
                }
                string directName = AdapterName(internet, prefs.Internet);
                string vpnName = AdapterName(vpn, prefs.Vpn);
                string route = fallback.SelectedItem as string == Direct ? "direct" : "vpn";
                bool useGVisor = stack.SelectedIndex == 1;
                bool changed = prefs.Internet != directName || prefs.Vpn != vpnName || prefs.Default != route || prefs.UseGVisor != useGVisor;
                prefs.UseGVisor = useGVisor;
                adapters = choices;
                prefs.Internet = directName;
                prefs.Vpn = vpnName;
                prefs.Default = route;
                prefs.ShowSystem = system.Checked;
                prefs.CloseToTray = close.Checked;
                prefs.ShowLog = journal.Checked;
                prefs.DarkTheme = dark.Checked;
                ApplyTheme();
                if (changed) Changed(); else SavePrefs();
                UpdateLogVisibility();
                if (processesPage) RefreshApps();
                dialog.Close();
            }, true);
            var buttons = new FlowLayoutPanel { FlowDirection = FlowDirection.RightToLeft, Location = new Point(15, 526), Size = new Size(650, 47) };
            buttons.Controls.AddRange(new Control[] { cancel, save });
            dialog.Controls.Add(buttons);
            ThemeDialog(dialog, save);
            dialog.AcceptButton = save;
            dialog.CancelButton = cancel;
            dialog.ShowDialog(this);
        }
    }
    void LoadPrefs() {
        try {
            string file = Path.Combine(folder, "settings.json");
            if (File.Exists(file)) { prefs = new JavaScriptSerializer().Deserialize<Preferences>(File.ReadAllText(file)); prefs.Apps = new Dictionary<string, string>(prefs.Apps, StringComparer.OrdinalIgnoreCase); }
        } catch { prefs = new Preferences(); }
        if (prefs.Catalog != null) prefs.Catalog = new Dictionary<string, CatalogItem>(prefs.Catalog, FileNames);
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
    bool NetworkReady() {
        return prefs.Internet != prefs.Vpn && adapters.Any(a => a.Nic.Name == prefs.Internet)
            && adapters.Any(a => a.Nic.Name == prefs.Vpn);
    }
    static bool IsVpn(Adapter a) {
        return a.Nic.Name.Equals("AmneziaVPN", StringComparison.OrdinalIgnoreCase) ||
            a.Nic.Description.IndexOf("WireGuard", StringComparison.OrdinalIgnoreCase) >= 0 ||
            a.Nic.Description.IndexOf("OpenVPN", StringComparison.OrdinalIgnoreCase) >= 0 ||
            a.Nic.Description.IndexOf("TAP-Windows", StringComparison.OrdinalIgnoreCase) >= 0;
    }
    static List<Adapter> ActiveAdapters() {
        return NetworkInterface.GetAllNetworkInterfaces().Where(n =>
            n.OperationalStatus == OperationalStatus.Up && n.NetworkInterfaceType != NetworkInterfaceType.Loopback &&
            n.Name != "AppRoute" && n.GetIPProperties().UnicastAddresses.Any(a =>
                a.Address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork))
            .Select(n => new Adapter { Nic = n }).ToList();
    }
    static Adapter FindAdapter(List<Adapter> list, string name, bool vpn, bool keepMissing) {
        var match = list.FirstOrDefault(a => a.Nic.Name == name);
        if (match != null || (keepMissing && !string.IsNullOrEmpty(name))) return match;
        return vpn ? list.FirstOrDefault(IsVpn) : list.FirstOrDefault(a =>
            a.Nic.GetIPProperties().GatewayAddresses.Any(g => g.Address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork)
            && !IsVpn(a) && !a.Nic.Description.Contains("Radmin"));
    }
    void LoadAdapters() {
        adapters = ActiveAdapters();
        var internet = FindAdapter(adapters, prefs.Internet, false, waiting);
        var vpn = FindAdapter(adapters, prefs.Vpn, true, waiting);
        if (internet != null) prefs.Internet = internet.Nic.Name;
        if (vpn != null) prefs.Vpn = vpn.Nic.Name;
        if (!waiting) SavePrefs();
    }
    static string AdapterName(ComboBox box, string original) {
        var adapter = box.SelectedItem as Adapter;
        return adapter == null ? original : adapter.Nic.Name;
    }
    static void FillAdapters(ComboBox box, List<Adapter> list, string name, bool vpn, bool keepMissing) {
        box.Items.Clear();
        foreach (var adapter in list) box.Items.Add(adapter);
        box.SelectedItem = FindAdapter(list, name, vpn, keepMissing);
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
    static readonly string WindowsRoot = Environment.GetFolderPath(Environment.SpecialFolder.Windows)
        .TrimEnd(Path.DirectorySeparatorChar) + Path.DirectorySeparatorChar;
    static bool IsWindowsPath(string path) {
        return path.StartsWith(WindowsRoot, StringComparison.OrdinalIgnoreCase);
    }
    void SwitchPage(bool processes) {
        if (processesPage == processes) return;
        grid.EndEdit();
        processesPage = processes;
        loading = true;
        string previous = search.Text;
        search.Text = otherSearch;
        otherSearch = previous;
        loading = false;
        UpdateTabs();
        refreshButton.Text = processes ? "Обновить процессы" : "Обновить список";
        appView.Visible = !processes;
        grid.Visible = processes;
        bulk.Visible = !processes;
        RefreshApps();
    }

    // Keep both views of the same snapshot so filtering never needs another process scan.
    readonly Dictionary<string, int> allCounts = new Dictionary<string, int>(FileNames);
    readonly Dictionary<string, int> userCounts = new Dictionary<string, int>(FileNames);
    readonly HashSet<string> services = new HashSet<string>(FileNames);
    void ReadProcesses() {
        allCounts.Clear();
        userCounts.Clear();
        services.Clear();
        foreach (var process in Process.GetProcesses()) {
            using (process) {
                try {
                    string path = Native.GetProcessImagePath(process.Id);
                    if (HiddenPath(path)) continue;
                    int existing;
                    allCounts.TryGetValue(path, out existing);
                    allCounts[path] = existing + 1;
                    if (IsWindowsPath(path)) continue;
                    if (process.SessionId == 0) {
                        services.Add(path);
                        continue;
                    }
                    userCounts.TryGetValue(path, out existing);
                    userCounts[path] = existing + 1;
                } catch (InvalidOperationException) { }
                catch (System.ComponentModel.Win32Exception) { }
            }
        }
        services.ExceptWith(userCounts.Keys);
    }
    static int ProcessCount(string[] paths, Dictionary<string, int> counts) {
        int total = 0, n;
        foreach (string path in paths) if (counts.TryGetValue(path, out n)) total += n;
        return total;
    }
    // Only inspect local executable targets. Never launch a shortcut or its arguments.
    static Dictionary<string, string> StartMenu() {
        var result = new Dictionary<string, string>(FileNames);
        var type = Type.GetTypeFromProgID("WScript.Shell");
        if (type == null) return result;
        dynamic shell = Activator.CreateInstance(type);
        try {
            foreach (var location in new[] { Environment.SpecialFolder.Programs, Environment.SpecialFolder.CommonPrograms }) {
                string root = Environment.GetFolderPath(location);
                if (!Directory.Exists(root)) continue;
                var folders = new Stack<string>();
                folders.Push(root);
                while (folders.Count > 0) {
                    string dir = folders.Pop();
                    try {
                        foreach (var sub in Directory.GetDirectories(dir))
                            if ((File.GetAttributes(sub) & FileAttributes.ReparsePoint) == 0) folders.Push(sub);
                        foreach (string link in Directory.GetFiles(dir, "*.lnk")) {
                            dynamic shortcut = null;
                            try {
                                shortcut = shell.CreateShortcut(link);
                                string path = shortcut.TargetPath;
                                if (string.IsNullOrEmpty(path) || path.Length < 4 || path[1] != ':' || path[2] != '\\'
                                    || !path.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)
                                    || IsWindowsPath(path) || HiddenPath(path) || !File.Exists(path)) continue;
                                string exe = Path.GetFileNameWithoutExtension(path);
                                if (exe.StartsWith("unins", StringComparison.OrdinalIgnoreCase) || FileNames.Equals(exe, "setup")) continue;
                                if (!result.ContainsKey(path)) result[path] = Path.GetFileNameWithoutExtension(link);
                            } catch (COMException) { }
                            catch (ArgumentException) { }
                            finally { if (shortcut != null) Marshal.ReleaseComObject(shortcut); }
                        }
                    } catch (IOException) { }
                    catch (UnauthorizedAccessException) { }
                }
            }
        } finally { Marshal.ReleaseComObject(shell); }
        return result;
    }
    void Remember(string path, string title) {
        if (HiddenPath(path) || prefs.Catalog.ContainsKey(path)) return;
        var item = new CatalogItem { Name = title ?? Path.GetFileNameWithoutExtension(path) };
        prefs.Catalog.Add(path, item);
        if (IsWindowsPath(path)) return;
        string directory = Path.GetDirectoryName(path);
        string packageRoot = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "WindowsApps") + "\\";
        if (path.StartsWith(packageRoot, StringComparison.OrdinalIgnoreCase)) {
            int end = path.IndexOf('\\', packageRoot.Length);
            if (end > packageRoot.Length) item.Family = path.Substring(0, end);
        }
        try {
            var info = FileVersionInfo.GetVersionInfo(path);
            if (!string.IsNullOrWhiteSpace(info.ProductName)) {
                string product = info.ProductName.Trim();
                if (product.Contains("Microsoft® Windows®") || product == "Microsoft Office") {
                    if (title == null && !string.IsNullOrWhiteSpace(info.FileDescription)) item.Name = info.FileDescription.Trim();
                    return;
                }
                item.Name = product;
                if (item.Family == null && !string.IsNullOrWhiteSpace(info.CompanyName)) {
                    // Electron installers often put the same product in app-1.2.3 subfolders.
                    string leaf = Path.GetFileName(directory);
                    Version version;
                    if (leaf.StartsWith("app-", StringComparison.OrdinalIgnoreCase) && Version.TryParse(leaf.Substring(4), out version))
                        directory = Path.GetDirectoryName(directory);
                    item.Family = directory + "|" + info.CompanyName.Trim() + "|" + product;
                }
            }
        } catch (IOException) { }
        catch (UnauthorizedAccessException) { }
        catch (System.ComponentModel.Win32Exception) { }
    }
    void ScanCatalog(Dictionary<string, int> counts, HashSet<string> services) {
        if (prefs.Catalog == null) prefs.Catalog = new Dictionary<string, CatalogItem>(FileNames);
        try {
            foreach (var link in StartMenu())
                if (!services.Contains(link.Key)) Remember(link.Key, link.Value);
        } catch (COMException ex) { Append("Меню «Пуск» недоступно: " + ex.Message); }
        catch (UnauthorizedAccessException ex) { Append("Нет доступа к меню «Пуск»: " + ex.Message); }
        foreach (string path in counts.Keys) Remember(path, null);
        foreach (string path in prefs.Apps.Keys)
            if (!IsWindowsPath(path) && !services.Contains(path)) Remember(path, null);
        RestoreLeagueGroup();
        SavePrefs();
    }
    void RestoreLeagueGroup() {
        if (!prefs.LeagueUngrouped && !prefs.Groups.ContainsKey("League of Legends")) {
            foreach (string path in prefs.Catalog.Keys)
                if (AddLeagueGroup(path)) break;
        }
        foreach (string path in prefs.Groups.Values.SelectMany(paths => paths)) Remember(path, null);
    }
    static string ProductKey(string name) {
        return name.Replace(" ", "").Replace("-", "").Replace("_", "");
    }
    static string AutomaticFamily(string path, CatalogItem item) {
        // Older settings used an empty key to record an explicit split.
        if (item.Separate || item.Family == "") return path;
        string folder = Path.GetDirectoryName(path);
        string exe = ProductKey(Path.GetFileNameWithoutExtension(path));
        if (exe.StartsWith("RiotClient", StringComparison.OrdinalIgnoreCase) &&
            (item.Family != null || FileNames.Equals(exe, "RiotClientCrashHandler"))) {
            for (string dir = folder; !string.IsNullOrEmpty(dir); dir = Path.GetDirectoryName(dir))
                if (FileNames.Equals(ProductKey(Path.GetFileName(dir)), "RiotClient")) return dir + "|Riot Client";
        }
        if (item.Family == null) return path;
        string[] parts = item.Family.Split('|');
        if (parts.Length != 3) return item.Family; // Windows package
        // Match a product's own installation folder, including helpers in nested/versioned directories.
        string product = ProductKey(parts[2]);
        for (string dir = parts[0]; !string.IsNullOrEmpty(dir); dir = Path.GetDirectoryName(dir)) {
            string root = ProductKey(Path.GetFileName(dir));
            if (root.Length < 3 || !product.StartsWith(root, StringComparison.OrdinalIgnoreCase)) continue;
            string suffix = product.Substring(root.Length);
            if (suffix.Length == 0 || HelperSuffixes.Contains(suffix, FileNames))
                return dir + "|" + parts[1] + "|" + root;
        }
        return item.Family;
    }
    static readonly string[] HelperSuffixes = {
        "Helper", "SystemHelper", "CrashHandler", "Updater", "Service", "SyncService", "Renderer", "WebHelper"
    };
    void CreateGroup(string name, List<AppEntry> selected) {
        string[] paths = selected.SelectMany(a => a.Paths).Distinct(FileNames).ToArray();
        foreach (string path in paths) Remember(path, null);
        foreach (var app in selected)
            if (app.Group != null) prefs.Groups.Remove(app.Group);
        prefs.Groups.Add(name, paths);
        SavePrefs();
        search.Clear();
        RefreshApps();
        foreach (TreeNode node in tree.Nodes) {
            if (((AppEntry)node.Tag).Group != name) continue;
            tree.SelectedNode = node;
            node.EnsureVisible();
            SelectNode(node, false);
            break;
        }
    }
    Dictionary<string, string> BuildDestinations(List<AppEntry> entries) {
        destinations.Clear();
        var products = new Dictionary<string, string>(FileNames);
        var names = entries.ToLookup(a => a.Name, FileNames);
        foreach (var app in entries.OrderBy(a => a.Name)) {
            string label = app.Name;
            if (names[app.Name].Count() > 1)
                label += " · " + app.Paths[0];
            string unique = label;
            for (int i = 2; destinations.ContainsKey(unique) || unique == Separate || unique == Unassigned; i++)
                unique = label + " (" + i + ")";
            destinations.Add(unique, app);
            foreach (string path in app.Paths) products[path] = unique;
        }
        return products;
    }
    void AssignProcess(string path, AppEntry target) {
        if (target != null && target.Paths.Contains(path, FileNames)) return;
        Remember(path, null);
        foreach (var pair in prefs.Groups.ToArray()) {
            if (!pair.Value.Contains(path, FileNames)) continue;
            string[] rest = pair.Value.Where(p => !FileNames.Equals(p, path)).ToArray();
            if (rest.Length == 0) prefs.Groups.Remove(pair.Key);
            else prefs.Groups[pair.Key] = rest;
        }
        if (target == null) {
            prefs.Catalog[path].Separate = true;
        } else {
            string name = target.Group ?? target.Name;
            if (target.Group == null) {
                for (int i = 2; prefs.Groups.Keys.Contains(name, FileNames); i++)
                    name = target.Name + " (" + i + ")";
            }
            prefs.Groups[name] = target.Paths.Concat(new[] { path }).ToArray();
        }
        SavePrefs();
    }
    void RefreshApps(bool scan = false) {
        if (scan || prefs.Catalog == null) ScanCatalog(userCounts, services);
        var counts = processesPage && !prefs.ShowSystem ? userCounts : allCounts;
        var members = new Dictionary<string, string>(FileNames);
        var entries = new List<AppEntry>();
        foreach (var group in prefs.Groups) {
            foreach (string path in group.Value) members[path] = group.Key;
            if (!group.Value.Any(HiddenPath))
                entries.Add(new AppEntry { Name = group.Key, Group = group.Key, Paths = group.Value, Count = ProcessCount(group.Value, counts) });
        }
        // Named groups override automatic families. Keep individual EXEs editable on the process page.
        var remaining = prefs.Catalog.Where(pair => !members.ContainsKey(pair.Key) && !HiddenPath(pair.Key));
        foreach (var family in remaining.GroupBy(pair => AutomaticFamily(pair.Key, pair.Value), FileNames)) {
            string[] paths = family.Select(pair => pair.Key).OrderBy(path => path.Length).ToArray();
            var first = prefs.Catalog[paths[0]];
            string product = first.Separate ? Path.GetFileNameWithoutExtension(paths[0]) : first.Name;
            if (family.Key.EndsWith("|Riot Client", StringComparison.OrdinalIgnoreCase)) product = "Riot Client";
            entries.Add(new AppEntry { Name = product, Paths = paths, Count = ProcessCount(paths, counts) });
        }
        if (processesPage) {
            var products = BuildDestinations(entries);
            entries.Clear();
            var known = counts.Keys.Union(prefs.Apps.Keys, FileNames).Union(products.Keys, FileNames);
            foreach (string path in known) {
                if (HiddenPath(path) || (!prefs.ShowSystem && (IsWindowsPath(path) || services.Contains(path)))) continue;
                string group, product;
                members.TryGetValue(path, out group);
                products.TryGetValue(path, out product);
                int running;
                counts.TryGetValue(path, out running);
                entries.Add(new AppEntry { Name = Path.GetFileName(path), Group = group, Product = product ?? Unassigned, Paths = new[] { path }, Count = running });
            }
        }
        apps = entries.OrderByDescending(a => a.Count > 0).ThenBy(a => a.Name).ToList();
        Render();
    }
    Bitmap AppIcon(string path) {
        Bitmap image;
        if (icons.TryGetValue(path, out image)) return image;
        try {
            using (var icon = Icon.ExtractAssociatedIcon(path)) {
                if (icon != null) image = icon.ToBitmap();
            }
        } catch (ArgumentException) { }
        catch (IOException) { }
        catch (UnauthorizedAccessException) { }
        catch (System.ComponentModel.Win32Exception) { }
        if (image == null) image = SystemIcons.Application.ToBitmap();
        icons[path] = image;
        return image;
    }
    string Choice(string path) {
        string route;
        if (!prefs.Apps.TryGetValue(path, out route)) return Auto;
        return route == "vpn" ? Vpn : Direct;
    }
    void SetupTree() {
        appView.Dock = DockStyle.Fill;
        appView.ColumnCount = 2;
        appView.RowCount = 1;
        appView.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 54));
        appView.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 46));
        tree.Dock = DockStyle.Fill;
        tree.Margin = new Padding(0, 0, 8, 0);
        tree.ImageList = treeIcons;
        tree.ItemHeight = 34;
        tree.Indent = 24;
        tree.BorderStyle = BorderStyle.None;
        tree.ForeColor = ink;
        tree.ShowNodeToolTips = true;
        tree.HideSelection = false;
        tree.NodeMouseClick += delegate(object sender, TreeNodeMouseClickEventArgs e) {
            if (e.Button != MouseButtons.Left) return;
            tree.SelectedNode = e.Node;
            SelectNode(e.Node, (ModifierKeys & Keys.Control) != 0);
        };
        tree.AfterCollapse += delegate(object sender, TreeViewEventArgs e) {
            if (!loading && marked.Any(n => n.Parent == e.Node)) {
                tree.SelectedNode = e.Node;
                SelectNode(e.Node, false);
            }
        };
        tree.AfterSelect += delegate(object sender, TreeViewEventArgs e) {
            if (!loading && e.Action == TreeViewAction.ByKeyboard) SelectNode(e.Node, false);
        };
        appView.Controls.Add(tree, 0, 0);
        var panel = detailPanel = new TableLayoutPanel { Dock = DockStyle.Fill, BackColor = Color.White, Margin = Padding.Empty,
            Padding = new Padding(18, 12, 18, 12), ColumnCount = 1, RowCount = 5 };
        panel.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        foreach (int height in new[] { 36, 24, 44, 26 }) panel.RowStyles.Add(new RowStyle(SizeType.Absolute, height));
        panel.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
        detailName.Dock = detailInfo.Dock = DockStyle.Fill;
        detailName.AutoEllipsis = true;
        detailName.Font = new Font("Segoe UI", 13, FontStyle.Bold);
        detailInfo.ForeColor = muted;
        treeRoute.DropDownStyle = ComboBoxStyle.DropDownList;
        treeRoute.Dock = DockStyle.Fill;
        treeRoute.Items.AddRange(new object[] { Auto, Vpn, Direct });
        treeRoute.SelectionChangeCommitted += delegate {
            string choice = Convert.ToString(treeRoute.SelectedItem);
            if (choice == Mixed) return;
            SetRoute(Selection().SelectMany(a => a.Paths), choice);
            foreach (TreeNode node in marked) {
                UpdateNodeLabel(node);
                if (node.Parent != null) UpdateNodeLabel(node.Parent);
                else foreach (TreeNode child in node.Nodes) UpdateNodeLabel(child);
            }
            UpdateDetails();
        };
        details.Dock = DockStyle.Fill;
        details.Multiline = details.ReadOnly = true;
        details.ScrollBars = ScrollBars.Vertical;
        details.BackColor = Color.White;
        details.BorderStyle = BorderStyle.None;
        details.ForeColor = ink;
        panel.Controls.Add(detailName, 0, 0);
        panel.Controls.Add(Caption("Маршрут", 10, false), 0, 1);
        panel.Controls.Add(treeRoute, 0, 2);
        panel.Controls.Add(detailInfo, 0, 3);
        panel.Controls.Add(details, 0, 4);
        appView.Controls.Add(panel, 1, 0);
    }
    void SetRoute(IEnumerable<string> paths, string choice) {
        if (choice != Auto && choice != Vpn && choice != Direct) return;
        foreach (string path in paths) {
            if (choice == Auto) prefs.Apps.Remove(path);
            else prefs.Apps[path] = choice == Vpn ? "vpn" : "direct";
        }
        if (activeBrowserOnly && browserOnly.Checked) SavePrefs();
        else Changed();
        UpdateSummary();
    }
    List<AppEntry> Selection() {
        if (processesPage) return grid.SelectedRows.Cast<DataGridViewRow>().Select(r => r.Tag as AppEntry).Where(a => a != null).ToList();
        return marked.Select(n => (AppEntry)n.Tag).ToList();
    }
    void SelectNode(TreeNode node, bool extend) {
        if (loading || node == null) return;
        if (!extend || node.Parent != null || marked.Any(n => n.Parent != null)) {
            foreach (var old in marked) old.BackColor = Color.Empty;
            marked.Clear();
        }
        if (marked.Count > 1 && marked.Remove(node)) {
            node.BackColor = Color.Empty;
            tree.SelectedNode = marked.First();
        } else {
            marked.Add(node);
            node.BackColor = selectionColor;
        }
        UpdateDetails();
        UpdateSummary();
    }
    void UpdateDetails() {
        var selected = Selection();
        var paths = selected.SelectMany(a => a.Paths).ToArray();
        detailName.Text = selected.Count == 0 ? "Нет совпадений" : selected.Count == 1 ? selected[0].Name : "Выбрано приложений " + selected.Count;
        detailInfo.Text = paths.Length == 0 ? "" : "Файлы EXE · " + paths.Length;
        details.Text = string.Join("\r\n\r\n", paths);
        var routes = paths.Select(Choice).Distinct().ToList();
        treeRoute.Enabled = routes.Count > 0;
        treeRoute.Items.Remove(Mixed);
        if (routes.Count > 1) treeRoute.Items.Add(Mixed);
        treeRoute.SelectedItem = routes.Count > 1 ? Mixed : routes.FirstOrDefault();
    }
    static void SetNodeTip(TreeNode node) {
        var app = (AppEntry)node.Tag;
        node.ToolTipText = "Запущено экземпляров: " + app.Count + (node.Parent == null ? "" : "\r\n" + app.Paths[0]);
    }
    void UpdateNodeLabel(TreeNode node) {
        var app = (AppEntry)node.Tag;
        var routes = app.Paths.Select(Choice).Distinct().ToList();
        string route = routes.Count > 1 ? Mixed : routes[0];
        node.Text = route == Auto ? app.Name : app.Name + "   ·   " + route;
    }
    TreeNode AppNode(AppEntry app) {
        string path = app.Paths[0];
        if (!treeIcons.Images.ContainsKey(path)) treeIcons.Images.Add(path, AppIcon(path));
        var node = new TreeNode(app.Name) { Tag = app, ImageKey = path, SelectedImageKey = path };
        UpdateNodeLabel(node);
        SetNodeTip(node);
        return node;
    }
    bool Matches(AppEntry app, string query) {
        return app.Name.IndexOf(query, StringComparison.OrdinalIgnoreCase) >= 0 ||
            (app.Product ?? "").IndexOf(query, StringComparison.OrdinalIgnoreCase) >= 0 ||
            app.Paths.Any(path => path.IndexOf(query, StringComparison.OrdinalIgnoreCase) >= 0);
    }
    void RenderTree(string query) {
        var expanded = new HashSet<string>(tree.Nodes.Cast<TreeNode>().Where(n => n.IsExpanded)
            .Select(n => ((AppEntry)n.Tag).Paths[0]), FileNames);
        string previous = tree.SelectedNode == null ? null : ((AppEntry)tree.SelectedNode.Tag).Paths[0];
        bool fileSelected = tree.SelectedNode != null && tree.SelectedNode.Parent != null;
        marked.Clear();
        tree.BeginUpdate();
        tree.Nodes.Clear();
        foreach (var app in apps.Where(a => Matches(a, query))) {
            var node = AppNode(app);
            tree.Nodes.Add(node);
            foreach (string path in app.Paths) {
                int running;
                allCounts.TryGetValue(path, out running);
                var file = AppNode(new AppEntry { Name = Path.GetFileName(path), Paths = new[] { path }, Count = running });
                node.Nodes.Add(file);
                SetNodeTip(file);
            }
            if (expanded.Contains(app.Paths[0]) || (query.Length > 0 && app.Name.IndexOf(query, StringComparison.OrdinalIgnoreCase) < 0))
                node.Expand();
            int index = Array.FindIndex(app.Paths, path => FileNames.Equals(previous, path));
            if (index >= 0) tree.SelectedNode = fileSelected ? node.Nodes[index] : node;
        }
        if (tree.SelectedNode == null && tree.Nodes.Count > 0) tree.SelectedNode = tree.Nodes[0];
        if (tree.SelectedNode != null) {
            marked.Add(tree.SelectedNode);
            tree.SelectedNode.BackColor = selectionColor;
        }
        tree.EndUpdate();
        UpdateDetails();
    }
    void RenderProcesses(string query) {
        grid.Rows.Clear();
        var column = (DataGridViewComboBoxColumn)grid.Columns[1];
        column.Items.Clear();
        column.Items.Add(Separate);
        if (destinations.Count > 0) column.Items.AddRange(destinations.Keys.OrderBy(n => n).Cast<object>().ToArray());
        foreach (var app in apps.Where(a => Matches(a, query))) {
            var row = grid.Rows[grid.Rows.Add(app.Name, null, Choice(app.Paths[0]), app.Paths[0])];
            row.Tag = app;
            if (app.Count == 0) row.DefaultCellStyle.ForeColor = muted;
            row.Cells[0].ToolTipText = app.Count == 0 ? "Не запущен при последнем обновлении" : "Запущено экземпляров: " + app.Count;
            var cell = (DataGridViewComboBoxCell)row.Cells[1];
            if (app.Product == Unassigned) cell.Items.Insert(0, Unassigned);
            cell.Value = app.Product;
        }
    }
    void Render() {
        if (loading) return;
        loading = true;
        try {
            if (processesPage) RenderProcesses(search.Text.Trim());
            else RenderTree(search.Text.Trim());
        } finally { loading = false; }
        UpdateSummary();
    }
    void UpdateSummary() {
        var selected = Selection();
        if (processesPage) {
            count.Text = "Файлов EXE " + grid.Rows.Count + " · Приглушённый текст — процесс не был запущен при обновлении";
        } else {
            bool split = selected.Count == 1 && selected[0].IsGroup;
            groupButton.Text = split ? "Разгруппировать" : "Объединить";
            groupButton.Enabled = split || selected.Count > 1;
            count.Text = "Приложений " + tree.Nodes.Count + " · Правил " + prefs.Apps.Count;
        }
        if (browserOnly.Checked && !processesPage) count.Text += " · Только Chrome";
    }
    void EditGroup() {
        if (processesPage) return;
        var selected = Selection();
        if (selected.Count == 1 && selected[0].IsGroup) {
            if (selected[0].Group != null) prefs.Groups.Remove(selected[0].Group);
            foreach (string path in selected[0].Paths) {
                prefs.Catalog[path].Separate = true;
            }
            if (selected[0].Group == "League of Legends") prefs.LeagueUngrouped = true;
        } else {
            if (selected.Count < 2) return;
            var replaced = new HashSet<string>(selected.Where(a => a.Group != null).Select(a => a.Group), FileNames);
            using (var dialog = new Form { Text = "Название группы", Font = Font, ClientSize = new Size(390, 105),
                    FormBorderStyle = FormBorderStyle.FixedDialog, StartPosition = FormStartPosition.CenterParent,
                    MinimizeBox = false, MaximizeBox = false }) {
                var name = new TextBox { Left = 15, Top = 14, Width = 360, MaxLength = 70 };
                name.Text = selected.OrderByDescending(a => a.Group != null).ThenBy(a => a.Name.Length).First().Name;
                name.SelectAll();
                var ok = new Button { Left = 160, Top = 55, Width = 105, Height = 34, Text = "Создать", DialogResult = DialogResult.OK };
                var cancel = new Button { Left = 270, Top = 55, Width = 105, Height = 34, Text = "Отмена", DialogResult = DialogResult.Cancel };
                dialog.Controls.AddRange(new Control[] { new FieldFrame(name), ok, cancel });
                ThemeDialog(dialog, ok);
                dialog.AcceptButton = ok;
                dialog.CancelButton = cancel;
                while (dialog.ShowDialog(this) == DialogResult.OK) {
                    string label = name.Text.Trim();
                    if (label.Length > 0 && (replaced.Contains(label) || !prefs.Groups.Keys.Contains(label, FileNames))) {
                        CreateGroup(label, selected);
                        return;
                    }
                    MessageBox.Show(this, "Введите уникальное название группы.");
                }
                return;
            }
        }
        SavePrefs();
        search.Clear();
        RefreshApps();
    }

    void All(string mode) {
        prefs.Apps.Clear();
        if (mode != "auto") prefs.Default = mode;
        Changed(); RefreshApps();
    }
    void Changed() {
        SavePrefs();
        if (child == null) return;
        // Coalesce rapid edits into one engine restart. Stopping routing cancels the pending reload.
        reloadTimer.Stop();
        reloadTimer.Start();
        Status("Обновление маршрутов…", muted);
    }
    void ShowActiveStatus() {
        Status("Маршрутизация включена", Color.SeaGreen);
    }
    void Status(string text, Color color) {
        routing.Checked = waiting || child != null;
        routing.AccessibleDescription = text;
        state.Text = text;
        statusColor = color;
        state.ForeColor = StatusColor();
        tray.Text = "AppRoute · " + text;
    }
    void Append(string line) {
        if (IsDisposed || Disposing) return;
        if (InvokeRequired) { try { BeginInvoke(new Action<string>(Append), line); } catch { } return; }
        if (log.TextLength > 50000) log.Text = log.Text.Substring(log.TextLength - 25000);
        log.AppendText(line + Environment.NewLine);
    }
    void StartEngine(bool reload = false) {
        if (reload && child == null) return;
        if (!reload && child != null) return;
        startupTimer.Stop();
        waiting = false;
        Process previous = child;
        try {
            if (!NetworkReady()) throw new InvalidOperationException("Подключите VPN. В настройках в разделе «Сеть» нажмите «Обновить сеть» и выберите два разных активных интерфейса.");
            if (!File.Exists(engine) || !File.Exists(Path.Combine(Path.GetDirectoryName(engine), "wintun.dll"))) Bundle.Prepare();
            if (!reload) SavePrefs();
            string dns = null;
            if (!browserOnly.Checked && prefs.Default == "direct") {
                var nic = NetworkInterface.GetAllNetworkInterfaces().First(n => n.Name == prefs.Internet);
                var address = nic.GetIPProperties().DnsAddresses.FirstOrDefault(ip =>
                    ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork &&
                    !System.Net.IPAddress.IsLoopback(ip) && !ip.Equals(System.Net.IPAddress.Any));
                if (address != null) dns = address.ToString();
            }
            string json = Configuration.Build(prefs, browserOnly.Checked, dns);
            if (reload && json == activeConfig) { ShowActiveStatus(); return; }
            string config = Path.Combine(folder, "routing.json");
            string candidate = Path.Combine(folder, "routing.pending.json");
            // Keep the current engine running until the replacement passes validation.
            try {
                File.WriteAllText(candidate, json, new UTF8Encoding(false));
                using (var check = Process.Start(new ProcessStartInfo(engine, "check -c \"" + candidate + "\"") {
                    WorkingDirectory = Path.GetDirectoryName(engine),
                    UseShellExecute = false, CreateNoWindow = true, RedirectStandardError = true })) {
                    string error = check.StandardError.ReadToEnd();
                    check.WaitForExit();
                    if (check.ExitCode != 0) throw new InvalidOperationException(error);
                }
                if (File.Exists(config)) File.Replace(candidate, config, null);
                else File.Move(candidate, config);
            } finally { if (File.Exists(candidate)) File.Delete(candidate); }
            if (reload) StopEngine();
            string args = " -c \"" + config + "\"";
            var p = new Process {
                StartInfo = new ProcessStartInfo(engine, "run" + args) {
                    UseShellExecute = false,
                    CreateNoWindow = true,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true,
                    WorkingDirectory = Path.GetDirectoryName(engine)
                },
                EnableRaisingEvents = true
            };
            p.OutputDataReceived += delegate(object s, DataReceivedEventArgs e) { EngineLine(p, e.Data); }; p.ErrorDataReceived += delegate(object s, DataReceivedEventArgs e) { EngineLine(p, e.Data); };
            p.Exited += delegate {
                try { BeginInvoke(new Action(delegate {
                    if (child != p) return;
                    reloadTimer.Stop();
                    child = null;
                    Status("Маршрутизация остановлена", Color.Firebrick);
                    Append("Код завершения: " + p.ExitCode);
                    p.Dispose();
                })); } catch (InvalidOperationException) { }
            };
            child = p;
            p.Start();
            if (job != IntPtr.Zero) Native.AssignProcessToJobObject(job, p.Handle);
            p.BeginOutputReadLine();
            p.BeginErrorReadLine();
            activeConfig = json;
            activeBrowserOnly = browserOnly.Checked;
            Status("Запуск маршрутизации…", muted);
            if (!browserOnly.Checked) Append(dns == null ? "DNS: без перехвата AppRoute" : "DNS через " + prefs.Internet + ": " + dns);
            Append("Интерфейсы: " + prefs.Internet + " / " + prefs.Vpn);
            if (!browserOnly.Checked) Append("Маршрут по умолчанию: " + prefs.Default + ". AmneziaVPN-service.exe: direct.");
        } catch (Exception ex) {
            bool kept = previous != null && previous == child;
            if (!kept) StopEngine();
            string status = kept ? "Действуют прежние маршруты" : "Маршрутизация не запущена";
            Status(status, Color.Firebrick);
            Append(status + ". " + ex.Message);
            MessageBox.Show(this, ex.Message, status, MessageBoxButtons.OK, MessageBoxIcon.Error);
        }
    }
    void EngineLine(Process p, string line) {
        if (line == null) return;
        Append(line);
        if (line.IndexOf("sing-box started", StringComparison.OrdinalIgnoreCase) >= 0)
            try { BeginInvoke(new Action(delegate { if (child == p && !reloadTimer.Enabled) ShowActiveStatus(); })); }
            catch (InvalidOperationException) { }
    }
    void StopEngine() {
        reloadTimer.Stop();
        startupTimer.Stop();
        waiting = false;
        var p = child; child = null;
        if (p != null) try { if (!p.HasExited) { Native.Interrupt(p.Id); if (!p.WaitForExit(3500)) { p.Kill(); p.WaitForExit(3500); } } } catch (Exception ex) { Append(ex.Message); } finally { p.Dispose(); }
        activeConfig = null;
        Status("Маршрутизация выключена", muted);
    }
    protected override void Dispose(bool disposing) {
        if (disposing && !IsDisposed) {
            StopEngine();
            if (job != IntPtr.Zero) { Native.CloseHandle(job); job = IntPtr.Zero; }
            startupTimer.Dispose();
            reloadTimer.Dispose();
            treeIcons.Dispose();
            foreach (var icon in icons.Values) icon.Dispose();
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
            // A UI thread failure must fail the smoke test without opening a desktop error dialog.
            Application.SetUnhandledExceptionMode(UnhandledExceptionMode.CatchException);
            Application.ThreadException += delegate(object sender, System.Threading.ThreadExceptionEventArgs error) {
                try { File.WriteAllText(args[1] + ".error.txt", error.Exception.ToString()); }
                finally { Environment.Exit(1); }
            };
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
            try { Bundle.Prepare(); }
            catch (Exception ex) {
                MessageBox.Show("Не удалось подготовить компоненты AppRoute.\n" + ex.Message,
                    "AppRoute", MessageBoxButtons.OK, MessageBoxIcon.Error);
                Environment.ExitCode = 1;
                return;
            }
            Application.Run(new RouterForm(null, atLogon));
        }
    }
}


