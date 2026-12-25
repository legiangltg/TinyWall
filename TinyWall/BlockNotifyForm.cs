using DarkModeForms;
using System;
using System.Collections.Generic;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace pylorak.TinyWall
{
    internal enum BlockPromptDecision
    {
        Dismiss = 0,
        AllowPermanent = 1,
        Allow5Minutes = 2,
        HardBlock = 3,
        IgnoreApp = 4
    }

    internal sealed class BlockNotifyForm : Form
    {
        private static readonly HttpClient GeoIpHttpClient = new() { Timeout = TimeSpan.FromSeconds(3) };

        private readonly System.Windows.Forms.Timer CloseTimer;
        private readonly CancellationTokenSource LookupCts = new();
        private int RemainingSeconds = 20;
        private readonly Button btnDismiss;
        private readonly Label lblDomain;
        private readonly Label lblGeo;
        private readonly ToolTip tip;
        private readonly DarkModeCS? DarkMode;

        internal BlockPromptDecision Decision { get; private set; } = BlockPromptDecision.Dismiss;

        protected override bool ShowWithoutActivation => true;

        internal BlockNotifyForm(FirewallLogEntry entry)
        {
            this.Text = Utils.T("TinyWall - Connection Blocked", "TinyWall - Đã chặn kết nối");
            this.Icon = Resources.Icons.firewall;
            this.FormBorderStyle = FormBorderStyle.FixedToolWindow;
            this.StartPosition = FormStartPosition.Manual;
            this.TopMost = true;
            this.ShowInTaskbar = false;
            this.ClientSize = new Size(464, 238);
            Utils.SetRightToLeft(this);

            Rectangle wa = Screen.PrimaryScreen.WorkingArea;
            this.Location = new Point(wa.Right - this.Width - 14, wa.Bottom - this.Height - 14);

            tip = new ToolTip { AutoPopDelay = 10000, InitialDelay = 250 };

            string appPath = entry.AppPath ?? string.Empty;
            string appName = string.IsNullOrEmpty(appPath) ? Utils.T("Unknown", "Không rõ") : Path.GetFileName(appPath);
            IPAddress? remoteAddrObj = entry.RemoteIp is null ? null : new IPAddress(entry.RemoteIp);
            if (remoteAddrObj != null && remoteAddrObj.IsIPv4MappedToIPv6)
                remoteAddrObj = remoteAddrObj.MapToIPv4();
            string remoteIp = remoteAddrObj?.ToString() ?? string.Empty;

            RemoteNetworkKind netKind = (remoteAddrObj != null)
                ? NetworkClassifier.ClassifyRemoteAddress(remoteAddrObj, NetworkClassifier.GetLocalSubnets())
                : RemoteNetworkKind.None;
            string netLabel = netKind switch
            {
                RemoteNetworkKind.Internet => "Internet",
                RemoteNetworkKind.Local => Utils.T("Local / LAN", "Nội bộ / LAN"),
                RemoteNetworkKind.Loopback => "Loopback",
                _ => Utils.T("Unknown", "Không rõ")
            };

            string fwdDomain = string.Empty;
            if (!string.IsNullOrEmpty(remoteIp))
            {
                var fwdMap = DnsCacheResolver.SnapshotIpToDomainMap();
                fwdMap.TryGetValue(remoteIp, out fwdDomain!);
                fwdDomain ??= string.Empty;
            }

            string dirText = (entry.Direction == RuleDirection.In)
                ? Utils.T("Inbound", "Chiều vào")
                : ((entry.Direction == RuleDirection.Out) ? Utils.T("Outbound", "Chiều ra") : string.Empty);

            var lblHeader = new Label
            {
                Text = Utils.T($"Blocked {dirText}: {appName}", $"Đã chặn {dirText}: {appName}"),
                Font = new Font(this.Font, FontStyle.Bold),
                Location = new Point(12, 10),
                Size = new Size(440, 20),
                AutoEllipsis = true
            };

            var lblPath = new Label
            {
                Text = appPath,
                Location = new Point(12, 33),
                Size = new Size(440, 19),
                AutoEllipsis = true
            };
            if (!string.IsNullOrEmpty(appPath))
                tip.SetToolTip(lblPath, appPath);

            var lblTarget = new Label
            {
                Text = Utils.T(
                    $"Target: {entry.Protocol}  {remoteIp}:{entry.RemotePort}  [{netLabel}]   |   Local port: {entry.LocalPort}",
                    $"Đích: {entry.Protocol}  {remoteIp}:{entry.RemotePort}  [{netLabel}]   |   Cổng nguồn: {entry.LocalPort}"),
                Location = new Point(12, 56),
                Size = new Size(440, 19),
                AutoEllipsis = true
            };

            string initDomainText = !string.IsNullOrEmpty(fwdDomain)
                ? Utils.T($"Domain / Host: {fwdDomain}", $"Tên miền / Host: {fwdDomain}")
                : ((netKind == RemoteNetworkKind.Internet)
                    ? Utils.T("Domain / Host: (looking up DNS...)", "Tên miền / Host: (đang tra cứu DNS...)")
                    : Utils.T("Domain / Host: (none)", "Tên miền / Host: (không có)"));

            lblDomain = new Label
            {
                Text = initDomainText,
                Location = new Point(12, 78),
                Size = new Size(440, 19),
                AutoEllipsis = true
            };

            string initGeoText = (netKind == RemoteNetworkKind.Internet)
                ? Utils.T("IP Info (Geo / ISP): (looking up...)", "Thông tin IP (Vị trí / ISP): (đang tra cứu...)")
                : Utils.T($"IP Info: Private / {netLabel} address", $"Thông tin IP: Địa chỉ nội bộ ({netLabel})");

            lblGeo = new Label
            {
                Text = initGeoText,
                Location = new Point(12, 100),
                Size = new Size(440, 20),
                AutoEllipsis = true
            };

            var lblQuestion = new Label
            {
                Text = Utils.T("Allow this application to access the network?", "Cho phép ứng dụng này truy cập mạng?"),
                Location = new Point(12, 128),
                Size = new Size(440, 20)
            };

            var btnAllowPerm = new Button
            {
                Text = Utils.T("Allow Always", "Luôn cho phép"),
                Location = new Point(12, 154),
                Size = new Size(136, 30),
                Image = GlobalInstances.ApplyBtnIcon,
                TextImageRelation = TextImageRelation.ImageBeforeText
            };
            btnAllowPerm.Click += (_, _) => Choose(BlockPromptDecision.AllowPermanent);

            var btnAllowTemp = new Button
            {
                Text = Utils.T("Allow 5 Mins", "Cho phép 5 phút"),
                Location = new Point(156, 154),
                Size = new Size(136, 30)
            };
            btnAllowTemp.Click += (_, _) => Choose(BlockPromptDecision.Allow5Minutes);

            var btnHardBlock = new Button
            {
                Text = Utils.T("Hard Block (In & Out)", "Chặn cứng (Vào & Ra)"),
                Location = new Point(300, 154),
                Size = new Size(152, 30),
                Image = GlobalInstances.RemoveBtnIcon,
                TextImageRelation = TextImageRelation.ImageBeforeText
            };
            btnHardBlock.Click += (_, _) => Choose(BlockPromptDecision.HardBlock);

            var btnMute = new Button
            {
                Text = Utils.T("Mute this app", "Tắt nhắc ứng dụng"),
                Location = new Point(12, 194),
                Size = new Size(136, 28)
            };
            btnMute.Click += (_, _) => Choose(BlockPromptDecision.IgnoreApp);

            btnDismiss = new Button
            {
                Text = Utils.T($"Dismiss ({RemainingSeconds}s)", $"Đóng ({RemainingSeconds}s)"),
                Location = new Point(300, 194),
                Size = new Size(152, 28)
            };
            btnDismiss.Click += (_, _) => Choose(BlockPromptDecision.Dismiss);

            this.Controls.AddRange(new Control[]
            {
                lblHeader, lblPath, lblTarget, lblDomain, lblGeo, lblQuestion,
                btnAllowPerm, btnAllowTemp, btnHardBlock, btnMute, btnDismiss
            });

            if (Utils.IsDarkModeActive(ActiveConfig.Controller))
                DarkMode = new DarkModeCS(this, false) { ColorMode = DarkModeCS.DisplayMode.DarkMode };

            CloseTimer = new System.Windows.Forms.Timer { Interval = 1000 };
            CloseTimer.Tick += (_, _) =>
            {
                if (this.ClientRectangle.Contains(this.PointToClient(Cursor.Position)))
                    return;

                RemainingSeconds--;
                if (RemainingSeconds <= 0)
                    Choose(BlockPromptDecision.Dismiss);
                else
                    btnDismiss.Text = Utils.T($"Dismiss ({RemainingSeconds}s)", $"Đóng ({RemainingSeconds}s)");
            };
            CloseTimer.Start();

            if (!string.IsNullOrEmpty(remoteIp) && (netKind == RemoteNetworkKind.Internet || string.IsNullOrEmpty(fwdDomain)))
                _ = PopulateRemoteIpInfoAsync(remoteIp, fwdDomain, netKind == RemoteNetworkKind.Internet, LookupCts.Token);
        }

        private async Task PopulateRemoteIpInfoAsync(string ip, string fwdDomain, bool lookupGeo, CancellationToken ct)
        {
            string rdns = string.Empty;
            try
            {
                var dnsTask = Dns.GetHostEntryAsync(ip);
                var completed = await Task.WhenAny(dnsTask, Task.Delay(2000, ct));
                if (completed == dnsTask && !dnsTask.IsFaulted && !dnsTask.IsCanceled)
                {
                    string host = dnsTask.Result.HostName ?? string.Empty;
                    if (!string.Equals(host, ip, StringComparison.OrdinalIgnoreCase))
                        rdns = host;
                }
            }
            catch { }

            if (ct.IsCancellationRequested || this.IsDisposed)
                return;

            string domainDisplay;
            if (!string.IsNullOrEmpty(fwdDomain) && !string.IsNullOrEmpty(rdns) && !string.Equals(fwdDomain, rdns, StringComparison.OrdinalIgnoreCase))
                domainDisplay = $"{fwdDomain}  (rDNS: {rdns})";
            else if (!string.IsNullOrEmpty(fwdDomain))
                domainDisplay = fwdDomain;
            else if (!string.IsNullOrEmpty(rdns))
                domainDisplay = rdns;
            else
                domainDisplay = Utils.T("(none)", "(không có)");

            UpdateLabelSafe(lblDomain, Utils.T($"Domain / Host: {domainDisplay}", $"Tên miền / Host: {domainDisplay}"));

            if (!lookupGeo)
                return;

            string geoDisplay = Utils.T("(unavailable)", "(không tra cứu được)");
            try
            {
                using var resp = await GeoIpHttpClient.GetAsync($"https://ipwho.is/{Uri.EscapeDataString(ip)}", ct);
                string json = await resp.Content.ReadAsStringAsync();
                using var doc = JsonDocument.Parse(json);
                var root = doc.RootElement;
                bool ok = !root.TryGetProperty("success", out var succProp) || succProp.GetBoolean();
                if (ok)
                {
                    string country = root.TryGetProperty("country", out var cP) ? (cP.GetString() ?? string.Empty) : string.Empty;
                    string city = root.TryGetProperty("city", out var ciP) ? (ciP.GetString() ?? string.Empty) : string.Empty;
                    string isp = string.Empty;
                    string org = string.Empty;
                    string asn = string.Empty;
                    if (root.TryGetProperty("connection", out var connP) && connP.ValueKind == JsonValueKind.Object)
                    {
                        if (connP.TryGetProperty("isp", out var ispP)) isp = ispP.GetString() ?? string.Empty;
                        if (connP.TryGetProperty("org", out var orgP)) org = orgP.GetString() ?? string.Empty;
                        if (connP.TryGetProperty("asn", out var asnP)) asn = asnP.ToString();
                    }

                    string loc = string.Join(", ", new[] { city, country }.Where(s => !string.IsNullOrWhiteSpace(s)));
                    string owner = !string.IsNullOrWhiteSpace(org) ? org : isp;
                    var parts = new List<string>();
                    if (!string.IsNullOrWhiteSpace(loc)) parts.Add(loc);
                    if (!string.IsNullOrWhiteSpace(owner)) parts.Add(owner);
                    if (!string.IsNullOrWhiteSpace(asn)) parts.Add($"AS{asn}");
                    if (parts.Count > 0)
                        geoDisplay = string.Join(" | ", parts);
                }
                else if (root.TryGetProperty("message", out var msgP) && !string.IsNullOrWhiteSpace(msgP.GetString()))
                {
                    geoDisplay = msgP.GetString()!;
                }
            }
            catch { }

            if (!ct.IsCancellationRequested && !this.IsDisposed)
                UpdateLabelSafe(lblGeo, Utils.T($"IP Info: {geoDisplay}", $"Thông tin IP: {geoDisplay}"));
        }

        private void UpdateLabelSafe(Label label, string text)
        {
            if (this.IsDisposed || !this.IsHandleCreated)
                return;

            try
            {
                BeginInvoke((MethodInvoker)(() =>
                {
                    if (!this.IsDisposed && !label.IsDisposed)
                    {
                        label.Text = text;
                        tip.SetToolTip(label, text);
                    }
                }));
            }
            catch { }
        }

        private void Choose(BlockPromptDecision decision)
        {
            Decision = decision;
            CloseTimer.Stop();
            LookupCts.Cancel();
            this.Close();
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                LookupCts.Cancel();
                LookupCts.Dispose();
                CloseTimer.Dispose();
                tip.Dispose();
            }
            base.Dispose(disposing);
        }
    }
}
