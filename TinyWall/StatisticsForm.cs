using DarkModeForms;
using pylorak.Windows;
using pylorak.Windows.NetStat;
using System;
using System.Collections.Generic;
using System.Drawing;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.Windows.Forms;

namespace pylorak.TinyWall
{
    internal sealed class StatisticsForm : Form
    {
        private readonly DarkModeCS? DarkMode;
        private readonly WmPaintFilter? FilterApps;
        private readonly WmPaintFilter? FilterTargets;
        private readonly WmPaintFilter? FilterDaily;
        private readonly WmPaintFilter? FilterActive;

        private readonly ComboBox cmbRange;
        private readonly Label lblSummary;
        private readonly TabControl tabs;
        private readonly ListView listBlockedApps;
        private readonly ListView listTargets;
        private readonly ListView listDaily;
        private readonly ListView listActive;

        private List<ConnectionHistoryEntry> AllHistory = new();

        internal StatisticsForm()
        {
            this.Text = Utils.T("Traffic && Block Statistics - TinyWall", "Thống kê lưu lượng && chặn - TinyWall");
            this.Icon = Resources.Icons.firewall;
            this.StartPosition = FormStartPosition.CenterParent;
            this.ClientSize = new Size(920, 560);
            this.MinimumSize = new Size(740, 420);
            Utils.SetRightToLeft(this);

            var lblRange = new Label { Text = Utils.T("Range:", "Khoảng thời gian:"), Location = new Point(12, 14), AutoSize = true };
            cmbRange = new ComboBox
            {
                Location = new Point(Utils.IsVietnameseUi ? 124 : 62, 10),
                Width = 150,
                DropDownStyle = ComboBoxStyle.DropDownList
            };
            cmbRange.Items.AddRange(new object[]
            {
                Utils.T("All Time", "Tất cả thời gian"),
                Utils.T("Last 24 Hours", "24 giờ qua"),
                Utils.T("Last 7 Days", "7 ngày qua"),
                Utils.T("Last 30 Days", "30 ngày qua")
            });
            cmbRange.SelectedIndex = 0;
            cmbRange.SelectedIndexChanged += (_, _) => RebuildStats();

            lblSummary = new Label
            {
                Location = new Point(Utils.IsVietnameseUi ? 286 : 226, 14),
                Size = new Size(Utils.IsVietnameseUi ? 622 : 682, 20),
                Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right,
                AutoEllipsis = true
            };

            tabs = new TabControl
            {
                Location = new Point(12, 42),
                Size = new Size(896, 466),
                Anchor = AnchorStyles.Top | AnchorStyles.Bottom | AnchorStyles.Left | AnchorStyles.Right
            };

            listBlockedApps = CreateStyledListView();
            listBlockedApps.Columns.Add(Utils.T("Application", "Ứng dụng"), 210);
            listBlockedApps.Columns.Add(Utils.T("Blocked Count", "Số lần chặn"), 110);
            listBlockedApps.Columns.Add(Utils.T("Last Blocked", "Chặn lần cuối"), 145);
            listBlockedApps.Columns.Add(Utils.T("Primary Reason", "Lý do chính"), 160);
            listBlockedApps.Columns.Add(Utils.T("Path", "Đường dẫn"), 250);

            listTargets = CreateStyledListView();
            listTargets.Columns.Add(Utils.T("Remote IP", "IP đích"), 150);
            listTargets.Columns.Add(Utils.T("Domain / Host", "Tên miền / Host"), 210);
            listTargets.Columns.Add(Utils.T("Network", "Mạng"), 90);
            listTargets.Columns.Add(Utils.T("Blocked", "Đã chặn"), 90);
            listTargets.Columns.Add(Utils.T("Closed", "Đã đóng"), 90);
            listTargets.Columns.Add(Utils.T("Total Events", "Tổng sự kiện"), 100);
            listTargets.Columns.Add(Utils.T("Last Seen", "Thấy lần cuối"), 145);

            listDaily = CreateStyledListView();
            listDaily.Columns.Add(Utils.T("Date", "Ngày"), 140);
            listDaily.Columns.Add(Utils.T("Blocked (Internet)", "Chặn (Internet)"), 140);
            listDaily.Columns.Add(Utils.T("Blocked (Local)", "Chặn (Nội bộ)"), 130);
            listDaily.Columns.Add(Utils.T("Closed (TCP)", "Đã đóng (TCP)"), 130);
            listDaily.Columns.Add(Utils.T("Total Events", "Tổng sự kiện"), 130);

            listActive = CreateStyledListView();
            listActive.Columns.Add(Utils.T("Process / App", "Tiến trình / Ứng dụng"), 220);
            listActive.Columns.Add(Utils.T("Active TCP", "TCP hoạt động"), 100);
            listActive.Columns.Add(Utils.T("Listen TCP/UDP", "Đang nghe TCP/UDP"), 115);
            listActive.Columns.Add(Utils.T("Internet Connections", "Kết nối Internet"), 140);
            listActive.Columns.Add(Utils.T("Local Connections", "Kết nối nội bộ"), 130);

            AddTab(Utils.T("Top Blocked Apps", "Ứng dụng bị chặn nhiều"), listBlockedApps);
            AddTab(Utils.T("Top Remote IPs / Domains", "IP / Tên miền đích"), listTargets);
            AddTab(Utils.T("Daily Activity", "Hoạt động theo ngày"), listDaily);
            AddTab(Utils.T("Active Snapshot", "Ảnh chụp kết nối"), listActive);

            var btnExportCsv = new Button
            {
                Text = Utils.T("Export CSV", "Xuất CSV"),
                Location = new Point(12, 518),
                Size = new Size(100, 30),
                Anchor = AnchorStyles.Bottom | AnchorStyles.Left
            };
            btnExportCsv.Click += (_, _) => ExportActiveTabCsv();

            var btnRefresh = new Button
            {
                Text = Utils.T("Refresh", "Làm mới"),
                Location = new Point(714, 518),
                Size = new Size(92, 30),
                Anchor = AnchorStyles.Bottom | AnchorStyles.Right
            };
            btnRefresh.Click += (_, _) => LoadAndRender();

            var btnClose = new Button
            {
                Text = Utils.T("Close", "Đóng"),
                Location = new Point(816, 518),
                Size = new Size(92, 30),
                Anchor = AnchorStyles.Bottom | AnchorStyles.Right,
                DialogResult = DialogResult.OK
            };

            this.CancelButton = btnClose;
            this.Controls.AddRange(new Control[] { lblRange, cmbRange, lblSummary, tabs, btnExportCsv, btnRefresh, btnClose });

            if (Utils.IsDarkModeActive(ActiveConfig.Controller))
            {
                DarkMode = new DarkModeCS(this, false) { ColorMode = DarkModeCS.DisplayMode.DarkMode };
                FilterApps = new WmPaintFilter(listBlockedApps);
                FilterTargets = new WmPaintFilter(listTargets);
                FilterDaily = new WmPaintFilter(listDaily);
                FilterActive = new WmPaintFilter(listActive);
            }

            LoadAndRender();
        }

        private static ListView CreateStyledListView()
        {
            var lv = new ListView
            {
                Dock = DockStyle.Fill,
                View = View.Details,
                FullRowSelect = true,
                GridLines = true,
                HideSelection = false
            };
            Utils.SetDoubleBuffering(lv, true);
            return lv;
        }

        private void AddTab(string title, Control child)
        {
            var page = new TabPage(title);
            page.Controls.Add(child);
            tabs.TabPages.Add(page);
        }

        private void LoadAndRender()
        {
            try
            {
                AllHistory = GlobalInstances.Controller.ReadAllConnectionHistory();
            }
            catch
            {
                AllHistory = new List<ConnectionHistoryEntry>();
            }
            RebuildStats();
        }

        private void RebuildStats()
        {
            DateTime cutoff = cmbRange.SelectedIndex switch
            {
                1 => DateTime.Now.AddHours(-24),
                2 => DateTime.Now.AddDays(-7),
                3 => DateTime.Now.AddDays(-30),
                _ => DateTime.MinValue
            };

            var scoped = (cutoff == DateTime.MinValue)
                ? AllHistory
                : AllHistory.Where(e => e.Timestamp >= cutoff).ToList();

            int totalBlocked = 0;
            int totalClosed = 0;
            int blockedInternet = 0;
            int blockedLocal = 0;

            var appAgg = new Dictionary<string, (string Name, int Count, DateTime Last, Dictionary<string, int> Reasons)>(StringComparer.OrdinalIgnoreCase);
            var targetAgg = new Dictionary<string, (string Network, int Blocked, int Closed, DateTime Last)>(StringComparer.OrdinalIgnoreCase);
            var dayAgg = new Dictionary<DateTime, (int BlockedNet, int BlockedLocal, int Closed)>();

            foreach (var e in scoped)
            {
                if (e.Event == ConnectionHistoryEvent.Blocked)
                {
                    totalBlocked++;
                    if (string.Equals(e.Network, "Internet", StringComparison.OrdinalIgnoreCase))
                        blockedInternet++;
                    else
                        blockedLocal++;

                    string appKey = !string.IsNullOrEmpty(e.AppPath) ? e.AppPath : (!string.IsNullOrEmpty(e.ProcessName) ? e.ProcessName : Utils.T("(Unknown)", "(Không rõ)"));
                    string appName = !string.IsNullOrEmpty(e.ProcessName) ? e.ProcessName : Path.GetFileName(appKey);
                    if (!appAgg.TryGetValue(appKey, out var aStat))
                        aStat = (appName, 0, DateTime.MinValue, new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase));
                    aStat.Count++;
                    if (e.Timestamp > aStat.Last)
                        aStat.Last = e.Timestamp;
                    string r = string.IsNullOrEmpty(e.Reason) ? Utils.T("Blocked", "Đã chặn") : e.Reason;
                    aStat.Reasons.TryGetValue(r, out int rc);
                    aStat.Reasons[r] = rc + 1;
                    appAgg[appKey] = aStat;
                }
                else if (e.Event == ConnectionHistoryEvent.Closed)
                {
                    totalClosed++;
                }

                if (!string.IsNullOrWhiteSpace(e.RemoteAddress) && (e.RemoteAddress != "0.0.0.0") && (e.RemoteAddress != "::"))
                {
                    if (!targetAgg.TryGetValue(e.RemoteAddress, out var tStat))
                        tStat = (e.Network, 0, 0, DateTime.MinValue);
                    if (e.Event == ConnectionHistoryEvent.Blocked)
                        tStat.Blocked++;
                    else if (e.Event == ConnectionHistoryEvent.Closed)
                        tStat.Closed++;
                    if (e.Timestamp > tStat.Last)
                        tStat.Last = e.Timestamp;
                    if (string.IsNullOrEmpty(tStat.Network) && !string.IsNullOrEmpty(e.Network))
                        tStat.Network = e.Network;
                    targetAgg[e.RemoteAddress] = tStat;
                }

                DateTime day = e.Timestamp.Date;
                dayAgg.TryGetValue(day, out var dStat);
                if (e.Event == ConnectionHistoryEvent.Blocked)
                {
                    if (string.Equals(e.Network, "Internet", StringComparison.OrdinalIgnoreCase))
                        dStat.BlockedNet++;
                    else
                        dStat.BlockedLocal++;
                }
                else if (e.Event == ConnectionHistoryEvent.Closed)
                {
                    dStat.Closed++;
                }
                dayAgg[day] = dStat;
            }

            lblSummary.Text = Utils.T(
                $"Blocked: {totalBlocked:N0} (Internet: {blockedInternet:N0}, Local: {blockedLocal:N0})   |   Closed: {totalClosed:N0}   |   Blocked Apps: {appAgg.Count:N0}",
                $"Đã chặn: {totalBlocked:N0} (Internet: {blockedInternet:N0}, Nội bộ: {blockedLocal:N0})   |   Đã đóng: {totalClosed:N0}   |   Ứng dụng bị chặn: {appAgg.Count:N0}");

            // Tab 1: Top Blocked Apps
            listBlockedApps.BeginUpdate();
            listBlockedApps.Items.Clear();
            foreach (var kv in appAgg.OrderByDescending(x => x.Value.Count).Take(200))
            {
                string topReason = kv.Value.Reasons.OrderByDescending(r => r.Value).Select(r => r.Key).FirstOrDefault() ?? string.Empty;
                var li = new ListViewItem(kv.Value.Name);
                li.SubItems.Add(kv.Value.Count.ToString("N0", CultureInfo.InvariantCulture));
                li.SubItems.Add(kv.Value.Last.ToString("yyyy/MM/dd HH:mm:ss"));
                li.SubItems.Add(topReason);
                li.SubItems.Add(kv.Key);
                listBlockedApps.Items.Add(li);
            }
            listBlockedApps.EndUpdate();

            // Tab 2: Top Remote Targets
            var fwdDns = DnsCacheResolver.SnapshotIpToDomainMap();
            listTargets.BeginUpdate();
            listTargets.Items.Clear();
            foreach (var kv in targetAgg.OrderByDescending(x => x.Value.Blocked + x.Value.Closed).Take(300))
            {
                fwdDns.TryGetValue(kv.Key, out string? domain);
                int tot = kv.Value.Blocked + kv.Value.Closed;
                var li = new ListViewItem(kv.Key);
                li.SubItems.Add(domain ?? string.Empty);
                li.SubItems.Add(kv.Value.Network);
                li.SubItems.Add(kv.Value.Blocked.ToString("N0", CultureInfo.InvariantCulture));
                li.SubItems.Add(kv.Value.Closed.ToString("N0", CultureInfo.InvariantCulture));
                li.SubItems.Add(tot.ToString("N0", CultureInfo.InvariantCulture));
                li.SubItems.Add(kv.Value.Last.ToString("yyyy/MM/dd HH:mm:ss"));
                listTargets.Items.Add(li);
            }
            listTargets.EndUpdate();

            // Tab 3: Daily Activity
            listDaily.BeginUpdate();
            listDaily.Items.Clear();
            foreach (var kv in dayAgg.OrderByDescending(x => x.Key))
            {
                int tot = kv.Value.BlockedNet + kv.Value.BlockedLocal + kv.Value.Closed;
                var li = new ListViewItem(kv.Key.ToString("yyyy-MM-dd"));
                li.SubItems.Add(kv.Value.BlockedNet.ToString("N0", CultureInfo.InvariantCulture));
                li.SubItems.Add(kv.Value.BlockedLocal.ToString("N0", CultureInfo.InvariantCulture));
                li.SubItems.Add(kv.Value.Closed.ToString("N0", CultureInfo.InvariantCulture));
                li.SubItems.Add(tot.ToString("N0", CultureInfo.InvariantCulture));
                listDaily.Items.Add(li);
            }
            listDaily.EndUpdate();

            // Tab 4: Live Active Snapshot
            BuildLiveActiveSnapshot();
        }

        private void BuildLiveActiveSnapshot()
        {
            var localSubnets = NetworkClassifier.GetLocalSubnets();
            var procPathCache = new Dictionary<uint, string>();
            var activeAgg = new Dictionary<string, (int ActiveTcp, int Listen, int Net, int Local)>(StringComparer.OrdinalIgnoreCase);

            string GetName(uint pid)
            {
                if (!procPathCache.TryGetValue(pid, out string? p))
                {
                    p = Utils.GetPathOfProcessUseTwService(pid, GlobalInstances.Controller);
                    procPathCache[pid] = p;
                }
                if (string.IsNullOrEmpty(p))
                    return (pid == 0) ? "System" : $"PID {pid}";
                return $"{Path.GetFileName(p)}";
            }

            try
            {
                void ScanTcp(TcpTable tbl)
                {
                    foreach (TcpRow row in tbl)
                    {
                        string key = GetName(row.ProcessId);
                        activeAgg.TryGetValue(key, out var s);
                        if (row.State == TcpState.Listen)
                        {
                            s.Listen++;
                        }
                        else
                        {
                            s.ActiveTcp++;
                            var netKind = NetworkClassifier.ClassifyRemoteAddress(row.RemoteEndPoint.Address, localSubnets);
                            if (netKind == RemoteNetworkKind.Internet)
                                s.Net++;
                            else if ((netKind == RemoteNetworkKind.Local) || (netKind == RemoteNetworkKind.Loopback))
                                s.Local++;
                        }
                        activeAgg[key] = s;
                    }
                }
                ScanTcp(NetStat.GetExtendedTcp4Table(false));
                ScanTcp(NetStat.GetExtendedTcp6Table(false));

                void ScanUdp(UdpTable tbl)
                {
                    foreach (UdpRow row in tbl)
                    {
                        string key = GetName(row.ProcessId);
                        activeAgg.TryGetValue(key, out var s);
                        s.Listen++;
                        activeAgg[key] = s;
                    }
                }
                ScanUdp(NetStat.GetExtendedUdp4Table(false));
                ScanUdp(NetStat.GetExtendedUdp6Table(false));
            }
            catch { }

            listActive.BeginUpdate();
            listActive.Items.Clear();
            foreach (var kv in activeAgg.OrderByDescending(x => x.Value.ActiveTcp + x.Value.Listen))
            {
                var li = new ListViewItem(kv.Key);
                li.SubItems.Add(kv.Value.ActiveTcp.ToString("N0", CultureInfo.InvariantCulture));
                li.SubItems.Add(kv.Value.Listen.ToString("N0", CultureInfo.InvariantCulture));
                li.SubItems.Add(kv.Value.Net.ToString("N0", CultureInfo.InvariantCulture));
                li.SubItems.Add(kv.Value.Local.ToString("N0", CultureInfo.InvariantCulture));
                listActive.Items.Add(li);
            }
            listActive.EndUpdate();
        }

        private void ExportActiveTabCsv()
        {
            ListView? activeLv = tabs.SelectedIndex switch
            {
                0 => listBlockedApps,
                1 => listTargets,
                2 => listDaily,
                3 => listActive,
                _ => null
            };
            if (activeLv == null)
                return;

            var headers = new List<string>(activeLv.Columns.Count);
            foreach (ColumnHeader col in activeLv.Columns)
                headers.Add(col.Text);

            var rows = new List<string[]>(activeLv.Items.Count);
            foreach (ListViewItem li in activeLv.Items)
            {
                var row = new string[activeLv.Columns.Count];
                for (int i = 0; i < row.Length; ++i)
                    row[i] = (i < li.SubItems.Count) ? li.SubItems[i].Text : string.Empty;
                rows.Add(row);
            }

            CsvExportHelper.ExportWithDialog(this, $"tinywall-stats-{DateTime.Now:yyyyMMdd-HHmmss}.csv", headers, rows);
        }
    }
}
