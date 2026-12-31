using DarkModeForms;
using pylorak.Windows;
using pylorak.Windows.NetStat;
using System;
using System.Collections;
using System.Collections.Generic;
using System.Drawing;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace pylorak.TinyWall
{
    internal sealed class StatisticsForm : Form
    {
        private readonly TinyWallController Controller;
        private readonly DarkModeCS? DarkMode;
        private readonly WmPaintFilter? FilterApps;
        private readonly WmPaintFilter? FilterTargets;
        private readonly WmPaintFilter? FilterDaily;
        private readonly WmPaintFilter? FilterActive;
        private readonly WmPaintFilter? FilterBandwidth;

        private readonly ComboBox cmbRange;
        private readonly ComboBox cmbDirectionFilter;
        private readonly Label lblSummary;
        private readonly TabControl tabs;
        private readonly ListView listBlockedApps;
        private readonly ListView listTargets;
        private readonly ListView listDaily;
        private readonly ListView listActive;
        private readonly ListView listAppBandwidth;
        private readonly System.Windows.Forms.Timer liveBandwidthTimer;
        private bool bandwidthMenuOpen;
        private string lastHistorySummaryPrefix = string.Empty;
        private List<ConnectionHistoryEntry> LastHistory = new();
        private DateTime LastCutoff = DateTime.MinValue;

        private int LoadGeneration;

        internal StatisticsForm(TinyWallController controller)
        {
            Controller = controller;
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
            cmbRange.SelectedIndexChanged += (_, _) => _ = LoadAndRenderAsync();

            var lblDir = new Label { Text = Utils.T("Dir:", "Chiều:"), Location = new Point(Utils.IsVietnameseUi ? 282 : 220, 14), AutoSize = true };
            cmbDirectionFilter = new ComboBox
            {
                Location = new Point(Utils.IsVietnameseUi ? 326 : 254, 10),
                Width = 152,
                DropDownStyle = ComboBoxStyle.DropDownList
            };
            cmbDirectionFilter.Items.AddRange(new object[]
            {
                Utils.T("All directions", "Tất cả chiều"),
                Utils.T("⬇ Inbound (IN)", "⬇ Chiều Vào (IN)"),
                Utils.T("⬆ Outbound (OUT)", "⬆ Chiều Ra (OUT)")
            });
            cmbDirectionFilter.SelectedIndex = 0;
            cmbDirectionFilter.SelectedIndexChanged += (_, _) =>
            {
                if (LastHistory.Count > 0)
                    RebuildStats(LastHistory, LastCutoff);
            };

            lblSummary = new Label
            {
                Location = new Point(Utils.IsVietnameseUi ? 486 : 414, 14),
                Size = new Size(Utils.IsVietnameseUi ? 422 : 494, 20),
                Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right,
                AutoEllipsis = true
            };

            tabs = new TabControl
            {
                Location = new Point(12, 42),
                Size = new Size(896, 466),
                Anchor = AnchorStyles.Top | AnchorStyles.Bottom | AnchorStyles.Left | AnchorStyles.Right
            };

            listBlockedApps = CreateStyledListView(isIpCol0: false);
            listBlockedApps.Columns.Add(Utils.T("Application", "Ứng dụng"), 185);
            listBlockedApps.Columns.Add(Utils.T("Total", "Tổng chặn"), 85);
            listBlockedApps.Columns.Add(Utils.T("⬇ Inbound", "⬇ Chiều Vào"), 95);
            listBlockedApps.Columns.Add(Utils.T("⬆ Outbound", "⬆ Chiều Ra"), 95);
            listBlockedApps.Columns.Add(Utils.T("Last Blocked", "Chặn lần cuối"), 135);
            listBlockedApps.Columns.Add(Utils.T("Primary Reason", "Lý do chính"), 145);
            listBlockedApps.Columns.Add(Utils.T("Path", "Đường dẫn"), 230);

            var ctxApps = new ContextMenuStrip();
            var mnuAppAllowOut = new ToolStripMenuItem(Utils.T("⬆ Allow App Outbound Only (OUT)", "⬆ Mở App Chỉ Chiều Ra (OUT)"), GlobalInstances.ApplyBtnIcon, (_, _) => ApplyAppActionFromList(listBlockedApps, 6, allow: true, RuleDirection.Out));
            var mnuAppAllowIn = new ToolStripMenuItem(Utils.T("⬇ Allow App Inbound Only (IN)", "⬇ Mở App Chỉ Chiều Vào (IN)"), GlobalInstances.ApplyBtnIcon, (_, _) => ApplyAppActionFromList(listBlockedApps, 6, allow: true, RuleDirection.In));
            var mnuAppBlockOut = new ToolStripMenuItem(Utils.T("⬆ Block App Outbound Only (OUT)", "⬆ Chặn App Chỉ Chiều Ra (OUT)"), Resources.Icons.remove, (_, _) => ApplyAppActionFromList(listBlockedApps, 6, allow: false, RuleDirection.Out));
            var mnuAppBlockIn = new ToolStripMenuItem(Utils.T("⬇ Block App Inbound Only (IN)", "⬇ Chặn App Chỉ Chiều Vào (IN)"), Resources.Icons.remove, (_, _) => ApplyAppActionFromList(listBlockedApps, 6, allow: false, RuleDirection.In));
            var mnuAppHardBlock = new ToolStripMenuItem(Utils.T("⬍ Hard Block App (In & Out)", "⬍ Chặn cứng App (Vào & Ra)"), Resources.Icons.shield_red_small.ToBitmap(), (_, _) => ApplyAppActionFromList(listBlockedApps, 6, allow: false, RuleDirection.InOut));
            var mnuAppOpenMgr = new ToolStripMenuItem(Utils.T("Rules && Block Manager...", "Mở Quản lý Quy tắc & Chặn..."), GlobalInstances.ModifyBtnIcon, (_, _) => Controller.ShowBlockedManager(0));
            var mnuAppCopyPath = new ToolStripMenuItem(Utils.T("Copy Path", "Sao chép đường dẫn"), Resources.Icons.copy, (_, _) => CopySelectedSubItem(listBlockedApps, 6));
            ctxApps.Items.AddRange(new ToolStripItem[] { mnuAppAllowOut, mnuAppAllowIn, mnuAppBlockOut, mnuAppBlockIn, mnuAppHardBlock, new ToolStripSeparator(), mnuAppOpenMgr, mnuAppCopyPath });
            ctxApps.Opening += (_, _) =>
            {
                bool hasValidPath = (listBlockedApps.SelectedItems.Count == 1)
                    && File.Exists(listBlockedApps.SelectedItems[0].SubItems[6].Text);
                mnuAppAllowOut.Enabled = mnuAppAllowIn.Enabled = mnuAppBlockOut.Enabled = mnuAppBlockIn.Enabled = mnuAppHardBlock.Enabled = hasValidPath;
                mnuAppCopyPath.Enabled = listBlockedApps.SelectedItems.Count == 1;
            };
            listBlockedApps.ContextMenuStrip = ctxApps;

            listTargets = CreateStyledListView(isIpCol0: true);
            listTargets.Columns.Add(Utils.T("Remote IP", "IP đích"), 135);
            listTargets.Columns.Add(Utils.T("Domain / Host", "Tên miền / Host"), 185);
            listTargets.Columns.Add(Utils.T("Network", "Mạng"), 80);
            listTargets.Columns.Add(Utils.T("Blocked", "Tổng chặn"), 80);
            listTargets.Columns.Add(Utils.T("⬇ In", "⬇ Vào"), 68);
            listTargets.Columns.Add(Utils.T("⬆ Out", "⬆ Ra"), 68);
            listTargets.Columns.Add(Utils.T("Closed", "Đã đóng"), 75);
            listTargets.Columns.Add(Utils.T("Last Seen", "Thấy lần cuối"), 135);

            var ctxTargets = new ContextMenuStrip();
            var mnuTargetBlockIp = new ToolStripMenuItem(Utils.T("Block IP (Choose In / Out / Both)...", "Chặn IP (Chọn Vào / Ra / Cả 2)..."), Resources.Icons.remove, (_, _) => BlockSelectedTargetIp());
            var mnuTargetLookup = new ToolStripMenuItem(Utils.T("Lookup IP Info (Geo / ISP)...", "Tra cứu thông tin IP (Vị trí / ISP)..."), Resources.Icons.info, async (_, _) => await LookupSelectedTargetIpAsync());
            var mnuTargetCopyIp = new ToolStripMenuItem(Utils.T("Copy IP", "Sao chép IP"), Resources.Icons.copy, (_, _) => CopySelectedSubItem(listTargets, 0));
            ctxTargets.Items.AddRange(new ToolStripItem[] { mnuTargetBlockIp, mnuTargetLookup, mnuTargetCopyIp });
            ctxTargets.Opening += (_, _) =>
            {
                bool singleIp = (listTargets.SelectedItems.Count == 1) && IPAddress.TryParse(listTargets.SelectedItems[0].Text, out _);
                mnuTargetBlockIp.Enabled = singleIp;
                mnuTargetLookup.Enabled = singleIp;
                mnuTargetCopyIp.Enabled = listTargets.SelectedItems.Count == 1;
            };
            listTargets.ContextMenuStrip = ctxTargets;

            listDaily = CreateStyledListView(isIpCol0: false);
            listDaily.Columns.Add(Utils.T("Date", "Ngày"), 115);
            listDaily.Columns.Add(Utils.T("⬇ Inbound Blocked", "⬇ Chặn Chiều Vào"), 125);
            listDaily.Columns.Add(Utils.T("⬆ Outbound Blocked", "⬆ Chặn Chiều Ra"), 125);
            listDaily.Columns.Add(Utils.T("Blocked (Internet)", "Chặn (Internet)"), 115);
            listDaily.Columns.Add(Utils.T("Blocked (Local)", "Chặn (Nội bộ)"), 110);
            listDaily.Columns.Add(Utils.T("Closed (TCP)", "Đã đóng (TCP)"), 110);
            listDaily.Columns.Add(Utils.T("Total Events", "Tổng sự kiện"), 105);

            listActive = CreateStyledListView(isIpCol0: false);
            listActive.Columns.Add(Utils.T("Process / App", "Tiến trình / Ứng dụng"), 220);
            listActive.Columns.Add(Utils.T("Active TCP", "TCP hoạt động"), 100);
            listActive.Columns.Add(Utils.T("Listen TCP/UDP", "Đang nghe TCP/UDP"), 115);
            listActive.Columns.Add(Utils.T("Internet Connections", "Kết nối Internet"), 140);
            listActive.Columns.Add(Utils.T("Local Connections", "Kết nối nội bộ"), 130);

            listAppBandwidth = CreateStyledListView(isIpCol0: false);
            listAppBandwidth.Columns.Add(Utils.T("Application / Process", "Ứng dụng / Tiến trình"), 200);
            listAppBandwidth.Columns.Add(Utils.T("Upload Rate", "Tốc độ gửi"), 100);
            listAppBandwidth.Columns.Add(Utils.T("Download Rate", "Tốc độ tải"), 100);
            listAppBandwidth.Columns.Add(Utils.T("Total Sent", "Tổng đã gửi"), 105);
            listAppBandwidth.Columns.Add(Utils.T("Total Received", "Tổng đã nhận"), 105);
            listAppBandwidth.Columns.Add(Utils.T("Total Traffic", "Tổng lưu lượng"), 115);
            listAppBandwidth.Columns.Add(Utils.T("Path", "Đường dẫn"), 240);

            var ctxBandwidth = new ContextMenuStrip();
            var mnuBwAllowOut = new ToolStripMenuItem(Utils.T("⬆ Allow App Outbound Only (OUT)", "⬆ Mở App Chỉ Chiều Ra (OUT)"), GlobalInstances.ApplyBtnIcon, (_, _) => ApplyAppActionFromList(listAppBandwidth, 6, allow: true, RuleDirection.Out));
            var mnuBwAllowIn = new ToolStripMenuItem(Utils.T("⬇ Allow App Inbound Only (IN)", "⬇ Mở App Chỉ Chiều Vào (IN)"), GlobalInstances.ApplyBtnIcon, (_, _) => ApplyAppActionFromList(listAppBandwidth, 6, allow: true, RuleDirection.In));
            var mnuBwBlockOut = new ToolStripMenuItem(Utils.T("⬆ Block App Outbound Only (OUT)", "⬆ Chặn App Chỉ Chiều Ra (OUT)"), Resources.Icons.remove, (_, _) => ApplyAppActionFromList(listAppBandwidth, 6, allow: false, RuleDirection.Out));
            var mnuBwBlockIn = new ToolStripMenuItem(Utils.T("⬇ Block App Inbound Only (IN)", "⬇ Chặn App Chỉ Chiều Vào (IN)"), Resources.Icons.remove, (_, _) => ApplyAppActionFromList(listAppBandwidth, 6, allow: false, RuleDirection.In));
            var mnuBwHardBlock = new ToolStripMenuItem(Utils.T("⬍ Hard Block App (In & Out)", "⬍ Chặn cứng App (Vào & Ra)"), Resources.Icons.shield_red_small.ToBitmap(), (_, _) => ApplyAppActionFromList(listAppBandwidth, 6, allow: false, RuleDirection.InOut));
            var mnuBwOpenMgr = new ToolStripMenuItem(Utils.T("Rules && Block Manager...", "Mở Quản lý Quy tắc & Chặn..."), GlobalInstances.ModifyBtnIcon, (_, _) => Controller.ShowBlockedManager(0));
            var mnuBwCopyPath = new ToolStripMenuItem(Utils.T("Copy Path", "Sao chép đường dẫn"), Resources.Icons.copy, (_, _) => CopySelectedSubItem(listAppBandwidth, 6));
            ctxBandwidth.Items.AddRange(new ToolStripItem[] { mnuBwAllowOut, mnuBwAllowIn, mnuBwBlockOut, mnuBwBlockIn, mnuBwHardBlock, new ToolStripSeparator(), mnuBwOpenMgr, mnuBwCopyPath });
            ctxBandwidth.Opening += (_, _) =>
            {
                bandwidthMenuOpen = true;
                bool hasFile = (listAppBandwidth.SelectedItems.Count == 1)
                    && File.Exists(listAppBandwidth.SelectedItems[0].SubItems[6].Text);
                mnuBwAllowOut.Enabled = mnuBwAllowIn.Enabled = mnuBwBlockOut.Enabled = mnuBwBlockIn.Enabled = mnuBwHardBlock.Enabled = hasFile;
                mnuBwCopyPath.Enabled = (listAppBandwidth.SelectedItems.Count == 1)
                    && !string.IsNullOrEmpty(listAppBandwidth.SelectedItems[0].SubItems[6].Text);
            };
            ctxBandwidth.Closed += (_, _) => bandwidthMenuOpen = false;
            listAppBandwidth.ContextMenuStrip = ctxBandwidth;

            AddTab(Utils.T("Top Blocked Apps", "Ứng dụng bị chặn nhiều"), listBlockedApps);
            AddTab(Utils.T("Top Remote IPs / Domains", "IP / Tên miền đích"), listTargets);
            AddTab(Utils.T("Daily Activity", "Hoạt động theo ngày"), listDaily);
            AddTab(Utils.T("Active Snapshot", "Ảnh chụp kết nối"), listActive);
            AddTab(Utils.T("App Bandwidth (Session)", "Băng thông ứng dụng"), listAppBandwidth);

            liveBandwidthTimer = new System.Windows.Forms.Timer { Interval = 2000 };
            liveBandwidthTimer.Tick += (_, _) =>
            {
                if (!this.IsDisposed && !bandwidthMenuOpen && (tabs.SelectedIndex == 4) && (this.WindowState != FormWindowState.Minimized))
                    RefreshAppBandwidthTab();
            };
            tabs.SelectedIndexChanged += (_, _) =>
            {
                if (tabs.SelectedIndex == 4)
                    RefreshAppBandwidthTab();
            };
            this.FormClosing += (_, _) =>
            {
                liveBandwidthTimer.Stop();
                liveBandwidthTimer.Dispose();
            };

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
            btnRefresh.Click += (_, _) => _ = LoadAndRenderAsync();

            var btnClose = new Button
            {
                Text = Utils.T("Close", "Đóng"),
                Location = new Point(816, 518),
                Size = new Size(92, 30),
                Anchor = AnchorStyles.Bottom | AnchorStyles.Right,
                DialogResult = DialogResult.OK
            };

            this.CancelButton = btnClose;
            this.Controls.AddRange(new Control[] { lblRange, cmbRange, lblDir, cmbDirectionFilter, lblSummary, tabs, btnExportCsv, btnRefresh, btnClose });

            if (Utils.IsDarkModeActive(ActiveConfig.Controller))
            {
                DarkMode = new DarkModeCS(this, false) { ColorMode = DarkModeCS.DisplayMode.DarkMode };
                FilterApps = new WmPaintFilter(listBlockedApps);
                FilterTargets = new WmPaintFilter(listTargets);
                FilterDaily = new WmPaintFilter(listDaily);
                FilterActive = new WmPaintFilter(listActive);
                FilterBandwidth = new WmPaintFilter(listAppBandwidth);
            }

            liveBandwidthTimer.Start();
            _ = LoadAndRenderAsync();
        }

        private ListView CreateStyledListView(bool isIpCol0)
        {
            var lv = new ListView
            {
                Dock = DockStyle.Fill,
                View = View.Details,
                FullRowSelect = true,
                GridLines = true,
                HideSelection = false,
                Tag = isIpCol0
            };
            lv.ColumnClick += StatsList_ColumnClick;
            Utils.SetDoubleBuffering(lv, true);
            return lv;
        }

        private static void StatsList_ColumnClick(object? sender, ColumnClickEventArgs e)
        {
            if (sender is not ListView lv)
                return;

            bool ipCol0 = (lv.Tag is bool b) && b && (e.Column == 0);
            var old = lv.ListViewItemSorter as StatsListComparer;
            bool asc = (old != null) && (old.Column == e.Column) ? !old.Ascending : false;
            lv.ListViewItemSorter = new StatsListComparer(e.Column, asc, ipCol0);
            lv.Sort();

            for (int i = 0; i < lv.Columns.Count; ++i)
            {
                string t = lv.Columns[i].Text;
                if (t.EndsWith(" ▲", StringComparison.Ordinal) || t.EndsWith(" ▼", StringComparison.Ordinal))
                    t = t.Substring(0, t.Length - 2);
                if (i == e.Column)
                    t += asc ? " ▲" : " ▼";
                if (!string.Equals(lv.Columns[i].Text, t, StringComparison.Ordinal))
                    lv.Columns[i].Text = t;
            }
        }

        private sealed class StatsListComparer : IComparer
        {
            public int Column { get; }
            public bool Ascending { get; }
            private readonly bool IsIpCol;

            public StatsListComparer(int column, bool ascending, bool isIpCol)
            {
                Column = column;
                Ascending = ascending;
                IsIpCol = isIpCol;
            }

            public int Compare(object? x, object? y)
            {
                if ((x is not ListViewItem lx) || (y is not ListViewItem ly))
                    return 0;

                string sa = (Column < lx.SubItems.Count) ? lx.SubItems[Column].Text : string.Empty;
                string sb = (Column < ly.SubItems.Count) ? ly.SubItems[Column].Text : string.Empty;

                int cmp;
                if (IsIpCol && IPAddress.TryParse(sa, out IPAddress? ipA) && IPAddress.TryParse(sb, out IPAddress? ipB))
                {
                    byte[] ba = ipA.GetAddressBytes();
                    byte[] bb = ipB.GetAddressBytes();
                    cmp = ba.Length.CompareTo(bb.Length);
                    for (int i = 0; (cmp == 0) && (i < ba.Length); ++i)
                        cmp = ba[i].CompareTo(bb[i]);
                }
                else if (PerProcessTrafficMonitor.TryParseFormattedBytes(sa, out long ba)
                    && PerProcessTrafficMonitor.TryParseFormattedBytes(sb, out long bb))
                {
                    cmp = ba.CompareTo(bb);
                }
                else if (long.TryParse(sa.Replace(",", string.Empty).Replace(".", string.Empty), NumberStyles.Integer, CultureInfo.InvariantCulture, out long na)
                    && long.TryParse(sb.Replace(",", string.Empty).Replace(".", string.Empty), NumberStyles.Integer, CultureInfo.InvariantCulture, out long nb)
                    && !sa.Contains("-") && !sa.Contains("/"))
                {
                    cmp = na.CompareTo(nb);
                }
                else
                {
                    cmp = string.Compare(sa, sb, StringComparison.CurrentCultureIgnoreCase);
                }

                return Ascending ? cmp : -cmp;
            }
        }

        private void AddTab(string title, Control child)
        {
            var page = new TabPage(title);
            page.Controls.Add(child);
            tabs.TabPages.Add(page);
        }

        private async Task LoadAndRenderAsync()
        {
            int gen = ++LoadGeneration;
            int rangeIdx = cmbRange.SelectedIndex;
            DateTime cutoff = rangeIdx switch
            {
                1 => DateTime.Now.AddHours(-24),
                2 => DateTime.Now.AddDays(-7),
                3 => DateTime.Now.AddDays(-30),
                _ => DateTime.MinValue
            };

            lblSummary.Text = Utils.T("Loading statistics...", "Đang tải dữ liệu thống kê...");

            List<ConnectionHistoryEntry> history = await Task.Run(() =>
            {
                var list = new List<ConnectionHistoryEntry>();
                try
                {
                    var days = GlobalInstances.Controller.ReadConnectionHistoryDays(out _);
                    string minDayIso = (cutoff == DateTime.MinValue)
                        ? string.Empty
                        : cutoff.Date.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);

                    foreach (var d in days)
                    {
                        if (!string.IsNullOrEmpty(minDayIso) && (string.CompareOrdinal(d.Date, minDayIso) < 0))
                            continue;

                        const int PageSize = 4000;
                        int offset = 0;
                        while (true)
                        {
                            var page = GlobalInstances.Controller.ReadConnectionHistoryDayPage(d.Date, offset, PageSize, false, out int dayTotal);
                            if (page.Length == 0)
                                break;
                            list.AddRange(page);
                            offset += page.Length;
                            if (offset >= dayTotal)
                                break;
                        }
                    }
                }
                catch { }
                return list;
            });

            if (this.IsDisposed || (gen != LoadGeneration))
                return;

            RebuildStats(history, cutoff);
        }

        private void RebuildStats(List<ConnectionHistoryEntry> history, DateTime cutoff)
        {
            LastHistory = history;
            LastCutoff = cutoff;

            int dirMode = cmbDirectionFilter.SelectedIndex;
            var scoped = history.Where(e =>
            {
                if (cutoff != DateTime.MinValue && e.Timestamp < cutoff)
                    return false;
                if (dirMode == 1 && !Utils.IsInboundDirectionText(e.Direction))
                    return false;
                if (dirMode == 2 && !Utils.IsOutboundDirectionText(e.Direction))
                    return false;
                return true;
            }).ToList();

            int totalBlocked = 0;
            int totalBlockedIn = 0;
            int totalBlockedOut = 0;
            int totalClosed = 0;
            int blockedInternet = 0;
            int blockedLocal = 0;

            var appAgg = new Dictionary<string, (string Name, int Count, int InCount, int OutCount, DateTime Last, Dictionary<string, int> Reasons)>(StringComparer.OrdinalIgnoreCase);
            var targetAgg = new Dictionary<string, (string Network, int Blocked, int InBlocked, int OutBlocked, int Closed, DateTime Last)>(StringComparer.OrdinalIgnoreCase);
            var dayAgg = new Dictionary<DateTime, (int BlockedIn, int BlockedOut, int BlockedNet, int BlockedLocal, int Closed)>();

            foreach (var e in scoped)
            {
                bool isIn = Utils.IsInboundDirectionText(e.Direction);
                bool isOut = Utils.IsOutboundDirectionText(e.Direction);

                if (e.Event == ConnectionHistoryEvent.Blocked)
                {
                    totalBlocked++;
                    if (isIn) totalBlockedIn++;
                    else if (isOut) totalBlockedOut++;

                    if (string.Equals(e.Network, "Internet", StringComparison.OrdinalIgnoreCase))
                        blockedInternet++;
                    else
                        blockedLocal++;

                    string appKey = !string.IsNullOrEmpty(e.AppPath) ? e.AppPath : (!string.IsNullOrEmpty(e.ProcessName) ? e.ProcessName : Utils.T("(Unknown)", "(Không rõ)"));
                    string appName = !string.IsNullOrEmpty(e.ProcessName) ? e.ProcessName : Path.GetFileName(appKey);
                    if (!appAgg.TryGetValue(appKey, out var aStat))
                        aStat = (appName, 0, 0, 0, DateTime.MinValue, new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase));
                    aStat.Count++;
                    if (isIn) aStat.InCount++;
                    else if (isOut) aStat.OutCount++;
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
                        tStat = (e.Network, 0, 0, 0, 0, DateTime.MinValue);
                    if (e.Event == ConnectionHistoryEvent.Blocked)
                    {
                        tStat.Blocked++;
                        if (isIn) tStat.InBlocked++;
                        else if (isOut) tStat.OutBlocked++;
                    }
                    else if (e.Event == ConnectionHistoryEvent.Closed)
                    {
                        tStat.Closed++;
                    }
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
                    if (isIn) dStat.BlockedIn++;
                    else if (isOut) dStat.BlockedOut++;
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

            lastHistorySummaryPrefix = Utils.T(
                $"Blocked: {totalBlocked:N0} (⬇In:{totalBlockedIn:N0} | ⬆Out:{totalBlockedOut:N0}) | Closed: {totalClosed:N0}",
                $"Đã chặn: {totalBlocked:N0} (⬇Vào:{totalBlockedIn:N0} | ⬆Ra:{totalBlockedOut:N0}) | Đóng: {totalClosed:N0}");
            lblSummary.Text = lastHistorySummaryPrefix;

            // Tab 1: Top Blocked Apps
            listBlockedApps.BeginUpdate();
            listBlockedApps.Items.Clear();
            foreach (var kv in appAgg.OrderByDescending(x => x.Value.Count).Take(200))
            {
                string topReason = kv.Value.Reasons.OrderByDescending(r => r.Value).Select(r => r.Key).FirstOrDefault() ?? string.Empty;
                var li = new ListViewItem(kv.Value.Name);
                li.SubItems.Add(kv.Value.Count.ToString("N0", CultureInfo.InvariantCulture));
                li.SubItems.Add(kv.Value.InCount.ToString("N0", CultureInfo.InvariantCulture));
                li.SubItems.Add(kv.Value.OutCount.ToString("N0", CultureInfo.InvariantCulture));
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
                var li = new ListViewItem(kv.Key);
                li.SubItems.Add(domain ?? string.Empty);
                li.SubItems.Add(kv.Value.Network);
                li.SubItems.Add(kv.Value.Blocked.ToString("N0", CultureInfo.InvariantCulture));
                li.SubItems.Add(kv.Value.InBlocked.ToString("N0", CultureInfo.InvariantCulture));
                li.SubItems.Add(kv.Value.OutBlocked.ToString("N0", CultureInfo.InvariantCulture));
                li.SubItems.Add(kv.Value.Closed.ToString("N0", CultureInfo.InvariantCulture));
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
                li.SubItems.Add(kv.Value.BlockedIn.ToString("N0", CultureInfo.InvariantCulture));
                li.SubItems.Add(kv.Value.BlockedOut.ToString("N0", CultureInfo.InvariantCulture));
                li.SubItems.Add(kv.Value.BlockedNet.ToString("N0", CultureInfo.InvariantCulture));
                li.SubItems.Add(kv.Value.BlockedLocal.ToString("N0", CultureInfo.InvariantCulture));
                li.SubItems.Add(kv.Value.Closed.ToString("N0", CultureInfo.InvariantCulture));
                li.SubItems.Add(tot.ToString("N0", CultureInfo.InvariantCulture));
                listDaily.Items.Add(li);
            }
            listDaily.EndUpdate();

            // Tab 4: Live Active Snapshot
            BuildLiveActiveSnapshot();

            // Tab 5: Per-App Session Bandwidth
            RefreshAppBandwidthTab();
        }

        private void RefreshAppBandwidthTab()
        {
            if (!GlobalInstances.Controller.TryGetProcessTraffic(out _, out var appStats, out bool monitorActive))
                return;

            long totalSent = 0;
            long totalRecv = 0;
            foreach (var s in appStats)
            {
                totalSent += s.TotalSentBytes;
                totalRecv += s.TotalReceivedBytes;
            }

            if (!string.IsNullOrEmpty(lastHistorySummaryPrefix))
            {
                string bwPart = monitorActive
                    ? Utils.T(
                        $"Session Traffic: Up {PerProcessTrafficMonitor.FormatByteCount(totalSent)} / Down {PerProcessTrafficMonitor.FormatByteCount(totalRecv)}",
                        $"Lưu lượng phiên: Gửi {PerProcessTrafficMonitor.FormatByteCount(totalSent)} / Nhận {PerProcessTrafficMonitor.FormatByteCount(totalRecv)}")
                    : Utils.T("Bandwidth monitor inactive", "Bộ đo băng thông chưa bật");
                lblSummary.Text = $"{lastHistorySummaryPrefix}   |   {bwPart}";
            }

            string? prevSelectedKey = null;
            if (listAppBandwidth.SelectedItems.Count == 1)
                prevSelectedKey = listAppBandwidth.SelectedItems[0].SubItems[6].Text + "|" + listAppBandwidth.SelectedItems[0].Text;

            listAppBandwidth.BeginUpdate();
            listAppBandwidth.Items.Clear();
            foreach (var st in appStats)
            {
                long tot = st.TotalSentBytes + st.TotalReceivedBytes;
                string displayName = !string.IsNullOrEmpty(st.ProcessName)
                    ? st.ProcessName
                    : (!string.IsNullOrEmpty(st.AppPath) ? Path.GetFileName(st.AppPath) : Utils.T("(Unknown)", "(Không rõ)"));

                var li = new ListViewItem(displayName);
                li.SubItems.Add(PerProcessTrafficMonitor.FormatByteRate(st.SendBytesPerSec));
                li.SubItems.Add(PerProcessTrafficMonitor.FormatByteRate(st.RecvBytesPerSec));
                li.SubItems.Add(PerProcessTrafficMonitor.FormatByteCount(st.TotalSentBytes));
                li.SubItems.Add(PerProcessTrafficMonitor.FormatByteCount(st.TotalReceivedBytes));
                li.SubItems.Add(PerProcessTrafficMonitor.FormatByteCount(tot));
                li.SubItems.Add(st.AppPath);

                if (prevSelectedKey != null && ((st.AppPath + "|" + displayName) == prevSelectedKey))
                    li.Selected = true;

                listAppBandwidth.Items.Add(li);
            }
            listAppBandwidth.EndUpdate();
        }

        private void ApplyAppActionFromList(ListView lv, int pathColIndex, bool allow, RuleDirection dir)
        {
            if ((lv.SelectedItems.Count != 1) || !Controller.EnsureUnlockedServer())
                return;

            string path = lv.SelectedItems[0].SubItems[pathColIndex].Text;
            if (!File.Exists(path))
                return;

            var ex = Utils.BuildDirectionalAppException(new ExecutableSubject(path), allow, dir);
            Controller.AddExceptions(new List<FirewallExceptionV3> { ex }, false);
        }

        private void BlockSelectedTargetIp()
        {
            if ((listTargets.SelectedItems.Count != 1) || !IPAddress.TryParse(listTargets.SelectedItems[0].Text, out IPAddress? ip))
                return;

            var chosenDir = Utils.PromptDirectionChoice(
                this,
                Utils.T("Block Target IP by Direction - TinyWall", "Chặn IP đích theo Chiều - TinyWall"),
                Utils.T($"Block IP: {ip}", $"Chọn chiều chặn cho IP: {ip}"));
            if (!chosenDir.HasValue)
                return;

            Controller.AddIpsWithDirection(new[] { ip.ToString() }, allow: false, chosenDir.Value, "Stats Block IP");
        }

        private async Task LookupSelectedTargetIpAsync()
        {
            if ((listTargets.SelectedItems.Count != 1) || !IPAddress.TryParse(listTargets.SelectedItems[0].Text, out IPAddress? ip))
                return;

            string info = await IpInfoLookupHelper.LookupFormattedIpInfoAsync(ip);
            if (!this.IsDisposed)
                MessageBox.Show(this, info, Utils.T($"IP Info - {ip}", $"Thông tin IP - {ip}"), MessageBoxButtons.OK, MessageBoxIcon.Information);
        }

        private static void CopySelectedSubItem(ListView lv, int colIndex)
        {
            if (lv.SelectedItems.Count != 1 || colIndex >= lv.SelectedItems[0].SubItems.Count)
                return;

            string text = lv.SelectedItems[0].SubItems[colIndex].Text;
            if (string.IsNullOrEmpty(text))
                return;
            try { Clipboard.SetText(text); } catch { }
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
                4 => listAppBandwidth,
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
