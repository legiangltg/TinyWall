using DarkModeForms;
using pylorak.Utilities;
using pylorak.Windows;
using pylorak.Windows.NetStat;
using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.Globalization;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.NetworkInformation;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace pylorak.TinyWall
{
    internal partial class ConnectionsForm : Form
    {
        private readonly TinyWallController Controller;
        private readonly AsyncIconScanner IconScanner;
        private readonly Size IconSize = new((int)Math.Round(16 * Utils.DpiScalingFactor), (int)Math.Round(16 * Utils.DpiScalingFactor));
        private readonly DarkModeCS? DarkMode;
        private readonly WmPaintFilter? ListRepaintFilter;
        private readonly CheckBox chkProcessTree;
        private readonly CheckBox chkResolveHosts;
        private readonly CheckBox chkAutoRefresh;
        private readonly NumericUpDown numRefreshSec;
        private readonly TextBox txtFilter;
        private readonly ComboBox cmbDirectionFilter;
        private readonly ComboBox cmbViewPreset;
        private readonly Label lblFilterCount;
        private readonly Button btnPause;
        private readonly System.Windows.Forms.Timer autoRefreshTimer;
        private readonly Dictionary<int, int> SavedAllColumnWidths = new();
        private bool UpdatesPaused = false;
        private System.Collections.IComparer? SavedListSorter;
        private bool EnableListUpdate = false;
        private bool contextMenuOpen = false;
        private int updateGeneration = 0;

        private static readonly ConcurrentDictionary<string, string> ReverseDnsCache = new(StringComparer.OrdinalIgnoreCase);

        private const int COL_PROCESS = 0;
        private const int COL_SERVICE = 1;
        private const int COL_PROTOCOL = 2;
        private const int COL_LPORT = 3;
        private const int COL_LADDR = 4;
        private const int COL_RPORT = 5;
        private const int COL_RADDR = 6;
        private const int COL_NETWORK = 7;
        private const int COL_DIRECTION = 8;
        private const int COL_STATE = 9;
        private const int COL_TIMESTAMP = 10;
        private const int COL_USERNAME = 11;
        private const int COL_CMDLINE = 12;
        private const int COL_NOTE = 13;
        private const int COL_RHOST = 14;
        private const int COL_SIGNER = 15;
        private const int COL_TX_RATE = 16;
        private const int COL_RX_RATE = 17;
        private const int COL_TOTAL_TRAFFIC = 18;
        private const int COL_CPU = 19;
        private const int COL_RAM = 20;
        private const int COL_DISK_IO = 21;
        private Dictionary<uint, ProcessTrafficStat>? LatestTrafficByPid;
        private readonly ProcessResourceSampler ResourceSampler = new();
        private Dictionary<uint, ProcessResourceStat>? LatestResourcesByPid;

        internal ConnectionsForm(TinyWallController ctrl)
        {
            InitializeComponent();
            Utils.SetRightToLeft(this);
            if (Utils.IsDarkModeActive(ActiveConfig.Controller))
            {
                this.DarkMode = new(this, false) { ColorMode = DarkModeCS.DisplayMode.DarkMode };
                this.ListRepaintFilter = new WmPaintFilter(list);
            }
            this.IconList.ImageSize = IconSize;
            this.Icon = Resources.Icons.firewall;
            this.Controller = ctrl;

            const string TEMP_EXE_ICON_KEY = "generic-executable";
            const string TEMP_STORE_ICON_KEY = "store";
            this.IconList.Images.Add(TEMP_EXE_ICON_KEY, Utils.GetIconContained(".exe", IconSize.Width, IconSize.Height) ?? Resources.Icons.executable);
            this.IconList.Images.Add(TEMP_STORE_ICON_KEY, Resources.Icons.store);
            this.IconList.Images.Add("system", Resources.Icons.windows_small);
            this.IconList.Images.Add("network-drive", Resources.Icons.network_drive_small);
            this.IconScanner = new AsyncIconScanner(
                lvi =>
                {
                    var pi = (lvi.Tag as ProcessInfo)!;
                    return pi.Package.HasValue
                        ? pi.Package.Value.IconPath
                        : pi.Path;
                },
                IconList.Images.IndexOfKey(TEMP_EXE_ICON_KEY),
                IconList.Images.IndexOfKey(TEMP_STORE_ICON_KEY)
            );

            this.MinimumSize = new Size(1100, 380);
            this.KeyPreview = true;

            // Top live filter bar above ListView
            this.list.Location = new Point(this.list.Left, this.list.Top + 30);
            this.list.Height -= 30;

            var lblFilter = new Label
            {
                Text = Utils.T("Filter:", "Lọc:"),
                Location = new Point(12, 13),
                AutoSize = true
            };
            txtFilter = new TextBox
            {
                Location = new Point(52, 10),
                Size = new Size(175, 23)
            };
            txtFilter.TextChanged += (_, _) =>
            {
                if (EnableListUpdate)
                    UpdateList();
            };

            var lblDirFilter = new Label
            {
                Text = Utils.T("Dir:", "Chiều:"),
                Location = new Point(233, 13),
                AutoSize = true
            };
            cmbDirectionFilter = new ComboBox
            {
                Location = new Point(276, 10),
                Width = 156,
                DropDownStyle = ComboBoxStyle.DropDownList
            };
            cmbDirectionFilter.Items.AddRange(new object[]
            {
                Utils.T("All directions", "Tất cả chiều"),
                Utils.T("⬇ Inbound (IN) / Listen", "⬇ Chiều Vào (IN) / Listen"),
                Utils.T("⬆ Outbound (OUT)", "⬆ Chiều Ra (OUT)")
            });
            cmbDirectionFilter.SelectedIndex = 0;
            cmbDirectionFilter.SelectedIndexChanged += (_, _) =>
            {
                if (EnableListUpdate)
                    UpdateList();
            };

            var btnClearFilter = new Button
            {
                Text = Utils.T("Clear", "Xóa lọc"),
                Location = new Point(438, 9),
                Size = new Size(62, 24),
                UseVisualStyleBackColor = true
            };
            btnClearFilter.Click += (_, _) =>
            {
                bool changed = !string.IsNullOrEmpty(txtFilter.Text) || (cmbDirectionFilter.SelectedIndex != 0);
                txtFilter.Clear();
                cmbDirectionFilter.SelectedIndex = 0;
                if (changed && EnableListUpdate)
                    UpdateList();
            };

            cmbViewPreset = new ComboBox
            {
                Location = new Point(506, 10),
                Width = 172,
                DropDownStyle = ComboBoxStyle.DropDownList
            };
            cmbViewPreset.Items.AddRange(new object[]
            {
                Utils.T("View: All Columns (22)", "Hiển thị: Đầy đủ (22 cột)"),
                Utils.T("View: Net + CPU/RAM/Disk", "Hiển thị: Mạng + CPU/RAM/Disk"),
                Utils.T("View: Resource Focus", "Hiển thị: Tập trung Tài nguyên")
            });
            cmbViewPreset.SelectedIndex = 0;
            cmbViewPreset.SelectedIndexChanged += (_, _) => ApplyColumnPreset(cmbViewPreset.SelectedIndex);

            lblFilterCount = new Label
            {
                Location = new Point(684, 13),
                Size = new Size(Math.Max(120, this.ClientSize.Width - 941), 18),
                Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right,
                AutoEllipsis = true
            };

            btnPause = new Button
            {
                Text = Utils.T("⏸ Pause", "⏸ Tạm dừng"),
                Location = new Point(this.ClientSize.Width - 251, 9),
                Size = new Size(88, 24),
                Anchor = AnchorStyles.Top | AnchorStyles.Right,
                UseVisualStyleBackColor = true
            };
            btnPause.Click += (_, _) => ToggleUpdatesPaused();

            this.Controls.Add(lblFilter);
            this.Controls.Add(txtFilter);
            this.Controls.Add(lblDirFilter);
            this.Controls.Add(cmbDirectionFilter);
            this.Controls.Add(btnClearFilter);
            this.Controls.Add(cmbViewPreset);
            this.Controls.Add(lblFilterCount);
            this.Controls.Add(btnPause);

            var btnBlockedManager = new Button
            {
                Text = Utils.T("Rules && Block...", "Quy tắc && Chặn..."),
                Location = new Point(this.ClientSize.Width - 157, 9),
                Size = new Size(145, 24),
                Anchor = AnchorStyles.Top | AnchorStyles.Right,
                UseVisualStyleBackColor = true
            };
            btnBlockedManager.Click += (_, _) => Controller.ShowBlockedManager();
            this.Controls.Add(btnBlockedManager);

            var colNote = new ColumnHeader
            {
                Text = Utils.T("Note", "Ghi chú"),
                Width = 170,
                Tag = "colNote"
            };
            var colRemoteHost = new ColumnHeader
            {
                Text = Utils.T("Remote Host", "Tên miền (Host)"),
                Width = 175,
                Tag = "colRemoteHost"
            };
            var colSigner = new ColumnHeader
            {
                Text = Utils.T("Signer", "Chữ ký số"),
                Width = 160,
                Tag = "colSigner"
            };
            var colUploadRate = new ColumnHeader
            {
                Text = Utils.T("Upload Rate", "Tốc độ gửi"),
                Width = 95,
                Tag = "colUploadRate"
            };
            var colDownloadRate = new ColumnHeader
            {
                Text = Utils.T("Download Rate", "Tốc độ tải"),
                Width = 95,
                Tag = "colDownloadRate"
            };
            var colTotalTraffic = new ColumnHeader
            {
                Text = Utils.T("Total Up / Down", "Tổng Gửi / Nhận"),
                Width = 145,
                Tag = "colTotalTraffic"
            };
            var colCpu = new ColumnHeader
            {
                Text = Utils.T("CPU %", "CPU %"),
                Width = 72,
                Tag = "colCpu"
            };
            var colRam = new ColumnHeader
            {
                Text = Utils.T("RAM", "RAM"),
                Width = 88,
                Tag = "colRam"
            };
            var colDiskIo = new ColumnHeader
            {
                Text = Utils.T("Disk I/O (R / W)", "Disk I/O (Đọc / Ghi)"),
                Width = 145,
                Tag = "colDiskIo"
            };
            this.list.Columns.Add(colNote);
            this.list.Columns.Add(colRemoteHost);
            this.list.Columns.Add(colSigner);
            this.list.Columns.Add(colUploadRate);
            this.list.Columns.Add(colDownloadRate);
            this.list.Columns.Add(colTotalTraffic);
            this.list.Columns.Add(colCpu);
            this.list.Columns.Add(colRam);
            this.list.Columns.Add(colDiskIo);

            ResourceSampler.SampleAllActiveProcesses();
            this.list.DoubleClick += (_, _) =>
            {
                if (list.SelectedItems.Count == 1)
                    EditSelectedNotes();
            };

            var mnuRuleBuilder = new ToolStripMenuItem(Utils.T("Create Rule (App / IP / Port / Combined)...", "Tạo quy tắc Allow / Block (App, IP, Port, Kết hợp)..."), GlobalInstances.ApplyBtnIcon);
            mnuRuleBuilder.Click += (_, _) => OpenRuleBuilderForSelectedRow();

            var mnuInspectRule = new ToolStripMenuItem(Utils.T("Inspect Matching Rule & Edit...", "Kiểm tra quy tắc khớp & Mở sửa..."), Resources.Icons.info);
            mnuInspectRule.Click += (_, _) => InspectSelectedConnectionRule();

            var mnuUnblockPort = new ToolStripMenuItem(Utils.T("Unblock This Port Only...", "Mở chặn đúng cổng này..."), GlobalInstances.ApplyBtnIcon);
            mnuUnblockPort.Click += mnuUnblockPort_Click;

            var mnuAllowAppOut = new ToolStripMenuItem(Utils.T("⬆ Allow App Outbound Only (OUT)", "⬆ Mở App Chỉ Chiều Ra (OUT)"), GlobalInstances.ApplyBtnIcon);
            mnuAllowAppOut.Click += (_, _) => ApplyDirectionalAppAction(allow: true, RuleDirection.Out);

            var mnuAllowAppIn = new ToolStripMenuItem(Utils.T("⬇ Allow App Inbound Only (IN)", "⬇ Mở App Chỉ Chiều Vào (IN)"), GlobalInstances.ApplyBtnIcon);
            mnuAllowAppIn.Click += (_, _) => ApplyDirectionalAppAction(allow: true, RuleDirection.In);

            var mnuBlockAppOut = new ToolStripMenuItem(Utils.T("⬆ Block App Outbound Only (OUT)", "⬆ Chặn App Chỉ Chiều Ra (OUT)"), Resources.Icons.remove);
            mnuBlockAppOut.Click += (_, _) => ApplyDirectionalAppAction(allow: false, RuleDirection.Out);

            var mnuBlockAppIn = new ToolStripMenuItem(Utils.T("⬇ Block App Inbound Only (IN)", "⬇ Chặn App Chỉ Chiều Vào (IN)"), Resources.Icons.remove);
            mnuBlockAppIn.Click += (_, _) => ApplyDirectionalAppAction(allow: false, RuleDirection.In);

            var mnuHardBlock = new ToolStripMenuItem(Utils.T("⬍ Hard Block App (In & Out)", "⬍ Chặn cứng ứng dụng (Cả Vào & Ra)"), Resources.Icons.shield_red_small.ToBitmap());
            mnuHardBlock.Click += (_, _) => HardBlockSelectedApps();

            var mnuBlockRemoteIp = new ToolStripMenuItem(Utils.T("Block Remote IP (Choose In / Out / Both)...", "Chặn IP đích (Chọn Vào / Ra / Cả 2)..."), Resources.Icons.remove);
            mnuBlockRemoteIp.Click += (_, _) => BlockSelectedRemoteIps();

            var mnuSchedule = new ToolStripMenuItem(Utils.T("Schedule Block / Unblock (In & Out)...", "Lên lịch Chặn / Mở chặn (Vào & Ra)..."), Resources.Icons.firewall.ToBitmap());
            mnuSchedule.Click += mnuSchedule_Click;
            int unblockIdx = contextMenuStrip1.Items.IndexOf(mnuUnblock);
            contextMenuStrip1.Items.Insert((unblockIdx >= 0) ? (unblockIdx + 1) : 1, mnuRuleBuilder);
            contextMenuStrip1.Items.Insert((unblockIdx >= 0) ? (unblockIdx + 2) : 2, mnuInspectRule);
            contextMenuStrip1.Items.Insert((unblockIdx >= 0) ? (unblockIdx + 3) : 3, mnuUnblockPort);
            contextMenuStrip1.Items.Insert((unblockIdx >= 0) ? (unblockIdx + 4) : 4, mnuAllowAppOut);
            contextMenuStrip1.Items.Insert((unblockIdx >= 0) ? (unblockIdx + 5) : 5, mnuAllowAppIn);
            contextMenuStrip1.Items.Insert((unblockIdx >= 0) ? (unblockIdx + 6) : 6, mnuBlockAppOut);
            contextMenuStrip1.Items.Insert((unblockIdx >= 0) ? (unblockIdx + 7) : 7, mnuBlockAppIn);
            contextMenuStrip1.Items.Insert((unblockIdx >= 0) ? (unblockIdx + 8) : 8, mnuHardBlock);
            contextMenuStrip1.Items.Insert((unblockIdx >= 0) ? (unblockIdx + 9) : 9, mnuBlockRemoteIp);
            contextMenuStrip1.Items.Insert((unblockIdx >= 0) ? (unblockIdx + 10) : 10, mnuSchedule);

            var mnuConfigureLanIp = new ToolStripMenuItem(Utils.T("Configure LAN IP In/Out...", "Cấu hình IP LAN In/Out..."), Resources.Icons.network_drive_small);
            mnuConfigureLanIp.Click += mnuConfigureLanIp_Click;
            contextMenuStrip1.Items.Insert((unblockIdx >= 0) ? (unblockIdx + 11) : 11, mnuConfigureLanIp);

            var mnuEditNote = new ToolStripMenuItem(Utils.T("Edit Note...", "Sửa ghi chú..."), GlobalInstances.ModifyBtnIcon);
            mnuEditNote.Click += (_, _) => EditSelectedNotes();
            contextMenuStrip1.Items.Insert((unblockIdx >= 0) ? (unblockIdx + 12) : 12, mnuEditNote);

            var mnuLookupIpInfo = new ToolStripMenuItem(Utils.T("Lookup IP Info (Geo / ISP)...", "Tra cứu thông tin IP (Vị trí / ISP)..."), Resources.Icons.info);
            mnuLookupIpInfo.Click += async (_, _) => await LookupSelectedIpInfoAsync();
            int remoteWebIdx = contextMenuStrip1.Items.IndexOf(mnuRemoteAddressOnTheWeb);
            contextMenuStrip1.Items.Insert((remoteWebIdx >= 0) ? (remoteWebIdx + 1) : contextMenuStrip1.Items.Count, mnuLookupIpInfo);

            contextMenuStrip1.Closed += (_, _) => contextMenuOpen = false;
            contextMenuStrip1.Opening += (_, _) =>
            {
                contextMenuOpen = true;
                bool anySel = (list.SelectedIndices.Count > 0);
                mnuEditNote.Enabled = anySel;
                mnuAllowAppOut.Enabled = mnuAllowAppIn.Enabled = mnuBlockAppOut.Enabled = mnuBlockAppIn.Enabled = mnuHardBlock.Enabled = anySel;

                bool anyValidRemoteIp = false;
                foreach (ListViewItem item in list.SelectedItems)
                {
                    if (TryParsePublicOrLanIp(item.SubItems[COL_RADDR].Text, out _))
                    {
                        anyValidRemoteIp = true;
                        break;
                    }
                }
                mnuBlockRemoteIp.Enabled = anyValidRemoteIp;

                bool singleSel = (list.SelectedIndices.Count == 1);
                mnuRuleBuilder.Enabled = singleSel;
                mnuInspectRule.Enabled = singleSel;
                bool canSchedule = singleSel && !string.IsNullOrEmpty(((ProcessInfo)list.SelectedItems[0].Tag).Path);
                mnuSchedule.Enabled = canSchedule;

                if (singleSel && TryExtractConnectionPortRule(list.SelectedItems[0], out string pProto, out bool pInbound, out int pPort, out _))
                {
                    var pPi = (ProcessInfo)list.SelectedItems[0].Tag;
                    var pSubj = ResolveSmartSubjectForRow(pPi, pInbound, pPort);
                    string dirShort = pInbound ? "In" : "Out";
                    string svcHint = (pSubj is ServiceSubject ss) ? $" - {ss.ServiceName}" : string.Empty;
                    mnuUnblockPort.Enabled = !string.IsNullOrEmpty(pPi.Path) || pPi.Package.HasValue;
                    mnuUnblockPort.Text = Utils.T(
                        $"Unblock This Port Only ({dirShort} {pProto} :{pPort}{svcHint})...",
                        $"Mở chặn đúng cổng này ({dirShort} {pProto} :{pPort}{svcHint})...");
                }
                else
                {
                    mnuUnblockPort.Enabled = false;
                    mnuUnblockPort.Text = Utils.T("Unblock This Port Only...", "Mở chặn đúng cổng này...");
                }

                bool canLanIp = false;
                if (singleSel && TryParsePublicOrLanIp(list.SelectedItems[0].SubItems[COL_RADDR].Text, out _))
                    canLanIp = true;
                mnuConfigureLanIp.Enabled = canLanIp;
                mnuLookupIpInfo.Enabled = canLanIp;
            };

            var btnExportCsv = new Button
            {
                Text = Utils.T("Export CSV", "Xuất CSV"),
                Size = new Size(90, btnRefresh.Height),
                Location = new Point(btnRefresh.Left - 404, btnRefresh.Top),
                Anchor = AnchorStyles.Bottom | AnchorStyles.Right,
                UseVisualStyleBackColor = true
            };
            btnExportCsv.Click += (_, _) => ExportVisibleConnectionsCsv();

            var btnLanManager = new Button
            {
                Text = Utils.T("LAN Manager...", "Quản lý LAN..."),
                Size = new Size(102, btnRefresh.Height),
                Location = new Point(btnRefresh.Left - 308, btnRefresh.Top),
                Anchor = AnchorStyles.Bottom | AnchorStyles.Right,
                UseVisualStyleBackColor = true
            };
            btnLanManager.Click += (_, _) => Controller.ShowLanManager();

            var btnSchedules = new Button
            {
                Text = Utils.T("Schedules...", "Lịch trình..."),
                Size = new Size(95, btnRefresh.Height),
                Location = new Point(btnRefresh.Left - 200, btnRefresh.Top),
                Anchor = AnchorStyles.Bottom | AnchorStyles.Right,
                UseVisualStyleBackColor = true
            };
            btnSchedules.Click += (_, _) =>
            {
                using var sf = new SchedulesForm(Controller);
                sf.ShowDialog(this);
            };

            var btnHistory = new Button
            {
                Text = Utils.T("History...", "Lịch sử..."),
                Size = new Size(93, btnRefresh.Height),
                Location = new Point(btnRefresh.Left - 99, btnRefresh.Top),
                Anchor = AnchorStyles.Bottom | AnchorStyles.Right,
                UseVisualStyleBackColor = true
            };
            btnHistory.Click += (_, _) => Controller.ShowConnectionHistory();

            this.Controls.Add(btnExportCsv);
            this.Controls.Add(btnLanManager);
            this.Controls.Add(btnSchedules);
            this.Controls.Add(btnHistory);

            chkProcessTree = new CheckBox
            {
                Text = Utils.T("Process Tree (Parent -> Child)", "Cây tiến trình (Cha -> Con)"),
                Location = new Point(tableLayoutPanel1.Right + 16, tableLayoutPanel1.Top + 2),
                Anchor = AnchorStyles.Bottom | AnchorStyles.Left,
                AutoSize = true,
                UseVisualStyleBackColor = true
            };
            chkProcessTree.CheckedChanged += chkProcessTree_CheckedChanged;
            this.Controls.Add(chkProcessTree);

            chkResolveHosts = new CheckBox
            {
                Text = Utils.T("Resolve Hostnames", "Phân giải tên miền"),
                Location = new Point(tableLayoutPanel1.Right + 216, tableLayoutPanel1.Top + 2),
                Anchor = AnchorStyles.Bottom | AnchorStyles.Left,
                AutoSize = true,
                UseVisualStyleBackColor = true
            };
            chkResolveHosts.CheckedChanged += (_, _) =>
            {
                if (EnableListUpdate)
                    UpdateList();
            };
            this.Controls.Add(chkResolveHosts);

            chkAutoRefresh = new CheckBox
            {
                Text = Utils.T("Auto-refresh", "Tự làm mới"),
                Location = new Point(tableLayoutPanel1.Right + 358, tableLayoutPanel1.Top + 2),
                Anchor = AnchorStyles.Bottom | AnchorStyles.Left,
                AutoSize = true,
                UseVisualStyleBackColor = true
            };
            numRefreshSec = new NumericUpDown
            {
                Location = new Point(tableLayoutPanel1.Right + 452, tableLayoutPanel1.Top),
                Size = new Size(46, 22),
                Minimum = 2,
                Maximum = 60,
                Value = 3,
                Anchor = AnchorStyles.Bottom | AnchorStyles.Left
            };
            var lblSec = new Label
            {
                Text = "s",
                Location = new Point(tableLayoutPanel1.Right + 502, tableLayoutPanel1.Top + 3),
                AutoSize = true,
                Anchor = AnchorStyles.Bottom | AnchorStyles.Left
            };

            autoRefreshTimer = new System.Windows.Forms.Timer(this.components);
            chkAutoRefresh.CheckedChanged += (_, _) => UpdateAutoRefreshTimer();
            numRefreshSec.ValueChanged += (_, _) => UpdateAutoRefreshTimer();
            autoRefreshTimer.Tick += (_, _) =>
            {
                if (!UpdatesPaused && !contextMenuOpen && EnableListUpdate)
                    UpdateList();
            };

            this.Controls.Add(chkAutoRefresh);
            this.Controls.Add(numRefreshSec);
            this.Controls.Add(lblSec);
        }

        private void btnClose_Click(object sender, EventArgs e)
        {
            this.Close();
        }

        private readonly struct CachedProcessMeta
        {
            public readonly string Path;
            public readonly string CommandLine;
            public readonly string UserName;

            public CachedProcessMeta(string path, string commandLine, string userName)
            {
                Path = path;
                CommandLine = commandLine;
                UserName = userName;
            }
        }

        private static CachedProcessMeta GetProcessMetaCached(Dictionary<uint, CachedProcessMeta> cache, uint pid)
        {
            if (cache.TryGetValue(pid, out var meta))
                return meta;

            string path = Utils.GetPathOfProcessUseTwService(pid, GlobalInstances.Controller);
            Utils.GetDetailsOfProcessUseTwService(pid, GlobalInstances.Controller, out string commandLine, out string userName);
            meta = new CachedProcessMeta(path, commandLine, userName);
            cache.Add(pid, meta);
            return meta;
        }

        private static ProcessInfo CreateProcessInfoCached(Dictionary<uint, CachedProcessMeta> cache, uint pid, UwpPackageList packageList, ServicePidMap servicePids)
        {
            var meta = GetProcessMetaCached(cache, pid);
            return ProcessInfo.Create(pid, meta.Path, packageList, servicePids, meta.CommandLine, meta.UserName);
        }

        private bool ShouldDisplayNetwork(RemoteNetworkKind kind, bool isListenEntry)
        {
            if (isListenEntry)
                return true;

            return kind switch
            {
                RemoteNetworkKind.Internet => chkShowInternet.Checked,
                RemoteNetworkKind.Local or RemoteNetworkKind.Loopback => chkShowLocal.Checked,
                _ => chkShowInternet.Checked || chkShowLocal.Checked,
            };
        }

        private void UpdateList()
        {
            if (!EnableListUpdate)
            {
                return;
            }

            // Preserve current selection & scroll position across auto-refreshes
            var selectedKeys = new HashSet<string>(StringComparer.Ordinal);
            foreach (ListViewItem sel in list.SelectedItems)
                selectedKeys.Add(GetSelectionKey(sel));
            int prevTopIndex = list.TopItem?.Index ?? -1;

            int myGen = Interlocked.Increment(ref updateGeneration);
            IconScanner.CancelScan();
            var fwLogRequest = GlobalInstances.Controller.BeginReadFwLog();

            var trafficMap = new Dictionary<uint, ProcessTrafficStat>();
            if (GlobalInstances.Controller.TryGetProcessTraffic(out var pidStats, out _, out _))
            {
                foreach (var st in pidStats)
                    trafficMap[st.ProcessId] = st;
            }
            LatestTrafficByPid = trafficMap;
            LatestResourcesByPid = ResourceSampler.SampleAllActiveProcesses();

            var packageList = new UwpPackageList();
            var itemColl = new List<ListViewItem>();
            var procCache = new Dictionary<uint, CachedProcessMeta>();
            var servicePids = new ServicePidMap();
            var localSubnets = NetworkClassifier.GetLocalSubnets();

            // Retrieve IP tables while waiting for log entries

            DateTime now = DateTime.Now;
            TcpTable tcpTable = NetStat.GetExtendedTcp4Table(false);
            foreach (TcpRow tcpRow in tcpTable)
            {
                bool isListen = tcpRow.State == TcpState.Listen;
                if ((chkShowListen.Checked && isListen)
                  || (chkShowActive.Checked && !isListen))
                {
                    var netKind = NetworkClassifier.ClassifyRemoteAddress(tcpRow.RemoteEndPoint.Address, localSubnets);
                    if (ShouldDisplayNetwork(netKind, isListen))
                    {
                        var pi = CreateProcessInfoCached(procCache, tcpRow.ProcessId, packageList, servicePids);
                        ConstructListItem(itemColl, pi, "TCP", tcpRow.LocalEndPoint, tcpRow.RemoteEndPoint, netKind, tcpRow.State.ToString(), now, RuleDirection.Invalid, packageList);
                    }
                }
            }
            tcpTable = NetStat.GetExtendedTcp6Table(false);
            foreach (TcpRow tcpRow in tcpTable)
            {
                bool isListen = tcpRow.State == TcpState.Listen;
                if ((chkShowListen.Checked && isListen)
                 || (chkShowActive.Checked && !isListen))
                {
                    var netKind = NetworkClassifier.ClassifyRemoteAddress(tcpRow.RemoteEndPoint.Address, localSubnets);
                    if (ShouldDisplayNetwork(netKind, isListen))
                    {
                        var pi = CreateProcessInfoCached(procCache, tcpRow.ProcessId, packageList, servicePids);
                        ConstructListItem(itemColl, pi, "TCP", tcpRow.LocalEndPoint, tcpRow.RemoteEndPoint, netKind, tcpRow.State.ToString(), now, RuleDirection.Invalid, packageList);
                    }
                }
            }

            if (chkShowListen.Checked)
            {
                var dummyEP = new IPEndPoint(0, 0);
                var udpTable = NetStat.GetExtendedUdp4Table(false);
                foreach (UdpRow udpRow in udpTable)
                {
                    var pi = CreateProcessInfoCached(procCache, udpRow.ProcessId, packageList, servicePids);
                    ConstructListItem(itemColl, pi, "UDP", udpRow.LocalEndPoint, dummyEP, RemoteNetworkKind.None, "Listen", now, RuleDirection.Invalid, packageList);
                }
                udpTable = NetStat.GetExtendedUdp6Table(false);
                foreach (UdpRow udpRow in udpTable)
                {
                    var pi = CreateProcessInfoCached(procCache, udpRow.ProcessId, packageList, servicePids);
                    ConstructListItem(itemColl, pi, "UDP", udpRow.LocalEndPoint, dummyEP, RemoteNetworkKind.None, "Listen", now, RuleDirection.Invalid, packageList);
                }
            }

            // Finished reading tables, continues with log processing
            var fwLog = pylorak.TinyWall.Controller.EndReadFwLog(fwLogRequest.Response);

            // Collect process snapshot once when needed for blocked PID resolution or process tree
            Dictionary<uint, ProcessSnapshotEntry>? procSnapshotMap = null;
            List<ProcessSnapshotEntry>? procSnapshotList = null;
            if (chkProcessTree.Checked || chkShowBlocked.Checked)
            {
                procSnapshotMap = new Dictionary<uint, ProcessSnapshotEntry>();
                procSnapshotList = new List<ProcessSnapshotEntry>();
                try
                {
                    foreach (var p in ProcessManager.CreateToolhelp32SnapshotExtended())
                    {
                        procSnapshotList.Add(p);
                        if (!procSnapshotMap.ContainsKey(p.ProcessId))
                            procSnapshotMap.Add(p.ProcessId, p);
                    }
                }
                catch { }
            }

            // Show log entries if requested by user
            if (chkShowBlocked.Checked)
            {
                // Preconstruct a constant value we might use many times. We force an IPv6-address simply because
                // we like its string representation (::) more than the IPv4 equivalent (0.0.0.0).
                var unspecifiedEndpoint = new IPEndPoint(new IPAddress(new byte[16]), 0);

                // Try to resolve PIDs heuristically
                var ProcessPathInfoMap = new Dictionary<string, List<ProcessSnapshotEntry>>();
                if (procSnapshotList != null)
                {
                    foreach (var p in procSnapshotList)
                    {
                        if (string.IsNullOrEmpty(p.ImagePath))
                            continue;

                        var key = p.ImagePath.ToLowerInvariant();
                        if (!ProcessPathInfoMap.ContainsKey(key))
                            ProcessPathInfoMap.Add(key, new List<ProcessSnapshotEntry>());
                        ProcessPathInfoMap[key].Add(p);
                    }
                }

                foreach (var e in fwLog)
                {
                    if (e.AppPath is null) continue;

                    var key = e.AppPath.ToLowerInvariant();
                    if (!ProcessPathInfoMap.ContainsKey(key))
                        continue;

                    var p = ProcessPathInfoMap[key];
                    if ((p.Count == 1) && (p[0].CreationTime < e.Timestamp.ToFileTime()))
                        e.ProcessId = p[0].ProcessId;
                }

                var filteredLog = new List<FirewallLogEntry>();
                TimeSpan refSpan = TimeSpan.FromSeconds((double)numBlockedSeconds.Value);
                for (int i = 0; i < fwLog.Length; ++i)
                {
                    FirewallLogEntry newEntry = fwLog[i];

                    // Ignore log entries older than refSpan
                    TimeSpan span = now - newEntry.Timestamp;
                    if (span > refSpan)
                        continue;

                    // This is a list of blocked applications, so only list each application once
                    // with its most recent block for the same filter group.
                    // Input list is presumed to be sorted in ascending order by timestamp.
                    if (newEntry.Event == FirewallLogEvent.ClassifyDrop)
                    {
                        bool matchFound = false;
                        for (int j = 0; j < filteredLog.Count; ++j)
                        {
                            FirewallLogEntry oldEntry = filteredLog[j];
                            if (oldEntry.Equals(newEntry, false))
                            {
                                matchFound = true;
                                oldEntry.Timestamp = newEntry.Timestamp;
                                break;
                            }
                        }

                        if (!matchFound)
                            filteredLog.Add(newEntry);
                    }
                }

                for (int i = 0; i < filteredLog.Count; ++i)
                {
                    FirewallLogEntry entry = filteredLog[i];

                    // Correct path capitalization
                    // TODO: Do this in the service, and minimize overhead. Right now if GetExactPath() fails,
                    // for example due to missing file system privileges, capitalization will not be corrected.
                    // The service has much more privileges, so doing this in the service would allow more paths
                    // to be corrected.
                    entry.AppPath = Utils.GetExactPath(entry.AppPath);

                    var blockedReasonText = entry.FilterGroup switch
                    {
                        FilterGroup.DefaultAction => Resources.Messages.FilterGroupDefaultAction,
                        FilterGroup.PortScan => Resources.Messages.FilterGroupPortScan,
                        FilterGroup.RawSocket => Resources.Messages.FilterGroupRawSocket,
                        FilterGroup.Blocklist => Resources.Messages.FilterGroupBlocklist,
                        FilterGroup.User => Resources.Messages.FilterGroupUser,
                        FilterGroup.ExternalApp => Resources.Messages.FilterGroupExternalApp,
                        _ => "???"
                    };
                    var blockedStateText = string.Format(Resources.Messages.ConnectionsBlockedEntryTemplate, blockedReasonText);
                    var localEndPoint = entry.LocalIp is null ? unspecifiedEndpoint : new IPEndPoint(new IPAddress(entry.LocalIp), entry.LocalPort);
                    var remoteEndPoint = entry.RemoteIp is null ? unspecifiedEndpoint : new IPEndPoint(new IPAddress(entry.RemoteIp), entry.RemotePort);
                    var netKind = NetworkClassifier.ClassifyRemoteAddress(remoteEndPoint.Address, localSubnets);
                    if (!ShouldDisplayNetwork(netKind, false))
                        continue;

                    string blockedCommandLine = string.Empty;
                    string blockedUserName = string.Empty;
                    if (entry.ProcessId != 0)
                    {
                        var meta = GetProcessMetaCached(procCache, entry.ProcessId);
                        blockedCommandLine = meta.CommandLine;
                        blockedUserName = meta.UserName;
                    }

                    var pi = ProcessInfo.Create(entry.ProcessId, entry.AppPath ?? string.Empty, entry.PackageId, packageList, servicePids, blockedCommandLine, blockedUserName);
                    ConstructListItem(itemColl, pi, entry.Protocol.ToString(), localEndPoint, remoteEndPoint, netKind, blockedStateText, entry.Timestamp, entry.Direction, packageList);
                }
            }

            int totalCollected = itemColl.Count;
            int totalIn = 0, totalOut = 0;
            foreach (var li in itemColl)
            {
                string dTxt = li.SubItems.Count > COL_DIRECTION ? li.SubItems[COL_DIRECTION].Text : string.Empty;
                string stTxt = li.SubItems.Count > COL_STATE ? li.SubItems[COL_STATE].Text : string.Empty;
                if (Utils.IsInboundDirectionText(dTxt) || string.Equals(stTxt, "Listen", StringComparison.OrdinalIgnoreCase)) totalIn++;
                else if (Utils.IsOutboundDirectionText(dTxt)) totalOut++;
            }

            string filterQuery = txtFilter.Text.Trim();
            int dirMode = cmbDirectionFilter.SelectedIndex;
            if (filterQuery.Length > 0 || dirMode > 0)
            {
                var filtered = new List<ListViewItem>(itemColl.Count);
                foreach (var li in itemColl)
                {
                    if (dirMode == 1)
                    {
                        string dTxt = li.SubItems.Count > COL_DIRECTION ? li.SubItems[COL_DIRECTION].Text : string.Empty;
                        string stTxt = li.SubItems.Count > COL_STATE ? li.SubItems[COL_STATE].Text : string.Empty;
                        if (!Utils.IsInboundDirectionText(dTxt) && !string.Equals(stTxt, "Listen", StringComparison.OrdinalIgnoreCase))
                            continue;
                    }
                    else if (dirMode == 2)
                    {
                        string dTxt = li.SubItems.Count > COL_DIRECTION ? li.SubItems[COL_DIRECTION].Text : string.Empty;
                        if (!Utils.IsOutboundDirectionText(dTxt))
                            continue;
                    }

                    if (filterQuery.Length > 0 && !MatchesFilter(li, filterQuery))
                        continue;
                    filtered.Add(li);
                }
                itemColl = filtered;
            }

            if (chkProcessTree.Checked && (procSnapshotMap != null))
            {
                itemColl = BuildProcessTreeItems(itemColl, procSnapshotMap, procCache, packageList, servicePids);
                list.ListViewItemSorter = null;
            }
            else if (list.ListViewItemSorter == null)
            {
                list.ListViewItemSorter = SavedListSorter ?? new ListViewItemComparer(10, null, false);
            }

            // Add items to list
            list.BeginUpdate();
            list.Items.Clear();
            list.Items.AddRange(itemColl.ToArray());
            if (selectedKeys.Count > 0)
            {
                foreach (ListViewItem li in list.Items)
                {
                    if (selectedKeys.Contains(GetSelectionKey(li)))
                        li.Selected = true;
                }
            }
            if ((prevTopIndex >= 0) && (prevTopIndex < list.Items.Count))
            {
                try { list.TopItem = list.Items[prevTopIndex]; } catch { }
            }
            list.EndUpdate();

            lblFilterCount.Text = (filterQuery.Length > 0 || dirMode > 0)
                ? Utils.T($"Showing {itemColl.Count:N0}/{totalCollected:N0} (⬇In:{totalIn} | ⬆Out:{totalOut})  •  Red:Block ⬇Orange:In ⬆Blue:Out", $"Hiện {itemColl.Count:N0}/{totalCollected:N0} (⬇Vào:{totalIn} | ⬆Ra:{totalOut})  •  Đỏ:Chặn ⬇Cam:Vào ⬆Xanh:Ra")
                : Utils.T($"{totalCollected:N0} conn (⬇In:{totalIn} | ⬆Out:{totalOut})  •  Red:Block ⬇Orange:In ⬆Blue:Out", $"{totalCollected:N0} kết nối (⬇Vào:{totalIn} | ⬆Ra:{totalOut})  •  Đỏ:Chặn ⬇Cam:Vào ⬆Xanh:Ra");

            // Load process icons asynchronously
            IconScanner.Rescan(itemColl, list, IconList);

            if (chkResolveHosts.Checked)
                StartBackgroundReverseDns(itemColl, myGen);
            StartBackgroundTrustInspection(itemColl, myGen);
        }

        private static string GetSelectionKey(ListViewItem li)
        {
            var pi = (ProcessInfo)li.Tag;
            string proto = li.SubItems.Count > COL_PROTOCOL ? li.SubItems[COL_PROTOCOL].Text : string.Empty;
            string lport = li.SubItems.Count > COL_LPORT ? li.SubItems[COL_LPORT].Text.Trim() : string.Empty;
            string raddr = li.SubItems.Count > COL_RADDR ? li.SubItems[COL_RADDR].Text : string.Empty;
            string rport = li.SubItems.Count > COL_RPORT ? li.SubItems[COL_RPORT].Text.Trim() : string.Empty;
            string state = li.SubItems.Count > COL_STATE ? li.SubItems[COL_STATE].Text : string.Empty;
            return $"{pi.Pid}|{proto}|{lport}|{raddr}|{rport}|{state}";
        }

        private static bool MatchesFilter(ListViewItem li, string query)
        {
            var pi = (ProcessInfo)li.Tag;
            if (!string.IsNullOrEmpty(pi.Path) && (pi.Path.IndexOf(query, StringComparison.OrdinalIgnoreCase) >= 0))
                return true;

            for (int i = 0; i < li.SubItems.Count; ++i)
            {
                string txt = li.SubItems[i].Text;
                if (!string.IsNullOrEmpty(txt) && (txt.IndexOf(query, StringComparison.OrdinalIgnoreCase) >= 0))
                    return true;
            }
            return false;
        }

        private static bool TryParsePublicOrLanIp(string text, out IPAddress? ip)
        {
            if (IPAddress.TryParse(text?.Trim(), out IPAddress? parsed)
                && !parsed.Equals(IPAddress.Any)
                && !parsed.Equals(IPAddress.IPv6Any)
                && !IPAddress.IsLoopback(parsed))
            {
                ip = parsed;
                return true;
            }
            ip = null;
            return false;
        }

        private void StartBackgroundReverseDns(List<ListViewItem> displayedItems, int generation)
        {
            var ipsToCheck = new List<string>();
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            foreach (var li in displayedItems)
            {
                if (li.SubItems.Count <= COL_RHOST)
                    continue;

                string ipStr = li.SubItems[COL_RADDR].Text.Trim();
                if (TryParsePublicOrLanIp(ipStr, out _) && seen.Add(ipStr))
                    ipsToCheck.Add(ipStr);
            }

            if (ipsToCheck.Count == 0)
                return;

            _ = Task.Run(async () =>
            {
                var fwdDns = DnsCacheResolver.SnapshotIpToDomainMap();
                var rdnsNeeded = new List<string>();
                foreach (string ipStr in ipsToCheck)
                {
                    if (!fwdDns.ContainsKey(ipStr) && !ReverseDnsCache.ContainsKey(ipStr))
                        rdnsNeeded.Add(ipStr);
                }

                if (rdnsNeeded.Count > 0)
                {
                    using var sem = new SemaphoreSlim(6);
                    var tasks = new List<Task>(rdnsNeeded.Count);
                    foreach (string ipStr in rdnsNeeded)
                    {
                        if (Volatile.Read(ref updateGeneration) != generation)
                            break;

                        tasks.Add(Task.Run(async () =>
                        {
                            await sem.WaitAsync().ConfigureAwait(false);
                            try
                            {
                                if (Volatile.Read(ref updateGeneration) != generation)
                                    return;

                                string host = string.Empty;
                                try
                                {
                                    var lookupTask = Dns.GetHostEntryAsync(ipStr);
                                    var completed = await Task.WhenAny(lookupTask, Task.Delay(2500)).ConfigureAwait(false);
                                    if (completed == lookupTask)
                                    {
                                        var entry = await lookupTask.ConfigureAwait(false);
                                        if (!string.IsNullOrWhiteSpace(entry.HostName)
                                            && !string.Equals(entry.HostName, ipStr, StringComparison.OrdinalIgnoreCase))
                                        {
                                            host = entry.HostName;
                                        }
                                    }
                                }
                                catch { }

                                ReverseDnsCache[ipStr] = host;
                            }
                            finally
                            {
                                sem.Release();
                            }
                        }));
                    }

                    await Task.WhenAll(tasks).ConfigureAwait(false);
                }

                if (this.IsDisposed || !this.IsHandleCreated || (Volatile.Read(ref updateGeneration) != generation))
                    return;

                try
                {
                    this.BeginInvoke((MethodInvoker)delegate
                    {
                        if (this.IsDisposed || (updateGeneration != generation))
                            return;

                        list.BeginUpdate();
                        try
                        {
                            foreach (ListViewItem li in list.Items)
                            {
                                if (li.SubItems.Count <= COL_RHOST)
                                    continue;

                                string ipStr = li.SubItems[COL_RADDR].Text.Trim();
                                if (fwdDns.TryGetValue(ipStr, out string? domain) && !string.IsNullOrEmpty(domain))
                                {
                                    li.SubItems[COL_RHOST].Text = domain;
                                }
                                else if (ReverseDnsCache.TryGetValue(ipStr, out string? host) && !string.IsNullOrEmpty(host))
                                {
                                    li.SubItems[COL_RHOST].Text = host;
                                }
                            }
                        }
                        finally
                        {
                            list.EndUpdate();
                        }
                    });
                }
                catch { }
            });
        }

        private void StartBackgroundTrustInspection(List<ListViewItem> displayedItems, int generation)
        {
            var pathsToInspect = new List<string>();
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            foreach (var li in displayedItems)
            {
                var pi = (ProcessInfo)li.Tag;
                if (!string.IsNullOrEmpty(pi.Path) && !BinaryTrustCache.TryGetCached(pi.Path, out _) && seen.Add(pi.Path))
                    pathsToInspect.Add(pi.Path);
            }

            if (pathsToInspect.Count == 0)
                return;

            _ = Task.Run(() =>
            {
                foreach (string p in pathsToInspect)
                {
                    if (Volatile.Read(ref updateGeneration) != generation)
                        return;
                    BinaryTrustCache.GetOrInspect(p);
                }

                if (this.IsDisposed || !this.IsHandleCreated || (Volatile.Read(ref updateGeneration) != generation))
                    return;

                try
                {
                    this.BeginInvoke((MethodInvoker)delegate
                    {
                        if (this.IsDisposed || (updateGeneration != generation))
                            return;

                        bool isDark = (DarkMode != null) && DarkMode.IsDarkMode;
                        list.BeginUpdate();
                        try
                        {
                            foreach (ListViewItem li in list.Items)
                            {
                                if (li.SubItems.Count <= COL_SIGNER)
                                    continue;

                                var pi = (ProcessInfo)li.Tag;
                                if (BinaryTrustCache.TryGetCached(pi.Path, out var trust))
                                {
                                    li.SubItems[COL_SIGNER].Text = trust.DisplayLabel;
                                    string state = li.SubItems[COL_STATE].Text;
                                    bool isNormalBack = li.BackColor.IsEmpty || (li.BackColor == list.BackColor);
                                    if (isNormalBack && !trust.IsTrusted && trust.IsSuspiciousPath && !string.Equals(state, "Process (Parent)", StringComparison.Ordinal))
                                    {
                                        li.BackColor = isDark ? Color.FromArgb(62, 52, 22) : Color.FromArgb(255, 248, 214);
                                    }
                                }
                            }
                        }
                        finally
                        {
                            list.EndUpdate();
                        }
                    });
                }
                catch { }
            });
        }

        private static uint GetValidParentPid(uint pid, Dictionary<uint, ProcessSnapshotEntry> procMap)
        {
            return Utils.GetValidParentPid(pid, procMap);
        }

        private List<ListViewItem> BuildProcessTreeItems(
            List<ListViewItem> flatItems,
            Dictionary<uint, ProcessSnapshotEntry> procMap,
            Dictionary<uint, CachedProcessMeta> procCache,
            UwpPackageList packageList,
            ServicePidMap servicePids)
        {
            var connsByPid = new Dictionary<uint, List<ListViewItem>>();
            foreach (var li in flatItems)
            {
                var pi = (ProcessInfo)li.Tag;
                if (!connsByPid.TryGetValue(pi.Pid, out var bucket))
                {
                    bucket = new List<ListViewItem>();
                    connsByPid.Add(pi.Pid, bucket);
                }
                bucket.Add(li);
            }

            var includedPids = new HashSet<uint>();
            var parentOfPid = new Dictionary<uint, uint>();

            foreach (uint startPid in new List<uint>(connsByPid.Keys))
            {
                if (startPid == 0)
                    continue;

                uint cur = startPid;
                var visited = new HashSet<uint>();
                while ((cur != 0) && visited.Add(cur))
                {
                    includedPids.Add(cur);
                    uint ppid = GetValidParentPid(cur, procMap);
                    if ((ppid != 0) && visited.Contains(ppid))
                        ppid = 0;

                    parentOfPid[cur] = ppid;
                    if (ppid == 0)
                        break;
                    cur = ppid;
                }
            }

            // Build placeholder rows for ancestor processes that have no connections of their own
            var processLabelByPid = new Dictionary<uint, string>();
            foreach (uint pid in includedPids)
            {
                if (!connsByPid.TryGetValue(pid, out var bucket))
                {
                    var meta = GetProcessMetaCached(procCache, pid);
                    string path = meta.Path;
                    if (string.IsNullOrEmpty(path) && procMap.TryGetValue(pid, out var snap) && !string.IsNullOrEmpty(snap.ImagePath))
                        path = snap.ImagePath;

                    var pi = ProcessInfo.Create(pid, path, packageList, servicePids, meta.CommandLine, meta.UserName);
                    var parentItem = CreateParentProcessListItem(pi, packageList);
                    bucket = new List<ListViewItem> { parentItem };
                    connsByPid.Add(pid, bucket);
                }

                processLabelByPid[pid] = bucket[0].Text;
            }

            // Build parent -> sorted child PIDs adjacency map
            var childrenByParent = new Dictionary<uint, List<uint>>();
            foreach (uint pid in includedPids)
            {
                uint ppid = parentOfPid.TryGetValue(pid, out uint p) ? p : 0;
                if (!childrenByParent.TryGetValue(ppid, out var children))
                {
                    children = new List<uint>();
                    childrenByParent.Add(ppid, children);
                }
                children.Add(pid);
            }

            int ComparePids(uint a, uint b)
            {
                string la = processLabelByPid.TryGetValue(a, out var sa) ? sa : string.Empty;
                string lb = processLabelByPid.TryGetValue(b, out var sb) ? sb : string.Empty;
                int cmp = string.Compare(la, lb, StringComparison.OrdinalIgnoreCase);
                return (cmp != 0) ? cmp : a.CompareTo(b);
            }

            foreach (var listPids in childrenByParent.Values)
                listPids.Sort(ComparePids);

            var result = new List<ListViewItem>(flatItems.Count + includedPids.Count);
            var emitted = new HashSet<uint>();

            void Visit(uint pid, string indent, bool isLast, bool isRoot)
            {
                if (!emitted.Add(pid))
                    return;

                string branchPrefix = isRoot ? string.Empty : (indent + (isLast ? "└─ " : "├─ "));
                string childIndent = isRoot ? string.Empty : (indent + (isLast ? "   " : "│  "));
                bool hasChildren = childrenByParent.TryGetValue(pid, out var kids) && (kids.Count > 0);

                var rows = connsByPid[pid];
                rows[0].Text = branchPrefix + rows[0].Text;
                result.Add(rows[0]);

                for (int i = 1; i < rows.Count; ++i)
                {
                    string extraPrefix = childIndent + (hasChildren ? "│  · " : "   · ");
                    rows[i].Text = extraPrefix + rows[i].Text;
                    result.Add(rows[i]);
                }

                if (hasChildren && (kids != null))
                {
                    for (int i = 0; i < kids.Count; ++i)
                        Visit(kids[i], childIndent, i == (kids.Count - 1), false);
                }
            }

            if (childrenByParent.TryGetValue(0, out var roots))
            {
                for (int i = 0; i < roots.Count; ++i)
                    Visit(roots[i], string.Empty, i == (roots.Count - 1), true);
            }

            if (connsByPid.TryGetValue(0, out var pidZeroRows))
                result.AddRange(pidZeroRows);

            return result;
        }

        private ListViewItem CreateProcessBaseListItem(ProcessInfo e, UwpPackageList uwpList)
        {
            int GetCachedIconIndex(ListViewItem li, int fallbackIconIndex)
            {
                var iconKey = IconScanner.PathExtractor(li);
                if (Utils.IsNullOrEmpty(iconKey))
                    return fallbackIconIndex;

                var idx = IconList.Images.IndexOfKey(iconKey);
                return idx >= 0 ? idx : fallbackIconIndex;
            }

            // If the process isn't running in an appContainer, we don't want to treat it as UWP package
            if (e.Package.HasValue && !uwpList.IsAppContainerApp(e.Package.Value))
                e.Package = null;

            string name = e.Package.HasValue ? e.Package.Value.Name : System.IO.Path.GetFileName(e.Path);
            if (string.IsNullOrEmpty(name))
                name = e.Path;
            string title = (e.Pid != 0) ? $"{name} ({e.Pid})" : $"{name}";
            ListViewItem li = new(title) { Tag = e, ToolTipText = e.Path };

            if (e.Package.HasValue)
            {
                li.ImageIndex = GetCachedIconIndex(li, IconScanner.TemporaryIconIdx[1]);
            }
            else if (e.Path == "System")
            {
                li.ImageIndex = IconList.Images.IndexOfKey("system");
            }
            else if (NetworkPath.IsNetworkPath(e.Path))
            {
                li.ImageIndex = IconList.Images.IndexOfKey("network-drive");
            }
            else
            {
                li.ImageIndex = GetCachedIconIndex(li, IconScanner.TemporaryIconIdx[0]);
            }

            if (e.Pid == 0)
                li.SubItems.Add(string.Empty);
            else
                li.SubItems.Add(string.Join(", ", e.Services.ToArray()));

            return li;
        }

        private ListViewItem CreateParentProcessListItem(ProcessInfo e, UwpPackageList uwpList)
        {
            ListViewItem li = CreateProcessBaseListItem(e, uwpList);
            li.SubItems.Add(string.Empty); // Protocol
            li.SubItems.Add(string.Empty); // Local Port
            li.SubItems.Add(string.Empty); // Local Address
            li.SubItems.Add(string.Empty); // Remote Port
            li.SubItems.Add(string.Empty); // Remote Address
            li.SubItems.Add(string.Empty); // Network
            li.SubItems.Add(string.Empty); // Direction
            li.SubItems.Add("Process (Parent)");
            li.SubItems.Add(string.Empty); // Timestamp
            li.SubItems.Add(e.UserName);
            li.SubItems.Add(e.CommandLine);
            li.SubItems.Add(ResolveNoteForItem(li).note);
            li.SubItems.Add(string.Empty); // Remote Host
            string pSigner = BinaryTrustCache.TryGetCached(e.Path, out var pTrust) ? pTrust.DisplayLabel : string.Empty;
            li.SubItems.Add(pSigner);
            AppendTrafficSubItems(li, e.Pid);
            ApplyVisualRowStyle(li, false, false, true);
            return li;
        }

        private void AppendTrafficSubItems(ListViewItem li, uint pid)
        {
            if (LatestTrafficByPid != null && LatestTrafficByPid.TryGetValue(pid, out var stat))
            {
                li.SubItems.Add(PerProcessTrafficMonitor.FormatByteRate(stat.SendBytesPerSec));
                li.SubItems.Add(PerProcessTrafficMonitor.FormatByteRate(stat.RecvBytesPerSec));
                li.SubItems.Add($"{PerProcessTrafficMonitor.FormatByteCount(stat.TotalSentBytes)} / {PerProcessTrafficMonitor.FormatByteCount(stat.TotalReceivedBytes)}");
            }
            else
            {
                li.SubItems.Add("-");
                li.SubItems.Add("-");
                li.SubItems.Add("0 B / 0 B");
            }

            if (LatestResourcesByPid != null && LatestResourcesByPid.TryGetValue(pid, out var res))
            {
                li.SubItems.Add(ProcessResourceSampler.FormatCpuPercent(res.CpuPercent));
                li.SubItems.Add(ProcessResourceSampler.FormatRam(res.WorkingSetBytes));
                li.SubItems.Add(ProcessResourceSampler.FormatDiskIo(res.DiskReadBytesPerSec, res.DiskWriteBytesPerSec));
            }
            else
            {
                li.SubItems.Add("-");
                li.SubItems.Add("-");
                li.SubItems.Add("-");
            }
        }

        private void ApplyVisualRowStyle(ListViewItem li, bool isBlocked, bool isListen, bool isParentPlaceholder, bool isSuspiciousUnsigned = false)
        {
            bool isDark = (DarkMode != null) && DarkMode.IsDarkMode;
            if (isBlocked)
            {
                li.BackColor = isDark ? Color.FromArgb(68, 28, 28) : Color.FromArgb(255, 232, 232);
            }
            else if (isParentPlaceholder)
            {
                li.BackColor = isDark ? Color.FromArgb(36, 44, 56) : Color.FromArgb(240, 244, 250);
            }
            else if (isSuspiciousUnsigned)
            {
                li.BackColor = isDark ? Color.FromArgb(62, 52, 22) : Color.FromArgb(255, 248, 214);
            }

            if (isListen && !isBlocked && !isParentPlaceholder)
            {
                li.ForeColor = isDark ? Color.FromArgb(165, 175, 190) : Color.DimGray;
            }
        }

        private void ConstructListItem(List<ListViewItem> itemColl, ProcessInfo e, string protocol, IPEndPoint localEP, IPEndPoint remoteEP, RemoteNetworkKind netKind, string state, DateTime ts, RuleDirection dir, UwpPackageList uwpList)
        {
            try
            {
                ListViewItem li = CreateProcessBaseListItem(e, uwpList);
                li.SubItems.Add(protocol);
                li.SubItems.Add(localEP.Port.ToString(CultureInfo.InvariantCulture).PadLeft(5));
                li.SubItems.Add(localEP.Address.ToString());
                li.SubItems.Add(remoteEP.Port.ToString(CultureInfo.InvariantCulture).PadLeft(5));
                li.SubItems.Add(remoteEP.Address.ToString());
                li.SubItems.Add(NetworkClassifier.FormatNetworkKind(netKind));
                switch (dir)
                {
                    case RuleDirection.In:
                        li.SubItems.Add(Utils.FormatDirectionBadge(RuleDirection.In));
                        break;
                    case RuleDirection.Out:
                        li.SubItems.Add(Utils.FormatDirectionBadge(RuleDirection.Out));
                        break;
                    default:
                        li.SubItems.Add(string.Empty);
                        break;
                }
                li.SubItems.Add(state);
                li.SubItems.Add(ts.ToString("yyyy/MM/dd HH:mm:ss"));
                li.SubItems.Add(e.UserName);
                li.SubItems.Add(e.CommandLine);
                li.SubItems.Add(ResolveNoteForItem(li).note);

                string cachedHost = string.Empty;
                if (chkResolveHosts.Checked && TryParsePublicOrLanIp(remoteEP.Address.ToString(), out _))
                    ReverseDnsCache.TryGetValue(remoteEP.Address.ToString(), out cachedHost);
                li.SubItems.Add(cachedHost ?? string.Empty);

                bool hasTrust = BinaryTrustCache.TryGetCached(e.Path, out var trustInfo);
                li.SubItems.Add(hasTrust ? trustInfo.DisplayLabel : string.Empty);
                AppendTrafficSubItems(li, e.Pid);

                bool isBlocked = (dir != RuleDirection.Invalid);
                bool isListen = !isBlocked && string.Equals(state, "Listen", StringComparison.OrdinalIgnoreCase);
                bool isSuspicious = hasTrust && !trustInfo.IsTrusted && trustInfo.IsSuspiciousPath;
                ApplyVisualRowStyle(li, isBlocked, isListen, false, isSuspicious);

                if (dir == RuleDirection.In || dir == RuleDirection.Out)
                {
                    bool isDark = (DarkMode != null) && DarkMode.IsDarkMode;
                    li.UseItemStyleForSubItems = false;
                    Color rowBg = li.BackColor;
                    Color rowFg = li.ForeColor;
                    foreach (ListViewItem.ListViewSubItem sub in li.SubItems)
                    {
                        if (!rowBg.IsEmpty) sub.BackColor = rowBg;
                        if (!rowFg.IsEmpty) sub.ForeColor = rowFg;
                    }
                    li.SubItems[COL_DIRECTION].ForeColor = (dir == RuleDirection.In)
                        ? (isDark ? Color.FromArgb(255, 165, 100) : Color.FromArgb(190, 62, 12))
                        : (isDark ? Color.FromArgb(115, 185, 255) : Color.FromArgb(21, 101, 192));
                    li.SubItems[COL_DIRECTION].Font = new Font(list.Font, FontStyle.Bold);
                }

                itemColl.Add(li);
            }
            catch
            {
                // Most probably process ID has become invalid,
                // but we also catch other errors too.
                // Simply do not add item to the list.
                return;
            }
        }

        private static SortColumnKind GetColumnSortKind(int column)
        {
            return column switch
            {
                COL_LPORT or COL_RPORT or COL_CPU => SortColumnKind.Numeric,
                COL_LADDR or COL_RADDR => SortColumnKind.IpAddress,
                COL_TIMESTAMP => SortColumnKind.DateTime,
                COL_TX_RATE or COL_RX_RATE or COL_TOTAL_TRAFFIC or COL_RAM or COL_DISK_IO => SortColumnKind.ByteSize,
                _ => SortColumnKind.Text
            };
        }

        private void list_ColumnClick(object sender, ColumnClickEventArgs e)
        {
            if (chkProcessTree.Checked)
                return;

            var oldSorter = list.ListViewItemSorter as ListViewItemComparer;
            var newSorter = new ListViewItemComparer(e.Column, null, true, GetColumnSortKind(e.Column));
            if ((oldSorter != null) && (oldSorter.Column == newSorter.Column))
                newSorter.Ascending = !oldSorter.Ascending;

            SavedListSorter = newSorter;
            list.ListViewItemSorter = newSorter;
        }

        private void chkProcessTree_CheckedChanged(object? sender, EventArgs e)
        {
            if (EnableListUpdate)
                UpdateList();
        }

        private void btnRefresh_Click(object sender, EventArgs e)
        {
            UpdateList();
        }

        private void chkShowListen_CheckedChanged(object sender, EventArgs e)
        {
            UpdateList();
        }

        private void chkShowBlocked_CheckedChanged(object sender, EventArgs e)
        {
            UpdateList();
        }

        private void numBlockedSeconds_ValueChanged(object sender, EventArgs e)
        {
            if (EnableListUpdate && chkShowBlocked.Checked)
                UpdateList();
        }

        private void chkShowActive_CheckedChanged(object sender, EventArgs e)
        {
            UpdateList();
        }

        private void chkShowInternet_CheckedChanged(object sender, EventArgs e)
        {
            UpdateList();
        }

        private void chkShowLocal_CheckedChanged(object sender, EventArgs e)
        {
            UpdateList();
        }

        private void UpdateAutoRefreshTimer()
        {
            autoRefreshTimer.Interval = (int)numRefreshSec.Value * 1000;
            autoRefreshTimer.Enabled = chkAutoRefresh.Checked && EnableListUpdate;
        }

        private void ConnectionsForm_FormClosing(object sender, FormClosingEventArgs e)
        {
            autoRefreshTimer.Stop();
            Interlocked.Increment(ref updateGeneration);

            ActiveConfig.Controller.ConnFormWindowState = this.WindowState;
            if (this.WindowState == FormWindowState.Normal)
            {
                ActiveConfig.Controller.ConnFormWindowSize = this.Size;
                ActiveConfig.Controller.ConnFormWindowLoc = this.Location;
            }
            else
            {
                ActiveConfig.Controller.ConnFormWindowSize = this.RestoreBounds.Size;
                ActiveConfig.Controller.ConnFormWindowLoc = this.RestoreBounds.Location;
            }

            ActiveConfig.Controller.ConnFormShowConnections = this.chkShowActive.Checked;
            ActiveConfig.Controller.ConnFormShowOpenPorts = this.chkShowListen.Checked;
            ActiveConfig.Controller.ConnFormShowBlocked = this.chkShowBlocked.Checked;
            ActiveConfig.Controller.ConnFormBlockedSeconds = (int)this.numBlockedSeconds.Value;
            ActiveConfig.Controller.ConnFormShowInternet = this.chkShowInternet.Checked;
            ActiveConfig.Controller.ConnFormShowLocal = this.chkShowLocal.Checked;
            ActiveConfig.Controller.ConnFormProcessTree = this.chkProcessTree.Checked;
            ActiveConfig.Controller.ConnFormAutoRefresh = this.chkAutoRefresh.Checked;
            ActiveConfig.Controller.ConnFormRefreshSeconds = (int)this.numRefreshSec.Value;
            ActiveConfig.Controller.ConnFormResolveHostnames = this.chkResolveHosts.Checked;

            if (cmbViewPreset.SelectedIndex != 0)
                ApplyColumnPreset(0);

            ActiveConfig.Controller.ConnFormColumnWidths.Clear();
            foreach (ColumnHeader col in list.Columns)
                ActiveConfig.Controller.ConnFormColumnWidths.Add((string)col.Tag, col.Width);

            ActiveConfig.Controller.Save();
            IconScanner.Dispose();
        }

        private void ConnectionsForm_Load(object sender, EventArgs e)
        {
            Utils.SetDoubleBuffering(list, true);
            SavedListSorter = new ListViewItemComparer(COL_TIMESTAMP, null, false, SortColumnKind.DateTime);
            list.ListViewItemSorter = SavedListSorter;

            if (ActiveConfig.Controller.ConnFormWindowSize.Width != 0)
                this.Size = ActiveConfig.Controller.ConnFormWindowSize;
            if (ActiveConfig.Controller.ConnFormWindowLoc.X != 0)
            {
                this.Location = ActiveConfig.Controller.ConnFormWindowLoc;
                Utils.FixupFormPosition(this);
            }
            this.WindowState = ActiveConfig.Controller.ConnFormWindowState;
            this.chkShowActive.Checked = ActiveConfig.Controller.ConnFormShowConnections;
            this.chkShowListen.Checked = ActiveConfig.Controller.ConnFormShowOpenPorts;
            this.chkShowBlocked.Checked = ActiveConfig.Controller.ConnFormShowBlocked;
            int blockedSec = ActiveConfig.Controller.ConnFormBlockedSeconds;
            if (blockedSec < (int)this.numBlockedSeconds.Minimum || blockedSec > (int)this.numBlockedSeconds.Maximum)
                blockedSec = 300;
            this.numBlockedSeconds.Value = blockedSec;
            this.chkShowInternet.Checked = ActiveConfig.Controller.ConnFormShowInternet;
            this.chkShowLocal.Checked = ActiveConfig.Controller.ConnFormShowLocal;
            this.chkProcessTree.Checked = ActiveConfig.Controller.ConnFormProcessTree;
            int refSec = ActiveConfig.Controller.ConnFormRefreshSeconds;
            if (refSec < (int)this.numRefreshSec.Minimum || refSec > (int)this.numRefreshSec.Maximum)
                refSec = 3;
            this.numRefreshSec.Value = refSec;
            this.chkAutoRefresh.Checked = ActiveConfig.Controller.ConnFormAutoRefresh;
            this.chkResolveHosts.Checked = ActiveConfig.Controller.ConnFormResolveHostnames;

            foreach (ColumnHeader col in list.Columns)
            {
                if (ActiveConfig.Controller.ConnFormColumnWidths.TryGetValue((string)col.Tag, out int width))
                    col.Width = width;
            }
            CaptureFullColumnWidths();

            try
            {
                DarkModeCS.SendMessage(txtFilter.Handle, DarkModeCS.EM_SETCUEBANNER, IntPtr.Zero, Utils.T("Filter app, IP, port, PID...", "Lọc app, IP, cổng, PID..."));
            }
            catch { }

            EnableListUpdate = true;
            UpdateAutoRefreshTimer();
            UpdateList();
        }

        private void contextMenuStrip1_Opening(object sender, System.ComponentModel.CancelEventArgs e)
        {
            if (list.SelectedIndices.Count < 1)
                e.Cancel = true;

            // Don't allow Kill if we don't have a PID
            bool hasPid = true;
            foreach (ListViewItem li in list.SelectedItems)
            {
                hasPid &= ((ProcessInfo)li.Tag).Pid != 0;
            }
            mnuCloseProcess.Enabled = hasPid;
        }

        private void mnuCloseProcess_Click(object sender, EventArgs e)
        {
            var closedHistory = new List<ConnectionHistoryEntry>();

            foreach (ListViewItem li in list.SelectedItems)
            {
                var pi = (ProcessInfo)li.Tag;

                try
                {
                    using Process proc = Process.GetProcessById(unchecked((int)pi.Pid));
                    try
                    {
                        if (!proc.CloseMainWindow())
                            proc.Kill();

                        if (!proc.WaitForExit(5000))
                            throw new ApplicationException();
                        else
                        {
                            int.TryParse(li.SubItems[3].Text.Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out int lPort);
                            int.TryParse(li.SubItems[5].Text.Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out int rPort);
                            closedHistory.Add(new ConnectionHistoryEntry
                            {
                                Timestamp = DateTime.Now,
                                Event = ConnectionHistoryEvent.Closed,
                                ProcessId = pi.Pid,
                                ProcessName = pi.Package.HasValue ? pi.Package.Value.Name : System.IO.Path.GetFileName(pi.Path),
                                AppPath = pi.Path,
                                Services = li.SubItems[1].Text,
                                Protocol = li.SubItems[2].Text,
                                LocalPort = lPort,
                                LocalAddress = li.SubItems[4].Text,
                                RemotePort = rPort,
                                RemoteAddress = li.SubItems[6].Text,
                                Network = li.SubItems[7].Text,
                                Direction = li.SubItems[8].Text,
                                Reason = "Killed by user",
                                UserName = pi.UserName,
                                CommandLine = pi.CommandLine
                            });
                            UpdateList();
                        }
                    }
                    catch (InvalidOperationException)
                    {
                        // The process has already exited. Fine, that's just what we want :)
                    }
                    catch
                    {
                        MessageBox.Show(this, string.Format(CultureInfo.CurrentCulture, Resources.Messages.CouldNotCloseProcess, proc.ProcessName, pi.Pid), Resources.Messages.TinyWall, MessageBoxButtons.OK, MessageBoxIcon.Exclamation);
                    }
                }
                catch
                {
                    // The app has probably already quit. Leave it at that.
                }
            }

            if (closedHistory.Count > 0)
            {
                try { GlobalInstances.Controller.AddConnectionHistory(closedHistory.ToArray()); }
                catch { }
            }
        }

        private static (string connKey, string ipKey, string procKey) GetConnectionNoteKeys(ListViewItem li)
        {
            var pi = (ProcessInfo)li.Tag;
            string appId = pi.Package.HasValue
                ? pi.Package.Value.Name
                : (!string.IsNullOrEmpty(pi.Path) ? pi.Path : $"pid:{pi.Pid}");
            appId = appId.Trim().ToLowerInvariant();

            string procKey = $"proc|{appId}";
            string proto = li.SubItems[2].Text.Trim();
            string localPort = li.SubItems[3].Text.Trim();
            string remotePort = li.SubItems[5].Text.Trim();
            string remoteAddr = li.SubItems[6].Text.Trim();

            bool hasValidRemote = IPAddress.TryParse(remoteAddr, out IPAddress? remIp)
                && !remIp.Equals(IPAddress.Any)
                && !remIp.Equals(IPAddress.IPv6Any);

            string ipKey = hasValidRemote ? $"ip|{remIp}" : string.Empty;
            string connKey;
            if (!string.IsNullOrEmpty(proto))
            {
                connKey = hasValidRemote
                    ? $"conn|{appId}|{proto}|{remIp}:{remotePort}"
                    : $"conn|{appId}|{proto}|LISTEN|{localPort}";
            }
            else
            {
                connKey = procKey;
            }

            return (connKey, ipKey, procKey);
        }

        private static (string note, int matchedScope) ResolveNoteForItem(ListViewItem li)
        {
            var notes = ActiveConfig.Controller.ConnFormNotes;
            if ((notes == null) || (notes.Count == 0))
                return (string.Empty, 0);

            (string connKey, string ipKey, string procKey) = GetConnectionNoteKeys(li);
            if (!string.IsNullOrEmpty(connKey) && notes.TryGetValue(connKey, out string? n1) && !string.IsNullOrWhiteSpace(n1))
                return (n1, 0);
            if (!string.IsNullOrEmpty(ipKey) && notes.TryGetValue(ipKey, out string? n2) && !string.IsNullOrWhiteSpace(n2))
                return (n2, 1);
            if (!string.IsNullOrEmpty(procKey) && notes.TryGetValue(procKey, out string? n3) && !string.IsNullOrWhiteSpace(n3))
                return (n3, 2);

            return (string.Empty, 0);
        }

        private void RefreshAllNoteCells()
        {
            list.BeginUpdate();
            try
            {
                foreach (ListViewItem li in list.Items)
                {
                    if (li.SubItems.Count > 13)
                        li.SubItems[13].Text = ResolveNoteForItem(li).note;
                }
            }
            finally
            {
                list.EndUpdate();
            }
        }

        private void EditSelectedNotes()
        {
            if (list.SelectedItems.Count == 0)
                return;

            var first = list.SelectedItems[0];
            (string _, string firstIpKey, string firstProcKey) = GetConnectionNoteKeys(first);
            bool allowIpScope = !string.IsNullOrEmpty(firstIpKey);
            (string existingNote, int matchedScope) = (list.SelectedItems.Count == 1)
                ? ResolveNoteForItem(first)
                : (string.Empty, 0);

            string summary;
            if (list.SelectedItems.Count == 1)
            {
                string procTitle = first.SubItems[0].Text.Trim();
                string proto = first.SubItems[2].Text.Trim();
                string remAddr = first.SubItems[6].Text.Trim();
                string remPort = first.SubItems[5].Text.Trim();
                string lPort = first.SubItems[3].Text.Trim();
                summary = string.IsNullOrEmpty(proto)
                    ? procTitle
                    : (allowIpScope
                        ? $"{procTitle}  [{proto} -> {remAddr}:{remPort}]"
                        : $"{procTitle}  [{proto} Listen :{lPort}]");
            }
            else
            {
                summary = Utils.T($"{list.SelectedItems.Count} selected connections", $"Đã chọn {list.SelectedItems.Count} kết nối");
            }

            using var dlg = new Form
            {
                Text = Utils.T("Connection Note - TinyWall", "Ghi chú kết nối - TinyWall"),
                Icon = Resources.Icons.firewall,
                FormBorderStyle = FormBorderStyle.FixedDialog,
                MaximizeBox = false,
                MinimizeBox = false,
                StartPosition = FormStartPosition.CenterParent,
                ClientSize = new Size(460, 215)
            };
            Utils.SetRightToLeft(dlg);

            var lblTarget = new Label
            {
                Text = summary,
                Location = new Point(14, 12),
                Size = new Size(432, 20),
                AutoEllipsis = true
            };

            var lblNote = new Label { Text = Utils.T("Note:", "Ghi chú:"), Location = new Point(14, 42), AutoSize = true };
            var txtNote = new TextBox
            {
                Location = new Point(14, 62),
                Size = new Size(432, 23),
                Text = existingNote
            };

            var rbConn = new RadioButton
            {
                Text = Utils.T("This connection (App + Protocol + Target Endpoint)", "Kết nối này (Ứng dụng + Giao thức + Đích)"),
                Location = new Point(14, 96),
                AutoSize = true,
                Checked = (matchedScope == 0)
            };
            var rbIp = new RadioButton
            {
                Text = Utils.T($"Remote IP ({firstIpKey.Replace("ip|", string.Empty)})", $"IP đích ({firstIpKey.Replace("ip|", string.Empty)})"),
                Location = new Point(14, 120),
                AutoSize = true,
                Enabled = allowIpScope,
                Checked = (matchedScope == 1) && allowIpScope
            };
            var rbApp = new RadioButton
            {
                Text = Utils.T("Application (all connections for this app)", "Ứng dụng (mọi kết nối của ứng dụng này)"),
                Location = new Point(14, 144),
                AutoSize = true,
                Checked = (matchedScope == 2) || (!rbConn.Checked && !rbIp.Checked)
            };

            var btnClear = new Button
            {
                Text = Utils.T("Clear Note", "Xóa ghi chú"),
                Location = new Point(14, 176),
                Size = new Size(92, 28)
            };
            var btnOk = new Button
            {
                Text = Utils.T("OK", "Đồng ý"),
                DialogResult = DialogResult.OK,
                Location = new Point(272, 176),
                Size = new Size(82, 28),
                Image = GlobalInstances.ApplyBtnIcon,
                TextImageRelation = TextImageRelation.ImageBeforeText
            };
            var btnCancel = new Button
            {
                Text = Utils.T("Cancel", "Hủy"),
                DialogResult = DialogResult.Cancel,
                Location = new Point(364, 176),
                Size = new Size(82, 28),
                Image = GlobalInstances.CancelBtnIcon,
                TextImageRelation = TextImageRelation.ImageBeforeText
            };

            btnClear.Click += (_, _) =>
            {
                txtNote.Text = string.Empty;
                dlg.DialogResult = DialogResult.OK;
                dlg.Close();
            };

            dlg.AcceptButton = btnOk;
            dlg.CancelButton = btnCancel;
            dlg.Controls.AddRange(new Control[] { lblTarget, lblNote, txtNote, rbConn, rbIp, rbApp, btnClear, btnOk, btnCancel });

            if (Utils.IsDarkModeActive(ActiveConfig.Controller))
                _ = new DarkModeCS(dlg, false) { ColorMode = DarkModeCS.DisplayMode.DarkMode };

            if (dlg.ShowDialog(this) != DialogResult.OK)
                return;

            string newNote = txtNote.Text.Trim();
            foreach (ListViewItem li in list.SelectedItems)
            {
                (string cKey, string iKey, string pKey) = GetConnectionNoteKeys(li);
                string? targetKey = rbIp.Checked
                    ? (string.IsNullOrEmpty(iKey) ? null : iKey)
                    : (rbApp.Checked ? pKey : cKey);

                if (string.IsNullOrEmpty(targetKey))
                    continue;

                if (string.IsNullOrEmpty(newNote))
                    ActiveConfig.Controller.ConnFormNotes.Remove(targetKey!);
                else
                    ActiveConfig.Controller.ConnFormNotes[targetKey!] = newNote;
            }

            ActiveConfig.Controller.Save();
            RefreshAllNoteCells();
        }

        private void ExportVisibleConnectionsCsv()
        {
            var headers = new List<string>(list.Columns.Count);
            foreach (ColumnHeader col in list.Columns)
                headers.Add(col.Text);

            var rows = new List<string[]>(list.Items.Count);
            foreach (ListViewItem li in list.Items)
            {
                var row = new string[list.Columns.Count];
                for (int i = 0; i < row.Length; ++i)
                    row[i] = (i < li.SubItems.Count) ? li.SubItems[i].Text.Trim() : string.Empty;
                rows.Add(row);
            }

            CsvExportHelper.ExportWithDialog(this, $"tinywall-connections-{DateTime.Now:yyyyMMdd-HHmmss}.csv", headers, rows);
        }

        private void BlockSelectedRemoteIps()
        {
            if (list.SelectedItems.Count == 0)
                return;

            var ipsToAdd = new List<string>();
            foreach (ListViewItem li in list.SelectedItems)
            {
                if (TryParsePublicOrLanIp(li.SubItems[COL_RADDR].Text, out IPAddress? ip) && (ip != null))
                {
                    string ipStr = ip.ToString();
                    if (!ipsToAdd.Contains(ipStr, StringComparer.OrdinalIgnoreCase))
                        ipsToAdd.Add(ipStr);
                }
            }

            if (ipsToAdd.Count == 0)
                return;

            var chosenDir = Utils.PromptDirectionChoice(
                this,
                Utils.T("Block Remote IP by Direction - TinyWall", "Chặn IP đích theo Chiều - TinyWall"),
                Utils.T($"Block {ipsToAdd.Count} IP(s): {string.Join(", ", ipsToAdd)}", $"Chọn chiều chặn cho {ipsToAdd.Count} IP: {string.Join(", ", ipsToAdd)}"));
            if (!chosenDir.HasValue)
                return;

            Controller.AddIpsWithDirection(ipsToAdd, allow: false, chosenDir.Value, "Connections Block IP");
            UpdateList();
        }

        private void ApplyDirectionalAppAction(bool allow, RuleDirection dir)
        {
            if (list.SelectedItems.Count == 0 || !Controller.EnsureUnlockedServer())
                return;

            var exceptions = new List<FirewallExceptionV3>();
            foreach (ListViewItem li in list.SelectedItems)
            {
                var pi = (ProcessInfo)li.Tag;
                if (string.IsNullOrEmpty(pi.Path))
                    continue;

                ExceptionSubject subj = pi.Package.HasValue
                    ? new AppContainerSubject(pi.Package.Value)
                    : (pi.Services.Count > 0
                        ? new ServiceSubject(pi.Path, pi.Services.First())
                        : new ExecutableSubject(pi.Path));

                if (!exceptions.Any(ex => ex.Subject.Equals(subj)))
                    exceptions.Add(Utils.BuildDirectionalAppException(subj, allow, dir));
            }

            if (exceptions.Count == 0)
                return;

            Controller.AddExceptions(exceptions, false);
            UpdateList();
        }

        private void OpenRuleBuilderForSelectedRow()
        {
            if (list.SelectedItems.Count != 1)
                return;

            var li = list.SelectedItems[0];
            var pi = (ProcessInfo)li.Tag;
            string protoText = li.SubItems[COL_PROTOCOL].Text.Trim().ToUpperInvariant();
            Protocol proto = protoText == "TCP" ? Protocol.TCP : (protoText == "UDP" ? Protocol.UDP : Protocol.TcpUdp);
            int.TryParse(li.SubItems[COL_LPORT].Text.Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out int lport);
            int.TryParse(li.SubItems[COL_RPORT].Text.Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out int rport);

            bool isInbound = Utils.IsInboundDirectionText(li.SubItems[COL_DIRECTION].Text)
                || string.Equals(li.SubItems[COL_STATE].Text.Trim(), "Listen", StringComparison.OrdinalIgnoreCase);

            TryParsePublicOrLanIp(li.SubItems[COL_RADDR].Text, out IPAddress? rIp);

            var entry = new FirewallLogEntry
            {
                Timestamp = DateTime.Now,
                Event = FirewallLogEvent.ClassifyDrop,
                AppPath = string.IsNullOrEmpty(pi.Path) ? "System" : pi.Path,
                Protocol = proto,
                Direction = isInbound ? RuleDirection.In : RuleDirection.Out,
                LocalPort = lport,
                RemotePort = rport,
                RemoteIp = rIp?.GetAddressBytes()
            };

            string? explicitSvc = (pi.Services.Count == 1) ? pi.Services.First() : null;
            Controller.OpenRuleBuilderForEntry(entry, this, explicitSvc);
            UpdateList();
        }

        private void InspectSelectedConnectionRule()
        {
            if (list.SelectedItems.Count != 1)
                return;

            var li = list.SelectedItems[0];
            var pi = (ProcessInfo)li.Tag;
            string protoText = li.SubItems[COL_PROTOCOL].Text.Trim().ToUpperInvariant();
            Protocol proto = protoText == "TCP" ? Protocol.TCP : (protoText == "UDP" ? Protocol.UDP : Protocol.TcpUdp);
            int.TryParse(li.SubItems[COL_LPORT].Text.Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out int lport);
            int.TryParse(li.SubItems[COL_RPORT].Text.Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out int rport);

            bool isInbound = Utils.IsInboundDirectionText(li.SubItems[COL_DIRECTION].Text)
                || string.Equals(li.SubItems[COL_STATE].Text.Trim(), "Listen", StringComparison.OrdinalIgnoreCase);

            TryParsePublicOrLanIp(li.SubItems[COL_RADDR].Text, out IPAddress? rIp);
            bool isLocalNet = string.Equals(li.SubItems[COL_NETWORK].Text.Trim(), "Local", StringComparison.OrdinalIgnoreCase);

            var query = new ConnectionDiagnosticQuery
            {
                AppPath = pi.Path ?? string.Empty,
                PackageId = pi.Package?.Sid,
                Services = new List<string>(pi.Services),
                Protocol = proto,
                IsInbound = isInbound,
                LocalPort = lport,
                RemotePort = rport,
                RemoteAddress = rIp,
                IsLocalNetwork = isLocalNet
            };

            var res = RuleMatchDiagnostics.Diagnose(query, ActiveConfig.Service, Controller.GetCurrentMode());
            using var dlg = new Form
            {
                Text = Utils.T("Rule Match Diagnostics - TinyWall", "Chẩn đoán quy tắc khớp - TinyWall"),
                Icon = Resources.Icons.firewall,
                FormBorderStyle = FormBorderStyle.FixedDialog,
                MaximizeBox = false,
                MinimizeBox = false,
                StartPosition = FormStartPosition.CenterParent,
                ClientSize = new Size(640, 320)
            };
            Utils.SetRightToLeft(dlg);

            var lblVerdict = new Label
            {
                Text = $"{res.VerdictLabel}: {res.WinningRuleSummary}",
                Font = new Font(dlg.Font, FontStyle.Bold),
                Location = new Point(12, 12),
                Size = new Size(616, 22),
                AutoEllipsis = true
            };
            var txtDetails = new TextBox
            {
                Location = new Point(12, 40),
                Size = new Size(616, 224),
                Multiline = true,
                ReadOnly = true,
                ScrollBars = ScrollBars.Vertical,
                Text = res.DetailsText
            };
            var btnEditMatch = new Button
            {
                Text = Utils.T("Edit Matching Rule...", "Mở sửa quy tắc khớp..."),
                Location = new Point(12, 276),
                Size = new Size(190, 30),
                Image = GlobalInstances.ModifyBtnIcon,
                TextImageRelation = TextImageRelation.ImageBeforeText
            };
            btnEditMatch.Click += (_, _) =>
            {
                dlg.DialogResult = DialogResult.Yes;
                dlg.Close();
            };
            var btnCloseDlg = new Button
            {
                Text = Utils.T("Close", "Đóng"),
                Location = new Point(538, 276),
                Size = new Size(90, 30),
                DialogResult = DialogResult.Cancel
            };
            dlg.CancelButton = btnCloseDlg;
            dlg.Controls.AddRange(new Control[] { lblVerdict, txtDetails, btnEditMatch, btnCloseDlg });
            if (Utils.IsDarkModeActive(ActiveConfig.Controller))
                _ = new DarkModeCS(dlg, false) { ColorMode = DarkModeCS.DisplayMode.DarkMode };

            if (dlg.ShowDialog(this) == DialogResult.Yes)
            {
                if (!Controller.EnsureUnlockedServer())
                    return;

                if (res.MatchedLanRule != null)
                {
                    using var lf = new LanRuleForm(Utils.DeepClone(res.MatchedLanRule));
                    if (lf.ShowDialog(this) == DialogResult.OK)
                    {
                        var confCopy = Utils.DeepClone(ActiveConfig.Service);
                        int idx = confCopy.ActiveProfile.LanRules.FindIndex(r => r.Id == res.MatchedLanRule.Id);
                        if (idx >= 0) confCopy.ActiveProfile.LanRules[idx] = lf.Rule;
                        Controller.ApplyFirewallSettings(confCopy);
                    }
                }
                else if (res.MatchedScheduleRule != null)
                {
                    using var sf = new ScheduleRuleForm(res.MatchedScheduleRule, true);
                    if (sf.ShowDialog(this) == DialogResult.OK)
                    {
                        var confCopy = Utils.DeepClone(ActiveConfig.Service);
                        int idx = confCopy.ActiveProfile.ScheduledRules.FindIndex(r => r.Id == res.MatchedScheduleRule.Id);
                        if (idx >= 0) confCopy.ActiveProfile.ScheduledRules[idx] = sf.Rule;
                        Controller.ApplyFirewallSettings(confCopy);
                    }
                }
                else if (res.MatchedAppException != null)
                {
                    var ex = res.MatchedAppException;
                    if (ex.Policy is RuleListPolicy)
                    {
                        using var rf = new RuleListEditorForm(Utils.DeepClone(ex), true);
                        if (rf.ShowDialog(this) == DialogResult.OK)
                        {
                            var confCopy = Utils.DeepClone(ActiveConfig.Service);
                            confCopy.ActiveProfile.AppExceptions.RemoveAll(a => a.Id == ex.Id);
                            confCopy.ActiveProfile.AddExceptions(new[] { rf.EditedException });
                            Controller.ApplyFirewallSettings(confCopy);
                        }
                    }
                    else
                    {
                        using var af = new ApplicationExceptionForm(Utils.DeepClone(ex), true);
                        if (af.ShowDialog(this) == DialogResult.OK)
                        {
                            var confCopy = Utils.DeepClone(ActiveConfig.Service);
                            confCopy.ActiveProfile.AppExceptions.RemoveAll(a => a.Id == ex.Id);
                            confCopy.ActiveProfile.AddExceptions(af.ExceptionSettings);
                            Controller.ApplyFirewallSettings(confCopy);
                        }
                    }
                }
                else
                {
                    int navTarget = (res.ManagerTabIndex >= 3 && res.ManagerTabIndex <= 5)
                        ? res.ManagerTabIndex
                        : (query.IsInbound ? BlockedManagerForm.NAV_INBOUND : BlockedManagerForm.NAV_OUTBOUND);
                    Controller.ShowBlockedManager(navTarget);
                }
                UpdateList();
            }
        }

        private void HardBlockSelectedApps()
        {
            if (list.SelectedItems.Count == 0)
                return;

            if (!Controller.EnsureUnlockedServer())
                return;

            var exceptions = new List<FirewallExceptionV3>();
            foreach (ListViewItem li in list.SelectedItems)
            {
                var pi = (ProcessInfo)li.Tag;
                if (string.IsNullOrEmpty(pi.Path))
                    continue;

                ExceptionSubject subj = pi.Package.HasValue
                    ? new AppContainerSubject(pi.Package.Value)
                    : (pi.Services.Count > 0
                        ? new ServiceSubject(pi.Path, pi.Services.First())
                        : new ExecutableSubject(pi.Path));

                if (!exceptions.Any(ex => ex.Subject.Equals(subj)))
                    exceptions.Add(new FirewallExceptionV3(subj, HardBlockPolicy.Instance));
            }

            if (exceptions.Count == 0)
                return;

            Controller.AddExceptions(exceptions, false);
            UpdateList();
        }

        private async Task LookupSelectedIpInfoAsync()
        {
            if (list.SelectedItems.Count != 1)
                return;

            string ipText = list.SelectedItems[0].SubItems[COL_RADDR].Text.Trim();
            if (!TryParsePublicOrLanIp(ipText, out IPAddress? ip) || (ip == null))
                return;

            string infoText = await IpInfoLookupHelper.LookupFormattedIpInfoAsync(ip);
            if (!this.IsDisposed)
                MessageBox.Show(this, infoText, Utils.T($"IP Info - {ip}", $"Thông tin IP - {ip}"), MessageBoxButtons.OK, MessageBoxIcon.Information);
        }

        private void mnuConfigureLanIp_Click(object? sender, EventArgs e)
        {
            if (list.SelectedItems.Count != 1)
                return;

            if (!Controller.EnsureUnlockedServer())
                return;

            string remoteAddr = list.SelectedItems[0].SubItems[6].Text.Trim();
            if (!LanIpRule.TryNormalizeAddress(remoteAddr, out string normalizedAddr))
                return;

            var existing = ActiveConfig.Service.ActiveProfile.LanRules
                .Find(r => string.Equals(r.Address, normalizedAddr, StringComparison.OrdinalIgnoreCase));

            var template = existing ?? new LanIpRule(normalizedAddr)
            {
                InboundAction = LanRuleAction.Default,
                OutboundAction = LanRuleAction.Allow
            };

            using var dlg = new LanRuleForm(template);
            if (dlg.ShowDialog(this) == DialogResult.OK)
            {
                var confCopy = Utils.DeepClone(ActiveConfig.Service);
                int idx = confCopy.ActiveProfile.LanRules.FindIndex(r => r.Id == dlg.Rule.Id);
                if (idx >= 0)
                    confCopy.ActiveProfile.LanRules[idx] = dlg.Rule;
                else
                    confCopy.ActiveProfile.LanRules.Add(dlg.Rule);
                Controller.ApplyFirewallSettings(confCopy);
            }
        }

        private void mnuSchedule_Click(object? sender, EventArgs e)
        {
            if (list.SelectedItems.Count != 1)
                return;

            if (!Controller.EnsureUnlockedServer())
                return;

            var pi = (ProcessInfo)list.SelectedItems[0].Tag;
            if (string.IsNullOrEmpty(pi.Path))
                return;

            ExceptionSubject subj;
            if (pi.Package.HasValue)
                subj = new AppContainerSubject(pi.Package.Value);
            else if (pi.Services.Count > 0)
                subj = new ServiceSubject(pi.Path, pi.Services.First());
            else
                subj = new ExecutableSubject(pi.Path);

            using var dlg = new ScheduleRuleForm(new ScheduledRule(subj), false);
            if (dlg.ShowDialog(this) == DialogResult.OK)
            {
                var confCopy = Utils.DeepClone(ActiveConfig.Service);
                confCopy.ActiveProfile.ScheduledRules.Add(dlg.Rule);
                Controller.ApplyFirewallSettings(confCopy);
            }
        }

        private static bool TryExtractConnectionPortRule(ListViewItem li, out string proto, out bool isInbound, out int port, out bool isLocalNet)
        {
            proto = li.SubItems[2].Text.Trim().ToUpperInvariant();
            isInbound = false;
            port = 0;
            isLocalNet = string.Equals(li.SubItems[COL_NETWORK].Text.Trim(), "Local", StringComparison.OrdinalIgnoreCase);

            if ((proto != "TCP") && (proto != "UDP"))
                return false;

            string dirText = li.SubItems[COL_DIRECTION].Text.Trim();
            string stateText = li.SubItems[COL_STATE].Text.Trim();
            int.TryParse(li.SubItems[3].Text.Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out int localPort);
            int.TryParse(li.SubItems[5].Text.Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out int remotePort);

            if (Utils.IsInboundDirectionText(dirText)
                || string.Equals(stateText, "Listen", StringComparison.OrdinalIgnoreCase))
            {
                isInbound = true;
                port = localPort;
            }
            else
            {
                isInbound = false;
                port = remotePort;
            }

            return port > 0;
        }

        private static ExceptionSubject? ResolveSmartSubjectForRow(ProcessInfo pi, bool isInbound, int port)
        {
            if (pi.Package.HasValue)
                return new AppContainerSubject(pi.Package.Value);

            if (string.IsNullOrEmpty(pi.Path))
                return null;

            if (pi.Services.Count == 1)
                return new ServiceSubject(pi.Path, pi.Services.First());

            string fileName = System.IO.Path.GetFileName(pi.Path);
            if (string.Equals(fileName, "svchost.exe", StringComparison.OrdinalIgnoreCase))
            {
                string? inferredSvc = (isInbound, port) switch
                {
                    (false, 53) => "Dnscache",
                    (_, 5355) => "Dnscache",
                    (true, 3389) => "termservice",
                    (false, 123) => "W32Time",
                    (_, 67) or (_, 68) => "Dhcp",
                    _ => null
                };
                if (!string.IsNullOrEmpty(inferredSvc))
                    return new ServiceSubject(pi.Path, inferredSvc!);
            }

            return new ExecutableSubject(pi.Path);
        }

        private static FirewallExceptionV3? BuildPortExceptionForRow(ListViewItem li)
        {
            var pi = (ProcessInfo)li.Tag;
            if (!TryExtractConnectionPortRule(li, out string proto, out bool isInbound, out int port, out bool isLocalNet))
                return null;

            ExceptionSubject? subj = ResolveSmartSubjectForRow(pi, isInbound, port);
            if (subj == null)
                return null;

            string portStr = port.ToString(CultureInfo.InvariantCulture);
            var pol = new TcpUdpPolicy
            {
                LocalNetworkOnly = isLocalNet
            };
            if (isInbound)
            {
                if (proto == "TCP") pol.AllowedLocalTcpListenerPorts = portStr;
                else pol.AllowedLocalUdpListenerPorts = portStr;
            }
            else
            {
                if (proto == "TCP") pol.AllowedRemoteTcpConnectPorts = portStr;
                else pol.AllowedRemoteUdpConnectPorts = portStr;
            }

            return new FirewallExceptionV3(subj, pol);
        }

        private void mnuUnblockPort_Click(object? sender, EventArgs e)
        {
            if ((list.SelectedItems.Count != 1) || !Controller.EnsureUnlockedServer())
                return;

            var ex = BuildPortExceptionForRow(list.SelectedItems[0]);
            if (ex == null)
                return;

            Controller.AddExceptions(new List<FirewallExceptionV3> { ex }, true);
        }

        private void mnuUnblock_Click(object sender, EventArgs e)
        {
            if (!Controller.EnsureUnlockedServer())
                return;

            // For svchost.exe or System without a single resolved service on a specific row,
            // auto-fill ONLY the clicked port & inferred service instead of opening * on all svchost.exe processes.
            if (list.SelectedItems.Count == 1)
            {
                var singleLi = list.SelectedItems[0];
                var singlePi = (ProcessInfo)singleLi.Tag;
                string exeName = string.IsNullOrEmpty(singlePi.Path) ? string.Empty : System.IO.Path.GetFileName(singlePi.Path);
                bool isSharedHost = (singlePi.Services.Count != 1)
                    && (string.Equals(exeName, "svchost.exe", StringComparison.OrdinalIgnoreCase)
                        || string.Equals(singlePi.Path, "System", StringComparison.OrdinalIgnoreCase));
                if (isSharedHost)
                {
                    var smartEx = BuildPortExceptionForRow(singleLi);
                    if (smartEx != null)
                    {
                        Controller.AddExceptions(new List<FirewallExceptionV3> { smartEx }, true);
                        return;
                    }
                }
            }

            var selection = new List<ProcessInfo>();
            foreach (ListViewItem li in list.SelectedItems)
            {
                selection.Add((ProcessInfo)li.Tag);
            }
            Controller.WhitelistProcesses(selection);
        }

        private void mnuCopyRemoteAddress_Click(object sender, EventArgs e)
        {
            ListViewItem li = list.SelectedItems[0];
            string clipboardData = li.SubItems[6].Text;

            var dataObject = new DataObject();
            dataObject.SetData(DataFormats.UnicodeText, false, clipboardData);
            try
            {
                Clipboard.SetDataObject(dataObject, true, 20, 100);
            }
            catch
            {
                // Fail silently :(
            }
        }

        private void mnuVirusTotal_Click(object sender, EventArgs e)
        {
            try
            {
                ListViewItem li = list.SelectedItems[0];
                string filePath = ((ProcessInfo)li.Tag).Path;
                if (string.IsNullOrEmpty(filePath) || !System.IO.File.Exists(filePath))
                {
                    MessageBox.Show(this, Resources.Messages.CannotGetPathOfProcess, Resources.Messages.TinyWall, MessageBoxButtons.OK, MessageBoxIcon.Exclamation);
                    return;
                }

                using var vtForm = new VirusTotalScanForm(filePath);
                vtForm.ShowDialog(this);
            }
            catch
            {
                MessageBox.Show(this, Resources.Messages.CannotGetPathOfProcess, Resources.Messages.TinyWall, MessageBoxButtons.OK, MessageBoxIcon.Exclamation);
            }
        }

        private void mnuFileNameOnTheWeb_Click(object sender, EventArgs e)
        {
            try
            {
                ListViewItem li = list.SelectedItems[0];
                string procPath = ((ProcessInfo)li.Tag).Path;
                string query = !string.IsNullOrEmpty(procPath)
                    ? System.IO.Path.GetFileName(procPath)
                    : li.SubItems[0].Text;

                string url = string.Format(CultureInfo.InvariantCulture, "https://www.google.com/search?q={0}", Uri.EscapeDataString(query));
                Process.Start(new ProcessStartInfo(url) { UseShellExecute = true })?.Dispose();
            }
            catch
            {
                MessageBox.Show(this, Resources.Messages.CannotGetPathOfProcess, Resources.Messages.TinyWall, MessageBoxButtons.OK, MessageBoxIcon.Exclamation);
            }
        }

        private void mnuRemoteAddressOnTheWeb_Click(object sender, EventArgs e)
        {
            try
            {
                ListViewItem li = list.SelectedItems[0];
                string address = li.SubItems[6].Text;
                if (string.IsNullOrWhiteSpace(address))
                    return;

                string url = string.Format(CultureInfo.InvariantCulture, "https://www.google.com/search?q={0}", Uri.EscapeDataString(address));
                Process.Start(new ProcessStartInfo(url) { UseShellExecute = true })?.Dispose();
            }
            catch
            {
                MessageBox.Show(this, Resources.Messages.CannotGetPathOfProcess, Resources.Messages.TinyWall, MessageBoxButtons.OK, MessageBoxIcon.Exclamation);
            }
        }

        private void CaptureFullColumnWidths()
        {
            for (int i = 0; i < list.Columns.Count; ++i)
            {
                int w = list.Columns[i].Width;
                if (w > 0 || !SavedAllColumnWidths.ContainsKey(i))
                    SavedAllColumnWidths[i] = w > 0 ? w : 95;
            }
        }

        private void ApplyColumnPreset(int presetIdx)
        {
            if (list.Columns.Count <= COL_DISK_IO)
                return;

            // Save user's non-zero full widths whenever leaving All Columns mode
            if (SavedAllColumnWidths.Count == 0)
                CaptureFullColumnWidths();

            HashSet<int>? visibleCols = presetIdx switch
            {
                1 => new HashSet<int>
                {
                    COL_PROCESS, COL_SERVICE, COL_PROTOCOL, COL_LPORT, COL_RPORT, COL_RADDR,
                    COL_DIRECTION, COL_STATE, COL_RHOST, COL_TX_RATE, COL_RX_RATE,
                    COL_TOTAL_TRAFFIC, COL_CPU, COL_RAM, COL_DISK_IO
                },
                2 => new HashSet<int>
                {
                    COL_PROCESS, COL_SERVICE, COL_PROTOCOL, COL_RPORT, COL_RADDR, COL_DIRECTION,
                    COL_TX_RATE, COL_RX_RATE, COL_CPU, COL_RAM, COL_DISK_IO
                },
                _ => null
            };

            list.BeginUpdate();
            try
            {
                if (visibleCols == null)
                {
                    for (int i = 0; i < list.Columns.Count; ++i)
                    {
                        if (SavedAllColumnWidths.TryGetValue(i, out int w) && w > 0)
                            list.Columns[i].Width = w;
                        else if (list.Columns[i].Width <= 0)
                            list.Columns[i].Width = 95;
                    }
                }
                else
                {
                    for (int i = 0; i < list.Columns.Count; ++i)
                    {
                        if (list.Columns[i].Width > 0)
                            SavedAllColumnWidths[i] = list.Columns[i].Width;

                        if (visibleCols.Contains(i))
                            list.Columns[i].Width = SavedAllColumnWidths.TryGetValue(i, out int w) && w > 0 ? w : 95;
                        else
                            list.Columns[i].Width = 0;
                    }
                }
            }
            finally
            {
                list.EndUpdate();
            }
        }

        private void ToggleUpdatesPaused()
        {
            UpdatesPaused = !UpdatesPaused;
            btnPause.Text = UpdatesPaused ? Utils.T("▶ Resume", "▶ Tiếp tục") : Utils.T("⏸ Pause", "⏸ Tạm dừng");
        }

        private void ConnectionsForm_KeyDown(object sender, KeyEventArgs e)
        {
            if (e.KeyData == Keys.F5)
            {
                btnRefresh_Click(btnRefresh, EventArgs.Empty);
                e.Handled = true;
            }
            else if ((e.KeyData == Keys.Space) && !txtFilter.Focused && !numRefreshSec.Focused && !cmbDirectionFilter.Focused && !cmbViewPreset.Focused)
            {
                ToggleUpdatesPaused();
                e.Handled = true;
                e.SuppressKeyPress = true;
            }
        }

        private void mnuCopyPath_Click(object sender, EventArgs e)
        {
            var li = list.SelectedItems[0];
            var clipboardData = (li.Tag as ProcessInfo)!.Path;

            var dataObject = new DataObject();
            dataObject.SetData(DataFormats.UnicodeText, false, clipboardData);
            try
            {
                Clipboard.SetDataObject(dataObject, true, 20, 100);
            }
            catch
            {
                // Fail silently :(
            }
        }

        private void mnuOpenFolder_Click(object sender, EventArgs e)
        {
            var li = list.SelectedItems[0];
            var folderPath = System.IO.Path.GetDirectoryName((li.Tag as ProcessInfo)!.Path);
            Utils.StartProcessAndForget(folderPath, string.Empty, false);
        }
    }
}
