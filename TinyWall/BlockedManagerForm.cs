using DarkModeForms;
using pylorak.Windows;
using System;
using System.Collections;
using System.Collections.Generic;
using System.Drawing;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.Text;
using System.Windows.Forms;

namespace pylorak.TinyWall
{
    internal sealed class BlockedManagerForm : Form
    {
        internal const int NAV_APPS = 0;
        internal const int NAV_PORTS = 1;
        internal const int NAV_IPS = 2;
        internal const int NAV_DOMAINS = 3;
        internal const int NAV_INTERFACES = 4;
        internal const int NAV_KERNEL = 5;
        internal const int NAV_INBOUND = 10;
        internal const int NAV_OUTBOUND = 11;
        internal const int NAV_OVERVIEW = 12;

        private sealed class DirectionalRuleTag
        {
            public string Kind { get; set; } = string.Empty;
            public Guid Id { get; set; }
            public int RuleIndex { get; set; } = -1;
            public string Token { get; set; } = string.Empty;
            public string? AppPath { get; set; }
            public string? RemoteIp { get; set; }
            public int Port { get; set; }
            public Protocol Protocol { get; set; } = Protocol.TCP;
        }

        private readonly TinyWallController Controller;
        private readonly DarkModeCS? DarkMode;
        private readonly bool IsDark;

        private readonly TreeView navTree;
        private readonly TreeNode nodeInbound;
        private readonly TreeNode nodeOutbound;
        private readonly TreeNode nodeDom;
        private readonly TreeNode nodeIfaces;
        private readonly TreeNode nodeKernel;
        private readonly Dictionary<int, Panel> ViewPanels = new();
        private readonly Panel pnlViewHost;
        private readonly TableLayoutPanel topFilterBar;
        private readonly FlowLayoutPanel pnlLegend;
        private Control? legendWhitelistBox;
        private Control? legendWhitelistLbl;
        private readonly Label lblDirTop;
        private readonly TextBox txtSearch;
        private readonly ComboBox cmbStatusFilter;
        private readonly ComboBox cmbDirectionFilter;
        private readonly Dictionary<ListViewItem, int> ItemDirectionMask = new();

        private CheckBox? chkMgrLanInRdp;
        private CheckBox? chkMgrInetInRdp;
        private ComboBox? cmbMgrLanOut;
        private ComboBox? cmbMgrInetOut;
        private bool suppressPolicyEvents;

        private readonly ListView listInbound;
        private readonly ListView listOutbound;
        private readonly ListView listApps;
        private readonly ListView listPorts;
        private readonly ListView listIps;
        private readonly ListView listDomains;
        private readonly Label lblDomainStats;
        private readonly ListView listInterfaces;
        private readonly ListView listKernel;
        private readonly TextBox txtRawPermits;

        private List<ListViewItem> RawInboundItems = new();
        private List<ListViewItem> RawOutboundItems = new();
        private List<ListViewItem> RawAppItems = new();
        private List<ListViewItem> RawPortItems = new();
        private List<ListViewItem> RawIpItems = new();
        private List<ListViewItem> RawInterfaceItems = new();
        private List<ListViewItem> RawKernelItems = new();

        private int ActiveNavId;
        private string HostsRawText = string.Empty;
        private bool HostsLoaded;
        private List<(int LineIndex, string TargetIp, string Domain)> AllDomainEntries = new();
        private List<(int LineIndex, string TargetIp, string Domain)> FilteredDomainEntries = new();
        private int DomainSortColumn = -1;
        private bool DomainSortAscending = true;

        internal BlockedManagerForm(TinyWallController controller, int initialTabIndex = NAV_INBOUND)
        {
            Controller = controller;
            IsDark = Utils.IsDarkModeActive(ActiveConfig.Controller);

            this.Text = Utils.T("Windows Firewall-Style Rules Manager (Inbound / Outbound) - TinyWall", "Quản lý Tường lửa (Inbound Rules / Outbound Rules) - TinyWall");
            this.Icon = Resources.Icons.firewall;
            this.StartPosition = FormStartPosition.CenterParent;
            this.ClientSize = new Size(1120, 640);
            this.MinimumSize = new Size(900, 500);
            Utils.SetRightToLeft(this);

            // Left Windows Firewall style navigation pane
            navTree = new TreeView
            {
                Dock = DockStyle.Fill,
                FullRowSelect = true,
                HideSelection = false,
                ShowLines = true,
                ItemHeight = 24,
                BorderStyle = BorderStyle.FixedSingle
            };
            nodeInbound = new TreeNode(Utils.T("⬇ Inbound Rules", "⬇ Inbound Rules (Chiều Vào)")) { Tag = NAV_INBOUND };
            nodeOutbound = new TreeNode(Utils.T("⬆ Outbound Rules", "⬆ Outbound Rules (Chiều Ra)")) { Tag = NAV_OUTBOUND };
            nodeDom = new TreeNode(Utils.T("Domains & Hosts", "Tên miền / Blocklists")) { Tag = NAV_DOMAINS };
            nodeIfaces = new TreeNode(Utils.T("Network Interfaces", "Card mạng")) { Tag = NAV_INTERFACES };
            nodeKernel = new TreeNode(Utils.T("Kernel Socket Flags", "Cờ Socket Kernel")) { Tag = NAV_KERNEL };
            navTree.Nodes.AddRange(new TreeNode[] { nodeInbound, nodeOutbound, nodeDom, nodeIfaces, nodeKernel });
            navTree.AfterSelect += (_, e) =>
            {
                if (e.Node?.Tag is int navId)
                    SwitchNavView(navId);
            };

            pnlViewHost = new Panel { Dock = DockStyle.Fill };

            var lblSearchTop = new Label
            {
                Text = Utils.T("Search:", "Tìm kiếm:"),
                AutoSize = true,
                Anchor = AnchorStyles.Left,
                Margin = new Padding(0, 5, 6, 0)
            };
            txtSearch = new TextBox
            {
                Dock = DockStyle.Fill,
                Margin = new Padding(0, 2, 10, 0)
            };
            txtSearch.TextChanged += (_, _) => ApplyFiltersToAllTabs();

            var lblStatusTop = new Label
            {
                Text = Utils.T("Status:", "Trạng thái:"),
                AutoSize = true,
                Anchor = AnchorStyles.Left,
                Margin = new Padding(0, 5, 6, 0)
            };
            cmbStatusFilter = new ComboBox
            {
                Width = 175,
                DropDownStyle = ComboBoxStyle.DropDownList,
                Margin = new Padding(0, 2, 8, 0)
            };
            cmbStatusFilter.Items.AddRange(new object[]
            {
                Utils.T("All rules", "Tất cả trạng thái"),
                Utils.T("Blocked only", "Chỉ Đang chặn (Đỏ)"),
                Utils.T("Whitelist / Allowed", "Chỉ Cho phép / Whitelist"),
                Utils.T("Disabled only", "Chỉ Đang tắt (Xám)")
            });
            cmbStatusFilter.SelectedIndex = 0;
            cmbStatusFilter.SelectedIndexChanged += (_, _) => ApplyFiltersToAllTabs();

            lblDirTop = new Label
            {
                Text = Utils.T("Direction:", "Chiều:"),
                AutoSize = true,
                Anchor = AnchorStyles.Left,
                Margin = new Padding(0, 5, 6, 0)
            };
            cmbDirectionFilter = new ComboBox
            {
                Width = 175,
                DropDownStyle = ComboBoxStyle.DropDownList,
                Margin = new Padding(0, 2, 8, 0)
            };
            cmbDirectionFilter.Items.AddRange(new object[]
            {
                Utils.T("All directions", "Tất cả chiều"),
                Utils.T("⬇ Inbound (IN)", "⬇ Chỉ Chiều Vào (IN)"),
                Utils.T("⬆ Outbound (OUT)", "⬆ Chỉ Chiều Ra (OUT)"),
                Utils.T("⬍ Both In & Out", "⬍ Cả 2 chiều (Vào & Ra)")
            });
            cmbDirectionFilter.SelectedIndex = 0;
            cmbDirectionFilter.SelectedIndexChanged += (_, _) => ApplyFiltersToAllTabs();

            var btnClearFilter = new Button
            {
                Text = Utils.T("Clear", "Xóa lọc"),
                Size = new Size(76, 24),
                Margin = new Padding(0, 1, 0, 0),
                UseVisualStyleBackColor = true
            };
            btnClearFilter.Click += (_, _) =>
            {
                txtSearch.Text = string.Empty;
                cmbStatusFilter.SelectedIndex = 0;
                cmbDirectionFilter.SelectedIndex = 0;
            };

            topFilterBar = new TableLayoutPanel
            {
                Dock = DockStyle.Fill,
                AutoSize = true,
                ColumnCount = 7,
                RowCount = 1,
                Margin = new Padding(0, 0, 0, 6)
            };
            topFilterBar.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
            topFilterBar.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100F));
            topFilterBar.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
            topFilterBar.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
            topFilterBar.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
            topFilterBar.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
            topFilterBar.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
            topFilterBar.Controls.Add(lblSearchTop, 0, 0);
            topFilterBar.Controls.Add(txtSearch, 1, 0);
            topFilterBar.Controls.Add(lblDirTop, 2, 0);
            topFilterBar.Controls.Add(cmbDirectionFilter, 3, 0);
            topFilterBar.Controls.Add(lblStatusTop, 4, 0);
            topFilterBar.Controls.Add(cmbStatusFilter, 5, 0);
            topFilterBar.Controls.Add(btnClearFilter, 6, 0);

            // =====================================================
            // Views: Inbound Rules & Outbound Rules (Windows Firewall)
            // =====================================================
            listInbound = BuildDirectionalListView(isInbound: true);
            RegisterViewPanel(NAV_INBOUND, BuildDirectionalRulesPanel(RuleDirection.In, listInbound));

            listOutbound = BuildDirectionalListView(isInbound: false);
            RegisterViewPanel(NAV_OUTBOUND, BuildDirectionalRulesPanel(RuleDirection.Out, listOutbound));

            // =====================================================
            // Tab 1: Applications
            // =====================================================
            listApps = CreateStyledListView();
            listApps.Columns.Add(Utils.T("Application / Service", "Ứng dụng / Dịch vụ"), 185);
            listApps.Columns.Add(Utils.T("⬇ Inbound (IN)", "⬇ Chiều Vào (IN)"), 145);
            listApps.Columns.Add(Utils.T("⬆ Outbound (OUT)", "⬆ Chiều Ra (OUT)"), 145);
            listApps.Columns.Add(Utils.T("Ports / IP Details", "Chi tiết Cổng / IP"), 185);
            listApps.Columns.Add(Utils.T("Source", "Nguồn quy tắc"), 115);
            listApps.Columns.Add(Utils.T("Path / Target", "Đường dẫn / Đối tượng"), 200);
            listApps.DoubleClick += (_, _) => EditSelectedAppRule();

            var btnAppBlock = CreateTabButton(Utils.T("Block App ▾", "Chặn App ▾"), 128);
            btnAppBlock.Image = GlobalInstances.RemoveBtnIcon;
            btnAppBlock.TextImageRelation = TextImageRelation.ImageBeforeText;
            var ctxBtnAppBlock = new ContextMenuStrip();
            ctxBtnAppBlock.Items.Add(Utils.T("⬇ Block Inbound Only (IN)...", "⬇ Chặn Chỉ Chiều Vào (IN)..."), GlobalInstances.RemoveBtnIcon, (_, _) => BlockAppAction(RuleDirection.In));
            ctxBtnAppBlock.Items.Add(Utils.T("⬆ Block Outbound Only (OUT)...", "⬆ Chặn Chỉ Chiều Ra (OUT)..."), GlobalInstances.RemoveBtnIcon, (_, _) => BlockAppAction(RuleDirection.Out));
            ctxBtnAppBlock.Items.Add(Utils.T("⬍ Hard Block Both (In & Out)...", "⬍ Chặn cứng Cả 2 chiều (Vào & Ra)..."), GlobalInstances.RemoveBtnIcon, (_, _) => BlockAppAction(RuleDirection.InOut));
            btnAppBlock.Click += (_, _) => ctxBtnAppBlock.Show(btnAppBlock, new Point(0, -ctxBtnAppBlock.PreferredSize.Height));

            var btnAppUnblock = CreateTabButton(Utils.T("Allow App ▾", "Cho phép App ▾"), 135);
            btnAppUnblock.Image = GlobalInstances.ApplyBtnIcon;
            btnAppUnblock.TextImageRelation = TextImageRelation.ImageBeforeText;
            var ctxBtnAppAllow = new ContextMenuStrip();
            ctxBtnAppAllow.Items.Add(Utils.T("⬇ Allow Inbound Only (IN)...", "⬇ Mở Chỉ Chiều Vào (IN)..."), GlobalInstances.ApplyBtnIcon, (_, _) => AllowOrUnblockSelectedAppAction(RuleDirection.In));
            ctxBtnAppAllow.Items.Add(Utils.T("⬆ Allow Outbound Only (OUT)...", "⬆ Mở Chỉ Chiều Ra (OUT)..."), GlobalInstances.ApplyBtnIcon, (_, _) => AllowOrUnblockSelectedAppAction(RuleDirection.Out));
            ctxBtnAppAllow.Items.Add(Utils.T("⬍ Allow Both / Custom...", "⬍ Mở Cả 2 chiều / Tùy chỉnh..."), GlobalInstances.ApplyBtnIcon, (_, _) => AllowOrUnblockSelectedAppAction(RuleDirection.InOut));
            btnAppUnblock.Click += (_, _) => ctxBtnAppAllow.Show(btnAppUnblock, new Point(0, -ctxBtnAppAllow.PreferredSize.Height));

            var btnAppCombined = CreateTabButton(Utils.T("+ App + IP / Port...", "+ Thêm App + IP / Port..."), 165);
            btnAppCombined.Image = GlobalInstances.AddBtnIcon;
            btnAppCombined.TextImageRelation = TextImageRelation.ImageBeforeText;
            btnAppCombined.Click += (_, _) => AddCombinedAppRule();

            var btnAppToggle = CreateTabButton(Utils.T("Enable / Disable", "Bật / Tắt"), 100);
            btnAppToggle.Click += (_, _) => ToggleSelectedAppRules();

            var btnAppEdit = CreateTabButton(Utils.T("Edit Rule...", "Sửa quy tắc..."), 110);
            btnAppEdit.Image = GlobalInstances.ModifyBtnIcon;
            btnAppEdit.TextImageRelation = TextImageRelation.ImageBeforeText;
            btnAppEdit.Click += (_, _) => EditSelectedAppRule();

            var btnAppDelete = CreateTabButton(Utils.T("Delete Rule", "Xóa quy tắc"), 105);
            btnAppDelete.Click += (_, _) => RemoveSelectedAppRules();

            var ctxApps = new ContextMenuStrip();
            var mnuAppBlockIn = new ToolStripMenuItem(Utils.T("⬇ Block App Inbound Only (IN)...", "⬇ Chặn App Chỉ Chiều Vào (IN)..."), GlobalInstances.RemoveBtnIcon, (_, _) => BlockAppAction(RuleDirection.In));
            var mnuAppBlockOut = new ToolStripMenuItem(Utils.T("⬆ Block App Outbound Only (OUT)...", "⬆ Chặn App Chỉ Chiều Ra (OUT)..."), GlobalInstances.RemoveBtnIcon, (_, _) => BlockAppAction(RuleDirection.Out));
            var mnuAppBlockBoth = new ToolStripMenuItem(Utils.T("⬍ Hard Block App (In & Out)...", "⬍ Chặn cứng App (Vào & Ra)..."), GlobalInstances.RemoveBtnIcon, (_, _) => BlockAppAction(RuleDirection.InOut));
            var mnuAppAllowIn = new ToolStripMenuItem(Utils.T("⬇ Allow App Inbound Only (IN)...", "⬇ Mở App Chỉ Chiều Vào (IN)..."), GlobalInstances.ApplyBtnIcon, (_, _) => AllowOrUnblockSelectedAppAction(RuleDirection.In));
            var mnuAppAllowOut = new ToolStripMenuItem(Utils.T("⬆ Allow App Outbound Only (OUT)...", "⬆ Mở App Chỉ Chiều Ra (OUT)..."), GlobalInstances.ApplyBtnIcon, (_, _) => AllowOrUnblockSelectedAppAction(RuleDirection.Out));
            var mnuAppAllowBoth = new ToolStripMenuItem(Utils.T("⬍ Allow / Unblock App (Custom)...", "⬍ Mở App Cả 2 chiều / Tùy chỉnh..."), GlobalInstances.ApplyBtnIcon, (_, _) => AllowOrUnblockSelectedAppAction(RuleDirection.InOut));
            var mnuAppCombined = new ToolStripMenuItem(Utils.T("New Combined Rule (App + IP / Port)...", "Thêm quy tắc kết hợp (App + IP / Port)..."), GlobalInstances.AddBtnIcon, (_, _) => AddCombinedAppRule());
            var mnuAppToggle = new ToolStripMenuItem(Utils.T("Enable / Disable Selected", "Bật / Tắt quy tắc chọn"), null, (_, _) => ToggleSelectedAppRules());
            var mnuAppEdit = new ToolStripMenuItem(Utils.T("Edit Rule...", "Sửa quy tắc..."), GlobalInstances.ModifyBtnIcon, (_, _) => EditSelectedAppRule());
            var mnuAppDelete = new ToolStripMenuItem(Utils.T("Delete Rule", "Xóa quy tắc"), null, (_, _) => RemoveSelectedAppRules());
            ctxApps.Items.AddRange(new ToolStripItem[]
            {
                mnuAppAllowIn,
                mnuAppAllowOut,
                mnuAppAllowBoth,
                new ToolStripSeparator(),
                mnuAppBlockIn,
                mnuAppBlockOut,
                mnuAppBlockBoth,
                new ToolStripSeparator(),
                mnuAppCombined,
                mnuAppToggle,
                mnuAppEdit,
                mnuAppDelete,
                new ToolStripSeparator(),
                new ToolStripMenuItem(Utils.T("Refresh", "Làm mới"), null, (_, _) => ReloadAll())
            });
            ctxApps.Opening += (_, _) =>
            {
                int sel = listApps.SelectedItems.Count;
                mnuAppToggle.Enabled = sel > 0;
                mnuAppEdit.Enabled = sel == 1;
                mnuAppDelete.Enabled = sel > 0;
            };
            AttachContextMenu(listApps, ctxApps);

            var pnlAppsView = BuildStandardTabLayout(listApps, btnAppBlock, btnAppUnblock, btnAppCombined, btnAppToggle, btnAppEdit, btnAppDelete);
            RegisterViewPanel(NAV_APPS, pnlAppsView);

            // =====================================================
            // Tab 2: Ports
            // =====================================================
            listPorts = CreateStyledListView();
            listPorts.Columns.Add(Utils.T("Port(s) / Range", "Cổng / Dải cổng"), 165);
            listPorts.Columns.Add(Utils.T("Protocol", "Giao thức"), 85);
            listPorts.Columns.Add(Utils.T("Direction", "Chiều áp dụng"), 145);
            listPorts.Columns.Add(Utils.T("Scope / Target", "Phạm vi / Đối tượng"), 225);
            listPorts.Columns.Add(Utils.T("Source", "Nguồn"), 145);
            listPorts.Columns.Add(Utils.T("Status", "Trạng thái"), 125);
            listPorts.DoubleClick += (_, _) => EditSelectedPortRule();

            var btnPortBlock = CreateTabButton(Utils.T("Block Port ▾", "Chặn Port ▾"), 130);
            btnPortBlock.Image = GlobalInstances.RemoveBtnIcon;
            btnPortBlock.TextImageRelation = TextImageRelation.ImageBeforeText;
            var ctxBtnPortBlock = new ContextMenuStrip();
            ctxBtnPortBlock.Items.Add(Utils.T("⬇ Block Port Inbound Only (IN)...", "⬇ Chặn Port Chỉ Chiều Vào (IN)..."), GlobalInstances.RemoveBtnIcon, (_, _) => AddDirectionalPortRule(LanRuleAction.Block, RuleDirection.In));
            ctxBtnPortBlock.Items.Add(Utils.T("⬆ Block Port Outbound Only (OUT)...", "⬆ Chặn Port Chỉ Chiều Ra (OUT)..."), GlobalInstances.RemoveBtnIcon, (_, _) => AddDirectionalPortRule(LanRuleAction.Block, RuleDirection.Out));
            ctxBtnPortBlock.Items.Add(Utils.T("⬍ Block Port Both In & Out (Blocklist)...", "⬍ Chặn Port Cả Vào & Ra (Blocklist)..."), GlobalInstances.RemoveBtnIcon, (_, _) => AddCustomBlockedPort());
            btnPortBlock.Click += (_, _) => ctxBtnPortBlock.Show(btnPortBlock, new Point(0, -ctxBtnPortBlock.PreferredSize.Height));

            var btnPortAllow = CreateTabButton(Utils.T("Allow Port ▾", "Mở Port ▾"), 130);
            btnPortAllow.Image = GlobalInstances.ApplyBtnIcon;
            btnPortAllow.TextImageRelation = TextImageRelation.ImageBeforeText;
            var ctxBtnPortAllow = new ContextMenuStrip();
            ctxBtnPortAllow.Items.Add(Utils.T("⬇ Allow Port Inbound Only (IN)...", "⬇ Mở Port Chỉ Chiều Vào (IN)..."), GlobalInstances.ApplyBtnIcon, (_, _) => AddDirectionalPortRule(LanRuleAction.Allow, RuleDirection.In));
            ctxBtnPortAllow.Items.Add(Utils.T("⬆ Allow Port Outbound Only (OUT)...", "⬆ Mở Port Chỉ Chiều Ra (OUT)..."), GlobalInstances.ApplyBtnIcon, (_, _) => AddDirectionalPortRule(LanRuleAction.Allow, RuleDirection.Out));
            ctxBtnPortAllow.Items.Add(Utils.T("⬍ Allow Port (LAN/Custom Form)...", "⬍ Mở Port Tùy chỉnh (LAN / Form)..."), GlobalInstances.ApplyBtnIcon, (_, _) => AllowCustomPortRule());
            btnPortAllow.Click += (_, _) => ctxBtnPortAllow.Show(btnPortAllow, new Point(0, -ctxBtnPortAllow.PreferredSize.Height));

            var btnPortToggleRule = CreateTabButton(Utils.T("Enable / Disable", "Bật / Tắt quy tắc"), 130);
            btnPortToggleRule.Click += (_, _) => ToggleSelectedPortRules();

            var btnPortToggleMalware = CreateTabButton(Utils.T("On/Off Malware Ports", "Bật/Tắt cổng mã độc"), 150);
            btnPortToggleMalware.Click += (_, _) => ToggleMalwarePorts();

            var btnPortRemove = CreateTabButton(Utils.T("Unblock / Delete", "Bỏ chặn / Xóa"), 125);
            btnPortRemove.Click += (_, _) => RemoveSelectedPortRules();

            var ctxPorts = new ContextMenuStrip();
            var mnuPortBlockIn = new ToolStripMenuItem(Utils.T("⬇ Block Port Inbound Only (IN)...", "⬇ Chặn Port Chỉ Chiều Vào (IN)..."), GlobalInstances.RemoveBtnIcon, (_, _) => AddDirectionalPortRule(LanRuleAction.Block, RuleDirection.In));
            var mnuPortBlockOut = new ToolStripMenuItem(Utils.T("⬆ Block Port Outbound Only (OUT)...", "⬆ Chặn Port Chỉ Chiều Ra (OUT)..."), GlobalInstances.RemoveBtnIcon, (_, _) => AddDirectionalPortRule(LanRuleAction.Block, RuleDirection.Out));
            var mnuPortBlock = new ToolStripMenuItem(Utils.T("⬍ Block Port In & Out (Blocklist)...", "⬍ Chặn Port Cả Vào & Ra (Blocklist)..."), GlobalInstances.RemoveBtnIcon, (_, _) => AddCustomBlockedPort());
            var mnuPortAllowIn = new ToolStripMenuItem(Utils.T("⬇ Allow Port Inbound Only (IN)...", "⬇ Mở Port Chỉ Chiều Vào (IN)..."), GlobalInstances.ApplyBtnIcon, (_, _) => AddDirectionalPortRule(LanRuleAction.Allow, RuleDirection.In));
            var mnuPortAllowOut = new ToolStripMenuItem(Utils.T("⬆ Allow Port Outbound Only (OUT)...", "⬆ Mở Port Chỉ Chiều Ra (OUT)..."), GlobalInstances.ApplyBtnIcon, (_, _) => AddDirectionalPortRule(LanRuleAction.Allow, RuleDirection.Out));
            var mnuPortAllow = new ToolStripMenuItem(Utils.T("⬍ Allow Port (LAN/Custom Form)...", "⬍ Mở Port Tùy chỉnh..."), GlobalInstances.ApplyBtnIcon, (_, _) => AllowCustomPortRule());
            var mnuPortToggleRule = new ToolStripMenuItem(Utils.T("Enable / Disable Selected", "Bật / Tắt quy tắc chọn"), null, (_, _) => ToggleSelectedPortRules());
            var mnuPortEdit = new ToolStripMenuItem(Utils.T("Edit Selected Rule...", "Sửa quy tắc chọn..."), GlobalInstances.ModifyBtnIcon, (_, _) => EditSelectedPortRule());
            var mnuPortToggleMal = new ToolStripMenuItem(Utils.T("On/Off Malware Ports", "Bật/Tắt cổng mã độc"), null, (_, _) => ToggleMalwarePorts());
            var mnuPortRemove = new ToolStripMenuItem(Utils.T("Unblock / Delete Selected", "Bỏ chặn / Xóa quy tắc chọn"), null, (_, _) => RemoveSelectedPortRules());
            ctxPorts.Items.AddRange(new ToolStripItem[]
            {
                mnuPortAllowIn,
                mnuPortAllowOut,
                mnuPortAllow,
                new ToolStripSeparator(),
                mnuPortBlockIn,
                mnuPortBlockOut,
                mnuPortBlock,
                new ToolStripSeparator(),
                mnuPortToggleRule,
                mnuPortEdit,
                mnuPortToggleMal,
                mnuPortRemove,
                new ToolStripSeparator(),
                new ToolStripMenuItem(Utils.T("Refresh", "Làm mới"), null, (_, _) => ReloadAll())
            });
            ctxPorts.Opening += (_, _) =>
            {
                int sel = listPorts.SelectedItems.Count;
                mnuPortToggleRule.Enabled = sel > 0;
                mnuPortEdit.Enabled = sel == 1;
                mnuPortRemove.Enabled = sel > 0;
            };
            AttachContextMenu(listPorts, ctxPorts);

            var pnlPortsView = BuildStandardTabLayout(listPorts, btnPortBlock, btnPortAllow, btnPortToggleRule, btnPortToggleMalware, btnPortRemove);
            RegisterViewPanel(NAV_PORTS, pnlPortsView);

            // =====================================================
            // Tab 3: IP / CIDR
            // =====================================================
            listIps = CreateStyledListView();
            listIps.Columns.Add(Utils.T("IP / CIDR Subnet", "Địa chỉ IP / Dải CIDR"), 180);
            listIps.Columns.Add(Utils.T("⬇ Inbound (IN)", "⬇ Chiều Vào (IN)"), 120);
            listIps.Columns.Add(Utils.T("⬆ Outbound (OUT)", "⬆ Chiều Ra (OUT)"), 120);
            listIps.Columns.Add(Utils.T("Protocol & Ports", "Giao thức & Cổng"), 150);
            listIps.Columns.Add(Utils.T("Source", "Nguồn"), 125);
            listIps.Columns.Add(Utils.T("Status", "Trạng thái"), 95);
            listIps.Columns.Add(Utils.T("Note / App", "Ghi chú / Ứng dụng"), 175);
            listIps.DoubleClick += (_, _) => EditSelectedIpRule();

            var btnIpBlock = CreateTabButton(Utils.T("Block IP ▾", "Chặn IP ▾"), 130);
            btnIpBlock.Image = GlobalInstances.RemoveBtnIcon;
            btnIpBlock.TextImageRelation = TextImageRelation.ImageBeforeText;
            var ctxBtnIpBlock = new ContextMenuStrip();
            ctxBtnIpBlock.Items.Add(Utils.T("⬇ Block IP Inbound Only (IN)...", "⬇ Chặn IP Chỉ Chiều Vào (IN)..."), GlobalInstances.RemoveBtnIcon, (_, _) => AddDirectionalIpRule(LanRuleAction.Block, RuleDirection.In));
            ctxBtnIpBlock.Items.Add(Utils.T("⬆ Block IP Outbound Only (OUT)...", "⬆ Chặn IP Chỉ Chiều Ra (OUT)..."), GlobalInstances.RemoveBtnIcon, (_, _) => AddDirectionalIpRule(LanRuleAction.Block, RuleDirection.Out));
            ctxBtnIpBlock.Items.Add(Utils.T("⬍ Block IP Both In & Out (Blocklist)...", "⬍ Chặn IP Cả Vào & Ra (Blocklist)..."), GlobalInstances.RemoveBtnIcon, (_, _) => AddCustomBlockedIp());
            btnIpBlock.Click += (_, _) => ctxBtnIpBlock.Show(btnIpBlock, new Point(0, -ctxBtnIpBlock.PreferredSize.Height));

            var btnIpPortBlock = CreateTabButton(Utils.T("Block IP + Port...", "Chặn IP + Port..."), 135);
            btnIpPortBlock.Image = GlobalInstances.RemoveBtnIcon;
            btnIpPortBlock.TextImageRelation = TextImageRelation.ImageBeforeText;
            btnIpPortBlock.Click += (_, _) => AddLanIpRule(LanRuleAction.Block);

            var btnIpAllow = CreateTabButton(Utils.T("Allow IP ▾", "Cho phép IP ▾"), 135);
            btnIpAllow.Image = GlobalInstances.ApplyBtnIcon;
            btnIpAllow.TextImageRelation = TextImageRelation.ImageBeforeText;
            var ctxBtnIpAllow = new ContextMenuStrip();
            ctxBtnIpAllow.Items.Add(Utils.T("⬇ Allow IP Inbound Only (IN)...", "⬇ Mở IP Chỉ Chiều Vào (IN)..."), GlobalInstances.ApplyBtnIcon, (_, _) => AddDirectionalIpRule(LanRuleAction.Allow, RuleDirection.In));
            ctxBtnIpAllow.Items.Add(Utils.T("⬆ Allow IP Outbound Only (OUT)...", "⬆ Mở IP Chỉ Chiều Ra (OUT)..."), GlobalInstances.ApplyBtnIcon, (_, _) => AddDirectionalIpRule(LanRuleAction.Allow, RuleDirection.Out));
            ctxBtnIpAllow.Items.Add(Utils.T("⬍ Allow IP Custom Form...", "⬍ Mở IP Tùy chỉnh..."), GlobalInstances.ApplyBtnIcon, (_, _) => AddLanIpRule(LanRuleAction.Allow));
            btnIpAllow.Click += (_, _) => ctxBtnIpAllow.Show(btnIpAllow, new Point(0, -ctxBtnIpAllow.PreferredSize.Height));

            var btnIpToggle = CreateTabButton(Utils.T("Enable / Disable", "Bật / Tắt quy tắc"), 125);
            btnIpToggle.Click += (_, _) => ToggleSelectedIpRules();

            var btnIpEdit = CreateTabButton(Utils.T("Edit Rule...", "Sửa quy tắc..."), 105);
            btnIpEdit.Image = GlobalInstances.ModifyBtnIcon;
            btnIpEdit.TextImageRelation = TextImageRelation.ImageBeforeText;
            btnIpEdit.Click += (_, _) => EditSelectedIpRule();

            var btnIpRemove = CreateTabButton(Utils.T("Unblock / Delete", "Bỏ chặn / Xóa"), 120);
            btnIpRemove.Click += (_, _) => RemoveSelectedIpRules();

            var ctxIps = new ContextMenuStrip();
            var mnuIpSetInBlock = new ToolStripMenuItem(Utils.T("⬇ Block Selected IP Inbound (IN)", "⬇ Chặn IP này Chiều Vào (IN)"), GlobalInstances.RemoveBtnIcon, (_, _) => ApplyDirectionToSelectedIps(LanRuleAction.Block, RuleDirection.In));
            var mnuIpSetOutBlock = new ToolStripMenuItem(Utils.T("⬆ Block Selected IP Outbound (OUT)", "⬆ Chặn IP này Chiều Ra (OUT)"), GlobalInstances.RemoveBtnIcon, (_, _) => ApplyDirectionToSelectedIps(LanRuleAction.Block, RuleDirection.Out));
            var mnuIpSetInAllow = new ToolStripMenuItem(Utils.T("⬇ Allow Selected IP Inbound (IN)", "⬇ Cho phép IP này Chiều Vào (IN)"), GlobalInstances.ApplyBtnIcon, (_, _) => ApplyDirectionToSelectedIps(LanRuleAction.Allow, RuleDirection.In));
            var mnuIpSetOutAllow = new ToolStripMenuItem(Utils.T("⬆ Allow Selected IP Outbound (OUT)", "⬆ Cho phép IP này Chiều Ra (OUT)"), GlobalInstances.ApplyBtnIcon, (_, _) => ApplyDirectionToSelectedIps(LanRuleAction.Allow, RuleDirection.Out));
            var mnuIpBlock = new ToolStripMenuItem(Utils.T("Block New IP / CIDR (In & Out)...", "Chặn IP / CIDR mới (Vào & Ra)..."), GlobalInstances.RemoveBtnIcon, (_, _) => AddCustomBlockedIp());
            var mnuIpPortBlock = new ToolStripMenuItem(Utils.T("Block IP + Port...", "Chặn IP + Port..."), GlobalInstances.RemoveBtnIcon, (_, _) => AddLanIpRule(LanRuleAction.Block));
            var mnuIpAllow = new ToolStripMenuItem(Utils.T("Allow / Whitelist IP...", "Cho phép IP (LAN/In/Out)..."), GlobalInstances.ApplyBtnIcon, (_, _) => AddLanIpRule(LanRuleAction.Allow));
            var mnuIpToggle = new ToolStripMenuItem(Utils.T("Enable / Disable Selected", "Bật / Tắt quy tắc chọn"), null, (_, _) => ToggleSelectedIpRules());
            var mnuIpEdit = new ToolStripMenuItem(Utils.T("Edit Selected Rule...", "Sửa quy tắc chọn..."), GlobalInstances.ModifyBtnIcon, (_, _) => EditSelectedIpRule());
            var mnuIpRemove = new ToolStripMenuItem(Utils.T("Unblock / Delete Selected", "Bỏ chặn / Xóa quy tắc chọn"), null, (_, _) => RemoveSelectedIpRules());
            ctxIps.Items.AddRange(new ToolStripItem[]
            {
                mnuIpSetInAllow,
                mnuIpSetOutAllow,
                mnuIpSetInBlock,
                mnuIpSetOutBlock,
                new ToolStripSeparator(),
                mnuIpBlock,
                mnuIpPortBlock,
                mnuIpAllow,
                mnuIpToggle,
                mnuIpEdit,
                mnuIpRemove,
                new ToolStripSeparator(),
                new ToolStripMenuItem(Utils.T("Refresh", "Làm mới"), null, (_, _) => ReloadAll())
            });
            ctxIps.Opening += (_, _) =>
            {
                int sel = listIps.SelectedItems.Count;
                mnuIpSetInAllow.Enabled = mnuIpSetOutAllow.Enabled = mnuIpSetInBlock.Enabled = mnuIpSetOutBlock.Enabled = sel > 0;
                mnuIpToggle.Enabled = sel > 0;
                mnuIpEdit.Enabled = (sel == 1) && (
                    (listIps.SelectedItems[0].Tag is ValueTuple<string, Guid> gTag && gTag.Item1 == "LAN_IP")
                    || (listIps.SelectedItems[0].Tag is ValueTuple<string, Guid, int> aTag && aTag.Item1 == "APP_RULE_IP"));
                mnuIpRemove.Enabled = sel > 0;
            };
            AttachContextMenu(listIps, ctxIps);

            var pnlIpsView = BuildStandardTabLayout(listIps, btnIpBlock, btnIpPortBlock, btnIpAllow, btnIpToggle, btnIpEdit, btnIpRemove);
            RegisterViewPanel(NAV_IPS, pnlIpsView);

            // =====================================================
            // Tab 4: Domains
            // =====================================================
            lblDomainStats = new Label
            {
                Dock = DockStyle.Fill,
                Height = 20,
                TextAlign = ContentAlignment.MiddleLeft,
                AutoEllipsis = true,
                Margin = new Padding(0, 0, 0, 6)
            };

            listDomains = CreateStyledListView();
            listDomains.VirtualMode = true;
            listDomains.Columns.Add(Utils.T("Domain", "Tên miền"), 380);
            listDomains.Columns.Add(Utils.T("Redirect IP", "Ánh xạ về IP"), 140);
            listDomains.Columns.Add(Utils.T("Direction", "Chiều"), 180);
            listDomains.Columns.Add(Utils.T("Status", "Trạng thái"), 180);
            listDomains.RetrieveVirtualItem += ListDomains_RetrieveVirtualItem;
            listDomains.ColumnClick += ListDomains_ColumnClick;

            var btnDomBlock = CreateTabButton(Utils.T("Block Domain (Out)...", "Chặn tên miền (Ra)..."), 165);
            btnDomBlock.Image = GlobalInstances.RemoveBtnIcon;
            btnDomBlock.TextImageRelation = TextImageRelation.ImageBeforeText;
            btnDomBlock.Click += (_, _) => AddBlockedDomain();

            var btnDomUnblock = CreateTabButton(Utils.T("Unblock Selected", "Bỏ chặn tên miền chọn"), 165);
            btnDomUnblock.Image = GlobalInstances.ApplyBtnIcon;
            btnDomUnblock.TextImageRelation = TextImageRelation.ImageBeforeText;
            btnDomUnblock.Click += (_, _) => RemoveSelectedDomains();

            var btnDomToggle = CreateTabButton(Utils.T("On/Off Hosts Blocklist", "Bật/Tắt Hosts Blocklist"), 165);
            btnDomToggle.Click += (_, _) => ToggleHostsBlocklist();

            var btnDomEditor = CreateTabButton(Utils.T("Full Editor...", "Trình soạn thảo..."), 130);
            btnDomEditor.Click += (_, _) =>
            {
                Controller.ShowBlocklistEditor();
                ReloadAll();
            };

            var ctxDomains = new ContextMenuStrip();
            var mnuDomBlock = new ToolStripMenuItem(Utils.T("Block Domain (Out)...", "Chặn tên miền (Ra)..."), GlobalInstances.RemoveBtnIcon, (_, _) => AddBlockedDomain());
            var mnuDomUnblock = new ToolStripMenuItem(Utils.T("Unblock Selected", "Bỏ chặn tên miền chọn"), GlobalInstances.ApplyBtnIcon, (_, _) => RemoveSelectedDomains());
            var mnuDomToggle = new ToolStripMenuItem(Utils.T("On/Off Hosts Blocklist", "Bật/Tắt Hosts Blocklist"), null, (_, _) => ToggleHostsBlocklist());
            var mnuDomEditor = new ToolStripMenuItem(Utils.T("Full Editor...", "Trình soạn thảo..."), null, (_, _) =>
            {
                Controller.ShowBlocklistEditor();
                ReloadAll();
            });
            ctxDomains.Items.AddRange(new ToolStripItem[]
            {
                mnuDomBlock,
                mnuDomUnblock,
                mnuDomToggle,
                mnuDomEditor,
                new ToolStripSeparator(),
                new ToolStripMenuItem(Utils.T("Refresh", "Làm mới"), null, (_, _) => ReloadAll())
            });
            ctxDomains.Opening += (_, _) =>
            {
                mnuDomUnblock.Enabled = listDomains.SelectedIndices.Count > 0;
            };
            AttachContextMenu(listDomains, ctxDomains);

            var domTabLayout = new TableLayoutPanel
            {
                Dock = DockStyle.Fill,
                Padding = new Padding(8),
                ColumnCount = 1,
                RowCount = 3
            };
            domTabLayout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
            domTabLayout.RowStyles.Add(new RowStyle(SizeType.Percent, 100F));
            domTabLayout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
            domTabLayout.Controls.Add(lblDomainStats, 0, 0);
            domTabLayout.Controls.Add(listDomains, 0, 1);
            domTabLayout.Controls.Add(BuildButtonStrip(btnDomBlock, btnDomUnblock, btnDomToggle, btnDomEditor), 0, 2);
            RegisterViewPanel(NAV_DOMAINS, domTabLayout);

            // =====================================================
            // Tab 5: Network Interfaces
            // =====================================================
            listInterfaces = CreateStyledListView();
            listInterfaces.Columns.Add(Utils.T("Interface Name (Alias)", "Tên giao diện mạng"), 210);
            listInterfaces.Columns.Add(Utils.T("Description", "Mô tả card mạng"), 280);
            listInterfaces.Columns.Add(Utils.T("Type", "Loại"), 120);
            listInterfaces.Columns.Add(Utils.T("Link Status", "Trạng thái kết nối"), 120);
            listInterfaces.Columns.Add(Utils.T("Firewall Policy", "Trạng thái tường lửa"), 180);
            listInterfaces.DoubleClick += (_, _) => ToggleSelectedInterfaces();

            var btnIfBlock = CreateTabButton(Utils.T("Block Interface (In & Out)", "Chặn giao diện (Vào & Ra)"), 195);
            btnIfBlock.Image = GlobalInstances.RemoveBtnIcon;
            btnIfBlock.TextImageRelation = TextImageRelation.ImageBeforeText;
            btnIfBlock.Click += (_, _) => SetSelectedInterfaceBlocked(true);

            var btnIfUnblock = CreateTabButton(Utils.T("Unblock Interface (Allow)", "Bỏ chặn (Cho phép)"), 175);
            btnIfUnblock.Image = GlobalInstances.ApplyBtnIcon;
            btnIfUnblock.TextImageRelation = TextImageRelation.ImageBeforeText;
            btnIfUnblock.Click += (_, _) => SetSelectedInterfaceBlocked(false);

            var ctxInterfaces = new ContextMenuStrip();
            var mnuIfBlock = new ToolStripMenuItem(Utils.T("Block Interface (In & Out)", "Chặn giao diện (Vào & Ra)"), GlobalInstances.RemoveBtnIcon, (_, _) => SetSelectedInterfaceBlocked(true));
            var mnuIfUnblock = new ToolStripMenuItem(Utils.T("Unblock Interface (Allow)", "Bỏ chặn (Cho phép)"), GlobalInstances.ApplyBtnIcon, (_, _) => SetSelectedInterfaceBlocked(false));
            ctxInterfaces.Items.AddRange(new ToolStripItem[]
            {
                mnuIfBlock,
                mnuIfUnblock,
                new ToolStripSeparator(),
                new ToolStripMenuItem(Utils.T("Refresh", "Làm mới"), null, (_, _) => ReloadAll())
            });
            ctxInterfaces.Opening += (_, _) =>
            {
                bool hasSel = listInterfaces.SelectedItems.Count > 0;
                mnuIfBlock.Enabled = hasSel;
                mnuIfUnblock.Enabled = hasSel;
            };
            AttachContextMenu(listInterfaces, ctxInterfaces);

            RegisterViewPanel(NAV_INTERFACES, BuildStandardTabLayout(listInterfaces, btnIfBlock, btnIfUnblock));

            // =====================================================
            // Tab 6: Kernel Socket Flags
            // =====================================================
            listKernel = CreateStyledListView();
            listKernel.Columns.Add(Utils.T("Kernel Protection / Flag", "Cơ chế / Cờ tầng Kernel"), 205);
            listKernel.Columns.Add(Utils.T("WFP Layer", "Tầng WFP"), 220);
            listKernel.Columns.Add(Utils.T("Condition / Flag", "Cờ điều kiện"), 220);
            listKernel.Columns.Add(Utils.T("Status", "Trạng thái"), 120);
            listKernel.Columns.Add(Utils.T("Description", "Mô tả"), 320);
            listKernel.DoubleClick += (_, _) => ToggleSelectedKernelFlag();

            var lblRawPermits = new Label
            {
                Text = Utils.T("Apps/Rules currently granted RawSocketPermit exemption:", "Ứng dụng / Quy tắc đang được ngoại lệ RawSocketPermit:"),
                AutoSize = true,
                Margin = new Padding(0, 8, 0, 4)
            };
            txtRawPermits = new TextBox
            {
                Dock = DockStyle.Fill,
                Multiline = true,
                ReadOnly = true,
                ScrollBars = ScrollBars.Vertical
            };

            var btnKernelBlock = CreateTabButton(Utils.T("Enable Block (On)", "Bật chặn cờ chọn"), 155);
            btnKernelBlock.Image = GlobalInstances.RemoveBtnIcon;
            btnKernelBlock.TextImageRelation = TextImageRelation.ImageBeforeText;
            btnKernelBlock.Click += (_, _) => SetSelectedKernelFlag(true);

            var btnKernelUnblock = CreateTabButton(Utils.T("Disable Block (Unblock)", "Bỏ chặn cờ chọn"), 175);
            btnKernelUnblock.Image = GlobalInstances.ApplyBtnIcon;
            btnKernelUnblock.TextImageRelation = TextImageRelation.ImageBeforeText;
            btnKernelUnblock.Click += (_, _) => SetSelectedKernelFlag(false);

            var ctxKernel = new ContextMenuStrip();
            var mnuKernelBlock = new ToolStripMenuItem(Utils.T("Enable Block (On)", "Bật chặn cờ chọn"), GlobalInstances.RemoveBtnIcon, (_, _) => SetSelectedKernelFlag(true));
            var mnuKernelUnblock = new ToolStripMenuItem(Utils.T("Disable Block (Unblock)", "Bỏ chặn cờ chọn"), GlobalInstances.ApplyBtnIcon, (_, _) => SetSelectedKernelFlag(false));
            ctxKernel.Items.AddRange(new ToolStripItem[]
            {
                mnuKernelBlock,
                mnuKernelUnblock,
                new ToolStripSeparator(),
                new ToolStripMenuItem(Utils.T("Refresh", "Làm mới"), null, (_, _) => ReloadAll())
            });
            ctxKernel.Opening += (_, _) =>
            {
                bool editable = (listKernel.SelectedItems.Count == 1) && !string.Equals(listKernel.SelectedItems[0].Tag as string, "DEFAULT_FALLBACK", StringComparison.Ordinal);
                mnuKernelBlock.Enabled = editable;
                mnuKernelUnblock.Enabled = editable;
            };
            AttachContextMenu(listKernel, ctxKernel);

            var kernelTabLayout = new TableLayoutPanel
            {
                Dock = DockStyle.Fill,
                Padding = new Padding(8),
                ColumnCount = 1,
                RowCount = 4
            };
            kernelTabLayout.RowStyles.Add(new RowStyle(SizeType.Percent, 68F));
            kernelTabLayout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
            kernelTabLayout.RowStyles.Add(new RowStyle(SizeType.Percent, 32F));
            kernelTabLayout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
            kernelTabLayout.Controls.Add(listKernel, 0, 0);
            kernelTabLayout.Controls.Add(lblRawPermits, 0, 1);
            kernelTabLayout.Controls.Add(txtRawPermits, 0, 2);
            kernelTabLayout.Controls.Add(BuildButtonStrip(btnKernelBlock, btnKernelUnblock), 0, 3);
            RegisterViewPanel(NAV_KERNEL, kernelTabLayout);

            // Color legend strip at bottom left (context-aware per view)
            pnlLegend = new FlowLayoutPanel
            {
                Dock = DockStyle.Fill,
                AutoSize = true,
                WrapContents = true,
                Margin = new Padding(0, 4, 8, 0),
                Padding = new Padding(0)
            };

            (Panel Box, Label TextLabel) AddLegend(Func<Color> getSwatchColor, string text)
            {
                var box = new Panel { Size = new Size(12, 12), Margin = new Padding(0, 4, 5, 0) };
                box.Paint += (_, pe) =>
                {
                    using var brush = new SolidBrush(getSwatchColor());
                    using var pen = new Pen(IsDark ? Color.Gray : Color.DimGray);
                    pe.Graphics.FillRectangle(brush, 0, 0, box.Width - 1, box.Height - 1);
                    pe.Graphics.DrawRectangle(pen, 0, 0, box.Width - 1, box.Height - 1);
                };
                var lbl = new Label { Text = text, AutoSize = true, Margin = new Padding(0, 2, 16, 0) };
                pnlLegend.Controls.Add(box);
                pnlLegend.Controls.Add(lbl);
                return (box, lbl);
            }

            AddLegend(() => BlockedBgColor, Utils.T("Red: Blocked", "Màu đỏ: Đang chặn"));
            var wlItem = AddLegend(() => listApps.BackColor, Utils.T("No color: Whitelist / Allowed", "Không màu: Whitelist / Cho phép"));
            legendWhitelistBox = wlItem.Box;
            legendWhitelistLbl = wlItem.TextLabel;
            AddLegend(() => DisabledBgColor, Utils.T("Gray/Dark: Disabled", "Màu xám: Đang tắt"));

            var btnAuditRules = new Button
            {
                Text = Utils.T("Audit Rules...", "Kiểm tra quy tắc..."),
                Size = new Size(122, 32),
                Margin = new Padding(6, 0, 0, 0),
                UseVisualStyleBackColor = true
            };
            btnAuditRules.Click += (_, _) => AuditAndCleanupRules();

            var btnPresets = new Button
            {
                Text = Utils.T("Quick Presets ▾", "Mẫu nhanh ▾"),
                Size = new Size(118, 32),
                Margin = new Padding(6, 0, 0, 0),
                UseVisualStyleBackColor = true
            };
            var ctxPresets = new ContextMenuStrip();
            ctxPresets.Items.Add(Utils.T("Allow LAN SQL Server (1433) && RDP (3389) Inbound", "Mở LAN: SQL Server (1433) && RDP (3389) chiều Vào"), GlobalInstances.ApplyBtnIcon, (_, _) => ApplyPresetAction(RulePresetKind.AllowLanSqlAndRdp));
            ctxPresets.Items.Add(Utils.T("Hardening: Block High-Risk Ports (23, 135, 137-139, 445)", "Bảo mật: Chặn cổng rủi ro (Telnet 23, NetBIOS, SMB 445)"), GlobalInstances.RemoveBtnIcon, (_, _) => ApplyPresetAction(RulePresetKind.BlockRiskyPorts));
            ctxPresets.Items.Add(Utils.T("Enable Hosts && Malware Blocklists + Feed Subscriptions", "Bật Blocklist Tên miền && Cổng mã độc + nguồn tự cập nhật"), null, (_, _) => ApplyPresetAction(RulePresetKind.EnableAdMalwareBlocklists));
            ctxPresets.Items.Add(new ToolStripSeparator());
            ctxPresets.Items.Add(Utils.T("VPN Kill Switch ON (Block Physical Interfaces)", "Bật VPN Kill Switch (Chặn card vật lý ngoài VPN)"), Resources.Icons.shield_red_small.ToBitmap(), (_, _) => ApplyPresetAction(RulePresetKind.VpnKillSwitchOn));
            ctxPresets.Items.Add(Utils.T("VPN Kill Switch OFF (Restore All Interfaces)", "Tắt VPN Kill Switch (Mở lại mọi card mạng)"), Resources.Icons.shield_green_small.ToBitmap(), (_, _) => ApplyPresetAction(RulePresetKind.VpnKillSwitchOff));
            btnPresets.Click += (_, _) => ctxPresets.Show(btnPresets, new Point(0, -ctxPresets.PreferredSize.Height));

            var btnExportJson = new Button
            {
                Text = Utils.T("Export JSON...", "Xuất JSON..."),
                Size = new Size(98, 32),
                Margin = new Padding(6, 0, 0, 0),
                UseVisualStyleBackColor = true
            };
            btnExportJson.Click += (_, _) => ExportRulesJson();

            var btnImportJson = new Button
            {
                Text = Utils.T("Import JSON...", "Nhập JSON..."),
                Size = new Size(98, 32),
                Margin = new Padding(6, 0, 0, 0),
                UseVisualStyleBackColor = true
            };
            btnImportJson.Click += (_, _) => ImportRulesJson();

            var btnSimulator = new Button
            {
                Text = Utils.T("Test Rule...", "Thử quy tắc..."),
                Size = new Size(106, 32),
                Margin = new Padding(6, 0, 0, 0),
                UseVisualStyleBackColor = true
            };
            btnSimulator.Click += (_, _) => Controller.ShowRuleSimulator(owner: this);

            var btnRefresh = new Button
            {
                Text = Utils.T("Refresh", "Làm mới"),
                Size = new Size(88, 32),
                Margin = new Padding(6, 0, 0, 0),
                UseVisualStyleBackColor = true
            };
            btnRefresh.Click += (_, _) => ReloadAll();

            var btnClose = new Button
            {
                Text = Utils.T("Close", "Đóng"),
                Size = new Size(88, 32),
                Margin = new Padding(6, 0, 0, 0),
                UseVisualStyleBackColor = true,
                DialogResult = DialogResult.OK
            };

            var bottomBar = new TableLayoutPanel
            {
                Dock = DockStyle.Fill,
                AutoSize = true,
                ColumnCount = 8,
                RowCount = 1,
                Margin = new Padding(0, 8, 0, 0)
            };
            bottomBar.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100F));
            bottomBar.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
            bottomBar.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
            bottomBar.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
            bottomBar.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
            bottomBar.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
            bottomBar.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
            bottomBar.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
            bottomBar.Controls.Add(pnlLegend, 0, 0);
            bottomBar.Controls.Add(btnPresets, 1, 0);
            bottomBar.Controls.Add(btnAuditRules, 2, 0);
            bottomBar.Controls.Add(btnSimulator, 3, 0);
            bottomBar.Controls.Add(btnExportJson, 4, 0);
            bottomBar.Controls.Add(btnImportJson, 5, 0);
            bottomBar.Controls.Add(btnRefresh, 6, 0);
            bottomBar.Controls.Add(btnClose, 7, 0);

            var rightWorkspace = new TableLayoutPanel
            {
                Dock = DockStyle.Fill,
                Padding = new Padding(8, 8, 8, 4),
                ColumnCount = 1,
                RowCount = 2
            };
            rightWorkspace.RowStyles.Add(new RowStyle(SizeType.AutoSize));
            rightWorkspace.RowStyles.Add(new RowStyle(SizeType.Percent, 100F));
            rightWorkspace.Controls.Add(topFilterBar, 0, 0);
            rightWorkspace.Controls.Add(pnlViewHost, 0, 1);

            var split = new SplitContainer
            {
                Size = new Size(1080, 520),
                Dock = DockStyle.Fill,
                FixedPanel = FixedPanel.Panel1,
                Panel1MinSize = 235,
                SplitterDistance = 285
            };
            split.Panel1.Padding = new Padding(8, 8, 0, 4);
            split.Panel1.Controls.Add(navTree);
            split.Panel2.Controls.Add(rightWorkspace);
            this.Load += (_, _) =>
            {
                if (split.Width > 400)
                    split.SplitterDistance = 285;
            };

            var mainLayout = new TableLayoutPanel
            {
                Dock = DockStyle.Fill,
                Padding = new Padding(4, 4, 8, 8),
                ColumnCount = 1,
                RowCount = 2
            };
            mainLayout.RowStyles.Add(new RowStyle(SizeType.Percent, 100F));
            mainLayout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
            mainLayout.Controls.Add(split, 0, 0);
            mainLayout.Controls.Add(bottomBar, 0, 1);

            this.CancelButton = btnClose;
            this.Controls.Add(mainLayout);

            if (IsDark)
            {
                DarkMode = new DarkModeCS(this, false) { ColorMode = DarkModeCS.DisplayMode.DarkMode };
                _ = new WmPaintFilter(listInbound);
                _ = new WmPaintFilter(listOutbound);
                _ = new WmPaintFilter(listApps);
                _ = new WmPaintFilter(listPorts);
                _ = new WmPaintFilter(listIps);
                _ = new WmPaintFilter(listDomains);
                _ = new WmPaintFilter(listInterfaces);
                _ = new WmPaintFilter(listKernel);
            }

            ReloadAll();
            SelectNavNode(initialTabIndex);
        }

        private ListView CreateStyledListView()
        {
            var lv = new ListView
            {
                Dock = DockStyle.Fill,
                View = View.Details,
                FullRowSelect = true,
                GridLines = true,
                HideSelection = false,
                MultiSelect = true,
                HeaderStyle = ColumnHeaderStyle.Clickable
            };
            lv.ColumnClick += StandardListView_ColumnClick;
            Utils.SetDoubleBuffering(lv, true);
            return lv;
        }

        private void StandardListView_ColumnClick(object? sender, ColumnClickEventArgs e)
        {
            if (sender is not ListView lv || lv.VirtualMode)
                return;

            var old = lv.ListViewItemSorter as SmartListViewColumnComparer;
            bool asc = (old != null) && (old.Column == e.Column) ? !old.Ascending : true;
            bool isDirView = ReferenceEquals(lv, listInbound) || ReferenceEquals(lv, listOutbound);
            lv.ListViewItemSorter = new SmartListViewColumnComparer(
                e.Column,
                asc,
                numericPorts: (ReferenceEquals(lv, listPorts) && (e.Column == 0)) || (isDirView && (e.Column == 4)),
                ipOrCidr: (ReferenceEquals(lv, listIps) && (e.Column == 0)) || (isDirView && (e.Column == 5)));
            lv.Sort();
            UpdateSortHeaderIndicator(lv, e.Column, asc);
        }

        private static void UpdateSortHeaderIndicator(ListView lv, int sortCol, bool ascending)
        {
            for (int i = 0; i < lv.Columns.Count; ++i)
            {
                string title = lv.Columns[i].Text;
                if (title.EndsWith(" ▲", StringComparison.Ordinal) || title.EndsWith(" ▼", StringComparison.Ordinal))
                    title = title.Substring(0, title.Length - 2);
                if (i == sortCol)
                    title += ascending ? " ▲" : " ▼";
                if (!string.Equals(lv.Columns[i].Text, title, StringComparison.Ordinal))
                    lv.Columns[i].Text = title;
            }
        }

        private static bool TryParseLeadingPort(string s, out int port)
        {
            port = 0;
            if (string.IsNullOrWhiteSpace(s))
                return false;

            int i = 0;
            while ((i < s.Length) && char.IsDigit(s[i]))
                i++;
            return (i > 0) && int.TryParse(s.Substring(0, i), NumberStyles.Integer, CultureInfo.InvariantCulture, out port);
        }

        private static int CompareIpOrText(string a, string b)
        {
            string ipA = a.Split('/', ',', ' ')[0].Trim();
            string ipB = b.Split('/', ',', ' ')[0].Trim();
            bool parsedA = IPAddress.TryParse(ipA, out IPAddress? addrA) && (addrA != null);
            bool parsedB = IPAddress.TryParse(ipB, out IPAddress? addrB) && (addrB != null);
            if (parsedA && parsedB)
            {
                byte[] bytesA = addrA!.GetAddressBytes();
                byte[] bytesB = addrB!.GetAddressBytes();
                int famCmp = bytesA.Length.CompareTo(bytesB.Length);
                if (famCmp != 0)
                    return famCmp;
                for (int i = 0; i < bytesA.Length; ++i)
                {
                    int bCmp = bytesA[i].CompareTo(bytesB[i]);
                    if (bCmp != 0)
                        return bCmp;
                }
            }
            return string.Compare(a, b, StringComparison.CurrentCultureIgnoreCase);
        }

        private sealed class SmartListViewColumnComparer : IComparer
        {
            public int Column { get; }
            public bool Ascending { get; }
            private readonly bool NumericPorts;
            private readonly bool IpOrCidr;

            public SmartListViewColumnComparer(int column, bool ascending, bool numericPorts, bool ipOrCidr)
            {
                Column = column;
                Ascending = ascending;
                NumericPorts = numericPorts;
                IpOrCidr = ipOrCidr;
            }

            public int Compare(object? x, object? y)
            {
                if ((x is not ListViewItem lx) || (y is not ListViewItem ly))
                    return 0;

                string sa = (Column < lx.SubItems.Count) ? lx.SubItems[Column].Text : string.Empty;
                string sb = (Column < ly.SubItems.Count) ? ly.SubItems[Column].Text : string.Empty;

                int cmp;
                if (NumericPorts && TryParseLeadingPort(sa, out int pa) && TryParseLeadingPort(sb, out int pb))
                    cmp = pa.CompareTo(pb);
                else if (IpOrCidr)
                    cmp = CompareIpOrText(sa, sb);
                else
                    cmp = string.Compare(sa, sb, StringComparison.CurrentCultureIgnoreCase);

                if (cmp == 0)
                    cmp = string.Compare(lx.Text, ly.Text, StringComparison.CurrentCultureIgnoreCase);

                return Ascending ? cmp : -cmp;
            }
        }

        private static Button CreateTabButton(string text, int width)
        {
            return new Button
            {
                Text = text,
                AutoSize = true,
                MinimumSize = new Size(width, 28),
                Height = 28,
                Margin = new Padding(0, 0, 8, 4),
                Padding = new Padding(6, 0, 6, 0),
                UseVisualStyleBackColor = true
            };
        }

        private static FlowLayoutPanel BuildButtonStrip(params Button[] buttons)
        {
            var flp = new FlowLayoutPanel
            {
                Dock = DockStyle.Fill,
                AutoSize = true,
                WrapContents = true,
                Margin = new Padding(0, 8, 0, 0),
                Padding = new Padding(0)
            };
            flp.Controls.AddRange(buttons);
            return flp;
        }

        private static TableLayoutPanel BuildStandardTabLayout(ListView lv, params Button[] buttons)
        {
            var panel = new TableLayoutPanel
            {
                Dock = DockStyle.Fill,
                Padding = new Padding(8),
                ColumnCount = 1,
                RowCount = 2
            };
            panel.RowStyles.Add(new RowStyle(SizeType.Percent, 100F));
            panel.RowStyles.Add(new RowStyle(SizeType.AutoSize));
            panel.Controls.Add(lv, 0, 0);
            panel.Controls.Add(BuildButtonStrip(buttons), 0, 1);
            return panel;
        }

        private static void AttachContextMenu(ListView lv, ContextMenuStrip menu)
        {
            lv.ContextMenuStrip = menu;
            lv.MouseDown += (_, e) =>
            {
                if (e.Button != MouseButtons.Right)
                    return;

                var hit = lv.HitTest(e.Location);
                if (hit.Item != null && !hit.Item.Selected)
                {
                    if (lv.VirtualMode)
                    {
                        lv.SelectedIndices.Clear();
                        lv.SelectedIndices.Add(hit.Item.Index);
                    }
                    else
                    {
                        foreach (ListViewItem sel in lv.SelectedItems)
                            sel.Selected = false;
                        hit.Item.Selected = true;
                        hit.Item.Focused = true;
                    }
                }
            };
        }

        private Color BlockedBgColor => IsDark ? Color.FromArgb(68, 28, 28) : Color.FromArgb(255, 232, 232);
        private Color DisabledBgColor => IsDark ? Color.FromArgb(46, 46, 46) : Color.FromArgb(234, 234, 234);

        private void ReloadAll()
        {
            GlobalInstances.Controller.GetServerConfig(out var srvCfg, out _, ref GlobalInstances.ClientChangeset);
            if (srvCfg != null)
                ActiveConfig.Service = srvCfg;

            ItemDirectionMask.Clear();
            LoadDirectionalRulesTab(isInbound: true, listInbound, RawInboundItems);
            LoadDirectionalRulesTab(isInbound: false, listOutbound, RawOutboundItems);
            LoadAppsTab();
            LoadPortsTab();
            LoadIpsTab();
            LoadDomainsTab();
            LoadInterfacesTab();
            LoadKernelTab();
            LoadOverviewView();
        }

        private void PopulateFilteredListView(ListView lv, List<ListViewItem> rawItems)
        {
            string q = txtSearch.Text.Trim();
            int statusMode = cmbStatusFilter.SelectedIndex;
            int dirMode = cmbDirectionFilter.SelectedIndex;

            var matched = new List<ListViewItem>(rawItems.Count);
            foreach (var li in rawItems)
            {
                if (statusMode == 1 && li.BackColor != BlockedBgColor)
                    continue;
                if (statusMode == 2 && (li.BackColor == BlockedBgColor || li.BackColor == DisabledBgColor))
                    continue;
                if (statusMode == 3 && li.BackColor != DisabledBgColor)
                    continue;

                if (dirMode > 0)
                {
                    int mask = ItemDirectionMask.TryGetValue(li, out int m) ? m : Utils.DirMaskInOut;
                    if (dirMode == 1 && (mask & Utils.DirMaskIn) == 0)
                        continue;
                    if (dirMode == 2 && (mask & Utils.DirMaskOut) == 0)
                        continue;
                    if (dirMode == 3 && mask != Utils.DirMaskInOut)
                        continue;
                }

                if (q.Length > 0)
                {
                    bool hit = false;
                    foreach (ListViewItem.ListViewSubItem sub in li.SubItems)
                    {
                        if (sub.Text.IndexOf(q, StringComparison.OrdinalIgnoreCase) >= 0)
                        {
                            hit = true;
                            break;
                        }
                    }
                    if (!hit)
                        continue;
                }

                matched.Add(li);
            }

            var sorter = lv.ListViewItemSorter;
            lv.BeginUpdate();
            lv.ListViewItemSorter = null;
            lv.Items.Clear();
            if (matched.Count > 0)
                lv.Items.AddRange(matched.ToArray());
            lv.ListViewItemSorter = sorter;
            if (sorter != null)
                lv.Sort();
            lv.EndUpdate();
        }

        private void ApplyFiltersToAllTabs()
        {
            PopulateFilteredListView(listInbound, RawInboundItems);
            PopulateFilteredListView(listOutbound, RawOutboundItems);
            PopulateFilteredListView(listApps, RawAppItems);
            PopulateFilteredListView(listPorts, RawPortItems);
            PopulateFilteredListView(listIps, RawIpItems);
            FilterDomains();
            PopulateFilteredListView(listInterfaces, RawInterfaceItems);
            PopulateFilteredListView(listKernel, RawKernelItems);
        }

        // =====================================================
        // Windows Firewall-style Navigation & Directional Views
        // =====================================================
        private void RegisterViewPanel(int navId, Panel panel)
        {
            panel.Dock = DockStyle.Fill;
            panel.Visible = false;
            ViewPanels[navId] = panel;
            pnlViewHost.Controls.Add(panel);
        }

        private void SelectNavNode(int navId)
        {
            int mapped = ((navId == NAV_APPS) || (navId == NAV_PORTS) || (navId == NAV_IPS) || (navId == NAV_OVERVIEW))
                ? NAV_INBOUND
                : navId;

            TreeNode? FindNode(TreeNodeCollection nodes)
            {
                foreach (TreeNode n in nodes)
                {
                    if ((n.Tag is int id) && (id == mapped))
                        return n;
                    var child = FindNode(n.Nodes);
                    if (child != null)
                        return child;
                }
                return null;
            }

            TreeNode? target = FindNode(navTree.Nodes) ?? nodeInbound;
            if (navTree.SelectedNode != target)
                navTree.SelectedNode = target;
            else
                SwitchNavView(mapped);
        }

        private void SwitchNavView(int navId)
        {
            ActiveNavId = navId;
            foreach (var kv in ViewPanels)
                kv.Value.Visible = (kv.Key == navId);

            bool isDirectional = (navId == NAV_INBOUND) || (navId == NAV_OUTBOUND);
            topFilterBar.Visible = true;
            lblDirTop.Visible = !isDirectional;
            cmbDirectionFilter.Visible = !isDirectional;

            bool showWhitelist = (navId != NAV_DOMAINS);
            if (legendWhitelistBox != null) legendWhitelistBox.Visible = showWhitelist;
            if (legendWhitelistLbl != null) legendWhitelistLbl.Visible = showWhitelist;
        }

        private ListView BuildDirectionalListView(bool isInbound)
        {
            var lv = CreateStyledListView();
            lv.Columns.Add(Utils.T("Name / Target", "Tên / Đối tượng"), 215);
            lv.Columns.Add(Utils.T("Action", "Hành động"), 92);
            lv.Columns.Add(Utils.T("Type", "Loại"), 95);
            lv.Columns.Add(Utils.T("Protocol", "Giao thức"), 82);
            lv.Columns.Add(isInbound ? Utils.T("Local Port (In)", "Cổng mở (In)") : Utils.T("Remote Port (Out)", "Cổng đích (Out)"), 112);
            lv.Columns.Add(Utils.T("Remote IP / Scope", "IP / Phạm vi"), 145);
            lv.Columns.Add(Utils.T("Status", "Trạng thái"), 95);
            lv.Columns.Add(Utils.T("Details / Path", "Chi tiết / Đường dẫn"), 210);
            lv.DoubleClick += (_, _) => EditDirectionalRule(lv);
            lv.KeyDown += (_, e) =>
            {
                if (e.KeyCode == Keys.Delete)
                {
                    DeleteDirectionalRules(lv, isInbound ? RuleDirection.In : RuleDirection.Out);
                    e.Handled = true;
                }
            };
            return lv;
        }

        private Panel BuildDirectionalRulesPanel(RuleDirection dir, ListView lv)
        {
            bool isIn = (dir == RuleDirection.In);
            Color hdrColor = isIn ? Color.FromArgb(24, 96, 156) : Color.FromArgb(46, 114, 68);
            var hdr = new Panel { Dock = DockStyle.Fill, Height = 30, BackColor = hdrColor, Margin = new Padding(0, 0, 0, 6) };
            var lblHdr = new Label
            {
                Dock = DockStyle.Fill,
                ForeColor = Color.White,
                BackColor = hdrColor,
                Padding = new Padding(10, 0, 10, 0),
                TextAlign = ContentAlignment.MiddleLeft,
                Font = new Font(this.Font, FontStyle.Bold),
                Text = isIn
                    ? Utils.T("⬇ INBOUND RULES — Controls external connections entering this PC", "⬇ INBOUND RULES (CHIỀU VÀO) — Kiểm soát kết nối từ bên ngoài vào máy này")
                    : Utils.T("⬆ OUTBOUND RULES — Controls applications & traffic leaving this PC", "⬆ OUTBOUND RULES (CHIỀU RA) — Kiểm soát ứng dụng & lưu lượng từ máy này đi ra")
            };
            hdr.Controls.Add(lblHdr);

            var btnNew = CreateTabButton(isIn ? Utils.T("+ New Inbound Rule...", "+ Tạo Inbound Rule...") : Utils.T("+ New Outbound Rule...", "+ Tạo Outbound Rule..."), 165);
            btnNew.Image = GlobalInstances.AddBtnIcon;
            btnNew.TextImageRelation = TextImageRelation.ImageBeforeText;
            btnNew.Click += (_, _) => CreateNewDirectionalRule(dir);

            var btnToggle = CreateTabButton(Utils.T("Enable / Disable", "Bật / Tắt"), 118);
            btnToggle.Click += (_, _) => ToggleDirectionalRules(lv);

            var btnEdit = CreateTabButton(Utils.T("Properties...", "Sửa quy tắc..."), 118);
            btnEdit.Image = GlobalInstances.ModifyBtnIcon;
            btnEdit.TextImageRelation = TextImageRelation.ImageBeforeText;
            btnEdit.Click += (_, _) => EditDirectionalRule(lv);

            var btnDelete = CreateTabButton(Utils.T("Delete", "Xóa quy tắc"), 110);
            btnDelete.Image = GlobalInstances.RemoveBtnIcon;
            btnDelete.TextImageRelation = TextImageRelation.ImageBeforeText;
            btnDelete.Click += (_, _) => DeleteDirectionalRules(lv, dir);

            var btnTest = CreateTabButton(Utils.T("Test Selected...", "Thử kết nối..."), 122);
            btnTest.Click += (_, _) => TestSelectedDirectionalRule(lv, isIn);

            var ctx = new ContextMenuStrip();
            var mnuNew = new ToolStripMenuItem(isIn ? Utils.T("+ New Inbound Rule...", "+ Tạo Inbound Rule...") : Utils.T("+ New Outbound Rule...", "+ Tạo Outbound Rule..."), GlobalInstances.AddBtnIcon, (_, _) => CreateNewDirectionalRule(dir));
            var mnuToggle = new ToolStripMenuItem(Utils.T("Enable / Disable Selected", "Bật / Tắt quy tắc chọn"), null, (_, _) => ToggleDirectionalRules(lv));
            var mnuEdit = new ToolStripMenuItem(Utils.T("Properties (Edit)...", "Thuộc tính (Sửa)..."), GlobalInstances.ModifyBtnIcon, (_, _) => EditDirectionalRule(lv));
            var mnuTest = new ToolStripMenuItem(Utils.T("Test in Rule Simulator...", "Kiểm tra trong Thử quy tắc..."), Resources.Icons.info, (_, _) => TestSelectedDirectionalRule(lv, isIn));
            var mnuDel = new ToolStripMenuItem(isIn ? Utils.T("Delete from Inbound Rules", "Xóa khỏi Inbound Rules") : Utils.T("Delete from Outbound Rules", "Xóa khỏi Outbound Rules"), GlobalInstances.RemoveBtnIcon, (_, _) => DeleteDirectionalRules(lv, dir));
            ctx.Items.AddRange(new ToolStripItem[]
            {
                mnuNew, new ToolStripSeparator(), mnuToggle, mnuEdit, mnuTest, mnuDel,
                new ToolStripSeparator(), new ToolStripMenuItem(Utils.T("Refresh", "Làm mới"), null, (_, _) => ReloadAll())
            });
            ctx.Opening += (_, _) =>
            {
                int cnt = lv.SelectedItems.Count;
                mnuToggle.Enabled = cnt > 0;
                mnuEdit.Enabled = cnt == 1;
                mnuTest.Enabled = cnt <= 1;
                mnuDel.Enabled = cnt > 0;
            };
            AttachContextMenu(lv, ctx);

            var layout = new TableLayoutPanel
            {
                Dock = DockStyle.Fill,
                Padding = new Padding(0),
                ColumnCount = 1,
                RowCount = 4
            };
            layout.RowStyles.Add(new RowStyle(SizeType.Absolute, 36));
            layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
            layout.RowStyles.Add(new RowStyle(SizeType.Percent, 100F));
            layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
            layout.Controls.Add(hdr, 0, 0);

            var policyBar = new FlowLayoutPanel
            {
                Dock = DockStyle.Fill,
                AutoSize = true,
                WrapContents = true,
                Margin = new Padding(0, 0, 0, 6),
                Padding = new Padding(2)
            };

            if (isIn)
            {
                chkMgrLanInRdp = new CheckBox
                {
                    Text = Utils.T("Block LAN Inbound (Keep RDP 3389)", "Chặn LAN chiều Vào (giữ RDP)"),
                    AutoSize = true,
                    Margin = new Padding(4, 3, 18, 2),
                    UseVisualStyleBackColor = true
                };
                chkMgrLanInRdp.CheckedChanged += (_, _) =>
                {
                    if (!suppressPolicyEvents)
                    {
                        Controller.ApplyDirectionalScopePolicies(blockLanInKeepRdp: chkMgrLanInRdp.Checked);
                        ReloadAll();
                    }
                };

                chkMgrInetInRdp = new CheckBox
                {
                    Text = Utils.T("Block Internet Inbound (Keep RDP 3389)", "Chặn Internet chiều Vào (giữ RDP)"),
                    AutoSize = true,
                    Margin = new Padding(0, 3, 12, 2),
                    UseVisualStyleBackColor = true
                };
                chkMgrInetInRdp.CheckedChanged += (_, _) =>
                {
                    if (!suppressPolicyEvents)
                    {
                        Controller.ApplyDirectionalScopePolicies(blockInetInKeepRdp: chkMgrInetInRdp.Checked);
                        ReloadAll();
                    }
                };

                policyBar.Controls.AddRange(new Control[] { chkMgrLanInRdp, chkMgrInetInRdp });
            }
            else
            {
                var lblLanO = new Label { Text = Utils.T("LAN Outbound:", "Chặn LAN chiều Ra:"), AutoSize = true, Margin = new Padding(2, 6, 4, 2) };
                cmbMgrLanOut = new ComboBox { Width = 230, DropDownStyle = ComboBoxStyle.DropDownList, Margin = new Padding(0, 2, 14, 2) };
                cmbMgrLanOut.Items.AddRange(new object[]
                {
                    Utils.T("Off (Default rules)", "Tắt (Mặc định)"),
                    Utils.T("With Rule Exceptions", "Có ngoại lệ (theo Rule)"),
                    Utils.T("Strict (Block All)", "Chặn hết (không ngoại lệ)")
                });
                cmbMgrLanOut.SelectedIndexChanged += (_, _) =>
                {
                    if (!suppressPolicyEvents && (cmbMgrLanOut.SelectedIndex >= 0))
                    {
                        Controller.ApplyDirectionalScopePolicies(lanOut: (OutboundBlockScopePolicy)cmbMgrLanOut.SelectedIndex);
                        ReloadAll();
                    }
                };

                var lblInetO = new Label { Text = Utils.T("Internet Outbound:", "Chặn Internet chiều Ra:"), AutoSize = true, Margin = new Padding(2, 6, 4, 2) };
                cmbMgrInetOut = new ComboBox { Width = 230, DropDownStyle = ComboBoxStyle.DropDownList, Margin = new Padding(0, 2, 4, 2) };
                cmbMgrInetOut.Items.AddRange(new object[]
                {
                    Utils.T("Off (Default rules)", "Tắt (Mặc định)"),
                    Utils.T("With Rule Exceptions", "Có ngoại lệ (theo Rule)"),
                    Utils.T("Strict (Block All)", "Chặn hết (không ngoại lệ)")
                });
                cmbMgrInetOut.SelectedIndexChanged += (_, _) =>
                {
                    if (!suppressPolicyEvents && (cmbMgrInetOut.SelectedIndex >= 0))
                    {
                        Controller.ApplyDirectionalScopePolicies(inetOut: (OutboundBlockScopePolicy)cmbInetOutOutSafe(cmbMgrInetOut.SelectedIndex));
                        ReloadAll();
                    }
                };

                policyBar.Controls.AddRange(new Control[] { lblLanO, cmbMgrLanOut, lblInetO, cmbMgrInetOut });
            }

            layout.Controls.Add(policyBar, 0, 1);
            layout.Controls.Add(lv, 0, 2);
            layout.Controls.Add(BuildButtonStrip(btnNew, btnToggle, btnEdit, btnDelete, btnTest), 0, 3);
            return layout;
        }

        private static OutboundBlockScopePolicy cmbInetOutOutSafe(int idx) =>
            Enum.IsDefined(typeof(OutboundBlockScopePolicy), idx) ? (OutboundBlockScopePolicy)idx : OutboundBlockScopePolicy.Default;

        private void LoadOverviewView()
        {
            nodeInbound.Text = Utils.T($"⬇ Inbound Rules ({RawInboundItems.Count})", $"⬇ Inbound Rules ({RawInboundItems.Count})");
            nodeOutbound.Text = Utils.T($"⬆ Outbound Rules ({RawOutboundItems.Count})", $"⬆ Outbound Rules ({RawOutboundItems.Count})");
            nodeDom.Text = Utils.T($"Domains & Hosts ({AllDomainEntries.Count:N0})", $"Tên miền / Blocklists ({AllDomainEntries.Count:N0})");

            int blockedIfCount = RawInterfaceItems.Count(li => li.BackColor == BlockedBgColor);
            nodeIfaces.Text = blockedIfCount > 0
                ? Utils.T($"Interfaces ({blockedIfCount}/{RawInterfaceItems.Count} blk)", $"Card mạng ({blockedIfCount}/{RawInterfaceItems.Count} chặn)")
                : Utils.T($"Network Interfaces ({RawInterfaceItems.Count})", $"Card mạng ({RawInterfaceItems.Count})");

            int activeKernelCount = RawKernelItems.Count(li => li.BackColor == BlockedBgColor || (li.SubItems.Count > 1 && li.SubItems[1].Text.IndexOf("ON", StringComparison.OrdinalIgnoreCase) >= 0) || (li.SubItems.Count > 1 && li.SubItems[1].Text.IndexOf("BẬT", StringComparison.OrdinalIgnoreCase) >= 0));
            nodeKernel.Text = activeKernelCount > 0
                ? Utils.T($"Kernel Flags ({activeKernelCount} active)", $"Cờ Socket Kernel ({activeKernelCount} bật)")
                : Utils.T($"Kernel Socket Flags ({RawKernelItems.Count})", $"Cờ Socket Kernel ({RawKernelItems.Count})");
        }

        private void LoadDirectionalRulesTab(bool isInbound, ListView lv, List<ListViewItem> rawList)
        {
            rawList.Clear();
            var profile = ActiveConfig.Service.ActiveProfile;

            suppressPolicyEvents = true;
            try
            {
                if (isInbound)
                {
                    if (chkMgrLanInRdp != null) chkMgrLanInRdp.Checked = profile.BlockLanInboundKeepRdp;
                    if (chkMgrInetInRdp != null) chkMgrInetInRdp.Checked = profile.BlockInternetInboundKeepRdp;
                }
                else
                {
                    if (cmbMgrLanOut != null) cmbMgrLanOut.SelectedIndex = (int)profile.LanOutboundBlockPolicy;
                    if (cmbMgrInetOut != null) cmbMgrInetOut.SelectedIndex = (int)profile.InternetOutboundBlockPolicy;
                }
            }
            finally
            {
                suppressPolicyEvents = false;
            }

            static ListViewItem MakeRow(string name, bool isBlock, bool isEnabled, string type, string proto, string port, string remoteIp, string details, Color blkBg, Color disBg, DirectionalRuleTag tag)
            {
                var li = new ListViewItem(name) { Tag = tag };
                if (!isEnabled)
                    li.BackColor = disBg;
                else if (isBlock)
                    li.BackColor = blkBg;

                li.SubItems.Add(isBlock ? Utils.T("✖ Block", "✖ Chặn") : Utils.T("✔ Allow", "✔ Cho phép"));
                li.SubItems.Add(type);
                li.SubItems.Add(proto);
                li.SubItems.Add(string.IsNullOrWhiteSpace(port) ? "*" : port);
                li.SubItems.Add(string.IsNullOrWhiteSpace(remoteIp) ? "*" : remoteIp);
                li.SubItems.Add(!isEnabled
                    ? Utils.T("Disabled", "Đang tắt")
                    : (isBlock ? Utils.T("Blocked", "Đang chặn") : Utils.T("Enabled", "Đang bật")));
                li.SubItems.Add(details);
                return li;
            }

            // Show active LAN / Internet Scope Policies directly in the directional list
            if (isInbound)
            {
                if (profile.BlockLanInboundKeepRdp)
                {
                    rawList.Add(MakeRow(Utils.T("Keep RDP (LAN Inbound)", "Giữ RDP 3389 (LAN Vào)"), false, true, "Scope Policy", "TCP & UDP", "3389", RuleDef.LOCALSUBNET_ID,
                        Utils.T("Policy exception keeping RDP 3389 open from LAN", "Ngoại lệ giữ cổng Remote Desktop 3389 từ LAN"), BlockedBgColor, DisabledBgColor,
                        new DirectionalRuleTag { Kind = "POLICY_LAN_IN_RDP", Port = 3389, RemoteIp = RuleDef.LOCALSUBNET_ID, Protocol = Protocol.TCP }));
                    rawList.Add(MakeRow(Utils.T("Block LAN Inbound (All other)", "Chặn LAN chiều Vào (trừ RDP)"), true, true, "Scope Policy", "Any", "*", RuleDef.LOCALSUBNET_ID,
                        Utils.T("Overrides LAN rules to block all non-RDP LAN Inbound traffic", "Chặn toàn bộ chiều Vào từ LAN ngoại trừ RDP 3389"), BlockedBgColor, DisabledBgColor,
                        new DirectionalRuleTag { Kind = "POLICY_LAN_IN_RDP", RemoteIp = RuleDef.LOCALSUBNET_ID, Protocol = Protocol.Any }));
                }
                if (profile.BlockInternetInboundKeepRdp)
                {
                    rawList.Add(MakeRow(Utils.T("Keep RDP (Internet Inbound)", "Giữ RDP 3389 (Internet Vào)"), false, true, "Scope Policy", "TCP & UDP", "3389", RuleDef.NOT_LOCALSUBNET_ID,
                        Utils.T("Policy exception keeping RDP 3389 open from Internet", "Ngoại lệ giữ cổng Remote Desktop 3389 từ Internet"), BlockedBgColor, DisabledBgColor,
                        new DirectionalRuleTag { Kind = "POLICY_INET_IN_RDP", Port = 3389, RemoteIp = "8.8.8.8", Protocol = Protocol.TCP }));
                    rawList.Add(MakeRow(Utils.T("Block Internet Inbound (All other)", "Chặn Internet chiều Vào (trừ RDP)"), true, true, "Scope Policy", "Any", "*", RuleDef.NOT_LOCALSUBNET_ID,
                        Utils.T("Blocks all non-RDP Inbound traffic from Internet", "Chặn toàn bộ chiều Vào từ Internet ngoại trừ RDP 3389"), BlockedBgColor, DisabledBgColor,
                        new DirectionalRuleTag { Kind = "POLICY_INET_IN_RDP", RemoteIp = "8.8.8.8", Protocol = Protocol.Any }));
                }
            }
            else
            {
                if (profile.LanOutboundBlockPolicy != OutboundBlockScopePolicy.Default)
                {
                    bool strict = (profile.LanOutboundBlockPolicy == OutboundBlockScopePolicy.BlockStrict);
                    rawList.Add(MakeRow(
                        strict ? Utils.T("Block LAN Outbound (Strict)", "Chặn LAN chiều Ra (Chặn hết)") : Utils.T("Block LAN Outbound (Keep Rule Exceptions)", "Chặn LAN chiều Ra (có ngoại lệ Rule)"),
                        true, true, "Scope Policy", "Any", "*", RuleDef.LOCALSUBNET_ID,
                        strict ? Utils.T("Blocks all LAN Outbound regardless of allow rules", "Chặn cứng toàn bộ LAN chiều Ra") : Utils.T("Blocks LAN Outbound except configured allow rules", "Chặn LAN chiều Ra trừ các rule đang cấu hình cho phép"),
                        BlockedBgColor, DisabledBgColor,
                        new DirectionalRuleTag { Kind = "POLICY_LAN_OUT", RemoteIp = RuleDef.LOCALSUBNET_ID, Protocol = Protocol.Any }));
                }
                if (profile.InternetOutboundBlockPolicy != OutboundBlockScopePolicy.Default)
                {
                    bool strict = (profile.InternetOutboundBlockPolicy == OutboundBlockScopePolicy.BlockStrict);
                    rawList.Add(MakeRow(
                        strict ? Utils.T("Block Internet Outbound (Strict)", "Chặn Internet chiều Ra (Chặn hết)") : Utils.T("Block Internet Outbound (Keep Rule Exceptions)", "Chặn Internet chiều Ra (có ngoại lệ Rule)"),
                        true, true, "Scope Policy", "Any", "*", RuleDef.NOT_LOCALSUBNET_ID,
                        strict ? Utils.T("Blocks all Internet Outbound regardless of allow rules", "Chặn cứng toàn bộ Internet chiều Ra") : Utils.T("Blocks Internet Outbound except configured allow rules", "Chặn Internet chiều Ra trừ các rule đang cấu hình cho phép"),
                        BlockedBgColor, DisabledBgColor,
                        new DirectionalRuleTag { Kind = "POLICY_INET_OUT", RemoteIp = "8.8.8.8", Protocol = Protocol.Any }));
                }
            }

            foreach (var ex in profile.AppExceptions)
            {
                string appName = ex.Subject.ToString();
                string appPath = (ex.Subject is ExecutableSubject es) ? es.ExecutablePath : appName;

                if (ex.Policy.PolicyType == PolicyType.HardBlock)
                {
                    rawList.Add(MakeRow(appName, true, !ex.Disabled, "App (In&Out)", "Any", "*", "*", appPath, BlockedBgColor, DisabledBgColor,
                        new DirectionalRuleTag { Kind = "APP_EX", Id = ex.Id, AppPath = appPath, Protocol = Protocol.Any }));
                }
                else if (ex.Policy is UnrestrictedPolicy up)
                {
                    string ipScope = up.LocalNetworkOnly ? RuleDef.LOCALSUBNET_ID : "*";
                    rawList.Add(MakeRow(appName, false, !ex.Disabled, "App (Unrestricted)", "Any", "*", ipScope, appPath, BlockedBgColor, DisabledBgColor,
                        new DirectionalRuleTag { Kind = "APP_EX", Id = ex.Id, AppPath = appPath, RemoteIp = ipScope, Protocol = Protocol.Any }));
                }
                else if (ex.Policy is TcpUdpPolicy tp)
                {
                    string tcpP = (isInbound ? tp.AllowedLocalTcpListenerPorts : tp.AllowedRemoteTcpConnectPorts) ?? string.Empty;
                    string udpP = (isInbound ? tp.AllowedLocalUdpListenerPorts : tp.AllowedRemoteUdpConnectPorts) ?? string.Empty;
                    bool hasTcp = !string.IsNullOrWhiteSpace(tcpP);
                    bool hasUdp = !string.IsNullOrWhiteSpace(udpP);
                    if (!hasTcp && !hasUdp)
                        continue;

                    string protoLabel = (hasTcp && hasUdp) ? "TCP & UDP" : (hasTcp ? "TCP" : "UDP");
                    string portLabel = (hasTcp && hasUdp && (tcpP == udpP))
                        ? tcpP
                        : string.Join(" | ", new[] { hasTcp ? $"TCP:{tcpP}" : "", hasUdp ? $"UDP:{udpP}" : "" }.Where(s => s.Length > 0));
                    string ipScope = tp.LocalNetworkOnly ? RuleDef.LOCALSUBNET_ID : "*";
                    string seedPort = hasTcp ? tcpP : udpP;
                    int.TryParse(seedPort.Split(',', '-', ';')[0].Trim(), out int firstPort);

                    rawList.Add(MakeRow(appName, false, !ex.Disabled, "App Exception", protoLabel, portLabel, ipScope, appPath, BlockedBgColor, DisabledBgColor,
                        new DirectionalRuleTag { Kind = "APP_EX", Id = ex.Id, AppPath = appPath, RemoteIp = ipScope, Port = firstPort, Protocol = hasTcp ? Protocol.TCP : Protocol.UDP }));
                }
                else if (ex.Policy is RuleListPolicy rp)
                {
                    for (int rIdx = 0; rIdx < rp.Rules.Count; ++rIdx)
                    {
                        var r = rp.Rules[rIdx];
                        bool match = isInbound ? (r.Direction == RuleDirection.In || r.Direction == RuleDirection.InOut) : (r.Direction == RuleDirection.Out || r.Direction == RuleDirection.InOut);
                        if (!match)
                            continue;

                        string portTxt = isInbound ? (r.LocalPorts ?? "*") : (r.RemotePorts ?? r.LocalPorts ?? "*");
                        int.TryParse(portTxt.Split(',', '-', ';')[0].Trim(), out int firstPort);
                        string remoteIp = string.IsNullOrWhiteSpace(r.RemoteAddresses) ? "*" : r.RemoteAddresses!;
                        rawList.Add(MakeRow(appName, r.Action == RuleAction.Block, !ex.Disabled, "App Custom", r.Protocol.ToString(), portTxt, remoteIp,
                            string.IsNullOrWhiteSpace(r.Name) ? appPath : $"{r.Name} — {appPath}", BlockedBgColor, DisabledBgColor,
                            new DirectionalRuleTag { Kind = "APP_RULE", Id = ex.Id, RuleIndex = rIdx, AppPath = appPath, RemoteIp = remoteIp, Port = firstPort, Protocol = r.Protocol }));
                    }
                }
            }

            DateTime now = DateTime.Now;
            foreach (var sr in profile.ScheduledRules)
            {
                RuleDirection effDir = sr.EffectiveDirection;
                bool match = isInbound ? (effDir == RuleDirection.In || effDir == RuleDirection.InOut) : (effDir == RuleDirection.Out || effDir == RuleDirection.InOut);
                if (!match)
                    continue;

                var effAct = sr.GetEffectiveActionAt(now);
                bool isBlk = (effAct ?? sr.Action) == ScheduleAction.Block;
                string path = (sr.Subject is ExecutableSubject ses) ? ses.ExecutablePath : sr.Subject.ToString();
                rawList.Add(MakeRow(sr.Subject.ToString(), isBlk, sr.Enabled, "Schedule", "Any", "*", "*", sr.FormatScheduleSummary(), BlockedBgColor, DisabledBgColor,
                    new DirectionalRuleTag { Kind = "SCHEDULE", Id = sr.Id, AppPath = path, Protocol = Protocol.Any }));
            }

            if (profile.AllowLocalSubnet)
            {
                rawList.Add(MakeRow(RuleDef.LOCALSUBNET_ID, false, true, "Global LAN", "Any", "*", RuleDef.LOCALSUBNET_ID,
                    Utils.T("Allow all Local Subnet traffic", "Mở toàn bộ mạng nội bộ LAN"), BlockedBgColor, DisabledBgColor,
                    new DirectionalRuleTag { Kind = "ALLOW_SUBNET", RemoteIp = RuleDef.LOCALSUBNET_ID, Protocol = Protocol.Any }));
            }

            foreach (var lr in profile.LanRules)
            {
                LanRuleAction act = isInbound ? lr.InboundAction : lr.OutboundAction;
                if (act == LanRuleAction.Default)
                    continue;

                string ports = (isInbound ? lr.InboundPorts : lr.OutboundPorts) ?? string.Empty;
                int.TryParse(ports.Split(',', '-', ';')[0].Trim(), out int firstPort);
                string title = string.IsNullOrWhiteSpace(ports) ? $"IP: {lr.Address}" : $"{lr.Address} :{ports}";
                rawList.Add(MakeRow(title, act == LanRuleAction.Block, lr.Enabled, "IP / Port", lr.FormatProtocol(), string.IsNullOrWhiteSpace(ports) ? "*" : ports, lr.Address, lr.Note,
                    BlockedBgColor, DisabledBgColor,
                    new DirectionalRuleTag { Kind = "LAN_RULE", Id = lr.Id, RemoteIp = lr.Address, Port = firstPort, Protocol = lr.Protocol }));
            }

            var bl = ActiveConfig.Service.Blocklists;
            bool blActive = bl.EnableBlocklists;
            if (!string.IsNullOrWhiteSpace(bl.CustomBlockedPorts))
            {
                foreach (string token in bl.CustomBlockedPorts.Split(new[] { ',' }, StringSplitOptions.RemoveEmptyEntries))
                {
                    string p = token.Trim();
                    if (p.Length == 0) continue;
                    int.TryParse(p.Split('-')[0].Trim(), out int firstPort);
                    rawList.Add(MakeRow($"Port :{p}", true, blActive, "Blocklist Port", "TCP & UDP", p, "*", Utils.T("Custom Port Blocklist (In & Out)", "Blocklist Port tùy chỉnh"),
                        BlockedBgColor, DisabledBgColor, new DirectionalRuleTag { Kind = "CUSTOM_PORT", Token = p, Port = firstPort, Protocol = Protocol.TCP }));
                }
            }
            if (bl.EnablePortBlocklist)
            {
                rawList.Add(MakeRow("Malware Ports DB", true, blActive, "Blocklist Port", "TCP & UDP", "(DB)", "*", Utils.T("Built-in Malware Ports list", "Danh sách cổng mã độc mặc định"),
                    BlockedBgColor, DisabledBgColor, new DirectionalRuleTag { Kind = "MALWARE_PORTS", Protocol = Protocol.TCP }));
            }
            if (!string.IsNullOrWhiteSpace(bl.CustomBlockedIps))
            {
                foreach (string token in bl.CustomBlockedIps.Split(new[] { ',' }, StringSplitOptions.RemoveEmptyEntries))
                {
                    string ip = token.Trim();
                    if (ip.Length == 0) continue;
                    rawList.Add(MakeRow($"IP: {ip}", true, blActive, "Blocklist IP", "Any", "*", ip, Utils.T("Custom IP Blocklist (In & Out)", "Blocklist IP tùy chỉnh"),
                        BlockedBgColor, DisabledBgColor, new DirectionalRuleTag { Kind = "CUSTOM_IP", Token = ip, RemoteIp = ip, Protocol = Protocol.Any }));
                }
            }
            if (!isInbound && bl.EnableHostsBlocklist)
            {
                rawList.Add(MakeRow("Hosts Domain Blocklist", true, blActive, "Domain / DNS", "DNS", "53 / Hosts", "*",
                    Utils.T("Double-click to view/edit blocked domains", "Nhấn đúp để xem/sửa danh sách tên miền bị chặn"),
                    BlockedBgColor, DisabledBgColor, new DirectionalRuleTag { Kind = "HOSTS_DOMAIN", Port = 53, Protocol = Protocol.UDP }));
            }

            PopulateFilteredListView(lv, rawList);
        }

        private void CreateNewDirectionalRule(RuleDirection dir)
        {
            if (!Controller.EnsureUnlockedServer())
                return;

            using var dlg = new NewDirectionalRuleDialog(dir);
            if (dlg.ShowDialog(this) != DialogResult.OK)
                return;

            var confCopy = Utils.DeepClone(ActiveConfig.Service);
            if (dlg.CreatedAppException != null)
            {
                confCopy.ActiveProfile.AddExceptions(new[] { dlg.CreatedAppException });
                Controller.ApplyFirewallSettings(confCopy);
            }
            else if (dlg.CreatedLanRule != null)
            {
                confCopy.ActiveProfile.LanRules.Add(dlg.CreatedLanRule);
                Controller.ApplyFirewallSettings(confCopy);
            }
            else if (!string.IsNullOrWhiteSpace(dlg.CreatedBlockedDomain))
            {
                string newHosts = $"0.0.0.0 {dlg.CreatedBlockedDomain}\n{HostsRawText}";
                confCopy.Blocklists.EnableBlocklists = true;
                confCopy.Blocklists.EnableHostsBlocklist = true;
                confCopy.Blocklists.UserEditedHosts = true;
                Controller.ApplyFirewallSettings(confCopy, false);
                GlobalInstances.Controller.SetCustomHosts(newHosts);
            }

            ReloadAll();
        }

        private void ToggleDirectionalRules(ListView lv)
        {
            if (lv.SelectedItems.Count == 0 || !Controller.EnsureUnlockedServer())
                return;

            var confCopy = Utils.DeepClone(ActiveConfig.Service);
            var toggledApp = new HashSet<Guid>();
            var toggledSched = new HashSet<Guid>();
            var toggledLan = new HashSet<Guid>();
            bool toggledBl = false;

            foreach (ListViewItem li in lv.SelectedItems)
            {
                if (li.Tag is not DirectionalRuleTag tag)
                    continue;

                if ((tag.Kind == "APP_EX" || tag.Kind == "APP_RULE") && toggledApp.Add(tag.Id))
                {
                    var ex = confCopy.ActiveProfile.AppExceptions.FirstOrDefault(a => a.Id == tag.Id);
                    if (ex != null) ex.Disabled = !ex.Disabled;
                }
                else if (tag.Kind == "SCHEDULE" && toggledSched.Add(tag.Id))
                {
                    var sr = confCopy.ActiveProfile.ScheduledRules.FirstOrDefault(r => r.Id == tag.Id);
                    if (sr != null) sr.Enabled = !sr.Enabled;
                }
                else if (tag.Kind == "LAN_RULE" && toggledLan.Add(tag.Id))
                {
                    var lr = confCopy.ActiveProfile.LanRules.FirstOrDefault(r => r.Id == tag.Id);
                    if (lr != null) lr.Enabled = !lr.Enabled;
                }
                else if (tag.Kind == "ALLOW_SUBNET")
                {
                    confCopy.ActiveProfile.AllowLocalSubnet = !confCopy.ActiveProfile.AllowLocalSubnet;
                }
                else if (tag.Kind == "MALWARE_PORTS")
                {
                    confCopy.Blocklists.EnablePortBlocklist = !confCopy.Blocklists.EnablePortBlocklist;
                }
                else if ((tag.Kind == "CUSTOM_PORT" || tag.Kind == "CUSTOM_IP") && !toggledBl)
                {
                    confCopy.Blocklists.EnableBlocklists = !confCopy.Blocklists.EnableBlocklists;
                    toggledBl = true;
                }
                else if (tag.Kind == "HOSTS_DOMAIN")
                {
                    confCopy.Blocklists.EnableHostsBlocklist = !confCopy.Blocklists.EnableHostsBlocklist;
                }
                else if (tag.Kind == "POLICY_LAN_IN_RDP")
                {
                    confCopy.ActiveProfile.BlockLanInboundKeepRdp = false;
                }
                else if (tag.Kind == "POLICY_INET_IN_RDP")
                {
                    confCopy.ActiveProfile.BlockInternetInboundKeepRdp = false;
                }
                else if (tag.Kind == "POLICY_LAN_OUT")
                {
                    confCopy.ActiveProfile.LanOutboundBlockPolicy = OutboundBlockScopePolicy.Default;
                }
                else if (tag.Kind == "POLICY_INET_OUT")
                {
                    confCopy.ActiveProfile.InternetOutboundBlockPolicy = OutboundBlockScopePolicy.Default;
                }
            }

            Controller.ApplyFirewallSettings(confCopy);
            ReloadAll();
        }

        private void EditDirectionalRule(ListView lv)
        {
            if ((lv.SelectedItems.Count != 1) || (lv.SelectedItems[0].Tag is not DirectionalRuleTag tag))
                return;

            if (!Controller.EnsureUnlockedServer())
                return;

            if (tag.Kind == "APP_EX" || tag.Kind == "APP_RULE")
            {
                var ex = ActiveConfig.Service.ActiveProfile.AppExceptions.FirstOrDefault(a => a.Id == tag.Id);
                if (ex == null) return;

                if (ex.Policy is RuleListPolicy)
                {
                    using var rf = new RuleListEditorForm(Utils.DeepClone(ex), true);
                    if (rf.ShowDialog(this) == DialogResult.OK)
                    {
                        var confCopy = Utils.DeepClone(ActiveConfig.Service);
                        confCopy.ActiveProfile.AppExceptions.RemoveAll(a => a.Id == ex.Id);
                        confCopy.ActiveProfile.AddExceptions(new[] { rf.EditedException });
                        Controller.ApplyFirewallSettings(confCopy);
                        ReloadAll();
                    }
                }
                else
                {
                    using var f = new ApplicationExceptionForm(Utils.DeepClone(ex), true);
                    if (f.ShowDialog(this) == DialogResult.OK)
                    {
                        var confCopy = Utils.DeepClone(ActiveConfig.Service);
                        confCopy.ActiveProfile.AppExceptions.RemoveAll(a => a.Id == ex.Id);
                        confCopy.ActiveProfile.AddExceptions(f.ExceptionSettings);
                        Controller.ApplyFirewallSettings(confCopy);
                        ReloadAll();
                    }
                }
            }
            else if (tag.Kind == "SCHEDULE")
            {
                var sr = ActiveConfig.Service.ActiveProfile.ScheduledRules.FirstOrDefault(r => r.Id == tag.Id);
                if (sr == null) return;
                using var sf = new ScheduleRuleForm(sr, true);
                if (sf.ShowDialog(this) == DialogResult.OK)
                {
                    var confCopy = Utils.DeepClone(ActiveConfig.Service);
                    int idx = confCopy.ActiveProfile.ScheduledRules.FindIndex(r => r.Id == sr.Id);
                    if (idx >= 0) confCopy.ActiveProfile.ScheduledRules[idx] = sf.Rule;
                    Controller.ApplyFirewallSettings(confCopy);
                    ReloadAll();
                }
            }
            else if (tag.Kind == "LAN_RULE")
            {
                var lr = ActiveConfig.Service.ActiveProfile.LanRules.FirstOrDefault(r => r.Id == tag.Id);
                if (lr == null) return;
                using var dlg = new LanRuleForm(Utils.DeepClone(lr));
                if (dlg.ShowDialog(this) == DialogResult.OK)
                {
                    var confCopy = Utils.DeepClone(ActiveConfig.Service);
                    int idx = confCopy.ActiveProfile.LanRules.FindIndex(r => r.Id == lr.Id);
                    if (idx >= 0) confCopy.ActiveProfile.LanRules[idx] = dlg.Rule;
                    Controller.ApplyFirewallSettings(confCopy);
                    ReloadAll();
                }
            }
            else if (tag.Kind == "HOSTS_DOMAIN")
            {
                SelectNavNode(NAV_DOMAINS);
            }
            else if (tag.Kind == "MALWARE_PORTS")
            {
                ToggleMalwarePorts();
            }
            else if (tag.Kind == "CUSTOM_PORT" || tag.Kind == "CUSTOM_IP")
            {
                Controller.ShowBlocklistEditor();
                ReloadAll();
            }
        }

        private void DeleteDirectionalRules(ListView lv, RuleDirection dir)
        {
            if (lv.SelectedItems.Count == 0 || !Controller.EnsureUnlockedServer())
                return;

            bool isIn = (dir == RuleDirection.In);
            var confCopy = Utils.DeepClone(ActiveConfig.Service);
            var portsToRemove = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var ipsToRemove = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var appRuleRemovals = new Dictionary<Guid, List<int>>();

            foreach (ListViewItem li in lv.SelectedItems)
            {
                if (li.Tag is not DirectionalRuleTag tag)
                    continue;

                if (tag.Kind == "LAN_RULE")
                {
                    var lr = confCopy.ActiveProfile.LanRules.FirstOrDefault(r => r.Id == tag.Id);
                    if (lr != null)
                    {
                        if (isIn)
                        {
                            lr.InboundAction = LanRuleAction.Default;
                            lr.InboundPorts = string.Empty;
                        }
                        else
                        {
                            lr.OutboundAction = LanRuleAction.Default;
                            lr.OutboundPorts = string.Empty;
                        }
                        if ((lr.InboundAction == LanRuleAction.Default) && (lr.OutboundAction == LanRuleAction.Default))
                            confCopy.ActiveProfile.LanRules.Remove(lr);
                    }
                }
                else if (tag.Kind == "APP_RULE")
                {
                    if (!appRuleRemovals.TryGetValue(tag.Id, out var listIdx))
                    {
                        listIdx = new List<int>();
                        appRuleRemovals[tag.Id] = listIdx;
                    }
                    listIdx.Add(tag.RuleIndex);
                }
                else if (tag.Kind == "APP_EX")
                {
                    var ex = confCopy.ActiveProfile.AppExceptions.FirstOrDefault(a => a.Id == tag.Id);
                    if (ex == null) continue;
                    if (ex.Policy is TcpUdpPolicy tp)
                    {
                        if (isIn)
                        {
                            tp.AllowedLocalTcpListenerPorts = string.Empty;
                            tp.AllowedLocalUdpListenerPorts = string.Empty;
                        }
                        else
                        {
                            tp.AllowedRemoteTcpConnectPorts = string.Empty;
                            tp.AllowedRemoteUdpConnectPorts = string.Empty;
                        }
                        bool anyLeft = !string.IsNullOrWhiteSpace(tp.AllowedLocalTcpListenerPorts)
                            || !string.IsNullOrWhiteSpace(tp.AllowedLocalUdpListenerPorts)
                            || !string.IsNullOrWhiteSpace(tp.AllowedRemoteTcpConnectPorts)
                            || !string.IsNullOrWhiteSpace(tp.AllowedRemoteUdpConnectPorts);
                        if (!anyLeft)
                            confCopy.ActiveProfile.AppExceptions.Remove(ex);
                    }
                    else
                    {
                        confCopy.ActiveProfile.AppExceptions.Remove(ex);
                    }
                }
                else if (tag.Kind == "SCHEDULE")
                {
                    var sr = confCopy.ActiveProfile.ScheduledRules.FirstOrDefault(r => r.Id == tag.Id);
                    if (sr != null)
                    {
                        if (sr.EffectiveDirection == RuleDirection.InOut)
                            sr.Direction = isIn ? RuleDirection.Out : RuleDirection.In;
                        else
                            confCopy.ActiveProfile.ScheduledRules.Remove(sr);
                    }
                }
                else if (tag.Kind == "ALLOW_SUBNET")
                {
                    confCopy.ActiveProfile.AllowLocalSubnet = false;
                }
                else if (tag.Kind == "CUSTOM_PORT")
                {
                    portsToRemove.Add(tag.Token);
                }
                else if (tag.Kind == "MALWARE_PORTS")
                {
                    confCopy.Blocklists.EnablePortBlocklist = false;
                }
                else if (tag.Kind == "CUSTOM_IP")
                {
                    ipsToRemove.Add(tag.Token);
                }
                else if (tag.Kind == "HOSTS_DOMAIN")
                {
                    confCopy.Blocklists.EnableHostsBlocklist = false;
                }
                else if (tag.Kind == "POLICY_LAN_IN_RDP")
                {
                    confCopy.ActiveProfile.BlockLanInboundKeepRdp = false;
                }
                else if (tag.Kind == "POLICY_INET_IN_RDP")
                {
                    confCopy.ActiveProfile.BlockInternetInboundKeepRdp = false;
                }
                else if (tag.Kind == "POLICY_LAN_OUT")
                {
                    confCopy.ActiveProfile.LanOutboundBlockPolicy = OutboundBlockScopePolicy.Default;
                }
                else if (tag.Kind == "POLICY_INET_OUT")
                {
                    confCopy.ActiveProfile.InternetOutboundBlockPolicy = OutboundBlockScopePolicy.Default;
                }
            }

            foreach (var kv in appRuleRemovals)
            {
                var ex = confCopy.ActiveProfile.AppExceptions.FirstOrDefault(a => a.Id == kv.Key);
                if (ex?.Policy is RuleListPolicy rp)
                {
                    foreach (int idx in kv.Value.OrderByDescending(i => i).Distinct())
                    {
                        if ((idx >= 0) && (idx < rp.Rules.Count))
                        {
                            var r = rp.Rules[idx];
                            if (r.Direction == RuleDirection.InOut)
                                r.Direction = isIn ? RuleDirection.Out : RuleDirection.In;
                            else
                                rp.Rules.RemoveAt(idx);
                        }
                    }
                    if (rp.Rules.Count == 0)
                        confCopy.ActiveProfile.AppExceptions.Remove(ex);
                }
            }

            if (portsToRemove.Count > 0)
            {
                var kept = confCopy.Blocklists.CustomBlockedPorts
                    .Split(new[] { ',' }, StringSplitOptions.RemoveEmptyEntries)
                    .Where(t => !portsToRemove.Contains(t.Trim()));
                confCopy.Blocklists.CustomBlockedPorts = string.Join(",", kept);
            }
            if (ipsToRemove.Count > 0)
            {
                var kept = confCopy.Blocklists.CustomBlockedIps
                    .Split(new[] { ',' }, StringSplitOptions.RemoveEmptyEntries)
                    .Where(t => !ipsToRemove.Contains(t.Trim()));
                confCopy.Blocklists.CustomBlockedIps = string.Join(",", kept);
            }

            Controller.ApplyFirewallSettings(confCopy);
            ReloadAll();
        }

        private void TestSelectedDirectionalRule(ListView lv, bool isInbound)
        {
            string? app = null;
            string? ip = null;
            int? port = null;
            Protocol proto = Protocol.TCP;

            if ((lv.SelectedItems.Count == 1) && (lv.SelectedItems[0].Tag is DirectionalRuleTag tag))
            {
                app = tag.AppPath;
                ip = tag.RemoteIp;
                if (tag.Port > 0) port = tag.Port;
                proto = tag.Protocol;
            }

            Controller.ShowRuleSimulator(appPath: app, ip: ip, port: port, isInbound: isInbound, protocol: proto, owner: this);
        }

        // =====================================================
        // Tab 1: Applications
        // =====================================================
        private void LoadAppsTab()
        {
            RawAppItems.Clear();

            var profile = ActiveConfig.Service.ActiveProfile;
            foreach (var ex in profile.AppExceptions)
            {
                bool isHardBlock = ex.Policy.PolicyType == PolicyType.HardBlock;
                bool isAllRuleBlock = ex.Policy is RuleListPolicy rp && rp.Rules.Count > 0 && rp.Rules.All(r => r.Action == RuleAction.Block);

                Utils.SummarizeAppExceptionInOut(ex, out string inSummary, out string outSummary, out string details, out int dirMask);

                var li = new ListViewItem(ex.Subject.ToString()) { Tag = ex };
                ItemDirectionMask[li] = dirMask;
                if (ex.Disabled)
                    li.BackColor = DisabledBgColor;
                else if (isHardBlock || isAllRuleBlock)
                    li.BackColor = BlockedBgColor;

                li.SubItems.Add(ex.Disabled ? Utils.T("Disabled", "Đang tắt") : inSummary);
                li.SubItems.Add(ex.Disabled ? Utils.T("Disabled", "Đang tắt") : outSummary);
                li.SubItems.Add(details);
                li.SubItems.Add(ex.Disabled
                    ? Utils.T("App Exception (Disabled)", "Ngoại lệ App (Đang tắt)")
                    : Utils.T("App Exception", "Ngoại lệ App"));
                li.SubItems.Add((ex.Subject is ExecutableSubject es) ? es.ExecutablePath : ex.Subject.ToString());
                RawAppItems.Add(li);
            }

            DateTime now = DateTime.Now;
            foreach (var sr in profile.ScheduledRules)
            {
                RuleDirection effDir = sr.EffectiveDirection;
                bool appliesIn = (effDir == RuleDirection.In) || (effDir == RuleDirection.InOut);
                bool appliesOut = (effDir == RuleDirection.Out) || (effDir == RuleDirection.InOut);

                var li = new ListViewItem(sr.Subject.ToString()) { Tag = sr };
                ItemDirectionMask[li] = (appliesIn ? Utils.DirMaskIn : 0) | (appliesOut ? Utils.DirMaskOut : 0);
                if (!sr.Enabled)
                    li.BackColor = DisabledBgColor;
                else if (sr.GetEffectiveActionAt(now) == ScheduleAction.Block)
                    li.BackColor = BlockedBgColor;

                string schedBadge = sr.Action == ScheduleAction.Block
                    ? Utils.T("✖ Scheduled Block", "✖ Lịch chặn")
                    : Utils.T("✔ Scheduled Allow", "✔ Lịch mở");
                string naBadge = Utils.T("— N/A", "— Không áp dụng");
                li.SubItems.Add(!sr.Enabled ? Utils.T("Disabled", "Đang tắt") : (appliesIn ? schedBadge : naBadge));
                li.SubItems.Add(!sr.Enabled ? Utils.T("Disabled", "Đang tắt") : (appliesOut ? schedBadge : naBadge));
                li.SubItems.Add(sr.FormatScheduleSummary());
                li.SubItems.Add(sr.Enabled
                    ? Utils.T($"Schedule ({Utils.FormatDirectionBadge(effDir)})", $"Lịch ({Utils.FormatDirectionBadge(effDir)})")
                    : Utils.T("Schedule (Disabled)", "Lịch trình (Tắt)"));
                li.SubItems.Add(sr.Subject.ToString());
                RawAppItems.Add(li);
            }

            PopulateFilteredListView(listApps, RawAppItems);
        }

        private void BlockAppAction(RuleDirection dir = RuleDirection.InOut)
        {
            if (!Controller.EnsureUnlockedServer())
                return;

            // If user selected existing app rule(s), update/apply directional block directly.
            if (listApps.SelectedItems.Count > 0 && listApps.SelectedItems.Cast<ListViewItem>().All(li => li.Tag is FirewallExceptionV3))
            {
                var confCopy = Utils.DeepClone(ActiveConfig.Service);
                foreach (ListViewItem li in listApps.SelectedItems)
                {
                    if (li.Tag is FirewallExceptionV3 ex)
                    {
                        confCopy.ActiveProfile.AppExceptions.RemoveAll(a => a.Id == ex.Id);
                        confCopy.ActiveProfile.AddExceptions(new[] { Utils.BuildDirectionalAppException(ex.Subject, allow: false, dir) });
                    }
                }
                Controller.ApplyFirewallSettings(confCopy);
                ReloadAll();
                return;
            }

            using var ofd = new OpenFileDialog
            {
                Filter = Utils.T("Executables (*.exe)|*.exe|All files (*.*)|*.*", "Tệp thực thi (*.exe)|*.exe|Tất cả tệp (*.*)|*.*"),
                CheckFileExists = true
            };
            if (ofd.ShowDialog(this) != DialogResult.OK)
                return;

            var newEx = Utils.BuildDirectionalAppException(new ExecutableSubject(ofd.FileName), allow: false, dir);
            Controller.AddExceptions(new List<FirewallExceptionV3> { newEx }, false);
            ReloadAll();
        }

        private void AllowOrUnblockSelectedAppAction(RuleDirection dir = RuleDirection.InOut)
        {
            if (!Controller.EnsureUnlockedServer())
                return;

            if (listApps.SelectedItems.Count > 0 && listApps.SelectedItems.Cast<ListViewItem>().All(li => li.Tag is FirewallExceptionV3))
            {
                if (dir != RuleDirection.InOut)
                {
                    var confCopy = Utils.DeepClone(ActiveConfig.Service);
                    foreach (ListViewItem li in listApps.SelectedItems)
                    {
                        if (li.Tag is FirewallExceptionV3 ex)
                        {
                            confCopy.ActiveProfile.AppExceptions.RemoveAll(a => a.Id == ex.Id);
                            confCopy.ActiveProfile.AddExceptions(new[] { Utils.BuildDirectionalAppException(ex.Subject, allow: true, dir) });
                        }
                    }
                    Controller.ApplyFirewallSettings(confCopy);
                    ReloadAll();
                    return;
                }

                if (listApps.SelectedItems.Count == 1 && listApps.SelectedItems[0].Tag is FirewallExceptionV3 selEx)
                {
                    var allowed = new FirewallExceptionV3(selEx.Subject, new TcpUdpPolicy(true));
                    using var f = new ApplicationExceptionForm(allowed, true);
                    if (f.ShowDialog(this) == DialogResult.OK)
                    {
                        var confCopy = Utils.DeepClone(ActiveConfig.Service);
                        confCopy.ActiveProfile.AppExceptions.RemoveAll(a => a.Id == selEx.Id);
                        confCopy.ActiveProfile.AddExceptions(f.ExceptionSettings);
                        Controller.ApplyFirewallSettings(confCopy);
                        ReloadAll();
                    }
                    return;
                }
            }

            using var ofd = new OpenFileDialog
            {
                Filter = Utils.T("Executables (*.exe)|*.exe|All files (*.*)|*.*", "Tệp thực thi (*.exe)|*.exe|Tất cả tệp (*.*)|*.*"),
                CheckFileExists = true
            };
            if (ofd.ShowDialog(this) != DialogResult.OK)
                return;

            var subj = new ExecutableSubject(ofd.FileName);
            if (dir != RuleDirection.InOut)
                Controller.AddExceptions(new List<FirewallExceptionV3> { Utils.BuildDirectionalAppException(subj, allow: true, dir) }, false);
            else
                Controller.AddExceptions(GlobalInstances.AppDatabase.GetExceptionsForApp(subj, true, out _), true);
            ReloadAll();
        }

        private void AddCombinedAppRule()
        {
            if (!Controller.EnsureUnlockedServer())
                return;

            var blank = new FirewallExceptionV3(new ExecutableSubject(string.Empty), new RuleListPolicy());
            using var rf = new RuleListEditorForm(blank, preserveSubject: false);
            if (rf.ShowDialog(this) != DialogResult.OK)
                return;

            var confCopy = Utils.DeepClone(ActiveConfig.Service);
            confCopy.ActiveProfile.AddExceptions(new[] { rf.EditedException });
            Controller.ApplyFirewallSettings(confCopy);
            ReloadAll();
        }

        private void ToggleSelectedAppRules()
        {
            if (listApps.SelectedItems.Count == 0 || !Controller.EnsureUnlockedServer())
                return;

            var confCopy = Utils.DeepClone(ActiveConfig.Service);
            foreach (ListViewItem li in listApps.SelectedItems)
            {
                if (li.Tag is FirewallExceptionV3 ex)
                {
                    var target = confCopy.ActiveProfile.AppExceptions.FirstOrDefault(a => a.Id == ex.Id);
                    if (target != null)
                        target.Disabled = !target.Disabled;
                }
                else if (li.Tag is ScheduledRule sr)
                {
                    var target = confCopy.ActiveProfile.ScheduledRules.FirstOrDefault(r => r.Id == sr.Id);
                    if (target != null)
                        target.Enabled = !target.Enabled;
                }
            }
            Controller.ApplyFirewallSettings(confCopy);
            ReloadAll();
        }

        private void EditSelectedAppRule()
        {
            if (listApps.SelectedItems.Count != 1 || !Controller.EnsureUnlockedServer())
                return;

            object tag = listApps.SelectedItems[0].Tag;
            if (tag is FirewallExceptionV3 ex)
            {
                if (ex.Policy is RuleListPolicy)
                {
                    using var rf = new RuleListEditorForm(Utils.DeepClone(ex), preserveSubject: true);
                    if (rf.ShowDialog(this) == DialogResult.OK)
                    {
                        var confCopy = Utils.DeepClone(ActiveConfig.Service);
                        confCopy.ActiveProfile.AppExceptions.RemoveAll(a => a.Id == ex.Id);
                        confCopy.ActiveProfile.AddExceptions(new[] { rf.EditedException });
                        Controller.ApplyFirewallSettings(confCopy);
                        ReloadAll();
                    }
                }
                else
                {
                    using var f = new ApplicationExceptionForm(Utils.DeepClone(ex), true);
                    if (f.ShowDialog(this) == DialogResult.OK)
                    {
                        var confCopy = Utils.DeepClone(ActiveConfig.Service);
                        confCopy.ActiveProfile.AppExceptions.RemoveAll(a => a.Id == ex.Id);
                        confCopy.ActiveProfile.AddExceptions(f.ExceptionSettings);
                        Controller.ApplyFirewallSettings(confCopy);
                        ReloadAll();
                    }
                }
            }
            else if (tag is ScheduledRule sr)
            {
                using var sf = new ScheduleRuleForm(sr, true);
                if (sf.ShowDialog(this) == DialogResult.OK)
                {
                    var confCopy = Utils.DeepClone(ActiveConfig.Service);
                    int idx = confCopy.ActiveProfile.ScheduledRules.FindIndex(r => r.Id == sr.Id);
                    if (idx >= 0)
                        confCopy.ActiveProfile.ScheduledRules[idx] = sf.Rule;
                    Controller.ApplyFirewallSettings(confCopy);
                    ReloadAll();
                }
            }
        }

        private void RemoveSelectedAppRules()
        {
            if (listApps.SelectedItems.Count == 0 || !Controller.EnsureUnlockedServer())
                return;

            var confCopy = Utils.DeepClone(ActiveConfig.Service);
            foreach (ListViewItem li in listApps.SelectedItems)
            {
                if (li.Tag is FirewallExceptionV3 ex)
                    confCopy.ActiveProfile.AppExceptions.RemoveAll(a => a.Id == ex.Id);
                else if (li.Tag is ScheduledRule sr)
                    confCopy.ActiveProfile.ScheduledRules.RemoveAll(r => r.Id == sr.Id);
            }
            Controller.ApplyFirewallSettings(confCopy);
            ReloadAll();
        }

        // =====================================================
        // Tab 2: Ports (Blocked + Allowed/Whitelist)
        // =====================================================
        private void LoadPortsTab()
        {
            RawPortItems.Clear();

            var bl = ActiveConfig.Service.Blocklists;
            bool blActive = bl.EnableBlocklists;

            if (!string.IsNullOrWhiteSpace(bl.CustomBlockedPorts))
            {
                foreach (string token in bl.CustomBlockedPorts.Split(new[] { ',' }, StringSplitOptions.RemoveEmptyEntries))
                {
                    string p = token.Trim();
                    if (p.Length == 0) continue;
                    var li = new ListViewItem(p) { Tag = ("CUSTOM_PORT", p) };
                    ItemDirectionMask[li] = Utils.DirMaskInOut;
                    li.BackColor = blActive ? BlockedBgColor : DisabledBgColor;
                    li.SubItems.Add("TCP & UDP");
                    li.SubItems.Add(Utils.FormatDirectionBadge(RuleDirection.InOut));
                    li.SubItems.Add(Utils.T("All Applications", "Toàn hệ thống"));
                    li.SubItems.Add(Utils.T("Custom Blocklist", "Blocklist tùy chỉnh"));
                    li.SubItems.Add(blActive ? Utils.T("Blocked", "Đang chặn") : Utils.T("Disabled", "Đang tắt"));
                    RawPortItems.Add(li);
                }
            }

            string malwarePortsPreview = Utils.T("(Built-in Malware Ports list)", "(Danh sách cổng mã độc sẵn có)");
            try
            {
                var app = GlobalInstances.AppDatabase.GetApplicationByName("Malware Ports");
                if (app != null)
                {
                    var ports = new List<string>();
                    foreach (var comp in app.Components)
                    {
                        if (comp.Policy is RuleListPolicy rp)
                        {
                            foreach (var r in rp.Rules)
                            {
                                if (!string.IsNullOrWhiteSpace(r.RemotePorts)) ports.Add(r.RemotePorts!);
                                if (!string.IsNullOrWhiteSpace(r.LocalPorts)) ports.Add(r.LocalPorts!);
                            }
                        }
                    }
                    if (ports.Count > 0)
                        malwarePortsPreview = string.Join(", ", ports);
                }
            }
            catch { }

            bool malwareActive = blActive && bl.EnablePortBlocklist;
            var liMal = new ListViewItem(malwarePortsPreview) { Tag = ("MALWARE_PORTS", string.Empty) };
            ItemDirectionMask[liMal] = Utils.DirMaskInOut;
            liMal.BackColor = malwareActive ? BlockedBgColor : DisabledBgColor;
            liMal.SubItems.Add("TCP & UDP");
            liMal.SubItems.Add(Utils.FormatDirectionBadge(RuleDirection.InOut));
            liMal.SubItems.Add(Utils.T("All Applications", "Toàn hệ thống"));
            liMal.SubItems.Add("Malware Ports DB");
            liMal.SubItems.Add(malwareActive ? Utils.T("Blocked", "Đang chặn") : Utils.T("Disabled", "Đang tắt"));
            RawPortItems.Add(liMal);

            // Per-app RuleList & TcpUdp explicit ports (both Block and Allow/Whitelist)
            foreach (var ex in ActiveConfig.Service.ActiveProfile.AppExceptions)
            {
                if (ex.Policy is RuleListPolicy rp)
                {
                    foreach (var r in rp.Rules)
                    {
                        string portText = !string.IsNullOrEmpty(r.RemotePorts) ? r.RemotePorts! : (r.LocalPorts ?? "*");
                        bool isBlk = r.Action == RuleAction.Block;
                        var li = new ListViewItem(portText) { Tag = ("APP_RULE", ex.Id) };
                        ItemDirectionMask[li] = r.Direction == RuleDirection.In ? Utils.DirMaskIn : (r.Direction == RuleDirection.Out ? Utils.DirMaskOut : Utils.DirMaskInOut);
                        if (ex.Disabled) li.BackColor = DisabledBgColor;
                        else if (isBlk) li.BackColor = BlockedBgColor;
                        li.SubItems.Add(r.Protocol.ToString());
                        li.SubItems.Add(Utils.FormatDirectionBadge(r.Direction));
                        string targetDisp = string.IsNullOrEmpty(r.RemoteAddresses)
                            ? ex.Subject.ToString()
                            : $"{ex.Subject} (IP: {r.RemoteAddresses})";
                        li.SubItems.Add(targetDisp);
                        li.SubItems.Add(Utils.T("App Exception", "Ngoại lệ App"));
                        li.SubItems.Add(ex.Disabled
                            ? Utils.T("Disabled", "Đang tắt")
                            : (isBlk ? Utils.T("Blocked", "Đang chặn") : Utils.T("Whitelist", "Cho phép")));
                        RawPortItems.Add(li);
                    }
                }
                else if (ex.Policy is TcpUdpPolicy tp)
                {
                    void AddTcpUdpPortRow(string? portsVal, string proto, RuleDirection d)
                    {
                        if (string.IsNullOrWhiteSpace(portsVal) || portsVal == "*")
                            return;
                        var li = new ListViewItem(portsVal!) { Tag = ("APP_RULE", ex.Id) };
                        ItemDirectionMask[li] = d == RuleDirection.In ? Utils.DirMaskIn : Utils.DirMaskOut;
                        if (ex.Disabled)
                            li.BackColor = DisabledBgColor;
                        li.SubItems.Add(proto);
                        li.SubItems.Add(Utils.FormatDirectionBadge(d));
                        li.SubItems.Add(ex.Subject.ToString());
                        li.SubItems.Add(Utils.T("App Exception", "Ngoại lệ App"));
                        li.SubItems.Add(ex.Disabled ? Utils.T("Disabled", "Đang tắt") : Utils.T("Whitelist", "Cho phép"));
                        RawPortItems.Add(li);
                    }
                    AddTcpUdpPortRow(tp.AllowedLocalTcpListenerPorts, "TCP", RuleDirection.In);
                    AddTcpUdpPortRow(tp.AllowedLocalUdpListenerPorts, "UDP", RuleDirection.In);
                    AddTcpUdpPortRow(tp.AllowedRemoteTcpConnectPorts, "TCP", RuleDirection.Out);
                    AddTcpUdpPortRow(tp.AllowedRemoteUdpConnectPorts, "UDP", RuleDirection.Out);
                }
            }

            // LAN Manager port rules (both Block and Allow)
            foreach (var lr in ActiveConfig.Service.ActiveProfile.LanRules)
            {
                if ((lr.InboundAction != LanRuleAction.Default) && !string.IsNullOrWhiteSpace(lr.InboundPorts))
                {
                    bool isBlk = lr.InboundAction == LanRuleAction.Block;
                    var li = new ListViewItem(lr.InboundPorts) { Tag = ("LAN_RULE", lr.Id) };
                    ItemDirectionMask[li] = Utils.DirMaskIn;
                    if (!lr.Enabled) li.BackColor = DisabledBgColor;
                    else if (isBlk) li.BackColor = BlockedBgColor;
                    li.SubItems.Add(lr.FormatProtocol());
                    li.SubItems.Add(Utils.FormatDirectionBadge(RuleDirection.In));
                    li.SubItems.Add(lr.Address);
                    li.SubItems.Add(Utils.T("LAN / Port Rule", "Quy tắc LAN / Cổng"));
                    li.SubItems.Add(!lr.Enabled ? Utils.T("Disabled", "Đang tắt") : (isBlk ? Utils.T("Blocked", "Đang chặn") : Utils.T("Whitelist", "Cho phép")));
                    RawPortItems.Add(li);
                }
                if ((lr.OutboundAction != LanRuleAction.Default) && !string.IsNullOrWhiteSpace(lr.OutboundPorts))
                {
                    bool isBlk = lr.OutboundAction == LanRuleAction.Block;
                    var li = new ListViewItem(lr.OutboundPorts) { Tag = ("LAN_RULE", lr.Id) };
                    ItemDirectionMask[li] = Utils.DirMaskOut;
                    if (!lr.Enabled) li.BackColor = DisabledBgColor;
                    else if (isBlk) li.BackColor = BlockedBgColor;
                    li.SubItems.Add(lr.FormatProtocol());
                    li.SubItems.Add(Utils.FormatDirectionBadge(RuleDirection.Out));
                    li.SubItems.Add(lr.Address);
                    li.SubItems.Add(Utils.T("LAN / Port Rule", "Quy tắc LAN / Cổng"));
                    li.SubItems.Add(!lr.Enabled ? Utils.T("Disabled", "Đang tắt") : (isBlk ? Utils.T("Blocked", "Đang chặn") : Utils.T("Whitelist", "Cho phép")));
                    RawPortItems.Add(li);
                }
            }

            PopulateFilteredListView(listPorts, RawPortItems);
        }

        private void AddDirectionalPortRule(LanRuleAction action, RuleDirection dir)
        {
            if (!Controller.EnsureUnlockedServer())
                return;

            string dirTitle = Utils.FormatDirectionBadge(dir);
            string actTitle = action == LanRuleAction.Block ? Utils.T("Block Port", "Chặn Port") : Utils.T("Allow Port", "Mở Port");
            string? input = PromptText(
                $"{actTitle} ({dirTitle}) - TinyWall",
                Utils.T($"Enter port(s) or range for {dirTitle} (e.g. 8080 or 3389,15973):", $"Nhập số cổng / dải cổng áp dụng {dirTitle} (vd: 8080 hoặc 3389,15973):"),
                string.Empty);
            if (string.IsNullOrWhiteSpace(input))
                return;

            if (!LanIpRule.TryNormalizePorts(input!, out string norm) || string.IsNullOrEmpty(norm))
            {
                MessageBox.Show(this, Utils.T("Invalid port format.", "Định dạng cổng không hợp lệ."), Resources.Messages.TinyWall, MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }

            var rule = new LanIpRule("*")
            {
                Enabled = true,
                Protocol = Protocol.TcpUdp,
                InboundAction = (dir == RuleDirection.In || dir == RuleDirection.InOut) ? action : LanRuleAction.Default,
                InboundPorts = (dir == RuleDirection.In || dir == RuleDirection.InOut) ? norm : string.Empty,
                OutboundAction = (dir == RuleDirection.Out || dir == RuleDirection.InOut) ? action : LanRuleAction.Default,
                OutboundPorts = (dir == RuleDirection.Out || dir == RuleDirection.InOut) ? norm : string.Empty,
                Note = $"{actTitle} ({dirTitle})"
            };

            var confCopy = Utils.DeepClone(ActiveConfig.Service);
            confCopy.ActiveProfile.LanRules.Add(rule);
            Controller.ApplyFirewallSettings(confCopy);
            ReloadAll();
        }

        private void AddCustomBlockedPort()
        {
            if (!Controller.EnsureUnlockedServer())
                return;

            string? input = PromptText(
                Utils.T("Block Ports (In & Out) - TinyWall", "Chặn Port (Vào & Ra) - TinyWall"),
                Utils.T("Enter ports or ranges (e.g. 4444 or 6660-6669,8080):", "Nhập số cổng hoặc dải cổng cần chặn Vào & Ra (vd: 4444 hoặc 6660-6669,8080):"),
                string.Empty);
            if (string.IsNullOrWhiteSpace(input))
                return;

            if (!LanIpRule.TryNormalizePorts(input!, out string norm) || string.IsNullOrEmpty(norm))
            {
                MessageBox.Show(this, Utils.T("Invalid port format.", "Định dạng cổng không hợp lệ."), Resources.Messages.TinyWall, MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }

            var confCopy = Utils.DeepClone(ActiveConfig.Service);
            var existing = new List<string>(confCopy.Blocklists.CustomBlockedPorts.Split(new[] { ',' }, StringSplitOptions.RemoveEmptyEntries));
            foreach (string t in norm.Split(new[] { ',' }, StringSplitOptions.RemoveEmptyEntries))
            {
                if (!existing.Contains(t, StringComparer.OrdinalIgnoreCase))
                    existing.Add(t);
            }
            confCopy.Blocklists.EnableBlocklists = true;
            confCopy.Blocklists.CustomBlockedPorts = string.Join(",", existing);
            Controller.ApplyFirewallSettings(confCopy);
            ReloadAll();
        }

        private void AllowCustomPortRule()
        {
            if (!Controller.EnsureUnlockedServer())
                return;

            var rule = new LanIpRule(RuleDef.LOCALSUBNET_ID)
            {
                Enabled = true,
                Protocol = Protocol.TcpUdp,
                InboundAction = LanRuleAction.Allow
            };
            using var dlg = new LanRuleForm(rule);
            if (dlg.ShowDialog(this) != DialogResult.OK)
                return;

            var confCopy = Utils.DeepClone(ActiveConfig.Service);
            confCopy.ActiveProfile.LanRules.Add(dlg.Rule);
            Controller.ApplyFirewallSettings(confCopy);
            ReloadAll();
        }

        private void ToggleMalwarePorts()
        {
            if (!Controller.EnsureUnlockedServer())
                return;

            var confCopy = Utils.DeepClone(ActiveConfig.Service);
            confCopy.Blocklists.EnableBlocklists = true;
            confCopy.Blocklists.EnablePortBlocklist = !confCopy.Blocklists.EnablePortBlocklist;
            Controller.ApplyFirewallSettings(confCopy);
            ReloadAll();
        }

        private void RemoveSelectedPortRules()
        {
            if (listPorts.SelectedItems.Count == 0 || !Controller.EnsureUnlockedServer())
                return;

            var confCopy = Utils.DeepClone(ActiveConfig.Service);
            var portsToRemove = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            foreach (ListViewItem li in listPorts.SelectedItems)
            {
                if (li.Tag is ValueTuple<string, string> sTag)
                {
                    if (sTag.Item1 == "CUSTOM_PORT")
                        portsToRemove.Add(sTag.Item2);
                    else if (sTag.Item1 == "MALWARE_PORTS")
                        confCopy.Blocklists.EnablePortBlocklist = false;
                }
                else if (li.Tag is ValueTuple<string, Guid> gTag)
                {
                    if (gTag.Item1 == "APP_RULE")
                        confCopy.ActiveProfile.AppExceptions.RemoveAll(a => a.Id == gTag.Item2);
                    else if (gTag.Item1 == "LAN_RULE")
                        confCopy.ActiveProfile.LanRules.RemoveAll(r => r.Id == gTag.Item2);
                }
            }

            if (portsToRemove.Count > 0)
            {
                var kept = confCopy.Blocklists.CustomBlockedPorts
                    .Split(new[] { ',' }, StringSplitOptions.RemoveEmptyEntries)
                    .Where(t => !portsToRemove.Contains(t.Trim()));
                confCopy.Blocklists.CustomBlockedPorts = string.Join(",", kept);
            }

            Controller.ApplyFirewallSettings(confCopy);
            ReloadAll();
        }

        private void ToggleSelectedPortRules()
        {
            if (listPorts.SelectedItems.Count == 0 || !Controller.EnsureUnlockedServer())
                return;

            var confCopy = Utils.DeepClone(ActiveConfig.Service);
            var toggledLan = new HashSet<Guid>();
            var toggledApp = new HashSet<Guid>();
            bool toggledCustomBlocklist = false;

            foreach (ListViewItem li in listPorts.SelectedItems)
            {
                if (li.Tag is ValueTuple<string, string> sTag)
                {
                    if (sTag.Item1 == "MALWARE_PORTS")
                        confCopy.Blocklists.EnablePortBlocklist = !confCopy.Blocklists.EnablePortBlocklist;
                    else if (sTag.Item1 == "CUSTOM_PORT" && !toggledCustomBlocklist)
                    {
                        confCopy.Blocklists.EnableBlocklists = !confCopy.Blocklists.EnableBlocklists;
                        toggledCustomBlocklist = true;
                    }
                }
                else if (li.Tag is ValueTuple<string, Guid> gTag)
                {
                    if (gTag.Item1 == "LAN_RULE" && toggledLan.Add(gTag.Item2))
                    {
                        var lr = confCopy.ActiveProfile.LanRules.FirstOrDefault(r => r.Id == gTag.Item2);
                        if (lr != null) lr.Enabled = !lr.Enabled;
                    }
                    else if (gTag.Item1 == "APP_RULE" && toggledApp.Add(gTag.Item2))
                    {
                        var ex = confCopy.ActiveProfile.AppExceptions.FirstOrDefault(a => a.Id == gTag.Item2);
                        if (ex != null) ex.Disabled = !ex.Disabled;
                    }
                }
            }

            Controller.ApplyFirewallSettings(confCopy);
            ReloadAll();
        }

        private void EditSelectedPortRule()
        {
            if (listPorts.SelectedItems.Count != 1 || !Controller.EnsureUnlockedServer())
                return;

            object? tag = listPorts.SelectedItems[0].Tag;
            if (tag is ValueTuple<string, string> sTag && sTag.Item1 == "MALWARE_PORTS")
            {
                ToggleMalwarePorts();
                return;
            }

            if (tag is ValueTuple<string, Guid> gTag)
            {
                if (gTag.Item1 == "LAN_RULE")
                {
                    var rule = ActiveConfig.Service.ActiveProfile.LanRules.FirstOrDefault(r => r.Id == gTag.Item2);
                    if (rule == null)
                        return;

                    using var dlg = new LanRuleForm(Utils.DeepClone(rule));
                    if (dlg.ShowDialog(this) == DialogResult.OK)
                    {
                        var confCopy = Utils.DeepClone(ActiveConfig.Service);
                        int idx = confCopy.ActiveProfile.LanRules.FindIndex(r => r.Id == rule.Id);
                        if (idx >= 0)
                            confCopy.ActiveProfile.LanRules[idx] = dlg.Rule;
                        Controller.ApplyFirewallSettings(confCopy);
                        ReloadAll();
                    }
                }
                else if (gTag.Item1 == "APP_RULE")
                {
                    var ex = ActiveConfig.Service.ActiveProfile.AppExceptions.FirstOrDefault(a => a.Id == gTag.Item2);
                    if (ex == null)
                        return;

                    if (ex.Policy is RuleListPolicy)
                    {
                        using var rf = new RuleListEditorForm(Utils.DeepClone(ex), true);
                        if (rf.ShowDialog(this) == DialogResult.OK)
                        {
                            var confCopy = Utils.DeepClone(ActiveConfig.Service);
                            confCopy.ActiveProfile.AppExceptions.RemoveAll(a => a.Id == ex.Id);
                            confCopy.ActiveProfile.AddExceptions(new[] { rf.EditedException });
                            Controller.ApplyFirewallSettings(confCopy);
                            ReloadAll();
                        }
                    }
                    else
                    {
                        using var f = new ApplicationExceptionForm(Utils.DeepClone(ex), true);
                        if (f.ShowDialog(this) == DialogResult.OK)
                        {
                            var confCopy = Utils.DeepClone(ActiveConfig.Service);
                            confCopy.ActiveProfile.AppExceptions.RemoveAll(a => a.Id == ex.Id);
                            confCopy.ActiveProfile.AddExceptions(f.ExceptionSettings);
                            Controller.ApplyFirewallSettings(confCopy);
                            ReloadAll();
                        }
                    }
                }
            }
        }

        private void ToggleSelectedIpRules()
        {
            if (listIps.SelectedItems.Count == 0 || !Controller.EnsureUnlockedServer())
                return;

            var confCopy = Utils.DeepClone(ActiveConfig.Service);
            var toggledLan = new HashSet<Guid>();
            var toggledApp = new HashSet<Guid>();
            bool toggledCustomBlocklist = false;

            foreach (ListViewItem li in listIps.SelectedItems)
            {
                if (li.Tag is ValueTuple<string, string> sTag)
                {
                    if (sTag.Item1 == "CUSTOM_IP" && !toggledCustomBlocklist)
                    {
                        confCopy.Blocklists.EnableBlocklists = !confCopy.Blocklists.EnableBlocklists;
                        toggledCustomBlocklist = true;
                    }
                    else if (sTag.Item1 == "ALLOW_LOCAL_SUBNET")
                    {
                        confCopy.ActiveProfile.AllowLocalSubnet = !confCopy.ActiveProfile.AllowLocalSubnet;
                    }
                }
                else if (li.Tag is ValueTuple<string, Guid> gTag && gTag.Item1 == "LAN_IP" && toggledLan.Add(gTag.Item2))
                {
                    var lr = confCopy.ActiveProfile.LanRules.FirstOrDefault(r => r.Id == gTag.Item2);
                    if (lr != null) lr.Enabled = !lr.Enabled;
                }
                else if (li.Tag is ValueTuple<string, Guid, int> aTag && aTag.Item1 == "APP_RULE_IP" && toggledApp.Add(aTag.Item2))
                {
                    var ex = confCopy.ActiveProfile.AppExceptions.FirstOrDefault(a => a.Id == aTag.Item2);
                    if (ex != null) ex.Disabled = !ex.Disabled;
                }
            }

            Controller.ApplyFirewallSettings(confCopy);
            ReloadAll();
        }

        private void EditSelectedIpRule()
        {
            if (listIps.SelectedItems.Count != 1 || !Controller.EnsureUnlockedServer())
                return;

            object? tag = listIps.SelectedItems[0].Tag;
            if (tag is ValueTuple<string, Guid> gTag && gTag.Item1 == "LAN_IP")
            {
                var rule = ActiveConfig.Service.ActiveProfile.LanRules.FirstOrDefault(r => r.Id == gTag.Item2);
                if (rule == null)
                    return;

                using var dlg = new LanRuleForm(Utils.DeepClone(rule));
                if (dlg.ShowDialog(this) == DialogResult.OK)
                {
                    var confCopy = Utils.DeepClone(ActiveConfig.Service);
                    int idx = confCopy.ActiveProfile.LanRules.FindIndex(r => r.Id == rule.Id);
                    if (idx >= 0)
                        confCopy.ActiveProfile.LanRules[idx] = dlg.Rule;
                    Controller.ApplyFirewallSettings(confCopy);
                    ReloadAll();
                }
            }
            else if (tag is ValueTuple<string, Guid, int> aTag && aTag.Item1 == "APP_RULE_IP")
            {
                var ex = ActiveConfig.Service.ActiveProfile.AppExceptions.FirstOrDefault(a => a.Id == aTag.Item2);
                if (ex == null)
                    return;

                using var rf = new RuleListEditorForm(Utils.DeepClone(ex), true);
                if (rf.ShowDialog(this) == DialogResult.OK)
                {
                    var confCopy = Utils.DeepClone(ActiveConfig.Service);
                    confCopy.ActiveProfile.AppExceptions.RemoveAll(a => a.Id == ex.Id);
                    confCopy.ActiveProfile.AddExceptions(new[] { rf.EditedException });
                    Controller.ApplyFirewallSettings(confCopy);
                    ReloadAll();
                }
            }
        }

        // =====================================================
        // Tab 3: IP / CIDR (Blocked + Allowed/Whitelist)
        // =====================================================
        private void LoadIpsTab()
        {
            RawIpItems.Clear();

            var bl = ActiveConfig.Service.Blocklists;
            bool blActive = bl.EnableBlocklists;
            if (!string.IsNullOrWhiteSpace(bl.CustomBlockedIps))
            {
                foreach (string token in bl.CustomBlockedIps.Split(new[] { ',' }, StringSplitOptions.RemoveEmptyEntries))
                {
                    string ip = token.Trim();
                    if (ip.Length == 0) continue;
                    var li = new ListViewItem(ip) { Tag = ("CUSTOM_IP", ip) };
                    ItemDirectionMask[li] = Utils.DirMaskInOut;
                    li.BackColor = blActive ? BlockedBgColor : DisabledBgColor;
                    li.SubItems.Add(Utils.T("✖ Block", "✖ Chặn"));
                    li.SubItems.Add(Utils.T("✖ Block", "✖ Chặn"));
                    li.SubItems.Add(Utils.T("Any (All ports)", "Mọi giao thức & cổng"));
                    li.SubItems.Add(Utils.T("Custom Blocklist", "Blocklist tùy chỉnh"));
                    li.SubItems.Add(blActive ? Utils.T("Blocked", "Đang chặn") : Utils.T("Disabled", "Đang tắt"));
                    li.SubItems.Add(string.Empty);
                    RawIpItems.Add(li);
                }
            }

            if (ActiveConfig.Service.ActiveProfile.AllowLocalSubnet)
            {
                var liLanAll = new ListViewItem(RuleDef.LOCALSUBNET_ID) { Tag = ("ALLOW_LOCAL_SUBNET", string.Empty) };
                ItemDirectionMask[liLanAll] = Utils.DirMaskInOut;
                liLanAll.SubItems.Add(Utils.T("✔ Allow", "✔ Mở"));
                liLanAll.SubItems.Add(Utils.T("✔ Allow", "✔ Mở"));
                liLanAll.SubItems.Add(Utils.T("Any (All ports)", "Mọi giao thức & cổng"));
                liLanAll.SubItems.Add(Utils.T("Global LAN Setting", "Mở khóa mạng LAN"));
                liLanAll.SubItems.Add(Utils.T("Whitelist", "Đang mở"));
                liLanAll.SubItems.Add(string.Empty);
                RawIpItems.Add(liLanAll);
            }

            string FormatLanCol(LanRuleAction act) => act switch
            {
                LanRuleAction.Block => Utils.T("✖ Block", "✖ Chặn"),
                LanRuleAction.Allow => Utils.T("✔ Allow", "✔ Cho phép"),
                _ => Utils.T("— Default", "— Mặc định")
            };

            foreach (var lr in ActiveConfig.Service.ActiveProfile.LanRules)
            {
                bool hasBlock = (lr.InboundAction == LanRuleAction.Block) || (lr.OutboundAction == LanRuleAction.Block);
                bool hasAllow = (lr.InboundAction == LanRuleAction.Allow) || (lr.OutboundAction == LanRuleAction.Allow);

                var li = new ListViewItem(lr.Address) { Tag = ("LAN_IP", lr.Id) };
                int mask = ((lr.InboundAction != LanRuleAction.Default) ? Utils.DirMaskIn : 0) | ((lr.OutboundAction != LanRuleAction.Default) ? Utils.DirMaskOut : 0);
                ItemDirectionMask[li] = (mask == 0) ? Utils.DirMaskInOut : mask;
                if (!lr.Enabled)
                    li.BackColor = DisabledBgColor;
                else if (hasBlock)
                    li.BackColor = BlockedBgColor;

                li.SubItems.Add(FormatLanCol(lr.InboundAction));
                li.SubItems.Add(FormatLanCol(lr.OutboundAction));
                li.SubItems.Add($"{lr.FormatProtocol()} ({lr.FormatPortsSummary()})");
                li.SubItems.Add(Utils.T("LAN / IP Rule", "Quy tắc IP / LAN"));
                li.SubItems.Add(!lr.Enabled
                    ? Utils.T("Disabled", "Đang tắt")
                    : (hasBlock && hasAllow
                        ? Utils.T("Mixed", "Chặn & Mở")
                        : (hasBlock ? Utils.T("Blocked", "Đang chặn") : Utils.T("Whitelist", "Cho phép"))));
                li.SubItems.Add(lr.Note);
                RawIpItems.Add(li);
            }

            // Per-app RuleList rules containing RemoteAddresses (e.g. App+IP, App+IP+Port)
            foreach (var ex in ActiveConfig.Service.ActiveProfile.AppExceptions)
            {
                if (ex.Policy is not RuleListPolicy rp)
                    continue;

                for (int rIdx = 0; rIdx < rp.Rules.Count; ++rIdx)
                {
                    var r = rp.Rules[rIdx];
                    if (string.IsNullOrWhiteSpace(r.RemoteAddresses))
                        continue;

                    bool isBlk = r.Action == RuleAction.Block;
                    string badge = isBlk ? Utils.T("✖ Block", "✖ Chặn") : Utils.T("✔ Allow", "✔ Cho phép");
                    string inCol = (r.Direction == RuleDirection.In || r.Direction == RuleDirection.InOut) ? badge : "—";
                    string outCol = (r.Direction == RuleDirection.Out || r.Direction == RuleDirection.InOut) ? badge : "—";
                    string portTxt = !string.IsNullOrEmpty(r.LocalPorts) ? r.LocalPorts! : (!string.IsNullOrEmpty(r.RemotePorts) ? r.RemotePorts! : "All");

                    var li = new ListViewItem(r.RemoteAddresses!) { Tag = ("APP_RULE_IP", ex.Id, rIdx) };
                    ItemDirectionMask[li] = r.Direction == RuleDirection.In ? Utils.DirMaskIn : (r.Direction == RuleDirection.Out ? Utils.DirMaskOut : Utils.DirMaskInOut);
                    if (ex.Disabled)
                        li.BackColor = DisabledBgColor;
                    else if (isBlk)
                        li.BackColor = BlockedBgColor;

                    li.SubItems.Add(inCol);
                    li.SubItems.Add(outCol);
                    li.SubItems.Add($"{r.Protocol} ({portTxt})");
                    li.SubItems.Add(Utils.T("App Exception", "Ngoại lệ App"));
                    li.SubItems.Add(ex.Disabled
                        ? Utils.T("Disabled", "Đang tắt")
                        : (isBlk ? Utils.T("Blocked", "Đang chặn") : Utils.T("Whitelist", "Cho phép")));
                    li.SubItems.Add(ex.Subject.ToString());
                    RawIpItems.Add(li);
                }
            }

            PopulateFilteredListView(listIps, RawIpItems);
        }

        private void AddDirectionalIpRule(LanRuleAction action, RuleDirection dir)
        {
            if (!Controller.EnsureUnlockedServer())
                return;

            string dirTitle = Utils.FormatDirectionBadge(dir);
            string actTitle = action == LanRuleAction.Block ? Utils.T("Block IP", "Chặn IP") : Utils.T("Allow IP", "Cho phép IP");
            string? input = PromptText(
                $"{actTitle} ({dirTitle}) - TinyWall",
                Utils.T($"Enter IP / CIDR for {dirTitle} (e.g. 203.0.113.5 or 198.51.100.0/24):", $"Nhập địa chỉ IP hoặc CIDR áp dụng {dirTitle} (vd: 203.0.113.5):"),
                string.Empty);
            if (string.IsNullOrWhiteSpace(input))
                return;

            if (!LanIpRule.TryNormalizeAddress(input!, out string norm) || string.IsNullOrEmpty(norm))
            {
                MessageBox.Show(this, Utils.T("Invalid IP or CIDR format.", "Định dạng IP hoặc CIDR không hợp lệ."), Resources.Messages.TinyWall, MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }

            var rule = new LanIpRule(norm)
            {
                Enabled = true,
                Protocol = Protocol.Any,
                InboundAction = (dir == RuleDirection.In || dir == RuleDirection.InOut) ? action : LanRuleAction.Default,
                OutboundAction = (dir == RuleDirection.Out || dir == RuleDirection.InOut) ? action : LanRuleAction.Default,
                Note = $"{actTitle} ({dirTitle})"
            };

            var confCopy = Utils.DeepClone(ActiveConfig.Service);
            confCopy.ActiveProfile.LanRules.Add(rule);
            Controller.ApplyFirewallSettings(confCopy);
            ReloadAll();
        }

        private void ApplyDirectionToSelectedIps(LanRuleAction action, RuleDirection dir)
        {
            if (listIps.SelectedItems.Count == 0 || !Controller.EnsureUnlockedServer())
                return;

            var confCopy = Utils.DeepClone(ActiveConfig.Service);
            bool changed = false;

            foreach (ListViewItem li in listIps.SelectedItems)
            {
                if (li.Tag is ValueTuple<string, Guid> gTag && gTag.Item1 == "LAN_IP")
                {
                    var lr = confCopy.ActiveProfile.LanRules.FirstOrDefault(r => r.Id == gTag.Item2);
                    if (lr != null)
                    {
                        lr.Enabled = true;
                        if (dir == RuleDirection.In || dir == RuleDirection.InOut) lr.InboundAction = action;
                        if (dir == RuleDirection.Out || dir == RuleDirection.InOut) lr.OutboundAction = action;
                        changed = true;
                    }
                }
                else
                {
                    string addr = li.Text.Trim();
                    if (LanIpRule.TryNormalizeAddress(addr, out string norm) && !string.IsNullOrEmpty(norm))
                    {
                        confCopy.ActiveProfile.LanRules.Add(new LanIpRule(norm)
                        {
                            Enabled = true,
                            Protocol = Protocol.Any,
                            InboundAction = (dir == RuleDirection.In || dir == RuleDirection.InOut) ? action : LanRuleAction.Default,
                            OutboundAction = (dir == RuleDirection.Out || dir == RuleDirection.InOut) ? action : LanRuleAction.Default,
                            Note = $"{action} ({Utils.FormatDirectionBadge(dir)})"
                        });
                        changed = true;
                    }
                }
            }

            if (changed)
            {
                Controller.ApplyFirewallSettings(confCopy);
                ReloadAll();
            }
        }

        private void AddCustomBlockedIp()
        {
            if (!Controller.EnsureUnlockedServer())
                return;

            string? input = PromptText(
                Utils.T("Block IP / CIDR (In & Out) - TinyWall", "Chặn IP / CIDR (Vào & Ra) - TinyWall"),
                Utils.T("Enter IP address or CIDR subnet (e.g. 203.0.113.5 or 198.51.100.0/24):", "Nhập địa chỉ IP hoặc dải CIDR cần chặn Vào & Ra (vd: 203.0.113.5 hoặc 198.51.100.0/24):"),
                string.Empty);
            if (string.IsNullOrWhiteSpace(input))
                return;

            if (!LanIpRule.TryNormalizeAddress(input!, out string norm) || string.IsNullOrEmpty(norm))
            {
                MessageBox.Show(this, Utils.T("Invalid IP or CIDR format.", "Định dạng IP hoặc CIDR không hợp lệ."), Resources.Messages.TinyWall, MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }

            var confCopy = Utils.DeepClone(ActiveConfig.Service);
            var existing = new List<string>(confCopy.Blocklists.CustomBlockedIps.Split(new[] { ',' }, StringSplitOptions.RemoveEmptyEntries));
            foreach (string t in norm.Split(new[] { ',' }, StringSplitOptions.RemoveEmptyEntries))
            {
                if (!existing.Contains(t, StringComparer.OrdinalIgnoreCase))
                    existing.Add(t);
            }
            confCopy.Blocklists.EnableBlocklists = true;
            confCopy.Blocklists.CustomBlockedIps = string.Join(",", existing);
            Controller.ApplyFirewallSettings(confCopy);
            ReloadAll();
        }

        private void AddLanIpRule(LanRuleAction defaultAction)
        {
            if (!Controller.EnsureUnlockedServer())
                return;

            var rule = new LanIpRule { InboundAction = defaultAction, OutboundAction = defaultAction };
            using var dlg = new LanRuleForm(rule);
            if (dlg.ShowDialog(this) != DialogResult.OK)
                return;

            var confCopy = Utils.DeepClone(ActiveConfig.Service);
            confCopy.ActiveProfile.LanRules.Add(dlg.Rule);
            Controller.ApplyFirewallSettings(confCopy);
            ReloadAll();
        }

        private void RemoveSelectedIpRules()
        {
            if (listIps.SelectedItems.Count == 0 || !Controller.EnsureUnlockedServer())
                return;

            var confCopy = Utils.DeepClone(ActiveConfig.Service);
            var ipsToRemove = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var appRuleRemovals = new Dictionary<Guid, List<int>>();

            foreach (ListViewItem li in listIps.SelectedItems)
            {
                if (li.Tag is ValueTuple<string, string> sTag)
                {
                    if (sTag.Item1 == "CUSTOM_IP")
                        ipsToRemove.Add(sTag.Item2);
                    else if (sTag.Item1 == "ALLOW_LOCAL_SUBNET")
                        confCopy.ActiveProfile.AllowLocalSubnet = false;
                }
                else if (li.Tag is ValueTuple<string, Guid> gTag && gTag.Item1 == "LAN_IP")
                {
                    confCopy.ActiveProfile.LanRules.RemoveAll(r => r.Id == gTag.Item2);
                }
                else if (li.Tag is ValueTuple<string, Guid, int> aTag && aTag.Item1 == "APP_RULE_IP")
                {
                    if (!appRuleRemovals.TryGetValue(aTag.Item2, out var listIdx))
                    {
                        listIdx = new List<int>();
                        appRuleRemovals[aTag.Item2] = listIdx;
                    }
                    listIdx.Add(aTag.Item3);
                }
            }

            foreach (var kv in appRuleRemovals)
            {
                var ex = confCopy.ActiveProfile.AppExceptions.FirstOrDefault(a => a.Id == kv.Key);
                if (ex?.Policy is RuleListPolicy rp)
                {
                    foreach (int idx in kv.Value.OrderByDescending(i => i))
                    {
                        if ((idx >= 0) && (idx < rp.Rules.Count))
                            rp.Rules.RemoveAt(idx);
                    }
                    if (rp.Rules.Count == 0)
                        confCopy.ActiveProfile.AppExceptions.RemoveAll(a => a.Id == kv.Key);
                }
            }

            if (ipsToRemove.Count > 0)
            {
                var kept = confCopy.Blocklists.CustomBlockedIps
                    .Split(new[] { ',' }, StringSplitOptions.RemoveEmptyEntries)
                    .Where(t => !ipsToRemove.Contains(t.Trim()));
                confCopy.Blocklists.CustomBlockedIps = string.Join(",", kept);
            }

            Controller.ApplyFirewallSettings(confCopy);
            ReloadAll();
        }

        // =====================================================
        // Tab 4: Domains
        // =====================================================
        private void LoadDomainsTab()
        {
            HostsLoaded = GlobalInstances.Controller.TryGetCustomHosts(out string hostsContent, out _);
            HostsRawText = HostsLoaded ? hostsContent : string.Empty;

            AllDomainEntries = new List<(int, string, string)>();
            if (HostsLoaded && !string.IsNullOrEmpty(HostsRawText))
            {
                using var sr = new StringReader(HostsRawText);
                string? line;
                int lineIdx = 0;
                while ((line = sr.ReadLine()) != null)
                {
                    string t = line.Trim();
                    if ((t.Length > 0) && !t.StartsWith("#", StringComparison.Ordinal))
                    {
                        string[] tokens = t.Split(new[] { ' ', '\t' }, StringSplitOptions.RemoveEmptyEntries);
                        if (tokens.Length >= 2)
                            AllDomainEntries.Add((lineIdx, tokens[0], tokens[1]));
                        else if (tokens.Length == 1)
                            AllDomainEntries.Add((lineIdx, "0.0.0.0", tokens[0]));
                    }
                    lineIdx++;
                }
            }

            FilterDomains();
        }

        private void ListDomains_ColumnClick(object? sender, ColumnClickEventArgs e)
        {
            if (DomainSortColumn == e.Column)
                DomainSortAscending = !DomainSortAscending;
            else
            {
                DomainSortColumn = e.Column;
                DomainSortAscending = true;
            }

            FilterDomains();
            UpdateSortHeaderIndicator(listDomains, DomainSortColumn, DomainSortAscending);
        }

        private void FilterDomains()
        {
            string q = txtSearch.Text.Trim();
            int statusMode = cmbStatusFilter.SelectedIndex;
            int dirMode = cmbDirectionFilter.SelectedIndex;
            bool active = ActiveConfig.Service.Blocklists.EnableBlocklists && ActiveConfig.Service.Blocklists.EnableHostsBlocklist;

            listDomains.BeginUpdate();
            try
            {
                listDomains.SelectedIndices.Clear();

                if ((dirMode == 1) || (dirMode == 3) || (statusMode == 2) || (statusMode == 1 && !active) || (statusMode == 3 && active))
                {
                    FilteredDomainEntries = new List<(int LineIndex, string TargetIp, string Domain)>();
                }
                else if (q.Length == 0)
                {
                    FilteredDomainEntries = new List<(int LineIndex, string TargetIp, string Domain)>(AllDomainEntries);
                }
                else
                {
                    var res = new List<(int, string, string)>();
                    foreach (var item in AllDomainEntries)
                    {
                        if ((item.Domain.IndexOf(q, StringComparison.OrdinalIgnoreCase) >= 0)
                            || (item.TargetIp.IndexOf(q, StringComparison.OrdinalIgnoreCase) >= 0))
                        {
                            res.Add(item);
                        }
                    }
                    FilteredDomainEntries = res;
                }

                if (DomainSortColumn >= 0)
                {
                    FilteredDomainEntries.Sort((a, b) =>
                    {
                        int cmp = DomainSortColumn switch
                        {
                            0 => string.Compare(a.Domain, b.Domain, StringComparison.OrdinalIgnoreCase),
                            1 => CompareIpOrText(a.TargetIp, b.TargetIp),
                            _ => a.LineIndex.CompareTo(b.LineIndex)
                        };
                        if (cmp == 0)
                            cmp = string.Compare(a.Domain, b.Domain, StringComparison.OrdinalIgnoreCase);
                        return DomainSortAscending ? cmp : -cmp;
                    });
                }

                listDomains.VirtualListSize = FilteredDomainEntries.Count;
            }
            finally
            {
                listDomains.EndUpdate();
            }
            listDomains.Invalidate();

            lblDomainStats.Text = Utils.T(
                $"{(active ? "Active" : "Disabled")}   |   Total: {AllDomainEntries.Count:N0}   |   Showing: {FilteredDomainEntries.Count:N0}",
                $"{(active ? "Đang bật" : "Đang tắt")}   |   Tổng: {AllDomainEntries.Count:N0}   |   Đang hiện: {FilteredDomainEntries.Count:N0}");
        }

        private void ListDomains_RetrieveVirtualItem(object? sender, RetrieveVirtualItemEventArgs e)
        {
            if ((e.ItemIndex < 0) || (e.ItemIndex >= FilteredDomainEntries.Count))
            {
                e.Item = new ListViewItem(string.Empty);
                return;
            }
            var entry = FilteredDomainEntries[e.ItemIndex];
            bool active = ActiveConfig.Service.Blocklists.EnableBlocklists && ActiveConfig.Service.Blocklists.EnableHostsBlocklist;
            var li = new ListViewItem(entry.Domain);
            li.BackColor = active ? BlockedBgColor : DisabledBgColor;
            li.SubItems.Add(entry.TargetIp);
            li.SubItems.Add(Utils.T("Outbound DNS (Hosts)", "Chiều Ra (Phân giải DNS)"));
            li.SubItems.Add(active ? Utils.T("Blocked", "Đang chặn") : Utils.T("Disabled", "Đang tắt"));
            e.Item = li;
        }

        private void AddBlockedDomain()
        {
            if (!Controller.EnsureUnlockedServer())
                return;

            string? input = PromptText(
                Utils.T("Block Domain (Outbound DNS) - TinyWall", "Chặn tên miền (Chiều Ra) - TinyWall"),
                Utils.T("Enter domain name (e.g. ads.example.com):", "Nhập tên miền cần chặn (vd: ads.example.com):"),
                string.Empty);
            if (string.IsNullOrWhiteSpace(input))
                return;

            string host = input!.Trim();
            if (Uri.TryCreate(host, UriKind.Absolute, out Uri? uri) && !string.IsNullOrEmpty(uri.Host))
                host = uri.Host;

            string newHosts = $"0.0.0.0 {host}\n{HostsRawText}";
            var confCopy = Utils.DeepClone(ActiveConfig.Service);
            confCopy.Blocklists.EnableBlocklists = true;
            confCopy.Blocklists.EnableHostsBlocklist = true;
            confCopy.Blocklists.UserEditedHosts = true;
            Controller.ApplyFirewallSettings(confCopy, false);
            GlobalInstances.Controller.SetCustomHosts(newHosts);
            ReloadAll();
        }

        private void RemoveSelectedDomains()
        {
            if (listDomains.SelectedIndices.Count == 0 || !Controller.EnsureUnlockedServer())
                return;

            var lineSet = new HashSet<int>();
            foreach (int idx in listDomains.SelectedIndices)
            {
                if ((idx >= 0) && (idx < FilteredDomainEntries.Count))
                    lineSet.Add(FilteredDomainEntries[idx].LineIndex);
            }
            if (lineSet.Count == 0)
                return;

            var kept = new List<string>();
            using (var sr = new StringReader(HostsRawText))
            {
                string? line;
                int lineIdx = 0;
                while ((line = sr.ReadLine()) != null)
                {
                    if (!lineSet.Contains(lineIdx))
                        kept.Add(line);
                    lineIdx++;
                }
            }

            MessageType resp = GlobalInstances.Controller.SetCustomHosts(string.Join("\n", kept));
            if (resp != MessageType.SET_CUSTOM_HOSTS)
            {
                MessageBox.Show(this, Utils.T("Could not update hosts blocklist.", "Không thể cập nhật danh sách chặn tên miền."), Resources.Messages.TinyWall, MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }
            ReloadAll();
        }

        private void ToggleHostsBlocklist()
        {
            if (!Controller.EnsureUnlockedServer())
                return;

            var confCopy = Utils.DeepClone(ActiveConfig.Service);
            confCopy.Blocklists.EnableBlocklists = true;
            confCopy.Blocklists.EnableHostsBlocklist = !confCopy.Blocklists.EnableHostsBlocklist;
            Controller.ApplyFirewallSettings(confCopy);
            ReloadAll();
        }

        // =====================================================
        // Tab 5: Network Interfaces
        // =====================================================
        private void LoadInterfacesTab()
        {
            RawInterfaceItems.Clear();

            var blockedSet = new HashSet<string>(ActiveConfig.Service.ActiveProfile.BlockedInterfaces, StringComparer.OrdinalIgnoreCase);
            bool wsl2Allowed = ActiveConfig.Service.ActiveProfile.HasSpecialException("WSL_2");
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            try
            {
                foreach (var ni in NetworkInterface.GetAllNetworkInterfaces())
                {
                    if (ni.NetworkInterfaceType == NetworkInterfaceType.Loopback)
                        continue;

                    string alias = ni.Name;
                    seen.Add(alias);
                    bool isWsl = string.Equals(alias, "vEthernet (WSL)", StringComparison.OrdinalIgnoreCase);
                    bool isBlocked = blockedSet.Contains(alias) || (isWsl && !wsl2Allowed);

                    var li = new ListViewItem(alias) { Tag = alias };
                    if (isBlocked) li.BackColor = BlockedBgColor;
                    li.SubItems.Add(ni.Description);
                    li.SubItems.Add(ni.NetworkInterfaceType.ToString());
                    li.SubItems.Add(ni.OperationalStatus.ToString());
                    li.SubItems.Add(isBlocked ? Utils.T("Blocked (In & Out)", "Đang chặn (Vào & Ra)") : Utils.T("Whitelist / Allowed", "Cho phép / Bình thường"));
                    RawInterfaceItems.Add(li);
                }
            }
            catch { }

            foreach (string extra in blockedSet)
            {
                if (seen.Contains(extra))
                    continue;
                var li = new ListViewItem(extra) { Tag = extra, BackColor = BlockedBgColor };
                li.SubItems.Add(Utils.T("(Currently disconnected / not present)", "(Hiện không kết nối)"));
                li.SubItems.Add("-");
                li.SubItems.Add("-");
                li.SubItems.Add(Utils.T("Blocked (In & Out)", "Đang chặn (Vào & Ra)"));
                RawInterfaceItems.Add(li);
            }

            PopulateFilteredListView(listInterfaces, RawInterfaceItems);
        }

        private void SetSelectedInterfaceBlocked(bool block)
        {
            if (listInterfaces.SelectedItems.Count == 0 || !Controller.EnsureUnlockedServer())
                return;

            var confCopy = Utils.DeepClone(ActiveConfig.Service);
            foreach (ListViewItem li in listInterfaces.SelectedItems)
            {
                if (li.Tag is not string alias || string.IsNullOrWhiteSpace(alias))
                    continue;

                bool isWsl = string.Equals(alias, "vEthernet (WSL)", StringComparison.OrdinalIgnoreCase);
                if (block)
                {
                    if (!confCopy.ActiveProfile.BlockedInterfaces.Any(s => string.Equals(s, alias, StringComparison.OrdinalIgnoreCase)))
                        confCopy.ActiveProfile.BlockedInterfaces.Add(alias);
                    if (isWsl)
                        confCopy.ActiveProfile.SpecialExceptions.RemoveAll(s => string.Equals(s, "WSL_2", StringComparison.OrdinalIgnoreCase));
                }
                else
                {
                    confCopy.ActiveProfile.BlockedInterfaces.RemoveAll(s => string.Equals(s, alias, StringComparison.OrdinalIgnoreCase));
                    if (isWsl && !confCopy.ActiveProfile.HasSpecialException("WSL_2"))
                        confCopy.ActiveProfile.SpecialExceptions.Add("WSL_2");
                }
            }

            Controller.ApplyFirewallSettings(confCopy);
            ReloadAll();
        }

        private void ToggleSelectedInterfaces()
        {
            if (listInterfaces.SelectedItems.Count == 0 || !Controller.EnsureUnlockedServer())
                return;

            var blockedSet = new HashSet<string>(ActiveConfig.Service.ActiveProfile.BlockedInterfaces, StringComparer.OrdinalIgnoreCase);
            bool wsl2Allowed = ActiveConfig.Service.ActiveProfile.HasSpecialException("WSL_2");
            string? firstAlias = listInterfaces.SelectedItems[0].Tag as string;
            bool currentlyBlocked = !string.IsNullOrEmpty(firstAlias) &&
                (blockedSet.Contains(firstAlias!) || (string.Equals(firstAlias, "vEthernet (WSL)", StringComparison.OrdinalIgnoreCase) && !wsl2Allowed));
            SetSelectedInterfaceBlocked(!currentlyBlocked);
        }

        // =====================================================
        // Tab 6: Kernel Socket Flags
        // =====================================================
        private void LoadKernelTab()
        {
            RawKernelItems.Clear();

            var cfg = ActiveConfig.Service;
            bool disabledMode = (Controller.GetCurrentMode() == FirewallMode.Disabled) || (Controller.GetCurrentMode() == FirewallMode.WindowsFirewall);

            var liRaw = new ListViewItem("Raw Socket Block") { Tag = "RAW_SOCKET" };
            liRaw.BackColor = cfg.EnableRawSocketBlock ? (disabledMode ? DisabledBgColor : BlockedBgColor) : DisabledBgColor;
            liRaw.SubItems.Add("ALE_RESOURCE_ASSIGNMENT V4/V6");
            liRaw.SubItems.Add("FWP_CONDITION_FLAG_IS_RAW_ENDPOINT");
            liRaw.SubItems.Add(cfg.EnableRawSocketBlock ? Utils.T("Enabled (Blocking)", "Đang bật (Chặn)") : Utils.T("Disabled (Unblocked)", "Đang tắt (Bỏ chặn)"));
            liRaw.SubItems.Add(Utils.T("Blocks unauthorized Raw Socket creation (unless granted RawSocketPermit).", "Chặn tiến trình tạo Raw Socket trái phép (trừ ngoại lệ có RawSocketPermit)."));
            RawKernelItems.Add(liRaw);

            var liPscan = new ListViewItem("Port Scanning Protection") { Tag = "PORT_SCAN" };
            ItemDirectionMask[liPscan] = Utils.DirMaskIn;
            liPscan.BackColor = cfg.EnablePortScanProtection ? (disabledMode ? DisabledBgColor : BlockedBgColor) : DisabledBgColor;
            liPscan.SubItems.Add("INBOUND_TRANSPORT_DISCARD V4/V6");
            liPscan.SubItems.Add("!IS_LOOPBACK & !IS_IPSEC_SECURED");
            liPscan.SubItems.Add(cfg.EnablePortScanProtection ? Utils.T("Enabled (Blocking)", "Đang bật (Chặn)") : Utils.T("Disabled (Unblocked)", "Đang tắt (Bỏ chặn)"));
            liPscan.SubItems.Add(Utils.T("Silently drops inbound port scan probes via WFP callout.", "Âm thầm hủy các gói tin dò quét cổng từ bên ngoài ở tầng Transport."));
            RawKernelItems.Add(liPscan);

            bool wsl2Allowed = cfg.ActiveProfile.HasSpecialException("WSL_2");
            var liWsl = new ListViewItem("WSL2 Interface Filter") { Tag = "WSL2_FLAG" };
            if (!wsl2Allowed)
                liWsl.BackColor = disabledMode ? DisabledBgColor : BlockedBgColor;
            liWsl.SubItems.Add("ALE_AUTH_* & ICMP_ERROR V4/V6");
            liWsl.SubItems.Add("LocalInterface (\"vEthernet (WSL)\")");
            liWsl.SubItems.Add(wsl2Allowed ? Utils.T("Whitelist (WSL_2)", "Cho phép (WSL_2)") : Utils.T("Blocked (In & Out)", "Đang chặn (Vào & Ra)"));
            liWsl.SubItems.Add(Utils.T("Controls all traffic on virtual WSL2 adapter.", "Chặn hoặc cho phép toàn bộ lưu lượng qua card ảo vEthernet (WSL)."));
            RawKernelItems.Add(liWsl);

            var liDefault = new ListViewItem("Default Fallback Block") { Tag = "DEFAULT_FALLBACK" };
            if (!disabledMode) liDefault.BackColor = BlockedBgColor;
            else liDefault.BackColor = DisabledBgColor;
            liDefault.SubItems.Add("ALE_AUTH_CONNECT & RECV_ACCEPT V4/V6");
            liDefault.SubItems.Add("Weight: DefaultBlock (3,000,000)");
            liDefault.SubItems.Add(Controller.GetCurrentMode().ToString());
            liDefault.SubItems.Add(Utils.T("Catch-all block for traffic not matched by any Allow rule.", "Chặn mặc định mọi kết nối Vào & Ra không có ngoại lệ cho phép."));
            RawKernelItems.Add(liDefault);

            PopulateFilteredListView(listKernel, RawKernelItems);

            var rawPermits = new StringBuilder();
            foreach (var ex in cfg.ActiveProfile.AppExceptions)
            {
                if (ex.Policy is RuleListPolicy rp && rp.Rules.Any(r => r.RawSocketPermit))
                    rawPermits.AppendLine($"[App] {ex.Subject}");
            }
            foreach (string spName in cfg.ActiveProfile.SpecialExceptions)
            {
                try
                {
                    var app = GlobalInstances.AppDatabase.GetApplicationByName(spName);
                    if (app != null && app.Components.Any(c => c.Policy is RuleListPolicy rp && rp.Rules.Any(r => r.RawSocketPermit)))
                        rawPermits.AppendLine($"[Special Exception] {spName}");
                }
                catch { }
            }
            txtRawPermits.Text = rawPermits.Length > 0
                ? rawPermits.ToString().TrimEnd()
                : Utils.T("(No RawSocketPermit exemptions active)", "(Không có ngoại lệ RawSocketPermit nào đang bật)");
        }

        private void SetSelectedKernelFlag(bool enableBlock)
        {
            if (listKernel.SelectedItems.Count != 1 || !Controller.EnsureUnlockedServer())
                return;

            string? tag = listKernel.SelectedItems[0].Tag as string;
            if (string.IsNullOrEmpty(tag) || tag == "DEFAULT_FALLBACK")
                return;

            var confCopy = Utils.DeepClone(ActiveConfig.Service);
            if (tag == "RAW_SOCKET")
                confCopy.EnableRawSocketBlock = enableBlock;
            else if (tag == "PORT_SCAN")
                confCopy.EnablePortScanProtection = enableBlock;
            else if (tag == "WSL2_FLAG")
            {
                if (enableBlock)
                    confCopy.ActiveProfile.SpecialExceptions.RemoveAll(s => string.Equals(s, "WSL_2", StringComparison.OrdinalIgnoreCase));
                else if (!confCopy.ActiveProfile.HasSpecialException("WSL_2"))
                    confCopy.ActiveProfile.SpecialExceptions.Add("WSL_2");
            }

            Controller.ApplyFirewallSettings(confCopy);
            ReloadAll();
        }

        private void ToggleSelectedKernelFlag()
        {
            if (listKernel.SelectedItems.Count != 1 || !Controller.EnsureUnlockedServer())
                return;

            string? tag = listKernel.SelectedItems[0].Tag as string;
            var cfg = ActiveConfig.Service;
            if (tag == "RAW_SOCKET")
                SetSelectedKernelFlag(!cfg.EnableRawSocketBlock);
            else if (tag == "PORT_SCAN")
                SetSelectedKernelFlag(!cfg.EnablePortScanProtection);
            else if (tag == "WSL2_FLAG")
                SetSelectedKernelFlag(cfg.ActiveProfile.HasSpecialException("WSL_2"));
        }

        private void ExportRulesJson()
        {
            using var sfd = new SaveFileDialog
            {
                Filter = Utils.T("TinyWall Rules JSON (*.json)|*.json|All files (*.*)|*.*", "Tệp quy tắc TinyWall JSON (*.json)|*.json|Tất cả tệp (*.*)|*.*"),
                DefaultExt = "json",
                FileName = $"tinywall-rules-{DateTime.Now:yyyyMMdd-HHmmss}.json"
            };
            if (sfd.ShowDialog(this) != DialogResult.OK)
                return;

            var prof = ActiveConfig.Service.ActiveProfile;
            var bl = ActiveConfig.Service.Blocklists;
            var bundle = new RulesExportBundle
            {
                AppExceptions = prof.AppExceptions.ConvertAll(Utils.DeepClone),
                ScheduledRules = prof.ScheduledRules.ConvertAll(Utils.DeepClone),
                LanRules = prof.LanRules.ConvertAll(Utils.DeepClone),
                BlockedInterfaces = new List<string>(prof.BlockedInterfaces),
                CustomBlockedIps = bl.CustomBlockedIps,
                CustomBlockedPorts = bl.CustomBlockedPorts,
                EnablePortBlocklist = bl.EnablePortBlocklist,
                EnableHostsBlocklist = bl.EnableHostsBlocklist
            };

            try
            {
                SerializationHelper.SerializeToFile(bundle, sfd.FileName);
                MessageBox.Show(this, Utils.T("Rules exported successfully.", "Đã xuất quy tắc ra JSON thành công."), Resources.Messages.TinyWall, MessageBoxButtons.OK, MessageBoxIcon.Information);
            }
            catch (Exception ex)
            {
                MessageBox.Show(this, $"{Resources.Messages.OperationFailed}\r\n{ex.Message}", Resources.Messages.TinyWall, MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
        }

        private void ImportRulesJson()
        {
            if (!Controller.EnsureUnlockedServer())
                return;

            using var ofd = new OpenFileDialog
            {
                Filter = Utils.T("TinyWall Rules JSON (*.json)|*.json|All files (*.*)|*.*", "Tệp quy tắc TinyWall JSON (*.json)|*.json|Tất cả tệp (*.*)|*.*"),
                CheckFileExists = true
            };
            if (ofd.ShowDialog(this) != DialogResult.OK)
                return;

            RulesExportBundle bundle;
            try
            {
                bundle = SerializationHelper.DeserializeFromFile(ofd.FileName, new RulesExportBundle());
            }
            catch (Exception ex)
            {
                MessageBox.Show(this, $"{Utils.T("Failed to read JSON rules file.", "Không đọc được tệp quy tắc JSON.")}\r\n{ex.Message}", Resources.Messages.TinyWall, MessageBoxButtons.OK, MessageBoxIcon.Error);
                return;
            }

            var dr = MessageBox.Show(
                this,
                Utils.T(
                    "Choose Yes to MERGE imported rules with existing rules.\r\nChoose No to REPLACE current profile rules.\r\nChoose Cancel to abort.",
                    "Chọn Yes để GỘP THÊM vào các quy tắc hiện có.\r\nChọn No để THAY THẾ toàn bộ quy tắc ở hồ sơ hiện tại.\r\nChọn Cancel để hủy."),
                Resources.Messages.TinyWall,
                MessageBoxButtons.YesNoCancel,
                MessageBoxIcon.Question);
            if (dr == DialogResult.Cancel)
                return;

            bool merge = (dr == DialogResult.Yes);
            var confCopy = Utils.DeepClone(ActiveConfig.Service);
            var prof = confCopy.ActiveProfile;

            if (!merge)
            {
                prof.AppExceptions.Clear();
                prof.ScheduledRules.Clear();
                prof.LanRules.Clear();
                prof.BlockedInterfaces.Clear();
                confCopy.Blocklists.CustomBlockedIps = string.Empty;
                confCopy.Blocklists.CustomBlockedPorts = string.Empty;
            }

            if (bundle.AppExceptions.Count > 0)
            {
                foreach (var ex in bundle.AppExceptions)
                {
                    if (ex.Id == Guid.Empty)
                        ex.RegenerateId();
                }
                prof.AddExceptions(bundle.AppExceptions);
            }

            foreach (var sr in bundle.ScheduledRules)
            {
                if (sr.Id == Guid.Empty)
                    sr.Id = Guid.NewGuid();
                if (!prof.ScheduledRules.Exists(x => x.Id == sr.Id))
                    prof.ScheduledRules.Add(sr);
            }

            foreach (var lr in bundle.LanRules)
            {
                if (lr.Id == Guid.Empty)
                    lr.Id = Guid.NewGuid();
                if (!prof.LanRules.Exists(x => x.Id == lr.Id))
                    prof.LanRules.Add(lr);
            }

            foreach (string iface in bundle.BlockedInterfaces)
            {
                if (!string.IsNullOrWhiteSpace(iface) && !prof.BlockedInterfaces.Any(x => string.Equals(x, iface, StringComparison.OrdinalIgnoreCase)))
                    prof.BlockedInterfaces.Add(iface);
            }

            static string MergeCsvTokens(string a, string b)
            {
                var set = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                var list = new List<string>();
                foreach (string src in new[] { a, b })
                {
                    foreach (string tok in (src ?? string.Empty).Split(new[] { ',', ';', '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries))
                    {
                        string t = tok.Trim();
                        if ((t.Length > 0) && set.Add(t))
                            list.Add(t);
                    }
                }
                return string.Join(",", list);
            }

            confCopy.Blocklists.CustomBlockedIps = MergeCsvTokens(confCopy.Blocklists.CustomBlockedIps, bundle.CustomBlockedIps);
            confCopy.Blocklists.CustomBlockedPorts = MergeCsvTokens(confCopy.Blocklists.CustomBlockedPorts, bundle.CustomBlockedPorts);
            if (!string.IsNullOrWhiteSpace(confCopy.Blocklists.CustomBlockedIps) || !string.IsNullOrWhiteSpace(confCopy.Blocklists.CustomBlockedPorts))
                confCopy.Blocklists.EnableBlocklists = true;
            confCopy.Blocklists.EnablePortBlocklist |= bundle.EnablePortBlocklist;
            confCopy.Blocklists.EnableHostsBlocklist |= bundle.EnableHostsBlocklist;

            Controller.ApplyFirewallSettings(confCopy);
            ReloadAll();
            MessageBox.Show(this, Utils.T("Rules imported successfully.", "Đã nhập quy tắc JSON thành công."), Resources.Messages.TinyWall, MessageBoxButtons.OK, MessageBoxIcon.Information);
        }

        private void ApplyPresetAction(RulePresetKind kind)
        {
            if (!Controller.EnsureUnlockedServer())
                return;

            List<string>? physicalOverride = null;
            if (kind == RulePresetKind.VpnKillSwitchOn)
            {
                physicalOverride = RulePresetsHelper.DetectNonVpnPhysicalInterfaces();
                if (physicalOverride.Count == 0)
                {
                    MessageBox.Show(this, Utils.T("No active physical non-VPN network adapters were detected.", "Không tìm thấy card mạng vật lý ngoài VPN đang kết nối."), Resources.Messages.TinyWall, MessageBoxButtons.OK, MessageBoxIcon.Information);
                    return;
                }
                string warn = Utils.T(
                    $"VPN Kill Switch will block all non-VPN adapters:\r\n  - {string.Join("\r\n  - ", physicalOverride)}\r\n\r\nMake sure your VPN is connected before enabling. Continue?",
                    $"VPN Kill Switch sẽ chặn các card mạng ngoài VPN:\r\n  - {string.Join("\r\n  - ", physicalOverride)}\r\n\r\nHãy chắc chắn VPN đang hoạt động (hoặc tắt lại bằng Mẫu nhanh khi cần). Tiếp tục?");
                if (MessageBox.Show(this, warn, Resources.Messages.TinyWall, MessageBoxButtons.YesNo, MessageBoxIcon.Warning) != DialogResult.Yes)
                    return;
            }

            var confCopy = Utils.DeepClone(ActiveConfig.Service);
            string summary = RulePresetsHelper.ApplyPreset(confCopy, kind, physicalOverride);
            Controller.ApplyFirewallSettings(confCopy);
            ReloadAll();
            MessageBox.Show(this, summary, Resources.Messages.TinyWall, MessageBoxButtons.OK, MessageBoxIcon.Information);
        }

        private sealed class AuditIssueItem
        {
            internal string Kind { get; set; } = string.Empty; // "App", "Lan", "Schedule"
            internal Guid RuleId { get; set; }
            internal string Category { get; set; } = string.Empty;
            internal string Target { get; set; } = string.Empty;
            internal string Issue { get; set; } = string.Empty;
            internal bool DefaultChecked { get; set; }
        }

        private void AuditAndCleanupRules()
        {
            var prof = ActiveConfig.Service.ActiveProfile;
            var findings = new List<AuditIssueItem>();

            var seenAppTargets = new Dictionary<string, FirewallExceptionV3>(StringComparer.OrdinalIgnoreCase);
            foreach (var ex in prof.AppExceptions)
            {
                if (ex.Subject is ExecutableSubject exe && !string.IsNullOrWhiteSpace(exe.ExecutablePath))
                {
                    string path = exe.ExecutablePath;
                    if (!path.Contains('*') && !path.Contains('?') && !File.Exists(path))
                    {
                        findings.Add(new AuditIssueItem
                        {
                            Kind = "App",
                            RuleId = ex.Id,
                            Category = Utils.T("Missing .exe", "Tệp .exe không tồn tại"),
                            Target = path,
                            Issue = Utils.T("Executable file no longer exists on disk", "Tệp thực thi không còn tồn tại trên đĩa"),
                            DefaultChecked = true
                        });
                        continue;
                    }
                }

                string subjKey = $"{ex.Subject.SubjectType}:{ex.Subject.ToString().Trim()}";
                if (seenAppTargets.TryGetValue(subjKey, out var first))
                {
                    findings.Add(new AuditIssueItem
                    {
                        Kind = "App",
                        RuleId = ex.Id,
                        Category = Utils.T("Duplicate App Rule", "Quy tắc App trùng"),
                        Target = ex.Subject.ToString(),
                        Issue = Utils.T($"Duplicate subject (another rule exists: {first.Policy.PolicyType})", $"Trùng đối tượng với quy tắc khác ({first.Policy.PolicyType})"),
                        DefaultChecked = ex.Disabled
                    });
                }
                else
                {
                    seenAppTargets[subjKey] = ex;
                }
            }

            var seenLan = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var lr in prof.LanRules)
            {
                string key = $"{lr.Address.Trim()}|{lr.Protocol}|{(int)lr.InboundAction}|{(int)lr.OutboundAction}|{lr.InboundPorts}|{lr.OutboundPorts}";
                if (!seenLan.Add(key))
                {
                    findings.Add(new AuditIssueItem
                    {
                        Kind = "Lan",
                        RuleId = lr.Id,
                        Category = Utils.T("Duplicate IP/LAN Rule", "Quy tắc IP/LAN trùng"),
                        Target = $"{lr.Address} ({lr.FormatProtocol()} {lr.FormatPortsSummary()})",
                        Issue = Utils.T("Identical IP/Port rule already defined", "Quy tắc IP/Port giống hệt đã tồn tại"),
                        DefaultChecked = !lr.Enabled
                    });
                }
            }

            var seenSched = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var sr in prof.ScheduledRules)
            {
                string key = $"{sr.Subject}|{sr.Action}|{sr.Kind}|{sr.StartDateTime:o}|{sr.EndDateTime:o}|{sr.DaysOfWeekMask}|{sr.StartSecondsOfDay}|{sr.EndSecondsOfDay}";
                if (!seenSched.Add(key))
                {
                    findings.Add(new AuditIssueItem
                    {
                        Kind = "Schedule",
                        RuleId = sr.Id,
                        Category = Utils.T("Duplicate Schedule", "Lịch trùng"),
                        Target = $"{sr.Subject} ({sr.FormatScheduleSummary()})",
                        Issue = Utils.T("Identical scheduled rule already defined", "Quy tắc hẹn giờ giống hệt đã tồn tại"),
                        DefaultChecked = !sr.Enabled
                    });
                }
            }

            if (findings.Count == 0)
            {
                MessageBox.Show(
                    this,
                    Utils.T("No missing executables or duplicate rules found.", "Không phát hiện tệp .exe bị thiếu hay quy tắc trùng lặp nào."),
                    Resources.Messages.TinyWall,
                    MessageBoxButtons.OK,
                    MessageBoxIcon.Information);
                return;
            }

            using var dlg = new Form
            {
                Text = Utils.T("Audit & Clean Up Rules - TinyWall", "Kiểm tra & Dọn dẹp quy tắc - TinyWall"),
                Icon = Resources.Icons.firewall,
                StartPosition = FormStartPosition.CenterParent,
                ClientSize = new Size(760, 440),
                MinimumSize = new Size(600, 340)
            };
            Utils.SetRightToLeft(dlg);

            var lblInfo = new Label
            {
                Text = Utils.T($"Found {findings.Count} issue(s). Check the rules you want to delete:", $"Phát hiện {findings.Count} vấn đề. Đánh dấu các quy tắc bạn muốn xóa:"),
                Location = new Point(12, 12),
                Size = new Size(736, 20),
                Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right
            };

            var lv = new ListView
            {
                Location = new Point(12, 38),
                Size = new Size(736, 344),
                Anchor = AnchorStyles.Top | AnchorStyles.Bottom | AnchorStyles.Left | AnchorStyles.Right,
                View = View.Details,
                CheckBoxes = true,
                FullRowSelect = true,
                GridLines = true
            };
            lv.Columns.Add(Utils.T("Category", "Loại"), 165);
            lv.Columns.Add(Utils.T("Target", "Đối tượng"), 305);
            lv.Columns.Add(Utils.T("Details", "Chi tiết"), 245);
            Utils.SetDoubleBuffering(lv, true);
            ListViewSortHelper.Attach(lv);

            foreach (var f in findings)
            {
                var lvi = new ListViewItem(f.Category) { Checked = f.DefaultChecked, Tag = f };
                lvi.SubItems.Add(f.Target);
                lvi.SubItems.Add(f.Issue);
                lv.Items.Add(lvi);
            }

            var btnSelectAll = new Button
            {
                Text = Utils.T("Select All", "Chọn tất cả"),
                Location = new Point(12, 394),
                Size = new Size(100, 30),
                Anchor = AnchorStyles.Bottom | AnchorStyles.Left
            };
            btnSelectAll.Click += (_, _) => { foreach (ListViewItem it in lv.Items) it.Checked = true; };

            var btnRemoveChecked = new Button
            {
                Text = Utils.T("Remove Checked", "Xóa mục đã chọn"),
                Location = new Point(512, 394),
                Size = new Size(134, 30),
                Anchor = AnchorStyles.Bottom | AnchorStyles.Right,
                DialogResult = DialogResult.OK
            };

            var btnCancelAudit = new Button
            {
                Text = Utils.T("Cancel", "Hủy"),
                Location = new Point(654, 394),
                Size = new Size(94, 30),
                Anchor = AnchorStyles.Bottom | AnchorStyles.Right,
                DialogResult = DialogResult.Cancel
            };

            dlg.CancelButton = btnCancelAudit;
            dlg.Controls.AddRange(new Control[] { lblInfo, lv, btnSelectAll, btnRemoveChecked, btnCancelAudit });
            if (IsDark)
            {
                _ = new DarkModeCS(dlg, false) { ColorMode = DarkModeCS.DisplayMode.DarkMode };
                _ = new WmPaintFilter(lv);
            }

            if (dlg.ShowDialog(this) != DialogResult.OK)
                return;

            var removeApps = new HashSet<Guid>();
            var removeLan = new HashSet<Guid>();
            var removeSched = new HashSet<Guid>();
            foreach (ListViewItem it in lv.Items)
            {
                if (!it.Checked || it.Tag is not AuditIssueItem f)
                    continue;
                if (f.Kind == "App") removeApps.Add(f.RuleId);
                else if (f.Kind == "Lan") removeLan.Add(f.RuleId);
                else if (f.Kind == "Schedule") removeSched.Add(f.RuleId);
            }

            int totalRemoved = removeApps.Count + removeLan.Count + removeSched.Count;
            if (totalRemoved == 0 || !Controller.EnsureUnlockedServer())
                return;

            var confCopy = Utils.DeepClone(ActiveConfig.Service);
            var targetProf = confCopy.ActiveProfile;
            if (removeApps.Count > 0)
                targetProf.AppExceptions.RemoveAll(x => removeApps.Contains(x.Id));
            if (removeLan.Count > 0)
                targetProf.LanRules.RemoveAll(x => removeLan.Contains(x.Id));
            if (removeSched.Count > 0)
                targetProf.ScheduledRules.RemoveAll(x => removeSched.Contains(x.Id));

            Controller.ApplyFirewallSettings(confCopy);
            ReloadAll();
            MessageBox.Show(
                this,
                Utils.T($"Cleaned up {totalRemoved} rule(s).", $"Đã dọn dẹp {totalRemoved} quy tắc."),
                Resources.Messages.TinyWall,
                MessageBoxButtons.OK,
                MessageBoxIcon.Information);
        }

        private string? PromptText(string title, string prompt, string initial)
        {
            using var dlg = new Form
            {
                Text = title,
                Icon = Resources.Icons.firewall,
                FormBorderStyle = FormBorderStyle.FixedDialog,
                MaximizeBox = false,
                MinimizeBox = false,
                StartPosition = FormStartPosition.CenterParent,
                ClientSize = new Size(420, 120)
            };
            Utils.SetRightToLeft(dlg);

            var lbl = new Label { Text = prompt, Location = new Point(12, 12), Size = new Size(396, 20), AutoEllipsis = true };
            var txt = new TextBox { Location = new Point(12, 36), Size = new Size(396, 23), Text = initial };
            var btnOk = new Button { Text = Utils.T("OK", "Đồng ý"), DialogResult = DialogResult.OK, Location = new Point(236, 76), Size = new Size(82, 28) };
            var btnCan = new Button { Text = Utils.T("Cancel", "Hủy"), DialogResult = DialogResult.Cancel, Location = new Point(326, 76), Size = new Size(82, 28) };
            dlg.AcceptButton = btnOk;
            dlg.CancelButton = btnCan;
            dlg.Controls.AddRange(new Control[] { lbl, txt, btnOk, btnCan });

            if (IsDark)
                _ = new DarkModeCS(dlg, false) { ColorMode = DarkModeCS.DisplayMode.DarkMode };

            return (dlg.ShowDialog(this) == DialogResult.OK) ? txt.Text.Trim() : null;
        }
    }
}
