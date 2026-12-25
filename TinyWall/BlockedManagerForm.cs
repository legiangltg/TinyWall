using DarkModeForms;
using pylorak.Windows;
using System;
using System.Collections.Generic;
using System.Drawing;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net.NetworkInformation;
using System.Text;
using System.Windows.Forms;

namespace pylorak.TinyWall
{
    internal sealed class BlockedManagerForm : Form
    {
        private readonly TinyWallController Controller;
        private readonly DarkModeCS? DarkMode;
        private readonly bool IsDark;

        private readonly TabControl tabs;
        private readonly ListView listApps;
        private readonly ListView listPorts;
        private readonly ListView listIps;
        private readonly ListView listDomains;
        private readonly TextBox txtDomainSearch;
        private readonly Label lblDomainStats;
        private readonly ListView listInterfaces;
        private readonly ListView listKernel;
        private readonly TextBox txtRawPermits;

        private string HostsRawText = string.Empty;
        private bool HostsLoaded;
        private List<(int LineIndex, string TargetIp, string Domain)> AllDomainEntries = new();
        private List<(int LineIndex, string TargetIp, string Domain)> FilteredDomainEntries = new();

        internal BlockedManagerForm(TinyWallController controller, int initialTabIndex = 0)
        {
            Controller = controller;
            IsDark = Utils.IsDarkModeActive(ActiveConfig.Controller);

            this.Text = Utils.T("Rules & Block Manager - TinyWall", "Quản lý Quy tắc & Chặn - TinyWall");
            this.Icon = Resources.Icons.firewall;
            this.StartPosition = FormStartPosition.CenterParent;
            this.ClientSize = new Size(980, 595);
            this.MinimumSize = new Size(820, 470);
            Utils.SetRightToLeft(this);

            tabs = new TabControl
            {
                Dock = DockStyle.Fill
            };

            // =====================================================
            // Tab 1: Applications
            // =====================================================
            var tabApps = new TabPage(Utils.T("Applications", "Ứng dụng"));
            listApps = CreateStyledListView();
            listApps.Columns.Add(Utils.T("Application / Service", "Ứng dụng / Dịch vụ"), 200);
            listApps.Columns.Add(Utils.T("Policy / Action", "Trạng thái / Quy tắc"), 175);
            listApps.Columns.Add(Utils.T("Direction & Ports", "Chiều & Cổng"), 205);
            listApps.Columns.Add(Utils.T("Source", "Nguồn quy tắc"), 125);
            listApps.Columns.Add(Utils.T("Path / Target", "Đường dẫn / Đối tượng"), 240);
            listApps.DoubleClick += (_, _) => EditSelectedAppRule();

            var btnAppBlock = CreateTabButton(Utils.T("Block App (In & Out)...", "Chặn App (Vào & Ra)..."), 175);
            btnAppBlock.Image = GlobalInstances.RemoveBtnIcon;
            btnAppBlock.TextImageRelation = TextImageRelation.ImageBeforeText;
            btnAppBlock.Click += (_, _) => BlockAppAction();

            var btnAppUnblock = CreateTabButton(Utils.T("Unblock / Allow App...", "Bỏ chặn / Cho phép App..."), 185);
            btnAppUnblock.Image = GlobalInstances.ApplyBtnIcon;
            btnAppUnblock.TextImageRelation = TextImageRelation.ImageBeforeText;
            btnAppUnblock.Click += (_, _) => AllowOrUnblockSelectedAppAction();

            var btnAppEdit = CreateTabButton(Utils.T("Edit Rule...", "Sửa quy tắc..."), 115);
            btnAppEdit.Image = GlobalInstances.ModifyBtnIcon;
            btnAppEdit.TextImageRelation = TextImageRelation.ImageBeforeText;
            btnAppEdit.Click += (_, _) => EditSelectedAppRule();

            var btnAppDelete = CreateTabButton(Utils.T("Delete Rule", "Xóa quy tắc"), 115);
            btnAppDelete.Click += (_, _) => RemoveSelectedAppRules();

            var ctxApps = new ContextMenuStrip();
            var mnuAppBlock = new ToolStripMenuItem(Utils.T("Block App (In & Out)...", "Chặn App (Vào & Ra)..."), GlobalInstances.RemoveBtnIcon, (_, _) => BlockAppAction());
            var mnuAppUnblock = new ToolStripMenuItem(Utils.T("Unblock / Allow App...", "Bỏ chặn / Cho phép App..."), GlobalInstances.ApplyBtnIcon, (_, _) => AllowOrUnblockSelectedAppAction());
            var mnuAppEdit = new ToolStripMenuItem(Utils.T("Edit Rule...", "Sửa quy tắc..."), GlobalInstances.ModifyBtnIcon, (_, _) => EditSelectedAppRule());
            var mnuAppDelete = new ToolStripMenuItem(Utils.T("Delete Rule", "Xóa quy tắc"), null, (_, _) => RemoveSelectedAppRules());
            ctxApps.Items.AddRange(new ToolStripItem[]
            {
                mnuAppBlock,
                mnuAppUnblock,
                mnuAppEdit,
                mnuAppDelete,
                new ToolStripSeparator(),
                new ToolStripMenuItem(Utils.T("Refresh", "Làm mới"), null, (_, _) => ReloadAll())
            });
            ctxApps.Opening += (_, _) =>
            {
                int sel = listApps.SelectedItems.Count;
                mnuAppEdit.Enabled = sel == 1;
                mnuAppDelete.Enabled = sel > 0;
            };
            AttachContextMenu(listApps, ctxApps);

            tabApps.Controls.Add(BuildStandardTabLayout(listApps, btnAppBlock, btnAppUnblock, btnAppEdit, btnAppDelete));

            // =====================================================
            // Tab 2: Ports
            // =====================================================
            var tabPorts = new TabPage(Utils.T("Ports", "Port"));
            listPorts = CreateStyledListView();
            listPorts.Columns.Add(Utils.T("Port(s) / Range", "Cổng / Dải cổng"), 185);
            listPorts.Columns.Add(Utils.T("Protocol", "Giao thức"), 90);
            listPorts.Columns.Add(Utils.T("Direction", "Chiều"), 105);
            listPorts.Columns.Add(Utils.T("Scope / Target", "Phạm vi / Đối tượng"), 240);
            listPorts.Columns.Add(Utils.T("Source", "Nguồn"), 155);
            listPorts.Columns.Add(Utils.T("Status", "Trạng thái"), 130);
            listPorts.DoubleClick += (_, _) => EditSelectedPortRule();

            var btnPortBlock = CreateTabButton(Utils.T("Block Port (In & Out)...", "Chặn Port (Vào & Ra)..."), 175);
            btnPortBlock.Image = GlobalInstances.RemoveBtnIcon;
            btnPortBlock.TextImageRelation = TextImageRelation.ImageBeforeText;
            btnPortBlock.Click += (_, _) => AddCustomBlockedPort();

            var btnPortAllow = CreateTabButton(Utils.T("Allow Port (LAN/All)...", "Mở chặn Port..."), 165);
            btnPortAllow.Image = GlobalInstances.ApplyBtnIcon;
            btnPortAllow.TextImageRelation = TextImageRelation.ImageBeforeText;
            btnPortAllow.Click += (_, _) => AllowCustomPortRule();

            var btnPortToggleMalware = CreateTabButton(Utils.T("On/Off Malware Ports", "Bật/Tắt cổng mã độc"), 165);
            btnPortToggleMalware.Click += (_, _) => ToggleMalwarePorts();

            var btnPortRemove = CreateTabButton(Utils.T("Unblock / Delete", "Bỏ chặn / Xóa"), 135);
            btnPortRemove.Click += (_, _) => RemoveSelectedPortRules();

            var ctxPorts = new ContextMenuStrip();
            var mnuPortBlock = new ToolStripMenuItem(Utils.T("Block Port (In & Out)...", "Chặn Port (Vào & Ra)..."), GlobalInstances.RemoveBtnIcon, (_, _) => AddCustomBlockedPort());
            var mnuPortAllow = new ToolStripMenuItem(Utils.T("Allow Port (LAN/All)...", "Mở chặn Port..."), GlobalInstances.ApplyBtnIcon, (_, _) => AllowCustomPortRule());
            var mnuPortEdit = new ToolStripMenuItem(Utils.T("Edit Selected Rule...", "Sửa quy tắc chọn..."), GlobalInstances.ModifyBtnIcon, (_, _) => EditSelectedPortRule());
            var mnuPortToggleMal = new ToolStripMenuItem(Utils.T("On/Off Malware Ports", "Bật/Tắt cổng mã độc"), null, (_, _) => ToggleMalwarePorts());
            var mnuPortRemove = new ToolStripMenuItem(Utils.T("Unblock / Delete Selected", "Bỏ chặn / Xóa quy tắc chọn"), null, (_, _) => RemoveSelectedPortRules());
            ctxPorts.Items.AddRange(new ToolStripItem[]
            {
                mnuPortBlock,
                mnuPortAllow,
                mnuPortEdit,
                mnuPortToggleMal,
                mnuPortRemove,
                new ToolStripSeparator(),
                new ToolStripMenuItem(Utils.T("Refresh", "Làm mới"), null, (_, _) => ReloadAll())
            });
            ctxPorts.Opening += (_, _) =>
            {
                int sel = listPorts.SelectedItems.Count;
                mnuPortEdit.Enabled = sel == 1;
                mnuPortRemove.Enabled = sel > 0;
            };
            AttachContextMenu(listPorts, ctxPorts);

            tabPorts.Controls.Add(BuildStandardTabLayout(listPorts, btnPortBlock, btnPortAllow, btnPortToggleMalware, btnPortRemove));

            // =====================================================
            // Tab 3: IP / CIDR
            // =====================================================
            var tabIps = new TabPage(Utils.T("IP / CIDR", "IP / CIDR"));
            listIps = CreateStyledListView();
            listIps.Columns.Add(Utils.T("IP / CIDR Subnet", "Địa chỉ IP / Dải CIDR"), 200);
            listIps.Columns.Add(Utils.T("Rule / Direction", "Quy tắc & Chiều"), 165);
            listIps.Columns.Add(Utils.T("Protocol & Ports", "Giao thức & Cổng"), 170);
            listIps.Columns.Add(Utils.T("Source", "Nguồn"), 145);
            listIps.Columns.Add(Utils.T("Status", "Trạng thái"), 100);
            listIps.Columns.Add(Utils.T("Note", "Ghi chú"), 150);
            listIps.DoubleClick += (_, _) => EditSelectedIpRule();

            var btnIpBlock = CreateTabButton(Utils.T("Block IP / CIDR (In & Out)...", "Chặn IP / CIDR (Vào & Ra)..."), 185);
            btnIpBlock.Image = GlobalInstances.RemoveBtnIcon;
            btnIpBlock.TextImageRelation = TextImageRelation.ImageBeforeText;
            btnIpBlock.Click += (_, _) => AddCustomBlockedIp();

            var btnIpPortBlock = CreateTabButton(Utils.T("Block IP + Port...", "Chặn IP + Port..."), 145);
            btnIpPortBlock.Image = GlobalInstances.RemoveBtnIcon;
            btnIpPortBlock.TextImageRelation = TextImageRelation.ImageBeforeText;
            btnIpPortBlock.Click += (_, _) => AddLanIpRule(LanRuleAction.Block);

            var btnIpAllow = CreateTabButton(Utils.T("Allow / Whitelist IP...", "Cho phép IP (LAN/In/Out)..."), 180);
            btnIpAllow.Image = GlobalInstances.ApplyBtnIcon;
            btnIpAllow.TextImageRelation = TextImageRelation.ImageBeforeText;
            btnIpAllow.Click += (_, _) => AddLanIpRule(LanRuleAction.Allow);

            var btnIpEdit = CreateTabButton(Utils.T("Edit Rule...", "Sửa quy tắc..."), 115);
            btnIpEdit.Image = GlobalInstances.ModifyBtnIcon;
            btnIpEdit.TextImageRelation = TextImageRelation.ImageBeforeText;
            btnIpEdit.Click += (_, _) => EditSelectedIpRule();

            var btnIpRemove = CreateTabButton(Utils.T("Unblock / Delete", "Bỏ chặn / Xóa"), 130);
            btnIpRemove.Click += (_, _) => RemoveSelectedIpRules();

            var ctxIps = new ContextMenuStrip();
            var mnuIpBlock = new ToolStripMenuItem(Utils.T("Block IP / CIDR (In & Out)...", "Chặn IP / CIDR (Vào & Ra)..."), GlobalInstances.RemoveBtnIcon, (_, _) => AddCustomBlockedIp());
            var mnuIpPortBlock = new ToolStripMenuItem(Utils.T("Block IP + Port...", "Chặn IP + Port..."), GlobalInstances.RemoveBtnIcon, (_, _) => AddLanIpRule(LanRuleAction.Block));
            var mnuIpAllow = new ToolStripMenuItem(Utils.T("Allow / Whitelist IP...", "Cho phép IP (LAN/In/Out)..."), GlobalInstances.ApplyBtnIcon, (_, _) => AddLanIpRule(LanRuleAction.Allow));
            var mnuIpEdit = new ToolStripMenuItem(Utils.T("Edit Selected Rule...", "Sửa quy tắc chọn..."), GlobalInstances.ModifyBtnIcon, (_, _) => EditSelectedIpRule());
            var mnuIpRemove = new ToolStripMenuItem(Utils.T("Unblock / Delete Selected", "Bỏ chặn / Xóa quy tắc chọn"), null, (_, _) => RemoveSelectedIpRules());
            ctxIps.Items.AddRange(new ToolStripItem[]
            {
                mnuIpBlock,
                mnuIpPortBlock,
                mnuIpAllow,
                mnuIpEdit,
                mnuIpRemove,
                new ToolStripSeparator(),
                new ToolStripMenuItem(Utils.T("Refresh", "Làm mới"), null, (_, _) => ReloadAll())
            });
            ctxIps.Opening += (_, _) =>
            {
                int sel = listIps.SelectedItems.Count;
                mnuIpEdit.Enabled = (sel == 1) && (listIps.SelectedItems[0].Tag is ValueTuple<string, Guid> gTag) && (gTag.Item1 == "LAN_IP");
                mnuIpRemove.Enabled = sel > 0;
            };
            AttachContextMenu(listIps, ctxIps);

            tabIps.Controls.Add(BuildStandardTabLayout(listIps, btnIpBlock, btnIpPortBlock, btnIpAllow, btnIpEdit, btnIpRemove));

            // =====================================================
            // Tab 4: Domains
            // =====================================================
            var tabDomains = new TabPage(Utils.T("Domains", "Tên miền"));
            var lblDomSearch = new Label
            {
                Text = Utils.T("Search domain:", "Tìm tên miền:"),
                AutoSize = true,
                Anchor = AnchorStyles.Left,
                Margin = new Padding(0, 4, 6, 0)
            };
            txtDomainSearch = new TextBox
            {
                Width = 320,
                Anchor = AnchorStyles.Left
            };
            txtDomainSearch.TextChanged += (_, _) => FilterDomains();

            lblDomainStats = new Label
            {
                Dock = DockStyle.Fill,
                TextAlign = ContentAlignment.MiddleRight,
                AutoEllipsis = true
            };

            var domSearchBar = new TableLayoutPanel
            {
                Dock = DockStyle.Top,
                AutoSize = true,
                ColumnCount = 3,
                RowCount = 1,
                Margin = new Padding(0, 0, 0, 6)
            };
            domSearchBar.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
            domSearchBar.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
            domSearchBar.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100F));
            domSearchBar.Controls.Add(lblDomSearch, 0, 0);
            domSearchBar.Controls.Add(txtDomainSearch, 1, 0);
            domSearchBar.Controls.Add(lblDomainStats, 2, 0);

            listDomains = CreateStyledListView();
            listDomains.VirtualMode = true;
            listDomains.Columns.Add(Utils.T("Domain", "Tên miền"), 380);
            listDomains.Columns.Add(Utils.T("Redirect IP", "Ánh xạ về IP"), 140);
            listDomains.Columns.Add(Utils.T("Direction", "Chiều"), 180);
            listDomains.Columns.Add(Utils.T("Status", "Trạng thái"), 180);
            listDomains.RetrieveVirtualItem += ListDomains_RetrieveVirtualItem;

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
            domTabLayout.Controls.Add(domSearchBar, 0, 0);
            domTabLayout.Controls.Add(listDomains, 0, 1);
            domTabLayout.Controls.Add(BuildButtonStrip(btnDomBlock, btnDomUnblock, btnDomToggle, btnDomEditor), 0, 2);
            tabDomains.Controls.Add(domTabLayout);

            // =====================================================
            // Tab 5: Network Interfaces
            // =====================================================
            var tabInterfaces = new TabPage(Utils.T("Network Interfaces", "Giao diện mạng"));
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

            tabInterfaces.Controls.Add(BuildStandardTabLayout(listInterfaces, btnIfBlock, btnIfUnblock));

            // =====================================================
            // Tab 6: Kernel Socket Flags
            // =====================================================
            var tabKernel = new TabPage(Utils.T("Kernel Socket Flags", "Cờ Socket & Kernel"));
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
            tabKernel.Controls.Add(kernelTabLayout);

            tabs.TabPages.AddRange(new TabPage[] { tabApps, tabPorts, tabIps, tabDomains, tabInterfaces, tabKernel });
            if ((initialTabIndex >= 0) && (initialTabIndex < tabs.TabPages.Count))
                tabs.SelectedIndex = initialTabIndex;

            // Color legend strip at bottom left
            var pnlLegend = new FlowLayoutPanel
            {
                Dock = DockStyle.Fill,
                AutoSize = true,
                WrapContents = true,
                Margin = new Padding(0, 4, 8, 0),
                Padding = new Padding(0)
            };

            void AddLegend(Color swatchColor, string text)
            {
                var box = new Panel { Size = new Size(12, 12), Margin = new Padding(0, 4, 5, 0) };
                box.Paint += (_, pe) =>
                {
                    using var brush = new SolidBrush(swatchColor);
                    using var pen = new Pen(IsDark ? Color.Gray : Color.DimGray);
                    pe.Graphics.FillRectangle(brush, 0, 0, box.Width - 1, box.Height - 1);
                    pe.Graphics.DrawRectangle(pen, 0, 0, box.Width - 1, box.Height - 1);
                };
                var lbl = new Label { Text = text, AutoSize = true, Margin = new Padding(0, 2, 16, 0) };
                pnlLegend.Controls.Add(box);
                pnlLegend.Controls.Add(lbl);
            }

            AddLegend(BlockedBgColor, Utils.T("Red: Blocked", "Màu đỏ: Đang chặn"));
            AddLegend(listApps.BackColor, Utils.T("No color: Whitelist / Allowed", "Không màu: Whitelist / Cho phép"));
            AddLegend(DisabledBgColor, Utils.T("Gray/Dark: Disabled", "Màu xám: Đang tắt"));

            var btnRefresh = new Button
            {
                Text = Utils.T("Refresh", "Làm mới"),
                Size = new Size(92, 32),
                Margin = new Padding(6, 0, 0, 0),
                UseVisualStyleBackColor = true
            };
            btnRefresh.Click += (_, _) => ReloadAll();

            var btnClose = new Button
            {
                Text = Utils.T("Close", "Đóng"),
                Size = new Size(94, 32),
                Margin = new Padding(8, 0, 0, 0),
                UseVisualStyleBackColor = true,
                DialogResult = DialogResult.OK
            };

            var bottomBar = new TableLayoutPanel
            {
                Dock = DockStyle.Fill,
                AutoSize = true,
                ColumnCount = 3,
                RowCount = 1,
                Margin = new Padding(0, 8, 0, 0)
            };
            bottomBar.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100F));
            bottomBar.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
            bottomBar.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
            bottomBar.Controls.Add(pnlLegend, 0, 0);
            bottomBar.Controls.Add(btnRefresh, 1, 0);
            bottomBar.Controls.Add(btnClose, 2, 0);

            var mainLayout = new TableLayoutPanel
            {
                Dock = DockStyle.Fill,
                Padding = new Padding(12),
                ColumnCount = 1,
                RowCount = 2
            };
            mainLayout.RowStyles.Add(new RowStyle(SizeType.Percent, 100F));
            mainLayout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
            mainLayout.Controls.Add(tabs, 0, 0);
            mainLayout.Controls.Add(bottomBar, 0, 1);

            this.CancelButton = btnClose;
            this.Controls.Add(mainLayout);

            if (IsDark)
            {
                DarkMode = new DarkModeCS(this, false) { ColorMode = DarkModeCS.DisplayMode.DarkMode };
                _ = new WmPaintFilter(listApps);
                _ = new WmPaintFilter(listPorts);
                _ = new WmPaintFilter(listIps);
                _ = new WmPaintFilter(listDomains);
                _ = new WmPaintFilter(listInterfaces);
                _ = new WmPaintFilter(listKernel);
            }

            ReloadAll();
        }

        private static ListView CreateStyledListView()
        {
            var lv = new ListView
            {
                Dock = DockStyle.Fill,
                View = View.Details,
                FullRowSelect = true,
                GridLines = true,
                HideSelection = false,
                MultiSelect = true
            };
            Utils.SetDoubleBuffering(lv, true);
            return lv;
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

            LoadAppsTab();
            LoadPortsTab();
            LoadIpsTab();
            LoadDomainsTab();
            LoadInterfacesTab();
            LoadKernelTab();
        }

        // =====================================================
        // Tab 1: Applications
        // =====================================================
        private void LoadAppsTab()
        {
            listApps.BeginUpdate();
            listApps.Items.Clear();

            var profile = ActiveConfig.Service.ActiveProfile;
            foreach (var ex in profile.AppExceptions)
            {
                bool isHardBlock = ex.Policy.PolicyType == PolicyType.HardBlock;
                bool isAllRuleBlock = ex.Policy is RuleListPolicy rp && rp.Rules.Count > 0 && rp.Rules.All(r => r.Action == RuleAction.Block);

                string policyLabel;
                string details;
                if (isHardBlock)
                {
                    policyLabel = Utils.T("Hard Block (In & Out)", "Chặn cứng (Vào & Ra)");
                    details = Utils.T("All ports (In & Out)", "Mọi cổng (Vào & Ra)");
                }
                else if (ex.Policy is RuleListPolicy rlp)
                {
                    policyLabel = isAllRuleBlock
                        ? Utils.T("Blocked by Ports", "Chặn theo cổng")
                        : Utils.T("Custom RuleList (Whitelist)", "Quy tắc tùy chỉnh (Whitelist)");
                    details = string.Join("; ", rlp.Rules.Select(FormatRuleDefSummary));
                }
                else if (ex.Policy is TcpUdpPolicy tp)
                {
                    policyLabel = Utils.T("Whitelist (TCP/UDP)", "Whitelist (Cho phép)");
                    details = FormatTcpUdpPolicySummary(tp);
                }
                else
                {
                    policyLabel = Utils.T("Whitelist (Unrestricted)", "Whitelist (Mở toàn bộ)");
                    details = "*";
                }

                var li = new ListViewItem(ex.Subject.ToString()) { Tag = ex };
                if (isHardBlock || isAllRuleBlock)
                    li.BackColor = BlockedBgColor;
                li.SubItems.Add(policyLabel);
                li.SubItems.Add(details);
                li.SubItems.Add(Utils.T("App Exception", "Ngoại lệ App"));
                li.SubItems.Add((ex.Subject is ExecutableSubject es) ? es.ExecutablePath : ex.Subject.ToString());
                listApps.Items.Add(li);
            }

            DateTime now = DateTime.Now;
            foreach (var sr in profile.ScheduledRules)
            {
                var li = new ListViewItem(sr.Subject.ToString()) { Tag = sr };
                if (!sr.Enabled)
                    li.BackColor = DisabledBgColor;
                else if (sr.Action == ScheduleAction.Block && sr.IsActiveAt(now))
                    li.BackColor = BlockedBgColor;

                li.SubItems.Add(sr.Action == ScheduleAction.Block
                    ? Utils.T("Scheduled Block (In & Out)", "Lịch chặn (Vào & Ra)")
                    : Utils.T("Scheduled Allow (Whitelist)", "Lịch mở chặn (Whitelist)"));
                li.SubItems.Add(sr.FormatScheduleSummary());
                li.SubItems.Add(sr.Enabled ? Utils.T("Schedule (Enabled)", "Lịch trình (Bật)") : Utils.T("Schedule (Disabled)", "Lịch trình (Tắt)"));
                li.SubItems.Add(sr.Subject.ToString());
                listApps.Items.Add(li);
            }

            listApps.EndUpdate();
        }

        private static string FormatTcpUdpPolicySummary(TcpUdpPolicy tp)
        {
            var parts = new List<string>();
            if (!string.IsNullOrEmpty(tp.AllowedRemoteTcpConnectPorts)) parts.Add($"OutTCP:{tp.AllowedRemoteTcpConnectPorts}");
            if (!string.IsNullOrEmpty(tp.AllowedRemoteUdpConnectPorts)) parts.Add($"OutUDP:{tp.AllowedRemoteUdpConnectPorts}");
            if (!string.IsNullOrEmpty(tp.AllowedLocalTcpListenerPorts)) parts.Add($"InTCP:{tp.AllowedLocalTcpListenerPorts}");
            if (!string.IsNullOrEmpty(tp.AllowedLocalUdpListenerPorts)) parts.Add($"InUDP:{tp.AllowedLocalUdpListenerPorts}");
            if (tp.LocalNetworkOnly) parts.Add("LAN");
            return parts.Count > 0 ? string.Join(" ", parts) : "*";
        }

        private static string FormatRuleDefSummary(RuleDef r)
        {
            string act = (r.Action == RuleAction.Block) ? "Block" : "Allow";
            string dir = r.Direction switch
            {
                RuleDirection.In => "In",
                RuleDirection.Out => "Out",
                RuleDirection.InOut => "In & Out",
                _ => r.Direction.ToString()
            };
            var parts = new List<string> { act, dir, r.Protocol.ToString() };
            if (!string.IsNullOrEmpty(r.RemoteAddresses)) parts.Add($"IP:{r.RemoteAddresses}");
            if (!string.IsNullOrEmpty(r.LocalPorts)) parts.Add($"Local:{r.LocalPorts}");
            if (!string.IsNullOrEmpty(r.RemotePorts)) parts.Add($"Remote:{r.RemotePorts}");
            return string.Join(" ", parts);
        }

        private void BlockAppAction()
        {
            if (!Controller.EnsureUnlockedServer())
                return;

            // If user selected existing whitelist app(s), convert them to HardBlock directly.
            if (listApps.SelectedItems.Count > 0 && listApps.SelectedItems.Cast<ListViewItem>().All(li => li.Tag is FirewallExceptionV3))
            {
                var confCopy = Utils.DeepClone(ActiveConfig.Service);
                foreach (ListViewItem li in listApps.SelectedItems)
                {
                    if (li.Tag is FirewallExceptionV3 ex)
                    {
                        confCopy.ActiveProfile.AppExceptions.RemoveAll(a => a.Id == ex.Id);
                        confCopy.ActiveProfile.AddExceptions(new[] { new FirewallExceptionV3(ex.Subject, HardBlockPolicy.Instance) });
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

            var newEx = new FirewallExceptionV3(new ExecutableSubject(ofd.FileName), HardBlockPolicy.Instance);
            Controller.AddExceptions(new List<FirewallExceptionV3> { newEx }, false);
            ReloadAll();
        }

        private void AllowOrUnblockSelectedAppAction()
        {
            if (!Controller.EnsureUnlockedServer())
                return;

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

            using var ofd = new OpenFileDialog
            {
                Filter = Utils.T("Executables (*.exe)|*.exe|All files (*.*)|*.*", "Tệp thực thi (*.exe)|*.exe|Tất cả tệp (*.*)|*.*"),
                CheckFileExists = true
            };
            if (ofd.ShowDialog(this) != DialogResult.OK)
                return;

            var subj = new ExecutableSubject(ofd.FileName);
            Controller.AddExceptions(GlobalInstances.AppDatabase.GetExceptionsForApp(subj, true, out _), true);
            ReloadAll();
        }

        private void EditSelectedAppRule()
        {
            if (listApps.SelectedItems.Count != 1 || !Controller.EnsureUnlockedServer())
                return;

            object tag = listApps.SelectedItems[0].Tag;
            if (tag is FirewallExceptionV3 ex)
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
            listPorts.BeginUpdate();
            listPorts.Items.Clear();

            var bl = ActiveConfig.Service.Blocklists;
            bool blActive = bl.EnableBlocklists;

            if (!string.IsNullOrWhiteSpace(bl.CustomBlockedPorts))
            {
                foreach (string token in bl.CustomBlockedPorts.Split(new[] { ',' }, StringSplitOptions.RemoveEmptyEntries))
                {
                    string p = token.Trim();
                    if (p.Length == 0) continue;
                    var li = new ListViewItem(p) { Tag = ("CUSTOM_PORT", p) };
                    li.BackColor = blActive ? BlockedBgColor : DisabledBgColor;
                    li.SubItems.Add("TCP & UDP");
                    li.SubItems.Add(Utils.T("In & Out", "Vào & Ra"));
                    li.SubItems.Add(Utils.T("All Applications", "Toàn hệ thống"));
                    li.SubItems.Add(Utils.T("Custom Blocklist", "Blocklist tùy chỉnh"));
                    li.SubItems.Add(blActive ? Utils.T("Blocked", "Đang chặn") : Utils.T("Disabled", "Đang tắt"));
                    listPorts.Items.Add(li);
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
            liMal.BackColor = malwareActive ? BlockedBgColor : DisabledBgColor;
            liMal.SubItems.Add("TCP & UDP");
            liMal.SubItems.Add(Utils.T("In & Out", "Vào & Ra"));
            liMal.SubItems.Add(Utils.T("All Applications", "Toàn hệ thống"));
            liMal.SubItems.Add("Malware Ports DB");
            liMal.SubItems.Add(malwareActive ? Utils.T("Blocked", "Đang chặn") : Utils.T("Disabled", "Đang tắt"));
            listPorts.Items.Add(liMal);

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
                        if (isBlk) li.BackColor = BlockedBgColor;
                        li.SubItems.Add(r.Protocol.ToString());
                        li.SubItems.Add(r.Direction == RuleDirection.In ? Utils.T("In", "Vào") : (r.Direction == RuleDirection.Out ? Utils.T("Out", "Ra") : Utils.T("In & Out", "Vào & Ra")));
                        string targetDisp = string.IsNullOrEmpty(r.RemoteAddresses)
                            ? ex.Subject.ToString()
                            : $"{ex.Subject} (IP: {r.RemoteAddresses})";
                        li.SubItems.Add(targetDisp);
                        li.SubItems.Add(Utils.T("App Exception", "Ngoại lệ App"));
                        li.SubItems.Add(isBlk ? Utils.T("Blocked", "Đang chặn") : Utils.T("Whitelist", "Cho phép"));
                        listPorts.Items.Add(li);
                    }
                }
                else if (ex.Policy is TcpUdpPolicy tp)
                {
                    void AddTcpUdpPortRow(string? portsVal, string proto, string dir)
                    {
                        if (string.IsNullOrWhiteSpace(portsVal) || portsVal == "*")
                            return;
                        var li = new ListViewItem(portsVal!) { Tag = ("APP_RULE", ex.Id) };
                        li.SubItems.Add(proto);
                        li.SubItems.Add(dir);
                        li.SubItems.Add(ex.Subject.ToString());
                        li.SubItems.Add(Utils.T("App Exception", "Ngoại lệ App"));
                        li.SubItems.Add(Utils.T("Whitelist", "Cho phép"));
                        listPorts.Items.Add(li);
                    }
                    AddTcpUdpPortRow(tp.AllowedLocalTcpListenerPorts, "TCP", Utils.T("In", "Vào"));
                    AddTcpUdpPortRow(tp.AllowedLocalUdpListenerPorts, "UDP", Utils.T("In", "Vào"));
                    AddTcpUdpPortRow(tp.AllowedRemoteTcpConnectPorts, "TCP", Utils.T("Out", "Ra"));
                    AddTcpUdpPortRow(tp.AllowedRemoteUdpConnectPorts, "UDP", Utils.T("Out", "Ra"));
                }
            }

            // LAN Manager port rules (both Block and Allow)
            foreach (var lr in ActiveConfig.Service.ActiveProfile.LanRules)
            {
                if ((lr.InboundAction != LanRuleAction.Default) && !string.IsNullOrWhiteSpace(lr.InboundPorts))
                {
                    bool isBlk = lr.InboundAction == LanRuleAction.Block;
                    var li = new ListViewItem(lr.InboundPorts) { Tag = ("LAN_RULE", lr.Id) };
                    if (!lr.Enabled) li.BackColor = DisabledBgColor;
                    else if (isBlk) li.BackColor = BlockedBgColor;
                    li.SubItems.Add(lr.FormatProtocol());
                    li.SubItems.Add(Utils.T("In", "Vào"));
                    li.SubItems.Add(lr.Address);
                    li.SubItems.Add(Utils.T("LAN / Port Rule", "Quy tắc LAN / Cổng"));
                    li.SubItems.Add(!lr.Enabled ? Utils.T("Disabled", "Đang tắt") : (isBlk ? Utils.T("Blocked", "Đang chặn") : Utils.T("Whitelist", "Cho phép")));
                    listPorts.Items.Add(li);
                }
                if ((lr.OutboundAction != LanRuleAction.Default) && !string.IsNullOrWhiteSpace(lr.OutboundPorts))
                {
                    bool isBlk = lr.OutboundAction == LanRuleAction.Block;
                    var li = new ListViewItem(lr.OutboundPorts) { Tag = ("LAN_RULE", lr.Id) };
                    if (!lr.Enabled) li.BackColor = DisabledBgColor;
                    else if (isBlk) li.BackColor = BlockedBgColor;
                    li.SubItems.Add(lr.FormatProtocol());
                    li.SubItems.Add(Utils.T("Out", "Ra"));
                    li.SubItems.Add(lr.Address);
                    li.SubItems.Add(Utils.T("LAN / Port Rule", "Quy tắc LAN / Cổng"));
                    li.SubItems.Add(!lr.Enabled ? Utils.T("Disabled", "Đang tắt") : (isBlk ? Utils.T("Blocked", "Đang chặn") : Utils.T("Whitelist", "Cho phép")));
                    listPorts.Items.Add(li);
                }
            }

            listPorts.EndUpdate();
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

        private void EditSelectedIpRule()
        {
            if (listIps.SelectedItems.Count != 1 || !Controller.EnsureUnlockedServer())
                return;

            if (listIps.SelectedItems[0].Tag is ValueTuple<string, Guid> gTag && gTag.Item1 == "LAN_IP")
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
        }

        // =====================================================
        // Tab 3: IP / CIDR (Blocked + Allowed/Whitelist)
        // =====================================================
        private void LoadIpsTab()
        {
            listIps.BeginUpdate();
            listIps.Items.Clear();

            var bl = ActiveConfig.Service.Blocklists;
            bool blActive = bl.EnableBlocklists;
            if (!string.IsNullOrWhiteSpace(bl.CustomBlockedIps))
            {
                foreach (string token in bl.CustomBlockedIps.Split(new[] { ',' }, StringSplitOptions.RemoveEmptyEntries))
                {
                    string ip = token.Trim();
                    if (ip.Length == 0) continue;
                    var li = new ListViewItem(ip) { Tag = ("CUSTOM_IP", ip) };
                    li.BackColor = blActive ? BlockedBgColor : DisabledBgColor;
                    li.SubItems.Add(Utils.T("Block In & Out", "Chặn Vào & Ra"));
                    li.SubItems.Add(Utils.T("Any (All ports)", "Mọi giao thức & cổng"));
                    li.SubItems.Add(Utils.T("Custom Blocklist", "Blocklist tùy chỉnh"));
                    li.SubItems.Add(blActive ? Utils.T("Blocked", "Đang chặn") : Utils.T("Disabled", "Đang tắt"));
                    li.SubItems.Add(string.Empty);
                    listIps.Items.Add(li);
                }
            }

            if (ActiveConfig.Service.ActiveProfile.AllowLocalSubnet)
            {
                var liLanAll = new ListViewItem(RuleDef.LOCALSUBNET_ID) { Tag = ("ALLOW_LOCAL_SUBNET", string.Empty) };
                liLanAll.SubItems.Add(Utils.T("Allow In & Out", "Cho phép Vào & Ra"));
                liLanAll.SubItems.Add(Utils.T("Any (All ports)", "Mọi giao thức & cổng"));
                liLanAll.SubItems.Add(Utils.T("Global LAN Setting", "Mở khóa mạng LAN"));
                liLanAll.SubItems.Add(Utils.T("Whitelist", "Đang mở"));
                liLanAll.SubItems.Add(string.Empty);
                listIps.Items.Add(liLanAll);
            }

            foreach (var lr in ActiveConfig.Service.ActiveProfile.LanRules)
            {
                bool hasBlock = (lr.InboundAction == LanRuleAction.Block) || (lr.OutboundAction == LanRuleAction.Block);
                bool hasAllow = (lr.InboundAction == LanRuleAction.Allow) || (lr.OutboundAction == LanRuleAction.Allow);
                string ruleSummary = $"In:{LanIpRule.FormatAction(lr.InboundAction)} | Out:{LanIpRule.FormatAction(lr.OutboundAction)}";

                var li = new ListViewItem(lr.Address) { Tag = ("LAN_IP", lr.Id) };
                if (!lr.Enabled)
                    li.BackColor = DisabledBgColor;
                else if (hasBlock)
                    li.BackColor = BlockedBgColor;

                li.SubItems.Add(ruleSummary);
                li.SubItems.Add($"{lr.FormatProtocol()} ({lr.FormatPortsSummary()})");
                li.SubItems.Add(Utils.T("LAN / IP Rule", "Quy tắc IP / LAN"));
                li.SubItems.Add(!lr.Enabled
                    ? Utils.T("Disabled", "Đang tắt")
                    : (hasBlock && hasAllow
                        ? Utils.T("Mixed", "Chặn & Mở")
                        : (hasBlock ? Utils.T("Blocked", "Đang chặn") : Utils.T("Whitelist", "Cho phép"))));
                li.SubItems.Add(lr.Note);
                listIps.Items.Add(li);
            }

            listIps.EndUpdate();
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

        private void FilterDomains()
        {
            string q = txtDomainSearch.Text.Trim();
            if (q.Length == 0)
            {
                FilteredDomainEntries = AllDomainEntries;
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

            listDomains.SelectedIndices.Clear();
            listDomains.VirtualListSize = FilteredDomainEntries.Count;
            listDomains.Invalidate();

            bool active = ActiveConfig.Service.Blocklists.EnableBlocklists && ActiveConfig.Service.Blocklists.EnableHostsBlocklist;
            lblDomainStats.Text = Utils.T(
                $"{(active ? "Active" : "Disabled")}   |   Total: {AllDomainEntries.Count:N0}   |   Showing: {FilteredDomainEntries.Count:N0}",
                $"{(active ? "Đang bật" : "Đang tắt")}   |   Tổng: {AllDomainEntries.Count:N0}   |   Đang hiện: {FilteredDomainEntries.Count:N0}");
        }

        private void ListDomains_RetrieveVirtualItem(object? sender, RetrieveVirtualItemEventArgs e)
        {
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
                lineSet.Add(FilteredDomainEntries[idx].LineIndex);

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

            GlobalInstances.Controller.SetCustomHosts(string.Join("\n", kept));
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
            listInterfaces.BeginUpdate();
            listInterfaces.Items.Clear();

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
                    listInterfaces.Items.Add(li);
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
                listInterfaces.Items.Add(li);
            }

            listInterfaces.EndUpdate();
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
            listKernel.BeginUpdate();
            listKernel.Items.Clear();

            var cfg = ActiveConfig.Service;
            bool disabledMode = (Controller.GetCurrentMode() == FirewallMode.Disabled) || (Controller.GetCurrentMode() == FirewallMode.WindowsFirewall);

            var liRaw = new ListViewItem("Raw Socket Block") { Tag = "RAW_SOCKET" };
            liRaw.BackColor = cfg.EnableRawSocketBlock ? (disabledMode ? DisabledBgColor : BlockedBgColor) : DisabledBgColor;
            liRaw.SubItems.Add("ALE_RESOURCE_ASSIGNMENT V4/V6");
            liRaw.SubItems.Add("FWP_CONDITION_FLAG_IS_RAW_ENDPOINT");
            liRaw.SubItems.Add(cfg.EnableRawSocketBlock ? Utils.T("Enabled (Blocking)", "Đang bật (Chặn)") : Utils.T("Disabled (Unblocked)", "Đang tắt (Bỏ chặn)"));
            liRaw.SubItems.Add(Utils.T("Blocks unauthorized Raw Socket creation (unless granted RawSocketPermit).", "Chặn tiến trình tạo Raw Socket trái phép (trừ ngoại lệ có RawSocketPermit)."));
            listKernel.Items.Add(liRaw);

            var liPscan = new ListViewItem("Port Scanning Protection") { Tag = "PORT_SCAN" };
            liPscan.BackColor = cfg.EnablePortScanProtection ? (disabledMode ? DisabledBgColor : BlockedBgColor) : DisabledBgColor;
            liPscan.SubItems.Add("INBOUND_TRANSPORT_DISCARD V4/V6");
            liPscan.SubItems.Add("!IS_LOOPBACK & !IS_IPSEC_SECURED");
            liPscan.SubItems.Add(cfg.EnablePortScanProtection ? Utils.T("Enabled (Blocking)", "Đang bật (Chặn)") : Utils.T("Disabled (Unblocked)", "Đang tắt (Bỏ chặn)"));
            liPscan.SubItems.Add(Utils.T("Silently drops inbound port scan probes via WFP callout.", "Âm thầm hủy các gói tin dò quét cổng từ bên ngoài ở tầng Transport."));
            listKernel.Items.Add(liPscan);

            bool wsl2Allowed = cfg.ActiveProfile.HasSpecialException("WSL_2");
            var liWsl = new ListViewItem("WSL2 Interface Filter") { Tag = "WSL2_FLAG" };
            if (!wsl2Allowed)
                liWsl.BackColor = disabledMode ? DisabledBgColor : BlockedBgColor;
            liWsl.SubItems.Add("ALE_AUTH_* & ICMP_ERROR V4/V6");
            liWsl.SubItems.Add("LocalInterface (\"vEthernet (WSL)\")");
            liWsl.SubItems.Add(wsl2Allowed ? Utils.T("Whitelist (WSL_2)", "Cho phép (WSL_2)") : Utils.T("Blocked (In & Out)", "Đang chặn (Vào & Ra)"));
            liWsl.SubItems.Add(Utils.T("Controls all traffic on virtual WSL2 adapter.", "Chặn hoặc cho phép toàn bộ lưu lượng qua card ảo vEthernet (WSL)."));
            listKernel.Items.Add(liWsl);

            var liDefault = new ListViewItem("Default Fallback Block") { Tag = "DEFAULT_FALLBACK" };
            if (!disabledMode) liDefault.BackColor = BlockedBgColor;
            else liDefault.BackColor = DisabledBgColor;
            liDefault.SubItems.Add("ALE_AUTH_CONNECT & RECV_ACCEPT V4/V6");
            liDefault.SubItems.Add("Weight: DefaultBlock (3,000,000)");
            liDefault.SubItems.Add(Controller.GetCurrentMode().ToString());
            liDefault.SubItems.Add(Utils.T("Catch-all block for traffic not matched by any Allow rule.", "Chặn mặc định mọi kết nối Vào & Ra không có ngoại lệ cho phép."));
            listKernel.Items.Add(liDefault);

            listKernel.EndUpdate();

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
