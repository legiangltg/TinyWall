using DarkModeForms;
using pylorak.Windows;
using System;
using System.Collections.Generic;
using System.Drawing;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net;
using System.Windows.Forms;

namespace pylorak.TinyWall
{
    internal sealed class DashboardForm : Form
    {
        private readonly TinyWallController Controller;
        private readonly DarkModeCS? DarkMode;
        private readonly WmPaintFilter? MutedPaintFilter;
        private readonly WmPaintFilter? RecentPaintFilter;
        private readonly System.Windows.Forms.Timer RefreshTimer;

        private readonly Panel pnlStatusHeader;
        private readonly Label lblModeTitle;
        private readonly Label lblModeSub;
        private readonly Button btnCancelSnooze;
        private readonly ComboBox cmbProfile;
        private readonly Button btnApplyProfile;

        private readonly Label lblBandwidth;
        private readonly Label lblBlockedSummary;
        private readonly Label lblRulesSummary;
        private readonly Button btnOpenQueue;

        private readonly CheckBox chkBlockLanInRdp;
        private readonly CheckBox chkBlockInetInRdp;
        private readonly ComboBox cmbLanOutPolicy;
        private readonly ComboBox cmbInetOutPolicy;

        private readonly TabControl tabBottom;
        private readonly TabPage tabRecentBlocked;
        private readonly TabPage tabMutedApps;
        private readonly ListView listRecentBlocked;
        private string LastRecentSignature = string.Empty;

        private readonly ListView listMuted;
        private readonly Button btnUnmuteSelected;
        private readonly Button btnUnmuteAll;
        private readonly Label lblMutedHeader;

        private readonly Button[] modeButtons;
        private readonly FirewallMode[] modeValues =
        {
            FirewallMode.Normal,
            FirewallMode.Learning,
            FirewallMode.BlockAll,
            FirewallMode.WindowsFirewall
        };

        private bool suppressProfileChange;

        internal DashboardForm(TinyWallController controller)
        {
            Controller = controller;

            this.Text = Utils.T("TinyWall Control Center - Dashboard", "TinyWall - Bảng điều khiển trung tâm");
            this.Icon = Resources.Icons.firewall;
            this.StartPosition = FormStartPosition.CenterScreen;
            this.ClientSize = new Size(860, 650);
            this.MinimumSize = new Size(760, 560);
            Utils.SetRightToLeft(this);

            // Top status banner
            pnlStatusHeader = new Panel
            {
                Location = new Point(12, 12),
                Size = new Size(836, 66),
                Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right,
                BackColor = Color.FromArgb(30, 88, 56)
            };

            lblModeTitle = new Label
            {
                Location = new Point(14, 8),
                Size = new Size(460, 24),
                ForeColor = Color.White,
                BackColor = Color.Transparent,
                Font = new Font(this.Font.FontFamily, 11.5f, FontStyle.Bold),
                AutoEllipsis = true
            };

            lblModeSub = new Label
            {
                Location = new Point(14, 36),
                Size = new Size(460, 20),
                ForeColor = Color.Gainsboro,
                BackColor = Color.Transparent,
                AutoEllipsis = true
            };

            btnCancelSnooze = new Button
            {
                Text = Utils.T("Restore Normal Now", "Bật Normal ngay"),
                Location = new Point(482, 20),
                Size = new Size(134, 28),
                Anchor = AnchorStyles.Top | AnchorStyles.Right,
                Visible = false,
                UseVisualStyleBackColor = true
            };
            btnCancelSnooze.Click += (_, _) =>
            {
                Controller.CancelSnoozeFromUi();
                RefreshState();
            };

            var lblProf = new Label
            {
                Text = Utils.T("Profile:", "Hồ sơ:"),
                Location = new Point(626, 8),
                Size = new Size(100, 16),
                ForeColor = Color.White,
                BackColor = Color.Transparent,
                Anchor = AnchorStyles.Top | AnchorStyles.Right
            };
            cmbProfile = new ComboBox
            {
                Location = new Point(626, 28),
                Size = new Size(132, 23),
                DropDownStyle = ComboBoxStyle.DropDownList,
                Anchor = AnchorStyles.Top | AnchorStyles.Right
            };
            cmbProfile.SelectedIndexChanged += (_, _) =>
            {
                if (!suppressProfileChange && cmbProfile.SelectedItem is string p && !string.Equals(p, ActiveConfig.Service.ActiveProfileName, StringComparison.OrdinalIgnoreCase))
                {
                    Controller.SwitchActiveProfile(p);
                    RefreshState();
                }
            };
            btnApplyProfile = new Button
            {
                Text = Utils.T("Edit...", "Sửa..."),
                Location = new Point(764, 27),
                Size = new Size(60, 25),
                Anchor = AnchorStyles.Top | AnchorStyles.Right,
                UseVisualStyleBackColor = true
            };
            btnApplyProfile.Click += (_, _) =>
            {
                Controller.ShowProfilesManager();
                RefreshState();
            };

            pnlStatusHeader.Controls.AddRange(new Control[]
            {
                lblModeTitle, lblModeSub, btnCancelSnooze, lblProf, cmbProfile, btnApplyProfile
            });

            // Quick firewall modes strip
            var grpModes = new GroupBox
            {
                Text = Utils.T("Firewall Protection Modes (1-Click Switch)", "Chế độ bảo vệ tường lửa (Chuyển nhanh 1 lần bấm)"),
                Location = new Point(12, 86),
                Size = new Size(836, 68),
                Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right
            };

            string[] modeLabels =
            {
                Utils.T("Normal (Recommended)", "Normal (Khuyên dùng)"),
                Utils.T("Learning Mode", "Chế độ Học"),
                Utils.T("Block All", "Chặn tất cả"),
                Utils.T("Windows Default", "Tắt (Dùng WinFW)")
            };
            modeButtons = new Button[modeValues.Length];
            for (int i = 0; i < modeValues.Length; ++i)
            {
                FirewallMode m = modeValues[i];
                var btn = new Button
                {
                    Text = modeLabels[i],
                    Location = new Point(12 + i * 204, 24),
                    Size = new Size(198, 32),
                    UseVisualStyleBackColor = true
                };
                btn.Click += (_, _) =>
                {
                    Controller.SwitchModeFromUi(m);
                    RefreshState();
                };
                modeButtons[i] = btn;
                grpModes.Controls.Add(btn);
            }

            // Live overview + rule metrics
            var grpOverview = new GroupBox
            {
                Text = Utils.T("Live Traffic, Inbound / Outbound & Policy Overview", "Tổng quan Lưu lượng, Chiều Vào / Chiều Ra & Quy tắc"),
                Location = new Point(12, 162),
                Size = new Size(412, 178)
            };

            lblBandwidth = new Label { Location = new Point(14, 24), Size = new Size(384, 22), AutoEllipsis = true };
            lblBlockedSummary = new Label { Location = new Point(14, 52), Size = new Size(384, 40), AutoEllipsis = true };
            lblRulesSummary = new Label { Location = new Point(14, 96), Size = new Size(384, 40), AutoEllipsis = true };

            btnOpenQueue = new Button
            {
                Text = Utils.T("Pending Blocked Alerts (0)", "Hàng chờ Popup bị chặn (0)"),
                Location = new Point(14, 140),
                Size = new Size(232, 28),
                Enabled = false,
                UseVisualStyleBackColor = true
            };
            btnOpenQueue.Click += (_, _) =>
            {
                Controller.ShowPendingBlockedQueueNow();
                RefreshState();
            };

            var btnTestRule = new Button
            {
                Text = Utils.T("Test Rule...", "Thử quy tắc..."),
                Location = new Point(252, 140),
                Size = new Size(146, 28),
                UseVisualStyleBackColor = true
            };
            btnTestRule.Click += (_, _) => Controller.ShowRuleSimulator(owner: this);

            grpOverview.Controls.AddRange(new Control[]
            {
                lblBandwidth, lblBlockedSummary, lblRulesSummary, btnOpenQueue, btnTestRule
            });

            // Quick Actions console grid
            var grpActions = new GroupBox
            {
                Text = Utils.T("Consoles & Management Tools", "Công cụ quản lý & Giám sát"),
                Location = new Point(436, 162),
                Size = new Size(412, 178),
                Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right
            };

            var quickActions = new (string Label, Action Handler)[]
            {
                (Utils.T("⬇ Inbound Rules...", "⬇ Inbound Rules (Chiều Vào)..."), () => Controller.ShowBlockedManager(BlockedManagerForm.NAV_INBOUND)),
                (Utils.T("⬆ Outbound Rules...", "⬆ Outbound Rules (Chiều Ra)..."), () => Controller.ShowBlockedManager(BlockedManagerForm.NAV_OUTBOUND)),
                (Utils.T("Live Connections...", "Kết nối trực tiếp..."), () => Controller.ShowConnections()),
                (Utils.T("Connection History...", "Lịch sử kết nối..."), () => Controller.ShowConnectionHistory()),
                (Utils.T("Traffic && Block Stats...", "Thống kê lưu lượng..."), () => Controller.ShowStatistics()),
                (Utils.T("Schedules (In/Out)...", "Lịch trình (Vào/Ra)..."), () => Controller.ShowSchedules()),
                (Utils.T("LAN && Remote Ports...", "Mạng LAN && Cổng Remote..."), () => Controller.ShowLanManager()),
                (Utils.T("Edit Blocklists...", "Soạn Blocklists..."), () => Controller.ShowBlocklistEditor()),
                (Utils.T("Interfaces && Kernel...", "Card mạng && Cờ Kernel..."), () => Controller.ShowBlockedManager(BlockedManagerForm.NAV_KERNEL)),
                (Utils.T("Settings...", "Cài đặt hệ thống..."), () => Controller.ShowSettings())
            };

            for (int i = 0; i < quickActions.Length; ++i)
            {
                int col = i % 2;
                int row = i / 2;
                var qa = quickActions[i];
                var btn = new Button
                {
                    Text = qa.Label,
                    Location = new Point(12 + col * 196, 22 + row * 29),
                    Size = new Size(188, 26),
                    UseVisualStyleBackColor = true
                };
                btn.Click += (_, _) =>
                {
                    qa.Handler();
                    RefreshState();
                };
                grpActions.Controls.Add(btn);
            }

            // Quick Scope Policies (LAN / Internet In & Out)
            var grpScopePolicies = new GroupBox
            {
                Text = Utils.T("LAN / Internet Policies (Inbound Keep-RDP & Outbound Exception Scopes)", "Chính sách Chặn LAN / Internet (Giữ RDP Chiều Vào & Ngoại lệ theo Rule Chiều Ra)"),
                Location = new Point(12, 346),
                Size = new Size(836, 84),
                Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right
            };

            chkBlockLanInRdp = new CheckBox
            {
                Text = Utils.T("⬇ Block LAN Inbound (Keep RDP 3389)", "⬇ Chặn LAN chiều Vào (giữ RDP)"),
                Location = new Point(14, 22),
                AutoSize = true,
                UseVisualStyleBackColor = true
            };
            chkBlockLanInRdp.CheckedChanged += (_, _) =>
            {
                if (!suppressProfileChange)
                    Controller.ApplyDirectionalScopePolicies(blockLanInKeepRdp: chkBlockLanInRdp.Checked);
            };

            chkBlockInetInRdp = new CheckBox
            {
                Text = Utils.T("⬇ Block Internet Inbound (Keep RDP 3389)", "⬇ Chặn Internet chiều Vào (giữ RDP)"),
                Location = new Point(14, 48),
                AutoSize = true,
                UseVisualStyleBackColor = true
            };
            chkBlockInetInRdp.CheckedChanged += (_, _) =>
            {
                if (!suppressProfileChange)
                    Controller.ApplyDirectionalScopePolicies(blockInetInKeepRdp: chkBlockInetInRdp.Checked);
            };

            var lblLanOutP = new Label
            {
                Text = Utils.T("⬆ LAN Outbound:", "⬆ Chặn LAN chiều Ra:"),
                Location = new Point(360, 23),
                AutoSize = true
            };
            cmbLanOutPolicy = new ComboBox
            {
                Location = new Point(518, 20),
                Width = 304,
                DropDownStyle = ComboBoxStyle.DropDownList,
                Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right
            };
            cmbLanOutPolicy.Items.AddRange(new object[]
            {
                Utils.T("Off (Default rules)", "Tắt (Theo rule mặc định)"),
                Utils.T("Block LAN Outbound (With Rule Exceptions)", "Chặn LAN chiều Ra có ngoại lệ (theo Rule)"),
                Utils.T("Block LAN Outbound (Strict - Block All)", "Chặn LAN chiều Ra (Chặn hết)")
            });
            cmbLanOutPolicy.SelectedIndexChanged += (_, _) =>
            {
                if (!suppressProfileChange && (cmbLanOutPolicy.SelectedIndex >= 0))
                    Controller.ApplyDirectionalScopePolicies(lanOut: (OutboundBlockScopePolicy)cmbLanOutPolicy.SelectedIndex);
            };

            var lblInetOutP = new Label
            {
                Text = Utils.T("⬆ Internet Outbound:", "⬆ Chặn Internet chiều Ra:"),
                Location = new Point(360, 50),
                AutoSize = true
            };
            cmbInetOutPolicy = new ComboBox
            {
                Location = new Point(518, 47),
                Width = 304,
                DropDownStyle = ComboBoxStyle.DropDownList,
                Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right
            };
            cmbInetOutPolicy.Items.AddRange(new object[]
            {
                Utils.T("Off (Default rules)", "Tắt (Theo rule mặc định)"),
                Utils.T("Block Internet Outbound (With Rule Exceptions)", "Chặn Internet chiều Ra có ngoại lệ (theo Rule)"),
                Utils.T("Block Internet Outbound (Strict - Block All)", "Chặn Internet chiều Ra (Chặn hết)")
            });
            cmbInetOutPolicy.SelectedIndexChanged += (_, _) =>
            {
                if (!suppressProfileChange && (cmbInetOutPolicy.SelectedIndex >= 0))
                    Controller.ApplyDirectionalScopePolicies(inetOut: (OutboundBlockScopePolicy)cmbInetOutPolicy.SelectedIndex);
            };

            grpScopePolicies.Controls.AddRange(new Control[]
            {
                chkBlockLanInRdp, chkBlockInetInRdp, lblLanOutP, cmbLanOutPolicy, lblInetOutP, cmbInetOutPolicy
            });

            // Bottom tabbed workspace: Recent Blocked Activity + Session Muted Popup Alerts
            tabBottom = new TabControl
            {
                Location = new Point(12, 438),
                Size = new Size(836, 162),
                Anchor = AnchorStyles.Top | AnchorStyles.Bottom | AnchorStyles.Left | AnchorStyles.Right
            };

            tabRecentBlocked = new TabPage(Utils.T("✖ Recent Blocked (Last 5 mins)", "✖ Kết nối bị chặn gần đây (5 phút)"));
            tabMutedApps = new TabPage(Utils.T("🔇 Muted Popup Apps (0)", "🔇 App tắt nhắc Popup (0)"));

            listRecentBlocked = new ListView
            {
                Location = new Point(8, 8),
                Size = new Size(666, 120),
                Anchor = AnchorStyles.Top | AnchorStyles.Bottom | AnchorStyles.Left | AnchorStyles.Right,
                View = View.Details,
                FullRowSelect = true,
                GridLines = true,
                HideSelection = false,
                MultiSelect = false
            };
            listRecentBlocked.Columns.Add(Utils.T("Time", "Giờ"), 72);
            listRecentBlocked.Columns.Add(Utils.T("Dir", "Chiều"), 74);
            listRecentBlocked.Columns.Add(Utils.T("Application", "Ứng dụng"), 165);
            listRecentBlocked.Columns.Add(Utils.T("Proto : Port", "Giao thức : Cổng"), 115);
            listRecentBlocked.Columns.Add(Utils.T("Remote IP", "IP đối tác"), 145);
            listRecentBlocked.Columns.Add(Utils.T("Hits", "Số lần"), 60);
            Utils.SetDoubleBuffering(listRecentBlocked, true);

            var btnRecentTest = new Button
            {
                Text = Utils.T("Test Selected...", "Thử quy tắc..."),
                Location = new Point(682, 8),
                Size = new Size(138, 28),
                Anchor = AnchorStyles.Top | AnchorStyles.Right,
                Enabled = false,
                UseVisualStyleBackColor = true
            };
            btnRecentTest.Click += (_, _) => OpenSelectedRecentInSimulator();

            var btnRecentRules = new Button
            {
                Text = Utils.T("Open Rules...", "Mở Quy tắc..."),
                Location = new Point(682, 42),
                Size = new Size(138, 28),
                Anchor = AnchorStyles.Top | AnchorStyles.Right,
                Enabled = false,
                UseVisualStyleBackColor = true
            };
            btnRecentRules.Click += (_, _) => OpenSelectedRecentRulesManager();

            var btnRecentCopy = new Button
            {
                Text = Utils.T("Copy App / IP", "Chép App / IP"),
                Location = new Point(682, 76),
                Size = new Size(138, 28),
                Anchor = AnchorStyles.Top | AnchorStyles.Right,
                Enabled = false,
                UseVisualStyleBackColor = true
            };
            btnRecentCopy.Click += (_, _) => CopySelectedRecentInfo();

            listRecentBlocked.SelectedIndexChanged += (_, _) =>
            {
                bool hasSel = listRecentBlocked.SelectedItems.Count == 1;
                btnRecentTest.Enabled = hasSel;
                btnRecentRules.Enabled = hasSel;
                btnRecentCopy.Enabled = hasSel;
            };
            listRecentBlocked.DoubleClick += (_, _) => OpenSelectedRecentInSimulator();

            var ctxRecent = new ContextMenuStrip();
            var mnuRecentTest = new ToolStripMenuItem(Utils.T("Test in Rule Simulator...", "Kiểm tra trong Thử quy tắc..."), Resources.Icons.info, (_, _) => OpenSelectedRecentInSimulator());
            var mnuRecentRules = new ToolStripMenuItem(Utils.T("Open Matching Rules Tab...", "Mở tab quy tắc tương ứng..."), Resources.Icons.manage, (_, _) => OpenSelectedRecentRulesManager());
            var mnuRecentCopy = new ToolStripMenuItem(Utils.T("Copy App && IP:Port", "Sao chép App && IP:Cổng"), null, (_, _) => CopySelectedRecentInfo());
            ctxRecent.Items.AddRange(new ToolStripItem[] { mnuRecentTest, mnuRecentRules, new ToolStripSeparator(), mnuRecentCopy });
            ctxRecent.Opening += (_, ce) =>
            {
                if (listRecentBlocked.SelectedItems.Count != 1)
                    ce.Cancel = true;
            };
            listRecentBlocked.ContextMenuStrip = ctxRecent;

            tabRecentBlocked.Controls.AddRange(new Control[]
            {
                listRecentBlocked, btnRecentTest, btnRecentRules, btnRecentCopy
            });

            lblMutedHeader = new Label
            {
                Location = new Point(8, 8),
                Size = new Size(640, 18),
                AutoEllipsis = true
            };

            listMuted = new ListView
            {
                Location = new Point(8, 30),
                Size = new Size(666, 98),
                Anchor = AnchorStyles.Top | AnchorStyles.Bottom | AnchorStyles.Left | AnchorStyles.Right,
                View = View.Details,
                FullRowSelect = true,
                GridLines = true,
                HideSelection = false,
                MultiSelect = true
            };
            listMuted.Columns.Add(Utils.T("Application", "Ứng dụng"), 180);
            listMuted.Columns.Add(Utils.T("Executable Path", "Đường dẫn tệp"), 460);
            Utils.SetDoubleBuffering(listMuted, true);

            btnUnmuteSelected = new Button
            {
                Text = Utils.T("Unmute Selected", "Bật nhắc lại chọn"),
                Location = new Point(682, 30),
                Size = new Size(138, 28),
                Anchor = AnchorStyles.Top | AnchorStyles.Right,
                Enabled = false,
                UseVisualStyleBackColor = true
            };
            btnUnmuteSelected.Click += (_, _) =>
            {
                foreach (ListViewItem li in listMuted.SelectedItems)
                {
                    if (li.Tag is string path)
                        Controller.UnmuteBlockedApp(path);
                }
                RefreshState();
            };

            btnUnmuteAll = new Button
            {
                Text = Utils.T("Unmute All", "Bật nhắc tất cả"),
                Location = new Point(682, 66),
                Size = new Size(138, 28),
                Anchor = AnchorStyles.Top | AnchorStyles.Right,
                Enabled = false,
                UseVisualStyleBackColor = true
            };
            btnUnmuteAll.Click += (_, _) =>
            {
                Controller.ClearMutedBlockedApps();
                RefreshState();
            };

            listMuted.SelectedIndexChanged += (_, _) => btnUnmuteSelected.Enabled = listMuted.SelectedItems.Count > 0;
            tabMutedApps.Controls.AddRange(new Control[] { lblMutedHeader, listMuted, btnUnmuteSelected, btnUnmuteAll });

            tabBottom.TabPages.AddRange(new TabPage[] { tabRecentBlocked, tabMutedApps });

            var btnRefresh = new Button
            {
                Text = Utils.T("Refresh", "Làm mới"),
                Location = new Point(656, 608),
                Size = new Size(92, 30),
                Anchor = AnchorStyles.Bottom | AnchorStyles.Right,
                UseVisualStyleBackColor = true
            };
            btnRefresh.Click += (_, _) => RefreshState();

            var btnClose = new Button
            {
                Text = Utils.T("Close", "Đóng"),
                Location = new Point(756, 608),
                Size = new Size(92, 30),
                Anchor = AnchorStyles.Bottom | AnchorStyles.Right,
                DialogResult = DialogResult.Cancel,
                UseVisualStyleBackColor = true
            };
            btnClose.Click += (_, _) => this.Close();

            this.CancelButton = btnClose;
            this.Controls.AddRange(new Control[]
            {
                pnlStatusHeader, grpModes, grpOverview, grpActions, grpScopePolicies, tabBottom, btnRefresh, btnClose
            });

            if (Utils.IsDarkModeActive(ActiveConfig.Controller))
            {
                DarkMode = new DarkModeCS(this, false) { ColorMode = DarkModeCS.DisplayMode.DarkMode };
                MutedPaintFilter = new WmPaintFilter(listMuted);
                RecentPaintFilter = new WmPaintFilter(listRecentBlocked);
            }

            RefreshTimer = new System.Windows.Forms.Timer { Interval = 1500 };
            RefreshTimer.Tick += (_, _) => RefreshLiveMetricsOnly();
            RefreshTimer.Start();

            this.FormClosed += (_, _) => RefreshTimer.Stop();
            RefreshState();
        }

        internal void RefreshState()
        {
            if (IsDisposed)
                return;

            FirewallMode mode = Controller.GetCurrentMode();
            pnlStatusHeader.BackColor = mode switch
            {
                FirewallMode.Normal => Color.FromArgb(30, 102, 58),
                FirewallMode.Learning => Color.FromArgb(24, 92, 160),
                FirewallMode.LanOnly => Color.FromArgb(148, 92, 18),
                FirewallMode.AllowOutgoing => Color.FromArgb(140, 74, 24),
                FirewallMode.BlockAll => Color.FromArgb(165, 36, 36),
                _ => Color.FromArgb(74, 78, 84)
            };

            string modeLabel = mode switch
            {
                FirewallMode.Normal => Resources.Messages.FirewallModeNormal,
                FirewallMode.AllowOutgoing => Resources.Messages.FirewallModeAllowOut,
                FirewallMode.BlockAll => Resources.Messages.FirewallModeBlockAll,
                FirewallMode.LanOnly => Utils.T("LAN Only (Internet In & Out Blocked)", "Chỉ mạng LAN (Chặn Internet Vào & Ra)"),
                FirewallMode.Learning => Resources.Messages.FirewallModeLearn,
                FirewallMode.WindowsFirewall => Utils.T("Disabled (Default Windows Firewall)", "Đã tắt (Dùng Windows Firewall mặc định)"),
                FirewallMode.Disabled => Resources.Messages.FirewallModeDisabled,
                _ => Resources.Messages.FirewallModeUnknown
            };

            TimeSpan? snoozeRem = Controller.GetSnoozeRemaining();
            if (snoozeRem.HasValue && (snoozeRem.Value.TotalSeconds > 0))
            {
                lblModeTitle.Text = $"{Utils.T("Mode", "Chế độ")}: {modeLabel}  [Snooze: {Math.Max(1, (int)Math.Ceiling(snoozeRem.Value.TotalMinutes))}m]";
                btnCancelSnooze.Visible = true;
            }
            else
            {
                lblModeTitle.Text = $"{Utils.T("Protection Mode", "Chế độ bảo vệ")}: {modeLabel}";
                btnCancelSnooze.Visible = false;
            }

            string popupIn = ActiveConfig.Controller.NotifyOnBlockedInbound ? Utils.T("ON", "BẬT") : Utils.T("OFF", "TẮT");
            string popupOut = ActiveConfig.Controller.NotifyOnBlockedApp ? Utils.T("ON", "BẬT") : Utils.T("OFF", "TẮT");
            lblModeSub.Text = Utils.T(
                $"Profile: {ActiveConfig.Service.ActiveProfileName}  |  Popup ⬇In: {popupIn} / ⬆Out: {popupOut}",
                $"Hồ sơ: {ActiveConfig.Service.ActiveProfileName}  |  Popup ⬇Vào: {popupIn} / ⬆Ra: {popupOut}");

            for (int i = 0; i < modeValues.Length; ++i)
            {
                bool active = (modeValues[i] == mode);
                modeButtons[i].Font = new Font(this.Font, active ? FontStyle.Bold : FontStyle.Regular);
            }

            var prof = ActiveConfig.Service.ActiveProfile;
            suppressProfileChange = true;
            try
            {
                cmbProfile.Items.Clear();
                foreach (var p in ActiveConfig.Service.Profiles)
                    cmbProfile.Items.Add(p.ProfileName);
                int idx = cmbProfile.FindStringExact(ActiveConfig.Service.ActiveProfileName);
                if (idx >= 0)
                    cmbProfile.SelectedIndex = idx;

                chkBlockLanInRdp.Checked = prof.BlockLanInboundKeepRdp;
                chkBlockInetInRdp.Checked = prof.BlockInternetInboundKeepRdp;
                cmbLanOutPolicy.SelectedIndex = (int)prof.LanOutboundBlockPolicy;
                cmbInetOutPolicy.SelectedIndex = (int)prof.InternetOutboundBlockPolicy;
            }
            finally
            {
                suppressProfileChange = false;
            }
            int enabledScheds = prof.ScheduledRules.Count(s => s.Enabled);
            int enabledLan = prof.LanRules.Count(l => l.Enabled);
            string blState = ActiveConfig.Service.Blocklists.EnableBlocklists ? Utils.T("ON", "BẬT") : Utils.T("OFF", "TẮT");
            lblRulesSummary.Text = Utils.T(
                $"Active rules: {prof.AppExceptions.Count} App exceptions, {enabledLan} IP/Port rules, {enabledScheds} Schedules, Blocklists: {blState}",
                $"Quy tắc đang nạp: {prof.AppExceptions.Count} Ngoại lệ App, {enabledLan} quy tắc IP/Port, {enabledScheds} Lịch trình, Blocklists: {blState}");

            // Muted apps list
            var muted = Controller.GetMutedBlockedApps();
            listMuted.BeginUpdate();
            listMuted.Items.Clear();
            foreach (string appPath in muted)
            {
                var li = new ListViewItem(Path.GetFileName(appPath)) { Tag = appPath };
                li.SubItems.Add(appPath);
                listMuted.Items.Add(li);
            }
            listMuted.EndUpdate();
            lblMutedHeader.Text = muted.Count == 0
                ? Utils.T("No muted apps. All unallowed blocked alerts follow your notification settings.", "Không có ứng dụng nào bị tắt nhắc popup trong phiên này.")
                : Utils.T($"{muted.Count} app(s) are currently muted from popup alerts in this session.", $"Đang tắt nhắc popup cho {muted.Count} ứng dụng trong phiên làm việc hiện tại.");
            btnUnmuteSelected.Enabled = false;
            btnUnmuteAll.Enabled = muted.Count > 0;
            tabMutedApps.Text = Utils.T($"🔇 Muted Popup Apps ({muted.Count})", $"🔇 App tắt nhắc Popup ({muted.Count})");

            RefreshLiveMetricsOnly();
        }

        private sealed class RecentBlockedRowTag
        {
            public string AppPath { get; set; } = string.Empty;
            public string RemoteIp { get; set; } = string.Empty;
            public int Port { get; set; }
            public bool IsInbound { get; set; }
            public Protocol Protocol { get; set; } = Protocol.TCP;
        }

        private RecentBlockedRowTag? GetSelectedRecentTag() =>
            (listRecentBlocked.SelectedItems.Count == 1) ? (listRecentBlocked.SelectedItems[0].Tag as RecentBlockedRowTag) : null;

        private void OpenSelectedRecentInSimulator()
        {
            var tag = GetSelectedRecentTag();
            if (tag == null)
                return;
            Controller.ShowRuleSimulator(tag.AppPath, tag.RemoteIp, tag.Port, tag.IsInbound, tag.Protocol, owner: this);
        }

        private void OpenSelectedRecentRulesManager()
        {
            var tag = GetSelectedRecentTag();
            if (tag == null)
                return;
            Controller.ShowBlockedManager(tag.IsInbound ? BlockedManagerForm.NAV_INBOUND : BlockedManagerForm.NAV_OUTBOUND);
            RefreshState();
        }

        private void CopySelectedRecentInfo()
        {
            var tag = GetSelectedRecentTag();
            if (tag == null)
                return;
            try
            {
                string target = !string.IsNullOrEmpty(tag.RemoteIp)
                    ? $"{tag.Protocol} {tag.RemoteIp}:{tag.Port}"
                    : $"{tag.Protocol} :{tag.Port}";
                Clipboard.SetText($"{tag.AppPath}\r\n{target}");
            }
            catch { }
        }

        private void RefreshLiveMetricsOnly()
        {
            if (IsDisposed)
                return;

            Controller.GetTrafficRatesSnapshot(out long rxRate, out long txRate);
            lblBandwidth.Text = Utils.T(
                $"Live Bandwidth:  ⬇ In: {FormatRate(rxRate)}    |    ⬆ Out: {FormatRate(txRate)}",
                $"Băng thông trực tiếp:  ⬇ Vào: {FormatRate(rxRate)}    |    ⬆ Ra: {FormatRate(txRate)}");

            int recentDropsIn = 0;
            int recentDropsOut = 0;
            int recentAllows = 0;
            var recentGroups = new Dictionary<string, (DateTime Latest, FirewallLogEntry Sample, string IpStr, int Port, int Hits)>(StringComparer.OrdinalIgnoreCase);

            try
            {
                var logResp = GlobalInstances.Controller.BeginReadFwLog().Response;
                var entries = pylorak.TinyWall.Controller.EndReadFwLog(logResp);
                DateTime cutoff = DateTime.Now.AddMinutes(-5);
                foreach (var e in entries)
                {
                    if (e.Timestamp < cutoff)
                        continue;
                    if (e.Event == FirewallLogEvent.ClassifyDrop)
                    {
                        if (e.Direction == RuleDirection.In) recentDropsIn++;
                        else if (e.Direction == RuleDirection.Out) recentDropsOut++;

                        string ipText = string.Empty;
                        if (e.RemoteIp != null)
                        {
                            var ipObj = new IPAddress(e.RemoteIp);
                            if (ipObj.IsIPv4MappedToIPv6)
                                ipObj = ipObj.MapToIPv4();
                            ipText = ipObj.ToString();
                        }
                        bool isIn = (e.Direction == RuleDirection.In);
                        int port = isIn ? (e.LocalPort > 0 ? e.LocalPort : e.RemotePort) : (e.RemotePort > 0 ? e.RemotePort : e.LocalPort);
                        string app = e.AppPath ?? string.Empty;
                        string key = $"{app}|{isIn}|{e.Protocol}|{ipText}|{port}";
                        if (recentGroups.TryGetValue(key, out var g))
                            recentGroups[key] = (e.Timestamp > g.Latest ? e.Timestamp : g.Latest, e.Timestamp >= g.Latest ? e : g.Sample, ipText, port, g.Hits + 1);
                        else
                            recentGroups[key] = (e.Timestamp, e, ipText, port, 1);
                    }
                    else if (e.Event == FirewallLogEvent.ClassifyAllow)
                    {
                        recentAllows++;
                    }
                }
            }
            catch { }

            lblBlockedSummary.Text = Utils.T(
                $"Last 5 mins firewall buffer:  ✖ Blocked ⬇In: {recentDropsIn}  |  ✖ Blocked ⬆Out: {recentDropsOut}  |  ✔ Allowed: {recentAllows}",
                $"Log tường lửa 5 phút gần nhất:  ✖ Chặn ⬇Vào: {recentDropsIn}  |  ✖ Chặn ⬆Ra: {recentDropsOut}  |  ✔ Cho phép: {recentAllows}");

            var topRows = recentGroups.Values
                .OrderByDescending(r => r.Latest)
                .Take(25)
                .ToList();
            tabRecentBlocked.Text = Utils.T($"✖ Recent Blocked ({topRows.Count})", $"✖ Bị chặn gần đây ({topRows.Count})");
            string sig = string.Join(";", topRows.Select(r => $"{r.Latest.Ticks}:{r.Hits}:{r.Sample.AppPath}:{r.IpStr}:{r.Port}"));
            if (!string.Equals(sig, LastRecentSignature, StringComparison.Ordinal))
            {
                LastRecentSignature = sig;
                listRecentBlocked.BeginUpdate();
                listRecentBlocked.Items.Clear();
                foreach (var r in topRows)
                {
                    bool isIn = (r.Sample.Direction == RuleDirection.In);
                    string appName = string.IsNullOrEmpty(r.Sample.AppPath)
                        ? Utils.T("System / Unknown", "Hệ thống / Không rõ")
                        : Path.GetFileName(r.Sample.AppPath);
                    string dirText = isIn ? Utils.T("⬇ Inbound", "⬇ Vào") : Utils.T("⬆ Outbound", "⬆ Ra");
                    string protoPort = r.Port > 0 ? $"{r.Sample.Protocol} :{r.Port}" : r.Sample.Protocol.ToString();
                    var li = new ListViewItem(r.Latest.ToString("HH:mm:ss", CultureInfo.CurrentCulture))
                    {
                        Tag = new RecentBlockedRowTag
                        {
                            AppPath = r.Sample.AppPath ?? string.Empty,
                            RemoteIp = r.IpStr,
                            Port = r.Port,
                            IsInbound = isIn,
                            Protocol = r.Sample.Protocol
                        }
                    };
                    li.SubItems.Add(dirText);
                    li.SubItems.Add(appName);
                    li.SubItems.Add(protoPort);
                    li.SubItems.Add(string.IsNullOrEmpty(r.IpStr) ? "*" : r.IpStr);
                    li.SubItems.Add($"x{r.Hits}");
                    listRecentBlocked.Items.Add(li);
                }
                listRecentBlocked.EndUpdate();
            }

            int qCount = Controller.PendingBlockedQueueCount;
            btnOpenQueue.Text = Utils.T($"Review Pending Blocked Alerts ({qCount})", $"Xem hàng chờ Popup bị chặn ({qCount})");
            btnOpenQueue.Enabled = qCount > 0;
        }

        private static string FormatRate(long bytesPerSec)
        {
            float kb = bytesPerSec / 1024f;
            float mb = kb / 1024f;
            if (mb >= 1f)
                return string.Format(CultureInfo.CurrentCulture, "{0:0.00} MiB/s", mb);
            return string.Format(CultureInfo.CurrentCulture, "{0:0.0} KiB/s", kb);
        }
    }
}
