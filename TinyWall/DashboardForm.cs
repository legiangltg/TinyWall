using DarkModeForms;
using pylorak.Windows;
using System;
using System.Collections.Generic;
using System.Drawing;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Windows.Forms;

namespace pylorak.TinyWall
{
    internal sealed class DashboardForm : Form
    {
        private readonly TinyWallController Controller;
        private readonly DarkModeCS? DarkMode;
        private readonly WmPaintFilter? MutedPaintFilter;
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

        private readonly ListView listMuted;
        private readonly Button btnUnmuteSelected;
        private readonly Button btnUnmuteAll;
        private readonly Label lblMutedHeader;

        private readonly Button[] modeButtons;
        private readonly FirewallMode[] modeValues =
        {
            FirewallMode.Normal,
            FirewallMode.Learning,
            FirewallMode.LanOnly,
            FirewallMode.AllowOutgoing,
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
            this.ClientSize = new Size(860, 560);
            this.MinimumSize = new Size(760, 500);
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
                Utils.T("LAN Only", "Chỉ mạng LAN"),
                Utils.T("Allow Out / Block In", "Mở Ra / Chặn Vào"),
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
                    Location = new Point(12 + i * 136, 24),
                    Size = new Size(130, 32),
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
                (Utils.T("Rules && Block Manager...", "Quản lý Quy tắc && Chặn..."), () => Controller.ShowBlockedManager(0)),
                (Utils.T("Live Connections...", "Kết nối trực tiếp..."), () => Controller.ShowConnections()),
                (Utils.T("Connection History...", "Lịch sử kết nối..."), () => Controller.ShowConnectionHistory()),
                (Utils.T("Traffic && Block Stats...", "Thống kê lưu lượng..."), () => Controller.ShowStatistics()),
                (Utils.T("Schedules (In/Out)...", "Lịch trình (Vào/Ra)..."), () => Controller.ShowSchedules()),
                (Utils.T("LAN Manager...", "Quản lý mạng LAN..."), () => Controller.ShowLanManager()),
                (Utils.T("Edit Blocklists...", "Soạn Blocklists..."), () => Controller.ShowBlocklistEditor()),
                (Utils.T("Default Remote Ports...", "Cổng Remote mặc định..."), () => Controller.ShowFirstRunPorts()),
                (Utils.T("Whitelist Running App...", "Mở chặn App đang chạy..."), () => Controller.ShowWhitelistByProcess()),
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

            // Muted popup apps panel
            var grpMuted = new GroupBox
            {
                Text = Utils.T("Session Muted Popup Alerts (Apps silenced during this session)", "Ứng dụng đang tắt nhắc Popup trong phiên làm việc"),
                Location = new Point(12, 348),
                Size = new Size(836, 162),
                Anchor = AnchorStyles.Top | AnchorStyles.Bottom | AnchorStyles.Left | AnchorStyles.Right
            };

            lblMutedHeader = new Label
            {
                Location = new Point(12, 20),
                Size = new Size(570, 20),
                AutoEllipsis = true
            };

            listMuted = new ListView
            {
                Location = new Point(12, 44),
                Size = new Size(654, 106),
                Anchor = AnchorStyles.Top | AnchorStyles.Bottom | AnchorStyles.Left | AnchorStyles.Right,
                View = View.Details,
                FullRowSelect = true,
                GridLines = true,
                HideSelection = false,
                MultiSelect = true
            };
            listMuted.Columns.Add(Utils.T("Application", "Ứng dụng"), 180);
            listMuted.Columns.Add(Utils.T("Executable Path", "Đường dẫn tệp"), 450);
            Utils.SetDoubleBuffering(listMuted, true);

            btnUnmuteSelected = new Button
            {
                Text = Utils.T("Unmute Selected", "Bật nhắc lại mục chọn"),
                Location = new Point(676, 44),
                Size = new Size(148, 30),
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
                Text = Utils.T("Unmute All", "Bật nhắc lại tất cả"),
                Location = new Point(676, 82),
                Size = new Size(148, 30),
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
            grpMuted.Controls.AddRange(new Control[] { lblMutedHeader, listMuted, btnUnmuteSelected, btnUnmuteAll });

            var btnRefresh = new Button
            {
                Text = Utils.T("Refresh", "Làm mới"),
                Location = new Point(656, 518),
                Size = new Size(92, 30),
                Anchor = AnchorStyles.Bottom | AnchorStyles.Right,
                UseVisualStyleBackColor = true
            };
            btnRefresh.Click += (_, _) => RefreshState();

            var btnClose = new Button
            {
                Text = Utils.T("Close", "Đóng"),
                Location = new Point(756, 518),
                Size = new Size(92, 30),
                Anchor = AnchorStyles.Bottom | AnchorStyles.Right,
                DialogResult = DialogResult.Cancel,
                UseVisualStyleBackColor = true
            };
            btnClose.Click += (_, _) => this.Close();

            this.CancelButton = btnClose;
            this.Controls.AddRange(new Control[]
            {
                pnlStatusHeader, grpModes, grpOverview, grpActions, grpMuted, btnRefresh, btnClose
            });

            if (Utils.IsDarkModeActive(ActiveConfig.Controller))
            {
                DarkMode = new DarkModeCS(this, false) { ColorMode = DarkModeCS.DisplayMode.DarkMode };
                MutedPaintFilter = new WmPaintFilter(listMuted);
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
            string lanText = ActiveConfig.Service.ActiveProfile.AllowLocalSubnet ? Utils.T("Allow LAN", "Mở LAN") : Utils.T("Strict LAN", "Siết LAN");
            lblModeSub.Text = Utils.T(
                $"Profile: {ActiveConfig.Service.ActiveProfileName}  |  Popup ⬇In: {popupIn} / ⬆Out: {popupOut}  |  {lanText}",
                $"Hồ sơ: {ActiveConfig.Service.ActiveProfileName}  |  Popup ⬇Vào: {popupIn} / ⬆Ra: {popupOut}  |  {lanText}");

            for (int i = 0; i < modeValues.Length; ++i)
            {
                bool active = (modeValues[i] == mode);
                modeButtons[i].Font = new Font(this.Font, active ? FontStyle.Bold : FontStyle.Regular);
            }

            suppressProfileChange = true;
            try
            {
                cmbProfile.Items.Clear();
                foreach (var p in ActiveConfig.Service.Profiles)
                    cmbProfile.Items.Add(p.ProfileName);
                int idx = cmbProfile.FindStringExact(ActiveConfig.Service.ActiveProfileName);
                if (idx >= 0)
                    cmbProfile.SelectedIndex = idx;
            }
            finally
            {
                suppressProfileChange = false;
            }

            var prof = ActiveConfig.Service.ActiveProfile;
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

            RefreshLiveMetricsOnly();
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
