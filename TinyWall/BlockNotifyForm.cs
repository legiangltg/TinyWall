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
        AllowAll = 1,
        Allow5Minutes = 2,
        HardBlock = 3,
        IgnoreApp = 4,
        ApplyCustomRule = 5,
        OpenRulesManager = 6,
        AllowCurrentDirOnly = 7,
        BlockCurrentDirOnly = 8,
        Snooze2Minutes = 9,
        QueuePrev = 10,
        QueueNext = 11
    }

    internal enum PopupRuleScope
    {
        App = 0,
        Ip = 1,
        Port = 2,
        AppAndIp = 3,
        AppAndPort = 4,
        IpAndPort = 5,
        AppAndIpAndPort = 6
    }

    internal sealed class BlockNotifyForm : Form
    {
        private sealed class ScopeOption
        {
            public PopupRuleScope Scope { get; }
            public string Label { get; }
            public bool Available { get; }

            public ScopeOption(PopupRuleScope scope, string label, bool available)
            {
                Scope = scope;
                Label = label;
                Available = available;
            }

            public override string ToString() => Label;
        }

        private sealed class DirectionOption
        {
            public RuleDirection Direction { get; }
            public string Label { get; }

            public DirectionOption(RuleDirection direction, string label)
            {
                Direction = direction;
                Label = label;
            }

            public override string ToString() => Label;
        }

        private sealed class PortChoiceOption
        {
            public int Port { get; }
            public bool IsLocal { get; }
            public string Label { get; }

            public PortChoiceOption(int port, bool isLocal, string label)
            {
                Port = port;
                IsLocal = isLocal;
                Label = label;
            }

            public override string ToString() => Label;
        }

        private static readonly HttpClient GeoIpHttpClient = new() { Timeout = TimeSpan.FromSeconds(3) };

        private readonly System.Windows.Forms.Timer CloseTimer;
        private readonly CancellationTokenSource LookupCts = new();
        private int RemainingSeconds = 25;
        private readonly Button btnDismiss;
        private readonly Label lblDomain;
        private readonly Label lblGeo;
        private readonly Label lblPreview;
        private readonly ComboBox cmbScope;
        private readonly ComboBox cmbDirection;
        private readonly ComboBox cmbPort;
        private readonly CheckBox? chkApplyServiceOnly;
        private readonly CheckBox chkSaveAsDefault;
        private readonly Button btnSaveDefaultNow;
        private readonly Button btnRuleAllow;
        private readonly Button btnRuleBlock;
        private readonly ToolTip tip;
        private readonly DarkModeCS? DarkMode;

        private readonly string RawAppPath;
        private readonly string AppDisplayName;
        private readonly string RemoteIpText;
        private readonly Protocol ConnProtocol;
        private readonly bool HasValidApp;
        private readonly bool HasRemoteIp;
        private readonly string ResolvedServiceName;

        internal BlockPromptDecision Decision { get; private set; } = BlockPromptDecision.Dismiss;
        internal bool CustomRuleIsAllow { get; private set; }
        internal PopupRuleScope SelectedScope { get; private set; } = PopupRuleScope.App;
        internal RuleDirection SelectedDirection { get; private set; }
        internal int SelectedTargetPort { get; private set; }
        internal bool SelectedPortIsLocal { get; private set; }
        internal bool ApplyServiceOnly => (chkApplyServiceOnly != null) && chkApplyServiceOnly.Visible && chkApplyServiceOnly.Checked && !string.IsNullOrEmpty(ResolvedServiceName);

        internal ExceptionSubject? BuildTargetSubject(string appPath)
        {
            if (string.IsNullOrEmpty(appPath) || string.Equals(appPath, "System", StringComparison.OrdinalIgnoreCase))
                return null;
            if (ApplyServiceOnly)
                return new ServiceSubject(appPath, ResolvedServiceName);
            return new ExecutableSubject(appPath);
        }

        private readonly bool ManualMode;
        protected override bool ShowWithoutActivation => !ManualMode;

        internal BlockNotifyForm(FirewallLogEntry entry, bool manualMode = false, string? explicitServiceName = null, int queueIndex = 0, int queueCount = 1, FirewallMode currentMode = FirewallMode.Normal)
        {
            ManualMode = manualMode;
            RuleDirection connDir = (entry.Direction == RuleDirection.In) ? RuleDirection.In : RuleDirection.Out;
            SelectedDirection = connDir;
            ConnProtocol = entry.Protocol;
            RawAppPath = entry.AppPath ?? string.Empty;
            ResolvedServiceName = ResolveServiceForEntry(entry, connDir, explicitServiceName);
            int whyShift = 20;
            int yShift = whyShift + (string.IsNullOrEmpty(ResolvedServiceName) ? 0 : 24);

            this.Text = manualMode
                ? Utils.T("TinyWall - Create Firewall Rule (Inbound / Outbound)", "TinyWall - Tạo quy tắc tường lửa (Tách biệt Vào / Ra)")
                : (connDir == RuleDirection.In
                    ? Utils.T("TinyWall - INBOUND (IN) Blocked", "TinyWall - Đã chặn CHIỀU VÀO (IN)")
                    : Utils.T("TinyWall - OUTBOUND (OUT) Blocked", "TinyWall - Đã chặn CHIỀU RA (OUT)"));
            this.Icon = Resources.Icons.firewall;
            this.FormBorderStyle = manualMode ? FormBorderStyle.FixedDialog : FormBorderStyle.FixedToolWindow;
            this.MaximizeBox = false;
            this.MinimizeBox = false;
            this.StartPosition = manualMode ? FormStartPosition.CenterParent : FormStartPosition.Manual;
            this.TopMost = !manualMode;
            this.ShowInTaskbar = false;
            this.KeyPreview = true;
            this.ClientSize = new Size(560, 444 + yShift);
            Utils.SetRightToLeft(this);

            if (!manualMode)
            {
                Rectangle wa = Screen.PrimaryScreen.WorkingArea;
                int x = Math.Max(wa.Left + 8, wa.Right - this.Width - 14);
                int y = Math.Max(wa.Top + 8, wa.Bottom - this.Height - 14);
                this.Location = new Point(x, y);
            }

            tip = new ToolTip { AutoPopDelay = 12000, InitialDelay = 200 };

            string appPath = RawAppPath;
            HasValidApp = !string.IsNullOrEmpty(appPath) && !string.Equals(appPath, "System", StringComparison.OrdinalIgnoreCase);
            string baseExeName = string.IsNullOrEmpty(appPath) ? Utils.T("Unknown", "Không rõ") : Path.GetFileName(appPath);
            AppDisplayName = string.IsNullOrEmpty(ResolvedServiceName) ? baseExeName : $"{baseExeName} [{ResolvedServiceName}]";

            IPAddress? remoteAddrObj = entry.RemoteIp is null ? null : new IPAddress(entry.RemoteIp);
            if ((remoteAddrObj != null) && remoteAddrObj.IsIPv4MappedToIPv6)
                remoteAddrObj = remoteAddrObj.MapToIPv4();
            RemoteIpText = remoteAddrObj?.ToString() ?? string.Empty;
            HasRemoteIp = (remoteAddrObj != null)
                && !IPAddress.IsLoopback(remoteAddrObj)
                && !remoteAddrObj.Equals(IPAddress.Any)
                && !remoteAddrObj.Equals(IPAddress.IPv6Any);

            SelectedPortIsLocal = (connDir == RuleDirection.In);
            SelectedTargetPort = SelectedPortIsLocal ? entry.LocalPort : entry.RemotePort;
            if (SelectedTargetPort <= 0)
            {
                SelectedPortIsLocal = (entry.LocalPort > 0);
                SelectedTargetPort = Math.Max(entry.LocalPort, entry.RemotePort);
            }
            else if ((connDir == RuleDirection.Out) && IsFixedWellKnownPort(entry.LocalPort) && (entry.RemotePort >= 32768))
            {
                SelectedPortIsLocal = true;
                SelectedTargetPort = entry.LocalPort;
            }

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
            if (!string.IsNullOrEmpty(RemoteIpText))
            {
                var fwdMap = DnsCacheResolver.SnapshotIpToDomainMap();
                fwdMap.TryGetValue(RemoteIpText, out fwdDomain!);
                fwdDomain ??= string.Empty;
            }

            string dirText = (connDir == RuleDirection.In)
                ? Utils.T("INBOUND (IN)", "CHIỀU VÀO (IN)")
                : Utils.T("OUTBOUND (OUT)", "CHIỀU RA (OUT)");

            Color bannerBg = manualMode
                ? Color.FromArgb(40, 74, 114)
                : (connDir == RuleDirection.In ? Color.FromArgb(182, 52, 18) : Color.FromArgb(21, 101, 192));
            var pnlBanner = new Panel
            {
                Location = new Point(0, 0),
                Size = new Size(560, 34),
                BackColor = bannerBg
            };
            bool showQueue = !manualMode && (queueCount > 1);
            var lblBanner = new Label
            {
                Text = manualMode
                    ? Utils.T("CREATE RULE (SEPARATE INBOUND / OUTBOUND)", "TẠO QUY TẮC TÁCH BIỆT CHIỀU VÀO / CHIỀU RA")
                    : (connDir == RuleDirection.In
                        ? Utils.T("⬇ INBOUND (IN) BLOCKED — EXTERNAL CONNECTION TO THIS PC", "⬇ CHIỀU VÀO (IN) BỊ CHẶN — BÊN NGOÀI KẾT NỐI VÀO MÁY BẠN")
                        : Utils.T("⬆ OUTBOUND (OUT) BLOCKED — APP CONNECTING OUTWARD", "⬆ CHIỀU RA (OUT) BỊ CHẶN — ỨNG DỤNG TỪ MÁY GỌI RA NGOÀI")),
                Font = new Font(this.Font.FontFamily, this.Font.Size, FontStyle.Bold),
                ForeColor = Color.White,
                BackColor = bannerBg,
                Location = new Point(12, 0),
                Size = new Size(showQueue ? 404 : 536, 34),
                TextAlign = ContentAlignment.MiddleLeft,
                AutoEllipsis = true
            };
            pnlBanner.Controls.Add(lblBanner);

            if (showQueue)
            {
                var btnPrevQ = new Button
                {
                    Text = "◀",
                    Location = new Point(420, 5),
                    Size = new Size(26, 24),
                    FlatStyle = FlatStyle.Flat,
                    ForeColor = Color.White,
                    BackColor = ControlPaint.Dark(bannerBg, 0.1f),
                    Enabled = queueIndex > 0,
                    TabStop = false
                };
                btnPrevQ.FlatAppearance.BorderSize = 0;
                tip.SetToolTip(btnPrevQ, Utils.T("Previous blocked event in queue", "Xem kết nối bị chặn trước đó"));
                btnPrevQ.Click += (_, _) => Choose(BlockPromptDecision.QueuePrev);

                var lblQueue = new Label
                {
                    Text = $"{queueIndex + 1}/{queueCount}",
                    ForeColor = Color.White,
                    BackColor = bannerBg,
                    Font = new Font(this.Font.FontFamily, this.Font.Size, FontStyle.Bold),
                    Location = new Point(448, 0),
                    Size = new Size(68, 34),
                    TextAlign = ContentAlignment.MiddleCenter
                };
                tip.SetToolTip(lblQueue, Utils.T($"{queueCount} blocked events pending review", $"Có {queueCount} kết nối bị chặn đang chờ xử lý"));

                var btnNextQ = new Button
                {
                    Text = "▶",
                    Location = new Point(518, 5),
                    Size = new Size(26, 24),
                    FlatStyle = FlatStyle.Flat,
                    ForeColor = Color.White,
                    BackColor = ControlPaint.Dark(bannerBg, 0.1f),
                    Enabled = queueIndex < (queueCount - 1),
                    TabStop = false
                };
                btnNextQ.FlatAppearance.BorderSize = 0;
                tip.SetToolTip(btnNextQ, Utils.T("Next blocked event in queue", "Xem kết nối bị chặn tiếp theo"));
                btnNextQ.Click += (_, _) => Choose(BlockPromptDecision.QueueNext);

                pnlBanner.Controls.AddRange(new Control[] { btnPrevQ, lblQueue, btnNextQ });
            }

            var lblHeader = new Label
            {
                Text = Utils.T($"{dirText}: {AppDisplayName}", $"{dirText}: {AppDisplayName}"),
                Font = new Font(this.Font, FontStyle.Bold),
                Location = new Point(12, 42),
                Size = new Size(536, 20),
                AutoEllipsis = true
            };

            var lblPath = new Label
            {
                Text = string.IsNullOrEmpty(appPath) ? Utils.T("Application: (Unknown)", "Ứng dụng: (Không rõ)") : appPath,
                Location = new Point(12, 64),
                Size = new Size(536, 18),
                AutoEllipsis = true
            };
            if (!string.IsNullOrEmpty(appPath))
                tip.SetToolTip(lblPath, appPath);

            string flowText = (connDir == RuleDirection.In)
                ? Utils.T(
                    $"Flow: [External] {RemoteIpText}:{entry.RemotePort}  -->  [This PC] Port {entry.LocalPort} ({entry.Protocol}) [{netLabel}]",
                    $"Luồng: [Ngoài] {RemoteIpText}:{entry.RemotePort}  ━━▶  [Máy bạn] Cổng {entry.LocalPort} ({entry.Protocol}) [{netLabel}]")
                : Utils.T(
                    $"Flow: [This PC] :{entry.LocalPort}  -->  [Target] {RemoteIpText}:{entry.RemotePort} ({entry.Protocol}) [{netLabel}]",
                    $"Luồng: [Máy bạn] :{entry.LocalPort}  ━━▶  [Đích] {RemoteIpText}:{entry.RemotePort} ({entry.Protocol}) [{netLabel}]");

            var lblTarget = new Label
            {
                Text = flowText,
                Location = new Point(12, 85),
                Size = new Size(536, 18),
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
                Location = new Point(12, 106),
                Size = new Size(536, 18),
                AutoEllipsis = true
            };

            string initGeoText = (netKind == RemoteNetworkKind.Internet)
                ? Utils.T("IP Info (Geo / ISP): (looking up...)", "Thông tin IP (Vị trí / ISP): (đang tra cứu...)")
                : Utils.T($"IP Info: Private / {netLabel} address", $"Thông tin IP: Địa chỉ nội bộ ({netLabel})");

            var lblGeo = new Label
            {
                Text = initGeoText,
                Location = new Point(12, 127),
                Size = new Size(536, 18),
                AutoEllipsis = true
            };
            this.lblGeo = lblGeo;

            string diagSummary = Utils.T("Evaluating active rule...", "Đang xác định quy tắc chặn...");
            string diagDetail = string.Empty;
            try
            {
                var diagSvcs = string.IsNullOrEmpty(ResolvedServiceName) ? new List<string>() : new List<string> { ResolvedServiceName };
                var diagQuery = new ConnectionDiagnosticQuery
                {
                    AppPath = RawAppPath,
                    PackageId = entry.PackageId,
                    Services = diagSvcs,
                    Protocol = entry.Protocol,
                    IsInbound = (connDir == RuleDirection.In),
                    LocalPort = entry.LocalPort,
                    RemotePort = entry.RemotePort,
                    RemoteAddress = remoteAddrObj,
                    IsLocalNetwork = (netKind == RemoteNetworkKind.Local) || (netKind == RemoteNetworkKind.Loopback)
                };
                var diagRes = RuleMatchDiagnostics.Diagnose(diagQuery, ActiveConfig.Service, currentMode);
                diagSummary = manualMode
                    ? Utils.T($"Current match: {diagRes.VerdictLabel} — {diagRes.WinningRuleSummary}", $"Hiện trạng khớp: {diagRes.VerdictLabel} — {diagRes.WinningRuleSummary}")
                    : Utils.T($"Matched rule: {diagRes.WinningRuleSummary}", $"Quy tắc chặn khớp: {diagRes.WinningRuleSummary}");
                diagDetail = diagRes.DetailsText;
            }
            catch { }

            var lblWhyBlocked = new Label
            {
                Text = diagSummary,
                Location = new Point(12, 148),
                Size = new Size(536, 18),
                ForeColor = Color.FromArgb(182, 52, 18),
                AutoEllipsis = true
            };
            if (!string.IsNullOrEmpty(diagDetail))
                tip.SetToolTip(lblWhyBlocked, diagDetail);

            if (!string.IsNullOrEmpty(ResolvedServiceName))
            {
                chkApplyServiceOnly = new CheckBox
                {
                    Text = Utils.T($"Target only Windows service '{ResolvedServiceName}' (instead of all svchost.exe)", $"Chỉ áp dụng cho dịch vụ '{ResolvedServiceName}' (khuyên dùng thay vì cả svchost.exe)"),
                    Location = new Point(12, 170),
                    AutoSize = true,
                    Checked = true,
                    UseVisualStyleBackColor = true
                };
                this.Controls.Add(chkApplyServiceOnly);
            }

            // Row 1: Current-direction quick buttons (strictly separates Inbound vs Outbound)
            string curDirBadge = (connDir == RuleDirection.In)
                ? Utils.T("Inbound Only (IN)", "Chỉ Chiều Vào (IN)")
                : Utils.T("Outbound Only (OUT)", "Chỉ Chiều Ra (OUT)");
            var btnAllowDir = new Button
            {
                Text = Utils.T($"Allow {curDirBadge}", $"Allow {curDirBadge}"),
                Location = new Point(12, 154 + yShift),
                Size = new Size(192, 28),
                Enabled = HasValidApp,
                Image = GlobalInstances.ApplyBtnIcon,
                TextImageRelation = TextImageRelation.ImageBeforeText,
                UseVisualStyleBackColor = true
            };
            tip.SetToolTip(btnAllowDir, Utils.T($"Allow {AppDisplayName} ONLY for {curDirBadge} (other direction stays protected)", $"Chỉ cho phép {AppDisplayName} đi {curDirBadge} (chiều còn lại vẫn giữ bảo vệ)"));
            btnAllowDir.Click += (_, _) => Choose(BlockPromptDecision.AllowCurrentDirOnly);

            var btnAllowTemp = new Button
            {
                Text = Utils.T("Allow 5 Mins", "Cho phép 5 phút"),
                Location = new Point(210, 154 + yShift),
                Size = new Size(140, 28),
                Enabled = HasValidApp,
                UseVisualStyleBackColor = true
            };
            tip.SetToolTip(btnAllowTemp, Utils.T("Temporarily allow this app for 5 minutes", "Tạm cho phép ứng dụng này trong 5 phút"));
            btnAllowTemp.Click += (_, _) => Choose(BlockPromptDecision.Allow5Minutes);

            var btnBlockDir = new Button
            {
                Text = Utils.T($"Block {curDirBadge}", $"Chặn {curDirBadge}"),
                Location = new Point(356, 154 + yShift),
                Size = new Size(192, 28),
                Enabled = HasValidApp,
                Image = GlobalInstances.RemoveBtnIcon,
                TextImageRelation = TextImageRelation.ImageBeforeText,
                UseVisualStyleBackColor = true
            };
            tip.SetToolTip(btnBlockDir, Utils.T($"Block {AppDisplayName} ONLY for {curDirBadge}", $"Chỉ chặn {AppDisplayName} ở {curDirBadge}"));
            btnBlockDir.Click += (_, _) => Choose(BlockPromptDecision.BlockCurrentDirOnly);

            // Row 2: Global both-directions buttons
            var btnAllowAll = new Button
            {
                Text = Utils.T("Allow Both (In & Out)", "Allow Cả 2 chiều (Vào & Ra)"),
                Location = new Point(12, 188 + yShift),
                Size = new Size(264, 28),
                Enabled = HasValidApp,
                Image = GlobalInstances.ApplyBtnIcon,
                TextImageRelation = TextImageRelation.ImageBeforeText,
                UseVisualStyleBackColor = true
            };
            tip.SetToolTip(btnAllowAll, Utils.T($"Whitelist whole application {AppDisplayName} (both In & Out)", $"Mở khóa toàn bộ ứng dụng {AppDisplayName} (cả Chiều Vào & Chiều Ra)"));
            btnAllowAll.Click += (_, _) => Choose(BlockPromptDecision.AllowAll);

            var btnHardBlock = new Button
            {
                Text = Utils.T("Hard Block Both (In & Out)", "Chặn cứng Cả 2 chiều (Vào & Ra)"),
                Location = new Point(284, 188 + yShift),
                Size = new Size(264, 28),
                Enabled = HasValidApp,
                Image = GlobalInstances.RemoveBtnIcon,
                TextImageRelation = TextImageRelation.ImageBeforeText,
                UseVisualStyleBackColor = true
            };
            tip.SetToolTip(btnHardBlock, Utils.T($"Hard block {AppDisplayName} for all In & Out traffic", $"Chặn cứng hoàn toàn {AppDisplayName} (cả Chiều Vào & Chiều Ra)"));
            btnHardBlock.Click += (_, _) => Choose(BlockPromptDecision.HardBlock);

            // ComboBox custom rule builder
            var grpRule = new GroupBox
            {
                Text = Utils.T("Custom Rule Builder (1, 2 or 3 conditions)", "Tùy chọn quy tắc chi tiết (1, 2 hoặc 3 điều kiện)"),
                Location = new Point(12, 224 + yShift),
                Size = new Size(536, 172)
            };

            var lblScope = new Label
            {
                Text = Utils.T("Condition scope:", "Điều kiện / Phạm vi:"),
                Location = new Point(12, 27),
                AutoSize = true
            };
            cmbScope = new ComboBox
            {
                Location = new Point(148, 23),
                Width = 374,
                DropDownStyle = ComboBoxStyle.DropDownList
            };

            var scopes = BuildScopeOptions();
            foreach (var s in scopes)
                cmbScope.Items.Add(s);

            PopupRuleScope preferredScope = ActiveConfig.Controller.ResolvePopupRuleScope();
            int defaultScopeIdx = scopes.FindIndex(s => s.Scope == preferredScope && s.Available);
            if (defaultScopeIdx < 0)
                defaultScopeIdx = scopes.FindIndex(s => s.Scope == PopupRuleScope.AppAndIpAndPort && s.Available);
            if (defaultScopeIdx < 0)
                defaultScopeIdx = scopes.FindIndex(s => s.Scope == PopupRuleScope.AppAndPort && s.Available);
            if (defaultScopeIdx < 0)
                defaultScopeIdx = scopes.FindIndex(s => s.Scope == PopupRuleScope.AppAndIp && s.Available);
            if (defaultScopeIdx < 0)
                defaultScopeIdx = scopes.FindIndex(s => s.Available);
            cmbScope.SelectedIndex = (defaultScopeIdx >= 0) ? defaultScopeIdx : 0;

            bool hasDualPorts = (entry.LocalPort > 0) && (entry.RemotePort > 0) && (entry.LocalPort != entry.RemotePort);

            var lblDir = new Label
            {
                Text = Utils.T("Direction:", "Chiều áp dụng:"),
                Location = new Point(12, 59),
                AutoSize = true
            };
            cmbDirection = new ComboBox
            {
                Location = new Point(148, 55),
                Width = hasDualPorts ? 182 : 374,
                DropDownStyle = ComboBoxStyle.DropDownList
            };
            cmbDirection.Items.Add(new DirectionOption(RuleDirection.In, Utils.T("⬇ Inbound only (IN)", "⬇ Chỉ Chiều Vào (Inbound)")));
            cmbDirection.Items.Add(new DirectionOption(RuleDirection.Out, Utils.T("⬆ Outbound only (OUT)", "⬆ Chỉ Chiều Ra (Outbound)")));
            cmbDirection.Items.Add(new DirectionOption(RuleDirection.InOut, Utils.T("⬍ Both In & Out", "⬍ Cả 2 chiều (Vào & Ra)")));
            cmbDirection.SelectedIndex = (connDir == RuleDirection.In) ? 0 : 1;

            var lblPortChoice = new Label
            {
                Text = Utils.T("Port:", "Cổng:"),
                Location = new Point(338, 59),
                AutoSize = true,
                Visible = hasDualPorts
            };
            cmbPort = new ComboBox
            {
                Location = new Point(378, 55),
                Width = 144,
                DropDownStyle = ComboBoxStyle.DropDownList,
                Visible = hasDualPorts
            };
            if (hasDualPorts)
            {
                var optRemote = new PortChoiceOption(entry.RemotePort, false, Utils.T($"Remote: {entry.RemotePort}", $"Đích: {entry.RemotePort}"));
                var optLocal = new PortChoiceOption(entry.LocalPort, true, Utils.T($"Local: {entry.LocalPort}", $"Nội bộ: {entry.LocalPort}"));
                if (connDir == RuleDirection.In)
                {
                    cmbPort.Items.Add(optLocal);
                    cmbPort.Items.Add(optRemote);
                }
                else
                {
                    cmbPort.Items.Add(optRemote);
                    cmbPort.Items.Add(optLocal);
                }
                cmbPort.SelectedIndex = SelectedPortIsLocal
                    ? cmbPort.Items.IndexOf(optLocal)
                    : cmbPort.Items.IndexOf(optRemote);

                cmbPort.SelectedIndexChanged += (_, _) =>
                {
                    if (cmbPort.SelectedItem is PortChoiceOption po)
                    {
                        SelectedTargetPort = po.Port;
                        SelectedPortIsLocal = po.IsLocal;
                        RefreshScopeOptionsKeepingSelection();
                        UpdateRuleBuilderPreview();
                    }
                };
            }

            lblPreview = new Label
            {
                Location = new Point(12, 85),
                Size = new Size(510, 18),
                AutoEllipsis = true
            };

            chkSaveAsDefault = new CheckBox
            {
                Text = Utils.T("Remember condition / scope as default (direction stays auto)", "Nhớ điều kiện / phạm vi trên làm mặc định (chiều tự theo kết nối)"),
                Location = new Point(12, 108),
                AutoSize = true,
                UseVisualStyleBackColor = true
            };

            btnSaveDefaultNow = new Button
            {
                Text = Utils.T("Set Default", "Lưu mặc định"),
                Location = new Point(402, 105),
                Size = new Size(120, 24),
                UseVisualStyleBackColor = true
            };
            tip.SetToolTip(btnSaveDefaultNow, Utils.T("Save current condition / scope immediately as default", "Lưu ngay điều kiện / phạm vi đang chọn làm mặc định cho các lần sau"));
            btnSaveDefaultNow.Click += (_, _) =>
            {
                SaveCurrentChoicesAsDefault();
                btnSaveDefaultNow.Text = Utils.T("Saved!", "✓ Đã lưu!");
            };

            btnRuleAllow = new Button
            {
                Text = Utils.T("ALLOW (Selected)", "CHO PHÉP (Theo lựa chọn)"),
                Location = new Point(12, 136),
                Size = new Size(250, 28),
                Image = GlobalInstances.ApplyBtnIcon,
                TextImageRelation = TextImageRelation.ImageBeforeText,
                UseVisualStyleBackColor = true
            };
            btnRuleAllow.Click += (_, _) => ChooseCustomRule(true);

            btnRuleBlock = new Button
            {
                Text = Utils.T("BLOCK (Selected)", "CHẶN (Theo lựa chọn)"),
                Location = new Point(272, 136),
                Size = new Size(250, 28),
                Image = GlobalInstances.RemoveBtnIcon,
                TextImageRelation = TextImageRelation.ImageBeforeText,
                UseVisualStyleBackColor = true
            };
            btnRuleBlock.Click += (_, _) => ChooseCustomRule(false);

            cmbScope.SelectedIndexChanged += (_, _) =>
            {
                btnSaveDefaultNow.Text = Utils.T("Set Default", "Lưu mặc định");
                UpdateRuleBuilderPreview();
            };
            cmbDirection.SelectedIndexChanged += (_, _) =>
            {
                btnSaveDefaultNow.Text = Utils.T("Set Default", "Lưu mặc định");
                UpdateRuleBuilderPreview();
            };
            UpdateRuleBuilderPreview();

            grpRule.Controls.AddRange(new Control[]
            {
                lblScope, cmbScope, lblDir, cmbDirection, lblPortChoice, cmbPort, lblPreview,
                chkSaveAsDefault, btnSaveDefaultNow, btnRuleAllow, btnRuleBlock
            });

            // Bottom strip
            var btnBottomLeft = new Button
            {
                Text = manualMode
                    ? Utils.T("Rules & Block Manager...", "Quản lý Quy tắc & Chặn...")
                    : Utils.T("Mute alerts for this app", "Tắt nhắc app này"),
                Location = new Point(12, 404 + yShift),
                Size = new Size(manualMode ? 196 : 168, 28),
                Enabled = manualMode || !string.IsNullOrEmpty(appPath),
                UseVisualStyleBackColor = true
            };
            if (!manualMode)
                tip.SetToolTip(btnBottomLeft, Utils.T("Stop showing popup alerts for this app in this session", "Không hiện popup nhắc cho ứng dụng này trong phiên chạy hiện tại"));
            btnBottomLeft.Click += (_, _) => Choose(manualMode ? BlockPromptDecision.OpenRulesManager : BlockPromptDecision.IgnoreApp);

            if (!manualMode)
            {
                var btnSnooze2m = new Button
                {
                    Text = Utils.T("Snooze 2m", "Hoãn nhắc 2p"),
                    Location = new Point(186, 404 + yShift),
                    Size = new Size(106, 28),
                    UseVisualStyleBackColor = true
                };
                tip.SetToolTip(btnSnooze2m, Utils.T("Pause all popup alerts for 2 minutes without disabling firewall", "Tạm hoãn mọi popup cảnh báo trong 2 phút (tường lửa vẫn bảo vệ)"));
                btnSnooze2m.Click += (_, _) => Choose(BlockPromptDecision.Snooze2Minutes);
                this.Controls.Add(btnSnooze2m);
            }

            var btnCopyInfo = new Button
            {
                Text = Utils.T("Copy IP/App", "Sao chép IP/App"),
                Location = new Point(manualMode ? 214 : 298, 404 + yShift),
                Size = new Size(116, 28),
                UseVisualStyleBackColor = true
            };
            tip.SetToolTip(btnCopyInfo, Utils.T("Copy App path and Remote IP:Port to clipboard", "Sao chép đường dẫn App và IP:Cổng vào bộ nhớ tạm"));
            btnCopyInfo.Click += (_, _) =>
            {
                try
                {
                    string txt = !string.IsNullOrEmpty(RemoteIpText)
                        ? $"{RawAppPath}\r\n{ConnProtocol} {RemoteIpText}:{entry.RemotePort} (Local :{entry.LocalPort})".Trim()
                        : RawAppPath;
                    if (!string.IsNullOrEmpty(txt))
                    {
                        Clipboard.SetText(txt);
                        btnCopyInfo.Text = Utils.T("Copied!", "Đã chép!");
                    }
                }
                catch { }
            };

            btnDismiss = new Button
            {
                Text = manualMode ? Utils.T("Close", "Đóng") : Utils.T($"Dismiss ({RemainingSeconds}s)", $"Đóng ({RemainingSeconds}s)"),
                Location = new Point(420, 404 + yShift),
                Size = new Size(128, 28),
                UseVisualStyleBackColor = true
            };
            btnDismiss.Click += (_, _) => Choose(BlockPromptDecision.Dismiss);

            this.CancelButton = btnDismiss;
            this.KeyDown += (_, e) =>
            {
                if (cmbScope.DroppedDown || cmbDirection.DroppedDown || cmbPort.DroppedDown)
                    return;

                if (showQueue && (e.KeyCode == Keys.Left) && (queueIndex > 0))
                {
                    Choose(BlockPromptDecision.QueuePrev);
                    e.Handled = true;
                }
                else if (showQueue && (e.KeyCode == Keys.Right) && (queueIndex < (queueCount - 1)))
                {
                    Choose(BlockPromptDecision.QueueNext);
                    e.Handled = true;
                }
            };

            this.Controls.AddRange(new Control[]
            {
                pnlBanner, lblHeader, lblPath, lblTarget, lblDomain, lblGeo, lblWhyBlocked,
                btnAllowDir, btnAllowTemp, btnBlockDir, btnAllowAll, btnHardBlock,
                grpRule,
                btnBottomLeft, btnCopyInfo, btnDismiss
            });

            if (Utils.IsDarkModeActive(ActiveConfig.Controller))
                DarkMode = new DarkModeCS(this, false) { ColorMode = DarkModeCS.DisplayMode.DarkMode };

            CloseTimer = new System.Windows.Forms.Timer { Interval = 1000 };
            if (!manualMode)
            {
                CloseTimer.Tick += (_, _) =>
                {
                    if (cmbScope.DroppedDown || cmbDirection.DroppedDown || cmbPort.DroppedDown || this.ClientRectangle.Contains(this.PointToClient(Cursor.Position)))
                        return;

                    RemainingSeconds--;
                    if (RemainingSeconds <= 0)
                        Choose(BlockPromptDecision.Dismiss);
                    else
                        btnDismiss.Text = Utils.T($"Dismiss ({RemainingSeconds}s)", $"Đóng ({RemainingSeconds}s)");
                };
                CloseTimer.Start();
            }

            if (chkApplyServiceOnly != null)
            {
                chkApplyServiceOnly.CheckedChanged += (_, _) => UpdateRuleBuilderPreview();
            }

            if (!string.IsNullOrEmpty(RemoteIpText) && ((netKind == RemoteNetworkKind.Internet) || string.IsNullOrEmpty(fwdDomain)))
                _ = PopulateRemoteIpInfoAsync(RemoteIpText, fwdDomain, netKind == RemoteNetworkKind.Internet, LookupCts.Token);
        }

        private static bool IsFixedWellKnownPort(int port)
        {
            return (port > 0) && ((port <= 1024) || port == 1433 || port == 1900 || port == 3389 || port == 4500 || port == 5353 || port == 5355 || port == 15973);
        }

        private static string ResolveServiceForEntry(FirewallLogEntry entry, RuleDirection connDir, string? explicitServiceName)
        {
            if (!string.IsNullOrWhiteSpace(explicitServiceName))
                return explicitServiceName!;

            string exeName = string.IsNullOrEmpty(entry.AppPath) ? string.Empty : Path.GetFileName(entry.AppPath);
            bool isSvchost = string.Equals(exeName, "svchost.exe", StringComparison.OrdinalIgnoreCase);

            if (entry.ProcessId != 0)
            {
                try
                {
                    var svcMap = new ServicePidMap();
                    var svcs = svcMap.GetServicesInPid(entry.ProcessId);
                    if (svcs.Count == 1)
                    {
                        foreach (string s in svcs)
                            return s;
                    }
                }
                catch { }
            }

            if (isSvchost)
                return Utils.ResolveKnownSvchostService(connDir, entry.LocalPort, entry.RemotePort);

            return string.Empty;
        }

        private List<ScopeOption> BuildScopeOptions()
        {
            bool hasPort = SelectedTargetPort > 0;
            string portScopeHint = SelectedPortIsLocal ? Utils.T("Local", "Nội bộ") : Utils.T("Remote", "Đích");
            string portTag = hasPort ? $":{SelectedTargetPort} ({ConnProtocol} {portScopeHint})" : Utils.T("(no port)", "(không có cổng)");
            string ipTag = HasRemoteIp ? RemoteIpText : Utils.T("(no IP)", "(không có IP)");
            return new List<ScopeOption>
            {
                new ScopeOption(PopupRuleScope.App, Utils.T($"1. Application only — {AppDisplayName}", $"1. Chỉ Ứng dụng (App) — {AppDisplayName}"), HasValidApp),
                new ScopeOption(PopupRuleScope.Ip, Utils.T($"2. IP Address only — {ipTag}", $"2. Chỉ Địa chỉ IP — {ipTag}"), HasRemoteIp),
                new ScopeOption(PopupRuleScope.Port, Utils.T($"3. Port only — {portTag}", $"3. Chỉ Cổng (Port) — {portTag}"), hasPort),
                new ScopeOption(PopupRuleScope.AppAndIp, Utils.T($"4. App + IP — {AppDisplayName} & {ipTag}", $"4. Kết hợp 2 ĐK: Ứng dụng + IP"), HasValidApp && HasRemoteIp),
                new ScopeOption(PopupRuleScope.AppAndPort, Utils.T($"5. App + Port — {AppDisplayName} & {portTag}", $"5. Kết hợp 2 ĐK: Ứng dụng + Port"), HasValidApp && hasPort),
                new ScopeOption(PopupRuleScope.IpAndPort, Utils.T($"6. IP + Port — {ipTag} & {portTag}", $"6. Kết hợp 2 ĐK: IP + Port"), HasRemoteIp && hasPort),
                new ScopeOption(PopupRuleScope.AppAndIpAndPort, Utils.T($"7. App + IP + Port — {AppDisplayName} & {ipTag}:{SelectedTargetPort}", $"7. Kết hợp 3 ĐK: Ứng dụng + IP + Port"), HasValidApp && HasRemoteIp && hasPort)
            };
        }

        private void RefreshScopeOptionsKeepingSelection()
        {
            int idx = cmbScope.SelectedIndex;
            var updated = BuildScopeOptions();
            cmbScope.BeginUpdate();
            try
            {
                cmbScope.Items.Clear();
                foreach (var s in updated)
                    cmbScope.Items.Add(s);
                if (idx >= 0 && idx < cmbScope.Items.Count)
                    cmbScope.SelectedIndex = idx;
            }
            finally
            {
                cmbScope.EndUpdate();
            }
        }

        private void UpdateRuleBuilderPreview()
        {
            if ((cmbScope.SelectedItem is not ScopeOption scopeOpt) || (cmbDirection.SelectedItem is not DirectionOption dirOpt))
                return;

            btnRuleAllow.Enabled = scopeOpt.Available;
            btnRuleBlock.Enabled = scopeOpt.Available;

            if (!scopeOpt.Available)
            {
                lblPreview.Text = Utils.T(
                    "Unavailable: this blocked event lacks required App / IP / Port information.",
                    "Không khả dụng: sự kiện này thiếu thông tin App / IP / Cổng tương ứng.");
                return;
            }

            string dirName = Utils.FormatDirectionBadge(dirOpt.Direction);

            string appPreview = ApplyServiceOnly
                ? $"{Path.GetFileName(RawAppPath)} [{ResolvedServiceName}]"
                : Path.GetFileName(RawAppPath);
            string portLabel = $"{SelectedTargetPort} ({ConnProtocol} {(SelectedPortIsLocal ? Utils.T("Local", "Nội bộ") : Utils.T("Remote", "Đích"))})";

            string scopeSummary = scopeOpt.Scope switch
            {
                PopupRuleScope.App => $"App: {appPreview} | IP: * | Port: *",
                PopupRuleScope.Ip => $"App: * | IP: {RemoteIpText} | Port: *",
                PopupRuleScope.Port => $"App: * | IP: * | Port: {portLabel}",
                PopupRuleScope.AppAndIp => $"App: {appPreview} | IP: {RemoteIpText} | Port: *",
                PopupRuleScope.AppAndPort => $"App: {appPreview} | IP: * | Port: {portLabel}",
                PopupRuleScope.IpAndPort => $"App: * | IP: {RemoteIpText} | Port: {portLabel}",
                PopupRuleScope.AppAndIpAndPort => $"App: {appPreview} | IP: {RemoteIpText} | Port: {portLabel}",
                _ => string.Empty
            };

            lblPreview.Text = Utils.T($"Preview: {scopeSummary} | Dir: {dirName}", $"Áp dụng: {scopeSummary} | Chiều: {dirName}");
        }

        private void SaveCurrentChoicesAsDefault()
        {
            if (cmbScope.SelectedItem is ScopeOption scopeOpt)
                ActiveConfig.Controller.DefaultPopupRuleScope = scopeOpt.Scope.ToString();
            ActiveConfig.Controller.DefaultPopupDirection = "Auto";
            ActiveConfig.Controller.Save();
        }

        private void ChooseCustomRule(bool isAllow)
        {
            if ((cmbScope.SelectedItem is not ScopeOption scopeOpt) || !scopeOpt.Available || (cmbDirection.SelectedItem is not DirectionOption dirOpt))
                return;

            if (chkSaveAsDefault.Checked)
                SaveCurrentChoicesAsDefault();

            CustomRuleIsAllow = isAllow;
            SelectedScope = scopeOpt.Scope;
            SelectedDirection = dirOpt.Direction;
            Choose(BlockPromptDecision.ApplyCustomRule);
        }

        private async Task PopulateRemoteIpInfoAsync(string ip, string fwdDomain, bool lookupGeo, CancellationToken ct)
        {
            string rdns = string.Empty;
            try
            {
                var dnsTask = Dns.GetHostEntryAsync(ip);
                var completed = await Task.WhenAny(dnsTask, Task.Delay(2000, ct));
                if ((completed == dnsTask) && !dnsTask.IsFaulted && !dnsTask.IsCanceled)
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
                    if (root.TryGetProperty("connection", out var connP) && (connP.ValueKind == JsonValueKind.Object))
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
