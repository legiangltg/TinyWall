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
        OpenRulesManager = 6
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

        internal BlockNotifyForm(FirewallLogEntry entry, bool manualMode = false, string? explicitServiceName = null)
        {
            ManualMode = manualMode;
            RuleDirection connDir = (entry.Direction == RuleDirection.In) ? RuleDirection.In : RuleDirection.Out;
            SelectedDirection = connDir;
            ConnProtocol = entry.Protocol;
            RawAppPath = entry.AppPath ?? string.Empty;
            ResolvedServiceName = ResolveServiceForEntry(entry, connDir, explicitServiceName);
            int yShift = string.IsNullOrEmpty(ResolvedServiceName) ? 0 : 24;

            this.Text = manualMode
                ? Utils.T("TinyWall - Create Firewall Rule (App / IP / Port)", "TinyWall - Tạo quy tắc tường lửa (App / IP / Port)")
                : Utils.T("TinyWall - Connection Blocked", "TinyWall - Đã chặn kết nối");
            this.Icon = Resources.Icons.firewall;
            this.FormBorderStyle = manualMode ? FormBorderStyle.FixedDialog : FormBorderStyle.FixedToolWindow;
            this.MaximizeBox = false;
            this.MinimizeBox = false;
            this.StartPosition = manualMode ? FormStartPosition.CenterParent : FormStartPosition.Manual;
            this.TopMost = !manualMode;
            this.ShowInTaskbar = false;
            this.ClientSize = new Size(560, 354 + yShift);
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
                ? Utils.T("Inbound (In)", "Chiều Vào (Inbound)")
                : Utils.T("Outbound (Out)", "Chiều Ra (Outbound)");

            var lblHeader = new Label
            {
                Text = Utils.T($"Blocked {dirText}: {AppDisplayName}", $"Đã chặn {dirText}: {AppDisplayName}"),
                Font = new Font(this.Font, FontStyle.Bold),
                Location = new Point(12, 10),
                Size = new Size(536, 20),
                AutoEllipsis = true
            };

            var lblPath = new Label
            {
                Text = string.IsNullOrEmpty(appPath) ? Utils.T("Application: (Unknown)", "Ứng dụng: (Không rõ)") : appPath,
                Location = new Point(12, 32),
                Size = new Size(536, 18),
                AutoEllipsis = true
            };
            if (!string.IsNullOrEmpty(appPath))
                tip.SetToolTip(lblPath, appPath);

            var lblTarget = new Label
            {
                Text = Utils.T(
                    $"Target: {entry.Protocol}  {RemoteIpText}:{entry.RemotePort}  [{netLabel}]   |   Local port: {entry.LocalPort}",
                    $"Đích: {entry.Protocol}  {RemoteIpText}:{entry.RemotePort}  [{netLabel}]   |   Cổng nội bộ: {entry.LocalPort}"),
                Location = new Point(12, 53),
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
                Location = new Point(12, 74),
                Size = new Size(536, 18),
                AutoEllipsis = true
            };

            string initGeoText = (netKind == RemoteNetworkKind.Internet)
                ? Utils.T("IP Info (Geo / ISP): (looking up...)", "Thông tin IP (Vị trí / ISP): (đang tra cứu...)")
                : Utils.T($"IP Info: Private / {netLabel} address", $"Thông tin IP: Địa chỉ nội bộ ({netLabel})");

            var lblGeo = new Label
            {
                Text = initGeoText,
                Location = new Point(12, 95),
                Size = new Size(536, 18),
                AutoEllipsis = true
            };
            this.lblGeo = lblGeo;

            if (!string.IsNullOrEmpty(ResolvedServiceName))
            {
                chkApplyServiceOnly = new CheckBox
                {
                    Text = Utils.T($"Target only Windows service '{ResolvedServiceName}' (instead of all svchost.exe)", $"Chỉ áp dụng cho dịch vụ '{ResolvedServiceName}' (khuyên dùng thay vì cả svchost.exe)"),
                    Location = new Point(12, 118),
                    AutoSize = true,
                    Checked = true,
                    UseVisualStyleBackColor = true
                };
                this.Controls.Add(chkApplyServiceOnly);
            }

            // Quick 1-click buttons
            var btnAllowAll = new Button
            {
                Text = Utils.T("Allow All (In & Out)", "Allow tất cả (Vào & Ra)"),
                Location = new Point(12, 122 + yShift),
                Size = new Size(174, 28),
                Enabled = HasValidApp,
                Image = GlobalInstances.ApplyBtnIcon,
                TextImageRelation = TextImageRelation.ImageBeforeText,
                UseVisualStyleBackColor = true
            };
            tip.SetToolTip(btnAllowAll, Utils.T($"Whitelist whole application {AppDisplayName} (In & Out)", $"Mở khóa toàn bộ ứng dụng {AppDisplayName} (cả Vào & Ra)"));
            btnAllowAll.Click += (_, _) => Choose(BlockPromptDecision.AllowAll);

            var btnAllowTemp = new Button
            {
                Text = Utils.T("Allow 5 Mins", "Cho phép 5 phút"),
                Location = new Point(193, 122 + yShift),
                Size = new Size(174, 28),
                Enabled = HasValidApp,
                UseVisualStyleBackColor = true
            };
            tip.SetToolTip(btnAllowTemp, Utils.T("Temporarily allow this app for 5 minutes", "Tạm cho phép ứng dụng này trong 5 phút"));
            btnAllowTemp.Click += (_, _) => Choose(BlockPromptDecision.Allow5Minutes);

            var btnHardBlock = new Button
            {
                Text = Utils.T("Hard Block (In & Out)", "Chặn cứng (Vào & Ra)"),
                Location = new Point(374, 122 + yShift),
                Size = new Size(174, 28),
                Enabled = HasValidApp,
                Image = GlobalInstances.RemoveBtnIcon,
                TextImageRelation = TextImageRelation.ImageBeforeText,
                UseVisualStyleBackColor = true
            };
            tip.SetToolTip(btnHardBlock, Utils.T($"Hard block {AppDisplayName} for all In & Out traffic", $"Chặn cứng hoàn toàn {AppDisplayName} (cả Vào & Ra)"));
            btnHardBlock.Click += (_, _) => Choose(BlockPromptDecision.HardBlock);

            // ComboBox custom rule builder
            var grpRule = new GroupBox
            {
                Text = Utils.T("Custom Rule Builder (1, 2 or 3 conditions)", "Tùy chọn quy tắc chi tiết (1, 2 hoặc 3 điều kiện)"),
                Location = new Point(12, 158 + yShift),
                Size = new Size(536, 146)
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

            int defaultScopeIdx = scopes.FindIndex(s => s.Scope == PopupRuleScope.AppAndIpAndPort && s.Available);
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
            cmbDirection.Items.Add(new DirectionOption(RuleDirection.In, Utils.T("Inbound only (In)", "Chỉ chiều Vào (Inbound)")));
            cmbDirection.Items.Add(new DirectionOption(RuleDirection.Out, Utils.T("Outbound only (Out)", "Chỉ chiều Ra (Outbound)")));
            cmbDirection.Items.Add(new DirectionOption(RuleDirection.InOut, Utils.T("Both Inbound & Outbound (In & Out)", "Cả 2 chiều (Vào & Ra)")));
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

            btnRuleAllow = new Button
            {
                Text = Utils.T("ALLOW (Selected)", "CHO PHÉP (Theo lựa chọn)"),
                Location = new Point(12, 108),
                Size = new Size(250, 28),
                Image = GlobalInstances.ApplyBtnIcon,
                TextImageRelation = TextImageRelation.ImageBeforeText,
                UseVisualStyleBackColor = true
            };
            btnRuleAllow.Click += (_, _) => ChooseCustomRule(true);

            btnRuleBlock = new Button
            {
                Text = Utils.T("BLOCK (Selected)", "CHẶN (Theo lựa chọn)"),
                Location = new Point(272, 108),
                Size = new Size(250, 28),
                Image = GlobalInstances.RemoveBtnIcon,
                TextImageRelation = TextImageRelation.ImageBeforeText,
                UseVisualStyleBackColor = true
            };
            btnRuleBlock.Click += (_, _) => ChooseCustomRule(false);

            cmbScope.SelectedIndexChanged += (_, _) => UpdateRuleBuilderPreview();
            cmbDirection.SelectedIndexChanged += (_, _) => UpdateRuleBuilderPreview();
            UpdateRuleBuilderPreview();

            grpRule.Controls.AddRange(new Control[]
            {
                lblScope, cmbScope, lblDir, cmbDirection, lblPortChoice, cmbPort, lblPreview, btnRuleAllow, btnRuleBlock
            });

            // Bottom strip
            var btnBottomLeft = new Button
            {
                Text = manualMode
                    ? Utils.T("Rules & Block Manager...", "Quản lý Quy tắc & Chặn...")
                    : Utils.T("Mute alerts for this app", "Tắt nhắc ứng dụng này"),
                Location = new Point(12, 314 + yShift),
                Size = new Size(210, 28),
                Enabled = manualMode || !string.IsNullOrEmpty(appPath),
                UseVisualStyleBackColor = true
            };
            if (!manualMode)
                tip.SetToolTip(btnBottomLeft, Utils.T("Stop showing popup alerts for this app in this session", "Không hiện popup nhắc cho ứng dụng này trong phiên chạy hiện tại"));
            btnBottomLeft.Click += (_, _) => Choose(manualMode ? BlockPromptDecision.OpenRulesManager : BlockPromptDecision.IgnoreApp);

            btnDismiss = new Button
            {
                Text = manualMode ? Utils.T("Close", "Đóng") : Utils.T($"Dismiss ({RemainingSeconds}s)", $"Đóng ({RemainingSeconds}s)"),
                Location = new Point(398, 314 + yShift),
                Size = new Size(150, 28),
                UseVisualStyleBackColor = true
            };
            btnDismiss.Click += (_, _) => Choose(BlockPromptDecision.Dismiss);

            this.Controls.AddRange(new Control[]
            {
                lblHeader, lblPath, lblTarget, lblDomain, lblGeo,
                btnAllowAll, btnAllowTemp, btnHardBlock,
                grpRule,
                btnBottomLeft, btnDismiss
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

            string dirName = dirOpt.Direction switch
            {
                RuleDirection.In => Utils.T("Inbound", "Vào"),
                RuleDirection.Out => Utils.T("Outbound", "Ra"),
                _ => Utils.T("In & Out", "Vào & Ra")
            };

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

        private void ChooseCustomRule(bool isAllow)
        {
            if ((cmbScope.SelectedItem is not ScopeOption scopeOpt) || !scopeOpt.Available || (cmbDirection.SelectedItem is not DirectionOption dirOpt))
                return;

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
