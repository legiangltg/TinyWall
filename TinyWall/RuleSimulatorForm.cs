using DarkModeForms;
using System;
using System.Drawing;
using System.Globalization;
using System.Net;
using System.Windows.Forms;

namespace pylorak.TinyWall
{
    internal sealed class RuleSimulatorForm : Form
    {
        private readonly TinyWallController Controller;
        private readonly DarkModeCS? DarkMode;

        private readonly TextBox txtAppPath;
        private readonly ComboBox cmbDirection;
        private readonly ComboBox cmbProtocol;
        private readonly TextBox txtRemoteIp;
        private readonly CheckBox chkLocalSubnet;
        private readonly TextBox txtPort;
        private readonly ComboBox cmbMode;
        private readonly Panel pnlVerdict;
        private readonly Label lblVerdict;
        private readonly Label lblWinningRule;
        private readonly TextBox txtDetails;
        private readonly Button btnOpenTab;
        private int LastManagerTabIdx;

        private static readonly FirewallMode[] ModeOptions =
        {
            FirewallMode.Normal,
            FirewallMode.Learning,
            FirewallMode.BlockAll,
            FirewallMode.WindowsFirewall
        };

        internal RuleSimulatorForm(
            TinyWallController controller,
            string? initialAppPath = null,
            string? initialIp = null,
            int? initialPort = null,
            bool initialInbound = false,
            Protocol initialProto = Protocol.TCP)
        {
            Controller = controller;

            this.Text = Utils.T("Rule Simulator / Connection Test (Inbound / Outbound) - TinyWall", "Thử quy tắc kết nối (Chiều Vào / Chiều Ra) - TinyWall");
            this.Icon = Resources.Icons.firewall;
            this.StartPosition = FormStartPosition.CenterParent;
            this.ClientSize = new Size(640, 495);
            this.MinimumSize = new Size(560, 440);
            Utils.SetRightToLeft(this);

            int y = 14;
            var lblApp = new Label { Text = Utils.T("Application (.exe):", "Ứng dụng (.exe):"), Location = new Point(14, y + 3), AutoSize = true };
            txtAppPath = new TextBox
            {
                Location = new Point(140, y),
                Size = new Size(322, 23),
                Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right,
                Text = initialAppPath ?? string.Empty
            };
            var btnBrowse = new Button
            {
                Text = Utils.T("Browse...", "Chọn tệp..."),
                Location = new Point(468, y - 1),
                Size = new Size(80, 25),
                Anchor = AnchorStyles.Top | AnchorStyles.Right,
                UseVisualStyleBackColor = true
            };
            btnBrowse.Click += (_, _) =>
            {
                using var ofd = new OpenFileDialog
                {
                    Filter = Utils.T("Executables (*.exe)|*.exe|All files (*.*)|*.*", "Tệp thực thi (*.exe)|*.exe|Tất cả tệp (*.*)|*.*"),
                    CheckFileExists = true
                };
                if (ofd.ShowDialog(this) == DialogResult.OK)
                    txtAppPath.Text = ofd.FileName;
            };
            var btnClearApp = new Button
            {
                Text = Utils.T("Any", "Mọi App"),
                Location = new Point(554, y - 1),
                Size = new Size(72, 25),
                Anchor = AnchorStyles.Top | AnchorStyles.Right,
                UseVisualStyleBackColor = true
            };
            btnClearApp.Click += (_, _) => txtAppPath.Clear();

            y += 32;
            var lblDir = new Label { Text = Utils.T("Direction:", "Chiều kết nối:"), Location = new Point(14, y + 3), AutoSize = true };
            cmbDirection = new ComboBox { Location = new Point(140, y), Width = 220, DropDownStyle = ComboBoxStyle.DropDownList };
            cmbDirection.Items.AddRange(new object[]
            {
                Utils.T("⬇ Inbound (External -> This PC)", "⬇ Chiều Vào (Ngoài -> Máy bạn)"),
                Utils.T("⬆ Outbound (This PC -> External)", "⬆ Chiều Ra (Máy bạn -> Ngoài)")
            });
            cmbDirection.SelectedIndex = initialInbound ? 0 : 1;

            var lblProto = new Label { Text = Utils.T("Protocol:", "Giao thức:"), Location = new Point(374, y + 3), AutoSize = true };
            cmbProtocol = new ComboBox { Location = new Point(444, y), Width = 182, DropDownStyle = ComboBoxStyle.DropDownList };
            cmbProtocol.Items.AddRange(new object[] { Protocol.TCP, Protocol.UDP, Protocol.ICMPv4, Protocol.Any });
            int pIdx = cmbProtocol.Items.IndexOf(initialProto);
            cmbProtocol.SelectedIndex = (pIdx >= 0) ? pIdx : 0;

            y += 32;
            var lblIp = new Label { Text = Utils.T("Remote IP:", "IP đối tác / đích:"), Location = new Point(14, y + 3), AutoSize = true };
            txtRemoteIp = new TextBox
            {
                Location = new Point(140, y),
                Width = 220,
                Text = string.IsNullOrWhiteSpace(initialIp) ? "8.8.8.8" : initialIp!
            };
            chkLocalSubnet = new CheckBox
            {
                Text = Utils.T("Inside Local Subnet (LAN)", "Thuộc dải mạng nội bộ (LAN)"),
                Location = new Point(374, y + 2),
                AutoSize = true,
                UseVisualStyleBackColor = true
            };
            txtRemoteIp.TextChanged += (_, _) => UpdateLocalSubnetAutoFlag();

            y += 32;
            var lblPort = new Label { Text = Utils.T("Target Port:", "Cổng kiểm tra:"), Location = new Point(14, y + 3), AutoSize = true };
            txtPort = new TextBox
            {
                Location = new Point(140, y),
                Width = 100,
                Text = (initialPort.HasValue && initialPort.Value > 0) ? initialPort.Value.ToString(CultureInfo.InvariantCulture) : "443"
            };

            var lblMode = new Label { Text = Utils.T("Firewall Mode:", "Chế độ tường lửa:"), Location = new Point(260, y + 3), AutoSize = true };
            cmbMode = new ComboBox { Location = new Point(374, y), Width = 252, DropDownStyle = ComboBoxStyle.DropDownList };
            foreach (var m in ModeOptions)
                cmbMode.Items.Add(m.ToString());
            FirewallMode curMode = Controller.GetCurrentMode();
            int mIdx = Array.IndexOf(ModeOptions, curMode);
            cmbMode.SelectedIndex = (mIdx >= 0) ? mIdx : 0;

            y += 36;
            var btnTest = new Button
            {
                Text = Utils.T("Evaluate Rule Decision", "Kiểm tra kết quả (Test Rule)"),
                Location = new Point(140, y),
                Size = new Size(230, 30),
                Image = GlobalInstances.ApplyBtnIcon,
                TextImageRelation = TextImageRelation.ImageBeforeText,
                UseVisualStyleBackColor = true
            };
            btnTest.Click += (_, _) => Evaluate();

            btnOpenTab = new Button
            {
                Text = Utils.T("Open Matched Tab in Rules Manager...", "Mở tab quy tắc khớp..."),
                Location = new Point(378, y),
                Size = new Size(248, 30),
                Enabled = false,
                UseVisualStyleBackColor = true
            };
            btnOpenTab.Click += (_, _) =>
            {
                int target = (LastManagerTabIdx >= 3 && LastManagerTabIdx <= 5)
                    ? LastManagerTabIdx
                    : (cmbDirection.SelectedIndex == 0 ? BlockedManagerForm.NAV_INBOUND : BlockedManagerForm.NAV_OUTBOUND);
                Controller.ShowBlockedManager(target);
            };

            y += 40;
            pnlVerdict = new Panel
            {
                Location = new Point(14, y),
                Size = new Size(612, 48),
                Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right,
                BackColor = Color.FromArgb(62, 66, 74)
            };
            lblVerdict = new Label
            {
                Location = new Point(12, 4),
                Size = new Size(588, 22),
                ForeColor = Color.White,
                BackColor = Color.Transparent,
                Font = new Font(this.Font.FontFamily, 10.5f, FontStyle.Bold),
                AutoEllipsis = true
            };
            lblWinningRule = new Label
            {
                Location = new Point(12, 26),
                Size = new Size(588, 18),
                ForeColor = Color.Gainsboro,
                BackColor = Color.Transparent,
                AutoEllipsis = true
            };
            pnlVerdict.Controls.AddRange(new Control[] { lblVerdict, lblWinningRule });

            y += 56;
            txtDetails = new TextBox
            {
                Location = new Point(14, y),
                Size = new Size(612, 188),
                Anchor = AnchorStyles.Top | AnchorStyles.Bottom | AnchorStyles.Left | AnchorStyles.Right,
                Multiline = true,
                ReadOnly = true,
                ScrollBars = ScrollBars.Both
            };

            var btnClose = new Button
            {
                Text = Utils.T("Close", "Đóng"),
                Location = new Point(534, 454),
                Size = new Size(92, 30),
                Anchor = AnchorStyles.Bottom | AnchorStyles.Right,
                DialogResult = DialogResult.Cancel,
                UseVisualStyleBackColor = true
            };

            this.AcceptButton = btnTest;
            this.CancelButton = btnClose;
            this.Controls.AddRange(new Control[]
            {
                lblApp, txtAppPath, btnBrowse, btnClearApp,
                lblDir, cmbDirection, lblProto, cmbProtocol,
                lblIp, txtRemoteIp, chkLocalSubnet,
                lblPort, txtPort, lblMode, cmbMode,
                btnTest, btnOpenTab, pnlVerdict, txtDetails, btnClose
            });

            if (Utils.IsDarkModeActive(ActiveConfig.Controller))
                DarkMode = new DarkModeCS(this, false) { ColorMode = DarkModeCS.DisplayMode.DarkMode };

            UpdateLocalSubnetAutoFlag();
            Evaluate();
        }

        private void UpdateLocalSubnetAutoFlag()
        {
            string raw = txtRemoteIp.Text.Trim();
            if (string.Equals(raw, RuleDef.LOCALSUBNET_ID, StringComparison.OrdinalIgnoreCase))
            {
                chkLocalSubnet.Checked = true;
                return;
            }
            if (IPAddress.TryParse(raw, out var ip))
            {
                var kind = NetworkClassifier.ClassifyRemoteAddress(ip, NetworkClassifier.GetLocalSubnets());
                chkLocalSubnet.Checked = (kind == RemoteNetworkKind.Local) || (kind == RemoteNetworkKind.Loopback);
            }
        }

        private void Evaluate()
        {
            bool isInbound = cmbDirection.SelectedIndex == 0;
            Protocol proto = cmbProtocol.SelectedItem is Protocol p ? p : Protocol.TCP;
            int.TryParse(txtPort.Text.Trim(), out int port);

            IPAddress? remoteIp = null;
            string rawIp = txtRemoteIp.Text.Trim();
            if (!string.IsNullOrEmpty(rawIp) && !string.Equals(rawIp, "*", StringComparison.Ordinal))
            {
                int slash = rawIp.IndexOf('/');
                string candidate = (slash > 0) ? rawIp.Substring(0, slash).Trim() : rawIp;
                IPAddress.TryParse(candidate, out remoteIp);
            }

            FirewallMode simMode = ((cmbMode.SelectedIndex >= 0) && (cmbMode.SelectedIndex < ModeOptions.Length))
                ? ModeOptions[cmbMode.SelectedIndex]
                : Controller.GetCurrentMode();

            var query = new ConnectionDiagnosticQuery
            {
                AppPath = txtAppPath.Text.Trim(),
                Protocol = proto,
                IsInbound = isInbound,
                LocalPort = isInbound ? port : 0,
                RemotePort = isInbound ? 0 : port,
                RemoteAddress = remoteIp,
                IsLocalNetwork = chkLocalSubnet.Checked
            };

            var res = RuleMatchDiagnostics.Diagnose(query, ActiveConfig.Service, simMode);
            pnlVerdict.BackColor = res.IsAllowed ? Color.FromArgb(30, 108, 60) : Color.FromArgb(165, 38, 38);
            lblVerdict.Text = res.VerdictLabel;
            lblWinningRule.Text = Utils.T($"Winning Rule: {res.WinningRuleSummary}", $"Quy tắc quyết định: {res.WinningRuleSummary}");
            txtDetails.Text = res.DetailsText;
            LastManagerTabIdx = res.ManagerTabIndex;
            btnOpenTab.Enabled = true;
        }
    }
}
