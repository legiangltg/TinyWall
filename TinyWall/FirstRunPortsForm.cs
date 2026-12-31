using DarkModeForms;
using pylorak.Windows;
using System;
using System.Collections.Generic;
using System.Drawing;
using System.Linq;
using System.Windows.Forms;

namespace pylorak.TinyWall
{
    internal sealed class FirstRunPortsForm : Form
    {
        internal const string RULE_NOTE_TAG = "First-run Remote Ports (Inbound LAN)";

        private readonly TinyWallController Controller;
        private readonly DarkModeCS? DarkMode;
        private readonly CheckBox chkEnablePorts;
        private readonly CheckBox chkLanOnly;
        private readonly TextBox txtPorts;
        private readonly List<(CheckBox CheckBox, string[] Tokens)> PresetChecks = new();
        private readonly Button btnSave;
        private readonly Button btnSkip;
        private bool suppressPresetSync;
        private bool HandledClosing;

        internal FirstRunPortsForm(TinyWallController controller, bool isFirstRun = true)
        {
            Controller = controller;

            this.Text = isFirstRun
                ? Utils.T("First-Run Setup: Default Remote Ports (LAN Inbound) - TinyWall", "Thiết lập lần đầu: Cổng Remote mặc định (LAN Inbound) - TinyWall")
                : Utils.T("Default Remote Ports (LAN Inbound) - TinyWall", "Cổng Remote mặc định (LAN Inbound) - TinyWall");
            this.Icon = Resources.Icons.firewall;
            this.FormBorderStyle = FormBorderStyle.FixedDialog;
            this.MaximizeBox = false;
            this.MinimizeBox = false;
            this.StartPosition = FormStartPosition.CenterScreen;
            this.ClientSize = new Size(520, 366);
            Utils.SetRightToLeft(this);

            var lblIntro = new Label
            {
                Text = isFirstRun
                    ? Utils.T(
                        "TinyWall keeps Windows Default Firewall active until you confirm these remote ports so your current remote session won't be cut off:",
                        "TinyWall tạm giữ tường lửa mặc định của Windows cho đến khi bạn xác nhận danh sách cổng dưới đây để tránh mất kết nối Remote:")
                    : Utils.T(
                        "Configure default remote ports allowed for INBOUND connections:",
                        "Cấu hình các cổng remote mặc định được phép kết nối CHIỀU VÀO (INBOUND):"),
                Location = new Point(14, 14),
                Size = new Size(492, 36)
            };

            string subnetsText = Utils.T("(none detected)", "(không phát hiện)");
            try
            {
                if (NetworkAdapterEnumerator.EnumerateActiveAdapters(out var uList, out _, out _))
                {
                    var subs = uList
                        .Where(u => !u.IsLoopback && !u.IsLinkLocal)
                        .Select(u => u.Subnet.ToString())
                        .Distinct(StringComparer.OrdinalIgnoreCase)
                        .ToList();
                    if (subs.Count > 0)
                        subnetsText = string.Join(", ", subs);
                }
            }
            catch { }

            var lblScope = new Label
            {
                Text = Utils.T(
                    $"Direction: Inbound only   |   Protocol: TCP && UDP   |   LAN Subnets: {subnetsText}",
                    $"Chiều: Chỉ Inbound   |   Giao thức: TCP && UDP   |   Mạng LAN: {subnetsText}"),
                Location = new Point(14, 56),
                Size = new Size(482, 20),
                AutoEllipsis = true
            };

            var existingRule = FindExistingFirstRunRule(ActiveConfig.Service);
            bool initialEnabled = (existingRule != null) ? existingRule.Enabled : true;
            bool initialLanOnly = (existingRule == null) || !string.Equals(existingRule.Address, "*", StringComparison.Ordinal);
            string initialPorts = (existingRule != null && !string.IsNullOrWhiteSpace(existingRule.InboundPorts))
                ? existingRule.InboundPorts
                : ServerConfiguration.DEFAULT_FIRST_RUN_REMOTE_PORTS;

            chkEnablePorts = new CheckBox
            {
                Text = Utils.T("Enable Inbound access for the following remote ports:", "Cho phép truy cập Inbound cho các cổng remote sau:"),
                Location = new Point(14, 86),
                AutoSize = true,
                Checked = initialEnabled
            };

            var lblPorts = new Label { Text = Utils.T("Ports:", "Cổng:"), Location = new Point(14, 118), AutoSize = true };
            txtPorts = new TextBox
            {
                Location = new Point(66, 115),
                Size = new Size(438, 23),
                Text = initialPorts,
                Enabled = initialEnabled
            };

            chkLanOnly = new CheckBox
            {
                Text = Utils.T("Local Network (LAN) only (uncheck if connecting via Internet / VPN / NAT)", "Chỉ mở trong mạng nội bộ (LAN) (bỏ chọn nếu điều khiển từ Internet / VPN / NAT)"),
                Location = new Point(66, 146),
                AutoSize = true,
                Checked = initialLanOnly,
                Enabled = initialEnabled
            };

            chkEnablePorts.CheckedChanged += (_, _) =>
            {
                txtPorts.Enabled = chkEnablePorts.Checked;
                chkLanOnly.Enabled = chkEnablePorts.Checked;
                foreach (var p in PresetChecks)
                    p.CheckBox.Enabled = chkEnablePorts.Checked;
            };

            var lblPresets = new Label
            {
                Text = Utils.T("Quick presets:", "Cổng nhanh:"),
                Location = new Point(14, 174),
                AutoSize = true
            };

            var presets = new (string Label, string[] Tokens, int X, int Y)[]
            {
                ("RDP (3389)", new[] { "3389" }, 96, 172),
                ("TinyWall (15973)", new[] { "15973" }, 204, 172),
                ("SMB (445)", new[] { "445" }, 346, 172),
                ("SQL Server (1433)", new[] { "1433" }, 96, 198),
                ("HTTP/S (80,443)", new[] { "80", "443" }, 224, 198),
                ("SSH (22)", new[] { "22" }, 346, 198)
            };
            foreach (var p in presets)
            {
                var cb = new CheckBox
                {
                    Text = p.Label,
                    Location = new Point(p.X, p.Y),
                    AutoSize = true,
                    Enabled = initialEnabled
                };
                string[] tokens = p.Tokens;
                cb.CheckedChanged += (_, _) => TogglePresetTokens(tokens, cb.Checked);
                PresetChecks.Add((cb, tokens));
                this.Controls.Add(cb);
            }
            this.Controls.Add(lblPresets);
            txtPorts.TextChanged += (_, _) => SyncCheckboxesFromText();
            SyncCheckboxesFromText();

            var lblHint = new Label
            {
                Text = Utils.T(
                    "Comma-separated ports or ranges (e.g. 3389,15973 or 3389,15973,5900-5910).\r\n3389 = Windows Remote Desktop (RDP). TCP & UDP Inbound.",
                    "Các cổng hoặc dải cổng cách nhau bởi dấu phẩy (vd: 3389,15973 hoặc 3389,15973,5900-5910).\r\n3389 = Remote Desktop (RDP). Cho phép chiều vào TCP & UDP."),
                Location = new Point(66, 232),
                Size = new Size(438, 36)
            };

            btnSave = new Button
            {
                Text = Utils.T("Save && Apply", "Lưu && Áp dụng"),
                Location = new Point(302, 316),
                Size = new Size(110, 30),
                Image = GlobalInstances.ApplyBtnIcon,
                TextImageRelation = TextImageRelation.ImageBeforeText
            };
            btnSave.Click += BtnSave_Click;

            btnSkip = new Button
            {
                Text = isFirstRun ? Utils.T("Skip", "Bỏ qua") : Utils.T("Cancel", "Hủy"),
                Location = new Point(420, 316),
                Size = new Size(84, 30),
                DialogResult = DialogResult.Cancel
            };
            btnSkip.Click += (_, _) => MarkPromptedIfNeeded();

            this.FormClosing += (_, _) => MarkPromptedIfNeeded();
            this.AcceptButton = btnSave;
            this.CancelButton = btnSkip;
            this.Controls.AddRange(new Control[]
            {
                lblIntro, lblScope, chkEnablePorts, lblPorts, txtPorts, chkLanOnly, lblHint, btnSave, btnSkip
            });

            if (Utils.IsDarkModeActive(ActiveConfig.Controller))
                DarkMode = new DarkModeCS(this, false) { ColorMode = DarkModeCS.DisplayMode.DarkMode };
        }

        private List<string> ParsePortTokens()
        {
            return (txtPorts.Text ?? string.Empty)
                .Split(new[] { ',', ';', ' ' }, StringSplitOptions.RemoveEmptyEntries)
                .Select(s => s.Trim())
                .Where(s => s.Length > 0)
                .ToList();
        }

        private void SyncCheckboxesFromText()
        {
            if (suppressPresetSync)
                return;

            suppressPresetSync = true;
            try
            {
                var current = new HashSet<string>(ParsePortTokens(), StringComparer.OrdinalIgnoreCase);
                foreach (var p in PresetChecks)
                    p.CheckBox.Checked = p.Tokens.All(t => current.Contains(t));
            }
            finally
            {
                suppressPresetSync = false;
            }
        }

        private void TogglePresetTokens(string[] tokens, bool add)
        {
            if (suppressPresetSync)
                return;

            suppressPresetSync = true;
            try
            {
                var list = ParsePortTokens();
                if (add)
                {
                    foreach (var t in tokens)
                    {
                        if (!list.Contains(t, StringComparer.OrdinalIgnoreCase))
                            list.Add(t);
                    }
                }
                else
                {
                    var removeSet = new HashSet<string>(tokens, StringComparer.OrdinalIgnoreCase);
                    list.RemoveAll(x => removeSet.Contains(x));
                }
                txtPorts.Text = string.Join(",", list);
            }
            finally
            {
                suppressPresetSync = false;
            }
        }

        private static LanIpRule? FindExistingFirstRunRule(ServerConfiguration cfg)
        {
            return cfg.ActiveProfile.LanRules.FirstOrDefault(r =>
                string.Equals(r.Note, RULE_NOTE_TAG, StringComparison.OrdinalIgnoreCase));
        }

        private void MarkPromptedIfNeeded()
        {
            if (HandledClosing)
                return;
            HandledClosing = true;

            if (!ActiveConfig.Service.FirstRunPortsPrompted && Controller.EnsureUnlockedServer(false))
            {
                var confCopy = Utils.DeepClone(ActiveConfig.Service);
                confCopy.FirstRunPortsPrompted = true;
                Controller.ApplyFirewallSettings(confCopy, false);
            }
        }

        private void BtnSave_Click(object? sender, EventArgs e)
        {
            if (!Controller.EnsureUnlockedServer())
                return;

            string normalizedPorts = string.Empty;
            if (chkEnablePorts.Checked)
            {
                if (!LanIpRule.TryNormalizePorts(txtPorts.Text, out normalizedPorts) || string.IsNullOrEmpty(normalizedPorts))
                {
                    MessageBox.Show(
                        this,
                        Utils.T("Please enter valid comma-separated port numbers or ranges (e.g. 3389,15973).", "Vui lòng nhập số cổng hoặc dải cổng hợp lệ cách nhau bởi dấu phẩy (vd: 3389,15973)."),
                        Resources.Messages.TinyWall,
                        MessageBoxButtons.OK,
                        MessageBoxIcon.Warning);
                    txtPorts.Focus();
                    return;
                }
            }

            var confCopy = Utils.DeepClone(ActiveConfig.Service);
            confCopy.FirstRunPortsPrompted = true;

            string targetAddr = chkLanOnly.Checked ? RuleDef.LOCALSUBNET_ID : "*";
            var rule = FindExistingFirstRunRule(confCopy);
            if (chkEnablePorts.Checked)
            {
                if (rule == null)
                {
                    rule = new LanIpRule(targetAddr)
                    {
                        Note = RULE_NOTE_TAG
                    };
                    confCopy.ActiveProfile.LanRules.Add(rule);
                }
                rule.Enabled = true;
                rule.Address = targetAddr;
                rule.InboundAction = LanRuleAction.Allow;
                rule.OutboundAction = LanRuleAction.Default;
                rule.Protocol = Protocol.TcpUdp;
                rule.InboundPorts = normalizedPorts;
            }
            else if (rule != null)
            {
                rule.Enabled = false;
            }

            HandledClosing = true;
            Controller.ApplyFirewallSettings(confCopy);
            this.DialogResult = DialogResult.OK;
            this.Close();
        }
    }
}
