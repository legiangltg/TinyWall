using DarkModeForms;
using pylorak.Windows;
using pylorak.Windows.NetStat;
using System;
using System.Collections.Generic;
using System.Drawing;
using System.Net;
using System.Windows.Forms;

namespace pylorak.TinyWall
{
    internal sealed class LanRuleForm : Form
    {
        private readonly DarkModeCS? DarkMode;
        private readonly TextBox txtAddress;
        private readonly Button btnPickAddress;
        private readonly CheckBox chkEnabled;
        private readonly ComboBox cmbProtocol;
        private readonly ComboBox cmbInbound;
        private readonly TextBox txtInboundPorts;
        private readonly ComboBox cmbOutbound;
        private readonly TextBox txtOutboundPorts;
        private readonly TextBox txtNote;
        private readonly Button btnOk;
        private readonly Button btnCancel;

        private static readonly Protocol[] ProtocolOptions =
        {
            Protocol.Any,
            Protocol.TcpUdp,
            Protocol.TCP,
            Protocol.UDP,
            Protocol.ICMPv4,
            Protocol.ICMPv6
        };

        internal LanIpRule Rule { get; private set; }

        internal LanRuleForm(LanIpRule rule)
        {
            Rule = Utils.DeepClone(rule);

            this.Text = Utils.T("LAN IP Rule - TinyWall", "Quy tắc IP mạng LAN - TinyWall");
            this.Icon = Resources.Icons.firewall;
            this.FormBorderStyle = FormBorderStyle.FixedDialog;
            this.MaximizeBox = false;
            this.MinimizeBox = false;
            this.StartPosition = FormStartPosition.CenterParent;
            this.ClientSize = new Size(510, 360);
            Utils.SetRightToLeft(this);

            int y = 14;
            var lblAddress = new Label { Text = Utils.T("IP / Subnet:", "IP / Dải mạng:"), Location = new Point(14, y + 3), AutoSize = true };
            txtAddress = new TextBox
            {
                Location = new Point(115, y),
                Width = 288,
                Text = Rule.Address
            };
            btnPickAddress = new Button
            {
                Text = Utils.T("Select...", "Chọn..."),
                Location = new Point(409, y - 1),
                Size = new Size(86, 24)
            };
            btnPickAddress.Click += BtnPickAddress_Click;

            y += 26;
            var lblAddrHint = new Label
            {
                Text = Utils.T("e.g. 192.168.1.50, 192.168.1.0/24, LocalSubnet, DefaultGateway", "vd: 192.168.1.50, 192.168.1.0/24, LocalSubnet, DefaultGateway"),
                Location = new Point(115, y),
                AutoSize = true
            };

            y += 24;
            chkEnabled = new CheckBox
            {
                Text = Utils.T("Enable this LAN rule", "Bật quy tắc LAN này"),
                Location = new Point(115, y),
                AutoSize = true,
                Checked = Rule.Enabled
            };

            y += 28;
            var lblProtocol = new Label { Text = Utils.T("Protocol:", "Giao thức:"), Location = new Point(14, y + 3), AutoSize = true };
            cmbProtocol = new ComboBox
            {
                Location = new Point(115, y),
                Width = 170,
                DropDownStyle = ComboBoxStyle.DropDownList
            };
            cmbProtocol.Items.AddRange(new object[]
            {
                Utils.T("Any (All protocols)", "Tất cả giao thức"),
                "TCP & UDP",
                "TCP",
                "UDP",
                "ICMPv4",
                "ICMPv6"
            });
            int protoIdx = Array.IndexOf(ProtocolOptions, Rule.Protocol);
            cmbProtocol.SelectedIndex = (protoIdx >= 0) ? protoIdx : 0;
            cmbProtocol.SelectedIndexChanged += (_, _) => UpdatePortInputsState();

            y += 34;
            var grpDirections = new GroupBox
            {
                Text = Utils.T("Inbound & Outbound Permissions", "Quyền Chiều vào (In) & Chiều ra (Out)"),
                Location = new Point(14, y),
                Size = new Size(481, 140)
            };

            var lblInbound = new Label { Text = Utils.T("⬇ Inbound (IN):", "⬇ Chiều Vào (IN):"), Location = new Point(14, 28), AutoSize = true };
            cmbInbound = new ComboBox
            {
                Location = new Point(118, 25),
                Width = 155,
                DropDownStyle = ComboBoxStyle.DropDownList
            };
            cmbInbound.Items.AddRange(new object[]
            {
                Utils.T("Default (inherit)", "Mặc định (kế thừa)"),
                Utils.T("⬇ Allow Inbound", "⬇ Cho phép Vào"),
                Utils.T("⬇ Block Inbound", "⬇ Chặn Vào")
            });
            cmbInbound.SelectedIndex = (int)Rule.InboundAction;
            cmbInbound.SelectedIndexChanged += (_, _) => UpdatePortInputsState();

            var lblInPorts = new Label { Text = Utils.T("Local Ports:", "Cổng máy (Local):"), Location = new Point(280, 28), AutoSize = true };
            txtInboundPorts = new TextBox
            {
                Location = new Point(378, 25),
                Width = 88,
                Text = Rule.InboundPorts
            };

            var lblOutbound = new Label { Text = Utils.T("⬆ Outbound (OUT):", "⬆ Chiều Ra (OUT):"), Location = new Point(14, 64), AutoSize = true };
            cmbOutbound = new ComboBox
            {
                Location = new Point(118, 61),
                Width = 155,
                DropDownStyle = ComboBoxStyle.DropDownList
            };
            cmbOutbound.Items.AddRange(new object[]
            {
                Utils.T("Default (inherit)", "Mặc định (kế thừa)"),
                Utils.T("⬆ Allow Outbound", "⬆ Cho phép Ra"),
                Utils.T("⬆ Block Outbound", "⬆ Chặn Ra")
            });
            cmbOutbound.SelectedIndex = (int)Rule.OutboundAction;
            cmbOutbound.SelectedIndexChanged += (_, _) => UpdatePortInputsState();

            var lblOutPorts = new Label { Text = Utils.T("Remote Ports:", "Cổng đích (Remote):"), Location = new Point(276, 64), AutoSize = true };
            txtOutboundPorts = new TextBox
            {
                Location = new Point(378, 61),
                Width = 88,
                Text = Rule.OutboundPorts
            };

            var lblPortsHint = new Label
            {
                Text = Utils.T("Local = listening port on this PC (Inbound); Remote = target port (Outbound). Empty = all.", "Cổng máy (Local) = cổng lắng nghe khi vào; Cổng đích (Remote) = cổng gọi ra. Để trống = mọi cổng."),
                Location = new Point(14, 102),
                Size = new Size(455, 28),
                AutoEllipsis = true
            };

            grpDirections.Controls.AddRange(new Control[]
            {
                lblInbound, cmbInbound, lblInPorts, txtInboundPorts,
                lblOutbound, cmbOutbound, lblOutPorts, txtOutboundPorts,
                lblPortsHint
            });

            y += 152;
            var lblNote = new Label { Text = Utils.T("Note:", "Ghi chú:"), Location = new Point(14, y + 3), AutoSize = true };
            txtNote = new TextBox
            {
                Location = new Point(115, y),
                Width = 380,
                Text = Rule.Note
            };

            btnOk = new Button
            {
                Text = Utils.T("OK", "Đồng ý"),
                Location = new Point(323, 318),
                Size = new Size(82, 28),
                Image = GlobalInstances.ApplyBtnIcon,
                TextImageRelation = TextImageRelation.ImageBeforeText
            };
            btnOk.Click += BtnOk_Click;

            btnCancel = new Button
            {
                Text = Utils.T("Cancel", "Hủy"),
                DialogResult = DialogResult.Cancel,
                Location = new Point(413, 318),
                Size = new Size(82, 28),
                Image = GlobalInstances.CancelBtnIcon,
                TextImageRelation = TextImageRelation.ImageBeforeText
            };

            this.AcceptButton = btnOk;
            this.CancelButton = btnCancel;
            this.Controls.AddRange(new Control[]
            {
                lblAddress, txtAddress, btnPickAddress, lblAddrHint,
                chkEnabled, lblProtocol, cmbProtocol,
                grpDirections, lblNote, txtNote,
                btnOk, btnCancel
            });

            UpdatePortInputsState();

            if (Utils.IsDarkModeActive(ActiveConfig.Controller))
                DarkMode = new DarkModeCS(this, false) { ColorMode = DarkModeCS.DisplayMode.DarkMode };
        }

        private void UpdatePortInputsState()
        {
            Protocol proto = ProtocolOptions[Math.Max(0, cmbProtocol.SelectedIndex)];
            bool supportsPorts = LanIpRule.SupportsPorts(proto);
            txtInboundPorts.Enabled = supportsPorts && (cmbInbound.SelectedIndex != (int)LanRuleAction.Default);
            txtOutboundPorts.Enabled = supportsPorts && (cmbOutbound.SelectedIndex != (int)LanRuleAction.Default);
        }

        private void BtnPickAddress_Click(object? sender, EventArgs e)
        {
            var menu = new ContextMenuStrip();

            void AddPickItem(string label, string value)
            {
                var item = new ToolStripMenuItem(label);
                item.Click += (_, _) => txtAddress.Text = value;
                menu.Items.Add(item);
            }

            AddPickItem(Utils.T("LocalSubnet (All detected local subnets)", "LocalSubnet (Tất cả dải mạng LAN phát hiện được)"), RuleDef.LOCALSUBNET_ID);
            AddPickItem(Utils.T("DefaultGateway (Router / Gateway)", "DefaultGateway (Bộ định tuyến / Cổng mặc định)"), "DefaultGateway");
            AddPickItem(Utils.T("DNS (Configured DNS servers)", "DNS (Máy chủ DNS đang cấu hình)"), "DNS");

            var localSubnets = NetworkClassifier.GetLocalSubnets();
            if (localSubnets.Count > 0)
            {
                menu.Items.Add(new ToolStripSeparator());
                var seenSubnets = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                foreach (var subnet in localSubnets)
                {
                    string s = subnet.ToString();
                    if (seenSubnets.Add(s))
                        AddPickItem(Utils.T($"Local Subnet: {s}", $"Dải mạng LAN: {s}"), s);
                }
            }

            var activeLanIps = CollectActiveLanIps(localSubnets);
            if (activeLanIps.Count > 0)
            {
                menu.Items.Add(new ToolStripSeparator());
                foreach (string ip in activeLanIps)
                    AddPickItem(Utils.T($"Active LAN IP: {ip}", $"IP LAN đang kết nối: {ip}"), ip);
            }

            menu.Show(btnPickAddress, new Point(0, btnPickAddress.Height));
        }

        private static List<string> CollectActiveLanIps(IReadOnlyList<pylorak.Utilities.IpAddrMask> localSubnets)
        {
            var result = new List<string>();
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            try
            {
                void CollectFromTable(TcpTable table)
                {
                    foreach (TcpRow row in table)
                    {
                        IPAddress addr = row.RemoteEndPoint.Address;
                        if (NetworkClassifier.ClassifyRemoteAddress(addr, localSubnets) == RemoteNetworkKind.Local)
                        {
                            string s = addr.ToString();
                            if (seen.Add(s))
                                result.Add(s);
                        }
                    }
                }

                CollectFromTable(NetStat.GetExtendedTcp4Table(false));
                CollectFromTable(NetStat.GetExtendedTcp6Table(false));
            }
            catch { }

            result.Sort(StringComparer.OrdinalIgnoreCase);
            return result;
        }

        private void BtnOk_Click(object? sender, EventArgs e)
        {
            if (!LanIpRule.TryNormalizeAddress(txtAddress.Text, out string normalizedAddr))
            {
                MessageBox.Show(
                    this,
                    Utils.T(
                        "Please enter a valid IP address, CIDR subnet (e.g. 192.168.1.50 or 192.168.1.0/24), or preset (LocalSubnet, DefaultGateway, DNS).",
                        "Vui lòng nhập địa chỉ IP, dải CIDR hợp lệ (vd: 192.168.1.50 hoặc 192.168.1.0/24), hoặc mẫu (LocalSubnet, DefaultGateway, DNS)."),
                    Resources.Messages.TinyWall,
                    MessageBoxButtons.OK,
                    MessageBoxIcon.Warning);
                txtAddress.Focus();
                return;
            }

            var inAction = (LanRuleAction)Math.Max(0, cmbInbound.SelectedIndex);
            var outAction = (LanRuleAction)Math.Max(0, cmbOutbound.SelectedIndex);
            if ((inAction == LanRuleAction.Default) && (outAction == LanRuleAction.Default))
            {
                MessageBox.Show(
                    this,
                    Utils.T(
                        "Please select Allow or Block for at least Inbound or Outbound.",
                        "Vui lòng chọn Cho phép hoặc Chặn cho ít nhất Chiều vào (Inbound) hoặc Chiều ra (Outbound)."),
                    Resources.Messages.TinyWall,
                    MessageBoxButtons.OK,
                    MessageBoxIcon.Warning);
                return;
            }

            Protocol proto = ProtocolOptions[Math.Max(0, cmbProtocol.SelectedIndex)];
            string inPorts = string.Empty;
            string outPorts = string.Empty;
            if (LanIpRule.SupportsPorts(proto))
            {
                if ((inAction != LanRuleAction.Default) && !LanIpRule.TryNormalizePorts(txtInboundPorts.Text, out inPorts))
                {
                    MessageBox.Show(
                        this,
                        Utils.T(
                            "Invalid Inbound ports format. Use comma-separated ports or ranges (e.g. 445 or 80,443,8000-8080).",
                            "Định dạng cổng Inbound không hợp lệ. Dùng các cổng hoặc dải cổng cách nhau bởi dấu phẩy (vd: 445 hoặc 80,443,8000-8080)."),
                        Resources.Messages.TinyWall,
                        MessageBoxButtons.OK,
                        MessageBoxIcon.Warning);
                    txtInboundPorts.Focus();
                    return;
                }

                if ((outAction != LanRuleAction.Default) && !LanIpRule.TryNormalizePorts(txtOutboundPorts.Text, out outPorts))
                {
                    MessageBox.Show(
                        this,
                        Utils.T(
                            "Invalid Outbound ports format. Use comma-separated ports or ranges (e.g. 445 or 80,443,8000-8080).",
                            "Định dạng cổng Outbound không hợp lệ. Dùng các cổng hoặc dải cổng cách nhau bởi dấu phẩy (vd: 445 hoặc 80,443,8000-8080)."),
                        Resources.Messages.TinyWall,
                        MessageBoxButtons.OK,
                        MessageBoxIcon.Warning);
                    txtOutboundPorts.Focus();
                    return;
                }
            }

            Rule.Enabled = chkEnabled.Checked;
            Rule.Address = normalizedAddr;
            Rule.Protocol = proto;
            Rule.InboundAction = inAction;
            Rule.OutboundAction = outAction;
            Rule.InboundPorts = inPorts;
            Rule.OutboundPorts = outPorts;
            Rule.Note = txtNote.Text.Trim();

            this.DialogResult = DialogResult.OK;
            this.Close();
        }
    }
}
