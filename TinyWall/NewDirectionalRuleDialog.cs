using DarkModeForms;
using pylorak.Windows;
using System;
using System.Collections.Generic;
using System.Drawing;
using System.Linq;
using System.Windows.Forms;

namespace pylorak.TinyWall
{
    internal enum NewRuleKind
    {
        Program = 0,
        Port = 1,
        IpAddress = 2,
        Combined = 3,
        Domain = 4
    }

    internal sealed class NewDirectionalRuleDialog : Form
    {
        private readonly RuleDirection BaseDirection;
        private readonly DarkModeCS? DarkMode;

        private readonly RadioButton rbProgram;
        private readonly RadioButton rbPort;
        private readonly RadioButton rbIp;
        private readonly RadioButton rbCombined;
        private readonly RadioButton? rbDomain;

        private readonly RadioButton rbAllow;
        private readonly RadioButton rbBlock;
        private readonly CheckBox chkAlsoOppositeDir;

        private readonly Panel pnlProgram;
        private readonly TextBox txtAppPath;
        private ExceptionSubject? SelectedSubject;

        private readonly Panel pnlProtoPort;
        private readonly ComboBox cmbProto;
        private readonly TextBox txtPorts;
        private readonly Label lblPortsHint;

        private readonly Panel pnlIp;
        private readonly TextBox txtRemoteIp;
        private readonly CheckBox chkLanOnlyScope;

        private readonly Panel pnlDomain;
        private readonly TextBox txtDomain;

        internal bool ApplyToBothDirections => chkAlsoOppositeDir.Checked;

        internal NewDirectionalRuleDialog(RuleDirection direction)
        {
            BaseDirection = (direction == RuleDirection.Out) ? RuleDirection.Out : RuleDirection.In;
            bool isIn = (BaseDirection == RuleDirection.In);

            this.Text = isIn
                ? Utils.T("New Inbound Rule (Windows Firewall Style) - TinyWall", "Tạo Quy tắc Chiều Vào mới (Inbound Rule) - TinyWall")
                : Utils.T("New Outbound Rule (Windows Firewall Style) - TinyWall", "Tạo Quy tắc Chiều Ra mới (Outbound Rule) - TinyWall");
            this.Icon = Resources.Icons.firewall;
            this.FormBorderStyle = FormBorderStyle.FixedDialog;
            this.MaximizeBox = false;
            this.MinimizeBox = false;
            this.StartPosition = FormStartPosition.CenterParent;
            this.ClientSize = new Size(560, 485);
            Utils.SetRightToLeft(this);

            Color bannerBg = isIn ? Color.FromArgb(24, 96, 156) : Color.FromArgb(46, 114, 68);
            var pnlBanner = new Panel
            {
                Location = new Point(0, 0),
                Size = new Size(560, 36),
                BackColor = bannerBg
            };
            var lblBanner = new Label
            {
                Text = isIn
                    ? Utils.T("⬇ NEW INBOUND RULE — Traffic entering THIS computer (Local Port)", "⬇ TẠO INBOUND RULE — Lưu lượng TỪ NGOÀI VÀO máy tính này")
                    : Utils.T("⬆ NEW OUTBOUND RULE — Traffic leaving THIS computer (Remote Port)", "⬆ TẠO OUTBOUND RULE — Lưu lượng TỪ MÁY NÀY RA ngoài"),
                Font = new Font(this.Font.FontFamily, 9.5f, FontStyle.Bold),
                ForeColor = Color.White,
                BackColor = bannerBg,
                Location = new Point(14, 0),
                Size = new Size(532, 36),
                TextAlign = ContentAlignment.MiddleLeft
            };
            pnlBanner.Controls.Add(lblBanner);

            // Step 1: Rule Type
            var grpType = new GroupBox
            {
                Text = Utils.T("1. Rule Type", "1. Loại quy tắc"),
                Location = new Point(12, 44),
                Size = new Size(536, 86)
            };
            rbProgram = new RadioButton { Text = Utils.T("Program / App", "Ứng dụng / Dịch vụ"), Location = new Point(14, 22), AutoSize = true, Checked = true };
            rbPort = new RadioButton { Text = Utils.T("Port (TCP/UDP)", "Cổng (Port)"), Location = new Point(176, 22), AutoSize = true };
            rbIp = new RadioButton { Text = Utils.T("IP / CIDR Subnet", "Địa chỉ IP / Dải mạng"), Location = new Point(332, 22), AutoSize = true };
            rbCombined = new RadioButton { Text = Utils.T("Combined (App + IP + Port)", "Kết hợp (App + IP + Port)"), Location = new Point(14, 52), AutoSize = true };
            grpType.Controls.AddRange(new Control[] { rbProgram, rbPort, rbIp, rbCombined });

            if (!isIn)
            {
                rbDomain = new RadioButton { Text = Utils.T("Domain Blocklist (Hosts)", "Chặn Tên miền (Hosts)"), Location = new Point(220, 52), AutoSize = true };
                rbDomain.CheckedChanged += (_, _) => UpdateVisiblePanels();
                grpType.Controls.Add(rbDomain);
            }

            rbProgram.CheckedChanged += (_, _) => UpdateVisiblePanels();
            rbPort.CheckedChanged += (_, _) => UpdateVisiblePanels();
            rbIp.CheckedChanged += (_, _) => UpdateVisiblePanels();
            rbCombined.CheckedChanged += (_, _) => UpdateVisiblePanels();

            // Step 2: Action & Direction scope
            var grpAction = new GroupBox
            {
                Text = Utils.T("2. Action", "2. Hành động"),
                Location = new Point(12, 136),
                Size = new Size(536, 74)
            };
            rbAllow = new RadioButton
            {
                Text = Utils.T("✔ Allow the connection (Whitelist)", "✔ Cho phép kết nối (Allow / Whitelist)"),
                Location = new Point(14, 22),
                AutoSize = true,
                Checked = true
            };
            rbBlock = new RadioButton
            {
                Text = Utils.T("✖ Block the connection (Deny)", "✖ Chặn kết nối (Block)"),
                Location = new Point(276, 22),
                AutoSize = true
            };
            chkAlsoOppositeDir = new CheckBox
            {
                Text = isIn
                    ? Utils.T("Also create matching Outbound rule (Both In & Out)", "Áp dụng đồng thời cho cả Chiều Ra (Vào & Ra)")
                    : Utils.T("Also create matching Inbound rule (Both In & Out)", "Áp dụng đồng thời cho cả Chiều Vào (Vào & Ra)"),
                Location = new Point(14, 46),
                AutoSize = true,
                UseVisualStyleBackColor = true
            };
            grpAction.Controls.AddRange(new Control[] { rbAllow, rbBlock, chkAlsoOppositeDir });

            // Step 3: Details panels container
            var grpDetails = new GroupBox
            {
                Text = Utils.T("3. Rule Scope & Conditions", "3. Chi tiết điều kiện quy tắc"),
                Location = new Point(12, 216),
                Size = new Size(536, 214)
            };

            // Program panel
            pnlProgram = new Panel { Location = new Point(8, 20), Size = new Size(520, 62) };
            var lblApp = new Label { Text = Utils.T("Program (.exe):", "Ứng dụng / Tệp:"), Location = new Point(6, 6), AutoSize = true };
            txtAppPath = new TextBox { Location = new Point(110, 3), Size = new Size(314, 23) };
            var btnBrowseExe = new Button { Text = Utils.T("Browse...", "Chọn .exe..."), Location = new Point(430, 2), Size = new Size(84, 24), UseVisualStyleBackColor = true };
            btnBrowseExe.Click += (_, _) =>
            {
                using var ofd = new OpenFileDialog
                {
                    Filter = Utils.T("Executables (*.exe)|*.exe|All files (*.*)|*.*", "Tệp thực thi (*.exe)|*.exe|Tất cả tệp (*.*)|*.*"),
                    CheckFileExists = true
                };
                if (ofd.ShowDialog(this) == DialogResult.OK)
                {
                    SelectedSubject = new ExecutableSubject(ofd.FileName);
                    txtAppPath.Text = ofd.FileName;
                }
            };
            var btnPickProc = new Button { Text = Utils.T("Process...", "Tiến trình..."), Location = new Point(110, 32), Size = new Size(100, 24), UseVisualStyleBackColor = true };
            btnPickProc.Click += (_, _) =>
            {
                using var pf = new ProcessesForm(false);
                if ((pf.ShowDialog(this) == DialogResult.OK) && (pf.Selection.Count > 0))
                {
                    var p = pf.Selection[0];
                    SelectedSubject = p.Package.HasValue
                        ? new AppContainerSubject(p.Package.Value)
                        : (p.Services.Count > 0 ? new ServiceSubject(p.Path, p.Services.First()) : new ExecutableSubject(p.Path));
                    txtAppPath.Text = SelectedSubject is ExecutableSubject es ? es.ExecutablePath : SelectedSubject.ToString();
                }
            };
            var btnPickService = new Button { Text = Utils.T("Service...", "Dịch vụ..."), Location = new Point(216, 32), Size = new Size(100, 24), UseVisualStyleBackColor = true };
            btnPickService.Click += (_, _) =>
            {
                var svc = ServicesForm.ChooseService(this);
                if (svc != null)
                {
                    SelectedSubject = svc;
                    txtAppPath.Text = $"{svc.ServiceName} ({svc.ExecutablePath})";
                }
            };
            var btnPickUwp = new Button { Text = Utils.T("UWP App...", "App Store..."), Location = new Point(322, 32), Size = new Size(102, 24), UseVisualStyleBackColor = true };
            btnPickUwp.Click += (_, _) =>
            {
                var pkgs = UwpPackagesForm.ChoosePackage(this, false);
                if (pkgs.Count > 0)
                {
                    SelectedSubject = new AppContainerSubject(pkgs[0]);
                    txtAppPath.Text = SelectedSubject.ToString();
                }
            };
            pnlProgram.Controls.AddRange(new Control[] { lblApp, txtAppPath, btnBrowseExe, btnPickProc, btnPickService, btnPickUwp });

            // Proto & Port panel
            pnlProtoPort = new Panel { Location = new Point(8, 86), Size = new Size(520, 58) };
            var lblProto = new Label { Text = Utils.T("Protocol:", "Giao thức:"), Location = new Point(6, 6), AutoSize = true };
            cmbProto = new ComboBox { Location = new Point(110, 3), Width = 120, DropDownStyle = ComboBoxStyle.DropDownList };
            cmbProto.Items.AddRange(new object[] { Protocol.TcpUdp, Protocol.TCP, Protocol.UDP, Protocol.Any });
            cmbProto.SelectedIndex = 0;

            var lblPorts = new Label
            {
                Text = isIn ? Utils.T("Local Ports (In):", "Cổng mở (Vào):") : Utils.T("Remote Ports (Out):", "Cổng đích (Ra):"),
                Location = new Point(244, 6),
                AutoSize = true
            };
            txtPorts = new TextBox { Location = new Point(358, 3), Width = 156, Text = "*" };
            lblPortsHint = new Label
            {
                Text = Utils.T("e.g. * (all ports), 80, 443, 3389, or 8000-8080", "vd: * (tất cả cổng), 80, 443, 3389, hoặc 8000-8080"),
                Location = new Point(110, 32),
                Size = new Size(404, 18)
            };
            pnlProtoPort.Controls.AddRange(new Control[] { lblProto, cmbProto, lblPorts, txtPorts, lblPortsHint });

            // IP panel
            pnlIp = new Panel { Location = new Point(8, 148), Size = new Size(520, 56) };
            var lblIp = new Label { Text = Utils.T("Remote IP/CIDR:", "IP / Dải CIDR:"), Location = new Point(6, 6), AutoSize = true };
            txtRemoteIp = new TextBox { Location = new Point(110, 3), Size = new Size(404, 23), Text = "*" };
            chkLanOnlyScope = new CheckBox
            {
                Text = Utils.T("Restrict to Local Network only (LocalSubnet)", "Chỉ áp dụng trong mạng nội bộ LAN (LocalSubnet)"),
                Location = new Point(110, 31),
                AutoSize = true,
                UseVisualStyleBackColor = true
            };
            chkLanOnlyScope.CheckedChanged += (_, _) =>
            {
                if (chkLanOnlyScope.Checked)
                    txtRemoteIp.Text = RuleDef.LOCALSUBNET_ID;
                else if (string.Equals(txtRemoteIp.Text.Trim(), RuleDef.LOCALSUBNET_ID, StringComparison.OrdinalIgnoreCase))
                    txtRemoteIp.Text = "*";
            };
            pnlIp.Controls.AddRange(new Control[] { lblIp, txtRemoteIp, chkLanOnlyScope });

            // Domain panel (Outbound only)
            pnlDomain = new Panel { Location = new Point(8, 22), Size = new Size(520, 62), Visible = false };
            var lblDom = new Label { Text = Utils.T("Domain / Host:", "Tên miền:"), Location = new Point(6, 8), AutoSize = true };
            txtDomain = new TextBox { Location = new Point(110, 5), Size = new Size(404, 23) };
            var lblDomHint = new Label { Text = Utils.T("Blocked via Hosts blocklist (applies to Outbound DNS lookups)", "Chặn qua Hosts blocklist (ngăn phân giải tên miền Chiều Ra)"), Location = new Point(110, 34), Size = new Size(404, 18) };
            pnlDomain.Controls.AddRange(new Control[] { lblDom, txtDomain, lblDomHint });

            grpDetails.Controls.AddRange(new Control[] { pnlProgram, pnlProtoPort, pnlIp, pnlDomain });

            var btnCreate = new Button
            {
                Text = Utils.T("Create Rule", "Tạo quy tắc"),
                Location = new Point(352, 442),
                Size = new Size(106, 30),
                Image = GlobalInstances.ApplyBtnIcon,
                TextImageRelation = TextImageRelation.ImageBeforeText,
                UseVisualStyleBackColor = true
            };
            btnCreate.Click += BtnCreate_Click;

            var btnCancel = new Button
            {
                Text = Utils.T("Cancel", "Hủy"),
                Location = new Point(464, 442),
                Size = new Size(84, 30),
                DialogResult = DialogResult.Cancel,
                Image = GlobalInstances.CancelBtnIcon,
                TextImageRelation = TextImageRelation.ImageBeforeText,
                UseVisualStyleBackColor = true
            };

            this.AcceptButton = btnCreate;
            this.CancelButton = btnCancel;
            this.Controls.AddRange(new Control[] { pnlBanner, grpType, grpAction, grpDetails, btnCreate, btnCancel });

            if (Utils.IsDarkModeActive(ActiveConfig.Controller))
                DarkMode = new DarkModeCS(this, false) { ColorMode = DarkModeCS.DisplayMode.DarkMode };

            UpdateVisiblePanels();
        }

        private NewRuleKind GetSelectedKind()
        {
            if (rbPort.Checked) return NewRuleKind.Port;
            if (rbIp.Checked) return NewRuleKind.IpAddress;
            if (rbCombined.Checked) return NewRuleKind.Combined;
            if ((rbDomain != null) && rbDomain.Checked) return NewRuleKind.Domain;
            return NewRuleKind.Program;
        }

        private void UpdateVisiblePanels()
        {
            var kind = GetSelectedKind();
            bool isDomain = (kind == NewRuleKind.Domain);
            pnlDomain.Visible = isDomain;
            pnlProgram.Visible = (kind == NewRuleKind.Program) || (kind == NewRuleKind.Combined);
            pnlProtoPort.Visible = !isDomain;
            pnlIp.Visible = !isDomain;

            if (isDomain)
            {
                rbBlock.Checked = true;
                rbAllow.Enabled = false;
                chkAlsoOppositeDir.Checked = false;
                chkAlsoOppositeDir.Enabled = false;
            }
            else
            {
                rbAllow.Enabled = true;
                chkAlsoOppositeDir.Enabled = true;
            }

            if ((kind == NewRuleKind.Port) && (txtPorts.Text.Trim() == "*"))
                txtPorts.Text = (BaseDirection == RuleDirection.In) ? "8080" : "443";
        }

        internal FirewallExceptionV3? CreatedAppException { get; private set; }
        internal LanIpRule? CreatedLanRule { get; private set; }
        internal string? CreatedBlockedDomain { get; private set; }

        private void BtnCreate_Click(object? sender, EventArgs e)
        {
            var kind = GetSelectedKind();
            bool isAllow = rbAllow.Checked;
            RuleDirection dir = chkAlsoOppositeDir.Checked ? RuleDirection.InOut : BaseDirection;
            Protocol proto = (cmbProto.SelectedItem is Protocol p) ? p : Protocol.TcpUdp;

            if (kind == NewRuleKind.Domain)
            {
                string dom = txtDomain.Text.Trim().ToLowerInvariant();
                if (string.IsNullOrEmpty(dom) || dom.Contains(' '))
                {
                    MessageBox.Show(this, Utils.T("Please enter a valid domain name.", "Vui lòng nhập tên miền hợp lệ."), Resources.Messages.TinyWall, MessageBoxButtons.OK, MessageBoxIcon.Warning);
                    return;
                }
                CreatedBlockedDomain = dom;
                this.DialogResult = DialogResult.OK;
                return;
            }

            string portInput = txtPorts.Text.Trim();
            string normPorts = string.Empty;
            if (!string.IsNullOrEmpty(portInput) && portInput != "*")
            {
                if (!LanIpRule.TryNormalizePorts(portInput, out normPorts) || string.IsNullOrEmpty(normPorts))
                {
                    MessageBox.Show(this, Utils.T("Invalid port format (use numbers/ranges like 80,443 or 8000-8080, or *).", "Định dạng cổng không hợp lệ (vd: 80,443 hoặc 8000-8080, hoặc *)."), Resources.Messages.TinyWall, MessageBoxButtons.OK, MessageBoxIcon.Warning);
                    return;
                }
            }

            string rawIp = txtRemoteIp.Text.Trim();
            string normIp = "*";
            if (!string.IsNullOrEmpty(rawIp) && rawIp != "*")
            {
                if (!LanIpRule.TryNormalizeAddress(rawIp, out normIp) || string.IsNullOrEmpty(normIp))
                {
                    MessageBox.Show(this, Utils.T("Invalid IP / CIDR / LocalSubnet value.", "Định dạng IP / CIDR / LocalSubnet không hợp lệ."), Resources.Messages.TinyWall, MessageBoxButtons.OK, MessageBoxIcon.Warning);
                    return;
                }
            }

            if ((kind == NewRuleKind.Port) || (kind == NewRuleKind.IpAddress))
            {
                if ((kind == NewRuleKind.Port) && string.IsNullOrEmpty(normPorts))
                {
                    MessageBox.Show(this, Utils.T("Please specify at least one port (e.g. 8080).", "Vui lòng nhập ít nhất 1 cổng cụ thể (vd: 8080)."), Resources.Messages.TinyWall, MessageBoxButtons.OK, MessageBoxIcon.Warning);
                    return;
                }
                if ((kind == NewRuleKind.IpAddress) && (normIp == "*"))
                {
                    MessageBox.Show(this, Utils.T("Please specify an IP address, CIDR, or LocalSubnet.", "Vui lòng nhập IP, dải CIDR hoặc chọn LocalSubnet."), Resources.Messages.TinyWall, MessageBoxButtons.OK, MessageBoxIcon.Warning);
                    return;
                }

                LanRuleAction lanAct = isAllow ? LanRuleAction.Allow : LanRuleAction.Block;
                bool applyIn = (dir == RuleDirection.In) || (dir == RuleDirection.InOut);
                bool applyOut = (dir == RuleDirection.Out) || (dir == RuleDirection.InOut);

                CreatedLanRule = new LanIpRule(normIp)
                {
                    Enabled = true,
                    Protocol = LanIpRule.SupportsPorts(proto) ? proto : (string.IsNullOrEmpty(normPorts) ? proto : Protocol.TcpUdp),
                    InboundAction = applyIn ? lanAct : LanRuleAction.Default,
                    InboundPorts = applyIn ? normPorts : string.Empty,
                    OutboundAction = applyOut ? lanAct : LanRuleAction.Default,
                    OutboundPorts = applyOut ? normPorts : string.Empty,
                    Note = $"{(isAllow ? "Allow" : "Block")} {(kind == NewRuleKind.Port ? "Port" : "IP")} ({Utils.FormatDirectionBadge(dir)})"
                };
                this.DialogResult = DialogResult.OK;
                return;
            }

            // Program or Combined
            ExceptionSubject? subj = SelectedSubject;
            string rawPath = txtAppPath.Text.Trim();
            if (subj == null)
            {
                if (string.IsNullOrWhiteSpace(rawPath))
                {
                    MessageBox.Show(this, Utils.T("Please select a target application or enter an executable path.", "Vui lòng chọn ứng dụng hoặc nhập đường dẫn tệp .exe."), Resources.Messages.TinyWall, MessageBoxButtons.OK, MessageBoxIcon.Warning);
                    return;
                }
                subj = new ExecutableSubject(rawPath);
            }
            else if ((subj is ExecutableSubject es) && !string.Equals(es.ExecutablePath, rawPath, StringComparison.OrdinalIgnoreCase))
            {
                subj = new ExecutableSubject(rawPath);
            }

            bool allPorts = string.IsNullOrEmpty(normPorts);
            bool allIps = (normIp == "*");
            bool allProto = (proto == Protocol.Any) || (proto == Protocol.TcpUdp);

            if ((kind == NewRuleKind.Program) && allIps && allProto)
            {
                if (!isAllow && allPorts)
                {
                    CreatedAppException = Utils.BuildDirectionalAppException(subj, allow: false, dir);
                }
                else if (isAllow && allPorts)
                {
                    CreatedAppException = Utils.BuildDirectionalAppException(subj, allow: true, dir);
                }
                else if (isAllow)
                {
                    var tp = new TcpUdpPolicy(false);
                    bool applyIn = (dir == RuleDirection.In) || (dir == RuleDirection.InOut);
                    bool applyOut = (dir == RuleDirection.Out) || (dir == RuleDirection.InOut);
                    if (applyIn)
                    {
                        tp.AllowedLocalTcpListenerPorts = normPorts;
                        tp.AllowedLocalUdpListenerPorts = normPorts;
                    }
                    if (applyOut)
                    {
                        tp.AllowedRemoteTcpConnectPorts = normPorts;
                        tp.AllowedRemoteUdpConnectPorts = normPorts;
                    }
                    CreatedAppException = new FirewallExceptionV3(subj, tp);
                }
                else
                {
                    CreatedAppException = BuildRuleListException(subj, RuleAction.Block, dir, proto, null, normPorts);
                }
            }
            else
            {
                CreatedAppException = BuildRuleListException(
                    subj,
                    isAllow ? RuleAction.Allow : RuleAction.Block,
                    dir,
                    proto,
                    allIps ? null : normIp,
                    allPorts ? null : normPorts);
            }

            this.DialogResult = DialogResult.OK;
        }

        private static FirewallExceptionV3 BuildRuleListException(
            ExceptionSubject subj,
            RuleAction action,
            RuleDirection dir,
            Protocol proto,
            string? remoteAddr,
            string? ports)
        {
            var rpol = new RuleListPolicy();
            string tag = $"{action} ({Utils.FormatDirectionBadge(dir)})";
            if ((dir == RuleDirection.InOut) && !string.IsNullOrEmpty(ports))
            {
                rpol.Rules.Add(new RuleDef(Guid.NewGuid(), FilterGroup.User, $"{tag} IN", subj, action, RuleDirection.In, proto, 0)
                {
                    LocalPorts = ports,
                    RemoteAddresses = remoteAddr
                });
                rpol.Rules.Add(new RuleDef(Guid.NewGuid(), FilterGroup.User, $"{tag} OUT", subj, action, RuleDirection.Out, proto, 0)
                {
                    RemotePorts = ports,
                    RemoteAddresses = remoteAddr
                });
            }
            else
            {
                var r = new RuleDef(Guid.NewGuid(), FilterGroup.User, tag, subj, action, dir, proto, 0)
                {
                    RemoteAddresses = remoteAddr
                };
                if (!string.IsNullOrEmpty(ports))
                {
                    if (dir == RuleDirection.In) r.LocalPorts = ports;
                    else r.RemotePorts = ports;
                }
                rpol.Rules.Add(r);
            }
            return new FirewallExceptionV3(subj, rpol);
        }
    }
}
