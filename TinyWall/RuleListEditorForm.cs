using DarkModeForms;
using pylorak.Windows;
using System;
using System.Collections.Generic;
using System.Drawing;
using System.Linq;
using System.Windows.Forms;

namespace pylorak.TinyWall
{
    internal sealed class RuleListEditorForm : Form
    {
        private readonly bool PreserveSubject;
        private readonly DarkModeCS? DarkMode;
        private readonly bool IsDark;

        private readonly FirewallExceptionV3 WorkingException;
        private readonly RuleListPolicy WorkingPolicy;

        private readonly TextBox txtSubjectPath;
        private readonly Button btnBrowseExe;
        private readonly CheckBox chkInheritChildren;
        private readonly CheckBox chkDisabled;
        private readonly ListView listRules;

        internal FirewallExceptionV3 EditedException => WorkingException;

        internal RuleListEditorForm(FirewallExceptionV3 source, bool preserveSubject)
        {
            PreserveSubject = preserveSubject;
            IsDark = Utils.IsDarkModeActive(ActiveConfig.Controller);

            WorkingException = Utils.DeepClone(source);
            if (WorkingException.Policy is not RuleListPolicy rlp)
            {
                rlp = new RuleListPolicy();
                WorkingException.Policy = rlp;
            }
            WorkingPolicy = rlp;

            this.Text = Utils.T("Detailed RuleList Editor (App + IP + Port) - TinyWall", "Soạn thảo quy tắc chi tiết (App + IP + Port) - TinyWall");
            this.Icon = Resources.Icons.firewall;
            this.StartPosition = FormStartPosition.CenterParent;
            this.ClientSize = new Size(790, 470);
            this.MinimumSize = new Size(660, 380);
            Utils.SetRightToLeft(this);

            bool isExeSubject = WorkingException.Subject is ExecutableSubject;
            string subjDisplay = (WorkingException.Subject is ExecutableSubject es)
                ? es.ExecutablePath
                : WorkingException.Subject.ToString();

            var lblSubj = new Label
            {
                Text = Utils.T("Application:", "Ứng dụng:"),
                AutoSize = true,
                Anchor = AnchorStyles.Left,
                Margin = new Padding(0, 5, 6, 0)
            };
            txtSubjectPath = new TextBox
            {
                Dock = DockStyle.Fill,
                Text = subjDisplay,
                ReadOnly = PreserveSubject || !isExeSubject
            };
            btnBrowseExe = new Button
            {
                Text = Utils.T("Browse...", "Chọn .exe..."),
                Size = new Size(92, 24),
                Enabled = !PreserveSubject && isExeSubject,
                UseVisualStyleBackColor = true
            };
            btnBrowseExe.Click += (_, _) =>
            {
                using var ofd = new OpenFileDialog
                {
                    Filter = Utils.T("Executables (*.exe)|*.exe|All files (*.*)|*.*", "Tệp thực thi (*.exe)|*.exe|Tất cả tệp (*.*)|*.*"),
                    CheckFileExists = true
                };
                if (ofd.ShowDialog(this) == DialogResult.OK)
                    txtSubjectPath.Text = ofd.FileName;
            };

            var topBar = new TableLayoutPanel
            {
                Dock = DockStyle.Fill,
                AutoSize = true,
                ColumnCount = 3,
                RowCount = 1,
                Margin = new Padding(0, 0, 0, 6)
            };
            topBar.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
            topBar.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100F));
            topBar.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
            topBar.Controls.Add(lblSubj, 0, 0);
            topBar.Controls.Add(txtSubjectPath, 1, 0);
            topBar.Controls.Add(btnBrowseExe, 2, 0);

            var flagsStrip = new FlowLayoutPanel
            {
                Dock = DockStyle.Fill,
                AutoSize = true,
                WrapContents = true,
                Margin = new Padding(0, 0, 0, 6)
            };
            chkInheritChildren = new CheckBox
            {
                Text = Utils.T("Apply same rules to child processes", "Áp dụng cho cả tiến trình con"),
                AutoSize = true,
                Checked = WorkingException.ChildProcessesInherit,
                Margin = new Padding(0, 2, 18, 2),
                UseVisualStyleBackColor = true
            };
            chkDisabled = new CheckBox
            {
                Text = Utils.T("Disable this exception (keep saved)", "Tạm tắt quy tắc này (vẫn giữ cấu hình)"),
                AutoSize = true,
                Checked = WorkingException.Disabled,
                Margin = new Padding(0, 2, 8, 2),
                UseVisualStyleBackColor = true
            };
            flagsStrip.Controls.Add(chkInheritChildren);
            flagsStrip.Controls.Add(chkDisabled);

            listRules = new ListView
            {
                Dock = DockStyle.Fill,
                View = View.Details,
                FullRowSelect = true,
                GridLines = true,
                HideSelection = false,
                MultiSelect = true
            };
            Utils.SetDoubleBuffering(listRules, true);
            listRules.Columns.Add(Utils.T("Action", "Hành động"), 85);
            listRules.Columns.Add(Utils.T("Direction", "Chiều"), 135);
            listRules.Columns.Add(Utils.T("Protocol", "Giao thức"), 85);
            listRules.Columns.Add(Utils.T("Remote IP / CIDR", "IP / CIDR đích"), 160);
            listRules.Columns.Add(Utils.T("Local Ports (In)", "Cổng nội bộ (Vào)"), 115);
            listRules.Columns.Add(Utils.T("Remote Ports (Out)", "Cổng đích (Ra)"), 115);
            listRules.Columns.Add(Utils.T("Rule Name", "Tên quy tắc"), 140);
            listRules.DoubleClick += (_, _) => EditSelectedSubRule();
            ListViewSortHelper.Attach(listRules, col => col switch
            {
                3 => SortColumnKind.IpAddress,
                4 or 5 => SortColumnKind.Numeric,
                _ => SortColumnKind.Text
            });

            var btnAdd = new Button
            {
                Text = Utils.T("+ Add Rule (IP / Port)...", "+ Thêm dòng quy tắc..."),
                AutoSize = true,
                MinimumSize = new Size(165, 28),
                Height = 28,
                Image = GlobalInstances.ApplyBtnIcon,
                TextImageRelation = TextImageRelation.ImageBeforeText,
                UseVisualStyleBackColor = true
            };
            btnAdd.Click += (_, _) => AddSubRule();

            var btnEdit = new Button
            {
                Text = Utils.T("Edit...", "Sửa dòng..."),
                AutoSize = true,
                MinimumSize = new Size(110, 28),
                Height = 28,
                Image = GlobalInstances.ModifyBtnIcon,
                TextImageRelation = TextImageRelation.ImageBeforeText,
                UseVisualStyleBackColor = true
            };
            btnEdit.Click += (_, _) => EditSelectedSubRule();

            var btnDelete = new Button
            {
                Text = Utils.T("Delete", "Xóa dòng"),
                AutoSize = true,
                MinimumSize = new Size(105, 28),
                Height = 28,
                Image = GlobalInstances.RemoveBtnIcon,
                TextImageRelation = TextImageRelation.ImageBeforeText,
                UseVisualStyleBackColor = true
            };
            btnDelete.Click += (_, _) => RemoveSelectedSubRules();

            var btnOk = new Button
            {
                Text = Utils.T("OK", "Lưu quy tắc"),
                Size = new Size(110, 30),
                Image = GlobalInstances.ApplyBtnIcon,
                TextImageRelation = TextImageRelation.ImageBeforeText,
                UseVisualStyleBackColor = true
            };
            btnOk.Click += BtnOk_Click;

            var btnCancel = new Button
            {
                Text = Utils.T("Cancel", "Hủy"),
                Size = new Size(95, 30),
                DialogResult = DialogResult.Cancel,
                UseVisualStyleBackColor = true
            };

            var actionRow = new TableLayoutPanel
            {
                Dock = DockStyle.Fill,
                AutoSize = true,
                ColumnCount = 3,
                RowCount = 1,
                Margin = new Padding(0, 8, 0, 0)
            };
            actionRow.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100F));
            actionRow.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
            actionRow.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));

            var leftBtns = new FlowLayoutPanel { Dock = DockStyle.Fill, AutoSize = true, WrapContents = true, Margin = new Padding(0) };
            leftBtns.Controls.AddRange(new Control[] { btnAdd, btnEdit, btnDelete });
            actionRow.Controls.Add(leftBtns, 0, 0);
            actionRow.Controls.Add(btnOk, 1, 0);
            actionRow.Controls.Add(btnCancel, 2, 0);

            var mainLayout = new TableLayoutPanel
            {
                Dock = DockStyle.Fill,
                Padding = new Padding(12),
                ColumnCount = 1,
                RowCount = 4
            };
            mainLayout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
            mainLayout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
            mainLayout.RowStyles.Add(new RowStyle(SizeType.Percent, 100F));
            mainLayout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
            mainLayout.Controls.Add(topBar, 0, 0);
            mainLayout.Controls.Add(flagsStrip, 0, 1);
            mainLayout.Controls.Add(listRules, 0, 2);
            mainLayout.Controls.Add(actionRow, 0, 3);

            this.CancelButton = btnCancel;
            this.Controls.Add(mainLayout);

            if (IsDark)
            {
                DarkMode = new DarkModeCS(this, false) { ColorMode = DarkModeCS.DisplayMode.DarkMode };
                _ = new WmPaintFilter(listRules);
            }

            RefreshRulesList();
        }

        private void RefreshRulesList()
        {
            listRules.BeginUpdate();
            listRules.Items.Clear();

            Color blkBg = IsDark ? Color.FromArgb(68, 28, 28) : Color.FromArgb(255, 232, 232);
            foreach (var r in WorkingPolicy.Rules)
            {
                bool isBlk = r.Action == RuleAction.Block;
                var li = new ListViewItem(isBlk ? Utils.T("Block", "Chặn") : Utils.T("Allow", "Cho phép")) { Tag = r };
                if (isBlk)
                    li.BackColor = blkBg;
                string dirText = Utils.FormatDirectionBadge(r.Direction);
                li.SubItems.Add(dirText);
                li.SubItems.Add(r.Protocol.ToString());
                li.SubItems.Add(string.IsNullOrWhiteSpace(r.RemoteAddresses) ? "*" : r.RemoteAddresses!);
                li.SubItems.Add(string.IsNullOrWhiteSpace(r.LocalPorts) ? "*" : r.LocalPorts!);
                li.SubItems.Add(string.IsNullOrWhiteSpace(r.RemotePorts) ? "*" : r.RemotePorts!);
                li.SubItems.Add(r.Name ?? string.Empty);
                listRules.Items.Add(li);
            }

            listRules.EndUpdate();
        }

        private void AddSubRule()
        {
            var r = new RuleDef(Guid.NewGuid(), FilterGroup.User, string.Empty, WorkingException.Subject, RuleAction.Block, RuleDirection.Out, Protocol.TcpUdp, 0);
            if (PromptRuleDef(r))
            {
                WorkingPolicy.Rules.Add(r);
                RefreshRulesList();
            }
        }

        private void EditSelectedSubRule()
        {
            if ((listRules.SelectedItems.Count != 1) || (listRules.SelectedItems[0].Tag is not RuleDef r))
                return;

            var copy = r.ShallowCopy();
            if (PromptRuleDef(copy))
            {
                int idx = WorkingPolicy.Rules.IndexOf(r);
                if (idx >= 0)
                    WorkingPolicy.Rules[idx] = copy;
                RefreshRulesList();
            }
        }

        private void RemoveSelectedSubRules()
        {
            if (listRules.SelectedItems.Count == 0)
                return;

            var toRemove = new HashSet<RuleDef>();
            foreach (ListViewItem li in listRules.SelectedItems)
            {
                if (li.Tag is RuleDef r)
                    toRemove.Add(r);
            }
            WorkingPolicy.Rules.RemoveAll(r => toRemove.Contains(r));
            RefreshRulesList();
        }

        private void BtnOk_Click(object? sender, EventArgs e)
        {
            if (!PreserveSubject && (WorkingException.Subject is ExecutableSubject))
            {
                string path = txtSubjectPath.Text.Trim();
                if (string.IsNullOrEmpty(path))
                {
                    MessageBox.Show(this, Utils.T("Please select an executable (.exe).", "Vui lòng chọn tệp ứng dụng (.exe)."), Resources.Messages.TinyWall, MessageBoxButtons.OK, MessageBoxIcon.Warning);
                    return;
                }
                WorkingException.Subject = new ExecutableSubject(path);
            }

            if (WorkingPolicy.Rules.Count == 0)
            {
                MessageBox.Show(this, Utils.T("Please add at least one rule row.", "Vui lòng thêm ít nhất 1 dòng quy tắc."), Resources.Messages.TinyWall, MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }

            WorkingException.ChildProcessesInherit = chkInheritChildren.Checked;
            WorkingException.Disabled = chkDisabled.Checked;
            foreach (var r in WorkingPolicy.Rules)
                r.SetSubject(WorkingException.Subject);

            this.DialogResult = DialogResult.OK;
        }

        private bool PromptRuleDef(RuleDef target)
        {
            using var dlg = new Form
            {
                Text = Utils.T("Rule Condition (App + IP + Port)", "Chi tiết điều kiện quy tắc"),
                Icon = Resources.Icons.firewall,
                FormBorderStyle = FormBorderStyle.FixedDialog,
                MaximizeBox = false,
                MinimizeBox = false,
                StartPosition = FormStartPosition.CenterParent,
                ClientSize = new Size(460, 295)
            };
            Utils.SetRightToLeft(dlg);

            int y = 14;
            var lblAct = new Label { Text = Utils.T("Action:", "Hành động:"), Location = new Point(12, y + 3), AutoSize = true };
            var cmbAct = new ComboBox { Location = new Point(150, y), Width = 295, DropDownStyle = ComboBoxStyle.DropDownList };
            cmbAct.Items.Add(Utils.T("Allow (Whitelist)", "Cho phép (Allow)"));
            cmbAct.Items.Add(Utils.T("Block (Chặn)", "Chặn (Block)"));
            cmbAct.SelectedIndex = (target.Action == RuleAction.Block) ? 1 : 0;

            y += 32;
            var lblDir = new Label { Text = Utils.T("Direction:", "Chiều:"), Location = new Point(12, y + 3), AutoSize = true };
            var cmbDir = new ComboBox { Location = new Point(150, y), Width = 295, DropDownStyle = ComboBoxStyle.DropDownList };
            cmbDir.Items.Add(Utils.T("⬇ Inbound only (IN)", "⬇ Chỉ Chiều Vào (IN)"));
            cmbDir.Items.Add(Utils.T("⬆ Outbound only (OUT)", "⬆ Chỉ Chiều Ra (OUT)"));
            cmbDir.Items.Add(Utils.T("⬍ Both In & Out", "⬍ Cả 2 chiều (Vào & Ra)"));
            cmbDir.SelectedIndex = (target.Direction == RuleDirection.In) ? 0 : ((target.Direction == RuleDirection.Out) ? 1 : 2);

            y += 32;
            var lblProto = new Label { Text = Utils.T("Protocol:", "Giao thức:"), Location = new Point(12, y + 3), AutoSize = true };
            var cmbProto = new ComboBox { Location = new Point(150, y), Width = 295, DropDownStyle = ComboBoxStyle.DropDownList };
            cmbProto.Items.AddRange(new object[] { Protocol.TcpUdp, Protocol.TCP, Protocol.UDP, Protocol.Any });
            int pIdx = cmbProto.Items.IndexOf(target.Protocol);
            cmbProto.SelectedIndex = (pIdx >= 0) ? pIdx : 0;

            y += 32;
            var lblIp = new Label { Text = Utils.T("Remote IP / CIDR:", "IP / CIDR đích (tùy chọn):"), Location = new Point(12, y + 3), AutoSize = true };
            var txtIp = new TextBox { Location = new Point(150, y), Width = 295, Text = target.RemoteAddresses ?? string.Empty };

            y += 32;
            var lblLocalP = new Label { Text = Utils.T("⬇ Local Ports (IN):", "⬇ Cổng máy (Chiều Vào):"), Location = new Point(12, y + 3), AutoSize = true };
            var txtLocalP = new TextBox { Location = new Point(150, y), Width = 295, Text = target.LocalPorts ?? string.Empty };

            y += 32;
            var lblRemoteP = new Label { Text = Utils.T("⬆ Remote Ports (OUT):", "⬆ Cổng đích (Chiều Ra):"), Location = new Point(12, y + 3), AutoSize = true };
            var txtRemoteP = new TextBox { Location = new Point(150, y), Width = 295, Text = target.RemotePorts ?? string.Empty };

            void SyncDirInputs()
            {
                txtLocalP.Enabled = cmbDir.SelectedIndex != 1;
                txtRemoteP.Enabled = cmbDir.SelectedIndex != 0;
            }
            cmbDir.SelectedIndexChanged += (_, _) => SyncDirInputs();
            SyncDirInputs();

            y += 32;
            var lblName = new Label { Text = Utils.T("Rule Name:", "Tên mô tả:"), Location = new Point(12, y + 3), AutoSize = true };
            var txtName = new TextBox { Location = new Point(150, y), Width = 295, Text = target.Name ?? string.Empty };

            y += 40;
            var btnSave = new Button { Text = Utils.T("OK", "Đồng ý"), Location = new Point(268, y), Size = new Size(85, 28) };
            var btnCan = new Button { Text = Utils.T("Cancel", "Hủy"), Location = new Point(360, y), Size = new Size(85, 28), DialogResult = DialogResult.Cancel };

            btnSave.Click += (_, _) =>
            {
                string ipRaw = txtIp.Text.Trim();
                string? normIp = null;
                if (!string.IsNullOrEmpty(ipRaw) && (ipRaw != "*"))
                {
                    if (!LanIpRule.TryNormalizeAddress(ipRaw, out string nip) || string.IsNullOrEmpty(nip))
                    {
                        MessageBox.Show(dlg, Utils.T("Invalid IP / CIDR format.", "Định dạng IP / CIDR không hợp lệ."), Resources.Messages.TinyWall, MessageBoxButtons.OK, MessageBoxIcon.Warning);
                        return;
                    }
                    normIp = nip;
                }

                string lpRaw = txtLocalP.Text.Trim();
                string? normLp = null;
                if (!string.IsNullOrEmpty(lpRaw) && (lpRaw != "*"))
                {
                    if (!LanIpRule.TryNormalizePorts(lpRaw, out string nlp) || string.IsNullOrEmpty(nlp))
                    {
                        MessageBox.Show(dlg, Utils.T("Invalid Local Ports format.", "Định dạng cổng nội bộ không hợp lệ."), Resources.Messages.TinyWall, MessageBoxButtons.OK, MessageBoxIcon.Warning);
                        return;
                    }
                    normLp = nlp;
                }

                string rpRaw = txtRemoteP.Text.Trim();
                string? normRp = null;
                if (!string.IsNullOrEmpty(rpRaw) && (rpRaw != "*"))
                {
                    if (!LanIpRule.TryNormalizePorts(rpRaw, out string nrp) || string.IsNullOrEmpty(nrp))
                    {
                        MessageBox.Show(dlg, Utils.T("Invalid Remote Ports format.", "Định dạng cổng đích không hợp lệ."), Resources.Messages.TinyWall, MessageBoxButtons.OK, MessageBoxIcon.Warning);
                        return;
                    }
                    normRp = nrp;
                }

                target.Action = (cmbAct.SelectedIndex == 1) ? RuleAction.Block : RuleAction.Allow;
                target.Direction = cmbDir.SelectedIndex switch
                {
                    0 => RuleDirection.In,
                    1 => RuleDirection.Out,
                    _ => RuleDirection.InOut
                };
                target.Protocol = (Protocol)cmbProto.SelectedItem!;
                target.RemoteAddresses = normIp;
                target.LocalPorts = normLp;
                target.RemotePorts = normRp;
                target.Name = string.IsNullOrWhiteSpace(txtName.Text)
                    ? $"{target.Action} {target.Direction} {target.Protocol}"
                    : txtName.Text.Trim();

                dlg.DialogResult = DialogResult.OK;
            };

            dlg.AcceptButton = btnSave;
            dlg.CancelButton = btnCan;
            dlg.Controls.AddRange(new Control[]
            {
                lblAct, cmbAct, lblDir, cmbDir, lblProto, cmbProto,
                lblIp, txtIp, lblLocalP, txtLocalP, lblRemoteP, txtRemoteP,
                lblName, txtName, btnSave, btnCan
            });

            if (IsDark)
                _ = new DarkModeCS(dlg, false) { ColorMode = DarkModeCS.DisplayMode.DarkMode };

            return dlg.ShowDialog(this) == DialogResult.OK;
        }
    }
}
