using DarkModeForms;
using pylorak.Windows;
using System;
using System.Collections.Generic;
using System.Drawing;
using System.Linq;
using System.Windows.Forms;

namespace pylorak.TinyWall
{
    internal sealed class ProfilesForm : Form
    {
        private readonly TinyWallController Controller;
        private readonly DarkModeCS? DarkMode;
        private readonly WmPaintFilter? ListRepaintFilter;

        private readonly ComboBox cmbActiveProfile;
        private readonly Button btnSwitchProfile;
        private readonly Button btnNewProfile;
        private readonly Button btnRenameProfile;
        private readonly Button btnDeleteProfile;
        private readonly Label lblCurrentNet;
        private readonly CheckBox chkAutoSwitch;
        private readonly ListView listRules;
        private readonly Button btnAddRule;
        private readonly Button btnEditRule;
        private readonly Button btnToggleRule;
        private readonly Button btnDeleteRule;
        private readonly Button btnClose;
        private bool suppressUiEvents;

        internal ProfilesForm(TinyWallController controller)
        {
            Controller = controller;

            this.Text = Utils.T("Network Profiles && Auto-Switch - TinyWall", "Hồ sơ mạng && Tự động chuyển - TinyWall");
            this.Icon = Resources.Icons.firewall;
            this.StartPosition = FormStartPosition.CenterParent;
            this.ClientSize = new Size(860, 480);
            this.MinimumSize = new Size(700, 380);
            Utils.SetRightToLeft(this);

            var grpProfiles = new GroupBox
            {
                Text = Utils.T("Firewall Profiles", "Hồ sơ tường lửa"),
                Location = new Point(12, 10),
                Size = new Size(836, 94),
                Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right
            };

            var lblActive = new Label { Text = Utils.T("Profile:", "Hồ sơ:"), Location = new Point(14, 28), AutoSize = true };
            cmbActiveProfile = new ComboBox
            {
                Location = new Point(66, 24),
                Width = 220,
                DropDownStyle = ComboBoxStyle.DropDownList
            };

            btnSwitchProfile = new Button { Text = Utils.T("Activate", "Kích hoạt"), Location = new Point(294, 23), Size = new Size(86, 26) };
            btnSwitchProfile.Click += BtnSwitchProfile_Click;

            btnNewProfile = new Button { Text = Utils.T("Clone / New...", "Tạo / Nhân bản..."), Location = new Point(388, 23), Size = new Size(106, 26) };
            btnNewProfile.Click += BtnNewProfile_Click;

            btnRenameProfile = new Button { Text = Utils.T("Rename...", "Đổi tên..."), Location = new Point(502, 23), Size = new Size(86, 26) };
            btnRenameProfile.Click += BtnRenameProfile_Click;

            btnDeleteProfile = new Button { Text = Utils.T("Delete", "Xóa"), Location = new Point(596, 23), Size = new Size(76, 26) };
            btnDeleteProfile.Click += BtnDeleteProfile_Click;

            lblCurrentNet = new Label
            {
                Location = new Point(14, 62),
                Size = new Size(808, 20),
                Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right,
                AutoEllipsis = true
            };

            grpProfiles.Controls.AddRange(new Control[]
            {
                lblActive, cmbActiveProfile, btnSwitchProfile, btnNewProfile, btnRenameProfile, btnDeleteProfile, lblCurrentNet
            });

            chkAutoSwitch = new CheckBox
            {
                Text = Utils.T("Automatically switch profile when Wi-Fi SSID or Local Subnet matches a rule below:", "Tự động chuyển hồ sơ khi Wi-Fi SSID hoặc dải mạng LAN khớp với quy tắc bên dưới:"),
                Location = new Point(14, 114),
                AutoSize = true
            };
            chkAutoSwitch.CheckedChanged += ChkAutoSwitch_CheckedChanged;

            listRules = new ListView
            {
                Location = new Point(12, 140),
                Size = new Size(836, 284),
                Anchor = AnchorStyles.Top | AnchorStyles.Bottom | AnchorStyles.Left | AnchorStyles.Right,
                View = View.Details,
                FullRowSelect = true,
                GridLines = true,
                HideSelection = false,
                MultiSelect = true
            };
            listRules.Columns.Add(Utils.T("Network Condition", "Điều kiện mạng"), 300);
            listRules.Columns.Add(Utils.T("Target Profile", "Hồ sơ đích"), 160);
            listRules.Columns.Add(Utils.T("Status", "Trạng thái"), 90);
            listRules.Columns.Add(Utils.T("Note", "Ghi chú"), 260);
            listRules.DoubleClick += (_, _) => EditSelectedRule();
            ListViewSortHelper.Attach(listRules);
            listRules.KeyDown += (_, e) =>
            {
                if (e.KeyCode == Keys.Delete)
                {
                    DeleteSelectedRules();
                    e.Handled = true;
                }
            };
            Utils.SetDoubleBuffering(listRules, true);

            btnAddRule = new Button
            {
                Text = Utils.T("Add Rule...", "Thêm quy tắc..."),
                Location = new Point(12, 436),
                Size = new Size(98, 30),
                Anchor = AnchorStyles.Bottom | AnchorStyles.Left,
                Image = GlobalInstances.AddBtnIcon,
                TextImageRelation = TextImageRelation.ImageBeforeText
            };
            btnAddRule.Click += (_, _) => AddRule();

            btnEditRule = new Button
            {
                Text = Utils.T("Edit...", "Sửa..."),
                Location = new Point(118, 436),
                Size = new Size(90, 30),
                Anchor = AnchorStyles.Bottom | AnchorStyles.Left,
                Image = GlobalInstances.ModifyBtnIcon,
                TextImageRelation = TextImageRelation.ImageBeforeText
            };
            btnEditRule.Click += (_, _) => EditSelectedRule();

            btnToggleRule = new Button
            {
                Text = Utils.T("On / Off", "Bật / Tắt"),
                Location = new Point(216, 436),
                Size = new Size(90, 30),
                Anchor = AnchorStyles.Bottom | AnchorStyles.Left
            };
            btnToggleRule.Click += (_, _) => ToggleSelectedRules();

            btnDeleteRule = new Button
            {
                Text = Utils.T("Delete", "Xóa"),
                Location = new Point(314, 436),
                Size = new Size(90, 30),
                Anchor = AnchorStyles.Bottom | AnchorStyles.Left,
                Image = GlobalInstances.RemoveBtnIcon,
                TextImageRelation = TextImageRelation.ImageBeforeText
            };
            btnDeleteRule.Click += (_, _) => DeleteSelectedRules();

            btnClose = new Button
            {
                Text = Utils.T("Close", "Đóng"),
                Location = new Point(756, 436),
                Size = new Size(92, 30),
                Anchor = AnchorStyles.Bottom | AnchorStyles.Right,
                DialogResult = DialogResult.OK
            };

            this.CancelButton = btnClose;
            this.Controls.AddRange(new Control[]
            {
                grpProfiles, chkAutoSwitch, listRules,
                btnAddRule, btnEditRule, btnToggleRule, btnDeleteRule, btnClose
            });

            if (Utils.IsDarkModeActive(ActiveConfig.Controller))
            {
                DarkMode = new DarkModeCS(this, false) { ColorMode = DarkModeCS.DisplayMode.DarkMode };
                ListRepaintFilter = new WmPaintFilter(listRules);
            }

            ReloadData();
        }

        private void ReloadData()
        {
            GlobalInstances.Controller.GetServerConfig(out var srvCfg, out _, ref GlobalInstances.ClientChangeset);
            if (srvCfg != null)
                ActiveConfig.Service = srvCfg;

            suppressUiEvents = true;
            try
            {
                cmbActiveProfile.Items.Clear();
                foreach (var p in ActiveConfig.Service.Profiles)
                    cmbActiveProfile.Items.Add(p.ProfileName);

                int idx = cmbActiveProfile.FindStringExact(ActiveConfig.Service.ActiveProfileName);
                if (idx >= 0)
                    cmbActiveProfile.SelectedIndex = idx;

                chkAutoSwitch.Checked = ActiveConfig.Service.AutoSwitchProfiles;
            }
            finally
            {
                suppressUiEvents = false;
            }

            string ssid = WifiHelper.GetConnectedSsid();
            string noneLabel = Utils.T("(none)", "(không có)");
            string subnetStr = noneLabel;
            try
            {
                if (NetworkAdapterEnumerator.EnumerateActiveAdapters(out var uList, out var gwList, out _))
                {
                    var subs = uList.Where(u => !u.IsLoopback && !u.IsLinkLocal).Select(u => u.Subnet.ToString()).Distinct().ToList();
                    var gws = gwList.Select(g => g.ToString()).Distinct().ToList();
                    subnetStr = $"{(subs.Count > 0 ? string.Join(", ", subs) : noneLabel)}   |   Gateway: {(gws.Count > 0 ? string.Join(", ", gws) : noneLabel)}";
                }
            }
            catch { }
            lblCurrentNet.Text = Utils.T(
                $"Active Profile: {ActiveConfig.Service.ActiveProfileName}   |   Wi-Fi SSID: {(string.IsNullOrEmpty(ssid) ? noneLabel : ssid)}   |   Subnets: {subnetStr}",
                $"Hồ sơ đang dùng: {ActiveConfig.Service.ActiveProfileName}   |   Wi-Fi SSID: {(string.IsNullOrEmpty(ssid) ? noneLabel : ssid)}   |   Dải mạng: {subnetStr}");

            listRules.BeginUpdate();
            listRules.Items.Clear();
            foreach (var r in ActiveConfig.Service.NetworkProfileRules)
            {
                var li = new ListViewItem(r.FormatConditionSummary()) { Tag = r };
                li.SubItems.Add(r.ProfileName);
                li.SubItems.Add(r.Enabled ? Utils.T("Enabled", "Đang bật") : Utils.T("Disabled", "Đang tắt"));
                li.SubItems.Add(r.Note);
                listRules.Items.Add(li);
            }
            listRules.EndUpdate();
        }

        private string? PromptName(string title, string prompt, string initial)
        {
            using var dlg = new Form
            {
                Text = title,
                Icon = Resources.Icons.firewall,
                FormBorderStyle = FormBorderStyle.FixedDialog,
                MaximizeBox = false,
                MinimizeBox = false,
                StartPosition = FormStartPosition.CenterParent,
                ClientSize = new Size(360, 118)
            };
            Utils.SetRightToLeft(dlg);

            var lbl = new Label { Text = prompt, Location = new Point(12, 12), AutoSize = true };
            var txt = new TextBox { Location = new Point(12, 34), Size = new Size(336, 23), Text = initial };
            var btnOk = new Button { Text = Utils.T("OK", "Đồng ý"), DialogResult = DialogResult.OK, Location = new Point(176, 74), Size = new Size(82, 28) };
            var btnCan = new Button { Text = Utils.T("Cancel", "Hủy"), DialogResult = DialogResult.Cancel, Location = new Point(266, 74), Size = new Size(82, 28) };
            dlg.AcceptButton = btnOk;
            dlg.CancelButton = btnCan;
            dlg.Controls.AddRange(new Control[] { lbl, txt, btnOk, btnCan });

            if (Utils.IsDarkModeActive(ActiveConfig.Controller))
                _ = new DarkModeCS(dlg, false) { ColorMode = DarkModeCS.DisplayMode.DarkMode };

            return (dlg.ShowDialog(this) == DialogResult.OK) ? txt.Text.Trim() : null;
        }

        private void BtnSwitchProfile_Click(object? sender, EventArgs e)
        {
            if (cmbActiveProfile.SelectedItem is not string target)
                return;
            if (!Controller.EnsureUnlockedServer())
                return;

            var confCopy = Utils.DeepClone(ActiveConfig.Service);
            confCopy.ActiveProfileName = target;
            Controller.ApplyFirewallSettings(confCopy);
            ReloadData();
        }

        private void BtnNewProfile_Click(object? sender, EventArgs e)
        {
            if (!Controller.EnsureUnlockedServer())
                return;

            string? name = PromptName(Utils.T("New Profile - TinyWall", "Hồ sơ mới - TinyWall"), Utils.T("New profile name (clones current active profile):", "Tên hồ sơ mới (sao chép từ hồ sơ đang dùng):"), "Home LAN");
            if (string.IsNullOrEmpty(name))
                return;

            var confCopy = Utils.DeepClone(ActiveConfig.Service);
            if (confCopy.Profiles.Any(p => string.Equals(p.ProfileName, name, StringComparison.OrdinalIgnoreCase)))
            {
                MessageBox.Show(this, Utils.T("A profile with this name already exists.", "Đã tồn tại hồ sơ có tên này."), Resources.Messages.TinyWall, MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }

            var cloned = Utils.DeepClone(confCopy);
            var newProf = cloned.ActiveProfile;
            newProf.ProfileName = name!;
            confCopy.Profiles.Add(newProf);
            confCopy.ActiveProfileName = name!;
            Controller.ApplyFirewallSettings(confCopy);
            ReloadData();
        }

        private void BtnRenameProfile_Click(object? sender, EventArgs e)
        {
            if (cmbActiveProfile.SelectedItem is not string selected)
                return;
            if (!Controller.EnsureUnlockedServer())
                return;

            string? newName = PromptName(Utils.T("Rename Profile - TinyWall", "Đổi tên hồ sơ - TinyWall"), Utils.T("New profile name:", "Tên hồ sơ mới:"), selected);
            if (string.IsNullOrEmpty(newName) || string.Equals(newName, selected, StringComparison.OrdinalIgnoreCase))
                return;

            var confCopy = Utils.DeepClone(ActiveConfig.Service);
            if (confCopy.Profiles.Any(p => string.Equals(p.ProfileName, newName, StringComparison.OrdinalIgnoreCase)))
            {
                MessageBox.Show(this, Utils.T("A profile with this name already exists.", "Đã tồn tại hồ sơ có tên này."), Resources.Messages.TinyWall, MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }

            var prof = confCopy.Profiles.FirstOrDefault(p => string.Equals(p.ProfileName, selected, StringComparison.OrdinalIgnoreCase));
            if (prof == null)
                return;

            prof.ProfileName = newName!;
            if (string.Equals(confCopy.ActiveProfileName, selected, StringComparison.OrdinalIgnoreCase))
                confCopy.ActiveProfileName = newName!;
            foreach (var r in confCopy.NetworkProfileRules)
            {
                if (string.Equals(r.ProfileName, selected, StringComparison.OrdinalIgnoreCase))
                    r.ProfileName = newName!;
            }

            Controller.ApplyFirewallSettings(confCopy);
            ReloadData();
        }

        private void BtnDeleteProfile_Click(object? sender, EventArgs e)
        {
            if (cmbActiveProfile.SelectedItem is not string selected)
                return;
            if (ActiveConfig.Service.Profiles.Count <= 1)
            {
                MessageBox.Show(this, Utils.T("Cannot delete the last remaining profile.", "Không thể xóa hồ sơ cuối cùng còn lại."), Resources.Messages.TinyWall, MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }
            if (!Controller.EnsureUnlockedServer())
                return;

            if (MessageBox.Show(this, Utils.T($"Delete profile '{selected}'?", $"Xóa hồ sơ '{selected}'?"), Resources.Messages.TinyWall, MessageBoxButtons.YesNo, MessageBoxIcon.Question) != DialogResult.Yes)
                return;

            var confCopy = Utils.DeepClone(ActiveConfig.Service);
            confCopy.Profiles.RemoveAll(p => string.Equals(p.ProfileName, selected, StringComparison.OrdinalIgnoreCase));
            confCopy.NetworkProfileRules.RemoveAll(r => string.Equals(r.ProfileName, selected, StringComparison.OrdinalIgnoreCase));
            if (string.Equals(confCopy.ActiveProfileName, selected, StringComparison.OrdinalIgnoreCase) && confCopy.Profiles.Count > 0)
                confCopy.ActiveProfileName = confCopy.Profiles[0].ProfileName;

            Controller.ApplyFirewallSettings(confCopy);
            ReloadData();
        }

        private void ChkAutoSwitch_CheckedChanged(object? sender, EventArgs e)
        {
            if (suppressUiEvents)
                return;
            if (!Controller.EnsureUnlockedServer())
            {
                ReloadData();
                return;
            }

            var confCopy = Utils.DeepClone(ActiveConfig.Service);
            confCopy.AutoSwitchProfiles = chkAutoSwitch.Checked;
            Controller.ApplyFirewallSettings(confCopy);
            ReloadData();
        }

        private bool EditRuleDialog(NetworkProfileRule rule)
        {
            using var dlg = new Form
            {
                Text = Utils.T("Auto-Switch Rule - TinyWall", "Quy tắc tự động chuyển hồ sơ - TinyWall"),
                Icon = Resources.Icons.firewall,
                FormBorderStyle = FormBorderStyle.FixedDialog,
                MaximizeBox = false,
                MinimizeBox = false,
                StartPosition = FormStartPosition.CenterParent,
                ClientSize = new Size(470, 235)
            };
            Utils.SetRightToLeft(dlg);

            var chkEn = new CheckBox { Text = Utils.T("Enable this rule", "Bật quy tắc này"), Location = new Point(14, 12), AutoSize = true, Checked = rule.Enabled };
            var lblSsid = new Label { Text = Utils.T("Wi-Fi SSID (optional, * wildcard):", "Wi-Fi SSID (tùy chọn, dùng * đại diện):"), Location = new Point(14, 42), AutoSize = true };
            var txtSsid = new TextBox { Location = new Point(205, 39), Width = 155, Text = rule.SsidPattern };

            var btnDetect = new Button { Text = Utils.T("Detect", "Nhận diện"), Location = new Point(368, 38), Size = new Size(86, 24) };

            var lblSub = new Label { Text = Utils.T("Subnet / Gateway (optional):", "Dải mạng / Gateway (tùy chọn):"), Location = new Point(14, 74), AutoSize = true };
            var txtSub = new TextBox { Location = new Point(205, 71), Width = 249, Text = rule.SubnetOrGateway };

            var lblProf = new Label { Text = Utils.T("Switch to Profile:", "Chuyển sang hồ sơ:"), Location = new Point(14, 108), AutoSize = true };
            var cmbProf = new ComboBox { Location = new Point(205, 105), Width = 249, DropDownStyle = ComboBoxStyle.DropDownList };
            foreach (var p in ActiveConfig.Service.Profiles)
                cmbProf.Items.Add(p.ProfileName);
            int pIdx = cmbProf.FindStringExact(rule.ProfileName);
            cmbProf.SelectedIndex = (pIdx >= 0) ? pIdx : (cmbProf.Items.Count > 0 ? 0 : -1);

            var lblNote = new Label { Text = Utils.T("Note:", "Ghi chú:"), Location = new Point(14, 142), AutoSize = true };
            var txtNote = new TextBox { Location = new Point(205, 139), Width = 249, Text = rule.Note };

            btnDetect.Click += (_, _) =>
            {
                string ssid = WifiHelper.GetConnectedSsid();
                if (!string.IsNullOrEmpty(ssid))
                    txtSsid.Text = ssid;

                try
                {
                    if (NetworkAdapterEnumerator.EnumerateActiveAdapters(out var uList, out _, out _))
                    {
                        var sub = uList.FirstOrDefault(u => !u.IsLoopback && !u.IsLinkLocal);
                        if (sub != null)
                            txtSub.Text = sub.Subnet.ToString();
                    }
                }
                catch { }
            };

            var btnOk = new Button { Text = Utils.T("OK", "Đồng ý"), Location = new Point(282, 190), Size = new Size(82, 28), Image = GlobalInstances.ApplyBtnIcon, TextImageRelation = TextImageRelation.ImageBeforeText };
            var btnCan = new Button { Text = Utils.T("Cancel", "Hủy"), DialogResult = DialogResult.Cancel, Location = new Point(372, 190), Size = new Size(82, 28), Image = GlobalInstances.CancelBtnIcon, TextImageRelation = TextImageRelation.ImageBeforeText };

            btnOk.Click += (_, _) =>
            {
                if (string.IsNullOrWhiteSpace(txtSsid.Text) && string.IsNullOrWhiteSpace(txtSub.Text))
                {
                    MessageBox.Show(dlg, Utils.T("Specify a Wi-Fi SSID and/or Subnet/Gateway.", "Vui lòng nhập Wi-Fi SSID và/hoặc dải mạng / Gateway."), Resources.Messages.TinyWall, MessageBoxButtons.OK, MessageBoxIcon.Warning);
                    return;
                }
                if (!string.IsNullOrWhiteSpace(txtSub.Text) && !LanIpRule.TryNormalizeAddress(txtSub.Text, out _))
                {
                    MessageBox.Show(dlg, Utils.T("Invalid Subnet / Gateway IP format.", "Định dạng IP dải mạng / Gateway không hợp lệ."), Resources.Messages.TinyWall, MessageBoxButtons.OK, MessageBoxIcon.Warning);
                    return;
                }
                if (cmbProf.SelectedItem is not string chosenProf)
                {
                    MessageBox.Show(dlg, Utils.T("Select a target profile.", "Vui lòng chọn hồ sơ đích."), Resources.Messages.TinyWall, MessageBoxButtons.OK, MessageBoxIcon.Warning);
                    return;
                }

                rule.Enabled = chkEn.Checked;
                rule.SsidPattern = txtSsid.Text.Trim();
                rule.SubnetOrGateway = txtSub.Text.Trim();
                rule.ProfileName = chosenProf;
                rule.Note = txtNote.Text.Trim();
                dlg.DialogResult = DialogResult.OK;
                dlg.Close();
            };

            dlg.AcceptButton = btnOk;
            dlg.CancelButton = btnCan;
            dlg.Controls.AddRange(new Control[] { chkEn, lblSsid, txtSsid, btnDetect, lblSub, txtSub, lblProf, cmbProf, lblNote, txtNote, btnOk, btnCan });

            if (Utils.IsDarkModeActive(ActiveConfig.Controller))
                _ = new DarkModeCS(dlg, false) { ColorMode = DarkModeCS.DisplayMode.DarkMode };

            return dlg.ShowDialog(this) == DialogResult.OK;
        }

        private void AddRule()
        {
            if (!Controller.EnsureUnlockedServer())
                return;

            var rule = new NetworkProfileRule { ProfileName = ActiveConfig.Service.ActiveProfileName };
            if (!EditRuleDialog(rule))
                return;

            var confCopy = Utils.DeepClone(ActiveConfig.Service);
            confCopy.NetworkProfileRules.Add(rule);
            Controller.ApplyFirewallSettings(confCopy);
            ReloadData();
        }

        private void EditSelectedRule()
        {
            if (listRules.SelectedItems.Count != 1)
                return;
            if (!Controller.EnsureUnlockedServer())
                return;

            var orig = (NetworkProfileRule)listRules.SelectedItems[0].Tag;
            var copy = Utils.DeepClone(orig);
            if (!EditRuleDialog(copy))
                return;

            var confCopy = Utils.DeepClone(ActiveConfig.Service);
            int idx = confCopy.NetworkProfileRules.FindIndex(r => r.Id == orig.Id);
            if (idx >= 0)
                confCopy.NetworkProfileRules[idx] = copy;
            else
                confCopy.NetworkProfileRules.Add(copy);
            Controller.ApplyFirewallSettings(confCopy);
            ReloadData();
        }

        private void ToggleSelectedRules()
        {
            if (listRules.SelectedItems.Count == 0)
                return;
            if (!Controller.EnsureUnlockedServer())
                return;

            var ids = new HashSet<Guid>();
            foreach (ListViewItem li in listRules.SelectedItems)
                ids.Add(((NetworkProfileRule)li.Tag).Id);

            var confCopy = Utils.DeepClone(ActiveConfig.Service);
            foreach (var r in confCopy.NetworkProfileRules)
            {
                if (ids.Contains(r.Id))
                    r.Enabled = !r.Enabled;
            }
            Controller.ApplyFirewallSettings(confCopy);
            ReloadData();
        }

        private void DeleteSelectedRules()
        {
            if (listRules.SelectedItems.Count == 0)
                return;
            if (!Controller.EnsureUnlockedServer())
                return;
            if (MessageBox.Show(this, $"Delete {listRules.SelectedItems.Count} selected rule(s)?", Resources.Messages.TinyWall, MessageBoxButtons.YesNo, MessageBoxIcon.Question) != DialogResult.Yes)
                return;

            var ids = new HashSet<Guid>();
            foreach (ListViewItem li in listRules.SelectedItems)
                ids.Add(((NetworkProfileRule)li.Tag).Id);

            var confCopy = Utils.DeepClone(ActiveConfig.Service);
            confCopy.NetworkProfileRules.RemoveAll(r => ids.Contains(r.Id));
            Controller.ApplyFirewallSettings(confCopy);
            ReloadData();
        }
    }
}
