using DarkModeForms;
using pylorak.Windows;
using System;
using System.Collections.Generic;
using System.Drawing;
using System.Linq;
using System.Windows.Forms;

namespace pylorak.TinyWall
{
    internal sealed class LanManagerForm : Form
    {
        private readonly TinyWallController Controller;
        private readonly DarkModeCS? DarkMode;
        private readonly WmPaintFilter? ListRepaintFilter;
        private readonly Label lblSubnets;
        private readonly CheckBox chkAllowAllLocalSubnet;
        private readonly TextBox txtSearch;
        private readonly ComboBox cmbFilter;
        private readonly ListView list;
        private readonly Button btnAdd;
        private readonly Button btnEdit;
        private readonly Button btnToggle;
        private readonly Button btnDelete;
        private readonly Button btnRefresh;
        private readonly Button btnClose;
        private bool suppressCheckChange;

        internal LanManagerForm(TinyWallController controller)
        {
            Controller = controller;

            this.Text = Utils.T("LAN Network Manager - TinyWall", "Quản lý mạng LAN - TinyWall");
            this.Icon = Resources.Icons.firewall;
            this.StartPosition = FormStartPosition.CenterParent;
            this.ClientSize = new Size(920, 505);
            this.MinimumSize = new Size(720, 380);
            Utils.SetRightToLeft(this);

            var grpOverview = new GroupBox
            {
                Text = Utils.T("Local Network Overview && Default LAN Policy", "Tổng quan mạng nội bộ && Chính sách LAN mặc định"),
                Location = new Point(12, 10),
                Size = new Size(896, 84),
                Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right
            };

            lblSubnets = new Label
            {
                Location = new Point(14, 22),
                Size = new Size(868, 20),
                Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right,
                AutoEllipsis = true
            };

            chkAllowAllLocalSubnet = new CheckBox
            {
                Text = Utils.T("Allow all Local Subnet traffic (In && Out) by default", "Cho phép toàn bộ lưu lượng LAN (In && Out) theo mặc định"),
                Location = new Point(14, 48),
                AutoSize = true
            };
            chkAllowAllLocalSubnet.CheckedChanged += ChkAllowAllLocalSubnet_CheckedChanged;

            var lblRulePriority = new Label
            {
                Text = Utils.T("Priority: Per-IP Block > App Exceptions > Per-IP Allow > Default", "Ưu tiên: Chặn theo IP > Ngoại lệ App > Cho phép theo IP > Mặc định"),
                Location = new Point(350, 50),
                AutoSize = true
            };

            var btnRemotePorts = new Button
            {
                Text = Utils.T("Default Remote Ports...", "Cổng Remote mặc định..."),
                Location = new Point(734, 44),
                Size = new Size(148, 26),
                Anchor = AnchorStyles.Top | AnchorStyles.Right,
                UseVisualStyleBackColor = true
            };
            btnRemotePorts.Click += (_, _) =>
            {
                using var frf = new FirstRunPortsForm(Controller, false);
                if (frf.ShowDialog(this) == DialogResult.OK)
                    ReloadList();
            };

            grpOverview.Controls.AddRange(new Control[] { lblSubnets, chkAllowAllLocalSubnet, lblRulePriority, btnRemotePorts });

            var lblSearch = new Label
            {
                Text = Utils.T("Filter:", "Tìm:"),
                Location = new Point(14, 105),
                AutoSize = true
            };
            txtSearch = new TextBox
            {
                Location = new Point(56, 102),
                Size = new Size(340, 23),
                Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right
            };
            txtSearch.TextChanged += (_, _) => PopulateFilteredList();

            var lblFilterMode = new Label
            {
                Text = Utils.T("Show:", "Hiển thị:"),
                Location = new Point(664, 105),
                AutoSize = true,
                Anchor = AnchorStyles.Top | AnchorStyles.Right
            };
            cmbFilter = new ComboBox
            {
                Location = new Point(718, 102),
                Size = new Size(190, 23),
                DropDownStyle = ComboBoxStyle.DropDownList,
                Anchor = AnchorStyles.Top | AnchorStyles.Right
            };
            cmbFilter.Items.AddRange(new object[]
            {
                Utils.T("All Rules", "Tất cả quy tắc"),
                Utils.T("⬇ Has Inbound (IN)", "⬇ Có quy tắc Chiều Vào (IN)"),
                Utils.T("⬆ Has Outbound (OUT)", "⬆ Có quy tắc Chiều Ra (OUT)"),
                Utils.T("✖ Blocking Rules", "✖ Đang Chặn (Block)"),
                Utils.T("✔ Allowing Rules", "✔ Đang Mở (Allow)"),
                Utils.T("Disabled", "Đang tắt")
            });
            cmbFilter.SelectedIndex = 0;
            cmbFilter.SelectedIndexChanged += (_, _) => PopulateFilteredList();

            list = new ListView
            {
                Location = new Point(12, 132),
                Size = new Size(896, 316),
                Anchor = AnchorStyles.Top | AnchorStyles.Bottom | AnchorStyles.Left | AnchorStyles.Right,
                View = View.Details,
                FullRowSelect = true,
                GridLines = true,
                HideSelection = false,
                MultiSelect = true
            };
            list.Columns.Add(Utils.T("IP / Subnet", "IP / Dải mạng"), 180);
            list.Columns.Add(Utils.T("Inbound (In)", "Chiều vào (In)"), 100);
            list.Columns.Add(Utils.T("Outbound (Out)", "Chiều ra (Out)"), 105);
            list.Columns.Add(Utils.T("Protocol", "Giao thức"), 90);
            list.Columns.Add(Utils.T("Ports", "Cổng"), 140);
            list.Columns.Add(Utils.T("Status", "Trạng thái"), 80);
            list.Columns.Add(Utils.T("Note", "Ghi chú"), 180);
            list.DoubleClick += (_, _) => EditSelected();
            ListViewSortHelper.Attach(list, col => col switch
            {
                0 => SortColumnKind.IpAddress,
                4 => SortColumnKind.Numeric,
                _ => SortColumnKind.Text
            });
            list.KeyDown += (_, e) =>
            {
                if (e.KeyCode == Keys.Delete)
                {
                    DeleteSelected();
                    e.Handled = true;
                }
            };
            var ctx = new ContextMenuStrip();
            ctx.Items.Add(Utils.T("Add Rule...", "Thêm quy tắc..."), GlobalInstances.AddBtnIcon, (_, _) => AddNew());
            ctx.Items.Add(Utils.T("Edit Selected...", "Sửa đã chọn..."), GlobalInstances.ModifyBtnIcon, (_, _) => EditSelected());
            ctx.Items.Add(Utils.T("Duplicate Rule...", "Nhân bản quy tắc..."), null, (_, _) => DuplicateSelected());
            ctx.Items.Add(Utils.T("Enable / Disable", "Bật / Tắt"), null, (_, _) => ToggleSelected());
            ctx.Items.Add(new ToolStripSeparator());
            ctx.Items.Add(Utils.T("Test in Rule Simulator...", "Kiểm tra trong Thử quy tắc..."), Resources.Icons.info, (_, _) => OpenSelectedInSimulator());
            ctx.Items.Add(new ToolStripSeparator());
            ctx.Items.Add(Utils.T("Delete Selected", "Xóa đã chọn"), GlobalInstances.RemoveBtnIcon, (_, _) => DeleteSelected());
            list.ContextMenuStrip = ctx;
            Utils.SetDoubleBuffering(list, true);

            btnAdd = new Button
            {
                Text = Utils.T("Add...", "Thêm..."),
                Location = new Point(12, 461),
                Size = new Size(92, 30),
                Anchor = AnchorStyles.Bottom | AnchorStyles.Left,
                Image = GlobalInstances.AddBtnIcon,
                TextImageRelation = TextImageRelation.ImageBeforeText
            };
            btnAdd.Click += (_, _) => AddNew();

            btnEdit = new Button
            {
                Text = Utils.T("Edit...", "Sửa..."),
                Location = new Point(112, 461),
                Size = new Size(92, 30),
                Anchor = AnchorStyles.Bottom | AnchorStyles.Left,
                Image = GlobalInstances.ModifyBtnIcon,
                TextImageRelation = TextImageRelation.ImageBeforeText
            };
            btnEdit.Click += (_, _) => EditSelected();

            btnToggle = new Button
            {
                Text = Utils.T("On / Off", "Bật / Tắt"),
                Location = new Point(212, 461),
                Size = new Size(92, 30),
                Anchor = AnchorStyles.Bottom | AnchorStyles.Left
            };
            btnToggle.Click += (_, _) => ToggleSelected();

            btnDelete = new Button
            {
                Text = Utils.T("Delete", "Xóa"),
                Location = new Point(312, 461),
                Size = new Size(92, 30),
                Anchor = AnchorStyles.Bottom | AnchorStyles.Left,
                Image = GlobalInstances.RemoveBtnIcon,
                TextImageRelation = TextImageRelation.ImageBeforeText
            };
            btnDelete.Click += (_, _) => DeleteSelected();

            btnRefresh = new Button
            {
                Text = Utils.T("Refresh", "Làm mới"),
                Location = new Point(716, 461),
                Size = new Size(92, 30),
                Anchor = AnchorStyles.Bottom | AnchorStyles.Right
            };
            btnRefresh.Click += (_, _) => ReloadList();

            btnClose = new Button
            {
                Text = Utils.T("Close", "Đóng"),
                Location = new Point(816, 461),
                Size = new Size(92, 30),
                Anchor = AnchorStyles.Bottom | AnchorStyles.Right,
                DialogResult = DialogResult.OK
            };

            this.CancelButton = btnClose;
            this.Controls.AddRange(new Control[]
            {
                grpOverview, lblSearch, txtSearch, lblFilterMode, cmbFilter, list,
                btnAdd, btnEdit, btnToggle, btnDelete, btnRefresh, btnClose
            });

            if (Utils.IsDarkModeActive(ActiveConfig.Controller))
            {
                DarkMode = new DarkModeCS(this, false) { ColorMode = DarkModeCS.DisplayMode.DarkMode };
                ListRepaintFilter = new WmPaintFilter(list);
            }

            ReloadList();
        }

        private void ReloadList()
        {
            GlobalInstances.Controller.GetServerConfig(out var srvCfg, out _, ref GlobalInstances.ClientChangeset);
            if (srvCfg != null)
                ActiveConfig.Service = srvCfg;

            UpdateNetworkSummary();

            suppressCheckChange = true;
            try
            {
                chkAllowAllLocalSubnet.Checked = ActiveConfig.Service.ActiveProfile.AllowLocalSubnet;
            }
            finally
            {
                suppressCheckChange = false;
            }

            PopulateFilteredList();
        }

        private void PopulateFilteredList()
        {
            string q = (txtSearch.Text ?? string.Empty).Trim();
            int fIdx = cmbFilter.SelectedIndex;
            bool dark = Utils.IsDarkModeActive(ActiveConfig.Controller);
            Color blockedBg = dark ? Color.FromArgb(85, 34, 34) : Color.FromArgb(255, 224, 224);
            Color disabledBg = dark ? Color.FromArgb(52, 52, 56) : Color.FromArgb(236, 236, 240);

            list.BeginUpdate();
            list.Items.Clear();
            foreach (var r in ActiveConfig.Service.ActiveProfile.LanRules)
            {
                if (fIdx == 1 && r.InboundAction == LanRuleAction.Default) continue;
                if (fIdx == 2 && r.OutboundAction == LanRuleAction.Default) continue;
                if (fIdx == 3 && r.InboundAction != LanRuleAction.Block && r.OutboundAction != LanRuleAction.Block) continue;
                if (fIdx == 4 && r.InboundAction != LanRuleAction.Allow && r.OutboundAction != LanRuleAction.Allow) continue;
                if (fIdx == 5 && r.Enabled) continue;

                string portsSum = r.FormatPortsSummary();
                if (!string.IsNullOrEmpty(q)
                    && ((r.Address ?? string.Empty).IndexOf(q, StringComparison.OrdinalIgnoreCase) < 0)
                    && (portsSum.IndexOf(q, StringComparison.OrdinalIgnoreCase) < 0)
                    && ((r.Note ?? string.Empty).IndexOf(q, StringComparison.OrdinalIgnoreCase) < 0))
                    continue;

                var li = new ListViewItem(r.Address) { Tag = r };
                if (!r.Enabled)
                    li.BackColor = disabledBg;
                else if (r.InboundAction == LanRuleAction.Block || r.OutboundAction == LanRuleAction.Block)
                    li.BackColor = blockedBg;

                li.SubItems.Add(LanIpRule.FormatAction(r.InboundAction));
                li.SubItems.Add(LanIpRule.FormatAction(r.OutboundAction));
                li.SubItems.Add(r.FormatProtocol());
                li.SubItems.Add(portsSum);
                li.SubItems.Add(r.Enabled ? Utils.T("Enabled", "Đang bật") : Utils.T("Disabled", "Đang tắt"));
                li.SubItems.Add(r.Note);
                list.Items.Add(li);
            }
            list.EndUpdate();
        }

        private void DuplicateSelected()
        {
            if (list.SelectedItems.Count != 1)
                return;

            if (!Controller.EnsureUnlockedServer())
                return;

            var clone = Utils.DeepClone((LanIpRule)list.SelectedItems[0].Tag);
            clone.Id = Guid.NewGuid();
            using var dlg = new LanRuleForm(clone);
            if (dlg.ShowDialog(this) == DialogResult.OK)
            {
                var updated = new List<LanIpRule>(ActiveConfig.Service.ActiveProfile.LanRules) { dlg.Rule };
                SaveLanRules(updated);
            }
        }

        private void OpenSelectedInSimulator()
        {
            string? ip = null;
            int? port = null;
            bool isInbound = true;
            Protocol proto = Protocol.TCP;

            if ((list.SelectedItems.Count == 1) && (list.SelectedItems[0].Tag is LanIpRule r))
            {
                ip = r.Address;
                if ((r.OutboundAction != LanRuleAction.Default) && (r.InboundAction == LanRuleAction.Default))
                    isInbound = false;
                string ps = isInbound ? r.InboundPorts : r.OutboundPorts;
                if (!string.IsNullOrWhiteSpace(ps) && int.TryParse(ps.Split(',', '-', ';')[0].Trim(), out int p))
                    port = p;
                if ((r.Protocol == Protocol.UDP) || (r.Protocol == Protocol.TCP))
                    proto = r.Protocol;
            }

            Controller.ShowRuleSimulator(ip: ip, port: port, isInbound: isInbound, protocol: proto, owner: this);
        }

        private void UpdateNetworkSummary()
        {
            try
            {
                if (NetworkAdapterEnumerator.EnumerateActiveAdapters(out var unicastList, out var gatewayList, out _))
                {
                    var subnets = unicastList
                        .Where(u => !u.IsLoopback && !u.IsLinkLocal)
                        .Select(u => u.Subnet.ToString())
                        .Distinct(StringComparer.OrdinalIgnoreCase)
                        .ToList();
                    var gateways = gatewayList
                        .Select(g => g.ToString())
                        .Distinct(StringComparer.OrdinalIgnoreCase)
                        .ToList();

                    string subnetStr = (subnets.Count > 0) ? string.Join(", ", subnets) : Utils.T("(none)", "(không có)");
                    string gwStr = (gateways.Count > 0) ? string.Join(", ", gateways) : Utils.T("(none)", "(không có)");
                    lblSubnets.Text = Utils.T($"Detected Local Subnets: {subnetStr}   |   Gateway: {gwStr}", $"Dải mạng LAN phát hiện: {subnetStr}   |   Gateway: {gwStr}");
                    return;
                }
            }
            catch { }

            lblSubnets.Text = Utils.T("Detected Local Subnets: (unavailable)", "Dải mạng LAN phát hiện: (không khả dụng)");
        }

        private void ChkAllowAllLocalSubnet_CheckedChanged(object? sender, EventArgs e)
        {
            if (suppressCheckChange)
                return;

            if (!Controller.EnsureUnlockedServer())
            {
                ReloadList();
                return;
            }

            var confCopy = Utils.DeepClone(ActiveConfig.Service);
            confCopy.ActiveProfile.AllowLocalSubnet = chkAllowAllLocalSubnet.Checked;
            Controller.ApplyFirewallSettings(confCopy);
            ReloadList();
        }

        private void SaveLanRules(List<LanIpRule> updated)
        {
            var confCopy = Utils.DeepClone(ActiveConfig.Service);
            confCopy.ActiveProfile.LanRules = updated;
            Controller.ApplyFirewallSettings(confCopy);
            ReloadList();
        }

        private void AddNew()
        {
            if (!Controller.EnsureUnlockedServer())
                return;

            using var dlg = new LanRuleForm(new LanIpRule());
            if (dlg.ShowDialog(this) == DialogResult.OK)
            {
                var updated = new List<LanIpRule>(ActiveConfig.Service.ActiveProfile.LanRules) { dlg.Rule };
                SaveLanRules(updated);
            }
        }

        private void EditSelected()
        {
            if (list.SelectedItems.Count != 1)
                return;

            if (!Controller.EnsureUnlockedServer())
                return;

            var orig = (LanIpRule)list.SelectedItems[0].Tag;
            using var dlg = new LanRuleForm(orig);
            if (dlg.ShowDialog(this) == DialogResult.OK)
            {
                var updated = new List<LanIpRule>(ActiveConfig.Service.ActiveProfile.LanRules);
                int idx = updated.FindIndex(x => x.Id == orig.Id);
                if (idx >= 0)
                    updated[idx] = dlg.Rule;
                else
                    updated.Add(dlg.Rule);
                SaveLanRules(updated);
            }
        }

        private void ToggleSelected()
        {
            if (list.SelectedItems.Count == 0)
                return;

            if (!Controller.EnsureUnlockedServer())
                return;

            var ids = new HashSet<Guid>();
            foreach (ListViewItem li in list.SelectedItems)
                ids.Add(((LanIpRule)li.Tag).Id);

            var updated = new List<LanIpRule>(ActiveConfig.Service.ActiveProfile.LanRules);
            foreach (var r in updated)
            {
                if (ids.Contains(r.Id))
                    r.Enabled = !r.Enabled;
            }
            SaveLanRules(updated);
        }

        private void DeleteSelected()
        {
            if (list.SelectedItems.Count == 0)
                return;

            if (!Controller.EnsureUnlockedServer())
                return;

            if (MessageBox.Show(this, $"Delete {list.SelectedItems.Count} selected LAN rule(s)?", Resources.Messages.TinyWall, MessageBoxButtons.YesNo, MessageBoxIcon.Question) != DialogResult.Yes)
                return;

            var ids = new HashSet<Guid>();
            foreach (ListViewItem li in list.SelectedItems)
                ids.Add(((LanIpRule)li.Tag).Id);

            var updated = new List<LanIpRule>(ActiveConfig.Service.ActiveProfile.LanRules);
            updated.RemoveAll(r => ids.Contains(r.Id));
            SaveLanRules(updated);
        }
    }
}
