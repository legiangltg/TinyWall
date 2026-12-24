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

            this.Text = "LAN Network Manager - TinyWall";
            this.Icon = Resources.Icons.firewall;
            this.StartPosition = FormStartPosition.CenterParent;
            this.ClientSize = new Size(920, 470);
            this.MinimumSize = new Size(720, 360);
            Utils.SetRightToLeft(this);

            var grpOverview = new GroupBox
            {
                Text = "Local Network Overview && Default LAN Policy",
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
                Text = "Allow all Local Subnet traffic (In && Out) by default",
                Location = new Point(14, 48),
                AutoSize = true
            };
            chkAllowAllLocalSubnet.CheckedChanged += ChkAllowAllLocalSubnet_CheckedChanged;

            var lblRulePriority = new Label
            {
                Text = "Priority: Per-IP Block > App Exceptions > Per-IP Allow > Default",
                Location = new Point(360, 50),
                AutoSize = true
            };

            grpOverview.Controls.AddRange(new Control[] { lblSubnets, chkAllowAllLocalSubnet, lblRulePriority });

            list = new ListView
            {
                Location = new Point(12, 104),
                Size = new Size(896, 310),
                Anchor = AnchorStyles.Top | AnchorStyles.Bottom | AnchorStyles.Left | AnchorStyles.Right,
                View = View.Details,
                FullRowSelect = true,
                GridLines = true,
                HideSelection = false,
                MultiSelect = true
            };
            list.Columns.Add("IP / Subnet", 180);
            list.Columns.Add("Inbound (In)", 100);
            list.Columns.Add("Outbound (Out)", 105);
            list.Columns.Add("Protocol", 90);
            list.Columns.Add("Ports", 140);
            list.Columns.Add("Status", 80);
            list.Columns.Add("Note", 180);
            list.DoubleClick += (_, _) => EditSelected();
            list.KeyDown += (_, e) =>
            {
                if (e.KeyCode == Keys.Delete)
                {
                    DeleteSelected();
                    e.Handled = true;
                }
            };
            Utils.SetDoubleBuffering(list, true);

            btnAdd = new Button
            {
                Text = "Add...",
                Location = new Point(12, 426),
                Size = new Size(92, 30),
                Anchor = AnchorStyles.Bottom | AnchorStyles.Left,
                Image = GlobalInstances.AddBtnIcon,
                TextImageRelation = TextImageRelation.ImageBeforeText
            };
            btnAdd.Click += (_, _) => AddNew();

            btnEdit = new Button
            {
                Text = "Edit...",
                Location = new Point(112, 426),
                Size = new Size(92, 30),
                Anchor = AnchorStyles.Bottom | AnchorStyles.Left,
                Image = GlobalInstances.ModifyBtnIcon,
                TextImageRelation = TextImageRelation.ImageBeforeText
            };
            btnEdit.Click += (_, _) => EditSelected();

            btnToggle = new Button
            {
                Text = "On / Off",
                Location = new Point(212, 426),
                Size = new Size(92, 30),
                Anchor = AnchorStyles.Bottom | AnchorStyles.Left
            };
            btnToggle.Click += (_, _) => ToggleSelected();

            btnDelete = new Button
            {
                Text = "Delete",
                Location = new Point(312, 426),
                Size = new Size(92, 30),
                Anchor = AnchorStyles.Bottom | AnchorStyles.Left,
                Image = GlobalInstances.RemoveBtnIcon,
                TextImageRelation = TextImageRelation.ImageBeforeText
            };
            btnDelete.Click += (_, _) => DeleteSelected();

            btnRefresh = new Button
            {
                Text = "Refresh",
                Location = new Point(716, 426),
                Size = new Size(92, 30),
                Anchor = AnchorStyles.Bottom | AnchorStyles.Right
            };
            btnRefresh.Click += (_, _) => ReloadList();

            btnClose = new Button
            {
                Text = "Close",
                Location = new Point(816, 426),
                Size = new Size(92, 30),
                Anchor = AnchorStyles.Bottom | AnchorStyles.Right,
                DialogResult = DialogResult.OK
            };

            this.CancelButton = btnClose;
            this.Controls.AddRange(new Control[]
            {
                grpOverview, list,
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

            list.BeginUpdate();
            list.Items.Clear();
            foreach (var r in ActiveConfig.Service.ActiveProfile.LanRules)
            {
                var li = new ListViewItem(r.Address) { Tag = r };
                li.SubItems.Add(LanIpRule.FormatAction(r.InboundAction));
                li.SubItems.Add(LanIpRule.FormatAction(r.OutboundAction));
                li.SubItems.Add(r.FormatProtocol());
                li.SubItems.Add(r.FormatPortsSummary());
                li.SubItems.Add(r.Enabled ? "Enabled" : "Disabled");
                li.SubItems.Add(r.Note);
                list.Items.Add(li);
            }
            list.EndUpdate();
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

                    string subnetStr = (subnets.Count > 0) ? string.Join(", ", subnets) : "(none)";
                    string gwStr = (gateways.Count > 0) ? string.Join(", ", gateways) : "(none)";
                    lblSubnets.Text = $"Detected Local Subnets: {subnetStr}   |   Gateway: {gwStr}";
                    return;
                }
            }
            catch { }

            lblSubnets.Text = "Detected Local Subnets: (unavailable)";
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
