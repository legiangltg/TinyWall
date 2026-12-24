using DarkModeForms;
using pylorak.Windows;
using System;
using System.Collections.Generic;
using System.Drawing;
using System.Windows.Forms;

namespace pylorak.TinyWall
{
    internal sealed class SchedulesForm : Form
    {
        private readonly TinyWallController Controller;
        private readonly DarkModeCS? DarkMode;
        private readonly WmPaintFilter? ListRepaintFilter;
        private readonly ListView list;
        private readonly Button btnAdd;
        private readonly Button btnEdit;
        private readonly Button btnToggle;
        private readonly Button btnDelete;
        private readonly Button btnRefresh;
        private readonly Button btnClose;

        internal SchedulesForm(TinyWallController controller)
        {
            Controller = controller;

            this.Text = "Scheduled Block / Unblock - TinyWall";
            this.Icon = Resources.Icons.firewall;
            this.StartPosition = FormStartPosition.CenterParent;
            this.ClientSize = new Size(880, 420);
            this.MinimumSize = new Size(680, 320);
            Utils.SetRightToLeft(this);

            list = new ListView
            {
                Location = new Point(12, 12),
                Size = new Size(856, 355),
                Anchor = AnchorStyles.Top | AnchorStyles.Bottom | AnchorStyles.Left | AnchorStyles.Right,
                View = View.Details,
                FullRowSelect = true,
                GridLines = true,
                HideSelection = false,
                MultiSelect = true
            };
            list.Columns.Add("Target", 220);
            list.Columns.Add("Action", 90);
            list.Columns.Add("Schedule", 270);
            list.Columns.Add("Outside", 120);
            list.Columns.Add("Status", 130);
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
                Location = new Point(12, 378),
                Size = new Size(92, 30),
                Anchor = AnchorStyles.Bottom | AnchorStyles.Left,
                Image = GlobalInstances.AddBtnIcon,
                TextImageRelation = TextImageRelation.ImageBeforeText
            };
            btnAdd.Click += (_, _) => AddNew();

            btnEdit = new Button
            {
                Text = "Edit...",
                Location = new Point(112, 378),
                Size = new Size(92, 30),
                Anchor = AnchorStyles.Bottom | AnchorStyles.Left,
                Image = GlobalInstances.ModifyBtnIcon,
                TextImageRelation = TextImageRelation.ImageBeforeText
            };
            btnEdit.Click += (_, _) => EditSelected();

            btnToggle = new Button
            {
                Text = "On / Off",
                Location = new Point(212, 378),
                Size = new Size(92, 30),
                Anchor = AnchorStyles.Bottom | AnchorStyles.Left
            };
            btnToggle.Click += (_, _) => ToggleSelected();

            btnDelete = new Button
            {
                Text = "Delete",
                Location = new Point(312, 378),
                Size = new Size(92, 30),
                Anchor = AnchorStyles.Bottom | AnchorStyles.Left,
                Image = GlobalInstances.RemoveBtnIcon,
                TextImageRelation = TextImageRelation.ImageBeforeText
            };
            btnDelete.Click += (_, _) => DeleteSelected();

            btnRefresh = new Button
            {
                Text = "Refresh",
                Location = new Point(676, 378),
                Size = new Size(92, 30),
                Anchor = AnchorStyles.Bottom | AnchorStyles.Right
            };
            btnRefresh.Click += (_, _) => ReloadList();

            btnClose = new Button
            {
                Text = "Close",
                Location = new Point(776, 378),
                Size = new Size(92, 30),
                Anchor = AnchorStyles.Bottom | AnchorStyles.Right,
                DialogResult = DialogResult.OK
            };

            this.CancelButton = btnClose;
            this.Controls.AddRange(new Control[] { list, btnAdd, btnEdit, btnToggle, btnDelete, btnRefresh, btnClose });

            if (Utils.IsDarkModeActive(ActiveConfig.Controller))
            {
                DarkMode = new DarkModeCS(this, false) { ColorMode = DarkModeCS.DisplayMode.DarkMode };
                ListRepaintFilter = new WmPaintFilter(list);
            }

            ReloadList();
        }

        private void ReloadList()
        {
            var confCopy = ActiveConfig.Service;
            GlobalInstances.Controller.GetServerConfig(out var srvCfg, out _, ref GlobalInstances.ClientChangeset);
            if (srvCfg != null)
                ActiveConfig.Service = srvCfg;

            DateTime now = DateTime.Now;
            list.BeginUpdate();
            list.Items.Clear();
            foreach (var r in ActiveConfig.Service.ActiveProfile.ScheduledRules)
            {
                string status;
                if (!r.Enabled)
                    status = "Disabled";
                else if (r.IsExpiredAt(now))
                    status = "Expired";
                else if (r.IsActiveAt(now))
                    status = r.Action == ScheduleAction.Block ? "Active (Blocked)" : "Active (Unblocked)";
                else
                    status = r.OutsideBehavior == ScheduleOutsideBehavior.Opposite
                        ? (r.Action == ScheduleAction.Block ? "Outside (Unblocked)" : "Outside (Blocked)")
                        : "Waiting";

                var li = new ListViewItem(r.Subject.ToString()) { Tag = r };
                li.SubItems.Add(r.Action.ToString());
                li.SubItems.Add(r.FormatScheduleSummary());
                li.SubItems.Add(r.OutsideBehavior == ScheduleOutsideBehavior.Opposite ? "Opposite" : "Revert");
                li.SubItems.Add(status);
                list.Items.Add(li);
            }
            list.EndUpdate();
        }

        private void SaveSchedules(List<ScheduledRule> updated)
        {
            var confCopy = Utils.DeepClone(ActiveConfig.Service);
            confCopy.ActiveProfile.ScheduledRules = updated;
            Controller.ApplyFirewallSettings(confCopy);
            ReloadList();
        }

        private void AddNew()
        {
            if (!Controller.EnsureUnlockedServer())
                return;

            using var dlg = new ScheduleRuleForm(new ScheduledRule(), true);
            if (dlg.ShowDialog(this) == DialogResult.OK)
            {
                var updated = new List<ScheduledRule>(ActiveConfig.Service.ActiveProfile.ScheduledRules) { dlg.Rule };
                SaveSchedules(updated);
            }
        }

        private void EditSelected()
        {
            if (list.SelectedItems.Count != 1)
                return;

            if (!Controller.EnsureUnlockedServer())
                return;

            var orig = (ScheduledRule)list.SelectedItems[0].Tag;
            using var dlg = new ScheduleRuleForm(orig, true);
            if (dlg.ShowDialog(this) == DialogResult.OK)
            {
                var updated = new List<ScheduledRule>(ActiveConfig.Service.ActiveProfile.ScheduledRules);
                int idx = updated.FindIndex(x => x.Id == orig.Id);
                if (idx >= 0)
                    updated[idx] = dlg.Rule;
                else
                    updated.Add(dlg.Rule);
                SaveSchedules(updated);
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
                ids.Add(((ScheduledRule)li.Tag).Id);

            var updated = new List<ScheduledRule>(ActiveConfig.Service.ActiveProfile.ScheduledRules);
            foreach (var r in updated)
            {
                if (ids.Contains(r.Id))
                    r.Enabled = !r.Enabled;
            }
            SaveSchedules(updated);
        }

        private void DeleteSelected()
        {
            if (list.SelectedItems.Count == 0)
                return;

            if (!Controller.EnsureUnlockedServer())
                return;

            if (MessageBox.Show(this, $"Delete {list.SelectedItems.Count} selected schedule(s)?", Resources.Messages.TinyWall, MessageBoxButtons.YesNo, MessageBoxIcon.Question) != DialogResult.Yes)
                return;

            var ids = new HashSet<Guid>();
            foreach (ListViewItem li in list.SelectedItems)
                ids.Add(((ScheduledRule)li.Tag).Id);

            var updated = new List<ScheduledRule>(ActiveConfig.Service.ActiveProfile.ScheduledRules);
            updated.RemoveAll(r => ids.Contains(r.Id));
            SaveSchedules(updated);
        }
    }
}
