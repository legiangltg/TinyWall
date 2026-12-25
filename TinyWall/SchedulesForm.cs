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

            this.Text = Utils.T("Scheduled Block / Unblock (In & Out) - TinyWall", "Lên lịch Chặn / Mở chặn (Vào & Ra) - TinyWall");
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
            list.Columns.Add(Utils.T("Target", "Đối tượng"), 220);
            list.Columns.Add(Utils.T("Action", "Hành động"), 90);
            list.Columns.Add(Utils.T("Schedule", "Lịch trình"), 270);
            list.Columns.Add(Utils.T("Outside", "Ngoài khung giờ"), 120);
            list.Columns.Add(Utils.T("Status", "Trạng thái"), 130);
            list.DoubleClick += (_, _) => EditSelected();
            list.ColumnClick += (_, e) =>
            {
                var old = list.ListViewItemSorter as ListViewItemComparer;
                var next = new ListViewItemComparer(e.Column, null, (old == null || old.Column != e.Column) || !old.Ascending);
                list.ListViewItemSorter = next;
                list.Sort();
                for (int i = 0; i < list.Columns.Count; ++i)
                {
                    string t = list.Columns[i].Text;
                    if (t.EndsWith(" ▲", StringComparison.Ordinal) || t.EndsWith(" ▼", StringComparison.Ordinal))
                        t = t.Substring(0, t.Length - 2);
                    if (i == e.Column)
                        t += next.Ascending ? " ▲" : " ▼";
                    if (!string.Equals(list.Columns[i].Text, t, StringComparison.Ordinal))
                        list.Columns[i].Text = t;
                }
            };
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
                Text = Utils.T("Add...", "Thêm..."),
                Location = new Point(12, 378),
                Size = new Size(92, 30),
                Anchor = AnchorStyles.Bottom | AnchorStyles.Left,
                Image = GlobalInstances.AddBtnIcon,
                TextImageRelation = TextImageRelation.ImageBeforeText
            };
            btnAdd.Click += (_, _) => AddNew();

            btnEdit = new Button
            {
                Text = Utils.T("Edit...", "Sửa..."),
                Location = new Point(112, 378),
                Size = new Size(92, 30),
                Anchor = AnchorStyles.Bottom | AnchorStyles.Left,
                Image = GlobalInstances.ModifyBtnIcon,
                TextImageRelation = TextImageRelation.ImageBeforeText
            };
            btnEdit.Click += (_, _) => EditSelected();

            btnToggle = new Button
            {
                Text = Utils.T("On / Off", "Bật / Tắt"),
                Location = new Point(212, 378),
                Size = new Size(92, 30),
                Anchor = AnchorStyles.Bottom | AnchorStyles.Left
            };
            btnToggle.Click += (_, _) => ToggleSelected();

            btnDelete = new Button
            {
                Text = Utils.T("Delete", "Xóa"),
                Location = new Point(312, 378),
                Size = new Size(92, 30),
                Anchor = AnchorStyles.Bottom | AnchorStyles.Left,
                Image = GlobalInstances.RemoveBtnIcon,
                TextImageRelation = TextImageRelation.ImageBeforeText
            };
            btnDelete.Click += (_, _) => DeleteSelected();

            btnRefresh = new Button
            {
                Text = Utils.T("Refresh", "Làm mới"),
                Location = new Point(676, 378),
                Size = new Size(92, 30),
                Anchor = AnchorStyles.Bottom | AnchorStyles.Right
            };
            btnRefresh.Click += (_, _) => ReloadList();

            btnClose = new Button
            {
                Text = Utils.T("Close", "Đóng"),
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
                    status = Utils.T("Disabled", "Đang tắt");
                else if (r.IsExpiredAt(now))
                    status = Utils.T("Expired", "Hết hạn");
                else if (r.IsActiveAt(now))
                    status = r.Action == ScheduleAction.Block
                        ? Utils.T("Active (Blocked In & Out)", "Đang hiệu lực (Chặn Vào & Ra)")
                        : Utils.T("Active (Unblocked In & Out)", "Đang hiệu lực (Mở Vào & Ra)");
                else
                    status = r.OutsideBehavior == ScheduleOutsideBehavior.Opposite
                        ? (r.Action == ScheduleAction.Block
                            ? Utils.T("Outside (Unblocked In & Out)", "Ngoài giờ (Mở Vào & Ra)")
                            : Utils.T("Outside (Blocked In & Out)", "Ngoài giờ (Chặn Vào & Ra)"))
                        : Utils.T("Waiting", "Đang chờ");

                var li = new ListViewItem(r.Subject.ToString()) { Tag = r };
                li.SubItems.Add(r.Action == ScheduleAction.Block ? Utils.T("Block (In & Out)", "Chặn (Vào & Ra)") : Utils.T("Unblock (In & Out)", "Mở chặn (Vào & Ra)"));
                li.SubItems.Add(r.FormatScheduleSummary());
                li.SubItems.Add(r.OutsideBehavior == ScheduleOutsideBehavior.Opposite
                    ? Utils.T("Opposite", "Ngược lại")
                    : Utils.T("Revert", "Hoàn tác"));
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
