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
        private readonly TextBox txtSearch;
        private readonly ComboBox cmbDirFilter;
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

            this.Text = Utils.T("Scheduled Block / Unblock (Inbound / Outbound) - TinyWall", "Lên lịch Chặn / Mở chặn (Chiều Vào / Ra) - TinyWall");
            this.Icon = Resources.Icons.firewall;
            this.StartPosition = FormStartPosition.CenterParent;
            this.ClientSize = new Size(920, 445);
            this.MinimumSize = new Size(720, 340);
            Utils.SetRightToLeft(this);

            var lblSearch = new Label
            {
                Text = Utils.T("Search:", "Tìm:"),
                Location = new Point(12, 14),
                AutoSize = true
            };
            txtSearch = new TextBox
            {
                Location = new Point(56, 10),
                Size = new Size(340, 23),
                Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right
            };
            txtSearch.TextChanged += (_, _) => PopulateFilteredList();

            var lblDirFilter = new Label
            {
                Text = Utils.T("Direction:", "Chiều:"),
                Location = new Point(668, 14),
                AutoSize = true,
                Anchor = AnchorStyles.Top | AnchorStyles.Right
            };
            cmbDirFilter = new ComboBox
            {
                Location = new Point(718, 10),
                Size = new Size(190, 23),
                DropDownStyle = ComboBoxStyle.DropDownList,
                Anchor = AnchorStyles.Top | AnchorStyles.Right
            };
            cmbDirFilter.Items.AddRange(new object[]
            {
                Utils.T("All Directions", "Tất cả chiều"),
                Utils.T("⬇ Inbound (IN)", "⬇ Chiều Vào (IN)"),
                Utils.T("⬆ Outbound (OUT)", "⬆ Chiều Ra (OUT)"),
                Utils.T("⬍ Both (In & Out)", "⬍ Cả 2 chiều (Vào & Ra)")
            });
            cmbDirFilter.SelectedIndex = 0;
            cmbDirFilter.SelectedIndexChanged += (_, _) => PopulateFilteredList();

            list = new ListView
            {
                Location = new Point(12, 40),
                Size = new Size(896, 352),
                Anchor = AnchorStyles.Top | AnchorStyles.Bottom | AnchorStyles.Left | AnchorStyles.Right,
                View = View.Details,
                FullRowSelect = true,
                GridLines = true,
                HideSelection = false,
                MultiSelect = true
            };
            list.Columns.Add(Utils.T("Target", "Đối tượng"), 210);
            list.Columns.Add(Utils.T("Action", "Hành động"), 90);
            list.Columns.Add(Utils.T("Direction", "Chiều"), 115);
            list.Columns.Add(Utils.T("Schedule", "Lịch trình"), 235);
            list.Columns.Add(Utils.T("Outside", "Ngoài khung giờ"), 100);
            list.Columns.Add(Utils.T("Status", "Trạng thái"), 125);
            list.DoubleClick += (_, _) => EditSelected();
            var ctx = new ContextMenuStrip();
            ctx.Items.Add(Utils.T("Edit Schedule...", "Sửa lịch trình..."), GlobalInstances.ModifyBtnIcon, (_, _) => EditSelected());
            ctx.Items.Add(Utils.T("Enable / Disable", "Bật / Tắt"), null, (_, _) => ToggleSelected());
            ctx.Items.Add(new ToolStripSeparator());
            ctx.Items.Add(Utils.T("Delete Selected", "Xóa đã chọn"), GlobalInstances.RemoveBtnIcon, (_, _) => DeleteSelected());
            list.ContextMenuStrip = ctx;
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
                Location = new Point(12, 403),
                Size = new Size(92, 30),
                Anchor = AnchorStyles.Bottom | AnchorStyles.Left,
                Image = GlobalInstances.AddBtnIcon,
                TextImageRelation = TextImageRelation.ImageBeforeText
            };
            btnAdd.Click += (_, _) => AddNew();

            btnEdit = new Button
            {
                Text = Utils.T("Edit...", "Sửa..."),
                Location = new Point(112, 403),
                Size = new Size(92, 30),
                Anchor = AnchorStyles.Bottom | AnchorStyles.Left,
                Image = GlobalInstances.ModifyBtnIcon,
                TextImageRelation = TextImageRelation.ImageBeforeText
            };
            btnEdit.Click += (_, _) => EditSelected();

            btnToggle = new Button
            {
                Text = Utils.T("On / Off", "Bật / Tắt"),
                Location = new Point(212, 403),
                Size = new Size(92, 30),
                Anchor = AnchorStyles.Bottom | AnchorStyles.Left
            };
            btnToggle.Click += (_, _) => ToggleSelected();

            btnDelete = new Button
            {
                Text = Utils.T("Delete", "Xóa"),
                Location = new Point(312, 403),
                Size = new Size(92, 30),
                Anchor = AnchorStyles.Bottom | AnchorStyles.Left,
                Image = GlobalInstances.RemoveBtnIcon,
                TextImageRelation = TextImageRelation.ImageBeforeText
            };
            btnDelete.Click += (_, _) => DeleteSelected();

            btnRefresh = new Button
            {
                Text = Utils.T("Refresh", "Làm mới"),
                Location = new Point(716, 403),
                Size = new Size(92, 30),
                Anchor = AnchorStyles.Bottom | AnchorStyles.Right
            };
            btnRefresh.Click += (_, _) => ReloadList();

            btnClose = new Button
            {
                Text = Utils.T("Close", "Đóng"),
                Location = new Point(816, 403),
                Size = new Size(92, 30),
                Anchor = AnchorStyles.Bottom | AnchorStyles.Right,
                DialogResult = DialogResult.OK
            };

            this.CancelButton = btnClose;
            this.Controls.AddRange(new Control[]
            {
                lblSearch, txtSearch, lblDirFilter, cmbDirFilter,
                list, btnAdd, btnEdit, btnToggle, btnDelete, btnRefresh, btnClose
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

            PopulateFilteredList();
        }

        private void PopulateFilteredList()
        {
            DateTime now = DateTime.Now;
            string q = (txtSearch.Text ?? string.Empty).Trim();
            int dirMode = cmbDirFilter.SelectedIndex;
            bool dark = Utils.IsDarkModeActive(ActiveConfig.Controller);
            Color blockedBg = dark ? Color.FromArgb(85, 34, 34) : Color.FromArgb(255, 224, 224);
            Color disabledBg = dark ? Color.FromArgb(52, 52, 56) : Color.FromArgb(236, 236, 240);

            list.BeginUpdate();
            list.Items.Clear();
            foreach (var r in ActiveConfig.Service.ActiveProfile.ScheduledRules)
            {
                RuleDirection effDir = r.EffectiveDirection;
                if (dirMode == 1 && effDir != RuleDirection.In && effDir != RuleDirection.InOut)
                    continue;
                if (dirMode == 2 && effDir != RuleDirection.Out && effDir != RuleDirection.InOut)
                    continue;
                if (dirMode == 3 && effDir != RuleDirection.InOut)
                    continue;

                string targetText = r.Subject.ToString();
                string schedSummary = r.FormatScheduleSummary();
                if (!string.IsNullOrEmpty(q)
                    && (targetText.IndexOf(q, StringComparison.OrdinalIgnoreCase) < 0)
                    && (schedSummary.IndexOf(q, StringComparison.OrdinalIgnoreCase) < 0))
                    continue;

                string dirBadge = Utils.FormatDirectionBadge(effDir);
                var effAct = r.GetEffectiveActionAt(now);

                string status;
                if (!r.Enabled)
                    status = Utils.T("Disabled", "Đang tắt");
                else if (r.IsExpiredAt(now))
                    status = Utils.T("Expired", "Hết hạn");
                else if (r.IsActiveAt(now))
                    status = r.Action == ScheduleAction.Block
                        ? Utils.T($"Active (Block {dirBadge})", $"Đang hiệu lực (Chặn)")
                        : Utils.T($"Active (Unblock {dirBadge})", $"Đang hiệu lực (Mở)");
                else
                    status = r.OutsideBehavior == ScheduleOutsideBehavior.Opposite
                        ? (r.Action == ScheduleAction.Block
                            ? Utils.T("Outside (Unblocked)", "Ngoài giờ (Đang mở)")
                            : Utils.T("Outside (Blocked)", "Ngoài giờ (Đang chặn)"))
                        : Utils.T("Waiting", "Đang chờ");

                var li = new ListViewItem(targetText) { Tag = r };
                if (!r.Enabled || r.IsExpiredAt(now))
                    li.BackColor = disabledBg;
                else if (effAct == ScheduleAction.Block)
                    li.BackColor = blockedBg;

                li.SubItems.Add(r.Action == ScheduleAction.Block ? Utils.T("✖ Block", "✖ Chặn") : Utils.T("✔ Unblock", "✔ Mở chặn"));
                li.SubItems.Add(dirBadge);
                li.SubItems.Add(schedSummary);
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
