using DarkModeForms;
using pylorak.Windows;
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.Globalization;
using System.IO;
using System.Windows.Forms;

namespace pylorak.TinyWall
{
    internal sealed class ConnectionHistoryForm : Form
    {
        private readonly TinyWallController Controller;
        private readonly DarkModeCS? DarkMode;
        private readonly WmPaintFilter? ListRepaintFilter;

        private readonly ListView list;
        private readonly CheckBox chkShowBlocked;
        private readonly CheckBox chkShowClosed;
        private readonly CheckBox chkShowInternet;
        private readonly CheckBox chkShowLocal;
        private readonly TextBox txtSearch;
        private readonly Label lblStatus;
        private readonly Button btnDeleteSelected;
        private readonly Button btnClearAll;
        private readonly Button btnRefresh;
        private readonly Button btnClose;
        private readonly ContextMenuStrip ctxMenu;

        private List<ConnectionHistoryEntry> AllEntries = new();
        private List<ConnectionHistoryEntry> FilteredEntries = new();
        private int SortColumn = 0;
        private bool SortAscending = false;
        private bool LoadingSettings;

        internal ConnectionHistoryForm(TinyWallController controller)
        {
            Controller = controller;

            this.Text = "Connection History - TinyWall";
            this.Icon = Resources.Icons.firewall;
            this.StartPosition = FormStartPosition.CenterScreen;
            this.ClientSize = new Size(1120, 540);
            this.MinimumSize = new Size(760, 380);
            this.KeyPreview = true;
            Utils.SetRightToLeft(this);

            ctxMenu = new ContextMenuStrip();
            var mnuDelete = new ToolStripMenuItem("Delete selected", Resources.Icons.remove);
            mnuDelete.Click += (_, _) => DeleteSelected();
            var mnuCopyRemote = new ToolStripMenuItem("Copy remote address", Resources.Icons.copy);
            mnuCopyRemote.Click += (_, _) => CopyFirstSelected(e => e.RemoteAddress);
            var mnuCopyPath = new ToolStripMenuItem("Copy path", Resources.Icons.copy);
            mnuCopyPath.Click += (_, _) => CopyFirstSelected(e => e.AppPath);
            var mnuCopyCmd = new ToolStripMenuItem("Copy command line", Resources.Icons.copy);
            mnuCopyCmd.Click += (_, _) => CopyFirstSelected(e => e.CommandLine);
            var mnuOpenFolder = new ToolStripMenuItem("Open folder", Resources.Icons.open_folder);
            mnuOpenFolder.Click += (_, _) => OpenFirstSelectedFolder();
            ctxMenu.Items.AddRange(new ToolStripItem[] { mnuDelete, new ToolStripSeparator(), mnuCopyRemote, mnuCopyPath, mnuCopyCmd, mnuOpenFolder });

            list = new ListView
            {
                Location = new Point(12, 12),
                Size = new Size(1096, 434),
                Anchor = AnchorStyles.Top | AnchorStyles.Bottom | AnchorStyles.Left | AnchorStyles.Right,
                View = View.Details,
                VirtualMode = true,
                FullRowSelect = true,
                GridLines = true,
                HideSelection = false,
                MultiSelect = true,
                ShowItemToolTips = true,
                ContextMenuStrip = ctxMenu
            };
            AddColumn("colHistTimestamp", "Timestamp", 142);
            AddColumn("colHistEvent", "Event", 75);
            AddColumn("colHistProcess", "Process (id)", 135);
            AddColumn("colHistService", "Service", 105);
            AddColumn("colHistProtocol", "Protocol", 65);
            AddColumn("colHistSrcPort", "Local port", 70);
            AddColumn("colHistLocalAddress", "Local address", 130);
            AddColumn("colHistDstPort", "Remote port", 75);
            AddColumn("colHistRemoteAddress", "Remote address", 135);
            AddColumn("colHistNetwork", "Network", 80);
            AddColumn("colHistDirection", "Direction", 65);
            AddColumn("colHistReason", "Reason", 155);
            AddColumn("colHistUserName", "Username", 135);
            AddColumn("colHistCommandLine", "Command line", 240);

            list.RetrieveVirtualItem += List_RetrieveVirtualItem;
            list.ColumnClick += List_ColumnClick;
            ctxMenu.Opening += (_, e) =>
            {
                if (list.SelectedIndices.Count == 0)
                    e.Cancel = true;
                bool single = list.SelectedIndices.Count == 1;
                mnuCopyRemote.Enabled = single;
                mnuCopyPath.Enabled = single;
                mnuCopyCmd.Enabled = single;
                mnuOpenFolder.Enabled = single;
            };
            list.SelectedIndexChanged += (_, _) => UpdateStatusLabel();
            list.KeyDown += (_, e) =>
            {
                if (e.KeyCode == Keys.Delete)
                {
                    DeleteSelected();
                    e.Handled = true;
                }
            };
            Utils.SetDoubleBuffering(list, true);

            chkShowBlocked = new CheckBox { Text = "Show Blocked", Location = new Point(12, 456), AutoSize = true, Anchor = AnchorStyles.Bottom | AnchorStyles.Left };
            chkShowClosed = new CheckBox { Text = "Show Closed", Location = new Point(122, 456), AutoSize = true, Anchor = AnchorStyles.Bottom | AnchorStyles.Left };
            chkShowInternet = new CheckBox { Text = "Show Internet", Location = new Point(226, 456), AutoSize = true, Anchor = AnchorStyles.Bottom | AnchorStyles.Left };
            chkShowLocal = new CheckBox { Text = "Show Local", Location = new Point(332, 456), AutoSize = true, Anchor = AnchorStyles.Bottom | AnchorStyles.Left };
            chkShowBlocked.CheckedChanged += FilterChanged;
            chkShowClosed.CheckedChanged += FilterChanged;
            chkShowInternet.CheckedChanged += FilterChanged;
            chkShowLocal.CheckedChanged += FilterChanged;

            var lblSearch = new Label { Text = "Search:", Location = new Point(436, 458), AutoSize = true, Anchor = AnchorStyles.Bottom | AnchorStyles.Left };
            txtSearch = new TextBox { Location = new Point(490, 454), Width = 250, Anchor = AnchorStyles.Bottom | AnchorStyles.Left | AnchorStyles.Right };
            txtSearch.TextChanged += FilterChanged;

            lblStatus = new Label { Text = "Total: 0", Location = new Point(12, 496), AutoSize = true, Anchor = AnchorStyles.Bottom | AnchorStyles.Left };

            btnDeleteSelected = new Button
            {
                Text = "Delete selected",
                Location = new Point(580, 492),
                Size = new Size(125, 32),
                Anchor = AnchorStyles.Bottom | AnchorStyles.Right,
                Image = GlobalInstances.RemoveBtnIcon,
                TextImageRelation = TextImageRelation.ImageBeforeText
            };
            btnDeleteSelected.Click += (_, _) => DeleteSelected();

            btnClearAll = new Button
            {
                Text = "Clear all",
                Location = new Point(713, 492),
                Size = new Size(95, 32),
                Anchor = AnchorStyles.Bottom | AnchorStyles.Right
            };
            btnClearAll.Click += (_, _) => ClearAllHistory();

            btnRefresh = new Button
            {
                Text = "Refresh",
                Location = new Point(816, 492),
                Size = new Size(95, 32),
                Anchor = AnchorStyles.Bottom | AnchorStyles.Right
            };
            btnRefresh.Click += (_, _) => LoadHistory();

            btnClose = new Button
            {
                Text = "Close",
                Location = new Point(919, 492),
                Size = new Size(95, 32),
                Anchor = AnchorStyles.Bottom | AnchorStyles.Right
            };
            // Keep right alignment flush with list (1108)
            btnClose.Location = new Point(1013, 492);
            btnRefresh.Location = new Point(910, 492);
            btnClearAll.Location = new Point(807, 492);
            btnDeleteSelected.Location = new Point(674, 492);
            btnClose.Click += (_, _) => this.Close();

            this.CancelButton = btnClose;
            this.KeyDown += (_, e) =>
            {
                if (e.KeyData == Keys.F5)
                {
                    LoadHistory();
                    e.Handled = true;
                }
            };
            this.Load += ConnectionHistoryForm_Load;
            this.FormClosing += ConnectionHistoryForm_FormClosing;

            this.Controls.AddRange(new Control[]
            {
                list, chkShowBlocked, chkShowClosed, chkShowInternet, chkShowLocal,
                lblSearch, txtSearch, lblStatus,
                btnDeleteSelected, btnClearAll, btnRefresh, btnClose
            });

            if (Utils.IsDarkModeActive(ActiveConfig.Controller))
            {
                DarkMode = new DarkModeCS(this, false) { ColorMode = DarkModeCS.DisplayMode.DarkMode };
                ListRepaintFilter = new WmPaintFilter(list);
            }
        }

        private void AddColumn(string tag, string text, int width)
        {
            var col = new ColumnHeader { Tag = tag, Text = text, Width = width };
            list.Columns.Add(col);
        }

        private void ConnectionHistoryForm_Load(object? sender, EventArgs e)
        {
            LoadingSettings = true;
            try
            {
                if (ActiveConfig.Controller.HistoryFormWindowSize.Width != 0)
                    this.Size = ActiveConfig.Controller.HistoryFormWindowSize;
                if (ActiveConfig.Controller.HistoryFormWindowLoc.X != 0)
                {
                    this.Location = ActiveConfig.Controller.HistoryFormWindowLoc;
                    Utils.FixupFormPosition(this);
                }
                this.WindowState = ActiveConfig.Controller.HistoryFormWindowState;
                chkShowBlocked.Checked = ActiveConfig.Controller.HistoryFormShowBlocked;
                chkShowClosed.Checked = ActiveConfig.Controller.HistoryFormShowClosed;
                chkShowInternet.Checked = ActiveConfig.Controller.HistoryFormShowInternet;
                chkShowLocal.Checked = ActiveConfig.Controller.HistoryFormShowLocal;

                foreach (ColumnHeader col in list.Columns)
                {
                    if (ActiveConfig.Controller.HistoryFormColumnWidths.TryGetValue((string)col.Tag, out int width))
                        col.Width = width;
                }
            }
            finally
            {
                LoadingSettings = false;
            }

            LoadHistory();
        }

        private void ConnectionHistoryForm_FormClosing(object? sender, FormClosingEventArgs e)
        {
            ActiveConfig.Controller.HistoryFormWindowState = this.WindowState;
            if (this.WindowState == FormWindowState.Normal)
            {
                ActiveConfig.Controller.HistoryFormWindowSize = this.Size;
                ActiveConfig.Controller.HistoryFormWindowLoc = this.Location;
            }
            else
            {
                ActiveConfig.Controller.HistoryFormWindowSize = this.RestoreBounds.Size;
                ActiveConfig.Controller.HistoryFormWindowLoc = this.RestoreBounds.Location;
            }

            ActiveConfig.Controller.HistoryFormShowBlocked = chkShowBlocked.Checked;
            ActiveConfig.Controller.HistoryFormShowClosed = chkShowClosed.Checked;
            ActiveConfig.Controller.HistoryFormShowInternet = chkShowInternet.Checked;
            ActiveConfig.Controller.HistoryFormShowLocal = chkShowLocal.Checked;

            ActiveConfig.Controller.HistoryFormColumnWidths.Clear();
            foreach (ColumnHeader col in list.Columns)
                ActiveConfig.Controller.HistoryFormColumnWidths[(string)col.Tag] = col.Width;

            ActiveConfig.Controller.Save();
        }

        private void FilterChanged(object? sender, EventArgs e)
        {
            if (!LoadingSettings)
                ApplyFilterAndSort();
        }

        private void LoadHistory()
        {
            AllEntries = GlobalInstances.Controller.ReadAllConnectionHistory();
            ApplyFilterAndSort();
        }

        private void ApplyFilterAndSort()
        {
            string query = txtSearch.Text.Trim();
            bool hasQuery = query.Length > 0;

            var filtered = new List<ConnectionHistoryEntry>(AllEntries.Count);
            foreach (var entry in AllEntries)
            {
                if ((entry.Event == ConnectionHistoryEvent.Blocked) && !chkShowBlocked.Checked)
                    continue;
                if ((entry.Event == ConnectionHistoryEvent.Closed) && !chkShowClosed.Checked)
                    continue;

                if (string.Equals(entry.Network, "Internet", StringComparison.OrdinalIgnoreCase))
                {
                    if (!chkShowInternet.Checked)
                        continue;
                }
                else if (string.Equals(entry.Network, "Local", StringComparison.OrdinalIgnoreCase)
                    || string.Equals(entry.Network, "Loopback", StringComparison.OrdinalIgnoreCase))
                {
                    if (!chkShowLocal.Checked)
                        continue;
                }

                if (hasQuery && !MatchesQuery(entry, query))
                    continue;

                filtered.Add(entry);
            }

            filtered.Sort(CompareEntries);
            FilteredEntries = filtered;
            list.SelectedIndices.Clear();
            list.VirtualListSize = FilteredEntries.Count;
            list.Invalidate();
            UpdateStatusLabel();
        }

        private static bool MatchesQuery(ConnectionHistoryEntry e, string query)
        {
            return ContainsIgnoreCase(e.ProcessName, query)
                || ContainsIgnoreCase(e.AppPath, query)
                || ContainsIgnoreCase(e.Services, query)
                || ContainsIgnoreCase(e.LocalAddress, query)
                || ContainsIgnoreCase(e.RemoteAddress, query)
                || ContainsIgnoreCase(e.Reason, query)
                || ContainsIgnoreCase(e.UserName, query)
                || ContainsIgnoreCase(e.CommandLine, query)
                || e.LocalPort.ToString(CultureInfo.InvariantCulture).Contains(query)
                || e.RemotePort.ToString(CultureInfo.InvariantCulture).Contains(query);
        }

        private static bool ContainsIgnoreCase(string? source, string query)
        {
            return !string.IsNullOrEmpty(source) && (source!.IndexOf(query, StringComparison.OrdinalIgnoreCase) >= 0);
        }

        private int CompareEntries(ConnectionHistoryEntry a, ConnectionHistoryEntry b)
        {
            int cmp = SortColumn switch
            {
                0 => DateTime.Compare(a.Timestamp, b.Timestamp),
                1 => a.Event.CompareTo(b.Event),
                2 => string.Compare(FormatProcessTitle(a), FormatProcessTitle(b), StringComparison.CurrentCultureIgnoreCase),
                3 => string.Compare(a.Services, b.Services, StringComparison.CurrentCultureIgnoreCase),
                4 => string.Compare(a.Protocol, b.Protocol, StringComparison.CurrentCultureIgnoreCase),
                5 => a.LocalPort.CompareTo(b.LocalPort),
                6 => string.Compare(a.LocalAddress, b.LocalAddress, StringComparison.CurrentCultureIgnoreCase),
                7 => a.RemotePort.CompareTo(b.RemotePort),
                8 => string.Compare(a.RemoteAddress, b.RemoteAddress, StringComparison.CurrentCultureIgnoreCase),
                9 => string.Compare(a.Network, b.Network, StringComparison.CurrentCultureIgnoreCase),
                10 => string.Compare(a.Direction, b.Direction, StringComparison.CurrentCultureIgnoreCase),
                11 => string.Compare(a.Reason, b.Reason, StringComparison.CurrentCultureIgnoreCase),
                12 => string.Compare(a.UserName, b.UserName, StringComparison.CurrentCultureIgnoreCase),
                13 => string.Compare(a.CommandLine, b.CommandLine, StringComparison.CurrentCultureIgnoreCase),
                _ => DateTime.Compare(a.Timestamp, b.Timestamp)
            };
            return SortAscending ? cmp : -cmp;
        }

        private void List_ColumnClick(object? sender, ColumnClickEventArgs e)
        {
            if (SortColumn == e.Column)
                SortAscending = !SortAscending;
            else
            {
                SortColumn = e.Column;
                SortAscending = (e.Column != 0);
            }
            ApplyFilterAndSort();
        }

        private static string FormatProcessTitle(ConnectionHistoryEntry e)
        {
            string name = string.IsNullOrEmpty(e.ProcessName) ? e.AppPath : e.ProcessName;
            return (e.ProcessId != 0) ? $"{name} ({e.ProcessId})" : name;
        }

        private void List_RetrieveVirtualItem(object? sender, RetrieveVirtualItemEventArgs e)
        {
            var entry = FilteredEntries[e.ItemIndex];
            var li = new ListViewItem(entry.Timestamp.ToString("yyyy/MM/dd HH:mm:ss", CultureInfo.InvariantCulture))
            {
                ToolTipText = entry.AppPath
            };
            li.SubItems.Add(entry.Event.ToString());
            li.SubItems.Add(FormatProcessTitle(entry));
            li.SubItems.Add(entry.Services);
            li.SubItems.Add(entry.Protocol);
            li.SubItems.Add(entry.LocalPort.ToString(CultureInfo.InvariantCulture).PadLeft(5));
            li.SubItems.Add(entry.LocalAddress);
            li.SubItems.Add(entry.RemotePort.ToString(CultureInfo.InvariantCulture).PadLeft(5));
            li.SubItems.Add(entry.RemoteAddress);
            li.SubItems.Add(entry.Network);
            li.SubItems.Add(entry.Direction);
            li.SubItems.Add(entry.Reason);
            li.SubItems.Add(entry.UserName);
            li.SubItems.Add(entry.CommandLine);
            e.Item = li;
        }

        private void UpdateStatusLabel()
        {
            lblStatus.Text = $"Total: {AllEntries.Count}   |   Showing: {FilteredEntries.Count}   |   Selected: {list.SelectedIndices.Count}";
        }

        private void DeleteSelected()
        {
            if (list.SelectedIndices.Count == 0)
                return;

            if (!Controller.EnsureUnlockedServer())
                return;

            var ids = new List<Guid>(list.SelectedIndices.Count);
            foreach (int idx in list.SelectedIndices)
                ids.Add(FilteredEntries[idx].Id);

            var resp = GlobalInstances.Controller.DeleteConnectionHistory(ids.ToArray());
            if (resp == MessageType.DELETE_CONNECTION_HISTORY)
            {
                var idSet = new HashSet<Guid>(ids);
                AllEntries.RemoveAll(e => idSet.Contains(e.Id));
                ApplyFilterAndSort();
            }
            else
            {
                MessageBox.Show(this, Resources.Messages.OperationFailed, Resources.Messages.TinyWall, MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
        }

        private void ClearAllHistory()
        {
            if (AllEntries.Count == 0)
                return;

            if (!Controller.EnsureUnlockedServer())
                return;

            if (MessageBox.Show(this, "Are you sure you want to clear all connection history?", Resources.Messages.TinyWall, MessageBoxButtons.YesNo, MessageBoxIcon.Exclamation) != DialogResult.Yes)
                return;

            var resp = GlobalInstances.Controller.ClearConnectionHistory();
            if (resp == MessageType.CLEAR_CONNECTION_HISTORY)
            {
                AllEntries.Clear();
                ApplyFilterAndSort();
            }
            else
            {
                MessageBox.Show(this, Resources.Messages.OperationFailed, Resources.Messages.TinyWall, MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
        }

        private void CopyFirstSelected(Func<ConnectionHistoryEntry, string> selector)
        {
            if (list.SelectedIndices.Count != 1)
                return;

            string text = selector(FilteredEntries[list.SelectedIndices[0]]);
            if (string.IsNullOrEmpty(text))
                return;

            try
            {
                var dataObject = new DataObject();
                dataObject.SetData(DataFormats.UnicodeText, false, text);
                Clipboard.SetDataObject(dataObject, true, 20, 100);
            }
            catch { }
        }

        private void OpenFirstSelectedFolder()
        {
            if (list.SelectedIndices.Count != 1)
                return;

            string appPath = FilteredEntries[list.SelectedIndices[0]].AppPath;
            if (string.IsNullOrEmpty(appPath))
                return;

            try
            {
                string? folder = Path.GetDirectoryName(appPath);
                if (!string.IsNullOrEmpty(folder) && Directory.Exists(folder))
                    Utils.StartProcessAndForget(folder, string.Empty, false);
            }
            catch { }
        }
    }
}
