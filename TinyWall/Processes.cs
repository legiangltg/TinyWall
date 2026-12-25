using DarkModeForms;
using pylorak.Utilities;
using pylorak.Windows;
using System;
using System.Collections;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.Linq;
using System.Windows.Forms;

namespace pylorak.TinyWall
{
    internal enum ProcessSelectAction
    {
        Whitelist = 0,
        HardBlock = 1,
        DetailedRule = 2
    }

    internal partial class ProcessesForm : Form
    {
        internal readonly List<ProcessInfo> Selection = new();
        internal ProcessSelectAction SelectedAction { get; private set; } = ProcessSelectAction.Whitelist;
        private readonly AsyncIconScanner IconScanner;
        private readonly Size IconSize = new((int)Math.Round(16 * Utils.DpiScalingFactor), (int)Math.Round(16 * Utils.DpiScalingFactor));
        private readonly DarkModeCS? DarkMode;
        private readonly WmPaintFilter? ListRepaintFilter;
        private readonly CheckBox chkProcessTree;
        private readonly TextBox txtFilter;
        private readonly Button? btnHardBlock;
        private readonly Button? btnDetailedRule;
        private IComparer? SavedListSorter;
        private bool EnableListUpdate;

        private readonly List<(ListViewItem Item, string RawLabel, uint Pid)> AllProcessRows = new();
        private Dictionary<uint, ProcessSnapshotEntry> LastProcMap = new();
        private int trustGeneration;

        internal ProcessesForm(bool multiSelect)
        {
            InitializeComponent();
            Utils.SetRightToLeft(this);
            this.MinimumSize = new Size(560, 310);

            listView.Location = new Point(listView.Left, listView.Top + 30);
            listView.Height -= 30;

            var lblFilter = new Label { Text = Utils.T("Filter:", "Lọc:"), Location = new Point(12, 13), AutoSize = true };
            txtFilter = new TextBox { Location = new Point(54, 10), Size = new Size(250, 23) };
            txtFilter.TextChanged += (_, _) =>
            {
                if (EnableListUpdate)
                    ApplyFilterAndRender();
            };
            var btnClear = new Button
            {
                Text = Utils.T("Clear", "Xóa lọc"),
                Location = new Point(310, 9),
                Size = new Size(64, 24),
                UseVisualStyleBackColor = true
            };
            btnClear.Click += (_, _) => txtFilter.Clear();
            this.Controls.AddRange(new Control[] { lblFilter, txtFilter, btnClear });

            var colPid = new ColumnHeader
            {
                Text = "PID",
                Width = 65,
                Tag = "colPid"
            };
            var colParentPid = new ColumnHeader
            {
                Text = Utils.T("Parent PID", "PID cha"),
                Width = 75,
                Tag = "colParentPid"
            };
            var colSigner = new ColumnHeader
            {
                Text = Utils.T("Signer", "Chữ ký số"),
                Width = 155,
                Tag = "colSigner"
            };
            listView.Columns.Insert(1, colPid);
            listView.Columns.Insert(2, colParentPid);
            listView.Columns.Add(colSigner);

            chkProcessTree = new CheckBox
            {
                Text = Utils.T("Process Tree (Parent -> Child)", "Cây tiến trình (Cha -> Con)"),
                Location = new Point(12, btnOK.Top + 7),
                Anchor = AnchorStyles.Bottom | AnchorStyles.Left,
                AutoSize = true,
                UseVisualStyleBackColor = true
            };
            chkProcessTree.CheckedChanged += (_, _) =>
            {
                if (EnableListUpdate)
                    ApplyFilterAndRender();
            };
            this.Controls.Add(chkProcessTree);

            if (multiSelect)
            {
                this.MinimumSize = new Size(780, 340);

                btnHardBlock = new Button
                {
                    Text = Utils.T("Hard Block", "Chặn cứng"),
                    Size = new Size(116, btnOK.Height),
                    Location = new Point(btnOK.Left - 124, btnOK.Top),
                    Anchor = AnchorStyles.Bottom | AnchorStyles.Right,
                    Enabled = false,
                    Image = GlobalInstances.RemoveBtnIcon,
                    TextImageRelation = TextImageRelation.ImageBeforeText,
                    UseVisualStyleBackColor = true
                };
                btnHardBlock.Click += (_, _) => CompleteWithAction(ProcessSelectAction.HardBlock);

                btnDetailedRule = new Button
                {
                    Text = Utils.T("Custom Rule...", "Quy tắc chi tiết..."),
                    Size = new Size(134, btnOK.Height),
                    Location = new Point(btnOK.Left - 266, btnOK.Top),
                    Anchor = AnchorStyles.Bottom | AnchorStyles.Right,
                    Enabled = false,
                    Image = GlobalInstances.ModifyBtnIcon,
                    TextImageRelation = TextImageRelation.ImageBeforeText,
                    UseVisualStyleBackColor = true
                };
                btnDetailedRule.Click += (_, _) => CompleteWithAction(ProcessSelectAction.DetailedRule);

                this.Controls.Add(btnHardBlock);
                this.Controls.Add(btnDetailedRule);

                var ctxProc = new ContextMenuStrip();
                var mnuCtxWl = new ToolStripMenuItem(Utils.T("Whitelist (Allow)", "Whitelist (Cho phép)"), GlobalInstances.ApplyBtnIcon, (_, _) => CompleteWithAction(ProcessSelectAction.Whitelist));
                var mnuCtxBlock = new ToolStripMenuItem(Utils.T("Hard Block (In & Out)", "Chặn cứng (Vào & Ra)"), GlobalInstances.RemoveBtnIcon, (_, _) => CompleteWithAction(ProcessSelectAction.HardBlock));
                var mnuCtxRule = new ToolStripMenuItem(Utils.T("Detailed Rule (App + IP / Port)...", "Tạo quy tắc chi tiết (App + IP / Port)..."), GlobalInstances.ModifyBtnIcon, (_, _) => CompleteWithAction(ProcessSelectAction.DetailedRule));
                ctxProc.Items.AddRange(new ToolStripItem[]
                {
                    mnuCtxWl, mnuCtxBlock, mnuCtxRule,
                    new ToolStripSeparator(),
                    new ToolStripMenuItem(Utils.T("Refresh (F5)", "Làm mới (F5)"), null, (_, _) => UpdateList())
                });
                ctxProc.Opening += (_, _) =>
                {
                    int cnt = listView.SelectedItems.Count;
                    mnuCtxWl.Enabled = cnt > 0;
                    mnuCtxBlock.Enabled = cnt > 0;
                    mnuCtxRule.Enabled = cnt == 1;
                };
                listView.ContextMenuStrip = ctxProc;
            }

            this.KeyPreview = true;
            this.KeyDown += (_, e) =>
            {
                if (e.KeyData == Keys.F5)
                {
                    UpdateList();
                    e.Handled = true;
                }
            };

            if (Utils.IsDarkModeActive(ActiveConfig.Controller))
            {
                this.DarkMode = new(this, false) { ColorMode = DarkModeCS.DisplayMode.DarkMode };
                this.ListRepaintFilter = new WmPaintFilter(listView);
            }
            this.IconList.ImageSize = IconSize;
            this.listView.MultiSelect = multiSelect;
            this.Icon = Resources.Icons.firewall;
            this.btnOK.Image = GlobalInstances.ApplyBtnIcon;
            this.btnCancel.Image = GlobalInstances.CancelBtnIcon;

            const string TEMP_EXE_ICON_KEY = "generic-executable";
            const string TEMP_STORE_ICON_KEY = "store";
            this.IconList.Images.Add(TEMP_EXE_ICON_KEY, Utils.GetIconContained(".exe", IconSize.Width, IconSize.Height) ?? Resources.Icons.executable);
            this.IconList.Images.Add(TEMP_STORE_ICON_KEY, Resources.Icons.store);
            this.IconList.Images.Add("system", Resources.Icons.windows_small);
            this.IconList.Images.Add("network-drive", Resources.Icons.network_drive_small);
            this.IconScanner = new AsyncIconScanner(
                lvi =>
                {
                    var pi = (lvi.Tag as ProcessInfo)!;
                    return pi.Package.HasValue
                        ? pi.Package.Value.IconPath
                        : pi.Path;
                },
                IconList.Images.IndexOfKey(TEMP_EXE_ICON_KEY),
                IconList.Images.IndexOfKey(TEMP_STORE_ICON_KEY)
            );
        }

        private void btnCancel_Click(object sender, EventArgs e)
        {
            this.DialogResult = System.Windows.Forms.DialogResult.Cancel;
        }

        private void CompleteWithAction(ProcessSelectAction action)
        {
            if (listView.SelectedItems.Count == 0)
                return;

            this.Selection.Clear();
            for (int i = 0; i < listView.SelectedItems.Count; ++i)
                this.Selection.Add((ProcessInfo)listView.SelectedItems[i].Tag);

            SelectedAction = action;
            this.DialogResult = System.Windows.Forms.DialogResult.OK;
        }

        private void btnOK_Click(object sender, EventArgs e)
        {
            CompleteWithAction(ProcessSelectAction.Whitelist);
        }

        private void listView_SelectedIndexChanged(object sender, EventArgs e)
        {
            int cnt = listView.SelectedItems.Count;
            btnOK.Enabled = cnt > 0;
            if (btnHardBlock != null)
                btnHardBlock.Enabled = cnt > 0;
            if (btnDetailedRule != null)
                btnDetailedRule.Enabled = cnt == 1;
        }

        private void listView_DoubleClick(object sender, EventArgs e)
        {
            if (btnOK.Enabled)
            {
                btnOK_Click(btnOK, EventArgs.Empty);
            }
        }

        private void UpdateList()
        {
            int GetCachedIconIndex(ListViewItem li, int fallbackIconIndex)
            {
                var iconKey = IconScanner.PathExtractor(li);
                if (Utils.IsNullOrEmpty(iconKey))
                    return fallbackIconIndex;

                var idx = IconList.Images.IndexOfKey(iconKey);
                return idx >= 0 ? idx : fallbackIconIndex;
            }

            IconScanner.CancelScan();

            AllProcessRows.Clear();
            var procMap = new Dictionary<uint, ProcessSnapshotEntry>();
            try
            {
                foreach (var snap in ProcessManager.CreateToolhelp32SnapshotExtended())
                {
                    if (!procMap.ContainsKey(snap.ProcessId))
                        procMap.Add(snap.ProcessId, snap);
                }
            }
            catch { }
            LastProcMap = procMap;

            var packageList = new UwpPackageList();
            var service_pids = new ServicePidMap();
            var procs = Process.GetProcesses();

            for (int i = 0; i < procs.Length; ++i)
            {
                using var p = procs[i];
                try
                {
                    var pid = unchecked((uint)p.Id);
                    var e = ProcessInfo.Create(pid, packageList, service_pids);
                    if (e.Package.HasValue && !packageList.IsAppContainerApp(e.Package.Value))
                        e.Package = null;

                    if (string.IsNullOrEmpty(e.Path))
                        continue;

                    uint ppid = Utils.GetValidParentPid(pid, procMap);
                    string procLabel = e.Package.HasValue ? e.Package.Value.Name : p.ProcessName;

                    // Add list item: Name, PID, Parent PID, Service, Path, Signer
                    var li = new ListViewItem(procLabel);
                    li.SubItems.Add(pid.ToString());
                    li.SubItems.Add(ppid > 0 ? ppid.ToString() : string.Empty);
                    li.SubItems.Add(string.Join(", ", e.Services.ToArray()));
                    li.SubItems.Add(e.Path);
                    bool hasTrust = BinaryTrustCache.TryGetCached(e.Path, out var trust);
                    li.SubItems.Add(hasTrust ? trust.DisplayLabel : string.Empty);
                    if (hasTrust && !trust.IsTrusted && trust.IsSuspiciousPath)
                    {
                        bool isDark = (DarkMode != null) && DarkMode.IsDarkMode;
                        li.BackColor = isDark ? Color.FromArgb(62, 52, 22) : Color.FromArgb(255, 248, 214);
                    }
                    li.Tag = e;
                    AllProcessRows.Add((li, procLabel, pid));

                    // Add icon
                    if (e.Package.HasValue)
                    {
                        li.ImageIndex = GetCachedIconIndex(li, IconScanner.TemporaryIconIdx[1]);
                    }
                    else if (e.Path == "System")
                    {
                        li.ImageIndex = IconList.Images.IndexOfKey("system");
                    }
                    else if (NetworkPath.IsNetworkPath(e.Path))
                    {
                        li.ImageIndex = IconList.Images.IndexOfKey("network-drive");
                    }
                    else
                    {
                        li.ImageIndex = GetCachedIconIndex(li, IconScanner.TemporaryIconIdx[0]);
                    }
                }
                catch
                {
                }
            }

            ApplyFilterAndRender();

            // Load process icons asynchronously
            IconScanner.Rescan(AllProcessRows.Select(x => x.Item).ToList(), listView, IconList);

            StartBackgroundTrustInspection();
        }

        private void StartBackgroundTrustInspection()
        {
            int gen = System.Threading.Interlocked.Increment(ref trustGeneration);
            var paths = AllProcessRows
                .Select(r => ((ProcessInfo)r.Item.Tag).Path)
                .Where(p => !string.IsNullOrEmpty(p) && !BinaryTrustCache.TryGetCached(p, out _))
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .ToList();

            if (paths.Count == 0)
                return;

            System.Threading.Tasks.Task.Run(() =>
            {
                foreach (string p in paths)
                {
                    if (System.Threading.Volatile.Read(ref trustGeneration) != gen)
                        return;
                    BinaryTrustCache.GetOrInspect(p);
                }

                if (this.IsDisposed || !this.IsHandleCreated || (System.Threading.Volatile.Read(ref trustGeneration) != gen))
                    return;

                try
                {
                    this.BeginInvoke((MethodInvoker)delegate
                    {
                        if (this.IsDisposed || (trustGeneration != gen))
                            return;

                        bool isDark = (DarkMode != null) && DarkMode.IsDarkMode;
                        listView.BeginUpdate();
                        try
                        {
                            foreach (var row in AllProcessRows)
                            {
                                var pi = (ProcessInfo)row.Item.Tag;
                                if ((row.Item.SubItems.Count > 5) && BinaryTrustCache.TryGetCached(pi.Path, out var trust))
                                {
                                    row.Item.SubItems[5].Text = trust.DisplayLabel;
                                    if (!trust.IsTrusted && trust.IsSuspiciousPath)
                                        row.Item.BackColor = isDark ? Color.FromArgb(62, 52, 22) : Color.FromArgb(255, 248, 214);
                                }
                            }
                        }
                        finally
                        {
                            listView.EndUpdate();
                        }
                    });
                }
                catch { }
            });
        }

        private void ApplyFilterAndRender()
        {
            string query = txtFilter.Text.Trim();
            bool hasQuery = query.Length > 0;

            var matchedItems = new List<ListViewItem>();
            var itemByPid = new Dictionary<uint, ListViewItem>();
            var labelByPid = new Dictionary<uint, string>();

            foreach (var row in AllProcessRows)
            {
                row.Item.Text = row.RawLabel;

                bool match = !hasQuery;
                if (hasQuery)
                {
                    for (int i = 0; i < row.Item.SubItems.Count; ++i)
                    {
                        string t = row.Item.SubItems[i].Text;
                        if (!string.IsNullOrEmpty(t) && (t.IndexOf(query, StringComparison.OrdinalIgnoreCase) >= 0))
                        {
                            match = true;
                            break;
                        }
                    }
                }

                if (match)
                {
                    matchedItems.Add(row.Item);
                    if (!itemByPid.ContainsKey(row.Pid))
                    {
                        itemByPid.Add(row.Pid, row.Item);
                        labelByPid[row.Pid] = row.RawLabel;
                    }
                }
            }

            if (chkProcessTree.Checked)
            {
                if (hasQuery)
                {
                    var allByPid = new Dictionary<uint, (ListViewItem Item, string RawLabel)>();
                    foreach (var row in AllProcessRows)
                    {
                        if (!allByPid.ContainsKey(row.Pid))
                            allByPid.Add(row.Pid, (row.Item, row.RawLabel));
                    }

                    foreach (uint pid in new List<uint>(itemByPid.Keys))
                    {
                        uint ppid = Utils.GetValidParentPid(pid, LastProcMap);
                        var visited = new HashSet<uint> { pid };
                        while ((ppid != 0) && visited.Add(ppid))
                        {
                            if (!itemByPid.ContainsKey(ppid) && allByPid.TryGetValue(ppid, out var anc))
                            {
                                itemByPid.Add(ppid, anc.Item);
                                labelByPid[ppid] = anc.RawLabel;
                                matchedItems.Add(anc.Item);
                            }
                            ppid = Utils.GetValidParentPid(ppid, LastProcMap);
                        }
                    }
                }

                matchedItems = BuildProcessTreeItems(matchedItems, itemByPid, labelByPid, LastProcMap);
                listView.Sorting = SortOrder.None;
                listView.ListViewItemSorter = null;
            }
            else if (listView.ListViewItemSorter == null)
            {
                listView.ListViewItemSorter = SavedListSorter ?? new ListViewItemComparer(0);
            }

            listView.BeginUpdate();
            listView.Items.Clear();
            listView.Items.AddRange(matchedItems.ToArray());
            listView.EndUpdate();
        }

        private static List<ListViewItem> BuildProcessTreeItems(
            List<ListViewItem> flatItems,
            Dictionary<uint, ListViewItem> itemByPid,
            Dictionary<uint, string> labelByPid,
            Dictionary<uint, ProcessSnapshotEntry> procMap)
        {
            var parentOfPid = new Dictionary<uint, uint>();
            var childrenByParent = new Dictionary<uint, List<uint>>();

            foreach (uint pid in itemByPid.Keys)
            {
                uint ppid = Utils.GetValidParentPid(pid, procMap);
                var visited = new HashSet<uint> { pid };
                while ((ppid != 0) && !itemByPid.ContainsKey(ppid))
                {
                    if (!visited.Add(ppid))
                    {
                        ppid = 0;
                        break;
                    }
                    ppid = Utils.GetValidParentPid(ppid, procMap);
                }

                parentOfPid[pid] = ppid;
                if (!childrenByParent.TryGetValue(ppid, out var children))
                {
                    children = new List<uint>();
                    childrenByParent.Add(ppid, children);
                }
                children.Add(pid);
            }

            int ComparePids(uint a, uint b)
            {
                string la = labelByPid.TryGetValue(a, out var sa) ? sa : string.Empty;
                string lb = labelByPid.TryGetValue(b, out var sb) ? sb : string.Empty;
                int cmp = string.Compare(la, lb, StringComparison.OrdinalIgnoreCase);
                return (cmp != 0) ? cmp : a.CompareTo(b);
            }

            foreach (var kids in childrenByParent.Values)
                kids.Sort(ComparePids);

            var result = new List<ListViewItem>(flatItems.Count);
            var visitedEmit = new HashSet<uint>();

            void Visit(uint pid, string indent, bool isLast, bool isRoot)
            {
                if (!visitedEmit.Add(pid))
                    return;

                string branchPrefix = isRoot ? string.Empty : (indent + (isLast ? "└─ " : "├─ "));
                string childIndent = isRoot ? string.Empty : (indent + (isLast ? "   " : "│  "));

                var li = itemByPid[pid];
                li.Text = branchPrefix + li.Text;
                result.Add(li);

                if (childrenByParent.TryGetValue(pid, out var kids))
                {
                    for (int i = 0; i < kids.Count; ++i)
                        Visit(kids[i], childIndent, i == (kids.Count - 1), false);
                }
            }

            if (childrenByParent.TryGetValue(0, out var roots))
            {
                for (int i = 0; i < roots.Count; ++i)
                    Visit(roots[i], string.Empty, i == (roots.Count - 1), true);
            }

            foreach (var li in flatItems)
            {
                var pi = (ProcessInfo)li.Tag;
                if (!visitedEmit.Contains(pi.Pid))
                    result.Add(li);
            }

            return result;
        }

        private void ProcessesForm_Load(object sender, EventArgs ev)
        {
            Utils.SetDoubleBuffering(listView, true);
            SavedListSorter = new ListViewItemComparer(0);
            listView.ListViewItemSorter = SavedListSorter;

            this.Icon = Resources.Icons.firewall;
            if (ActiveConfig.Controller.ProcessesFormWindowSize.Width != 0)
                this.Size = ActiveConfig.Controller.ProcessesFormWindowSize;
            else
                this.ClientSize = new Size(760, 420);
            if (ActiveConfig.Controller.ProcessesFormWindowLoc.X != 0)
            {
                this.Location = ActiveConfig.Controller.ProcessesFormWindowLoc;
                Utils.FixupFormPosition(this);
            }
            this.WindowState = ActiveConfig.Controller.ProcessesFormWindowState;

            foreach (ColumnHeader col in listView.Columns)
            {
                if (ActiveConfig.Controller.ProcessesFormColumnWidths.TryGetValue((string)col.Tag, out int width))
                    col.Width = width;
            }

            chkProcessTree.Checked = ActiveConfig.Controller.ProcessesFormProcessTree;
            EnableListUpdate = true;
            UpdateList();
        }

        private void listView_ColumnClick(object sender, ColumnClickEventArgs e)
        {
            if (chkProcessTree.Checked)
                return;

            var oldSorter = listView.ListViewItemSorter as ListViewItemComparer;
            var newSorter = new ListViewItemComparer(e.Column);
            if ((oldSorter != null) && (oldSorter.Column == newSorter.Column))
                newSorter.Ascending = !oldSorter.Ascending;

            SavedListSorter = newSorter;
            listView.ListViewItemSorter = newSorter;
        }

        private void ProcessesForm_FormClosing(object sender, FormClosingEventArgs e)
        {
            ActiveConfig.Controller.ProcessesFormProcessTree = chkProcessTree.Checked;
            ActiveConfig.Controller.ProcessesFormWindowState = this.WindowState;
            if (this.WindowState == FormWindowState.Normal)
            {
                ActiveConfig.Controller.ProcessesFormWindowSize = this.Size;
                ActiveConfig.Controller.ProcessesFormWindowLoc = this.Location;
            }
            else
            {
                ActiveConfig.Controller.ProcessesFormWindowSize = this.RestoreBounds.Size;
                ActiveConfig.Controller.ProcessesFormWindowLoc = this.RestoreBounds.Location;
            }

            ActiveConfig.Controller.ProcessesFormColumnWidths.Clear();
            foreach (ColumnHeader col in listView.Columns)
                ActiveConfig.Controller.ProcessesFormColumnWidths.Add((string)col.Tag, col.Width);

            ActiveConfig.Controller.Save();
            IconScanner.Dispose();
        }
    }
}
