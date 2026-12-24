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
    internal partial class ProcessesForm : Form
    {
        internal readonly List<ProcessInfo> Selection = new();
        private readonly AsyncIconScanner IconScanner;
        private readonly Size IconSize = new((int)Math.Round(16 * Utils.DpiScalingFactor), (int)Math.Round(16 * Utils.DpiScalingFactor));
        private readonly DarkModeCS? DarkMode;
        private readonly WmPaintFilter? ListRepaintFilter;
        private readonly CheckBox chkProcessTree;
        private IComparer? SavedListSorter;
        private bool EnableListUpdate;

        internal ProcessesForm(bool multiSelect)
        {
            InitializeComponent();
            Utils.SetRightToLeft(this);
            this.MinimumSize = new Size(560, 280);

            var colPid = new ColumnHeader
            {
                Text = "PID",
                Width = 65,
                Tag = "colPid"
            };
            var colParentPid = new ColumnHeader
            {
                Text = "Parent PID",
                Width = 75,
                Tag = "colParentPid"
            };
            listView.Columns.Insert(1, colPid);
            listView.Columns.Insert(2, colParentPid);

            chkProcessTree = new CheckBox
            {
                Text = "Process Tree (Parent -> Child)",
                Location = new Point(12, btnOK.Top + 7),
                Anchor = AnchorStyles.Bottom | AnchorStyles.Left,
                AutoSize = true,
                UseVisualStyleBackColor = true
            };
            chkProcessTree.CheckedChanged += (_, _) =>
            {
                if (EnableListUpdate)
                    UpdateList();
            };
            this.Controls.Add(chkProcessTree);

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

        private void btnOK_Click(object sender, EventArgs e)
        {
            for (int i = 0; i < listView.SelectedItems.Count; ++i)
            {
                this.Selection.Add((ProcessInfo)listView.SelectedItems[i].Tag);
            }
            this.DialogResult = System.Windows.Forms.DialogResult.OK;
        }

        private void listView_SelectedIndexChanged(object sender, EventArgs e)
        {
            btnOK.Enabled = listView.SelectedItems.Count > 0;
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

            var itemColl = new List<ListViewItem>();
            var itemByPid = new Dictionary<uint, ListViewItem>();
            var labelByPid = new Dictionary<uint, string>();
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

                    // Add list item: Name, PID, Parent PID, Service, Path
                    var li = new ListViewItem(procLabel);
                    li.SubItems.Add(pid.ToString());
                    li.SubItems.Add(ppid > 0 ? ppid.ToString() : string.Empty);
                    li.SubItems.Add(string.Join(", ", e.Services.ToArray()));
                    li.SubItems.Add(e.Path);
                    li.Tag = e;
                    itemColl.Add(li);
                    if (!itemByPid.ContainsKey(pid))
                    {
                        itemByPid.Add(pid, li);
                        labelByPid[pid] = procLabel;
                    }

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

            if (chkProcessTree.Checked)
            {
                itemColl = BuildProcessTreeItems(itemColl, itemByPid, labelByPid, procMap);
                listView.Sorting = SortOrder.None;
                listView.ListViewItemSorter = null;
            }
            else if (listView.ListViewItemSorter == null)
            {
                listView.ListViewItemSorter = SavedListSorter ?? new ListViewItemComparer(0);
            }

            listView.BeginUpdate();
            listView.Items.Clear();
            listView.Items.AddRange(itemColl.ToArray());
            listView.EndUpdate();

            // Load process icons asynchronously
            IconScanner.Rescan(itemColl, listView, IconList);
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
