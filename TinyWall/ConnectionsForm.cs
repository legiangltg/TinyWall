using DarkModeForms;
using pylorak.Utilities;
using pylorak.Windows;
using pylorak.Windows.NetStat;
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.Globalization;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.Windows.Forms;

namespace pylorak.TinyWall
{
    internal partial class ConnectionsForm : Form
    {
        private readonly TinyWallController Controller;
        private readonly AsyncIconScanner IconScanner;
        private readonly Size IconSize = new((int)Math.Round(16 * Utils.DpiScalingFactor), (int)Math.Round(16 * Utils.DpiScalingFactor));
        private readonly DarkModeCS? DarkMode;
        private readonly WmPaintFilter? ListRepaintFilter;
        private bool EnableListUpdate = false;

        internal ConnectionsForm(TinyWallController ctrl)
        {
            InitializeComponent();
            Utils.SetRightToLeft(this);
            if (Utils.IsDarkModeActive(ActiveConfig.Controller))
            {
                this.DarkMode = new(this, false) { ColorMode = DarkModeCS.DisplayMode.DarkMode };
                this.ListRepaintFilter = new WmPaintFilter(list);
            }
            this.IconList.ImageSize = IconSize;
            this.Icon = Resources.Icons.firewall;
            this.Controller = ctrl;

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

            this.MinimumSize = new Size(1060, 340);

            var mnuSchedule = new ToolStripMenuItem("Schedule Block / Unblock...", Resources.Icons.firewall.ToBitmap());
            mnuSchedule.Click += mnuSchedule_Click;
            int unblockIdx = contextMenuStrip1.Items.IndexOf(mnuUnblock);
            contextMenuStrip1.Items.Insert((unblockIdx >= 0) ? (unblockIdx + 1) : 1, mnuSchedule);

            var mnuConfigureLanIp = new ToolStripMenuItem("Configure LAN IP In/Out...", Resources.Icons.network_drive_small);
            mnuConfigureLanIp.Click += mnuConfigureLanIp_Click;
            contextMenuStrip1.Items.Insert((unblockIdx >= 0) ? (unblockIdx + 2) : 2, mnuConfigureLanIp);

            contextMenuStrip1.Opening += (_, _) =>
            {
                bool singleSel = (list.SelectedIndices.Count == 1);
                bool canSchedule = singleSel && !string.IsNullOrEmpty(((ProcessInfo)list.SelectedItems[0].Tag).Path);
                mnuSchedule.Enabled = canSchedule;

                bool canLanIp = false;
                if (singleSel)
                {
                    string remoteAddr = list.SelectedItems[0].SubItems[6].Text;
                    if (IPAddress.TryParse(remoteAddr, out IPAddress? ip)
                        && !ip.Equals(IPAddress.Any)
                        && !ip.Equals(IPAddress.IPv6Any)
                        && !IPAddress.IsLoopback(ip))
                    {
                        canLanIp = true;
                    }
                }
                mnuConfigureLanIp.Enabled = canLanIp;
            };

            var btnLanManager = new Button
            {
                Text = "LAN Manager...",
                Size = new Size(102, btnRefresh.Height),
                Location = new Point(btnRefresh.Left - 308, btnRefresh.Top),
                Anchor = AnchorStyles.Bottom | AnchorStyles.Right,
                UseVisualStyleBackColor = true
            };
            btnLanManager.Click += (_, _) => Controller.ShowLanManager();

            var btnSchedules = new Button
            {
                Text = "Schedules...",
                Size = new Size(95, btnRefresh.Height),
                Location = new Point(btnRefresh.Left - 200, btnRefresh.Top),
                Anchor = AnchorStyles.Bottom | AnchorStyles.Right,
                UseVisualStyleBackColor = true
            };
            btnSchedules.Click += (_, _) =>
            {
                using var sf = new SchedulesForm(Controller);
                sf.ShowDialog(this);
            };

            var btnHistory = new Button
            {
                Text = "History...",
                Size = new Size(93, btnRefresh.Height),
                Location = new Point(btnRefresh.Left - 99, btnRefresh.Top),
                Anchor = AnchorStyles.Bottom | AnchorStyles.Right,
                UseVisualStyleBackColor = true
            };
            btnHistory.Click += (_, _) => Controller.ShowConnectionHistory();

            this.Controls.Add(btnLanManager);
            this.Controls.Add(btnSchedules);
            this.Controls.Add(btnHistory);
        }

        private void btnClose_Click(object sender, EventArgs e)
        {
            this.Close();
        }

        private readonly struct CachedProcessMeta
        {
            public readonly string Path;
            public readonly string CommandLine;
            public readonly string UserName;

            public CachedProcessMeta(string path, string commandLine, string userName)
            {
                Path = path;
                CommandLine = commandLine;
                UserName = userName;
            }
        }

        private static CachedProcessMeta GetProcessMetaCached(Dictionary<uint, CachedProcessMeta> cache, uint pid)
        {
            if (cache.TryGetValue(pid, out var meta))
                return meta;

            string path = Utils.GetPathOfProcessUseTwService(pid, GlobalInstances.Controller);
            Utils.GetDetailsOfProcessUseTwService(pid, GlobalInstances.Controller, out string commandLine, out string userName);
            meta = new CachedProcessMeta(path, commandLine, userName);
            cache.Add(pid, meta);
            return meta;
        }

        private static ProcessInfo CreateProcessInfoCached(Dictionary<uint, CachedProcessMeta> cache, uint pid, UwpPackageList packageList, ServicePidMap servicePids)
        {
            var meta = GetProcessMetaCached(cache, pid);
            return ProcessInfo.Create(pid, meta.Path, packageList, servicePids, meta.CommandLine, meta.UserName);
        }

        private bool ShouldDisplayNetwork(RemoteNetworkKind kind, bool isListenEntry)
        {
            if (isListenEntry)
                return true;

            return kind switch
            {
                RemoteNetworkKind.Internet => chkShowInternet.Checked,
                RemoteNetworkKind.Local or RemoteNetworkKind.Loopback => chkShowLocal.Checked,
                _ => chkShowInternet.Checked || chkShowLocal.Checked,
            };
        }

        private void UpdateList()
        {
            if (!EnableListUpdate)
            {
                return;
            }

            IconScanner.CancelScan();
            var fwLogRequest = GlobalInstances.Controller.BeginReadFwLog();

            var packageList = new UwpPackageList();
            var itemColl = new List<ListViewItem>();
            var procCache = new Dictionary<uint, CachedProcessMeta>();
            var servicePids = new ServicePidMap();
            var localSubnets = NetworkClassifier.GetLocalSubnets();

            // Retrieve IP tables while waiting for log entries

            DateTime now = DateTime.Now;
            TcpTable tcpTable = NetStat.GetExtendedTcp4Table(false);
            foreach (TcpRow tcpRow in tcpTable)
            {
                bool isListen = tcpRow.State == TcpState.Listen;
                if ((chkShowListen.Checked && isListen)
                  || (chkShowActive.Checked && !isListen))
                {
                    var netKind = NetworkClassifier.ClassifyRemoteAddress(tcpRow.RemoteEndPoint.Address, localSubnets);
                    if (ShouldDisplayNetwork(netKind, isListen))
                    {
                        var pi = CreateProcessInfoCached(procCache, tcpRow.ProcessId, packageList, servicePids);
                        ConstructListItem(itemColl, pi, "TCP", tcpRow.LocalEndPoint, tcpRow.RemoteEndPoint, netKind, tcpRow.State.ToString(), now, RuleDirection.Invalid, packageList);
                    }
                }
            }
            tcpTable = NetStat.GetExtendedTcp6Table(false);
            foreach (TcpRow tcpRow in tcpTable)
            {
                bool isListen = tcpRow.State == TcpState.Listen;
                if ((chkShowListen.Checked && isListen)
                 || (chkShowActive.Checked && !isListen))
                {
                    var netKind = NetworkClassifier.ClassifyRemoteAddress(tcpRow.RemoteEndPoint.Address, localSubnets);
                    if (ShouldDisplayNetwork(netKind, isListen))
                    {
                        var pi = CreateProcessInfoCached(procCache, tcpRow.ProcessId, packageList, servicePids);
                        ConstructListItem(itemColl, pi, "TCP", tcpRow.LocalEndPoint, tcpRow.RemoteEndPoint, netKind, tcpRow.State.ToString(), now, RuleDirection.Invalid, packageList);
                    }
                }
            }

            if (chkShowListen.Checked)
            {
                var dummyEP = new IPEndPoint(0, 0);
                var udpTable = NetStat.GetExtendedUdp4Table(false);
                foreach (UdpRow udpRow in udpTable)
                {
                    var pi = CreateProcessInfoCached(procCache, udpRow.ProcessId, packageList, servicePids);
                    ConstructListItem(itemColl, pi, "UDP", udpRow.LocalEndPoint, dummyEP, RemoteNetworkKind.None, "Listen", now, RuleDirection.Invalid, packageList);
                }
                udpTable = NetStat.GetExtendedUdp6Table(false);
                foreach (UdpRow udpRow in udpTable)
                {
                    var pi = CreateProcessInfoCached(procCache, udpRow.ProcessId, packageList, servicePids);
                    ConstructListItem(itemColl, pi, "UDP", udpRow.LocalEndPoint, dummyEP, RemoteNetworkKind.None, "Listen", now, RuleDirection.Invalid, packageList);
                }
            }

            // Finished reading tables, continues with log processing
            var fwLog = pylorak.TinyWall.Controller.EndReadFwLog(fwLogRequest.Response);

            // Show log entries if requested by user
            if (chkShowBlocked.Checked)
            {
                // Preconstruct a constant value we might use many times. We force an IPv6-address simply because
                // we like its string representation (::) more than the IPv4 equivalent (0.0.0.0).
                var unspecifiedEndpoint = new IPEndPoint(new IPAddress(new byte[16]), 0);

                // Try to resolve PIDs heuristically
                var ProcessPathInfoMap = new Dictionary<string, List<ProcessSnapshotEntry>>();
                foreach (var p in ProcessManager.CreateToolhelp32SnapshotExtended())
                {
                    if (string.IsNullOrEmpty(p.ImagePath))
                        continue;

                    var key = p.ImagePath.ToLowerInvariant();
                    if (!ProcessPathInfoMap.ContainsKey(key))
                        ProcessPathInfoMap.Add(key, new List<ProcessSnapshotEntry>());
                    ProcessPathInfoMap[key].Add(p);
                }

                foreach (var e in fwLog)
                {
                    if (e.AppPath is null) continue;

                    var key = e.AppPath.ToLowerInvariant();
                    if (!ProcessPathInfoMap.ContainsKey(key))
                        continue;

                    var p = ProcessPathInfoMap[key];
                    if ((p.Count == 1) && (p[0].CreationTime < e.Timestamp.ToFileTime()))
                        e.ProcessId = p[0].ProcessId;
                }

                var filteredLog = new List<FirewallLogEntry>();
                TimeSpan refSpan = TimeSpan.FromSeconds((double)numBlockedSeconds.Value);
                for (int i = 0; i < fwLog.Length; ++i)
                {
                    FirewallLogEntry newEntry = fwLog[i];

                    // Ignore log entries older than refSpan
                    TimeSpan span = now - newEntry.Timestamp;
                    if (span > refSpan)
                        continue;

                    // This is a list of blocked applications, so only list each application once
                    // with its most recent block for the same filter group.
                    // Input list is presumed to be sorted in ascending order by timestamp.
                    if (newEntry.Event == FirewallLogEvent.ClassifyDrop)
                    {
                        bool matchFound = false;
                        for (int j = 0; j < filteredLog.Count; ++j)
                        {
                            FirewallLogEntry oldEntry = filteredLog[j];
                            if (oldEntry.Equals(newEntry, false))
                            {
                                matchFound = true;
                                oldEntry.Timestamp = newEntry.Timestamp;
                                break;
                            }
                        }

                        if (!matchFound)
                            filteredLog.Add(newEntry);
                    }
                }

                for (int i = 0; i < filteredLog.Count; ++i)
                {
                    FirewallLogEntry entry = filteredLog[i];

                    // Correct path capitalization
                    // TODO: Do this in the service, and minimize overhead. Right now if GetExactPath() fails,
                    // for example due to missing file system privileges, capitalization will not be corrected.
                    // The service has much more privileges, so doing this in the service would allow more paths
                    // to be corrected.
                    entry.AppPath = Utils.GetExactPath(entry.AppPath);

                    var blockedReasonText = entry.FilterGroup switch
                    {
                        FilterGroup.DefaultAction => Resources.Messages.FilterGroupDefaultAction,
                        FilterGroup.PortScan => Resources.Messages.FilterGroupPortScan,
                        FilterGroup.RawSocket => Resources.Messages.FilterGroupRawSocket,
                        FilterGroup.Blocklist => Resources.Messages.FilterGroupBlocklist,
                        FilterGroup.User => Resources.Messages.FilterGroupUser,
                        FilterGroup.ExternalApp => Resources.Messages.FilterGroupExternalApp,
                        _ => "???"
                    };
                    var blockedStateText = string.Format(Resources.Messages.ConnectionsBlockedEntryTemplate, blockedReasonText);
                    var localEndPoint = entry.LocalIp is null ? unspecifiedEndpoint : new IPEndPoint(new IPAddress(entry.LocalIp), entry.LocalPort);
                    var remoteEndPoint = entry.RemoteIp is null ? unspecifiedEndpoint : new IPEndPoint(new IPAddress(entry.RemoteIp), entry.RemotePort);
                    var netKind = NetworkClassifier.ClassifyRemoteAddress(remoteEndPoint.Address, localSubnets);
                    if (!ShouldDisplayNetwork(netKind, false))
                        continue;

                    string blockedCommandLine = string.Empty;
                    string blockedUserName = string.Empty;
                    if (entry.ProcessId != 0)
                    {
                        var meta = GetProcessMetaCached(procCache, entry.ProcessId);
                        blockedCommandLine = meta.CommandLine;
                        blockedUserName = meta.UserName;
                    }

                    var pi = ProcessInfo.Create(entry.ProcessId, entry.AppPath ?? string.Empty, entry.PackageId, packageList, servicePids, blockedCommandLine, blockedUserName);
                    ConstructListItem(itemColl, pi, entry.Protocol.ToString(), localEndPoint, remoteEndPoint, netKind, blockedStateText, entry.Timestamp, entry.Direction, packageList);
                }
            }

            // Add items to list
            list.BeginUpdate();
            list.Items.Clear();
            list.Items.AddRange(itemColl.ToArray());
            list.EndUpdate();

            // Load process icons asynchronously
            IconScanner.Rescan(itemColl, list, IconList);
        }

        private void ConstructListItem(List<ListViewItem> itemColl, ProcessInfo e, string protocol, IPEndPoint localEP, IPEndPoint remoteEP, RemoteNetworkKind netKind, string state, DateTime ts, RuleDirection dir, UwpPackageList uwpList)
        {
            int GetCachedIconIndex(ListViewItem li, int fallbackIconIndex)
            {
                var iconKey = IconScanner.PathExtractor(li);
                if (Utils.IsNullOrEmpty(iconKey))
                    return fallbackIconIndex;

                var idx = IconList.Images.IndexOfKey(iconKey);
                return idx >= 0 ? idx : fallbackIconIndex;
            }

            try
            {
                // If the process isn't running in an appContainer, we don't want to treat it as UWP package
                if (e.Package.HasValue && !uwpList.IsAppContainerApp(e.Package.Value))
                    e.Package = null;

                // Construct list item
                string name = e.Package.HasValue ? e.Package.Value.Name : System.IO.Path.GetFileName(e.Path);
                string title = (e.Pid != 0) ? $"{name} ({e.Pid})" : $"{name}";
                ListViewItem li = new(title) { Tag = e, ToolTipText = e.Path };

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

                if (e.Pid == 0)
                    li.SubItems.Add(string.Empty);
                else
                    li.SubItems.Add(string.Join(", ", e.Services.ToArray()));
                li.SubItems.Add(protocol);
                li.SubItems.Add(localEP.Port.ToString(CultureInfo.InvariantCulture).PadLeft(5));
                li.SubItems.Add(localEP.Address.ToString());
                li.SubItems.Add(remoteEP.Port.ToString(CultureInfo.InvariantCulture).PadLeft(5));
                li.SubItems.Add(remoteEP.Address.ToString());
                li.SubItems.Add(NetworkClassifier.FormatNetworkKind(netKind));
                switch (dir)
                {
                    case RuleDirection.In:
                        li.SubItems.Add(Resources.Messages.TrafficIn);
                        break;
                    case RuleDirection.Out:
                        li.SubItems.Add(Resources.Messages.TrafficOut);
                        break;
                    default:
                        li.SubItems.Add(string.Empty);
                        break;
                }
                li.SubItems.Add(state);
                li.SubItems.Add(ts.ToString("yyyy/MM/dd HH:mm:ss"));
                li.SubItems.Add(e.UserName);
                li.SubItems.Add(e.CommandLine);
                itemColl.Add(li);
            }
            catch
            {
                // Most probably process ID has become invalid,
                // but we also catch other errors too.
                // Simply do not add item to the list.
                return;
            }
        }

        private void list_ColumnClick(object sender, ColumnClickEventArgs e)
        {
            var oldSorter = (ListViewItemComparer)list.ListViewItemSorter;
            var newSorter = new ListViewItemComparer(e.Column);
            if ((oldSorter != null) && (oldSorter.Column == newSorter.Column))
                newSorter.Ascending = !oldSorter.Ascending;

            list.ListViewItemSorter = newSorter;
        }

        private void btnRefresh_Click(object sender, EventArgs e)
        {
            UpdateList();
        }

        private void chkShowListen_CheckedChanged(object sender, EventArgs e)
        {
            UpdateList();
        }

        private void chkShowBlocked_CheckedChanged(object sender, EventArgs e)
        {
            UpdateList();
        }

        private void numBlockedSeconds_ValueChanged(object sender, EventArgs e)
        {
            if (EnableListUpdate && chkShowBlocked.Checked)
                UpdateList();
        }

        private void chkShowActive_CheckedChanged(object sender, EventArgs e)
        {
            UpdateList();
        }

        private void chkShowInternet_CheckedChanged(object sender, EventArgs e)
        {
            UpdateList();
        }

        private void chkShowLocal_CheckedChanged(object sender, EventArgs e)
        {
            UpdateList();
        }

        private void ConnectionsForm_FormClosing(object sender, FormClosingEventArgs e)
        {
            ActiveConfig.Controller.ConnFormWindowState = this.WindowState;
            if (this.WindowState == FormWindowState.Normal)
            {
                ActiveConfig.Controller.ConnFormWindowSize = this.Size;
                ActiveConfig.Controller.ConnFormWindowLoc = this.Location;
            }
            else
            {
                ActiveConfig.Controller.ConnFormWindowSize = this.RestoreBounds.Size;
                ActiveConfig.Controller.ConnFormWindowLoc = this.RestoreBounds.Location;
            }

            ActiveConfig.Controller.ConnFormShowConnections = this.chkShowActive.Checked;
            ActiveConfig.Controller.ConnFormShowOpenPorts = this.chkShowListen.Checked;
            ActiveConfig.Controller.ConnFormShowBlocked = this.chkShowBlocked.Checked;
            ActiveConfig.Controller.ConnFormBlockedSeconds = (int)this.numBlockedSeconds.Value;
            ActiveConfig.Controller.ConnFormShowInternet = this.chkShowInternet.Checked;
            ActiveConfig.Controller.ConnFormShowLocal = this.chkShowLocal.Checked;

            ActiveConfig.Controller.ConnFormColumnWidths.Clear();
            foreach (ColumnHeader col in list.Columns)
                ActiveConfig.Controller.ConnFormColumnWidths.Add((string)col.Tag, col.Width);

            ActiveConfig.Controller.Save();
            IconScanner.Dispose();
        }

        private void ConnectionsForm_Load(object sender, EventArgs e)
        {
            Utils.SetDoubleBuffering(list, true);
            list.ListViewItemSorter = new ListViewItemComparer(10, null, false);

            if (ActiveConfig.Controller.ConnFormWindowSize.Width != 0)
                this.Size = ActiveConfig.Controller.ConnFormWindowSize;
            if (ActiveConfig.Controller.ConnFormWindowLoc.X != 0)
            {
                this.Location = ActiveConfig.Controller.ConnFormWindowLoc;
                Utils.FixupFormPosition(this);
            }
            this.WindowState = ActiveConfig.Controller.ConnFormWindowState;
            this.chkShowActive.Checked = ActiveConfig.Controller.ConnFormShowConnections;
            this.chkShowListen.Checked = ActiveConfig.Controller.ConnFormShowOpenPorts;
            this.chkShowBlocked.Checked = ActiveConfig.Controller.ConnFormShowBlocked;
            int blockedSec = ActiveConfig.Controller.ConnFormBlockedSeconds;
            if (blockedSec < (int)this.numBlockedSeconds.Minimum || blockedSec > (int)this.numBlockedSeconds.Maximum)
                blockedSec = 300;
            this.numBlockedSeconds.Value = blockedSec;
            this.chkShowInternet.Checked = ActiveConfig.Controller.ConnFormShowInternet;
            this.chkShowLocal.Checked = ActiveConfig.Controller.ConnFormShowLocal;

            foreach (ColumnHeader col in list.Columns)
            {
                if (ActiveConfig.Controller.ConnFormColumnWidths.TryGetValue((string)col.Tag, out int width))
                    col.Width = width;
            }

            EnableListUpdate = true;
            UpdateList();
        }

        private void contextMenuStrip1_Opening(object sender, System.ComponentModel.CancelEventArgs e)
        {
            if (list.SelectedIndices.Count < 1)
                e.Cancel = true;

            // Don't allow Kill if we don't have a PID
            bool hasPid = true;
            foreach (ListViewItem li in list.SelectedItems)
            {
                hasPid &= ((ProcessInfo)li.Tag).Pid != 0;
            }
            mnuCloseProcess.Enabled = hasPid;
        }

        private void mnuCloseProcess_Click(object sender, EventArgs e)
        {
            var closedHistory = new List<ConnectionHistoryEntry>();

            foreach (ListViewItem li in list.SelectedItems)
            {
                var pi = (ProcessInfo)li.Tag;

                try
                {
                    using Process proc = Process.GetProcessById(unchecked((int)pi.Pid));
                    try
                    {
                        if (!proc.CloseMainWindow())
                            proc.Kill();

                        if (!proc.WaitForExit(5000))
                            throw new ApplicationException();
                        else
                        {
                            int.TryParse(li.SubItems[3].Text.Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out int lPort);
                            int.TryParse(li.SubItems[5].Text.Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out int rPort);
                            closedHistory.Add(new ConnectionHistoryEntry
                            {
                                Timestamp = DateTime.Now,
                                Event = ConnectionHistoryEvent.Closed,
                                ProcessId = pi.Pid,
                                ProcessName = pi.Package.HasValue ? pi.Package.Value.Name : System.IO.Path.GetFileName(pi.Path),
                                AppPath = pi.Path,
                                Services = li.SubItems[1].Text,
                                Protocol = li.SubItems[2].Text,
                                LocalPort = lPort,
                                LocalAddress = li.SubItems[4].Text,
                                RemotePort = rPort,
                                RemoteAddress = li.SubItems[6].Text,
                                Network = li.SubItems[7].Text,
                                Direction = li.SubItems[8].Text,
                                Reason = "Killed by user",
                                UserName = pi.UserName,
                                CommandLine = pi.CommandLine
                            });
                            UpdateList();
                        }
                    }
                    catch (InvalidOperationException)
                    {
                        // The process has already exited. Fine, that's just what we want :)
                    }
                    catch
                    {
                        MessageBox.Show(this, string.Format(CultureInfo.CurrentCulture, Resources.Messages.CouldNotCloseProcess, proc.ProcessName, pi.Pid), Resources.Messages.TinyWall, MessageBoxButtons.OK, MessageBoxIcon.Exclamation);
                    }
                }
                catch
                {
                    // The app has probably already quit. Leave it at that.
                }
            }

            if (closedHistory.Count > 0)
            {
                try { GlobalInstances.Controller.AddConnectionHistory(closedHistory.ToArray()); }
                catch { }
            }
        }

        private void mnuConfigureLanIp_Click(object? sender, EventArgs e)
        {
            if (list.SelectedItems.Count != 1)
                return;

            if (!Controller.EnsureUnlockedServer())
                return;

            string remoteAddr = list.SelectedItems[0].SubItems[6].Text.Trim();
            if (!LanIpRule.TryNormalizeAddress(remoteAddr, out string normalizedAddr))
                return;

            var existing = ActiveConfig.Service.ActiveProfile.LanRules
                .Find(r => string.Equals(r.Address, normalizedAddr, StringComparison.OrdinalIgnoreCase));

            var template = existing ?? new LanIpRule(normalizedAddr)
            {
                InboundAction = LanRuleAction.Default,
                OutboundAction = LanRuleAction.Allow
            };

            using var dlg = new LanRuleForm(template);
            if (dlg.ShowDialog(this) == DialogResult.OK)
            {
                var confCopy = Utils.DeepClone(ActiveConfig.Service);
                int idx = confCopy.ActiveProfile.LanRules.FindIndex(r => r.Id == dlg.Rule.Id);
                if (idx >= 0)
                    confCopy.ActiveProfile.LanRules[idx] = dlg.Rule;
                else
                    confCopy.ActiveProfile.LanRules.Add(dlg.Rule);
                Controller.ApplyFirewallSettings(confCopy);
            }
        }

        private void mnuSchedule_Click(object? sender, EventArgs e)
        {
            if (list.SelectedItems.Count != 1)
                return;

            if (!Controller.EnsureUnlockedServer())
                return;

            var pi = (ProcessInfo)list.SelectedItems[0].Tag;
            if (string.IsNullOrEmpty(pi.Path))
                return;

            ExceptionSubject subj;
            if (pi.Package.HasValue)
                subj = new AppContainerSubject(pi.Package.Value);
            else if (pi.Services.Count > 0)
                subj = new ServiceSubject(pi.Path, pi.Services.First());
            else
                subj = new ExecutableSubject(pi.Path);

            using var dlg = new ScheduleRuleForm(new ScheduledRule(subj), false);
            if (dlg.ShowDialog(this) == DialogResult.OK)
            {
                var confCopy = Utils.DeepClone(ActiveConfig.Service);
                confCopy.ActiveProfile.ScheduledRules.Add(dlg.Rule);
                Controller.ApplyFirewallSettings(confCopy);
            }
        }

        private void mnuUnblock_Click(object sender, EventArgs e)
        {
            if (!Controller.EnsureUnlockedServer())
                return;

            var selection = new List<ProcessInfo>();
            foreach (ListViewItem li in list.SelectedItems)
            {
                selection.Add((ProcessInfo)li.Tag);
            }
            Controller.WhitelistProcesses(selection);
        }

        private void mnuCopyRemoteAddress_Click(object sender, EventArgs e)
        {
            ListViewItem li = list.SelectedItems[0];
            string clipboardData = li.SubItems[6].Text;

            var dataObject = new DataObject();
            dataObject.SetData(DataFormats.UnicodeText, false, clipboardData);
            try
            {
                Clipboard.SetDataObject(dataObject, true, 20, 100);
            }
            catch
            {
                // Fail silently :(
            }
        }

        private void mnuVirusTotal_Click(object sender, EventArgs e)
        {
            try
            {
                ListViewItem li = list.SelectedItems[0];
                string filePath = ((ProcessInfo)li.Tag).Path;
                if (string.IsNullOrEmpty(filePath) || !System.IO.File.Exists(filePath))
                {
                    MessageBox.Show(this, Resources.Messages.CannotGetPathOfProcess, Resources.Messages.TinyWall, MessageBoxButtons.OK, MessageBoxIcon.Exclamation);
                    return;
                }

                using var vtForm = new VirusTotalScanForm(filePath);
                vtForm.ShowDialog(this);
            }
            catch
            {
                MessageBox.Show(this, Resources.Messages.CannotGetPathOfProcess, Resources.Messages.TinyWall, MessageBoxButtons.OK, MessageBoxIcon.Exclamation);
            }
        }

        private void mnuFileNameOnTheWeb_Click(object sender, EventArgs e)
        {
            try
            {
                ListViewItem li = list.SelectedItems[0];

                const string urlTemplate = @"www.google.com/search?q={0}";
                string filename = System.IO.Path.GetFileName(((ProcessInfo)li.Tag).Path);
                string url = string.Format(CultureInfo.InvariantCulture, urlTemplate, filename);
                Utils.StartProcessAndForget(url, string.Empty, false);
            }
            catch
            {
                MessageBox.Show(this, Resources.Messages.CannotGetPathOfProcess, Resources.Messages.TinyWall, MessageBoxButtons.OK, MessageBoxIcon.Exclamation);
            }
        }

        private void mnuRemoteAddressOnTheWeb_Click(object sender, EventArgs e)
        {
            try
            {
                ListViewItem li = list.SelectedItems[0];

                const string urlTemplate = @"www.google.com/search?q={0}";
                string address = li.SubItems[6].Text;
                string url = string.Format(CultureInfo.InvariantCulture, urlTemplate, address);
                Utils.StartProcessAndForget(url, string.Empty, false);
            }
            catch
            {
                MessageBox.Show(this, Resources.Messages.CannotGetPathOfProcess, Resources.Messages.TinyWall, MessageBoxButtons.OK, MessageBoxIcon.Exclamation);
            }
        }

        private void ConnectionsForm_KeyDown(object sender, KeyEventArgs e)
        {
            if (e.KeyData == Keys.F5)
            {
                btnRefresh_Click(btnRefresh, EventArgs.Empty);
                e.Handled = true;
            }
        }

        private void mnuCopyPath_Click(object sender, EventArgs e)
        {
            var li = list.SelectedItems[0];
            var clipboardData = (li.Tag as ProcessInfo)!.Path;

            var dataObject = new DataObject();
            dataObject.SetData(DataFormats.UnicodeText, false, clipboardData);
            try
            {
                Clipboard.SetDataObject(dataObject, true, 20, 100);
            }
            catch
            {
                // Fail silently :(
            }
        }

        private void mnuOpenFolder_Click(object sender, EventArgs e)
        {
            var li = list.SelectedItems[0];
            var folderPath = System.IO.Path.GetDirectoryName((li.Tag as ProcessInfo)!.Path);
            Utils.StartProcessAndForget(folderPath, string.Empty, false);
        }
    }
}
