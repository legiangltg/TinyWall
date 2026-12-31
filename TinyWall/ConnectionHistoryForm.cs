using DarkModeForms;
using pylorak.Windows;
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace pylorak.TinyWall
{
    internal sealed class ConnectionHistoryForm : Form
    {
        private const int DaySubPageSize = 2000;

        private readonly TinyWallController Controller;
        private readonly DarkModeCS? DarkMode;
        private readonly WmPaintFilter? ListRepaintFilter;

        private readonly ComboBox cmbDay;
        private readonly Button btnNewerDay;
        private readonly Button btnOlderDay;
        private readonly Button btnPrevPage;
        private readonly Label lblPageInfo;
        private readonly Button btnNextPage;
        private readonly Label lblTotalAll;

        private readonly ListView list;
        private readonly CheckBox chkShowBlocked;
        private readonly CheckBox chkShowClosed;
        private readonly CheckBox chkShowInternet;
        private readonly CheckBox chkShowLocal;
        private readonly ComboBox cmbDirectionFilter;
        private readonly TextBox txtSearch;
        private readonly ComboBox cmbRetention;
        private readonly Button btnPruneOld;
        private readonly Label lblStatus;
        private readonly Button btnStats;
        private readonly Button btnExportCsv;
        private readonly Button btnDeleteSelected;
        private readonly Button btnClearAll;
        private readonly Button btnRefresh;
        private readonly Button btnClose;
        private readonly ContextMenuStrip ctxMenu;

        private HistoryDayInfo[] AvailableDays = Array.Empty<HistoryDayInfo>();
        private int TotalAllCount;
        private int CurrentDayTotalCount;
        private int CurrentSubPage;
        private int LoadGeneration;
        private bool IsLoading;
        private bool SuppressDayEvent;

        private List<ConnectionHistoryEntry> AllEntries = new();
        private List<ConnectionHistoryEntry> FilteredEntries = new();
        private int SortColumn = 0;
        private bool SortAscending = false;
        private bool LoadingSettings;

        internal ConnectionHistoryForm(TinyWallController controller)
        {
            Controller = controller;

            this.Text = Utils.T("Connection History - TinyWall", "Lịch sử kết nối - TinyWall");
            this.Icon = Resources.Icons.firewall;
            this.StartPosition = FormStartPosition.CenterScreen;
            this.ClientSize = new Size(1120, 540);
            this.MinimumSize = new Size(840, 380);
            this.KeyPreview = true;
            Utils.SetRightToLeft(this);

            ctxMenu = new ContextMenuStrip();
            var mnuRuleBuilder = new ToolStripMenuItem(Utils.T("Create Rule (App / IP / Port / Combined)...", "Tạo quy tắc Allow / Block (App, IP, Port, Kết hợp)..."), GlobalInstances.ApplyBtnIcon);
            mnuRuleBuilder.Click += (_, _) => OpenRuleBuilderForSelected();
            var mnuAllowAppOut = new ToolStripMenuItem(Utils.T("⬆ Allow App Outbound Only (OUT)", "⬆ Mở App Chỉ Chiều Ra (OUT)"), GlobalInstances.ApplyBtnIcon);
            mnuAllowAppOut.Click += (_, _) => ApplyDirectionalAppAction(allow: true, RuleDirection.Out);
            var mnuAllowAppIn = new ToolStripMenuItem(Utils.T("⬇ Allow App Inbound Only (IN)", "⬇ Mở App Chỉ Chiều Vào (IN)"), GlobalInstances.ApplyBtnIcon);
            mnuAllowAppIn.Click += (_, _) => ApplyDirectionalAppAction(allow: true, RuleDirection.In);
            var mnuBlockAppOut = new ToolStripMenuItem(Utils.T("⬆ Block App Outbound Only (OUT)", "⬆ Chặn App Chỉ Chiều Ra (OUT)"), Resources.Icons.remove);
            mnuBlockAppOut.Click += (_, _) => ApplyDirectionalAppAction(allow: false, RuleDirection.Out);
            var mnuBlockAppIn = new ToolStripMenuItem(Utils.T("⬇ Block App Inbound Only (IN)", "⬇ Chặn App Chỉ Chiều Vào (IN)"), Resources.Icons.remove);
            mnuBlockAppIn.Click += (_, _) => ApplyDirectionalAppAction(allow: false, RuleDirection.In);
            var mnuBlockIp = new ToolStripMenuItem(Utils.T("Block Remote IP(s) (Choose In / Out / Both)...", "Chặn IP đích (Chọn Vào / Ra / Cả 2)..."), Resources.Icons.remove);
            mnuBlockIp.Click += (_, _) => BlockSelectedRemoteIps();
            var mnuLookupIp = new ToolStripMenuItem(Utils.T("Lookup IP Info (Geo / ISP)...", "Tra cứu thông tin IP (Vị trí / ISP)..."), Resources.Icons.info);
            mnuLookupIp.Click += async (_, _) => await LookupSelectedIpInfoAsync();
            var mnuOpenManager = new ToolStripMenuItem(Utils.T("Rules && Block Manager...", "Quản lý Quy tắc && Chặn..."), Resources.Icons.shield_red_small.ToBitmap());
            mnuOpenManager.Click += (_, _) => Controller.ShowBlockedManager();

            var mnuDelete = new ToolStripMenuItem(Utils.T("Delete selected", "Xóa mục đã chọn"), Resources.Icons.remove);
            mnuDelete.Click += (_, _) => DeleteSelected();
            var mnuCopyRemote = new ToolStripMenuItem(Utils.T("Copy remote address", "Sao chép địa chỉ đích"), Resources.Icons.copy);
            mnuCopyRemote.Click += (_, _) => CopyFirstSelected(e => e.RemoteAddress);
            var mnuCopyPath = new ToolStripMenuItem(Utils.T("Copy path", "Sao chép đường dẫn"), Resources.Icons.copy);
            mnuCopyPath.Click += (_, _) => CopyFirstSelected(e => e.AppPath);
            var mnuCopyCmd = new ToolStripMenuItem(Utils.T("Copy command line", "Sao chép dòng lệnh"), Resources.Icons.copy);
            mnuCopyCmd.Click += (_, _) => CopyFirstSelected(e => e.CommandLine);
            var mnuOpenFolder = new ToolStripMenuItem(Utils.T("Open folder", "Mở thư mục"), Resources.Icons.open_folder);
            mnuOpenFolder.Click += (_, _) => OpenFirstSelectedFolder();
            ctxMenu.Items.AddRange(new ToolStripItem[]
            {
                mnuRuleBuilder,
                mnuAllowAppOut, mnuAllowAppIn,
                mnuBlockAppOut, mnuBlockAppIn,
                mnuBlockIp, mnuLookupIp, mnuOpenManager,
                new ToolStripSeparator(),
                mnuDelete,
                new ToolStripSeparator(),
                mnuCopyRemote, mnuCopyPath, mnuCopyCmd, mnuOpenFolder
            });

            // Top day-based pagination bar
            var lblDay = new Label
            {
                Text = Utils.T("Day:", "Ngày:"),
                Location = new Point(12, 14),
                AutoSize = true
            };
            cmbDay = new ComboBox
            {
                Location = new Point(56, 10),
                Width = 175,
                DropDownStyle = ComboBoxStyle.DropDownList
            };
            cmbDay.SelectedIndexChanged += (_, _) =>
            {
                if (!SuppressDayEvent && cmbDay.SelectedIndex >= 0)
                {
                    CurrentSubPage = 0;
                    _ = LoadSelectedDayAsync(preservePage: false);
                }
            };

            btnNewerDay = new Button
            {
                Text = Utils.T("< Newer", "< Mới hơn"),
                Location = new Point(237, 9),
                Size = new Size(84, 24)
            };
            btnNewerDay.Click += (_, _) =>
            {
                if (cmbDay.SelectedIndex > 0)
                    cmbDay.SelectedIndex--;
            };

            btnOlderDay = new Button
            {
                Text = Utils.T("Older >", "Cũ hơn >"),
                Location = new Point(325, 9),
                Size = new Size(84, 24)
            };
            btnOlderDay.Click += (_, _) =>
            {
                if (cmbDay.SelectedIndex >= 0 && cmbDay.SelectedIndex + 1 < cmbDay.Items.Count)
                    cmbDay.SelectedIndex++;
            };

            btnPrevPage = new Button
            {
                Text = "<",
                Location = new Point(428, 9),
                Size = new Size(30, 24)
            };
            btnPrevPage.Click += (_, _) =>
            {
                if (CurrentSubPage > 0)
                {
                    CurrentSubPage--;
                    _ = LoadSelectedDayAsync(preservePage: true);
                }
            };

            lblPageInfo = new Label
            {
                Text = Utils.T("Page 1 / 1", "Trang 1 / 1"),
                Location = new Point(462, 14),
                Size = new Size(110, 18),
                TextAlign = ContentAlignment.MiddleCenter
            };

            btnNextPage = new Button
            {
                Text = ">",
                Location = new Point(576, 9),
                Size = new Size(30, 24)
            };
            btnNextPage.Click += (_, _) =>
            {
                int totalPages = Math.Max(1, (CurrentDayTotalCount + DaySubPageSize - 1) / DaySubPageSize);
                if (CurrentSubPage + 1 < totalPages)
                {
                    CurrentSubPage++;
                    _ = LoadSelectedDayAsync(preservePage: true);
                }
            };

            lblTotalAll = new Label
            {
                Text = string.Empty,
                Location = new Point(620, 14),
                Size = new Size(488, 18),
                Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right,
                TextAlign = ContentAlignment.MiddleRight,
                AutoEllipsis = true
            };

            list = new ListView
            {
                Location = new Point(12, 42),
                Size = new Size(1096, 404),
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
            AddColumn("colHistTimestamp", Utils.T("Timestamp", "Thời gian"), 142);
            AddColumn("colHistEvent", Utils.T("Event", "Sự kiện"), 75);
            AddColumn("colHistProcess", Utils.T("Process (id)", "Tiến trình (PID)"), 135);
            AddColumn("colHistService", Utils.T("Service", "Dịch vụ"), 105);
            AddColumn("colHistProtocol", Utils.T("Protocol", "Giao thức"), 65);
            AddColumn("colHistSrcPort", Utils.T("Local port", "Cổng nguồn"), 70);
            AddColumn("colHistLocalAddress", Utils.T("Local address", "Địa chỉ nguồn"), 130);
            AddColumn("colHistDstPort", Utils.T("Remote port", "Cổng đích"), 75);
            AddColumn("colHistRemoteAddress", Utils.T("Remote address", "Địa chỉ đích"), 135);
            AddColumn("colHistNetwork", Utils.T("Network", "Mạng"), 80);
            AddColumn("colHistDirection", Utils.T("Direction", "Chiều"), 130);
            AddColumn("colHistReason", Utils.T("Reason", "Lý do"), 155);
            AddColumn("colHistUserName", Utils.T("Username", "Người dùng"), 135);
            AddColumn("colHistCommandLine", Utils.T("Command line", "Dòng lệnh"), 240);

            list.RetrieveVirtualItem += List_RetrieveVirtualItem;
            list.ColumnClick += List_ColumnClick;
            ctxMenu.Opening += (_s, e) =>
            {
                if (list.SelectedIndices.Count == 0)
                    e.Cancel = true;
                bool single = list.SelectedIndices.Count == 1;
                mnuRuleBuilder.Enabled = single;
                bool anyValidIp = false;
                bool anyValidApp = false;
                foreach (int idx in list.SelectedIndices)
                {
                    if ((idx >= 0) && (idx < FilteredEntries.Count))
                    {
                        var fe = FilteredEntries[idx];
                        if (!anyValidIp && TryParseRemoteIp(fe.RemoteAddress, out _))
                            anyValidIp = true;
                        if (!anyValidApp && !string.IsNullOrEmpty(fe.AppPath) && !string.Equals(fe.AppPath, "System", StringComparison.OrdinalIgnoreCase))
                            anyValidApp = true;
                    }
                }
                mnuAllowAppOut.Enabled = mnuAllowAppIn.Enabled = mnuBlockAppOut.Enabled = mnuBlockAppIn.Enabled = anyValidApp;
                mnuBlockIp.Enabled = anyValidIp;
                mnuLookupIp.Enabled = single && TryParseRemoteIp(FilteredEntries[list.SelectedIndices[0]].RemoteAddress, out _);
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

            chkShowBlocked = new CheckBox { Text = Utils.T("Blocked", "Đã chặn"), Location = new Point(12, 456), AutoSize = true, Anchor = AnchorStyles.Bottom | AnchorStyles.Left };
            chkShowClosed = new CheckBox { Text = Utils.T("Closed", "Đã đóng"), Location = new Point(92, 456), AutoSize = true, Anchor = AnchorStyles.Bottom | AnchorStyles.Left };
            chkShowInternet = new CheckBox { Text = Utils.T("Internet", "Internet"), Location = new Point(172, 456), AutoSize = true, Anchor = AnchorStyles.Bottom | AnchorStyles.Left };
            chkShowLocal = new CheckBox { Text = Utils.T("Local", "Nội bộ"), Location = new Point(252, 456), AutoSize = true, Anchor = AnchorStyles.Bottom | AnchorStyles.Left };
            chkShowBlocked.CheckedChanged += FilterChanged;
            chkShowClosed.CheckedChanged += FilterChanged;
            chkShowInternet.CheckedChanged += FilterChanged;
            chkShowLocal.CheckedChanged += FilterChanged;

            cmbDirectionFilter = new ComboBox
            {
                Location = new Point(326, 454),
                Width = 148,
                DropDownStyle = ComboBoxStyle.DropDownList,
                Anchor = AnchorStyles.Bottom | AnchorStyles.Left
            };
            cmbDirectionFilter.Items.AddRange(new object[]
            {
                Utils.T("All directions", "Tất cả chiều"),
                Utils.T("⬇ Inbound (IN)", "⬇ Chiều Vào (IN)"),
                Utils.T("⬆ Outbound (OUT)", "⬆ Chiều Ra (OUT)")
            });
            cmbDirectionFilter.SelectedIndex = 0;
            cmbDirectionFilter.SelectedIndexChanged += FilterChanged;

            var lblSearch = new Label { Text = Utils.T("Search:", "Tìm:"), Location = new Point(482, 458), AutoSize = true, Anchor = AnchorStyles.Bottom | AnchorStyles.Left };
            txtSearch = new TextBox { Location = new Point(522, 454), Width = 222, Anchor = AnchorStyles.Bottom | AnchorStyles.Left | AnchorStyles.Right };
            txtSearch.TextChanged += FilterChanged;

            var lblRetention = new Label
            {
                Text = Utils.T("Keep:", "Giữ:"),
                Location = new Point(756, 458),
                AutoSize = true,
                Anchor = AnchorStyles.Bottom | AnchorStyles.Right
            };
            cmbRetention = new ComboBox
            {
                Location = new Point(794, 454),
                Width = 172,
                DropDownStyle = ComboBoxStyle.DropDownList,
                Anchor = AnchorStyles.Bottom | AnchorStyles.Right
            };
            cmbRetention.Items.AddRange(new object[]
            {
                new RetentionOption(0, Utils.T("Unlimited (keep all)", "Không giới hạn")),
                new RetentionOption(7, Utils.T("Last 7 days", "7 ngày gần đây")),
                new RetentionOption(30, Utils.T("Last 30 days", "30 ngày gần đây")),
                new RetentionOption(90, Utils.T("Last 90 days", "90 ngày gần đây")),
                new RetentionOption(180, Utils.T("Last 180 days", "180 ngày gần đây")),
                new RetentionOption(365, Utils.T("Last 365 days", "365 ngày gần đây"))
            });
            cmbRetention.SelectedIndexChanged += (_, _) =>
            {
                if (LoadingSettings || cmbRetention.SelectedItem is not RetentionOption opt)
                    return;
                if (!Controller.EnsureUnlockedServer())
                {
                    SelectRetentionValue(ActiveConfig.Service.HistoryRetentionDays);
                    return;
                }
                var confCopy = Utils.DeepClone(ActiveConfig.Service);
                confCopy.HistoryRetentionDays = opt.Days;
                Controller.ApplyFirewallSettings(confCopy);
            };

            btnPruneOld = new Button
            {
                Text = Utils.T("Prune old now", "Dọn cũ ngay"),
                Location = new Point(974, 453),
                Size = new Size(134, 24),
                Anchor = AnchorStyles.Bottom | AnchorStyles.Right,
                UseVisualStyleBackColor = true
            };
            btnPruneOld.Click += (_, _) => PruneOldHistoryNow();

            lblStatus = new Label { Text = Utils.T("Total: 0", "Tổng: 0"), Location = new Point(12, 496), AutoSize = true, Anchor = AnchorStyles.Bottom | AnchorStyles.Left };

            btnStats = new Button
            {
                Text = Utils.T("Statistics...", "Thống kê..."),
                Location = new Point(468, 492),
                Size = new Size(95, 32),
                Anchor = AnchorStyles.Bottom | AnchorStyles.Right
            };
            btnStats.Click += (_, _) => Controller.ShowStatistics();

            btnExportCsv = new Button
            {
                Text = Utils.T("Export CSV", "Xuất CSV"),
                Location = new Point(571, 492),
                Size = new Size(95, 32),
                Anchor = AnchorStyles.Bottom | AnchorStyles.Right
            };
            btnExportCsv.Click += (_, _) => ExportFilteredCsv();

            btnDeleteSelected = new Button
            {
                Text = Utils.T("Delete selected", "Xóa đã chọn"),
                Location = new Point(580, 492),
                Size = new Size(125, 32),
                Anchor = AnchorStyles.Bottom | AnchorStyles.Right,
                Image = GlobalInstances.RemoveBtnIcon,
                TextImageRelation = TextImageRelation.ImageBeforeText
            };
            btnDeleteSelected.Click += (_, _) => DeleteSelected();

            btnClearAll = new Button
            {
                Text = Utils.T("Clear all", "Xóa hết"),
                Location = new Point(713, 492),
                Size = new Size(95, 32),
                Anchor = AnchorStyles.Bottom | AnchorStyles.Right
            };
            btnClearAll.Click += (_, _) => ClearAllHistory();

            btnRefresh = new Button
            {
                Text = Utils.T("Refresh", "Làm mới"),
                Location = new Point(816, 492),
                Size = new Size(95, 32),
                Anchor = AnchorStyles.Bottom | AnchorStyles.Right
            };
            btnRefresh.Click += (_, _) => LoadHistory();

            btnClose = new Button
            {
                Text = Utils.T("Close", "Đóng"),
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
                lblDay, cmbDay, btnNewerDay, btnOlderDay,
                btnPrevPage, lblPageInfo, btnNextPage, lblTotalAll,
                list, chkShowBlocked, chkShowClosed, chkShowInternet, chkShowLocal,
                cmbDirectionFilter, lblSearch, txtSearch, lblRetention, cmbRetention, btnPruneOld, lblStatus,
                btnStats, btnExportCsv, btnDeleteSelected, btnClearAll, btnRefresh, btnClose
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
                SelectRetentionValue(ActiveConfig.Service.HistoryRetentionDays);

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
            string? keepDay = (cmbDay.SelectedIndex >= 0 && cmbDay.SelectedIndex < AvailableDays.Length)
                ? AvailableDays[cmbDay.SelectedIndex].Date
                : null;
            _ = LoadDaysAndCurrentPageAsync(keepDay, preservePage: false);
        }

        private async Task LoadDaysAndCurrentPageAsync(string? preferredDay, bool preservePage)
        {
            int gen = ++LoadGeneration;
            SetLoadingState(true);

            try
            {
                var (days, totalAll) = await Task.Run(() =>
                {
                    var d = GlobalInstances.Controller.ReadConnectionHistoryDays(out int t);
                    return (d, t);
                });

                if (this.IsDisposed || gen != LoadGeneration)
                    return;

                AvailableDays = days;
                TotalAllCount = totalAll;

                SuppressDayEvent = true;
                try
                {
                    cmbDay.Items.Clear();
                    foreach (var d in AvailableDays)
                        cmbDay.Items.Add($"{d.Date}  ({d.Count:N0})");

                    if (AvailableDays.Length > 0)
                    {
                        int targetIdx = 0;
                        if (!string.IsNullOrEmpty(preferredDay))
                        {
                            for (int i = 0; i < AvailableDays.Length; ++i)
                            {
                                if (string.Equals(AvailableDays[i].Date, preferredDay, StringComparison.Ordinal))
                                {
                                    targetIdx = i;
                                    break;
                                }
                            }
                        }
                        cmbDay.SelectedIndex = targetIdx;
                    }
                }
                finally
                {
                    SuppressDayEvent = false;
                }

                if (!preservePage)
                    CurrentSubPage = 0;

                if (AvailableDays.Length == 0)
                {
                    CurrentDayTotalCount = 0;
                    AllEntries = new List<ConnectionHistoryEntry>();
                    ApplyFilterAndSort();
                    SetLoadingState(false);
                    return;
                }

                await LoadSelectedDayCoreAsync(gen, preservePage);
            }
            catch
            {
                if (!this.IsDisposed && gen == LoadGeneration)
                    SetLoadingState(false);
            }
        }

        private async Task LoadSelectedDayAsync(bool preservePage)
        {
            int gen = ++LoadGeneration;
            SetLoadingState(true);
            try
            {
                await LoadSelectedDayCoreAsync(gen, preservePage);
            }
            catch
            {
                if (!this.IsDisposed && gen == LoadGeneration)
                    SetLoadingState(false);
            }
        }

        private async Task LoadSelectedDayCoreAsync(int gen, bool preservePage)
        {
            if (cmbDay.SelectedIndex < 0 || cmbDay.SelectedIndex >= AvailableDays.Length)
            {
                CurrentDayTotalCount = 0;
                AllEntries = new List<ConnectionHistoryEntry>();
                ApplyFilterAndSort();
                SetLoadingState(false);
                return;
            }

            string dayIso = AvailableDays[cmbDay.SelectedIndex].Date;
            int offset = Math.Max(0, CurrentSubPage * DaySubPageSize);

            var (entries, dayTotal) = await Task.Run(() =>
            {
                var arr = GlobalInstances.Controller.ReadConnectionHistoryDayPage(dayIso, offset, DaySubPageSize, newestFirst: true, out int dt);
                return (arr, dt);
            });

            if (this.IsDisposed || gen != LoadGeneration)
                return;

            int totalPages = Math.Max(1, (dayTotal + DaySubPageSize - 1) / DaySubPageSize);
            if (!preservePage || CurrentSubPage >= totalPages)
            {
                if (CurrentSubPage >= totalPages)
                {
                    CurrentSubPage = totalPages - 1;
                    offset = CurrentSubPage * DaySubPageSize;
                    entries = await Task.Run(() => GlobalInstances.Controller.ReadConnectionHistoryDayPage(dayIso, offset, DaySubPageSize, newestFirst: true, out dayTotal));
                    if (this.IsDisposed || gen != LoadGeneration)
                        return;
                }
            }

            CurrentDayTotalCount = dayTotal;
            AllEntries = new List<ConnectionHistoryEntry>(entries);
            ApplyFilterAndSort();
            SetLoadingState(false);
        }

        private void SetLoadingState(bool loading)
        {
            IsLoading = loading;
            UpdatePaginationControls();
            if (loading)
            {
                lblStatus.Text = Utils.T("Loading history...", "Đang tải lịch sử...");
            }
        }

        private void UpdatePaginationControls()
        {
            int dayCount = AvailableDays.Length;
            int dayIdx = cmbDay.SelectedIndex;
            int totalPages = Math.Max(1, (CurrentDayTotalCount + DaySubPageSize - 1) / DaySubPageSize);
            int curPage = Math.Min(totalPages, CurrentSubPage + 1);

            cmbDay.Enabled = !IsLoading && dayCount > 0;
            btnNewerDay.Enabled = !IsLoading && dayIdx > 0;
            btnOlderDay.Enabled = !IsLoading && dayIdx >= 0 && (dayIdx + 1 < dayCount);
            btnPrevPage.Enabled = !IsLoading && CurrentSubPage > 0;
            btnNextPage.Enabled = !IsLoading && (CurrentSubPage + 1 < totalPages);
            btnRefresh.Enabled = !IsLoading;

            long fileBytes = ConnectionHistoryStore.GetFileSizeBytes();
            string sizeStr = fileBytes < 1024 ? $"{fileBytes} B"
                : fileBytes < 1024 * 1024 ? $"{fileBytes / 1024.0:F1} KB"
                : $"{fileBytes / (1024.0 * 1024.0):F2} MB";

            lblPageInfo.Text = Utils.T($"Page {curPage} / {totalPages}", $"Trang {curPage} / {totalPages}");
            lblTotalAll.Text = Utils.T(
                $"Days: {dayCount:N0}  |  Total: {TotalAllCount:N0}  |  File: {sizeStr}",
                $"Số ngày: {dayCount:N0}  |  Tổng: {TotalAllCount:N0}  |  Tệp: {sizeStr}");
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

                int dirMode = cmbDirectionFilter.SelectedIndex;
                if (dirMode == 1 && !Utils.IsInboundDirectionText(entry.Direction))
                    continue;
                if (dirMode == 2 && !Utils.IsOutboundDirectionText(entry.Direction))
                    continue;

                if (hasQuery && !MatchesQuery(entry, query))
                    continue;

                filtered.Add(entry);
            }

            filtered.Sort(CompareEntries);
            list.BeginUpdate();
            try
            {
                list.SelectedIndices.Clear();
                FilteredEntries = filtered;
                list.VirtualListSize = FilteredEntries.Count;
            }
            finally
            {
                list.EndUpdate();
            }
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
            if ((e.ItemIndex < 0) || (e.ItemIndex >= FilteredEntries.Count))
            {
                e.Item = new ListViewItem(string.Empty);
                return;
            }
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
            li.SubItems.Add(Utils.FormatDirectionBadge(entry.Direction));
            li.SubItems.Add(entry.Reason);
            li.SubItems.Add(entry.UserName);
            li.SubItems.Add(entry.CommandLine);
            e.Item = li;
        }

        private void UpdateStatusLabel()
        {
            if (IsLoading)
                return;

            int inCount = 0, outCount = 0;
            foreach (var f in FilteredEntries)
            {
                if (Utils.IsInboundDirectionText(f.Direction)) inCount++;
                else if (Utils.IsOutboundDirectionText(f.Direction)) outCount++;
            }

            lblStatus.Text = Utils.T(
                $"Day: {CurrentDayTotalCount:N0} | Shown: {FilteredEntries.Count:N0} (⬇In:{inCount:N0} / ⬆Out:{outCount:N0}) | Selected: {list.SelectedIndices.Count:N0}",
                $"Ngày: {CurrentDayTotalCount:N0} | Hiện: {FilteredEntries.Count:N0} (⬇Vào:{inCount:N0} / ⬆Ra:{outCount:N0}) | Chọn: {list.SelectedIndices.Count:N0}");
            UpdatePaginationControls();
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
                string? keepDay = (cmbDay.SelectedIndex >= 0 && cmbDay.SelectedIndex < AvailableDays.Length)
                    ? AvailableDays[cmbDay.SelectedIndex].Date
                    : null;
                _ = LoadDaysAndCurrentPageAsync(keepDay, preservePage: true);
            }
            else
            {
                MessageBox.Show(this, Resources.Messages.OperationFailed, Resources.Messages.TinyWall, MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
        }

        private void ExportFilteredCsv()
        {
            var headers = new List<string>(list.Columns.Count);
            foreach (ColumnHeader col in list.Columns)
                headers.Add(col.Text);

            var rows = new List<string[]>(FilteredEntries.Count);
            foreach (var entry in FilteredEntries)
            {
                rows.Add(new[]
                {
                    entry.Timestamp.ToString("yyyy/MM/dd HH:mm:ss", CultureInfo.InvariantCulture),
                    entry.Event.ToString(),
                    FormatProcessTitle(entry),
                    entry.Services,
                    entry.Protocol,
                    entry.LocalPort.ToString(CultureInfo.InvariantCulture),
                    entry.LocalAddress,
                    entry.RemotePort.ToString(CultureInfo.InvariantCulture),
                    entry.RemoteAddress,
                    entry.Network,
                    entry.Direction,
                    entry.Reason,
                    entry.UserName,
                    entry.CommandLine
                });
            }

            CsvExportHelper.ExportWithDialog(this, $"tinywall-history-{DateTime.Now:yyyyMMdd-HHmmss}.csv", headers, rows);
        }

        private sealed class RetentionOption
        {
            internal int Days { get; }
            private readonly string Label;
            internal RetentionOption(int days, string label) { Days = days; Label = label; }
            public override string ToString() => Label;
        }

        private void SelectRetentionValue(int days)
        {
            bool prev = LoadingSettings;
            LoadingSettings = true;
            try
            {
                for (int i = 0; i < cmbRetention.Items.Count; ++i)
                {
                    if (cmbRetention.Items[i] is RetentionOption opt && opt.Days == days)
                    {
                        cmbRetention.SelectedIndex = i;
                        return;
                    }
                }
                cmbRetention.SelectedIndex = 0;
            }
            finally
            {
                LoadingSettings = prev;
            }
        }

        private void PruneOldHistoryNow()
        {
            if (!Controller.EnsureUnlockedServer())
                return;

            int days = (cmbRetention.SelectedItem is RetentionOption opt && opt.Days > 0) ? opt.Days : 30;
            string confirm = Utils.T(
                $"Delete all connection history entries older than {days} days?",
                $"Xóa toàn bộ lịch sử kết nối cũ hơn {days} ngày gần đây?");
            if (MessageBox.Show(this, confirm, Resources.Messages.TinyWall, MessageBoxButtons.YesNo, MessageBoxIcon.Question) != DialogResult.Yes)
                return;

            var resp = GlobalInstances.Controller.PruneConnectionHistory(days);
            if (resp == MessageType.DELETE_CONNECTION_HISTORY)
            {
                LoadHistory();
            }
            else
            {
                MessageBox.Show(this, Resources.Messages.OperationFailed, Resources.Messages.TinyWall, MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
        }

        private void ClearAllHistory()
        {
            if (TotalAllCount == 0 && AllEntries.Count == 0)
                return;

            if (!Controller.EnsureUnlockedServer())
                return;

            if (MessageBox.Show(this, Utils.T("Are you sure you want to clear all connection history?", "Bạn có chắc muốn xóa toàn bộ lịch sử kết nối không?"), Resources.Messages.TinyWall, MessageBoxButtons.YesNo, MessageBoxIcon.Exclamation) != DialogResult.Yes)
                return;

            var resp = GlobalInstances.Controller.ClearConnectionHistory();
            if (resp == MessageType.CLEAR_CONNECTION_HISTORY)
            {
                AvailableDays = Array.Empty<HistoryDayInfo>();
                TotalAllCount = 0;
                CurrentDayTotalCount = 0;
                CurrentSubPage = 0;
                SuppressDayEvent = true;
                try { cmbDay.Items.Clear(); } finally { SuppressDayEvent = false; }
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

        private static bool TryParseRemoteIp(string text, out IPAddress? addr)
        {
            addr = null;
            if (string.IsNullOrWhiteSpace(text))
                return false;
            if (!IPAddress.TryParse(text.Trim(), out IPAddress? parsed) || (parsed == null))
                return false;
            if (parsed.IsIPv4MappedToIPv6)
                parsed = parsed.MapToIPv4();
            if (IPAddress.IsLoopback(parsed) || parsed.Equals(IPAddress.Any) || parsed.Equals(IPAddress.IPv6Any))
                return false;
            addr = parsed;
            return true;
        }

        private void OpenRuleBuilderForSelected()
        {
            if (list.SelectedIndices.Count != 1)
                return;

            var h = FilteredEntries[list.SelectedIndices[0]];
            string pUpper = (h.Protocol ?? string.Empty).Trim().ToUpperInvariant();
            Protocol proto = pUpper == "TCP" ? Protocol.TCP : (pUpper == "UDP" ? Protocol.UDP : Protocol.TcpUdp);
            bool isInbound = Utils.IsInboundDirectionText(h.Direction);

            TryParseRemoteIp(h.RemoteAddress, out IPAddress? rIp);
            var logEntry = new FirewallLogEntry
            {
                Timestamp = h.Timestamp,
                Event = FirewallLogEvent.ClassifyDrop,
                AppPath = string.IsNullOrEmpty(h.AppPath) ? "System" : h.AppPath,
                Protocol = proto,
                Direction = isInbound ? RuleDirection.In : RuleDirection.Out,
                LocalPort = h.LocalPort,
                RemotePort = h.RemotePort,
                RemoteIp = rIp?.GetAddressBytes()
            };

            Controller.OpenRuleBuilderForEntry(logEntry, this);
        }

        private void BlockSelectedRemoteIps()
        {
            var ips = new List<string>();
            foreach (int idx in list.SelectedIndices)
            {
                if ((idx >= 0) && (idx < FilteredEntries.Count) && TryParseRemoteIp(FilteredEntries[idx].RemoteAddress, out IPAddress? ip) && (ip != null))
                {
                    string s = ip.ToString();
                    if (!ips.Contains(s, StringComparer.OrdinalIgnoreCase))
                        ips.Add(s);
                }
            }
            if (ips.Count == 0)
                return;

            var chosenDir = Utils.PromptDirectionChoice(
                this,
                Utils.T("Block Remote IP by Direction - TinyWall", "Chặn IP đích theo Chiều - TinyWall"),
                Utils.T($"Block {ips.Count} IP(s): {string.Join(", ", ips)}", $"Chọn chiều chặn cho {ips.Count} IP: {string.Join(", ", ips)}"));
            if (!chosenDir.HasValue)
                return;

            Controller.AddIpsWithDirection(ips, allow: false, chosenDir.Value, "History Block IP");
        }

        private void ApplyDirectionalAppAction(bool allow, RuleDirection dir)
        {
            if (list.SelectedIndices.Count == 0 || !Controller.EnsureUnlockedServer())
                return;

            var exceptions = new List<FirewallExceptionV3>();
            foreach (int idx in list.SelectedIndices)
            {
                if (idx < 0 || idx >= FilteredEntries.Count)
                    continue;
                string appPath = FilteredEntries[idx].AppPath;
                if (string.IsNullOrEmpty(appPath) || string.Equals(appPath, "System", StringComparison.OrdinalIgnoreCase))
                    continue;

                var subj = new ExecutableSubject(appPath);
                if (!exceptions.Any(ex => ex.Subject.Equals(subj)))
                    exceptions.Add(Utils.BuildDirectionalAppException(subj, allow, dir));
            }

            if (exceptions.Count == 0)
                return;

            Controller.AddExceptions(exceptions, false);
        }

        private async System.Threading.Tasks.Task LookupSelectedIpInfoAsync()
        {
            if (list.SelectedIndices.Count != 1)
                return;

            if (!TryParseRemoteIp(FilteredEntries[list.SelectedIndices[0]].RemoteAddress, out IPAddress? ip) || (ip == null))
                return;

            string infoText = await IpInfoLookupHelper.LookupFormattedIpInfoAsync(ip);
            if (!this.IsDisposed)
                MessageBox.Show(this, infoText, Utils.T($"IP Info - {ip}", $"Thông tin IP - {ip}"), MessageBoxButtons.OK, MessageBoxIcon.Information);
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
