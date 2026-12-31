using DarkModeForms;
using pylorak.Utilities;
using pylorak.Windows;
using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.Drawing;
using System.Globalization;
using System.IO;
using System.Windows.Forms;

namespace pylorak.TinyWall
{
    internal partial class SettingsForm : Form
    {
        private class IdWithName
        {
            internal string Id;
            internal string Name;

            internal IdWithName(string id, string name)
            {
                Id = id;
                Name = name;
            }

            public override string ToString()
            {
                return Name;
            }
        }

        internal ConfigContainer TmpConfig;

        private readonly AsyncIconScanner IconScanner;
        private readonly List<ListViewItem> ExceptionItems = new();
        private readonly List<ListViewItem> FilteredExceptionItems = new();
        private readonly DarkModeCS? DarkMode;
        private readonly WmPaintFilter? ListRepaintFilter;
        private bool LoadingSettings;
        private string? m_NewPassword;
        private Size IconSize = new((int)Math.Round(16 * Utils.DpiScalingFactor), (int)Math.Round(16 * Utils.DpiScalingFactor));
        private UwpPackageList AppPackageList = new();

        private readonly CheckBox chkNotifyBlockedApp;
        private readonly CheckBox chkNotifyBlockedInbound;
        private readonly CheckBox chkSuppressFullscreenPopups;
        private readonly CheckBox chkEnableHashGuard;
        private readonly CheckBox chkSuppressRuleChangeBalloon;
        private readonly CheckBox chkTrayLeftDashboard;
        private readonly ComboBox cmbPopupDefaultScope;
        private readonly ComboBox cmbTrayMiddleClick;

        internal bool OpenDetailedManagerRequested { get; private set; }

        internal SettingsForm(ServerConfiguration service, ControllerSettings controller)
        {
            InitializeComponent();
            Utils.SetRightToLeft(this);
            if (Utils.IsDarkModeActive(controller))
            {
                this.DarkMode = new(this, false) { ColorMode = DarkModeCS.DisplayMode.DarkMode };
                this.ListRepaintFilter = new WmPaintFilter(listApplications);
            }
            this.IconList.ImageSize = IconSize;
            this.Icon = Resources.Icons.firewall;
            this.btnOK.Image = GlobalInstances.ApplyBtnIcon;
            this.btnCancel.Image = GlobalInstances.CancelBtnIcon;
            this.btnAppAutoDetect.Image = GlobalInstances.UninstallBtnIcon;
            this.btnAppAdd.Image = GlobalInstances.AddBtnIcon;
            this.btnAppModify.Image = GlobalInstances.ModifyBtnIcon;
            this.btnAppRemove.Image = GlobalInstances.RemoveBtnIcon;
            this.btnAppRemoveAll.Image = GlobalInstances.RemoveBtnIcon;
            this.btnSubmitAssoc.Image = GlobalInstances.SubmitBtnIcon;
            this.btnImport.Image = GlobalInstances.ImportBtnIcon;
            this.btnExport.Image = GlobalInstances.ExportBtnIcon;
            this.btnUpdate.Image = GlobalInstances.UpdateBtnIcon;
            this.btnWeb.Image = GlobalInstances.WebBtnIcon;
            this.btnDonate.BackgroundImage = Resources.Icons.donate;

            const string TEMP_EXE_ICON_KEY = "generic-executable";
            const string TEMP_STORE_ICON_KEY = "store";
            IconList.Images.Add(TEMP_EXE_ICON_KEY, Utils.GetIconContained(".exe", IconSize.Width, IconSize.Height) ?? Resources.Icons.executable);
            IconList.Images.Add(TEMP_STORE_ICON_KEY, Resources.Icons.store);
            IconList.Images.Add("deleted", Resources.Icons.delete);
            IconList.Images.Add("network-drive", Resources.Icons.network_drive_small);
            IconList.Images.Add("window", Resources.Icons.window);
            IconList.Images.Add("system", Resources.Icons.windows_small);
            IconScanner = new AsyncIconScanner(
                lvi =>
                {
                    var ex = (lvi.Tag as FirewallExceptionV3)!;
                    if (ex.Subject is AppContainerSubject acSubj)
                    {
                        var package = AppPackageList.FindPackage(acSubj.Sid);
                        if (package.HasValue)
                            return package.Value.IconPath;
                    }
                    else if (ex.Subject is ExecutableSubject exeSubj)
                    {
                        return exeSubj.ExecutablePath;
                    }
                    return null;
                },
                IconList.Images.IndexOfKey(TEMP_EXE_ICON_KEY),
                IconList.Images.IndexOfKey(TEMP_STORE_ICON_KEY)
            );

            listApplications.AllowDrop = true;
            listApplications.DragEnter += ListApplications_DragEnter;
            listApplications.DragDrop += ListApplications_DragDrop;
            listApplications.Height -= 18;

            bool isDarkLegend = (this.DarkMode != null) && this.DarkMode.IsDarkMode;
            Color legendBlockedColor = isDarkLegend ? Color.IndianRed : Color.LightPink;
            Color legendPartialColor = isDarkLegend ? Color.FromArgb(72, 60, 26) : Color.FromArgb(255, 246, 214);
            Color legendWhitelistColor = listApplications.BackColor;
            Color legendDeletedColor = isDarkLegend ? Color.Black : Color.LightGray;

            var pnlAppLegend = new FlowLayoutPanel
            {
                Location = new Point(listApplications.Left, listApplications.Bottom + 4),
                Size = new Size(Math.Max(200, listApplications.Width - 208), 20),
                Anchor = AnchorStyles.Bottom | AnchorStyles.Left | AnchorStyles.Right,
                WrapContents = false,
                Margin = new Padding(0),
                Padding = new Padding(0)
            };

            void AddLegendItem(Color swatchColor, string text)
            {
                var box = new Panel
                {
                    Size = new Size(12, 12),
                    Margin = new Padding(0, 3, 4, 0)
                };
                box.Paint += (_, pe) =>
                {
                    using var brush = new SolidBrush(swatchColor);
                    using var pen = new Pen(isDarkLegend ? Color.Gray : Color.DimGray);
                    pe.Graphics.FillRectangle(brush, 0, 0, box.Width - 1, box.Height - 1);
                    pe.Graphics.DrawRectangle(pen, 0, 0, box.Width - 1, box.Height - 1);
                };
                var lbl = new Label
                {
                    Text = text,
                    AutoSize = true,
                    Margin = new Padding(0, 1, 10, 0)
                };
                pnlAppLegend.Controls.Add(box);
                pnlAppLegend.Controls.Add(lbl);
            }

            AddLegendItem(legendBlockedColor, Utils.T("Red: Blocked", "Đỏ: Chặn"));
            AddLegendItem(legendPartialColor, Utils.T("Amber: 1-Way / Custom", "Vàng: 1 chiều / Chi tiết"));
            AddLegendItem(legendWhitelistColor, Utils.T("White: Whitelist", "Trắng: Whitelist"));
            AddLegendItem(legendDeletedColor, Utils.T("Gray: Missing", "Xám: Thiếu tệp"));
            tabPage3.Controls.Add(pnlAppLegend);

            var btnOpenDetailedMgr = new Button
            {
                Text = Utils.T("Rules Manager (In/Out)...", "Quản lý chi tiết (Vào/Ra)..."),
                Location = new Point(listApplications.Right - 200, listApplications.Bottom + 1),
                Size = new Size(200, 22),
                Anchor = AnchorStyles.Bottom | AnchorStyles.Right,
                UseVisualStyleBackColor = true
            };
            btnOpenDetailedMgr.Click += (_, _) =>
            {
                OpenDetailedManagerRequested = true;
                btnOK_Click(btnOK, EventArgs.Empty);
            };
            tabPage3.Controls.Add(btnOpenDetailedMgr);

            TmpConfig = new ConfigContainer(service, controller);
            TmpConfig.Service.Normalize();

            var btnEditBlocklists = new Button
            {
                Text = Utils.T("Edit Blocklists...", "Soạn Blocklists..."),
                Size = new Size(135, 28),
                UseVisualStyleBackColor = true
            };
            btnEditBlocklists.Location = new Point(Math.Max(tableLayoutPanel1.Right, groupBox1.Right) + 18, tableLayoutPanel1.Top + 52);
            btnEditBlocklists.Click += (_, _) =>
            {
                TmpConfig.Service.Blocklists.EnableBlocklists = chkEnableBlocklists.Checked;
                TmpConfig.Service.Blocklists.EnablePortBlocklist = chkBlockMalwarePorts.Checked;
                TmpConfig.Service.Blocklists.EnableHostsBlocklist = chkHostsBlocklist.Checked;

                using var bf = new BlocklistEditorForm(null, TmpConfig.Service.Blocklists);
                if (bf.ShowDialog(this) == DialogResult.OK)
                {
                    chkEnableBlocklists.Checked = TmpConfig.Service.Blocklists.EnableBlocklists;
                    chkBlockMalwarePorts.Checked = TmpConfig.Service.Blocklists.EnablePortBlocklist;
                    chkHostsBlocklist.Checked = TmpConfig.Service.Blocklists.EnableHostsBlocklist;
                    chkEnableBlocklists_CheckedChanged(this, EventArgs.Empty);
                }
            };
            tabPage1.Controls.Add(btnEditBlocklists);

            chkNotifyBlockedApp = new CheckBox
            {
                Text = Utils.T("⬆ Notify on blocked Outbound app (this PC -> out)", "⬆ Thông báo khi app bị chặn Chiều Ra (OUT — máy gọi ra)"),
                Location = new Point(Math.Max(tableLayoutPanel1.Right, groupBox1.Right) + 18, tableLayoutPanel1.Top + 92),
                AutoSize = true,
                UseVisualStyleBackColor = true
            };
            tabPage1.Controls.Add(chkNotifyBlockedApp);

            chkNotifyBlockedInbound = new CheckBox
            {
                Text = Utils.T("⬇ Notify on blocked Inbound connection (in -> this PC)", "⬇ Thông báo khi bị chặn Chiều Vào (IN — ngoài gọi vào)"),
                Location = new Point(Math.Max(tableLayoutPanel1.Right, groupBox1.Right) + 18, tableLayoutPanel1.Top + 118),
                AutoSize = true,
                UseVisualStyleBackColor = true
            };
            tabPage1.Controls.Add(chkNotifyBlockedInbound);

            chkSuppressFullscreenPopups = new CheckBox
            {
                Text = Utils.T("Suppress popup alerts when fullscreen / gaming", "Tạm hoãn popup nhắc khi đang Toàn màn hình / Gaming"),
                Location = new Point(Math.Max(tableLayoutPanel1.Right, groupBox1.Right) + 18, tableLayoutPanel1.Top + 144),
                AutoSize = true,
                UseVisualStyleBackColor = true
            };
            tabPage1.Controls.Add(chkSuppressFullscreenPopups);

            chkEnableHashGuard = new CheckBox
            {
                Text = Utils.T("Executable Hash Guard (Block In & Out on change)", "Hash Guard (Chặn Vào & Ra nếu tệp thực thi đổi)"),
                Location = new Point(Math.Max(tableLayoutPanel1.Right, groupBox1.Right) + 18, tableLayoutPanel1.Top + 170),
                AutoSize = true,
                UseVisualStyleBackColor = true
            };
            tabPage1.Controls.Add(chkEnableHashGuard);

            chkSuppressRuleChangeBalloon = new CheckBox
            {
                Text = Utils.T("Hide rule-change balloon popups", "Tắt thông báo góc sau khi chặn/đổi quy tắc"),
                Location = new Point(Math.Max(tableLayoutPanel1.Right, groupBox1.Right) + 18, tableLayoutPanel1.Top + 196),
                AutoSize = true,
                UseVisualStyleBackColor = true
            };
            tabPage1.Controls.Add(chkSuppressRuleChangeBalloon);

            tabPage1.AutoScroll = true;
            int rx = Math.Max(tableLayoutPanel1.Right, groupBox1.Right) + 18;
            int ry = tableLayoutPanel1.Top + 226;
            tabPage1.Controls.Add(new Label
            {
                Text = Utils.T("Popup default scope:", "Phạm vi mặc định trên Popup:"),
                Location = new Point(rx, ry),
                AutoSize = true
            });
            cmbPopupDefaultScope = new ComboBox
            {
                Location = new Point(rx, ry + 18),
                Width = 310,
                DropDownStyle = ComboBoxStyle.DropDownList
            };
            cmbPopupDefaultScope.Items.AddRange(new object[]
            {
                new IdWithName("App", Utils.T("1. Application only (App)", "1. Chỉ Ứng dụng (App)")),
                new IdWithName("Ip", Utils.T("2. IP Address only", "2. Chỉ Địa chỉ IP")),
                new IdWithName("Port", Utils.T("3. Port only", "3. Chỉ Cổng (Port)")),
                new IdWithName("AppAndIp", Utils.T("4. App + IP", "4. Kết hợp 2 ĐK: Ứng dụng + IP")),
                new IdWithName("AppAndPort", Utils.T("5. App + Port", "5. Kết hợp 2 ĐK: Ứng dụng + Port")),
                new IdWithName("IpAndPort", Utils.T("6. IP + Port", "6. Kết hợp 2 ĐK: IP + Port")),
                new IdWithName("AppAndIpAndPort", Utils.T("7. App + IP + Port (Recommended)", "7. Kết hợp 3 ĐK: Ứng dụng + IP + Port"))
            });
            tabPage1.Controls.Add(cmbPopupDefaultScope);

            chkTrayLeftDashboard = new CheckBox
            {
                Text = Utils.T("Tray Left-Click opens Dashboard (Right-Click for Menu)", "Click trái icon khay mở Dashboard (Chuột phải vẫn mở Menu)"),
                Location = new Point(rx, ry + 48),
                AutoSize = true,
                UseVisualStyleBackColor = true
            };
            tabPage1.Controls.Add(chkTrayLeftDashboard);

            tabPage1.Controls.Add(new Label
            {
                Text = Utils.T("Tray Middle-Click opens:", "Click giữa icon khay hệ thống mở:"),
                Location = new Point(rx, ry + 76),
                AutoSize = true
            });
            cmbTrayMiddleClick = new ComboBox
            {
                Location = new Point(rx, ry + 94),
                Width = 310,
                DropDownStyle = ComboBoxStyle.DropDownList
            };
            cmbTrayMiddleClick.Items.AddRange(new object[]
            {
                new IdWithName("Connections", Utils.T("Live Connections", "Kết nối trực tiếp (Mặc định)")),
                new IdWithName("Dashboard", Utils.T("Control Center (Dashboard)", "Bảng điều khiển trung tâm (Dashboard)")),
                new IdWithName("BlockedManager", Utils.T("Rules & Block Manager", "Quản lý Quy tắc & Chặn")),
                new IdWithName("Schedules", Utils.T("Schedules Manager", "Quản lý Lịch trình"))
            });
            tabPage1.Controls.Add(cmbTrayMiddleClick);

            var btnBackupZip = new Button
            {
                Text = Utils.T("Backup (.zip)...", "Sao lưu (.zip)..."),
                Location = new Point(584, 47),
                Size = new Size(122, 36),
                Image = GlobalInstances.ExportBtnIcon,
                TextImageRelation = TextImageRelation.ImageBeforeText,
                UseVisualStyleBackColor = true
            };
            btnBackupZip.Click += BtnBackupZip_Click;

            var btnRestoreZip = new Button
            {
                Text = Utils.T("Restore (.zip)...", "Khôi phục (.zip)..."),
                Location = new Point(584, 89),
                Size = new Size(122, 36),
                Image = GlobalInstances.ImportBtnIcon,
                TextImageRelation = TextImageRelation.ImageBeforeText,
                UseVisualStyleBackColor = true
            };
            btnRestoreZip.Click += BtnRestoreZip_Click;

            tabPage4.Controls.Add(btnBackupZip);
            tabPage4.Controls.Add(btnRestoreZip);
        }

        private void ListApplications_DragDrop(object sender, DragEventArgs e)
        {
            var list = new List<FirewallExceptionV3>();

            string[] files = (string[])e.Data.GetData(DataFormats.FileDrop, false);
            foreach (string file in files)
            {
                try
                {
                    list.AddRange(GlobalInstances.AppDatabase.GetExceptionsForApp(new ExecutableSubject(file), true, out _));
                }
                catch { }
            }

            TmpConfig.Service.ActiveProfile.AddExceptions(list);
            RebuildExceptionsList();
        }

        private void ListApplications_DragEnter(object sender, DragEventArgs e)
        {
            if (e.Data.GetDataPresent(DataFormats.FileDrop))
                e.Effect = DragDropEffects.All;
            else
                e.Effect = DragDropEffects.None;
        }

        internal string? NewPassword
        {
            get { return m_NewPassword; }
        }

        private static void SelectIdWithName(ComboBox cmb, string? targetId, int fallbackIndex = 0)
        {
            for (int i = 0; i < cmb.Items.Count; ++i)
            {
                if ((cmb.Items[i] is IdWithName item) && string.Equals(item.Id, targetId, StringComparison.OrdinalIgnoreCase))
                {
                    cmb.SelectedIndex = i;
                    return;
                }
            }
            if ((fallbackIndex >= 0) && (fallbackIndex < cmb.Items.Count))
                cmb.SelectedIndex = fallbackIndex;
        }

        private void InitSettingsUI()
        {
            LoadingSettings = true;
            try
            {
                // General page
                chkAutoUpdateCheck.Checked = TmpConfig.Service.AutoUpdateCheck;
                chkEnableHashGuard.Checked = TmpConfig.Service.EnableExeHashGuard;
                chkAskForExceptionDetails.Checked = TmpConfig.Controller.AskForExceptionDetails;
                chkEnableHotkeys.Checked = TmpConfig.Controller.EnableGlobalHotkeys;
                comboLanguages.SelectedIndex = 0;
                for (int i = 0; i < comboLanguages.Items.Count; ++i)
                {
                    IdWithName item = (IdWithName)comboLanguages.Items[i];
                    if (item.Id.Equals(TmpConfig.Controller.Language, StringComparison.OrdinalIgnoreCase))
                    {
                        comboLanguages.SelectedIndex = i;
                        break;
                    }
                }
                comboUiTheme.SelectedIndex = 0;
                for (int i = 0; i < comboUiTheme.Items.Count; ++i)
                {
                    IdWithName item = (IdWithName)comboUiTheme.Items[i];
                    if (item.Id.Equals(TmpConfig.Controller.UiTheme, StringComparison.OrdinalIgnoreCase))
                    {
                        comboUiTheme.SelectedIndex = i;
                        break;
                    }
                }

                // Fill Machine Settings tab
                chkNotifyBlockedApp.Checked = TmpConfig.Controller.NotifyOnBlockedApp;
                chkNotifyBlockedInbound.Checked = TmpConfig.Controller.NotifyOnBlockedInbound;
                chkSuppressFullscreenPopups.Checked = TmpConfig.Controller.SuppressPopupsInFullscreen;
                chkSuppressRuleChangeBalloon.Checked = TmpConfig.Controller.SuppressRuleChangeBalloon;

                SelectIdWithName(cmbPopupDefaultScope, TmpConfig.Controller.DefaultPopupRuleScope, fallbackIndex: 6);
                chkTrayLeftDashboard.Checked = TmpConfig.Controller.TrayLeftClickOpensDashboard;
                SelectIdWithName(cmbTrayMiddleClick, TmpConfig.Controller.TrayMiddleClickAction, fallbackIndex: 0);
                chkDisplayOffBlock.Checked = TmpConfig.Service.ActiveProfile.DisplayOffBlock;
                chkLockHostsFile.Checked = TmpConfig.Service.LockHostsFile;
                chkHostsBlocklist.Checked = TmpConfig.Service.Blocklists.EnableHostsBlocklist;
                chkBlockMalwarePorts.Checked = TmpConfig.Service.Blocklists.EnablePortBlocklist;
                chkEnableBlocklists.Checked = TmpConfig.Service.Blocklists.EnableBlocklists;
                chkEnableBlocklists_CheckedChanged(this, EventArgs.Empty);

                // Fill lists of special exceptions
                listRecommendedGlobalProfiles.BeginUpdate();
                listOptionalGlobalProfiles.BeginUpdate();
                listRecommendedGlobalProfiles.Items.Clear();
                listOptionalGlobalProfiles.Items.Clear();
                foreach (DatabaseClasses.Application app in GlobalInstances.AppDatabase.KnownApplications)
                {
                    if (app.HasFlag("TWUI:Special") && !app.HasFlag("TWUI:Hidden"))
                    {
                        // Get localized name
                        var item = new IdWithName(app.Name, app.LocalizedName);

                        // Construct default name in case no localization exists
                        if (string.IsNullOrEmpty(item.Name))
                            item.Name = item.Id.Replace('_', ' ');

                        CheckedListBox listBox = app.HasFlag("TWUI:Recommended") ? listRecommendedGlobalProfiles : listOptionalGlobalProfiles;
                        int itemIdx = listBox.Items.Add(item);
                        listBox.SetItemChecked(itemIdx, TmpConfig.Service.ActiveProfile.SpecialExceptions.Contains(item.Id));
                    }
                }
                listRecommendedGlobalProfiles.EndUpdate();
                listOptionalGlobalProfiles.EndUpdate();

                // Fill list of applications
                RebuildExceptionsList();
            }
            finally
            {
                LoadingSettings = false;
            }
        }

        private void RebuildExceptionsList()
        {
            IconScanner.CancelScan();
            AppPackageList = new UwpPackageList();

            ExceptionItems.Clear();
            for (int i = 0; i < TmpConfig.Service.ActiveProfile.AppExceptions.Count; ++i)
            {
                FirewallExceptionV3 ex = TmpConfig.Service.ActiveProfile.AppExceptions[i];
                ExceptionItems.Add(ListItemFromAppException(ex, AppPackageList));
            }

            ExceptionItems.Sort(listApplications.ListViewItemSorter as ListViewItemComparer);

            ApplyExceptionFilter();

            // Load application icons asynchronously
            IconScanner.Rescan(ExceptionItems, listApplications, IconList);
        }

        private void ApplyExceptionFilter()
        {
            string filter = txtExceptionListFilter.Text.Trim().ToUpperInvariant();
            FilteredExceptionItems.Clear();

            if (string.IsNullOrEmpty(filter))
            {
                // No filter, add everything
                for (int i = 0; i < ExceptionItems.Count; ++i)
                {
                    FilteredExceptionItems.Add(ExceptionItems[i]);
                }
            }
            else
            {
                // Apply filter
                for (int i = 0; i < ExceptionItems.Count; ++i)
                {
                    string sub0 = ExceptionItems[i].SubItems[0].Text.ToUpperInvariant();
                    string sub1 = ExceptionItems[i].SubItems[1].Text.ToUpperInvariant();
                    if (sub0.Contains(filter) || sub1.Contains(filter))
                        FilteredExceptionItems.Add(ExceptionItems[i]);
                }
            }

            // Update visible list
            listApplications.VirtualListSize = FilteredExceptionItems.Count;
            listApplications.Refresh();

            // Update buttons
            listApplications_SelectedIndexChanged(listApplications, EventArgs.Empty);
        }

        private ListViewItem ListItemFromAppException(FirewallExceptionV3 ex, UwpPackageList packageList)
        {
            int GetCachedIconIndex(ListViewItem li, int fallbackIconIndex)
            {
                var iconKey = IconScanner.PathExtractor(li);
                if (Utils.IsNullOrEmpty(iconKey))
                    return fallbackIconIndex;

                var idx = IconList.Images.IndexOfKey(iconKey);
                return idx >= 0 ? idx : fallbackIconIndex;
            }

            Color deletedRowBackColor = (DarkMode != null) && DarkMode.IsDarkMode ? Color.Black : Color.LightGray;
            Color disabledRowBackColor = (DarkMode != null) && DarkMode.IsDarkMode ? Color.FromArgb(46, 46, 46) : Color.FromArgb(234, 234, 234);
            Color blockedRowBackColor = (DarkMode != null) && DarkMode.IsDarkMode ? Color.IndianRed : Color.LightPink;
            Color partialRowBackColor = (DarkMode != null) && DarkMode.IsDarkMode ? Color.FromArgb(72, 60, 26) : Color.FromArgb(255, 246, 214);

            var li = new ListViewItem() { Tag = ex };

            var exeSubj = ex.Subject as ExecutableSubject;
            var srvSubj = ex.Subject as ServiceSubject;
            var uwpSubj = ex.Subject as AppContainerSubject;

            Utils.SummarizeAppExceptionInOut(ex, out _, out _, out _, out int dirMask);
            string dirTag = dirMask == Utils.DirMaskIn
                ? Utils.T(" [In only]", " [Chỉ Vào]")
                : (dirMask == Utils.DirMaskOut ? Utils.T(" [Out only]", " [Chỉ Ra]") : string.Empty);
            string ruleKindTag = (ex.Policy.PolicyType == PolicyType.RuleList) ? Utils.T(" [Custom]", " [Chi tiết]") : string.Empty;
            string disabledSuffix = ex.Disabled ? Utils.T(" [Disabled]", " [Đang tắt]") : string.Empty;
            string typeSuffix = dirTag + ruleKindTag + disabledSuffix;

            switch (ex.Subject.SubjectType)
            {
                case SubjectType.Executable:
                    li.Text = exeSubj!.ExecutableName;
                    li.SubItems.Add(Resources.Messages.SubjectTypeExecutable + typeSuffix);
                    li.SubItems.Add(exeSubj.ExecutablePath);
                    break;
                case SubjectType.Service:
                    li.Text = srvSubj!.ServiceName;
                    li.SubItems.Add(Resources.Messages.SubjectTypeService + typeSuffix);
                    li.SubItems.Add(srvSubj.ExecutablePath);
                    break;
                case SubjectType.Global:
                    li.Text = Resources.Messages.AllApplications;
                    li.SubItems.Add(Resources.Messages.SubjectTypeGlobal + typeSuffix);
                    li.SubItems.Add(string.Empty);
                    li.ImageIndex = IconList.Images.IndexOfKey("window");
                    break;
                case SubjectType.AppContainer:
                    li.Text = uwpSubj!.DisplayName;
                    li.SubItems.Add(Resources.Messages.SubjectTypeUwpApp + typeSuffix);
                    li.SubItems.Add(uwpSubj.PublisherId + ", " + uwpSubj.Publisher);
                    li.ImageIndex = GetCachedIconIndex(li, IconScanner.TemporaryIconIdx[1]);
                    break;
                default:
                    throw new NotImplementedException();
            }
            li.SubItems.Add(ex.CreationDate.ToString("yyyy/MM/dd HH:mm"));

            bool isBlockedRule = (ex.Policy.PolicyType == PolicyType.HardBlock)
                || (ex.Policy is RuleListPolicy rp && rp.Rules.Count > 0 && rp.Rules.TrueForAll(r => r.Action == RuleAction.Block));
            bool isPartialOrCustom = !isBlockedRule && ((dirMask != Utils.DirMaskInOut) || (ex.Policy.PolicyType == PolicyType.RuleList));
            if (ex.Disabled)
            {
                li.BackColor = disabledRowBackColor;
            }
            else if (isBlockedRule)
            {
                li.BackColor = blockedRowBackColor;
            }
            else if (isPartialOrCustom)
            {
                li.BackColor = partialRowBackColor;
            }

            if (uwpSubj is not null)
            {
                var package = packageList.FindPackage(uwpSubj.Sid);
                if (!package.HasValue || !packageList.IsAppContainerApp(package.Value))
                {
                    li.ImageIndex = IconList.Images.IndexOfKey("deleted");
                    li.BackColor = deletedRowBackColor;
                }
            }

            if (exeSubj is not null)
            {
                if (NetworkPath.IsNetworkPath(exeSubj.ExecutablePath))
                {
                    /* We do not load icons from network drives, to avoid 30s timeout if the drive is unavailable.
                     * If this is ever changed in the future, also remember that .Net's Icon.ExtractAssociatedIcon() 
                     * does not work with UNC paths. For workaround see:
                     * http://stackoverflow.com/questions/1842226/how-to-get-the-associated-icon-from-a-network-share-file
                     */
                    li.ImageIndex = IconList.Images.IndexOfKey("network-drive");
                }
                else if (exeSubj.ExecutablePath == "System")
                {
                    li.ImageIndex = IconList.Images.IndexOfKey("system");
                }
                else if (File.Exists(exeSubj.ExecutablePath))
                {
                    // Real icon will be loaded later asynchronously, for now just assign a generic icon
                    li.ImageIndex = GetCachedIconIndex(li, IconScanner.TemporaryIconIdx[0]);
                }
                else
                {
                    li.ImageIndex = IconList.Images.IndexOfKey("deleted");
                    li.BackColor = deletedRowBackColor;
                }
            }

            return li;
        }

        private void btnOK_Click(object sender, EventArgs e)
        {
            // Check password input
            if (chkChangePassword.Checked)
            {
                if (txtPassword.Text != txtPasswordAgain.Text)
                {
                    MessageBox.Show(this, Resources.Messages.PasswordFieldsDoNotMatch, Resources.Messages.TinyWall, MessageBoxButtons.OK, MessageBoxIcon.Exclamation);
                    return;
                }
            }

            // Set password
            m_NewPassword = chkChangePassword.Checked ? txtPassword.Text : null;

            // Save settings
            TmpConfig.Service.EnableExeHashGuard = chkEnableHashGuard.Checked;
            if (TmpConfig.Service.EnableExeHashGuard)
            {
                foreach (var ex in TmpConfig.Service.ActiveProfile.AppExceptions)
                {
                    if ((ex.Subject is ExecutableSubject exeSubj) && string.IsNullOrEmpty(exeSubj.ExpectedSha256))
                        exeSubj.ExpectedSha256 = exeSubj.ComputeCurrentSha256();
                }
            }

            TmpConfig.Controller.NotifyOnBlockedApp = chkNotifyBlockedApp.Checked;
            TmpConfig.Controller.NotifyOnBlockedInbound = chkNotifyBlockedInbound.Checked;
            TmpConfig.Controller.SuppressPopupsInFullscreen = chkSuppressFullscreenPopups.Checked;
            TmpConfig.Controller.SuppressRuleChangeBalloon = chkSuppressRuleChangeBalloon.Checked;
            if (cmbPopupDefaultScope.SelectedItem is IdWithName scopeItem)
                TmpConfig.Controller.DefaultPopupRuleScope = scopeItem.Id;
            TmpConfig.Controller.DefaultPopupDirection = "Auto";
            TmpConfig.Controller.TrayLeftClickOpensDashboard = chkTrayLeftDashboard.Checked;
            if (cmbTrayMiddleClick.SelectedItem is IdWithName midItem)
                TmpConfig.Controller.TrayMiddleClickAction = midItem.Id;
            TmpConfig.Controller.AskForExceptionDetails = chkAskForExceptionDetails.Checked;
            TmpConfig.Controller.EnableGlobalHotkeys = chkEnableHotkeys.Checked;
            TmpConfig.Service.AutoUpdateCheck = chkAutoUpdateCheck.Checked;
            TmpConfig.Controller.SettingsTabIndex = tabControl1.SelectedIndex;
            TmpConfig.Service.LockHostsFile = chkLockHostsFile.Checked;
            TmpConfig.Service.Blocklists.EnablePortBlocklist = chkBlockMalwarePorts.Checked;
            TmpConfig.Service.Blocklists.EnableHostsBlocklist = chkHostsBlocklist.Checked;
            TmpConfig.Service.Blocklists.EnableBlocklists = chkEnableBlocklists.Checked;
            TmpConfig.Service.ActiveProfile.DisplayOffBlock = chkDisplayOffBlock.Checked;

            TmpConfig.Controller.Language = ((IdWithName)comboLanguages.SelectedItem).Id;
            TmpConfig.Controller.UiTheme = ((IdWithName)comboUiTheme.SelectedItem).Id;

            this.DialogResult = DialogResult.OK;
        }

        private void btnCancel_Click(object sender, EventArgs e)
        {
            this.DialogResult = DialogResult.Cancel;
        }

        private void listRecommendedGlobalProfiles_ItemCheck(object sender, ItemCheckEventArgs e)
        {
            if (LoadingSettings) return;

            CheckedListBox clb = (CheckedListBox)sender;
            IdWithName item = (IdWithName)clb.Items[e.Index];
            if (e.NewValue == CheckState.Checked)
            {
                TmpConfig.Service.ActiveProfile.SpecialExceptions.Add(item.Id);
            }
            else
            {
                TmpConfig.Service.ActiveProfile.SpecialExceptions.Remove(item.Id);
            }
        }

        private void listOptionalGlobalProfiles_ItemCheck(object sender, ItemCheckEventArgs e)
        {
            // The code is exactly the same as for listRecommendedGlobalProfiles
            listRecommendedGlobalProfiles_ItemCheck(sender, e);
        }

        private void btnAppRemove_Click(object sender, EventArgs e)
        {
            for (int i = listApplications.SelectedIndices.Count - 1; i >= 0; --i)
            {
                ListViewItem li = FilteredExceptionItems[listApplications.SelectedIndices[i]];
                TmpConfig.Service.ActiveProfile.AppExceptions.Remove((FirewallExceptionV3)li.Tag);
            }

            listApplications.SelectedIndices.Clear();
            RebuildExceptionsList();
        }

        private void btnAppRemoveAll_Click(object sender, EventArgs e)
        {
            if (MessageBox.Show(this, Resources.Messages.AreYouSureYouWantToRemoveAllExceptions, Resources.Messages.TinyWall, MessageBoxButtons.YesNo, MessageBoxIcon.Exclamation) == System.Windows.Forms.DialogResult.No)
                return;

            TmpConfig.Service.ActiveProfile.AppExceptions.Clear();
            RebuildExceptionsList();
        }

        private void btnAppModify_Click(object sender, EventArgs e)
        {
            ListViewItem li = FilteredExceptionItems[listApplications.SelectedIndices[0]];
            FirewallExceptionV3 oldEx = (FirewallExceptionV3)li.Tag;
            FirewallExceptionV3 newEx = Utils.DeepClone(oldEx);
            newEx.RegenerateId();
            if (newEx.Policy.PolicyType == PolicyType.RuleList)
            {
                using var rf = new RuleListEditorForm(newEx, true);
                if (rf.ShowDialog(this) == System.Windows.Forms.DialogResult.OK)
                {
                    TmpConfig.Service.ActiveProfile.AppExceptions.Remove(oldEx);
                    TmpConfig.Service.ActiveProfile.AddExceptions(new[] { rf.EditedException });
                    RebuildExceptionsList();
                }
            }
            else
            {
                using var f = new ApplicationExceptionForm(newEx, true);
                if (f.ShowDialog(this) == System.Windows.Forms.DialogResult.OK)
                {
                    // Remove old rule
                    TmpConfig.Service.ActiveProfile.AppExceptions.Remove(oldEx);
                    // Add new rule
                    TmpConfig.Service.ActiveProfile.AddExceptions(f.ExceptionSettings);
                    RebuildExceptionsList();
                }
            }

            listApplications.Focus();
        }

        private void btnAppAdd_Click(object sender, EventArgs e)
        {
            using var f = new ApplicationExceptionForm(FirewallExceptionV3.Default);
            if (f.ShowDialog(this) == DialogResult.OK)
            {
                TmpConfig.Service.ActiveProfile.AddExceptions(f.ExceptionSettings);
                RebuildExceptionsList();
            }
        }

        private void chkEnablePassword_CheckedChanged(object sender, EventArgs e)
        {
            txtPassword.Enabled = txtPasswordAgain.Enabled = chkChangePassword.Checked;
        }

        private void btnSubmitAssoc_Click(object sender, EventArgs e)
        {
            /* Not implemented */
        }

        private void SettingsForm_Shown(object sender, EventArgs e)
        {
            this.BringToFront();
            this.Activate();
        }

        private void btnWeb_Click(object sender, EventArgs e)
        {
            var psi = new ProcessStartInfo(@"https://tinywall.pados.hu") { UseShellExecute = true };
            Process.Start(psi)?.Dispose();
        }

        private void listApplications_DoubleClick(object sender, EventArgs e)
        {
            if (listApplications.SelectedIndices.Count == 0)
                return;

            btnAppModify_Click(this, EventArgs.Empty);
        }

        private void btnUpdate_Click(object sender, EventArgs e)
        {
            try
            {
                Updater.StartUpdate();
            }
            catch (InsufficientPrivilegesException)
            {
                try
                {
                    Utils.StartProcessAndForget(AppPaths.ExecutablePath, "update", true);
                }
                catch (Win32Exception)
                {
                    // We expect to fail if the user cancels the UAC dialog. This is alright, swallow exception.
                }
            }
        }

        private void btnAppAutoDetect_Click(object sender, EventArgs e)
        {
            using var aff = new AppFinderForm();
            if (aff.ShowDialog(this) == DialogResult.OK)
            {
                TmpConfig.Service.ActiveProfile.AddExceptions(aff.SelectedExceptions);
                RebuildExceptionsList();
            }
        }

        private void lblAboutHomepageLink_LinkClicked(object sender, LinkLabelLinkClickedEventArgs e)
        {
            btnWeb_Click(sender, EventArgs.Empty);
        }

        private void lblLinkLicense_LinkClicked(object sender, LinkLabelLinkClickedEventArgs e)
        {
            try
            {
                var psi = new ProcessStartInfo(Path.Combine(Path.GetDirectoryName(AppPaths.ExecutablePath), "License.rtf")) { UseShellExecute = true };
                Process.Start(psi)?.Dispose();
            }
            catch { }
        }

        private void btnDonate_Click(object sender, EventArgs e)
        {
            try
            {
                var psi = new ProcessStartInfo(@"https://tinywall.pados.hu/donate.php") { UseShellExecute = true };
                Process.Start(psi)?.Dispose();
            }
            catch { }
        }

        private void btnDonate_MouseEnter(object sender, EventArgs e)
        {
            btnDonate.BorderStyle = BorderStyle.FixedSingle;
        }

        private void btnDonate_MouseLeave(object sender, EventArgs e)
        {
            btnDonate.BorderStyle = BorderStyle.None;
        }

        private void BtnBackupZip_Click(object? sender, EventArgs e)
        {
            using var saveDlg = new SaveFileDialog
            {
                Filter = Utils.T("TinyWall Portable Backup (*.zip)|*.zip|All files (*.*)|*.*", "Bản sao lưu TinyWall Portable (*.zip)|*.zip|Tất cả tệp (*.*)|*.*"),
                DefaultExt = "zip",
                FileName = $"tinywall-backup-{DateTime.Now:yyyyMMdd-HHmmss}.zip"
            };
            if (saveDlg.ShowDialog(this) != DialogResult.OK)
                return;

            try
            {
                PortableBackupHelper.CreateBackupZip(saveDlg.FileName, TmpConfig.Service, TmpConfig.Controller);
                MessageBox.Show(this, Utils.T($"Full Portable backup saved to {saveDlg.FileName}.", $"Đã lưu toàn bộ bản sao lưu Portable tới {saveDlg.FileName}."), Resources.Messages.TinyWall, MessageBoxButtons.OK, MessageBoxIcon.Information);
            }
            catch (Exception ex)
            {
                MessageBox.Show(this, Utils.T($"Backup failed: {ex.Message}", $"Sao lưu thất bại: {ex.Message}"), Resources.Messages.TinyWall, MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
        }

        private void BtnRestoreZip_Click(object? sender, EventArgs e)
        {
            using var openDlg = new OpenFileDialog
            {
                Filter = Utils.T("TinyWall Portable Backup (*.zip)|*.zip|All files (*.*)|*.*", "Bản sao lưu TinyWall Portable (*.zip)|*.zip|Tất cả tệp (*.*)|*.*"),
                CheckFileExists = true
            };
            if (openDlg.ShowDialog(this) != DialogResult.OK)
                return;

            try
            {
                PortableBackupHelper.RestoreBackupZip(openDlg.FileName, out var restoredSrv, out var restoredCtrl, out var restoredHosts, out int histCount);

                if ((restoredSrv != null) || (restoredCtrl != null))
                {
                    TmpConfig = new ConfigContainer(
                        restoredSrv ?? TmpConfig.Service,
                        restoredCtrl ?? TmpConfig.Controller);
                    TmpConfig.Service.Normalize();
                    InitSettingsUI();
                }

                if (restoredHosts != null)
                    GlobalInstances.Controller.SetCustomHosts(restoredHosts);

                MessageBox.Show(
                    this,
                    Utils.T(
                        $"Backup restored (History entries imported: {histCount:N0}). Click OK to apply firewall & controller settings.",
                        $"Đã khôi phục bản sao lưu (đã nhập {histCount:N0} mục lịch sử). Nhấn Đồng ý để áp dụng cấu hình tường lửa & bộ điều khiển."),
                    Resources.Messages.TinyWall,
                    MessageBoxButtons.OK,
                    MessageBoxIcon.Information);
            }
            catch (Exception ex)
            {
                MessageBox.Show(this, Utils.T($"Restore failed: {ex.Message}", $"Khôi phục thất bại: {ex.Message}"), Resources.Messages.TinyWall, MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
        }

        private void btnImport_Click(object sender, EventArgs e)
        {
            ofd.Filter = string.Format(CultureInfo.CurrentCulture, "{0} (*.tws)|*.tws|{1} (*)|*", Resources.Messages.TinyWallSettingsFileFilter, Resources.Messages.AllFilesFileFilter);
            if (ofd.ShowDialog(this) == DialogResult.OK)
            {
                try
                {
                    TmpConfig = SerializationHelper.DeserializeFromFile(ofd.FileName, new ConfigContainer(), true);
                }
                catch
                {
                    // Fail import.
                    MessageBox.Show(this, Resources.Messages.ConfigurationImportError, Resources.Messages.TinyWall, MessageBoxButtons.OK, MessageBoxIcon.Error);
                    return;
                }

                InitSettingsUI();
                MessageBox.Show(this, Resources.Messages.ConfigurationHasBeenImported, Resources.Messages.TinyWall, MessageBoxButtons.OK, MessageBoxIcon.Information);
            }
        }

        private void btnExport_Click(object sender, EventArgs e)
        {
            ofd.Filter = string.Format(CultureInfo.CurrentCulture, "{0} (*.tws)|*.tws|{1} (*)|*", Resources.Messages.TinyWallSettingsFileFilter, Resources.Messages.AllFilesFileFilter);
            sfd.DefaultExt = "tws";
            if (sfd.ShowDialog(this) == DialogResult.OK)
            {
                SerializationHelper.SerializeToFile(this.TmpConfig, sfd.FileName);
                MessageBox.Show(this, Resources.Messages.ConfigurationHasBeenExported, Resources.Messages.TinyWallSettingsFileFilter, MessageBoxButtons.OK, MessageBoxIcon.Information);
            }
        }

        private void SettingsForm_Load(object sender, EventArgs e)
        {
#if DEBUG
            //DataCollection.StartProfile(ProfileLevel.Global, DataCollection.CurrentId);
#endif
            if (TmpConfig.Controller.SettingsFormWindowSize.Width != 0)
                this.Size = TmpConfig.Controller.SettingsFormWindowSize;
            if (TmpConfig.Controller.SettingsFormWindowLoc.X != 0)
            {
                this.Location = TmpConfig.Controller.SettingsFormWindowLoc;
                Utils.FixupFormPosition(this);
            }

            foreach (ColumnHeader col in listApplications.Columns)
            {
                if (ActiveConfig.Controller.SettingsFormAppListColumnWidths.TryGetValue((string)col.Tag, out int width))
                    col.Width = width;
            }

            Utils.SetDoubleBuffering(listApplications, true);
            listApplications.ListViewItemSorter = new ListViewItemComparer(0, IconList);
            tabControl1.SelectedIndex = TmpConfig.Controller.SettingsTabIndex;

            comboLanguages.Items.Add(new IdWithName("auto", "Automatic"));
            comboLanguages.Items.Add(new IdWithName("bg", "български"));
            comboLanguages.Items.Add(new IdWithName("cs", "Čeština"));
            comboLanguages.Items.Add(new IdWithName("de", "Deutsch"));
            comboLanguages.Items.Add(new IdWithName("en", "English"));
            comboLanguages.Items.Add(new IdWithName("es", "Español"));
            comboLanguages.Items.Add(new IdWithName("fr", "Français"));
            comboLanguages.Items.Add(new IdWithName("it", "Italiano"));
            comboLanguages.Items.Add(new IdWithName("he-IL", "עברית"));
            comboLanguages.Items.Add(new IdWithName("hu", "Magyar"));
            comboLanguages.Items.Add(new IdWithName("nl", "Nederlands"));
            comboLanguages.Items.Add(new IdWithName("pl", "Polski"));
            comboLanguages.Items.Add(new IdWithName("pt-BR", "Português Brasileiro"));
            comboLanguages.Items.Add(new IdWithName("ru", "Русский"));
            comboLanguages.Items.Add(new IdWithName("tr", "Türkçe"));
            comboLanguages.Items.Add(new IdWithName("ja", "日本語"));
            comboLanguages.Items.Add(new IdWithName("ko", "한국어"));
            comboLanguages.Items.Add(new IdWithName("uk", "Українська"));
            comboLanguages.Items.Add(new IdWithName("vi", "Tiếng Việt"));
            comboLanguages.Items.Add(new IdWithName("zh", "汉语"));

            comboUiTheme.Items.Add(new IdWithName("auto", Resources.Messages.UiThemeAuto));
            comboUiTheme.Items.Add(new IdWithName("light", Resources.Messages.UiThemeLight));
            comboUiTheme.Items.Add(new IdWithName("dark", Resources.Messages.UiThemeDark));

            lblVersion.Text = string.Format(CultureInfo.CurrentCulture, "{0} {1}", lblVersion.Text, Application.ProductVersion);

            InitSettingsUI();
            btnUpdate.Enabled = !Program.IsSelfHosted && !AppPaths.IsPortable;

#if DEBUG
            //          DataCollection.StopProfile(ProfileLevel.Global, DataCollection.CurrentId);
#endif

#if !DEBUG
            // TODO: Make submissions work
            btnSubmitAssoc.Visible = false;
#endif
            //            loadingDone.Value = true;
        }

        private void txtExceptionListFilter_TextChanged(object sender, EventArgs e)
        {
            ApplyExceptionFilter();
        }

        private void listApplications_ColumnClick(object sender, ColumnClickEventArgs e)
        {
            var oldSorter = (ListViewItemComparer)listApplications.ListViewItemSorter;
            var newSorter = new ListViewItemComparer(e.Column, IconList);
            if ((oldSorter != null) && (oldSorter.Column == newSorter.Column))
                newSorter.Ascending = !oldSorter.Ascending;

            listApplications.ListViewItemSorter = newSorter;
            RebuildExceptionsList();
        }

        private void chkEnableBlocklists_CheckedChanged(object sender, EventArgs e)
        {
            chkHostsBlocklist.Enabled = chkEnableBlocklists.Checked;
            chkBlockMalwarePorts.Enabled = chkEnableBlocklists.Checked;
        }

        private void lblLinkAttributions_LinkClicked(object sender, LinkLabelLinkClickedEventArgs e)
        {
            try
            {
                var psi = new ProcessStartInfo(Path.Combine(Path.GetDirectoryName(AppPaths.ExecutablePath), "doc", "Attributions.txt")) { UseShellExecute = true };
                Process.Start(psi)?.Dispose();
            }
            catch { }
        }

        private void SettingsForm_KeyDown(object sender, KeyEventArgs e)
        {
            if (listApplications.Focused && (e.KeyCode == Keys.Delete))
            {
                btnAppRemove_Click(btnAppRemove, EventArgs.Empty);
                e.Handled = true;
            }
        }

        private void SettingsForm_FormClosing(object sender, FormClosingEventArgs e)
        {
            TmpConfig.Controller.SettingsFormWindowSize = this.Size;
            TmpConfig.Controller.SettingsFormWindowLoc = this.Location;
            ActiveConfig.Controller.SettingsFormWindowSize = this.Size;
            ActiveConfig.Controller.SettingsFormWindowLoc = this.Location;

            TmpConfig.Controller.SettingsFormAppListColumnWidths.Clear();
            ActiveConfig.Controller.SettingsFormAppListColumnWidths.Clear();
            foreach (ColumnHeader col in listApplications.Columns)
            {
                TmpConfig.Controller.SettingsFormAppListColumnWidths.Add((string)col.Tag, col.Width);
                ActiveConfig.Controller.SettingsFormAppListColumnWidths.Add((string)col.Tag, col.Width);
            }

            ActiveConfig.Controller.Save();

            IconScanner.Dispose();
        }

        private void listApplications_RetrieveVirtualItem(object sender, RetrieveVirtualItemEventArgs e)
        {
            e.Item = FilteredExceptionItems[e.ItemIndex];
        }

        private void listApplications_VirtualItemsSelectionRangeChanged(object sender, ListViewVirtualItemsSelectionRangeChangedEventArgs e)
        {
            listApplications_SelectedIndexChanged(sender, EventArgs.Empty);
        }

        private void listApplications_SelectedIndexChanged(object sender, EventArgs e)
        {
            bool AnyItemSelected = listApplications.SelectedIndices.Count != 0;
            bool SingleItemSelected = listApplications.SelectedIndices.Count == 1;
            btnAppModify.Enabled = SingleItemSelected;
            btnAppRemove.Enabled = AnyItemSelected;
            btnSubmitAssoc.Enabled = AnyItemSelected;
        }

        private void btnGithub_Click(object sender, EventArgs e)
        {
            var psi = new ProcessStartInfo(@"https://github.com/pylorak/tinywall") { UseShellExecute = true };
            Process.Start(psi)?.Dispose();
        }
    }
}
