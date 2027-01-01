using Microsoft.Samples.TaskDialog;
using pylorak.Utilities;
using pylorak.Windows;
using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.Diagnostics.CodeAnalysis;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net;
using System.Threading;
using System.Windows.Forms;

namespace pylorak.TinyWall
{
    internal sealed partial class TinyWallController : ApplicationContext
    {
        private readonly MouseInterceptor MouseInterceptor = new();
        private readonly System.Threading.Timer UpdateTimer;
        private readonly System.Windows.Forms.Timer ServiceTimer;
        private readonly DateTime AppStarted = DateTime.Now;
        private readonly List<Form> ActiveForms = new();
        private ServerState FirewallState = new();

        // Traffic rate monitoring
        private readonly System.Threading.Timer TrafficTimer;
        private readonly TrafficRateMonitor TrafficMonitor = new();
        private bool TrafficRateVisible_ = true;
        private bool TrayMenuShowing_;

        private EventHandler<AnyEventArgs>? BalloonClickedCallback;
        private object? BalloonClickedCallbackArgument;
        [AllowNull]
        internal SynchronizationContext SyncCtx;

        private Hotkey? HotKeyWhitelistExecutable;
        private Hotkey? HotKeyWhitelistProcess;
        private Hotkey? HotKeyWhitelistWindow;

        private readonly CmdLineArgs StartupOpts;
        private readonly ToolStripMenuItem mnuDashboard;
        private readonly ToolStripMenuItem mnuModeWindowsFirewall;
        private readonly ToolStripMenuItem mnuScopePolicies;
        private readonly ToolStripMenuItem mnuInboundRules;
        private readonly ToolStripMenuItem mnuOutboundRules;
        private readonly ToolStripMenuItem mnuMoreTools;
        private readonly ToolStripMenuItem mnuProfiles;
        private readonly ToolStripMenuItem mnuPopups;
        private readonly ToolStripMenuItem mnuQuickAllow;
        private readonly ToolStripMenuItem mnuNotifyBlocked;
        private readonly ToolStripMenuItem mnuNotifyBlockedInbound;
        private readonly ToolStripMenuItem mnuMutedApps;
        private readonly ToolStripMenuItem mnuSnooze;
        private readonly ToolStripMenuItem mnuSnoozeCancel;
        private readonly System.Windows.Forms.Timer SnoozeTimer;
        private DateTime? SnoozeUntilUtc;
        private readonly System.Windows.Forms.Timer BlockMonitorTimer;
        private readonly HashSet<string> MutedBlockedApps = new(StringComparer.OrdinalIgnoreCase);
        private readonly List<FirewallLogEntry> PendingBlockedQueue = new();
        private readonly Dictionary<string, DateTime> RecentPopupCooldowns = new(StringComparer.OrdinalIgnoreCase);
        private readonly HashSet<string> HandledHashAlerts = new(StringComparer.OrdinalIgnoreCase);
        private DateTime LastBlockedNotifyWatermark = DateTime.Now;
        private DateTime PopupSnoozedUntilUtc = DateTime.MinValue;
        private bool BlockPromptActive;
        private bool FirstRunPortsDialogShown;
        private DashboardForm? OpenDashboardForm;

        private bool m_Locked;
        private bool Locked
        {
            get { return m_Locked; }
            set
            {
                m_Locked = value;
                FirewallState.Locked = value;
                if (m_Locked)
                {
                    mnuLock.Text = Resources.Messages.Unlock;
                    mnuLock.Visible = false;
                }
                else
                {
                    mnuLock.Text = Resources.Messages.Lock;
                    mnuLock.Visible = FirewallState.HasPassword;
                }
            }
        }

        public TinyWallController(CmdLineArgs opts)
        {
            this.StartupOpts = opts;

            ActiveConfig.Controller = ControllerSettings.Load();
            try
            {
                if (!ActiveConfig.Controller.Language.Equals("auto", StringComparison.InvariantCultureIgnoreCase))
                {
                    Thread.CurrentThread.CurrentUICulture = new CultureInfo(ActiveConfig.Controller.Language);
                    System.Windows.Forms.Application.CurrentCulture = Thread.CurrentThread.CurrentUICulture;
                }
                else
                {
                    Thread.CurrentThread.CurrentUICulture = Program.DefaultOsCulture;
                    System.Windows.Forms.Application.CurrentCulture = Program.DefaultOsCulture;
                }
            }
            catch { }

            InitializeComponent();

            mnuDashboard = new ToolStripMenuItem(Utils.T("Control Center (Dashboard)...", "Bảng điều khiển trung tâm (Dashboard)..."), Resources.Icons.firewall.ToBitmap());
            mnuDashboard.Font = new System.Drawing.Font(mnuDashboard.Font, System.Drawing.FontStyle.Bold);
            mnuDashboard.Click += (_, _) => ShowDashboard();
            int dashIdx = TrayMenu.Items.IndexOf(mnuMode);
            TrayMenu.Items.Insert((dashIdx >= 0) ? dashIdx : 2, mnuDashboard);

            mnuMode.DropDownItems.Remove(mnuModeAllowOutgoing);

            mnuModeWindowsFirewall = new ToolStripMenuItem(Utils.T("Disable Tinywall (Restore Default Firewall)", "Tắt TinyWall (Khôi phục tường lửa mặc định)"), Resources.Icons.shield_grey_small.ToBitmap());
            mnuModeWindowsFirewall.Click += mnuModeWindowsFirewall_Click;
            int disabledModeIdx = mnuMode.DropDownItems.IndexOf(mnuModeDisabled);
            mnuMode.DropDownItems.Insert((disabledModeIdx >= 0) ? (disabledModeIdx + 1) : mnuMode.DropDownItems.Count, mnuModeWindowsFirewall);

            mnuSnooze = new ToolStripMenuItem(Utils.T("Snooze Firewall (Auto-Restore)...", "Tạm tắt có hẹn giờ (Tự bật lại)..."), Resources.Icons.shield_grey_small.ToBitmap());
            mnuSnooze.DropDownItems.Add(Utils.T("Restore Windows Firewall — 5 mins", "Tạm dùng Windows Firewall — 5 phút"), null, (_, _) => StartSnooze(FirewallMode.WindowsFirewall, 5));
            mnuSnooze.DropDownItems.Add(Utils.T("Restore Windows Firewall — 15 mins", "Tạm dùng Windows Firewall — 15 phút"), null, (_, _) => StartSnooze(FirewallMode.WindowsFirewall, 15));
            mnuSnooze.DropDownItems.Add(Utils.T("Restore Windows Firewall — 30 mins", "Tạm dùng Windows Firewall — 30 phút"), null, (_, _) => StartSnooze(FirewallMode.WindowsFirewall, 30));
            mnuSnooze.DropDownItems.Add(new ToolStripSeparator());
            mnuSnooze.DropDownItems.Add(Utils.T("Disable Completely — 5 mins", "Tạm tắt hoàn toàn — 5 phút"), null, (_, _) => StartSnooze(FirewallMode.Disabled, 5));
            mnuSnooze.DropDownItems.Add(Utils.T("Disable Completely — 15 mins", "Tạm tắt hoàn toàn — 15 phút"), null, (_, _) => StartSnooze(FirewallMode.Disabled, 15));
            mnuSnooze.DropDownItems.Add(Utils.T("Learning Mode — 15 mins (Auto Normal)", "Chế độ Học (Learning) — 15 phút"), null, (_, _) => StartSnooze(FirewallMode.Learning, 15));
            mnuSnooze.DropDownItems.Add(new ToolStripSeparator());
            mnuSnoozeCancel = new ToolStripMenuItem(Utils.T("Cancel Snooze & Restore Normal Now", "Hủy hẹn giờ & bật lại Normal ngay"), Resources.Icons.shield_green_small.ToBitmap(), (_, _) => CancelSnoozeAndRestore());
            mnuSnoozeCancel.Enabled = false;
            mnuSnooze.DropDownItems.Add(mnuSnoozeCancel);
            int modeIdx = TrayMenu.Items.IndexOf(mnuMode);
            TrayMenu.Items.Insert((modeIdx >= 0) ? (modeIdx + 1) : 2, mnuSnooze);

            mnuManage.Text = Utils.T("Settings...", "Cài đặt hệ thống...");

            mnuProfiles = new ToolStripMenuItem(Utils.T("Network Profiles", "Hồ sơ mạng"), Resources.Icons.connections);
            TrayMenu.Items.Insert((modeIdx >= 0) ? (modeIdx + 2) : 3, mnuProfiles);

            mnuScopePolicies = new ToolStripMenuItem(Utils.T("LAN / Internet Policies (In / Out)", "Chính sách LAN / Internet (Vào / Ra)"), Resources.Icons.network_drive_small);
            TrayMenu.Items.Insert((modeIdx >= 0) ? (modeIdx + 3) : 4, mnuScopePolicies);

            mnuInboundRules = new ToolStripMenuItem(Utils.T("⬇ Inbound Rules...", "⬇ Inbound Rules (Chiều Vào)..."), Resources.Icons.shield_blue_small.ToBitmap());
            mnuInboundRules.Click += (_, _) => ShowBlockedManager(BlockedManagerForm.NAV_INBOUND);

            mnuOutboundRules = new ToolStripMenuItem(Utils.T("⬆ Outbound Rules...", "⬆ Outbound Rules (Chiều Ra)..."), Resources.Icons.shield_green_small.ToBitmap());
            mnuOutboundRules.Click += (_, _) => ShowBlockedManager(BlockedManagerForm.NAV_OUTBOUND);

            int connIdx = TrayMenu.Items.IndexOf(mnuConnections);
            TrayMenu.Items.Insert((connIdx >= 0) ? connIdx : 5, mnuInboundRules);
            TrayMenu.Items.Insert((connIdx >= 0) ? (connIdx + 1) : 6, mnuOutboundRules);

            // Consolidated "Popup Notifications (In/Out)" submenu
            mnuNotifyBlocked = new ToolStripMenuItem(Utils.T("⬆ Notify on Blocked Outbound (Out)", "⬆ Thông báo khi bị chặn Chiều Ra (Outbound)"));
            mnuNotifyBlocked.Click += mnuNotifyBlocked_Click;
            mnuNotifyBlockedInbound = new ToolStripMenuItem(Utils.T("⬇ Notify on Blocked Inbound (In)", "⬇ Thông báo khi bị chặn Chiều Vào (Inbound)"));
            mnuNotifyBlockedInbound.Click += mnuNotifyBlockedInbound_Click;
            mnuMutedApps = new ToolStripMenuItem(Utils.T("Muted Popup Apps (0)", "App đang tắt nhắc Popup (0)"));
            mnuPopups = new ToolStripMenuItem(Utils.T("Popup Alerts (In / Out)", "Thông báo Popup (Vào / Ra)"), Resources.Icons.info);
            mnuPopups.DropDownItems.AddRange(new ToolStripItem[]
            {
                mnuNotifyBlocked,
                mnuNotifyBlockedInbound,
                new ToolStripSeparator(),
                mnuMutedApps
            });

            // Consolidated "More Managers & Tools" submenu
            mnuMoreTools = new ToolStripMenuItem(Utils.T("More Managers && Tools", "Công cụ && Quản lý khác"), Resources.Icons.manage);
            var mnuHistory = new ToolStripMenuItem(Utils.T("Connection History...", "Lịch sử kết nối..."), Resources.Icons.connections, mnuHistory_Click);
            var mnuStats = new ToolStripMenuItem(Utils.T("Traffic && Block Statistics...", "Thống kê lưu lượng && chặn..."), Resources.Icons.info, (_, _) => ShowStatistics());
            var mnuLanMgr = new ToolStripMenuItem(Utils.T("LAN Manager && Remote Ports...", "Quản lý LAN && Cổng Remote..."), Resources.Icons.network_drive_small, mnuLanManager_Click);
            var mnuSched = new ToolStripMenuItem(Utils.T("Schedules (In/Out)...", "Lịch trình (Vào/Ra)..."), Resources.Icons.manage, (_, _) => ShowSchedules());
            var mnuBlkEdit = new ToolStripMenuItem(Utils.T("Edit Blocklists...", "Soạn thảo Blocklists..."), Resources.Icons.manage, mnuEditBlocklists_Click);
            var mnuIfKernel = new ToolStripMenuItem(Utils.T("Network Interfaces && Kernel Flags...", "Card mạng && Cờ Kernel..."), Resources.Icons.shield_red_small.ToBitmap(), (_, _) => ShowBlockedManager(BlockedManagerForm.NAV_KERNEL));
            var mnuTestSim = new ToolStripMenuItem(Utils.T("Test Rule Simulator...", "Kiểm tra kết nối (Test Rule)..."), Resources.Icons.info, (_, _) => ShowRuleSimulator());
            mnuMoreTools.DropDownItems.AddRange(new ToolStripItem[]
            {
                mnuHistory, mnuStats, new ToolStripSeparator(),
                mnuLanMgr, mnuSched, mnuBlkEdit, mnuIfKernel, new ToolStripSeparator(), mnuTestSim
            });

            // Move the 3 legacy Whitelist items into a clean single submenu without breaking Designer hotkeys,
            // and hide legacy Unblock LAN Traffic item from the tray menu
            TrayMenu.Items.Remove(mnuAllowLocalSubnet);
            TrayMenu.Items.Remove(toolStripMenuItem3);
            TrayMenu.Items.Remove(mnuEnableHostsBlocklist);
            TrayMenu.Items.Remove(mnuWhitelistByExecutable);
            TrayMenu.Items.Remove(mnuWhitelistByProcess);
            TrayMenu.Items.Remove(mnuWhitelistByWindow);

            mnuQuickAllow = new ToolStripMenuItem(Utils.T("Quick Whitelist (Hotkeys)", "Mở chặn nhanh (Whitelist)"), Resources.Icons.executable);
            mnuQuickAllow.DropDownItems.AddRange(new ToolStripItem[]
            {
                mnuWhitelistByExecutable, mnuWhitelistByProcess, mnuWhitelistByWindow
            });

            int sepBeforeQuitIdx = TrayMenu.Items.IndexOf(toolStripMenuItem5);
            int insertToolsAt = (sepBeforeQuitIdx >= 0) ? sepBeforeQuitIdx : TrayMenu.Items.Count;
            TrayMenu.Items.Insert(insertToolsAt, mnuPopups);
            TrayMenu.Items.Insert(insertToolsAt + 1, mnuQuickAllow);
            TrayMenu.Items.Insert(insertToolsAt + 2, mnuMoreTools);

            Utils.SetRightToLeft(TrayMenu);
            MouseInterceptor.MouseLButtonDown += new MouseInterceptor.MouseHookLButtonDown(MouseInterceptor_MouseLButtonDown);
            TrafficTimer = new System.Threading.Timer(TrafficTimerTick, null, Timeout.Infinite, Timeout.Infinite);
            UpdateTimer = new System.Threading.Timer(UpdateTimerTick, null, TimeSpan.FromMinutes(1), TimeSpan.FromMinutes(240));
            ServiceTimer = new System.Windows.Forms.Timer(components);
            SnoozeTimer = new System.Windows.Forms.Timer(components) { Interval = 5000 };
            SnoozeTimer.Tick += SnoozeTimer_Tick;
            BlockMonitorTimer = new System.Windows.Forms.Timer(components) { Interval = 3000 };
            BlockMonitorTimer.Tick += BlockMonitorTimer_Tick;

            System.Windows.Forms.Application.Idle += Application_Idle;
            using var p = Process.GetCurrentProcess();
            ProcessManager.WakeMessageQueues(p);
        }

        private void Application_Idle(object sender, EventArgs e)
        {
            if (SyncCtx == null)
            {
                SyncCtx = SynchronizationContext.Current;
                System.Windows.Forms.Application.Idle -= Application_Idle;
                InitController();
            }
        }

        private void TrayMenu_Closed(object sender, ToolStripDropDownClosedEventArgs e)
        {
            TrayMenuShowing = false;
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing && (components != null))
            {
                // Manually added
                HotKeyWhitelistExecutable?.Dispose();
                HotKeyWhitelistProcess?.Dispose();
                HotKeyWhitelistWindow?.Dispose();
                MouseInterceptor.Dispose();

                using (WaitHandle wh = new AutoResetEvent(false))
                {
                    UpdateTimer.Dispose(wh);
                    wh.WaitOne();
                }

                using (WaitHandle wh = new AutoResetEvent(false))
                {
                    TrafficTimer.Dispose(wh);
                    wh.WaitOne();
                }
                TrafficMonitor?.Dispose();

                components.Dispose();
                PathMapper.Instance.Dispose();
            }

            base.Dispose(disposing);
        }

        private void UpdateTimerTick(object state)
        {
            // This is an automatic update check in the background.
            // If we fail (for whatever reason, no internet, server down etc.), do it silently.
            try
            {
                if (ActiveConfig.Service.AutoUpdateCheck && !Program.IsSelfHosted && !AppPaths.IsPortable)
                {
                    UpdateModule? MainAppModule = FirewallState.Update?.GetModule(UpdateDescriptor.MODULE_NAME_MAINBIN);
                    if (MainAppModule is null)
                        return;

                    if (new Version(MainAppModule.ComponentVersion) > new Version(Application.ProductVersion))
                    {
                        Utils.Invoke(SyncCtx, (SendOrPostCallback)delegate (object o)
                        {
                            string prompt = string.Format(CultureInfo.CurrentCulture, pylorak.TinyWall.Resources.Messages.UpdateAvailableBubble, MainAppModule.ComponentVersion);
                            ShowBalloonTip(prompt, ToolTipIcon.Info, 5000, StartUpdate, MainAppModule.UpdateURL);
                        });
                    }
                }

                if (ActiveConfig.Service.Blocklists.EnableBlocklists && (ActiveConfig.Service.Blocklists.AutoUpdateIntervalHours > 0))
                    _ = BlocklistSyncHelper.SyncDueSubscriptionsAsync(this, forceAll: false);
            }
            catch { }
        }

        private void TrafficTimerTick(object? _)
        {
            if (!Monitor.TryEnter(TrafficTimer))
                return;

            try
            {
                TrafficMonitor.Update();
                TrafficRateVisible = true;
                UpdateTrafficRateText(TrafficMonitor.BytesReceivedPerSec, TrafficMonitor.BytesSentPerSec);
            }
            catch
            {
                TrafficRateVisible = false;
            }
            finally
            {
                Monitor.Exit(TrafficTimer);
            }
        }

        void UpdateTrafficRateText(long rxRate, long txRate)
        {
            if (TrayMenuShowing && TrafficRateVisible)
            {
                float KBytesRxPerSec = (float)rxRate / 1024;
                float KBytesTxPerSec = (float)txRate / 1024;
                float MBytesRxPerSec = KBytesRxPerSec / 1024;
                float MBytesTxPerSec = KBytesTxPerSec / 1024;

                string rxDisplay = (MBytesRxPerSec >= 1)
                    ? string.Format(CultureInfo.CurrentCulture, "{0:f} MiB/s", MBytesRxPerSec)
                    : string.Format(CultureInfo.CurrentCulture, "{0:f} KiB/s", KBytesRxPerSec);

                string txDisplay = (MBytesTxPerSec >= 1)
                    ? string.Format(CultureInfo.CurrentCulture, "{0:f} MiB/s", MBytesTxPerSec)
                    : string.Format(CultureInfo.CurrentCulture, "{0:f} KiB/s", KBytesTxPerSec);

                string trafficRateText = string.Format(CultureInfo.CurrentCulture, "{0}: {1}    {2}: {3}", Resources.Messages.TrafficIn, rxDisplay, Resources.Messages.TrafficOut, txDisplay);

                Utils.Invoke(TrayMenu, (MethodInvoker)delegate
                {
                    mnuTrafficRate.Text = trafficRateText;
                });
            }
        }

        private bool TrayMenuShowing
        {
            get => TrayMenuShowing_;
            set
            {
                TrayMenuShowing_ = value;

                // Update more often while visible
                if ((TrafficMonitor != null) && TrayMenuShowing_)
                {
                    bool stale = TrafficMonitor.SecondsSinceLastSample > 3.0;
                    if (stale)
                        TrafficMonitor.ResetBaseline();
                    TrafficTimerTick(null);
                    TrafficTimer.Change(stale ? 350 : 1000, 1000);
                }
                else
                    TrafficTimer.Change(Timeout.Infinite, Timeout.Infinite);
            }
        }

        private bool TrafficRateVisible
        {
            get => TrafficRateVisible_;
            set
            {
                if (value != TrafficRateVisible_)
                {
                    TrafficRateVisible_ = value;
                    Utils.Invoke(TrayMenu, (MethodInvoker)delegate
                    {
                        mnuTrafficRate.Visible = TrafficRateVisible_;
                        toolStripMenuItem1.Visible = TrafficRateVisible_;
                    });
                }
            }
        }

        private void StartUpdate(object sender, AnyEventArgs e)
        {
            Updater.StartUpdate();
        }

        void HotKeyWhitelistProcess_Pressed(object sender, HandledEventArgs e)
        {
            mnuWhitelistByProcess_Click(this, EventArgs.Empty);
        }

        void HotKeyWhitelistExecutable_Pressed(object sender, HandledEventArgs e)
        {
            mnuWhitelistByExecutable_Click(this, EventArgs.Empty);
        }

        void HotKeyWhitelistWindow_Pressed(object sender, HandledEventArgs e)
        {
            mnuWhitelistByWindow_Click(this, EventArgs.Empty);
        }

        private void mnuQuit_Click(object sender, EventArgs e)
        {
            Tray.Visible = false;
            ExitThread();
        }

        private void UpdateDisplay()
        {
            // Update UI based on current firewall mode
            string FirewallModeName = Resources.Messages.FirewallModeUnknown;
            switch (FirewallState.Mode)
            {
                case FirewallMode.Normal:
                    Tray.Icon = Resources.Icons.firewall;
                    mnuMode.Image = mnuModeNormal.Image;
                    FirewallModeName = Resources.Messages.FirewallModeNormal;
                    break;

                case FirewallMode.AllowOutgoing:
                    Tray.Icon = Resources.Icons.shield_red_small;
                    mnuMode.Image = Resources.Icons.shield_red_small.ToBitmap();
                    FirewallModeName = Resources.Messages.FirewallModeAllowOut;
                    break;

                case FirewallMode.BlockAll:
                    Tray.Icon = Resources.Icons.shield_yellow_small;
                    mnuMode.Image = mnuModeBlockAll.Image;
                    FirewallModeName = Resources.Messages.FirewallModeBlockAll;
                    break;

                case FirewallMode.LanOnly:
                    Tray.Icon = Resources.Icons.shield_yellow_small;
                    mnuMode.Image = Resources.Icons.network_drive_small;
                    FirewallModeName = Utils.T("LAN Only (Internet In & Out Blocked)", "Chỉ mạng LAN (Chặn Internet Vào & Ra)");
                    break;

                case FirewallMode.Disabled:
                    Tray.Icon = Resources.Icons.shield_grey_small;
                    mnuMode.Image = mnuModeDisabled.Image;
                    FirewallModeName = Resources.Messages.FirewallModeDisabled;
                    break;

                case FirewallMode.WindowsFirewall:
                    Tray.Icon = Resources.Icons.shield_grey_small;
                    mnuMode.Image = mnuModeWindowsFirewall.Image;
                    FirewallModeName = Utils.T("Disabled (Default Firewall)", "Đã tắt (Dùng tường lửa mặc định)");
                    break;

                case FirewallMode.Learning:
                    Tray.Icon = Resources.Icons.shield_blue_small;
                    mnuMode.Image = mnuModeLearn.Image;
                    FirewallModeName = Resources.Messages.FirewallModeLearn;
                    break;

                case FirewallMode.Unknown:
                    Tray.Icon = Resources.Icons.shield_grey_small;
                    mnuMode.Image = mnuModeDisabled.Image;
                    FirewallModeName = Resources.Messages.FirewallModeUnknown;
                    break;
            }

            string trayText = string.Format(CultureInfo.CurrentCulture, "TinyWall\r\n{0}: {1}",
                Resources.Messages.Mode, FirewallModeName);
            if (SnoozeUntilUtc.HasValue)
            {
                TimeSpan rem = SnoozeUntilUtc.Value - DateTime.UtcNow;
                if (rem.TotalSeconds > 0)
                    trayText += $"\r\n[Snooze: {Math.Max(1, (int)Math.Ceiling(rem.TotalMinutes))}m]";
            }
            if (trayText.Length > 63)
                trayText = trayText.Substring(0, 63);
            Tray.Text = trayText;
            mnuSnoozeCancel.Enabled = SnoozeUntilUtc.HasValue;

            // Find out if we are locked and if we have a password
            this.Locked = FirewallState.Locked;

            mnuEnableHostsBlocklist.Checked = ActiveConfig.Service.Blocklists.EnableBlocklists;
            mnuNotifyBlocked.Checked = ActiveConfig.Controller.NotifyOnBlockedApp;
            mnuNotifyBlockedInbound.Checked = ActiveConfig.Controller.NotifyOnBlockedInbound;
            UpdateProfilesTrayMenu();
            UpdateScopePoliciesTrayMenu();
            UpdateMutedAppsTrayMenu();
            UpdateBlockMonitorTimer();
            RefreshDashboardIfOpen();
        }

        private void UpdateScopePoliciesTrayMenu()
        {
            mnuScopePolicies.DropDownItems.Clear();
            var prof = ActiveConfig.Service.ActiveProfile;

            var itLanIn = new ToolStripMenuItem(Utils.T("⬇ Block LAN Inbound (Keep RDP 3389)", "⬇ Chặn LAN chiều Vào (giữ RDP 3389)"))
            {
                Checked = prof.BlockLanInboundKeepRdp
            };
            itLanIn.Click += (_, _) => ApplyDirectionalScopePolicies(blockLanInKeepRdp: !prof.BlockLanInboundKeepRdp);

            var itInetIn = new ToolStripMenuItem(Utils.T("⬇ Block Internet Inbound (Keep RDP 3389)", "⬇ Chặn Internet chiều Vào (giữ RDP 3389)"))
            {
                Checked = prof.BlockInternetInboundKeepRdp
            };
            itInetIn.Click += (_, _) => ApplyDirectionalScopePolicies(blockInetInKeepRdp: !prof.BlockInternetInboundKeepRdp);

            var itLanOutEx = new ToolStripMenuItem(Utils.T("⬆ Block LAN Outbound (Keep Rule Exceptions)", "⬆ Chặn LAN chiều Ra (có ngoại lệ theo Rule)"))
            {
                Checked = prof.LanOutboundBlockPolicy == OutboundBlockScopePolicy.BlockWithExceptions
            };
            itLanOutEx.Click += (_, _) => ApplyDirectionalScopePolicies(
                lanOut: prof.LanOutboundBlockPolicy == OutboundBlockScopePolicy.BlockWithExceptions
                    ? OutboundBlockScopePolicy.Default
                    : OutboundBlockScopePolicy.BlockWithExceptions);

            var itLanOutStrict = new ToolStripMenuItem(Utils.T("⬆ Block LAN Outbound (Strict Block All)", "⬆ Chặn LAN chiều Ra (Chặn hết)"))
            {
                Checked = prof.LanOutboundBlockPolicy == OutboundBlockScopePolicy.BlockStrict
            };
            itLanOutStrict.Click += (_, _) => ApplyDirectionalScopePolicies(
                lanOut: prof.LanOutboundBlockPolicy == OutboundBlockScopePolicy.BlockStrict
                    ? OutboundBlockScopePolicy.Default
                    : OutboundBlockScopePolicy.BlockStrict);

            var itInetOutEx = new ToolStripMenuItem(Utils.T("⬆ Block Internet Outbound (Keep Rule Exceptions)", "⬆ Chặn Internet chiều Ra (có ngoại lệ theo Rule)"))
            {
                Checked = prof.InternetOutboundBlockPolicy == OutboundBlockScopePolicy.BlockWithExceptions
            };
            itInetOutEx.Click += (_, _) => ApplyDirectionalScopePolicies(
                inetOut: prof.InternetOutboundBlockPolicy == OutboundBlockScopePolicy.BlockWithExceptions
                    ? OutboundBlockScopePolicy.Default
                    : OutboundBlockScopePolicy.BlockWithExceptions);

            var itInetOutStrict = new ToolStripMenuItem(Utils.T("⬆ Block Internet Outbound (Strict Block All)", "⬆ Chặn Internet chiều Ra (Chặn hết)"))
            {
                Checked = prof.InternetOutboundBlockPolicy == OutboundBlockScopePolicy.BlockStrict
            };
            itInetOutStrict.Click += (_, _) => ApplyDirectionalScopePolicies(
                inetOut: prof.InternetOutboundBlockPolicy == OutboundBlockScopePolicy.BlockStrict
                    ? OutboundBlockScopePolicy.Default
                    : OutboundBlockScopePolicy.BlockStrict);

            mnuScopePolicies.DropDownItems.AddRange(new ToolStripItem[]
            {
                itLanIn, itInetIn,
                new ToolStripSeparator(),
                itLanOutEx, itLanOutStrict,
                new ToolStripSeparator(),
                itInetOutEx, itInetOutStrict
            });
        }

        internal void ApplyDirectionalScopePolicies(
            bool? blockLanInKeepRdp = null,
            bool? blockInetInKeepRdp = null,
            OutboundBlockScopePolicy? lanOut = null,
            OutboundBlockScopePolicy? inetOut = null)
        {
            if (!EnsureUnlockedServer())
                return;

            LoadSettingsFromServer();
            var confCopy = Utils.DeepClone(ActiveConfig.Service);
            var prof = confCopy.ActiveProfile;
            if (blockLanInKeepRdp.HasValue) prof.BlockLanInboundKeepRdp = blockLanInKeepRdp.Value;
            if (blockInetInKeepRdp.HasValue) prof.BlockInternetInboundKeepRdp = blockInetInKeepRdp.Value;
            if (lanOut.HasValue) prof.LanOutboundBlockPolicy = lanOut.Value;
            if (inetOut.HasValue) prof.InternetOutboundBlockPolicy = inetOut.Value;

            ApplyFirewallSettings(confCopy);
            UpdateDisplay();
        }

        private void UpdateProfilesTrayMenu()
        {
            mnuProfiles.DropDownItems.Clear();
            string active = ActiveConfig.Service.ActiveProfileName ?? string.Empty;
            mnuProfiles.Text = Utils.T($"Network Profiles ({active})", $"Hồ sơ mạng ({active})");

            foreach (var p in ActiveConfig.Service.Profiles)
            {
                string profName = p.ProfileName;
                var item = new ToolStripMenuItem(profName)
                {
                    Checked = string.Equals(profName, active, StringComparison.OrdinalIgnoreCase)
                };
                item.Click += (_, _) => SwitchActiveProfile(profName);
                mnuProfiles.DropDownItems.Add(item);
            }

            mnuProfiles.DropDownItems.Add(new ToolStripSeparator());
            mnuProfiles.DropDownItems.Add(
                Utils.T("Manage Profiles && Auto-Switch...", "Quản lý Hồ sơ && Tự động chuyển..."),
                Resources.Icons.connections,
                (_, _) => ShowProfilesManager());
        }

        private void UpdateMutedAppsTrayMenu()
        {
            mnuMutedApps.DropDownItems.Clear();
            var list = GetMutedBlockedApps();
            mnuMutedApps.Text = Utils.T($"Muted Popup Apps ({list.Count})", $"App tắt nhắc Popup ({list.Count})");
            mnuMutedApps.Enabled = list.Count > 0;
            if (list.Count == 0)
            {
                mnuMutedApps.DropDownItems.Add(new ToolStripMenuItem(Utils.T("(none)", "(trống)")) { Enabled = false });
                return;
            }

            foreach (string appPath in list)
            {
                string label = Utils.T($"Unmute: {Path.GetFileName(appPath)}  ({appPath})", $"Bỏ tắt nhắc: {Path.GetFileName(appPath)}  ({appPath})");
                string captured = appPath;
                mnuMutedApps.DropDownItems.Add(label, null, (_, _) => UnmuteBlockedApp(captured));
            }

            mnuMutedApps.DropDownItems.Add(new ToolStripSeparator());
            mnuMutedApps.DropDownItems.Add(
                Utils.T("Unmute All Apps", "Bỏ tắt nhắc tất cả ứng dụng"),
                null,
                (_, _) => ClearMutedBlockedApps());
        }

        private void RefreshDashboardIfOpen()
        {
            if ((OpenDashboardForm != null) && !OpenDashboardForm.IsDisposed)
                OpenDashboardForm.RefreshState();
        }

        private void StartSnooze(FirewallMode tempMode, int minutes)
        {
            if (!EnsureUnlockedServer())
                return;

            SetMode(tempMode, clearSnooze: false);
            SnoozeUntilUtc = DateTime.UtcNow.AddMinutes(minutes);
            SnoozeTimer.Start();
            UpdateDisplay();
            ShowBalloonTip(
                Utils.T($"Temporary mode active for {minutes} minutes. TinyWall will automatically restore Normal protection afterward.",
                        $"Đã chuyển sang chế độ tạm thời trong {minutes} phút. TinyWall sẽ tự bật lại bảo vệ Normal khi hết giờ."),
                ToolTipIcon.Info);
        }

        private void CancelSnoozeAndRestore()
        {
            if (!EnsureUnlockedServer())
                return;

            SnoozeUntilUtc = null;
            SnoozeTimer.Stop();
            SetMode(FirewallMode.Normal);
            UpdateDisplay();
        }

        private void SnoozeTimer_Tick(object? sender, EventArgs e)
        {
            if (!SnoozeUntilUtc.HasValue)
            {
                SnoozeTimer.Stop();
                return;
            }

            if (DateTime.UtcNow >= SnoozeUntilUtc.Value)
            {
                SnoozeUntilUtc = null;
                SnoozeTimer.Stop();
                SetMode(FirewallMode.Normal);
                UpdateDisplay();
                ShowBalloonTip(
                    Utils.T("Snooze timer expired. TinyWall Normal protection has been restored.",
                            "Hết thời gian tạm tắt (Snooze). TinyWall đã tự khôi phục bảo vệ Normal."),
                    ToolTipIcon.Info);
            }
            else
            {
                UpdateDisplay();
            }
        }

        private void SetMode(FirewallMode mode, bool clearSnooze = true)
        {
            if (clearSnooze && SnoozeUntilUtc.HasValue)
            {
                SnoozeUntilUtc = null;
                SnoozeTimer.Stop();
            }
            MessageType resp = GlobalInstances.Controller.SwitchFirewallMode(mode);
            string usermsg = mode switch
            {
                FirewallMode.Normal => Resources.Messages.TheFirewallIsNowOperatingAsRecommended,
                FirewallMode.AllowOutgoing => Resources.Messages.TheFirewallIsNowAllowsOutgoingConnections,
                FirewallMode.BlockAll => Resources.Messages.TheFirewallIsNowBlockingAllInAndOut,
                FirewallMode.LanOnly => Utils.T("TinyWall is now blocking all Internet traffic In & Out (LAN Only mode).", "TinyWall hiện đang chặn toàn bộ lưu lượng Internet Vào & Ra (chế độ Chỉ mạng LAN)."),
                FirewallMode.Disabled => Resources.Messages.TheFirewallIsNowDisabled,
                FirewallMode.WindowsFirewall => Utils.T("Tinywall is now disabled. Default Windows Firewall is restored.", "TinyWall đã tắt. Tường lửa mặc định của Windows đã được khôi phục."),
                FirewallMode.Learning => Resources.Messages.TheFirewallIsNowLearning,
                _ => string.Empty
            };

            switch (resp)
            {
                case MessageType.MODE_SWITCH:
                    FirewallState.Mode = mode;
                    ShowBalloonTip(usermsg, ToolTipIcon.Info);
                    break;
                default:
                    DefaultPopups(resp);
                    break;
            }
        }

        private void mnuModeDisabled_Click(object sender, EventArgs e)
        {
            if (!EnsureUnlockedServer())
                return;

            SetMode(FirewallMode.Disabled);
            UpdateDisplay();
        }

        private void mnuModeWindowsFirewall_Click(object? sender, EventArgs e)
        {
            if (!EnsureUnlockedServer())
                return;

            SetMode(FirewallMode.WindowsFirewall);
            UpdateDisplay();
        }

        private void mnuModeNormal_Click(object sender, EventArgs e)
        {
            if (!EnsureUnlockedServer())
                return;

            SetMode(FirewallMode.Normal);
            UpdateDisplay();
        }

        private void mnuModeBlockAll_Click(object sender, EventArgs e)
        {
            if (!EnsureUnlockedServer())
                return;

            SetMode(FirewallMode.BlockAll);
            UpdateDisplay();
        }

        private void mnuAllowOutgoing_Click(object sender, EventArgs e)
        {
            if (!EnsureUnlockedServer())
                return;

            SetMode(FirewallMode.AllowOutgoing);
            UpdateDisplay();
        }

        // Returns true if the local copy of the settings have been updated.
        private bool LoadSettingsFromServer()
        {
            return LoadSettingsFromServer(out bool _, false);
        }

        // Returns true if the local copy of the settings have been updated.
        private bool LoadSettingsFromServer(out bool comError, bool force = false)
        {
            Guid inChangeset = force ? Guid.Empty : GlobalInstances.ClientChangeset;
            Guid outChangeset = inChangeset;
            MessageType ret = GlobalInstances.Controller.GetServerConfig(out ServerConfiguration? config, out ServerState? state, ref outChangeset);

            comError = (MessageType.COM_ERROR == ret);
            bool updated = (inChangeset != outChangeset);

            if (MessageType.GET_SETTINGS == ret)
            {
                // Update our config based on what we received
                GlobalInstances.ClientChangeset = outChangeset;
                if (config is not null)
                    ActiveConfig.Service = config;
                if (state is not null)
                    FirewallState = state;
            }
            else
            {
                ActiveConfig.Controller = new ControllerSettings();
                ActiveConfig.Service = new ServerConfiguration { ActiveProfileName = Resources.Messages.Default };
            }

            // See if there is a new notification for the client
            for (int i = 0; i < FirewallState.ClientNotifs.Count; ++i)
            {
                switch (FirewallState.ClientNotifs[i])
                {
                    case MessageType.DATABASE_UPDATED:
                        LoadDatabase();
                        break;
                }
            }
            FirewallState.ClientNotifs.Clear();

            if (updated)
                UpdateDisplay();

            CheckHashGuardAlerts();

            return updated;
        }

        private void CheckHashGuardAlerts()
        {
            if ((FirewallState.HashGuardAlerts == null) || (FirewallState.HashGuardAlerts.Count == 0))
                return;

            foreach (string alert in FirewallState.HashGuardAlerts.ToArray())
            {
                if (!HandledHashAlerts.Add(alert))
                    continue;

                string[] parts = alert.Split('|');
                if (parts.Length < 3)
                    continue;

                string exePath = parts[0];
                string expectedHash = parts[1];
                string actualHash = parts[2];

                string msg = Utils.T(
                    $"Executable Hash Guard blocked a modified application (In & Out):\r\n\r\n" +
                    $"File: {exePath}\r\n" +
                    $"Expected SHA-256: {expectedHash}\r\n" +
                    $"Current SHA-256: {actualHash}\r\n\r\n" +
                    $"Did you intentionally update this application? Click YES to trust the new SHA-256 hash and unblock, or NO to keep it blocked (In & Out).",
                    $"Hash Guard đã chặn cả chiều Vào & Ra của một ứng dụng bị thay đổi tệp thực thi:\r\n\r\n" +
                    $"Tệp: {exePath}\r\n" +
                    $"SHA-256 kỳ vọng: {expectedHash}\r\n" +
                    $"SHA-256 hiện tại: {actualHash}\r\n\r\n" +
                    $"Bạn có chủ động cập nhật ứng dụng này không? Nhấn YES để tin cậy mã SHA-256 mới và bỏ chặn, hoặc NO để tiếp tục chặn (Vào & Ra).");

                if (MessageBox.Show(msg, Utils.T("TinyWall - Hash Guard Security Alert", "TinyWall - Cảnh báo bảo mật Hash Guard"), MessageBoxButtons.YesNo, MessageBoxIcon.Warning) == DialogResult.Yes)
                {
                    if (EnsureUnlockedServer())
                    {
                        var confCopy = Utils.DeepClone(ActiveConfig.Service);
                        foreach (var ex in confCopy.ActiveProfile.AppExceptions)
                        {
                            if (ex.Subject is ExecutableSubject exeSubj
                                && string.Equals(exeSubj.ExecutablePath, exePath, StringComparison.OrdinalIgnoreCase))
                            {
                                exeSubj.ExpectedSha256 = actualHash;
                            }
                        }
                        ApplyFirewallSettings(confCopy);
                    }
                }
            }
        }

        private void TrayMenu_Opening(object sender, CancelEventArgs e)
        {
            e.Cancel = false;
            if (FirewallState.Mode == FirewallMode.Unknown)
            {
                if (!TinyWallDoctor.IsServiceRunning(Utils.LOG_ID_GUI, false))
                {
                    ShowBalloonTip(Resources.Messages.TheTinyWallServiceIsUnavailable, ToolTipIcon.Error, 10000);
                    e.Cancel = true;
                }
            }

            TrayMenuShowing = true;

            this.Locked = GlobalInstances.Controller.IsServerLocked;
            UpdateDisplay();
        }

        private void mnuWhitelistByExecutable_Click(object sender, EventArgs e)
        {
            if (FlashIfOpen(typeof(SettingsForm)))
                return;

            if (!EnsureUnlockedServer())
                return;

            using var dummy = new Form();
            try
            {
                ActiveForms.Add(dummy);
                if (ofd.ShowDialog() != System.Windows.Forms.DialogResult.OK)
                    return;
            }
            finally
            {
                ActiveForms.Remove(dummy);
            }

            var subj = new ExecutableSubject(PathMapper.Instance.ConvertPathIgnoreErrors(ofd.FileName, PathFormat.Win32));
            AddExceptions(GlobalInstances.AppDatabase.GetExceptionsForApp(subj, true, out _));
        }

        public void WhitelistProcesses(List<ProcessInfo> list)
        {
            var exceptions = new List<FirewallExceptionV3>();
            foreach (var sel in list)
            {
                if (string.IsNullOrEmpty(sel.Path))
                    continue;

                var subjects = new List<ExceptionSubject>();
                if (sel.Package.HasValue)
                    subjects.Add(new AppContainerSubject(sel.Package.Value));
                else if (sel.Services.Count > 0)
                {
                    foreach (var srv in sel.Services)
                        subjects.Add(new ServiceSubject(sel.Path, srv));
                }
                else
                    subjects.Add(new ExecutableSubject(sel.Path));

                foreach (var subj in subjects)
                {
                    // Check if we already have an exception for this subject
                    bool found = false;
                    foreach (var ex in exceptions)
                    {
                        if (ex.Subject.Equals(subj))
                        {
                            found = true;
                            break;
                        }
                    }
                    if (found)
                        continue;

                    // Try to recognize app based on this file
                    exceptions.AddRange(GlobalInstances.AppDatabase.GetExceptionsForApp(subj, true, out _));
                }
            }

            AddExceptions(exceptions);
        }

        private void mnuWhitelistByProcess_Click(object sender, EventArgs e)
        {
            if (FlashIfOpen(typeof(SettingsForm)))
                return;

            if (!EnsureUnlockedServer())
                return;

            var selection = new List<ProcessInfo>();
            ProcessSelectAction chosenAction = ProcessSelectAction.Whitelist;
            using (var pf = new ProcessesForm(true))
            {
                try
                {
                    ActiveForms.Add(pf);

                    if (pf.ShowDialog(null) == DialogResult.Cancel)
                        return;

                    selection.AddRange(pf.Selection);
                    chosenAction = pf.SelectedAction;
                }
                finally
                {
                    ActiveForms.Remove(pf);
                }
            }

            if (chosenAction == ProcessSelectAction.HardBlock
                || chosenAction == ProcessSelectAction.AllowOutOnly
                || chosenAction == ProcessSelectAction.AllowInOnly
                || chosenAction == ProcessSelectAction.BlockOutOnly
                || chosenAction == ProcessSelectAction.BlockInOnly)
            {
                bool allowAct = chosenAction == ProcessSelectAction.AllowOutOnly || chosenAction == ProcessSelectAction.AllowInOnly;
                RuleDirection actDir = (chosenAction == ProcessSelectAction.AllowOutOnly || chosenAction == ProcessSelectAction.BlockOutOnly)
                    ? RuleDirection.Out
                    : ((chosenAction == ProcessSelectAction.AllowInOnly || chosenAction == ProcessSelectAction.BlockInOnly) ? RuleDirection.In : RuleDirection.InOut);

                var dirExceptions = new List<FirewallExceptionV3>();
                foreach (var sel in selection)
                {
                    if (string.IsNullOrEmpty(sel.Path))
                        continue;

                    ExceptionSubject subj = sel.Package.HasValue
                        ? new AppContainerSubject(sel.Package.Value)
                        : (sel.Services.Count > 0
                            ? new ServiceSubject(sel.Path, sel.Services.First())
                            : new ExecutableSubject(sel.Path));

                    if (!dirExceptions.Any(ex => ex.Subject.Equals(subj)))
                        dirExceptions.Add(Utils.BuildDirectionalAppException(subj, allowAct, actDir));
                }
                AddExceptions(dirExceptions, false);
            }
            else if ((chosenAction == ProcessSelectAction.DetailedRule) && (selection.Count == 1))
            {
                var sel = selection[0];
                if (string.IsNullOrEmpty(sel.Path))
                    return;

                ExceptionSubject subj = sel.Package.HasValue
                    ? new AppContainerSubject(sel.Package.Value)
                    : (sel.Services.Count > 0
                        ? new ServiceSubject(sel.Path, sel.Services.First())
                        : new ExecutableSubject(sel.Path));

                using var rf = new RuleListEditorForm(new FirewallExceptionV3(subj, new RuleListPolicy()), preserveSubject: true);
                if (rf.ShowDialog(null) == DialogResult.OK)
                    AddExceptions(new List<FirewallExceptionV3> { rf.EditedException }, false);
            }
            else
            {
                WhitelistProcesses(selection);
            }
        }

        internal TwMessage ApplyFirewallSettings(ServerConfiguration srvConfig, bool showUI = true)
        {
            if (!EnsureUnlockedServer(showUI))
                return TwMessageLocked.Instance;

            var resp = GlobalInstances.Controller.SetServerConfig(srvConfig, GlobalInstances.ClientChangeset);
            switch (resp.Type)
            {
                case MessageType.PUT_SETTINGS:
                    var respArgs = (TwMessagePutSettings)resp;
                    if (respArgs.State is not null)
                        FirewallState = respArgs.State;
                    ActiveConfig.Service = respArgs.Config;
                    GlobalInstances.ClientChangeset = respArgs.Changeset;
                    if (showUI)
                    {
                        if (respArgs.Warning)
                            ShowBalloonTip(Resources.Messages.SettingHaveChangedRetry, ToolTipIcon.Warning);
                        else if (!ActiveConfig.Controller.SuppressRuleChangeBalloon)
                            ShowBalloonTip(Resources.Messages.TheFirewallSettingsHaveBeenUpdated, ToolTipIcon.Info);
                    }
                    break;
                case MessageType.RESPONSE_ERROR:
                    if (showUI)
                        ShowBalloonTip(Resources.Messages.CouldNotApplySettingsInternalError, ToolTipIcon.Warning);
                    break;
                default:
                    if (showUI)
                        DefaultPopups(resp.Type);
                    LoadSettingsFromServer();
                    break;
            }

            return resp;
        }

        private void DefaultPopups(MessageType op)
        {
            switch (op)
            {
                default:
                    ShowBalloonTip(Resources.Messages.Success, ToolTipIcon.Info);
                    break;
                case MessageType.RESPONSE_ERROR:
                    ShowBalloonTip(Resources.Messages.OperationFailed, ToolTipIcon.Error);
                    break;
                case MessageType.RESPONSE_LOCKED:
                    ShowBalloonTip(Resources.Messages.TinyWallIsCurrentlyLocked, ToolTipIcon.Warning);
                    break;
                case MessageType.COM_ERROR:
                    ShowBalloonTip(Resources.Messages.CommunicationWithTheServiceError, ToolTipIcon.Error);
                    break;
            }
        }

        public bool FlashIfOpen(Type formType)
        {
            foreach (var openForm in ActiveForms)
            {
                if (openForm.GetType() == formType)
                {
                    openForm.Activate();
                    openForm.BringToFront();
                    WindowFlasher.Flash(openForm.Handle, 2);
                    return true;
                }
            }

            return false;
        }
        public bool FlashIfOpen(Form frm)
        {
            return FlashIfOpen(frm.GetType());
        }

        private void mnuManage_Click(object sender, EventArgs e)
        {
            if (!EnsureUnlockedServer())
                return;

            // The settings form should not be used with other windows at the same time
            var blockingModal = ActiveForms.FirstOrDefault(f => f is not DashboardForm);
            if (blockingModal != null)
            {
                FlashIfOpen(blockingModal);
                return;
            }

            LoadSettingsFromServer();

            bool openDetailedManager = false;
            using var sf = new SettingsForm(Utils.DeepClone(ActiveConfig.Service), Utils.DeepClone(ActiveConfig.Controller));
            ActiveForms.Add(sf);
            try
            {
                if (sf.ShowDialog() == System.Windows.Forms.DialogResult.OK)
                {
                    openDetailedManager = sf.OpenDetailedManagerRequested;
                    var oldLang = ActiveConfig.Controller.Language;

                    // Save settings
                    ActiveConfig.Controller = sf.TmpConfig.Controller;
                    ActiveConfig.Controller.Save();
                    ApplyFirewallSettings(sf.TmpConfig.Service);

                    // Handle password change request
                    string? newPassword = sf.NewPassword;
                    if (newPassword is not null)
                    {
                        // If the new password is empty, we do not hash it because an empty password
                        // is a special value signalizing the non-existence of a password.
                        MessageType resp = GlobalInstances.Controller.SetPassphrase(string.IsNullOrEmpty(newPassword) ? string.Empty : Hasher.HashString(newPassword));
                        if (resp != MessageType.SET_PASSPHRASE)
                        {
                            // Only display a popup for setting the password if it did not succeed
                            DefaultPopups(resp);
                            return;
                        }
                        else
                        {
                            // If the operation is successfull, do not report anything as we will be setting
                            // the other settings too and we want to avoid multiple popups.
                            FirewallState.HasPassword = !string.IsNullOrEmpty(newPassword);
                        }
                    }

                    if (oldLang != ActiveConfig.Controller.Language)
                    {
                        Program.RestartOnQuit = true;
                        ExitThread();
                    }
                }
                else
                {
                    openDetailedManager = sf.OpenDetailedManagerRequested;
                }
            }
            finally
            {
                ActiveForms.Remove(sf);
                ApplyControllerSettings();
                UpdateDisplay();
            }

            if (openDetailedManager && !Program.RestartOnQuit)
                ShowBlockedManager(0);
        }

        private void mnuWhitelistByWindow_Click(object sender, EventArgs e)
        {
            if (!EnsureUnlockedServer())
                return;

            if (!MouseInterceptor.IsStarted)
            {
                MouseInterceptor.Start();
                ShowBalloonTip(Resources.Messages.ClickOnAWindowWhitelisting, ToolTipIcon.Info);
            }
            else
            {
                MouseInterceptor.Stop();
                ShowBalloonTip(Resources.Messages.WhitelistingCancelled, ToolTipIcon.Info);
            }
        }

        internal void MouseInterceptor_MouseLButtonDown(int x, int y)
        {
            // So, this looks crazy, doesn't it?
            // Call a method in a parallel thread just so that it can be called
            // on this same thread again?
            //
            // The point is, the body will execute on this same thread *after* this procedure
            // has terminated. We want this procedure to terminate before
            // calling MouseInterceptor.Dispose() or else it will lock up our UI thread for a 
            // couple of seconds. It will lock up because we are currently running in a hook procedure,
            // and MouseInterceptor.Dispose() unhooks us while we are running.
            // This apparently brings Windows temporarily to its knees. Anyway, starting
            // another thread that will invoke the body on our own thread again makes sure that the hook
            // has terminated by the time we unhook it, resolving all our problems.

            ThreadPool.QueueUserWorkItem((WaitCallback)delegate (object state)
            {
                Utils.Invoke(SyncCtx, (SendOrPostCallback)delegate (object o)
                {
                    MouseInterceptor.Stop();

                    var pid = Utils.GetPidUnderCursor(x, y);
                    var exePath = Utils.GetPathOfProcessUseTwService(pid, GlobalInstances.Controller);
                    var packageList = new UwpPackageList();
                    var package = packageList.FindPackageForProcess(pid);

                    ExceptionSubject subj;
                    if (package.HasValue && packageList.IsAppContainerApp(package.Value))
                    {
                        subj = new AppContainerSubject(package.Value);
                    }
                    else if (string.IsNullOrEmpty(exePath))
                    {
                        ShowBalloonTip(Resources.Messages.CannotGetExecutablePathWhitelisting, ToolTipIcon.Error);
                        return;
                    }
                    else
                    {
                        subj = new ExecutableSubject(exePath);
                    }

                    AddExceptions(GlobalInstances.AppDatabase.GetExceptionsForApp(subj, true, out _));
                });
            });
        }

        // Called when a user double-clicks on a popup to edit the most recent exception
        private void EditRecentException(object sender, AnyEventArgs e)
        {
            using var f = new ApplicationExceptionForm((FirewallExceptionV3)e.Arg!);
            if (f.ShowDialog() == DialogResult.Cancel)
                return;

            // Add exceptions, along with other files that belong to this app
            AddExceptions(f.ExceptionSettings, false);
        }

        internal void AddExceptions(List<FirewallExceptionV3> list, bool showEditUi = true)
        {
            if (list.Count == 0)
                // Nothing to do
                return;

            LoadSettingsFromServer();

            bool single = (list.Count == 1);

            if (single && ActiveConfig.Controller.AskForExceptionDetails && showEditUi)
            {
                using var f = new ApplicationExceptionForm(list[0]);
                if (f.ShowDialog() == DialogResult.Cancel)
                    return;

                list.Clear();
                list.AddRange(f.ExceptionSettings);
                single = (list.Count == 1);
            }

            if (ActiveConfig.Service.EnableExeHashGuard)
            {
                foreach (var ex in list)
                {
                    if ((ex.Subject is ExecutableSubject exeSubj) && string.IsNullOrEmpty(exeSubj.ExpectedSha256))
                        exeSubj.ExpectedSha256 = exeSubj.ComputeCurrentSha256();
                }
            }

            ServerConfiguration confCopy = Utils.DeepClone(ActiveConfig.Service);
            confCopy.ActiveProfile.AddExceptions(list);

            if (!single)
            {
                ApplyFirewallSettings(confCopy, true);
                return;
            }

            var resp = ApplyFirewallSettings(confCopy, false);
            switch (resp.Type)
            {
                case MessageType.PUT_SETTINGS:
                    var respArgs = (TwMessagePutSettings)resp;
                    if (respArgs.Warning)
                    {
                        // We tell the user to re-do his changes to the settings to prevent overwriting the wrong configuration.
                        ShowBalloonTip(Resources.Messages.SettingHaveChangedRetry, ToolTipIcon.Warning);
                    }
                    else if (!ActiveConfig.Controller.SuppressRuleChangeBalloon)
                    {
                        bool signedAndValid = false;
                        if (list[0].Subject is ExecutableSubject exesub)
                            signedAndValid = exesub.IsSigned && exesub.CertValid;

                        if (signedAndValid)
                            ShowBalloonTip(string.Format(CultureInfo.CurrentCulture, Resources.Messages.FirewallRulesForRecognizedChanged, list[0].Subject.ToString()), ToolTipIcon.Info, 5000, EditRecentException, Utils.DeepClone(list[0]));
                        else
                            ShowBalloonTip(string.Format(CultureInfo.CurrentCulture, Resources.Messages.FirewallRulesForUnrecognizedChanged, list[0].Subject.ToString()), ToolTipIcon.Info, 5000, EditRecentException, Utils.DeepClone(list[0]));
                    }
                    break;
                case MessageType.RESPONSE_ERROR:
                    ShowBalloonTip(string.Format(CultureInfo.CurrentCulture, Resources.Messages.CouldNotWhitelistProcess, list[0].Subject.ToString()), ToolTipIcon.Warning);
                    break;
                default:
                    DefaultPopups(resp.Type);
                    LoadSettingsFromServer();
                    break;
            }
        }

        internal bool EnsureUnlockedServer(bool showUi = true)
        {
            Locked = GlobalInstances.Controller.IsServerLocked;
            if (!Locked)
                return true;

            using var pf = new PasswordForm();
            pf.BringToFront();
            pf.Activate();
            if (pf.ShowDialog() == DialogResult.OK)
            {
                MessageType resp = GlobalInstances.Controller.TryUnlockServer(pf.PassHash);
                switch (resp)
                {
                    case MessageType.UNLOCK:
                        this.Locked = false;
                        return true;
                    case MessageType.RESPONSE_ERROR:
                        if (showUi)
                            ShowBalloonTip(Resources.Messages.UnlockFailed, ToolTipIcon.Error);
                        break;
                    default:
                        if (showUi)
                            DefaultPopups(resp);
                        break;
                }
            }

            return false;
        }

        private void mnuLock_Click(object sender, EventArgs e)
        {
            MessageType lockResp = GlobalInstances.Controller.LockServer();
            if ((lockResp == MessageType.LOCK) || (lockResp == MessageType.RESPONSE_LOCKED))
            {
                this.Locked = true;
            }

            UpdateDisplay();
        }

        private void mnuAllowLocalSubnet_Click(object sender, EventArgs e)
        {
            if (!EnsureUnlockedServer())
                return;

            LoadSettingsFromServer();

            // Copy, so that settings are not changed if they cannot be saved
            ServerConfiguration confCopy = Utils.DeepClone(ActiveConfig.Service);
            confCopy.ActiveProfile.AllowLocalSubnet = !mnuAllowLocalSubnet.Checked;
            ApplyFirewallSettings(confCopy);

            mnuAllowLocalSubnet.Checked = ActiveConfig.Service.ActiveProfile.AllowLocalSubnet;
        }

        private void mnuEnableHostsBlocklist_Click(object sender, EventArgs e)
        {
            if (!EnsureUnlockedServer())
                return;

            LoadSettingsFromServer();

            // Copy, so that settings are not changed if they cannot be saved
            ServerConfiguration confCopy = Utils.DeepClone(ActiveConfig.Service);
            confCopy.Blocklists.EnableBlocklists = !mnuEnableHostsBlocklist.Checked;
            ApplyFirewallSettings(confCopy);

            mnuEnableHostsBlocklist.Checked = ActiveConfig.Service.Blocklists.EnableBlocklists;
        }

        private void ShowBalloonTip(string msg, ToolTipIcon icon, int period_ms = 5000, EventHandler<AnyEventArgs>? balloonClicked = null, object? handlerArg = null)
        {
            BalloonClickedCallback = balloonClicked;
            BalloonClickedCallbackArgument = handlerArg;
            Tray.ShowBalloonTip(period_ms, "TinyWall", msg, icon);
            Thread.Sleep(500);
        }

        private static void SetHotkey(System.ComponentModel.ComponentResourceManager resman, ref Hotkey? hk, HandledEventHandler hkCallback, Keys keyCode, ToolStripMenuItem menu, string mnuName)
        {
            if (ActiveConfig.Controller.EnableGlobalHotkeys)
            {   // enable hotkey
                if (hk == null)
                {
                    hk = new Hotkey(keyCode, true, true, false, false);
                    hk.Pressed += hkCallback;
                    hk.Register();
                    resman.ApplyResources(menu, mnuName);
                }
            }
            else
            {   // disable hotkey
                hk?.Dispose();
                hk = null;
                menu.ShortcutKeyDisplayString = string.Empty;
            }
        }

        private void UpdateBlockMonitorTimer()
        {
            bool shouldRun = (ActiveConfig.Controller.NotifyOnBlockedApp || ActiveConfig.Controller.NotifyOnBlockedInbound)
                && ((FirewallState.Mode == FirewallMode.Normal) || (FirewallState.Mode == FirewallMode.AllowOutgoing));
            if (BlockMonitorTimer.Enabled != shouldRun)
            {
                if (shouldRun)
                    LastBlockedNotifyWatermark = DateTime.Now;
                BlockMonitorTimer.Enabled = shouldRun;
            }
        }

        private void mnuNotifyBlocked_Click(object? sender, EventArgs e)
        {
            ActiveConfig.Controller.NotifyOnBlockedApp = !ActiveConfig.Controller.NotifyOnBlockedApp;
            ActiveConfig.Controller.Save();
            mnuNotifyBlocked.Checked = ActiveConfig.Controller.NotifyOnBlockedApp;
            UpdateBlockMonitorTimer();
        }

        private void mnuNotifyBlockedInbound_Click(object? sender, EventArgs e)
        {
            ActiveConfig.Controller.NotifyOnBlockedInbound = !ActiveConfig.Controller.NotifyOnBlockedInbound;
            ActiveConfig.Controller.Save();
            mnuNotifyBlockedInbound.Checked = ActiveConfig.Controller.NotifyOnBlockedInbound;
            UpdateBlockMonitorTimer();
        }

        private static string ExtractNormalizedRemoteIp(byte[]? ipBytes)
        {
            if (ipBytes == null)
                return string.Empty;
            var addr = new IPAddress(ipBytes);
            if (addr.IsIPv4MappedToIPv6)
                addr = addr.MapToIPv4();
            if (IPAddress.IsLoopback(addr) || addr.Equals(IPAddress.Any) || addr.Equals(IPAddress.IPv6Any))
                return string.Empty;
            return addr.ToString();
        }

        private static bool ListContainsToken(string? list, string token)
        {
            if (string.IsNullOrWhiteSpace(list) || string.IsNullOrWhiteSpace(token))
                return false;
            foreach (string part in list!.Split(new[] { ',', ';' }, StringSplitOptions.RemoveEmptyEntries))
            {
                if (string.Equals(part.Trim(), token, StringComparison.OrdinalIgnoreCase))
                    return true;
            }
            return false;
        }

        private static bool ShouldSuppressPopupByExistingRule(FirewallLogEntry entry, string remoteIpStr, int targetPort)
        {
            var profile = ActiveConfig.Service.ActiveProfile;
            string portStr = (targetPort > 0) ? targetPort.ToString(CultureInfo.InvariantCulture) : string.Empty;

            if (!string.IsNullOrEmpty(entry.AppPath) && !string.Equals(entry.AppPath, "System", StringComparison.OrdinalIgnoreCase))
            {
                foreach (var ex in profile.AppExceptions)
                {
                    if (ex.Disabled)
                        continue;

                    string? exPath = (ex.Subject as ExecutableSubject)?.ExecutablePath ?? (ex.Subject as ServiceSubject)?.ExecutablePath;
                    if (string.IsNullOrEmpty(exPath) || !string.Equals(exPath, entry.AppPath, StringComparison.OrdinalIgnoreCase))
                        continue;

                    if (ex.Policy.PolicyType == PolicyType.HardBlock || ex.Policy.PolicyType == PolicyType.Unrestricted)
                        return true;

                    if (ex.Policy is TcpUdpPolicy tp)
                    {
                        if ((entry.Direction == RuleDirection.Out) && ((tp.AllowedRemoteTcpConnectPorts == "*") || (tp.AllowedRemoteUdpConnectPorts == "*")))
                            return true;
                        if ((entry.Direction == RuleDirection.In) && ((tp.AllowedLocalTcpListenerPorts == "*") || (tp.AllowedLocalUdpListenerPorts == "*")))
                            return true;
                    }
                    else if (ex.Policy is RuleListPolicy rp)
                    {
                        string localPortStr = (entry.LocalPort > 0) ? entry.LocalPort.ToString(CultureInfo.InvariantCulture) : string.Empty;
                        foreach (var r in rp.Rules)
                        {
                            if ((r.Direction != RuleDirection.InOut) && (r.Direction != entry.Direction))
                                continue;
                            bool ipMatch = string.IsNullOrEmpty(r.RemoteAddresses) || (!string.IsNullOrEmpty(remoteIpStr) && ListContainsToken(r.RemoteAddresses, remoteIpStr));
                            bool localMatch = string.IsNullOrEmpty(r.LocalPorts) || (!string.IsNullOrEmpty(localPortStr) && ListContainsToken(r.LocalPorts, localPortStr));
                            bool remoteMatch = string.IsNullOrEmpty(r.RemotePorts) || (!string.IsNullOrEmpty(portStr) && ListContainsToken(r.RemotePorts, portStr));
                            if (ipMatch && localMatch && remoteMatch)
                                return true;
                        }
                    }
                }
            }

            foreach (var lr in profile.LanRules)
            {
                if (!lr.Enabled)
                    continue;
                LanRuleAction act = (entry.Direction == RuleDirection.In) ? lr.InboundAction : lr.OutboundAction;
                if (act == LanRuleAction.Default)
                    continue;
                bool addrMatch = string.Equals(lr.Address, "*", StringComparison.Ordinal)
                    || (!string.IsNullOrEmpty(remoteIpStr) && ListContainsToken(lr.Address, remoteIpStr));
                string lrPorts = (entry.Direction == RuleDirection.In) ? lr.InboundPorts : lr.OutboundPorts;
                bool portMatch = string.IsNullOrWhiteSpace(lrPorts) || (!string.IsNullOrEmpty(portStr) && ListContainsToken(lrPorts, portStr));
                if (addrMatch && portMatch)
                    return true;
            }

            if (ActiveConfig.Service.Blocklists.EnableBlocklists)
            {
                if (!string.IsNullOrEmpty(remoteIpStr) && ListContainsToken(ActiveConfig.Service.Blocklists.CustomBlockedIps, remoteIpStr))
                    return true;
                if (!string.IsNullOrEmpty(portStr) && ListContainsToken(ActiveConfig.Service.Blocklists.CustomBlockedPorts, portStr))
                    return true;
            }

            return false;
        }

        private void BlockMonitorTimer_Tick(object? sender, EventArgs e)
        {
            bool hasModalOpen = ActiveForms.Any(f => f is not DashboardForm);
            if (BlockPromptActive || (!ActiveConfig.Controller.NotifyOnBlockedApp && !ActiveConfig.Controller.NotifyOnBlockedInbound) || hasModalOpen)
                return;
            if (DateTime.UtcNow < PopupSnoozedUntilUtc)
                return;
            if (ActiveConfig.Controller.SuppressPopupsInFullscreen && Utils.IsUserInFullscreenOrBusy())
                return;

            try
            {
                var logResp = GlobalInstances.Controller.BeginReadFwLog().Response;
                var entries = pylorak.TinyWall.Controller.EndReadFwLog(logResp);

                DateTime newestTs = LastBlockedNotifyWatermark;
                DateTime now = DateTime.Now;
                foreach (var entry in entries)
                {
                    if (entry.Timestamp > newestTs)
                        newestTs = entry.Timestamp;

                    if ((entry.Event != FirewallLogEvent.ClassifyDrop) || (entry.Timestamp <= LastBlockedNotifyWatermark))
                        continue;

                    if (entry.Direction == RuleDirection.Out)
                    {
                        if (!ActiveConfig.Controller.NotifyOnBlockedApp)
                            continue;
                        if (string.IsNullOrEmpty(entry.AppPath) || string.Equals(entry.AppPath, "System", StringComparison.OrdinalIgnoreCase))
                            continue;
                    }
                    else if (entry.Direction == RuleDirection.In)
                    {
                        if (!ActiveConfig.Controller.NotifyOnBlockedInbound)
                            continue;
                    }
                    else
                    {
                        continue;
                    }

                    if (!string.IsNullOrEmpty(entry.AppPath) && MutedBlockedApps.Contains(entry.AppPath!))
                        continue;

                    string remoteIpStr = ExtractNormalizedRemoteIp(entry.RemoteIp);
                    int targetPort = (entry.Direction == RuleDirection.In) ? entry.LocalPort : entry.RemotePort;
                    string sig = $"{entry.AppPath}|{entry.Direction}|{remoteIpStr}|{targetPort}";
                    if (RecentPopupCooldowns.TryGetValue(sig, out DateTime lastShown) && ((now - lastShown) < TimeSpan.FromSeconds(60)))
                        continue;

                    if (ShouldSuppressPopupByExistingRule(entry, remoteIpStr, targetPort))
                        continue;

                    if (!PendingBlockedQueue.Any(q => BuildEntrySignature(q).Equals(sig, StringComparison.OrdinalIgnoreCase)))
                    {
                        PendingBlockedQueue.Add(entry);
                        if (PendingBlockedQueue.Count > 25)
                            PendingBlockedQueue.RemoveAt(0);
                    }
                }

                LastBlockedNotifyWatermark = newestTs;
                if (PendingBlockedQueue.Count == 0)
                    return;

                ShowPendingPopupQueueLoop();
            }
            catch { }
        }

        private static string BuildEntrySignature(FirewallLogEntry entry)
        {
            string remoteIpStr = ExtractNormalizedRemoteIp(entry.RemoteIp);
            int targetPort = (entry.Direction == RuleDirection.In) ? entry.LocalPort : entry.RemotePort;
            return $"{entry.AppPath}|{entry.Direction}|{remoteIpStr}|{targetPort}";
        }

        private void PurgeResolvedQueueEntries()
        {
            for (int i = PendingBlockedQueue.Count - 1; i >= 0; --i)
            {
                var e = PendingBlockedQueue[i];
                if (!string.IsNullOrEmpty(e.AppPath) && MutedBlockedApps.Contains(e.AppPath!))
                {
                    PendingBlockedQueue.RemoveAt(i);
                    continue;
                }
                string ipStr = ExtractNormalizedRemoteIp(e.RemoteIp);
                int port = (e.Direction == RuleDirection.In) ? e.LocalPort : e.RemotePort;
                if (ShouldSuppressPopupByExistingRule(e, ipStr, port))
                    PendingBlockedQueue.RemoveAt(i);
            }
        }

        private void ShowPendingPopupQueueLoop()
        {
            if (BlockPromptActive || (PendingBlockedQueue.Count == 0))
                return;

            PurgeResolvedQueueEntries();
            if (PendingBlockedQueue.Count == 0)
                return;

            BlockPromptActive = true;
            try
            {
                int idx = PendingBlockedQueue.Count - 1;
                while ((PendingBlockedQueue.Count > 0) && !BlockPromptActive.Equals(false))
                {
                    if (idx >= PendingBlockedQueue.Count)
                        idx = PendingBlockedQueue.Count - 1;
                    if (idx < 0)
                        idx = 0;

                    var candidate = PendingBlockedQueue[idx];
                    string candSig = BuildEntrySignature(candidate);
                    RecentPopupCooldowns[candSig] = DateTime.Now;
                    if (RecentPopupCooldowns.Count > 256)
                        RecentPopupCooldowns.Clear();

                    using var dlg = new BlockNotifyForm(candidate, manualMode: false, explicitServiceName: null, queueIndex: idx, queueCount: PendingBlockedQueue.Count, currentMode: FirewallState.Mode);
                    dlg.ShowDialog();

                    if (dlg.Decision == BlockPromptDecision.QueuePrev)
                    {
                        idx = Math.Max(0, idx - 1);
                        continue;
                    }
                    if (dlg.Decision == BlockPromptDecision.QueueNext)
                    {
                        idx = Math.Min(PendingBlockedQueue.Count - 1, idx + 1);
                        continue;
                    }
                    if ((dlg.Decision == BlockPromptDecision.Dismiss) || (dlg.Decision == BlockPromptDecision.Snooze2Minutes) || (dlg.Decision == BlockPromptDecision.OpenRulesManager))
                    {
                        PendingBlockedQueue.Clear();
                        if (dlg.Decision != BlockPromptDecision.Dismiss)
                        {
                            ApplyBlockPromptDecision(
                                candidate,
                                dlg.Decision,
                                dlg.CustomRuleIsAllow,
                                dlg.SelectedScope,
                                dlg.SelectedDirection,
                                dlg.SelectedTargetPort,
                                dlg.SelectedPortIsLocal,
                                dlg.BuildTargetSubject(candidate.AppPath ?? string.Empty));
                        }
                        break;
                    }

                    PendingBlockedQueue.RemoveAt(idx);
                    ApplyBlockPromptDecision(
                        candidate,
                        dlg.Decision,
                        dlg.CustomRuleIsAllow,
                        dlg.SelectedScope,
                        dlg.SelectedDirection,
                        dlg.SelectedTargetPort,
                        dlg.SelectedPortIsLocal,
                        dlg.BuildTargetSubject(candidate.AppPath ?? string.Empty));

                    PurgeResolvedQueueEntries();
                }
            }
            finally
            {
                BlockPromptActive = false;
                RefreshDashboardIfOpen();
            }
        }

        private void AddOrUpdateLanIpRule(string address, Protocol proto, bool applyIn, bool applyOut, LanRuleAction action, string portStr, string note)
        {
            if (string.IsNullOrWhiteSpace(address) || (!applyIn && !applyOut))
                return;

            LoadSettingsFromServer();
            var confCopy = Utils.DeepClone(ActiveConfig.Service);

            bool exists = confCopy.ActiveProfile.LanRules.Exists(r =>
                r.Enabled
                && string.Equals(r.Address, address, StringComparison.OrdinalIgnoreCase)
                && (r.Protocol == proto)
                && (!applyIn || ((r.InboundAction == action) && string.Equals(r.InboundPorts ?? string.Empty, portStr ?? string.Empty, StringComparison.Ordinal)))
                && (!applyOut || ((r.OutboundAction == action) && string.Equals(r.OutboundPorts ?? string.Empty, portStr ?? string.Empty, StringComparison.Ordinal))));

            if (exists)
                return;

            var rule = new LanIpRule(address)
            {
                Enabled = true,
                Protocol = proto,
                InboundAction = applyIn ? action : LanRuleAction.Default,
                InboundPorts = applyIn ? (portStr ?? string.Empty) : string.Empty,
                OutboundAction = applyOut ? action : LanRuleAction.Default,
                OutboundPorts = applyOut ? (portStr ?? string.Empty) : string.Empty,
                Note = note
            };
            confCopy.ActiveProfile.LanRules.Add(rule);
            ApplyFirewallSettings(confCopy);
        }

        private void AddAppRuleListEntries(ExceptionSubject subj, RuleAction action, RuleDirection dir, Protocol proto, string? remoteIp, string? portStr, bool forceLocalPort, string namePrefix)
        {
            var rpol = new RuleListPolicy();
            if ((dir == RuleDirection.InOut) && !string.IsNullOrEmpty(portStr))
            {
                var rIn = new RuleDef(Guid.NewGuid(), FilterGroup.User, $"{namePrefix} (In)", subj, action, RuleDirection.In, proto, 0)
                {
                    LocalPorts = portStr,
                    RemoteAddresses = string.IsNullOrEmpty(remoteIp) ? null : remoteIp
                };
                var rOut = new RuleDef(Guid.NewGuid(), FilterGroup.User, $"{namePrefix} (Out)", subj, action, RuleDirection.Out, proto, 0)
                {
                    RemoteAddresses = string.IsNullOrEmpty(remoteIp) ? null : remoteIp
                };
                if (forceLocalPort) rOut.LocalPorts = portStr;
                else rOut.RemotePorts = portStr;
                rpol.Rules.Add(rIn);
                rpol.Rules.Add(rOut);
            }
            else
            {
                var rule = new RuleDef(Guid.NewGuid(), FilterGroup.User, namePrefix, subj, action, dir, proto, 0)
                {
                    RemoteAddresses = string.IsNullOrEmpty(remoteIp) ? null : remoteIp
                };
                if (!string.IsNullOrEmpty(portStr))
                {
                    if (forceLocalPort || (dir == RuleDirection.In))
                        rule.LocalPorts = portStr;
                    else
                        rule.RemotePorts = portStr;
                }
                rpol.Rules.Add(rule);
            }

            AddExceptions(new List<FirewallExceptionV3> { new FirewallExceptionV3(subj, rpol) }, false);
        }

        private void AllowAppTcpUdpDirection(ExceptionSubject subj, bool allowIn, bool allowOut)
        {
            var pol = new TcpUdpPolicy(false);
            if (allowIn)
            {
                pol.AllowedLocalTcpListenerPorts = "*";
                pol.AllowedLocalUdpListenerPorts = "*";
            }
            if (allowOut)
            {
                pol.AllowedRemoteTcpConnectPorts = "*";
                pol.AllowedRemoteUdpConnectPorts = "*";
            }
            AddExceptions(new List<FirewallExceptionV3> { new FirewallExceptionV3(subj, pol) }, false);
        }

        internal void OpenRuleBuilderForEntry(FirewallLogEntry entry, Form? owner = null, string? explicitServiceName = null)
        {
            using var dlg = new BlockNotifyForm(entry, manualMode: true, explicitServiceName: explicitServiceName, queueIndex: 0, queueCount: 1, currentMode: FirewallState.Mode);
            dlg.ShowDialog(owner);
            ApplyBlockPromptDecision(
                entry,
                dlg.Decision,
                dlg.CustomRuleIsAllow,
                dlg.SelectedScope,
                dlg.SelectedDirection,
                dlg.SelectedTargetPort,
                dlg.SelectedPortIsLocal,
                dlg.BuildTargetSubject(entry.AppPath ?? string.Empty));
        }

        internal void AddIpsToCustomBlocklist(IEnumerable<string> ips)
        {
            if (!EnsureUnlockedServer())
                return;

            LoadSettingsFromServer();
            var confCopy = Utils.DeepClone(ActiveConfig.Service);
            confCopy.Blocklists.EnableBlocklists = true;

            var existing = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var merged = new List<string>();
            foreach (var part in (confCopy.Blocklists.CustomBlockedIps ?? string.Empty).Split(new[] { ',', ';', '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries))
            {
                string trimmed = part.Trim();
                if ((trimmed.Length > 0) && existing.Add(trimmed))
                    merged.Add(trimmed);
            }
            foreach (string ip in ips)
            {
                string trimmed = (ip ?? string.Empty).Trim();
                if ((trimmed.Length > 0) && existing.Add(trimmed))
                    merged.Add(trimmed);
            }

            confCopy.Blocklists.CustomBlockedIps = string.Join(",", merged);
            ApplyFirewallSettings(confCopy);
        }

        internal void AddIpsWithDirection(IEnumerable<string> ips, bool allow, RuleDirection dir, string? notePrefix = null)
        {
            if (!EnsureUnlockedServer())
                return;

            if (!allow && dir == RuleDirection.InOut)
            {
                AddIpsToCustomBlocklist(ips);
                return;
            }

            LoadSettingsFromServer();
            var confCopy = Utils.DeepClone(ActiveConfig.Service);
            LanRuleAction act = allow ? LanRuleAction.Allow : LanRuleAction.Block;
            string dirBadge = Utils.FormatDirectionBadge(dir);
            foreach (string rawIp in ips)
            {
                if (!LanIpRule.TryNormalizeAddress(rawIp ?? string.Empty, out string norm) || string.IsNullOrEmpty(norm))
                    continue;
                confCopy.ActiveProfile.LanRules.Add(new LanIpRule(norm)
                {
                    Enabled = true,
                    Protocol = Protocol.Any,
                    InboundAction = (dir == RuleDirection.In || dir == RuleDirection.InOut) ? act : LanRuleAction.Default,
                    OutboundAction = (dir == RuleDirection.Out || dir == RuleDirection.InOut) ? act : LanRuleAction.Default,
                    Note = string.IsNullOrEmpty(notePrefix) ? $"{act} IP ({dirBadge})" : $"{notePrefix} ({dirBadge})"
                });
            }
            ApplyFirewallSettings(confCopy);
        }

        private void ApplyBlockPromptDecision(
            FirewallLogEntry entry,
            BlockPromptDecision decision,
            bool isAllow,
            PopupRuleScope scope,
            RuleDirection selectedDir,
            int customPort = 0,
            bool customPortIsLocal = false,
            ExceptionSubject? customSubject = null)
        {
            if (decision == BlockPromptDecision.Dismiss)
                return;

            if (decision == BlockPromptDecision.OpenRulesManager)
            {
                ShowBlockedManager();
                return;
            }

            if (decision == BlockPromptDecision.IgnoreApp)
            {
                if (!string.IsNullOrEmpty(entry.AppPath))
                    MutedBlockedApps.Add(entry.AppPath!);
                return;
            }

            if (decision == BlockPromptDecision.Snooze2Minutes)
            {
                PopupSnoozedUntilUtc = DateTime.UtcNow.AddMinutes(2);
                return;
            }

            if (!EnsureUnlockedServer())
                return;

            string remoteIpStr = ExtractNormalizedRemoteIp(entry.RemoteIp);
            RuleDirection connDir = (entry.Direction == RuleDirection.In) ? RuleDirection.In : RuleDirection.Out;
            int targetPort = (customPort > 0) ? customPort : ((connDir == RuleDirection.In) ? entry.LocalPort : entry.RemotePort);
            bool portIsLocal = (customPort > 0) ? customPortIsLocal : (connDir == RuleDirection.In);
            string portStr = (targetPort > 0) ? targetPort.ToString(CultureInfo.InvariantCulture) : string.Empty;
            Protocol proto = ((entry.Protocol == Protocol.TCP) || (entry.Protocol == Protocol.UDP)) ? entry.Protocol : Protocol.TcpUdp;
            bool hasValidApp = !string.IsNullOrEmpty(entry.AppPath) && !string.Equals(entry.AppPath, "System", StringComparison.OrdinalIgnoreCase);
            ExceptionSubject? subj = customSubject ?? (hasValidApp ? new ExecutableSubject(entry.AppPath!) : null);
            string appTag = hasValidApp
                ? ((subj is ServiceSubject ss) ? $"{Path.GetFileName(entry.AppPath!)}[{ss.ServiceName}]" : Path.GetFileName(entry.AppPath!))
                : "System";

            if (decision == BlockPromptDecision.AllowCurrentDirOnly)
            {
                if (subj != null)
                {
                    var exDir = Utils.BuildDirectionalAppException(subj, allow: true, connDir);
                    AddExceptions(new List<FirewallExceptionV3> { exDir }, false);
                }
                return;
            }

            if (decision == BlockPromptDecision.BlockCurrentDirOnly)
            {
                if (subj != null)
                {
                    var exDir = Utils.BuildDirectionalAppException(subj, allow: false, connDir);
                    AddExceptions(new List<FirewallExceptionV3> { exDir }, false);
                }
                return;
            }

            if (decision == BlockPromptDecision.AllowAll)
            {
                if (subj != null)
                    AddExceptions(GlobalInstances.AppDatabase.GetExceptionsForApp(subj, false, out _), false);
                return;
            }

            if (decision == BlockPromptDecision.Allow5Minutes)
            {
                if (subj != null)
                {
                    var ex5 = new FirewallExceptionV3(subj, new TcpUdpPolicy(true)) { Timer = AppExceptionTimer.For_5_Minutes };
                    AddExceptions(new List<FirewallExceptionV3> { ex5 }, false);
                }
                return;
            }

            if (decision == BlockPromptDecision.HardBlock)
            {
                if (subj != null)
                    AddExceptions(new List<FirewallExceptionV3> { new FirewallExceptionV3(subj, HardBlockPolicy.Instance) }, false);
                return;
            }

            if (decision != BlockPromptDecision.ApplyCustomRule)
                return;

            RuleAction ruleAction = isAllow ? RuleAction.Allow : RuleAction.Block;
            LanRuleAction lanAction = isAllow ? LanRuleAction.Allow : LanRuleAction.Block;
            string actTag = isAllow ? "Allow" : "Block";
            bool applyIn = (selectedDir == RuleDirection.In) || (selectedDir == RuleDirection.InOut);
            bool applyOut = (selectedDir == RuleDirection.Out) || (selectedDir == RuleDirection.InOut);

            switch (scope)
            {
                case PopupRuleScope.App:
                    if (subj == null)
                        return;
                    if (isAllow)
                    {
                        if (selectedDir == RuleDirection.InOut)
                            AddExceptions(GlobalInstances.AppDatabase.GetExceptionsForApp(subj, false, out _), false);
                        else
                            AllowAppTcpUdpDirection(subj, allowIn: applyIn, allowOut: applyOut);
                    }
                    else
                    {
                        if (selectedDir == RuleDirection.InOut)
                            AddExceptions(new List<FirewallExceptionV3> { new FirewallExceptionV3(subj, HardBlockPolicy.Instance) }, false);
                        else
                            AddAppRuleListEntries(subj, RuleAction.Block, selectedDir, Protocol.Any, null, null, false, $"Popup Block App ({selectedDir})");
                    }
                    break;

                case PopupRuleScope.Ip:
                    if (!string.IsNullOrEmpty(remoteIpStr))
                        AddOrUpdateLanIpRule(remoteIpStr, Protocol.Any, applyIn, applyOut, lanAction, string.Empty, $"Popup {actTag} IP ({selectedDir}, {appTag})");
                    break;

                case PopupRuleScope.Port:
                    if (!string.IsNullOrEmpty(portStr))
                    {
                        if (portIsLocal && applyOut)
                            AddAppRuleListEntries(GlobalSubject.Instance, ruleAction, selectedDir, proto, null, portStr, true, $"Popup {actTag} LocalPort :{portStr}");
                        else
                            AddOrUpdateLanIpRule("*", proto, applyIn, applyOut, lanAction, portStr, $"Popup {actTag} Port {portStr} ({selectedDir})");
                    }
                    break;

                case PopupRuleScope.AppAndIp:
                    if ((subj != null) && !string.IsNullOrEmpty(remoteIpStr))
                        AddAppRuleListEntries(subj, ruleAction, selectedDir, Protocol.Any, remoteIpStr, null, false, $"Popup {actTag} App+IP {remoteIpStr}");
                    break;

                case PopupRuleScope.AppAndPort:
                    if ((subj != null) && !string.IsNullOrEmpty(portStr))
                        AddAppRuleListEntries(subj, ruleAction, selectedDir, proto, null, portStr, portIsLocal, $"Popup {actTag} App+Port :{portStr}");
                    break;

                case PopupRuleScope.IpAndPort:
                    if (!string.IsNullOrEmpty(remoteIpStr) && !string.IsNullOrEmpty(portStr))
                    {
                        if (portIsLocal && applyOut)
                            AddAppRuleListEntries(GlobalSubject.Instance, ruleAction, selectedDir, proto, remoteIpStr, portStr, true, $"Popup {actTag} IP+LocalPort {remoteIpStr}:{portStr}");
                        else
                            AddOrUpdateLanIpRule(remoteIpStr, proto, applyIn, applyOut, lanAction, portStr, $"Popup {actTag} IP+Port ({appTag})");
                    }
                    break;

                case PopupRuleScope.AppAndIpAndPort:
                    if ((subj != null) && !string.IsNullOrEmpty(remoteIpStr) && !string.IsNullOrEmpty(portStr))
                        AddAppRuleListEntries(subj, ruleAction, selectedDir, proto, remoteIpStr, portStr, portIsLocal, $"Popup {actTag} App+IP+Port {remoteIpStr}:{portStr}");
                    break;
            }
        }

        private void ApplyControllerSettings()
        {
            var resources = new System.ComponentModel.ComponentResourceManager(typeof(TinyWallController));
            SetHotkey(resources, ref HotKeyWhitelistWindow, new HandledEventHandler(HotKeyWhitelistWindow_Pressed), Keys.W, mnuWhitelistByWindow, "mnuWhitelistByWindow");
            SetHotkey(resources, ref HotKeyWhitelistExecutable, new HandledEventHandler(HotKeyWhitelistExecutable_Pressed), Keys.E, mnuWhitelistByExecutable, "mnuWhitelistByExecutable");
            SetHotkey(resources, ref HotKeyWhitelistProcess, new HandledEventHandler(HotKeyWhitelistProcess_Pressed), Keys.P, mnuWhitelistByProcess, "mnuWhitelistByProcess");
        }

        private void mnuElevate_Click(object sender, EventArgs e)
        {
            try
            {
                Utils.StartProcessAndForget(AppPaths.ExecutablePath, AppPaths.IsPortable ? "/portable" : string.Empty, true);
                System.Windows.Forms.Application.Exit();
            }
            catch
            {
                ShowBalloonTip(Resources.Messages.CouldNotElevatePrivileges, ToolTipIcon.Error);
            }
        }

        private void mnuConnections_Click(object sender, EventArgs e)
        {
            if (FlashIfOpen(typeof(SettingsForm)))
                return;
            if (FlashIfOpen(typeof(ConnectionsForm)))
                return;

            using var cf = new ConnectionsForm(this);
            try
            {
                ActiveForms.Add(cf);
                cf.ShowDialog();
            }
            finally
            {
                ActiveForms.Remove(cf);
            }
        }

        private void mnuHistory_Click(object? sender, EventArgs e)
        {
            ShowConnectionHistory();
        }

        private void mnuLanManager_Click(object? sender, EventArgs e)
        {
            ShowLanManager();
        }

        internal void ShowLanManager()
        {
            if (FlashIfOpen(typeof(LanManagerForm)))
                return;

            using var lf = new LanManagerForm(this);
            try
            {
                ActiveForms.Add(lf);
                lf.ShowDialog();
            }
            finally
            {
                ActiveForms.Remove(lf);
                UpdateDisplay();
            }
        }

        private void mnuEditBlocklists_Click(object? sender, EventArgs e)
        {
            ShowBlocklistEditor();
        }

        internal void ShowStatistics()
        {
            if (FlashIfOpen(typeof(StatisticsForm)))
                return;

            using var sf = new StatisticsForm(this);
            try
            {
                ActiveForms.Add(sf);
                sf.ShowDialog();
            }
            finally
            {
                ActiveForms.Remove(sf);
            }
        }

        internal FirewallMode GetCurrentMode() => FirewallState.Mode;

        internal void ShowDashboard()
        {
            if ((OpenDashboardForm != null) && !OpenDashboardForm.IsDisposed)
            {
                if (OpenDashboardForm.WindowState == FormWindowState.Minimized)
                    OpenDashboardForm.WindowState = FormWindowState.Normal;
                OpenDashboardForm.Activate();
                OpenDashboardForm.BringToFront();
                OpenDashboardForm.RefreshState();
                return;
            }

            OpenDashboardForm = new DashboardForm(this);
            OpenDashboardForm.FormClosed += (_, _) =>
            {
                ActiveForms.Remove(OpenDashboardForm);
                OpenDashboardForm = null;
            };
            ActiveForms.Add(OpenDashboardForm);
            OpenDashboardForm.Show();
        }

        internal void ShowConnections() => mnuConnections_Click(this, EventArgs.Empty);

        internal void ShowSettings() => mnuManage_Click(this, EventArgs.Empty);

        internal void ShowWhitelistByProcess() => mnuWhitelistByProcess_Click(this, EventArgs.Empty);

        internal void ShowSchedules()
        {
            if (FlashIfOpen(typeof(SchedulesForm)))
                return;

            using var sf = new SchedulesForm(this);
            try
            {
                ActiveForms.Add(sf);
                sf.ShowDialog();
            }
            finally
            {
                ActiveForms.Remove(sf);
                UpdateDisplay();
            }
        }

        internal void ShowFirstRunPorts()
        {
            if (FlashIfOpen(typeof(FirstRunPortsForm)))
                return;

            using var fp = new FirstRunPortsForm(this, isFirstRun: false);
            try
            {
                ActiveForms.Add(fp);
                fp.ShowDialog();
            }
            finally
            {
                ActiveForms.Remove(fp);
                UpdateDisplay();
            }
        }

        internal void SwitchModeFromUi(FirewallMode mode)
        {
            if (!EnsureUnlockedServer())
                return;

            if (mode == FirewallMode.Learning)
            {
                mnuModeLearn_Click(this, EventArgs.Empty);
                return;
            }

            SetMode(mode);
            UpdateDisplay();
        }

        internal bool SwitchActiveProfile(string profileName)
        {
            if (string.IsNullOrWhiteSpace(profileName) || !EnsureUnlockedServer())
                return false;

            LoadSettingsFromServer();
            var target = ActiveConfig.Service.Profiles.FirstOrDefault(p =>
                string.Equals(p.ProfileName, profileName, StringComparison.OrdinalIgnoreCase));
            if (target == null)
                return false;

            var confCopy = Utils.DeepClone(ActiveConfig.Service);
            confCopy.ActiveProfileName = target.ProfileName;
            ApplyFirewallSettings(confCopy);
            UpdateDisplay();
            return true;
        }

        internal void CancelSnoozeFromUi() => CancelSnoozeAndRestore();

        internal TimeSpan? GetSnoozeRemaining() => SnoozeUntilUtc.HasValue ? (SnoozeUntilUtc.Value - DateTime.UtcNow) : null;

        internal void GetTrafficRatesSnapshot(out long rxBytesPerSec, out long txBytesPerSec)
        {
            try
            {
                TrafficMonitor.Update();
                rxBytesPerSec = TrafficMonitor.BytesReceivedPerSec;
                txBytesPerSec = TrafficMonitor.BytesSentPerSec;
            }
            catch
            {
                rxBytesPerSec = 0;
                txBytesPerSec = 0;
            }
        }

        internal IReadOnlyList<string> GetMutedBlockedApps() =>
            MutedBlockedApps.OrderBy(p => Path.GetFileName(p), StringComparer.OrdinalIgnoreCase).ToList();

        internal bool UnmuteBlockedApp(string appPath)
        {
            bool removed = MutedBlockedApps.Remove(appPath);
            if (removed)
                UpdateDisplay();
            return removed;
        }

        internal int ClearMutedBlockedApps()
        {
            int count = MutedBlockedApps.Count;
            if (count > 0)
            {
                MutedBlockedApps.Clear();
                UpdateDisplay();
            }
            return count;
        }

        internal int PendingBlockedQueueCount => PendingBlockedQueue.Count;

        internal void ShowPendingBlockedQueueNow() => ShowPendingPopupQueueLoop();

        internal void ShowBlockedManager(int initialTabIndex = BlockedManagerForm.NAV_INBOUND)
        {
            if (FlashIfOpen(typeof(BlockedManagerForm)))
                return;

            using var bm = new BlockedManagerForm(this, initialTabIndex);
            try
            {
                ActiveForms.Add(bm);
                bm.ShowDialog();
            }
            finally
            {
                ActiveForms.Remove(bm);
                UpdateDisplay();
            }
        }

        internal void ShowProfilesManager()
        {
            if (FlashIfOpen(typeof(ProfilesForm)))
                return;

            using var pf = new ProfilesForm(this);
            try
            {
                ActiveForms.Add(pf);
                pf.ShowDialog();
            }
            finally
            {
                ActiveForms.Remove(pf);
                UpdateDisplay();
            }
        }

        internal void ShowBlocklistEditor()
        {
            if (FlashIfOpen(typeof(BlocklistEditorForm)))
                return;

            using var bf = new BlocklistEditorForm(this);
            try
            {
                ActiveForms.Add(bf);
                bf.ShowDialog();
            }
            finally
            {
                ActiveForms.Remove(bf);
                UpdateDisplay();
            }
        }

        internal void ShowConnectionHistory()
        {
            if (FlashIfOpen(typeof(ConnectionHistoryForm)))
                return;

            using var hf = new ConnectionHistoryForm(this);
            try
            {
                ActiveForms.Add(hf);
                hf.ShowDialog();
            }
            finally
            {
                ActiveForms.Remove(hf);
            }
        }

        internal void ShowRuleSimulator(string? appPath = null, string? ip = null, int? port = null, bool isInbound = false, Protocol protocol = Protocol.TCP, IWin32Window? owner = null)
        {
            using var dlg = new RuleSimulatorForm(this, appPath, ip, port, isInbound, protocol);
            if (owner != null)
                dlg.ShowDialog(owner);
            else
            {
                try
                {
                    ActiveForms.Add(dlg);
                    dlg.ShowDialog();
                }
                finally
                {
                    ActiveForms.Remove(dlg);
                }
            }
        }

        private void Tray_MouseClick(object sender, MouseEventArgs e)
        {
            if (e.Button == System.Windows.Forms.MouseButtons.Left)
            {
                if (ActiveConfig.Controller.TrayLeftClickOpensDashboard)
                    ShowDashboard();
                else
                    Utils.SafeNativeMethods.DoMouseRightClick();
            }

            if (e.Button == System.Windows.Forms.MouseButtons.Middle)
            {
                string action = ActiveConfig.Controller.TrayMiddleClickAction ?? "Connections";
                if (string.Equals(action, "Dashboard", StringComparison.OrdinalIgnoreCase))
                    ShowDashboard();
                else if (string.Equals(action, "BlockedManager", StringComparison.OrdinalIgnoreCase))
                    ShowBlockedManager();
                else if (string.Equals(action, "Schedules", StringComparison.OrdinalIgnoreCase))
                    ShowSchedules();
                else
                    mnuConnections_Click(sender, e);
            }
        }

        private void Tray_BalloonTipClicked(object sender, EventArgs e)
        {
            BalloonClickedCallback?.Invoke(Tray, new AnyEventArgs(BalloonClickedCallbackArgument));
        }

        private void LoadDatabase()
        {
            try
            {
                GlobalInstances.AppDatabase = DatabaseClasses.AppDatabase.Load();
            }
            catch
            {
                GlobalInstances.AppDatabase = new DatabaseClasses.AppDatabase();
                ThreadPool.QueueUserWorkItem((WaitCallback)delegate (object state)
                {
                    Utils.Invoke(SyncCtx, (SendOrPostCallback)delegate (object o)
                    {
                        ShowBalloonTip(Resources.Messages.DatabaseIsMissingOrCorrupt, ToolTipIcon.Warning);
                    });
                });

                throw;
            }
        }

        private void AutoWhitelist()
        {
            // Copy, so that settings are not changed if they cannot be saved
            ServerConfiguration confCopy = Utils.DeepClone(ActiveConfig.Service);
            confCopy.ActiveProfile.AddExceptions(GlobalInstances.AppDatabase.FastSearchMachineForKnownApps());
            ApplyFirewallSettings(confCopy);
        }

        private void mnuModeLearn_Click(object sender, EventArgs e)
        {
            if (!EnsureUnlockedServer())
                return;

            Utils.SplitFirstLine(Resources.Messages.YouAreAboutToEnterLearningMode, out string firstLine, out string contentLines);

            var dialog = new TaskDialog
            {
                CustomMainIcon = Resources.Icons.firewall,
                WindowTitle = Resources.Messages.TinyWall,
                MainInstruction = firstLine,
                Content = contentLines,
                AllowDialogCancellation = false,
                CommonButtons = TaskDialogCommonButtons.Yes | TaskDialogCommonButtons.No
            };

            if (dialog.Show() != (int)DialogResult.Yes)
                return;

            SetMode(FirewallMode.Learning);
            UpdateDisplay();
        }

        private void InitController()
        {
            mnuTrafficRate.Text = string.Format(CultureInfo.CurrentCulture, "{0}: {1}   {2}: {3}", Resources.Messages.TrafficIn, "...", Resources.Messages.TrafficOut, "...");

            // Disable UIPI filter for the TaskbarCreated broadcast so we can received it even when running with admin privileges 
            Utils.DisableMessageUIPI("TaskbarCreated");

            // We will load our database parallel to other things to improve startup performance
            using (var barrier = new ThreadBarrier(2))
            {
                ThreadPool.QueueUserWorkItem((WaitCallback)delegate (object state)
                {
                    try
                    {
                        LoadDatabase();
                    }
                    catch { }
                    finally
                    {
                        barrier.Wait();
                    }
                });

                // --------------- CODE BETWEEN HERE MUST NOT USE DATABASE, SINCE IT IS BEING LOADED PARALLEL ---------------
                // BEGIN
                TrayMenu.Closed += TrayMenu_Closed;
                Tray.ContextMenuStrip = TrayMenu;
                mnuElevate.Visible = !Utils.RunningAsAdmin();
                mnuModeDisabled.Image = Resources.Icons.shield_grey_small.ToBitmap();
                mnuModeAllowOutgoing.Image = Resources.Icons.shield_red_small.ToBitmap();
                mnuModeBlockAll.Image = Resources.Icons.shield_yellow_small.ToBitmap();
                mnuModeNormal.Image = Resources.Icons.shield_green_small.ToBitmap();
                mnuModeLearn.Image = Resources.Icons.shield_blue_small.ToBitmap();
                mnuModeAllowOutgoing.Text = Utils.T("Allow Outbound (OUT) && Block Inbound (IN)", "Mở Chiều Ra (OUT) && Chặn Chiều Vào (IN)");
                TrayMenuShowing = false;

                ApplyControllerSettings();
                GlobalInstances.InitClient();

                barrier.Wait();
                // END
                // --------------- CODE BETWEEN HERE MUST NOT USE DATABASE, SINCE IT IS BEING LOADED PARALLEL ---------------
                // --- THREAD BARRIER ---
            }

            LoadSettingsFromServer(out bool comError, true);
#if !DEBUG
            if (comError && !Program.IsSelfHosted)
            {
                if (TinyWallDoctor.EnsureServiceInstalledAndRunning(Utils.LOG_ID_GUI, false))
                    LoadSettingsFromServer(out comError, true);
                else
                    MessageBox.Show(Resources.Messages.TheTinyWallServiceIsUnavailable, Resources.Messages.TinyWall, MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
#endif

            if ((FirewallState.Mode != FirewallMode.Unknown) || (!StartupOpts.Controller.Startup.Value))
            {
                Tray.Visible = true;

                if (StartupOpts.Controller.AutoWhitelist.Value)
                {
                    AutoWhitelist();
                }

                MaybeShowFirstRunPortsDialog();
            }
            else
            {
                // Keep on trying to reach the service
                ServiceTimer.Tick += ServiceTimer_Tick;
                ServiceTimer.Interval = 2000;
                ServiceTimer.Enabled = true;
            }
        }

        private void MaybeShowFirstRunPortsDialog()
        {
            if (FirstRunPortsDialogShown || ActiveConfig.Service.FirstRunPortsPrompted)
                return;

            FirstRunPortsDialogShown = true;
            try
            {
                using var dlg = new FirstRunPortsForm(this, true);
                ActiveForms.Add(dlg);
                try
                {
                    dlg.ShowDialog();
                }
                finally
                {
                    ActiveForms.Remove(dlg);
                    UpdateDisplay();
                }
            }
            catch { }
        }

        private void ServiceTimer_Tick(object sender, EventArgs e)
        {
            LoadSettingsFromServer(out bool comError, true);
            bool maxTimeElapsed = (DateTime.Now - AppStarted) > TimeSpan.FromSeconds(90);
            if (!comError || maxTimeElapsed)
            {
                ServiceTimer.Enabled = false;
                Tray.Visible = true;
                if (!comError)
                    MaybeShowFirstRunPortsDialog();
            }
        }
    }

    internal class AnyEventArgs : EventArgs
    {
        public static new AnyEventArgs Empty { get; } = new AnyEventArgs();

        private readonly object? _arg;

        public AnyEventArgs(object? arg = null)
        {
            _arg = arg;
        }
        public object? Arg
        {
            get { return _arg; }
        }
    }
}
