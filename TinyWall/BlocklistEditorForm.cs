using DarkModeForms;
using pylorak.Windows;
using System;
using System.Collections.Generic;
using System.Drawing;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Windows.Forms;

namespace pylorak.TinyWall
{
    internal sealed class BlocklistEditorForm : Form
    {
        private const int EM_LINESCROLL = 0x00B6;
        private const int EM_GETFIRSTVISIBLELINE = 0x00CE;

        [DllImport("user32.dll", CharSet = CharSet.Auto)]
        private static extern IntPtr SendMessage(IntPtr hWnd, int msg, IntPtr wParam, IntPtr lParam);

        private readonly TinyWallController? Controller;
        private readonly BlockListSettings? ExternalSettings;
        private readonly DarkModeCS? DarkMode;

        private readonly CheckBox chkEnableBlocklists;
        private readonly Label lblStatus;
        private readonly TabControl tabs;

        // Tab 1: Hosts / Domain Blocklist
        private readonly CheckBox chkEnableHosts;
        private readonly CheckBox chkKeepHostsOnUpdate;
        private readonly TextBox txtAddDomain;
        private readonly Button btnAddDomain;
        private readonly TextBox txtSearch;
        private readonly Button btnFindNext;
        private readonly Button btnRemoveMatching;
        private readonly Button btnImportHosts;
        private readonly Label lblHostsStats;
        private readonly TextBox txtHosts;

        // Tab 2: Ports & IP Blocklist
        private readonly CheckBox chkEnablePortBlocklist;
        private readonly TextBox txtCustomPorts;
        private readonly TextBox txtMalwarePortsPreview;
        private readonly TextBox txtCustomIps;

        private readonly Button btnReload;
        private readonly Button btnSave;
        private readonly Button btnClose;

        private string originalHostsText = string.Empty;
        private bool hostsLoaded;

        internal BlocklistEditorForm(TinyWallController? controller, BlockListSettings? externalSettings = null)
        {
            Controller = controller;
            ExternalSettings = externalSettings;

            this.Text = Utils.T("Blocklists Editor - TinyWall", "Soạn thảo Blocklists - TinyWall");
            this.Icon = Resources.Icons.firewall;
            this.StartPosition = FormStartPosition.CenterParent;
            this.ClientSize = new Size(900, 620);
            this.MinimumSize = new Size(760, 500);
            Utils.SetRightToLeft(this);

            chkEnableBlocklists = new CheckBox
            {
                Text = Utils.T("Enable \"Block from Blocklists\" (In & Out)", "Bật \"Chặn thêm từ Blocklists\" (Vào & Ra)"),
                Location = new Point(14, 12),
                AutoSize = true
            };
            chkEnableBlocklists.CheckedChanged += (_, _) => UpdateEnabledState();

            lblStatus = new Label
            {
                Location = new Point(260, 14),
                Size = new Size(626, 20),
                Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right,
                TextAlign = ContentAlignment.MiddleRight,
                AutoEllipsis = true
            };

            tabs = new TabControl
            {
                Location = new Point(12, 40),
                Size = new Size(876, 526),
                Anchor = AnchorStyles.Top | AnchorStyles.Bottom | AnchorStyles.Left | AnchorStyles.Right
            };

            var tabHosts = new TabPage(Utils.T("Domain / Hosts Blocklist (hosts.custom)", "Danh sách Tên miền / Hosts (hosts.custom)"));
            var tabPortsIps = new TabPage(Utils.T("Ports & IP Blocklists", "Danh sách chặn Cổng & IP"));
            tabs.TabPages.Add(tabHosts);
            tabs.TabPages.Add(tabPortsIps);

            // --- Tab 1: Hosts ---
            chkEnableHosts = new CheckBox
            {
                Text = Utils.T("Enable Domain / Hosts blocklist (blocks Outbound DNS)", "Bật danh sách chặn Tên miền / Hosts (chặn phân giải tên miền chiều Ra)"),
                Location = new Point(10, 10),
                AutoSize = true
            };
            chkKeepHostsOnUpdate = new CheckBox
            {
                Text = Utils.T("Keep my custom edits when TinyWall updates", "Giữ các chỉnh sửa của tôi khi TinyWall cập nhật"),
                Location = new Point(250, 10),
                AutoSize = true
            };

            var lblAddDomain = new Label { Text = Utils.T("Add domain:", "Thêm miền:"), Location = new Point(10, 41), AutoSize = true };
            txtAddDomain = new TextBox
            {
                Location = new Point(92, 38),
                Size = new Size(250, 23)
            };
            txtAddDomain.KeyDown += (_, e) =>
            {
                if (e.KeyCode == Keys.Enter)
                {
                    e.Handled = true;
                    e.SuppressKeyPress = true;
                    BtnAddDomain_Click(this, EventArgs.Empty);
                }
            };
            btnAddDomain = new Button
            {
                Text = Utils.T("Add Domain", "Thêm tên miền"),
                Location = new Point(348, 37),
                Size = new Size(92, 24)
            };
            btnAddDomain.Click += BtnAddDomain_Click;

            var lblSearch = new Label { Text = Utils.T("Search:", "Tìm:"), Location = new Point(454, 41), AutoSize = true };
            txtSearch = new TextBox
            {
                Location = new Point(504, 38),
                Size = new Size(168, 23),
                Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right
            };
            txtSearch.KeyDown += (_, e) =>
            {
                if ((e.KeyCode == Keys.Enter) || (e.KeyCode == Keys.F3))
                {
                    e.Handled = true;
                    e.SuppressKeyPress = true;
                    BtnFindNext_Click(this, EventArgs.Empty);
                }
            };
            btnFindNext = new Button
            {
                Text = Utils.T("Find Next", "Tìm tiếp"),
                Location = new Point(678, 37),
                Size = new Size(84, 24),
                Anchor = AnchorStyles.Top | AnchorStyles.Right
            };
            btnFindNext.Click += BtnFindNext_Click;

            btnRemoveMatching = new Button
            {
                Text = Utils.T("Remove Match", "Xóa dòng khớp"),
                Location = new Point(766, 37),
                Size = new Size(92, 24),
                Anchor = AnchorStyles.Top | AnchorStyles.Right
            };
            btnRemoveMatching.Click += BtnRemoveMatching_Click;

            lblHostsStats = new Label
            {
                Location = new Point(10, 68),
                Size = new Size(740, 18),
                Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right,
                AutoEllipsis = true
            };

            btnImportHosts = new Button
            {
                Text = Utils.T("Import File...", "Nhập tệp..."),
                Location = new Point(766, 65),
                Size = new Size(92, 24),
                Anchor = AnchorStyles.Top | AnchorStyles.Right
            };
            btnImportHosts.Click += BtnImportHosts_Click;

            txtHosts = new TextBox
            {
                Location = new Point(10, 94),
                Size = new Size(848, 396),
                Anchor = AnchorStyles.Top | AnchorStyles.Bottom | AnchorStyles.Left | AnchorStyles.Right,
                Multiline = true,
                WordWrap = false,
                ScrollBars = ScrollBars.Both,
                AcceptsReturn = true,
                AcceptsTab = true,
                HideSelection = false,
                MaxLength = 0,
                Font = new Font("Consolas", 9.5f)
            };
            txtHosts.TextChanged += (_, _) => UpdateHostsStatsLabel();
            txtHosts.KeyDown += (_, e) =>
            {
                if (e.KeyCode == Keys.F3)
                {
                    e.Handled = true;
                    e.SuppressKeyPress = true;
                    BtnFindNext_Click(this, EventArgs.Empty);
                }
            };

            tabHosts.Controls.AddRange(new Control[]
            {
                chkEnableHosts, chkKeepHostsOnUpdate,
                lblAddDomain, txtAddDomain, btnAddDomain,
                lblSearch, txtSearch, btnFindNext, btnRemoveMatching,
                lblHostsStats, btnImportHosts, txtHosts
            });

            // --- Tab 2: Ports & IPs ---
            chkEnablePortBlocklist = new CheckBox
            {
                Text = Utils.T("Block built-in Malware Ports database (In & Out)", "Chặn danh sách cổng mã độc tích hợp sẵn (Vào & Ra)"),
                Location = new Point(12, 12),
                AutoSize = true
            };

            var lblCustomPorts = new Label
            {
                Text = Utils.T("Custom Blocked Ports (TCP & UDP, In & Out, e.g. 4444,5555,6660-6669):", "Cổng chặn tùy chỉnh (TCP & UDP, In & Out, vd: 4444,5555,6660-6669):"),
                Location = new Point(12, 42),
                AutoSize = true
            };
            txtCustomPorts = new TextBox
            {
                Location = new Point(12, 62),
                Size = new Size(844, 23),
                Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right
            };

            var lblCustomIps = new Label
            {
                Text = Utils.T("Custom Blocked IPs / CIDR Subnets (In & Out, one per line or comma-separated, e.g. 203.0.113.5 or 198.51.100.0/24):", "IP / Dải CIDR chặn tùy chỉnh (In & Out, mỗi dòng một mục hoặc cách bằng dấu phẩy):"),
                Location = new Point(12, 98),
                AutoSize = true
            };
            txtCustomIps = new TextBox
            {
                Location = new Point(12, 118),
                Size = new Size(844, 180),
                Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right,
                Multiline = true,
                WordWrap = false,
                ScrollBars = ScrollBars.Both,
                AcceptsReturn = true,
                Font = new Font("Consolas", 9.5f)
            };

            var lblBuiltInPorts = new Label
            {
                Text = Utils.T("Built-in Malware Ports reference (read-only):", "Tham chiếu cổng mã độc tích hợp sẵn (chỉ đọc):"),
                Location = new Point(12, 310),
                AutoSize = true
            };
            txtMalwarePortsPreview = new TextBox
            {
                Location = new Point(12, 330),
                Size = new Size(844, 160),
                Anchor = AnchorStyles.Top | AnchorStyles.Bottom | AnchorStyles.Left | AnchorStyles.Right,
                Multiline = true,
                ReadOnly = true,
                ScrollBars = ScrollBars.Vertical,
                Text = LoadBuiltInMalwarePortsText()
            };

            tabPortsIps.Controls.AddRange(new Control[]
            {
                chkEnablePortBlocklist,
                lblCustomPorts, txtCustomPorts,
                lblCustomIps, txtCustomIps,
                lblBuiltInPorts, txtMalwarePortsPreview
            });

            // --- Bottom buttons ---
            btnReload = new Button
            {
                Text = Utils.T("Reload", "Tải lại"),
                Location = new Point(12, 578),
                Size = new Size(92, 30),
                Anchor = AnchorStyles.Bottom | AnchorStyles.Left
            };
            btnReload.Click += (_, _) => LoadData();

            btnSave = new Button
            {
                Text = Utils.T("Save && Apply", "Lưu && Áp dụng"),
                Location = new Point(668, 578),
                Size = new Size(120, 30),
                Anchor = AnchorStyles.Bottom | AnchorStyles.Right,
                Image = GlobalInstances.ApplyBtnIcon,
                TextImageRelation = TextImageRelation.ImageBeforeText
            };
            btnSave.Click += BtnSave_Click;

            btnClose = new Button
            {
                Text = Utils.T("Close", "Đóng"),
                Location = new Point(796, 578),
                Size = new Size(92, 30),
                Anchor = AnchorStyles.Bottom | AnchorStyles.Right,
                DialogResult = DialogResult.Cancel
            };

            this.CancelButton = btnClose;
            this.Controls.AddRange(new Control[] { chkEnableBlocklists, lblStatus, tabs, btnReload, btnSave, btnClose });

            if (Utils.IsDarkModeActive(ActiveConfig.Controller))
                DarkMode = new DarkModeCS(this, false) { ColorMode = DarkModeCS.DisplayMode.DarkMode };

            LoadData();
        }

        private static string LoadBuiltInMalwarePortsText()
        {
            try
            {
                var app = GlobalInstances.AppDatabase.GetApplicationByName("Malware Ports");
                if (app != null)
                {
                    var ports = new List<string>();
                    foreach (var comp in app.Components)
                    {
                        if (comp.Policy is RuleListPolicy rp)
                        {
                            foreach (var r in rp.Rules)
                            {
                                if (!string.IsNullOrWhiteSpace(r.RemotePorts))
                                    ports.Add(r.RemotePorts!);
                                if (!string.IsNullOrWhiteSpace(r.LocalPorts))
                                    ports.Add(r.LocalPorts!);
                            }
                        }
                    }
                    if (ports.Count > 0)
                        return string.Join(", ", ports);
                }
            }
            catch { }
            return Utils.T("(Built-in Malware Ports database not loaded)", "(Chưa tải cơ sở dữ liệu cổng mã độc tích hợp)");
        }

        private BlockListSettings GetSourceBlocklistSettings()
        {
            if (ExternalSettings != null)
                return ExternalSettings;

            GlobalInstances.Controller.GetServerConfig(out var srvCfg, out _, ref GlobalInstances.ClientChangeset);
            if (srvCfg != null)
                ActiveConfig.Service = srvCfg;
            return ActiveConfig.Service.Blocklists;
        }

        private void LoadData()
        {
            var bl = GetSourceBlocklistSettings();
            chkEnableBlocklists.Checked = bl.EnableBlocklists;
            chkEnableHosts.Checked = bl.EnableHostsBlocklist;
            chkEnablePortBlocklist.Checked = bl.EnablePortBlocklist;
            chkKeepHostsOnUpdate.Checked = bl.UserEditedHosts;
            txtCustomPorts.Text = bl.CustomBlockedPorts ?? string.Empty;
            txtCustomIps.Text = FormatIpsForMultiline(bl.CustomBlockedIps);

            hostsLoaded = GlobalInstances.Controller.TryGetCustomHosts(out string hostsContent, out bool hostsActive);
            if (hostsLoaded)
            {
                string uiText = NormalizeLineEndingsForTextBox(hostsContent);
                originalHostsText = uiText;
                txtHosts.Text = uiText;
                txtHosts.ReadOnly = false;
                lblStatus.Text = hostsActive
                    ? Utils.T($"Hosts active | File: {Path.GetFileName(HostsFileManager.CustomHostsPath)}", $"Hosts đang bật | Tệp: {Path.GetFileName(HostsFileManager.CustomHostsPath)}")
                    : Utils.T($"Hosts inactive | File: {Path.GetFileName(HostsFileManager.CustomHostsPath)}", $"Hosts đang tắt | Tệp: {Path.GetFileName(HostsFileManager.CustomHostsPath)}");
            }
            else
            {
                originalHostsText = string.Empty;
                txtHosts.Text = string.Empty;
                txtHosts.ReadOnly = true;
                lblStatus.Text = Utils.T("Could not load hosts.custom from TinyWall service.", "Không thể tải hosts.custom từ dịch vụ TinyWall.");
            }

            UpdateHostsStatsLabel();
            UpdateEnabledState();
        }

        private void UpdateEnabledState()
        {
            bool master = chkEnableBlocklists.Checked;
            chkEnableHosts.Enabled = master;
            chkEnablePortBlocklist.Enabled = master;
            txtCustomPorts.Enabled = master;
            txtCustomIps.Enabled = master;
        }

        private static string NormalizeLineEndingsForTextBox(string text)
        {
            if (string.IsNullOrEmpty(text))
                return string.Empty;

            return text.Replace("\r\n", "\n").Replace("\r", "\n").Replace("\n", "\r\n");
        }

        private static string FormatIpsForMultiline(string raw)
        {
            if (string.IsNullOrWhiteSpace(raw))
                return string.Empty;

            var lines = new List<string>();
            foreach (var part in raw.Split(new[] { ',', ';', '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries))
            {
                string trimmed = part.Trim();
                if (trimmed.Length > 0)
                    lines.Add(trimmed);
            }
            return string.Join(Environment.NewLine, lines);
        }

        private static bool TryParseCustomIpsText(string text, out string normalized)
        {
            normalized = string.Empty;
            if (string.IsNullOrWhiteSpace(text))
                return true;

            var parts = new List<string>();
            foreach (var rawLine in text.Split(new[] { '\r', '\n', ',', ';' }, StringSplitOptions.RemoveEmptyEntries))
            {
                string line = rawLine.Trim();
                int commentIdx = line.IndexOf('#');
                if (commentIdx >= 0)
                    line = line.Substring(0, commentIdx).Trim();
                if (line.Length == 0)
                    continue;

                if (!LanIpRule.TryNormalizeAddress(line, out string item))
                    return false;

                parts.Add(item);
            }

            normalized = string.Join(",", parts);
            return true;
        }

        private void UpdateHostsStatsLabel()
        {
            int entryCount = 0;
            using (var sr = new StringReader(txtHosts.Text))
            {
                string? line;
                while ((line = sr.ReadLine()) != null)
                {
                    string trimmed = line.Trim();
                    if ((trimmed.Length == 0) || trimmed.StartsWith("#", StringComparison.Ordinal))
                        continue;
                    entryCount++;
                }
            }
            lblHostsStats.Text = Utils.T(
                $"{entryCount:N0} active host lines   |   Storage: {HostsFileManager.CustomHostsPath}",
                $"{entryCount:N0} dòng host đang bật   |   Lưu tại: {HostsFileManager.CustomHostsPath}");
        }

        private void BtnAddDomain_Click(object? sender, EventArgs e)
        {
            string input = txtAddDomain.Text.Trim();
            if (input.Length == 0)
                return;

            string entryLine;
            string domainCheck;
            string[] tokens = input.Split(new[] { ' ', '\t' }, StringSplitOptions.RemoveEmptyEntries);
            if (tokens.Length >= 2)
            {
                entryLine = $"{tokens[0]} {tokens[1]}";
                domainCheck = tokens[1];
            }
            else
            {
                // Strip scheme/path if user pasted URL
                string host = tokens[0];
                if (Uri.TryCreate(host, UriKind.Absolute, out Uri? uri) && !string.IsNullOrEmpty(uri.Host))
                    host = uri.Host;
                entryLine = $"0.0.0.0 {host}";
                domainCheck = host;
            }

            // Avoid exact duplicate host line
            if (txtHosts.Text.IndexOf(domainCheck, StringComparison.OrdinalIgnoreCase) >= 0)
            {
                using var sr = new StringReader(txtHosts.Text);
                string? existing;
                while ((existing = sr.ReadLine()) != null)
                {
                    string t = existing.Trim();
                    if ((t.Length == 0) || t.StartsWith("#", StringComparison.Ordinal))
                        continue;
                    var parts = t.Split(new[] { ' ', '\t' }, StringSplitOptions.RemoveEmptyEntries);
                    if ((parts.Length >= 2) && parts[1].Equals(domainCheck, StringComparison.OrdinalIgnoreCase))
                    {
                        MessageBox.Show(this, Utils.T($"'{domainCheck}' is already present in the hosts blocklist.", $"'{domainCheck}' đã có trong danh sách chặn hosts."), Resources.Messages.TinyWall, MessageBoxButtons.OK, MessageBoxIcon.Information);
                        return;
                    }
                }
            }

            string current = txtHosts.Text;
            const string CustomMarker = "# --- Custom Blocked Domains ---";
            int markerIdx = current.IndexOf(CustomMarker, StringComparison.Ordinal);
            if (markerIdx >= 0)
            {
                int insertAt = markerIdx + CustomMarker.Length;
                if ((insertAt + 2 <= current.Length) && (current.Substring(insertAt, 2) == "\r\n"))
                    insertAt += 2;
                txtHosts.Text = current.Insert(insertAt, entryLine + "\r\n");
            }
            else
            {
                string prefix = CustomMarker + "\r\n" + entryLine + "\r\n\r\n";
                txtHosts.Text = prefix + current;
            }

            txtAddDomain.Clear();
            txtHosts.SelectionStart = 0;
            txtHosts.ScrollToCaret();
        }

        private void BtnFindNext_Click(object? sender, EventArgs e)
        {
            string query = txtSearch.Text.Trim();
            if (query.Length == 0)
                return;

            string text = txtHosts.Text;
            if (text.Length == 0)
                return;

            int start = txtHosts.SelectionStart + txtHosts.SelectionLength;
            if ((start < 0) || (start >= text.Length))
                start = 0;

            int idx = text.IndexOf(query, start, StringComparison.OrdinalIgnoreCase);
            if ((idx < 0) && (start > 0))
                idx = text.IndexOf(query, 0, StringComparison.OrdinalIgnoreCase);

            if (idx >= 0)
            {
                txtHosts.Select(idx, query.Length);
                int line = txtHosts.GetLineFromCharIndex(idx);
                if (txtHosts.IsHandleCreated)
                {
                    int firstVisible = (int)SendMessage(txtHosts.Handle, EM_GETFIRSTVISIBLELINE, IntPtr.Zero, IntPtr.Zero);
                    int delta = Math.Max(0, line - 3) - firstVisible;
                    if (delta != 0)
                        SendMessage(txtHosts.Handle, EM_LINESCROLL, IntPtr.Zero, (IntPtr)delta);
                }
                txtHosts.ScrollToCaret();

                int totalMatches = CountMatches(text, query);
                lblHostsStats.Text = Utils.T(
                    $"Found '{query}' on line {line + 1:N0} ({totalMatches:N0} match(es))   |   Storage: {HostsFileManager.CustomHostsPath}",
                    $"Tìm thấy '{query}' ở dòng {line + 1:N0} ({totalMatches:N0} kết quả)   |   Lưu tại: {HostsFileManager.CustomHostsPath}");
            }
            else
            {
                UpdateHostsStatsLabel();
                MessageBox.Show(this, Utils.T($"'{query}' was not found.", $"Không tìm thấy '{query}'."), Resources.Messages.TinyWall, MessageBoxButtons.OK, MessageBoxIcon.Information);
            }
        }

        private static int CountMatches(string text, string query)
        {
            int count = 0;
            int pos = 0;
            while ((pos = text.IndexOf(query, pos, StringComparison.OrdinalIgnoreCase)) >= 0)
            {
                count++;
                pos += query.Length;
            }
            return count;
        }

        private void BtnRemoveMatching_Click(object? sender, EventArgs e)
        {
            string query = txtSearch.Text.Trim();
            if (query.Length == 0)
            {
                MessageBox.Show(this, Utils.T("Enter text in the Search box to remove matching lines.", "Nhập từ khóa vào ô Tìm để xóa các dòng khớp."), Resources.Messages.TinyWall, MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }

            var kept = new List<string>();
            int removed = 0;
            using (var sr = new StringReader(txtHosts.Text))
            {
                string? line;
                while ((line = sr.ReadLine()) != null)
                {
                    if (line.IndexOf(query, StringComparison.OrdinalIgnoreCase) >= 0)
                        removed++;
                    else
                        kept.Add(line);
                }
            }

            if (removed == 0)
            {
                MessageBox.Show(this, Utils.T($"No lines matched '{query}'.", $"Không có dòng nào khớp '{query}'."), Resources.Messages.TinyWall, MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }

            if (MessageBox.Show(this, Utils.T($"Remove {removed} line(s) containing '{query}'?", $"Xóa {removed} dòng chứa '{query}'?"), Resources.Messages.TinyWall, MessageBoxButtons.YesNo, MessageBoxIcon.Question) != DialogResult.Yes)
                return;

            txtHosts.Text = string.Join("\r\n", kept);
        }

        private void BtnImportHosts_Click(object? sender, EventArgs e)
        {
            using var ofd = new OpenFileDialog
            {
                Filter = Utils.T("Hosts / Text files (*.*)|*.*|Text files (*.txt)|*.txt", "Tệp Hosts / Văn bản (*.*)|*.*|Tệp văn bản (*.txt)|*.txt"),
                CheckFileExists = true
            };
            if (ofd.ShowDialog(this) != DialogResult.OK)
                return;

            try
            {
                string imported = File.ReadAllText(ofd.FileName, Encoding.UTF8);
                var linesToAdd = new List<string>();
                using (var sr = new StringReader(imported))
                {
                    string? line;
                    while ((line = sr.ReadLine()) != null)
                    {
                        string t = line.Trim();
                        if ((t.Length == 0) || t.StartsWith("#", StringComparison.Ordinal))
                            continue;

                        string[] tokens = t.Split(new[] { ' ', '\t' }, StringSplitOptions.RemoveEmptyEntries);
                        if (tokens.Length == 1)
                            linesToAdd.Add($"0.0.0.0 {tokens[0]}");
                        else
                            linesToAdd.Add($"{tokens[0]} {tokens[1]}");
                    }
                }

                if (linesToAdd.Count == 0)
                {
                    MessageBox.Show(this, Utils.T("No entries found in the selected file.", "Không tìm thấy mục nào trong tệp đã chọn."), Resources.Messages.TinyWall, MessageBoxButtons.OK, MessageBoxIcon.Information);
                    return;
                }

                string joined = string.Join("\r\n", linesToAdd);
                txtHosts.Text = $"# --- Imported ({Path.GetFileName(ofd.FileName)}) ---\r\n{joined}\r\n\r\n{txtHosts.Text}";
                MessageBox.Show(this, Utils.T($"Imported {linesToAdd.Count:N0} entries.", $"Đã nhập {linesToAdd.Count:N0} mục."), Resources.Messages.TinyWall, MessageBoxButtons.OK, MessageBoxIcon.Information);
            }
            catch (Exception ex)
            {
                MessageBox.Show(this, Utils.T($"Failed to import file: {ex.Message}", $"Nhập tệp thất bại: {ex.Message}"), Resources.Messages.TinyWall, MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
        }

        private void BtnSave_Click(object? sender, EventArgs e)
        {
            if ((Controller != null) && !Controller.EnsureUnlockedServer())
                return;

            if (!LanIpRule.TryNormalizePorts(txtCustomPorts.Text, out string normalizedPorts))
            {
                tabs.SelectedIndex = 1;
                MessageBox.Show(
                    this,
                    Utils.T(
                        "Invalid Custom Blocked Ports format. Use comma-separated ports or ranges (e.g. 4444,5555,6660-6669).",
                        "Định dạng cổng chặn tùy chỉnh không hợp lệ. Dùng cổng hoặc dải cổng cách bằng dấu phẩy (vd: 4444,5555,6660-6669)."),
                    Resources.Messages.TinyWall,
                    MessageBoxButtons.OK,
                    MessageBoxIcon.Warning);
                txtCustomPorts.Focus();
                return;
            }

            if (!TryParseCustomIpsText(txtCustomIps.Text, out string normalizedIps))
            {
                tabs.SelectedIndex = 1;
                MessageBox.Show(
                    this,
                    Utils.T(
                        "Invalid Custom Blocked IPs format. Enter valid IP addresses or CIDR subnets (e.g. 203.0.113.5 or 198.51.100.0/24).",
                        "Định dạng IP chặn tùy chỉnh không hợp lệ. Nhập địa chỉ IP hoặc dải CIDR hợp lệ (vd: 203.0.113.5 hoặc 198.51.100.0/24)."),
                    Resources.Messages.TinyWall,
                    MessageBoxButtons.OK,
                    MessageBoxIcon.Warning);
                txtCustomIps.Focus();
                return;
            }

            bool hostsChanged = hostsLoaded && !string.Equals(txtHosts.Text, originalHostsText, StringComparison.Ordinal);

            if ((ExternalSettings != null) || (Controller == null))
            {
                var target = ExternalSettings ?? ActiveConfig.Service.Blocklists;
                target.EnableBlocklists = chkEnableBlocklists.Checked;
                target.EnableHostsBlocklist = chkEnableHosts.Checked;
                target.EnablePortBlocklist = chkEnablePortBlocklist.Checked;
                target.UserEditedHosts = chkKeepHostsOnUpdate.Checked || hostsChanged;
                target.CustomBlockedPorts = normalizedPorts;
                target.CustomBlockedIps = normalizedIps;

                if (hostsChanged)
                {
                    string saveContent = txtHosts.Text.Replace("\r\n", "\n");
                    MessageType resp = GlobalInstances.Controller.SetCustomHosts(saveContent);
                    if (resp != MessageType.SET_CUSTOM_HOSTS)
                    {
                        MessageBox.Show(this, Utils.T("Could not save hosts blocklist.", "Không thể lưu danh sách chặn hosts."), Resources.Messages.TinyWall, MessageBoxButtons.OK, MessageBoxIcon.Warning);
                        return;
                    }
                    originalHostsText = txtHosts.Text;
                }

                this.DialogResult = DialogResult.OK;
                this.Close();
                return;
            }

            var confCopy = Utils.DeepClone(ActiveConfig.Service);
            confCopy.Blocklists.EnableBlocklists = chkEnableBlocklists.Checked;
            confCopy.Blocklists.EnableHostsBlocklist = chkEnableHosts.Checked;
            confCopy.Blocklists.EnablePortBlocklist = chkEnablePortBlocklist.Checked;
            confCopy.Blocklists.UserEditedHosts = chkKeepHostsOnUpdate.Checked || hostsChanged;
            confCopy.Blocklists.CustomBlockedPorts = normalizedPorts;
            confCopy.Blocklists.CustomBlockedIps = normalizedIps;

            var settingsResp = Controller.ApplyFirewallSettings(confCopy, !hostsChanged);
            if (settingsResp.Type != MessageType.PUT_SETTINGS)
                return;

            if (hostsChanged)
            {
                string saveContent = txtHosts.Text.Replace("\r\n", "\n");
                MessageType hostsResp = GlobalInstances.Controller.SetCustomHosts(saveContent);
                if (hostsResp != MessageType.SET_CUSTOM_HOSTS)
                {
                    MessageBox.Show(this, Utils.T("Settings updated, but could not save hosts blocklist.", "Đã cập nhật cài đặt, nhưng không thể lưu danh sách chặn hosts."), Resources.Messages.TinyWall, MessageBoxButtons.OK, MessageBoxIcon.Warning);
                    return;
                }
                originalHostsText = txtHosts.Text;
            }

            LoadData();
            MessageBox.Show(this, Utils.T("Blocklists saved and applied.", "Đã lưu và áp dụng Blocklists."), Resources.Messages.TinyWall, MessageBoxButtons.OK, MessageBoxIcon.Information);
        }
    }
}
