using DarkModeForms;
using pylorak.Windows;
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.Globalization;
using System.IO;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace pylorak.TinyWall
{
    internal sealed class VirusTotalScanForm : Form
    {
        private const long MaxDirectUploadBytes = 32L * 1024L * 1024L;
        private const long MaxVirusTotalFileBytes = 650L * 1024L * 1024L;

        private readonly string FilePath;
        private readonly DarkModeCS? DarkMode;
        private readonly WmPaintFilter? ListRepaintFilter;
        private readonly CancellationTokenSource Cts = new();

        private readonly TextBox txtFilePath;
        private readonly TextBox txtSha256;
        private readonly TextBox txtApiKey;
        private readonly CheckBox chkShowKey;
        private readonly Button btnSaveKey;
        private readonly Label lblStatus;
        private readonly ProgressBar progressBar;
        private readonly ListView listResults;
        private readonly Button btnCheck;
        private readonly Button btnUploadScan;
        private readonly Button btnRescan;
        private readonly Button btnWebUpload;
        private readonly Button btnOpenBrowser;
        private readonly Button btnClose;

        private string FileHash = string.Empty;
        private long FileSize;
        private bool IsBusy;

        internal VirusTotalScanForm(string filePath)
        {
            FilePath = filePath;

            this.Text = Utils.T("VirusTotal Scan & Upload - TinyWall", "Quét & Tải lên VirusTotal - TinyWall");
            this.Icon = Resources.Icons.firewall;
            this.StartPosition = FormStartPosition.CenterParent;
            this.ClientSize = new Size(760, 520);
            this.MinimumSize = new Size(640, 420);
            Utils.SetRightToLeft(this);

            var lblPath = new Label { Text = Utils.T("File:", "Tệp:"), Location = new Point(12, 15), AutoSize = true };
            txtFilePath = new TextBox
            {
                Location = new Point(92, 12),
                Width = 654,
                ReadOnly = true,
                Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right,
                Text = FilePath
            };

            var lblHash = new Label { Text = "SHA-256:", Location = new Point(12, 43), AutoSize = true };
            txtSha256 = new TextBox
            {
                Location = new Point(92, 40),
                Width = 654,
                ReadOnly = true,
                Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right,
                Text = Utils.T("Calculating...", "Đang tính...")
            };

            var lblKey = new Label { Text = Utils.T("VT API Key:", "Khóa API VT:"), Location = new Point(12, 71), AutoSize = true };
            txtApiKey = new TextBox
            {
                Location = new Point(92, 68),
                Width = 370,
                UseSystemPasswordChar = true,
                Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right,
                Text = ActiveConfig.Controller.VirusTotalApiKey ?? string.Empty
            };
            txtApiKey.TextChanged += (_, _) => UpdateButtons();
            chkShowKey = new CheckBox
            {
                Text = Utils.T("Show", "Hiện"),
                Location = new Point(470, 70),
                AutoSize = true,
                Anchor = AnchorStyles.Top | AnchorStyles.Right
            };
            chkShowKey.CheckedChanged += (_, _) => txtApiKey.UseSystemPasswordChar = !chkShowKey.Checked;

            btnSaveKey = new Button
            {
                Text = Utils.T("Save Key", "Lưu khóa"),
                Location = new Point(530, 66),
                Size = new Size(85, 25),
                Anchor = AnchorStyles.Top | AnchorStyles.Right
            };
            btnSaveKey.Click += BtnSaveKey_Click;

            var lnkGetKey = new LinkLabel
            {
                Text = Utils.T("Get free API key", "Lấy khóa miễn phí"),
                Location = new Point(625, 71),
                AutoSize = true,
                Anchor = AnchorStyles.Top | AnchorStyles.Right
            };
            lnkGetKey.LinkClicked += (_, _) => OpenUrl("https://www.virustotal.com/gui/my-apikey");

            lblStatus = new Label
            {
                Text = Utils.T("Initializing...", "Đang khởi tạo..."),
                Location = new Point(12, 102),
                Size = new Size(734, 22),
                Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right
            };

            progressBar = new ProgressBar
            {
                Location = new Point(12, 126),
                Size = new Size(734, 14),
                Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right,
                Style = ProgressBarStyle.Continuous,
                Visible = false
            };

            listResults = new ListView
            {
                Location = new Point(12, 148),
                Size = new Size(736, 318),
                Anchor = AnchorStyles.Top | AnchorStyles.Bottom | AnchorStyles.Left | AnchorStyles.Right,
                View = View.Details,
                FullRowSelect = true,
                GridLines = true,
                HideSelection = false
            };
            listResults.Columns.Add(Utils.T("Antivirus Engine", "Trình diệt virus"), 220);
            listResults.Columns.Add(Utils.T("Category", "Phân loại"), 130);
            listResults.Columns.Add(Utils.T("Result", "Kết quả"), 360);
            Utils.SetDoubleBuffering(listResults, true);
            ListViewSortHelper.Attach(listResults);

            btnCheck = new Button
            {
                Text = Utils.T("Check Hash", "Kiểm tra Hash"),
                Location = new Point(12, 478),
                Size = new Size(110, 30),
                Anchor = AnchorStyles.Bottom | AnchorStyles.Left,
                Enabled = false
            };
            btnCheck.Click += async (_, _) => await CheckExistingReportAsync();

            btnUploadScan = new Button
            {
                Text = Utils.T("Upload && Scan", "Tải lên && Quét"),
                Location = new Point(128, 478),
                Size = new Size(125, 30),
                Anchor = AnchorStyles.Bottom | AnchorStyles.Left,
                Enabled = false
            };
            btnUploadScan.Click += async (_, _) => await UploadAndScanAsync();

            btnRescan = new Button
            {
                Text = Utils.T("Re-scan", "Quét lại"),
                Location = new Point(259, 478),
                Size = new Size(95, 30),
                Anchor = AnchorStyles.Bottom | AnchorStyles.Left,
                Enabled = false
            };
            btnRescan.Click += async (_, _) => await RescanAsync();

            btnWebUpload = new Button
            {
                Text = Utils.T("Web Upload", "Tải qua Web"),
                Location = new Point(360, 478),
                Size = new Size(105, 30),
                Anchor = AnchorStyles.Bottom | AnchorStyles.Left
            };
            btnWebUpload.Click += (_, _) =>
            {
                try
                {
                    var dataObject = new DataObject();
                    dataObject.SetData(DataFormats.UnicodeText, false, FilePath);
                    Clipboard.SetDataObject(dataObject, true, 20, 100);
                }
                catch { }
                OpenUrl("https://www.virustotal.com/gui/home/upload");
            };

            btnOpenBrowser = new Button
            {
                Text = Utils.T("Open in Browser", "Mở trình duyệt"),
                Location = new Point(518, 478),
                Size = new Size(130, 30),
                Anchor = AnchorStyles.Bottom | AnchorStyles.Right,
                Enabled = false
            };
            btnOpenBrowser.Click += (_, _) => OpenReportInBrowser();

            btnClose = new Button
            {
                Text = Utils.T("Close", "Đóng"),
                Location = new Point(654, 478),
                Size = new Size(94, 30),
                Anchor = AnchorStyles.Bottom | AnchorStyles.Right,
                DialogResult = DialogResult.Cancel
            };

            this.CancelButton = btnClose;
            this.Controls.AddRange(new Control[]
            {
                lblPath, txtFilePath,
                lblHash, txtSha256,
                lblKey, txtApiKey, chkShowKey, btnSaveKey, lnkGetKey,
                lblStatus, progressBar, listResults,
                btnCheck, btnUploadScan, btnRescan, btnWebUpload, btnOpenBrowser, btnClose
            });

            if (Utils.IsDarkModeActive(ActiveConfig.Controller))
            {
                DarkMode = new DarkModeCS(this, false) { ColorMode = DarkModeCS.DisplayMode.DarkMode };
                ListRepaintFilter = new WmPaintFilter(listResults);
            }

            this.Load += async (_, _) => await InitializeAsync();
            this.FormClosing += (_, _) =>
            {
                SaveApiKeyFromInput(false);
                Cts.Cancel();
            };
        }

        private void SaveApiKeyFromInput(bool showFeedback)
        {
            string key = txtApiKey.Text.Trim();
            if (!string.Equals(ActiveConfig.Controller.VirusTotalApiKey, key, StringComparison.Ordinal))
            {
                ActiveConfig.Controller.VirusTotalApiKey = key;
                ActiveConfig.Controller.Save();
            }

            if (showFeedback && !IsBusy)
                lblStatus.Text = string.IsNullOrEmpty(key)
                    ? Utils.T("VirusTotal API key cleared.", "Đã xóa khóa API VirusTotal.")
                    : Utils.T("VirusTotal API key saved.", "Đã lưu khóa API VirusTotal.");
        }

        private void BtnSaveKey_Click(object? sender, EventArgs e)
        {
            SaveApiKeyFromInput(true);
            UpdateButtons();
            if (!string.IsNullOrEmpty(ActiveConfig.Controller.VirusTotalApiKey) && !string.IsNullOrEmpty(FileHash) && !IsBusy)
                _ = CheckExistingReportAsync();
        }

        private async Task InitializeAsync()
        {
            try
            {
                if (!File.Exists(FilePath))
                {
                    lblStatus.Text = Utils.T("File does not exist on disk.", "Tệp không tồn tại trên ổ đĩa.");
                    return;
                }

                SetBusy(true, Utils.T("Calculating SHA-256 hash...", "Đang tính mã băm SHA-256..."));
                var info = await Task.Run(() =>
                {
                    var fi = new FileInfo(FilePath);
                    using var fs = new FileStream(FilePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                    string hash = Hasher.HashStream(fs).ToLowerInvariant();
                    return (fi.Length, hash);
                }, Cts.Token);

                FileSize = info.Length;
                FileHash = info.hash;
                txtSha256.Text = $"{FileHash}  ({FormatSize(FileSize)})";
                SetBusy(false, string.Empty);

                if (string.IsNullOrWhiteSpace(GetApiKey()))
                {
                    lblStatus.Text = Utils.T("Enter a VirusTotal API Key to scan/upload inside TinyWall, or click 'Open in Browser'.", "Nhập Khóa API VirusTotal để quét/tải lên ngay trong TinyWall, hoặc nhấn 'Mở trình duyệt'.");
                    return;
                }

                await CheckExistingReportAsync();
            }
            catch (OperationCanceledException) { }
            catch (Exception ex)
            {
                SetBusy(false, Utils.T($"Failed to read file: {ex.Message}", $"Không thể đọc tệp: {ex.Message}"));
            }
        }

        private string GetApiKey()
        {
            return txtApiKey.Text.Trim();
        }

        private void SetBusy(bool busy, string statusText, ProgressBarStyle style = ProgressBarStyle.Marquee, int percent = 0)
        {
            IsBusy = busy;
            lblStatus.Text = statusText;
            progressBar.Visible = busy;
            progressBar.Style = style;
            if (style == ProgressBarStyle.Continuous)
                progressBar.Value = Math.Max(0, Math.Min(100, percent));
            UpdateButtons();
        }

        private void UpdateButtons()
        {
            bool hasHash = !string.IsNullOrEmpty(FileHash);
            bool hasKey = !string.IsNullOrWhiteSpace(GetApiKey());
            btnCheck.Enabled = !IsBusy && hasHash && hasKey;
            btnUploadScan.Enabled = !IsBusy && hasHash && hasKey && (FileSize > 0) && (FileSize <= MaxVirusTotalFileBytes);
            btnRescan.Enabled = !IsBusy && hasHash && hasKey && (listResults.Items.Count > 0);
            btnOpenBrowser.Enabled = hasHash;
        }

        private async Task CheckExistingReportAsync()
        {
            SaveApiKeyFromInput(false);
            string apiKey = GetApiKey();
            if (string.IsNullOrEmpty(apiKey) || string.IsNullOrEmpty(FileHash))
                return;

            try
            {
                SetBusy(true, Utils.T("Checking VirusTotal database for SHA-256...", "Đang kiểm tra SHA-256 trên VirusTotal..."));
                var resp = await SendVtRequestAsync($"https://www.virustotal.com/api/v3/files/{FileHash}", "GET", apiKey, Cts.Token);

                if (resp.StatusCode == HttpStatusCode.NotFound)
                {
                    listResults.Items.Clear();
                    SetBusy(false, Utils.T("Not found on VirusTotal yet. Click 'Upload & Scan' to upload this file.", "Chưa có trên VirusTotal. Nhấn 'Tải lên & Quét' để tải tệp này lên."));
                    return;
                }

                if ((int)resp.StatusCode >= 400)
                {
                    SetBusy(false, FormatVtHttpError(resp.StatusCode, resp.Body));
                    return;
                }

                DisplayAnalysisReport(resp.Body, isFileObject: true);
            }
            catch (OperationCanceledException) { }
            catch (Exception ex)
            {
                SetBusy(false, Utils.T($"Error: {ex.Message}", $"Lỗi: {ex.Message}"));
            }
        }

        private async Task UploadAndScanAsync()
        {
            SaveApiKeyFromInput(false);
            string apiKey = GetApiKey();
            if (string.IsNullOrEmpty(apiKey) || string.IsNullOrEmpty(FileHash))
                return;

            if (FileSize > MaxVirusTotalFileBytes)
            {
                MessageBox.Show(this, Utils.T("File exceeds VirusTotal's 650 MB limit.", "Tệp vượt quá giới hạn 650 MB của VirusTotal."), Resources.Messages.TinyWall, MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }

            if (MessageBox.Show(
                this,
                Utils.T(
                    $"Upload \"{Path.GetFileName(FilePath)}\" ({FormatSize(FileSize)}) to VirusTotal for scanning?",
                    $"Tải lên \"{Path.GetFileName(FilePath)}\" ({FormatSize(FileSize)}) tới VirusTotal để quét?"),
                Resources.Messages.TinyWall,
                MessageBoxButtons.YesNo,
                MessageBoxIcon.Question) != DialogResult.Yes)
            {
                return;
            }

            try
            {
                string uploadUrl = "https://www.virustotal.com/api/v3/files";
                if (FileSize > MaxDirectUploadBytes)
                {
                    SetBusy(true, Utils.T("Requesting large-file upload URL from VirusTotal...", "Đang lấy đường dẫn tải tệp lớn từ VirusTotal..."));
                    var urlResp = await SendVtRequestAsync("https://www.virustotal.com/api/v3/files/upload_url", "GET", apiKey, Cts.Token);
                    if ((int)urlResp.StatusCode >= 400)
                    {
                        SetBusy(false, FormatVtHttpError(urlResp.StatusCode, urlResp.Body));
                        return;
                    }
                    using var urlDoc = JsonDocument.Parse(urlResp.Body);
                    uploadUrl = urlDoc.RootElement.GetProperty("data").GetString() ?? uploadUrl;
                }

                SetBusy(true, Utils.T("Uploading file to VirusTotal (0%)...", "Đang tải tệp lên VirusTotal (0%)..."), ProgressBarStyle.Continuous, 0);
                var uploadResp = await UploadFileMultipartAsync(uploadUrl, FilePath, apiKey, pct =>
                {
                    if (!IsDisposed)
                    {
                        BeginInvoke((MethodInvoker)(() =>
                        {
                            if (!IsDisposed)
                            {
                                lblStatus.Text = Utils.T($"Uploading file to VirusTotal ({pct}%)...", $"Đang tải tệp lên VirusTotal ({pct}%)...");
                                progressBar.Value = Math.Max(0, Math.Min(100, pct));
                            }
                        }));
                    }
                }, Cts.Token);

                if ((int)uploadResp.StatusCode >= 400)
                {
                    SetBusy(false, FormatVtHttpError(uploadResp.StatusCode, uploadResp.Body));
                    return;
                }

                string analysisId;
                using (var doc = JsonDocument.Parse(uploadResp.Body))
                {
                    analysisId = doc.RootElement.GetProperty("data").GetProperty("id").GetString() ?? string.Empty;
                }

                if (string.IsNullOrEmpty(analysisId))
                {
                    SetBusy(false, Utils.T("Upload succeeded, but no analysis ID was returned.", "Tải lên thành công, nhưng không nhận được mã phân tích."));
                    return;
                }

                await PollAnalysisAsync(analysisId, apiKey);
            }
            catch (OperationCanceledException) { }
            catch (Exception ex)
            {
                SetBusy(false, Utils.T($"Upload failed: {ex.Message}", $"Tải lên thất bại: {ex.Message}"));
            }
        }

        private async Task RescanAsync()
        {
            SaveApiKeyFromInput(false);
            string apiKey = GetApiKey();
            if (string.IsNullOrEmpty(apiKey) || string.IsNullOrEmpty(FileHash))
                return;

            try
            {
                SetBusy(true, Utils.T("Requesting VirusTotal re-scan...", "Đang yêu cầu VirusTotal quét lại..."));
                var resp = await SendVtRequestAsync($"https://www.virustotal.com/api/v3/files/{FileHash}/analyse", "POST", apiKey, Cts.Token);
                if ((int)resp.StatusCode >= 400)
                {
                    SetBusy(false, FormatVtHttpError(resp.StatusCode, resp.Body));
                    return;
                }

                string analysisId;
                using (var doc = JsonDocument.Parse(resp.Body))
                {
                    analysisId = doc.RootElement.GetProperty("data").GetProperty("id").GetString() ?? string.Empty;
                }

                if (!string.IsNullOrEmpty(analysisId))
                    await PollAnalysisAsync(analysisId, apiKey);
                else
                    await CheckExistingReportAsync();
            }
            catch (OperationCanceledException) { }
            catch (Exception ex)
            {
                SetBusy(false, Utils.T($"Re-scan error: {ex.Message}", $"Lỗi quét lại: {ex.Message}"));
            }
        }

        private async Task PollAnalysisAsync(string analysisId, string apiKey)
        {
            for (int attempt = 1; attempt <= 60; ++attempt)
            {
                Cts.Token.ThrowIfCancellationRequested();
                SetBusy(true, Utils.T($"Waiting for VirusTotal scan results (check {attempt})...", $"Đang chờ kết quả quét VirusTotal (lần kiểm tra {attempt})..."));

                var resp = await SendVtRequestAsync($"https://www.virustotal.com/api/v3/analyses/{Uri.EscapeDataString(analysisId)}", "GET", apiKey, Cts.Token);
                if ((int)resp.StatusCode >= 400)
                {
                    SetBusy(false, FormatVtHttpError(resp.StatusCode, resp.Body));
                    return;
                }

                using var doc = JsonDocument.Parse(resp.Body);
                var attrs = doc.RootElement.GetProperty("data").GetProperty("attributes");
                string status = attrs.TryGetProperty("status", out var statusProp) ? (statusProp.GetString() ?? string.Empty) : string.Empty;
                if (string.Equals(status, "completed", StringComparison.OrdinalIgnoreCase))
                {
                    DisplayAnalysisReport(resp.Body, isFileObject: false);
                    return;
                }

                await Task.Delay(4000, Cts.Token);
            }

            SetBusy(false, Utils.T("Scan is still queued on VirusTotal. Click 'Open in Browser' or 'Check Hash' later.", "Quá trình quét vẫn đang xếp hàng trên VirusTotal. Hãy nhấn 'Mở trình duyệt' hoặc 'Kiểm tra Hash' sau."));
        }

        private void DisplayAnalysisReport(string json, bool isFileObject)
        {
            using var doc = JsonDocument.Parse(json);
            var attrs = doc.RootElement.GetProperty("data").GetProperty("attributes");

            string statsProp = isFileObject ? "last_analysis_stats" : "stats";
            string resultsProp = isFileObject ? "last_analysis_results" : "results";

            int malicious = 0, suspicious = 0, undetected = 0, harmless = 0, total = 0;
            if (attrs.TryGetProperty(statsProp, out var stats))
            {
                malicious = ReadInt(stats, "malicious");
                suspicious = ReadInt(stats, "suspicious");
                undetected = ReadInt(stats, "undetected");
                harmless = ReadInt(stats, "harmless");
                total = malicious + suspicious + undetected + harmless
                    + ReadInt(stats, "timeout") + ReadInt(stats, "failure") + ReadInt(stats, "type-unsupported");
            }

            string dateText = string.Empty;
            string dateProp = isFileObject ? "last_analysis_date" : "date";
            if (attrs.TryGetProperty(dateProp, out var dateEl) && dateEl.TryGetInt64(out long unixSec))
            {
                var dt = DateTimeOffset.FromUnixTimeSeconds(unixSec).ToLocalTime();
                dateText = Utils.T($" (scanned {dt:yyyy/MM/dd HH:mm:ss})", $" (đã quét {dt:yyyy/MM/dd HH:mm:ss})");
            }

            var rows = new List<(int Priority, string Engine, string Category, string Result)>();
            if (attrs.TryGetProperty(resultsProp, out var results) && (results.ValueKind == JsonValueKind.Object))
            {
                foreach (var engineProp in results.EnumerateObject())
                {
                    var val = engineProp.Value;
                    string cat = val.TryGetProperty("category", out var cEl) ? (cEl.GetString() ?? string.Empty) : string.Empty;
                    string res = val.TryGetProperty("result", out var rEl) && (rEl.ValueKind != JsonValueKind.Null)
                        ? (rEl.GetString() ?? string.Empty)
                        : string.Empty;

                    int prio = cat switch
                    {
                        "malicious" => 0,
                        "suspicious" => 1,
                        "undetected" => 2,
                        "harmless" => 3,
                        _ => 4
                    };
                    rows.Add((prio, engineProp.Name, cat, string.IsNullOrEmpty(res) ? cat : res));
                }
            }

            rows.Sort((a, b) =>
            {
                int c = a.Priority.CompareTo(b.Priority);
                return (c != 0) ? c : string.Compare(a.Engine, b.Engine, StringComparison.OrdinalIgnoreCase);
            });

            listResults.BeginUpdate();
            listResults.Items.Clear();
            foreach (var r in rows)
            {
                var li = new ListViewItem(r.Engine);
                li.SubItems.Add(r.Category);
                li.SubItems.Add(r.Result);
                if (r.Priority == 0)
                    li.ForeColor = Color.IndianRed;
                else if (r.Priority == 1)
                    li.ForeColor = Color.DarkOrange;
                listResults.Items.Add(li);
            }
            listResults.EndUpdate();

            int flagged = malicious + suspicious;
            string verdict = (flagged == 0)
                ? Utils.T($"Clean: 0 / {total} engines flagged{dateText}", $"An toàn: 0 / {total} trình quét phát hiện{dateText}")
                : Utils.T($"Detected: {malicious} malicious, {suspicious} suspicious / {total} engines{dateText}", $"Phát hiện: {malicious} độc hại, {suspicious} đáng ngờ / {total} trình quét{dateText}");
            SetBusy(false, verdict);
        }

        private void OpenReportInBrowser()
        {
            if (string.IsNullOrEmpty(FileHash))
                return;

            OpenUrl($"https://www.virustotal.com/latest-scan/{FileHash}");
        }

        private static void OpenUrl(string url)
        {
            try
            {
                Process.Start(new ProcessStartInfo(url) { UseShellExecute = true })?.Dispose();
            }
            catch { }
        }

        private static int ReadInt(JsonElement obj, string prop)
        {
            return (obj.TryGetProperty(prop, out var el) && el.TryGetInt32(out int val)) ? val : 0;
        }

        private static string FormatSize(long bytes)
        {
            if (bytes < 1024) return $"{bytes} B";
            if (bytes < 1024 * 1024) return $"{bytes / 1024.0:F1} KB";
            return $"{bytes / (1024.0 * 1024.0):F2} MB";
        }

        private static string FormatVtHttpError(HttpStatusCode code, string body)
        {
            string msg = string.Empty;
            try
            {
                using var doc = JsonDocument.Parse(body);
                if (doc.RootElement.TryGetProperty("error", out var err) && err.TryGetProperty("message", out var m))
                    msg = m.GetString() ?? string.Empty;
            }
            catch { }

            return string.IsNullOrEmpty(msg)
                ? Utils.T($"VirusTotal returned HTTP {(int)code} ({code}).", $"VirusTotal trả về HTTP {(int)code} ({code}).")
                : Utils.T($"VirusTotal error ({(int)code}): {msg}", $"Lỗi VirusTotal ({(int)code}): {msg}");
        }

        private static async Task<(HttpStatusCode StatusCode, string Body)> SendVtRequestAsync(string url, string method, string apiKey, CancellationToken ct)
        {
            return await Task.Run(() =>
            {
                var req = (HttpWebRequest)WebRequest.Create(url);
                req.Method = method;
                req.Headers["x-apikey"] = apiKey;
                req.Accept = "application/json";
                req.Timeout = 30000;
                if (method == "POST")
                    req.ContentLength = 0;

                using var reg = ct.Register(() => { try { req.Abort(); } catch { } });
                return ReadHttpResponse(req);
            }, ct);
        }

        private static async Task<(HttpStatusCode StatusCode, string Body)> UploadFileMultipartAsync(string url, string filePath, string apiKey, Action<int> onProgress, CancellationToken ct)
        {
            return await Task.Run(() =>
            {
                string boundary = "----TinyWallVT" + Guid.NewGuid().ToString("N");
                string fileName = Path.GetFileName(filePath).Replace("\"", "_");
                byte[] headerBytes = Encoding.UTF8.GetBytes(
                    $"--{boundary}\r\n" +
                    $"Content-Disposition: form-data; name=\"file\"; filename=\"{fileName}\"\r\n" +
                    $"Content-Type: application/octet-stream\r\n\r\n");
                byte[] trailerBytes = Encoding.ASCII.GetBytes($"\r\n--{boundary}--\r\n");

                using var fs = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                long fileLen = fs.Length;

                var req = (HttpWebRequest)WebRequest.Create(url);
                req.Method = "POST";
                req.Headers["x-apikey"] = apiKey;
                req.Accept = "application/json";
                req.ContentType = $"multipart/form-data; boundary={boundary}";
                req.ContentLength = headerBytes.Length + fileLen + trailerBytes.Length;
                req.AllowWriteStreamBuffering = false;
                req.Timeout = 300000;

                using var reg = ct.Register(() => { try { req.Abort(); } catch { } });
                using (var reqStream = req.GetRequestStream())
                {
                    reqStream.Write(headerBytes, 0, headerBytes.Length);

                    byte[] buf = new byte[65536];
                    long sent = 0;
                    int lastPct = -1;
                    int read;
                    while ((read = fs.Read(buf, 0, buf.Length)) > 0)
                    {
                        ct.ThrowIfCancellationRequested();
                        reqStream.Write(buf, 0, read);
                        sent += read;
                        int pct = (fileLen > 0) ? (int)((sent * 100L) / fileLen) : 100;
                        if (pct != lastPct)
                        {
                            lastPct = pct;
                            onProgress(pct);
                        }
                    }

                    reqStream.Write(trailerBytes, 0, trailerBytes.Length);
                }

                return ReadHttpResponse(req);
            }, ct);
        }

        private static (HttpStatusCode StatusCode, string Body) ReadHttpResponse(HttpWebRequest req)
        {
            try
            {
                using var resp = (HttpWebResponse)req.GetResponse();
                using var sr = new StreamReader(resp.GetResponseStream(), Encoding.UTF8);
                return (resp.StatusCode, sr.ReadToEnd());
            }
            catch (WebException ex) when (ex.Response is HttpWebResponse errResp)
            {
                using (errResp)
                using (var sr = new StreamReader(errResp.GetResponseStream(), Encoding.UTF8))
                {
                    return (errResp.StatusCode, sr.ReadToEnd());
                }
            }
        }
    }
}
