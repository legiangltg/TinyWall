using DarkModeForms;
using System;
using System.Drawing;
using System.Windows.Forms;

namespace pylorak.TinyWall
{
    internal sealed class ScheduleRuleForm : Form
    {
        private readonly DarkModeCS? DarkMode;
        private readonly TextBox txtTarget;
        private readonly Button btnBrowseTarget;
        private readonly CheckBox chkEnabled;
        private readonly ComboBox cmbAction;
        private readonly ComboBox cmbDirection;
        private readonly ComboBox cmbOutside;
        private readonly RadioButton rbOnce;
        private readonly RadioButton rbRecurring;
        private readonly DateTimePicker dtpOnceStart;
        private readonly DateTimePicker dtpOnceEnd;
        private readonly CheckBox[] chkDays = new CheckBox[7];
        private readonly DateTimePicker dtpRecStart;
        private readonly DateTimePicker dtpRecEnd;
        private readonly Button btnOk;
        private readonly Button btnCancel;

        internal ScheduledRule Rule { get; private set; }

        internal ScheduleRuleForm(ScheduledRule rule, bool allowChangeTarget)
        {
            Rule = (rule.Subject is InvalidSubject)
                ? new ScheduledRule
                {
                    Id = rule.Id,
                    Enabled = rule.Enabled,
                    Subject = InvalidSubject.Instance,
                    Action = rule.Action,
                    Direction = rule.EffectiveDirection,
                    Kind = rule.Kind,
                    OutsideBehavior = rule.OutsideBehavior,
                    StartDateTime = rule.StartDateTime,
                    EndDateTime = rule.EndDateTime,
                    DaysOfWeekMask = rule.DaysOfWeekMask,
                    StartSecondsOfDay = rule.StartSecondsOfDay,
                    EndSecondsOfDay = rule.EndSecondsOfDay
                }
                : Utils.DeepClone(rule);

            this.Text = Utils.T("Schedule Block / Unblock (Inbound / Outbound) - TinyWall", "Lên lịch Chặn / Mở chặn (Chiều Vào / Ra) - TinyWall");
            this.Icon = Resources.Icons.firewall;
            this.FormBorderStyle = FormBorderStyle.FixedDialog;
            this.MaximizeBox = false;
            this.MinimizeBox = false;
            this.StartPosition = FormStartPosition.CenterParent;
            this.ClientSize = new Size(520, 427);
            Utils.SetRightToLeft(this);

            int y = 14;
            var lblTarget = new Label { Text = Utils.T("Target:", "Đối tượng:"), Location = new Point(14, y + 3), AutoSize = true };
            txtTarget = new TextBox
            {
                Location = new Point(120, y),
                Width = allowChangeTarget ? 295 : 384,
                ReadOnly = true,
                Text = Rule.Subject is InvalidSubject ? string.Empty : Rule.Subject.ToString()
            };
            btnBrowseTarget = new Button
            {
                Text = Utils.T("Browse...", "Chọn tệp..."),
                Location = new Point(422, y - 1),
                Size = new Size(82, 24),
                Visible = allowChangeTarget
            };
            btnBrowseTarget.Click += BtnBrowseTarget_Click;

            y += 34;
            chkEnabled = new CheckBox
            {
                Text = Utils.T("Enable this schedule", "Bật lịch trình này"),
                Location = new Point(120, y),
                AutoSize = true,
                Checked = Rule.Enabled
            };

            y += 30;
            var lblAction = new Label { Text = Utils.T("Action in schedule:", "Hành động trong lịch:"), Location = new Point(14, y + 3), AutoSize = true };
            cmbAction = new ComboBox
            {
                Location = new Point(120, y),
                Width = 384,
                DropDownStyle = ComboBoxStyle.DropDownList
            };
            cmbAction.Items.AddRange(new object[]
            {
                Utils.T("Block (deny network access)", "Chặn (cấm truy cập mạng)"),
                Utils.T("Unblock (allow TCP/UDP network access)", "Mở chặn (cho phép truy cập mạng TCP/UDP)")
            });
            cmbAction.SelectedIndex = (Rule.Action == ScheduleAction.Unblock) ? 1 : 0;

            y += 32;
            var lblDirection = new Label { Text = Utils.T("Direction:", "Chiều áp dụng:"), Location = new Point(14, y + 3), AutoSize = true };
            cmbDirection = new ComboBox
            {
                Location = new Point(120, y),
                Width = 384,
                DropDownStyle = ComboBoxStyle.DropDownList
            };
            cmbDirection.Items.AddRange(new object[]
            {
                Utils.T("⬍ Both Directions (Inbound & Outbound)", "⬍ Cả 2 chiều (Chiều Vào & Chiều Ra)"),
                Utils.T("⬇ Inbound Only (IN)", "⬇ Chỉ Chiều Vào (Inbound)"),
                Utils.T("⬆ Outbound Only (OUT)", "⬆ Chỉ Chiều Ra (Outbound)")
            });
            cmbDirection.SelectedIndex = Rule.EffectiveDirection switch
            {
                RuleDirection.In => 1,
                RuleDirection.Out => 2,
                _ => 0
            };

            y += 32;
            var lblOutside = new Label { Text = Utils.T("Outside schedule:", "Ngoài khung giờ:"), Location = new Point(14, y + 3), AutoSize = true };
            cmbOutside = new ComboBox
            {
                Location = new Point(120, y),
                Width = 384,
                DropDownStyle = ComboBoxStyle.DropDownList
            };
            cmbOutside.Items.AddRange(new object[]
            {
                Utils.T("Revert (remove scheduled rule)", "Hoàn tác (gỡ quy tắc lịch trình)"),
                Utils.T("Opposite action (Unblock <-> Block)", "Đảo ngược (Mở chặn <-> Chặn)")
            });
            cmbOutside.SelectedIndex = (Rule.OutsideBehavior == ScheduleOutsideBehavior.Opposite) ? 1 : 0;

            y += 38;
            var grpOnce = new GroupBox
            {
                Text = Utils.T("Schedule type", "Loại lịch trình"),
                Location = new Point(14, y),
                Size = new Size(490, 200)
            };

            rbOnce = new RadioButton
            {
                Text = Utils.T("One-time date & time range", "Một lần theo ngày & giờ"),
                Location = new Point(14, 22),
                AutoSize = true,
                Checked = (Rule.Kind == ScheduleKind.OnceRange)
            };
            rbOnce.CheckedChanged += (_, _) => UpdateModeControls();

            var lblOnceFrom = new Label { Text = Utils.T("From:", "Từ:"), Location = new Point(32, 50), AutoSize = true };
            dtpOnceStart = new DateTimePicker
            {
                Location = new Point(80, 46),
                Width = 175,
                Format = DateTimePickerFormat.Custom,
                CustomFormat = "yyyy-MM-dd HH:mm:ss",
                Value = ClampPickerDate(Rule.StartDateTime)
            };

            var lblOnceTo = new Label { Text = Utils.T("To:", "Đến:"), Location = new Point(268, 50), AutoSize = true };
            dtpOnceEnd = new DateTimePicker
            {
                Location = new Point(296, 46),
                Width = 175,
                Format = DateTimePickerFormat.Custom,
                CustomFormat = "yyyy-MM-dd HH:mm:ss",
                Value = ClampPickerDate(Rule.EndDateTime)
            };

            rbRecurring = new RadioButton
            {
                Text = Utils.T("Recurring (days of week & time)", "Lặp lại (ngày trong tuần & giờ)"),
                Location = new Point(14, 84),
                AutoSize = true,
                Checked = (Rule.Kind == ScheduleKind.RecurringDays)
            };
            rbRecurring.CheckedChanged += (_, _) => UpdateModeControls();

            DayOfWeek[] dayOrder =
            {
                DayOfWeek.Monday, DayOfWeek.Tuesday, DayOfWeek.Wednesday,
                DayOfWeek.Thursday, DayOfWeek.Friday, DayOfWeek.Saturday, DayOfWeek.Sunday
            };
            string[] dayLabels = Utils.IsVietnameseUi
                ? new[] { "T2", "T3", "T4", "T5", "T6", "T7", "CN" }
                : new[] { "Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun" };
            for (int i = 0; i < 7; ++i)
            {
                chkDays[i] = new CheckBox
                {
                    Text = dayLabels[i],
                    Tag = dayOrder[i],
                    Location = new Point(32 + (i * 62), 112),
                    AutoSize = true,
                    Checked = Rule.IsDaySelected(dayOrder[i])
                };
                grpOnce.Controls.Add(chkDays[i]);
            }

            var lblRecFrom = new Label { Text = Utils.T("From:", "Từ:"), Location = new Point(32, 146), AutoSize = true };
            dtpRecStart = new DateTimePicker
            {
                Location = new Point(80, 142),
                Width = 110,
                Format = DateTimePickerFormat.Custom,
                CustomFormat = "HH:mm:ss",
                ShowUpDown = true,
                Value = DateTime.Today.AddSeconds(Math.Max(0, Math.Min(86399, Rule.StartSecondsOfDay)))
            };

            var lblRecTo = new Label { Text = Utils.T("To:", "Đến:"), Location = new Point(210, 146), AutoSize = true };
            dtpRecEnd = new DateTimePicker
            {
                Location = new Point(240, 142),
                Width = 110,
                Format = DateTimePickerFormat.Custom,
                CustomFormat = "HH:mm:ss",
                ShowUpDown = true,
                Value = DateTime.Today.AddSeconds(Math.Max(0, Math.Min(86399, Rule.EndSecondsOfDay)))
            };

            var lblRecNote = new Label
            {
                Text = Utils.T("(Supports overnight spans, e.g. 22:00:00 - 06:00:00)", "(Hỗ trợ qua đêm, vd: 22:00:00 - 06:00:00)"),
                Location = new Point(32, 172),
                AutoSize = true
            };

            grpOnce.Controls.AddRange(new Control[]
            {
                rbOnce, lblOnceFrom, dtpOnceStart, lblOnceTo, dtpOnceEnd,
                rbRecurring, lblRecFrom, dtpRecStart, lblRecTo, dtpRecEnd, lblRecNote
            });

            btnOk = new Button
            {
                Text = Utils.T("OK", "Đồng ý"),
                Location = new Point(332, 387),
                Size = new Size(82, 28),
                Image = GlobalInstances.ApplyBtnIcon,
                TextImageRelation = TextImageRelation.ImageBeforeText
            };
            btnOk.Click += BtnOk_Click;

            btnCancel = new Button
            {
                Text = Utils.T("Cancel", "Hủy"),
                DialogResult = DialogResult.Cancel,
                Location = new Point(422, 387),
                Size = new Size(82, 28),
                Image = GlobalInstances.CancelBtnIcon,
                TextImageRelation = TextImageRelation.ImageBeforeText
            };

            this.AcceptButton = btnOk;
            this.CancelButton = btnCancel;
            this.Controls.AddRange(new Control[]
            {
                lblTarget, txtTarget, btnBrowseTarget,
                chkEnabled, lblAction, cmbAction, lblDirection, cmbDirection, lblOutside, cmbOutside,
                grpOnce, btnOk, btnCancel
            });

            UpdateModeControls();

            if (Utils.IsDarkModeActive(ActiveConfig.Controller))
                DarkMode = new DarkModeCS(this, false) { ColorMode = DarkModeCS.DisplayMode.DarkMode };
        }

        private static DateTime ClampPickerDate(DateTime dt)
        {
            if (dt < DateTimePicker.MinimumDateTime) return DateTime.Now;
            if (dt > DateTimePicker.MaximumDateTime) return DateTime.Now;
            return dt;
        }

        private void UpdateModeControls()
        {
            bool once = rbOnce.Checked;
            dtpOnceStart.Enabled = once;
            dtpOnceEnd.Enabled = once;

            foreach (var chk in chkDays)
                chk.Enabled = !once;
            dtpRecStart.Enabled = !once;
            dtpRecEnd.Enabled = !once;
        }

        private void BtnBrowseTarget_Click(object? sender, EventArgs e)
        {
            using var ofd = new OpenFileDialog
            {
                Filter = Utils.T("Executables (*.exe)|*.exe|All files (*.*)|*.*", "Tệp thực thi (*.exe)|*.exe|Tất cả tệp (*.*)|*.*"),
                CheckFileExists = true
            };
            if (ofd.ShowDialog(this) == DialogResult.OK)
            {
                Rule.Subject = new ExecutableSubject(ofd.FileName);
                txtTarget.Text = Rule.Subject.ToString();
            }
        }

        private void BtnOk_Click(object? sender, EventArgs e)
        {
            if (Rule.Subject is InvalidSubject)
            {
                MessageBox.Show(this, Utils.T("Please select a target executable.", "Vui lòng chọn tệp thực thi đích."), Resources.Messages.TinyWall, MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }

            Rule.Enabled = chkEnabled.Checked;
            Rule.Action = (cmbAction.SelectedIndex == 1) ? ScheduleAction.Unblock : ScheduleAction.Block;
            Rule.Direction = cmbDirection.SelectedIndex switch
            {
                1 => RuleDirection.In,
                2 => RuleDirection.Out,
                _ => RuleDirection.InOut
            };
            Rule.OutsideBehavior = (cmbOutside.SelectedIndex == 1) ? ScheduleOutsideBehavior.Opposite : ScheduleOutsideBehavior.Revert;

            if (rbOnce.Checked)
            {
                DateTime start = new DateTime(dtpOnceStart.Value.Year, dtpOnceStart.Value.Month, dtpOnceStart.Value.Day,
                    dtpOnceStart.Value.Hour, dtpOnceStart.Value.Minute, dtpOnceStart.Value.Second);
                DateTime end = new DateTime(dtpOnceEnd.Value.Year, dtpOnceEnd.Value.Month, dtpOnceEnd.Value.Day,
                    dtpOnceEnd.Value.Hour, dtpOnceEnd.Value.Minute, dtpOnceEnd.Value.Second);

                if (end <= start)
                {
                    MessageBox.Show(this, Utils.T("End date/time must be after start date/time.", "Thời điểm kết thúc phải sau thời điểm bắt đầu."), Resources.Messages.TinyWall, MessageBoxButtons.OK, MessageBoxIcon.Warning);
                    return;
                }

                Rule.Kind = ScheduleKind.OnceRange;
                Rule.StartDateTime = start;
                Rule.EndDateTime = end;
            }
            else
            {
                int mask = 0;
                for (int i = 0; i < chkDays.Length; ++i)
                {
                    if (chkDays[i].Checked)
                        mask |= (1 << (int)(DayOfWeek)chkDays[i].Tag);
                }
                if (mask == 0)
                {
                    MessageBox.Show(this, Utils.T("Please select at least one day of the week.", "Vui lòng chọn ít nhất một ngày trong tuần."), Resources.Messages.TinyWall, MessageBoxButtons.OK, MessageBoxIcon.Warning);
                    return;
                }

                int startSec = (int)dtpRecStart.Value.TimeOfDay.TotalSeconds;
                int endSec = (int)dtpRecEnd.Value.TimeOfDay.TotalSeconds;
                if (startSec == endSec)
                {
                    MessageBox.Show(this, Utils.T("Start time and end time cannot be identical.", "Giờ bắt đầu và giờ kết thúc không thể giống nhau."), Resources.Messages.TinyWall, MessageBoxButtons.OK, MessageBoxIcon.Warning);
                    return;
                }

                Rule.Kind = ScheduleKind.RecurringDays;
                Rule.DaysOfWeekMask = mask;
                Rule.StartSecondsOfDay = startSec;
                Rule.EndSecondsOfDay = endSec;
            }

            this.DialogResult = DialogResult.OK;
            this.Close();
        }
    }
}
