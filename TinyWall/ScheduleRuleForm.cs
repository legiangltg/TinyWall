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
                    Kind = rule.Kind,
                    OutsideBehavior = rule.OutsideBehavior,
                    StartDateTime = rule.StartDateTime,
                    EndDateTime = rule.EndDateTime,
                    DaysOfWeekMask = rule.DaysOfWeekMask,
                    StartSecondsOfDay = rule.StartSecondsOfDay,
                    EndSecondsOfDay = rule.EndSecondsOfDay
                }
                : Utils.DeepClone(rule);

            this.Text = "Schedule Block / Unblock - TinyWall";
            this.Icon = Resources.Icons.firewall;
            this.FormBorderStyle = FormBorderStyle.FixedDialog;
            this.MaximizeBox = false;
            this.MinimizeBox = false;
            this.StartPosition = FormStartPosition.CenterParent;
            this.ClientSize = new Size(520, 395);
            Utils.SetRightToLeft(this);

            int y = 14;
            var lblTarget = new Label { Text = "Target:", Location = new Point(14, y + 3), AutoSize = true };
            txtTarget = new TextBox
            {
                Location = new Point(120, y),
                Width = allowChangeTarget ? 295 : 384,
                ReadOnly = true,
                Text = Rule.Subject is InvalidSubject ? string.Empty : Rule.Subject.ToString()
            };
            btnBrowseTarget = new Button
            {
                Text = "Browse...",
                Location = new Point(422, y - 1),
                Size = new Size(82, 24),
                Visible = allowChangeTarget
            };
            btnBrowseTarget.Click += BtnBrowseTarget_Click;

            y += 34;
            chkEnabled = new CheckBox
            {
                Text = "Enable this schedule",
                Location = new Point(120, y),
                AutoSize = true,
                Checked = Rule.Enabled
            };

            y += 30;
            var lblAction = new Label { Text = "Action in schedule:", Location = new Point(14, y + 3), AutoSize = true };
            cmbAction = new ComboBox
            {
                Location = new Point(120, y),
                Width = 384,
                DropDownStyle = ComboBoxStyle.DropDownList
            };
            cmbAction.Items.AddRange(new object[]
            {
                "Block (deny network access)",
                "Unblock (allow network access)"
            });
            cmbAction.SelectedIndex = (Rule.Action == ScheduleAction.Unblock) ? 1 : 0;

            y += 32;
            var lblOutside = new Label { Text = "Outside schedule:", Location = new Point(14, y + 3), AutoSize = true };
            cmbOutside = new ComboBox
            {
                Location = new Point(120, y),
                Width = 384,
                DropDownStyle = ComboBoxStyle.DropDownList
            };
            cmbOutside.Items.AddRange(new object[]
            {
                "Revert (remove scheduled rule)",
                "Opposite action (Unblock <-> Block)"
            });
            cmbOutside.SelectedIndex = (Rule.OutsideBehavior == ScheduleOutsideBehavior.Opposite) ? 1 : 0;

            y += 38;
            var grpOnce = new GroupBox
            {
                Text = "Schedule type",
                Location = new Point(14, y),
                Size = new Size(490, 200)
            };

            rbOnce = new RadioButton
            {
                Text = "One-time date & time range",
                Location = new Point(14, 22),
                AutoSize = true,
                Checked = (Rule.Kind == ScheduleKind.OnceRange)
            };
            rbOnce.CheckedChanged += (_, _) => UpdateModeControls();

            var lblOnceFrom = new Label { Text = "From:", Location = new Point(32, 50), AutoSize = true };
            dtpOnceStart = new DateTimePicker
            {
                Location = new Point(80, 46),
                Width = 175,
                Format = DateTimePickerFormat.Custom,
                CustomFormat = "yyyy-MM-dd HH:mm:ss",
                Value = ClampPickerDate(Rule.StartDateTime)
            };

            var lblOnceTo = new Label { Text = "To:", Location = new Point(268, 50), AutoSize = true };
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
                Text = "Recurring (days of week & time)",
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
            string[] dayLabels = { "Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun" };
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

            var lblRecFrom = new Label { Text = "From:", Location = new Point(32, 146), AutoSize = true };
            dtpRecStart = new DateTimePicker
            {
                Location = new Point(80, 142),
                Width = 110,
                Format = DateTimePickerFormat.Custom,
                CustomFormat = "HH:mm:ss",
                ShowUpDown = true,
                Value = DateTime.Today.AddSeconds(Math.Max(0, Math.Min(86399, Rule.StartSecondsOfDay)))
            };

            var lblRecTo = new Label { Text = "To:", Location = new Point(210, 146), AutoSize = true };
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
                Text = "(Supports overnight spans, e.g. 22:00:00 - 06:00:00)",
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
                Text = "OK",
                Location = new Point(332, 355),
                Size = new Size(82, 28),
                Image = GlobalInstances.ApplyBtnIcon,
                TextImageRelation = TextImageRelation.ImageBeforeText
            };
            btnOk.Click += BtnOk_Click;

            btnCancel = new Button
            {
                Text = "Cancel",
                DialogResult = DialogResult.Cancel,
                Location = new Point(422, 355),
                Size = new Size(82, 28),
                Image = GlobalInstances.CancelBtnIcon,
                TextImageRelation = TextImageRelation.ImageBeforeText
            };

            this.AcceptButton = btnOk;
            this.CancelButton = btnCancel;
            this.Controls.AddRange(new Control[]
            {
                lblTarget, txtTarget, btnBrowseTarget,
                chkEnabled, lblAction, cmbAction, lblOutside, cmbOutside,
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
                Filter = "Executables (*.exe)|*.exe|All files (*.*)|*.*",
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
                MessageBox.Show(this, "Please select a target executable.", Resources.Messages.TinyWall, MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }

            Rule.Enabled = chkEnabled.Checked;
            Rule.Action = (cmbAction.SelectedIndex == 1) ? ScheduleAction.Unblock : ScheduleAction.Block;
            Rule.OutsideBehavior = (cmbOutside.SelectedIndex == 1) ? ScheduleOutsideBehavior.Opposite : ScheduleOutsideBehavior.Revert;

            if (rbOnce.Checked)
            {
                DateTime start = new DateTime(dtpOnceStart.Value.Year, dtpOnceStart.Value.Month, dtpOnceStart.Value.Day,
                    dtpOnceStart.Value.Hour, dtpOnceStart.Value.Minute, dtpOnceStart.Value.Second);
                DateTime end = new DateTime(dtpOnceEnd.Value.Year, dtpOnceEnd.Value.Month, dtpOnceEnd.Value.Day,
                    dtpOnceEnd.Value.Hour, dtpOnceEnd.Value.Minute, dtpOnceEnd.Value.Second);

                if (end <= start)
                {
                    MessageBox.Show(this, "End date/time must be after start date/time.", Resources.Messages.TinyWall, MessageBoxButtons.OK, MessageBoxIcon.Warning);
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
                    MessageBox.Show(this, "Please select at least one day of the week.", Resources.Messages.TinyWall, MessageBoxButtons.OK, MessageBoxIcon.Warning);
                    return;
                }

                int startSec = (int)dtpRecStart.Value.TimeOfDay.TotalSeconds;
                int endSec = (int)dtpRecEnd.Value.TimeOfDay.TotalSeconds;
                if (startSec == endSec)
                {
                    MessageBox.Show(this, "Start time and end time cannot be identical.", Resources.Messages.TinyWall, MessageBoxButtons.OK, MessageBoxIcon.Warning);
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
