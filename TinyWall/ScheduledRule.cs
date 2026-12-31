using System;
using System.Collections.Generic;
using System.Runtime.Serialization;
using System.Text.Json.Serialization.Metadata;

namespace pylorak.TinyWall
{
    public enum ScheduleAction
    {
        Block = 0,
        Unblock = 1
    }

    public enum ScheduleKind
    {
        OnceRange = 0,
        RecurringDays = 1
    }

    public enum ScheduleOutsideBehavior
    {
        Revert = 0,
        Opposite = 1
    }

    [DataContract(Namespace = "TinyWall")]
    public sealed class ScheduledRule : ISerializable<ScheduledRule>
    {
        public const int AllDaysMask = 0x7F;

        [DataMember(EmitDefaultValue = false)]
        public Guid Id { get; set; } = Guid.NewGuid();

        [DataMember(EmitDefaultValue = false)]
        public bool Enabled { get; set; } = true;

        [DataMember(EmitDefaultValue = false)]
        public ExceptionSubject Subject { get; set; } = InvalidSubject.Instance;

        [DataMember(EmitDefaultValue = false)]
        public ScheduleAction Action { get; set; } = ScheduleAction.Block;

        [DataMember(EmitDefaultValue = false)]
        public RuleDirection Direction { get; set; } = RuleDirection.InOut;

        public RuleDirection EffectiveDirection =>
            (Direction == RuleDirection.In || Direction == RuleDirection.Out) ? Direction : RuleDirection.InOut;

        [DataMember(EmitDefaultValue = false)]
        public ScheduleKind Kind { get; set; } = ScheduleKind.OnceRange;

        [DataMember(EmitDefaultValue = false)]
        public ScheduleOutsideBehavior OutsideBehavior { get; set; } = ScheduleOutsideBehavior.Revert;

        [DataMember(EmitDefaultValue = false)]
        public DateTime StartDateTime { get; set; } = DateTime.Now;

        [DataMember(EmitDefaultValue = false)]
        public DateTime EndDateTime { get; set; } = DateTime.Now.AddHours(1);

        [DataMember(EmitDefaultValue = false)]
        public int DaysOfWeekMask { get; set; } = AllDaysMask;

        [DataMember(EmitDefaultValue = false)]
        public int StartSecondsOfDay { get; set; }

        [DataMember(EmitDefaultValue = false)]
        public int EndSecondsOfDay { get; set; } = 3600;

        public ScheduledRule()
        { }

        public ScheduledRule(ExceptionSubject subject)
        {
            Subject = subject;
        }

        public bool IsDaySelected(DayOfWeek day)
        {
            return (DaysOfWeekMask & (1 << (int)day)) != 0;
        }

        public void SetDaySelected(DayOfWeek day, bool selected)
        {
            int bit = 1 << (int)day;
            if (selected)
                DaysOfWeekMask |= bit;
            else
                DaysOfWeekMask &= ~bit;
        }

        public bool IsExpiredAt(DateTime now)
        {
            return (Kind == ScheduleKind.OnceRange) && (now >= EndDateTime);
        }

        public bool IsActiveAt(DateTime now)
        {
            if (!Enabled)
                return false;

            if (Kind == ScheduleKind.OnceRange)
            {
                return (EndDateTime > StartDateTime) && (now >= StartDateTime) && (now < EndDateTime);
            }

            if (DaysOfWeekMask == 0)
                return false;

            int startSec = ClampSeconds(StartSecondsOfDay);
            int endSec = ClampSeconds(EndSecondsOfDay);
            if (startSec == endSec)
                return false;

            int nowSec = (int)now.TimeOfDay.TotalSeconds;
            if (startSec < endSec)
            {
                return IsDaySelected(now.DayOfWeek) && (nowSec >= startSec) && (nowSec < endSec);
            }
            else
            {
                if (IsDaySelected(now.DayOfWeek) && (nowSec >= startSec))
                    return true;

                DayOfWeek yesterday = now.AddDays(-1).DayOfWeek;
                return IsDaySelected(yesterday) && (nowSec < endSec);
            }
        }

        public ScheduleAction? GetEffectiveActionAt(DateTime now)
        {
            if (!Enabled)
                return null;

            if (IsActiveAt(now))
                return Action;

            if (OutsideBehavior == ScheduleOutsideBehavior.Opposite)
            {
                if ((Kind == ScheduleKind.OnceRange) && (now >= EndDateTime))
                    return null;

                return (Action == ScheduleAction.Block) ? ScheduleAction.Unblock : ScheduleAction.Block;
            }

            return null;
        }

        public DateTime? GetNextTransitionAfter(DateTime now)
        {
            if (!Enabled)
                return null;

            if (Kind == ScheduleKind.OnceRange)
            {
                if (EndDateTime <= StartDateTime)
                    return null;
                if (now < StartDateTime)
                    return StartDateTime;
                if (now < EndDateTime)
                    return EndDateTime;
                return null;
            }

            if (DaysOfWeekMask == 0)
                return null;

            int startSec = ClampSeconds(StartSecondsOfDay);
            int endSec = ClampSeconds(EndSecondsOfDay);
            if (startSec == endSec)
                return null;

            DateTime? earliest = null;
            DateTime baseDate = now.Date;
            for (int dayOffset = 0; dayOffset <= 8; ++dayOffset)
            {
                DateTime day = baseDate.AddDays(dayOffset);
                if (IsDaySelected(day.DayOfWeek))
                {
                    DateTime startCand = day.AddSeconds(startSec);
                    if ((startCand > now) && (!earliest.HasValue || (startCand < earliest.Value)))
                        earliest = startCand;
                }

                DayOfWeek endCheckDay = (startSec < endSec) ? day.DayOfWeek : day.AddDays(-1).DayOfWeek;
                if (IsDaySelected(endCheckDay))
                {
                    DateTime endCand = day.AddSeconds(endSec);
                    if ((endCand > now) && (!earliest.HasValue || (endCand < earliest.Value)))
                        earliest = endCand;
                }
            }

            return earliest;
        }

        public string FormatScheduleSummary()
        {
            if (Kind == ScheduleKind.OnceRange)
                return $"{StartDateTime:yyyy/MM/dd HH:mm:ss} - {EndDateTime:yyyy/MM/dd HH:mm:ss}";

            var dayNames = new List<string>(7);
            DayOfWeek[] order =
            {
                DayOfWeek.Monday, DayOfWeek.Tuesday, DayOfWeek.Wednesday,
                DayOfWeek.Thursday, DayOfWeek.Friday, DayOfWeek.Saturday, DayOfWeek.Sunday
            };
            string[] shortLabels = { "Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun" };
            for (int i = 0; i < order.Length; ++i)
            {
                if (IsDaySelected(order[i]))
                    dayNames.Add(shortLabels[i]);
            }

            string daysText = (dayNames.Count == 7) ? "Every day" : (dayNames.Count == 0 ? "No days" : string.Join(",", dayNames));
            var s = TimeSpan.FromSeconds(ClampSeconds(StartSecondsOfDay));
            var e = TimeSpan.FromSeconds(ClampSeconds(EndSecondsOfDay));
            return $"{daysText} {s:hh\\:mm\\:ss} - {e:hh\\:mm\\:ss}";
        }

        private static int ClampSeconds(int sec)
        {
            if (sec < 0) return 0;
            if (sec > 86399) return 86399;
            return sec;
        }

        [OnDeserialized]
        private void OnDeserialized(StreamingContext sc)
        {
            if (Direction == RuleDirection.Invalid)
                Direction = RuleDirection.InOut;
        }

        public JsonTypeInfo<ScheduledRule> GetJsonTypeInfo()
        {
            return SourceGenerationContext.Default.ScheduledRule;
        }
    }
}
