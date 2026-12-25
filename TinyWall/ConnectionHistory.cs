using pylorak.Utilities;
using System;
using System.Collections.Generic;
using System.IO;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace pylorak.TinyWall
{
    public enum ConnectionHistoryEvent
    {
        Invalid = 0,
        Blocked = 1,
        Closed = 2
    }

    public sealed class ConnectionHistoryEntry
    {
        public Guid Id { get; set; } = Guid.NewGuid();
        public DateTime Timestamp { get; set; }
        public ConnectionHistoryEvent Event { get; set; }
        public uint ProcessId { get; set; }
        public string ProcessName { get; set; } = string.Empty;
        public string AppPath { get; set; } = string.Empty;
        public string Services { get; set; } = string.Empty;
        public string Protocol { get; set; } = string.Empty;
        public int LocalPort { get; set; }
        public string LocalAddress { get; set; } = string.Empty;
        public int RemotePort { get; set; }
        public string RemoteAddress { get; set; } = string.Empty;
        public string Network { get; set; } = string.Empty;
        public string Direction { get; set; } = string.Empty;
        public string Reason { get; set; } = string.Empty;
        public string UserName { get; set; } = string.Empty;
        public string CommandLine { get; set; } = string.Empty;
    }

    [JsonSourceGenerationOptions(
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        GenerationMode = JsonSourceGenerationMode.Default,
        IncludeFields = true,
        WriteIndented = false)]
    [JsonSerializable(typeof(ConnectionHistoryEntry))]
    internal partial class CompactHistoryJsonContext : JsonSerializerContext
    {
    }

    public sealed class HistoryDayInfo
    {
        public string Date { get; set; } = string.Empty;
        public int Count { get; set; }
    }

    internal static class ConnectionHistoryStore
    {
        private static readonly object SyncRoot = new();
        internal static volatile int AutoRetentionDays;
        private static DateTime LastAutoPruneDateUtc = DateTime.MinValue;

        internal static string HistoryFilePath => Path.Combine(AppPaths.AppDataPath, "connections-history.jsonl");

        internal static long GetFileSizeBytes()
        {
            try
            {
                var fi = new FileInfo(HistoryFilePath);
                return fi.Exists ? fi.Length : 0;
            }
            catch
            {
                return 0;
            }
        }

        internal static void Append(ConnectionHistoryEntry entry)
        {
            if (entry.Id == Guid.Empty)
                entry.Id = Guid.NewGuid();

            string line = JsonSerializer.Serialize(entry, CompactHistoryJsonContext.Default.ConnectionHistoryEntry);
            lock (SyncRoot)
            {
                string? dir = Path.GetDirectoryName(HistoryFilePath);
                if (!string.IsNullOrEmpty(dir) && !Directory.Exists(dir))
                    Directory.CreateDirectory(dir);

                using var sw = new StreamWriter(HistoryFilePath, true, Encoding.UTF8);
                sw.WriteLine(line);
            }
        }

        internal static void AppendRange(IEnumerable<ConnectionHistoryEntry> entries)
        {
            var lines = new List<string>();
            foreach (var entry in entries)
            {
                if (entry.Id == Guid.Empty)
                    entry.Id = Guid.NewGuid();
                lines.Add(JsonSerializer.Serialize(entry, CompactHistoryJsonContext.Default.ConnectionHistoryEntry));
            }
            if (lines.Count == 0)
                return;

            lock (SyncRoot)
            {
                string? dir = Path.GetDirectoryName(HistoryFilePath);
                if (!string.IsNullOrEmpty(dir) && !Directory.Exists(dir))
                    Directory.CreateDirectory(dir);

                using var sw = new StreamWriter(HistoryFilePath, true, Encoding.UTF8);
                foreach (var line in lines)
                    sw.WriteLine(line);
            }

            int retainDays = AutoRetentionDays;
            if ((retainDays > 0) && (DateTime.UtcNow.Date > LastAutoPruneDateUtc))
            {
                LastAutoPruneDateUtc = DateTime.UtcNow.Date;
                PruneOlderThanDays(retainDays);
            }
        }

        internal static HistoryDayInfo[] GetAvailableDays(out int totalCount)
        {
            lock (SyncRoot)
            {
                totalCount = 0;
                if (!File.Exists(HistoryFilePath))
                    return Array.Empty<HistoryDayInfo>();

                var dayCounts = new Dictionary<string, int>(StringComparer.Ordinal);
                using var fs = new FileStream(HistoryFilePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
                using var sr = new StreamReader(fs, Encoding.UTF8);
                string? line;
                while ((line = sr.ReadLine()) != null)
                {
                    if (string.IsNullOrWhiteSpace(line))
                        continue;

                    if (TryExtractDatePrefix(line, out string dateIso))
                    {
                        dayCounts.TryGetValue(dateIso, out int c);
                        dayCounts[dateIso] = c + 1;
                        totalCount++;
                        continue;
                    }

                    try
                    {
                        var entry = JsonSerializer.Deserialize(line, CompactHistoryJsonContext.Default.ConnectionHistoryEntry);
                        if (entry != null)
                        {
                            string key = entry.Timestamp.ToString("yyyy-MM-dd", System.Globalization.CultureInfo.InvariantCulture);
                            dayCounts.TryGetValue(key, out int c);
                            dayCounts[key] = c + 1;
                            totalCount++;
                        }
                    }
                    catch { }
                }

                var result = new List<HistoryDayInfo>(dayCounts.Count);
                foreach (var kv in dayCounts)
                    result.Add(new HistoryDayInfo { Date = kv.Key, Count = kv.Value });
                result.Sort((a, b) => string.CompareOrdinal(b.Date, a.Date));
                return result.ToArray();
            }
        }

        internal static ConnectionHistoryEntry[] ReadDayPage(string dayIso, int offset, int count, bool newestFirst, out int dayTotalCount)
        {
            lock (SyncRoot)
            {
                dayTotalCount = 0;
                if (!File.Exists(HistoryFilePath) || string.IsNullOrWhiteSpace(dayIso))
                    return Array.Empty<ConnectionHistoryEntry>();

                var dayEntries = new List<ConnectionHistoryEntry>();
                using var fs = new FileStream(HistoryFilePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
                using var sr = new StreamReader(fs, Encoding.UTF8);
                string? line;
                while ((line = sr.ReadLine()) != null)
                {
                    if (string.IsNullOrWhiteSpace(line))
                        continue;

                    if (TryExtractDatePrefix(line, out string extractedDay))
                    {
                        if (!string.Equals(extractedDay, dayIso, StringComparison.Ordinal))
                            continue;
                    }

                    try
                    {
                        var entry = JsonSerializer.Deserialize(line, CompactHistoryJsonContext.Default.ConnectionHistoryEntry);
                        if (entry == null)
                            continue;

                        string entryDay = entry.Timestamp.ToString("yyyy-MM-dd", System.Globalization.CultureInfo.InvariantCulture);
                        if (string.Equals(entryDay, dayIso, StringComparison.Ordinal))
                            dayEntries.Add(entry);
                    }
                    catch { }
                }

                dayTotalCount = dayEntries.Count;
                if (dayTotalCount == 0 || (offset < 0) || (offset >= dayTotalCount) || (count <= 0))
                    return Array.Empty<ConnectionHistoryEntry>();

                dayEntries.Sort((a, b) => newestFirst
                    ? DateTime.Compare(b.Timestamp, a.Timestamp)
                    : DateTime.Compare(a.Timestamp, b.Timestamp));

                int take = Math.Min(count, dayTotalCount - offset);
                return dayEntries.GetRange(offset, take).ToArray();
            }
        }

        internal static ConnectionHistoryEntry[] ReadPage(int offset, int count, out int totalCount)
        {
            lock (SyncRoot)
            {
                if (!File.Exists(HistoryFilePath))
                {
                    totalCount = 0;
                    return Array.Empty<ConnectionHistoryEntry>();
                }

                totalCount = 0;
                var page = (count > 0) ? new List<ConnectionHistoryEntry>(Math.Min(count, 4096)) : new List<ConnectionHistoryEntry>();
                int end = (offset >= 0 && count > 0) ? (offset + count) : -1;

                using var fs = new FileStream(HistoryFilePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
                using var sr = new StreamReader(fs, Encoding.UTF8);
                string? line;
                while ((line = sr.ReadLine()) != null)
                {
                    if (string.IsNullOrWhiteSpace(line))
                        continue;

                    int idx = totalCount;
                    totalCount++;
                    if ((offset < 0) || (count <= 0) || (idx < offset) || (idx >= end))
                        continue;

                    try
                    {
                        var entry = JsonSerializer.Deserialize(line, CompactHistoryJsonContext.Default.ConnectionHistoryEntry);
                        if (entry != null)
                            page.Add(entry);
                    }
                    catch { }
                }

                return page.ToArray();
            }
        }

        private static bool TryExtractDatePrefix(string line, out string dateIso)
        {
            const string Token = "\"Timestamp\":\"";
            int idx = line.IndexOf(Token, StringComparison.Ordinal);
            if (idx >= 0)
            {
                int start = idx + Token.Length;
                if (start + 10 <= line.Length)
                {
                    if (char.IsDigit(line[start]) && char.IsDigit(line[start + 1])
                        && char.IsDigit(line[start + 2]) && char.IsDigit(line[start + 3])
                        && line[start + 4] == '-'
                        && char.IsDigit(line[start + 5]) && char.IsDigit(line[start + 6])
                        && line[start + 7] == '-'
                        && char.IsDigit(line[start + 8]) && char.IsDigit(line[start + 9]))
                    {
                        dateIso = line.Substring(start, 10);
                        return true;
                    }
                }
            }
            dateIso = string.Empty;
            return false;
        }

        internal static void DeleteByIds(HashSet<Guid> ids)
        {
            if (ids.Count == 0)
                return;

            lock (SyncRoot)
            {
                if (!File.Exists(HistoryFilePath))
                    return;

                var entries = ReadAllLocked();
                int before = entries.Count;
                entries.RemoveAll(e => ids.Contains(e.Id));
                if (entries.Count == before)
                    return;

                RewriteLocked(entries);
            }
        }

        internal static void Clear()
        {
            lock (SyncRoot)
            {
                if (!File.Exists(HistoryFilePath))
                    return;

                RewriteLocked(Array.Empty<ConnectionHistoryEntry>());
            }
        }

        internal static int PruneOlderThanDays(int retainDays)
        {
            if (retainDays <= 0)
                return 0;

            DateTime cutoff = DateTime.Now.Date.AddDays(-retainDays);
            lock (SyncRoot)
            {
                if (!File.Exists(HistoryFilePath))
                    return 0;

                var entries = ReadAllLocked();
                int before = entries.Count;
                entries.RemoveAll(e => e.Timestamp < cutoff);
                int removed = before - entries.Count;
                if (removed > 0)
                    RewriteLocked(entries);
                return removed;
            }
        }

        private static List<ConnectionHistoryEntry> ReadAllLocked()
        {
            var result = new List<ConnectionHistoryEntry>();
            using var fs = new FileStream(HistoryFilePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
            using var sr = new StreamReader(fs, Encoding.UTF8);
            string? line;
            while ((line = sr.ReadLine()) != null)
            {
                if (string.IsNullOrWhiteSpace(line))
                    continue;

                try
                {
                    var entry = JsonSerializer.Deserialize(line, CompactHistoryJsonContext.Default.ConnectionHistoryEntry);
                    if (entry != null)
                        result.Add(entry);
                }
                catch { }
            }
            return result;
        }

        private static void RewriteLocked(IEnumerable<ConnectionHistoryEntry> entries)
        {
            using var afu = new AtomicFileUpdater(HistoryFilePath);
            using (var sw = new StreamWriter(afu.TemporaryFilePath, false, Encoding.UTF8))
            {
                foreach (var entry in entries)
                    sw.WriteLine(JsonSerializer.Serialize(entry, CompactHistoryJsonContext.Default.ConnectionHistoryEntry));
            }
            afu.Commit();
        }
    }
}
