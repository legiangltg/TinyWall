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

    internal static class ConnectionHistoryStore
    {
        private static readonly object SyncRoot = new();

        internal static string HistoryFilePath => Path.Combine(AppPaths.AppDataPath, "connections-history.jsonl");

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

                var all = ReadAllLocked();
                totalCount = all.Count;

                if ((offset < 0) || (offset >= all.Count) || (count <= 0))
                    return Array.Empty<ConnectionHistoryEntry>();

                int take = Math.Min(count, all.Count - offset);
                return all.GetRange(offset, take).ToArray();
            }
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
