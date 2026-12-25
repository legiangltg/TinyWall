using System;
using System.IO;
using System.IO.Compression;
using System.Text;

namespace pylorak.TinyWall
{
    internal static class PortableBackupHelper
    {
        private const string FILE_SERVER_CONFIG = "ServerConfig.json";
        private const string FILE_CONTROLLER_CONFIG = "ControllerConfig.json";
        private const string FILE_HOSTS_CUSTOM = "hosts.custom";
        private const string FILE_HISTORY = "connections-history.jsonl";

        internal static void CreateBackupZip(string zipPath, ServerConfiguration serviceConfig, ControllerSettings controllerSettings)
        {
            string tempDir = Path.Combine(Path.GetTempPath(), "TinyWallBackup_" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(tempDir);
            try
            {
                SerializationHelper.SerializeToFile(serviceConfig, Path.Combine(tempDir, FILE_SERVER_CONFIG));
                SerializationHelper.SerializeToFile(controllerSettings, Path.Combine(tempDir, FILE_CONTROLLER_CONFIG));

                if (GlobalInstances.Controller.TryGetCustomHosts(out string hostsContent, out _) && !string.IsNullOrEmpty(hostsContent))
                {
                    File.WriteAllText(Path.Combine(tempDir, FILE_HOSTS_CUSTOM), hostsContent, new UTF8Encoding(false));
                }

                try
                {
                    var historyEntries = GlobalInstances.Controller.ReadAllConnectionHistory();
                    if (historyEntries.Count > 0)
                    {
                        using var sw = new StreamWriter(Path.Combine(tempDir, FILE_HISTORY), false, new UTF8Encoding(false));
                        foreach (var entry in historyEntries)
                        {
                            sw.WriteLine(System.Text.Json.JsonSerializer.Serialize(entry, CompactHistoryJsonContext.Default.ConnectionHistoryEntry));
                        }
                    }
                }
                catch { }

                if (File.Exists(zipPath))
                    File.Delete(zipPath);

                ZipFile.CreateFromDirectory(tempDir, zipPath, CompressionLevel.Optimal, false);
            }
            finally
            {
                try { Directory.Delete(tempDir, true); } catch { }
            }
        }

        internal static void RestoreBackupZip(string zipPath, out ServerConfiguration? serviceConfig, out ControllerSettings? controllerSettings, out string? customHosts, out int importedHistoryCount)
        {
            serviceConfig = null;
            controllerSettings = null;
            customHosts = null;
            importedHistoryCount = 0;

            string tempDir = Path.Combine(Path.GetTempPath(), "TinyWallRestore_" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(tempDir);
            try
            {
                ZipFile.ExtractToDirectory(zipPath, tempDir);

                string srvPath = Path.Combine(tempDir, FILE_SERVER_CONFIG);
                if (File.Exists(srvPath))
                    serviceConfig = SerializationHelper.DeserializeFromFile(srvPath, new ServerConfiguration(), true);

                string ctrlPath = Path.Combine(tempDir, FILE_CONTROLLER_CONFIG);
                if (File.Exists(ctrlPath))
                    controllerSettings = SerializationHelper.DeserializeFromFile(ctrlPath, new ControllerSettings(), true);

                string hostsPath = Path.Combine(tempDir, FILE_HOSTS_CUSTOM);
                if (File.Exists(hostsPath))
                    customHosts = File.ReadAllText(hostsPath, Encoding.UTF8);

                string histPath = Path.Combine(tempDir, FILE_HISTORY);
                if (File.Exists(histPath))
                {
                    var entries = new System.Collections.Generic.List<ConnectionHistoryEntry>();
                    foreach (string line in File.ReadLines(histPath, Encoding.UTF8))
                    {
                        if (string.IsNullOrWhiteSpace(line))
                            continue;
                        try
                        {
                            var entry = System.Text.Json.JsonSerializer.Deserialize(line, CompactHistoryJsonContext.Default.ConnectionHistoryEntry);
                            if (entry != null)
                                entries.Add(entry);
                        }
                        catch { }
                    }

                    if (entries.Count > 0)
                    {
                        GlobalInstances.Controller.AddConnectionHistory(entries.ToArray());
                        importedHistoryCount = entries.Count;
                    }
                }
            }
            finally
            {
                try { Directory.Delete(tempDir, true); } catch { }
            }
        }
    }
}
