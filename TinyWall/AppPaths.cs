using System;
using System.IO;

namespace pylorak.TinyWall
{
    public static class AppPaths
    {
        public static string ExecutablePath { get; } = System.Reflection.Assembly.GetEntryAssembly().Location;
        public static string ExecutableFolder { get; } = Path.GetDirectoryName(ExecutablePath);

        public static bool IsPortable { get; } = DetectPortableMode();

        private static bool DetectPortableMode()
        {
            try
            {
                if (File.Exists(Path.Combine(ExecutableFolder, "portable"))
                    || File.Exists(Path.Combine(ExecutableFolder, "portable.txt")))
                {
                    return true;
                }

                string[] args = Environment.GetCommandLineArgs();
                for (int i = 1; i < args.Length; ++i)
                {
                    if (string.Equals(args[i], "/portable", StringComparison.OrdinalIgnoreCase)
                        || string.Equals(args[i], "-portable", StringComparison.OrdinalIgnoreCase))
                    {
                        return true;
                    }
                }
            }
            catch { }

            return false;
        }

        private static string EnsurePortableDataFolder()
        {
            string dir = Path.Combine(ExecutableFolder, "Data");
            if (!Directory.Exists(dir))
                Directory.CreateDirectory(dir);

            // Seed default database/hosts files if placed next to the executable.
            SeedPortableFile(dir, "profiles.json");
            SeedPortableFile(dir, "hosts.custom");
            return dir;
        }

        private static void SeedPortableFile(string dataDir, string fileName)
        {
            try
            {
                string target = Path.Combine(dataDir, fileName);
                string source = Path.Combine(ExecutableFolder, fileName);
                if (!File.Exists(target) && File.Exists(source))
                    File.Copy(source, target, false);
            }
            catch { }
        }

        public static string PrivateTemp { get; } = Path.Combine(AppDataPath, "temp");

        public static string AppDataPath
        {
            get
            {
                if (IsPortable)
                    return EnsurePortableDataFolder();

#if DEBUG
                return ExecutableFolder;
#else
                string dir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "TinyWall");
                if (!Directory.Exists(dir))
                    Directory.CreateDirectory(dir);
                return dir;
#endif
            }
        }

        public static string UserDataPath
        {
            get
            {
                if (IsPortable)
                    return EnsurePortableDataFolder();

#if DEBUG
                return ExecutableFolder;
#else
                string dir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "TinyWall");
                if (!Directory.Exists(dir))
                    Directory.CreateDirectory(dir);
                return dir;
#endif
            }
        }

        public static void EmptyFolder(string folderPath, bool removeBase)
        {
            if (!Directory.Exists(folderPath))
                return;

            try
            {
                if (removeBase)
                {
                    Directory.Delete(folderPath, true);
                }
                else
                {
                    var files = Directory.GetFiles(folderPath);
                    foreach (var f in files)
                    {
                        try { File.Delete(f); }
                        catch { }
                    }

                    var dirs = Directory.GetDirectories(folderPath);
                    foreach (var d in dirs)
                    {
                        try { Directory.Delete(d, true); }
                        catch { }
                    }
                }
            }
            catch (DirectoryNotFoundException)
            {
                // It is possible to get here despite Exists()-check above due to TOCTOU.
                // Not an error, ignore.
            }
            catch (Exception e)
            {
                // We might be executing in an (un)installer, so never fail, only log.
                Utils.LogException(e, Utils.LOG_ID_INSTALLER);
            }
        }
    }
}
