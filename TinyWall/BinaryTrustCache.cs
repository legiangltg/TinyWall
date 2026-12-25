using pylorak.Windows;
using System;
using System.Collections.Concurrent;
using System.IO;
using System.Security.Cryptography.X509Certificates;

namespace pylorak.TinyWall
{
    internal sealed class BinaryTrustInfo
    {
        public string DisplayLabel { get; set; } = string.Empty;
        public bool IsSigned { get; set; }
        public bool IsTrusted { get; set; }
        public bool IsSuspiciousPath { get; set; }
        public long LastWriteTicks { get; set; }
    }

    internal static class BinaryTrustCache
    {
        private static readonly ConcurrentDictionary<string, BinaryTrustInfo> Cache = new(StringComparer.OrdinalIgnoreCase);

        internal static bool IsSuspiciousLocation(string path)
        {
            if (string.IsNullOrWhiteSpace(path))
                return false;

            string norm = path.Replace('/', '\\');
            return (norm.IndexOf(@"\AppData\Local\Temp\", StringComparison.OrdinalIgnoreCase) >= 0)
                || (norm.IndexOf(@"\Windows\Temp\", StringComparison.OrdinalIgnoreCase) >= 0)
                || (norm.IndexOf(@"\Users\Public\", StringComparison.OrdinalIgnoreCase) >= 0)
                || (norm.IndexOf(@"\AppData\Roaming\", StringComparison.OrdinalIgnoreCase) >= 0)
                || (norm.IndexOf(@"\AppData\Local\", StringComparison.OrdinalIgnoreCase) >= 0);
        }

        internal static bool TryGetCached(string path, out BinaryTrustInfo info)
        {
            if (string.IsNullOrEmpty(path))
            {
                info = new BinaryTrustInfo();
                return false;
            }

            return Cache.TryGetValue(path, out info);
        }

        internal static BinaryTrustInfo GetOrInspect(string path)
        {
            if (string.IsNullOrWhiteSpace(path))
                return new BinaryTrustInfo();

            if (string.Equals(path, "System", StringComparison.OrdinalIgnoreCase))
            {
                var sysInfo = new BinaryTrustInfo { DisplayLabel = "Windows System", IsSigned = true, IsTrusted = true };
                Cache[path] = sysInfo;
                return sysInfo;
            }

            long writeTicks = 0;
            try
            {
                if (File.Exists(path))
                    writeTicks = File.GetLastWriteTimeUtc(path).Ticks;
            }
            catch { }

            if (Cache.TryGetValue(path, out var existing) && (existing.LastWriteTicks == writeTicks) && (writeTicks != 0))
                return existing;

            bool suspicious = IsSuspiciousLocation(path);
            var result = new BinaryTrustInfo
            {
                LastWriteTicks = writeTicks,
                IsSuspiciousPath = suspicious
            };

            try
            {
                if (!File.Exists(path))
                {
                    result.DisplayLabel = "(File missing)";
                    Cache[path] = result;
                    return result;
                }

                var verify = WinTrust.VerifyFileAuthenticode(path);
                result.IsSigned = (verify != WinTrust.VerifyResult.SIGNATURE_MISSING);
                result.IsTrusted = (verify == WinTrust.VerifyResult.SIGNATURE_VALID);

                if (result.IsTrusted)
                {
                    string signer = ExtractSignerName(path);
                    result.DisplayLabel = string.IsNullOrEmpty(signer) ? "Signed (Valid)" : signer;
                }
                else if (result.IsSigned)
                {
                    result.DisplayLabel = "[Invalid Signature!]";
                }
                else
                {
                    result.DisplayLabel = suspicious ? "Unsigned (User/Temp!)" : "Unsigned";
                }
            }
            catch
            {
                result.DisplayLabel = suspicious ? "Unknown (User/Temp!)" : string.Empty;
            }

            Cache[path] = result;
            return result;
        }

        private static string ExtractSignerName(string path)
        {
            try
            {
                using var cert = new X509Certificate2(X509Certificate.CreateFromSignedFile(path));
                string cn = cert.GetNameInfo(X509NameType.SimpleName, false);
                if (!string.IsNullOrWhiteSpace(cn))
                    return cn;
                return cert.Subject;
            }
            catch
            {
                return string.Empty;
            }
        }
    }
}
