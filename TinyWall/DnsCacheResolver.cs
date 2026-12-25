using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Runtime.InteropServices;
using System.Text.Json;
using System.Threading.Tasks;

namespace pylorak.TinyWall
{
    internal static class DnsCacheResolver
    {
        private const ushort DNS_TYPE_A = 1;
        private const ushort DNS_TYPE_AAAA = 28;
        private const uint DNS_QUERY_NO_WIRE_QUERY = 0x00000010;
        private const uint DNS_QUERY_DONT_RESET_TTL_VALUES = 0x00100000;
        private const int DnsFreeRecordList = 1;

        [StructLayout(LayoutKind.Sequential)]
        private struct DNS_CACHE_ENTRY
        {
            public IntPtr pNext;
            public IntPtr pszName;
            public ushort wType;
            public ushort wDataLength;
            public uint dwFlags;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct DNS_RECORD_HEADER
        {
            public IntPtr pNext;
            public IntPtr pName;
            public ushort wType;
            public ushort wDataLength;
            public uint Flags;
            public uint dwTtl;
            public uint dwReserved;
        }

        [DllImport("dnsapi.dll", EntryPoint = "DnsGetCacheDataTable")]
        private static extern int DnsGetCacheDataTable(out IntPtr pEntry);

        [DllImport("dnsapi.dll", EntryPoint = "DnsQuery_W", CharSet = CharSet.Unicode)]
        private static extern int DnsQuery(
            string pszName,
            ushort wType,
            uint Options,
            IntPtr pExtra,
            out IntPtr ppQueryResultsSet,
            IntPtr pReserved);

        [DllImport("dnsapi.dll", EntryPoint = "DnsRecordListFree")]
        private static extern void DnsRecordListFree(IntPtr pRecordList, int FreeType);

        internal static Dictionary<string, string> SnapshotIpToDomainMap()
        {
            var ipToDomain = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            IntPtr head = IntPtr.Zero;
            try
            {
                if (DnsGetCacheDataTable(out head) == 0 || (head == IntPtr.Zero))
                    return ipToDomain;

                IntPtr cur = head;
                int guard = 0;
                while ((cur != IntPtr.Zero) && (guard++ < 4096))
                {
                    var entry = Marshal.PtrToStructure<DNS_CACHE_ENTRY>(cur);
                    if ((entry.pszName != IntPtr.Zero) && ((entry.wType == DNS_TYPE_A) || (entry.wType == DNS_TYPE_AAAA)))
                    {
                        string? name = Marshal.PtrToStringUni(entry.pszName);
                        if (!string.IsNullOrWhiteSpace(name))
                            ReadCachedIpsForName(name!, entry.wType, ipToDomain);
                    }
                    cur = entry.pNext;
                }
            }
            catch { }
            finally
            {
                if (head != IntPtr.Zero)
                {
                    try { DnsRecordListFree(head, DnsFreeRecordList); } catch { }
                }
            }

            return ipToDomain;
        }

        private static void ReadCachedIpsForName(string domainName, ushort qType, Dictionary<string, string> ipToDomain)
        {
            IntPtr recHead = IntPtr.Zero;
            try
            {
                int status = DnsQuery(
                    domainName,
                    qType,
                    DNS_QUERY_NO_WIRE_QUERY | DNS_QUERY_DONT_RESET_TTL_VALUES,
                    IntPtr.Zero,
                    out recHead,
                    IntPtr.Zero);
                if ((status != 0) || (recHead == IntPtr.Zero))
                    return;

                int hdrSize = Marshal.SizeOf<DNS_RECORD_HEADER>();
                IntPtr recPtr = recHead;
                int guard = 0;
                while ((recPtr != IntPtr.Zero) && (guard++ < 64))
                {
                    var hdr = Marshal.PtrToStructure<DNS_RECORD_HEADER>(recPtr);
                    IntPtr dataPtr = IntPtr.Add(recPtr, hdrSize);
                    if (hdr.wType == DNS_TYPE_A)
                    {
                        byte[] ipBytes = new byte[4];
                        Marshal.Copy(dataPtr, ipBytes, 0, 4);
                        string ipStr = new IPAddress(ipBytes).ToString();
                        if (!ipToDomain.ContainsKey(ipStr))
                            ipToDomain[ipStr] = domainName;
                    }
                    else if (hdr.wType == DNS_TYPE_AAAA)
                    {
                        byte[] ipBytes = new byte[16];
                        Marshal.Copy(dataPtr, ipBytes, 0, 16);
                        string ipStr = new IPAddress(ipBytes).ToString();
                        if (!ipToDomain.ContainsKey(ipStr))
                            ipToDomain[ipStr] = domainName;
                    }
                    recPtr = hdr.pNext;
                }
            }
            catch { }
            finally
            {
                if (recHead != IntPtr.Zero)
                {
                    try { DnsRecordListFree(recHead, DnsFreeRecordList); } catch { }
                }
            }
        }
    }

    internal static class IpInfoLookupHelper
    {
        private static readonly HttpClient HttpClient = new() { Timeout = TimeSpan.FromSeconds(5) };

        internal static async Task<string> LookupFormattedIpInfoAsync(IPAddress ip)
        {
            if (ip.IsIPv4MappedToIPv6)
                ip = ip.MapToIPv4();

            var fwdMap = DnsCacheResolver.SnapshotIpToDomainMap();
            fwdMap.TryGetValue(ip.ToString(), out string? fwdDomain);
            string rdns = string.Empty;
            try
            {
                var entry = await Dns.GetHostEntryAsync(ip.ToString());
                rdns = entry.HostName ?? string.Empty;
            }
            catch { }

            string noneText = Utils.T("(none)", "(không có)");
            string fwdLine = $"{Utils.T("Forward DNS (Cache)", "DNS xuôi (Bộ nhớ đệm)")}: {(string.IsNullOrEmpty(fwdDomain) ? noneText : fwdDomain)}";
            string rdnsLine = $"{Utils.T("Reverse DNS", "DNS ngược")}: {(string.IsNullOrEmpty(rdns) ? noneText : rdns)}";

            try
            {
                using var resp = await HttpClient.GetAsync($"https://ipwho.is/{Uri.EscapeDataString(ip.ToString())}");
                string json = await resp.Content.ReadAsStringAsync();
                using var doc = JsonDocument.Parse(json);
                var root = doc.RootElement;

                bool ok = !root.TryGetProperty("success", out var succProp) || succProp.GetBoolean();
                if (!ok)
                {
                    string msg = root.TryGetProperty("message", out var msgP)
                        ? (msgP.GetString() ?? Utils.T("Reserved / Private IP", "IP nội bộ / dành riêng"))
                        : Utils.T("Lookup unavailable", "Không thể tra cứu");
                    return $"IP: {ip}\r\n{fwdLine}\r\n{rdnsLine}\r\n{Utils.T("Details", "Chi tiết")}: {msg}";
                }

                string country = root.TryGetProperty("country", out var cP) ? (cP.GetString() ?? string.Empty) : string.Empty;
                string region = root.TryGetProperty("region", out var rP) ? (rP.GetString() ?? string.Empty) : string.Empty;
                string city = root.TryGetProperty("city", out var ciP) ? (ciP.GetString() ?? string.Empty) : string.Empty;
                string isp = string.Empty;
                string org = string.Empty;
                string asn = string.Empty;
                if (root.TryGetProperty("connection", out var connP) && (connP.ValueKind == JsonValueKind.Object))
                {
                    if (connP.TryGetProperty("isp", out var ispP)) isp = ispP.GetString() ?? string.Empty;
                    if (connP.TryGetProperty("org", out var orgP)) org = orgP.GetString() ?? string.Empty;
                    if (connP.TryGetProperty("asn", out var asnP)) asn = asnP.ToString();
                }

                return
                    $"{Utils.T("IP Address", "Địa chỉ IP")}: {ip}\r\n" +
                    $"{fwdLine}\r\n" +
                    $"{rdnsLine}\r\n" +
                    $"{Utils.T("Location", "Vị trí")}: {string.Join(", ", new[] { city, region, country }.Where(s => !string.IsNullOrWhiteSpace(s)))}\r\n" +
                    $"ISP: {isp}\r\n" +
                    $"{Utils.T("Organization", "Tổ chức")}: {org}\r\n" +
                    $"ASN: {asn}";
            }
            catch (Exception ex)
            {
                return $"IP: {ip}\r\n{fwdLine}\r\n{rdnsLine}\r\n{Utils.T("Geo/WHOIS lookup failed", "Tra cứu Geo/WHOIS thất bại")}: {ex.Message}";
            }
        }
    }
}
