using pylorak.Utilities;
using pylorak.Windows;
using System;
using System.Collections.Generic;
using System.Net;
using System.Runtime.InteropServices;
using System.Runtime.Serialization;
using System.Text;
using System.Text.Json.Serialization.Metadata;
using System.Text.RegularExpressions;

namespace pylorak.TinyWall
{
    [DataContract(Namespace = "TinyWall")]
    public sealed class NetworkProfileRule : ISerializable<NetworkProfileRule>
    {
        [DataMember(EmitDefaultValue = false)]
        public Guid Id { get; set; } = Guid.NewGuid();

        [DataMember(EmitDefaultValue = false)]
        public bool Enabled { get; set; } = true;

        [DataMember(EmitDefaultValue = false)]
        public string SsidPattern { get; set; } = string.Empty;

        [DataMember(EmitDefaultValue = false)]
        public string SubnetOrGateway { get; set; } = string.Empty;

        [DataMember(EmitDefaultValue = false)]
        public string ProfileName { get; set; } = string.Empty;

        [DataMember(EmitDefaultValue = false)]
        public string Note { get; set; } = string.Empty;

        public bool Matches(string currentSsid, IEnumerable<IpAddrMask> subnets, IEnumerable<IpAddrMask> gateways)
        {
            if (!Enabled || string.IsNullOrWhiteSpace(ProfileName))
                return false;

            bool hasSsid = !string.IsNullOrWhiteSpace(SsidPattern);
            bool hasNet = !string.IsNullOrWhiteSpace(SubnetOrGateway);
            if (!hasSsid && !hasNet)
                return false;

            if (hasSsid)
            {
                if (string.IsNullOrWhiteSpace(currentSsid))
                    return false;

                string pat = SsidPattern.Trim();
                bool ssidMatch = (pat.IndexOf('*') >= 0)
                    ? Regex.IsMatch(currentSsid, "^" + Regex.Escape(pat).Replace("\\*", ".*") + "$", RegexOptions.IgnoreCase)
                    : string.Equals(currentSsid, pat, StringComparison.OrdinalIgnoreCase);
                if (!ssidMatch)
                    return false;
            }

            if (hasNet)
            {
                if (!MatchesNetwork(SubnetOrGateway.Trim(), subnets, gateways))
                    return false;
            }

            return true;
        }

        private static bool MatchesNetwork(string pattern, IEnumerable<IpAddrMask> subnets, IEnumerable<IpAddrMask> gateways)
        {
            foreach (string token in pattern.Split(new[] { ',' }, StringSplitOptions.RemoveEmptyEntries))
            {
                string trimmed = token.Trim();
                if (trimmed.Length == 0)
                    continue;

                if (LanIpRule.TryNormalizeAddress(trimmed, out string norm) && !norm.Equals("LocalSubnet", StringComparison.OrdinalIgnoreCase))
                {
                    IpAddrMask target;
                    try { target = IpAddrMask.Parse(norm); }
                    catch { continue; }

                    foreach (var sub in subnets)
                    {
                        if (sub.Address.AddressFamily == target.Address.AddressFamily)
                        {
                            if (sub.Equals(target) || sub.Subnet.Equals(target.Subnet))
                                return true;
                            if (target.PrefixLen < 32 && sub.Address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork && target.ContainsHost(sub.Address))
                                return true;
                        }
                    }

                    foreach (var gw in gateways)
                    {
                        if ((gw.Address.AddressFamily == target.Address.AddressFamily) && target.ContainsHost(gw.Address))
                            return true;
                    }
                }
            }

            return false;
        }

        public string FormatConditionSummary()
        {
            var parts = new List<string>(2);
            if (!string.IsNullOrWhiteSpace(SsidPattern))
                parts.Add($"SSID: {SsidPattern}");
            if (!string.IsNullOrWhiteSpace(SubnetOrGateway))
                parts.Add($"Net: {SubnetOrGateway}");
            return (parts.Count > 0) ? string.Join(" & ", parts) : "(None)";
        }

        public JsonTypeInfo<NetworkProfileRule> GetJsonTypeInfo()
        {
            return SourceGenerationContext.Default.NetworkProfileRule;
        }
    }

    internal static class WifiHelper
    {
        private const uint WLAN_API_VERSION_2_0 = 2;
        private const int WLAN_INTF_OPCODE_CURRENT_CONNECTION = 7;
        private const int WLAN_INTERFACE_STATE_CONNECTED = 1;

        [StructLayout(LayoutKind.Sequential)]
        private struct WLAN_INTERFACE_INFO_LIST
        {
            public uint dwNumberOfItems;
            public uint dwIndex;
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct WLAN_INTERFACE_INFO
        {
            public Guid InterfaceGuid;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 256)]
            public string strInterfaceDescription;
            public int isState;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct DOT11_SSID
        {
            public uint uSSIDLength;
            [MarshalAs(UnmanagedType.ByValArray, SizeConst = 32)]
            public byte[] ucSSID;
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct WLAN_ASSOCIATION_ATTRIBUTES
        {
            public DOT11_SSID dot11Ssid;
            public int dot11BssType;
            [MarshalAs(UnmanagedType.ByValArray, SizeConst = 6)]
            public byte[] dot11Bssid;
            public int dot11PhyType;
            public uint uDot11PhyIndex;
            public uint wlanSignalQuality;
            public uint ulRxRate;
            public uint ulTxRate;
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct WLAN_CONNECTION_ATTRIBUTES
        {
            public int isState;
            public int wlanConnectionMode;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 256)]
            public string strProfileName;
            public WLAN_ASSOCIATION_ATTRIBUTES wlanAssociationAttributes;
        }

        [DllImport("wlanapi.dll")]
        private static extern uint WlanOpenHandle(uint dwClientVersion, IntPtr pReserved, out uint pdwNegotiatedVersion, out IntPtr phClientHandle);

        [DllImport("wlanapi.dll")]
        private static extern uint WlanCloseHandle(IntPtr hClientHandle, IntPtr pReserved);

        [DllImport("wlanapi.dll")]
        private static extern uint WlanEnumInterfaces(IntPtr hClientHandle, IntPtr pReserved, out IntPtr ppInterfaceList);

        [DllImport("wlanapi.dll")]
        private static extern uint WlanQueryInterface(
            IntPtr hClientHandle,
            ref Guid pInterfaceGuid,
            int OpCode,
            IntPtr pReserved,
            out uint pdwDataSize,
            out IntPtr ppData,
            IntPtr pWlanOpcodeValueType);

        [DllImport("wlanapi.dll")]
        private static extern void WlanFreeMemory(IntPtr pMemory);

        internal static string GetConnectedSsid()
        {
            IntPtr clientHandle = IntPtr.Zero;
            IntPtr ifListPtr = IntPtr.Zero;
            try
            {
                if (WlanOpenHandle(WLAN_API_VERSION_2_0, IntPtr.Zero, out _, out clientHandle) != 0)
                    return string.Empty;

                if (WlanEnumInterfaces(clientHandle, IntPtr.Zero, out ifListPtr) != 0 || ifListPtr == IntPtr.Zero)
                    return string.Empty;

                var listHeader = Marshal.PtrToStructure<WLAN_INTERFACE_INFO_LIST>(ifListPtr);
                int headerSize = Marshal.SizeOf<WLAN_INTERFACE_INFO_LIST>();
                int infoSize = Marshal.SizeOf<WLAN_INTERFACE_INFO>();

                for (int i = 0; i < listHeader.dwNumberOfItems; ++i)
                {
                    IntPtr itemPtr = IntPtr.Add(ifListPtr, headerSize + (i * infoSize));
                    var info = Marshal.PtrToStructure<WLAN_INTERFACE_INFO>(itemPtr);
                    if (info.isState != WLAN_INTERFACE_STATE_CONNECTED)
                        continue;

                    IntPtr connDataPtr = IntPtr.Zero;
                    try
                    {
                        Guid guid = info.InterfaceGuid;
                        if (WlanQueryInterface(clientHandle, ref guid, WLAN_INTF_OPCODE_CURRENT_CONNECTION, IntPtr.Zero, out _, out connDataPtr, IntPtr.Zero) == 0
                            && connDataPtr != IntPtr.Zero)
                        {
                            var conn = Marshal.PtrToStructure<WLAN_CONNECTION_ATTRIBUTES>(connDataPtr);
                            uint len = conn.wlanAssociationAttributes.dot11Ssid.uSSIDLength;
                            byte[] raw = conn.wlanAssociationAttributes.dot11Ssid.ucSSID;
                            if ((len > 0) && (len <= 32) && (raw != null))
                                return Encoding.UTF8.GetString(raw, 0, (int)len);
                            if (!string.IsNullOrWhiteSpace(conn.strProfileName))
                                return conn.strProfileName;
                        }
                    }
                    finally
                    {
                        if (connDataPtr != IntPtr.Zero)
                            WlanFreeMemory(connDataPtr);
                    }
                }
            }
            catch { }
            finally
            {
                if (ifListPtr != IntPtr.Zero)
                    WlanFreeMemory(ifListPtr);
                if (clientHandle != IntPtr.Zero)
                    WlanCloseHandle(clientHandle, IntPtr.Zero);
            }

            return string.Empty;
        }
    }
}
