using pylorak.Utilities;
using pylorak.Windows;
using System.Collections.Generic;
using System.Net;
using System.Net.Sockets;

namespace pylorak.TinyWall
{
    public enum RemoteNetworkKind
    {
        None,
        Loopback,
        Local,
        Internet
    }

    internal static class NetworkClassifier
    {
        internal static List<IpAddrMask> GetLocalSubnets()
        {
            var subnets = new List<IpAddrMask>();
            try
            {
                if (NetworkAdapterEnumerator.EnumerateActiveAdapters(out var unicastList, out _, out _))
                {
                    foreach (var entry in unicastList)
                    {
                        if (!entry.IsLoopback)
                            subnets.Add(entry.Subnet);
                    }
                }
            }
            catch { }
            return subnets;
        }

        internal static RemoteNetworkKind ClassifyRemoteAddress(IPAddress addr, IReadOnlyList<IpAddrMask> localSubnets)
        {
            if (addr.IsIPv4MappedToIPv6)
                addr = addr.MapToIPv4();

            if (addr.Equals(IPAddress.Any) || addr.Equals(IPAddress.IPv6Any))
                return RemoteNetworkKind.None;

            if (IPAddress.IsLoopback(addr))
                return RemoteNetworkKind.Loopback;

            for (int i = 0; i < localSubnets.Count; ++i)
            {
                var subnet = localSubnets[i];
                if ((subnet.Address.AddressFamily == addr.AddressFamily) && subnet.ContainsHost(addr))
                    return RemoteNetworkKind.Local;
            }

            byte[] bytes = addr.GetAddressBytes();
            if (addr.AddressFamily == AddressFamily.InterNetwork)
            {
                // RFC 1918 private, link-local, CGNAT/VPN (100.64.0.0/10), multicast, broadcast, "this network"
                if ((bytes[0] == 10)
                    || ((bytes[0] == 172) && (bytes[1] >= 16) && (bytes[1] <= 31))
                    || ((bytes[0] == 192) && (bytes[1] == 168))
                    || ((bytes[0] == 169) && (bytes[1] == 254))
                    || ((bytes[0] == 100) && (bytes[1] >= 64) && (bytes[1] <= 127))
                    || ((bytes[0] & 0xF0) == 0xE0)
                    || ((bytes[0] == 255) && (bytes[1] == 255) && (bytes[2] == 255) && (bytes[3] == 255))
                    || (bytes[0] == 0))
                {
                    return RemoteNetworkKind.Local;
                }

                return RemoteNetworkKind.Internet;
            }
            else if (addr.AddressFamily == AddressFamily.InterNetworkV6)
            {
                if (addr.IsIPv6LinkLocal
                    || addr.IsIPv6Multicast
                    || addr.IsIPv6SiteLocal
                    || ((bytes[0] & 0xFE) == 0xFC)) // fc00::/7 Unique Local Address
                {
                    return RemoteNetworkKind.Local;
                }

                return RemoteNetworkKind.Internet;
            }

            return RemoteNetworkKind.None;
        }

        internal static string FormatNetworkKind(RemoteNetworkKind kind)
        {
            return kind switch
            {
                RemoteNetworkKind.Internet => "Internet",
                RemoteNetworkKind.Local => "Local",
                RemoteNetworkKind.Loopback => "Loopback",
                _ => string.Empty,
            };
        }
    }
}
