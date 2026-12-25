using System;
using System.Collections.Generic;
using System.Net.NetworkInformation;

namespace pylorak.TinyWall
{
    internal enum RulePresetKind
    {
        BlockRiskyPorts = 0,
        AllowLanSqlAndRdp = 1,
        EnableAdMalwareBlocklists = 2,
        VpnKillSwitchOn = 3,
        VpnKillSwitchOff = 4
    }

    internal static class RulePresetsHelper
    {
        private static readonly string[] VpnAdapterKeywords =
        {
            "wireguard", "openvpn", "wintun", "tap-", "tun", "vpn",
            "tailscale", "zerotier", "cloudflare", "warp", "nordlynx",
            "proton", "mullvad", "cisco anyconnect", "fortinet"
        };

        internal static bool IsLikelyVpnInterfaceName(string name, string description)
        {
            string combined = $"{name} {description}";
            foreach (string kw in VpnAdapterKeywords)
            {
                if (combined.IndexOf(kw, StringComparison.OrdinalIgnoreCase) >= 0)
                    return true;
            }
            return false;
        }

        internal static List<string> DetectNonVpnPhysicalInterfaces()
        {
            var result = new List<string>();
            try
            {
                foreach (var ni in NetworkInterface.GetAllNetworkInterfaces())
                {
                    if ((ni.NetworkInterfaceType == NetworkInterfaceType.Loopback)
                        || (ni.NetworkInterfaceType == NetworkInterfaceType.Tunnel))
                        continue;

                    if (ni.OperationalStatus != OperationalStatus.Up)
                        continue;

                    if (IsLikelyVpnInterfaceName(ni.Name, ni.Description))
                        continue;

                    if (!string.IsNullOrWhiteSpace(ni.Name) && !result.Contains(ni.Name))
                        result.Add(ni.Name);
                }
            }
            catch { }
            return result;
        }

        internal static string ApplyPreset(ServerConfiguration cfg, RulePresetKind kind, IEnumerable<string>? interfacesOverride = null)
        {
            cfg.Normalize();
            var prof = cfg.ActiveProfile;

            switch (kind)
            {
                case RulePresetKind.BlockRiskyPorts:
                    {
                        cfg.Blocklists.EnableBlocklists = true;
                        cfg.Blocklists.CustomBlockedPorts = MergeTokens(cfg.Blocklists.CustomBlockedPorts, new[] { "23", "135", "137-139", "445" });
                        return Utils.T(
                            "Added ports 23, 135, 137-139, 445 (Telnet/RPC/NetBIOS/SMB) to Custom Blocked Ports (In & Out).",
                            "Đã thêm cổng 23, 135, 137-139, 445 (Telnet/RPC/NetBIOS/SMB) vào danh sách chặn In & Out.");
                    }

                case RulePresetKind.AllowLanSqlAndRdp:
                    {
                        var existing = prof.LanRules.Find(r =>
                            string.Equals(r.Address, "LocalSubnet", StringComparison.OrdinalIgnoreCase)
                            && (r.Protocol == Protocol.TCP)
                            && (r.InboundAction == LanRuleAction.Allow));

                        if (existing == null)
                        {
                            prof.LanRules.Add(new LanIpRule("LocalSubnet")
                            {
                                Enabled = true,
                                Protocol = Protocol.TCP,
                                InboundAction = LanRuleAction.Allow,
                                InboundPorts = "1433,3389",
                                OutboundAction = LanRuleAction.Default,
                                Note = "Preset: LAN SQL Server & RDP"
                            });
                        }
                        else
                        {
                            existing.Enabled = true;
                            existing.InboundPorts = MergeTokens(existing.InboundPorts, new[] { "1433", "3389" });
                        }
                        return Utils.T(
                            "Allowed Inbound TCP ports 1433 (SQL Server) & 3389 (RDP) from LocalSubnet only.",
                            "Đã mở cổng Vào TCP 1433 (SQL Server) & 3389 (RDP) chỉ cho mạng LAN (LocalSubnet).");
                    }

                case RulePresetKind.EnableAdMalwareBlocklists:
                    {
                        cfg.Blocklists.EnableBlocklists = true;
                        cfg.Blocklists.EnableHostsBlocklist = true;
                        cfg.Blocklists.EnablePortBlocklist = true;
                        EnsureSubscription(cfg, "StevenBlack Unified Hosts", "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts", BlocklistTarget.Domains);
                        EnsureSubscription(cfg, "Spamhaus DROP", "https://www.spamhaus.org/drop/drop.txt", BlocklistTarget.Ips);
                        return Utils.T(
                            "Enabled Hosts & Malware Ports blocklists + subscribed StevenBlack & Spamhaus feeds.",
                            "Đã bật Blocklist Tên miền & Cổng mã độc + đăng ký nguồn StevenBlack & Spamhaus.");
                    }

                case RulePresetKind.VpnKillSwitchOn:
                    {
                        var physical = interfacesOverride != null
                            ? new List<string>(interfacesOverride)
                            : DetectNonVpnPhysicalInterfaces();
                        int added = 0;
                        foreach (string iface in physical)
                        {
                            if (!string.IsNullOrWhiteSpace(iface) && !prof.BlockedInterfaces.Contains(iface))
                            {
                                prof.BlockedInterfaces.Add(iface);
                                added++;
                            }
                        }
                        return Utils.T(
                            $"VPN Kill Switch active: blocked {added} physical non-VPN interface(s) ({string.Join(", ", physical)}).",
                            $"Đã bật VPN Kill Switch: chặn {added} card mạng vật lý ngoài VPN ({string.Join(", ", physical)}).");
                    }

                case RulePresetKind.VpnKillSwitchOff:
                    {
                        int count = prof.BlockedInterfaces.Count;
                        prof.BlockedInterfaces.Clear();
                        return Utils.T(
                            $"VPN Kill Switch disabled: unblocked {count} network interface(s).",
                            $"Đã tắt VPN Kill Switch: bỏ chặn {count} giao diện mạng.");
                    }

                default:
                    return string.Empty;
            }
        }

        private static string MergeTokens(string existing, IEnumerable<string> tokensToAdd)
        {
            var set = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var ordered = new List<string>();
            foreach (string raw in (existing ?? string.Empty).Split(new[] { ',', ';' }, StringSplitOptions.RemoveEmptyEntries))
            {
                string t = raw.Trim();
                if ((t.Length > 0) && set.Add(t))
                    ordered.Add(t);
            }
            foreach (string t in tokensToAdd)
            {
                if (set.Add(t))
                    ordered.Add(t);
            }
            return string.Join(",", ordered);
        }

        private static void EnsureSubscription(ServerConfiguration cfg, string name, string url, BlocklistTarget target)
        {
            if (cfg.Blocklists.Subscriptions.Exists(s => string.Equals(s.Url, url, StringComparison.OrdinalIgnoreCase)))
                return;

            cfg.Blocklists.Subscriptions.Add(new BlocklistSubscription
            {
                Name = name,
                Url = url,
                Target = target,
                Enabled = true
            });
        }
    }
}
