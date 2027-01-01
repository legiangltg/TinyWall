using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Net;
using System.Text;

namespace pylorak.TinyWall
{
    internal sealed class ConnectionDiagnosticQuery
    {
        public string AppPath { get; set; } = string.Empty;
        public string? PackageId { get; set; }
        public List<string> Services { get; set; } = new();
        public Protocol Protocol { get; set; } = Protocol.Any;
        public bool IsInbound { get; set; }
        public int LocalPort { get; set; }
        public int RemotePort { get; set; }
        public IPAddress? RemoteAddress { get; set; }
        public bool IsLocalNetwork { get; set; }
    }

    internal sealed class RuleMatchResult
    {
        public bool IsAllowed { get; set; }
        public string VerdictLabel { get; set; } = string.Empty;
        public string WinningRuleSummary { get; set; } = string.Empty;
        public string DetailsText { get; set; } = string.Empty;
        public FirewallExceptionV3? MatchedAppException { get; set; }
        public LanIpRule? MatchedLanRule { get; set; }
        public ScheduledRule? MatchedScheduleRule { get; set; }
        public int ManagerTabIndex { get; set; }
    }

    internal static class RuleMatchDiagnostics
    {
        internal static RuleMatchResult Diagnose(ConnectionDiagnosticQuery q, ServerConfiguration cfg, FirewallMode mode)
        {
            var matches = new List<(ulong Weight, bool Allow, string Desc, FirewallExceptionV3? AppEx, LanIpRule? LanRule, ScheduledRule? SchedRule, int TabIdx)>();

            if ((mode == FirewallMode.Disabled) || (mode == FirewallMode.WindowsFirewall))
            {
                return new RuleMatchResult
                {
                    IsAllowed = true,
                    VerdictLabel = Utils.T("ALLOWED (TinyWall Disabled / Windows Firewall)", "ĐƯỢC PHÉP (TinyWall đang tắt)"),
                    WinningRuleSummary = mode.ToString(),
                    DetailsText = Utils.T("TinyWall filtering is currently inactive.", "Bộ lọc TinyWall hiện không hoạt động."),
                    ManagerTabIndex = 0
                };
            }

            if (mode == FirewallMode.BlockAll)
            {
                return new RuleMatchResult
                {
                    IsAllowed = false,
                    VerdictLabel = Utils.T("BLOCKED (Block All Mode)", "BỊ CHẶN (Chế độ Chặn toàn bộ)"),
                    WinningRuleSummary = "BlockAll (DefaultBlock: 3,000,000)",
                    DetailsText = Utils.T("Firewall is currently in Block All mode.", "Tường lửa đang ở chế độ Chặn toàn bộ In & Out."),
                    ManagerTabIndex = 5
                };
            }

            var profile = cfg.ActiveProfile;
            int targetPort = q.IsInbound ? q.LocalPort : q.RemotePort;
            RuleDirection qDir = q.IsInbound ? RuleDirection.In : RuleDirection.Out;

            if ((mode == FirewallMode.LanOnly) && !q.IsLocalNetwork)
            {
                matches.Add((6500000, false, Utils.T("LAN Only Mode: Internet traffic blocked", "Chế độ Chỉ LAN: chặn toàn bộ lưu lượng Internet"), null, null, null, 2));
            }

            // 1. Blocklists (9,000,000)
            if (cfg.Blocklists.EnableBlocklists)
            {
                if ((q.RemoteAddress != null) && MatchesAddressList(q.RemoteAddress, cfg.Blocklists.CustomBlockedIps, q.IsLocalNetwork))
                {
                    matches.Add((9000000, false, Utils.T($"Blocklist Custom IP ({q.RemoteAddress}) [Weight: 9,000,000]", $"Blocklist IP tùy chỉnh ({q.RemoteAddress}) [Trọng số: 9,000,000]"), null, null, null, 2));
                }
                if ((targetPort > 0) && ((q.Protocol == Protocol.TCP) || (q.Protocol == Protocol.UDP) || (q.Protocol == Protocol.TcpUdp))
                    && MatchesPortList(targetPort, cfg.Blocklists.CustomBlockedPorts))
                {
                    matches.Add((9000000, false, Utils.T($"Blocklist Custom Port (:{targetPort}) [Weight: 9,000,000]", $"Blocklist Port tùy chỉnh (:{targetPort}) [Trọng số: 9,000,000]"), null, null, null, 1));
                }
            }

            // 2. Scheduled rules (6,500,000 / 6,400,000)
            DateTime now = DateTime.Now;
            foreach (var sr in profile.ScheduledRules)
            {
                if (!sr.Enabled || !DirectionMatches(sr.EffectiveDirection, q.IsInbound) || !SubjectMatchesQuery(sr.Subject, q))
                    continue;

                bool? effAllow = sr.IsActiveAt(now)
                    ? (sr.Action == ScheduleAction.Unblock)
                    : (sr.OutsideBehavior == ScheduleOutsideBehavior.Opposite ? (sr.Action != ScheduleAction.Unblock) : (bool?)null);

                if (effAllow.HasValue)
                {
                    ulong w = effAllow.Value ? 6400000UL : 6500000UL;
                    string act = effAllow.Value ? Utils.T("Allow", "Mở chặn") : Utils.T("Block", "Chặn");
                    string dirBadge = Utils.FormatDirectionBadge(sr.EffectiveDirection);
                    matches.Add((w, effAllow.Value, Utils.T($"Schedule: {sr.Subject} [{dirBadge}] -> {act} ({sr.FormatScheduleSummary()}) [Weight: {w:N0}]", $"Lịch trình: {sr.Subject} [{dirBadge}] -> {act} ({sr.FormatScheduleSummary()}) [Trọng số: {w:N0}]"), null, null, sr, 0));
                }
            }

            // 3. LAN / IP / Port Rules (LanBlock: 6,200,000 | LanPermit: 4,500,000)
            foreach (var lr in profile.LanRules)
            {
                if (!lr.Enabled || string.IsNullOrWhiteSpace(lr.Address))
                    continue;

                LanRuleAction lAct = q.IsInbound ? lr.InboundAction : lr.OutboundAction;
                if (lAct == LanRuleAction.Default)
                    continue;

                if (!ProtocolMatches(lr.Protocol, q.Protocol))
                    continue;

                if ((q.RemoteAddress != null) && !MatchesAddressList(q.RemoteAddress, lr.Address, q.IsLocalNetwork))
                    continue;
                if ((q.RemoteAddress == null) && !string.Equals(lr.Address, "*", StringComparison.Ordinal))
                    continue;

                string lrPorts = q.IsInbound ? lr.InboundPorts : lr.OutboundPorts;
                if (LanIpRule.SupportsPorts(lr.Protocol) && !string.IsNullOrWhiteSpace(lrPorts) && !MatchesPortList(targetPort, lrPorts))
                    continue;

                bool allow = (lAct == LanRuleAction.Allow);
                ulong w = allow ? 4500000UL : 6200000UL;
                string note = string.IsNullOrWhiteSpace(lr.Note) ? string.Empty : $" ({lr.Note})";
                matches.Add((w, allow, Utils.T($"LAN/IP Rule: {lr.Address} -> {lAct} {lr.FormatProtocol()} ({lr.FormatPortsSummary()}){note} [Weight: {w:N0}]", $"Quy tắc IP/LAN: {lr.Address} -> {(allow ? "Cho phép" : "Chặn")} {lr.FormatProtocol()} ({lr.FormatPortsSummary()}){note} [Trọng số: {w:N0}]"), null, lr, null, 2));
            }

            // 4. AppExceptions (UserBlock: 6,000,000 | UserPermit: 5,000,000)
            foreach (var ex in profile.AppExceptions)
            {
                if (ex.Disabled || !SubjectMatchesQuery(ex.Subject, q))
                    continue;

                switch (ex.Policy.PolicyType)
                {
                    case PolicyType.HardBlock:
                        matches.Add((6000000, false, Utils.T($"App Exception: {ex.Subject} -> Hard Block [Weight: 6,000,000]", $"Ngoại lệ App: {ex.Subject} -> Chặn cứng [Trọng số: 6,000,000]"), ex, null, null, 0));
                        break;

                    case PolicyType.Unrestricted:
                        {
                            var up = (UnrestrictedPolicy)ex.Policy;
                            if (!up.LocalNetworkOnly || q.IsLocalNetwork)
                                matches.Add((5000000, true, Utils.T($"App Exception: {ex.Subject} -> Unrestricted Allow [Weight: 5,000,000]", $"Ngoại lệ App: {ex.Subject} -> Mở toàn bộ [Trọng số: 5,000,000]"), ex, null, null, 0));
                            break;
                        }

                    case PolicyType.TcpUdpOnly:
                        {
                            var tp = (TcpUdpPolicy)ex.Policy;
                            if (tp.LocalNetworkOnly && !q.IsLocalNetwork)
                                break;
                            string? pList = q.IsInbound
                                ? (q.Protocol == Protocol.TCP ? tp.AllowedLocalTcpListenerPorts : (q.Protocol == Protocol.UDP ? tp.AllowedLocalUdpListenerPorts : null))
                                : (q.Protocol == Protocol.TCP ? tp.AllowedRemoteTcpConnectPorts : (q.Protocol == Protocol.UDP ? tp.AllowedRemoteUdpConnectPorts : null));
                            if (!string.IsNullOrWhiteSpace(pList) && MatchesPortList(targetPort, pList!))
                                matches.Add((5000000, true, Utils.T($"App Exception: {ex.Subject} -> Allow TCP/UDP ({pList}) [Weight: 5,000,000]", $"Ngoại lệ App: {ex.Subject} -> Cho phép TCP/UDP ({pList}) [Trọng số: 5,000,000]"), ex, null, null, 0));
                            break;
                        }

                    case PolicyType.RuleList:
                        {
                            var rp = (RuleListPolicy)ex.Policy;
                            foreach (var r in rp.Rules)
                            {
                                if ((r.Direction != RuleDirection.InOut) && (r.Direction != qDir))
                                    continue;
                                if (!ProtocolMatches(r.Protocol, q.Protocol))
                                    continue;
                                if (!string.IsNullOrWhiteSpace(r.RemoteAddresses) && ((q.RemoteAddress == null) || !MatchesAddressList(q.RemoteAddress, r.RemoteAddresses!, q.IsLocalNetwork)))
                                    continue;
                                if (!string.IsNullOrWhiteSpace(r.LocalPorts) && !MatchesPortList(q.LocalPort, r.LocalPorts!))
                                    continue;
                                if (!string.IsNullOrWhiteSpace(r.RemotePorts) && !MatchesPortList(q.RemotePort, r.RemotePorts!))
                                    continue;

                                bool allow = (r.Action == RuleAction.Allow);
                                ulong w = allow ? 5000000UL : 6000000UL;
                                string rName = string.IsNullOrWhiteSpace(r.Name) ? r.Protocol.ToString() : r.Name!;
                                matches.Add((w, allow, Utils.T($"App RuleList: {ex.Subject} -> {r.Action} ({rName}) [Weight: {w:N0}]", $"Quy tắc chi tiết App: {ex.Subject} -> {(allow ? "Cho phép" : "Chặn")} ({rName}) [Trọng số: {w:N0}]"), ex, null, null, 0));
                            }
                            break;
                        }
                }
            }

            // 5. Global AllowLocalSubnet (4,000,000) & Directional LAN/Internet policies
            if (profile.AllowLocalSubnet && q.IsLocalNetwork)
            {
                matches.Add((4000000, true, Utils.T("Global LAN Setting: AllowLocalSubnet [Weight: 4,000,000]", "Mở khóa mạng LAN toàn cục (AllowLocalSubnet) [Trọng số: 4,000,000]"), null, null, null, 2));
            }

            bool isRdpInbound = q.IsInbound && (q.LocalPort == 3389) && ((q.Protocol == Protocol.TCP) || (q.Protocol == Protocol.UDP) || (q.Protocol == Protocol.TcpUdp));
            if (profile.BlockLanInboundKeepRdp && q.IsInbound && q.IsLocalNetwork)
            {
                matches.Add((8500000, false, Utils.T("Policy: Block LAN Inbound (Keep RDP) [Weight: 8,500,000]", "Chính sách: Chặn LAN chiều Vào (giữ RDP) [Trọng số: 8,500,000]"), null, null, null, 10));
                if (isRdpInbound)
                    matches.Add((8600000, true, Utils.T("Policy: Keep RDP 3389 Inbound (LAN) [Weight: 8,600,000]", "Chính sách: Giữ cổng RDP 3389 chiều Vào (LAN) [Trọng số: 8,600,000]"), null, null, null, 10));
            }
            if (profile.BlockInternetInboundKeepRdp && q.IsInbound && !q.IsLocalNetwork)
            {
                matches.Add((8500000, false, Utils.T("Policy: Block Internet Inbound (Keep RDP) [Weight: 8,500,000]", "Chính sách: Chặn Internet chiều Vào (giữ RDP) [Trọng số: 8,500,000]"), null, null, null, 10));
                if (isRdpInbound)
                    matches.Add((8600000, true, Utils.T("Policy: Keep RDP 3389 Inbound (Internet) [Weight: 8,600,000]", "Chính sách: Giữ cổng RDP 3389 chiều Vào (Internet) [Trọng số: 8,600,000]"), null, null, null, 10));
            }
            if (!q.IsInbound && q.IsLocalNetwork)
            {
                if (profile.LanOutboundBlockPolicy == OutboundBlockScopePolicy.BlockStrict)
                    matches.Add((8500000, false, Utils.T("Policy: Block LAN Outbound (Strict) [Weight: 8,500,000]", "Chính sách: Chặn LAN chiều Ra (chặn hết) [Trọng số: 8,500,000]"), null, null, null, 11));
                else if (profile.LanOutboundBlockPolicy == OutboundBlockScopePolicy.BlockWithExceptions)
                    matches.Add((4200000, false, Utils.T("Policy: Block LAN Outbound (With Rule Exceptions) [Weight: 4,200,000]", "Chính sách: Chặn LAN chiều Ra (có ngoại lệ rule) [Trọng số: 4,200,000]"), null, null, null, 11));
            }
            if (!q.IsInbound && !q.IsLocalNetwork)
            {
                if (profile.InternetOutboundBlockPolicy == OutboundBlockScopePolicy.BlockStrict)
                    matches.Add((8500000, false, Utils.T("Policy: Block Internet Outbound (Strict) [Weight: 8,500,000]", "Chính sách: Chặn Internet chiều Ra (chặn hết) [Trọng số: 8,500,000]"), null, null, null, 11));
                else if (profile.InternetOutboundBlockPolicy == OutboundBlockScopePolicy.BlockWithExceptions)
                    matches.Add((4200000, false, Utils.T("Policy: Block Internet Outbound (With Rule Exceptions) [Weight: 4,200,000]", "Chính sách: Chặn Internet chiều Ra (có ngoại lệ rule) [Trọng số: 4,200,000]"), null, null, null, 11));
            }

            // 6. Mode default permit / block
            if ((mode == FirewallMode.AllowOutgoing) && !q.IsInbound)
                matches.Add((4000000, true, Utils.T("Mode Default: Allow Outgoing [Weight: 4,000,000]", "Mặc định chế độ: Cho phép chiều Ra [Trọng số: 4,000,000]"), null, null, null, 5));
            else if (mode == FirewallMode.Learning)
                matches.Add((4000000, true, Utils.T("Learning Mode: Auto-Permit In & Out [Weight: 4,000,000]", "Chế độ Tự học (Learning): Tự động cho phép In & Out [Trọng số: 4,000,000]"), null, null, null, 5));
            else
                matches.Add((3000000, false, Utils.T("Default Fallback Block (no matching Allow rule) [Weight: 3,000,000]", "Chặn mặc định (DefaultBlock - chưa có quy tắc cho phép khớp) [Trọng số: 3,000,000]"), null, null, null, 5));

            var ordered = matches.OrderByDescending(m => m.Weight).ThenBy(m => m.Allow ? 1 : 0).ToList();
            var win = ordered[0];

            var sb = new StringBuilder();
            sb.AppendLine(Utils.T($"Query: {(q.IsInbound ? "Inbound" : "Outbound")} {q.Protocol} | App: {(string.IsNullOrEmpty(q.AppPath) ? "System" : q.AppPath)}",
                                  $"Kết nối: {(q.IsInbound ? "Chiều Vào" : "Chiều Ra")} {q.Protocol} | App: {(string.IsNullOrEmpty(q.AppPath) ? "System" : q.AppPath)}"));
            sb.AppendLine(Utils.T($"Remote: {(q.RemoteAddress?.ToString() ?? "*")}:{q.RemotePort}  |  Local Port: {q.LocalPort}  |  Network: {(q.IsLocalNetwork ? "Local/LAN" : "Internet")}",
                                  $"Đích: {(q.RemoteAddress?.ToString() ?? "*")}:{q.RemotePort}  |  Port nội bộ: {q.LocalPort}  |  Mạng: {(q.IsLocalNetwork ? "Nội bộ/LAN" : "Internet")}"));
            sb.AppendLine();
            sb.AppendLine(Utils.T("Matched rules (sorted by WFP priority weight):", "Các quy tắc khớp (xếp theo độ ưu tiên WFP từ cao xuống thấp):"));
            for (int i = 0; i < ordered.Count; ++i)
                sb.AppendLine($"{(i == 0 ? "▶ [ACTIVE] " : "   ")}{ordered[i].Desc}");

            return new RuleMatchResult
            {
                IsAllowed = win.Allow,
                VerdictLabel = win.Allow
                    ? (mode == FirewallMode.Learning
                        ? Utils.T("ALLOWED (LEARNING)", "ĐƯỢC PHÉP (TỰ HỌC)")
                        : Utils.T("ALLOWED", "ĐƯỢC PHÉP"))
                    : Utils.T("BLOCKED", "BỊ CHẶN"),
                WinningRuleSummary = win.Desc,
                DetailsText = sb.ToString().TrimEnd(),
                MatchedAppException = win.AppEx,
                MatchedLanRule = win.LanRule,
                MatchedScheduleRule = win.SchedRule,
                ManagerTabIndex = win.TabIdx
            };
        }

        private static bool SubjectMatchesQuery(ExceptionSubject subj, ConnectionDiagnosticQuery q)
        {
            switch (subj.SubjectType)
            {
                case SubjectType.Global:
                    return true;
                case SubjectType.Executable:
                    return (subj is ExecutableSubject es) && !string.IsNullOrEmpty(q.AppPath)
                        && string.Equals(es.ExecutablePath, q.AppPath, StringComparison.OrdinalIgnoreCase);
                case SubjectType.Service:
                    return (subj is ServiceSubject ss) && !string.IsNullOrEmpty(q.AppPath)
                        && string.Equals(ss.ExecutablePath, q.AppPath, StringComparison.OrdinalIgnoreCase)
                        && q.Services.Any(s => string.Equals(s, ss.ServiceName, StringComparison.OrdinalIgnoreCase));
                case SubjectType.AppContainer:
                    return (subj is AppContainerSubject ac) && !string.IsNullOrEmpty(q.PackageId)
                        && string.Equals(ac.Sid, q.PackageId, StringComparison.OrdinalIgnoreCase);
                default:
                    return false;
            }
        }

        private static bool DirectionMatches(RuleDirection dir, bool isInbound)
        {
            return (dir == RuleDirection.InOut) || (isInbound ? (dir == RuleDirection.In) : (dir == RuleDirection.Out));
        }

        private static bool ProtocolMatches(Protocol ruleProto, Protocol queryProto)
        {
            if ((ruleProto == Protocol.Any) || (queryProto == Protocol.Any))
                return true;
            if (ruleProto == Protocol.TcpUdp)
                return (queryProto == Protocol.TCP) || (queryProto == Protocol.UDP) || (queryProto == Protocol.TcpUdp);
            return ruleProto == queryProto;
        }

        internal static bool MatchesPortList(int port, string? portList)
        {
            if (string.IsNullOrWhiteSpace(portList))
                return false;
            if (portList!.Trim() == "*")
                return true;
            if (port <= 0)
                return false;

            foreach (string token in portList.Split(new[] { ',', ';' }, StringSplitOptions.RemoveEmptyEntries))
            {
                string t = token.Trim();
                int dash = t.IndexOf('-');
                if (dash >= 0)
                {
                    if (int.TryParse(t.Substring(0, dash).Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out int minP)
                        && int.TryParse(t.Substring(dash + 1).Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out int maxP)
                        && (port >= minP) && (port <= maxP))
                        return true;
                }
                else if (int.TryParse(t, NumberStyles.Integer, CultureInfo.InvariantCulture, out int exact) && (port == exact))
                {
                    return true;
                }
            }
            return false;
        }

        internal static bool MatchesAddressList(IPAddress remoteAddr, string? addrList, bool isLocalNet)
        {
            if (string.IsNullOrWhiteSpace(addrList))
                return false;

            IPAddress addr = remoteAddr.IsIPv4MappedToIPv6 ? remoteAddr.MapToIPv4() : remoteAddr;
            foreach (string token in addrList!.Split(new[] { ',', ';' }, StringSplitOptions.RemoveEmptyEntries))
            {
                string t = token.Trim();
                if (t.Length == 0)
                    continue;
                if (t == "*")
                    return true;
                if (t.Equals(RuleDef.LOCALSUBNET_ID, StringComparison.OrdinalIgnoreCase))
                {
                    if (isLocalNet)
                        return true;
                    continue;
                }

                int slash = t.IndexOf('/');
                if (slash >= 0)
                {
                    if (IPAddress.TryParse(t.Substring(0, slash).Trim(), out IPAddress? netIp)
                        && int.TryParse(t.Substring(slash + 1).Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out int prefix)
                        && IsIpInCidr(addr, netIp, prefix))
                        return true;
                }
                else if (IPAddress.TryParse(t, out IPAddress? singleIp))
                {
                    if (singleIp.IsIPv4MappedToIPv6)
                        singleIp = singleIp.MapToIPv4();
                    if (addr.Equals(singleIp))
                        return true;
                }
            }
            return false;
        }

        internal static bool IsIpInCidr(IPAddress addr, IPAddress network, int prefixBits)
        {
            if (addr.AddressFamily != network.AddressFamily)
                return false;

            byte[] aBytes = addr.GetAddressBytes();
            byte[] nBytes = network.GetAddressBytes();
            int maxBits = aBytes.Length * 8;
            if ((prefixBits < 0) || (prefixBits > maxBits))
                return false;

            int fullBytes = prefixBits / 8;
            int remBits = prefixBits % 8;

            for (int i = 0; i < fullBytes; ++i)
            {
                if (aBytes[i] != nBytes[i])
                    return false;
            }
            if (remBits > 0)
            {
                int mask = (0xFF << (8 - remBits)) & 0xFF;
                if ((aBytes[fullBytes] & mask) != (nBytes[fullBytes] & mask))
                    return false;
            }
            return true;
        }
    }
}
