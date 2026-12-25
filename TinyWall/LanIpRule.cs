using pylorak.Utilities;
using System;
using System.Collections.Generic;
using System.Net;
using System.Net.Sockets;
using System.Runtime.Serialization;
using System.Text.Json.Serialization.Metadata;

namespace pylorak.TinyWall
{
    public enum LanRuleAction
    {
        Default = 0,
        Allow = 1,
        Block = 2
    }

    [DataContract(Namespace = "TinyWall")]
    public sealed class LanIpRule : ISerializable<LanIpRule>
    {
        [DataMember(EmitDefaultValue = false)]
        public Guid Id { get; set; } = Guid.NewGuid();

        [DataMember(EmitDefaultValue = false)]
        public bool Enabled { get; set; } = true;

        [DataMember(EmitDefaultValue = false)]
        public string Address { get; set; } = string.Empty;

        [DataMember(EmitDefaultValue = false)]
        public LanRuleAction InboundAction { get; set; } = LanRuleAction.Default;

        [DataMember(EmitDefaultValue = false)]
        public LanRuleAction OutboundAction { get; set; } = LanRuleAction.Default;

        [DataMember(EmitDefaultValue = false)]
        public Protocol Protocol { get; set; } = Protocol.Any;

        [DataMember(EmitDefaultValue = false)]
        public string InboundPorts { get; set; } = string.Empty;

        [DataMember(EmitDefaultValue = false)]
        public string OutboundPorts { get; set; } = string.Empty;

        [DataMember(EmitDefaultValue = false)]
        public string Note { get; set; } = string.Empty;

        public LanIpRule()
        { }

        public LanIpRule(string address)
        {
            Address = address;
        }

        public static bool SupportsPorts(Protocol protocol)
        {
            return (protocol == Protocol.TCP) || (protocol == Protocol.UDP) || (protocol == Protocol.TcpUdp);
        }

        public static bool TryNormalizeAddress(string input, out string normalized)
        {
            normalized = string.Empty;
            if (string.IsNullOrWhiteSpace(input))
                return false;

            string[] tokens = input.Split(new[] { ',' }, StringSplitOptions.RemoveEmptyEntries);
            if (tokens.Length == 0)
                return false;

            var parts = new List<string>(tokens.Length);
            for (int i = 0; i < tokens.Length; ++i)
            {
                string token = tokens[i].Trim();
                if (token.Length == 0)
                    return false;

                if (token.Equals("*", StringComparison.Ordinal))
                {
                    parts.Add("*");
                    continue;
                }
                if (token.Equals(RuleDef.LOCALSUBNET_ID, StringComparison.OrdinalIgnoreCase))
                {
                    parts.Add(RuleDef.LOCALSUBNET_ID);
                    continue;
                }
                if (token.Equals("DefaultGateway", StringComparison.OrdinalIgnoreCase))
                {
                    parts.Add("DefaultGateway");
                    continue;
                }
                if (token.Equals("DNS", StringComparison.OrdinalIgnoreCase))
                {
                    parts.Add("DNS");
                    continue;
                }

                int slash = token.IndexOf('/');
                string ipPart = (slash >= 0) ? token.Substring(0, slash).Trim() : token;
                if (!IPAddress.TryParse(ipPart, out IPAddress? ip))
                    return false;

                // Reject shorthand integer forms like "12345" for IPv4
                if ((ip.AddressFamily == AddressFamily.InterNetwork) && (ipPart.IndexOf('.') < 0))
                    return false;

                if (slash >= 0)
                {
                    string prefixPart = token.Substring(slash + 1).Trim();
                    int maxPrefix = (ip.AddressFamily == AddressFamily.InterNetwork) ? 32 : 128;
                    if (!int.TryParse(prefixPart, out int prefix) || (prefix < 0) || (prefix > maxPrefix))
                        return false;

                    parts.Add($"{ip}/{prefix}");
                }
                else
                {
                    parts.Add(ip.ToString());
                }
            }

            normalized = string.Join(",", parts);
            return normalized.Length > 0;
        }

        public static bool TryNormalizePorts(string input, out string normalized)
        {
            normalized = string.Empty;
            if (string.IsNullOrWhiteSpace(input))
                return true;

            string trimmed = input.Trim();
            if (trimmed == "*")
                return true;

            string[] tokens = trimmed.Split(new[] { ',' }, StringSplitOptions.RemoveEmptyEntries);
            if (tokens.Length == 0)
                return false;

            var parts = new List<string>(tokens.Length);
            for (int i = 0; i < tokens.Length; ++i)
            {
                string token = tokens[i].Trim();
                int dash = token.IndexOf('-');
                if (dash >= 0)
                {
                    string minStr = token.Substring(0, dash).Trim();
                    string maxStr = token.Substring(dash + 1).Trim();
                    if (!ushort.TryParse(minStr, out ushort minPort) || !ushort.TryParse(maxStr, out ushort maxPort) || (minPort == 0) || (maxPort < minPort))
                        return false;

                    parts.Add((minPort == maxPort) ? minPort.ToString() : $"{minPort}-{maxPort}");
                }
                else
                {
                    if (!ushort.TryParse(token, out ushort port) || (port == 0))
                        return false;

                    parts.Add(port.ToString());
                }
            }

            normalized = string.Join(",", parts);
            return true;
        }

        public static string FormatAction(LanRuleAction action)
        {
            return action switch
            {
                LanRuleAction.Allow => "Allow",
                LanRuleAction.Block => "Block",
                _ => "Default",
            };
        }

        public string FormatProtocol()
        {
            return Protocol switch
            {
                Protocol.Any => "Any",
                Protocol.TcpUdp => "TCP & UDP",
                Protocol.TCP => "TCP",
                Protocol.UDP => "UDP",
                Protocol.ICMPv4 => "ICMPv4",
                Protocol.ICMPv6 => "ICMPv6",
                _ => Protocol.ToString(),
            };
        }

        public string FormatPortsSummary()
        {
            if (!SupportsPorts(Protocol))
                return "All";

            string inP = string.IsNullOrWhiteSpace(InboundPorts) ? "All" : InboundPorts;
            string outP = string.IsNullOrWhiteSpace(OutboundPorts) ? "All" : OutboundPorts;
            if ((inP == "All") && (outP == "All"))
                return "All";

            return $"In: {inP} | Out: {outP}";
        }

        public JsonTypeInfo<LanIpRule> GetJsonTypeInfo()
        {
            return SourceGenerationContext.Default.LanIpRule;
        }
    }
}
