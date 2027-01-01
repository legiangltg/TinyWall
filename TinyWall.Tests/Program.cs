using System;
using System.Collections.Generic;
using System.IO;
using System.Net;

namespace pylorak.TinyWall.Tests
{
    internal static class Program
    {
        private static int Passed;
        private static int Failed;

        private static void Assert(bool condition, string name)
        {
            if (condition)
            {
                Passed++;
                Console.WriteLine($"[PASS] {name}");
            }
            else
            {
                Failed++;
                Console.WriteLine($"[FAIL] {name}");
            }
        }

        private static int Main()
        {
            TestLanIpRuleNormalization();
            TestAddressAndPortMatching();
            TestRuleMatchDiagnosticsPrecedence();
            TestLearningModeDiagnostics();
            TestDisabledExceptionSkipped();
            TestRulesExportBundleSerializationRoundTrip();
            TestServerConfigSubscriptionsAndRetentionRoundTrip();
            TestBlocklistMergeHelpers();
            TestScheduledRuleTiming();
            TestTcpUdpPolicyMerge();
            TestWildcardMatcher();
            TestPerProcessTrafficMonitorAndSerialization();
            TestWfpInternetworkAddrByteOrder();
            TestSvchostAndRulePresets();
            TestDirectionSeparationHelpers();
            TestDirectionalScopePolicies();
            TestProcessResourceSampler();

            Console.WriteLine();
            Console.WriteLine($"Summary: {Passed} passed, {Failed} failed.");
            return (Failed == 0) ? 0 : 1;
        }

        private static void TestLanIpRuleNormalization()
        {
            Assert(LanIpRule.TryNormalizeAddress("192.168.1.50, 10.0.0.0/8, LocalSubnet", out string norm) && norm == "192.168.1.50,10.0.0.0/8,LocalSubnet", "Normalize valid IPv4/CIDR/LocalSubnet");
            Assert(!LanIpRule.TryNormalizeAddress("12345", out _), "Reject integer shorthand IPv4");
            Assert(!LanIpRule.TryNormalizeAddress("192.168.1.0/33", out _), "Reject invalid IPv4 CIDR >32");
            Assert(LanIpRule.TryNormalizePorts("80, 443, 6660-6669, 8080-8080", out string pnorm) && pnorm == "80,443,6660-6669,8080", "Normalize valid ports and single-port range");
            Assert(!LanIpRule.TryNormalizePorts("0", out _), "Reject port 0");
            Assert(!LanIpRule.TryNormalizePorts("9000-8000", out _), "Reject inverted port range");
        }

        private static void TestAddressAndPortMatching()
        {
            Assert(RuleMatchDiagnostics.IsIpInCidr(IPAddress.Parse("192.168.1.42"), IPAddress.Parse("192.168.1.0"), 24), "CIDR /24 match");
            Assert(!RuleMatchDiagnostics.IsIpInCidr(IPAddress.Parse("192.168.2.42"), IPAddress.Parse("192.168.1.0"), 24), "CIDR /24 non-match");
            Assert(RuleMatchDiagnostics.MatchesAddressList(IPAddress.Parse("10.20.30.40"), "LocalSubnet, 10.20.0.0/16", false), "MatchesAddressList CIDR");
            Assert(RuleMatchDiagnostics.MatchesAddressList(IPAddress.Parse("192.168.1.10"), "LocalSubnet", true), "MatchesAddressList LocalSubnet");
            Assert(!RuleMatchDiagnostics.MatchesAddressList(IPAddress.Parse("8.8.8.8"), "LocalSubnet", false), "MatchesAddressList Internet skips LocalSubnet");
            Assert(RuleMatchDiagnostics.MatchesPortList(6665, "80, 443, 6660-6669"), "MatchesPortList range match");
            Assert(!RuleMatchDiagnostics.MatchesPortList(8080, "80, 443, 6660-6669"), "MatchesPortList non-match");
        }

        private static void TestRuleMatchDiagnosticsPrecedence()
        {
            var cfg = new ServerConfiguration();
            cfg.Normalize();
            cfg.ActiveProfileName = "Default";
            var prof = cfg.ActiveProfile;

            var appPath = @"C:\Apps\test.exe";
            var subj = new ExecutableSubject(appPath);

            // Allow app on port 443 to 1.2.3.4 via RuleList (UserPermit = 5,000,000)
            var rpol = new RuleListPolicy();
            rpol.Rules.Add(new RuleDef(Guid.NewGuid(), FilterGroup.User, "App+IP+Port", subj, RuleAction.Allow, RuleDirection.Out, Protocol.TCP, 0)
            {
                RemoteAddresses = "1.2.3.4",
                RemotePorts = "443"
            });
            prof.AppExceptions.Add(new FirewallExceptionV3(subj, rpol));

            var qAllowed = new ConnectionDiagnosticQuery
            {
                AppPath = appPath,
                Protocol = Protocol.TCP,
                IsInbound = false,
                RemoteAddress = IPAddress.Parse("1.2.3.4"),
                RemotePort = 443,
                IsLocalNetwork = false
            };
            var resAllow = RuleMatchDiagnostics.Diagnose(qAllowed, cfg, FirewallMode.Normal);
            Assert(resAllow.IsAllowed && resAllow.MatchedAppException != null, "App+IP+Port allows exact match");

            var qDiffIp = new ConnectionDiagnosticQuery
            {
                AppPath = appPath,
                Protocol = Protocol.TCP,
                IsInbound = false,
                RemoteAddress = IPAddress.Parse("5.6.7.8"),
                RemotePort = 443,
                IsLocalNetwork = false
            };
            var resDiffIp = RuleMatchDiagnostics.Diagnose(qDiffIp, cfg, FirewallMode.Normal);
            Assert(!resDiffIp.IsAllowed, "App+IP+Port rejects mismatched remote IP");

            // LanRule Block (6,200,000) overrides App Allow (5,000,000)
            prof.LanRules.Add(new LanIpRule("1.2.3.4")
            {
                Enabled = true,
                Protocol = Protocol.TCP,
                OutboundAction = LanRuleAction.Block,
                OutboundPorts = "443"
            });
            var resLanBlk = RuleMatchDiagnostics.Diagnose(qAllowed, cfg, FirewallMode.Normal);
            Assert(!resLanBlk.IsAllowed && resLanBlk.MatchedLanRule != null, "LanRule Block (6.2M) overrides App Permit (5M)");
        }

        private static void TestDisabledExceptionSkipped()
        {
            var cfg = new ServerConfiguration();
            cfg.Normalize();
            cfg.ActiveProfileName = "Default";
            var subj = new ExecutableSubject(@"C:\Apps\app.exe");
            var ex = new FirewallExceptionV3(subj, new UnrestrictedPolicy()) { Disabled = true };
            cfg.ActiveProfile.AppExceptions.Add(ex);

            var q = new ConnectionDiagnosticQuery
            {
                AppPath = @"C:\Apps\app.exe",
                Protocol = Protocol.TCP,
                RemoteAddress = IPAddress.Parse("1.1.1.1"),
                RemotePort = 443
            };
            var res = RuleMatchDiagnostics.Diagnose(q, cfg, FirewallMode.Normal);
            Assert(!res.IsAllowed, "Disabled AppException is ignored in evaluation");
        }

        private static void TestRulesExportBundleSerializationRoundTrip()
        {
            var orig = new RulesExportBundle
            {
                CustomBlockedIps = "203.0.113.5,198.51.100.0/24",
                CustomBlockedPorts = "4444,6660-6669",
                EnablePortBlocklist = true,
                EnableHostsBlocklist = true,
                BlockedInterfaces = new List<string> { "Wi-Fi" }
            };
            orig.LanRules.Add(new LanIpRule("192.168.1.50") { OutboundAction = LanRuleAction.Block, OutboundPorts = "445" });
            orig.AppExceptions.Add(new FirewallExceptionV3(new ExecutableSubject(@"C:\Tools\demo.exe"), HardBlockPolicy.Instance) { Disabled = true });

            string tmp = Path.Combine(Path.GetTempPath(), $"tw-test-{Guid.NewGuid():N}.json");
            try
            {
                SerializationHelper.SerializeToFile(orig, tmp);
                var loaded = SerializationHelper.DeserializeFromFile(tmp, new RulesExportBundle());
                Assert(loaded.CustomBlockedIps == orig.CustomBlockedIps, "Export round-trip CustomBlockedIps");
                Assert(loaded.CustomBlockedPorts == orig.CustomBlockedPorts, "Export round-trip CustomBlockedPorts");
                Assert(loaded.BlockedInterfaces.Count == 1 && loaded.BlockedInterfaces[0] == "Wi-Fi", "Export round-trip BlockedInterfaces");
                Assert(loaded.LanRules.Count == 1 && loaded.LanRules[0].OutboundPorts == "445", "Export round-trip LanRules");
                Assert(loaded.AppExceptions.Count == 1 && loaded.AppExceptions[0].Disabled, "Export round-trip AppException Disabled flag");
            }
            finally
            {
                try { File.Delete(tmp); } catch { }
            }
        }

        private static void TestTcpUdpPolicyMerge()
        {
            var p1 = new TcpUdpPolicy { AllowedLocalTcpListenerPorts = "3389" };
            ExceptionPolicy p2Obj = new TcpUdpPolicy { AllowedRemoteTcpConnectPorts = "443" };
            bool merged = p1.MergeRulesTo(ref p2Obj);
            var p2 = (TcpUdpPolicy)p2Obj;
            Assert(merged && p2.AllowedLocalTcpListenerPorts == "3389" && p2.AllowedRemoteTcpConnectPorts == "443", "TcpUdpPolicy merge preserves In & Out ports");
        }

        private static void TestWildcardMatcher()
        {
            Assert(WildcardPathMatcher.IsPatternSyntaxValid(@"C:\Program Files\App\*\app.exe") == WildcardValidation.Success, "Wildcard valid syntax check");
            Assert(WildcardPathMatcher.IsPatternSyntaxValid("") == WildcardValidation.ErrorEmptyParameter, "Wildcard rejects empty string");
            Assert(WildcardPathMatcher.IsPatternSyntaxValid(@"relative\*\app.exe") == WildcardValidation.ErrorNotFullyQualified, "Wildcard rejects relative path");
            Assert(WildcardPathMatcher.IsPatternSyntaxValid(@"C:\Program Files\App\app.exe") == WildcardValidation.ErrorMissingWildcards, "Wildcard rejects path without wildcard");
            Assert(WildcardPathMatcher.IsPatternSyntaxValid(@"C:\Program Files\App\*\app*.exe") == WildcardValidation.ErrorWildcardedFilename, "Wildcard rejects wildcarded filename");
        }

        private static void TestLearningModeDiagnostics()
        {
            var cfg = new ServerConfiguration();
            cfg.Normalize();
            cfg.ActiveProfileName = "Default";

            var qOpen = new ConnectionDiagnosticQuery
            {
                AppPath = @"C:\Apps\newtool.exe",
                Protocol = Protocol.TCP,
                IsInbound = false,
                RemoteAddress = IPAddress.Parse("1.1.1.1"),
                RemotePort = 443
            };
            var resLearn = RuleMatchDiagnostics.Diagnose(qOpen, cfg, FirewallMode.Learning);
            Assert(resLearn.IsAllowed && resLearn.VerdictLabel.IndexOf("LEARNING", StringComparison.OrdinalIgnoreCase) >= 0
                || resLearn.VerdictLabel.IndexOf("TỰ HỌC", StringComparison.OrdinalIgnoreCase) >= 0,
                "Learning mode allows unmatched app and labels LEARNING");

            cfg.ActiveProfile.LanRules.Add(new LanIpRule("1.1.1.1")
            {
                Enabled = true,
                Protocol = Protocol.TCP,
                OutboundAction = LanRuleAction.Block,
                OutboundPorts = "443"
            });
            var resBlockedInLearn = RuleMatchDiagnostics.Diagnose(qOpen, cfg, FirewallMode.Learning);
            Assert(!resBlockedInLearn.IsAllowed, "Explicit LanRule Block (6.2M) overrides Learning mode (4M)");
        }

        private static void TestScheduledRuleTiming()
        {
            var sr = new ScheduledRule(new ExecutableSubject(@"C:\Apps\game.exe"))
            {
                Enabled = true,
                Action = ScheduleAction.Block,
                Kind = ScheduleKind.RecurringDays,
                OutsideBehavior = ScheduleOutsideBehavior.Opposite,
                DaysOfWeekMask = 0,
                StartSecondsOfDay = 22 * 3600,
                EndSecondsOfDay = 2 * 3600
            };
            sr.SetDaySelected(DayOfWeek.Friday, true);

            var friNight = new DateTime(2026, 12, 25, 23, 0, 0); // Friday 23:00
            var satEarly = new DateTime(2026, 12, 26, 1, 0, 0);  // Saturday 01:00
            var satLater = new DateTime(2026, 12, 26, 3, 0, 0);  // Saturday 03:00

            Assert(sr.IsActiveAt(friNight), "Overnight recurring schedule active on start evening");
            Assert(sr.IsActiveAt(satEarly), "Overnight recurring schedule active past midnight");
            Assert(!sr.IsActiveAt(satLater), "Overnight recurring schedule inactive after end hour");
            Assert(sr.GetEffectiveActionAt(satLater) == ScheduleAction.Unblock, "OutsideBehavior.Opposite returns opposite action");

            // Directional schedule filtering in RuleMatchDiagnostics
            var dirCfg = new ServerConfiguration();
            dirCfg.ActiveProfileName = "Default";
            dirCfg.ActiveProfile.AppExceptions.Add(new FirewallExceptionV3(new ExecutableSubject(@"C:\Apps\dirsched.exe"), new TcpUdpPolicy(true)));
            dirCfg.ActiveProfile.ScheduledRules.Add(new ScheduledRule(new ExecutableSubject(@"C:\Apps\dirsched.exe"))
            {
                Enabled = true,
                Action = ScheduleAction.Block,
                Direction = RuleDirection.Out,
                Kind = ScheduleKind.OnceRange,
                StartDateTime = DateTime.Now.AddHours(-1),
                EndDateTime = DateTime.Now.AddHours(1)
            });
            var dqOut = new ConnectionDiagnosticQuery { AppPath = @"C:\Apps\dirsched.exe", Protocol = Protocol.TCP, IsInbound = false, RemoteAddress = IPAddress.Parse("1.1.1.1"), RemotePort = 443 };
            var dqIn = new ConnectionDiagnosticQuery { AppPath = @"C:\Apps\dirsched.exe", Protocol = Protocol.TCP, IsInbound = true, RemoteAddress = IPAddress.Parse("1.1.1.1"), LocalPort = 8080 };
            Assert(!RuleMatchDiagnostics.Diagnose(dqOut, dirCfg, FirewallMode.Normal).IsAllowed, "Outbound-only schedule blocks Outbound");
            Assert(RuleMatchDiagnostics.Diagnose(dqIn, dirCfg, FirewallMode.Normal).IsAllowed, "Outbound-only schedule leaves Inbound allowed");
        }

        private static void TestBlocklistMergeHelpers()
        {
            string existingHosts = "0.0.0.0 already.blocked.com\r\n";
            string dlHosts = "# comment\r\n0.0.0.0 localhost\r\n0.0.0.0 already.blocked.com\r\n127.0.0.1 ads.example.com\r\nmalicious.example.org\r\ninvalid/path\r\n";
            string mergedHosts = BlocklistSyncHelper.MergeDownloadedHostsText(existingHosts, dlHosts, "TestFeed", out int hostAdded);
            Assert(hostAdded == 2 && mergedHosts.Contains("0.0.0.0 ads.example.com") && mergedHosts.Contains("0.0.0.0 malicious.example.org"),
                "BlocklistSyncHelper merges and deduplicates valid host domains");

            string existingIps = "203.0.113.1";
            string dlIps = "; Spamhaus DROP header\r\n203.0.113.1 # dup\r\n198.51.100.0/24 ; SBL123\r\n192.0.2.44\r\n";
            string mergedIps = BlocklistSyncHelper.MergeDownloadedIpsText(existingIps, dlIps, out int ipAdded);
            Assert(ipAdded == 2 && mergedIps == "203.0.113.1,198.51.100.0/24,192.0.2.44",
                "BlocklistSyncHelper merges and deduplicates valid IP/CIDR entries");
        }

        private static void TestServerConfigSubscriptionsAndRetentionRoundTrip()
        {
            var cfg = new ServerConfiguration();
            cfg.Normalize();
            cfg.ActiveProfileName = "Default";
            cfg.HistoryRetentionDays = 90;
            cfg.Blocklists.EnableBlocklists = true;
            cfg.Blocklists.AutoUpdateIntervalHours = 168;
            cfg.Blocklists.Subscriptions.Add(new BlocklistSubscription
            {
                Name = "Spamhaus DROP",
                Url = "https://www.spamhaus.org/drop/drop.txt",
                Target = BlocklistTarget.Ips,
                Enabled = true,
                LastEntryCount = 123
            });

            string tmp = Path.Combine(Path.GetTempPath(), $"tw-srv-test-{Guid.NewGuid():N}.json");
            try
            {
                cfg.Save(tmp);
                var loaded = ServerConfiguration.Load(tmp);
                Assert(loaded.HistoryRetentionDays == 90, "ServerConfiguration round-trip HistoryRetentionDays");
                Assert(loaded.Blocklists.AutoUpdateIntervalHours == 168, "ServerConfiguration round-trip AutoUpdateIntervalHours");
                Assert(loaded.Blocklists.Subscriptions.Count == 1 && loaded.Blocklists.Subscriptions[0].Name == "Spamhaus DROP",
                    "ServerConfiguration round-trip BlocklistSubscriptions");
            }
            finally
            {
                try { File.Delete(tmp); } catch { }
            }
        }

        private static void TestPerProcessTrafficMonitorAndSerialization()
        {
            Assert(PerProcessTrafficMonitor.FormatByteCount(0) == "0 B", "FormatByteCount 0 B");
            Assert(PerProcessTrafficMonitor.FormatByteCount(1536) == "1.5 KB", "FormatByteCount 1.5 KB");
            Assert(PerProcessTrafficMonitor.FormatByteRate(0) == "-", "FormatByteRate idle dash");
            Assert(PerProcessTrafficMonitor.FormatByteRate(2048) == "2.0 KB/s", "FormatByteRate 2.0 KB/s");

            Assert(PerProcessTrafficMonitor.TryParseFormattedBytes("1.50 MB", out long parsedMb) && parsedMb > 1_500_000, "TryParseFormattedBytes parses MB");
            Assert(PerProcessTrafficMonitor.TryParseFormattedBytes("2.0 KB / 1.0 MB", out long parsedCombo) && parsedCombo > 1_048_576, "TryParseFormattedBytes sums Up / Down");
            Assert(PerProcessTrafficMonitor.TryParseFormattedBytes("-", out long parsedDash) && parsedDash == 0, "TryParseFormattedBytes dash == 0");

            using var mon = new PerProcessTrafficMonitor();
            mon.RecordTransfer(1001, isSend: true, bytes: 2048);
            mon.RecordTransfer(1001, isSend: false, bytes: 4096);
            mon.RecordTransfer(1002, isSend: false, bytes: 1024); // shares same app exe as 1001
            mon.SampleRates(pid => (pid == 1001 || pid == 1002) ? @"C:\Apps\browser.exe" : @"C:\Apps\other.exe");
            mon.GetSnapshot(out var pidStats, out var appStats);

            Assert(pidStats.Length == 2, "PerProcessTrafficMonitor keeps per-PID breakdown");
            Assert(appStats.Length == 1 && appStats[0].TotalSentBytes == 2048 && appStats[0].TotalReceivedBytes == 5120,
                "PerProcessTrafficMonitor aggregates multi-PID bytes per App");

            var msg = TwMessageGetProcessTraffic.CreateRequest().CreateResponse(pidStats, appStats, true);
            byte[] wire = SerializationHelper.Serialize<TwMessage>(msg);
            var roundTrip = SerializationHelper.Deserialize<TwMessage>(wire, TwMessageComError.Instance) as TwMessageGetProcessTraffic;
            Assert(roundTrip != null && roundTrip.MonitorActive && roundTrip.AppStats.Length == 1 && roundTrip.AppStats[0].TotalReceivedBytes == 5120,
                "TwMessageGetProcessTraffic SourceGen JSON round-trip");
        }

        private static unsafe void TestWfpInternetworkAddrByteOrder()
        {
            var v4 = new pylorak.Windows.WFP.Interop.InternetworkAddr { AddrV4 = 0xC0A8011Fu };
            Assert(new IPAddress(v4.ToByteArray(false)).ToString() == "192.168.1.31", "WFP IPv4 host-order converts cleanly");

            var v6 = new pylorak.Windows.WFP.Interop.InternetworkAddr();
            byte[] linkLocal = IPAddress.Parse("fe80::b84f:242e:ab29:f1e3").GetAddressBytes();
            for (int i = 0; i < 16; ++i)
                v6.AddrV6[i] = linkLocal[i];
            Assert(new IPAddress(v6.ToByteArray(true)).IsIPv6LinkLocal, "WFP IPv6 preserves network byte order (fe80:: stays LinkLocal)");
        }

        private static void TestSvchostAndRulePresets()
        {
            Assert(Utils.ResolveKnownSvchostService(RuleDirection.Out, 5355, 53454) == "Dnscache", "Svchost resolves UDP 5355 LLMNR to Dnscache");
            Assert(Utils.ResolveKnownSvchostService(RuleDirection.In, 3389, 55000) == "termservice", "Svchost resolves Inbound 3389 to termservice");

            var ctrlSettings = new ControllerSettings();
            Assert(ctrlSettings.SuppressPopupsInFullscreen, "SuppressPopupsInFullscreen enabled by default");

            var cfg = new ServerConfiguration();
            cfg.Normalize();
            cfg.ActiveProfileName = "Default";

            RulePresetsHelper.ApplyPreset(cfg, RulePresetKind.AllowLanSqlAndRdp);
            Assert(cfg.ActiveProfile.LanRules.Exists(r => r.InboundPorts.Contains("1433") && r.InboundPorts.Contains("3389") && r.Address == "LocalSubnet"),
                "Preset AllowLanSqlAndRdp adds LocalSubnet 1433/3389 rule");

            RulePresetsHelper.ApplyPreset(cfg, RulePresetKind.BlockRiskyPorts);
            Assert(cfg.Blocklists.EnableBlocklists && cfg.Blocklists.CustomBlockedPorts.Contains("445"),
                "Preset BlockRiskyPorts blocks SMB 445");

            RulePresetsHelper.ApplyPreset(cfg, RulePresetKind.EnableAdMalwareBlocklists);
            Assert(cfg.Blocklists.EnableHostsBlocklist && cfg.Blocklists.EnablePortBlocklist && cfg.Blocklists.Subscriptions.Count >= 2,
                "Preset EnableAdMalwareBlocklists configures feeds");

            RulePresetsHelper.ApplyPreset(cfg, RulePresetKind.VpnKillSwitchOn, new[] { "Ethernet", "Wi-Fi" });
            Assert(cfg.ActiveProfile.BlockedInterfaces.Count == 2, "Preset VpnKillSwitchOn blocks physical interfaces");

            RulePresetsHelper.ApplyPreset(cfg, RulePresetKind.VpnKillSwitchOff);
            Assert(cfg.ActiveProfile.BlockedInterfaces.Count == 0, "Preset VpnKillSwitchOff restores interfaces");
        }

        private static void TestDirectionSeparationHelpers()
        {
            string inBadge = Utils.FormatDirectionBadge(RuleDirection.In);
            string outBadge = Utils.FormatDirectionBadge(RuleDirection.Out);
            Assert(Utils.IsInboundDirectionText(inBadge) && !Utils.IsOutboundDirectionText(inBadge), "Inbound badge parses cleanly as In only");
            Assert(Utils.IsOutboundDirectionText(outBadge) && !Utils.IsInboundDirectionText(outBadge), "Outbound badge parses cleanly as Out only");

            var subj = new ExecutableSubject(@"C:\Apps\dirtest.exe");
            var allowOutOnly = Utils.BuildDirectionalAppException(subj, allow: true, RuleDirection.Out);
            Utils.SummarizeAppExceptionInOut(allowOutOnly, out _, out _, out _, out int maskOut);
            Assert(maskOut == Utils.DirMaskOut, "Allow Outbound-only exception reports Outbound-only DirMask");

            var cfg = new ServerConfiguration();
            cfg.Normalize();
            cfg.ActiveProfileName = "Default";
            cfg.ActiveProfile.AppExceptions.Add(allowOutOnly);

            var outQuery = new ConnectionDiagnosticQuery
            {
                AppPath = subj.ExecutablePath,
                Protocol = Protocol.TCP,
                IsInbound = false,
                RemoteAddress = IPAddress.Parse("1.1.1.1"),
                RemotePort = 443
            };
            var inQuery = new ConnectionDiagnosticQuery
            {
                AppPath = subj.ExecutablePath,
                Protocol = Protocol.TCP,
                IsInbound = true,
                RemoteAddress = IPAddress.Parse("1.1.1.1"),
                LocalPort = 8080
            };
            Assert(RuleMatchDiagnostics.Diagnose(outQuery, cfg, FirewallMode.Normal).IsAllowed, "Allow Outbound-only permits Outbound TCP");
            Assert(!RuleMatchDiagnostics.Diagnose(inQuery, cfg, FirewallMode.Normal).IsAllowed, "Allow Outbound-only keeps Inbound blocked");

            var blockInOnly = Utils.BuildDirectionalAppException(subj, allow: false, RuleDirection.In);
            Utils.SummarizeAppExceptionInOut(blockInOnly, out _, out _, out _, out int maskIn);
            Assert(maskIn == Utils.DirMaskIn, "Block Inbound-only exception reports Inbound-only DirMask");

            // Popup default scope & direction persistence (including "App" index 0 and "InOut")
            var cs = new ControllerSettings
            {
                DefaultPopupRuleScope = "App",
                DefaultPopupDirection = "InOut"
            };
            byte[] rawCs = SerializationHelper.Serialize(cs);
            var rtCs = SerializationHelper.Deserialize(rawCs, new ControllerSettings());
            Assert(rtCs.ResolvePopupRuleScope() == PopupRuleScope.App && rtCs.ResolvePopupDirection(RuleDirection.Out) == RuleDirection.InOut,
                "ControllerSettings preserves Popup default scope App and InOut direction");

            var defCs = new ControllerSettings();
            Assert(defCs.ResolvePopupRuleScope() == PopupRuleScope.AppAndIpAndPort
                && defCs.ResolvePopupDirection(RuleDirection.In) == RuleDirection.In
                && defCs.ResolvePopupDirection(RuleDirection.Out) == RuleDirection.Out
                && !defCs.TrayLeftClickOpensDashboard
                && defCs.TrayMiddleClickAction == "Connections",
                "ControllerSettings defaults to AppAndIpAndPort, Auto direction, and Connections middle-click");
        }

        private static void TestDirectionalScopePolicies()
        {
            var cfg = new ServerConfiguration { ActiveProfileName = "Default" };
            var appSubj = new ExecutableSubject(@"C:\Apps\client.exe");
            cfg.ActiveProfile.AllowLocalSubnet = true;
            cfg.ActiveProfile.AppExceptions.Add(new FirewallExceptionV3(appSubj, new TcpUdpPolicy(true)));

            // 1. Block LAN Inbound (Keep RDP)
            cfg.ActiveProfile.BlockLanInboundKeepRdp = true;
            var qLanSmbIn = new ConnectionDiagnosticQuery { AppPath = appSubj.ExecutablePath, Protocol = Protocol.TCP, IsInbound = true, LocalPort = 445, RemoteAddress = IPAddress.Parse("192.168.1.50"), IsLocalNetwork = true };
            var qLanRdpIn = new ConnectionDiagnosticQuery { AppPath = @"C:\Windows\System32\svchost.exe", Protocol = Protocol.TCP, IsInbound = true, LocalPort = 3389, RemoteAddress = IPAddress.Parse("192.168.1.50"), IsLocalNetwork = true };
            var qInetWebIn = new ConnectionDiagnosticQuery { AppPath = appSubj.ExecutablePath, Protocol = Protocol.TCP, IsInbound = true, LocalPort = 80, RemoteAddress = IPAddress.Parse("8.8.8.8"), IsLocalNetwork = false };

            Assert(!RuleMatchDiagnostics.Diagnose(qLanSmbIn, cfg, FirewallMode.Normal).IsAllowed, "BlockLanInboundKeepRdp blocks non-RDP LAN Inbound");
            Assert(RuleMatchDiagnostics.Diagnose(qLanRdpIn, cfg, FirewallMode.Normal).IsAllowed, "BlockLanInboundKeepRdp preserves RDP 3389 LAN Inbound");
            Assert(RuleMatchDiagnostics.Diagnose(qInetWebIn, cfg, FirewallMode.Normal).IsAllowed, "BlockLanInboundKeepRdp leaves Internet Inbound untouched");

            // 2. Block Internet Inbound (Keep RDP)
            cfg.ActiveProfile.BlockLanInboundKeepRdp = false;
            cfg.ActiveProfile.BlockInternetInboundKeepRdp = true;
            var qInetRdpIn = new ConnectionDiagnosticQuery { AppPath = @"C:\Windows\System32\svchost.exe", Protocol = Protocol.TCP, IsInbound = true, LocalPort = 3389, RemoteAddress = IPAddress.Parse("1.2.3.4"), IsLocalNetwork = false };
            Assert(!RuleMatchDiagnostics.Diagnose(qInetWebIn, cfg, FirewallMode.Normal).IsAllowed, "BlockInternetInboundKeepRdp blocks non-RDP Internet Inbound");
            Assert(RuleMatchDiagnostics.Diagnose(qInetRdpIn, cfg, FirewallMode.Normal).IsAllowed, "BlockInternetInboundKeepRdp preserves RDP 3389 Internet Inbound");
            Assert(RuleMatchDiagnostics.Diagnose(qLanSmbIn, cfg, FirewallMode.Normal).IsAllowed, "BlockInternetInboundKeepRdp leaves LAN Inbound untouched");

            // 3. Block LAN Outbound (With Rule Exceptions vs Strict)
            cfg.ActiveProfile.BlockInternetInboundKeepRdp = false;
            var qLanOutConfigured = new ConnectionDiagnosticQuery { AppPath = appSubj.ExecutablePath, Protocol = Protocol.TCP, IsInbound = false, RemotePort = 1433, RemoteAddress = IPAddress.Parse("192.168.1.10"), IsLocalNetwork = true };
            var qLanOutUnconfigured = new ConnectionDiagnosticQuery { AppPath = @"C:\Apps\other.exe", Protocol = Protocol.TCP, IsInbound = false, RemotePort = 80, RemoteAddress = IPAddress.Parse("192.168.1.10"), IsLocalNetwork = true };

            cfg.ActiveProfile.LanOutboundBlockPolicy = OutboundBlockScopePolicy.BlockWithExceptions;
            Assert(!RuleMatchDiagnostics.Diagnose(qLanOutUnconfigured, cfg, FirewallMode.Normal).IsAllowed, "BlockLanOutbound WithExceptions blocks unconfigured LAN Outbound even with AllowLocalSubnet");
            Assert(RuleMatchDiagnostics.Diagnose(qLanOutConfigured, cfg, FirewallMode.Normal).IsAllowed, "BlockLanOutbound WithExceptions permits configured App rule");

            cfg.ActiveProfile.LanOutboundBlockPolicy = OutboundBlockScopePolicy.BlockStrict;
            Assert(!RuleMatchDiagnostics.Diagnose(qLanOutConfigured, cfg, FirewallMode.Normal).IsAllowed, "BlockLanOutbound Strict blocks even configured App rule on LAN Outbound");

            // 4. Block Internet Outbound (With Rule Exceptions vs Strict)
            cfg.ActiveProfile.LanOutboundBlockPolicy = OutboundBlockScopePolicy.Default;
            var qInetOutConfigured = new ConnectionDiagnosticQuery { AppPath = appSubj.ExecutablePath, Protocol = Protocol.TCP, IsInbound = false, RemotePort = 443, RemoteAddress = IPAddress.Parse("1.1.1.1"), IsLocalNetwork = false };
            var qInetOutUnconfigured = new ConnectionDiagnosticQuery { AppPath = @"C:\Apps\other.exe", Protocol = Protocol.TCP, IsInbound = false, RemotePort = 443, RemoteAddress = IPAddress.Parse("1.1.1.1"), IsLocalNetwork = false };

            cfg.ActiveProfile.InternetOutboundBlockPolicy = OutboundBlockScopePolicy.BlockWithExceptions;
            Assert(!RuleMatchDiagnostics.Diagnose(qInetOutUnconfigured, cfg, FirewallMode.AllowOutgoing).IsAllowed, "BlockInternetOutbound WithExceptions blocks unconfigured Outbound even in AllowOutgoing");
            Assert(RuleMatchDiagnostics.Diagnose(qInetOutConfigured, cfg, FirewallMode.AllowOutgoing).IsAllowed, "BlockInternetOutbound WithExceptions permits configured App rule");

            cfg.ActiveProfile.InternetOutboundBlockPolicy = OutboundBlockScopePolicy.BlockStrict;
            Assert(!RuleMatchDiagnostics.Diagnose(qInetOutConfigured, cfg, FirewallMode.AllowOutgoing).IsAllowed, "BlockInternetOutbound Strict blocks even configured App rule to Internet");

            // 5. Serialization round-trip
            cfg.ActiveProfile.BlockLanInboundKeepRdp = true;
            cfg.ActiveProfile.BlockInternetInboundKeepRdp = true;
            cfg.ActiveProfile.LanOutboundBlockPolicy = OutboundBlockScopePolicy.BlockWithExceptions;
            cfg.ActiveProfile.InternetOutboundBlockPolicy = OutboundBlockScopePolicy.BlockStrict;
            byte[] raw = SerializationHelper.Serialize(cfg);
            var rt = SerializationHelper.Deserialize(raw, new ServerConfiguration());
            Assert(rt.ActiveProfile.BlockLanInboundKeepRdp
                && rt.ActiveProfile.BlockInternetInboundKeepRdp
                && rt.ActiveProfile.LanOutboundBlockPolicy == OutboundBlockScopePolicy.BlockWithExceptions
                && rt.ActiveProfile.InternetOutboundBlockPolicy == OutboundBlockScopePolicy.BlockStrict,
                "ServerConfiguration SourceGen round-trip preserves all 6 directional scope policies");
        }

        private static void TestProcessResourceSampler()
        {
            var sampler = new ProcessResourceSampler();
            var snap1 = sampler.SampleAllActiveProcesses();
            uint curPid = unchecked((uint)System.Diagnostics.Process.GetCurrentProcess().Id);
            Assert(snap1.TryGetValue(curPid, out var cur1) && cur1.WorkingSetBytes > 0,
                "ProcessResourceSampler captures non-zero WorkingSet RAM for current process");

            System.Threading.Thread.Sleep(80);
            double dummy = 0;
            for (int i = 0; i < 200000; ++i)
                dummy += Math.Sqrt(i);
            var snap2 = sampler.SampleAllActiveProcesses();
            Assert(snap2.TryGetValue(curPid, out var cur2) && cur2.CpuPercent.HasValue && cur2.CpuPercent.Value >= 0.0 && dummy > 0,
                "ProcessResourceSampler computes CPU percentage on subsequent snapshot");

            Assert(ProcessResourceSampler.FormatCpuPercent(12.5).EndsWith("%", StringComparison.Ordinal)
                && ProcessResourceSampler.FormatRam(1024 * 1024 * 10) == "10.00 MB"
                && ProcessResourceSampler.FormatDiskIo(0, 0) == "-"
                && PerProcessTrafficMonitor.TryParseFormattedBytes(ProcessResourceSampler.FormatDiskIo(2048, 4096), out long ioSum)
                && ioSum == 6144,
                "ProcessResourceSampler formatting & Disk I/O byte sorting helpers work cleanly");

            Assert(ListViewItemComparer.TryParseLeadingNumber("2.5%", out double lowCpu)
                && ListViewItemComparer.TryParseLeadingNumber("18.0%", out double highCpu)
                && lowCpu < highCpu,
                "ListViewItemComparer.TryParseLeadingNumber parses percentage strings accurately");
        }
    }
}
