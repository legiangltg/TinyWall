using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.Serialization;
using System.Text.Json.Serialization.Metadata;

namespace pylorak.TinyWall
{
    public enum FirewallMode
    {
        Normal,
        BlockAll,
        AllowOutgoing,
        Disabled,
        Learning,
        WindowsFirewall,
        LanOnly,
        Unknown = 100
    }

    public enum BlocklistTarget
    {
        Domains = 0,
        Ips = 1
    }

    public enum OutboundBlockScopePolicy
    {
        Default = 0,
        BlockWithExceptions = 1,
        BlockStrict = 2
    }

    [DataContract(Namespace = "TinyWall")]
    public sealed class BlocklistSubscription : ISerializable<BlocklistSubscription>
    {
        [DataMember(EmitDefaultValue = false)]
        public string Name { get; set; } = string.Empty;

        [DataMember(EmitDefaultValue = false)]
        public string Url { get; set; } = string.Empty;

        [DataMember(EmitDefaultValue = false)]
        public BlocklistTarget Target { get; set; } = BlocklistTarget.Domains;

        [DataMember(EmitDefaultValue = false)]
        public bool Enabled { get; set; } = true;

        [DataMember(EmitDefaultValue = false)]
        public DateTime LastUpdatedUtc { get; set; } = DateTime.MinValue;

        [DataMember(EmitDefaultValue = false)]
        public int LastEntryCount { get; set; } = 0;

        public System.Text.Json.Serialization.Metadata.JsonTypeInfo<BlocklistSubscription> GetJsonTypeInfo()
        {
            return SourceGenerationContext.Default.BlocklistSubscription;
        }
    }

    [DataContract(Namespace = "TinyWall")]
    public sealed class BlockListSettings
    {
        [DataMember(EmitDefaultValue = false)]
        public bool EnableBlocklists = false;

        [DataMember(EmitDefaultValue = false)]
        public bool EnablePortBlocklist = false;

        [DataMember(EmitDefaultValue = false)]
        public bool EnableHostsBlocklist = false;

        [DataMember(EmitDefaultValue = false)]
        public bool UserEditedHosts = false;

        [DataMember(EmitDefaultValue = false)]
        public string CustomBlockedPorts = string.Empty;

        [DataMember(EmitDefaultValue = false)]
        public string CustomBlockedIps = string.Empty;

        [DataMember(EmitDefaultValue = false)]
        public List<BlocklistSubscription> Subscriptions { get; set; } = new List<BlocklistSubscription>();

        [DataMember(EmitDefaultValue = false)]
        public int AutoUpdateIntervalHours { get; set; } = 24;
    }

    [DataContract(Namespace = "TinyWall")]
    public sealed class ServerProfileConfiguration
    {
        [DataMember(EmitDefaultValue = false)]
        public string ProfileName { get; set; } = string.Empty;

        [DataMember(EmitDefaultValue = false)]
        public List<string> SpecialExceptions { get; set; } = new List<string>();

        [DataMember(EmitDefaultValue = false)]
        public bool AllowLocalSubnet { get; set; } = false;

        [DataMember(EmitDefaultValue = false)]
        public List<FirewallExceptionV3> AppExceptions { get; set; } = new List<FirewallExceptionV3>();

        [DataMember(EmitDefaultValue = false)]
        public List<ScheduledRule> ScheduledRules { get; set; } = new List<ScheduledRule>();

        [DataMember(EmitDefaultValue = false)]
        public List<LanIpRule> LanRules { get; set; } = new List<LanIpRule>();

        [DataMember(EmitDefaultValue = false)]
        public List<string> BlockedInterfaces { get; set; } = new List<string>();

        [DataMember(EmitDefaultValue = false)]
        public bool DisplayOffBlock { get; set; } = false;

        [DataMember(EmitDefaultValue = false)]
        public bool BlockLanInboundKeepRdp { get; set; } = false;

        [DataMember(EmitDefaultValue = false)]
        public bool BlockInternetInboundKeepRdp { get; set; } = false;

        [DataMember(EmitDefaultValue = false)]
        public OutboundBlockScopePolicy LanOutboundBlockPolicy { get; set; } = OutboundBlockScopePolicy.Default;

        [DataMember(EmitDefaultValue = false)]
        public OutboundBlockScopePolicy InternetOutboundBlockPolicy { get; set; } = OutboundBlockScopePolicy.Default;

        public ServerProfileConfiguration()
        { }

        public ServerProfileConfiguration(string name)
        {
            ProfileName = name;
        }

        public bool HasSpecialException(string name)
        {
            foreach (string appName in SpecialExceptions)
            {
                if (string.Equals(name, appName, StringComparison.OrdinalIgnoreCase))
                    return true;
            }

            return false;
        }

        private static void TryUnify(FirewallExceptionV3 olderEx, FirewallExceptionV3 newerEx, out bool removeOlder)
        {
            removeOlder = false;

            if (olderEx.Id == newerEx.Id)
            {
                // Two exceptions can have the same IDs if the user just edited
                // an exception, in which case the newer (edited) version
                // is added using the same ID as the unedited one.
                // The newer one then completely supersedes the older version.
                removeOlder = true;
            }
            else if (olderEx.Subject.Equals(newerEx.Subject)
                && (olderEx.Timer == AppExceptionTimer.Permanent)
                && (newerEx.Timer == AppExceptionTimer.Permanent)
            )
            {
                // Merge the older exception's rules into the newer one,
                // then keep only the newer.
                ExceptionPolicy targetPolicy = newerEx.Policy;
                if (olderEx.Policy.MergeRulesTo(ref targetPolicy))
                {
                    newerEx.Policy = targetPolicy;
                    newerEx.RegenerateId();
                    removeOlder = true;
                }
            }
        }

        public void AddExceptions(IList<FirewallExceptionV3> newList)
        {
            var dstList = AppExceptions;
            var srcList = new List<FirewallExceptionV3>(newList);

            // Dedup the list of new exceptions within itself,
            // before merging into the target list.
            DedupExceptions(srcList);

            var dstRemoved = new HashSet<int>();
            var srcRemoved = new HashSet<int>();

            for (int i = 0; i < dstList.Count; ++i)
            {
                if (dstRemoved.Contains(i))
                    continue;

                FirewallExceptionV3 app1 = dstList[i];

                for (int j = 0; j < srcList.Count; ++j)
                {
                    // app1 may have been removed by an earlier iteration of this
                    // inner loop. It must not take part in any further comparisons.
                    if (dstRemoved.Contains(i))
                        break;

                    if (srcRemoved.Contains(j))
                        continue;

                    FirewallExceptionV3 app2 = srcList[j];
                    var older = app1.CreationDate > app2.CreationDate ? app2 : app1;
                    bool olderIsApp1 = ReferenceEquals(older, app1);
                    var newer = olderIsApp1 ? app2 : app1;

                    TryUnify(older, newer, out bool doRemoveOlder);
                    if (doRemoveOlder)
                    {
                        if (olderIsApp1)
                            dstRemoved.Add(i);
                        else
                            srcRemoved.Add(j);
                    }
                } // for j
            } // for i

            // Remove entries that were marked for deletion
            for (int i = dstList.Count - 1; i >= 0; --i)
            {
                if (dstRemoved.Contains(i))
                    dstList.RemoveAt(i);
            }
            for (int j = srcList.Count - 1; j >= 0; --j)
            {
                if (srcRemoved.Contains(j))
                    srcList.RemoveAt(j);
            }
            dstList.AddRange(srcList);
        } // method

        public void Normalize()
        {
            SpecialExceptions ??= new List<string>();
            AppExceptions ??= new List<FirewallExceptionV3>();
            ScheduledRules ??= new List<ScheduledRule>();
            LanRules ??= new List<LanIpRule>();
            BlockedInterfaces ??= new List<string>();
            DedupExceptions(AppExceptions);
        } // method

        private static void DedupExceptions(List<FirewallExceptionV3> exceptions)
        {
            // Set of indices we have removed thus we must not compare against
            var removed = new HashSet<int>();

            for (int i = 0; i < exceptions.Count; ++i)
            {
                if (removed.Contains(i))
                    continue;

                FirewallExceptionV3 app1 = exceptions[i];

                for (int j = i + 1; j < exceptions.Count; ++j)
                {
                    if (removed.Contains(i))
                        break;

                    if (removed.Contains(j))
                        continue;

                    FirewallExceptionV3 app2 = exceptions[j];
                    var older = app1.CreationDate > app2.CreationDate ? app2 : app1;
                    bool olderIsApp1 = ReferenceEquals(older, app1);
                    var newer = olderIsApp1 ? app2 : app1;

                    TryUnify(older, newer, out bool doRemoveOlder);
                    if (doRemoveOlder)
                    {
                        removed.Add(olderIsApp1 ? i : j);
                    }
                } // for j
            } // for i

            // Remove entries that were marked for deletion
            for (int i = exceptions.Count - 1; i >= 0; --i)
            {
                if (removed.Contains(i))
                    exceptions.RemoveAt(i);
            }
        } // method
    }

    [DataContract(Namespace = "TinyWall")]
    public sealed class ServerConfiguration : ISerializable<ServerConfiguration>
    {
        public const string DEFAULT_FIRST_RUN_REMOTE_PORTS = "3389,15973";

        public int ConfigVersion { get; set; } = 1;

        // Machine settings
        [DataMember]
        public bool FirstRunPortsPrompted { get; set; } = false;
        [DataMember(EmitDefaultValue = false)]
        public BlockListSettings Blocklists { get; set; } = new BlockListSettings();

        [DataMember(EmitDefaultValue = false)]
        public bool LockHostsFile { get; set; } = true;

        [DataMember(EmitDefaultValue = false)]
        public bool AutoUpdateCheck { get; set; } = true;

        [DataMember(EmitDefaultValue = false)]
        public bool EnableExeHashGuard { get; set; } = false;

        [DataMember]
        public bool EnablePortScanProtection { get; set; } = true;

        [DataMember]
        public bool EnableRawSocketBlock { get; set; } = true;

        [DataMember(EmitDefaultValue = false)]
        public FirewallMode StartupMode { get; set; } = FirewallMode.Normal;

        [DataMember(EmitDefaultValue = false)]
        public List<ServerProfileConfiguration> Profiles { get; set; } = new List<ServerProfileConfiguration>();

        [DataMember(EmitDefaultValue = false)]
        public bool AutoSwitchProfiles { get; set; } = false;

        [DataMember(EmitDefaultValue = false)]
        public List<NetworkProfileRule> NetworkProfileRules { get; set; } = new List<NetworkProfileRule>();

        [DataMember(EmitDefaultValue = false)]
        public int HistoryRetentionDays { get; set; } = 0;

        private string _ActiveProfileName = string.Empty;

        [DataMember(EmitDefaultValue = false)]
        public string ActiveProfileName
        {
            get => _ActiveProfileName;
            set
            {
                if (string.IsNullOrEmpty(value))
                    throw new ArgumentException($"Argument {nameof(value)} may not be null or empty.");

                _ActiveProfileName = value;
                _ActiveProfile = null;
            }
        }


        private ServerProfileConfiguration? _ActiveProfile;
        public ServerProfileConfiguration ActiveProfile
        {
            get
            {
                if (string.IsNullOrEmpty(ActiveProfileName))
                    throw new InvalidOperationException();

                if (_ActiveProfile is null)
                {
                    foreach (ServerProfileConfiguration profile in Profiles)
                    {
                        if (profile.ProfileName.Equals(ActiveProfileName, StringComparison.InvariantCultureIgnoreCase))
                        {
                            _ActiveProfile = profile;
                            break;
                        }
                    }

                    if (_ActiveProfile is null)
                    {
                        _ActiveProfile = new ServerProfileConfiguration(ActiveProfileName);
                        Profiles.Add(_ActiveProfile);
                    }
                }

                return _ActiveProfile;
            }
        }

        // These keys are okay to be public. Only meant for obfuscation to prevent manual editing of config file by users.
        // Actual protection against unauthorized modification is provided by filesystem permissions.
        private const string ENC_SALT = @";n~3+i=wV;eg6Q@f";
        private const string ENC_IV = @"0!.&3x=GGu%>$G&5";   // must be 16/24/32 bytes

        public void Save(string filePath)
        {
            string key = Hasher.HashString(ENC_SALT).Substring(0, 16);
            SerializationHelper.SerializeToEncryptedFile(this, filePath, key, ENC_IV);
        }

        public static ServerConfiguration Load(string filePath)
        {
            string key = Hasher.HashString(ENC_SALT).Substring(0, 16);
            return SerializationHelper.DeserializeFromEncryptedFile(filePath, key, ENC_IV, new ServerConfiguration());
        }

        public void Normalize()
        {
            Blocklists ??= new BlockListSettings();
            Blocklists.Subscriptions ??= new List<BlocklistSubscription>();
            Profiles ??= new List<ServerProfileConfiguration>();
            NetworkProfileRules ??= new List<NetworkProfileRule>();
            foreach (ServerProfileConfiguration profile in Profiles)
            {
                profile.Normalize();
            }
        }

        [OnDeserialized]
        private void OnDeserialized(StreamingContext sc)
        {
            Blocklists ??= new BlockListSettings();
            Blocklists.Subscriptions ??= new List<BlocklistSubscription>();
            Profiles ??= new List<ServerProfileConfiguration>();
            NetworkProfileRules ??= new List<NetworkProfileRule>();
        }

        public JsonTypeInfo<ServerConfiguration> GetJsonTypeInfo()
        {
            return SourceGenerationContext.Default.ServerConfiguration;
        }

        internal static string AppDataPath => AppPaths.AppDataPath;

        public ServerConfiguration() { }

    } // class

    [DataContract(Namespace = "TinyWall")]
    public sealed class RulesExportBundle : ISerializable<RulesExportBundle>
    {
        [DataMember(EmitDefaultValue = false)]
        public List<FirewallExceptionV3> AppExceptions { get; set; } = new();

        [DataMember(EmitDefaultValue = false)]
        public List<ScheduledRule> ScheduledRules { get; set; } = new();

        [DataMember(EmitDefaultValue = false)]
        public List<LanIpRule> LanRules { get; set; } = new();

        [DataMember(EmitDefaultValue = false)]
        public List<string> BlockedInterfaces { get; set; } = new();

        [DataMember(EmitDefaultValue = false)]
        public string CustomBlockedIps { get; set; } = string.Empty;

        [DataMember(EmitDefaultValue = false)]
        public string CustomBlockedPorts { get; set; } = string.Empty;

        [DataMember(EmitDefaultValue = false)]
        public bool EnablePortBlocklist { get; set; }

        [DataMember(EmitDefaultValue = false)]
        public bool EnableHostsBlocklist { get; set; }

        public JsonTypeInfo<RulesExportBundle> GetJsonTypeInfo()
        {
            return SourceGenerationContext.Default.RulesExportBundle;
        }
    }
}
