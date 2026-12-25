using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Runtime.InteropServices;
using System.Threading;

namespace pylorak.TinyWall
{
    public sealed class ProcessTrafficStat
    {
        public uint ProcessId { get; set; }
        public string AppPath { get; set; } = string.Empty;
        public string ProcessName { get; set; } = string.Empty;
        public long SendBytesPerSec { get; set; }
        public long RecvBytesPerSec { get; set; }
        public long TotalSentBytes { get; set; }
        public long TotalReceivedBytes { get; set; }
    }

    internal sealed class PerProcessTrafficMonitor : IDisposable
    {
        private const string SessionName = "TinyWall-ProcessTraffic";
        private static readonly Guid KernelNetworkProviderGuid = new("7dd42a49-5329-4832-8dfd-43d979153a88");
        private static readonly ulong InvalidTraceHandle = unchecked((ulong)-1L);

        private sealed class PidCounter
        {
            public readonly uint Pid;
            public long WindowSent;
            public long WindowReceived;
            public long TotalSent;
            public long TotalReceived;
            public long RolledSent;
            public long RolledReceived;
            public long LastSendBps;
            public long LastRecvBps;
            public long LastActiveTicks;
            public volatile bool MetaResolved;
            public string AppKey = string.Empty;
            public string AppPath = string.Empty;
            public string ProcessName = string.Empty;

            public PidCounter(uint pid)
            {
                Pid = pid;
                LastActiveTicks = Stopwatch.GetTimestamp();
            }
        }

        private sealed class AppCounter
        {
            public string AppPath = string.Empty;
            public string ProcessName = string.Empty;
            public long TotalSent;
            public long TotalReceived;
            public long SendBps;
            public long RecvBps;
            public DateTime LastUpdated = DateTime.Now;
        }

        private readonly ConcurrentDictionary<uint, PidCounter> PidCounters = new();
        private readonly ConcurrentDictionary<string, AppCounter> AppCounters = new(StringComparer.OrdinalIgnoreCase);
        private readonly object SyncRoot = new();

        private Thread? TraceThread;
        private System.Threading.Timer? RateTimer;
        private ulong SessionHandle;
        private ulong TraceHandle = InvalidTraceHandle;
        private EventRecordCallback? KeepAliveCallback;
        private long LastSampleTicks = Stopwatch.GetTimestamp();
        private volatile bool StopRequested;
        private bool Disposed;

        internal bool IsActive { get; private set; }

        internal void Start()
        {
            if (Disposed)
                return;

            try
            {
                StopExistingSession();

                int nameBytes = (SessionName.Length + 1) * 2;
                int propsBaseSize = Marshal.SizeOf(typeof(EVENT_TRACE_PROPERTIES));
                int totalSize = propsBaseSize + nameBytes;

                IntPtr propsPtr = Marshal.AllocHGlobal(totalSize);
                try
                {
                    ZeroMemory(propsPtr, totalSize);
                    var props = new EVENT_TRACE_PROPERTIES
                    {
                        Wnode = new WNODE_HEADER
                        {
                            BufferSize = (uint)totalSize,
                            Flags = WNODE_FLAG_TRACED_GUID,
                            ClientContext = 1, // QPC
                            Guid = Guid.NewGuid()
                        },
                        BufferSize = 64,
                        MinimumBuffers = 4,
                        MaximumBuffers = 64,
                        LogFileMode = EVENT_TRACE_REAL_TIME_MODE,
                        FlushTimer = 1,
                        LoggerNameOffset = (uint)propsBaseSize
                    };
                    Marshal.StructureToPtr(props, propsPtr, false);

                    uint status = NativeMethods.StartTraceW(out ulong sessionHandle, SessionName, propsPtr);
                    if (status != 0)
                    {
                        IsActive = false;
                        return;
                    }
                    SessionHandle = sessionHandle;

                    // 0x30 = KERNEL_NETWORK_KEYWORD_IPV4 (0x10) | KERNEL_NETWORK_KEYWORD_IPV6 (0x20)
                    Guid providerGuid = KernelNetworkProviderGuid;
                    uint enableErr = NativeMethods.EnableTraceEx2(
                        SessionHandle,
                        ref providerGuid,
                        EVENT_CONTROL_CODE_ENABLE_PROVIDER,
                        TRACE_LEVEL_INFORMATION,
                        0x30UL,
                        0UL,
                        0,
                        IntPtr.Zero);

                    if (enableErr != 0)
                    {
                        StopSessionHandle();
                        IsActive = false;
                        return;
                    }
                }
                finally
                {
                    Marshal.FreeHGlobal(propsPtr);
                }

                KeepAliveCallback = OnEventRecord;
                var logfile = new EVENT_TRACE_LOGFILEW
                {
                    LoggerName = SessionName,
                    ProcessTraceMode = PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD,
                    EventRecordCallback = KeepAliveCallback
                };

                TraceHandle = NativeMethods.OpenTraceW(ref logfile);
                if (TraceHandle == InvalidTraceHandle)
                {
                    StopSessionHandle();
                    IsActive = false;
                    return;
                }

                IsActive = true;
                LastSampleTicks = Stopwatch.GetTimestamp();
                RateTimer = new System.Threading.Timer(_ => SampleRates(), null, 1000, 1000);

                TraceThread = new Thread(TraceWorkerLoop)
                {
                    Name = "ProcessTrafficETW",
                    IsBackground = true
                };
                TraceThread.Start();
            }
            catch
            {
                IsActive = false;
            }
        }

        private void TraceWorkerLoop()
        {
            try
            {
                ulong[] handles = new[] { TraceHandle };
                NativeMethods.ProcessTrace(handles, 1, IntPtr.Zero, IntPtr.Zero);
            }
            catch { }
        }

        private void OnEventRecord(IntPtr eventRecordPtr)
        {
            if (StopRequested || (eventRecordPtr == IntPtr.Zero))
                return;

            var rec = Marshal.PtrToStructure<EVENT_RECORD>(eventRecordPtr);
            if (!rec.EventHeader.ProviderId.Equals(KernelNetworkProviderGuid))
                return;
            if ((rec.UserData == IntPtr.Zero) || (rec.UserDataLength < 8))
                return;

            ushort id = rec.EventHeader.EventDescriptor.Id;
            bool isSend;
            switch (id)
            {
                case 10: // TCPv4 Send
                case 26: // TCPv6 Send
                case 42: // UDPv4 Send
                case 58: // UDPv6 Send
                    isSend = true;
                    break;
                case 11: // TCPv4 Recv
                case 27: // TCPv6 Recv
                case 43: // UDPv4 Recv
                case 59: // UDPv6 Recv
                    isSend = false;
                    break;
                default:
                    return;
            }

            uint pid = (uint)Marshal.ReadInt32(rec.UserData, 0);
            uint size = (uint)Marshal.ReadInt32(rec.UserData, 4);
            if (size == 0)
                return;

            if (pid == uint.MaxValue)
                pid = 0;

            RecordTransfer(pid, isSend, size);
        }

        internal void RecordTransfer(uint pid, bool isSend, long bytes)
        {
            if (bytes <= 0)
                return;

            var counter = PidCounters.GetOrAdd(pid, static p => new PidCounter(p));
            Volatile.Write(ref counter.LastActiveTicks, Stopwatch.GetTimestamp());
            if (isSend)
            {
                Interlocked.Add(ref counter.WindowSent, bytes);
                Interlocked.Add(ref counter.TotalSent, bytes);
            }
            else
            {
                Interlocked.Add(ref counter.WindowReceived, bytes);
                Interlocked.Add(ref counter.TotalReceived, bytes);
            }
        }

        internal void SampleRates(Func<uint, string>? pathResolverOverride = null)
        {
            long nowTicks = Stopwatch.GetTimestamp();
            double elapsedSec = (double)(nowTicks - LastSampleTicks) / Stopwatch.Frequency;
            if (elapsedSec < 0.05)
                elapsedSec = 1.0;

            lock (SyncRoot)
            {
                LastSampleTicks = nowTicks;

                foreach (var app in AppCounters.Values)
                {
                    app.SendBps = 0;
                    app.RecvBps = 0;
                }

                var stalePids = new List<uint>();

                foreach (var kv in PidCounters)
                {
                    PidCounter c = kv.Value;
                    ResolvePidMetadata(c, pathResolverOverride);

                    long winSent = Interlocked.Exchange(ref c.WindowSent, 0);
                    long winRecv = Interlocked.Exchange(ref c.WindowReceived, 0);
                    long totSent = Interlocked.Read(ref c.TotalSent);
                    long totRecv = Interlocked.Read(ref c.TotalReceived);

                    long sendBps = (long)(winSent / elapsedSec);
                    long recvBps = (long)(winRecv / elapsedSec);
                    Volatile.Write(ref c.LastSendBps, sendBps);
                    Volatile.Write(ref c.LastRecvBps, recvBps);

                    long deltaSent = Math.Max(0, totSent - c.RolledSent);
                    long deltaRecv = Math.Max(0, totRecv - c.RolledReceived);
                    c.RolledSent = totSent;
                    c.RolledReceived = totRecv;

                    var app = AppCounters.GetOrAdd(c.AppKey, _ => new AppCounter
                    {
                        AppPath = c.AppPath,
                        ProcessName = c.ProcessName
                    });
                    if (!string.IsNullOrEmpty(c.AppPath) && string.IsNullOrEmpty(app.AppPath))
                        app.AppPath = c.AppPath;
                    if (!string.IsNullOrEmpty(c.ProcessName))
                        app.ProcessName = c.ProcessName;

                    app.TotalSent += deltaSent;
                    app.TotalReceived += deltaRecv;
                    app.SendBps += sendBps;
                    app.RecvBps += recvBps;
                    if ((deltaSent > 0) || (deltaRecv > 0))
                        app.LastUpdated = DateTime.Now;

                    double idleSec = (double)(nowTicks - Volatile.Read(ref c.LastActiveTicks)) / Stopwatch.Frequency;
                    if ((c.Pid != 0) && (idleSec > 30.0) && (winSent == 0) && (winRecv == 0) && (pathResolverOverride == null))
                    {
                        try
                        {
                            using var p = Process.GetProcessById((int)c.Pid);
                            if (p.HasExited)
                                stalePids.Add(c.Pid);
                        }
                        catch
                        {
                            stalePids.Add(c.Pid);
                        }
                    }
                }

                foreach (uint deadPid in stalePids)
                    PidCounters.TryRemove(deadPid, out _);
            }
        }

        private static void ResolvePidMetadata(PidCounter c, Func<uint, string>? pathResolverOverride)
        {
            if (c.MetaResolved)
                return;

            string path = string.Empty;
            string name = string.Empty;

            if (c.Pid == 0 || c.Pid == 4)
            {
                path = "System";
                name = (c.Pid == 4) ? "System (Kernel)" : "System Idle/Kernel";
            }
            else if (pathResolverOverride != null)
            {
                path = pathResolverOverride(c.Pid) ?? string.Empty;
                name = string.IsNullOrEmpty(path) ? $"PID {c.Pid}" : Path.GetFileName(path);
            }
            else
            {
                try { path = Utils.GetPathOfProcess(c.Pid); } catch { }
                if (!string.IsNullOrEmpty(path))
                {
                    name = Path.GetFileName(path);
                }
                else
                {
                    try
                    {
                        using var proc = Process.GetProcessById((int)c.Pid);
                        name = proc.ProcessName;
                    }
                    catch
                    {
                        name = $"PID {c.Pid}";
                    }
                }
            }

            c.AppPath = path;
            c.ProcessName = name;
            c.AppKey = !string.IsNullOrEmpty(path)
                ? path.ToLowerInvariant()
                : (!string.IsNullOrEmpty(name) ? $"proc:{name.ToLowerInvariant()}" : $"pid:{c.Pid}");
            c.MetaResolved = true;
        }

        internal void GetSnapshot(out ProcessTrafficStat[] pidStats, out ProcessTrafficStat[] appStats)
        {
            lock (SyncRoot)
            {
                var pidList = new List<ProcessTrafficStat>(PidCounters.Count);
                foreach (var c in PidCounters.Values)
                {
                    if (!c.MetaResolved)
                        ResolvePidMetadata(c, null);

                    pidList.Add(new ProcessTrafficStat
                    {
                        ProcessId = c.Pid,
                        AppPath = c.AppPath,
                        ProcessName = c.ProcessName,
                        SendBytesPerSec = Volatile.Read(ref c.LastSendBps),
                        RecvBytesPerSec = Volatile.Read(ref c.LastRecvBps),
                        TotalSentBytes = Interlocked.Read(ref c.TotalSent),
                        TotalReceivedBytes = Interlocked.Read(ref c.TotalReceived)
                    });
                }

                var appList = new List<ProcessTrafficStat>(AppCounters.Count);
                foreach (var a in AppCounters.Values)
                {
                    appList.Add(new ProcessTrafficStat
                    {
                        ProcessId = 0,
                        AppPath = a.AppPath,
                        ProcessName = a.ProcessName,
                        SendBytesPerSec = a.SendBps,
                        RecvBytesPerSec = a.RecvBps,
                        TotalSentBytes = a.TotalSent,
                        TotalReceivedBytes = a.TotalReceived
                    });
                }

                appList.Sort((x, y) => (y.TotalSentBytes + y.TotalReceivedBytes).CompareTo(x.TotalSentBytes + x.TotalReceivedBytes));
                pidStats = pidList.ToArray();
                appStats = appList.ToArray();
            }
        }

        internal static string FormatByteCount(long bytes)
        {
            if (bytes <= 0)
                return "0 B";
            if (bytes < 1024L)
                return $"{bytes} B";
            if (bytes < 1024L * 1024L)
                return $"{(bytes / 1024.0):F1} KB";
            if (bytes < 1024L * 1024L * 1024L)
                return $"{(bytes / (1024.0 * 1024.0)):F2} MB";
            return $"{(bytes / (1024.0 * 1024.0 * 1024.0)):F2} GB";
        }

        internal static string FormatByteRate(long bytesPerSec)
        {
            if (bytesPerSec <= 0)
                return "-";
            return FormatByteCount(bytesPerSec) + "/s";
        }

        internal static bool TryParseFormattedBytes(string text, out long bytes)
        {
            bytes = 0;
            if (string.IsNullOrWhiteSpace(text))
                return false;

            string t = text.Trim();
            if (t == "-")
                return true;

            int slashIdx = t.IndexOf(" / ", StringComparison.Ordinal);
            if (slashIdx > 0)
            {
                bool aOk = TryParseFormattedBytes(t.Substring(0, slashIdx), out long aBytes);
                bool bOk = TryParseFormattedBytes(t.Substring(slashIdx + 3), out long bBytes);
                if (aOk && bOk)
                {
                    bytes = aBytes + bBytes;
                    return true;
                }
                return false;
            }

            if (t.EndsWith("/s", StringComparison.OrdinalIgnoreCase))
                t = t.Substring(0, t.Length - 2).Trim();

            long mult = 1;
            if (t.EndsWith("GB", StringComparison.OrdinalIgnoreCase))
            {
                mult = 1024L * 1024L * 1024L;
                t = t.Substring(0, t.Length - 2).Trim();
            }
            else if (t.EndsWith("MB", StringComparison.OrdinalIgnoreCase))
            {
                mult = 1024L * 1024L;
                t = t.Substring(0, t.Length - 2).Trim();
            }
            else if (t.EndsWith("KB", StringComparison.OrdinalIgnoreCase))
            {
                mult = 1024L;
                t = t.Substring(0, t.Length - 2).Trim();
            }
            else if (t.EndsWith("B", StringComparison.OrdinalIgnoreCase))
            {
                t = t.Substring(0, t.Length - 1).Trim();
            }
            else
            {
                return false;
            }

            if (double.TryParse(t, NumberStyles.Float, CultureInfo.InvariantCulture, out double val)
                || double.TryParse(t, NumberStyles.Float, CultureInfo.CurrentCulture, out val))
            {
                bytes = (long)Math.Round(val * mult);
                return true;
            }

            return false;
        }

        private static void StopExistingSession()
        {
            int propsBaseSize = Marshal.SizeOf(typeof(EVENT_TRACE_PROPERTIES));
            int totalSize = propsBaseSize + ((SessionName.Length + 1) * 2) + 256;
            IntPtr ptr = Marshal.AllocHGlobal(totalSize);
            try
            {
                ZeroMemory(ptr, totalSize);
                var props = new EVENT_TRACE_PROPERTIES
                {
                    Wnode = new WNODE_HEADER
                    {
                        BufferSize = (uint)totalSize,
                        Flags = WNODE_FLAG_TRACED_GUID
                    },
                    LoggerNameOffset = (uint)propsBaseSize
                };
                Marshal.StructureToPtr(props, ptr, false);
                NativeMethods.ControlTraceW(0, SessionName, ptr, EVENT_TRACE_CONTROL_STOP);
            }
            finally
            {
                Marshal.FreeHGlobal(ptr);
            }
        }

        private void StopSessionHandle()
        {
            if (SessionHandle == 0)
                return;

            int propsBaseSize = Marshal.SizeOf(typeof(EVENT_TRACE_PROPERTIES));
            int totalSize = propsBaseSize + ((SessionName.Length + 1) * 2) + 256;
            IntPtr ptr = Marshal.AllocHGlobal(totalSize);
            try
            {
                ZeroMemory(ptr, totalSize);
                var props = new EVENT_TRACE_PROPERTIES
                {
                    Wnode = new WNODE_HEADER
                    {
                        BufferSize = (uint)totalSize,
                        Flags = WNODE_FLAG_TRACED_GUID
                    },
                    LoggerNameOffset = (uint)propsBaseSize
                };
                Marshal.StructureToPtr(props, ptr, false);
                NativeMethods.ControlTraceW(SessionHandle, null, ptr, EVENT_TRACE_CONTROL_STOP);
            }
            catch { }
            finally
            {
                Marshal.FreeHGlobal(ptr);
                SessionHandle = 0;
            }
        }

        private static void ZeroMemory(IntPtr ptr, int size)
        {
            for (int i = 0; i < size; ++i)
                Marshal.WriteByte(ptr, i, 0);
        }

        public void Dispose()
        {
            if (Disposed)
                return;
            Disposed = true;
            StopRequested = true;
            IsActive = false;

            try { RateTimer?.Dispose(); } catch { }
            RateTimer = null;

            StopSessionHandle();

            if (TraceHandle != InvalidTraceHandle)
            {
                try { NativeMethods.CloseTrace(TraceHandle); } catch { }
                TraceHandle = InvalidTraceHandle;
            }

            try
            {
                if (TraceThread != null && TraceThread.IsAlive)
                    TraceThread.Join(500);
            }
            catch { }

            GC.KeepAlive(KeepAliveCallback);
            KeepAliveCallback = null;
        }

        #region Native ETW Interop
        private const uint WNODE_FLAG_TRACED_GUID = 0x00020000;
        private const uint EVENT_TRACE_REAL_TIME_MODE = 0x00000100;
        private const uint EVENT_TRACE_CONTROL_STOP = 1;
        private const uint EVENT_CONTROL_CODE_ENABLE_PROVIDER = 1;
        private const byte TRACE_LEVEL_INFORMATION = 4;
        private const uint PROCESS_TRACE_MODE_REAL_TIME = 0x00000100;
        private const uint PROCESS_TRACE_MODE_EVENT_RECORD = 0x10000000;

        [UnmanagedFunctionPointer(CallingConvention.Winapi)]
        private delegate void EventRecordCallback(IntPtr eventRecord);

        [StructLayout(LayoutKind.Sequential)]
        private struct WNODE_HEADER
        {
            public uint BufferSize;
            public uint ProviderId;
            public ulong HistoricalContext;
            public long TimeStamp;
            public Guid Guid;
            public uint ClientContext;
            public uint Flags;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct EVENT_TRACE_PROPERTIES
        {
            public WNODE_HEADER Wnode;
            public uint BufferSize;
            public uint MinimumBuffers;
            public uint MaximumBuffers;
            public uint MaximumFileSize;
            public uint LogFileMode;
            public uint FlushTimer;
            public uint EnableFlags;
            public int AgeLimit;
            public uint NumberOfBuffers;
            public uint FreeBuffers;
            public uint EventsLost;
            public uint BuffersWritten;
            public uint LogBuffersLost;
            public uint RealTimeBuffersLost;
            public IntPtr LoggerThreadId;
            public uint LogFileNameOffset;
            public uint LoggerNameOffset;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct EVENT_DESCRIPTOR
        {
            public ushort Id;
            public byte Version;
            public byte Channel;
            public byte Level;
            public byte Opcode;
            public ushort Task;
            public ulong Keyword;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct EVENT_HEADER
        {
            public ushort Size;
            public ushort HeaderType;
            public ushort Flags;
            public ushort EventProperty;
            public uint ThreadId;
            public uint ProcessId;
            public long TimeStamp;
            public Guid ProviderId;
            public EVENT_DESCRIPTOR EventDescriptor;
            public ulong ProcessorTime;
            public Guid ActivityId;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct ETW_BUFFER_CONTEXT
        {
            public byte ProcessorNumber;
            public byte Alignment;
            public ushort LoggerId;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct EVENT_RECORD
        {
            public EVENT_HEADER EventHeader;
            public ETW_BUFFER_CONTEXT BufferContext;
            public ushort ExtendedDataCount;
            public ushort UserDataLength;
            public IntPtr ExtendedData;
            public IntPtr UserData;
            public IntPtr UserContext;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct EVENT_TRACE_HEADER
        {
            public ushort Size;
            public ushort FieldTypeFlags;
            public uint Version;
            public uint ThreadId;
            public uint ProcessId;
            public long TimeStamp;
            public Guid Guid;
            public ulong ProcessorTime;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct EVENT_TRACE
        {
            public EVENT_TRACE_HEADER Header;
            public uint InstanceId;
            public uint ParentInstanceId;
            public Guid ParentGuid;
            public IntPtr MofData;
            public uint MofLength;
            public ETW_BUFFER_CONTEXT BufferContext;
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct TIME_ZONE_INFORMATION
        {
            public int Bias;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 32)]
            public string StandardName;
            [MarshalAs(UnmanagedType.ByValArray, SizeConst = 8)]
            public short[] StandardDate;
            public int StandardBias;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 32)]
            public string DaylightName;
            [MarshalAs(UnmanagedType.ByValArray, SizeConst = 8)]
            public short[] DaylightDate;
            public int DaylightBias;
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct TRACE_LOGFILE_HEADER
        {
            public uint BufferSize;
            public uint Version;
            public uint ProviderVersion;
            public uint NumberOfProcessors;
            public long EndTime;
            public uint TimerResolution;
            public uint MaximumFileSize;
            public uint LogFileMode;
            public uint BuffersWritten;
            public Guid LogInstanceGuid;
            public IntPtr LoggerName;
            public IntPtr LogFileName;
            public TIME_ZONE_INFORMATION TimeZone;
            public long BootTime;
            public long PerfFreq;
            public long StartTime;
            public uint ReservedFlags;
            public uint BuffersLost;
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct EVENT_TRACE_LOGFILEW
        {
            [MarshalAs(UnmanagedType.LPWStr)]
            public string? LogFileName;
            [MarshalAs(UnmanagedType.LPWStr)]
            public string? LoggerName;
            public long CurrentTime;
            public uint BuffersRead;
            public uint ProcessTraceMode;
            public EVENT_TRACE CurrentEvent;
            public TRACE_LOGFILE_HEADER LogfileHeader;
            public IntPtr BufferCallback;
            public uint BufferSize;
            public uint Filled;
            public uint EventsLost;
            public EventRecordCallback? EventRecordCallback;
            public uint IsKernelTrace;
            public IntPtr Context;
        }

        private static class NativeMethods
        {
            [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
            public static extern uint StartTraceW(out ulong TraceHandle, string InstanceName, IntPtr Properties);

            [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
            public static extern uint ControlTraceW(ulong TraceHandle, string? InstanceName, IntPtr Properties, uint ControlCode);

            [DllImport("advapi32.dll")]
            public static extern uint EnableTraceEx2(
                ulong TraceHandle,
                ref Guid ProviderId,
                uint ControlCode,
                byte Level,
                ulong MatchAnyKeyword,
                ulong MatchAllKeyword,
                uint Timeout,
                IntPtr EnableParameters);

            [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
            public static extern ulong OpenTraceW(ref EVENT_TRACE_LOGFILEW Logfile);

            [DllImport("advapi32.dll")]
            public static extern uint ProcessTrace(ulong[] HandleArray, uint HandleCount, IntPtr StartTime, IntPtr EndTime);

            [DllImport("advapi32.dll")]
            public static extern uint CloseTrace(ulong TraceHandle);
        }
        #endregion
    }
}
