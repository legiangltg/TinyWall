using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.Runtime.InteropServices;

namespace pylorak.TinyWall
{
    internal sealed class ProcessResourceStat
    {
        public uint ProcessId { get; set; }
        public double? CpuPercent { get; set; }
        public long WorkingSetBytes { get; set; }
        public long DiskReadBytesPerSec { get; set; }
        public long DiskWriteBytesPerSec { get; set; }
    }

    internal sealed class ProcessResourceSampler
    {
        private const uint PROCESS_QUERY_LIMITED_INFORMATION = 0x1000;

        private readonly struct PrevSample
        {
            public readonly long TimestampTicks;
            public readonly ulong CpuTime100Ns;
            public readonly ulong ReadBytes;
            public readonly ulong WriteBytes;

            public PrevSample(long ts, ulong cpu, ulong r, ulong w)
            {
                TimestampTicks = ts;
                CpuTime100Ns = cpu;
                ReadBytes = r;
                WriteBytes = w;
            }
        }

        private readonly Dictionary<uint, PrevSample> Previous = new();
        private readonly object SyncLock = new();

        internal Dictionary<uint, ProcessResourceStat> SampleAllActiveProcesses()
        {
            var result = new Dictionary<uint, ProcessResourceStat>();
            long nowTicks = Stopwatch.GetTimestamp();
            double freq = Stopwatch.Frequency;
            int cpuCount = Math.Max(1, Environment.ProcessorCount);

            var livePids = new HashSet<uint>();
            Process[] procs;
            try
            {
                procs = Process.GetProcesses();
            }
            catch
            {
                return result;
            }

            lock (SyncLock)
            {
                for (int i = 0; i < procs.Length; ++i)
                {
                    using var p = procs[i];
                    uint pid;
                    try
                    {
                        pid = unchecked((uint)p.Id);
                    }
                    catch
                    {
                        continue;
                    }

                    livePids.Add(pid);
                    if (pid == 0)
                        continue;

                    IntPtr hProc = NativeMethods.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
                    if (hProc == IntPtr.Zero)
                        continue;

                    try
                    {
                        long ramBytes = 0;
                        var mem = new PROCESS_MEMORY_COUNTERS { cb = (uint)Marshal.SizeOf(typeof(PROCESS_MEMORY_COUNTERS)) };
                        if (NativeMethods.K32GetProcessMemoryInfo(hProc, out mem, mem.cb))
                            ramBytes = unchecked((long)mem.WorkingSetSize.ToUInt64());

                        bool hasTimes = NativeMethods.GetProcessTimes(hProc, out _, out _, out FILETIME kTime, out FILETIME uTime);
                        bool hasIo = NativeMethods.GetProcessIoCounters(hProc, out IO_COUNTERS io);

                        ulong cpu100Ns = hasTimes ? (ToUInt64(kTime) + ToUInt64(uTime)) : 0;
                        ulong readTotal = hasIo ? io.ReadTransferCount : 0;
                        ulong writeTotal = hasIo ? io.WriteTransferCount : 0;

                        double? cpuPct = null;
                        long diskReadBps = 0;
                        long diskWriteBps = 0;

                        if (Previous.TryGetValue(pid, out var prev))
                        {
                            double elapsedSec = (nowTicks - prev.TimestampTicks) / freq;
                            if (elapsedSec >= 0.05)
                            {
                                if (hasTimes && (cpu100Ns >= prev.CpuTime100Ns))
                                {
                                    double cpuSec = (cpu100Ns - prev.CpuTime100Ns) / 10_000_000.0;
                                    double pct = (cpuSec / (elapsedSec * cpuCount)) * 100.0;
                                    cpuPct = Math.Max(0.0, Math.Min(100.0, pct));
                                }

                                if (hasIo)
                                {
                                    if (readTotal >= prev.ReadBytes)
                                        diskReadBps = (long)Math.Round((readTotal - prev.ReadBytes) / elapsedSec);
                                    if (writeTotal >= prev.WriteBytes)
                                        diskWriteBps = (long)Math.Round((writeTotal - prev.WriteBytes) / elapsedSec);
                                }
                            }
                        }

                        if (hasTimes || hasIo)
                            Previous[pid] = new PrevSample(nowTicks, cpu100Ns, readTotal, writeTotal);

                        result[pid] = new ProcessResourceStat
                        {
                            ProcessId = pid,
                            CpuPercent = cpuPct,
                            WorkingSetBytes = ramBytes,
                            DiskReadBytesPerSec = diskReadBps,
                            DiskWriteBytesPerSec = diskWriteBps
                        };
                    }
                    finally
                    {
                        NativeMethods.CloseHandle(hProc);
                    }
                }

                // Prune exited PIDs
                if (Previous.Count > livePids.Count + 64)
                {
                    var dead = new List<uint>();
                    foreach (uint existingPid in Previous.Keys)
                    {
                        if (!livePids.Contains(existingPid))
                            dead.Add(existingPid);
                    }
                    foreach (uint d in dead)
                        Previous.Remove(d);
                }
            }

            return result;
        }

        internal static string FormatCpuPercent(double? cpuPercent)
        {
            if (!cpuPercent.HasValue)
                return "-";
            return cpuPercent.Value.ToString("0.0", CultureInfo.CurrentCulture) + "%";
        }

        internal static string FormatRam(long workingSetBytes)
        {
            if (workingSetBytes <= 0)
                return "-";
            return PerProcessTrafficMonitor.FormatByteCount(workingSetBytes);
        }

        internal static string FormatDiskIo(long readBps, long writeBps)
        {
            if ((readBps <= 0) && (writeBps <= 0))
                return "-";
            return $"{PerProcessTrafficMonitor.FormatByteRate(readBps)} / {PerProcessTrafficMonitor.FormatByteRate(writeBps)}";
        }

        private static ulong ToUInt64(FILETIME ft)
        {
            return ((ulong)unchecked((uint)ft.dwHighDateTime) << 32) | unchecked((uint)ft.dwLowDateTime);
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct FILETIME
        {
            public int dwLowDateTime;
            public int dwHighDateTime;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct IO_COUNTERS
        {
            public ulong ReadOperationCount;
            public ulong WriteOperationCount;
            public ulong OtherOperationCount;
            public ulong ReadTransferCount;
            public ulong WriteTransferCount;
            public ulong OtherTransferCount;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct PROCESS_MEMORY_COUNTERS
        {
            public uint cb;
            public uint PageFaultCount;
            public UIntPtr PeakWorkingSetSize;
            public UIntPtr WorkingSetSize;
            public UIntPtr QuotaPeakPagedPoolUsage;
            public UIntPtr QuotaPagedPoolUsage;
            public UIntPtr QuotaPeakNonPagedPoolUsage;
            public UIntPtr QuotaNonPagedPoolUsage;
            public UIntPtr PagefileUsage;
            public UIntPtr PeakPagefileUsage;
        }

        private static class NativeMethods
        {
            [DllImport("kernel32.dll", SetLastError = true)]
            public static extern IntPtr OpenProcess(uint dwDesiredAccess, [MarshalAs(UnmanagedType.Bool)] bool bInheritHandle, uint dwProcessId);

            [DllImport("kernel32.dll", SetLastError = true)]
            [return: MarshalAs(UnmanagedType.Bool)]
            public static extern bool CloseHandle(IntPtr hObject);

            [DllImport("kernel32.dll", SetLastError = true)]
            [return: MarshalAs(UnmanagedType.Bool)]
            public static extern bool GetProcessTimes(IntPtr hProcess, out FILETIME lpCreationTime, out FILETIME lpExitTime, out FILETIME lpKernelTime, out FILETIME lpUserTime);

            [DllImport("kernel32.dll", SetLastError = true)]
            [return: MarshalAs(UnmanagedType.Bool)]
            public static extern bool GetProcessIoCounters(IntPtr hProcess, out IO_COUNTERS lpIoCounters);

            [DllImport("kernel32.dll", SetLastError = true)]
            [return: MarshalAs(UnmanagedType.Bool)]
            public static extern bool K32GetProcessMemoryInfo(IntPtr Process, out PROCESS_MEMORY_COUNTERS ppsmemCounters, uint cb);
        }
    }
}
