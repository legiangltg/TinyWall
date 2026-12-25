using System;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security;
using pylorak.Utilities;

namespace pylorak.Windows
{
    class TrafficRateMonitor : Disposable
    {
        private ulong lastInOctets;
        private ulong lastOutOctets;
        private long lastTimestampTicks;
        private bool hasBaseline;

        public TrafficRateMonitor()
        {
            ResetBaseline();
        }

        public double SecondsSinceLastSample
            => hasBaseline ? ((double)(Stopwatch.GetTimestamp() - lastTimestampTicks) / Stopwatch.Frequency) : double.MaxValue;

        public void ResetBaseline()
        {
            if (TryReadTotalOctets(out ulong inOct, out ulong outOct))
            {
                lastInOctets = inOct;
                lastOutOctets = outOct;
                lastTimestampTicks = Stopwatch.GetTimestamp();
                hasBaseline = true;
            }
            else
            {
                hasBaseline = false;
            }
            BytesSentPerSec = 0;
            BytesReceivedPerSec = 0;
        }

        public void Update()
        {
            if (!TryReadTotalOctets(out ulong inOct, out ulong outOct))
                throw new InvalidOperationException("Failed to query network interface statistics via GetIfTable2.");

            long nowTicks = Stopwatch.GetTimestamp();
            if (!hasBaseline)
            {
                lastInOctets = inOct;
                lastOutOctets = outOct;
                lastTimestampTicks = nowTicks;
                hasBaseline = true;
                BytesSentPerSec = 0;
                BytesReceivedPerSec = 0;
                return;
            }

            double elapsedSec = (double)(nowTicks - lastTimestampTicks) / Stopwatch.Frequency;
            if (elapsedSec < 0.05)
                return;

            ulong deltaIn = (inOct >= lastInOctets) ? (inOct - lastInOctets) : 0;
            ulong deltaOut = (outOct >= lastOutOctets) ? (outOct - lastOutOctets) : 0;

            BytesReceivedPerSec = (long)(deltaIn / elapsedSec);
            BytesSentPerSec = (long)(deltaOut / elapsedSec);

            lastInOctets = inOct;
            lastOutOctets = outOct;
            lastTimestampTicks = nowTicks;
        }

        private static bool TryReadTotalOctets(out ulong totalIn, out ulong totalOut)
        {
            totalIn = 0;
            totalOut = 0;

            IntPtr tablePtr = IntPtr.Zero;
            if (NativeMethods.GetIfTable2(out tablePtr) != 0 || tablePtr == IntPtr.Zero)
                return false;

            try
            {
                // MIB_IF_TABLE2: ULONG NumEntries (4 bytes) + 4 bytes padding before 8-byte-aligned MIB_IF_ROW2[0]
                const int TableHeaderSize = 8;
                const int RowSize = 1352;
                const int OffType = 1128;
                const int OffFlags = 1152;
                const int OffOperStatus = 1156;
                const int OffInOctets = 1208;
                const int OffOutOctets = 1280;
                const uint IF_TYPE_SOFTWARE_LOOPBACK = 24;
                const int IfOperStatusUp = 1;
                const byte FlagFilterInterface = 0x02;

                int count = Marshal.ReadInt32(tablePtr, 0);
                for (int i = 0; i < count; ++i)
                {
                    IntPtr row = IntPtr.Add(tablePtr, TableHeaderSize + i * RowSize);
                    byte flags = Marshal.ReadByte(row, OffFlags);
                    if ((flags & FlagFilterInterface) != 0)
                        continue;

                    int operStatus = Marshal.ReadInt32(row, OffOperStatus);
                    if (operStatus != IfOperStatusUp)
                        continue;

                    uint ifType = (uint)Marshal.ReadInt32(row, OffType);
                    if (ifType == IF_TYPE_SOFTWARE_LOOPBACK)
                        continue;

                    totalIn += (ulong)Marshal.ReadInt64(row, OffInOctets);
                    totalOut += (ulong)Marshal.ReadInt64(row, OffOutOctets);
                }

                return true;
            }
            finally
            {
                NativeMethods.FreeMibTable(tablePtr);
            }
        }

        protected override void Dispose(bool disposing)
        {
            if (IsDisposed)
                return;

            base.Dispose(disposing);
        }

        public long BytesSentPerSec { get; private set; }
        public long BytesReceivedPerSec { get; private set; }

        [SuppressUnmanagedCodeSecurity]
        private static class NativeMethods
        {
            [DllImport("iphlpapi.dll")]
            public static extern int GetIfTable2(out IntPtr Table);

            [DllImport("iphlpapi.dll")]
            public static extern void FreeMibTable(IntPtr Memory);
        }
    }
}
