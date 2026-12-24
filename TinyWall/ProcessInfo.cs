using System.Collections.Generic;
using pylorak.Windows;

namespace pylorak.TinyWall
{
    internal class ProcessInfo
    {
        public uint Pid;
        public string Path;
        public string CommandLine;
        public string UserName;
        public UwpPackageList.Package? Package;
        public HashSet<string> Services;

        private ProcessInfo(uint pid, string path, string commandLine, string userName, UwpPackageList.Package? package, HashSet<string> services)
        {
            Pid = pid;
            Path = path;
            CommandLine = commandLine;
            UserName = userName;
            Package = package;
            Services = services;
        }

        public static ProcessInfo Create(uint pid, UwpPackageList uwp, ServicePidMap servicePids)
        {
            return new ProcessInfo(
                pid,
                Utils.GetPathOfProcessUseTwService(pid, GlobalInstances.Controller),
                string.Empty,
                string.Empty,
                uwp.FindPackageForProcess(pid),
                servicePids.GetServicesInPid(pid)
            );
        }
        public static ProcessInfo Create(uint pid, string path, UwpPackageList uwp, ServicePidMap servicePids, string commandLine = "", string userName = "")
        {
            return new ProcessInfo(
                pid,
                path,
                commandLine,
                userName,
                uwp.FindPackageForProcess(pid),
                servicePids.GetServicesInPid(pid)
            );
        }
        public static ProcessInfo Create(uint pid, string path, string? packageId, UwpPackageList uwp, ServicePidMap servicePids, string commandLine = "", string userName = "")
        {
            return new ProcessInfo(
                pid,
                path,
                commandLine,
                userName,
                uwp.FindPackage(packageId),
                servicePids.GetServicesInPid(pid)
            );
        }
    }
}

