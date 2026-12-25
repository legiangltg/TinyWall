using System;
using System.Collections.Generic;
using pylorak.Utilities;

namespace pylorak.TinyWall
{
    public sealed class Controller
    {
        private readonly PipeClientEndpoint Endpoint;

        public Controller(string serverEndpoint)
        {
            Endpoint = new PipeClientEndpoint(serverEndpoint);
        }

        public MessageType GetServerConfig(out ServerConfiguration? serverConfig, out ServerState? serverState, ref Guid clientChangeset)
        {
            // Detect if server settings have changed in comparison to ours and download
            // settings only if we need them. Settings are "version numbered" using the "changeset"
            // property. We send our changeset number to the service and if it differs from his,
            // the service will send back the settings.

            serverConfig = null;
            serverState = null;

            var resp = Endpoint.QueueMessage(TwMessageGetSettings.CreateRequest(clientChangeset)).Response;
            if (resp.Type == MessageType.GET_SETTINGS)
            {
                var respArgs = (TwMessageGetSettings)resp;
                if (respArgs.Changeset != clientChangeset)
                {
                    clientChangeset = respArgs.Changeset;
                    serverConfig = respArgs.Config;
                    serverState = respArgs.State;
                }
            }

            return resp.Type;
        }

        public TwMessage SetServerConfig(ServerConfiguration serverConfig, Guid clientChangeset)
        {
            return Endpoint.QueueMessage(TwMessagePutSettings.CreateRequest(clientChangeset, serverConfig)).Response;
        }

        public TwRequest BeginReadFwLog()
        {
            return Endpoint.QueueMessage(TwMessageReadFwLog.CreateRequest());
        }

        public static FirewallLogEntry[] EndReadFwLog(TwMessage twResp)
        {
            if (twResp is TwMessageReadFwLog fwLog)
                return fwLog.Entries;
            else
                // TODO: Do we want to show an error to the user?
                return Array.Empty<FirewallLogEntry>();
        }

        public MessageType SwitchFirewallMode(FirewallMode mode)
        {
            return Endpoint.QueueMessage(TwMessageModeSwitch.CreateRequest(mode)).Response.Type;
        }

        public MessageType RequestServerStop()
        {
            return Endpoint.QueueMessage(TwMessageSimple.CreateRequest(MessageType.STOP_SERVICE)).Response.Type;
        }

        public bool IsServerLocked
        {
            get
            {
                var resp = Endpoint.QueueMessage(TwMessageIsLocked.CreateRequest()).Response;
                if (resp is TwMessageIsLocked isLockedResp)
                    return isLockedResp.LockedStatus;
                else
                    return false;
            }
        }

        public MessageType SetPassphrase(string pwd)
        {
            return Endpoint.QueueMessage(TwMessageSetPassword.CreateRequest(pwd)).Response.Type;
        }

        public MessageType TryUnlockServer(string pwd)
        {
            return Endpoint.QueueMessage(TwMessageUnlock.CreateRequest(pwd)).Response.Type;
        }

        public MessageType LockServer()
        {
            return Endpoint.QueueMessage(TwMessageSimple.CreateRequest(MessageType.LOCK)).Response.Type;
        }

        public string TryGetProcessPath(uint pid)
        {
            var resp = Endpoint.QueueMessage(TwMessageGetProcessPath.CreateRequest(pid)).Response;
            if (resp.Type == MessageType.GET_PROCESS_PATH)
            {
                var respArgs = (TwMessageGetProcessPath)resp;
                return respArgs.Path;
            }
            else
                return string.Empty;
        }

        public void TryGetProcessDetails(uint pid, out string commandLine, out string userName)
        {
            var resp = Endpoint.QueueMessage(TwMessageGetProcessDetails.CreateRequest(pid)).Response;
            if (resp is TwMessageGetProcessDetails respArgs)
            {
                commandLine = respArgs.CommandLine;
                userName = respArgs.UserName;
            }
            else
            {
                commandLine = string.Empty;
                userName = string.Empty;
            }
        }

        public List<ConnectionHistoryEntry> ReadAllConnectionHistory()
        {
            const int PageSize = 5000;
            var all = new List<ConnectionHistoryEntry>();
            int offset = 0;

            while (true)
            {
                var resp = Endpoint.QueueMessage(TwMessageReadConnectionHistory.CreateRequest(offset, PageSize)).Response;
                if (resp is not TwMessageReadConnectionHistory page)
                    break;

                if (page.Entries.Length > 0)
                    all.AddRange(page.Entries);

                offset += page.Entries.Length;
                if ((page.Entries.Length < PageSize) || (offset >= page.TotalCount))
                    break;
            }

            return all;
        }

        public HistoryDayInfo[] ReadConnectionHistoryDays(out int totalCount)
        {
            var resp = Endpoint.QueueMessage(TwMessageReadConnectionHistoryDays.CreateRequest()).Response;
            if (resp is TwMessageReadConnectionHistoryDays daysResp)
            {
                totalCount = daysResp.TotalCount;
                return daysResp.Days;
            }

            totalCount = 0;
            return Array.Empty<HistoryDayInfo>();
        }

        public ConnectionHistoryEntry[] ReadConnectionHistoryDayPage(string dayIso, int offset, int count, bool newestFirst, out int dayTotalCount)
        {
            var resp = Endpoint.QueueMessage(TwMessageReadConnectionHistory.CreateDayRequest(dayIso, offset, count, newestFirst)).Response;
            if (resp is TwMessageReadConnectionHistory page)
            {
                dayTotalCount = page.TotalCount;
                return page.Entries;
            }

            dayTotalCount = 0;
            return Array.Empty<ConnectionHistoryEntry>();
        }

        public MessageType AddConnectionHistory(ConnectionHistoryEntry[] entries)
        {
            if (entries.Length == 0)
                return MessageType.ADD_CONNECTION_HISTORY;

            return Endpoint.QueueMessage(TwMessageAddConnectionHistory.CreateRequest(entries)).Response.Type;
        }

        public MessageType DeleteConnectionHistory(Guid[] ids)
        {
            if (ids.Length == 0)
                return MessageType.DELETE_CONNECTION_HISTORY;

            return Endpoint.QueueMessage(TwMessageDeleteConnectionHistory.CreateRequest(ids)).Response.Type;
        }

        public MessageType PruneConnectionHistory(int retainDays)
        {
            if (retainDays <= 0)
                return MessageType.DELETE_CONNECTION_HISTORY;

            return Endpoint.QueueMessage(TwMessageDeleteConnectionHistory.CreatePruneRequest(retainDays)).Response.Type;
        }

        public MessageType ClearConnectionHistory()
        {
            return Endpoint.QueueMessage(TwMessageSimple.CreateRequest(MessageType.CLEAR_CONNECTION_HISTORY)).Response.Type;
        }

        public bool TryGetCustomHosts(out string content, out bool isActive)
        {
            var resp = Endpoint.QueueMessage(TwMessageGetCustomHosts.CreateRequest()).Response;
            if (resp is TwMessageGetCustomHosts hostsResp)
            {
                content = hostsResp.Content;
                isActive = hostsResp.IsActive;
                return true;
            }

            content = string.Empty;
            isActive = false;
            return false;
        }

        public MessageType SetCustomHosts(string content)
        {
            return Endpoint.QueueMessage(TwMessageSetCustomHosts.CreateRequest(content)).Response.Type;
        }

        public bool TryGetProcessTraffic(out ProcessTrafficStat[] pidStats, out ProcessTrafficStat[] appStats, out bool monitorActive)
        {
            try
            {
                var resp = Endpoint.QueueMessage(TwMessageGetProcessTraffic.CreateRequest()).Response;
                if (resp is TwMessageGetProcessTraffic trafficResp)
                {
                    pidStats = trafficResp.PidStats;
                    appStats = trafficResp.AppStats;
                    monitorActive = trafficResp.MonitorActive;
                    return true;
                }
            }
            catch { }

            pidStats = Array.Empty<ProcessTrafficStat>();
            appStats = Array.Empty<ProcessTrafficStat>();
            monitorActive = false;
            return false;
        }
    }
}
