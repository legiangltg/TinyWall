using pylorak.Utilities;
using pylorak.Windows;
using pylorak.Windows.Services;
using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.IO;
using System.Net;
using System.Threading;
using System.Windows.Forms;

namespace pylorak.TinyWall
{
    static class Program
    {
        public enum ExitCode
        {
            Success = 0,
            GenericError,
            AlreadyRunning,
            BadArgs,
            ResxDiffers,
            InsufficientPrivileges
        }

        internal static bool RestartOnQuit { get; set; }
        internal static bool IsSelfHosted { get; private set; }
        internal static System.Globalization.CultureInfo? DefaultOsCulture { get; set; }

        private static bool IsServiceInstanceRunning()
        {
            try
            {
                using var existing = Mutex.OpenExisting(@"Global\TinyWallService");
                return true;
            }
            catch (WaitHandleCannotBeOpenedException)
            {
                return false;
            }
            catch (UnauthorizedAccessException)
            {
                return true;
            }
        }

        private static string BuildSelfHostedArgs(CmdLineArgs cliArgs)
        {
            var args = new List<string>();
            if (cliArgs.Portable)
                args.Add("/portable");
            else
                args.Add("selfhosted");

            if (cliArgs.Controller.AutoWhitelist.Value)
                args.Add(cliArgs.Controller.AutoWhitelist.Name);
            if (cliArgs.Controller.Startup.Value)
                args.Add(cliArgs.Controller.Startup.Name);

            return string.Join(" ", args);
        }

        private static ExitCode RunSelfHosted(CmdLineArgs cliArgs)
        {
            IsSelfHosted = true;

            if (IsServiceInstanceRunning())
            {
                if (Environment.UserInteractive && !cliArgs.Controller.Startup.Value)
                {
                    MessageBox.Show(
                        "Another instance of TinyWall is already running.",
                        Resources.Messages.TinyWall,
                        MessageBoxButtons.OK,
                        MessageBoxIcon.Information);
                }
                return ExitCode.AlreadyRunning;
            }

            if (!Utils.RunningAsAdmin())
            {
                try
                {
                    Utils.StartProcessAndForget(AppPaths.ExecutablePath, BuildSelfHostedArgs(cliArgs), true);
                    return ExitCode.Success;
                }
                catch (Win32Exception)
                {
                    if (Environment.UserInteractive && !cliArgs.Controller.Startup.Value)
                    {
                        MessageBox.Show(
                            "Administrator privileges are required to run TinyWall in portable mode.",
                            Resources.Messages.TinyWall,
                            MessageBoxButtons.OK,
                            MessageBoxIcon.Error);
                    }
                    return ExitCode.InsufficientPrivileges;
                }
            }

            using var singleInstanceMutex = new Mutex(true, @"Global\TinyWallService", out bool mutexOk);
            if (!mutexOk)
            {
                if (Environment.UserInteractive && !cliArgs.Controller.Startup.Value)
                {
                    MessageBox.Show(
                        "Another instance of TinyWall is already running.",
                        Resources.Messages.TinyWall,
                        MessageBoxButtons.OK,
                        MessageBoxIcon.Information);
                }
                return ExitCode.AlreadyRunning;
            }

            using var srv = new TinyWallService(selfHosted: true);
            srv.Start(Array.Empty<string>());
            WaitHandle.WaitAny(new WaitHandle[] { srv.StartedEvent, srv.StoppedEvent });
            if (srv.CurrentState != ServiceState.Running)
            {
                if (Environment.UserInteractive && !cliArgs.Controller.Startup.Value)
                {
                    MessageBox.Show(
                        $"Failed to start TinyWall firewall engine. See log at:\r\n{Path.Combine(AppPaths.AppDataPath, "logs", "service.log")}",
                        Resources.Messages.TinyWall,
                        MessageBoxButtons.OK,
                        MessageBoxIcon.Error);
                }
                return ExitCode.GenericError;
            }

            var ret = StartController(cliArgs);
            srv.Stop();
            srv.StoppedEvent.WaitOne();
            return ret;
        }

        private static ExitCode RunStartupCommand(CmdLineArgs cliArgs)
        {
            switch (cliArgs.Command)
            {
                case StartupCommand.Update:
                    if (cliArgs.Portable)
                        return ExitCode.BadArgs;
                    try
                    {
                        Updater.StartUpdate();
                        return ExitCode.Success;
                    }
                    catch (InsufficientPrivilegesException e)
                    {
                        Console.Error.WriteLine($"Error: {e.Message}");
                        return ExitCode.InsufficientPrivileges;
                    }
                case StartupCommand.Install:
                    if (cliArgs.Portable)
                        return ExitCode.BadArgs;
                    return TinyWallDoctor.EnsureServiceInstalledAndRunning(Utils.LOG_ID_INSTALLER, true) ? ExitCode.Success : ExitCode.GenericError;
                case StartupCommand.Uninstall:
                    if (cliArgs.Portable)
                        return ExitCode.BadArgs;
                    return TinyWallDoctor.Uninstall() ? ExitCode.Success : ExitCode.GenericError;
                case StartupCommand.Controller:
                    return StartController(cliArgs);
                case StartupCommand.SelfHosted:
                    return RunSelfHosted(cliArgs);
                case StartupCommand.Service:
                    if (cliArgs.Portable)
                        return ExitCode.BadArgs;
                    using (var srv = new TinyWallService())
                    {
#if !DEBUG
                        pylorak.Windows.PathMapper.Instance.AutoUpdate = false;
#endif
                        var exitCode = StartService(srv);

#if DEBUG
                        Console.WriteLine("Kill process to terminate...");
                        srv.StoppedEvent.WaitOne();
#endif
                        return exitCode;
                    }
                case StartupCommand.ProfileCreator:
                    {
                        var cmdArgs = cliArgs.ProfileCreator;
                        File.WriteAllText(cmdArgs.OutputFile.Value, DevelToolCli.CreateProfile(cmdArgs.ExecutablePath.Value!));
                        return ExitCode.Success;
                    }
                case StartupCommand.DatabaseCreator:
                    {
                        var cmdArgs = cliArgs.DatabaseCreator;
                        DevelToolCli.CreateDatabase(cmdArgs.SourceFolder.Value!, cmdArgs.OutputFolder.Value!);
                        return ExitCode.Success;
                    }
                case StartupCommand.UpdateCreator:
                    {
                        var cmdArgs = cliArgs.UpdateCreator;
                        DevelToolCli.CreateUpdate(cmdArgs.BaseUrl.Value!, cmdArgs.ProjectDir.Value!, cmdArgs.OutputFolder.Value!);
                        return ExitCode.Success;
                    }
                case StartupCommand.ResXOptimizer:
                    {
                        var cmdArgs = cliArgs.ResXOptimizer;
                        return DevelToolCli.OptimizeResX(DevelToolCli.CollectResxLocalizations(cmdArgs.ResourceDir.Value!), cmdArgs.OutputFolder.Value!, cmdArgs.Compare.Value)
                            ? ExitCode.Success
                            : ExitCode.ResxDiffers;
                    }
                case StartupCommand.BatchSigner:
                    {
                        var cmdArgs = cliArgs.BatchSigner;
                        bool signSuccess = DevelToolCli.BatchSign(
                            cmdArgs.CertificateName.Value ?? string.Empty,
                            cmdArgs.SignDir.Value!,
                            cmdArgs.SigntoolPath.Value!,
                            cmdArgs.TimestampUrl.Value!);
                        if (!signSuccess)
                        {
                            Console.Error.WriteLine("Some files couldn't be signed.");
                            return ExitCode.GenericError;
                        }
                        return ExitCode.Success;
                    }
                default:
                    throw new InvalidOperationException();
            }

            throw new InvalidOperationException();
        }

        private static ExitCode StartService(TinyWallService tw)
        {
            using var SingleInstanceMutex = new Mutex(true, @"Global\TinyWallService", out bool mutexok);
            if (!mutexok)
            {
                return ExitCode.AlreadyRunning;
            }

#if DEBUG
            if (!Utils.RunningAsAdmin())
            {
                Console.Error.WriteLine($"Error: {new InsufficientPrivilegesException().Message}");
                return ExitCode.InsufficientPrivileges;
            }

            tw.Start(Array.Empty<string>());
            tw.StartedEvent.WaitOne();
#else
            pylorak.Windows.Services.ServiceBase.Run(tw);
#endif
            return ExitCode.Success;
        }

        private static ExitCode StartController(CmdLineArgs opts)
        {
            // Start controller application
            System.Windows.Forms.Application.EnableVisualStyles();
            System.Windows.Forms.Application.SetCompatibleTextRenderingDefault(false);
            do
            {
                RestartOnQuit = false;
                System.Windows.Forms.Application.Run(new TinyWallController(opts));
            } while (RestartOnQuit);
            return ExitCode.Success;
        }

        /// <summary>
        /// Der Haupteinstiegspunkt für die Anwendung.
        /// </summary>
        [STAThread]
        static int Main(string[] args)
        {
            using var parentConsole = new AttachedParentConsole();

            HierarchicalStopwatch.Enable = File.Exists(Path.Combine(AppPaths.AppDataPath, "enable-timings"));
            HierarchicalStopwatch.LogFileBase = Path.Combine(AppPaths.AppDataPath, @"logs\timings");

            DefaultOsCulture ??= Thread.CurrentThread.CurrentUICulture;

            // WerAddExcludedApplication will fail every time we are not running as admin,
            // so wrap it around a try-catch.
            try
            {
                // Prevent Windows Error Reporting running for us
                Utils.SafeNativeMethods.WerAddExcludedApplication(AppPaths.ExecutablePath, true);
            }
            catch { }

            // Setup TLS 1.2 & 1.3 support, if supported
            if (ServicePointManager.SecurityProtocol != 0)
            {
                try { ServicePointManager.SecurityProtocol |= SecurityProtocolType.Tls12; } catch { }
                try { ServicePointManager.SecurityProtocol |= SecurityProtocolType.Tls13; } catch { }
            }

            // Parse comman-line options
            var opts = new CmdLineArgs();
            try { opts.ParseArgs(args); }
            catch (Exception e)
            {
                Console.Error.WriteLine(e.Message);
                return (int)ExitCode.BadArgs;
            }

            // After this point the command mode is always valid,
            // guaranteed by the call to ParseArgs() above.
            if (opts.Command == StartupCommand.Invalid)
            {
                // Logic error. We should never get here.
                Console.Error.WriteLine("Unexpected error.");
                return (int)ExitCode.GenericError;
            }

#if !DEBUG
            // Register an unhandled exception handler - lol

            void UnhandledException_Gui(object sender, UnhandledExceptionEventArgs e)
            {
                Utils.LogException((Exception)e.ExceptionObject, Utils.LOG_ID_GUI);
            }
            void UnhandledException_Cli(object sender, UnhandledExceptionEventArgs e)
            {
                Utils.LogException((Exception)e.ExceptionObject, Utils.LOG_ID_CLI);
            }
            void UnhandledException_Service(object sender, UnhandledExceptionEventArgs e)
            {
                Utils.LogException((Exception)e.ExceptionObject, Utils.LOG_ID_SERVICE);
            }
            void UnhandledException_Installer(object sender, UnhandledExceptionEventArgs e)
            {
                Utils.LogException((Exception)e.ExceptionObject, Utils.LOG_ID_INSTALLER);
            }

            switch (opts.Command)
            {
                case StartupCommand.Install:
                case StartupCommand.Uninstall:
                    AppDomain.CurrentDomain.UnhandledException += UnhandledException_Installer;
                    break;
                case StartupCommand.Controller:
                    AppDomain.CurrentDomain.UnhandledException += UnhandledException_Gui;
                    break;
                case StartupCommand.SelfHosted:
                    AppDomain.CurrentDomain.UnhandledException += UnhandledException_Gui;
                    AppDomain.CurrentDomain.UnhandledException += UnhandledException_Service;
                    break;
                case StartupCommand.Service:
                    AppDomain.CurrentDomain.UnhandledException += UnhandledException_Service;
                    break;
                case StartupCommand.ProfileCreator:
                case StartupCommand.DatabaseCreator:
                case StartupCommand.UpdateCreator:
                case StartupCommand.ResXOptimizer:
                case StartupCommand.BatchSigner:
                    AppDomain.CurrentDomain.UnhandledException += UnhandledException_Cli;
                    break;
                default:
                    throw new InvalidOperationException();
            }
#endif

            return (int)RunStartupCommand(opts);
        } // Main

    } // class
} //namespace
