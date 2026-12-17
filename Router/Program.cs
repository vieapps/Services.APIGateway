#region Related components
using System;
using System.IO;
using System.Linq;
using System.Threading;
using System.Configuration;
using System.Threading.Tasks;
using System.Reactive.Linq;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Hosting.Systemd;
using Microsoft.Extensions.Hosting.WindowsServices;
using Microsoft.Extensions.DependencyInjection;
using Serilog;
#endregion

namespace net.vieapps.Services.APIGateway
{
	class Program
	{

		#region Properties
		internal static Router Router { get; set; }

		internal static Microsoft.Extensions.Logging.ILogger Logger { get; set; }

		static IDisposable Timer { get; set; }

		static bool IsStopped { get; set; } = false;
		#endregion

		static async Task Main(string[] args)
		{
			// prepare environment (run as a Windows service or a systemd service => always run as a background service)
			args ??= [];
			var isWindowsService = WindowsServiceHelpers.IsWindowsService();
			if ((isWindowsService || SystemdHelpers.IsSystemdService()) && args.FirstOrDefault(arg => arg.StartsWith("/daemon")) == null)
				args = [.. args, "/daemon"];
			var isUserInteractive = Environment.UserInteractive && args.FirstOrDefault(arg => arg.StartsWith("/daemon")) == null;
			var isDocker = args.FirstOrDefault(arg => arg.StartsWith("/docker")) != null;
			Directory.SetCurrentDirectory(AppDomain.CurrentDomain.BaseDirectory);
			Console.OutputEncoding = System.Text.Encoding.UTF8;

			// prepare logging
			var loglevel = args.FirstOrDefault(arg => arg.StartsWith("/loglevel:"))?.Replace("/loglevel:", "");
			if (string.IsNullOrWhiteSpace(loglevel))
				loglevel = ConfigurationManager.AppSettings["Logs:Level"];
			if (!Enum.TryParse(loglevel, true, out LogLevel logLevel))
				logLevel = LogLevel.Information;

			var logPath = ConfigurationManager.AppSettings["Logs:Path"];
			var writeLogs = !string.IsNullOrWhiteSpace(logPath) && Directory.Exists(logPath);

			Program.Logger = new ServiceCollection().AddLogging(builder =>
			{
				builder.SetMinimumLevel(logLevel);
				if (isUserInteractive)
					builder.AddConsole();
				if (writeLogs)
					builder.AddSerilog(new LoggerConfiguration().WriteTo.File(path: Path.Combine(logPath, "apigateway.router-.txt"), rollingInterval: RollingInterval.Day).CreateLogger());
				if (isWindowsService && OperatingSystem.IsWindows())
					builder.AddEventLog(settings =>
					{
						if (OperatingSystem.IsWindows())
						{
							settings.SourceName = "VIEApps-APIGateway-Router";
							settings.LogName = "Application";
						}
					});
			})
			.BuildServiceProvider()
			.GetService<ILoggerFactory>()
			.CreateLogger<Router>();

			// prepare the host (Windows service, systemd service, launchd daemon, Docker container or console app)
			var processCommands = isUserInteractive && !isDocker;
			var builder = Host.CreateApplicationBuilder(new HostApplicationBuilderSettings
			{
				DisableDefaults = true,
				ContentRootPath = AppContext.BaseDirectory
			});
			builder.Services.AddWindowsService(options => options.ServiceName = "VIEApps-APIGateway-Router");
			builder.Services.AddSystemd();
			builder.Services.AddHostedService(_ => new RouterService(args, processCommands, processCommands || writeLogs));

			// run (processing commands until got an exit signal - not available when running as a background service or in Docker)
			using var host = builder.Build();
			await host.StartAsync().ConfigureAwait(false);
			if (processCommands)
				_ = Task.Run(() => Commands.Run(host.Services.GetRequiredService<IHostApplicationLifetime>()));
			await host.WaitForShutdownAsync().ConfigureAwait(false);
		}

		internal static Task StartAsync(string[] args, bool processCommands, bool logSessions)
		{
			Program.Router = new Router
			{
				OnError = ex => Program.Logger.LogInformation(ex, ex.Message),
				OnStarted = () =>
				{
					Program.Logger.LogInformation("VIEApps NGX API Gateway Router was started" + "\r\n\r\n" + Program.Router.RouterInfoString.Replace("\t", ""));
					if (processCommands)
						Commands.ShowHelp();
				},
				OnStopped = () => Program.Logger.LogInformation("VIEApps NGX API Gateway Router was stopped")
			};

			if (processCommands)
				Program.Router.OnCommand = command => Program.Logger.LogInformation($"Got a command\r\n{command}");

			if (logSessions)
			{
				Program.Router.OnSessionCreated = info => Program.Logger.LogInformation(
					$"A session was opened" + "\r\n" +
					$"- Session ID: {info.SessionID}" + "\r\n" +
					$"- Connection ID: {info.ConnectionID}" + "\r\n" +
					$"- IP: {info.EndPoint}" + "\r\n" +
					$"- Service: {info.Name ?? "N/A"} [{info.Description ?? "N/A"}]"
				);
				Program.Router.OnSessionUpdated = info => Program.Logger.LogInformation(
					$"A session was updated" + "\r\n" +
					$"- Session ID: {info.SessionID}" + "\r\n" +
					$"- Connection ID: {info.ConnectionID}" + "\r\n" +
					$"- IP: {info.EndPoint}" + "\r\n" +
					$"- Service: {info.Name ?? "N/A"} [{info.Description ?? "N/A"}]"
				);
				Program.Router.OnSessionClosed = info => Program.Logger.LogInformation(
					$"A session was closed" + "\r\n" +
					$"- Session ID: {info.SessionID}" + "\r\n" +
					$"- Connection ID: {info.ConnectionID}" + "\r\n" +
					$"- IP: {info.EndPoint}" + "\r\n" +
					$"- Service: {info.Name ?? "N/A"} [{info.Description ?? "N/A"}]" + "\r\n" +
					$"- Type: {info?.CloseType} ({info?.CloseReason ?? "N/A"})"
				);
				Program.Timer = Observable.Timer(TimeSpan.FromMinutes(2), TimeSpan.FromMinutes(60)).Subscribe(_ =>
				{
					var sessions = "";
					Program.Router.Sessions.Select(kvp => kvp.Value).Select(info => (IP: info.EndPoint.Address.ToString(), Info: info)).ToList()
						.OrderBy(kvp => kvp.IP).ThenBy(kvp => kvp.Info.Name).ThenBy(kvp => kvp.Info.Description).Select(kvp => kvp.Info)
						.Select(info => $"\r\n- ID: {info.SessionID} [{info.ConnectionID}] - IP: {info.EndPoint} - Service: {info.Name ?? "N/A"} [{info.Description ?? "N/A"}]")
						.ToList().ForEach(info => sessions += info);
					Program.Logger.LogInformation((processCommands ? "\r\n\r\n" : "") + $"Total of sessions: {Program.Router.Sessions.Count}" + sessions);
				}, _ => { });
			}

			Program.Router.Start(args);
			return Task.CompletedTask;
		}

		internal static Task StopAsync()
		{
			if (!Program.IsStopped)
			{
				Program.IsStopped = true;
				Program.Router.OnError = null;
				Program.Router.Stop();
				Program.Timer?.Dispose();
			}
			return Task.CompletedTask;
		}
	}

	/// <summary>
	/// Presents the hosted service that starts/stops the API Gateway Router (works with Windows service, systemd service, launchd daemon, Docker container and console app)
	/// </summary>
	sealed class RouterService(string[] args, bool processCommands, bool logSessions) : IHostedService
	{
		public Task StartAsync(CancellationToken cancellationToken)
			=> Program.StartAsync(args, processCommands, logSessions);

		public Task StopAsync(CancellationToken cancellationToken)
			=> Program.StopAsync();
	}
}
