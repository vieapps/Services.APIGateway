#region Related components
using System;
using System.IO;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Hosting.Systemd;
using Microsoft.Extensions.Hosting.WindowsServices;
using Microsoft.Extensions.DependencyInjection;
using Newtonsoft.Json;
using net.vieapps.Components.Utility;
#endregion

namespace net.vieapps.Services.APIGateway
{
	class Program
	{

		#region Properties
		internal static CancellationTokenSource CancellationTokenSource { get; set; }

		internal static Manager Manager { get; set; }

		internal static Controller Controller { get; set; }

		internal static ILogger Logger { get; set; }

		internal static bool IsUserInteractive { get; set; }

		static bool IsStopped { get; set; } = false;
		#endregion

		static async Task Main(string[] args)
		{
			// prepare environment (run as a Windows service or a systemd service => always run as a background service)
			args ??= [];
			if ((WindowsServiceHelpers.IsWindowsService() || SystemdHelpers.IsSystemdService()) && args.FirstOrDefault(a => a.IsStartsWith("/daemon")) == null)
				args = [.. args, "/daemon"];
			Program.IsUserInteractive = Environment.UserInteractive && args.FirstOrDefault(a => a.IsStartsWith("/daemon")) == null;
			Directory.SetCurrentDirectory(AppDomain.CurrentDomain.BaseDirectory);
			if (Program.IsUserInteractive)
				Console.OutputEncoding = System.Text.Encoding.UTF8;

			// prepare logging
			var logPath = UtilityService.GetAppSetting("Path:Logs");
			if (string.IsNullOrWhiteSpace(logPath) || !Directory.Exists(logPath))
				logPath = null;

			var loglevel = args.FirstOrDefault(a => a.IsStartsWith("/loglevel:"))?.Replace(StringComparison.OrdinalIgnoreCase, "/loglevel:", "");
			if (string.IsNullOrWhiteSpace(loglevel))
#if DEBUG
				loglevel = UtilityService.GetAppSetting("Logs:Level", "Debug");
#else
				loglevel = UtilityService.GetAppSetting("Logs:Level", "Information");
#endif
			if (!loglevel.TryToEnum(out LogLevel logLevel))
#if DEBUG
				logLevel = LogLevel.Debug;
#else
				logLevel = LogLevel.Information;
#endif

			Components.Utility.Logger.AssignLoggerFactory(new ServiceCollection().AddLogging(builder =>
			{
				builder.SetMinimumLevel(logLevel).AddFile(logPath, "apigateway.controller");
				if (Program.IsUserInteractive)
					builder.AddConsole();
			}).BuildServiceProvider().GetService<ILoggerFactory>());

			Program.Logger = Components.Utility.Logger.CreateLogger<Controller>();

			JsonConvert.DefaultSettings = () => new JsonSerializerSettings
			{
				Formatting = Formatting.None,
				ReferenceLoopHandling = ReferenceLoopHandling.Ignore,
				DateTimeZoneHandling = DateTimeZoneHandling.Local
			};

			// prepare outgoing proxy
			var proxy = UtilityService.GetAppSetting("Proxy:Host");
			if (!string.IsNullOrWhiteSpace(proxy))
				try
				{
					UtilityService.AssignWebProxy(proxy, UtilityService.GetAppSetting("Proxy:Port").CastAs<int>(), UtilityService.GetAppSetting("Proxy:User"), UtilityService.GetAppSetting("Proxy:UserPassword"), UtilityService.GetAppSetting("Proxy:Bypass")?.ToArray(";"));
				}
				catch (Exception ex)
				{
					Program.Logger.LogError($"Error occurred while assigning web-proxy => {ex.Message}", ex);
				}

			// prepare event handlers
			Program.SetupEventHandlers();

			// prepare the host (Windows service, systemd service, launchd daemon, Docker container or console app)
			var builder = Host.CreateApplicationBuilder(new HostApplicationBuilderSettings
			{
				DisableDefaults = true,
				ContentRootPath = AppContext.BaseDirectory
			});
			builder.Services.AddWindowsService(options => options.ServiceName = "VIEApps-APIGateway-Controller");
			builder.Services.AddSystemd();
			builder.Services.AddHostedService(_ => new ControllerService(args));

			// run (processing commands until got an exit signal - not available when running as a background service or in Docker)
			using var host = builder.Build();
			await host.StartAsync().ConfigureAwait(false);
			if (Program.IsUserInteractive && args.FirstOrDefault(a => a.IsStartsWith("/docker")) == null)
				_ = Task.Run(() => Commands.Run(host.Services.GetRequiredService<IHostApplicationLifetime>()));
			await host.WaitForShutdownAsync().ConfigureAwait(false);
		}

		static void SetupEventHandlers()
		{
			Global.OnProcess = (message) =>
			{
				if (!string.IsNullOrWhiteSpace(message))
					Program.Logger.LogInformation(message);
			};

			Global.OnError = (message, exception) => Program.Logger.LogError(message, exception);

			Global.OnSendEmailSuccess = (message) =>
			{
				if (!string.IsNullOrWhiteSpace(message))
				{
					Program.Logger.LogInformation(message);
					Global.WriteLog(null, "APIGateway", "Emails", message);
				}
			};

			Global.OnSendWebHookSuccess = (message) =>
			{
				if (!string.IsNullOrWhiteSpace(message))
				{
					Program.Logger.LogInformation(message);
					Global.WriteLog(null, "APIGateway", "WebHooks", message);
				}
			};

			Global.OnSendEmailFailure = (message, exception) =>
			{
				Program.Logger.LogError(message, exception);
				Global.WriteLog(null, "APIGateway", "Emails", message, exception.GetStack());
			};

			Global.OnSendWebHookFailure = (message, exception) =>
			{
				Program.Logger.LogError(message, exception);
				Global.WriteLog(null, "APIGateway", "WebHooks", message, exception.GetStack());
			};

			Global.OnServiceStarted = Global.OnServiceStopped = Global.OnGotServiceMessage = (serviceName, message) =>
			{
				if (!string.IsNullOrWhiteSpace(message))
					Program.Logger.LogInformation($"[{serviceName.ToLower()}] => {message}");
			};

			Global.OnLogsUpdated = (serviceName, message) =>
			{
				if (!"APIGateway".IsEquals(serviceName) || !message.IsContains("email message") && !message.IsContains("web-hook message"))
					Program.Logger.LogInformation($"[{serviceName.ToLower()}] => {message}");
			};
		}

		internal static Task StartAsync(string[] args)
		{
			Program.CancellationTokenSource = new CancellationTokenSource();
			Program.Manager = new Manager
			{
				OnServiceStarted = (controllerID, name) => Commands.OnServiceStateChanged(controllerID, name, true),
				OnServiceStopped = (controllerID, name) => Commands.OnServiceStateChanged(controllerID, name, false)
			};
			Program.Controller = new Controller(Program.CancellationTokenSource.Token);
			Program.Controller.Start(args, Program.Manager.OnIncomingConnectionEstablished, Program.Manager.OnOutgoingConnectionEstablished);
			return Task.CompletedTask;
		}

		internal static async Task StopAsync()
		{
			if (Program.IsStopped)
				return;
			Program.IsStopped = true;
			await Task.WhenAll(Program.Manager.DisposeAsync(), Program.Controller.DisposeAsync()).ConfigureAwait(false);
			Program.CancellationTokenSource.Cancel();
			Program.CancellationTokenSource.Dispose();
			Program.Logger.LogInformation($"The API Gateway Controller was terminated");
			await Task.Delay(123).ConfigureAwait(false);
		}
	}

	/// <summary>
	/// Presents the hosted service that starts/stops the API Gateway Controller (works with Windows service, systemd service, launchd daemon, Docker container and console app)
	/// </summary>
	sealed class ControllerService(string[] args) : IHostedService
	{
		public Task StartAsync(CancellationToken cancellationToken)
			=> Program.StartAsync(args);

		public Task StopAsync(CancellationToken cancellationToken)
			=> Program.StopAsync();
	}
}
