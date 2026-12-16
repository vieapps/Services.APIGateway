#region Related components
using System;
using System.IO;
using System.Xml;
using System.Linq;
using System.Reflection;
using System.Diagnostics;
using System.Reactive.Linq;
using System.Threading;
using System.Threading.Tasks;
using System.Configuration;
using System.Collections.Generic;
using System.Collections.Concurrent;
using MongoDB.Driver.Linq;
using Newtonsoft.Json.Linq;
using WampSharp.V2.Client;
using WampSharp.V2.Core.Contracts;
using WampSharp.V2.Realm;
using net.vieapps.Components.Repository;
using net.vieapps.Components.Utility;
#endregion

namespace net.vieapps.Services.APIGateway
{
	/// <summary>
	/// Creates new instance of services controller
	/// </summary>
	/// <param name="cancellationToken">The cancellation token</param>
	public class Controller(CancellationToken cancellationToken = default) : IController, IDisposable
	{
		public async Task DisposeAsync()
		{
			if (!this.IsDisposed)
			{
				this.IsDisposed = true;
				await this.StopAsync().ConfigureAwait(false);
				Global.OnProcess?.Invoke($"The API Gateway Controller was disposed");
				await Task.Delay(123).ConfigureAwait(false);
				this.CancellationTokenSource.Dispose();
			}
		}

		public void Dispose()
		{
			GC.SuppressFinalize(this);
			this.DisposeAsync().Execute(true);
		}

		#region Process Info
		public class ProcessInfo
		{
			public ProcessInfo(string id, string executable, string arguments, string runAs, string recycleAt, string recyclePeriod, Dictionary<string, object> extra = null)
			{
				this.ID = id;
				this.Executable = executable;
				this.Arguments = arguments;
				this.RunAs = runAs;
				this.RecyclePeriod = !string.IsNullOrWhiteSpace(recyclePeriod) && Int32.TryParse(recyclePeriod, out var period) && period > 0 ? period : 0;
				this.RecycleAt = string.IsNullOrWhiteSpace(recycleAt) || !DateTime.TryParse($"{DateTime.Now:yyyy/MM/dd} {recycleAt}", out var datetime) ? null : this.GetNextRecycleTime(datetime);
				this.Extra = new Dictionary<string, object>(extra ?? [], StringComparer.OrdinalIgnoreCase);
			}

			public string ID { get; }

			public string Executable { get; }

			public string Arguments { get; }

			public string RunAs { get; }

			public DateTime? RecycleAt { get; internal set; }

			public int RecyclePeriod { get; internal set; } = 0;

			public bool WatchThreshold { get; internal set; } = false;

			public double CpuThreshold { get; internal set; }

			public double CpuUsage { get; internal set; }

			public int MemoryThreshold { get; internal set; }

			public int MemoryUsage { get; internal set; }

			public TimeSpan LastTotalProcessorTime { get; internal set; }
			
			public DateTime LastCheckTime { get; internal set; }

			public Dictionary<string, object> Extra { get; }

			public ExternalProcess.Info Instance { get; internal set; }

			/// <summary>
			/// Gets the next recycle time (the first time that greater than now, by adding the recycle period - default is 24 hours)
			/// </summary>
			/// <param name="time">The time to start from</param>
			/// <returns></returns>
			internal DateTime GetNextRecycleTime(DateTime time)
			{
				var period = this.RecyclePeriod > 0 ? this.RecyclePeriod : 24;
				while (time <= DateTime.Now)
					time = time.AddHours(period);
				return time;
			}

			/// <summary>
			/// Stops the instance: sends the stop signal first ('/agc:s' on Windows, 'exit' command via standard input on Linux/macOS),
			/// then kills when it's still running after the timeout (at least 10 seconds on Windows)
			/// </summary>
			/// <param name="timeout">The timeout (in seconds) to wait for the instance exits</param>
			/// <param name="restart">true to keep the 'Running' state (the watcher re-starts the service), false to mark the 'Stopped' state</param>
			/// <param name="onCompleted">The action to run when the instance was stopped</param>
			/// <param name="onError">The action to run when got error</param>
			internal void Stop(int timeout, bool restart, Action<ProcessInfo> onCompleted = null, Action<Exception> onError = null)
			{
				var instance = this.Instance;
				if (instance?.Process == null)
				{
					onCompleted?.Invoke(this);
					return;
				}

				// mark the state before sending the stop signal => the watcher does not re-start the service when the instance was exited (stop)
				this.Set("State", restart ? "Running" : "Stopped");

				var exited = false;
				var isWindows = OperatingSystem.IsWindows();
				try
				{
					// Linux/macOS: send the 'exit' command via standard input
					if (instance.Process.StartInfo.RedirectStandardInput)
					{
						instance.Process.StandardInput.WriteLine("exit");
						instance.Process.StandardInput.Flush();
					}

					// Windows: start a process with '/agc:s' argument to raise the stop signal (the synchronous work instance does not listen the signal => just wait)
					else if (isWindows && instance.Arguments.IsContains("/agc:r") && !instance.Arguments.IsContains("/do-sync-work"))
						ExternalProcess.Start(instance.FilePath, instance.Arguments.Replace("/agc:r", "/agc:s"), "").Process?.Dispose();

					exited = instance.Process.WaitForExit((isWindows ? Math.Max(timeout, 10) : timeout) * 1000);
				}
				catch (InvalidOperationException)
				{
					exited = true; // the process was exited and disposed by the 'Exited' event handler
				}
				catch { }

				void completed(ExternalProcess.Info _)
				{
					try
					{
						instance.Process?.Dispose();
					}
					catch { }

					// only clear when it's still the stopped instance (the watcher may start a new instance)
					if (object.ReferenceEquals(this.Instance, instance))
						this.Instance = null;

					onCompleted?.Invoke(this);
				}

				if (exited)
					completed(instance);
				else
					ExternalProcess.Stop(instance, completed, onError);
			}

			public void Set<T>(string name, T value)
				=> this.Extra[name] = value;

			public void Set<T>(IDictionary<string, T> items)
				=> items?.ForEach(kvp => this.Set(kvp.Key, kvp.Value));

			public T Get<T>(string name, T @default = default)
				=> this.Extra.TryGetValue(name, out var value) && value != null && value is T val
					? val
					: @default;

			public ProcessInfo Watch(bool firstTime = false)
			{
				if (this.Instance != null && this.Instance.Process != null && this.WatchThreshold)
				{
					var process = this.Instance.Process;
					process.Refresh();
					if (firstTime)
					{
						this.LastTotalProcessorTime = process.TotalProcessorTime;
						this.LastCheckTime = DateTime.UtcNow;
					}
					else
					{
						var now = DateTime.UtcNow;
						var totalProcessorTime = process.TotalProcessorTime;
						var cpuUsedMilliseconds = (totalProcessorTime - this.LastTotalProcessorTime).TotalMilliseconds;
						var elapsedMilliseconds = (now - this.LastCheckTime).TotalMilliseconds;

						if (this.LastCheckTime != DateTime.MinValue && elapsedMilliseconds > 0)
						{
							this.CpuUsage = cpuUsedMilliseconds / (elapsedMilliseconds * Environment.ProcessorCount) * 100;
							this.CpuUsage = Math.Max(0, Math.Min(this.CpuUsage, 100));
						}
						this.MemoryUsage = (int)(process.WorkingSet64 / 1024 / 1024);
						this.LastTotalProcessorTime = totalProcessorTime;
						this.LastCheckTime = now;
					}
				}
				return this;
			}
		}
		#endregion

		#region Properties
		public ServiceState State { get; private set; } = ServiceState.Initializing;

		public ControllerInfo Info { get; private set; }

		public CancellationTokenSource CancellationTokenSource { get; private set; } = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);

		public CancellationToken CancellationToken => this.CancellationTokenSource.Token;

		IDisposable InterCommunicator { get; set; }

		IDisposable UpdateCommunicator { get; set; }

		IAsyncDisposable ManagingService { get; set; }

		IAsyncDisposable MessagingService { get; set; }

		List<IDisposable> Timers { get; } = new List<IDisposable>();

		ConcurrentDictionary<string, ProcessInfo> Tasks { get; } = new(StringComparer.OrdinalIgnoreCase);

		string WorkingDirectory { get; } = $"{Directory.GetCurrentDirectory()}{Path.DirectorySeparatorChar}";

		string ServiceHosting { get; set; } = "VIEApps.Services.APIGateway";

		ConcurrentDictionary<string, ProcessInfo> BusinessServices { get; } = new(StringComparer.OrdinalIgnoreCase);

		MailSender MailSender { get; set; }

		WebHookSender WebHookSender { get; set; }

		bool AllowRouter { get; set; } = true;

		bool AllowRegisterBusinessServices { get; set; } = true;

		bool AllowRegisterHelperServices { get; set; } = true;

		bool AllowRegisterHelperTimers { get; set; } = true;

		bool IsHouseKeeperRunning { get; set; } = false;

		bool IsTaskSchedulerRunning { get; set; } = false;

		public bool IsDisposed { get; private set; } = false;

		bool IsUserInteractive { get; set; } = false;

		bool IsTimers { get; } = "true".IsEquals(UtilityService.GetAppSetting("Controller:Timers"));

		DateTime ClientPingTime { get; set; } = DateTime.Now;

		int PingInterval { get; } = Int32.TryParse(UtilityService.GetAppSetting("Controller:Timers:Interval:Ping", "120"), out var interval) && interval > 0 ? interval : 120;

		DateTime ClientSchedulingTime { get; set; } = DateTime.Now;

		int SchedulingInterval { get; } = Int32.TryParse(UtilityService.GetAppSetting("Controller:Timers:Interval:Scheduler", "900"), out var interval) && interval > 0 ? interval : 900;

		int Interval { get; } = Int32.TryParse(UtilityService.GetAppSetting("Controller:Timers:Interval", "13"), out var interval) && interval > 0 ? interval : 13;

		int SendMailInterval { get; } = Int32.TryParse(UtilityService.GetAppSetting("Controller:Timers:Interval:Mail", "5"), out var interval) && interval > 0 ? interval : 5;

		int SendWebHooksInterval { get; } = Int32.TryParse(UtilityService.GetAppSetting("Controller:Timers:Interval:WebHook", "3"), out var interval) && interval > 0 ? interval : 3;

		List<string> VersionDataSources { get; } = new List<string>();

		List<string> TrashDataSources { get; } = new List<string>();

		List<string> HttpServices { get; } = new List<string> { "APIs", "Files", "Portals", "CMSPortals" };

		public int NumberOfTasks => this.Tasks.Count;

		public int NumberOfTimers => this.Timers.Count;

		DateTime LastWatch { get; set; } = DateTime.Now;

		int WatchingInterval { get; set; } = 15;

		int StoppingTimeout { get; } = Int32.TryParse(UtilityService.GetAppSetting("Controller:Services:StoppingTimeout", "5"), out var timeout) && timeout > 0 ? timeout : 5;

		string PrepareTimestamps(string input)
		{
			input = input.IsContains("{node-id}") ? input.Replace(StringComparison.OrdinalIgnoreCase, "{node-id}", Global.NodeID) : input;
			input = input.IsContains("{iso-date}") ? input.Replace(StringComparison.OrdinalIgnoreCase, "{iso-date}", DateTime.Now.ToString("yyyy-MM-dd")) : input;
			input = input.IsContains("{iso-time}") ? input.Replace(StringComparison.OrdinalIgnoreCase, "{iso-time}", DateTime.Now.ToString("yyyy-MM-dd_HH-mm-ss")) : input;
			input = input.IsContains("{iso-time-seconds}") ? input.Replace(StringComparison.OrdinalIgnoreCase, "{iso-time-seconds}", DateTime.Now.ToString("yyyy.MM.dd.HH.mm.ss")) : input;
			input = input.IsContains("{iso-time-miliseconds}") ? input.Replace(StringComparison.OrdinalIgnoreCase, "{iso-time-miliseconds}", DateTime.Now.ToString("yyyy.MM.dd.HH.mm.ss.fff")) : input;
			input = input.IsContains("{iso-time-stamp}") ? input.Replace(StringComparison.OrdinalIgnoreCase, "{iso-time-stamp}", DateTime.Now.ToUnixTimestamp().ToString()) : input;
			return input;
		}
		#endregion

		#region Start/Stop controller
		/// <summary>
		/// Starts the API Gateway Controller
		/// </summary>
		/// <param name="args">The arguments</param>
		/// <param name="onIncomingConnectionEstablished">The action to fire when the incomming connection is established</param>
		/// <param name="onOutgoingConnectionEstablished">The action to fire when the outgoing connection is established</param>
		/// <param name="next">The next action to run when the controller was started</param>
		public void Start(string[] args = null, Action<object, WampSessionCreatedEventArgs> onIncomingConnectionEstablished = null, Action<object, WampSessionCreatedEventArgs> onOutgoingConnectionEstablished = null, Action<Controller> next = null)
		{
			// prepare arguments
			var stopwatch = Stopwatch.StartNew();
			this.IsUserInteractive = Environment.UserInteractive && args?.FirstOrDefault(a => a.IsStartsWith("/daemon")) == null;

			var mode = this.IsUserInteractive ? "Interactive app" : "Background service";
			var (user, host, platform, os) = Extensions.GetRuntimeArguments();

			this.Info = new ControllerInfo
			{
				ID = $"{user}-{host}-" + $"{platform}{os}{mode}".ToLower().GenerateUUID(),
				User = user,
				Host = host,
				Platform = Extensions.GetRuntimePlatform(),
				Mode = mode,
				Available = true
			};
			Global.NodeID = this.Info.ID;

			if (args?.FirstOrDefault(arg => arg.IsStartsWith("/no-router")) != null || "false".IsEquals(UtilityService.GetAppSetting("Controller:Router")))
				this.AllowRouter = false;

			if (this.AllowRouter)
			{
				if (args?.FirstOrDefault(arg => arg.IsStartsWith("/no-business-services")) != null || "false".IsEquals(UtilityService.GetAppSetting("Controller:Services")))
					this.AllowRegisterBusinessServices = false;

				if (args?.FirstOrDefault(arg => arg.IsStartsWith("/no-helper-services")) != null || "false".IsEquals(UtilityService.GetAppSetting("Controller:Helper:Services")))
					this.AllowRegisterHelperServices = false;

				if (args?.FirstOrDefault(arg => arg.IsStartsWith("/no-helper-timers")) != null || "false".IsEquals(UtilityService.GetAppSetting("Controller:Helper:Timers")))
					this.AllowRegisterHelperTimers = false;
			}
			else
				this.AllowRegisterBusinessServices = this.AllowRegisterHelperServices = this.AllowRegisterHelperTimers = false;

			// prepare directories
			try
			{
				new[]
				{
					Global.StatusPath,
					Global.LogsPath,
					Global.TempPath,
					MailSender.EmailsPath,
					WebHookSender.WebHooksPath
				}.Where(path => !Directory.Exists(path)).ForEach(path => Directory.CreateDirectory(path));
			}
			catch (Exception ex)
			{
				Global.OnError?.Invoke($"Error occurred while preparing directories => {ex.Message}", ex);
			}

			// prepare services
			if (ConfigurationManager.GetSection(UtilityService.GetAppSetting("Section:Services", "net.vieapps.services")) is AppConfigurationSectionHandler servicesConfiguration)
			{
				this.ServiceHosting = servicesConfiguration.Section.Attributes["executable"]?.Value.Trim() ?? this.ServiceHosting;
				if (this.ServiceHosting.IsEndsWith(".exe") || this.ServiceHosting.IsEndsWith(".dll"))
					this.ServiceHosting = this.ServiceHosting.Left(this.ServiceHosting.Length - 4).Trim();

				if (servicesConfiguration.Section.SelectNodes("./add") is XmlNodeList services)
					services.ToList().ForEach(service =>
					{
						var name = service.Attributes["name"]?.Value?.Trim().ToLower();
						var type = service.Attributes["type"]?.Value?.Trim().Replace(" ", "");
						if (!string.IsNullOrWhiteSpace(name) && !string.IsNullOrWhiteSpace(type))
						{
							var executable = service.Attributes["executable"]?.Value?.Trim();
							var arguments = service.Attributes["arguments"]?.Value;
							var runAs = service.Attributes["runAs"]?.Value?.Trim();
							var recycleAt = service.Attributes["recycleAt"]?.Value?.Trim();
							var recyclePeriod = service.Attributes["recyclePeriod"]?.Value?.Trim();
							var serviceInfo = new ProcessInfo(name, executable, $"{type} {arguments}".Trim(), runAs, recycleAt, recyclePeriod);

							if (!Double.TryParse(service.Attributes["cpuThreshold"]?.Value ?? "80", out var cpuThreshold) || cpuThreshold < 0)
								cpuThreshold = 0.0;
							if (!Int32.TryParse(service.Attributes["memoryThreshold"]?.Value ?? "10240", out var memoryThreshold) || memoryThreshold < 0)
								memoryThreshold = 0;

							if (cpuThreshold > 0 || memoryThreshold > 0)
							{
								serviceInfo.WatchThreshold = true;
								serviceInfo.CpuThreshold = cpuThreshold;
								serviceInfo.MemoryThreshold = memoryThreshold;
							}

							this.BusinessServices[name] = serviceInfo;
						}
					});
			}

			// prepare scheduling tasks
			if (ConfigurationManager.GetSection(UtilityService.GetAppSetting("Section:TaskScheduler", "net.vieapps.task.scheduler")) is AppConfigurationSectionHandler taskSchedulerConfiguration && taskSchedulerConfiguration.Section.SelectNodes("task") is XmlNodeList taskSchedulers)
				taskSchedulers.ToList().ForEach(taskScheduler =>
				{
					var executable = taskScheduler.Attributes["executable"]?.Value.Trim();
					if (!string.IsNullOrWhiteSpace(executable) && File.Exists(executable.Replace("\"", "")))
					{
						var arguments = (taskScheduler.Attributes["arguments"]?.Value ?? "").Trim();
						var id = (executable + " " + arguments).ToLower().GenerateUUID();
						this.Tasks[id] = new ProcessInfo(id, executable, arguments, null, null, null, new Dictionary<string, object>
						{
							{ "Time", Int32.TryParse(taskScheduler.Attributes["time"]?.Value, out var time) ? time.ToString() : taskScheduler.Attributes["time"]?.Value ?? "3" }
						});
					}
				});

			// start
			Global.OnProcess?.Invoke("The API Gateway Controller is starting");
			Global.OnProcess?.Invoke($"Version: {Assembly.GetCallingAssembly().GetVersion()}");
#if DEBUG
			Global.OnProcess?.Invoke($"Working mode: {(this.IsUserInteractive ? "Interactive app" : "Background service")} (DEBUG)");
#else
			Global.OnProcess?.Invoke($"Working mode: {(this.IsUserInteractive ? "Interactive app" : "Background service")} (RELEASE)");
#endif
			Global.OnProcess?.Invoke($"Starting arguments: {(args != null && args.Length > 0 ? args.Join(" ") : "None")}");
			Global.OnProcess?.Invoke($"Environment:\r\n\t{Extensions.GetRuntimeEnvironment()}");
			Global.OnProcess?.Invoke($"API Gateway Router: {new Uri(Router.GetRouterStrInfo()).GetResolvedURI()}");
			Global.OnProcess?.Invoke($"Working directory: {this.WorkingDirectory}");
			Global.OnProcess?.Invoke($"Temporary directory: {UtilityService.GetAppSetting("Path:Temp", "None")}");
			Global.OnProcess?.Invoke($"Static files directory: {UtilityService.GetAppSetting("Path:Statics", "None")}");
			Global.OnProcess?.Invoke($"Status files directory: {UtilityService.GetAppSetting("Path:Status", "None")}");
			Global.OnProcess?.Invoke($"Number of business services: {(!this.AllowRegisterBusinessServices ? "None" : $"{this.BusinessServices.Count}")}");
			Global.OnProcess?.Invoke($"Number of scheduling tasks: {(!this.AllowRegisterHelperTimers ? "None" : $"{this.Tasks.Count}")}");

			// prepare database settings
			this.PrepareDatabaseSettings();

			// generate new encryption keys
			if (args?.FirstOrDefault(arg => arg.IsStartsWith("/generate-keys")) != null)
			{
				var directoryPath = Global.GetPath("Path:Temp", "temp", false);
				if (Directory.Exists(directoryPath))
				{
					var keys = new List<string>();
					for (var counter = 0; counter < 10; counter++)
					{
						using (var rsa = System.Security.Cryptography.RSA.Create())
						{
							rsa.KeySize = 2048;
							keys.Add("RSA: " + rsa.ExportJsonParameters(true).Encrypt());
						}
						keys.Add("ECC: " + CryptoService.GenerateRandomKey().Encrypt().ToBase64());
						keys.Add("Keys (hex):");
						keys.Add("- 512 bits: " + CryptoService.GenerateRandomKey(512).ToHex());
						keys.Add("- 384 bits: " + CryptoService.GenerateRandomKey(384).ToHex());
						keys.Add("- 256 bits: " + CryptoService.GenerateRandomKey(256).ToHex());
						keys.Add("- 128 bits: " + CryptoService.GenerateRandomKey(128).ToHex());
						keys.Add("-----------------------------------------------------------------------");
					}
					var filePath = Path.Combine(directoryPath, "@keys.txt");
					Global.OnProcess?.Invoke($"New encryption keys were generated => {filePath}");
					keys.SaveTo(filePath, false);
				}
			}

			// connect to API Gateway Router
			var attemptingCounter = 0;

			void connectRouter()
				=> connectRouterAsync().Execute(true);

			async Task connectRouterAsync()
			{
				attemptingCounter++;
				Global.OnProcess?.Invoke($"Attempting to connect to API Gateway Router [{new Uri(Router.GetRouterStrInfo()).GetResolvedURI()}] #{attemptingCounter}");
				try
				{
					await Router.ConnectAsync
					(
						async (sender, arguments) =>
						{
							Global.OnProcess?.Invoke($"The API Gateway incoming channel was established - Session ID: {arguments.SessionId}");
							await Router.IncomingChannel.UpdateAsync(Router.IncomingChannelSessionID, "APIGateway", $"Incoming: services.controllers @ {this.Info.ID}").ConfigureAwait(false);
							if (this.State == ServiceState.Initializing)
								this.State = ServiceState.Ready;

							this.InterCommunicator?.Dispose();
							this.InterCommunicator = Router.IncomingChannel.Subscribe<CommunicateMessage>
							(
								"messages.services.apigateway",
								message => this.Info.ID.IsEquals(message.ExcludedNodeID) ? Task.CompletedTask : this.ProcessInterCommunicateMessageAsync(message),
								exception => Global.OnError?.Invoke($"Error occurred while processing an inter-communicate message of API Gateway => {exception.Message}\r\nStack: {exception.StackTrace}", this.State == ServiceState.Connected ? exception : null)
							);
							Global.OnProcess?.Invoke($"The communicator of API Gateway was{(this.State == ServiceState.Disconnected ? " re-" : " ")}subscribed successful");

							this.UpdateCommunicator?.Dispose();
							this.UpdateCommunicator = Router.IncomingChannel.Subscribe<UpdateMessage>
							(
								"messages.update",
								message =>
								{
									if (message.Type.IsEquals("Ping"))
										this.ClientPingTime = DateTime.Now;
									else if (message.Type.IsEquals("Scheduler"))
										this.ClientSchedulingTime = DateTime.Now;
								},
								exception => Global.OnError?.Invoke($"Error occurred while fetching an updating message => {exception.Message}", this.State == ServiceState.Connected ? exception : null)
							);
							Global.OnProcess?.Invoke($"The updater of service messages was{(this.State == ServiceState.Disconnected ? " re-" : " ")}subscribed successful");

							try
							{
								await this.RegisterHelperServicesAsync().ConfigureAwait(false);
							}
							catch
							{
								try
								{
									await Task.Delay(UtilityService.GetRandomNumber(456, 789), this.CancellationToken).ConfigureAwait(false);
									await this.RegisterHelperServicesAsync().ConfigureAwait(false);
								}
								catch (Exception ex)
								{
									Global.OnError?.Invoke($"Error occurred while{(this.State == ServiceState.Disconnected ? " re-" : " ")}registering the helper services => {ex.Message}", ex);
								}
							}

							if (this.State == ServiceState.Ready)
							{
								// helper services
								if (this.AllowRegisterHelperTimers)
									try
									{
										this.RegisterTimers();
										Global.OnProcess?.Invoke($"The background workers & schedulers are registered - Number of scheduling timers: {this.NumberOfTimers:#,##0} - Number of scheduling tasks: {this.NumberOfTasks:#,##0}");
										if (ConfigurationManager.GetSection(UtilityService.GetAppSetting("Section:TaskScheduler", "net.vieapps.task.scheduler")) is AppConfigurationSectionHandler config && "true".IsEquals(config.Section.Attributes["runOnFirstLoad"]?.Value))
											this.RunTaskSchedulerAsync(true, 1234).Execute();
									}
									catch (Exception ex)
									{
										Global.OnError?.Invoke($"Error occurred while registering background workers & schedulers => {ex.Message}", ex);
									}

								// business services
								if (this.AllowRegisterBusinessServices)
								{
									this.BusinessServices.ForEach(kvp => this.StartBusinessService(kvp.Key), true);
									this.StartTimer(this.WatchBusinessServices, 5);
								}
							}

							try
							{
								onIncomingConnectionEstablished?.Invoke(sender, arguments);
							}
							catch (Exception ex)
							{
								Global.OnError?.Invoke($"Error occurred while invoking \"{nameof(onIncomingConnectionEstablished)}\" => {ex.Message}", ex);
							}

							if (this.State == ServiceState.Ready)
								try
								{
									next?.Invoke(this);
								}
								catch (Exception ex)
								{
									Global.OnError?.Invoke($"Error occurred while invoking the next action => {ex.Message}", ex);
								}

							stopwatch.Stop();
							Global.OnProcess?.Invoke($"The API Gateway Controller was{(this.State == ServiceState.Disconnected ? " re-" : " ")}started - PID: {Process.GetCurrentProcess().Id} - Execution times: {stopwatch.GetElapsedTimes()}");
							this.State = ServiceState.Connected;

							while (Router.IncomingChannel == null || Router.OutgoingChannel == null)
								await Task.Delay(UtilityService.GetRandomNumber(123, 456), this.CancellationToken).ConfigureAwait(false);

							if (this.AllowRegisterBusinessServices || this.AllowRegisterHelperServices || this.AllowRegisterHelperTimers)
								await this.SendInterCommunicateMessageAsync("Controller#Info", this.Info.ToJson(), this.CancellationToken).ConfigureAwait(false);

							await Task.Delay(UtilityService.GetRandomNumber(4567, 5678), this.CancellationToken).ConfigureAwait(false);
							await Task.WhenAll
							(
								this.SendInterCommunicateMessageAsync("Controller#RequestInfo", null, this.CancellationToken),
								this.SendInterCommunicateMessageAsync("Service#RequestInfo", null, this.CancellationToken)
							).ConfigureAwait(false);
						},
						(sender, arguments) =>
						{
							if (this.State == ServiceState.Connected)
							{
								stopwatch.Restart();
								this.State = ServiceState.Disconnected;
							}
							var closeMode = Router.ChannelsAreClosedBySystem || (arguments.CloseType.Equals(SessionCloseType.Goodbye) && "wamp.close.normal".IsEquals(arguments.Reason)) ? "closed" : "broken";
							Global.OnProcess?.Invoke($"The API Gateway incoming channel was {closeMode} - {arguments.CloseType} ({(string.IsNullOrWhiteSpace(arguments.Reason) ? "Unknown" : arguments.Reason)})");
						},
						(sender, arguments) => Global.OnError?.Invoke($"Got an unexpected error of the API Gateway incoming channel => {arguments.Exception?.Message}", arguments.Exception),
						async (sender, arguments) =>
						{
							Global.OnProcess?.Invoke($"The API Gateway outgoing channel was established - Session ID: {arguments.SessionId}");
							await Router.OutgoingChannel.UpdateAsync(Router.OutgoingChannelSessionID, "APIGateway", $"Outgoing: services.controllers @ {this.Info.ID}").ConfigureAwait(false);

							try
							{
								while (Router.IncomingChannel == null)
									await Task.Delay(UtilityService.GetRandomNumber(123, 456), this.CancellationToken).ConfigureAwait(false);
								onOutgoingConnectionEstablished?.Invoke(sender, arguments);
							}
							catch (Exception ex)
							{
								Global.OnError?.Invoke($"Error occurred while invoking \"{nameof(onOutgoingConnectionEstablished)}\" => {ex.Message}", ex);
							}
						},
						(sender, arguments) =>
						{
							var closeMode = Router.ChannelsAreClosedBySystem || (arguments.CloseType.Equals(SessionCloseType.Goodbye) && "wamp.close.normal".IsEquals(arguments.Reason)) ? "closed" : "broken";
							Global.OnProcess?.Invoke($"The API Gateway outgoing channel was {closeMode} - {arguments.CloseType} ({(string.IsNullOrWhiteSpace(arguments.Reason) ? "Unknown" : arguments.Reason)})");
						},
						(sender, arguments) => Global.OnError?.Invoke($"Got an unexpected error of the API Gateway outgoing channel => {arguments.Exception?.Message}", arguments.Exception),
						this.CancellationToken
					).ConfigureAwait(false);
				}
				catch (Exception ex)
				{
					Global.OnError?.Invoke($"Error occurred while connecting to API Gateway Router => {ex.Message}", ex);
					if (attemptingCounter < 13)
					{
						await Task.Delay(UtilityService.GetRandomNumber(456, 789), this.CancellationToken).ConfigureAwait(false);
						UtilityService.ExecuteTask(connectRouter).Execute();
					}
					else
						Global.OnError?.Invoke($"Don't attempt to connect to API Gateway Router after {attemptingCounter} tried times => need to check API Gateway Router", null);
				}
			}

			if (this.AllowRouter)
				connectRouter();

			// warm-up/refresh HTTP services
			if (this.AllowRegisterHelperServices)
			{
				var urls = this.HttpServices.Select(name => UtilityService.GetAppSetting($"HttpUri:{name}")).Where(url => !string.IsNullOrWhiteSpace(url) && (url.IsStartsWith("https://") || url.IsStartsWith("http://"))).Select(url => url + UtilityService.GetAppSetting("LoadBalancer:RefreshURL", "/favicon.ico?t={iso-time-miliseconds}&n={node-id}")).ToList();
				if (!Int32.TryParse(UtilityService.GetAppSetting("LoadBalancer:Nodes", "0"), out var nodes) || nodes < 1)
					nodes = 1;

				if (urls.Count > 0)
				{
					Task warmUpAsync()
						=> urls.ForEachAsync(async url =>
						{
							for (var index = 0; index < nodes; index++)
								try
								{
									using var request = await new Uri(this.PrepareTimestamps(url)).SendHttpRequestAsync().ConfigureAwait(false);
									await Task.Delay(UtilityService.GetRandomNumber(123, 456)).ConfigureAwait(false);
								}
								catch { }
						});
					warmUpAsync().Execute();
					this.StartTimer(warmUpAsync, this.Interval * this.Interval);
				}
			}
		}

		/// <summary>
		/// Stops the API Gateway Controller
		/// </summary>
		/// <returns></returns>
		public async Task StopAsync()
		{
			// stop all external processes (services & tasks)
			if (this.AllowRegisterBusinessServices || this.Tasks.Count > 0)
				try
				{
					await Task.WhenAll
					(
						this.BusinessServices.Keys.ForEachAsync(name => UtilityService.ExecuteTask(() => this.StopBusinessService(name, false, false))),
						this.Tasks.Values.ForEachAsync(serviceInfo => UtilityService.ExecuteTask(() => ExternalProcess.Stop(serviceInfo.Instance, null)))
					).ConfigureAwait(false);
				}
				catch (Exception ex)
				{
					Global.OnError?.Invoke($"Error occurred while disposing external processes (services & tasks) => {ex.Message}", ex);
				}

			// dispose all timers
			try
			{
				this.Timers.ForEach(timer => timer?.Dispose(), true);
			}
			catch (Exception ex)
			{
				Global.OnError?.Invoke($"Error occurred while disposing the controllers' timers => {ex.Message}", ex);
			}

			// send info to other managers
			if (this.AllowRegisterBusinessServices || this.AllowRegisterHelperServices || this.AllowRegisterHelperTimers)
				try
				{
					this.Info.Available = false;
					await this.SendInterCommunicateMessageAsync("Controller#Disconnect", this.Info.ToJson(), this.CancellationToken).ConfigureAwait(false);
				}
				catch (Exception ex)
				{
					Global.OnError?.Invoke($"Cannot send the updating information => {ex.Message}", ex);
				}

			// dipose all helper services
			if (this.ManagingService != null)
				try
				{
					await this.ManagingService.DisposeAsync().ConfigureAwait(false);
				}
				catch (Exception ex)
				{
					Global.OnError?.Invoke($"Cannot dispose the managing service => {ex.Message}", ex);
				}
				finally
				{
					this.ManagingService = null;
				}

			if (this.AllowRegisterHelperServices)
			{
				if (this.MessagingService != null)
					try
					{
						await this.MessagingService.DisposeAsync().ConfigureAwait(false);
					}
					catch (Exception ex)
					{
						Global.OnError?.Invoke($"Cannot dispose the messaging service => {ex.Message}", ex);
					}
					finally
					{
						this.MessagingService = null;
					}
			}

			// do clean-up tasks
			if (this.AllowRegisterHelperServices)
			{
				try
				{
					this.MailSender?.Dispose();
					await MailSender.SaveMessagesAsync().ConfigureAwait(false);
				}
				catch { }
				try
				{
					this.WebHookSender?.Dispose();
					await WebHookSender.SaveMessagesAsync().ConfigureAwait(false);
				}
				catch { }
			}

			// disconnect from API Gateway Router
			try
			{
				this.InterCommunicator?.Dispose();
				this.UpdateCommunicator?.Dispose();
				this.CancellationTokenSource.Cancel();

				if (this.AllowRouter)
					await Router.DisconnectAsync().ConfigureAwait(false);

				this.State = ServiceState.Disconnected;
				Global.OnProcess?.Invoke($"The API Gateway Controller was disconnected");
			}
			catch (Exception ex)
			{
				Global.OnError?.Invoke($"Error occurred while disconnecting the controller => {ex.Message}", ex);
			}

			// final
			Global.OnProcess?.Invoke($"The API Gateway Controller was stopped");
		}

		/// <summary>
		/// Stops the API Gateway Controller
		/// </summary>
		public void Stop()
			=> this.StopAsync().Execute(true);

		void PrepareDatabaseSettings()
		{
			Global.OnProcess?.Invoke($"Prepare database settings with additional configuration of [{(this.ServiceHosting.IndexOf(Path.DirectorySeparatorChar) < 0 ? this.WorkingDirectory : "")}{this.ServiceHosting}]");

			var connectionStrings = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
			var dbProviderFactories = new Dictionary<string, XmlNode>(StringComparer.OrdinalIgnoreCase);
			var dataSources = new Dictionary<string, XmlNode>(StringComparer.OrdinalIgnoreCase);

			var dbprovidersSection = UtilityService.GetAppSetting("Section:DbProviders", "net.vieapps.dbproviders");
			var repositoriesSection = UtilityService.GetAppSetting("Section:Repositories", "net.vieapps.repositories");

			// settings of controllers
			if (ConfigurationManager.ConnectionStrings != null && ConfigurationManager.ConnectionStrings.Count > 0)
				for (var index = 0; index < ConfigurationManager.ConnectionStrings.Count; index++)
				{
					var connectionString = ConfigurationManager.ConnectionStrings[index];
					if (!connectionStrings.ContainsKey(connectionString.Name))
						connectionStrings[connectionString.Name] = connectionString.ConnectionString;
				}

			if (ConfigurationManager.GetSection(dbprovidersSection) is not AppConfigurationSectionHandler dbProvidersConfiguration)
				dbProvidersConfiguration = ConfigurationManager.GetSection("dbProviderFactories") as AppConfigurationSectionHandler;
			dbProvidersConfiguration?.Section.SelectNodes("./add").ToList().ForEach(dbProviderNode =>
			{
				var invariant = dbProviderNode.Attributes["invariant"]?.Value ?? dbProviderNode.Attributes["name"]?.Value;
				if (!string.IsNullOrWhiteSpace(invariant) && !dbProviderFactories.ContainsKey(invariant))
					dbProviderFactories[invariant] = dbProviderNode;
			});

			if (ConfigurationManager.GetSection(repositoriesSection) is AppConfigurationSectionHandler repositoriesConfiguration)
			{
				repositoriesConfiguration.Section.SelectNodes("./dataSources/dataSource").ToList().ForEach(dataSourceNode =>
				{
					var dataSourceName = dataSourceNode.Attributes["name"]?.Value;
					if (!string.IsNullOrWhiteSpace(dataSourceName) && !dataSources.ContainsKey(dataSourceName))
					{
						var connectionStringName = dataSourceNode.Attributes["connectionStringName"]?.Value;
						if (!string.IsNullOrWhiteSpace(connectionStringName) && connectionStrings.TryGetValue(connectionStringName, out var connectionString))
						{
							var attribute = dataSourceNode.OwnerDocument.CreateAttribute("connectionString");
							attribute.Value = connectionString;
							dataSourceNode.Attributes.Append(attribute);
							dataSources[dataSourceName] = dataSourceNode;
						}
					}
				});

				var name = repositoriesConfiguration.Section.Attributes["versionDataSource"]?.Value;
				if (!string.IsNullOrWhiteSpace(name) && dataSources.ContainsKey(name) && this.VersionDataSources.IndexOf(name) < 0)
					this.VersionDataSources.Add(name);

				name = repositoriesConfiguration.Section.Attributes["trashDataSource"]?.Value;
				if (!string.IsNullOrWhiteSpace(name) && dataSources.ContainsKey(name) && this.TrashDataSources.IndexOf(name) < 0)
					this.TrashDataSources.Add(name);

				if (repositoriesConfiguration.Section.SelectNodes("./repository") is XmlNodeList repositoryNodes)
					repositoryNodes.ToList().ForEach(repository =>
					{
						name = repository.Attributes["versionDataSource"]?.Value;
						if (!string.IsNullOrWhiteSpace(name) && dataSources.ContainsKey(name) && this.TrashDataSources.IndexOf(name) < 0)
							this.TrashDataSources.Add(name);

						name = repository.Attributes["trashDataSource"]?.Value;
						if (!string.IsNullOrWhiteSpace(name) && dataSources.ContainsKey(name) && this.TrashDataSources.IndexOf(name) < 0)
							this.TrashDataSources.Add(name);
					});
			}

			// settings of services
			new[]
			{
				$"{(this.ServiceHosting.IndexOf(Path.DirectorySeparatorChar) < 0 ? this.WorkingDirectory : "")}{this.ServiceHosting}.exe.config",
				$"{(this.ServiceHosting.IndexOf(Path.DirectorySeparatorChar) < 0 ? this.WorkingDirectory : "")}{this.ServiceHosting}.dll.config"
			}.Where(filename => File.Exists(filename)).ForEach(filename =>
			{
				var xml = new FileInfo(filename).ReadAsXml();

				if (xml.DocumentElement.SelectNodes("/configuration/connectionStrings/add") is XmlNodeList connectionStringNodes)
					connectionStringNodes.ToList().ForEach(connectionStringNode =>
					{
						var name = connectionStringNode.Attributes["name"]?.Value;
						var connectionString = connectionStringNode.Attributes["connectionString"]?.Value;
						if (!string.IsNullOrWhiteSpace(name) && !string.IsNullOrWhiteSpace(connectionString) && !connectionStrings.ContainsKey(name))
							connectionStrings[name] = connectionString;
					});

				if (!(xml.DocumentElement.SelectNodes($"/configuration/{dbprovidersSection}/add") is XmlNodeList dbProviderNodes))
					dbProviderNodes = xml.DocumentElement.SelectNodes("/configuration/dbProviderFactories/add");
				dbProviderNodes?.ToList().ForEach(dbProviderNode =>
				{
					var invariant = dbProviderNode.Attributes["invariant"]?.Value ?? dbProviderNode.Attributes["name"]?.Value;
					if (!string.IsNullOrWhiteSpace(invariant) && !dbProviderFactories.ContainsKey(invariant))
						dbProviderFactories[invariant] = dbProviderNode;
				});

				if (xml.DocumentElement.SelectSingleNode($"/configuration/{repositoriesSection}") is XmlNode repositoriesConfig)
				{
					if (repositoriesConfig.SelectNodes("./dataSources/dataSource") is XmlNodeList dataSourceNodes)
						dataSourceNodes.ToList().ForEach(dataSourceNode =>
						{
							var dataSourceName = dataSourceNode.Attributes["name"]?.Value;
							if (!string.IsNullOrWhiteSpace(dataSourceName) && !dataSources.ContainsKey(dataSourceName))
							{
								var connectionStringName = dataSourceNode.Attributes["connectionStringName"]?.Value;
								if (!string.IsNullOrWhiteSpace(connectionStringName) && connectionStrings.TryGetValue(connectionStringName, out var connectionString))
								{
									var attribute = xml.CreateAttribute("connectionString");
									attribute.Value = connectionString;
									dataSourceNode.Attributes.Append(attribute);
									dataSources[dataSourceName] = dataSourceNode;
								}
							}
						});

					var name = repositoriesConfig.Attributes["versionDataSource"]?.Value;
					if (!string.IsNullOrWhiteSpace(name) && dataSources.ContainsKey(name) && this.VersionDataSources.IndexOf(name) < 0)
						this.VersionDataSources.Add(name);

					name = repositoriesConfig.Attributes["trashDataSource"]?.Value;
					if (!string.IsNullOrWhiteSpace(name) && dataSources.ContainsKey(name) && this.TrashDataSources.IndexOf(name) < 0)
						this.TrashDataSources.Add(name);

					if (repositoriesConfig.SelectNodes("./repository") is XmlNodeList repositoryNodes)
						repositoryNodes.ToList().ForEach(repository =>
						{
							name = repository.Attributes["versionDataSource"]?.Value;
							if (!string.IsNullOrWhiteSpace(name) && dataSources.ContainsKey(name) && this.TrashDataSources.IndexOf(name) < 0)
								this.TrashDataSources.Add(name);

							name = repository.Attributes["trashDataSource"]?.Value;
							if (!string.IsNullOrWhiteSpace(name) && dataSources.ContainsKey(name) && this.TrashDataSources.IndexOf(name) < 0)
								this.TrashDataSources.Add(name);
						});
				}
			});

			Global.OnProcess?.Invoke($"Construct {dbProviderFactories.Count:#,##0} SQL Provider(s)");
			RepositoryStarter.ConstructDbProviderFactories(dbProviderFactories.Values.ToList(), (msg, ex) =>
			{
				if (ex != null)
					Global.OnError?.Invoke(msg, ex);
				else
					Global.OnProcess?.Invoke(msg);
			});

			Global.OnProcess?.Invoke($"Construct {dataSources.Count:#,##0} data source(s) with {connectionStrings.Count:#,##0} connection string(s): {connectionStrings.ToString(", ", kvp => kvp.Key)}");
			RepositoryStarter.ConstructDataSources(dataSources.Values.ToList(), (msg, ex) =>
			{
				if (ex != null)
					Global.OnError?.Invoke(msg, ex);
				else
					Global.OnProcess?.Invoke(msg);
			});

			Global.OnProcess?.Invoke($"{this.VersionDataSources.Count:#,##0} data source(s) of version content: {this.VersionDataSources.Join(", ")}");
			Global.OnProcess?.Invoke($"{this.TrashDataSources.Count:#,##0} data source(s) of trash content: {this.TrashDataSources.Join(", ")}");
		}
		#endregion

		#region Start/Stop business service
		/// <summary>
		/// Gets the process information of a business service
		/// </summary>
		/// <param name="name">The name of a service</param>
		/// <returns></returns>
		public ProcessInfo GetServiceProcessInfo(string name)
			=> !string.IsNullOrWhiteSpace(name) && this.BusinessServices.TryGetValue(name.ToArray('.').Last().ToLower(), out var processInfo) ? processInfo : null;

		/// <summary>
		/// Gets the collection of available businness services
		/// </summary>
		public Dictionary<string, ProcessInfo> AvailableBusinessServices
			=> this.BusinessServices.Where(kvp => this.IsBusinessServiceAvailable(kvp.Key)).ToDictionary();

		/// <summary>
		/// Gets the collection of available businness services
		/// </summary>
		/// <returns></returns>
		public Dictionary<string, string> GetAvailableBusinessServices()
			=> this.AvailableBusinessServices.ToDictionary(kvp => $"services.{kvp.Key}", kvp => kvp.Value.Arguments);

		/// <summary>
		/// Gets the state that determines a business service is available or not
		/// </summary>
		/// <param name="name">The name of a service</param>
		/// <returns></returns>
		public bool IsBusinessServiceAvailable(string name)
		{
			var processInfo = this.GetServiceProcessInfo(name);
			return processInfo != null && processInfo.Get<string>("NotAvailable") == null;
		}

		/// <summary>
		/// Gets the state that determines a business service is running or not
		/// </summary>
		/// <param name="name">The name of a service</param>
		/// <returns></returns>
		public bool IsBusinessServiceRunning(string name)
		{
			var processInfo = this.GetServiceProcessInfo(name);
			return processInfo != null && processInfo.Instance != null && "Running".IsEquals(processInfo.Get<string>("State"));
		}

		/// <summary>
		/// Gets the arguments for starting a business service with environment information
		/// </summary>
		/// <returns></returns>
		public string GetServiceArguments()
		{
			var (user, host, platform, os) = Extensions.GetRuntimeArguments();
			return $"/user:{user.UrlEncode()} /host:{host.UrlEncode()} /platform:{platform.UrlEncode()} /os:{os.UrlEncode()}";
		}

		/// <summary>
		/// Starts a business service
		/// </summary>
		/// <param name="name">The name of a service</param>
		/// <param name="arguments">The starting arguments</param>
		public void StartBusinessService(string name, string arguments = null)
		{
			if (!this.IsBusinessServiceAvailable(name))
			{
				var ex = new ServiceNotFoundException($"The service [{name ?? "unknown"}] is not found");
				Global.OnError?.Invoke($"[{name ?? "unknown"}] => {ex.Message}", ex);
				return;
			}

			name = name.ToArray('.').Last().ToLower();
			if (this.IsBusinessServiceRunning(name))
				return;

			var isWindows = OperatingSystem.IsWindows();
			var re = "Running".IsEquals(this.BusinessServices[name].Get<string>("State")) ? "re-" : "";
			Global.OnProcess?.Invoke($"[{name}] => The service is {re}starting");

			try
			{
				var serviceHosting = string.IsNullOrWhiteSpace(this.BusinessServices[name].Executable) ? this.ServiceHosting : this.BusinessServices[name].Executable;
				if (!File.Exists(serviceHosting + (isWindows ? ".exe" : "")))
					throw new FileNotFoundException($"The service hosting is not found [{serviceHosting + (isWindows ? ".exe" : "")}]");

				this.BusinessServices[name].Instance = ExternalProcess.Start
				(
					$"{(string.IsNullOrWhiteSpace(this.BusinessServices[name].RunAs) ? "" : $"{this.BusinessServices[name].RunAs} ")}{serviceHosting}",
					$"/svc:{this.BusinessServices[name].Arguments} {arguments ?? ""} /agc:r {this.GetServiceArguments().Replace("/", "/call-")} /controller-id:{this.Info.ID}".Trim(),
					null,
					(sender, args) =>
					{
						this.BusinessServices[name].Instance = null;
						Global.OnServiceStopped?.Invoke(name, $"The service was stopped{("Error".IsEquals(this.BusinessServices[name].Get<string>("State")) ? $" ({this.BusinessServices[name].Get<string>("Error")})" : "")}");
					},
					(sender, args) =>
					{
						if (!string.IsNullOrWhiteSpace(args.Data))
						{
							Global.OnGotServiceMessage?.Invoke(name, args.Data);
							if (args.Data.IsStartsWith("Error: The service component") || args.Data.IsContains("Could not load file or assembly"))
								this.BusinessServices[name].Set(new Dictionary<string, string>
								{
									{ "State", "Error" },
									{ "Error", args.Data },
									{ "NotAvailable", "" }
								});
						}
					},
					null,
					// capture the output (redirect the standard input/output/error) on Linux/macOS only:
					// - Linux/macOS: stop the instance by sending 'exit' via standard input, got messages via standard output
					// - Windows: must NOT redirect (and must create no window), otherwise the process info (TotalProcessorTime, WorkingSet64) is always 0
					//   => CPU/RAM thresholds never work (no error, no log); stop the instance by the '/agc:s' signal (named EventWaitHandle) instead
					!isWindows
				);

				var svcInfo = this.BusinessServices[name];
				svcInfo.Watch(true).Set("State", "Running");
				Global.OnServiceStarted?.Invoke(name, $"The service was {re}started - Process ID: {svcInfo.Instance.ID}" + (svcInfo.RecycleAt != null ? $" [Be recycled at: {svcInfo.RecycleAt:HH:mm:ss}]" : ""));
			}
			catch (Exception ex)
			{
				Global.OnError?.Invoke($"[{name}] => Cannot {re}start the service: {ex.Message}", ex is FileNotFoundException ? null : ex);
				this.BusinessServices[name].Set(new Dictionary<string, string>
				{
					{ "State", "Error" },
					{ "Error", ex.Message },
					{ "Stack", ex.StackTrace }
				});
			}
		}

		/// <summary>
		/// Stops a business service
		/// </summary>
		/// <param name="name">The name of a service</param>
		/// <param name="available">The available state</param>
		/// <param name="sendServiceInfo">true to send service information to API Gateway</param>
		public void StopBusinessService(string name, bool available, bool sendServiceInfo = true)
		{
			name = !string.IsNullOrWhiteSpace(name) ? name.ToArray('.').Last().ToLower() : "unknown";
			if (!this.IsBusinessServiceAvailable(name))
			{
				var ex = new ServiceNotFoundException($"The service [{name}] is not found");
				Global.OnError?.Invoke($"[{name}] => {ex.Message}", ex);
				return;
			}

			var processInfo = this.GetServiceProcessInfo(name);
			if (processInfo == null || processInfo.Instance == null)
				return;

			Global.OnProcess?.Invoke($"[{name}] => The service is stopping");

			// keep the arguments before stopping ('Exited' event handler sets the instance to null)
			var arguments = processInfo.Instance.Arguments;
			processInfo.Stop
			(
				this.StoppingTimeout,
				false,
				_ =>
				{
					if (sendServiceInfo)
						this.SendServiceInfo(name, arguments, available, false);
				},
				ex =>
				{
					Global.OnError?.Invoke($"Error occurred while stopping the service [{name}] => {ex.Message}", ex);
					processInfo.Set(new Dictionary<string, string>
					{
						{ "State", "Error" },
						{ "Error", ex.Message },
						{ "Stack", ex.StackTrace }
					});
					if (sendServiceInfo)
						this.SendServiceInfo(name, arguments, false, false);
				}
			);
		}

		/// <summary>
		/// Stops a business service
		/// </summary>
		/// <param name="name">The name of a service</param>
		public void StopBusinessService(string name)
			=> this.StopBusinessService(name, true);

		void WatchBusinessServices()
		{
			var isWatching = (DateTime.Now - this.LastWatch).TotalMinutes >= this.WatchingInterval;
			var watchingLogs = new ConcurrentQueue<string>();
			var svcArgs = this.GetServiceArguments().Replace("/", "/call-");
			this.BusinessServices.ForEach(kvp =>
			{
				var svcInfo = kvp.Value;

				// skip the missed recycle window (the service was not running, the timer was delayed, ...) => move to the next recycle time
				if (svcInfo.RecycleAt != null && DateTime.Now > svcInfo.RecycleAt.Value.AddSeconds(9))
				{
					var missedTime = svcInfo.RecycleAt.Value;
					svcInfo.RecycleAt = svcInfo.GetNextRecycleTime(missedTime);
					Global.OnProcess?.Invoke($"The service '{kvp.Key}' missed the recycle window ({missedTime:HH:mm:ss}) => next recycle at {svcInfo.RecycleAt.Value:yyyy/MM/dd HH:mm:ss}");
				}

				if (svcInfo.Instance != null)
				{
					var pid = svcInfo.Instance.ID;
					var isRecycled = svcInfo.RecycleAt != null && DateTime.Now >= svcInfo.RecycleAt.Value && DateTime.Now <= svcInfo.RecycleAt.Value.AddSeconds(9);
					if (isRecycled)
					{
						// move to the next recycle time first (anchored to the current recycle time, no drift; the next ticks in the window will not recycle again)
						svcInfo.RecycleAt = svcInfo.GetNextRecycleTime(svcInfo.RecycleAt.Value);
						Global.OnProcess?.Invoke($"Try to recycle the service '{kvp.Key}' [PID: {pid}]");

						// stop the service (send the stop signal, kill when timeout), keep the 'Running' state to let the watcher re-start the service (restart: true)
						svcInfo.Stop
						(
							this.StoppingTimeout,
							true,
							_ => Global.OnProcess?.Invoke($"The service [{kvp.Key} - PID: {pid}] was terminated when recycled - next recycle at {svcInfo.RecycleAt.Value:yyyy/MM/dd HH:mm:ss}"),
							ex => Global.OnError?.Invoke($"Error occurred while recycling the service [{kvp.Key} - PID: {pid}] => {ex.Message}", ex)
						);
					}
					else
					{
						svcInfo.Watch();
						if (isWatching)
						{
							var terminatedByHighCpu = !isRecycled && svcInfo.CpuThreshold > 0 && svcInfo.CpuUsage >= svcInfo.CpuThreshold;
							var terminatedByHighMemory = !isRecycled && svcInfo.MemoryThreshold > 0 && svcInfo.MemoryUsage >= svcInfo.MemoryThreshold;
							if (terminatedByHighCpu || terminatedByHighMemory)
							{
								svcInfo.Stop
								(
									this.StoppingTimeout,
									true,
									_ => Global.OnProcess?.Invoke($"The service [{kvp.Key} - PID: {pid}] was terminated when reach threshold ({(terminatedByHighCpu ? $"CPU: {svcInfo.CpuUsage:##0.00}%" : "")}{(terminatedByHighMemory ? $"Memory: {svcInfo.MemoryUsage:###,###,###0}MB" : "")})"),
									ex => Global.OnError?.Invoke($"Error occurred while terminating the service [{kvp.Key} - PID: {pid}] when reach threshold => {ex.Message}", ex)
								);
								watchingLogs.Enqueue($"- {kvp.Key} [PID: {pid}] was terminated when reach threshold ({(terminatedByHighCpu ? $"CPU: {svcInfo.CpuUsage:##0.00}%" : "")}{(terminatedByHighMemory ? $"Memory: {svcInfo.MemoryUsage:###,###,###0}MB" : "")})");
							}
							else
							{
								var upTime = (DateTime.Now - svcInfo.Instance.StartTime.Value).GetElapsedTimes();
								watchingLogs.Enqueue($"- {kvp.Key} [PID: {pid}] - CPU: {svcInfo.CpuUsage:##0.00}% - RAM: {svcInfo.MemoryUsage:###,###,###0}MB - Uptime: {upTime}" + (svcInfo.RecycleAt != null ? $" [Be recycled at: {svcInfo.RecycleAt:HH:mm:ss}]" : "")	+ (svcInfo.WatchThreshold && svcInfo.MemoryUsage <= 0 ? " [WARNING: cannot read the process info (RAM is 0) => the CPU/RAM thresholds are not working, check the redirection of the standard input/output (must not redirect on Windows)]" : ""));
							}
						}
					}
				}
				else if ("Running".IsEquals(svcInfo.Get<string>("State")))
					this.StartBusinessService(kvp.Key, svcArgs);
			}, true, null, this.CancellationToken);
			if (isWatching)
			{
				this.LastWatch = DateTime.Now;
				var logs = $"Service watcher [{this.BusinessServices.Count}]";
				while (watchingLogs.TryDequeue(out var log))
					logs += "\r\n" + log;
				Global.OnProcess?.Invoke(logs);
			}
		}
		#endregion

		#region Register helper services
		async Task RegisterHelperServicesAsync()
		{
			try
			{
				if (this.ManagingService != null)
					await this.ManagingService.DisposeAsync().ConfigureAwait(false);
			}
			catch { }
			try
			{
				this.ManagingService = await Router.IncomingChannel.RegisterAsync<IController>(() => this, RegistrationInterceptor.Create(this.Info.ID, WampInvokePolicy.Single)).ConfigureAwait(false);
				Global.OnProcess?.Invoke($"The managing service was{(this.State == ServiceState.Disconnected ? " re-" : " ")}registered");
			}
			catch (WampSessionNotEstablishedException)
			{
				throw;
			}
			catch (Exception ex)
			{
				Global.OnError?.Invoke($"Error occurred while{(this.State == ServiceState.Disconnected ? " re-" : " ")}registering the managing service => {ex.Message}", ex);
			}

			try
			{
				if (this.MessagingService != null)
					await this.MessagingService.DisposeAsync().ConfigureAwait(false);
			}
			catch { }
			if (this.AllowRegisterHelperServices)
				try
				{
					this.MessagingService = await Router.IncomingChannel.RegisterAsync<IMessagingService>(() => new MessagingService(), RegistrationInterceptor.Create()).ConfigureAwait(false);
					Global.OnProcess?.Invoke($"The messaging service was{(this.State == ServiceState.Disconnected ? " re-" : " ")}registered");
				}
				catch (WampSessionNotEstablishedException)
				{
					throw;
				}
				catch (Exception ex)
				{
					Global.OnError?.Invoke($"Error occurred while{(this.State == ServiceState.Disconnected ? " re-" : " ")}registering the messaging service => {ex.Message}", ex);
				}
		}
		#endregion

		#region Register timers for working with background workers & schedulers
		IDisposable StartTimer(Action action, int interval, int delay = 0)
		{
			interval = interval < 1 ? 1 : interval;
			var timer = Observable.Timer(TimeSpan.FromMilliseconds(delay > 0 ? delay : interval * 1000), TimeSpan.FromSeconds(interval)).Subscribe(_ =>
			{
				try
				{
					action();
				}
				catch (Exception ex)
				{
					Global.OnError?.Invoke($"Error occurred while running a timer => {ex.Message}", ex);
				}
			});
			this.Timers.Add(timer);
			return timer;
		}

		IDisposable StartTimer(Func<Task> actionAsync, int interval, int delay = 0)
		{
			interval = interval < 1 ? 1 : interval;
			var timer = Observable.Timer(TimeSpan.FromMilliseconds(delay > 0 ? delay : interval * 1000), TimeSpan.FromSeconds(interval)).Subscribe(async _ =>
			{
				try
				{
					await actionAsync().ConfigureAwait(false);
				}
				catch (Exception ex)
				{
					Global.OnError?.Invoke($"Error occurred while running a timer => {ex.Message}", ex);
				}
			});
			this.Timers.Add(timer);
			return timer;
		}

		void RegisterTimers()
		{
			// send email messages
			if (this.AllowRegisterHelperServices)
				this.StartTimer(async () =>
				{
					if (this.MailSender == null)
						try
						{
							this.MailSender = new MailSender(this.CancellationToken);
							await this.MailSender.ProcessAsync
							(
								message =>
								{
									var log = "The email message has been sent" + "\r\n" +
										$"- ID: {message.ID}" + "\r\n" +
										$"- From: {message.From}" + "\r\n" +
										$"- To: {message.To}" + (!string.IsNullOrWhiteSpace(message.Cc) ? $" / {message.Cc}" : "") + (!string.IsNullOrWhiteSpace(message.Bcc) ? $" / {message.Bcc}" : "") + "\r\n" +
										$"- Subject: {message.Subject}";
									Global.WriteLog(message.CorrelationID, "APIGateway", "Emails", log);
								},
								(message, exception, beRemoved) =>
								{
									var log = $"Error occurred while sending an email message => {exception.Message} [{exception.GetType()}]" + "\r\n" +
										$"- ID: {message.ID}" + "\r\n" +
										$"- From: {message.From}" + "\r\n" +
										$"- To: {message.To}" + (!string.IsNullOrWhiteSpace(message.Cc) ? $" / {message.Cc}" : "") + (!string.IsNullOrWhiteSpace(message.Bcc) ? $" / {message.Bcc}" : "") + "\r\n" +
										$"- Subject: {message.Subject}" +
										$"{(beRemoved ? "\r\n++ NOTED: The message will  be removed from queue because its failed too much times" : "")}";
									Global.WriteLog(message.CorrelationID, "APIGateway", "Emails", log, exception.StackTrace);
								}
							).ConfigureAwait(false);
						}
						catch (Exception ex)
						{
							Global.OnError?.Invoke($"Error occurred while processing email messages: {ex.Message}", ex);
						}
						finally
						{
							this.MailSender?.Dispose();
							this.MailSender = null;
						}
				}, this.SendMailInterval);

			// send web hook messages
			if (this.AllowRegisterHelperServices)
				this.StartTimer(async () =>
				{
					if (this.WebHookSender == null)
						try
						{
							this.WebHookSender = new WebHookSender(this.CancellationToken);
							await this.WebHookSender.ProcessAsync
							(
								message =>
								{
									var log = "The web-hook message has been sent" + "\r\n" +
										$"- ID: {message.ID}" + "\r\n" +
										$"- End-point: {message.EndpointURL}";
									Global.WriteLog(message.CorrelationID, "APIGateway", "WebHooks", log);
								},
								(message, exception, beRemoved) =>
								{
									var log = $"Error occurred while sending a web-hook message => {exception.Message} [{exception.GetType()}]" + "\r\n" +
										$"- ID: {message.ID}" + "\r\n" +
										$"- End-point: {message.EndpointURL}" +
										$"{(beRemoved ? "\r\n++ NOTED: The message will  be removed from queue because its failed too much times" : "")}";
									Global.WriteLog(message.CorrelationID, "APIGateway", "WebHooks", log, exception.StackTrace);
								}
							).ConfigureAwait(false);
						}
						catch (Exception ex)
						{
							Global.OnError?.Invoke($"Error occurred while processing web-hook messages: {ex.Message}", ex);
						}
						finally
						{
							this.WebHookSender?.Dispose();
							this.WebHookSender = null;
						}
				}, this.SendWebHooksInterval);

			// house keeper
			this.StartTimer(this.RunHouseKeeper, 60 * 60);
			this.StartTimer(() =>
			{
				var time = DateTime.Now.AddMinutes(-13);
				Directory.GetFiles(Global.LogsPath, "*.json")
					.Select(path => new FileInfo(path))
					.Where(file => file.LastWriteTime <= time)
					.ToList()
					.ForEach(file =>
					{
						try
						{
							file.Delete();
						}
						catch { }
					});
			}, 90);

			// task scheduler
			this.StartTimer(() => this.RunTaskSchedulerAsync(), 65 * 60);

			// timers to send a signal to connected client devices
			if (this.IsTimers)
			{
				// ping
				this.StartTimer(() =>
				{
					if ((DateTime.Now - this.ClientPingTime).TotalSeconds >= this.PingInterval)
						new UpdateMessage
						{
							Type = "Ping",
							DeviceID = "*",
						}.Send();
				}, this.PingInterval + 13);

				// scheduler (update online status, signal to run scheduler at client, ...)
				this.StartTimer(() =>
				{
					if ((DateTime.Now - this.ClientSchedulingTime).TotalSeconds >= this.SchedulingInterval)
						new UpdateMessage
						{
							Type = "Scheduler",
							DeviceID = "*",
						}.Send();
				}, this.SchedulingInterval + 13);
			}
		}
		#endregion

		#region Run house keeper
		void RunHouseKeeper()
		{
			// stop if its still running
			if (this.IsHouseKeeperRunning)
				return;

			// prepare
			this.IsHouseKeeperRunning = true;
			var stopwatch = Stopwatch.StartNew();

			var paths = new HashSet<string>
			{
				Global.StatusPath,
				Global.TempPath,
				Global.LogsPath
			};
			paths.Append(UtilityService.GetAppSetting("HouseKeeper:Folders")?.ToHashSet('|') ?? new HashSet<string>());

			var excludedSubFolders = UtilityService.GetAppSetting("HouseKeeper:ExcludedSubFolders")?.ToList('|');
			var excludedFileExtensions = UtilityService.GetAppSetting("HouseKeeper:ExcludedFileExtensions")?.ToLower().ToHashSet('|') ?? new HashSet<string>();
			var remainHours = UtilityService.GetAppSetting("HouseKeeper:RemainHours", "24").CastAs<int>();
			var specialFolders = UtilityService.GetAppSetting("HouseKeeper:SpecialFolders")?.ToHashSet('|') ?? new HashSet<string>();
			var specialFileExtensions = UtilityService.GetAppSetting("HouseKeeper:SpecialFileExtensions")?.ToLower().ToHashSet('|') ?? new HashSet<string>();
			var specialRemainHours = UtilityService.GetAppSetting("HouseKeeper:SpecialRemainHours", "240").CastAs<int>();

			// process
			var remainTime = DateTime.Now.AddHours(0 - remainHours);
			var specialRemainTime = DateTime.Now.AddHours(0 - specialRemainHours);
			var counter = 0;
			paths.Select(path => new DirectoryInfo(path)).Where(dir => dir.Exists).ForEach(dir =>
			{
				// delete old files
				dir.GetFiles("*.*", 0, true, excludedSubFolders)
					.Select(filePath => new FileInfo(filePath))
					.Select(file => (File: file, Path: file.FullName.Left(file.FullName.Length - file.Name.Length - 1), file.Extension, file.LastWriteTime))
					.Where(info => !excludedFileExtensions.Contains(info.Extension) && info.LastWriteTime < (specialFileExtensions.Contains(info.Extension) || specialFolders.Select(specialPath => info.Path.IsStartsWith(specialPath)).Any(state => state) ? specialRemainTime : remainTime))
					.Select(info => info.File)
					.ForEach(file =>
					{
						try
						{
							file.Delete();
							counter++;
						}
						catch { }
					});

				// delete empty folders
				dir.GetDirectories()
					.Select(sd => new[] { sd }.Concat(sd.GetDirectories()))
					.SelectMany(dirs => dirs)
					.Where(d => d != null && d.GetFiles().Length < 1 && d.GetDirectories().Length < 1)
					.ForEach(d =>
					{
						try
						{
							d.Delete(true);
						}
						catch { }
					});
			});

			// clean service logs
			remainTime = DateTime.Now.AddHours(-36);
			UtilityService.GetFiles(Global.LogsPath, "*.*")
				.Select(filePath => new FileInfo(filePath))
				.Where(file => file.LastWriteTime < remainTime)
				.ForEach(file =>
				{
					try
					{
						file.Delete();
						counter++;
					}
					catch { }
				});

			var logs = "The house keeper is complete the working..." + "\r\n\r\nPaths\r\n=> " + paths.ToString("\r\n=> ") + "\r\n\r\n" + $"- Total of cleaned files: {counter:#,##0}" + "\r\n\r\n";

			if (this.AllowRouter)
			{
				new CommunicateMessage("Logs")
				{
					Type = "ServiceLog#Clean"
				}.Send();

				// clean recycle-bin contents
				logs += $"- Recycle-Bin\r\n\t" + this.CleanRecycleBin().ToString("\r\n\t") + "\r\n\r\n";

				// clean trash
				var attachmentsPath = UtilityService.GetAppSetting("Path:Attachments");
				if (!string.IsNullOrWhiteSpace(attachmentsPath) && Directory.Exists(attachmentsPath))
				{
					remainTime = DateTime.Now.AddDays(-30);
					Directory.GetDirectories(attachmentsPath)
						.Where(path => path != null && path.Right(32).IsValidUUID())
						.Select(path => Path.Combine(path, "trash"))
						.Where(path => Directory.Exists(path))
						.ForEach(path =>
						{
							var files = UtilityService.GetFiles(path).Select(filePath => new FileInfo(filePath)).Where(file => file.LastAccessTime < remainTime).ToList();
							if (files.Count > 0)
							{
								paths.Add(path);
								files.ForEach(file =>
								{
									try
									{
										file.Delete();
										counter++;
									}
									catch { }
								});
							}
						});
				}
			}

			// done
			stopwatch.Stop();
			Global.OnProcess?.Invoke(logs + $"- Execution times: {stopwatch.GetElapsedTimes()}");
			this.IsHouseKeeperRunning = false;
		}

		List<string> CleanRecycleBin()
		{
			var logs = new List<string>();

			// clean version contents
			this.VersionDataSources.ForEach(dataSource =>
			{
				try
				{
					RepositoryMediator.CleanVersionContents(dataSource);
					logs.Add($"Clean old version contents successful [{dataSource}]");
				}
				catch (Exception ex)
				{
					logs.Add($"Error occurred while cleaning old version contents of data source [{dataSource}]\r\n[{ex.GetType()}]: {ex.Message}\r\nStack: {ex.StackTrace}");
					var inner = ex.InnerException;
					var count = 1;
					while (inner != null)
					{
						logs.Add($"-- Inner ({count}) -----\r\n[{inner.GetType()}]: {inner.Message}\r\nStack: {inner.StackTrace}");
						count++;
						inner = inner.InnerException;
					}
					logs.Add("----------------------------------------------------------------------");
				}
			});

			// clean trash contents
			this.TrashDataSources.ForEach(dataSource =>
			{
				try
				{
					RepositoryMediator.CleanTrashContents(dataSource);
					logs.Add($"Clean old trash contents successful [{dataSource}]");
				}
				catch (Exception ex)
				{
					logs.Add($"Error occurred while cleaning old trash contents of data source [{dataSource}]\r\n[{ex.GetType()}]: {ex.Message}\r\nStack: {ex.StackTrace}");
					var inner = ex.InnerException;
					var count = 1;
					while (inner != null)
					{
						logs.Add($"-- Inner ({count}) -----\r\n[{inner.GetType()}] : {inner.Message}\r\nStack: {inner.StackTrace}");
						count++;
						inner = inner.InnerException;
					}
					logs.Add("----------------------------------------------------------------------");
				}
			});

			return logs;
		}
		#endregion

		#region Run task scheduler
		async Task RunTaskSchedulerAsync(bool force = false, int delay = 0)
		{
			// wait
			if (delay > 0)
				await Task.Delay(delay).ConfigureAwait(false);

			// stop if its still running
			if (this.IsTaskSchedulerRunning)
				return;

			// prepare
			var tasks = force
				? this.Tasks.Values.ToList()
				: this.Tasks.Values.Where(serviceInfo =>
					{
						var time = serviceInfo.Get<string>("Time");
						return serviceInfo.Instance == null && ("hourly".IsEquals(time) || $"{DateTime.Now.Hour}".IsEquals(time));
					}).ToList();

			if (tasks.Count < 1)
				return;

			// start
			this.IsTaskSchedulerRunning = true;
			var stopwatch = Stopwatch.StartNew();

			// run tasks
			var index = 0;
			while (index < tasks.Count)
			{
				// run a task
				var running = true;
				var task = tasks[index];
				var results = "";
				try
				{
					this.Tasks[task.ID].Instance = ExternalProcess.Start
					(
						task.Executable,
						this.PrepareTimestamps(task.Arguments),
						(sender, args) =>
						{
							var arguments = task.Arguments.ToArray(" ", true);
							for (var pos = 0; pos < arguments.Length; pos++)
							{
								if (arguments[pos].IsEquals("--password") && pos < arguments.Length - 1)
									arguments[pos + 1] = "***";
								else if (arguments[pos].IsStartsWith("/password:"))
									arguments[pos] = "/password:***";
								else if (arguments[pos].IsStartsWith("mongodb://"))
									arguments[pos] = "mongodb://***";
							}
							Global.OnProcess?.Invoke
							(
								"The task is completed" + "\r\n" +
								$"- Execution times: {((sender as Process).ExitTime - (sender as Process).StartTime).TotalMilliseconds.CastAs<long>().GetElapsedTimes()}" + "\r\n" +
								$"- Command: [{task.Executable + " " + this.PrepareTimestamps(arguments.Join(" "))}]" + "\r\n" +
								$"- Results: {results}"
							);
							this.Tasks[task.ID].Instance = null;
							running = false;
						},
						(sender, args) => results += string.IsNullOrWhiteSpace(args.Data) ? "" : $"\r\n{args.Data}"
					);
				}
				catch (Exception ex)
				{
					Global.OnError.Invoke($"Error occurred while running a scheduling task: {ex.Message}", ex);
					running = false;
				}

				// wait for completed
				while (running)
					try
					{
						await Task.Delay(1234, this.CancellationToken).ConfigureAwait(false);
					}
					catch (OperationCanceledException)
					{
						ExternalProcess.Stop(task.Instance);
						return;
					}
					catch (Exception)
					{
						running = false;
					}

				// run next
				index++;
			}

			// stop
			stopwatch.Stop();
			Global.OnProcess?.Invoke
			(
				"The task scheduler was completed with all tasks" + "\r\n" +
				$"- Number of tasks: {tasks.Count}" + "\r\n" +
				$"- Execution times: {stopwatch.GetElapsedTimes()}"
			);
			this.IsTaskSchedulerRunning = false;
		}
		#endregion

		#region Process inter-communicate messages
		async Task ProcessInterCommunicateMessageAsync(CommunicateMessage message)
		{
			switch (message.Type)
			{
				case "Controller#RequestInfo":
					if (this.AllowRegisterBusinessServices || this.AllowRegisterHelperServices || this.AllowRegisterHelperTimers)
						await this.SendInterCommunicateMessageAsync("Controller#Info", this.Info.ToJson(), this.CancellationToken).ConfigureAwait(false);
					break;

				case "Service#RequestInfo":
					if (this.AllowRegisterBusinessServices)
					{
						var args = this.GetServiceArguments().Replace("/", "/run-").ToArray(' ');
						var os = Extensions.GetRuntimeOS();
						var platform = Extensions.GetRuntimePlatform();
						await Task.WhenAll(this.AvailableBusinessServices.Select(kvp => this.SendServiceInfoAsync(kvp.Key, kvp.Value.Instance?.Arguments, "Error".IsEquals(this.BusinessServices[kvp.Key]?.Get<string>("State")) ? false : true, kvp.Value.Instance != null))
							.Concat(this.BusinessServices.Select(kvp => this.SendInterCommunicateMessageAsync($"Service#UniqueInfo#{kvp.Key}", new JObject
							{
								{ "Name", Extensions.GetUniqueName(kvp.Key, args) },
								{ "OS", os },
								{ "Platform", platform }
							})))
						).ConfigureAwait(false);
					}
					break;

				case "Service#RequestUniqueInfo":
					if (this.AllowRegisterBusinessServices)
					{
						var name = (message.Data.Get<string>("Name") ?? "unknown").Trim().ToLower();
						if (this.AvailableBusinessServices.Keys.FirstOrDefault(n => n.Equals(name)) != null)
							await this.SendInterCommunicateMessageAsync($"Service#UniqueInfo#{name}", new JObject
							{
								{ "Name", Extensions.GetUniqueName(name, this.GetServiceArguments().Replace("/", "/run-").ToArray(' ')) },
								{ "OS", Extensions.GetRuntimeOS() },
								{ "Platform", Extensions.GetRuntimePlatform() }
							}).ConfigureAwait(false);
					}
					break;
			}
		}

		public async Task SendInterCommunicateMessageAsync(string type, JToken data = null, CancellationToken cancellationToken = default)
		{
			try
			{
				await new CommunicateMessage("APIGateway")
				{
					Type = type,
					Data = data ?? new JObject()
				}.SendAsync(cancellationToken).ConfigureAwait(false);
			}
			catch (Exception ex)
			{
				Global.OnError?.Invoke($"Cannot send an inter-communicate message => {ex.Message}", ex);
			}
		}

		Task SendServiceInfoAsync(string name, string args, bool available, bool running)
			=> this.SendInterCommunicateMessageAsync
			(
				"Service#Info",
				new ServiceInfo
				{
					Name = name,
					UniqueName = Extensions.GetUniqueName(name, args?.ToArray(' ')),
					ControllerID = this.Info.ID,
					InvokeInfo = Extensions.GetInvokeInfo(),
					Available = available,
					Running = running
				}.ToJson(),
				this.CancellationToken
			);

		void SendServiceInfo(string name, string args, bool available, bool running)
			=> this.SendServiceInfoAsync(name, args, available, running).Execute();
		#endregion

	}
}