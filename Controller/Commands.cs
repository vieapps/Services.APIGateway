#region Related components
using System;
using System.Linq;
using System.Reflection;
using System.Threading.Tasks;
using System.Collections.Concurrent;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Hosting;
using net.vieapps.Components.Utility;
#endregion

namespace net.vieapps.Services.APIGateway
{
	/// <summary>
	/// Processes the commands of the console app (interactive mode)
	/// </summary>
	static class Commands
	{
		static ConcurrentDictionary<string, bool> ServiceStates { get; } = new ConcurrentDictionary<string, bool>(StringComparer.OrdinalIgnoreCase);

		/// <summary>
		/// Logs the state of a business service of other controllers when it was changed (started/stopped)
		/// </summary>
		/// <param name="controllerID">The identity of a controller</param>
		/// <param name="name">The name of a business service</param>
		/// <param name="running">The running state</param>
		internal static void OnServiceStateChanged(string controllerID, string name, bool running)
		{
			if (Program.Controller?.Info == null || Program.Controller.Info.ID.IsEquals(controllerID))
				return;
			var key = $"{controllerID}|{name}";
			if (Commands.ServiceStates.TryGetValue(key, out var previous) && previous != running)
				Program.Logger.LogInformation($"[{name.ToLower()} @ {controllerID}] => The service was {(running ? "started" : "stopped")}");
			Commands.ServiceStates[key] = running;
		}

		/// <summary>
		/// Processes commands until got an exit signal (exit command or end of input stream)
		/// </summary>
		/// <param name="lifetime">The application lifetime (to stop the host)</param>
		internal static void Run(IHostApplicationLifetime lifetime)
		{
			var command = Console.ReadLine();
			while (command != null)
			{
				var commands = command.ToArray(' ');

				if (commands[0].IsEquals("info"))
				{
					var controllerID = commands.Length > 1 ? commands[1].ToLower() : "local";
					if (controllerID.IsEquals("global"))
					{
						var controllers = Program.Manager.AvailableControllers;
						var info = $"Controllers - Total instance(s): {Program.Manager.AvailableControllers.Count:#,##0} - Available instance(s): {Program.Manager.AvailableControllers.Where(kvp => kvp.Value.Available).Count():#,##0}";
						Program.Manager.AvailableControllers.ForEach(controller => info += "\r\n\t" + $"- ID: {controller.ID} - Status: {(controller.Available ? "Available" : "Unavailable")} - Working mode: {controller.Mode} - Platform: {controller.Platform}");

						var httpControllerIDs = Program.Manager.AvailableServices.Values.SelectMany(svc => svc).Select(svc => svc.ControllerID).Where(Extensions.IsHttpControllerID).Distinct().ToList();
						if (httpControllerIDs.Count > 0)
							info += "\r\n" + $"HTTP controllers: {httpControllerIDs.Join(", ")}";

						info += "\r\n" + $"Services - Total: {Program.Manager.AvailableServices.Count:#,##0} - Available: {Program.Manager.AvailableServices.Where(kvp => kvp.Value.FirstOrDefault(svc => svc.Available) != null).Count():#,##0} - Running: {Program.Manager.AvailableServices.Where(kvp => kvp.Value.FirstOrDefault(svc => svc.Running) != null).Count():#,##0}";
						Program.Manager.AvailableServices.OrderBy(kvp => kvp.Key).ForEach(kvp => info += "\r\n\t" + $"- URI: services.{kvp.Key} - Available instance(s): {kvp.Value.Where(svc => svc.Available).Count():#,##0} - Running instance(s): {kvp.Value.Where(svc => svc.Running).Count():#,##0}");

						Program.Logger.LogInformation(info);
					}
					else if (controllerID.IsEquals("local") || controllerID.IsEquals(Program.Controller.Info.ID))
					{
						var info =
							$"Controller:" + "\r\n\t" +
							$"- Version: {Assembly.GetExecutingAssembly().GetVersion()}" + "\r\n\t" +
							$"- Working mode: {(Environment.UserInteractive ? "Interactive app" : "Background service")}" + "\r\n\t" +
							$"- Environment:\r\n\t\t{Extensions.GetRuntimeEnvironment("\r\n\t\t")}" + "\r\n\t" +
							$"- API Gateway Router: {new Uri(Router.GetRouterStrInfo()).GetResolvedURI()}" + "\r\n\t" +
							$"- Incoming channel session identity: {Router.IncomingChannelSessionID}" + "\r\n\t" +
							$"- Outgoing channel session identity: {Router.OutgoingChannelSessionID}" + "\r\n\t" +
							$"- Number of scheduling timers: {Program.Controller.NumberOfTimers:#,##0}" + "\r\n\t" +
							$"- Number of scheduling tasks: {Program.Controller.NumberOfTasks:#,##0}";
						var services = Program.Controller.AvailableBusinessServices.OrderBy(kvp => kvp.Key).ToDictionary(kvp => kvp.Key, kvp => kvp.Value.Instance);
						info += "\r\n" + $"Services - Available: {services.Count:#,##0} - Running: {services.Where(kvp => kvp.Value != null).Count():#,##0}";
						services.ForEach(kvp =>
						{
							info += "\r\n\t" + $"- URI: services.{kvp.Key}";
							if (kvp.Value != null)
							{
								var svcArgs = kvp.Value.Arguments?.ToArray(' ') ?? new string[] { };
								info += $" (services.{Extensions.GetUniqueName(kvp.Key.ToArray('.').Last(), svcArgs)}) - Status: Running";
								if (kvp.Value.ID != null)
									info += $" - Process ID: {kvp.Value.ID.Value}";
								if (kvp.Value.StartTime != null)
									info += $" - Serving times: {kvp.Value.StartTime.Value.GetElapsedTimes()}";
								var user = svcArgs.FirstOrDefault(a => a.IsStartsWith("/call-user:"));
								if (!string.IsNullOrWhiteSpace(user))
								{
									info += $" - Invoked by: {user.Replace(StringComparison.OrdinalIgnoreCase, "/call-user:", "").UrlDecode()}";
									var host = svcArgs.FirstOrDefault(a => a.IsStartsWith("/call-host:"));
									var platform = svcArgs.FirstOrDefault(a => a.IsStartsWith("/call-platform:"));
									var os = svcArgs.FirstOrDefault(a => a.IsStartsWith("/call-os:"));
									if (!string.IsNullOrWhiteSpace(host) && !string.IsNullOrWhiteSpace(platform) && !string.IsNullOrWhiteSpace(os))
										info += $" [Host: {host.Replace(StringComparison.OrdinalIgnoreCase, "/call-host:", "").UrlDecode()} - Platform: {platform.Replace(StringComparison.OrdinalIgnoreCase, "/call-platform:", "").UrlDecode()} @ {os.Replace(StringComparison.OrdinalIgnoreCase, "/call-os:", "").UrlDecode()}]";
								}
							}
							else
								info += " - Status: Stopped";
						});
						Program.Logger.LogInformation(info);
					}
					else if (Program.Manager.AvailableControllers.TryGetValue(controllerID, out var controller))
					{
						var info =
							$"Controller:" + "\r\n\t" +
							$"- ID: {controller.ID}" + "\r\n\t" +
							$"- Platform: {controller.Platform}" + "\r\n\t" +
							$"- Working mode: {controller.Mode}" + "\r\n\t" +
							$"- Host: {controller.Host}" + "\r\n\t" +
							$"- User: {controller.User}" + "\r\n\t" +
							$"- Status: {(controller.Available ? "Available" : "Unavailable")}" + "\r\n\t";
						info += controller.Available
							? $"- Starting time: {controller.Timestamp.ToDTString()} [Served times: {controller.Timestamp.GetElapsedTimes()}]"
							: $"- Last working time: {controller.Timestamp.ToDTString()}";
						var services = Program.Manager.AvailableServices.Values.Select(svc => svc.FirstOrDefault(svcInfo => svcInfo.ControllerID.Equals(controller.ID))).Where(svcInfo => svcInfo != null).OrderBy(svcInfo => svcInfo.Name).ToList();
						info += "\r\n" + $"Services - Available: {services.Where(svc => svc.Available).Count():#,##0} - Running: {services.Where(svc => svc.Running).Count():#,##0}";
						services.ForEach(svc => info += "\r\n\t" + Commands.GetInfo(svc));
						Program.Logger.LogInformation(info);
					}
					else if (Extensions.IsHttpControllerID(controllerID))
					{
						var services = Program.Manager.AvailableServices.Values.SelectMany(svc => svc).Where(svcInfo => svcInfo.ControllerID.IsEquals(controllerID)).OrderBy(svcInfo => svcInfo.Name).ThenBy(svcInfo => svcInfo.UniqueName).ToList();
						var info = $"HTTP services - Available: {services.Where(svc => svc.Available).Count():#,##0} - Running: {services.Where(svc => svc.Running).Count():#,##0}";
						services.ForEach(svc => info += "\r\n\t" + Commands.GetInfo(svc));
						Program.Logger.LogInformation(info);
					}
					else
						Program.Logger.LogWarning($"Controller with identity \"{controllerID}\" is not found");
				}

				else if (commands[0].IsEquals("start"))
				{
					if (commands.Length > 2 && commands[2].Equals("*"))
						Commands.ApplyToAllControllers(commands[1].ToLower(), true);
					else if (commands.Length > 1)
					{
						var controllerID = commands.Length > 2
							? commands[2].ToLower()
							: Program.Controller.Info.ID;
						if (!Program.Manager.AvailableControllers.ContainsKey(controllerID))
							Program.Logger.LogWarning($"Controller with identity \"{controllerID}\" is not found");
						else
							Program.Manager.StartBusinessService(controllerID, commands[1].ToLower(), Program.Controller.GetServiceArguments().Replace("/", "/call-"));
					}
					else
						Program.Logger.LogInformation($"Invalid {command} command");
				}

				else if (commands[0].IsEquals("stop"))
				{
					if (commands.Length > 2 && commands[2].Equals("*"))
						Commands.ApplyToAllControllers(commands[1].ToLower(), false);
					else if (commands.Length > 1)
					{
						var controllerID = commands.Length > 2
							? commands[2].ToLower()
							: Program.Controller.Info.ID;
						if (!Program.Manager.AvailableControllers.ContainsKey(controllerID))
							Program.Logger.LogWarning($"Controller with identity \"{controllerID}\" is not found");
						else
							Program.Manager.StopBusinessService(controllerID, commands[1].ToLower());
					}
					else
						Program.Logger.LogInformation($"Invalid {command} command");
				}

				else if (commands[0].IsEquals("refresh"))
					Task.Run(async () =>
					{
						await Program.Manager.SendInterCommunicateMessageAsync("Controller#RequestInfo").ConfigureAwait(false);
						await Program.Manager.SendInterCommunicateMessageAsync("Service#RequestInfo").ConfigureAwait(false);
					}).ConfigureAwait(false);

				else if (!commands[0].IsEquals("exit"))
					Program.Logger.LogInformation(
						"Commands:" + "\r\n\t" +
						"info [global | controller-id]: show the information of controllers & services" + "\r\n\t" +
						"start <name> [controller-id]: start a business service" + "\r\n\t" +
						"start <name> *: start all instances of a business service (on all controllers)" + "\r\n\t" +
						"stop <name> [controller-id]: stop a business service" + "\r\n\t" +
						"stop <name> *: stop all instances of a business service (on all controllers)" + "\r\n\t" +
						"refresh: refresh the information of controllers & services" + "\r\n\t" +
						"help: show available commands" + "\r\n\t" +
						"exit: shutdown & terminate"
					);

				command = commands[0].IsEquals("exit")
					? null
					: Console.ReadLine();
			}

			// stop the host (then stop the controller and do clean up)
			lifetime.StopApplication();
		}

		/// <summary>
		/// Gets the information of a business service (of other controllers) or a HTTP service
		/// </summary>
		/// <param name="svc">The information of a service</param>
		/// <returns></returns>
		static string GetInfo(ServiceInfo svc)
			=> $"- URI: services.{svc.Name} ({svc.UniqueName}) - Status: {(svc.Running ? "Running" : "Stopped")}" + (svc.Running
				? $" - Starting time: {svc.Timestamp.ToDTString()} [Served times: {svc.Timestamp.GetElapsedTimes()}] - Invoked by: {svc.InvokeInfo}"
				: $" - Last working time: {svc.Timestamp.ToDTString()}");

		/// <summary>
		/// Starts/Stops all instances of a business service (on all controllers)
		/// </summary>
		/// <param name="name">The name of a business service</param>
		/// <param name="start">true to start, false to stop</param>
		static void ApplyToAllControllers(string name, bool start)
		{
			if (!Program.Manager.AvailableServices.ContainsKey(name))
			{
				Program.Logger.LogWarning($"Service \"{name}\" is not found");
				return;
			}

			Console.Write($"Are you sure you want to {(start ? "start" : "stop")} all instances of the \"{name}\" service? [y/N] ");
			if (!"y".IsEquals(Console.ReadLine()?.Trim()))
				return;

			var svcArgs = Program.Controller.GetServiceArguments().Replace("/", "/call-");
			Program.Manager.AvailableControllers.Keys.ToList().ForEach(controllerID =>
			{
				if (start)
					Program.Manager.StartBusinessService(controllerID, name, svcArgs);
				else
					Program.Manager.StopBusinessService(controllerID, name);
			}, true);
		}
	}
}
