#region Related components
using System;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Hosting;
#endregion

namespace net.vieapps.Services.APIGateway
{
	/// <summary>
	/// Processes the commands of the console app (interactive mode)
	/// </summary>
	static class Commands
	{
		/// <summary>
		/// Shows the available commands
		/// </summary>
		internal static void ShowHelp()
			=> Program.Logger.LogInformation(
				$"Commands:" + "\r\n\t" +
				$"- info: show the router information" + "\r\n\t" +
				$"- sessions: show all the sessions" + "\r\n\t" +
				$"- help: show the available commands" + "\r\n\t" +
				$"- exit: shutdown and terminate"
			);

		/// <summary>
		/// Processes commands until got an exit signal (exit command or end of input stream)
		/// </summary>
		/// <param name="lifetime">The application lifetime (to stop the host)</param>
		internal static void Run(IHostApplicationLifetime lifetime)
		{
			var command = Console.ReadLine();
			while (command != null && !command.ToLower().Equals("exit"))
			{
				if (command.ToLower().Equals("info"))
					Program.Logger.LogInformation("Info:" + "\r\n\t" + Program.Router.RouterInfoString);

				else if (command.ToLower().Equals("sessions"))
					Program.Logger.LogInformation(Program.Router.SessionsInfoString);

				else
					Commands.ShowHelp();

				command = Console.ReadLine();
			}

			// stop the host (then stop the router)
			lifetime.StopApplication();
		}
	}
}
