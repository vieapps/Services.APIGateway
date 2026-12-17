# Services.APIGateway

## Main parts:

- Router: for routing messages of all microservices and controllers/managers
- Controller: for managing all microservices on one node
- Host: for hosting all microservices on one node
- Http: public APIs of all microservices, expose as RESTful API or WebSocket API (JSON messages with REST style)

## Others:

- Messaging protocol: WAMP-proto by WampSharp with reactive streams (Rx.NET), support Routed RPC and Pub/Sub with multiple instances
- Authentication mechanism: JWT (JSON Web Token)
- Further: MQTT as an alternative Pub/Sub model

## Router

One executable (`VIEApps.Services.APIGateway`, .NET 11) for all platforms, runs as:

- Console app (Windows, Linux, macOS): interactive, processes commands (see below)
- Windows service: detected automatically
- systemd service (Linux): detected automatically (`Type=notify`)
- launchd daemon (macOS) or any background mode: add `/daemon`
- Docker container: add `/docker` (no commands, stopped by SIGTERM)

When running as a Windows service or a systemd service, `/daemon` is added automatically (working mode: Background service).

The router should be started before all other parts (controllers, services, HTTP).

### Arguments

| Argument | Meaning |
|---|---|
| `/daemon` | Run as a background service (no console, no commands) |
| `/docker` | Run in Docker (no commands) |
| `/loglevel:<level>` | Logging level (`Debug`, `Information`, ...) - default from app setting `Logs:Level`, then `Information` |
| `/address:<uri>` | Listening address - default from app setting `Address` |
| `/realm:<name>` | Realm - default from app setting `Realm` |

### App settings

| Key | Meaning | Default |
|---|---|---|
| `Address` | Listening address (`ws://` or `wss://` - always `wss://` when the SSL certificate is available) | `ws://0.0.0.0:16429/` |
| `Realm` | Realm | `VIEAppsRealm` |
| `SslCertificate:FilePath` | Path to the SSL certificate (`.pfx` file) | |
| `SslCertificate:Password` | Password of the SSL certificate | |
| `SslProtocol` | SSL protocol | `Tls12` |
| `StatisticsWebSocketServer:Enable` | Enable the statistics server (WebSocket, used by the logging service to collect CPU/memory usages) | `true` |
| `StatisticsWebSocketServer:Port` | Port of the statistics server | `56429` |
| `Logs:Path` | Directory of rolling log files (`apigateway.router-<date>.txt`) - no log files when not set or not exists | |
| `Logs:Level` | Logging level | `Information` |

Logs:

- Console: when running as a console app
- Files: when `Logs:Path` is available
- Windows Event Log (`Application`, source `VIEApps-APIGateway-Router`): when running as a Windows service
- Sessions (opened/updated/closed, and summary every 60 minutes): when running as a console app or `Logs:Path` is available

### Commands (console app)

| Command | Meaning |
|---|---|
| `info` | Show the router information |
| `sessions` | Show all the sessions |
| `help` | Show available commands |
| `exit` | Shutdown & terminate (same as Ctrl+C) |

### Windows service

Run as Administrator (the space after `=` is required):

```bat
sc.exe create VIEApps-APIGateway-Router binPath= "D:\VIEApps\Router\VIEApps.Services.APIGateway.exe" start= auto DisplayName= "VIEApps API Gateway Router"
sc.exe description VIEApps-APIGateway-Router "Router for serving RPC and Pub/Sub messages of all microservices in the VIEApps NGX - using Web Application Messaging Protocol (WAMP)"
sc.exe start VIEApps-APIGateway-Router
```

Others:

```bat
sc.exe query VIEApps-APIGateway-Router
sc.exe stop VIEApps-APIGateway-Router
sc.exe delete VIEApps-APIGateway-Router
```

- Default account is `LocalSystem` (needed to create the event source `VIEApps-APIGateway-Router` at the first time)
- When the controller runs on the same machine, make it depend on the router: `sc.exe config VIEApps-APIGateway-Controller depend= VIEApps-APIGateway-Router`

### systemd service (Linux)

File `/etc/systemd/system/vieapps-apigateway-router.service`:

```ini
[Unit]
Description=VIEApps API Gateway Router
After=network-online.target
Wants=network-online.target

[Service]
Type=notify
WorkingDirectory=/opt/vieapps/router
ExecStart=/opt/vieapps/router/VIEApps.Services.APIGateway
Restart=on-failure

[Install]
WantedBy=multi-user.target
```

- No need `/daemon` (systemd is detected automatically)
- When the controller runs on the same machine, add `After=vieapps-apigateway-router.service` and `Wants=vieapps-apigateway-router.service` into the `[Unit]` section of the controller

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now vieapps-apigateway-router
sudo systemctl status vieapps-apigateway-router
sudo systemctl stop vieapps-apigateway-router
journalctl -u vieapps-apigateway-router -f
```

### launchd daemon (macOS)

File `/Library/LaunchDaemons/net.vieapps.apigateway.router.plist`:

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>net.vieapps.apigateway.router</string>
	<key>ProgramArguments</key>
	<array>
		<string>/opt/vieapps/router/VIEApps.Services.APIGateway</string>
		<string>/daemon</string>
	</array>
	<key>WorkingDirectory</key>
	<string>/opt/vieapps/router</string>
	<key>RunAtLoad</key>
	<true/>
	<key>KeepAlive</key>
	<true/>
</dict>
</plist>
```

```bash
sudo launchctl bootstrap system /Library/LaunchDaemons/net.vieapps.apigateway.router.plist
sudo launchctl print system/net.vieapps.apigateway.router
sudo launchctl bootout system/net.vieapps.apigateway.router
```

- `/daemon` is required (macOS is not detected automatically)

## Controller

One executable (`VIEApps.Services.APIGateway`, .NET 11) for all platforms, runs as:

- Console app (Windows, Linux, macOS): interactive, processes commands (see below)
- Windows service: detected automatically
- systemd service (Linux): detected automatically (`Type=notify`)
- launchd daemon (macOS) or any background mode: add `/daemon`
- Docker container: add `/docker` (no commands, stopped by SIGTERM)

When running as a Windows service or a systemd service, `/daemon` is added automatically (working mode: Background service).

### Arguments

| Argument | Meaning |
|---|---|
| `/daemon` | Run as a background service (no console, no commands) |
| `/docker` | Run in Docker (no commands) |
| `/loglevel:<level>` | Logging level (`Debug`, `Information`, ...) - default from app setting `Logs:Level` |
| `/no-router` | Don't connect to API Gateway Router (also disable business services, helper services & timers) |
| `/no-business-services` | Don't start business services |
| `/no-helper-services` | Don't register helper services (messaging: emails & web-hooks) |
| `/no-helper-timers` | Don't register background timers & task scheduler |
| `/generate-keys` | Generate new encryption keys into the temp directory (`@keys.txt`) |

### Commands (console app)

| Command | Meaning |
|---|---|
| `info [global \| controller-id]` | Show the information of controllers & services |
| `start <name> [controller-id]` | Start a business service (default: on this controller) |
| `start <name> *` | Start all instances of a business service (on all controllers, confirmation required) |
| `stop <name> [controller-id]` | Stop a business service (default: on this controller) |
| `stop <name> *` | Stop all instances of a business service (on all controllers, confirmation required) |
| `refresh` | Refresh the information of controllers & services |
| `help` | Show available commands |
| `exit` | Shutdown & terminate (same as Ctrl+C) |

A console controller can manage the business services of other controllers (running as Windows/systemd services) via `info global`, `start|stop <name> <controller-id>` and `start|stop <name> *`. To use it as a management console only:

```bash
VIEApps.Services.APIGateway /no-business-services /no-helper-services /no-helper-timers
```

### Stopping business services

Applied for all cases (stop, recycle, reach CPU/RAM threshold):

- Windows: the controller calls the service hosting with `/agc:s` (named event wait handle), then kills the process when it's still running after 10 seconds (or the app setting `Controller:Services:StoppingTimeout` when it's greater)
- Linux/macOS: the controller sends `exit` command via standard input, then kills the process when it's still running after the timeout (app setting `Controller:Services:StoppingTimeout`, in seconds, default is 5)
- Container (Docker/K8s pod, no controller): run the service hosting with `/docker` (no standard input is required), the service is stopped gracefully when the container receives the `SIGTERM` signal (`docker stop`, K8s pod termination)

### Windows service

Run as Administrator (the space after `=` is required):

```bat
sc.exe create VIEApps-APIGateway-Controller binPath= "D:\VIEApps\Controller\VIEApps.Services.APIGateway.exe" start= auto DisplayName= "VIEApps API Gateway Controller"
sc.exe description VIEApps-APIGateway-Controller "Controller for managing all microservices in the VIEApps NGX"
sc.exe start VIEApps-APIGateway-Controller
```

Others:

```bat
sc.exe query VIEApps-APIGateway-Controller
sc.exe stop VIEApps-APIGateway-Controller
sc.exe delete VIEApps-APIGateway-Controller
```

- Default account is `LocalSystem` (use `obj= "<account>" password= "<password>"` to run with other account)
- Business services are started by the controller, so they run with the same account (or `runAs` in the configuration)

### systemd service (Linux)

File `/etc/systemd/system/vieapps-apigateway-controller.service`:

```ini
[Unit]
Description=VIEApps API Gateway Controller
After=network-online.target
Wants=network-online.target

[Service]
Type=notify
WorkingDirectory=/opt/vieapps/controller
ExecStart=/opt/vieapps/controller/VIEApps.Services.APIGateway
KillMode=mixed
TimeoutStopSec=60
Restart=on-failure

[Install]
WantedBy=multi-user.target
```

- `KillMode=mixed`: only the controller receives SIGTERM, then it stops all business services; the remaining processes are killed after `TimeoutStopSec`
- `TimeoutStopSec` should be greater than `Controller:Services:StoppingTimeout`
- No need `/daemon` (systemd is detected automatically)

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now vieapps-apigateway-controller
sudo systemctl status vieapps-apigateway-controller
sudo systemctl stop vieapps-apigateway-controller
journalctl -u vieapps-apigateway-controller -f
```

### launchd daemon (macOS)

File `/Library/LaunchDaemons/net.vieapps.apigateway.controller.plist`:

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>net.vieapps.apigateway.controller</string>
	<key>ProgramArguments</key>
	<array>
		<string>/opt/vieapps/controller/VIEApps.Services.APIGateway</string>
		<string>/daemon</string>
	</array>
	<key>WorkingDirectory</key>
	<string>/opt/vieapps/controller</string>
	<key>RunAtLoad</key>
	<true/>
	<key>KeepAlive</key>
	<true/>
	<key>ExitTimeOut</key>
	<integer>60</integer>
</dict>
</plist>
```

```bash
sudo launchctl bootstrap system /Library/LaunchDaemons/net.vieapps.apigateway.controller.plist
sudo launchctl print system/net.vieapps.apigateway.controller
sudo launchctl bootout system/net.vieapps.apigateway.controller
```

- `/daemon` is required (macOS is not detected automatically)
- `ExitTimeOut` should be greater than `Controller:Services:StoppingTimeout`
