# Repository layout

- `init/` holds the init, which runs as PID 1. It performs the steps of `/etc/confined.json` in order, then starts and watches the services (see [How the init starts](init-start.md)). That file is JSON written by hand, which the init reads with the standard library's decoder. It imports only Go's standard library, and `init/go.mod` lists no requirement (see [Builds and releases](builds-and-releases.md)). `init/dhcp-client/` holds the DHCP client it starts for the network. `init/reaper/` holds the command that takes its place under `drop_privileges` (see [An init that drops its privileges](privilege-drop.md)).
- `generator/` holds the generator (see [The generator](generator.md)). It is a Go module of its own, because it reads programs through `golang.org/x/tools`.
