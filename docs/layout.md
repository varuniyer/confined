# Repository layout

- `init/` holds the init, which runs as PID 1. It reads `/etc/confined.json` (see [How the init starts](init-start.md) and [The configuration's steps](steps.md)). It imports only Go's standard library, and `init/go.mod` lists no requirement (see [Builds and releases](builds-and-releases.md)). `init/dhcp-client/` holds the DHCP client it starts for the network. The client takes an answer only when each length that the packet states lies inside the one before it. `init/subreaper/` holds the command that takes its place under `drop_privileges` (see [An init that drops its privileges](privilege-drop.md)).
- `generator/` holds the generator (see [The generator](generator.md)). It is a Go module of its own, because it reads programs through `golang.org/x/tools`.
