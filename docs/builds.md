# Builds

The image build of [bootc-sealed-VM](https://github.com/varuniyer/bootc-sealed-VM) runs `check.sh` as root on a throwaway Fedora instance, with the newest stable Go, and publishes the image only when it passes. The script runs the unit tests and the other checks, the tests of the init and of its packet filter again as root, and builds for arm64 and amd64, and it fails when the committed system call lists differ from the generator's output.

Each `go.mod`'s `go` line, the one Go version that the file holds, is the oldest release whose go command builds the module. [`check.sh`](../check.sh) holds the commands of each check and of the module update that precedes them.

## The system call lists of the init's commands

`generator/init-system-calls/` holds what the generator prints for the init, the subreaper, the connection limiter, and the outbound proxy on each architecture: a `.list` file and a `.json` file (see [The system call filter of a Go program](generator.md#the-system-call-filter-of-a-go-program)). The init's files lie in the directory itself and each other command's in a directory of its name. A module update, a new Go release, or a change to one of the four commands can change the generator's output. After any of them, these commands write the files again under the newest stable Go release, and `git diff` shows what changed:

```
export CGO_ENABLED=0
(cd generator && go build -o ../build/ ./go-system-calls ./allowed-system-calls)
for command in . subreaper connection-limiter outbound-proxy; do
  for architecture in arm64 amd64; do
    (cd init && GOARCH=$architecture ../build/go-system-calls ./$command > ../generator/init-system-calls/$command/$architecture.list)
    build/allowed-system-calls $architecture generator/init-system-calls/$command/$architecture.list > generator/init-system-calls/$command/$architecture.json
  done
done
```
